import { useContext, useEffect, useMemo, useRef, useState, type ChangeEvent, type PointerEvent } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  buildBusinessCardCanvasPreset,
  HostContext,
  type AiEngineSource,
  type BusinessCardCandidate,
  type BusinessCardCanvas,
  type BusinessCardElement,
  type BusinessCardPreset,
  type DataAdapter,
} from '@torchlink/core-sdk';
import {
  AlignCenter,
  AlignLeft,
  AlignRight,
  Download,
  Eye,
  EyeOff,
  Grid,
  Image as ImageIcon,
  RotateCcw,
  Sparkles,
  Upload,
  X,
} from 'lucide-react';

const MAX_LOGO_BYTES = 512 * 1024;
const EXPORT_WIDTH = 1080;
const EXPORT_HEIGHT = 648;

const ELEMENT_KIND_LABELS: Record<BusinessCardElement['kind'], string> = {
  org: '企业名称',
  name: '姓名',
  title: '职位',
  mailbox: '邮箱',
  phone: '电话',
  website: '官网',
  boundary: '说明',
  badge: '标识',
  custom: '自定义',
};

const ALIGN_LABELS: Record<'left' | 'center' | 'right', string> = {
  left: '左对齐',
  center: '居中对齐',
  right: '右对齐',
};

export interface BusinessCardStudioPanelProps {
  active?: boolean;
  targetType: 'enterprise' | 'bot';
  initialCanvas?: BusinessCardCanvas;
  seedInfo: {
    orgName: string;
    displayName: string;
    roleTitle: string;
    mailbox?: string;
    verifyPhone: string;
    website?: string;
    boundarySummary?: string;
  };
  canSave?: boolean;
  readOnlyNotice?: string;
  /** 可选直接注入 DataAdapter（允许在脱离 HostContext 的独立卡片槽位中复用） */
  adapter?: DataAdapter;
  isOffline?: boolean;
  /** 可选一并编辑邮件签名档（供 BotCommunicationPassportCard 单入口闭环复用） */
  signatureText?: string;
  autoAppendSignature?: boolean;
  onSaveCanvas: (
    canvas: BusinessCardCanvas,
    signaturePatch?: { signatureText: string; autoAppendSignature: boolean },
  ) => Promise<void>;
  onClose?: () => void;
}

export interface BusinessCardStudioDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  targetType: 'enterprise' | 'bot';
  initialCanvas?: BusinessCardCanvas;
  seedInfo: BusinessCardStudioPanelProps['seedInfo'];
  canSave?: boolean;
  readOnlyNotice?: string;
  adapter?: DataAdapter;
  isOffline?: boolean;
  theme?: 'light' | 'dark';
  hostTokensInherited?: boolean;
  portalContainer?: HTMLElement | null;
  signatureText?: string;
  autoAppendSignature?: boolean;
  onSaveCanvas: (
    canvas: BusinessCardCanvas,
    signaturePatch?: { signatureText: string; autoAppendSignature: boolean },
  ) => Promise<void>;
}

function isExplicitExternalOrDataLogoUrl(url?: string): boolean {
  if (!url || !url.trim()) return false;
  const trimmed = url.trim();
  return (
    /^https?:\/\//i.test(trimmed) ||
    /^data:image\/(png|jpeg|jpg|webp);base64,[A-Za-z0-9+/=\s]+$/i.test(trimmed)
  );
}

function getLogoMonogram(canvasData: BusinessCardCanvas, fallbackOrg?: string): string {
  const orgText =
    canvasData.elements.find((el) => el.kind === 'org')?.text?.trim() ||
    fallbackOrg?.trim() ||
    '企';
  const cleaned = orgText.replace(/^[\s【\[「『(（]+/, '').trim();
  return Array.from(cleaned)[0] || '企';
}

/**
 * Renders the 900x540 BusinessCardCanvas at 2x resolution (1080x648) onto an HTML5 Canvas
 * and returns a genuine `data:image/png;base64,...` data URL.
 */
async function renderBusinessCardToPngDataUrl(canvasData: BusinessCardCanvas): Promise<string> {
  const canvas = document.createElement('canvas');
  canvas.width = EXPORT_WIDTH;
  canvas.height = EXPORT_HEIGHT;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('当前浏览器环境不支持 Canvas PNG 导出');
  }
  const scaleX = EXPORT_WIDTH / canvasData.width;
  const scaleY = EXPORT_HEIGHT / canvasData.height;
  ctx.scale(scaleX, scaleY);

  // 1. Background fill / gradient
  if (canvasData.backgroundGradientEnd) {
    const grad = ctx.createLinearGradient(0, 0, canvasData.width, canvasData.height);
    grad.addColorStop(0, canvasData.backgroundColor);
    grad.addColorStop(1, canvasData.backgroundGradientEnd);
    ctx.fillStyle = grad;
  } else {
    ctx.fillStyle = canvasData.backgroundColor;
  }
  ctx.fillRect(0, 0, canvasData.width, canvasData.height);

  // Classic split left panel
  if (canvasData.preset === 'classic_split') {
    ctx.fillStyle = canvasData.accentColor;
    ctx.fillRect(0, 0, 290, canvasData.height);
  }

  // Top accent bar
  ctx.fillStyle = canvasData.accentBarColor || canvasData.accentColor;
  ctx.fillRect(0, 0, canvasData.width, 10);

  // Optional Logo image (only load explicit data: or http(s) URLs; otherwise draw crisp monogram badge)
  const drawMonogramTile = () => {
    const r = Math.min(12, Math.round(canvasData.logoSize * 0.22));
    const x = canvasData.logoX;
    const y = canvasData.logoY;
    const s = canvasData.logoSize;
    ctx.fillStyle = canvasData.accentColor;
    ctx.beginPath();
    ctx.moveTo(x + r, y);
    ctx.lineTo(x + s - r, y);
    ctx.quadraticCurveTo(x + s, y, x + s, y + r);
    ctx.lineTo(x + s, y + s - r);
    ctx.quadraticCurveTo(x + s, y + s, x + s - r, y + s);
    ctx.lineTo(x + r, y + s);
    ctx.quadraticCurveTo(x, y + s, x, y + s - r);
    ctx.lineTo(x, y + r);
    ctx.quadraticCurveTo(x, y, x + r, y);
    ctx.closePath();
    ctx.fill();
    ctx.fillStyle = '#ffffff';
    ctx.font = `700 ${Math.round(s * 0.48)}px "PingFang SC", "Microsoft YaHei", sans-serif`;
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(getLogoMonogram(canvasData), x + s / 2, y + s / 2 + 1);
  };

  if (isExplicitExternalOrDataLogoUrl(canvasData.logoUrl)) {
    try {
      const img = await new Promise<HTMLImageElement>((resolve, reject) => {
        const el = new Image();
        el.crossOrigin = 'anonymous';
        el.onload = () => resolve(el);
        el.onerror = () => reject(new Error('logo load failed'));
        el.src = canvasData.logoUrl!;
      });
      ctx.drawImage(
        img,
        canvasData.logoX,
        canvasData.logoY,
        canvasData.logoSize,
        canvasData.logoSize,
      );
    } catch {
      drawMonogramTile();
    }
  } else {
    drawMonogramTile();
  }

  // Optional QR Code visual block (bottom-right)
  if (canvasData.showQrCode) {
    const qrX = 750;
    const qrY = 340;
    const qrSize = 104;
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(qrX - 6, qrY - 6, qrSize + 12, qrSize + 12);
    ctx.strokeStyle = '#cbd5e1';
    ctx.lineWidth = 2;
    ctx.strokeRect(qrX - 6, qrY - 6, qrSize + 12, qrSize + 12);
    ctx.fillStyle = '#0f172a';
    const cell = 8;
    const seed = canvasData.qrTargetUrl || canvasData.complianceFootnote;
    for (let r = 0; r < 13; r += 1) {
      for (let c = 0; c < 13; c += 1) {
        const isFinder =
          (r < 3 && c < 3) || (r < 3 && c > 9) || (r > 9 && c < 3);
        const hashBit = ((r * 31 + c * 17 + seed.length * 7) % 5) < 2;
        if (isFinder || hashBit) {
          ctx.fillRect(qrX + c * cell, qrY + r * cell, cell - 1, cell - 1);
        }
      }
    }
  }

  // Elements
  for (const el of canvasData.elements) {
    if (!el.visible) continue;
    const weight =
      el.fontWeight === 'bold'
        ? '700'
        : el.fontWeight === 'semibold'
          ? '600'
          : el.fontWeight === 'medium'
            ? '500'
            : '400';
    ctx.font = `${weight} ${el.fontSize}px -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", sans-serif`;
    ctx.fillStyle = el.color;
    ctx.textAlign = el.align;
    ctx.textBaseline = 'top';
    ctx.fillText(el.text, el.x, el.y, 760);
  }

  // Compliance footnote bar at bottom
  ctx.fillStyle =
    canvasData.preset === 'tech_dark' || canvasData.preset === 'brand_gradient'
      ? 'rgba(255,255,255,0.08)'
      : 'rgba(15,23,42,0.05)';
  ctx.fillRect(0, 488, canvasData.width, 52);
  ctx.font = '500 14px -apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", sans-serif';
  ctx.fillStyle =
    canvasData.preset === 'tech_dark' || canvasData.preset === 'brand_gradient'
      ? '#cbd5e1'
      : '#475569';
  ctx.textAlign = 'left';
  ctx.textBaseline = 'middle';
  ctx.fillText(canvasData.complianceFootnote, 56, 514, 790);

  return canvas.toDataURL('image/png');
}

export function BusinessCardStudioPanel({
  active = true,
  targetType,
  initialCanvas,
  seedInfo,
  canSave = true,
  readOnlyNotice,
  adapter: propAdapter,
  isOffline: propIsOffline,
  signatureText: initialSignatureText,
  autoAppendSignature: initialAutoAppendSignature,
  onSaveCanvas,
  onClose,
}: BusinessCardStudioPanelProps) {
  const host = useContext(HostContext);
  const adapter = propAdapter ?? host?.adapter;
  const isOffline = propIsOffline ?? host?.controlPlaneHealth.status === 'offline';

  const [canvasData, setCanvasData] = useState<BusinessCardCanvas>(() =>
    initialCanvas
      ? structuredClone(initialCanvas)
      : buildBusinessCardCanvasPreset('minimal_white', seedInfo),
  );
  const [sigDraft, setSigDraft] = useState(initialSignatureText ?? '');
  const [autoAppendDraft, setAutoAppendDraft] = useState(initialAutoAppendSignature ?? true);
  const showSignatureEditor = initialSignatureText !== undefined;
  const [selectedElId, setSelectedElId] = useState<string>('el_name');
  const [snapToGrid, setSnapToGrid] = useState(true);
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiEngineSource, setAiEngineSource] = useState<AiEngineSource | null>(null);
  const [candidates, setCandidates] = useState<BusinessCardCandidate[]>([]);
  const [pngPreviewUrl, setPngPreviewUrl] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const stageRef = useRef<HTMLDivElement | null>(null);
  const dragStateRef = useRef<{
    elId: string;
    startClientX: number;
    startClientY: number;
    origX: number;
    origY: number;
  } | null>(null);

  useEffect(() => {
    if (!active) return;
    const base = initialCanvas
      ? structuredClone(initialCanvas)
      : buildBusinessCardCanvasPreset('minimal_white', seedInfo);
    setCanvasData(base);
    setSelectedElId(base.elements[0]?.id || 'el_name');
    setPngPreviewUrl(null);
    setError(null);
    if (initialSignatureText !== undefined) {
      setSigDraft(initialSignatureText);
    }
    if (initialAutoAppendSignature !== undefined) {
      setAutoAppendDraft(initialAutoAppendSignature);
    }
  }, [active, initialCanvas, seedInfo.displayName, seedInfo.orgName, initialSignatureText, initialAutoAppendSignature]);

  const selectedElement = useMemo(
    () => canvasData.elements.find((e) => e.id === selectedElId) ?? canvasData.elements[0] ?? null,
    [canvasData.elements, selectedElId],
  );

  const updateSelectedElement = (patch: Partial<BusinessCardElement>) => {
    if (!selectedElement) return;
    setCanvasData((prev) => ({
      ...prev,
      elements: prev.elements.map((el) =>
        el.id === selectedElement.id ? { ...el, ...patch } : el,
      ),
    }));
  };

  const handlePresetSwitch = (preset: BusinessCardPreset) => {
    const next = buildBusinessCardCanvasPreset(preset, {
      ...seedInfo,
      logoUrl: canvasData.logoUrl,
    });
    setCanvasData(next);
    setSelectedElId(next.elements[0]?.id || 'el_name');
    setPngPreviewUrl(null);
  };

  const handleAiGenerateCards = async () => {
    if (isOffline || aiLoading || !adapter) return;
    if (!aiPrompt.trim()) {
      setError('请先用一句话描述希望生成的名片风格或行业气质');
      return;
    }
    setError(null);
    setAiLoading(true);
    try {
      const res = await adapter.generateBusinessCardsWithAi({
        prompt: aiPrompt.trim(),
        targetType,
        orgName: seedInfo.orgName,
        displayName: seedInfo.displayName,
        roleTitle: seedInfo.roleTitle,
        mailbox: seedInfo.mailbox,
        verifyPhone: seedInfo.verifyPhone,
        website: seedInfo.website,
        boundarySummary: seedInfo.boundarySummary,
        logoUrl: canvasData.logoUrl,
      });
      setAiEngineSource(res.engineSource);
      setCandidates(res.candidates);
      if (res.candidates[0]) {
        setCanvasData(structuredClone(res.candidates[0].canvas));
        setSelectedElId(res.candidates[0].canvas.elements[0]?.id || 'el_name');
      }
      setPngPreviewUrl(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'AI 生成 3 套真名片失败');
    } finally {
      setAiLoading(false);
    }
  };

  const handleLogoUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!/^image\/(png|jpeg|webp)$/.test(file.type)) {
      setError('Logo 仅支持 PNG、JPEG 或 WebP 格式图片');
      return;
    }
    if (file.size > MAX_LOGO_BYTES) {
      setError('Logo 体积不能超过 512KB');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setCanvasData((prev) => ({ ...prev, logoUrl: reader.result as string }));
      }
    };
    reader.readAsDataURL(file);
  };

  const handlePointerDownElement = (e: PointerEvent<HTMLDivElement>, el: BusinessCardElement) => {
    e.stopPropagation();
    setSelectedElId(el.id);
    dragStateRef.current = {
      elId: el.id,
      startClientX: e.clientX,
      startClientY: e.clientY,
      origX: el.x,
      origY: el.y,
    };
    e.currentTarget.setPointerCapture?.(e.pointerId);
  };

  const handlePointerMoveStage = (e: PointerEvent<HTMLDivElement>) => {
    const drag = dragStateRef.current;
    const stage = stageRef.current;
    if (!drag || !stage) return;
    const rect = stage.getBoundingClientRect();
    if (rect.width <= 0 || rect.height <= 0) return;
    const dx = ((e.clientX - drag.startClientX) / rect.width) * canvasData.width;
    const dy = ((e.clientY - drag.startClientY) / rect.height) * canvasData.height;
    let nextX = Math.max(0, Math.min(canvasData.width - 40, drag.origX + dx));
    let nextY = Math.max(0, Math.min(canvasData.height - 60, drag.origY + dy));
    if (snapToGrid) {
      nextX = Math.round(nextX / 8) * 8;
      nextY = Math.round(nextY / 8) * 8;
    }
    setCanvasData((prev) => ({
      ...prev,
      elements: prev.elements.map((el) =>
        el.id === drag.elId ? { ...el, x: Math.round(nextX), y: Math.round(nextY) } : el,
      ),
    }));
  };

  const handlePointerUpStage = () => {
    dragStateRef.current = null;
  };

  const handleGeneratePng = async (triggerDownload: boolean) => {
    setError(null);
    try {
      const dataUrl = await renderBusinessCardToPngDataUrl(canvasData);
      setPngPreviewUrl(dataUrl);
      if (triggerDownload) {
        const a = document.createElement('a');
        a.href = dataUrl;
        a.download = `${seedInfo.displayName || 'torchlink-card'}-1080x648.png`;
        a.click();
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : '导出高清 PNG 名片失败');
    }
  };

  const handleSave = async () => {
    if (isOffline || saving || !canSave) return;
    setSaving(true);
    setError(null);
    try {
      await onSaveCanvas(
        canvasData,
        showSignatureEditor
          ? { signatureText: sigDraft, autoAppendSignature: autoAppendDraft }
          : undefined,
      );
      onClose?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : '保存默认名片失败');
    } finally {
      setSaving(false);
    }
  };

  const stageBgStyle = canvasData.backgroundGradientEnd
    ? {
        backgroundImage: `linear-gradient(135deg, ${canvasData.backgroundColor}, ${canvasData.backgroundGradientEnd})`,
      }
    : { backgroundColor: canvasData.backgroundColor };

  return (
          <div className="grid grid-cols-1 lg:grid-cols-[380px_1fr] flex-1 min-h-0 overflow-hidden divide-y lg:divide-y-0 lg:divide-x divide-[var(--border)] bg-[var(--background)] text-[var(--foreground)]">
            {/* 左侧：AI 生成 3 套 + 预设 + 图层属性微调 */}
            <div className="p-4 space-y-3.5 overflow-y-auto min-h-0 text-xs bg-[var(--sidebar)]">
              {/* AI 一键生成 3 套真名片（Design System 3.0：无青绿外框、单层输入边界） */}
              <div
                data-testid="card-ai-section"
                className="rounded-xl bg-[var(--dialog)] p-3 space-y-2"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-bold text-[var(--foreground)]">
                    <Sparkles className="w-3.5 h-3.5 text-[var(--primary)] shrink-0" />
                    AI 生成 3 套真名片
                  </span>
                  {aiEngineSource && (
                    <span
                      data-testid="ai-card-engine-source"
                      className="rounded-full bg-[var(--muted)] px-2 py-0.5 text-[10.5px] text-[var(--muted-foreground)]"
                    >
                      {aiEngineSource === 'llm' ? '大模型生成' : '内置设计引擎'}
                    </span>
                  )}
                </div>
                <div className="flex gap-1.5">
                  <input
                    type="text"
                    aria-label="AI 名片风格提示词"
                    value={aiPrompt}
                    onChange={(e) => setAiPrompt(e.target.value)}
                    placeholder="如：高端新能源暗黑科技风格，突出火焰品牌色"
                    className="flex-1 min-w-0 rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={isOffline || aiLoading}
                    onClick={() => void handleAiGenerateCards()}
                    className="whitespace-nowrap shrink-0 rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50"
                  >
                    {aiLoading ? '生成中...' : '生成 3 套'}
                  </button>
                </div>

                {candidates.length > 0 && (
                  <div className="grid grid-cols-3 gap-1.5 pt-1" data-testid="ai-card-candidates">
                    {candidates.map((cand) => (
                      <button
                        key={cand.id}
                        type="button"
                        onClick={() => {
                          setCanvasData(structuredClone(cand.canvas));
                          setSelectedElId(cand.canvas.elements[0]?.id || 'el_name');
                          setPngPreviewUrl(null);
                        }}
                        className="rounded-[10px] border border-[var(--border)] bg-[var(--card)] p-2 text-left hover:border-[var(--ring)]"
                      >
                        <div
                          className="h-8 w-full rounded mb-1 border border-[var(--border)]"
                          style={{
                            background: cand.canvas.backgroundGradientEnd
                              ? `linear-gradient(135deg, ${cand.canvas.backgroundColor}, ${cand.canvas.backgroundGradientEnd})`
                              : cand.canvas.backgroundColor,
                          }}
                        />
                        <div className="font-bold text-[11px] text-[var(--foreground)] truncate">
                          {cand.title}
                        </div>
                        <div className="text-[10px] text-[var(--muted-foreground)] truncate">
                          {cand.styleTag}
                        </div>
                      </button>
                    ))}
                  </div>
                )}
              </div>

              {error && (
                <div
                  role="alert"
                  className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-[var(--destructive-fg)]"
                >
                  {error}
                </div>
              )}

              {/* 风格预设与基础视觉 */}
              <div className="space-y-2">
                <div className="font-bold text-[var(--muted-foreground)]">快速风格预设</div>
                <div className="grid grid-cols-2 gap-1.5">
                  {(
                    [
                      { id: 'minimal_white', label: '极简白瓷' },
                      { id: 'tech_dark', label: '深空科技' },
                      { id: 'brand_gradient', label: '品牌渐变' },
                      { id: 'classic_split', label: '经典双栏' },
                    ] as const
                  ).map((p) => (
                    <button
                      key={p.id}
                      type="button"
                      onClick={() => handlePresetSwitch(p.id)}
                      className={`rounded-[10px] border px-2.5 py-1.5 font-semibold whitespace-nowrap shrink-0 ${
                        canvasData.preset === p.id
                          ? 'bg-[var(--primary)] text-[var(--primary-foreground)] border-[var(--primary)]'
                          : 'bg-[var(--card)] text-[var(--foreground)] border-[var(--input)] hover:bg-[var(--muted)]'
                      }`}
                    >
                      {p.label}
                    </button>
                  ))}
                </div>
                <div className="flex flex-wrap items-center gap-2 pt-1">
                  <label className="inline-flex items-center gap-1 cursor-pointer rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0">
                    <Upload className="w-3 h-3 shrink-0" />
                    上传 Logo
                    <input
                      type="file"
                      accept="image/png,image/jpeg,image/webp"
                      onChange={handleLogoUpload}
                      className="sr-only"
                    />
                  </label>
                  <label className="inline-flex items-center gap-1.5 text-[var(--foreground)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={canvasData.showQrCode}
                      onChange={(e) =>
                        setCanvasData((prev) => ({ ...prev, showQrCode: e.target.checked }))
                      }
                      className="shrink-0"
                    />
                    显示核验二维码
                  </label>
                  <button
                    type="button"
                    onClick={() => setSnapToGrid((v) => !v)}
                    className={`inline-flex items-center gap-1 rounded-[10px] border px-2 py-1 text-[11px] font-medium whitespace-nowrap shrink-0 ${
                      snapToGrid
                        ? 'border-[var(--jade-border)] bg-[var(--jade-bg)] text-[var(--jade-fg)]'
                        : 'border-[var(--input)] bg-[var(--card)] text-[var(--muted-foreground)]'
                    }`}
                  >
                    <Grid className="w-3 h-3 shrink-0" />
                    网格对齐
                  </button>
                  <button
                    type="button"
                    onClick={() => handlePresetSwitch(canvasData.preset)}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    <RotateCcw className="w-3 h-3 shrink-0" />
                    一键重置排版
                  </button>
                </div>
              </div>

              {/* 邮件签名档快速编辑（供独立通信护照单入口闭环使用） */}
              {showSignatureEditor && (
                <div className="rounded-xl bg-[var(--dialog)] p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-[var(--foreground)]">对外邮件签名档</span>
                    <label className="inline-flex items-center gap-1.5 text-[11px] text-[var(--muted-foreground)] cursor-pointer">
                      <input
                        type="checkbox"
                        checked={autoAppendDraft}
                        onChange={(e) => setAutoAppendDraft(e.target.checked)}
                      />
                      发信自动附带
                    </label>
                  </div>
                  <textarea
                    aria-label="对外邮件签名档"
                    rows={4}
                    value={sigDraft}
                    onChange={(e) => setSigDraft(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
              )}

              {/* 选中图层编辑器 */}
              {selectedElement && (
                <div className="rounded-xl bg-[var(--dialog)] p-3 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-[var(--foreground)] truncate">
                      选中图层微调（{ELEMENT_KIND_LABELS[selectedElement.kind]}）
                    </span>
                    <button
                      type="button"
                      onClick={() => updateSelectedElement({ visible: !selectedElement.visible })}
                      className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-0.5 text-[11px] text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                    >
                      {selectedElement.visible ? (
                        <>
                          <Eye className="w-3 h-3 shrink-0" /> 显示中
                        </>
                      ) : (
                        <>
                          <EyeOff className="w-3 h-3 shrink-0" /> 已隐藏
                        </>
                      )}
                    </button>
                  </div>
                  <input
                    type="text"
                    aria-label="图层文本内容"
                    value={selectedElement.text}
                    onChange={(e) => updateSelectedElement({ text: e.target.value })}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                  <div className="grid grid-cols-3 gap-2">
                    <label className="block">
                      <span className="text-[10.5px] text-[var(--muted-foreground)]">字号</span>
                      <input
                        type="number"
                        min={10}
                        max={64}
                        value={selectedElement.fontSize}
                        onChange={(e) =>
                          updateSelectedElement({
                            fontSize: Math.max(10, Math.min(64, Number(e.target.value) || 16)),
                          })
                        }
                        className="w-full rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                      />
                    </label>
                    <label className="block">
                      <span className="text-[10.5px] text-[var(--muted-foreground)]">颜色</span>
                      <input
                        type="color"
                        value={selectedElement.color}
                        onChange={(e) => updateSelectedElement({ color: e.target.value })}
                        className="h-7 w-full rounded-[8px] border border-[var(--input)] bg-[var(--background)]"
                      />
                    </label>
                    <div>
                      <span className="text-[10.5px] text-[var(--muted-foreground)] block">对齐</span>
                      <div className="flex gap-1 mt-0.5">
                        {(['left', 'center', 'right'] as const).map((align) => (
                          <button
                            key={align}
                            type="button"
                            aria-label={ALIGN_LABELS[align]}
                            title={ALIGN_LABELS[align]}
                            onClick={() => updateSelectedElement({ align })}
                            className={`rounded-[8px] border p-1 whitespace-nowrap shrink-0 ${
                              selectedElement.align === align
                                ? 'bg-[var(--primary)] text-[var(--primary-foreground)] border-[var(--primary)]'
                                : 'bg-[var(--background)] text-[var(--muted-foreground)] border-[var(--input)] hover:bg-[var(--muted)]'
                            }`}
                          >
                            {align === 'left' ? (
                              <AlignLeft className="w-3 h-3 shrink-0" />
                            ) : align === 'center' ? (
                              <AlignCenter className="w-3 h-3 shrink-0" />
                            ) : (
                              <AlignRight className="w-3 h-3 shrink-0" />
                            )}
                          </button>
                        ))}
                      </div>
                    </div>
                  </div>
                  <div className="flex items-center justify-between text-[11px] text-[var(--muted-foreground)]">
                    <span className="tabular-nums">
                      坐标：X={Math.round(selectedElement.x)}, Y={Math.round(selectedElement.y)}
                    </span>
                    <div className="flex gap-1 shrink-0">
                      <button
                        type="button"
                        aria-label="向左微调"
                        onClick={() =>
                          updateSelectedElement({ x: Math.max(0, selectedElement.x - 8) })
                        }
                        className="rounded border border-[var(--input)] bg-[var(--background)] px-1.5 py-0.5 hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        ←
                      </button>
                      <button
                        type="button"
                        aria-label="向上微调"
                        onClick={() =>
                          updateSelectedElement({ y: Math.max(0, selectedElement.y - 8) })
                        }
                        className="rounded border border-[var(--input)] bg-[var(--background)] px-1.5 py-0.5 hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        ↑
                      </button>
                      <button
                        type="button"
                        aria-label="向下微调"
                        onClick={() =>
                          updateSelectedElement({ y: Math.min(480, selectedElement.y + 8) })
                        }
                        className="rounded border border-[var(--input)] bg-[var(--background)] px-1.5 py-0.5 hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        ↓
                      </button>
                      <button
                        type="button"
                        aria-label="向右微调"
                        onClick={() =>
                          updateSelectedElement({ x: Math.min(860, selectedElement.x + 8) })
                        }
                        className="rounded border border-[var(--input)] bg-[var(--background)] px-1.5 py-0.5 hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        →
                      </button>
                    </div>
                  </div>
                </div>
              )}
            </div>

            {/* 右侧：90x54mm 类 PPT 可拖拽画布 + 2x 高清 PNG 预览与下载 */}
            <div className="p-5 bg-[var(--muted)] flex flex-col gap-4 overflow-y-auto min-h-0">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-bold text-[var(--foreground)]">
                  实时名片画布（90×54mm · 点击选中元素并可直接拖拽微调位置）
                </span>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => void handleGeneratePng(false)}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    <ImageIcon className="w-3.5 h-3.5 shrink-0" />
                    实时图片预览
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleGeneratePng(true)}
                    className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--jade-border)] bg-[var(--jade-bg)] px-3 py-1.5 font-semibold text-[var(--jade-fg)] hover:opacity-90 whitespace-nowrap shrink-0"
                  >
                    <Download className="w-3.5 h-3.5 shrink-0" />
                    下载高清 PNG 名片（1080×648）
                  </button>
                </div>
              </div>

              {/* 900x540 (5:3) WYSIWYG Interactive Stage */}
              <div className="flex justify-center">
                <div
                  ref={stageRef}
                  data-testid="business-card-stage"
                  onPointerMove={handlePointerMoveStage}
                  onPointerUp={handlePointerUpStage}
                  onPointerLeave={handlePointerUpStage}
                  style={stageBgStyle}
                  className="relative w-full max-w-[600px] aspect-[900/540] rounded-2xl shadow-xl border border-slate-300 overflow-hidden select-none"
                >
                  {canvasData.preset === 'classic_split' && (
                    <div
                      className="absolute inset-y-0 left-0"
                      style={{ width: '32.2%', backgroundColor: canvasData.accentColor }}
                    />
                  )}
                  <div
                    className="absolute top-0 inset-x-0 h-[1.8%]"
                    style={{
                      backgroundColor: canvasData.accentBarColor || canvasData.accentColor,
                    }}
                  />
                  {isExplicitExternalOrDataLogoUrl(canvasData.logoUrl) ? (
                    <img
                      src={canvasData.logoUrl}
                      alt="品牌 Logo"
                      draggable={false}
                      style={{
                        left: `${(canvasData.logoX / canvasData.width) * 100}%`,
                        top: `${(canvasData.logoY / canvasData.height) * 100}%`,
                        width: `${(canvasData.logoSize / canvasData.width) * 100}%`,
                        height: `${(canvasData.logoSize / canvasData.height) * 100}%`,
                      }}
                      className="absolute object-contain rounded-lg pointer-events-none"
                    />
                  ) : (
                    <div
                      aria-hidden="true"
                      style={{
                        left: `${(canvasData.logoX / canvasData.width) * 100}%`,
                        top: `${(canvasData.logoY / canvasData.height) * 100}%`,
                        width: `${(canvasData.logoSize / canvasData.width) * 100}%`,
                        height: `${(canvasData.logoSize / canvasData.height) * 100}%`,
                        backgroundColor: canvasData.accentColor,
                        color: '#ffffff',
                      }}
                      className="absolute rounded-lg flex items-center justify-center font-bold text-sm shadow-sm pointer-events-none select-none"
                    >
                      {getLogoMonogram(canvasData, seedInfo.orgName)}
                    </div>
                  )}

                  {canvasData.elements
                    .filter((el) => el.visible)
                    .map((el) => {
                      const isSelected = el.id === selectedElement?.id;
                      return (
                        <div
                          key={el.id}
                          role="button"
                          tabIndex={0}
                          onPointerDown={(e) => handlePointerDownElement(e, el)}
                          onClick={(e) => {
                            e.stopPropagation();
                            setSelectedElId(el.id);
                          }}
                          style={{
                            left: `${(el.x / canvasData.width) * 100}%`,
                            top: `${(el.y / canvasData.height) * 100}%`,
                            color: el.color,
                            fontSize: `${Math.max(10, Math.round(el.fontSize * 0.66))}px`,
                            fontWeight:
                              el.fontWeight === 'bold'
                                ? 700
                                : el.fontWeight === 'semibold'
                                  ? 600
                                  : el.fontWeight === 'medium'
                                    ? 500
                                    : 400,
                            textAlign: el.align,
                          }}
                          className={`absolute max-w-[78%] cursor-move rounded px-1 py-0.5 leading-snug transition ${
                            isSelected ? 'ring-2 ring-orange-400 bg-orange-400/10' : 'hover:ring-1 hover:ring-blue-300'
                          }`}
                        >
                          {el.text}
                        </div>
                      );
                    })}

                  {canvasData.showQrCode && (
                    <div className="absolute right-[4%] bottom-[11%] flex flex-col items-end gap-1 pointer-events-none">
                      <div
                        aria-label="名片核验二维码"
                        className="w-[72px] aspect-square rounded-lg bg-white p-1 border border-slate-200 shadow-sm grid grid-cols-4 gap-0.5"
                      >
                        {Array.from({ length: 16 }).map((_, idx) => (
                          <span
                            key={idx}
                            className={
                              idx % 3 === 0 || idx === 1 || idx === 4 || idx === 14
                                ? 'bg-slate-900 rounded-[1px]'
                                : 'bg-slate-100 rounded-[1px]'
                            }
                          />
                        ))}
                      </div>
                      <span
                        className={`text-[9px] px-1.5 py-0.5 rounded ${
                          canvasData.preset === 'tech_dark' || canvasData.preset === 'brand_gradient'
                            ? 'bg-slate-900/60 text-slate-200'
                            : 'bg-white/90 text-slate-600 border border-slate-200/80'
                        }`}
                      >
                        名片二维码预览位 · 指向企业公开自述页
                      </span>
                    </div>
                  )}

                  {/* 底部合规小字 */}
                  <div
                    className={`absolute bottom-0 inset-x-0 px-6 py-2 text-[10px] truncate ${
                      canvasData.preset === 'tech_dark' || canvasData.preset === 'brand_gradient'
                        ? 'bg-white/10 text-slate-200'
                        : 'bg-slate-900/5 text-slate-600'
                    }`}
                  >
                    {canvasData.complianceFootnote}
                  </div>
                </div>
              </div>

              {pngPreviewUrl && (
                <div className="rounded-[14px] border border-[var(--success-border)] bg-[var(--card)] p-3 space-y-2">
                  <div className="flex items-center justify-between text-xs gap-2">
                    <span className="font-bold text-[var(--success-fg)]">
                      已生成 2x 高清 PNG 图片预览（1080×648）
                    </span>
                    <a
                      href={pngPreviewUrl}
                      download={`${seedInfo.displayName || 'torchlink-card'}-1080x648.png`}
                      className="font-semibold text-[var(--link)] hover:underline whitespace-nowrap shrink-0"
                    >
                      保存图片到本地
                    </a>
                  </div>
                  <img
                    src={pngPreviewUrl}
                    alt="高清 PNG 名片预览"
                    data-testid="business-card-png-preview"
                    className="w-full max-w-[420px] mx-auto rounded-[10px] border border-[var(--border)] shadow-sm"
                  />
                </div>
              )}

              <div className="mt-auto flex flex-wrap items-center justify-between gap-2 pt-3 border-t border-[var(--border)]">
                {!canSave && readOnlyNotice ? (
                  <span className="text-[11px] text-[var(--muted-foreground)]">
                    {readOnlyNotice}
                  </span>
                ) : (
                  <span />
                )}
                <div className="flex items-center gap-2 shrink-0">
                  {onClose && (
                    <button
                      type="button"
                      onClick={onClose}
                      className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-4 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                    >
                      关闭
                    </button>
                  )}
                  {canSave && (
                    <button
                      type="button"
                      disabled={isOffline || saving}
                      onClick={() => void handleSave()}
                      className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      {saving ? '保存中...' : '保存为默认名片'}
                    </button>
                  )}
                </div>
              </div>
            </div>
          </div>
  );
}

export function BusinessCardStudioDialog({
  open,
  onOpenChange,
  targetType,
  initialCanvas,
  seedInfo,
  canSave = true,
  readOnlyNotice,
  adapter,
  isOffline,
  theme,
  hostTokensInherited: propHostTokensInherited,
  portalContainer,
  signatureText,
  autoAppendSignature,
  onSaveCanvas,
}: BusinessCardStudioDialogProps) {
  const host = useContext(HostContext);
  const resolvedTheme =
    theme ??
    host?.resolvedTheme ??
    (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark'
      ? 'dark'
      : 'light');
  const effectiveHostTokensInherited =
    propHostTokensInherited ?? host?.hostTokensInherited ?? false;
  const effectivePortalContainer = portalContainer ?? undefined;

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal container={effectivePortalContainer}>
        <div
          className="torchlink-mount-root"
          data-torchling-theme="v3"
          data-theme={resolvedTheme}
          data-host-tokens={effectiveHostTokensInherited ? 'inherited' : 'fallback'}
        >
          <Dialog.Overlay
            className="fixed inset-0 z-[100] bg-[var(--overlay)] backdrop-blur-[1px]"
            style={{ position: 'fixed', inset: 0, zIndex: 100 }}
          />
          <div
            data-testid="torchlink-dialog-stage"
            className="fixed inset-0 z-[110] flex items-center justify-center p-4 pointer-events-none"
            style={{
              position: 'fixed',
              inset: 0,
              zIndex: 110,
              display: 'flex',
              alignItems: 'center',
              justifyContent: 'center',
              padding: '16px',
              pointerEvents: 'none',
            }}
          >
            <Dialog.Content
              aria-describedby={undefined}
              className="relative pointer-events-auto w-[96vw] max-w-6xl max-h-[90vh] flex flex-col rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl overflow-hidden"
              style={{ position: 'relative', pointerEvents: 'auto' }}
            >
            <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3.5 shrink-0">
              <Dialog.Title className="text-sm font-bold text-[var(--foreground)]">
                {targetType === 'enterprise'
                  ? '企业真名片视觉工作室（90×54mm · AI 生成 + 画布微调）'
                  : 'Bot 电子真名片视觉工作室（90×54mm · AI 生成 + 画布微调）'}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭名片工作室"
                  className="rounded-lg p-1.5 text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>

            <BusinessCardStudioPanel
              active={open}
              targetType={targetType}
              initialCanvas={initialCanvas}
              seedInfo={seedInfo}
              canSave={canSave}
              readOnlyNotice={readOnlyNotice}
              adapter={adapter}
              isOffline={isOffline}
              signatureText={signatureText}
              autoAppendSignature={autoAppendSignature}
              onSaveCanvas={onSaveCanvas}
              onClose={() => onOpenChange(false)}
            />
            </Dialog.Content>
          </div>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
