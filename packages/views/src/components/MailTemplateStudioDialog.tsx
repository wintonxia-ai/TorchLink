import { useCallback, useEffect, useMemo, useState, type ChangeEvent } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  compileVisualMailTemplateToHtml,
  compileVisualMailTemplateToText,
  createVisualPresetById,
  useHost,
  type AiEngineSource,
  type MailTemplate,
  type MailTemplateCategory,
  type VisualMailBlock,
  type VisualMailTemplateDesign,
  type VisualMailTemplatePreset,
} from '@torchlink/core-sdk';
import {
  ArrowDown,
  ArrowUp,
  Eye,
  EyeOff,
  FileText,
  Monitor,
  Moon,
  Plus,
  Smartphone,
  Sparkles,
  Sun,
  Trash2,
  Upload,
  X,
} from 'lucide-react';

const TEMPLATE_CATEGORY_LABELS: Record<MailTemplateCategory, string> = {
  rfq: '首轮询价',
  clarification: '技术澄清',
  reschedule: '会议改期',
  handover: '换岗交接',
  compliance_decline: '合规婉拒',
  general: '通用模板',
};

const BLOCK_TYPE_LABELS: Record<VisualMailBlock['type'], string> = {
  headline: '大标题',
  callout: '高亮提示块',
  kv_table: '键值明细表',
  paragraph: '正文段落',
  numbered_section: '编号清单',
  cta_button: '行动按钮',
  bot_card_footer: '底部名片签',
};

const MAX_LOGO_BYTES = 512 * 1024;

function looksLikeRawTenantId(value?: string | null): boolean {
  const trimmed = value?.trim();
  if (!trimmed) return true;
  return /^[a-z0-9][a-z0-9._:-]{1,63}$/i.test(trimmed) && /[-_:]/.test(trimmed);
}

function normalizeDisplayOrgName(value?: string | null): string | null {
  const trimmed = value?.trim();
  if (!trimmed || trimmed === '未命名企业' || trimmed === '企业主体') return null;
  return trimmed;
}

export interface MailTemplateStudioDialogProps {
  open: boolean;
  onOpenChange: (open: boolean) => void;
  onSaved?: (msg: string) => void;
  theme?: 'light' | 'dark';
  hostTokensInherited?: boolean;
}

function createNewBlock(type: VisualMailBlock['type']): VisualMailBlock {
  const id = `blk_${type}_${Date.now().toString(36)}_${Math.random().toString(36).slice(2, 5)}`;
  switch (type) {
    case 'headline':
      return { id, type: 'headline', visible: true, text: '新增标题区块', subtitle: '副标题说明' };
    case 'callout':
      return {
        id,
        type: 'callout',
        visible: true,
        label: '重点提示',
        text: '请重点关注本次商务条款与交付节点。',
        tone: 'accent',
      };
    case 'kv_table':
      return {
        id,
        type: 'kv_table',
        visible: true,
        title: '核心参数明细',
        rows: [
          { key: '项目名称', value: '储能变流器采购寻源' },
          { key: '截止时间', value: '本周四 17:00 (GMT+8)' },
        ],
      };
    case 'paragraph':
      return { id, type: 'paragraph', visible: true, text: '请在此输入正式正文说明内容。' };
    case 'numbered_section':
      return {
        id,
        type: 'numbered_section',
        visible: true,
        title: '确认事项清单',
        items: ['确认含税报价与质保条款', '补充关键元器件清单与测试报告'],
      };
    case 'cta_button':
      return {
        id,
        type: 'cta_button',
        visible: true,
        label: '查看企业公开名片',
        url: 'https://www.company.example',
      };
    case 'bot_card_footer':
      return {
        id,
        type: 'bot_card_footer',
        visible: true,
        botName: '采购助手 Bot',
        botRole: '设备采购寻源协同',
        mailbox: 'rfq-01@company.example',
        verifyPhone: '021-0000-0000',
        disclaimer: '企业自述，未经第三方机构核验。',
      };
  }
}

export function MailTemplateStudioDialog({
  open,
  onOpenChange,
  onSaved,
  theme,
  hostTokensInherited: propHostTokensInherited,
}: MailTemplateStudioDialogProps) {
  const {
    adapter,
    session,
    controlPlaneHealth,
    hostMode,
    resolvedTheme: hostTheme,
    hostTokensInherited: ctxHostTokensInherited,
  } = useHost();
  const effectiveTheme =
    theme ??
    hostTheme ??
    (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark'
      ? 'dark'
      : 'light');
  const effectiveHostTokensInherited = propHostTokensInherited ?? ctxHostTokensInherited ?? false;
  const isOffline = controlPlaneHealth.status === 'offline';

  const [enterpriseOrgName, setEnterpriseOrgName] = useState<string | null>(null);
  const [templates, setTemplates] = useState<MailTemplate[]>([]);
  const [editingTemplateId, setEditingTemplateId] = useState<string | null>(null);
  const [tplName, setTplName] = useState('');
  const [tplCategory, setTplCategory] = useState<MailTemplateCategory>('rfq');
  const [tplSubject, setTplSubject] = useState('');
  const [tplBody, setTplBody] = useState('');
  const [tplAppendSig, setTplAppendSig] = useState(true);
  const [visualDesign, setVisualDesign] = useState<VisualMailTemplateDesign | null>(null);
  const [tplError, setTplError] = useState<string | null>(null);

  // AI one-click generation state
  const [aiPrompt, setAiPrompt] = useState('');
  const [aiLoading, setAiLoading] = useState(false);
  const [aiEngineSource, setAiEngineSource] = useState<AiEngineSource | null>(null);

  // Preview viewport & theme toggle
  const [previewViewport, setPreviewViewport] = useState<'desktop' | 'mobile'>('desktop');
  const [previewThemeOverride, setPreviewThemeOverride] = useState<'design' | 'light' | 'dark'>(
    'design',
  );
  const [addBlockType, setAddBlockType] = useState<VisualMailBlock['type']>('paragraph');

  const resolvedBrandOrgName = useMemo(() => {
    const profileOrg = normalizeDisplayOrgName(enterpriseOrgName);
    const sessionOrg = normalizeDisplayOrgName(session.orgName);
    if (profileOrg && (looksLikeRawTenantId(sessionOrg) || !sessionOrg)) {
      return profileOrg;
    }
    if (profileOrg) {
      return profileOrg;
    }
    if (sessionOrg && !looksLikeRawTenantId(sessionOrg)) {
      return sessionOrg;
    }
    return hostMode === 'torchling-embedded' ? '企业邮箱' : 'TorchLink 炬联';
  }, [enterpriseOrgName, session.orgName, hostMode]);

  const loadTemplates = useCallback(async () => {
    try {
      const list = await adapter.listMailTemplates();
      setTemplates(list);
    } catch {
      setTemplates([]);
    }
  }, [adapter]);

  useEffect(() => {
    if (open) {
      let active = true;
      setTplError(null);
      setAiEngineSource(null);
      void loadTemplates();
      void adapter
        .getEnterpriseProfile()
        .then((profile) => {
          if (active) {
            setEnterpriseOrgName(normalizeDisplayOrgName(profile?.orgName));
          }
        })
        .catch(() => {
          // Ignore when enterprise profile endpoint is unavailable
        });
      return () => {
        active = false;
      };
    }
  }, [open, loadTemplates, adapter]);

  const handleResetTemplateForm = () => {
    setEditingTemplateId(null);
    setTplName('');
    setTplCategory('rfq');
    setTplSubject('');
    setTplBody('');
    setTplAppendSig(true);
    setVisualDesign(null);
    setAiEngineSource(null);
    setTplError(null);
  };

  const handleSelectTemplateForEdit = (tpl: MailTemplate) => {
    setEditingTemplateId(tpl.id);
    setTplName(tpl.name);
    setTplCategory(tpl.category);
    setTplSubject(tpl.subjectTemplate);
    setTplBody(tpl.bodyTemplate);
    setTplAppendSig(tpl.appendBotSignature);
    setVisualDesign(tpl.visualDesign ? structuredClone(tpl.visualDesign) : null);
    setPreviewThemeOverride('design');
    setTplError(null);
  };

  const handleApplyPreset = (preset: VisualMailTemplatePreset) => {
    const next = createVisualPresetById(preset, resolvedBrandOrgName);
    setVisualDesign(next);
    setPreviewThemeOverride('design');
    if (!tplName.trim()) {
      setTplName(
        preset === 'radar_dark'
          ? '品牌雷达通知卡'
          : preset === 'official_letter'
            ? '官方正式通知函'
            : '商务询价专用信纸',
      );
    }
    if (!tplSubject.trim()) {
      setTplSubject(
        preset === 'radar_dark'
          ? '【业务雷达】项目核心进展与指标速报'
          : preset === 'official_letter'
            ? '【正式通知】项目技术澄清与会议时间安排'
            : '【询价】设备技术参数与含税报价邀请',
      );
    }
    setTplBody(compileVisualMailTemplateToText(next));
  };

  const handleAiGenerate = async () => {
    if (isOffline || aiLoading) return;
    if (!aiPrompt.trim()) {
      setTplError('请先用一句话描述您希望生成的邮件版式风格或业务用途');
      return;
    }
    setTplError(null);
    setAiLoading(true);
    try {
      const res = await adapter.generateMailTemplateWithAi({
        prompt: aiPrompt.trim(),
        category: tplCategory,
        brandTitle: resolvedBrandOrgName,
      });
      setAiEngineSource(res.engineSource);
      setTplName(res.name);
      setTplCategory(res.category);
      setTplSubject(res.subjectTemplate);
      setTplBody(res.bodyTemplate);
      setVisualDesign(res.visualDesign);
      setPreviewThemeOverride('design');
    } catch (err) {
      setTplError(err instanceof Error ? err.message : 'AI 生成版式失败，请重试');
    } finally {
      setAiLoading(false);
    }
  };

  const handleLogoUpload = (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    if (!/^image\/(png|jpeg|webp)$/.test(file.type)) {
      setTplError('Logo 仅支持 PNG、JPEG 或 WebP 格式图片');
      return;
    }
    if (file.size > MAX_LOGO_BYTES) {
      setTplError('Logo 图片超过 512KB 上限，请压缩后再上传');
      return;
    }
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result === 'string') {
        setVisualDesign((prev) =>
          prev
            ? { ...prev, logoUrl: reader.result as string }
            : { ...createVisualPresetById('business_rfq', resolvedBrandOrgName), logoUrl: reader.result as string },
        );
      }
    };
    reader.readAsDataURL(file);
  };

  const updateBlock = (index: number, updater: (blk: VisualMailBlock) => VisualMailBlock) => {
    setVisualDesign((prev) => {
      if (!prev) return prev;
      const blocks = prev.blocks.map((b, i) => (i === index ? updater(b) : b));
      const next = { ...prev, blocks };
      setTplBody(compileVisualMailTemplateToText(next));
      return next;
    });
  };

  const moveBlock = (index: number, delta: -1 | 1) => {
    setVisualDesign((prev) => {
      if (!prev) return prev;
      const target = index + delta;
      if (target < 0 || target >= prev.blocks.length) return prev;
      const blocks = [...prev.blocks];
      const [moved] = blocks.splice(index, 1);
      blocks.splice(target, 0, moved);
      const next = { ...prev, blocks };
      setTplBody(compileVisualMailTemplateToText(next));
      return next;
    });
  };

  const removeBlock = (index: number) => {
    setVisualDesign((prev) => {
      if (!prev || prev.blocks.length <= 1) return prev;
      const blocks = prev.blocks.filter((_, i) => i !== index);
      const next = { ...prev, blocks };
      setTplBody(compileVisualMailTemplateToText(next));
      return next;
    });
  };

  const handleAddBlock = () => {
    setVisualDesign((prev) => {
      const base = prev ?? createVisualPresetById('business_rfq', resolvedBrandOrgName);
      const next: VisualMailTemplateDesign = {
        ...base,
        blocks: [...base.blocks, createNewBlock(addBlockType)],
      };
      setTplBody(compileVisualMailTemplateToText(next));
      return next;
    });
  };

  const previewHtml = useMemo(() => {
    const activeDesign =
      visualDesign ?? createVisualPresetById('business_rfq', resolvedBrandOrgName);
    const resolvedTheme =
      previewThemeOverride === 'design' ? activeDesign.themeMode : previewThemeOverride;
    try {
      return compileVisualMailTemplateToHtml({
        ...activeDesign,
        themeMode: resolvedTheme,
      });
    } catch {
      return '';
    }
  }, [visualDesign, previewThemeOverride, resolvedBrandOrgName]);

  const handleSaveTemplate = async () => {
    if (isOffline) return;
    setTplError(null);
    try {
      await adapter.saveMailTemplate({
        id: editingTemplateId ?? undefined,
        name: tplName,
        category: tplCategory,
        subjectTemplate: tplSubject,
        bodyTemplate: tplBody,
        appendBotSignature: tplAppendSig,
        visualDesign: visualDesign ?? undefined,
      });
      await loadTemplates();
      handleResetTemplateForm();
      onSaved?.('邮件模板已保存，可在写信窗口一键套用并预览视觉信纸效果。');
    } catch (err) {
      setTplError(err instanceof Error ? err.message : '保存邮件模板失败');
    }
  };

  const handleDeleteTemplate = async (templateId: string) => {
    if (isOffline) return;
    setTplError(null);
    try {
      await adapter.deleteMailTemplate(templateId);
      if (editingTemplateId === templateId) {
        handleResetTemplateForm();
      }
      await loadTemplates();
    } catch (err) {
      setTplError(err instanceof Error ? err.message : '删除邮件模板失败');
    }
  };

  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <div
          className="torchlink-mount-root"
          data-torchling-theme="v3"
          data-theme={effectiveTheme}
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
            <Dialog.Title className="inline-flex items-center gap-2 text-sm font-bold text-[var(--foreground)]">
              <FileText className="w-4 h-4 text-[var(--primary)] shrink-0" />
              品牌化 HTML 邮件模板工作室
            </Dialog.Title>
            <Dialog.Close asChild>
              <button
                type="button"
                aria-label="关闭邮件模板管理"
                className="rounded-lg p-1.5 text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
              >
                <X className="w-4 h-4 shrink-0" />
              </button>
            </Dialog.Close>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-[220px_1fr_420px] flex-1 min-h-0 overflow-hidden divide-y lg:divide-y-0 lg:divide-x divide-[var(--border)]">
            {/* 左列：模板库列表 */}
            <div className="p-3.5 space-y-2.5 bg-[var(--sidebar)] overflow-y-auto min-h-0">
              <button
                type="button"
                onClick={handleResetTemplateForm}
                className="flex w-full items-center justify-center gap-1.5 rounded-[10px] bg-[var(--primary)] px-3 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
              >
                <Plus className="w-3.5 h-3.5 shrink-0" />
                新建模板
              </button>
              <div className="space-y-1.5">
                {templates.length === 0 ? (
                  <div className="py-6 text-center text-xs text-[var(--faint-foreground)]">
                    暂无邮件模板
                  </div>
                ) : (
                  templates.map((tpl) => (
                    <div
                      key={tpl.id}
                      className={`rounded-[10px] border p-2.5 text-xs ${
                        editingTemplateId === tpl.id
                          ? 'border-[var(--primary-border)] bg-[var(--sidebar-accent)]'
                          : 'border-[var(--border)] bg-[var(--card)] hover:bg-[var(--muted)]'
                      }`}
                    >
                      <div className="flex items-start justify-between gap-2">
                        <button
                          type="button"
                          onClick={() => handleSelectTemplateForEdit(tpl)}
                          className="flex-1 min-w-0 text-left"
                        >
                          <div className="font-bold text-[var(--foreground)] truncate">{tpl.name}</div>
                          <div className="text-[11px] text-[var(--muted-foreground)] truncate mt-0.5">
                            {tpl.subjectTemplate}
                          </div>
                        </button>
                        <button
                          type="button"
                          aria-label={`删除模板 ${tpl.name}`}
                          disabled={isOffline}
                          onClick={() => void handleDeleteTemplate(tpl.id)}
                          className="rounded p-1 text-[var(--faint-foreground)] hover:bg-[var(--destructive-bg)] hover:text-[var(--destructive)] disabled:opacity-50 whitespace-nowrap shrink-0"
                        >
                          <Trash2 className="w-3.5 h-3.5 shrink-0" />
                        </button>
                      </div>
                      <div className="mt-1.5 flex flex-wrap items-center gap-1">
                        <span className="rounded-full bg-[var(--muted)] px-2 py-0.5 text-[10px] font-medium text-[var(--muted-foreground)]">
                          {TEMPLATE_CATEGORY_LABELS[tpl.category]}
                        </span>
                        {tpl.visualDesign && (
                          <span className="rounded-full bg-[var(--gold-bg)] border border-[var(--gold-border)] px-2 py-0.5 text-[10px] font-medium text-[var(--gold-fg)]">
                            品牌视觉信纸
                          </span>
                        )}
                      </div>
                    </div>
                  ))
                )}
              </div>
            </div>

            {/* 中列：AI 一键生成 + 3 套预设 + 积木块编辑与基础字段 */}
            <div className="p-4 space-y-3.5 overflow-y-auto min-h-0 text-xs bg-[var(--dialog)]">
              {/* AI 一键生成版式（Design System 3.0：无外框中性层次 + 暖琥珀点缀，单层输入边界） */}
              <div
                data-testid="template-ai-section"
                className="rounded-xl bg-[var(--muted)] p-3.5 space-y-2.5"
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-bold text-[var(--foreground)]">
                    <Sparkles className="w-3.5 h-3.5 text-[var(--primary)] shrink-0" />
                    AI 一键生成版式
                  </span>
                  {aiEngineSource && (
                    <span
                      data-testid="ai-template-engine-source"
                      className="rounded-full bg-[var(--dialog)] px-2 py-0.5 text-[10.5px] font-medium text-[var(--muted-foreground)]"
                    >
                      引擎：{aiEngineSource === 'llm' ? '大模型设计引擎' : '内置语义设计引擎'}
                    </span>
                  )}
                </div>
                <div className="flex gap-2">
                  <input
                    type="text"
                    aria-label="AI 邮件版式提示词"
                    value={aiPrompt}
                    onChange={(e) => setAiPrompt(e.target.value)}
                    placeholder="一句话描述需求，如：深色雷达风格光伏储能寻源周报，橙蓝配色"
                    className="flex-1 min-w-0 rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                  <button
                    type="button"
                    disabled={isOffline || aiLoading}
                    onClick={() => void handleAiGenerate()}
                    className="whitespace-nowrap shrink-0 inline-flex items-center gap-1 rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50"
                  >
                    <Sparkles className="w-3.5 h-3.5 shrink-0" />
                    {aiLoading ? '生成中...' : 'AI 一键生成版式'}
                  </button>
                </div>
              </div>

              {/* 3 套高颜值预设一键切换 */}
              <div className="flex flex-wrap items-center gap-1.5">
                <span className="font-semibold text-[var(--muted-foreground)] mr-1">视觉预设：</span>
                {(
                  [
                    { id: 'radar_dark', label: '品牌雷达通知卡' },
                    { id: 'official_letter', label: '官方正式通知函' },
                    { id: 'business_rfq', label: '商务询价 / 交接信纸' },
                  ] as const
                ).map((p) => (
                  <button
                    key={p.id}
                    type="button"
                    onClick={() => handleApplyPreset(p.id)}
                    className={`rounded-full px-2.5 py-1 text-[11px] font-semibold border whitespace-nowrap shrink-0 ${
                      visualDesign?.preset === p.id
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)] border-[var(--primary)]'
                        : 'bg-[var(--card)] text-[var(--foreground)] border-[var(--input)] hover:bg-[var(--muted)]'
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>

              {tplError && (
                <div
                  role="alert"
                  className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-[var(--destructive-fg)]"
                >
                  {tplError}
                </div>
              )}

              {/* 基础元数据 */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                <div>
                  <label
                    htmlFor="tpl-name"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    模板名称
                  </label>
                  <input
                    id="tpl-name"
                    type="text"
                    value={tplName}
                    onChange={(e) => setTplName(e.target.value)}
                    placeholder="例如：首轮询价函"
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="tpl-category"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    模板分类
                  </label>
                  <select
                    id="tpl-category"
                    value={tplCategory}
                    onChange={(e) => setTplCategory(e.target.value as MailTemplateCategory)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  >
                    {Object.entries(TEMPLATE_CATEGORY_LABELS).map(([k, label]) => (
                      <option key={k} value={k}>
                        {label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div>
                <label
                  htmlFor="tpl-subject"
                  className="block font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  主题模板
                </label>
                <input
                  id="tpl-subject"
                  type="text"
                  value={tplSubject}
                  onChange={(e) => setTplSubject(e.target.value)}
                  placeholder="输入默认邮件主题"
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                />
              </div>

              <div>
                <div className="flex items-center justify-between mb-1">
                  <label htmlFor="tpl-body" className="font-semibold text-[var(--muted-foreground)]">
                    正文模板
                  </label>
                  <span className="text-[11px] text-[var(--faint-foreground)]">
                    纯文本回退与写信正文
                  </span>
                </div>
                <textarea
                  id="tpl-body"
                  rows={4}
                  value={tplBody}
                  onChange={(e) => setTplBody(e.target.value)}
                  placeholder="输入标准邮件正文..."
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] leading-relaxed focus:border-[var(--ring)] focus:outline-none"
                />
              </div>

              {/* 视觉外观与安全积木编辑（无多层嵌套边框） */}
              {visualDesign && (
                <div className="rounded-xl bg-[var(--muted)] p-3 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <span className="font-bold text-[var(--foreground)]">
                      视觉信纸配置（安全白名单积木）
                    </span>
                    <div className="flex items-center gap-2">
                      <label className="inline-flex items-center gap-1 cursor-pointer rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0">
                        <Upload className="w-3 h-3 shrink-0" />
                        上传 Logo
                        <input
                          type="file"
                          accept="image/png,image/jpeg,image/webp"
                          onChange={handleLogoUpload}
                          className="sr-only"
                        />
                      </label>
                      <button
                        type="button"
                        onClick={() =>
                          setVisualDesign((prev) =>
                            prev
                              ? { ...prev, themeMode: prev.themeMode === 'dark' ? 'light' : 'dark' }
                              : prev,
                          )
                        }
                        className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        {visualDesign.themeMode === 'dark' ? '切为浅色底' : '切为深色底'}
                      </button>
                    </div>
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                    <input
                      type="text"
                      aria-label="信纸品牌抬头"
                      value={visualDesign.brandTitle}
                      onChange={(e) =>
                        setVisualDesign((prev) =>
                          prev ? { ...prev, brandTitle: e.target.value } : prev,
                        )
                      }
                      placeholder="品牌抬头"
                      className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                    />
                    <label className="flex items-center gap-1.5 rounded-[10px] border border-[var(--border)] bg-[var(--card)] px-2 py-1">
                      <span className="text-[11px] text-[var(--muted-foreground)]">主色</span>
                      <input
                        type="color"
                        value={visualDesign.primaryColor}
                        onChange={(e) =>
                          setVisualDesign((prev) =>
                            prev ? { ...prev, primaryColor: e.target.value } : prev,
                          )
                        }
                        className="h-5 w-7 cursor-pointer border-0 bg-transparent"
                      />
                    </label>
                    <label className="flex items-center gap-1.5 rounded-[10px] border border-[var(--border)] bg-[var(--card)] px-2 py-1">
                      <span className="text-[11px] text-[var(--muted-foreground)]">强调色</span>
                      <input
                        type="color"
                        value={visualDesign.accentColor}
                        onChange={(e) =>
                          setVisualDesign((prev) =>
                            prev ? { ...prev, accentColor: e.target.value } : prev,
                          )
                        }
                        className="h-5 w-7 cursor-pointer border-0 bg-transparent"
                      />
                    </label>
                  </div>

                  {/* 积木列表 */}
                  <div className="space-y-2">
                    {visualDesign.blocks.map((blk, idx) => (
                      <div
                        key={blk.id}
                        className="rounded-[10px] bg-[var(--dialog)] p-2.5 space-y-1.5"
                      >
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-semibold text-[var(--foreground)]">
                            {idx + 1}. {BLOCK_TYPE_LABELS[blk.type]}
                          </span>
                          <div className="flex items-center gap-1 shrink-0">
                            <button
                              type="button"
                              aria-label="上移积木"
                              disabled={idx === 0}
                              onClick={() => moveBlock(idx, -1)}
                              className="rounded p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] disabled:opacity-30 whitespace-nowrap shrink-0"
                            >
                              <ArrowUp className="w-3 h-3 shrink-0" />
                            </button>
                            <button
                              type="button"
                              aria-label="下移积木"
                              disabled={idx === visualDesign.blocks.length - 1}
                              onClick={() => moveBlock(idx, 1)}
                              className="rounded p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] disabled:opacity-30 whitespace-nowrap shrink-0"
                            >
                              <ArrowDown className="w-3 h-3 shrink-0" />
                            </button>
                            <button
                              type="button"
                              aria-label={blk.visible ? '隐藏积木' : '显示积木'}
                              onClick={() =>
                                updateBlock(idx, (b) => ({ ...b, visible: !b.visible }))
                              }
                              className="rounded p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                            >
                              {blk.visible ? (
                                <Eye className="w-3 h-3 shrink-0" />
                              ) : (
                                <EyeOff className="w-3 h-3 text-[var(--faint-foreground)] shrink-0" />
                              )}
                            </button>
                            <button
                              type="button"
                              aria-label="删除积木"
                              disabled={visualDesign.blocks.length <= 1}
                              onClick={() => removeBlock(idx)}
                              className="rounded p-1 text-[var(--faint-foreground)] hover:bg-[var(--destructive-bg)] hover:text-[var(--destructive)] disabled:opacity-30 whitespace-nowrap shrink-0"
                            >
                              <Trash2 className="w-3 h-3 shrink-0" />
                            </button>
                          </div>
                        </div>

                        {blk.type === 'headline' && (
                          <input
                            type="text"
                            value={blk.text}
                            onChange={(e) =>
                              updateBlock(idx, (b) =>
                                b.type === 'headline' ? { ...b, text: e.target.value } : b,
                              )
                            }
                            className="w-full rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                          />
                        )}
                        {blk.type === 'callout' && (
                          <textarea
                            rows={2}
                            value={blk.text}
                            onChange={(e) =>
                              updateBlock(idx, (b) =>
                                b.type === 'callout' ? { ...b, text: e.target.value } : b,
                              )
                            }
                            className="w-full rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                          />
                        )}
                        {blk.type === 'paragraph' && (
                          <textarea
                            rows={2}
                            value={blk.text}
                            onChange={(e) =>
                              updateBlock(idx, (b) =>
                                b.type === 'paragraph' ? { ...b, text: e.target.value } : b,
                              )
                            }
                            className="w-full rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                          />
                        )}
                        {blk.type === 'kv_table' && (
                          <div className="space-y-1">
                            {blk.rows.map((row, rIdx) => (
                              <div key={rIdx} className="grid grid-cols-[120px_1fr] gap-1.5">
                                <input
                                  type="text"
                                  value={row.key}
                                  onChange={(e) =>
                                    updateBlock(idx, (b) => {
                                      if (b.type !== 'kv_table') return b;
                                      const rows = b.rows.map((r, ri) =>
                                        ri === rIdx ? { ...r, key: e.target.value } : r,
                                      );
                                      return { ...b, rows };
                                    })
                                  }
                                  className="rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-[11px] text-[var(--foreground)]"
                                />
                                <input
                                  type="text"
                                  value={row.value}
                                  onChange={(e) =>
                                    updateBlock(idx, (b) => {
                                      if (b.type !== 'kv_table') return b;
                                      const rows = b.rows.map((r, ri) =>
                                        ri === rIdx ? { ...r, value: e.target.value } : r,
                                      );
                                      return { ...b, rows };
                                    })
                                  }
                                  className="rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-[11px] text-[var(--foreground)]"
                                />
                              </div>
                            ))}
                          </div>
                        )}
                        {blk.type === 'numbered_section' && (
                          <textarea
                            rows={2}
                            value={blk.items.join('\n')}
                            onChange={(e) =>
                              updateBlock(idx, (b) =>
                                b.type === 'numbered_section'
                                  ? {
                                      ...b,
                                      items: e.target.value
                                        .split('\n')
                                        .map((s) => s.trim())
                                        .filter(Boolean),
                                    }
                                  : b,
                              )
                            }
                            className="w-full rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                          />
                        )}
                        {blk.type === 'cta_button' && (
                          <div className="grid grid-cols-2 gap-1.5">
                            <input
                              type="text"
                              value={blk.label}
                              onChange={(e) =>
                                updateBlock(idx, (b) =>
                                  b.type === 'cta_button' ? { ...b, label: e.target.value } : b,
                                )
                              }
                              className="rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                            />
                            <input
                              type="url"
                              value={blk.url}
                              onChange={(e) =>
                                updateBlock(idx, (b) =>
                                  b.type === 'cta_button' ? { ...b, url: e.target.value } : b,
                                )
                              }
                              className="rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                            />
                          </div>
                        )}
                        {blk.type === 'bot_card_footer' && (
                          <div className="grid grid-cols-2 gap-1.5">
                            <input
                              type="text"
                              value={blk.botName || ''}
                              onChange={(e) =>
                                updateBlock(idx, (b) =>
                                  b.type === 'bot_card_footer'
                                    ? { ...b, botName: e.target.value }
                                    : b,
                                )
                              }
                              placeholder="落款名"
                              className="rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                            />
                            <input
                              type="text"
                              value={blk.mailbox || ''}
                              onChange={(e) =>
                                updateBlock(idx, (b) =>
                                  b.type === 'bot_card_footer'
                                    ? { ...b, mailbox: e.target.value }
                                    : b,
                                )
                              }
                              placeholder="落款邮箱"
                              className="rounded-[8px] border border-[var(--input)] bg-[var(--background)] px-2 py-1 text-xs text-[var(--foreground)]"
                            />
                          </div>
                        )}
                      </div>
                    ))}
                  </div>

                  <div className="flex items-center gap-2 pt-1">
                    <select
                      aria-label="新增积木类型"
                      value={addBlockType}
                      onChange={(e) => setAddBlockType(e.target.value as VisualMailBlock['type'])}
                      className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs text-[var(--foreground)]"
                    >
                      {Object.entries(BLOCK_TYPE_LABELS).map(([k, label]) => (
                        <option key={k} value={k}>
                          {label}
                        </option>
                      ))}
                    </select>
                    <button
                      type="button"
                      onClick={handleAddBlock}
                      className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                    >
                      <Plus className="w-3 h-3 shrink-0" />
                      添加积木块
                    </button>
                  </div>
                </div>
              )}

              <label className="inline-flex items-center gap-2 text-[var(--foreground)] cursor-pointer">
                <input
                  type="checkbox"
                  checked={tplAppendSig}
                  onChange={(e) => setTplAppendSig(e.target.checked)}
                  className="shrink-0"
                />
                由 Bot 代发时默认附带 Bot 电子名片签名档
              </label>

              <div className="flex justify-end gap-2 pt-2 border-t border-[var(--border)]">
                <button
                  type="button"
                  onClick={() => onOpenChange(false)}
                  className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  关闭
                </button>
                <button
                  type="button"
                  disabled={isOffline}
                  onClick={() => void handleSaveTemplate()}
                  className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                >
                  保存模板
                </button>
              </div>
            </div>

            {/* 右列：安全沙箱实时预览（flex-1 min-h-[360px]，告别双滚动条） */}
            <div className="bg-[var(--muted)] p-3.5 flex flex-col gap-2.5 min-h-0 overflow-hidden">
              <div className="flex items-center justify-between gap-2 shrink-0">
                <span className="text-xs font-bold text-[var(--foreground)]">安全沙箱实时预览</span>
                <div className="flex items-center gap-1 shrink-0">
                  <button
                    type="button"
                    aria-label="桌面端预览"
                    onClick={() => setPreviewViewport('desktop')}
                    className={`rounded-[8px] p-1.5 whitespace-nowrap shrink-0 ${
                      previewViewport === 'desktop'
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                        : 'bg-[var(--card)] text-[var(--muted-foreground)] border border-[var(--input)] hover:bg-[var(--muted)]'
                    }`}
                  >
                    <Monitor className="w-3.5 h-3.5 shrink-0" />
                  </button>
                  <button
                    type="button"
                    aria-label="手机端预览"
                    onClick={() => setPreviewViewport('mobile')}
                    className={`rounded-[8px] p-1.5 whitespace-nowrap shrink-0 ${
                      previewViewport === 'mobile'
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                        : 'bg-[var(--card)] text-[var(--muted-foreground)] border border-[var(--input)] hover:bg-[var(--muted)]'
                    }`}
                  >
                    <Smartphone className="w-3.5 h-3.5 shrink-0" />
                  </button>
                  <button
                    type="button"
                    aria-label="浅色预览"
                    onClick={() => setPreviewThemeOverride('light')}
                    className={`rounded-[8px] p-1.5 whitespace-nowrap shrink-0 ${
                      previewThemeOverride === 'light'
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                        : 'bg-[var(--card)] text-[var(--muted-foreground)] border border-[var(--input)] hover:bg-[var(--muted)]'
                    }`}
                  >
                    <Sun className="w-3.5 h-3.5 shrink-0" />
                  </button>
                  <button
                    type="button"
                    aria-label="深色预览"
                    onClick={() => setPreviewThemeOverride('dark')}
                    className={`rounded-[8px] p-1.5 whitespace-nowrap shrink-0 ${
                      previewThemeOverride === 'dark'
                        ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                        : 'bg-[var(--card)] text-[var(--muted-foreground)] border border-[var(--input)] hover:bg-[var(--muted)]'
                    }`}
                  >
                    <Moon className="w-3.5 h-3.5 shrink-0" />
                  </button>
                </div>
              </div>

              <div className="flex-1 min-h-0 flex justify-center rounded-xl bg-[var(--sidebar)] p-2">
                <iframe
                  title="邮件视觉模板安全沙箱预览"
                  sandbox=""
                  referrerPolicy="no-referrer"
                  srcDoc={previewHtml}
                  className={`flex-1 min-h-[360px] h-full rounded-[10px] border border-[var(--border)] bg-white shadow-sm transition-all ${
                    previewViewport === 'mobile' ? 'max-w-[340px]' : 'w-full'
                  }`}
                />
              </div>
              <div className="text-[11px] text-[var(--muted-foreground)] shrink-0">
                支持桌面/手机与浅深色预览，已做安全过滤
              </div>
            </div>
          </div>
            </Dialog.Content>
          </div>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
