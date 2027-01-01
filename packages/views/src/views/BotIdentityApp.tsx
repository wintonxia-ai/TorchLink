import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  getRevocationStateLabel,
  isMockScenarioController,
  isRevocationUnconfirmed,
  useHost,
  type ApproveBotResult,
  type BotCertificateHandshakeResult,
  type BotIdentityRecord,
  type BotPublicCardPreview,
  type BusinessCardCanvas,
  type EnterpriseProfile,
  type DataAdapter,
  type InboundWebhookState,
  type IssueBotGatewayTokenResult,
  type PublicEnterpriseCard,
} from '@torchlink/core-sdk';
import {
  AlertTriangle,
  Bot,
  Building2,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  IdCard,
  KeyRound,
  Phone,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import { BusinessCardStudioPanel } from '../components/BusinessCardStudioDialog';
import { formatHumanDisplayName } from '../utils/display-name';

function bindingStatusLabel(status?: string) {
  switch (status) {
    case 'bound':
      return {
        text: '已绑定炬灵',
        cls: 'bg-[var(--jade-bg)] text-[var(--jade-fg)] border-[var(--jade-border)]',
      };
    case 'token_issued':
      return {
        text: '已签发一次性绑定凭证',
        cls: 'bg-[var(--info-bg)] text-[var(--info-fg)] border-[var(--info-border)]',
      };
    case 'revoked':
      return {
        text: '绑定凭证已吊销',
        cls: 'bg-[var(--muted)] text-[var(--muted-foreground)] border-[var(--border)]',
      };
    default:
      return {
        text: '尚未绑定炬灵',
        cls: 'bg-[var(--muted)] text-[var(--muted-foreground)] border-[var(--border)]',
      };
  }
}

function generateDefaultPrefix(): string {
  const rand = Math.random().toString(36).replace(/[^a-z0-9]/g, '').slice(0, 4).padEnd(4, '0');
  return `bot-${rand}`;
}

function statusBadge(status: BotIdentityRecord['status']) {
  switch (status) {
    case 'active':
      return {
        text: '运行中',
        cls: 'bg-[var(--jade-bg)] text-[var(--jade-fg)] border-[var(--jade-border)]',
      };
    case 'pending_approval':
      return {
        text: '待批准（不可代发）',
        cls: 'bg-[var(--warning-bg)] text-[var(--warning-fg)] border-[var(--warning-border)]',
      };
    case 'revoking':
      return {
        text: '停用核对中',
        cls: 'bg-[var(--warning-bg)] text-[var(--warning-fg)] border-[var(--warning-border)]',
      };
    case 'revoked':
      return {
        text: '已停用',
        cls: 'bg-[var(--muted)] text-[var(--muted-foreground)] border-[var(--border)]',
      };
  }
}

const actions = {
  PUT: '保存并启用',
  POST: '测试',
  PATCH: '停用',
  DELETE: '清除',
} as const;

const problems: Record<number, string> = {
  401: '请重新登录', 403: '无管理权限', 404: '找不到此 Bot', 409: '请核对启用状态和独立凭据',
  412: '配置已变化，请刷新', 422: '请检查 HTTPS 地址', 429: '操作频繁，请稍后再试',
  503: '服务暂不可用',
};

function InboundCard({ bot, api }: {
  bot: BotIdentityRecord;
  api: NonNullable<DataAdapter['inboundWebhook']>;
}) {
  const { session } = useHost();
  const input = useRef<HTMLInputElement>(null);
  const request = useRef<AbortController | null>(null);
  const [state, setState] = useState<InboundWebhookState>();
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState('');
  const run = useCallback(async (method: keyof typeof actions | 'GET', etag?: string) => {
    const url = method === 'PUT' ? input.current?.value : undefined;
    if (input.current) input.current.value = '';
    request.current?.abort();
    const ctrl = new AbortController();
    request.current = ctrl;
    setNotice('');
    setBusy(true);
    try {
      const updated = await api(bot.id, method, ctrl.signal, etag, url);
      if (ctrl.signal.aborted) return;
      setState(updated);
      if (method === 'POST') setNotice(updated.lastErrorCategory ? '测试失败' : '测试成功');
    } catch (code) {
      if (ctrl.signal.aborted) return;
      if (code === 409 || code === 412 || code === 403 || code === 401) setState(undefined);
      setNotice(problems[Number(code)] ?? '操作失败，请检查后重试');
    } finally {
      if (!ctrl.signal.aborted) setBusy(false);
    }
  }, [api, bot.id]);

  useLayoutEffect(() => {
    const field = input.current;
    const clear = () => {
      if (field) field.value = '';
      request.current?.abort();
    };
    setState(undefined);
    if (session.auth_mode === 'httponly_cookie') void run('GET');
    const restore = (event: PageTransitionEvent) => {
      if (event.persisted) void run('GET');
    };
    window.addEventListener('pagehide', clear);
    window.addEventListener('pageshow', restore);
    return () => {
      clear();
      window.removeEventListener('pagehide', clear);
      window.removeEventListener('pageshow', restore);
    };
  }, [run, session]);

  const expiry = bot.mcpGatewayCredential?.expiresAt;
  const expired = expiry !== undefined && !(Date.parse(expiry) > Date.now());
  const eligible = bot.status === 'active' && bot.mcpGatewayCredential?.status === 'active' && !expired;
  return (
    <section className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-4 text-sm space-y-3">
      <div className="flex flex-wrap items-center gap-3" aria-live="polite">
        <strong>收信提醒</strong>
        {expired && <span>独立凭据可能已过期，请核对</span>}
        {state && <span>{state.masked ?? '未配置'} {state.enabled ? '已启用' : '未启用'}</span>}
        {state?.lastStatus && <span>目标 HTTP {state.lastStatus}</span>}
        <span>{notice} {state?.lastErrorCategory}</span>
        {!state && !busy && <button type="button" onClick={() => void run('GET')}>刷新</button>}
      </div>
      <div className="flex flex-wrap items-center gap-2">
        <input ref={input} type="password" autoComplete="off" spellCheck={false} disabled={!state || busy || !eligible}
          aria-label="收信提醒地址" placeholder="粘贴新的 HTTPS 地址" data-private data-1p-ignore data-lpignore="true"
          className="min-w-0 flex-1 rounded-lg border border-[var(--input)] bg-[var(--card)] px-3 py-2" />
        {(Object.keys(actions) as (keyof typeof actions)[]).map(method => (
          <button key={method} type="button" onClick={() => void run(method, state?.etag)}
            disabled={!state || busy || (method === 'PUT' && !eligible) || (method === 'POST' && (!eligible || !state.enabled))}
            className="rounded-lg border border-[var(--input)] px-3 py-2 hover:bg-[var(--muted)] disabled:opacity-50">
            {actions[method]}
          </button>
        ))}
      </div>
    </section>
  );
}

export interface BotIdentityAppProps {
  refreshSignal?: number;
}

export function BotIdentityApp({ refreshSignal = 0 }: BotIdentityAppProps) {
  const {
    adapter,
    session,
    controlPlaneHealth,
    navigationParams,
    resolvedTheme: hostTheme,
    hostTokensInherited: ctxHostTokensInherited,
  } = useHost();
  const effectiveTheme =
    hostTheme ??
    (typeof document !== 'undefined' && document.documentElement.dataset.theme === 'dark'
      ? 'dark'
      : 'light');
  const effectiveHostTokensInherited = ctxHostTokensInherited ?? false;
  const isOffline = controlPlaneHealth.status === 'offline';

  const [bots, setBots] = useState<BotIdentityRecord[]>([]);
  const [selectedBotId, setSelectedBotId] = useState<string | null>(null);
  const [enterpriseProfile, setEnterpriseProfile] = useState<EnterpriseProfile | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'info' | 'warn' | 'error'; text: string } | null>(
    null,
  );

  // Progressive disclosure toggles
  const [showFourObjects, setShowFourObjects] = useState(false);
  const [showRevocationChannels, setShowRevocationChannels] = useState(false);

  // V2.2 Unified Enterprise Card Modal (3 tabs: visual | basic | public_preview)
  const [enterpriseCardModalOpen, setEnterpriseCardModalOpen] = useState(false);
  const [enterpriseCardTab, setEnterpriseCardTab] = useState<'visual' | 'basic' | 'public_preview'>(
    'visual',
  );

  // V2.2 Unified Bot Card Modal (3 tabs: visual | signature | e2_preview)
  const [botCardModalOpen, setBotCardModalOpen] = useState(false);
  const [botCardTab, setBotCardTab] = useState<'visual' | 'signature' | 'e2_preview'>('visual');

  // V2.2 X.509 / SSL Certificate Handshake state
  const [handshakeResult, setHandshakeResult] = useState<BotCertificateHandshakeResult | null>(
    null,
  );
  const [handshakeError, setHandshakeError] = useState<string | null>(null);
  const [certBusy, setCertBusy] = useState(false);

  // V2.9 Per-Bot MCP Gateway Credential (one-time plaintext display; cleared on Bot switch)
  const [mcpTokenReceipt, setMcpTokenReceipt] = useState<IssueBotGatewayTokenResult | null>(null);
  const [mcpTokenBusy, setMcpTokenBusy] = useState(false);
  const [mcpTokenCopied, setMcpTokenCopied] = useState(false);
  const [mcpTokenError, setMcpTokenError] = useState<string | null>(null);

  // AIC & ARSP inputs (P0-8)
  const [aicInput, setAicInput] = useState('');
  const [arspIssuer, setArspIssuer] = useState('');
  const [arspCredentialRef, setArspCredentialRef] = useState('');
  const [aicError, setAicError] = useState<string | null>(null);

  // V2.1 + V2.2 Enterprise Profile Edit & Public Directory Preview state
  const [profileOrgName, setProfileOrgName] = useState('');
  const [profileLegalEntity, setProfileLegalEntity] = useState('');
  const [profileDomain, setProfileDomain] = useState('');
  const [profileWebsite, setProfileWebsite] = useState('');
  const [profilePhone, setProfilePhone] = useState('');
  const [profilePhoneSource, setProfilePhoneSource] = useState('');
  const [profileStatement, setProfileStatement] = useState('');
  const [profileBoundary, setProfileBoundary] = useState('');
  const [profileError, setProfileError] = useState<string | null>(null);
  const [publicDirCard, setPublicDirCard] = useState<PublicEnterpriseCard | null>(null);

  // V2.1 Bot Online Application Modal
  const [addOpen, setAddOpen] = useState(false);
  const [newBotName, setNewBotName] = useState('');
  const [newBotRole, setNewBotRole] = useState('采购协助岗');
  const [newBotPrefix, setNewBotPrefix] = useState(generateDefaultPrefix);
  const [newBotAllowed, setNewBotAllowed] = useState(
    '一般商务询价草拟\n单家隔离技术澄清与会期协调',
  );
  const [newBotForbidden, setNewBotForbidden] = useState(
    '严禁单方作出采购承诺或签署合同\n严禁外传内部底价或未公开商业条款',
  );
  const [newBotSignature, setNewBotSignature] = useState('');
  const [applyError, setApplyError] = useState<string | null>(null);

  // V2.1 Approve Provisioning Receipt Modal
  const [approveReceipt, setApproveReceipt] = useState<ApproveBotResult | null>(null);
  const [tokenCopied, setTokenCopied] = useState(false);

  // V2.1 Bot Business Card Editor state
  const [cardDisplayName, setCardDisplayName] = useState('');
  const [cardRoleTitle, setCardRoleTitle] = useState('');
  const [cardBoundary, setCardBoundary] = useState('');
  const [cardVerifyPhone, setCardVerifyPhone] = useState('');
  const [cardSignatureText, setCardSignatureText] = useState('');
  const [cardAutoAppend, setCardAutoAppend] = useState(true);
  const [cardError, setCardError] = useState<string | null>(null);

  // E2 Public Card Preview state (now embedded as Tab 3 in Unified Bot Card Modal)
  const [e2Unreachable, setE2Unreachable] = useState(false);
  const [e2Preview, setE2Preview] = useState<BotPublicCardPreview | null>(null);

  // Stop & Handover Modal (dynamically bound to selectedBot & session!)
  const [stopOpen, setStopOpen] = useState(false);
  const [successorType, setSuccessorType] = useState<'none' | 'human' | 'new_bot'>('none');
  const [successorName, setSuccessorName] = useState(
    `${formatHumanDisplayName(session.name, session.userId)}（人工值班接管）`,
  );

  const loadBots = useCallback(async () => {
    const [list, profile] = await Promise.all([
      adapter.listBots(),
      adapter.getEnterpriseProfile().catch(() => null),
    ]);
    setBots(list);
    if (profile) {
      setEnterpriseProfile(profile);
    }
    setSelectedBotId((prev) => {
      if (navigationParams?.botId && list.some((b) => b.id === navigationParams.botId)) {
        return navigationParams.botId;
      }
      if (prev && list.some((b) => b.id === prev)) return prev;
      return list[0]?.id ?? null;
    });
  }, [adapter, navigationParams?.botId]);

  const clearMcpTokenReceipt = useCallback(() => {
    setMcpTokenReceipt(null);
    setMcpTokenCopied(false);
    setMcpTokenError(null);
  }, []);

  useEffect(() => {
    clearMcpTokenReceipt();
    void loadBots();
  }, [loadBots, refreshSignal, clearMcpTokenReceipt]);

  const activeBot = useMemo(
    () => bots.find((b) => b.id === selectedBotId) ?? null,
    [bots, selectedBotId],
  );

  // P1-2: Clear one-time plaintext MCP credential whenever panel collapses, Bot becomes inactive/null, or selection changes
  useEffect(() => {
    if (!showFourObjects) {
      clearMcpTokenReceipt();
    }
  }, [showFourObjects, clearMcpTokenReceipt]);

  useEffect(() => {
    if (!activeBot || activeBot.status !== 'active') {
      clearMcpTokenReceipt();
    }
  }, [activeBot?.id, activeBot?.status, clearMcpTokenReceipt]);

  useEffect(() => {
    clearMcpTokenReceipt();
    if (!activeBot) return;
    setAicInput(activeBot.nationalAicSlot.code || '');
    setArspIssuer(activeBot.nationalAicSlot.arspIssuer || '');
    setArspCredentialRef(activeBot.nationalAicSlot.arspCredentialRef || '');
    setAicError(null);
    setHandshakeResult(null);
    setHandshakeError(null);
    setCardDisplayName(activeBot.businessCard?.displayName || activeBot.name);
    setCardRoleTitle(activeBot.businessCard?.roleTitle || activeBot.role);
    setCardBoundary(
      activeBot.businessCard?.boundarySummary ||
        enterpriseProfile?.defaultBotBoundaryNote ||
        '仅限日常商务询价与日程协调，无权单方作出采购承诺或签署合同',
    );
    setCardVerifyPhone(
      activeBot.businessCard?.verifyPhone || enterpriseProfile?.independentVerifyPhone || '021-0000-0000',
    );
    setCardSignatureText(activeBot.businessCard?.signatureText || '');
    setCardAutoAppend(activeBot.businessCard?.autoAppendSignature ?? true);
    setCardError(null);
  }, [activeBot?.id, activeBot?.businessCard?.signatureText, enterpriseProfile?.independentVerifyPhone]);

  const loadE2Preview = useCallback(
    async (botId: string) => {
      const card = await adapter.getBotPublicCardPreview(botId);
      setE2Preview(card);
    },
    [adapter],
  );

  useEffect(() => {
    if (botCardModalOpen && botCardTab === 'e2_preview' && activeBot) {
      void loadE2Preview(activeBot.id);
    }
  }, [botCardModalOpen, botCardTab, activeBot, e2Unreachable, loadE2Preview]);

  const loadPublicDirectory = useCallback(async () => {
    try {
      const card = await adapter.getPublicEnterpriseCardPreview();
      setPublicDirCard(card);
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof Error ? err.message : '加载外部公开自述页失败',
      });
    }
  }, [adapter]);

  useEffect(() => {
    if (enterpriseCardModalOpen && enterpriseCardTab === 'public_preview') {
      void loadPublicDirectory();
    }
  }, [enterpriseCardModalOpen, enterpriseCardTab, loadPublicDirectory]);

  const openApplyBotDialog = () => {
    setNewBotName('');
    setNewBotRole('采购协助岗');
    setNewBotPrefix(generateDefaultPrefix());
    setNewBotAllowed('一般商务询价草拟\n单家隔离技术澄清与会期协调');
    setNewBotForbidden('严禁单方作出采购承诺或签署合同\n严禁外传内部底价或未公开商业条款');
    setNewBotSignature('');
    setApplyError(null);
    setAddOpen(true);
  };

  const openEnterpriseCardModal = (
    initialTab: 'visual' | 'basic' | 'public_preview' = 'visual',
  ) => {
    if (!enterpriseProfile) return;
    setProfileOrgName(enterpriseProfile.orgName);
    setProfileLegalEntity(enterpriseProfile.legalEntityName);
    setProfileDomain(enterpriseProfile.botSubdomain);
    setProfileWebsite(enterpriseProfile.officialWebsite);
    setProfilePhone(enterpriseProfile.independentVerifyPhone);
    setProfilePhoneSource(enterpriseProfile.verifyPhoneSource);
    setProfileStatement(enterpriseProfile.publicStatement);
    setProfileBoundary(enterpriseProfile.defaultBotBoundaryNote);
    setProfileError(null);
    setEnterpriseCardTab(initialTab);
    setEnterpriseCardModalOpen(true);
    void loadPublicDirectory();
  };

  const openBotCardModal = (initialTab: 'visual' | 'signature' | 'e2_preview' = 'visual') => {
    if (!activeBot) return;
    setCardError(null);
    setE2Unreachable(false);
    if (__TORCHLINK_MOCK_ENABLED__ && isMockScenarioController(adapter)) {
      adapter.setSimulateE2Unreachable(false);
    }
    setBotCardTab(initialTab);
    setBotCardModalOpen(true);
    void loadE2Preview(activeBot.id);
  };

  const handleSaveEnterpriseProfile = async () => {
    if (isOffline) return;
    setProfileError(null);
    try {
      const saved = await adapter.updateEnterpriseProfile({
        orgName: profileOrgName,
        legalEntityName: profileLegalEntity,
        botSubdomain: profileDomain.trim().toLowerCase() || undefined,
        officialWebsite: profileWebsite,
        independentVerifyPhone: profilePhone,
        verifyPhoneSource: profilePhoneSource,
        publicStatement: profileStatement,
        defaultBotBoundaryNote: profileBoundary,
        cardDesign: enterpriseProfile?.cardDesign,
      });
      setEnterpriseProfile(saved);
      setEnterpriseCardModalOpen(false);
      setFeedback({ tone: 'info', text: '企业对外身份介绍（公司总名片）已更新。' });
    } catch (err) {
      setProfileError(err instanceof Error ? err.message : '更新企业名片失败');
    }
  };

  const handleSaveEnterpriseCardCanvas = async (canvas: BusinessCardCanvas) => {
    if (!enterpriseProfile) return;
    const saved = await adapter.updateEnterpriseProfile({
      orgName: enterpriseProfile.orgName,
      legalEntityName: enterpriseProfile.legalEntityName,
      botSubdomain: enterpriseProfile.botSubdomain,
      officialWebsite: enterpriseProfile.officialWebsite,
      independentVerifyPhone: enterpriseProfile.independentVerifyPhone,
      verifyPhoneSource: enterpriseProfile.verifyPhoneSource,
      publicStatement: enterpriseProfile.publicStatement,
      defaultBotBoundaryNote: enterpriseProfile.defaultBotBoundaryNote,
      cardDesign: canvas,
    });
    setEnterpriseProfile(saved);
    setFeedback({ tone: 'info', text: '已保存企业默认真名片画布设计。' });
  };

  const handleSaveBotCardCanvas = async (canvas: BusinessCardCanvas) => {
    if (!activeBot) return;
    await adapter.updateBotBusinessCard(activeBot.id, {
      displayName: cardDisplayName || activeBot.name,
      roleTitle: cardRoleTitle || activeBot.role,
      boundarySummary:
        cardBoundary ||
        enterpriseProfile?.defaultBotBoundaryNote ||
        '仅限日常商务询价与日程协调，无权下单或签约',
      verifyPhone: cardVerifyPhone || enterpriseProfile?.independentVerifyPhone || '021-0000-0000',
      signatureText:
        cardSignatureText ||
        activeBot.businessCard?.signatureText ||
        `--\n${activeBot.name} | ${activeBot.role}\n${activeBot.org} · ${activeBot.mailbox}`,
      autoAppendSignature: cardAutoAppend,
      cardDesign: canvas,
    });
    await loadBots();
    setFeedback({ tone: 'info', text: `已保存「${activeBot.name}」的默认电子真名片设计。` });
  };

  const handleIssueBotCertificate = async () => {
    if (!activeBot || isOffline || certBusy) return;
    setCertBusy(true);
    setHandshakeError(null);
    try {
      await adapter.issueBotCertificate(activeBot.id);
      await loadBots();
      setFeedback({ tone: 'info', text: `已为「${activeBot.name}」签发新的标准 X.509 加密证书。` });
    } catch (err) {
      setHandshakeError(err instanceof Error ? err.message : '签发加密证书失败');
    } finally {
      setCertBusy(false);
    }
  };

  const handleIssueMcpGatewayToken = async () => {
    if (!activeBot || isOffline || mcpTokenBusy) return;
    setMcpTokenBusy(true);
    setMcpTokenError(null);
    setMcpTokenCopied(false);
    try {
      const result = await adapter.issueBotGatewayToken(activeBot.id, {
        label: 'mcp-console',
      });
      setMcpTokenReceipt(result);
      await loadBots();
      setFeedback({
        tone: 'info',
        text: `已为「${activeBot.name}」签发新的 Per-Bot MCP 凭据（${result.tokenHint}），旧凭据已自动吊销。`,
      });
    } catch (err) {
      setMcpTokenError(err instanceof Error ? err.message : '签发 MCP 凭据失败');
    } finally {
      setMcpTokenBusy(false);
    }
  };

  const handleCopyMcpGatewayToken = async () => {
    if (!mcpTokenReceipt) return;
    try {
      await navigator.clipboard?.writeText(mcpTokenReceipt.gatewayToken);
      setMcpTokenCopied(true);
    } catch {
      setMcpTokenCopied(true);
    }
  };

  const handleRunCertHandshake = async () => {
    if (!activeBot || certBusy) return;
    setCertBusy(true);
    setHandshakeError(null);
    setHandshakeResult(null);
    try {
      const challenge = `tl-handshake-${Date.now()}-${Math.random().toString(36).slice(2, 12)}`;
      const res = await adapter.handshakeBotCertificate(activeBot.id, challenge);
      setHandshakeResult(res);
    } catch (err) {
      setHandshakeError(err instanceof Error ? err.message : '证书密钥握手验证失败');
    } finally {
      setCertBusy(false);
    }
  };

  const handleDownloadCertPem = () => {
    if (!activeBot?.certificate) return;
    const blob = new Blob([activeBot.certificate.certificatePem], {
      type: 'application/x-pem-file',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${activeBot.internalId.toLowerCase()}-cert.pem`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleApplyBot = async () => {
    if (!newBotName.trim() || isOffline) return;
    setApplyError(null);
    const allowedLines = newBotAllowed
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);
    const forbiddenLines = newBotForbidden
      .split('\n')
      .map((s) => s.trim())
      .filter(Boolean);

    try {
      const created = await adapter.applyBotIdentity({
        name: newBotName.trim(),
        role: newBotRole.trim() || '采购协助岗',
        mailboxPrefix: newBotPrefix.trim().toLowerCase(),
        allowed: allowedLines.length > 0 ? allowedLines : ['一般商务询价草拟'],
        forbidden: forbiddenLines.length > 0 ? forbiddenLines : ['严禁承诺留货、排产或正式下单'],
        signatureText: newBotSignature.trim() || undefined,
      });
      setAddOpen(false);
      setNewBotName('');
      await loadBots();
      setSelectedBotId(created.id);
      setFeedback({
        tone: 'info',
        text: `已提交「${created.name}」申请（独立邮箱 ${created.mailbox}），当前状态为待批准（批准前不可代发邮件）。`,
      });
    } catch (err) {
      setApplyError(err instanceof Error ? err.message : '提交 Bot 身份申请失败');
    }
  };

  const handleApproveBot = async (bot: BotIdentityRecord) => {
    if (isOffline) return;
    try {
      const result = await adapter.approveBotIdentity(bot.id);
      await loadBots();
      setTokenCopied(false);
      setApproveReceipt(result);
      setFeedback({
        tone: 'info',
        text: `已批准启用「${bot.name}」，独立邮箱 ${result.provisionedMailbox} 已自动开通。`,
      });
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: err instanceof Error ? err.message : '审批并自动开通邮箱失败',
      });
    }
  };

  const handleCopyBindingToken = async () => {
    if (!approveReceipt) return;
    try {
      await navigator.clipboard?.writeText(approveReceipt.oneTimeBindingToken);
      setTokenCopied(true);
    } catch {
      setTokenCopied(true);
    }
  };

  const handleSaveBusinessCard = async () => {
    if (!activeBot || isOffline) return;
    setCardError(null);
    try {
      await adapter.updateBotBusinessCard(activeBot.id, {
        displayName: cardDisplayName,
        roleTitle: cardRoleTitle,
        boundarySummary: cardBoundary,
        verifyPhone: cardVerifyPhone,
        signatureText: cardSignatureText,
        autoAppendSignature: cardAutoAppend,
        cardDesign: activeBot.businessCard?.cardDesign,
      });
      await loadBots();
      setBotCardModalOpen(false);
      setFeedback({ tone: 'info', text: `已保存「${activeBot.name}」的电子名片与签名档设置。` });
    } catch (err) {
      setCardError(err instanceof Error ? err.message : '保存电子名片失败');
    }
  };

  const handleBindAic = async () => {
    if (!activeBot || isOffline) return;
    setAicError(null);
    if (activeBot.status === 'revoked' || activeBot.status === 'revoking') {
      setAicError('已停用或停用核对中的 Bot 禁止绑定正式国家身份编码');
      return;
    }
    try {
      await adapter.bindNationalAic(activeBot.id, {
        aicCode: aicInput,
        arspIssuer,
        arspCredentialRef,
      });
      await loadBots();
      setFeedback({ tone: 'info', text: '正式国家身份编码与 ARSP 颁发凭证已登记。' });
    } catch (err) {
      setAicError(err instanceof Error ? err.message : '国家身份编码校验失败');
    }
  };

  const handleConfirmStop = async () => {
    if (!activeBot || isOffline) return;
    const resolvedSuccessorName =
      successorType === 'none'
        ? undefined
        : successorType === 'human'
          ? successorName.trim() ||
            `${formatHumanDisplayName(session.name, session.userId)}（人工值班接管）`
          : successorName.trim() || '新接任 Bot（独立新身份）';

    const handover = await adapter.stopAndHandoverBot(activeBot.id, {
      successorType,
      successorName: resolvedSuccessorName,
    });
    clearMcpTokenReceipt();
    setStopOpen(false);
    await loadBots();

    const unconfirmed = handover.revocations.filter((r) => isRevocationUnconfirmed(r.state)).length;
    setFeedback({
      tone: unconfirmed > 0 ? 'warn' : 'info',
      text:
        unconfirmed > 0
          ? `「${handover.botName}」已停用生效，岗位邮箱 ${activeBot.mailbox} 仍可人工收发；另有 ${unconfirmed} 项外围通道待核对。`
          : `「${handover.botName}」已停用生效，岗位邮箱 ${activeBot.mailbox} 仍可人工收发。`,
    });
  };

  const handleAcceptHandover = async (botId: string) => {
    if (isOffline) return;
    await adapter.acceptHandover(botId);
    await loadBots();
    setFeedback({ tone: 'info', text: '接任人已完成交接清单签收。' });
  };

  const unconfirmedCount = useMemo(() => {
    if (!activeBot?.handover) return 0;
    return activeBot.handover.revocations.filter((r) => isRevocationUnconfirmed(r.state)).length;
  }, [activeBot?.handover]);

  const isBotRevoked = activeBot?.status === 'revoked' || activeBot?.status === 'revoking';

  return (
    <div className="grid grid-cols-1 lg:grid-cols-[232px_1fr] min-h-0 h-full bg-[var(--background)] text-[var(--foreground)]">
      {/* 左侧 Bot 列表（全站统一 232px 宽度） */}
      <aside className="border-r border-[var(--sidebar-border)] bg-[var(--sidebar)] p-3.5 flex flex-col min-h-0 overflow-y-auto">
        <button
          type="button"
          disabled={isOffline}
          onClick={openApplyBotDialog}
          className="mb-3.5 flex h-10 w-full items-center justify-center gap-2 rounded-[10px] bg-[var(--primary)] px-4 text-[13.5px] font-semibold text-[var(--primary-foreground)] shadow-sm hover:bg-[var(--primary-hover)] disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
        >
          <Plus className="w-4 h-4 shrink-0" />
          申请新 Bot
        </button>

        <div className="mb-1.5 px-2.5 text-[11px] font-semibold tracking-wide text-[var(--muted-foreground)]">
          名下智能体
        </div>
        <div className="space-y-1 overflow-y-auto flex-1 min-h-0">
          {bots.map((b) => {
            const st = statusBadge(b.status);
            const isSelected = b.id === selectedBotId;
            return (
              <button
                key={b.id}
                type="button"
                aria-current={isSelected ? 'page' : undefined}
                onClick={() => {
                  setSelectedBotId(b.id);
                  setFeedback(null);
                  setShowRevocationChannels(false);
                }}
                className={`flex w-full items-center justify-between gap-2 rounded-[10px] px-2.5 py-2.5 text-left ${
                  isSelected
                    ? 'bg-[var(--sidebar-accent)] text-[var(--sidebar-accent-foreground)]'
                    : 'hover:bg-[var(--muted)] text-[var(--sidebar-foreground)]/85'
                }`}
              >
                <div className="min-w-0">
                  <div className="text-[13px] font-bold truncate">{b.name}</div>
                  <div className="text-[11px] text-[var(--muted-foreground)] truncate">
                    {b.role}
                  </div>
                </div>
                <span
                  className={`shrink-0 whitespace-nowrap rounded-full border px-2 py-0.5 text-[10.5px] font-semibold ${st.cls}`}
                >
                  {b.status === 'pending_approval'
                    ? '待批准'
                    : b.status === 'active'
                      ? '运行中'
                      : b.status === 'revoking'
                        ? '待核对'
                        : '已停用'}
                </span>
              </button>
            );
          })}
        </div>
      </aside>

      {/* 右侧详情 */}
      <div className="bg-[var(--background)] flex flex-col min-w-0 min-h-0 overflow-y-auto">
        <div className="h-12 shrink-0 px-4 border-b border-[var(--border)] flex items-center justify-between gap-2">
          <span className="text-[13.5px] font-semibold text-[var(--foreground)] truncate">
            {activeBot ? `${activeBot.name} · 身份与名片` : '我的 Bot'}
          </span>
          <span className="text-xs text-[var(--muted-foreground)] tabular-nums shrink-0">
            共 {bots.length} 个智能体
          </span>
        </div>

        <div className="p-5 lg:p-6 space-y-4">
          {/* V2.1 企业对外身份介绍（公司总名片） */}
          {enterpriseProfile && (
            <section
              aria-label="企业对外身份介绍"
              className="rounded-[14px] border border-[var(--border)] bg-[var(--dialog)] p-4 space-y-2.5 shadow-[var(--shadow-card)]"
            >
              <div className="flex flex-wrap items-start justify-between gap-3">
                <div className="space-y-1.5 min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <Building2 className="w-4 h-4 text-[var(--primary)] shrink-0" />
                    <h2 className="text-sm font-bold text-[var(--foreground)]">
                      {enterpriseProfile.orgName} · 企业对外身份介绍
                    </h2>
                    <span className="rounded-full border border-[var(--border)] bg-[var(--card)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--muted-foreground)]">
                      企业自述，未经第三方机构核验
                    </span>
                  </div>
                  <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[var(--muted-foreground)]">
                    <span>
                      Bot 独立域名：
                      <strong className="font-mono text-[var(--foreground)]">
                        {enterpriseProfile.botSubdomain}
                      </strong>
                    </span>
                    <span>
                      官网：
                      <span className="text-[var(--foreground)]">
                        {enterpriseProfile.officialWebsite}
                      </span>
                    </span>
                    <span className="inline-flex items-center gap-1">
                      <Phone className="w-3 h-3 text-[var(--faint-foreground)] shrink-0" />
                      独立核验电话：
                      <strong className="text-[var(--foreground)]">
                        {enterpriseProfile.independentVerifyPhone}
                      </strong>
                    </span>
                  </div>
                  <p className="text-xs text-[var(--muted-foreground)] leading-relaxed">
                    {enterpriseProfile.publicStatement}
                  </p>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => openEnterpriseCardModal('visual')}
                    className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    <IdCard className="w-3.5 h-3.5 text-[var(--primary)] shrink-0" />
                    企业名片
                  </button>
                </div>
              </div>
            </section>
          )}

          {!activeBot ? (
            <div className="py-16 text-center text-sm text-[var(--faint-foreground)]">
              请选择一个 Bot 查看身份详情
            </div>
          ) : (
            <>
              {feedback && (
                <div
                  role="status"
                  className={`rounded-[14px] border px-4 py-2.5 text-xs ${
                    feedback.tone === 'error'
                      ? 'border-[var(--destructive-border)] bg-[var(--destructive-bg)] text-[var(--destructive-fg)]'
                      : feedback.tone === 'warn'
                        ? 'border-[var(--warning-border)] bg-[var(--warning-bg)] text-[var(--warning-fg)]'
                        : 'border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)]'
                  }`}
                >
                  {feedback.text}
                </div>
              )}

              {/* 数字护照卡 */}
              <section
                className={`rounded-[14px] border p-5 flex flex-wrap items-center justify-between gap-4 shadow-[var(--shadow-card)] ${
                  activeBot.status === 'active'
                    ? 'border-[var(--jade-border)] bg-[var(--jade-bg)]'
                    : activeBot.status === 'pending_approval'
                      ? 'border-[var(--warning-border)] bg-[var(--warning-bg)]'
                      : 'border-[var(--border)] bg-[var(--muted)]'
                }`}
              >
                <div className="flex items-center gap-3.5 min-w-0">
                  <div
                    className="flex h-12 w-12 shrink-0 items-center justify-center rounded-full text-[var(--primary-foreground)]"
                    style={{
                      backgroundColor:
                        activeBot.status === 'active'
                          ? 'var(--tone-jade)'
                          : activeBot.status === 'pending_approval'
                            ? 'var(--warning)'
                            : 'var(--faint-foreground)',
                    }}
                  >
                    <Bot className="w-6 h-6 shrink-0" />
                  </div>
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="text-lg font-bold text-[var(--foreground)]">
                        {activeBot.name}
                      </h2>
                      <span
                        className={`rounded-full border px-2.5 py-0.5 text-xs font-semibold whitespace-nowrap ${
                          statusBadge(activeBot.status).cls
                        }`}
                      >
                        {statusBadge(activeBot.status).text}
                      </span>
                    </div>
                    <div className="mt-1 text-xs text-[var(--muted-foreground)]">
                      {activeBot.org} · {activeBot.role} · 岗位邮箱：
                      <strong className="text-[var(--foreground)]">{activeBot.mailbox}</strong>
                    </div>
                    <div className="mt-0.5 text-xs text-[var(--faint-foreground)]">
                      授权人：{activeBot.approver} ｜ {activeBot.since}
                    </div>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  {activeBot.status === 'pending_approval' && (
                    <button
                      type="button"
                      disabled={isOffline}
                      onClick={() => void handleApproveBot(activeBot)}
                      className="rounded-[10px] bg-[var(--primary)] px-3.5 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      批准并自动开通邮箱
                    </button>
                  )}
                  {activeBot.status === 'active' && (
                    <button
                      type="button"
                      disabled={isOffline}
                      onClick={() => {
                        setSuccessorType('none');
                        setSuccessorName(`${formatHumanDisplayName(session.name, session.userId)}（人工值班接管）`);
                        setStopOpen(true);
                      }}
                      className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3.5 py-2 text-xs font-semibold text-[var(--destructive-fg)] hover:opacity-90 disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
                    >
                      停用并交接
                    </button>
                  )}
                </div>
              </section>

              {/* 停用与交接进展卡 */}
              {activeBot.handover && (
                <section className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-5 space-y-4 shadow-[var(--shadow-card)]">
                  <div className="space-y-2">
                    <div>
                      <h3 className="text-sm font-bold text-[var(--foreground)]">
                        停用与交接状态 · {activeBot.handover.botName}
                      </h3>
                      <p className="text-xs text-[var(--muted-foreground)] mt-0.5">
                        停用生效时间：{activeBot.handover.stoppedAt} · 岗位邮箱{' '}
                        <strong className="text-[var(--foreground)]">{activeBot.mailbox}</strong>{' '}
                        仍可由人工正常收发
                      </p>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      {activeBot.handover.acceptanceStatus === 'pending_acceptance' && (
                        <span className="rounded-full bg-[var(--warning-bg)] border border-[var(--warning-border)] px-3 py-1 text-xs font-semibold text-[var(--warning-fg)]">
                          等待接任人签收（尚未完成移交）
                        </span>
                      )}
                      {activeBot.handover.acceptanceStatus === 'not_assigned' && (
                        <span className="rounded-full bg-[var(--muted)] border border-[var(--border)] px-3 py-1 text-xs font-semibold text-[var(--muted-foreground)]">
                          已停用 · 暂未指定接任人
                        </span>
                      )}
                      {activeBot.handover.acceptanceStatus === 'accepted' && (
                        <span className="inline-flex items-center gap-1 rounded-full bg-[var(--success-bg)] border border-[var(--success-border)] px-3 py-1 text-xs font-semibold text-[var(--success-fg)]">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          接任人已签收（{activeBot.handover.acceptedAt}）
                        </span>
                      )}

                      {unconfirmedCount > 0 ? (
                        <button
                          type="button"
                          onClick={() => setShowRevocationChannels((v) => !v)}
                          className="inline-flex items-center gap-1 rounded-full border border-[var(--warning-border)] bg-[var(--warning-bg)] px-3 py-1 text-xs font-semibold text-[var(--warning-fg)] hover:opacity-90 whitespace-nowrap shrink-0"
                        >
                          <AlertTriangle className="w-3.5 h-3.5 text-[var(--warning)] shrink-0" />
                          还有 {unconfirmedCount} 项待核对
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setShowRevocationChannels((v) => !v)}
                          className="inline-flex items-center gap-1 rounded-full border border-[var(--success-border)] bg-[var(--success-bg)] px-3 py-1 text-xs font-semibold text-[var(--success-fg)] whitespace-nowrap shrink-0"
                        >
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          6 类通道均已确认撤销
                        </button>
                      )}
                    </div>
                  </div>

                  {/* P0-8：6 类撤销通道与 5 项标准时间戳逐条展开 */}
                  {showRevocationChannels && (
                    <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] p-3.5 space-y-2">
                      <div className="text-xs font-bold text-[var(--foreground)]">
                        6 类撤销通道与五阶段时间戳核对详情
                      </div>
                      {activeBot.handover.revocations.map((ch) => (
                        <div
                          key={ch.channelId}
                          className="rounded-[10px] border border-[var(--border)] bg-[var(--card)] px-3 py-2.5 text-xs space-y-1.5"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="min-w-0">
                              <div className="font-semibold text-[var(--foreground)]">
                                {ch.channelName}
                              </div>
                              <div className="text-[11px] text-[var(--muted-foreground)]">
                                {ch.detail}
                              </div>
                            </div>
                            <span
                              className={`rounded-full px-2.5 py-0.5 text-[11px] font-semibold whitespace-nowrap shrink-0 ${
                                ch.state === 'revoked_confirmed'
                                  ? 'bg-[var(--success-bg)] text-[var(--success-fg)]'
                                  : isRevocationUnconfirmed(ch.state)
                                    ? 'bg-[var(--warning-bg)] text-[var(--warning-fg)]'
                                    : 'bg-[var(--muted)] text-[var(--muted-foreground)]'
                              }`}
                            >
                              {getRevocationStateLabel(ch.state)}
                            </span>
                          </div>
                          <div className="grid grid-cols-2 sm:grid-cols-5 gap-1.5 pt-1 border-t border-[var(--border)] text-[10.5px] text-[var(--muted-foreground)]">
                            <div>授权终止：{ch.authorizationEndedAt}</div>
                            <div>内部阻断：{ch.internalBlockedAt}</div>
                            <div>提交服务商：{ch.submittedAt ?? '待提交'}</div>
                            <div>服务商受理：{ch.providerAcceptedAt ?? '待受理'}</div>
                            <div>服务商回执：{ch.providerReceiptAt ?? '待回执'}</div>
                          </div>
                        </div>
                      ))}
                    </div>
                  )}

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
                    <div className="rounded-[10px] border border-[var(--border)] bg-[var(--background)] p-3">
                      <div className="font-bold text-[var(--foreground)] mb-1.5">待回复往来</div>
                      <ul className="space-y-1 text-[var(--muted-foreground)] list-disc pl-4">
                        {activeBot.handover.pendingReplies.map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    </div>
                    <div className="rounded-[10px] border border-[var(--border)] bg-[var(--background)] p-3">
                      <div className="font-bold text-[var(--foreground)] mb-1.5">待处理草稿</div>
                      <ul className="space-y-1 text-[var(--muted-foreground)] list-disc pl-4">
                        {activeBot.handover.pendingDrafts.map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    </div>
                    <div className="rounded-[10px] border border-[var(--border)] bg-[var(--background)] p-3">
                      <div className="font-bold text-[var(--foreground)] mb-1.5">发送结果待核</div>
                      <ul className="space-y-1 text-[var(--muted-foreground)] list-disc pl-4">
                        {activeBot.handover.unknownSends.map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    </div>
                  </div>

                  {activeBot.handover.acceptanceStatus === 'pending_acceptance' && (
                    <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] border border-[var(--warning-border)] bg-[var(--warning-bg)] px-4 py-2.5 text-xs text-[var(--warning-fg)]">
                      <span>
                        已指派接任人：<strong>{activeBot.handover.successorName}</strong>
                        （等待对方确认签收）
                      </span>
                      <button
                        type="button"
                        disabled={isOffline}
                        onClick={() => void handleAcceptHandover(activeBot.id)}
                        className="rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                      >
                        接任人确认签收
                      </button>
                    </div>
                  )}

                  {/* 离线加密交接包明文 metadata */}
                  <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] p-4 text-xs space-y-2.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="inline-flex items-center gap-1.5 font-bold text-[var(--foreground)]">
                        <Terminal className="w-4 h-4 text-[var(--primary)] shrink-0" />
                        机外加密交接包元数据（在线端零私钥输入）
                      </div>
                      <a
                        href={activeBot.handover.packageMetadata.encryptedPackageDownloadUrl}
                        download={`${activeBot.handover.packageMetadata.packageId}.tlpkg`}
                        className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-[11px] font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        <Download className="w-3 h-3 shrink-0" />
                        下载密文交接包
                      </a>
                    </div>
                    <div>
                      <span className="inline-block rounded-full bg-[var(--card)] border border-[var(--border)] px-2.5 py-0.5 text-[11px] text-[var(--muted-foreground)]">
                        加密分区：{activeBot.handover.packageMetadata.encryptedSections.join(' / ')}
                      </span>
                    </div>
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[var(--muted-foreground)]">
                      <div>交接包编号：{activeBot.handover.packageMetadata.packageId}</div>
                      <div>
                        最近完整同步时间：{activeBot.handover.packageMetadata.lastCompleteSyncAt}
                      </div>
                      <div>签名指纹：{activeBot.handover.packageMetadata.signatureFingerprint}</div>
                      <div>门限策略：{activeBot.handover.packageMetadata.quorumPolicy}</div>
                      <div className="sm:col-span-2 font-mono text-[11px] break-all">
                        清单 SHA-256：{activeBot.handover.packageMetadata.manifestSha256}
                      </div>
                    </div>
                    <div className="rounded-[10px] bg-[#031817] border border-[var(--border)] px-3 py-2 font-mono text-[11px] text-[#58dca2] overflow-x-auto">
                      {activeBot.handover.packageMetadata.offlineCliCommand}
                    </div>
                    <p className="text-[11px] text-[var(--muted-foreground)]">
                      安全说明：敏感记录与历史底价仅封装在离线加密包中，浏览器与服务端绝不索取私钥，请在离线终端运行{' '}
                      <code>torchlink-handover-cli</code> 并提供 2-of-3 保管人密钥分片解密核验。
                    </p>
                  </div>
                </section>
              )}

              {/* 允许 / 禁止 两栏卡片 */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                <div className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-4 shadow-[var(--shadow-card)]">
                  <h3 className="text-sm font-bold text-[var(--foreground)] mb-2.5">
                    允许执行的工作
                  </h3>
                  <ul className="list-disc pl-5 space-y-1.5 text-xs text-[var(--muted-foreground)] leading-relaxed">
                    {activeBot.allowed.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
                <div className="rounded-[14px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] p-4">
                  <h3 className="text-sm font-bold text-[var(--destructive-fg)] mb-2.5">
                    明确禁止的红线
                  </h3>
                  <ul className="list-disc pl-5 space-y-1.5 text-xs text-[var(--destructive-fg)] leading-relaxed">
                    {activeBot.forbidden.map((item) => (
                      <li key={item}>{item}</li>
                    ))}
                  </ul>
                </div>
              </div>

              {/* V2.1 电子名片、签名档与炬灵绑定状态（已去除冗余国标 9 级 AIC 预留位徽章，操作与状态行分离） */}
              <section
                aria-label="电子名片与签名档"
                className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-4 space-y-3 shadow-[var(--shadow-card)]"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="inline-flex items-center gap-2 text-sm font-bold text-[var(--foreground)]">
                    <IdCard className="w-4 h-4 text-[var(--primary)] shrink-0" />
                    电子名片与签名档
                  </div>
                  <button
                    type="button"
                    onClick={() => openBotCardModal('visual')}
                    className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    <IdCard className="w-3.5 h-3.5 text-[var(--primary)] shrink-0" />
                    编辑电子名片
                  </button>
                </div>

                <div className="flex flex-wrap items-center gap-2">
                  <span
                    className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                      bindingStatusLabel(activeBot.torchlingBinding?.status).cls
                    }`}
                  >
                    {bindingStatusLabel(activeBot.torchlingBinding?.status).text}
                    {activeBot.torchlingBinding?.tokenHint
                      ? `（${activeBot.torchlingBinding.tokenHint}）`
                      : ''}
                  </span>
                </div>

                <div className="space-y-2 text-xs">
                  <div className="flex flex-wrap gap-x-4 gap-y-1 text-[var(--muted-foreground)]">
                    <span>
                      名片名称：
                      <strong className="text-[var(--foreground)]">
                        {activeBot.businessCard?.displayName || activeBot.name}
                      </strong>
                    </span>
                    <span>
                      头衔：
                      <strong className="text-[var(--foreground)]">
                        {activeBot.businessCard?.roleTitle || activeBot.role}
                      </strong>
                    </span>
                    <span>
                      写信/代拟自动附带签名档：
                      <strong className="text-[var(--foreground)]">
                        {(activeBot.businessCard?.autoAppendSignature ?? true) ? '已开启' : '已关闭'}
                      </strong>
                    </span>
                  </div>
                  <pre className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] p-3 font-sans text-xs text-[var(--muted-foreground)] whitespace-pre-wrap leading-relaxed">
                    {activeBot.businessCard?.signatureText ||
                      `--\n${activeBot.name} | ${activeBot.role}\n${activeBot.org} · ${activeBot.mailbox}`}
                  </pre>
                </div>
              </section>

              {adapter.mode === 'http' && adapter.inboundWebhook && session.role === 'manager' &&
                session.auth_mode === 'httponly_cookie' && !session.roles.includes('ops_admin') && (
                  <InboundCard key={activeBot.id} bot={activeBot} api={adapter.inboundWebhook} />
                )}

              {/* 渐进披露：高级安全与核验设置（收纳标准 X.509 证书握手 + 企业内部编号 + 官方权威 AIC + 对外核验页） */}
              <div className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-4 shadow-[var(--shadow-card)]">
                <button
                  type="button"
                  data-testid="advanced-security-toggle"
                  aria-expanded={showFourObjects}
                  onClick={() => {
                    setShowFourObjects((prev) => {
                      const next = !prev;
                      if (!next) {
                        clearMcpTokenReceipt();
                      }
                      return next;
                    });
                  }}
                  className="flex w-full items-center justify-between gap-2 text-left"
                >
                  <div className="flex flex-wrap items-center gap-2 min-w-0">
                    <KeyRound className="w-4 h-4 text-[var(--primary)] shrink-0" />
                    <span className="text-sm font-bold text-[var(--foreground)]">
                      高级安全与核验设置
                    </span>
                    <span className="text-xs text-[var(--muted-foreground)]">
                      加密证书、身份编码与对外核验设置
                    </span>
                  </div>
                  {showFourObjects ? (
                    <ChevronUp className="w-4 h-4 text-[var(--muted-foreground)] shrink-0" />
                  ) : (
                    <ChevronDown className="w-4 h-4 text-[var(--muted-foreground)] shrink-0" />
                  )}
                </button>

                {showFourObjects && (
                  <div className="mt-4 space-y-3.5 pt-3 border-t border-[var(--border)] text-xs">
                    {/* 标准 X.509 / SSL 加密证书与真实密钥握手验证 */}
                    <section
                      aria-label="加密证书与密钥握手"
                      className="rounded-[14px] border border-[var(--border)] bg-[var(--dialog)] p-3.5 space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="inline-flex items-center gap-2 text-xs font-bold text-[var(--foreground)]">
                          <ShieldCheck className="w-4 h-4 text-[var(--success)] shrink-0" />
                          标准 X.509 / SSL 加密证书与密钥握手
                        </div>
                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          {activeBot.certificate && (
                            <button
                              type="button"
                              onClick={handleDownloadCertPem}
                              className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                            >
                              <Download className="w-3 h-3 shrink-0" />
                              下载公钥证书 (.pem)
                            </button>
                          )}
                          {session.role === 'manager' && activeBot.status === 'active' && (
                            <button
                              type="button"
                              disabled={isOffline || certBusy}
                              onClick={() => void handleIssueBotCertificate()}
                              className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
                            >
                              <RefreshCw className="w-3 h-3 shrink-0" />
                              {activeBot.certificate ? '轮换证书' : '签发证书'}
                            </button>
                          )}
                          <button
                            type="button"
                            disabled={isOffline || certBusy}
                            onClick={() => void handleRunCertHandshake()}
                            className="inline-flex items-center gap-1 rounded-[10px] bg-[var(--primary)] px-3 py-1 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                          >
                            <KeyRound className="w-3 h-3 shrink-0" />
                            一键密钥握手验证
                          </button>
                        </div>
                      </div>

                      <div>
                        {activeBot.certificate ? (
                          <span
                            className={`inline-block rounded-full border px-2.5 py-0.5 text-[11px] font-semibold ${
                              activeBot.certificate.status === 'active'
                                ? 'bg-[var(--success-bg)] border-[var(--success-border)] text-[var(--success-fg)]'
                                : 'bg-[var(--destructive-bg)] border-[var(--destructive-border)] text-[var(--destructive-fg)]'
                            }`}
                          >
                            {activeBot.certificate.status === 'active'
                              ? `证书有效（${activeBot.certificate.algorithm}）`
                              : '证书已吊销'}
                          </span>
                        ) : (
                          <span className="inline-block rounded-full bg-[var(--muted)] px-2.5 py-0.5 text-[11px] text-[var(--muted-foreground)]">
                            尚未签发证书
                          </span>
                        )}
                      </div>

                      {activeBot.certificate ? (
                        <div className="rounded-[10px] border border-[var(--border)] bg-[var(--card)] p-3 text-xs space-y-1.5">
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-1.5 text-[var(--muted-foreground)]">
                            <div>
                              主体 DN：
                              <span className="font-mono text-[var(--foreground)]">
                                {activeBot.certificate.subjectDn}
                              </span>
                            </div>
                            <div>
                              序列号：
                              <span className="font-mono text-[var(--foreground)]">
                                {activeBot.certificate.serialNumber}
                              </span>
                            </div>
                            <div className="sm:col-span-2 break-all">
                              SHA-256 指纹：
                              <span className="font-mono text-[var(--foreground)]">
                                {activeBot.certificate.sha256Fingerprint}
                              </span>
                            </div>
                            <div>有效期起：{activeBot.certificate.notBefore.slice(0, 10)}</div>
                            <div>有效期至：{activeBot.certificate.notAfter.slice(0, 10)}</div>
                          </div>
                          <div className="text-[11px] text-[var(--faint-foreground)]">
                            私钥由服务端加密托管且绝不出库，停用 Bot 时证书同步置为已吊销并拒绝一切握手挑战。
                          </div>
                        </div>
                      ) : (
                        <div className="text-xs text-[var(--muted-foreground)]">
                          Bot 获批启用时将自动生成标准 X.509 密钥对与公钥证书，用于外部合作方或网关进行加密挑战-应答身份握手。
                        </div>
                      )}

                      {handshakeResult && (
                        <div
                          role="status"
                          data-testid="cert-handshake-receipt"
                          className="rounded-[10px] border border-[var(--success-border)] bg-[var(--success-bg)] p-3 text-xs text-[var(--success-fg)] space-y-1"
                        >
                          <div className="font-bold flex items-center gap-1.5">
                            <CheckCircle2 className="w-4 h-4 text-[var(--success)] shrink-0" />
                            密钥握手验证通过（{handshakeResult.algorithm} 真实签名验签成功）
                          </div>
                          <div className="font-mono text-[11px] break-all">
                            挑战串：{handshakeResult.challenge}
                          </div>
                          <div className="font-mono text-[11px] break-all">
                            数字签名：{handshakeResult.signatureBase64.slice(0, 48)}…
                          </div>
                          <div className="text-[11px] opacity-90">
                            验证时间：{handshakeResult.verifiedAt}
                          </div>
                        </div>
                      )}

                      {handshakeError && (
                        <div
                          role="alert"
                          className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-xs text-[var(--destructive-fg)]"
                        >
                          {handshakeError}
                        </div>
                      )}
                    </section>

                    {/* V2.9 最小权限 Per-Bot MCP 接入凭据（仅 manager 且运行中 Bot 可见，明文仅展示一次） */}
                    {session.role === 'manager' && activeBot.status === 'active' && (
                      <section
                        aria-label="MCP 接入凭据"
                        data-testid="bot-mcp-credential-panel"
                        className="rounded-[14px] border border-[var(--border)] bg-[var(--dialog)] p-3.5 space-y-2.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="inline-flex items-center gap-2 text-xs font-bold text-[var(--foreground)]">
                            <Terminal className="w-4 h-4 text-[var(--primary)] shrink-0" />
                            MCP 接入凭据（签发 / 轮换）
                          </div>
                          <button
                            type="button"
                            data-testid="issue-mcp-credential-btn"
                            disabled={isOffline || mcpTokenBusy}
                            onClick={() => void handleIssueMcpGatewayToken()}
                            className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] disabled:opacity-50 whitespace-nowrap shrink-0"
                          >
                            <RefreshCw className="w-3 h-3 shrink-0" />
                            {activeBot.mcpGatewayCredential?.status === 'active'
                              ? '轮换 MCP 凭据'
                              : '签发 MCP 凭据'}
                          </button>
                        </div>

                        <div className="flex flex-wrap items-center gap-2 text-[11px] text-[var(--muted-foreground)]">
                          {activeBot.mcpGatewayCredential?.status === 'active' ? (
                            <span className="rounded-full border border-[var(--success-border)] bg-[var(--success-bg)] px-2.5 py-0.5 font-semibold text-[var(--success-fg)]">
                              当前有效：{activeBot.mcpGatewayCredential.tokenHint}
                            </span>
                          ) : (
                            <span className="rounded-full border border-[var(--border)] bg-[var(--muted)] px-2.5 py-0.5 text-[var(--muted-foreground)]">
                              尚未签发 Per-Bot MCP 凭据
                            </span>
                          )}
                          <span>
                            仅绑定本 Bot（{activeBot.mailbox}），服务端只存 SHA-256 摘要，停用或轮换即刻失效。
                          </span>
                        </div>

                        {mcpTokenReceipt && mcpTokenReceipt.botId === activeBot.id && (
                          <div
                            role="status"
                            data-testid="mcp-credential-onetime-box"
                            className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--warning-bg)] p-3 text-xs text-[var(--warning-fg)] space-y-2"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="font-bold">
                                一次性明文凭据（关闭或切换后不可再次查看）
                              </span>
                              <div className="flex items-center gap-1.5 shrink-0">
                                <button
                                  type="button"
                                  onClick={() => void handleCopyMcpGatewayToken()}
                                  className="inline-flex items-center gap-1 rounded-[8px] border border-[var(--input)] bg-[var(--card)] px-2 py-1 text-[11px] font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap"
                                >
                                  {mcpTokenCopied ? (
                                    <>
                                      <Check className="w-3 h-3 text-[var(--success)] shrink-0" />
                                      已复制
                                    </>
                                  ) : (
                                    <>
                                      <Copy className="w-3 h-3 shrink-0" />
                                      一键复制
                                    </>
                                  )}
                                </button>
                                <button
                                  type="button"
                                  onClick={() => setMcpTokenReceipt(null)}
                                  aria-label="收起一次性明文凭据"
                                  className="rounded-[8px] border border-[var(--input)] bg-[var(--card)] p-1 text-[var(--muted-foreground)] hover:text-[var(--foreground)]"
                                >
                                  <X className="w-3 h-3" />
                                </button>
                              </div>
                            </div>
                            <div className="rounded-[8px] border border-[var(--border)] bg-[var(--card)] px-2.5 py-2 font-mono text-[11px] text-[var(--foreground)] break-all select-all">
                              {mcpTokenReceipt.gatewayToken}
                            </div>
                            <p className="text-[11px] opacity-90">{mcpTokenReceipt.note}</p>
                          </div>
                        )}

                        {mcpTokenError && (
                          <div
                            role="alert"
                            className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-xs text-[var(--destructive-fg)]"
                          >
                            {mcpTokenError}
                          </div>
                        )}
                      </section>
                    )}

                    <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] p-3">
                      <div className="font-bold text-[var(--foreground)]">1. 企业内部编号</div>
                      <div className="mt-1 font-mono text-[var(--foreground)]">
                        {activeBot.internalId}
                      </div>
                      <div className="mt-0.5 text-[var(--muted-foreground)]">
                        仅用于本企业内部追踪与交接归档，跨企业法人绝不复用。
                      </div>
                    </div>

                    {/* 路径 1：官方权威认证（国标 AIC + 国家认可 CA） */}
                    <div
                      data-testid="aic-verification-panel"
                      className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] p-3 space-y-2"
                    >
                      <div className="font-bold text-[var(--foreground)]">
                        2. 官方权威认证（国标 AIC + 国家认可 CA）
                      </div>
                      <div className="flex flex-wrap items-center gap-1.5">
                        <span className="rounded-full bg-[var(--card)] border border-[var(--border)] px-2.5 py-0.5 text-[11px] text-[var(--muted-foreground)]">
                          国标 9 级 AIC 预留位：
                          {activeBot.nationalAicSlots?.bindingState === 'official_bound'
                            ? '已正式绑定'
                            : '待官方 ARSP 申领'}
                        </span>
                        <span className="rounded-full bg-[var(--card)] border border-[var(--border)] px-2.5 py-0.5 text-[11px] text-[var(--muted-foreground)]">
                          {activeBot.nationalAicSlot.status === 'bound'
                            ? `已绑定：${activeBot.nationalAicSlot.code}`
                            : '未接入（预留正式颁发槽位）'}
                        </span>
                      </div>
                      <p className="text-[var(--muted-foreground)]">
                        {activeBot.nationalAicSlot.note}
                      </p>
                      {isBotRevoked ? (
                        <div className="rounded-[10px] border border-[var(--border)] bg-[var(--card)] px-3 py-2 text-[var(--muted-foreground)]">
                          该 Bot 已停用或处于停用核对中，已冻结并禁止绑定正式身份编码。
                        </div>
                      ) : (
                        <div className="space-y-2">
                          <input
                            type="text"
                            aria-label="正式国家身份码"
                            value={aicInput}
                            onChange={(e) => setAicInput(e.target.value)}
                            placeholder="输入 ARSP 正式颁发的身份编码（严禁自填 1.2.156.3088 伪官方码）"
                            className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                          />
                          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                            <input
                              type="text"
                              aria-label="ARSP 颁发机构"
                              value={arspIssuer}
                              onChange={(e) => setArspIssuer(e.target.value)}
                              placeholder="正式颁发机构（ARSP / CA）名称"
                              className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                            />
                            <input
                              type="text"
                              aria-label="ARSP 颁发凭证编号"
                              value={arspCredentialRef}
                              onChange={(e) => setArspCredentialRef(e.target.value)}
                              placeholder="ARSP / CA 正式颁发凭证编号"
                              className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                            />
                          </div>
                          <button
                            type="button"
                            disabled={isOffline}
                            onClick={() => void handleBindAic()}
                            className="rounded-[10px] bg-[var(--primary)] px-3 py-1.5 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                          >
                            校验凭证并绑定
                          </button>
                        </div>
                      )}
                      {aicError && (
                        <div
                          role="alert"
                          className="flex items-start gap-1.5 rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-xs text-[var(--destructive-fg)]"
                        >
                          <ShieldAlert className="w-4 h-4 shrink-0 text-[var(--destructive)]" />
                          <span>{aicError}</span>
                        </div>
                      )}
                    </div>

                    <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] p-3 flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="font-bold text-[var(--foreground)]">
                          3. 企业自述对外核验页
                        </div>
                        <div className="text-[var(--muted-foreground)] mt-0.5">
                          发布域：{activeBot.e2PublicCard.publisherDomain} ·{' '}
                          {activeBot.e2PublicCard.selfAssertedNote}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => openBotCardModal('e2_preview')}
                        className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3 py-1.5 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                      >
                        预览对外页
                      </button>
                    </div>
                  </div>
                )}
              </div>

              {/* 变更与交接记录（彻底去除内部代号） */}
              <div className="rounded-[14px] border border-[var(--border)] bg-[var(--card)] p-4 shadow-[var(--shadow-card)]">
                <h3 className="text-sm font-bold text-[var(--foreground)] mb-2">变更与交接记录</h3>
                <ul className="space-y-1.5 text-xs text-[var(--muted-foreground)]">
                  {activeBot.changes.map((c) => (
                    <li key={c}>• {c.replace(/\bL2a\s*/g, '')}</li>
                  ))}
                </ul>
                <p className="mt-3 text-[11.5px] text-[var(--faint-foreground)] leading-relaxed">
                  安全与保码说明：跨企业法人迁移强制启用新身份，绝不带走原企业权限、客户资料与历史记忆；底层模型升级不单方承诺外部
                  AIC 保码，换模型保码以目标 ARSP 书面规则为准；停用时仅影响所选对象，岗位邮箱仍可人工正常收发。
                </p>
              </div>
            </>
          )}
        </div>
      </div>

      {/* V2.1 申请新 Bot 身份弹窗 */}
      <Dialog.Root open={addOpen} onOpenChange={setAddOpen}>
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
                className="relative pointer-events-auto w-[94vw] max-w-lg max-h-[90vh] flex flex-col overflow-hidden rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl"
                style={{ position: 'relative', pointerEvents: 'auto' }}
              >
            <div className="shrink-0 flex items-center justify-between border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3.5">
              <Dialog.Title className="text-sm font-bold text-[var(--foreground)]">
                申请新 Bot 身份
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭添加 Bot 弹窗"
                  className="rounded-lg p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>
            <div className="flex-1 min-h-0 overflow-y-auto p-5 space-y-3 text-xs">
              <div className="rounded-[10px] border border-[var(--info-border)] bg-[var(--info-bg)] px-3.5 py-2.5 text-[var(--info-fg)]">
                新申请的 Bot 初始状态为<strong>待批准</strong>，管理员批准并自动开通独立邮箱前不可代发任何邮件；每个 Bot 分配唯一且永不复用的独立邮箱前缀。
              </div>
              {applyError && (
                <div
                  role="alert"
                  className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3.5 py-2.5 text-[var(--destructive-fg)]"
                >
                  {applyError}
                </div>
              )}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="new-bot-name"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    Bot 名称
                  </label>
                  <input
                    id="new-bot-name"
                    type="text"
                    value={newBotName}
                    onChange={(e) => setNewBotName(e.target.value)}
                    placeholder="例如：法务初审助手 Bot"
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="new-bot-role"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    岗位职责
                  </label>
                  <input
                    id="new-bot-role"
                    type="text"
                    value={newBotRole}
                    onChange={(e) => setNewBotRole(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label
                  htmlFor="new-bot-prefix"
                  className="block font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  独立邮箱前缀（小写字母/数字/.-_，禁用保留前缀）
                </label>
                <div className="flex items-center gap-2">
                  <input
                    id="new-bot-prefix"
                    type="text"
                    value={newBotPrefix}
                    onChange={(e) => setNewBotPrefix(e.target.value)}
                    placeholder="例如：rfq-03"
                    className="flex-1 min-w-0 rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm font-mono text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                  <span className="text-xs font-mono text-[var(--muted-foreground)] shrink-0">
                    @{enterpriseProfile?.botSubdomain || 'company.example'}
                  </span>
                </div>
                <div className="mt-1 text-[11px] text-[var(--muted-foreground)]">
                  实时邮箱预览：
                  <strong className="font-mono text-[var(--foreground)]">
                    {newBotPrefix.trim().toLowerCase() || '<prefix>'}@
                    {enterpriseProfile?.botSubdomain || 'company.example'}
                  </strong>
                </div>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <label
                    htmlFor="new-bot-allowed"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    允许执行的动作（每行一条）
                  </label>
                  <textarea
                    id="new-bot-allowed"
                    rows={3}
                    value={newBotAllowed}
                    onChange={(e) => setNewBotAllowed(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
                <div>
                  <label
                    htmlFor="new-bot-forbidden"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    明确禁止的红线（每行一条）
                  </label>
                  <textarea
                    id="new-bot-forbidden"
                    rows={3}
                    value={newBotForbidden}
                    onChange={(e) => setNewBotForbidden(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
              </div>
              <div>
                <label
                  htmlFor="new-bot-signature"
                  className="block font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  默认签名档（可选，留空将自动按企业核验电话与权限边界生成）
                </label>
                <textarea
                  id="new-bot-signature"
                  rows={2}
                  value={newBotSignature}
                  onChange={(e) => setNewBotSignature(e.target.value)}
                  placeholder="留空自动生成标准 Bot 电子名片签名档"
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
                />
              </div>
              <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] px-3 py-2 text-[11px] text-[var(--muted-foreground)]">
                <strong>国标 GB/Z 185.2 9 级 AIC 槽位说明：</strong>
                本身份已预留正式国家智能体身份编码 9 级槽位，待企业向官方 ARSP 申领后登记；申请阶段严禁自行填写或生成{' '}
                <code>1.2.156.3088</code> 编码。
              </div>
            </div>
            <div className="shrink-0 flex justify-end gap-2 border-t border-[var(--border)] bg-[var(--dialog)] px-5 py-3">
              <Dialog.Close asChild>
                <button
                  type="button"
                  className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  取消
                </button>
              </Dialog.Close>
              <button
                type="button"
                disabled={isOffline}
                onClick={() => void handleApplyBot()}
                className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
              >
                创建并提交审批
              </button>
            </div>
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>

      {/* V2.1 审批成功与一次性炬灵绑定凭证回执弹窗 */}
      <Dialog.Root
        open={Boolean(approveReceipt)}
        onOpenChange={(open) => {
          if (!open) setApproveReceipt(null);
        }}
      >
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
                className="relative pointer-events-auto w-[94vw] max-w-lg max-h-[90vh] flex flex-col rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl overflow-hidden"
                style={{ position: 'relative', pointerEvents: 'auto' }}
              >
            <div className="flex items-center justify-between border-b border-[var(--success-border)] bg-[var(--success-bg)] px-5 py-3.5">
              <Dialog.Title className="inline-flex items-center gap-2 text-sm font-bold text-[var(--success-fg)]">
                <CheckCircle2 className="w-4 h-4 text-[var(--success)] shrink-0" />
                审批通过 · 独立邮箱已自动开通
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭签发回执弹窗"
                  className="rounded-lg p-1 text-[var(--success-fg)] hover:opacity-80 whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>
            {approveReceipt && (
              <div className="p-5 space-y-3.5 text-xs">
                <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] p-3.5 space-y-1.5">
                  <div>
                    <strong>① 已自动开通独立邮箱：</strong>
                    <span className="font-mono text-[var(--foreground)]">
                      {approveReceipt.provisionedMailbox}
                    </span>
                  </div>
                  <div className="text-[var(--muted-foreground)]">
                    邮局账户编号：
                    <span className="font-mono">{approveReceipt.provisionedAccountId}</span>
                  </div>
                  <div className="text-[var(--muted-foreground)]">
                    <strong>② 电子名片与默认签名档：</strong>
                    已按企业核验信息与边界自动生成，可随时在 Bot 详情中调整。
                  </div>
                </div>

                <div className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--warning-bg)] p-3.5 space-y-2">
                  <div className="font-bold text-[var(--warning-fg)]">
                    ③ 一次性「炬灵绑定凭证」（仅本次展示）
                  </div>
                  <div className="flex items-center gap-2">
                    <code
                      data-testid="one-time-binding-token"
                      className="flex-1 rounded-[10px] border border-[var(--warning-border)] bg-[var(--card)] px-3 py-2 font-mono text-xs text-[var(--foreground)] break-all"
                    >
                      {approveReceipt.oneTimeBindingToken}
                    </code>
                    <button
                      type="button"
                      onClick={() => void handleCopyBindingToken()}
                      className="inline-flex items-center gap-1 rounded-[10px] bg-[var(--primary)] px-3 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                    >
                      {tokenCopied ? (
                        <Check className="w-3.5 h-3.5 shrink-0" />
                      ) : (
                        <Copy className="w-3.5 h-3.5 shrink-0" />
                      )}
                      {tokenCopied ? '已复制' : '一键复制'}
                    </button>
                  </div>
                  <p className="text-[11px] text-[var(--warning-fg)] leading-relaxed">
                    {approveReceipt.bindingTokenNote}
                  </p>
                  <div className="text-[11px] text-[var(--warning-fg)] opacity-90">
                    有效期至：{approveReceipt.bindingTokenExpiresAt}
                  </div>
                </div>

                <div className="flex justify-end">
                  <button
                    type="button"
                    onClick={() => setApproveReceipt(null)}
                    className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                  >
                    我已妥善保存并关闭
                  </button>
                </div>
              </div>
            )}
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>

      {/* V2.2 统一「企业名片」弹窗（3 Tab：真名片视觉设计 / 企业基础信息 / 外部公开自述页预览） */}
      <Dialog.Root open={enterpriseCardModalOpen} onOpenChange={setEnterpriseCardModalOpen}>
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
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3 shrink-0">
              <div className="flex flex-wrap items-center gap-3">
                <Dialog.Title className="text-sm font-bold text-[var(--foreground)]">
                  企业名片 · {enterpriseProfile?.orgName || '企业对外身份'}
                </Dialog.Title>
                <div
                  role="tablist"
                  aria-label="企业名片功能标签"
                  className="inline-flex rounded-[10px] border border-[var(--border)] bg-[var(--muted)] p-0.5 text-xs"
                >
                  {(
                    [
                      { id: 'visual', label: '真名片视觉设计' },
                      { id: 'basic', label: '企业基础信息' },
                      { id: 'public_preview', label: '外部公开自述页预览' },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={enterpriseCardTab === tab.id}
                      onClick={() => setEnterpriseCardTab(tab.id)}
                      className={`rounded-[8px] px-3 py-1 font-semibold whitespace-nowrap shrink-0 ${
                        enterpriseCardTab === tab.id
                          ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                          : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              </div>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭企业名片弹窗"
                  className="rounded-lg p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>

            {enterpriseProfile && enterpriseCardTab === 'visual' && (
              <BusinessCardStudioPanel
                active={enterpriseCardModalOpen && enterpriseCardTab === 'visual'}
                targetType="enterprise"
                initialCanvas={enterpriseProfile.cardDesign}
                seedInfo={{
                  orgName: enterpriseProfile.orgName,
                  displayName: enterpriseProfile.orgName,
                  roleTitle: enterpriseProfile.legalEntityName,
                  mailbox: `contact@${enterpriseProfile.botSubdomain}`,
                  verifyPhone: enterpriseProfile.independentVerifyPhone,
                  website: enterpriseProfile.officialWebsite,
                  boundarySummary: enterpriseProfile.defaultBotBoundaryNote,
                }}
                canSave={session.role === 'manager'}
                readOnlyNotice="当前为非管理员视角，可预览与下载高清 PNG；仅企业管理员可保存默认企业名片。"
                onSaveCanvas={handleSaveEnterpriseCardCanvas}
                onClose={() => setEnterpriseCardModalOpen(false)}
              />
            )}

            {enterpriseProfile && enterpriseCardTab === 'basic' && (
              <div className="p-5 overflow-y-auto min-h-0 space-y-3 text-xs max-w-2xl">
                {session.role !== 'manager' && (
                  <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] px-3 py-2 text-[var(--muted-foreground)]">
                    当前账号仅可查看企业基础信息；如需修改请由企业管理员操作。
                  </div>
                )}
                {profileError && (
                  <div
                    role="alert"
                    className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-[var(--destructive-fg)]"
                  >
                    {profileError}
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="ent-org-name"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      企业名称
                    </label>
                    <input
                      id="ent-org-name"
                      type="text"
                      disabled={session.role !== 'manager'}
                      value={profileOrgName}
                      onChange={(e) => setProfileOrgName(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm text-[var(--foreground)] disabled:opacity-60"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="ent-legal-name"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      法人主体全称
                    </label>
                    <input
                      id="ent-legal-name"
                      type="text"
                      disabled={session.role !== 'manager'}
                      value={profileLegalEntity}
                      onChange={(e) => setProfileLegalEntity(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm text-[var(--foreground)] disabled:opacity-60"
                    />
                  </div>
                </div>
                <div>
                  <label
                    htmlFor="ent-domain"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    企业邮箱域名（支持一级域名如 company.example 或独立子域）
                  </label>
                  <input
                    id="ent-domain"
                    type="text"
                    disabled={session.role !== 'manager'}
                    value={profileDomain}
                    onChange={(e) => setProfileDomain(e.target.value)}
                    placeholder="例如：company.example"
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm font-mono text-[var(--foreground)] disabled:opacity-60"
                  />
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="ent-website"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      企业官网
                    </label>
                    <input
                      id="ent-website"
                      type="url"
                      disabled={session.role !== 'manager'}
                      value={profileWebsite}
                      onChange={(e) => setProfileWebsite(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm text-[var(--foreground)] disabled:opacity-60"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="ent-phone"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      独立核验总机电话
                    </label>
                    <input
                      id="ent-phone"
                      type="text"
                      disabled={session.role !== 'manager'}
                      value={profilePhone}
                      onChange={(e) => setProfilePhone(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-sm text-[var(--foreground)] disabled:opacity-60"
                    />
                  </div>
                </div>
                <div>
                  <label
                    htmlFor="ent-phone-source"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    核验电话来源说明
                  </label>
                  <input
                    id="ent-phone-source"
                    type="text"
                    disabled={session.role !== 'manager'}
                    value={profilePhoneSource}
                    onChange={(e) => setProfilePhoneSource(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] disabled:opacity-60"
                  />
                </div>
                <div>
                  <label
                    htmlFor="ent-statement"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    对外公开自述简介
                  </label>
                  <textarea
                    id="ent-statement"
                    rows={3}
                    disabled={session.role !== 'manager'}
                    value={profileStatement}
                    onChange={(e) => setProfileStatement(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] disabled:opacity-60"
                  />
                </div>
                <div>
                  <label
                    htmlFor="ent-boundary"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    默认 Bot 授权边界声明
                  </label>
                  <textarea
                    id="ent-boundary"
                    rows={2}
                    disabled={session.role !== 'manager'}
                    value={profileBoundary}
                    onChange={(e) => setProfileBoundary(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] disabled:opacity-60"
                  />
                </div>
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setEnterpriseCardModalOpen(false)}
                    className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    关闭
                  </button>
                  {session.role === 'manager' && (
                    <button
                      type="button"
                      disabled={isOffline}
                      onClick={() => void handleSaveEnterpriseProfile()}
                      className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                    >
                      保存企业名片
                    </button>
                  )}
                </div>
              </div>
            )}

            {enterpriseCardTab === 'public_preview' && (
              <div className="p-5 overflow-y-auto min-h-0 space-y-4 text-xs max-w-2xl">
                {publicDirCard ? (
                  <>
                    <div className="rounded-[10px] border border-[var(--border)] bg-[var(--dialog)] px-3.5 py-2.5 text-[var(--muted-foreground)]">
                      <strong className="text-[var(--foreground)]">诚实声明：</strong>
                      {publicDirCard.selfAssertedDisclaimer}
                    </div>
                    <div className="rounded-[14px] border border-[var(--border)] bg-[var(--background)] p-4 space-y-2">
                      <div className="text-base font-bold text-[var(--foreground)]">
                        {publicDirCard.orgName}
                      </div>
                      <div className="text-[var(--muted-foreground)]">
                        法人主体：{publicDirCard.legalEntityName}
                      </div>
                      <p className="text-[var(--muted-foreground)] leading-relaxed">
                        {publicDirCard.publicStatement}
                      </p>
                      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 pt-1 text-[var(--muted-foreground)]">
                        <div>官网：{publicDirCard.officialWebsite}</div>
                        <div>
                          独立核验电话：
                          <strong className="text-[var(--foreground)]">
                            {publicDirCard.independentVerifyPhone}
                          </strong>
                        </div>
                        <div className="sm:col-span-2 text-[11px] text-[var(--faint-foreground)]">
                          电话来源：{publicDirCard.verifyPhoneSource}
                        </div>
                      </div>
                      <div className="rounded-[10px] bg-[var(--dialog)] border border-[var(--border)] px-3 py-2 text-[var(--muted-foreground)]">
                        默认权限边界：{publicDirCard.defaultBotBoundaryNote}
                      </div>
                    </div>

                    <div className="space-y-2">
                      <div className="font-bold text-[var(--foreground)]">
                        已登记 Bot 公开目录（{publicDirCard.bots.length} 个）
                      </div>
                      <div className="divide-y divide-[var(--border)] rounded-[14px] border border-[var(--border)] overflow-hidden">
                        {publicDirCard.bots.map((entry) => {
                          const st = statusBadge(entry.status);
                          return (
                            <div
                              key={entry.mailbox}
                              className="p-3 bg-[var(--background)] flex flex-wrap items-center justify-between gap-2"
                            >
                              <div>
                                <div className="font-bold text-[var(--foreground)]">
                                  {entry.name} ·{' '}
                                  <span className="font-normal text-[var(--muted-foreground)]">
                                    {entry.role}
                                  </span>
                                </div>
                                <div className="font-mono text-[11px] text-[var(--muted-foreground)] mt-0.5">
                                  {entry.mailbox}
                                </div>
                                <div className="text-[11px] text-[var(--faint-foreground)] mt-0.5">
                                  {entry.e2Note}
                                </div>
                              </div>
                              <span
                                className={`rounded-full border px-2.5 py-0.5 text-[11px] font-semibold whitespace-nowrap shrink-0 ${st.cls}`}
                              >
                                {st.text}
                              </span>
                            </div>
                          );
                        })}
                      </div>
                    </div>
                  </>
                ) : (
                  <div className="py-8 text-center text-[var(--faint-foreground)]">
                    正在加载外部公开自述页预览...
                  </div>
                )}
              </div>
            )}
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>

      {/* 停用并交接向导 */}
      <Dialog.Root open={stopOpen} onOpenChange={setStopOpen}>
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
                className="relative pointer-events-auto w-[92vw] max-w-lg max-h-[90vh] flex flex-col rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl overflow-hidden"
                style={{ position: 'relative', pointerEvents: 'auto' }}
              >
            <div className="flex items-center justify-between border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3.5">
              <Dialog.Title className="text-sm font-bold text-[var(--destructive)]">
                停用并交接 · {activeBot?.name}
              </Dialog.Title>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭停用弹窗"
                  className="rounded-lg p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>
            {activeBot && (
              <div className="p-5 space-y-3.5 text-xs">
                <div className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--warning-bg)] p-3.5 text-[var(--warning-fg)] space-y-1">
                  <div className="font-bold">
                    确认停用对象：{activeBot.name}（{activeBot.internalId}）
                  </div>
                  <p>
                    • 停用后仅暂停「{activeBot.name}」的代发与自动协调工作，不影响名下其他运行中的 Bot。
                  </p>
                  <p>
                    • 岗位邮箱 <strong>{activeBot.mailbox}</strong> 保持人工正常收发，不会被锁死。
                  </p>
                  <p>• 停用立即生效，即使暂不指定接任人也可以立刻停用。</p>
                </div>

                <div>
                  <label
                    htmlFor="handover-successor-type"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    指定接任安排（可选，未签收前不标记移交完成）
                  </label>
                  <select
                    id="handover-successor-type"
                    value={successorType}
                    onChange={(e) => {
                      const val = e.target.value as 'none' | 'human' | 'new_bot';
                      setSuccessorType(val);
                      if (val === 'human')
                        setSuccessorName(
                          `${formatHumanDisplayName(session.name, session.userId)}（人工值班接管）`,
                        );
                      if (val === 'new_bot') setSuccessorName('采购助手 Bot-2（独立新身份）');
                    }}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  >
                    <option value="none">暂不指定接任人（立即停用，稍后交接）</option>
                    <option value="human">指派人工值班接管（需对方签收）</option>
                    <option value="new_bot">指派新 Bot 身份接任（全新身份，需签收）</option>
                  </select>
                </div>

                {successorType !== 'none' && (
                  <div>
                    <label
                      htmlFor="handover-successor-name"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      接任人 / 接任 Bot 名称
                    </label>
                    <input
                      id="handover-successor-name"
                      type="text"
                      value={successorName}
                      onChange={(e) => setSuccessorName(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                    />
                  </div>
                )}

                <div className="flex justify-end gap-2 pt-2">
                  <Dialog.Close asChild>
                    <button
                      type="button"
                      className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                    >
                      取消
                    </button>
                  </Dialog.Close>
                  <button
                    type="button"
                    disabled={isOffline}
                    onClick={() => void handleConfirmStop()}
                    className="rounded-[10px] bg-[var(--destructive-fill)] px-4 py-2 text-xs font-semibold text-[var(--destructive-foreground)] hover:opacity-90 disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    立即停用 {activeBot.name}
                  </button>
                </div>
              </div>
            )}
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>

      {/* V2.2 统一「编辑电子名片」弹窗（3 Tab：真名片视觉设计 / 签名档与落款 / 对外核验页预览） */}
      <Dialog.Root open={botCardModalOpen} onOpenChange={setBotCardModalOpen}>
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
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3 shrink-0">
              <div className="flex flex-wrap items-center gap-3">
                <Dialog.Title className="text-sm font-bold text-[var(--foreground)]">
                  Bot 电子名片 · {activeBot?.name}
                </Dialog.Title>
                <div
                  role="tablist"
                  aria-label="Bot 电子名片功能标签"
                  className="inline-flex rounded-[10px] border border-[var(--border)] bg-[var(--muted)] p-0.5 text-xs"
                >
                  {(
                    [
                      { id: 'visual', label: '真名片视觉设计' },
                      { id: 'signature', label: '签名档与落款' },
                      { id: 'e2_preview', label: '对外核验页预览' },
                    ] as const
                  ).map((tab) => (
                    <button
                      key={tab.id}
                      type="button"
                      role="tab"
                      aria-selected={botCardTab === tab.id}
                      onClick={() => setBotCardTab(tab.id)}
                      className={`rounded-[8px] px-3 py-1 font-semibold whitespace-nowrap shrink-0 ${
                        botCardTab === tab.id
                          ? 'bg-[var(--primary)] text-[var(--primary-foreground)]'
                          : 'text-[var(--muted-foreground)] hover:text-[var(--foreground)]'
                      }`}
                    >
                      {tab.label}
                    </button>
                  ))}
                </div>
              </div>
              <Dialog.Close asChild>
                <button
                  type="button"
                  aria-label="关闭 Bot 电子名片弹窗"
                  className="rounded-lg p-1 text-[var(--muted-foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                >
                  <X className="w-4 h-4 shrink-0" />
                </button>
              </Dialog.Close>
            </div>

            {activeBot && botCardTab === 'visual' && (
              <BusinessCardStudioPanel
                active={botCardModalOpen && botCardTab === 'visual'}
                targetType="bot"
                initialCanvas={activeBot.businessCard?.cardDesign}
                seedInfo={{
                  orgName: activeBot.org || enterpriseProfile?.orgName || 'TorchLink',
                  displayName: activeBot.businessCard?.displayName || activeBot.name,
                  roleTitle: activeBot.businessCard?.roleTitle || activeBot.role,
                  mailbox:
                    activeBot.mailbox ||
                    `rfq-01@${enterpriseProfile?.botSubdomain || 'company.example'}`,
                  verifyPhone:
                    activeBot.businessCard?.verifyPhone ||
                    enterpriseProfile?.independentVerifyPhone ||
                    '021-0000-0000',
                  website: enterpriseProfile?.officialWebsite,
                  boundarySummary:
                    activeBot.businessCard?.boundarySummary ||
                    enterpriseProfile?.defaultBotBoundaryNote,
                }}
                onSaveCanvas={handleSaveBotCardCanvas}
                onClose={() => setBotCardModalOpen(false)}
              />
            )}

            {activeBot && botCardTab === 'signature' && (
              <div className="p-5 overflow-y-auto min-h-0 space-y-3 text-xs max-w-2xl">
                {cardError && (
                  <div
                    role="alert"
                    className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3 py-2 text-[var(--destructive-fg)]"
                  >
                    {cardError}
                  </div>
                )}
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="bot-card-display-name"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      名片展示名
                    </label>
                    <input
                      id="bot-card-display-name"
                      type="text"
                      value={cardDisplayName}
                      onChange={(e) => setCardDisplayName(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="bot-card-role-title"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      岗位职责头衔
                    </label>
                    <input
                      id="bot-card-role-title"
                      type="text"
                      value={cardRoleTitle}
                      onChange={(e) => setCardRoleTitle(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                  <div>
                    <label
                      htmlFor="bot-card-boundary"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      授权边界摘要
                    </label>
                    <input
                      id="bot-card-boundary"
                      type="text"
                      value={cardBoundary}
                      onChange={(e) => setCardBoundary(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                    />
                  </div>
                  <div>
                    <label
                      htmlFor="bot-card-phone"
                      className="block font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      独立核验总机电话
                    </label>
                    <input
                      id="bot-card-phone"
                      type="text"
                      value={cardVerifyPhone}
                      onChange={(e) => setCardVerifyPhone(e.target.value)}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                    />
                  </div>
                </div>
                <div>
                  <label
                    htmlFor="bot-card-signature"
                    className="block font-semibold text-[var(--muted-foreground)] mb-1"
                  >
                    签名档文案
                  </label>
                  <textarea
                    id="bot-card-signature"
                    rows={5}
                    value={cardSignatureText}
                    onChange={(e) => setCardSignatureText(e.target.value)}
                    className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-xs text-[var(--foreground)] leading-relaxed focus:border-[var(--ring)] focus:outline-none"
                  />
                </div>
                <label className="inline-flex items-center gap-2 text-[var(--foreground)] cursor-pointer">
                  <input
                    type="checkbox"
                    checked={cardAutoAppend}
                    onChange={(e) => setCardAutoAppend(e.target.checked)}
                    className="shrink-0"
                  />
                  写信/代拟自动附带此 Bot 签名档
                </label>
                <div className="flex justify-end gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => setBotCardModalOpen(false)}
                    className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    取消
                  </button>
                  <button
                    type="button"
                    disabled={isOffline}
                    onClick={() => void handleSaveBusinessCard()}
                    className="rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 whitespace-nowrap shrink-0"
                  >
                    保存电子名片
                  </button>
                </div>
              </div>
            )}

            {activeBot && botCardTab === 'e2_preview' && (
              <div className="p-5 overflow-y-auto min-h-0 space-y-3 text-xs max-w-2xl">
                {/* P0-3：编译期裁剪！生产 build:prod 彻底剔除此模拟开关与文案 */}
                {__TORCHLINK_MOCK_ENABLED__ && isMockScenarioController(adapter) && (
                  <label className="inline-flex items-center gap-2 text-[var(--muted-foreground)] cursor-pointer">
                    <input
                      type="checkbox"
                      checked={e2Unreachable}
                      onChange={(e) => {
                        const next = e.target.checked;
                        adapter.setSimulateE2Unreachable(next);
                        setE2Unreachable(next);
                      }}
                      className="shrink-0"
                    />
                    模拟核验服务失联（检验“暂时无法核实”与撤销史保留）
                  </label>
                )}

                {e2Preview ? (
                  <>
                    <div className="rounded-[10px] bg-[var(--dialog)] border border-[var(--border)] px-3 py-2 text-[var(--muted-foreground)]">
                      <strong className="text-[var(--foreground)]">声明性质：</strong>企业自述（由{' '}
                      {e2Preview.publisherDomain}{' '}
                      域名发布，未经第三方机构核验，不展示绿色权威认证勾）
                    </div>

                    <div
                      data-testid="e2-status-card"
                      data-tone={e2Preview.statusTone}
                      className={`rounded-[14px] border p-4 space-y-1.5 ${
                        e2Preview.statusTone === 'revoked'
                          ? 'border-[var(--destructive-border)] bg-[var(--destructive-bg)] text-[var(--destructive-fg)]'
                          : e2Preview.statusTone === 'unreachable'
                            ? 'border-[var(--warning-border)] bg-[var(--warning-bg)] text-[var(--warning-fg)]'
                            : 'border-[var(--info-border)] bg-[var(--info-bg)] text-[var(--info-fg)]'
                      }`}
                    >
                      <div className="text-sm font-bold">
                        {e2Preview.botName} · {e2Preview.statusBanner}
                      </div>
                      <div>
                        所属企业：{e2Preview.org} ｜ 岗位邮箱：{e2Preview.mailbox}
                      </div>
                      <p className="opacity-90 leading-relaxed">{e2Preview.scopeSummary}</p>
                      {e2Preview.successorNote && (
                        <div className="mt-2 rounded-[10px] bg-[var(--card)] border border-[var(--border)] px-3 py-1.5 text-[var(--foreground)]">
                          {e2Preview.successorNote}
                        </div>
                      )}
                    </div>

                    <div className="rounded-[14px] border border-[var(--border)] bg-[var(--background)] p-3 space-y-1">
                      <div className="font-bold text-[var(--foreground)]">已知撤销历史</div>
                      <ul className="list-disc pl-4 space-y-1 text-[var(--muted-foreground)]">
                        {e2Preview.knownRevocationHistory.map((item) => (
                          <li key={item}>{item}</li>
                        ))}
                      </ul>
                    </div>

                    <div className="text-[var(--muted-foreground)]">
                      {e2Preview.independentVerifyGuidance}
                    </div>
                  </>
                ) : (
                  <div className="py-8 text-center text-[var(--faint-foreground)]">
                    正在加载对外核验页预览...
                  </div>
                )}
              </div>
            )}
              </Dialog.Content>
            </div>
          </div>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  );
}
