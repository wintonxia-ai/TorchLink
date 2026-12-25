import { useEffect, useMemo, useRef, useState } from 'react';
import * as Dialog from '@radix-ui/react-dialog';
import {
  compileVisualMailTemplateToHtml,
  formatActionErrorMessage,
  IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
  isMockScenarioController,
  useHost,
  type BotIdentityRecord,
  type ComposeRequestPreset,
  type DraftVendorOverride,
  type MailAttachment,
  type MailTemplate,
  type PreSendCheckResult,
} from '@torchlink/core-sdk';
import { AlertTriangle, Check, Eye, FileText, Paperclip, Send, ShieldAlert, X } from 'lucide-react';
import { formatHumanDisplayName } from '../utils/display-name';

export interface ComposeDialogProps {
  open: boolean;
  preset: ComposeRequestPreset | null;
  onOpenChange: (open: boolean) => void;
  onSentOrSaved: (info?: {
    createdThreadId?: string;
    savedDraftId?: string;
    threadId?: string;
    revision?: string;
    message?: string;
  }) => void;
  theme?: 'light' | 'dark';
  hostTokensInherited?: boolean;
  portalContainer?: HTMLElement | null;
}

const PRE_SEND_CHECK_DEBOUNCE_MS = 350;
const STRUCTURALLY_VALID_EMAIL_RE = /^[^\s@<>(),;:"\\]+@[^\s@<>(),;:"\\]+\.[^\s@<>(),;:"\\]{2,}$/;

function isStructurallyValidEmail(raw: string): boolean {
  const trimmed = raw.trim();
  if (!trimmed || trimmed.length > 254 || trimmed.includes('..')) return false;
  return STRUCTURALLY_VALID_EMAIL_RE.test(trimmed);
}

function parseRecipientTokens(raw: string): string[] {
  return raw
    .split(/[,;，；\s]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function parseRecipients(raw: string): string[] {
  return parseRecipientTokens(raw).filter(isStructurallyValidEmail);
}

function isAbortError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { name?: unknown; code?: unknown };
  return e.name === 'AbortError' || e.code === 'ABORT_ERR';
}

export function ComposeDialog({
  open,
  preset,
  onOpenChange,
  onSentOrSaved,
  theme,
  hostTokensInherited: propHostTokensInherited,
  portalContainer,
}: ComposeDialogProps) {
  const {
    adapter,
    session,
    controlPlaneHealth,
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
  const effectivePortalContainer = portalContainer ?? undefined;
  const isOffline = controlPlaneHealth.status === 'offline';

  const [bots, setBots] = useState<BotIdentityRecord[]>([]);
  const [templates, setTemplates] = useState<MailTemplate[]>([]);
  const [selectedTemplateId, setSelectedTemplateId] = useState('');
  const [showVisualPreview, setShowVisualPreview] = useState(false);
  const [appendBotSignature, setAppendBotSignature] = useState(false);
  const [draftId, setDraftId] = useState<string>('');
  const [senderMode, setSenderMode] = useState<'human' | 'bot'>('human');
  const [selectedBotId, setSelectedBotId] = useState<string>('');
  const [to, setTo] = useState('');
  const [cc, setCc] = useState('');
  const [subject, setSubject] = useState('');
  const [body, setBody] = useState('');
  const [quotedText, setQuotedText] = useState('');
  const [attachments, setAttachments] = useState<MailAttachment[]>([]);
  const [botOriginated, setBotOriginated] = useState(false);

  const [checkResult, setCheckResult] = useState<PreSendCheckResult | null>(null);
  const [preCheckStale, setPreCheckStale] = useState(false);
  const [vendorEdits, setVendorEdits] = useState<Record<string, DraftVendorOverride>>({});
  const [incompleteRestore, setIncompleteRestore] = useState(false);
  const [activeVendorTab, setActiveVendorTab] = useState<string>('');
  const [showHighRiskQuote, setShowHighRiskQuote] = useState(false);
  const [simulateUnknown, setSimulateUnknown] = useState(false);

  const [submitting, setSubmitting] = useState(false);
  const [idempotencyKey, setIdempotencyKey] = useState('');
  const [unknownLocked, setUnknownLocked] = useState(false);
  const [dirty, setDirty] = useState(false);
  const [autoSaveStatus, setAutoSaveStatus] = useState<string | null>(null);
  const [feedback, setFeedback] = useState<{ tone: 'info' | 'warn' | 'error'; text: string } | null>(
    null,
  );

  // Track previous shared fields + sender identity + Bot signature so ANY shared change revokes humanConfirmed
  const prevSharedRef = useRef<{
    subject: string;
    body: string;
    attKey: string;
    senderKey: string;
    sigText: string;
  }>({
    subject: '',
    body: '',
    attKey: '',
    senderKey: 'human',
    sigText: '',
  });
  const initializedRef = useRef(false);
  const draftIdRef = useRef<string>('');
  const preCheckStaleRef = useRef(false);
  const preCheckSeqRef = useRef(0);
  const preCheckTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const preCheckAbortRef = useRef<AbortController | null>(null);

  const cancelPendingPreCheck = (bumpSeq = true) => {
    if (preCheckTimerRef.current !== null) {
      clearTimeout(preCheckTimerRef.current);
      preCheckTimerRef.current = null;
    }
    if (preCheckAbortRef.current) {
      preCheckAbortRef.current.abort();
      preCheckAbortRef.current = null;
    }
    if (bumpSeq) {
      preCheckSeqRef.current += 1;
    }
  };

  useEffect(() => {
    if (!open) return;
    let active = true;
    void Promise.all([
      adapter.listBots().catch(() => [] as BotIdentityRecord[]),
      adapter.listMailTemplates().catch(() => [] as MailTemplate[]),
    ]).then(([list, tplList]) => {
      if (!active) return;
      setBots(list);
      setTemplates(tplList);
      const defaultActiveBot = list.find((b) => b.status === 'active');
      if (preset?.botId) {
        setSelectedBotId(preset.botId);
      } else if (defaultActiveBot) {
        setSelectedBotId(defaultActiveBot.id);
      }
    });
    return () => {
      active = false;
    };
  }, [open, adapter, preset?.botId]);

  const selectedBot = useMemo(
    () => bots.find((b) => b.id === selectedBotId),
    [bots, selectedBotId],
  );

  const humanDisplayName = useMemo(
    () => formatHumanDisplayName(session.name, session.userId),
    [session.name, session.userId],
  );

  const hasBotSenderIdentities = useMemo(
    () =>
      senderMode === 'bot' ||
      bots.some((b) => b.status === 'active' || b.status === 'pending_approval'),
    [bots, senderMode],
  );

  const activeSenderMailbox =
    senderMode === 'bot' ? selectedBot?.mailbox || '尚未选择代发 Bot' : session.mailboxAddress;

  // When switching senderMode or selectedBot, sync appendBotSignature strictly from Bot's businessCard (never leak into human mode)
  useEffect(() => {
    if (senderMode !== 'bot') {
      setAppendBotSignature(false);
      return;
    }
    setAppendBotSignature(Boolean(selectedBot?.businessCard?.autoAppendSignature && selectedBot?.businessCard?.signatureText));
  }, [senderMode, selectedBot?.id, selectedBot?.businessCard?.autoAppendSignature, selectedBot?.businessCard?.signatureText]);

  // Reset form strictly from preset on open (restoring perVendorOverrides faithfully for P0-1)
  useEffect(() => {
    if (!open) {
      initializedRef.current = false;
      cancelPendingPreCheck(true);
      preCheckStaleRef.current = false;
      setPreCheckStale(false);
      return;
    }
    cancelPendingPreCheck(true);
    preCheckStaleRef.current = false;
    setPreCheckStale(false);
    const isFreshNew = !preset || (preset.mode === 'new' && !preset.draftId);
    const nextTo = preset?.to ?? '';
    const nextSubj = preset?.subject ?? '';
    const nextBody = preset?.body ?? '';
    const nextAtts = preset?.attachments ? preset.attachments.map((a) => ({ ...a })) : [];

    const resolvedSenderMode: 'human' | 'bot' = isFreshNew ? 'human' : preset?.senderMode || 'human';
    const nextDraftId =
      preset?.draftId?.trim() || `draft_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    draftIdRef.current = nextDraftId;
    setDraftId(nextDraftId);
    setSenderMode(resolvedSenderMode);
    setTo(nextTo);
    setCc(preset?.cc ?? '');
    setSubject(nextSubj);
    setBody(nextBody);
    setSelectedTemplateId('');
    setShowVisualPreview(false);
    setQuotedText(preset?.quotedText ?? '');
    setAttachments(nextAtts);
    setBotOriginated(Boolean(preset?.botOriginated));
    setCheckResult(null);

    // P0-1：从草稿恢复每封独立正文、独立附件与独立审核状态（按字段解耦）
    const rawRestored: Record<string, DraftVendorOverride> = preset?.perVendorOverrides
      ? structuredClone(preset.perVendorOverrides)
      : {};
    const restoredOverrides: Record<string, DraftVendorOverride> = {};
    for (const [email, entry] of Object.entries(rawRestored)) {
      const subjectCustomized = Boolean(entry.subjectCustomized);
      const bodyCustomized = Boolean(entry.bodyCustomized ?? (entry.customized && !entry.subjectCustomized && !entry.attachmentsCustomized));
      const attachmentsCustomized = Boolean(entry.attachmentsCustomized);
      restoredOverrides[email] = {
        ...entry,
        subjectCustomized,
        bodyCustomized,
        attachmentsCustomized,
        customized: subjectCustomized || bodyCustomized || attachmentsCustomized,
        // 未独立定制附件的收件人始终与草稿当前共用附件保持同步
        attachments: attachmentsCustomized
          ? entry.attachments.map((a) => ({ ...a }))
          : nextAtts.map((a) => ({ ...a })),
      };
    }
    const parsedRecs = parseRecipients(nextTo);
    const hasPartialOverride =
      preset?.perVendorOverrides !== undefined &&
      parsedRecs.length >= 2 &&
      parsedRecs.some((r) => !restoredOverrides[r]);

    setVendorEdits(restoredOverrides);
    setIncompleteRestore(hasPartialOverride);
    setActiveVendorTab(parsedRecs[0] || '');
    setShowHighRiskQuote(false);
    setSimulateUnknown(false);
    if (__TORCHLINK_MOCK_ENABLED__ && isMockScenarioController(adapter)) {
      adapter.setSimulateNextSendUnknown(false);
    }
    setSubmitting(false);
    setUnknownLocked(false);
    setDirty(false);
    setAutoSaveStatus(null);
    setFeedback(
      hasPartialOverride
        ? {
            tone: 'warn',
            text: '草稿分家数据恢复不完整，已禁止直接发送，请逐封核对并重新确认后再发。',
          }
        : null,
    );
    setIdempotencyKey(`idem_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`);
    const initialBot = preset?.botId ? bots.find((b) => b.id === preset.botId) : undefined;
    const initialSig =
      resolvedSenderMode === 'bot' && initialBot?.businessCard?.autoAppendSignature
        ? initialBot.businessCard.signatureText.trim()
        : '';
    prevSharedRef.current = {
      subject: nextSubj,
      body: nextBody,
      attKey: nextAtts.map((a) => `${a.id}:${a.sha256}`).join(','),
      senderKey: resolvedSenderMode === 'bot' ? `bot:${preset?.botId || ''}` : 'human',
      sigText: initialSig,
    };
    initializedRef.current = true;
  }, [open, preset, adapter]);

  const rawRecipientTokens = useMemo(() => parseRecipientTokens(to), [to]);
  const recipients = useMemo(
    () => rawRecipientTokens.filter(isStructurallyValidEmail),
    [rawRecipientTokens],
  );
  const sharedAttKey = useMemo(
    () => attachments.map((a) => `${a.id}:${a.sha256}`).join(','),
    [attachments],
  );

  const activeBotSignatureText = useMemo(() => {
    if (senderMode !== 'bot' || !appendBotSignature) return '';
    return selectedBot?.businessCard?.signatureText?.trim() || '';
  }, [senderMode, appendBotSignature, selectedBot]);

  const effectiveSenderKey = senderMode === 'bot' ? `bot:${selectedBotId}` : 'human';

  // 按字段解耦同步共用主题/正文/附件 + 发件身份/Bot/签名档变更强撤回确认态（P0-1 + P1-5）：
  // - 仅改过独立正文的收件人，在共用附件增删时必须同步更新附件、保留其独立正文，并撤销已确认状态要求重新核查
  // - 只要发件身份（human/bot）、所选 Bot 或自动签名档开关/文案发生任何变化，立即撤回全体 humanConfirmed 并要求重审
  useEffect(() => {
    if (!open || !initializedRef.current) return;
    const prev = prevSharedRef.current;
    const subjectChanged = prev.subject !== subject;
    const bodyChanged = prev.body !== body;
    const attChanged = prev.attKey !== sharedAttKey;
    const senderOrSigChanged =
      prev.senderKey !== effectiveSenderKey || prev.sigText !== activeBotSignatureText;
    if (!subjectChanged && !bodyChanged && !attChanged && !senderOrSigChanged) return;

    prevSharedRef.current = {
      subject,
      body,
      attKey: sharedAttKey,
      senderKey: effectiveSenderKey,
      sigText: activeBotSignatureText,
    };
    setVendorEdits((current) => {
      if (Object.keys(current).length === 0) return current;
      const next: Record<string, DraftVendorOverride> = {};
      for (const [email, v] of Object.entries(current)) {
        const syncSubject = subjectChanged && !v.subjectCustomized;
        const syncBody = bodyChanged && !v.bodyCustomized;
        const syncAtt = attChanged && !v.attachmentsCustomized;
        if (!syncSubject && !syncBody && !syncAtt && !senderOrSigChanged) {
          next[email] = v;
          continue;
        }
        const wasConfirmed = v.humanConfirmed;
        next[email] = {
          ...v,
          subject: syncSubject ? subject : v.subject,
          body: syncBody ? body : v.body,
          attachments: syncAtt ? attachments.map((a) => ({ ...a })) : v.attachments,
          humanConfirmed: false,
          // 共用附件变更或发件身份/Bot/签名档变更时，曾已确认或已定制项必须恢复为待重新核查
          needsRecheck:
            v.needsRecheck ||
            (syncAtt && (wasConfirmed || v.bodyCustomized || v.subjectCustomized)) ||
            (senderOrSigChanged && (wasConfirmed || v.bodyCustomized || v.subjectCustomized)),
        };
      }
      return next;
    });
  }, [
    open,
    subject,
    body,
    sharedAttKey,
    attachments,
    effectiveSenderKey,
    activeBotSignatureText,
  ]);

  const composeEffectiveBody = (rawBody: string, includeQuote = true): string => {
    let composed = rawBody;
    if (activeBotSignatureText && !composed.includes(activeBotSignatureText)) {
      composed = composed.trim()
        ? `${composed.trimEnd()}\n\n${activeBotSignatureText}`
        : activeBotSignatureText;
    }
    if (includeQuote && quotedText) {
      composed = `${composed}\n\n--- 原邮件引文 ---\n${quotedText}`;
    }
    return composed;
  };

  const handleApplyTemplate = (templateId: string) => {
    setSelectedTemplateId(templateId);
    if (!templateId) return;
    const tpl = templates.find((t) => t.id === templateId);
    if (!tpl) return;
    setSubject(tpl.subjectTemplate);
    setBody(tpl.bodyTemplate);
    setDirty(true);
    if (senderMode === 'bot' && selectedBot?.businessCard?.signatureText) {
      setAppendBotSignature(tpl.appendBotSignature);
    }
    // Safety invariant: applying a template over multi-vendor drafts MUST revoke prior confirmations and trigger recheck!
    setVendorEdits((current) => {
      if (Object.keys(current).length === 0) return current;
      const next: Record<string, DraftVendorOverride> = {};
      for (const [email, v] of Object.entries(current)) {
        const hadPriorConfirmOrCustom =
          v.humanConfirmed || v.subjectCustomized || v.bodyCustomized;
        next[email] = {
          ...v,
          subject: v.subjectCustomized ? v.subject : tpl.subjectTemplate,
          body: v.bodyCustomized ? v.body : tpl.bodyTemplate,
          humanConfirmed: false,
          needsRecheck: v.needsRecheck || hadPriorConfirmOrCustom,
        };
      }
      return next;
    });
  };

  const buildFieldOverrides = (edits: Record<string, DraftVendorOverride>) => {
    const result: Record<string, { subject?: string; body?: string; attachments?: MailAttachment[] }> =
      {};
    for (const [email, v] of Object.entries(edits)) {
      const entry: { subject?: string; body?: string; attachments?: MailAttachment[] } = {};
      if (v.subjectCustomized) entry.subject = v.subject;
      if (v.bodyCustomized) entry.body = composeEffectiveBody(v.body, false);
      if (v.attachmentsCustomized) entry.attachments = v.attachments;
      if (Object.keys(entry).length > 0) {
        result[email] = entry;
      }
    }
    return result;
  };

  // Run pre-send check (freezes 11-item approval binding snapshot on adapter)
  const overridesSignature = useMemo(
    () =>
      JSON.stringify(
        Object.entries(vendorEdits).map(([k, v]) => [
          k,
          v.subjectCustomized,
          v.bodyCustomized,
          v.attachmentsCustomized,
          v.subject,
          v.body,
          v.attachments.map((a) => `${a.id}:${a.sha256}`),
          v.needsRecheck,
        ]),
      ),
    [vendorEdits],
  );

  const applyPreSendCheckResult = (res: PreSendCheckResult) => {
    preCheckStaleRef.current = false;
    setPreCheckStale(false);
    setCheckResult(res);
    if (res.isCrossVendorRfq) {
      setVendorEdits((prev) => {
        const next: Record<string, DraftVendorOverride> = {};
        for (const item of res.isolatedPreviews) {
          const existing = prev[item.recipientEmail];
          if (existing) {
            // P1-5: vendorEdits[email].body 仅存不含自动签名档与引文的纯正文！
            // 严禁把已拼接签名档的 item.body 回写进状态，彻底消除切回人类残留签名或切 Bot 双签名叠加
            next[item.recipientEmail] = {
              ...existing,
              subject: existing.subjectCustomized ? existing.subject : subject,
              body: existing.bodyCustomized ? existing.body : body,
              attachments: existing.attachmentsCustomized
                ? existing.attachments
                : item.attachments.map((a) => ({ ...a })),
              systemChecked: item.systemChecked,
            };
          } else {
            // 新生成的多家分封：系统检查通过 ≠ 本人已确认（R-P1-3），且仅存纯正文
            next[item.recipientEmail] = {
              subject,
              body,
              attachments: item.attachments.map((a) => ({ ...a })),
              customized: false,
              subjectCustomized: false,
              bodyCustomized: false,
              attachmentsCustomized: false,
              systemChecked: item.systemChecked,
              humanConfirmed: false,
              needsRecheck: false,
            };
          }
        }
        return next;
      });
      setActiveVendorTab((prevTab) =>
        res.isolatedPreviews.some((p) => p.recipientEmail === prevTab)
          ? prevTab
          : res.isolatedPreviews[0]?.recipientEmail || '',
      );
    }
  };

  const effectiveBotIdForPreCheck = senderMode === 'bot' ? selectedBotId : '';

  useEffect(() => {
    if (!open) {
      cancelPendingPreCheck(true);
      return;
    }

    // V2.14: Immediately invalidate pending debounce timer & in-flight request on any input change
    cancelPendingPreCheck(true);

    if (recipients.length === 0) {
      preCheckStaleRef.current = false;
      setPreCheckStale(false);
      setCheckResult(null);
      return;
    }

    // Mark current pre-send-check result stale immediately to prevent stale actionId reuse
    preCheckStaleRef.current = true;
    setPreCheckStale(true);

    const overridesForCheck = buildFieldOverrides(vendorEdits);
    const requestPayload = {
      draftId,
      threadId: preset?.threadId,
      senderMode,
      botId: senderMode === 'bot' ? selectedBotId : undefined,
      recipients,
      cc: cc ? parseRecipients(cc) : [],
      subject,
      body: composeEffectiveBody(body, true),
      quotedText,
      attachments,
      perVendorOverrides: Object.keys(overridesForCheck).length ? overridesForCheck : undefined,
    };

    preCheckTimerRef.current = setTimeout(() => {
      preCheckTimerRef.current = null;
      const reqSeq = ++preCheckSeqRef.current;
      const controller = new AbortController();
      preCheckAbortRef.current = controller;

      void adapter
        .preSendCheck(requestPayload, { signal: controller.signal })
        .then((res) => {
          if (reqSeq !== preCheckSeqRef.current || controller.signal.aborted) return;
          if (preCheckAbortRef.current === controller) {
            preCheckAbortRef.current = null;
          }
          applyPreSendCheckResult(res);
        })
        .catch((err) => {
          if (
            reqSeq !== preCheckSeqRef.current ||
            controller.signal.aborted ||
            isAbortError(err)
          ) {
            return;
          }
          if (preCheckAbortRef.current === controller) {
            preCheckAbortRef.current = null;
          }
          setFeedback({
            tone: 'error',
            text: formatActionErrorMessage(err, '发前核查失败，请稍后重试'),
          });
        });
    }, PRE_SEND_CHECK_DEBOUNCE_MS);

    return () => {
      cancelPendingPreCheck(true);
    };
  }, [
    open,
    adapter,
    draftId,
    preset?.threadId,
    senderMode,
    effectiveBotIdForPreCheck,
    to,
    recipients.join(','),
    cc,
    subject,
    body,
    activeBotSignatureText,
    quotedText,
    sharedAttKey,
    overridesSignature,
  ]);

  const selectedTemplate = useMemo(
    () => templates.find((t) => t.id === selectedTemplateId) ?? null,
    [templates, selectedTemplateId],
  );

  const compiledVisualPreviewHtml = useMemo(() => {
    if (!selectedTemplate?.visualDesign) return null;
    try {
      return compileVisualMailTemplateToHtml(selectedTemplate.visualDesign);
    } catch {
      return null;
    }
  }, [selectedTemplate]);

  const buildDraftPayload = () => {
    const effectiveDraftId =
      draftId.trim() ||
      draftIdRef.current ||
      preset?.draftId?.trim() ||
      `draft_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`;
    if (!draftIdRef.current) {
      draftIdRef.current = effectiveDraftId;
    }
    return {
      id: effectiveDraftId,
      mode: preset?.mode || 'new',
      threadId: preset?.threadId?.trim() ? preset.threadId.trim() : undefined,
      senderMode,
      // Bug-3 fix: NEVER pass empty string botId (triggers PG FK violation on compose_drafts.bot_id)
      botId: senderMode === 'bot' && selectedBotId.trim() ? selectedBotId.trim() : undefined,
      to: to ?? '',
      cc: cc.trim() ? cc.trim() : undefined,
      subject: subject ?? '',
      body: body ?? '',
      quotedText: quotedText.trim() ? quotedText : undefined,
      attachments,
      botOriginated,
      approvedByHuman: false,
      // P0-1：完整持久化每封独立正文、独立附件与审核状态
      perVendorOverrides: Object.keys(vendorEdits).length > 0 ? vendorEdits : undefined,
    };
  };

  const hasAnyContent = Boolean(
    to.trim() || subject.trim() || body.trim() || attachments.length > 0,
  );

  // R-P1-1：输入后自动保存草稿（防抖 600ms，跳过离线态并防止过时闭包/空 draftId）
  useEffect(() => {
    if (!open || !dirty || !hasAnyContent || isOffline) return;
    let cancelled = false;
    const handle = setTimeout(() => {
      const payload = buildDraftPayload();
      void adapter
        .saveDraft(payload)
        .then((saved) => {
          if (cancelled) return;
          if (saved?.id && saved.id !== draftIdRef.current) {
            draftIdRef.current = saved.id;
            setDraftId(saved.id);
          }
          setAutoSaveStatus('已自动保存草稿');
          setDirty(false);
          onSentOrSaved({
            savedDraftId: saved?.id || payload.id,
            threadId: saved?.threadId ?? payload.threadId,
            revision: saved?.updatedAt,
          });
        })
        .catch((err) => {
          if (cancelled) return;
          const detail = formatActionErrorMessage(err, '草稿保存失败');
          setAutoSaveStatus(`自动保存失败（${detail}），请点击“存草稿”重试`);
          setFeedback({
            tone: 'error',
            text: `自动保存草稿失败：${detail}`,
          });
        });
    }, 600);
    return () => {
      cancelled = true;
      clearTimeout(handle);
    };
  }, [
    open,
    dirty,
    hasAnyContent,
    isOffline,
    draftId,
    senderMode,
    selectedBotId,
    to,
    cc,
    subject,
    body,
    sharedAttKey,
    overridesSignature,
  ]);

  const handleEditSingleVendor = (email: string, field: 'subject' | 'body', value: string) => {
    setDirty(true);
    setVendorEdits((prev) => {
      const current = prev[email] || {
        subject,
        body,
        attachments: attachments.map((a) => ({ ...a })),
        customized: false,
        subjectCustomized: false,
        bodyCustomized: false,
        attachmentsCustomized: false,
        systemChecked: true,
        humanConfirmed: false,
        needsRecheck: false,
      };
      const subjectCustomized = field === 'subject' ? true : current.subjectCustomized;
      const bodyCustomized = field === 'body' ? true : current.bodyCustomized;
      return {
        ...prev,
        [email]: {
          ...current,
          [field]: value,
          subjectCustomized,
          bodyCustomized,
          customized: subjectCustomized || bodyCustomized || current.attachmentsCustomized,
          // 改一封仅要求该封重审，且重置本人确认（不影响其他已确认封，也不固化未改过的附件）
          needsRecheck: true,
          humanConfirmed: false,
        },
      };
    });
  };

  const handleRecheckSingleVendor = async (email: string) => {
    const edited = vendorEdits[email];
    if (!edited) return;
    const effectiveSubject = edited.subjectCustomized ? edited.subject : subject;
    const effectiveBody = edited.bodyCustomized ? edited.body : body;
    const effectiveAttachments = edited.attachmentsCustomized ? edited.attachments : attachments;
    try {
      const singleCheck = await adapter.preSendCheck({
        draftId,
        senderMode,
        botId: senderMode === 'bot' ? selectedBotId : undefined,
        recipients: [email],
        subject: effectiveSubject,
        body: composeEffectiveBody(effectiveBody, false),
        attachments: effectiveAttachments,
      });
      setDirty(true);
      setVendorEdits((prev) => ({
        ...prev,
        [email]: {
          ...prev[email],
          subject: effectiveSubject,
          body: effectiveBody,
          attachments: effectiveAttachments.map((a) => ({ ...a })),
          needsRecheck: false,
          systemChecked: singleCheck.canSendImmediately,
          humanConfirmed: singleCheck.canSendImmediately,
        },
      }));
      if (singleCheck.highRiskDualApproval) {
        setCheckResult((prev) =>
          prev
            ? {
                ...prev,
                canSendImmediately: false,
                blockedReason: singleCheck.blockedReason,
                highRiskDualApproval: singleCheck.highRiskDualApproval,
              }
            : singleCheck,
        );
      }
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: `重新核查失败：${formatActionErrorMessage(err, '请稍后重试')}`,
      });
    }
  };

  const handleConfirmSingleVendor = (email: string) => {
    setDirty(true);
    setIncompleteRestore(false);
    setVendorEdits((prev) => {
      const current = prev[email];
      if (!current || current.needsRecheck || !current.systemChecked) return prev;
      return {
        ...prev,
        [email]: {
          ...current,
          humanConfirmed: true,
        },
      };
    });
  };

  const isCrossVendor = Boolean(
    checkResult?.isCrossVendorRfq && checkResult.isolatedPreviews.length >= 2,
  );
  const anyVendorNeedsRecheck =
    isCrossVendor && Object.values(vendorEdits).some((v) => v.needsRecheck);
  const allVendorsConfirmed =
    !isCrossVendor ||
    (checkResult!.isolatedPreviews.length > 0 &&
      checkResult!.isolatedPreviews.every((p) => {
        const st = vendorEdits[p.recipientEmail];
        return Boolean(st && st.systemChecked && !st.needsRecheck && st.humanConfirmed);
      }));

  const handleSaveDraft = async (): Promise<boolean> => {
    try {
      const saved = await adapter.saveDraft(buildDraftPayload());
      setDirty(false);
      setAutoSaveStatus('草稿已保存');
      setFeedback({ tone: 'info', text: '草稿已保存（含分家独立内容与审核状态），可在草稿箱继续编辑。' });
      onSentOrSaved({
        savedDraftId: saved.id,
        threadId: saved.threadId,
        revision: saved.updatedAt,
        message: '草稿已保存',
      });
      return true;
    } catch (err) {
      const msg = formatActionErrorMessage(err, '保存草稿失败，已保留窗口防丢稿');
      setFeedback({
        tone: 'error',
        text: `保存草稿失败：${msg}`,
      });
      return false;
    }
  };

  // R-P1-1：关闭弹窗前若有未保存内容自动保存；保存失败则保留窗口不静默丢稿
  const handleRequestClose = async (nextOpen: boolean) => {
    if (nextOpen) {
      onOpenChange(true);
      return;
    }
    if (dirty && hasAnyContent && !unknownLocked) {
      const ok = await handleSaveDraft();
      if (!ok) {
        return;
      }
    }
    onOpenChange(false);
  };

  const handleAddSampleAttachment = () => {
    setDirty(true);
    const att: MailAttachment = {
      id: `att_local_${Date.now()}`,
      name: `询价技术参数说明_${attachments.length + 1}.pdf`,
      sizeLabel: '128 KB',
      sha256: '2c26b46b68ffc68ff99b453c1d30413413422d706483bfa0f98a5e886266e7ae',
      contentType: 'application/pdf',
    };
    setAttachments((prev) => [...prev, att]);
  };

  const handleSend = async () => {
    if (submitting || unknownLocked || isOffline) return;
    if (recipients.length === 0) {
      setFeedback({ tone: 'error', text: '请先填写至少一个有效的收件人邮箱地址。' });
      return;
    }
    if (rawRecipientTokens.length > recipients.length) {
      setFeedback({ tone: 'error', text: '收件人中包含格式不完整的邮箱地址，请检查后再发送。' });
      return;
    }
    if (incompleteRestore) {
      setFeedback({
        tone: 'warn',
        text: '草稿恢复不完整，已禁止发送，请逐封核对并确认后再发。',
      });
      return;
    }
    if (anyVendorNeedsRecheck) {
      setFeedback({
        tone: 'warn',
        text: '您修改了其中一封独立询价邮件，请先完成该封核查后再发送。',
      });
      return;
    }
    if (!allVendorsConfirmed) {
      setFeedback({
        tone: 'warn',
        text: '跨供应商询价需逐封点开并完成“本人确认本封”后方可发送。',
      });
      return;
    }

    // V2.14: Cancel any pending debounce timer or in-flight auto pre-check immediately,
    // and execute a fresh synchronous pre-send-check before sending so stale actionIds can never be used.
    cancelPendingPreCheck(true);
    const sendSeq = ++preCheckSeqRef.current;

    setSubmitting(true);
    setFeedback(null);
    try {
      // 发前执行最新一次 preSendCheck 冻结 11 项审批绑定快照（按字段传入真正定制的覆盖项）
      const overrides = buildFieldOverrides(vendorEdits);
      const freshCheck = await adapter.preSendCheck({
        draftId,
        threadId: preset?.threadId,
        senderMode,
        botId: senderMode === 'bot' ? selectedBotId : undefined,
        recipients,
        cc: cc ? parseRecipients(cc) : [],
        subject: subject || '(无主题)',
        body: composeEffectiveBody(body, true),
        quotedText,
        attachments,
        perVendorOverrides: Object.keys(overrides).length ? overrides : undefined,
      });

      if (sendSeq !== preCheckSeqRef.current) {
        return;
      }

      applyPreSendCheckResult(freshCheck);

      if (!freshCheck.canSendImmediately) {
        setFeedback({
          tone: 'warn',
          text:
            freshCheck.blockedReason ||
            freshCheck.botNotApprovedError ||
            '发前核查未通过，已暂停发送',
        });
        return;
      }

      if (freshCheck.isCrossVendorRfq && freshCheck.isolatedPreviews.length >= 2) {
        const allConfirmedForFresh = freshCheck.isolatedPreviews.every((p) => {
          const st = vendorEdits[p.recipientEmail];
          return Boolean(st && st.systemChecked && !st.needsRecheck && st.humanConfirmed);
        });
        if (!allConfirmedForFresh) {
          setFeedback({
            tone: 'warn',
            text: '跨供应商询价需逐封点开并完成“本人确认本封”后方可发送。',
          });
          return;
        }
      }

      if (__TORCHLINK_MOCK_ENABLED__ && isMockScenarioController(adapter)) {
        adapter.setSimulateNextSendUnknown(simulateUnknown);
      }

      const createdThreadIds: string[] = [];
      let anyUnknown = false;

      // P0-5：逐封仅提交冻结凭据 { approval_id, expected_binding_digest, idempotency_key }
      for (const preview of freshCheck.isolatedPreviews) {
        const freeze = preview.approvalFreeze;
        if (!freeze) {
          setFeedback({ tone: 'warn', text: '缺少审批冻结快照，已拦截发送。' });
          return;
        }
        const res = await adapter.sendMailAction(freeze.actionId, {
          approval_id: freeze.approvalId,
          expected_binding_digest: freeze.bindingDigest,
          idempotency_key: `${idempotencyKey}:${preview.recipientEmail}`,
          fencing_epoch: freeze.fencingEpoch,
        });

        if (res.blocked) {
          setFeedback({ tone: 'warn', text: res.message });
          return;
        }
        if (res.actions.some((a) => a.state === 'in_flight_unknown')) {
          anyUnknown = true;
        }
        for (const t of res.createdThreads) {
          createdThreadIds.push(t.id);
        }
      }

      setDirty(false);
      if (anyUnknown) {
        setUnknownLocked(true);
        setFeedback({
          tone: 'warn',
          text: IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
        });
        onSentOrSaved({
          createdThreadId: createdThreadIds[0],
          message: IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
        });
        return;
      }

      onSentOrSaved({
        createdThreadId: createdThreadIds[0],
        message: freshCheck.isCrossVendorRfq
          ? `已按单家隔离原则分别发送 ${createdThreadIds.length} 封独立询价邮件`
          : '邮件已提交，服务商已受理',
      });
      onOpenChange(false);
    } catch (err) {
      setFeedback({
        tone: 'error',
        text: formatActionErrorMessage(err, '发送失败，请稍后再试'),
      });
    } finally {
      setSubmitting(false);
    }
  };

  const modeTitle =
    preset?.mode === 'reply'
      ? '回复邮件'
      : preset?.mode === 'reply_all'
        ? '全部回复'
        : preset?.mode === 'forward'
          ? '转发邮件'
          : '写邮件';

  return (
    <Dialog.Root open={open} onOpenChange={(next) => void handleRequestClose(next)}>
      <Dialog.Portal container={effectivePortalContainer}>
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
              data-precheck-stale={preCheckStale ? 'true' : 'false'}
              className="relative pointer-events-auto w-[95vw] max-w-2xl max-h-[90vh] flex flex-col overflow-hidden rounded-2xl border border-[var(--border)] bg-[var(--dialog)] text-[var(--foreground)] shadow-2xl"
              style={{ position: 'relative', pointerEvents: 'auto' }}
            >
          <div className="shrink-0 flex items-center justify-between border-b border-[var(--border)] bg-[var(--dialog)] px-5 py-3.5">
            <div className="flex flex-wrap items-center gap-2 min-w-0">
              <Dialog.Title className="text-sm font-bold text-[var(--foreground)]">
                {modeTitle}
              </Dialog.Title>
              {botOriginated && (
                <span className="rounded-full bg-[var(--info-bg)] border border-[var(--info-border)] px-2.5 py-0.5 text-[11px] font-medium text-[var(--info-fg)]">
                  由助手起草，等你确认
                </span>
              )}
              {autoSaveStatus && (
                <span className="text-[11px] text-[var(--muted-foreground)]">{autoSaveStatus}</span>
              )}
            </div>
            <button
              type="button"
              aria-label="关闭写信窗口"
              onClick={() => void handleRequestClose(false)}
              className="rounded-lg p-1.5 text-[var(--muted-foreground)] hover:bg-[var(--muted)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
            >
              <X className="w-4 h-4 shrink-0" />
            </button>
          </div>

          <div
            data-testid="compose-dialog-scroll-body"
            className="flex-1 min-h-0 overflow-y-auto p-5 space-y-3.5"
          >
            {isOffline && (
              <div
                role="alert"
                className="rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3.5 py-2.5 text-xs text-[var(--destructive-fg)]"
              >
                控制面连接已中断，离线期间已暂停发送（可先保存草稿，或使用服务商后台逃生卡核对）。
              </div>
            )}

            {/* 发件身份选择（UI-003：单身份占满整行且脱敏内部 ID；多身份提供充足宽度并单独成行完整展示邮箱域名） */}
            {!hasBotSenderIdentities ? (
              <div className="space-y-1">
                <div className="text-xs font-semibold text-[var(--muted-foreground)]">发件身份</div>
                <div
                  data-testid="compose-single-sender-identity"
                  className="flex flex-wrap items-center gap-x-2 gap-y-1 w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)]"
                >
                  <span className="inline-flex items-center rounded-md bg-[var(--primary-soft)] px-2 py-0.5 text-xs font-semibold text-[var(--gold-fg)] shrink-0">
                    {humanDisplayName}
                  </span>
                  <span
                    data-testid="compose-sender-address"
                    className="font-mono text-sm text-[var(--foreground)] break-all"
                  >
                    {session.mailboxAddress}
                  </span>
                </div>
              </div>
            ) : (
              <div className="space-y-2">
                <div
                  data-testid="compose-sender-selector-row"
                  className={`grid grid-cols-1 gap-3 ${senderMode === 'bot' ? 'sm:grid-cols-2' : ''}`}
                >
                  <div>
                    <label
                      htmlFor="compose-sender-mode"
                      className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                    >
                      发件身份
                    </label>
                    <select
                      id="compose-sender-mode"
                      value={senderMode}
                      onChange={(e) => {
                        setSenderMode(e.target.value as 'human' | 'bot');
                        setDirty(true);
                      }}
                      className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                    >
                      <option value="human">我本人发送（{humanDisplayName}）</option>
                      <option value="bot">使用协作 Bot 代发</option>
                    </select>
                  </div>

                  {senderMode === 'bot' && (
                    <div>
                      <label
                        htmlFor="compose-bot-select"
                        className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                      >
                        选择代发 Bot
                      </label>
                      <select
                        id="compose-bot-select"
                        value={selectedBotId}
                        onChange={(e) => {
                          setSelectedBotId(e.target.value);
                          setDirty(true);
                        }}
                        className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                      >
                        {bots.map((b) => (
                          <option key={b.id} value={b.id}>
                            {b.name}（
                            {b.status === 'active'
                              ? '运行中'
                              : b.status === 'pending_approval'
                                ? '待批准 · 不可代发'
                                : '已停用'}
                            ）
                          </option>
                        ))}
                      </select>
                    </div>
                  )}
                </div>

                <div
                  data-testid="compose-sender-address"
                  className="flex flex-wrap items-center gap-x-2 gap-y-0.5 w-full rounded-[10px] bg-[var(--muted)] px-3 py-1.5 text-xs text-[var(--muted-foreground)]"
                >
                  <span className="font-medium shrink-0">
                    {senderMode === 'bot' ? '当前代发邮箱：' : '发件邮箱：'}
                  </span>
                  <span className="font-mono font-medium text-[var(--foreground)] break-all">
                    {activeSenderMailbox}
                  </span>
                </div>
              </div>
            )}

            {checkResult?.botNotApprovedError && (
              <div
                role="alert"
                className="flex items-start gap-2 rounded-[10px] border border-[var(--destructive-border)] bg-[var(--destructive-bg)] px-3.5 py-2.5 text-xs text-[var(--destructive-fg)]"
              >
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-[var(--destructive)]" />
                <span>{checkResult.botNotApprovedError}</span>
              </div>
            )}

            {/* 收件人 */}
            <div>
              <label
                htmlFor="compose-to"
                className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
              >
                收件人（多个不同供应商地址用逗号分隔，将分别发送，供应商之间互不可见）
              </label>
              <input
                id="compose-to"
                type="text"
                value={to}
                onChange={(e) => {
                  setTo(e.target.value);
                  setDirty(true);
                }}
                placeholder="例如：sales@starlight.example"
                className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
              />
            </div>

            {cc && (
              <div>
                <label
                  htmlFor="compose-cc"
                  className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
                >
                  抄送
                </label>
                <input
                  id="compose-cc"
                  type="text"
                  value={cc}
                  onChange={(e) => {
                    setCc(e.target.value);
                    setDirty(true);
                  }}
                  className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                />
              </div>
            )}

            {/* V2.1 + V2.2 套用模板下拉条与视觉信纸安全预览 */}
            {templates.length > 0 && (
              <div className="space-y-2 rounded-[14px] border border-[var(--border)] bg-[var(--dialog)] px-3 py-2">
                <div className="flex flex-wrap items-center gap-2">
                  <label
                    htmlFor="compose-template-select"
                    className="text-xs font-semibold text-[var(--muted-foreground)] shrink-0"
                  >
                    套用模板
                  </label>
                  <select
                    id="compose-template-select"
                    aria-label="套用邮件模板"
                    value={selectedTemplateId}
                    onChange={(e) => {
                      handleApplyTemplate(e.target.value);
                      setShowVisualPreview(false);
                    }}
                    className="flex-1 min-w-[180px] rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                  >
                    <option value="">选择常用邮件模板（一键填充主题与正文）...</option>
                    {templates.map((tpl) => (
                      <option key={tpl.id} value={tpl.id}>
                        {tpl.name}
                        {tpl.visualDesign ? ' [品牌视觉信纸]' : ''} — {tpl.subjectTemplate}
                      </option>
                    ))}
                  </select>
                  {compiledVisualPreviewHtml && (
                    <button
                      type="button"
                      onClick={() => setShowVisualPreview((v) => !v)}
                      className="inline-flex items-center gap-1 rounded-[10px] border border-[var(--gold-border)] bg-[var(--gold-bg)] px-2.5 py-1.5 text-xs font-semibold text-[var(--gold-fg)] hover:opacity-90 whitespace-nowrap shrink-0"
                    >
                      <Eye className="w-3.5 h-3.5 shrink-0" />
                      {showVisualPreview ? '收起视觉信纸预览' : '预览视觉信纸'}
                    </button>
                  )}
                </div>
                {showVisualPreview && compiledVisualPreviewHtml && (
                  <div className="rounded-[10px] border border-[var(--border)] bg-[var(--card)] p-2">
                    <iframe
                      title="写信视觉信纸预览"
                      sandbox=""
                      referrerPolicy="no-referrer"
                      srcDoc={compiledVisualPreviewHtml}
                      className="w-full h-[260px] rounded border border-[var(--border)] bg-white"
                    />
                  </div>
                )}
              </div>
            )}

            {/* 主题 */}
            <div>
              <label
                htmlFor="compose-subject"
                className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
              >
                主题
              </label>
              <input
                id="compose-subject"
                type="text"
                value={subject}
                onChange={(e) => {
                  setSubject(e.target.value);
                  setDirty(true);
                }}
                placeholder="请输入邮件主题"
                className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] focus:border-[var(--ring)] focus:outline-none"
              />
            </div>

            {/* 正文 */}
            <div>
              <label
                htmlFor="compose-body"
                className="block text-xs font-semibold text-[var(--muted-foreground)] mb-1"
              >
                正文
              </label>
              <textarea
                id="compose-body"
                rows={4}
                value={body}
                onChange={(e) => {
                  setBody(e.target.value);
                  setDirty(true);
                }}
                placeholder="请输入邮件内容..."
                className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-3 py-2 text-sm text-[var(--foreground)] placeholder:text-[var(--faint-foreground)] leading-relaxed focus:border-[var(--ring)] focus:outline-none"
              />
            </div>

            {/* V2.1 Bot 电子名片签名档自动附带控制（仅 Bot 发件身份可见，人类直发绝不混入） */}
            {senderMode === 'bot' && selectedBot?.businessCard?.signatureText && (
              <div className="rounded-[14px] border border-[var(--jade-border)] bg-[var(--jade-bg)] p-3 space-y-2 text-xs">
                <label className="inline-flex items-center gap-2 font-semibold text-[var(--jade-fg)] cursor-pointer">
                  <input
                    type="checkbox"
                    aria-label="附带 Bot 电子名片签名档"
                    checked={appendBotSignature}
                    onChange={(e) => {
                      setAppendBotSignature(e.target.checked);
                      setDirty(true);
                    }}
                    className="shrink-0"
                  />
                  附带 Bot 电子名片签名档（{selectedBot.name} · {selectedBot.mailbox}）
                </label>
                {appendBotSignature && (
                  <pre
                    data-testid="compose-bot-signature-preview"
                    className="rounded-[10px] border border-[var(--border)] bg-[var(--card)] px-3 py-2 font-sans text-[11px] text-[var(--muted-foreground)] whitespace-pre-wrap leading-relaxed"
                  >
                    {selectedBot.businessCard.signatureText}
                  </pre>
                )}
              </div>
            )}

            {quotedText && (
              <div className="rounded-[14px] border border-[var(--border)] bg-[var(--dialog)] p-3 text-xs text-[var(--muted-foreground)]">
                <div className="font-semibold text-[var(--foreground)] mb-1">原邮件引文预览</div>
                <div className="whitespace-pre-wrap line-clamp-4">{quotedText}</div>
              </div>
            )}

            {/* 附件 */}
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={handleAddSampleAttachment}
                className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-2.5 py-1.5 text-xs font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
              >
                <Paperclip className="w-3.5 h-3.5 shrink-0" />
                添加询价附件
              </button>
              {attachments.map((att) => (
                <span
                  key={att.id}
                  className="inline-flex items-center gap-1.5 rounded-[10px] border border-[var(--border)] bg-[var(--muted)] px-2.5 py-1 text-xs text-[var(--foreground)]"
                >
                  <FileText className="w-3.5 h-3.5 text-[var(--primary)] shrink-0" />
                  {att.name} ({att.sizeLabel})
                  <button
                    type="button"
                    aria-label={`移除附件 ${att.name}`}
                    onClick={() => {
                      setDirty(true);
                      setAttachments((prev) => prev.filter((a) => a.id !== att.id));
                    }}
                    className="text-[var(--faint-foreground)] hover:text-[var(--foreground)] whitespace-nowrap shrink-0"
                  >
                    <X className="w-3 h-3 shrink-0" />
                  </button>
                </span>
              ))}
            </div>

            {/* 跨供应商询价：区分系统检查与本人逐封确认（P0-1 + R-P1-3） */}
            {isCrossVendor && checkResult && (
              <div className="rounded-[14px] border border-[var(--info-border)] bg-[var(--info-bg)] p-4 space-y-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-bold text-[var(--info-fg)]">
                    将分别发送 {checkResult.isolatedPreviews.length} 封 · 逐封查看（单家完全隔离）
                  </div>
                  <span className="text-[11px] text-[var(--info-fg)] opacity-90">
                    每家仅见本方地址、引文与附件；需逐封查看并由本人确认后方可发送
                  </span>
                </div>

                <div className="flex flex-wrap gap-1.5" role="tablist" aria-label="逐封独立预览">
                  {checkResult.isolatedPreviews.map((p, idx) => {
                    const st = vendorEdits[p.recipientEmail];
                    const isActive = activeVendorTab === p.recipientEmail;
                    return (
                      <button
                        key={p.recipientEmail}
                        type="button"
                        role="tab"
                        aria-selected={isActive}
                        onClick={() => setActiveVendorTab(p.recipientEmail)}
                        className={`inline-flex items-center gap-1.5 rounded-full px-3 py-1 text-xs font-medium border whitespace-nowrap shrink-0 ${
                          isActive
                            ? 'bg-[var(--primary)] text-[var(--primary-foreground)] border-[var(--primary)]'
                            : 'bg-[var(--card)] text-[var(--foreground)] border-[var(--input)] hover:bg-[var(--muted)]'
                        }`}
                      >
                        <span>
                          第 {idx + 1} 封 · {p.vendorName}
                        </span>
                        {st?.needsRecheck ? (
                          <span className="rounded-full bg-[var(--warning-bg)] text-[var(--warning-fg)] px-1.5 text-[10px]">
                            需重审
                          </span>
                        ) : st?.humanConfirmed ? (
                          <span className="inline-flex items-center gap-0.5 text-[10px] opacity-95">
                            <Check className="w-3 h-3 shrink-0" />
                            本人已确认
                          </span>
                        ) : (
                          <span className="rounded-full bg-[var(--muted)] text-[var(--muted-foreground)] px-1.5 text-[10px]">
                            待本人确认
                          </span>
                        )}
                      </button>
                    );
                  })}
                </div>

                {activeVendorTab && vendorEdits[activeVendorTab] && (
                  <div
                    role="tabpanel"
                    className="rounded-[10px] border border-[var(--border)] bg-[var(--card)] p-3.5 space-y-2.5"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                      <span className="font-semibold text-[var(--foreground)]">
                        独立收件人：{activeVendorTab}
                      </span>
                      <span className="text-[11px] text-[var(--muted-foreground)]">
                        系统检查：{vendorEdits[activeVendorTab].systemChecked ? '已通过' : '未通过'} ｜ 本人确认：
                        {vendorEdits[activeVendorTab].humanConfirmed ? '已确认' : '待确认'}
                      </span>
                    </div>
                    <div>
                      <label
                        htmlFor="vendor-override-subject"
                        className="block text-[11px] font-medium text-[var(--muted-foreground)] mb-1"
                      >
                        本封独立主题
                      </label>
                      <input
                        id="vendor-override-subject"
                        type="text"
                        value={vendorEdits[activeVendorTab].subject}
                        onChange={(e) =>
                          handleEditSingleVendor(activeVendorTab, 'subject', e.target.value)
                        }
                        className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                      />
                    </div>
                    <div>
                      <label
                        htmlFor="vendor-override-body"
                        className="block text-[11px] font-medium text-[var(--muted-foreground)] mb-1"
                      >
                        本封独立正文
                      </label>
                      <textarea
                        id="vendor-override-body"
                        rows={3}
                        value={vendorEdits[activeVendorTab].body}
                        onChange={(e) =>
                          handleEditSingleVendor(activeVendorTab, 'body', e.target.value)
                        }
                        className="w-full rounded-[10px] border border-[var(--input)] bg-[var(--background)] px-2.5 py-1.5 text-xs text-[var(--foreground)] focus:border-[var(--ring)] focus:outline-none"
                      />
                    </div>
                    {activeBotSignatureText && (
                      <div
                        data-testid="vendor-effective-signature-preview"
                        className="rounded-[10px] border border-[var(--jade-border)] bg-[var(--jade-bg)] px-2.5 py-2 text-[11px] text-[var(--jade-fg)]"
                      >
                        <div className="font-semibold mb-1">
                          本封发送时自动附带的 Bot 电子名片签名档预览
                        </div>
                        <pre className="font-sans whitespace-pre-wrap leading-relaxed opacity-90">
                          {activeBotSignatureText}
                        </pre>
                      </div>
                    )}
                    {vendorEdits[activeVendorTab].attachments.length > 0 && (
                      <div className="flex flex-wrap gap-1.5 text-[11px] text-[var(--muted-foreground)]">
                        <span>本封附件：</span>
                        {vendorEdits[activeVendorTab].attachments.map((att) => (
                          <span
                            key={att.id}
                            className="rounded bg-[var(--muted)] px-2 py-0.5 font-medium text-[var(--foreground)]"
                          >
                            {att.name}
                          </span>
                        ))}
                      </div>
                    )}

                    {vendorEdits[activeVendorTab].needsRecheck ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] bg-[var(--warning-bg)] border border-[var(--warning-border)] px-3 py-2 text-xs text-[var(--warning-fg)]">
                        <span>本封内容已修改，仅需重新核查这一封（其余封保持原状态）。</span>
                        <button
                          type="button"
                          onClick={() => void handleRecheckSingleVendor(activeVendorTab)}
                          className="rounded-[10px] bg-[var(--primary)] px-2.5 py-1 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                        >
                          重新核查本封
                        </button>
                      </div>
                    ) : !vendorEdits[activeVendorTab].humanConfirmed ? (
                      <div className="flex flex-wrap items-center justify-between gap-2 rounded-[10px] bg-[var(--info-bg)] border border-[var(--info-border)] px-3 py-2 text-xs text-[var(--info-fg)]">
                        <span>请核对本封地址、正文与附件后，点击确认本封内容。</span>
                        <button
                          type="button"
                          onClick={() => handleConfirmSingleVendor(activeVendorTab)}
                          className="rounded-[10px] bg-[var(--primary)] px-2.5 py-1 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] whitespace-nowrap shrink-0"
                        >
                          本人确认本封
                        </button>
                      </div>
                    ) : null}
                  </div>
                )}
              </div>
            )}

            {/* 高危留货/排产承诺双控阻断（切换发件人或超时均不放行） */}
            {checkResult?.highRiskDualApproval && (
              <div
                role="alert"
                className="rounded-[14px] border border-[var(--warning-border)] bg-[var(--warning-bg)] p-3.5 text-xs text-[var(--warning-fg)] space-y-2"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="flex items-start gap-2">
                    <AlertTriangle className="w-4 h-4 text-[var(--warning)] shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">
                        这句话可能表示同意留货，已暂停自动回复与直接发送
                      </div>
                      <p className="mt-1 opacity-90">
                        已同步提交{' '}
                        <strong>{checkResult.highRiskDualApproval.routedTo.join(' 与 ')}</strong>{' '}
                        共同确认；切换为本人发送或等待超时均不会自动放行。
                      </p>
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => setShowHighRiskQuote((v) => !v)}
                    className="rounded-[10px] border border-[var(--warning-border)] bg-[var(--card)] px-2.5 py-1 text-[11px] font-medium text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
                  >
                    {showHighRiskQuote ? '收起原话' : '查看原话'}
                  </button>
                </div>
                {showHighRiskQuote && (
                  <div className="rounded-[10px] bg-[var(--card)] border border-[var(--warning-border)] px-3 py-2 text-xs text-[var(--foreground)]">
                    触发原话：{checkResult.highRiskDualApproval.originalQuote}
                  </div>
                )}
              </div>
            )}

            {feedback && (
              <div
                role="status"
                className={`rounded-[10px] border px-3.5 py-2.5 text-xs ${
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
          </div>

          {/* 固定底栏：独立于滚动区外，确保 1280×800 屏幕随时触达“发送邮件” */}
          <div
            data-testid="compose-dialog-footer"
            className="shrink-0 flex flex-wrap items-center justify-between gap-3 border-t border-[var(--border)] bg-[var(--dialog)] px-5 py-3"
          >
            <div className="flex flex-wrap items-center gap-3 text-xs text-[var(--muted-foreground)]">
              <span>
                {senderMode === 'bot' && selectedBot
                  ? `由 ${selectedBot.name} 起草/代发，需您明确点击确认`
                  : '由您本人身份发送'}
              </span>
              {/* P0-3：编译期裁剪！生产 build:prod 彻底剔除此模拟开关与文案 */}
              {__TORCHLINK_MOCK_ENABLED__ && isMockScenarioController(adapter) && (
                <label className="inline-flex items-center gap-1.5 text-[11px] text-[var(--faint-foreground)] cursor-pointer select-none">
                  <input
                    type="checkbox"
                    checked={simulateUnknown}
                    onChange={(e) => {
                      setSimulateUnknown(e.target.checked);
                      adapter.setSimulateNextSendUnknown(e.target.checked);
                    }}
                    className="shrink-0"
                  />
                  演练：模拟服务商回执超时
                </label>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void handleSaveDraft()}
                className="rounded-[10px] border border-[var(--input)] bg-[var(--card)] px-3.5 py-2 text-xs font-semibold text-[var(--foreground)] hover:bg-[var(--muted)] whitespace-nowrap shrink-0"
              >
                存草稿
              </button>
              <button
                type="button"
                disabled={
                  isOffline ||
                  submitting ||
                  unknownLocked ||
                  incompleteRestore ||
                  Boolean(checkResult?.highRiskDualApproval) ||
                  Boolean(checkResult?.botNotApprovedError) ||
                  anyVendorNeedsRecheck ||
                  !allVendorsConfirmed
                }
                onClick={() => void handleSend()}
                className="inline-flex items-center gap-1.5 rounded-[10px] bg-[var(--primary)] px-4 py-2 text-xs font-semibold text-[var(--primary-foreground)] hover:bg-[var(--primary-hover)] disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
              >
                <Send className="w-3.5 h-3.5 shrink-0" />
                {unknownLocked
                  ? '正在核对，请勿重发'
                  : isOffline
                    ? '控制面离线 · 暂停发送'
                    : isCrossVendor && checkResult
                      ? `分别发送 ${checkResult.isolatedPreviews.length} 封`
                      : '发送邮件'}
              </button>
            </div>
          </div>
            </Dialog.Content>
          </div>
        </div>
      </Dialog.Portal>
    </Dialog.Root>
  );
}
