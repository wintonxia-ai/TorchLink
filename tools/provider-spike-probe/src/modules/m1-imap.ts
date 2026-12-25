import type {
  CapabilityAssertion,
  CapabilityTriState,
  ImapCapabilitySection,
  ImapFolderCapability,
  SupportLevel,
} from '@torchlink/core-sdk/provider-capability';
import { withReadonlyRetry } from '../guardrails';
import {
  MinimalImapClient,
  type ImapExamineResult,
  type ImapFolderListEntry,
} from '../protocols/imap-client';
import type { AccountEndpointConfig } from '../types';

export type CanonicalFolderName = 'INBOX' | 'Sent' | 'Drafts' | 'Junk' | 'Trash';

const SPECIAL_USE_MAP: Record<string, CanonicalFolderName> = {
  '\\sent': 'Sent',
  '\\drafts': 'Drafts',
  '\\junk': 'Junk',
  '\\trash': 'Trash',
};

const NAME_FALLBACK_PATTERNS: Array<{ canonical: CanonicalFolderName; regex: RegExp }> = [
  { canonical: 'INBOX', regex: /^inbox$/i },
  { canonical: 'Sent', regex: /^(sent|sent\s*(items|messages|mail)?|已发送)$/i },
  { canonical: 'Drafts', regex: /^(drafts?|草稿箱?)$/i },
  { canonical: 'Junk', regex: /^(junk|spam|junk\s*e-?mail|垃圾邮件)$/i },
  { canonical: 'Trash', regex: /^(trash|deleted(\s*(items|messages))?|已删除)$/i },
];

export function mapSpecialUseFolders(
  listed: readonly ImapFolderListEntry[],
): Record<CanonicalFolderName, { rawName: string | null; specialUseTag: string | null }> {
  const result: Record<
    CanonicalFolderName,
    { rawName: string | null; specialUseTag: string | null }
  > = {
    INBOX: { rawName: 'INBOX', specialUseTag: null },
    Sent: { rawName: null, specialUseTag: null },
    Drafts: { rawName: null, specialUseTag: null },
    Junk: { rawName: null, specialUseTag: null },
    Trash: { rawName: null, specialUseTag: null },
  };

  for (const entry of listed) {
    if (entry.name.toUpperCase() === 'INBOX') {
      result.INBOX = { rawName: entry.name, specialUseTag: null };
      continue;
    }
    let matchedByAttr = false;
    for (const attr of entry.attributes) {
      const canonical = SPECIAL_USE_MAP[attr.toLowerCase()];
      if (canonical && !result[canonical].rawName) {
        result[canonical] = { rawName: entry.name, specialUseTag: attr };
        matchedByAttr = true;
      }
    }
    if (!matchedByAttr) {
      const leaf = entry.name.split(entry.delimiter || '/').pop() ?? entry.name;
      for (const fallback of NAME_FALLBACK_PATTERNS) {
        if (fallback.regex.test(leaf) && !result[fallback.canonical].rawName) {
          result[fallback.canonical] = { rawName: entry.name, specialUseTag: null };
        }
      }
    }
  }

  return result;
}

export interface M1ImapProbeOptions {
  account: AccountEndpointConfig;
  connectTimeoutMs?: number;
  cmdTimeoutMs?: number;
  readonlyMaxRetries?: number;
  idleTriggerFn?: () => Promise<void>;
  idleTimeoutMs?: number;
  maxConcurrencyTest?: number;
  rejectUnauthorized?: boolean;
  sleep?: (ms: number) => Promise<void>;
}

export interface M1ImapProbeResult {
  section: ImapCapabilitySection;
  assertions: CapabilityAssertion[];
  discoveredFolders: Record<CanonicalFolderName, string | null>;
}

function makeEmptyFolder(): ImapFolderCapability {
  return {
    rawName: null,
    specialUseTag: null,
    uidValidity: null,
    uidNext: null,
    highestModseq: null,
    syncable: false,
    status: 'unverified',
    lastSyncedAt: null,
    throttled: false,
    uidValidityResetDetected: false,
  };
}

export async function runM1ImapProbe(options: M1ImapProbeOptions): Promise<M1ImapProbeResult> {
  const {
    account,
    connectTimeoutMs = 10_000,
    cmdTimeoutMs = 15_000,
    readonlyMaxRetries = 2,
    idleTriggerFn,
    idleTimeoutMs = 10_000,
    maxConcurrencyTest = 5,
    rejectUnauthorized = true,
    sleep,
  } = options;

  const assertions: CapabilityAssertion[] = [];
  const evidenceRefs: string[] = [];

  const folderMapping: ImapCapabilitySection['folderMapping'] = {
    INBOX: makeEmptyFolder(),
    Sent: makeEmptyFolder(),
    Drafts: makeEmptyFolder(),
    Junk: makeEmptyFolder(),
    Trash: makeEmptyFolder(),
  };

  let allCapabilities: string[] = [];
  let requiresImapIdExtension: boolean | 'unknown' = 'unknown';
  let condstore: SupportLevel = 'unknown';
  let qresync: SupportLevel = 'unknown';
  let idle: SupportLevel = 'unknown';
  let idlePushLatencyMsP95: number | null = null;
  let safeConcurrencyLimit: number | null = null;

  const client = new MinimalImapClient({
    host: account.imapHost,
    port: account.imapPort,
    tls: account.imapTls,
    connectTimeoutMs,
    cmdTimeoutMs,
    rejectUnauthorized,
  });

  try {
    await withReadonlyRetry(
      async () => {
        await client.connect();
      },
      { maxRetries: readonlyMaxRetries, sleep },
    );

    const preAuthCaps = await client.capability();
    const loginRes = await client.login(account.email, account.authSecret);
    if (loginRes.status !== 'OK') {
      throw new Error(`IMAP login failed: ${loginRes.statusLine}`);
    }

    const postAuthCaps = await client.capability();
    allCapabilities = Array.from(new Set([...preAuthCaps, ...postAuthCaps]));
    evidenceRefs.push(`imap:capability:${allCapabilities.length}`);

    // Step 2: RFC 2971 ID vs no-ID compatibility check
    let inboxExamineWithoutId: ImapExamineResult | null = null;
    try {
      inboxExamineWithoutId = await client.examine('INBOX');
      requiresImapIdExtension = false;
      assertions.push({
        id: 'imap.id_extension_check',
        module: 'imap',
        status: 'pass',
        evidenceRef: 'imap:examine_inbox_without_id:ok',
        summary: 'EXAMINE INBOX succeeded without RFC 2971 ID command.',
      });
    } catch {
      const idRes = await client.sendId({
        name: 'TorchLink-Spike',
        version: '0.1.0',
        vendor: 'TorchLink',
      });
      if (idRes.status === 'OK') {
        inboxExamineWithoutId = await client.examine('INBOX');
        requiresImapIdExtension = true;
        assertions.push({
          id: 'imap.id_extension_check',
          module: 'imap',
          status: 'pass',
          evidenceRef: 'imap:examine_inbox_after_rfc2971_id:ok',
          summary: 'EXAMINE INBOX required RFC 2971 ID command first (succeeded after ID).',
        });
      } else {
        requiresImapIdExtension = 'unknown';
        assertions.push({
          id: 'imap.id_extension_check',
          module: 'imap',
          status: 'fail',
          evidenceRef: 'imap:examine_inbox_failed',
          summary: 'EXAMINE INBOX failed both before and after RFC 2971 ID.',
        });
      }
    }

    // Step 3: LIST "" "*" + SPECIAL-USE folder discovery & EXAMINE watermarks
    const listed = await client.list('""', '"*"');
    const mapped = mapSpecialUseFolders(listed);
    const nowIso = new Date().toISOString();

    for (const canonical of ['INBOX', 'Sent', 'Drafts', 'Junk', 'Trash'] as const) {
      const info = mapped[canonical];
      folderMapping[canonical].rawName = info.rawName;
      folderMapping[canonical].specialUseTag = info.specialUseTag;

      if (!info.rawName) {
        folderMapping[canonical].syncable = false;
        folderMapping[canonical].status = canonical === 'Junk' ? 'unverified' : 'fail';
        continue;
      }

      try {
        const examineRes =
          canonical === 'INBOX' && inboxExamineWithoutId
            ? inboxExamineWithoutId
            : await client.examine(info.rawName);
        folderMapping[canonical] = {
          rawName: info.rawName,
          specialUseTag: info.specialUseTag,
          uidValidity: examineRes.uidValidity,
          uidNext: examineRes.uidNext,
          highestModseq: examineRes.highestModseq,
          syncable: examineRes.uidValidity !== null && examineRes.uidNext !== null,
          status: examineRes.uidValidity !== null ? 'pass' : 'unverified',
          lastSyncedAt: nowIso,
          throttled: false,
          uidValidityResetDetected: false,
        };
        evidenceRefs.push(
          `imap:folder:${canonical}:uv=${examineRes.uidValidity ?? 'none'}:un=${examineRes.uidNext ?? 'none'}`,
        );
      } catch {
        folderMapping[canonical].syncable = false;
        folderMapping[canonical].status = 'fail';
      }
    }

    // Step 4: CONDSTORE & QRESYNC check
    const hasCondstoreCap = allCapabilities.includes('CONDSTORE');
    const hasQresyncCap = allCapabilities.includes('QRESYNC');

    if (hasCondstoreCap) {
      const enRes = await client.enable(['CONDSTORE']);
      condstore = enRes.status === 'OK' ? 'supported' : 'partial';
    } else {
      condstore = 'unsupported';
    }

    if (hasQresyncCap) {
      const enRes = await client.enable(['QRESYNC']);
      qresync = enRes.status === 'OK' ? 'supported' : 'partial';
    } else {
      qresync = 'unsupported';
    }

    assertions.push({
      id: 'imap.condstore_qresync',
      module: 'imap',
      status: condstore === 'supported' ? 'pass' : 'unverified',
      evidenceRef: `imap:condstore=${condstore}:qresync=${qresync}`,
      summary: `CONDSTORE=${condstore}, QRESYNC=${qresync}`,
    });

    // Step 5: IDLE check
    const hasIdleCap = allCapabilities.includes('IDLE');
    if (hasIdleCap) {
      await client.examine('INBOX');
      if (idleTriggerFn) {
        const startMs = Date.now();
        const idleSession = await client.enterIdle();
        await idleTriggerFn();
        const event = await idleSession.awaitEvent(idleTimeoutMs);
        await idleSession.stop();
        if (event.type === 'exists') {
          idle = 'supported';
          idlePushLatencyMsP95 = Math.max(0, event.atMs - startMs);
        } else {
          idle = 'partial';
        }
      } else {
        idle = 'supported';
      }
    } else {
      idle = 'unsupported';
    }
    evidenceRefs.push(`imap:idle=${idle}:latency=${idlePushLatencyMsP95 ?? 'n/a'}`);

    // Step 6: Gentle concurrency probe (hard cap <= 5, stop on first refusal)
    const cap = Math.min(Math.max(1, maxConcurrencyTest), 5);
    const extraClients: MinimalImapClient[] = [];
    let opened = 1;
    try {
      for (let target = 2; target <= cap; target++) {
        const extra = new MinimalImapClient({
          host: account.imapHost,
          port: account.imapPort,
          tls: account.imapTls,
          connectTimeoutMs,
          cmdTimeoutMs,
          rejectUnauthorized,
        });
        try {
          await extra.connect();
          const res = await extra.login(account.email, account.authSecret);
          if (res.status !== 'OK') {
            extra.destroy();
            break;
          }
          if (requiresImapIdExtension === true) {
            await extra.sendId({ name: 'TorchLink-Spike', version: '0.1.0' });
          }
          await extra.examine('INBOX');
          extraClients.push(extra);
          opened = target;
        } catch {
          extra.destroy();
          break;
        }
      }
      safeConcurrencyLimit = opened;
      evidenceRefs.push(`imap:concurrency:safe=${opened}`);
    } finally {
      for (const extra of extraClients) {
        await extra.logout();
      }
    }

    const coreFoldersOk =
      folderMapping.INBOX.syncable &&
      folderMapping.Sent.syncable &&
      folderMapping.Drafts.syncable &&
      folderMapping.Trash.syncable;

    const status: CapabilityTriState = coreFoldersOk ? 'pass' : 'fail';
    assertions.push({
      id: 'imap.four_folder_watermarks',
      module: 'imap',
      status,
      evidenceRef: `imap:core_folders_syncable=${coreFoldersOk}`,
      summary: coreFoldersOk
        ? 'INBOX/Sent/Drafts/Trash independent watermarks verified.'
        : 'One or more required folders failed watermark verification.',
    });

    const section: ImapCapabilitySection = {
      status,
      capabilities: allCapabilities,
      requiresImapIdExtension,
      condstore,
      qresync,
      idle,
      idlePushLatencyMsP95,
      folderMapping,
      safeConcurrencyLimit,
      allowsFolderRenameDelete: 'unknown',
      fallbackReconciliationVerified: condstore === 'supported' ? 'pass' : 'unverified',
      folderMisbindingDetected: false,
      evidenceRefs,
    };

    return {
      section,
      assertions,
      discoveredFolders: {
        INBOX: folderMapping.INBOX.rawName,
        Sent: folderMapping.Sent.rawName,
        Drafts: folderMapping.Drafts.rawName,
        Junk: folderMapping.Junk.rawName,
        Trash: folderMapping.Trash.rawName,
      },
    };
  } finally {
    await client.logout();
  }
}

/* ==================== RED-TEAM CASE 5: FOLDER SYNC RECONCILER ==================== */

export type SyncFolderKey = 'INBOX' | 'Sent' | 'Drafts' | 'Trash';

export interface FolderMessageSnapshot {
  uid: number;
  messageId: string;
  contentHash: string;
  subject: string;
}

export interface ExpectedMessageManifestItem {
  messageId: string;
  contentHash: string;
}

export interface FolderWatermarkState {
  folder: SyncFolderKey;
  uidValidity: string;
  uidNext: number;
  lastSyncedAt: string;
  state: 'healthy' | 'throttled' | 'rebuilding_uidvalidity';
  frozenDependentOps: string[];
  uidToMessageId: Map<number, string>;
  messageById: Map<string, FolderMessageSnapshot>;
  invalidatedOldBindingCount: number;
}

export interface FolderReconciliationAudit {
  folder: SyncFolderKey;
  missingCount: number;
  duplicateCount: number;
  misboundCount: number;
  recovered: boolean;
}

export interface DraftConflictDecision {
  conflictDetected: boolean;
  allowSilentOverwrite: boolean;
  allowAutoSend: boolean;
  uiPrompt: string | null;
}

const DEPENDENT_OPS_BY_FOLDER: Record<SyncFolderKey, string[]> = {
  INBOX: ['auto_triage', 'auto_reply'],
  Sent: ['resend_reconcile', 'auto_followup'],
  Drafts: ['draft_overwrite', 'draft_send'],
  Trash: ['trash_cleanup', 'missing_record_unbind'],
};

/**
 * Per-folder independent watermark & reconciliation manager (Red-Team Case 5).
 * Validates rebuilt snapshots against an INDEPENDENT pre-declared expected manifest
 * (never deriving expectations from the potentially truncated server snapshot itself!).
 */
export class FolderSyncReconciler {
  private readonly folders = new Map<SyncFolderKey, FolderWatermarkState>();

  initFolder(
    folder: SyncFolderKey,
    uidValidity: string,
    messages: readonly FolderMessageSnapshot[],
    syncedAt = new Date().toISOString(),
  ): void {
    const uidToMessageId = new Map<number, string>();
    const messageById = new Map<string, FolderMessageSnapshot>();
    let maxUid = 0;
    for (const msg of messages) {
      uidToMessageId.set(msg.uid, msg.messageId);
      messageById.set(msg.messageId, msg);
      if (msg.uid > maxUid) maxUid = msg.uid;
    }

    this.folders.set(folder, {
      folder,
      uidValidity,
      uidNext: maxUid + 1,
      lastSyncedAt: syncedAt,
      state: 'healthy',
      frozenDependentOps: [],
      uidToMessageId,
      messageById,
      invalidatedOldBindingCount: 0,
    });
  }

  getFolderState(folder: SyncFolderKey): FolderWatermarkState {
    const state = this.folders.get(folder);
    if (!state) {
      throw new Error(`Folder "${folder}" is not initialized in FolderSyncReconciler.`);
    }
    return state;
  }

  isOperationFrozen(folder: SyncFolderKey, opName: string): boolean {
    return this.getFolderState(folder).frozenDependentOps.includes(opName);
  }

  recordFolderThrottle(folder: SyncFolderKey, observedAt = new Date().toISOString()): void {
    const state = this.getFolderState(folder);
    state.state = 'throttled';
    state.frozenDependentOps = [...DEPENDENT_OPS_BY_FOLDER[folder]];
    void observedAt;
  }

  handleUidValidityChange(
    folder: SyncFolderKey,
    newUidValidity: string,
  ): { invalidatedCount: number; frozenOps: string[] } {
    const state = this.getFolderState(folder);
    if (state.uidValidity === newUidValidity) {
      return { invalidatedCount: 0, frozenOps: [...state.frozenDependentOps] };
    }
    const invalidatedCount = state.uidToMessageId.size;
    state.uidValidity = newUidValidity;
    state.uidNext = 1;
    state.uidToMessageId.clear();
    state.messageById.clear();
    state.invalidatedOldBindingCount += invalidatedCount;
    state.state = 'rebuilding_uidvalidity';
    state.frozenDependentOps = [...DEPENDENT_OPS_BY_FOLDER[folder]];
    return { invalidatedCount, frozenOps: [...state.frozenDependentOps] };
  }

  /**
   * Reconciles a folder against an INDEPENDENT pre-declared expected manifest.
   * Refuses recovery (keeps ops frozen) if missing > 0, duplicate > 0, or misbound > 0.
   */
  reconcileFolder(
    folder: SyncFolderKey,
    authoritativeUidValidity: string,
    serverMessages: readonly FolderMessageSnapshot[],
    expectedManifest: readonly ExpectedMessageManifestItem[],
    syncedAt = new Date().toISOString(),
  ): FolderReconciliationAudit {
    const state = this.getFolderState(folder);

    if (state.uidValidity !== authoritativeUidValidity) {
      this.handleUidValidityChange(folder, authoritativeUidValidity);
    }

    const nextUidMap = new Map<number, string>();
    const nextMsgMap = new Map<string, FolderMessageSnapshot>();
    let duplicateCount = 0;
    let misboundCount = 0;
    let maxUid = 0;

    for (const msg of serverMessages) {
      if (nextUidMap.has(msg.uid)) {
        const existingId = nextUidMap.get(msg.uid);
        if (existingId !== msg.messageId) {
          misboundCount += 1;
        } else {
          duplicateCount += 1;
        }
        continue;
      }
      if (nextMsgMap.has(msg.messageId)) {
        duplicateCount += 1;
        continue;
      }
      nextUidMap.set(msg.uid, msg.messageId);
      nextMsgMap.set(msg.messageId, msg);
      if (msg.uid > maxUid) maxUid = msg.uid;
    }

    // Compare against the INDEPENDENT expected manifest (catches silent truncation & content misbinding!)
    const expectedById = new Map<string, string>();
    for (const item of expectedManifest) {
      expectedById.set(item.messageId, item.contentHash);
    }

    let missingCount = 0;
    for (const [expectedId, expectedHash] of expectedById.entries()) {
      const actual = nextMsgMap.get(expectedId);
      if (!actual) {
        missingCount += 1;
      } else if (actual.contentHash !== expectedHash) {
        misboundCount += 1;
      }
    }

    // Any unexpected/stale messageId not in independent expected manifest also counts as misbound
    for (const actualId of nextMsgMap.keys()) {
      if (!expectedById.has(actualId)) {
        misboundCount += 1;
      }
    }

    const recovered = missingCount === 0 && duplicateCount === 0 && misboundCount === 0;
    if (recovered) {
      state.uidToMessageId = nextUidMap;
      state.messageById = nextMsgMap;
      state.uidNext = maxUid + 1;
      state.lastSyncedAt = syncedAt;
      state.state = 'healthy';
      state.frozenDependentOps = [];
    }

    return {
      folder,
      missingCount,
      duplicateCount,
      misboundCount,
      recovered,
    };
  }

  static evaluateDraftEditWithoutCondstore(params: {
    baseRemoteHash: string;
    currentRemoteHash: string;
    localDraftHash: string;
  }): DraftConflictDecision {
    const conflictDetected =
      params.currentRemoteHash !== params.baseRemoteHash &&
      params.currentRemoteHash !== params.localDraftHash;

    if (conflictDetected) {
      return {
        conflictDetected: true,
        allowSilentOverwrite: false,
        allowAutoSend: false,
        uiPrompt: '有两个版本，请选择',
      };
    }

    return {
      conflictDetected: false,
      allowSilentOverwrite: false,
      allowAutoSend: true,
      uiPrompt: null,
    };
  }
}
