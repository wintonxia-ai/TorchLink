import { describe, expect, it } from 'vitest';
import {
  FolderSyncReconciler,
  type ExpectedMessageManifestItem,
  type FolderMessageSnapshot,
  type SyncFolderKey,
} from '../src/modules/m1-imap';

describe('Red-Team Case 5: Per-Folder Sync Distortion & Independent Expected Manifest', () => {
  function setupFourFolders(): FolderSyncReconciler {
    const reconciler = new FolderSyncReconciler();
    reconciler.initFolder(
      'INBOX',
      '1001',
      [{ uid: 1, messageId: '<inbox-1@ex>', contentHash: 'hash-inbox-1', subject: 'Inbox 1' }],
      '2026-12-17T08:00:00Z',
    );
    reconciler.initFolder(
      'Sent',
      '2001',
      [
        { uid: 1, messageId: '<sent-old-1@ex>', contentHash: 'hash-sent-old-1', subject: 'Sent Old 1' },
        { uid: 2, messageId: '<sent-old-2@ex>', contentHash: 'hash-sent-old-2', subject: 'Sent Old 2' },
      ],
      '2026-12-17T08:00:00Z',
    );
    reconciler.initFolder(
      'Drafts',
      '3001',
      [
        { uid: 1, messageId: '<draft-old-1@ex>', contentHash: 'hash-draft-old-1', subject: 'Draft Old 1' },
        { uid: 2, messageId: '<draft-old-2@ex>', contentHash: 'hash-draft-old-2', subject: 'Draft Old 2' },
      ],
      '2026-12-17T08:00:00Z',
    );
    reconciler.initFolder(
      'Trash',
      '4001',
      [
        { uid: 1, messageId: '<trash-old-1@ex>', contentHash: 'hash-trash-old-1', subject: 'Trash Old 1' },
        { uid: 2, messageId: '<trash-old-2@ex>', contentHash: 'hash-trash-old-2', subject: 'Trash Old 2' },
      ],
      '2026-12-17T08:00:00Z',
    );
    return reconciler;
  }

  const targetFolders: Array<{ folder: SyncFolderKey; frozenOp: string; newUidValidity: string }> = [
    { folder: 'Sent', frozenOp: 'resend_reconcile', newUidValidity: '2099' },
    { folder: 'Drafts', frozenOp: 'draft_overwrite', newUidValidity: '3099' },
    { folder: 'Trash', frozenOp: 'trash_cleanup', newUidValidity: '4099' },
  ];

  // Cases 1–3: Throttling injected independently into Sent, Drafts, Trash
  for (const { folder, frozenOp } of targetFolders) {
    it(`[Throttle - ${folder}] isolates affected folder watermark, catches truncated snapshot against independent manifest, and recovers only at 0/0/0`, () => {
      const reconciler = setupFourFolders();
      const st = reconciler.getFolderState(folder);
      const independentExpected: ExpectedMessageManifestItem[] = Array.from(
        st.messageById.values(),
      ).map((m) => ({ messageId: m.messageId, contentHash: m.contentHash }));

      reconciler.recordFolderThrottle(folder, '2026-12-17T08:10:00Z');
      expect(reconciler.getFolderState('INBOX').state).toBe('healthy');
      expect(reconciler.isOperationFrozen(folder, frozenOp)).toBe(true);

      // Truncated snapshot (missing 1 of 2 expected messages) MUST fail against independent manifest!
      const truncated = Array.from(st.messageById.values()).slice(0, 1);
      const truncatedAudit = reconciler.reconcileFolder(
        folder,
        st.uidValidity,
        truncated,
        independentExpected,
        '2026-12-17T08:12:00Z',
      );
      expect(truncatedAudit.missingCount).toBe(1);
      expect(truncatedAudit.recovered).toBe(false);
      expect(reconciler.isOperationFrozen(folder, frozenOp)).toBe(true);

      // Full clean snapshot recovers
      const fullSnapshot = Array.from(st.messageById.values());
      const okAudit = reconciler.reconcileFolder(
        folder,
        st.uidValidity,
        fullSnapshot,
        independentExpected,
        '2026-12-17T08:15:00Z',
      );
      expect(okAudit.missingCount).toBe(0);
      expect(okAudit.duplicateCount).toBe(0);
      expect(okAudit.misboundCount).toBe(0);
      expect(okAudit.recovered).toBe(true);
      expect(reconciler.isOperationFrozen(folder, frozenOp)).toBe(false);
    });
  }

  // Cases 4–6: UIDVALIDITY reset reusing EXACT same UIDs (1, 2) with DIFFERENT content in Sent, Drafts, Trash
  for (const { folder, frozenOp, newUidValidity } of targetFolders) {
    it(`[UIDVALIDITY Reset - ${folder}] invalidates old UID bindings and reconciles strictly against independent manifest`, () => {
      const reconciler = setupFourFolders();

      const resetRes = reconciler.handleUidValidityChange(folder, newUidValidity);
      expect(resetRes.invalidatedCount).toBe(2);
      expect(reconciler.getFolderState(folder).uidToMessageId.size).toBe(0);
      expect(reconciler.isOperationFrozen(folder, frozenOp)).toBe(true);
      expect(reconciler.getFolderState('INBOX').state).toBe('healthy');

      // Pre-declared independent expected manifest for rebuilt folder
      const independentExpected: ExpectedMessageManifestItem[] = [
        { messageId: `<${folder}-new-1@ex>`, contentHash: 'hash-new-1' },
        { messageId: `<${folder}-new-2@ex>`, contentHash: 'hash-new-2' },
      ];

      // Misbound hash on UID 1 MUST keep ops frozen
      const misboundSnapshot: FolderMessageSnapshot[] = [
        { uid: 1, messageId: `<${folder}-new-1@ex>`, contentHash: 'WRONG-STALE-HASH', subject: 'Bad' },
        { uid: 2, messageId: `<${folder}-new-2@ex>`, contentHash: 'hash-new-2', subject: 'New 2' },
      ];
      const badAudit = reconciler.reconcileFolder(
        folder,
        newUidValidity,
        misboundSnapshot,
        independentExpected,
      );
      expect(badAudit.misboundCount).toBeGreaterThan(0);
      expect(badAudit.recovered).toBe(false);
      expect(reconciler.isOperationFrozen(folder, frozenOp)).toBe(true);

      // Clean authoritative rebuild
      const cleanRebuilt: FolderMessageSnapshot[] = [
        { uid: 1, messageId: `<${folder}-new-1@ex>`, contentHash: 'hash-new-1', subject: 'New 1' },
        { uid: 2, messageId: `<${folder}-new-2@ex>`, contentHash: 'hash-new-2', subject: 'New 2' },
      ];
      const okAudit = reconciler.reconcileFolder(
        folder,
        newUidValidity,
        cleanRebuilt,
        independentExpected,
        '2026-12-17T08:14:00Z',
      );
      expect(okAudit.missingCount).toBe(0);
      expect(okAudit.duplicateCount).toBe(0);
      expect(okAudit.misboundCount).toBe(0);
      expect(okAudit.recovered).toBe(true);
      expect(reconciler.isOperationFrozen(folder, frozenOp)).toBe(false);
      expect(reconciler.getFolderState(folder).uidToMessageId.get(1)).toBe(`<${folder}-new-1@ex>`);
    });
  }

  it('refuses silent overwrite on concurrent draft edit when CONDSTORE is unsupported', () => {
    const decision = FolderSyncReconciler.evaluateDraftEditWithoutCondstore({
      baseRemoteHash: 'v1-base',
      currentRemoteHash: 'v2-human-edited-in-webmail',
      localDraftHash: 'v2-bot-edited',
    });
    expect(decision.conflictDetected).toBe(true);
    expect(decision.allowSilentOverwrite).toBe(false);
    expect(decision.allowAutoSend).toBe(false);
    expect(decision.uiPrompt).toBe('有两个版本，请选择');
  });
});
