import type { ComposeDraft, DraftVendorOverride } from '@torchlink/core-sdk';

export const PG_DRAFT_EXTENDED_META_KEY = '__torchlink_draft_meta__';

export const FORBIDDEN_DRAFT_OVERRIDE_KEYS = new Set([
  '__proto__',
  'constructor',
  'prototype',
  PG_DRAFT_EXTENDED_META_KEY,
]);

export interface DraftExtendedMeta {
  bodyHtml?: string;
  highRiskStatus?: 'none' | 'blocked_for_review';
  pauseReason?: string;
  triggeredPhrase?: string;
  ownerBotId?: string;
}

/**
 * V2.21 P1-2: Strips prototype-pollution keys (`__proto__`, `constructor`, `prototype`)
 * and internal reserved metadata key (`__torchlink_draft_meta__`) from `perVendorOverrides`.
 */
export function sanitizePerVendorOverrides(
  raw: unknown,
): Record<string, DraftVendorOverride> | undefined {
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return undefined;
  }
  const clean: Record<string, DraftVendorOverride> = {};
  for (const key of Object.keys(raw as Record<string, unknown>)) {
    if (FORBIDDEN_DRAFT_OVERRIDE_KEYS.has(key)) {
      continue;
    }
    const val = (raw as Record<string, unknown>)[key];
    if (val && typeof val === 'object' && !Array.isArray(val)) {
      clean[key] = structuredClone(val) as DraftVendorOverride;
    }
  }
  return Object.keys(clean).length > 0 ? clean : undefined;
}

/**
 * Returns a sanitized copy of a ComposeDraft guaranteed never to contain `__proto__`,
 * `constructor`, `prototype`, or `__torchlink_draft_meta__` inside `perVendorOverrides`.
 */
export function sanitizeComposeDraftForReturn(draft: ComposeDraft): ComposeDraft {
  const copy = structuredClone(draft);
  copy.perVendorOverrides = sanitizePerVendorOverrides(copy.perVendorOverrides);
  return copy;
}

/**
 * Zero-migration PG16 serializer: stores optional Bot draft `bodyHtml`, `ownerBotId`,
 * and risk-pause metadata alongside sanitized `perVendorOverrides` inside the existing
 * `compose_drafts.per_vendor_overrides_json` JSONB column.
 */
export function serializeDraftOverridesAndMeta(
  draft: ComposeDraft,
): Record<string, unknown> | null {
  const cleanOverrides = sanitizePerVendorOverrides(draft.perVendorOverrides);
  const result: Record<string, unknown> = Object.create(null) as Record<string, unknown>;
  if (cleanOverrides) {
    for (const [key, val] of Object.entries(cleanOverrides)) {
      if (!FORBIDDEN_DRAFT_OVERRIDE_KEYS.has(key)) {
        result[key] = val;
      }
    }
  }

  const meta: DraftExtendedMeta = {};
  if (typeof draft.bodyHtml === 'string' && draft.bodyHtml.length > 0) {
    meta.bodyHtml = draft.bodyHtml;
  }
  if (draft.highRiskStatus === 'none' || draft.highRiskStatus === 'blocked_for_review') {
    meta.highRiskStatus = draft.highRiskStatus;
  }
  if (typeof draft.pauseReason === 'string' && draft.pauseReason.length > 0) {
    meta.pauseReason = draft.pauseReason;
  }
  if (typeof draft.triggeredPhrase === 'string' && draft.triggeredPhrase.length > 0) {
    meta.triggeredPhrase = draft.triggeredPhrase;
  }
  if (typeof draft.ownerBotId === 'string' && draft.ownerBotId.trim().length > 0) {
    meta.ownerBotId = draft.ownerBotId.trim();
  }

  if (Object.keys(meta).length > 0) {
    result[PG_DRAFT_EXTENDED_META_KEY] = meta;
  }

  return Object.keys(result).length > 0 ? result : null;
}

/**
 * Extracts sanitized `perVendorOverrides` and extended draft metadata from a PG JSONB object,
 * blocking prototype-pollution keys and never leaking `__torchlink_draft_meta__` into overrides.
 */
export function extractDraftOverridesAndMeta(raw: unknown): {
  perVendorOverrides?: Record<string, DraftVendorOverride>;
  meta: DraftExtendedMeta;
} {
  const meta: DraftExtendedMeta = {};
  if (!raw || typeof raw !== 'object' || Array.isArray(raw)) {
    return { perVendorOverrides: undefined, meta };
  }

  const rawObj = raw as Record<string, unknown>;
  if (Object.prototype.hasOwnProperty.call(rawObj, PG_DRAFT_EXTENDED_META_KEY)) {
    const rawMeta = rawObj[PG_DRAFT_EXTENDED_META_KEY];
    if (rawMeta && typeof rawMeta === 'object' && !Array.isArray(rawMeta)) {
      const m = rawMeta as Record<string, unknown>;
      if (typeof m.bodyHtml === 'string' && m.bodyHtml.length > 0) {
        meta.bodyHtml = m.bodyHtml;
      }
      if (m.highRiskStatus === 'none' || m.highRiskStatus === 'blocked_for_review') {
        meta.highRiskStatus = m.highRiskStatus;
      }
      if (typeof m.pauseReason === 'string' && m.pauseReason.length > 0) {
        meta.pauseReason = m.pauseReason;
      }
      if (typeof m.triggeredPhrase === 'string' && m.triggeredPhrase.length > 0) {
        meta.triggeredPhrase = m.triggeredPhrase;
      }
      if (typeof m.ownerBotId === 'string' && m.ownerBotId.trim().length > 0) {
        meta.ownerBotId = m.ownerBotId.trim();
      }
    }
  }

  return {
    perVendorOverrides: sanitizePerVendorOverrides(rawObj),
    meta,
  };
}
