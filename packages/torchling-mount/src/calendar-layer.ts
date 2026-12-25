import { useCallback, useEffect, useMemo, useState } from 'react';
import {
  isPrivateFreeBusyBlock,
  type CalendarEvent,
  type CalendarProposalResult,
  type DataAdapter,
  type ExternalAvailabilityPreview,
  type ExternalAvailabilitySlot,
  type ExternalPreviewQuery,
  type ImipPartstat,
  type PrivateCalendarAuthState,
} from '@torchlink/core-sdk';

export interface TorchlinkExternalCalendarEvent {
  id: string;
  source: 'torchlink_mail';
  layer: 'work' | 'bot' | 'private';
  /** 仅作为炬灵 Wave 5 /w/calendar 的外部邮件图层叠加，绝不覆盖宿主任务/目标/里程碑改期能力 */
  readOnlyInHostSchedule: true;
  title: string;
  date: string;
  startTime: string;
  endTime: string;
  timezone: string;
  status: string;
  imipPartstat?: ImipPartstat;
  confirmedStatus?: 'confirmed' | 'unconfirmed' | 'declined' | 'cancelled';
  attendeeEmail?: string;
  attendeeName?: string;
  ownerType?: 'human' | 'bot';
  ownerBotId?: string;
  ownerBotName?: string;
  isPrivateBusyBlock: boolean;
  canQuickReply: boolean;
}

export interface TorchlinkExternalFreeBusySlot {
  date: string;
  dayLabel: string;
  startTime: string;
  endTime: string;
  /** 严格保留 unknown 状态，绝不把 unknown 映射为 available / free */
  status: 'available' | 'unavailable' | 'proposed' | 'unknown';
  /** 仅当 status === 'available' 且私人日历未撤权时为 true；unknown 永远为 false */
  isConfirmedFree: boolean;
  displayText: string;
}

export interface TorchlinkExternalFreeBusyResult {
  contactId?: string;
  inviteeEmail: string;
  inviteeName: string;
  timezone: string;
  privateAuthRevoked: boolean;
  privacySummary: string;
  hasUnknownSlots: boolean;
  slots: TorchlinkExternalFreeBusySlot[];
}

export interface TorchlinkCalendarLayerSnapshot {
  weekStart: string;
  weekEnd: string;
  timezone: string;
  privateAuthState: PrivateCalendarAuthState;
  privateCalendarSyncWarning?: string;
  /** 显式声明此适配器绝不覆盖或退化 Torchling Wave 5 的任务/目标/里程碑改期能力 */
  doesNotOverrideHostTasks: true;
  events: TorchlinkExternalCalendarEvent[];
}

export interface QuickReplyMeetingInviteInput {
  eventId: string;
  decision: 'decline' | 'counter' | 'cancel';
  title: string;
  date: string;
  startTime: string;
  endTime: string;
  timezone?: string;
  attendeeEmail?: string;
  note?: string;
}

export interface TorchlinkCalendarLayerAdapter {
  fetchExternalEvents(weekStart?: string): Promise<TorchlinkCalendarLayerSnapshot>;
  fetchExternalFreeBusy(query: ExternalPreviewQuery): Promise<TorchlinkExternalFreeBusyResult>;
  quickReplyMeetingInvite(input: QuickReplyMeetingInviteInput): Promise<CalendarProposalResult>;
}

function mapCalendarEventToLayerItem(ev: CalendarEvent): TorchlinkExternalCalendarEvent {
  if (isPrivateFreeBusyBlock(ev)) {
    return {
      id: ev.id,
      source: 'torchlink_mail',
      layer: 'private',
      readOnlyInHostSchedule: true,
      title: '私人忙碌（已隐藏详情）',
      date: ev.date,
      startTime: ev.startTime,
      endTime: ev.endTime,
      timezone: ev.timezone,
      status: ev.busyStatus,
      isPrivateBusyBlock: true,
      canQuickReply: false,
    };
  }
  return {
    id: ev.id,
    source: 'torchlink_mail',
    layer: ev.layer,
    readOnlyInHostSchedule: true,
    title: ev.title,
    date: ev.date,
    startTime: ev.startTime,
    endTime: ev.endTime,
    timezone: ev.timezone,
    status: ev.status,
    imipPartstat: ev.imip_partstat,
    confirmedStatus: ev.confirmed_status,
    attendeeEmail: ev.attendeeEmail,
    attendeeName: ev.attendeeName,
    ownerType: ev.ownerType,
    ownerBotId: ev.ownerBotId,
    ownerBotName: ev.ownerBotName,
    isPrivateBusyBlock: false,
    canQuickReply: ev.canSendEmail,
  };
}

function normalizeFreeBusySlot(
  slot: ExternalAvailabilitySlot,
  privateAuthRevoked: boolean,
): TorchlinkExternalFreeBusySlot {
  // Hard invariant: when private calendar auth is revoked OR slot is 'unknown',
  // NEVER downgrade/coerce unknown into 'available' / free!
  const effectiveStatus: TorchlinkExternalFreeBusySlot['status'] =
    slot.availability === 'unknown'
      ? 'unknown'
      : privateAuthRevoked && slot.availability === 'available'
        ? 'unknown'
        : slot.availability;

  return {
    date: slot.date,
    dayLabel: slot.dayLabel,
    startTime: slot.startTime,
    endTime: slot.endTime,
    status: effectiveStatus,
    isConfirmedFree: effectiveStatus === 'available' && !privateAuthRevoked,
    displayText:
      effectiveStatus === 'unknown'
        ? slot.displayText || '可用性未知（请勿视为空闲）'
        : slot.displayText,
  };
}

export function normalizeExternalFreeBusyPreview(
  preview: ExternalAvailabilityPreview,
): TorchlinkExternalFreeBusyResult {
  const slots = preview.slots.map((slot) =>
    normalizeFreeBusySlot(slot, preview.privateAuthRevoked),
  );
  return {
    contactId: preview.contactId,
    inviteeEmail: preview.inviteeEmail,
    inviteeName: preview.inviteeName,
    timezone: preview.timezone,
    privateAuthRevoked: preview.privateAuthRevoked,
    privacySummary: preview.privacySummary,
    hasUnknownSlots: slots.some((s) => s.status === 'unknown'),
    slots,
  };
}

/**
 * 外部日历图层数据适配器（供炬灵 Wave 5 /w/calendar 共享同一张时间表，不建第二套日历）：
 * - 拉取 TorchLink 外部邮件日程事件（只读叠加图层）
 * - 拉取外部忙闲（明确保留 `unknown` 状态绝不视为空闲）
 * - 提供邮件会议快速答复动作（绝不覆盖或退化 Torchling Wave 5 的任务/目标/里程碑改期能力）
 */
export function createTorchlinkCalendarLayer(adapter: DataAdapter): TorchlinkCalendarLayerAdapter {
  return {
    async fetchExternalEvents(weekStart?: string): Promise<TorchlinkCalendarLayerSnapshot> {
      const range = await adapter.getCalendarWeek(weekStart);
      return {
        weekStart: range.weekStart,
        weekEnd: range.weekEnd,
        timezone: range.timezone,
        privateAuthState: range.privateAuthState,
        privateCalendarSyncWarning: range.privateCalendarSyncWarning,
        doesNotOverrideHostTasks: true,
        events: range.events.map(mapCalendarEventToLayerItem),
      };
    },

    async fetchExternalFreeBusy(
      query: ExternalPreviewQuery,
    ): Promise<TorchlinkExternalFreeBusyResult> {
      const preview = await adapter.getExternalAvailabilityPreview(query);
      return normalizeExternalFreeBusyPreview(preview);
    },

    async quickReplyMeetingInvite(
      input: QuickReplyMeetingInviteInput,
    ): Promise<CalendarProposalResult> {
      return adapter.validateAndSendCalendarProposal({
        mode: input.decision,
        eventId: input.eventId,
        title: input.title,
        date: input.date,
        startTime: input.startTime,
        endTime: input.endTime,
        timezone: input.timezone ?? 'GMT+8',
        attendeeEmail: input.attendeeEmail,
        note: input.note,
      });
    },
  };
}

export interface UseTorchlinkCalendarLayerOptions {
  adapter: DataAdapter;
  weekStart?: string;
  enabled?: boolean;
}

export interface UseTorchlinkCalendarLayerResult {
  loading: boolean;
  error: string | null;
  snapshot: TorchlinkCalendarLayerSnapshot | null;
  events: TorchlinkExternalCalendarEvent[];
  privateAuthState: PrivateCalendarAuthState | null;
  refresh: () => Promise<void>;
  fetchExternalFreeBusy: (query: ExternalPreviewQuery) => Promise<TorchlinkExternalFreeBusyResult>;
  quickReplyMeetingInvite: (input: QuickReplyMeetingInviteInput) => Promise<CalendarProposalResult>;
}

export function useTorchlinkCalendarLayer({
  adapter,
  weekStart,
  enabled = true,
}: UseTorchlinkCalendarLayerOptions): UseTorchlinkCalendarLayerResult {
  const layer = useMemo(() => createTorchlinkCalendarLayer(adapter), [adapter]);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [snapshot, setSnapshot] = useState<TorchlinkCalendarLayerSnapshot | null>(null);

  const refresh = useCallback(async () => {
    if (!enabled) return;
    setLoading(true);
    setError(null);
    try {
      const data = await layer.fetchExternalEvents(weekStart);
      setSnapshot(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : '拉取外部邮件日程图层失败');
    } finally {
      setLoading(false);
    }
  }, [enabled, layer, weekStart]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const quickReplyMeetingInvite = useCallback(
    async (input: QuickReplyMeetingInviteInput) => {
      const res = await layer.quickReplyMeetingInvite(input);
      await refresh();
      return res;
    },
    [layer, refresh],
  );

  return {
    loading,
    error,
    snapshot,
    events: snapshot?.events ?? [],
    privateAuthState: snapshot?.privateAuthState ?? null,
    refresh,
    fetchExternalFreeBusy: layer.fetchExternalFreeBusy,
    quickReplyMeetingInvite,
  };
}
