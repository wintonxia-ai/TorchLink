import { createContext, useContext } from 'react';
import type { DataAdapter } from './adapter';
import type {
  AppRouteId,
  ComposeMode,
  ControlPlaneHealth,
  DataMode,
  DraftVendorOverride,
  MailAttachment,
  MailboxSyncHealth,
  MilestoneMode,
  ReadOnlyDeadline,
  SessionUser,
  TorchlingHostActionRequest,
  TorchlingHostActionResult,
  TorchlingHostCapabilities,
  TorchLinkHttpError,
} from './types';

export interface ComposeRequestPreset {
  mode: ComposeMode;
  threadId?: string;
  draftId?: string;
  /** 新写邮件必须默认为 human 且收件人/正文/附件全空 */
  senderMode?: 'human' | 'bot';
  botId?: string;
  to?: string;
  cc?: string;
  subject?: string;
  body?: string;
  quotedText?: string;
  attachments?: MailAttachment[];
  botOriginated?: boolean;
  /** P0-1：恢复分家独立草稿正文、附件与审核状态 */
  perVendorOverrides?: Record<string, DraftVendorOverride>;
}

export interface HostNavigationParams {
  contactEmail?: string;
  confirmedEmailsOnly?: string[];
  returnToContactId?: string;
  botId?: string;
  threadId?: string;
  messageId?: string;
}

/**
 * 宿主上下文：屏蔽独立外壳与阶段二炬灵嵌入外壳的差异。
 * packages/views 仅消费此 Context，零硬编码 window.location 或 OIDC。
 */
export interface HostContextValue {
  adapter: DataAdapter;
  dataMode: DataMode;
  runtimeMode: DataMode;
  milestoneMode: MilestoneMode;
  milestoneSourceDisconnected?: boolean;
  hostKind: 'standalone' | 'torchling';
  /** 宿主嵌入模式（standalone 完整四应用 | torchling-embedded 收敛为 /w/mail 且隐藏独立 Bot 建审名录） */
  hostMode?: 'standalone' | 'torchling-embedded';
  /** 当前生效的主题模式（供 Portal 弹窗继承受控 theme） */
  resolvedTheme?: 'light' | 'dark';
  /** 是否处于宿主 CSS 变量继承态（透传 data-host-tokens="inherited" 给 Portal 弹窗，避免覆写宿主变量） */
  hostTokensInherited?: boolean;
  /** 可选 Portal 挂载容器（确保 Radix Portal 落在 .torchlink-mount-root 作用域内） */
  portalContainer?: HTMLElement | null;
  session: SessionUser;
  controlPlaneHealth: ControlPlaneHealth;
  syncHealth: MailboxSyncHealth;
  activeApp: AppRouteId;
  globalSearch: string;
  setGlobalSearch: (q: string) => void;
  navigateToApp: (app: AppRouteId, params?: HostNavigationParams) => void;
  navigationParams?: HostNavigationParams;
  clearNavigationParams: () => void;
  openCompose: (preset?: ComposeRequestPreset) => void;
  /** Whether the compose modal is currently open (pauses silent inbox polling to avoid disrupting draft editing) */
  composeOpen?: boolean;
  /** 阶段二炬灵工作台可注入外部只读任务截止源；独立版默认使用适配器内数据 */
  externalReadOnlyDeadlines?: ReadOnlyDeadline[];
  refreshShellHealth: () => Promise<void>;
  /**
   * V2.13: Reports a verified workspace/session-level revocation error (401 or structured
   * workspace-forbidden 403 with explicit BFF revocation reason) so the host shell can lock out.
   * Transient or non-revocation 403s are ignored by the shell.
   */
  onWorkspaceForbidden?: (err: TorchLinkHttpError) => void;
  /** V2.15: Keep-Alive visibility flag from host shell (default true; false pauses background polling) */
  hostVisible?: boolean;
  /** V2.15: Host bridge capabilities advertised by Torchling host */
  hostCapabilities?: TorchlingHostCapabilities;
  /** V2.15: Versioned host action callback (NEVER carries JWT, Cookie, bodyHtml, or raw file bytes) */
  onHostAction?: (
    request: TorchlingHostActionRequest,
  ) => Promise<TorchlingHostActionResult | void> | TorchlingHostActionResult | void;
}

export const HostContext = createContext<HostContextValue | null>(null);

export function useHost(): HostContextValue {
  const ctx = useContext(HostContext);
  if (!ctx) {
    throw new Error('useHost must be used inside a HostContext.Provider');
  }
  return ctx;
}
