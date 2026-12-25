import type { DataAdapter } from './adapter';
import {
  shouldTriggerWorkspaceForbiddenLockout,
  TorchLinkHttpError,
  type ControlPlaneHealth,
  type EscapeHatchProviderCard,
} from './types';

export interface HeartbeatMonitorOptions {
  intervalMs?: number;
  timeoutMs?: number;
  onHealthUpdate: (health: ControlPlaneHealth) => void;
  /**
   * V2.15: Invoked when heartbeat receives 401_UNAUTHENTICATED or a verified structured
   * workspace/session revocation 403_FORBIDDEN instead of silently swallowing it as `offline`.
   */
  onAuthError?: (error: TorchLinkHttpError) => void;
}

export const FALLBACK_ESCAPE_CARD: EscapeHatchProviderCard = {
  providerName: '企业邮箱服务商 · 独立管理后台',
  webmailUrl: 'https://exmail.qq.com/login',
  adminConsoleUrl: 'https://work.weixin.qq.com/mail/admin',
  emergencySteps: [
    '控制面离线不代表邮件服务商或后台 Bot 已停止发送，请立即登录企业邮箱服务商后台核对已发送目录。',
    '如需紧急切断代发权限，请在服务商后台撤销对应客户端专用密码与 OAuth 授权。',
    '本逃生卡仅预缓存公开入口与操作步骤，不含账号密码、私钥或任何商业底价明文。',
  ],
  cachedAt: '预缓存应急指引',
  note: '预缓存应急指引（零凭据明文）',
};

function isAbortError(err: unknown): boolean {
  return err instanceof Error && err.name === 'AbortError';
}

function isHeartbeatAuthRevocationError(err: unknown): err is TorchLinkHttpError {
  if (!(err instanceof TorchLinkHttpError)) return false;
  if (err.code === '401_UNAUTHENTICATED') return true;
  return shouldTriggerWorkspaceForbiddenLockout(err, {
    source: 'sub_api',
    sessionLoaded: true,
  });
}

/**
 * 控制面心跳守护（P0-4 + V2.15 修复）：
 * - 动态维护 lastKnownHeartbeatAt（不再静态锁死初始值）
 * - 使用 AbortController 真实中止超时或后台停轮询时的挂起请求
 * - 遇到 401 或结构化撤权 403 时绝不静默吞成 offline，立即停止轮询并透传 onAuthError
 * - 在 finally 中始终 clearTimeout 避免定时器泄漏
 */
export function createControlPlaneHeartbeat(
  adapter: DataAdapter,
  initialHealth: ControlPlaneHealth,
  options: HeartbeatMonitorOptions,
) {
  const intervalMs = options.intervalMs ?? 15000;
  const timeoutMs = options.timeoutMs ?? 4500;
  let lastKnownEscapeCard = initialHealth.escapeCard;
  let lastKnownHeartbeatAt = initialHealth.lastHeartbeatAt;
  let timer: ReturnType<typeof setInterval> | null = null;
  let activeController: AbortController | null = null;
  let stopped = false;

  function stopInternal() {
    stopped = true;
    if (timer) {
      clearInterval(timer);
      timer = null;
    }
    if (activeController) {
      activeController.abort();
      activeController = null;
    }
  }

  async function probe(): Promise<ControlPlaneHealth> {
    if (stopped) {
      return {
        status: 'offline',
        lastHeartbeatAt: lastKnownHeartbeatAt,
        escapeCard: lastKnownEscapeCard,
      };
    }
    if (activeController) {
      activeController.abort();
    }
    const controller = new AbortController();
    activeController = controller;

    let timedOut = false;
    let timeoutHandle: ReturnType<typeof setTimeout> | null = null;
    const timeoutPromise = new Promise<never>((_, reject) => {
      timeoutHandle = setTimeout(() => {
        timedOut = true;
        controller.abort();
        reject(new Error('heartbeat_timeout'));
      }, timeoutMs);
    });

    try {
      const next = await Promise.race([
        adapter.getControlPlaneHealth(controller.signal),
        timeoutPromise,
      ]);
      lastKnownEscapeCard = next.escapeCard;
      if (next.status !== 'offline' && next.lastHeartbeatAt) {
        lastKnownHeartbeatAt = next.lastHeartbeatAt;
      }
      if (!stopped && activeController === controller) {
        options.onHealthUpdate(next);
      }
      return next;
    } catch (err) {
      if (!timedOut && (stopped || isAbortError(err))) {
        return {
          status: 'offline',
          lastHeartbeatAt: lastKnownHeartbeatAt,
          escapeCard: lastKnownEscapeCard,
        };
      }
      if (isHeartbeatAuthRevocationError(err)) {
        stopInternal();
        options.onAuthError?.(err);
        return {
          status: 'offline',
          lastHeartbeatAt: lastKnownHeartbeatAt,
          offlineMessage: err.message,
          escapeCard: lastKnownEscapeCard,
        };
      }
      const offlineHealth: ControlPlaneHealth = {
        status: 'offline',
        lastHeartbeatAt: lastKnownHeartbeatAt,
        offlineMessage: '连接已中断 · 界面离线不代表 Bot 已停发',
        escapeCard: lastKnownEscapeCard,
      };
      if (!stopped && activeController === controller) {
        options.onHealthUpdate(offlineHealth);
      }
      return offlineHealth;
    } finally {
      if (timeoutHandle !== null) {
        clearTimeout(timeoutHandle);
      }
      if (activeController === controller) {
        activeController = null;
      }
    }
  }

  return {
    start() {
      stopped = false;
      if (timer) clearInterval(timer);
      timer = setInterval(() => {
        void probe();
      }, intervalMs);
    },
    stop() {
      stopInternal();
    },
    probe,
  };
}
