import fs from 'node:fs';
import path from 'node:path';

export interface TorchLinkMcpConfig {
  bffUrl: string;
  /** Preferred least-privilege Per-Bot credential (`tlbot_...`) */
  botCredential?: string;
  /** Legacy service-to-service testing credentials (NOT recommended for external Bot mounts) */
  gatewayToken?: string;
  botId?: string;
  fencingEpoch?: number;
  tenantId?: string;
  legalEntityId?: string;
  projectId?: string;
  timeoutMs: number;
  /** V2.20: Maximum attachment download size in bytes (default 25 MiB = 26_214_400; config may only tighten) */
  maxDownloadBytes?: number;
  /** Canonical path of the active MCP config file (used to block self-exfiltration via attachments) */
  configFilePath?: string;
}

const DEFAULT_TIMEOUT_MS = 15_000;
const MIN_TIMEOUT_MS = 1_000;
const MAX_TIMEOUT_MS = 120_000;
export const DEFAULT_MAX_DOWNLOAD_BYTES = 25 * 1024 * 1024; // 25 MiB (26_214_400)

const FORBIDDEN_SECRET_CLI_FLAGS = [
  '--token',
  '--credential',
  '--bot-credential',
  '--gateway-token',
  '--secret',
  '--api-key',
  '-t',
];

export function redactSensitiveText(input: string, extraSecrets: string[] = []): string {
  let out = input
    .replace(/\btlbot_[A-Za-z0-9_-]{4,}\b/g, 'tlbot_***REDACTED***')
    .replace(/\btlb_[A-Za-z0-9_-]{4,}\b/g, 'tlb_***REDACTED***')
    .replace(/Bearer\s+[A-Za-z0-9._~+/-]+=*/gi, 'Bearer ***REDACTED***');
  for (const secret of extraSecrets) {
    if (secret && secret.length >= 6) {
      out = out.split(secret).join('***REDACTED***');
    }
  }
  return out;
}

export function logDiagnostic(message: string, extraSecrets: string[] = []): void {
  const safe = redactSensitiveText(message, extraSecrets);
  process.stderr.write(`[torchlink-mcp] ${safe}\n`);
}

interface RawConfigFile {
  bffUrl?: unknown;
  botCredential?: unknown;
  gatewayToken?: unknown;
  botId?: unknown;
  fencingEpoch?: unknown;
  tenantId?: unknown;
  legalEntityId?: unknown;
  projectId?: unknown;
  timeoutMs?: unknown;
  maxDownloadBytes?: unknown;
}

function parseOptionalNonEmptyString(val: unknown): string | undefined {
  if (typeof val !== 'string') return undefined;
  const trimmed = val.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function parseOptionalPositiveInt(val: unknown): number | undefined {
  if (typeof val === 'number' && Number.isInteger(val) && val > 0) {
    return val;
  }
  if (typeof val === 'string' && /^\d+$/.test(val.trim())) {
    const parsed = Number.parseInt(val.trim(), 10);
    if (parsed > 0) return parsed;
  }
  return undefined;
}

export function parseCliArgs(argv: string[]): { configPath?: string } {
  let configPath: string | undefined;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i]!;
    const flagName = arg.includes('=') ? arg.slice(0, arg.indexOf('=')) : arg;

    if (FORBIDDEN_SECRET_CLI_FLAGS.includes(flagName.toLowerCase())) {
      throw new Error(
        `安全拒绝：严禁通过命令行参数（${flagName}）传递明文凭据，请使用 --config <path> 读取受限权限 JSON 文件或使用环境变量 TORCHLINK_BOT_CREDENTIAL。`,
      );
    }

    if (arg === '--config' || arg === '-c') {
      const next = argv[i + 1];
      if (!next || next.startsWith('-')) {
        throw new Error('缺少 --config 配置文件路径参数');
      }
      configPath = next;
      i += 1;
      continue;
    }

    if (arg.startsWith('--config=')) {
      const val = arg.slice('--config='.length).trim();
      if (!val) {
        throw new Error('缺少 --config= 配置文件路径');
      }
      configPath = val;
      continue;
    }

    if (arg === '--help' || arg === '-h') {
      throw new Error(
        '用法: node dist/cli.js --config <path-to-config.json>\n' +
          '或设置环境变量 TORCHLINK_MCP_CONFIG / TORCHLINK_BFF_URL + TORCHLINK_BOT_CREDENTIAL。',
      );
    }

    // P2-3: Fail-closed on any secret-like positional arg or unrecognized CLI flag
    if (/\b(?:tlbot_|tlb_)[A-Za-z0-9_-]*/i.test(arg) || /^Bearer\s+/i.test(arg)) {
      throw new Error(
        '安全拒绝：严禁通过命令行位置参数传递明文凭据，请使用 --config <path> 读取受限权限 JSON 文件或使用环境变量 TORCHLINK_BOT_CREDENTIAL。',
      );
    }

    if (arg.startsWith('-')) {
      throw new Error(`未识别的命令行选项：${flagName}（仅支持 --config <path> 或 --help）`);
    }

    throw new Error(`未识别的位置参数：${arg}（仅支持 --config <path>）`);
  }

  return { configPath };
}

export function loadConfig(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env,
): TorchLinkMcpConfig {
  const { configPath: cliConfigPath } = parseCliArgs(argv);
  const effectiveConfigPath =
    cliConfigPath ?? parseOptionalNonEmptyString(env.TORCHLINK_MCP_CONFIG);

  let fileCfg: RawConfigFile = {};
  let configFilePath: string | undefined;
  if (effectiveConfigPath) {
    const resolvedPath = path.resolve(effectiveConfigPath);
    if (!fs.existsSync(resolvedPath)) {
      throw new Error(`找不到 MCP 配置文件：${resolvedPath}`);
    }
    try {
      configFilePath = fs.realpathSync(resolvedPath);
    } catch {
      configFilePath = resolvedPath;
    }
    let rawText: string;
    try {
      rawText = fs.readFileSync(resolvedPath, 'utf8');
    } catch (err) {
      throw new Error(
        `读取 MCP 配置文件失败：${err instanceof Error ? err.message : String(err)}`,
      );
    }
    try {
      const parsed = JSON.parse(rawText) as unknown;
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('配置文件根节点必须是 JSON 对象');
      }
      fileCfg = parsed as RawConfigFile;
    } catch (err) {
      throw new Error(
        `解析 MCP 配置文件 JSON 失败：${err instanceof Error ? err.message : String(err)}`,
      );
    }
  }

  const rawBffUrl =
    parseOptionalNonEmptyString(fileCfg.bffUrl) ??
    parseOptionalNonEmptyString(env.TORCHLINK_BFF_URL);
  if (!rawBffUrl) {
    throw new Error('缺少 bffUrl 配置（请在配置文件设置 bffUrl 或环境变量 TORCHLINK_BFF_URL）');
  }

  let normalizedBffUrl: string;
  try {
    const parsedUrl = new URL(rawBffUrl);
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      throw new Error('仅支持 http:// 或 https:// 协议');
    }
    normalizedBffUrl = rawBffUrl.replace(/\/+$/, '');
  } catch (err) {
    throw new Error(`bffUrl 格式无效：${err instanceof Error ? err.message : String(err)}`);
  }

  const botCredential =
    parseOptionalNonEmptyString(fileCfg.botCredential) ??
    parseOptionalNonEmptyString(env.TORCHLINK_BOT_CREDENTIAL);
  const gatewayToken =
    parseOptionalNonEmptyString(fileCfg.gatewayToken) ??
    parseOptionalNonEmptyString(env.TORCHLINK_BOT_GATEWAY_TOKEN);
  const botId =
    parseOptionalNonEmptyString(fileCfg.botId) ?? parseOptionalNonEmptyString(env.TORCHLINK_BOT_ID);
  const fencingEpoch =
    parseOptionalPositiveInt(fileCfg.fencingEpoch) ??
    parseOptionalPositiveInt(env.TORCHLINK_BOT_FENCING_EPOCH);
  const tenantId =
    parseOptionalNonEmptyString(fileCfg.tenantId) ??
    parseOptionalNonEmptyString(env.TORCHLINK_TENANT_ID);
  const legalEntityId =
    parseOptionalNonEmptyString(fileCfg.legalEntityId) ??
    parseOptionalNonEmptyString(env.TORCHLINK_LEGAL_ENTITY_ID);
  const projectId =
    parseOptionalNonEmptyString(fileCfg.projectId) ??
    parseOptionalNonEmptyString(env.TORCHLINK_PROJECT_ID);

  if (!botCredential) {
    if (!gatewayToken || !botId || !fencingEpoch) {
      throw new Error(
        '缺少有效鉴权凭据：推荐使用 Per-Bot 专属凭据 botCredential（tlbot_...），' +
          '或同时提供旧测试模式字段 gatewayToken + botId + fencingEpoch。',
      );
    }
  }

  const rawTimeout =
    parseOptionalPositiveInt(fileCfg.timeoutMs) ??
    parseOptionalPositiveInt(env.TORCHLINK_MCP_TIMEOUT_MS) ??
    DEFAULT_TIMEOUT_MS;
  const timeoutMs = Math.min(MAX_TIMEOUT_MS, Math.max(MIN_TIMEOUT_MS, rawTimeout));

  const rawMaxDownloadBytes =
    parseOptionalPositiveInt(fileCfg.maxDownloadBytes) ??
    parseOptionalPositiveInt(env.TORCHLINK_MCP_MAX_DOWNLOAD_BYTES) ??
    DEFAULT_MAX_DOWNLOAD_BYTES;
  const maxDownloadBytes = Math.min(DEFAULT_MAX_DOWNLOAD_BYTES, Math.max(1, rawMaxDownloadBytes));

  return {
    bffUrl: normalizedBffUrl,
    botCredential,
    gatewayToken,
    botId,
    fencingEpoch,
    tenantId,
    legalEntityId,
    projectId,
    timeoutMs,
    maxDownloadBytes,
    ...(configFilePath ? { configFilePath } : {}),
  };
}
