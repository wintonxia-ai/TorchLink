# `@torchlink/mcp-server` — TorchLink 受控邮件标准 MCP Server

轻量、零外部运行时依赖的 **Model Context Protocol (MCP) JSON-RPC 2.0 over stdio** 服务端，基于 TorchLink BFF 受控网关 `POST /api/v1/internal/bot-gateway/execute` 封装，供 Orca Bot 及任何兼容 MCP 的 Agent 客户端安全挂载专属企业邮箱。

## 核心安全边界

- **Per-Bot 最小权限凭据**：使用 `POST /api/v1/bots/:id/gateway-token/issue` 签发的专属 `tlbot_...` 凭据（BFF 仅存 SHA-256 哈希，严禁明文入库），强制绑定唯一 `(tenantId, legalEntityId, projectId, botId, fencingEpoch)`，无法冒充其他 Bot。
- **秒级撤权**：Bot 被停用（`stop-and-handover`）、轮换或吊销凭据后，下一次 MCP 调用立即 fail-closed 返回 `401/403`。
- **防提示词注入围栏**：`torchlink_read_thread` 输出顶部强制标注 `[UNTRUSTED EXTERNAL EMAIL CONTENT]`，且移除外部邮件中的 `<script>` / 危险 HTML。
- **高危承诺拦截**：`torchlink_send_email` 命中排产/留货/打款/改收款账号等高危词时，fail-closed 拦截直发并自动保存为草稿待人类复核。
- **受权附件下载与落盘防线**：`torchlink_download_attachment` 通过 `GET /api/v1/internal/bot-gateway/messages/:messageId/attachments/:attachmentId/content` 执行常量内存流式下载，实时校验单件字节上限（默认 25 MiB）与 `X-TorchLink-Attachment-Sha256` 完整性；对服务端文件名执行严格净化（拦截路径穿越、控制字符、NTFS ADS 冒号、Windows 保留设备名），并对 `savePath` 强制执行敏感路径黑名单（`.ssh`/`.aws`/`.gnupg`/`torchlink-mcp`/当前 `--config`/`.env`/`.pem`/`.key`/Shell 启动脚本/Windows 启动目录）、父目录 `realpath` 校验、拒绝符号链接及 `O_CREAT | O_EXCL` 禁止静默覆写已有文件。
- **严禁命令行传密**：禁止通过 `--token` / `--credential` 等 CLI 参数传密钥，仅允许 `--config <path>` 读取受限权限本地 JSON 文件或环境变量。

## 工具清单

| 工具名 | 用途 |
| --- | --- |
| `torchlink_whoami` | 查看当前绑定 Bot 的专属邮箱、名称、组织与权限边界 |
| `torchlink_list_threads` | 分页查询当前 Bot 专属邮箱的收件箱/已发送/草稿会话（含附件元数据摘要） |
| `torchlink_read_thread` | 读取指定会话全文与附件清单（含 `messageId`/`attachmentId`，带防提示词注入安全围栏） |
| `torchlink_download_attachment` | 流式受权下载当前 Bot 归属邮件中的附件到本地安全目录或指定路径（含 SHA-256 校验与防路径穿越/防覆写防线） |
| `torchlink_create_draft` | 以当前 Bot 邮箱创建或更新邮件草稿 |
| `torchlink_send_email` | 以当前 Bot 邮箱对外发信或回复会话（支持安全二进制附件，走受控风控护栏） |
| `torchlink_list_templates` | 查询企业可用品牌 HTML 邮件模板列表 |

### `torchlink_download_attachment` 参数与返回说明

- **入参**：
  - `messageId`（必填）：目标邮件消息 ID（来自 `torchlink_read_thread` 或 `torchlink_list_threads`）；
  - `attachmentId`（必填）：目标附件 ID；
  - `threadId`（可选）：目标会话 ID，透传以加速定位并执行会话归属校验；
  - `savePath`（可选）：本地保存文件路径或已存在目录路径。省略时默认保存到受限隔离临时目录 `<os.tmpdir()>/torchlink-mcp-downloads/bot_<hash>/<unique>_<sanitizedFilename>`。
- **返回 JSON**：`{ savedPath, filename, contentType, sizeBytes, sha256, messageId, attachmentId }`。
- **安全边界**：默认上限 `25 MiB`（可通过 `maxDownloadBytes` 或环境变量 `TORCHLINK_MCP_MAX_DOWNLOAD_BYTES` 收紧），任何流式超限、网络中断或 SHA-256 校验不一致均自动清理残缺文件；默认拒绝覆盖已存在文件与写入符号链接/敏感系统路径。

## 构建

```powershell
pnpm --filter @torchlink/mcp-server build
```

构建产物为单文件可执行脚本：`packages/mcp-server/dist/cli.js`（零运行时依赖，Node.js 20+ 直接运行）。

## 在 Windows PowerShell 中为 Orca Bot 挂载

### 1. 创建仅当前用户可读的本地配置文件（切勿提交到 Git 或写入 MEMORY.md）

```powershell
$dir = "$env:USERPROFILE\.torchlink-mcp"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

$cfgPath = "$dir\my-bot.json"
@'
{
  "bffUrl": "http://127.0.0.1:8787",
  "botCredential": "tlbot_替换为管理员签发的一次性明文凭据",
  "timeoutMs": 15000
}
'@ | Set-Content -Path $cfgPath -Encoding UTF8

# 收紧 Windows NTFS ACL：禁用继承，仅保留当前用户读写权限
icacls $cfgPath /inheritance:r /grant:r "$($env:USERNAME):(R,W)" | Out-Null
```

> Linux / macOS 可使用 `chmod 600 ~/.torchlink-mcp/my-bot.json`。

### 2. 通过 `orca bot tools add` 挂载到目标 Bot

```powershell
orca bot tools add --name torchlink-mail -- "node /path/to/TorchLink/packages/mcp-server/dist/cli.js --config $env:USERPROFILE\.torchlink-mcp\my-bot.json"
```

### 3. 环境变量兜底（可选）

如果不想使用 `--config`，也可通过受管密钥注入环境变量：

- `TORCHLINK_MCP_CONFIG`：配置文件路径
- `TORCHLINK_BFF_URL`：TorchLink BFF 地址（如 `http://127.0.0.1:8787`）
- `TORCHLINK_BOT_CREDENTIAL`：Per-Bot 专属 `tlbot_...` 凭据
- `TORCHLINK_MCP_TIMEOUT_MS`：可选超时毫秒数（默认 `15000`）
