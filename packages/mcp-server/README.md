# `@torchlink/mcp-server` — TorchLink 受控邮件标准 MCP Server

轻量、零外部运行时依赖的 **Model Context Protocol (MCP) JSON-RPC 2.0 over stdio** 服务端，基于 TorchLink BFF 受控网关 `POST /api/v1/internal/bot-gateway/execute` 封装，供 Orca Bot 及任何兼容 MCP 的 Agent 客户端安全挂载专属企业邮箱。

## 核心安全边界

- **Per-Bot 最小权限凭据**：使用 `POST /api/v1/bots/:id/gateway-token/issue` 签发的专属 `tlbot_...` 凭据（BFF 仅存 SHA-256 哈希，严禁明文入库），强制绑定唯一 `(tenantId, legalEntityId, projectId, botId, fencingEpoch)`，无法冒充其他 Bot。
- **秒级撤权**：Bot 被停用（`stop-and-handover`）、轮换或吊销凭据后，下一次 MCP 调用立即 fail-closed 返回 `401/403`。
- **防提示词注入围栏**：`torchlink_read_thread` 输出顶部强制标注 `[UNTRUSTED EXTERNAL EMAIL CONTENT]`，且移除外部邮件中的 `<script>` / 危险 HTML。
- **高危承诺拦截**：`torchlink_send_email` 命中排产/留货/打款/改收款账号等高危词时，fail-closed 拦截直发并自动保存为草稿待人类复核。
- **严禁命令行传密**：禁止通过 `--token` / `--credential` 等 CLI 参数传密钥，仅允许 `--config <path>` 读取受限权限本地 JSON 文件或环境变量。

## 工具清单

| 工具名 | 用途 |
| --- | --- |
| `torchlink_whoami` | 查看当前绑定 Bot 的专属邮箱、名称、组织与权限边界 |
| `torchlink_list_threads` | 分页查询当前 Bot 专属邮箱的收件箱/已发送/草稿会话 |
| `torchlink_read_thread` | 读取指定会话全文与附件（带防提示词注入安全围栏） |
| `torchlink_create_draft` | 以当前 Bot 邮箱创建或更新邮件草稿 |
| `torchlink_send_email` | 以当前 Bot 邮箱对外发信或回复会话（走受控风控护栏） |
| `torchlink_list_templates` | 查询企业可用品牌 HTML 邮件模板列表 |

## 构建

```powershell
pnpm --filter @torchlink/mcp-server build
```

构建产物为单文件可执行脚本：`packages/mcp-server/dist/cli.js`（零运行时依赖，Node.js 20+ 直接运行）。

## 在 Windows PowerShell 中为 Orca Bot 挂载

### 1. 创建仅当前用户可读的本地配置文件（切勿提交到 Git 或写入 MEMORY.md）

```powershell
$dir = "$env:USERPROFILE\.orca\torchlink-mcp"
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

> Linux / macOS 可使用 `chmod 600 ~/.orca/torchlink-mcp/my-bot.json`。

### 2. 通过 `orca bot tools add` 挂载到目标 Bot

```powershell
orca bot tools add --name torchlink-mail -- "node /path/to/TorchLink/packages/mcp-server/dist/cli.js --config $env:USERPROFILE\.orca\torchlink-mcp\my-bot.json"
```

### 3. 环境变量兜底（可选）

如果不想使用 `--config`，也可通过受管密钥注入环境变量：

- `TORCHLINK_MCP_CONFIG`：配置文件路径
- `TORCHLINK_BFF_URL`：TorchLink BFF 地址（如 `http://127.0.0.1:8787`）
- `TORCHLINK_BOT_CREDENTIAL`：Per-Bot 专属 `tlbot_...` 凭据
- `TORCHLINK_MCP_TIMEOUT_MS`：可选超时毫秒数（默认 `15000`）
