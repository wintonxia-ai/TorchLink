# `@torchlink/mcp-server` — TorchLink 受控邮件标准 MCP Server

轻量、零外部运行时依赖（`"dependencies": {}`）的 **Model Context Protocol (MCP) JSON-RPC 2.0 over stdio** 服务端，基于 TorchLink BFF 受控网关 `POST /api/v1/internal/bot-gateway/execute` 与授权流式下载端点封装，供兼容 MCP 的 Agent 客户端安全挂载专属企业邮箱、通讯录、真实日历忙闲与 RFC 5545/6047 批量 `.ics` 邀约闭环。

## 核心安全边界

- **Per-Bot 最小权限凭据**：使用 `POST /api/v1/bots/:id/gateway-token/issue` 签发的专属 `tlbot_...` 凭据（BFF 仅存 SHA-256 哈希，严禁明文入库），强制绑定唯一 `(tenantId, legalEntityId, projectId, botId, fencingEpoch)`，无法冒充其他 Bot 或访问人类私人会话/草稿。
- **秒级撤权**：Bot 被停用（`stop-and-handover`）、轮换或吊销凭据后，下一次 MCP 调用立即 fail-closed 返回 `401/403`。
- **防提示词注入围栏与内部 E2 防伪核验**：`torchlink_read_thread` 输出顶部强制标注 `[UNTRUSTED EXTERNAL EMAIL CONTENT]`，并清晰展示 `to`/`cc` 收件人明细与身份核验等级（同企业内部直投 `E2` vs 外部来信 `E1`/`E0`）。
- **高危承诺拦截**：`torchlink_send_email`（含通过 `draftId` 自动回填发送）命中排产/留货/打款/改收款账号等高危词时，fail-closed 拦截直发并自动保存为草稿待人类复核（附件不外发）。
- **纯内部转发防外泄与防环路**：`torchlink_internal_forward` 仅允许转发给同租户同法人下其他活跃内部 Bot，物理剥离外部收件人、外链与外部回邮头，并强制执行 `<= 3` 跳与已访问节点防死循环熔断。
- **受权附件下载与落盘防线**：`torchlink_download_attachment` 通过授权流式接口执行常量内存下载（同时支持收件箱与 Sent 已发附件复核），实时校验单件字节上限（默认 25 MiB）与 `X-TorchLink-Attachment-Sha256` 完整性；对文件名与 `savePath` 执行严格防穿越、敏感路径黑名单与 `O_CREAT | O_EXCL` 防覆写校验。
- **日历与批量 ICS 邀约安全防线**：强制绑定当前认证 Bot 邮箱为组织者（严禁冒充他人）；`preview` + `confirm` 强制 `idempotencyKey` 原子幂等与 `timingSafeEqual` 校验 SHA-256 `previewDigest`；外部参会人默认 `isolated` 隔离投递仅含 `ORGANIZER + 本人单 ATTENDEE` 的 `.ics`（零名单泄露）；支持 `BFF_AUTO_SEND_LOCKED_ON_BOOT` HTTP 423 拦截与防伪单调 RSVP（`METHOD:REPLY`/`PARTSTAT`）自动回读。
- **严禁命令行传密**：禁止通过 `--token` / `--credential` 等 CLI 参数传密钥，仅允许 `--config <path>` 读取受限权限本地 JSON 文件或环境变量。

## 工具清单（全部 19 个工具）

| # | 工具名 | 用途 |
| --- | --- | --- |
| 1 | `torchlink_whoami` | 查看当前绑定 Bot 的专属邮箱、名称、组织、激活状态与权限边界 |
| 2 | `torchlink_list_threads` | 分页（`offset`/`limit`，返回 `total`/`hasMore`/`nextOffset`）与全文搜索（主题/发件人/正文/附件名）当前 Bot 邮箱会话 |
| 3 | `torchlink_read_thread` | 读取指定会话全文、每条消息的 `to`/`cc` 明细、内部/外部核验等级与附件清单（带防提示词注入围栏） |
| 4 | `torchlink_download_attachment` | 流式受权下载当前 Bot 归属收件或已发邮件中的附件到本地安全路径（含 SHA-256 校验与防覆写防线） |
| 5 | `torchlink_create_draft` | 以当前 Bot 邮箱创建或更新邮件草稿（完整保留净化后的 `bodyHtml`） |
| 6 | `torchlink_read_draft` | 查看当前 Bot 归属草稿的完整正文（含 `bodyHtml`）、收件人/抄送、关联会话与人工审批/高危拦截状态 |
| 7 | `torchlink_delete_draft` | 删除当前 Bot 归属的指定草稿 |
| 8 | `torchlink_send_email` | 以当前 Bot 邮箱发信或回复会话（支持本地安全二进制附件、传 `draftId` 自动回填省略字段、自动组装 `In-Reply-To`/`References` 头） |
| 9 | `torchlink_list_templates` | 查询企业可用品牌 HTML 邮件模板列表、安全正文预览及变量占位提示 |
| 10 | `torchlink_update_thread` | 整理会话状态：标已读/未读、归档/取消归档、标星、待办及增删自定义标签 |
| 11 | `torchlink_list_contacts` | 按关键词/分组/类型查询企业通讯录主邮箱，并投影同企业其他活跃内部 Bot（`internal_bot`） |
| 12 | `torchlink_mailbox_health` | 查询当前 Bot 邮箱同步健康状态、各目录水位与邮局内核连接状态 |
| 13 | `torchlink_internal_forward` | 将当前 Bot 归属会话安全纯内部转交给同企业其他活跃 Bot（断外链、防环路 `<= 3` 跳，零外部投递） |
| 14 | `torchlink_list_calendar_events` | 查询指定时间窗口（`<= 90` 天）内当前 Bot 专属的真实工作日程与已发起邀约 |
| 15 | `torchlink_query_free_busy` | 基于真实日程、邀约与 CalDAV 忙闲时段（零标题泄露）计算当前 Bot 真实 `busyBlocks` 与推荐时段 `suggestedSlots` |
| 16 | `torchlink_preview_calendar_invitation` | 预览批量 RFC 5545/6047 `.ics` 日程邀约（新建/改期/取消），返回 `previewDigest`、冲突提示与内外参会人隔离预览（零外发） |
| 17 | `torchlink_confirm_calendar_invitation` | 携带 `idempotencyKey` 与 `previewDigest` 确认发送/改期/取消真实 `.ics` 日程邀约（默认外部名单隔离，支持原子幂等回放） |
| 18 | `torchlink_list_calendar_invitations` | 分页列出当前 Bot 发起的日程邀约及参会人 RSVP 回执汇总 |
| 19 | `torchlink_get_calendar_invitation` | 查看单个邀约详情并默认自动同步拉取参会人最新 `ACCEPTED`/`DECLINED`/`TENTATIVE` RSVP 回执 |

## 常用工具调用示例

### 1. 翻页与全文检索会话（`torchlink_list_threads`）

```json
{
  "folder": "inbox",
  "search": "报价单.xlsx",
  "limit": 20,
  "offset": 0
}
```

### 2. 整理与标记会话（`torchlink_update_thread`）

```json
{
  "threadId": "m_bot_in_example",
  "unread": false,
  "starred": true,
  "pending": false,
  "addLabels": ["优先跟进", "已核对"],
  "removeLabels": ["待分类"]
}
```

### 3. 草稿全生命周期与 `draftId` 自动回填发信

```json
// 1) 创建富文本草稿 -> 返回 draftId
{
  "to": ["partner@example.com"],
  "cc": ["assistant@example.com"],
  "subject": "项目进度同步",
  "bodyText": "您好，附件为本周项目进度报告。",
  "bodyHtml": "<p>您好，附件为本周<strong>项目进度报告</strong>。</p>"
}

// 2) 读取草稿核对内容与审批状态（torchlink_read_draft）
{ "draftId": "draft_bot_example" }

// 3) 仅传 draftId 触发服务端自动回填并发送（torchlink_send_email）
{ "draftId": "draft_bot_example" }

// 4) 或删除不需要的草稿（torchlink_delete_draft）
{ "draftId": "draft_bot_example" }
```

### 4. 查询通讯录与受控内部 Bot 转发

```json
// 查询同企业活跃内部 Bot（torchlink_list_contacts）
{ "type": "internal_bot", "search": "法务", "limit": 20 }

// 纯内部转发（torchlink_internal_forward）
{
  "threadId": "m_bot_in_example",
  "targetBotId": "bot_legal_review",
  "internalNote": "请协助核查该来信中的商务条款边界。"
}
```

### 5. 下载收件或已发附件（`torchlink_download_attachment`）

- **入参**：`messageId`（必填）、`attachmentId`（必填）、`threadId`（可选）、`savePath`（可选；省略时写入隔离临时目录 `<os.tmpdir()>/torchlink-mcp-downloads/bot_<hash>/`）。
- **返回 JSON**：`{ savedPath, filename, contentType, sizeBytes, sha256, messageId, attachmentId }`。
- **安全边界**：默认上限 `25 MiB`（可通过 `maxDownloadBytes` 或环境变量 `TORCHLINK_MCP_MAX_DOWNLOAD_BYTES` 收紧），任何超限、断连或 SHA-256 不一致均自动清理残缺文件；禁止写入符号链接、敏感系统路径或静默覆写已有文件。

### 6. 查询真实日程、忙闲与发起批量 RFC 5545/6047 `.ics` 邀约闭环

```json
// 1) 查询当前 Bot 真实日程与忙闲（torchlink_list_calendar_events / torchlink_query_free_busy）
{
  "fromIso": "2026-12-29T00:00:00Z",
  "toIso": "2026-12-30T23:59:59Z",
  "durationMinutes": 45,
  "timeZone": "Asia/Shanghai"
}

// 2) 预览批量日程邀约 -> 获取 icalUid、sequence、previewDigest 与隔离预览（零外发）
// 工具：torchlink_preview_calendar_invitation
{
  "mode": "create",
  "title": "Q1 合作方案对齐会",
  "startIso": "2026-12-29T06:00:00Z",
  "endIso": "2026-12-29T07:00:00Z",
  "timeZone": "Asia/Shanghai",
  "location": "线上会议室 A",
  "description": "核对首期交付排期与接口清单",
  "attendeeVisibility": "isolated",
  "attendees": [
    { "email": "partner-a@example.com", "name": "合作方代表 A" },
    { "email": "partner-b@example.org", "name": "合作方代表 B", "optional": true }
  ]
}

// 3) 携带 idempotencyKey + previewDigest 确认发送真实 .ics 邀约（默认外部名单隔离）
// 工具：torchlink_confirm_calendar_invitation
{
  "idempotencyKey": "cal-q1-align-20261229-001",
  "previewDigest": "<preview 返回的 64 位 SHA-256 摘要>",
  "mode": "create",
  "icalUid": "<preview 返回的 icalUid>",
  "sequence": 0,
  "title": "Q1 合作方案对齐会",
  "startIso": "2026-12-29T06:00:00Z",
  "endIso": "2026-12-29T07:00:00Z",
  "timeZone": "Asia/Shanghai",
  "location": "线上会议室 A",
  "description": "核对首期交付排期与接口清单",
  "attendeeVisibility": "isolated",
  "attendees": [
    { "email": "partner-a@example.com", "name": "合作方代表 A" },
    { "email": "partner-b@example.org", "name": "合作方代表 B", "optional": true }
  ]
}

// 4) 查询最新参会人 RSVP 回执（默认 syncReplies=true 自动拉取 ACCEPTED/DECLINED/TENTATIVE）
// 工具：torchlink_get_calendar_invitation
{
  "invitationId": "<confirm 返回的 invitationId>",
  "syncReplies": true
}
```

## 构建

```powershell
pnpm --filter @torchlink/mcp-server build
```

构建产物为单文件可执行脚本：`packages/mcp-server/dist/cli.js`（零运行时依赖，Node.js 20+ 直接运行）。

## 本地配置与挂载示例

### 1. 创建仅当前用户可读的本地配置文件（切勿提交到 Git）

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

### 2. 挂载命令示例

```powershell
orca bot tools add --name torchlink-mail -- "node /path/to/TorchLink/packages/mcp-server/dist/cli.js --config $env:USERPROFILE\.torchlink-mcp\my-bot.json"
```

### 3. 环境变量兜底（可选）

如果不想使用 `--config`，也可通过受管密钥注入环境变量：

- `TORCHLINK_MCP_CONFIG`：配置文件路径
- `TORCHLINK_BFF_URL`：TorchLink BFF 地址（如 `http://127.0.0.1:8787`）
- `TORCHLINK_BOT_CREDENTIAL`：Per-Bot 专属 `tlbot_...` 凭据
- `TORCHLINK_MCP_TIMEOUT_MS`：可选超时毫秒数（默认 `15000`）
- `TORCHLINK_MCP_MAX_DOWNLOAD_BYTES`：可选附件下载字节上限（默认 `26214400` 即 25 MiB）
