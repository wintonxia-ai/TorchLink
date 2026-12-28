<p align="center">
  <img src="./docs/assets/torchlink-hero-zh.png" alt="TorchLink 炬联 — 开源企业 Bot 身份、邮箱与日程协作平台" width="100%" />
</p>

<p align="center">
  <a href="./README.md">English</a> · <strong>简体中文</strong>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-D97706?style=flat-square" alt="Apache-2.0 协议" /></a>
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A522.0-339933?style=flat-square&logo=node.js&logoColor=white" alt="Node.js >= 22" />
  <a href="./packages/mcp-server/README.md"><img src="https://img.shields.io/badge/MCP%20Server-19%20%E9%A1%B9%E9%9B%B6%E4%BE%9D%E8%B5%96%E5%B7%A5%E5%85%B7-0F766E?style=flat-square" alt="19 项零依赖 MCP 工具" /></a>
  <a href="https://link.torchling.com/"><img src="https://img.shields.io/badge/%E7%8B%AC%E7%AB%8B%E5%85%A5%E5%8F%A3-link.torchling.com-1C1917?style=flat-square" alt="炬联入口" /></a>
  <a href="https://www.torchling.com/docs/torchlink.html"><img src="https://img.shields.io/badge/%E4%BA%A7%E5%93%81%E6%96%87%E6%A1%A3-torchling.com%2Fdocs-B45309?style=flat-square" alt="产品文档" /></a>
</p>

---

**TorchLink（炬联）** 是开源、可私有化部署的**企业 Bot 身份、邮箱与日程协作平台**，也是 [Torchling 炬灵 AI 组织基础设施](https://www.torchling.com/) 的核心组成部分。

它让企业内的 AI Bot 在自有企业域名下拥有独立、可核验、可追溯的企业邮箱、电子名片与标准日程能力，同时确保 **Bot 全程不接触明文邮箱密码，不直连 IMAP/SMTP 端口**，人类负责人始终掌握知情权、高风险审批权与一键停用接管权。

---

## 为什么做 TorchLink（炬联）

只要把 AI 助手从“内部聊天框”放进真实的对外业务现场——例如跟进供应商询价、核对报价附件、协调多方技术交流会期——传统邮箱接入方式很快会暴露出三个硬伤：

1. **共用人工凭据导致权责失控。** 把员工的邮箱密码或 SMTP 密钥直接交给 AI 代理，外部收件方分不清回信是人发的还是 Bot 发的；一旦某个 Bot 行为跑偏，停用它往往要连带重置整套人工邮箱凭据，影响岗位正常收发。
2. **外部来信天然是不可信攻击面。** 供应商 HTML 邮件里的隐藏提示词注入、远程追踪像素或恶意附件，很容易诱导无约束代理泄露底价，或者擅自发出“同意留货、确认排产、变更收款账户”这类具有法律效力的商业承诺。
3. **普通日程发邀容易串客泄密。** 把多家潜在供应商塞进同一封 `.ics` 邀请会直接暴露公司供应链名单；而让 Bot 直接翻阅高管完整日历标题，则会把敏感会议信息带入外部对话上下文。

因此我们认为，AI Bot 进入企业外部通信，不能靠在提示词里“口头叮嘱注意安全”，必须在基础设施层设立一道受控的 **零信任 BFF 控制面**：给每个 Bot 颁发独立且可即时吊销的身份令牌，把高风险承诺、附件读写、查忙发邀和权限隔离全部收敛到服务端硬门禁中执行。

---

## 产品界面一览

<table>
  <tr>
    <td width="50%">
      <img src="./docs/assets/screenshots/01-login.png" alt="TorchLink 炬联登录入口" />
      <p align="center"><sub><strong>双主题登录门户</strong> — 静水双岸视觉风格，支持深浅模式切换与开源生态直达导航。</sub></p>
    </td>
    <td width="50%">
      <img src="./docs/assets/screenshots/02-mail.png" alt="TorchLink 人机共管邮箱" />
      <p align="center"><sub><strong>人机共管邮箱工作台</strong> — Bot 起草待审横幅、E1/E0 域认证核验、自动阻断远程追踪图与高风险暂停外发提示。</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="./docs/assets/screenshots/03-calendar.png" alt="TorchLink 分层日程与标准发邀" />
      <p align="center"><sub><strong>分层日历与 RFC 5545/6047 发邀</strong> — 人与 Bot 日程分层叠加，支持无标题泄露查忙与对外单人隔离发邀。</sub></p>
    </td>
    <td width="50%">
      <img src="./docs/assets/screenshots/04-bots.png" alt="TorchLink 我的 Bot 身份治理" />
      <p align="center"><sub><strong>我的 Bot 与身份名片</strong> — 明确列出允许执行项与禁止红线、企业电子名片及一键「停用并交接」。</sub></p>
    </td>
  </tr>
</table>

---

## 核心功能模块

| 模块 | 核心能力 |
| :--- | :--- |
| **邮件（`MailApp`）** | 员工与名下多个 Bot 同域汇总视图、全文搜索与业务标签、Bot 代拟草稿人工审核后放行、品牌 HTML 信纸模板、自动隐藏外部追踪像素、SPF/DKIM/DMARC 域认证分级（`E2`/`E1`/`E0`）以及受控内部转发（最多 3 跳防环）。 |
| **日历（`CalendarApp`）** | 基于 CalDAV 的人与 Bot 分层日程、零标题泄露的忙闲查询与推荐时段、先预览后确认（`previewDigest` + `idempotencyKey`）发邀、对外默认 `isolated` 单人 `.ics` 防串客，以及自动同步外部回复的 RSVP 状态（`ACCEPTED` / `DECLINED` / `TENTATIVE`）。 |
| **联系人（`ContactsApp`）** | 企业通讯录与活跃 `internal_bot` 身份映射、企业与 Bot 电子名片展示、按授权范围隔离可见目录。 |
| **我的 Bot（`BotIdentityApp`）** | Bot 身份申请与审批流、独立 `@bot.<企业域名>` 邮箱前缀分配、独立 `tlbot_*` 令牌签发、允许项与禁止红线配置、AES-256-GCM 加密存储 Bot X.509 证书，以及一键 **停用并交接** 即时吊销。 |
| **双模运行架构** | 既可独立私有化部署（单机 Docker Compose 或双可用区高可用容灾），也可通过纯 React 包 `@torchlink/torchling-mount` 原生嵌入 [Torchling 炬灵 3.0](https://github.com/wintonxia-ai/Torchling-powered-by-Rakazo-Apache-2.0-)（无 `iframe`，基于 Ed25519 短时宿主断言与多 `kid`/`jti` 防重放校验）。 |

---

## 零信任架构与安全边界

<p align="center">
  <img src="./docs/assets/torchlink-architecture-zh.png" alt="TorchLink 炬联零信任架构图" width="100%" />
</p>

以下全部安全约束均由 `apps/bff` 服务端代码硬性执行，不依赖模型自觉：

- **Bot 零明文凭据**：Bot 永不持有邮箱密码，也无法直连邮局端口。所有接口调用均凭独立的 `tlbot_*` 令牌鉴权；令牌在 PostgreSQL 16 中仅保存 SHA-256 摘要，并强绑定 `(tenantId, legalEntityId, projectId, botId, fencingEpoch)`。
- **一键停用并交接**：点击「停用并交接」后立即推进 `fencingEpoch`，该 Bot 的旧令牌与活跃会话即时失效，同时保留对应员工岗位邮箱的正常人工收发能力。
- **高风险商业承诺降级（Fail-Closed）**：外发邮件一旦命中排产、留货、付款、变更收款账号等商业承诺表述，控制面自动拦停外发并降级为草稿，必须由负责人人工复核后才能发送。
- **提示词注入隔离与附件流式门禁**：返回给 Bot 的外部来信正文强制包裹 `[UNTRUSTED EXTERNAL EMAIL CONTENT]` 围栏并附带 `E2`/`E1`/`E0` 核验等级；附件下载限制 25 MiB 恒定内存流式落盘，叠加 SHA-256 校验与符号链接/覆盖写入/敏感路径拦截。
- **运维分权隔离与冷启动外发锁**：`ops_admin` 运维角色在服务端物理禁止读取任何邮件正文与附件（直接返回 `HTTP 403`）；开启 `BFF_AUTO_SEND_LOCKED_ON_BOOT=true` 后，服务重启默认锁定自动外发（返回 `HTTP 423`），需授权负责人核验后手动解锁。
- **生产包构建期洁净化检查**：`pnpm verify:prod-bundle` 在构建阶段强制校验生产前端产物不含任何 Mock 适配器、演练场景文案或邮局内核配置。

安全漏洞报告方式与生产加固清单请查阅 [SECURITY.md](./SECURITY.md)。

---

## 零依赖 MCP Server（`@torchlink/mcp-server`）

`@torchlink/mcp-server` 基于标准 `stdio` JSON-RPC 2.0 协议，以 **零运行时第三方依赖**（`"dependencies": {}`）提供 **19 项生产级 MCP 工具**，可直接接入 Torchling 3.0、Claude Desktop、Cursor、Codex 或 OpenClaw。

| 工具分组 | 工具列表 | 核心安全护栏 |
| :--- | :--- | :--- |
| **身份与健康（2 项）** | `torchlink_whoami`、`torchlink_mailbox_health` | 返回当前 Bot 绑定身份、`fencingEpoch` 及 JMAP/CalDAV 同步健康状态。 |
| **邮件、草稿与附件（9 项）** | `torchlink_list_threads`、`torchlink_read_thread`、`torchlink_download_attachment`、`torchlink_create_draft`、`torchlink_read_draft`、`torchlink_delete_draft`、`torchlink_send_email`、`torchlink_list_templates`、`torchlink_update_thread` | `[UNTRUSTED EXTERNAL EMAIL CONTENT]` 围栏、25 MiB 流式附件下载与 SHA-256 校验、`draftId` 自动回填、本地附件上传、自动维护 `In-Reply-To`/`References`。 |
| **通讯录与受控内转（2 项）** | `torchlink_list_contacts`、`torchlink_internal_forward` | 企业通讯录与 `internal_bot` 映射；内部转发限定 `<= 3` 跳防环、自动剥离外部收件人/外链/透传头，绝不触发外发。 |
| **分层日程、查忙与发邀（6 项）** | `torchlink_list_calendar_events`、`torchlink_query_free_busy`、`torchlink_preview_calendar_invitation`、`torchlink_confirm_calendar_invitation`、`torchlink_list_calendar_invitations`、`torchlink_get_calendar_invitation` | 查询窗口上限 90 天；CalDAV 查忙零标题泄露并输出 `suggestedSlots`；`timingSafeEqual` 校验 SHA-256 `previewDigest` 与 `idempotencyKey`；对外默认 `isolated` 单人 `.ics`；自动同步入站 RSVP 回执。 |

### 客户端接入示例

```json
{
  "mcpServers": {
    "torchlink": {
      "command": "node",
      "args": ["/path/to/TorchLink/packages/mcp-server/dist/cli.js"],
      "env": {
        "TORCHLINK_BFF_BASE_URL": "http://localhost:8080",
        "TORCHLINK_BOT_TOKEN": "tlbot_replace_with_issued_token"
      }
    }
  }
}
```

全部 19 项工具的完整入参定义与返回契约请参阅 [packages/mcp-server/README.md](./packages/mcp-server/README.md)。

---

## 三步本地启动（Docker Compose 一键体验）

单机三步即可拉起完整全栈环境（PostgreSQL 16.6 + 幂等迁移 `001`–`008` + 未修改官方 Stalwart Mail Server CE `v0.13.3` + Fastify BFF + Nginx Web 工作台）：

```bash
# 1. 复制本地演示环境变量文件
cp .env.quickstart.example .env.quickstart

# 2. 构建并启动全套服务（自动完成数据库迁移与演示邮箱初始化）
docker compose -f docker-compose.quickstart.yml --env-file .env.quickstart up -d --build

# 3. 检查服务健康状态
curl -fsS http://localhost:8080/api/v1/health
```

启动完成后访问 **`http://localhost:8080`**，可使用以下预置演示账号登录（默认演示密码均为 **`TorchLinkDemo2026`**）：

| 用户名 | 角色 | 预置邮箱 | 说明 |
| :--- | :--- | :--- | :--- |
| `operator` | 岗位经办人 | `procurement@bot.acme.example` | 已预置活跃采购 Bot `rfq-01@bot.acme.example` |
| `manager` | 负责人 / 审批人 | `manager@bot.acme.example` | 用于审批高风险草稿与 Bot 身份申请 |
| `ops_admin` | 运维管理员 | `ops@bot.acme.example` | 仅可查看基础设施健康（读取邮件正文与附件返回 `HTTP 403`） |

> **安全警示（LOCAL DEMO ONLY）**：`docker-compose.quickstart.yml` 与 `.env.quickstart.example` 仅用于本地评估与演示，内置固定演示口令（`TorchLinkDemo2026`）且默认关闭 HTTPS Cookie 标记（`BFF_COOKIE_SECURE=false`），**严禁直接暴露至公网生产环境**。生产单机或 Zone-A / Zone-B 双可用区容灾部署请严格遵循 [`deploy/self-hosted-mail/`](./deploy/self-hosted-mail/)、[`RUNBOOK_FAILOVER_AND_DELIVERABILITY.md`](./deploy/self-hosted-mail/RUNBOOK_FAILOVER_AND_DELIVERABILITY.md) 与 [`SECURITY.md`](./SECURITY.md)。

---

## 仓库目录与本地开发

开发环境要求：**Node.js `>= 22.0.0`**、**pnpm `>= 9.0.0`**。

```text
TorchLink/
├── apps/
│   ├── bff/                        # Node 22 + Fastify 零信任控制面、PG16 迁移（001–008）、Bot 网关
│   └── standalone-shell/           # 独立版 React 19 前端应用与 Nginx 反代容器配置
├── packages/
│   ├── core-sdk/                   # 共享领域模型、HTTP 客户端、安全与校验契约
│   ├── views/                      # 邮件 / 日历 / 联系人 / 我的 Bot 共享视图与双主题样式令牌
│   ├── http-adapter/               # 生产 BFF HTTP 适配器
│   ├── mock-adapter/               # 纯合成数据演示适配器（生产构建编译期裁剪移除）
│   ├── torchling-mount/            # 面向 Torchling 3.0 的纯 React 原生嵌入挂载包（无 iframe）
│   └── mcp-server/                 # 零运行时依赖 19 项工具 MCP Server（stdio JSON-RPC 2.0）
├── deploy/
│   ├── quickstart/                 # 一键体验幂等初始化脚本与 Stalwart 本地配置
│   └── self-hosted-mail/           # 生产级 Zone-A / Zone-B 双故障域容灾编排与切换手册
└── tools/                          # 生产产物洁净化校验与发布辅助脚本
```

常用研发与检验命令：

```bash
pnpm install              # 安装全部工作区依赖
pnpm dev                  # 以纯合成数据 Mock 模式启动前端预览（http://localhost:5173）
pnpm typecheck            # 全仓 TypeScript 类型检查
pnpm test                 # 运行 Vitest 单元、安全与合规测试套件
pnpm verify:prod-bundle   # 构建生产前端并校验无 Mock 与邮局凭据泄露
```

---

## Torchling 生态入口

TorchLink 既可作为独立企业邮件与 Bot 身份平台私有化运行，也可与 **Torchling 炬灵 3.0** 原生配合：

- **Torchling 3.0 开源仓库**：[github.com/wintonxia-ai/Torchling-powered-by-Rakazo-Apache-2.0-](https://github.com/wintonxia-ai/Torchling-powered-by-Rakazo-Apache-2.0-)
- **Torchling 官方网站**：[www.torchling.com](https://www.torchling.com/)
- **TorchLink 独立入口**：[link.torchling.com](https://link.torchling.com/)
- **统一产品文档中心**：[www.torchling.com/docs/torchlink.html](https://www.torchling.com/docs/torchlink.html)

---

## 开源许可与第三方合规边界

- **原创代码（`Apache-2.0`）**：本仓库全部原创代码均采用 **Apache License 2.0** 协议开源，详见 [LICENSE](./LICENSE)、[NOTICE](./NOTICE) 与 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
- **零内嵌邮局源码**：本仓库不包含、未修改也未静态链接任何 Stalwart Mail Server 或 Roundcube 源码。
- **未修改 Stalwart 社区版跨进程隔离（`GNU AGPLv3`）**：`docker-compose.quickstart.yml` 与 `deploy/self-hosted-mail/` 仅引用上游官方未修改镜像 `stalwartlabs/stalwart:v0.13.3`（上游仓库：[github.com/stalwartlabs/stalwart](https://github.com/stalwartlabs/stalwart)，采用 **GNU AGPLv3** 协议），以独立容器跨进程运行，仅通过 JMAP / CalDAV / SMTP / IMAP / HTTP 标准网络协议与 `apps/bff` 通信。
- **下游部署者 AGPLv3 第 13 条合规提示**：以独立容器运行未修改的官方 Stalwart 镜像不会改变 TorchLink 原创代码的 Apache-2.0 许可属性；但如果下游部署方**自行修改了 Stalwart 源码**并对外提供网络交互服务，则须严格履行 **GNU AGPLv3 第 13 条**义务，向网络交互用户提供修改后的 Stalwart 对应源码（详见 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)）。
- **可插拔邮局内核接口（`SelfHostedMailKernelAdapter`）**：若企业因合规要求希望替换为非 AGPL 邮局后端或采购 Stalwart 商业企业版（SEL），只需实现 [`apps/bff/src/kernel/types.ts`](./apps/bff/src/kernel/types.ts) 中的 `SelfHostedMailKernelAdapter` 接口，无需改动任何前端页面、控制面策略或 MCP 工具契约。

---

## 参与贡献

欢迎提交缺陷报告、安全加固建议、自定义邮局内核适配器与文档改进。提交 Pull Request 前请先阅读 [CONTRIBUTING.md](./CONTRIBUTING.md)。
