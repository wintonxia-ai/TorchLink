# TorchLink（炬联）

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](./LICENSE)

**TorchLink（炬联）** 是一个开源的企业级 **人机同域 Bot 身份、企业邮箱与协作日历平台**，提供独立私有化部署 Web 应用、受控 BFF 控制面、PostgreSQL 16 状态库、标准 MCP Server 网关以及可嵌入宿主工作台的薄挂载组件，并可与未修改的官方 Stalwart Mail Server CE 独立容器协作运行。

- 官方产品文档：[https://www.torchling.com/docs/torchlink.html](https://www.torchling.com/docs/torchlink.html)
- 开源仓库：[https://github.com/wintonxia-ai/TorchLink](https://github.com/wintonxia-ai/TorchLink)
- 许可证：[Apache License 2.0](./LICENSE)

---

## 核心架构

```text
Browser / Host Workbench (http://localhost:8080)
   │
   ▼
[torchlink-web] (apps/standalone-shell -> nginx:1.27-alpine)
   ├── /*       ──▶ 静态生产 SPA（零 Mock / 零后端代码残留）
   └── /api/*   ──▶ [torchlink-bff] (apps/bff, Node.js 22 + Fastify)
                      ├──▶ [postgres]      (postgres:16.6-alpine, 001..008 迁移)
                      ├──▶ [stalwart-mail] (stalwartlabs/stalwart:v0.13.3 未修改官方容器)
                      │                    经 JMAP / CalDAV / Management HTTP 跨进程通信
                      └──◀ [mcp-server]    (packages/mcp-server, stdio JSON-RPC 2.0)
                                           供 AI Agent 安全收发邮件
```

### Monorepo 目录结构

| 路径 | 说明 |
|---|---|
| `apps/standalone-shell` | 独立 Web 应用外壳（含「静水双岸」亮暗双主题登录页、四应用主框架、控制面断联诚实提示与零明文逃生卡） |
| `apps/bff` | Fastify + PostgreSQL 16 控制面后端（认证/CSRF、邮件与附件、iMIP 日历、Bot 生命周期与 X.509 名片证书、受控 Bot 网关、审计哈希链、离线加密交接包） |
| `packages/core-sdk` | 强类型领域模型、Zod 校验、企业电子名片与视觉邮件模板引擎 |
| `packages/http-adapter` | 面向真实 BFF 的 REST 适配器（`HttpOnly` Cookie + CSRF，绝不使用 `localStorage` 令牌） |
| `packages/mock-adapter` | 本地原型开发与单测用内存适配器（生产构建物理剔除） |
| `packages/views` | 四大业务视图（邮件 `MailApp`、日历 `CalendarApp`、联系人 `ContactsApp`、Bot 身份 `BotIdentityApp`） |
| `packages/torchling-mount` | 面向宿主工作台的嵌入式薄挂载包 |
| `packages/mcp-server` | 零运行时依赖标准 MCP Server（`stdio` JSON-RPC 2.0），将受控 Bot 网关暴露给 AI Agent |
| `tools/provider-spike-probe` | 企业邮箱协议能力探测 CLI 工具 |
| `deploy/quickstart` | 单机一键 Docker Compose Quickstart 配置（Nginx、Stalwart 本地配置、幂等迁移与初始化脚本） |
| `deploy/self-hosted-mail` | 生产级 Zone-A / Zone-B 双故障域自建邮局编排模板与容灾演练规程 |

---

## 核心安全边界

- **Bot 零直连 IMAP/SMTP**：Bot 永不接触明文邮箱密码，统一凭最小权限 `tlbot_*` 凭据（数据库仅存 SHA-256 哈希）访问 BFF 受控网关；停用、轮换或吊销凭据秒级生效。
- **运维物理隔离（`ops_admin` 403）**：运维管理员账号访问邮件正文、附件内容时由后端物理拦截返回 `403 Forbidden`。
- **高危承诺拦截与防窃密**：外发邮件命中排产/留货/打款/改账等高危词自动转草稿待人工确认；MCP 通道内置防提示词注入围栏与敏感凭据防外泄黑名单。
- **Fail-Closed 认证与加密**：Host Assertion 支持多 `kid` Ed25519 精确验签与 `jti` 防重放；Bot 证书私钥使用 `BFF_CERT_ENCRYPTION_KEY` 进行 AES-256-GCM 静态加密，生产态缺失密钥拒绝启动。
- **生产包纯净度门禁**：`pnpm verify:prod-bundle` 在构建期强制校验前端生产包零 Mock、零故障模拟、零 BFF/邮局内核残留。

详见 [SECURITY.md](./SECURITY.md)。

---

## 3 步单机一键 Quickstart（Docker Compose）

> [!WARNING]
> **仅限本地演示与功能体验（LOCAL DEMO ONLY）**：`.env.quickstart.example` 中的演示密码与密钥均为公开示例占位值，**严禁用于生产环境**！生产部署请务必生成强随机密钥（`openssl rand -hex 32`）、启用 HTTPS（`BFF_COOKIE_SECURE=true`）并开启重启自动发信锁（`BFF_AUTO_SEND_LOCKED_ON_BOOT=true`）。

### 前置要求

- Docker Engine / Docker Desktop（支持 Docker Compose v2）
- 本机空闲端口 `8080`（以及可选的 `127.0.0.1:18080` 用于本地查看 Stalwart WebAdmin）

### 启动步骤

```bash
# 1. 复制本地演示环境变量模板
cp .env.quickstart.example .env.quickstart

# 2. 一键构建并启动全栈容器（PostgreSQL 16 + 自动迁移/Seed + Stalwart CE + BFF + Web）
docker compose -f docker-compose.quickstart.yml --env-file .env.quickstart up -d --build

# 3. 验证健康状态
curl -fsS http://localhost:8080/api/v1/health
```

启动完成后，在浏览器打开 **`http://localhost:8080`** 即可访问 TorchLink。

### 默认本地演示账号（统一演示密码见 `.env.quickstart` 中的 `QUICKSTART_DEMO_PASSWORD`，默认 `TorchLinkDemo2026`）

| 用户名 | 角色 | 绑定邮箱 | 说明 |
|---|---|---|---|
| `operator` | `operator`（业务经办员） | `procurement@bot.acme.example` | 体验完整邮件、日历、联系人与预置 Bot（`rfq-01@bot.acme.example`） |
| `manager` | `manager`（审批负责人） | `manager@bot.acme.example` | 体验 Bot 审批与高危外发复核 |
| `ops_admin` | `ops_admin`（运维管理员） | `ops@bot.acme.example` | 验证运维账号物理不可读邮件正文（返回 `403`） |

停止并清理全部本地演示容器与数据卷：

```bash
docker compose -f docker-compose.quickstart.yml --env-file .env.quickstart down -v
```

---

## MCP Server 接入示例

构建零运行时依赖的单文件 MCP Server（Node.js 20+）：

```bash
pnpm --filter @torchlink/mcp-server build
```

1. 在 TorchLink Web 端「我的 Bot」中为目标 Bot 签发一次性 `tlbot_*` 网关凭据；
2. 参照 [`packages/mcp-server/config.example.json`](./packages/mcp-server/config.example.json) 创建仅当前用户可读的本地配置文件（如 `~/.torchlink-mcp/my-bot.json`，权限 `chmod 600`）：

```json
{
  "bffUrl": "http://127.0.0.1:8787",
  "botCredential": "tlbot_REPLACE_WITH_ONE_TIME_ISSUED_CREDENTIAL",
  "timeoutMs": 15000
}
```

3. 在支持 stdio MCP 的 Agent 客户端中启动：

```bash
node /path/to/TorchLink/packages/mcp-server/dist/cli.js --config ~/.torchlink-mcp/my-bot.json
```

完整工具列表与安全规范见 [`packages/mcp-server/README.md`](./packages/mcp-server/README.md)。

---

## 本地开发、构建与测试

需要 Node.js >= 20 与 pnpm >= 10：

```bash
# 安装工作区依赖
pnpm install

# 启动前端 Mock 模式开发服务器
pnpm dev

# 启动前端 HTTP 模式开发服务器（对接真实 BFF）
pnpm dev:http

# 全仓 TypeScript 类型检查
pnpm typecheck

# 构建后端、嵌入式挂载包与 MCP Server
pnpm --filter @torchlink/bff build
pnpm --filter @torchlink/torchling-mount build
pnpm --filter @torchlink/mcp-server build

# 构建生产前端包并执行纯净度门禁（0 命中）
VITE_TORCHLINK_GITHUB_URL=https://github.com/wintonxia-ai/TorchLink pnpm build:prod
pnpm verify:prod-bundle

# 运行全量自动化测试套件
pnpm test
```

---

## 许可证与 Stalwart CE（AGPLv3）合规隔离说明

- **TorchLink 源代码许可**：本仓库全部原创源代码采用 **[Apache License 2.0](./LICENSE)** 开源发布。本仓库**不包含也不分发**任何 Stalwart 或 Roundcube 源代码或修改版二进制。
- **未修改独立容器与跨进程边界**：Quickstart 与自托管部署编排仅引用未修改的官方容器镜像 `stalwartlabs/stalwart:v0.13.3`（GNU AGPLv3）。TorchLink BFF 与 Stalwart 之间零源码修改、零库链接、零进程内嵌入，仅通过 JMAP、CalDAV、SMTP/IMAP 与 Management HTTP API 跨进程网络通信。
- **上游源码与合规提示**：Stalwart 官方源码位于 [https://github.com/stalwartlabs/stalwart](https://github.com/stalwartlabs/stalwart)（[GNU AGPLv3 全文](https://www.gnu.org/licenses/agpl-3.0.html)）。若下游用户修改 Stalwart 源码并通过网络对外提供服务，须遵守 **AGPLv3 Section 13** 向网络用户提供修改后的对应源代码。
- **可插拔内核替代通道**：`apps/bff/src/kernel/types.ts` 抽象了 `SelfHostedMailKernelAdapter` 接口，对 AGPLv3 容器有内部合规限制的组织可在不重写前端与 BFF 业务层的情况下，接入其他标准协议邮件内核或采购 Stalwart Enterprise License (SEL)。

完整的依赖许可明细与第三方声明请参阅 [NOTICE](./NOTICE) 与 [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)。
