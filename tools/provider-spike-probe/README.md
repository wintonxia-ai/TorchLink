# TorchLink Provider Capability Spike 自动化探针 CLI（`@torchlink/provider-spike-probe`）

本工具包用于对目标企业邮箱与日历服务商执行**零侵入、硬护栏保护的协议能力实测（M1–M6）**，并输出通过 `@torchlink/core-sdk/provider-capability` `ProviderCapabilityRecordSchema` 强校验的结构化 JSON 与 Markdown 实测矩阵报告。

> **架构与构建隔离声明**：本工具包位于 `tools/provider-spike-probe/`，且 `provider-capability` 契约采用独立子路径导出 `@torchlink/core-sdk/provider-capability`（不在 `@torchlink/core-sdk` 主入口重导出）。`apps/standalone-shell` 与 `packages/views` 对其**零引用**，`pnpm build:prod` 与 `pnpm verify:prod-bundle` 强制保障探针与契约词零进入前端生产包。

---

## 一、硬安全护栏（代码层强制，不可通过参数或环境变量绕过）

1. **精确白名单门禁**：`PROBE_ALLOWED_RECIPIENTS` 必须显式列出隔离测试账号（严禁 `*` 或域名通配）；任一发信 / iMIP 目标不在白名单，立即抛出 `PolicyViolationError` 并以退出码 **`42`** 硬中止。
2. **不可绕过的全局发信硬上限**：`controlled_tenant`（及默认模式）下 `PROBE_MAX_SEND_COUNT` 代码层死锁 **`<= 5`**；仅显式 `targetKind === 'local_standard'` 本地靶机允许 **`<= 6`**（为可选 1 封受控 DSN 退信探测留额）。任意超额配置均以退出码 **`42`** 阻断；发信槽位在等待间隔（`>= 3000ms`）前原子占位并串行化，防止并发超发。
3. **只读无副作用原则**：IMAP 默认使用 `EXAMINE`（只读）与 `BODY.PEEK[]`（字节级精确字面量读取，兼容多片 TCP/TLS 分片及非 UTF-8 原始字节），仅处理标题含 `[TL-SPIKE:<run_id>]` 标记的自测邮件，绝不落盘历史无关邮件正文。
4. **纵深全链路脱敏**：所有日志、错误堆栈、JSON 与 Markdown 报告统一经过 `redactSecrets()` 脱敏过滤（覆盖明文密钥、`base64(secret)`、复合凭据 `base64(user:secret)`、`base64(\0user\0secret)`、含转义引号的 `IMAP LOGIN` 与 `Authorization`/`Cookie` 头）；`.gitignore` 强制拦截 `.env.spike.local`、`*.capability.local.json`、`*.local.report.md`、`spike-reports/*.local.*`。
5. **写操作 0 重试**：发信与写操作重试严格为 `0`（对齐 `in_flight_unknown` 原则）；只读探针重试上限 2 次（`1s -> 3s`）。
6. **受控租户撤权合规分流**：当 `targetKind === 'controlled_tenant'`（真实企业租户）时，M4 撤权探针仅被动观测服务端主动断连与独立服务商审计记录，**严禁复用已撤凭据强行读写**（强制开启会以退出码 `42` 中止）；交互式按键仅记录人工确认时间 `operatorPromptConfirmedAt`，绝不伪装成服务商 `T1` 或审计回执。

---

## 二、本地标准协议靶机（Stalwart 单容器）快速启动

```bash
# 1. 启动 Stalwart 本地单容器标准靶机（仅绑定 127.0.0.1：IMAP 10143/10993、SMTP 10587/10465、HTTP/CalDAV 18080）
docker compose -f tools/provider-spike-probe/docker/docker-compose.stalwart.yml up -d

# 2. 首次启动查看容器日志获取临时管理员密码，并在 http://127.0.0.1:18080 创建测试域与 2 个测试账号
docker logs torchlink-spike-stalwart

# 3. 复制通用模板（端口已默认对齐 10143/10587）并填写本地靶机测试账号
cp tools/provider-spike-probe/.env.spike.example .env.spike.local

# 4. 先跑 dry-run 做配置与护栏预检（不发网络请求；仅代表配置校验，不代表厂商实测通过）
pnpm spike:probe -- --provider stalwart --env .env.spike.local --dry-run

# 5. 运行常规 M1-M6 基线实测（总发信 5 封：M2 1 封 + M3 1 封 + M6 3 封，严格 <= 5）
pnpm spike:probe -- \
  --provider stalwart \
  --target-kind local_standard \
  --env .env.spike.local \
  --modules all \
  --batch-label stalwart-baseline \
  --out ./spike-reports/stalwart

# 6. 如需额外验证受控 DSN 退信（单独命令运行，或仅在 local_standard 下设置 PROBE_MAX_SEND_COUNT=6）
pnpm spike:probe -- \
  --provider stalwart \
  --target-kind local_standard \
  --env .env.spike.local \
  --modules smtp \
  --enable-dsn-bounce-probe \
  --batch-label stalwart-dsn \
  --out ./spike-reports/stalwart
```

> 说明：如本机未安装 Docker，运行 `pnpm test` 仍会在本地轻量 in-process TCP/HTTP 协议靶机上全绿验证硬护栏、M1–M6 协议链路、红队全部 5 组反例及所有跨字段不变量。

---

## 三、通用国内企业邮（腾讯 / 阿里 / 网易）本地实测方式

1. 复制脱敏模板为本机未入库文件 `.env.spike.local`（Linux/macOS 请执行 `chmod 600 .env.spike.local`）；
2. **严禁**把 `.env.spike.local`、明文密码、客户端专用密码或 OpenAPI Secret 粘贴到聊天、工单、Issue 或 Git 提交中；未启用的可选凭据字段请保持留空，**不要**随手复制多份临时凭据文件；
3. 先跑 `--dry-run` 确认白名单与护栏通过（注意：`--dry-run` **仅做本地配置与护栏预检，不代表厂商能力通过**），再分批次执行协议实测与 M4 撤权观测；
4. 受控租户模式下报告默认输出为 `*.local.*` 并按 `--batch-label` / 独立 `--out` 子目录区分批次与证据索引，已在 `.gitignore` 自动拦截。

---

## 四、《腾讯企业邮（企业微信邮箱）15 分钟初筛本地实测操作清单》

> **耗时说明**：常规初筛约 **15 分钟**；若 M4 撤权观测期间服务端未主动踢断旧连接，每轮观测窗最坏会等满 `--observe-window-sec 180`（两轮合计额外最多 **+6 分钟**，总计约 **15–21 分钟**）。注意：单次初筛未采集 3 轮撤权覆盖矩阵与红队回归证据时，报告中 RT1–RT5 将显式记为 `unverified`，裁定自动落在 `readonly_manual_fallback`（严禁放行自动停用/自动代发）。

### 第 1 步：准备唯一本机 `.env.spike.local` 与隔离测试账号（3 分钟）

1. 复制腾讯企业邮专用脱敏模板（已预设 `imap.exmail.qq.com:993`、`smtp.exmail.qq.com:465`、`SPIKE_TARGET_KIND=controlled_tenant`）：
   ```bash
   cp tools/provider-spike-probe/.env.spike.tencent-exmail.example .env.spike.local
   ```
2. 在企业微信邮箱后台仅对隔离测试账号开启 IMAP / SMTP，并生成临时客户端专用密码：
   - 必填：`SPIKE_PROVIDER_TIER`（`basic` 或 `pro_vip`）、`PROBE_ALLOWED_RECIPIENTS`（精确列出 2 个隔离测试账号，禁止 `*`）、`PROBE_A_*`（普通成员测试号）、`PROBE_B_*`（公共邮箱测试号或第二测试成员号）；
   - 未启用项：`PROBE_CALDAV_*`、`PROBE_OPENAPI_*`、`PROBE_DSN_TEST_NONEXISTENT_ADDR` 请全部**保持留空**，避免残留无效占位符。

### 第 2 步：配置与硬护栏预检（1 分钟，零网络请求）

```bash
pnpm spike:probe -- --provider tencent --env .env.spike.local --dry-run
```

> 仅验证白名单格式、`MAX_SEND_COUNT <= 5` 与脱敏配置是否合法，**不代表厂商实测通过**。若配置了通配符或 `PROBE_MAX_SEND_COUNT > 5`，将立即以退出码 `42` 中止。

### 第 3 步：批次 1 — 普通成员测试号协议初筛（5 分钟）

```bash
pnpm spike:probe -- \
  --provider tencent \
  --target-kind controlled_tenant \
  --env .env.spike.local \
  --modules imap,auth_headers,smtp,caldav,imip \
  --batch-label member-protocol \
  --out ./spike-reports/tencent-member
```

- 严格发信 5 封（M2 1 封 + M3 1 封 + M6 3 封），全部只发往白名单测试号，报告独立写入 `./spike-reports/tencent-member/`（文件名含 `member-protocol` 批次标识，不与后续批次互相覆盖）。
- **跨外域 E1 边界提醒**：同域互发（`PROBE_B_CROSS_PROVIDER=false`）属于 `intra_tenant`，**不能外推外部入站清洗能力**，E1 会按红线强制降级为 `false`（显示“暂时无法核实发件域”）；如需验证真实外部入站 E1，须用另一已授权外域测试服务商账号置 `PROBE_B_CROSS_PROVIDER=true`，且具备服务商入站网关边界证明（`PROBE_TRUSTED_BOUNDARY_VERIFIED=true`）后单独重跑 `--modules auth_headers`。

### 第 4 步：批次 2 & 3 — M4 撤权“普通成员 vs 公共邮箱”独立分批观测（4–10 分钟）

> **合规与诚实记账说明**：腾讯企业邮固定运行于 `controlled_tenant` 模式，探针在 `T0` 前建立只读 `IDLE` 连接，等待管理员在后台撤销并按 `Enter` **之后**才开始 `180s` 观测窗倒计时，且绝不复用已撤凭据强行读写。按 `Enter` 仅记录 `operatorPromptConfirmedAt`，无服务商 API 审计回执时 `T1` 记 `unverified`，绝不伪造通过或宣称“全部停用”。

1. **批次 2：普通成员测试号撤权观测**（输出至独立目录 `./spike-reports/tencent-member/`）：
   ```bash
   pnpm spike:probe -- \
     --provider tencent \
     --target-kind controlled_tenant \
     --env .env.spike.local \
     --modules revocation \
     --revoke-mode interactive \
     --observe-window-sec 180 \
     --batch-label member-revoke \
     --out ./spike-reports/tencent-member
   ```
   - 提示 `[M4 Interactive]` 后，管理员在企微后台删除该普通成员的客户端专用密码（或关闭协议开关），回终端按 `Enter` 启动 180s 被动观测，并另行人工验证网页端主账号登录不受影响（通道 6）。

2. **批次 3：公共邮箱测试号撤权对照**（直接在唯一的 `.env.spike.local` 中将 `PROBE_A_EMAIL`/`PROBE_A_AUTH_SECRET` 原地切换为公共邮箱测试号，**不要额外复制多份含密钥的临时文件**，输出至独立目录 `./spike-reports/tencent-public/`）：
   ```bash
   pnpm spike:probe -- \
     --provider tencent \
     --target-kind controlled_tenant \
     --env .env.spike.local \
     --modules revocation \
     --revoke-mode interactive \
     --observe-window-sec 180 \
     --batch-label public-mailbox-revoke \
     --out ./spike-reports/tencent-public
   ```
   - 在企微后台或经官方接口（`exmail/publicmail/get_auth_code_list` → `exmail/publicmail/delete_auth_code`）仅删除该公共邮箱的测试专用密码，回终端按 `Enter` 观测既有 `IDLE` 断连情况，同时核对岗位值班人人工收发不受影响。

### 第 5 步：对照归档与安全清理（2 分钟，务必执行！）

1. 按独立目录分别审阅三份批次报告（避免只看单份“最新报告”遗漏对照结论）：
   - 协议初筛：`spike-reports/tencent-member/tencent-*-member-protocol-*.local.report.md`
   - 普通成员撤权：`spike-reports/tencent-member/tencent-*-member-revoke-*.local.report.md`
   - 公共邮箱撤权：`spike-reports/tencent-public/tencent-*-public-mailbox-revoke-*.local.report.md`
2. **立即安全清理**：
   - 在企业微信邮箱后台**撤销/删除本次实测生成的全部普通成员客户端专用密码、公共邮箱客户端专用密码及测试 OpenAPI Secret**；
   - 清空或删除本机唯一的 `.env.spike.local` 凭据文件。
