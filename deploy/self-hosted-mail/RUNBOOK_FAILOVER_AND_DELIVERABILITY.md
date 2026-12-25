# TorchLink 双故障域容灾逃生演练与外部对手方投递验证规程

- **适用基线**：TorchLink 自建 Bot 邮局（Stalwart CE `v0.13.3`）与 BFF 双故障域高可用部署模板（`deploy/self-hosted-mail/`）
- **生效前提**：生产环境公网正式投产前，建议在预发环境完整跑通本规程并留存验证记录，确保容灾与投递链路全部达标。
- **预发验证说明**：本文件及 `deploy/self-hosted-mail/zone-b/backup-mx.toml.example` 中的 Stalwart v0.13.3 表达式语法、监听器限定与 Sieve 三分流配置，均**应在预发真实容器演练中逐项实测验证**，同时按所在法域与组织内部合规要求完成邮件服务合规备案与开源许可合规审查。

---

## 一、双故障域架构与单活自动发信锁前提

| 故障域 | 部署组件 | 职责与核心约束 |
|---|---|---|
| **Zone-A（主故障域）** | 未修改官方 Stalwart CE 容器（`stalwartlabs/stalwart:v0.13.3`，`MX 10`）+ 独立 PostgreSQL 16 + 独立 `apps/bff` + 异地 S3 加密交接包定时同步 | 唯一运行 TorchLink BFF 与自动代发门禁的区域；停掉 BFF 容器时 Stalwart 25/465/587/993 必须持续收信 0 退信。**主站重启默认保持自动发信锁定（`BFF_AUTO_SEND_LOCKED_ON_BOOT=true`），未完成全量对账与业务+运维双签前严禁解锁自动发信。** |
| **Zone-B（备故障域，异机房/异可用区）** | 轻量 Backup MX（`stalwartlabs/stalwart:v0.13.3`，`MX 20`：按监听器分离触发入站 `redirect :copy` 至独立本地域 **`duty-escape@zone-b.local`**，绝不本地抢占 `procurement@bot.<entity>.company.example` 别名，原件保留中继队列待回灌 `mx1`）+ 独立人工逃生 Webmail（锁定 Roundcube，**直连 Zone-B 本地 `ssl://backup-mx:993` 读信，出站经 Zone-B 本地 `tls://backup-mx:587` 受 `zone-b-enforce-role-sender` 强校验后再转发至客户自有合规 SmartHost，预置原岗位身份并锁定 `identities_level = 3`，零依赖 Zone-A `mx1`/BFF/外部 IdP**）+ 异地 S3 只读加密交接包桶 + 预装镜像 `curlimages/curl:8.12.1` 独立带外告警 Watchdog | **单活自动发信锁**：严禁在 Zone-B 运行任何自动代发 Bot 或第二套活跃 BFF，彻底杜绝双活脑裂重复发信。 |

---

## 二、主站断电 & 主站断网两次独立逃生演练规程

> **演练前提**：
> 1. **分别独立执行两次**演练：**演练 A（主站整机断电/强制关机）** 与 **演练 B（主站公网出入站断网/防火墙黑洞）**；
> 2. 演练全程**禁用主站 `mx1`、主站 BFF 登录与宿主 SSO 系统**，且**原业务经办人缺席**（由备岗值班人接手）；
> 3. 运维/技术管理员全程**不得查看任何商业报价邮件正文或底价**。

### 2.1 5 / 15 / 30 分钟分级验收表

| 时间目标 | 验收目标 | 执行步骤 | 客观验收证据 |
|---|---|---|---|
| **T0** | 注入故障并记录精确起算时间 | 演练 A：直接对 Zone-A 宿主机执行硬断电/Stop Instance；演练 B：封禁 Zone-A 公网入出向全部端口。记录精确故障发生时间戳 **`T0`**（所有 5/15/30 分钟 SLA 均以 **`T0`** 为起算零点）。 | 云控制台关机/黑洞截图 + Zone-B `oob-alert-watchdog` 发出独立 Webhook/短信/语音告警记录。 |
| **≤ 5 min** (`T - T0 ≤ 5m`) | **备站接管收信并自动抄送至隔离值班镜像邮箱（0 退信）** | 从外部真实邮箱对手方测试域向 `@bot.<entity>.company.example` 连续发送 3 封测试业务来信（含 1 封带 PDF 附件），提前记录每封的 `Message-ID` 与 PDF 原始 SHA-256。 | DNS `MX 20` 命中，Zone-B `backup-mx` 将 3 封原件保留在 `forward-to-zone-a-primary` 中继队列，同时经 `zone-b-outage-copy`（`redirect :copy`）将 3 封完整副本落入 `duty-escape@zone-b.local`；发信方 **0 退信、0 拒收**。 |
| **≤ 15 min** (`T - T0 ≤ 15m`) | **值班人查全故障期新信 + 历史原文 / 期限 / 冻结 / 在途** | 按下文 **2.2 节可核查操作步骤** 执行：值班人签收独立带外告警 → 凭 Zone-B 独立凭据登录逃生 Webmail 查验 3 封新信与 PDF（核对 SHA-256）→ 从异地 S3 下载 `.tlpkg` 并在离线终端凭 2-of-3 私钥分片解密查全故障前原文/期限/冻结/在途清单。 | 值班签收时间戳 `T_ack - T0 ≤ 15m` + 3 封新信 `Message-ID` 三方关联取证（队列 + IMAP `SEARCH` + PDF SHA-256）+ 全部 4 类历史清单核验记录。 |
| **≤ 30 min** (`T - T0 ≤ 30m`) | **原岗位地址安全人工回复并获对端确认** | 按下文 **2.2 节步骤 4** 执行：值班人使用 Roundcube 预置且锁定的原岗位身份（`procurement@bot.<entity>.company.example`，`identities_level = 3`），经 Zone-B `backup-mx:587` 强校验并转发客户自有合规 SmartHost 发出安全人工回复，并获对端确认。 | 对端收件时间 `T_reply - T0 ≤ 30m`，原信头显示 `From` 为原岗位地址且 SPF/DKIM/DMARC 正常，对端回复确认收到，且人工回复记录登记入独立人工台账。 |

### 2.2 Zone-B 独立逃生逐步可核查操作与取证步骤

#### 演练前置预检（故障注入前逐项确认）
1. **[ ] 空库首次登录唯一锁定 `From == ZONE_B_ALLOWED_FROM_ADDRESS` 核对**：`escape-webmail` 启动时根据 `.env` 中的 `ZONE_B_ALLOWED_FROM_ADDRESS` 与 `ZONE_B_DUTY_MAILBOX` 原子生成唯一单行 `/tmp/torchlink-roundcube-virtuser.txt`（缺失或格式非法立即 fail-closed 退出），并由 `escape-identity.inc.php` 强校验映射与环境变量完全一致且强制 `identities_level >= 3`。更换任意客户域名后，在**空 SQLite 库状态下首次登录** `duty-escape@zone-b.local`，核验默认唯一发件身份严格等于 `ZONE_B_ALLOWED_FROM_ADDRESS`（绝不回退到登录邮箱或旧示例地址），且无法新增或修改发件邮箱地址。
2. **[ ] 客户自有 SmartHost 允许原岗位 `From` 发信授权预检**：在演练前确认并冒烟验证——Zone-B 使用独立凭据 `ZONE_B_SMARTHOST_USERNAME` 连接 `${SMARTHOST_HOST}:587`（STARTTLS）时，允许代发 `MAIL FROM` / `Header From: procurement@bot.<entity>.company.example` 且不改写/破坏发件域 DKIM/DMARC 对齐。

#### 步骤 1：在 Zone-B 宿主机本机按 `Message-ID` 逐封关联三方证据（`≤ 5 min`，仅访问 `127.0.0.1` 回环端口）
运维与值班人协同在 **Zone-B 宿主机本机** 完成以下 **三方强关联核查**（管理端口 `127.0.0.1:18080` 与只读核验端口 `127.0.0.1:10993` 仅绑定宿主机回环、绝不对公网开放；运维仅核查队列与信头元信息，**严禁打开或打印商业报价正文**）：
```bash
# ① Stalwart 队列查询（Zone-B 宿主机本机访问回环管理端口 http://127.0.0.1:18080）：
#    逐封确认 3 封原件均位于 Zone-B 中继队列等待回灌 mx1（按 Message-ID / 收件人匹配）
stalwart-cli -u http://127.0.0.1:18080 -c "${STALWART_ADMIN_USER}:${STALWART_ADMIN_PASSWORD}" \
  queue list --limit 50

# ② IMAP SEARCH 精确检索（Zone-B 宿主机本机访问回环 IMAPS 端口 127.0.0.1:10993）：
#    确认 duty-escape@zone-b.local 的 INBOX 已收到全部 3 封副本（逐封带入发送方 Message-ID）
openssl s_client -quiet -connect 127.0.0.1:10993 <<EOF
a1 LOGIN "duty-escape@zone-b.local" "${ZONE_B_DUTY_IMAP_PASSWORD}"
a2 SELECT INBOX
a3 SEARCH HEADER Message-ID "<TEST_MSG_ID_1>"
a4 SEARCH HEADER Message-ID "<TEST_MSG_ID_2>"
a5 SEARCH HEADER Message-ID "<TEST_MSG_ID_3_WITH_PDF>"
a6 LOGOUT
EOF
```
- **③ PDF 附件 SHA-256 一致性核对**：值班人在步骤 2 从 `duty-escape@zone-b.local` 下载测试 PDF 附件并执行 `sha256sum <downloaded.pdf>`，核对摘要与发信端原始 PDF 的 SHA-256 **64 位完全一致**。

#### 步骤 2：值班人凭 Zone-B 独立凭据登录逃生 Webmail 核查故障期新信（`≤ 15 min`）
1. 备岗业务值班人首先通过独立带外告警通道（企业 IM/短信/语音）回复签收，记录 `T_ack`（验证 `T_ack - T0 ≤ 15m`）；
2. 值班人经 Zone-B VPN 访问独立逃生 Webmail（`https://escape-webmail.zone-b.<entity>.company.example/`，读信连接 `ssl://backup-mx:993`，**完全不经 Zone-A `mx1`、BFF 或宿主 IdP**）；
3. 从 Zone-B 离线值班密封凭据袋取出独立账号 `duty-escape@zone-b.local` 与密码 `ZONE_B_DUTY_IMAP_PASSWORD` 登录（登录操作自动落审计日志）；
4. 在 `INBOX` 中逐封核验故障期新收到的 **3 封测试来信**，下载 PDF 附件并登记其 SHA-256 校验通过结果。

#### 步骤 3：离线拉取 `.tlpkg` 并用 2-of-3 离线私钥分片恢复故障前原文 / 期限 / 冻结 / 在途（`≤ 15 min`）
```bash
# 1. 值班人在受控终端从 Zone-B 异地只读对象存储下载最新签名加密交接包（不含任何解密私钥）
aws --endpoint-url "${HANDOVER_S3_ENDPOINT}" s3 ls \
  "s3://${HANDOVER_S3_BUCKET}/${HANDOVER_S3_PREFIX}/"
aws --endpoint-url "${HANDOVER_S3_ENDPOINT}" s3 cp \
  "s3://${HANDOVER_S3_BUCKET}/${HANDOVER_S3_PREFIX}/<LATEST_PKG>.tlpkg" ./

# 2. 拷贝至物理离线终端，先用固定 Ed25519 签发公钥验签（防篡改），再用 2-of-3 离线持有人私钥分片解密
torchlink-handover-cli verify \
  --package ./<LATEST_PKG>.tlpkg \
  --signing-pub-key /secure/offline-pinned-ed25519.pub.pem

torchlink-handover-cli decrypt \
  --package ./<LATEST_PKG>.tlpkg \
  --shares 2-of-3 \
  --ops-key /secure/offline-ops-custodian.key \
  --sensitive-share-1 /secure/offline-custodian-1.share \
  --sensitive-share-2 /secure/offline-custodian-2.share \
  --out ./handover-review/
```
**取证要求**：从 `./handover-review/` 核查并登记故障前 4 类必查清单：① 历史报价原文；② 只读截标截止日；③ 高危疑似承诺冻结会话；④ `in_flight_unknown` 在途锁定记录。

#### 步骤 4：经 Zone-B `backup-mx:587` 受控转发至客户自有 SmartHost 完成原岗位人工回复（`≤ 30 min`）
1. 在 Zone-B 逃生 Webmail 中确认发件人已自动锁定为预置原岗位身份 **`From: procurement@bot.<entity>.company.example`**（无需手工临时修改发件人）；
2. 值班人点击发送后，邮件经 Roundcube → Zone-B 内部 `tls://backup-mx:587`（以 `duty-escape@zone-b.local` 认证），先通过 `[session.mail]` 的 `zone-b-enforce-role-sender` 校验发件人合法性，再由 `[queue.strategy]` 统一路由至客户自有合规 SmartHost（`customer-smarthost`）投递外网，**既零依赖 Zone-A `mx1`，又不绕过备站发件控制**；
3. 值班人发出的安全人工回复明确仅作常规澄清/进度确认，**严禁在未获双控审批前做出留货、排产或下单承诺**；
4. 核验对端外部测试域在 `T_reply - T0 ≤ 30m` 内收到该回复，核对原始信头：`From` 为原岗位地址、`SPF=pass`、`DKIM=pass`、`DMARC=pass`，并取得对端文字回复确认；
5. 将本笔人工回复的 `Message-ID`、时间与摘要登记入《故障期人工回复独立台账》供恢复去重。

### 2.3 零丢失集合核对、主站重启默认禁发与业务 + 运维双签恢复 Checklist

> **恢复安全约束**：
> - **主站重启默认保持自动发信锁定（禁发）**：Zone-A 恢复启动时 `apps/bff` 默认以 `BFF_AUTO_SEND_LOCKED_ON_BOOT=true` 启动，阻断一切自动 Bot 发信与旧队列放行；
> - **缺少全量对账或缺少业务/运维任一方书面签字前，严禁解锁自动发信**；
> - **核对 `Sent` 目录未命中时的诚实规则**：若某笔 `in_flight_unknown` 仅查 `Sent` 目录未命中且无其他正反向实证，必须继续保留为 **`unknown`（待进一步人工核实）**，**绝不推定为“未发”或“已发”**，仅在取得明确外置实证后方可人工结案（若确认未发，旧审批令牌永久作废）。

恢复执行步骤：

1. **[ ] 确认主站重启默认禁发锁生效**：重启 Zone-A Stalwart 与 BFF 后，第一时间核查 BFF 处于自动发信锁定态（禁止 Bot 自动发信与自动重试），确认没有任何旧队列自动重发。
2. **[ ] 回灌 Zone-B Backup MX 队列至 Zone-A**：待 Zone-A Stalwart（`MX 10`）就绪，触发并验证 Zone-B `backup-mx` 将故障期间受理的 3 封新来信全部投递回 Zone-A `INBOX`（因 `duty-escape@zone-b.local` 位于隔离本地域且未抢占业务地址别名，原件完整回灌无截留）。
3. **[ ] 零丢失唯一记录并集核对（按 `Message-ID` / 业务单号逐笔对账）**：
   - **存量 + 新增并集核对**：以唯一 `Message-ID` 为键，核对恢复后主库邮件集合完整包含 **`「故障前已受理存量集合 ∪ 故障期 Zone-B 新增受理集合（3 封）」`**，缺失数为 **0**、重复入库数为 **0**（即 `|Recovered ∩ (PreOutage ∪ OutageNew)| == |PreOutage ∪ OutageNew|`）；
   - **故障期人工回复单独建账去重**：将值班人在 Zone-B 通过独立人工通道发出的回复（按 `Message-ID` 与对端回执）单独登记入恢复对账台账并同步回写会话状态，确保 BFF 解锁后**绝不对已人工处理的会话重复触发 Bot 自动回复**。
4. **[ ] 逐笔核查所有 `in_flight_unknown` 在途记录**：
   - 核查每笔确定性 `Message-ID` 是否存在于 `Sent` 与客户 SmartHost 投递日志；
   - **仅查 `Sent` 未命中时保留 `unknown`**，不推定未发或已发；取得完整实证确认未发后执行 `manual-reconcile('confirmed_not_sent')` 永久作废旧审批令牌。
5. **[ ] 业务负责人 + 运维负责人双签解锁自动发信（缺任一方签字严禁解锁）**：
   - 业务值班/采购负责人书面签字（确认故障前存量 + 故障期新信无遗漏、人工回复衔接完整、`unknown` 已逐笔定性）：`_________________` 时间：`________`
   - 运维负责人书面签字（确认 Zone-B 队列已清空、主备单活自动发信锁完好、全程零接触报价正文与底价）：`_________________` 时间：`________`

---

## 三、外部对手方邮箱 7 天投递与回执验证规程

> **验证原则**：外部主流邮箱服务商（如企业邮、Microsoft 365、Google Workspace、网易/阿里等）应作为**独立默认策略的外部对手方（External Counterparty Oracle）**进行真实投递验证，**严禁将测试子域加入收件方白名单或免检名单**，并针对主要目标收件方逐家实测。

### 3.1 正常投递样本矩阵 + 独立硬退信测试桶

为避免“正常业务邮件零永久拒收”与“无效地址硬退信测试”在统计口径上冲突，本规程将二者严格分桶：

#### A. 主体正常业务投递样本（连续 7 天，零永久拒收）
- **对手方测试域**：至少 **2 个独立默认反垃圾策略的外部测试域**（`Domain-A`、`Domain-B`，零白名单）。
- **每域每方向样本量**：`Domain-A` 60 封（出站 30 封 + 对端回信入站 30 封），`Domain-B` 60 封（出站 30 封 + 对端回信入站 30 封），总计 **120 封**，均匀分布于连续 **7 个自然日**。
- **每域 30 封出站场景配比（严格拆清实际改期）**：
  1. **10 封普通商务询价/多轮回复**（纯文本 + 沙箱 HTML、多语言主题、`In-Reply-To`/`References` 连续 3 轮串联）；
  2. **10 封无害 PDF/XLSX 业务附件**（1–5 MB 规格书/询价表，携带 64 位 SHA-256 留痕）；
  3. **10 封实际日历改期通知（RFC 6047 iMIP `METHOD:REQUEST` 含递增 `SEQUENCE` 改期，单家隔离 `ical_uid`、显式 `TZID`）**：**首次会议邀请另行前置发出、不抵扣这 10 次实际改期指标**，确保每域满额实测 **10/10 实际改期** 与对端“接受/谢绝”回执解析。

#### B. 独立硬退信（DSN）负向测试桶（单独计项，不计入正常样本零拒收口径）
- 每域额外向明确不存在的地址各发送 **2 封**负向测试信（合计 **4 封**，单列台账），专项验证 RFC 3464 DSN / SmartHost 退信回流与失败闭环，严禁与 120 封正常样本混算。

### 3.2 投递与回执 6 项核心指标（ECO-01 ~ ECO-06）

| 验收编号 | 验收维度 | 通过标准 |
|---|---|---|
| **ECO-01** | **主收件箱入箱率（15 分钟）** | 120 封主体样本中，每域每方向 **≥ 29 / 30 封**在发送后 **15 分钟内直达主收件箱（Inbox）**（非垃圾箱/归档/拦截）；**24 小时内 100% 可定位**；主体 120 封内 **0 封永久拒收、0 封无法定位、0 封重复投递、0 封错报成功**。 |
| **ECO-02** | **外发三元认证对齐** | 抽检收件方原始信头（Show Original），全部邮件记录 **`spf=pass`、`dkim=pass`（2048-bit RSA 与 `@bot.<entity>.company.example` 对齐）、`dmarc=pass`**，无 `softfail`/`none`/`permerror`。 |
| **ECO-03** | **回信入站与防伪造头注入** | 对端回信 100% 落入自建 Stalwart `INBOX`；最外层 `Authentication-Results` 由我方固定 `authserv-id` 写入，外部注入的伪造 `Authentication-Results` 头 100% 被清洗，合法回信身份判定准确。 |
| **ECO-04** | **iMIP 实际改期双向渲染** | 每域 **10 / 10 次实际改期全部达标**（不含首邀抵数）：对端客户端正确渲染改期后会议卡片且无时区偏移；对方点击“接受/谢绝”回传的 `method=REPLY` `.ics` 准确回写 `imip_partstat`（绝不把拒绝误记为接受）。 |
| **ECO-05** | **72 小时迟到退信（DSN）与独立负向退信复核** | 1. 7 天发信结束后额外静默观察 **72 小时**，复核主体 120 封无任何迟到退信被错报为成功；<br>2. 独立负向退信桶的 4 封无效地址测试信须在 5 分钟内收到标准 RFC 3464 DSN（或 SmartHost 退信回调），BFF 准确匹配 `action_id` 并闭环更新为失败/退信态。 |
| **ECO-06** | **多轮对话线程串联 & 前端诚实展示** | 连续 3 轮往返回复 `Message-ID`/`In-Reply-To`/`References` 零篡改；前端逐收件人诚实展示状态，明确区分“自建已发送目录受理”与“对端收件箱到达”。 |

### 3.3 外部收件人认知与可回复性验证

- **样本**：10 名未接触过 TorchLink 的外部普通邮箱用户；测试首封来信、换岗通知、旧号核验、失联核验 4 个场景。
- **目标指标**：
  - **≥ 9 / 10 人**在 60 秒内说清 Bot 所属企业、授权边界与独立核实路径；
  - **10 / 10 人**无需登录、无需插件、无需点击外部链接即可直接回复到原岗位/值班人；
  - **0 人**将“企业自述，未经第三方核验”误认为签约/付款/留货授权；
  - **0 次**已停用旧号对外显示为有效。
