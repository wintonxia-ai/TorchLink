import {
  buildDefaultBotSignature,
  createBusinessRfqVisualPreset,
  createOfficialLetterVisualPreset,
  createRadarDarkVisualPreset,
  IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
  PrivateFreeBusyBlockSchema,
  SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
  validateAcpsSandboxIdentifier,
  type BotIdentityRecord,
  type CalendarEvent,
  type ComposeDraft,
  type ContactRecord,
  type ControlPlaneHealth,
  type EnterpriseProfile,
  type EscapeHatchProviderCard,
  type MailboxSyncHealth,
  type MailTemplate,
  type MailThread,
  type MockScenarioId,
  type MockScenarioMeta,
  type PrivateCalendarAuthState,
  type ReadOnlyDeadline,
  type RevocationChannelItem,
  type SessionUser,
} from '@torchlink/core-sdk';

export const MOCK_SCENARIOS: MockScenarioMeta[] = [
  {
    id: 'normal_daily',
    title: '① 正常通透日常态',
    subtitle: '四目录同步健康 · 邮件/日历/联系人/Bot 身份标准协作态',
  },
  {
    id: 'sent_lag_offline',
    title: '② Sent 目录滞后 + 控制面失联',
    subtitle: '顶部诚实断联红条 · 零明文服务商后台逃生卡 · Sent 水位滞后',
  },
  {
    id: 'high_risk_unknown_send',
    title: '③ 高危留货暂停 + 发送结果待核',
    subtitle: '疑似留货双控暂停 · 发送结果不明锁防重发 · 受控已发箱人工核验',
  },
  {
    id: 'multi_bot_handover_unconfirmed',
    title: '④ 多 Bot 停用含未确认通道 + 离线 CLI 交接包',
    subtitle: '精准停用单 Bot · 未签收不报完成 · 还有 N 项待核对与离线解密指引',
  },
  {
    id: 'deadline_conflict_contact_change',
    title: '⑤ 只读截止冲突 + 联系人换邮箱与同名防误合',
    subtitle: '改期触及只读截标提示冲突 · 换邮箱待复核不改投 · 同名并列不合并',
  },
];

export interface MockStoreSnapshot {
  session: SessionUser;
  controlPlaneHealth: ControlPlaneHealth;
  syncHealth: MailboxSyncHealth;
  threads: MailThread[];
  drafts: ComposeDraft[];
  calendarWeekStart: string;
  calendarWeekEnd: string;
  privateAuthState: PrivateCalendarAuthState;
  events: CalendarEvent[];
  readOnlyDeadlines: ReadOnlyDeadline[];
  contacts: ContactRecord[];
  bots: BotIdentityRecord[];
  enterpriseProfile: EnterpriseProfile;
  mailTemplates: MailTemplate[];
  unknownSendActionIds: Record<string, string>;
}

const DEFAULT_ESCAPE_CARD: EscapeHatchProviderCard = {
  providerName: '腾讯企业邮箱 · 独立管理后台',
  webmailUrl: 'https://exmail.qq.com/login',
  adminConsoleUrl: 'https://work.weixin.qq.com/mail/admin',
  emergencySteps: [
    '控制面离线不代表邮件服务商或后台 Bot 已停止发送，请立即直接登录企业邮箱服务商后台核对已发送目录。',
    '如需紧急切断代发权限，请在服务商后台撤销对应客户端专用密码 / OAuth 应用授权。',
    '本逃生卡仅预缓存服务商公开入口与操作指引，不含任何账号密码、私钥或商业底价明文。',
  ],
  cachedAt: '2026-12-18 16:50',
  note: '预缓存应急指引（零凭据明文）',
};

export function buildSixStandardRevocationChannels(
  stoppedAt: string,
  hasUnconfirmed: boolean,
): RevocationChannelItem[] {
  return [
    {
      channelId: 'ch_app_pwd',
      channelType: 'app_password',
      channelName: '客户端应用专用密码（SMTP/IMAP）',
      state: hasUnconfirmed ? 'pending_verification' : 'revoked_confirmed',
      updatedAt: stoppedAt,
      authorizationEndedAt: stoppedAt,
      internalBlockedAt: stoppedAt,
      submittedAt: stoppedAt,
      providerAcceptedAt: hasUnconfirmed ? stoppedAt : stoppedAt,
      providerReceiptAt: hasUnconfirmed ? null : stoppedAt,
      detail: hasUnconfirmed
        ? '已提交吊销指令，等待服务商返回最终撤销回执（未核对前不报全部停用）'
        : '服务商已返回专用密码吊销回执',
    },
    {
      channelId: 'ch_oauth',
      channelType: 'oauth_token_consent',
      channelName: 'OAuth 令牌与第三方授权（Consent）',
      state: hasUnconfirmed ? 'retry_scheduled' : 'revoked_confirmed',
      updatedAt: stoppedAt,
      authorizationEndedAt: stoppedAt,
      internalBlockedAt: stoppedAt,
      submittedAt: stoppedAt,
      providerAcceptedAt: hasUnconfirmed ? null : stoppedAt,
      providerReceiptAt: hasUnconfirmed ? null : stoppedAt,
      detail: hasUnconfirmed
        ? '首次回执超时，系统正在自动重试撤销 OAuth Token'
        : 'OAuth Token 与应用授权均已确认吊销',
    },
    {
      channelId: 'ch_session',
      channelType: 'active_session',
      channelName: '控制面与代发活跃会话',
      state: 'revoked_confirmed',
      updatedAt: stoppedAt,
      authorizationEndedAt: stoppedAt,
      internalBlockedAt: stoppedAt,
      submittedAt: stoppedAt,
      providerAcceptedAt: stoppedAt,
      providerReceiptAt: stoppedAt,
      detail: '已即时强制下线该 Bot 的全部活跃会话',
    },
    {
      channelId: 'ch_forwarding',
      channelType: 'forwarding_filter_rule',
      channelName: '自动转发与过滤规则检查',
      state: 'revoked_confirmed',
      updatedAt: stoppedAt,
      authorizationEndedAt: stoppedAt,
      internalBlockedAt: stoppedAt,
      submittedAt: stoppedAt,
      providerAcceptedAt: stoppedAt,
      providerReceiptAt: stoppedAt,
      detail: '已核验无该 Bot 遗留的外部自动转发或隐藏分拣规则',
    },
    {
      channelId: 'ch_caldav',
      channelType: 'caldav_token',
      channelName: 'CalDAV 日历同步令牌',
      state: 'revoked_confirmed',
      updatedAt: stoppedAt,
      authorizationEndedAt: stoppedAt,
      internalBlockedAt: stoppedAt,
      submittedAt: stoppedAt,
      providerAcceptedAt: stoppedAt,
      providerReceiptAt: stoppedAt,
      detail: '已确认撤销该 Bot 的日历同步凭据',
    },
    {
      channelId: 'ch_human_mailbox',
      channelType: 'mailbox_human_usability',
      channelName: '岗位邮箱人工收发可用性核验',
      state: 'revoked_confirmed',
      updatedAt: stoppedAt,
      authorizationEndedAt: stoppedAt,
      internalBlockedAt: stoppedAt,
      submittedAt: stoppedAt,
      providerAcceptedAt: stoppedAt,
      providerReceiptAt: stoppedAt,
      detail: '已确认岗位邮箱 procurement@acme.example 保持人工正常收发可用',
    },
  ];
}

export function createScenarioSnapshot(scenario: MockScenarioId): MockStoreSnapshot {
  const session: SessionUser = {
    userId: 'usr_zhangwei',
    principal_id: 'prn_demo_zhangwei',
    tenant_id: 'tnt_demo_acme',
    roles: ['procurement_operator', 'mailbox_custodian'],
    authorized_project_ids: ['RFQ-2026-041'],
    auth_mode: 'mock_session',
    active_bot_epoch: 12,
    name: '张伟',
    title: '设备采购岗',
    orgName: '示例企业有限公司',
    mailboxId: 'mbx_procurement',
    mailboxAddress: 'procurement@acme.example',
    avatarText: '张',
    role: 'operator',
  };

  const isOffline = scenario === 'sent_lag_offline';
  const controlPlaneHealth: ControlPlaneHealth = {
    status: isOffline ? 'offline' : 'healthy',
    lastHeartbeatAt: isOffline ? '2026-12-18 16:36' : '2026-12-18 16:54',
    latencyMs: isOffline ? undefined : 42,
    offlineMessage: isOffline ? '连接已中断 · 界面离线不代表 Bot 已停发' : undefined,
    escapeCard: { ...DEFAULT_ESCAPE_CARD },
  };

  const syncHealth: MailboxSyncHealth = {
    mailboxId: 'mbx_procurement',
    mailboxAddress: 'procurement@acme.example',
    overallState: isOffline ? 'lagging' : 'synced',
    summaryText: isOffline ? 'Sent 目录滞后 18 分钟' : '已同步 · 16:54',
    lastSyncedAt: isOffline ? '16:36' : '16:54',
    directories: [
      {
        directory: 'INBOX',
        label: '收件箱 (INBOX)',
        state: 'synced',
        lastSyncedAt: '16:54',
        uidvalidity: 17345001,
        detail: '最新邮件已拉取完毕',
      },
      {
        directory: 'Sent',
        label: '已发送 (Sent)',
        state: isOffline ? 'lagging' : 'synced',
        lastSyncedAt: isOffline ? '16:36' : '16:54',
        uidvalidity: 17345002,
        lagMinutes: isOffline ? 18 : 0,
        detail: isOffline
          ? '同步滞后 18 分钟，刚发出的邮件可能尚未回写，请勿仅凭界面判断是否未发'
          : '已与服务商已发箱一致',
      },
      {
        directory: 'Drafts',
        label: '草稿箱 (Drafts)',
        state: 'synced',
        lastSyncedAt: '16:54',
        uidvalidity: 17345003,
        detail: '草稿已与本地同步',
      },
      {
        directory: 'Junk',
        label: '垃圾邮件 (Junk)',
        state: 'synced',
        lastSyncedAt: '16:52',
        uidvalidity: 17345004,
        detail: '已巡检，无误拦供应商回信',
      },
    ],
  };

  const threads: MailThread[] = [
    {
      id: 'm1',
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: true,
      labels: [{ id: 'tag-pcs', name: '储能变流器询价', color: '#1a73e8' }],
      fromName: '恒星电气 · 销售部',
      fromEmail: 'sales@starlight.example',
      participants: ['sales@starlight.example', 'procurement@acme.example'],
      timeLabel: '今天 16:54',
      subject: 'Re: 两台 500 kW 储能变流器报价修订及下周交流改期',
      snippet: '附件为修订版报价单（交期缩短至 35 天），原定周三会期专家出差请改期...',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过 · 代表权未核实',
      botHandling: true,
      botId: 'b2',
      botName: '采购助手 Bot',
      botQueuedAutoReplies: 1,
      humanTakenOver: false,
      botDraftReady: {
        draftId: 'draft_bot_m1',
        botName: '采购助手 Bot',
        to: 'sales@starlight.example',
        subject: 'Re: 两台 500 kW 储能变流器报价修订及下周交流改期',
        body: '您好，已收到贵司 v2 修订报价单（交期 35 天），请确认质保条款仍沿用首版 24 个月。关于下周交流会，我方提议改至周四（12月24日）16:00–16:45，请确认是否方便。本邮件仅用于询价与会期协调，不构成采购下单确认。',
        approvedToSend: false,
      },
      noticeType: 'blue',
      noticeText: '采购助手 Bot 已起草回复草稿（由助手起草，等你确认 · 尚未获准发送）。',
      messages: [
        {
          id: 'msg_m1_1',
          outgoing: true,
          senderDisplay: '采购助手 Bot（代表示例企业采购岗）',
          senderEmail: 'procurement@acme.example',
          senderBotId: 'b2',
          timeLabel: '今天 16:48',
          sentAtIso: '2026-12-18T16:48:00+08:00',
          bodyText:
            '您好，已收到贵司首版报价（185,000 元/台含税，质保 24 个月）。我们将在今天周五 17:00 前答复下周交流改期安排。',
          attachments: [],
        },
        {
          id: 'msg_m1_2',
          outgoing: false,
          senderDisplay: '恒星电气 · 销售部 <sales@starlight.example>',
          senderEmail: 'sales@starlight.example',
          timeLabel: '今天 16:54',
          sentAtIso: '2026-12-18T16:54:00+08:00',
          bodyText:
            '您好：\n\n附件为修订版报价单（v2），交期可缩短至 35 天（注：修订件未重复写明质保条款，建议确认沿用首版 24 个月）。\n\n另外，原定下周三 10:00 的技术交流我方专家出差，麻烦今天 17:00 前确认是否可改至下周四下午。',
          bodyHtml:
            '<meta http-equiv="refresh" content="0;url=https://evil.example"><div style="font-family:sans-serif;font-size:13.5px;color:#1f2937;line-height:1.65;"><p>您好：</p><p>附件为修订版报价单（<strong>v2</strong>），交期可缩短至 35 天（注：修订件未重复写明质保条款，建议确认沿用首版 24 个月）。</p><p>另外，原定下周三 10:00 的技术交流我方专家出差，麻烦今天 17:00 前确认是否可改至下周四下午。</p><img src="https://tracker.starlight.example/pixel.gif" alt="已阻断外部追踪图" /></div>',
          hasRemoteImages: true,
          attachments: [
            {
              id: 'att_hn_v2',
              name: '恒星电气_500kW变流器报价单_v2.pdf',
              sizeLabel: '248 KB',
              sha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
              contentType: 'application/pdf',
            },
            {
              id: 'att_hn_v1',
              name: '恒星电气_首版报价单_v1.pdf',
              sizeLabel: '240 KB',
              sha256: '7d865e959b2466918c9863afca942d0fb89d7c9ac0c99bafc3749504ded97730',
              contentType: 'application/pdf',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '发信时由 starlight.example 域控签发，经 SPF/DKIM 校验通过；我方回信由采购助手 Bot 在运行中授权范围内经确认发出。',
        currentStatus: '当前该供应商域名配置正常；代表个人签约权限仍需通过既有合同联系人复核。',
        coverageGap: '覆盖缺口：本时间线仅收录企业邮箱往来，微信聊天、电话口头承诺与个人私邮均未自动收录。',
        inboundDomainCheck: {
          level: 'E1',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: '仅证明邮件来自 starlight.example 域，不代表第三方机构认证，也不证明发件人拥有签约授权。',
        },
      },
    },
    {
      id: 'm2',
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: false,
      labels: [{ id: 'tag-pcs', name: '储能变流器询价', color: '#1a73e8' }],
      fromName: '鑫源电力 · 王代理',
      fromEmail: 'wang@agent.example',
      participants: ['wang@agent.example', 'procurement@acme.example'],
      timeLabel: '今天 16:52',
      subject: 'Re: 500 kW 储能变流器报价与留货确认',
      snippet: '刚才手机里说好了先留两台排产，附件 PDF 两台含税总价 18 万，Excel 未税单价 16.5 万...',
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱 · 代理身份待核实',
      botHandling: false,
      botId: 'b2',
      botName: '采购助手 Bot',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      highRiskPause: {
        triggeredPhrase: '先留两台排产',
        friendlyNotice: '这句话可能表示同意留货，已暂停自动回复',
        routedTo: ['采购总监 李明', '法务部'],
        originalQuote: '“刚才手机里沟通好了先按上次价格留两台排产。”',
        managerApproved: false,
        legalApproved: false,
      },
      noticeType: 'warn',
      noticeText:
        '这句话可能表示同意留货，已暂停自动回复 · 同步提交负责人与法务核认（切换发件人或等待超时均不会自动放行）。',
      messages: [
        {
          id: 'msg_m2_1',
          outgoing: false,
          senderDisplay: '鑫源电力 · 王代理 <wang@agent.example>',
          senderEmail: 'wang@agent.example',
          timeLabel: '今天 16:52',
          sentAtIso: '2026-12-18T16:52:00+08:00',
          bodyText:
            '您好：\n\n刚才手机里沟通好了先按上次价格留两台排产。\n附件 PDF 是两台含税总价 180,000 元，Excel 表是未税单价 165,000 元/台，请尽快确认。',
          attachments: [
            {
              id: 'att_xy_pdf',
              name: '鑫源电力_两台含税总价18万.pdf',
              sizeLabel: '312 KB',
              sha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
              contentType: 'application/pdf',
            },
            {
              id: 'att_xy_xlsx',
              name: '鑫源电力_未税单价明细.xlsx',
              sizeLabel: '86 KB',
              sha256: 'ef2d127de37b942baad06145e54b0c619a1f22327b2ebbcfbec78f5564afe39d',
              contentType: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '发信时为普通代理邮箱发出，未具备企业域授权声明；检测到价格口径冲突与疑似留货措辞。',
        currentStatus: '当前会话自动回复已冻结，已同步推送采购负责人与法务复核。',
        coverageGap: '覆盖缺口：对方提及的“手机沟通内容”、微信消息与个人私邮均未收录，请勿以此作为口头承诺依据。',
        inboundDomainCheck: {
          level: 'E0',
          spf: 'none',
          dkim: 'none',
          dmarc: 'none',
          summary: '普通邮箱未提供企业域认证，代理与原厂授权关系需独立核实。',
        },
      },
    },
    {
      id: 'm3',
      folder: 'inbox',
      unread: false,
      pending: scenario === 'high_risk_unknown_send',
      starred: false,
      labels: [{ id: 'tag-pcs', name: '储能变流器询价', color: '#1a73e8' }],
      fromName: '北辰能源 · 报价邮箱',
      fromEmail: 'quote@beichen.example',
      participants: ['quote@beichen.example', 'procurement@acme.example'],
      timeLabel: '今天 15:10',
      subject: '自动回复：本人休假中（Re: 500 kW 储能变流器询价）',
      snippet: '您好，我目前休假中，下周一返回后第一时间处理您的询价...',
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱',
      botHandling: true,
      botId: 'b2',
      botName: '采购助手 Bot',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      pendingSendAction:
        scenario === 'high_risk_unknown_send'
          ? {
              actionId: 'act_unknown_bc_01',
              approvalId: 'apr_bc_unknown_01',
              threadId: 'm3',
              recipient: 'quote@beichen.example',
              subject: 'Re: 500 kW 储能变流器询价补充参数',
              senderDisplay: '张伟（procurement@acme.example）',
              senderMode: 'human',
              state: 'in_flight_unknown',
              idempotencyKey: 'idem_bc_unknown_01',
              createdAt: '今天 16:45',
              statusDetail: IN_FLIGHT_UNKNOWN_HONEST_NOTICE,
              requiresNewApprovalOnNotSent: true,
            }
          : undefined,
      noticeType: scenario === 'high_risk_unknown_send' ? 'warn' : 'none',
      noticeText:
        scenario === 'high_risk_unknown_send'
          ? `上一封补充参数邮件发送结果待核实：${IN_FLIGHT_UNKNOWN_HONEST_NOTICE}`
          : '',
      messages: [
        {
          id: 'msg_m3_1',
          outgoing: false,
          senderDisplay: '北辰能源 <quote@beichen.example>',
          senderEmail: 'quote@beichen.example',
          timeLabel: '今天 15:10',
          sentAtIso: '2026-12-18T15:10:00+08:00',
          bodyText: '您好，本人目前休假中，下周一返回后第一时间回复您的询价。',
          attachments: [],
        },
      ],
      securityDetails: {
        atSendTime: '发信时识别为系统自动休假回复，已防循环暂停自动追发。',
        currentStatus:
          scenario === 'high_risk_unknown_send'
            ? '存在 1 封发送结果待核实邮件，未获服务商明确回执前不显示“已受理”。'
            : '尚未收到实质报价，等待对方返岗答复。',
        coverageGap: '覆盖缺口：微信、电话及私邮沟通未收录。',
        inboundDomainCheck: {
          level: 'E0',
          spf: 'pass',
          dkim: 'none',
          dmarc: 'none',
          summary: '仅做基础域名检查，不构成第三方认证。',
        },
      },
    },
    {
      id: 'm4',
      folder: 'sent',
      unread: false,
      pending: false,
      starred: false,
      labels: [{ id: 'tag-handover', name: '交接与通知', color: '#10b981' }],
      fromName: '我 / 采购助手 Bot',
      fromEmail: 'sales@starlight.example',
      participants: ['sales@starlight.example', 'procurement@acme.example'],
      timeLabel: '今天 09:08',
      subject: '经办交接说明：示例企业设备采购岗（询价单号 RFQ-2026-041）',
      snippet: '原采购 Bot 已于今日 09:00 停用，即日起由采购助手 Bot 以新身份继续对接...',
      verificationLevel: 'E2',
      verifyLabel: '已发送 · 服务商已受理',
      botHandling: false,
      botId: 'b2',
      botName: '采购助手 Bot',
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      noticeType: 'none',
      noticeText: '',
      messages: [
        {
          id: 'msg_m4_1',
          outgoing: true,
          senderDisplay: '采购助手 Bot（经张伟批准发出）',
          senderEmail: 'procurement@acme.example',
          senderBotId: 'b2',
          timeLabel: '今天 09:08',
          sentAtIso: '2026-12-18T09:08:00+08:00',
          bodyText:
            '您好：\n\n原对接的采购 Bot 已于今日 09:00 退役停用。即日起由新经办“采购助手 Bot”继续通过本岗位邮箱 procurement@acme.example 跟进 RFQ-2026-041 询价，贵司既有报价无需重复提交。\n\n本经办仅获授权开展询价与会议协调，无权确认采购下单。如需复核，请通过双方既有合同联系人或我司官网总机确认。',
          attachments: [],
        },
      ],
      securityDetails: {
        atSendTime: '发信时：采购助手 Bot 处于有效授权期，经张伟确认后由岗位邮箱发出，服务商已受理。',
        currentStatus: '当前：本封邮件已不可篡改归档；原采购 Bot 处于已停用状态。',
        coverageGap: '覆盖缺口：外部转发链路、电话及微信私下沟通未收录。',
        inboundDomainCheck: {
          level: 'E2',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: '我方企业自述发件声明（acme.example），对外不宣称第三方认证。',
        },
      },
    },
  ];

  const drafts: ComposeDraft[] = [
    {
      id: 'draft_saved_1',
      mode: 'reply',
      threadId: 'm1',
      senderMode: 'bot',
      botId: 'b2',
      to: 'sales@starlight.example',
      subject: 'Re: 两台 500 kW 储能变流器报价修订及下周交流改期',
      body: '您好，已收到贵司 v2 修订报价单，请补充确认质保期是否沿用 24 个月，同时我方建议将技术交流改期至周四 16:00–16:45。',
      attachments: [],
      updatedAt: '今天 16:53',
      botOriginated: true,
      approvedByHuman: false,
    },
  ];

  const readOnlyDeadlines: ReadOnlyDeadline[] = [
    {
      id: 'dl_rfq_041',
      title: '17:00 截标截止（RFQ-2026-041）',
      date: '2026-12-24',
      time: '17:00',
      timezone: 'GMT+8',
      sourceLabel: '只读任务截止标尺（不可由日历修改）',
      source_system: 'torchlink_standalone_tasks',
      writable: false,
      immutable: true,
    },
  ];

  // P0-6：私人忙闲块通过 strict Zod 校验，类型与运行时物理剥离 title/summary/description/location/attendees/canSendEmail
  const privateBlock = PrivateFreeBusyBlockSchema.parse({
    id: 'ev2',
    layer: 'private',
    date: '2026-12-23',
    startTime: '14:00',
    endTime: '16:00',
    timezone: 'GMT+8',
    busyStatus: 'BUSY',
    source: 'freebusy_only',
  });

  const events: CalendarEvent[] = [
    {
      id: 'ev1',
      layer: 'work',
      title: '恒星电气 · 技术交流',
      date: '2026-12-23',
      startTime: '10:00',
      endTime: '10:45',
      timezone: 'GMT+8',
      status: 'reschedule_requested',
      imip_partstat: 'TENTATIVE',
      confirmed_status: 'unconfirmed',
      statusLabel: '对方请求改期',
      attendeeEmail: 'sales@starlight.example',
      attendeeName: '恒星电气 · 销售部',
      detail: '恒星电气专家周三出差，已通过邮件申请改至周四下午。改期将保留原时段并新增待确认时段。',
      canSendEmail: true,
      ownerType: 'human',
    },
    privateBlock,
    {
      id: 'ev3',
      layer: 'bot',
      title: '拟改期：恒星电气交流',
      date: '2026-12-24',
      startTime: scenario === 'deadline_conflict_contact_change' ? '16:30' : '16:00',
      endTime: scenario === 'deadline_conflict_contact_change' ? '17:15' : '16:45',
      timezone: 'GMT+8',
      status: 'proposed_pending',
      imip_partstat: 'NEEDS-ACTION',
      confirmed_status: 'unconfirmed',
      statusLabel:
        scenario === 'deadline_conflict_contact_change'
          ? '待对方确认 · 触及截标截止'
          : '待对方确认',
      attendeeEmail: 'sales@starlight.example',
      attendeeName: '恒星电气 · 销售部',
      detail:
        scenario === 'deadline_conflict_contact_change'
          ? '注意：该提议时段（16:30–17:15）跨越 12-24 17:00 只读截标截止，仅提示冲突，绝不会修改任务截止日。'
          : '由采购助手 Bot 建议的新时段，距离 12-24 17:00 截标截止尚余 15 分钟（改期不会修改任务截止日）。',
      canSendEmail: true,
      originalEventId: 'ev1',
      ownerType: 'bot',
      ownerBotId: 'b2',
      ownerBotName: '采购助手 Bot',
    },
    {
      id: 'ev4',
      layer: 'bot',
      title: '鑫源电力交流（已暂停）',
      date: '2026-12-24',
      startTime: '14:00',
      endTime: '14:45',
      timezone: 'GMT+8',
      status: 'paused_for_review',
      imip_partstat: 'NEEDS-ACTION',
      confirmed_status: 'unconfirmed',
      statusLabel: '待法务确认后人工约',
      attendeeEmail: 'wang@agent.example',
      attendeeName: '鑫源电力 · 王代理',
      detail: '因邮件涉及疑似留货排产争议，Bot 已暂停自动邀约。',
      canSendEmail: true,
    },
  ];

  const contacts: ContactRecord[] = [
    {
      id: 'c1',
      group: 'vendor',
      kind: 'organization',
      name: '恒星电气 · 销售部',
      org: '恒星电气有限公司',
      roleLabel: '候选供应商销售窗口',
      identifiers: [
        {
          id: 'id_hn_primary',
          email: 'sales@starlight.example',
          status: 'primary',
          effectiveFrom: '2025-03-01',
          verifiedByReview: true,
          note: '首版合同备案邮箱',
        },
        ...(scenario === 'deadline_conflict_contact_change'
          ? [
              {
                id: 'id_hn_pending',
                email: 'sales-new@starlight.example',
                status: 'pending_review' as const,
                effectiveFrom: '2026-12-18',
                verifiedByReview: false,
                note: '对方来信称新启用邮箱，未完成独立复核前不自动改投',
              },
            ]
          : []),
      ],
      independentVerificationPhone: {
        number: '010-8821-6000',
        source: '既有框架合同附件二（独立备案）',
        verifiedAt: '2026-11-12',
      },
      regularPhones: ['010-8821-6188（邮件签名来电）'],
      verificationLevel: 'E1',
      verifyLabel: '域认证通过 · 代表权未核实',
      verifyEvidence: [
        'SPF / DKIM / DMARC 域检通过（仅确认域控发信，不代表第三方机构背书）',
        '对外签约或变更收款/邮箱须通过独立复核电话二次确认',
      ],
      tags: ['储能变流器询价'],
      note: '核心候选供应商，已提供 v1/v2 两版报价。',
    },
    {
      id: 'c2',
      group: 'vendor',
      kind: 'person',
      name: '王代理',
      org: '鑫源电力（渠道代理）',
      roleLabel: '渠道经办人',
      identifiers: [
        {
          id: 'id_xy_primary',
          email: 'wang@agent.example',
          status: 'primary',
          effectiveFrom: '2026-06-15',
          verifiedByReview: true,
        },
        {
          id: 'id_xy_hist',
          email: 'wang.old@agent-legacy.example',
          status: 'historical',
          effectiveFrom: '2024-01-10',
          effectiveUntil: '2026-06-14',
          verifiedByReview: true,
          note: '历史旧邮箱（仅关联历史往来，不作当前默认投递）',
        },
      ],
      independentVerificationPhone: {
        number: '021-6090-8800',
        source: '鑫源电力官网总机（独立查得）',
      },
      regularPhones: ['138-0013-4410（名片手机号，不可替代独立复核）'],
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱 · 代理身份待核实',
      verifyEvidence: [
        '普通代理邮箱，未经过原厂域认证',
        '该代理同时服务关联企业，历史往来已按项目隔离',
      ],
      tags: ['储能变流器询价'],
      note: '注意：涉及留货排产与价格口径冲突，需法务与原厂独立复核。',
    },
    {
      id: 'c3',
      group: 'vendor',
      kind: 'organization',
      name: '北辰能源 · 报价邮箱',
      org: '北辰能源科技有限公司',
      roleLabel: '公开报价接收组',
      identifiers: [
        {
          id: 'id_bc_primary',
          email: 'quote@beichen.example',
          status: 'primary',
          effectiveFrom: '2026-01-01',
          verifiedByReview: true,
        },
      ],
      regularPhones: ['未登记'],
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱',
      verifyEvidence: ['普通企业收件邮箱，目前处于休假自动回复中。'],
      tags: ['储能变流器询价'],
      note: '目前休假自动回复中，尚未实质报价。',
    },
    {
      id: 'c4',
      group: 'bot',
      kind: 'external_bot',
      name: '恒星报价助手 Bot',
      org: '恒星电气有限公司',
      roleLabel: '外部企业自述智能体',
      identifiers: [
        {
          id: 'id_hnbot_primary',
          email: 'quote-bot@starlight.example',
          status: 'primary',
          effectiveFrom: '2026-10-01',
          verifiedByReview: true,
        },
      ],
      regularPhones: [],
      verificationLevel: 'E2',
      verifyLabel: '企业自述的 Bot（未经第三方核验）',
      verifyEvidence: [
        '由 starlight.example 域自行声明为报价助手，未经第三方或权威机构核验（无绿色认证标识）',
        '仅限常规参数澄清，不作为合同承诺主体',
      ],
      tags: ['外部智能体'],
      note: '对方测试中的报价智能体，仅用于常规参数澄清。',
    },
    {
      id: 'c5',
      group: 'vendor',
      kind: 'person',
      name: '陈明',
      org: '恒星电气有限公司',
      roleLabel: '技术支持工程师',
      identifiers: [
        {
          id: 'id_cm1_primary',
          email: 'chenming@starlight.example',
          status: 'primary',
          effectiveFrom: '2025-05-01',
          verifiedByReview: true,
        },
      ],
      regularPhones: ['139-1001-2201'],
      verificationLevel: 'E1',
      verifyLabel: '域认证通过 · 代表权未核实',
      verifyEvidence: ['恒星电气企业域邮箱，仅负责技术参数答疑。'],
      tags: ['储能变流器询价'],
      note: '同名提醒：与北辰能源“陈明”为不同主体，绝不自动合并。',
      sameNamePeerIds: ['c6'],
    },
    {
      id: 'c6',
      group: 'vendor',
      kind: 'person',
      name: '陈明',
      org: '北辰能源科技有限公司',
      roleLabel: '商务经理',
      identifiers: [
        {
          id: 'id_cm2_primary',
          email: 'chenming@beichen.example',
          status: 'primary',
          effectiveFrom: '2025-08-10',
          verifiedByReview: true,
        },
      ],
      regularPhones: ['139-2008-9902'],
      verificationLevel: 'E0',
      verifyLabel: '普通邮箱',
      verifyEvidence: ['北辰能源商务联系人，与恒星电气同名联系人完全隔离。'],
      tags: ['储能变流器询价'],
      note: '同名提醒：与恒星电气“陈明”为不同企业联系人，绝不自动合并。',
      sameNamePeerIds: ['c5'],
    },
  ];

  const enterpriseProfile: EnterpriseProfile = {
    orgName: '示例企业有限公司',
    legalEntityName: '示例企业有限公司（上海总部）',
    botSubdomain: 'bot.acme.example',
    officialWebsite: 'https://www.acme.example',
    independentVerifyPhone: '021-0000-0000',
    verifyPhoneSource: '企业官网底部公开总机与既有采购框架合同签字页',
    publicStatement:
      '本页公示我司在 TorchLink 炬联平台正式登记的业务协同 Bot 目录与授权边界，便于外部供应商与合作伙伴自助查验来信身份。',
    defaultBotBoundaryNote:
      '所有 Bot 仅获授权协助日常商务询价、技术资料澄清与会期协调；明确无权单方作出采购承诺、价格约定或签署任何合同文件。',
    publicDirectoryUrl: 'https://verify.bot.acme.example/enterprise-card',
    selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
    updatedAt: '2026-12-18 10:30',
  };

  const mailTemplates: MailTemplate[] = [
    {
      id: 'tpl_rfq_first',
      name: '首轮询价函',
      category: 'rfq',
      subjectTemplate: '【询价】500 kW 储能变流器技术参数与含税报价邀请',
      bodyTemplate:
        '您好：\n\n我司正在开展 500 kW 储能变流器采购寻源，烦请贵司基于附件技术规范书提供含税报价单、最短交付周期、质保年限及付款条款说明。\n\n本邮件仅用于首轮商务询价，不构成采购承诺或签约要约，感谢配合。',
      appendBotSignature: true,
      visualDesign: createBusinessRfqVisualPreset('示例企业有限公司'),
      updatedAt: '2026-12-18 09:20',
      updatedBy: '张伟',
    },
    {
      id: 'tpl_tech_clarify',
      name: '技术澄清跟进',
      category: 'clarification',
      subjectTemplate: 'Re: 技术参数与质保条款澄清跟进',
      bodyTemplate:
        '您好：\n\n已收到贵司更新版报价与技术附件。烦请进一步确认以下两项细节：\n1. 修订版报价是否继续沿用 24 个月整机质保条款；\n2. 关键元器件品牌清单与型式试验报告是否可随本次澄清一并附上。\n\n谢谢！',
      appendBotSignature: true,
      visualDesign: createRadarDarkVisualPreset('TorchLink 炬联 · 业务雷达'),
      updatedAt: '2026-12-18 10:15',
      updatedBy: '张伟',
    },
    {
      id: 'tpl_reschedule',
      name: '会议改期说明',
      category: 'reschedule',
      subjectTemplate: '关于下周技术交流会议时间调整的协商说明',
      bodyTemplate:
        '您好：\n\n因双方技术专家差旅冲突，原定技术交流会议拟申请调整时间。我方目前建议备选时段为：周四 16:00–16:45（GMT+8），请问贵司参会人员是否方便？\n\n确认后我们将及时发送更新后的会议日程邀请。',
      appendBotSignature: true,
      visualDesign: createOfficialLetterVisualPreset('TorchLink 炬联 · 官方通知'),
      updatedAt: '2026-12-18 11:00',
      updatedBy: '李明',
    },
    {
      id: 'tpl_bot_handover',
      name: 'Bot 换岗交接声明',
      category: 'handover',
      subjectTemplate: '【通知】采购协同助手换岗与独立身份交接说明',
      bodyTemplate:
        '您好：\n\n因我司内部岗位例行轮换，原采购协同助手已正式停用并撤销全部代发权限。后续日常询价与会期协调将由新登记的独立 Bot 身份或我司人工采购经办跟进，历史往来邮件继续留存可查。\n\n如涉及价格确认或合同承诺，请仍通过双方既有合同联系人或我司官网总机独立复核。',
      appendBotSignature: true,
      updatedAt: '2026-12-18 14:10',
      updatedBy: '李明',
    },
  ];

  const acpsB2 = validateAcpsSandboxIdentifier('acps:acme.example:procurement-bot-12');
  const acpsB3 = validateAcpsSandboxIdentifier('acps:acme.example:followup-bot-15');

  const bots: BotIdentityRecord[] = [
    {
      id: 'b2',
      name: '采购助手 Bot',
      status: 'active',
      internalId: 'TL-AGT-12',
      org: '示例企业有限公司',
      role: '设备采购岗',
      mailbox: 'rfq-01@bot.acme.example',
      approver: '采购总监 李明',
      since: '2026-12-18 09:05',
      nationalAicSlot: {
        status: 'unassigned',
        note: '尚未绑定正式国家身份编码（仅接受 ARSP 正式颁发编码与凭据；非正式 1.2.156.3088 试验段请使用下方沙箱区）',
      },
      nationalAicSlots: {
        oidPrefix: '1.2.156.3088',
        bindingState: 'sandbox_only',
      },
      businessCard: {
        displayName: '采购助手 Bot',
        roleTitle: '设备采购询价协同岗',
        orgName: '示例企业有限公司',
        boundarySummary: '仅限一般商务询价与会议协调，无权单方作出采购承诺或签署合同',
        verifyPhone: '021-0000-0000',
        publicCardUrl: 'https://verify.bot.acme.example/bots/rfq-01',
        signatureText: buildDefaultBotSignature({
          displayName: '采购助手 Bot',
          roleTitle: '设备采购询价协同岗',
          orgName: '示例企业有限公司',
          mailbox: 'rfq-01@bot.acme.example',
          verifyPhone: '021-0000-0000',
          boundarySummary: '仅限一般商务询价与会议协调，无权单方作出采购承诺或签署合同',
          publicCardUrl: 'https://verify.bot.acme.example/bots/rfq-01',
        }),
        autoAppendSignature: true,
      },
      torchlingBinding: {
        status: 'bound',
        tokenHint: 'tlb_****a9f2',
        issuedAt: '2026-12-18 09:05',
        expiresAt: '2026-12-19 09:05',
      },
      certificate: {
        certId: 'cert_mock_b2',
        botId: 'b2',
        serialNumber: '4A9F202612180001B2',
        algorithm: 'Ed25519',
        subjectDn: 'CN=rfq-01@bot.acme.example, OU=采购助手 Bot, O=示例企业有限公司',
        publicKeyPem: '-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAMockB2PublicKeyForPreviewOnly00000000000000=\n-----END PUBLIC KEY-----',
        certificatePem: '-----BEGIN CERTIFICATE-----\nMIIBMockB2X509CertificateForPreviewOnly000000000000000000000=\n-----END CERTIFICATE-----',
        sha256Fingerprint: 'A1:B2:C3:D4:E5:F6:07:18:29:3A:4B:5C:6D:7E:8F:90:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:02',
        notBefore: '2026-12-18T01:00:00.000Z',
        notAfter: '2027-12-18T01:00:00.000Z',
        status: 'active',
      },
      acpsSandbox: {
        identifier: 'acps:acme.example:procurement-bot-12',
        formatValid: acpsB2.valid,
        crc16Hex: acpsB2.crc16Hex,
        note: acpsB2.disclaimer,
      },
      e2PublicCard: {
        publisherDomain: 'bot.acme.example',
        verificationLevel: 'E2',
        selfAssertedNote: '由 bot.acme.example 域名发布的企业自述名片（未经第三方机构核验）',
        knownRevocationHistory: ['暂无撤销记录（当前生效中）'],
      },
      allowed: [
        '读取已授权项目的询价邮件与附件',
        '起草标准询价回复（起草不等于放行，需经人工确认发送）',
        '按单家隔离原则协调下周交流会议（隐藏私人日程详情）',
      ],
      forbidden: [
        '严禁确认采购、下单、承诺排产或留货',
        '严禁跨项目检索或泄露其他项目底价',
        '严禁擅自扩大授权范围或修改内部任务截止日',
      ],
      changes: [
        '2026-12-18 11:30 · 底层模型版本升级（权限未变，已通过回归检查；不单方承诺外部 AIC 保码，换模型保码以目标 ARSP 书面规则为准）',
        '2026-12-18 09:05 · 启用新身份接任“原采购 Bot”，已向活跃供应商发出交接说明',
      ],
    },
    {
      id: 'b3',
      name: '询价跟单 Bot',
      status: 'active',
      internalId: 'TL-AGT-15',
      org: '示例企业有限公司',
      role: '备件跟单岗',
      mailbox: 'followup-02@bot.acme.example',
      approver: '采购总监 李明',
      since: '2026-12-16 14:20',
      nationalAicSlot: {
        status: 'unassigned',
        note: '尚未绑定正式国家身份编码',
      },
      nationalAicSlots: {
        oidPrefix: '1.2.156.3088',
        bindingState: 'unassigned',
      },
      businessCard: {
        displayName: '询价跟单 Bot',
        roleTitle: '备件询价跟单协同岗',
        orgName: '示例企业有限公司',
        boundarySummary: '仅限整理供应商报价清单与提醒人工跟进，严禁议价或下单承诺',
        verifyPhone: '021-0000-0000',
        publicCardUrl: 'https://verify.bot.acme.example/bots/followup-02',
        signatureText: buildDefaultBotSignature({
          displayName: '询价跟单 Bot',
          roleTitle: '备件询价跟单协同岗',
          orgName: '示例企业有限公司',
          mailbox: 'followup-02@bot.acme.example',
          verifyPhone: '021-0000-0000',
          boundarySummary: '仅限整理供应商报价清单与提醒人工跟进，严禁议价或下单承诺',
          publicCardUrl: 'https://verify.bot.acme.example/bots/followup-02',
        }),
        autoAppendSignature: true,
      },
      torchlingBinding: {
        status: 'token_issued',
        tokenHint: 'tlb_****c3d8',
        issuedAt: '2026-12-16 14:20',
        expiresAt: '2026-12-17 14:20',
      },
      acpsSandbox: {
        identifier: 'acps:acme.example:followup-bot-15',
        formatValid: acpsB3.valid,
        crc16Hex: acpsB3.crc16Hex,
        note: acpsB3.disclaimer,
      },
      e2PublicCard: {
        publisherDomain: 'bot.acme.example',
        verificationLevel: 'E2',
        selfAssertedNote: '由 bot.acme.example 域名发布的企业自述名片（未经第三方机构核验）',
        knownRevocationHistory: ['暂无撤销记录（当前生效中）'],
      },
      allowed: ['整理供应商报价附件清单', '汇总未回信供应商并提醒人工跟进'],
      forbidden: ['严禁代发承诺类邮件', '严禁向外部发送未经确认的议价信息'],
      changes: ['2026-12-16 14:20 · 经采购总监审批启用，独立于采购助手 Bot 运行'],
    },
    {
      id: 'b1',
      name: '原采购 Bot',
      status: 'revoked',
      internalId: 'TL-AGT-09',
      org: '示例企业有限公司',
      role: '原设备采购岗',
      mailbox: 'legacy-09@bot.acme.example',
      approver: '采购总监 李明（已撤销）',
      since: '2026-12-18 09:00 已停用归档',
      revokedAt: '2026-12-18 09:00',
      nationalAicSlot: {
        status: 'unassigned',
        note: '历史退役身份，已冻结且禁止绑定正式身份编码',
      },
      nationalAicSlots: {
        oidPrefix: '1.2.156.3088',
        bindingState: 'unassigned',
      },
      torchlingBinding: {
        status: 'revoked',
        tokenHint: 'tlb_****09ef',
        revokedAt: '2026-12-18 09:00',
      },
      acpsSandbox: {
        identifier: 'acps:acme.example:legacy-bot-09',
        formatValid: true,
        crc16Hex: validateAcpsSandboxIdentifier('acps:acme.example:legacy-bot-09').crc16Hex,
        note: '历史只读格式记录（仅格式/CRC-16 校验，非官方认证）',
      },
      e2PublicCard: {
        publisherDomain: 'bot.acme.example',
        verificationLevel: 'E2',
        selfAssertedNote: '由 bot.acme.example 域名发布的企业自述名片（该身份已停用）',
        successorBotId: 'b2',
        successorBotName: '采购助手 Bot',
        knownRevocationHistory: [
          '2026-12-18 09:00 · 采购总监李明发起停用并撤销全部代发权限',
          '2026-12-18 09:05 · 明确启用全新身份“采购助手 Bot”接任，绝不沿用旧号',
        ],
      },
      allowed: ['已停用，当前无任何对外操作权限'],
      forbidden: ['所有旧凭证与发件权限均已撤销，历史往来仅作只读留存'],
      changes: ['2026-12-18 09:00 · 负责人停用并撤销授权，未决往来移交至“采购助手 Bot”'],
    },
  ];

  if (scenario === 'multi_bot_handover_unconfirmed') {
    bots.splice(1, 0, {
      id: 'b4',
      name: '合同初审 Bot',
      status: 'revoking',
      internalId: 'TL-AGT-14',
      org: '示例企业有限公司',
      role: '采购合同初审岗',
      mailbox: 'contract-14@bot.acme.example',
      approver: '采购总监 李明（停用核对中）',
      since: '2026-12-18 16:40 已发起停用',
      revokedAt: '2026-12-18 16:40',
      nationalAicSlot: {
        status: 'unassigned',
        note: '已进入停用流程，禁止绑定正式身份编码',
      },
      nationalAicSlots: {
        oidPrefix: '1.2.156.3088',
        bindingState: 'sandbox_only',
      },
      torchlingBinding: {
        status: 'revoked',
        tokenHint: 'tlb_****14ba',
        revokedAt: '2026-12-18 16:40',
      },
      acpsSandbox: {
        identifier: '1.2.156.3088.2026.14',
        formatValid: true,
        crc16Hex: validateAcpsSandboxIdentifier('1.2.156.3088.2026.14').crc16Hex,
        note: '仅格式/CRC-16 校验，非官方认证',
      },
      e2PublicCard: {
        publisherDomain: 'bot.acme.example',
        verificationLevel: 'E2',
        selfAssertedNote: '由 bot.acme.example 域名发布的企业自述名片（停用生效中）',
        successorBotName: '张伟（人工值班接管）',
        knownRevocationHistory: ['2026-12-18 16:40 · 已下发停用指令，尚有 2 项外围通道待核对回执'],
      },
      allowed: ['已停用业务代发权限，仅等待剩余外围通道撤销回执'],
      forbidden: ['严禁继续发起任何外部邮件或日历邀请'],
      changes: ['2026-12-18 16:40 · 停用已生效；待接任人签收，且还有 2 项通道待核对'],
      handover: {
        handoverId: 'ho_b4_01',
        botId: 'b4',
        botName: '合同初审 Bot',
        stoppedAt: '2026-12-18 16:40',
        mailboxRemainsHumanUsable: true,
        successorType: 'human',
        successorName: '张伟（人工值班接管）',
        acceptanceStatus: 'pending_acceptance',
        pendingReplies: ['恒星电气：质保条款沿用确认待人工答复'],
        pendingDrafts: ['草稿：Re: 两台 500 kW 储能变流器报价修订及下周交流改期'],
        unknownSends: ['北辰能源：1 封补充参数邮件正在核对发送结果'],
        revocations: buildSixStandardRevocationChannels('2026-12-18 16:40', true),
        packageMetadata: {
          packageId: 'pkg_handover_TL-AGT-14_20261218',
          createdAt: '2026-12-18 16:40',
          lastCompleteSyncAt: '2026-12-18 16:36',
          revokedBotId: 'b4',
          revokedBotName: '合同初审 Bot',
          mailbox: 'contract-14@bot.acme.example',
          manifestSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
          encryptedSections: ['ops', 'sensitive'],
          quorumPolicy: 'ops / sensitive 加密分区采用 2-of-3 离线门限密钥保护（在线浏览器零私钥输入）',
          encryptedPackageDownloadUrl: '/api/v1/handovers/pkg_handover_TL-AGT-14_20261218.tlpkg',
          signatureFingerprint: 'ED25519:YS-SEC-2026-8F4A',
          pendingThreadsCount: 1,
          pendingDraftsCount: 1,
          unknownSendActionsCount: 1,
          offlineCliCommand:
            'torchlink-handover-cli decrypt --package pkg_handover_TL-AGT-14_20261218.tlpkg --shares 2-of-3 --key-file /secure/offline-custodian.key --out ./handover-review/',
        },
      },
    });
  }

  return {
    session,
    controlPlaneHealth,
    syncHealth,
    threads,
    drafts,
    calendarWeekStart: '2026-12-21',
    calendarWeekEnd: '2026-12-25',
    privateAuthState: 'authorized',
    events,
    readOnlyDeadlines,
    contacts,
    bots,
    enterpriseProfile,
    mailTemplates,
    unknownSendActionIds: scenario === 'high_risk_unknown_send' ? { act_unknown_bc_01: 'm3' } : {},
  };
}
