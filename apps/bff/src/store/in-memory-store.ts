import crypto from 'node:crypto';
import {
  buildDefaultBotSignature,
  createBusinessRfqVisualPreset,
  createOfficialLetterVisualPreset,
  createRadarDarkVisualPreset,
  normalizeExternalBotId,
  SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
  type CalendarEvent,
  type CalendarInvitationDeliveryStatus,
  type CalendarInvitationStatus,
  type ComposeDraft,
  type ContactRecord,
  type EnterpriseProfile,
  type MailTemplate,
  type MailThread,
  type PrivateCalendarAuthState,
  type PrivateFreeBusyBlock,
  type ReadOnlyDeadline,
  type SessionUser,
} from '@torchlink/core-sdk';
import { hashSessionId } from '../auth/security';
import {
  deriveFriendlyMailboxFallbackName,
  isFallbackMailboxPrefixName,
  sanitizeHumanDisplayName,
} from '../auth/host-assertion';
import {
  issueBotX509Certificate,
  type BotCertificateStoredRecord,
} from '../crypto/bot-certificate';
import type { SignedOfflineHandoverBundle } from '../handover/handover-package';
import {
  buildHostAssertionShadowUsername,
  HOST_ASSERTION_SHADOW_PASSWORD_HASH,
  type ApplyCalendarInvitationReplyInput,
  type ApplyCalendarInvitationReplyResult,
  type AuditEventRecord,
  type BeginBotRevocationAtomicResult,
  type BffStore,
  type BotBindingTokenRecord,
  type BotEntity,
  type BotGatewayCredentialRecord,
  type CalendarInvitationEntity,
  type ClaimInboundWebhookInput,
  type ClaimInboundWebhookResult,
  type CommitBotApprovalAtomicInput,
  type CommitBotApprovalAtomicResult,
  type ConsumeApprovalCasInput,
  type ConsumeApprovalCasResult,
  type CreateCalendarInvitationResult,
  type EnsureHostAssertionShadowPrincipalResult,
  type FinalizeInboundWebhookInput,
  type FrozenApprovalEntity,
  type InboundWebhookEventRecord,
  type IngestInboundEmailInput,
  type IngestInboundEmailResult,
  type InternalIdempotencyRecord,
  type IssueBotGatewayCredentialAtomicResult,
  type IsolationScope,
  type ListBotsFilter,
  type OutboxActionEntity,
  type PrincipalRecord,
  type ResolvedInboundRecipient,
  type SessionRecord,
  type StoredDraftRecord,
} from './types';
import {
  applyInboundMessageToExistingThread,
  buildInboundMailMessage,
  createNewInboundThread,
  doesThreadMatchSubjectAndSender,
  normalizeRfcIdForLookup,
} from './inbound-helpers';
import { sanitizeComposeDraftForReturn } from './draft-meta';

function clone<T>(v: T): T {
  return structuredClone(v);
}

function hashPasswordScrypt(password: string, salt: string): string {
  return crypto.scryptSync(password, salt, 32).toString('hex');
}

function makeTripleScopeKey(scope: IsolationScope): string {
  return `${scope.tenantId}::${scope.legalEntityId}::${scope.projectId}`;
}

function scopeEquals(a: IsolationScope, b: IsolationScope): boolean {
  return (
    a.tenantId === b.tenantId &&
    a.legalEntityId === b.legalEntityId &&
    a.projectId === b.projectId
  );
}

/**
 * Deterministic transactional in-memory store mirroring 001_init.sql semantics:
 * - Full triple isolation keys: (tenant_id, legal_entity_id, project_id) on every read/write
 * - Atomic single-use CAS on approval snapshots (scope + principal + digest + per-Bot epoch)
 * - APPROVAL:LOGICAL_ACTION = 1:1 and unique idempotency_key enforcement
 * - Per-Bot independent fencing_epoch (stopping Bot A never disturbs Bot B or human approvals)
 * - SHA-256 hashed session IDs
 * - Hash-chained immutable audit log
 */
export class InMemoryTransactionalStore implements BffStore {
  readonly backend = 'memory' as const;

  private principals = new Map<string, PrincipalRecord>();
  private sessionsByHash = new Map<string, SessionRecord>();
  private humanEpochs = new Map<string, number>();
  private threads = new Map<string, { scope: IsolationScope; thread: MailThread }>();
  private threadOrder = new Map<string, number>();
  private threadOrderSeq = 2000;
  private syncedInboundMessageIds = new Set<string>();
  private inboundWebhookEvents = new Map<string, InboundWebhookEventRecord>();
  private inboundMessageIdToThread = new Map<string, string>();
  private drafts = new Map<
    string,
    { scope: IsolationScope; draft: ComposeDraft; principalId?: string }
  >();
  private approvals = new Map<string, FrozenApprovalEntity>();
  private outboxByActionId = new Map<string, OutboxActionEntity>();
  private outboxByApprovalId = new Map<string, OutboxActionEntity>();
  private outboxByIdempotencyKey = new Map<string, OutboxActionEntity>();
  private workEvents = new Map<string, CalendarEvent[]>();
  private readOnlyDeadlines = new Map<string, ReadOnlyDeadline[]>();
  private calendarInvitations = new Map<string, CalendarInvitationEntity>();
  private privateCalendarAuth = new Map<string, PrivateCalendarAuthState>();
  private privateFreeBusyCache = new Map<string, PrivateFreeBusyBlock[]>();
  private contacts = new Map<string, { scope: IsolationScope; contact: ContactRecord }>();
  private bots = new Map<string, BotEntity>();
  private enterpriseProfiles = new Map<string, EnterpriseProfile>();
  private botBindingTokens = new Map<string, BotBindingTokenRecord>();
  private botGatewayCredentials = new Map<string, BotGatewayCredentialRecord>();
  private botCertificates = new Map<string, BotCertificateStoredRecord>();
  private calendarDelegations = new Map<string, { delegateBotId: string | null; updatedAt: string }>();
  private mailTemplates = new Map<string, { scope: IsolationScope; template: MailTemplate }>();
  private handoverBundles = new Map<
    string,
    { scope: IsolationScope; bundle: SignedOfflineHandoverBundle }
  >();
  private auditEvents: AuditEventRecord[] = [];
  private lastAuditHashByScope = new Map<string, string>();
  private internalIdempotencyKeys = new Map<string, InternalIdempotencyRecord>();
  private registeredTenants = new Set<string>();
  private strictTenantCheck = false;

  constructor(options?: {
    strictTenantCheck?: boolean;
    registeredTenants?: Array<{ tenantId: string; legalEntityId: string }>;
  }) {
    this.strictTenantCheck = Boolean(options?.strictTenantCheck);
    this.seedDefaults();
    if (options?.registeredTenants) {
      for (const item of options.registeredTenants) {
        this.registerTenantLegalEntity(item.tenantId, item.legalEntityId);
      }
    }
  }

  registerTenantLegalEntity(tenantId: string, legalEntityId: string): void {
    this.registeredTenants.add(`${tenantId.trim()}::${legalEntityId.trim()}`);
  }

  setStrictTenantCheck(enabled: boolean): void {
    this.strictTenantCheck = enabled;
  }

  private seedDefaults(): void {
    const tenantId = 'tnt_demo_acme';
    const legalEntityId = 'le_demo_hq';
    const projectId = 'RFQ-2026-041';
    const defaultScope: IsolationScope = { tenantId, legalEntityId, projectId };
    const defaultScopeKey = makeTripleScopeKey(defaultScope);
    this.humanEpochs.set(defaultScopeKey, 12);

    this.registeredTenants.add(`${tenantId}::${legalEntityId}`);
    this.registeredTenants.add(`${tenantId}::le_demo_branch`);
    this.registeredTenants.add(`tnt_other_corp::le_other_corp`);

    // Seed Enterprise Profiles per (tenantId, legalEntityId)
    this.enterpriseProfiles.set(`${tenantId}::${legalEntityId}`, {
      orgName: '示例企业有限公司',
      legalEntityName: '示例企业有限公司（上海总部）',
      botSubdomain: 'bot.acme.example',
      officialWebsite: 'https://www.acme.example',
      independentVerifyPhone: '021-0000-0000',
      verifyPhoneSource: '企业官网底部公开总机与既有采购框架合同签字页',
      publicStatement:
        '本页公示我司在 TorchLink 炬联平台登记的业务协同 Bot 目录与授权边界，供外部供应商与合作伙伴自助核查来信身份。',
      defaultBotBoundaryNote:
        '所有 Bot 仅获授权协助日常商务询价、技术澄清与会期协调；明确无权单方作出采购承诺、价格约定或签署合同。',
      publicDirectoryUrl: 'https://verify.bot.acme.example/enterprise-card',
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: '2026-12-18T10:30:00.000Z',
    });
    this.enterpriseProfiles.set(`${tenantId}::le_demo_branch`, {
      orgName: '示例企业北京子公司',
      legalEntityName: '示例企业（北京）有限公司',
      botSubdomain: 'bot.branch.acme.example',
      officialWebsite: 'https://branch.acme.example',
      independentVerifyPhone: '010-0000-0000',
      verifyPhoneSource: '北京子公司官网公开总机',
      publicStatement: '示例企业北京子公司独立法人主体业务 Bot 对外公示目录。',
      defaultBotBoundaryNote: '仅限一般商务询价与日程协调，无权下单或签约。',
      publicDirectoryUrl: 'https://verify.bot.branch.acme.example/enterprise-card',
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: '2026-12-18T10:30:00.000Z',
    });
    this.enterpriseProfiles.set(`tnt_other_corp::le_other_corp`, {
      orgName: '他方独立租户有限公司',
      legalEntityName: '他方独立租户有限公司',
      botSubdomain: 'bot.othercorp.example',
      officialWebsite: 'https://www.othercorp.example',
      independentVerifyPhone: '0755-0000-0000',
      verifyPhoneSource: '官网公开总机',
      publicStatement: '他方独立租户 Bot 公开目录。',
      defaultBotBoundaryNote: '仅限日常协同，无权签约。',
      publicDirectoryUrl: 'https://verify.bot.othercorp.example/enterprise-card',
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: '2026-12-18T10:30:00.000Z',
    });

    // Seed 4 preset high-frequency mail templates in defaultScope
    const seedTemplates: MailTemplate[] = [
      {
        id: 'tpl_rfq_first',
        name: '首轮询价函',
        category: 'rfq',
        subjectTemplate: '【询价】500 kW 储能变流器技术参数与含税报价邀请',
        bodyTemplate:
          '您好：\n\n我司正在开展 500 kW 储能变流器采购寻源，烦请贵司基于附件技术规范书提供含税报价单、最短交付周期、质保年限及付款条款说明。\n\n本邮件仅用于首轮商务询价，不构成采购承诺或签约要约，感谢配合。',
        appendBotSignature: true,
        visualDesign: createBusinessRfqVisualPreset('示例企业有限公司'),
        updatedAt: '2026-12-18T09:20:00.000Z',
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
        updatedAt: '2026-12-18T10:15:00.000Z',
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
        updatedAt: '2026-12-18T11:00:00.000Z',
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
        updatedAt: '2026-12-18T14:10:00.000Z',
        updatedBy: '李明',
      },
    ];
    for (const tpl of seedTemplates) {
      this.mailTemplates.set(tpl.id, { scope: clone(defaultScope), template: tpl });
    }

    const makePrincipal = (
      p: Omit<PrincipalRecord, 'passwordSalt' | 'passwordHash'>,
      plainPassword: string,
    ): PrincipalRecord => {
      const salt = `salt_${p.username}`;
      return {
        ...p,
        passwordSalt: salt,
        passwordHash: hashPasswordScrypt(plainPassword, salt),
      };
    };

    const seedPrincipals: PrincipalRecord[] = [
      makePrincipal(
        {
          userId: 'usr_zhangwei',
          principal_id: 'prn_demo_zhangwei',
          tenant_id: tenantId,
          legal_entity_id: legalEntityId,
          project_id: projectId,
          username: 'zhangwei',
          name: '张伟',
          title: '设备采购岗',
          orgName: '示例企业有限公司',
          avatarText: '张',
          primaryRole: 'operator',
          roles: ['procurement_operator', 'mailbox_custodian'],
          authorized_project_ids: [projectId],
          mailboxId: 'mbx_procurement',
          mailboxAddress: 'procurement@bot.acme.example',
          corp_email: 'zhangwei@acme.example',
          emp_no: 'YS-1042',
          oidc_subject: null,
          status: 'active',
        },
        'TorchLink#2026',
      ),
      makePrincipal(
        {
          userId: 'usr_liming',
          principal_id: 'prn_demo_liming',
          tenant_id: tenantId,
          legal_entity_id: legalEntityId,
          project_id: projectId,
          username: 'liming',
          name: '李明',
          title: '采购总监',
          orgName: '示例企业有限公司',
          avatarText: '李',
          primaryRole: 'manager',
          roles: ['procurement_manager', 'approval_lead', 'mailbox_custodian'],
          authorized_project_ids: [projectId],
          mailboxId: 'mbx_procurement',
          mailboxAddress: 'procurement@bot.acme.example',
          corp_email: 'liming@acme.example',
          emp_no: 'YS-0018',
          oidc_subject: null,
          status: 'active',
        },
        'Manager#2026',
      ),
      makePrincipal(
        {
          userId: 'usr_ops_admin',
          principal_id: 'prn_demo_opsadmin',
          tenant_id: tenantId,
          legal_entity_id: legalEntityId,
          project_id: projectId,
          username: 'opsadmin',
          name: '陈工',
          title: '平台运维管理员',
          orgName: '示例企业有限公司',
          avatarText: '陈',
          primaryRole: 'ops_admin',
          roles: ['ops_admin'],
          authorized_project_ids: [],
          mailboxId: 'mbx_procurement',
          mailboxAddress: 'procurement@bot.acme.example',
          corp_email: 'ops@acme.example',
          emp_no: 'YS-9001',
          oidc_subject: null,
          status: 'active',
        },
        'OpsAdmin#2026',
      ),
      // Same tenant & legal entity, DIFFERENT project -> verifies projectId isolation (IDOR)
      makePrincipal(
        {
          userId: 'usr_project_b',
          principal_id: 'prn_demo_proj_b',
          tenant_id: tenantId,
          legal_entity_id: legalEntityId,
          project_id: 'RFQ-2026-099',
          username: 'wangfang',
          name: '王芳',
          title: '光伏组件采购岗',
          orgName: '示例企业有限公司',
          avatarText: '王',
          primaryRole: 'operator',
          roles: ['procurement_operator'],
          authorized_project_ids: ['RFQ-2026-099'],
          mailboxId: 'mbx_pv_proj_b',
          mailboxAddress: 'pv-proj-b@bot.acme.example',
          corp_email: 'wangfang@acme.example',
          emp_no: 'YS-2099',
          oidc_subject: null,
          status: 'active',
        },
        'ProjectB#2026',
      ),
      // Different legal entity under the SAME tenant -> verifies cross-legal-entity Bot migration isolation
      makePrincipal(
        {
          userId: 'usr_beijing_lead',
          principal_id: 'prn_demo_branch_lead',
          tenant_id: tenantId,
          legal_entity_id: 'le_demo_branch',
          project_id: projectId,
          username: 'beijing_lead',
          name: '赵敏',
          title: '北京子公司采购负责人',
          orgName: '示例企业北京子公司',
          avatarText: '赵',
          primaryRole: 'manager',
          roles: ['procurement_manager', 'approval_lead'],
          authorized_project_ids: [projectId],
          mailboxId: 'mbx_bj_procurement',
          mailboxAddress: 'procurement@bot.branch.acme.example',
          corp_email: 'zhaomin@branch.acme.example',
          emp_no: 'YS-BJ-001',
          oidc_subject: null,
          status: 'active',
        },
        'Beijing#2026',
      ),
      // Completely different tenant & legal entity -> verifies tenantId isolation (IDOR)
      makePrincipal(
        {
          userId: 'usr_other_tenant',
          principal_id: 'prn_other_corp_alice',
          tenant_id: 'tnt_other_corp',
          legal_entity_id: 'le_other_corp',
          project_id: 'PRJ-OTHER-001',
          username: 'alice_other',
          name: 'Alice',
          title: '采购经办',
          orgName: '他方独立租户有限公司',
          avatarText: 'A',
          primaryRole: 'manager',
          roles: ['procurement_manager'],
          authorized_project_ids: ['PRJ-OTHER-001'],
          mailboxId: 'mbx_other',
          mailboxAddress: 'buy@bot.othercorp.example',
          corp_email: 'alice@othercorp.example',
          emp_no: 'OC-001',
          oidc_subject: null,
          status: 'active',
        },
        'OtherTenant#2026',
      ),
    ];

    for (const prn of seedPrincipals) {
      this.principals.set(prn.principal_id, prn);
    }

    // Seed Bots (independent subdomain addresses @bot.acme.example + per-Bot fencingEpoch)
    const bot1: BotEntity = {
      tenantId,
      legalEntityId,
      projectId,
      stalwartAccountId: 'tl-agt-01',
      fencingEpoch: 12,
      record: {
        id: 'b1',
        name: '示例企业采购岗｜询价助手',
        status: 'active',
        internalId: 'TL-AGT-01',
        org: '示例企业有限公司',
        role: '设备采购询价岗',
        mailbox: 'rfq-01@bot.acme.example',
        approver: '采购总监 李明',
        since: '2026-11-01 已批准启用',
        nationalAicSlot: {
          status: 'unassigned',
          note: '尚未绑定正式国家身份编码（严禁填入 1.2.156.3088 试验段）',
        },
        acpsSandbox: {
          formatValid: false,
          note: '仅格式/CRC-16 校验，非官方认证',
        },
        e2PublicCard: {
          publisherDomain: 'bot.acme.example',
          verificationLevel: 'E2',
          selfAssertedNote: '企业自述，未经第三方核验（由 bot.acme.example 发布）',
          knownRevocationHistory: ['暂无停用记录'],
        },
        allowed: ['一般商务询价草拟', '单家隔离技术澄清与会期协调'],
        forbidden: ['严禁承诺留货/排产/正式下单', '严禁获取 IMAP/SMTP 直连凭据'],
        changes: ['2026-11-01 · 经采购总监李明批准启用，由自建 Stalwart 内核开箱'],
        businessCard: {
          displayName: '示例企业采购岗｜询价助手',
          roleTitle: '设备采购询价岗',
          orgName: '示例企业有限公司',
          boundarySummary: '仅限一般商务询价草拟与单家隔离技术澄清，无权单方作出采购承诺或签署合同',
          verifyPhone: '021-0000-0000',
          publicCardUrl: 'https://verify.bot.acme.example/enterprise-card#rfq-01',
          signatureText: buildDefaultBotSignature({
            displayName: '示例企业采购岗｜询价助手',
            roleTitle: '设备采购询价岗',
            orgName: '示例企业有限公司',
            mailbox: 'rfq-01@bot.acme.example',
            verifyPhone: '021-0000-0000',
            boundarySummary: '仅限一般商务询价草拟与单家隔离技术澄清，无权单方作出采购承诺或签署合同',
            publicCardUrl: 'https://verify.bot.acme.example/enterprise-card#rfq-01',
          }),
          autoAppendSignature: true,
        },
        torchlingBinding: {
          status: 'bound',
          tokenHint: 'tlb_****01a9',
          issuedAt: '2026-11-01T09:00:00.000Z',
          expiresAt: '2026-11-02T09:00:00.000Z',
        },
        nationalAicSlots: {
          oidPrefix: '1.2.156.3088',
          bindingState: 'unassigned',
        },
      },
    };
    this.bots.set(bot1.record.id, bot1);

    const bot2: BotEntity = {
      tenantId,
      legalEntityId,
      projectId,
      stalwartAccountId: 'tl-agt-02',
      fencingEpoch: 12,
      record: {
        id: 'b2',
        name: '示例企业采购岗｜日程协调助手',
        status: 'pending_approval',
        internalId: 'TL-AGT-02',
        org: '示例企业有限公司',
        role: '供应商技术评审日程协调',
        mailbox: 'cal-02@bot.acme.example',
        approver: '待企业管理员批准',
        since: '2026-12-16 创建 · 待批准（不可代发）',
        nationalAicSlot: {
          status: 'unassigned',
          note: '尚未绑定正式国家身份编码',
        },
        acpsSandbox: {
          formatValid: false,
          note: '仅格式/CRC-16 校验，非官方认证',
        },
        e2PublicCard: {
          publisherDomain: 'bot.acme.example',
          verificationLevel: 'E2',
          selfAssertedNote: '企业自述，未经第三方核验（待批准）',
          knownRevocationHistory: ['尚未生效'],
        },
        allowed: ['待企业管理员批准后生效'],
        forbidden: ['批准前严禁代发外部邮件或日历邀请'],
        changes: ['2026-12-16 · 新建独立 Bot 身份（初态：待批准）'],
        businessCard: {
          displayName: '示例企业采购岗｜日程协调助手',
          roleTitle: '供应商技术评审日程协调',
          orgName: '示例企业有限公司',
          boundarySummary: '仅限单家隔离会期协调，严禁泄露他方日程或私人忙闲详情',
          verifyPhone: '021-0000-0000',
          publicCardUrl: 'https://verify.bot.acme.example/enterprise-card#cal-02',
          signatureText: buildDefaultBotSignature({
            displayName: '示例企业采购岗｜日程协调助手',
            roleTitle: '供应商技术评审日程协调',
            orgName: '示例企业有限公司',
            mailbox: 'cal-02@bot.acme.example',
            verifyPhone: '021-0000-0000',
            boundarySummary: '仅限单家隔离会期协调，严禁泄露他方日程或私人忙闲详情',
            publicCardUrl: 'https://verify.bot.acme.example/enterprise-card#cal-02',
          }),
          autoAppendSignature: true,
        },
        torchlingBinding: {
          status: 'unbound',
        },
        nationalAicSlots: {
          oidPrefix: '1.2.156.3088',
          bindingState: 'unassigned',
        },
      },
    };
    this.bots.set(bot2.record.id, bot2);

    const seedContacts: ContactRecord[] = [
      {
        id: 'c_starlight',
        group: 'vendor',
        kind: 'organization',
        name: '恒星电气 · 销售部',
        org: '恒星电气股份有限公司',
        roleLabel: '500kW PCS 供应商',
        identifiers: [
          {
            id: 'id_hn_1',
            email: 'sales@starlight.example',
            status: 'primary',
            effectiveFrom: '2026-01-01',
            verifiedByReview: true,
            note: '合同附件确认的官方报价邮箱',
          },
          {
            id: 'id_hn_old',
            email: 'legacy-sales@starlight.example',
            status: 'historical',
            effectiveFrom: '2024-06-01',
            effectiveUntil: '2025-12-31',
            verifiedByReview: true,
            note: '历史归档邮箱（保留历史往来关联）',
          },
        ],
        independentVerificationPhone: {
          number: '021-5500-8810',
          source: '既有框架合同签字页独立核验总机',
          verifiedAt: '2026-10-12',
        },
        regularPhones: ['138-0000-1122'],
        verificationLevel: 'E1',
        verifyLabel: '域认证通过 · 代表权未核实',
        verifyEvidence: ['SPF/DKIM/DMARC 经可信入站 MX 验签通过'],
        tags: ['储能变流器', '合格供应商'],
        note: '报价底价严格隔离，严禁与其他供应商共享线程',
      },
      {
        id: 'c_beichen',
        group: 'vendor',
        kind: 'organization',
        name: '北辰能源 · 报价邮箱',
        org: '北辰能源装备有限公司',
        roleLabel: '储能变流器候选供应商',
        identifiers: [
          {
            id: 'id_bc_1',
            email: 'quote@beichen.example',
            status: 'primary',
            effectiveFrom: '2026-03-01',
            verifiedByReview: true,
            note: '独立核验通过的报价邮箱',
          },
        ],
        independentVerificationPhone: {
          number: '010-6600-7720',
          source: '企业官网总机独立复核',
          verifiedAt: '2026-11-05',
        },
        regularPhones: ['139-0000-3344'],
        verificationLevel: 'E1',
        verifyLabel: '域认证通过 · 代表权未核实',
        verifyEvidence: ['SPF/DKIM/DMARC 验签通过'],
        tags: ['储能变流器'],
        note: '单家隔离报价通道',
      },
      {
        id: 'c_chen_a',
        group: 'vendor',
        kind: 'person',
        name: '陈伟',
        org: '恒星电气股份有限公司',
        roleLabel: '技术支持工程师',
        identifiers: [
          {
            id: 'id_cw_a',
            email: 'chenwei.tech@starlight.example',
            status: 'primary',
            effectiveFrom: '2026-05-01',
            verifiedByReview: true,
          },
        ],
        regularPhones: ['137-0000-1001'],
        verificationLevel: 'E1',
        verifyLabel: '域认证通过 · 代表权未核实',
        verifyEvidence: ['同域名域认证通过'],
        tags: ['同名实体-不自动合并'],
        note: '与北辰能源陈伟为不同主体，严禁自动合并',
        sameNamePeerIds: ['c_chen_b'],
      },
      {
        id: 'c_chen_b',
        group: 'vendor',
        kind: 'person',
        name: '陈伟',
        org: '北辰能源装备有限公司',
        roleLabel: '大客户经理',
        identifiers: [
          {
            id: 'id_cw_b',
            email: 'chenwei.sales@beichen.example',
            status: 'primary',
            effectiveFrom: '2026-05-01',
            verifiedByReview: true,
          },
        ],
        regularPhones: ['137-0000-2002'],
        verificationLevel: 'E0',
        verifyLabel: '普通邮箱（未核验）',
        verifyEvidence: ['待独立复核'],
        tags: ['同名实体-不自动合并'],
        note: '与恒星电气陈伟物理隔离',
        sameNamePeerIds: ['c_chen_a'],
      },
    ];

    for (const c of seedContacts) {
      this.contacts.set(c.id, { scope: defaultScope, contact: c });
    }

    const thread1: MailThread = {
      id: 'm1',
      folder: 'inbox',
      unread: true,
      pending: true,
      starred: true,
      labels: [{ id: 'tag-pcs', name: '储能变流器询价', color: '#1a73e8' }],
      fromName: '恒星电气 · 销售部',
      fromEmail: 'sales@starlight.example',
      participants: ['sales@starlight.example', 'procurement@bot.acme.example'],
      timeLabel: '16:40',
      subject: '500kW 储能变流器第一轮报价单（含交期说明）',
      snippet: '附上第一轮技术方案与含税报价，请查收并确认技术评审时间。',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过 · 代表权未核实',
      botHandling: true,
      botId: 'b1',
      botName: bot1.record.name,
      botQueuedAutoReplies: 1,
      humanTakenOver: false,
      botDraftReady: {
        draftId: 'd_bot_m1',
        botName: bot1.record.name,
        subject: 'Re: 500kW 储能变流器第一轮报价单（含交期说明）',
        to: 'sales@starlight.example',
        body: '您好，报价单已收到，请补充质保期与并网认证清单，暂不涉及下单或留货承诺。',
        approvedToSend: false,
      },
      noticeType: 'blue',
      noticeText: 'Bot 已起草建议回复，未经人工确认审批前绝不自动发送。',
      messages: [
        {
          id: 'msg_m1_1',
          outgoing: false,
          senderDisplay: '恒星电气 · 销售部',
          senderEmail: 'sales@starlight.example',
          timeLabel: '16:40',
          sentAtIso: '2026-12-17T08:40:00.000Z',
          bodyText:
            '张伟经理您好，随信附上 500kW 储能变流器第一轮报价单（含税底价 18.6 万元/台，交期 6 周）。请确认周三技术澄清会议时间。',
          attachments: [
            {
              id: 'att_hn_quote_1',
              name: '恒星电气-500kW储能变流器报价单-V1.pdf',
              sizeLabel: '1.2 MB',
              sha256: 'a948904f2f0f479b8f8197694b30184b0d2ed1c1cd2a1ec0fb85d299a192a447',
              contentType: 'application/pdf',
            },
          ],
        },
      ],
      securityDetails: {
        atSendTime: '收信时：由自建入站 MX（mx1.bot.acme.example）完成 SPF/DKIM/DMARC 验签。',
        currentStatus: '当前：恒星电气独立隔离会话，未向任何第三方供应商披露。',
        coverageGap: '覆盖缺口：对方线下电话、微信及内部转发未收录。',
        inboundDomainCheck: {
          level: 'E1',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: '由可信入站 MX 验签通过，仅证明发件域未冒用，不代表签约或代表权核实。',
        },
      },
      updatedAt: '2026-12-17T08:40:00.000Z',
    };
    this.threads.set(thread1.id, { scope: defaultScope, thread: thread1 });

    const thread2: MailThread = {
      id: 'm2',
      folder: 'inbox',
      unread: false,
      pending: true,
      starred: false,
      labels: [{ id: 'tag-pcs', name: '储能变流器询价', color: '#1a73e8' }],
      fromName: '北辰能源 · 报价邮箱',
      fromEmail: 'quote@beichen.example',
      participants: ['quote@beichen.example', 'procurement@bot.acme.example'],
      timeLabel: '15:20',
      subject: '北辰能源 500kW PCS 排产留货确认请求',
      snippet: '如贵司需要本月锁货排产，请邮件回复确认先留两台。',
      verificationLevel: 'E1',
      verifyLabel: '域认证通过 · 代表权未核实',
      botHandling: false,
      botId: 'b1',
      botName: bot1.record.name,
      botQueuedAutoReplies: 0,
      humanTakenOver: false,
      highRiskPause: {
        triggeredPhrase: '先留两台',
        friendlyNotice: '检测到疑似留货/排产承诺请求，已自动冻结该会话的 Bot 自动回复与直接外发',
        routedTo: ['采购总监 李明', '法务部'],
        originalQuote: '“请邮件回复确认先留两台”',
        managerApproved: false,
        legalApproved: false,
      },
      noticeType: 'warn',
      noticeText: '高危疑似承诺冻结：未获采购总监与法务双控解除前，禁止自动回复或直接外发。',
      messages: [
        {
          id: 'msg_m2_1',
          outgoing: false,
          senderDisplay: '北辰能源 · 报价邮箱',
          senderEmail: 'quote@beichen.example',
          timeLabel: '15:20',
          sentAtIso: '2026-12-17T07:20:00.000Z',
          bodyText: '您好，产能紧张，如需要本月交货请邮件回复确认先留两台并安排排产。',
          attachments: [],
        },
      ],
      securityDetails: {
        atSendTime: '收信时：由自建入站 MX 验签通过。',
        currentStatus: '当前：触发疑似承诺高危冻结门禁，需人工与法务双控确认。',
        coverageGap: '覆盖缺口：线下口头沟通未收录。',
        inboundDomainCheck: {
          level: 'E1',
          spf: 'pass',
          dkim: 'pass',
          dmarc: 'pass',
          summary: '可信入站 MX 验签通过。',
        },
      },
      updatedAt: '2026-12-17T07:20:00.000Z',
    };
    this.threads.set(thread2.id, { scope: defaultScope, thread: thread2 });
    this.threadOrder.set('m1', 1002);
    this.threadOrder.set('m2', 1001);

    this.workEvents.set(defaultScopeKey, [
      {
        id: 'ev_work_1',
        layer: 'work',
        title: '恒星电气 · 500kW PCS 技术澄清会',
        date: '2026-12-23',
        startTime: '10:00',
        endTime: '10:45',
        timezone: 'GMT+8',
        status: 'confirmed',
        imip_partstat: 'ACCEPTED',
        confirmed_status: 'confirmed',
        statusLabel: '双方已确认',
        attendeeEmail: 'sales@starlight.example',
        attendeeName: '恒星电气 · 销售部',
        detail: '单家隔离技术评审会议，严禁混入其他供应商。',
        canSendEmail: true,
        ownerType: 'human',
      },
      {
        id: 'ev_work_2',
        layer: 'bot',
        title: '北辰能源 · 参数核对预排时段',
        date: '2026-12-24',
        startTime: '10:00',
        endTime: '11:00',
        timezone: 'GMT+8',
        status: 'proposed_pending',
        imip_partstat: 'NEEDS-ACTION',
        confirmed_status: 'unconfirmed',
        statusLabel: '待对方确认',
        attendeeEmail: 'quote@beichen.example',
        attendeeName: '北辰能源 · 报价邮箱',
        detail: '单家隔离预排，等待对方 iMIP 回复。',
        canSendEmail: true,
        ownerType: 'bot',
        ownerBotId: 'b2',
        ownerBotName: '采购助手 Bot',
      },
    ]);

    this.readOnlyDeadlines.set(defaultScopeKey, [
      {
        id: 'dl_rfq_cutoff',
        title: 'RFQ-2026-041 首轮报价截标截止',
        date: '2026-12-24',
        time: '17:00',
        timezone: 'GMT+8',
        sourceLabel: '项目基准（只读不可改）',
        source_system: 'torchlink_standalone_baseline',
        writable: false,
        immutable: true,
      },
    ]);

    this.privateCalendarAuth.set('prn_demo_zhangwei', 'authorized');
    this.privateCalendarAuth.set('prn_demo_liming', 'authorized');

    // Seed real X.509 / Ed25519 certificates for seeded active Bots
    for (const botEntity of this.bots.values()) {
      if (botEntity.record.status === 'active') {
        const { stored, publicInfo } = issueBotX509Certificate({
          botId: botEntity.record.id,
          botName: botEntity.record.name,
          orgName: botEntity.record.org,
          mailbox: botEntity.record.mailbox,
          tenantId: botEntity.tenantId,
          legalEntityId: botEntity.legalEntityId,
          projectId: botEntity.projectId,
        });
        this.botCertificates.set(stored.certId, stored);
        botEntity.record.certificate = publicInfo;
      }
    }
  }

  async ping(): Promise<boolean> {
    return true;
  }

  async findPrincipalByUsername(username: string): Promise<PrincipalRecord | null> {
    const target = username.trim().toLowerCase();
    for (const p of this.principals.values()) {
      if (p.status === 'active' && p.username.toLowerCase() === target) return clone(p);
    }
    return null;
  }

  async findPrincipalById(principalId: string): Promise<PrincipalRecord | null> {
    const p = this.principals.get(principalId);
    return p ? clone(p) : null;
  }

  async findActiveDraftOwnerPrincipalId(
    tenantId: string,
    legalEntityId: string,
    preferredPrincipalId?: string,
  ): Promise<string | null> {
    const trimmedPreferred = preferredPrincipalId?.trim();
    if (trimmedPreferred && !trimmedPreferred.startsWith('bot:')) {
      const pref = this.principals.get(trimmedPreferred);
      if (
        pref &&
        pref.status === 'active' &&
        pref.tenant_id === tenantId &&
        pref.legal_entity_id === legalEntityId
      ) {
        return pref.principal_id;
      }
    }
    const candidates: PrincipalRecord[] = [];
    for (const p of this.principals.values()) {
      if (p.status === 'active' && p.tenant_id === tenantId && p.legal_entity_id === legalEntityId) {
        candidates.push(p);
      }
    }
    if (candidates.length === 0) return null;
    const roleRank = (r: PrincipalRecord['primaryRole']) =>
      r === 'manager' ? 0 : r === 'operator' ? 1 : 2;
    candidates.sort((a, b) => {
      const diff = roleRank(a.primaryRole) - roleRank(b.primaryRole);
      return diff !== 0 ? diff : a.principal_id.localeCompare(b.principal_id);
    });
    return candidates[0]!.principal_id;
  }

  async findPrincipalBySubjectInScope(
    tenantId: string,
    legalEntityId: string,
    subject: string,
  ): Promise<PrincipalRecord | null> {
    const trimmed = subject.trim();
    if (!trimmed) return null;
    let byUserId: PrincipalRecord | null = null;
    let byOidcSubject: PrincipalRecord | null = null;
    for (const p of this.principals.values()) {
      if (
        p.status !== 'active' ||
        p.tenant_id !== tenantId ||
        p.legal_entity_id !== legalEntityId
      ) {
        continue;
      }
      if (p.principal_id === trimmed) {
        return clone(p);
      }
      if (p.userId === trimmed) {
        if (!byUserId || p.principal_id < byUserId.principal_id) {
          byUserId = p;
        }
      }
      if (p.oidc_subject === trimmed) {
        if (!byOidcSubject || p.principal_id < byOidcSubject.principal_id) {
          byOidcSubject = p;
        }
      }
    }
    const matched = byUserId ?? byOidcSubject;
    return matched ? clone(matched) : null;
  }

  async findActiveInternalSenderByEmailInLegalEntity(
    tenantId: string,
    legalEntityId: string,
    email: string,
  ): Promise<
    | { kind: 'principal'; principal: PrincipalRecord }
    | { kind: 'bot'; bot: BotEntity }
    | null
  > {
    const normalized = email.trim().toLowerCase();
    if (!normalized) return null;

    let byCorpEmail: PrincipalRecord | null = null;
    for (const p of this.principals.values()) {
      if (
        p.status !== 'active' ||
        p.tenant_id !== tenantId ||
        p.legal_entity_id !== legalEntityId
      ) {
        continue;
      }
      if (p.mailboxAddress.trim().toLowerCase() === normalized) {
        return { kind: 'principal', principal: clone(p) };
      }
      if (p.corp_email.trim().toLowerCase() === normalized) {
        if (!byCorpEmail || p.principal_id < byCorpEmail.principal_id) {
          byCorpEmail = p;
        }
      }
    }
    if (byCorpEmail) {
      return { kind: 'principal', principal: clone(byCorpEmail) };
    }

    for (const bot of this.bots.values()) {
      if (
        bot.tenantId === tenantId &&
        bot.legalEntityId === legalEntityId &&
        bot.record.status === 'active' &&
        bot.record.mailbox.trim().toLowerCase() === normalized
      ) {
        return { kind: 'bot', bot: clone(bot) };
      }
    }
    return null;
  }

  async hasVerifiedInternalOutboundProvenance(
    scope: { tenantId: string; legalEntityId: string },
    params: { messageId: string; senderEmail: string; recipientEmail: string },
  ): Promise<boolean> {
    const normalizedMessageId = normalizeRfcIdForLookup(params.messageId);
    const normalizedSender = params.senderEmail.trim().toLowerCase();
    const normalizedRecipient = params.recipientEmail.trim().toLowerCase();
    if (!normalizedMessageId || !normalizedSender || !normalizedRecipient) {
      return false;
    }

    // 1. Check accepted mail_send_outbox paired with same-(tenant, legalEntity) approval_snapshots
    for (const entry of this.outboxByActionId.values()) {
      if (
        entry.tenantId !== scope.tenantId ||
        entry.legalEntityId !== scope.legalEntityId ||
        entry.action.state !== 'accepted_by_provider'
      ) {
        continue;
      }
      if (normalizeRfcIdForLookup(entry.rfc822MessageId) !== normalizedMessageId) {
        continue;
      }
      const approval = this.approvals.get(entry.action.actionId);
      if (
        !approval ||
        approval.tenantId !== scope.tenantId ||
        approval.legalEntityId !== scope.legalEntityId
      ) {
        continue;
      }
      const senderMailbox = approval.freeze.bindingSnapshot.mailboxAddress.trim().toLowerCase();
      if (senderMailbox !== normalizedSender) {
        continue;
      }
      const recipientMatches =
        entry.action.recipient.trim().toLowerCase() === normalizedRecipient ||
        approval.freeze.bindingSnapshot.cc.some(
          (cc) => cc.trim().toLowerCase() === normalizedRecipient,
        );
      if (recipientMatches) {
        return true;
      }
    }

    // 2. Check accepted outgoing messages in mail_threads within the exact same (tenantId, legalEntityId)
    //    (covers Bot Gateway send_email / reply_thread as well as UI-sent threads).
    for (const item of this.threads.values()) {
      if (
        item.scope.tenantId !== scope.tenantId ||
        item.scope.legalEntityId !== scope.legalEntityId
      ) {
        continue;
      }
      if (
        item.thread.pendingSendAction &&
        item.thread.pendingSendAction.state !== 'accepted_by_provider'
      ) {
        continue;
      }
      const participantMatched = item.thread.participants.some(
        (p) => p.trim().toLowerCase() === normalizedRecipient,
      );
      if (!participantMatched) {
        continue;
      }
      const matchedOutgoing = item.thread.messages.some(
        (m) =>
          m.outgoing === true &&
          Boolean(m.rfcMessageId) &&
          normalizeRfcIdForLookup(m.rfcMessageId!) === normalizedMessageId &&
          m.senderEmail.trim().toLowerCase() === normalizedSender,
      );
      if (matchedOutgoing) {
        return true;
      }
    }

    return false;
  }

  /** Helper for deterministic unit/integration testing of tenant-scoped principal bindings */
  upsertPrincipal(principal: PrincipalRecord): void {
    this.principals.set(principal.principal_id, clone(principal));
  }

  async ensureHostAssertionShadowPrincipal(
    principal: PrincipalRecord,
  ): Promise<EnsureHostAssertionShadowPrincipalResult> {
    const tenantId = principal.tenant_id.trim();
    const legalEntityId = principal.legal_entity_id.trim();
    const principalId = principal.principal_id.trim();
    const userId = principal.userId.trim();
    const oidcSubject = principal.oidc_subject?.trim() || userId;
    const shadowUsername = buildHostAssertionShadowUsername(tenantId, principalId);

    if (this.strictTenantCheck && !this.registeredTenants.has(`${tenantId}::${legalEntityId}`)) {
      return {
        ok: false,
        status: 403,
        code: '403_FORBIDDEN',
        reason: 'tenant_not_found',
        message: '目标租户或法人主体未在平台登记，已 fail-closed 拒绝宿主 SSO 断言',
      };
    }

    const matches: PrincipalRecord[] = [];
    for (const row of this.principals.values()) {
      if (
        row.principal_id === principalId ||
        row.userId === userId ||
        (Boolean(oidcSubject) && row.oidc_subject === oidcSubject) ||
        row.username === shadowUsername
      ) {
        matches.push(row);
      }
    }

    for (const row of matches) {
      if (row.tenant_id !== tenantId || row.legal_entity_id !== legalEntityId) {
        return {
          ok: false,
          status: 403,
          code: '403_FORBIDDEN',
          reason: 'cross_tenant_collision',
          message: '主体标识已归属于其他租户或法人主体，严禁跨租户覆写或复用（fail-closed）',
        };
      }
    }

    if (matches.length > 0) {
      // Strictly require an unambiguous single principal matched via authoritative identity columns
      // (principal_id / user_id / oidc_subject). Any multi-principal ambiguity or username-only
      // collision MUST fail-closed with 403 and ZERO insert/update!
      const distinctAllIds = new Set(matches.map((r) => r.principal_id));
      const authoritativeMatches = matches.filter(
        (r) =>
          r.principal_id === principalId ||
          r.userId === userId ||
          (Boolean(oidcSubject) && r.oidc_subject === oidcSubject),
      );
      const distinctAuthIds = new Set(authoritativeMatches.map((r) => r.principal_id));

      if (
        matches.length !== 1 ||
        distinctAllIds.size !== 1 ||
        authoritativeMatches.length !== 1 ||
        distinctAuthIds.size !== 1
      ) {
        return {
          ok: false,
          status: 403,
          code: '403_FORBIDDEN',
          reason: 'principal_identity_conflict',
          message: '检测到同租户多主体身份歧义或用户名冲突，已 fail-closed 拒绝访问（零覆写）',
        };
      }

      const matched = authoritativeMatches[0]!;
      if (matched.status !== 'active') {
        return {
          ok: false,
          status: 403,
          code: '403_FORBIDDEN',
          reason: 'principal_disabled',
          message: '主体账号已被停用，已 fail-closed 拒绝宿主 SSO 访问',
        };
      }
      const isShadowRow =
        matched.passwordHash === HOST_ASSERTION_SHADOW_PASSWORD_HASH ||
        matched.passwordSalt === HOST_ASSERTION_SHADOW_PASSWORD_HASH;
      if (isShadowRow) {
        // Guarded update: ONLY harmless display/mailbox metadata on active same-tenant shadow rows.
        // P2-4: Never downgrade an existing real display name (e.g. '甲') back to a fallback
        // mailbox prefix (e.g. 'qa-lead') or '企业成员' during concurrent fallback-only SSO requests!
        const effectiveMailbox = principal.mailboxAddress || matched.mailboxAddress;
        const existingCleanName = sanitizeHumanDisplayName(matched.name, principalId);
        const incomingCleanName = sanitizeHumanDisplayName(principal.name, principalId);
        const existingIsRealName =
          Boolean(existingCleanName) &&
          !isFallbackMailboxPrefixName(existingCleanName, matched.mailboxAddress) &&
          !isFallbackMailboxPrefixName(existingCleanName, effectiveMailbox);
        const incomingIsFallbackOnly =
          !incomingCleanName || isFallbackMailboxPrefixName(incomingCleanName, effectiveMailbox);

        const safeDisplayName =
          existingIsRealName && incomingIsFallbackOnly
            ? existingCleanName!
            : incomingCleanName ??
              existingCleanName ??
              deriveFriendlyMailboxFallbackName(effectiveMailbox, principalId);
        const safeAvatar =
          existingIsRealName && incomingIsFallbackOnly && matched.avatarText
            ? matched.avatarText
            : principal.name === safeDisplayName && principal.avatarText
              ? principal.avatarText
              : Array.from(safeDisplayName)[0] || 'U';
        matched.name = safeDisplayName;
        matched.title = principal.title || matched.title;
        matched.avatarText = safeAvatar;
        matched.mailboxId = principal.mailboxId || matched.mailboxId;
        matched.mailboxAddress = principal.mailboxAddress || matched.mailboxAddress;
        matched.corp_email = principal.corp_email || matched.mailboxAddress;
      }
      return { ok: true, principalId: matched.principal_id, created: false };
    }

    const safeInitialName =
      sanitizeHumanDisplayName(principal.name, principalId) ??
      deriveFriendlyMailboxFallbackName(principal.mailboxAddress, principalId);
    const safeInitialAvatar =
      principal.name === safeInitialName && principal.avatarText
        ? principal.avatarText
        : Array.from(safeInitialName)[0] || 'U';
    const shadow: PrincipalRecord = {
      ...clone(principal),
      principal_id: principalId,
      userId,
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      username: shadowUsername,
      passwordSalt: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      passwordHash: HOST_ASSERTION_SHADOW_PASSWORD_HASH,
      name: safeInitialName,
      avatarText: safeInitialAvatar,
      oidc_subject: oidcSubject,
      status: 'active',
    };
    this.principals.set(shadow.principal_id, shadow);
    return { ok: true, principalId: shadow.principal_id, created: true };
  }

  verifyPrincipalPassword(principal: PrincipalRecord, password: string): boolean {
    if (principal.status !== 'active') return false;
    if (!principal.passwordSalt || !principal.passwordHash) return false;
    if (
      principal.passwordSalt === HOST_ASSERTION_SHADOW_PASSWORD_HASH ||
      principal.passwordHash === HOST_ASSERTION_SHADOW_PASSWORD_HASH ||
      principal.passwordSalt.startsWith('!') ||
      principal.passwordHash.startsWith('!')
    ) {
      return false;
    }
    if (!/^[0-9a-f]{64}$/i.test(principal.passwordHash)) return false;
    const computed = hashPasswordScrypt(password, principal.passwordSalt);
    const a = Buffer.from(computed, 'hex');
    const b = Buffer.from(principal.passwordHash, 'hex');
    if (a.length !== b.length) return false;
    return crypto.timingSafeEqual(a, b);
  }

  async createSession(principal: PrincipalRecord): Promise<SessionRecord> {
    const now = new Date();
    const expires = new Date(now.getTime() + 8 * 60 * 60 * 1000);
    const rawSessionId = `sess_${crypto.randomBytes(24).toString('hex')}`;
    const hashedId = hashSessionId(rawSessionId);
    const stored: SessionRecord = {
      sessionId: hashedId,
      principalId: principal.principal_id,
      tenantId: principal.tenant_id,
      legalEntityId: principal.legal_entity_id,
      csrfToken: crypto.randomBytes(16).toString('hex'),
      authMode: 'httponly_cookie',
      expiresAt: expires.toISOString(),
      createdAt: now.toISOString(),
    };
    this.sessionsByHash.set(hashedId, stored);
    // Return rawSessionId to caller strictly for setting HttpOnly cookie; stored record holds hash
    return { ...clone(stored), sessionId: rawSessionId };
  }

  async getSession(rawSessionId: string): Promise<SessionRecord | null> {
    const hashedId = hashSessionId(rawSessionId);
    const sess = this.sessionsByHash.get(hashedId);
    if (!sess || sess.revokedAt) return null;
    if (Date.parse(sess.expiresAt) <= Date.now()) {
      this.sessionsByHash.delete(hashedId);
      return null;
    }
    return clone(sess);
  }

  async revokeSession(rawSessionId: string): Promise<void> {
    const hashedId = hashSessionId(rawSessionId);
    const sess = this.sessionsByHash.get(hashedId);
    if (sess) {
      sess.revokedAt = new Date().toISOString();
    }
  }

  async toSessionUser(principal: PrincipalRecord): Promise<SessionUser> {
    const scope: IsolationScope = {
      tenantId: principal.tenant_id,
      legalEntityId: principal.legal_entity_id,
      projectId: principal.project_id,
    };
    const epoch = await this.getSessionDisplayEpoch(scope);
    return {
      userId: principal.userId,
      principal_id: principal.principal_id,
      tenant_id: principal.tenant_id,
      roles: [...principal.roles],
      authorized_project_ids: [...principal.authorized_project_ids],
      auth_mode: 'httponly_cookie',
      active_bot_epoch: epoch,
      name: principal.name,
      title: principal.title,
      orgName: principal.orgName,
      mailboxId: principal.mailboxId,
      mailboxAddress: principal.mailboxAddress,
      avatarText: principal.avatarText,
      role: principal.primaryRole === 'manager' ? 'manager' : 'operator',
    };
  }

  async getHumanFencingEpoch(scope: IsolationScope): Promise<number> {
    return this.humanEpochs.get(makeTripleScopeKey(scope)) ?? 1;
  }

  async getBotFencingEpoch(scope: IsolationScope, botId: string): Promise<number | null> {
    const bot = this.bots.get(botId);
    if (
      !bot ||
      bot.tenantId !== scope.tenantId ||
      bot.legalEntityId !== scope.legalEntityId ||
      bot.projectId !== scope.projectId
    ) {
      return null;
    }
    return bot.fencingEpoch;
  }

  async incrementBotFencingEpoch(scope: IsolationScope, botId: string): Promise<number> {
    const bot = this.bots.get(botId);
    if (
      !bot ||
      bot.tenantId !== scope.tenantId ||
      bot.legalEntityId !== scope.legalEntityId ||
      bot.projectId !== scope.projectId
    ) {
      throw new Error('未找到目标作用域内的 Bot');
    }
    bot.fencingEpoch += 1;
    return bot.fencingEpoch;
  }

  async getSessionDisplayEpoch(scope: IsolationScope): Promise<number> {
    let maxEpoch = await this.getHumanFencingEpoch(scope);
    for (const bot of this.bots.values()) {
      if (
        bot.tenantId === scope.tenantId &&
        bot.legalEntityId === scope.legalEntityId &&
        bot.projectId === scope.projectId &&
        bot.fencingEpoch > maxEpoch
      ) {
        maxEpoch = bot.fencingEpoch;
      }
    }
    return maxEpoch;
  }

  async listMailThreads(scope: IsolationScope): Promise<MailThread[]> {
    const result: MailThread[] = [];
    for (const item of this.threads.values()) {
      if (scopeEquals(item.scope, scope)) {
        result.push(clone(item.thread));
      }
    }
    result.sort((a, b) => (this.threadOrder.get(b.id) ?? 0) - (this.threadOrder.get(a.id) ?? 0));
    return result;
  }

  async getMailThread(scope: IsolationScope, threadId: string): Promise<MailThread | null> {
    const item = this.threads.get(threadId);
    if (!item || !scopeEquals(item.scope, scope)) {
      return null;
    }
    return clone(item.thread);
  }

  async saveMailThread(scope: IsolationScope, thread: MailThread): Promise<MailThread> {
    const copy = clone(thread);
    copy.updatedAt = new Date().toISOString();
    const isNew = !this.threads.has(copy.id);
    this.threads.set(copy.id, { scope: clone(scope), thread: copy });
    if (isNew || !this.threadOrder.has(copy.id)) {
      this.threadOrder.set(copy.id, ++this.threadOrderSeq);
    }
    return clone(copy);
  }

  async hasInboundMessageId(scope: IsolationScope, rfc822MessageId: string): Promise<boolean> {
    return this.syncedInboundMessageIds.has(`${makeTripleScopeKey(scope)}::${rfc822MessageId}`);
  }

  async markInboundMessageSynced(scope: IsolationScope, rfc822MessageId: string): Promise<void> {
    this.syncedInboundMessageIds.add(`${makeTripleScopeKey(scope)}::${rfc822MessageId}`);
  }

  async listDrafts(scope: IsolationScope): Promise<ComposeDraft[]> {
    const records = await this.listDraftRecords(scope);
    return records.map((r) => r.draft);
  }

  async listDraftRecords(scope: IsolationScope): Promise<StoredDraftRecord[]> {
    const result: StoredDraftRecord[] = [];
    for (const item of this.drafts.values()) {
      if (scopeEquals(item.scope, scope)) {
        result.push({
          draft: sanitizeComposeDraftForReturn(item.draft),
          ...(item.principalId ? { principalId: item.principalId } : {}),
        });
      }
    }
    return result;
  }

  async getDraftRecord(scope: IsolationScope, draftId: string): Promise<StoredDraftRecord | null> {
    const item = this.drafts.get(draftId);
    if (!item || !scopeEquals(item.scope, scope)) {
      return null;
    }
    return {
      draft: sanitizeComposeDraftForReturn(item.draft),
      ...(item.principalId ? { principalId: item.principalId } : {}),
    };
  }

  async saveDraft(
    scope: IsolationScope,
    draft: ComposeDraft,
    principalId?: string,
  ): Promise<ComposeDraft> {
    const copy = sanitizeComposeDraftForReturn(draft);
    const existing = this.drafts.get(copy.id);
    if (existing && !scopeEquals(existing.scope, scope)) {
      throw new Error('无权跨租户、跨法人或跨项目覆盖该草稿');
    }
    this.drafts.set(copy.id, {
      scope: clone(scope),
      draft: copy,
      principalId: existing?.principalId ?? principalId,
    });
    return sanitizeComposeDraftForReturn(copy);
  }

  async deleteDraft(scope: IsolationScope, draftId: string): Promise<void> {
    const existing = this.drafts.get(draftId);
    if (existing && scopeEquals(existing.scope, scope)) {
      this.drafts.delete(draftId);
    }
  }

  async saveFrozenApproval(approval: FrozenApprovalEntity): Promise<void> {
    const copy = clone(approval);
    this.approvals.set(copy.freeze.actionId, copy);
  }

  async getFrozenApprovalByActionId(
    scope: IsolationScope,
    actionId: string,
  ): Promise<FrozenApprovalEntity | null> {
    const rec = this.approvals.get(actionId);
    if (
      !rec ||
      rec.tenantId !== scope.tenantId ||
      rec.legalEntityId !== scope.legalEntityId ||
      rec.projectId !== scope.projectId
    ) {
      return null;
    }
    return clone(rec);
  }

  async consumeApprovalCas(input: ConsumeApprovalCasInput): Promise<ConsumeApprovalCasResult> {
    const rec = this.approvals.get(input.actionId);
    if (!rec || rec.freeze.approvalId !== input.approvalId) {
      return {
        ok: false,
        reason: 'not_found',
        message: '未找到有效的预审冻结凭据（approval_id 无效或已失效），请重新核查审批',
      };
    }
    // Enforce triple isolation + principal ownership
    if (
      rec.tenantId !== input.scope.tenantId ||
      rec.legalEntityId !== input.scope.legalEntityId ||
      rec.projectId !== input.scope.projectId ||
      rec.principalId !== input.actorPrincipalId
    ) {
      return {
        ok: false,
        reason: 'scope_mismatch',
        message: '无权消费跨租户、跨项目或其他主体的审批凭据（已阻断越权 IDOR）',
      };
    }
    if (rec.status === 'voided' || rec.status === 'revoked') {
      return {
        ok: false,
        reason: 'voided',
        message: '旧审批令牌已永久作废，禁止解锁复用，请重新核查并新建审批',
      };
    }
    if (rec.status === 'consumed' || this.outboxByApprovalId.has(input.approvalId)) {
      return {
        ok: false,
        reason: 'already_consumed',
        message: '该审批凭据已被消费（单次消费 CAS 保护），禁止重复触发发送',
      };
    }
    if (rec.freeze.bindingDigest !== input.expectedBindingDigest) {
      return {
        ok: false,
        reason: 'digest_mismatch',
        message: '11 项审批绑定快照摘要不一致（收件人/正文/附件或代际已被篡改），已拒绝发送',
      };
    }
    if (Date.parse(rec.freeze.expiresAt) <= Date.parse(input.nowIso)) {
      rec.status = 'expired';
      return {
        ok: false,
        reason: 'expired',
        message: '审批绑定快照已过期，请重新执行预审检查',
      };
    }
    if (rec.freeze.fencingEpoch !== input.expectedFencingEpoch) {
      return {
        ok: false,
        reason: 'epoch_stale',
        message: '发件授权代际（fencing_epoch）已递增，旧预审快照已失效，请重新核查审批',
      };
    }

    // Atomic single-use CAS transition
    rec.status = 'consumed';
    rec.casVersion += 1;
    rec.consumedAt = input.nowIso;
    return { ok: true, approval: clone(rec) };
  }

  async voidFrozenApproval(scope: IsolationScope, actionId: string): Promise<void> {
    const rec = this.approvals.get(actionId);
    if (
      rec &&
      rec.tenantId === scope.tenantId &&
      rec.legalEntityId === scope.legalEntityId &&
      rec.projectId === scope.projectId
    ) {
      rec.status = 'voided';
      rec.casVersion += 1;
      rec.voidedAt = new Date().toISOString();
    }
  }

  async findOutboxByIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<OutboxActionEntity | null> {
    const found = this.outboxByIdempotencyKey.get(
      `${makeTripleScopeKey(scope)}::${idempotencyKey}`,
    );
    return found ? clone(found) : null;
  }

  async findOutboxByActionId(
    scope: IsolationScope,
    actionId: string,
  ): Promise<OutboxActionEntity | null> {
    const found = this.outboxByActionId.get(actionId);
    if (
      !found ||
      found.tenantId !== scope.tenantId ||
      found.legalEntityId !== scope.legalEntityId ||
      found.projectId !== scope.projectId
    ) {
      return null;
    }
    return clone(found);
  }

  async saveOutboxAction(entry: OutboxActionEntity): Promise<void> {
    const existingApprovalOwner = this.outboxByApprovalId.get(entry.approvalId);
    if (existingApprovalOwner && existingApprovalOwner.action.actionId !== entry.action.actionId) {
      throw new Error('APPROVAL:LOGICAL_ACTION = 1:1 unique constraint violated');
    }
    const copy = clone(entry);
    const scopeKey = makeTripleScopeKey({
      tenantId: copy.tenantId,
      legalEntityId: copy.legalEntityId,
      projectId: copy.projectId,
    });
    this.outboxByActionId.set(copy.action.actionId, copy);
    this.outboxByApprovalId.set(copy.approvalId, copy);
    this.outboxByIdempotencyKey.set(`${scopeKey}::${copy.idempotencyKey}`, copy);
  }

  getCalendarWeekBounds(): { weekStart: string; weekEnd: string } {
    const nowGmt8 = new Date(Date.now() + 8 * 60 * 60 * 1000);
    const day = nowGmt8.getUTCDay(); // 0=Sun..6=Sat
    const diffToMonday = day === 0 ? -6 : 1 - day;
    const monday = new Date(nowGmt8);
    monday.setUTCDate(nowGmt8.getUTCDate() + diffToMonday);
    const sunday = new Date(monday);
    sunday.setUTCDate(monday.getUTCDate() + 6);
    return {
      weekStart: monday.toISOString().slice(0, 10),
      weekEnd: sunday.toISOString().slice(0, 10),
    };
  }

  async listWorkCalendarEvents(scope: IsolationScope): Promise<CalendarEvent[]> {
    return clone(this.workEvents.get(makeTripleScopeKey(scope)) ?? []);
  }

  async saveWorkCalendarEvents(scope: IsolationScope, events: CalendarEvent[]): Promise<void> {
    this.workEvents.set(makeTripleScopeKey(scope), clone(events));
  }

  async getReadOnlyDeadlines(scope: IsolationScope): Promise<ReadOnlyDeadline[]> {
    return clone(this.readOnlyDeadlines.get(makeTripleScopeKey(scope)) ?? []);
  }

  async getPrivateCalendarAuth(principalId: string): Promise<PrivateCalendarAuthState> {
    return this.privateCalendarAuth.get(principalId) ?? 'authorized';
  }

  async setPrivateCalendarAuth(
    principalId: string,
    state: PrivateCalendarAuthState,
  ): Promise<void> {
    this.privateCalendarAuth.set(principalId, state);
    if (state === 'revoked') {
      this.privateFreeBusyCache.delete(principalId);
    }
  }

  async getPrivateFreeBusyCache(principalId: string): Promise<PrivateFreeBusyBlock[]> {
    return clone(this.privateFreeBusyCache.get(principalId) ?? []);
  }

  async setPrivateFreeBusyCache(
    principalId: string,
    blocks: PrivateFreeBusyBlock[],
  ): Promise<void> {
    this.privateFreeBusyCache.set(principalId, clone(blocks));
  }

  async clearPrivateFreeBusyCache(principalId: string): Promise<void> {
    this.privateFreeBusyCache.delete(principalId);
  }

  async listContacts(scope: IsolationScope): Promise<ContactRecord[]> {
    const res: ContactRecord[] = [];
    for (const item of this.contacts.values()) {
      if (scopeEquals(item.scope, scope)) {
        res.push(clone(item.contact));
      }
    }
    return res;
  }

  async getContact(scope: IsolationScope, contactId: string): Promise<ContactRecord | null> {
    const item = this.contacts.get(contactId);
    if (!item || !scopeEquals(item.scope, scope)) {
      return null;
    }
    return clone(item.contact);
  }

  async saveContact(scope: IsolationScope, contact: ContactRecord): Promise<ContactRecord> {
    const copy = clone(contact);
    this.contacts.set(copy.id, { scope: clone(scope), contact: copy });
    return clone(copy);
  }

  async listBots(scope: IsolationScope, filter?: ListBotsFilter): Promise<BotEntity[]> {
    const externalBotId = normalizeExternalBotId(filter?.externalBotId);
    const res: BotEntity[] = [];
    for (const bot of this.bots.values()) {
      if (
        bot.tenantId === scope.tenantId &&
        bot.legalEntityId === scope.legalEntityId &&
        bot.projectId === scope.projectId
      ) {
        if (externalBotId && bot.record.externalBotId !== externalBotId) {
          continue;
        }
        res.push(clone(bot));
      }
    }
    return res;
  }

  async getBot(scope: IsolationScope, botId: string): Promise<BotEntity | null> {
    const bot = this.bots.get(botId);
    if (
      !bot ||
      bot.tenantId !== scope.tenantId ||
      bot.legalEntityId !== scope.legalEntityId ||
      bot.projectId !== scope.projectId
    ) {
      return null;
    }
    return clone(bot);
  }

  async getBotByIdOrExternalId(
    scope: IsolationScope,
    idOrExternalId: string,
  ): Promise<BotEntity | null> {
    const target = idOrExternalId.trim();
    if (!target) return null;

    // 1. Exact bot_id match (highest priority)
    const direct = this.bots.get(target);
    if (
      direct &&
      direct.tenantId === scope.tenantId &&
      direct.legalEntityId === scope.legalEntityId &&
      direct.projectId === scope.projectId
    ) {
      return clone(direct);
    }

    // 2. Exact internalId match within triple scope
    for (const bot of this.bots.values()) {
      if (
        bot.tenantId === scope.tenantId &&
        bot.legalEntityId === scope.legalEntityId &&
        bot.projectId === scope.projectId &&
        bot.record.internalId === target
      ) {
        return clone(bot);
      }
    }

    // 3. Exact externalBotId match within triple scope
    for (const bot of this.bots.values()) {
      if (
        bot.tenantId === scope.tenantId &&
        bot.legalEntityId === scope.legalEntityId &&
        bot.projectId === scope.projectId &&
        bot.record.externalBotId === target
      ) {
        return clone(bot);
      }
    }

    return null;
  }

  async getBotByIdGlobal(botId: string): Promise<BotEntity | null> {
    const bot = this.bots.get(botId);
    return bot ? clone(bot) : null;
  }

  async listBotsByLegalEntity(tenantId: string, legalEntityId: string): Promise<BotEntity[]> {
    const res: BotEntity[] = [];
    for (const bot of this.bots.values()) {
      if (bot.tenantId === tenantId && bot.legalEntityId === legalEntityId) {
        res.push(clone(bot));
      }
    }
    return res;
  }

  async findBotByMailboxOrAccountGlobal(
    mailboxAddress: string,
    stalwartAccountId?: string,
  ): Promise<BotEntity | null> {
    const normalizedMailbox = mailboxAddress.trim().toLowerCase();
    const normalizedAcct = stalwartAccountId?.trim().toLowerCase();
    for (const bot of this.bots.values()) {
      if (bot.record.mailbox.toLowerCase() === normalizedMailbox) {
        return clone(bot);
      }
      if (normalizedAcct && bot.stalwartAccountId.toLowerCase() === normalizedAcct) {
        return clone(bot);
      }
    }
    return null;
  }

  async saveBot(bot: BotEntity): Promise<BotEntity> {
    const copy = clone(bot);
    const normalizedExternalBotId = normalizeExternalBotId(copy.record.externalBotId);
    if (normalizedExternalBotId) {
      copy.record.externalBotId = normalizedExternalBotId;
    } else {
      delete copy.record.externalBotId;
    }
    for (const existing of this.bots.values()) {
      if (existing.record.id === copy.record.id) continue;
      if (existing.record.internalId === copy.record.internalId) {
        throw new Error(`internal_agent_id "${copy.record.internalId}" 已存在，严禁跨实体复用`);
      }
      if (existing.record.mailbox.toLowerCase() === copy.record.mailbox.toLowerCase()) {
        throw new Error(`Bot 邮箱地址 "${copy.record.mailbox}" 已被占用，严禁复用旧邮箱`);
      }
      if (
        normalizedExternalBotId &&
        existing.record.externalBotId === normalizedExternalBotId &&
        existing.tenantId === copy.tenantId &&
        existing.legalEntityId === copy.legalEntityId &&
        existing.projectId === copy.projectId
      ) {
        throw new Error(
          `externalBotId "${normalizedExternalBotId}" 在当前三元作用域内已绑定其他 Bot，禁止重复映射`,
        );
      }
    }
    this.bots.set(copy.record.id, copy);
    return clone(copy);
  }

  /* ---- V2.1: Enterprise Profile ---- */

  async getEnterpriseProfile(tenantId: string, legalEntityId: string): Promise<EnterpriseProfile> {
    const key = `${tenantId}::${legalEntityId}`;
    const existing = this.enterpriseProfiles.get(key);
    if (existing) return clone(existing);
    const fallbackSubdomain = `bot.${legalEntityId.replace(/[^a-z0-9-]/gi, '-').toLowerCase()}.example`;
    const created: EnterpriseProfile = {
      orgName: '未命名企业',
      legalEntityName: '未命名法人主体',
      botSubdomain: fallbackSubdomain,
      officialWebsite: `https://${fallbackSubdomain}`,
      independentVerifyPhone: '000-0000-0000',
      verifyPhoneSource: '待企业管理员配置官网公开总机',
      publicStatement: '企业对外 Bot 目录简介（待管理员完善）。',
      defaultBotBoundaryNote: '仅限日常业务协同，严禁单方下单、留货或签约。',
      publicDirectoryUrl: `https://verify.${fallbackSubdomain}/enterprise-card`,
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: new Date().toISOString(),
    };
    this.enterpriseProfiles.set(key, created);
    return clone(created);
  }

  async saveEnterpriseProfile(
    tenantId: string,
    legalEntityId: string,
    profile: EnterpriseProfile,
  ): Promise<EnterpriseProfile> {
    const key = `${tenantId}::${legalEntityId}`;
    const copy = clone(profile);
    this.enterpriseProfiles.set(key, copy);
    return clone(copy);
  }

  async findEnterpriseProfileBySubdomain(botSubdomain: string): Promise<{
    tenantId: string;
    legalEntityId: string;
    profile: EnterpriseProfile;
  } | null> {
    const target = botSubdomain.trim().toLowerCase();
    for (const [key, profile] of this.enterpriseProfiles.entries()) {
      if (profile.botSubdomain.toLowerCase() === target) {
        const [tenantId, legalEntityId] = key.split('::');
        return { tenantId, legalEntityId, profile: clone(profile) };
      }
    }
    return null;
  }

  /* ---- V2.1: One-Time Bot Binding Tokens (SHA-256 only) & Atomic Approval CAS ---- */

  async commitBotApprovalAtomic(
    input: CommitBotApprovalAtomicInput,
  ): Promise<CommitBotApprovalAtomicResult> {
    const existing = this.bots.get(input.bot.record.id);
    if (
      !existing ||
      existing.tenantId !== input.scope.tenantId ||
      existing.legalEntityId !== input.scope.legalEntityId ||
      existing.projectId !== input.scope.projectId
    ) {
      return {
        ok: false,
        reason: 'not_found',
        message: '未在当前作用域内找到该 Bot',
      };
    }
    if (existing.record.status !== 'pending_approval') {
      return {
        ok: false,
        reason: 'already_processed',
        message: `该 Bot 已被其他审批人处理或状态已变更为「${existing.record.status}」，已原子拦截重复审批`,
      };
    }
    if (input.bindingToken.tokenSha256.length !== 64) {
      throw new Error('tokenSha256 必须为 64 位 SHA-256 十六进制摘要');
    }
    if (!input.bindingToken.tokenHint.includes('****')) {
      throw new Error('tokenHint 必须脱敏掩码');
    }

    const botCopy = clone(input.bot);
    const tokenCopy = clone(input.bindingToken);
    this.bots.set(botCopy.record.id, botCopy);
    this.botBindingTokens.set(tokenCopy.tokenId, tokenCopy);
    return { ok: true, bot: clone(botCopy) };
  }

  async saveBotBindingToken(token: BotBindingTokenRecord): Promise<void> {
    if (token.tokenSha256.length !== 64) {
      throw new Error('tokenSha256 必须为 64 位 SHA-256 十六进制摘要');
    }
    if (!token.tokenHint.includes('****')) {
      throw new Error('tokenHint 必须脱敏掩码');
    }
    this.botBindingTokens.set(token.tokenId, clone(token));
  }

  async listBotBindingTokens(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotBindingTokenRecord[]> {
    const res: BotBindingTokenRecord[] = [];
    for (const tok of this.botBindingTokens.values()) {
      if (
        tok.botId === botId &&
        tok.tenantId === scope.tenantId &&
        tok.legalEntityId === scope.legalEntityId &&
        tok.projectId === scope.projectId
      ) {
        res.push(clone(tok));
      }
    }
    return res;
  }

  async revokeBotBindingTokens(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number> {
    let count = 0;
    for (const tok of this.botBindingTokens.values()) {
      if (
        tok.botId === botId &&
        tok.tenantId === scope.tenantId &&
        tok.legalEntityId === scope.legalEntityId &&
        tok.projectId === scope.projectId &&
        !tok.revokedAt
      ) {
        tok.revokedAt = revokedAtIso;
        count += 1;
      }
    }
    return count;
  }

  /* ---- V2.9: Per-Bot Least-Privilege MCP/Gateway Credentials (SHA-256 only) ---- */

  async issueBotGatewayCredentialAtomic(
    credential: BotGatewayCredentialRecord,
    options?: { revokeExisting?: boolean; revokedAtIso?: string },
  ): Promise<IssueBotGatewayCredentialAtomicResult> {
    if (credential.tokenSha256.length !== 64) {
      throw new Error('tokenSha256 必须为 64 位 SHA-256 十六进制摘要');
    }
    if (!credential.tokenHint.includes('****')) {
      throw new Error('tokenHint 必须脱敏掩码');
    }
    const liveBot = this.bots.get(credential.botId);
    if (
      !liveBot ||
      liveBot.tenantId !== credential.tenantId ||
      liveBot.legalEntityId !== credential.legalEntityId ||
      liveBot.projectId !== credential.projectId
    ) {
      return {
        ok: false,
        reason: 'not_found',
        message: '未找到该 Bot',
      };
    }
    if (liveBot.record.status !== 'active') {
      return {
        ok: false,
        reason: 'bot_not_active',
        currentStatus: liveBot.record.status,
        message: `仅运行中（active）的 Bot 可签发/轮换 MCP 网关凭据，当前状态为「${liveBot.record.status}」`,
      };
    }

    const revokeExisting = options?.revokeExisting !== false;
    const revokedAtIso = options?.revokedAtIso ?? credential.issuedAt;
    let revokedCount = 0;
    if (revokeExisting) {
      for (const existing of this.botGatewayCredentials.values()) {
        if (
          existing.credentialId !== credential.credentialId &&
          existing.botId === credential.botId &&
          existing.tenantId === credential.tenantId &&
          existing.legalEntityId === credential.legalEntityId &&
          existing.projectId === credential.projectId &&
          !existing.revokedAt
        ) {
          existing.revokedAt = revokedAtIso;
          revokedCount += 1;
        }
      }
    }
    const copy: BotGatewayCredentialRecord = {
      ...clone(credential),
      fencingEpoch: liveBot.fencingEpoch,
    };
    this.botGatewayCredentials.set(copy.credentialId, copy);
    return { ok: true, credential: clone(copy), revokedCount };
  }

  async findBotGatewayCredentialBySha256(
    tokenSha256: string,
  ): Promise<BotGatewayCredentialRecord | null> {
    if (!tokenSha256 || tokenSha256.length !== 64) return null;
    for (const cred of this.botGatewayCredentials.values()) {
      if (cred.tokenSha256 === tokenSha256) {
        return clone(cred);
      }
    }
    return null;
  }

  async listBotGatewayCredentials(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotGatewayCredentialRecord[]> {
    const res: BotGatewayCredentialRecord[] = [];
    for (const cred of this.botGatewayCredentials.values()) {
      if (
        cred.botId === botId &&
        cred.tenantId === scope.tenantId &&
        cred.legalEntityId === scope.legalEntityId &&
        cred.projectId === scope.projectId
      ) {
        res.push(clone(cred));
      }
    }
    res.sort((a, b) => b.issuedAt.localeCompare(a.issuedAt));
    return res;
  }

  async revokeBotGatewayCredentials(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number> {
    let count = 0;
    for (const cred of this.botGatewayCredentials.values()) {
      if (
        cred.botId === botId &&
        cred.tenantId === scope.tenantId &&
        cred.legalEntityId === scope.legalEntityId &&
        cred.projectId === scope.projectId &&
        !cred.revokedAt
      ) {
        cred.revokedAt = revokedAtIso;
        count += 1;
      }
    }
    return count;
  }

  async touchBotGatewayCredentialLastUsed(
    credentialId: string,
    usedAtIso: string,
  ): Promise<void> {
    const existing = this.botGatewayCredentials.get(credentialId);
    if (existing) {
      existing.lastUsedAt = usedAtIso;
    }
  }

  /* ---- V2.1: Mail Templates (triple-isolated) ---- */

  async listMailTemplates(scope: IsolationScope): Promise<MailTemplate[]> {
    const res: MailTemplate[] = [];
    for (const entry of this.mailTemplates.values()) {
      if (scopeEquals(entry.scope, scope)) {
        res.push(clone(entry.template));
      }
    }
    return res;
  }

  async getMailTemplate(
    scope: IsolationScope,
    templateId: string,
  ): Promise<MailTemplate | null> {
    const entry = this.mailTemplates.get(templateId);
    if (!entry || !scopeEquals(entry.scope, scope)) return null;
    return clone(entry.template);
  }

  async saveMailTemplate(
    scope: IsolationScope,
    template: MailTemplate,
  ): Promise<MailTemplate> {
    const existing = this.mailTemplates.get(template.id);
    if (existing && !scopeEquals(existing.scope, scope)) {
      throw new Error('无权跨租户或跨项目覆盖邮件模板');
    }
    const copy = clone(template);
    this.mailTemplates.set(copy.id, { scope: clone(scope), template: copy });
    return clone(copy);
  }

  async deleteMailTemplate(scope: IsolationScope, templateId: string): Promise<boolean> {
    const existing = this.mailTemplates.get(templateId);
    if (!existing || !scopeEquals(existing.scope, scope)) {
      return false;
    }
    this.mailTemplates.delete(templateId);
    return true;
  }

  /* ---- V2.2: Standard X.509 / SSL Bot Certificates ---- */

  async saveBotCertificate(cert: BotCertificateStoredRecord): Promise<BotCertificateStoredRecord> {
    const copy = clone(cert);
    // P0-2: Guard against cross-scope certId collision (consistent with PgBffStore WHERE + RETURNING)
    const collision = this.botCertificates.get(copy.certId);
    if (
      collision &&
      (collision.tenantId !== copy.tenantId ||
        collision.legalEntityId !== copy.legalEntityId ||
        collision.projectId !== copy.projectId)
    ) {
      throw new Error('无权跨租户、跨法人或跨项目覆盖该 Bot 加密证书');
    }
    if (copy.status === 'active') {
      const nowIso = new Date().toISOString();
      for (const existing of this.botCertificates.values()) {
        if (
          existing.certId !== copy.certId &&
          existing.botId === copy.botId &&
          existing.tenantId === copy.tenantId &&
          existing.legalEntityId === copy.legalEntityId &&
          existing.projectId === copy.projectId &&
          existing.status === 'active'
        ) {
          existing.status = 'revoked';
          existing.revokedAt = nowIso;
        }
      }
    }
    this.botCertificates.set(copy.certId, copy);
    return clone(copy);
  }

  async getActiveBotCertificate(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotCertificateStoredRecord | null> {
    for (const cert of this.botCertificates.values()) {
      if (
        cert.botId === botId &&
        cert.tenantId === scope.tenantId &&
        cert.legalEntityId === scope.legalEntityId &&
        cert.projectId === scope.projectId &&
        cert.status === 'active'
      ) {
        return clone(cert);
      }
    }
    return null;
  }

  async getLatestBotCertificate(
    scope: IsolationScope,
    botId: string,
  ): Promise<BotCertificateStoredRecord | null> {
    let latest: BotCertificateStoredRecord | null = null;
    for (const cert of this.botCertificates.values()) {
      if (
        cert.botId === botId &&
        cert.tenantId === scope.tenantId &&
        cert.legalEntityId === scope.legalEntityId &&
        cert.projectId === scope.projectId
      ) {
        if (!latest || cert.notBefore >= latest.notBefore) {
          latest = cert;
        }
      }
    }
    return latest ? clone(latest) : null;
  }

  async revokeBotCertificates(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<number> {
    let count = 0;
    for (const cert of this.botCertificates.values()) {
      if (
        cert.botId === botId &&
        cert.tenantId === scope.tenantId &&
        cert.legalEntityId === scope.legalEntityId &&
        cert.projectId === scope.projectId &&
        cert.status === 'active'
      ) {
        cert.status = 'revoked';
        cert.revokedAt = revokedAtIso;
        count += 1;
      }
    }
    return count;
  }

  async beginBotRevocationAtomic(
    scope: IsolationScope,
    botId: string,
    revokedAtIso: string,
  ): Promise<BeginBotRevocationAtomicResult | null> {
    const found = this.bots.get(botId);
    if (
      !found ||
      found.tenantId !== scope.tenantId ||
      found.legalEntityId !== scope.legalEntityId ||
      found.projectId !== scope.projectId
    ) {
      return null;
    }

    // Synchronous single-turn atomic revocation lock (no await between state transitions)
    found.fencingEpoch += 1;
    found.record.status = 'revoking';
    found.record.revokedAt = found.record.revokedAt ?? revokedAtIso;
    found.record.torchlingBinding = {
      ...(found.record.torchlingBinding ?? {}),
      status: 'revoked',
      revokedAt: revokedAtIso,
    };

    let revokedBindingTokenCount = 0;
    for (const token of this.botBindingTokens.values()) {
      if (
        token.botId === botId &&
        token.tenantId === scope.tenantId &&
        token.legalEntityId === scope.legalEntityId &&
        token.projectId === scope.projectId &&
        !token.revokedAt
      ) {
        token.revokedAt = revokedAtIso;
        revokedBindingTokenCount += 1;
      }
    }

    let revokedGatewayCredentialCount = 0;
    for (const cred of this.botGatewayCredentials.values()) {
      if (
        cred.botId === botId &&
        cred.tenantId === scope.tenantId &&
        cred.legalEntityId === scope.legalEntityId &&
        cred.projectId === scope.projectId &&
        !cred.revokedAt
      ) {
        cred.revokedAt = revokedAtIso;
        revokedGatewayCredentialCount += 1;
      }
    }
    if (found.record.mcpGatewayCredential) {
      found.record.mcpGatewayCredential = {
        ...found.record.mcpGatewayCredential,
        status: 'revoked',
        revokedAt: revokedAtIso,
      };
    }

    let revokedCertCount = 0;
    for (const cert of this.botCertificates.values()) {
      if (
        cert.botId === botId &&
        cert.tenantId === scope.tenantId &&
        cert.legalEntityId === scope.legalEntityId &&
        cert.projectId === scope.projectId &&
        cert.status === 'active'
      ) {
        cert.status = 'revoked';
        cert.revokedAt = revokedAtIso;
        revokedCertCount += 1;
      }
    }
    if (found.record.certificate) {
      found.record.certificate = {
        ...found.record.certificate,
        status: 'revoked',
        revokedAt: revokedAtIso,
      };
    }

    const prefix = `${makeTripleScopeKey(scope)}::`;
    let clearedDelegations = 0;
    for (const [key, entry] of this.calendarDelegations.entries()) {
      if (key.startsWith(prefix) && entry.delegateBotId === botId) {
        this.calendarDelegations.set(key, { delegateBotId: null, updatedAt: revokedAtIso });
        clearedDelegations += 1;
      }
    }

    return {
      bot: clone(found),
      nextFencingEpoch: found.fencingEpoch,
      revokedBindingTokenCount,
      revokedGatewayCredentialCount,
      revokedCertCount,
      clearedDelegations,
    };
  }

  /* ---- V2.2: Human-Leading-Multi-Bot Calendar Delegations ---- */

  async getCalendarDelegation(
    scope: IsolationScope,
    principalId: string,
  ): Promise<{ delegateBotId: string | null; updatedAt: string }> {
    const key = `${makeTripleScopeKey(scope)}::${principalId}`;
    const found = this.calendarDelegations.get(key);
    return found
      ? clone(found)
      : { delegateBotId: null, updatedAt: new Date().toISOString() };
  }

  async setCalendarDelegation(
    scope: IsolationScope,
    principalId: string,
    delegateBotId: string | null,
  ): Promise<{ delegateBotId: string | null; updatedAt: string }> {
    const key = `${makeTripleScopeKey(scope)}::${principalId}`;
    const entry = { delegateBotId, updatedAt: new Date().toISOString() };
    this.calendarDelegations.set(key, entry);
    return clone(entry);
  }

  async clearCalendarDelegationsForBot(scope: IsolationScope, botId: string): Promise<number> {
    const prefix = `${makeTripleScopeKey(scope)}::`;
    let count = 0;
    const nowIso = new Date().toISOString();
    for (const [key, entry] of this.calendarDelegations.entries()) {
      if (key.startsWith(prefix) && entry.delegateBotId === botId) {
        this.calendarDelegations.set(key, { delegateBotId: null, updatedAt: nowIso });
        count += 1;
      }
    }
    return count;
  }

  async saveHandoverBundle(
    scope: IsolationScope,
    bundle: SignedOfflineHandoverBundle,
  ): Promise<void> {
    this.handoverBundles.set(bundle.metadata.packageId, {
      scope: clone(scope),
      bundle: clone(bundle),
    });
  }

  async getHandoverBundle(
    scope: IsolationScope,
    packageId: string,
  ): Promise<SignedOfflineHandoverBundle | null> {
    const found = this.handoverBundles.get(packageId);
    if (!found || !scopeEquals(found.scope, scope)) {
      return null;
    }
    return clone(found.bundle);
  }

  /* ---- V2.3: Inbound Webhook Idempotency, Recipient Routing & Thread-Merging Ingestion ---- */

  async claimInboundWebhookEvent(
    input: ClaimInboundWebhookInput,
  ): Promise<ClaimInboundWebhookResult> {
    const bySvix = this.inboundWebhookEvents.get(input.svixId);
    if (bySvix && bySvix.status === 'ingested') {
      return { state: 'duplicate', existing: clone(bySvix) };
    }

    if (input.providerEmailId) {
      for (const rec of this.inboundWebhookEvents.values()) {
        if (
          rec.provider === input.provider &&
          rec.providerEmailId === input.providerEmailId &&
          rec.status === 'ingested'
        ) {
          return { state: 'duplicate', existing: clone(rec) };
        }
      }
    }

    const record: InboundWebhookEventRecord = {
      svixId: input.svixId,
      provider: input.provider,
      eventType: input.eventType,
      providerEmailId: input.providerEmailId,
      status: 'processing',
      receivedAt: new Date().toISOString(),
    };
    this.inboundWebhookEvents.set(input.svixId, record);
    return { state: 'claimed' };
  }

  async finalizeInboundWebhookEvent(input: FinalizeInboundWebhookInput): Promise<void> {
    const existing = this.inboundWebhookEvents.get(input.svixId);
    if (!existing) {
      this.inboundWebhookEvents.set(input.svixId, {
        svixId: input.svixId,
        provider: 'resend',
        eventType: 'email.received',
        rfcMessageId: input.rfcMessageId,
        recipientMailbox: input.recipientMailbox,
        matchedThreadId: input.matchedThreadId,
        matchedMessageId: input.matchedMessageId,
        status: input.status,
        detail: input.detail,
        receivedAt: new Date().toISOString(),
      });
      return;
    }
    existing.status = input.status;
    if (input.rfcMessageId !== undefined) existing.rfcMessageId = input.rfcMessageId;
    if (input.recipientMailbox !== undefined) existing.recipientMailbox = input.recipientMailbox;
    if (input.matchedThreadId !== undefined) existing.matchedThreadId = input.matchedThreadId;
    if (input.matchedMessageId !== undefined) existing.matchedMessageId = input.matchedMessageId;
    existing.detail = input.detail;
  }

  async resolveInboundRecipients(candidateEmails: string[]): Promise<ResolvedInboundRecipient[]> {
    const normalizedCandidates: string[] = [];
    const seenCandidates = new Set<string>();
    for (const raw of candidateEmails) {
      const lower = raw.trim().toLowerCase();
      if (lower && !seenCandidates.has(lower)) {
        seenCandidates.add(lower);
        normalizedCandidates.push(lower);
      }
    }
    if (normalizedCandidates.length === 0) return [];

    const matched: ResolvedInboundRecipient[] = [];
    for (const email of normalizedCandidates) {
      // 1. Bot mailbox match (including deactivated/revoked bots -> delivered safely to tenant inbox for human)
      let matchedBot: BotEntity | null = null;
      for (const bot of this.bots.values()) {
        if (bot.record.mailbox.trim().toLowerCase() === email) {
          matchedBot = bot;
          break;
        }
      }
      if (matchedBot) {
        matched.push({
          kind: 'bot',
          scope: {
            tenantId: matchedBot.tenantId,
            legalEntityId: matchedBot.legalEntityId,
            projectId: matchedBot.projectId,
          },
          recipientMailbox: matchedBot.record.mailbox.trim().toLowerCase(),
          mailboxId: `mbx_${matchedBot.record.id}`,
          bot: clone(matchedBot),
          botDisabledOrRevoked: matchedBot.record.status !== 'active',
        });
        continue;
      }

      // 2. Enterprise human mailbox match via principals (mailboxAddress first, then corp_email; prefer non-ops_admin)
      const matchingPrincipals: PrincipalRecord[] = [];
      for (const p of this.principals.values()) {
        if (
          p.mailboxAddress.trim().toLowerCase() === email ||
          (p.corp_email && p.corp_email.trim().toLowerCase() === email)
        ) {
          matchingPrincipals.push(p);
        }
      }
      if (matchingPrincipals.length > 0) {
        matchingPrincipals.sort((a, b) => {
          const aExact = a.mailboxAddress.trim().toLowerCase() === email ? 0 : 1;
          const bExact = b.mailboxAddress.trim().toLowerCase() === email ? 0 : 1;
          if (aExact !== bExact) return aExact - bExact;
          const aAdmin = a.primaryRole === 'ops_admin' ? 1 : 0;
          const bAdmin = b.primaryRole === 'ops_admin' ? 1 : 0;
          return aAdmin - bAdmin;
        });
        const principal = matchingPrincipals[0];
        matched.push({
          kind: 'human',
          scope: {
            tenantId: principal.tenant_id,
            legalEntityId: principal.legal_entity_id,
            projectId: principal.project_id,
          },
          recipientMailbox: email,
          mailboxId: principal.mailboxId,
          principalId: principal.principal_id,
        });
      }
    }

    return matched;
  }

  async ingestInboundEmail(input: IngestInboundEmailInput): Promise<IngestInboundEmailResult> {
    const scopeKey = makeTripleScopeKey(input.scope);
    const normRefIds = input.referencedMessageIds
      .map(normalizeRfcIdForLookup)
      .filter(Boolean);

    let matchedThread: MailThread | null = null;
    let matchStrategy: IngestInboundEmailResult['matchStrategy'] = 'new_thread';

    // Priority 1: Match by normalized In-Reply-To / References Message-ID within triple isolation scope
    for (const refId of normRefIds) {
      const indexedThreadId = this.inboundMessageIdToThread.get(`${scopeKey}::${refId}`);
      if (indexedThreadId) {
        const entry = this.threads.get(indexedThreadId);
        if (entry && scopeEquals(entry.scope, input.scope)) {
          matchedThread = entry.thread;
          matchStrategy = 'rfc_message_id';
          break;
        }
      }

      // Also check outbound sent messages recorded in outbox within exact triple scope
      for (const outbox of this.outboxByActionId.values()) {
        if (
          outbox.tenantId === input.scope.tenantId &&
          outbox.legalEntityId === input.scope.legalEntityId &&
          outbox.projectId === input.scope.projectId &&
          outbox.action.threadId &&
          normalizeRfcIdForLookup(outbox.rfc822MessageId) === refId
        ) {
          const entry = this.threads.get(outbox.action.threadId);
          if (entry && scopeEquals(entry.scope, input.scope)) {
            matchedThread = entry.thread;
            matchStrategy = 'rfc_message_id';
            break;
          }
        }
      }
      if (matchedThread) break;
    }

    // Priority 2: Fallback by normalized subject + same external sender + same recipient mailbox in scope
    if (!matchedThread) {
      const scopedThreads = await this.listMailThreads(input.scope);
      for (const candidate of scopedThreads) {
        if (doesThreadMatchSubjectAndSender(candidate, input)) {
          matchedThread = candidate;
          matchStrategy = 'subject_sender';
          break;
        }
      }
    }

    const message = buildInboundMailMessage(input);
    const mergedIntoExistingThread = Boolean(matchedThread);
    const finalThread = matchedThread
      ? applyInboundMessageToExistingThread(matchedThread, message, input)
      : createNewInboundThread(message, input);

    this.threads.set(finalThread.id, {
      scope: clone(input.scope),
      thread: clone(finalThread),
    });
    this.threadOrder.set(finalThread.id, ++this.threadOrderSeq);

    if (input.rfcMessageId) {
      const normOwn = normalizeRfcIdForLookup(input.rfcMessageId);
      if (normOwn) {
        this.inboundMessageIdToThread.set(`${scopeKey}::${normOwn}`, finalThread.id);
      }
    }

    return {
      thread: clone(finalThread),
      message: clone(message),
      mergedIntoExistingThread,
      matchStrategy,
    };
  }

  async findResendInboundEmailIdsByMessages(
    scope: IsolationScope,
    candidates: ReadonlyArray<{ messageId: string; threadId?: string }>,
  ): Promise<Map<string, string>> {
    const result = new Map<string, string>();
    const requestedIds = new Set(
      candidates.map((c) => c.messageId.trim()).filter((id) => id.length > 0),
    );
    if (requestedIds.size === 0) return result;

    // Strictly verify message membership inside caller's triple isolation scope
    const scopedMessageToThread = new Map<string, string>();
    for (const entry of this.threads.values()) {
      if (!scopeEquals(entry.scope, scope)) continue;
      for (const msg of entry.thread.messages) {
        if (requestedIds.has(msg.id)) {
          scopedMessageToThread.set(msg.id, entry.thread.id);
        }
      }
    }
    if (scopedMessageToThread.size === 0) return result;

    // Priority 1: inbound_webhook_events matched by messageId (+ optional threadId)
    for (const ev of this.inboundWebhookEvents.values()) {
      if (
        ev.provider !== 'resend' ||
        ev.status !== 'ingested' ||
        !ev.providerEmailId ||
        !ev.matchedMessageId
      ) {
        continue;
      }
      const expectedThreadId = scopedMessageToThread.get(ev.matchedMessageId);
      if (!expectedThreadId) continue;
      if (ev.matchedThreadId && ev.matchedThreadId !== expectedThreadId) continue;
      if (!result.has(ev.matchedMessageId)) {
        result.set(ev.matchedMessageId, ev.providerEmailId.trim());
      }
    }

    // Priority 2: Multi-scope fanout fallback via strictly triple-scoped audit_event_chain
    if (result.size < scopedMessageToThread.size) {
      for (let i = this.auditEvents.length - 1; i >= 0; i -= 1) {
        const ev = this.auditEvents[i];
        if (
          !ev ||
          ev.tenantId !== scope.tenantId ||
          ev.legalEntityId !== scope.legalEntityId ||
          ev.projectId !== scope.projectId ||
          ev.eventType !== 'mail.inbound.webhook_ingested'
        ) {
          continue;
        }
        const provider = ev.payload.provider;
        const msgId = typeof ev.payload.messageId === 'string' ? ev.payload.messageId.trim() : '';
        const emailId =
          typeof ev.payload.providerEmailId === 'string' ? ev.payload.providerEmailId.trim() : '';
        if (provider !== 'resend' || !msgId || !emailId) continue;
        if (!scopedMessageToThread.has(msgId) || result.has(msgId)) continue;
        result.set(msgId, emailId);
      }
    }

    return result;
  }

  async backfillAttachmentMetadata(
    scope: IsolationScope,
    params: {
      threadId: string;
      messageId: string;
      attachmentId: string;
      patch: {
        sizeBytes?: number;
        sizeLabel?: string;
        sha256?: string;
        sha256Verified?: boolean;
        source?: 'resend';
        resendEmailId?: string;
      };
    },
  ): Promise<boolean> {
    const entry = this.threads.get(params.threadId);
    if (!entry || !scopeEquals(entry.scope, scope)) {
      return false;
    }
    const targetMsg = entry.thread.messages.find((m) => m.id === params.messageId);
    if (!targetMsg) return false;
    const targetAtt = targetMsg.attachments.find((a) => a.id === params.attachmentId);
    if (!targetAtt) return false;

    // [V2.24 P1-1] Immutability guard: once content SHA-256 is verified (`sha256Verified === true`),
    // strictly refuse overwriting `sha256`, `sizeBytes`, `sizeLabel`, or downgrading `sha256Verified` to `false`.
    const alreadyVerified = targetAtt.sha256Verified === true;
    if (alreadyVerified) {
      const incomingSha =
        typeof params.patch.sha256 === 'string' ? params.patch.sha256.trim().toLowerCase() : '';
      const existingSha =
        typeof targetAtt.sha256 === 'string' ? targetAtt.sha256.trim().toLowerCase() : '';
      if (
        params.patch.sha256Verified === false ||
        (incomingSha.length > 0 && existingSha.length > 0 && incomingSha !== existingSha) ||
        (typeof params.patch.sizeBytes === 'number' &&
          typeof targetAtt.sizeBytes === 'number' &&
          params.patch.sizeBytes !== targetAtt.sizeBytes)
      ) {
        return false;
      }
      let filledMissingRef = false;
      if (params.patch.source && !targetAtt.source) {
        targetAtt.source = params.patch.source;
        filledMissingRef = true;
      }
      if (
        typeof params.patch.resendEmailId === 'string' &&
        params.patch.resendEmailId.trim() &&
        !targetAtt.resendEmailId
      ) {
        targetAtt.resendEmailId = params.patch.resendEmailId.trim();
        filledMissingRef = true;
      }
      return filledMissingRef;
    }

    if (typeof params.patch.sizeBytes === 'number') targetAtt.sizeBytes = params.patch.sizeBytes;
    if (typeof params.patch.sizeLabel === 'string' && params.patch.sizeLabel.trim()) {
      targetAtt.sizeLabel = params.patch.sizeLabel.trim();
    }
    if (typeof params.patch.sha256 === 'string' && params.patch.sha256.trim()) {
      targetAtt.sha256 = params.patch.sha256.trim().toLowerCase();
    }
    if (typeof params.patch.sha256Verified === 'boolean') {
      targetAtt.sha256Verified = params.patch.sha256Verified;
    }
    if (params.patch.source) {
      targetAtt.source = params.patch.source;
    }
    if (typeof params.patch.resendEmailId === 'string' && params.patch.resendEmailId.trim()) {
      targetAtt.resendEmailId = params.patch.resendEmailId.trim();
    }
    return true;
  }

  async appendAuditEvent(input: {
    scope: IsolationScope;
    actorPrincipalId: string;
    eventType: string;
    resourceType: string;
    resourceId: string;
    payload: Record<string, unknown>;
  }): Promise<AuditEventRecord> {
    const scopeKey = makeTripleScopeKey(input.scope);
    const seqId = this.auditEvents.length + 1;
    const createdAt = new Date().toISOString();
    const prevHash =
      this.lastAuditHashByScope.get(scopeKey) ?? 'GENESIS_00000000000000000000000000000000';
    const eventHash = crypto
      .createHash('sha256')
      .update(
        JSON.stringify({
          seqId,
          scope: input.scope,
          actorPrincipalId: input.actorPrincipalId,
          eventType: input.eventType,
          resourceType: input.resourceType,
          resourceId: input.resourceId,
          payload: input.payload,
          prevHash,
          createdAt,
        }),
      )
      .digest('hex');

    const record: AuditEventRecord = {
      seqId,
      tenantId: input.scope.tenantId,
      legalEntityId: input.scope.legalEntityId,
      projectId: input.scope.projectId,
      actorPrincipalId: input.actorPrincipalId,
      eventType: input.eventType,
      resourceType: input.resourceType,
      resourceId: input.resourceId,
      payload: clone(input.payload),
      prevHash,
      eventHash,
      createdAt,
    };
    this.auditEvents.push(record);
    this.lastAuditHashByScope.set(scopeKey, eventHash);
    return clone(record);
  }

  async listAuditEvents(scope: IsolationScope): Promise<AuditEventRecord[]> {
    return this.auditEvents
      .filter(
        (e) =>
          e.tenantId === scope.tenantId &&
          e.legalEntityId === scope.legalEntityId &&
          e.projectId === scope.projectId,
      )
      .map((e) => clone(e));
  }

  /* ---- V2.5: Organization Lifecycle Outbox Idempotency Keys ---- */

  async getInternalIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<InternalIdempotencyRecord | null> {
    const key = `${makeTripleScopeKey(scope)}::${idempotencyKey}`;
    const existing = this.internalIdempotencyKeys.get(key);
    return existing ? clone(existing) : null;
  }

  async saveInternalIdempotencyKey(
    record: Omit<InternalIdempotencyRecord, 'createdAt'>,
  ): Promise<{ inserted: boolean; record: InternalIdempotencyRecord }> {
    const scope: IsolationScope = {
      tenantId: record.tenantId,
      legalEntityId: record.legalEntityId,
      projectId: record.projectId,
    };
    const key = `${makeTripleScopeKey(scope)}::${record.idempotencyKey}`;
    const existing = this.internalIdempotencyKeys.get(key);
    if (existing) {
      return { inserted: false, record: clone(existing) };
    }
    const created: InternalIdempotencyRecord = {
      ...clone(record),
      createdAt: new Date().toISOString(),
    };
    this.internalIdempotencyKeys.set(key, created);
    return { inserted: true, record: clone(created) };
  }

  async claimInternalIdempotencyKey(
    record: Omit<InternalIdempotencyRecord, 'createdAt' | 'statusCode' | 'responseJson'>,
  ): Promise<{ claimed: true } | { claimed: false; existing: InternalIdempotencyRecord }> {
    const scope: IsolationScope = {
      tenantId: record.tenantId,
      legalEntityId: record.legalEntityId,
      projectId: record.projectId,
    };
    const key = `${makeTripleScopeKey(scope)}::${record.idempotencyKey}`;
    const existing = this.internalIdempotencyKeys.get(key);
    if (existing) {
      return { claimed: false, existing: clone(existing) };
    }
    this.internalIdempotencyKeys.set(key, {
      ...clone(record),
      statusCode: 0,
      responseJson: {},
      createdAt: new Date().toISOString(),
    });
    return { claimed: true };
  }

  async completeInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
    statusCode: number;
    responseJson: unknown;
  }): Promise<void> {
    const key = `${makeTripleScopeKey(params.scope)}::${params.idempotencyKey}`;
    const existing = this.internalIdempotencyKeys.get(key);
    if (
      existing &&
      existing.statusCode === 0 &&
      existing.routeKey === params.routeKey &&
      existing.requestHash === params.requestHash
    ) {
      existing.statusCode = params.statusCode;
      existing.responseJson = clone(params.responseJson);
    }
  }

  async releaseInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
  }): Promise<void> {
    const key = `${makeTripleScopeKey(params.scope)}::${params.idempotencyKey}`;
    const existing = this.internalIdempotencyKeys.get(key);
    if (
      existing &&
      existing.statusCode === 0 &&
      existing.routeKey === params.routeKey &&
      existing.requestHash === params.requestHash
    ) {
      this.internalIdempotencyKeys.delete(key);
    }
  }

  async takeoverStaleInternalIdempotencyKey(params: {
    scope: IsolationScope;
    idempotencyKey: string;
    routeKey: string;
    requestHash: string;
    staleAfterMs: number;
    nowMs?: number;
  }): Promise<boolean> {
    const key = `${makeTripleScopeKey(params.scope)}::${params.idempotencyKey}`;
    const existing = this.internalIdempotencyKeys.get(key);
    if (!existing || existing.statusCode !== 0) {
      return false;
    }
    const now = params.nowMs ?? Date.now();
    const createdMs = Date.parse(existing.createdAt);
    if (!Number.isFinite(createdMs) || now - createdMs < params.staleAfterMs) {
      return false;
    }
    existing.routeKey = params.routeKey;
    existing.requestHash = params.requestHash;
    existing.createdAt = new Date(now).toISOString();
    existing.responseJson = {};
    return true;
  }

  /* ---- V2.16: Batch RFC 5545/6047 Calendar Invitations & Monotonic PARTSTAT RSVP ---- */

  async createCalendarInvitationTransactional(
    invitation: CalendarInvitationEntity,
  ): Promise<CreateCalendarInvitationResult> {
    let latestSequence: number | undefined;
    for (const existing of this.calendarInvitations.values()) {
      if (
        existing.tenantId === invitation.tenantId &&
        existing.legalEntityId === invitation.legalEntityId &&
        existing.projectId === invitation.projectId &&
        existing.icalUid === invitation.icalUid &&
        existing.status !== 'failed'
      ) {
        if (
          existing.sequence === invitation.sequence &&
          existing.method === invitation.method
        ) {
          return {
            ok: false,
            reason: 'duplicate_version',
            latestSequence: existing.sequence,
            message: `日程 UID「${invitation.icalUid}」的 SEQUENCE=${invitation.sequence} (${invitation.method}) 已存在，拒绝重复版本覆盖`,
          };
        }
        if (latestSequence === undefined || existing.sequence > latestSequence) {
          latestSequence = existing.sequence;
        }
      }
    }

    if (latestSequence !== undefined && invitation.sequence <= latestSequence) {
      return {
        ok: false,
        reason: 'sequence_conflict',
        latestSequence,
        message: `日程 UID「${invitation.icalUid}」最新版本号为 SEQUENCE=${latestSequence}，新邀约必须严格大于当前版本（期望 >= ${latestSequence + 1}）`,
      };
    }

    const normalized: CalendarInvitationEntity = clone({
      ...invitation,
      organizerEmail: invitation.organizerEmail.trim().toLowerCase(),
      attendees: invitation.attendees.map((att) => ({
        ...att,
        attendeeEmail: att.attendeeEmail.trim().toLowerCase(),
      })),
    });
    this.calendarInvitations.set(normalized.invitationId, normalized);
    return { ok: true, invitation: clone(normalized) };
  }

  async updateCalendarInvitationDeliveryResult(
    scope: IsolationScope,
    invitationId: string,
    params: {
      status: CalendarInvitationStatus;
      attendees: Array<{
        attendeeEmail: string;
        deliveryStatus: CalendarInvitationDeliveryStatus;
        deliveryError?: string | null;
        rfcMessageId?: string | null;
      }>;
    },
  ): Promise<CalendarInvitationEntity | null> {
    const existing = this.calendarInvitations.get(invitationId);
    if (
      !existing ||
      existing.tenantId !== scope.tenantId ||
      existing.legalEntityId !== scope.legalEntityId ||
      existing.projectId !== scope.projectId
    ) {
      return null;
    }

    const nowIso = new Date().toISOString();
    const byEmail = new Map(
      params.attendees.map((a) => [a.attendeeEmail.trim().toLowerCase(), a]),
    );
    existing.status = params.status;
    existing.updatedAt = nowIso;
    existing.attendees = existing.attendees.map((att) => {
      const update = byEmail.get(att.attendeeEmail.toLowerCase());
      if (!update) return att;
      return {
        ...att,
        deliveryStatus: update.deliveryStatus,
        deliveryError: update.deliveryError ?? null,
        rfcMessageId: update.rfcMessageId ?? att.rfcMessageId ?? null,
        updatedAt: nowIso,
      };
    });
    return clone(existing);
  }

  async getCalendarInvitationById(
    scope: IsolationScope,
    invitationId: string,
  ): Promise<CalendarInvitationEntity | null> {
    const existing = this.calendarInvitations.get(invitationId);
    if (
      !existing ||
      existing.tenantId !== scope.tenantId ||
      existing.legalEntityId !== scope.legalEntityId ||
      existing.projectId !== scope.projectId
    ) {
      return null;
    }
    return clone(existing);
  }

  async findCalendarInvitationByIdempotencyKey(
    scope: IsolationScope,
    idempotencyKey: string,
  ): Promise<CalendarInvitationEntity | null> {
    let best: CalendarInvitationEntity | null = null;
    for (const inv of this.calendarInvitations.values()) {
      if (
        inv.tenantId === scope.tenantId &&
        inv.legalEntityId === scope.legalEntityId &&
        inv.projectId === scope.projectId &&
        inv.idempotencyKey === idempotencyKey
      ) {
        if (!best || inv.updatedAt > best.updatedAt) {
          best = inv;
        }
      }
    }
    return best ? clone(best) : null;
  }

  async getLatestCalendarInvitationByUidInScope(
    scope: IsolationScope,
    icalUid: string,
  ): Promise<CalendarInvitationEntity | null> {
    let best: CalendarInvitationEntity | null = null;
    for (const inv of this.calendarInvitations.values()) {
      if (
        inv.tenantId === scope.tenantId &&
        inv.legalEntityId === scope.legalEntityId &&
        inv.projectId === scope.projectId &&
        inv.icalUid === icalUid &&
        inv.status !== 'failed'
      ) {
        if (
          !best ||
          inv.sequence > best.sequence ||
          (inv.sequence === best.sequence && inv.updatedAt > best.updatedAt)
        ) {
          best = inv;
        }
      }
    }
    return best ? clone(best) : null;
  }

  async findLatestActiveCalendarInvitationByUidInLegalEntity(
    tenantId: string,
    legalEntityId: string,
    organizerEmail: string,
    icalUid: string,
  ): Promise<CalendarInvitationEntity | null> {
    const normalizedOrganizer = organizerEmail.trim().toLowerCase();
    if (!normalizedOrganizer) return null;
    let best: CalendarInvitationEntity | null = null;
    for (const inv of this.calendarInvitations.values()) {
      if (
        inv.tenantId === tenantId &&
        inv.legalEntityId === legalEntityId &&
        inv.organizerEmail.toLowerCase() === normalizedOrganizer &&
        inv.icalUid === icalUid &&
        (inv.status === 'sent' || inv.status === 'partial_failed' || inv.status === 'cancelled')
      ) {
        if (
          !best ||
          inv.sequence > best.sequence ||
          (inv.sequence === best.sequence && inv.updatedAt > best.updatedAt)
        ) {
          best = inv;
        }
      }
    }
    return best ? clone(best) : null;
  }

  async applyCalendarInvitationReplyPartstat(
    input: ApplyCalendarInvitationReplyInput,
  ): Promise<ApplyCalendarInvitationReplyResult> {
    const normalizedOrganizer = input.organizerEmail.trim().toLowerCase();
    if (!normalizedOrganizer) {
      return { updated: false, reason: 'invitation_not_found' };
    }
    const normalizedEmail = input.attendeeEmail.trim().toLowerCase();
    let target: CalendarInvitationEntity | null = null;
    for (const inv of this.calendarInvitations.values()) {
      if (
        inv.tenantId === input.tenantId &&
        inv.legalEntityId === input.legalEntityId &&
        inv.organizerEmail.toLowerCase() === normalizedOrganizer &&
        inv.icalUid === input.icalUid &&
        (inv.status === 'sent' || inv.status === 'partial_failed' || inv.status === 'cancelled')
      ) {
        if (
          !target ||
          inv.sequence > target.sequence ||
          (inv.sequence === target.sequence && inv.updatedAt > target.updatedAt)
        ) {
          target = inv;
        }
      }
    }

    if (!target) {
      return { updated: false, reason: 'invitation_not_found' };
    }

    const att = target.attendees.find((a) => a.attendeeEmail.toLowerCase() === normalizedEmail);
    if (!att) {
      return { updated: false, reason: 'attendee_not_found' };
    }

    // Strict monotonic SEQUENCE + timestamp guard (P1-1):
    // - incomingSequence < replySequence -> reject
    // - incomingSequence === replySequence -> accept ONLY if repliedAt is null or incomingRepliedAt > repliedAt
    if (input.incomingSequence < att.replySequence) {
      return { updated: false, reason: 'stale_sequence', invitation: clone(target) };
    }
    if (input.incomingSequence === att.replySequence && att.repliedAt) {
      const incomingMs = Date.parse(input.repliedAtIso);
      const existingMs = Date.parse(att.repliedAt);
      if (
        !Number.isFinite(incomingMs) ||
        (Number.isFinite(existingMs) && incomingMs <= existingMs)
      ) {
        return { updated: false, reason: 'stale_sequence', invitation: clone(target) };
      }
    }

    const nowIso = new Date().toISOString();
    att.partstat = input.partstat;
    att.replySequence = input.incomingSequence;
    att.replyComment = input.replyComment ?? null;
    att.repliedAt = input.repliedAtIso;
    att.replyMessageId = input.replyMessageId;
    att.updatedAt = nowIso;
    target.updatedAt = nowIso;

    return { updated: true, reason: 'updated', invitation: clone(target) };
  }

  async listCalendarInvitationsByOrganizer(
    scope: IsolationScope,
    organizerEmail: string,
    options?: {
      status?: CalendarInvitationStatus;
      fromIso?: string;
      toIso?: string;
      limit?: number;
      offset?: number;
      latestOnly?: boolean;
    },
  ): Promise<{ items: CalendarInvitationEntity[]; total: number }> {
    const normalizedOrganizer = organizerEmail.trim().toLowerCase();
    if (!normalizedOrganizer) {
      return { items: [], total: 0 };
    }
    const fromMs = options?.fromIso ? Date.parse(options.fromIso) : undefined;
    const toMs = options?.toIso ? Date.parse(options.toIso) : undefined;
    const hasTimeWindow =
      fromMs !== undefined &&
      toMs !== undefined &&
      Number.isFinite(fromMs) &&
      Number.isFinite(toMs);
    const useLatestOnly = options?.latestOnly !== false && options?.status !== 'failed';

    // Step 1 (P1-1): Scope by (tenantId, legalEntityId, projectId, organizerEmail).
    // When useLatestOnly is true, deduplicate by icalUid (highest sequence, then latest updatedAt) BEFORE applying time-window/status filters
    // so rescheduled/cancelled invitations NEVER leave ghost events at their old time slots!
    let candidates: CalendarInvitationEntity[];
    if (useLatestOnly) {
      const latestByUid = new Map<string, CalendarInvitationEntity>();
      for (const inv of this.calendarInvitations.values()) {
        if (
          inv.tenantId !== scope.tenantId ||
          inv.legalEntityId !== scope.legalEntityId ||
          inv.projectId !== scope.projectId ||
          inv.organizerEmail.trim().toLowerCase() !== normalizedOrganizer ||
          inv.status === 'failed'
        ) {
          continue;
        }
        const prev = latestByUid.get(inv.icalUid);
        if (
          !prev ||
          inv.sequence > prev.sequence ||
          (inv.sequence === prev.sequence && inv.updatedAt > prev.updatedAt) ||
          (inv.sequence === prev.sequence &&
            inv.updatedAt === prev.updatedAt &&
            inv.invitationId > prev.invitationId)
        ) {
          latestByUid.set(inv.icalUid, inv);
        }
      }
      candidates = Array.from(latestByUid.values());
    } else {
      candidates = [];
      for (const inv of this.calendarInvitations.values()) {
        if (
          inv.tenantId === scope.tenantId &&
          inv.legalEntityId === scope.legalEntityId &&
          inv.projectId === scope.projectId &&
          inv.organizerEmail.trim().toLowerCase() === normalizedOrganizer
        ) {
          candidates.push(inv);
        }
      }
    }

    // Step 2: Apply outer status and time-window filters on the deduplicated candidate set
    const matched = candidates.filter((inv) => {
      if (options?.status && inv.status !== options.status) {
        return false;
      }
      if (hasTimeWindow) {
        const invStartMs = Date.parse(inv.startIso);
        const invEndMs = Date.parse(inv.endIso);
        if (!Number.isFinite(invStartMs) || !Number.isFinite(invEndMs)) return false;
        if (!(invEndMs > fromMs! && invStartMs < toMs!)) return false;
      }
      return true;
    });

    if (hasTimeWindow) {
      matched.sort((a, b) => {
        const startDiff = Date.parse(a.startIso) - Date.parse(b.startIso);
        if (startDiff !== 0) return startDiff;
        const updDiff = b.updatedAt.localeCompare(a.updatedAt);
        if (updDiff !== 0) return updDiff;
        return b.invitationId.localeCompare(a.invitationId);
      });
    } else {
      matched.sort((a, b) => {
        const cmp = b.createdAt.localeCompare(a.createdAt);
        if (cmp !== 0) return cmp;
        return b.invitationId.localeCompare(a.invitationId);
      });
    }

    const total = matched.length;
    const offset = Math.max(0, options?.offset ?? 0);
    const limit = Math.max(1, Math.min(1000, options?.limit ?? 20));
    return {
      items: matched.slice(offset, offset + limit).map((inv) => clone(inv)),
      total,
    };
  }
}
