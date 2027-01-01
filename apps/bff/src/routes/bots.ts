import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import {
  ApproveBotResultSchema,
  BindNationalAicRequestSchema,
  BotCertificateHandshakeResultSchema,
  BotCertificatePublicInfoSchema,
  BotIdentityRecordSchema,
  BotPublicCardPreviewSchema,
  buildDefaultBotSignature,
  CreateBotApplicationInputSchema,
  ExternalBotIdSchema,
  HandoverRecordSchema,
  IssueBotGatewayTokenResultSchema,
  isRevocationUnconfirmed,
  normalizeExternalBotId,
  RevocationChannelItemSchema,
  RevokeBotGatewayTokensResultSchema,
  UpdateBotBusinessCardInputSchema,
  validateAcpsSandboxIdentifier,
  type BotIdentityRecord,
  type BotMcpGatewayCredentialMeta,
  type HandoverRecord,
  type RevocationChannelItem,
  type RevocationChannelType,
} from '@torchlink/core-sdk';
import {
  authenticateRequest,
  forbidOpsAdminSensitiveRead,
  isApprovalManager,
  isOpsAdmin,
  type SecurityOptions,
} from '../auth/security';
import {
  BotCertificateCryptoError,
  executeBotCertificateHandshake,
  issueBotX509Certificate,
  toPublicBotCertificateInfo,
} from '../crypto/bot-certificate';
import {
  buildSignedOfflineHandoverBundle,
  type HandoverKeyMaterial,
} from '../handover/handover-package';
import { InMemoryStalwartAdapter } from '../kernel/in-memory-stalwart-adapter';
import { InMemoryTransactionalStore } from '../store/in-memory-store';
import type { SelfHostedMailKernelAdapter } from '../kernel/types';
import type { BffStore, BotEntity } from '../store/types';
import { acquireIdempotencySlot } from '../utils/idempotency';

import { bindingGuard, enforced, registerBox, revokeSubject, type Publisher } from '../kernel/gateway';

export interface BotsRouteDeps {
  publishMailbox?: Publisher;
  store: BffStore;
  kernel: SelfHostedMailKernelAdapter;
  security: SecurityOptions;
  idempotencyInProgressTtlMs?: number;
}

const CreateBotBodySchema = z.object({
  name: z.string().trim().min(1),
  role: z.string().trim().min(1),
  mailbox: z.string().trim().min(3),
  allowed: z.array(z.string()).optional(),
  externalBotId: ExternalBotIdSchema,
});

function isPgUniqueViolation(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  return (err as { code?: unknown }).code === '23505';
}

function extractPgConstraint(err: unknown): string {
  if (!err || typeof err !== 'object') return '';
  const constraint = (err as { constraint?: unknown }).constraint;
  return typeof constraint === 'string' ? constraint : '';
}

const AcpsSandboxBodySchema = z.object({
  identifier: z.string(),
});

const StopAndHandoverBodySchema = z.object({
  successorType: z.enum(['none', 'human', 'new_bot']),
  successorName: z.string().optional(),
  reason: z.string().optional(),
});

const MigrateLegalEntityBodySchema = z.object({
  targetLegalEntityId: z.string().trim().min(2),
  targetOrgName: z.string().trim().min(2),
  targetSubdomain: z.string().trim().min(4),
  newBotName: z.string().trim().min(2),
  newRole: z.string().trim().min(1).optional(),
});

const IssueBotGatewayTokenBodySchema = z
  .object({
    label: z.string().trim().min(1).max(64).optional(),
    expiresInDays: z.number().int().min(1).max(3650).optional(),
  })
  .optional();

function toPublicMcpGatewayCredentialMeta(
  cred: import('../store/types').BotGatewayCredentialRecord,
): BotMcpGatewayCredentialMeta {
  return {
    credentialId: cred.credentialId,
    tokenHint: cred.tokenHint,
    label: cred.label,
    fencingEpoch: cred.fencingEpoch,
    status: cred.revokedAt ? 'revoked' : 'active',
    issuedAt: cred.issuedAt,
    ...(cred.expiresAt ? { expiresAt: cred.expiresAt } : {}),
    ...(cred.lastUsedAt ? { lastUsedAt: cred.lastUsedAt } : {}),
    ...(cred.revokedAt ? { revokedAt: cred.revokedAt } : {}),
  };
}

const CHANNEL_NAMES: Record<RevocationChannelType, string> = {
  app_password: '自建内核应用专用密码（App Password）',
  oauth_token_consent: 'OAuth 2.0 Grant 与第三方授权（并行独立吊销）',
  active_session: 'BFF per-Bot fencing_epoch 阻断与活跃会话踢断',
  forwarding_filter_rule: 'Sieve 自动转发与过滤规则清理',
  caldav_token: 'CalDAV 日历同步令牌',
  mailbox_human_usability: '岗位邮箱人工 IMAPS/SMTPS/Webmail 可用性核验',
};

const CHANNEL_IDS: Record<RevocationChannelType, string> = {
  app_password: 'ch_app_pwd',
  oauth_token_consent: 'ch_oauth',
  active_session: 'ch_session',
  forwarding_filter_rule: 'ch_forwarding',
  caldav_token: 'ch_caldav',
  mailbox_human_usability: 'ch_human_mailbox',
};

/**
 * Strictly redact business subjects, vendor names, and recipient addresses from Bot records
 * whenever `ops_admin` reads GET /api/v1/bots (counts and revocation statuses remain visible).
 */
function redactBotForOpsAdmin(bot: BotIdentityRecord): BotIdentityRecord {
  const copy = structuredClone(bot);
  if (copy.handover) {
    const pm = copy.handover.packageMetadata;
    copy.handover.pendingReplies = [
      `[已脱敏：待回复会话 ${pm.pendingThreadsCount} 条（ops_admin 禁止查阅供应商与邮件主题）]`,
    ];
    copy.handover.pendingDrafts = [
      `[已脱敏：未发出草稿 ${pm.pendingDraftsCount} 条（ops_admin 禁止查阅收件人与草稿主题）]`,
    ];
    copy.handover.unknownSends = [
      `[已脱敏：发送结果待核 ${pm.unknownSendActionsCount} 条（ops_admin 禁止查阅业务主题）]`,
    ];
  }
  return copy;
}

function resolveHandoverKeyMaterial(security: SecurityOptions): HandoverKeyMaterial | undefined {
  if (
    security.handoverOpsPublicKeyPem &&
    security.handoverSensitivePublicKeyPem &&
    security.handoverSigningPrivateKeyPem &&
    security.handoverSigningPublicKeyPem
  ) {
    return {
      opsPublicKeyPem: security.handoverOpsPublicKeyPem,
      sensitivePublicKeyPem: security.handoverSensitivePublicKeyPem,
      signingPrivateKeyPem: security.handoverSigningPrivateKeyPem,
      signingPublicKeyPem: security.handoverSigningPublicKeyPem,
    };
  }
  return undefined;
}

export function registerBotRoutes(app: FastifyInstance, deps: BotsRouteDeps): void {
  const { store, kernel, security, idempotencyInProgressTtlMs } = deps;

  // 11a. GET /api/v1/bots (triple-scoped; optional ?externalBotId=... exact filter; ops_admin sees redacted handover subjects)
  app.get<{ Querystring: { externalBotId?: string } }>('/api/v1/bots', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;

    const rawExternalBotId =
      typeof request.query?.externalBotId === 'string' ? request.query.externalBotId : undefined;
    const externalBotId = normalizeExternalBotId(rawExternalBotId);
    if (externalBotId && externalBotId.length > 128) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: 'externalBotId 查询参数长度最多 128 个字符',
      });
    }

    const entities = await store.listBots(
      auth.scope,
      externalBotId ? { externalBotId } : undefined,
    );
    const enrichedRecords = await Promise.all(
      entities.map(async (e) => {
        const rec = isOpsAdmin(auth.principal) ? redactBotForOpsAdmin(e.record) : structuredClone(e.record);
        const latestCert = await store.getLatestBotCertificate(auth.scope, e.record.id);
        if (latestCert) {
          rec.certificate = toPublicBotCertificateInfo(latestCert);
        }
        const gwCreds = await store.listBotGatewayCredentials(auth.scope, e.record.id);
        const latestGwCred = gwCreds.find((c) => !c.revokedAt) ?? gwCreds[0];
        if (latestGwCred) {
          rec.mcpGatewayCredential = toPublicMcpGatewayCredentialMeta(latestGwCred);
        }
        return rec;
      }),
    );
    return reply.code(200).send(z.array(BotIdentityRecordSchema).parse(enrichedRecords));
  });

  // 11a-v26. GET /api/v1/bots/:id (triple-scoped; supports TorchLink botId, internalId, or host externalBotId)
  app.get<{ Params: { id: string } }>('/api/v1/bots/:id', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;

    const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
    if (!entity) {
      return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
    }
    const rec = isOpsAdmin(auth.principal)
      ? redactBotForOpsAdmin(entity.record)
      : structuredClone(entity.record);
    const latestCert = await store.getLatestBotCertificate(auth.scope, entity.record.id);
    if (latestCert) {
      rec.certificate = toPublicBotCertificateInfo(latestCert);
    }
    const gwCreds = await store.listBotGatewayCredentials(auth.scope, entity.record.id);
    const latestGwCred = gwCreds.find((c) => !c.revokedAt) ?? gwCreds[0];
    if (latestGwCred) {
      rec.mcpGatewayCredential = toPublicMcpGatewayCredentialMeta(latestGwCred);
    }
    return reply.code(200).send(BotIdentityRecordSchema.parse(rec));
  });

  // 11b. POST /api/v1/bots (initial state strictly pending_approval; enforces unique internal_agent_id, mailbox & scoped externalBotId; supports Idempotency-Key)
  app.post('/api/v1/bots', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '业务 Bot 创建')) return;

    const idem = await acquireIdempotencySlot({
      store,
      scope: auth.scope,
      request,
      reply,
      routeKey: 'POST:/api/v1/bots',
      body: request.body,
      inProgressTtlMs: idempotencyInProgressTtlMs,
    });
    if (idem.handled) return;

    try {
      const parsed = CreateBotBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: parsed.error.issues[0]?.message || '创建 Bot 参数不完整',
        });
      }

      const externalBotId = normalizeExternalBotId(parsed.data.externalBotId);
      if (externalBotId) {
        const existingByExternal = await store.listBots(auth.scope, { externalBotId });
        if (existingByExternal.length > 0) {
          return reply.code(409).send({
            code: 'HTTP_ERROR',
            message: `externalBotId「${externalBotId}」在当前组织/法人/空间作用域内已绑定其他 Bot，禁止重复映射`,
          });
        }
      }

      const id = `b_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`;
      const internalId = `TL-AGT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      // P1-3: Normalize mailbox to lowercase & enforce global uniqueness across all states
      const normalizedMailbox = parsed.data.mailbox.trim().toLowerCase();
      const candidateAccountId = internalId.toLowerCase();
      const conflict = await store.findBotByMailboxOrAccountGlobal(
        normalizedMailbox,
        candidateAccountId,
      );
      if (conflict) {
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: `Bot 邮箱地址「${normalizedMailbox}」已被现有或历史 Bot 占用，严禁复用`,
        });
      }
      const domain = normalizedMailbox.split('@')[1] || 'bot.acme.example';

      const entity: BotEntity = {
        tenantId: auth.scope.tenantId,
        legalEntityId: auth.scope.legalEntityId,
        projectId: auth.scope.projectId,
        stalwartAccountId: candidateAccountId,
        // Per-Bot independent fencing_epoch starts at 1
        fencingEpoch: 1,
        record: {
          id,
          ...(externalBotId ? { externalBotId } : {}),
          name: parsed.data.name,
          status: 'pending_approval',
          internalId,
          org: auth.principal.orgName,
          role: parsed.data.role,
          mailbox: normalizedMailbox,
          approver: '待企业管理员批准',
          since: '刚刚创建 · 待批准（不可代发）',
          nationalAicSlot: {
            status: 'unassigned',
            note: '尚未绑定正式国家身份编码',
          },
          acpsSandbox: {
            formatValid: false,
            note: '仅格式/CRC-16 校验，非官方认证',
          },
          e2PublicCard: {
            publisherDomain: domain,
            verificationLevel: 'E2',
            selfAssertedNote: `企业自述，未经第三方核验（由 ${domain} 发布，尚未获批生效）`,
            knownRevocationHistory: ['尚未生效'],
          },
          allowed:
            parsed.data.allowed && parsed.data.allowed.length > 0
              ? parsed.data.allowed
              : ['待企业管理员批准后生效（批准前无对外发送权限）'],
          forbidden: [
            '待批准前严禁代发任何外部邮件或日历邀请',
            '严禁向 Bot 运行时下发任何 IMAP/SMTP 直连凭据',
            '跨企业法人严禁继承原权限、客户资料或旧邮箱地址',
          ],
          changes: ['刚刚 · 创建全新独立 Bot 身份（初态：待批准，批准前不可代发）'],
        },
      };

      try {
        const saved = await store.saveBot(entity);
        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: 'bot.created',
          resourceType: 'bot_identity',
          resourceId: saved.record.id,
          payload: {
            internalId,
            mailbox: parsed.data.mailbox,
            ...(externalBotId ? { externalBotId } : {}),
          },
        });
        const responsePayload = BotIdentityRecordSchema.parse(saved.record);
        await idem.claim?.complete(200, responsePayload);
        return reply.code(200).send(responsePayload);
      } catch (err) {
        if (isPgUniqueViolation(err)) {
          const constraint = extractPgConstraint(err);
          if (constraint.includes('external_bot_id')) {
            return reply.code(409).send({
              code: 'HTTP_ERROR',
              message: `externalBotId「${externalBotId ?? ''}」在当前组织/法人/空间作用域内已绑定其他 Bot，禁止重复映射`,
            });
          }
          return reply.code(409).send({
            code: 'HTTP_ERROR',
            message: 'Bot 标识、邮箱或 externalBotId 冲突（数据库唯一约束拦截）',
          });
        }
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: err instanceof Error ? err.message : 'Bot 标识或邮箱冲突',
        });
      }
    } finally {
      await idem.claim?.release();
    }
  });

  // 11b-v21. POST /api/v1/bots/applications (V2.1 online Bot identity application with strict prefix, non-reuse & scoped externalBotId guard)
  app.post('/api/v1/bots/applications', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot 身份在线申请')) return;

    const idem = await acquireIdempotencySlot({
      store,
      scope: auth.scope,
      request,
      reply,
      routeKey: 'POST:/api/v1/bots/applications',
      body: request.body,
      inProgressTtlMs: idempotencyInProgressTtlMs,
    });
    if (idem.handled) return;

    try {
      const parsed = CreateBotApplicationInputSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: parsed.error.issues[0]?.message || 'Bot 申请参数校验未通过',
        });
      }

      const externalBotId = normalizeExternalBotId(parsed.data.externalBotId);
      if (externalBotId) {
        const existingByExternal = await store.listBots(auth.scope, { externalBotId });
        if (existingByExternal.length > 0) {
          return reply.code(409).send({
            code: 'HTTP_ERROR',
            message: `externalBotId「${externalBotId}」在当前组织/法人/空间作用域内已绑定其他 Bot，禁止重复映射`,
          });
        }
      }

      const enterpriseProfile = await store.getEnterpriseProfile(
        auth.scope.tenantId,
        auth.scope.legalEntityId,
      );
      const prefix = parsed.data.mailboxPrefix.toLowerCase();
      const mailboxAddress = `${prefix}@${enterpriseProfile.botSubdomain}`.toLowerCase();

      const id = `b_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;
      const internalId = `TL-AGT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      const candidateAccountId = internalId.toLowerCase();

      // Global non-reuse guard across ALL lifecycle states (pending_approval/active/revoking/revoked)
      const conflict = await store.findBotByMailboxOrAccountGlobal(
        mailboxAddress,
        candidateAccountId,
      );
      if (conflict) {
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: `独立邮箱前缀「${prefix}」（${mailboxAddress}）已被现有或历史停用 Bot 占用，严禁复用`,
        });
      }

      const boundarySummary = parsed.data.forbidden.slice(0, 2).join('；');
      const publicCardUrl = `${enterpriseProfile.publicDirectoryUrl}#${prefix}`;
      const signatureText =
        parsed.data.signatureText && parsed.data.signatureText.trim().length > 0
          ? parsed.data.signatureText.trim()
          : buildDefaultBotSignature({
              displayName: parsed.data.name,
              roleTitle: parsed.data.role,
              orgName: enterpriseProfile.orgName,
              mailbox: mailboxAddress,
              verifyPhone: enterpriseProfile.independentVerifyPhone,
              boundarySummary,
              publicCardUrl,
            });

      const acpsCheck = parsed.data.acpsSandboxCode
        ? validateAcpsSandboxIdentifier(parsed.data.acpsSandboxCode)
        : null;

      const entity: BotEntity = {
        tenantId: auth.scope.tenantId,
        legalEntityId: auth.scope.legalEntityId,
        projectId: auth.scope.projectId,
        stalwartAccountId: candidateAccountId,
        fencingEpoch: 1,
        record: {
          id,
          ...(externalBotId ? { externalBotId } : {}),
          name: parsed.data.name,
          status: 'pending_approval',
          internalId,
          org: enterpriseProfile.orgName,
          role: parsed.data.role,
          mailbox: mailboxAddress,
          approver: '待企业管理员批准',
          since: '刚刚提交申请 · 待批准（批准前不可代发）',
          nationalAicSlot: {
            status: 'unassigned',
            note: '尚未绑定正式国家身份编码（待向官方 ARSP 申领，严禁自填 1.2.156.3088）',
          },
          nationalAicSlots: {
            oidPrefix: '1.2.156.3088',
            bindingState: acpsCheck?.valid ? 'sandbox_only' : 'unassigned',
          },
          acpsSandbox: acpsCheck
            ? {
                identifier: parsed.data.acpsSandboxCode,
                formatValid: acpsCheck.valid,
                crc16Hex: acpsCheck.crc16Hex,
                note: `${acpsCheck.message}（${acpsCheck.disclaimer}）`,
              }
            : {
                formatValid: false,
                note: '仅格式/CRC-16 校验，非官方认证',
              },
          e2PublicCard: {
            publisherDomain: enterpriseProfile.botSubdomain,
            verificationLevel: 'E2',
            selfAssertedNote: `企业自述，未经第三方核验（由 ${enterpriseProfile.botSubdomain} 发布，尚未获批生效）`,
            knownRevocationHistory: ['尚未生效'],
          },
          businessCard: {
            displayName: parsed.data.name,
            roleTitle: parsed.data.role,
            orgName: enterpriseProfile.orgName,
            boundarySummary,
            verifyPhone: enterpriseProfile.independentVerifyPhone,
            publicCardUrl,
            signatureText,
            autoAppendSignature: true,
          },
          torchlingBinding: {
            status: 'unbound',
          },
          allowed: [...parsed.data.allowed],
          forbidden: [...parsed.data.forbidden],
          changes: [
            `刚刚 · ${auth.principal.name} 在线提交 Bot 身份申请（独立邮箱 ${mailboxAddress}，初态：待批准）`,
          ],
        },
      };

      try {
        const saved = await store.saveBot(entity);
        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: 'bot.application_submitted',
          resourceType: 'bot_identity',
          resourceId: saved.record.id,
          payload: {
            internalId,
            mailboxPrefix: prefix,
            mailboxAddress,
            ...(externalBotId ? { externalBotId } : {}),
          },
        });
        const responsePayload = BotIdentityRecordSchema.parse(saved.record);
        await idem.claim?.complete(200, responsePayload);
        return reply.code(200).send(responsePayload);
      } catch (err) {
        if (isPgUniqueViolation(err)) {
          const constraint = extractPgConstraint(err);
          if (constraint.includes('external_bot_id')) {
            return reply.code(409).send({
              code: 'HTTP_ERROR',
              message: `externalBotId「${externalBotId ?? ''}」在当前组织/法人/空间作用域内已绑定其他 Bot，禁止重复映射`,
            });
          }
          return reply.code(409).send({
            code: 'HTTP_ERROR',
            message: 'Bot 邮箱前缀、内部标识或 externalBotId 冲突（数据库唯一约束拦截）',
          });
        }
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: err instanceof Error ? err.message : 'Bot 邮箱前缀或内部标识冲突',
        });
      }
    } finally {
      await idem.claim?.release();
    }
  });

  // 11c. POST /api/v1/bots/:id/approve (STRICTLY manager-only; fail-closed provisioning + one-time SHA-256 binding token; supports Idempotency-Key)
  app.post<{ Params: { id: string } }>('/api/v1/bots/:id/approve', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot 审批激活')) return;

    if (!isApprovalManager(auth.principal)) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        message: '仅企业审批负责人（manager）有权批准激活 Bot 身份，普通经办人（operator）无审批权限',
      });
    }

    const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
    if (!entity) {
      return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
    }

    const idem = await acquireIdempotencySlot({
      store,
      scope: auth.scope,
      request,
      reply,
      routeKey: `POST:/api/v1/bots/${entity.record.id}/approve`,
      body: request.body,
      inProgressTtlMs: idempotencyInProgressTtlMs,
    });
    if (idem.handled) return;

    try {
      if (entity.record.status !== 'pending_approval') {
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: `仅待批准状态的 Bot 可执行审批开箱，当前状态为「${entity.record.status}」`,
        });
      }

      // Generate high-entropy internal mailbox secret strictly within BFF -> mail kernel boundary (NEVER returned/logged)
      if (enforced(store) && !deps.publishMailbox) return reply.code(503).send({ code: 'UNAVAILABLE' });
      const internalMailboxSecret = crypto.randomBytes(32).toString('base64url');
      const isolated = store instanceof InMemoryTransactionalStore && kernel instanceof InMemoryStalwartAdapter &&
        !kernel.getBotKernelAccount(entity.record.id) ? kernel : undefined;
      const attempt = isolated?.getProvisionAttemptCount();
      let provisioned: Awaited<ReturnType<SelfHostedMailKernelAdapter['provisionBotAccount']>>;
      try {
        provisioned = await kernel.provisionBotAccount({
          botId: entity.record.id,
          internalAgentId: entity.record.internalId,
          legalEntityId: entity.legalEntityId,
          mailboxAddress: entity.record.mailbox,
          internalSecret: internalMailboxSecret,
        });
      } catch (err) {
        const reason = err instanceof Error ? err.message : '邮局内核自动开箱失败';
        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: 'bot.approve_provision_failed',
          resourceType: 'bot_identity',
          resourceId: entity.record.id,
          payload: {
            mailbox: entity.record.mailbox,
            reason,
          },
        });
        return reply.code(502).send({
          code: 'HTTP_ERROR',
          message: `审批失败（fail-closed）：自建邮局内核自动开通独立邮箱「${entity.record.mailbox}」失败，Bot 已保持待批准状态（${reason}）`,
        });
      }

      // Issue one-time Torchling binding token: persist ONLY 64-char SHA-256 digest + masked tokenHint
      // inside the SAME atomic CAS transaction as lifecycle_state='pending_approval' -> 'active' (P0-1)
      const issuedAt = new Date().toISOString();
      const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000).toISOString();
      const oneTimeBindingToken = `tlb_${crypto.randomBytes(24).toString('base64url')}`;
      const tokenSha256 = crypto
        .createHash('sha256')
        .update(oneTimeBindingToken, 'utf8')
        .digest('hex');
      const tokenHint = `tlb_****${oneTimeBindingToken.slice(-4)}`;
      const tokenId = `btok_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;

      const enterpriseProfile = await store.getEnterpriseProfile(
        auth.scope.tenantId,
        auth.scope.legalEntityId,
      );

      const updatedEntity: BotEntity = structuredClone(entity);
      updatedEntity.stalwartAccountId = provisioned.stalwartAccountId;
      updatedEntity.record.status = 'active';
      updatedEntity.record.approver = `${auth.principal.title} ${auth.principal.name}`;
      updatedEntity.record.since = `${issuedAt.slice(0, 16).replace('T', ' ')} 已获批启用`;
      updatedEntity.record.e2PublicCard.selfAssertedNote = `企业自述，未经第三方核验（由 ${updatedEntity.record.e2PublicCard.publisherDomain} 发布）`;
      updatedEntity.record.torchlingBinding = {
        status: 'token_issued',
        tokenHint,
        issuedAt,
        expiresAt,
      };
      if (!updatedEntity.record.businessCard) {
        const boundarySummary =
          updatedEntity.record.forbidden.slice(0, 2).join('；') ||
          enterpriseProfile.defaultBotBoundaryNote;
        const publicCardUrl = `${enterpriseProfile.publicDirectoryUrl}#${updatedEntity.record.id}`;
        updatedEntity.record.businessCard = {
          displayName: updatedEntity.record.name,
          roleTitle: updatedEntity.record.role,
          orgName: enterpriseProfile.orgName,
          boundarySummary,
          verifyPhone: enterpriseProfile.independentVerifyPhone,
          publicCardUrl,
          signatureText: buildDefaultBotSignature({
            displayName: updatedEntity.record.name,
            roleTitle: updatedEntity.record.role,
            orgName: enterpriseProfile.orgName,
            mailbox: provisioned.provisionedMailbox,
            verifyPhone: enterpriseProfile.independentVerifyPhone,
            boundarySummary,
            publicCardUrl,
          }),
          autoAppendSignature: true,
        };
      }
      updatedEntity.record.changes.unshift(
        `刚刚 · 经 ${auth.principal.name} 批准启用，自建邮局内核已自动开通独立邮箱 ${provisioned.provisionedMailbox}（账号 ${provisioned.stalwartAccountId}），并签发一次性炬灵绑定凭证（${tokenHint}，零直连邮局密码下发）`,
      );

      const bindingTokenRecord = {
        tokenId,
        botId: updatedEntity.record.id,
        tenantId: updatedEntity.tenantId,
        legalEntityId: updatedEntity.legalEntityId,
        projectId: updatedEntity.projectId,
        tokenSha256,
        tokenHint,
        fencingEpoch: updatedEntity.fencingEpoch,
        issuedAt,
        expiresAt,
      };

      let commitResult: Awaited<ReturnType<BffStore['commitBotApprovalAtomic']>>;
      try {
        commitResult = await store.commitBotApprovalAtomic({
          scope: auth.scope,
          bot: updatedEntity,
          outbound: enforced(store) ? bindingGuard(updatedEntity) : undefined,
          bindingToken: bindingTokenRecord,
        });
      } catch (dbErr) {
        const botId = entity.record.id;
        const guard = bindingGuard(updatedEntity);
        const current = await store.getBot(auth.scope, botId).catch(() => null);
        const marker = await store.getInternalIdempotencyKey(auth.scope, guard.idempotencyKey).catch(() => undefined);
        const unsigned = isolated && await store.listBotBindingTokens(auth.scope, botId).then(tokens => !tokens.length, () => false);
        const untouched = unsigned && marker === null && current?.record.status === 'pending_approval' &&
          current.fencingEpoch === entity.fencingEpoch && current.record.mailbox === entity.record.mailbox &&
          isolated?.getBotKernelAccount(botId)?.stalwartAccountId === provisioned.stalwartAccountId &&
          !(dbErr instanceof Error && dbErr.message === 'APPROVAL_UNCONFIRMED');
        if (!isolated || attempt === undefined || isolated.getProvisionAttemptCount() !== attempt + 1 || !untouched) {
          const pending = current?.record.status === 'active' && bindingGuard(current).requestHash === guard.requestHash &&
            marker?.routeKey === 'ogw/bind' && marker.statusCode === 0 && marker.requestHash === guard.requestHash;
          const review = pending ? 'BINDING_PENDING' : 'UNKNOWN';
          const failure = { code: 'APPROVAL_UNCONFIRMED', review, message: '请管理员核对审批与绑定，勿重复审批' };
          await idem.claim?.complete(503, failure).catch(() => undefined);
          return reply.code(503).send(failure);
        }
        // Only the isolated, newly provisioned in-memory account has an exclusive compensation path.
        const dbReason = dbErr instanceof Error ? dbErr.message : '控制面数据库原子事务提交失败';
        const compensatedAt = new Date().toISOString();
        let compensationOk = false;
        let compensationDetail = '';
        try {
          const compReceipts = await kernel.revokeBotCredentialsParallel({
            botId: entity.record.id,
            stalwartAccountId: provisioned.stalwartAccountId,
            mailboxAddress: provisioned.provisionedMailbox,
            authorizationEndedAt: compensatedAt,
            internalBlockedAt: compensatedAt,
          });
          const appPwdReceipt = compReceipts.find((r) => r.channelType === 'app_password');
          compensationOk = Boolean(appPwdReceipt?.state === 'revoked_confirmed');
          compensationDetail = appPwdReceipt?.detail ?? '已提交补偿清空 secrets';
        } catch (compErr) {
          compensationDetail =
            compErr instanceof Error ? compErr.message : '补偿撤密调用失败，需人工核查';
        }

        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: 'bot.approve_db_failed_compensated',
          resourceType: 'bot_identity',
          resourceId: entity.record.id,
          payload: {
            mailbox: provisioned.provisionedMailbox,
            stalwartAccountId: provisioned.stalwartAccountId,
            dbError: dbReason,
            compensationOk,
            compensationDetail,
          },
        });

        return reply.code(500).send({
          code: 'HTTP_ERROR',
          message: `审批原子落库失败（fail-closed）：已自动触发内核密钥清空补偿，Bot 已保持待批准状态且未签发绑定凭证（${dbReason}）`,
        });
      }

      if (!commitResult.ok) {
        // Concurrent manager won the CAS race (already_processed) — DO NOT revoke winner's active mailbox!
        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: 'bot.approve_cas_conflict',
          resourceType: 'bot_identity',
          resourceId: entity.record.id,
          payload: {
            reason: commitResult.reason,
            mailbox: entity.record.mailbox,
          },
        });
        return reply.code(commitResult.reason === 'not_found' ? 404 : 409).send({
          code: 'HTTP_ERROR',
          message: commitResult.message,
        });
      }

      const saved = commitResult.bot;
      if (enforced(store)) await registerBox(store, saved, deps.publishMailbox, provisioned.fresh ? internalMailboxSecret : undefined);
      // V2.2: Automatically issue real Ed25519 X.509 certificate upon Bot approval
      const { stored: issuedCert, publicInfo: publicCert } = issueBotX509Certificate({
        botId: saved.record.id,
        botName: saved.record.name,
        orgName: saved.record.org,
        mailbox: saved.record.mailbox,
        tenantId: saved.tenantId,
        legalEntityId: saved.legalEntityId,
        projectId: saved.projectId,
      });
      await store.saveBotCertificate(issuedCert);
      saved.record.certificate = publicCert;

      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'bot.approved',
        resourceType: 'bot_identity',
        resourceId: saved.record.id,
        payload: {
          stalwartAccountId: provisioned.stalwartAccountId,
          provisionedMailbox: provisioned.provisionedMailbox,
          bindingTokenId: tokenId,
          tokenHint,
          certId: issuedCert.certId,
          certFingerprint: issuedCert.sha256Fingerprint,
        },
      });

      const approvePayload = ApproveBotResultSchema.parse({
        bot: saved.record,
        provisionedMailbox: provisioned.provisionedMailbox,
        provisionedAccountId: provisioned.stalwartAccountId,
        oneTimeBindingToken,
        bindingTokenExpiresAt: expiresAt,
        bindingTokenNote:
          '该一次性炬灵绑定凭证仅本次展示，用于在炬灵工作台挂载此 Bot 身份；绝非邮局 IMAP/SMTP 直连密码，Bot 一旦停用即刻作废。',
      });
      // P1-1: NEVER persist plaintext oneTimeBindingToken into internal_idempotency_keys.response_json!
      const { oneTimeBindingToken: _strippedOneTimeToken, ...nonSensitiveApprovePayload } =
        approvePayload;
      const redactedIdempotencyPayload = {
        ...nonSensitiveApprovePayload,
        bindingTokenRedacted: true,
        idempotentReplay: true,
        bindingTokenHint: tokenHint,
        bindingTokenNote:
          '该请求为幂等重放响应：一次性炬灵绑定凭证仅首次审批内存态展示一次，控制面绝不落盘明文凭证（仅保留脱敏提示）。',
      };
      await idem.claim?.complete(200, redactedIdempotencyPayload);
      return reply.code(200).send(approvePayload);
    } finally {
      await idem.claim?.release();
    }
  });

  app.post<{ Params: { id: string } }>('/api/v1/bots/:id/confirm-binding', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth || forbidOpsAdminSensitiveRead(auth, reply, 'Bot 绑定复核')) return;
    if (!isApprovalManager(auth.principal)) return reply.code(403).send({ code: 'FORBIDDEN' });
    const bot = await store.getBot(auth.scope, request.params.id);
    if (!bot) return reply.code(404).send({ code: 'NOT_FOUND' });
    if (!enforced(store) || bot.record.status !== 'active') return reply.code(409).send({ code: 'BINDING_CONFLICT' });
    await registerBox(store, bot, deps.publishMailbox);
    return { bound: true };
  });

  // 11c-v21. PATCH /api/v1/bots/:id/business-card & /api/v1/bots/:id/card (operator/manager allowed; ops_admin 403)
  const handleUpdateBusinessCard = async (
    request: import('fastify').FastifyRequest<{ Params: { id: string } }>,
    reply: import('fastify').FastifyReply,
  ) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot 电子名片与签名档修改')) return;

    const parsed = UpdateBotBusinessCardInputSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: parsed.error.issues[0]?.message || 'Bot 电子名片参数无效',
      });
    }

    const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
    if (!entity) {
      return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
    }

    const enterpriseProfile = await store.getEnterpriseProfile(
      auth.scope.tenantId,
      auth.scope.legalEntityId,
    );

    entity.record.businessCard = {
      displayName: parsed.data.displayName,
      roleTitle: parsed.data.roleTitle,
      orgName: entity.record.businessCard?.orgName || entity.record.org || enterpriseProfile.orgName,
      boundarySummary: parsed.data.boundarySummary,
      verifyPhone: parsed.data.verifyPhone,
      publicCardUrl:
        entity.record.businessCard?.publicCardUrl ||
        `${enterpriseProfile.publicDirectoryUrl}#${entity.record.id}`,
      signatureText: parsed.data.signatureText,
      autoAppendSignature: parsed.data.autoAppendSignature,
      cardDesign: parsed.data.cardDesign ?? entity.record.businessCard?.cardDesign,
    };
    entity.record.changes.unshift(
      `刚刚 · ${auth.principal.name} 更新了电子名片与自动签名档（自动附带：${parsed.data.autoAppendSignature ? '开启' : '关闭'}）`,
    );

    const saved = await store.saveBot(entity);
    await store.appendAuditEvent({
      scope: auth.scope,
      actorPrincipalId: auth.principal.principal_id,
      eventType: 'bot.business_card_updated',
      resourceType: 'bot_identity',
      resourceId: saved.record.id,
      payload: {
        autoAppendSignature: parsed.data.autoAppendSignature,
        displayName: parsed.data.displayName,
      },
    });

    return reply.code(200).send(BotIdentityRecordSchema.parse(saved.record));
  };

  app.patch<{ Params: { id: string } }>('/api/v1/bots/:id/business-card', handleUpdateBusinessCard);
  app.patch<{ Params: { id: string } }>('/api/v1/bots/:id/card', handleUpdateBusinessCard);

  // 11c-extra. Cross-legal-entity migration: enforces brand-new internal_agent_id + brand-new mailbox
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/migrate-legal-entity',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '跨法人 Bot 迁出')) return;

      const parsed = MigrateLegalEntityBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ code: 'HTTP_ERROR', message: '跨法人迁出参数无效' });
      }

      const source = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!source) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到源 Bot' });
      }

      if (parsed.data.targetLegalEntityId === source.legalEntityId) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: '目标法人主体与源法人相同；跨法人迁出必须指向不同法人主体',
        });
      }

      const newId = `b_mig_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`;
      const newInternalId = `TL-AGT-${crypto.randomBytes(3).toString('hex').toUpperCase()}`;
      const newMailbox = `bot-${newInternalId.toLowerCase()}@${parsed.data.targetSubdomain}`;

      const migratedEntity: BotEntity = {
        tenantId: auth.scope.tenantId,
        legalEntityId: parsed.data.targetLegalEntityId,
        projectId: auth.scope.projectId,
        stalwartAccountId: newInternalId.toLowerCase(),
        fencingEpoch: 1,
        record: {
          id: newId,
          name: parsed.data.newBotName,
          status: 'pending_approval',
          internalId: newInternalId,
          org: parsed.data.targetOrgName,
          role: parsed.data.newRole || source.record.role,
          mailbox: newMailbox,
          approver: '待目标法人管理员批准',
          since: '跨法人新建 · 待批准（零继承旧法人权限与邮箱）',
          nationalAicSlot: {
            status: 'unassigned',
            note: '跨法人新建身份，严禁继承原法人 AIC 编码',
          },
          acpsSandbox: {
            formatValid: false,
            note: '仅格式/CRC-16 校验，非官方认证',
          },
          e2PublicCard: {
            publisherDomain: parsed.data.targetSubdomain,
            verificationLevel: 'E2',
            selfAssertedNote: `企业自述，未经第三方核验（由 ${parsed.data.targetSubdomain} 发布，跨法人全新身份）`,
            knownRevocationHistory: ['全新跨法人身份，零继承旧身份授权链'],
          },
          allowed: ['待目标法人管理员批准后生效'],
          forbidden: [
            '严禁继承原法人邮箱地址、客户底价或历史会话权限',
            '待批准前禁止外发',
          ],
          changes: [
            `刚刚 · 跨法人新建独立身份（源法人 ${source.legalEntityId} -> 目标法人 ${parsed.data.targetLegalEntityId}，强制新 internal_agent_id=${newInternalId} 与新邮箱 ${newMailbox}）`,
          ],
        },
      };

      const saved = await store.saveBot(migratedEntity);
      return reply.code(200).send({
        sourceBotId: source.record.id,
        sourceLegalEntityId: source.legalEntityId,
        sourceMailboxUnchanged: source.record.mailbox,
        newBot: BotIdentityRecordSchema.parse(saved.record),
        targetLegalEntityId: saved.legalEntityId,
        enforcedNewIdentity: saved.record.internalId !== source.record.internalId,
        enforcedNewMailbox: saved.record.mailbox !== source.record.mailbox,
      });
    },
  );

  // 11d. POST /api/v1/bots/:id/national-aic
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/national-aic',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '国家智能体身份编码绑定')) return;

      const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!entity) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
      }

      if (entity.record.status === 'revoked' || entity.record.status === 'revoking') {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: '已停用或停用核对中的 Bot 禁止绑定外部正式国家智能体身份编码（AIC）',
        });
      }

      const parsed = BindNationalAicRequestSchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: parsed.error.issues[0]?.message || '正式身份编码或 ARSP 颁发凭证校验未通过',
        });
      }

      entity.record.nationalAicSlot = {
        status: 'bound',
        code: parsed.data.aicCode,
        arspIssuer: parsed.data.arspIssuer,
        arspCredentialRef: parsed.data.arspCredentialRef,
        note: `已登记 ARSP（${parsed.data.arspIssuer}）正式颁发编码（换模型保码以该 ARSP 书面规则为准）`,
      };
      // P1-6: Sync nationalAicSlots.bindingState to 'official_bound'
      entity.record.nationalAicSlots = {
        ...(entity.record.nationalAicSlots ?? { oidPrefix: '1.2.156.3088' as const }),
        oidPrefix: '1.2.156.3088',
        arspCode: parsed.data.arspIssuer,
        instanceCode: parsed.data.aicCode,
        bindingState: 'official_bound',
      };
      entity.record.changes.unshift(
        `刚刚 · 绑定正式身份编码 ${parsed.data.aicCode}（颁发机构：${parsed.data.arspIssuer}，凭证：${parsed.data.arspCredentialRef}）`,
      );

      const saved = await store.saveBot(entity);
      return reply.code(200).send(BotIdentityRecordSchema.parse(saved.record));
    },
  );

  // 11e. POST /api/v1/bots/:id/acps-sandbox
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/acps-sandbox',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, 'ACPs 沙箱标识校验')) return;

      const parsed = AcpsSandboxBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({ code: 'HTTP_ERROR', message: '请提供待校验的沙箱标识符' });
      }
      const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!entity) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
      }

      const res = validateAcpsSandboxIdentifier(parsed.data.identifier);
      entity.record.acpsSandbox = {
        identifier: parsed.data.identifier.trim(),
        formatValid: res.valid,
        crc16Hex: res.crc16Hex,
        note: `${res.message}（${res.disclaimer}）`,
      };
      // P1-6: Sync nationalAicSlots.bindingState when ACPs sandbox check passes and not officially bound
      if (entity.record.nationalAicSlot.status !== 'bound') {
        entity.record.nationalAicSlots = {
          ...(entity.record.nationalAicSlots ?? { oidPrefix: '1.2.156.3088' as const }),
          oidPrefix: '1.2.156.3088',
          bindingState: res.valid ? 'sandbox_only' : 'unassigned',
        };
      }

      const saved = await store.saveBot(entity);
      return reply.code(200).send(BotIdentityRecordSchema.parse(saved.record));
    },
  );

  // 11f. GET /api/v1/bots/:id/public-card-preview & /api/v1/bots/:id/card
  const handlePublicCardPreview = async (
    request: import('fastify').FastifyRequest<{ Params: { id: string } }>,
    reply: import('fastify').FastifyReply,
  ) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;

    const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
    if (!entity) {
      return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
    }

    const bot = entity.record;
    const isRevoked = bot.status === 'revoked' || bot.status === 'revoking';
    const isPending = bot.status === 'pending_approval';
    const successorNote = bot.e2PublicCard.successorBotName
      ? `另列接任经办：${bot.e2PublicCard.successorBotName}（独立新身份，与本号权限分离）`
      : undefined;

    return reply.code(200).send(
      BotPublicCardPreviewSchema.parse({
        botId: bot.id,
        botName: bot.name,
        internalId: bot.internalId,
        org: bot.org,
        mailbox: bot.mailbox,
        publisherDomain: bot.e2PublicCard.publisherDomain,
        verificationLevel: bot.e2PublicCard.verificationLevel,
        reachable: true,
        statusBanner: isRevoked
          ? `已停用${bot.revokedAt ? `（停用时间：${bot.revokedAt}）` : ''}`
          : isPending
            ? '待批准（尚未对外生效）'
            : '企业自述，未经第三方核验（生效中）',
        statusTone: isRevoked ? 'revoked' : 'info',
        revokedAt: bot.revokedAt,
        scopeSummary: isRevoked
          ? '该经办已停用，历史截图或旧邮件不可证明当前代表资格；即使接任者有效，本旧号也绝不再显示为有效。'
          : isPending
            ? '该身份尚未获企业批准，目前不具备任何对外发件资格。'
            : '授权范围：仅限一般商务询价与会议协调；明确无权下单、排产、留货或签约。支持直接回复原岗位邮箱，无需登录或插件。',
        successorNote,
        knownRevocationHistory: [...bot.e2PublicCard.knownRevocationHistory],
        independentVerifyGuidance:
          '独立复核指引：涉及价格确认、留货或合同承诺，请通过双方既有合同联系人或独立查得的我司官网总机复核。',
      }),
    );
  };

  app.get<{ Params: { id: string } }>('/api/v1/bots/:id/public-card-preview', handlePublicCardPreview);
  app.get<{ Params: { id: string } }>('/api/v1/bots/:id/card', handlePublicCardPreview);

  // 11g. POST /api/v1/bots/:id/stop-and-handover & /api/v1/bots/:id/stop
  // (Per-Bot fencing_epoch bump + Stalwart secrets=[] + immediate Torchling binding token revocation!)
  const handleStopAndHandover = async (
    request: import('fastify').FastifyRequest<{ Params: { id: string } }>,
    reply: import('fastify').FastifyReply,
  ) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot 停用与交接')) return;

    const targetEntity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
    if (!targetEntity) {
      return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到要停用的 Bot' });
    }

    const idem = await acquireIdempotencySlot({
      store,
      scope: auth.scope,
      request,
      reply,
      routeKey: `POST:/api/v1/bots/${targetEntity.record.id}/stop-and-handover`,
      body: request.body,
      inProgressTtlMs: idempotencyInProgressTtlMs,
    });
    if (idem.handled) return;

    try {
      const parsed = StopAndHandoverBodySchema.safeParse(request.body ?? { successorType: 'none' });
      if (!parsed.success) {
        return reply.code(400).send({ code: 'HTTP_ERROR', message: '停用交接请求参数无效' });
      }

      const revoke = () => revokeSubject(auth.scope, 'bot:' + targetEntity.record.id, targetEntity.record.mailbox);
      if (enforced(store) && ['revoking', 'revoked'].includes(targetEntity.record.status)) {
        if (!isApprovalManager(auth.principal)) return reply.code(403).send({ code: 'FORBIDDEN' });
        return reply.send({ ogwConfirmed: await revoke() });
      }
      const authorizationEndedAt = new Date().toISOString();

      // P1-1 (<10ms): Single atomic DB transaction transitions Bot -> 'revoking', bumps fencing_epoch,
      // revokes binding tokens & X.509 certificates, and clears calendar delegations BEFORE calling
      // external kernel revocation (eliminates concurrent cert-issue / delegation race window).
      const atomicBegin = await store.beginBotRevocationAtomic(
        auth.scope,
        targetEntity.record.id,
        authorizationEndedAt,
      );
      if (!atomicBegin) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到要停用的 Bot' });
      }
      const entity = atomicBegin.bot;
      const ogwConfirmed = !enforced(store) || await revoke();
      const nextBotEpoch = atomicBegin.nextFencingEpoch;
      const revokedBindingTokenCount = atomicBegin.revokedBindingTokenCount;
      const revokedGatewayCredentialCount = atomicBegin.revokedGatewayCredentialCount;
      const revokedCertCount = atomicBegin.revokedCertCount;
      const clearedDelegations = atomicBegin.clearedDelegations;
      const internalBlockedAt = new Date().toISOString();

      // Step 2: Parallel multi-channel kernel revocation
      const kernelReceipts = await kernel.revokeBotCredentialsParallel({
        botId: entity.record.id,
        stalwartAccountId: entity.stalwartAccountId,
        mailboxAddress: entity.record.mailbox,
        authorizationEndedAt,
        internalBlockedAt,
      });

      const revocations: RevocationChannelItem[] = kernelReceipts.map((r) => ({
        channelId: CHANNEL_IDS[r.channelType],
        channelType: r.channelType,
        channelName: CHANNEL_NAMES[r.channelType],
        state: r.state,
        updatedAt: r.providerReceiptAt ?? r.submittedAt ?? internalBlockedAt,
        authorizationEndedAt,
        internalBlockedAt,
        submittedAt: r.submittedAt,
        providerAcceptedAt: r.providerAcceptedAt,
        providerReceiptAt: r.providerReceiptAt,
        detail: r.detail,
      }));

      const hasUnconfirmed = !ogwConfirmed || revocations.some((c) => isRevocationUnconfirmed(c.state));
      const stoppedAt = authorizationEndedAt;

      entity.record.status = hasUnconfirmed ? 'revoking' : 'revoked';
      entity.record.revokedAt = stoppedAt;
      entity.record.since = hasUnconfirmed
        ? `${stoppedAt} 已阻断新动作（尚有未实证通道 status=unknown，未确认完全撤销）`
        : `${stoppedAt} 已停用并完成全部通道核验`;
      entity.record.allowed = ['已停用，当前无任何对外操作权限'];
      entity.record.e2PublicCard.knownRevocationHistory.unshift(
        `${stoppedAt} · 已停用并触发 6 通道并行撤权（bot fencing_epoch -> ${nextBotEpoch}，同步吊销炬灵绑定凭证 ${revokedBindingTokenCount} 条）${
          parsed.data.successorName ? `，拟交接至 ${parsed.data.successorName}` : '（暂未指定接任人）'
        }`,
      );
      if (parsed.data.successorType !== 'none' && parsed.data.successorName) {
        entity.record.e2PublicCard.successorBotName = parsed.data.successorName;
      }

      const allThreads = await store.listMailThreads(auth.scope);
      const pendingReplies: string[] = [];
      const unknownSends: string[] = [];
      for (const t of allThreads) {
        if (t.botId === entity.record.id) {
          t.botHandling = false;
          t.botQueuedAutoReplies = 0;
          await store.saveMailThread(auth.scope, t);
          if (t.pending) {
            pendingReplies.push(`${t.fromName}：${t.subject}`);
          }
        }
        if (t.pendingSendAction?.state === 'in_flight_unknown') {
          unknownSends.push(`${t.fromName}：${t.pendingSendAction.subject}`);
        }
      }

      const allDrafts = await store.listDrafts(auth.scope);
      const pendingDrafts = allDrafts
        .filter((d) => d.botId === entity.record.id)
        .map((d) => `${d.to || '未填收件人'} · ${d.subject || '无主题草稿'}`);

      const syncHealth = await kernel.getMailboxSyncHealth(
        auth.principal.mailboxId,
        auth.principal.mailboxAddress,
      );

      // Step 3: Build RSA-OAEP public-key wrapped + Ed25519 signed offline handover bundle
      const pkgId = `pkg_handover_${entity.record.internalId}_${Date.now()}`;
      const { bundle, metadata } = buildSignedOfflineHandoverBundle({
        packageId: pkgId,
        createdAt: stoppedAt,
        lastCompleteSyncAt: syncHealth.lastSyncedAt,
        revokedBotId: entity.record.id,
        revokedBotName: entity.record.name,
        mailbox: entity.record.mailbox,
        pendingReplies,
        pendingDrafts,
        unknownSends,
        opsPayload: {
          botId: entity.record.id,
          internalAgentId: entity.record.internalId,
          mailbox: entity.record.mailbox,
          fencingEpoch: nextBotEpoch,
          revokedBindingTokenCount,
          revocations,
        },
        sensitivePayload: {
          pendingReplies,
          pendingDrafts,
          unknownSends,
          reason: parsed.data.reason ?? '例行停用交接',
        },
        keyMaterial: resolveHandoverKeyMaterial(security),
      });
      await store.saveHandoverBundle(auth.scope, bundle);

      const handover: HandoverRecord = {
        handoverId: `ho_${entity.record.id}_${Date.now()}`,
        botId: entity.record.id,
        botName: entity.record.name,
        stoppedAt,
        mailboxRemainsHumanUsable: true,
        successorType: parsed.data.successorType,
        successorName:
          parsed.data.successorType === 'none' ? undefined : parsed.data.successorName,
        acceptanceStatus:
          parsed.data.successorType === 'none' ? 'not_assigned' : 'pending_acceptance',
        pendingReplies:
          pendingReplies.length > 0 ? pendingReplies : ['无待回复会话（历史记录已只读留存）'],
        pendingDrafts: pendingDrafts.length > 0 ? pendingDrafts : ['无未发出草稿'],
        unknownSends: unknownSends.length > 0 ? unknownSends : ['无发送结果待核邮件'],
        revocations,
        packageMetadata: metadata,
      };

      entity.record.handover = handover;
      entity.record.changes.unshift(
        `${stoppedAt} · 停用已生效（bot fencing_epoch=${nextBotEpoch}，吊销绑定凭证 ${revokedBindingTokenCount} 条；岗位邮箱 ${entity.record.mailbox} 仍可人工收发）`,
      );
      await store.saveBot(entity);

      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'bot.stop_and_handover',
        resourceType: 'bot_identity',
        resourceId: entity.record.id,
        payload: {
          botFencingEpoch: nextBotEpoch,
          revokedBindingTokenCount,
          revokedGatewayCredentialCount,
          revokedCertCount,
          clearedDelegations,
          ogwConfirmed,
          hasUnconfirmedChannels: hasUnconfirmed,
          packageId: pkgId,
        },
      });

      const validatedHandover = HandoverRecordSchema.parse(handover);
      const stopPayload = {
        ...validatedHandover,
        ...(enforced(store) ? { ogwConfirmed } : {}),
        overallRevocationStatus: hasUnconfirmed ? 'unknown_channels_pending' : 'all_confirmed',
        revocations: validatedHandover.revocations.map((ch) => ({
          ...ch,
          status:
            ch.state === 'revoked_confirmed'
              ? 'confirmed'
              : ch.state === 'not_applicable'
                ? 'not_applicable'
                : 'unknown',
        })),
      };
      if (stopPayload.overallRevocationStatus === 'all_confirmed') {
        await idem.claim?.complete(200, stopPayload);
      } else {
        await idem.claim?.release();
      }
      return reply.code(200).send(stopPayload);
    } finally {
      await idem.claim?.release();
    }
  };

  app.post<{ Params: { id: string } }>('/api/v1/bots/:id/stop-and-handover', handleStopAndHandover);
  app.post<{ Params: { id: string } }>('/api/v1/bots/:id/stop', handleStopAndHandover);

  // V2.2: Issue or rotate standard X.509 / SSL certificate for an active Bot (manager-only; ops_admin 403)
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/certificate/issue',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot 加密证书签发')) return;

      if (!isApprovalManager(auth.principal)) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          message: '仅企业管理员（manager）有权为 Bot 签发或轮换 X.509 加密证书',
        });
      }

      const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!entity) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
      }

      const idem = await acquireIdempotencySlot({
        store,
        scope: auth.scope,
        request,
        reply,
        routeKey: `POST:/api/v1/bots/${entity.record.id}/certificate/issue`,
        body: request.body,
        inProgressTtlMs: idempotencyInProgressTtlMs,
      });
      if (idem.handled) return;

      try {
        if (entity.record.status !== 'active') {
          return reply.code(409).send({
            code: 'HTTP_ERROR',
            message: `仅运行中的 Bot 可签发/轮换加密证书，当前状态为「${entity.record.status}」`,
          });
        }

        const { stored, publicInfo } = issueBotX509Certificate({
          botId: entity.record.id,
          botName: entity.record.name,
          orgName: entity.record.org,
          mailbox: entity.record.mailbox,
          tenantId: entity.tenantId,
          legalEntityId: entity.legalEntityId,
          projectId: entity.projectId,
        });
        await store.saveBotCertificate(stored);
        entity.record.certificate = publicInfo;
        entity.record.changes.unshift(
          `刚刚 · 经 ${auth.principal.name} 签发/轮换标准 X.509 加密证书（指纹 ${publicInfo.sha256Fingerprint.slice(0, 23)}…）`,
        );
        await store.saveBot(entity);

        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: 'bot.certificate.issued',
          resourceType: 'bot_certificate',
          resourceId: stored.certId,
          payload: {
            botId: entity.record.id,
            serialNumber: stored.serialNumber,
            algorithm: stored.algorithm,
            sha256Fingerprint: stored.sha256Fingerprint,
          },
        });

        const certPayload = BotCertificatePublicInfoSchema.parse(publicInfo);
        await idem.claim?.complete(200, certPayload);
        return reply.code(200).send(certPayload);
      } finally {
        await idem.claim?.release();
      }
    },
  );

  // V2.2: Real cryptographic challenge-response handshake verification (rejects revoked/stopped Bots with 409)
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/certificate/handshake',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot 密钥握手验证')) return;

      const parsed = z
        .object({
          challenge: z.string().trim().min(16, '随机挑战串长度至少为 16 个字符').max(256),
        })
        .safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: parsed.error.issues[0]?.message || '握手挑战串参数无效',
        });
      }

      const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!entity) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
      }
      if (entity.record.status !== 'active') {
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: '证书已吊销，握手验证失败（该 Bot 已停用或尚未获批生效）',
        });
      }

      const activeCert = await store.getActiveBotCertificate(auth.scope, entity.record.id);
      if (!activeCert || activeCert.status !== 'active') {
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: '证书已吊销，握手验证失败（未找到该 Bot 的有效加密证书）',
        });
      }

      let result: ReturnType<typeof executeBotCertificateHandshake>;
      try {
        result = executeBotCertificateHandshake(activeCert, parsed.data.challenge);
      } catch (err) {
        if (err instanceof BotCertificateCryptoError) {
          if (err.code === 'CERT_EXPIRED' || err.code === 'CERT_NOT_YET_VALID') {
            return reply.code(409).send({
              code: 'HTTP_ERROR',
              message: err.message,
            });
          }
          return reply.code(503).send({
            code: err.code,
            message: err.message,
          });
        }
        throw err;
      }
      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'bot.certificate.handshake',
        resourceType: 'bot_certificate',
        resourceId: activeCert.certId,
        payload: {
          botId: entity.record.id,
          verified: result.verified,
          sha256Fingerprint: result.sha256Fingerprint,
        },
      });

      return reply.code(200).send(BotCertificateHandshakeResultSchema.parse(result));
    },
  );

  // 11h. POST /api/v1/bots/:id/handover/accept
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/handover/accept',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '交接签收')) return;

      const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!entity || !entity.record.handover) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到对应的交接单' });
      }
      entity.record.handover.acceptanceStatus = 'accepted';
      entity.record.handover.acceptedAt = new Date().toISOString();
      entity.record.changes.unshift(
        `刚刚 · 接任人「${entity.record.handover.successorName ?? auth.principal.name}」已签收交接清单`,
      );
      await store.saveBot(entity);
      return reply.code(200).send(HandoverRecordSchema.parse(entity.record.handover));
    },
  );

  // 11i. GET /api/v1/bots/:id/revocations (ops_admin allowed; triple-scoped)
  app.get<{ Params: { id: string } }>('/api/v1/bots/:id/revocations', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;

    const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
    if (!entity) {
      return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
    }
    const validatedRevocations = z
      .array(RevocationChannelItemSchema)
      .parse(entity.record.handover?.revocations ?? []);
    return reply.code(200).send(
      validatedRevocations.map((ch) => ({
        ...ch,
        status:
          ch.state === 'revoked_confirmed'
            ? 'confirmed'
            : ch.state === 'not_applicable'
              ? 'not_applicable'
              : 'unknown',
      })),
    );
  });

  // 11j. Encrypted Offline Handover Bundle Download (.tlpkg) — triple-scoped (blocks cross-tenant/cross-project IDOR)
  app.get<{ Params: { packageFile: string } }>(
    '/api/v1/handovers/:packageFile',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '业务交接密文包下载')) return;

      const packageId = request.params.packageFile.replace(/\.tlpkg$/, '');
      const bundle = await store.getHandoverBundle(auth.scope, packageId);
      if (!bundle) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          message: '未在当前租户/法人/项目作用域内找到指定的离线加密交接包',
        });
      }
      return reply.code(200).send(bundle);
    },
  );

  // Explicitly forbid online browser private-key decryption attempts
  app.post('/api/v1/handovers/decrypt', async (_request, reply) => {
    return reply.code(403).send({
      code: '403_FORBIDDEN',
      message:
        '在线 BFF 与浏览器严禁接收私钥或执行交接包解密，请下载 .tlpkg 并使用离线 torchlink-handover-cli（2-of-3 门限）在离线终端解密',
    });
  });

  // V2.9: Issue or rotate least-privilege Per-Bot MCP/Gateway credential (manager-only; ops_admin 403; SHA-256 only at rest)
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/gateway-token/issue',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot MCP 网关凭据签发')) return;

      if (!isApprovalManager(auth.principal)) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          message: '仅企业审批负责人（manager）有权为 Bot 签发或轮换 MCP 网关凭据',
        });
      }

      const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!entity) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
      }

      const idem = await acquireIdempotencySlot({
        store,
        scope: auth.scope,
        request,
        reply,
        routeKey: `POST:/api/v1/bots/${entity.record.id}/gateway-token/issue`,
        body: request.body,
        inProgressTtlMs: idempotencyInProgressTtlMs,
      });
      if (idem.handled) return;

      try {
        const parsedBody = IssueBotGatewayTokenBodySchema.safeParse(request.body ?? {});
        if (!parsedBody.success) {
          return reply.code(400).send({
            code: 'HTTP_ERROR',
            message: parsedBody.error.issues[0]?.message || '签发 MCP 网关凭据参数无效',
          });
        }

        if (entity.record.status !== 'active') {
          return reply.code(409).send({
            code: 'HTTP_ERROR',
            message: `仅运行中（active）的 Bot 可签发/轮换 MCP 网关凭据，当前状态为「${entity.record.status}」`,
          });
        }

        const issuedAt = new Date().toISOString();
        const label = parsedBody.data?.label?.trim() || 'default';
        const expiresAt = parsedBody.data?.expiresInDays
          ? new Date(
              Date.now() + parsedBody.data.expiresInDays * 24 * 60 * 60 * 1000,
            ).toISOString()
          : undefined;
        const gatewayToken = `tlbot_${crypto.randomBytes(28).toString('base64url')}`;
        const tokenSha256 = crypto
          .createHash('sha256')
          .update(gatewayToken, 'utf8')
          .digest('hex');
        const tokenHint = `tlbot_****${gatewayToken.slice(-4)}`;
        const credentialId = `bgc_${Date.now()}_${crypto.randomBytes(3).toString('hex')}`;

        const issueResult = await store.issueBotGatewayCredentialAtomic(
          {
            credentialId,
            botId: entity.record.id,
            tenantId: entity.tenantId,
            legalEntityId: entity.legalEntityId,
            projectId: entity.projectId,
            tokenSha256,
            tokenHint,
            fencingEpoch: entity.fencingEpoch,
            label,
            issuedBy: auth.principal.principal_id,
            issuedAt,
            ...(expiresAt ? { expiresAt } : {}),
          },
          { revokeExisting: true, revokedAtIso: issuedAt },
        );
        if (!issueResult.ok) {
          return reply.code(issueResult.reason === 'not_found' ? 404 : 409).send({
            code: 'HTTP_ERROR',
            blockedBy: issueResult.reason,
            message: issueResult.message,
          });
        }

        const { credential, revokedCount } = issueResult;

        // P1-1: NEVER call store.saveBot(entity) here — avoid overwriting live lifecycle_state / fencing_epoch
        // with a stale pre-transaction snapshot! GET /api/v1/bots dynamically aggregates bot_gateway_credentials.
        await store.appendAuditEvent({
          scope: auth.scope,
          actorPrincipalId: auth.principal.principal_id,
          eventType: 'bot.gateway_credential.issued',
          resourceType: 'bot_gateway_credential',
          resourceId: credential.credentialId,
          payload: {
            botId: entity.record.id,
            tokenHint,
            label,
            fencingEpoch: credential.fencingEpoch,
            revokedPreviousCount: revokedCount,
            expiresAt: expiresAt ?? null,
          },
        });

        const responsePayload = IssueBotGatewayTokenResultSchema.parse({
          credentialId: credential.credentialId,
          botId: entity.record.id,
          botName: entity.record.name,
          mailbox: entity.record.mailbox,
          fencingEpoch: credential.fencingEpoch,
          gatewayToken,
          tokenHint,
          label,
          issuedAt,
          ...(expiresAt ? { expiresAt } : {}),
          revokedPreviousCount: revokedCount,
          note: '该最小权限 Per-Bot MCP 凭据仅本次展示一次，控制面仅存 SHA-256 摘要；请写入受限权限的本地 MCP 配置文件，Bot 停用或轮换后立即失效。',
        });

        // NEVER persist plaintext gatewayToken into internal_idempotency_keys.response_json!
        const { gatewayToken: _stripped, ...nonSensitivePayload } = responsePayload;
        await idem.claim?.complete(200, {
          ...nonSensitivePayload,
          gatewayTokenRedacted: true,
          idempotentReplay: true,
          note: '该请求为幂等重放响应：明文 MCP 凭据仅首次签发内存态返回一次，控制面绝不落盘明文。',
        });

        return reply.code(200).send(responsePayload);
      } finally {
        await idem.claim?.release();
      }
    },
  );

  // V2.9: Revoke all active Per-Bot MCP/Gateway credentials for a Bot immediately (manager-only; ops_admin 403)
  app.post<{ Params: { id: string } }>(
    '/api/v1/bots/:id/gateway-token/revoke',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, 'Bot MCP 网关凭据吊销')) return;

      if (!isApprovalManager(auth.principal)) {
        return reply.code(403).send({
          code: '403_FORBIDDEN',
          message: '仅企业审批负责人（manager）有权吊销 Bot 的 MCP 网关凭据',
        });
      }

      const entity = await store.getBotByIdOrExternalId(auth.scope, request.params.id);
      if (!entity) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该 Bot' });
      }

      const revokedAt = new Date().toISOString();
      const revokedCount = await store.revokeBotGatewayCredentials(
        auth.scope,
        entity.record.id,
        revokedAt,
      );

      // P1-1: NEVER call store.saveBot(entity) here — avoid overwriting live lifecycle_state / fencing_epoch
      // with a stale snapshot! GET /api/v1/bots dynamically aggregates bot_gateway_credentials.
      await store.appendAuditEvent({
        scope: auth.scope,
        actorPrincipalId: auth.principal.principal_id,
        eventType: 'bot.gateway_credential.revoked',
        resourceType: 'bot_identity',
        resourceId: entity.record.id,
        payload: {
          botId: entity.record.id,
          revokedCount,
          revokedAt,
        },
      });

      return reply.code(200).send(
        RevokeBotGatewayTokensResultSchema.parse({
          botId: entity.record.id,
          revokedCount,
          revokedAt,
          message: `已立即吊销「${entity.record.name}」的全部 MCP 网关凭据（共 ${revokedCount} 条）`,
        }),
      );
    },
  );
}
