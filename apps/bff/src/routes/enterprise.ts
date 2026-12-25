import type { FastifyInstance } from 'fastify';
import {
  EnterpriseProfileSchema,
  PublicEnterpriseCardSchema,
  SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
  UpdateEnterpriseProfileInputSchema,
  type EnterpriseProfile,
} from '@torchlink/core-sdk';
import {
  authenticateRequest,
  forbidOpsAdminSensitiveRead,
  isApprovalManager,
  type SecurityOptions,
} from '../auth/security';
import type { BffStore } from '../store/types';

export interface EnterpriseRouteDeps {
  store: BffStore;
  security: SecurityOptions;
}

export function registerEnterpriseRoutes(
  app: FastifyInstance,
  deps: EnterpriseRouteDeps,
): void {
  const { store, security } = deps;

  // GET /api/v1/enterprise/profile (authenticated; ops_admin allowed to read non-sensitive org config)
  app.get('/api/v1/enterprise/profile', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;

    const profile = await store.getEnterpriseProfile(
      auth.scope.tenantId,
      auth.scope.legalEntityId,
    );
    return reply.code(200).send(EnterpriseProfileSchema.parse(profile));
  });

  // PUT /api/v1/enterprise/profile (STRICTLY manager-only; operator & ops_admin receive 403)
  app.put('/api/v1/enterprise/profile', async (request, reply) => {
    const auth = await authenticateRequest(request, reply, store, security);
    if (!auth) return;
    if (forbidOpsAdminSensitiveRead(auth, reply, '企业身份名片配置')) return;

    if (!isApprovalManager(auth.principal)) {
      return reply.code(403).send({
        code: '403_FORBIDDEN',
        message: '仅企业管理员（manager）有权修改企业对外身份名片配置',
      });
    }

    const parsed = UpdateEnterpriseProfileInputSchema.safeParse(request.body);
    if (!parsed.success) {
      return reply.code(400).send({
        code: 'HTTP_ERROR',
        message: parsed.error.issues[0]?.message || '企业对外身份名片参数无效',
      });
    }

    const existing = await store.getEnterpriseProfile(
      auth.scope.tenantId,
      auth.scope.legalEntityId,
    );
    const resolvedDomain = parsed.data.botSubdomain || existing.botSubdomain;
    const updated: EnterpriseProfile = EnterpriseProfileSchema.parse({
      ...existing,
      ...parsed.data,
      botSubdomain: resolvedDomain,
      publicDirectoryUrl:
        parsed.data.botSubdomain && parsed.data.botSubdomain !== existing.botSubdomain
          ? `https://${resolvedDomain}/enterprise-card`
          : existing.publicDirectoryUrl,
      cardDesign: parsed.data.cardDesign ?? existing.cardDesign,
      selfAssertedDisclaimer: SELF_ASSERTED_ENTERPRISE_DISCLAIMER,
      updatedAt: new Date().toISOString(),
    });

    let saved: EnterpriseProfile;
    try {
      saved = await store.saveEnterpriseProfile(
        auth.scope.tenantId,
        auth.scope.legalEntityId,
        updated,
      );
    } catch (err) {
      const pgCode =
        err && typeof err === 'object' && 'code' in err ? String((err as { code?: unknown }).code) : '';
      if (pgCode === '23505') {
        return reply.code(409).send({
          code: 'HTTP_ERROR',
          message: `企业 Bot 独立域名「${updated.botSubdomain}」已被其他企业主体占用，请更换域名`,
        });
      }
      throw err;
    }

    await store.appendAuditEvent({
      scope: auth.scope,
      actorPrincipalId: auth.principal.principal_id,
      eventType: 'enterprise_profile.updated',
      resourceType: 'enterprise_profile',
      resourceId: `${auth.scope.tenantId}:${auth.scope.legalEntityId}`,
      payload: {
        orgName: saved.orgName,
        botSubdomain: saved.botSubdomain,
        independentVerifyPhone: saved.independentVerifyPhone,
      },
    });

    return reply.code(200).send(EnterpriseProfileSchema.parse(saved));
  });

  // GET /api/v1/public/enterprise-card/:botSubdomain
  // Public unauthenticated read-only minimal-disclosure E2 self-asserted card (ZERO internal privacy fields)
  app.get<{ Params: { botSubdomain: string } }>(
    '/api/v1/public/enterprise-card/:botSubdomain',
    async (request, reply) => {
      // P1-4: Fastify already decodes route params; validate strict domain allowlist (never throw URIError 500)
      const subdomain = String(request.params.botSubdomain ?? '').trim().toLowerCase();
      if (
        !subdomain ||
        !/^[a-z0-9.-]{3,253}$/.test(subdomain) ||
        subdomain.includes('..') ||
        subdomain.startsWith('.') ||
        subdomain.endsWith('.') ||
        subdomain.startsWith('-') ||
        subdomain.endsWith('-')
      ) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: '域名参数格式不合法，请提供有效的企业 Bot 独立域名',
        });
      }

      const found = await store.findEnterpriseProfileBySubdomain(subdomain);
      if (!found) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          message: '未找到该域名对应的企业公开自述目录',
        });
      }

      const bots = await store.listBotsByLegalEntity(found.tenantId, found.legalEntityId);
      // P1-1: Public minimal disclosure — expose ONLY active / revoking / revoked Bots (NEVER pending_approval drafts)
      const publicBots = bots.filter((b) => b.record.status !== 'pending_approval');

      const card = PublicEnterpriseCardSchema.parse({
        orgName: found.profile.orgName,
        legalEntityName: found.profile.legalEntityName,
        botSubdomain: found.profile.botSubdomain,
        officialWebsite: found.profile.officialWebsite,
        independentVerifyPhone: found.profile.independentVerifyPhone,
        verifyPhoneSource: found.profile.verifyPhoneSource,
        publicStatement: found.profile.publicStatement,
        defaultBotBoundaryNote: found.profile.defaultBotBoundaryNote,
        publicDirectoryUrl: found.profile.publicDirectoryUrl,
        selfAssertedDisclaimer: found.profile.selfAssertedDisclaimer,
        bots: publicBots.map((b) => ({
          name: b.record.name,
          role: b.record.role,
          mailbox: b.record.mailbox,
          status: b.record.status,
          e2Note: b.record.e2PublicCard.selfAssertedNote,
        })),
      });

      return reply.code(200).send(card);
    },
  );
}
