import crypto from 'node:crypto';
import type { FastifyInstance } from 'fastify';
import { z } from 'zod';
import { ContactRecordSchema, type ContactGroup, type ContactRecord } from '@torchlink/core-sdk';
import {
  authenticateRequest,
  forbidOpsAdminSensitiveRead,
  type SecurityOptions,
} from '../auth/security';
import type { BffStore } from '../store/types';

export interface ContactsRouteDeps {
  store: BffStore;
  security: SecurityOptions;
}

const AddIdentifierBodySchema = z.object({
  email: z.string().trim().min(3),
  effectiveFrom: z.string().trim().min(4),
  note: z.string().optional(),
});

const ReviewIdentifierBodySchema = z.object({
  decision: z.enum(['approve_primary', 'unlink']),
});

export function registerContactsRoutes(app: FastifyInstance, deps: ContactsRouteDeps): void {
  const { store, security } = deps;

  // 10a. GET /api/v1/contacts (supports 3 groups: vendor | internal_bot | bot, plus all)
  app.get<{ Querystring: { group?: ContactGroup; search?: string } }>(
    '/api/v1/contacts',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '供应商联系人与商业往来')) return;

      const [storedContacts, scopeBots] = await Promise.all([
        store.listContacts(auth.scope),
        store.listBots(auth.scope),
      ]);

      // V2.2: Dynamically project active Bots within the SAME legal entity & project into `internal_bot` group
      const internalBotContacts: ContactRecord[] = scopeBots
        .filter((b) => b.record.status === 'active')
        .map((b) => ({
          id: `c_intbot_${b.record.id}`,
          group: 'internal_bot' as const,
          kind: 'internal_bot' as const,
          internalBotId: b.record.id,
          name: b.record.name,
          org: b.record.org,
          roleLabel: `${b.record.role}（本企业内部）`,
          identifiers: [
            {
              id: `id_intbot_${b.record.id}`,
              email: b.record.mailbox,
              status: 'primary' as const,
              effectiveFrom: b.record.since.slice(0, 10) || '2026-12-18',
              verifiedByReview: true,
              note: '本企业同法人已启用内部 Bot，支持断外链安全内部转发',
            },
          ],
          independentVerificationPhone: b.record.businessCard?.verifyPhone
            ? {
                number: b.record.businessCard.verifyPhone,
                source: '本企业对外公开核验总机',
              }
            : undefined,
          regularPhones: [],
          verificationLevel: 'E2' as const,
          verifyLabel: '本企业内部 Bot',
          verifyEvidence: [
            `企业内部编号：${b.record.internalId}`,
            `授权人：${b.record.approver}`,
            `独立邮箱：${b.record.mailbox}`,
          ],
          tags: ['本企业内部', b.record.role],
          note: `本企业内部协同 Bot，仅限同法人/同项目内部协作；跨法人主体绝不混入。`,
        }));

      const all = [...storedContacts, ...internalBotContacts];
      const group = request.query.group || 'all';
      const q = (request.query.search || '').trim().toLowerCase();

      const filtered = all.filter((c) => {
        if (group !== 'all' && c.group !== group) return false;
        if (q) {
          const hay = [
            c.name,
            c.org,
            c.roleLabel ?? '',
            c.note,
            ...c.identifiers.map((i) => i.email),
            ...c.tags,
          ]
            .join(' ')
            .toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      return reply.code(200).send(z.array(ContactRecordSchema).parse(filtered));
    },
  );

  // 10b. POST /api/v1/contacts/:id/identifiers
  app.post<{ Params: { id: string } }>(
    '/api/v1/contacts/:id/identifiers',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '联系人邮箱变更')) return;

      const parsed = AddIdentifierBodySchema.safeParse(request.body);
      if (!parsed.success || !parsed.data.email.includes('@')) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: '请输入有效的邮箱地址',
        });
      }

      const contact = await store.getContact(auth.scope, request.params.id);
      if (!contact) {
        return reply.code(404).send({
          code: 'HTTP_ERROR',
          message: '未找到该联系人',
        });
      }

      contact.identifiers.push({
        id: `id_${Date.now()}_${crypto.randomBytes(2).toString('hex')}`,
        email: parsed.data.email,
        status: 'pending_review',
        effectiveFrom: parsed.data.effectiveFrom,
        verifiedByReview: false,
        note: parsed.data.note || '待独立复核后方可设为当前投递邮箱',
      });

      const saved = await store.saveContact(auth.scope, contact);
      return reply.code(200).send(ContactRecordSchema.parse(saved));
    },
  );

  // 10c. POST /api/v1/contacts/:id/identifiers/:identifierId/review
  app.post<{ Params: { id: string; identifierId: string } }>(
    '/api/v1/contacts/:id/identifiers/:identifierId/review',
    async (request, reply) => {
      const auth = await authenticateRequest(request, reply, store, security);
      if (!auth) return;
      if (forbidOpsAdminSensitiveRead(auth, reply, '联系人邮箱复核')) return;

      const parsed = ReviewIdentifierBodySchema.safeParse(request.body);
      if (!parsed.success) {
        return reply.code(400).send({
          code: 'HTTP_ERROR',
          message: '复核决策参数无效',
        });
      }

      const contact = await store.getContact(auth.scope, request.params.id);
      if (!contact) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该联系人' });
      }

      const target = contact.identifiers.find((i) => i.id === request.params.identifierId);
      if (!target) {
        return reply.code(404).send({ code: 'HTTP_ERROR', message: '未找到该邮箱记录' });
      }

      if (parsed.data.decision === 'unlink') {
        // Forbid removing the last verified active identifier
        const verifiedOthers = contact.identifiers.filter(
          (i) => i.id !== request.params.identifierId && i.verifiedByReview,
        );
        if (target.verifiedByReview && verifiedOthers.length === 0) {
          return reply.code(400).send({
            code: 'HTTP_ERROR',
            message: '不可解除最后一个已复核有效邮箱（防止误投递至未复核地址）',
          });
        }

        contact.identifiers = contact.identifiers.filter(
          (i) => i.id !== request.params.identifierId,
        );
        if (target.status === 'primary') {
          const nextPrimary = contact.identifiers.find((i) => i.verifiedByReview);
          if (nextPrimary) {
            nextPrimary.status = 'primary';
            nextPrimary.effectiveUntil = undefined;
          }
        }
        const saved = await store.saveContact(auth.scope, contact);
        return reply.code(200).send(ContactRecordSchema.parse(saved));
      }

      for (const ident of contact.identifiers) {
        if (ident.status === 'primary') {
          ident.status = 'historical';
          ident.effectiveUntil = target.effectiveFrom;
        }
      }
      target.status = 'primary';
      target.verifiedByReview = true;
      target.note = '已通过独立复核，关联历史往来并启用为当前投递邮箱';

      const saved = await store.saveContact(auth.scope, contact);
      return reply.code(200).send(ContactRecordSchema.parse(saved));
    },
  );
}
