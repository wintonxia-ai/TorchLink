import type { FastifyInstance, FastifyRequest } from 'fastify';
import { z } from 'zod';
import { authenticateRequest, isOpsAdmin, timingSafeSecretEqual, type SecurityOptions } from '../auth/security';
import type { BffStore } from '../store/types';
import type { Operation } from '../store/bot-inbound-webhooks';
import type { BotInbound } from '../webhooks/bot-inbound';

const root = '/api/v1/bots/:botId/inbound-webhook';
const forbidden = /^(authorization|x-(bot-|torchlink-host-|tenant-|user-|project-|legal-|target-|scope|webhook))/i;
const save = z.object({ url: z.string() }).strict();
const disable = z.object({ enabled: z.literal(false) }).strict();

export async function registerBotInbound(
  app: FastifyInstance,
  store: BffStore,
  security: SecurityOptions,
  service?: BotInbound,
) {
  await app.register(async plugin => {
    const context = new WeakMap<FastifyRequest, Operation>();
    plugin.setErrorHandler((error, _req, reply) => {
      const code = (error as { statusCode?: number })?.statusCode;
      reply.code(code === 413 || code === 415 || code === 400 ? code : 500).send();
    });
    plugin.addHook('onSend', async (_req, reply, payload) => {
      reply.header('Cache-Control', 'no-store');
      if (reply.statusCode >= 400) return '';
      return payload;
    });
    plugin.addHook('onRequest', async (req, reply) => {
      const h = req.headers;
      if (Object.keys(h).some(name => forbidden.test(name))) return reply.code(403).send();
      const auth = await authenticateRequest(req, reply, store, security);
      if (!auth) return reply;
      const { scope, session, principal } = auth;
      const { tenantId, legalEntityId, projectId } = scope;
      const write = req.method !== 'GET';
      if (h['sec-fetch-site'] && h['sec-fetch-site'] !== 'same-origin') return reply.code(403).send();
      const same = security.allowedOrigins?.some(origin => {
        try {
          const url = new URL(origin);
          return url.origin === origin && url.host === h.host &&
            (url.protocol === 'https:' ||
              (url.protocol === 'http:' && ['localhost', '127.0.0.1'].includes(url.hostname))) &&
            (h.origin === origin || (!write && h.origin === undefined && h['sec-fetch-site'] === 'same-origin'));
        } catch {
          return false;
        }
      });
      const csrf = h['x-csrf-token'];
      if (!same || auth.authSource !== 'cookie_session' || session.authMode !== 'httponly_cookie' ||
          principal.primaryRole !== 'manager' || isOpsAdmin(principal) ||
          session.tenantId !== tenantId || session.legalEntityId !== legalEntityId ||
          !principal.authorized_project_ids.includes(projectId) ||
          (write && (typeof csrf !== 'string' || !timingSafeSecretEqual(csrf, session.csrfToken)))) {
        return reply.code(403).send();
      }
      const { botId } = req.params as { botId: string };
      if (!/^[a-zA-Z0-9_-]{1,128}$/.test(botId) || req.url.includes('?')) return reply.code(400).send();
      if (write && !h['if-match']) return reply.code(428).send();
      const input = req.method === 'PUT' || req.method === 'PATCH';
      const body = h['transfer-encoding'] || Number(h['content-length']);
      if (Number(h['content-length']) > 4096) return reply.code(413).send();
      if (body && !/^application\/json(?:\s*;|$)/i.test(h['content-type'] ?? '')) return reply.code(415).send();
      if (!input && body) return reply.code(400).send();
      context.set(req, {
        key: [tenantId, legalEntityId, projectId, botId],
        session: session.sessionId,
        match: h['if-match'],
        method: req.method,
      });
    });
    for (const method of ['GET', 'PUT', 'PATCH', 'DELETE', 'POST'] as const) {
      plugin.route({
        method,
        url: method === 'POST' ? `${root}/test` : root,
        exposeHeadRoute: false,
        bodyLimit: 4096,
        async handler(req, reply) {
          const op = context.get(req);
          if (!op || !service) return reply.code(503).send();
          const parsed = method === 'PUT' ? save.safeParse(req.body) : undefined;
          if ((parsed && !parsed.success) || (method === 'PATCH' && !disable.safeParse(req.body).success)) {
            return reply.code(400).send();
          }
          try {
            const { etag, view } = await service.manage(op, parsed?.success ? parsed.data.url : undefined);
            return reply.header('ETag', etag).send(view);
          } catch (code) {
            return reply.code(typeof code === 'number' ? code : 500).send();
          }
        },
      });
    }
  });
}
