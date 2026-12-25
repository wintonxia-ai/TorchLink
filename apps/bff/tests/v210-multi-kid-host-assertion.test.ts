// @vitest-environment node
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  createBffServer,
  loadHostAssertionVerificationConfigFromEnv,
  parseHostAssertionPublicKeysJson,
  parseStalwartServiceAuthByMailboxJson,
  signHostAssertionJwt,
  StalwartKernelAdapter,
  validateEd25519PublicKeyPem,
} from '../src';
import { computeDeterministicDigest } from '@torchlink/core-sdk';
import { InMemoryTransactionalStore } from '../src/store/in-memory-store';

const KID_LOCAL = 'host-ed25519-v1';
const KID_PROD = 'host-ed25519-v2';
const TEST_HS256_SECRET = 'torchlink-v210-hs256-fallback-secret-32chars!';

function makeEd25519Pair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  return {
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
  };
}

function makeRsaPublicKeyPem(): string {
  const { publicKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
  return publicKey.export({ type: 'spki', format: 'pem' }).toString();
}

function nowSec(): number {
  return Math.floor(Date.now() / 1000);
}

describe('TorchLink V2.10: Multi-kid Ed25519 Host Assertion + Production Tenant External/Member Mailbox Hardening', () => {
  const tempDirs: string[] = [];
  const servers: http.Server[] = [];

  afterEach(async () => {
    while (servers.length > 0) {
      const s = servers.pop();
      if (s) {
        await new Promise<void>((resolve) => s.close(() => resolve()));
      }
    }
    while (tempDirs.length > 0) {
      const dir = tempDirs.pop();
      if (dir) {
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  function writeTempPem(filename: string, content: string): string {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'torchlink-v210-'));
    tempDirs.push(dir);
    const filePath = path.join(dir, filename);
    fs.writeFileSync(filePath, content, 'utf8');
    return filePath;
  }

  it('supports coexisting multi-kid Ed25519 public keys (local + prod), enforces jti replay (401), blocks cross-key confusion (401), unknown kid (401), missing kid (401), and iss/aud allowlists', async () => {
    const localKey = makeEd25519Pair();
    const prodKey = makeEd25519Pair();
    const localPemPath = writeTempPem('torchling-local.pub.pem', localKey.publicKeyPem);
    const prodPemPath = writeTempPem('torchling-prod.pub.pem', prodKey.publicKeyPem);

    // Load via BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON (file paths + iss/aud allowlists)
    const envConfig = loadHostAssertionVerificationConfigFromEnv({
      BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: JSON.stringify({
        [KID_LOCAL]: localPemPath,
        [KID_PROD]: prodPemPath,
      }),
      BFF_HOST_ASSERTION_ALLOWED_ISSUERS: 'https://company.example,http://127.0.0.1:53134',
      BFF_HOST_ASSERTION_ALLOWED_AUDIENCES: 'https://link.company.example',
    });

    const { app } = await createBffServer({
      security: envConfig,
    });

    const t = nowSec();
    const baseClaims = {
      sub: 'usr_prod_01',
      tenantId: 'org_demo_acme',
      legalEntityId: 'le_demo_acme',
      projectId: 'space:sp_prod_01',
      roles: ['manager'],
      email: 'alice@acme.example',
      displayName: '徐管理',
      iss: 'http://127.0.0.1:53134',
      aud: 'https://link.company.example',
      iat: t,
      exp: t + 45,
    };

    // 1. Local kid signed with local private key -> 200; replay -> 401
    const localJwt = signHostAssertionJwt(
      { ...baseClaims, jti: `jti_local_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: localKey.privateKeyPem, kid: KID_LOCAL },
    );
    const localRes1 = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': localJwt },
    });
    expect(localRes1.statusCode).toBe(200);
    expect(localRes1.json().user.name).toBe('徐管理');

    const localReplay = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': localJwt },
    });
    expect(localReplay.statusCode).toBe(401);

    // 2. Prod kid signed with prod private key -> 200; replay -> 401
    const prodJwt = signHostAssertionJwt(
      {
        ...baseClaims,
        iss: 'https://company.example',
        jti: `jti_prod_${crypto.randomUUID()}`,
      },
      { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_PROD },
    );
    const prodRes1 = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': prodJwt },
    });
    expect(prodRes1.statusCode).toBe(200);

    const prodReplay = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': prodJwt },
    });
    expect(prodReplay.statusCode).toBe(401);

    // 3. Key confusion: header declares KID_LOCAL, but signed with prodKey.privateKeyPem -> STRICTLY 401 (ZERO cross-key fallback!)
    const confusedJwt1 = signHostAssertionJwt(
      { ...baseClaims, jti: `jti_confused_1_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_LOCAL },
    );
    const confusedRes1 = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': confusedJwt1 },
    });
    expect(confusedRes1.statusCode).toBe(401);

    // Reverse confusion: header declares KID_PROD, signed with localKey.privateKeyPem -> STRICTLY 401
    const confusedJwt2 = signHostAssertionJwt(
      { ...baseClaims, jti: `jti_confused_2_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: localKey.privateKeyPem, kid: KID_PROD },
    );
    const confusedRes2 = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': confusedJwt2 },
    });
    expect(confusedRes2.statusCode).toBe(401);

    // 4. Unknown kid (even when signed with a valid private key) -> STRICTLY 401
    const unknownKidJwt = signHostAssertionJwt(
      { ...baseClaims, jti: `jti_unknown_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: 'torchling-unknown-2099' },
    );
    const unknownKidRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': unknownKidJwt },
    });
    expect(unknownKidRes.statusCode).toBe(401);

    // Prototype-chain keys (__proto__, toString, constructor), empty string, whitespace-padded, and non-string kids -> STRICTLY 401
    for (const badKid of ['__proto__', 'toString', 'constructor'] as const) {
      const protoKidJwt = signHostAssertionJwt(
        { ...baseClaims, jti: `jti_proto_${badKid}_${crypto.randomUUID()}` },
        { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: badKid },
      );
      const protoKidRes = await app.inject({
        method: 'GET',
        url: '/api/v1/auth/session',
        headers: { 'x-torchlink-host-assertion': protoKidJwt },
      });
      expect(protoKidRes.statusCode).toBe(401);
    }

    const signRawHeaderJwt = (headerObj: Record<string, unknown>) => {
      const headerB64 = Buffer.from(JSON.stringify(headerObj), 'utf8').toString('base64url');
      const payloadB64 = Buffer.from(
        JSON.stringify({ ...baseClaims, jti: `jti_rawhdr_${crypto.randomUUID()}` }),
        'utf8',
      ).toString('base64url');
      const signingInput = `${headerB64}.${payloadB64}`;
      const sig = crypto.sign(null, Buffer.from(signingInput, 'utf8'), prodKey.privateKeyPem);
      return `${signingInput}.${sig.toString('base64url')}`;
    };

    for (const badHeader of [
      { alg: 'EdDSA', typ: 'JWT', kid: '' },
      { alg: 'EdDSA', typ: 'JWT', kid: ` ${KID_PROD} ` },
      { alg: 'EdDSA', typ: 'JWT', kid: 12345 },
      { alg: 'EdDSA', typ: 'JWT', kid: null },
      { alg: 'EdDSA', typ: 'JWT', kid: ['array'] },
    ]) {
      const badKidHeaderRes = await app.inject({
        method: 'GET',
        url: '/api/v1/auth/session',
        headers: { 'x-torchlink-host-assertion': signRawHeaderJwt(badHeader) },
      });
      expect(badKidHeaderRes.statusCode).toBe(401);
    }

    // 5. Missing kid when ONLY multi-kid map is configured (no legacy single key) -> FAIL-CLOSED 401!
    const kidlessJwt = signHostAssertionJwt(
      { ...baseClaims, jti: `jti_kidless_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: localKey.privateKeyPem },
    );
    const kidlessRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': kidlessJwt },
    });
    expect(kidlessRes.statusCode).toBe(401);

    // 6. Disallowed iss / aud -> STRICTLY 401
    const badIssJwt = signHostAssertionJwt(
      {
        ...baseClaims,
        iss: 'https://evil.example',
        jti: `jti_bad_iss_${crypto.randomUUID()}`,
      },
      { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_PROD },
    );
    const badIssRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': badIssJwt },
    });
    expect(badIssRes.statusCode).toBe(401);

    const badAudJwt = signHostAssertionJwt(
      {
        ...baseClaims,
        aud: 'https://other-service.example',
        jti: `jti_bad_aud_${crypto.randomUUID()}`,
      },
      { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_PROD },
    );
    const badAudRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': badAudJwt },
    });
    expect(badAudRes.statusCode).toBe(401);

    await app.close();
  });

  it('preserves 100% backward compatibility with single BFF_HOST_ASSERTION_PUBLIC_KEY_PATH + HS256 secret and controlled kidless fallback', async () => {
    const legacyKey = makeEd25519Pair();
    const prodKey = makeEd25519Pair();
    const legacyPemPath = writeTempPem('legacy-single.pub.pem', legacyKey.publicKeyPem);

    // Layer single legacy public key path + multi-kid inline PEM map + HS256 secret
    const configWithFallback = loadHostAssertionVerificationConfigFromEnv({
      BFF_HOST_ASSERTION_HS256_SECRET: TEST_HS256_SECRET,
      BFF_HOST_ASSERTION_PUBLIC_KEY_PATH: legacyPemPath,
      BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: JSON.stringify({
        [KID_PROD]: prodKey.publicKeyPem,
      }),
    });

    const { app } = await createBffServer({ security: configWithFallback });
    const t = nowSec();
    const claims = {
      sub: 'usr_compat',
      tenantId: 'org_compat',
      legalEntityId: 'le_compat',
      projectId: 'space:sp_compat',
      roles: ['operator'],
      iat: t,
      exp: t + 30,
    };

    // Kidless JWT signed with legacy single key succeeds (backward compatible)
    const legacyKidlessJwt = signHostAssertionJwt(
      { ...claims, jti: `jti_leg_kidless_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: legacyKey.privateKeyPem },
    );
    const legacyRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': legacyKidlessJwt },
    });
    expect(legacyRes.statusCode).toBe(200);

    // JWT with unknown kid NEVER falls back to legacy single key (even if signed by legacy private key!)
    const unknownKidSignedByLegacy = signHostAssertionJwt(
      { ...claims, jti: `jti_leg_unknown_kid_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: legacyKey.privateKeyPem, kid: 'unregistered-kid' },
    );
    const unknownRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': unknownKidSignedByLegacy },
    });
    expect(unknownRes.statusCode).toBe(401);

    // Multi-kid prod JWT succeeds via inline PEM in BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON
    const prodJwt = signHostAssertionJwt(
      { ...claims, jti: `jti_inline_prod_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_PROD },
    );
    const prodRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': prodJwt },
    });
    expect(prodRes.statusCode).toBe(200);

    // HS256 secret (BFF_HOST_ASSERTION_HS256_SECRET) still succeeds
    const hsJwt = signHostAssertionJwt(
      { ...claims, jti: `jti_hs256_${crypto.randomUUID()}` },
      { alg: 'HS256', secret: TEST_HS256_SECRET },
    );
    const hsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': hsJwt },
    });
    expect(hsRes.statusCode).toBe(200);

    await app.close();

    // When BFF_HOST_ASSERTION_DISABLE_KIDLESS_FALLBACK=true, kidless JWT MUST fail closed (401)
    const configNoFallback = loadHostAssertionVerificationConfigFromEnv({
      BFF_HOST_ASSERTION_PUBLIC_KEY_PATH: legacyPemPath,
      BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: JSON.stringify({
        [KID_PROD]: prodKey.publicKeyPem,
      }),
      BFF_HOST_ASSERTION_DISABLE_KIDLESS_FALLBACK: 'true',
    });
    const { app: strictApp } = await createBffServer({ security: configNoFallback });
    const blockedKidlessJwt = signHostAssertionJwt(
      { ...claims, jti: `jti_blocked_kidless_${crypto.randomUUID()}` },
      { alg: 'EdDSA', privateKeyPem: legacyKey.privateKeyPem },
    );
    const blockedRes = await strictApp.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': blockedKidlessJwt },
    });
    expect(blockedRes.statusCode).toBe(401);
    await strictApp.close();
  });

  it('fails closed at startup on malformed JSON, missing PEM file, invalid PEM, non-Ed25519 (RSA) key, or private key PEM', async () => {
    const edKey = makeEd25519Pair();
    const rsaPubPem = makeRsaPublicKeyPem();

    // 1. Malformed JSON
    expect(() =>
      loadHostAssertionVerificationConfigFromEnv({
        BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: '{not-valid-json',
      }),
    ).toThrow(/Fail-closed startup abort/);

    // 2. Non-object JSON or empty object
    expect(() => parseHostAssertionPublicKeysJson('["not-an-object"]')).toThrow(
      /Fail-closed startup abort/,
    );
    expect(() =>
      loadHostAssertionVerificationConfigFromEnv({
        BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: '{}',
      }),
    ).toThrow(/Fail-closed startup abort/);

    // 3. Missing file path
    expect(() =>
      loadHostAssertionVerificationConfigFromEnv({
        BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: JSON.stringify({
          [KID_PROD]: '/nonexistent/path/torchling-prod-assertion.pub.pem',
        }),
      }),
    ).toThrow(/公钥文件读取失败/);

    // 4. Invalid PEM content
    expect(() =>
      loadHostAssertionVerificationConfigFromEnv({
        BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: JSON.stringify({
          [KID_PROD]: '-----BEGIN PUBLIC KEY-----\nINVALID_GARBAGE\n-----END PUBLIC KEY-----',
        }),
      }),
    ).toThrow(/不是合法的公钥 PEM/);

    // 5. Non-Ed25519 key (RSA public key rejected!)
    const rsaPath = writeTempPem('rsa-not-ed25519.pub.pem', rsaPubPem);
    expect(() =>
      loadHostAssertionVerificationConfigFromEnv({
        BFF_HOST_ASSERTION_PUBLIC_KEYS_JSON: JSON.stringify({
          [KID_PROD]: rsaPath,
        }),
      }),
    ).toThrow(/必须为 Ed25519 公钥/);

    // 6. Private key PEM accidentally placed in public key config -> rejected fail-closed!
    expect(() => validateEd25519PublicKeyPem(edKey.privateKeyPem, 'test')).toThrow(/私钥 PEM/);

    // 7. Programmatic createBffServer rejects invalid PEM fail-closed
    await expect(
      createBffServer({
        security: {
          hostAssertionPublicKeysByKid: {
            [KID_PROD]: rsaPubPem,
          },
        },
      }),
    ).rejects.toThrow(/必须为 Ed25519 公钥/);

    // 8. P2-3: parseStalwartServiceAuthByMailboxJson fails closed on malformed JSON, non-object, empty value, or proto key
    expect(() => parseStalwartServiceAuthByMailboxJson('{bad-json')).toThrow(
      /Fail-closed startup abort/,
    );
    expect(() => parseStalwartServiceAuthByMailboxJson('["not-an-object"]')).toThrow(
      /Fail-closed startup abort/,
    );
    expect(() =>
      parseStalwartServiceAuthByMailboxJson(JSON.stringify({ 'qa-lead@company.example': '' })),
    ).toThrow(/Fail-closed startup abort/);
    expect(() =>
      parseStalwartServiceAuthByMailboxJson('{"__proto__":"Basic dGVzdDp0ZXN0"}'),
    ).toThrow(/Fail-closed startup abort/);
    expect(
      parseStalwartServiceAuthByMailboxJson(
        JSON.stringify({ ' QA-Lead@Company.EXAMPLE ': '  Basic abc123  ' }),
      ),
    ).toEqual({ 'qa-lead@company.example': 'Basic abc123' });
  });

  it('handles brand-new production tenant + external admin email (alice@acme.example) with 200 on all reads, zero cross-mailbox leak, friendly Chinese 422 on unprovisioned human send, and exact Stalwart per-mailbox auth for member qa-lead@company.example', async () => {
    const localKey = makeEd25519Pair();
    const prodKey = makeEd25519Pair();

    const procAuth = `Basic ${Buffer.from('procurement:proc-secret').toString('base64')}`;
    const qaLeadAuth = `Basic ${Buffer.from('qa-lead:qalead-secret').toString('base64')}`;
    const prodBotAuth = `Basic ${Buffer.from('rfq-prod:bot-secret').toString('base64')}`;

    const observedJmapSessions: Array<{ mailbox: string; auth: string }> = [];
    const observedSubmissions: Array<{
      auth: string;
      fromEmail: string;
      mailFrom: string;
      identityId: string;
      to: string;
      subject: string;
    }> = [];

    // Mock Stalwart CE server emulating live production:
    // - default STALWART_SERVICE_AUTH_HEADER authenticates as procurement@company.example (has INBOX mail!)
    // - STALWART_SERVICE_AUTH_BY_MAILBOX_JSON maps qa-lead@company.example & rfq-prod@company.example
    // - alice@acme.example is an external email NOT provisioned in Stalwart (CalDAV returns 404, Identity/get has NO match)
    const mockStalwart = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const method = req.method ?? 'GET';
      const authHeader = String(req.headers.authorization ?? '');
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const addr = mockStalwart.address() as { port: number };

      const resolveAccountByAuth = () => {
        if (authHeader === qaLeadAuth) {
          return {
            accountId: 'acct_qa_lead',
            identityId: 'ident_qa_lead',
            email: 'qa-lead@company.example',
          };
        }
        if (authHeader === prodBotAuth) {
          return {
            accountId: 'acct_rfq_prod',
            identityId: 'ident_rfq_prod',
            email: 'rfq-prod@company.example',
          };
        }
        return {
          accountId: 'acct_procurement',
          identityId: 'ident_procurement',
          email: 'procurement@company.example',
        };
      };

      if (url === '/.well-known/jmap' && method === 'GET') {
        const acct = resolveAccountByAuth();
        observedJmapSessions.push({
          mailbox: String(req.headers['x-torchlink-mailbox'] ?? ''),
          auth: authHeader,
        });
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiUrl: `http://127.0.0.1:${addr.port}/jmap/`,
            uploadUrl: `http://127.0.0.1:${addr.port}/jmap/upload/{accountId}/`,
            primaryAccounts: { 'urn:ietf:params:jmap:mail': acct.accountId },
          }),
        );
        return;
      }

      if (url === '/jmap/' && method === 'POST') {
        const acct = resolveAccountByAuth();
        const payload = JSON.parse(bodyStr) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
        let pendingEmailCreate: Record<string, Record<string, unknown>> = {};

        for (const [mName, args, callId] of payload.methodCalls) {
          if (mName === 'Mailbox/get') {
            methodResponses.push([
              'Mailbox/get',
              {
                list: [
                  { id: 'mb_inbox', role: 'inbox' },
                  { id: 'mb_sent', role: 'sent' },
                  { id: 'mb_drafts', role: 'drafts' },
                  { id: 'mb_junk', role: 'junk' },
                ],
              },
              callId,
            ]);
          } else if (mName === 'Identity/get') {
            methodResponses.push([
              'Identity/get',
              { list: [{ id: acct.identityId, email: acct.email }] },
              callId,
            ]);
          } else if (mName === 'Email/query') {
            // procurement@company.example has an INBOX email — MUST NOT leak into alice@acme.example's tenant!
            const ids = acct.accountId === 'acct_procurement' ? ['em_proc_secret_01'] : [];
            methodResponses.push(['Email/query', { ids }, callId]);
          } else if (mName === 'Email/get') {
            methodResponses.push([
              'Email/get',
              {
                list:
                  acct.accountId === 'acct_procurement'
                    ? [
                        {
                          id: 'em_proc_secret_01',
                          messageId: ['proc-secret-01@vendor.example'],
                          from: [{ name: '敏感供应商', email: 'secret@vendor.example' }],
                          to: [{ email: 'procurement@company.example' }],
                          subject: '绝对不能泄露给外部邮箱租户的采购底价邮件',
                          receivedAt: '2026-12-22T09:00:00Z',
                          textBody: [{ partId: 'p1' }],
                          bodyValues: { p1: { value: '机密内容' } },
                          headers: [],
                          attachments: [],
                        },
                      ]
                    : [],
              },
              callId,
            ]);
          } else if (mName === 'Email/set') {
            const createMap = (args.create as Record<string, Record<string, unknown>>) ?? {};
            pendingEmailCreate = createMap;
            const created: Record<string, { id: string }> = {};
            for (const cid of Object.keys(createMap)) {
              created[cid] = { id: `em_${cid}` };
            }
            methodResponses.push(['Email/set', { created }, callId]);
          } else if (mName === 'EmailSubmission/set') {
            const createMap = (args.create as Record<string, Record<string, unknown>>) ?? {};
            const created: Record<string, { id: string }> = {};
            for (const [sid, subObj] of Object.entries(createMap)) {
              const emailObj = Object.values(pendingEmailCreate)[0] ?? {};
              const fromArr = (emailObj.from as Array<{ email?: string }>) ?? [];
              const toArr = (emailObj.to as Array<{ email?: string }>) ?? [];
              const env = subObj.envelope as { mailFrom?: { email?: string } } | undefined;
              observedSubmissions.push({
                auth: authHeader,
                fromEmail: fromArr[0]?.email ?? '',
                mailFrom: env?.mailFrom?.email ?? '',
                identityId: String(subObj.identityId ?? ''),
                to: toArr[0]?.email ?? '',
                subject: String(emailObj.subject ?? ''),
              });
              created[sid] = { id: `sub_${sid}` };
            }
            methodResponses.push(['EmailSubmission/set', { created }, callId]);
          }
        }

        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ methodResponses }));
        return;
      }

      if (url.startsWith('/dav/cal/')) {
        // Simulate unprovisioned CalDAV principal for external admin email
        res.writeHead(404);
        res.end('Not Found');
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    servers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const store = new InMemoryTransactionalStore();
    // Seed production enterprise_profiles for 示例企业有限公司
    const prodTenantId = 'org_demo_acme_prod';
    const prodLegalEntityId = 'le_demo_acme_prod';
    const prodProjectId = 'space:sp_nanjing_empty_01';
    const existingProfile = await store.getEnterpriseProfile(prodTenantId, prodLegalEntityId);
    await store.saveEnterpriseProfile(prodTenantId, prodLegalEntityId, {
      ...existingProfile,
      orgName: '示例企业有限公司',
      legalEntityName: '示例企业有限公司',
      botSubdomain: 'company.example',
      officialWebsite: 'https://company.example',
      publicDirectoryUrl: 'https://company.example/enterprise-card',
    });

    const kernel = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: procAuth,
      serviceAuthByMailbox: {
        'qa-lead@company.example': qaLeadAuth,
        'rfq-prod@company.example': prodBotAuth,
      },
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mail.company.example',
    });

    const { app } = await createBffServer({
      store,
      kernel,
      security: {
        hostAssertionPublicKeysByKid: {
          [KID_LOCAL]: localKey.publicKeyPem,
          [KID_PROD]: prodKey.publicKeyPem,
        },
      },
    });

    const signProdAdmin = () => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub: 'usr_nanjing_admin_xwt',
          tenantId: prodTenantId,
          legalEntityId: prodLegalEntityId,
          projectId: prodProjectId,
          roles: ['manager'],
          email: 'alice@acme.example',
          displayName: '徐文涛',
          iat: t,
          exp: t + 45,
          jti: `jti_xwt_${crypto.randomUUID()}`,
        },
        { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_PROD },
      );
    };

    const signProdMemberJia = () => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub: 'usr_nanjing_qa_lead',
          tenantId: prodTenantId,
          legalEntityId: prodLegalEntityId,
          projectId: prodProjectId,
          roles: ['operator'],
          email: 'qa-lead@company.example',
          displayName: '甲',
          iat: t,
          exp: t + 45,
          jti: `jti_jia_${crypto.randomUUID()}`,
        },
        { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_PROD },
      );
    };

    // --- Part A: New empty production space + external admin email (alice@acme.example) -> ALL reads 200 ---
    const sessionRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(sessionRes.statusCode).toBe(200);
    expect(sessionRes.json().user.orgName).toBe('示例企业有限公司');
    expect(sessionRes.json().user.mailboxAddress).toBe('alice@acme.example');
    expect(sessionRes.json().user.name).toBe('徐文涛');

    const threadsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/threads',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(threadsRes.statusCode).toBe(200);
    // CRITICAL: Must be empty [] — procurement@company.example's Stalwart INBOX MUST NOT leak!
    expect(threadsRes.json()).toEqual([]);

    const draftsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/drafts',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(draftsRes.statusCode).toBe(200);
    expect(draftsRes.json()).toEqual([]);

    const contactsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/contacts',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(contactsRes.statusCode).toBe(200);
    expect(contactsRes.json()).toEqual([]);

    const templatesCanonicalRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mail/templates',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(templatesCanonicalRes.statusCode).toBe(200);
    expect(templatesCanonicalRes.json()).toEqual([]);

    const templatesAliasRes = await app.inject({
      method: 'GET',
      url: '/api/v1/templates',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(templatesAliasRes.statusCode).toBe(200);
    expect(templatesAliasRes.json()).toEqual([]);

    const botsRes = await app.inject({
      method: 'GET',
      url: '/api/v1/bots',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(botsRes.statusCode).toBe(200);
    expect(botsRes.json()).toEqual([]);

    const calWeekRes = await app.inject({
      method: 'GET',
      url: '/api/v1/calendar/week',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(calWeekRes.statusCode).toBe(200);
    expect(calWeekRes.json().events).toEqual([]);

    const calEventsAliasRes = await app.inject({
      method: 'GET',
      url: '/api/v1/calendar/events',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(calEventsAliasRes.statusCode).toBe(200);
    expect(calEventsAliasRes.json().events).toEqual([]);

    // --- Part B: External admin (alice@acme.example) tries human direct send ---
    // P2-2: Blocked EARLY at /pre-send-check (0 orphan frozen approvals!) with clear Chinese guidance
    const adminPreCheckRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
      payload: {
        senderMode: 'human',
        recipients: ['supplier@external.example'],
        subject: '管理员外部邮箱测试发信',
        body: '这是一封测试邮件，不含高危词。',
        attachments: [],
      },
    });
    expect(adminPreCheckRes.statusCode).toBe(200);
    const adminPreCheckBody = adminPreCheckRes.json();
    expect(adminPreCheckBody.canSendImmediately).toBe(false);
    expect(adminPreCheckBody.isolatedPreviews).toEqual([]);
    expect(adminPreCheckBody.primaryFreeze).toBeUndefined();
    expect(adminPreCheckBody.blockedReason).toContain('alice@acme.example');
    expect(adminPreCheckBody.blockedReason).toContain('尚未开通企业邮局发件身份');
    expect(adminPreCheckBody.blockedReason).toContain('协作 Bot');

    // Defense-in-depth at /actions/:actionId/send (even if a frozen approval exists, e.g. identity revoked after pre-check):
    // returns HTTP 422 with clear friendly Chinese message and sends ZERO submission to Stalwart!
    const xwtSnapshot = {
      mailboxAddress: 'alice@acme.example',
      senderMode: 'human' as const,
      botId: null,
      fencingEpoch: 1,
      recipientEmail: 'supplier@external.example',
      cc: [],
      subject: '管理员外部邮箱直接投递防线验证',
      bodyDigest: computeDeterministicDigest('测试正文'),
      attachmentsDigest: computeDeterministicDigest([]),
      quotedDigest: computeDeterministicDigest(''),
      isolatedThreadScope: 'new:supplier@external.example',
    };
    const xwtDigest = computeDeterministicDigest(xwtSnapshot);
    await store.saveFrozenApproval({
      freeze: {
        actionId: 'act_xwt_defense_1',
        approvalId: 'apr_xwt_defense_1',
        bindingDigest: xwtDigest,
        fencingEpoch: 1,
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
        recipientEmail: 'supplier@external.example',
        bindingSnapshot: xwtSnapshot,
      },
      tenantId: prodTenantId,
      legalEntityId: prodLegalEntityId,
      projectId: prodProjectId,
      principalId: 'usr_nanjing_admin_xwt',
      recipientEmail: 'supplier@external.example',
      vendorName: 'supplier@external.example',
      subject: '管理员外部邮箱直接投递防线验证',
      body: '测试正文',
      attachments: [],
      senderMode: 'human',
      status: 'issued',
      casVersion: 0,
    });

    const adminSendRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/act_xwt_defense_1/send',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
      payload: {
        approval_id: 'apr_xwt_defense_1',
        expected_binding_digest: xwtDigest,
        idempotency_key: `idem_xwt_fail_${crypto.randomUUID()}`,
        fencing_epoch: 1,
      },
    });
    expect(adminSendRes.statusCode).toBe(422);
    const adminSendBody = adminSendRes.json();
    expect(adminSendBody.message).toContain('alice@acme.example');
    expect(adminSendBody.message).toContain('尚未开通企业邮局发件身份');
    expect(adminSendBody.message).toContain('协作 Bot');
    // Strictly ZERO submission sent to Stalwart (NEVER borrowed procurement@company.example!)
    expect(observedSubmissions).toHaveLength(0);

    // P1-2: /api/v1/health & /api/v1/mailboxes/:id/sync-health for unprovisioned external email
    // MUST return 200 without leaking procurement@company.example's watermarks or falsely reporting 'synced'!
    const adminHealthRes = await app.inject({
      method: 'GET',
      url: '/api/v1/health',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(adminHealthRes.statusCode).toBe(200);
    expect(adminHealthRes.json().directoryWatermarks).toEqual([]);

    const adminSyncRes = await app.inject({
      method: 'GET',
      url: '/api/v1/mailboxes/mbx_usr_nanjing_admin_xwt/sync-health',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
    });
    expect(adminSyncRes.statusCode).toBe(200);
    expect(adminSyncRes.json().overallState).toBe('error');
    expect(adminSyncRes.json().summaryText).toContain('尚未开通企业邮局');

    // P2-4: Unmapped @company.example member (not in STALWART_SERVICE_AUTH_BY_MAILBOX_JSON) -> blocked at pre-send-check AND 422 on direct send!
    const signUnmappedMember = () => {
      const t = nowSec();
      return signHostAssertionJwt(
        {
          sub: 'usr_unmapped_member',
          tenantId: prodTenantId,
          legalEntityId: prodLegalEntityId,
          projectId: prodProjectId,
          roles: ['operator'],
          email: 'qa-unmapped@company.example',
          displayName: '戊',
          iat: t,
          exp: t + 45,
          jti: `jti_unmapped_${crypto.randomUUID()}`,
        },
        { alg: 'EdDSA', privateKeyPem: prodKey.privateKeyPem, kid: KID_PROD },
      );
    };
    const unmappedPreCheck = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: { 'x-torchlink-host-assertion': signUnmappedMember() },
      payload: {
        senderMode: 'human',
        recipients: ['supplier@external.example'],
        subject: '未映射成员发信拦截',
        body: '测试内容',
        attachments: [],
      },
    });
    expect(unmappedPreCheck.statusCode).toBe(200);
    expect(unmappedPreCheck.json().canSendImmediately).toBe(false);
    expect(unmappedPreCheck.json().blockedReason).toContain('qa-unmapped@company.example');

    const unmappedSnapshot = {
      ...xwtSnapshot,
      mailboxAddress: 'qa-unmapped@company.example',
    };
    const unmappedDigest = computeDeterministicDigest(unmappedSnapshot);
    await store.saveFrozenApproval({
      freeze: {
        actionId: 'act_unmapped_422',
        approvalId: 'apr_unmapped_422',
        bindingDigest: unmappedDigest,
        fencingEpoch: 1,
        expiresAt: new Date(Date.now() + 600_000).toISOString(),
        recipientEmail: 'supplier@external.example',
        bindingSnapshot: unmappedSnapshot,
      },
      tenantId: prodTenantId,
      legalEntityId: prodLegalEntityId,
      projectId: prodProjectId,
      principalId: 'usr_unmapped_member',
      recipientEmail: 'supplier@external.example',
      vendorName: 'supplier@external.example',
      subject: '管理员外部邮箱直接投递防线验证',
      body: '测试正文',
      attachments: [],
      senderMode: 'human',
      status: 'issued',
      casVersion: 0,
    });
    const unmappedSendRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/act_unmapped_422/send',
      headers: { 'x-torchlink-host-assertion': signUnmappedMember() },
      payload: {
        approval_id: 'apr_unmapped_422',
        expected_binding_digest: unmappedDigest,
        idempotency_key: `idem_unmapped_${crypto.randomUUID()}`,
        fencing_epoch: 1,
      },
    });
    expect(unmappedSendRes.statusCode).toBe(422);
    expect(unmappedSendRes.json().message).toContain('qa-unmapped@company.example');
    expect(observedSubmissions).toHaveLength(0);

    // P2-4: Non-active Bots (pending_approval & revoked) MUST be blocked when attempting senderMode: 'bot'
    for (const botStatus of ['pending_approval', 'revoked'] as const) {
      const inactiveBot = await store.saveBot({
        tenantId: prodTenantId,
        legalEntityId: prodLegalEntityId,
        projectId: prodProjectId,
        stalwartAccountId: `bot-${botStatus}`,
        fencingEpoch: 1,
        record: {
          id: `b_inactive_${botStatus}`,
          name: `非活跃 Bot (${botStatus})`,
          status: botStatus,
          internalId: `TL-AGT-${botStatus.toUpperCase()}`,
          org: '示例企业有限公司',
          role: '询价助手',
          mailbox: `${botStatus}@company.example`,
          approver: '待审批',
          since: '2026-12-22',
          nationalAicSlot: { status: 'unassigned', note: '未绑定' },
          acpsSandbox: { formatValid: false, note: '未配置' },
          e2PublicCard: {
            publisherDomain: 'company.example',
            verificationLevel: 'E2',
            selfAssertedNote: '企业自述',
            knownRevocationHistory: [],
          },
          allowed: [],
          forbidden: [],
          changes: [],
        },
      });
      const inactivePreCheck = await app.inject({
        method: 'POST',
        url: '/api/v1/mail/actions/pre-send-check',
        headers: { 'x-torchlink-host-assertion': signProdAdmin() },
        payload: {
          senderMode: 'bot',
          botId: inactiveBot.record.id,
          recipients: ['supplier@external.example'],
          subject: '非活跃 Bot 代发测试',
          body: '内容',
          attachments: [],
        },
      });
      expect(inactivePreCheck.statusCode).toBe(200);
      expect(inactivePreCheck.json().canSendImmediately).toBe(false);
      expect(inactivePreCheck.json().botNotApprovedError).toBeTruthy();
    }

    // --- Part C: External admin switches to an active collaboration Bot (rfq-prod@company.example) -> succeeds using Bot mailbox! ---
    const activeProdBot = await store.saveBot({
      tenantId: prodTenantId,
      legalEntityId: prodLegalEntityId,
      projectId: prodProjectId,
      stalwartAccountId: 'rfq-prod',
      fencingEpoch: 1,
      record: {
        id: 'b_prod_rfq_01',
        name: '示例企业生产询价 Bot',
        status: 'active',
        internalId: 'TL-AGT-PROD01',
        org: '示例企业有限公司',
        role: '采购询价助手',
        mailbox: 'rfq-prod@company.example',
        approver: '徐文涛',
        since: '2026-12-22 已启用',
        nationalAicSlot: { status: 'unassigned', note: '未绑定' },
        acpsSandbox: { formatValid: false, note: '未配置' },
        e2PublicCard: {
          publisherDomain: 'company.example',
          verificationLevel: 'E2',
          selfAssertedNote: '企业自述',
          knownRevocationHistory: [],
        },
        allowed: ['商务询价'],
        forbidden: ['严禁签约'],
        changes: ['已启用'],
      },
    });

    const botPreCheckRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
      payload: {
        senderMode: 'bot',
        botId: activeProdBot.record.id,
        recipients: ['supplier@external.example'],
        subject: '通过协作 Bot 代发询价',
        body: '您好，请提供报价单。',
        attachments: [],
      },
    });
    expect(botPreCheckRes.statusCode).toBe(200);
    const botFreeze = botPreCheckRes.json().primaryFreeze;
    expect(botFreeze.bindingSnapshot.mailboxAddress).toBe('rfq-prod@company.example');

    const botSendRes = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${botFreeze.actionId}/send`,
      headers: { 'x-torchlink-host-assertion': signProdAdmin() },
      payload: {
        approval_id: botFreeze.approvalId,
        expected_binding_digest: botFreeze.bindingDigest,
        idempotency_key: `idem_bot_ok_${crypto.randomUUID()}`,
        fencing_epoch: botFreeze.fencingEpoch,
      },
    });
    expect(botSendRes.statusCode).toBe(200);
    expect(botSendRes.json().blocked).toBe(false);
    expect(observedSubmissions).toHaveLength(1);
    expect(observedSubmissions[0]).toMatchObject({
      auth: prodBotAuth,
      fromEmail: 'rfq-prod@company.example',
      mailFrom: 'rfq-prod@company.example',
      identityId: 'ident_rfq_prod',
    });

    // --- Part D: Member 甲 (qa-lead@company.example, displayName: '甲') human-mode send -> exact per-mailbox auth & identity! ---
    const jiaSessionRes = await app.inject({
      method: 'GET',
      url: '/api/v1/auth/session',
      headers: { 'x-torchlink-host-assertion': signProdMemberJia() },
    });
    expect(jiaSessionRes.statusCode).toBe(200);
    expect(jiaSessionRes.json().user.name).toBe('甲');
    expect(jiaSessionRes.json().user.mailboxAddress).toBe('qa-lead@company.example');

    observedJmapSessions.length = 0;
    const jiaPreCheckRes = await app.inject({
      method: 'POST',
      url: '/api/v1/mail/actions/pre-send-check',
      headers: { 'x-torchlink-host-assertion': signProdMemberJia() },
      payload: {
        senderMode: 'human',
        recipients: ['partner@vendor.example'],
        subject: '甲成员直通发信验收',
        body: '您好，我是甲，请查收本轮技术澄清问题。',
        attachments: [],
      },
    });
    expect(jiaPreCheckRes.statusCode).toBe(200);
    const jiaFreeze = jiaPreCheckRes.json().primaryFreeze;
    expect(jiaFreeze.bindingSnapshot.mailboxAddress).toBe('qa-lead@company.example');

    const jiaSendRes = await app.inject({
      method: 'POST',
      url: `/api/v1/mail/actions/${jiaFreeze.actionId}/send`,
      headers: { 'x-torchlink-host-assertion': signProdMemberJia() },
      payload: {
        approval_id: jiaFreeze.approvalId,
        expected_binding_digest: jiaFreeze.bindingDigest,
        idempotency_key: `idem_jia_ok_${crypto.randomUUID()}`,
        fencing_epoch: jiaFreeze.fencingEpoch,
      },
    });
    expect(jiaSendRes.statusCode).toBe(200);
    expect(jiaSendRes.json().blocked).toBe(false);

    // Verify Stalwart received exact qa-lead@company.example credentials & identity (NOT procurement@company.example!)
    expect(observedJmapSessions.some((s) => s.auth === qaLeadAuth)).toBe(true);
    expect(observedJmapSessions.some((s) => s.auth === procAuth)).toBe(false);
    expect(observedSubmissions).toHaveLength(2);
    expect(observedSubmissions[1]).toMatchObject({
      auth: qaLeadAuth,
      fromEmail: 'qa-lead@company.example',
      mailFrom: 'qa-lead@company.example',
      identityId: 'ident_qa_lead',
      to: 'partner@vendor.example',
      subject: '甲成员直通发信验收',
    });

    await app.close();
  });

  it('[P1-1 + P1-2 + P2-1] enforces strict fail-closed Identity/get across listInboundMessages (JMAP error), getDirectoryWatermarks, queryPrivateFreeBusy (local-part collision), and submitEmail (zero orphan Blob uploads)', async () => {
    const observedCaldavUrls: string[] = [];
    const observedUploadUrls: string[] = [];
    const observedJmapMethods: string[] = [];
    let identityMode: 'normal' | 'jmap_error' | 'omitted' = 'normal';

    const mockStalwart = http.createServer(async (req, res) => {
      const url = req.url ?? '/';
      const method = req.method ?? 'GET';
      const chunks: Buffer[] = [];
      for await (const c of req) chunks.push(Buffer.from(c));
      const bodyStr = Buffer.concat(chunks).toString('utf8');
      const addr = mockStalwart.address() as { port: number };

      if (url === '/.well-known/jmap' && method === 'GET') {
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(
          JSON.stringify({
            apiUrl: `http://127.0.0.1:${addr.port}/jmap/`,
            uploadUrl: `http://127.0.0.1:${addr.port}/jmap/upload/{accountId}/`,
            primaryAccounts: { 'urn:ietf:params:jmap:mail': 'acct_proc' },
          }),
        );
        return;
      }

      if (url.startsWith('/jmap/upload/') && method === 'POST') {
        observedUploadUrls.push(url);
        res.writeHead(201, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ blobId: 'blob_orphan_bad', size: bodyStr.length }));
        return;
      }

      if (url === '/jmap/' && method === 'POST') {
        const payload = JSON.parse(bodyStr) as {
          methodCalls: Array<[string, Record<string, unknown>, string]>;
        };
        const methodResponses: Array<[string, Record<string, unknown>, string]> = [];
        for (const [mName, _args, callId] of payload.methodCalls) {
          observedJmapMethods.push(mName);
          if (mName === 'Mailbox/get') {
            methodResponses.push([
              'Mailbox/get',
              {
                list: [
                  { id: 'mb_proc_inbox_secret', role: 'inbox' },
                  { id: 'mb_proc_sent_secret', role: 'sent' },
                ],
              },
              callId,
            ]);
          } else if (mName === 'Identity/get') {
            if (identityMode === 'jmap_error') {
              methodResponses.push(['error', { type: 'forbidden' }, callId]);
            } else if (identityMode === 'omitted') {
              // Omit Identity/get response completely -> must still fail closed!
            } else {
              methodResponses.push([
                'Identity/get',
                { list: [{ id: 'ident_proc', email: 'procurement@company.example' }] },
                callId,
              ]);
            }
          } else if (mName === 'Email/query') {
            methodResponses.push(['Email/query', { ids: ['em_secret_1'] }, callId]);
          } else if (mName === 'Email/get') {
            methodResponses.push([
              'Email/get',
              {
                list: [
                  {
                    id: 'em_secret_1',
                    messageId: ['secret@vendor.example'],
                    from: [{ name: 'Vendor', email: 'v@vendor.example' }],
                    to: [{ email: 'procurement@company.example' }],
                    subject: 'Should never be pulled',
                    receivedAt: '2026-12-22T10:00:00Z',
                    textBody: [{ partId: 'p1' }],
                    bodyValues: { p1: { value: 'secret' } },
                    headers: [],
                    attachments: [],
                  },
                ],
              },
              callId,
            ]);
          }
        }
        res.writeHead(200, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ methodResponses }));
        return;
      }

      if (url.startsWith('/dav/cal/')) {
        observedCaldavUrls.push(url);
        res.writeHead(200, { 'Content-Type': 'text/calendar' });
        res.end(
          [
            'BEGIN:VCALENDAR',
            'VERSION:2.0',
            'BEGIN:VFREEBUSY',
            'FREEBUSY;FBTYPE=BUSY:20261223T020000Z/PT1H',
            'END:VFREEBUSY',
            'END:VCALENDAR',
          ].join('\r\n'),
        );
        return;
      }

      res.writeHead(404);
      res.end();
    });

    await new Promise<void>((resolve) => mockStalwart.listen(0, '127.0.0.1', () => resolve()));
    servers.push(mockStalwart);
    const { port } = mockStalwart.address() as { port: number };

    const adapter = new StalwartKernelAdapter({
      baseUrl: `http://127.0.0.1:${port}`,
      serviceAuthHeader: `Basic ${Buffer.from('procurement:proc-pass').toString('base64')}`,
      adminAuthHeader: 'Basic YWRtaW46YWRtaW4=',
      trustedAuthservId: 'mail.company.example',
    });

    // 1. [P1-1] listInboundMessages when Identity/get returns JMAP error or is omitted -> strictly fail-closed [] with ZERO Email/query!
    identityMode = 'jmap_error';
    observedJmapMethods.length = 0;
    const errInbound = await adapter.listInboundMessages('procurement@company.example');
    expect(errInbound).toEqual([]);
    expect(observedJmapMethods).not.toContain('Email/query');
    expect(observedJmapMethods).not.toContain('Email/get');

    identityMode = 'omitted';
    observedJmapMethods.length = 0;
    const omittedInbound = await adapter.listInboundMessages('procurement@company.example');
    expect(omittedInbound).toEqual([]);
    expect(observedJmapMethods).not.toContain('Email/query');

    // 2. [P1-2] getDirectoryWatermarks for unprovisioned external email -> fail-closed throw (never leaks procurement@company.example's mailboxIds!)
    identityMode = 'normal';
    await expect(adapter.getDirectoryWatermarks('alice@acme.example')).rejects.toThrow(
      /尚未开通企业邮局邮箱身份/,
    );
    const validWatermarks = await adapter.getDirectoryWatermarks('procurement@company.example');
    expect(validWatermarks.find((w) => w.directory === 'INBOX')?.state).toBe('synced');

    // 3. [P1-2] queryPrivateFreeBusy local-part collision (`procurement@external.com` vs `procurement@company.example`):
    // MUST fail-closed WITHOUT sending any CalDAV request to `/dav/cal/procurement/default/`!
    observedCaldavUrls.length = 0;
    await expect(
      adapter.queryPrivateFreeBusy('procurement@external.com', '2026-12-21', '2026-12-27'),
    ).rejects.toThrow(/fail-closed/);
    expect(observedCaldavUrls).toEqual([]);

    // Exact matching email (`procurement@company.example`) still accesses CalDAV normally
    const ownFreeBusy = await adapter.queryPrivateFreeBusy(
      'procurement@company.example',
      '2026-12-21',
      '2026-12-27',
    );
    expect(observedCaldavUrls).toEqual(['/dav/cal/procurement/default/']);
    expect(ownFreeBusy).toHaveLength(1);

    // 4. [P2-1] submitEmail with attachment + unprovisioned external email -> Identity/get fails BEFORE Blob upload (0 orphan Blobs!)
    observedUploadUrls.length = 0;
    const rejWithAtt = await adapter.submitEmail({
      actionId: 'act_orphan_blob_guard',
      mailboxAddress: 'alice@acme.example',
      fromDisplay: '管理员',
      to: 'vendor@external.example',
      subject: '不应上传孤儿附件',
      bodyText: '正文',
      attachments: [
        {
          id: 'att_secret_pdf',
          name: '机密报价.pdf',
          sizeLabel: '8 KB',
          sha256: 'sha256-secret-1',
          contentType: 'application/pdf',
        },
      ],
      attachmentBlobs: { att_secret_pdf: Buffer.from('%PDF-1.4 sensitive bytes') },
      rfc822MessageId: '<act_orphan_blob_guard@acme.example>',
    });
    expect(rejWithAtt.outcome).toBe('rejected');
    expect(rejWithAtt.rejectReason).toBe('sender_identity_not_found');
    expect(observedUploadUrls).toEqual([]);
  });
});
