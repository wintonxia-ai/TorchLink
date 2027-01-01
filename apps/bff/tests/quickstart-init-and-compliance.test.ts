import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { describe, expect, it } from 'vitest';
import { buildHostAssertionPrincipal, type HostAssertionClaims } from '../src/auth/host-assertion';
import { resolveAutoSendLockedOnBoot } from '../src/auth/security';
import { createBffServer } from '../src/server';
import { PgBffStore } from '../src/store/pg-store';
import type { PrincipalRecord } from '../src/store/types';

interface MockPgClientLike {
  connect(): Promise<void>;
  query(sql: string, params?: unknown[]): Promise<{ rows: unknown[] }>;
  end(): Promise<void>;
}

interface QuickstartBootstrapModule {
  hashQuickstartPassword(password: string, salt?: string): string;
  listMigrationFiles(migrationsDir?: string): Array<{ name: string; fullPath: string }>;
  buildQuickstartDemoSeed(options?: { demoPassword?: string; botDomain?: string }): {
    tenant: { tenant_id: string; legal_entity_id: string; bot_subdomain: string };
    principals: Array<{ username: string; password_hash: string }>;
    demoBot: { mailbox_address: string; lifecycle_state: string };
  };
  runDbInit(options: {
    databaseUrl: string;
    migrationsDir?: string;
    demoPassword?: string;
    botDomain?: string;
    PgClient: new (cfg: { connectionString: string }) => MockPgClientLike;
  }): Promise<void>;
  runStalwartInit(options: {
    baseUrl: string;
    adminAuthHeader: string;
    mailboxPassword: string;
    fetchImpl: typeof fetch;
    maxAttempts?: number;
    delayMs?: number;
  }): Promise<Array<{ status: string; name: string }>>;
}

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..', '..');

async function loadQuickstartModule(): Promise<QuickstartBootstrapModule> {
  const scriptUrl = pathToFileURL(
    path.join(REPO_ROOT, 'deploy', 'quickstart', 'init-quickstart.mjs'),
  ).href;
  return (await import(scriptUrl)) as QuickstartBootstrapModule;
}

describe('Quickstart bootstrap, boot auto-send lock & Apache-2.0 open-source compliance', () => {
  it('generates scrypt password hashes 100% compatible with PgBffStore.verifyPrincipalPassword', async () => {
    const { hashQuickstartPassword } = await loadQuickstartModule();
    const demoPassword = 'TorchLinkDemo2026';
    const storedHash = hashQuickstartPassword(demoPassword, 'salt_qs_operator');
    const [salt, digestHex] = storedHash.split(':');

    expect(salt).toBe('salt_qs_operator');
    expect(digestHex).toMatch(/^[0-9a-f]{64}$/);
    expect(digestHex).toBe(crypto.scryptSync(demoPassword, salt, 32).toString('hex'));

    const dummyPgStore = Object.create(PgBffStore.prototype) as PgBffStore;
    const principal: PrincipalRecord = {
      userId: 'usr_qs_operator',
      principal_id: 'prn_qs_operator',
      tenant_id: 'tnt_demo_acme',
      legal_entity_id: 'le_demo_hq',
      project_id: 'DEMO-2026-001',
      username: 'operator',
      passwordSalt: salt,
      passwordHash: digestHex,
      name: 'Alex Operator',
      title: 'Procurement Specialist',
      orgName: 'Acme Demo Corp',
      avatarText: 'A',
      primaryRole: 'operator',
      roles: ['operator'],
      authorized_project_ids: ['DEMO-2026-001'],
      mailboxId: 'mbx_qs_procurement',
      mailboxAddress: 'procurement@bot.acme.example',
      corp_email: 'operator@acme.example',
      emp_no: 'DEMO-001',
      oidc_subject: null,
      status: 'active',
    };

    expect(dummyPgStore.verifyPrincipalPassword(principal, demoPassword)).toBe(true);
    expect(dummyPgStore.verifyPrincipalPassword(principal, 'WrongPassword999')).toBe(false);
  });

  it('executes SQL migrations 001..010 in ascending order followed by idempotent ON CONFLICT DO NOTHING seeds via runDbInit', async () => {
    const { buildQuickstartDemoSeed, listMigrationFiles, runDbInit } = await loadQuickstartModule();
    const migrationsDir = path.join(REPO_ROOT, 'apps', 'bff', 'migrations');
    const migrations = listMigrationFiles(migrationsDir);
    expect(migrations.map((m) => m.name)).toEqual([
      '001_init.sql',
      '002_v21_registry_templates.sql',
      '003_v22_visual_studio.sql',
      '004_v23_inbound_webhooks.sql',
      '005_v25_embed_contracts.sql',
      '006_v26_external_bot_id.sql',
      '007_v29_bot_mcp_credentials.sql',
      '008_v216_calendar_invitations.sql',
      '009_wave25_bot_inbound_webhooks.sql',
      '010_wave25_principals_corp_email_idx.sql',
    ]);

    const executedSql: Array<{ sql: string; params?: unknown[] }> = [];
    let connected = false;
    let ended = false;
    class MockPgClient implements MockPgClientLike {
      constructor(public cfg: { connectionString: string }) {}
      async connect() {
        connected = true;
      }
      async query(sql: string, params?: unknown[]) {
        executedSql.push({ sql, params });
        return { rows: [] };
      }
      async end() {
        ended = true;
      }
    }

    await runDbInit({
      databaseUrl: 'postgresql://demo:pass@localhost:5432/torchlink_bff',
      migrationsDir,
      demoPassword: 'CustomQuickstart2026',
      botDomain: 'bot.acme.example',
      PgClient: MockPgClient,
    });

    expect(connected).toBe(true);
    expect(ended).toBe(true);
    // The original eight migrations and seven seeds now surround two single-use migrations.
    expect(executedSql).toHaveLength(17);
    expect(executedSql.filter((_, i) => i !== 9)).toHaveLength(16);
    expect(executedSql.filter((_, i) => i !== 8 && i !== 9)).toHaveLength(15);
    expect(executedSql[8].sql).toContain('CREATE TABLE bot_inbound_webhooks');
    expect(executedSql[9].sql).toContain('CREATE INDEX idx_principals_tenant_legal_corp_email_lower');
    expect(executedSql.slice(0, 10).map(q => q.sql)).toEqual(
      migrations.map(m => fs.readFileSync(m.fullPath, 'utf8')),
    );
    expect(executedSql[0].sql).toContain('tenants_legal_entities');
    expect(executedSql[7].sql).toContain('calendar_invitations');

    const seedQueries = executedSql.slice(10);
    expect(seedQueries).toHaveLength(7);
    for (const q of seedQueries) {
      expect(q.sql).toContain('ON CONFLICT');
      expect(q.sql).toContain('DO NOTHING');
    }
    expect(seedQueries[0].sql).toContain('INSERT INTO tenants_legal_entities');
    expect(seedQueries[1].sql).toContain('INSERT INTO enterprise_profiles');
    expect(seedQueries[2].sql).toContain('INSERT INTO principals');
    expect(seedQueries[3].sql).toContain('INSERT INTO principals');
    expect(seedQueries[4].sql).toContain('INSERT INTO principals');
    expect(seedQueries[5].sql).toContain('INSERT INTO bot_identities');
    expect(seedQueries[6].sql).toContain('INSERT INTO mail_templates');

    const seed = buildQuickstartDemoSeed({
      demoPassword: 'CustomQuickstart2026',
      botDomain: 'bot.acme.example',
    });
    expect(seed.principals.map((p) => p.username)).toEqual(['operator', 'manager', 'ops_admin']);
    expect(seed.demoBot.mailbox_address).toBe('rfq-01@bot.acme.example');
    for (const p of seed.principals) {
      const [salt, hash] = p.password_hash.split(':');
      expect(hash).toBe(crypto.scryptSync('CustomQuickstart2026', salt, 32).toString('hex'));
    }
  });

  it('provisions Stalwart Quickstart domain and demo mailboxes using /healthz/live and roles: ["user"] with empty enabledPermissions', async () => {
    const { runStalwartInit } = await loadQuickstartModule();
    const calls: Array<{ url: string; method: string; body?: Record<string, unknown> }> = [];
    const mockFetch: typeof fetch = async (input, init) => {
      const url = String(input);
      const method = init?.method ?? 'GET';
      const parsedBody = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
      calls.push({ url, method, body: parsedBody });

      if (url.endsWith('/healthz/live')) {
        return new Response('OK', { status: 200 });
      }
      if (parsedBody?.name === 'bot.acme.example') {
        return new Response(JSON.stringify({ error: 'fieldAlreadyExists', item: 'name' }), { status: 200 });
      }
      if (parsedBody?.name === 'procurement') {
        return new Response(JSON.stringify({ error: 'alreadyExists' }), { status: 409 });
      }
      return new Response(JSON.stringify({ data: 1 }), { status: 200 });
    };

    const results = await runStalwartInit({
      baseUrl: 'http://stalwart-mail:8080',
      adminAuthHeader: 'Basic YWRtaW46dGVzdA==',
      mailboxPassword: 'demo-pass-123',
      fetchImpl: mockFetch,
      maxAttempts: 2,
      delayMs: 1,
    });

    expect(calls[0]?.url).toBe('http://stalwart-mail:8080/healthz/live');
    expect(results).toEqual([
      { status: 'exists', name: 'bot.acme.example' },
      { status: 'exists', name: 'procurement' },
      { status: 'created', name: 'rfq-01' },
      { status: 'created', name: 'manager' },
    ]);

    const individualCreates = calls.filter(
      (c) => c.method === 'POST' && c.body?.type === 'individual',
    );
    expect(individualCreates).toHaveLength(3);
    for (const req of individualCreates) {
      expect(req.body?.roles).toEqual(['user']);
      expect(req.body?.enabledPermissions).toEqual([]);
    }
  });

  it('validates .env.quickstart.example quoting, Base64 credentials, Dockerfiles, Compose, Nginx, and Stalwart TOML invariants', () => {
    const envRaw = fs.readFileSync(path.join(REPO_ROOT, '.env.quickstart.example'), 'utf8');
    const envMap: Record<string, string> = {};
    for (const rawLine of envRaw.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#') || !line.includes('=')) continue;
      const eq = line.indexOf('=');
      envMap[line.slice(0, eq)] = line.slice(eq + 1);
    }

    // No unescaped '#' in QUICKSTART_DEMO_PASSWORD
    expect(envMap.QUICKSTART_DEMO_PASSWORD).toBe('TorchLinkDemo2026');
    expect(envMap.QUICKSTART_DEMO_PASSWORD).not.toContain('#');

    // STALWART_SERVICE_AUTH_BY_MAILBOX_JSON is single-quoted for cross-parser safety
    const rawMailboxJson = envMap.STALWART_SERVICE_AUTH_BY_MAILBOX_JSON ?? '';
    expect(rawMailboxJson.startsWith("'") && rawMailboxJson.endsWith("'")).toBe(true);
    const parsedMailboxMap = JSON.parse(rawMailboxJson.slice(1, -1)) as Record<string, string>;

    const decodeBasic = (hdr: string) =>
      Buffer.from(hdr.replace(/^Basic\s+/, ''), 'base64').toString('utf8');

    expect(decodeBasic(envMap.STALWART_ADMIN_AUTH_HEADER)).toBe(
      `${envMap.STALWART_ADMIN_USER}:${envMap.STALWART_ADMIN_PASSWORD}`,
    );
    expect(decodeBasic(envMap.STALWART_SERVICE_AUTH_HEADER)).toBe(
      `procurement:${envMap.STALWART_MAILBOX_PASSWORD}`,
    );
    expect(decodeBasic(parsedMailboxMap['procurement@bot.acme.example'])).toBe(
      `procurement:${envMap.STALWART_MAILBOX_PASSWORD}`,
    );
    expect(decodeBasic(parsedMailboxMap['rfq-01@bot.acme.example'])).toBe(
      `rfq-01:${envMap.STALWART_MAILBOX_PASSWORD}`,
    );
    expect(decodeBasic(parsedMailboxMap['manager@bot.acme.example'])).toBe(
      `manager:${envMap.STALWART_MAILBOX_PASSWORD}`,
    );

    // Dockerfiles: zero old corepack prepare, handovers dir pre-created with node ownership
    const bffDockerfile = fs.readFileSync(path.join(REPO_ROOT, 'apps', 'bff', 'Dockerfile'), 'utf8');
    const webDockerfile = fs.readFileSync(
      path.join(REPO_ROOT, 'apps', 'standalone-shell', 'Dockerfile'),
      'utf8',
    );
    expect(bffDockerfile).not.toContain('corepack prepare');
    expect(webDockerfile).not.toContain('corepack prepare');
    expect(bffDockerfile).toContain('npm install -g pnpm@12.18.0');
    expect(webDockerfile).toContain('npm install -g pnpm@12.18.0');
    expect(bffDockerfile).toContain('mkdir -p /var/lib/torchlink/handovers');
    expect(bffDockerfile).toContain('chown -R node:node /var/lib/torchlink');

    // Stalwart TOML & Compose: [config] local-keys present, no 'discard', no :ro on config.toml, /healthz/live probed
    const qsToml = fs.readFileSync(
      path.join(REPO_ROOT, 'deploy', 'quickstart', 'stalwart.quickstart.toml'),
      'utf8',
    );
    expect(qsToml).toContain('[config]');
    expect(qsToml).toContain('local-keys = [');
    expect(qsToml).not.toContain("'discard'");

    const qsCompose = fs.readFileSync(path.join(REPO_ROOT, 'docker-compose.quickstart.yml'), 'utf8');
    expect(qsCompose).not.toContain('/opt/stalwart/etc/config.toml:ro');
    expect(qsCompose).toContain('stalwart-config-init:');
    expect(qsCompose).toContain('http://127.0.0.1:8080/healthz/live');

    const zoneACompose = fs.readFileSync(
      path.join(REPO_ROOT, 'deploy', 'self-hosted-mail', 'zone-a', 'docker-compose.primary.yml'),
      'utf8',
    );
    expect(zoneACompose).not.toContain('/opt/stalwart/etc/config.toml:ro');
    expect(zoneACompose).toContain('http://127.0.0.1:8080/healthz/live');

    // Nginx: no server-level add_header before location /api/
    const nginxConf = fs.readFileSync(
      path.join(REPO_ROOT, 'deploy', 'quickstart', 'nginx.conf'),
      'utf8',
    );
    const beforeApiBlock = nginxConf.split('location /api/')[0] ?? '';
    expect(beforeApiBlock).not.toContain('add_header');
    expect(nginxConf).toContain('client_max_body_size 30m;');
    expect(nginxConf).toContain('proxy_pass http://torchlink-bff:8787;');
    expect(nginxConf).toContain('try_files $uri $uri/ /index.html;');
  });

  it('enforces BFF_AUTO_SEND_LOCKED_ON_BOOT fail-closed on autonomous Bot sends (HTTP 423 + draft saved) while permitting unlocked sends', async () => {
    expect(resolveAutoSendLockedOnBoot({ NODE_ENV: 'production' })).toBe(true);
    expect(resolveAutoSendLockedOnBoot({ NODE_ENV: 'production', BFF_AUTO_SEND_LOCKED_ON_BOOT: 'false' })).toBe(false);
    expect(resolveAutoSendLockedOnBoot({ NODE_ENV: 'test', BFF_AUTO_SEND_LOCKED_ON_BOOT: 'true' })).toBe(true);
    expect(resolveAutoSendLockedOnBoot({ NODE_ENV: 'test' })).toBe(false);

    const sharedSecret = 'test_shared_gateway_secret_at_least_32_chars_long';
    const { app: lockedApp, store: lockedStore } = await createBffServer({
      security: {
        botGatewaySharedSecret: sharedSecret,
        autoSendLockedOnBoot: true,
      },
    });
    try {
      const resLocked = await lockedApp.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: {
          'x-bot-gateway-token': sharedSecret,
          'content-type': 'application/json',
        },
        payload: {
          tenantId: 'tnt_demo_acme',
          legalEntityId: 'le_demo_hq',
          projectId: 'RFQ-2026-041',
          botId: 'b1',
          fencingEpoch: 12,
          action: 'send_email',
          params: {
            to: ['sales@starlight.example'],
            subject: 'Routine inquiry under boot lock',
            bodyText: 'Checking delivery schedule.',
          },
        },
      });
      expect(resLocked.statusCode).toBe(423);
      const lockedBody = resLocked.json() as {
        code: string;
        allowed: boolean;
        blockedByAutoSendLock: boolean;
        draftId: string;
      };
      expect(lockedBody.code).toBe('423_AUTO_SEND_LOCKED');
      expect(lockedBody.allowed).toBe(false);
      expect(lockedBody.blockedByAutoSendLock).toBe(true);
      expect(lockedBody.draftId).toMatch(/^draft_bootlock_/);
      const savedDraft = await lockedStore.getDraftRecord(
        { tenantId: 'tnt_demo_acme', legalEntityId: 'le_demo_hq', projectId: 'RFQ-2026-041' },
        lockedBody.draftId,
      );
      expect(savedDraft?.draft.subject).toBe('Routine inquiry under boot lock');
    } finally {
      await lockedApp.close();
    }

    const { app: unlockedApp } = await createBffServer({
      security: {
        botGatewaySharedSecret: sharedSecret,
        autoSendLockedOnBoot: false,
      },
    });
    try {
      const resUnlocked = await unlockedApp.inject({
        method: 'POST',
        url: '/api/v1/internal/bot-gateway/execute',
        headers: {
          'x-bot-gateway-token': sharedSecret,
          'content-type': 'application/json',
        },
        payload: {
          tenantId: 'tnt_demo_acme',
          legalEntityId: 'le_demo_hq',
          projectId: 'RFQ-2026-041',
          botId: 'b1',
          fencingEpoch: 12,
          action: 'send_email',
          params: {
            to: ['sales@starlight.example'],
            subject: 'Routine inquiry when unlocked',
            bodyText: 'Checking delivery schedule.',
          },
        },
      });
      expect(resUnlocked.statusCode).toBe(200);
      expect((resUnlocked.json() as { allowed: boolean }).allowed).toBe(true);
    } finally {
      await unlockedApp.close();
    }
  });

  it('strictly validates BFF_DEFAULT_MAILBOX_DOMAIN against RFC 1123 (rejects consecutive dots and leading/trailing hyphens)', () => {
    const baseClaims: HostAssertionClaims = {
      sub: 'user_abc',
      tenantId: 'tnt_demo_acme',
      legalEntityId: 'le_demo_hq',
      projectId: 'DEMO-2026-001',
      roles: ['operator'],
      exp: Math.floor(Date.now() / 1000) + 300,
      iat: Math.floor(Date.now() / 1000),
      jti: 'jti_rfc1123_test',
    };
    const prev = process.env.BFF_DEFAULT_MAILBOX_DOMAIN;
    try {
      process.env.BFF_DEFAULT_MAILBOX_DOMAIN = 'a..b.example';
      expect(buildHostAssertionPrincipal(baseClaims).mailboxAddress).toBe('user_abc@company.example');

      process.env.BFF_DEFAULT_MAILBOX_DOMAIN = '-bad.example';
      expect(buildHostAssertionPrincipal(baseClaims).mailboxAddress).toBe('user_abc@company.example');

      process.env.BFF_DEFAULT_MAILBOX_DOMAIN = 'bad-.example';
      expect(buildHostAssertionPrincipal(baseClaims).mailboxAddress).toBe('user_abc@company.example');

      process.env.BFF_DEFAULT_MAILBOX_DOMAIN = 'mail.acme.example';
      expect(buildHostAssertionPrincipal(baseClaims).mailboxAddress).toBe('user_abc@mail.acme.example');
    } finally {
      if (prev === undefined) delete process.env.BFF_DEFAULT_MAILBOX_DOMAIN;
      else process.env.BFF_DEFAULT_MAILBOX_DOMAIN = prev;
    }
  });

  it('ships complete Apache-2.0 root compliance files and valid license metadata across all 10 package.json files', () => {
    const requiredRootFiles = [
      'LICENSE',
      'NOTICE',
      'THIRD_PARTY_NOTICES.md',
      'SECURITY.md',
      'docker-compose.quickstart.yml',
      '.env.quickstart.example',
    ];
    for (const rel of requiredRootFiles) {
      const fullPath = path.join(REPO_ROOT, rel);
      expect(fs.existsSync(fullPath), `Expected ${rel} to exist`).toBe(true);
      expect(fs.readFileSync(fullPath, 'utf8').trim().length).toBeGreaterThan(100);
    }

    const licenseText = fs.readFileSync(path.join(REPO_ROOT, 'LICENSE'), 'utf8');
    expect(licenseText).toContain('Apache License');
    expect(licenseText).toContain('Version 2.0, January 2004');
    expect(licenseText).toContain('END OF TERMS AND CONDITIONS');

    const thirdPartyText = fs.readFileSync(path.join(REPO_ROOT, 'THIRD_PARTY_NOTICES.md'), 'utf8');
    expect(thirdPartyText).toContain('stalwartlabs/stalwart:v0.13.3');
    expect(thirdPartyText).toContain('https://github.com/stalwartlabs/stalwart');
    expect(thirdPartyText).toContain('AGPLv3 Section 13');
    expect(thirdPartyText).toContain('SelfHostedMailKernelAdapter');

    const packagePaths = [
      'package.json',
      'apps/bff/package.json',
      'apps/standalone-shell/package.json',
      'packages/core-sdk/package.json',
      'packages/http-adapter/package.json',
      'packages/mcp-server/package.json',
      'packages/mock-adapter/package.json',
      'packages/torchling-mount/package.json',
      'packages/views/package.json',
      'tools/provider-spike-probe/package.json',
    ];
    expect(packagePaths).toHaveLength(10);

    for (const rel of packagePaths) {
      const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, rel), 'utf8')) as {
        license?: string;
        repository?: { type?: string; url?: string; directory?: string };
      };
      expect(pkg.license, `${rel} license`).toBe('Apache-2.0');
      expect(pkg.repository?.type, `${rel} repository.type`).toBe('git');
      expect(pkg.repository?.url, `${rel} repository.url`).toBe(
        'https://github.com/wintonxia-ai/TorchLink.git',
      );
      if (rel !== 'package.json') {
        expect(pkg.repository?.directory, `${rel} repository.directory`).toBe(
          rel.replace(/\/package\.json$/, ''),
        );
      }
    }
  });
});
