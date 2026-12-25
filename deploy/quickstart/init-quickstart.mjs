#!/usr/bin/env node
/**
 * TorchLink Quickstart Idempotent Bootstrap Utility
 *
 * Pure Node.js (zero extra dependencies; reuses `pg` already installed in @torchlink/bff
 * plus built-in `node:crypto`, `node:fs`, `node:path`, and `fetch`).
 *
 * Modes:
 *   --mode=db       Runs apps/bff/migrations/001..008 in strict ascending filename order
 *                   and idempotently seeds the Quickstart demo tenant, enterprise profile,
 *                   3 demo principals (operator / manager / ops_admin), 1 active demo Bot
 *                   (rfq-01@bot.acme.example), and 1 starter mail template.
 *   --mode=stalwart Waits for Stalwart CE HTTP health and idempotently provisions the
 *                   Quickstart demo domain and mailboxes via Stalwart Management HTTP API.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

/**
 * Generates a password hash strictly compatible with `PgBffStore.verifyPrincipalPassword`:
 * `${salt}:${crypto.scryptSync(password, salt, 32).toString('hex')}`.
 */
export function hashQuickstartPassword(password, salt) {
  if (!password || typeof password !== 'string') {
    throw new Error('Quickstart password must be a non-empty string');
  }
  const normalizedSalt = salt && typeof salt === 'string' ? salt : `qs_${crypto.randomBytes(8).toString('hex')}`;
  if (normalizedSalt.includes(':') || normalizedSalt.startsWith('!')) {
    throw new Error('Invalid salt format for scrypt password hash');
  }
  const derivedHex = crypto.scryptSync(password, normalizedSalt, 32).toString('hex');
  return `${normalizedSalt}:${derivedHex}`;
}

/**
 * Lists SQL migration files in strict ascending filename order (001..008).
 */
export function listMigrationFiles(migrationsDir = path.join(REPO_ROOT, 'apps', 'bff', 'migrations')) {
  if (!fs.existsSync(migrationsDir)) {
    throw new Error(`Migrations directory not found: ${migrationsDir}`);
  }
  return fs
    .readdirSync(migrationsDir)
    .filter((file) => /^\d+_.*\.sql$/i.test(file))
    .sort((a, b) => a.localeCompare(b, 'en'))
    .map((file) => ({
      name: file,
      fullPath: path.join(migrationsDir, file),
    }));
}

/**
 * Builds deterministic, strictly idempotent Quickstart demo seed records.
 */
export function buildQuickstartDemoSeed(options = {}) {
  const demoPassword = options.demoPassword ?? process.env.QUICKSTART_DEMO_PASSWORD ?? 'TorchLinkDemo2026';
  const botDomain = (options.botDomain ?? process.env.QUICKSTART_BOT_DOMAIN ?? 'bot.acme.example')
    .trim()
    .toLowerCase();
  const rootDomain = botDomain.replace(/^bot\./, '') || 'acme.example';
  const tenantId = 'tnt_demo_acme';
  const legalEntityId = 'le_demo_hq';
  const projectId = 'DEMO-2026-001';
  const orgName = 'Acme Demo Corp';

  const tenant = {
    tenant_id: tenantId,
    legal_entity_id: legalEntityId,
    org_name: orgName,
    bot_subdomain: botDomain,
    smarthost_route_id: 'local',
  };

  const enterpriseProfile = {
    tenant_id: tenantId,
    legal_entity_id: legalEntityId,
    org_name: orgName,
    legal_entity_name: `${orgName} (Quickstart Demo HQ)`,
    bot_subdomain: botDomain,
    official_website: `https://www.${rootDomain}`,
    independent_verify_phone: '+1-555-0100',
    verify_phone_source: 'Acme Demo Corp Official Directory (Local Quickstart)',
    public_statement:
      'Local Quickstart demo directory for Acme Demo Corp collaborative Bots and authorization boundaries.',
    default_bot_boundary_note:
      'Authorized for routine commercial inquiries and scheduling only; no unilateral purchasing or contract signing authority.',
    public_directory_url: `https://verify.${botDomain}/enterprise-card`,
    self_asserted_disclaimer: '本页信息为企业自述，未经第三方机构核验，不代表第三方权威认证。',
  };

  const principals = [
    {
      principal_id: 'prn_qs_operator',
      user_id: 'usr_qs_operator',
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      username: 'operator',
      password_hash: hashQuickstartPassword(demoPassword, 'salt_qs_operator'),
      display_name: 'Alex Operator',
      title: 'Procurement Specialist (Demo)',
      avatar_text: 'A',
      primary_role: 'operator',
      roles: ['operator', 'procurement_operator', 'mailbox_custodian'],
      authorized_project_ids: [projectId],
      mailbox_id: 'mbx_qs_procurement',
      mailbox_address: `procurement@${botDomain}`,
      corp_email: `operator@${rootDomain}`,
      emp_no: 'DEMO-001',
    },
    {
      principal_id: 'prn_qs_manager',
      user_id: 'usr_qs_manager',
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      username: 'manager',
      password_hash: hashQuickstartPassword(demoPassword, 'salt_qs_manager'),
      display_name: 'Morgan Manager',
      title: 'Procurement Approval Lead (Demo)',
      avatar_text: 'M',
      primary_role: 'manager',
      roles: ['manager', 'procurement_manager', 'approval_lead'],
      authorized_project_ids: [projectId],
      mailbox_id: 'mbx_qs_manager',
      mailbox_address: `manager@${botDomain}`,
      corp_email: `manager@${rootDomain}`,
      emp_no: 'DEMO-002',
    },
    {
      principal_id: 'prn_qs_ops_admin',
      user_id: 'usr_qs_ops_admin',
      tenant_id: tenantId,
      legal_entity_id: legalEntityId,
      username: 'ops_admin',
      password_hash: hashQuickstartPassword(demoPassword, 'salt_qs_ops_admin'),
      display_name: 'Sam Ops Admin',
      title: 'Operations Administrator (Body-Isolated Demo)',
      avatar_text: 'O',
      primary_role: 'ops_admin',
      roles: ['ops_admin'],
      authorized_project_ids: [projectId],
      mailbox_id: 'mbx_qs_ops',
      mailbox_address: `ops@${botDomain}`,
      corp_email: `ops@${rootDomain}`,
      emp_no: 'DEMO-003',
    },
  ];

  const demoBot = {
    bot_id: 'bot_qs_rfq_01',
    internal_agent_id: 'TL-QS-RFQ-01',
    tenant_id: tenantId,
    legal_entity_id: legalEntityId,
    project_id: projectId,
    name: 'Acme Procurement Assistant',
    role_label: 'RFQ & Scheduling Assistant (Demo)',
    mailbox_address: `rfq-01@${botDomain}`,
    stalwart_account_id: 'rfq-01',
    lifecycle_state: 'active',
    fencing_epoch: 1,
    approver: 'Morgan Manager',
    since_label: 'Quickstart Demo Pre-Provisioned',
    national_aic_json: {
      status: 'unassigned',
      note: 'No national identity code assigned (Quickstart demo)',
    },
    acps_sandbox_json: {
      formatValid: false,
      note: 'Format/CRC-16 check only; not an official certification',
    },
    e2_public_card_json: {
      publisherDomain: botDomain,
      verificationLevel: 'E2',
      selfAssertedNote: `Self-asserted by ${botDomain} (not third-party verified)`,
      knownRevocationHistory: ['No revocation history'],
    },
    allowed_json: ['Draft routine commercial RFQs', 'Coordinate meeting availability'],
    forbidden_json: [
      'No inventory hold, production scheduling, or binding order commitments',
      'No direct IMAP/SMTP credentials or mailbox passwords',
    ],
    changes_json: ['Quickstart bootstrap: pre-provisioned active demo Bot'],
    business_card_json: {
      displayName: 'Acme Procurement Assistant',
      roleTitle: 'RFQ & Scheduling Assistant (Demo)',
      orgName,
      boundarySummary:
        'Routine commercial RFQ drafting and scheduling coordination only; no contract signing or binding purchase commitments.',
      verifyPhone: '+1-555-0100',
      publicCardUrl: `https://verify.${botDomain}/enterprise-card#rfq-01`,
      signatureText: `Acme Procurement Assistant | ${orgName}\nMailbox: rfq-01@${botDomain}\nVerify: +1-555-0100 | https://verify.${botDomain}/enterprise-card#rfq-01`,
      autoAppendSignature: true,
    },
  };

  const starterTemplate = {
    template_id: 'tpl_qs_rfq_intro',
    tenant_id: tenantId,
    legal_entity_id: legalEntityId,
    project_id: projectId,
    name: 'Standard RFQ Inquiry (Demo)',
    category: 'rfq',
    subject_template: '[RFQ] Request for Quotation & Lead Time',
    body_template:
      'Hello,\n\nWe are requesting a quotation, estimated lead time, and warranty terms for the attached specification.\n\nNote: This inquiry is for commercial quotation purposes only and does not constitute a binding order or contract commitment.',
    append_bot_signature: true,
    updated_by: 'Alex Operator',
  };

  return {
    tenant,
    enterpriseProfile,
    principals,
    demoBot,
    starterTemplate,
    stalwartAccounts: [
      {
        name: 'procurement',
        email: `procurement@${botDomain}`,
        description: 'TorchLink Quickstart Operator Mailbox',
      },
      {
        name: 'rfq-01',
        email: `rfq-01@${botDomain}`,
        description: 'TorchLink Quickstart Demo Bot Mailbox',
      },
      {
        name: 'manager',
        email: `manager@${botDomain}`,
        description: 'TorchLink Quickstart Approval Lead Mailbox',
      },
    ],
  };
}

function loadPgClientConstructor() {
  const candidateAnchors = [
    path.join(REPO_ROOT, 'apps', 'bff', 'package.json'),
    path.join(REPO_ROOT, 'package.json'),
  ];
  for (const anchor of candidateAnchors) {
    if (fs.existsSync(anchor)) {
      try {
        const req = createRequire(anchor);
        const pg = req('pg');
        if (pg?.Client) return pg.Client;
      } catch {
        // try next resolution anchor
      }
    }
  }
  const fallbackReq = createRequire(import.meta.url);
  return fallbackReq('pg').Client;
}

export async function runDbInit(options = {}) {
  const databaseUrl = options.databaseUrl ?? process.env.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error('DATABASE_URL is required for --mode=db');
  }
  const migrations = listMigrationFiles(options.migrationsDir);
  const seed = buildQuickstartDemoSeed(options);

  const PgClient = options.PgClient ?? loadPgClientConstructor();
  const client = new PgClient({ connectionString: databaseUrl });
  await client.connect();
  try {
    for (const mig of migrations) {
      const sql = fs.readFileSync(mig.fullPath, 'utf8');
      console.log(`[quickstart-db] Applying migration ${mig.name}...`);
      await client.query(sql);
    }

    await client.query(
      `INSERT INTO tenants_legal_entities (tenant_id, legal_entity_id, org_name, bot_subdomain, smarthost_route_id)
       VALUES ($1, $2, $3, $4, $5)
       ON CONFLICT (tenant_id, legal_entity_id) DO NOTHING`,
      [
        seed.tenant.tenant_id,
        seed.tenant.legal_entity_id,
        seed.tenant.org_name,
        seed.tenant.bot_subdomain,
        seed.tenant.smarthost_route_id,
      ],
    );

    await client.query(
      `INSERT INTO enterprise_profiles (
         tenant_id, legal_entity_id, org_name, legal_entity_name, bot_subdomain,
         official_website, independent_verify_phone, verify_phone_source,
         public_statement, default_bot_boundary_note, public_directory_url,
         self_asserted_disclaimer
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)
       ON CONFLICT (tenant_id, legal_entity_id) DO NOTHING`,
      [
        seed.enterpriseProfile.tenant_id,
        seed.enterpriseProfile.legal_entity_id,
        seed.enterpriseProfile.org_name,
        seed.enterpriseProfile.legal_entity_name,
        seed.enterpriseProfile.bot_subdomain,
        seed.enterpriseProfile.official_website,
        seed.enterpriseProfile.independent_verify_phone,
        seed.enterpriseProfile.verify_phone_source,
        seed.enterpriseProfile.public_statement,
        seed.enterpriseProfile.default_bot_boundary_note,
        seed.enterpriseProfile.public_directory_url,
        seed.enterpriseProfile.self_asserted_disclaimer,
      ],
    );

    for (const prn of seed.principals) {
      await client.query(
        `INSERT INTO principals (
           principal_id, user_id, tenant_id, legal_entity_id, username,
           password_hash, display_name, title, avatar_text, primary_role,
           roles, authorized_project_ids, mailbox_id, mailbox_address,
           corp_email, emp_no, status
         ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,'active')
         ON CONFLICT (principal_id) DO NOTHING`,
        [
          prn.principal_id,
          prn.user_id,
          prn.tenant_id,
          prn.legal_entity_id,
          prn.username,
          prn.password_hash,
          prn.display_name,
          prn.title,
          prn.avatar_text,
          prn.primary_role,
          prn.roles,
          prn.authorized_project_ids,
          prn.mailbox_id,
          prn.mailbox_address,
          prn.corp_email,
          prn.emp_no,
        ],
      );
    }

    const b = seed.demoBot;
    await client.query(
      `INSERT INTO bot_identities (
         bot_id, internal_agent_id, tenant_id, legal_entity_id, project_id,
         name, role_label, mailbox_address, stalwart_account_id, lifecycle_state,
         fencing_epoch, approver, since_label, national_aic_json, acps_sandbox_json,
         e2_public_card_json, allowed_json, forbidden_json, changes_json, business_card_json
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14::jsonb,$15::jsonb,$16::jsonb,$17::jsonb,$18::jsonb,$19::jsonb,$20::jsonb)
       ON CONFLICT (bot_id) DO NOTHING`,
      [
        b.bot_id,
        b.internal_agent_id,
        b.tenant_id,
        b.legal_entity_id,
        b.project_id,
        b.name,
        b.role_label,
        b.mailbox_address,
        b.stalwart_account_id,
        b.lifecycle_state,
        b.fencing_epoch,
        b.approver,
        b.since_label,
        JSON.stringify(b.national_aic_json),
        JSON.stringify(b.acps_sandbox_json),
        JSON.stringify(b.e2_public_card_json),
        JSON.stringify(b.allowed_json),
        JSON.stringify(b.forbidden_json),
        JSON.stringify(b.changes_json),
        JSON.stringify(b.business_card_json),
      ],
    );

    const t = seed.starterTemplate;
    await client.query(
      `INSERT INTO mail_templates (
         template_id, tenant_id, legal_entity_id, project_id, name,
         category, subject_template, body_template, append_bot_signature, updated_by
       ) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
       ON CONFLICT (template_id) DO NOTHING`,
      [
        t.template_id,
        t.tenant_id,
        t.legal_entity_id,
        t.project_id,
        t.name,
        t.category,
        t.subject_template,
        t.body_template,
        t.append_bot_signature,
        t.updated_by,
      ],
    );

    console.log(
      `[quickstart-db] Completed ${migrations.length} migrations and idempotent Quickstart seed (tenant=${seed.tenant.tenant_id}, domain=${seed.tenant.bot_subdomain}).`,
    );
  } finally {
    await client.end();
  }
}

async function waitForStalwartReady(baseUrl, fetchImpl, maxAttempts = 30, delayMs = 2000) {
  for (let attempt = 1; attempt <= maxAttempts; attempt++) {
    try {
      const res = await fetchImpl(`${baseUrl}/healthz/live`, { method: 'GET' });
      if (res.ok) {
        return;
      }
    } catch {
      // retry until Stalwart HTTP listener accepts connections
    }
    await new Promise((resolve) => setTimeout(resolve, delayMs));
  }
  throw new Error(`Timed out waiting for Stalwart at ${baseUrl}`);
}

async function createStalwartPrincipalIdempotent(baseUrl, adminAuthHeader, payload, fetchImpl) {
  const res = await fetchImpl(`${baseUrl}/api/principal`, {
    method: 'POST',
    headers: {
      Authorization: adminAuthHeader,
      'Content-Type': 'application/json',
      Accept: 'application/json',
    },
    body: JSON.stringify(payload),
  });
  const raw = await res.text();
  let parsed = null;
  if (raw.trim()) {
    try {
      parsed = JSON.parse(raw);
    } catch {
      parsed = null;
    }
  }
  const errorCode = parsed && typeof parsed.error === 'string' ? parsed.error : null;
  const alreadyExists =
    res.status === 409 || errorCode === 'alreadyExists' || errorCode === 'fieldAlreadyExists';

  if (alreadyExists) {
    console.log(`[quickstart-stalwart] Principal "${payload.name}" (${payload.type}) already exists — skipped.`);
    return { status: 'exists', name: payload.name };
  }
  if (!res.ok || errorCode) {
    throw new Error(
      `Failed to provision Stalwart principal "${payload.name}" (HTTP ${res.status}): ${raw || res.statusText}`,
    );
  }
  console.log(`[quickstart-stalwart] Created principal "${payload.name}" (${payload.type}).`);
  return { status: 'created', name: payload.name };
}

export async function runStalwartInit(options = {}) {
  const baseUrl = (options.baseUrl ?? process.env.STALWART_BASE_URL ?? 'http://stalwart-mail:8080').replace(
    /\/+$/,
    '',
  );
  const adminAuthHeader = options.adminAuthHeader ?? process.env.STALWART_ADMIN_AUTH_HEADER;
  const mailboxPassword = options.mailboxPassword ?? process.env.STALWART_MAILBOX_PASSWORD;
  if (!adminAuthHeader) {
    throw new Error('STALWART_ADMIN_AUTH_HEADER is required for --mode=stalwart');
  }
  if (!mailboxPassword) {
    throw new Error('STALWART_MAILBOX_PASSWORD is required for --mode=stalwart');
  }

  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const seed = buildQuickstartDemoSeed(options);
  const botDomain = seed.tenant.bot_subdomain;

  await waitForStalwartReady(
    baseUrl,
    fetchImpl,
    options.maxAttempts ?? 30,
    options.delayMs ?? 2000,
  );

  const results = [];
  results.push(
    await createStalwartPrincipalIdempotent(
      baseUrl,
      adminAuthHeader,
      {
        type: 'domain',
        name: botDomain,
        description: 'TorchLink Quickstart Local Demo Domain',
      },
      fetchImpl,
    ),
  );

  for (const acct of seed.stalwartAccounts) {
    results.push(
      await createStalwartPrincipalIdempotent(
        baseUrl,
        adminAuthHeader,
        {
          type: 'individual',
          name: acct.name,
          emails: [acct.email],
          secrets: [mailboxPassword],
          description: acct.description,
          roles: ['user'],
          enabledPermissions: [],
        },
        fetchImpl,
      ),
    );
  }

  console.log(`[quickstart-stalwart] Bootstrap complete for domain "${botDomain}".`);
  return results;
}

async function cliMain() {
  const modeArg = process.argv.find((arg) => arg.startsWith('--mode='));
  const mode = modeArg ? modeArg.slice('--mode='.length).trim() : '';
  if (mode === 'db') {
    await runDbInit();
    return;
  }
  if (mode === 'stalwart') {
    await runStalwartInit();
    return;
  }
  console.error('Usage: node deploy/quickstart/init-quickstart.mjs --mode=db|stalwart');
  process.exit(1);
}

const isDirectExecution =
  process.argv[1] && pathToFileURL(path.resolve(process.argv[1])).href === import.meta.url;

if (isDirectExecution) {
  cliMain().catch((err) => {
    console.error('[quickstart-init] FATAL:', err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
