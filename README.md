<p align="center">
  <img src="./docs/assets/torchlink-hero.png" alt="TorchLink — Open-Source Enterprise Bot Identity, Email & Calendar Platform" width="100%" />
</p>

<p align="center">
  <strong>English</strong> · <a href="./README.zh-CN.md">简体中文</a>
</p>

<p align="center">
  <a href="./LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-D97706?style=flat-square" alt="Apache-2.0 License" /></a>
  <img src="https://img.shields.io/badge/Node.js-%E2%89%A522.0-339933?style=flat-square&logo=node.js&logoColor=white" alt="Node.js >= 22" />
  <a href="./packages/mcp-server/README.md"><img src="https://img.shields.io/badge/MCP%20Server-19%20Zero--Dep%20Tools-0F766E?style=flat-square" alt="19 Zero-Dep MCP Tools" /></a>
  <a href="https://link.torchling.com/"><img src="https://img.shields.io/badge/Live%20Portal-link.torchling.com-1C1917?style=flat-square" alt="Live Portal" /></a>
  <a href="https://www.torchling.com/docs/torchlink.html"><img src="https://img.shields.io/badge/Product%20Docs-torchling.com%2Fdocs-B45309?style=flat-square" alt="Product Docs" /></a>
</p>

---

**TorchLink** is an open-source, self-hosted **enterprise Bot identity, email, and calendar platform** built as a core member of the [Torchling AI Organization Ecosystem](https://www.torchling.com/).

It gives AI Bots real, auditable corporate mailboxes, electronic business cards, and RFC-compliant calendar workflows under your own domain—**without ever handing plaintext mailbox passwords or direct IMAP/SMTP access to an AI agent**.

---

## Why TorchLink Exists

When enterprises move AI agents from internal chat windows into real external workflows—handling supplier RFQs, scheduling technical calls, or coordinating cross-department handoffs—standard email setups break down fast:

1. **Sharing human credentials breaks accountability.** Handing an employee's plaintext mailbox password or SMTP key to an AI agent means you cannot tell human replies from Bot replies, and revoking a runaway Bot forces you to lock out the human mailbox.
2. **External emails are an untrusted attack surface.** Prompt injections hidden inside vendor HTML emails or rogue attachments can trick an unrestricted agent into leaking internal pricing or making unauthorized commitments.
3. **Naive calendar invites leak business relationships.** Sending a single multi-attendee `.ics` invite to competing vendors exposes everyone's email addresses, while exposing full calendar titles during free/busy lookups leaks confidential meetings.

TorchLink solves this at the infrastructure layer by placing a **Zero-Trust BFF Control Plane** between your humans/AI Bots and an isolated, standards-compliant mail kernel. Every Bot gets a scoped identity, a revocable per-Bot token, explicit approval guardrails, and an audit trail—while human custodians keep full oversight and one-click takeover authority.

---

## Inside TorchLink

<table>
  <tr>
    <td width="50%">
      <img src="./docs/assets/screenshots/01-login.png" alt="TorchLink Login Portal" />
      <p align="center"><sub><strong>Dual-Theme Login Portal</strong> — Light/dark "Twin Shores" visual shell with direct open-source & ecosystem navigation.</sub></p>
    </td>
    <td width="50%">
      <img src="./docs/assets/screenshots/02-mail.png" alt="TorchLink Human-AI Inbox" />
      <p align="center"><sub><strong>Human-AI Co-Managed Inbox</strong> — Bot drafts awaiting human approval, E1/E0 domain verification badges, blocked remote tracking pixels, and high-risk auto-reply pause.</sub></p>
    </td>
  </tr>
  <tr>
    <td width="50%">
      <img src="./docs/assets/screenshots/03-calendar.png" alt="TorchLink Layered Calendar" />
      <p align="center"><sub><strong>Layered Calendar & RFC 5545/6047 Invites</strong> — Unified human & Bot timelines, CalDAV free/busy lookups without title leaks, and isolated external ICS invitations.</sub></p>
    </td>
    <td width="50%">
      <img src="./docs/assets/screenshots/04-bots.png" alt="TorchLink My Bots & Identity Card" />
      <p align="center"><sub><strong>My Bots & Identity Governance</strong> — Explicit allowlists and redlines, corporate electronic business cards, and one-click Stop-and-Handover revocation.</sub></p>
    </td>
  </tr>
</table>

---

## Core Capabilities

| Module | What It Delivers |
| :--- | :--- |
| **Mail (`MailApp`)** | Unified human + Bot inbox, thread search, business labels, Bot-draft review before send, HTML stationery templates, remote tracking pixel blocking, SPF/DKIM/DMARC domain checks (`E2`/`E1`/`E0`), and controlled internal forwarding (`<= 3` hops). |
| **Layered Calendar (`CalendarApp`)** | Layered personal and Bot calendars over CalDAV, zero-title-leak free/busy scheduling with suggested time slots, two-phase `previewDigest` + `idempotencyKey` invitation sending, default `isolated` single-`ATTENDEE` external `.ics`, and automatic inbound RSVP (`ACCEPTED` / `DECLINED` / `TENTATIVE`) syncing. |
| **Contacts (`ContactsApp`)** | Corporate directory with active `internal_bot` identity projection, verified enterprise & Bot electronic business cards, and scoped directory visibility. |
| **My Bots (`BotIdentityApp`)** | Bot registration & approval lifecycle, dedicated `@bot.<your-domain>` mailbox prefixes, per-Bot `tlbot_*` token issuance, explicit allowlist/redline profiles, AES-256-GCM X.509 certificate storage, and instant **Stop-and-Handover** revocation. |
| **Dual-Mode Deployment** | Run **standalone** via Docker Compose or Zone-A/Zone-B HA failover, **or** mount natively inside [Torchling 3.0](https://github.com/wintonxia-ai/Torchling-powered-by-Rakazo-Apache-2.0-) via pure-React `@torchlink/torchling-mount` (zero `iframe`, short-lived Ed25519 Host Assertions with multi-`kid` & `jti` replay protection). |

---

## Zero-Trust Architecture & Security Boundaries

<p align="center">
  <img src="./docs/assets/torchlink-architecture.png" alt="TorchLink Zero-Trust Architecture Diagram" width="100%" />
</p>

Every security guarantee in TorchLink is enforced server-side in `apps/bff`, not by prompt instructions alone:

- **Zero Plaintext Credentials for Bots**: Bots never receive IMAP/SMTP passwords or direct mail-server network access. Every call authenticates with a per-Bot `tlbot_*` token stored as a SHA-256 digest in PostgreSQL 16 and bound to `(tenantId, legalEntityId, projectId, botId, fencingEpoch)`.
- **Instant Stop-and-Handover Revocation**: Clicking **Stop & Handover** immediately advances the `fencingEpoch` and revokes active Bot sessions/tokens across channels, while keeping the underlying human mailbox usable.
- **High-Risk Commercial Downgrade (Fail-Closed)**: Outbound messages containing commercial commitments (production scheduling, inventory holds, wire transfers, or bank-account changes) are automatically blocked from auto-send and downgraded into human-reviewed drafts.
- **Prompt-Injection Fence & Streaming Attachment Guard**: External email bodies returned to Bots are wrapped in `[UNTRUSTED EXTERNAL EMAIL CONTENT]` with explicit `E2`/`E1`/`E0` verification levels. Attachment downloads enforce a 25 MiB constant-memory streaming cap, SHA-256 integrity checks, and symlink/overwrite/sensitive-path blocklists.
- **Least-Privilege Operations & Boot Lockout**: The `ops_admin` role is physically blocked (`HTTP 403`) from reading mail bodies or attachments. Setting `BFF_AUTO_SEND_LOCKED_ON_BOOT=true` enforces fail-closed outbound lockout (`HTTP 423`) after cold restarts until an authorized custodian unlocks it.
- **Build-Time Prod Hygiene**: `pnpm verify:prod-bundle` verifies that production SPA bundles contain zero mock adapters, zero mock scenarios, and zero mail-kernel credentials.

See [SECURITY.md](./SECURITY.md) for vulnerability disclosure and hardening checklists.

---

## Zero-Dependency MCP Server (`@torchlink/mcp-server`)

`@torchlink/mcp-server` exposes **19 production MCP tools** over standard `stdio` JSON-RPC 2.0 with **zero runtime dependencies** (`"dependencies": {}`), ready for Claude Desktop, Cursor, Codex, OpenClaw, and Torchling 3.0 Bots.

| Category | Tools | Key Guardrails |
| :--- | :--- | :--- |
| **Identity & Health (2)** | `torchlink_whoami`, `torchlink_mailbox_health` | Returns bound Bot identity, active `fencingEpoch`, and JMAP/CalDAV sync health. |
| **Mail, Drafts & Attachments (9)** | `torchlink_list_threads`, `torchlink_read_thread`, `torchlink_download_attachment`, `torchlink_create_draft`, `torchlink_read_draft`, `torchlink_delete_draft`, `torchlink_send_email`, `torchlink_list_templates`, `torchlink_update_thread` | `[UNTRUSTED EXTERNAL EMAIL CONTENT]` fence, 25 MiB streaming download + SHA-256, `draftId` auto-fill, local attachment support, automatic `In-Reply-To`/`References`. |
| **Contacts & Internal Forward (2)** | `torchlink_list_contacts`, `torchlink_internal_forward` | Corporate + `internal_bot` directory; internal forward enforces `<= 3` hops loop-breaker, strips external recipients/links/headers, zero external delivery. |
| **Calendar, Free/Busy & ICS (6)** | `torchlink_list_calendar_events`, `torchlink_query_free_busy`, `torchlink_preview_calendar_invitation`, `torchlink_confirm_calendar_invitation`, `torchlink_list_calendar_invitations`, `torchlink_get_calendar_invitation` | `<= 90d` query window, zero-title-leak CalDAV free/busy + `suggestedSlots`, `timingSafeEqual` SHA-256 `previewDigest` + `idempotencyKey`, default `isolated` single-`ATTENDEE` external `.ics`, inbound RSVP auto-sync. |

### Configure in Your MCP Client

```json
{
  "mcpServers": {
    "torchlink": {
      "command": "node",
      "args": ["/path/to/TorchLink/packages/mcp-server/dist/cli.js"],
      "env": {
        "TORCHLINK_BFF_BASE_URL": "http://localhost:8080",
        "TORCHLINK_BOT_TOKEN": "tlbot_replace_with_issued_token"
      }
    }
  }
}
```

Full tool schemas and response contracts live in [packages/mcp-server/README.md](./packages/mcp-server/README.md).

---

## 3-Step Local Quickstart (Docker Compose)

Spin up the complete local stack—PostgreSQL 16.6, automated migrations (`001`–`008`), unmodified Stalwart Mail Server CE `v0.13.3`, Fastify BFF, and Nginx Web UI—in three commands:

```bash
# 1. Create local quickstart environment file
cp .env.quickstart.example .env.quickstart

# 2. Build and launch all services (idempotent DB + Stalwart demo bootstrap included)
docker compose -f docker-compose.quickstart.yml --env-file .env.quickstart up -d --build

# 3. Verify health
curl -fsS http://localhost:8080/api/v1/health
```

Open **`http://localhost:8080`** and sign in with the seeded local demo accounts (all share demo password **`TorchLinkDemo2026`**):

| Username | Role | Seeded Mailbox | Notes |
| :--- | :--- | :--- | :--- |
| `operator` | Operator / Custodian | `procurement@bot.acme.example` | Pre-seeded with active Bot `rfq-01@bot.acme.example` |
| `manager` | Approver / Manager | `manager@bot.acme.example` | Reviews high-risk Bot drafts and identity requests |
| `ops_admin` | Operations Admin | `ops@bot.acme.example` | Infrastructure health only (`HTTP 403` on mail bodies & attachments) |

> **WARNING — LOCAL DEMO ONLY**: `docker-compose.quickstart.yml` and `.env.quickstart.example` ship with fixed demo credentials (`TorchLinkDemo2026`) and local-only HTTP (`BFF_COOKIE_SECURE=false`) for fast evaluation. Do **not** expose this stack directly to the public internet. For production single-host or Zone-A / Zone-B HA failover deployments, follow [`deploy/self-hosted-mail/`](./deploy/self-hosted-mail/), [`RUNBOOK_FAILOVER_AND_DELIVERABILITY.md`](./deploy/self-hosted-mail/RUNBOOK_FAILOVER_AND_DELIVERABILITY.md), and [`SECURITY.md`](./SECURITY.md).

---

## Monorepo Layout & Local Development

Requires **Node.js `>= 22.0.0`** and **pnpm `>= 9.0.0`**.

```text
TorchLink/
├── apps/
│   ├── bff/                        # Node 22 + Fastify Zero-Trust BFF, PG16 migrations (001–008), Bot Gateway
│   └── standalone-shell/           # Production React 19 SPA + Nginx reverse proxy Dockerfile
├── packages/
│   ├── core-sdk/                   # Shared domain types, HTTP client, security & validation contracts
│   ├── views/                      # Shared Mail, Calendar, Contacts & My Bots UI modules + theme tokens
│   ├── http-adapter/               # Production BFF HTTP adapter
│   ├── mock-adapter/               # Synthetic demo adapter (stripped at build time in production builds)
│   ├── torchling-mount/            # Pure-React zero-iframe mount package for Torchling 3.0
│   └── mcp-server/                 # Zero-runtime-dependency 19-tool MCP Server (stdio JSON-RPC 2.0)
├── deploy/
│   ├── quickstart/                 # Idempotent quickstart bootstrapper & Stalwart local config
│   └── self-hosted-mail/           # Production Zone-A / Zone-B HA Compose & Failover Runbook
└── tools/                          # Bundle hygiene & release verification scripts
```

Common development commands:

```bash
pnpm install              # Install workspace dependencies
pnpm dev                  # Start standalone UI in synthetic Mock Mode (http://localhost:5173)
pnpm typecheck            # Run TypeScript checks across all apps & packages
pnpm test                 # Run Vitest unit, security & compliance test suites
pnpm verify:prod-bundle   # Build production SPA and assert zero mock/kernel leakage
```

---

## Part of the Torchling Ecosystem

TorchLink runs independently for any enterprise or agent framework, and pairs natively with **Torchling 3.0**:

- **Torchling 3.0 Open-Source Repository**: [github.com/wintonxia-ai/Torchling-powered-by-Rakazo-Apache-2.0-](https://github.com/wintonxia-ai/Torchling-powered-by-Rakazo-Apache-2.0-)
- **Torchling Official Site**: [www.torchling.com](https://www.torchling.com/)
- **TorchLink Live Portal**: [link.torchling.com](https://link.torchling.com/)
- **Unified Product Documentation**: [www.torchling.com/docs/torchlink.html](https://www.torchling.com/docs/torchlink.html)

---

## License & Third-Party Compliance

- **Original Source Code (`Apache-2.0`)**: All original source code in this repository is licensed under the **Apache License, Version 2.0**. See [LICENSE](./LICENSE), [NOTICE](./NOTICE), and [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md).
- **Zero Embedded Mail-Server Source**: This repository contains **zero** source code from Stalwart Mail Server or Roundcube.
- **Unmodified Stalwart Mail Server CE (`GNU AGPLv3`)**: Both `docker-compose.quickstart.yml` and `deploy/self-hosted-mail/` pull the unmodified official container image `stalwartlabs/stalwart:v0.13.3` (upstream: [github.com/stalwartlabs/stalwart](https://github.com/stalwartlabs/stalwart)), licensed under the **GNU Affero General Public License v3.0 (AGPLv3)**. It runs as an isolated container process and communicates with `apps/bff` solely over standard network protocols (JMAP, CalDAV, SMTP, IMAP, HTTP).
- **AGPLv3 Section 13 Notice for Downstream Deployers**: Running the unmodified official Stalwart image as a separate network service does not change the Apache-2.0 license of TorchLink's original code. However, if you **modify Stalwart Mail Server itself** and provide network access to that modified server, you must comply with **GNU AGPLv3 Section 13** and make the corresponding source code of your modified Stalwart available to its network users (see [THIRD_PARTY_NOTICES.md](./THIRD_PARTY_NOTICES.md)).
- **Pluggable Mail Kernel (`SelfHostedMailKernelAdapter`)**: Enterprises requiring a non-AGPL mail server or a commercial Stalwart Enterprise License (SEL) can implement the adapter interface at [`apps/bff/src/kernel/types.ts`](./apps/bff/src/kernel/types.ts) without changing any UI, BFF policy, or MCP tool contract.

---

## Contributing

Bug reports, security hardening proposals, kernel adapters, and documentation improvements are welcome. Please read [CONTRIBUTING.md](./CONTRIBUTING.md) before opening a pull request.
