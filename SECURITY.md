# Security Policy

## Architectural Security Boundaries

TorchLink is engineered around strict defense-in-depth boundaries for enterprise Bot email and calendar collaboration:

1. **Zero Direct Mail-Server Credentials for Bots**:
   - AI Bots NEVER receive mailbox passwords or direct IMAP/SMTP credentials.
   - All Bot mail operations flow through the controlled BFF Bot Gateway (`POST /api/v1/internal/bot-gateway/execute`) authenticated by per-Bot `tlbot_*` tokens (stored strictly as SHA-256 hashes in PostgreSQL) bound to `(tenantId, legalEntityId, projectId, botId, fencingEpoch)`.
   - Stopping a Bot (`stop-and-handover`), rotating, or revoking its token immediately invalidates subsequent calls fail-closed (`401/403`).

2. **Physical Mail-Body Isolation for Operations Admins (`ops_admin`)**:
   - Users with `ops_admin` privileges are strictly prevented from reading mail bodies, commercial quotes, or attachment contents. Mail content routes fail-closed with HTTP `403 Forbidden` for `ops_admin` principals.

3. **Fail-Closed Host Assertion SSO Verification**:
   - Embedded host SSO assertions (`X-TorchLink-Host-Assertion`) support Ed25519 multi-`kid` verification (with exact `kid` matching and zero cross-key fallback), strict `iss`/`aud` allowlists, and `jti` replay protection. Missing or misconfigured verification keys fail closed (`503`/`401`).
   - Standalone web sessions use `HttpOnly; SameSite=Lax` cookies with Origin allowlist and CSRF token enforcement—never `localStorage` bearer tokens.

4. **MCP Server Credential & Prompt-Injection Defenses**:
   - `@torchlink/mcp-server` prohibits passing secrets via CLI flags (`--token`, `--credential`), requires restricted-permission config files or managed environment variables, wraps external email bodies in `[UNTRUSTED EXTERNAL EMAIL CONTENT]` fences, and enforces an outbound sensitive-credential/secret exfiltration blocklist before sending.
   - High-risk commercial commitments (production scheduling, inventory holds, wire transfers, bank account changes) are intercepted fail-closed and downgraded to human-reviewed drafts.

5. **Production Bundle Purity & Secret Encryption**:
   - `pnpm verify:prod-bundle` guarantees zero mock adapters, fault simulators, or BFF/mail-kernel modules leak into frontend production bundles.
   - Bot X.509 certificate private keys are encrypted at rest with AES-256-GCM (`BFF_CERT_ENCRYPTION_KEY`, >= 32 characters enforced fail-closed at startup in production / PostgreSQL mode).
   - Emergency handover bundles (`.tlpkg`) are split-privilege encrypted with Ed25519 attestation; online services never hold decryption private keys.

---

## Production Hardening Checklist

Before deploying TorchLink outside local development/Quickstart:

- Generate strong unique random secrets (`openssl rand -hex 32`) for `POSTGRES_PASSWORD`, `STALWART_ADMIN_PASSWORD`, `BFF_BOT_GATEWAY_SECRET`, and `BFF_CERT_ENCRYPTION_KEY`.
- Never use `.env.quickstart.example` credentials in production.
- Terminate TLS (HTTPS) in front of `torchlink-web` and set `BFF_COOKIE_SECURE=true`.
- Restrict `BFF_ALLOWED_ORIGINS` strictly to your HTTPS production origin(s).
- Set `BFF_AUTO_SEND_LOCKED_ON_BOOT=true` so restarts require explicit verification before resuming automated Bot outbound sending.
- Bind Stalwart Management HTTP (`8080`) strictly to loopback or an internal private network—never expose it to the public internet.

---

## Reporting a Vulnerability

If you discover a security vulnerability in TorchLink:

1. **Do NOT open a public GitHub issue** for unpatched security vulnerabilities.
2. Report privately via [GitHub Security Advisories](https://github.com/wintonxia-ai/TorchLink/security/advisories/new) on `wintonxia-ai/TorchLink`.
3. Include a clear description of the vulnerability, affected component/version, reproduction steps, and potential impact.

We aim to acknowledge security reports within 72 hours and coordinate a fix and disclosure timeline with the reporter.
