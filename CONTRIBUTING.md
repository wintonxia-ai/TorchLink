# Contributing to TorchLink

Thank you for your interest in contributing to **TorchLink**! We welcome bug reports, security hardening improvements, mail-kernel adapters, MCP server enhancements, and documentation fixes.

## Development Prerequisites

- **Node.js** `>= 22.0.0`
- **pnpm** `>= 9.0.0`
- **Docker** & **Docker Compose** (optional, required only for full Quickstart / integration testing)

## Local Setup & Verification

```bash
pnpm install
pnpm typecheck
pnpm test
pnpm verify:prod-bundle
```

Before opening a pull request, make sure:

1. `pnpm typecheck` passes with zero errors.
2. `pnpm test` passes cleanly, including `apps/bff/tests/quickstart-init-and-compliance.test.ts`.
3. `pnpm verify:prod-bundle` passes (no mock adapters, demo scenarios, or kernel credentials leak into production SPA bundles).

## Core Engineering & Compliance Rules

Please keep these invariants intact in every contribution:

- **Zero Plaintext Bot Credentials**: AI Bots must never receive plaintext mailbox passwords or direct IMAP/SMTP access. All Bot operations go through the BFF gateway with scoped `tlbot_*` tokens and `fencingEpoch` checks.
- **Fail-Closed Security Defaults**: High-risk commercial commitments downgrade to human-reviewed drafts; `ops_admin` cannot read mail bodies or attachments (`HTTP 403`); external `.ics` invitations default to `isolated` single-`ATTENDEE` delivery.
- **Zero-Dependency MCP Server**: Keep `packages/mcp-server` strictly at zero runtime dependencies (`"dependencies": {}`) so downstream agents can run it cleanly with Node.js 22+.
- **License & AGPLv3 Isolation Boundary**: All original code in this repository is licensed under **Apache-2.0**. Never vendor, copy, or link GNU AGPLv3 source code (such as Stalwart Mail Server) into this repository. Keep all mail-kernel integration strictly over network IPC behind `SelfHostedMailKernelAdapter` (`apps/bff/src/kernel/types.ts`).
- **No Real Secrets or Private Data**: Never commit real domains, private IPs, tokens, certificates, or customer data. Use RFC 2606 example domains (`*.example`) in tests, docs, and mock fixtures.

## Pull Request Process

1. Fork the repository and create a focused branch from `main` (e.g. `fix/calendar-rsvp-parse` or `feat/kernel-adapter-cyrus`).
2. Keep commits clean and descriptive (Conventional Commits style preferred, such as `fix(bff): ...`, `feat(mcp): ...`, `docs(repo): ...`).
3. Fill out the pull request template with what changed, how you tested it, and any security/compliance impact.

## Reporting Security Vulnerabilities

Please **do not** open a public GitHub issue for security vulnerabilities. Follow the private disclosure instructions in [SECURITY.md](./SECURITY.md).
