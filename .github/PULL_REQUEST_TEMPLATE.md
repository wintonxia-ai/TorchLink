## Summary

<!-- Briefly explain what this PR changes and why. -->

## Affected Areas

- [ ] `apps/bff` (Control Plane / Bot Gateway / Migrations)
- [ ] `apps/standalone-shell` / `packages/views` (Web UI)
- [ ] `packages/mcp-server` (Zero-Dep MCP Server)
- [ ] `packages/torchling-mount` (Torchling Pure-React Mount)
- [ ] `deploy/` / Docker Compose
- [ ] Documentation / Community Files

## Verification

- [ ] `pnpm typecheck` passes
- [ ] `pnpm test` passes (including `apps/bff/tests/quickstart-init-and-compliance.test.ts`)
- [ ] `pnpm verify:prod-bundle` passes (if frontend or shared packages changed)

## Security & Compliance Checklist

- [ ] No plaintext mailbox credentials or direct IMAP/SMTP access exposed to Bots
- [ ] No private domains, tokens, secrets, or real customer data added
- [ ] No AGPLv3 / third-party mail-server source code embedded (strict IPC isolation preserved)
- [ ] `packages/mcp-server` retains zero runtime dependencies (`"dependencies": {}`)
