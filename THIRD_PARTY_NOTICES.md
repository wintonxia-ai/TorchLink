# Third-Party Notices and License Disclosures

TorchLink source code in this repository is licensed under the **Apache License, Version 2.0** (see [LICENSE](./LICENSE)).

This document summarizes the licenses of Node.js/npm dependencies and external container images referenced by Docker Compose deployment templates, including the architectural and licensing boundary with Stalwart Mail Server (Community Edition).

---

## 1. Node.js / npm Dependencies

Across the locked workspace dependency tree (339 direct and transitive npm packages in `pnpm-lock.yaml`):

- **Copyleft (GPL / AGPL / LGPL / SSPL / BUSL / MPL) npm dependencies**: **0**
- **License breakdown**:
  - **MIT**: 301 packages (e.g., `fastify`, `@fastify/cookie`, `pg`, `zod`, `react`, `react-dom`, `@tanstack/react-query`, `@radix-ui/*`, `tailwindcss`, `vite`, `vitest`)
  - **ISC**: 18 packages (e.g., `lucide-react`)
  - **Apache-2.0**: 8 packages (e.g., `typescript`)
  - **BSD-3-Clause**: 6 packages
  - **BSD-2-Clause**: 2 packages
  - **CC-BY-4.0**: 1 package (`caniuse-lite`, frontend build-time CSS autoprefixer/Browserslist data only)
  - **MIT-0**: 1 package
  - **0BSD**: 1 package
  - **Undeclared transitive dev dependency**: 1 package (`benchmarks@1.0.0`, test/dev toolchain only; excluded from production bundles and runtime containers)

All runtime and build-time npm dependencies are permissive and compatible with Apache-2.0.

---

## 2. External Container Images Referenced in Deployment Orchestration

Docker Compose files (`docker-compose.quickstart.yml`, `deploy/self-hosted-mail/`) reference unmodified upstream container images that are pulled independently at runtime from public registries:

| Component | Pinned Image Tag | License | Modification State | Integration / IPC Boundary |
|---|---|---|---|---|
| **Stalwart Mail & Collaboration Server (CE)** | `stalwartlabs/stalwart:v0.13.3` | **GNU AGPLv3** (or commercial SEL) | **Unmodified** | Separate container process; BFF communicates strictly over standard network protocols (JMAP RFC 8620/8621, CalDAV RFC 4791/6638, SMTP/IMAP, Management HTTP API). Zero Rust crate linking, zero code sharing, zero frontend bundling. |
| **PostgreSQL** | `postgres:16.6-alpine` | PostgreSQL License | Unmodified | Separate container process accessed via TCP (`pg`). |
| **Nginx** (Quickstart web proxy) | `nginx:1.27-alpine` | BSD-2-Clause | Unmodified | Separate container process serving static SPA files and reverse-proxying `/api/`. |
| **Node.js 22 LTS** | `node:22.14.0-alpine` | MIT | Unmodified | Container runtime base image. |
| **Roundcube Webmail** (optional Zone-B failover) | `roundcube/roundcubemail:1.6.9-apache` | GNU GPLv3 (with OpenSSL exception) | Unmodified | Optional isolated Zone-B break-glass container; zero coupling to TorchLink BFF. |
| **curl** (optional Zone-B watchdog) | `curlimages/curl:8.12.1` | curl / MIT | Unmodified | Optional out-of-band alerting container. |
| **AWS CLI** (optional Zone-A encrypted backup sync) | `amazon/aws-cli:2.24.14` | Apache-2.0 | Unmodified | Optional ciphertext-only `.tlpkg` S3 sync worker. |

---

## 3. Stalwart CE (GNU AGPLv3) Isolation & Compliance Disclosures

1. **Clear Scope of Apache-2.0 Licensing**:
   All original source code in the TorchLink repository—including `apps/standalone-shell`, `apps/bff`, `packages/*`, `tools/provider-spike-probe`, and deployment orchestration templates—is licensed under **Apache License 2.0**. **This repository neither contains nor distributes any source code or modified binaries of Stalwart or Roundcube.**

2. **Unmodified Independent Container & Inter-Process Boundary**:
   The Quickstart and self-hosted Compose templates reference the official, unmodified upstream image `stalwartlabs/stalwart:v0.13.3` (GNU AGPLv3). TorchLink BFF maintains **zero source modifications, zero static/dynamic linking, zero shared memory, and zero in-process embedding** with Stalwart; all communication occurs strictly across container boundaries via open network protocols (JMAP, CalDAV, SMTP/IMAP, and Management HTTP API). Additionally, `pnpm verify:prod-bundle` enforces at build time that zero BFF or Stalwart identifiers exist in frontend production bundles.

3. **Upstream Source Code & License Links**:
   - **Stalwart Mail Server** official source repository: <https://github.com/stalwartlabs/stalwart>
   - **GNU Affero General Public License v3.0 (AGPLv3)** full text: <https://www.gnu.org/licenses/agpl-3.0.html>
   - **Roundcube Webmail** (optional Zone-B failover template) official source repository: <https://github.com/roundcube/roundcubemail>
   - **GNU General Public License v3.0 (GPLv3)** full text: <https://www.gnu.org/licenses/gpl-3.0.html>

4. **Downstream Operator Compliance Notice (AGPLv3 §13)**:
   Downstream users who run the unmodified upstream `stalwartlabs/stalwart` container remain subject to its GNU AGPLv3 license terms. If you modify Stalwart's source code and allow users to interact with the modified version remotely over a computer network, **AGPLv3 Section 13** requires you to prominently offer those users access to the Corresponding Source of your modified Stalwart build.

5. **Pluggable Mail Kernel Abstraction**:
   `apps/bff/src/kernel/types.ts` defines the `SelfHostedMailKernelAdapter` interface, decoupling TorchLink BFF and frontend business logic from any specific mail server implementation. Organizations whose internal compliance policies restrict AGPLv3 containers may implement an alternative `SelfHostedMailKernelAdapter` backed by another standards-compliant mail/calendar server, or obtain a commercial Stalwart Enterprise License (SEL) from Stalwart Labs without rewriting TorchLink's UI or control-plane workflows.
