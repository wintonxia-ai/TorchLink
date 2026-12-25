# ==============================================================================
# Multi-Stage Production Dockerfile for @torchlink/bff (P2 Hardened)
# - Stage 1 (builder): installs workspace deps & compiles dist/main.js
# - Stage 2 (runtime): production-only dependencies (ZERO devDependencies / tsx)
# ==============================================================================

FROM node:22.14.0-alpine AS builder
WORKDIR /build

RUN npm install -g pnpm@12.18.0

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/core-sdk/package.json packages/core-sdk/package.json
COPY apps/bff/package.json apps/bff/package.json

RUN pnpm install --frozen-lockfile --filter @torchlink/bff...

COPY packages/core-sdk packages/core-sdk
COPY apps/bff apps/bff

RUN pnpm --filter @torchlink/bff build

FROM node:22.14.0-alpine AS runtime
WORKDIR /app

RUN npm install -g pnpm@12.18.0

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml ./
COPY packages/core-sdk/package.json packages/core-sdk/package.json
COPY apps/bff/package.json apps/bff/package.json

# Production dependencies only — devDependencies (tsx, esbuild, @types/*) excluded
RUN pnpm install --frozen-lockfile --prod --filter @torchlink/bff...

COPY --from=builder /build/apps/bff/dist /app/apps/bff/dist
COPY --from=builder /build/apps/bff/migrations /app/apps/bff/migrations

RUN mkdir -p /var/lib/torchlink/handovers && chown -R node:node /var/lib/torchlink

ENV NODE_ENV=production
ENV BFF_HOST=0.0.0.0
ENV BFF_PORT=8787

EXPOSE 8787
USER node
CMD ["node", "apps/bff/dist/main.js"]
