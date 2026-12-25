# ==============================================================================
# Multi-Stage Production Dockerfile for @torchlink/standalone-shell
# - Stage 1 (builder): installs workspace deps, builds production HTTP-only SPA,
#   and runs `pnpm verify:prod-bundle` (fail-closed: 0 mock/backend leakage)
# - Stage 2 (runtime): serves static assets via nginx:1.27-alpine with /api proxy
# ==============================================================================

FROM node:22.14.0-alpine AS builder
WORKDIR /build

RUN npm install -g pnpm@12.18.0

COPY package.json pnpm-workspace.yaml pnpm-lock.yaml tsconfig.base.json ./
COPY packages/core-sdk/package.json packages/core-sdk/package.json
COPY packages/http-adapter/package.json packages/http-adapter/package.json
COPY packages/mock-adapter/package.json packages/mock-adapter/package.json
COPY packages/views/package.json packages/views/package.json
COPY packages/torchling-mount/package.json packages/torchling-mount/package.json
COPY apps/standalone-shell/package.json apps/standalone-shell/package.json

RUN pnpm install --frozen-lockfile \
  --filter @torchlink/torchling-mount... \
  --filter @torchlink/standalone-shell...

COPY packages/core-sdk packages/core-sdk
COPY packages/http-adapter packages/http-adapter
COPY packages/mock-adapter packages/mock-adapter
COPY packages/views packages/views
COPY packages/torchling-mount packages/torchling-mount
COPY apps/standalone-shell apps/standalone-shell
COPY scripts/verify-prod-bundle.mjs scripts/verify-prod-bundle.mjs

ARG VITE_TORCHLINK_GITHUB_URL=https://github.com/wintonxia-ai/TorchLink
ENV VITE_TORCHLINK_GITHUB_URL=${VITE_TORCHLINK_GITHUB_URL}

RUN pnpm build:prod && pnpm verify:prod-bundle

FROM nginx:1.27-alpine AS runtime

COPY deploy/quickstart/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=builder /build/apps/standalone-shell/dist /usr/share/nginx/html

EXPOSE 80
CMD ["nginx", "-g", "daemon off;"]
