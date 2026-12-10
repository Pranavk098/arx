# syntax=docker/dockerfile:1
# ARX control plane image. Build from the repository root:
#
#   docker build -f apps/control-plane/Dockerfile -t arx/control-plane:<version> .
#
# Matches deploy/helm/arx: uid/gid 10001, non-root, read-only root filesystem (all writes go to
# /var/lib/arx or the chart's mounted data volume, plus /tmp), listens on 0.0.0.0:8080, /healthz probe.
# Secrets (ARX_CP_SESSION_SECRET, ARX_CP_WORM_* credentials) are injected at runtime, never baked in.

# ── builder: full install, compile workspaces, prune to production deps ──────────
FROM node:24-alpine AS builder
WORKDIR /app
ENV CI=true NPM_CONFIG_UPDATE_NOTIFIER=false NPM_CONFIG_FUND=false NPM_CONFIG_AUDIT=false

COPY package.json package-lock.json tsconfig.base.json ./
COPY packages ./packages
# static-gate's build bundles the root policy packs into its dist/.
COPY policies ./policies
COPY apps/control-plane ./apps/control-plane

RUN npm ci --ignore-scripts \
 && npm run build \
 && npm prune --omit=dev --ignore-scripts \
 && find packages apps -type d \( -name src -o -name test -o -name tests \) -prune -exec rm -rf {} + \
 && find packages apps -name '*.tsbuildinfo' -delete \
 && npm cache clean --force

# ── runtime: production deps + compiled output only ─────────────────────────────
FROM node:24-alpine AS runtime
WORKDIR /app

RUN addgroup -g 10001 -S arx \
 && adduser -u 10001 -S -G arx -h /var/lib/arx -s /sbin/nologin arx \
 && mkdir -p /var/lib/arx/worm \
 && chown -R 10001:10001 /var/lib/arx \
 && chmod 0750 /var/lib/arx

COPY --from=builder --chown=root:root /app/package.json /app/package-lock.json ./
COPY --from=builder --chown=root:root /app/node_modules ./node_modules
COPY --from=builder --chown=root:root /app/packages ./packages
COPY --from=builder --chown=root:root /app/apps/control-plane ./apps/control-plane

ENV NODE_ENV=production \
    ARX_CP_HOST=0.0.0.0 \
    ARX_CP_PORT=8080 \
    ARX_CP_DB=/var/lib/arx/control-plane.sqlite \
    ARX_CP_WORM_DIR=/var/lib/arx/worm

USER 10001:10001
VOLUME ["/var/lib/arx"]
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.ARX_CP_PORT||'8080')+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"]

CMD ["node", "apps/control-plane/dist/main.js"]
