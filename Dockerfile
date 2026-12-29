# =============================================================================
# 23Pass Zero-Code Reverse Proxy & API Gateway Auth Sidecar (`23pass-authd`)
# Drop in next to NGINX, Traefik, Caddy, Envoy/Istio, or Kong — zero app code.
# =============================================================================

FROM node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS builder
WORKDIR /app

COPY package.json package-lock.json tsconfig.json tsconfig.build.json ./
RUN npm ci --ignore-scripts

COPY src ./src
RUN npm run build && npm prune --omit=dev

FROM node:22-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS runtime
LABEL org.opencontainers.image.source="https://github.com/23Step/23pass-authd"
LABEL org.opencontainers.image.description="Official 23Pass Zero-Code Reverse Proxy & API Gateway Auth Sidecar (NGINX, Traefik, Caddy, Envoy/Istio)"
LABEL org.opencontainers.image.licenses="MIT"
WORKDIR /app
ENV NODE_ENV=production
ENV PORT=2323
ENV HOST=0.0.0.0

COPY --from=builder --chown=node:node /app/package.json ./package.json
COPY --from=builder --chown=node:node /app/node_modules ./node_modules
COPY --from=builder --chown=node:node /app/dist ./dist

# LOW-11: Strip bundled npm/npx/corepack/yarn from the runtime image
# to eliminate package-manager CVEs and minimize container attack surface.
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack \
           /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
           /opt/yarn* /usr/local/bin/yarn /usr/local/bin/yarnpkg

USER node
EXPOSE 2323

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 2323) + '/healthz').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "dist/server.js"]
