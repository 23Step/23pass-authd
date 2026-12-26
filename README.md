# 23Pass™ Auth Sidecar (`23pass-authd`)

Zero-code reverse-proxy & API gateway authentication sidecar for **[23Pass™ Site Guard](https://23pass.com.au/site-guard)** (Route Guard mode).
Protects any HTTP/gRPC backend, legacy monolith, microservice fleet, or self-hosted tool (Grafana, Jenkins, Apache Guacamole, pgAdmin, vendor ERPs) behind **NGINX**, **Traefik**, **Caddy**, or **Envoy/Istio** with **zero application code changes**.

Public repository: [https://github.com/23Step/23pass-authd](https://github.com/23Step/23pass-authd) · Container image: `ghcr.io/23step/23pass-authd:latest` · npm: `@23pass/authd`

## Endpoints

| Path | Role |
| --- | --- |
| `ANY /check` & `/check/*` (alias `/_23pass_auth`) | External auth subrequest endpoint for Traefik `forwardAuth`, Caddy `forward_auth`, and Envoy/Istio `ext_authz` (`path_prefix: /check`). |
| `ANY /_23pass_auth_nginx` | Dedicated NGINX `auth_request` endpoint (returns `401` + `X-23Pass-Redirect` even when `PASS23_LOCK_PROXY_MODE=true`, and mirrors `Set-Cookie` headers onto single-value `X-23Pass-Set-Cookie-State`, `X-23Pass-Clear-Cookie-Prod`, `X-23Pass-Clear-Cookie-Dev`, and `X-23Pass-Set-Cookie-Session` headers). |
| `ANY /__23pass/callback` | Route `/__23pass/callback` directly here from your proxy for offline `ML-DSA-87` cookie sealing, `X-23Pass-Token` JSON exchange (16 KiB body cap), and 23Pass Dashboard signed health probes. |
| `GET /readyz` | Kubernetes / Docker readiness probe — returns `503` until initial policy sync completes, then `200`. |
| `GET /healthz` | Liveness probe (minimal output in production unless `PASS23_VERBOSE_HEALTHZ=true`). |

## Environment Variables

```bash
PASS23_SITE_KEY=pk_live_...
PASS23_SECRET_KEY=sk_live_...
PASS23_AUTH_ORIGIN=https://auth.23pass.com
PASS23_TRUSTED_GEO_PROVIDER=edge   # auto | edge | cloudflare | vercel | cloudfront | gcp | none
PASS23_PROXY_TYPE=auto             # auto | nginx | traefik | caddy | envoy (pin to match your proxy)
PASS23_PROXY_MODE=standard         # standard (Traefik/Caddy/Envoy) | nginx
PASS23_LOCK_PROXY_MODE=true        # default true: ignores untrusted ?mode= overrides on /check
PASS23_TRUSTED_PROXY_HOPS=1        # number of trusted reverse proxies appending to X-Forwarded-For
PORT=2323
```

## Quick Start (Docker or npm)

```bash
docker run -d --name 23pass-authd -p 127.0.0.1:2323:2323 \
  -e PASS23_SITE_KEY=pk_live_... \
  -e PASS23_SECRET_KEY="$PASS23_SECRET_KEY" \
  -e PASS23_TRUSTED_GEO_PROVIDER=edge \
  -e PASS23_PROXY_TYPE=nginx \
  ghcr.io/23step/23pass-authd:latest

# Or via npx (Node.js >= 22):
PASS23_SITE_KEY=pk_live_... PASS23_SECRET_KEY="$PASS23_SECRET_KEY" npx @23pass/authd
```
