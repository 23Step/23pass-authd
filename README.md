# 23Pass Auth Sidecar (`23pass-authd`)

Zero-code reverse-proxy & API gateway authentication sidecar for **[23Pass](https://23pass.com.au)**.
Protects any HTTP/gRPC backend, legacy monolith, microservice fleet, or self-hosted tool (Grafana, Jenkins, Apache Guacamole, pgAdmin, vendor ERPs) behind **NGINX**, **Traefik**, **Caddy**, or **Envoy/Istio** with **zero application code changes**.

## Endpoints

| Path | Role |
| --- | --- |
| `ANY /check` (alias `/_23pass_auth`) | External auth subrequest endpoint for Traefik `forwardAuth`, Caddy `forward_auth`, Envoy `ext_authz`, and NGINX `auth_request` (`?mode=nginx`). |
| `ANY /__23pass/callback` | Route `/__23pass/callback` directly here from your proxy for offline `ML-DSA-87` cookie sealing, `X-23Pass-Token` JSON exchange, and 23Pass Dashboard signed health probes. |
| `GET /healthz` | Docker / Kubernetes readiness and policy sync status. |

## Environment Variables

```bash
PASS23_SITE_KEY=pk_live_...
PASS23_SECRET_KEY=sk_live_...
PASS23_AUTH_ORIGIN=https://auth.23pass.com
PASS23_TRUSTED_GEO_PROVIDER=edge   # auto | edge | cloudflare | vercel | cloudfront | gcp | none
PASS23_PROXY_MODE=standard         # standard (Traefik/Caddy/Envoy) | nginx
PORT=2323
```

## Quick Start (Docker)

```bash
docker run -d --name 23pass-authd -p 127.0.0.1:2323:2323 \
  -e PASS23_SITE_KEY=pk_live_... \
  -e PASS23_SECRET_KEY=sk_live_... \
  -e PASS23_TRUSTED_GEO_PROVIDER=edge \
  ghcr.io/23step/23pass-authd:latest
```
