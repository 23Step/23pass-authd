# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `23pass-authd` (`@23pass/authd`), please **do not** open a public GitHub issue.

Instead, report it privately via:
- **Email:** [security@23pass.com.au](mailto:security@23pass.com.au)
- **GitHub Private Vulnerability Reporting:** Use the **Security → Advisories → Report a vulnerability** button on this repository.

Please include:
- Affected container tag / package version and reverse proxy (NGINX, Traefik, Caddy, Envoy/Istio)
- Minimal reproduction steps or proof-of-concept
- Potential impact assessment

We aim to acknowledge reports within 24 hours and provide a remediation timeline within 72 hours.

## Security Model & Threat Boundaries

- **Secret keys (`PASS23_SECRET_KEY`):** Keep strictly server-side in environment variables or platform secret managers. Never expose the sidecar port (`2323`) directly to the public internet — bind to loopback (`127.0.0.1`) or a private pod/bridge network.
- **Reverse-proxy isolation:** Pin `PASS23_PROXY_TYPE` (`nginx`, `traefik`, `caddy`, `envoy`), keep `PASS23_LOCK_PROXY_MODE=true` (the default), set `PASS23_TRUSTED_PROXY_HOPS` accurately, and overwrite all `X-23Pass-*` headers in your reverse proxy config before forwarding upstream so clients cannot forge identity headers.
- **NGINX multi-`Set-Cookie` forwarding:** Because NGINX `$upstream_http_set_cookie` only captures the first `Set-Cookie` header, use the dedicated single-value headers (`X-23Pass-Set-Cookie-State`, `X-23Pass-Clear-Cookie-Prod`, `X-23Pass-Clear-Cookie-Dev`, `X-23Pass-Set-Cookie-Session`) emitted by `/_23pass_auth_nginx`.
- **Geo header trust:** Explicitly configure `PASS23_TRUSTED_GEO_PROVIDER` (`cloudflare`, `vercel`, `cloudfront`, `gcp`, `edge`, or `none`) to match your actual edge CDN.
