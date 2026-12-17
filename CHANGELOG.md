# Changelog

## 2.2.0 — 2026-12-17

- Initial standalone open-source release of `23pass-authd` (`@23pass/authd`, MIT License) powered by `@23pass/node@2.2.0`.
- Zero-code reverse proxy & API gateway external-auth sidecar for NGINX (`auth_request` via `?mode=nginx`), Traefik (`forwardAuth`), Caddy (`forward_auth`), and Envoy/Istio (`ext_authz`).
- Strips spoofed client `X-23Pass-*` headers, verifies local `v2pqc.` `AES-256-GCM` cookies and `X-23Pass-Token` / `Authorization: Bearer` header tokens in `< 0.1 ms` with geo-jump & AU-VPN revocation, supports `0`-day action-only step-up sessions, 1-time admin break-glass links, scoped session revocation, and HMAC-SHA256 signed Dashboard integration probes on `/__23pass/callback`.
