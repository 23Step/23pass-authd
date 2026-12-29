# Changelog

## 2.7.0 — 2026-12-29

- Upgraded `@23pass/node` dependency to `^2.7.0` (separate physical IP vs document country filters, fail-closed disjoint rule intersection, Tor `T1` geo-jump binding, pinned `X-Forwarded-Host`, Biometric standardization, and Internal Pentest #1 & #2 remediations), `hono` to `^5.0.5`, and `@hono/node-server` to `^2.2.0`.
- **Security hardening (HIGH-07 / MED-20 / LOW-11):**
  - Preserved `rawPathname` from forwarded reverse-proxy URI headers into `guard.evaluateRequest()` to block encoded dot-segment route-matching bypasses.
  - Pinned reconstructed `X-Forwarded-Host` against the site's registered policy hostname / configured default host.
  - Stripped bundled `npm`, `npx`, `corepack`, and `yarn` from the runtime Docker image to eliminate package-manager CVEs and reduce container attack surface.

## 2.6.0 — 2026-12-26

- Upgraded `@23pass/node` dependency to `^2.6.0` (restored batched route/action metrics with graceful `guard.flushMetrics()` on `SIGTERM`/`SIGINT`, mobile callback state fix, Global Biometric/Country/Email filters, and ReDoS/URL security hardening).
- Added NGINX multi-`Set-Cookie` mirrored headers (`X-23Pass-Set-Cookie-State`, `X-23Pass-Clear-Cookie-Prod`, `X-23Pass-Clear-Cookie-Dev`, `X-23Pass-Set-Cookie-Session`) on `/_23pass_auth_nginx` so NGINX never drops secondary cookies when clearing a session and setting callback state simultaneously (MED-12).
- Hardened Envoy `proxyType` to reject conflicting `X-Envoy-Original-Path` vs `/check/<path>` (HIGH-09), strictly honored `PASS23_TRUSTED_PROXY_HOPS` with port-stripped IPv4/IPv6 normalization without walking left into untrusted `X-Forwarded-For` entries (LOW-04), and added explicit `PASS23_LOCK_PROXY_MODE` env var support (INFO-04).
- Upgraded Docker builds to lockfile-backed `npm ci --ignore-scripts`, corrected `SECURITY.md` for `23pass-authd`, and upgraded dev dependency `vitest` to `^4.1.12`.

## 2.5.0 — 2026-12-21

- Upgraded `@23pass/node` dependency to `^2.5.0` (Route Guard edge `X-23Pass-CF-AU-VPN` detection, opt-in `failClosedOnGeoLookupError`, and security hardening).
- Hardened proxy header reconstruction: fails closed (`400`) on conflicting forwarded URI/method headers in `auto` mode or missing forwarded URIs, strips client-injected `X-23Pass-CF-AU-VPN`, and canonicalizes rightmost `X-Forwarded-Host`/`X-Forwarded-Proto` on `/__23pass/callback`.
- Added `/check/*` wildcard routing for Envoy/Istio `ext_authz` (`path_prefix: /check`) and documented `/readyz`, `PASS23_PROXY_TYPE`, and `PASS23_LOCK_PROXY_MODE` in README.
- Pinned Docker base images to digest-verified `node:22-slim` for supply-chain reproducibility.

## 2.4.0 — 2026-12-18

- Added dedicated `/readyz` readiness endpoint (returns `503` until initial policy sync completes), minimal production `/healthz` output (`verboseHealthz` defaults off in production), and graceful `SIGTERM`/`SIGINT` server draining.
- Hardened reverse-proxy header parsing (`proxyType`, `lockProxyMode`, `trustedProxyHops`, dedicated `/_23pass_auth_nginx` endpoint): prevents comma-split URI bypasses, validates forwarded Host & HTTP methods (`400` on malformed input), enforces 16 KiB callback body limits (`413`), strips spoofed `X-23Pass-Dev-*` & `X-23Pass-CF-*` headers, and always emits explicit `0` / `""` context headers so proxies overwrite untrusted client values.
- Upgraded `@hono/node-server` to `^2.1.13`.

## 2.3.0 — 2026-12-17

- Added composable **Physical Security Key (FIDO2 / AAL3)** and **4FA** support via `@23pass/node@2.3.0`: strips spoofed client `X-23Pass-Hardware-Key` headers and forwards verified `X-23Pass-Hardware-Key: 1` upstream.
- Added OCI `org.opencontainers.image.source` labels to link `ghcr.io/23step/23pass-authd` directly to `23Step/23pass-authd` and added optional npm publish workflow for `@23pass/authd`.

## 2.2.0 — 2026-12-17

- Initial standalone open-source release of `23pass-authd` (`@23pass/authd`, MIT License) powered by `@23pass/node@2.2.0`.
- Zero-code reverse proxy & API gateway external-auth sidecar for NGINX (`auth_request` via `?mode=nginx`), Traefik (`forwardAuth`), Caddy (`forward_auth`), and Envoy/Istio (`ext_authz`).
- Strips spoofed client `X-23Pass-*` headers, verifies local `v2pqc.` `AES-256-GCM` cookies and `X-23Pass-Token` / `Authorization: Bearer` header tokens in `< 0.1 ms` with geo-jump & AU-VPN revocation, supports `0`-day action-only step-up sessions, 1-time admin break-glass links, scoped session revocation, and HMAC-SHA256 signed Dashboard integration probes on `/__23pass/callback`.
