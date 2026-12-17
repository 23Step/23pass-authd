# Security Policy

## Reporting a Vulnerability

If you discover a security vulnerability in `@23pass/node`, please **do not** open a public GitHub issue.

Instead, report it privately via:
- **Email:** [security@23pass.com.au](mailto:security@23pass.com.au)
- **GitHub Private Vulnerability Reporting:** Use the **Security → Advisories → Report a vulnerability** button on this repository.

Please include:
- Affected package version and runtime (Node.js, Cloudflare Workers, Next.js Edge, etc.)
- Minimal reproduction steps or proof-of-concept
- Potential impact assessment

We aim to acknowledge reports within 24 hours and provide a remediation timeline within 72 hours.

## Security Model & Threat Boundaries

- **Secret keys (`PASS23_SECRET_KEY`):** Keep strictly server-side in environment variables or platform secrets (e.g. Wrangler secrets, Cloud Run Secret Manager). Never expose in browser bundles.
- **Session cookies (`v2pqc.`):** Sealed locally using `AES-256-GCM` with per-tenant keys derived via `HKDF-SHA-256` and bound to `(aud, iss)` via AEAD AAD.
- **Offline callback replay protection:** When verifying `/__23pass/callback` handoff tokens locally using cached JWKS, replay detection uses an in-memory `consumedJtis` cache per process/isolate. For multi-instance deployments requiring globally-atomic one-time redemption, use `verifyPass23Token()` (`POST /api/v1/verify`).
- **Geo header trust:** When deploying behind a single known CDN or platform, explicitly configure `trustedGeoProvider` (`'cloudflare'`, `'vercel'`, `'cloudfront'`, `'gcp'`, or `'none'`) rather than relying on `'auto'`.
