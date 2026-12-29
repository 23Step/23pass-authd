import { describe, expect, it } from 'vitest';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';
import {
  PASS23_HEADERS,
  createProbeChallenge,
  sealEdgeSessionToken,
  type JWK,
  type JSONWebKeySet,
  type KycStrength,
  type SdkPolicySnapshot,
  type SdkVerificationLane,
} from '@23pass/node';
import { createAuthSidecarApp } from './app.js';

const encoder = new TextEncoder();

function toBase64Url(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64url');
}

function generateTestMlDsa87Bundle(): {
  privateKey: Uint8Array;
  kid: string;
  jwks: JSONWebKeySet;
} {
  const seed = new Uint8Array(32);
  crypto.getRandomValues(seed);
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const kid = `test-mldsa87-${crypto.randomUUID().slice(0, 8)}`;
  const publicJwk: JWK = {
    kty: 'AKP',
    alg: 'ML-DSA-87',
    kid,
    use: 'sig',
    pub: toBase64Url(publicKey),
  };
  return {
    privateKey: secretKey,
    kid,
    jwks: { keys: [publicJwk] },
  };
}

function signTestEdgeJwt(
  input: {
    userId: string;
    tenantHostname: string;
    kycLane: SdkVerificationLane;
    kycStrength?: KycStrength;
    country: string;
    issuer: string;
    ttlSeconds?: number;
  },
  keys: { privateKey: Uint8Array; kid: string },
): { token: string } {
  const nowSec = Math.floor(Date.now() / 1000);
  const headerB64 = toBase64Url(
    encoder.encode(JSON.stringify({ alg: 'ML-DSA-87', typ: 'JWT', kid: keys.kid })),
  );
  const payloadB64 = toBase64Url(
    encoder.encode(
      JSON.stringify({
        iss: input.issuer,
        sub: input.userId,
        aud: input.tenantHostname,
        iat: nowSec,
        exp: nowSec + (input.ttlSeconds ?? 120),
        jti: `jti_${crypto.randomUUID()}`,
        kyc_verified: true,
        kyc_lane: input.kycLane,
        kyc_strength: input.kycStrength ?? 'standard',
        country: input.country,
        token_use: 'callback',
      }),
    ),
  );
  const signingInput = encoder.encode(`${headerB64}.${payloadB64}`);
  const sig = ml_dsa87.sign(signingInput, keys.privateKey);
  return { token: `${headerB64}.${payloadB64}.${toBase64Url(sig)}` };
}

describe('23pass-authd zero-code proxy & API gateway sidecar', () => {
  const SITE_KEY = 'pk_live_sidecar_test';
  const SECRET_KEY = 'sk_live_sidecar_secret_0123456789abcdef';
  const HOSTNAME = 'api.ausbank.com.au';
  const AUTH_ORIGIN = 'https://auth.23pass.com';

  async function buildFixture(proxyMode: 'standard' | 'nginx' = 'standard') {
    const keys = generateTestMlDsa87Bundle();
    const policy: SdkPolicySnapshot = {
      version: 1,
      site_key: SITE_KEY,
      hostname: HOSTNAME,
      display_name: 'AusBank API',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'standard' },
        { pattern: '/api/*', methods: ['GET', 'POST'], gate_policy: 'foreign_only', min_identity_strength: 'lite' },
      ],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: ['/api/public/health'],
      ip_allowlist: ['203.0.113.10'],
      auth_origin: AUTH_ORIGIN,
      jwks: keys.jwks as { keys: Array<Record<string, unknown>> },
      au_vpn_asns: [9009],
      updated_at: new Date().toISOString(),
    };

    const fetchImpl: typeof fetch = async (input) => {
      const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.endsWith('/api/v1/policy')) {
        return Response.json(policy, { status: 200, headers: { ETag: '"etag-sidecar-1"' } });
      }
      return new Response('Not found', { status: 404 });
    };

    const sidecar = createAuthSidecarApp({
      defaultProxyMode: proxyMode,
      defaultHostname: HOSTNAME,
      guardConfig: {
        siteKey: SITE_KEY,
        secretKey: SECRET_KEY,
        authOrigin: AUTH_ORIGIN,
        trustedGeoProvider: 'cloudflare',
        geoLookup: false,
        fetchImpl,
      },
    });
    await sidecar.guard.syncPolicy(true);
    return { ...sidecar, keys, policy };
  }

  it('returns readiness metadata on /healthz', async () => {
    const { app } = await buildFixture();
    const res = await app.request('http://127.0.0.1:2323/healthz');
    expect(res.status).toBe(200);
    const body = (await res.json()) as {
      ok: boolean;
      service: string;
      policy_synced: boolean;
      hostname: string;
      protected_routes_count: number;
    };
    expect(body.ok).toBe(true);
    expect(body.service).toBe('23pass-authd');
    expect(body.policy_synced).toBe(true);
    expect(body.hostname).toBe(HOSTNAME);
    expect(body.protected_routes_count).toBe(2);
  });

  it('allows domestic AU fast-path via Traefik/Caddy /check and strips spoofed client X-23Pass headers', async () => {
    const { app } = await buildFixture('standard');
    const res = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/api/accounts',
        'CF-IPCountry': 'AU',
        'X-23Pass-Verified': '1',
        'X-23Pass-User-Id': 'spoofed_admin',
      },
    });
    expect(res.status).toBe(200);
    expect(res.headers.get(PASS23_HEADERS.VERIFIED)).toBe('0');
    expect(res.headers.get(PASS23_HEADERS.DECISION)).toBe('domestic_fastpath');
    expect(res.headers.get(PASS23_HEADERS.COUNTRY)).toBe('AU');
    expect(res.headers.get(PASS23_HEADERS.USER_ID)).toBe('');
  });

  it('returns 302 in standard mode (Traefik/Caddy/Envoy) and 401 + X-23Pass-Redirect in nginx mode for browser navigation', async () => {
    const { app } = await buildFixture('standard');
    const browserHeaders = {
      'X-Forwarded-Host': HOSTNAME,
      'X-Forwarded-Proto': 'https',
      'X-Forwarded-Method': 'GET',
      'X-Forwarded-Uri': '/admin/users?page=2',
      'CF-IPCountry': 'US',
      Accept: 'text/html',
      'Sec-Fetch-Mode': 'navigate',
    };

    const traefikRes = await app.request('http://127.0.0.1:2323/check', { headers: browserHeaders });
    expect(traefikRes.status).toBe(302);
    expect(traefikRes.headers.get('Location')).toContain(`${AUTH_ORIGIN}/verify?`);
    expect(traefikRes.headers.get('Location')).toContain('return_to=https%3A%2F%2Fapi.ausbank.com.au%2Fadmin%2Fusers%3Fpage%3D2');

    const nginxRes = await app.request('http://127.0.0.1:2323/_23pass_auth?mode=nginx', {
      headers: browserHeaders,
    });
    expect(nginxRes.status).toBe(401);
    expect(nginxRes.headers.get(PASS23_HEADERS.ACTION)).toBe('redirect');
    expect(nginxRes.headers.get(PASS23_HEADERS.REDIRECT)).toContain(`${AUTH_ORIGIN}/verify?`);
  });

  it('verifies X-23Pass-Token & Authorization Bearer session tokens on /check and revokes on overseas geo-jump', async () => {
    const { app } = await buildFixture('standard');
    const nowSec = Math.floor(Date.now() / 1000);
    const sealed = await sealEdgeSessionToken(
      {
        iss: AUTH_ORIGIN,
        sub: 'usr_au_engineer_01',
        aud: HOSTNAME,
        iat: nowSec,
        exp: nowSec + 3600,
        jti: 'jti_header_1',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      SECRET_KEY,
    );

    const okRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'POST',
        'X-Forwarded-Uri': '/admin/payouts',
        'CF-IPCountry': 'AU',
        [PASS23_HEADERS.TOKEN]: sealed,
      },
    });
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get(PASS23_HEADERS.VERIFIED)).toBe('1');
    expect(okRes.headers.get(PASS23_HEADERS.DECISION)).toBe('verified_token');
    expect(okRes.headers.get(PASS23_HEADERS.USER_ID)).toBe('usr_au_engineer_01');
    expect(okRes.headers.get(PASS23_HEADERS.STRENGTH)).toBe('standard');

    // Same token via Authorization: Bearer
    const bearerRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'POST',
        'X-Forwarded-Uri': '/admin/payouts',
        'CF-IPCountry': 'AU',
        Authorization: `Bearer ${sealed}`,
      },
    });
    expect(bearerRes.status).toBe(200);
    expect(bearerRes.headers.get(PASS23_HEADERS.DECISION)).toBe('verified_token');

    // Replayed from overseas IP -> revoked with JSON 401
    const jumpedRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'POST',
        'X-Forwarded-Uri': '/admin/payouts',
        'CF-IPCountry': 'RU',
        [PASS23_HEADERS.TOKEN]: sealed,
      },
    });
    expect(jumpedRes.status).toBe(401);
  });

  it('exchanges ML-DSA-87 callback pass_token for a JSON X-23Pass-Token and answers signed probes on /__23pass/callback', async () => {
    const { app, keys } = await buildFixture('standard');
    const handoff = signTestEdgeJwt(
      {
        userId: 'usr_mobile_api_42',
        tenantHostname: HOSTNAME,
        kycLane: 'strong_id_sms_bank',
        kycStrength: 'strong',
        country: 'AU',
        issuer: AUTH_ORIGIN,
        ttlSeconds: 120,
      },
      keys,
    );

    const exchangeRes = await app.request(`https://${HOSTNAME}/__23pass/callback`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/json',
        'CF-IPCountry': 'AU',
      },
      body: JSON.stringify({ pass_token: handoff.token, mode: 'token' }),
    });
    expect(exchangeRes.status).toBe(200);
    const exchangeBody = (await exchangeRes.json()) as {
      ok: boolean;
      header: string;
      session_token: string;
      user_id: string;
      kyc_strength: string;
    };
    expect(exchangeBody.ok).toBe(true);
    expect(exchangeBody.header).toBe('X-23Pass-Token');
    expect(exchangeBody.session_token.startsWith('v2pqc.')).toBe(true);
    expect(exchangeBody.user_id).toBe('usr_mobile_api_42');
    expect(exchangeBody.kyc_strength).toBe('strong');

    // Signed Dashboard Integration Probe works via sidecar callback
    const probeChallenge = await createProbeChallenge(SECRET_KEY);
    const probeRes = await app.request(`https://${HOSTNAME}/__23pass/callback`, {
      method: 'GET',
      headers: { [PASS23_HEADERS.PROBE]: probeChallenge.header },
    });
    expect(probeRes.status).toBe(200);
    const probeBody = (await probeRes.json()) as { ok: boolean; site_key: string; policy_synced: boolean };
    expect(probeBody.ok).toBe(true);
    expect(probeBody.site_key).toBe(SITE_KEY);
    expect(probeBody.policy_synced).toBe(true);
  });

  it('rejects revoked __Host-23pass_session cookies and forwards Max-Age=0 in both standard and NGINX modes', async () => {
    const keys = generateTestMlDsa87Bundle();
    const nowSec = Math.floor(Date.now() / 1000);
    const policy: SdkPolicySnapshot = {
      version: 1,
      site_key: SITE_KEY,
      hostname: HOSTNAME,
      display_name: 'AusBank API',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'standard' },
      ],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: AUTH_ORIGIN,
      jwks: keys.jwks as { keys: Array<Record<string, unknown>> },
      au_vpn_asns: [9009],
      revoked_users: { usr_revoked_sidecar: nowSec },
      updated_at: new Date().toISOString(),
    };

    const sidecar = createAuthSidecarApp({
      defaultProxyMode: 'standard',
      defaultHostname: HOSTNAME,
      guardConfig: {
        siteKey: SITE_KEY,
        secretKey: SECRET_KEY,
        authOrigin: AUTH_ORIGIN,
        trustedGeoProvider: 'cloudflare',
        geoLookup: false,
        fetchImpl: async () => Response.json(policy, { status: 200, headers: { ETag: '"etag-rev"' } }),
      },
    });
    await sidecar.guard.syncPolicy(true);

    const sealed = await sealEdgeSessionToken(
      {
        iss: AUTH_ORIGIN,
        sub: 'usr_revoked_sidecar',
        aud: HOSTNAME,
        iat: nowSec - 10,
        exp: nowSec + 3600,
        jti: 'jti_rev_sidecar',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      SECRET_KEY,
    );

    const stdRes = await sidecar.app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/dashboard',
        Accept: 'text/html',
        'CF-IPCountry': 'AU',
        Cookie: `__Host-23pass_session=${sealed}`,
      },
    });
    expect(stdRes.status).toBe(302);
    expect(stdRes.headers.get('Set-Cookie')).toContain('__Host-23pass_session=;');
    expect(stdRes.headers.get('Set-Cookie')).toContain('Max-Age=0');

    const nginxRes = await sidecar.app.request('http://127.0.0.1:2323/_23pass_auth?mode=nginx', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/dashboard',
        Accept: 'text/html',
        'CF-IPCountry': 'AU',
        Cookie: `__Host-23pass_session=${sealed}`,
      },
    });
    expect(nginxRes.status).toBe(401);
    expect(nginxRes.headers.get('Set-Cookie')).toContain('__Host-23pass_session=;');
    expect(nginxRes.headers.get('Set-Cookie')).toContain('Max-Age=0');
  });

  it('forwards X-23Pass-Break-Glass header for verified break-glass sessions and strips spoofed client headers', async () => {
    const { app } = await buildFixture('standard');
    const nowSec = Math.floor(Date.now() / 1000);
    const sealedBg = await sealEdgeSessionToken(
      {
        iss: AUTH_ORIGIN,
        sub: 'pass:bgp_sidecar_1',
        aud: HOSTNAME,
        iat: nowSec,
        exp: nowSec + 1800,
        jti: 'jti_bg_sidecar_1',
        kyc_verified: true,
        kyc_lane: 'break_glass_id',
        kyc_strength: 'standard',
        session_max_age: 1800,
        allowed_routes: ['/admin/*'],
        break_glass_code: 'BG-SIDECAR-99',
        country: 'US',
        session_country: 'US',
        token_use: 'session',
      },
      SECRET_KEY,
    );

    const okRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/dashboard',
        'CF-IPCountry': 'US',
        [PASS23_HEADERS.BREAK_GLASS_CODE]: 'SPOOFED-CODE',
        Cookie: `__Host-23pass_session=${sealedBg}`,
      },
    });
    expect(okRes.status).toBe(200);
    expect(okRes.headers.get(PASS23_HEADERS.VERIFIED)).toBe('1');
    expect(okRes.headers.get(PASS23_HEADERS.DECISION)).toBe('break_glass_id');
    expect(okRes.headers.get(PASS23_HEADERS.LANE)).toBe('break_glass_id');
    expect(okRes.headers.get(PASS23_HEADERS.BREAK_GLASS_CODE)).toBe('BG-SIDECAR-99');
  });

  it('forwards X-23Pass-Hardware-Key for physical-key sessions and strips spoofed client header', async () => {
    const { app } = await buildFixture('standard');
    const nowSec = Math.floor(Date.now() / 1000);

    const sealedNoKey = await sealEdgeSessionToken(
      {
        iss: AUTH_ORIGIN,
        sub: 'usr-sidecar-nokey',
        aud: HOSTNAME,
        iat: nowSec,
        exp: nowSec + 1800,
        jti: 'jti_sidecar_nokey',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      SECRET_KEY,
    );
    const spoofedRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/dashboard',
        'CF-IPCountry': 'AU',
        [PASS23_HEADERS.HARDWARE_KEY]: '1',
        Cookie: `__Host-23pass_session=${sealedNoKey}`,
      },
    });
    expect(spoofedRes.status).toBe(200);
    // Always emits explicit '0' / '' values so downstream reverse proxies overwrite spoofed client headers (HIGH-18)
    expect(spoofedRes.headers.get(PASS23_HEADERS.HARDWARE_KEY)).toBe('0');
    expect(spoofedRes.headers.get(PASS23_HEADERS.BREAK_GLASS_CODE)).toBe('');
    expect(spoofedRes.headers.get(PASS23_HEADERS.MONITOR_WOULD_GATE)).toBe('0');
    expect(spoofedRes.headers.get(PASS23_HEADERS.FAIL_OPEN)).toBe('');
    expect(spoofedRes.headers.get(PASS23_HEADERS.FAIL_OPEN_REASON)).toBe('');

    const sealedWithKey = await sealEdgeSessionToken(
      {
        iss: AUTH_ORIGIN,
        sub: 'usr-sidecar-4fa',
        aud: HOSTNAME,
        iat: nowSec,
        exp: nowSec + 1800,
        jti: 'jti_sidecar_4fa',
        kyc_verified: true,
        kyc_lane: 'strong_id_sms_bank',
        kyc_strength: 'strong',
        hwk: true,
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      SECRET_KEY,
    );
    const hwkRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/dashboard',
        'CF-IPCountry': 'AU',
        Cookie: `__Host-23pass_session=${sealedWithKey}`,
      },
    });
    expect(hwkRes.status).toBe(200);
    expect(hwkRes.headers.get(PASS23_HEADERS.HARDWARE_KEY)).toBe('1');
  });

  it('loads PASS23_SESSION_DAYS=0 and PASS23_ACTION_SESSION_TTL_SECONDS from env', async () => {
    const { loadAuthSidecarOptionsFromEnv } = await import('./app.js');
    const opts = loadAuthSidecarOptionsFromEnv({
      PASS23_SITE_KEY: SITE_KEY,
      PASS23_SECRET_KEY: SECRET_KEY,
      PASS23_SESSION_DAYS: '0',
      PASS23_ACTION_SESSION_TTL_SECONDS: '300',
    });
    expect(opts.guardConfig.sessionDays).toBe(0);
    expect(opts.guardConfig.actionSessionTtlSeconds).toBe(300);
    expect(opts.lockProxyMode).toBe(true);
    expect(opts.proxyType).toBe('auto');
  });

  it('prevents forward-auth bypass via comma-split URIs, proxyType mismatch, bad host, and invalid method (CRIT-09)', async () => {
    const { app, policy } = await buildFixture('standard');

    // 1. Comma in URI must NOT be split so `/api/public/health,/admin/secret` cannot impersonate bypass path
    const commaBypass = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/api/public/health,/admin/secret',
        'CF-IPCountry': 'US',
      },
    });
    // Not treated as `/api/public/health` bypass
    expect(commaBypass.headers.get(PASS23_HEADERS.DECISION)).not.toBe('bypass_path');

    // 2. Comma inside `/admin/item,1` still matches `/admin/*` and requires auth (not split away!)
    const adminComma = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/item,1',
        'CF-IPCountry': 'AU',
      },
    });
    expect(adminComma.status).toBe(401);

    // 3. Explicit proxyType='nginx' ignores spoofed X-Forwarded-Uri and reads ONLY X-Original-URI
    const nginxSidecar = createAuthSidecarApp({
      defaultProxyMode: 'nginx',
      proxyType: 'nginx',
      lockProxyMode: true,
      guardConfig: {
        siteKey: SITE_KEY,
        secretKey: SECRET_KEY,
        authOrigin: AUTH_ORIGIN,
        trustedGeoProvider: 'cloudflare',
        geoLookup: false,
        fetchImpl: async () => Response.json(policy, { status: 200 }),
      },
    });
    await nginxSidecar.guard.syncPolicy(true);
    const nginxBypassAttempt = await nginxSidecar.app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Uri': '/api/public/health',
        'X-Original-URI': '/admin/secret',
        'X-Original-Method': 'GET',
        'CF-IPCountry': 'US',
      },
    });
    expect(nginxBypassAttempt.status).toBe(401);

    // 4. Malformed forwarded host and unsupported method return 400 (never 500)
    const badHost = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': 'evil.com/path@api.ausbank.com.au',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/api/accounts',
      },
    });
    expect(badHost.status).toBe(400);

    const badMethod = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'TRACK',
        'X-Forwarded-Uri': '/api/accounts',
      },
    });
    expect(badMethod.status).toBe(400);
  });

  it('strips X-23Pass-Dev-* and X-23Pass-CF-* headers, prevents peer IP spoofing, enforces 16KB callback limit, and supports locked mode + /_23pass_auth_nginx (CRIT-10, HIGH-17, HIGH-18, MED-18)', async () => {
    const { policy } = await buildFixture('standard');
    const sidecar = createAuthSidecarApp({
      defaultProxyMode: 'standard',
      lockProxyMode: true,
      verboseHealthz: false,
      guardConfig: {
        siteKey: SITE_KEY,
        secretKey: SECRET_KEY,
        authOrigin: AUTH_ORIGIN,
        trustedGeoProvider: 'none',
        geoLookup: false,
        fetchImpl: async () => Response.json(policy, { status: 200 }),
      },
    });
    await sidecar.guard.syncPolicy(true);

    // 1. Minimal /healthz when verboseHealthz is false (production default)
    const healthRes = await sidecar.app.request('http://127.0.0.1:2323/healthz');
    expect(healthRes.status).toBe(200);
    const healthJson = (await healthRes.json()) as Record<string, unknown>;
    expect(healthJson).toEqual({
      ok: true,
      service: '23pass-authd',
      policy_synced: true,
    });

    // 2. Spoofed X-23Pass-Dev-Country, X-23Pass-CF-Country, X-Real-IP, CF-Connecting-IP, and XFF[0]
    // cannot bypass gating or ip_allowlist (203.0.113.10) when real rightmost XFF is 8.8.8.8
    const spoofedCheck = await sidecar.app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/api/accounts',
        'X-23Pass-Dev-Country': 'AU',
        'X-23Pass-CF-Country': 'AU',
        'X-23Pass-CF-ASN': '1221',
        'X-Real-IP': '203.0.113.10',
        'CF-Connecting-IP': '203.0.113.10',
        'X-Forwarded-For': '203.0.113.10, 8.8.8.8',
      },
    });
    expect(spoofedCheck.status).toBe(401);

    // 3. Locked mode ignores `?mode=nginx` on /check, while `/_23pass_auth_nginx` serves nginx mode
    const browserHeaders = {
      'X-Forwarded-Host': HOSTNAME,
      'X-Forwarded-Proto': 'https',
      'X-Forwarded-Method': 'GET',
      'X-Forwarded-Uri': '/admin/users',
      Accept: 'text/html',
      'Sec-Fetch-Mode': 'navigate',
    };
    const lockedStd = await sidecar.app.request('http://127.0.0.1:2323/check?mode=nginx', {
      headers: browserHeaders,
    });
    expect(lockedStd.status).toBe(302);

    const dedicatedNginx = await sidecar.app.request('http://127.0.0.1:2323/_23pass_auth_nginx', {
      headers: browserHeaders,
    });
    expect(dedicatedNginx.status).toBe(401);
    expect(dedicatedNginx.headers.get(PASS23_HEADERS.ACTION)).toBe('redirect');

    // 4. Oversized callback body (>16 KB) rejected with 413
    const oversized = await sidecar.app.request(`https://${HOSTNAME}/__23pass/callback`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pass_token: 'x'.repeat(20 * 1024) }),
    });
    expect(oversized.status).toBe(413);
  });

  it('fails closed on conflicting/missing URI headers in auto mode, supports Envoy /check/* fallback, strips X-23Pass-CF-AU-VPN, and uses rightmost X-Forwarded-Host on callback', async () => {
    const { app } = await buildFixture('standard');

    // 1. Conflicting X-Forwarded-Uri vs X-Original-URI in auto mode fails closed (400)
    const conflictRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Uri': '/public',
        'X-Original-URI': '/admin/users',
        'CF-IPCountry': 'AU',
      },
    });
    expect(conflictRes.status).toBe(400);
    const conflictBody = (await conflictRes.json()) as { error?: string };
    expect(conflictBody.error).toBe('conflicting_forwarded_headers');

    // 2. Missing forwarded URI fails closed (400) instead of falling back to '/'
    const missingUriRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'CF-IPCountry': 'AU',
      },
    });
    expect(missingUriRes.status).toBe(400);
    const missingBody = (await missingUriRes.json()) as { error?: string };
    expect(missingBody.error).toBe('missing_forwarded_uri');

    // 3. Envoy path_prefix (/check/admin/users) reconstructs /admin/users without X-Envoy-Original-Path
    const envoyRes = await app.request('http://127.0.0.1:2323/check/admin/users', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'CF-IPCountry': 'US',
        Accept: 'application/json',
      },
    });
    expect(envoyRes.status).toBe(401);

    // 3b. Envoy /check/<path> in auto mode rejects spoofed X-Original-URI or X-Original-Method conflicts (400)
    const envoySpoofUriRes = await app.request('http://127.0.0.1:2323/check/admin/users', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Original-URI': '/public',
        'CF-IPCountry': 'US',
      },
    });
    expect(envoySpoofUriRes.status).toBe(400);
    expect(((await envoySpoofUriRes.json()) as { error?: string }).error).toBe(
      'conflicting_forwarded_headers',
    );

    const envoySpoofMethodRes = await app.request('http://127.0.0.1:2323/check/admin/users', {
      method: 'POST',
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Original-Method': 'GET',
        'CF-IPCountry': 'US',
      },
    });
    expect(envoySpoofMethodRes.status).toBe(400);
    expect(((await envoySpoofMethodRes.json()) as { error?: string }).error).toBe(
      'conflicting_forwarded_headers',
    );

    // 4. Client-injected X-23Pass-CF-AU-VPN: 1 is stripped so it cannot cause DoS against clean AU traffic
    const strippedVpnRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/api/accounts',
        'CF-IPCountry': 'AU',
        'X-23Pass-CF-AU-VPN': '1',
      },
    });
    expect(strippedVpnRes.status).toBe(200);
    expect(strippedVpnRes.headers.get(PASS23_HEADERS.DECISION)).toBe('domestic_fastpath');

    // 5. Callback with comma-chained X-Forwarded-Host/Proto uses rightmost trusted value
    const cbBad = await app.request('http://127.0.0.1:2323/__23pass/callback', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Forwarded-Host': `localhost, ${HOSTNAME}`,
        'X-Forwarded-Proto': 'http, https',
      },
      body: JSON.stringify({}),
    });
    expect(cbBad.status).toBe(400);
  });

  it('rejects conflicting X-Envoy-Original-Path vs /check/<path> in envoy proxyType (HIGH-09)', async () => {
    const { policy } = await buildFixture('standard');
    const envoySidecar = createAuthSidecarApp({
      defaultProxyMode: 'standard',
      proxyType: 'envoy',
      defaultHostname: HOSTNAME,
      guardConfig: {
        siteKey: SITE_KEY,
        secretKey: SECRET_KEY,
        authOrigin: AUTH_ORIGIN,
        trustedGeoProvider: 'cloudflare',
        geoLookup: false,
        fetchImpl: async () => Response.json(policy, { status: 200 }),
      },
    });
    await envoySidecar.guard.syncPolicy(true);

    const conflictRes = await envoySidecar.app.request('http://127.0.0.1:2323/check/admin/users', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Envoy-Original-Path': '/public',
        'CF-IPCountry': 'AU',
      },
    });
    expect(conflictRes.status).toBe(400);
    expect(((await conflictRes.json()) as { error?: string }).error).toBe(
      'conflicting_forwarded_headers',
    );

    const matchingRes = await envoySidecar.app.request('http://127.0.0.1:2323/check/admin/users', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Envoy-Original-Path': '/admin/users',
        'CF-IPCountry': 'AU',
      },
    });
    expect(matchingRes.status).toBe(401);

    const headerOnlyRes = await envoySidecar.app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Envoy-Original-Path': '/admin/users',
        'CF-IPCountry': 'AU',
      },
    });
    expect(headerOnlyRes.status).toBe(401);
  });

  it('mirrors multi-Set-Cookie values onto dedicated single-value X-23Pass-* headers in NGINX mode (MED-12)', async () => {
    const keys = generateTestMlDsa87Bundle();
    const nowSec = Math.floor(Date.now() / 1000);
    const policy: SdkPolicySnapshot = {
      version: 1,
      site_key: SITE_KEY,
      hostname: HOSTNAME,
      display_name: 'AusBank API',
      status: 'active',
      mode: 'enforce',
      route_strategy: 'protect_listed',
      protected_routes: [
        { pattern: '/admin/*', methods: [], gate_policy: 'all_traffic', min_identity_strength: 'standard' },
        { pattern: '/public-au/*', methods: [], gate_policy: 'foreign_only', min_identity_strength: 'lite' },
      ],
      gate_policy: 'foreign_only',
      min_identity_strength: 'standard',
      session_ttl_days: 30,
      block_au_vpns: true,
      allow_verified_bots: false,
      fail_open: false,
      allowed_bot_categories: [],
      bypass_paths: [],
      ip_allowlist: [],
      auth_origin: AUTH_ORIGIN,
      jwks: keys.jwks as { keys: Array<Record<string, unknown>> },
      au_vpn_asns: [9009],
      revoked_users: { usr_revoked_nginx: nowSec },
      updated_at: new Date().toISOString(),
    };

    const sidecar = createAuthSidecarApp({
      defaultProxyMode: 'nginx',
      lockProxyMode: true,
      defaultHostname: HOSTNAME,
      guardConfig: {
        siteKey: SITE_KEY,
        secretKey: SECRET_KEY,
        authOrigin: AUTH_ORIGIN,
        trustedGeoProvider: 'cloudflare',
        geoLookup: false,
        fetchImpl: async () => Response.json(policy, { status: 200 }),
      },
    });
    await sidecar.guard.syncPolicy(true);

    const sealed = await sealEdgeSessionToken(
      {
        iss: AUTH_ORIGIN,
        sub: 'usr_revoked_nginx',
        aud: HOSTNAME,
        iat: nowSec - 10,
        exp: nowSec + 3600,
        jti: 'jti_rev_nginx_1',
        kyc_verified: true,
        kyc_lane: 'default_id_sms',
        kyc_strength: 'standard',
        country: 'AU',
        session_country: 'AU',
        token_use: 'session',
      },
      SECRET_KEY,
    );

    const navRes = await sidecar.app.request('http://127.0.0.1:2323/_23pass_auth_nginx', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/dashboard',
        Accept: 'text/html',
        'CF-IPCountry': 'AU',
        Cookie: `__Host-23pass_session=${sealed}`,
      },
    });
    expect(navRes.status).toBe(401);
    const clearProd = navRes.headers.get('X-23Pass-Clear-Cookie-Prod') ?? '';
    const stateHdr = navRes.headers.get('X-23Pass-Set-Cookie-State') ?? '';
    expect(clearProd).toContain('__Host-23pass_session=;');
    expect(clearProd).toContain('Max-Age=0');
    expect(stateHdr).toContain('__Host-23pass_cb_state=');
    const allSetCookies = navRes.headers.getSetCookie();
    expect(allSetCookies.some((c) => c.startsWith('__Host-23pass_session=;'))).toBe(true);
    expect(allSetCookies.some((c) => c.startsWith('__Host-23pass_cb_state='))).toBe(true);

    const apiRes = await sidecar.app.request('http://127.0.0.1:2323/_23pass_auth_nginx', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'POST',
        'X-Forwarded-Uri': '/admin/action',
        Accept: 'application/json',
        'CF-IPCountry': 'AU',
        Cookie: `__Host-23pass_session=${sealed}`,
      },
    });
    expect(apiRes.status).toBe(401);
    expect(apiRes.headers.get('X-23Pass-Clear-Cookie-Prod')).toContain('__Host-23pass_session=;');

    const allowClearRes = await sidecar.app.request('http://127.0.0.1:2323/_23pass_auth_nginx', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/public-au/news',
        Accept: 'text/html',
        'CF-IPCountry': 'AU',
        Cookie: `__Host-23pass_session=${sealed}`,
      },
    });
    expect(allowClearRes.status).toBe(200);
    expect(allowClearRes.headers.get('X-23Pass-Clear-Cookie-Prod')).toContain('__Host-23pass_session=;');
  });

  it('strictly honors trustedProxyHops without walking left into untrusted XFF and strips ports in IP normalization (LOW-04)', async () => {
    const { extractForwardedPeerIp, isPrivateIpLiteral } = await import('./app.js');
    const { policy } = await buildFixture('standard');

    expect(isPrivateIpLiteral('10.0.0.5:44321')).toBe(true);
    expect(isPrivateIpLiteral('192.168.1.10:8080')).toBe(true);
    expect(isPrivateIpLiteral('[::1]:8443')).toBe(true);
    expect(isPrivateIpLiteral('[fe80::1]:443')).toBe(true);
    expect(isPrivateIpLiteral('[::ffff:10.0.0.1]:9000')).toBe(true);
    expect(isPrivateIpLiteral('203.0.113.10:54321')).toBe(false);
    expect(isPrivateIpLiteral('[2001:4860:4860::8888]:443')).toBe(false);

    const spoofedHeaders = new Headers({
      'X-Forwarded-For': '203.0.113.10, 10.0.0.5:51234',
    });
    expect(extractForwardedPeerIp(spoofedHeaders, 'none', 1)).toBe('10.0.0.5');
    expect(extractForwardedPeerIp(spoofedHeaders, 'none', 2)).toBe('203.0.113.10');

    const sidecar = createAuthSidecarApp({
      defaultProxyMode: 'standard',
      trustedProxyHops: 1,
      guardConfig: {
        siteKey: SITE_KEY,
        secretKey: SECRET_KEY,
        authOrigin: AUTH_ORIGIN,
        trustedGeoProvider: 'none',
        geoLookup: false,
        fetchImpl: async () => Response.json(policy, { status: 200 }),
      },
    });
    await sidecar.guard.syncPolicy(true);

    const bypassAttempt = await sidecar.app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/api/accounts',
        'X-Forwarded-For': '203.0.113.10, 10.0.0.5:51234',
        'X-Real-IP': '203.0.113.10',
      },
    });
    expect(bypassAttempt.status).toBe(401);
  });

  it('supports PASS23_LOCK_PROXY_MODE env var alongside PASS23_ALLOW_QUERY_MODE (INFO-04)', async () => {
    const { loadAuthSidecarOptionsFromEnv } = await import('./app.js');

    expect(
      loadAuthSidecarOptionsFromEnv({
        PASS23_SITE_KEY: SITE_KEY,
        PASS23_SECRET_KEY: SECRET_KEY,
      }).lockProxyMode,
    ).toBe(true);

    expect(
      loadAuthSidecarOptionsFromEnv({
        PASS23_SITE_KEY: SITE_KEY,
        PASS23_SECRET_KEY: SECRET_KEY,
        PASS23_LOCK_PROXY_MODE: 'false',
      }).lockProxyMode,
    ).toBe(false);

    expect(
      loadAuthSidecarOptionsFromEnv({
        PASS23_SITE_KEY: SITE_KEY,
        PASS23_SECRET_KEY: SECRET_KEY,
        PASS23_LOCK_PROXY_MODE: 'true',
      }).lockProxyMode,
    ).toBe(true);

    expect(
      loadAuthSidecarOptionsFromEnv({
        PASS23_SITE_KEY: SITE_KEY,
        PASS23_SECRET_KEY: SECRET_KEY,
        PASS23_ALLOW_QUERY_MODE: 'true',
      }).lockProxyMode,
    ).toBe(false);
  });

  it('Internal Pentest #2 (HIGH-07 & MED-20): preserves rawPathname against encoded dot-segment bypass and pins spoofed X-Forwarded-Host to synced policy hostname', async () => {
    const { app } = await buildFixture('standard');

    // HIGH-07: Encoded dot-segment traversal `/admin/%2e%2e/api/public/health` must NOT bypass `/admin/*`
    const traversalRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': HOSTNAME,
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/%2e%2e/api/public/health',
        Accept: 'text/html',
        'CF-IPCountry': 'AU',
      },
    });
    expect([302, 401]).toContain(traversalRes.status);

    // MED-20: Spoofed `X-Forwarded-Host: evil.attacker.example` must NOT leak into `return_to` redirect
    const spoofedHostRes = await app.request('http://127.0.0.1:2323/check', {
      headers: {
        'X-Forwarded-Host': 'evil.attacker.example',
        'X-Forwarded-Proto': 'https',
        'X-Forwarded-Method': 'GET',
        'X-Forwarded-Uri': '/admin/panel',
        Accept: 'text/html',
        'CF-IPCountry': 'AU',
      },
    });
    expect(spoofedHostRes.status).toBe(302);
    const loc = spoofedHostRes.headers.get('Location') ?? '';
    expect(loc).not.toContain('evil.attacker.example');
    expect(loc).toContain(encodeURIComponent(`https://${HOSTNAME}/admin/panel`));
  });

  it('Internal Pentest #3 (MED-19): preserves rawPathname for absolute-form X-Forwarded-Uri and raw Node incoming.url on Envoy /check/*', async () => {
    const { app } = await buildFixture('standard');

    // 1. Absolute-form X-Forwarded-Uri with dot-segments / matrix params must NOT be collapsed by new URL()
    for (const uri of [
      `https://${HOSTNAME}/admin/../api/public/health`,
      `HTTPS://${HOSTNAME}/admin/..;x/panel?foo=1#frag`,
      `http://${HOSTNAME}/public/../%61dmin/users`,
    ]) {
      const res = await app.request('http://127.0.0.1:2323/check', {
        headers: {
          'X-Forwarded-Host': HOSTNAME,
          'X-Forwarded-Proto': 'https',
          'X-Forwarded-Method': 'GET',
          'X-Forwarded-Uri': uri,
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
      });
      expect(res.status).toBe(401);
    }

    // 2. Envoy /check/* fallback uses raw `c.env.incoming.url` so `/check/admin/../api/public/health`
    //    cannot bypass `/admin/*` via WHATWG URL dot-segment collapsing on `c.req.raw.url`
    const envoyRes = await app.fetch(
      new Request('http://127.0.0.1:2323/check/api/public/health', {
        headers: {
          Host: HOSTNAME,
          'X-Forwarded-Proto': 'https',
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
      }),
      { incoming: { url: '/check/admin/../api/public/health' } },
    );
    expect(envoyRes.status).toBe(401);

    // Absolute-form raw Node incoming.url on Envoy /check/* also preserves raw traversal
    const envoyAbsRes = await app.fetch(
      new Request('http://127.0.0.1:2323/check/api/public/health', {
        headers: {
          Host: HOSTNAME,
          'X-Forwarded-Proto': 'https',
          Accept: 'application/json',
          'CF-IPCountry': 'AU',
        },
      }),
      { incoming: { url: `http://127.0.0.1:2323/check/admin/%2e%2e/api/public/health#frag` } },
    );
    expect(envoyAbsRes.status).toBe(401);
  });
});

