import { Hono, type Context } from 'hono';
import {
  CALLBACK_PATH,
  PASS23_HEADERS,
  Pass23Guard,
  type Pass23MiddlewareConfig,
  type Pass23RequestContext,
  type TrustedGeoProvider,
} from '@23pass/node';

export type AuthSidecarProxyMode = 'standard' | 'nginx';

export interface AuthSidecarOptions {
  guardConfig: Pass23MiddlewareConfig;
  defaultProxyMode?: AuthSidecarProxyMode;
  defaultHostname?: string;
}

const SPOOFABLE_PASS23_RESPONSE_HEADERS = new Set<string>([
  PASS23_HEADERS.VERIFIED.toLowerCase(),
  PASS23_HEADERS.USER_ID.toLowerCase(),
  PASS23_HEADERS.LANE.toLowerCase(),
  PASS23_HEADERS.STRENGTH.toLowerCase(),
  PASS23_HEADERS.HARDWARE_KEY.toLowerCase(),
  PASS23_HEADERS.COUNTRY.toLowerCase(),
  PASS23_HEADERS.DECISION.toLowerCase(),
  PASS23_HEADERS.ROUTE.toLowerCase(),
  PASS23_HEADERS.BREAK_GLASS_CODE.toLowerCase(),
  PASS23_HEADERS.REDIRECT.toLowerCase(),
  PASS23_HEADERS.ACTION.toLowerCase(),
  PASS23_HEADERS.MONITOR_WOULD_GATE.toLowerCase(),
  PASS23_HEADERS.FAIL_OPEN.toLowerCase(),
  PASS23_HEADERS.FAIL_OPEN_REASON.toLowerCase(),
]);

function pickHeader(headers: Headers, names: readonly string[]): string {
  for (const name of names) {
    const val = headers.get(name)?.split(',')[0]?.trim();
    if (val) return val;
  }
  return '';
}

function sanitizeForwardedUri(rawUri: string): string {
  const trimmed = rawUri.trim();
  if (!trimmed) return '/';
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    try {
      const parsed = new URL(trimmed);
      return `${parsed.pathname}${parsed.search}`;
    } catch {
      return '/';
    }
  }
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function extractForwardedPeerIp(headers: Headers): string | undefined {
  const realIp = headers.get('X-Real-IP')?.trim();
  if (realIp) return realIp;
  const cfIp = headers.get('CF-Connecting-IP')?.trim();
  if (cfIp) return cfIp;
  const xff = headers.get('X-Forwarded-For')?.trim();
  if (xff) {
    const parts = xff
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      return parts[0];
    }
  }
  return undefined;
}

function reconstructOriginalRequest(
  incoming: Request,
  fallbackHost: string,
): { request: Request; peerIp?: string } {
  const rawHeaders = incoming.headers;
  const method = (
    pickHeader(rawHeaders, ['X-Forwarded-Method', 'X-Original-Method']) ||
    incoming.method ||
    'GET'
  ).toUpperCase();

  const forwardedHost =
    pickHeader(rawHeaders, ['X-Forwarded-Host', 'X-Original-Host', 'Host']) || fallbackHost;
  const protoRaw = pickHeader(rawHeaders, ['X-Forwarded-Proto', 'X-Original-Proto']).toLowerCase();
  const proto = protoRaw === 'http' || protoRaw === 'https' ? protoRaw : 'https';

  const rawUri = pickHeader(rawHeaders, [
    'X-Forwarded-Uri',
    'X-Original-URI',
    'X-Original-Url',
    'X-Envoy-Original-Path',
  ]);
  const uriPathAndQuery = sanitizeForwardedUri(rawUri);

  // Strip spoofable client-supplied X-23Pass-* context headers before evaluation
  const cleanHeaders = new Headers();
  rawHeaders.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (SPOOFABLE_PASS23_RESPONSE_HEADERS.has(lower)) return;
    if (lower === 'host' || lower === 'content-length') return;
    cleanHeaders.set(key, value);
  });
  cleanHeaders.set('Host', forwardedHost);
  cleanHeaders.set('X-Forwarded-Host', forwardedHost);
  cleanHeaders.set('X-Forwarded-Proto', proto);

  const reconstructed = new Request(`${proto}://${forwardedHost}${uriPathAndQuery}`, {
    method: method === 'GET' || method === 'HEAD' ? method : method,
    headers: cleanHeaders,
  });

  return {
    request: reconstructed,
    peerIp: extractForwardedPeerIp(rawHeaders),
  };
}

function applyContextHeaders(target: Headers, ctx: Pass23RequestContext): void {
  target.set(PASS23_HEADERS.VERIFIED, ctx.verified ? '1' : '0');
  target.set(PASS23_HEADERS.DECISION, ctx.decision);
  target.set(PASS23_HEADERS.COUNTRY, ctx.country);
  target.set(PASS23_HEADERS.ROUTE, ctx.route);
  target.set(PASS23_HEADERS.USER_ID, ctx.userId ?? '');
  target.set(PASS23_HEADERS.LANE, ctx.lane ?? '');
  target.set(PASS23_HEADERS.STRENGTH, ctx.strength ?? '');
  if (ctx.hardwareKeyVerified) {
    target.set(PASS23_HEADERS.HARDWARE_KEY, '1');
  }
  if (ctx.breakGlassCode) {
    target.set(PASS23_HEADERS.BREAK_GLASS_CODE, ctx.breakGlassCode);
  }
  if (ctx.decision === 'monitor_would_gate') {
    target.set(PASS23_HEADERS.MONITOR_WOULD_GATE, '1');
  }
  if (ctx.failOpenState) {
    target.set(PASS23_HEADERS.FAIL_OPEN, ctx.failOpenState);
  }
  if (ctx.failOpenReason) {
    target.set(PASS23_HEADERS.FAIL_OPEN_REASON, ctx.failOpenReason);
  }
  target.set('Cache-Control', 'no-store');
}

export function createAuthSidecarApp(options: AuthSidecarOptions) {
  const guard = new Pass23Guard({
    ...options.guardConfig,
    trustForwardedHost: true,
  });
  const defaultMode: AuthSidecarProxyMode = options.defaultProxyMode ?? 'standard';
  const fallbackHost = (options.defaultHostname ?? 'localhost').trim() || 'localhost';

  const app = new Hono();

  // Health & readiness endpoint for Docker / Kubernetes probes
  app.get('/healthz', (c) => {
    const policy = guard.getPolicyStatus();
    c.header('Cache-Control', 'no-store');
    return c.json({
      ok: true,
      service: '23pass-authd',
      version: '2.3.0',
      proxy_mode: defaultMode,
      policy_synced: policy.synced,
      hostname: policy.hostname,
      mode: policy.mode,
      status: policy.status,
      protected_routes_count: policy.protectedRoutesCount,
      policy_etag: policy.etag,
      policy_fetched_at: policy.fetchedAt,
    });
  });

  // Dedicated callback endpoint: handles cookie sealing, JSON token exchange & Dashboard signed probes
  app.all(CALLBACK_PATH, async (c) => {
    const peerIp = extractForwardedPeerIp(c.req.raw.headers);
    const result = await guard.evaluateRequest(c.req.raw, {
      trustForwardedHost: true,
      peerIp,
    });
    if (result.action === 'respond') {
      return result.response;
    }
    return c.json({ ok: true, pass23: result.context }, 200);
  });

  const handleAuthCheck = async (c: Context) => {
    const modeParam = (c.req.query('mode') ?? '').trim().toLowerCase();
    const proxyMode: AuthSidecarProxyMode =
      modeParam === 'nginx' ? 'nginx' : modeParam === 'standard' ? 'standard' : defaultMode;

    const { request: origReq, peerIp } = reconstructOriginalRequest(c.req.raw, fallbackHost);
    const result = await guard.evaluateRequest(origReq, {
      trustForwardedHost: true,
      peerIp,
    });

    if (result.action === 'allow') {
      const headers = new Headers();
      applyContextHeaders(headers, result.context);
      if (result.clearCookies && result.clearCookies.length > 0) {
        for (const clearCookie of result.clearCookies) {
          headers.append('Set-Cookie', clearCookie);
        }
      }
      return new Response(null, { status: 200, headers });
    }

    // Deny / challenge response:
    // - Traefik / Caddy / Envoy: forward 302 (browser) or 401/403 JSON (API) directly.
    // - NGINX auth_request (`?mode=nginx`): NGINX only treats 2xx as allow and 401/403 as deny,
    //   and ignores 302 Location headers from subrequests. Convert 302 into 401 + X-23Pass-Redirect.
    const resp = result.response;
    if (proxyMode === 'nginx' && resp.status >= 300 && resp.status < 400) {
      const redirectUrl = resp.headers.get('Location') ?? '';
      const nginxHeaders = new Headers({
        'Cache-Control': 'no-store',
        [PASS23_HEADERS.ACTION]: 'redirect',
        [PASS23_HEADERS.REDIRECT]: redirectUrl,
      });
      if (typeof resp.headers.getSetCookie === 'function') {
        for (const clearCookie of resp.headers.getSetCookie()) {
          nginxHeaders.append('Set-Cookie', clearCookie);
        }
      }
      return Response.json(
        {
          error: '23pass_verification_required',
          action: 'redirect',
          verify_url: redirectUrl,
        },
        {
          status: 401,
          headers: nginxHeaders,
        },
      );
    }

    return resp;
  };

  // Standard external auth endpoints for Traefik, Caddy, Envoy/Istio, and NGINX
  app.all('/check', handleAuthCheck);
  app.all('/_23pass_auth', handleAuthCheck);

  return { app, guard };
}

export function loadAuthSidecarOptionsFromEnv(
  env: Record<string, string | undefined> = process.env,
): AuthSidecarOptions {
  const siteKey = (env.PASS23_SITE_KEY ?? '').trim();
  const secretKey = (env.PASS23_SECRET_KEY ?? '').trim();
  if (!siteKey || !secretKey) {
    throw new Error('23pass-authd requires PASS23_SITE_KEY and PASS23_SECRET_KEY environment variables.');
  }

  const rawGeoProvider = (env.PASS23_TRUSTED_GEO_PROVIDER ?? 'auto').trim().toLowerCase();
  const validGeoProviders: readonly TrustedGeoProvider[] = [
    'auto',
    'edge',
    'cloudflare',
    'vercel',
    'cloudfront',
    'gcp',
    'none',
  ];
  const trustedGeoProvider: TrustedGeoProvider = validGeoProviders.includes(
    rawGeoProvider as TrustedGeoProvider,
  )
    ? (rawGeoProvider as TrustedGeoProvider)
    : 'auto';

  const rawMode = (env.PASS23_PROXY_MODE ?? 'standard').trim().toLowerCase();
  const defaultProxyMode: AuthSidecarProxyMode = rawMode === 'nginx' ? 'nginx' : 'standard';

  const parsedDays = env.PASS23_SESSION_DAYS ? Number.parseInt(env.PASS23_SESSION_DAYS, 10) : undefined;
  const sessionDays =
    parsedDays !== undefined && Number.isInteger(parsedDays) && parsedDays >= 0 && parsedDays <= 90
      ? parsedDays
      : undefined;

  const parsedActionTtl = env.PASS23_ACTION_SESSION_TTL_SECONDS
    ? Number.parseInt(env.PASS23_ACTION_SESSION_TTL_SECONDS, 10)
    : undefined;
  const actionSessionTtlSeconds =
    parsedActionTtl !== undefined &&
    Number.isInteger(parsedActionTtl) &&
    parsedActionTtl >= 60 &&
    parsedActionTtl <= 3600
      ? parsedActionTtl
      : undefined;

  return {
    defaultProxyMode,
    defaultHostname: (env.PASS23_DEFAULT_HOSTNAME ?? '').trim() || undefined,
    guardConfig: {
      siteKey,
      secretKey,
      authOrigin: (env.PASS23_AUTH_ORIGIN ?? '').trim() || undefined,
      cookieSecret: (env.PASS23_COOKIE_SECRET ?? '').trim() || undefined,
      ...(sessionDays !== undefined ? { sessionDays } : {}),
      ...(actionSessionTtlSeconds !== undefined ? { actionSessionTtlSeconds } : {}),
      ...(env.PASS23_FAIL_OPEN !== undefined ? { failOpen: env.PASS23_FAIL_OPEN === 'true' } : {}),
      allowInsecureLocalCookie: env.ALLOW_INSECURE_LOCAL_COOKIE === 'true',
      trustedGeoProvider,
      trustForwardedHost: true,
    },
  };
}
