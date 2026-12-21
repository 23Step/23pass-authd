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
export type AuthSidecarProxyType = 'auto' | 'nginx' | 'traefik' | 'caddy' | 'envoy';

export interface AuthSidecarOptions {
  guardConfig: Pass23MiddlewareConfig;
  defaultProxyMode?: AuthSidecarProxyMode;
  proxyType?: AuthSidecarProxyType;
  /** When true, ignores untrusted `?mode=` query overrides on `/check` and `/_23pass_auth`. */
  lockProxyMode?: boolean;
  defaultHostname?: string;
  /** Override whether `/healthz` and `/readyz` include verbose metadata (defaults to `NODE_ENV !== 'production'`). */
  verboseHealthz?: boolean;
  /** Number of trusted reverse proxies appending to X-Forwarded-For (default 1). */
  trustedProxyHops?: number;
}

const MAX_CALLBACK_BODY_BYTES = 16 * 1024;

const ALLOWED_HTTP_METHODS = new Set<string>([
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
]);

const VALID_HOST_REGEX =
  /^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(?:\.[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*|\[[0-9a-fA-F:]+\])(?::(\d{1,5}))?$/;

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

const STRIPPED_INTERNAL_CF_HEADERS = new Set<string>([
  'x-23pass-cf-country',
  'x-23pass-cf-asn',
  'x-23pass-cf-city',
  'x-23pass-cf-au-vpn',
]);

class InvalidForwardedRequestError extends Error {
  readonly code: string;
  constructor(code: string, message: string) {
    super(message);
    this.name = 'InvalidForwardedRequestError';
    this.code = code;
  }
}

function pickRightmostHeaderValue(headers: Headers, names: readonly string[]): string {
  for (const name of names) {
    const raw = headers.get(name);
    if (!raw) continue;
    const parts = raw
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      return parts[parts.length - 1]!;
    }
  }
  return '';
}

function pickRawHeaderValue(headers: Headers, names: readonly string[]): string {
  for (const name of names) {
    const val = headers.get(name)?.trim();
    if (val) return val;
  }
  return '';
}

function isValidForwardedHost(host: string): boolean {
  if (!host || host.length > 255) return false;
  if (/[\s/\\?#@\x00-\x1f\x7f]/.test(host)) return false;
  const match = VALID_HOST_REGEX.exec(host);
  if (!match) return false;
  if (match[1] !== undefined) {
    const port = Number.parseInt(match[1], 10);
    if (!Number.isInteger(port) || port < 1 || port > 65535) return false;
  }
  return true;
}

function sanitizeForwardedUri(rawUri: string): string {
  const trimmed = rawUri.trim();
  if (!trimmed) {
    throw new InvalidForwardedRequestError(
      'missing_forwarded_uri',
      'Missing forwarded URI header.',
    );
  }
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new InvalidForwardedRequestError(
      'invalid_forwarded_uri',
      'Forwarded URI contains illegal control characters.',
    );
  }
  if (trimmed.startsWith('http://') || trimmed.startsWith('https://')) {
    try {
      const parsed = new URL(trimmed);
      return `${parsed.pathname}${parsed.search}`;
    } catch {
      throw new InvalidForwardedRequestError('invalid_forwarded_uri', 'Malformed forwarded URI.');
    }
  }
  return trimmed.startsWith('/') ? trimmed : `/${trimmed}`;
}

function sanitizeIncomingHeaders(
  rawHeaders: Headers,
  allowDevHeaders: boolean,
  options?: { omitHostAndContentLength?: boolean },
): Headers {
  const cleanHeaders = new Headers();
  rawHeaders.forEach((value, key) => {
    const lower = key.toLowerCase();
    if (SPOOFABLE_PASS23_RESPONSE_HEADERS.has(lower)) return;
    if (STRIPPED_INTERNAL_CF_HEADERS.has(lower)) return;
    if (!allowDevHeaders && lower.startsWith('x-23pass-dev-')) return;
    if (options?.omitHostAndContentLength && (lower === 'host' || lower === 'content-length')) {
      return;
    }
    cleanHeaders.set(key, value);
  });
  return cleanHeaders;
}

function isPrivateIpLiteral(raw: string): boolean {
  const s = raw.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/^::ffff:/, '');
  if (!s) return true;
  if (s === '::1' || s === '::' || s.startsWith('fc') || s.startsWith('fd') || s.startsWith('fe8') || s.startsWith('fe9') || s.startsWith('fea') || s.startsWith('feb')) {
    return true;
  }
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(s);
  if (!m) return false;
  const a = Number(m[1]);
  const b = Number(m[2]);
  if (a === 0 || a === 10 || a === 127 || a >= 224) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function extractForwardedPeerIp(
  headers: Headers,
  trustedGeoProvider: TrustedGeoProvider | undefined,
  trustedProxyHops = 1,
): string | undefined {
  // Only trust CF-Connecting-IP when explicitly deployed behind Cloudflare.
  if (trustedGeoProvider === 'cloudflare') {
    const cfIp = headers.get('CF-Connecting-IP')?.trim();
    if (cfIp) return cfIp;
    return undefined;
  }
  // For pinned non-Cloudflare CDNs, let Pass23Guard resolve using the provider's native header.
  if (
    trustedGeoProvider === 'vercel' ||
    trustedGeoProvider === 'cloudfront' ||
    trustedGeoProvider === 'gcp'
  ) {
    return undefined;
  }
  // Otherwise pick the rightmost untrusted public IP from X-Forwarded-For
  // (honoring trustedProxyHops; never trust X-Real-IP / CF-Connecting-IP / attacker-prepended XFF[0]).
  const xff = headers.get('X-Forwarded-For')?.trim();
  if (xff) {
    const parts = xff
      .split(',')
      .map((s) => s.trim())
      .filter(Boolean);
    if (parts.length > 0) {
      const startIdx = Math.max(0, parts.length - Math.max(1, trustedProxyHops));
      let fallback: string | undefined;
      for (let i = startIdx; i >= 0; i--) {
        const candidate = parts[i]!;
        if (!isPrivateIpLiteral(candidate)) return candidate;
        if (!fallback) fallback = candidate;
      }
      return fallback;
    }
  }
  return undefined;
}

async function readBoundedBody(
  request: Request,
  maxBytes: number,
): Promise<{ ok: true; body?: Uint8Array<ArrayBuffer> } | { ok: false; status: 413 }> {
  const method = request.method.toUpperCase();
  if (method === 'GET' || method === 'HEAD') {
    return { ok: true };
  }
  const contentLength = Number.parseInt(request.headers.get('Content-Length') ?? '', 10);
  if (Number.isFinite(contentLength) && contentLength > maxBytes) {
    return { ok: false, status: 413 };
  }
  const reader = request.body?.getReader();
  if (!reader) {
    return { ok: true };
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return { ok: false, status: 413 };
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const merged = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, body: merged };
}

function reconstructOriginalRequest(
  incoming: Request,
  fallbackHost: string,
  proxyType: AuthSidecarProxyType,
  allowDevHeaders: boolean,
  trustedGeoProvider: TrustedGeoProvider | undefined,
  trustedProxyHops = 1,
): { request: Request; peerIp?: string } {
  const rawHeaders = incoming.headers;
  const incomingUrl = new URL(incoming.url);
  const envoyPathFallback = incomingUrl.pathname.startsWith('/check/')
    ? `${incomingUrl.pathname.slice('/check'.length)}${incomingUrl.search}`
    : '';

  let rawMethod = '';
  let rawUri = '';
  if (proxyType === 'nginx') {
    rawMethod = pickRightmostHeaderValue(rawHeaders, ['X-Original-Method']) || incoming.method || 'GET';
    rawUri = pickRawHeaderValue(rawHeaders, ['X-Original-URI']);
  } else if (proxyType === 'envoy') {
    rawMethod = incoming.method || 'GET';
    rawUri = pickRawHeaderValue(rawHeaders, ['X-Envoy-Original-Path']) || envoyPathFallback;
  } else if (proxyType === 'traefik' || proxyType === 'caddy') {
    rawMethod = pickRightmostHeaderValue(rawHeaders, ['X-Forwarded-Method']) || incoming.method || 'GET';
    rawUri = pickRawHeaderValue(rawHeaders, ['X-Forwarded-Uri']);
  } else {
    // In `auto` mode, fail closed if conflicting proxy method or URI headers are present simultaneously
    // (prevents NGINX/Envoy auth bypass via client-injected `X-Forwarded-Uri: /` + `X-Forwarded-Method: GET`).
    const autoMethodCandidates = ['X-Forwarded-Method', 'X-Original-Method']
      .map((name) => pickRightmostHeaderValue(rawHeaders, [name]).trim().toUpperCase())
      .filter(Boolean);
    if (new Set(autoMethodCandidates).size > 1) {
      throw new InvalidForwardedRequestError(
        'conflicting_forwarded_headers',
        'Conflicting forwarded HTTP method headers detected in auto proxy mode.',
      );
    }
    rawMethod = autoMethodCandidates[0] || incoming.method || 'GET';

    // Never split URI headers on `,` (CRIT-09: commas are valid URI characters and splitting lets
    // attackers smuggle `/public, /admin` past auth checks).
    const autoUriCandidates = [
      'X-Forwarded-Uri',
      'X-Original-URI',
      'X-Original-Url',
      'X-Envoy-Original-Path',
    ]
      .map((name) => rawHeaders.get(name)?.trim() ?? '')
      .filter(Boolean);
    if (new Set(autoUriCandidates).size > 1) {
      throw new InvalidForwardedRequestError(
        'conflicting_forwarded_headers',
        'Conflicting forwarded URI headers detected in auto proxy mode.',
      );
    }
    rawUri = autoUriCandidates[0] || envoyPathFallback;
  }

  const method = rawMethod.trim().toUpperCase();
  if (!ALLOWED_HTTP_METHODS.has(method)) {
    throw new InvalidForwardedRequestError(
      'invalid_forwarded_method',
      `Unsupported forwarded HTTP method: ${method}`,
    );
  }

  const forwardedHost =
    pickRightmostHeaderValue(rawHeaders, ['X-Forwarded-Host', 'X-Original-Host', 'Host']) ||
    fallbackHost;
  if (!isValidForwardedHost(forwardedHost)) {
    throw new InvalidForwardedRequestError(
      'invalid_forwarded_host',
      'Invalid or malformed forwarded host header.',
    );
  }

  const protoRaw = pickRightmostHeaderValue(rawHeaders, [
    'X-Forwarded-Proto',
    'X-Original-Proto',
  ]).toLowerCase();
  const proto = protoRaw === 'http' || protoRaw === 'https' ? protoRaw : 'https';

  const uriPathAndQuery = sanitizeForwardedUri(rawUri);

  const cleanHeaders = sanitizeIncomingHeaders(rawHeaders, allowDevHeaders, {
    omitHostAndContentLength: true,
  });
  cleanHeaders.set('Host', forwardedHost);
  cleanHeaders.set('X-Forwarded-Host', forwardedHost);
  cleanHeaders.set('X-Forwarded-Proto', proto);

  let targetUrl: URL;
  try {
    targetUrl = new URL(`${proto}://${forwardedHost}${uriPathAndQuery}`);
  } catch {
    throw new InvalidForwardedRequestError('invalid_forwarded_url', 'Failed to construct target URL.');
  }
  const expectedHost = forwardedHost.toLowerCase().replace(/:(?:80|443)$/, (m) => {
    if ((proto === 'http' && m === ':80') || (proto === 'https' && m === ':443')) return '';
    return m;
  });
  if (targetUrl.host.toLowerCase() !== expectedHost) {
    throw new InvalidForwardedRequestError(
      'invalid_forwarded_host',
      'Forwarded URI altered target host.',
    );
  }

  const reconstructed = new Request(targetUrl.toString(), {
    method,
    headers: cleanHeaders,
  });

  return {
    request: reconstructed,
    peerIp: extractForwardedPeerIp(rawHeaders, trustedGeoProvider, trustedProxyHops),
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
  target.set(PASS23_HEADERS.HARDWARE_KEY, ctx.hardwareKeyVerified ? '1' : '0');
  target.set(PASS23_HEADERS.BREAK_GLASS_CODE, ctx.breakGlassCode ?? '');
  target.set(PASS23_HEADERS.MONITOR_WOULD_GATE, ctx.decision === 'monitor_would_gate' ? '1' : '0');
  target.set(PASS23_HEADERS.FAIL_OPEN, ctx.failOpenState ?? '');
  target.set(PASS23_HEADERS.FAIL_OPEN_REASON, ctx.failOpenReason ?? '');
  target.set('Cache-Control', 'no-store');
}

export function createAuthSidecarApp(options: AuthSidecarOptions) {
  const allowDevHeaders =
    options.guardConfig.allowInsecureLocalCookie === true &&
    process.env.NODE_ENV !== 'production';
  const trustedGeoProvider = options.guardConfig.trustedGeoProvider;
  const guard = new Pass23Guard({
    ...options.guardConfig,
    trustForwardedHost: true,
  });
  const defaultMode: AuthSidecarProxyMode = options.defaultProxyMode ?? 'standard';
  const proxyType: AuthSidecarProxyType = options.proxyType ?? 'auto';
  const lockProxyMode = options.lockProxyMode === true;
  const configuredDefaultHost = (options.defaultHostname ?? '').trim();
  const trustedProxyHops = Math.max(1, options.trustedProxyHops ?? 1);

  const resolveFallbackHost = (): string => {
    if (configuredDefaultHost) return configuredDefaultHost;
    const syncedHost = guard.getPolicyStatus().hostname?.trim();
    if (syncedHost && isValidForwardedHost(syncedHost)) return syncedHost;
    return 'localhost';
  };

  const app = new Hono();

  // Liveness endpoint for Docker / Kubernetes probes
  app.get('/healthz', (c) => {
    const policy = guard.getPolicyStatus();
    c.header('Cache-Control', 'no-store');
    const verbose =
      options.verboseHealthz !== undefined
        ? options.verboseHealthz
        : process.env.NODE_ENV !== 'production';
    if (!verbose) {
      return c.json({
        ok: true,
        service: '23pass-authd',
        policy_synced: policy.synced,
      });
    }
    return c.json({
      ok: true,
      service: '23pass-authd',
      proxy_mode: defaultMode,
      proxy_type: proxyType,
      policy_synced: policy.synced,
      hostname: policy.hostname,
      protected_routes_count: policy.protectedRoutesCount,
    });
  });

  // Readiness endpoint: returns 503 until initial policy sync completes
  app.get('/readyz', (c) => {
    const policy = guard.getPolicyStatus();
    c.header('Cache-Control', 'no-store');
    const verbose =
      options.verboseHealthz !== undefined
        ? options.verboseHealthz
        : process.env.NODE_ENV !== 'production';
    if (!verbose) {
      return c.json(
        {
          ready: policy.synced,
          policy_synced: policy.synced,
        },
        policy.synced ? 200 : 503,
      );
    }
    return c.json(
      {
        ready: policy.synced,
        policy_synced: policy.synced,
        hostname: policy.hostname,
        policy_fetched_at: policy.fetchedAt,
      },
      policy.synced ? 200 : 503,
    );
  });

  // Dedicated callback endpoint: handles cookie sealing, JSON token exchange & Dashboard signed probes
  app.all(CALLBACK_PATH, async (c) => {
    const bodyRead = await readBoundedBody(c.req.raw, MAX_CALLBACK_BODY_BYTES);
    if (!bodyRead.ok) {
      return c.json(
        { error: 'payload_too_large', message: 'Callback request body exceeds 16 KB limit.' },
        413,
      );
    }

    const sanitizedHeaders = sanitizeIncomingHeaders(c.req.raw.headers, allowDevHeaders);
    // Canonicalize X-Forwarded-Host / X-Forwarded-Proto using the rightmost trusted proxy hop
    // so appended client-supplied leftmost values cannot downgrade __Host- Secure cookies.
    const rightmostFwdHost = pickRightmostHeaderValue(sanitizedHeaders, ['X-Forwarded-Host']);
    if (rightmostFwdHost && isValidForwardedHost(rightmostFwdHost)) {
      sanitizedHeaders.set('X-Forwarded-Host', rightmostFwdHost);
    } else {
      sanitizedHeaders.delete('X-Forwarded-Host');
    }
    const rightmostFwdProto = pickRightmostHeaderValue(sanitizedHeaders, [
      'X-Forwarded-Proto',
    ]).toLowerCase();
    if (rightmostFwdProto === 'http' || rightmostFwdProto === 'https') {
      sanitizedHeaders.set('X-Forwarded-Proto', rightmostFwdProto);
    } else {
      sanitizedHeaders.delete('X-Forwarded-Proto');
    }
    const method = c.req.raw.method.toUpperCase();
    const sanitizedReq = new Request(c.req.raw.url, {
      method,
      headers: sanitizedHeaders,
      ...(bodyRead.body !== undefined ? { body: bodyRead.body } : {}),
    });

    const peerIp = extractForwardedPeerIp(sanitizedHeaders, trustedGeoProvider, trustedProxyHops);
    const result = await guard.evaluateRequest(sanitizedReq, {
      trustForwardedHost: true,
      peerIp,
    });
    if (result.action === 'respond') {
      return result.response;
    }
    return c.json({ ok: true, pass23: result.context }, 200);
  });

  const handleAuthCheck = async (c: Context, forcedMode?: AuthSidecarProxyMode) => {
    let proxyMode: AuthSidecarProxyMode;
    if (forcedMode) {
      proxyMode = forcedMode;
    } else if (lockProxyMode) {
      proxyMode = defaultMode;
    } else {
      const modeParam = (c.req.query('mode') ?? '').trim().toLowerCase();
      proxyMode =
        modeParam === 'nginx' ? 'nginx' : modeParam === 'standard' ? 'standard' : defaultMode;
    }

    let reconstructed: { request: Request; peerIp?: string };
    try {
      reconstructed = reconstructOriginalRequest(
        c.req.raw,
        resolveFallbackHost(),
        proxyType,
        allowDevHeaders,
        trustedGeoProvider,
        trustedProxyHops,
      );
    } catch (err) {
      const code =
        err instanceof InvalidForwardedRequestError ? err.code : 'invalid_forwarded_request';
      return c.json(
        { error: code, message: 'Malformed forwarded request headers.' },
        400,
        { 'Cache-Control': 'no-store' },
      );
    }

    const result = await guard.evaluateRequest(reconstructed.request, {
      trustForwardedHost: true,
      peerIp: reconstructed.peerIp,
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
    // - NGINX auth_request (`/_23pass_auth_nginx` or `PASS23_PROXY_MODE=nginx`): NGINX only treats
    //   2xx as allow and 401/403 as deny, and ignores 302 Location headers from subrequests.
    //   Convert 302 into 401 + X-23Pass-Redirect.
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

  // Standard external auth endpoints for Traefik, Caddy, Envoy/Istio (`path_prefix: /check`), and NGINX
  app.all('/check', (c) => handleAuthCheck(c));
  app.all('/check/*', (c) => handleAuthCheck(c));
  app.all('/_23pass_auth', (c) => handleAuthCheck(c));
  app.all('/_23pass_auth_nginx', (c) => handleAuthCheck(c, 'nginx'));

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

  const rawProxyType = (env.PASS23_PROXY_TYPE ?? 'auto').trim().toLowerCase();
  const validProxyTypes: readonly AuthSidecarProxyType[] = [
    'auto',
    'nginx',
    'traefik',
    'caddy',
    'envoy',
  ];
  const proxyType: AuthSidecarProxyType = validProxyTypes.includes(
    rawProxyType as AuthSidecarProxyType,
  )
    ? (rawProxyType as AuthSidecarProxyType)
    : 'auto';

  const lockProxyMode = env.PASS23_ALLOW_QUERY_MODE !== 'true';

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

  const parsedHops = env.PASS23_TRUSTED_PROXY_HOPS
    ? Number.parseInt(env.PASS23_TRUSTED_PROXY_HOPS, 10)
    : 1;
  const trustedProxyHops =
    Number.isInteger(parsedHops) && parsedHops >= 1 && parsedHops <= 10 ? parsedHops : 1;

  return {
    defaultProxyMode,
    proxyType,
    lockProxyMode,
    defaultHostname: (env.PASS23_DEFAULT_HOSTNAME ?? '').trim() || undefined,
    trustedProxyHops,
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
