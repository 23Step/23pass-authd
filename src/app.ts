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

function extractRawPathAndQuery(rawUrl: string): string {
  let target = rawUrl.trim();
  const schemeMatch = /^https?:\/\//i.exec(target);
  if (schemeMatch) {
    const afterScheme = target.slice(schemeMatch[0].length);
    const delimIdx = afterScheme.search(/[\\/?#]/);
    if (delimIdx === -1) {
      target = '/';
    } else {
      const rest = afterScheme.slice(delimIdx);
      target = rest.startsWith('/') ? rest : `/${rest}`;
    }
  } else if (target && !target.startsWith('/')) {
    target = `/${target}`;
  }
  const hashIdx = target.indexOf('#');
  return (hashIdx >= 0 ? target.slice(0, hashIdx) : target) || '/';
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
  if (/^https?:\/\//i.test(trimmed)) {
    try {
      new URL(trimmed);
    } catch {
      throw new InvalidForwardedRequestError('invalid_forwarded_uri', 'Malformed forwarded URI.');
    }
    return extractRawPathAndQuery(trimmed);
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

function normalizeIpLiteral(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if (trimmed.startsWith('[')) {
    const closeIdx = trimmed.indexOf(']');
    if (closeIdx > 1) {
      const rest = trimmed.slice(closeIdx + 1);
      if (rest === '' || /^:\d{1,5}$/.test(rest)) {
        return trimmed.slice(1, closeIdx);
      }
    }
  }
  const v4Port = /^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):\d{1,5}$/.exec(trimmed);
  if (v4Port) {
    return v4Port[1]!;
  }
  return trimmed;
}

export function isPrivateIpLiteral(raw: string): boolean {
  const s = normalizeIpLiteral(raw).toLowerCase().replace(/^::ffff:/, '');
  if (!s) return true;
  if (
    s === '::1' ||
    s === '::' ||
    s.startsWith('fc') ||
    s.startsWith('fd') ||
    s.startsWith('fe8') ||
    s.startsWith('fe9') ||
    s.startsWith('fea') ||
    s.startsWith('feb')
  ) {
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

function isPinnedCdnGeoProvider(provider: TrustedGeoProvider | undefined): boolean {
  return (
    provider === 'cloudflare' ||
    provider === 'vercel' ||
    provider === 'cloudfront' ||
    provider === 'gcp'
  );
}

export function extractForwardedPeerIp(
  headers: Headers,
  trustedGeoProvider: TrustedGeoProvider | undefined,
  trustedProxyHops = 1,
): string | undefined {
  // Only trust CF-Connecting-IP when explicitly deployed behind Cloudflare.
  if (trustedGeoProvider === 'cloudflare') {
    const cfIp = normalizeIpLiteral(headers.get('CF-Connecting-IP') ?? '');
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
  // Strictly honor trustedProxyHops from the right of X-Forwarded-For without walking further left
  // into untrusted client-supplied entries (never trust X-Real-IP / CF-Connecting-IP / XFF[0]; LOW-04).
  const xff = headers.get('X-Forwarded-For')?.trim();
  if (xff) {
    const parts = xff
      .split(',')
      .map((s) => normalizeIpLiteral(s))
      .filter(Boolean);
    if (parts.length > 0) {
      const idx = Math.max(0, parts.length - Math.max(1, trustedProxyHops));
      return parts[idx];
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

function hostMatchesPolicyOrSubdomain(candidateHost: string, policyHostname: string): boolean {
  const cleanCandidate = candidateHost.trim().toLowerCase().replace(/:\d+$/, '');
  const cleanPolicy = policyHostname.trim().toLowerCase().replace(/:\d+$/, '');
  if (!cleanCandidate || !cleanPolicy) return false;
  const bareCandidate = cleanCandidate.startsWith('www.') ? cleanCandidate.slice(4) : cleanCandidate;
  const barePolicy = cleanPolicy.startsWith('www.') ? cleanPolicy.slice(4) : cleanPolicy;
  return (
    cleanCandidate === cleanPolicy ||
    bareCandidate === barePolicy ||
    cleanCandidate.endsWith(`.${barePolicy}`)
  );
}

function reconstructOriginalRequest(
  incoming: Request,
  fallbackHost: string,
  proxyType: AuthSidecarProxyType,
  allowDevHeaders: boolean,
  trustedGeoProvider: TrustedGeoProvider | undefined,
  trustedProxyHops = 1,
  policyHostname?: string | null,
  rawIncomingUrl?: string,
): { request: Request; peerIp?: string; rawPathname: string } {
  const rawHeaders = incoming.headers;
  const incomingUrl = new URL(incoming.url);
  const rawIncomingPathAndQuery =
    typeof rawIncomingUrl === 'string' && rawIncomingUrl.trim().length > 0
      ? extractRawPathAndQuery(rawIncomingUrl)
      : `${incomingUrl.pathname}${incomingUrl.search}`;
  const envoyPathFallback = rawIncomingPathAndQuery.startsWith('/check/')
    ? rawIncomingPathAndQuery.slice('/check'.length)
    : incomingUrl.pathname.startsWith('/check/')
      ? `${incomingUrl.pathname.slice('/check'.length)}${incomingUrl.search}`
      : '';

  let rawMethod = '';
  let rawUri = '';
  if (proxyType === 'nginx') {
    rawMethod = pickRightmostHeaderValue(rawHeaders, ['X-Original-Method']) || incoming.method || 'GET';
    rawUri = pickRawHeaderValue(rawHeaders, ['X-Original-URI']);
  } else if (proxyType === 'envoy') {
    rawMethod = incoming.method || 'GET';
    const envoyOriginalPath = pickRawHeaderValue(rawHeaders, ['X-Envoy-Original-Path']);
    if (envoyOriginalPath && envoyPathFallback && envoyOriginalPath !== envoyPathFallback) {
      throw new InvalidForwardedRequestError(
        'conflicting_forwarded_headers',
        'Conflicting Envoy forwarded URI header and /check path detected.',
      );
    }
    rawUri = envoyOriginalPath || envoyPathFallback;
  } else if (proxyType === 'traefik' || proxyType === 'caddy') {
    rawMethod = pickRightmostHeaderValue(rawHeaders, ['X-Forwarded-Method']) || incoming.method || 'GET';
    rawUri = pickRawHeaderValue(rawHeaders, ['X-Forwarded-Uri']);
  } else {
    // In `auto` mode, fail closed if conflicting proxy method or URI headers are present simultaneously
    // (prevents NGINX/Envoy auth bypass via client-injected `X-Forwarded-Uri: /` + `X-Forwarded-Method: GET`).
    const incomingMethod = (incoming.method || 'GET').trim().toUpperCase();
    const autoMethodCandidates = ['X-Forwarded-Method', 'X-Original-Method']
      .map((name) => pickRightmostHeaderValue(rawHeaders, [name]).trim().toUpperCase())
      .filter(Boolean);
    if (envoyPathFallback) {
      // Envoy ext_authz (`/check/<path>`) transmits the original method on the request itself.
      // Including `incomingMethod` ensures a client-spoofed `X-Original-Method` / `X-Forwarded-Method`
      // can never override the real HTTP method in `auto` mode.
      autoMethodCandidates.push(incomingMethod);
    }
    if (new Set(autoMethodCandidates).size > 1) {
      throw new InvalidForwardedRequestError(
        'conflicting_forwarded_headers',
        'Conflicting forwarded HTTP method headers detected in auto proxy mode.',
      );
    }
    rawMethod = autoMethodCandidates[0] || incomingMethod;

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
    if (envoyPathFallback) {
      // Include Envoy's `/check/<path>` fallback in the URI conflict set so client-injected
      // `X-Forwarded-Uri` / `X-Original-URI` headers can never override the Envoy target path.
      autoUriCandidates.push(envoyPathFallback);
    }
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

  // MED-11: Pin host/proto headers by proxyType and fail closed in `auto` mode when multiple
  // forwarded host or proto headers disagree (preventing spoofed `X-Forwarded-Host` injection).
  let forwardedHost = '';
  let protoRaw = '';
  if (proxyType === 'nginx') {
    forwardedHost =
      pickRightmostHeaderValue(rawHeaders, ['X-Original-Host', 'Host', 'X-Forwarded-Host']) ||
      fallbackHost;
    protoRaw = pickRightmostHeaderValue(rawHeaders, ['X-Original-Proto', 'X-Forwarded-Proto']).toLowerCase();
  } else if (proxyType === 'envoy') {
    forwardedHost =
      pickRightmostHeaderValue(rawHeaders, ['Host', 'X-Forwarded-Host']) || fallbackHost;
    protoRaw = pickRightmostHeaderValue(rawHeaders, ['X-Forwarded-Proto']).toLowerCase();
  } else if (proxyType === 'traefik' || proxyType === 'caddy') {
    forwardedHost =
      pickRightmostHeaderValue(rawHeaders, ['X-Forwarded-Host', 'Host']) || fallbackHost;
    protoRaw = pickRightmostHeaderValue(rawHeaders, ['X-Forwarded-Proto']).toLowerCase();
  } else {
    const normalizeHostCmp = (h: string) => h.trim().toLowerCase();
    const autoHostCandidates = ['X-Forwarded-Host', 'X-Original-Host']
      .map((name) => pickRightmostHeaderValue(rawHeaders, [name]))
      .filter(Boolean)
      .map(normalizeHostCmp);
    if (new Set(autoHostCandidates).size > 1) {
      throw new InvalidForwardedRequestError(
        'conflicting_forwarded_headers',
        'Conflicting forwarded Host headers detected in auto proxy mode.',
      );
    }
    const autoProtoCandidates = ['X-Forwarded-Proto', 'X-Original-Proto']
      .map((name) => pickRightmostHeaderValue(rawHeaders, [name]).toLowerCase())
      .filter((v) => v === 'http' || v === 'https');
    if (new Set(autoProtoCandidates).size > 1) {
      throw new InvalidForwardedRequestError(
        'conflicting_forwarded_headers',
        'Conflicting forwarded Proto headers detected in auto proxy mode.',
      );
    }
    forwardedHost =
      autoHostCandidates[0] ||
      pickRightmostHeaderValue(rawHeaders, ['Host']) ||
      fallbackHost;
    protoRaw = autoProtoCandidates[0] || '';
  }
  if (!isValidForwardedHost(forwardedHost)) {
    throw new InvalidForwardedRequestError(
      'invalid_forwarded_host',
      'Invalid or malformed forwarded host header.',
    );
  }
  // MED-20: When the synced site policy hostname is known (and non-local), reject spoofed
  // `X-Original-Host` / `X-Forwarded-Host` values outside the site's registered host/subdomains
  // by falling back to the trusted policy hostname.
  const cleanPolicyHost = (policyHostname ?? '').trim();
  const isPolicyNonLocal =
    Boolean(cleanPolicyHost) &&
    !/^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?$/i.test(cleanPolicyHost);
  if (isPolicyNonLocal && !hostMatchesPolicyOrSubdomain(forwardedHost, cleanPolicyHost)) {
    forwardedHost = cleanPolicyHost;
  }
  const proto = protoRaw === 'http' || protoRaw === 'https' ? protoRaw : 'https';

  const uriPathAndQuery = sanitizeForwardedUri(rawUri);
  // HIGH-07: Capture unnormalized raw pathname BEFORE WHATWG `new URL()` collapses dot-segments,
  // percent-encoded traversal (`%2e%2e`), or backslashes so MED-08 route-guard protection holds.
  const rawPathname = uriPathAndQuery.split(/[?#]/, 1)[0] || '/';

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

  const peerIp = extractForwardedPeerIp(rawHeaders, trustedGeoProvider, trustedProxyHops);
  if (!isPinnedCdnGeoProvider(trustedGeoProvider)) {
    // Strip raw X-Forwarded-For / X-Real-IP after extracting the hop-bounded peerIp so
    // Pass23Guard never walks further left into untrusted client-prepended entries (LOW-04).
    cleanHeaders.delete('X-Forwarded-For');
    cleanHeaders.delete('X-Real-IP');
  }

  const reconstructed = new Request(targetUrl.toString(), {
    method,
    headers: cleanHeaders,
  });

  return {
    request: reconstructed,
    peerIp,
    rawPathname,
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

/**
 * Mirrors each `Set-Cookie` header onto a dedicated single-value `X-23Pass-*` header in NGINX
 * `auth_request` mode because NGINX `$upstream_http_set_cookie` only captures the first `Set-Cookie`
 * value when multiple cookies (e.g. clearing a revoked session + setting callback state) are emitted (MED-12).
 */
function mirrorNginxSetCookieHeaders(target: Headers, cookies: readonly string[]): void {
  for (const raw of cookies) {
    const cookie = raw.trim();
    if (!cookie) continue;
    const isClearing = /(?:^|;\s*)Max-Age=0(?:\s*;|$)/i.test(cookie);
    if (
      cookie.startsWith('__Host-23pass_cb_state=') ||
      cookie.startsWith('23pass_cb_state=')
    ) {
      target.set('X-23Pass-Set-Cookie-State', cookie);
    } else if (cookie.startsWith('__Host-23pass_session=')) {
      if (isClearing) {
        target.set('X-23Pass-Clear-Cookie-Prod', cookie);
      } else {
        target.set('X-23Pass-Set-Cookie-Session', cookie);
      }
    } else if (cookie.startsWith('23pass_session=')) {
      if (isClearing) {
        target.set('X-23Pass-Clear-Cookie-Dev', cookie);
      } else {
        target.set('X-23Pass-Set-Cookie-Session', cookie);
      }
    }
  }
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
    const peerIp = extractForwardedPeerIp(sanitizedHeaders, trustedGeoProvider, trustedProxyHops);
    if (!isPinnedCdnGeoProvider(trustedGeoProvider)) {
      sanitizedHeaders.delete('X-Forwarded-For');
      sanitizedHeaders.delete('X-Real-IP');
    }
    const method = c.req.raw.method.toUpperCase();
    const sanitizedReq = new Request(c.req.raw.url, {
      method,
      headers: sanitizedHeaders,
      ...(bodyRead.body !== undefined ? { body: bodyRead.body } : {}),
    });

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

    let reconstructed: { request: Request; peerIp?: string; rawPathname: string };
    const rawIncomingUrl = (c.env as { incoming?: { url?: string } } | undefined)?.incoming?.url;
    try {
      reconstructed = reconstructOriginalRequest(
        c.req.raw,
        resolveFallbackHost(),
        proxyType,
        allowDevHeaders,
        trustedGeoProvider,
        trustedProxyHops,
        guard.getPolicyStatus().hostname ?? configuredDefaultHost ?? null,
        rawIncomingUrl,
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
      rawPathname: reconstructed.rawPathname,
    });

    if (result.action === 'allow') {
      const headers = new Headers();
      applyContextHeaders(headers, result.context);
      if (result.clearCookies && result.clearCookies.length > 0) {
        for (const clearCookie of result.clearCookies) {
          headers.append('Set-Cookie', clearCookie);
        }
        if (proxyMode === 'nginx') {
          mirrorNginxSetCookieHeaders(headers, result.clearCookies);
        }
      }
      return new Response(null, { status: 200, headers });
    }

    // Deny / challenge response:
    // - Traefik / Caddy / Envoy: forward 302 (browser) or 401/403 JSON (API) directly.
    // - NGINX auth_request (`/_23pass_auth_nginx` or `PASS23_PROXY_MODE=nginx`): NGINX only treats
    //   2xx as allow and 401/403 as deny, and ignores 302 Location headers from subrequests.
    //   Convert 302 into 401 + X-23Pass-Redirect, and mirror multi-Set-Cookie values onto
    //   dedicated single-value X-23Pass-* headers (MED-12).
    const resp = result.response;
    const respSetCookies =
      typeof resp.headers.getSetCookie === 'function' ? resp.headers.getSetCookie() : [];
    if (proxyMode === 'nginx' && resp.status >= 300 && resp.status < 400) {
      const redirectUrl = resp.headers.get('Location') ?? '';
      const nginxHeaders = new Headers({
        'Cache-Control': 'no-store',
        [PASS23_HEADERS.ACTION]: 'redirect',
        [PASS23_HEADERS.REDIRECT]: redirectUrl,
      });
      for (const sc of respSetCookies) {
        nginxHeaders.append('Set-Cookie', sc);
      }
      mirrorNginxSetCookieHeaders(nginxHeaders, respSetCookies);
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

    if (proxyMode === 'nginx' && respSetCookies.length > 0) {
      const nginxHeaders = new Headers();
      resp.headers.forEach((value, key) => {
        if (key.toLowerCase() === 'set-cookie') return;
        nginxHeaders.set(key, value);
      });
      for (const sc of respSetCookies) {
        nginxHeaders.append('Set-Cookie', sc);
      }
      mirrorNginxSetCookieHeaders(nginxHeaders, respSetCookies);
      return new Response(resp.body, {
        status: resp.status,
        statusText: resp.statusText,
        headers: nginxHeaders,
      });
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

  const rawLockProxyMode = (env.PASS23_LOCK_PROXY_MODE ?? '').trim().toLowerCase();
  const lockProxyMode =
    rawLockProxyMode === 'false' ? false : env.PASS23_ALLOW_QUERY_MODE !== 'true';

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
