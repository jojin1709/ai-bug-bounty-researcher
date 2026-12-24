/**
 * Scope-aware HTTP client.
 *
 * Every request goes through: scope check -> approval gate (sensitive
 * methods) -> rate limiter -> fetch -> redirect re-check -> audit log.
 * Redirects are followed manually because the redirect target must be
 * re-validated against scope; automatic redirects are a classic scope escape.
 */

import type { AuditLog } from './audit.ts';
import { redactUrl } from './redact.ts';
import { RateLimiter, ScopeGuard, ScopeViolationError } from './scope.ts';
import type { ScopeConfig } from './scope.ts';

export interface ApprovalRequest {
  method: string;
  url: string;
  reason: string;
}

export interface ApprovalGate {
  approve(request: ApprovalRequest): Promise<boolean>;
}

export class AutoApproveGate implements ApprovalGate {
  async approve(): Promise<boolean> {
    return true;
  }
}

export class DenyGate implements ApprovalGate {
  async approve(): Promise<boolean> {
    return false;
  }
}

export interface SafeHttpClientOptions {
  scope: ScopeConfig;
  audit: AuditLog;
  userAgent?: string;
  /** Headers sent on every request unless overridden per-request (e.g. program-required headers). */
  defaultHeaders?: Record<string, string>;
  timeoutMs?: number;
  maxResponseBytes?: number;
  /** Methods that require explicit approval. Defaults to DELETE, PUT and PATCH. */
  requireApprovalForMethods?: string[];
  approvalGate?: ApprovalGate;
}

export interface SafeRequest {
  method?: string;
  url: string;
  headers?: Record<string, string>;
  body?: string;
  accountId?: string;
  followRedirects?: boolean;
  /** Human-readable reason shown to the approval gate. */
  reason?: string;
}

export interface SafeResponse {
  requestId: string;
  method: string;
  url: string;
  finalUrl: string;
  status: number;
  headers: Record<string, string>;
  body: string;
  bodyBytes: number;
  truncated: boolean;
  elapsedMs: number;
  redirects: string[];
  setCookies: string[];
}

export class HttpError extends Error {
  readonly url: string;
  readonly status?: number;

  constructor(message: string, url: string, status?: number) {
    super(message);
    this.name = 'HttpError';
    this.url = redactUrl(url);
    this.status = status;
  }
}

interface StoredCookie {
  name: string;
  value: string;
  domain: string;
  path: string;
  secure: boolean;
}

/** Minimal per-account cookie jar; deliberately not shared between accounts. */
export class CookieJar {
  private readonly cookies = new Map<string, StoredCookie>();

  private static key(cookie: StoredCookie): string {
    return `${cookie.domain}|${cookie.path}|${cookie.name}`;
  }

  store(url: string, setCookieHeaders: string[]): void {
    const host = new URL(url).hostname.toLowerCase();
    for (const raw of setCookieHeaders) {
      const parts = raw.split(';').map((p) => p.trim());
      const first = parts[0];
      if (!first) continue;
      const eq = first.indexOf('=');
      if (eq <= 0) continue;
      const name = first.slice(0, eq).trim();
      const value = first.slice(eq + 1).trim();
      let domain = host;
      let path = '/';
      let secure = false;
      for (const attr of parts.slice(1)) {
        const [rawKey, ...rest] = attr.split('=');
        const key = (rawKey ?? '').trim().toLowerCase();
        const val = rest.join('=').trim();
        if (key === 'domain' && val) domain = val.replace(/^\./, '').toLowerCase();
        if (key === 'path' && val) path = val;
        if (key === 'secure') secure = true;
      }
      const cookie: StoredCookie = { name, value, domain, path, secure };
      this.cookies.set(CookieJar.key(cookie), cookie);
    }
  }

  headerFor(url: string): string | undefined {
    const parsed = new URL(url);
    const host = parsed.hostname.toLowerCase();
    const path = parsed.pathname;
    const matches: string[] = [];
    for (const cookie of this.cookies.values()) {
      const domainOk = host === cookie.domain || host.endsWith(`.${cookie.domain}`);
      const pathOk =
        path === cookie.path ||
        path.startsWith(cookie.path.endsWith('/') ? cookie.path : `${cookie.path}/`);
      if (domainOk && pathOk && (!cookie.secure || parsed.protocol === 'https:')) {
        matches.push(`${cookie.name}=${cookie.value}`);
      }
    }
    return matches.length > 0 ? matches.join('; ') : undefined;
  }

  clear(): void {
    this.cookies.clear();
  }

  /** Exported cookie names only; values are never exposed. */
  names(): string[] {
    return [...this.cookies.values()].map((c) => c.name);
  }
}

function getSetCookieHeaders(headers: Headers): string[] {
  const extended = headers as Headers & { getSetCookie?: () => string[] };
  if (typeof extended.getSetCookie === 'function') {
    return extended.getSetCookie();
  }
  const single = headers.get('set-cookie');
  return single ? [single] : [];
}

function headersToObject(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((value, key) => {
    out[key] = value;
  });
  return out;
}

async function readCapped(
  response: Response,
  maxBytes: number,
): Promise<{ body: string; truncated: boolean; bytes: number }> {
  if (!response.body) {
    return { body: '', truncated: false, bytes: 0 };
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  let truncated = false;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    if (total + value.byteLength > maxBytes) {
      chunks.push(value.slice(0, maxBytes - total));
      total = maxBytes;
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    total += value.byteLength;
  }
  const buffer = Buffer.concat(chunks.map((chunk) => Buffer.from(chunk)));
  return { body: buffer.toString('utf8'), truncated, bytes: total };
}

const REDIRECT_STATUSES = new Set([301, 302, 303, 307, 308]);

export class SafeHttpClient {
  readonly scope: ScopeGuard;
  readonly rateLimiter: RateLimiter;
  private readonly audit: AuditLog;
  private readonly userAgent: string;
  private readonly defaultHeaders: Record<string, string>;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly approvalGate: ApprovalGate;
  private readonly sensitiveMethods: Set<string>;
  private readonly jars = new Map<string, CookieJar>();
  private requestCounter = 0;

  constructor(options: SafeHttpClientOptions) {
    this.scope = new ScopeGuard(options.scope);
    this.rateLimiter = new RateLimiter(
      options.scope.rateLimit ?? { requestsPerSecond: 2, maxConcurrent: 1 },
    );
    this.audit = options.audit;
    this.userAgent = options.userAgent ?? 'BBR/0.1 (authorized security research)';
    this.defaultHeaders = options.defaultHeaders ?? {};
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxResponseBytes = options.maxResponseBytes ?? 2_000_000;
    this.approvalGate = options.approvalGate ?? new DenyGate();
    this.sensitiveMethods = new Set(
      (options.requireApprovalForMethods ?? ['DELETE', 'PUT', 'PATCH']).map((m) => m.toUpperCase()),
    );
  }

  jarFor(accountId: string): CookieJar {
    let jar = this.jars.get(accountId);
    if (!jar) {
      jar = new CookieJar();
      this.jars.set(accountId, jar);
    }
    return jar;
  }

  private nextRequestId(): string {
    this.requestCounter += 1;
    return `req-${String(this.requestCounter).padStart(4, '0')}`;
  }

  async request(request: SafeRequest): Promise<SafeResponse> {
    const method = (request.method ?? 'GET').toUpperCase();
    const start = Date.now();
    const requestId = this.nextRequestId();

    const initialDecision = this.scope.check(request.url, method);
    if (!initialDecision.allowed) {
      this.audit.record({
        action: 'http.request',
        method,
        target: redactUrl(request.url),
        decision: 'denied',
        accountId: request.accountId,
        detail: initialDecision.reason,
      });
      throw new ScopeViolationError(request.url, initialDecision);
    }

    if (this.sensitiveMethods.has(method)) {
      const approved = await this.approvalGate.approve({
        method,
        url: request.url,
        reason: request.reason ?? `${method} is a state-changing method`,
      });
      this.audit.record({
        action: 'http.approval',
        method,
        target: redactUrl(request.url),
        decision: approved ? 'approved' : 'denied-by-approval',
        accountId: request.accountId,
        detail: request.reason,
      });
      if (!approved) {
        throw new HttpError(`${method} request was not approved`, request.url);
      }
    }

    const headers: Record<string, string> = {
      'user-agent': this.userAgent,
      ...this.defaultHeaders,
      ...(request.headers ?? {}),
    };
    if (request.accountId) {
      const jar = this.jarFor(request.accountId);
      const cookieHeader = jar.headerFor(request.url);
      if (cookieHeader && !Object.keys(headers).some((h) => h.toLowerCase() === 'cookie')) {
        headers.cookie = cookieHeader;
      }
    }

    const maxRedirects = this.scope.maxRedirects;
    const follow = request.followRedirects ?? true;
    const redirects: string[] = [];
    let currentUrl = request.url;
    let currentMethod = method;
    let currentBody = request.body;

    const response = await this.rateLimiter.run(async () => {
      let url = currentUrl;
      for (let hop = 0; ; hop += 1) {
        const decision = this.scope.check(url, currentMethod);
        if (!decision.allowed) {
          throw new ScopeViolationError(url, decision);
        }
        let res: Response;
        try {
          res = await fetch(url, {
            method: currentMethod,
            headers,
            body: currentMethod === 'GET' || currentMethod === 'HEAD' ? undefined : currentBody,
            redirect: 'manual',
            signal: AbortSignal.timeout(this.timeoutMs),
          });
        } catch (error) {
          const message = error instanceof Error ? error.message : String(error);
          throw new HttpError(`request failed: ${message}`, url);
        }
        const location = res.headers.get('location');
        const hopSetCookies = getSetCookieHeaders(res.headers);
        if (request.accountId && hopSetCookies.length > 0) {
          this.jarFor(request.accountId).store(url, hopSetCookies);
        }
        if (follow && REDIRECT_STATUSES.has(res.status) && location && hop < maxRedirects) {
          const nextUrl = new URL(location, url).toString();
          const nextDecision = this.scope.check(nextUrl, currentMethod);
          this.audit.record({
            action: 'http.redirect',
            method: currentMethod,
            target: redactUrl(nextUrl),
            decision: nextDecision.allowed ? 'allowed' : 'denied',
            accountId: request.accountId,
            detail: nextDecision.reason,
          });
          if (!nextDecision.allowed) {
            await res.body?.cancel();
            throw new ScopeViolationError(nextUrl, nextDecision);
          }
          redirects.push(nextUrl);
          if (
            res.status === 303 ||
            ((res.status === 301 || res.status === 302) && currentMethod === 'POST')
          ) {
            currentMethod = 'GET';
            currentBody = undefined;
          }
          await res.body?.cancel();
          url = nextUrl;
          continue;
        }
        const setCookies = getSetCookieHeaders(res.headers);
        if (request.accountId && setCookies.length > 0) {
          this.jarFor(request.accountId).store(url, setCookies);
        }
        const capped = await readCapped(res, this.maxResponseBytes);
        return {
          status: res.status,
          headers: headersToObject(res.headers),
          body: capped.body,
          truncated: capped.truncated,
          bodyBytes: capped.bytes,
          finalUrl: url,
          setCookies,
        };
      }
    });

    const elapsedMs = Date.now() - start;
    this.audit.record({
      action: 'http.request',
      method,
      target: redactUrl(request.url),
      decision: 'allowed',
      accountId: request.accountId,
      detail: `status=${response.status} bytes=${response.bodyBytes} ms=${elapsedMs} redirects=${redirects.length}`,
    });

    return {
      requestId,
      method,
      url: request.url,
      finalUrl: response.finalUrl,
      status: response.status,
      headers: response.headers,
      body: response.body,
      bodyBytes: response.bodyBytes,
      truncated: response.truncated,
      elapsedMs,
      redirects,
      setCookies: response.setCookies,
    };
  }
}
