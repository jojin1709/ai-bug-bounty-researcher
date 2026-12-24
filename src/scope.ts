/**
 * Scope enforcement and polite rate limiting.
 *
 * The scope guard is the single choke point every outgoing request passes
 * through. Exclusions always win over inclusions, non-HTTP(S) schemes and
 * URLs containing credentials are rejected, and cloud metadata endpoints are
 * denied even if a researcher accidentally adds them to scope.
 */

import type { HttpMethod } from './models.ts';

export interface RateLimitConfig {
  requestsPerSecond: number;
  maxConcurrent?: number;
  minDelayMs?: number;
}

export interface ScopeConfig {
  include: string[];
  exclude?: string[];
  allowedMethods?: HttpMethod[];
  rateLimit?: RateLimitConfig;
  maxRedirects?: number;
  /** Extra hosts that must never be contacted, on top of the built-in deny list. */
  alwaysDenyHosts?: string[];
}

export interface ScopeDecision {
  allowed: boolean;
  reason: string;
  matchedRule?: string;
}

export class ScopeViolationError extends Error {
  readonly decision: ScopeDecision;

  constructor(url: string, decision: ScopeDecision) {
    super(`Out of scope: ${url} (${decision.reason})`);
    this.name = 'ScopeViolationError';
    this.decision = decision;
  }
}

/**
 * Hosts that are never contacted, even when in scope. These serve cloud
 * instance credentials and are a classic SSRF pivot; a bug bounty researcher
 * has no legitimate reason to touch them.
 */
const BUILT_IN_DENY_HOSTS = new Set([
  '169.254.169.254',
  'metadata.google.internal',
  'metadata.azure.internal',
  'fd00:ec2::254',
]);

interface ParsedRule {
  raw: string;
  host: string;
  wildcard: boolean;
  port?: string;
  pathPrefix: string;
}

function parseRule(raw: string): ParsedRule | null {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return null;
  }
  let url: URL;
  try {
    url = new URL(trimmed.includes('://') ? trimmed : `http://${trimmed}`);
  } catch {
    return null;
  }
  const host = url.hostname.toLowerCase();
  const wildcard = host.startsWith('*.');
  const baseHost = wildcard ? host.slice(2) : host;
  if (baseHost.length === 0) {
    return null;
  }
  const explicitPort = /:\d+$/.test(url.host) ? url.port : undefined;
  const pathPrefix = url.pathname === '/' ? '' : url.pathname.replace(/\/+$/, '');
  return { raw: trimmed, host: baseHost, wildcard, port: explicitPort, pathPrefix };
}

function hostMatches(rule: ParsedRule, hostname: string): boolean {
  const host = hostname.toLowerCase();
  if (rule.wildcard) {
    return host.endsWith(`.${rule.host}`) && host !== rule.host;
  }
  return host === rule.host;
}

function pathMatches(prefix: string, pathname: string): boolean {
  if (prefix.length === 0) {
    return true;
  }
  const p = prefix.replace(/\/+$/, '');
  const path = pathname.replace(/\/+$/, '') || '/';
  return path === p || path.startsWith(`${p}/`);
}

function ruleMatches(rule: ParsedRule, url: URL): boolean {
  if (!hostMatches(rule, url.hostname)) {
    return false;
  }
  if (rule.port !== undefined && url.port !== rule.port) {
    return false;
  }
  return pathMatches(rule.pathPrefix, url.pathname);
}

export class ScopeGuard {
  readonly include: ParsedRule[];
  readonly exclude: ParsedRule[];
  readonly allowedMethods?: HttpMethod[];
  readonly maxRedirects: number;
  private readonly denyHosts: Set<string>;

  constructor(config: ScopeConfig) {
    this.include = config.include.map(parseRule).filter((r): r is ParsedRule => r !== null);
    this.exclude = (config.exclude ?? []).map(parseRule).filter((r): r is ParsedRule => r !== null);
    this.allowedMethods = config.allowedMethods;
    this.maxRedirects = config.maxRedirects ?? 3;
    this.denyHosts = new Set([...BUILT_IN_DENY_HOSTS, ...(config.alwaysDenyHosts ?? [])]);
    if (this.include.length === 0) {
      throw new Error('Scope must include at least one valid entry');
    }
  }

  check(rawUrl: string, method?: string): ScopeDecision {
    let url: URL;
    try {
      url = new URL(rawUrl);
    } catch {
      return { allowed: false, reason: 'malformed URL' };
    }
    if (url.protocol !== 'http:' && url.protocol !== 'https:') {
      return { allowed: false, reason: `unsupported scheme ${url.protocol}` };
    }
    if (url.username !== '' || url.password !== '') {
      return { allowed: false, reason: 'credentials embedded in URL are not allowed' };
    }
    if (this.denyHosts.has(url.hostname.toLowerCase())) {
      return {
        allowed: false,
        reason: 'host is on the hard deny list (cloud metadata / internal)',
      };
    }
    for (const rule of this.exclude) {
      if (ruleMatches(rule, url)) {
        return { allowed: false, reason: `excluded by rule ${rule.raw}`, matchedRule: rule.raw };
      }
    }
    const matched = this.include.find((rule) => ruleMatches(rule, url));
    if (!matched) {
      return { allowed: false, reason: 'host or path not present in the authorized scope' };
    }
    if (method !== undefined) {
      const upper = method.toUpperCase() as HttpMethod;
      if (this.allowedMethods && !this.allowedMethods.includes(upper)) {
        return {
          allowed: false,
          reason: `method ${upper} is not in the allowed methods`,
          matchedRule: matched.raw,
        };
      }
    }
    return { allowed: true, reason: 'in scope', matchedRule: matched.raw };
  }

  isAllowed(rawUrl: string, method?: string): boolean {
    return this.check(rawUrl, method).allowed;
  }

  assertAllowed(rawUrl: string, method?: string): URL {
    const decision = this.check(rawUrl, method);
    if (!decision.allowed) {
      throw new ScopeViolationError(rawUrl, decision);
    }
    return new URL(rawUrl);
  }
}

/**
 * Token-bucket rate limiter with a concurrency cap. Acquire returns a release
 * callback that must be invoked when the request finishes.
 */
export class RateLimiter {
  private readonly rps: number;
  private readonly maxConcurrent: number;
  private readonly minDelayMs: number;
  private tokens: number;
  private lastRefill: number;
  private active = 0;
  private queue: Array<() => void> = [];

  constructor(config: RateLimitConfig) {
    if (config.requestsPerSecond <= 0) {
      throw new Error('requestsPerSecond must be positive');
    }
    this.rps = config.requestsPerSecond;
    this.maxConcurrent = config.maxConcurrent ?? 1;
    this.minDelayMs = config.minDelayMs ?? 0;
    this.tokens = this.rps;
    this.lastRefill = Date.now();
  }

  private refill(): void {
    const now = Date.now();
    const elapsed = (now - this.lastRefill) / 1000;
    this.tokens = Math.min(this.rps, this.tokens + elapsed * this.rps);
    this.lastRefill = now;
  }

  private async waitForSlot(): Promise<void> {
    while (true) {
      this.refill();
      if (this.active < this.maxConcurrent && this.tokens >= 1) {
        this.tokens -= 1;
        this.active += 1;
        return;
      }
      const needToken = this.tokens < 1 ? (1 - this.tokens) / this.rps : 0;
      const waitMs = Math.max(
        needToken * 1000,
        this.minDelayMs,
        this.active >= this.maxConcurrent ? 25 : 0,
      );
      await new Promise<void>((resolve) => setTimeout(resolve, waitMs));
    }
  }

  async acquire(): Promise<() => void> {
    if (this.active >= this.maxConcurrent) {
      await new Promise<void>((resolve) => this.queue.push(resolve));
    }
    await this.waitForSlot();
    if (this.minDelayMs > 0) {
      await new Promise<void>((resolve) => setTimeout(resolve, this.minDelayMs));
    }
    let released = false;
    return () => {
      if (released) {
        return;
      }
      released = true;
      this.active = Math.max(0, this.active - 1);
      const next = this.queue.shift();
      if (next) {
        next();
      }
    };
  }

  async run<T>(fn: () => Promise<T>): Promise<T> {
    const release = await this.acquire();
    try {
      return await fn();
    } finally {
      release();
    }
  }
}
