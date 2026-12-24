/**
 * Application surface discovery.
 *
 * All parsers are heuristic and dependency-free: HTML is scanned with
 * targeted regular expressions, OpenAPI is handled in api-discovery.ts, and
 * traffic captured by Burp/mitmproxy is imported through HAR. Nothing is
 * hardcoded: every endpoint comes from the target's own content.
 */

import type { AuthRequirement, Endpoint, HttpMethod, ParameterSpec } from './models.ts';
import { HTTP_METHODS } from './models.ts';
import type { SafeHttpClient } from './http.ts';
import type { Inventory } from './inventory.ts';

export interface DiscoveredEndpoint {
  method: HttpMethod;
  url?: string;
  normalizedPath?: string;
  host?: string;
  source: Endpoint['source'];
  params?: ParameterSpec[];
  auth?: AuthRequirement;
  featureName?: string;
  description?: string;
}

export interface DiscoveredForm {
  action: string;
  method: HttpMethod;
  inputs: Array<{ name: string; type: string }>;
}

export interface HtmlDiscovery {
  links: string[];
  forms: DiscoveredForm[];
  scripts: string[];
  inlineEndpoints: string[];
}

const STATIC_EXT = /\.(?:css|js|mjs|map|png|jpe?g|gif|svg|ico|woff2?|ttf|eot|webp|mp4|webm|pdf)$/i;

export function resolveUrl(candidate: string, baseUrl: string): string | null {
  const trimmed = candidate.trim();
  if (trimmed.length === 0) return null;
  if (/^(?:javascript|mailto|tel|data):/i.test(trimmed)) return null;
  if (trimmed.startsWith('#')) return null;
  try {
    return new URL(trimmed, baseUrl).toString();
  } catch {
    return null;
  }
}

function decodeEntities(value: string): string {
  return value
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'");
}

export function discoverFromHtml(html: string, baseUrl: string): HtmlDiscovery {
  const links = new Set<string>();
  const forms: DiscoveredForm[] = [];
  const scripts = new Set<string>();
  const inlineEndpoints = new Set<string>();

  for (const match of html.matchAll(/<a\b[^>]*?href\s*=\s*["']([^"']+)["'][^>]*>/gi)) {
    const raw = match[1];
    if (!raw) continue;
    const url = resolveUrl(decodeEntities(raw), baseUrl);
    if (url) links.add(url);
  }

  for (const match of html.matchAll(/<form\b([^>]*)>([\s\S]*?)<\/form>/gi)) {
    const attrs = match[1] ?? '';
    const body = match[2] ?? '';
    const actionMatch = /\baction\s*=\s*["']([^"']*)["']/i.exec(attrs);
    const methodMatch = /\bmethod\s*=\s*["']([^"']*)["']/i.exec(attrs);
    const action = resolveUrl(decodeEntities(actionMatch?.[1] ?? ''), baseUrl) ?? baseUrl;
    const methodRaw = (methodMatch?.[1] ?? 'GET').toUpperCase();
    const method = HTTP_METHODS.includes(methodRaw as HttpMethod)
      ? (methodRaw as HttpMethod)
      : 'GET';
    const inputs: DiscoveredForm['inputs'] = [];
    for (const input of body.matchAll(/<input\b[^>]*>/gi)) {
      const tag = input[0];
      const name = /\bname\s*=\s*["']([^"']+)["']/i.exec(tag)?.[1];
      const type = /\btype\s*=\s*["']([^"']+)["']/i.exec(tag)?.[1] ?? 'text';
      if (name) inputs.push({ name: decodeEntities(name), type: type.toLowerCase() });
    }
    forms.push({ action, method, inputs });
  }

  for (const match of html.matchAll(/<script\b[^>]*?src\s*=\s*["']([^"']+)["'][^>]*>/gi)) {
    const raw = match[1];
    if (!raw) continue;
    const url = resolveUrl(decodeEntities(raw), baseUrl);
    if (url) scripts.add(url);
  }

  for (const match of html.matchAll(/<script\b[^>]*>([\s\S]*?)<\/script>/gi)) {
    const code = match[1] ?? '';
    for (const endpoint of discoverFromJs(code, baseUrl)) inlineEndpoints.add(endpoint);
  }

  return {
    links: [...links],
    forms,
    scripts: [...scripts],
    inlineEndpoints: [...inlineEndpoints],
  };
}

/** Extract endpoint-like string literals from JavaScript. */
export function discoverFromJs(js: string, baseUrl: string): string[] {
  const found = new Set<string>();
  const origin = new URL(baseUrl).origin;
  const patterns = [
    /["'`]((?:https?:\/\/)[^"'`\s<>]+)["'`]/g,
    /["'`](\/(?:api|v\d+|graphql|rest|admin|internal|oauth|webhook)[^"'`\s<>]*)["'`]/g,
    /["'`](\/[a-zA-Z0-9._~-]+(?:\/[a-zA-Z0-9._~{}-]+)+)["'`]/g,
  ];
  for (const pattern of patterns) {
    for (const match of js.matchAll(pattern)) {
      const raw = match[1];
      if (!raw || STATIC_EXT.test(raw)) continue;
      if (raw.startsWith('http')) {
        if (raw.startsWith(origin)) found.add(raw);
        continue;
      }
      const resolved = resolveUrl(raw, baseUrl);
      if (resolved) found.add(resolved);
    }
  }
  return [...found];
}

export function discoverFromRobots(txt: string, origin: string): string[] {
  const found = new Set<string>();
  for (const line of txt.split(/\r?\n/)) {
    const match = /^\s*(?:Allow|Disallow|Sitemap)\s*:\s*(\S+)/i.exec(line);
    const raw = match?.[1];
    if (!raw || raw === '/' || raw.includes('*')) continue;
    if (raw.startsWith('http')) {
      found.add(raw);
    } else {
      const resolved = resolveUrl(raw, origin);
      if (resolved) found.add(resolved);
    }
  }
  return [...found];
}

export function discoverFromSitemap(xml: string): string[] {
  const found = new Set<string>();
  for (const match of xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)) {
    const raw = match[1];
    if (raw) found.add(raw);
  }
  return [...found];
}

export interface HarEntrySummary {
  method: HttpMethod;
  url: string;
  status: number;
  queryParams: string[];
  requestHeaderNames: string[];
  mimeType?: string;
}

/** Extract request summaries from a HAR file (e.g. exported by Burp or mitmproxy). */
export function discoverFromHar(har: unknown): HarEntrySummary[] {
  const entries =
    typeof har === 'object' &&
    har !== null &&
    Array.isArray((har as { log?: { entries?: unknown } }).log?.entries)
      ? (har as { log: { entries: unknown[] } }).log.entries
      : Array.isArray(har)
        ? har
        : [];
  const out: HarEntrySummary[] = [];
  for (const entry of entries) {
    if (typeof entry !== 'object' || entry === null) continue;
    const request = (entry as { request?: Record<string, unknown> }).request;
    const response = (entry as { response?: Record<string, unknown> }).response;
    if (!request || typeof request.url !== 'string' || typeof request.method !== 'string') continue;
    const method = request.method.toUpperCase() as HttpMethod;
    if (!HTTP_METHODS.includes(method)) continue;
    const queryParams = Array.isArray(request.queryString)
      ? (request.queryString as Array<{ name?: unknown }>)
          .map((q) => (typeof q.name === 'string' ? q.name : ''))
          .filter((name) => name.length > 0)
      : [];
    const headers = Array.isArray(request.headers)
      ? (request.headers as Array<{ name?: unknown }>)
      : [];
    const summary: HarEntrySummary = {
      method,
      url: request.url,
      status: typeof response?.status === 'number' ? response.status : 0,
      queryParams,
      requestHeaderNames: headers
        .map((h) => (typeof h.name === 'string' ? h.name : ''))
        .filter((name) => name.length > 0),
    };
    if (typeof response?.content === 'object' && response.content !== null) {
      const mime = (response.content as { mimeType?: unknown }).mimeType;
      if (typeof mime === 'string') summary.mimeType = mime;
    }
    out.push(summary);
  }
  return out;
}

export interface CrawlOptions {
  maxDepth?: number;
  maxPages?: number;
  includeForms?: boolean;
}

export interface CrawlResult {
  pagesVisited: string[];
  endpoints: DiscoveredEndpoint[];
  forms: DiscoveredForm[];
  errors: Array<{ url: string; message: string }>;
}

/**
 * Breadth-first crawl limited to the client's authorized scope. Every page
 * goes through the SafeHttpClient, so scope, rate limiting and auditing apply.
 */
export async function crawl(
  client: SafeHttpClient,
  startUrl: string,
  options: CrawlOptions = {},
): Promise<CrawlResult> {
  const maxDepth = options.maxDepth ?? 2;
  const maxPages = options.maxPages ?? 25;
  const includeForms = options.includeForms ?? true;
  const visited = new Set<string>();
  const pagesVisited: string[] = [];
  const endpoints: DiscoveredEndpoint[] = [];
  const forms: DiscoveredForm[] = [];
  const errors: CrawlResult['errors'] = [];
  const queue: Array<{ url: string; depth: number }> = [{ url: startUrl, depth: 0 }];

  while (queue.length > 0 && pagesVisited.length < maxPages) {
    const next = queue.shift();
    if (!next) break;
    const { url, depth } = next;
    if (visited.has(url)) continue;
    visited.add(url);
    if (!client.scope.isAllowed(url, 'GET')) continue;
    let response;
    try {
      response = await client.request({ method: 'GET', url });
    } catch (error) {
      errors.push({ url, message: error instanceof Error ? error.message : String(error) });
      continue;
    }
    pagesVisited.push(url);
    const contentType = response.headers['content-type'] ?? '';
    if (!contentType.includes('html')) continue;
    const html = discoverFromHtml(response.body, response.finalUrl);
    for (const link of html.links) {
      if (client.scope.isAllowed(link, 'GET')) {
        endpoints.push({ method: 'GET', url: link, source: 'crawl' });
        if (depth + 1 <= maxDepth) queue.push({ url: link, depth: depth + 1 });
      }
    }
    for (const endpoint of html.inlineEndpoints) {
      if (client.scope.isAllowed(endpoint, 'GET')) {
        endpoints.push({ method: 'GET', url: endpoint, source: 'js' });
      }
    }
    if (includeForms) forms.push(...html.forms);
  }
  return { pagesVisited, endpoints, forms, errors };
}

/** Merge discovery output into an inventory, creating a feature per form. */
export function importDiscovered(
  inventory: Inventory,
  endpoints: DiscoveredEndpoint[],
  forms: DiscoveredForm[] = [],
): { endpointsAdded: number; featuresAdded: number } {
  let endpointsAdded = 0;
  let featuresAdded = 0;
  const beforeEndpoints = inventory.endpoints().length;
  const beforeFeatures = inventory.features().length;
  for (const discovered of endpoints) {
    inventory.addEndpoint({
      method: discovered.method,
      ...(discovered.url ? { url: discovered.url } : {}),
      ...(discovered.normalizedPath ? { normalizedPath: discovered.normalizedPath } : {}),
      ...(discovered.host ? { host: discovered.host } : {}),
      ...(discovered.params ? { params: discovered.params } : {}),
      source: discovered.source,
    });
  }
  endpointsAdded = inventory.endpoints().length - beforeEndpoints;
  for (const form of forms) {
    const endpoint = inventory.addEndpoint({
      method: form.method,
      url: form.action,
      source: 'browser',
    });
    const hasPassword = form.inputs.some((input) => input.type === 'password');
    inventory.addFeature({
      name: hasPassword
        ? `Login form: ${new URL(form.action).pathname}`
        : `Form: ${new URL(form.action).pathname}`,
      description: `Form with fields: ${form.inputs.map((input) => `${input.name} (${input.type})`).join(', ')}`,
      endpointId: endpoint.id,
      method: form.method,
      authRequired: hasPassword ? 'none' : 'unknown',
      tags: ['form', ...(hasPassword ? ['authentication'] : [])],
    });
  }
  featuresAdded = inventory.features().length - beforeFeatures;
  return { endpointsAdded, featuresAdded };
}
