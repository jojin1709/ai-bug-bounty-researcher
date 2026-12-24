/**
 * Credential redaction.
 *
 * Every piece of evidence, every audit entry and every report passes through
 * this module. Redaction is intentionally lossy: it is always better to hide a
 * value that might be a secret than to leak one into a report or a git commit.
 */

export type RedactionKind =
  | 'header'
  | 'field'
  | 'query'
  | 'bearer'
  | 'basic'
  | 'jwt'
  | 'aws-key'
  | 'private-key'
  | 'high-entropy';

export function placeholder(kind: RedactionKind): string {
  return `[REDACTED:${kind}]`;
}

/** Header names whose values are always secret (case-insensitive). */
const SENSITIVE_HEADERS = new Set([
  'authorization',
  'proxy-authorization',
  'cookie',
  'set-cookie',
  'x-api-key',
  'api-key',
  'x-auth-token',
  'x-access-token',
  'x-session-token',
  'x-csrf-token',
  'x-xsrf-token',
]);

/** Field names whose values are always secret (case-insensitive). */
const SENSITIVE_FIELD =
  /^(password|passwd|pwd|secret|client[_-]?secret|token|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|auth|authorization|cookie|session|session[_-]?id|private[_-]?key|credentials?|otp|mfa[_-]?code)$/i;

interface ValuePattern {
  kind: RedactionKind;
  re: RegExp;
}

const VALUE_PATTERNS: ValuePattern[] = [
  {
    kind: 'private-key',
    re: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
  },
  { kind: 'jwt', re: /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\b/g },
  { kind: 'bearer', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{8,}/gi },
  { kind: 'basic', re: /\bBasic\s+[A-Za-z0-9+/=]{8,}/gi },
  { kind: 'aws-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  {
    // Long opaque tokens. UUIDs (lowercase + digits + dashes) and hex hashes
    // are deliberately not matched so evidence stays useful.
    kind: 'high-entropy',
    re: /\b(?=[A-Za-z0-9_-]{40,}\b)(?=[A-Za-z0-9_-]*[0-9])(?=[A-Za-z0-9_-]*[A-Z])(?=[A-Za-z0-9_-]*[a-z])[A-Za-z0-9_-]{40,}\b/g,
  },
];

/** Replace secret-looking values inside free text. */
export function redactText(text: string): string {
  let out = text;
  for (const { kind, re } of VALUE_PATTERNS) {
    out = out.replace(re, placeholder(kind));
  }
  return out;
}

export function isSensitiveHeader(name: string): boolean {
  return SENSITIVE_HEADERS.has(name.trim().toLowerCase());
}

export function isSensitiveField(name: string): boolean {
  return SENSITIVE_FIELD.test(name.trim());
}

/** Redact a single header value by header name. */
export function redactHeaderValue(name: string, value: string): string {
  if (isSensitiveHeader(name)) {
    return placeholder('header');
  }
  return redactText(value);
}

export function redactHeaders(headers: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    out[name] = redactHeaderValue(name, value);
  }
  return out;
}

/** Redact sensitive query parameters and embedded userinfo in a URL. */
export function redactUrl(raw: string): string {
  let url: URL;
  try {
    url = new URL(raw, 'http://invalid.local');
  } catch {
    return redactText(raw);
  }
  if (url.username || url.password) {
    url.username = '';
    url.password = '';
  }
  for (const key of [...url.searchParams.keys()]) {
    if (isSensitiveField(key)) {
      url.searchParams.set(key, placeholder('query'));
    }
  }
  return redactText(url.toString());
}

/** Recursively redact a parsed JSON value. */
export function redactJson(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map((item) => redactJson(item));
  }
  if (value !== null && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, item] of Object.entries(value as Record<string, unknown>)) {
      out[key] = isSensitiveField(key) ? placeholder('field') : redactJson(item);
    }
    return out;
  }
  if (typeof value === 'string') {
    return redactText(value);
  }
  return value;
}

/**
 * Redact a request or response body. JSON and form bodies are parsed and
 * redacted field by field; anything else falls back to pattern matching.
 */
export function redactBody(body: string | undefined): string | undefined {
  if (body === undefined || body.length === 0) {
    return body;
  }
  const trimmed = body.trim();
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return JSON.stringify(redactJson(parsed), null, 2);
    } catch {
      // Not valid JSON; fall through to text redaction.
    }
  }
  if (/^[^\s=&]+=[^\s&]*(&[^\s=&]+=[^\s&]*)*$/.test(trimmed)) {
    const params = new URLSearchParams(trimmed);
    for (const key of [...params.keys()]) {
      if (isSensitiveField(key)) {
        params.set(key, placeholder('field'));
      }
    }
    return redactText(params.toString());
  }
  return redactText(body);
}
