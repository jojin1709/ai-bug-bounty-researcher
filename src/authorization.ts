/**
 * Authorization comparison across the authorized test accounts.
 *
 * The engine never decides a vulnerability from a status code alone: it
 * compares the owner baseline with other accounts, looks for owner markers in
 * the body, and measures similarity so a shared error page is not mistaken for
 * a data leak.
 */

import { createHash } from 'node:crypto';
import type { ResourceRecord } from './models.ts';
import type { SafeHttpClient } from './http.ts';

export interface AccountContext {
  id: string;
  role: string;
  /** Values that prove data belongs to this account (username, email). */
  markers: string[];
}

export interface AccountAccess {
  accountId: string;
  role: string;
  status: number;
  bodyHash: string;
  bodyLength: number;
  sameAsOwner: boolean;
  similarity: number;
  ownerMarkerSeen?: string;
}

export type AccessVerdict = 'enforced' | 'possible-bola' | 'possible-bfla' | 'inconclusive';

export interface ResourceComparison {
  resource: ResourceRecord;
  ownerAccountId: string;
  ownerAccess: AccountAccess;
  otherAccess: AccountAccess[];
  verdict: AccessVerdict;
  notes: string[];
}

export function hashBody(body: string): string {
  return createHash('sha256').update(body).digest('hex');
}

function normalizeForSimilarity(text: string): string {
  return text
    .toLowerCase()
    .replace(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g, '<uuid>')
    .replace(/\d{4}-\d{2}-\d{2}t[\d:.]+z?/gi, '<timestamp>')
    .replace(/\b\d{4,}\b/g, '<number>');
}

function tokens(text: string): Set<string> {
  return new Set(
    normalizeForSimilarity(text)
      .split(/[^a-z0-9_@.]+/)
      .filter((token) => token.length > 2),
  );
}

/** Jaccard similarity over normalized body tokens (0..1). */
export function bodySimilarity(a: string, b: string): number {
  const ta = tokens(a);
  const tb = tokens(b);
  if (ta.size === 0 && tb.size === 0) return 1;
  let intersection = 0;
  for (const token of ta) {
    if (tb.has(token)) intersection += 1;
  }
  const union = ta.size + tb.size - intersection;
  return union === 0 ? 1 : intersection / union;
}

/** Find the first account marker present in a response body. */
export function findOwnerMarker(body: string, markers: string[]): string | undefined {
  const lower = body.toLowerCase();
  for (const marker of markers) {
    if (marker.length >= 3 && lower.includes(marker.toLowerCase())) {
      return marker;
    }
  }
  return undefined;
}

const ID_KEY = /(^|_)id$/i;

/**
 * Extract resource identifiers from a JSON response: values under id-like
 * keys, plus scalar items of id-like arrays.
 */
export function extractResourceIds(body: string): string[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return [];
  }
  const ids = new Set<string>();
  const walk = (value: unknown, key: string | undefined): void => {
    if (Array.isArray(value)) {
      for (const item of value) walk(item, key);
      return;
    }
    if (value !== null && typeof value === 'object') {
      for (const [childKey, child] of Object.entries(value as Record<string, unknown>)) {
        walk(child, childKey);
      }
      return;
    }
    if (key && ID_KEY.test(key) && (typeof value === 'string' || typeof value === 'number')) {
      const text = String(value);
      if (text.length > 0 && text.length <= 128) ids.add(text);
    }
  };
  walk(parsed, undefined);
  return [...ids];
}

function looksLikeErrorPage(body: string): boolean {
  const lower = body.toLowerCase();
  return (
    lower.includes('forbidden') ||
    lower.includes('unauthorized') ||
    lower.includes('access denied') ||
    lower.includes('permission denied') ||
    lower.includes('not allowed') ||
    lower.includes('insufficient')
  );
}

export function resourceDetailUrl(resource: ResourceRecord): string {
  if (resource.endpoint.endsWith(`/${resource.resourceId}`)) return resource.endpoint;
  return `${resource.endpoint.replace(/\/+$/, '')}/${encodeURIComponent(resource.resourceId)}`;
}

export interface CompareResourceOptions {
  client: SafeHttpClient;
  authHeadersFor: (accountId: string) => Record<string, string>;
  accounts: AccountContext[];
  resource: ResourceRecord;
  requestUrl?: string;
  method?: string;
}

/**
 * Fetch one resource as its owner, then as every other account, and classify
 * the result. Admin access is reported separately from same-role leakage.
 */
export async function compareResourceAccess(
  options: CompareResourceOptions,
): Promise<ResourceComparison> {
  const { client, authHeadersFor, accounts, resource } = options;
  const url = options.requestUrl ?? resourceDetailUrl(resource);
  const method = options.method ?? 'GET';
  const owner = accounts.find((account) => account.id === resource.accountId);
  if (!owner) throw new Error(`Owner account not found: ${resource.accountId}`);

  const fetchAs = async (account: AccountContext): Promise<{ status: number; body: string }> => {
    const response = await client.request({
      method,
      url,
      headers: authHeadersFor(account.id),
      accountId: account.id,
      reason: `Authorization comparison for resource ${resource.resourceId}`,
    });
    return { status: response.status, body: response.body };
  };

  const ownerResponse = await fetchAs(owner);
  const ownerHash = hashBody(ownerResponse.body);
  const ownerAccess: AccountAccess = {
    accountId: owner.id,
    role: owner.role,
    status: ownerResponse.status,
    bodyHash: ownerHash,
    bodyLength: ownerResponse.body.length,
    sameAsOwner: true,
    similarity: 1,
  };

  const otherAccess: AccountAccess[] = [];
  const notes: string[] = [];
  let verdict: AccessVerdict = 'enforced';

  for (const account of accounts) {
    if (account.id === owner.id) continue;
    const response = await fetchAs(account);
    const access: AccountAccess = {
      accountId: account.id,
      role: account.role,
      status: response.status,
      bodyHash: hashBody(response.body),
      bodyLength: response.body.length,
      sameAsOwner: hashBody(response.body) === ownerHash,
      similarity: bodySimilarity(ownerResponse.body, response.body),
    };
    const marker = findOwnerMarker(response.body, [
      ...owner.markers,
      ...(resource.marker ? [resource.marker] : []),
    ]);
    if (marker) access.ownerMarkerSeen = marker;
    otherAccess.push(access);

    const isAdmin = /admin|superuser|owner/i.test(account.role);
    const successful = response.status >= 200 && response.status < 300;
    const errorish = looksLikeErrorPage(response.body);

    if (ownerResponse.status < 200 || ownerResponse.status >= 300) {
      notes.push(`Owner request returned ${ownerResponse.status}; baseline is unreliable.`);
      verdict = 'inconclusive';
      continue;
    }
    if (successful && (marker !== undefined || access.sameAsOwner || access.similarity >= 0.85)) {
      if (isAdmin) {
        notes.push(
          `Admin account ${account.id} can read the resource (${response.status}). Confirm this is intended; it is not a BOLA by itself.`,
        );
      } else if (!errorish) {
        verdict = 'possible-bola';
        notes.push(
          `Account ${account.id} (${account.role}) received ${response.status} with ${marker ? `owner marker "${marker}"` : `similarity ${access.similarity.toFixed(2)}`}.`,
        );
      } else {
        notes.push(
          `Account ${account.id} received an error-looking page with status ${response.status}.`,
        );
        if (verdict === 'enforced') verdict = 'inconclusive';
      }
    } else if (response.status === 401 || response.status === 403 || response.status === 404) {
      notes.push(`Account ${account.id} correctly denied (${response.status}).`);
    } else if (successful) {
      notes.push(
        `Account ${account.id} received ${response.status} but no owner marker and low similarity (${access.similarity.toFixed(2)}); manual review needed.`,
      );
      if (verdict === 'enforced') verdict = 'inconclusive';
    } else {
      notes.push(`Account ${account.id} received ${response.status}; inconclusive.`);
      if (verdict === 'enforced') verdict = 'inconclusive';
    }
  }

  if (ownerResponse.status >= 200 && ownerResponse.status < 300) {
    const ownerMarker = findOwnerMarker(ownerResponse.body, owner.markers);
    if (ownerMarker) ownerAccess.ownerMarkerSeen = ownerMarker;
  }

  return { resource, ownerAccountId: owner.id, ownerAccess, otherAccess, verdict, notes };
}

export interface FunctionAccessComparison {
  url: string;
  method: string;
  privilegedAccountId?: string;
  privilegedStatus?: number;
  lowPrivileged: AccountAccess[];
  verdict: AccessVerdict;
  notes: string[];
}

export interface CompareFunctionOptions {
  client: SafeHttpClient;
  authHeadersFor: (accountId: string) => Record<string, string>;
  accounts: AccountContext[];
  url: string;
  method?: string;
}

/** Compare an administrative function against low-privileged accounts. */
export async function compareFunctionAccess(
  options: CompareFunctionOptions,
): Promise<FunctionAccessComparison> {
  const { client, authHeadersFor, accounts, url } = options;
  const method = options.method ?? 'GET';
  const privileged = accounts.find((account) => /admin|superuser/i.test(account.role));
  const result: FunctionAccessComparison = {
    url,
    method,
    lowPrivileged: [],
    verdict: 'inconclusive',
    notes: [],
  };
  if (!privileged) {
    result.notes.push(
      'No admin-role test account configured; cannot establish a privileged baseline.',
    );
    return result;
  }
  const baseline = await client.request({
    method,
    url,
    headers: authHeadersFor(privileged.id),
    accountId: privileged.id,
    reason: 'BFLA baseline with admin account',
  });
  result.privilegedAccountId = privileged.id;
  result.privilegedStatus = baseline.status;

  let sawPotential = false;
  for (const account of accounts) {
    if (account.id === privileged.id) continue;
    const response = await client.request({
      method,
      url,
      headers: authHeadersFor(account.id),
      accountId: account.id,
      reason: 'BFLA probe with low-privileged account',
    });
    const access: AccountAccess = {
      accountId: account.id,
      role: account.role,
      status: response.status,
      bodyHash: hashBody(response.body),
      bodyLength: response.body.length,
      sameAsOwner: hashBody(response.body) === hashBody(baseline.body),
      similarity: bodySimilarity(baseline.body, response.body),
    };
    result.lowPrivileged.push(access);
    const successful = response.status >= 200 && response.status < 300;
    if (
      successful &&
      !looksLikeErrorPage(response.body) &&
      access.similarity >= 0.7 &&
      baseline.status < 300
    ) {
      sawPotential = true;
      result.notes.push(
        `Low-privileged account ${account.id} reached the privileged function (${response.status}, similarity ${access.similarity.toFixed(2)}).`,
      );
    } else if (response.status === 401 || response.status === 403) {
      result.notes.push(`Account ${account.id} denied (${response.status}).`);
    } else {
      result.notes.push(
        `Account ${account.id}: status ${response.status}, similarity ${access.similarity.toFixed(2)}.`,
      );
    }
  }
  result.verdict = sawPotential
    ? 'possible-bfla'
    : result.notes.some((n) => n.includes('denied'))
      ? 'enforced'
      : 'inconclusive';
  return result;
}
