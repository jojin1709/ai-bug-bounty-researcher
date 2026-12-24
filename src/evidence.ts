/**
 * Evidence management.
 *
 * Evidence is redacted before it is written, hashed for tamper detection and
 * stored one JSON file per record. The original unredacted traffic is never
 * persisted by this module.
 */

import { createHash } from 'node:crypto';
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import type { EvidenceRecord, HttpRequestRecord, HttpResponseRecord } from './models.ts';
import { makeId, nowIso } from './models.ts';
import { redactBody, redactHeaders, redactUrl } from './redact.ts';

export interface EvidenceInput {
  request: HttpRequestRecord;
  response: HttpResponseRecord;
  notes?: string;
  findingId?: string;
  scenarioId?: string;
  testId?: string;
}

export interface EvidenceSummary {
  id: string;
  findingId?: string;
  scenarioId?: string;
  testId?: string;
  createdAt: string;
  notes: string;
  sha256: string;
}

function stableStringify(value: unknown): string {
  if (Array.isArray(value)) {
    return `[${value.map((item) => stableStringify(item)).join(',')}]`;
  }
  if (value !== null && typeof value === 'object') {
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record).sort();
    return `{${keys
      .map((key) => `${JSON.stringify(key)}:${stableStringify(record[key])}`)
      .join(',')}}`;
  }
  if (value === undefined) return 'null';
  return JSON.stringify(value);
}

export function hashEvidence(record: Pick<EvidenceRecord, 'request' | 'response'>): string {
  return createHash('sha256')
    .update(stableStringify({ request: record.request, response: record.response }))
    .digest('hex');
}

/** Redact a request/response pair for storage or display. */
export function sanitizeExchange(input: {
  request: HttpRequestRecord;
  response: HttpResponseRecord;
}): { request: HttpRequestRecord; response: HttpResponseRecord } {
  const request: HttpRequestRecord = {
    method: input.request.method,
    url: redactUrl(input.request.url),
    headers: redactHeaders(input.request.headers),
  };
  const requestBody = redactBody(input.request.body);
  if (requestBody !== undefined) request.body = requestBody;
  const response: HttpResponseRecord = {
    status: input.response.status,
    headers: redactHeaders(input.response.headers),
    body: redactBody(input.response.body) ?? '',
  };
  return { request, response };
}

export class EvidenceStore {
  private readonly dir: string;

  constructor(dir: string) {
    this.dir = dir;
  }

  private get indexPath(): string {
    return join(this.dir, 'index.json');
  }

  private recordPath(id: string): string {
    return join(this.dir, `${id}.json`);
  }

  private loadIndex(): EvidenceSummary[] {
    if (!existsSync(this.indexPath)) return [];
    return JSON.parse(readFileSync(this.indexPath, 'utf8')) as EvidenceSummary[];
  }

  private saveIndex(index: EvidenceSummary[]): void {
    mkdirSync(this.dir, { recursive: true });
    writeFileSync(this.indexPath, `${JSON.stringify(index, null, 2)}\n`, 'utf8');
  }

  save(input: EvidenceInput): EvidenceRecord {
    const sanitized = sanitizeExchange({ request: input.request, response: input.response });
    const record: EvidenceRecord = {
      id: makeId('EV'),
      ...(input.findingId ? { findingId: input.findingId } : {}),
      ...(input.scenarioId ? { scenarioId: input.scenarioId } : {}),
      ...(input.testId ? { testId: input.testId } : {}),
      createdAt: nowIso(),
      notes: input.notes ?? '',
      request: sanitized.request,
      response: sanitized.response,
      sha256: hashEvidence(sanitized),
    };
    mkdirSync(this.dir, { recursive: true });
    const path = this.recordPath(record.id);
    writeFileSync(path, `${JSON.stringify(record, null, 2)}\n`, 'utf8');
    if (process.platform !== 'win32') {
      try {
        chmodSync(path, 0o600);
      } catch {
        // best effort
      }
    }
    const summary: EvidenceSummary = {
      id: record.id,
      ...(record.findingId ? { findingId: record.findingId } : {}),
      ...(record.scenarioId ? { scenarioId: record.scenarioId } : {}),
      ...(record.testId ? { testId: record.testId } : {}),
      createdAt: record.createdAt,
      notes: record.notes,
      sha256: record.sha256,
    };
    this.saveIndex([...this.loadIndex(), summary]);
    return record;
  }

  list(): EvidenceSummary[] {
    return this.loadIndex();
  }

  load(id: string): EvidenceRecord {
    const path = this.recordPath(id);
    if (!existsSync(path)) {
      throw new Error(`Unknown evidence record: ${id}`);
    }
    return JSON.parse(readFileSync(path, 'utf8')) as EvidenceRecord;
  }

  /** Recompute the hash and compare it with the stored one. */
  verify(id: string): boolean {
    const record = this.load(id);
    return hashEvidence(record) === record.sha256;
  }

  forFinding(findingId: string): EvidenceRecord[] {
    return this.loadIndex()
      .filter((summary) => summary.findingId === findingId)
      .map((summary) => this.load(summary.id));
  }
}
