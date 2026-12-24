/**
 * Feature and endpoint inventory.
 *
 * This is the research memory of the project: every discovered feature and
 * API endpoint with its testing and validation status. JSON is the lossless
 * format; CSV is a human-friendly interchange view.
 */

import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import type {
  AuthRequirement,
  Endpoint,
  Feature,
  FeatureDiscoveryStatus,
  FeatureTestingStatus,
  HttpMethod,
  ParameterSpec,
  ValidationStatus,
} from './models.ts';
import { HTTP_METHODS, nowIso } from './models.ts';

export interface InventoryData {
  version: 1;
  features: Feature[];
  endpoints: Endpoint[];
  updatedAt: string;
}

export interface NewFeature {
  id?: string;
  name: string;
  description?: string;
  endpointId?: string;
  method?: HttpMethod;
  authRequired?: AuthRequirement;
  requiredRole?: string;
  relatedFeatures?: string[];
  tags?: string[];
  discoveryStatus?: FeatureDiscoveryStatus;
  testingStatus?: FeatureTestingStatus;
}

export interface NewEndpoint {
  method: HttpMethod | string;
  url?: string;
  normalizedPath?: string;
  host?: string;
  params?: ParameterSpec[];
  auth?: AuthRequirement;
  rolesSeen?: string[];
  source: Endpoint['source'];
  featureIds?: string[];
  inScope?: boolean;
  notes?: string;
}

export interface InventoryStats {
  features: number;
  endpoints: number;
  byTestingStatus: Record<string, number>;
  byValidationStatus: Record<string, number>;
  endpointsByMethod: Record<string, number>;
  inScopeEndpoints: number;
}

function asMethod(method: string): HttpMethod {
  const upper = method.toUpperCase() as HttpMethod;
  if (!HTTP_METHODS.includes(upper)) {
    throw new Error(`Unsupported HTTP method: ${method}`);
  }
  return upper;
}

function isIdSegment(segment: string): boolean {
  return (
    /^\d+$/.test(segment) ||
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(segment) ||
    /^[0-9a-f]{16,}$/i.test(segment)
  );
}

export interface NormalizedUrl {
  host: string;
  normalizedPath: string;
  params: ParameterSpec[];
}

/** Turn a concrete URL into a parameterised path template. */
export function normalizeEndpointUrl(rawUrl: string): NormalizedUrl {
  const url = new URL(rawUrl);
  const segments = url.pathname.split('/').filter((s) => s.length > 0);
  const params: ParameterSpec[] = [];
  const normalized = segments.map((segment) => {
    if (isIdSegment(segment)) {
      const name = 'id';
      let unique = name;
      let n = 2;
      while (params.some((p) => p.name === unique)) {
        unique = `${name}${n}`;
        n += 1;
      }
      params.push({ name: unique, location: 'path', required: true });
      return `{${unique}}`;
    }
    return segment;
  });
  for (const key of url.searchParams.keys()) {
    if (!params.some((p) => p.name === key)) {
      params.push({ name: key, location: 'query', required: false });
    }
  }
  return {
    host: url.host,
    normalizedPath: `/${normalized.join('/')}`,
    params,
  };
}

const FEATURE_CSV_COLUMNS = [
  'id',
  'name',
  'description',
  'endpoint',
  'method',
  'auth',
  'required_role',
  'related_features',
  'discovery_status',
  'testing_status',
  'potential_findings',
  'validation_status',
  'evidence_refs',
  'tags',
] as const;

function csvEscape(value: string): string {
  if (/[",\r\n]/.test(value)) {
    return `"${value.replaceAll('"', '""')}"`;
  }
  return value;
}

/** RFC 4180 CSV parser (quoted fields, embedded commas and newlines). */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = '';
  let inQuotes = false;
  for (let i = 0; i < text.length; i += 1) {
    const char = text[i];
    if (inQuotes) {
      if (char === '"') {
        if (text[i + 1] === '"') {
          field += '"';
          i += 1;
        } else {
          inQuotes = false;
        }
      } else {
        field += char;
      }
      continue;
    }
    if (char === '"') {
      inQuotes = true;
    } else if (char === ',') {
      row.push(field);
      field = '';
    } else if (char === '\n' || char === '\r') {
      if (char === '\r' && text[i + 1] === '\n') i += 1;
      row.push(field);
      field = '';
      if (row.some((cell) => cell.length > 0)) rows.push(row);
      row = [];
    } else {
      field += char;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    if (row.some((cell) => cell.length > 0)) rows.push(row);
  }
  return rows;
}

function splitList(value: string): string[] {
  return value
    .split(';')
    .map((item) => item.trim())
    .filter((item) => item.length > 0);
}

export class Inventory {
  data: InventoryData;

  constructor(data?: InventoryData) {
    this.data = data ?? { version: 1, features: [], endpoints: [], updatedAt: nowIso() };
  }

  static load(path: string): Inventory {
    if (!existsSync(path)) {
      return new Inventory();
    }
    return Inventory.fromJson(readFileSync(path, 'utf8'));
  }

  static fromJson(text: string): Inventory {
    const parsed = JSON.parse(text) as InventoryData;
    if (
      parsed.version !== 1 ||
      !Array.isArray(parsed.features) ||
      !Array.isArray(parsed.endpoints)
    ) {
      throw new Error('Unsupported inventory file');
    }
    return new Inventory(parsed);
  }

  save(path: string): void {
    this.data.updatedAt = nowIso();
    writeFileSync(path, this.toJson(), 'utf8');
  }

  toJson(): string {
    return `${JSON.stringify(this.data, null, 2)}\n`;
  }

  features(): Feature[] {
    return this.data.features;
  }

  endpoints(): Endpoint[] {
    return this.data.endpoints;
  }

  feature(id: string): Feature | undefined {
    return this.data.features.find((feature) => feature.id === id);
  }

  endpoint(id: string): Endpoint | undefined {
    return this.data.endpoints.find((endpoint) => endpoint.id === id);
  }

  endpointForFeature(feature: Feature): Endpoint | undefined {
    return feature.endpointId ? this.endpoint(feature.endpointId) : undefined;
  }

  private nextId(prefix: 'F' | 'E', existing: string[]): string {
    let max = 0;
    const re = new RegExp(`^${prefix}-(\\d+)$`);
    for (const id of existing) {
      const match = re.exec(id);
      if (match?.[1]) max = Math.max(max, Number(match[1]));
    }
    return `${prefix}-${String(max + 1).padStart(4, '0')}`;
  }

  addEndpoint(input: NewEndpoint): Endpoint {
    const method = asMethod(input.method);
    let host = input.host ?? '';
    let normalizedPath = input.normalizedPath ?? '';
    let params = input.params ?? [];
    let url: string | undefined;
    if (input.url) {
      url = input.url;
      const normalized = normalizeEndpointUrl(input.url);
      host = normalized.host;
      normalizedPath = normalizedPath || normalized.normalizedPath;
      params = params.length > 0 ? params : normalized.params;
    }
    if (normalizedPath.length === 0) {
      throw new Error('addEndpoint requires url or normalizedPath');
    }
    if (!normalizedPath.startsWith('/')) {
      normalizedPath = `/${normalizedPath}`;
    }
    const existing = this.data.endpoints.find(
      (endpoint) =>
        endpoint.method === method &&
        endpoint.host === host &&
        endpoint.normalizedPath === normalizedPath,
    );
    if (existing) {
      existing.featureIds = [...new Set([...existing.featureIds, ...(input.featureIds ?? [])])];
      existing.rolesSeen = [...new Set([...existing.rolesSeen, ...(input.rolesSeen ?? [])])];
      for (const param of params) {
        if (!existing.params.some((p) => p.name === param.name && p.location === param.location)) {
          existing.params.push(param);
        }
      }
      if (url && !existing.url) existing.url = url;
      return existing;
    }
    const endpoint: Endpoint = {
      id: this.nextId(
        'E',
        this.data.endpoints.map((e) => e.id),
      ),
      method,
      normalizedPath,
      host,
      params,
      auth: input.auth ?? 'unknown',
      rolesSeen: input.rolesSeen ?? [],
      source: input.source,
      featureIds: input.featureIds ?? [],
      inScope: input.inScope ?? true,
      notes: input.notes ?? '',
      discoveredAt: nowIso(),
    };
    if (url) endpoint.url = url;
    this.data.endpoints.push(endpoint);
    return endpoint;
  }

  addFeature(input: NewFeature): Feature {
    const key = `${input.name.trim().toLowerCase()}|${input.endpointId ?? ''}`;
    const existing = this.data.features.find(
      (feature) => `${feature.name.trim().toLowerCase()}|${feature.endpointId ?? ''}` === key,
    );
    if (existing) {
      if (input.endpointId) {
        const endpoint = this.endpoint(input.endpointId);
        if (endpoint && !endpoint.featureIds.includes(existing.id)) {
          endpoint.featureIds.push(existing.id);
        }
      }
      existing.relatedFeatures = [
        ...new Set([...existing.relatedFeatures, ...(input.relatedFeatures ?? [])]),
      ];
      existing.tags = [...new Set([...existing.tags, ...(input.tags ?? [])])];
      if (input.description && !existing.description) existing.description = input.description;
      if (input.requiredRole && !existing.requiredRole) existing.requiredRole = input.requiredRole;
      if (input.authRequired && !existing.authRequired) existing.authRequired = input.authRequired;
      existing.updatedAt = nowIso();
      return existing;
    }
    const now = nowIso();
    const feature: Feature = {
      id:
        input.id ??
        this.nextId(
          'F',
          this.data.features.map((f) => f.id),
        ),
      name: input.name,
      description: input.description ?? '',
      relatedFeatures: input.relatedFeatures ?? [],
      discoveryStatus: input.discoveryStatus ?? 'discovered',
      testingStatus: input.testingStatus ?? 'not_tested',
      potentialFindings: [],
      validationStatus: 'none',
      evidenceRefs: [],
      tags: input.tags ?? [],
      createdAt: now,
      updatedAt: now,
    };
    if (input.endpointId) feature.endpointId = input.endpointId;
    if (input.method) feature.method = input.method;
    if (input.authRequired) feature.authRequired = input.authRequired;
    if (input.requiredRole) feature.requiredRole = input.requiredRole;
    this.data.features.push(feature);
    if (input.endpointId) {
      const endpoint = this.endpoint(input.endpointId);
      if (endpoint && !endpoint.featureIds.includes(feature.id)) {
        endpoint.featureIds.push(feature.id);
      }
    }
    return feature;
  }

  linkFeatureEndpoint(featureId: string, endpointId: string): void {
    const feature = this.feature(featureId);
    const endpoint = this.endpoint(endpointId);
    if (!feature || !endpoint) {
      throw new Error(`Cannot link ${featureId} -> ${endpointId}: missing record`);
    }
    feature.endpointId = endpointId;
    feature.method = endpoint.method;
    feature.updatedAt = nowIso();
    if (!endpoint.featureIds.includes(featureId)) endpoint.featureIds.push(featureId);
  }

  updateFeature(
    id: string,
    patch: Partial<
      Pick<
        Feature,
        'testingStatus' | 'validationStatus' | 'description' | 'requiredRole' | 'discoveryStatus'
      >
    >,
  ): Feature {
    const feature = this.feature(id);
    if (!feature) throw new Error(`Unknown feature: ${id}`);
    Object.assign(feature, patch);
    feature.updatedAt = nowIso();
    return feature;
  }

  setTestingStatus(id: string, status: FeatureTestingStatus): Feature {
    return this.updateFeature(id, { testingStatus: status });
  }

  setValidationStatus(id: string, status: ValidationStatus): Feature {
    return this.updateFeature(id, { validationStatus: status });
  }

  addPotentialFinding(featureId: string, findingId: string): void {
    const feature = this.feature(featureId);
    if (!feature) throw new Error(`Unknown feature: ${featureId}`);
    if (!feature.potentialFindings.includes(findingId)) feature.potentialFindings.push(findingId);
    feature.updatedAt = nowIso();
  }

  addEvidenceRef(featureId: string, evidenceId: string): void {
    const feature = this.feature(featureId);
    if (!feature) throw new Error(`Unknown feature: ${featureId}`);
    if (!feature.evidenceRefs.includes(evidenceId)) feature.evidenceRefs.push(evidenceId);
    feature.updatedAt = nowIso();
  }

  stats(): InventoryStats {
    const byTestingStatus: Record<string, number> = {};
    const byValidationStatus: Record<string, number> = {};
    const endpointsByMethod: Record<string, number> = {};
    for (const feature of this.data.features) {
      byTestingStatus[feature.testingStatus] = (byTestingStatus[feature.testingStatus] ?? 0) + 1;
      byValidationStatus[feature.validationStatus] =
        (byValidationStatus[feature.validationStatus] ?? 0) + 1;
    }
    for (const endpoint of this.data.endpoints) {
      endpointsByMethod[endpoint.method] = (endpointsByMethod[endpoint.method] ?? 0) + 1;
    }
    return {
      features: this.data.features.length,
      endpoints: this.data.endpoints.length,
      byTestingStatus,
      byValidationStatus,
      endpointsByMethod,
      inScopeEndpoints: this.data.endpoints.filter((endpoint) => endpoint.inScope).length,
    };
  }

  toCsv(): string {
    const lines: string[] = [FEATURE_CSV_COLUMNS.join(',')];
    for (const feature of this.data.features) {
      const endpoint = this.endpointForFeature(feature);
      const row: Record<(typeof FEATURE_CSV_COLUMNS)[number], string> = {
        id: feature.id,
        name: feature.name,
        description: feature.description,
        endpoint: endpoint ? `${endpoint.method} ${endpoint.normalizedPath}` : '',
        method: feature.method ?? endpoint?.method ?? '',
        auth: feature.authRequired ?? endpoint?.auth ?? '',
        required_role: feature.requiredRole ?? '',
        related_features: feature.relatedFeatures.join(';'),
        discovery_status: feature.discoveryStatus,
        testing_status: feature.testingStatus,
        potential_findings: feature.potentialFindings.join(';'),
        validation_status: feature.validationStatus,
        evidence_refs: feature.evidenceRefs.join(';'),
        tags: feature.tags.join(';'),
      };
      lines.push(FEATURE_CSV_COLUMNS.map((column) => csvEscape(row[column])).join(','));
    }
    return `${lines.join('\n')}\n`;
  }

  /**
   * Merge features from CSV. Relative endpoints need a base URL to become
   * concrete endpoints; without one they are stored as unresolved.
   */
  importCsv(
    text: string,
    options: { baseUrl?: string } = {},
  ): { imported: number; updated: number } {
    const rows = parseCsv(text);
    const header = rows[0];
    if (!header) throw new Error('CSV is empty');
    const index = new Map(header.map((name, i) => [name.trim(), i]));
    for (const required of ['name']) {
      if (!index.has(required)) throw new Error(`CSV missing required column: ${required}`);
    }
    let imported = 0;
    let updated = 0;
    for (const row of rows.slice(1)) {
      const get = (column: string): string => {
        const i = index.get(column);
        return i === undefined ? '' : (row[i] ?? '');
      };
      const name = get('name');
      if (!name) continue;
      const method = get('method').trim();
      const endpointCell = get('endpoint').trim();
      let endpointId: string | undefined;
      const pathAndMaybeUrl = endpointCell.replace(/^[A-Z]+\s+/, '');
      if (pathAndMaybeUrl.length > 0) {
        if (pathAndMaybeUrl.startsWith('http')) {
          const endpoint = this.addEndpoint({
            method: method || 'GET',
            url: pathAndMaybeUrl,
            source: 'manual',
          });
          endpointId = endpoint.id;
        } else if (options.baseUrl) {
          const endpoint = this.addEndpoint({
            method: method || 'GET',
            url: new URL(pathAndMaybeUrl, options.baseUrl).toString(),
            source: 'manual',
          });
          endpointId = endpoint.id;
        } else {
          const endpoint = this.addEndpoint({
            method: method || 'GET',
            normalizedPath: pathAndMaybeUrl,
            host: 'unresolved',
            source: 'manual',
            inScope: false,
            notes: 'Imported from CSV without a base URL',
          });
          endpointId = endpoint.id;
        }
      }
      const id = get('id');
      const existing = id ? this.feature(id) : undefined;
      const auth = get('auth');
      const tags = splitList(get('tags'));
      if (existing) {
        existing.description = get('description') || existing.description;
        existing.requiredRole = get('required_role') || existing.requiredRole;
        existing.relatedFeatures = [
          ...new Set([...existing.relatedFeatures, ...splitList(get('related_features'))]),
        ];
        existing.tags = [...new Set([...existing.tags, ...tags])];
        const testingStatus = get('testing_status') as FeatureTestingStatus;
        if (testingStatus) existing.testingStatus = testingStatus;
        const validationStatus = get('validation_status') as ValidationStatus;
        if (validationStatus) existing.validationStatus = validationStatus;
        existing.updatedAt = nowIso();
        updated += 1;
      } else {
        const feature = this.addFeature({
          ...(id ? { id } : {}),
          name,
          description: get('description'),
          ...(endpointId ? { endpointId } : {}),
          ...(HTTP_METHODS.includes(method.toUpperCase() as HttpMethod)
            ? { method: method.toUpperCase() as HttpMethod }
            : {}),
          ...(auth ? { authRequired: auth as AuthRequirement } : {}),
          ...(get('required_role') ? { requiredRole: get('required_role') } : {}),
          relatedFeatures: splitList(get('related_features')),
          tags,
        });
        const testingStatus = get('testing_status') as FeatureTestingStatus;
        if (testingStatus) feature.testingStatus = testingStatus;
        const validationStatus = get('validation_status') as ValidationStatus;
        if (validationStatus) feature.validationStatus = validationStatus;
        for (const finding of splitList(get('potential_findings'))) {
          this.addPotentialFinding(feature.id, finding);
        }
        for (const evidence of splitList(get('evidence_refs'))) {
          this.addEvidenceRef(feature.id, evidence);
        }
        imported += 1;
      }
    }
    return { imported, updated };
  }
}
