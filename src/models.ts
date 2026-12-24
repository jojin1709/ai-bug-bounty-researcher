/**
 * Shared data model for the bug bounty research engine.
 *
 * Every record here is designed to be JSON-serialisable so a research
 * workspace can be stored as plain files, reviewed in a pull request, or
 * imported into a database without a migration.
 */

export type HttpMethod = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'HEAD' | 'OPTIONS';

export const HTTP_METHODS: readonly HttpMethod[] = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
];

export type AuthRequirement = 'none' | 'session' | 'token' | 'basic' | 'oauth' | 'unknown';

export type FeatureDiscoveryStatus = 'discovered' | 'mapped' | 'archived';

export type FeatureTestingStatus = 'not_tested' | 'planned' | 'in_progress' | 'tested' | 'blocked';

export type ValidationStatus =
  'none' | 'hypothesis' | 'validating' | 'confirmed' | 'false_positive';

export type Severity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export type FindingStatus = 'hypothesis' | 'validating' | 'confirmed' | 'false_positive';

export interface ParameterSpec {
  name: string;
  location: 'path' | 'query' | 'header' | 'cookie' | 'body';
  required?: boolean;
  schema?: string;
}

export interface Feature {
  id: string;
  name: string;
  description: string;
  endpointId?: string;
  method?: HttpMethod;
  authRequired?: AuthRequirement;
  requiredRole?: string;
  relatedFeatures: string[];
  discoveryStatus: FeatureDiscoveryStatus;
  testingStatus: FeatureTestingStatus;
  potentialFindings: string[];
  validationStatus: ValidationStatus;
  evidenceRefs: string[];
  tags: string[];
  createdAt: string;
  updatedAt: string;
}

export interface Endpoint {
  id: string;
  method: HttpMethod;
  /** A concrete example URL, when one was observed. */
  url?: string;
  /** Template path with parameters, e.g. /api/invoices/{id} */
  normalizedPath: string;
  host: string;
  params: ParameterSpec[];
  auth: AuthRequirement;
  rolesSeen: string[];
  source: 'browser' | 'crawl' | 'openapi' | 'har' | 'robots' | 'sitemap' | 'js' | 'manual';
  featureIds: string[];
  inScope: boolean;
  notes: string;
  discoveredAt: string;
}

export interface SecretRefs {
  /** Environment variable holding the password. Never the password itself. */
  passwordEnv?: string;
  /** Environment variable holding a bearer token or API key. */
  tokenEnv?: string;
  /** Environment variable holding a raw Cookie header value. */
  cookieEnv?: string;
}

export interface AccountProfile {
  id: string;
  label: string;
  role: string;
  username?: string;
  secrets: SecretRefs;
  notes?: string;
}

export interface HttpRequestRecord {
  method: string;
  url: string;
  headers: Record<string, string>;
  body?: string;
}

export interface HttpResponseRecord {
  status: number;
  headers: Record<string, string>;
  body: string;
}

export interface EvidenceRecord {
  id: string;
  findingId?: string;
  scenarioId?: string;
  testId?: string;
  createdAt: string;
  notes: string;
  request: HttpRequestRecord;
  response: HttpResponseRecord;
  /** SHA-256 over the canonical redacted evidence, for tamper detection. */
  sha256: string;
}

export interface ValidationRecord {
  validatedAt: string;
  attempts: number;
  reproducible: boolean;
  confidence: number;
  status: FindingStatus;
  observations: string[];
}

export interface Finding {
  id: string;
  title: string;
  category: string;
  cwe?: string;
  severity: Severity;
  severityJustification: string;
  status: FindingStatus;
  confidence: number;
  endpoint: string;
  featureId?: string;
  preconditions: string[];
  reproduction: string[];
  evidenceIds: string[];
  impact: string;
  remediation: string;
  references: string[];
  createdAt: string;
  updatedAt: string;
  validation?: ValidationRecord;
}

export type ScenarioKind =
  | 'idor-bola'
  | 'bfla'
  | 'privilege-escalation'
  | 'auth-bypass'
  | 'session-security'
  | 'business-logic'
  | 'race-condition'
  | 'input-validation'
  | 'file-upload'
  | 'oauth'
  | 'webhook'
  | 'info-disclosure'
  | 'method-tampering'
  | 'open-redirect';

export type ScenarioStatus = 'new' | 'planned' | 'running' | 'done' | 'skipped';

export interface Scenario {
  id: string;
  kind: ScenarioKind;
  title: string;
  rationale: string;
  endpointIds: string[];
  featureIds: string[];
  accountIds: string[];
  steps: string[];
  secureBehavior: string;
  riskIfVulnerable: string;
  destructive: boolean;
  approvalRequired: boolean;
  priority: number;
  status: ScenarioStatus;
  createdAt: string;
}

export type TestOutcome =
  'secure' | 'potential' | 'inconclusive' | 'skipped' | 'error' | 'manual-only';

export interface TestResult {
  id: string;
  scenarioId: string;
  outcome: TestOutcome;
  summary: string;
  observations: string[];
  evidenceIds: string[];
  findingId?: string;
  startedAt: string;
  finishedAt: string;
}

export interface ResourceRecord {
  accountId: string;
  endpoint: string;
  resourceId: string;
  /** A value that proves the resource belongs to the account, e.g. owner email. */
  marker?: string;
  foundAt: string;
}

let counter = 0;

/**
 * Monotonic, sortable ID such as F-20261224-0001. The timestamp makes IDs
 * unique across separate CLI runs; the counter disambiguates within one run.
 */
export function makeId(prefix: string, now: Date = new Date()): string {
  counter += 1;
  const stamp = now.toISOString().slice(0, 10).replaceAll('-', '');
  return `${prefix}-${stamp}-${String(counter).padStart(4, '0')}`;
}

export function nowIso(): string {
  return new Date().toISOString();
}
