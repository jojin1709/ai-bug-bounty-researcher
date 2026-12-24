/**
 * Controlled test execution.
 *
 * Automated scenario kinds run here; manual-only kinds produce a structured
 * plan instead of blind payloads. Every network action passes through the
 * SafeHttpClient (scope + approval + rate limit + audit), and findings are
 * always created as hypotheses, never as confirmed vulnerabilities.
 */

import type {
  AccountProfile,
  Finding,
  Scenario,
  ScenarioKind,
  Severity,
  TestOutcome,
  TestResult,
} from './models.ts';
import { makeId, nowIso } from './models.ts';
import type { SafeHttpClient, SafeResponse } from './http.ts';
import type { AccountManager } from './accounts.ts';
import type { EvidenceStore } from './evidence.ts';
import type { Inventory } from './inventory.ts';
import type { AccountContext } from './authorization.ts';
import {
  bodySimilarity,
  compareFunctionAccess,
  compareResourceAccess,
  findOwnerMarker,
  resourceDetailUrl,
} from './authorization.ts';
import type { ResourceRecord } from './models.ts';

export interface TestDependencies {
  client: SafeHttpClient;
  accounts: AccountManager;
  inventory: Inventory;
  evidence: EvidenceStore;
}

export interface TestRunOptions {
  scenarios: Scenario[];
  resources?: ResourceRecord[];
  maxTests?: number;
}

export interface TestRunOutput {
  results: TestResult[];
  findings: Finding[];
}

export interface ScenarioTestOptions {
  resources?: ResourceRecord[];
  /** Set false during validation to avoid creating duplicate findings. */
  createFindings?: boolean;
}

const AUTOMATED_KINDS: ReadonlySet<ScenarioKind> = new Set<ScenarioKind>([
  'idor-bola',
  'bfla',
  'auth-bypass',
  'input-validation',
  'open-redirect',
  'session-security',
]);

const CWE_BY_KIND: Partial<Record<ScenarioKind, string>> = {
  'idor-bola': 'CWE-639',
  bfla: 'CWE-285',
  'privilege-escalation': 'CWE-269',
  'auth-bypass': 'CWE-287',
  'session-security': 'CWE-384',
  'business-logic': 'CWE-840',
  'race-condition': 'CWE-362',
  'input-validation': 'CWE-79',
  'file-upload': 'CWE-434',
  oauth: 'CWE-601',
  webhook: 'CWE-345',
  'info-disclosure': 'CWE-200',
  'method-tampering': 'CWE-650',
  'open-redirect': 'CWE-601',
};

const REMEDIATION_BY_KIND: Partial<Record<ScenarioKind, string>> = {
  'idor-bola':
    'Enforce object-level authorization server-side on every request: derive the tenant/user from the session and check ownership before returning or mutating the object. Prefer opaque, unpredictable identifiers as defense in depth, not as the only control.',
  bfla: 'Enforce function-level authorization with a central policy check (deny by default) on every route, including nested admin routes, and add regression tests for each role.',
  'privilege-escalation':
    'Re-authorize the actor and the target resource on every ACL/role change; restrict who may grant which role; log and alert on privilege changes.',
  'auth-bypass':
    'Apply authentication middleware to every protected route (deny by default), reject missing/invalid tokens consistently, and add tests that assert 401/403.',
  'session-security':
    'Set HttpOnly, Secure and SameSite cookies, rotate session identifiers on login and privilege change, and invalidate server-side sessions on logout and password change.',
  'business-logic':
    'Validate workflow state transitions server-side, bind value and ownership checks to the authenticated principal, and make state changes atomic and idempotent where needed.',
  'race-condition':
    'Make the operation atomic (database transaction with row locks or compare-and-set), enforce idempotency keys and re-check invariants after the operation.',
  'input-validation':
    'Validate input against an allowlist, encode output for its context, and use parameterized queries. Do not rely on client-side validation.',
  'file-upload':
    'Validate type by content, randomize filenames, store outside the web root, serve with safe content types, and enforce size limits.',
  oauth:
    'Strictly allowlist redirect_uri per client, require and verify state, bind codes to the client and PKCE verifier, and make codes single-use with short lifetimes.',
  webhook:
    'Verify HMAC signatures with constant-time comparison, protect against replay with timestamps/nonces, and allowlist outbound URLs to prevent SSRF.',
  'info-disclosure':
    'Return only fields the requesting role needs; never serialize internal models directly; remove debug information from production responses.',
  'method-tampering':
    'Apply the same authorization checks to every HTTP method; disable unused methods at the framework or gateway level.',
  'open-redirect':
    'Restrict redirects to relative paths or a strict allowlist; never reflect user input directly into Location headers.',
};

function severityFor(kind: ScenarioKind): { severity: Severity; justification: string } {
  const map: Partial<Record<ScenarioKind, Severity>> = {
    'idor-bola': 'medium',
    bfla: 'medium',
    'privilege-escalation': 'high',
    'auth-bypass': 'high',
    'session-security': 'low',
    'business-logic': 'medium',
    'race-condition': 'medium',
    'input-validation': 'low',
    'file-upload': 'medium',
    oauth: 'medium',
    webhook: 'medium',
    'info-disclosure': 'low',
    'method-tampering': 'medium',
    'open-redirect': 'low',
  };
  const severity = map[kind] ?? 'medium';
  return {
    severity,
    justification:
      'Provisional severity suggested from the vulnerability class only. The reporting agent must confirm or adjust it from the demonstrated impact; it is not a validated rating.',
  };
}

export function accountContexts(manager: AccountManager): AccountContext[] {
  return manager.list().map((account: AccountProfile) => ({
    id: account.id,
    role: account.role,
    markers: [account.username, account.label].filter((value): value is string => Boolean(value)),
  }));
}

/** Best-effort concrete URL for an endpoint template. */
export function endpointUrl(
  host: string,
  normalizedPath: string,
  url?: string,
): string | undefined {
  if (url) return url;
  if (!host || host === 'unresolved') return undefined;
  if (normalizedPath.includes('{')) return undefined;
  const scheme = /^(127\.|localhost|0\.0\.0\.0)/.test(host) ? 'http' : 'https';
  return `${scheme}://${host}${normalizedPath}`;
}

function summarize(response: SafeResponse): string {
  return `HTTP ${response.status} (${response.bodyBytes} bytes, ${response.elapsedMs} ms)`;
}

function buildFinding(
  scenario: Scenario,
  observations: string[],
  evidenceIds: string[],
  endpoint: string,
  confidence: number,
): Finding {
  const cwe = CWE_BY_KIND[scenario.kind];
  const { severity, justification } = severityFor(scenario.kind);
  const now = nowIso();
  const finding: Finding = {
    id: makeId('FD'),
    title: scenario.title,
    category: scenario.kind,
    severity,
    severityJustification: justification,
    status: 'hypothesis',
    confidence,
    endpoint,
    preconditions: [
      'Authorized test accounts for the roles involved',
      'Access to the affected feature as described in the scenario',
    ],
    reproduction: scenario.steps,
    evidenceIds,
    impact: scenario.riskIfVulnerable,
    remediation:
      REMEDIATION_BY_KIND[scenario.kind] ??
      'Follow the principle of least privilege and re-authorize every request server-side.',
    references: cwe
      ? [`https://cwe.mitre.org/data/definitions/${cwe.replace('CWE-', '')}.html`]
      : [],
    createdAt: now,
    updatedAt: now,
  };
  if (cwe) finding.cwe = cwe;
  const featureId = scenario.featureIds[0];
  if (featureId) finding.featureId = featureId;
  finding.impact = `${scenario.riskIfVulnerable} Observed: ${observations.join(' ')}`;
  return finding;
}

function manualResult(scenario: Scenario): TestResult {
  const startedAt = nowIso();
  return {
    id: makeId('TR'),
    scenarioId: scenario.id,
    outcome: 'manual-only',
    summary: `Manual test plan generated for "${scenario.title}". No automated request was sent.`,
    observations: scenario.steps,
    evidenceIds: [],
    startedAt,
    finishedAt: nowIso(),
  };
}

function baseResult(
  scenario: Scenario,
  outcome: TestOutcome,
  summary: string,
  observations: string[],
  evidenceIds: string[] = [],
): TestResult {
  return {
    id: makeId('TR'),
    scenarioId: scenario.id,
    outcome,
    summary,
    observations,
    evidenceIds,
    startedAt: nowIso(),
    finishedAt: nowIso(),
  };
}

/**
 * Does a registered resource belong to this endpoint? Collection resources
 * (/api/notes) match their detail endpoint (/api/notes/{id}) without leaking
 * notes resources into an invoices scenario.
 */
export function resourceMatchesEndpoint(
  resource: ResourceRecord,
  endpoint: { normalizedPath: string },
): boolean {
  let resourcePath: string;
  try {
    resourcePath = new URL(resource.endpoint).pathname.replace(/\/+$/, '');
  } catch {
    return false;
  }
  const base = endpoint.normalizedPath.replace(/\/\{[^}]+\}/g, '').replace(/\/+$/, '');
  if (base.length === 0) return true;
  return (
    resourcePath === base ||
    resourcePath.startsWith(`${base}/`) ||
    base.startsWith(`${resourcePath}/`)
  );
}

async function runIdorTest(
  deps: TestDependencies,
  scenario: Scenario,
  resources: ResourceRecord[],
): Promise<TestResult> {
  const contexts = accountContexts(deps.accounts);
  if (contexts.length < 2) {
    return baseResult(scenario, 'skipped', 'At least two authorized accounts are needed.', []);
  }
  const endpoint = deps.inventory
    .endpoints()
    .find((candidate) => scenario.endpointIds.includes(candidate.id));
  const relevant = resources
    .filter(
      (resource) =>
        scenario.accountIds.includes(resource.accountId) &&
        (!endpoint || resourceMatchesEndpoint(resource, endpoint)),
    )
    .slice(0, 3);
  if (relevant.length === 0) {
    return baseResult(
      scenario,
      'skipped',
      'No registered resources. Run "bbr resources scan" for the involved accounts first.',
      [],
    );
  }
  const observations: string[] = [];
  const evidenceIds: string[] = [];
  let potential = false;
  let inconclusive = false;
  const authHeadersFor = (accountId: string): Record<string, string> =>
    deps.accounts.resolve(accountId).authHeaders;

  for (const resource of relevant) {
    const comparison = await compareResourceAccess({
      client: deps.client,
      authHeadersFor,
      accounts: contexts,
      resource,
    });
    observations.push(
      `Resource ${resource.resourceId} owned by ${resource.accountId}: verdict ${comparison.verdict}. ${comparison.notes.join(' ')}`,
    );
    if (comparison.verdict === 'possible-bola') {
      potential = true;
      const leaking = comparison.otherAccess.find(
        (access) => access.ownerMarkerSeen !== undefined || access.similarity >= 0.85,
      );
      if (leaking) {
        const url = resourceDetailUrl(resource);
        const headers = authHeadersFor(leaking.accountId);
        const response = await deps.client.request({
          method: 'GET',
          url,
          headers,
          accountId: leaking.accountId,
          reason: 'Evidence capture for cross-account access',
        });
        const record = deps.evidence.save({
          request: { method: 'GET', url, headers },
          response: { status: response.status, headers: response.headers, body: response.body },
          notes: `Cross-account read by ${leaking.accountId} of resource ${resource.resourceId} owned by ${resource.accountId}`,
          scenarioId: scenario.id,
        });
        evidenceIds.push(record.id);
      }
    } else if (comparison.verdict === 'inconclusive') {
      inconclusive = true;
    }
  }

  const outcome: TestOutcome = potential ? 'potential' : inconclusive ? 'inconclusive' : 'secure';
  return baseResult(
    scenario,
    outcome,
    potential
      ? 'A different account could read a resource it does not own (needs validation).'
      : inconclusive
        ? 'Comparison was inconclusive; manual review needed.'
        : 'Access control appears enforced for the tested resources.',
    observations,
    evidenceIds,
  );
}

async function runBflaTest(deps: TestDependencies, scenario: Scenario): Promise<TestResult> {
  const endpoint = deps.inventory
    .endpoints()
    .find((candidate) => scenario.endpointIds.includes(candidate.id));
  if (!endpoint) {
    return baseResult(scenario, 'skipped', 'Endpoint not found in inventory.', []);
  }
  const url = endpointUrl(endpoint.host, endpoint.normalizedPath, endpoint.url);
  if (!url) {
    return baseResult(
      scenario,
      'skipped',
      'No concrete URL for this endpoint; supply one during exploration.',
      [],
    );
  }
  const contexts = accountContexts(deps.accounts);
  if (!contexts.some((account) => /admin|superuser/i.test(account.role))) {
    return baseResult(scenario, 'skipped', 'No admin-role test account configured.', []);
  }
  const authHeadersFor = (accountId: string): Record<string, string> =>
    deps.accounts.resolve(accountId).authHeaders;
  const comparison = await compareFunctionAccess({
    client: deps.client,
    authHeadersFor,
    accounts: contexts,
    url,
    method: endpoint.method,
  });
  const evidenceIds: string[] = [];
  if (comparison.verdict === 'possible-bfla') {
    const low = comparison.lowPrivileged.find(
      (access) => access.status >= 200 && access.status < 300,
    );
    if (low) {
      const headers = authHeadersFor(low.accountId);
      const response = await deps.client.request({
        method: endpoint.method,
        url,
        headers,
        accountId: low.accountId,
        reason: 'Evidence capture for function-level authorization',
      });
      const record = deps.evidence.save({
        request: { method: endpoint.method, url, headers },
        response: { status: response.status, headers: response.headers, body: response.body },
        notes: `Low-privileged account ${low.accountId} reached a function intended for ${comparison.privilegedAccountId ?? 'admins'}`,
        scenarioId: scenario.id,
      });
      evidenceIds.push(record.id);
    }
  }
  return baseResult(
    scenario,
    comparison.verdict === 'possible-bfla'
      ? 'potential'
      : comparison.verdict === 'enforced'
        ? 'secure'
        : 'inconclusive',
    comparison.verdict === 'possible-bfla'
      ? 'A low-privileged account reached a privileged function (needs validation).'
      : comparison.verdict === 'enforced'
        ? 'Function-level authorization appears enforced.'
        : 'Function-level comparison was inconclusive.',
    comparison.notes,
    evidenceIds,
  );
}

async function runAuthBypassTest(deps: TestDependencies, scenario: Scenario): Promise<TestResult> {
  const endpoint = deps.inventory
    .endpoints()
    .find((candidate) => scenario.endpointIds.includes(candidate.id));
  if (!endpoint) return baseResult(scenario, 'skipped', 'Endpoint not found in inventory.', []);
  const url = endpointUrl(endpoint.host, endpoint.normalizedPath, endpoint.url);
  if (!url) return baseResult(scenario, 'skipped', 'No concrete URL for this endpoint.', []);
  const account = deps.accounts
    .list()
    .find((candidate) => scenario.accountIds.includes(candidate.id));
  if (!account) return baseResult(scenario, 'skipped', 'No authorized account available.', []);
  let headers: Record<string, string>;
  try {
    headers = deps.accounts.resolve(account.id).authHeaders;
  } catch (error) {
    return baseResult(
      scenario,
      'skipped',
      error instanceof Error ? error.message : String(error),
      [],
    );
  }
  const authenticated = await deps.client.request({
    method: endpoint.method,
    url,
    headers,
    accountId: account.id,
    reason: 'Authenticated baseline for auth-bypass check',
  });
  const anonymous = await deps.client.request({
    method: endpoint.method,
    url,
    reason: 'Unauthenticated probe',
  });
  const similarity = bodySimilarity(authenticated.body, anonymous.body);
  const observations = [
    `Authenticated: ${summarize(authenticated)}`,
    `Unauthenticated: ${summarize(anonymous)}`,
    `Body similarity: ${similarity.toFixed(2)}`,
  ];
  const anonymousSuccess = anonymous.status >= 200 && anonymous.status < 300;
  const potential =
    anonymousSuccess &&
    similarity >= 0.85 &&
    authenticated.status >= 200 &&
    authenticated.status < 300;
  const evidenceIds: string[] = [];
  if (potential) {
    const record = deps.evidence.save({
      request: { method: endpoint.method, url, headers: {} },
      response: { status: anonymous.status, headers: anonymous.headers, body: anonymous.body },
      notes: 'Unauthenticated request returned content similar to the authenticated baseline',
      scenarioId: scenario.id,
    });
    evidenceIds.push(record.id);
  }
  return baseResult(
    scenario,
    potential
      ? 'potential'
      : anonymous.status === 401 || anonymous.status === 403
        ? 'secure'
        : 'inconclusive',
    potential
      ? 'Unauthenticated access returned content similar to an authenticated session (needs validation).'
      : anonymous.status === 401 || anonymous.status === 403
        ? 'Unauthenticated request correctly rejected.'
        : 'Unauthenticated response differs from the baseline; manual review needed.',
    observations,
    evidenceIds,
  );
}

function marker(): string {
  return `bbr_${Math.random().toString(16).slice(2, 10)}`;
}

async function runInputValidationTest(
  deps: TestDependencies,
  scenario: Scenario,
): Promise<TestResult> {
  const endpoint = deps.inventory
    .endpoints()
    .find((candidate) => scenario.endpointIds.includes(candidate.id));
  if (!endpoint) return baseResult(scenario, 'skipped', 'Endpoint not found in inventory.', []);
  const url = endpointUrl(endpoint.host, endpoint.normalizedPath, endpoint.url);
  if (!url) return baseResult(scenario, 'skipped', 'No concrete URL for this endpoint.', []);
  const queryParams = endpoint.params.filter((param) => param.location === 'query');
  if (queryParams.length === 0) {
    return baseResult(scenario, 'skipped', 'No query parameters to probe.', []);
  }
  const observations: string[] = [];
  let reflected = false;
  for (const param of queryParams.slice(0, 3)) {
    const probe = new URL(url);
    const token = marker();
    probe.searchParams.set(param.name, token);
    const response = await deps.client.request({
      method: 'GET',
      url: probe.toString(),
      reason: `Benign reflection marker in parameter ${param.name}`,
    });
    const contentType = response.headers['content-type'] ?? '';
    const rawReflection = response.body.includes(token);
    const encodedReflection = response.body.includes(token.replaceAll('_', '%5F'));
    observations.push(
      `Parameter ${param.name}: ${summarize(response)}, reflected=${rawReflection}${encodedReflection ? ' (encoded)' : ''}, content-type=${contentType || 'unknown'}`,
    );
    if (rawReflection) reflected = true;
  }
  return baseResult(
    scenario,
    reflected ? 'inconclusive' : 'secure',
    reflected
      ? 'A benign marker was reflected. Reflection alone is not a vulnerability; inspect the context manually.'
      : 'No reflection observed for the probed parameters.',
    observations,
  );
}

async function runOpenRedirectTest(
  deps: TestDependencies,
  scenario: Scenario,
): Promise<TestResult> {
  const endpoint = deps.inventory
    .endpoints()
    .find((candidate) => scenario.endpointIds.includes(candidate.id));
  if (!endpoint) return baseResult(scenario, 'skipped', 'Endpoint not found in inventory.', []);
  const url = endpointUrl(endpoint.host, endpoint.normalizedPath, endpoint.url);
  if (!url) return baseResult(scenario, 'skipped', 'No concrete URL for this endpoint.', []);
  const redirectParam = endpoint.params.find(
    (param) =>
      param.location === 'query' &&
      /^(next|return|return_to|returnurl|redirect|redirect_uri|url|continue|target)$/i.test(
        param.name,
      ),
  );
  if (!redirectParam) return baseResult(scenario, 'skipped', 'No redirect parameter found.', []);
  const probe = new URL(url);
  probe.searchParams.set(redirectParam.name, 'https://bbr.invalid/');
  const response = await deps.client.request({
    method: 'GET',
    url: probe.toString(),
    followRedirects: false,
    reason: 'Open redirect probe with a harmless reserved domain',
  });
  const location = response.headers.location ?? '';
  const potential = /bbr\.invalid/i.test(location);
  const evidenceIds: string[] = [];
  if (potential) {
    const record = deps.evidence.save({
      request: { method: 'GET', url: probe.toString(), headers: {} },
      response: { status: response.status, headers: response.headers, body: response.body },
      notes: 'Redirect parameter accepted an external domain',
      scenarioId: scenario.id,
    });
    evidenceIds.push(record.id);
  }
  return baseResult(
    scenario,
    potential
      ? 'potential'
      : response.status >= 300 && response.status < 400
        ? 'secure'
        : 'inconclusive',
    potential
      ? 'The parameter redirected to an external domain (needs validation of impact).'
      : 'No external redirect observed.',
    [`Status ${response.status}, Location: ${location || '(none)'}`],
    evidenceIds,
  );
}

async function runSessionSecurityTest(
  deps: TestDependencies,
  scenario: Scenario,
): Promise<TestResult> {
  const endpoint = deps.inventory
    .endpoints()
    .find((candidate) => scenario.endpointIds.includes(candidate.id));
  if (!endpoint) return baseResult(scenario, 'skipped', 'Endpoint not found in inventory.', []);
  const url = endpointUrl(endpoint.host, endpoint.normalizedPath, endpoint.url);
  if (!url) return baseResult(scenario, 'skipped', 'No concrete URL for this endpoint.', []);
  const response = await deps.client.request({
    method: 'GET',
    url,
    followRedirects: false,
    reason: 'Passive session cookie inspection',
  });
  const cookies = response.setCookies;
  if (cookies.length === 0) {
    return baseResult(
      scenario,
      'inconclusive',
      'No Set-Cookie on this response; authenticate and inspect the session cookie manually.',
      [`HTTP ${response.status}`],
    );
  }
  const observations: string[] = [];
  let weak = false;
  for (const cookie of cookies) {
    const name = cookie.split('=')[0]?.trim() ?? '(cookie)';
    const lower = cookie.toLowerCase();
    const httpOnly = lower.includes('httponly');
    const secure = lower.includes('secure');
    const sameSite = /samesite=(strict|lax|none)/i.exec(cookie)?.[1] ?? 'unset';
    observations.push(`${name}: HttpOnly=${httpOnly}, Secure=${secure}, SameSite=${sameSite}`);
    if (!httpOnly) weak = true;
  }
  return baseResult(
    scenario,
    weak ? 'potential' : 'secure',
    weak
      ? 'A session cookie is missing HttpOnly (and possibly Secure/SameSite). Confirm it is a session cookie.'
      : 'Cookie attributes look reasonable; verify rotation and invalidation manually.',
    observations,
  );
}

/**
 * Run one scenario. Automated kinds perform real comparisons; manual-only
 * kinds return a plan. Returns the test result and an optional hypothesis
 * finding.
 */
export async function testScenario(
  deps: TestDependencies,
  scenario: Scenario,
  options: ScenarioTestOptions = {},
): Promise<{ result: TestResult; finding?: Finding }> {
  if (!AUTOMATED_KINDS.has(scenario.kind)) {
    return { result: manualResult(scenario) };
  }
  const createFindings = options.createFindings ?? true;
  const resources = options.resources ?? [];
  let result: TestResult;
  try {
    switch (scenario.kind) {
      case 'idor-bola':
        result = await runIdorTest(deps, scenario, resources);
        break;
      case 'bfla':
        result = await runBflaTest(deps, scenario);
        break;
      case 'auth-bypass':
        result = await runAuthBypassTest(deps, scenario);
        break;
      case 'input-validation':
        result = await runInputValidationTest(deps, scenario);
        break;
      case 'open-redirect':
        result = await runOpenRedirectTest(deps, scenario);
        break;
      case 'session-security':
        result = await runSessionSecurityTest(deps, scenario);
        break;
      default:
        return { result: manualResult(scenario) };
    }
  } catch (error) {
    result = baseResult(
      scenario,
      'error',
      error instanceof Error ? error.message : String(error),
      [],
    );
  }

  if (result.outcome !== 'potential' || !createFindings) {
    return { result };
  }

  const endpoint = deps.inventory
    .endpoints()
    .find((candidate) => scenario.endpointIds.includes(candidate.id));
  const endpointLabel = endpoint
    ? `${endpoint.method} ${endpoint.normalizedPath}`
    : '(unknown endpoint)';
  const confidence = result.evidenceIds.length > 0 ? 55 : 40;
  const finding = buildFinding(
    scenario,
    result.observations,
    result.evidenceIds,
    endpointLabel,
    confidence,
  );
  result.findingId = finding.id;
  const featureId = scenario.featureIds[0];
  if (featureId) {
    try {
      deps.inventory.addPotentialFinding(featureId, finding.id);
      deps.inventory.setTestingStatus(featureId, 'tested');
      deps.inventory.setValidationStatus(featureId, 'hypothesis');
      for (const evidenceId of result.evidenceIds)
        deps.inventory.addEvidenceRef(featureId, evidenceId);
    } catch {
      // Feature may have been removed; finding is still valid.
    }
  }
  return { result, finding };
}

export async function runScenarios(
  deps: TestDependencies,
  options: TestRunOptions,
): Promise<TestRunOutput> {
  const results: TestResult[] = [];
  const findings: Finding[] = [];
  const maxTests = options.maxTests ?? Number.POSITIVE_INFINITY;
  let executed = 0;
  for (const scenario of options.scenarios) {
    if (executed >= maxTests) break;
    if (scenario.status === 'done' || scenario.status === 'skipped') continue;
    executed += 1;
    const { result, finding } = await testScenario(deps, scenario, {
      resources: options.resources ?? [],
    });
    results.push(result);
    if (finding) findings.push(finding);
    scenario.status = 'done';
  }
  return { results, findings };
}
