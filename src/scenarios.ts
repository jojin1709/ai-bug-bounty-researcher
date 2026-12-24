/**
 * Contextual scenario generation.
 *
 * Scenarios are derived from the inventory (features, endpoints, roles) with
 * explicit rules. Each one explains *why* it exists, what secure behaviour is
 * expected and what the risk would be, so a researcher can judge it instead of
 * blindly running payloads.
 */

import type { AccountProfile, Scenario, ScenarioKind } from './models.ts';
import { makeId, nowIso } from './models.ts';
import type { Inventory } from './inventory.ts';

export interface ScenarioGenerationInput {
  inventory: Inventory;
  accounts: AccountProfile[];
}

interface ScenarioSeed {
  kind: ScenarioKind;
  title: string;
  rationale: string;
  endpointIds: string[];
  featureIds: string[];
  steps: string[];
  secureBehavior: string;
  riskIfVulnerable: string;
  priority: number;
  destructive?: boolean;
  manualOnly?: boolean;
}

const ADMIN_KEYWORD =
  /(admin|manage|internal|enterprise|workspace|permission|role|acl|billing|user-management)/i;
const ACL_KEYWORD = /(acl|permission|role|share|member|invite|owner|privilege)/i;
const MONEY_KEYWORD =
  /(transfer|payment|wallet|redeem|claim|coupon|refund|credit|balance|invoice|order)/i;
const SESSION_KEYWORD = /(login|logout|session|token|refresh|password|mfa|otp|remember)/i;
const OAUTH_KEYWORD = /(oauth|authorize|callback|redirect|sso|consent)/i;
const WEBHOOK_KEYWORD = /(webhook|callback|integration|hook)/i;
const UPLOAD_KEYWORD = /(upload|attachment|file|media|avatar|import)/i;
const INFO_KEYWORD = /(export|download|billing|account|profile|users?|members|report)/i;
const REDIRECT_PARAM =
  /^(next|return|return_to|returnurl|redirect|redirect_uri|url|continue|target)$/i;

function stepsFor(kind: ScenarioKind): string[] {
  switch (kind) {
    case 'idor-bola':
      return [
        'Register resources owned by each test account (e.g. "bbr resources scan --endpoint <url> --account <id>").',
        'Replay the identical request as another account and as the admin account.',
        'Compare status codes, body similarity and owner identifiers in the response.',
        "Stop immediately if another real user's data appears; record only sanitized evidence.",
      ];
    case 'bfla':
      return [
        'Call the endpoint with a low-privileged test account.',
        'Repeat with the admin account and compare status and body.',
        'Check whether the low-privileged call actually performed the privileged action (avoid destructive actions).',
      ];
    case 'privilege-escalation':
      return [
        'Map which roles may change ACLs, roles or ownership for a resource.',
        'As a low-privileged account, attempt to grant yourself or another low-privileged account elevated access.',
        'Verify server-side change by re-reading the resource as that account.',
      ];
    case 'business-logic':
      return [
        'Walk the intended workflow with a test account and record the legitimate state transitions.',
        'Attempt out-of-order steps, repeated steps, skipped steps and replayed requests.',
        'Check whether server-side state remains consistent and whether value or ownership checks are enforced.',
      ];
    case 'race-condition':
      return [
        'Identify the state-changing operation and the invariant it protects (balance, quota, coupon).',
        'Plan a concurrent replay of the same request (approval required before sending).',
        'Verify whether multiple requests succeeded where only one should have.',
      ];
    case 'session-security':
      return [
        'Inspect login/logout/refresh behaviour with a test account.',
        'Check cookie attributes (HttpOnly, Secure, SameSite) and whether sessions rotate on login.',
        'Check whether logout and password change invalidate existing sessions.',
      ];
    case 'input-validation':
      return [
        'Send a unique benign marker (e.g. bbr_<random>) in the parameter and observe where it is reflected.',
        'Only if the marker is reflected into an executable context, craft the smallest non-destructive proof.',
        'Never use destructive payloads; keep evidence sanitized.',
      ];
    case 'file-upload':
      return [
        'Determine allowed file types and where uploaded files are served from.',
        'With approval, test one benign file and inspect storage location, content-type handling and access control.',
        'Never upload malware or large files.',
      ];
    case 'oauth':
      return [
        'Map the OAuth flow (client_id, redirect_uri, state, scopes).',
        'Test redirect_uri strictness and state handling with a harmless redirect target (https://bbr.invalid/).',
        'Check whether tokens or codes leak through Referer, logs or postMessage.',
      ];
    case 'webhook':
      return [
        'Identify webhook configuration and delivery format.',
        'Check whether signatures are verified, whether replay is possible and whether SSRF filters exist.',
        'Only send benign payloads to your own authorized receiver.',
      ];
    case 'info-disclosure':
      return [
        'Fetch the endpoint as each role and diff the fields returned.',
        "Look for internal identifiers, other tenants' data, stack traces or debug fields.",
        'Record only the minimum sanitized proof.',
      ];
    case 'method-tampering':
      return [
        'Compare access control across GET/HEAD/OPTIONS and the matching write method.',
        'Only send write methods when approved; verify state rather than destroying data.',
      ];
    case 'open-redirect':
      return [
        'Supply a harmless external URL (https://bbr.invalid/) in the redirect parameter.',
        'Check Location headers and client-side navigation for cross-origin redirects.',
      ];
    case 'auth-bypass':
      return [
        'Capture an authenticated request and replay it with the auth header removed, a stale token and a token from another account.',
        'Compare status, redirects and body against the authenticated baseline.',
        'Only report a finding when protected data or actions are actually reachable.',
      ];
  }
}

function secureBehaviorFor(kind: ScenarioKind): string {
  const map: Record<ScenarioKind, string> = {
    'idor-bola': 'Another account receives 403/404 and no resource data.',
    bfla: 'Low-privileged accounts receive 403 and no privileged side effects.',
    'privilege-escalation':
      'Only authorized roles can change access; the server re-checks on every write.',
    'business-logic':
      'Invalid state transitions are rejected server-side with no partial side effects.',
    'race-condition':
      'Concurrent requests cannot exceed the invariant (single-use operations are atomic).',
    'session-security':
      'Sessions are HttpOnly/Secure/SameSite, rotate on login and are invalidated on logout.',
    'input-validation': 'Input is encoded for its context and never executed.',
    'file-upload': 'Uploads are type-checked, stored outside the web root and served safely.',
    oauth: 'redirect_uri is strictly matched, state is verified and codes are single-use.',
    webhook: 'Webhook payloads are signed, replay-protected and fetched from allowlisted URLs.',
    'info-disclosure': 'Each role only receives fields it is entitled to.',
    'method-tampering': 'Access control is identical for every HTTP method.',
    'open-redirect': 'Redirect targets are restricted to relative, allowlisted destinations.',
    'auth-bypass': 'Protected endpoints reject unauthenticated or foreign tokens.',
  };
  return map[kind];
}

function riskFor(kind: ScenarioKind): string {
  const map: Record<ScenarioKind, string> = {
    'idor-bola': "Horizontal privilege escalation exposing other tenants' data.",
    bfla: 'Vertical privilege escalation performing admin actions.',
    'privilege-escalation': 'An attacker grants themselves or another account elevated access.',
    'business-logic':
      'Value, ownership or state invariants can be bypassed for financial or access gain.',
    'race-condition': 'Double-spend or quota bypass through concurrent requests.',
    'session-security': 'Session hijacking or persistent access after logout.',
    'input-validation': 'Injection (XSS/SQLi/SSRF) if the marker reaches a dangerous context.',
    'file-upload': 'Stored XSS, path traversal or remote code execution through uploaded files.',
    oauth: 'Account takeover through OAuth code or token leakage.',
    webhook: 'SSRF into internal networks or forged events.',
    'info-disclosure': 'Sensitive internal or cross-tenant data leakage.',
    'method-tampering': 'Authorization bypass through a less-protected method.',
    'open-redirect': 'Phishing or token theft via trusted-domain redirects.',
    'auth-bypass': 'Unauthenticated access to protected functionality.',
  };
  return map[kind];
}

export function generateScenarios(input: ScenarioGenerationInput): Scenario[] {
  const { inventory, accounts } = input;
  const created: Scenario[] = [];
  const seen = new Map<string, Scenario>();
  const accountIds = accounts.map((account) => account.id);
  const hasAdmin = accounts.some((account) => /admin/i.test(account.role));

  const add = (seed: ScenarioSeed): void => {
    const key = `${seed.kind}|${[...seed.endpointIds].sort().join(',')}`;
    if (seen.has(key)) return;
    const scenario: Scenario = {
      id: makeId('S'),
      kind: seed.kind,
      title: seed.title,
      rationale: seed.rationale,
      endpointIds: seed.endpointIds,
      featureIds: seed.featureIds,
      accountIds: seed.kind === 'input-validation' ? accountIds.slice(0, 1) : accountIds,
      steps: [
        ...stepsFor(seed.kind),
        ...(seed.manualOnly
          ? ['This kind is manual-only: the engine produces a plan, not an automated exploit.']
          : []),
      ],
      secureBehavior: seed.secureBehavior,
      riskIfVulnerable: seed.riskIfVulnerable,
      destructive: seed.destructive ?? false,
      approvalRequired: seed.destructive === true || seed.manualOnly === true,
      priority: seed.priority,
      status: 'new',
      createdAt: nowIso(),
    };
    seen.set(key, scenario);
    created.push(scenario);
  };

  for (const endpoint of inventory.endpoints()) {
    const featureIds = endpoint.featureIds;
    const relatedFeatures = featureIds
      .map((id) => inventory.feature(id))
      .filter((feature): feature is NonNullable<typeof feature> => feature !== undefined);
    const hasPathParam = endpoint.params.some((param) => param.location === 'path');
    const hasQueryParam = endpoint.params.some((param) => param.location === 'query');
    const queryNames = endpoint.params.filter((p) => p.location === 'query').map((p) => p.name);
    const label = `${endpoint.method} ${endpoint.normalizedPath}`;
    const authKnown = endpoint.auth !== 'none';

    if (hasPathParam && authKnown) {
      add({
        kind: 'idor-bola',
        title: `IDOR/BOLA review on ${label}`,
        rationale:
          'The endpoint takes an object identifier and requires authentication, so tenant isolation must be verified.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('idor-bola'),
        riskIfVulnerable: riskFor('idor-bola'),
        priority: 5,
      });
      add({
        kind: 'method-tampering',
        title: `Method tampering on ${label}`,
        rationale: 'Access controls are sometimes only enforced for the method the UI uses.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('method-tampering'),
        riskIfVulnerable: riskFor('method-tampering'),
        priority: 2,
        manualOnly: true,
      });
    }

    if (
      ADMIN_KEYWORD.test(endpoint.normalizedPath) ||
      relatedFeatures.some((f) => /admin/i.test(f.requiredRole ?? ''))
    ) {
      add({
        kind: 'bfla',
        title: `Broken function-level authorization on ${label}`,
        rationale: 'The endpoint looks administrative; low-privileged accounts must not reach it.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('bfla'),
        riskIfVulnerable: riskFor('bfla'),
        priority: hasAdmin ? 5 : 4,
      });
    }

    if (
      ACL_KEYWORD.test(
        `${endpoint.normalizedPath} ${relatedFeatures.map((f) => f.name).join(' ')}`,
      ) &&
      ['PATCH', 'PUT', 'POST'].includes(endpoint.method)
    ) {
      add({
        kind: 'privilege-escalation',
        title: `Privilege escalation via access-control changes on ${label}`,
        rationale:
          'The endpoint mutates permissions or ownership; the server must re-authorize the actor.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('privilege-escalation'),
        riskIfVulnerable: riskFor('privilege-escalation'),
        priority: 5,
        manualOnly: true,
      });
    }

    if (['POST', 'PATCH', 'PUT'].includes(endpoint.method) && authKnown) {
      add({
        kind: 'business-logic',
        title: `Business logic review on ${label}`,
        rationale:
          'A state-changing authenticated endpoint is where workflow and value checks usually break.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('business-logic'),
        riskIfVulnerable: riskFor('business-logic'),
        priority: 4,
        manualOnly: true,
      });
    }

    if (MONEY_KEYWORD.test(endpoint.normalizedPath)) {
      add({
        kind: 'race-condition',
        title: `Race condition review on ${label}`,
        rationale:
          'Money-like operations must be atomic; concurrent requests often bypass balance checks.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('race-condition'),
        riskIfVulnerable: riskFor('race-condition'),
        priority: 5,
        manualOnly: true,
        destructive: true,
      });
    }

    if (SESSION_KEYWORD.test(endpoint.normalizedPath)) {
      add({
        kind: 'session-security',
        title: `Session security review on ${label}`,
        rationale: 'Authentication endpoints define the session lifetime and cookie protections.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('session-security'),
        riskIfVulnerable: riskFor('session-security'),
        priority: 3,
      });
    }

    if (
      OAUTH_KEYWORD.test(endpoint.normalizedPath) ||
      queryNames.some((name) => /redirect|callback/i.test(name))
    ) {
      add({
        kind: 'oauth',
        title: `OAuth/redirect review on ${label}`,
        rationale: 'OAuth callbacks and redirect parameters are common account-takeover paths.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('oauth'),
        riskIfVulnerable: riskFor('oauth'),
        priority: 4,
        manualOnly: true,
      });
    }

    if (WEBHOOK_KEYWORD.test(endpoint.normalizedPath)) {
      add({
        kind: 'webhook',
        title: `Webhook security review on ${label}`,
        rationale: 'Webhooks involve signatures, replay protection and outbound fetches.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('webhook'),
        riskIfVulnerable: riskFor('webhook'),
        priority: 3,
        manualOnly: true,
      });
    }

    if (UPLOAD_KEYWORD.test(endpoint.normalizedPath)) {
      add({
        kind: 'file-upload',
        title: `File upload review on ${label}`,
        rationale: 'Uploads are a high-impact surface (stored XSS, traversal, RCE).',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('file-upload'),
        riskIfVulnerable: riskFor('file-upload'),
        priority: 3,
        manualOnly: true,
      });
    }

    if (hasQueryParam) {
      add({
        kind: 'input-validation',
        title: `Input handling on ${label}`,
        rationale: `The endpoint accepts query parameters (${queryNames.join(', ')}); reflection is a precondition for injection.`,
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('input-validation'),
        riskIfVulnerable: riskFor('input-validation'),
        priority: 3,
      });
    }

    if (queryNames.some((name) => REDIRECT_PARAM.test(name))) {
      add({
        kind: 'open-redirect',
        title: `Open redirect review on ${label}`,
        rationale:
          'A redirect parameter exists; unvalidated targets enable phishing and token theft.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('open-redirect'),
        riskIfVulnerable: riskFor('open-redirect'),
        priority: 2,
      });
    }

    if (INFO_KEYWORD.test(endpoint.normalizedPath)) {
      add({
        kind: 'info-disclosure',
        title: `Information disclosure review on ${label}`,
        rationale:
          'Account, billing and export endpoints often return more fields than the UI shows.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('info-disclosure'),
        riskIfVulnerable: riskFor('info-disclosure'),
        priority: 2,
        manualOnly: true,
      });
    }

    if (authKnown && !hasPathParam && ['GET', 'POST'].includes(endpoint.method)) {
      add({
        kind: 'auth-bypass',
        title: `Authentication bypass check on ${label}`,
        rationale: 'Every authenticated endpoint should reject requests without a valid session.',
        endpointIds: [endpoint.id],
        featureIds,
        steps: [],
        secureBehavior: secureBehaviorFor('auth-bypass'),
        riskIfVulnerable: riskFor('auth-bypass'),
        priority: 3,
      });
    }
  }

  // Cross-feature chains: an access-control feature plus a data feature often
  // combine into a stronger finding than either alone.
  const aclFeatures = inventory.features().filter((feature) => ACL_KEYWORD.test(feature.name));
  const dataFeatures = inventory
    .features()
    .filter((feature) =>
      /(note|record|document|file|message|comment|transcript|export)/i.test(feature.name),
    );
  const acl = aclFeatures[0];
  const data = dataFeatures[0];
  if (acl && data && acl.endpointId && data.endpointId) {
    add({
      kind: 'privilege-escalation',
      title: `Chained access-control review: ${acl.name} + ${data.name}`,
      rationale:
        'Permission changes on one feature may unlock data in a related feature; test the chain, not just each part.',
      endpointIds: [acl.endpointId, data.endpointId],
      featureIds: [acl.id, data.id],
      steps: [],
      secureBehavior: secureBehaviorFor('privilege-escalation'),
      riskIfVulnerable: riskFor('privilege-escalation'),
      priority: 5,
      manualOnly: true,
    });
  }

  return created.sort((a, b) => b.priority - a.priority);
}
