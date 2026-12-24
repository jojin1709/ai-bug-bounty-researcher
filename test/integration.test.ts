import { describe, it, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { startMockTarget } from './support/mock-target.ts';
import type { MockServer } from './support/mock-target.ts';

import { AccountManager } from '../src/accounts.ts';
import { AuditLog } from '../src/audit.ts';
import { discoverFromOpenApi } from '../src/api-discovery.ts';
import { extractResourceIds } from '../src/authorization.ts';
import { validateConfig } from '../src/config.ts';
import type { ProgramConfig } from '../src/config.ts';
import { EvidenceStore } from '../src/evidence.ts';
import { AutoApproveGate, SafeHttpClient } from '../src/http.ts';
import { Inventory } from '../src/inventory.ts';
import { renderMarkdown } from '../src/reporting.ts';
import { ScopeViolationError } from '../src/scope.ts';
import { generateScenarios } from '../src/scenarios.ts';
import { runScenarios } from '../src/testing.ts';
import type { TestDependencies } from '../src/testing.ts';
import { validateFinding } from '../src/validation.ts';
import { Workspace } from '../src/workspace.ts';
import type { ResourceRecord } from '../src/models.ts';

describe('end-to-end research flow against the local mock program', () => {
  let server: MockServer;
  let origin: string;
  let workspaceDir: string;

  before(async () => {
    server = await startMockTarget();
    origin = server.origin;
    workspaceDir = mkdtempSync(join(tmpdir(), 'bbr-integration-'));
  });

  after(async () => {
    await server.close();
    rmSync(workspaceDir, { recursive: true, force: true });
  });

  it('discovers, inventories, tests, validates and reports without leaking secrets', async () => {
    const config = validateConfig({
      version: 1,
      program: { name: 'Mock Bug Bounty Program' },
      scope: {
        include: [origin],
        rateLimit: { requestsPerSecond: 100, maxConcurrent: 2 },
        maxRedirects: 3,
      },
      accounts: [
        {
          id: 'alice',
          label: 'Alice',
          role: 'user',
          username: 'alice@test.local',
          secrets: { tokenEnv: 'MOCK_ALICE_TOKEN' },
        },
        {
          id: 'bob',
          label: 'Bob',
          role: 'user',
          username: 'bob@test.local',
          secrets: { tokenEnv: 'MOCK_BOB_TOKEN' },
        },
        {
          id: 'admin',
          label: 'Admin',
          role: 'admin',
          username: 'admin@test.local',
          secrets: { tokenEnv: 'MOCK_ADMIN_TOKEN' },
        },
      ],
      mode: 'security-testing',
      requireApprovalForMethods: ['DELETE', 'PUT', 'PATCH'],
    } satisfies ProgramConfig);

    const workspace = Workspace.init(workspaceDir, config);
    const manager = new AccountManager(config.accounts, {
      MOCK_ALICE_TOKEN: 'token-alice',
      MOCK_BOB_TOKEN: 'token-bob',
      MOCK_ADMIN_TOKEN: 'token-admin',
    });
    const audit = new AuditLog(join(workspaceDir, 'audit.log'));
    const client = new SafeHttpClient({
      scope: config.scope,
      audit,
      approvalGate: new AutoApproveGate(),
      timeoutMs: 10_000,
    });
    const inventory = workspace.inventory();

    // 1) Discovery: fetch the OpenAPI document through the scope-aware client.
    const specResponse = await client.request({ method: 'GET', url: `${origin}/openapi.json` });
    assert.equal(specResponse.status, 200);
    const discovered = discoverFromOpenApi(JSON.parse(specResponse.body) as unknown, origin);
    assert.equal(discovered.length, 9);
    for (const item of discovered) {
      const endpoint = inventory.addEndpoint({
        method: item.method,
        ...(item.url ? { url: item.url } : {}),
        ...(item.normalizedPath ? { normalizedPath: item.normalizedPath } : {}),
        ...(item.host ? { host: item.host } : {}),
        ...(item.params ? { params: item.params } : {}),
        ...(item.auth ? { auth: item.auth } : {}),
        source: 'openapi',
      });
      if (item.featureName) {
        inventory.addFeature({
          name: item.featureName,
          description: item.description ?? '',
          endpointId: endpoint.id,
          method: item.method,
          ...(item.auth ? { authRequired: item.auth } : {}),
        });
      }
    }
    workspace.saveInventory(inventory);
    assert.equal(inventory.endpoints().length, 9);
    assert.ok(inventory.stats().features >= 9);

    // 2) Register resources owned by Alice for cross-account comparison.
    const resources: ResourceRecord[] = [];
    const aliceHeaders = manager.resolve('alice').authHeaders;
    const notesResponse = await client.request({
      method: 'GET',
      url: `${origin}/api/notes`,
      headers: aliceHeaders,
      accountId: 'alice',
    });
    assert.equal(notesResponse.status, 200);
    for (const id of extractResourceIds(notesResponse.body).filter((value) =>
      value.startsWith('note-'),
    )) {
      resources.push({
        accountId: 'alice',
        endpoint: `${origin}/api/notes`,
        resourceId: id,
        marker: 'alice@test.local',
        foundAt: new Date().toISOString(),
      });
    }
    const invoicesResponse = await client.request({
      method: 'GET',
      url: `${origin}/api/invoices`,
      headers: aliceHeaders,
      accountId: 'alice',
    });
    for (const id of extractResourceIds(invoicesResponse.body).filter((value) =>
      value.startsWith('invoice-'),
    )) {
      resources.push({
        accountId: 'alice',
        endpoint: `${origin}/api/invoices`,
        resourceId: id,
        marker: 'alice@test.local',
        foundAt: new Date().toISOString(),
      });
    }
    assert.ok(resources.some((resource) => resource.resourceId === 'note-1'));
    assert.ok(resources.some((resource) => resource.resourceId === 'invoice-1'));
    workspace.saveResources(resources);

    // 3) Generate and run contextual scenarios.
    const scenarios = generateScenarios({ inventory, accounts: config.accounts });
    assert.ok(scenarios.length > 0);
    const deps: TestDependencies = {
      client,
      accounts: manager,
      inventory,
      evidence: new EvidenceStore(workspace.ensureEvidenceDir()),
    };
    const output = await runScenarios(deps, { scenarios, resources });
    workspace.saveInventory(inventory);
    workspace.saveScenarios(scenarios);
    workspace.appendTestResults(output.results);
    for (const finding of output.findings) workspace.upsertFinding(finding);

    const resultFor = (kind: string, normalizedPath: string) => {
      const scenario = scenarios.find(
        (candidate) =>
          candidate.kind === kind &&
          candidate.endpointIds.some(
            (endpointId) => inventory.endpoint(endpointId)?.normalizedPath === normalizedPath,
          ),
      );
      assert.ok(scenario, `expected a ${kind} scenario for ${normalizedPath}`);
      const result = output.results.find((candidate) => candidate.scenarioId === scenario.id);
      assert.ok(result, `expected a result for ${kind} on ${normalizedPath}`);
      return { scenario, result };
    };

    const notesIdor = resultFor('idor-bola', '/api/notes/{id}');
    assert.equal(notesIdor.result.outcome, 'potential');
    assert.ok(notesIdor.result.evidenceIds.length > 0);

    const invoicesIdor = resultFor('idor-bola', '/api/invoices/{id}');
    assert.equal(invoicesIdor.result.outcome, 'secure');

    const bfla = resultFor('bfla', '/admin/users');
    assert.equal(bfla.result.outcome, 'potential');

    const idorFinding = output.findings.find((finding) => finding.category === 'idor-bola');
    assert.ok(idorFinding, 'expected an IDOR hypothesis finding');
    assert.equal(idorFinding.status, 'hypothesis');
    assert.ok(
      idorFinding.endpoint.includes('/api/notes/{id}') || idorFinding.endpoint.includes('notes'),
    );
    assert.ok(idorFinding.evidenceIds.length > 0);
    assert.ok(output.findings.some((finding) => finding.category === 'bfla'));

    // 4) Validate the IDOR hypothesis by reproducing it twice.
    const validation = await validateFinding({
      finding: idorFinding,
      scenario: notesIdor.scenario,
      deps,
      resources,
      repeats: 2,
    });
    assert.equal(validation.finding.status, 'confirmed');
    assert.equal(validation.record.reproducible, true);
    workspace.upsertFinding(validation.finding);

    // 5) Evidence on disk must be redacted and integrity-verifiable.
    const storedEvidence = validation.finding.evidenceIds.map((id) => deps.evidence.load(id));
    const serializedEvidence = JSON.stringify(storedEvidence);
    for (const secret of ['token-alice', 'token-bob', 'token-admin']) {
      assert.ok(!serializedEvidence.includes(secret), `evidence leaked ${secret}`);
    }
    for (const record of storedEvidence) {
      assert.equal(deps.evidence.verify(record.id), true);
    }

    // 6) Reporting renders a professional, secret-free report.
    const markdown = renderMarkdown({
      finding: validation.finding,
      evidence: storedEvidence,
      program: { name: config.program.name },
    });
    assert.match(markdown, /## Steps to reproduce/);
    assert.match(markdown, /## Evidence/);
    assert.match(markdown, /## Suggested remediation/);
    for (const secret of ['token-alice', 'token-bob', 'token-admin']) {
      assert.ok(!markdown.includes(secret), `report leaked ${secret}`);
    }

    // 7) Scope enforcement: an out-of-scope host is refused before any request.
    await assert.rejects(
      client.request({ method: 'GET', url: 'https://example.com/should-not-be-called' }),
      ScopeViolationError,
    );
  });
});
