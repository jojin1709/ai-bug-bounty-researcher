/**
 * Runnable end-to-end demo.
 *
 * Starts the intentionally vulnerable mock program on 127.0.0.1, discovers it
 * through its OpenAPI document, registers Alice's resources, runs the IDOR and
 * BFLA scenarios, validates the IDOR finding, and prints a redacted report.
 * Everything is cleaned up afterwards.
 *
 * Run: npm run demo
 */

import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { startMockTarget } from './mock-target.ts';
import { AccountManager } from '../../src/accounts.ts';
import { AuditLog } from '../../src/audit.ts';
import { discoverFromOpenApi } from '../../src/api-discovery.ts';
import { extractResourceIds } from '../../src/authorization.ts';
import { validateConfig } from '../../src/config.ts';
import { EvidenceStore } from '../../src/evidence.ts';
import { AutoApproveGate, SafeHttpClient } from '../../src/http.ts';
import { renderMarkdown } from '../../src/reporting.ts';
import { generateScenarios } from '../../src/scenarios.ts';
import { runScenarios } from '../../src/testing.ts';
import { validateFinding } from '../../src/validation.ts';
import { Workspace } from '../../src/workspace.ts';
import type { ResourceRecord } from '../../src/models.ts';

async function main(): Promise<void> {
  const server = await startMockTarget();
  const workspaceDir = mkdtempSync(join(tmpdir(), 'bbr-demo-'));
  try {
    console.log(`Mock program: ${server.origin}`);
    console.log(`Temporary workspace: ${workspaceDir}\n`);

    const config = validateConfig({
      version: 1,
      program: { name: 'Mock Bug Bounty Program' },
      scope: {
        include: [server.origin],
        rateLimit: { requestsPerSecond: 100, maxConcurrent: 2 },
      },
      accounts: [
        {
          id: 'alice',
          label: 'Alice',
          role: 'user',
          username: 'alice@test.local',
          secrets: { tokenEnv: 'DEMO_ALICE_TOKEN' },
        },
        {
          id: 'bob',
          label: 'Bob',
          role: 'user',
          username: 'bob@test.local',
          secrets: { tokenEnv: 'DEMO_BOB_TOKEN' },
        },
        {
          id: 'admin',
          label: 'Admin',
          role: 'admin',
          username: 'admin@test.local',
          secrets: { tokenEnv: 'DEMO_ADMIN_TOKEN' },
        },
      ],
      mode: 'security-testing',
      requireApprovalForMethods: ['DELETE', 'PUT', 'PATCH'],
    });
    const workspace = Workspace.init(workspaceDir, config);
    const manager = new AccountManager(config.accounts, {
      DEMO_ALICE_TOKEN: 'token-alice',
      DEMO_BOB_TOKEN: 'token-bob',
      DEMO_ADMIN_TOKEN: 'token-admin',
    });
    const client = new SafeHttpClient({
      scope: config.scope,
      audit: new AuditLog(join(workspaceDir, 'audit.log')),
      approvalGate: new AutoApproveGate(),
    });
    const inventory = workspace.inventory();

    const specResponse = await client.request({
      method: 'GET',
      url: `${server.origin}/openapi.json`,
    });
    const discovered = discoverFromOpenApi(JSON.parse(specResponse.body) as unknown, server.origin);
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
    const stats = inventory.stats();
    console.log(`Discovery: ${stats.endpoints} endpoints, ${stats.features} features indexed.\n`);

    const resources: ResourceRecord[] = [];
    const aliceHeaders = manager.resolve('alice').authHeaders;
    const notes = await client.request({
      method: 'GET',
      url: `${server.origin}/api/notes`,
      headers: aliceHeaders,
      accountId: 'alice',
    });
    for (const id of extractResourceIds(notes.body).filter((value) => value.startsWith('note-'))) {
      resources.push({
        accountId: 'alice',
        endpoint: `${server.origin}/api/notes`,
        resourceId: id,
        marker: 'alice@test.local',
        foundAt: new Date().toISOString(),
      });
    }
    const invoices = await client.request({
      method: 'GET',
      url: `${server.origin}/api/invoices`,
      headers: aliceHeaders,
      accountId: 'alice',
    });
    for (const id of extractResourceIds(invoices.body).filter((value) =>
      value.startsWith('invoice-'),
    )) {
      resources.push({
        accountId: 'alice',
        endpoint: `${server.origin}/api/invoices`,
        resourceId: id,
        marker: 'alice@test.local',
        foundAt: new Date().toISOString(),
      });
    }
    console.log(`Registered ${resources.length} resources owned by alice.\n`);

    const evidence = new EvidenceStore(workspace.ensureEvidenceDir());
    const deps = { client, accounts: manager, inventory, evidence };
    const scenarios = generateScenarios({ inventory, accounts: config.accounts }).filter(
      (scenario) => scenario.kind === 'idor-bola' || scenario.kind === 'bfla',
    );
    const output = await runScenarios(deps, { scenarios, resources });
    for (const result of output.results) {
      console.log(`[${result.outcome}] ${result.summary}`);
    }
    console.log('');

    const idorFinding = output.findings.find((finding) => finding.category === 'idor-bola');
    if (!idorFinding) {
      console.log('No IDOR hypothesis was produced (unexpected for the mock program).');
      return;
    }
    const idorScenario = scenarios.find(
      (scenario) =>
        scenario.kind === 'idor-bola' &&
        scenario.endpointIds.some(
          (endpointId) => inventory.endpoint(endpointId)?.normalizedPath === '/api/notes/{id}',
        ),
    );
    const validation = await validateFinding({
      finding: idorFinding,
      ...(idorScenario ? { scenario: idorScenario } : {}),
      deps,
      resources,
      repeats: 2,
    });
    console.log(
      `Validation: ${validation.finding.status} (confidence ${validation.record.confidence}/100, reproducible=${validation.record.reproducible})\n`,
    );

    const report = renderMarkdown({
      finding: validation.finding,
      evidence: validation.finding.evidenceIds.map((id) => evidence.load(id)),
      program: { name: config.program.name },
    });
    console.log('--- generated report (redacted) ---');
    console.log(report);
  } finally {
    await server.close();
    rmSync(workspaceDir, { recursive: true, force: true });
  }
}

await main();
