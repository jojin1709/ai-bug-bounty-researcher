import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Inventory } from '../src/inventory.ts';
import { generateScenarios } from '../src/scenarios.ts';
import type { AccountProfile } from '../src/models.ts';

function buildInventory(): Inventory {
  const inventory = new Inventory();
  const notes = inventory.addEndpoint({
    method: 'GET',
    url: 'https://app.example.com/api/notes/1',
    source: 'openapi',
    auth: 'token',
  });
  inventory.addFeature({ name: 'Session notes', endpointId: notes.id, method: 'GET' });
  const acl = inventory.addEndpoint({
    method: 'PATCH',
    url: 'https://app.example.com/api/sessions/1/acl',
    source: 'openapi',
    auth: 'session',
  });
  inventory.addFeature({
    name: 'Session ACL',
    endpointId: acl.id,
    method: 'PATCH',
    requiredRole: 'owner',
  });
  inventory.addEndpoint({
    method: 'GET',
    url: 'https://app.example.com/admin/users',
    source: 'openapi',
    auth: 'token',
  });
  inventory.addEndpoint({
    method: 'POST',
    url: 'https://app.example.com/api/transfer',
    source: 'openapi',
    auth: 'token',
  });
  inventory.addEndpoint({
    method: 'GET',
    url: 'https://app.example.com/api/search?q=x',
    source: 'openapi',
  });
  inventory.addEndpoint({
    method: 'GET',
    url: 'https://app.example.com/api/session',
    source: 'openapi',
  });
  inventory.addEndpoint({
    method: 'GET',
    url: 'https://app.example.com/oauth/callback?redirect_uri=x',
    source: 'openapi',
  });
  inventory.addEndpoint({
    method: 'POST',
    url: 'https://app.example.com/webhooks/inbound',
    source: 'openapi',
  });
  return inventory;
}

const accounts: AccountProfile[] = [
  {
    id: 'userA',
    label: 'User A',
    role: 'user',
    username: 'a@test.local',
    secrets: { tokenEnv: 'A_TOKEN' },
  },
  {
    id: 'userB',
    label: 'User B',
    role: 'user',
    username: 'b@test.local',
    secrets: { tokenEnv: 'B_TOKEN' },
  },
  {
    id: 'admin',
    label: 'Admin',
    role: 'admin',
    username: 'admin@test.local',
    secrets: { tokenEnv: 'ADMIN_TOKEN' },
  },
];

describe('scenario generation', () => {
  const inventory = buildInventory();
  const scenarios = generateScenarios({ inventory, accounts });
  const kinds = new Set(scenarios.map((scenario) => scenario.kind));

  it('derives contextual scenarios from the inventory', () => {
    for (const expected of [
      'idor-bola',
      'bfla',
      'privilege-escalation',
      'business-logic',
      'race-condition',
      'input-validation',
      'session-security',
      'oauth',
      'webhook',
      'method-tampering',
    ] as const) {
      assert.ok(kinds.has(expected), `expected a ${expected} scenario`);
    }
  });

  it('never duplicates a scenario for the same kind and endpoints', () => {
    const keys = scenarios.map(
      (scenario) => `${scenario.kind}|${[...scenario.endpointIds].sort().join(',')}`,
    );
    assert.equal(new Set(keys).size, keys.length);
    assert.equal(generateScenarios({ inventory, accounts }).length, scenarios.length);
  });

  it('includes all account ids for authorization scenarios and priorities', () => {
    const idor = scenarios.find((scenario) => scenario.kind === 'idor-bola');
    assert.ok(idor);
    assert.deepEqual(idor.accountIds, ['userA', 'userB', 'admin']);
    assert.equal(idor.priority, 5);
    assert.ok(idor.steps.length > 0);
    assert.ok(idor.secureBehavior.length > 0);
    assert.ok(idor.riskIfVulnerable.length > 0);
  });

  it('creates a cross-feature chain scenario when related features exist', () => {
    const chain = scenarios.find((scenario) => scenario.endpointIds.length === 2);
    assert.ok(chain, 'expected a chained scenario');
    assert.match(chain.title, /Chained/);
  });

  it('marks destructive and approval-requiring scenarios', () => {
    const race = scenarios.find((scenario) => scenario.kind === 'race-condition');
    assert.ok(race);
    assert.equal(race.destructive, true);
    assert.equal(race.approvalRequired, true);
  });
});
