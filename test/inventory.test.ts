import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { Inventory, normalizeEndpointUrl, parseCsv } from '../src/inventory.ts';

describe('endpoint normalization', () => {
  it('parameterises numeric and UUID path segments and keeps query params', () => {
    const normalized = normalizeEndpointUrl(
      'https://app.example.com/api/users/123/orders/550e8400-e29b-41d4-a716-446655440000?page=2&q=x',
    );
    assert.equal(normalized.host, 'app.example.com');
    assert.equal(normalized.normalizedPath, '/api/users/{id}/orders/{id2}');
    assert.deepEqual(
      normalized.params.map((param) => `${param.location}:${param.name}`),
      ['path:id', 'path:id2', 'query:page', 'query:q'],
    );
  });
});

describe('inventory', () => {
  it('deduplicates endpoints by method, host and normalized path', () => {
    const inventory = new Inventory();
    const first = inventory.addEndpoint({
      method: 'GET',
      url: 'https://app.example.com/api/notes/1',
      source: 'crawl',
    });
    const second = inventory.addEndpoint({
      method: 'GET',
      url: 'https://app.example.com/api/notes/2',
      source: 'har',
      params: [{ name: 'q', location: 'query' }],
    });
    assert.equal(first.id, second.id);
    assert.equal(inventory.endpoints().length, 1);
    assert.ok(second.params.some((param) => param.name === 'q'));
  });

  it('creates features, links endpoints and tracks lifecycle state', () => {
    const inventory = new Inventory();
    const endpoint = inventory.addEndpoint({
      method: 'PATCH',
      url: 'https://app.example.com/sessions/1/acl',
      source: 'openapi',
    });
    const feature = inventory.addFeature({
      name: 'Session ACL',
      description: 'Change who can see a session',
      endpointId: endpoint.id,
      method: 'PATCH',
      authRequired: 'session',
      requiredRole: 'owner',
    });
    inventory.linkFeatureEndpoint(feature.id, endpoint.id);
    assert.equal(inventory.endpointForFeature(feature)?.id, endpoint.id);
    assert.deepEqual(endpoint.featureIds, [feature.id]);

    inventory.setTestingStatus(feature.id, 'in_progress');
    inventory.setValidationStatus(feature.id, 'hypothesis');
    inventory.addPotentialFinding(feature.id, 'FD-1');
    inventory.addEvidenceRef(feature.id, 'EV-1');
    const updated = inventory.feature(feature.id);
    assert.equal(updated?.testingStatus, 'in_progress');
    assert.equal(updated?.validationStatus, 'hypothesis');
    assert.deepEqual(updated?.potentialFindings, ['FD-1']);
    assert.deepEqual(updated?.evidenceRefs, ['EV-1']);
  });

  it('deduplicates features by name and endpoint', () => {
    const inventory = new Inventory();
    const a = inventory.addFeature({ name: 'Notes list' });
    const b = inventory.addFeature({ name: 'notes list', tags: ['api'] });
    assert.equal(a.id, b.id);
    assert.deepEqual(b.tags, ['api']);
  });

  it('computes statistics', () => {
    const inventory = new Inventory();
    inventory.addEndpoint({ method: 'GET', url: 'https://a.example.com/x', source: 'crawl' });
    inventory.addEndpoint({ method: 'POST', url: 'https://a.example.com/x', source: 'crawl' });
    const f = inventory.addFeature({ name: 'X' });
    inventory.setTestingStatus(f.id, 'tested');
    const stats = inventory.stats();
    assert.equal(stats.endpoints, 2);
    assert.equal(stats.features, 1);
    assert.equal(stats.byTestingStatus.tested, 1);
    assert.equal(stats.endpointsByMethod.GET, 1);
    assert.equal(stats.endpointsByMethod.POST, 1);
  });

  it('round-trips through JSON', () => {
    const inventory = new Inventory();
    const endpoint = inventory.addEndpoint({
      method: 'GET',
      url: 'https://app.example.com/api/items/5',
      source: 'har',
    });
    inventory.addFeature({ name: 'Items', endpointId: endpoint.id, tags: ['api'] });
    const restored = Inventory.fromJson(inventory.toJson());
    assert.equal(restored.features().length, 1);
    assert.equal(restored.endpoints().length, 1);
    assert.equal(restored.features()[0]?.name, 'Items');
  });

  it('round-trips through CSV with a base URL', () => {
    const inventory = new Inventory();
    const endpoint = inventory.addEndpoint({
      method: 'GET',
      url: 'https://app.example.com/api/items/5',
      source: 'openapi',
    });
    const feature = inventory.addFeature({
      name: 'Item detail',
      description: 'Read one item',
      endpointId: endpoint.id,
      method: 'GET',
      authRequired: 'token',
      requiredRole: 'user',
      tags: ['api', 'read'],
    });
    inventory.addEvidenceRef(feature.id, 'EV-1');
    const csv = inventory.toCsv();
    const restored = new Inventory();
    const result = restored.importCsv(csv, { baseUrl: 'https://app.example.com' });
    assert.equal(result.imported, 1);
    assert.equal(restored.features().length, 1);
    const restoredFeature = restored.features()[0];
    assert.equal(restoredFeature?.name, 'Item detail');
    assert.equal(restoredFeature?.requiredRole, 'user');
    assert.deepEqual(restoredFeature?.tags.sort(), ['api', 'read']);
    assert.deepEqual(restoredFeature?.evidenceRefs, ['EV-1']);
    assert.equal(restored.endpoints().length, 1);
  });

  it('parses RFC 4180 CSV including quoted commas and newlines', () => {
    const rows = parseCsv('a,b\n"x,1","line\nbreak"\n');
    assert.deepEqual(rows, [
      ['a', 'b'],
      ['x,1', 'line\nbreak'],
    ]);
  });
});
