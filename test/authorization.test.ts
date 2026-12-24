import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  bodySimilarity,
  extractResourceIds,
  findOwnerMarker,
  hashBody,
  resourceDetailUrl,
} from '../src/authorization.ts';
import type { ResourceRecord } from '../src/models.ts';

describe('authorization helpers', () => {
  it('extracts id-like values from nested JSON', () => {
    const body = JSON.stringify({
      notes: [{ id: 'note-1', owner_id: 'u-1', title: 'x' }],
      total: 5,
      meta: { request_id: 'req-9' },
      items: ['a', 'b'],
    });
    const ids = extractResourceIds(body);
    assert.ok(ids.includes('note-1'));
    assert.ok(ids.includes('u-1'));
    assert.ok(ids.includes('req-9'));
    assert.ok(!ids.includes('5'));
    assert.ok(!ids.includes('x'));
  });

  it('returns nothing for non-JSON bodies', () => {
    assert.deepEqual(extractResourceIds('<html>nope</html>'), []);
  });

  it('finds owner markers case-insensitively', () => {
    assert.equal(
      findOwnerMarker('{"owner":"Alice@Test.local"}', ['alice@test.local']),
      'alice@test.local',
    );
    assert.equal(findOwnerMarker('{"owner":"bob"}', ['alice@test.local']), undefined);
    assert.equal(findOwnerMarker('anything', ['ab']), undefined);
  });

  it('scores similarity: identical is 1, unrelated is low', () => {
    const a = JSON.stringify({ id: 'note-1', owner: 'alice@test.local', title: 'Hello world' });
    assert.equal(bodySimilarity(a, a), 1);
    const different = JSON.stringify({ error: 'forbidden completely different page' });
    assert.ok(bodySimilarity(a, different) < 0.3);
  });

  it('ignores dynamic identifiers in similarity', () => {
    const a =
      '{"id":"550e8400-e29b-41d4-a716-446655440000","created":"2026-01-01T10:00:00Z","n":12345}';
    const b =
      '{"id":"550e8400-e29b-41d4-a716-446655440001","created":"2026-02-03T11:22:33Z","n":99999}';
    assert.equal(bodySimilarity(a, b), 1);
  });

  it('hashes bodies deterministically and derives detail URLs', () => {
    assert.equal(hashBody('x'), hashBody('x'));
    assert.notEqual(hashBody('x'), hashBody('y'));
    const resource: ResourceRecord = {
      accountId: 'a',
      endpoint: 'https://app.example.com/api/notes',
      resourceId: 'note-1',
      foundAt: new Date().toISOString(),
    };
    assert.equal(resourceDetailUrl(resource), 'https://app.example.com/api/notes/note-1');
    const detail: ResourceRecord = {
      ...resource,
      endpoint: 'https://app.example.com/api/notes/note-1',
    };
    assert.equal(resourceDetailUrl(detail), 'https://app.example.com/api/notes/note-1');
  });
});
