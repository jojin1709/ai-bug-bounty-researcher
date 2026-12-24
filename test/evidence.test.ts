import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { EvidenceStore, sanitizeExchange } from '../src/evidence.ts';

describe('evidence handling', () => {
  it('redacts before persisting, hashes, indexes and verifies', () => {
    const dir = mkdtempSync(join(tmpdir(), 'bbr-evidence-'));
    try {
      const store = new EvidenceStore(join(dir, 'evidence'));
      const record = store.save({
        request: {
          method: 'GET',
          url: 'https://app.example.com/api/notes/1?access_token=abc123',
          headers: { authorization: 'Bearer super-secret-token', accept: 'application/json' },
          body: JSON.stringify({ password: 'hunter2', keep: 'me' }),
        },
        response: {
          status: 200,
          headers: { 'set-cookie': 'sid=1', 'content-type': 'application/json' },
          body: JSON.stringify({ owner: 'alice@test.local', access_token: 'tok-999' }),
        },
        notes: 'IDOR proof',
        findingId: 'FD-1',
        scenarioId: 'S-1',
      });
      const serialized = JSON.stringify(record);
      assert.ok(!serialized.includes('super-secret-token'));
      assert.ok(!serialized.includes('hunter2'));
      assert.ok(!serialized.includes('tok-999'));
      assert.ok(!serialized.includes('abc123'));
      assert.equal(record.request.headers.authorization, '[REDACTED:header]');
      assert.equal(record.request.headers.accept, 'application/json');
      assert.equal(record.response.headers['set-cookie'], '[REDACTED:header]');

      assert.equal(store.verify(record.id), true);
      assert.equal(store.list().length, 1);
      assert.equal(store.list()[0]?.findingId, 'FD-1');
      assert.equal(store.forFinding('FD-1').length, 1);

      const path = join(dir, 'evidence', `${record.id}.json`);
      const tampered = JSON.parse(readFileSync(path, 'utf8')) as { response: { body: string } };
      tampered.response.body = 'tampered';
      writeFileSync(path, JSON.stringify(tampered));
      assert.equal(store.verify(record.id), false);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('does not mutate the caller input when sanitizing', () => {
    const request = {
      method: 'GET',
      url: 'https://app.example.com/?token=abc',
      headers: { authorization: 'Bearer xyz' },
      body: '{"secret":"s"}',
    };
    const response = { status: 200, headers: { 'set-cookie': 'a=1' }, body: '{"token":"t"}' };
    const sanitized = sanitizeExchange({ request, response });
    assert.equal(request.headers.authorization, 'Bearer xyz');
    assert.equal(response.headers['set-cookie'], 'a=1');
    assert.equal(sanitized.request.headers.authorization, '[REDACTED:header]');
  });
});
