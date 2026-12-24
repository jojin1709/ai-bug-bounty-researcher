import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { redactBody, redactHeaders, redactJson, redactText, redactUrl } from '../src/redact.ts';

describe('credential redaction', () => {
  it('redacts sensitive headers case-insensitively and keeps harmless ones', () => {
    const headers = redactHeaders({
      Authorization: 'Bearer abcdefghijklmnop',
      Cookie: 'session=supersecret',
      'Set-Cookie': 'sid=1',
      'X-Api-Key': 'key-123456789',
      'Content-Type': 'application/json',
      'X-Request-Id': 'req-42',
    });
    assert.equal(headers.Authorization, '[REDACTED:header]');
    assert.equal(headers.Cookie, '[REDACTED:header]');
    assert.equal(headers['Set-Cookie'], '[REDACTED:header]');
    assert.equal(headers['X-Api-Key'], '[REDACTED:header]');
    assert.equal(headers['Content-Type'], 'application/json');
    assert.equal(headers['X-Request-Id'], 'req-42');
  });

  it('redacts JSON body fields by name', () => {
    const body = redactBody(
      JSON.stringify({
        email: 'a@test.local',
        password: 'hunter2',
        nested: { access_token: 'tok', note: 'keep me' },
        items: [{ secret: 'x' }],
      }),
    );
    assert.ok(body);
    const parsed = JSON.parse(body) as Record<string, unknown>;
    assert.equal(parsed.password, '[REDACTED:field]');
    assert.equal(parsed.email, 'a@test.local');
    assert.equal((parsed.nested as Record<string, unknown>).access_token, '[REDACTED:field]');
    assert.equal((parsed.nested as Record<string, unknown>).note, 'keep me');
    assert.equal(
      ((parsed.items as Array<Record<string, unknown>>)[0] ?? {}).secret,
      '[REDACTED:field]',
    );
  });

  it('redacts form bodies', () => {
    const body = redactBody('username=alice&password=hunter2&remember=1');
    assert.ok(body);
    assert.ok(
      body.includes('password=%5BREDACTED%3Afield%5D') ||
        body.includes('password=[REDACTED:field]'),
    );
    assert.ok(!body.includes('hunter2'));
    assert.ok(body.includes('username=alice'));
  });

  it('redacts URL query secrets and userinfo', () => {
    const url = redactUrl('https://user:pass@app.example.com/cb?access_token=abc123&page=2');
    assert.ok(!url.includes('pass'));
    assert.ok(!url.includes('abc123'));
    assert.ok(url.includes('page=2'));
  });

  it('redacts bearer tokens, JWTs, AWS keys and private keys in free text', () => {
    const jwt =
      'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
    const text = redactText(
      `Authorization: Bearer abcdefghijklmnop; jwt=${jwt}; aws=AKIAIOSFODNN7EXAMPLE; -----BEGIN PRIVATE KEY-----\nMIIBVQ==\n-----END PRIVATE KEY-----`,
    );
    assert.ok(!text.includes('abcdefghijklmnop'));
    assert.ok(!text.includes(jwt));
    assert.ok(!text.includes('AKIAIOSFODNN7EXAMPLE'));
    assert.ok(!text.includes('MIIBVQ=='));
    assert.ok(text.includes('[REDACTED:bearer]'));
  });

  it('does not redact UUIDs or lowercase hex hashes (evidence must stay useful)', () => {
    const uuid = '550e8400-e29b-41d4-a716-446655440000';
    const sha = '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08';
    const text = redactText(`uuid=${uuid} sha256=${sha}`);
    assert.ok(text.includes(uuid));
    assert.ok(text.includes(sha));
  });

  it('redacts nested values recursively without mutating input', () => {
    const input = { token: 'abc', list: ['keep', 'also keep'] };
    const output = redactJson(input) as Record<string, unknown>;
    assert.equal(output.token, '[REDACTED:field]');
    assert.deepEqual(output.list, ['keep', 'also keep']);
    assert.equal(input.token, 'abc');
  });
});
