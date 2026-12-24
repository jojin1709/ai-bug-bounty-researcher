import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { ConfigError, defaultConfig, loadConfig, validateConfig } from '../src/config.ts';

const minimal = {
  program: { name: 'Test Program' },
  scope: { include: ['https://app.example.com'] },
};

describe('configuration', () => {
  it('applies safe defaults to a minimal config', () => {
    const config = validateConfig(minimal);
    assert.equal(config.program.name, 'Test Program');
    assert.equal(config.mode, 'semi-autonomous');
    assert.deepEqual(config.accounts, []);
    assert.deepEqual(config.requireApprovalForMethods, ['DELETE', 'PUT', 'PATCH']);
    assert.equal(config.version, 1);
  });

  it('accepts a full config', () => {
    const config = validateConfig({
      version: 1,
      program: {
        name: 'Full',
        platform: 'hackerone',
        policyUrl: 'https://example.com/policy',
        contact: 'security@example.com',
      },
      scope: {
        include: ['https://app.example.com', '*.api.example.com'],
        exclude: ['https://app.example.com/blog'],
        allowedMethods: ['GET', 'POST'],
        maxRedirects: 1,
        rateLimit: { requestsPerSecond: 5, maxConcurrent: 2, minDelayMs: 100 },
      },
      accounts: [
        {
          id: 'userA',
          label: 'User A',
          role: 'user',
          username: 'a@test.local',
          secrets: { tokenEnv: 'BBR_USERA_TOKEN' },
        },
      ],
      mode: 'security-testing',
      requireApprovalForMethods: ['DELETE'],
    });
    assert.equal(config.scope.rateLimit?.requestsPerSecond, 5);
    assert.equal(config.accounts[0]?.secrets.tokenEnv, 'BBR_USERA_TOKEN');
    assert.equal(config.mode, 'security-testing');
    assert.deepEqual(config.requireApprovalForMethods, ['DELETE']);
  });

  it('rejects literal secrets masquerading as environment variable names', () => {
    assert.throws(
      () =>
        validateConfig({
          ...minimal,
          accounts: [{ id: 'a', label: 'A', role: 'user', secrets: { passwordEnv: 'hunter2' } }],
        }),
      ConfigError,
    );
    assert.throws(
      () =>
        validateConfig({
          ...minimal,
          accounts: [{ id: 'a', label: 'A', role: 'user', secrets: { tokenEnv: 'Bearer abc123' } }],
        }),
      /environment variable NAME/,
    );
  });

  it('rejects duplicate account ids', () => {
    assert.throws(
      () =>
        validateConfig({
          ...minimal,
          accounts: [
            { id: 'a', label: 'A', role: 'user', secrets: { tokenEnv: 'A_TOKEN' } },
            { id: 'a', label: 'B', role: 'user', secrets: { tokenEnv: 'B_TOKEN' } },
          ],
        }),
      /duplicate account/,
    );
  });

  it('rejects an empty scope, bad modes and bad rate limits', () => {
    assert.throws(() => validateConfig({ ...minimal, scope: { include: [] } }), /at least one/);
    assert.throws(() => validateConfig({ ...minimal, mode: 'yolo' }), /mode/);
    assert.throws(
      () =>
        validateConfig({
          ...minimal,
          scope: { include: ['https://a.example.com'], rateLimit: { requestsPerSecond: 0 } },
        }),
      /requestsPerSecond/,
    );
    assert.throws(
      () =>
        validateConfig({
          ...minimal,
          scope: { include: ['https://a.example.com'], allowedMethods: ['TRACE'] },
        }),
      /unsupported method/,
    );
  });

  it('rejects malformed documents', () => {
    assert.throws(() => validateConfig(null), ConfigError);
    assert.throws(() => validateConfig({}), ConfigError);
    assert.throws(
      () => validateConfig({ program: {}, scope: { include: ['https://a'] } }),
      /program.name/,
    );
  });

  it('defaultConfig is itself valid', () => {
    const config = validateConfig(defaultConfig('Example'));
    assert.equal(config.program.name, 'Example');
  });

  it('loadConfig reports a missing file', () => {
    assert.throws(() => loadConfig('C:/definitely/not/here.json'), /not found/);
  });
});
