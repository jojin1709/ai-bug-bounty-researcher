import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { AccountManager, MissingSecretError, loadSecretsFile } from '../src/accounts.ts';
import type { AccountProfile } from '../src/models.ts';

const accounts: AccountProfile[] = [
  {
    id: 'userA',
    label: 'User A',
    role: 'user',
    username: 'a@test.local',
    secrets: { tokenEnv: 'A_TOKEN', passwordEnv: 'A_PASSWORD' },
  },
  { id: 'userB', label: 'User B', role: 'user', secrets: { cookieEnv: 'B_COOKIE' } },
  { id: 'admin', label: 'Admin', role: 'admin', secrets: { tokenEnv: 'ADMIN_TOKEN' } },
];

describe('account management', () => {
  it('resolves bearer tokens and cookies from the environment', () => {
    const manager = new AccountManager(accounts, {
      A_TOKEN: 'secret-token',
      B_COOKIE: 'sid=abc; theme=dark',
      A_PASSWORD: 'hunter2',
    });
    assert.equal(manager.resolve('userA').authHeaders.authorization, 'Bearer secret-token');
    assert.equal(manager.resolve('userB').authHeaders.cookie, 'sid=abc; theme=dark');
    assert.equal(manager.password('userA'), 'hunter2');
    assert.equal(manager.role('admin'), 'admin');
  });

  it('keeps an already-prefixed bearer token intact', () => {
    const manager = new AccountManager([accounts[0] as AccountProfile], { A_TOKEN: 'Bearer xyz' });
    assert.equal(manager.resolve('userA').authHeaders.authorization, 'Bearer xyz');
  });

  it('reports the missing variable name but never a value', () => {
    const manager = new AccountManager(accounts, {});
    try {
      manager.resolve('userA');
      assert.fail('expected MissingSecretError');
    } catch (error) {
      assert.ok(error instanceof MissingSecretError);
      assert.match(error.message, /A_TOKEN/);
      assert.ok(!error.message.includes('hunter2'));
    }
  });

  it('does not require a password to resolve header-based auth', () => {
    const manager = new AccountManager([accounts[0] as AccountProfile], { A_TOKEN: 'x' });
    assert.doesNotThrow(() => manager.resolve('userA'));
    assert.throws(() => manager.password('userA'), MissingSecretError);
  });

  it('loads a gitignored secrets file and enforces permissions on POSIX', () => {
    const dir = mkdtempSync(join(tmpdir(), 'bbr-secrets-'));
    try {
      const path = join(dir, 'secrets.json');
      writeFileSync(path, JSON.stringify({ FILE_TOKEN: 'from-file' }), 'utf8');
      if (process.platform !== 'win32') {
        chmodSync(path, 0o644);
        assert.throws(() => loadSecretsFile(path), /too open/);
        chmodSync(path, 0o600);
      }
      const loaded = loadSecretsFile(path);
      assert.equal(loaded.FILE_TOKEN, 'from-file');
      const manager = new AccountManager(
        [{ id: 'x', label: 'X', role: 'user', secrets: { tokenEnv: 'FILE_TOKEN' } }],
        {},
        path,
      );
      assert.equal(manager.resolve('x').authHeaders.authorization, 'Bearer from-file');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('rejects a secrets file that is not an object of strings', () => {
    const dir = mkdtempSync(join(tmpdir(), 'bbr-secrets-'));
    try {
      const path = join(dir, 'secrets.json');
      writeFileSync(path, '[1,2]', 'utf8');
      if (process.platform !== 'win32') {
        chmodSync(path, 0o600);
      }
      assert.throws(() => loadSecretsFile(path), /JSON object/);
      writeFileSync(path, JSON.stringify({ A: 1 }), 'utf8');
      assert.throws(() => loadSecretsFile(path), /must be a string/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
