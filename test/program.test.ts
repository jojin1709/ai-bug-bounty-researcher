import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { main } from '../src/cli.ts';

interface CreatedConfig {
  program: { name: string; platform?: string };
  scope: { include: string[]; exclude?: string[]; rateLimit?: { requestsPerSecond: number } };
  userAgent?: string;
  request?: { headers?: Record<string, string> };
}

describe('program create from details JSON (OpenCode intake path)', () => {
  it('creates a validated workspace + brief from pasted program details, without token values', async () => {
    const root = mkdtempSync(join(tmpdir(), 'bbr-program-'));
    try {
      const detailsPath = join(root, 'details.json');
      writeFileSync(
        detailsPath,
        JSON.stringify({
          name: 'Example Program',
          platform: 'Intigriti',
          baseUrl: 'https://app.example.com',
          description: 'Example description.',
          assetsInScope: 'https://app.example.com\nhttps://api.example.com',
          assetsOutOfScope: 'https://app.example.com/out-of-scope',
          maxRequestsPerSecond: 5,
          userAgent: 'BBR-Researcher/0.1',
          headerName: 'X-Example-Username',
          headerValue: 'researcher-1',
          rulesOfEngagement: 'Stay in scope.',
          bounties: 'Low $10 · High $500',
          credentialsNote: 'Self-register a test account.',
          accounts: [
            {
              id: 'userA',
              label: 'User A',
              role: 'user',
              username: 'a@example.test',
              tokenEnv: 'BBR_USERA_TOKEN',
            },
          ],
        }),
        'utf8',
      );
      const dir = join(root, 'ws');
      const code = await main(['program', 'create', dir, '--file', detailsPath]);
      assert.equal(code, 0);

      const config = JSON.parse(readFileSync(join(dir, 'bbr.json'), 'utf8')) as CreatedConfig;
      assert.equal(config.program.name, 'Example Program');
      assert.equal(config.program.platform, 'Intigriti');
      assert.deepEqual(config.scope.include, [
        'https://app.example.com',
        'https://api.example.com',
      ]);
      assert.deepEqual(config.scope.exclude, ['https://app.example.com/out-of-scope']);
      assert.equal(config.scope.rateLimit?.requestsPerSecond, 5);
      assert.equal(config.userAgent, 'BBR-Researcher/0.1');
      assert.equal(config.request?.headers?.['X-Example-Username'], 'researcher-1');

      const brief = JSON.parse(readFileSync(join(dir, '.bbr', 'program-brief.json'), 'utf8')) as {
        description?: string;
        assetsInScope?: string[];
      };
      assert.equal(brief.description, 'Example description.');
      assert.equal(brief.assetsInScope?.length, 2);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });

  it('rejects details files that contain token values', async () => {
    const root = mkdtempSync(join(tmpdir(), 'bbr-program-'));
    try {
      const detailsPath = join(root, 'details.json');
      writeFileSync(
        detailsPath,
        JSON.stringify({
          name: 'Bad Program',
          baseUrl: 'https://app.example.com',
          accounts: [{ id: 'userA', username: 'a@example.test', token: 'should-not-be-stored' }],
        }),
        'utf8',
      );
      const dir = join(root, 'ws');
      const code = await main(['program', 'create', dir, '--file', detailsPath]);
      assert.equal(code, 1);
      assert.equal(existsSync(join(dir, 'bbr.json')), false);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  });
});
