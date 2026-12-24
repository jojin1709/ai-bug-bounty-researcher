import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { startWebServer } from '../src/web.ts';

describe('web dashboard', () => {
  it('requires login, creates a program without persisting tokens, and runs scope check', async () => {
    const root = mkdtempSync(join(tmpdir(), 'bbr-web-'));
    const handle = await startWebServer({
      rootDir: root,
      username: 'admin',
      password: 'admin123',
      port: 0,
    });
    try {
      const unauthenticated = await fetch(`${handle.url}/api/programs`);
      assert.equal(unauthenticated.status, 401);

      const home = await fetch(`${handle.url}/`, { redirect: 'manual' });
      assert.equal(home.status, 302);
      assert.equal(home.headers.get('location'), '/login');

      const wrongLogin = await fetch(`${handle.url}/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ username: 'admin', password: 'wrong' }).toString(),
        redirect: 'manual',
      });
      assert.equal(wrongLogin.status, 401);

      const login = await fetch(`${handle.url}/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ username: 'admin', password: 'admin123' }).toString(),
        redirect: 'manual',
      });
      assert.equal(login.status, 302);
      const setCookie = login.headers.get('set-cookie') ?? '';
      assert.match(setCookie, /bbr_sess=/);
      const cookie = setCookie.split(';')[0] ?? '';
      const auth = { cookie, 'content-type': 'application/json' };

      const dashboard = await fetch(`${handle.url}/`, { headers: { cookie } });
      assert.equal(dashboard.status, 200);
      const dashboardHtml = await dashboard.text();
      assert.match(dashboardHtml, /Add program details/);
      assert.match(dashboardHtml, /Run agents/);

      const created = await fetch(`${handle.url}/api/programs`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({
          name: 'Test Program',
          baseUrl: 'http://127.0.0.1:51764',
          platform: 'Intigriti',
          description: 'Example program description for tests.',
          assetsInScope: 'http://127.0.0.1:51764\nhttp://127.0.0.1:51764/api',
          assetsOutOfScope: 'http://127.0.0.1:51764/out-of-scope',
          maxRequestsPerSecond: 5,
          userAgent: 'BBR-Test/1.0',
          headerName: 'X-Test-Username',
          headerValue: 'researcher-1',
          rulesOfEngagement: 'Stay in scope. Max 5 requests/sec.',
          bounties: 'Low $10 · High $500',
          credentialsNote: 'Self-register a test account.',
          accounts: [
            {
              id: 'userA',
              label: 'User A',
              role: 'user',
              username: 'alice@test.local',
              token: 'SECRET_TOKEN_VALUE_123',
            },
          ],
        }),
      });
      assert.equal(created.status, 201);
      const createdBody = (await created.json()) as { program: { id: string; name: string } };
      assert.equal(createdBody.program.name, 'Test Program');

      const configText = readFileSync(join(root, createdBody.program.id, 'bbr.json'), 'utf8');
      assert.match(configText, /BBR_USERA_TOKEN/);
      assert.ok(!configText.includes('SECRET_TOKEN_VALUE_123'));
      assert.match(configText, /out-of-scope/);
      assert.match(configText, /BBR-Test\/1\.0/);
      assert.match(configText, /X-Test-Username/);
      assert.match(configText, /"requestsPerSecond": 5/);

      const detail = await fetch(`${handle.url}/api/programs/${createdBody.program.id}`, {
        headers: { cookie },
      });
      assert.equal(detail.status, 200);
      const detailBody = (await detail.json()) as {
        program: { name: string };
        brief: { description?: string; assetsInScope?: string[] } | null;
        inventory: { features: number; endpoints: number };
      };
      assert.equal(detailBody.program.name, 'Test Program');
      assert.equal(detailBody.brief?.description, 'Example program description for tests.');
      assert.equal(detailBody.brief?.assetsInScope?.length, 2);
      assert.equal(detailBody.inventory.features, 0);

      const run = await fetch(`${handle.url}/api/programs/${createdBody.program.id}/run`, {
        method: 'POST',
        headers: auth,
        body: JSON.stringify({ action: 'scope' }),
      });
      assert.equal(run.status, 200);
      const runBody = (await run.json()) as { ok: boolean; stdout: string };
      assert.equal(runBody.ok, true);
      assert.match(runBody.stdout, /IN SCOPE/);
    } finally {
      await handle.close();
      rmSync(root, { recursive: true, force: true });
    }
  });
});
