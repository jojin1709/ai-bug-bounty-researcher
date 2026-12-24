/**
 * Intentionally vulnerable mock application used by the integration tests.
 * It binds to 127.0.0.1 on an ephemeral port and is never exposed anywhere.
 */

import { createServer } from 'node:http';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { AddressInfo } from 'node:net';

interface User {
  id: string;
  email: string;
  role: 'user' | 'admin';
  token: string;
}

const USERS: User[] = [
  { id: 'u-alice', email: 'alice@test.local', role: 'user', token: 'token-alice' },
  { id: 'u-bob', email: 'bob@test.local', role: 'user', token: 'token-bob' },
  { id: 'u-admin', email: 'admin@test.local', role: 'admin', token: 'token-admin' },
];

const NOTES = [
  {
    id: 'note-1',
    ownerId: 'u-alice',
    owner: 'alice@test.local',
    title: 'Alice private note',
    body: 'alice secret content',
  },
  {
    id: 'note-2',
    ownerId: 'u-bob',
    owner: 'bob@test.local',
    title: 'Bob private note',
    body: 'bob secret content',
  },
];

const INVOICES = [{ id: 'invoice-1', ownerId: 'u-alice', owner: 'alice@test.local', amount: 4200 }];

function authenticate(req: IncomingMessage): User | undefined {
  const header = req.headers.authorization ?? '';
  const token = header.replace(/^Bearer\s+/i, '');
  return USERS.find((user) => user.token === token);
}

function json(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  res.writeHead(status, { 'content-type': 'application/json', ...headers });
  res.end(JSON.stringify(body));
}

function html(res: ServerResponse, status: number, body: string): void {
  res.writeHead(status, { 'content-type': 'text/html; charset=utf-8' });
  res.end(body);
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.from(chunk as Buffer));
  }
  return Buffer.concat(chunks).toString('utf8');
}

function openApiSpec(origin: string): unknown {
  return {
    openapi: '3.0.3',
    info: { title: 'Mock Bug Bounty Program', version: '1.0.0' },
    servers: [{ url: origin }],
    security: [{ bearerAuth: [] }],
    paths: {
      '/api/notes': { get: { summary: 'List notes' } },
      '/api/notes/{id}': {
        get: {
          summary: 'Get note',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        },
      },
      '/api/invoices': { get: { summary: 'List invoices' } },
      '/api/invoices/{id}': {
        get: {
          summary: 'Get invoice',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        },
      },
      '/admin/users': { get: { summary: 'Admin user list' } },
      '/api/search': {
        get: {
          summary: 'Search',
          security: [],
          parameters: [{ name: 'q', in: 'query', schema: { type: 'string' } }],
        },
      },
      '/redirect': {
        get: {
          summary: 'Redirect',
          security: [],
          parameters: [{ name: 'next', in: 'query', schema: { type: 'string' } }],
        },
      },
      '/api/session': { get: { summary: 'Session info', security: [] } },
      '/api/sessions/{id}/acl': {
        patch: {
          summary: 'Update session ACL',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        },
      },
    },
    components: { securitySchemes: { bearerAuth: { type: 'http', scheme: 'bearer' } } },
  };
}

async function handle(req: IncomingMessage, res: ServerResponse, origin: string): Promise<void> {
  const url = new URL(req.url ?? '/', origin);
  const path = url.pathname;
  const method = req.method ?? 'GET';
  const user = authenticate(req);

  if (method === 'GET' && path === '/') {
    html(
      res,
      200,
      `<html><body>
        <h1>Mock bug bounty program</h1>
        <a href="/api/notes">Notes</a>
        <a href="/api/invoices">Invoices</a>
        <a href="/admin/users">Admin</a>
        <a href="/api/search?q=hello">Search</a>
        <a href="/redirect?next=/dashboard">Redirect</a>
        <a href="/api/session">Session</a>
        <a href="/login">Login</a>
        <a href="/openapi.json">OpenAPI</a>
        <form action="/login" method="post">
          <input name="username" type="text">
          <input name="password" type="password">
        </form>
      </body></html>`,
    );
    return;
  }
  if (method === 'GET' && path === '/login') {
    html(
      res,
      200,
      '<form action="/login" method="post"><input name="username"><input name="password" type="password"></form>',
    );
    return;
  }
  if (method === 'POST' && path === '/login') {
    const body = new URLSearchParams(await readBody(req));
    const found = USERS.find((candidate) => candidate.email === body.get('username'));
    if (!found) {
      json(res, 401, { error: 'invalid credentials' });
      return;
    }
    res.writeHead(302, {
      location: '/',
      'set-cookie': 'session=demo-session; Path=/; HttpOnly; SameSite=Lax',
    });
    res.end();
    return;
  }
  if (method === 'GET' && path === '/openapi.json') {
    json(res, 200, openApiSpec(origin));
    return;
  }
  if (method === 'GET' && path === '/api/me') {
    if (!user) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    json(res, 200, { id: user.id, email: user.email, role: user.role });
    return;
  }
  if (method === 'GET' && path === '/api/notes') {
    if (!user) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    json(res, 200, { notes: NOTES.filter((note) => note.ownerId === user.id) });
    return;
  }
  if (method === 'GET' && path.startsWith('/api/notes/')) {
    if (!user) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    const id = path.split('/')[3];
    const note = NOTES.find((candidate) => candidate.id === id);
    if (!note) {
      json(res, 404, { error: 'not found' });
      return;
    }
    // VULNERABLE BY DESIGN: no ownership check (IDOR).
    json(res, 200, note);
    return;
  }
  if (method === 'GET' && path === '/api/invoices') {
    if (!user) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    json(res, 200, { invoices: INVOICES.filter((invoice) => invoice.ownerId === user.id) });
    return;
  }
  if (method === 'GET' && path.startsWith('/api/invoices/')) {
    if (!user) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    const id = path.split('/')[3];
    const invoice = INVOICES.find((candidate) => candidate.id === id);
    if (!invoice) {
      json(res, 404, { error: 'not found' });
      return;
    }
    // SECURE BY DESIGN: ownership enforced.
    if (invoice.ownerId !== user.id) {
      json(res, 403, { error: 'forbidden' });
      return;
    }
    json(res, 200, invoice);
    return;
  }
  if (method === 'GET' && path === '/admin/users') {
    if (!user) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    // VULNERABLE BY DESIGN: no role check (BFLA).
    json(res, 200, {
      users: USERS.map((candidate) => ({
        id: candidate.id,
        email: candidate.email,
        role: candidate.role,
      })),
    });
    return;
  }
  if (method === 'PATCH' && /^\/api\/sessions\/[^/]+\/acl$/.test(path)) {
    if (!user) {
      json(res, 401, { error: 'unauthorized' });
      return;
    }
    json(res, 200, { ok: true, session: path.split('/')[3], acl: 'owner' });
    return;
  }
  if (method === 'GET' && path === '/api/search') {
    const q = url.searchParams.get('q') ?? '';
    // VULNERABLE BY DESIGN: raw reflection (input handling).
    html(res, 200, `<html><body><p>Results for: ${q}</p></body></html>`);
    return;
  }
  if (method === 'GET' && path === '/redirect') {
    const next = url.searchParams.get('next') ?? '/';
    res.writeHead(302, { location: next });
    res.end();
    return;
  }
  if (method === 'GET' && path === '/api/session') {
    res.writeHead(200, {
      'content-type': 'application/json',
      // VULNERABLE BY DESIGN: session cookie without HttpOnly/Secure.
      'set-cookie': 'sid=demo123; Path=/; SameSite=Lax',
    });
    res.end(JSON.stringify({ session: 'active' }));
    return;
  }
  json(res, 404, { error: 'not found', path, method });
}

export interface MockServer {
  origin: string;
  close(): Promise<void>;
}

export async function startMockTarget(): Promise<MockServer> {
  let origin = '';
  const server = createServer((req, res) => {
    handle(req, res, origin).catch((error: unknown) => {
      res.writeHead(500, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ error: error instanceof Error ? error.message : String(error) }));
    });
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address() as AddressInfo;
  origin = `http://127.0.0.1:${address.port}`;
  return {
    origin,
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((error) => (error ? reject(error) : resolve())),
      ),
  };
}
