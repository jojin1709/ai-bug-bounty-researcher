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

const PAGE_CSS = `
  :root { color-scheme: light dark; --bg:#f5f5f7; --surface:#ffffff; --surface-2:#fafafa; --text:#1d1d1f; --muted:#6e6e73; --border:#e5e5ea; --accent:#0071e3; --accent-hover:#0077ed; --radius:16px; --shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.06); }
  @media (prefers-color-scheme: dark) { :root { --bg:#000000; --surface:#1c1c1e; --surface-2:#2c2c2e; --text:#f5f5f7; --muted:#98989d; --border:#38383a; --accent:#2997ff; --accent-hover:#409cff; --shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.5); } }
  * { box-sizing: border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  .topbar { position:sticky; top:0; z-index:10; display:flex; align-items:center; justify-content:space-between; gap:1rem; flex-wrap:wrap; padding:.8rem 1.25rem; background:var(--surface); border-bottom:1px solid var(--border); }
  .brand { font-size:1.05rem; font-weight:700; letter-spacing:-.01em; }
  .brand span { color:var(--muted); font-weight:500; }
  nav { display:flex; gap:.35rem; flex-wrap:wrap; }
  nav a { color:var(--text); text-decoration:none; font-size:.9rem; padding:.35rem .65rem; border-radius:999px; }
  nav a:hover { background:var(--surface-2); }
  nav a.primary { background:var(--accent); color:#fff; }
  nav a.primary:hover { background:var(--accent-hover); }
  .wrap { max-width:980px; margin:0 auto; padding:2.2rem 1.25rem 3rem; }
  .hero h1 { font-size:clamp(1.9rem,4vw,2.8rem); line-height:1.1; margin:0 0 .6rem; letter-spacing:-.02em; }
  .hero p { color:var(--muted); font-size:1.08rem; max-width:38rem; margin:0 0 1.6rem; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(205px,1fr)); gap:1rem; }
  .card { display:block; background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); box-shadow:var(--shadow); padding:1.1rem 1.15rem; text-decoration:none; color:var(--text); transition:transform .18s ease-out,border-color .18s ease-out; }
  .card:hover, .card:focus-visible { transform:translateY(-2px); border-color:var(--accent); }
  .card h2 { margin:0 0 .3rem; font-size:1.05rem; }
  .card p { margin:0; color:var(--muted); font-size:.92rem; }
  .panel { max-width:430px; margin:2rem auto; background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); box-shadow:var(--shadow); padding:1.6rem; }
  .panel h1 { margin:0 0 .4rem; font-size:1.5rem; letter-spacing:-.01em; }
  .panel p { color:var(--muted); margin:0 0 1.2rem; }
  label { display:block; font-size:.88rem; font-weight:600; margin:0 0 .35rem; }
  input { width:100%; padding:.65rem .8rem; margin:0 0 1rem; border:1px solid var(--border); border-radius:10px; background:var(--surface-2); color:var(--text); font:inherit; }
  input:focus-visible, a:focus-visible, button:focus-visible { outline:3px solid var(--accent); outline-offset:2px; }
  button { width:100%; padding:.7rem 1rem; border:0; border-radius:999px; background:var(--accent); color:#fff; font:inherit; font-weight:600; cursor:pointer; }
  button:hover { background:var(--accent-hover); }
  footer { color:var(--muted); font-size:.82rem; text-align:center; padding:0 1rem 2rem; }
  @media (prefers-reduced-motion: reduce) { .card { transition:none; } .card:hover { transform:none; } }
`;

function page(title: string, body: string): string {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${title} · Northstar Workspace</title>
<style>${PAGE_CSS}</style>
</head>
<body>
<header class="topbar">
  <div class="brand">Northstar <span>Workspace</span></div>
  <nav aria-label="Primary">
    <a href="/api/notes">Notes</a>
    <a href="/api/invoices">Invoices</a>
    <a href="/admin/users">Admin</a>
    <a href="/api/search?q=hello">Search</a>
    <a href="/login">Sign in</a>
    <a class="primary" href="/openapi.json">API docs</a>
  </nav>
</header>
<main class="wrap">${body}</main>
<footer>Northstar Workspace — fictional local demo application for authorized testing practice.</footer>
</body>
</html>`;
}

function loginFormHtml(): string {
  return `<form action="/login" method="post">
    <label for="username">Email</label>
    <input id="username" name="username" type="text" autocomplete="username" required>
    <label for="password">Password</label>
    <input id="password" name="password" type="password" autocomplete="current-password" required>
    <button type="submit">Sign in</button>
  </form>`;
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
      page(
        'Home',
        `<section class="hero">
          <h1>Your workspace, organized.</h1>
          <p>Notes, invoices, sharing, and admin tools in one calm place. Pick a shortcut below or use the top navigation.</p>
        </section>
        <section class="grid" aria-label="Shortcuts">
          <a class="card" href="/api/notes"><h2>Notes</h2><p>Your private notes and recordings.</p></a>
          <a class="card" href="/api/invoices"><h2>Invoices</h2><p>Billing history and payment documents.</p></a>
          <a class="card" href="/admin/users"><h2>Admin</h2><p>User and workspace management.</p></a>
          <a class="card" href="/api/search?q=hello"><h2>Search</h2><p>Search across your workspace.</p></a>
          <a class="card" href="/redirect?next=/dashboard"><h2>Continue</h2><p>Return to your dashboard.</p></a>
          <a class="card" href="/api/session"><h2>Session</h2><p>Your current sign-in session.</p></a>
          <a class="card" href="/login"><h2>Sign in</h2><p>Access your account securely.</p></a>
          <a class="card" href="/openapi.json"><h2>API docs</h2><p>OpenAPI specification for integrations.</p></a>
        </section>
        <section class="panel" aria-labelledby="signin-heading">
          <h1 id="signin-heading">Sign in</h1>
          <p>Welcome back. Use your workspace email to continue.</p>
          ${loginFormHtml()}
        </section>`,
      ),
    );
    return;
  }
  if (method === 'GET' && path === '/login') {
    html(
      res,
      200,
      page(
        'Sign in',
        `<section class="panel">
          <h1>Sign in</h1>
          <p>Welcome back to Northstar Workspace.</p>
          ${loginFormHtml()}
        </section>`,
      ),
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
    html(
      res,
      200,
      page(
        'Search',
        `<section class="panel"><h1>Search</h1><p>Results for: ${q}</p><p>Try a different term from the home page search shortcut.</p></section>`,
      ),
    );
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
