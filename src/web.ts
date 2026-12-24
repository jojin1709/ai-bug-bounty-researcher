/**
 * Local web dashboard for the bug bounty research engine.
 *
 * This is a localhost-only operator UI: log in (local demo credentials),
 * add an authorized program (creates a normal workspace + bbr.json), then
 * run engine actions (scope check, discovery, resources, scenarios, tests,
 * validation, reports) from the browser and inspect the results.
 *
 * Security posture:
 * - Binds to 127.0.0.1 by default. This is a local demo login, not a
 *   production authentication system.
 * - Account tokens entered in the browser are kept only in server memory
 *   for the session and passed to spawned CLI processes via environment
 *   variables. They are never written into bbr.json.
 * - All active testing still goes through the scope-enforced CLI engine.
 */

import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import type { IncomingMessage, Server, ServerResponse } from 'node:http';
import { basename, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { validateConfig } from './config.ts';
import type { ProgramConfig } from './config.ts';
import { ScopeGuard } from './scope.ts';
import { Workspace } from './workspace.ts';

export interface WebServerOptions {
  rootDir: string;
  username?: string;
  password?: string;
  host?: string;
  port?: number;
}

export interface WebServerHandle {
  server: Server;
  url: string;
  rootDir: string;
  close(): Promise<void>;
}

interface AccountInput {
  id?: string;
  label?: string;
  role?: string;
  username?: string;
  token?: string;
}

const CLI_PATH = fileURLToPath(new URL('./cli.ts', import.meta.url));
const SESSION_COOKIE = 'bbr_sess';
const MAX_BODY_BYTES = 1_000_000;
const RUN_TIMEOUT_MS = 180_000;

function slugify(value: string): string {
  const slug = value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48);
  return slug.length > 0 ? slug : 'program';
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function parseCookies(req: IncomingMessage): Map<string, string> {
  const out = new Map<string, string>();
  const header = req.headers.cookie ?? '';
  for (const part of header.split(';')) {
    const eq = part.indexOf('=');
    if (eq > 0) out.set(part.slice(0, eq).trim(), part.slice(eq + 1).trim());
  }
  return out;
}

async function readBody(req: IncomingMessage): Promise<string> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.from(chunk as Buffer);
    total += buf.byteLength;
    if (total > MAX_BODY_BYTES) throw new Error('Request body too large');
    chunks.push(buf);
  }
  return Buffer.concat(chunks).toString('utf8');
}

async function readJsonBody(req: IncomingMessage): Promise<Record<string, unknown>> {
  const text = await readBody(req);
  if (text.trim().length === 0) return {};
  const parsed: unknown = JSON.parse(text);
  return isRecord(parsed) ? parsed : {};
}

function sendJson(res: ServerResponse, status: number, value: unknown): void {
  const body = JSON.stringify(value, null, 2);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
  });
  res.end(body);
}

function sendHtml(res: ServerResponse, status: number, html: string): void {
  res.writeHead(status, {
    'content-type': 'text/html; charset=utf-8',
    'content-length': Buffer.byteLength(html),
  });
  res.end(html);
}

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

const CSS = `
  :root { color-scheme: light dark; --bg:#f5f5f7; --surface:#ffffff; --surface-2:#fafafa; --text:#1d1d1f; --muted:#6e6e73; --border:#e5e5ea; --accent:#0071e3; --accent-hover:#0077ed; --good:#1a7f4b; --warn:#b25e00; --bad:#c62f3b; --radius:14px; --shadow:0 1px 2px rgba(0,0,0,.04),0 8px 24px rgba(0,0,0,.06); }
  @media (prefers-color-scheme: dark) { :root { --bg:#000; --surface:#1c1c1e; --surface-2:#2c2c2e; --text:#f5f5f7; --muted:#98989d; --border:#38383a; --accent:#2997ff; --accent-hover:#409cff; --good:#4cc38a; --warn:#ffb224; --bad:#ff6369; --shadow:0 1px 2px rgba(0,0,0,.4),0 8px 24px rgba(0,0,0,.5); } }
  * { box-sizing:border-box; }
  body { margin:0; font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",system-ui,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
  a { color:var(--accent); }
  .topbar { position:sticky; top:0; z-index:10; display:flex; justify-content:space-between; align-items:center; gap:1rem; flex-wrap:wrap; padding:.75rem 1.2rem; background:var(--surface); border-bottom:1px solid var(--border); }
  .brand { font-weight:700; } .brand span { color:var(--muted); font-weight:500; }
  .topbar form { margin:0; }
  .layout { display:grid; grid-template-columns:320px 1fr; gap:1rem; max-width:1240px; margin:0 auto; padding:1.2rem; align-items:start; }
  @media (max-width: 900px) { .layout { grid-template-columns:1fr; } }
  .card { background:var(--surface); border:1px solid var(--border); border-radius:var(--radius); box-shadow:var(--shadow); padding:1.1rem 1.2rem; margin-bottom:1rem; }
  .card h2 { margin:0 0 .8rem; font-size:1.05rem; } .card h3 { margin:1rem 0 .5rem; font-size:.95rem; }
  .muted { color:var(--muted); font-size:.9rem; }
  label { display:block; font-size:.85rem; font-weight:600; margin:.7rem 0 .3rem; }
  input, select, textarea { width:100%; padding:.6rem .75rem; border:1px solid var(--border); border-radius:10px; background:var(--surface-2); color:var(--text); font:inherit; }
  textarea { resize:vertical; }
  input:focus-visible, select:focus-visible, button:focus-visible, a:focus-visible { outline:3px solid var(--accent); outline-offset:2px; }
  button { border:0; border-radius:999px; background:var(--accent); color:#fff; font:inherit; font-weight:600; padding:.6rem 1rem; cursor:pointer; margin:.35rem .35rem .35rem 0; }
  button:hover { background:var(--accent-hover); }
  button.secondary { background:var(--surface-2); color:var(--text); border:1px solid var(--border); }
  button.danger { background:var(--bad); }
  button:disabled { opacity:.55; cursor:wait; }
  .row { display:flex; gap:.5rem; flex-wrap:wrap; align-items:center; }
  .program { width:100%; text-align:left; background:var(--surface-2); color:var(--text); border:1px solid var(--border); border-radius:12px; padding:.7rem .85rem; margin:0 0 .5rem; }
  .program:hover { border-color:var(--accent); background:var(--surface-2); }
  .program.active { border-color:var(--accent); box-shadow:inset 0 0 0 1px var(--accent); }
  .program b { display:block; } .program span { color:var(--muted); font-size:.82rem; font-weight:400; }
  .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:.7rem; }
  .stat { background:var(--surface-2); border:1px solid var(--border); border-radius:12px; padding:.8rem; }
  .stat b { display:block; font-size:1.35rem; } .stat span { color:var(--muted); font-size:.82rem; }
  table { width:100%; border-collapse:collapse; font-size:.88rem; }
  th, td { border-bottom:1px solid var(--border); padding:.45rem .5rem; text-align:left; vertical-align:top; }
  th { color:var(--muted); font-weight:600; }
  .pill { display:inline-block; padding:.08rem .55rem; border-radius:999px; font-size:.76rem; font-weight:700; background:var(--surface-2); border:1px solid var(--border); }
  .pill.confirmed { color:var(--good); border-color:var(--good); } .pill.potential, .pill.hypothesis { color:var(--warn); border-color:var(--warn); }
  pre.log { background:#0b1220; color:#dbeafe; border-radius:12px; padding:1rem; max-height:420px; overflow:auto; font-size:.8rem; white-space:pre-wrap; }
  .login-wrap { min-height:100vh; display:grid; place-items:center; padding:1.2rem; }
  .login-card { width:min(420px,100%); }
  .error { color:var(--bad); font-weight:600; }
  .ok { color:var(--good); font-weight:600; }
  .check { display:flex; gap:.5rem; align-items:center; font-weight:500; } .check input { width:auto; }
`;

function loginPage(error?: string): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Sign in · AI Bug Bounty Researcher</title><style>${CSS}</style></head>
<body><main class="login-wrap"><section class="card login-card">
<h2>AI Bug Bounty Researcher</h2>
<p class="muted">Local operator dashboard. Sign in, add an authorized program, then run discovery and tests from this page.</p>
${error ? `<p class="error">${escapeHtml(error)}</p>` : ''}
<form method="post" action="/login">
<label for="username">Username</label><input id="username" name="username" autocomplete="username" required>
<label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required>
<button type="submit" style="width:100%;margin-top:1rem">Sign in</button>
</form>
<p class="muted">Local demo login: <b>admin</b> / <b>admin123</b><br>This web view binds to 127.0.0.1 only. It is not internet-facing auth.</p>
</section></main></body></html>`;
}

const DASHBOARD_JS = `
function esc(v){ return String(v==null?'':v).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;'); }
function el(id){ return document.getElementById(id); }
var selectedId=null;
async function api(path, opts){
  var res = await fetch(path, Object.assign({headers:{'content-type':'application/json'}}, opts||{}));
  var text = await res.text();
  var data = {}; try{ data = JSON.parse(text); }catch(e){ data = {raw:text}; }
  if(!res.ok){ throw new Error(data.error || ('Request failed: '+res.status)); }
  return data;
}
function log(text, ok){
  var p = el('log'); p.textContent = text; p.style.border = ok===false ? '2px solid var(--bad)' : '2px solid var(--border)';
  p.scrollTop = p.scrollHeight;
}
async function loadPrograms(){
  var data = await api('/api/programs');
  var list = el('programs'); list.innerHTML='';
  if(!data.programs.length){ list.innerHTML='<p class="muted">No programs yet. Add one on the right.</p>'; }
  data.programs.forEach(function(pr){
    var b=document.createElement('button'); b.type='button'; b.className='program'+(pr.id===selectedId?' active':'');
    b.innerHTML='<b>'+esc(pr.name)+'</b><span>'+esc(pr.baseUrl)+'</span>';
    b.onclick=function(){ selectProgram(pr.id); };
    list.appendChild(b);
  });
}
async function selectProgram(id){
  selectedId=id;
  var d = await api('/api/programs/'+encodeURIComponent(id));
  el('detail-empty').style.display='none'; el('detail').style.display='block';
  el('p-name').textContent=d.program.name;
  el('p-meta').textContent=d.program.baseUrl+' · mode '+d.program.mode+' · workspace '+d.program.id;
  var bel=el('brief'); var bhtml='';
  function bsec(title,val){ if(val){ var txt=Array.isArray(val)?val.join('\\n'):val; bhtml+='<h3>'+esc(title)+'</h3><p class="muted" style="white-space:pre-wrap">'+esc(txt)+'</p>'; } }
  if(d.brief){ bsec('Description',d.brief.description); bsec('Assets in scope',d.brief.assetsInScope); bsec('Out of scope',d.brief.assetsOutOfScope); bsec('Rules of engagement',d.brief.rulesOfEngagement); bsec('Bounties',d.brief.bounties); bsec('Credentials',d.brief.credentialsNote); }
  bel.innerHTML=bhtml; bel.style.display=bhtml?'block':'none';
  el('stat-features').textContent=d.inventory.features;
  el('stat-endpoints').textContent=d.inventory.endpoints;
  el('stat-scenarios').textContent=d.scenarios;
  el('stat-findings').textContent=d.findings.length;
  var fbody=el('features-body'); fbody.innerHTML='';
  d.inventory.featureRows.forEach(function(r){
    var tr=document.createElement('tr');
    tr.innerHTML='<td>'+esc(r.id)+'</td><td><b>'+esc(r.name)+'</b><br><span class="muted">'+esc(r.description||'')+'</span></td><td>'+esc(r.endpoint||'-')+'</td><td><span class="pill">'+esc(r.testingStatus)+'</span></td><td><span class="pill">'+esc(r.validationStatus)+'</span></td>';
    fbody.appendChild(tr);
  });
  if(!d.inventory.featureRows.length){ fbody.innerHTML='<tr><td colspan="5" class="muted">No features yet — run discovery.</td></tr>'; }
  var ebody=el('endpoints-body'); ebody.innerHTML='';
  d.inventory.endpointRows.forEach(function(r){
    var tr=document.createElement('tr');
    tr.innerHTML='<td>'+esc(r.method)+'</td><td>'+esc(r.path)+'</td><td>'+esc(r.auth)+'</td><td>'+esc(r.source)+'</td>';
    ebody.appendChild(tr);
  });
  var find=el('findings'); find.innerHTML='';
  if(!d.findings.length){ find.innerHTML='<p class="muted">No findings yet — run tests.</p>'; }
  d.findings.forEach(function(f){
    var div=document.createElement('div');
    div.innerHTML='<p><b>'+esc(f.title)+'</b> <span class="pill '+esc(f.status)+'">'+esc(f.status)+'</span><br><span class="muted">'+esc(f.id)+' · '+esc(f.category)+' · '+esc(f.severity)+' · confidence '+esc(f.confidence)+'</span></p>';
    var vb=document.createElement('button'); vb.type='button'; vb.textContent='Validate';
    vb.onclick=function(){ runAction('validate',{findingId:f.id}); };
    var rb=document.createElement('button'); rb.type='button'; rb.className='secondary'; rb.textContent='Report MD';
    rb.onclick=function(){ runAction('report',{findingId:f.id, format:'md'}); };
    div.appendChild(vb); div.appendChild(rb); find.appendChild(div);
  });
  var reps=el('reports'); reps.innerHTML = d.reports && d.reports.length ? d.reports.map(function(r){ return '<a href="/api/programs/'+encodeURIComponent(id)+'/reports/'+encodeURIComponent(r)+'" target="_blank" rel="noopener">'+esc(r)+'</a>'; }).join('<br>') : '<span class="muted">No reports generated yet.</span>';
  el('audit').textContent = d.audit.map(function(a){ return a.ts+' '+a.action+' '+(a.method||'')+' '+(a.target||'')+' ['+(a.decision||'')+']'; }).join('\\n');
  loadPrograms();
}
async function runAction(action, extra){
  if(!selectedId){ log('Add or select a program first.'); return; }
  var payload = Object.assign({action:action}, extra||{});
  if(action==='resources'){ payload.endpoint=el('res-endpoint').value; payload.account=el('res-account').value; }
  if(action==='openapi'){ payload.url=el('openapi-url').value; }
  if(action==='test'){ payload.approve=el('approve').checked; }
  log('Running '+action+' ...');
  try{
    var out = await api('/api/programs/'+encodeURIComponent(selectedId)+'/run', {method:'POST', body:JSON.stringify(payload)});
    log((out.stdout||'') + (out.stderr ? '\\n--- stderr ---\\n'+out.stderr : '') + '\\n\\nExit code: '+out.code, out.ok);
    await selectProgram(selectedId);
  }catch(e){ log('Error: '+e.message, false); }
}
el('add-program').addEventListener('submit', async function(ev){
  ev.preventDefault();
  var fd=new FormData(ev.target);
  var payload={
    name:fd.get('name'), baseUrl:fd.get('baseUrl'), policyUrl:fd.get('policyUrl'), mode:fd.get('mode'), platform:fd.get('platform'),
    description:fd.get('description'), assetsInScope:fd.get('assetsIn'), assetsOutOfScope:fd.get('assetsOut'),
    maxRequestsPerSecond:fd.get('maxRps'), userAgent:fd.get('userAgent'), headerName:fd.get('headerName'), headerValue:fd.get('headerValue'),
    rulesOfEngagement:fd.get('rules'), bounties:fd.get('bounties'), credentialsNote:fd.get('credentialsNote'),
    accounts:[
      {id:'userA',label:'User A',role:'user',username:fd.get('userAName'),token:fd.get('userAToken')},
      {id:'userB',label:'User B',role:'user',username:fd.get('userBName'),token:fd.get('userBToken')},
      {id:'admin',label:'Admin',role:'admin',username:fd.get('adminName'),token:fd.get('adminToken')}
    ]
  };
  try{
    var created=await api('/api/programs',{method:'POST',body:JSON.stringify(payload)});
    log('Program created: '+created.program.id+'\\nTokens are kept only in this server session memory (never written to bbr.json).');
    ev.target.reset(); await loadPrograms(); await selectProgram(created.program.id);
  }catch(e){ log('Error: '+e.message,false); }
});
el('session-tokens').addEventListener('submit', async function(ev){
  ev.preventDefault(); if(!selectedId){ log('Select a program first.'); return; }
  var fd=new FormData(ev.target);
  await api('/api/programs/'+encodeURIComponent(selectedId)+'/session-tokens',{method:'POST',body:JSON.stringify({userA:fd.get('userA'),userB:fd.get('userB'),admin:fd.get('admin')})});
  log('Session tokens updated in server memory.'); ev.target.reset();
});
loadPrograms().catch(function(e){ log('Error: '+e.message,false); });
`;

function dashboardPage(): string {
  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dashboard · AI Bug Bounty Researcher</title><style>${CSS}</style></head>
<body>
<header class="topbar">
  <div class="brand">AI Bug Bounty Researcher <span>operator dashboard</span></div>
  <form method="post" action="/logout"><button class="secondary" type="submit">Sign out</button></form>
</header>
<main class="layout">
  <aside>
    <section class="card">
      <h2>Programs</h2>
      <div id="programs"></div>
      <p class="muted">Each program is a local research workspace created by this page.</p>
    </section>
    <section class="card">
      <h2>Add program details</h2>
      <form id="add-program">
        <label for="pname">Program name</label><input id="pname" name="name" placeholder="Acme Bug Bounty" required>
        <label for="baseUrl">Target / scope base URL</label><input id="baseUrl" name="baseUrl" placeholder="https://app.example.com" required>
        <label for="policyUrl">Policy URL (optional)</label><input id="policyUrl" name="policyUrl" placeholder="https://example.com/security">
        <label for="mode">Mode</label><select id="mode" name="mode"><option>semi-autonomous</option><option>discovery</option><option>security-testing</option><option>validation</option></select>
        <label for="platform">Platform</label><select id="platform" name="platform"><option>Custom</option><option>Intigriti</option><option>HackerOne</option><option>Bugcrowd</option><option>YesWeHack</option></select>
        <label for="description">Program description (paste from the program page)</label><textarea id="description" name="description" rows="3" placeholder="What the company does, what to test, worst-case scenarios…"></textarea>
        <label for="assetsIn">Assets in scope (one URL/host per line)</label><textarea id="assetsIn" name="assetsIn" rows="4" placeholder="https://app.example.com/&#10;https://api.example.com"></textarea>
        <label for="assetsOut">Out of scope (one per line)</label><textarea id="assetsOut" name="assetsOut" rows="3" placeholder="Everything not listed above, other subdomains, …"></textarea>
        <label for="maxRps">Automated tooling limit (requests/sec, if the program states one)</label><input id="maxRps" name="maxRps" type="number" min="0.1" max="100" step="0.1" placeholder="2">
        <label for="userAgent">Required user agent (if stated)</label><input id="userAgent" name="userAgent" placeholder="Leave blank for the default BBR user agent">
        <label for="headerName">Required header name (if stated)</label><input id="headerName" name="headerName" placeholder="X-Program-Username">
        <label for="headerValue">Required header value</label><input id="headerValue" name="headerValue" placeholder="your-researcher-name">
        <label for="rules">Rules of engagement / safe harbour notes</label><textarea id="rules" name="rules" rows="3" placeholder="Rate limits, forbidden actions, disclosure rules…"></textarea>
        <label for="bounties">Bounties (severity table, paste as text)</label><textarea id="bounties" name="bounties" rows="3" placeholder="Low $X · Medium $Y · High $Z · Critical $W"></textarea>
        <label for="credentialsNote">How to get test credentials</label><input id="credentialsNote" name="credentialsNote" placeholder="Self-register with your program email, test accounts provided, …">
        <h3>Test accounts (tokens stay in memory only)</h3>
        <label>User A email</label><input name="userAName" placeholder="a@example.test">
        <label>User A token</label><input name="userAToken" type="password" autocomplete="off">
        <label>User B email</label><input name="userBName" placeholder="b@example.test">
        <label>User B token</label><input name="userBToken" type="password" autocomplete="off">
        <label>Admin email</label><input name="adminName" placeholder="admin@example.test">
        <label>Admin token</label><input name="adminToken" type="password" autocomplete="off">
        <button type="submit" style="width:100%;margin-top:1rem">Create program workspace</button>
      </form>
      <p class="muted">Only add targets you are authorized to test. Tokens are never written to bbr.json.</p>
    </section>
  </aside>
  <div>
    <section class="card" id="detail-empty">
      <h2>Select or add a program</h2>
      <p class="muted">After creating a program, use the run buttons here. OpenCode agents execute the same engine actions (<span class="pill">scope check</span> <span class="pill">discover</span> <span class="pill">test</span> <span class="pill">validate</span> <span class="pill">report</span>) and results appear below.</p>
    </section>
    <section class="card" id="detail" style="display:none">
      <h2 id="p-name"></h2><p class="muted" id="p-meta"></p><div id="brief"></div>
      <div class="stats">
        <div class="stat"><b id="stat-features">0</b><span>features</span></div>
        <div class="stat"><b id="stat-endpoints">0</b><span>endpoints</span></div>
        <div class="stat"><b id="stat-scenarios">0</b><span>scenarios</span></div>
        <div class="stat"><b id="stat-findings">0</b><span>findings</span></div>
      </div>
      <h3>Run agents / engine</h3>
      <div class="row">
        <button type="button" onclick="runAction('scope')">1 · Scope check</button>
        <button type="button" onclick="runAction('browser')">2 · Browser discovery</button>
        <button type="button" onclick="runAction('crawl')">Crawl</button>
        <button type="button" onclick="runAction('scenarios')">Generate scenarios</button>
      </div>
      <label for="openapi-url">OpenAPI URL</label><input id="openapi-url" placeholder="https://target.example/openapi.json">
      <button type="button" class="secondary" onclick="runAction('openapi')">Import OpenAPI</button>
      <label for="res-endpoint">Resource list endpoint (owned objects)</label><input id="res-endpoint" placeholder="https://target.example/api/notes">
      <label for="res-account">Owner account</label><select id="res-account"><option>userA</option><option>userB</option><option>admin</option></select>
      <div class="row"><button type="button" onclick="runAction('resources')">3 · Register resources</button></div>
      <label class="check"><input id="approve" type="checkbox"> I approve sensitive methods for this test run (--approve)</label>
      <div class="row"><button type="button" class="danger" onclick="runAction('test')">4 · Run tests</button></div>
      <form id="session-tokens">
        <h3>Session tokens (memory only)</h3>
        <label>User A token</label><input name="userA" type="password" autocomplete="off">
        <label>User B token</label><input name="userB" type="password" autocomplete="off">
        <label>Admin token</label><input name="admin" type="password" autocomplete="off">
        <button type="submit" class="secondary">Update session tokens</button>
      </form>
    </section>
    <section class="card">
      <h2>Execution log</h2>
      <pre class="log" id="log">Idle. Create a program, then press a run button.</pre>
    </section>
    <section class="card" id="detail-findings">
      <h2>Findings &amp; reports</h2>
      <div id="findings"><p class="muted">Select a program to see findings.</p></div>
      <h3>Generated reports</h3><div id="reports" class="muted"></div>
    </section>
    <section class="card">
      <h2>Features</h2>
      <table><thead><tr><th>ID</th><th>Feature</th><th>Endpoint</th><th>Testing</th><th>Validation</th></tr></thead><tbody id="features-body"></tbody></table>
      <h3>Endpoints</h3>
      <table><thead><tr><th>Method</th><th>Path</th><th>Auth</th><th>Source</th></tr></thead><tbody id="endpoints-body"></tbody></table>
      <h3>Audit tail</h3><pre class="log" id="audit">—</pre>
    </section>
  </div>
</main>
<script>${DASHBOARD_JS}</script>
</body></html>`;
}

function listProgramDirs(rootDir: string): string[] {
  if (!existsSync(rootDir)) return [];
  return readdirSync(rootDir, { withFileTypes: true })
    .filter((entry) => entry.isDirectory())
    .map((entry) => join(rootDir, entry.name))
    .filter((dir) => existsSync(join(dir, 'bbr.json')))
    .sort();
}

function summarizeProgram(dir: string): {
  id: string;
  name: string;
  baseUrl: string;
  mode: string;
  accounts: Array<{ id: string; label: string; role: string; username?: string }>;
} {
  const workspace = new Workspace(dir);
  const config = workspace.loadConfig();
  return {
    id: basename(dir),
    name: config.program.name,
    baseUrl: config.scope.include[0] ?? '',
    mode: config.mode,
    accounts: config.accounts.map((account) => ({
      id: account.id,
      label: account.label,
      role: account.role,
      ...(account.username ? { username: account.username } : {}),
    })),
  };
}

function programDetail(dir: string): Record<string, unknown> {
  const workspace = new Workspace(dir);
  const config = workspace.loadConfig();
  const inventory = workspace.inventory();
  const reportsDir = workspace.reportsDir;
  const reports = existsSync(reportsDir)
    ? readdirSync(reportsDir)
        .filter((name) => /\.(md|html|json)$/i.test(name))
        .sort()
    : [];
  const auditText = existsSync(workspace.auditPath)
    ? readFileSync(workspace.auditPath, 'utf8')
    : '';
  const audit = auditText
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .slice(-30)
    .flatMap((line) => {
      try {
        return [JSON.parse(line) as unknown];
      } catch {
        return [];
      }
    });
  return {
    program: summarizeProgram(dir),
    config: {
      scope: config.scope,
      mode: config.mode,
      requireApprovalForMethods: config.requireApprovalForMethods,
    },
    inventory: {
      features: inventory.features().length,
      endpoints: inventory.endpoints().length,
      stats: inventory.stats(),
      featureRows: inventory
        .features()
        .slice(0, 100)
        .map((feature) => {
          const endpoint = inventory.endpointForFeature(feature);
          return {
            id: feature.id,
            name: feature.name,
            description: feature.description,
            endpoint: endpoint ? `${endpoint.method} ${endpoint.normalizedPath}` : '',
            testingStatus: feature.testingStatus,
            validationStatus: feature.validationStatus,
          };
        }),
      endpointRows: inventory
        .endpoints()
        .slice(0, 200)
        .map((endpoint) => ({
          method: endpoint.method,
          path: endpoint.normalizedPath,
          auth: endpoint.auth,
          source: endpoint.source,
        })),
    },
    brief: readBrief(dir),
    scenarios: workspace.loadScenarios().length,
    findings: workspace.loadFindings(),
    reports,
    audit,
  };
}

export interface ProgramBrief {
  description?: string;
  assetsInScope?: string[];
  assetsOutOfScope?: string[];
  rulesOfEngagement?: string;
  bounties?: string;
  credentialsNote?: string;
}

function textField(input: Record<string, unknown>, key: string): string | undefined {
  const value = input[key];
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function linesField(input: Record<string, unknown>, key: string): string[] {
  const value = input[key];
  if (Array.isArray(value)) {
    return value
      .filter((item): item is string => typeof item === 'string')
      .map((item) => item.trim())
      .filter((item) => item.length > 0);
  }
  if (typeof value !== 'string') return [];
  return value
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

export function buildBrief(input: Record<string, unknown>): ProgramBrief | null {
  const brief: ProgramBrief = {};
  const description = textField(input, 'description');
  if (description) brief.description = description;
  const assetsInScope = linesField(input, 'assetsInScope');
  if (assetsInScope.length > 0) brief.assetsInScope = assetsInScope;
  const assetsOutOfScope = linesField(input, 'assetsOutOfScope');
  if (assetsOutOfScope.length > 0) brief.assetsOutOfScope = assetsOutOfScope;
  const rulesOfEngagement = textField(input, 'rulesOfEngagement');
  if (rulesOfEngagement) brief.rulesOfEngagement = rulesOfEngagement;
  const bounties = textField(input, 'bounties');
  if (bounties) brief.bounties = bounties;
  const credentialsNote = textField(input, 'credentialsNote');
  if (credentialsNote) brief.credentialsNote = credentialsNote;
  return Object.keys(brief).length > 0 ? brief : null;
}

function briefPath(dir: string): string {
  return join(dir, '.bbr', 'program-brief.json');
}

function readBrief(dir: string): ProgramBrief | null {
  const path = briefPath(dir);
  if (!existsSync(path)) return null;
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    return isRecord(parsed) ? (parsed as ProgramBrief) : null;
  } catch {
    return null;
  }
}

export function buildConfig(input: Record<string, unknown>): {
  config: ProgramConfig;
  tokens: Record<string, string>;
  brief: ProgramBrief | null;
} {
  const name = typeof input.name === 'string' ? input.name.trim() : '';
  const baseUrlRaw = typeof input.baseUrl === 'string' ? input.baseUrl.trim() : '';
  if (!name) throw new Error('Program name is required');
  if (!baseUrlRaw) throw new Error('Target / scope base URL is required');
  const base = new URL(baseUrlRaw);
  if (base.protocol !== 'http:' && base.protocol !== 'https:') {
    throw new Error('Target URL must be http(s)');
  }
  const include = baseUrlRaw.replace(/\/+$/, '');
  const rawAccounts = Array.isArray(input.accounts) ? (input.accounts as unknown[]) : [];
  const envById: Record<string, string> = {
    userA: 'BBR_USERA_TOKEN',
    userB: 'BBR_USERB_TOKEN',
    admin: 'BBR_ADMIN_TOKEN',
  };
  const fallbackIds = ['userA', 'userB', 'admin'];
  const accounts: ProgramConfig['accounts'] = [];
  const tokens: Record<string, string> = {};
  rawAccounts.forEach((raw, index) => {
    if (!isRecord(raw)) return;
    const id =
      typeof raw.id === 'string' && raw.id ? raw.id : (fallbackIds[index] ?? `user${index + 1}`);
    const username =
      typeof raw.username === 'string' && raw.username.trim() ? raw.username.trim() : undefined;
    const token = typeof raw.token === 'string' ? raw.token : '';
    const role =
      typeof raw.role === 'string' && raw.role ? raw.role : id === 'admin' ? 'admin' : 'user';
    const label = typeof raw.label === 'string' && raw.label ? raw.label : id;
    const tokenEnvRaw =
      typeof raw.tokenEnv === 'string' && raw.tokenEnv.trim() ? raw.tokenEnv.trim() : undefined;
    if (!username && !token && !tokenEnvRaw) return;
    const envName = tokenEnvRaw ?? envById[id] ?? `BBR_${id.toUpperCase()}_TOKEN`;
    accounts.push({
      id,
      label,
      role,
      ...(username ? { username } : {}),
      secrets: { tokenEnv: envName },
    });
    if (token) tokens[envName] = token;
  });
  const program: ProgramConfig['program'] = { name };
  const platform = textField(input, 'platform');
  if (platform) program.platform = platform;
  if (typeof input.policyUrl === 'string' && input.policyUrl.trim()) {
    program.policyUrl = input.policyUrl.trim();
  }
  const modeRaw = typeof input.mode === 'string' ? input.mode : 'semi-autonomous';
  const modes = ['discovery', 'security-testing', 'validation', 'semi-autonomous'];

  const assetsInScope = linesField(input, 'assetsInScope');
  const includeList = assetsInScope.length > 0 ? assetsInScope : [include];
  const assetsOutOfScope = linesField(input, 'assetsOutOfScope');

  const rpsRaw = input.maxRequestsPerSecond;
  const rps =
    typeof rpsRaw === 'number' || (typeof rpsRaw === 'string' && rpsRaw.trim())
      ? Number(rpsRaw)
      : Number.NaN;
  const requestsPerSecond = Number.isFinite(rps) && rps > 0 ? Math.min(rps, 100) : 2;

  const scope: ProgramConfig['scope'] = {
    include: includeList,
    rateLimit: {
      requestsPerSecond,
      maxConcurrent: 1,
      minDelayMs: requestsPerSecond >= 1 ? 0 : 250,
    },
    maxRedirects: 3,
  };
  if (assetsOutOfScope.length > 0) scope.exclude = assetsOutOfScope;

  const rawConfig: Record<string, unknown> = {
    version: 1,
    program,
    scope,
    accounts,
    mode: modes.includes(modeRaw) ? modeRaw : 'semi-autonomous',
    requireApprovalForMethods: ['DELETE', 'PUT', 'PATCH'],
  };
  const userAgent = textField(input, 'userAgent');
  if (userAgent) rawConfig.userAgent = userAgent;
  const headerName = textField(input, 'headerName');
  const headerValue = textField(input, 'headerValue');
  if (headerName && headerValue) {
    rawConfig.request = { headers: { [headerName]: headerValue } };
  }
  const config = validateConfig(rawConfig);
  return { config, tokens, brief: buildBrief(input) };
}

interface RunResult {
  ok: boolean;
  code: number | null;
  stdout: string;
  stderr: string;
}

function runCli(
  args: string[],
  workspaceDir: string,
  extraEnv: Record<string, string>,
): Promise<RunResult> {
  return new Promise((resolvePromise) => {
    const child = spawn(process.execPath, [CLI_PATH, ...args, '--workspace', workspaceDir], {
      cwd: resolve(CLI_PATH, '..', '..'),
      env: { ...process.env, ...extraEnv },
      windowsHide: true,
    });
    let stdout = '';
    let stderr = '';
    let timedOut = false;
    const cap = (text: string): string =>
      text.length > 200_000 ? `${text.slice(0, 200_000)}\n…(truncated)` : text;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill('SIGKILL');
    }, RUN_TIMEOUT_MS);
    child.stdout.on('data', (chunk: Buffer) => {
      stdout += chunk.toString('utf8');
    });
    child.stderr.on('data', (chunk: Buffer) => {
      stderr += chunk.toString('utf8');
    });
    child.on('error', (error) => {
      clearTimeout(timer);
      resolvePromise({
        ok: false,
        code: null,
        stdout: cap(stdout),
        stderr: cap(`${stderr}\n${error.message}`),
      });
    });
    child.on('close', (code) => {
      clearTimeout(timer);
      resolvePromise({
        ok: code === 0 && !timedOut,
        code,
        stdout: cap(stdout),
        stderr: cap(
          timedOut
            ? `${stderr}\nTimed out after ${RUN_TIMEOUT_MS / 1000}s and was stopped.`
            : stderr,
        ),
      });
    });
  });
}

export async function startWebServer(options: WebServerOptions): Promise<WebServerHandle> {
  const rootDir = resolve(options.rootDir);
  mkdirSync(rootDir, { recursive: true });
  const username = options.username ?? process.env.BBR_WEB_USER ?? 'admin';
  const password = options.password ?? process.env.BBR_WEB_PASSWORD ?? 'admin123';
  const host = options.host ?? '127.0.0.1';
  const sessions = new Set<string>();
  const sessionTokens = new Map<string, Record<string, string>>();

  const isAuthed = (req: IncomingMessage): boolean => {
    const token = parseCookies(req).get(SESSION_COOKIE);
    return token !== undefined && sessions.has(token);
  };

  const server = createServer((req, res) => {
    void handle(req, res).catch((error: unknown) => {
      const message = error instanceof Error ? error.message : String(error);
      if (!res.headersSent) {
        if ((req.url ?? '').startsWith('/api/')) {
          sendJson(res, 500, { error: message });
        } else {
          sendHtml(res, 500, loginPage(`Server error: ${message}`));
        }
      } else {
        res.end();
      }
    });
  });

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? '/', 'http://localhost');
    const path = url.pathname;
    const method = req.method ?? 'GET';

    if (method === 'GET' && (path === '/login' || path === '/')) {
      if (path === '/' && isAuthed(req)) {
        sendHtml(res, 200, dashboardPage());
        return;
      }
      if (path === '/' && !isAuthed(req)) {
        res.writeHead(302, { location: '/login' });
        res.end();
        return;
      }
      sendHtml(res, 200, loginPage());
      return;
    }

    if (method === 'POST' && path === '/login') {
      const contentType = req.headers['content-type'] ?? '';
      let user = '';
      let pass = '';
      if (contentType.includes('application/json')) {
        const body = await readJsonBody(req);
        user = typeof body.username === 'string' ? body.username : '';
        pass = typeof body.password === 'string' ? body.password : '';
      } else {
        const form = new URLSearchParams(await readBody(req));
        user = form.get('username') ?? '';
        pass = form.get('password') ?? '';
      }
      if (user !== username || pass !== password) {
        sendHtml(res, 401, loginPage('Invalid username or password for this local demo login.'));
        return;
      }
      const token = randomBytes(24).toString('hex');
      sessions.add(token);
      res.writeHead(302, {
        location: '/',
        'set-cookie': `${SESSION_COOKIE}=${token}; HttpOnly; SameSite=Lax; Path=/`,
      });
      res.end();
      return;
    }

    if (method === 'POST' && path === '/logout') {
      const token = parseCookies(req).get(SESSION_COOKIE);
      if (token) sessions.delete(token);
      res.writeHead(302, {
        location: '/login',
        'set-cookie': `${SESSION_COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0`,
      });
      res.end();
      return;
    }

    if (path.startsWith('/api/')) {
      if (!isAuthed(req)) {
        sendJson(res, 401, { error: 'Not signed in' });
        return;
      }
      await handleApi(req, res, path, method);
      return;
    }

    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' });
    res.end('Not found');
  }

  async function handleApi(
    req: IncomingMessage,
    res: ServerResponse,
    path: string,
    method: string,
  ): Promise<void> {
    const parts = path.split('/').filter((part) => part.length > 0);
    // /api/programs
    if (parts.length === 2 && parts[1] === 'programs') {
      if (method === 'GET') {
        sendJson(res, 200, { programs: listProgramDirs(rootDir).map(summarizeProgram) });
        return;
      }
      if (method === 'POST') {
        const input = await readJsonBody(req);
        const { config, tokens, brief } = buildConfig(input);
        const dirName = `${slugify(config.program.name)}-${randomBytes(3).toString('hex')}`;
        const dir = join(rootDir, dirName);
        Workspace.init(dir, config);
        if (brief) {
          mkdirSync(join(dir, '.bbr'), { recursive: true });
          writeFileSync(briefPath(dir), `${JSON.stringify(brief, null, 2)}\n`, 'utf8');
        }
        if (Object.keys(tokens).length > 0) sessionTokens.set(dir, tokens);
        sendJson(res, 201, { program: summarizeProgram(dir) });
        return;
      }
    }

    if (parts.length >= 3 && parts[1] === 'programs') {
      const dir = join(rootDir, decodeURIComponent(parts[2] ?? ''));
      if (!existsSync(join(dir, 'bbr.json'))) {
        sendJson(res, 404, { error: 'Program not found' });
        return;
      }
      const workspace = new Workspace(dir);
      const config = workspace.loadConfig();

      if (method === 'GET' && parts.length === 3) {
        sendJson(res, 200, programDetail(dir));
        return;
      }

      if (method === 'POST' && parts.length === 4 && parts[3] === 'session-tokens') {
        const body = await readJsonBody(req);
        const env: Record<string, string> = { ...(sessionTokens.get(dir) ?? {}) };
        const mapping: Record<string, string> = {
          userA: 'BBR_USERA_TOKEN',
          userB: 'BBR_USERB_TOKEN',
          admin: 'BBR_ADMIN_TOKEN',
        };
        for (const [key, envName] of Object.entries(mapping)) {
          const value = body[key];
          if (typeof value === 'string' && value) env[envName] = value;
        }
        sessionTokens.set(dir, env);
        sendJson(res, 200, { ok: true });
        return;
      }

      if (method === 'GET' && parts.length === 5 && parts[3] === 'reports') {
        const file = basename(decodeURIComponent(parts[4] ?? ''));
        const filePath = join(workspace.reportsDir, file);
        if (!file || !existsSync(filePath)) {
          sendJson(res, 404, { error: 'Report not found' });
          return;
        }
        const ext = file.split('.').pop()?.toLowerCase();
        const type =
          ext === 'html'
            ? 'text/html; charset=utf-8'
            : ext === 'json'
              ? 'application/json; charset=utf-8'
              : 'text/markdown; charset=utf-8';
        res.writeHead(200, { 'content-type': type });
        res.end(readFileSync(filePath));
        return;
      }

      if (method === 'POST' && parts.length === 4 && parts[3] === 'run') {
        const body = await readJsonBody(req);
        const action = typeof body.action === 'string' ? body.action : '';
        const baseUrl = config.scope.include[0] ?? '';
        let args: string[];
        switch (action) {
          case 'scope':
            args = ['scope', 'check', baseUrl];
            break;
          case 'browser':
            args = ['discover', 'browser', '--url', baseUrl];
            break;
          case 'crawl':
            args = ['discover', 'crawl', '--url', baseUrl, '--depth', '2', '--max-pages', '25'];
            break;
          case 'openapi': {
            const specUrlRaw =
              typeof body.url === 'string' && body.url.trim()
                ? body.url.trim()
                : `${baseUrl.replace(/\/+$/, '')}/openapi.json`;
            const guard = new ScopeGuard(config.scope);
            guard.assertAllowed(specUrlRaw, 'GET');
            const specResponse = await fetch(specUrlRaw, { signal: AbortSignal.timeout(30_000) });
            if (!specResponse.ok) {
              sendJson(res, 502, { error: `OpenAPI fetch failed: HTTP ${specResponse.status}` });
              return;
            }
            const specText = await specResponse.text();
            JSON.parse(specText) as unknown;
            const specPath = join(workspace.ensureEvidenceDir(), '..', 'openapi.json');
            mkdirSync(workspace.dataDir, { recursive: true });
            writeFileSync(specPath, specText, 'utf8');
            args = ['discover', 'openapi', '--file', specPath];
            break;
          }
          case 'resources': {
            const endpoint = typeof body.endpoint === 'string' ? body.endpoint.trim() : '';
            const account =
              typeof body.account === 'string' && body.account ? body.account : 'userA';
            if (!endpoint) {
              sendJson(res, 400, { error: 'Resource endpoint is required' });
              return;
            }
            args = ['resources', 'scan', '--account', account, '--endpoint', endpoint];
            break;
          }
          case 'scenarios':
            args = ['scenarios', 'generate'];
            break;
          case 'test':
            args = body.approve === true ? ['test', 'run', '--approve'] : ['test', 'run'];
            break;
          case 'validate': {
            const findingId = typeof body.findingId === 'string' ? body.findingId : '';
            if (!findingId) {
              sendJson(res, 400, { error: 'findingId is required' });
              return;
            }
            args = ['validate', findingId];
            break;
          }
          case 'report': {
            const findingId = typeof body.findingId === 'string' ? body.findingId : '';
            const format = body.format === 'html' || body.format === 'json' ? body.format : 'md';
            if (!findingId) {
              sendJson(res, 400, { error: 'findingId is required' });
              return;
            }
            args = ['report', findingId, '--format', format];
            break;
          }
          default:
            sendJson(res, 400, { error: `Unknown action: ${action}` });
            return;
        }
        const result = await runCli(args, dir, sessionTokens.get(dir) ?? {});
        sendJson(res, 200, result);
        return;
      }
    }

    sendJson(res, 404, { error: 'Not found' });
  }

  await new Promise<void>((resolvePromise, rejectPromise) => {
    server.once('error', rejectPromise);
    server.listen(options.port ?? 0, host, () => {
      server.off('error', rejectPromise);
      resolvePromise();
    });
  });
  const address = server.address();
  if (address === null || typeof address === 'string') {
    throw new Error('Web server did not bind to a TCP port');
  }
  return {
    server,
    url: `http://${host}:${address.port}`,
    rootDir,
    close: () =>
      new Promise<void>((resolvePromise, rejectPromise) => {
        server.close((error) => (error ? rejectPromise(error) : resolvePromise()));
      }),
  };
}
