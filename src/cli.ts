#!/usr/bin/env node
/**
 * bbr - command line interface for the bug bounty research engine.
 *
 * Every network-touching command goes through SafeHttpClient, so scope
 * enforcement, approval gates, rate limiting and audit logging always apply.
 */

import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { createInterface } from 'node:readline/promises';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';

import { AccountManager, MissingSecretError } from './accounts.ts';
import { AuditLog } from './audit.ts';
import { discoverFromOpenApi } from './api-discovery.ts';
import { exploreWithBrowser } from './browser.ts';
import { extractResourceIds, findOwnerMarker } from './authorization.ts';
import {
  discoverFromHar,
  discoverFromHtml,
  discoverFromJs,
  discoverFromRobots,
  discoverFromSitemap,
  crawl,
  importDiscovered,
} from './discovery.ts';
import type { DiscoveredEndpoint } from './discovery.ts';
import { defaultConfig } from './config.ts';
import type { ProgramConfig } from './config.ts';
import { exportWorkspaceDatabase } from './database.ts';
import { EvidenceStore } from './evidence.ts';
import { AutoApproveGate, SafeHttpClient } from './http.ts';
import type { ApprovalGate, ApprovalRequest } from './http.ts';
import { HTTP_METHODS } from './models.ts';
import type { Finding, HttpMethod, Scenario } from './models.ts';
import { redactUrl } from './redact.ts';
import { formatReport, reportExtension } from './reporting.ts';
import type { ReportFormat } from './reporting.ts';
import { generateScenarios } from './scenarios.ts';
import { ScopeGuard, ScopeViolationError } from './scope.ts';
import { accountContexts, runScenarios } from './testing.ts';
import type { TestDependencies } from './testing.ts';
import { detectTools, formatToolTable } from './tools.ts';
import { buildConfig, startWebServer } from './web.ts';
import { validateFinding } from './validation.ts';
import { Workspace } from './workspace.ts';

const VERSION = '0.1.0';

interface CliContext {
  workspace: Workspace;
  config: ProgramConfig;
  audit: AuditLog;
  json: boolean;
}

class InteractiveApprovalGate implements ApprovalGate {
  async approve(request: ApprovalRequest): Promise<boolean> {
    if (!process.stdin.isTTY) {
      console.error(
        `Refusing ${request.method} ${redactUrl(request.url)} in a non-interactive session. Re-run with --approve to pre-approve sensitive requests.`,
      );
      return false;
    }
    const rl = createInterface({ input: process.stdin, output: process.stdout });
    try {
      const answer = await rl.question(
        `\nApprove ${request.method} ${redactUrl(request.url)}?\n  Reason: ${request.reason}\n  [y/N] `,
      );
      return /^y(es)?$/i.test(answer.trim());
    } finally {
      rl.close();
    }
  }
}

function extractGlobals(argv: string[]): { rest: string[]; workspaceDir: string; json: boolean } {
  let workspaceDir = process.cwd();
  let json = false;
  const rest: string[] = [];
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i] ?? '';
    if (arg === '--workspace' || arg === '-w') {
      const value = argv[i + 1];
      if (value) {
        workspaceDir = resolve(value);
        i += 1;
      }
    } else if (arg.startsWith('--workspace=')) {
      workspaceDir = resolve(arg.slice('--workspace='.length));
    } else if (arg === '--json') {
      json = true;
    } else {
      rest.push(arg);
    }
  }
  return { rest, workspaceDir, json };
}

function openContext(dir: string, json: boolean): CliContext {
  const workspace = new Workspace(dir);
  if (!workspace.exists()) {
    throw new Error(`No bbr.json found in ${workspace.root}. Run "bbr init" first.`);
  }
  const config = workspace.loadConfig();
  const audit = new AuditLog(workspace.auditPath, { alsoConsole: !json });
  return { workspace, config, audit, json };
}

function buildClient(ctx: CliContext, approveAll: boolean): SafeHttpClient {
  return new SafeHttpClient({
    scope: ctx.config.scope,
    audit: ctx.audit,
    ...(ctx.config.userAgent ? { userAgent: ctx.config.userAgent } : {}),
    ...(ctx.config.request?.timeoutMs ? { timeoutMs: ctx.config.request.timeoutMs } : {}),
    ...(ctx.config.request?.maxResponseBytes
      ? { maxResponseBytes: ctx.config.request.maxResponseBytes }
      : {}),
    ...(ctx.config.request?.headers ? { defaultHeaders: ctx.config.request.headers } : {}),
    requireApprovalForMethods: ctx.config.requireApprovalForMethods,
    approvalGate: approveAll ? new AutoApproveGate() : new InteractiveApprovalGate(),
  });
}

function buildAccounts(ctx: CliContext): AccountManager {
  return new AccountManager(ctx.config.accounts, process.env, ctx.workspace.secretsPath);
}

function emit(json: boolean, human: string, value: unknown): void {
  if (json) {
    console.log(JSON.stringify(value, null, 2));
  } else if (human.length > 0) {
    console.log(human);
  }
}

function table(headers: string[], rows: string[][]): string {
  const widths = headers.map((header, index) =>
    Math.max(header.length, ...rows.map((row) => (row[index] ?? '').length)),
  );
  const line = (cells: string[]): string =>
    cells
      .map((cell, index) => cell.padEnd(widths[index] ?? 0))
      .join('  ')
      .trimEnd();
  return [
    line(headers),
    widths.map((width) => '-'.repeat(width)).join('  '),
    ...rows.map((row) => line(row)),
  ].join('\n');
}

function truncate(value: string, max = 90): string {
  const single = value.replace(/\s+/g, ' ').trim();
  return single.length <= max ? single : `${single.slice(0, max - 1)}...`;
}

async function readTextInput(
  options: { file?: string; url?: string; base?: string },
  client?: SafeHttpClient,
): Promise<{ text: string; baseUrl?: string }> {
  if (options.file) {
    const text = readFileSync(resolve(options.file), 'utf8');
    return options.base ? { text, baseUrl: options.base } : { text };
  }
  if (options.url) {
    if (!client) throw new Error('HTTP client unavailable');
    const response = await client.request({ method: 'GET', url: options.url });
    return { text: response.body, baseUrl: response.finalUrl };
  }
  throw new Error('Provide --file or --url');
}

function importOpenApi(
  ctx: CliContext,
  spec: unknown,
  baseUrl?: string,
): { endpoints: number; features: number } {
  const discovered = discoverFromOpenApi(spec, baseUrl);
  const inventory = ctx.workspace.inventory();
  let features = 0;
  for (const item of discovered) {
    const endpoint = inventory.addEndpoint({
      method: item.method,
      ...(item.url ? { url: item.url } : {}),
      ...(item.normalizedPath ? { normalizedPath: item.normalizedPath } : {}),
      ...(item.host ? { host: item.host } : {}),
      ...(item.params ? { params: item.params } : {}),
      ...(item.auth ? { auth: item.auth } : {}),
      source: 'openapi',
    });
    if (item.featureName) {
      inventory.addFeature({
        name: item.featureName,
        description: item.description ?? '',
        endpointId: endpoint.id,
        method: item.method,
        authRequired: 'unknown',
      });
      features += 1;
    }
  }
  ctx.workspace.saveInventory(inventory);
  return { endpoints: discovered.length, features };
}

async function cmdInit(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    options: { name: { type: 'string' }, force: { type: 'boolean' } },
    allowPositionals: true,
  });
  const target = positionals[0] ? resolve(positionals[0]) : workspaceDir;
  const workspace = Workspace.init(
    target,
    defaultConfig(values.name ?? 'My Authorized Program'),
    values.force ?? false,
  );
  emit(
    json,
    `Initialized workspace at ${workspace.root}\n  Config:  ${workspace.configPath}\n  Data:    ${workspace.dataDir}\n  Reports: ${workspace.reportsDir}\n\nNext:\n  1. Edit bbr.json: authorized scope and test-account environment variable names.\n  2. Export account secrets (BBR_* env vars or .bbr/secrets.json, never committed).\n  3. Run "bbr tools" to see optional integrations.\n  4. Run "bbr discover ..." to map the application.`,
    { root: workspace.root, config: workspace.configPath },
  );
  return 0;
}

async function cmdProgram(args: string[], json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  if ((sub ?? 'create') !== 'create') {
    throw new Error('Usage: bbr program create <workspace-dir> --file details.json [--force]');
  }
  const { values, positionals } = parseArgs({
    args: rest,
    options: { file: { type: 'string' }, force: { type: 'boolean' } },
    allowPositionals: true,
  });
  const target = positionals[0] ? resolve(positionals[0]) : null;
  if (!target) {
    throw new Error('Usage: bbr program create <workspace-dir> --file details.json [--force]');
  }
  if (!values.file) {
    throw new Error('--file is required (program details JSON, no token values)');
  }
  const detailsPath = resolve(values.file);
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(detailsPath, 'utf8'));
  } catch (error) {
    throw new Error(
      `Program details file is not valid JSON: ${error instanceof Error ? error.message : String(error)}`,
    );
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Program details file must contain a JSON object');
  }
  const details = parsed as Record<string, unknown>;
  const rawAccounts = Array.isArray(details.accounts) ? details.accounts : [];
  for (const raw of rawAccounts) {
    if (
      typeof raw === 'object' &&
      raw !== null &&
      'token' in raw &&
      typeof (raw as { token?: unknown }).token === 'string' &&
      ((raw as { token: string }).token as string).length > 0
    ) {
      throw new Error(
        'Program details must not contain token values. Set BBR_USERA_TOKEN / BBR_USERB_TOKEN / BBR_ADMIN_TOKEN in your environment and reference them with tokenEnv instead.',
      );
    }
  }
  const { config, brief } = buildConfig(details);
  // Validate that every scope entry parses as an authorized surface before writing anything.
  new ScopeGuard(config.scope);
  const workspace = Workspace.init(target, config, values.force ?? false);
  if (brief) {
    mkdirSync(workspace.dataDir, { recursive: true });
    writeFileSync(
      join(workspace.dataDir, 'program-brief.json'),
      `${JSON.stringify(brief, null, 2)}\n`,
      'utf8',
    );
  }
  const headerNames = Object.keys(config.request?.headers ?? {});
  emit(
    json,
    [
      `Created program workspace: ${workspace.root}`,
      `  Program: ${config.program.name}${config.program.platform ? ` (${config.program.platform})` : ''}`,
      `  Scope in: ${config.scope.include.join(', ')}`,
      `  Scope out: ${(config.scope.exclude ?? []).join(', ') || '(none)'}`,
      `  Rate: ${config.scope.rateLimit?.requestsPerSecond ?? 2} req/s${config.userAgent ? ` · User-Agent: ${config.userAgent}` : ''}${headerNames.length > 0 ? ` · Headers: ${headerNames.join(', ')}` : ''}`,
      brief
        ? '  Program brief saved to .bbr/program-brief.json'
        : '  Program brief: (no description/rules fields supplied)',
      '',
      'Next:',
      '  1. Set account token env vars (BBR_USERA_TOKEN, BBR_USERB_TOKEN, BBR_ADMIN_TOKEN).',
      '  2. Run "bbr accounts list --check" and "bbr scope check <first in-scope URL>".',
      '  3. Run discovery, then tests, from OpenCode or the CLI.',
    ].join('\n'),
    { root: workspace.root, config: workspace.configPath, brief },
  );
  return 0;
}

async function cmdScope(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    options: { method: { type: 'string', short: 'm' } },
    allowPositionals: true,
  });
  const sub = positionals[0];
  if (sub !== 'check') {
    throw new Error('Usage: bbr scope check <url> [--method GET]');
  }
  const target = positionals[1];
  if (!target) throw new Error('Missing URL: bbr scope check <url>');
  const ctx = openContext(workspaceDir, json);
  const guard = new ScopeGuard(ctx.config.scope);
  const decision = guard.check(target, values.method);
  ctx.audit.record({
    action: 'scope.check',
    target,
    ...(values.method ? { method: values.method } : {}),
    decision: decision.allowed ? 'allowed' : 'denied',
    detail: decision.reason,
  });
  emit(
    json,
    `${decision.allowed ? 'IN SCOPE' : 'OUT OF SCOPE'}: ${target}\nReason: ${decision.reason}${decision.matchedRule ? `\nMatched rule: ${decision.matchedRule}` : ''}`,
    { url: target, ...decision },
  );
  return decision.allowed ? 0 : 2;
}

async function cmdDiscover(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  if (!sub) {
    throw new Error('Usage: bbr discover <html|js|robots|sitemap|openapi|har|crawl> [options]');
  }
  switch (sub) {
    case 'html': {
      const { values } = parseArgs({
        args: rest,
        options: { file: { type: 'string' }, url: { type: 'string' }, base: { type: 'string' } },
      });
      const ctx = openContext(workspaceDir, json);
      const input = await readTextInput(
        {
          ...(values.file ? { file: values.file } : {}),
          ...(values.url ? { url: values.url } : {}),
          ...(values.base ? { base: values.base } : {}),
        },
        buildClient(ctx, false),
      );
      if (!input.baseUrl) throw new Error('--base is required when reading HTML from a file');
      const discovery = discoverFromHtml(input.text, input.baseUrl);
      const endpoints: DiscoveredEndpoint[] = [
        ...discovery.links.map((url) => ({
          method: 'GET' as const,
          url,
          source: 'crawl' as const,
        })),
        ...discovery.scripts.map((url) => ({ method: 'GET' as const, url, source: 'js' as const })),
        ...discovery.inlineEndpoints.map((url) => ({
          method: 'GET' as const,
          url,
          source: 'js' as const,
        })),
      ];
      const inventory = ctx.workspace.inventory();
      const result = importDiscovered(inventory, endpoints, discovery.forms);
      ctx.workspace.saveInventory(inventory);
      emit(
        json,
        `HTML discovery: ${endpoints.length} candidate URLs, ${discovery.forms.length} forms\nNew endpoints: ${result.endpointsAdded}, new features: ${result.featuresAdded}`,
        { ...result, candidates: endpoints.length, forms: discovery.forms.length },
      );
      return 0;
    }
    case 'js': {
      const { values } = parseArgs({
        args: rest,
        options: { file: { type: 'string' }, url: { type: 'string' }, base: { type: 'string' } },
      });
      const ctx = openContext(workspaceDir, json);
      const input = await readTextInput(
        {
          ...(values.file ? { file: values.file } : {}),
          ...(values.url ? { url: values.url } : {}),
          ...(values.base ? { base: values.base } : {}),
        },
        buildClient(ctx, false),
      );
      if (!input.baseUrl) throw new Error('--base is required when reading JavaScript from a file');
      const urls = discoverFromJs(input.text, input.baseUrl);
      const inventory = ctx.workspace.inventory();
      const result = importDiscovered(
        inventory,
        urls.map((url) => ({ method: 'GET' as const, url, source: 'js' as const })),
      );
      ctx.workspace.saveInventory(inventory);
      emit(
        json,
        `JavaScript discovery: ${urls.length} candidate URLs, ${result.endpointsAdded} new endpoints`,
        {
          candidates: urls,
          ...result,
        },
      );
      return 0;
    }
    case 'robots': {
      const { values } = parseArgs({ args: rest, options: { url: { type: 'string' } } });
      if (!values.url) throw new Error('--url is required');
      const ctx = openContext(workspaceDir, json);
      const origin = new URL(values.url).origin;
      const robotsUrl = values.url.endsWith('/robots.txt') ? values.url : `${origin}/robots.txt`;
      const response = await buildClient(ctx, false).request({ method: 'GET', url: robotsUrl });
      const paths = discoverFromRobots(response.body, origin);
      const inventory = ctx.workspace.inventory();
      const result = importDiscovered(
        inventory,
        paths.map((url) => ({ method: 'GET' as const, url, source: 'robots' as const })),
      );
      ctx.workspace.saveInventory(inventory);
      emit(
        json,
        `robots.txt: ${paths.length} candidate paths, ${result.endpointsAdded} new endpoints`,
        {
          candidates: paths,
          ...result,
        },
      );
      return 0;
    }
    case 'sitemap': {
      const { values } = parseArgs({ args: rest, options: { url: { type: 'string' } } });
      if (!values.url) throw new Error('--url is required');
      const ctx = openContext(workspaceDir, json);
      const sitemapUrl = values.url.endsWith('.xml')
        ? values.url
        : `${new URL(values.url).origin}/sitemap.xml`;
      const response = await buildClient(ctx, false).request({ method: 'GET', url: sitemapUrl });
      const urls = discoverFromSitemap(response.body);
      const inventory = ctx.workspace.inventory();
      const result = importDiscovered(
        inventory,
        urls.map((url) => ({ method: 'GET' as const, url, source: 'sitemap' as const })),
      );
      ctx.workspace.saveInventory(inventory);
      emit(json, `sitemap: ${urls.length} URLs, ${result.endpointsAdded} new endpoints`, {
        candidates: urls,
        ...result,
      });
      return 0;
    }
    case 'openapi': {
      const { values } = parseArgs({
        args: rest,
        options: { file: { type: 'string' }, base: { type: 'string' } },
      });
      if (!values.file) throw new Error('--file is required (OpenAPI/Swagger JSON)');
      const ctx = openContext(workspaceDir, json);
      const text = readFileSync(resolve(values.file), 'utf8');
      let spec: unknown;
      try {
        spec = JSON.parse(text);
      } catch {
        throw new Error(
          'OpenAPI input must be JSON. Convert YAML specs to JSON first (e.g. with yq).',
        );
      }
      const result = importOpenApi(ctx, spec, values.base);
      emit(
        json,
        `OpenAPI import: ${result.endpoints} operations, ${result.features} named features`,
        result,
      );
      return 0;
    }
    case 'har': {
      const { values } = parseArgs({
        args: rest,
        options: { file: { type: 'string' }, all: { type: 'boolean' } },
      });
      if (!values.file) throw new Error('--file is required (HAR JSON)');
      const ctx = openContext(workspaceDir, json);
      const har: unknown = JSON.parse(readFileSync(resolve(values.file), 'utf8'));
      const entries = discoverFromHar(har);
      const guard = new ScopeGuard(ctx.config.scope);
      const inventory = ctx.workspace.inventory();
      let imported = 0;
      let skipped = 0;
      for (const entry of entries) {
        if (!values.all && !guard.isAllowed(entry.url, entry.method)) {
          skipped += 1;
          continue;
        }
        inventory.addEndpoint({
          method: entry.method,
          url: entry.url,
          source: 'har',
          params: entry.queryParams.map((name) => ({ name, location: 'query' as const })),
        });
        imported += 1;
      }
      ctx.workspace.saveInventory(inventory);
      emit(
        json,
        `HAR import: ${imported} in-scope requests imported, ${skipped} out-of-scope skipped${values.all ? ' (--all: scope filter disabled)' : ''}`,
        { imported, skipped, total: entries.length },
      );
      return 0;
    }
    case 'crawl': {
      const { values } = parseArgs({
        args: rest,
        options: {
          url: { type: 'string' },
          depth: { type: 'string' },
          'max-pages': { type: 'string' },
        },
      });
      if (!values.url) throw new Error('--url is required');
      const ctx = openContext(workspaceDir, json);
      const client = buildClient(ctx, false);
      const result = await crawl(client, values.url, {
        maxDepth: values.depth ? Number(values.depth) : 2,
        maxPages: values['max-pages'] ? Number(values['max-pages']) : 25,
      });
      const inventory = ctx.workspace.inventory();
      const imported = importDiscovered(inventory, result.endpoints, result.forms);
      ctx.workspace.saveInventory(inventory);
      emit(
        json,
        `Crawl: ${result.pagesVisited.length} pages, ${imported.endpointsAdded} new endpoints, ${imported.featuresAdded} new features, ${result.errors.length} errors`,
        { pages: result.pagesVisited, ...imported, errors: result.errors },
      );
      return 0;
    }
    case 'browser': {
      const { values } = parseArgs({
        args: rest,
        options: {
          url: { type: 'string' },
          'max-pages': { type: 'string' },
        },
      });
      if (!values.url) throw new Error('--url is required');
      const ctx = openContext(workspaceDir, json);
      const guard = new ScopeGuard(ctx.config.scope);
      const startDecision = guard.check(values.url, 'GET');
      if (!startDecision.allowed) {
        ctx.audit.record({
          action: 'discover.browser',
          target: values.url,
          method: 'GET',
          decision: 'denied',
          detail: startDecision.reason,
        });
        throw new ScopeViolationError(values.url, startDecision);
      }
      const exploration = await exploreWithBrowser(values.url, {
        maxPages: values['max-pages'] ? Number(values['max-pages']) : 5,
        scopeCheck: (url) => guard.isAllowed(url),
      });
      ctx.audit.record({
        action: 'discover.browser',
        target: values.url,
        method: 'GET',
        decision: exploration.available ? 'allowed' : 'info',
        detail: exploration.reason,
      });
      if (!exploration.available) {
        emit(
          json,
          `Browser discovery unavailable: ${exploration.reason}\nHint: install Playwright or use "bbr discover crawl" instead.`,
          { available: false, reason: exploration.reason, pages: [], networkRequests: [] },
        );
        return 0;
      }
      const endpoints: DiscoveredEndpoint[] = [];
      for (const page of exploration.pages) {
        for (const link of page.links) {
          endpoints.push({ method: 'GET', url: link, source: 'browser' });
        }
      }
      for (const request of exploration.networkRequests) {
        const method = request.method.toUpperCase() as HttpMethod;
        endpoints.push({
          method: HTTP_METHODS.includes(method) ? method : 'GET',
          url: request.url,
          source: 'browser',
        });
      }
      const forms = exploration.pages.flatMap((page) =>
        page.forms.map((form) => ({
          action: form.action || page.url,
          method: (HTTP_METHODS.includes(form.method.toUpperCase() as HttpMethod)
            ? form.method.toUpperCase()
            : 'GET') as HttpMethod,
          inputs: form.fields.map((name) => ({
            name,
            type: /password/i.test(name) ? 'password' : 'text',
          })),
        })),
      );
      const inventory = ctx.workspace.inventory();
      const imported = importDiscovered(inventory, endpoints, forms);
      ctx.workspace.saveInventory(inventory);
      emit(
        json,
        `Browser discovery: ${exploration.pages.length} pages, ${exploration.networkRequests.length} in-scope network requests, ${imported.endpointsAdded} new endpoints, ${imported.featuresAdded} new features`,
        {
          available: true,
          reason: exploration.reason,
          pages: exploration.pages,
          networkRequests: exploration.networkRequests,
          ...imported,
        },
      );
      return 0;
    }
    default:
      throw new Error(`Unknown discover subcommand: ${sub}`);
  }
}

async function cmdInventory(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  const ctx = openContext(workspaceDir, json);
  const inventory = ctx.workspace.inventory();
  switch (sub ?? 'list') {
    case 'list': {
      const { values } = parseArgs({
        args: rest,
        options: { type: { type: 'string' }, limit: { type: 'string' } },
      });
      const limit = values.limit ? Number(values.limit) : 200;
      if ((values.type ?? 'features') === 'endpoints') {
        const rows = inventory
          .endpoints()
          .slice(0, limit)
          .map((endpoint) => [
            endpoint.id,
            endpoint.method,
            `${endpoint.host}${endpoint.normalizedPath}`,
            endpoint.auth,
            endpoint.source,
            endpoint.inScope ? 'in' : 'OUT',
          ]);
        emit(
          json,
          table(['ID', 'METHOD', 'PATH', 'AUTH', 'SOURCE', 'SCOPE'], rows),
          inventory.endpoints(),
        );
      } else {
        const rows = inventory
          .features()
          .slice(0, limit)
          .map((feature) => {
            const endpoint = inventory.endpointForFeature(feature);
            return [
              feature.id,
              truncate(feature.name, 36),
              endpoint ? `${endpoint.method} ${endpoint.normalizedPath}` : '-',
              feature.testingStatus,
              feature.validationStatus,
            ];
          });
        emit(
          json,
          table(['ID', 'FEATURE', 'ENDPOINT', 'TESTING', 'VALIDATION'], rows),
          inventory.features(),
        );
      }
      return 0;
    }
    case 'stats': {
      const stats = inventory.stats();
      emit(
        json,
        [
          `Features: ${stats.features}  Endpoints: ${stats.endpoints} (${stats.inScopeEndpoints} in scope)`,
          `Testing:  ${JSON.stringify(stats.byTestingStatus)}`,
          `Validation: ${JSON.stringify(stats.byValidationStatus)}`,
          `Methods:  ${JSON.stringify(stats.endpointsByMethod)}`,
        ].join('\n'),
        stats,
      );
      return 0;
    }
    case 'export': {
      const { values } = parseArgs({
        args: rest,
        options: { format: { type: 'string' }, output: { type: 'string' } },
      });
      const format = values.format ?? 'json';
      if (format !== 'json' && format !== 'csv') throw new Error('--format must be json or csv');
      const content = format === 'json' ? inventory.toJson() : inventory.toCsv();
      if (values.output) {
        writeFileSync(resolve(values.output), content, 'utf8');
        emit(json, `Exported ${format.toUpperCase()} inventory to ${resolve(values.output)}`, {
          format,
          path: resolve(values.output),
        });
      } else {
        process.stdout.write(content);
      }
      return 0;
    }
    case 'import': {
      const { values } = parseArgs({
        args: rest,
        options: { file: { type: 'string' }, format: { type: 'string' }, base: { type: 'string' } },
      });
      if (!values.file) throw new Error('--file is required');
      const text = readFileSync(resolve(values.file), 'utf8');
      const format = values.format ?? (values.file.endsWith('.csv') ? 'csv' : 'json');
      if (format === 'json') {
        const imported = await import('./inventory.ts').then((mod) => mod.Inventory.fromJson(text));
        for (const endpoint of imported.endpoints()) {
          inventory.addEndpoint({ ...endpoint, source: endpoint.source });
        }
        for (const feature of imported.features()) inventory.addFeature({ ...feature });
        ctx.workspace.saveInventory(inventory);
        emit(
          json,
          `Imported JSON inventory: ${imported.features().length} features, ${imported.endpoints().length} endpoints`,
          {
            features: imported.features().length,
            endpoints: imported.endpoints().length,
          },
        );
      } else {
        const result = inventory.importCsv(text, values.base ? { baseUrl: values.base } : {});
        ctx.workspace.saveInventory(inventory);
        emit(
          json,
          `Imported CSV inventory: ${result.imported} new, ${result.updated} updated`,
          result,
        );
      }
      return 0;
    }
    default:
      throw new Error(`Unknown inventory subcommand: ${sub}`);
  }
}

async function cmdAccounts(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  if ((sub ?? 'list') !== 'list') throw new Error(`Unknown accounts subcommand: ${sub}`);
  const { values } = parseArgs({ args: rest, options: { check: { type: 'boolean' } } });
  const ctx = openContext(workspaceDir, json);
  const manager = buildAccounts(ctx);
  const rows: string[][] = [];
  const details: Array<Record<string, unknown>> = [];
  for (const account of ctx.config.accounts) {
    const refs = Object.entries(account.secrets).map(([key, value]) => `${key}=${value}`);
    let status = 'not checked';
    if (values.check) {
      try {
        manager.resolve(account.id);
        status = 'secrets OK';
      } catch (error) {
        status =
          error instanceof MissingSecretError
            ? `MISSING ${error.variable}`
            : error instanceof Error
              ? error.message
              : String(error);
      }
    }
    rows.push([
      account.id,
      account.label,
      account.role,
      account.username ?? '-',
      refs.join(','),
      status,
    ]);
    details.push({
      id: account.id,
      label: account.label,
      role: account.role,
      username: account.username ?? null,
      secretRefs: account.secrets,
      status,
    });
  }
  emit(json, table(['ID', 'LABEL', 'ROLE', 'USERNAME', 'SECRET REFS', 'STATUS'], rows), details);
  return 0;
}

async function cmdResources(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  const ctx = openContext(workspaceDir, json);
  switch (sub ?? 'list') {
    case 'scan': {
      const { values } = parseArgs({
        args: rest,
        options: {
          endpoint: { type: 'string' },
          account: { type: 'string' },
          method: { type: 'string' },
        },
      });
      if (!values.endpoint || !values.account)
        throw new Error('--endpoint and --account are required');
      const manager = buildAccounts(ctx);
      const account = manager.byId(values.account);
      if (!account) throw new Error(`Unknown account: ${values.account}`);
      const headers = manager.resolve(values.account).authHeaders;
      const response = await buildClient(ctx, false).request({
        method: values.method ?? 'GET',
        url: values.endpoint,
        headers,
        accountId: values.account,
        reason: 'Resource registration for multi-account testing',
      });
      const ids = extractResourceIds(response.body);
      const marker = findOwnerMarker(
        response.body,
        [account.username, account.label].filter((value): value is string => Boolean(value)),
      );
      const resources = ctx.workspace.loadResources();
      let added = 0;
      for (const id of ids) {
        const exists = resources.some(
          (resource) =>
            resource.accountId === values.account &&
            resource.endpoint === values.endpoint &&
            resource.resourceId === id,
        );
        if (!exists) {
          resources.push({
            accountId: values.account,
            endpoint: values.endpoint,
            resourceId: id,
            ...(marker ? { marker } : {}),
            foundAt: new Date().toISOString(),
          });
          added += 1;
        }
      }
      ctx.workspace.saveResources(resources);
      emit(
        json,
        `Registered ${added} new resources for ${values.account} (HTTP ${response.status}).${ids.length === 0 ? ' No id-like fields found in the JSON response.' : ''}`,
        { added, ids, marker: marker ?? null, status: response.status },
      );
      return 0;
    }
    case 'list': {
      const resources = ctx.workspace.loadResources();
      const rows = resources.map((resource) => [
        resource.accountId,
        resource.resourceId,
        resource.endpoint,
        resource.marker ?? '-',
      ]);
      emit(
        json,
        resources.length === 0
          ? 'No resources registered yet.'
          : table(['ACCOUNT', 'RESOURCE', 'ENDPOINT', 'MARKER'], rows),
        resources,
      );
      return 0;
    }
    default:
      throw new Error(`Unknown resources subcommand: ${sub}`);
  }
}

async function cmdScenarios(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  const ctx = openContext(workspaceDir, json);
  switch (sub ?? 'list') {
    case 'generate': {
      parseArgs({ args: rest, options: {} });
      const inventory = ctx.workspace.inventory();
      const generated = generateScenarios({ inventory, accounts: ctx.config.accounts });
      const existing = ctx.workspace.loadScenarios();
      const key = (scenario: Scenario): string =>
        `${scenario.kind}|${[...scenario.endpointIds].sort().join(',')}`;
      const known = new Set(existing.map(key));
      const fresh = generated.filter((scenario) => !known.has(key(scenario)));
      ctx.workspace.saveScenarios([...existing, ...fresh]);
      for (const scenario of fresh) {
        for (const featureId of scenario.featureIds) {
          const feature = inventory.feature(featureId);
          if (feature && feature.testingStatus === 'not_tested')
            inventory.setTestingStatus(featureId, 'planned');
        }
      }
      ctx.workspace.saveInventory(inventory);
      emit(
        json,
        `Generated ${fresh.length} new scenarios (${generated.length - fresh.length} already existed).\n${truncate(
          fresh.map((scenario) => `[P${scenario.priority}] ${scenario.title}`).join('\n') ||
            '(none)',
          1200,
        )}`,
        fresh,
      );
      return 0;
    }
    case 'list': {
      const scenarios = ctx.workspace.loadScenarios();
      const rows = scenarios.map((scenario) => [
        scenario.id,
        `P${scenario.priority}`,
        scenario.kind,
        scenario.status,
        truncate(scenario.title, 60),
      ]);
      emit(
        json,
        scenarios.length === 0
          ? 'No scenarios yet. Run "bbr scenarios generate".'
          : table(['ID', 'PRI', 'KIND', 'STATUS', 'TITLE'], rows),
        scenarios,
      );
      return 0;
    }
    default:
      throw new Error(`Unknown scenarios subcommand: ${sub}`);
  }
}

async function cmdTest(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  if ((sub ?? 'run') !== 'run') throw new Error(`Unknown test subcommand: ${sub}`);
  const { values } = parseArgs({
    args: rest,
    options: {
      scenario: { type: 'string', multiple: true },
      approve: { type: 'boolean' },
      max: { type: 'string' },
    },
  });
  const ctx = openContext(workspaceDir, json);
  const approveAll = values.approve ?? false;
  const client = buildClient(ctx, approveAll);
  if (approveAll) {
    ctx.audit.record({
      action: 'cli.approve-all',
      decision: 'approved',
      detail: 'Sensitive requests pre-approved via --approve',
    });
  }
  const deps: TestDependencies = {
    client,
    accounts: buildAccounts(ctx),
    inventory: ctx.workspace.inventory(),
    evidence: new EvidenceStore(ctx.workspace.ensureEvidenceDir()),
  };
  const requested = values.scenario ?? [];
  const all = ctx.workspace.loadScenarios();
  const selected =
    requested.length > 0
      ? all.filter((scenario) => requested.includes(scenario.id))
      : all.filter((scenario) => scenario.status === 'new' || scenario.status === 'planned');
  if (requested.length > 0 && selected.length !== requested.length) {
    throw new Error('One or more scenario IDs do not exist');
  }
  if (selected.length === 0) {
    emit(
      json,
      'No runnable scenarios. Run "bbr scenarios generate" first or pass --scenario <id>.',
      [],
    );
    return 0;
  }
  const output = await runScenarios(deps, {
    scenarios: selected,
    resources: ctx.workspace.loadResources(),
    ...(values.max ? { maxTests: Number(values.max) } : {}),
  });
  ctx.workspace.saveInventory(deps.inventory);
  ctx.workspace.saveScenarios(all);
  ctx.workspace.appendTestResults(output.results);
  for (const finding of output.findings) ctx.workspace.upsertFinding(finding);
  const rows = output.results.map((result) => [
    result.scenarioId,
    result.outcome,
    truncate(result.summary, 70),
  ]);
  emit(
    json,
    `${table(['SCENARIO', 'OUTCOME', 'SUMMARY'], rows)}\n\nFindings created: ${output.findings.length}${
      output.findings.length > 0
        ? `\n${output.findings.map((finding) => `  ${finding.id}  ${finding.title}`).join('\n')}`
        : ''
    }`,
    { results: output.results, findings: output.findings },
  );
  return 0;
}

async function cmdValidate(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    options: { repeats: { type: 'string' } },
    allowPositionals: true,
  });
  const findingId = positionals[0];
  if (!findingId) throw new Error('Usage: bbr validate <finding-id> [--repeats 2]');
  const ctx = openContext(workspaceDir, json);
  const findings = ctx.workspace.loadFindings();
  const finding = findings.find((candidate) => candidate.id === findingId);
  if (!finding) throw new Error(`Unknown finding: ${findingId}`);
  const evidenceStore = new EvidenceStore(ctx.workspace.ensureEvidenceDir());
  let scenarioId: string | undefined;
  for (const evidenceId of finding.evidenceIds) {
    try {
      const record = evidenceStore.load(evidenceId);
      if (record.scenarioId) {
        scenarioId = record.scenarioId;
        break;
      }
    } catch {
      // Missing evidence is reported by validateFinding itself.
    }
  }
  const scenario = scenarioId
    ? ctx.workspace.loadScenarios().find((candidate) => candidate.id === scenarioId)
    : undefined;
  const deps: TestDependencies = {
    client: buildClient(ctx, false),
    accounts: buildAccounts(ctx),
    inventory: ctx.workspace.inventory(),
    evidence: evidenceStore,
  };
  const outcome = await validateFinding({
    finding,
    ...(scenario ? { scenario } : {}),
    deps,
    resources: ctx.workspace.loadResources(),
    ...(values.repeats ? { repeats: Number(values.repeats) } : {}),
  });
  ctx.workspace.upsertFinding(outcome.finding);
  if (outcome.finding.featureId) {
    const inventory = deps.inventory;
    if (inventory.feature(outcome.finding.featureId)) {
      const status = outcome.finding.status;
      inventory.setValidationStatus(
        outcome.finding.featureId,
        status === 'confirmed'
          ? 'confirmed'
          : status === 'false_positive'
            ? 'false_positive'
            : 'validating',
      );
      ctx.workspace.saveInventory(inventory);
    }
  }
  emit(
    json,
    [
      `Validation for ${outcome.finding.id}: ${outcome.finding.status} (confidence ${outcome.record.confidence}/100, reproducible=${outcome.record.reproducible})`,
      ...outcome.record.observations.map((observation) => `  - ${observation}`),
    ].join('\n'),
    outcome,
  );
  return 0;
}

async function cmdReport(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const { values, positionals } = parseArgs({
    args,
    options: { format: { type: 'string' }, output: { type: 'string' } },
    allowPositionals: true,
  });
  const findingId = positionals[0];
  if (!findingId)
    throw new Error('Usage: bbr report <finding-id> [--format md|html|json] [--output path]');
  const format = (values.format ?? 'md') as ReportFormat;
  if (!['md', 'html', 'json'].includes(format))
    throw new Error('--format must be md, html or json');
  const ctx = openContext(workspaceDir, json);
  const finding = ctx.workspace.loadFindings().find((candidate) => candidate.id === findingId);
  if (!finding) throw new Error(`Unknown finding: ${findingId}`);
  const evidenceStore = new EvidenceStore(ctx.workspace.ensureEvidenceDir());
  const evidence = finding.evidenceIds.flatMap((evidenceId) => {
    try {
      return [evidenceStore.load(evidenceId)];
    } catch {
      console.error(`Warning: evidence ${evidenceId} is missing`);
      return [];
    }
  });
  const program = {
    name: ctx.config.program.name,
    ...(ctx.config.program.platform ? { platform: ctx.config.program.platform } : {}),
  };
  const content = formatReport({ finding, evidence, program }, format);
  const outputPath = values.output
    ? resolve(values.output)
    : join(ctx.workspace.reportsDir, `${finding.id}.${reportExtension(format)}`);
  mkdirSync(join(outputPath, '..'), { recursive: true });
  writeFileSync(outputPath, content, 'utf8');
  emit(json, `Report written to ${outputPath}`, { path: outputPath, format });
  return 0;
}

async function cmdTools(_args: string[], json: boolean): Promise<number> {
  const statuses = await detectTools();
  emit(json, formatToolTable(statuses), statuses);
  if (!json) {
    console.log('\nMissing tools are optional: the skill falls back to built-in HTTP discovery.');
    console.log('Full installation instructions: docs/tooling.md');
  }
  return 0;
}

async function cmdWeb(args: string[]): Promise<number> {
  const { values } = parseArgs({
    args,
    options: { port: { type: 'string' }, host: { type: 'string' } },
  });
  const port = values.port ? Number(values.port) : 4173;
  if (!Number.isInteger(port) || port < 0 || port > 65535) {
    throw new Error('--port must be an integer between 0 and 65535');
  }
  const handle = await startWebServer({
    rootDir: join(process.cwd(), '.web-workspaces'),
    host: values.host ?? '127.0.0.1',
    port,
  });
  console.log(`Bug bounty web dashboard: ${handle.url}`);
  console.log(
    'Local demo login: admin / admin123 (override with BBR_WEB_USER and BBR_WEB_PASSWORD)',
  );
  console.log('Press Ctrl+C to stop.');
  await new Promise<void>((resolvePromise) => {
    const shutdown = (): void => {
      void handle.close().then(() => resolvePromise());
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
  });
  return 0;
}

async function cmdAudit(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  if ((sub ?? 'tail') !== 'tail') throw new Error(`Unknown audit subcommand: ${sub}`);
  const { values } = parseArgs({ args: rest, options: { limit: { type: 'string' } } });
  const ctx = openContext(workspaceDir, json);
  const events = new AuditLog(ctx.workspace.auditPath).tail(
    values.limit ? Number(values.limit) : 20,
  );
  const rows = events.map((event) => [
    event.ts,
    event.action,
    event.method ?? '-',
    truncate(event.target ?? '-', 50),
    event.decision ?? '-',
  ]);
  emit(
    json,
    events.length === 0
      ? 'Audit log is empty.'
      : table(['TIMESTAMP', 'ACTION', 'METHOD', 'TARGET', 'DECISION'], rows),
    events,
  );
  return 0;
}

async function cmdDb(args: string[], workspaceDir: string, json: boolean): Promise<number> {
  const [sub, ...rest] = args;
  if ((sub ?? 'export') !== 'export') throw new Error(`Unknown db subcommand: ${sub}`);
  const { values } = parseArgs({ args: rest, options: { output: { type: 'string' } } });
  const ctx = openContext(workspaceDir, json);
  const output = values.output
    ? resolve(values.output)
    : join(ctx.workspace.dataDir, 'bbr-export.db');
  const result = await exportWorkspaceDatabase(ctx.workspace, output);
  emit(
    json,
    `Database export (${result.engine}): ${result.path}\n${Object.entries(result.tables)
      .map(([name, count]) => `  ${name}: ${count}`)
      .join('\n')}`,
    result,
  );
  return 0;
}

function printUsage(): void {
  console.log(`bbr ${VERSION} - AI bug bounty research engine

Usage: bbr <command> [options] [--workspace <dir>] [--json]

Commands:
  init [dir]                 Create a research workspace (bbr.json + .bbr/)
  program create <dir>       Create workspace from program details JSON (--file)
  scope check <url>          Check a URL against the authorized scope
  discover <sub>             html | js | robots | sitemap | openapi | har | crawl | browser
  inventory <sub>            list | stats | export | import
  accounts list [--check]    List test accounts (secrets are never shown)
  resources scan|list        Register resources owned by a test account
  scenarios generate|list    Generate contextual security scenarios
  test run [--scenario id]   Run controlled tests (--approve for sensitive)
  validate <finding-id>      Reproduce and score a finding
  report <finding-id>        Generate md | html | json report
  tools                      Detect optional external tools
  web [--port 4173]          Start the local web dashboard (login + program UI)
  audit tail                 Show recent audit events
  db export                  Export workspace to SQLite (or JSONL fallback)
  version                    Print the version

Docs: README.md and docs/ inside the repository.
`);
}

export async function main(argv: string[]): Promise<number> {
  const { rest, workspaceDir, json } = extractGlobals(argv);
  const [command, ...args] = rest;
  if (!command || command === 'help' || command === '--help' || command === '-h') {
    printUsage();
    return 0;
  }
  try {
    switch (command) {
      case 'init':
        return await cmdInit(args, workspaceDir, json);
      case 'program':
        return await cmdProgram(args, json);
      case 'scope':
        return await cmdScope(args, workspaceDir, json);
      case 'discover':
        return await cmdDiscover(args, workspaceDir, json);
      case 'inventory':
        return await cmdInventory(args, workspaceDir, json);
      case 'accounts':
        return await cmdAccounts(args, workspaceDir, json);
      case 'resources':
        return await cmdResources(args, workspaceDir, json);
      case 'scenarios':
        return await cmdScenarios(args, workspaceDir, json);
      case 'test':
        return await cmdTest(args, workspaceDir, json);
      case 'validate':
        return await cmdValidate(args, workspaceDir, json);
      case 'report':
        return await cmdReport(args, workspaceDir, json);
      case 'tools':
        return await cmdTools(args, json);
      case 'web':
        return await cmdWeb(args);
      case 'audit':
        return await cmdAudit(args, workspaceDir, json);
      case 'db':
        return await cmdDb(args, workspaceDir, json);
      case 'version':
        console.log(VERSION);
        return 0;
      default:
        console.error(`Unknown command: ${command}`);
        printUsage();
        return 1;
    }
  } catch (error) {
    if (error instanceof ScopeViolationError) {
      console.error(`Scope violation: ${error.message}`);
      return 2;
    }
    console.error(`Error: ${error instanceof Error ? error.message : String(error)}`);
    return 1;
  }
}

const entry = process.argv[1];
if (entry && import.meta.url === pathToFileURL(resolve(entry)).href) {
  main(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
