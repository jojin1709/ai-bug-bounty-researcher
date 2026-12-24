import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  discoverFromHar,
  discoverFromHtml,
  discoverFromJs,
  discoverFromRobots,
  discoverFromSitemap,
  resolveUrl,
} from '../src/discovery.ts';
import { discoverFromOpenApi } from '../src/api-discovery.ts';

describe('HTML discovery', () => {
  const html = `<html><body>
    <a href="/dashboard">Dashboard</a>
    <a href="https://other.example.com/x">External</a>
    <a href="mailto:test@example.com">Mail</a>
    <a href="#anchor">Anchor</a>
    <form action="/login" method="post">
      <input name="username" type="text">
      <input name="password" type="password">
    </form>
    <script src="/static/app.js"></script>
    <script>fetch('/api/v1/notes')</script>
  </body></html>`;

  it('extracts links, forms, scripts and inline endpoints', () => {
    const result = discoverFromHtml(html, 'https://app.example.com/home');
    assert.deepEqual(result.links.sort(), [
      'https://app.example.com/dashboard',
      'https://other.example.com/x',
    ]);
    assert.equal(result.forms.length, 1);
    assert.equal(result.forms[0]?.action, 'https://app.example.com/login');
    assert.equal(result.forms[0]?.method, 'POST');
    assert.deepEqual(
      result.forms[0]?.inputs.map((input) => input.name),
      ['username', 'password'],
    );
    assert.deepEqual(result.scripts, ['https://app.example.com/static/app.js']);
    assert.ok(result.inlineEndpoints.includes('https://app.example.com/api/v1/notes'));
  });

  it('ignores unsafe URL schemes', () => {
    assert.equal(resolveUrl('javascript:alert(1)', 'https://a.example.com'), null);
    assert.equal(resolveUrl('tel:+123', 'https://a.example.com'), null);
    assert.equal(resolveUrl('/ok', 'https://a.example.com'), 'https://a.example.com/ok');
  });
});

describe('JavaScript discovery', () => {
  it('finds API-like literals and filters static assets', () => {
    const js = `
      const a = "/api/users";
      fetch("https://app.example.com/api/orders");
      const img = "/static/logo.png";
      const style = "/assets/app.css";
      const gql = "/graphql";
      axios.get('/v1/items');
    `;
    const found = discoverFromJs(js, 'https://app.example.com/app');
    assert.ok(found.includes('https://app.example.com/api/users'));
    assert.ok(found.includes('https://app.example.com/api/orders'));
    assert.ok(found.includes('https://app.example.com/graphql'));
    assert.ok(found.includes('https://app.example.com/v1/items'));
    assert.ok(!found.some((url) => url.endsWith('.png') || url.endsWith('.css')));
  });
});

describe('robots.txt and sitemap discovery', () => {
  it('extracts allowed/disallowed paths and sitemaps', () => {
    const paths = discoverFromRobots(
      'User-agent: *\nDisallow: /admin\nAllow: /public\nDisallow: /\nSitemap: https://app.example.com/sitemap.xml\n',
      'https://app.example.com',
    );
    assert.ok(paths.includes('https://app.example.com/admin'));
    assert.ok(paths.includes('https://app.example.com/public'));
    assert.ok(paths.includes('https://app.example.com/sitemap.xml'));
    assert.ok(!paths.includes('https://app.example.com/'));
  });

  it('extracts sitemap locations', () => {
    const urls = discoverFromSitemap(
      '<?xml version="1.0"?><urlset><url><loc>https://app.example.com/a</loc></url><url><loc>https://app.example.com/b</loc></url></urlset>',
    );
    assert.deepEqual(urls, ['https://app.example.com/a', 'https://app.example.com/b']);
  });
});

describe('HAR discovery', () => {
  it('summarizes entries with methods, query params and header names', () => {
    const har = {
      log: {
        entries: [
          {
            request: {
              method: 'POST',
              url: 'https://app.example.com/api/login',
              queryString: [{ name: 'next', value: '/home' }],
              headers: [
                { name: 'Authorization', value: 'secret' },
                { name: 'Content-Type', value: 'application/json' },
              ],
            },
            response: { status: 200, content: { mimeType: 'application/json' } },
          },
        ],
      },
    };
    const entries = discoverFromHar(har);
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.method, 'POST');
    assert.deepEqual(entries[0]?.queryParams, ['next']);
    assert.deepEqual(entries[0]?.requestHeaderNames, ['Authorization', 'Content-Type']);
    assert.equal(entries[0]?.status, 200);
  });

  it('tolerates malformed input', () => {
    assert.deepEqual(discoverFromHar({}), []);
    assert.deepEqual(discoverFromHar(null), []);
  });
});

describe('OpenAPI discovery', () => {
  const spec = {
    openapi: '3.0.3',
    servers: [{ url: 'https://api.example.com/v1' }],
    security: [{ bearer: [] }],
    paths: {
      '/users/{id}': {
        get: {
          summary: 'Get user',
          parameters: [{ name: 'id', in: 'path', required: true, schema: { type: 'string' } }],
        },
        patch: {
          operationId: 'updateUser',
          parameters: [{ name: 'id', in: 'path', required: true }],
          requestBody: {
            content: {
              'application/json': {
                schema: {
                  type: 'object',
                  properties: { email: { type: 'string' } },
                  required: ['email'],
                },
              },
            },
          },
          security: [],
        },
      },
      '/health': { get: { summary: 'Health' } },
    },
  };

  it('maps operations, parameters and URLs', () => {
    const endpoints = discoverFromOpenApi(spec);
    assert.equal(endpoints.length, 3);
    const get = endpoints.find(
      (endpoint) => endpoint.method === 'GET' && endpoint.normalizedPath === '/users/{id}',
    );
    assert.ok(get);
    assert.equal(get.url, 'https://api.example.com/v1/users/{id}');
    assert.equal(get.host, 'api.example.com');
    assert.equal(get.featureName, 'Get user');
    assert.deepEqual(
      get.params?.map((param) => `${param.location}:${param.name}`),
      ['path:id'],
    );
    const patch = endpoints.find((endpoint) => endpoint.method === 'PATCH');
    assert.ok(patch);
    assert.ok(patch.params?.some((param) => param.location === 'body' && param.name === 'email'));
    assert.equal(patch.featureName, 'updateUser');
  });

  it('supports Swagger 2 host/basePath', () => {
    const endpoints = discoverFromOpenApi({
      swagger: '2.0',
      host: 'legacy.example.com',
      basePath: '/api',
      schemes: ['https'],
      paths: { '/items': { get: {} } },
    });
    assert.equal(endpoints[0]?.url, 'https://legacy.example.com/api/items');
  });

  it('rejects documents without paths', () => {
    assert.throws(() => discoverFromOpenApi({}), /paths/);
    assert.throws(() => discoverFromOpenApi(null), /object/);
  });
});
