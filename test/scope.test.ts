import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { RateLimiter, ScopeGuard, ScopeViolationError } from '../src/scope.ts';

const baseScope = {
  include: ['https://app.example.com', '*.api.example.com', 'http://127.0.0.1:8080/app'],
  exclude: ['https://app.example.com/blog', 'admin.api.example.com'],
  allowedMethods: ['GET', 'POST', 'PATCH'] as Array<'GET' | 'POST' | 'PATCH'>,
};

describe('scope enforcement', () => {
  it('allows exact hosts, wildcard subdomains and path prefixes', () => {
    const guard = new ScopeGuard(baseScope);
    assert.equal(guard.isAllowed('https://app.example.com/dashboard'), true);
    assert.equal(guard.isAllowed('https://v2.api.example.com/users'), true);
    assert.equal(guard.isAllowed('http://127.0.0.1:8080/app/settings'), true);
  });

  it('does not let a wildcard match the apex host', () => {
    const guard = new ScopeGuard({ include: ['*.example.com'] });
    assert.equal(guard.isAllowed('https://a.example.com/'), true);
    assert.equal(guard.isAllowed('https://example.com/'), false);
  });

  it('lets exclusions win over inclusions', () => {
    const guard = new ScopeGuard(baseScope);
    const decision = guard.check('https://app.example.com/blog/post-1');
    assert.equal(decision.allowed, false);
    assert.match(decision.reason, /excluded/);
    assert.equal(guard.isAllowed('https://admin.api.example.com/'), false);
  });

  it('matches paths on segment boundaries', () => {
    const guard = new ScopeGuard({ include: ['https://app.example.com/app'] });
    assert.equal(guard.isAllowed('https://app.example.com/app'), true);
    assert.equal(guard.isAllowed('https://app.example.com/app/users'), true);
    assert.equal(guard.isAllowed('https://app.example.com/application'), false);
  });

  it('respects the allowed method list', () => {
    const guard = new ScopeGuard(baseScope);
    assert.equal(guard.check('https://app.example.com/', 'GET').allowed, true);
    const denied = guard.check('https://app.example.com/', 'DELETE');
    assert.equal(denied.allowed, false);
    assert.match(denied.reason, /method/);
  });

  it('rejects out-of-scope hosts, malformed URLs, credentials in URLs and non-HTTP schemes', () => {
    const guard = new ScopeGuard(baseScope);
    assert.equal(guard.isAllowed('https://evil.example.net/'), false);
    assert.equal(guard.isAllowed('not a url'), false);
    assert.equal(guard.isAllowed('https://user:pass@app.example.com/'), false);
    assert.equal(guard.isAllowed('ftp://app.example.com/'), false);
  });

  it('always denies cloud metadata endpoints, even when explicitly in scope', () => {
    const guard = new ScopeGuard({ include: ['169.254.169.254', 'metadata.google.internal'] });
    const decision = guard.check('http://169.254.169.254/latest/meta-data/');
    assert.equal(decision.allowed, false);
    assert.match(decision.reason, /deny list/);
    assert.equal(guard.isAllowed('http://metadata.google.internal/'), false);
  });

  it('throws a typed error on assertAllowed', () => {
    const guard = new ScopeGuard(baseScope);
    assert.throws(() => guard.assertAllowed('https://evil.example.net/'), ScopeViolationError);
  });

  it('honours explicit ports in rules', () => {
    const guard = new ScopeGuard({ include: ['https://app.example.com:8443'] });
    assert.equal(guard.isAllowed('https://app.example.com:8443/x'), true);
    assert.equal(guard.isAllowed('https://app.example.com/x'), false);
  });

  it('requires at least one valid include rule', () => {
    assert.throws(() => new ScopeGuard({ include: [] }), /at least one/);
  });
});

describe('rate limiter', () => {
  it('serializes acquisition and releases exactly once', async () => {
    const limiter = new RateLimiter({ requestsPerSecond: 1000, maxConcurrent: 1 });
    const release = await limiter.acquire();
    let secondAcquired = false;
    const pending = limiter.acquire().then((releaseSecond) => {
      secondAcquired = true;
      releaseSecond();
    });
    await new Promise((resolve) => setTimeout(resolve, 20));
    assert.equal(secondAcquired, false);
    release();
    release(); // idempotent
    await pending;
    assert.equal(secondAcquired, true);
  });

  it('runs work and releases the slot on failure', async () => {
    const limiter = new RateLimiter({ requestsPerSecond: 1000, maxConcurrent: 1 });
    await assert.rejects(
      limiter.run(async () => {
        throw new Error('boom');
      }),
      /boom/,
    );
    const value = await limiter.run(async () => 42);
    assert.equal(value, 42);
  });

  it('rejects a non-positive rate', () => {
    assert.throws(() => new RateLimiter({ requestsPerSecond: 0 }), /positive/);
  });
});
