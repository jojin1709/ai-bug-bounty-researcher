import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import { renderHtml, renderJson, renderMarkdown } from '../src/reporting.ts';
import type { EvidenceRecord, Finding } from '../src/models.ts';

const finding: Finding = {
  id: 'FD-1',
  title: 'IDOR on <notes> endpoint',
  category: 'idor-bola',
  cwe: 'CWE-639',
  severity: 'high',
  severityJustification: "Any authenticated user can read another tenant's private notes.",
  status: 'confirmed',
  confidence: 90,
  endpoint: 'GET /api/notes/{id}',
  featureId: 'F-1',
  preconditions: ['Two authorized test accounts'],
  reproduction: ['Login as A', "Request B's note id"],
  evidenceIds: ['EV-1'],
  impact: 'Cross-tenant data exposure.',
  remediation: 'Enforce ownership checks.',
  references: ['https://cwe.mitre.org/data/definitions/639.html'],
  createdAt: '2026-01-01T00:00:00.000Z',
  updatedAt: '2026-01-01T00:00:00.000Z',
  validation: {
    validatedAt: '2026-01-02T00:00:00.000Z',
    attempts: 2,
    reproducible: true,
    confidence: 90,
    status: 'confirmed',
    observations: ['Re-run 1: potential', 'Re-run 2: potential'],
  },
};

const evidence: EvidenceRecord = {
  id: 'EV-1',
  findingId: 'FD-1',
  createdAt: '2026-01-01T00:00:00.000Z',
  notes: 'proof',
  request: {
    method: 'GET',
    url: 'https://app.example.com/api/notes/1?token=abc',
    headers: { authorization: 'Bearer supersecrettoken', accept: 'application/json' },
    body: JSON.stringify({ password: 'hunter2' }),
  },
  response: {
    status: 200,
    headers: { 'set-cookie': 'sid=1', 'content-type': 'application/json' },
    body: JSON.stringify({ owner: 'alice@test.local', access_token: 'tok-999' }),
  },
  sha256: 'abcd1234',
};

const input = { finding, evidence: [evidence], program: { name: 'Example Program' } };

describe('report generation', () => {
  it('renders Markdown with all required sections and no secrets', () => {
    const md = renderMarkdown(input);
    for (const expected of [
      '# IDOR on <notes> endpoint',
      '## Severity justification',
      '## Steps to reproduce',
      '## Evidence',
      '## Impact',
      '## Suggested remediation',
      '## Validation record',
      'abcd1234',
      'Example Program',
      'High',
    ]) {
      assert.ok(md.includes(expected), `expected markdown to include ${expected}`);
    }
    assert.ok(!md.includes('supersecrettoken'));
    assert.ok(!md.includes('hunter2'));
    assert.ok(!md.includes('tok-999'));
    assert.ok(!md.includes('token=abc'));
  });

  it('renders self-contained HTML with escaped content', () => {
    const html = renderHtml(input);
    assert.ok(html.startsWith('<!doctype html>'));
    assert.ok(html.includes('IDOR on &lt;notes&gt; endpoint'));
    assert.ok(!html.includes('<notes>'));
    assert.ok(!html.includes('supersecrettoken'));
    assert.ok(html.includes('<style>'));
  });

  it('renders machine-readable JSON', () => {
    const parsed = JSON.parse(renderJson(input)) as {
      finding: { id: string };
      evidence: Array<{ id: string }>;
      program: { name: string };
    };
    assert.equal(parsed.finding.id, 'FD-1');
    assert.equal(parsed.evidence[0]?.id, 'EV-1');
    assert.equal(parsed.program.name, 'Example Program');
  });
});
