/**
 * Report generation: Markdown, self-contained HTML and JSON.
 *
 * Rendering re-applies redaction on every free-text field and every evidence
 * block (defense in depth). Severity and impact always come from the finding;
 * the renderer never invents them.
 */

import type { EvidenceRecord, Finding, HttpRequestRecord, HttpResponseRecord } from './models.ts';
import { redactBody, redactHeaders, redactText, redactUrl } from './redact.ts';

export interface ReportProgram {
  name: string;
  platform?: string;
}

export interface ReportInput {
  finding: Finding;
  evidence: EvidenceRecord[];
  program: ReportProgram;
  generatedAt?: string;
}

export type ReportFormat = 'md' | 'html' | 'json';

function titleCase(value: string): string {
  return value
    .split(/[_\s-]+/)
    .filter((word) => word.length > 0)
    .map((word) => word.charAt(0).toUpperCase() + word.slice(1))
    .join(' ');
}

function fence(content: string, language = 'http'): string {
  const ticks = '```';
  return `${ticks}${language}\n${content}\n${ticks}`;
}

function renderRequest(request: HttpRequestRecord): string {
  const lines = [`${request.method} ${redactUrl(request.url)} HTTP/1.1`];
  for (const [name, value] of Object.entries(redactHeaders(request.headers))) {
    lines.push(`${name}: ${value}`);
  }
  if (request.body) {
    lines.push('', redactBody(request.body) ?? '');
  }
  return lines.join('\n');
}

function renderResponse(response: HttpResponseRecord): string {
  const lines = [`HTTP/1.1 ${response.status}`];
  for (const [name, value] of Object.entries(redactHeaders(response.headers))) {
    if (name === 'content-length' || name === 'content-encoding' || name === 'transfer-encoding')
      continue;
    lines.push(`${name}: ${value}`);
  }
  lines.push('', redactBody(response.body) ?? '');
  return lines.join('\n');
}

function severityLabel(finding: Finding): string {
  return titleCase(finding.severity);
}

function evidenceHeading(record: EvidenceRecord): string {
  return `### ${record.id}${record.notes ? ` - ${redactText(record.notes)}` : ''}`;
}

export function renderMarkdown(input: ReportInput): string {
  const { finding, evidence, program } = input;
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  const lines: string[] = [];
  lines.push(`# ${redactText(finding.title)}`, '');
  lines.push('| Field | Value |', '| --- | --- |');
  const rows: Array<[string, string]> = [
    ['Program', program.name],
    ['Report ID', finding.id],
    ['Category', finding.category],
    ['Severity', `${severityLabel(finding)} (per justification below)`],
    ['CWE', finding.cwe ?? 'n/a'],
    ['Status', finding.status],
    ['Confidence', `${finding.confidence}/100`],
    ['Affected endpoint', finding.endpoint],
    ['Feature', finding.featureId ?? 'n/a'],
    [
      'Validation',
      finding.validation
        ? finding.validation.reproducible
          ? 'reproduced'
          : 'not reproduced'
        : 'not run',
    ],
    ['Generated', generatedAt],
  ];
  for (const [key, value] of rows) {
    lines.push(`| ${key} | ${String(value).replaceAll('|', '\\|')} |`);
  }
  lines.push('');
  lines.push('## Summary', '', redactText(finding.impact), '');
  lines.push('## Severity justification', '', redactText(finding.severityJustification), '');
  lines.push(
    '## Affected asset',
    '',
    `${finding.endpoint}${finding.featureId ? ` (feature ${finding.featureId})` : ''}`,
    '',
  );
  lines.push('## Preconditions', '');
  for (const item of finding.preconditions) lines.push(`- ${redactText(item)}`);
  lines.push('', '## Steps to reproduce', '');
  finding.reproduction.forEach((step, index) => {
    lines.push(`${index + 1}. ${redactText(step)}`);
  });
  lines.push('', '## Evidence', '');
  if (evidence.length === 0) {
    lines.push('_No evidence attached._', '');
  }
  for (const record of evidence) {
    lines.push(evidenceHeading(record), '');
    lines.push('Request:', '', fence(renderRequest(record.request)), '');
    lines.push('Response:', '', fence(renderResponse(record.response)), '');
    lines.push(`_SHA-256 of redacted evidence: ${record.sha256}_`, '');
  }
  lines.push('## Impact', '', redactText(finding.impact), '');
  lines.push('## Suggested remediation', '', redactText(finding.remediation), '');
  if (finding.references.length > 0) {
    lines.push('## References', '');
    for (const reference of finding.references) lines.push(`- ${reference}`);
    lines.push('');
  }
  if (finding.validation) {
    lines.push('## Validation record', '');
    lines.push(
      `- Reproducible: ${finding.validation.reproducible ? 'yes' : 'no'}`,
      `- Confidence: ${finding.validation.confidence}/100`,
      `- Status: ${finding.validation.status}`,
      `- Attempts: ${finding.validation.attempts}`,
    );
    for (const observation of finding.validation.observations) {
      lines.push(`- ${redactText(observation)}`);
    }
    lines.push('');
  }
  lines.push(
    '---',
    '',
    '_Generated with ai-bug-bounty-researcher. All evidence is redacted; secrets are never included._',
  );
  return `${lines.join('\n')}\n`;
}

export function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function htmlList(items: string[]): string {
  return `<ul>${items.map((item) => `<li>${escapeHtml(redactText(item))}</li>`).join('')}</ul>`;
}

export function renderHtml(input: ReportInput): string {
  const { finding, evidence, program } = input;
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  const evidenceHtml = evidence
    .map(
      (record) => `
      <h3>${escapeHtml(record.id)}${record.notes ? ` - ${escapeHtml(redactText(record.notes))}` : ''}</h3>
      <p>Request:</p><pre><code>${escapeHtml(renderRequest(record.request))}</code></pre>
      <p>Response:</p><pre><code>${escapeHtml(renderResponse(record.response))}</code></pre>
      <p class="hash">SHA-256 of redacted evidence: ${escapeHtml(record.sha256)}</p>`,
    )
    .join('\n');
  const validationHtml = finding.validation
    ? `<h2>Validation record</h2><ul>
        <li>Reproducible: ${finding.validation.reproducible ? 'yes' : 'no'}</li>
        <li>Confidence: ${finding.validation.confidence}/100</li>
        <li>Status: ${escapeHtml(finding.validation.status)}</li>
        <li>Attempts: ${finding.validation.attempts}</li>
      </ul>${htmlList(finding.validation.observations)}`
    : '';
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(redactText(finding.title))} - ${escapeHtml(program.name)}</title>
<style>
  :root { color-scheme: light dark; --fg: #1d1d1f; --muted: #6e6e73; --border: #e5e5ea; --bg: #ffffff; --code-bg: #f5f5f7; }
  @media (prefers-color-scheme: dark) { :root { --fg: #f5f5f7; --muted: #98989d; --border: #38383a; --bg: #1c1c1e; --code-bg: #2c2c2e; } }
  body { font-family: -apple-system, "Segoe UI", system-ui, sans-serif; color: var(--fg); background: var(--bg); max-width: 900px; margin: 2rem auto; padding: 0 1rem; line-height: 1.5; }
  h1 { font-size: 1.6rem; } h2 { margin-top: 2rem; border-bottom: 1px solid var(--border); padding-bottom: .25rem; }
  table { border-collapse: collapse; width: 100%; } th, td { border: 1px solid var(--border); padding: .4rem .6rem; text-align: left; vertical-align: top; }
  pre { background: var(--code-bg); padding: .8rem; overflow-x: auto; border-radius: 8px; font-size: .85rem; }
  .hash, footer { color: var(--muted); font-size: .8rem; }
</style>
</head>
<body>
<h1>${escapeHtml(redactText(finding.title))}</h1>
<table>
  <tr><th>Program</th><td>${escapeHtml(program.name)}</td></tr>
  <tr><th>Report ID</th><td>${escapeHtml(finding.id)}</td></tr>
  <tr><th>Category</th><td>${escapeHtml(finding.category)}</td></tr>
  <tr><th>Severity</th><td>${escapeHtml(severityLabel(finding))}</td></tr>
  <tr><th>CWE</th><td>${escapeHtml(finding.cwe ?? 'n/a')}</td></tr>
  <tr><th>Status</th><td>${escapeHtml(finding.status)}</td></tr>
  <tr><th>Confidence</th><td>${finding.confidence}/100</td></tr>
  <tr><th>Affected endpoint</th><td>${escapeHtml(finding.endpoint)}</td></tr>
  <tr><th>Feature</th><td>${escapeHtml(finding.featureId ?? 'n/a')}</td></tr>
  <tr><th>Generated</th><td>${escapeHtml(generatedAt)}</td></tr>
</table>
<h2>Summary</h2><p>${escapeHtml(redactText(finding.impact))}</p>
<h2>Severity justification</h2><p>${escapeHtml(redactText(finding.severityJustification))}</p>
<h2>Preconditions</h2>${htmlList(finding.preconditions)}
<h2>Steps to reproduce</h2><ol>${finding.reproduction.map((step) => `<li>${escapeHtml(redactText(step))}</li>`).join('')}</ol>
<h2>Evidence</h2>${evidenceHtml || '<p>No evidence attached.</p>'}
<h2>Impact</h2><p>${escapeHtml(redactText(finding.impact))}</p>
<h2>Suggested remediation</h2><p>${escapeHtml(redactText(finding.remediation))}</p>
<h2>References</h2>${htmlList(finding.references)}
${validationHtml}
<footer><p>Generated with ai-bug-bounty-researcher. All evidence is redacted; secrets are never included.</p></footer>
</body>
</html>
`;
}

export function renderJson(input: ReportInput): string {
  const generatedAt = input.generatedAt ?? new Date().toISOString();
  return `${JSON.stringify(
    {
      generator: 'ai-bug-bounty-researcher',
      generatedAt,
      program: input.program,
      finding: input.finding,
      evidence: input.evidence,
    },
    null,
    2,
  )}\n`;
}

export function formatReport(input: ReportInput, format: ReportFormat): string {
  switch (format) {
    case 'md':
      return renderMarkdown(input);
    case 'html':
      return renderHtml(input);
    case 'json':
      return renderJson(input);
  }
}

export function reportExtension(format: ReportFormat): string {
  return format === 'md' ? 'md' : format === 'html' ? 'html' : 'json';
}
