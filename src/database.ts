/**
 * Optional SQLite export of a research workspace.
 *
 * node:sqlite is used when the runtime provides it; otherwise the export falls
 * back to JSONL so the command always produces something useful. The JSON
 * files under .bbr/ remain the canonical store.
 */

import { appendFileSync, existsSync, readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { Workspace } from './workspace.ts';
import { readJson } from './workspace.ts';
import type { AuditEvent } from './audit.ts';

export interface DatabaseExportResult {
  path: string;
  engine: 'sqlite' | 'jsonl';
  tables: Record<string, number>;
}

interface SqliteStatement {
  run(...params: unknown[]): unknown;
}

interface SqliteDatabase {
  exec(sql: string): void;
  prepare(sql: string): SqliteStatement;
  close(): void;
}

interface SqliteModule {
  DatabaseSync?: new (path: string) => SqliteDatabase;
}

export const DEFAULT_SCHEMA_PATH = fileURLToPath(
  new URL('../database/schema.sql', import.meta.url),
);

function auditEvents(workspace: Workspace): AuditEvent[] {
  if (!existsSync(workspace.auditPath)) return [];
  return readFileSync(workspace.auditPath, 'utf8')
    .split('\n')
    .filter((line) => line.trim().length > 0)
    .flatMap((line) => {
      try {
        return [JSON.parse(line) as AuditEvent];
      } catch {
        return [];
      }
    });
}

async function loadSqlite(): Promise<SqliteModule | undefined> {
  try {
    return (await import('node:sqlite')) as unknown as SqliteModule;
  } catch {
    return undefined;
  }
}

/**
 * Export the workspace. Returns the path actually written: when SQLite is not
 * available the requested .db path gets a .jsonl suffix.
 */
export async function exportWorkspaceDatabase(
  workspace: Workspace,
  outputPath: string,
  schemaPath: string = DEFAULT_SCHEMA_PATH,
): Promise<DatabaseExportResult> {
  const inventory = workspace.inventory();
  const findings = workspace.loadFindings();
  const scenarios = workspace.loadScenarios();
  const testResults = workspace.loadTestResults();
  const evidence = readJson<
    Array<{
      id: string;
      findingId?: string;
      scenarioId?: string;
      testId?: string;
      createdAt: string;
      notes: string;
      sha256: string;
    }>
  >(`${workspace.evidenceDir}/index.json`, []);
  const audit = auditEvents(workspace);

  const sqlite = await loadSqlite();
  if (sqlite?.DatabaseSync) {
    const db = new sqlite.DatabaseSync(outputPath);
    try {
      db.exec(readFileSync(schemaPath, 'utf8'));
      const insertFeature = db.prepare(
        `INSERT OR REPLACE INTO features (id, name, description, endpoint_id, method, auth, required_role, discovery_status, testing_status, validation_status, tags, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const feature of inventory.features()) {
        insertFeature.run(
          feature.id,
          feature.name,
          feature.description,
          feature.endpointId ?? null,
          feature.method ?? null,
          feature.authRequired ?? null,
          feature.requiredRole ?? null,
          feature.discoveryStatus,
          feature.testingStatus,
          feature.validationStatus,
          feature.tags.join(';'),
          feature.createdAt,
          feature.updatedAt,
        );
      }
      const insertEndpoint = db.prepare(
        `INSERT OR REPLACE INTO endpoints (id, method, host, normalized_path, url, auth, source, in_scope, params, roles_seen, feature_ids, notes, discovered_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const endpoint of inventory.endpoints()) {
        insertEndpoint.run(
          endpoint.id,
          endpoint.method,
          endpoint.host,
          endpoint.normalizedPath,
          endpoint.url ?? null,
          endpoint.auth,
          endpoint.source,
          endpoint.inScope ? 1 : 0,
          JSON.stringify(endpoint.params),
          endpoint.rolesSeen.join(';'),
          endpoint.featureIds.join(';'),
          endpoint.notes,
          endpoint.discoveredAt,
        );
      }
      const insertFinding = db.prepare(
        `INSERT OR REPLACE INTO findings (id, title, category, cwe, severity, severity_justification, status, confidence, endpoint, feature_id, impact, remediation, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const finding of findings) {
        insertFinding.run(
          finding.id,
          finding.title,
          finding.category,
          finding.cwe ?? null,
          finding.severity,
          finding.severityJustification,
          finding.status,
          finding.confidence,
          finding.endpoint,
          finding.featureId ?? null,
          finding.impact,
          finding.remediation,
          finding.createdAt,
          finding.updatedAt,
        );
      }
      const insertEvidence = db.prepare(
        `INSERT OR REPLACE INTO evidence (id, finding_id, scenario_id, test_id, created_at, notes, sha256) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const record of evidence) {
        insertEvidence.run(
          record.id,
          record.findingId ?? null,
          record.scenarioId ?? null,
          record.testId ?? null,
          record.createdAt,
          record.notes,
          record.sha256,
        );
      }
      const insertScenario = db.prepare(
        `INSERT OR REPLACE INTO scenarios (id, kind, title, priority, status, destructive, approval_required, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const scenario of scenarios) {
        insertScenario.run(
          scenario.id,
          scenario.kind,
          scenario.title,
          scenario.priority,
          scenario.status,
          scenario.destructive ? 1 : 0,
          scenario.approvalRequired ? 1 : 0,
          scenario.createdAt,
        );
      }
      const insertTestResult = db.prepare(
        `INSERT OR REPLACE INTO test_results (id, scenario_id, outcome, summary, finding_id, started_at, finished_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const result of testResults) {
        insertTestResult.run(
          result.id,
          result.scenarioId,
          result.outcome,
          result.summary,
          result.findingId ?? null,
          result.startedAt,
          result.finishedAt,
        );
      }
      const insertAudit = db.prepare(
        `INSERT INTO audit_events (ts, action, target, method, decision, account_id, detail) VALUES (?, ?, ?, ?, ?, ?, ?)`,
      );
      for (const event of audit) {
        insertAudit.run(
          event.ts,
          event.action,
          event.target ?? null,
          event.method ?? null,
          event.decision ?? null,
          event.accountId ?? null,
          event.detail ?? null,
        );
      }
    } finally {
      db.close();
    }
    return {
      path: outputPath,
      engine: 'sqlite',
      tables: {
        features: inventory.features().length,
        endpoints: inventory.endpoints().length,
        findings: findings.length,
        evidence: evidence.length,
        scenarios: scenarios.length,
        test_results: testResults.length,
        audit_events: audit.length,
      },
    };
  }

  const fallbackPath = outputPath.endsWith('.jsonl') ? outputPath : `${outputPath}.jsonl`;
  writeFileSync(fallbackPath, '', 'utf8');
  const sections: Array<[string, unknown[]]> = [
    ['features', inventory.features()],
    ['endpoints', inventory.endpoints()],
    ['findings', findings],
    ['evidence', evidence],
    ['scenarios', scenarios],
    ['test_results', testResults],
    ['audit_events', audit],
  ];
  const tables: Record<string, number> = {};
  for (const [name, rows] of sections) {
    tables[name] = rows.length;
    for (const row of rows) {
      appendFileSync(fallbackPath, `${JSON.stringify({ type: name, row })}\n`, 'utf8');
    }
  }
  return { path: fallbackPath, engine: 'jsonl', tables };
}
