-- Research workspace schema.
-- The JSON files under .bbr/ are canonical; this schema is used by
-- `bbr db export` when node:sqlite is available (or as a JSONL fallback).
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS features (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  description TEXT NOT NULL DEFAULT '',
  endpoint_id TEXT,
  method TEXT,
  auth TEXT,
  required_role TEXT,
  discovery_status TEXT NOT NULL,
  testing_status TEXT NOT NULL,
  validation_status TEXT NOT NULL,
  tags TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS endpoints (
  id TEXT PRIMARY KEY,
  method TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  normalized_path TEXT NOT NULL,
  url TEXT,
  auth TEXT NOT NULL DEFAULT 'unknown',
  source TEXT NOT NULL,
  in_scope INTEGER NOT NULL DEFAULT 1,
  params TEXT NOT NULL DEFAULT '[]',
  roles_seen TEXT NOT NULL DEFAULT '',
  feature_ids TEXT NOT NULL DEFAULT '',
  notes TEXT NOT NULL DEFAULT '',
  discovered_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  title TEXT NOT NULL,
  category TEXT NOT NULL,
  cwe TEXT,
  severity TEXT NOT NULL,
  severity_justification TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL,
  confidence INTEGER NOT NULL DEFAULT 0,
  endpoint TEXT NOT NULL DEFAULT '',
  feature_id TEXT,
  impact TEXT NOT NULL DEFAULT '',
  remediation TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS evidence (
  id TEXT PRIMARY KEY,
  finding_id TEXT,
  scenario_id TEXT,
  test_id TEXT,
  created_at TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  FOREIGN KEY (finding_id) REFERENCES findings(id)
);

CREATE TABLE IF NOT EXISTS scenarios (
  id TEXT PRIMARY KEY,
  kind TEXT NOT NULL,
  title TEXT NOT NULL,
  priority INTEGER NOT NULL DEFAULT 3,
  status TEXT NOT NULL,
  destructive INTEGER NOT NULL DEFAULT 0,
  approval_required INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS test_results (
  id TEXT PRIMARY KEY,
  scenario_id TEXT NOT NULL,
  outcome TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  finding_id TEXT,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT,
  method TEXT,
  decision TEXT,
  account_id TEXT,
  detail TEXT
);

CREATE INDEX IF NOT EXISTS idx_features_testing ON features(testing_status);
CREATE INDEX IF NOT EXISTS idx_endpoints_path ON endpoints(normalized_path);
CREATE INDEX IF NOT EXISTS idx_findings_status ON findings(status);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_events(ts);
