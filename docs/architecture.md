# Architecture

## Design principles

1. **Understanding before testing.** Features, workflows, roles and owned objects are inventoried first; scenarios derive from that model.
2. **One active-traffic boundary.** Every automated request passes through `SafeHttpClient`: scope check → approval gate → rate limiter → redirect re-checks → audit log. Agents and the CLI do not bypass it.
3. **Secrets never persist in plain form.** Config stores environment-variable names. Evidence/reports/audit entries are redacted before writing and evidence is SHA-256 hashed.
4. **Hypotheses are not findings.** Test execution creates `hypothesis` findings. Only validation (reproduction + integrity + confidence) may mark `confirmed`.
5. **Zero required extras.** Node built-ins only at runtime. Optional tools (Playwright, Burp/mitmproxy HAR, scanners) are capability-detected with fallbacks.
6. **Honest automation.** Manual-only scenario kinds (business-logic abuse, race replay, upload abuse, OAuth/webhook forgery, privilege-escalation attempts) produce plans, not blind payloads.

## Layers

```text
OpenCode (.opencode/)
├── skills/bug-bounty-researcher/SKILL.md     # entry point + workflow guidance
│   ├── references/  workflows/  templates/  integrations/
└── agents/bbr-*.md                           # 13 specialized agents (V2 Markdown)

Engine (src/, TypeScript, no runtime deps)
├── models.ts          shared types (Feature, Endpoint, Finding, Scenario, Evidence…)
├── scope.ts           ScopeGuard (include/exclude/methods/metadata deny-list) + RateLimiter
├── http.ts            SafeHttpClient, CookieJar, approval gates
├── redact.ts          credential redaction (headers/fields/query/text patterns)
├── audit.ts           append-only redacted audit log
├── config.ts          bbr.json validation (secrets are env names only)
├── accounts.ts        AccountManager + form-login helper
├── inventory.ts       feature/endpoint inventory, JSON+CSV round-trip
├── discovery.ts       HTML/JS/robots/sitemap/HAR parsers + bounded crawl
├── api-discovery.ts   OpenAPI/Swagger → endpoints
├── browser.ts         optional Playwright exploration (capability-gated)
├── authorization.ts   cross-account comparisons, similarity, marker checks
├── scenarios.ts       contextual scenario generation from inventory
├── testing.ts         scenario execution (automated kinds) + finding creation
├── validation.ts      reproduction + evidence integrity + confidence scoring
├── evidence.ts        redacted, hashed evidence store
├── reporting.ts       Markdown / HTML / JSON reports
├── tools.ts           external-tool capability detection
├── workspace.ts       .bbr/ workspace layout and persistence
├── database.ts        optional SQLite export (JSONL fallback)
└── cli.ts             `bbr` command implementation
```

## Data flow

```text
authorized specs/captures ──▶ discovery ──▶ inventory ──▶ scenarios ──▶ controlled tests
        (OpenAPI/HAR/crawl)        │             │             │
                                   ▼             ▼             ▼
                            feature map    role/object   hypothesis findings
                            + workflows    model         + redacted evidence
                                                              │
                                          validation ◀────────┘
                                          (reproduce ×2, hash-verify)
                                                              │
                                                              ▼
                                          confirmed ──▶ Markdown/HTML/JSON report
```

## Storage

- Workspace `bbr.json` (committable shape, no secret values) + gitignored `.bbr/` (`inventory.json`, `scenarios.json`, `findings.json`, `test-results.json`, `resources.json`, `evidence/`, `audit.log`, optional `secrets.json`).
- `database/schema.sql` mirrors the JSON model for optional SQLite export via `bbr db export` (falls back to JSONL when `node:sqlite` is unavailable). JSON files remain canonical.

## Why TypeScript only?

Early sketches considered Python/Rust components. The final architecture keeps one dependency-free TypeScript engine because OpenCode agents already provide orchestration for this skill, Node >= 22.18 runs the sources directly, and external Python/Go security tools integrate better as detected, optional capabilities than as bundled runtimes. If a hotspot ever needs native performance, it can be added behind the same engine interfaces without changing the safety model.
