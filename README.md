# AI Bug Bounty Researcher

An open-source OpenCode skill, specialized agents, and a dependency-free TypeScript engine for **authorized** bug bounty research. It helps you understand an application first — features, workflows, roles, owned objects — then run controlled, contextual security tests with multiple test accounts, validate findings safely, and write honest professional reports.

> **Authorization required.** Only use this project on systems you are permitted to test. Every active request is constrained to the scope in your workspace `bbr.json`.

## Why this exists

Automated scanners spray payloads. Real bug bounty research is different: you learn how the app is *supposed* to work, register objects owned by your own test accounts, compare access across roles, and only then conclude whether a control failed. This project encodes that discipline into a reusable OpenCode skill plus an engine that enforces it mechanically:

- **Scope before traffic.** Include/exclude rules, allowed methods, rate limits, per-hop redirect re-checks, and a hard deny-list for cloud metadata endpoints.
- **Understanding before testing.** A dynamic feature/endpoint inventory (JSON + CSV) with workflows, roles, lifecycle states and evidence links.
- **Multi-account truth.** Owner-baseline comparisons for IDOR/BOLA and BFLA using per-account cookie isolation, owner markers and body-similarity analysis — never status-code guessing.
- **Hypotheses stay hypotheses.** Findings start unconfirmed. Validation re-runs scenarios and verifies evidence hashes before anything is called confirmed.
- **Secrets never leak.** Config stores environment-variable *names*. Evidence, reports and audit logs are redacted before they touch disk.

## Quick start

**Easiest way:** see [docs/easy-start.md](docs/easy-start.md). On Windows, double-click `run-demo.bat`; on Linux/macOS run `./run-demo.sh`. Or open this folder in OpenCode and prompt `@bug-bounty-researcher`.

Requirements: Node.js >= 22.18 and OpenCode v2. (No Python or Rust required for the core engine.)

```bash
git clone <this-repo-url> ai-bug-bounty-researcher
cd ai-bug-bounty-researcher
npm install
npm run demo        # local mock program: discovery → IDOR/BFLA → validation → redacted report
npm run tools       # optional: detect Playwright/Burp/mitmproxy/nuclei/etc. on this machine
```

Then create a research workspace for an authorized program and open this repo (or your workspace tooling) in OpenCode:

```bash
node src/cli.ts init ~/my-research-workspace --name "Authorized Program"
# edit ~/my-research-workspace/bbr.json from examples/bbr.json.example
# set BBR_USERA_TOKEN / BBR_USERB_TOKEN / BBR_ADMIN_TOKEN in your environment
node src/cli.ts accounts list --check --workspace ~/my-research-workspace
```

Per-OS setup guides: [Windows](docs/installation-windows.md) · [Linux](docs/installation-linux.md) · [macOS](docs/installation-macos.md).

## How it works

```text
OpenCode skill + 13 bbr-* agents (orchestration & judgment)
        │  delegate bounded, deduplicated tasks
        ▼
TypeScript engine (bbr CLI) — the only active-traffic boundary
  scope guard → approval gate → rate limiter → HTTP client → audit log
        │
        ├─ Discovery: OpenAPI · HAR · robots · sitemap · HTML/JS · crawl · (optional Playwright)
        ├─ Inventory: features + endpoints, JSON/CSV, lifecycle states
        ├─ Scenarios: contextual, prioritized, approval/manual flags
        ├─ Testing:   multi-account comparisons, benign markers, safe checks
        ├─ Evidence:  redacted + SHA-256 hashed, integrity-verifiable
        └─ Reporting: Markdown · HTML · JSON (validated impact only)
```

See [docs/architecture.md](docs/architecture.md) for the module map and data flow, and [docs/workflows.md](docs/workflows.md) for the three operating modes (Discovery / Security Testing / Validation).

## Agents

| Agent | Responsibility |
| --- | --- |
| `bbr-orchestrator` | Coordinates phases, deduplicates work, enforces approvals, reports true progress |
| `bbr-recon` | Authorized surfaces and technology clues from in-scope content/specs |
| `bbr-app-explorer` | Features, user journeys, workflows, intended behavior, role/object model |
| `bbr-api-discovery` | Endpoint/method/parameter/auth inventory from OpenAPI, HAR, JS, crawl |
| `bbr-authentication` | Login/session boundaries, token handling, recovery surfaces |
| `bbr-authorization` | IDOR/BOLA, BFLA, privilege-escalation comparisons across accounts |
| `bbr-session-security` | Cookie attributes, rotation, logout invalidation, session isolation |
| `bbr-business-logic` | Workflow/state-transition and value-invariant review (approval-gated plans) |
| `bbr-input-security` | Benign reflection markers and context classification (no destructive payloads) |
| `bbr-integration-security` | OAuth, redirects, webhooks, third-party trust boundaries |
| `bbr-scenario-researcher` | Creative contextual scenarios and attack-path chaining |
| `bbr-validation` | Reproduction, evidence integrity, false-positive reduction |
| `bbr-reporting` | Professional reports from validated evidence only |

In OpenCode, open this repository and ask naturally (“run a discovery pass for my authorized workspace”), invoke the skill explicitly with `@bug-bounty-researcher`, or select the `bbr-orchestrator` agent (the repo config defaults to it). Agent definitions live in `.opencode/agents/bbr-*.md`; the skill entry point is `.opencode/skills/bug-bounty-researcher/SKILL.md`.

## Typical authorized workflow

```bash
# 1. Verify authorization boundary + accounts (no secret values printed)
bbr scope check https://target.example --workspace ~/my-research-workspace
bbr accounts list --check --workspace ~/my-research-workspace

# 2. Discovery -> inventory
bbr discover openapi --file openapi.json --base https://target.example --workspace ~/my-research-workspace
bbr discover har     --file burp-capture.har --workspace ~/my-research-workspace
bbr inventory list --workspace ~/my-research-workspace

# 3. Register objects owned by each test account, then plan tests
bbr resources scan --account userA --endpoint https://target.example/api/notes --workspace ~/my-research-workspace
bbr scenarios generate --workspace ~/my-research-workspace

# 4. Controlled testing (sensitive methods prompt / require --approve)
bbr test run --workspace ~/my-research-workspace

# 5. Validate hypotheses, then report only what was demonstrated
bbr validate FD-20260101-0001 --workspace ~/my-research-workspace
bbr report FD-20260101-0001 --format md --workspace ~/my-research-workspace
```

If you did not `npm link`, replace `bbr` with `node src/cli.ts` from the engine repo and keep `--workspace` pointing at your research workspace. Global `--json` output is available on commands for scripting.

## Configuration

A workspace is one directory with `bbr.json` plus a gitignored `.bbr/` data folder. Start from [`examples/bbr.json.example`](examples/bbr.json.example):

- `program` — name/platform/policy URL (display + report metadata).
- `scope.include` / `scope.exclude` — authorized hosts/paths; supports `*.` wildcards, explicit ports and path prefixes. Exclusions always win. Cloud metadata hosts are always denied.
- `scope.allowedMethods`, `scope.rateLimit`, `scope.maxRedirects` — polite-testing controls.
- `accounts[]` — id/label/role/username plus `secrets` referencing **environment variable names** (`tokenEnv`, `passwordEnv`, `cookieEnv` — e.g. `BBR_USERA_TOKEN`). Literal secrets are rejected by validation. Real values go in your shell environment or the gitignored `.bbr/secrets.json`.
- `mode` — `discovery`, `security-testing`, `validation`, or `semi-autonomous` (default).
- `requireApprovalForMethods` — defaults to `DELETE`, `PUT`, `PATCH`.

Never commit `.bbr/`, `secrets.json`, or generated evidence. Run `npm run scan:secrets` before committing changes to this repo.

## Reading findings

Findings move through honest states:

- `hypothesis` — a test produced a potential signal; not yet reproduced.
- `validating` — reproduction is flaky, incomplete, or manual confirmation is still needed.
- `confirmed` — reproduced at least twice, evidence integrity verified, impact demonstrated.
- `false_positive` — clean re-runs or intended-by-design behavior explain the signal.

Every report includes category/CWE, severity **with justification from demonstrated impact**, affected endpoint/feature, preconditions, reproduction steps, sanitized HTTP evidence with hashes, validation record, impact and remediation. Provisional class-based severity is explicitly labeled as provisional until validation.

## Feature inventory example

The inventory is discovered dynamically — nothing about a real target is hardcoded. Illustrative rows:

| Feature | Endpoint | State |
| --- | --- | --- |
| Session ACL | `PATCH /sessions/{id}/acl` | Under review |
| Session notes | `PATCH /sessions/{id}/notes` | Not tested |
| Session recordings | `GET /sessions/{id}/recordings` | Discovered |
| Workspace CRUD | `/enterprise/workspaces` | Not tested |
| OAuth connect | `/integrations/oauth2` | Discovered |

Export/import with `bbr inventory export --format csv|json` and `bbr inventory import ...` for human review or tooling hand-off.

## Supported tools (all optional)

Core engine: Node built-ins only — `node:test`, global `fetch`, optional `node:sqlite` for export (JSONL fallback).

Detected when present, with graceful fallbacks: Playwright (browser exploration), Burp Suite / mitmproxy (HAR capture import), OWASP ZAP, nuclei, Katana, ProjectDiscovery httpx, Semgrep. `bbr tools` reports readiness and install hints honestly — including the Python `httpx` name-collision trap. Details: [docs/tooling.md](docs/tooling.md). No MCP server is assumed; if you connect one, verify it with `opencode mcp list` and keep the same scope/redaction rules.

## Repository layout

```text
.opencode/
  skills/bug-bounty-researcher/   SKILL.md + references/workflows/templates/integrations
  agents/bbr-*.md                 13 specialized agents (OpenCode V2 Markdown)
  opencode.jsonc                  project config (default agent: bbr-orchestrator)
src/                              TypeScript engine (scope, http, redact, inventory,
                                  discovery, authorization, scenarios, testing,
                                  validation, evidence, reporting, workspace, cli…)
database/schema.sql               optional SQLite export schema
examples/mock-program/            intentionally vulnerable local demo app (127.0.0.1)
test/                             unit tests + end-to-end integration test
docs/                             installation (Win/Linux/macOS), tooling, architecture,
                                  workflows, troubleshooting
scripts/scan-secrets.ts           pre-commit/CI secret scanner
.github/workflows/ci.yml          typecheck · tests · format · secret scan · demo
```

## Development

```bash
npm install
npm run typecheck
npm test
npm run demo
npm run scan:secrets
```

Node >= 22.18. Tests and the demo run entirely against the local mock program — no real targets, no internet dependency. See [CONTRIBUTING.md](CONTRIBUTING.md).

## Safety & responsible use

- Test only systems you are authorized to test, strictly inside `bbr.json` scope.
- Use only accounts you control; stop and preserve minimal sanitized proof if real user data appears unexpectedly.
- Sensitive/destructive actions require explicit human approval; manual-only scenarios stay plans until a human directs execution under program rules.
- This software is provided under the MIT License (see [LICENSE](LICENSE)) “as is”, without warranty. Vulnerability reporting for *this tool*: [SECURITY.md](SECURITY.md).

## Documentation

- [Installation — Windows](docs/installation-windows.md) · [Linux](docs/installation-linux.md) · [macOS](docs/installation-macos.md)
- [Architecture](docs/architecture.md) · [Workflows](docs/workflows.md) · [Tooling](docs/tooling.md) · [Troubleshooting](docs/troubleshooting.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md)
