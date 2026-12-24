# AI Bug Bounty Researcher

![AI Bug Bounty Researcher banner](assets/banner.svg)

<p align="center">
  <a href="https://github.com/jojin1709/ai-bug-bounty-researcher/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/jojin1709/ai-bug-bounty-researcher/actions/workflows/ci.yml/badge.svg"></a>
  <img alt="License: MIT" src="https://img.shields.io/badge/License-MIT-green.svg">
  <img alt="Node 22.18 or newer" src="https://img.shields.io/badge/Node-%3E%3D22.18-339933.svg">
  <img alt="OpenCode skill" src="https://img.shields.io/badge/OpenCode-Skill-7c3aed.svg">
</p>

> **An OpenCode skill, 13 specialized agents, and a scope-enforced TypeScript engine for authorized bug bounty research.**
> Understand the app first. Test with your own accounts. Validate before you report.

**For authorized use only.** Only test systems you are permitted to test. Every active request is constrained to the scope in your workspace `bbr.json`.

**Start here:** [Easy start](docs/easy-start.md) · [Windows](docs/installation-windows.md) · [Linux](docs/installation-linux.md) · [macOS](docs/installation-macos.md) · [Workflows](docs/workflows.md) · [Commands](#commands)

---

## What is this?

Automated scanners spray payloads. Real bug bounty work is different: learn how the application is *supposed* to work, register objects owned by your own test accounts, compare access across roles, and only then conclude whether a control failed.

This project encodes that discipline into reusable tooling:

- **Scope before traffic** — include/exclude rules, allowed methods, rate limits, per-hop redirect re-checks, and a hard deny-list for cloud metadata endpoints.
- **Understanding before testing** — a dynamic feature/endpoint inventory (JSON + CSV) with workflows, roles, lifecycle states, and evidence links.
- **Multi-account truth** — owner-baseline comparisons for IDOR/BOLA and BFLA using per-account cookie isolation, owner markers, and body-similarity analysis. Never status-code guessing.
- **Hypotheses stay hypotheses** — tests create `hypothesis` findings. Only validation (reproduction + evidence-hash checks) may mark a finding `confirmed`.
- **Secrets never leak** — config stores environment-variable *names* only. Evidence, reports, and audit logs are redacted before they touch disk.

### The three layers

| Layer | What it does |
| --- | --- |
| **OpenCode skill** (`bug-bounty-researcher`) | The workflow brain: safety rules, discovery/testing/validation phases, and when to stop for human approval. |
| **13 `bbr-*` agents** | Specialized workers for recon, exploration, API discovery, auth, authorization, sessions, logic, input, integrations, scenarios, validation, and reporting. |
| **`bbr` TypeScript engine** | The only active-traffic boundary: scope guard → approval gate → rate limiter → HTTP client → audit log. |

---

## Easiest way to try it

No target needed. The demo runs a local mock program on `127.0.0.1` only.

| Your system | Do this |
| --- | --- |
| Windows | Double-click **`run-demo.bat`** |
| Linux / macOS | Run **`./run-demo.sh`** |
| Any OS | `npm install && npm run demo` |

Or open this folder in **OpenCode** and prompt:

```text
@bug-bounty-researcher Help me run discovery for my authorized workspace
```

Prefer a web view? Run `npm run web`, open `http://127.0.0.1:4173`, sign in with local demo login `admin` / `admin123`, add your program details, and run the agents from the dashboard — results appear on the same page.

Full beginner guide: **[docs/easy-start.md](docs/easy-start.md)**.

### Clone and run manually

Requirements: **Node.js >= 22.18** and **OpenCode v2**. No Python or Rust required for the core engine.

```bash
git clone https://github.com/jojin1709/ai-bug-bounty-researcher.git
cd ai-bug-bounty-researcher
npm install
npm run demo        # local mock: discovery → IDOR/BFLA tests → validation → redacted report
npm run tools       # optional: detect Playwright/Burp/nuclei/ZAP/etc. on this machine
npm link            # optional: enables the short `bbr` command everywhere
```

Per-OS setup: [Windows](docs/installation-windows.md) · [Linux](docs/installation-linux.md) · [macOS](docs/installation-macos.md).

---

## Typical authorized workflow

```bash
# 1) Create a workspace once, then edit bbr.json scope + accounts
bbr init ~/my-research --name "Authorized Program"
#    scope.include/scope.exclude = exactly what the program authorizes
#    accounts[].secrets = env var NAMES only, e.g. BBR_USERA_TOKEN

# 2) Set test-account tokens in your shell (never commit them)
export BBR_USERA_TOKEN="..."   # PowerShell: $env:BBR_USERA_TOKEN="..."

# 3) Verify the boundary before any traffic
bbr scope check https://target.example --workspace ~/my-research
bbr accounts list --check --workspace ~/my-research

# 4) Discover surfaces -> inventory (OpenAPI / HAR / robots / sitemap / HTML / JS / crawl / browser)
bbr discover openapi --file openapi.json --base https://target.example --workspace ~/my-research
bbr discover har     --file burp-capture.har --workspace ~/my-research
bbr inventory list   --workspace ~/my-research

# 5) Register objects owned by your test accounts, then plan tests
bbr resources scan --account userA --endpoint https://target.example/api/notes --workspace ~/my-research
bbr scenarios generate --workspace ~/my-research

# 6) Controlled testing (sensitive methods prompt, or require explicit --approve)
bbr test run --workspace ~/my-research

# 7) Validate hypotheses, then report only demonstrated impact
bbr validate FD-xxxx --workspace ~/my-research
bbr report FD-xxxx --format md --workspace ~/my-research
```

> Did not run `npm link`? Replace `bbr` with `node src/cli.ts` from this repo. Add `--json` to most commands for scripting output.

---

## Commands

| Command | What it does |
| --- | --- |
| `bbr init [dir]` | Create a research workspace (`bbr.json` + gitignored `.bbr/`) |
| `bbr program create <dir> --file details.json` | Create/export a workspace from pasted program details (used by OpenCode intake) |
| `bbr scope check <url>` | Verify a URL/method against authorized scope |
| `bbr discover openapi\|har\|robots\|sitemap\|html\|js\|crawl\|browser` | Discover endpoints/features from specs, captures, pages, or a bounded crawl |
| `bbr inventory list\|stats\|export\|import` | Review and exchange the feature/endpoint inventory (JSON/CSV) |
| `bbr accounts list [--check]` | List test accounts and verify secret env vars exist (values never shown) |
| `bbr resources scan\|list` | Register resources owned by a test account for cross-account comparisons |
| `bbr scenarios generate\|list` | Generate contextual, prioritized security scenarios |
| `bbr test run [--scenario <id>] [--approve]` | Run controlled tests; sensitive methods need approval |
| `bbr validate <finding-id>` | Reproduce a finding and verify evidence integrity |
| `bbr report <finding-id> [--format md\|html\|json]` | Generate a professional report |
| `bbr web [--port 4173]` | Start local web dashboard (login → add program → run agents → view results) |
| `bbr tools` | Detect optional external tools (Playwright, Burp, nuclei, ZAP, …) |
| `bbr audit tail` | Inspect the redacted audit log |
| `bbr db export` | Export workspace to SQLite (JSONL fallback) |
| `bbr version` | Print engine version |

Global flags: `--workspace <dir>`, `--json`.

---

## Agents

Open this repo in OpenCode and the agents are auto-discovered. The repo config defaults to `bbr-orchestrator`.

| Agent | Responsibility |
| --- | --- |
| `bbr-orchestrator` | Coordinates phases, deduplicates work, enforces approvals, reports true progress |
| `bbr-recon` | Authorized surfaces and technology clues from in-scope content/specs |
| `bbr-app-explorer` | Features, journeys, workflows, intended behavior, role/object model |
| `bbr-api-discovery` | Endpoint/method/parameter/auth inventory from OpenAPI, HAR, JS, crawl |
| `bbr-authentication` | Login/session boundaries, token handling, recovery surfaces |
| `bbr-authorization` | IDOR/BOLA, BFLA, privilege-escalation comparisons across accounts |
| `bbr-session-security` | Cookie attributes, rotation, logout invalidation, session isolation |
| `bbr-business-logic` | Workflow/state-transition and value-invariant review (approval-gated plans) |
| `bbr-input-security` | Benign reflection markers and context classification — no destructive payloads |
| `bbr-integration-security` | OAuth, redirects, webhooks, third-party trust boundaries |
| `bbr-scenario-researcher` | Creative contextual scenarios and attack-path chaining |
| `bbr-validation` | Reproduction, evidence integrity, false-positive reduction |
| `bbr-reporting` | Professional reports from validated evidence only |

Skill entry point: `.opencode/skills/bug-bounty-researcher/SKILL.md` — invoke it with `@bug-bounty-researcher` in OpenCode.

---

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

See [docs/architecture.md](docs/architecture.md) for the module map and [docs/workflows.md](docs/workflows.md) for Discovery / Security Testing / Validation modes.

---

## Scope and safety

This tool enforces boundaries in code, but **authorization is always your responsibility**:

- Test only in-scope assets from `bbr.json` (`scope.include` / `scope.exclude`, allowed methods, rate limits). Exclusions always win. Cloud metadata hosts are always denied.
- Use only accounts you control. If a test unexpectedly returns non-test data, stop, keep only minimum sanitized proof, and escalate to the program/human.
- Sensitive or destructive actions (state-changing methods, race replay, uploads, password/session mutation, webhook delivery) require explicit human approval. Manual-only scenarios stay plans until a human directs execution.
- Secrets live in environment variables or gitignored `.bbr/secrets.json` — never in `bbr.json`, logs, reports, or commits. Run `npm run scan:secrets` before committing.
- Findings start as `hypothesis`. Severity follows **demonstrated impact**, never class alone.

### Reading findings

| Status | Meaning |
| --- | --- |
| `hypothesis` | A test produced a potential signal; not yet reproduced |
| `validating` | Flaky, incomplete, or manual confirmation still needed |
| `confirmed` | Reproduced at least twice, evidence integrity verified, impact demonstrated |
| `false_positive` | Clean re-runs or intended-by-design behavior explain the signal |

Every report includes category/CWE, severity with justification, affected endpoint/feature, preconditions, reproduction steps, sanitized HTTP evidence with hashes, validation record, impact, and remediation.

---

## Configuration

A workspace is one directory with `bbr.json` plus a gitignored `.bbr/` data folder. Start from [`examples/bbr.json.example`](examples/bbr.json.example):

- `program` — name/platform/policy URL (report metadata).
- `scope.include` / `scope.exclude` — authorized hosts/paths; supports `*.` wildcards, explicit ports, and path prefixes.
- `scope.allowedMethods`, `scope.rateLimit`, `scope.maxRedirects` — polite-testing controls.
- `accounts[]` — id/label/role/username plus `secrets` referencing **environment variable names** (`tokenEnv`, `passwordEnv`, `cookieEnv`). Literal secrets are rejected.
- `mode` — `discovery`, `security-testing`, `validation`, or `semi-autonomous` (default).
- `requireApprovalForMethods` — defaults to `DELETE`, `PUT`, `PATCH`.

### Feature inventory example (discovered dynamically — never hardcoded)

| Feature | Endpoint | State |
| --- | --- | --- |
| Session ACL | `PATCH /sessions/{id}/acl` | Under review |
| Session notes | `PATCH /sessions/{id}/notes` | Not tested |
| Session recordings | `GET /sessions/{id}/recordings` | Discovered |
| Workspace CRUD | `/enterprise/workspaces` | Not tested |
| OAuth connect | `/integrations/oauth2` | Discovered |

---

## Supported tools (all optional)

Core engine: **Node built-ins only** (`node:test`, global `fetch`, optional `node:sqlite` export with JSONL fallback). No runtime dependencies.

Detected when present, with graceful fallbacks: **Playwright** (browser exploration), **Burp Suite / mitmproxy** (HAR import), **OWASP ZAP**, **nuclei**, **Katana**, **ProjectDiscovery httpx**, **Semgrep**. Run `bbr tools` for live detection and install hints. Details: [docs/tooling.md](docs/tooling.md). No MCP server is assumed; if you connect one, verify with `opencode mcp list` and keep the same scope/redaction rules.

> Browser note: `bbr discover browser` needs Playwright installed locally (`npm install --no-save playwright && npx playwright install chromium`). Without it, the command safely reports unavailable and the crawl/HAR/OpenAPI paths cover discovery.

---

## Documentation

| Doc | Contents |
| --- | --- |
| [docs/easy-start.md](docs/easy-start.md) | Easiest path for beginners: demo, OpenCode, or real target |
| [docs/installation-windows.md](docs/installation-windows.md) · [Linux](docs/installation-linux.md) · [macOS](docs/installation-macos.md) | Per-OS setup |
| [docs/workflows.md](docs/workflows.md) | Discovery / Security Testing / Validation workflows |
| [docs/architecture.md](docs/architecture.md) | Modules, data flow, storage, design principles |
| [docs/tooling.md](docs/tooling.md) | Optional integrations and honest fallbacks |
| [docs/troubleshooting.md](docs/troubleshooting.md) | Scope, secrets, approvals, Playwright, Windows notes |
| [CONTRIBUTING.md](CONTRIBUTING.md) · [SECURITY.md](SECURITY.md) · [CHANGELOG.md](CHANGELOG.md) | Project policies and releases |

---

## Repository layout

```text
.opencode/
  skills/bug-bounty-researcher/   SKILL.md + references/workflows/templates/integrations
  agents/bbr-*.md                 13 specialized agents (OpenCode V2 Markdown)
  opencode.jsonc                  project config (default agent: bbr-orchestrator)
assets/banner.svg                 README banner
run-demo.bat / run-demo.sh        one-click local demo launchers
src/                              TypeScript engine (scope, http, redact, inventory,
                                  discovery, authorization, scenarios, testing,
                                  validation, evidence, reporting, workspace, cli…)
database/schema.sql               optional SQLite export schema
examples/mock-program/            intentionally vulnerable local demo app (127.0.0.1)
test/                             unit tests + end-to-end integration test
docs/                             easy-start, installation, workflows, architecture, tooling
scripts/scan-secrets.ts           pre-commit/CI secret scanner
.github/workflows/ci.yml          typecheck · tests · format · secret scan · demo
```

## Development

```bash
npm install
npm run typecheck
npm test            # 69 tests, all local — no real targets, no internet dependency
npm run demo
npm run scan:secrets
```

Status: **v0.1.0** — engine, skill, agents, docs, tests, and CI (Windows/Linux/macOS × Node 22/24) in place. Optional-tool integrations are capability-detected; see the roadmap in [CHANGELOG.md](CHANGELOG.md).

## License

MIT — see [LICENSE](LICENSE). Provided “as is”, without warranty. Vulnerability reporting for *this tool*: [SECURITY.md](SECURITY.md).

---

*Understand first. Test safely. Validate before you report.*
