---
name: Bug Bounty Researcher
description: Authorized, scope-enforced bug bounty research for web applications and APIs. Use when a researcher asks to discover features/endpoints in an authorized program, map workflows, compare multiple test accounts, generate contextual security scenarios, validate findings safely, preserve redacted evidence, or write a professional report. Requires an explicit authorized scope in bbr.json before any active testing.
metadata:
  opencode/autoinvoke: true
---

# Bug Bounty Researcher

This skill coordinates a deliberately conservative research workflow. The TypeScript engine in this repository is the execution boundary: all active HTTP traffic goes through `SafeHttpClient`, which enforces scope, exclusions, allowed methods, approval gates, rate limiting, cookie isolation, redirect re-checks, redaction and audit logging.

Do not bypass the engine with ad-hoc curl/browser requests for active testing. Use the CLI/library unless the human explicitly asks for a manual browser or proxy path, in which case keep the same scope and redaction rules and import captures (HAR/OpenAPI) back into the inventory.

## Non-negotiable safety rules

1. Work only inside the authorized scope stored in the workspace `bbr.json`. Verify scope before discovery and before every testing phase.
2. Never invent targets, accounts, endpoints, evidence, severity or impact.
3. Never expose passwords, tokens, cookies, API keys or session values in chat, logs, reports, commits or screenshots. Redact first.
4. Use only researcher-owned test accounts. Stop and record only sanitized proof if a test reaches data that does not belong to a test account.
5. Require explicit human approval for sensitive or potentially destructive actions (state-changing methods, race-condition replay, uploads, password/session mutation, webhook delivery tests). The engine approval gate defaults to deny in non-interactive runs.
6. Findings start as hypotheses. Only the validation step may mark a finding confirmed, and only after reproducible evidence checks.
7. Treat automated output as prioritization, not truth. A status code alone is never a vulnerability.

## Workspace model

A research workspace is a directory containing:

- `bbr.json` — program name, authorized `scope.include` / `scope.exclude`, allowed methods, rate limits, operating mode, approval-required methods, and test-account profiles.
- `.bbr/` — generated research data (gitignored): `inventory.json`, `scenarios.json`, `findings.json`, `test-results.json`, `resources.json`, `evidence/`, `audit.log`, optional local `secrets.json`.
- `reports/` — generated Markdown/HTML/JSON reports.

Account profiles in `bbr.json` reference **environment variable names only** (`tokenEnv`, `passwordEnv`, `cookieEnv`). Put real values in environment variables or in `.bbr/secrets.json` on the researcher's machine. Never commit `.bbr/`, `secrets.json`, or generated evidence.

## Program intake — busy-user path (pasted program page)

If the researcher pastes a whole program page (description, bounties, rules of engagement, in-scope/out-of-scope assets, credential instructions) into OpenCode instead of filling forms, do the intake for them:

1. Extract fields into a small **details JSON file with no token values**: `name`, `platform` (Intigriti/HackerOne/Bugcrowd/YesWeHack/Custom), `policyUrl`, `description`, `baseUrl` (primary in-scope URL), `assetsInScope` (one URL/host per line), `assetsOutOfScope` (one per line), `maxRequestsPerSecond` (only if the page states a limit), `userAgent` (only if stated/required), `headerName` + `headerValue` (only if the page requires a header), `rulesOfEngagement`, `bounties`, `credentialsNote`, `mode`, and `accounts` with `tokenEnv` **names** only (e.g. `BBR_USERA_TOKEN`).
2. Create the workspace deterministically: `node src/cli.ts program create <workspace-dir> --file details.json`. This validates scope, writes `bbr.json`, and saves the brief to `.bbr/program-brief.json`. Never put token values in the details file — `program create` rejects them.
3. Show the extracted summary back to the researcher (platform, in-scope assets, exclusions, rate limit, required UA/header) and ask them to confirm anything ambiguous before discovery/testing. Ambiguous scope is never guessed wider.
4. Tell the researcher to set token env vars, then verify with `accounts list --check` and `scope check` before any active step.

The web dashboard (`bbr web`) does the same intake through its form; OpenCode intake is the same fields without typing each box.

## Operating modes

- **Discovery**: scope verification, application/endpoint discovery, feature inventory, workflow mapping, testing plan.
- **Security testing**: controlled, non-destructive, contextual scenarios; multi-account comparisons; approval before sensitive operations.
- **Validation**: reproduce potential findings, verify evidence integrity, assess demonstrated impact, reduce false positives, generate reports.
- **Semi-autonomous** (default): discovery and planning proceed automatically; sensitive operations and any ambiguous authorization boundary stop for human review.

## Standard workflow

Use the orchestrator agent (`bbr-orchestrator`) or follow these phases yourself. Deduplicate work by hostname + endpoint + account set; do not retest the same scenario unless validation requires a re-run.

### Phase 0 — Confirm authorization and workspace

- Confirm the human has authorization for the exact program in scope and has supplied the policy constraints that matter (exclusions, rate limits, test-account rules, disclosure rules).
- Run or inspect: `node src/cli.ts scope check <url>` against the workspace `bbr.json`.
- Check configured accounts without printing secrets: `node src/cli.ts accounts list --check`.
- Check optional tools honestly: `node src/cli.ts tools`. Missing tools are not failures; the engine degrades gracefully.

### Phase 1 — Discovery

Delegate to recon, application explorer and API discovery agents as needed.

- Fetch/inspect only in-scope surfaces. Prefer, in order: provided OpenAPI/Swagger, HAR exported from Burp/mitmproxy, robots/sitemap, HTML/JS extraction, bounded crawl, optional Playwright exploration when installed.
- CLI examples (run from the engine repository root, with `--workspace <dir>` if the workspace is elsewhere):
  - `node src/cli.ts discover openapi --file spec.json --base https://target.example`
  - `node src/cli.ts discover har --file capture.har`
  - `node src/cli.ts discover robots --url https://target.example`
  - `node src/cli.ts discover sitemap --url https://target.example/sitemap.xml`
  - `node src/cli.ts discover html --url https://target.example/`
  - `node src/cli.ts discover js --file app.js --base https://target.example`
  - `node src/cli.ts discover crawl --url https://target.example/ --depth 2 --max-pages 25`
- Import results into the inventory. Every feature records endpoint, method, auth requirement, required role, related features, discovery/testing status, potential findings, validation status and evidence references.
- Export/share inventory when useful: `node src/cli.ts inventory export --format csv --output inventory.csv` and `--format json`.

### Phase 2 — Understand the application

Before testing, write down (in the inventory features/notes and scenario rationales):

- Who the actors/roles are and which test account represents each role.
- How each feature is supposed to work, its normal workflow and state transitions.
- Which objects belong to which account/tenant and how ownership is normally proven.
- Which endpoints change state, move value, grant access, or trigger integrations.

If intended behavior is unclear, mark the feature `blocked` or leave testing `not_tested` and ask for clarification. Do not guess authorization rules.

### Phase 3 — Register owned resources and generate scenarios

- Register resources for each test account from list endpoints:
  - `node src/cli.ts resources scan --account alice --endpoint https://target.example/api/notes`
  - `node src/cli.ts resources list`
- Generate contextual scenarios from the inventory:
  - `node src/cli.ts scenarios generate`
  - `node src/cli.ts scenarios list`
- Review priorities and rationales. Remove or defer scenarios that exceed program rules, require destructive actions without approval, or duplicate already-tested paths.

Scenario families include IDOR/BOLA, BFLA, privilege escalation, auth bypass, session security, business logic, race conditions, input validation/reflection, file upload, OAuth, webhooks, information disclosure, method tampering and open redirects. Many are intentionally **manual-only plans**; the engine must not turn a plan into blind payloads.

### Phase 4 — Controlled testing

Run scenarios through the engine so scope/approval/audit protections apply:

- `node src/cli.ts test run --scenario <id>` for a targeted run.
- `node src/cli.ts test run` for queued `new`/`planned` scenarios.
- Add `--approve` only when the human explicitly pre-approves sensitive methods for that run. In interactive sessions the engine prompts per sensitive request.

Interpretation rules:

- Authorization verdicts require an owner baseline, cross-account comparison, owner-marker or justified similarity analysis, and error-page awareness. Admin access alone is not BOLA.
- Reflection alone is not XSS/SQLi. Open redirect requires an external Location. A 200 alone proves nothing.
- Save only redacted, hashed evidence. Stop on unexpected access to non-test data; preserve the minimum sanitized proof and escalate to the human.

### Phase 5 — Validation

Validate each potential finding before reporting:

- `node src/cli.ts validate <finding-id> --repeats 2`
- Validation re-runs the linked scenario, verifies evidence SHA-256 integrity, and only then may set `confirmed`. Flaky or non-reproducing results stay `validating` or become `false_positive`.

### Phase 6 — Reporting

- `node src/cli.ts report <finding-id> --format md`
- Formats: Markdown, self-contained HTML, JSON.
- A report must include title, category/CWE, severity **and** justification from demonstrated impact, affected endpoint/feature, preconditions, reproduction steps, sanitized HTTP evidence with hashes, actual impact, validation status and remediation.
- If impact or severity is not yet demonstrated, say so plainly. Never fabricate evidence or upgrade severity for effect.

## Agent routing

| Agent | Use for |
| --- | --- |
| `bbr-orchestrator` | Coordinate phases, deduplicate work, maintain progress, enforce approvals |
| `bbr-recon` | Authorized asset/surface discovery and technology clues from in-scope content |
| `bbr-app-explorer` | Features, user journeys, workflows and intended behavior |
| `bbr-api-discovery` | OpenAPI/HAR/JS/crawl endpoint inventory |
| `bbr-authentication` | Login/session boundaries, token handling, account recovery surfaces |
| `bbr-authorization` | IDOR/BOLA, BFLA and cross-account comparisons |
| `bbr-session-security` | Cookie/session attributes, rotation and invalidation checks |
| `bbr-business-logic` | Workflow/state-transition and value-invariant review plans |
| `bbr-input-security` | Benign reflection/input-context checks |
| `bbr-integration-security` | OAuth, webhook and third-party integration review plans |
| `bbr-scenario-researcher` | Creative, contextual scenario generation and attack-path chaining |
| `bbr-validation` | Reproduction, evidence integrity, false-positive reduction |
| `bbr-reporting` | Professional Markdown/HTML/JSON reports from validated evidence only |

## Supporting files

Read these when relevant:

- `references/safety-and-scope.md` — scope rules, approvals, data handling.
- `references/inventory-schema.md` — feature/endpoint fields and lifecycle states.
- `workflows/discovery.md`
- `workflows/security-testing.md`
- `workflows/validation.md`
- `templates/bbr.json.example`
- `integrations/tools.md` — optional tool detection and honest fallbacks.

## Completion checklist

Before declaring a research task done, confirm:

- Scope was verified and every active request stayed in scope.
- Inventory reflects discovered features/endpoints and current testing/validation states.
- Accounts/secrets were never printed or committed.
- Findings distinguish hypothesis / validating / confirmed / false_positive.
- Evidence is redacted, hashed and reproducible or explicitly marked unconfirmed.
- Reports contain only demonstrated impact and honest severity justification.
- The human knows what was tested, what was skipped/manual-only, and what needs approval or clarification.
