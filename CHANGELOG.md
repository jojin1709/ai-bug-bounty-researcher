# Changelog

All notable changes to this project will be documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- TypeScript research engine (`bbr` CLI):
  - Scope enforcement with include/exclude rules, wildcard hosts, ports, path prefixes, allowed methods, hard deny-list for cloud metadata endpoints, and per-hop redirect scope checks.
  - Scope-aware HTTP client with rate limiting, approval gate for sensitive methods, per-account cookie jars, response caps, timeouts and audit logging.
  - Credential redaction for headers, query strings, JSON/form bodies and free text (bearer/basic tokens, JWTs, AWS keys, private keys, high-entropy values).
  - Discovery from OpenAPI/Swagger, HAR, robots.txt, sitemap, HTML, JavaScript and bounded crawl; optional Playwright browser exploration library.
  - Dynamic feature/endpoint inventory with JSON and CSV export/import, lifecycle states and statistics.
  - Multi-account round-trip testing: account profiles with environment-variable secrets, resource registration, owner-baseline cross-account comparisons (IDOR/BOLA, BFLA), body similarity and marker analysis.
  - Contextual scenario generation (IDOR/BOLA, BFLA, privilege escalation, auth bypass, session security, business logic, race conditions, input handling, file upload, OAuth, webhooks, info disclosure, method tampering, open redirect) with approval/manual-only flags.
  - Controlled test execution producing hypothesis findings with CWE mapping, remediation guidance and redacted hashed evidence.
  - Validation by reproduction (repeat runs, evidence integrity verification, confidence scoring) separating confirmed findings from hypotheses/false positives.
  - Report generation in Markdown, self-contained HTML and JSON.
  - Optional SQLite export (JSONL fallback), external tool capability detection with install hints, and a repository secret scanner.
- OpenCode integration:
  - Discoverable `bug-bounty-researcher` skill at `.opencode/skills/bug-bounty-researcher/SKILL.md` with safety/inventory references, discovery/testing/validation workflows, a `bbr.json` template and tool-integration notes.
  - Thirteen specialized `bbr-*` agents (orchestrator, recon, app explorer, API discovery, authentication, authorization, session security, business logic, input security, integration security, scenario researcher, validation, reporting) using OpenCode V2 Markdown agent definitions.
  - Project config `.opencode/opencode.jsonc` selecting the orchestrator as the default agent for this repository.
- Runnable local mock program and end-to-end demo (`npm run demo`) covering discovery, inventory, IDOR/BFLA testing, validation and reporting against an intentionally vulnerable 127.0.0.1-only app.
- Test suite: unit tests for redaction, scope/rate limiting, config, discovery, inventory, authorization helpers, scenarios, evidence and reporting, plus an end-to-end integration test against the mock program.
- GitHub preparation: MIT license, contribution/security docs, CI workflow (typecheck, tests, format check, secret scan, demo) and Dependabot.

### Notes

- Core functionality is implemented in TypeScript (Node >= 22.18). Python/Rust components from early sketches were intentionally not carried forward; OpenCode agents cover orchestration, and external Python/Go tools are optional detected integrations with documented fallbacks.
- Findings are created as hypotheses and only become `confirmed` through the validation workflow.
