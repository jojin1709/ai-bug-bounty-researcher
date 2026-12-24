# Contributing

Thanks for helping improve an authorized-research workflow that refuses to fake results. Contributions are welcome for the engine, agents, docs, tests, and tool integrations.

## Ground rules

- **Safety is a feature.** Scope enforcement, approvals, redaction, audit logging and evidence integrity are core behavior. Changes that weaken them need a clear justification and tests.
- **No fake integrations.** Do not claim a tool/MCP/browser capability works unless it is detected and tested. Prefer honest capability detection with graceful fallbacks.
- **No real targets in tests.** Tests and demos run against the local mock program in `examples/mock-program/` (127.0.0.1 only) or fixtures. Never test against third-party systems.
- **No secrets in commits.** Credentials live in environment variables or gitignored `.bbr/secrets.json`. Run `npm run scan:secrets` before committing.

## Development setup

Requires Node.js >= 22.18 (the engine runs TypeScript directly; there are no runtime dependencies).

```bash
git clone https://github.com/<owner>/ai-bug-bounty-researcher.git
cd ai-bug-bounty-researcher
npm install
npm run typecheck
npm test
npm run demo
```

## Before opening a PR

```bash
npm run format
npm run typecheck
npm test
npm run scan:secrets
npm run demo
```

Format check in CI: `npm run format:check`.

## Contribution areas

- **Engine (`src/`)**: scope guard, HTTP client, discovery parsers, inventory, authorization comparisons, scenarios, validation, reporting, database export.
- **OpenCode layer (`.opencode/`)**: the `bug-bounty-researcher` skill, its references/workflows/templates, and the `bbr-*` agents. Keep agent responsibilities distinct and prompts aligned with real CLI behavior.
- **Tests (`test/`)**: unit tests plus the end-to-end integration test against the mock program. Add tests next to the behavior you change.
- **Docs (`docs/`, `README.md`)**: installation per OS, tooling, troubleshooting, architecture and workflows. Beginner-clear, no made-up screenshots.

## Style

- TypeScript strict mode, ESM, `.ts` import extensions, no runtime dependencies unless justified.
- Small, focused modules with doc comments explaining *why*, not restating code.
- Deterministic, offline tests (node:test). Mock HTTP locally; never depend on the public internet in tests.
- Conventional, imperative commit messages (`feat:`, `fix:`, `docs:`, `test:`, `chore:`).

## Reporting bugs

Include: command, workspace config shape (secrets redacted), expected vs actual behavior, and whether the issue reproduces against the mock demo. For security issues in this tool itself, follow `SECURITY.md` instead of opening a public issue.
