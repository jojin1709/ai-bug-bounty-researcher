# Security policy

## Scope of this policy

This policy covers vulnerabilities in **this software** (the engine, skill, agents and scripts). It is not a bug bounty program for third-party targets. Only test this tool against systems you are authorized to test.

## Reporting a vulnerability in this project

Please report privately to the maintainers through GitHub Security Advisories (repository → Security → Report a vulnerability) if available, or open a private issue with minimal detail and await maintainer contact. Do **not** open a public issue with exploit details, and do not include real credentials, tokens, cookies or captured third-party traffic.

Useful report contents:

- Affected component (scope guard, HTTP client, redaction, evidence store, inventory, reporting, agents/skill, scripts)
- Impact, especially any scope escape, credential leakage, cross-account session mixing, or evidence tampering path
- Minimal reproduction using local fixtures or the mock program — never third-party targets
- Suggested fix, if you have one

## What we treat as security-critical

- Bypassing `ScopeGuard` (scope, exclusions, methods, redirect hops, metadata deny-list)
- Leaking secrets into evidence, reports, audit logs, CLI output or commits
- Mixing cookie jars/sessions between test accounts
- Persisting unredacted traffic or forging evidence hashes
- Agent/skill instructions that encourage out-of-scope or destructive testing

## Handling

Maintainers will acknowledge, reproduce locally, fix, and disclose after a patch is available. Please give a reasonable window for remediation. Do not test fixes against systems you do not own or have permission to test.

## Safe use reminder

Run research only inside the authorized scope in your workspace `bbr.json`, with test accounts you control. The tool enforces boundaries, but authorization to test a target is always the researcher's responsibility.
