# Safety and scope rules

## Authorization first

- Start from the program policy the human provides. If authorization, scope or rules of engagement are unclear, stop at planning and ask.
- The machine-readable boundary is the workspace `bbr.json`:
  - `scope.include` — authorized hosts/paths (supports `*.` wildcards, explicit ports and path prefixes).
  - `scope.exclude` — exclusions always win over inclusions.
  - `scope.allowedMethods` — optional HTTP method allowlist.
  - `scope.rateLimit` — requests-per-second, concurrency and delay.
  - `scope.maxRedirects` — redirect hops are re-checked against scope on every hop.
  - `requireApprovalForMethods` — methods that need explicit human approval (default `DELETE`, `PUT`, `PATCH`).

## Hard boundaries enforced by the engine

- Out-of-scope URLs, excluded paths, disallowed methods, malformed URLs, credential-bearing URLs and non-HTTP(S) schemes are rejected before sending.
- Cloud metadata endpoints (`169.254.169.254`, `metadata.google.internal`, `metadata.azure.internal`, `fd00:ec2::254`) are always denied, even if accidentally included in scope. They are a classic SSRF pivot, not legitimate bug bounty targets for this workflow.
- Redirect targets are scope-checked hop by hop. Automatic redirect following must never escape scope.
- Each test account has an isolated cookie jar in memory. Session material is never shared between accounts.

## Human approval

Require explicit approval for:

- State-changing methods (`POST` where it mutates value/ownership, `PUT`, `PATCH`, `DELETE`)
- Race-condition replay
- File uploads (even benign ones)
- Password reset, session invalidation, role/ACL changes
- Webhook delivery tests against third-party receivers
- Any action the program policy marks sensitive or destructive

The engine approval gate denies by default in non-interactive sessions. `--approve` is a deliberate human override for a specific run; record its use in the audit log and final summary.

## Data handling

- Use only accounts the researcher controls. If a test unexpectedly returns someone else's data, stop, keep only the minimum sanitized proof, and tell the human immediately.
- Evidence is redacted before it is stored (headers, cookies, tokens, passwords, JWTs, cloud keys, private keys and long opaque secrets). Stored evidence carries a SHA-256 hash for integrity checks.
- Secrets live in environment variables or the gitignored `.bbr/secrets.json`. `bbr.json` stores variable **names only**; validation rejects literal secrets.
- Never commit `.bbr/`, generated evidence, local secrets files, or raw captures containing credentials. Run `npm run scan:secrets` before committing.

## Evidence and claims discipline

- A finding is a hypothesis until validated by controlled reproduction and evidence-integrity checks.
- Severity must follow demonstrated impact, not vulnerability class alone.
- If a behavior is intended (for example, an admin account can read tenant data by design), record it as expected behavior — do not report it as a vulnerability.
- Manual-only scenario kinds produce plans, not automated exploits. Do not convert plans into payloads without human direction and program permission.
