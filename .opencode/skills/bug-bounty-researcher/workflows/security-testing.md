# Security testing workflow

Goal: controlled, non-destructive, contextual tests inside authorized scope.

1. **Pre-flight.** Re-check scope, account secrets, rate limits and approval configuration. Confirm every scenario to run is tied to inventory endpoints/features and test accounts the researcher owns.
2. **Baseline first.** For authorization tests, fetch the resource/function as its owner/admin baseline before comparing other accounts. Record status, body similarity and owner markers; treat error pages carefully.
3. **Run narrowly.** Prefer one scenario at a time (`test run --scenario <id>`). Use `--approve` only for an explicitly approved run. Stop if responses suggest non-test data, instability, or scope ambiguity.
4. **Interpret conservatively.** `potential` means “validate me”, not “vulnerable”. Reflection, redirects, cookies and admin access each need context before becoming findings.
5. **Preserve evidence.** Let the engine save redacted, hashed evidence. Do not paste raw authenticated traffic into chat, tickets or commits.
6. **Update inventory.** Testing/validation states, potential findings and evidence refs are maintained by the test commands; verify with `inventory list`/`inventory stats` afterwards.

Manual-only kinds (business logic abuse, race replay, upload abuse, OAuth/webhook forgery, privilege-escalation attempts) produce plans. The human decides whether and how to execute them under program rules.
