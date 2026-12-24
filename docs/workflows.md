# Research workflows

Three operating modes share one workspace and one safety boundary. The default (`semi-autonomous`) combines them: discovery and planning proceed automatically, sensitive actions stop for a human.

## Discovery mode

Purpose: understand the authorized application before testing.

1. Verify scope and accounts:
   ```bash
   bbr scope check https://target.example
   bbr accounts list --check
   bbr tools
   ```
2. Discover surfaces (prefer specs/captures over crawling):
   ```bash
   bbr discover openapi --file openapi.json --base https://target.example
   bbr discover har --file burp-capture.har
   bbr discover robots --url https://target.example
   bbr discover crawl --url https://target.example/ --depth 2 --max-pages 25
   ```
3. Review the inventory and map intended behavior (features, roles, owned objects, workflows):
   ```bash
   bbr inventory list
   bbr inventory stats
   bbr inventory export --format csv --output inventory.csv
   ```
4. Register resources owned by each test account:
   ```bash
   bbr resources scan --account userA --endpoint https://target.example/api/notes
   bbr resources list
   ```

Output: a trustworthy inventory and testing plan. No vulnerability claims.

## Security testing mode

Purpose: controlled, non-destructive, contextual tests.

1. Generate and review scenarios:
   ```bash
   bbr scenarios generate
   bbr scenarios list
   ```
2. Run targeted scenarios first; add `--approve` only for a deliberately pre-approved run:
   ```bash
   bbr test run --scenario S-20260101-0001
   bbr test run            # queued new/planned scenarios
   ```
3. Interpret conservatively: `potential` = validate next; `inconclusive` = manual review; `secure` = controls held for that fixture. Manual-only kinds produce plans for human execution under program rules.
4. Check what happened:
   ```bash
   bbr inventory list
   bbr audit tail --limit 50
   ```

## Validation mode

Purpose: confirm or refute hypotheses with reproducible, integrity-checked evidence.

```bash
bbr validate <finding-id> --repeats 2
bbr report <finding-id> --format md
bbr report <finding-id> --format html
bbr report <finding-id> --format json
```

Validation re-runs the linked scenario, verifies evidence SHA-256 hashes, and scores confidence. Only then may a finding become `confirmed`; severity in the final report must reflect demonstrated impact.

## Worked example (safe, local)

The repository ships an intentionally vulnerable mock program bound to 127.0.0.1. This is the fastest way to see the whole loop without touching any real target:

```bash
npm install
npm run demo
```

The demo discovers 9 endpoints from the mock's OpenAPI document, registers Alice's notes/invoices, runs IDOR + BFLA scenarios (notes are vulnerable by design; invoices enforce ownership), validates the IDOR finding to `confirmed`, and prints a redacted report. Your authorized-program workflow follows the same commands with your `bbr.json` scope and test accounts.
