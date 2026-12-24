# Discovery workflow

Goal: understand the authorized application before testing anything.

1. **Verify scope.** Confirm `bbr.json` includes/excludes exactly what the program authorizes. Run `scope check` for representative start URLs.
2. **Verify accounts.** Run `accounts list --check`. Fix missing environment variables before login-dependent discovery. Never print secret values while debugging.
3. **Collect specifications first.** Prefer OpenAPI/Swagger JSON, then HAR from Burp/mitmproxy, then robots.txt/sitemap, then HTML/JS, then a bounded crawl. Respect `robots.txt` only as discovery input — program scope/policy is the authority.
4. **Import into the inventory.** Deduplicate by method + host + normalized path. Keep the source (`openapi`, `har`, `crawl`, `js`, `robots`, `sitemap`, `browser`, `manual`) for provenance.
5. **Map behavior.** For each important feature, record intended workflow, actors/roles, owned objects, state transitions and auth requirements. Mark unclear behavior `blocked` instead of guessing.
6. **Plan.** Generate scenarios and review them for scope, approval needs and duplication before any active test.

Output of this phase: a reviewed inventory (`inventory stats` looks sane), registered test accounts, known owned resources, and a prioritized scenario list. No vulnerability claims are made in Discovery mode.
