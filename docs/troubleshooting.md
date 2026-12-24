# Troubleshooting

## `python: not found` / `py: not found`

Expected on machines without Python — the core engine does not need Python. It runs on Node.js >= 22.18 (`node --version`). Python is only relevant if you optionally install mitmproxy/Semgrep yourself.

## Node version errors

`engines` requires Node >= 22.18 (native TypeScript execution). Upgrade Node LTS and re-run `npm install`. Avoid running the sources with older Node flags or third-party loaders.

## `No bbr.json found ... Run "bbr init" first`

You are not inside a research workspace, or `--workspace <dir>` points elsewhere. Create one (`node src/cli.ts init <dir> --name "..."`), edit its `scope`/`accounts`, then run commands from that directory or pass `--workspace`.

## Scope check says OUT OF SCOPE for an expected URL

Check, in order:

1. The host/path is really in `bbr.json` `scope.include` (wildcards do not match the apex host).
2. It is not matched by `scope.exclude` (exclusions always win).
3. Port rules: an include like `https://app.example.com:8443` only matches port 8443.
4. Method rules: `scope check <url> --method DELETE` also validates allowed methods.
5. Path prefixes match on segment boundaries (`/app` matches `/app/users`, not `/application`).

Redirects are re-checked per hop; a start URL can be in scope while its redirect target is rejected. Watch `audit tail` for `http.redirect` decisions.

## `Missing secret for account ...`

Set the named environment variable, or add it to the workspace's gitignored `.bbr/secrets.json`. On Linux/macOS the secrets file must not be group/world-readable (`chmod 600 .bbr/secrets.json`). Never paste secret values into `bbr.json`, chat transcripts you plan to share, or git.

PowerShell: `$env:BBR_USERA_TOKEN = "..."` · bash/zsh: `export BBR_USERA_TOKEN="..."`

## Sensitive request refused / approval prompt unexpected

`DELETE`, `PUT`, `PATCH` (configurable) require approval. In non-interactive shells the gate denies by default — that is intentional. Re-run interactively and answer the prompt, or use `--approve` only when you deliberately pre-approve that run. The decision is written to `audit.log`.

## Tests report `skipped` for IDOR scenarios

IDOR/BOLA tests need at least two accounts **and** registered resources owned by a test account. Run `resources scan --account <id> --endpoint <list-url>` for each relevant account first. Scenarios about endpoints with `{id}` templates cannot run without concrete owned IDs by design.

## `playwright is not installed; falling back ...`

Normal. Browser exploration is optional. Either install Playwright (`npm install --no-save playwright && npx playwright install chromium`) for richer exploration, or use OpenAPI/HAR/crawl discovery — coverage is usually sufficient.

## Scanner/tool says missing in `bbr tools`

Optional by design. Install only what you need (see `docs/tooling.md`) or ignore the row; the engine never requires nuclei/ZAP/Katana/httpx/Semgrep/Burp to run its core workflow. Note: Python's `httpx` package is not ProjectDiscovery httpx — detection flags that mismatch.

## OpenAPI import fails on YAML

`discover openapi` accepts JSON. Convert YAML first (for example `yq -o=json spec.yaml > spec.json`) or export JSON from your API tooling.

## Report/evidence looks over-redacted

Redaction is deliberately lossy: bearer/basic credentials, cookies, passwords, JWTs, cloud keys, private keys and long opaque tokens are replaced with `[REDACTED:<kind>]`. If a needed non-secret value was redacted (for example inside a JSON field literally named `token` that holds a public ID), rename findings/fixtures for demos rather than weakening redaction globally.

## Windows notes

- Use PowerShell-compatible commands from the OS guides; `&&`/`||` chaining differs from bash in Windows PowerShell 5.1 — run commands separately or use PowerShell 7.
- Paths with spaces: quote them (`node "C:\My Tools\src\cli.ts" ...`).
- `npm run demo` and tests bind only to 127.0.0.1 ephemeral ports; allow Node through local firewall prompts only if you understand the prompt (loopback test servers).

## Still stuck?

Run `bbr tools`, `bbr audit tail --limit 50`, and `npm run demo` in the engine repo. If the demo passes but your workspace fails, the issue is almost certainly scope/config/secrets — compare against `examples/bbr.json.example`. For project bugs, open an issue with redacted config and exact command output (see `CONTRIBUTING.md`).
