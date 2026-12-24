# Tooling and integrations

The core engine needs only Node.js >= 22.18 and has **zero runtime dependencies**. Everything in this document is optional. Run capability detection any time:

```bash
node src/cli.ts tools
# or after npm link:
bbr tools
```

Detection reports each tool as `ready` or `missing` with an install hint. Missing tools never break the core workflow — the engine falls back to built-in discovery and scenario-driven testing.

## Detected tools

| Tool | Purpose in this project | Typical install |
| --- | --- | --- |
| Playwright | Browser exploration of real user journeys | `npm install --no-save playwright && npx playwright install chromium` |
| Burp Suite | Manual testing; export HAR for import | Install from https://portswigger.net/burp — no CLI required |
| mitmproxy (`mitmdump`) | Traffic capture exported as HAR | `pipx install mitmproxy` |
| OWASP ZAP | Baseline/passive context | Install ZAP and put `zap.sh`/`zap.bat` on PATH |
| nuclei | Template-based checks against authorized scope | `go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest` |
| Katana | Crawling/endpoint discovery | `go install github.com/projectdiscovery/katana/cmd/katana@latest` |
| httpx (ProjectDiscovery) | Probing/technology hints | `go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest` |
| Semgrep | Static analysis when source review is authorized | See https://semgrep.dev (e.g. `pipx install semgrep`) |

Name-collision warning: the Python HTTP client also named `httpx` is **not** ProjectDiscovery httpx. Detection checks version output and reports the mismatch honestly instead of treating the wrong binary as ready.

## How integrations are used

- **Burp / mitmproxy → HAR**: capture authorized traffic in your proxy, export HAR, then `node src/cli.ts discover har --file capture.har`. Out-of-scope requests in the HAR are skipped unless you deliberately pass `--all` for a local fixture.
- **OpenAPI tooling**: export/normalize specs to JSON (convert YAML first, e.g. with `yq`), then `discover openapi --file spec.json`.
- **Playwright**: `bbr discover browser --url <authorized-start-url>` drives a headless browser when Playwright is installed and imports in-scope pages, forms and network requests into the inventory; otherwise it reports the missing capability and you can use crawl/HAR. Browser evidence still needs redaction before sharing.
- **Scanners (nuclei/ZAP/Katana/httpx)**: treat output as leads for triage. Confirm with validated, scope-enforced engine tests before reporting. Never point scanners at anything outside `bbr.json` scope.

## MCP servers

This project does not assume any MCP server exists. If you connect one in OpenCode, verify it with `opencode mcp list` and use it only within the same authorized scope and redaction rules. MCP-provided skills/tools are additive; the engine remains the active-testing boundary.
