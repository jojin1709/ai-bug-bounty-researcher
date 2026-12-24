# Tool integrations and honest fallbacks

The engine requires only Node.js >= 22.18. Everything below is optional. Run `node src/cli.ts tools` (or `bbr tools`) for live capability detection on the current machine. Detection reports missing tools with install hints instead of pretending an integration works.

| Tool | Role | Fallback when missing |
| --- | --- | --- |
| Playwright | Browser-based exploration of real user journeys | HTTP crawl + HTML/JS discovery; import HAR/OpenAPI |
| Burp Suite | Manual testing and traffic capture | mitmproxy HAR export, or built-in discovery |
| mitmproxy (`mitmdump`) | Proxy capture exported as HAR | OpenAPI import / crawl |
| OWASP ZAP | Baseline scanning / passive alerts | Engine scenarios only (no blind scanning) |
| nuclei | Template-based checks on authorized scope | Contextual scenarios designed from inventory |
| Katana | Crawling/endpoint discovery | Built-in bounded crawl |
| httpx (ProjectDiscovery) | Probing/technology hints | Built-in client (scope-enforced) |
| Semgrep | Static analysis when source is authorized/available | Inventory-driven manual review |

Important honesty rules:

- Do not claim an MCP server, browser session, proxy capture or scanner integration exists unless capability detection or the human proves it.
- The Python HTTP client named `httpx` is **not** ProjectDiscovery httpx. Detection distinguishes them by version output.
- Scanner output is input to triage, not a finding. Validate anything a scanner suggests before reporting.
- Prefer scope-enforced engine traffic for active tests. If a human uses Burp/browser manually, keep the same authorized scope and import sanitized HAR evidence back into the workspace.

Installation details are in the repository `docs/tooling.md`.
