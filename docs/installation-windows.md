# Installation — Windows

Requirements: Windows 10/11, PowerShell 5.1+ (PowerShell 7 recommended), Git, Node.js >= 22.18, and OpenCode v2.

## 1. Install prerequisites

```powershell
winget install OpenJS.NodeJS.LTS
winget install Git.Git
```

Install OpenCode from https://opencode.ai (follow the official Windows instructions there), then verify:

```powershell
node --version   # must be >= 22.18
npm --version
opencode --version
git --version
```

Python and Rust are **not** required for the core engine. Optional tools (Playwright, Burp, mitmproxy, nuclei, Katana, ProjectDiscovery httpx, Semgrep, ZAP) are detected at runtime — see `docs/tooling.md`.

## 2. Clone and install the engine

```powershell
git clone <your-fork-or-this-repo-url> ai-bug-bounty-researcher
cd ai-bug-bounty-researcher
npm install
npm run typecheck
npm test
npm run demo
```

`npm run demo` starts the local mock program on 127.0.0.1, runs discovery → IDOR/BFLA tests → validation, prints a redacted report, and cleans up.

## 3. Use the OpenCode skill

Project-local (recommended): open this repository folder in OpenCode. The skill is auto-discovered from `.opencode/skills/bug-bounty-researcher/SKILL.md`, agents from `.opencode/agents/`, and `.opencode/opencode.jsonc` selects `bbr-orchestrator` as the default agent for this folder.

Global install (use in any project): copy or link the skill folder into your global OpenCode skills directory:

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.config\opencode\skills" | Out-Null
Copy-Item -Recurse -Force ".\.opencode\skills\bug-bounty-researcher" "$env:USERPROFILE\.config\opencode\skills\bug-bounty-researcher"
```

Then invoke it in a prompt with `@bug-bounty-researcher` or ask for an authorized research workflow. Reload config with `/reload` if OpenCode does not pick changes up immediately (no restart needed for config edits).

## 4. Create a research workspace

```powershell
node src/cli.ts init C:\path\to\research-workspace --name "Authorized Program"
cd C:\path\to\research-workspace
```

Edit `bbr.json` (see `examples/bbr.json.example`): authorized `scope.include`/`exclude`, allowed methods, rate limits, and account profiles referencing **environment variable names only**.

Set account secrets for the current PowerShell session (never commit them):

```powershell
$env:BBR_USERA_TOKEN = "<token-for-user-a>"
$env:BBR_USERB_TOKEN = "<token-for-user-b>"
$env:BBR_ADMIN_TOKEN = "<token-for-admin>"
node C:\path\to\ai-bug-bounty-researcher\src\cli.ts accounts list --check
```

Alternatively create `.bbr\secrets.json` in the workspace (gitignored) with `{"BBR_USERA_TOKEN": "..."}`. Do not publish this file.

## 5. Optional: link the `bbr` command

```powershell
npm link
bbr tools
```

If `npm link` is not desired, always run `node <repo>\src\cli.ts ...` with `--workspace <dir>` as needed.
