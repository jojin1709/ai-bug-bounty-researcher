# Installation — macOS

Requirements: macOS 13+, Git, Node.js >= 22.18, and OpenCode v2.

## 1. Install prerequisites

With Homebrew:

```bash
brew install git node
```

Or install Node.js 22 LTS from https://nodejs.org. Install OpenCode from https://opencode.ai (follow the official macOS instructions there), then verify:

```bash
node --version   # must be >= 22.18
npm --version
opencode --version
git --version
```

Python and Rust are **not** required for the core engine. Optional tools are detected at runtime — see `docs/tooling.md`.

## 2. Clone and install the engine

```bash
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

Global install (any project): copy or symlink the skill into your global OpenCode skills directory:

```bash
mkdir -p ~/.config/opencode/skills
ln -s "$PWD/.opencode/skills/bug-bounty-researcher" ~/.config/opencode/skills/bug-bounty-researcher
# or: cp -R .opencode/skills/bug-bounty-researcher ~/.config/opencode/skills/
```

Invoke it with `@bug-bounty-researcher` in a prompt. Use `/reload` after config changes if needed.

## 4. Create a research workspace

```bash
node src/cli.ts init ~/research-workspace --name "Authorized Program"
cd ~/research-workspace
```

Edit `bbr.json` (see `examples/bbr.json.example`): authorized `scope.include`/`exclude`, allowed methods, rate limits, and account profiles referencing **environment variable names only**.

Set account secrets for your shell session (never commit them):

```bash
export BBR_USERA_TOKEN="<token-for-user-a>"
export BBR_USERB_TOKEN="<token-for-user-b>"
export BBR_ADMIN_TOKEN="<token-for-admin>"
node /path/to/ai-bug-bounty-researcher/src/cli.ts accounts list --check
```

Or create `.bbr/secrets.json` in the workspace (gitignored) and keep it `chmod 600`; the loader refuses overly permissive files on macOS/Linux.

## 5. Optional: link the `bbr` command

```bash
npm link
bbr tools
```

Otherwise run `node <repo>/src/cli.ts ...` with `--workspace <dir>` as needed.
