# Easiest way to use this project

You do not need to learn every command first. Pick the easiest path for you:

## Option 1 — Just try it (60 seconds, no target needed)

- **Windows:** double-click `run-demo.bat` in the repository folder.
- **Linux/macOS:** run `./run-demo.sh`
- **Any OS:**

  ```bash
  npm install
  npm run demo
  ```

This runs the built-in local mock program only (`127.0.0.1`). It shows the full flow: discovery → inventory → IDOR/BFLA tests → validation → redacted report. Nothing leaves your machine.

To browse the demo app UI yourself (it stays running until Ctrl+C):

```bash
npm run mock
# then open the printed http://127.0.0.1:<port> URL
```

## Option 2 — Use it inside OpenCode (recommended for real research)

1. Install Node.js 22+ and OpenCode v2.
2. Clone this repo and open the **folder** in OpenCode.
3. The skill and agents load automatically. The default agent for this folder is `bbr-orchestrator`.
4. Type a simple prompt, for example:

   ```text
   @bug-bounty-researcher Help me run discovery for my authorized workspace at C:\my-research
   ```

OpenCode will use the built-in `bbr` engine for active traffic, so scope, approvals, rate limits and redaction still apply.

**Too busy to type forms?** Paste the whole program page (description, assets, rules, bounty table) into OpenCode and say “create the workspace from this”. The agent extracts the details and runs `bbr program create <dir> --file details.json` for you — you only confirm the extracted scope and set your token env vars. No token values ever go into the details file.

## Option 3 — Web dashboard (login + buttons, recommended)

1. Start the dashboard and the local target (two terminals):

   ```bash
   npm run mock   # terminal 1: demo target app — note its printed port
   npm run web    # terminal 2: dashboard at http://127.0.0.1:4173
   ```

2. Open `http://127.0.0.1:4173` and sign in with the local demo login: **`admin` / `admin123`**.
3. In **Add program details**, enter the program name, target URL (for the demo, the `http://127.0.0.1:<port>` printed by `npm run mock`), and your test-account tokens.
4. Click the run buttons in order: **Scope check → Browser discovery → Register resources → Generate scenarios → Run tests**, then **Validate** and **Report MD** on a finding. Inventory, findings, reports, and audit results appear on the same page.

Tokens entered here are kept only in the local server’s memory for the session and are never written to `bbr.json`. The dashboard binds to `127.0.0.1` only — it is a local operator view, not a hosted login system.

## Option 4 — Real authorized target (CLI)

```bash
# 1) create your workspace once
node src/cli.ts init ~/my-research --name "Authorized Program"
#    then edit ~/my-research/bbr.json:
#    - scope.include / scope.exclude = exactly what the program authorizes
#    - accounts = your test-account env var names (BBR_USERA_TOKEN, etc.)

# 2) set your test-account tokens in this shell session (never commit them)
export BBR_USERA_TOKEN="..."
export BBR_USERB_TOKEN="..."
export BBR_ADMIN_TOKEN="..."

# 3) verify, discover, test, validate, report
node src/cli.ts scope check https://target.example --workspace ~/my-research
node src/cli.ts discover openapi --file openapi.json --base https://target.example --workspace ~/my-research
node src/cli.ts inventory list --workspace ~/my-research
node src/cli.ts resources scan --account userA --endpoint https://target.example/api/notes --workspace ~/my-research
node src/cli.ts scenarios generate --workspace ~/my-research
node src/cli.ts test run --workspace ~/my-research
node src/cli.ts validate FD-xxxx --workspace ~/my-research
node src/cli.ts report FD-xxxx --format md --workspace ~/my-research
```

Windows PowerShell: use `$env:BBR_USERA_TOKEN="..."` instead of `export ...`, and replace `node src/cli.ts` with `bbr` after running `npm link` once in the repo.

## Which commands do I actually need?

For 90% of runs, people only need these:

| Want | Command |
| --- | --- |
| Try everything safely | `npm run demo` |
| Check scope | `bbr scope check <url>` |
| Find endpoints/features | `bbr discover ...` then `bbr inventory list` |
| Register my test objects | `bbr resources scan ...` |
| Generate test ideas | `bbr scenarios generate` |
| Run tests | `bbr test run` |
| Confirm a finding | `bbr validate <finding-id>` |
| Write report | `bbr report <finding-id> --format md` |

Full guides: [installation](installation-windows.md) · [workflows](workflows.md) · [tooling](tooling.md) · [troubleshooting](troubleshooting.md).
