/**
 * External security tool capability detection.
 *
 * The project never requires these tools: each integration reports whether it
 * is available and how to install it. Detection is honest about name
 * collisions (the Python "httpx" HTTP client is not ProjectDiscovery httpx).
 */

import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { detectBrowser } from './browser.ts';

const execFileAsync = promisify(execFile);

export interface ToolStatus {
  name: string;
  purpose: string;
  available: boolean;
  version?: string;
  path?: string;
  detail?: string;
  installHint: string;
}

interface ToolSpec {
  name: string;
  commands: string[];
  versionArgs: string[];
  purpose: string;
  installHint: string;
  /** Optional check run against the version output. */
  validateOutput?: (output: string) => { ok: boolean; detail?: string };
}

const TOOL_SPECS: ToolSpec[] = [
  {
    name: 'nuclei',
    commands: ['nuclei'],
    versionArgs: ['-version'],
    purpose: 'Template-based vulnerability scanning of authorized targets',
    installHint: 'go install -v github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest',
  },
  {
    name: 'katana',
    commands: ['katana'],
    versionArgs: ['-version'],
    purpose: 'Crawling and endpoint discovery',
    installHint: 'go install github.com/projectdiscovery/katana/cmd/katana@latest',
  },
  {
    name: 'httpx',
    commands: ['httpx'],
    versionArgs: ['-version'],
    purpose: 'HTTP probing and technology detection (ProjectDiscovery)',
    installHint: 'go install -v github.com/projectdiscovery/httpx/cmd/httpx@latest',
    validateOutput: (output) => {
      if (/projectdiscovery/i.test(output)) return { ok: true };
      return {
        ok: false,
        detail:
          'found a different "httpx" binary (possibly the Python HTTP client), not ProjectDiscovery httpx',
      };
    },
  },
  {
    name: 'semgrep',
    commands: ['semgrep'],
    versionArgs: ['--version'],
    purpose: 'Static analysis of source code when available',
    installHint: 'See https://semgrep.dev/docs/getting-started/ (pipx install semgrep)',
  },
  {
    name: 'zap',
    commands: ['zap', 'zap.sh', 'zaproxy'],
    versionArgs: ['-version'],
    purpose: 'OWASP ZAP baseline scanning and passive alerts',
    installHint: 'Install OWASP ZAP and add zap.sh / zap.bat to PATH',
  },
  {
    name: 'mitmdump',
    commands: ['mitmdump'],
    versionArgs: ['--version'],
    purpose: 'Proxy traffic capture, exported as HAR for import',
    installHint: 'pipx install mitmproxy',
  },
  {
    name: 'burpsuite',
    commands: ['burpsuite', 'burp'],
    versionArgs: ['--version'],
    purpose: 'Manual testing and traffic capture (HAR export feeds bbr)',
    installHint: 'Install Burp Suite from https://portswigger.net/burp and export traffic as HAR',
  },
];

async function locate(command: string): Promise<string | undefined> {
  const finder = process.platform === 'win32' ? 'where.exe' : 'which';
  try {
    const { stdout } = await execFileAsync(finder, [command], { timeout: 5000, windowsHide: true });
    const first = stdout
      .split(/\r?\n/)
      .map((line) => line.trim())
      .find((line) => line.length > 0);
    return first;
  } catch {
    return undefined;
  }
}

async function getVersion(command: string, args: string[]): Promise<string | undefined> {
  try {
    const { stdout, stderr } = await execFileAsync(command, args, {
      timeout: 10_000,
      windowsHide: true,
    });
    const output = `${stdout}\n${stderr}`.trim();
    const line = output.split(/\r?\n/).find((entry) => entry.trim().length > 0);
    return line?.trim().slice(0, 120);
  } catch {
    return undefined;
  }
}

export async function detectTool(spec: ToolSpec): Promise<ToolStatus> {
  for (const command of spec.commands) {
    const path = await locate(command);
    if (!path) continue;
    const version = await getVersion(command, spec.versionArgs);
    if (spec.validateOutput) {
      const check = spec.validateOutput(version ?? '');
      if (!check.ok) {
        return {
          name: spec.name,
          purpose: spec.purpose,
          available: false,
          path,
          ...(version ? { version } : {}),
          ...(check.detail ? { detail: check.detail } : {}),
          installHint: spec.installHint,
        };
      }
    }
    return {
      name: spec.name,
      purpose: spec.purpose,
      available: true,
      path,
      ...(version ? { version } : {}),
      installHint: spec.installHint,
    };
  }
  return {
    name: spec.name,
    purpose: spec.purpose,
    available: false,
    installHint: spec.installHint,
  };
}

export async function detectTools(): Promise<ToolStatus[]> {
  const statuses = await Promise.all(TOOL_SPECS.map((spec) => detectTool(spec)));
  const browser = await detectBrowser();
  statuses.push({
    name: 'playwright',
    purpose: 'Browser-based application exploration',
    available: browser.available,
    detail: browser.available ? undefined : browser.reason,
    installHint:
      browser.hint ?? 'npm install --no-save playwright && npx playwright install chromium',
  });
  return statuses;
}

export function formatToolTable(statuses: ToolStatus[]): string {
  const lines: string[] = [];
  const width = Math.max(...statuses.map((status) => status.name.length), 8);
  lines.push(`${'TOOL'.padEnd(width)}  STATUS   DETAIL`);
  for (const status of statuses) {
    const state = status.available ? 'ready' : 'missing';
    const detail = status.available
      ? (status.version ?? status.path ?? '')
      : (status.detail ?? status.installHint);
    lines.push(`${status.name.padEnd(width)}  ${state.padEnd(7)}  ${detail}`);
  }
  return lines.join('\n');
}
