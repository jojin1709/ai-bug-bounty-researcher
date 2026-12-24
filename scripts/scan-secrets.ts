#!/usr/bin/env node
/**
 * Secret scanner for the repository.
 *
 * This is a lightweight pre-commit/CI guard, not a full secret scanner. It
 * looks for high-confidence credential patterns in text files and reports only
 * file, line and pattern name - never the matched value. Obvious fixtures in
 * tests and the local mock program are ignored by path.
 */

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative, resolve, sep } from 'node:path';

const SKIP_DIRS = new Set(['.git', 'node_modules', '.bbr', 'dist', 'coverage', 'reports']);
const SKIP_PREFIXES = ['test/', 'examples/mock-program/'];
const TEXT_EXTENSIONS = new Set([
  '.cjs',
  '.css',
  '.html',
  '.js',
  '.json',
  '.jsonc',
  '.md',
  '.mjs',
  '.sql',
  '.toml',
  '.ts',
  '.txt',
  '.yaml',
  '.yml',
]);

interface SecretPattern {
  name: string;
  re: RegExp;
}

const PATTERNS: SecretPattern[] = [
  { name: 'private-key', re: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
  { name: 'aws-access-key', re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { name: 'bearer-token', re: /\bBearer\s+[A-Za-z0-9._~+/=-]{24,}/i },
  { name: 'jwt', re: /\beyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b/ },
  {
    name: 'credential-assignment',
    re: /\b(?:password|passwd|pwd|client[_-]?secret|api[_-]?key|access[_-]?token|refresh[_-]?token)\b\s*[:=]\s*['"][^'"]{12,}['"]/i,
  },
];

const PLACEHOLDER_HINT = /(example|placeholder|redacted|your[_-]|<[^>]+>|\$\{|env:)/i;

function shouldSkip(pathFromRoot: string): boolean {
  const normalized = pathFromRoot.split(sep).join('/');
  const isSkippedDir = normalized.split('/').some((segment) => SKIP_DIRS.has(segment));
  if (isSkippedDir) return true;
  if (SKIP_PREFIXES.some((prefix) => normalized.startsWith(prefix))) return true;
  const dot = normalized.lastIndexOf('.');
  if (dot < 0) return false;
  return !TEXT_EXTENSIONS.has(normalized.slice(dot).toLowerCase());
}

function walk(dir: string, root: string, out: string[]): void {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const rel = relative(root, full);
    const normalized = rel.split(sep).join('/');
    if (SKIP_DIRS.has(entry)) continue;
    if (shouldSkip(normalized)) continue;
    const info = statSync(full);
    if (info.isDirectory()) {
      walk(full, root, out);
    } else if (info.isFile() && info.size <= 2_000_000) {
      out.push(full);
    }
  }
}

function main(): number {
  const root = resolve(process.argv[2] ?? process.cwd());
  const files: string[] = [];
  walk(root, root, files);
  const findings: Array<{ file: string; line: number; pattern: string }> = [];

  for (const file of files) {
    const rel = relative(root, file);
    const lines = readFileSync(file, 'utf8').split(/\r?\n/);
    lines.forEach((line, index) => {
      if (PLACEHOLDER_HINT.test(line) && !/PRIVATE KEY|AKIA|ASIA/.test(line)) return;
      for (const pattern of PATTERNS) {
        if (pattern.re.test(line)) {
          findings.push({ file: rel, line: index + 1, pattern: pattern.name });
          break;
        }
      }
    });
  }

  if (findings.length > 0) {
    console.error('Potential secrets found:');
    for (const finding of findings) {
      console.error(`  ${finding.file}:${finding.line}  ${finding.pattern}`);
    }
    console.error(
      '\nRemove the values, move real credentials to environment variables, and re-run.',
    );
    return 1;
  }

  console.log(`Secret scan clean (${files.length} text files checked).`);
  return 0;
}

process.exitCode = main();
