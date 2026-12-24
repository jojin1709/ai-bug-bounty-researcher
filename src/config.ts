/**
 * Program configuration loading and strict validation.
 *
 * Configuration is a single JSON document (bbr.json) inside a research
 * workspace. Secrets never live in it: accounts reference environment
 * variable names, and the validator rejects anything that looks like a
 * literal credential.
 */

import { existsSync, readFileSync } from 'node:fs';
import type { AccountProfile, HttpMethod } from './models.ts';
import { HTTP_METHODS } from './models.ts';
import type { ScopeConfig } from './scope.ts';

export type OperatingMode = 'discovery' | 'security-testing' | 'validation' | 'semi-autonomous';

export interface ProgramConfig {
  version: 1;
  program: {
    name: string;
    platform?: string;
    policyUrl?: string;
    contact?: string;
  };
  scope: ScopeConfig;
  accounts: AccountProfile[];
  mode: OperatingMode;
  requireApprovalForMethods: string[];
  userAgent?: string;
  request?: {
    timeoutMs?: number;
    maxResponseBytes?: number;
    /** Extra headers sent on every engine request (e.g. a program-required username header). */
    headers?: Record<string, string>;
  };
}

export class ConfigError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ConfigError';
  }
}

const ENV_NAME = /^[A-Z][A-Z0-9_]*$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function expectString(value: unknown, path: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new ConfigError(`${path} must be a non-empty string`);
  }
  return value;
}

function expectStringArray(value: unknown, path: string): string[] {
  if (!Array.isArray(value) || value.some((item) => typeof item !== 'string')) {
    throw new ConfigError(`${path} must be an array of strings`);
  }
  return value as string[];
}

function validateAccount(value: unknown, index: number, seenIds: Set<string>): AccountProfile {
  if (!isRecord(value)) {
    throw new ConfigError(`accounts[${index}] must be an object`);
  }
  const id = expectString(value.id, `accounts[${index}].id`);
  if (!/^[a-z0-9][a-z0-9_-]*$/i.test(id)) {
    throw new ConfigError(`accounts[${index}].id must be alphanumeric with dashes/underscores`);
  }
  if (seenIds.has(id)) {
    throw new ConfigError(`duplicate account id: ${id}`);
  }
  seenIds.add(id);
  const label = expectString(value.label, `accounts[${index}].label`);
  const role = expectString(value.role, `accounts[${index}].role`);
  const secretsRaw = value.secrets;
  if (!isRecord(secretsRaw)) {
    throw new ConfigError(
      `accounts[${index}].secrets must be an object of environment variable names`,
    );
  }
  const secrets: AccountProfile['secrets'] = {};
  for (const key of ['passwordEnv', 'tokenEnv', 'cookieEnv'] as const) {
    const raw = secretsRaw[key];
    if (raw === undefined) continue;
    const name = expectString(raw, `accounts[${index}].secrets.${key}`);
    if (!ENV_NAME.test(name)) {
      throw new ConfigError(
        `accounts[${index}].secrets.${key} must be an environment variable NAME (e.g. BBR_USERA_PASSWORD), never a secret value`,
      );
    }
    secrets[key] = name;
  }
  if (Object.keys(secrets).length === 0) {
    throw new ConfigError(
      `accounts[${index}].secrets must reference at least one environment variable`,
    );
  }
  const account: AccountProfile = { id, label, role, secrets };
  if (typeof value.username === 'string') account.username = value.username;
  if (typeof value.notes === 'string') account.notes = value.notes;
  return account;
}

export function validateConfig(value: unknown): ProgramConfig {
  if (!isRecord(value)) {
    throw new ConfigError('configuration must be a JSON object');
  }
  if (value.version !== undefined && value.version !== 1) {
    throw new ConfigError('unsupported configuration version');
  }
  const programRaw = value.program;
  if (!isRecord(programRaw)) {
    throw new ConfigError('program must be an object');
  }
  const program: ProgramConfig['program'] = {
    name: expectString(programRaw.name, 'program.name'),
  };
  for (const key of ['platform', 'policyUrl', 'contact'] as const) {
    if (programRaw[key] !== undefined)
      program[key] = expectString(programRaw[key], `program.${key}`);
  }

  const scopeRaw = value.scope;
  if (!isRecord(scopeRaw)) {
    throw new ConfigError('scope must be an object');
  }
  const include = expectStringArray(scopeRaw.include, 'scope.include');
  if (include.length === 0) {
    throw new ConfigError('scope.include must contain at least one authorized asset');
  }
  const scope: ScopeConfig = { include };
  if (scopeRaw.exclude !== undefined)
    scope.exclude = expectStringArray(scopeRaw.exclude, 'scope.exclude');
  if (scopeRaw.allowedMethods !== undefined) {
    const methods = expectStringArray(scopeRaw.allowedMethods, 'scope.allowedMethods').map((m) =>
      m.toUpperCase(),
    );
    for (const method of methods) {
      if (!HTTP_METHODS.includes(method as HttpMethod)) {
        throw new ConfigError(`scope.allowedMethods contains unsupported method: ${method}`);
      }
    }
    scope.allowedMethods = methods as HttpMethod[];
  }
  if (scopeRaw.maxRedirects !== undefined) {
    if (typeof scopeRaw.maxRedirects !== 'number' || scopeRaw.maxRedirects < 0) {
      throw new ConfigError('scope.maxRedirects must be a non-negative number');
    }
    scope.maxRedirects = scopeRaw.maxRedirects;
  }
  if (scopeRaw.alwaysDenyHosts !== undefined) {
    scope.alwaysDenyHosts = expectStringArray(scopeRaw.alwaysDenyHosts, 'scope.alwaysDenyHosts');
  }
  if (scopeRaw.rateLimit !== undefined) {
    if (!isRecord(scopeRaw.rateLimit)) {
      throw new ConfigError('scope.rateLimit must be an object');
    }
    const rl = scopeRaw.rateLimit;
    const rps = rl.requestsPerSecond;
    if (typeof rps !== 'number' || rps <= 0) {
      throw new ConfigError('scope.rateLimit.requestsPerSecond must be a positive number');
    }
    scope.rateLimit = { requestsPerSecond: rps };
    if (rl.maxConcurrent !== undefined) {
      if (typeof rl.maxConcurrent !== 'number' || rl.maxConcurrent < 1) {
        throw new ConfigError('scope.rateLimit.maxConcurrent must be >= 1');
      }
      scope.rateLimit.maxConcurrent = rl.maxConcurrent;
    }
    if (rl.minDelayMs !== undefined) {
      if (typeof rl.minDelayMs !== 'number' || rl.minDelayMs < 0) {
        throw new ConfigError('scope.rateLimit.minDelayMs must be >= 0');
      }
      scope.rateLimit.minDelayMs = rl.minDelayMs;
    }
  }

  const accountsRaw = value.accounts ?? [];
  if (!Array.isArray(accountsRaw)) {
    throw new ConfigError('accounts must be an array');
  }
  const seenIds = new Set<string>();
  const accounts = accountsRaw.map((account, index) => validateAccount(account, index, seenIds));

  const modeRaw = value.mode ?? 'semi-autonomous';
  const modes: OperatingMode[] = ['discovery', 'security-testing', 'validation', 'semi-autonomous'];
  if (typeof modeRaw !== 'string' || !modes.includes(modeRaw as OperatingMode)) {
    throw new ConfigError(`mode must be one of: ${modes.join(', ')}`);
  }

  const config: ProgramConfig = {
    version: 1,
    program,
    scope,
    accounts,
    mode: modeRaw as OperatingMode,
    requireApprovalForMethods: ['DELETE', 'PUT', 'PATCH'],
  };
  if (value.requireApprovalForMethods !== undefined) {
    config.requireApprovalForMethods = expectStringArray(
      value.requireApprovalForMethods,
      'requireApprovalForMethods',
    ).map((m) => m.toUpperCase());
  }
  if (value.userAgent !== undefined) config.userAgent = expectString(value.userAgent, 'userAgent');
  if (value.request !== undefined) {
    if (!isRecord(value.request)) {
      throw new ConfigError('request must be an object');
    }
    config.request = {};
    if (value.request.timeoutMs !== undefined) {
      if (typeof value.request.timeoutMs !== 'number' || value.request.timeoutMs <= 0) {
        throw new ConfigError('request.timeoutMs must be positive');
      }
      config.request.timeoutMs = value.request.timeoutMs;
    }
    if (value.request.maxResponseBytes !== undefined) {
      if (
        typeof value.request.maxResponseBytes !== 'number' ||
        value.request.maxResponseBytes <= 0
      ) {
        throw new ConfigError('request.maxResponseBytes must be positive');
      }
      config.request.maxResponseBytes = value.request.maxResponseBytes;
    }
    if (value.request.headers !== undefined) {
      if (!isRecord(value.request.headers)) {
        throw new ConfigError('request.headers must be an object of header name to value');
      }
      const headers: Record<string, string> = {};
      for (const [rawName, rawValue] of Object.entries(value.request.headers)) {
        const name = rawName.trim();
        if (!/^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/.test(name)) {
          throw new ConfigError(`request.headers contains an invalid header name: ${rawName}`);
        }
        if (typeof rawValue !== 'string' || /[\r\n]/.test(rawValue)) {
          throw new ConfigError(`request.headers.${name} must be a single-line string`);
        }
        headers[name] = rawValue;
      }
      config.request.headers = headers;
    }
  }
  return config;
}

export function loadConfig(path: string): ProgramConfig {
  if (!existsSync(path)) {
    throw new ConfigError(`configuration not found: ${path}`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(readFileSync(path, 'utf8'));
  } catch (error) {
    throw new ConfigError(`configuration is not valid JSON: ${(error as Error).message}`);
  }
  return validateConfig(parsed);
}

export function defaultConfig(programName: string): ProgramConfig {
  return {
    version: 1,
    program: { name: programName },
    scope: {
      include: ['https://example.com'],
      exclude: [],
      rateLimit: { requestsPerSecond: 2, maxConcurrent: 1 },
      maxRedirects: 3,
    },
    accounts: [],
    mode: 'semi-autonomous',
    requireApprovalForMethods: ['DELETE', 'PUT', 'PATCH'],
  };
}
