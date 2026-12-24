/**
 * Test-account management.
 *
 * Account profiles never contain secrets. Secrets are resolved at runtime
 * from environment variables (or a gitignored local secrets file), and error
 * messages only ever name the variable that is missing, never a value.
 */

import { existsSync, readFileSync, statSync } from 'node:fs';
import type { AccountProfile } from './models.ts';
import type { SafeHttpClient } from './http.ts';

export class MissingSecretError extends Error {
  readonly accountId: string;
  readonly variable: string;

  constructor(accountId: string, variable: string) {
    super(
      `Missing secret for account "${accountId}": set environment variable ${variable} ` +
        `(or add it to .bbr/secrets.json, which is gitignored)`,
    );
    this.name = 'MissingSecretError';
    this.accountId = accountId;
    this.variable = variable;
  }
}

export interface ResolvedAccount {
  profile: AccountProfile;
  /** Headers ready to attach to a request. Values are never logged. */
  authHeaders: Record<string, string>;
}

export class AccountManager {
  private readonly accounts: AccountProfile[];
  private readonly env: NodeJS.ProcessEnv;
  private readonly secrets: Record<string, string>;

  constructor(
    accounts: AccountProfile[],
    env: NodeJS.ProcessEnv = process.env,
    secretsFile?: string,
  ) {
    this.accounts = accounts;
    this.env = env;
    this.secrets = secretsFile && existsSync(secretsFile) ? loadSecretsFile(secretsFile) : {};
  }

  list(): AccountProfile[] {
    return this.accounts;
  }

  byId(id: string): AccountProfile | undefined {
    return this.accounts.find((account) => account.id === id);
  }

  role(id: string): string {
    const account = this.byId(id);
    if (!account) {
      throw new Error(`Unknown account: ${id}`);
    }
    return account.role;
  }

  private resolveValue(accountId: string, variable: string | undefined): string | undefined {
    if (!variable) return undefined;
    const fromEnv = this.env[variable];
    if (fromEnv !== undefined && fromEnv.length > 0) return fromEnv;
    const fromFile = this.secrets[variable];
    if (fromFile !== undefined && fromFile.length > 0) return fromFile;
    throw new MissingSecretError(accountId, variable);
  }

  /** Resolve an account's authentication headers. Never include them in logs. */
  resolve(id: string): ResolvedAccount {
    const profile = this.byId(id);
    if (!profile) {
      throw new Error(`Unknown account: ${id}`);
    }
    const headers: Record<string, string> = {};
    const { passwordEnv, tokenEnv, cookieEnv } = profile.secrets;
    const token = this.resolveValue(id, tokenEnv);
    if (token) {
      headers.authorization = token.toLowerCase().startsWith('bearer ') ? token : `Bearer ${token}`;
    }
    const cookie = this.resolveValue(id, cookieEnv);
    if (cookie) {
      headers.cookie = cookie;
    }
    // A password alone is not a header: it is used by performLogin().
    return { profile, authHeaders: headers };
  }

  /** Password for a login flow, if configured. */
  password(id: string): string | undefined {
    const profile = this.byId(id);
    if (!profile) {
      throw new Error(`Unknown account: ${id}`);
    }
    return this.resolveValue(id, profile.secrets.passwordEnv);
  }
}

/** Load a gitignored secrets file and refuse obviously unsafe permissions. */
export function loadSecretsFile(path: string): Record<string, string> {
  if (process.platform !== 'win32') {
    const mode = statSync(path).mode & 0o777;
    if ((mode & 0o077) !== 0) {
      throw new Error(
        `Refusing to read ${path}: permissions ${mode.toString(8)} are too open. Run: chmod 600 ${path}`,
      );
    }
  }
  const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`${path} must contain a JSON object of VARIABLE_NAME -> value`);
  }
  const out: Record<string, string> = {};
  for (const [key, value] of Object.entries(parsed as Record<string, unknown>)) {
    if (typeof value !== 'string') {
      throw new Error(`${path}: value for ${key} must be a string`);
    }
    out[key] = value;
  }
  return out;
}

export interface LoginOptions {
  loginUrl: string;
  usernameField?: string;
  passwordField?: string;
  extraFields?: Record<string, string>;
}

/**
 * Perform a form-based login and let the client's cookie jar capture the
 * session. The password travels in the request body only and is never logged.
 */
export async function performLogin(
  client: SafeHttpClient,
  manager: AccountManager,
  accountId: string,
  options: LoginOptions,
): Promise<{ status: number; finalUrl: string }> {
  const account = manager.byId(accountId);
  if (!account) throw new Error(`Unknown account: ${accountId}`);
  const password = manager.password(accountId);
  if (password === undefined) {
    throw new Error(`Account ${accountId} has no password configured for login`);
  }
  const usernameField = options.usernameField ?? 'username';
  const passwordField = options.passwordField ?? 'password';
  const form = new URLSearchParams({
    [usernameField]: account.username ?? '',
    [passwordField]: password,
    ...(options.extraFields ?? {}),
  });
  const response = await client.request({
    method: 'POST',
    url: options.loginUrl,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: form.toString(),
    accountId,
    reason: `Login for authorized test account ${account.label}`,
  });
  return { status: response.status, finalUrl: response.finalUrl };
}
