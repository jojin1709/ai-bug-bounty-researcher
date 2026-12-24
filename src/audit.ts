/**
 * Append-only audit log.
 *
 * Every request decision, approval and state change is recorded as one JSON
 * line. Details are redacted before they touch disk, so the log is safe to
 * share when debugging a research session.
 */

import { appendFileSync, existsSync, mkdirSync, readFileSync } from 'node:fs';
import { dirname } from 'node:path';
import { redactText } from './redact.ts';

export type AuditDecision = 'allowed' | 'denied' | 'approved' | 'denied-by-approval' | 'info';

export interface AuditEvent {
  ts: string;
  action: string;
  target?: string;
  method?: string;
  decision?: AuditDecision;
  accountId?: string;
  detail?: string;
}

export interface AuditLogOptions {
  alsoConsole?: boolean;
}

export class AuditLog {
  private readonly filePath: string | null;
  private readonly alsoConsole: boolean;

  constructor(filePath: string | null, options: AuditLogOptions = {}) {
    this.filePath = filePath;
    this.alsoConsole = options.alsoConsole ?? false;
  }

  record(event: Omit<AuditEvent, 'ts'> & { ts?: string }): AuditEvent {
    const full: AuditEvent = { ts: event.ts ?? new Date().toISOString(), ...event };
    if (full.target) {
      full.target = redactText(full.target);
    }
    if (full.detail) {
      full.detail = redactText(full.detail);
    }
    if (this.filePath) {
      mkdirSync(dirname(this.filePath), { recursive: true });
      appendFileSync(this.filePath, `${JSON.stringify(full)}\n`, 'utf8');
    }
    if (this.alsoConsole) {
      const parts = [full.ts, full.action];
      if (full.method) parts.push(full.method);
      if (full.target) parts.push(full.target);
      if (full.decision) parts.push(`[${full.decision}]`);
      if (full.detail) parts.push(full.detail);
      console.error(parts.join(' '));
    }
    return full;
  }

  tail(limit = 20): AuditEvent[] {
    if (!this.filePath || !existsSync(this.filePath)) {
      return [];
    }
    const lines = readFileSync(this.filePath, 'utf8')
      .split('\n')
      .filter((line) => line.trim().length > 0);
    return lines.slice(-limit).map((line) => JSON.parse(line) as AuditEvent);
  }
}
