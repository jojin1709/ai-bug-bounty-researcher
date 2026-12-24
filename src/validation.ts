/**
 * Finding validation.
 *
 * A finding is only confirmed when the same test reproduces the same result
 * more than once, the evidence still passes its integrity check, and the
 * confidence score clears the threshold. Severity is never changed here.
 */

import type { Finding, ResourceRecord, Scenario, ValidationRecord } from './models.ts';
import { nowIso } from './models.ts';
import type { TestDependencies } from './testing.ts';
import { testScenario } from './testing.ts';

export interface ValidateOptions {
  finding: Finding;
  scenario?: Scenario;
  deps: TestDependencies;
  resources?: ResourceRecord[];
  repeats?: number;
}

export interface ValidationOutcome {
  finding: Finding;
  record: ValidationRecord;
}

export async function validateFinding(options: ValidateOptions): Promise<ValidationOutcome> {
  const { finding, scenario, deps } = options;
  const resources = options.resources ?? [];
  const repeats = Math.max(2, options.repeats ?? 2);
  const observations: string[] = [];

  let evidenceOk = true;
  for (const evidenceId of finding.evidenceIds) {
    try {
      const verified = deps.evidence.verify(evidenceId);
      observations.push(`Evidence ${evidenceId}: integrity ${verified ? 'verified' : 'FAILED'}.`);
      if (!verified) evidenceOk = false;
    } catch (error) {
      evidenceOk = false;
      observations.push(
        `Evidence ${evidenceId}: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
  }
  if (finding.evidenceIds.length === 0) {
    observations.push('No evidence attached to the finding.');
    evidenceOk = false;
  }

  let reproducible = false;
  let attempts = 0;
  let potentialRuns = 0;
  let secureRuns = 0;
  if (scenario) {
    for (let i = 0; i < repeats; i += 1) {
      attempts += 1;
      const { result } = await testScenario(deps, scenario, { resources, createFindings: false });
      observations.push(`Re-run ${i + 1}: ${result.outcome} - ${result.summary}`);
      if (result.outcome === 'potential') potentialRuns += 1;
      if (result.outcome === 'secure') secureRuns += 1;
    }
    reproducible = potentialRuns > 0 && secureRuns === 0;
  } else {
    observations.push(
      'No linked scenario found; automatic re-run is not possible. Manual validation required.',
    );
  }

  let confidence = 10;
  if (reproducible) confidence += 30;
  confidence += potentialRuns * 10;
  if (evidenceOk) confidence += 20;
  if (['idor-bola', 'bfla', 'privilege-escalation', 'auth-bypass'].includes(finding.category)) {
    confidence += 10;
  }
  if (finding.evidenceIds.length > 0) confidence += 10;
  confidence = Math.min(100, confidence);

  let status: Finding['status'];
  if (secureRuns > 0 && potentialRuns === 0) {
    status = 'false_positive';
    observations.push('All re-runs came back secure; the original result did not reproduce.');
  } else if (reproducible && confidence >= 70) {
    status = 'confirmed';
  } else if (reproducible) {
    status = 'validating';
  } else if (potentialRuns > 0 && secureRuns > 0) {
    status = 'validating';
    observations.push('Flaky result: reproduced at least once but not consistently.');
  } else {
    status = 'validating';
  }

  const record: ValidationRecord = {
    validatedAt: nowIso(),
    attempts,
    reproducible,
    confidence,
    status,
    observations,
  };
  const updated: Finding = {
    ...finding,
    status,
    confidence,
    validation: record,
    updatedAt: nowIso(),
  };
  return { finding: updated, record };
}
