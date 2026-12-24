# Validation workflow

Goal: separate confirmed vulnerabilities from hypotheses and false positives.

1. **Reproduce independently.** Re-run the linked scenario at least twice (`validate <finding-id> --repeats 2`). A single surprising response is not confirmation.
2. **Verify evidence integrity.** Validation recomputes the SHA-256 over stored redacted evidence. Failed integrity means the finding cannot be confirmed without fresh evidence.
3. **Check intended behavior.** Compare against the mapped workflow and role model. If the behavior is by design (for example admin visibility), mark it accordingly instead of reporting it.
4. **Assess demonstrated impact only.** Severity follows what was actually shown: data exposed, action performed, accounts affected, and preconditions. Class-based severity is provisional until this step.
5. **Record the outcome.** `confirmed` requires reproducibility + integrity + confidence threshold. Mixed results stay `validating`; clean non-reproduction becomes `false_positive` with observations preserved.
6. **Report last.** Generate Markdown/HTML/JSON only from findings whose status and evidence support the claims being made. Include validation observations in the report appendix/record.
