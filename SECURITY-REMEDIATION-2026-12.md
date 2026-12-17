# Security remediation: unreceipted worker refusals (F7)

This remediation addresses F7 from the 2026-12-16 Actenon red-team assessment.
The vulnerable source was verified at
`a9732afde98cc1813df7c30fb99d11f01794fab8` (Airlock 0.1.0.dev0). The
remediation branch is based on current `main` tip
`eedf4928c46953dec1d1ac404ad6526ffb3b205e`.

## Finding and fix

Worker-local HTTP refusals could be caught by the agent, allowing the run to
exit successfully without a signed denial receipt. Both local checks now use
the common refusal path, which reports the denial to the audit service, writes
the signed `DENY` receipt, increments the denial counter, and causes the run
to exit with status 3.

Six focused cases cover caught and uncaught TLS/proxy overrides and streaming
request bodies. All six failed against the pinned vulnerable source because
the expected refusal action and receipt were missing; all six pass with the
remediation.

## Validation

- Pinned baseline suite: 458 passed, 2 skipped.
- Remediated suite: 488 passed, 2 skipped.
- Targeted Ruff checks passed.

The two skipped tests require their separate Docker acceptance CI jobs.
