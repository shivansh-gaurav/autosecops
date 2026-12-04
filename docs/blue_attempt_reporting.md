# Blue attempt reports

`ScopePolicy.max_retries` counts total patch attempts, including the initial
attempt. An attempt can request at most one proposal. Candidate validation
failures and unsuccessful verification retain the existing retry rules and
budget. The report clears the candidate, patch set, and verification fields
when a new attempt starts.

| Condition | Saved outcome |
| --- | --- |
| Known provider or transport error | `ABORTED` and `INCONCLUSIVE` |
| Invalid input or malformed proposal | `ABORTED` and `FAIL` |
| Candidate functional or replay verification times out | `ABORTED` and `INCONCLUSIVE` |
| Attempt budget exhausted without success | `DECIDE` and `FAIL` |

The audit log records a short reason for early termination. Provider responses,
provider exception messages, and timeout output are excluded from these
diagnostics. A timeout can leave the current syntax- and scope-validated
candidate in the report, with no completed verification record.

Injected providers can signal an operational failure with `BlueProviderError`.
The orchestrator also recognizes the existing Gemini SDK, HTTP, and I/O
exception types at the proposal boundary. Unexpected errors and failures to
save the report propagate to the caller.

The verification-result validator continues to check returned replay evidence
before the orchestrator interprets outcomes. This change covers the Blue
attempt path. Baseline health check and Red investigation exceptions retain
their existing handling.
