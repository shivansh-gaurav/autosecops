# Standalone verification result validation

The orchestrator validates the returned batch against the original requested
checks before interpreting any reproduced flags. Invalid batches set
`verification.reattack_blocked` to false and record validation reasons in
`verification.reattack_details`. A valid batch still requires every check to be
reported as blocked and functional verification to pass before the existing
workflow can report success. This integration leaves retry policy and handling
of exceptions outside the returned result batch as they were.

Call `validate_verification_results(expected_checks, observed_records)` with
lists or tuples of `PoCCheck` and `EvidenceRecord` objects or their complete
serialized dictionaries. The function validates fields against the shared
schemas without coercing types or filling missing fields. It returns an
immutable `VerificationResultValidation` with a boolean `valid` and a tuple
of reasons. Reasons identify invalid records by position without returning
their payloads, headers, or diagnostics.

A batch requires a non-empty set of distinct expected identities and exactly
one observation per identity. Identity includes CWE, method, endpoint,
parameters, headers, JSON body, and indicator description. Object key order
and observation order are irrelevant. All other identity values are compared
as supplied. The rationale is descriptive metadata.

The validator rejects missing observations, out-of-range statuses,
informational responses, request timeout (408), rate limiting (429), and
server errors (5xx). The existing evidence schema has no dedicated operational
error field. A producer must represent an execution failure as missing
evidence or an unsuccessful status covered by this policy. Free-text notes
are not a reliable source of execution status.

A valid batch is structurally complete under this policy. Both `reproduced`
values are accepted as observations. The validator does not decide whether
a repair worked and performs no I/O or execution.
