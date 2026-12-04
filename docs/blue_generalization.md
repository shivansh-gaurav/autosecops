# Blue generalization evaluation

This evaluation covers four original fictional repair tasks and three
input-rejection contracts. Security verification remains `NOT_EVALUATED`.

| Case | Expected behavior fixed before model invocation |
| --- | --- |
| Seed catalog | Exact SQLite lookup for Unicode, a legitimate quoted name, and an empty value. Quantities are sorted and an unknown cultivar returns no rows. |
| Parcel count | Only integers from 1 through 12 are accepted, including both endpoints. Booleans and out-of-range values are rejected. |
| Card reader | Read UTF-8 files in the allowed temporary root, including subdirectories. Reject absolute names and return no value for missing files. |
| Distance units | Render kilometre labels consistently in two modules and retain decimal formatting. |

The offline contract tests run the real Red finding assembly and Blue proposal
interfaces with test-local responses. The Red check-execution boundary returns
synthetic observations. Rejection tests cover missing evidence, contradictory
evidence, and an out-of-scope target. Deterministic candidate strings are
structural fixtures and are never executed.

## Run

```sh
PYTHONDONTWRITEBYTECODE=1 python -m pytest -p no:cacheprovider -q tests/test_blue_generalization.py
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_generalization --baseline-only
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_generalization --live --model YOUR_MODEL_ID
```

The default invocation makes no provider calls. Baseline mode uses only the
trusted fixture sources. Live mode requires `GEMINI_API_KEY`, an explicit
model identifier, a reachable local Docker daemon, and the local
`python:3.13-slim` image. The evaluator reports `BLOCKED_CONFIG` or
`BLOCKED_SANDBOX` when prerequisites are missing. It uses the existing
Gemini provider interface with a 45-second process deadline and at most one
provider-interface invocation per case. Provider counts exclude SDK internals
and count entry into the provider call, including timeouts. The suite has a
hard cap of six cases and currently requests four proposals. Unsupported
findings are tested offline and require zero provider calls.

Expected results are kept on the host. Prompts receive the preserved source
and synthetic finding summary through Blue's existing interface, without probe
definitions or expected outputs. The host checks candidate parsing, syntax,
scope, and diff separately from behavior. Model responses rejected by Blue,
including responses with invalid target paths, count as response failures.
The behavior report compares baseline and candidate against the same probes,
reports pass rates and regression controls, and records proposal and worker
latency. Only a structurally accepted candidate that passes every required
probe can earn `PASS`. Blocked and skipped cases remain visible.

The evaluator uses the shared restricted Docker runner. Each baseline and
candidate run has its own container with networking disabled, a non-root
user, bounded resources and output, read-only mounts containing only worker
inputs, and a small disposable tmpfs for fictional files. No Docker socket,
host secrets, or repository mounts are passed. There is no host execution
fallback. Candidate sources are transient and excluded from the output report.
The regression cases are narrow and worker observations share a process with
candidate code. Results provide evidence of observed fixture behavior, with
security effectiveness, adversarial worker integrity, and broader model
generalization outside the measured scope.
