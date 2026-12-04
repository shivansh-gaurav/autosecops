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
fallback. Candidate sources are excluded from stdout and are transient when
evidence retention is disabled.
The regression cases are narrow and worker observations share a process with
candidate code. Results provide evidence of observed fixture behavior, with
security effectiveness, adversarial worker integrity, and broader model
generalization outside the measured scope.

## Retain local evidence for a development rerun

The original four-call run reported seed-catalog 2/4 (FAIL), parcel-count
4/5 (FAIL), card-reader 4/4 (PASS), and distance-units 3/3 (PASS). Those
candidates were not retained. The parcel-count requirement may have been
ambiguous about booleans. Which assertion failed, and whether that ambiguity
contributed, remain unconfirmed.

With `GEMINI_API_KEY` already exported securely and an explicit model ID
selected, run the following from the evaluation checkout. This is a bounded
**development rerun on the same cases**, separate from the original run and
from any independent generalization evaluation.

```sh
evidence_dir="$(mktemp -d /tmp/autosecops-development-evidence.XXXXXXXX)"
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_generalization \
  --live --model YOUR_MODEL_ID --output-dir "$evidence_dir"
```

The output directory must already exist outside all Git checkouts. Each
invocation creates a unique mode-0700 run directory containing mode-0600 JSON
files. `run.json` records the run ID, UTC timestamp, commit, model, mode, and
case IDs. Each attempted provider call saves the exact model-visible system
and user prompt in a separate prompt file. Case files save parsed candidate
source, a unified diff for inspection, expected and observed check values,
per-check outcomes, source hashes, actual provider counts, and timing.
Worker timeouts and worker failures have distinct case reasons. Complete
batches distinguish wrong values from exceptions during probe invocation or
result serialization. A worker failure can leave only expected values
available. `report.json` contains the summary and `sha256.json` hashes the
saved files. Source and artifact hashes describe retained text after
credential redaction.

The exporter captures prompts and fixture evidence rather than HTTP
requests, authentication headers, environment dumps, raw provider responses,
or diagnostic streams. It redacts the configured Gemini credential if it
appears in captured strings. Treat candidate source, diffs, and observations
as untrusted text. Keep them outside Git and do not execute artifacts during
inspection. Retention adds diagnostics while preserving scoring, call limits,
timeouts, and the original case expectations. It does not establish repair
quality or security effectiveness.

The retained development run isolated the parcel-count failure to the boolean
probe. The candidate corrected both numeric bounds and retained Python's
`isinstance(count, int)` check, so it returned `True` where the probe expected
`None`. The model-visible integer requirement did not explicitly exclude
booleans. The parcel-count summary now explicitly excludes Python booleans
and requires `None` for them. The probe and its expected result are unchanged.
This clarification affects future development reruns only.

That run's seed-catalog outcome, `PROVIDER_OR_WORKER_ERROR`, does not identify
the failing boundary. Future reports use `PROVIDER_ERROR` for exceptions
inside provider setup or invocation, `INVALID_RESPONSE` for Blue's normal
parser rejection, and `WORKER_ERROR` for other worker failures. Invocation
counts and deadlines are unchanged, and diagnostic messages remain excluded.

## Diagnose seed-catalog only

Provider failures now record a sanitized exception class, an HTTP or recognized
API status code when available, the failure stage, and elapsed seconds.
The stages distinguish provider setup, invocation, and the outer worker
deadline. Messages, authentication headers, response bodies, environment
variables, and credentials are excluded. Status codes can narrow a failure
category, but a missing code or a generic class may leave the cause unknown.

With the credential already exported securely and a model ID selected,
run one bounded development rerun from the evaluation checkout:

```sh
evidence_dir="$(mktemp -d /tmp/autosecops-development-evidence.XXXXXXXX)"
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_generalization \
  --live --case seed-catalog --model YOUR_MODEL_ID --output-dir "$evidence_dir"
```

Only seed-catalog runs when selected. Omitting `--case` preserves suite
selection. A selected case keeps the existing one-call limit and 45-second
provider worker deadline.
