# Blue Agent smoke evaluation

The smoke evaluator can request one real Gemini candidate for a fictional SQL injection finding. It includes synthetic fixtures for command injection and path traversal, but live mode selects only the SQL injection case. All source and observations are fictional. No Red run or benchmark request produced them.

Run from the repository root with the project interpreter. The default makes zero provider requests.

```sh
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_smoke
```

For a live attempt, first set `GEMINI_API_KEY` through your local environment or secret manager. Set `GEMINI_MODEL` to a model identifier available to that credential and pass it explicitly with `--model`.

```sh
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_smoke --live --model "$GEMINI_MODEL"
```

The worker makes one Blue invocation with no application-level retries and has a 60-second overall timeout. Missing configuration reports `BLOCKED_CONFIG`. Provider failures report `PROVIDER_ERROR`. A worker exceeding the deadline reports `TIMEOUT`.

The command prints a JSON summary with the model identifier, elapsed time, check results, and a separate temporary output directory outside the checkout. The directory contains `report.json`, a candidate JSON file if Blue parsed one, and a unified diff if the guardrails produced one. A null check result means that check was not reached. Review these artifacts as untrusted data and keep them out of Git.

`CANDIDATE_VALIDATED` means the existing guardrails accepted the target's file scope, Python syntax, and nonempty bounded diff. `PATCH_VALIDATION_FAILED` covers a rejected candidate response or a failed guardrail. The evaluator never applies or runs the candidate and does not establish correctness, behavioral compatibility, or repair effectiveness.
