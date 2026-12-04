# Blue synthetic lookup behavior

Use the output directory from the intended `CANDIDATE_VALIDATED` synthetic SQLi smoke run. Check its model, fixture, and report timestamp before passing it to the evaluator. The evaluator records the report timestamp and SHA-256 hashes of the report, candidate artifact, baseline source, and saved candidate source. It makes no model calls.

A reachable local Docker daemon and the official `python:3.13-slim` image in that daemon are required. Start Docker manually and pull the image with `docker pull python:3.13-slim` if it is missing. The evaluator does not start Docker or pull an image.

```sh
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_behavior /path/to/smoke-output
```

The baseline and candidate run separately against fresh fictional in-memory SQLite data. Checks cover an ordinary match, an ordinary unknown name, a legitimate name with an apostrophe, and an unknown name with an apostrophe. Each case gets a fresh database. Successful lookups must return the expected list of one-element tuples. The host compares worker observations to the expected results. The worker receives separate read-only mounts for the test driver and source text, no repository mount, and no Docker socket. It runs as a non-root user with networking disabled, a read-only root filesystem, and bounded resources and output. Each worker has a 20-second runtime limit and targeted container cleanup.

The JSON report is stored in a separate temporary directory. It records observations, checks, the local image ID when available, and elapsed time. The host requires one well-formed observation for every case and rejects missing, unexpected, duplicate, or malformed output.

| Outcome | Meaning |
| --- | --- |
| `LITERAL_LOOKUP_VERIFIED_ON_SYNTHETIC_CASE` | Both ordinary baseline controls passed, both quoted baseline inputs raised lookup errors, and all candidate cases matched the expected results. |
| `BEHAVIOR_FAILED` | Baseline controls passed and at least one valid candidate observation differed from the expected result. |
| `INCONCLUSIVE` | An artifact or worker failed, the baseline controls failed, or the expected baseline lookup failures were absent. |
| `BLOCKED_SANDBOX` | A required local Docker prerequisite was unavailable. |

The command exits successfully only for `LITERAL_LOOKUP_VERIFIED_ON_SYNTHETIC_CASE`. Results apply to these fictional literal-value cases. The report retains `security_checks: NOT_EVALUATED` because this case set measures lookup behavior and does not reproduce SQL injection.
