# Blue synthetic lookup behavior

Use the output directory from the intended `CANDIDATE_VALIDATED` synthetic SQLi smoke run. Check its model, fixture, and report timestamp before passing it to the evaluator. The evaluator records the report timestamp and hashes the baseline and saved candidate source. It makes no model calls.

A reachable local Docker daemon and the official `python:3.13-slim` image in that daemon are required. Start Docker manually and pull the image with `docker pull python:3.13-slim` if it is missing. The evaluator does not start Docker or pull an image.

```sh
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_behavior /path/to/smoke-output
```

The baseline and candidate run separately against fresh fictional in-memory SQLite data. Checks cover an ordinary match, an unknown name, a legitimate name with an apostrophe, and the expected list of one-element tuples. The host compares worker observations to the expected results. The worker receives separate read-only mounts for the test driver and source text, no repository mount, and no Docker socket. It runs as a non-root user with networking disabled, a read-only root filesystem, and bounded resources and output. Each worker has a 20-second runtime limit and targeted container cleanup.

The output JSON report is stored in a separate temporary directory. It records observations, check outcomes, the local image ID if available, and elapsed time. `BLOCKED_SANDBOX` means a required Docker prerequisite was unavailable. `BEHAVIOR_FAILED` means baseline controls and candidate checks ran and a candidate check failed. Other results are `INCONCLUSIVE` for security, including when all functional checks pass. SQL injection reproduction and security effectiveness are outside this evaluator. Worker observations are limited to these exact synthetic inputs and do not establish broader behavior.
