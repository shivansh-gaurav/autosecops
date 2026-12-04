# AutoSecOps

Evidence-driven autonomous vulnerability validation, patching, and verification for FastAPI applications.

## Architecture

```mermaid
flowchart LR
    U[Human Trigger] --> S[START: Baseline pytest]
    S --> R[Red Agent: AST + Adaptive PoCs]
    R -->|Not Reproduced| I[DECIDE: INCONCLUSIVE]
    R -->|Reproduced| B[Blue Agent: Minimal Patch]
    B --> G{Guardrails: Scope, AST, Diff}
    G -->|Scope Violation| A[ABORTED / FAIL]
    G -->|Syntax/Diff Error| B
    G -->|Valid| V[Disposable Workspace: pytest + Re-attack]
    V -->|Failed & Retries Left| B
    V -->|Failed & Max Retries| F[DECIDE: FAIL]
    V -->|Passed| P[DECIDE: PASS]
    P --> H[Human Review: Approve / Reject / Rollback]
```

## Core Components
- **Red Agent (`autosecops/agents/red_agent.py`)**: Inspects FastAPI routes and local helpers via Python AST (`ast_inspector.py`), proposes bounded multi-round PoCs, and records real `TestClient` execution evidence (`poc_runner.py`).
- **Blue Agent (`autosecops/agents/blue_agent.py`)**: Reads reproduced `Finding` evidence, untrusted source context, and retry feedback to generate minimal candidate patches.
- **Orchestrator (`autosecops/orchestrator.py`)**: Deterministic Python state machine enforcing `ScopePolicy` allowlists (`guardrails.py`), disposable workspace `pytest` + isolated subprocess re-attack verification (`workspace.py`), bounded retries, audit logs, and backup/rollback.
- **Dynamic Target Loader (`autosecops/tools/target_loader.py`)**: Auto-discovers routes and editable Python files in **any** local FastAPI repository.
- **Interfaces**: Streamlit visual dashboard (`autosecops/ui.py`) and CLI (`autosecops/cli.py`).

## Benchmark Evaluation (Live Gemini)

| CWE | Vulnerability Class | Reproduced | Decision | Attempts | Functional `pytest` | Re-attack Blocked |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: |
| CWE-89 | SQL Injection | Yes | `PASS` | 1 | Yes | Yes |
| CWE-78 | OS Command Injection | Yes | `PASS` | 1 | Yes | Yes |
| CWE-22 | Path Traversal | No (targeted) | `INCONCLUSIVE` | 0 | — | — |

*(Note: Full autonomous discovery `investigate_all()` also reproduces CWE-22 via sibling relative traversal `../main.py`; targeted `eval.py` honestly reports `INCONCLUSIVE` when a check does not reproduce.)*

## Quickstart
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
```

Set `GEMINI_API_KEY` in `.env` or your environment for live Gemini runs:
```bash
export GEMINI_API_KEY="your-api-key"
```

## Usage
### 1. Streamlit Visual Dashboard
```bash
PYTHONPATH=. streamlit run autosecops/ui.py
```

### 2. CLI (Built-in Benchmark or Any External FastAPI Repo)
```bash
python -m autosecops.cli run --cwe CWE-89
python -m autosecops.cli run --target-dir /path/to/fastapi-repo --cwe CWE-78
python -m autosecops.cli rollback --run-id <run_id>
```

### 3. Evaluation Suites
- **Full E2E Pipeline (Red + Blue + Orchestrator across 3 CWEs):**
```bash
python -m autosecops.eval --mock   # offline mock check
python -m autosecops.eval          # live Gemini 3-CWE benchmark
```
- **Isolated Blue Agent Smoke & Behavior Checks** (see [docs/blue_smoke.md](docs/blue_smoke.md) and [docs/blue_behavior.md](docs/blue_behavior.md)):
```bash
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_smoke --live --model "$GEMINI_MODEL" --cwe CWE-89
PYTHONDONTWRITEBYTECODE=1 python -m autosecops.evaluation.blue_behavior /path/to/smoke-output
```
