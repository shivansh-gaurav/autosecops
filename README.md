# AutoSecOps

Evidence-driven autonomous vulnerability validation and assisted code patching prototype (Academic MVP).

## Overview
AutoSecOps coordinates two bounded LLM-backed agents under a deterministic Python orchestrator:
- **Red Agent** (`autosecops/agents/red_agent.py`): Inspects FastAPI routes & local helpers via AST, proposes bounded PoCs, and records real `TestClient` execution evidence (supports both autonomous full-app discovery and targeted CWE checks).
- **Blue Agent** (`autosecops/agents/blue_agent.py`): Reads reproduced `Finding` evidence + source code + retry feedback to propose minimal candidate patches.
- **Orchestrator** (`autosecops/orchestrator.py`): Enforces `ScopePolicy` allowlists, syntax & diff bounds, disposable workspace `pytest` verification, isolated subprocess re-attack replay, bounded retries, audit logs, and backup/rollback.
- **Reviewer Gate**: Available via interactive CLI (`autosecops/cli.py`) and Streamlit UI (`autosecops/ui.py`) — requires explicit human approval before exporting any patch.

## Benchmark Scope
- **CWE-89**: SQL Injection (`GET /users/search`)
- **CWE-78**: OS Command Injection (`GET /tools/echo-host`)
- **CWE-22**: Path Traversal (`GET /files/read`)

## Setup
```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
pytest -v
```

For live Gemini runs, set `GEMINI_API_KEY` in `.env` or your environment:
```bash
export GEMINI_API_KEY="your-api-key"
```

## Usage
### 1. Streamlit Visual Dashboard
```bash
PYTHONPATH=. streamlit run autosecops/ui.py
```

### 2. CLI Workflow (Investigate → Patch → Verify → Review)
```bash
python -m autosecops.cli run --cwe CWE-89
python -m autosecops.cli rollback --run-id <run_id>
```

### 3. 3-CWE Evaluation
```bash
python -m autosecops.eval
```
