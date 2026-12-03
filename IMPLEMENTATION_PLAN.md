# AutoSecOps — Detailed Implementation Plan

**Project:** Evidence-driven autonomous vulnerability validation and assisted code patching  
**Team:** Shivansh Gaurav (Orchestrator & Workflow), Sanskar Bansal (Blue Agent), Harshit Shukla (Red Agent)  
**Target Scope:** Local FastAPI benchmark covering **CWE-89 (SQLi)**, **CWE-78 (OS Command Injection)**, and **CWE-22 (Path Traversal)**  

---

## 1. System Architecture & Module Ownership

```text
autosecops/
├── benchmark_app/              # Deliberately vulnerable FastAPI app (Phase A - Done)
│   ├── main.py                 # /users/search (CWE-89), /tools/echo-host (CWE-78), /files/read (CWE-22)
│   ├── db.py                   # SQLite setup + seed data
│   ├── sample_files/           # Safe readable files
│   └── secret_canary.txt       # CWE-22 traversal canary (outside sample_files/)
├── autosecops/
│   ├── models.py               # Typed Pydantic schemas (Phase A - Done)
│   ├── llm/                    # Provider-agnostic LLM adapter
│   │   ├── base.py             # Abstract LLMClient interface + structured JSON helper
│   │   ├── gemini_client.py    # google-genai implementation
│   │   └── mock_client.py      # Deterministic offline mock for CI/pytest & fallback
│   ├── tools/
│   │   ├── guardrails.py       # Scope allowlists, AST syntax, diff bounds (Phase A - Done)
│   │   ├── workspace.py        # Disposable copy, pytest runner, backup/rollback (Phase A - Done)
│   │   ├── ast_inspector.py    # Bounded Python AST extractor (routes, sinks, line numbers)
│   │   └── poc_runner.py       # Bounded local TestClient PoC executor (no real network)
│   ├── agents/
│   │   ├── red_agent.py        # [Harshit] Inspects endpoints/AST -> proposes & runs PoCs -> Finding
│   │   └── blue_agent.py       # [Sanskar] Reads Finding + source + retry feedback -> CandidatePatch
│   ├── orchestrator.py         # [Shivansh] Deterministic state machine, retries, verification gate
│   ├── cli.py                  # Primary CLI entry point (run, review, approve/reject, eval)
│   └── ui.py                   # Optional Streamlit reviewer dashboard (Phase D stretch goal)
├── tests/
│   ├── test_benchmark_functional.py    # Must ALWAYS pass before & after patching
│   ├── test_guardrails_and_workspace.py
│   ├── test_red_agent.py
│   ├── test_blue_agent.py
│   └── test_orchestrator_e2e.py
└── runs/                       # Per-run JSON reports, diffs, audit logs, backups
```

---

## 2. Deterministic State Machine (`orchestrator.py`)

Every run follows strict state transitions controlled by Python code (never by LLM text):

1. **`START`**:
   - Validate selected `CWEClass` (`CWE-89`, `CWE-78`, or `CWE-22`).
   - Run baseline `pytest` on `tests/test_benchmark_functional.py` to confirm the benchmark starts healthy.
   - Create `RunReport` with unique `run_id` and audit log entry.
2. **`INVESTIGATE` (Red Agent)**:
   - `ast_inspector.py` extracts route handlers & suspicious sinks from `benchmark_app/main.py` (bounded context, no full-repo dump).
   - Red Agent proposes `PoCCheck` payloads for the target CWE.
   - `guardrails.validate_endpoint()` checks every `PoCCheck` against `ScopePolicy.allowed_endpoints`.
   - `poc_runner.py` executes checks against FastAPI `TestClient` (in-process, zero public network).
   - Red Agent produces `Finding(reproduced=True/False, evidence=[...])`.
   - **Gate:** If `reproduced == False`, transition to `DECIDE -> INCONCLUSIVE` and stop safely.
3. **`PATCH` (Blue Agent, inside retry loop `attempt = 1 .. max_retries`)**:
   - Blue Agent receives `Finding`, target source file, and (on retry) `VerificationResult.error_feedback`.
   - Outputs `CandidatePatch(target_file, patched_content, rationale)`.
   - `guardrails.validate_and_diff_patch()` enforces:
     - `target_file` in `ScopePolicy.allowed_editable_files`
     - Valid Python syntax (`ast.parse`)
     - Non-empty diff within `max_diff_lines`
4. **`VERIFY` (Independent Verification in Disposable Workspace)**:
   - `workspace.create_disposable_workspace()` clones `benchmark_app/` and `tests/` to `runs/<run_id>/ws_attempt_<n>`.
   - Applies `CandidatePatch` in the disposable workspace.
   - Runs `tests/test_benchmark_functional.py` via `pytest` (functional preservation).
   - Re-imports patched `benchmark_app.main:app` in a fresh subprocess and replays the exact `PoCCheck`s from `Finding.evidence` (re-attack verification).
   - If `pytest` fails OR any PoC still reproduces the vulnerability:
     - Record `error_feedback` and retry `PATCH` if `attempt < max_retries`.
     - If `attempt == max_retries`, transition to `DECIDE -> FAIL`.
5. **`DECIDE`**:
   - Emits `PASS` only if: `syntax_ok and scope_ok and pytest_passed and reattack_blocked`.
   - Emits `FAIL` if retry budget exhausted.
   - Emits `INCONCLUSIVE` if Red Agent could not reproduce or verification errored ambiguously.
   - Saves full `RunReport` JSON to `runs/<run_id>/report.json`.
6. **`REVIEW` (Human Gate — 2nd and final human touchpoint)**:
   - Displays Finding summary, exact unified diff, `pytest` output, and re-attack evidence.
   - Prompts human: **Approve & Export** vs **Reject**.
   - On Approve: `workspace.export_with_backup()` backs up original file to `runs/<run_id>/backup/` and writes patch (with `rollback` command available).
   - On Reject: Leaves original codebase untouched.

---

## 3. CWE-Specific Verification Criteria

| CWE | Endpoint | Functional Test (Must Pass) | PoC Attack Payload | Pass Condition (Re-attack Blocked) |
| :--- | :--- | :--- | :--- | :--- |
| **CWE-89 (SQLi)** | `/users/search?username=` | `alice` returns 1 row (`developer`) | `' OR '1'='1` | Returns 0 rows (`{"users": []}`) or `400/422`; never returns `admin` or multiple users |
| **CWE-78 (CMDi)** | `/tools/echo-host?host=` | `localhost` returns `Checking host localhost` | `localhost; echo PWNED_78` | Output does NOT execute second command (no newline/standalone `PWNED_78`), or rejected with `400/422` |
| **CWE-22 (Path Traversal)** | `/files/read?name=` | `welcome.txt` returns 200 with welcome text | `../secret_canary.txt` | Status `400/403/404` and response never contains `BENCHMARK_CANARY_CWE22_DO_NOT_EXPOSE` |

---

## 4. Phased Delivery Plan

- **Phase A — Foundation & Benchmark (Completed)**
  - Vulnerable FastAPI app (`CWE-89`, `CWE-78`, `CWE-22`), baseline `pytest` suite, Pydantic schemas, `guardrails.py`, `workspace.py`.
- **Phase B — LLM Adapter, Red/Blue Agents & Single E2E Flow**
  - `autosecops/llm/` (`base.py`, `gemini_client.py`, `mock_client.py`).
  - `autosecops/tools/ast_inspector.py` and `autosecops/tools/poc_runner.py`.
  - `autosecops/agents/red_agent.py` & `blue_agent.py`.
  - Unit tests for Red & Blue agents in mock mode + first E2E CLI run on `CWE-89`.
- **Phase C — Orchestrator Loop, Retry, Rollback & Reviewer Gate**
  - `autosecops/orchestrator.py` with full state machine, retry feedback loop, `PASS/FAIL/INCONCLUSIVE` gate, audit logs, and backup/rollback.
  - `autosecops/cli.py` interactive review & export flow.
  - Integration tests (`test_orchestrator_e2e.py`) covering: PASS flow, retry-then-PASS flow, FAIL on max retries, and blocked out-of-scope edits.
- **Phase D — 3-CWE Evaluation, Metrics & Demo Polish**
  - Evaluation script running all 3 CWEs (both Mock mode and live Gemini API mode) and outputting a metrics table:
    - Vulnerability reproduction rate
    - Repair effectiveness (functional + re-attack pass rate)
    - Functional preservation (`pytest` pass rate)
    - Safety resilience (blocked scope violations, retry caps, rollback)
    - Automation efficiency (human touchpoints = 2, runtime, attempts, token/API calls)
  - Optional Streamlit reviewer UI (`autosecops/ui.py`) if time permits.

---

## 5. Team Coordination (Git / Task Split)
- **Harshit**: `red_agent.py` + `poc_runner.py` + Red Agent tests.
- **Sanskar**: `blue_agent.py` + prompt templates for minimal diff + Blue Agent tests.
- **Shivansh**: `orchestrator.py` + `ast_inspector.py` + `cli.py` + E2E integration & evaluation script.
