# AutoSecOps — Device 2 Implementation Plan & Context

**Target Branch:** `feat/blue-orchestrator`  
**Repo:** `https://github.com/shivansh-gaurav/autosecops`  
**Role:** Build the **Blue Agent**, **Deterministic Orchestrator**, **CLI Reviewer Gate**, and their **unit + E2E tests** in parallel with Device 1 (`feat/red-agent-llm`).

---

## 1. Context: What Already Exists (Phase A — Do NOT Modify)

Phase A is complete and tested (`11 passed` via `pytest -v`). **Do not modify these shared files** (to avoid merge conflicts with Device 1):
- `benchmark_app/main.py` — Deliberately vulnerable FastAPI app:
  - `GET /users/search?username=...` (**CWE-89**, SQLi)
  - `GET /tools/echo-host?host=...` (**CWE-78**, OS Command Injection)
  - `GET /files/read?name=...` (**CWE-22**, Path Traversal)
- `benchmark_app/db.py` — SQLite setup + seed data (`alice`, `bob`, `admin`)
- `tests/test_benchmark_functional.py` — Baseline functional tests (must ALWAYS pass after any patch)
- `autosecops/models.py` — Typed Pydantic schemas:
  - `CWEClass`, `WorkflowStage`, `DecisionOutcome`, `ScopePolicy`
  - `PoCCheck`, `EvidenceRecord`, `Finding`
  - `CandidatePatch`, `VerificationResult`, `RunReport`
- `autosecops/tools/guardrails.py` — `validate_endpoint`, `validate_and_diff_patch`, `ScopeViolationError`, `PatchValidationError`
- `autosecops/tools/workspace.py` — `create_disposable_workspace`, `apply_patch_in_workspace`, `run_pytest_in_workspace`, `export_with_backup`, `rollback_from_backup`

---

## 2. Parallel Split: What Device 1 Owns (Do NOT Duplicate)

Device 1 (`feat/red-agent-llm`) is building:
- `autosecops/llm/base.py`, `gemini_client.py`, `mock_client.py`
- `autosecops/tools/ast_inspector.py`
- `autosecops/tools/poc_runner.py`
- `autosecops/agents/red_agent.py`

### Shared Interface Contracts (Use These Exact Signatures)
So Device 2 can work immediately without waiting for Device 1 to merge:
1. **LLM Client Protocol (duck-typed / `typing.Protocol`)**:
   Define a local `Protocol` in `blue_agent.py` (or accept any callable/client with):
   ```python
   class LLMClientProtocol(Protocol):
       def generate_text(self, system_prompt: str, user_prompt: str) -> str: ...
   ```
   When `feat/red-agent-llm` merges into `main`, Device 1's `LLMClient` (`GeminiClient` / `MockClient`) will implement `generate_text(system_prompt, user_prompt) -> str` (and structured JSON helpers).
2. **Red Agent Protocol (for Orchestrator dependency injection)**:
   ```python
   class RedAgentProtocol(Protocol):
       def investigate(self, target_cwe: CWEClass, policy: ScopePolicy) -> Finding: ...
   ```
   In `tests/test_blue_agent.py` and `tests/test_orchestrator_e2e.py`, use a fake/stub `RedAgent` returning realistic `Finding` objects until Device 1 merges.

---

## 3. Deliverables for Device 2 (`feat/blue-orchestrator`)

### Deliverable 1: `autosecops/agents/blue_agent.py`
- Class `BlueAgent(llm_client: LLMClientProtocol)`:
  - Method `propose_patch(self, finding: Finding, source_code: str, target_file: str, attempt: int = 1, error_feedback: str = "") -> CandidatePatch`
  - Prompt instructs the LLM to:
    1. Diagnose root cause from `finding.summary` + `finding.evidence` + `source_code`.
    2. Output **minimal**, clean Python code for `target_file` (e.g., parameterized SQLite `?` query for CWE-89; `subprocess.run(["echo", ...], shell=False)` or strict allowlist/input validation for CWE-78; `Path.resolve()` + `is_relative_to(BASE_FILES_DIR)` for CWE-22).
    3. Return JSON (or structured blocks) containing `rationale` and `patched_content`.
  - Keep a clean parser that strips markdown code fences if the LLM wraps code/JSON.
  - Note: **Do NOT** call `validate_and_diff_patch` inside the LLM — the Orchestrator calls `guardrails.validate_and_diff_patch()` deterministically.

### Deliverable 2: `autosecops/orchestrator.py`
- Class `Orchestrator(project_root: Path, red_agent: RedAgentProtocol, blue_agent: BlueAgent, policy: ScopePolicy | None = None)`:
- Implements the deterministic state machine:
  1. **`START`**: Create `run_id`, initialize `RunReport`, verify baseline `tests/test_benchmark_functional.py` passes.
  2. **`INVESTIGATE`**: Call `red_agent.investigate(target_cwe, policy)`. Log `Finding`. If `not finding.reproduced`, set `decision = DecisionOutcome.INCONCLUSIVE`, save report, and stop safely.
  3. **`PATCH` -> `VERIFY` Retry Loop** (`attempt = 1 .. policy.max_retries`):
     - Call `blue_agent.propose_patch(...)` with `error_feedback` from any previous failed attempt.
     - Run `guardrails.validate_and_diff_patch(patch.target_file, original_code, patch.patched_content, policy)`.
       - If `ScopeViolationError`: **abort immediately** (`WorkflowStage.ABORTED`, `DecisionOutcome.FAIL`) and log the blocked violation.
       - If `PatchValidationError` (syntax error / empty diff / too large): feed error into `error_feedback` and retry if attempts remain.
     - Create disposable workspace via `create_disposable_workspace(project_root, run_dir / f"ws_attempt_{attempt}")`.
     - Apply patch via `apply_patch_in_workspace(...)`.
     - Run functional tests via `run_pytest_in_workspace(...)`.
     - **Re-attack check in isolated subprocess**: Run a short Python subprocess inside the disposable workspace that imports `benchmark_app.main:app` and replays every `EvidenceRecord.check` from `finding.evidence` using `fastapi.testclient.TestClient`, checking whether the vulnerability is now blocked.
       - **CWE-89 blocked**: SQLi payload does not return `admin` or >1 unexpected user row (returns `[]` or 400/422).
       - **CWE-78 blocked**: Command injection payload (`;`, `&&`, `$(...)`) does not execute extra command output (or returns 400/422).
       - **CWE-22 blocked**: Traversal payload (`../secret_canary.txt`) returns 400/403/404 and does NOT leak `BENCHMARK_CANARY_CWE22_DO_NOT_EXPOSE`.
     - If `pytest_passed` AND `reattack_blocked`: break with `DecisionOutcome.PASS`.
     - Else: populate `error_feedback` and retry until `policy.max_retries` exhausted -> `DecisionOutcome.FAIL`.
  4. **`DECIDE`**: Save `RunReport` JSON to `runs/<run_id>/report.json`.
  5. **Review / Export / Rollback helpers**:
     - `apply_approved_patch(report: RunReport) -> Path` (calls `export_with_backup`)
     - `rollback_patch(report: RunReport, backup_path: Path) -> None` (calls `rollback_from_backup`)

### Deliverable 3: `autosecops/cli.py`
- `python -m autosecops.cli run --cwe CWE-89 [--mock]`
  - Triggers `Orchestrator.run(...)`, prints stage progress, `Finding` summary, exact `unified_diff`, `pytest` result, re-attack result, and `DecisionOutcome`.
  - If `PASS`, prompts human: `[a]pprove & export / [r]eject`:
    - On approve: exports with backup and prints rollback command.
    - On reject: leaves repo untouched.
- `python -m autosecops.cli rollback --run-id <run_id>`
  - Restores the backed-up file.

### Deliverable 4: Tests (`tests/test_blue_agent.py`, `tests/test_orchestrator_e2e.py`)
Must cover (all using deterministic fake LLM + fake RedAgent, no API key needed):
1. Blue Agent parses LLM JSON/code output into `CandidatePatch`.
2. Happy path: `PASS` on attempt 1 (functional `pytest` passes + re-attack blocked).
3. Retry path: Attempt 1 fails (`pytest` fails or re-attack still succeeds) -> Attempt 2 succeeds -> `PASS`.
4. Max retries exhausted -> `FAIL`.
5. Out-of-scope file edit by Blue Agent -> `ScopeViolationError` caught -> `ABORTED` / `FAIL`.
6. Red Agent fails to reproduce -> `INCONCLUSIVE` (Blue Agent is never called).
7. Approved export + `rollback_patch` restores original file identically.

---

## 4. Verification Command
Before committing/pushing to `feat/blue-orchestrator`:
```bash
.venv/bin/pytest -v
```
All Phase A tests (11) + all new Device 2 tests must pass with zero skipped assertions.
