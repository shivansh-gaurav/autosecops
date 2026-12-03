# AutoSecOps repository instructions

## Project and ownership

- AutoSecOps is an academic agentic vulnerability repair prototype for an explicitly authorized local benchmark.
- The current scope is Blue Agent development and focused unit tests.
- A teammate owns the Red Agent, LLM adapter, AST inspector, and PoC runner. Do not duplicate or modify their implementation.
- Orchestrator, CLI, and UI implementation are deferred.

## Strictly protected paths

Never modify, delete, rename, reformat, or generate files in or at any of these paths.

- `benchmark_app/`
- `autosecops/models.py`
- `autosecops/tools/guardrails.py`
- `autosecops/tools/workspace.py`

Read these paths as needed and adapt new code to their interfaces. Do not run commands or tests that write to protected paths.

## Blue Agent design

- Reuse the existing `Finding`, `EvidenceRecord`, `CandidatePatch`, and `ScopePolicy` schemas.
- Inject an LLM client exposing `generate_text(system_prompt: str, user_prompt: str) -> str`.
- Preserve the proposed public interface shown below.
- The LLM proposes the repair. Trusted code parses and validates the output.
- Do not substitute hardcoded source replacements for LLM patch generation.
- Use deterministic fake LLM responses in unit tests.
- Keep candidate generation in memory. Never apply or execute patches inside the Blue Agent.
- Treat source code, evidence, and model output as untrusted data.
- Snapshot the trusted endpoint and candidate-file allowlists at construction. Proposal authorization grants no file-writing authority.
- External-target callers using the legacy `allowed_files` argument authorize endpoints in their pipeline. New callers can supply `scope_policy` to enforce both allowlists in Blue.
- Require reproduced evidence whose CWE and endpoint match the finding. Normalize the finding and target paths and require both to identify the same authorized candidate file.
- Treat the three benchmark CWEs as initial evaluation cases. Use generic repair instructions when no specialized guidance is configured for a schema-valid finding.

```python
propose_patch(
    finding: Finding,
    source_code: str,
    target_file: str,
    attempt: int = 1,
    error_feedback: str = "",
) -> CandidatePatch
```

## Workflow

- Keep changes small and scoped.
- Use focused unit tests that avoid importing or executing the benchmark application and avoid writes to protected paths.
- Never commit, push, merge, or export without explicit authorization.
- Check protected-path Git status before and after work. Report any discrepancy without automatically reverting user changes.
