"""Deterministic workflow orchestrator for AutoSecOps."""

from contextlib import contextmanager
from datetime import datetime, timezone
import json
from pathlib import Path
import subprocess
import sys
from typing import Protocol
import uuid

from google.genai.errors import APIError
from httpx import HTTPError
from pydantic import ValidationError

from autosecops.agents.blue_agent import (
    BlueAgent,
    BlueInputError,
    BlueProviderError,
    BlueResponseError,
)
from autosecops.models import (
    CWEClass,
    DecisionOutcome,
    Finding,
    PoCCheck,
    RunReport,
    ScopePolicy,
    VerificationResult,
    WorkflowStage,
)
from autosecops.tools.guardrails import (
    PatchValidationError,
    ScopeViolationError,
    normalize_rel_path,
    validate_and_diff_patch,
    validate_and_diff_patch_set,
)
from autosecops.tools.workspace import (
    apply_patch_in_workspace,
    create_disposable_workspace,
    export_with_backup,
    rollback_from_backup,
    run_pytest_in_workspace,
)
from autosecops.verification_results import validate_verification_results


class _ProviderFailure(Exception):
    """An operational failure while requesting a Blue proposal."""


@contextmanager
def _blue_proposal():
    try:
        yield
    except (BlueProviderError, APIError, HTTPError, OSError):
        raise _ProviderFailure from None


class RedAgentProtocol(Protocol):
    def investigate(self, target_cwe: CWEClass | str, policy: ScopePolicy) -> Finding: ...


class Orchestrator:
    """Deterministic state machine coordinating Red Agent, Blue Agent, and verification."""

    def __init__(
        self,
        project_root: Path,
        red_agent: RedAgentProtocol,
        blue_agent: BlueAgent,
        policy: ScopePolicy | None = None,
        runs_dir: Path | None = None,
        *,
        multi_file: bool = False,
    ) -> None:
        self.project_root = project_root.resolve()
        self.red_agent = red_agent
        self.blue_agent = blue_agent
        self.policy = policy or ScopePolicy()
        self.runs_dir = (runs_dir or (self.project_root / "runs")).resolve()
        self.multi_file = multi_file

    def _run_dir(self, run_id: str) -> Path:
        path = self.runs_dir / run_id
        path.mkdir(parents=True, exist_ok=True)
        return path

    def _save_report(self, report: RunReport) -> Path:
        report_path = self._run_dir(report.run_id) / "report.json"
        report_path.write_text(report.model_dump_json(indent=2), encoding="utf-8")
        return report_path

    def _abort_attempt(
        self, report: RunReport, reason: str, decision: DecisionOutcome
    ) -> RunReport:
        report.stage = WorkflowStage.ABORTED
        report.decision = decision
        self._log(report, reason)
        self._save_report(report)
        return report

    def _log(self, report: RunReport, message: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        report.audit_log.append(f"[{ts}] {message}")

    def _replay_reattack_in_workspace(
        self,
        workspace_dir: Path,
        checks: list[PoCCheck],
        app_rel_path: str = "benchmark_app/main.py",
    ) -> tuple[bool, str]:
        """Replay reproduced PoC checks in an isolated subprocess against patched app."""
        if not checks:
            return False, "No reproduced PoC checks available to replay."

        checks_json = json.dumps([c.model_dump(mode="json") for c in checks])
        policy_json = self.policy.model_dump_json()
        app_module = normalize_rel_path(app_rel_path).removesuffix(".py").replace("/", ".")

        autosecops_root = Path(__file__).resolve().parent.parent
        script = (
            "import importlib, json, sys\n"
            f"sys.path.insert(0, {str(workspace_dir)!r})\n"
            f"sys.path.append({str(autosecops_root)!r})\n"
            f"app = importlib.import_module({app_module!r}).app\n"
            "from autosecops.models import PoCCheck, ScopePolicy\n"
            "from autosecops.tools.poc_runner import run_poc_check\n"
            f"checks = [PoCCheck(**c) for c in json.loads({checks_json!r})]\n"
            f"policy = ScopePolicy.model_validate_json({policy_json!r})\n"
            "results = [run_poc_check(app, c, policy).model_dump(mode='json') for c in checks]\n"
            "print(json.dumps(results))\n"
        )
        proc = subprocess.run(
            [sys.executable, "-c", script],
            cwd=str(workspace_dir),
            capture_output=True,
            text=True,
            timeout=self.policy.command_timeout_sec,
        )
        if proc.returncode != 0:
            return False, f"Re-attack subprocess failed with exit code {proc.returncode}."

        try:
            records = json.loads(proc.stdout)
        except (ValueError, RecursionError):
            return False, "Invalid re-attack evidence: expected a JSON result batch."
        validation = validate_verification_results(checks, records)
        if not validation.valid:
            return False, "Invalid re-attack evidence: " + " ".join(validation.reasons)

        still_reproduced = [r for r in records if r["reproduced"]]
        if still_reproduced:
            details = "; ".join(
                f"{r['check']['endpoint']} ({r.get('notes', '')})"
                for r in still_reproduced
            )
            return False, f"Attack still succeeded after patch: {details}"
        return True, f"All {len(records)} PoC re-attack check(s) blocked."

    def run(self, target_cwe: CWEClass) -> RunReport:
        """Execute START -> INVESTIGATE -> PATCH/VERIFY -> DECIDE workflow."""
        run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        report = RunReport(run_id=run_id, target_cwe=target_cwe)
        self._log(report, f"START run for {target_cwe.value}")

        # Baseline health check in disposable workspace
        baseline_ws = create_disposable_workspace(
            self.project_root, self._run_dir(run_id) / "ws_baseline"
        )
        baseline_ok, baseline_out = run_pytest_in_workspace(
            baseline_ws, timeout_sec=self.policy.command_timeout_sec
        )
        if not baseline_ok:
            report.stage = WorkflowStage.ABORTED
            report.decision = DecisionOutcome.INCONCLUSIVE
            self._log(report, f"Baseline pytest failed: {baseline_out}")
            self._save_report(report)
            return report
        self._log(report, "Baseline functional pytest passed.")

        # Stage 2: INVESTIGATE
        report.stage = WorkflowStage.INVESTIGATE
        finding = self.red_agent.investigate(target_cwe, self.policy)
        report.finding = finding
        self._log(
            report,
            f"INVESTIGATE complete: reproduced={finding.reproduced}, evidence_count={len(finding.evidence)}",
        )

        if not finding.reproduced:
            report.stage = WorkflowStage.DECIDE
            report.decision = DecisionOutcome.INCONCLUSIVE
            self._log(report, "DECIDE -> INCONCLUSIVE (vulnerability not reproduced).")
            self._save_report(report)
            return report

        return self._patch_and_verify(report, finding)

    def patch_and_verify_finding(self, finding: Finding) -> RunReport:
        """Run PATCH -> VERIFY -> DECIDE for an already-investigated Finding."""
        run_id = f"run_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
        try:
            finding = Finding.model_validate(finding.model_dump(mode="json"))
        except ValidationError:
            cwe = finding.cwe if isinstance(finding.cwe, str) else "unknown"
            report = RunReport(run_id=run_id, target_cwe=cwe)
            return self._abort_attempt(report, "Invalid finding input.", DecisionOutcome.FAIL)
        cwe_enum = (
            finding.cwe
            if isinstance(finding.cwe, CWEClass)
            else CWEClass(str(finding.cwe))
            if str(finding.cwe) in {c.value for c in CWEClass}
            else str(finding.cwe)
        )
        report = RunReport(run_id=run_id, target_cwe=cwe_enum, finding=finding)
        self._log(report, f"START patch & verify for {finding.cwe} @ {finding.endpoint}")
        if not finding.reproduced:
            report.stage = WorkflowStage.DECIDE
            report.decision = DecisionOutcome.INCONCLUSIVE
            self._log(report, "DECIDE -> INCONCLUSIVE (finding not reproduced).")
            self._save_report(report)
            return report
        return self._patch_and_verify(report, finding)

    def _propose_and_validate(
        self,
        finding: Finding,
        target_rel: str,
        original_content: str,
        attempt: int,
        error_feedback: str,
    ) -> tuple[list, list[str]]:
        if self.multi_file and hasattr(self.blue_agent, "propose_patches"):
            originals: dict[str, str] = {}
            for rel in self.policy.allowed_editable_files:
                norm = normalize_rel_path(rel)
                path = self.project_root / norm
                if path.is_file():
                    try:
                        originals[norm] = path.read_text(encoding="utf-8")
                    except (UnicodeError, OSError):
                        raise BlueInputError("A candidate source file is unreadable.") from None
            originals.setdefault(target_rel, original_content)
            with _blue_proposal():
                patch_set = self.blue_agent.propose_patches(
                    finding=finding,
                    sources=originals,
                    attempt=attempt,
                    error_feedback=error_feedback,
                )
            diffs = validate_and_diff_patch_set(patch_set.patches, originals, self.policy)
            for patch, diff in zip(patch_set.patches, diffs):
                patch.unified_diff = diff
            return patch_set.patches, diffs

        with _blue_proposal():
            candidate = self.blue_agent.propose_patch(
                finding=finding,
                source_code=original_content,
                target_file=target_rel,
                attempt=attempt,
                error_feedback=error_feedback,
            )
        diff = validate_and_diff_patch(
            candidate.target_file,
            original_content,
            candidate.patched_content,
            self.policy,
        )
        candidate.unified_diff = diff
        return [candidate], [diff]

    def _patch_and_verify(self, report: RunReport, finding: Finding) -> RunReport:
        reproduced_checks = [ev.check for ev in finding.evidence if ev.reproduced]
        try:
            target_rel = normalize_rel_path(finding.file_path)
            if target_rel not in self.policy.allowed_editable_files:
                raise ScopeViolationError("Finding target is outside the allowed scope.")
            original_content = (self.project_root / target_rel).read_text(encoding="utf-8")
        except (ScopeViolationError, ValueError, OSError):
            return self._abort_attempt(
                report, "Finding target is out of scope or source is unreadable.", DecisionOutcome.FAIL
            )

        error_feedback = ""
        for attempt in range(1, self.policy.max_retries + 1):
            report.attempts = attempt
            report.patch = None
            report.patches = []
            report.verification = None
            report.stage = WorkflowStage.PATCH
            self._log(report, f"PATCH attempt {attempt}/{self.policy.max_retries}")

            try:
                patches, _ = self._propose_and_validate(
                    finding, target_rel, original_content, attempt, error_feedback
                )
                report.patches = patches
                report.patch = patches[0]
            except _ProviderFailure:
                return self._abort_attempt(report, "Blue provider failed.", DecisionOutcome.INCONCLUSIVE)
            except BlueResponseError:
                return self._abort_attempt(report, "Blue returned a malformed proposal.", DecisionOutcome.FAIL)
            except BlueInputError:
                return self._abort_attempt(report, "Blue rejected the repair input.", DecisionOutcome.FAIL)
            except ScopeViolationError as exc:
                report.verification = VerificationResult(
                    syntax_ok=True,
                    scope_ok=False,
                    pytest_passed=False,
                    reattack_blocked=False,
                    error_feedback=str(exc),
                )
                report.stage = WorkflowStage.ABORTED
                report.decision = DecisionOutcome.FAIL
                self._log(report, f"ABORTED due to scope violation: {exc}")
                self._save_report(report)
                return report
            except PatchValidationError as exc:
                error_feedback = f"Patch validation failed: {exc}"
                report.verification = VerificationResult(
                    syntax_ok=False,
                    scope_ok=True,
                    pytest_passed=False,
                    reattack_blocked=False,
                    error_feedback=error_feedback,
                )
                self._log(report, error_feedback)
                continue

            # Stage 4: VERIFY in disposable workspace
            report.stage = WorkflowStage.VERIFY
            ws_dir = create_disposable_workspace(
                self.project_root, self._run_dir(report.run_id) / f"ws_attempt_{attempt}"
            )
            for patch in patches:
                apply_patch_in_workspace(ws_dir, patch.target_file, patch.patched_content)

            try:
                pytest_ok, pytest_out = run_pytest_in_workspace(
                    ws_dir, timeout_sec=self.policy.command_timeout_sec
                )
                reattack_ok, reattack_details = self._replay_reattack_in_workspace(
                    ws_dir, reproduced_checks, app_rel_path=target_rel
                )
            except subprocess.TimeoutExpired:
                return self._abort_attempt(
                    report, "Candidate verification timed out.", DecisionOutcome.INCONCLUSIVE
                )

            feedback_parts: list[str] = []
            if not pytest_ok:
                feedback_parts.append(f"Functional pytest failed:\n{pytest_out}")
            if not reattack_ok:
                feedback_parts.append(f"Re-attack failed:\n{reattack_details}")
            error_feedback = "\n".join(feedback_parts)

            report.verification = VerificationResult(
                syntax_ok=True,
                scope_ok=True,
                pytest_passed=pytest_ok,
                pytest_output=pytest_out,
                reattack_blocked=reattack_ok,
                reattack_details=reattack_details,
                error_feedback=error_feedback,
            )
            self._log(
                report,
                f"VERIFY attempt {attempt}: pytest={pytest_ok}, reattack_blocked={reattack_ok}",
            )

            if pytest_ok and reattack_ok:
                report.stage = WorkflowStage.DECIDE
                report.decision = DecisionOutcome.PASS
                self._log(report, "DECIDE -> PASS")
                report.stage = WorkflowStage.REVIEW
                self._save_report(report)
                return report

        report.stage = WorkflowStage.DECIDE
        report.decision = DecisionOutcome.FAIL
        self._log(report, f"DECIDE -> FAIL after {self.policy.max_retries} attempts.")
        self._save_report(report)
        return report

    def approve_and_export(self, report: RunReport) -> Path:
        """Apply a PASS-verified patch (or multi-file PatchSet) to project_root after saving a backup."""
        patches = report.patches or ([report.patch] if report.patch is not None else [])
        if report.decision != DecisionOutcome.PASS or not patches:
            raise ValueError("Only a PASS run with a validated patch can be exported.")
        backup_dir = self._run_dir(report.run_id) / "backup"
        preserve_tree = len(patches) > 1
        last_backup: Path | None = None
        for patch in patches:
            last_backup = export_with_backup(
                self.project_root,
                patch.target_file,
                patch.patched_content,
                backup_dir,
                preserve_tree=preserve_tree,
            )
        report.human_approved = True
        self._log(report, f"Human APPROVED & exported {len(patches)} patch(es). Backup at {backup_dir}")
        self._save_report(report)
        assert last_backup is not None
        return last_backup

    def reject_patch(self, report: RunReport) -> None:
        """Record human rejection without modifying project_root."""
        report.human_approved = False
        self._log(report, "Human REJECTED patch. Repository left untouched.")
        self._save_report(report)

    def rollback(self, run_id: str) -> Path:
        """Restore the original file(s) from the run's backup directory."""
        report_path = self._run_dir(run_id) / "report.json"
        report = RunReport.model_validate_json(report_path.read_text(encoding="utf-8"))
        patches = report.patches or ([report.patch] if report.patch is not None else [])
        if not patches:
            raise ValueError(f"Run {run_id} has no patch to roll back.")
        preserve_tree = len(patches) > 1
        last_restored: Path | None = None
        for patch in patches:
            norm = normalize_rel_path(patch.target_file)
            backup_path = (
                self._run_dir(run_id) / "backup" / norm
                if preserve_tree
                else self._run_dir(run_id) / "backup" / Path(norm).name
            )
            if not backup_path.exists():
                raise FileNotFoundError(f"Backup file not found: {backup_path}")
            rollback_from_backup(self.project_root, norm, backup_path)
            self._log(report, f"Rolled back {norm} from {backup_path}")
            last_restored = self.project_root / norm
        self._save_report(report)
        assert last_restored is not None
        return last_restored
