"""Typed Pydantic records and workflow state definitions for AutoSecOps."""

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class CWEClass(str, Enum):
    SQLI = "CWE-89"
    CMDI = "CWE-78"
    PATH_TRAVERSAL = "CWE-22"
    SSRF = "CWE-918"
    IDOR = "CWE-639"
    BROKEN_ACCESS_CONTROL = "CWE-284"
    DEPENDENCY_CVE = "CWE-1104"


class WorkflowStage(str, Enum):
    START = "START"
    INVESTIGATE = "INVESTIGATE"
    PATCH = "PATCH"
    VERIFY = "VERIFY"
    DECIDE = "DECIDE"
    REVIEW = "REVIEW"
    ABORTED = "ABORTED"


class DecisionOutcome(str, Enum):
    PASS = "PASS"
    FAIL = "FAIL"
    INCONCLUSIVE = "INCONCLUSIVE"


class ScopePolicy(BaseModel):
    """Hard safety boundaries enforced by the deterministic orchestrator."""

    allowed_endpoints: list[str] = Field(
        default_factory=lambda: ["/users/search", "/tools/echo-host", "/files/read"]
    )
    allowed_editable_files: list[str] = Field(
        default_factory=lambda: ["benchmark_app/main.py", "benchmark_app/db.py"]
    )
    max_retries: int = 3
    max_diff_lines: int = 120
    command_timeout_sec: int = 15


class PoCCheck(BaseModel):
    """A bounded local proof-of-concept request proposed by the Red Agent."""

    cwe: CWEClass | str
    method: str = "GET"
    endpoint: str
    params: dict[str, str] = Field(default_factory=dict)
    json_body: dict | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    rationale: str
    indicator_description: str


class EvidenceRecord(BaseModel):
    """Observed output from executing a PoC check against the local FastAPI app."""

    check: PoCCheck
    status_code: int
    response_body: str
    reproduced: bool
    notes: str = ""
    timestamp: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )


class Finding(BaseModel):
    """Confirmed or suspected vulnerability finding produced by the Red Agent."""

    cwe: CWEClass | str
    endpoint: str
    file_path: str
    summary: str
    reproduced: bool
    evidence: list[EvidenceRecord] = Field(default_factory=list)


class CandidatePatch(BaseModel):
    """Minimal code repair proposed by the Blue Agent."""

    target_file: str
    patched_content: str
    unified_diff: str = ""
    rationale: str
    attempt_number: int = 1


class PatchSet(BaseModel):
    """Atomic multi-file code repair proposed by the Blue Agent."""

    patches: list[CandidatePatch] = Field(..., min_length=1)
    rationale: str = ""
    attempt_number: int = 1


class VerificationResult(BaseModel):
    """Independent verification outcome in a disposable workspace."""

    syntax_ok: bool
    scope_ok: bool
    pytest_passed: bool
    pytest_output: str = ""
    reattack_blocked: bool
    reattack_details: str = ""
    error_feedback: str = ""


class RunReport(BaseModel):
    """Complete auditable record of an AutoSecOps run."""

    run_id: str
    target_cwe: CWEClass | str
    stage: WorkflowStage = WorkflowStage.START
    decision: Optional[DecisionOutcome] = None
    finding: Optional[Finding] = None
    patch: Optional[CandidatePatch] = None
    patches: list[CandidatePatch] = Field(default_factory=list)
    verification: Optional[VerificationResult] = None
    attempts: int = 0
    human_approved: Optional[bool] = None
    audit_log: list[str] = Field(default_factory=list)
