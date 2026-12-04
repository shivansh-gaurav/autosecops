"""Validate recorded verification evidence without executing any checks."""

from dataclasses import dataclass
import json

from pydantic import JsonValue, TypeAdapter

from autosecops.models import EvidenceRecord, PoCCheck


_JSON_BODY = TypeAdapter(dict[str, JsonValue] | None)


@dataclass(frozen=True)
class VerificationResultValidation:
    """Completeness and consistency of evidence, independent of its verdict."""

    valid: bool
    reasons: tuple[str, ...] = ()


def _check_identity(value: object) -> str:
    raw = vars(value) if isinstance(value, PoCCheck) else value
    if not isinstance(raw, dict) or raw.keys() != PoCCheck.model_fields.keys():
        raise ValueError("Expected a complete check record.")
    check = PoCCheck.model_validate(raw, strict=True)
    if not all(field.strip() for field in (check.cwe, check.method, check.endpoint)):
        raise ValueError("Check identity fields cannot be blank.")
    body = _JSON_BODY.validate_python(check.json_body, strict=True)
    return json.dumps(
        {
            "cwe": check.cwe,
            "method": check.method,
            "endpoint": check.endpoint,
            "params": check.params,
            "headers": check.headers,
            "json_body": body,
            "indicator_description": check.indicator_description,
        },
        sort_keys=True,
        allow_nan=False,
    )


def _record_identity(value: object) -> tuple[str, int]:
    raw = vars(value) if isinstance(value, EvidenceRecord) else value
    if not isinstance(raw, dict) or raw.keys() != EvidenceRecord.model_fields.keys():
        raise ValueError("Expected a complete evidence record.")

    identity = _check_identity(raw["check"])
    # Validate a plain nested mapping so existing model instances cannot bypass
    # strict field validation after assignment or unchecked construction.
    check = raw["check"]
    check_fields = vars(check) if isinstance(check, PoCCheck) else check
    record = EvidenceRecord.model_validate({**raw, "check": check_fields}, strict=True)
    if not record.timestamp.strip():
        raise ValueError("Evidence timestamp cannot be blank.")
    return identity, record.status_code


def validate_verification_results(
    expected_checks: list[PoCCheck | dict] | tuple[PoCCheck | dict, ...],
    observed_records: list[EvidenceRecord | dict] | tuple[EvidenceRecord | dict, ...],
) -> VerificationResultValidation:
    """Validate one complete observation per distinct expected check."""

    if not isinstance(expected_checks, (list, tuple)) or not expected_checks:
        return VerificationResultValidation(False, ("Expected a non-empty list or tuple of checks.",))
    if not isinstance(observed_records, (list, tuple)):
        return VerificationResultValidation(False, ("Observed results must be a list or tuple.",))

    expected: set[str] = set()
    reasons: list[str] = []
    for index, check in enumerate(expected_checks, start=1):
        try:
            identity = _check_identity(check)
        except (ValueError, RecursionError):
            reasons.append(f"Expected check {index} is malformed.")
            continue
        if identity in expected:
            reasons.append(f"Expected check {index} has a duplicate identity.")
        expected.add(identity)
    if reasons:
        return VerificationResultValidation(False, tuple(reasons))

    seen: set[str] = set()
    for index, observation in enumerate(observed_records, start=1):
        try:
            identity, status = _record_identity(observation)
        except (ValueError, RecursionError):
            reasons.append(f"Observed record {index} is malformed.")
            continue
        if identity in seen:
            reasons.append(f"Observed record {index} has a duplicate identity.")
        if identity not in expected:
            reasons.append(f"Observed record {index} does not match an expected check.")
        if not 200 <= status < 500 or status in (408, 429):
            reasons.append(f"Observed record {index} has an incomplete or operational HTTP status.")
        seen.add(identity)

    missing = len(expected - seen)
    if missing:
        reasons.append(f"Missing observed results for {missing} expected check(s).")
    return VerificationResultValidation(not reasons, tuple(reasons))
