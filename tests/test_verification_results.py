import pytest

from autosecops.models import CWEClass, EvidenceRecord, PoCCheck
from autosecops.verification_results import validate_verification_results


def check(endpoint="/fictional/labels"):
    return PoCCheck(
        cwe=CWEClass.IDOR,
        method="POST",
        endpoint=endpoint,
        params={"locale": "en"},
        json_body={"letters": ["A", "B"], "limit": 2},
        headers={"X-Fixture": "labels"},
        rationale="Fictional lookup",
        indicator_description="Fixture indicator",
    )


def record(expected=None, **updates):
    return EvidenceRecord(
        check=expected if expected is not None else check(),
        status_code=200,
        response_body="fixture response",
        reproduced=False,
        timestamp="2026-12-04T00:00:00+00:00",
    ).model_copy(update=updates)


def test_complete_records_match_by_identity_independently_of_order_or_verdict():
    first, second = check(), check("/fictional/names")
    serialized = record(first, reproduced=True).model_dump(mode="json")
    serialized["check"]["json_body"] = {"limit": 2, "letters": ["A", "B"]}
    serialized["check"]["rationale"] = "Different description"
    before = record(second, status_code=403)

    result = validate_verification_results((first, second), [before, serialized])

    assert result.valid
    assert result.reasons == ()
    assert before.status_code == 403
    assert serialized["reproduced"] is True


@pytest.mark.parametrize("kind", ["empty", "missing", "extra", "duplicate"])
def test_rejects_incomplete_or_non_unique_coverage(kind):
    first, second = check(), check("/fictional/names")
    expected = [first, second]
    a, b = record(first), record(second)
    observations, reason = {
        "empty": ([], "Missing observed results for 2"),
        "missing": ([a], "Missing observed results for 1"),
        "extra": ([a, b, record(check("/fictional/colors"))], "does not match"),
        "duplicate": ([a, b, a], "duplicate identity"),
    }[kind]
    result = validate_verification_results(expected, observations)

    assert not result.valid
    assert any(reason in item for item in result.reasons)


@pytest.mark.parametrize("update", [
    {"endpoint": "/fictional/colors"},
    {"method": "GET"},
    {"cwe": "CWE-20"},
    {"params": {"locale": "fr"}},
    {"headers": {}},
    {"json_body": {"letters": ["B", "A"], "limit": 2}},
    {"indicator_description": "Other indicator"},
])
def test_rejects_mismatched_identity_even_at_equal_count(update):
    expected = check()
    observed = record(expected.model_copy(update=update))
    result = validate_verification_results([expected], [observed])

    assert not result.valid
    assert result.reasons == (
        "Observed record 1 does not match an expected check.",
        "Missing observed results for 1 expected check(s).",
    )


@pytest.mark.parametrize("update", [
    {"reproduced": "false"},
    {"status_code": "200"},
    {"status_code": True},
    {"response_body": None},
    {"notes": []},
    {"timestamp": ""},
    {"check": check().model_copy(update={"params": {"locale": 1}})},
])
def test_rejects_wrong_types_even_in_existing_model_instances(update):
    result = validate_verification_results([check()], [record(**update)])

    assert not result.valid
    assert "Observed record 1 is malformed." in result.reasons


def test_rejects_omitted_fields_and_unexpected_error_fields():
    expected = check()
    incomplete = record().model_dump(mode="json")
    del incomplete["timestamp"]
    errored = {**record().model_dump(mode="json"), "error": "private diagnostics"}
    result = validate_verification_results([expected], [incomplete, errored])

    assert not result.valid
    assert result.reasons[:2] == (
        "Observed record 1 is malformed.",
        "Observed record 2 is malformed.",
    )
    assert not any("private diagnostics" in reason for reason in result.reasons)


@pytest.mark.parametrize("status", [0, 103, 408, 429, 500, 503, 999])
def test_operational_or_incomplete_status_is_invalid_even_when_not_reproduced(status):
    result = validate_verification_results([check()], [record(status_code=status)])

    assert not result.valid
    assert result.reasons == (
        "Observed record 1 has an incomplete or operational HTTP status.",
    )


def test_rejects_duplicate_expected_identity_and_empty_batch():
    expected = check()
    duplicate = validate_verification_results([expected, expected], [record(expected)])
    empty = validate_verification_results([], [])

    assert not duplicate.valid
    assert duplicate.reasons == ("Expected check 2 has a duplicate identity.",)
    assert not empty.valid


def test_rejects_non_sequence_and_malformed_expected_check():
    expected = check()
    assert not validate_verification_results([expected], {"record": record()}).valid
    invalid = expected.model_copy(update={"json_body": {"limit": float("nan")}})
    result = validate_verification_results([invalid], [record()])

    assert result.reasons == ("Expected check 1 is malformed.",)
