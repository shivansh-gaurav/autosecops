"""Tests for offline-safe dependency CVE scanning and safe version upgrades."""

import json
from pathlib import Path

from autosecops.tools.dep_scanner import (
    main,
    propose_requirements_upgrade,
    scan_dependencies,
)


def test_offline_default_skips_live_pip_audit(tmp_path: Path, capsys):
    req = tmp_path / "requirements.txt"
    req.write_text("fastapi==0.100.0\n", encoding="utf-8")

    result = scan_dependencies(req)
    assert result.status == "SKIPPED"
    assert result.vulnerabilities == []

    assert main(["--requirements", str(req)]) == 0
    out = json.loads(capsys.readouterr().out)
    assert out["status"] == "SKIPPED"


def test_parse_pip_audit_json_and_upgrade_requirements(tmp_path: Path):
    req = tmp_path / "requirements.txt"
    orig_text = "# core deps\nfastapi==0.115.0\npyyaml==5.4.1  # vulnerable\n"
    req.write_text(orig_text, encoding="utf-8")

    sample_audit = json.dumps(
        {
            "dependencies": [
                {
                    "name": "pyyaml",
                    "version": "5.4.1",
                    "vulns": [
                        {
                            "id": "PYSEC-2021-142",
                            "fix_versions": ["6.0.1"],
                            "description": "Arbitrary code execution via full_load",
                        }
                    ],
                },
                {"name": "fastapi", "version": "0.115.0", "vulns": []},
            ]
        }
    )
    result = scan_dependencies(req, audit_json=sample_audit)
    assert result.status == "OK"
    assert len(result.vulnerabilities) == 1
    assert result.vulnerabilities[0].package == "pyyaml"

    upgraded = propose_requirements_upgrade(orig_text, result.vulnerabilities)
    assert "fastapi==0.115.0" in upgraded
    assert "pyyaml==6.0.1" in upgraded
    assert "# core deps" in upgraded
