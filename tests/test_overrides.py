"""Tests for per-host rule overrides.

An override changes rule parameters for devices matching a name glob without
changing the rule id (so waivers and reports stay stable). It must validate
fail-fast, apply only to matching hosts, and stay visible in reports.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import (
    AuditSummary,
    ComplianceChecker,
    Rule,
    RuleType,
    Severity,
    Status,
)
from src.overrides import OverrideError, OverrideSet
from src.reporter import Reporter
from src.waivers import Waiver, WaiverSet

CFG = "hostname r1\nline vty 0 4\n transport input telnet\n"


def make_rule(**overrides) -> Rule:
    defaults = {
        "id": "T-01",
        "name": "telnet disabled",
        "description": "d",
        "severity": Severity.HIGH,
        "type": RuleType.MUST_CONTAIN,
        "pattern": "^transport input ssh$",
        "remediation": ("configure terminal", "transport input ssh", "end"),
    }
    defaults.update(overrides)
    return Rule(**defaults)


def override_mapping(**overrides) -> dict:
    raw = {
        "id": "OV-0001",
        "rule": "T-01",
        "device": "r1",
        "severity": "MEDIUM",
    }
    raw.update(overrides)
    return raw


def write_overrides(tmp_path: Path, overrides: list[dict], name: str = "overrides.yaml") -> Path:
    path = tmp_path / name
    path.write_text(
        yaml.safe_dump({"overrides": overrides}, sort_keys=False), encoding="utf-8"
    )
    return path


def override_set(*mappings: dict) -> OverrideSet:
    from src.overrides import Override

    return OverrideSet(
        tuple(Override.from_mapping(m, index=i + 1) for i, m in enumerate(mappings))
    )


# --------------------------------------------------------------------------- #
# loading and validation
# --------------------------------------------------------------------------- #
def test_loads_a_valid_file(tmp_path: Path) -> None:
    path = write_overrides(
        tmp_path,
        [
            override_mapping(
                pattern="^transport input ssh$",
                expects="transport input ssh",
                remediation=["configure terminal", "transport input ssh", "end"],
            )
        ],
    )
    overrides = OverrideSet.from_file(path)

    assert len(overrides) == 1
    item = overrides.overrides[0]
    assert item.id == "OV-0001"
    assert item.rules == ("T-01",)
    assert item.devices == ("r1",)
    assert item.severity is Severity.MEDIUM
    assert item.enabled is None
    assert "OV-0001" in item.describe()


def test_empty_document_is_valid(tmp_path: Path) -> None:
    path = tmp_path / "empty.yaml"
    path.write_text("overrides: []\n", encoding="utf-8")
    assert len(OverrideSet.from_file(path)) == 0

    blank = tmp_path / "blank.yaml"
    blank.write_text("", encoding="utf-8")
    assert len(OverrideSet.from_file(blank)) == 0


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        OverrideSet.from_file(tmp_path / "missing.yaml")


def test_missing_rule_key_is_rejected(tmp_path: Path) -> None:
    path = write_overrides(tmp_path, [{"id": "OV-1", "device": "r1"}])
    with pytest.raises(OverrideError, match="rule"):
        OverrideSet.from_file(path)


def test_unknown_key_is_rejected(tmp_path: Path) -> None:
    path = write_overrides(tmp_path, [override_mapping(platfrom="cisco_ios")])
    with pytest.raises(OverrideError, match="unknown key"):
        OverrideSet.from_file(path)


def test_invalid_severity_and_pattern_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(OverrideError, match="severity"):
        OverrideSet.from_file(write_overrides(tmp_path, [override_mapping(severity="HUGE")], "a.yaml"))
    with pytest.raises(OverrideError, match="pattern"):
        OverrideSet.from_file(
            write_overrides(tmp_path, [override_mapping(pattern="(unclosed")], "b.yaml")
        )


def test_invalid_enabled_type_is_rejected(tmp_path: Path) -> None:
    path = write_overrides(tmp_path, [override_mapping(enabled="sometimes")])
    with pytest.raises(OverrideError, match="enabled"):
        OverrideSet.from_file(path)


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    path = write_overrides(tmp_path, [override_mapping(), override_mapping(device="r2")])
    with pytest.raises(OverrideError, match="duplicate override id"):
        OverrideSet.from_file(path)


def test_invalid_yaml_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("overrides: [unclosed\n", encoding="utf-8")
    with pytest.raises(OverrideError, match="invalid YAML"):
        OverrideSet.from_file(path)


def test_override_naming_an_unknown_rule_fails_fast() -> None:
    overrides = override_set(override_mapping(rule="NO-SUCH-RULE"))

    with pytest.raises(OverrideError, match="matches no rule"):
        ComplianceChecker([make_rule()], overrides=overrides)


def test_override_invalid_scope_is_rejected_when_loading() -> None:
    # scope regex is validated while loading, before any rule is touched
    with pytest.raises(OverrideError, match="scope"):
        override_set(override_mapping(scope="(unclosed"))


# --------------------------------------------------------------------------- #
# applying overrides
# --------------------------------------------------------------------------- #
def test_override_changes_severity_only_for_matching_device() -> None:
    checker = ComplianceChecker([make_rule()], overrides=override_set(override_mapping()))

    on_r1 = checker.check_text(CFG, device="r1")
    on_r2 = checker.check_text(CFG, device="r2")

    assert on_r1.results[0].rule.severity is Severity.MEDIUM
    assert on_r1.results[0].override_id == "OV-0001"
    assert on_r2.results[0].rule.severity is Severity.HIGH
    assert on_r2.results[0].override_id == ""


def test_device_glob_and_rule_glob_match() -> None:
    overrides = override_set(
        override_mapping(device="access-*", rule="T-0*", severity="LOW")
    )
    checker = ComplianceChecker([make_rule()], overrides=overrides)

    report = checker.check_text(CFG, device="access-sw-01")
    assert report.results[0].rule.severity is Severity.LOW
    assert checker.check_text(CFG, device="core-rtr-01").results[0].rule.severity is Severity.HIGH


def test_pattern_override_changes_the_outcome() -> None:
    # The device has "transport input telnet"; a legacy-friendly pattern now
    # requires at least one transport line, which is present.
    overrides = override_set(
        override_mapping(pattern=r"^\s*transport\s+input\s+\S+", type="must_contain")
    )
    checker = ComplianceChecker([make_rule()], overrides=overrides)
    report = checker.check_text(CFG, device="r1")

    assert report.results[0].status is Status.PASS
    assert report.results[0].override_id == "OV-0001"


def test_remediation_and_expects_override_show_in_result() -> None:
    overrides = override_set(
        override_mapping(
            remediation=["configure terminal", "ip ssh version 2", "end"],
            expects="custom expectation",
        )
    )
    checker = ComplianceChecker([make_rule()], overrides=overrides)
    result = checker.check_text(CFG, device="r1").results[0]

    assert result.status is Status.FAIL
    assert result.rule.remediation == ("configure terminal", "ip ssh version 2", "end")
    assert "custom expectation" in result.details


def test_enabled_false_skips_the_rule_with_a_visible_reason() -> None:
    overrides = override_set(override_mapping(enabled=False))
    checker = ComplianceChecker([make_rule()], overrides=overrides)
    report = checker.check_text(CFG, device="r1")

    result = report.results[0]
    assert result.status is Status.SKIP
    assert "disabled by override OV-0001" in result.details
    assert report.failed == ()
    assert report.compliant
    assert not report.applicable  # nothing was evaluated
    assert report.verdict == "NO APPLICABLE RULES"
    assert checker.applicable_rules(platform="", role="", device="r1") == ()
    assert checker.applicable_rules(device="r2") == checker.rules


def test_later_overrides_win_and_merge_fields() -> None:
    overrides = override_set(
        override_mapping(id="OV-1", severity="LOW", expects="first"),
        override_mapping(id="OV-2", severity="MEDIUM"),
    )
    checker = ComplianceChecker([make_rule()], overrides=overrides)
    result = checker.check_text(CFG, device="r1").results[0]

    assert result.rule.severity is Severity.MEDIUM
    assert result.rule.expects == "first"
    assert result.override_id == "OV-1, OV-2"


def test_severity_override_flows_into_summary_and_gate() -> None:
    checker = ComplianceChecker([make_rule()], overrides=override_set(override_mapping()))
    summary = AuditSummary(reports=(checker.check_text(CFG, device="r1"),))
    payload = json.loads(Reporter().to_json(summary, fail_on=Severity.HIGH))

    assert payload["summary"]["high_findings"] == 0
    assert payload["summary"]["medium_findings"] == 1
    assert payload["summary"]["exit_code"] == 0


def test_waiver_still_matches_an_overridden_rule() -> None:
    from datetime import date, timedelta

    waiver = Waiver.from_mapping(
        {
            "id": "W-1",
            "rule": "T-01",
            "device": "r1",
            "reason": "accepted",
            "expires": (date.today() + timedelta(days=30)).isoformat(),
        },
        index=1,
    )
    checker = ComplianceChecker(
        [make_rule()],
        waivers=WaiverSet((waiver,)),
        overrides=override_set(override_mapping(severity="MEDIUM")),
    )
    report = checker.check_text(CFG, device="r1")

    result = report.results[0]
    assert result.status is Status.WAIVED
    assert result.rule.severity is Severity.MEDIUM
    assert result.override_id == "OV-0001"
    assert result.waiver_id == "W-1"


def test_reports_list_applied_overrides_and_disabled_skips() -> None:
    checker = ComplianceChecker(
        [make_rule(), make_rule(id="T-02", pattern="^hostname r1$")],
        overrides=override_set(
            override_mapping(rule="T-01", severity="MEDIUM"),
            override_mapping(id="OV-0002", rule="T-02", enabled=False),
        ),
    )
    summary = AuditSummary(reports=(checker.check_text(CFG, device="r1"),))

    payload = json.loads(Reporter().to_json(summary))
    device = payload["devices"][0]
    assert device["overrides_applied"] == [{"id": "T-01", "override_id": "OV-0001"}]
    assert device["rules_skipped"] == 1
    assert "disabled by override OV-0002" in device["skipped_rules"][0]["reason"]

    markdown = Reporter().to_markdown(summary)
    assert "## Rule overrides applied" in markdown
    assert "OV-0001" in markdown
    assert "OV-0002" in markdown


# --------------------------------------------------------------------------- #
# CLI wiring
# --------------------------------------------------------------------------- #
def write_rules(path: Path) -> Path:
    path.write_text(
        yaml.safe_dump(
            {
                "rules": [
                    {
                        "id": "T-01",
                        "name": "telnet disabled",
                        "description": "VTY lines must use SSH only",
                        "severity": "HIGH",
                        "type": "must_contain",
                        "pattern": "^transport input ssh$",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    return path


def run_cli(tmp_path: Path, *extra: str) -> int:
    from src.main import main

    config_dir = tmp_path / "configs"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "r1.cfg").write_text(CFG, encoding="utf-8")
    rules = write_rules(tmp_path / "rules.yaml")
    return main(
        [
            "--offline",
            str(config_dir),
            "--rules",
            str(rules),
            "--no-diff",
            "--no-color",
            "--quiet",
            *extra,
        ]
    )


def test_cli_override_severity_lowers_the_gate(tmp_path: Path) -> None:
    path = write_overrides(tmp_path, [override_mapping(severity="MEDIUM")])
    code = run_cli(tmp_path, "--overrides", str(path), "--fail-on", "HIGH")

    assert code == 0


def test_cli_override_disable_skips_the_finding(tmp_path: Path) -> None:
    path = write_overrides(tmp_path, [override_mapping(enabled=False)])
    code = run_cli(tmp_path, "--overrides", str(path))

    assert code == 0


def test_cli_without_override_still_fails(tmp_path: Path) -> None:
    code = run_cli(tmp_path)
    assert code == 1


def test_cli_missing_override_file_is_a_config_error(tmp_path: Path, capsys) -> None:
    code = run_cli(tmp_path, "--overrides", str(tmp_path / "missing.yaml"))

    assert code == 2
    assert "overrides file not found" in capsys.readouterr().out


def test_cli_unknown_rule_override_is_a_config_error(tmp_path: Path, capsys) -> None:
    path = write_overrides(tmp_path, [override_mapping(rule="NO-SUCH")])
    code = run_cli(tmp_path, "--overrides", str(path))

    assert code == 2
    assert "matches no rule" in capsys.readouterr().out
