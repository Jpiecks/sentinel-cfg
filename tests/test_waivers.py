"""Tests for time-boxed waivers.

A waiver accepts a known failing finding until a date. It must be visible in
every report, must never suppress an expired or non-matching finding, and must
keep waived results out of findings, alerts, remediation and the exit gate.
"""

from __future__ import annotations

import json
import sys
from datetime import date, timedelta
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
from src.notifier import high_severity_findings
from src.remediator import plan_device
from src.reporter import Reporter
from src.waivers import Waiver, WaiverError, WaiverSet

TODAY = date.today()
FUTURE = (TODAY + timedelta(days=30)).isoformat()
YESTERDAY = (TODAY - timedelta(days=1)).isoformat()


def make_rule(**overrides) -> Rule:
    defaults = {
        "id": "T-01",
        "name": "telnet disabled",
        "description": "d",
        "severity": Severity.HIGH,
        "type": RuleType.MUST_CONTAIN,
        "pattern": "^transport input ssh$",
        "remediation": ("configure terminal", "line vty 0 4", "transport input ssh", "end"),
    }
    defaults.update(overrides)
    return Rule(**defaults)


def waiver_mapping(**overrides) -> dict:
    raw = {
        "id": "WAIVER-0001",
        "rule": "T-01",
        "device": "r1",
        "reason": "Migration tracked in CHG-1042",
        "expires": FUTURE,
    }
    raw.update(overrides)
    return raw


def write_waivers(tmp_path: Path, waivers: list[dict], name: str = "waivers.yaml") -> Path:
    path = tmp_path / name
    path.write_text(yaml.safe_dump({"waivers": waivers}, sort_keys=False), encoding="utf-8")
    return path


def one_waiver(**overrides) -> WaiverSet:
    waiver = Waiver.from_mapping(waiver_mapping(**overrides), index=1)
    return WaiverSet((waiver,))


# --------------------------------------------------------------------------- #
# loading and validation
# --------------------------------------------------------------------------- #
def test_loads_a_valid_file(tmp_path: Path) -> None:
    path = write_waivers(
        tmp_path,
        [waiver_mapping(platform="cisco_ios", role="access-*", approved_by="SecArch")],
    )
    waivers = WaiverSet.from_file(path)

    assert len(waivers) == 1
    waiver = waivers.waivers[0]
    assert waiver.id == "WAIVER-0001"
    assert waiver.rule == "T-01"
    assert waiver.device == ("r1",)
    assert waiver.platforms == ("cisco_ios",)
    assert waiver.roles == ("access-*",)
    assert waiver.approved_by == "SecArch"
    assert not waiver.expired
    assert "CHG-1042" in waiver.describe()
    assert waiver.as_dict()["expired"] is False


def test_empty_and_missing_waivers_list_is_valid(tmp_path: Path) -> None:
    empty = tmp_path / "empty.yaml"
    empty.write_text("waivers: []\n", encoding="utf-8")
    assert len(WaiverSet.from_file(empty)) == 0

    blank = tmp_path / "blank.yaml"
    blank.write_text("", encoding="utf-8")
    assert len(WaiverSet.from_file(blank)) == 0


def test_missing_file_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError):
        WaiverSet.from_file(tmp_path / "nope.yaml")


def test_missing_required_keys_is_rejected(tmp_path: Path) -> None:
    path = write_waivers(tmp_path, [{"id": "W-1", "rule": "T-01", "expires": FUTURE}])
    with pytest.raises(WaiverError, match="reason"):
        WaiverSet.from_file(path)


def test_bad_expiry_date_is_rejected(tmp_path: Path) -> None:
    path = write_waivers(tmp_path, [waiver_mapping(expires="next-friday")])
    with pytest.raises(WaiverError, match="ISO date"):
        WaiverSet.from_file(path)


def test_duplicate_ids_are_rejected(tmp_path: Path) -> None:
    path = write_waivers(
        tmp_path,
        [waiver_mapping(), waiver_mapping(device="r2")],
    )
    with pytest.raises(WaiverError, match="duplicate waiver id"):
        WaiverSet.from_file(path)


def test_invalid_yaml_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "broken.yaml"
    path.write_text("waivers: [unclosed\n", encoding="utf-8")
    with pytest.raises(WaiverError, match="invalid YAML"):
        WaiverSet.from_file(path)


def test_defaults_cover_every_device_when_omitted() -> None:
    waiver = Waiver.from_mapping(waiver_mapping(device=None), index=1)

    assert waiver.device == ("*",)
    assert waiver.platforms == ("*",)
    assert waiver.roles == ("*",)
    assert waiver.covers("T-01", device="anything")
    assert waiver.covers("t-01", device="anything")


# --------------------------------------------------------------------------- #
# matching and expiry
# --------------------------------------------------------------------------- #
def test_rule_and_device_globs_are_case_insensitive() -> None:
    waivers = one_waiver(rule="cisco-*", device="access-sw-*")

    assert waivers.active_for("CISCO-TELNET-01", device="access-sw-01") is not None
    assert waivers.active_for("OTHER-01", device="access-sw-01") is None
    assert waivers.active_for("CISCO-TELNET-01", device="core-rtr-01") is None


def test_platform_and_role_narrow_the_waiver() -> None:
    waivers = one_waiver(platform="cisco_ios", role="access-*")

    assert waivers.active_for("T-01", device="r1", platform="cisco_ios", role="access-switch")
    assert waivers.active_for("T-01", device="r1", platform="cisco_xr", role="access-switch") is None
    # unknown identity cannot prove a narrowed waiver applies
    assert waivers.active_for("T-01", device="r1") is None


def test_waiver_is_inclusive_on_its_expiry_date() -> None:
    waiver = Waiver.from_mapping(waiver_mapping(expires=TODAY), index=1)
    waivers = WaiverSet((waiver,))

    assert waivers.active_for("T-01", device="r1", today=TODAY) is not None
    assert waivers.active_for("T-01", device="r1", today=TODAY + timedelta(days=1)) is None


def test_expired_waiver_is_listed_and_inactive() -> None:
    waivers = one_waiver(expires=YESTERDAY)

    assert waivers.active_for("T-01", device="r1") is None
    assert [w.id for w in waivers.expired()] == ["WAIVER-0001"]
    assert waivers.waivers[0].expired is True


# --------------------------------------------------------------------------- #
# checker integration
# --------------------------------------------------------------------------- #
CFG = "hostname r1\nline vty 0 4\n transport input telnet\n"


def test_covered_failure_becomes_waived_not_failed() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver())
    report = checker.check_text(CFG, device="r1")

    result = report.results[0]
    assert result.status is Status.WAIVED
    assert result.waived
    assert result.waiver_id == "WAIVER-0001"
    assert result.waiver_reason == "Migration tracked in CHG-1042"
    assert result.waiver_expires == FUTURE
    assert report.failed == ()
    assert report.compliant
    assert report.verdict == "COMPLIANT (1 waived)"
    # waived results are excluded from scoring denominators
    assert report.total == 0
    assert report.applicable
    assert report.score == 0


def test_partial_waiver_still_scores_the_evaluated_rules() -> None:
    passing = make_rule(id="T-02", pattern="^hostname r1$")
    checker = ComplianceChecker([make_rule(), passing], waivers=one_waiver())
    report = checker.check_text(CFG, device="r1")

    assert report.total == 1
    assert len(report.passed) == 1
    assert len(report.waived) == 1
    assert report.score == 100
    assert report.weighted_score == 100
    summary = AuditSummary(reports=(report,))
    assert summary.total == 1
    assert summary.waived == 1
    assert summary.failed == 0


def test_expired_waiver_does_not_suppress_the_finding() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver(expires=YESTERDAY))
    report = checker.check_text(CFG, device="r1")

    assert report.failed and report.results[0].status is Status.FAIL
    assert report.waived == ()
    assert not report.compliant


def test_waiver_for_another_device_does_not_suppress() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver(device="r2"))
    report = checker.check_text(CFG, device="r1")

    assert report.results[0].status is Status.FAIL


def test_passing_rule_is_never_marked_waived() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver())
    report = checker.check_text("hostname r1\ntransport input ssh\n", device="r1")

    assert report.results[0].status is Status.PASS
    assert report.waived == ()


def test_checker_without_waivers_is_unchanged() -> None:
    checker = ComplianceChecker([make_rule()])
    report = checker.check_text(CFG, device="r1")

    assert report.results[0].status is Status.FAIL
    assert report.waived == ()


# --------------------------------------------------------------------------- #
# alerts, remediation, reports and exit gate
# --------------------------------------------------------------------------- #
def test_notifier_ignores_waived_findings() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver())
    summary = AuditSummary(reports=(checker.check_text(CFG, device="r1"),))

    assert high_severity_findings(summary) == ()


def test_remediation_plan_ignores_waived_findings() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver())
    report = checker.check_text(CFG, device="r1")

    assert plan_device(report).blocks == ()


def test_report_shows_waivers_and_clears_the_gate() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver())
    report = checker.check_text(CFG, device="r1")
    summary = AuditSummary(reports=(report,))

    payload = json.loads(Reporter().to_json(summary, waivers=checker.waivers))
    assert payload["summary"]["rules_waived"] == 1
    assert payload["summary"]["rules_failed"] == 0
    assert payload["summary"]["exit_code"] == 0
    device = payload["devices"][0]
    assert device["rules_waived"] == 1
    assert device["rules_failed"] == 0
    assert device["verdict"] == "COMPLIANT (1 waived)"
    waived = device["waived_findings"][0]
    assert waived["id"] == "T-01"
    assert waived["waiver_id"] == "WAIVER-0001"
    assert waived["waiver_expires"] == FUTURE
    assert "CHG-1042" in waived["waiver_reason"]

    markdown = Reporter().to_markdown(summary, waivers=checker.waivers)
    assert "Rules waived (accepted risk) | 1" in markdown
    assert "## Waived findings" in markdown
    assert "WAIVER-0001" in markdown
    assert FUTURE in markdown
    assert "Expired waivers" not in markdown


def test_report_lists_expired_waivers_separately() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver(expires=YESTERDAY))
    report = checker.check_text(CFG, device="r1")
    summary = AuditSummary(reports=(report,))

    payload = json.loads(Reporter().to_json(summary, waivers=checker.waivers))
    assert payload["summary"]["rules_waived"] == 0
    assert payload["summary"]["rules_failed"] == 1
    assert payload["summary"]["exit_code"] == 1
    assert payload["expired_waivers"][0]["id"] == "WAIVER-0001"
    assert payload["expired_waivers"][0]["expired"] is True

    markdown = Reporter().to_markdown(summary, waivers=checker.waivers)
    assert "## Expired waivers" in markdown
    assert "WAIVER-0001" in markdown
    assert "## Waived findings" not in markdown


def test_markdown_is_ascii_safe() -> None:
    checker = ComplianceChecker([make_rule()], waivers=one_waiver())
    summary = AuditSummary(reports=(checker.check_text(CFG, device="r1"),))
    markdown = Reporter().to_markdown(summary, waivers=checker.waivers)
    markdown.encode("cp1252")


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
    (config_dir / "r1.cfg").write_text(
        "hostname r1\nline vty 0 4\n transport input telnet\n", encoding="utf-8"
    )
    rules = write_rules(tmp_path / "rules.yaml")
    argv = [
        "--offline",
        str(config_dir),
        "--rules",
        str(rules),
        "--no-diff",
        "--no-color",
        *extra,
    ]
    return main(argv)


def test_cli_exits_1_without_a_waiver(tmp_path: Path, capsys) -> None:
    code = run_cli(tmp_path, "--waivers", str(write_waivers(tmp_path, [])), "--quiet")

    assert code == 1
    output = capsys.readouterr().out
    assert "1/1 rules passed" not in output
    assert "0/1 rules passed" in output


def test_cli_exits_0_when_the_finding_is_waived(tmp_path: Path, capsys) -> None:
    waivers = write_waivers(tmp_path, [waiver_mapping()])
    report = tmp_path / "report.json"
    code = run_cli(
        tmp_path,
        "--waivers",
        str(waivers),
        "--quiet",
        "--report",
        str(report),
    )

    assert code == 0
    output = capsys.readouterr().out
    assert "1 waived" in output
    payload = json.loads(report.read_text(encoding="utf-8"))
    assert payload["summary"]["rules_waived"] == 1
    assert payload["summary"]["exit_code"] == 0
    assert payload["devices"][0]["waived_findings"][0]["waiver_id"] == "WAIVER-0001"


def test_cli_exits_1_when_the_waiver_expired(tmp_path: Path) -> None:
    waivers = write_waivers(tmp_path, [waiver_mapping(expires=YESTERDAY)])
    code = run_cli(tmp_path, "--waivers", str(waivers), "--quiet")

    assert code == 1


def test_cli_missing_waiver_file_is_a_config_error(tmp_path: Path, capsys) -> None:
    code = run_cli(tmp_path, "--waivers", str(tmp_path / "missing.yaml"))

    assert code == 2
    assert "waivers file not found" in capsys.readouterr().out


def test_cli_malformed_waiver_file_is_a_config_error(tmp_path: Path, capsys) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("waivers: [unclosed\n", encoding="utf-8")
    code = run_cli(tmp_path, "--waivers", str(bad))

    assert code == 2
    assert "invalid YAML" in capsys.readouterr().out
