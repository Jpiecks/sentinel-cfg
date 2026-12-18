"""Tests for SARIF 2.1.0 output (GitHub code scanning)."""

from __future__ import annotations

import json
import sys
from datetime import date, datetime, timedelta
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import (
    AuditSummary,
    ComplianceChecker,
    Rule,
    RuleType,
    Severity,
)
from src.reporter import SARIF_VERSION, Reporter
from src.waivers import Waiver, WaiverSet

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"

RULES = (
    Rule(
        id="HIGH-01",
        name="telnet disabled",
        description="VTY must use SSH",
        severity=Severity.HIGH,
        type=RuleType.MUST_CONTAIN,
        pattern=r"^transport input ssh$",
        remediation=("configure terminal", "transport input ssh", "end"),
    ),
    Rule(
        id="MED-01",
        name="no ip http server",
        description="HTTP server must be off",
        severity=Severity.MEDIUM,
        type=RuleType.MUST_CONTAIN,
        pattern=r"^no ip http server$",
        remediation=("configure terminal", "no ip http server", "end"),
    ),
    Rule(
        id="LOW-01",
        name="ntp server",
        description="NTP configured",
        severity=Severity.LOW,
        type=RuleType.MUST_CONTAIN,
        pattern=r"^ntp server \S+$",
    ),
)


def summary_for(*, device: str = "r1", text: str = "hostname r1\n", waivers=None, rules=RULES) -> AuditSummary:
    checker = ComplianceChecker(rules, waivers=waivers)
    return AuditSummary(reports=(checker.check_text(text, device=device, source="samples/r1.cfg"),))


def run_doc(summary: AuditSummary, **kwargs) -> dict:
    payload = Reporter().build_sarif(summary, generated=datetime(2026, 1, 2, 3, 4, 5), **kwargs)
    return payload


# --------------------------------------------------------------------------- #
# document structure
# --------------------------------------------------------------------------- #
def test_sarif_document_has_required_top_level_shape() -> None:
    doc = run_doc(summary_for())

    assert doc["version"] == SARIF_VERSION == "2.1.0"
    assert "sarif-2.1.0" in doc["$schema"]
    assert isinstance(doc["runs"], list) and len(doc["runs"]) == 1

    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "net-compliance-bot"
    assert driver["version"]
    assert isinstance(driver["rules"], list)
    assert isinstance(run["results"], list)


def test_only_failing_rules_are_emitted_as_results() -> None:
    # transport input ssh is missing, no ip http server is missing, ntp missing too
    doc = run_doc(summary_for())
    results = doc["runs"][0]["results"]

    assert {r["ruleId"] for r in results} == {"HIGH-01", "MED-01", "LOW-01"}
    driver = doc["runs"][0]["tool"]["driver"]
    assert [r["id"] for r in driver["rules"]] == ["HIGH-01", "MED-01", "LOW-01"]


def test_passing_rule_does_not_produce_a_result() -> None:
    text = "hostname r1\ntransport input ssh\nno ip http server\nntp server 192.0.2.1\n"
    doc = run_doc(summary_for(text=text))

    assert doc["runs"][0]["results"] == []
    assert doc["runs"][0]["tool"]["driver"]["rules"] == []


def test_rule_index_points_at_driver_rule() -> None:
    doc = run_doc(summary_for())
    run = doc["runs"][0]
    rules = run["tool"]["driver"]["rules"]

    for result in run["results"]:
        assert 0 <= result["ruleIndex"] < len(rules)
        assert rules[result["ruleIndex"]]["id"] == result["ruleId"]


def test_severity_maps_to_sarif_levels() -> None:
    doc = run_doc(summary_for())
    by_id = {r["ruleId"]: r for r in doc["runs"][0]["results"]}

    assert by_id["HIGH-01"]["level"] == "error"
    assert by_id["MED-01"]["level"] == "warning"
    assert by_id["LOW-01"]["level"] == "note"

    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}
    assert rules["HIGH-01"]["defaultConfiguration"]["level"] == "error"
    assert rules["LOW-01"]["defaultConfiguration"]["level"] == "note"


def test_rule_descriptor_contains_description_and_remediation() -> None:
    doc = run_doc(summary_for())
    rules = {r["id"]: r for r in doc["runs"][0]["tool"]["driver"]["rules"]}

    high = rules["HIGH-01"]
    assert high["name"] == "HIGH-01"
    assert high["shortDescription"]["text"] == "telnet disabled"
    assert high["fullDescription"]["text"] == "VTY must use SSH"
    assert "transport input ssh" in high["help"]["text"]
    assert high["properties"]["severity"] == "HIGH"
    assert high["properties"]["type"] == "must_contain"


def test_result_message_contains_device_rule_and_details() -> None:
    doc = run_doc(summary_for())
    high = next(r for r in doc["runs"][0]["results"] if r["ruleId"] == "HIGH-01")

    message = high["message"]["text"]
    assert "[r1]" in message
    assert "telnet disabled" in message
    assert high["properties"]["device"] == "r1"
    assert high["properties"]["remediation"] == [
        "configure terminal",
        "transport input ssh",
        "end",
    ]


def test_offline_location_uses_the_config_file() -> None:
    doc = run_doc(summary_for())
    location = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]

    assert location["artifactLocation"]["uri"] == "samples/r1.cfg"
    assert location["region"]["startLine"] == 1


def test_live_location_uses_a_synthetic_device_uri() -> None:
    checker = ComplianceChecker(RULES)
    report = checker.check_text("hostname edge1\n", device="edge1", source="")
    doc = run_doc(AuditSummary(reports=(report,)))
    location = doc["runs"][0]["results"][0]["locations"][0]["physicalLocation"]

    assert location["artifactLocation"]["uri"] == "device/edge1.cfg"


def test_fingerprint_is_stable_and_device_specific() -> None:
    first = run_doc(summary_for(device="r1"))
    again = run_doc(summary_for(device="r1"))
    other = run_doc(summary_for(device="r2"))

    assert first["runs"][0]["results"][0]["partialFingerprints"] == again["runs"][0]["results"][0][
        "partialFingerprints"
    ]
    assert first["runs"][0]["results"][0]["partialFingerprints"] != other["runs"][0]["results"][0][
        "partialFingerprints"
    ]
    fingerprint = next(iter(first["runs"][0]["results"][0]["partialFingerprints"].values()))
    assert len(fingerprint) == 16
    assert all(c in "0123456789abcdef" for c in fingerprint)


def test_run_properties_summarize_the_audit() -> None:
    doc = run_doc(summary_for(), mode="offline audit", fail_on=Severity.HIGH)
    props = doc["runs"][0]["properties"]

    assert props["mode"] == "offline audit"
    assert props["generated_at"] == "2026-01-02T03:04:05"
    assert props["exit_code"] == 1
    assert props["fail_on"] == "HIGH"
    assert props["devices"] == 1
    assert props["rules_failed"] == 3
    assert props["rules_passed"] == 0
    assert props["applicable_devices"] == 1


def test_gate_not_tripped_sets_exit_code_zero() -> None:
    # only MEDIUM and lower fail here -> HIGH gate passes
    rules = RULES[1:]
    doc = run_doc(summary_for(rules=rules), fail_on=Severity.HIGH)

    assert doc["runs"][0]["properties"]["exit_code"] == 0
    assert doc["runs"][0]["results"]  # findings still reported


# --------------------------------------------------------------------------- #
# waivers
# --------------------------------------------------------------------------- #
def test_waived_finding_is_emitted_with_a_suppression() -> None:
    waiver = Waiver.from_mapping(
        {
            "id": "W-1",
            "rule": "HIGH-01",
            "device": "r1",
            "reason": "legacy device, replacement scheduled",
            "expires": (date.today() + timedelta(days=30)).isoformat(),
        },
        index=1,
    )
    summary = summary_for(waivers=WaiverSet((waiver,)))
    doc = run_doc(summary)
    results = {r["ruleId"]: r for r in doc["runs"][0]["results"]}

    waived = results["HIGH-01"]
    assert waived["suppressions"] == [
        {
            "kind": "external",
            "status": "accepted",
            "justification": (
                f"waiver W-1 until {(date.today() + timedelta(days=30)).isoformat()}: "
                "legacy device, replacement scheduled"
            ),
        }
    ]
    assert waived["properties"]["waiver_id"] == "W-1"
    assert "suppressions" not in results["MED-01"]


# --------------------------------------------------------------------------- #
# serialization and files
# --------------------------------------------------------------------------- #
def test_sarif_text_is_valid_json_and_ascii_safe() -> None:
    text = Reporter().to_sarif(summary_for())

    assert json.loads(text)["version"] == "2.1.0"
    assert text.endswith("\n")
    text.encode("ascii")  # cp1252 consoles and ASCII-only pipelines


def test_write_sarif_creates_a_stamped_file_in_report_dir(tmp_path: Path) -> None:
    path = Reporter(tmp_path).write_sarif(
        summary_for(),
        generated=datetime(2026, 1, 2, 3, 4, 5),
    )

    assert path == tmp_path / "audit_20260102_030405.sarif"
    assert json.loads(path.read_text(encoding="utf-8"))["version"] == "2.1.0"


def test_write_sarif_accepts_an_explicit_file_and_avoids_overwrite(tmp_path: Path) -> None:
    when = datetime(2026, 1, 2, 3, 4, 5)
    reporter = Reporter(tmp_path)

    first = reporter.write_sarif(summary_for(), generated=when, path=tmp_path / "out.sarif")
    second = reporter.write_sarif(summary_for(), generated=when, path=tmp_path / "out.sarif")

    assert first == tmp_path / "out.sarif"
    assert second == tmp_path / "out-1.sarif"


# --------------------------------------------------------------------------- #
# CLI wiring
# --------------------------------------------------------------------------- #
def run_cli(tmp_path: Path, *extra: str) -> int:
    from src.main import main

    config_dir = tmp_path / "configs"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "r1.cfg").write_text("hostname r1\ntransport input ssh\n", encoding="utf-8")
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        yaml.safe_dump(
            {
                "rules": [
                    {
                        "id": "T-01",
                        "name": "telnet disabled",
                        "description": "d",
                        "severity": "HIGH",
                        "type": "must_contain",
                        "pattern": "^no ip http server$",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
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


def test_cli_sarif_flag_writes_a_file_and_reports_it(tmp_path: Path, capsys) -> None:
    target = tmp_path / "results.sarif"
    code = run_cli(tmp_path, "--sarif", str(target))

    assert code == 1
    assert target.is_file()
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"][0]["ruleId"] == "T-01"
    assert "sarif: results.sarif" in capsys.readouterr().out


def test_cli_sarif_without_path_uses_default_report_dir(tmp_path: Path, monkeypatch, capsys) -> None:
    import src.main as main_mod

    monkeypatch.setattr(main_mod, "DEFAULT_REPORT_DIR", tmp_path / "reports")
    code = run_cli(tmp_path, "--sarif")

    assert code == 1
    written = list((tmp_path / "reports").glob("audit_*.sarif"))
    assert len(written) == 1
    assert written[0].name in capsys.readouterr().out


def test_cli_sarif_exit_code_unchanged_for_compliant_config(tmp_path: Path, capsys) -> None:
    from src.main import main

    config_dir = tmp_path / "configs"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "r1.cfg").write_text("no ip http server\n", encoding="utf-8")
    rules = tmp_path / "rules.yaml"
    rules.write_text(
        yaml.safe_dump(
            {
                "rules": [
                    {
                        "id": "T-01",
                        "name": "http disabled",
                        "description": "d",
                        "severity": "HIGH",
                        "type": "must_contain",
                        "pattern": "^no ip http server$",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    target = tmp_path / "ok.sarif"
    code = main(
        [
            "--offline",
            str(config_dir),
            "--rules",
            str(rules),
            "--no-diff",
            "--no-color",
            "--quiet",
            "--sarif",
            str(target),
        ]
    )

    assert code == 0
    assert json.loads(target.read_text(encoding="utf-8"))["runs"][0]["results"] == []
    assert "sarif: ok.sarif" in capsys.readouterr().out

