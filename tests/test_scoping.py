"""Tests for per-device rule scoping (``platform`` / ``role`` selectors).

The point of these tests is that a rule written for one platform or role never
produces a finding on another device, and that a skipped rule is never counted
as a pass or hidden from reports.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import (
    AuditSummary,
    ComplianceChecker,
    Rule,
    RuleError,
    RuleType,
    Selector,
    Severity,
)
from src.collector import ConfigSource, Inventory
from src.notifier import high_severity_findings
from src.remediator import plan_device
from src.reporter import Reporter

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"

XR_CONFIG = (
    "hostname core-xr-01\n"
    "telnet ipv4 server max-servers 0\n"
    "ntp server 192.0.2.10\n"
)


def rule(**overrides) -> Rule:
    defaults = {
        "id": "T-01",
        "name": "test",
        "description": "d",
        "severity": Severity.HIGH,
        "type": RuleType.MUST_CONTAIN,
        "pattern": "transport input ssh",
    }
    defaults.update(overrides)
    return Rule(**defaults)


def mapping(**overrides) -> dict:
    raw = {
        "id": "T-01",
        "name": "test",
        "description": "d",
        "severity": "HIGH",
        "type": "must_contain",
        "pattern": "^transport input ssh$",
    }
    raw.update(overrides)
    return raw


@pytest.fixture(scope="module")
def checker() -> ComplianceChecker:
    return ComplianceChecker.from_rules_file()


# --------------------------------------------------------------------------- #
# selector matching
# --------------------------------------------------------------------------- #
def test_unscoped_rule_applies_to_everything() -> None:
    r = rule()

    assert r.applies_to(platform="cisco_ios", role="core-router")
    assert r.applies_to(platform="arista_eos", role="anything")
    # no identity at all (offline sample, no inventory) still applies
    assert r.applies_to()
    assert r.targeting == ""


def test_platform_selector_matches_only_that_platform() -> None:
    r = rule(platforms=("cisco_xr",))

    assert r.applies_to(platform="cisco_xr")
    assert not r.applies_to(platform="cisco_ios")
    assert r.targeting == "platform=cisco_xr"


def test_role_selector_supports_globs_and_comma_separators() -> None:
    from_mapping = Rule.from_mapping(mapping(role="access-*, dist-*"), index=1)

    assert from_mapping.roles == ("access-*", "dist-*")
    assert from_mapping.applies_to(role="access-switch")
    assert from_mapping.applies_to(role="dist-core")
    assert not from_mapping.applies_to(role="core-router")


def test_platform_accepts_a_list_too() -> None:
    r = Rule.from_mapping(mapping(platform=["cisco_ios", "cisco_xe"]), index=1)
    assert r.platforms == ("cisco_ios", "cisco_xe")
    assert r.applies_to(platform="cisco_xe")
    assert not r.applies_to(platform="cisco_xr")


def test_exclude_removes_matching_devices() -> None:
    r = Rule.from_mapping(mapping(role="access-*", exclude="access-lab-*"), index=1)

    assert r.applies_to(role="access-switch")
    assert not r.applies_to(role="access-lab-switch")
    assert not r.applies_to(role="dist-core")  # role itself does not match access-*


def test_unknown_identity_skips_a_narrowed_rule() -> None:
    r = rule(roles=("access-*",))
    assert not r.applies_to()
    assert not r.applies_to(platform="cisco_ios")


def test_unknown_attribute_does_not_match_a_narrowed_selector() -> None:
    r = rule(platforms=("cisco_xr",))
    # role known but platform unknown: the platform selector still cannot be proven.
    assert not r.applies_to(role="core-router")


def test_invalid_selector_type_is_rejected() -> None:
    with pytest.raises(RuleError, match="platform"):
        Rule.from_mapping(mapping(platform=123), index=1)


def test_selector_is_hashable_and_describes_itself() -> None:
    a = Selector(platforms=("cisco_ios",), roles=("access-*",))
    b = Selector(platforms=("cisco_ios",), roles=("access-*",))
    assert a == b
    assert hash(a) == hash(b)
    assert a.describe() == "platform=cisco_ios role=access-*"


# --------------------------------------------------------------------------- #
# evaluation outcome
# --------------------------------------------------------------------------- #
def test_skipped_rule_is_visible_but_not_a_finding() -> None:
    r = rule(
        id="XR-01",
        type=RuleType.MUST_CONTAIN,
        pattern="^telnet ipv4 server max-servers 0$",
        platforms=("cisco_xr",),
    )
    c = ComplianceChecker([r])

    report = c.check_text("hostname r1\n", device="r1", platform="cisco_ios", role="core-router")

    assert len(report.results) == 1
    result = report.results[0]
    assert result.skipped
    assert not result.passed
    assert report.failed == ()
    assert report.compliant
    assert report.total == 0
    assert not report.applicable
    assert report.verdict == "NO APPLICABLE RULES"
    assert len(report.skipped) == 1
    assert "cisco_xr" in result.details
    assert "platform cisco_ios" in result.details


def test_skipped_rule_does_not_lower_the_score() -> None:
    ios_rule = rule(id="IOS-01", pattern="^hostname ", platforms=("cisco_ios",))
    xr_rule = rule(id="XR-01", pattern="^telnet ipv4 server max-servers 0$", platforms=("cisco_xr",))
    c = ComplianceChecker([ios_rule, xr_rule])

    report = c.check_text("hostname r1\n", device="r1", platform="cisco_ios")

    assert report.total == 1
    assert len(report.passed) == 1
    assert report.failed == ()
    assert report.score == 100
    assert report.weighted_score == 100
    assert report.compliant
    assert [r.rule.id for r in report.skipped] == ["XR-01"]


def test_applicable_rules_filters_by_platform_and_role() -> None:
    c = ComplianceChecker(
        [
            rule(id="ALL-01"),
            rule(id="XR-01", platforms=("cisco_xr",)),
            rule(id="ACCESS-01", roles=("access-*",)),
        ]
    )

    assert {r.id for r in c.applicable_rules(platform="cisco_ios", role="access-switch")} == {
        "ALL-01",
        "ACCESS-01",
    }
    assert {r.id for r in c.applicable_rules(platform="cisco_xr", role="core")} == {
        "ALL-01",
        "XR-01",
    }
    assert {r.id for r in c.applicable_rules()} == {"ALL-01"}


def test_summary_excludes_not_applicable_devices_from_compliance() -> None:
    xr_rule = rule(
        id="XR-01", pattern="^telnet ipv4 server max-servers 0$", platforms=("cisco_xr",)
    )
    c = ComplianceChecker([xr_rule])
    xr_ok = c.check_text("telnet ipv4 server max-servers 0\n", device="xr", platform="cisco_xr")
    ios_nothing = c.check_text("hostname r1\n", device="ios", platform="cisco_ios")

    summary = AuditSummary(reports=(xr_ok, ios_nothing))

    assert len(summary.compliant_devices) == 1
    assert len(summary.audited_devices) == 1
    assert summary.skipped == 1
    assert summary.total == 1


def test_shipped_rules_scope_the_xr_rule_and_keep_samples_unchanged(
    checker: ComplianceChecker,
) -> None:
    xr_rules = [r for r in checker.rules if r.id == "CISCO-XR-TELNET-01"]
    assert len(xr_rules) == 1
    rule_obj = xr_rules[0]
    assert rule_obj.platforms == ("cisco_xr",)
    assert rule_obj.applies_to(platform="cisco_xr")
    assert not rule_obj.applies_to(platform="cisco_ios")

    reports = {p.stem: checker.check_file(p) for p in sorted(SAMPLES.glob("*.cfg"))}
    assert reports["access-sw-01"].score == 100
    assert reports["core-rtr-01"].score == 0
    assert reports["core-rtr-01"].failed
    assert [r.rule.id for r in reports["core-rtr-01"].skipped] == ["CISCO-XR-TELNET-01"]

    summary = AuditSummary(reports=tuple(reports.values()))
    assert summary.passed == 5
    assert summary.failed == 5
    assert summary.skipped == 2


def test_xr_rule_passes_on_an_xr_device_with_the_setting(checker: ComplianceChecker) -> None:
    report = checker.check_text(XR_CONFIG, device="core-xr-01", platform="cisco_xr")
    xr_rule = next(r for r in report.results if r.rule.id == "CISCO-XR-TELNET-01")
    assert xr_rule.passed
    # the IOS rules are skipped on an XR device? No: they are unrestricted in the
    # shipped file, so they still run and are judged on their own patterns.
    assert any(not r.skipped for r in report.results if r.rule.id != "CISCO-XR-TELNET-01")


# --------------------------------------------------------------------------- #
# reporting / alerting / remediation interaction
# --------------------------------------------------------------------------- #
def test_report_payload_and_markdown_include_skipped_rules(checker: ComplianceChecker) -> None:
    reports = tuple(checker.check_file(p) for p in sorted(SAMPLES.glob("*.cfg")))
    summary = AuditSummary(reports=reports)

    payload = json.loads(Reporter().to_json(summary))
    assert payload["summary"]["rules_skipped"] == 2
    assert payload["summary"]["applicable_devices"] == 2
    devices = {d["device"]: d for d in payload["devices"]}
    skipped = devices["access-sw-01"]["skipped_rules"]
    assert skipped[0]["id"] == "CISCO-XR-TELNET-01"
    assert "cisco_xr" in skipped[0]["reason"]

    markdown = Reporter().to_markdown(summary)
    assert "Rules skipped (device selector) | 2" in markdown
    assert "Rules not applicable to the device" in markdown
    assert "CISCO-XR-TELNET-01" in markdown


def test_notifier_ignores_a_skipped_high_rule() -> None:
    r = rule(id="XR-01", pattern="^telnet ipv4 server max-servers 0$", platforms=("cisco_xr",))
    c = ComplianceChecker([r])
    report = c.check_text("hostname r1\n", device="r1", platform="cisco_ios")
    summary = AuditSummary(reports=(report,))

    assert high_severity_findings(summary) == ()


def test_remediation_plan_ignores_skipped_rules() -> None:
    r = rule(
        id="XR-01",
        pattern="^telnet ipv4 server max-servers 0$",
        platforms=("cisco_xr",),
        remediation=("configure", "telnet ipv4 server max-servers 0"),
    )
    c = ComplianceChecker([r])
    report = c.check_text("hostname r1\n", device="r1", platform="cisco_ios")

    assert plan_device(report).blocks == ()


def test_config_source_carries_platform_and_role() -> None:
    source = ConfigSource(device="r1", text="hostname r1\n", origin="x", platform="cisco_ios", role="core-router")
    assert source.platform == "cisco_ios"
    assert source.role == "core-router"


def test_inventory_select_filters_by_platform_and_role() -> None:
    inventory = Inventory.load()

    assert {d.name for d in inventory.select(platform="cisco_ios")} == {
        "core-rtr-01",
        "access-sw-01",
    }
    assert {d.name for d in inventory.select(role="access-*")} == {"access-sw-01"}
    assert inventory.select(platform="cisco_xr") == ()
