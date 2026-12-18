"""Tests for platform-aware remediation (IOS / IOS-XR / Arista EOS)."""

from __future__ import annotations

import sys
from dataclasses import replace
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import ComplianceChecker, Rule, RuleType, Severity
from src.collector import CollectionError, Device, Inventory
from src.remediator import (
    ALLOWED_COMMANDS,
    EOS_COMMANDS,
    PLATFORM_ALLOWED_COMMANDS,
    XR_COMMANDS,
    FixState,
    FixStatus,
    Remediator,
    allowed_commands_for,
    plan_device,
    strip_boilerplate,
    validate_commands,
)

XR_RULE = Rule(
    id="XR-TEST",
    name="telnet server disabled",
    description="d",
    severity=Severity.HIGH,
    type=RuleType.MUST_CONTAIN,
    pattern=r"^telnet\s+ipv4\s+server\s+max-servers\s+0$",
    scope="global",
    platforms=("cisco_xr",),
    remediation=("configure", "telnet ipv4 server max-servers 0", "commit", "end"),
)

EOS_RULE = Rule(
    id="EOS-TEST",
    name="telnet server disabled",
    description="d",
    severity=Severity.HIGH,
    type=RuleType.MUST_CONTAIN,
    pattern=r"^management\s+ssh$",
    remediation=("configure terminal", "no management telnet", "management ssh", "end", "write memory"),
)


# --------------------------------------------------------------------------- #
# allowlists
# --------------------------------------------------------------------------- #
def test_xr_boilerplate_is_stripped() -> None:
    assert strip_boilerplate(
        ["configure", "telnet ipv4 server max-servers 0", "commit", "end"]
    ) == ("telnet ipv4 server max-servers 0",)


def test_platform_allowlists_exist_and_are_distinct() -> None:
    assert ALLOWED_COMMANDS
    assert XR_COMMANDS
    assert EOS_COMMANDS
    assert PLATFORM_ALLOWED_COMMANDS["cisco_xr"] is XR_COMMANDS
    assert PLATFORM_ALLOWED_COMMANDS["arista_eos"] is EOS_COMMANDS
    assert allowed_commands_for("cisco_ios") is ALLOWED_COMMANDS
    assert allowed_commands_for("") is ALLOWED_COMMANDS
    assert allowed_commands_for("unknown_os") is ALLOWED_COMMANDS


def test_xr_command_is_accepted_only_on_xr() -> None:
    accepted, reason = validate_commands(
        ["telnet ipv4 server max-servers 0"], platform="cisco_xr"
    )
    assert reason == ""
    assert accepted == ("telnet ipv4 server max-servers 0",)

    rejected, reason = validate_commands(
        ["telnet ipv4 server max-servers 0"], platform="cisco_ios"
    )
    assert rejected == ()
    assert "allowlist" in reason


def test_ios_vty_command_is_not_allowed_on_xr() -> None:
    accepted, reason = validate_commands(["line vty 0 15"], platform="cisco_xr")
    assert accepted == ()
    assert "allowlist" in reason


def test_eos_management_commands_are_accepted_on_eos_only() -> None:
    accepted, reason = validate_commands(
        ["management ssh", "no management telnet"], platform="arista_eos"
    )
    assert reason == ""
    assert accepted == ("management ssh", "no management telnet")

    rejected, reason = validate_commands(["management ssh"], platform="cisco_ios")
    assert rejected == ()
    assert "allowlist" in reason


def test_eos_accepts_ios_style_commands_too() -> None:
    accepted, reason = validate_commands(
        ["line vty 0 15", "transport input ssh"], platform="arista_eos"
    )
    assert reason == ""
    assert accepted == ("line vty 0 15", "transport input ssh")


def test_destructive_guard_applies_on_every_platform() -> None:
    for platform in ("cisco_ios", "arista_eos", "cisco_xr"):
        accepted, reason = validate_commands(["reload in 5"], platform=platform)
        assert accepted == ()
        assert "destructive" in reason


# --------------------------------------------------------------------------- #
# planning
# --------------------------------------------------------------------------- #
def test_xr_rule_is_ready_when_the_report_knows_its_platform() -> None:
    checker = ComplianceChecker([XR_RULE])
    report = checker.check_text("hostname xr1\n", device="xr1", platform="cisco_xr")

    plan = plan_device(report)
    assert plan.blocks[0].state is FixState.READY
    assert plan.commands == ("telnet ipv4 server max-servers 0",)


def test_xr_rule_is_rejected_when_platform_is_unknown() -> None:
    # Unrestricted rule (no platform selector) so it runs with an unknown platform.
    checker = ComplianceChecker([replace(XR_RULE, platforms=("*",))])
    report = checker.check_text("hostname xr1\n", device="xr1")

    plan = plan_device(report)
    assert plan.blocks[0].state is FixState.REJECTED
    assert "allowlist" in plan.blocks[0].reason


def test_eos_rule_is_ready_on_eos() -> None:
    checker = ComplianceChecker([EOS_RULE])
    report = checker.check_text("hostname sw1\n", device="sw1", platform="arista_eos")

    plan = plan_device(report)
    assert plan.blocks[0].state is FixState.READY
    assert plan.commands == ("no management telnet", "management ssh")


def test_shipped_xr_rule_plans_cleanly_on_xr() -> None:
    checker = ComplianceChecker.from_rules_file()
    report = checker.check_text(
        "hostname core-xr-01\ntelnet ipv4 server max-servers 0\n",
        device="core-xr-01",
        platform="cisco_xr",
    )
    xr_result = next(r for r in report.results if r.rule.id == "CISCO-XR-TELNET-01")
    # Rule passes here, so nothing to fix; force the failing case.
    assert xr_result.passed
    failing = checker.check_text(
        "hostname core-xr-01\n", device="core-xr-01", platform="cisco_xr"
    )
    plan = plan_device(failing, platform="cisco_xr")
    block = next(b for b in plan.blocks if b.rule_id == "CISCO-XR-TELNET-01")
    assert block.state is FixState.READY
    assert block.commands == ("telnet ipv4 server max-servers 0",)


# --------------------------------------------------------------------------- #
# applying to a fake IOS-XR device
# --------------------------------------------------------------------------- #
class FakeXrDevice:
    def __init__(self) -> None:
        self.lines = ["hostname xr1"]
        self.log = {"pushed": [], "commits": 0, "save_config_calls": 0, "connects": 0}

    def connection(self, **kwargs):  # noqa: ARG002
        device = self
        log = self.log
        log["connects"] = int(log["connects"]) + 1

        class Connection:
            committed = False

            def send_config_set(self, commands, **kwargs):  # noqa: ARG002
                log["pushed"].append(list(commands))
                for line in commands:
                    if line not in device.lines:
                        device.lines.append(line)
                return "ok\n"

            def commit(self):
                log["commits"] = int(log["commits"]) + 1
                self.committed = True
                return "commit complete\n"

            def save_config(self):
                log["save_config_calls"] = int(log["save_config_calls"]) + 1
                raise NotImplementedError

            def send_command(self, command, **kwargs):  # noqa: ARG002
                return "xr1#" + command + "\n" + "\n".join(device.lines) + "\nxr1#"

            def check_enable_mode(self):
                return True

            def enable(self):
                pass

            def disconnect(self):
                pass

        return Connection()


def test_xr_apply_commits_and_does_not_call_save_config(tmp_path: Path) -> None:
    fake = FakeXrDevice()
    checker = ComplianceChecker([XR_RULE])
    report = checker.check_text("hostname xr1\n", device="xr1", platform="cisco_xr")
    plan = plan_device(report)
    inventory = Inventory(
        devices=(Device(name="xr1", host="192.0.2.50", platform="cisco_xr"),)
    )
    remediator = Remediator(
        inventory,
        rules=checker.rules,
        backup_dir=tmp_path,
        connect_factory=fake.connection,
    )

    result = remediator.apply((plan,)).results[0]

    assert result.status is FixStatus.APPLIED
    assert fake.log["commits"] == 1
    assert fake.log["save_config_calls"] == 0
    assert fake.log["pushed"] == [["telnet ipv4 server max-servers 0"]]
    assert result.verified is True
    assert list(tmp_path.glob("*.cfg"))  # pre-change backup written


def test_xr_commit_failure_fails_the_device(tmp_path: Path) -> None:
    fake = FakeXrDevice()
    original = fake.connection

    def broken_commit(**kwargs):
        connection = original(**kwargs)

        def commit():
            raise CollectionError("commit aborted: other commit in progress")

        connection.commit = commit
        return connection

    checker = ComplianceChecker([XR_RULE])
    report = checker.check_text("hostname xr1\n", device="xr1", platform="cisco_xr")
    inventory = Inventory(
        devices=(Device(name="xr1", host="192.0.2.50", platform="cisco_xr"),)
    )
    remediator = Remediator(
        inventory,
        rules=checker.rules,
        backup_dir=tmp_path,
        connect_factory=broken_commit,
    )
    result = remediator.apply((plan_device(report),)).results[0]

    assert result.status is FixStatus.FAILED
    assert "commit failed" in result.message
    assert "other commit in progress" in result.message


def test_plan_device_platform_argument_overrides_report() -> None:
    checker = ComplianceChecker([replace(XR_RULE, platforms=("*",))])
    report = checker.check_text("hostname xr1\n", device="xr1")

    assert plan_device(report).blocks[0].state is FixState.REJECTED
    assert plan_device(report, platform="cisco_xr").blocks[0].state is FixState.READY
