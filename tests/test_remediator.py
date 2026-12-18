"""Tests for the safe auto-remediation engine.

No network: a fake device records every command and simulates just enough of
the IOS config model to prove that a push changes the audit outcome.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import ComplianceChecker, Rule, RuleType, Severity
from src.collector import CollectionError, Inventory
from src.remediator import (
    ALLOWED_COMMANDS,
    DESTRUCTIVE,
    PLACEHOLDER,
    FixState,
    FixStatus,
    Remediator,
    plan_device,
    strip_boilerplate,
    validate_commands,
)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"
CORE = (SAMPLES / "core-rtr-01.cfg").read_text(encoding="utf-8")
SWITCH = (SAMPLES / "access-sw-01.cfg").read_text(encoding="utf-8")


@pytest.fixture(scope="module")
def checker() -> ComplianceChecker:
    return ComplianceChecker.from_rules_file()


# --------------------------------------------------------------------------- #
# command validation (the safety boundary)
# --------------------------------------------------------------------------- #
def test_boilerplate_is_removed() -> None:
    assert strip_boilerplate(
        ["configure terminal", "line vty 0 15", "transport input ssh", "end", "write memory"]
    ) == ("line vty 0 15", "transport input ssh")


def test_allowlisted_commands_pass() -> None:
    accepted, reason = validate_commands(
        ["line vty 0 15", "transport input ssh", "ip ssh version 2", "service password-encryption"]
    )
    assert reason == ""
    assert accepted == (
        "line vty 0 15",
        "transport input ssh",
        "ip ssh version 2",
        "service password-encryption",
    )


@pytest.mark.parametrize(
    "command",
    ["reload in 5", "write erase", "no username admin", "no interface gi0/1", "erase startup-config"],
)
def test_destructive_commands_are_rejected(command: str) -> None:
    accepted, reason = validate_commands([command])
    assert accepted == ()
    assert reason


def test_unknown_command_is_rejected() -> None:
    accepted, reason = validate_commands(["ip domain-name example.com"])
    assert accepted == ()
    assert "allowlist" in reason


def test_nothing_bulk_cannot_sneak_in() -> None:
    """An allowlisted line followed by a hostile one rejects the whole block."""
    accepted, reason = validate_commands(["ip ssh version 2", "alias exec x reload"])
    assert accepted == ()
    assert reason


def test_destructive_list_is_not_accidentally_empty() -> None:
    assert DESTRUCTIVE
    assert ALLOWED_COMMANDS


def test_placeholder_detection() -> None:
    assert PLACEHOLDER.search("enable secret 9 <TYPE9_HASH>")
    assert not PLACEHOLDER.search("ntp server 192.0.2.10 prefer")


# --------------------------------------------------------------------------- #
# planning
# --------------------------------------------------------------------------- #
def test_plan_marks_placeholder_rules_manual(checker: ComplianceChecker) -> None:
    report = checker.check_text(CORE, device="core-rtr-01")
    plan = plan_device(report, endpoint="192.0.2.1:22")

    states = {block.rule_id: block.state for block in plan.blocks}
    assert states["CISCO-TELNET-01"] is FixState.READY
    assert states["CISCO-NTP-01"] is FixState.READY
    assert states["CISCO-ENABLE-SECRET-01"] is FixState.MANUAL
    assert states["CISCO-SSH-V2-01"] is FixState.READY
    assert states["CISCO-PWD-ENCRYPT-01"] is FixState.READY

    assert [b.rule_id for b in plan.manual] == ["CISCO-ENABLE-SECRET-01"]
    assert "TYPE9_HASH" in plan.manual[0].reason


def test_plan_for_compliant_device_is_empty(checker: ComplianceChecker) -> None:
    plan = plan_device(checker.check_text(SWITCH, device="access-sw-01"))
    assert plan.blocks == ()
    assert plan.actionable is False


def test_plan_deduplicates_shared_commands() -> None:
    shared = ("ip ssh version 2",)
    rule_a = Rule(
        id="A", name="a", description="d", severity=Severity.HIGH,
        type=RuleType.MUST_CONTAIN, pattern="x", remediation=shared,
    )
    rule_b = Rule(
        id="B", name="b", description="d", severity=Severity.HIGH,
        type=RuleType.MUST_CONTAIN, pattern="y", remediation=shared,
    )
    checker = ComplianceChecker([rule_a, rule_b])
    plan = plan_device(checker.check_text("nothing\n", device="d"))
    assert plan.commands == ("ip ssh version 2",)


def test_block_rejected_when_a_rule_is_tampered_with() -> None:
    rule = Rule(
        id="EVIL", name="evil", description="d", severity=Severity.HIGH,
        type=RuleType.MUST_CONTAIN, pattern="x",
        remediation=("configure terminal", "reload in 1", "end", "write memory"),
    )
    checker = ComplianceChecker([rule])
    plan = plan_device(checker.check_text("nothing\n", device="d"))
    block = plan.blocks[0]

    assert block.state is FixState.REJECTED
    assert "reload" in block.reason
    assert plan.actionable is False


# --------------------------------------------------------------------------- #
# applying, against a fake device
# --------------------------------------------------------------------------- #
class FakeDevice:
    """Just enough IOS semantics: section children replace their sibling."""

    def __init__(self, config: str) -> None:
        self.lines = config.splitlines()
        self.log: dict[str, object] = {"pushed": [], "saved": 0, "connects": 0, "disconnects": 0}

    def apply(self, commands: list[str]) -> None:
        for command in commands:
            if command.startswith("line vty"):
                continue  # the sample already has a vty block
            head = " ".join(command.split()[:2])
            self.lines = [
                line
                for line in self.lines
                if not line.startswith(head) and not line.strip().startswith(head)
            ]
            self.lines.append(command)

    def config(self) -> str:
        return "\n".join(self.lines) + "\n"

    def connection(self, **kwargs):  # noqa: ARG002 - netmiko connection params
        device = self
        log = self.log
        log["connects"] = int(log["connects"]) + 1

        class Connection:
            def send_config_set(self, commands, **kwargs):  # noqa: ARG002
                log["pushed"].append(list(commands))
                device.apply(list(commands))
                return "ok\n"

            def save_config(self):
                log["saved"] = int(log["saved"]) + 1
                return "OK"

            def send_command(self, command, **kwargs):  # noqa: ARG002
                return f"core#{command}\n{device.config()}core#"

            def check_enable_mode(self):
                return True

            def enable(self):
                pass

            def disconnect(self):
                log["disconnects"] = int(log["disconnects"]) + 1

        return Connection()


@pytest.fixture
def fake_device() -> FakeDevice:
    return FakeDevice(CORE)


def test_dry_run_never_connects(
    checker: ComplianceChecker, fake_device: FakeDevice, tmp_path: Path
) -> None:
    plans = (plan_device(checker.check_text(CORE, device="core-rtr-01")),)
    remediator = Remediator(
        Inventory.load(), rules=checker.rules, backup_dir=tmp_path,
        connect_factory=fake_device.connection,
    )

    batch = remediator.apply(plans, dry_run=True)

    result = batch.results[0]
    assert result.status is FixStatus.DRY_RUN
    assert fake_device.log["connects"] == 0
    assert fake_device.log["pushed"] == []
    assert "would be pushed" in result.message
    assert list(tmp_path.glob("*.cfg")) == []


def test_apply_pushes_backs_up_and_verifies(
    checker: ComplianceChecker, fake_device: FakeDevice, tmp_path: Path
) -> None:
    plans = (plan_device(checker.check_text(CORE, device="core-rtr-01")),)
    remediator = Remediator(
        Inventory.load(), rules=checker.rules, backup_dir=tmp_path,
        connect_factory=fake_device.connection,
    )

    result = remediator.apply(plans).results[0]

    assert result.status is FixStatus.APPLIED
    pushed = fake_device.log["pushed"][0]
    assert "transport input ssh" in pushed
    assert "reload" not in " ".join(pushed)
    assert "enable secret 9 <TYPE9_HASH>" not in pushed  # manual rule untouched

    assert fake_device.log["saved"] == 1
    assert fake_device.log["disconnects"] == fake_device.log["connects"]

    backup = next(tmp_path.glob("*.cfg"))
    assert "transport input telnet" in backup.read_text(encoding="utf-8")  # pre-change

    assert result.verified is True
    assert result.remaining == ()
    assert set(result.applied_rules) == {
        "CISCO-TELNET-01", "CISCO-NTP-01", "CISCO-SSH-V2-01", "CISCO-PWD-ENCRYPT-01",
    }


def test_apply_reports_unfixed_placeholder_rule(
    checker: ComplianceChecker, fake_device: FakeDevice, tmp_path: Path
) -> None:
    plans = (plan_device(checker.check_text(CORE, device="core-rtr-01")),)
    remediator = Remediator(
        Inventory.load(), rules=checker.rules, backup_dir=tmp_path,
        connect_factory=fake_device.connection,
    )
    remediator.apply(plans)

    # The fake device now satisfies everything except the human-only rule.
    remaining = [
        r.rule.id for r in checker.check_text(fake_device.config(), device="core-rtr-01").failed
    ]
    assert remaining == ["CISCO-ENABLE-SECRET-01"]


def test_apply_is_idempotent(
    checker: ComplianceChecker, fake_device: FakeDevice, tmp_path: Path
) -> None:
    plans = (plan_device(checker.check_text(CORE, device="core-rtr-01")),)
    remediator = Remediator(
        Inventory.load(), rules=checker.rules, backup_dir=tmp_path,
        connect_factory=fake_device.connection,
    )
    remediator.apply(plans)

    second = plan_device(checker.check_text(fake_device.config(), device="core-rtr-01"))
    assert [b.rule_id for b in second.ready] == []
    assert [b.rule_id for b in second.manual] == ["CISCO-ENABLE-SECRET-01"]


def test_device_error_does_not_stop_the_batch(
    checker: ComplianceChecker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    plans = (
        plan_device(checker.check_text(CORE, device="core-rtr-01")),
        plan_device(checker.check_text(CORE, device="access-sw-01")),
    )

    inventory = Inventory(
        devices=(
            __import__("src.collector", fromlist=["Device"]).Device(
                name="core-rtr-01", host="192.0.2.1"
            ),
            __import__("src.collector", fromlist=["Device"]).Device(
                name="access-sw-01", host="192.0.2.21"
            ),
        )
    )

    def broken(**kwargs):  # noqa: ARG001
        raise CollectionError("connection refused")

    remediator = Remediator(
        inventory, rules=checker.rules, backup_dir=tmp_path, connect_factory=broken
    )
    batch = remediator.apply(plans)

    assert len(batch.results) == 2
    assert all(r.status is FixStatus.FAILED for r in batch.results)
    assert batch.failed == 2
    assert "connection refused" in batch.results[0].message


def test_config_error_from_device_fails_only_that_device(
    checker: ComplianceChecker, tmp_path: Path
) -> None:
    device = FakeDevice(CORE)
    original = device.connection

    def picky(**kwargs):
        connection = original(**kwargs)

        def send_config_set(commands, **kwargs2):  # noqa: ARG001
            return "% Invalid input detected at '^' marker.\n"

        connection.send_config_set = send_config_set
        return connection

    plans = (plan_device(checker.check_text(CORE, device="core-rtr-01")),)
    remediator = Remediator(
        Inventory.load(), rules=checker.rules, backup_dir=tmp_path, connect_factory=picky
    )
    result = remediator.apply(plans).results[0]

    assert result.status is FixStatus.FAILED
    assert "rejected the configuration" in result.message


def test_credentials_are_required(
    checker: ComplianceChecker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NET_DEFAULT_USER", raising=False)
    monkeypatch.delenv("NET_DEFAULT_PASSWORD", raising=False)
    monkeypatch.delenv("NET_USER", raising=False)
    monkeypatch.delenv("NET_PASSWORD", raising=False)

    plans = (plan_device(checker.check_text(CORE, device="core-rtr-01")),)
    remediator = Remediator(Inventory.load(), rules=checker.rules, backup_dir=tmp_path,
                            connect_factory=lambda **k: None)
    result = remediator.apply(plans).results[0]

    assert result.status is FixStatus.FAILED
    assert "credentials" in result.message.lower()


def test_secrets_are_scrubbed_from_errors(
    checker: ComplianceChecker, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("NET_DEFAULT_USER", "automation")
    monkeypatch.setenv("NET_DEFAULT_PASSWORD", "hunter2-secret")

    def leaky(**kwargs):
        raise CollectionError(f"login failed for {kwargs.get('password')}")

    plans = (plan_device(checker.check_text(CORE, device="core-rtr-01")),)
    remediator = Remediator(Inventory.load(), rules=checker.rules, backup_dir=tmp_path,
                            connect_factory=leaky)
    result = remediator.apply(plans).results[0]

    assert result.status is FixStatus.FAILED
    assert "hunter2-secret" not in result.message
    assert "***" in result.message
