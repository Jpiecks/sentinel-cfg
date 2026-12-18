"""Tests for parallel collection and remediation (``workers``)."""

from __future__ import annotations

import sys
import threading
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import ComplianceChecker, Rule, RuleType, Severity
from src.collector import Device, Inventory, LiveCollector
from src.remediator import FixStatus, Remediator, plan_device

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"


class TrackingTransport:
    """Fake Netmiko transport that blocks at a barrier to prove parallelism."""

    def __init__(self, barrier_size: int) -> None:
        self.barrier = threading.Barrier(barrier_size, timeout=5.0)
        self.lock = threading.Lock()
        self.active = 0
        self.max_active = 0

    def connect(self, *, host: str, **kwargs):  # noqa: ARG002
        with self.lock:
            self.active += 1
            self.max_active = max(self.max_active, self.active)
        self.barrier.wait()
        device = host.replace(".", "-")
        transport = self

        class Connection:
            def send_command(self, command, **kwargs):  # noqa: ARG002
                return f"show running-config\nhostname {device}\ntransport input ssh\n{device}#"

            def check_enable_mode(self):
                return True

            def enable(self):
                pass

            def disconnect(self):
                with transport.lock:
                    transport.active -= 1

        return Connection()


def test_live_collector_runs_devices_in_parallel_and_keeps_order(tmp_path: Path) -> None:
    devices = tuple(
        Device(name=f"d{i}", host=f"198.51.100.{i}") for i in (1, 2, 3)
    )
    transport = TrackingTransport(barrier_size=3)
    events: list[tuple[str, str]] = []

    collector = LiveCollector(
        Inventory(devices=devices),
        backup_dir=tmp_path,
        workers=3,
        connect_factory=transport.connect,
        progress=lambda device, event: events.append((device.name, event)),
    )
    result = collector.collect()

    assert result.failures == ()
    assert [s.device for s in result.sources] == ["d1", "d2", "d3"]
    assert len(result.backups) == 3
    assert transport.max_active == 3
    for name in ("d1", "d2", "d3"):
        assert (name, "connect") in events
        assert (name, "success") in events


def test_live_collector_parallel_failure_does_not_stop_the_batch(tmp_path: Path) -> None:
    devices = tuple(
        Device(name=f"d{i}", host=f"198.51.100.{i}") for i in (1, 2, 3, 4)
    )

    def connect(*, host: str, **kwargs):  # noqa: ARG002
        if host.endswith(".2"):
            raise RuntimeError("connection refused")
        device = host.replace(".", "-")

        class Connection:
            def send_command(self, command, **kwargs):  # noqa: ARG002
                return f"show running-config\nhostname {device}\ntransport input ssh\n{device}#"

            def check_enable_mode(self):
                return True

            def disconnect(self):
                pass

        return Connection()

    collector = LiveCollector(
        Inventory(devices=devices),
        backup_dir=tmp_path,
        workers=3,
        connect_factory=connect,
    )
    result = collector.collect()

    assert [s.device for s in result.sources] == ["d1", "d3", "d4"]
    assert [f.device for f in result.failures] == ["d2"]
    assert len(result.backups) == 3


def test_live_collector_workers_one_is_sequential(tmp_path: Path, monkeypatch) -> None:
    order: list[str] = []
    devices = tuple(Device(name=f"d{i}", host=f"198.51.100.{i}") for i in (1, 2))

    def connect(**kwargs):
        host = kwargs["host"]
        assert threading.current_thread() is threading.main_thread()
        order.append(host)

        class Connection:
            def send_command(self, command, **kwargs):  # noqa: ARG002
                return "show running-config\nhostname x\nx#"

            def check_enable_mode(self):
                return True

            def disconnect(self):
                pass

        return Connection()

    collector = LiveCollector(
        Inventory(devices=devices), backup_dir=tmp_path, workers=1, connect_factory=connect
    )
    result = collector.collect()

    assert result.failures == ()
    assert order == ["198.51.100.1", "198.51.100.2"]


# --------------------------------------------------------------------------- #
# remediator concurrency
# --------------------------------------------------------------------------- #
RULE = Rule(
    id="T-01",
    name="transport ssh",
    description="d",
    severity=Severity.HIGH,
    type=RuleType.MUST_CONTAIN,
    pattern=r"^transport input ssh$",
    remediation=("configure terminal", "transport input ssh", "end", "write memory"),
)


class FakeFixDevice:
    def __init__(self, name: str, barrier: threading.Barrier) -> None:
        self.name = name
        self.lines = [f"hostname {name}"]
        self.barrier = barrier
        self.lock = threading.Lock()
        self.pushed: list[list[str]] = []
        self.connects = 0

    def connect(self, *, host: str, **kwargs):  # noqa: ARG002
        device = self
        self.barrier.wait()
        with self.lock:
            self.connects += 1

        class Connection:
            def send_config_set(self, commands, **kwargs):  # noqa: ARG002
                with device.lock:
                    device.pushed.append(list(commands))
                    for line in commands:
                        if line not in device.lines:
                            device.lines.append(line)
                return "ok\n"

            def save_config(self):
                return "OK"

            def send_command(self, command, **kwargs):  # noqa: ARG002
                return f"{device.name}#{command}\n" + "\n".join(device.lines) + f"\n{device.name}#"

            def check_enable_mode(self):
                return True

            def disconnect(self):
                pass

        return Connection()


def test_remediator_applies_two_devices_in_parallel(tmp_path: Path) -> None:
    barrier = threading.Barrier(2, timeout=5.0)
    states = {
        "198.51.100.1": FakeFixDevice("d1", barrier),
        "198.51.100.2": FakeFixDevice("d2", barrier),
    }

    def connect_factory(**kwargs):
        return states[kwargs["host"]].connect(**kwargs)

    inventory = Inventory(
        devices=(
            Device(name="d1", host="198.51.100.1"),
            Device(name="d2", host="198.51.100.2"),
        )
    )
    checker = ComplianceChecker([RULE])
    plans = tuple(
        plan_device(checker.check_text(f"hostname {name}\n", device=name))
        for name in ("d1", "d2")
    )
    remediator = Remediator(
        inventory,
        rules=checker.rules,
        backup_dir=tmp_path,
        workers=2,
        connect_factory=connect_factory,
    )

    batch = remediator.apply(plans)

    assert [r.device for r in batch.results] == ["d1", "d2"]
    assert all(r.status is FixStatus.APPLIED for r in batch.results)
    assert all(r.verified is True for r in batch.results)
    assert batch.applied == 2
    for state in states.values():
        assert state.pushed == [["transport input ssh"]]
        assert state.connects == 2  # apply + verify


def test_remediator_dry_run_never_opens_a_session(tmp_path: Path) -> None:
    def connect_factory(**kwargs):  # noqa: ARG002
        raise AssertionError("dry run must not connect")

    inventory = Inventory(devices=(Device(name="d1", host="198.51.100.1"),))
    checker = ComplianceChecker([RULE])
    plan = plan_device(checker.check_text("hostname d1\n", device="d1"))
    remediator = Remediator(
        inventory,
        rules=checker.rules,
        backup_dir=tmp_path,
        workers=4,
        connect_factory=connect_factory,
    )
    batch = remediator.apply((plan,), dry_run=True)

    assert batch.results[0].status is FixStatus.DRY_RUN


# --------------------------------------------------------------------------- #
# CLI wiring
# --------------------------------------------------------------------------- #
def test_cli_rejects_zero_workers(capsys) -> None:
    from src.main import main

    code = main(
        [
            "--offline",
            str(SAMPLES),
            "--no-diff",
            "--no-color",
            "--quiet",
            "--workers",
            "0",
        ]
    )

    assert code == 2
    assert "--workers" in capsys.readouterr().out


def test_cli_accepts_positive_workers(capsys) -> None:
    from src.main import main

    code = main(
        [
            "--offline",
            str(SAMPLES),
            "--no-diff",
            "--no-color",
            "--quiet",
            "--workers",
            "2",
        ]
    )

    assert code == 1
    assert "rules passed" in capsys.readouterr().out
