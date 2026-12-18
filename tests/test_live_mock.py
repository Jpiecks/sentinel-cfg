"""Offline verification for the live collector (no network required).

Run with:  .venv\\Scripts\\python.exe tests\\test_live_mock.py

Injects a fake ``ConnectHandler`` so every branch of LiveCollector can be
exercised: success, authentication failure, timeout, refused connection,
unsupported platform, missing credentials and empty output.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

# Allow running this file directly (``python tests/test_live_mock.py``) by
# putting the project root on sys.path before importing ``src``.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from netmiko import NetmikoAuthenticationException, NetmikoTimeoutException, ReadTimeout

from src.checker import ComplianceChecker
from src.collector import (
    CollectionError,
    Device,
    Inventory,
    LiveCollector,
    credentials_for,
    load_environment,
    normalise_config,
)

SAMPLE = (Path(__file__).resolve().parent.parent / "samples" / "access-sw-01.cfg").read_text(encoding="utf-8")
RAW = "show running-config\r\n" + SAMPLE + "\r\naccess-sw-01#"


class FakeConnection:
    def __init__(self, behavior: str) -> None:
        self.behavior = behavior
        self.disconnected = False
        self.commands: list[str] = []

    def send_command(self, command: str, **kwargs: object) -> str:
        self.commands.append(command)
        if self.behavior == "read_timeout":
            raise ReadTimeout("pattern not detected")
        if self.behavior == "empty":
            return ""
        return RAW

    def check_enable_mode(self) -> bool:
        return False

    def enable(self) -> None:
        if self.behavior == "enable_fail":
            raise RuntimeError("enable secret rejected")

    def disconnect(self) -> None:
        self.disconnected = True


BEHAVIORS = {
    "192.0.2.1": "ok",
    "192.0.2.2": "auth_fail",
    "192.0.2.3": "timeout",
    "192.0.2.4": "refused",
    "192.0.2.5": "empty",
    "192.0.2.6": "ok",  # never dialled: credentials are missing first
}

CONNECTIONS: list[FakeConnection] = []


def fake_connect(**params: object) -> FakeConnection:
    host = str(params["host"])
    behavior = BEHAVIORS[host]
    if behavior == "auth_fail":
        raise NetmikoAuthenticationException("Authentication failed.")
    if behavior == "timeout":
        raise NetmikoTimeoutException("TCP connection timed out")
    if behavior == "refused":
        raise ConnectionError(f"[Errno 111] Connection refused ({host})")
    conn = FakeConnection(behavior)
    CONNECTIONS.append(conn)  # only sessions actually established
    return conn


def build_inventory() -> Inventory:
    devices = (
        Device(name="ok-sw-01", host="192.0.2.1", platform="cisco_ios"),
        Device(name="ok-eos-sw-02", host="192.0.2.6", platform="arista_eos"),
        Device(name="bad-auth-01", host="192.0.2.2", platform="cisco_ios"),
        Device(name="slow-rtr-01", host="192.0.2.3", platform="cisco_ios"),
        Device(name="dead-sw-01", host="192.0.2.4", platform="arista_eos"),
        Device(name="empty-sw-01", host="192.0.2.5", platform="cisco_ios"),
        Device(name="no-secret-01", host="192.0.2.8", platform="cisco_ios", credential_profile="nopass"),
        Device(name="weird-os-01", host="192.0.2.7", platform="mystery_os"),
    )
    return Inventory(devices=devices)


def main() -> int:
    failures: list[str] = []

    def check(label: str, condition: bool, detail: str = "") -> None:
        print(("  PASS  " if condition else "  FAIL  ") + label + (f"  -> {detail}" if detail else ""))
        if not condition:
            failures.append(label)

    # 1. normalise_config strips echo + prompt
    print("\n[1] config normalisation")
    cleaned = normalise_config(RAW, "show running-config")
    check("echoed command removed", not cleaned.startswith("show running-config"))
    check("trailing prompt removed", not cleaned.rstrip().endswith("#"))
    check("body preserved", "enable secret 9" in cleaned)
    check("ends with newline", cleaned.endswith("\n"))

    # 2. credentials come only from the environment
    print("\n[2] credentials")
    os.environ["NET_DEFAULT_USER"] = "automation"
    os.environ["NET_DEFAULT_PASSWORD"] = "s3cr3t-value"
    os.environ["NET_NOPASS_USER"] = "automation"
    os.environ.pop("NET_NOPASS_PASSWORD", None)
    device = Device(name="ok-sw-01", host="192.0.2.1")
    creds = credentials_for(device)
    check("username resolved", creds.username == "automation")
    check("secret is optional", creds.secret is None)
    check("password hidden in repr", "s3cr3t-value" not in repr(creds))
    try:
        credentials_for(Device(name="x", host="1.2.3.4", credential_profile="nopass"))
        check("missing credentials raise", False)
    except CollectionError:
        check("missing credentials raise", True)

    # 3. full batch with mixed failures
    print("\n[3] live batch (mocked SSH)")
    with tempfile.TemporaryDirectory() as tmp:
        progress_events: list[tuple[str, str]] = []
        collector = LiveCollector(
            build_inventory(),
            backup_dir=tmp,
            connect_factory=fake_connect,
            progress=lambda d, e: progress_events.append((d.name, e)),
        )
        result = collector.collect()

        by_device = {f.device: f for f in result.failures}
        check("batch attempted every device", result.attempted == 8, f"{result.attempted}")
        check("successes collected", result.succeeded == 2, f"{result.succeeded}")
        check("arista device collected", {s.device for s in result.sources} == {"ok-sw-01", "ok-eos-sw-02"})
        check("ok-sw-01 succeeded", "ok-sw-01" in {s.device for s in result.sources})
        check("auth failure classified", by_device["bad-auth-01"].stage == "auth")
        check("timeout classified", by_device["slow-rtr-01"].stage == "connect")
        check("refused classified", by_device["dead-sw-01"].stage == "connect")
        check("empty config rejected", by_device["empty-sw-01"].error_type == "EmptyConfig",
              by_device["empty-sw-01"].error_type)
        check("missing creds classified", by_device["no-secret-01"].stage == "auth")
        check("unsupported platform caught", by_device["weird-os-01"].stage == "platform")
        check("batch did not crash", len(result.failures) == 6, f"{len(result.failures)} failures")
        check("every opened session closed", all(c.disconnected for c in CONNECTIONS),
              f"{len(CONNECTIONS)} sessions")
        check("progress callback fired per device", len(progress_events) == 14, str(len(progress_events)))
        check("password not leaked in failure text",
              not any("s3cr3t-value" in f.message for f in result.failures))

        # backups
        files = sorted(p.name for p in Path(tmp).glob("*.cfg"))
        check("timestamped backups written", len(files) == 2, ", ".join(files))
        check("backup name matches pattern",
              all(len(f.rsplit("_", 1)[-1].split(".")[0]) == 6 for f in files), ", ".join(files))
        stamped = Path(tmp) / files[0]
        check("backup content is the config", "hostname access-sw-01" in stamped.read_text())

        # 4. collected config feeds the checker
        print("\n[4] collected config audited by the checker")
        checker = ComplianceChecker.from_rules_file()
        source = result.sources[0]
        report = checker.check_text(source.text, device=source.device, source=source.origin)
        check("collected device is compliant", report.compliant, f"{report.score}%")

    # 5. .env handling
    print("\n[5] .env loading")
    with tempfile.TemporaryDirectory() as tmp:
        env = Path(tmp) / ".env"
        env.write_text("NET_USER_FILE=from-file\n", encoding="utf-8")
        os.environ.pop("NET_USER_FILE", None)
        load_environment(env)
        check(".env applied without overriding", os.getenv("NET_USER_FILE") == "from-file")
        os.environ["NET_USER_FILE"] = "shell-wins"
        load_environment(env)
        check("shell env wins over .env", os.getenv("NET_USER_FILE") == "shell-wins")
        check("missing .env is not an error", load_environment(Path(tmp) / "nope.env") is False)

    print("\n" + ("ALL CHECKS PASSED" if not failures else f"{len(failures)} CHECK(S) FAILED"))
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
