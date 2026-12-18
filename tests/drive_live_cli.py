"""Drive the real CLI with mocked SSH, to verify the rendered live output.

Run:  .venv\\Scripts\\python.exe tests\\drive_live_cli.py
Nothing here touches the network: ConnectHandler is replaced before main() runs.
"""

from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

os.environ.setdefault("NET_DEFAULT_USER", "automation")
os.environ.setdefault("NET_DEFAULT_PASSWORD", "s3cr3t-value")

from netmiko import NetmikoAuthenticationException  # noqa: E402

import src.main as main_mod  # noqa: E402
from src.collector import LiveCollector as RealLiveCollector  # noqa: E402
from src.main import main  # noqa: E402

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
RAW = "show running-config\r\n" + (SAMPLES / "access-sw-01.cfg").read_text(encoding="utf-8") + "\r\naccess-sw-01#"
RAW_BAD = (
    "show running-config\r\n"
    + (SAMPLES / "core-rtr-01.cfg").read_text(encoding="utf-8")
    + "\r\ncore-rtr-01#"
)


class FakeConnection:
    def __init__(self, payload: str) -> None:
        self.payload = payload

    def send_command(self, *args: object, **kwargs: object) -> str:
        return self.payload

    def check_enable_mode(self) -> bool:
        return True

    def disconnect(self) -> None:
        pass


def fake_connect(**params: object) -> FakeConnection:
    host = str(params.get("host"))
    if host == "198.51.100.9":
        raise NetmikoAuthenticationException("Authentication failed.")
    return FakeConnection(RAW_BAD if host == "198.51.100.2" else RAW)


INVENTORY = """defaults:
  platform: cisco_ios
  timeout: 5
devices:
  - name: access-sw-01
    host: 198.51.100.1
  - name: core-rtr-01
    host: 198.51.100.2
  - name: locked-rtr-01
    host: 198.51.100.9
"""


def patched_collector():
    """Wrap the real LiveCollector so it uses the fake transport.

    main.py binds LiveCollector at import time, so patch it in src.main's
    namespace (not src.collector's) for the substitution to take effect.
    """

    def factory(inventory, **kwargs):
        kwargs["connect_factory"] = fake_connect
        return RealLiveCollector(inventory, **kwargs)

    return mock.patch.object(main_mod, "LiveCollector", side_effect=factory)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as tmp:
        inventory = Path(tmp) / "inventory.yaml"
        inventory.write_text(INVENTORY, encoding="utf-8")
        backups = Path(tmp) / "backups"
        with patched_collector():
            code = main(
                [
                    "--live",
                    "--inventory", str(inventory),
                    "--backup-dir", str(backups),
                    "--fail-on", "HIGH",
                ]
            )
        print(f"\nexit={code}")
        print("backups:", sorted(p.name for p in backups.glob("*.cfg")))
    raise SystemExit(code)
