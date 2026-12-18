"""Shared pytest fixtures.

Credentials for the remediator tests come from a dummy environment so no test
ever reads a real ``.env`` or touches a device.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))


@pytest.fixture(autouse=True)
def _dummy_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every test sees a throwaway credential pair unless it removes it."""
    monkeypatch.setenv("NET_DEFAULT_USER", "automation")
    monkeypatch.setenv("NET_DEFAULT_PASSWORD", "s3cret-test-value")


@pytest.fixture(autouse=True)
def _no_real_env_file(monkeypatch: pytest.MonkeyPatch) -> None:
    """Point ``.env`` lookups at a path that does not exist."""
    from src import collector

    monkeypatch.setattr(collector, "DEFAULT_ENV_FILE", Path(os.devnull))


@pytest.fixture(autouse=True)
def _no_alert_credentials(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never let a developer's real alerting config leak into a test run."""
    for name in ("DISCORD_WEBHOOK_URL", "TELEGRAM_BOT_TOKEN", "TELEGRAM_CHAT_ID"):
        monkeypatch.delenv(name, raising=False)
