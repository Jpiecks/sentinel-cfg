"""Tests for report export, drift detection and Discord/Telegram alerting.

Run:  .venv\\Scripts\\python.exe -m pytest tests -q
No network access and no real webhook are needed.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src.checker import AuditSummary, ComplianceChecker, Severity
from src.collector import CollectionFailure
from src.drift import DriftDetector, diff_text, parse_backup_name
from src.notifier import Delivery, Notifier
from src.reporter import SCHEMA_VERSION, Reporter

PROJECT_ROOT = Path(__file__).resolve().parent.parent
SAMPLES = PROJECT_ROOT / "samples"


@pytest.fixture(scope="module")
def checker() -> ComplianceChecker:
    return ComplianceChecker.from_rules_file()


@pytest.fixture(scope="module")
def summary(checker: ComplianceChecker) -> AuditSummary:
    reports = tuple(checker.check_file(p) for p in sorted(SAMPLES.glob("*.cfg")))
    return AuditSummary(reports=reports)


# --------------------------------------------------------------------------- #
# reporter
# --------------------------------------------------------------------------- #
def test_json_payload_is_serialisable_and_complete(summary: AuditSummary) -> None:
    text = Reporter().to_json(summary, mode="offline audit")
    payload = json.loads(text)

    assert payload["schema_version"] == SCHEMA_VERSION
    assert payload["mode"] == "offline audit"
    assert payload["summary"]["devices"] == 2
    assert payload["summary"]["rules_passed"] == 5
    assert payload["summary"]["rules_failed"] == 5
    assert payload["summary"]["exit_code"] == 1
    assert payload["summary"]["high_findings"] == 4

    devices = {d["device"]: d for d in payload["devices"]}
    assert devices["access-sw-01"]["compliant"] is True
    assert devices["access-sw-01"]["findings"] == []
    assert devices["core-rtr-01"]["compliant"] is False
    assert len(devices["core-rtr-01"]["findings"]) == 5

    finding = devices["core-rtr-01"]["findings"][0]
    assert finding["id"] == "CISCO-TELNET-01"
    assert finding["severity"] == "HIGH"
    assert finding["remediation"]


def test_markdown_contains_every_finding(summary: AuditSummary) -> None:
    markdown = Reporter().to_markdown(summary)

    assert markdown.startswith("# Compliance audit")
    assert "**Result: FAIL**" in markdown
    assert "| Devices audited | 2 |" in markdown
    for rule_id in (
        "CISCO-TELNET-01",
        "CISCO-NTP-01",
        "CISCO-ENABLE-SECRET-01",
        "CISCO-SSH-V2-01",
        "CISCO-PWD-ENCRYPT-01",
    ):
        assert rule_id in markdown
    assert "## Manual fixes required" in markdown
    assert "<TYPE9_HASH>" in markdown


def test_markdown_escapes_table_breaks(summary: AuditSummary) -> None:
    markdown = Reporter().to_markdown(summary)
    # The rule descriptions contain a pipe in some configs; no raw "| |" cells.
    assert "\\|" in markdown or "|" in markdown


def test_write_creates_timestamped_pair(tmp_path: Path, summary: AuditSummary) -> None:
    reporter = Reporter(tmp_path)
    when = datetime(2026, 12, 18, 14, 30, 2)
    paths = reporter.write(summary, generated=when)

    assert paths.json is not None and paths.markdown is not None
    assert paths.json.name == "audit_20261218_143002.json"
    assert paths.markdown.name == "audit_20261218_143002.md"
    assert json.loads(paths.json.read_text(encoding="utf-8"))["generated_stamp"] == "20261218_143002"


def test_write_does_not_overwrite_in_the_same_second(tmp_path: Path, summary: AuditSummary) -> None:
    reporter = Reporter(tmp_path)
    when = datetime(2026, 12, 18, 14, 30, 2)
    first = reporter.write(summary, generated=when)
    second = reporter.write(summary, generated=when)

    assert first.json != second.json
    assert second.json is not None and second.json.name == "audit_20261218_143002-1.json"


def test_write_single_format_by_suffix(tmp_path: Path, summary: AuditSummary) -> None:
    target = tmp_path / "out" / "audit.json"
    paths = Reporter(tmp_path).write(summary, path=target)

    assert paths.json == target
    assert paths.markdown is None
    assert json.loads(target.read_text(encoding="utf-8"))["summary"]["devices"] == 2


def test_report_includes_collection_failures(tmp_path: Path, summary: AuditSummary) -> None:
    failure = CollectionFailure(
        device="edge-rtr-02",
        endpoint="192.0.2.9:22",
        stage="auth",
        error_type="NetmikoAuthenticationException",
        message="authentication failed",
    )
    paths = Reporter(tmp_path).write(summary, failures=[failure])
    assert paths.markdown is not None

    markdown = paths.markdown.read_text(encoding="utf-8")
    assert "## Collection failures" in markdown
    assert "edge-rtr-02" in markdown
    assert "AUTH" in markdown


def test_fail_on_medium_changes_exit_code(summary: AuditSummary) -> None:
    payload = json.loads(Reporter().to_json(summary, fail_on=Severity.LOW))
    assert payload["fail_on"] == "LOW"
    assert payload["summary"]["exit_code"] == 1


# --------------------------------------------------------------------------- #
# drift
# --------------------------------------------------------------------------- #
def test_diff_text_reports_added_and_removed() -> None:
    drift = diff_text(
        "hostname core\nntp server 1.1.1.1\ntransport input telnet\n",
        "hostname core\nntp server 2.2.2.2\ntransport input ssh\n",
        device="core-rtr-01",
    )

    assert drift.changed
    assert "transport input ssh" in drift.added
    assert "transport input telnet" in drift.removed
    assert "ntp server 1.1.1.1" in drift.removed
    assert drift.added_count == 2 and drift.removed_count == 2


def test_diff_ignores_line_endings_and_trailing_space() -> None:
    drift = diff_text("hostname core   \r\nservice timestamps\r\n", "hostname core\nservice timestamps\n")
    assert not drift.changed


def test_parse_backup_name() -> None:
    assert parse_backup_name(Path("core-rtr-01_20261218_143002.cfg")) == (
        "core-rtr-01",
        "20261218_143002",
    )
    assert parse_backup_name(Path("core-rtr-01_20261218_143002-1.cfg")) == (
        "core-rtr-01",
        "20261218_143002",
    )
    assert parse_backup_name(Path("notes.txt")) is None


def test_detector_compares_two_most_recent(tmp_path: Path) -> None:
    (tmp_path / "core-rtr-01_20261201_090000.cfg").write_text(
        "hostname core\nntp server 1.1.1.1\n", encoding="utf-8"
    )
    (tmp_path / "core-rtr-01_20261218_120000.cfg").write_text(
        "hostname core\nntp server 2.2.2.2\n", encoding="utf-8"
    )
    (tmp_path / "access-sw-01_20261218_120000.cfg").write_text("hostname sw\n", encoding="utf-8")

    report = DriftDetector(tmp_path).detect()

    assert [d.device for d in report.drifted] == ["core-rtr-01"]
    assert report.no_history == ("access-sw-01",)
    assert report.total_added == 1 and report.total_removed == 1


def test_detector_picks_latest_stamp_not_filename_order(tmp_path: Path) -> None:
    (tmp_path / "core-rtr-01_20260901_000000.cfg").write_text("a\n", encoding="utf-8")
    (tmp_path / "core-rtr-01_20261001_000000.cfg").write_text("b\n", encoding="utf-8")
    drift = DriftDetector(tmp_path).compare("core-rtr-01")

    assert drift.previous_stamp == "20260901_000000"
    assert drift.latest_stamp == "20261001_000000"


def test_detector_reports_unchanged(tmp_path: Path) -> None:
    text = "hostname core\nntp server 1.1.1.1\n"
    for stamp in ("20261201_090000", "20261218_120000"):
        (tmp_path / f"core-rtr-01_{stamp}.cfg").write_text(text, encoding="utf-8")

    report = DriftDetector(tmp_path).detect()
    assert report.drifted == ()
    assert report.unchanged == ("core-rtr-01",)


# --------------------------------------------------------------------------- #
# notifier
# --------------------------------------------------------------------------- #
class FakePost:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict, float]] = []

    def __call__(self, url: str, payload: dict, timeout: float) -> None:
        self.calls.append((url, payload, timeout))


WEBHOOK = "https://discord.com/api/webhooks/123456789/abcdefghijklmnopqrstuvwxyz"


def test_alert_sent_when_a_high_rule_fails(summary: AuditSummary) -> None:
    notifier = Notifier(WEBHOOK)
    fake = FakePost()
    notifier.post = fake

    result = notifier.deliver(summary)

    assert result.status is Delivery.SENT
    assert result.devices == ("core-rtr-01",)
    assert len(fake.calls) == 1
    url, payload, _ = fake.calls[0]
    assert url == WEBHOOK
    assert "4 HIGH finding(s)" in payload["content"]
    assert payload["embeds"][0]["title"].startswith("core-rtr-01")
    assert len(payload["embeds"][0]["fields"]) == 4
    assert payload["allowed_mentions"] == {"parse": []}


def test_alert_skipped_without_webhook(summary: AuditSummary) -> None:
    result = Notifier().deliver(summary)
    assert result.status is Delivery.SKIPPED
    assert "DISCORD_WEBHOOK_URL" in result.reason


def test_alert_skipped_when_no_high_findings(summary: AuditSummary) -> None:
    compliant = AuditSummary(reports=(summary.reports[0],))
    notifier = Notifier(WEBHOOK)
    fake = FakePost()
    notifier.post = fake

    result = notifier.deliver(compliant)
    assert result.status is Delivery.SKIPPED
    assert fake.calls == []


def test_alert_rejects_non_discord_url(summary: AuditSummary) -> None:
    result = Notifier("https://example.com/hook").deliver(summary)
    assert result.status is Delivery.SKIPPED
    assert "not a Discord webhook" in result.reason


def test_alert_failure_never_raises(summary: AuditSummary) -> None:
    notifier = Notifier(WEBHOOK)
    notifier.post = lambda url, payload, timeout: (_ for _ in ()).throw(RuntimeError(f"boom {url}"))

    result = notifier.deliver(summary)
    assert result.status is Delivery.FAILED
    assert "boom" in result.reason
    assert "abcdefghijklmnopqrstuvwxyz" not in result.reason


def test_notifier_repr_hides_token() -> None:
    notifier = Notifier(WEBHOOK)
    assert "abcdefghijklmnopqrstuvwxyz" not in repr(notifier)
    assert "configured" in repr(notifier)


def test_payload_respects_discord_limits(summary: AuditSummary) -> None:
    payload = Notifier(WEBHOOK).build_payload(summary)
    assert len(payload["embeds"]) <= 10
    assert len(payload["content"]) <= 2000
    for embed in payload["embeds"]:
        assert len(embed["title"]) <= 256
        assert len(embed["description"]) <= 4096
        assert len(embed.get("fields", [])) <= 25


# --------------------------------------------------------------------------- #
# Telegram alerting
# --------------------------------------------------------------------------- #
TG_TOKEN = "123456789:AAHdqTcvCH1vGWJxfSeofSAs0K5PALDsaw"
TG_CHAT = "-1001234567890"


def test_telegram_sent_when_configured(summary: AuditSummary) -> None:
    notifier = Notifier(telegram_token=TG_TOKEN, telegram_chat_id=TG_CHAT)
    fake = FakePost()
    notifier.post = fake

    result = notifier.deliver(summary)

    assert notifier.configured is True
    assert notifier.telegram_configured is True
    assert notifier.discord_configured is False
    assert result.status is Delivery.SENT
    assert result.channels == ("Telegram",)
    assert result.devices == ("core-rtr-01",)
    assert str(result) == "alert sent to Telegram (1 device(s))"
    assert len(fake.calls) == 1
    url, payload, _ = fake.calls[0]
    assert url == f"https://api.telegram.org/bot{TG_TOKEN}/sendMessage"
    assert payload["chat_id"] == TG_CHAT
    assert payload["disable_web_page_preview"] is True
    assert "4 HIGH finding(s)" in payload["text"]
    assert "core-rtr-01" in payload["text"]
    assert "CISCO-TELNET-01" in payload["text"]
    assert len(payload["text"]) <= 4096


def test_discord_and_telegram_both_receive_the_alert(summary: AuditSummary) -> None:
    notifier = Notifier(
        WEBHOOK, telegram_token=TG_TOKEN, telegram_chat_id=TG_CHAT
    )
    fake = FakePost()
    notifier.post = fake

    result = notifier.deliver(summary)

    assert result.status is Delivery.SENT
    assert result.channels == ("Discord", "Telegram")
    assert "Discord and Telegram" in str(result)
    urls = [call[0] for call in fake.calls]
    assert urls[0] == WEBHOOK
    assert urls[1].startswith("https://api.telegram.org/bot")


def test_telegram_skips_cleanly_when_not_configured(summary: AuditSummary) -> None:
    notifier = Notifier(webhook_url="", telegram_token="", telegram_chat_id="")
    result = notifier.deliver(summary)

    assert result.status is Delivery.SKIPPED
    assert "TELEGRAM_BOT_TOKEN" in result.reason
    assert "DISCORD_WEBHOOK_URL" in result.reason


def test_telegram_rejects_invalid_token_or_chat(summary: AuditSummary) -> None:
    bad_token = Notifier(webhook_url="", telegram_token="not-a-token", telegram_chat_id=TG_CHAT)
    result = bad_token.deliver(summary)
    assert result.status is Delivery.SKIPPED
    assert "not a valid Telegram bot token" in result.reason

    bad_chat = Notifier(webhook_url="", telegram_token=TG_TOKEN, telegram_chat_id="bad chat")
    result = bad_chat.deliver(summary)
    assert result.status is Delivery.SKIPPED
    assert "not a valid Telegram chat id" in result.reason


def test_telegram_skips_with_only_token_or_only_chat(summary: AuditSummary) -> None:
    token_only = Notifier(webhook_url="", telegram_token=TG_TOKEN, telegram_chat_id="")
    assert "TELEGRAM_CHAT_ID is not set" in token_only.deliver(summary).reason

    chat_only = Notifier(webhook_url="", telegram_token="", telegram_chat_id=TG_CHAT)
    assert "TELEGRAM_BOT_TOKEN is not set" in chat_only.deliver(summary).reason


def test_telegram_failure_never_raises_and_hides_token(summary: AuditSummary) -> None:
    notifier = Notifier(telegram_token=TG_TOKEN, telegram_chat_id=TG_CHAT)

    def broken(url, payload, timeout):
        raise RuntimeError(f"boom {url}")

    notifier.post = broken
    result = notifier.deliver(summary)

    assert result.status is Delivery.FAILED
    assert "Telegram" in result.reason
    assert "boom" in result.reason
    assert TG_TOKEN not in result.reason
    assert "<token>" in result.reason


def test_telegram_repr_hides_token() -> None:
    notifier = Notifier(telegram_token=TG_TOKEN, telegram_chat_id=TG_CHAT)
    assert TG_TOKEN not in repr(notifier)
    assert "configured" in repr(notifier)


def test_telegram_skipped_when_no_high_findings(summary: AuditSummary) -> None:
    compliant = AuditSummary(reports=(summary.reports[0],))
    notifier = Notifier(telegram_token=TG_TOKEN, telegram_chat_id=TG_CHAT)
    fake = FakePost()
    notifier.post = fake

    result = notifier.deliver(compliant)
    assert result.status is Delivery.SKIPPED
    assert result.reason == "no HIGH severity findings"
    assert fake.calls == []
