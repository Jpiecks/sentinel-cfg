"""Discord alerting for net-compliance-bot.

Alerts fire only when a device fails at least one HIGH severity rule, which is
the same bar as the default ``--fail-on HIGH`` gate. Everything else (medium and
low findings) stays in the report so the channel is not filled with noise.

Configuration is a single environment variable, read from ``.env``::

    DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/<id>/<token>

A missing or blank variable is not an error: :meth:`Notifier.deliver` returns a
``SKIPPED`` outcome and the audit exits normally. Network/HTTP problems are also
reported as ``FAILED`` rather than raised, because alerting must never turn a
successful audit into a crash.
"""

from __future__ import annotations

import os
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from enum import Enum
from typing import Any

from .checker import AuditSummary, DeviceReport, Severity
from .collector import CollectionFailure
from .drift import DriftReport

#: Environment variable holding the webhook URL.
ENV_WEBHOOK = "DISCORD_WEBHOOK_URL"

#: Discord's hard limits (exceeding them rejects the whole message).
MAX_EMBEDS = 10
MAX_FIELDS = 25
MAX_FIELD_VALUE = 1024
MAX_DESCRIPTION = 4096
MAX_TITLE = 256
MAX_CONTENT = 2000

#: Accent colours for the embed strip (Discord uses decimal ints).
COLOR_CRITICAL = 0xD93A3A
COLOR_WARNING = 0xE0A800
COLOR_OK = 0x2EB872

SEVERITY_ICON: dict[Severity, str] = {
    Severity.HIGH: "\U0001F534",  # red circle
    Severity.MEDIUM: "\U0001F7E0",  # orange circle
    Severity.LOW: "\U0001F7E1",  # yellow circle
}


class Delivery(str, Enum):
    """What happened to an alert."""

    SENT = "SENT"
    SKIPPED = "SKIPPED"
    FAILED = "FAILED"


@dataclass(frozen=True, slots=True)
class NotificationResult:
    """Outcome of one alert attempt."""

    status: Delivery
    reason: str = ""
    devices: tuple[str, ...] = ()

    @property
    def sent(self) -> bool:
        return self.status is Delivery.SENT

    def __str__(self) -> str:
        if self.status is Delivery.SENT:
            return f"alert sent to Discord ({len(self.devices)} device(s))"
        return f"alert {self.status.value.lower()}: {self.reason}"


@dataclass(frozen=True, slots=True)
class HighSeverityFinding:
    """One HIGH-severity rule failure, with the commands that fix it."""

    device: str
    rule_id: str
    rule_name: str
    description: str
    details: str
    evidence: tuple[str, ...]
    remediation: tuple[str, ...]

    @property
    def auto_fixable(self) -> bool:
        """False when the remediation holds a ``<PLACEHOLDER>``."""
        return bool(self.remediation) and not any(
            "<" in cmd and ">" in cmd for cmd in self.remediation
        )


def high_severity_findings(summary: AuditSummary) -> tuple[HighSeverityFinding, ...]:
    """Every HIGH finding across the batch, grouped by device order."""
    findings: list[HighSeverityFinding] = []
    for report in summary.reports:
        for result in report.failed:
            if result.rule.severity is not Severity.HIGH:
                continue
            findings.append(
                HighSeverityFinding(
                    device=report.device,
                    rule_id=result.rule.id,
                    rule_name=result.rule.name,
                    description=result.rule.description,
                    details=result.details,
                    evidence=result.evidence,
                    remediation=result.rule.remediation,
                )
            )
    return tuple(findings)


def devices_with_high_findings(summary: AuditSummary) -> tuple[str, ...]:
    return tuple(dict.fromkeys(f.device for f in high_severity_findings(summary)))


class Notifier:
    """Builds and delivers Discord webhook alerts."""

    def __init__(
        self,
        webhook_url: str | None = None,
        *,
        timeout: float = 10.0,
        username: str = "net-compliance-bot",
    ) -> None:
        self._webhook_url = webhook_url if webhook_url is not None else os.getenv(ENV_WEBHOOK)
        self.timeout = timeout
        self.username = username
        #: Injected for tests: defaults to ``requests.post`` on first send.
        self.post = None

    # -- configuration ----------------------------------------------------- #
    @property
    def configured(self) -> bool:
        url = (self._webhook_url or "").strip()
        return url.startswith(("https://discord.com/api/webhooks/", "https://discordapp.com/api/webhooks/"))

    @property
    def skip_reason(self) -> str:
        raw = (self._webhook_url or "").strip()
        if not raw:
            return f"{ENV_WEBHOOK} is not set"
        if not self.configured:
            return f"{ENV_WEBHOOK} is not a Discord webhook URL"
        return ""

    def __repr__(self) -> str:  # never leak the token
        state = "configured" if self.configured else "unconfigured"
        return f"Notifier({state}, timeout={self.timeout})"

    # -- payload ----------------------------------------------------------- #
    def build_payload(
        self,
        summary: AuditSummary,
        *,
        failures: Sequence[CollectionFailure] = (),
        drift: DriftReport | None = None,
        fail_on: Severity = Severity.HIGH,
        mode: str = "offline",
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Discord webhook body: one embed per device, hard-capped to limits."""
        when = now or datetime.now()
        findings = high_severity_findings(summary)
        affected = tuple(dict.fromkeys(f.device for f in findings))
        by_device: dict[str, list[HighSeverityFinding]] = {}
        for finding in findings:
            by_device.setdefault(finding.device, []).append(finding)

        content = (
            f"**{len(findings)} HIGH finding(s)** across {len(affected)} device(s) · "
            f"{summary.devices - len(affected)}/{summary.devices} clean · score {summary.score}%"
            if affected
            else f"All {summary.devices} audited device(s) passed the HIGH severity rules."
        )

        embeds: list[dict[str, Any]] = []
        for device, items in by_device.items():
            report = next((r for r in summary.reports if r.device == device), None)
            fields = [_finding_field(f) for f in items[:MAX_FIELDS]]
            embeds.append(
                {
                    "title": _clip(f"{device} — {len(items)} HIGH finding(s)", MAX_TITLE),
                    "color": COLOR_CRITICAL,
                    "description": _clip(_device_description(report, items), MAX_DESCRIPTION),
                    "fields": fields,
                    "footer": {"text": f"{mode} audit · {when.strftime('%Y-%m-%d %H:%M:%S')}"},
                }
            )
            if len(embeds) >= MAX_EMBEDS:
                break

        if not embeds:
            embeds = [
                {
                    "title": "Compliance audit passed",
                    "color": COLOR_OK,
                    "description": _clip(
                        f"{summary.devices} device(s), {summary.passed}/{summary.total} rules passed "
                        f"({summary.score}%). No HIGH severity findings.",
                        MAX_DESCRIPTION,
                    ),
                    "footer": {"text": f"{mode} audit · {when.strftime('%Y-%m-%d %H:%M:%S')}"},
                }
            ]

        extras = _extra_embeds(failures, drift, when)
        payload: dict[str, Any] = {
            "username": self.username,
            "content": _clip(content, MAX_CONTENT),
            "embeds": (embeds + extras)[:MAX_EMBEDS],
        }
        if affected:
            payload["allowed_mentions"] = {"parse": []}
        return payload

    # -- delivery ---------------------------------------------------------- #
    def deliver(
        self,
        summary: AuditSummary,
        *,
        failures: Sequence[CollectionFailure] = (),
        drift: DriftReport | None = None,
        fail_on: Severity = Severity.HIGH,
        mode: str = "offline",
        now: datetime | None = None,
    ) -> NotificationResult:
        """Send an alert when a HIGH finding exists; skip cleanly otherwise."""
        affected = devices_with_high_findings(summary)
        if not affected:
            return NotificationResult(
                Delivery.SKIPPED, "no HIGH severity findings", devices=()
            )
        if not self.configured:
            return NotificationResult(Delivery.SKIPPED, self.skip_reason, devices=affected)

        payload = self.build_payload(
            summary, failures=failures, drift=drift, fail_on=fail_on, mode=mode, now=now
        )
        try:
            self._post(payload)
        except Exception as exc:  # noqa: BLE001 - alerting never breaks the audit
            return NotificationResult(
                Delivery.FAILED, self._scrub(str(exc) or type(exc).__name__), devices=affected
            )
        return NotificationResult(Delivery.SENT, devices=affected)

    def _post(self, payload: dict[str, Any]) -> None:
        url = (self._webhook_url or "").strip()
        if self.post is not None:
            self.post(url, payload, self.timeout)
            return
        import requests  # noqa: PLC0415 - lazy: offline mode needs no HTTP stack

        response = requests.post(url, json=payload, timeout=self.timeout)
        if response.status_code >= 400:
            # Discord answers with JSON like {"message": "...", "code": 50035}
            detail = ""
            try:
                body = response.json()
                detail = body.get("message") or ""
                if body.get("code"):
                    detail += f" (code {body['code']})"
            except ValueError:
                detail = (response.text or "")[:200]
            raise RuntimeError(f"Discord returned HTTP {response.status_code}: {detail}".strip())

    def _scrub(self, message: str) -> str:
        """Keep the webhook token out of any error we print."""
        url = (self._webhook_url or "").strip()
        if url:
            message = message.replace(url, "<webhook>")
            token = url.rsplit("/", 1)[-1]
            if len(token) >= 8:
                message = message.replace(token, "<token>")
        return message


# --------------------------------------------------------------------------- #
# payload helpers
# --------------------------------------------------------------------------- #
def _finding_field(finding: HighSeverityFinding) -> dict[str, Any]:
    body = [f"{SEVERITY_ICON[Severity.HIGH]} {finding.description}"]
    body.append(f"Result: {finding.details}")
    if finding.evidence:
        body.append("Evidence: " + ", ".join(f"`{line}`" for line in finding.evidence[:3]))
    if finding.auto_fixable:
        body.append("Fix:\n```\n" + "\n".join(finding.remediation) + "\n```")
    else:
        body.append("Fix: manual (contains a placeholder — fill it in first)")
    return {
        "name": _clip(f"{finding.rule_name} ({finding.rule_id})", 256),
        "value": _clip("\n".join(body), MAX_FIELD_VALUE),
        "inline": False,
    }


def _device_description(report: DeviceReport | None, items: Sequence[HighSeverityFinding]) -> str:
    if report is None:
        return f"{len(items)} HIGH finding(s)."
    return (
        f"Verdict **{report.verdict}** · {len(report.passed)}/{report.total} rules passed "
        f"· score {report.score}% · {len(items)} HIGH finding(s)."
    )


def _extra_embeds(
    failures: Sequence[CollectionFailure],
    drift: DriftReport | None,
    when: datetime,
) -> list[dict[str, Any]]:
    """Secondary embeds: unreachable devices and configuration drift."""
    embeds: list[dict[str, Any]] = []
    stamp = {"text": f"{when.strftime('%Y-%m-%d %H:%M:%S')}"}

    if failures:
        lines = [f"`{f.device}` — {f.stage.upper()}: {f.message}" for f in failures[:10]]
        if len(failures) > 10:
            lines.append(f"…and {len(failures) - 10} more")
        embeds.append(
            {
                "title": _clip(f"{len(failures)} device(s) not collected", MAX_TITLE),
                "color": COLOR_WARNING,
                "description": _clip("\n".join(lines), MAX_DESCRIPTION),
                "footer": stamp,
            }
        )

    if drift is not None and drift.drifted:
        lines = [
            f"`{d.device}` — +{d.added_count} / -{d.removed_count} lines since {d.previous_stamp}"
            for d in drift.drifted[:10]
        ]
        embeds.append(
            {
                "title": _clip(f"Config drift on {len(drift.drifted)} device(s)", MAX_TITLE),
                "color": COLOR_WARNING,
                "description": _clip("\n".join(lines), MAX_DESCRIPTION),
                "footer": stamp,
            }
        )
    return embeds


def _clip(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"
