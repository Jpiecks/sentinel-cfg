"""Time-boxed waivers for accepted compliance risk.

A waiver says "this finding is known, accepted, and must be fixed by <date>".
It is deliberately narrow: it names a rule (or rule glob), the device(s) it
covers, an expiry date and a human reason. A waiver never turns a failing rule
into a pass silently -- the result becomes ``Status.WAIVED``, which is visible in
the terminal table, JSON and Markdown, but is excluded from findings, alerts and
remediation.

Expired waivers stop suppressing anything and are reported separately, so a
forgotten waiver becomes a normal finding again instead of permanent silence.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

import yaml

from .selectors import Selector

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_WAIVERS_PATH = PROJECT_ROOT / "configs" / "waivers.yaml"


class WaiverError(ValueError):
    """Raised when waivers.yaml is malformed."""


@dataclass(frozen=True, slots=True)
class Waiver:
    """One accepted-risk exception with an expiry date."""

    id: str
    rule: str
    device: tuple[str, ...]
    reason: str
    expires: date
    approved_by: str = ""
    platforms: tuple[str, ...] = ("*",)
    roles: tuple[str, ...] = ("*",)

    def covers(self, rule_id: str, *, device: str, platform: str = "", role: str = "") -> bool:
        """True when this waiver names the rule and the device."""
        if not _glob(rule_id, (self.rule,)):
            return False
        if not _glob(device, self.device):
            return False
        selector = Selector(platforms=self.platforms, roles=self.roles)
        return selector.applies(platform=platform, role=role)

    @property
    def expired(self) -> bool:
        return self.expires < date.today()

    def describe(self) -> str:
        owner = f" (approved by {self.approved_by})" if self.approved_by else ""
        return f"{self.id}: {self.reason}{owner}, expires {self.expires.isoformat()}"

    def as_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "rule": self.rule,
            "device": list(self.device),
            "reason": self.reason,
            "expires": self.expires.isoformat(),
            "approved_by": self.approved_by or None,
            "expired": self.expired,
        }

    @classmethod
    def from_mapping(cls, raw: dict[str, Any], *, index: int) -> Waiver:
        """Build a validated waiver from one YAML mapping."""
        if not isinstance(raw, dict):
            raise WaiverError(f"waiver #{index}: expected a mapping, got {type(raw).__name__}")

        missing = [k for k in ("rule", "reason", "expires") if not raw.get(k)]
        waiver_id = str(raw.get("id") or f"WAIVER-{index:04d}").strip()
        if missing:
            raise WaiverError(f"waiver {waiver_id!r}: missing key(s) {', '.join(missing)}")

        return cls(
            id=waiver_id,
            rule=str(raw["rule"]).strip(),
            device=_as_tuple(raw.get("device"), "device", waiver_id),
            reason=" ".join(str(raw["reason"]).split()),
            expires=_as_date(raw["expires"], waiver_id),
            approved_by=str(raw.get("approved_by") or "").strip(),
            platforms=_as_tuple(raw.get("platform"), "platform", waiver_id),
            roles=_as_tuple(raw.get("role"), "role", waiver_id),
        )


class WaiverSet:
    """An ordered collection of waivers, matched by rule and device."""

    __slots__ = ("waivers",)

    def __init__(self, waivers: tuple[Waiver, ...] = ()) -> None:
        self.waivers = tuple(waivers)

    def __bool__(self) -> bool:
        return bool(self.waivers)

    def __len__(self) -> int:
        return len(self.waivers)

    def __iter__(self):
        return iter(self.waivers)

    def active_for(
        self,
        rule_id: str,
        *,
        device: str,
        platform: str = "",
        role: str = "",
        today: date | None = None,
    ) -> Waiver | None:
        """First unexpired waiver covering this rule/device, if any."""
        day = today or date.today()
        for waiver in self.waivers:
            if waiver.expires < day:
                continue
            if waiver.covers(rule_id, device=device, platform=platform, role=role):
                return waiver
        return None

    def expired(self, today: date | None = None) -> tuple[Waiver, ...]:
        """Waivers past their expiry date, which no longer suppress anything."""
        day = today or date.today()
        return tuple(w for w in self.waivers if w.expires < day)

    def for_rule(self, rule_id: str) -> tuple[Waiver, ...]:
        return tuple(w for w in self.waivers if _glob(rule_id, (w.rule,)))

    # -- loading ----------------------------------------------------------- #
    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_WAIVERS_PATH) -> WaiverSet:
        """Load and validate a waivers YAML document."""
        waivers_path = Path(path)
        if not waivers_path.is_file():
            raise FileNotFoundError(f"waivers file not found: {waivers_path}")

        try:
            document = yaml.safe_load(waivers_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise WaiverError(f"{waivers_path.name}: invalid YAML: {exc}") from exc

        if document is None:
            raw_waivers: Any = []
        elif isinstance(document, dict):
            raw_waivers = document.get("waivers") or []
        elif isinstance(document, list):
            raw_waivers = document
        else:
            raise WaiverError(f"{waivers_path.name}: expected a 'waivers:' list")

        if not isinstance(raw_waivers, list):
            raise WaiverError(f"{waivers_path.name}: 'waivers' must be a list")

        waivers = tuple(
            Waiver.from_mapping(raw, index=i + 1) for i, raw in enumerate(raw_waivers)
        )
        ids = [w.id for w in waivers]
        duplicates = {i for i in ids if ids.count(i) > 1}
        if duplicates:
            raise WaiverError(f"duplicate waiver id(s): {', '.join(sorted(duplicates))}")
        return cls(waivers)


def _glob(value: str, patterns: tuple[str, ...]) -> bool:
    value = (value or "").strip().lower()
    return any(
        pattern == "*" or fnmatch.fnmatchcase(value, pattern.strip().lower())
        for pattern in patterns
    )


def _as_tuple(raw: Any, field: str, waiver_id: str) -> tuple[str, ...]:
    if raw is None:
        return ("*",)
    if isinstance(raw, str):
        items = raw.split(",")
    elif isinstance(raw, (list, tuple)):
        items = [str(item) for item in raw]
    else:
        raise WaiverError(f"waiver {waiver_id!r}: {field!r} must be a string or a list")

    cleaned = tuple(str(item).strip().lower() for item in items if str(item).strip())
    return cleaned or ("*",)


def _as_date(raw: Any, waiver_id: str) -> date:
    if isinstance(raw, date):
        return raw
    text = str(raw or "").strip()
    try:
        return date.fromisoformat(text)
    except ValueError as exc:
        raise WaiverError(
            f"waiver {waiver_id!r}: 'expires' must be an ISO date (YYYY-MM-DD), got {text!r}"
        ) from exc
