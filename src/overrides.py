"""Per-host rule overrides.

An override adjusts one or more parameters of a rule for devices matching a
name glob. It exists for the awkward middle ground between "the rule is wrong
everywhere" (edit the rule) and "this finding is accepted for now" (waive it):
a legacy device that needs a different NTP pattern, a weaker severity during a
migration, or a rule that simply does not make sense on one host.

Overrides never change a rule's ``id``, so waivers, reports and exemptions keep
pointing at the same stable identifier. Like rules, overrides are data and are
validated before anything is audited.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

import yaml

if TYPE_CHECKING:  # pragma: no cover - typing only; avoids an import cycle
    from .checker import Rule

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OVERRIDES_PATH = PROJECT_ROOT / "configs" / "overrides.yaml"

#: Fields an override may change. ``id``/``name``/selectors stay with the rule.
_ALLOWED_KEYS = frozenset(
    {
        "id",
        "rule",
        "device",
        "enabled",
        "severity",
        "type",
        "pattern",
        "expects",
        "scope",
        "require_block",
        "remediation",
    }
)


class OverrideError(ValueError):
    """Raised when overrides.yaml is malformed or does not fit the ruleset."""


@dataclass(frozen=True, slots=True)
class Override:
    """One conditional change to a rule's parameters for matching devices."""

    id: str
    rules: tuple[str, ...]
    devices: tuple[str, ...] = ("*",)
    enabled: bool | None = None
    severity: Any = None
    type: Any = None
    pattern: str | None = None
    expects: str | None = None
    scope: str | None = None
    require_block: bool | None = None
    remediation: tuple[str, ...] | None = None

    def matches(self, rule_id: str, device: str) -> bool:
        return _glob(rule_id, self.rules) and _glob(device, self.devices)

    def changes(self) -> dict[str, Any]:
        """Only the fields this override sets (unset fields stay untouched)."""
        fields: dict[str, Any] = {
            "severity": self.severity,
            "type": self.type,
            "pattern": self.pattern,
            "expects": self.expects,
            "scope": self.scope,
            "require_block": self.require_block,
            "remediation": self.remediation,
        }
        return {key: value for key, value in fields.items() if value is not None}

    def apply(self, rule: Rule) -> Rule:
        return replace(rule, **self.changes())

    def describe(self) -> str:
        targets = f"{','.join(self.rules)} on {','.join(self.devices)}"
        if self.enabled is False:
            return f"{self.id}: disables {targets}"
        changed = ", ".join(sorted(self.changes())) or "nothing"
        return f"{self.id}: {targets} ({changed})"

    @classmethod
    def from_mapping(cls, raw: dict[str, Any], *, index: int) -> Override:
        from .checker import RuleType, Severity  # noqa: PLC0415 - avoids cycle

        if not isinstance(raw, dict):
            raise OverrideError(
                f"override #{index}: expected a mapping, got {type(raw).__name__}"
            )

        unknown = sorted(set(raw) - _ALLOWED_KEYS)
        if unknown:
            raise OverrideError(
                f"override #{index}: unknown key(s) {', '.join(unknown)}"
            )

        override_id = str(raw.get("id") or f"OVERRIDE-{index:04d}").strip()
        if not raw.get("rule"):
            raise OverrideError(f"override {override_id!r}: missing key 'rule'")
        if not override_id:
            raise OverrideError(f"override #{index}: 'id' must be non-empty")

        rules = _as_glob_tuple(raw.get("rule"), "rule", override_id, required=True)
        devices = _as_glob_tuple(raw.get("device"), "device", override_id, default=("*",))

        severity = None
        if raw.get("severity") is not None:
            severity_raw = str(raw["severity"]).strip().upper()
            try:
                severity = Severity(severity_raw)
            except ValueError as exc:
                raise OverrideError(
                    f"override {override_id!r}: severity must be one of "
                    f"{[s.value for s in Severity]}, got {severity_raw!r}"
                ) from exc

        rule_type = None
        if raw.get("type") is not None:
            type_raw = str(raw["type"]).strip().lower()
            try:
                rule_type = RuleType(type_raw)
            except ValueError as exc:
                raise OverrideError(
                    f"override {override_id!r}: type must be one of "
                    f"{[t.value for t in RuleType]}, got {type_raw!r}"
                ) from exc

        pattern = _optional_regex(raw.get("pattern"), "pattern", override_id)
        scope = _optional_regex(raw.get("scope"), "scope", override_id)

        expects = raw.get("expects")
        expects_clean = None if expects is None else str(expects).strip()

        enabled = raw.get("enabled")
        if enabled is not None and not isinstance(enabled, bool):
            raise OverrideError(f"override {override_id!r}: 'enabled' must be true or false")

        require_block = raw.get("require_block")
        if require_block is not None and not isinstance(require_block, bool):
            raise OverrideError(
                f"override {override_id!r}: 'require_block' must be true or false"
            )

        remediation = None
        if "remediation" in raw and raw["remediation"] is not None:
            remediation = _as_remediation(raw["remediation"], override_id)

        return cls(
            id=override_id,
            rules=rules,
            devices=devices,
            enabled=enabled,
            severity=severity,
            type=rule_type,
            pattern=pattern,
            expects=expects_clean,
            scope=scope,
            require_block=require_block,
            remediation=remediation,
        )


@dataclass(frozen=True, slots=True)
class ResolvedOverride:
    """The merged result of every override matching one rule/device pair."""

    ids: tuple[str, ...]
    enabled: bool = True
    changes: dict[str, Any] | None = None

    @property
    def label(self) -> str:
        return ", ".join(self.ids)

    def apply(self, rule: Rule) -> Rule:
        if not self.changes:
            return rule
        try:
            return replace(rule, **self.changes)
        except Exception as exc:  # noqa: BLE001 - surfaced as an override error
            raise OverrideError(f"override {self.label}: {exc}") from exc


class OverrideSet:
    """An ordered collection of overrides, resolved per rule/device."""

    __slots__ = ("overrides",)

    def __init__(self, overrides: tuple[Override, ...] = ()) -> None:
        self.overrides = tuple(overrides)

    def __bool__(self) -> bool:
        return bool(self.overrides)

    def __len__(self) -> int:
        return len(self.overrides)

    def __iter__(self):
        return iter(self.overrides)

    def resolve(self, rule: Rule, *, device: str) -> ResolvedOverride | None:
        """Merge every override matching this rule id and device name."""
        matched = [o for o in self.overrides if o.matches(rule.id, device)]
        if not matched:
            return None
        enabled = True
        changes: dict[str, Any] = {}
        for override in matched:
            if override.enabled is not None:
                enabled = override.enabled
            changes.update(override.changes())
        return ResolvedOverride(
            ids=tuple(o.id for o in matched),
            enabled=enabled,
            changes=changes,
        )

    def validate_against(self, rules: tuple[Rule, ...]) -> None:
        """Fail fast when an override names no rule or produces an invalid rule."""
        from .checker import RuleError  # noqa: PLC0415 - avoids cycle

        for override in self.overrides:
            matching = [rule for rule in rules if _glob(rule.id, override.rules)]
            if not matching:
                raise OverrideError(
                    f"override {override.id!r}: rule {override.rules!r} matches no rule"
                )
            for rule in matching:
                try:
                    override.apply(rule)
                except RuleError as exc:
                    raise OverrideError(f"override {override.id!r}: {exc}") from exc

    @classmethod
    def from_file(cls, path: str | Path = DEFAULT_OVERRIDES_PATH) -> OverrideSet:
        """Load and validate an overrides YAML document."""
        overrides_path = Path(path)
        if not overrides_path.is_file():
            raise FileNotFoundError(f"overrides file not found: {overrides_path}")

        try:
            document = yaml.safe_load(overrides_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise OverrideError(f"{overrides_path.name}: invalid YAML: {exc}") from exc

        if document is None:
            raw_overrides: Any = []
        elif isinstance(document, dict):
            raw_overrides = document.get("overrides") or []
        elif isinstance(document, list):
            raw_overrides = document
        else:
            raise OverrideError(f"{overrides_path.name}: expected an 'overrides:' list")

        if not isinstance(raw_overrides, list):
            raise OverrideError(f"{overrides_path.name}: 'overrides' must be a list")

        overrides = tuple(
            Override.from_mapping(raw, index=i + 1) for i, raw in enumerate(raw_overrides)
        )
        ids = [o.id for o in overrides]
        duplicates = sorted({i for i in ids if ids.count(i) > 1})
        if duplicates:
            raise OverrideError(f"duplicate override id(s): {', '.join(duplicates)}")
        return cls(overrides)


def _glob(value: str, patterns: tuple[str, ...]) -> bool:
    value = (value or "").strip().lower()
    return any(
        pattern == "*" or fnmatch.fnmatchcase(value, pattern.strip().lower())
        for pattern in patterns
    )


def _as_glob_tuple(
    raw: Any,
    field: str,
    override_id: str,
    *,
    required: bool = False,
    default: tuple[str, ...] = ("*",),
) -> tuple[str, ...]:
    if raw is None:
        if required:
            raise OverrideError(f"override {override_id!r}: missing key {field!r}")
        return default
    if isinstance(raw, str):
        items = raw.split(",")
    elif isinstance(raw, (list, tuple)):
        items = [str(item) for item in raw]
    else:
        raise OverrideError(
            f"override {override_id!r}: {field!r} must be a string or a list"
        )
    cleaned = tuple(str(item).strip() for item in items if str(item).strip())
    if not cleaned:
        raise OverrideError(f"override {override_id!r}: {field!r} must not be empty")
    return cleaned


def _optional_regex(raw: Any, field: str, override_id: str) -> str | None:
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None
    flags = re.IGNORECASE if field == "scope" else re.MULTILINE
    try:
        re.compile(text, flags)
    except re.error as exc:
        raise OverrideError(
            f"override {override_id!r}: invalid {field} regex: {exc}"
        ) from exc
    return text


def _as_remediation(raw: Any, override_id: str) -> tuple[str, ...]:
    if isinstance(raw, str):
        items = [raw]
    elif isinstance(raw, (list, tuple)):
        items = [str(item) for item in raw]
    else:
        raise OverrideError(
            f"override {override_id!r}: 'remediation' must be a list of commands"
        )
    return tuple(str(item).strip() for item in items if str(item).strip())
