"""Rule loading and configuration evaluation for net-compliance-bot.

This module is deliberately transport-agnostic: it takes raw running-config
text (from disk today, from Netmiko/Napalm later) and returns typed results.
It never opens a network connection.

A rule may name a ``scope`` so it is evaluated inside a configuration block
instead of anywhere in the file; see :mod:`src.parser`.
"""

from __future__ import annotations

import re
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, replace
from enum import Enum
from pathlib import Path
from typing import Any

import yaml

from .overrides import OverrideSet
from .parser import GLOBAL_LABEL, SCOPE_GLOBAL, ConfigDocument, parse_config
from .selectors import Selector, first_value, split_patterns
from .waivers import WaiverSet

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RULES_PATH = PROJECT_ROOT / "configs" / "compliance_rules.yaml"

#: File extensions treated as device configs when auditing a directory.
CONFIG_SUFFIXES: tuple[str, ...] = (".cfg", ".conf", ".txt")

#: How many matching / offending lines to keep as evidence per rule.
MAX_EVIDENCE_LINES = 3


class Severity(str, Enum):
    """Impact of a failed rule."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"

    @property
    def weight(self) -> int:
        return {"HIGH": 3, "MEDIUM": 2, "LOW": 1}[self.value]


class RuleType(str, Enum):
    """Direction of the check."""

    MUST_CONTAIN = "must_contain"
    MUST_NOT_CONTAIN = "must_not_contain"


class Status(str, Enum):
    """Outcome of evaluating one rule against one device."""

    PASS = "PASS"
    FAIL = "FAIL"
    #: The rule does not apply to this device (selector mismatch). Never a finding.
    SKIP = "SKIP"
    #: The rule failed but a time-boxed waiver accepts the risk. Not a finding.
    WAIVED = "WAIVED"


class RuleError(ValueError):
    """Raised when compliance_rules.yaml is missing fields or is malformed."""


def _split_selector(raw: Any, field: str, rule_id: str) -> tuple[str, ...]:
    """Selector values from YAML; bad types become a RuleError."""
    try:
        return split_patterns(raw, field, f"rule {rule_id!r}")
    except ValueError as exc:
        raise RuleError(str(exc)) from exc

def _skipped(rule: Rule, *, platform: str, role: str) -> RuleResult:
    """A rule that a device selector pruned, with the reason recorded."""
    known = ", ".join(
        part
        for part in (
            f"platform {platform}" if platform else "",
            f"role {role}" if role else "",
        )
        if part
    )
    device_kind = known or "platform/role unknown"
    return RuleResult(
        rule=rule,
        status=Status.SKIP,
        details=f"not applicable to this device ({device_kind}); rule targets {rule.targeting}",
    )


@dataclass(frozen=True, slots=True)
class Rule:
    """A single compliance rule loaded from YAML."""

    id: str
    name: str
    description: str
    severity: Severity
    type: RuleType
    pattern: str
    remediation: tuple[str, ...] = ()
    expects: str = ""  # optional human-readable sample line, shown when a rule fails
    scope: str = ""  # optional block header regex; empty means the whole file
    require_block: bool = False  # missing scope block (not just a miss) is a failure
    platforms: tuple[str, ...] = ("*",)  # device platforms this rule applies to
    roles: tuple[str, ...] = ("*",)  # device roles this rule applies to
    exclude: tuple[str, ...] = ()  # devices this rule never applies to

    def __post_init__(self) -> None:
        if not self.id or not self.name:
            raise RuleError("rule 'id' and 'name' must be non-empty")
        if not self.pattern:
            raise RuleError(f"rule {self.id!r}: 'pattern' must be non-empty")
        try:
            re.compile(self.pattern, re.MULTILINE)
        except re.error as exc:  # pragma: no cover - config authoring error
            raise RuleError(f"rule {self.id!r}: invalid regex: {exc}") from exc
        if self.scope:
            try:
                re.compile(self.scope, re.IGNORECASE)
            except re.error as exc:
                raise RuleError(f"rule {self.id!r}: invalid scope regex: {exc}") from exc

    @classmethod
    def from_mapping(cls, raw: dict[str, Any], *, index: int) -> Rule:
        """Build a validated rule from a YAML mapping."""
        if not isinstance(raw, dict):
            raise RuleError(f"rule #{index}: expected a mapping, got {type(raw).__name__}")

        missing = [k for k in ("id", "name", "description", "severity", "type", "pattern") if k not in raw]
        if missing:
            raise RuleError(f"rule #{index} ({raw.get('id', '<no id>')}): missing key(s) {', '.join(missing)}")

        severity_raw = str(raw["severity"]).strip().upper()
        type_raw = str(raw["type"]).strip().lower()

        try:
            severity = Severity(severity_raw)
        except ValueError as exc:
            raise RuleError(
                f"rule {raw['id']!r}: severity must be one of {[s.value for s in Severity]}, got {severity_raw!r}"
            ) from exc

        try:
            rule_type = RuleType(type_raw)
        except ValueError as exc:
            raise RuleError(
                f"rule {raw['id']!r}: type must be one of {[t.value for t in RuleType]}, got {type_raw!r}"
            ) from exc

        remediation_raw = raw.get("remediation") or []
        if isinstance(remediation_raw, str):
            remediation: tuple[str, ...] = (remediation_raw,)
        elif isinstance(remediation_raw, Iterable):
            remediation = tuple(str(cmd).strip() for cmd in remediation_raw if str(cmd).strip())
        else:
            raise RuleError(f"rule {raw['id']!r}: 'remediation' must be a list of commands")

        return cls(
            id=str(raw["id"]).strip(),
            name=str(raw["name"]).strip(),
            description=" ".join(str(raw["description"]).split()),
            severity=severity,
            type=rule_type,
            pattern=str(raw["pattern"]),
            remediation=remediation,
            expects=str(raw.get("expects") or "").strip(),
            scope=str(raw.get("scope") or "").strip(),
            require_block=bool(raw.get("require_block", False)),
            platforms=_split_selector(
                first_value(raw, "platform", "platforms"), "platform", str(raw["id"])
            )
            or ("*",),
            roles=_split_selector(first_value(raw, "role", "roles"), "role", str(raw["id"])) or ("*",),
            exclude=_split_selector(raw.get("exclude"), "exclude", str(raw["id"])),
        )

    @property
    def selector(self) -> Selector:
        """The device selector built from ``platforms`` / ``roles`` / ``exclude``."""
        return Selector(platforms=self.platforms, roles=self.roles, exclude=self.exclude)

    @property
    def targeting(self) -> str:
        """Short description of which devices this rule targets ("" when all)."""
        return self.selector.describe()

    def applies_to(self, *, platform: str = "", role: str = "") -> bool:
        """True when this rule should be evaluated for a device."""
        return self.selector.applies(platform=platform, role=role)

    @property
    def pattern_hint(self) -> str:
        """Human-friendly hint: the declared sample line, else a shortened regex."""
        return self.expects or self.pattern

    def evaluate(self, config_text: str, *, document: ConfigDocument | None = None) -> RuleResult:
        """Evaluate this rule against a raw configuration blob."""
        if not self.scoped:
            return self._evaluate_flat(config_text)
        parsed = document if document is not None else parse_config(config_text)
        return self._evaluate_scoped(parsed)

    @property
    def scoped(self) -> bool:
        return bool(self.scope)

    # -- evaluation modes -------------------------------------------------- #
    def _evaluate_flat(self, config_text: str) -> RuleResult:
        compiled = re.compile(self.pattern, re.MULTILINE)
        evidence = _collect_evidence(compiled, config_text)
        hit = bool(evidence)

        if self.type is RuleType.MUST_CONTAIN:
            status = Status.PASS if hit else Status.FAIL
            if hit:
                details = "found " + _format_evidence(evidence)
            else:
                details = "no matching line"
                if self.pattern_hint:
                    details += f" (expected {self.pattern_hint})"
        else:
            status = Status.FAIL if hit else Status.PASS
            if hit:
                details = "found " + _format_evidence(evidence)
            else:
                details = "not present"

        return RuleResult(
            rule=self,
            status=status,
            evidence=evidence,
            details=details,
        )

    def _evaluate_scoped(self, document: ConfigDocument) -> RuleResult:
        """Evaluate inside matching blocks (or at top level for ``global``)."""
        compiled = re.compile(self.pattern, re.MULTILINE)

        is_global = self.scope.lower() == SCOPE_GLOBAL
        if is_global:
            segments: list[tuple[str, str]] = [(GLOBAL_LABEL, document.global_text)]
        else:
            segments = [(block.name, block.subtree_text) for block in document.find(self.scope)]

        # Evidence carries its block header, so a finding says where it lives.
        evidence: list[str] = []
        # Keyed by raw label so the "missing in" check below compares like-for-like.
        offenders: set[str] = set()
        for label, text in segments:
            for match in _collect_evidence(compiled, text):
                rendered = match if label == GLOBAL_LABEL else f"{label} :: {match}"
                if rendered not in evidence:
                    evidence.append(rendered)
                offenders.add(label)

        def display(label: str) -> str:
            return "top-level" if label == GLOBAL_LABEL else label

        hit = bool(evidence)
        scope_label = self._scope_label()

        # A scoped rule whose block is missing entirely.
        if not segments and not is_global:
            if self.require_block:
                return RuleResult(
                    rule=self,
                    status=Status.FAIL,
                    details=f"no {scope_label} block present",
                )
            if self.type is RuleType.MUST_CONTAIN:
                return RuleResult(
                    rule=self,
                    status=Status.PASS,
                    details=f"no {scope_label} block present (rule not applicable)",
                )
            return RuleResult(
                rule=self,
                status=Status.PASS,
                details=f"no {scope_label} block present",
            )

        if self.type is RuleType.MUST_CONTAIN:
            if not segments:
                return RuleResult(
                    rule=self,
                    status=Status.PASS,
                    evidence=tuple(evidence),
                    details=f"found in {', '.join(sorted(offenders))}",
                )
            missing = [label for label, _ in segments if label not in offenders]
            if missing:
                details = f"missing in {', '.join(display(label) for label in missing)}"
                if self.pattern_hint:
                    details += f" (expected {self.pattern_hint})"
                return RuleResult(rule=self, status=Status.FAIL, evidence=(), details=details)
            return RuleResult(
                rule=self,
                status=Status.PASS,
                evidence=tuple(evidence),
                details=f"found in {', '.join(sorted(offenders))}",
            )

        # must_not_contain
        if hit:
            return RuleResult(
                rule=self,
                status=Status.FAIL,
                evidence=tuple(evidence),
                details=f"found in {', '.join(sorted(offenders))}",
            )
        return RuleResult(
            rule=self,
            status=Status.PASS,
            details=f"not present in {len(segments)} {scope_label} block(s)",
        )

    def _scope_label(self) -> str:
        """Readable name for a scope pattern, e.g. ``^line\\s+vty`` -> ``line vty``."""
        if self.scope.lower() == SCOPE_GLOBAL:
            return "top-level"
        label = self.scope.strip()
        label = label.removeprefix("^").removesuffix("$")
        label = label.replace("\\s+", " ").replace("\\s*", " ").replace("\\", "")
        return label.strip() or self.scope


@dataclass(frozen=True, slots=True)
class RuleResult:
    """Outcome of one rule for one device."""

    rule: Rule
    status: Status
    evidence: tuple[str, ...] = ()
    details: str = ""
    waiver_id: str = ""
    waiver_reason: str = ""
    waiver_expires: str = ""
    override_id: str = ""

    @property
    def passed(self) -> bool:
        return self.status is Status.PASS

    @property
    def skipped(self) -> bool:
        return self.status is Status.SKIP

    @property
    def waived(self) -> bool:
        return self.status is Status.WAIVED

    @property
    def counted(self) -> bool:
        """True when this result participates in scoring (skips/waivers do not)."""
        return self.status in (Status.PASS, Status.FAIL)


@dataclass(frozen=True, slots=True)
class DeviceReport:
    """All rule results for a single device."""

    device: str
    source: str
    results: tuple[RuleResult, ...]
    platform: str = ""
    role: str = ""

    @property
    def total(self) -> int:
        """Rules actually evaluated (rules skipped by a selector are excluded)."""
        return sum(1 for r in self.results if r.counted)

    @property
    def passed(self) -> tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.passed)

    @property
    def failed(self) -> tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.status is Status.FAIL)

    @property
    def skipped(self) -> tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.skipped)

    @property
    def waived(self) -> tuple[RuleResult, ...]:
        """Failed rules whose risk is accepted by an active waiver."""
        return tuple(r for r in self.results if r.waived)

    @property
    def score(self) -> int:
        """Percentage of applicable rules passed, rounded to the nearest integer."""
        if not self.total:
            return 0
        return round(100 * len(self.passed) / self.total)

    @property
    def compliant(self) -> bool:
        return not self.failed

    @property
    def applicable(self) -> bool:
        """True when at least one rule targeted this device."""
        return any(not result.skipped for result in self.results)

    @property
    def verdict(self) -> str:
        if not self.applicable:
            return "NO APPLICABLE RULES"
        if self.compliant:
            return f"COMPLIANT ({len(self.waived)} waived)" if self.waived else "COMPLIANT"
        high = sum(1 for r in self.failed if r.rule.severity is Severity.HIGH)
        return f"NON-COMPLIANT ({high} high)" if high else "NON-COMPLIANT"

    def by_severity(self, severity: Severity) -> tuple[RuleResult, ...]:
        return tuple(r for r in self.results if r.rule.severity is severity)

    @property
    def weighted_score(self) -> int:
        """Severity-weighted score: high findings cost more than low ones."""
        total_weight = sum(r.rule.severity.weight for r in self.results if r.counted)
        if not total_weight:
            return 0
        earned = sum(r.rule.severity.weight for r in self.results if r.passed)
        return round(100 * earned / total_weight)


@dataclass(frozen=True, slots=True)
class AuditSummary:
    """Aggregate view across every audited device."""

    reports: tuple[DeviceReport, ...]

    @property
    def devices(self) -> int:
        return len(self.reports)

    @property
    def compliant_devices(self) -> tuple[DeviceReport, ...]:
        """Devices with rules applied that passed all of them."""
        return tuple(r for r in self.reports if r.applicable and r.compliant)

    @property
    def audited_devices(self) -> tuple[DeviceReport, ...]:
        """Devices that had at least one applicable rule."""
        return tuple(r for r in self.reports if r.applicable)

    @property
    def total(self) -> int:
        return sum(r.total for r in self.reports)

    @property
    def passed(self) -> int:
        return sum(len(r.passed) for r in self.reports)

    @property
    def skipped(self) -> int:
        """Rule/device combinations pruned by a platform/role selector."""
        return sum(len(r.skipped) for r in self.reports)

    @property
    def waived(self) -> int:
        """Failed rule/device combinations covered by an active waiver."""
        return sum(len(r.waived) for r in self.reports)

    @property
    def failed(self) -> int:
        return sum(len(r.failed) for r in self.reports)

    @property
    def score(self) -> int:
        return round(100 * self.passed / self.total) if self.total else 0

    @property
    def weighted_score(self) -> int:
        weight_total = sum(
            r.rule.severity.weight for rep in self.reports for r in rep.results if r.counted
        )
        if not weight_total:
            return 0
        weight_earned = sum(
            r.rule.severity.weight for rep in self.reports for r in rep.results if r.passed
        )
        return round(100 * weight_earned / weight_total)


class ComplianceChecker:
    """Loads rules once and applies them to any number of device configs."""

    def __init__(
        self,
        rules: Sequence[Rule],
        *,
        waivers: WaiverSet | None = None,
        overrides: OverrideSet | None = None,
    ) -> None:
        if not rules:
            raise RuleError("at least one compliance rule is required")
        self.rules: tuple[Rule, ...] = tuple(rules)
        self.waivers: WaiverSet = waivers if waivers is not None else WaiverSet()
        self.overrides: OverrideSet = overrides if overrides is not None else OverrideSet()
        self.overrides.validate_against(self.rules)

    @classmethod
    def from_rules_file(
        cls,
        path: str | Path = DEFAULT_RULES_PATH,
        *,
        waivers: WaiverSet | None = None,
        overrides: OverrideSet | None = None,
    ) -> ComplianceChecker:
        """Load and validate rules from a YAML document."""
        rules_path = Path(path)
        if not rules_path.is_file():
            raise FileNotFoundError(f"rules file not found: {rules_path}")

        try:
            document = yaml.safe_load(rules_path.read_text(encoding="utf-8"))
        except yaml.YAMLError as exc:
            raise RuleError(f"{rules_path.name}: invalid YAML: {exc}") from exc

        if isinstance(document, dict):
            raw_rules = document.get("rules")
        elif isinstance(document, list):
            raw_rules = document
        else:
            raw_rules = None

        if not isinstance(raw_rules, list) or not raw_rules:
            raise RuleError(f"{rules_path.name}: expected a non-empty 'rules:' list")

        rules = tuple(Rule.from_mapping(raw, index=i + 1) for i, raw in enumerate(raw_rules))
        duplicates = {r.id for r in rules if sum(1 for other in rules if other.id == r.id) > 1}
        if duplicates:
            raise RuleError(f"duplicate rule id(s): {', '.join(sorted(duplicates))}")
        return cls(rules, waivers=waivers, overrides=overrides)

    def _effective_rule(self, rule: Rule, *, device: str) -> tuple[Rule, Any]:
        """Apply matching per-host overrides to one rule (pure)."""
        resolved = self.overrides.resolve(rule, device=device)
        if resolved is None or not resolved.enabled:
            return rule, resolved
        return resolved.apply(rule), resolved

    def applicable_rules(
        self,
        *,
        platform: str = "",
        role: str = "",
        device: str = "",
    ) -> tuple[Rule, ...]:
        """Rules whose selector matches this device after per-host overrides."""
        effective: list[Rule] = []
        for base in self.rules:
            rule, resolved = self._effective_rule(base, device=device)
            if resolved is not None and not resolved.enabled:
                continue
            if rule.applies_to(platform=platform, role=role):
                effective.append(rule)
        return tuple(effective)

    def check_text(
        self,
        config_text: str,
        *,
        device: str,
        source: str = "<memory>",
        platform: str = "",
        role: str = "",
    ) -> DeviceReport:
        """Evaluate the applicable rules against raw configuration text.

        Rules whose selector does not match ``platform``/``role`` come back as
        ``Status.SKIP``: visible in reports, but neither a pass nor a finding.
        """
        normalized = config_text.replace("\r\n", "\n").replace("\r", "\n")
        effective = [
            (base, *self._effective_rule(base, device=device)) for base in self.rules
        ]
        applicable = [
            rule
            for _, rule, resolved in effective
            if (resolved is None or resolved.enabled)
            and rule.applies_to(platform=platform, role=role)
        ]
        # Parse once per device: scoped rules share the same block tree.
        document = None
        if any(rule.scoped for rule in applicable):
            document = parse_config(normalized)

        results: list[RuleResult] = []
        for _, rule, resolved in effective:
            if resolved is not None and not resolved.enabled:
                results.append(
                    RuleResult(
                        rule=rule,
                        status=Status.SKIP,
                        details=f"disabled by override {resolved.label}",
                        override_id=resolved.label,
                    )
                )
                continue
            if not rule.applies_to(platform=platform, role=role):
                skipped = _skipped(rule, platform=platform, role=role)
                if resolved is not None:
                    skipped = replace(skipped, override_id=resolved.label)
                results.append(skipped)
                continue
            result = rule.evaluate(normalized, document=document)
            if resolved is not None:
                result = replace(result, override_id=resolved.label)
            if result.status is Status.FAIL:
                waiver = self.waivers.active_for(
                    rule.id, device=device, platform=platform, role=role
                )
                if waiver is not None:
                    result = replace(
                        result,
                        status=Status.WAIVED,
                        waiver_id=waiver.id,
                        waiver_reason=waiver.reason,
                        waiver_expires=waiver.expires.isoformat(),
                    )
            results.append(result)

        return DeviceReport(
            device=device,
            source=source,
            platform=platform,
            role=role,
            results=tuple(results),
        )

    def check_file(self, config_path: str | Path) -> DeviceReport:
        """Evaluate a running-config file on disk."""
        path = Path(config_path)
        if not path.is_file():
            raise FileNotFoundError(f"config not found: {path}")
        text = path.read_text(encoding="utf-8", errors="replace")
        return self.check_text(text, device=_device_name(path), source=str(path))

    def check_directory(
        self,
        directory: str | Path,
        *,
        suffixes: Sequence[str] = CONFIG_SUFFIXES,
    ) -> AuditSummary:
        """Audit every config file in a directory (non-recursive), sorted by name."""
        root = Path(directory)
        if not root.is_dir():
            raise NotADirectoryError(f"not a directory: {root}")

        allowed = {s.lower() for s in suffixes}
        files = sorted(
            (p for p in root.iterdir() if p.is_file() and p.suffix.lower() in allowed),
            key=lambda p: p.name.lower(),
        )
        if not files:
            raise FileNotFoundError(
                f"no config files ({', '.join(sorted(allowed))}) found in {root}"
            )

        reports = tuple(self.check_file(p) for p in files)
        return AuditSummary(reports=reports)


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _collect_evidence(compiled: re.Pattern[str], text: str) -> tuple[str, ...]:
    """Return up to MAX_EVIDENCE_LINES distinct matching lines, in file order."""
    seen: list[str] = []
    for match in compiled.finditer(text):
        line = match.group(0).strip()
        if not line:
            # Anchor-only match (e.g. ^\s*$): fall back to the full source line.
            start = text.rfind("\n", 0, match.start()) + 1
            end = text.find("\n", match.start())
            line = text[start : end if end != -1 else len(text)].strip()
        if line and line not in seen:
            seen.append(line)
        if len(seen) >= MAX_EVIDENCE_LINES:
            break
    return tuple(seen)


def _format_evidence(evidence: Sequence[str]) -> str:
    return " | ".join(f"`{line}`" for line in evidence) if evidence else "(none)"


def _shorten(pattern: str, limit: int = 48) -> str:
    return pattern if len(pattern) <= limit else pattern[: limit - 1] + "…"


def _device_name(path: Path) -> str:
    """core-rtr-01.cfg -> core-rtr-01"""
    return path.stem


def iter_configs(directory: str | Path, suffixes: Sequence[str] = CONFIG_SUFFIXES) -> Iterator[Path]:
    """Yield config files in ``directory`` (helper for custom reporting)."""
    for path in sorted(Path(directory).iterdir(), key=lambda p: p.name.lower()):
        if path.is_file() and path.suffix.lower() in {s.lower() for s in suffixes}:
            yield path
