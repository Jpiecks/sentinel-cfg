"""Report export for net-compliance-bot: JSON + Markdown into ``reports/``.

The reporter is a pure renderer: it turns an :class:`~src.checker.AuditSummary`
(plus optional collection failures and drift) into bytes. Writing files is a
single small function at the bottom, so the same payloads can be printed to
stdout, uploaded as a CI artifact, or compared in a test without touching disk.

File naming mirrors backups::

    reports/audit_<YYYYMMDD_HHMMSS>.json
    reports/audit_<YYYYMMDD_HHMMSS>.md
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from .checker import AuditSummary, DeviceReport, Rule, RuleResult, Severity, Status
from .collector import CollectionFailure
from .drift import DriftReport
from .waivers import WaiverSet

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_REPORT_DIR = PROJECT_ROOT / "reports"

#: Bumped when the JSON shape changes, so downstream consumers can branch.
SCHEMA_VERSION = 1

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_VERSION = "2.1.0"
SARIF_LEVEL: dict[Severity, str] = {
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


@dataclass(frozen=True, slots=True)
class ReportPaths:
    """Where a generated report landed."""

    json: Path | None
    markdown: Path | None

    def __bool__(self) -> bool:
        return self.json is not None or self.markdown is not None

    @property
    def both(self) -> tuple[Path, ...]:
        return tuple(p for p in (self.json, self.markdown) if p is not None)


class Reporter:
    """Builds and writes audit reports in JSON and Markdown."""

    def __init__(self, report_dir: str | Path = DEFAULT_REPORT_DIR) -> None:
        self.report_dir = Path(report_dir)

    # -- payload builders -------------------------------------------------- #
    def build(
        self,
        summary: AuditSummary,
        *,
        fail_on: Severity | None = None,
        mode: str = "offline",
        failures: Sequence[CollectionFailure] = (),
        drift: DriftReport | None = None,
        generated: datetime | None = None,
        waivers: WaiverSet | None = None,
    ) -> dict[str, Any]:
        """Everything a report needs, as plain JSON-serialisable data."""
        when = generated or datetime.now()
        gate = fail_on or Severity.HIGH
        manual = _manual_fixes(summary)
        expired = waivers.expired() if waivers is not None else ()
        return {
            "schema_version": SCHEMA_VERSION,
            "generated_at": when.isoformat(timespec="seconds"),
            "generated_stamp": when.strftime("%Y%m%d_%H%M%S"),
            "mode": mode,
            "fail_on": gate.value,
            "summary": {
                "devices": summary.devices,
                "applicable_devices": len(summary.audited_devices),
                "compliant_devices": len(summary.compliant_devices),
                "noncompliant_devices": sum(1 for r in summary.reports if r.failed),
                "rules_evaluated": summary.total,
                "rules_skipped": summary.skipped,
                "rules_waived": summary.waived,
                "rules_passed": summary.passed,
                "rules_failed": summary.failed,
                "score": summary.score,
                "weighted_score": summary.weighted_score,
                "exit_code": 1 if _gate_failed(summary, gate) else 0,
                "high_findings": _count_severity(summary, Severity.HIGH),
                "medium_findings": _count_severity(summary, Severity.MEDIUM),
                "low_findings": _count_severity(summary, Severity.LOW),
            },
            "devices": [_device_payload(report) for report in summary.reports],
            "failures": [failure.as_dict() for failure in failures],
            "drift": drift.as_dict() if drift is not None else None,
            "manual_fix_needed": manual,
            "expired_waivers": [waiver.as_dict() for waiver in expired],
        }

    # -- renderers --------------------------------------------------------- #
    def to_json(
        self,
        summary: AuditSummary,
        *,
        fail_on: Severity | None = None,
        mode: str = "offline",
        failures: Sequence[CollectionFailure] = (),
        drift: DriftReport | None = None,
        generated: datetime | None = None,
        waivers: WaiverSet | None = None,
    ) -> str:
        payload = self.build(
            summary,
            fail_on=fail_on,
            mode=mode,
            failures=failures,
            drift=drift,
            generated=generated,
            waivers=waivers,
        )
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    def to_markdown(
        self,
        summary: AuditSummary,
        *,
        fail_on: Severity | None = None,
        mode: str = "offline",
        failures: Sequence[CollectionFailure] = (),
        drift: DriftReport | None = None,
        generated: datetime | None = None,
        waivers: WaiverSet | None = None,
    ) -> str:
        payload = self.build(
            summary,
            fail_on=fail_on,
            mode=mode,
            failures=failures,
            drift=drift,
            generated=generated,
            waivers=waivers,
        )
        return render_markdown(payload)

    # -- file output ------------------------------------------------------- #
    def write(
        self,
        summary: AuditSummary,
        *,
        fail_on: Severity | None = None,
        mode: str = "offline",
        failures: Sequence[CollectionFailure] = (),
        drift: DriftReport | None = None,
        generated: datetime | None = None,
        path: str | Path | None = None,
        waivers: WaiverSet | None = None,
    ) -> ReportPaths:
        """Write ``audit_<stamp>.json`` and ``.md``, or a single ``path``.

        When ``path`` ends in ``.json`` or ``.md`` only that format is written;
        a directory (or any other suffix) gets the timestamped pair.
        """
        when = generated or datetime.now()
        stamp = when.strftime("%Y%m%d_%H%M%S")
        json_text = self.to_json(
            summary,
            fail_on=fail_on,
            mode=mode,
            failures=failures,
            drift=drift,
            generated=when,
            waivers=waivers,
        )
        markdown_text = self.to_markdown(
            summary,
            fail_on=fail_on,
            mode=mode,
            failures=failures,
            drift=drift,
            generated=when,
            waivers=waivers,
        )

        if path is not None:
            target = Path(path)
            suffix = target.suffix.lower()
            if suffix == ".json":
                return ReportPaths(json=_write(target, json_text), markdown=None)
            if suffix in (".md", ".markdown"):
                return ReportPaths(json=None, markdown=_write(target, markdown_text))
            directory = target
        else:
            directory = self.report_dir

        directory.mkdir(parents=True, exist_ok=True)
        json_path = _unique(directory / f"audit_{stamp}.json")
        markdown_path = _unique(directory / f"audit_{stamp}.md")
        return ReportPaths(
            json=_write(json_path, json_text),
            markdown=_write(markdown_path, markdown_text),
        )

    # -- SARIF (GitHub code scanning) -------------------------------------- #
    def build_sarif(
        self,
        summary: AuditSummary,
        *,
        mode: str = "offline",
        fail_on: Severity | None = None,
        generated: datetime | None = None,
    ) -> dict[str, Any]:
        """Build a SARIF 2.1.0 document for failing and waived findings.

        Failed results become normal alerts; waived results are emitted with a
        SARIF suppression (external / accepted) so code scanning shows they are
        known and accepted rather than silently hiding them.
        """
        from . import __version__  # noqa: PLC0415 - avoids an import cycle

        when = generated or datetime.now()
        gate = fail_on or Severity.HIGH
        rules: dict[str, Rule] = {}
        for report in summary.reports:
            for result in report.results:
                if result.status in (Status.FAIL, Status.WAIVED):
                    rules.setdefault(result.rule.id, result.rule)
        rule_index = {rule_id: idx for idx, rule_id in enumerate(rules)}

        results: list[dict[str, Any]] = []
        for report in summary.reports:
            for result in report.results:
                if result.status is Status.FAIL:
                    results.append(
                        _sarif_result(report, result, rule_index[result.rule.id])
                    )
                elif result.status is Status.WAIVED:
                    item = _sarif_result(report, result, rule_index[result.rule.id])
                    item["suppressions"] = [
                        {
                            "kind": "external",
                            "status": "accepted",
                            "justification": (
                                f"waiver {result.waiver_id} until {result.waiver_expires}: "
                                f"{result.waiver_reason}"
                            ),
                        }
                    ]
                    results.append(item)

        run_properties = {
            "mode": mode,
            "generated_at": when.isoformat(timespec="seconds"),
            "fail_on": gate.value,
            "exit_code": 1 if _gate_failed(summary, gate) else 0,
            "devices": summary.devices,
            "applicable_devices": len(summary.audited_devices),
            "compliant_devices": len(summary.compliant_devices),
            "rules_evaluated": summary.total,
            "rules_passed": summary.passed,
            "rules_failed": summary.failed,
            "rules_waived": summary.waived,
            "rules_skipped": summary.skipped,
            "score": summary.score,
            "weighted_score": summary.weighted_score,
        }
        return {
            "$schema": SARIF_SCHEMA,
            "version": SARIF_VERSION,
            "runs": [
                {
                    "tool": {
                        "driver": {
                            "name": "net-compliance-bot",
                            "version": __version__,
                            "rules": [_sarif_rule(rule) for rule in rules.values()],
                        }
                    },
                    "results": results,
                    "properties": run_properties,
                }
            ],
        }

    def to_sarif(
        self,
        summary: AuditSummary,
        *,
        mode: str = "offline",
        fail_on: Severity | None = None,
        generated: datetime | None = None,
    ) -> str:
        payload = self.build_sarif(
            summary, mode=mode, fail_on=fail_on, generated=generated
        )
        return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"

    def write_sarif(
        self,
        summary: AuditSummary,
        *,
        mode: str = "offline",
        fail_on: Severity | None = None,
        generated: datetime | None = None,
        path: str | Path | None = None,
    ) -> Path:
        """Write ``audit_<stamp>.sarif``, or an explicit file/directory path."""
        when = generated or datetime.now()
        stamp = when.strftime("%Y%m%d_%H%M%S")
        text = self.to_sarif(summary, mode=mode, fail_on=fail_on, generated=when)

        if path is None:
            target = self.report_dir / f"audit_{stamp}.sarif"
        else:
            target = Path(path)
            if target.is_dir() or target.suffix.lower() == "":
                target = target / f"audit_{stamp}.sarif"
        target.parent.mkdir(parents=True, exist_ok=True)
        return _write(_unique(target), text)


# --------------------------------------------------------------------------- #
# SARIF helpers
# --------------------------------------------------------------------------- #
def _sarif_level(severity: Severity) -> str:
    return SARIF_LEVEL.get(severity, "warning")


def _sarif_uri(report: DeviceReport) -> str:
    """Use the config file URI offline; a synthetic device URI for live audits."""
    source = (report.source or "").strip()
    if source.lower().endswith((".cfg", ".conf", ".txt")):
        return source.replace("\\", "/")
    return f"device/{report.device}.cfg"


def _sarif_rule(rule: Rule) -> dict[str, Any]:
    help_lines = [rule.description]
    if rule.remediation:
        help_lines.extend(["", "Remediation:", *[f"- {cmd}" for cmd in rule.remediation]])
    return {
        "id": rule.id,
        "name": rule.id,
        "shortDescription": {"text": rule.name},
        "fullDescription": {"text": rule.description},
        "help": {"text": "\n".join(help_lines)},
        "defaultConfiguration": {"level": _sarif_level(rule.severity)},
        "properties": {
            "severity": rule.severity.value,
            "type": rule.type.value,
            "pattern": rule.pattern,
            "scope": rule.scope or None,
            "targeting": rule.targeting or None,
        },
    }


def _sarif_result(
    report: DeviceReport, result: RuleResult, rule_index: int = 0
) -> dict[str, Any]:
    rule = result.rule
    fingerprint = hashlib.sha256(
        f"{rule.id}\x00{report.device}".encode()
    ).hexdigest()[:16]
    message = f"[{report.device}] {rule.name}: {result.details}"
    properties: dict[str, Any] = {
        "device": report.device,
        "severity": rule.severity.value,
        "type": rule.type.value,
        "details": result.details,
        "evidence": list(result.evidence),
        "remediation": list(rule.remediation),
        "platform": report.platform or None,
        "role": report.role or None,
    }
    if result.override_id:
        properties["override_id"] = result.override_id
    if result.waiver_id:
        properties["waiver_id"] = result.waiver_id
        properties["waiver_reason"] = result.waiver_reason
        properties["waiver_expires"] = result.waiver_expires
    return {
        "ruleId": rule.id,
        "ruleIndex": rule_index,
        "level": _sarif_level(rule.severity),
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": _sarif_uri(report)},
                    "region": {"startLine": 1},
                }
            }
        ],
        "partialFingerprints": {"netComplianceBot/v1": fingerprint},
        "properties": properties,
    }


# --------------------------------------------------------------------------- #
# per-device payload
# --------------------------------------------------------------------------- #
def _device_payload(report: DeviceReport) -> dict[str, Any]:
    return {
        "device": report.device,
        "source": report.source,
        "platform": report.platform or None,
        "role": report.role or None,
        "compliant": report.compliant,
        "applicable": report.applicable,
        "verdict": report.verdict,
        "score": report.score,
        "weighted_score": report.weighted_score,
        "rules_total": report.total,
        "rules_passed": len(report.passed),
        "rules_failed": len(report.failed),
        "rules_skipped": len(report.skipped),
        "rules_waived": len(report.waived),
        "findings": [
            {
                "id": result.rule.id,
                "name": result.rule.name,
                "severity": result.rule.severity.value,
                "type": result.rule.type.value,
                "description": result.rule.description,
                "pattern": result.rule.pattern,
                "scope": result.rule.scope or None,
                "details": result.details,
                "evidence": list(result.evidence),
                "remediation": list(result.rule.remediation),
            }
            for result in report.failed
        ],
        "passed_rules": [result.rule.id for result in report.passed],
        "skipped_rules": [
            {"id": result.rule.id, "reason": result.details} for result in report.skipped
        ],
        "waived_findings": [
            {
                "id": result.rule.id,
                "name": result.rule.name,
                "severity": result.rule.severity.value,
                "details": result.details,
                "evidence": list(result.evidence),
                "waiver_id": result.waiver_id,
                "waiver_reason": result.waiver_reason,
                "waiver_expires": result.waiver_expires,
            }
            for result in report.waived
        ],
        "overrides_applied": [
            {"id": result.rule.id, "override_id": result.override_id}
            for result in report.results
            if result.override_id and not result.skipped
        ],
    }


def _manual_fixes(summary: AuditSummary) -> list[dict[str, Any]]:
    """Findings whose remediation still contains an operator placeholder."""
    needed: list[dict[str, Any]] = []
    for report in summary.reports:
        for result in report.failed:
            placeholders = [c for c in result.rule.remediation if "<" in c and ">" in c]
            if not placeholders:
                continue
            needed.append(
                {
                    "device": report.device,
                    "rule": result.rule.id,
                    "commands": placeholders,
                    "reason": "remediation contains a placeholder that must be filled by a human",
                }
            )
    return needed


def _count_severity(summary: AuditSummary, severity: Severity) -> int:
    return sum(
        1
        for report in summary.reports
        for result in report.failed
        if result.rule.severity is severity
    )


def _gate_failed(summary: AuditSummary, gate: Severity) -> bool:
    return any(
        result.rule.severity.weight >= gate.weight
        for report in summary.reports
        for result in report.failed
    )


# --------------------------------------------------------------------------- #
# markdown
# --------------------------------------------------------------------------- #
def render_markdown(payload: dict[str, Any]) -> str:
    """Render the JSON payload as a self-contained report.

    Markdown is written with ASCII punctuation only: it gets read inside
    terminals, `less` and GitHub diffs that are not always UTF-8.
    """
    summary = payload["summary"]
    gate: str = payload["fail_on"]
    lines: list[str] = []
    add = lines.append

    verdict = "PASS" if summary["exit_code"] == 0 else "FAIL"
    add(f"# Compliance audit — {payload['generated_at']}")
    add("")
    add(f"**Result: {verdict}** | mode `{payload['mode']}` | gate `--fail-on {gate}`")
    add("")

    # summary table
    add("## Summary")
    add("")
    add("| Metric | Value |")
    add("|--------|-------|")
    add(f"| Devices audited | {summary['devices']} |")
    add(f"| Compliant | {summary['compliant_devices']} |")
    add(f"| Non-compliant | {summary['noncompliant_devices']} |")
    if summary.get("rules_skipped"):
        add(f"| Rules skipped (device selector) | {summary['rules_skipped']} |")
    if summary.get("rules_waived"):
        add(f"| Rules waived (accepted risk) | {summary['rules_waived']} |")
    add(f"| Rules | {summary['rules_passed']}/{summary['rules_evaluated']} passed |")
    add(f"| Score | {summary['score']}% |")
    add(f"| Weighted score | {summary['weighted_score']}% |")
    add(
        "| Findings | "
        f"{summary['high_findings']} HIGH | {summary['medium_findings']} MEDIUM | "
        f"{summary['low_findings']} LOW |"
    )
    add(f"| Exit code | `{summary['exit_code']}` |")
    add("")

    # device table
    add("## Devices")
    add("")
    add("| Device | Rules | Score | Verdict | Source |")
    add("|--------|-------|-------|---------|--------|")
    for device in payload["devices"]:
        add(
            f"| `{device['device']}` | {device['rules_passed']}/{device['rules_total']} | "
            f"{device['score']}% | {device['verdict']} | `{_md(device['source'])}` |"
        )
    add("")

    skipped = [(d, s) for d in payload["devices"] for s in d.get("skipped_rules") or []]
    if skipped:
        add("## Rules not applicable to the device")
        add("")
        add("| Device | Rule | Reason |")
        add("|--------|------|--------|")
        for device, item in skipped:
            add(f"| `{device['device']}` | `{item['id']}` | {_md(item['reason'])} |")
        add("")

    overridden = [
        (device, item)
        for device in payload["devices"]
        for item in device.get("overrides_applied") or []
    ]
    if overridden:
        add("## Rule overrides applied")
        add("")
        add("| Device | Rule | Override |")
        add("|--------|------|----------|")
        for device, item in overridden:
            add(f"| `{device['device']}` | `{item['id']}` | `{item['override_id']}` |")
        add("")

    waived_rows = [
        (device, item)
        for device in payload["devices"]
        for item in device.get("waived_findings") or []
    ]
    if waived_rows:
        add("## Waived findings")
        add("")
        add("| Device | Rule | Severity | Waiver | Expires | Reason |")
        add("|--------|------|----------|--------|---------|--------|")
        for device, item in waived_rows:
            add(
                f"| `{device['device']}` | `{item['id']}` | {item['severity']} | "
                f"`{item['waiver_id']}` | {item['waiver_expires']} | {_md(item['waiver_reason'])} |"
            )
        add("")

    expired_waivers = payload.get("expired_waivers") or []
    if expired_waivers:
        add("## Expired waivers")
        add("")
        add("These waivers no longer suppress anything; their findings are reported normally.")
        add("")
        add("| Waiver | Rule | Device | Expired | Reason |")
        add("|--------|------|--------|---------|--------|")
        for item in expired_waivers:
            add(
                f"| `{item['id']}` | `{item['rule']}` | {_md(', '.join(item['device']))} | "
                f"{item['expires']} | {_md(item['reason'])} |"
            )
        add("")

    # findings
    findings = [(device, finding) for device in payload["devices"] for finding in device["findings"]]
    add("## Findings")
    add("")
    if not findings:
        add("No failing rules.")
        add("")
    else:
        for device, finding in findings:
            add(f"### `{device['device']}` | {finding['severity']} | {finding['name']} (`{finding['id']}`)")
            add("")
            add(finding["description"])
            add("")
            add(f"- Result: {finding['details']}")
            if finding["evidence"]:
                add("- Evidence: " + ", ".join(f"`{line}`" for line in finding["evidence"]))
            add("- Remediation:")
            add("")
            add("```")
            lines.extend(finding["remediation"] or ["# no CLI remediation defined"])
            add("```")
            add("")

    if payload.get("manual_fix_needed"):
        add("## Manual fixes required")
        add("")
        add("These remediation commands contain placeholders and must be completed by a human:")
        add("")
        add("| Device | Rule | Command | Reason |")
        add("|--------|------|---------|--------|")
        for item in payload["manual_fix_needed"]:
            for command in item["commands"]:
                add(f"| `{item['device']}` | `{item['rule']}` | `{_md(command)}` | {item['reason']} |")
        add("")

    drift = payload.get("drift")
    if drift is not None:
        add("## Configuration drift")
        add("")
        drifted = drift.get("drifted") or []
        if not drifted:
            add("No drift between the two most recent backups.")
            if drift.get("no_history"):
                add("")
                add("Not enough history to compare: " + ", ".join(f"`{d}`" for d in drift["no_history"]))
            add("")
        else:
            add(f"Total: **+{drift['total_added']}** added / **-{drift['total_removed']}** removed lines.")
            add("")
            for item in drifted:
                add(
                    f"### `{item['device']}` | +{item['added_count']} / -{item['removed_count']}"
                    f" | since {item['previous_stamp']}"
                )
                add("")
                add("```diff")
                for line in item["removed"]:
                    add(f"- {line}")
                for line in item["added"]:
                    add(f"+ {line}")
                add("```")
                add("")

    failures = payload.get("failures") or []
    if failures:
        add("## Collection failures")
        add("")
        add("| Device | Endpoint | Stage | Error | Detail |")
        add("|--------|----------|-------|-------|--------|")
        for failure in failures:
            add(
                f"| `{failure['device']}` | `{failure['endpoint']}` | {failure['stage'].upper()} | "
                f"{failure['error_type']} | {_md(failure['message'])} |"
            )
        add("")

    add("---")
    add("")
    add(f"Generated by net-compliance-bot | schema v{payload['schema_version']}")
    add("")
    return "\n".join(lines)


def _md(value: Any) -> str:
    """Escape the few characters that break a Markdown table cell."""
    return str(value).replace("|", "\\|").replace("`", "'")


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _unique(path: Path) -> Path:
    """Never overwrite a report from an earlier run in the same second."""
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    index = 1
    while True:
        candidate = path.with_name(f"{stem}-{index}{suffix}")
        if not candidate.exists():
            return candidate
        index += 1


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def summarise_paths(paths: Iterable[Path]) -> str:
    """``audit_20261218_143002.json, audit_20261218_143002.md`` for terminal output."""
    return ", ".join(p.name for p in paths)
