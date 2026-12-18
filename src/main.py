"""Entry point for sentinel-cfg.

Two ways to get configs:

    python -m src.main --offline samples/          # audit files on disk
    python -m src.main --live                      # collect over SSH, then audit

Exit codes are CI-friendly: 0 all compliant, 1 compliance failures found,
2 usage / configuration / collection error.
"""

from __future__ import annotations

import argparse
import contextlib
import sys
from collections.abc import Sequence
from dataclasses import replace
from pathlib import Path

from rich.console import Console, Group, RenderableType
from rich.panel import Panel
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

if __package__ in (None, ""):  # allow `python src/main.py` as well as `-m src.main`
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
    from src import __version__  # type: ignore
    from src.checker import (  # type: ignore
        DEFAULT_RULES_PATH,
        AuditSummary,
        ComplianceChecker,
        DeviceReport,
        RuleError,
        Severity,
        Status,
    )
    from src.collector import (  # type: ignore
        DEFAULT_BACKUP_DIR,
        DEFAULT_INVENTORY_PATH,
        CollectionError,
        Device,
        Inventory,
        LiveCollectionResult,
        LiveCollector,
        OfflineCollector,
        load_environment,
    )
    from src.drift import DriftDetector, DriftReport  # type: ignore
    from src.notifier import NotificationResult, Notifier  # type: ignore
    from src.overrides import (  # type: ignore
        DEFAULT_OVERRIDES_PATH,
        OverrideError,
        OverrideSet,
    )
    from src.remediator import (  # type: ignore
        FixBatch,
        FixStatus,
        Remediator,
        plan_batch,
    )
    from src.reporter import DEFAULT_REPORT_DIR, Reporter, ReportPaths  # type: ignore
    from src.waivers import DEFAULT_WAIVERS_PATH, WaiverError, WaiverSet  # type: ignore
else:
    from . import __version__
    from .checker import (
        DEFAULT_RULES_PATH,
        AuditSummary,
        ComplianceChecker,
        DeviceReport,
        RuleError,
        Severity,
        Status,
    )
    from .collector import (
        DEFAULT_BACKUP_DIR,
        DEFAULT_INVENTORY_PATH,
        CollectionError,
        Device,
        Inventory,
        LiveCollectionResult,
        LiveCollector,
        OfflineCollector,
        load_environment,
    )
    from .drift import DriftDetector, DriftReport
    from .notifier import NotificationResult, Notifier
    from .overrides import DEFAULT_OVERRIDES_PATH, OverrideError, OverrideSet
    from .remediator import FixBatch, FixStatus, Remediator, plan_batch
    from .reporter import DEFAULT_REPORT_DIR, Reporter, ReportPaths
    from .waivers import DEFAULT_WAIVERS_PATH, WaiverError, WaiverSet

EXIT_OK = 0
EXIT_NONCOMPLIANT = 1
EXIT_ERROR = 2

#: Glyphs used in output, with an ASCII fallback for legacy Windows consoles
#: (cp1252/cp437) where "✓" raises UnicodeEncodeError inside Rich.
UNICODE_GLYPHS: dict[str, str] = {
    "ok": "✓",
    "fail": "✗",
    "dot": "·",
    "arrow": "▸",
    "rule": "·",
    "waive": "~",
}
ASCII_GLYPHS: dict[str, str] = {
    "ok": "+",
    "fail": "x",
    "dot": "-",
    "arrow": ">",
    "rule": "-",
    "waive": "~",
}

#: Probe string: any glyph the terminal cannot encode means ASCII mode.
_GLYPH_PROBE = "".join(UNICODE_GLYPHS.values())

#: Active glyph set; replaced by ASCII in main() when the console cannot encode Unicode.
GLYPHS: dict[str, str] = dict(UNICODE_GLYPHS)


def encoding_supports(text: str, encoding: str | None) -> bool:
    """True when ``text`` survives an encode round-trip in ``encoding``."""
    if not encoding:
        return False
    try:
        text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def select_glyphs(encoding: str | None) -> dict[str, str]:
    """Pick the unicode or ASCII glyph table for the active console."""
    return dict(UNICODE_GLYPHS) if encoding_supports(_GLYPH_PROBE, encoding) else dict(ASCII_GLYPHS)


SEVERITY_STYLE: dict[Severity, str] = {
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "bold cyan",
}


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sentinel-cfg",
        description="Audit network device running-configs against YAML security compliance rules.",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "examples:\n"
            "  python -m src.main --offline samples\n"
            "  python -m src.main --live\n"
            "  python -m src.main --live --inventory configs/inventory.yaml -v\n"
            "  python -m src.main --offline samples --fail-on HIGH --quiet\n"
            "  python -m src.main --live --report --notify\n"
            "  python -m src.main --live --fix --dry-run      # preview the fix\n"
            "  python -m src.main --live --fix                # push it\n"
        ),
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {__version__}",
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--offline",
        metavar="DIR",
        type=Path,
        help="audit every *.cfg/.conf/.txt file in DIR (no network access)",
    )
    source.add_argument(
        "--live",
        action="store_true",
        help="collect configs over SSH with Netmiko using the inventory, then audit them",
    )
    parser.add_argument(
        "--inventory",
        metavar="FILE",
        type=Path,
        default=None,
        help=(
            "device inventory (default: configs/inventory.yaml). Used by --live to pick "
            "hosts; with --offline it narrows the audit to those device names"
        ),
    )
    parser.add_argument(
        "--rules",
        metavar="FILE",
        type=Path,
        default=None,
        help="compliance rules YAML (default: configs/compliance_rules.yaml)",
    )
    parser.add_argument(
        "--waivers",
        metavar="FILE",
        type=Path,
        default=None,
        help=(
            "time-boxed waiver YAML (default: configs/waivers.yaml when present; "
            "an explicit path must exist)"
        ),
    )
    parser.add_argument(
        "--overrides",
        metavar="FILE",
        type=Path,
        default=None,
        help=(
            "per-host rule override YAML (default: configs/overrides.yaml when "
            "present; an explicit path must exist)"
        ),
    )
    parser.add_argument(
        "--backup-dir",
        metavar="DIR",
        type=Path,
        default=None,
        help=f"where --live writes <device>_<YYYYMMDD_HHMMSS>.cfg (default: {DEFAULT_BACKUP_DIR.name})",
    )
    parser.add_argument(
        "--command",
        metavar="CMD",
        default=None,
        help="override the per-platform config command (e.g. 'show running-config')",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help=(
            "do not change anything: with --live, write no backups; with --fix, "
            "print the commands that would be pushed per device"
        ),
    )
    parser.add_argument(
        "--fix",
        action="store_true",
        help=(
            "push auto-fixable remediation commands (allowlisted rules only) to "
            "devices with findings; combine with --dry-run to preview"
        ),
    )
    parser.add_argument(
        "--report",
        nargs="?",
        const="",
        metavar="PATH",
        default=None,
        help=(
            f"write a JSON + Markdown report into PATH (default: {DEFAULT_REPORT_DIR.name}/). "
            "Give a *.json or *.md path to write a single format"
        ),
    )
    parser.add_argument(
        "--sarif",
        nargs="?",
        const="",
        metavar="PATH",
        default=None,
        help=(
            f"write a SARIF 2.1.0 report for GitHub code scanning to PATH "
            f"(default: {DEFAULT_REPORT_DIR.name}/audit_<stamp>.sarif)"
        ),
    )
    parser.add_argument(
        "--notify",
        action="store_true",
        help=(
            "send Discord and/or Telegram alerts when a device fails a HIGH "
            "severity rule (DISCORD_WEBHOOK_URL, TELEGRAM_BOT_TOKEN, TELEGRAM_CHAT_ID)"
        ),
    )
    parser.add_argument(
        "--no-diff",
        action="store_true",
        help="skip configuration drift comparison against the previous backup",
    )
    parser.add_argument(
        "--timeout",
        metavar="SECONDS",
        type=int,
        default=30,
        help="per-device SSH timeout in seconds (default: 30)",
    )
    parser.add_argument(
        "--workers",
        metavar="N",
        type=int,
        default=4,
        help=(
            "parallel SSH sessions for --live collection and --fix "
            "(default: 4; use 1 for strictly sequential)"
        ),
    )
    parser.add_argument(
        "--verbose",
        "-v",
        action="store_true",
        help="show the matched/missing evidence for passing rules too",
    )
    parser.add_argument(
        "--quiet",
        "-q",
        action="store_true",
        help="print only the summary line (useful in CI logs)",
    )
    parser.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=Severity.HIGH.value,
        help="lowest severity that makes the process exit non-zero (default: HIGH)",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="disable ANSI colour (also honours NO_COLOR)",
    )
    return parser


def _score_style(score: int) -> str:
    if score == 100:
        return "bold green"
    if score >= 80:
        return "yellow"
    return "bold red"


class CollectionProgress:
    """Rich spinner/bar shown while configs are fetched over SSH.

    ``LiveCollector`` reports ``(device, event)`` pairs; this class keeps UiM
    out of the collector and prints one compact status line per device.
    """

    def __init__(self, console: Console, total: int, *, enabled: bool = True) -> None:
        self.console = console
        self.total = total
        self.enabled = enabled
        self._completed = 0
        self._ok = 0
        self._failed = 0
        self._progress: Progress | None = None
        self._task = None
        self._task_id = None
        self._status = ""
        self._started = False

    def __enter__(self) -> CollectionProgress:
        if not self.enabled:
            return self
        self._progress = Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold]{task.description}"),
            BarColumn(bar_width=24, complete_style="green", finished_style="green"),
            TextColumn("[bold]{task.completed}/{task.total}[/bold]"),
            TextColumn("[dim]{task.fields[status]}"),
            TimeElapsedColumn(),
            console=self.console,
            transient=False,
        )
        self._progress.start()
        self._task_id = self._progress.add_task(
            "Collecting configs", total=self.total, status="starting"
        )
        self._started = True
        return self

    def __exit__(self, *exc_info: object) -> bool:
        if self._progress is not None and self._task_id is not None:
            self._progress.update(
                self._task_id,
                status=f"done: {self._ok} collected, {self._failed} failed",
            )
            self._progress.stop()
        return False

    def __call__(self, device: Device, event: str) -> None:
        """Callback handed to ``LiveCollector``."""
        if event == "connect":
            self._status = f"connecting to {device.endpoint}"
        elif event == "success":
            self._ok += 1
            self._completed += 1
            self._status = f"collected {device.name}"
        elif event == "failed":
            self._failed += 1
            self._completed += 1
            self._status = f"failed {device.name}"
        if self._progress is not None and self._task_id is not None:
            self._progress.update(
                self._task_id,
                advance=1 if event in ("success", "failed") else 0,
                status=self._status,
            )

    def note(self, message: str) -> None:
        """Print a line above the bar without corrupting it."""
        if self._progress is not None:
            self._progress.console.print(message)
        else:
            self.console.print(message)


def collection_line(result: LiveCollectionResult) -> Text:
    """One-line summary of the SSH batch."""
    text = Text()
    text.append("Collected: ", style="dim")
    text.append(f"{result.succeeded}/{result.attempted}", style="bold")
    text.append("  ", style="dim")
    text.append("backups: ", style="dim")
    text.append(f"{len(result.backups)}", style="bold" if result.backups else "dim")
    text.append(f"  {GLYPHS['dot']}  ", style="dim")
    text.append(f"{result.elapsed:.1f}s", style="dim")
    if result.failures:
        text.append(f"  {GLYPHS['dot']}  ", style="dim")
        text.append(f"{len(result.failures)} failed", style="bold red")
    return text


def failure_panel(result: LiveCollectionResult) -> Panel | None:
    """Table of devices that could not be collected (never fatal by itself)."""
    if not result.failures:
        return None
    table = Table(
        box=None,
        pad_edge=False,
        show_edge=False,
        expand=True,
        header_style="bold",
    )
    table.add_column("Device", ratio=3, overflow="fold")
    table.add_column("Stage", width=9, no_wrap=True)
    table.add_column("Error", ratio=3, overflow="fold")
    table.add_column("Detail", ratio=6, overflow="fold")
    for failure in result.failures:
        table.add_row(
            Text(failure.device, style="bold"),
            Text(failure.stage.upper(), style="bold yellow"),
            Text(failure.error_type, style="red"),
            Text(failure.message, style="dim"),
        )
    return Panel(
        table,
        title=f"[bold red]{len(result.failures)} device(s) not collected[/bold red]",
        title_align="left",
        subtitle="[dim]the rest of the batch continued[/dim]",
        subtitle_align="left",
        border_style="yellow",
        padding=(0, 1),
    )


def rule_table(report: DeviceReport, *, verbose: bool) -> Table:
    """One colour-coded table per device.

    Rule name and ID share a cell (name on line 1, dim ID on line 2) so the
    table still fits an 80-column terminal without truncating IDs.
    """
    table = Table(
        box=None,
        pad_edge=False,
        show_edge=False,
        expand=True,
        header_style="bold",
    )
    table.add_column("", width=2, no_wrap=True)
    table.add_column("Rule", ratio=5, overflow="fold")
    table.add_column("Severity", width=8, no_wrap=True)
    table.add_column("Result", width=6, no_wrap=True)
    table.add_column("Details", ratio=7, overflow="fold")
    if verbose:
        table.add_column("Remediation", ratio=6, overflow="fold")

    for result in report.results:
        if result.skipped:
            label = Text(result.rule.name, style="dim")
            label.append("\n")
            label.append(result.rule.id, style="dim")
            if result.override_id:
                label.append(f" {GLYPHS['dot']} {result.override_id}", style="yellow")
            row: list[RenderableType] = [
                Text(GLYPHS["dot"], style="dim"),
                label,
                Text(result.rule.severity.value, style="dim"),
                Text(Status.SKIP.value, style="dim"),
                Text(result.details, style="dim italic"),
            ]
            if verbose:
                row.append(Text("-", style="dim"))
            table.add_row(*row)
            continue

        if result.waived:
            label = Text(result.rule.name, style="yellow")
            label.append("\n")
            label.append(result.rule.id, style="dim")
            if result.override_id:
                label.append(f" {GLYPHS['dot']} {result.override_id}", style="yellow")
            detail = Text(result.details, style="dim")
            detail.append(
                f"\nwaived by {result.waiver_id} until {result.waiver_expires}: "
                f"{result.waiver_reason}",
                style="yellow",
            )
            row = [
                Text(GLYPHS["waive"], style="bold yellow"),
                label,
                Text(result.rule.severity.value, style=SEVERITY_STYLE[result.rule.severity]),
                Text(Status.WAIVED.value, style="bold yellow"),
                detail,
            ]
            if verbose:
                remediation = "\n".join(result.rule.remediation) if result.rule.remediation else "-"
                row.append(Text(remediation, style="dim italic"))
            table.add_row(*row)
            continue

        passed = result.passed
        label = Text(result.rule.name, style="bold" if not passed else "default")
        label.append("\n")
        label.append(result.rule.id, style="dim")
        row = [
            Text(
                GLYPHS["ok"] if passed else GLYPHS["fail"],
                style="bold green" if passed else "bold red",
            ),
            label,
            Text(result.rule.severity.value, style=SEVERITY_STYLE[result.rule.severity]),
            Text(
                Status.PASS.value if passed else Status.FAIL.value,
                style="bold green" if passed else "bold red",
            ),
            Text(result.details, style="dim"),
        ]
        if verbose:
            remediation = "\n".join(result.rule.remediation) if result.rule.remediation else "-"
            row.append(Text(remediation, style="dim italic"))
        table.add_row(*row)

    return table


def device_panel(report: DeviceReport, *, verbose: bool) -> Panel:
    score = report.score
    if not report.applicable:
        verdict_style = "dim"
        score_text = "n/a"
    else:
        verdict_style = "bold green" if report.compliant else "bold red"
        score_text = f"{score}%"
    title = Text.assemble(
        (f" {report.device} ", "bold white"),
        (f" {report.verdict} ", verdict_style),
    )
    subtitle = Text.assemble(
        ("score ", "dim"),
        (score_text, _score_style(score) if report.applicable else "dim"),
        (f"  ({len(report.passed)}/{report.total} rules passed", "dim"),
        (f", weighted {report.weighted_score}%)", "dim"),
    )
    if report.skipped:
        subtitle.append(f"  {len(report.skipped)} skipped", style="dim")
    if report.waived:
        subtitle.append(f"  {len(report.waived)} waived", style="yellow")
    subtitle.append(f"  {GLYPHS['dot']}  {report.source}", style="dim")
    border = "green" if report.applicable and report.compliant else ("dim" if not report.applicable else "red")
    return Panel(
        rule_table(report, verbose=verbose),
        title=title,
        subtitle=subtitle,
        title_align="left",
        subtitle_align="left",
        border_style=border,
        padding=(0, 1),
    )


def summary_panel(summary, *, fail_on: Severity) -> Panel:
    gate_failed = any(
        result.rule.severity.weight >= fail_on.weight
        for report in summary.reports
        for result in report.failed
    )
    lines: list[RenderableType] = []

    overall = Text()
    overall.append("Devices: ", style="dim")
    overall.append(
        f"{len(summary.compliant_devices)}/{len(summary.audited_devices)} compliant",
        style="bold",
    )
    overall.append("    Rules: ", style="dim")
    overall.append(f"{summary.passed} passed", style="green")
    overall.append(" / ")
    overall.append(f"{summary.failed} failed", style="red" if summary.failed else "dim")
    if summary.skipped:
        overall.append(" / ")
        overall.append(f"{summary.skipped} skipped", style="dim")
    if summary.waived:
        overall.append(" / ")
        overall.append(f"{summary.waived} waived", style="yellow")
    overall.append("    Scores: ", style="dim")
    overall.append(f"{summary.score}%", _score_style(summary.score))
    overall.append(f" (weighted {summary.weighted_score}%)", style="dim")
    lines.append(overall)

    gate = Text()
    gate.append(f"Gate (--fail-on {fail_on.value}): ", style="dim")
    gate.append(
        "FAILED — blocking findings present" if gate_failed else "PASSED",
        style="bold red" if gate_failed else "bold green",
    )
    lines.append(gate)

    top = Table(box=None, pad_edge=False, show_edge=False, show_header=False, expand=False)
    top.add_column()
    top.add_column(justify="right", style="bold")
    top.add_column(style="dim")
    for report in summary.reports:
        if not report.applicable:
            status_style = "dim"
            summary_text = "no applicable rules"
        else:
            status_style = "green" if report.compliant else "red"
            summary_text = (
                "all rules passed"
                if report.compliant
                else ", ".join(r.rule.id for r in report.failed)
            )
            if report.skipped:
                summary_text += f" ({len(report.skipped)} skipped)"
            if report.waived:
                summary_text += f" ({len(report.waived)} waived)"
        top.add_row(
            Text(report.device, style="white"),
            Text(
                f"{report.score}%" if report.applicable else "n/a",
                style=_score_style(report.score) if report.applicable else "dim",
            ),
            Text(summary_text, style=status_style),
        )
    lines.append(top)

    return Panel(
        Group(*lines),
        title="[bold]Audit summary[/bold]",
        title_align="left",
        border_style="red" if gate_failed else "green",
        padding=(0, 1),
    )


def drift_panel(drift: DriftReport) -> Panel | None:
    """Added/removed config lines per device since the previous backup."""
    if not drift.drifts and not drift.no_history:
        return None

    if not drift.drifted:
        detail = Text("No drift between the two most recent backups.", style="green")
        if drift.no_history:
            detail.append(
                f"\n{len(drift.no_history)} device(s) have fewer than 2 backups: "
                f"{', '.join(drift.no_history)}",
                style="dim",
            )
        return Panel(
            detail,
            title="[bold]Config drift[/bold]",
            title_align="left",
            border_style="green",
            padding=(0, 1),
        )

    body: list[RenderableType] = [
        Text(
            f"+{drift.total_added} added / -{drift.total_removed} removed lines "
            f"across {len(drift.drifted)} device(s)",
            style="bold yellow",
        )
    ]
    for item in drift.drifted:
        body.append(
            Text.from_markup(
                f"\n[bold]{item.device}[/bold] [dim]since {item.previous_stamp}[/dim] "
                f"[green]+{item.added_count}[/green] [red]-{item.removed_count}[/red]"
            )
        )
        for line in item.removed[:8]:
            body.append(Text(f"  - {line}", style="red"))
        for line in item.added[:8]:
            body.append(Text(f"  + {line}", style="green"))
        hidden = (item.removed_count - 8) + (item.added_count - 8)
        if hidden > 0:
            body.append(Text(f"  … {hidden} more line(s), see --report", style="dim"))

    return Panel(
        Group(*body),
        title="[bold]Config drift[/bold]",
        title_align="left",
        subtitle="[dim]latest backup vs the one before it[/dim]",
        subtitle_align="left",
        border_style="yellow",
        padding=(0, 1),
    )


def output_line(
    *,
    report_paths: ReportPaths | None,
    notification: NotificationResult | None,
    sarif_path: Path | None = None,
) -> Text:
    """Trailing line: where the report went and whether an alert was sent."""
    text = Text()
    if report_paths:
        text.append("report: ", style="dim")
        text.append(", ".join(p.name for p in report_paths.both), style="bold")
    if sarif_path is not None:
        if text:
            text.append("  ", style="dim")
        text.append("sarif: ", style="dim")
        text.append(sarif_path.name, style="bold")
    if notification is not None:
        if text:
            text.append("  ", style="dim")
        style = {
            "SENT": "bold green",
            "SKIPPED": "dim",
        }.get(notification.status.value, "bold red")
        text.append("alert: ", style="dim")
        text.append(
            str(notification) if notification.sent else notification.status.value.lower()
            + (" — " + notification.reason if notification.reason else ""),
            style=style,
        )
    return text


def fix_panel(batch: FixBatch, *, dry_run: bool) -> Panel | None:
    """Per-device remediation outcome, including what was refused and why."""
    if not batch.results:
        return None

    table = Table(box=None, pad_edge=False, show_edge=False, expand=True, header_style="bold")
    table.add_column("Device", ratio=3, no_wrap=True, overflow="fold")
    table.add_column("Status", width=9, no_wrap=True)
    table.add_column("Rules", width=7, no_wrap=True)
    table.add_column("Detail", ratio=7, overflow="fold")

    status_style = {
        FixStatus.APPLIED: "bold green",
        FixStatus.DRY_RUN: "bold cyan",
        FixStatus.SKIPPED: "dim",
        FixStatus.FAILED: "bold red",
    }
    for result in batch.results:
        if result.status is FixStatus.FAILED:
            detail = Text(result.message, style="red")
        elif result.status is FixStatus.SKIPPED:
            detail = Text(result.message, style="dim")
        else:
            detail = Text(result.message)
            for block in result.plan.manual:
                detail.append(f"\n{GLYPHS['dot']} manual: {block.rule_id} — {block.reason}", style="yellow")
            for block in result.plan.rejected:
                detail.append(f"\n{GLYPHS['dot']} refused: {block.rule_id} — {block.reason}", style="red")
            if result.verified is True:
                detail.append(f"\n{GLYPHS['dot']} verified against the device", style="green")
            elif result.verified is False:
                still = ", ".join(result.remaining) or "unknown"
                detail.append(f"\n{GLYPHS['dot']} still failing: {still}", style="yellow")
        table.add_row(
            Text(result.device, style="bold"),
            Text(result.status.value, style=status_style.get(result.status, "")),
            Text(str(len(result.applied_rules)), style="dim"),
            detail,
        )

    summary = Text()
    if dry_run:
        summary.append("dry run — nothing was pushed; the commands are listed below", style="bold cyan")
    else:
        summary.append(f"{batch.applied} device(s) changed", style="bold green")
        if batch.failed:
            summary.append(f" {GLYPHS['dot']} {batch.failed} failed", style="bold red")
        summary.append(f" {GLYPHS['dot']} {batch.elapsed:.1f}s", style="dim")

    return Panel(
        Group(summary, table),
        title="[bold]Auto-remediation[/bold]",
        title_align="left",
        subtitle="[dim]a rule is only pushed when every command passes the allowlist[/dim]",
        subtitle_align="left",
        border_style="cyan" if dry_run else ("red" if batch.failed else "green"),
        padding=(0, 1),
    )


def fix_commands(result) -> list[Text]:
    """Exact CLI lines that were (or would be) pushed for one device."""
    lines: list[Text] = []
    blocks = result.plan.ready if result.status is not FixStatus.SKIPPED else ()
    for block in blocks:
        lines.append(
            Text.from_markup(
                f"\n[bold white]{result.device}[/bold white] {GLYPHS['dot']} "
                f"{block.rule_name} [dim]({block.rule_id})[/dim]"
            )
        )
        for command in block.commands:
            lines.append(Text(f"  {GLYPHS['arrow']} {command}", style="cyan"))
    for block in result.plan.manual:
        lines.append(
            Text.from_markup(
                f"\n[bold white]{result.device}[/bold white] {GLYPHS['dot']} "
                f"[yellow]manual[/yellow] {block.rule_name} [dim]({block.rule_id})[/dim]"
            )
        )
        lines.append(Text(f"  {block.reason}", style="dim"))
        for command in block.commands:
            lines.append(Text(f"  ? {command}", style="dim yellow"))
    for block in result.plan.rejected:
        lines.append(
            Text.from_markup(
                f"\n[bold white]{result.device}[/bold white] {GLYPHS['dot']} "
                f"[red]refused[/red] {block.rule_name} [dim]({block.rule_id})[/dim]"
            )
        )
        lines.append(Text(f"  {block.reason}", style="red"))
    return lines


def _read_device(
    device,
    checker: ComplianceChecker,
    *,
    command: str | None,
    conn_timeout: int,
) -> DeviceReport | None:
    """Re-read one device's config after remediation and score it.

    Returns ``None`` when the device cannot be read again, so the caller keeps
    the pre-fix report rather than silently reporting a device as clean.
    """
    try:
        result = LiveCollector(
            Inventory(devices=(device,)),
            command=command,
            conn_timeout=conn_timeout,
            save=False,
        ).collect()
    except (CollectionError, OSError):
        return None
    if not result.sources:
        return None
    source = result.sources[0]
    return checker.check_text(
        source.text,
        device=source.device,
        source="post-remediation",
        platform=getattr(device, "platform", ""),
        role=getattr(device, "role", ""),
    )


def apply_fixes(
    console: Console,
    args,
    inventory,
    checker: ComplianceChecker,
    reports: Sequence[DeviceReport],
    *,
    backup_dir: Path,
) -> FixBatch | None:
    """Build and (unless ``--dry-run``) push the remediation plan."""
    plans = plan_batch(
        reports,
        endpoints={d.name: d.endpoint for d in inventory.devices},
    )
    remediator = Remediator(
        inventory,
        rules=checker.rules,
        backup_dir=backup_dir,
        conn_timeout=args.timeout,
        command=args.command,
        save=not args.dry_run,
        workers=args.workers,
    )

    if not args.quiet:
        console.print()
        console.rule(
            f"[bold]auto-remediation[/bold] {GLYPHS['dot']} "
            f"{'dry run' if args.dry_run else 'applying fixes'}",
            style="cyan",
        )

    batch = remediator.apply(plans, dry_run=args.dry_run)
    return batch


def render(
    console: Console,
    summary,
    *,
    verbose: bool,
    fail_on: Severity,
    mode: str = "offline",
    collection: LiveCollectionResult | None = None,
    env_note: str | None = None,
    drift: DriftReport | None = None,
    fixes: FixBatch | None = None,
    dry_run: bool = False,
    waivers: WaiverSet | None = None,
) -> None:
    console.print()
    console.rule(
        f"[bold]sentinel-cfg[/bold] {GLYPHS['dot']} {mode}",
        style="bright_black",
    )
    if waivers is not None:
        expired = waivers.expired()
        if expired:
            console.print(
                f"[bold yellow]warning:[/bold yellow] {len(expired)} waiver(s) expired and no "
                "longer suppress findings: "
                + ", ".join(
                    f"{w.id} ({w.rule}, {w.expires.isoformat()})" for w in expired
                )
            )
    if collection is not None:
        console.print(collection_line(collection))
        if env_note:
            console.print(f"[dim]{env_note}[/dim]")
        failures = failure_panel(collection)
        if failures is not None:
            console.print(failures)

    for report in summary.reports:
        console.print(device_panel(report, verbose=verbose))
    console.print(summary_panel(summary, fail_on=fail_on))
    if drift is not None:
        panel = drift_panel(drift)
        if panel is not None:
            console.print(panel)
    if fixes is not None:
        panel = fix_panel(fixes, dry_run=dry_run)
        if panel is not None:
            console.print(panel)
            command_lines = [line for result in fixes.results for line in fix_commands(result)]
            if command_lines:
                console.print("\n[bold]Commands[/bold]")
                for line in command_lines:
                    console.print(line)

    failed = [(report, result) for report in summary.reports for result in report.failed]
    if failed:
        console.print("\n[bold]Remediation plan[/bold]")
        for report, result in failed:
            console.print(
                f"\n[bold white]{report.device}[/bold white] {GLYPHS['dot']} "
                f"[{SEVERITY_STYLE[result.rule.severity]}]{result.rule.severity.value}[/] "
                f"{GLYPHS['dot']} {result.rule.name} [dim]({result.rule.id})[/dim]"
            )
            console.print(Text("  " + result.rule.description, style="dim"))
            for command in result.rule.remediation:
                console.print(f"  [green]{GLYPHS['arrow']}[/green] [cyan]{command}[/cyan]")
    console.print()


def configure_console() -> None:
    """Switch GLYPHS to ASCII when the console cannot encode Unicode."""
    global GLYPHS
    encoding = getattr(sys.stdout, "encoding", None)
    GLYPHS = select_glyphs(encoding)
    if not encoding_supports(_GLYPH_PROBE, encoding):
        # last resort: a UTF-8 stdout keeps the pretty glyphs available
        with contextlib.suppress(AttributeError, ValueError, OSError):
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
        encoding = getattr(sys.stdout, "encoding", None)
        GLYPHS = select_glyphs(encoding)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    console = Console(no_color=args.no_color, highlight=False)
    configure_console()
    fail_on = Severity(args.fail_on)
    if args.workers < 1:
        console.print("[bold red]error:[/bold red] --workers must be at least 1")
        return EXIT_ERROR

    backup_dir = args.backup_dir or DEFAULT_BACKUP_DIR
    inventory_path = args.inventory or DEFAULT_INVENTORY_PATH
    collection: LiveCollectionResult | None = None
    env_note: str | None = None

    waivers = WaiverSet()
    overrides = OverrideSet()
    try:
        rules_path = args.rules if args.rules is not None else DEFAULT_RULES_PATH
        if args.waivers is not None:
            waivers = WaiverSet.from_file(args.waivers)
        elif DEFAULT_WAIVERS_PATH.is_file():
            waivers = WaiverSet.from_file(DEFAULT_WAIVERS_PATH)
        if args.overrides is not None:
            overrides = OverrideSet.from_file(args.overrides)
        elif DEFAULT_OVERRIDES_PATH.is_file():
            overrides = OverrideSet.from_file(DEFAULT_OVERRIDES_PATH)
        checker = ComplianceChecker.from_rules_file(
            rules_path, waivers=waivers, overrides=overrides
        )

        if args.live:
            env_note = (
                "credentials from .env" if load_environment()
                else "no .env file: credentials read from the process environment"
            )
            inventory = Inventory.load(inventory_path)
            if not inventory.devices:
                raise CollectionError(f"{inventory_path.name}: no devices defined")

            collector = LiveCollector(
                inventory,
                backup_dir=backup_dir,
                command=args.command,
                conn_timeout=args.timeout,
                save=not args.dry_run,
                workers=args.workers,
            )
            with CollectionProgress(
                console, len(inventory.devices), enabled=not args.quiet
            ) as progress:
                collector.progress = progress
                collection = collector.collect()

            sources = list(collection.sources)
            if collection.backups:
                by_device = dict(zip((s.device for s in sources), collection.backups, strict=False))
                sources = [
                    replace(
                        s,
                        origin=f"{s.origin} {GLYPHS['dot']} {by_device[s.device]}",
                    )
                    for s in sources
                ]
            # Attach inventory platform/role so rule selectors can be applied.
            sources = [
                replace(
                    s,
                    platform=inventory.by_name(s.device).platform,
                    role=inventory.by_name(s.device).role,
                )
                for s in sources
            ]
            if not sources:
                if collection.failures and not args.quiet:
                    failures = failure_panel(collection)
                    if failures is not None:
                        console.print()
                        console.print(failures)
                raise CollectionError(
                    f"no configs collected from {len(inventory.devices)} device(s); "
                    "check reachability, credentials and the inventory"
                )
        elif args.offline is not None:
            collected = list(OfflineCollector(args.offline).collect())
            if args.inventory is not None:
                inventory = Inventory.load(inventory_path)
                wanted = {d.name for d in inventory.devices}
                unknown = sorted({s.device for s in collected} - wanted)
                if unknown:
                    console.print(
                        f"[yellow]warning:[/yellow] {len(unknown)} config(s) not in inventory: "
                        f"{', '.join(unknown)}"
                    )
                collected = [s for s in collected if s.device in wanted]
                if not collected:
                    raise CollectionError(
                        f"no configs in {args.offline} match inventory devices "
                        f"({', '.join(sorted(wanted))})"
                    )
            # Offline mode still honours inventory platform/role when one is loaded;
            # without an inventory a sample is treated as "unknown", so only
            # rules with no selector restriction apply.
            by_name = {d.name: d for d in inventory.devices} if args.inventory is not None else {}
            sources = [
                replace(
                    s,
                    platform=by_name[s.device].platform if s.device in by_name else "",
                    role=by_name[s.device].role if s.device in by_name else "",
                )
                for s in collected
            ]
        else:
            raise CollectionError("choose either --offline DIR or --live")

        reports = tuple(
            checker.check_text(
                source.text,
                device=source.device,
                source=source.origin,
                platform=source.platform,
                role=source.role,
            )
            for source in sources
        )
    except (
        RuleError,
        WaiverError,
        OverrideError,
        CollectionError,
        FileNotFoundError,
        NotADirectoryError,
    ) as exc:
        console.print(f"[bold red]error:[/bold red] {exc}")
        return EXIT_ERROR
    except KeyboardInterrupt:
        console.print("\n[yellow]interrupted[/yellow]")
        return EXIT_ERROR

    fixes: FixBatch | None = None
    if args.fix:
        if not args.live:
            console.print(
                "[bold red]error:[/bold red] --fix needs --live; offline mode has no device to "
                "push to (use --report to capture the commands instead)"
            )
            return EXIT_ERROR
        try:
            fixes = apply_fixes(
                console,
                args,
                inventory,
                checker,
                reports,
                backup_dir=backup_dir,
            )
        except (CollectionError, FileNotFoundError) as exc:
            console.print(f"[bold red]error:[/bold red] {exc}")
            return EXIT_ERROR
        except KeyboardInterrupt:
            console.print("\n[yellow]interrupted[/yellow]")
            return EXIT_ERROR
        if fixes is not None and not args.dry_run and fixes.changed_devices:
            # Re-audit so the report and the exit code reflect the post-fix state.
            # The remediator already re-read each device to verify, so fetch the
            # config once and let the checker score the result.
            refreshed: list[DeviceReport] = []
            by_name = {r.device: r for r in reports}
            for result in fixes.results:
                if not result.applied_rules:
                    refreshed.append(by_name[result.device])
                    continue
                reports_after = _read_device(
                    inventory.by_name(result.device),
                    checker,
                    command=args.command,
                    conn_timeout=args.timeout,
                )
                refreshed.append(reports_after or by_name[result.device])
            reports = tuple(refreshed)

    summary = AuditSummary(reports=reports)
    mode_label = "live audit (SSH)" if args.live else "offline audit"

    # --- drift: latest backup vs the one before it ------------------------- #
    drift: DriftReport | None = None
    if not args.no_diff:
        drift = DriftDetector(backup_dir).detect(report.device for report in reports)

    # --- report + alert ---------------------------------------------------- #
    report_paths: ReportPaths | None = None
    sarif_path: Path | None = None
    notification: NotificationResult | None = None
    if args.report is not None or args.sarif is not None:
        target = Path(args.report) if args.report else None
        sarif_target = Path(args.sarif) if args.sarif else None
        if target and target.suffix == "":
            report_dir = target
        elif sarif_target and sarif_target.suffix == "":
            report_dir = sarif_target
        else:
            report_dir = DEFAULT_REPORT_DIR
        reporter = Reporter(report_dir)
        try:
            if args.report is not None:
                report_paths = reporter.write(
                    summary,
                    fail_on=fail_on,
                    mode=mode_label,
                    failures=collection.failures if collection else (),
                    drift=drift,
                    path=target,
                    waivers=checker.waivers,
                )
            if args.sarif is not None:
                sarif_path = reporter.write_sarif(
                    summary,
                    fail_on=fail_on,
                    mode=mode_label,
                    path=sarif_target,
                )
        except OSError as exc:
            console.print(f"[bold red]error:[/bold red] cannot write report: {exc}")
            return EXIT_ERROR

    if args.notify:
        notification = Notifier().deliver(
            summary,
            failures=collection.failures if collection else (),
            drift=drift,
            fail_on=fail_on,
            mode=mode_label,
        )

    if args.quiet:
        notes = []
        if summary.skipped:
            notes.append(f"{summary.skipped} skipped")
        if summary.waived:
            notes.append(f"{summary.waived} waived")
        skipped_note = f" ({', '.join(notes)})" if notes else ""
        console.print(
            f"{len(summary.compliant_devices)}/{len(summary.audited_devices)} compliant "
            f"{GLYPHS['dot']} {summary.passed}/{summary.total} rules passed{skipped_note} "
            f"{GLYPHS['dot']} {summary.score}%"
        )
        expired = checker.waivers.expired()
        if expired:
            console.print(
                f"[yellow]{len(expired)} waiver(s) expired:[/yellow] "
                + ", ".join(w.id for w in expired)
            )
        if collection is not None and collection.failures:
            console.print(
                "[red]not collected:[/red] "
                + ", ".join(f.device for f in collection.failures)
            )
        if drift is not None and drift.drifted:
            console.print(
                f"drift: {len(drift.drifted)} device(s) "
                f"+{drift.total_added}/-{drift.total_removed}"
            )
        if report_paths or notification is not None or sarif_path is not None:
            console.print(
                output_line(
                    report_paths=report_paths,
                    notification=notification,
                    sarif_path=sarif_path,
                )
            )
    else:
        render(
            console,
            summary,
            verbose=args.verbose,
            fail_on=fail_on,
            mode=mode_label,
            collection=collection,
            env_note=env_note,
            drift=drift,
            fixes=fixes,
            dry_run=args.dry_run,
            waivers=checker.waivers,
        )
        if report_paths or notification is not None or sarif_path is not None:
            console.print(
                output_line(
                    report_paths=report_paths,
                    notification=notification,
                    sarif_path=sarif_path,
                )
            )
            console.print()

    gate_failed = any(
        result.rule.severity.weight >= fail_on.weight
        for report in summary.reports
        for result in report.failed
    )
    return EXIT_NONCOMPLIANT if gate_failed else EXIT_OK


if __name__ == "__main__":
    raise SystemExit(main())
