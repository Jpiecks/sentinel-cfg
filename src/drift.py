"""Configuration drift detection between successive backups.

Pure text comparison with :mod:`difflib`; this module never writes a file and
never opens a connection. :class:`DriftDetector` decides *which* files to
compare, which keeps the diff logic unit-testable against plain strings.

A device's backups live in ``backups/<device>_<YYYYMMDD_HHMMSS>.cfg``. Because
``YYYYMMDD_HHMMSS`` sorts lexicographically in chronological order, "previous"
and "latest" are found by sorting the filenames, not by reading mtimes.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Iterable, Sequence
from dataclasses import dataclass, field
from pathlib import Path

#: ``<device>_<YYYYMMDD_HHMMSS>[-N].cfg``
BACKUP_PATTERN = re.compile(
    r"^(?P<device>.+)_(?P<stamp>\d{8}_\d{6})(?:-(?P<dup>\d+))?\.(?P<suffix>cfg|conf|txt)$"
)

#: How many changed lines to keep per side in the structured diff.
MAX_DIFF_LINES = 200

#: Prompt/echo noise the collector already strips, but old backups may hold it.
_NOISE = re.compile(r"^\s*(?:Building configuration|Current configuration|! Last configuration change)")


@dataclass(frozen=True, slots=True)
class DriftLine:
    """One change, as a unified-diff line pair."""

    kind: str  # "added" | "removed"
    line: str


@dataclass(frozen=True, slots=True)
class Drift:
    """Changed text between two backups of the same device."""

    device: str
    previous_path: str
    latest_path: str
    previous_stamp: str
    latest_stamp: str
    added: tuple[str, ...] = ()
    removed: tuple[str, ...] = ()
    unified: str = ""

    @property
    def changed(self) -> bool:
        return bool(self.added or self.removed)

    @property
    def summary(self) -> str:
        if not self.changed:
            return "no drift"
        return f"+{len(self.added)} / -{len(self.removed)} line(s)"

    @property
    def added_count(self) -> int:
        return len(self.added)

    @property
    def removed_count(self) -> int:
        return len(self.removed)

    def as_dict(self) -> dict[str, object]:
        return {
            "device": self.device,
            "previous_path": self.previous_path,
            "latest_path": self.latest_path,
            "previous_stamp": self.previous_stamp,
            "latest_stamp": self.latest_stamp,
            "changed": self.changed,
            "added_count": self.added_count,
            "removed_count": self.removed_count,
            "added": list(self.added),
            "removed": list(self.removed),
        }


@dataclass(slots=True)
class DriftReport:
    """Drift outcome for a whole batch."""

    drifts: tuple[Drift, ...] = ()
    unchanged: tuple[str, ...] = ()
    no_history: tuple[str, ...] = ()
    notes: tuple[str, ...] = field(default_factory=tuple)

    @property
    def drifted(self) -> tuple[Drift, ...]:
        return tuple(d for d in self.drifts if d.changed)

    @property
    def total_added(self) -> int:
        return sum(d.added_count for d in self.drifts)

    @property
    def total_removed(self) -> int:
        return sum(d.removed_count for d in self.drifts)

    def as_dict(self) -> dict[str, object]:
        return {
            "drifted": [d.as_dict() for d in self.drifted],
            "unchanged": list(self.unchanged),
            "no_history": list(self.no_history),
            "total_added": self.total_added,
            "total_removed": self.total_removed,
            "notes": list(self.notes),
        }


class BackupNotFound(FileNotFoundError):
    """Raised when a device has fewer than two backups to compare."""


def clean_for_diff(text: str) -> list[str]:
    """Normalise a config into comparable lines.

    Newlines are unified and trailing whitespace is dropped, because Netmiko
    padding and CRLF/LF differences are noise, not configuration drift.
    """
    lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    cleaned: list[str] = []
    for line in lines:
        line = line.rstrip()
        if _NOISE.match(line):
            continue
        cleaned.append(line)
    while cleaned and not cleaned[-1]:
        cleaned.pop()  # trailing blank line from the final newline
    return cleaned


def diff_text(
    previous: str,
    latest: str,
    *,
    device: str = "<memory>",
    previous_path: str = "<memory>",
    latest_path: str = "<memory>",
    previous_stamp: str = "",
    latest_stamp: str = "",
) -> Drift:
    """Diff two config blobs. Pure function, no filesystem access."""
    old = clean_for_diff(previous)
    new = clean_for_diff(latest)

    added: list[str] = []
    removed: list[str] = []
    unified: list[str] = []
    matcher = difflib.SequenceMatcher(a=old, b=new, autojunk=False)
    for tag, i1, i2, j1, j2 in matcher.get_opcodes():
        if tag == "equal":
            continue
        unified.extend(difflib.unified_diff(old[i1:i2], new[j1:j2], n=0, lineterm=""))
        for line in old[i1:i2]:
            if line and len(removed) < MAX_DIFF_LINES:
                removed.append(line)
        for line in new[j1:j2]:
            if line and len(added) < MAX_DIFF_LINES:
                added.append(line)

    return Drift(
        device=device,
        previous_path=previous_path,
        latest_path=latest_path,
        previous_stamp=previous_stamp,
        latest_stamp=latest_stamp,
        added=tuple(added),
        removed=tuple(removed),
        unified="\n".join(unified),
    )


def parse_backup_name(path: Path) -> tuple[str, str] | None:
    """``core-rtr-01_20261218_143002.cfg`` -> ``("core-rtr-01", "20261218_143002")``."""
    match = BACKUP_PATTERN.match(path.name)
    if not match:
        return None
    return match.group("device"), match.group("stamp")


def backups_for(device: str, backup_dir: str | Path) -> tuple[Path, ...]:
    """Every backup of ``device``, oldest first."""
    root = Path(backup_dir)
    if not root.is_dir():
        return ()
    found: list[tuple[str, int, Path]] = []
    for path in root.iterdir():
        if not path.is_file():
            continue
        parsed = parse_backup_name(path)
        if parsed is None or parsed[0] != device:
            continue
        raw = BACKUP_PATTERN.match(path.name)
        duplicate = int(raw.group("dup") or 0) if raw else 0
        found.append((parsed[1], duplicate, path))
    return tuple(path for _, _, path in sorted(found, key=lambda item: (item[0], item[1])))


class DriftDetector:
    """Compares each device's two most recent backups."""

    def __init__(self, backup_dir: str | Path) -> None:
        self.backup_dir = Path(backup_dir)

    def history(self, device: str) -> tuple[Path, ...]:
        return backups_for(device, self.backup_dir)

    def compare(self, device: str) -> Drift:
        """Diff the latest backup against the one before it."""
        history = self.history(device)
        if len(history) < 2:
            raise BackupNotFound(
                f"{device}: need 2 backups in {self.backup_dir} to diff, found {len(history)}"
            )
        previous, latest = history[-2], history[-1]
        return self.compare_files(previous, latest, device=device)

    def compare_files(
        self,
        previous: str | Path,
        latest: str | Path,
        *,
        device: str | None = None,
    ) -> Drift:
        previous_path, latest_path = Path(previous), Path(latest)
        parsed_latest = parse_backup_name(latest_path)
        parsed_previous = parse_backup_name(previous_path)
        name = device or (parsed_latest[0] if parsed_latest else latest_path.stem)
        old_stamp = parsed_previous[1] if parsed_previous else previous_path.stem
        new_stamp = parsed_latest[1] if parsed_latest else latest_path.stem
        return diff_text(
            previous_path.read_text(encoding="utf-8", errors="replace"),
            latest_path.read_text(encoding="utf-8", errors="replace"),
            device=name,
            previous_path=str(previous_path),
            latest_path=str(latest_path),
            previous_stamp=old_stamp,
            latest_stamp=new_stamp,
        )

    def detect(self, devices: Iterable[str] | None = None) -> DriftReport:
        """Drift for ``devices`` (or every device with backups in the directory)."""
        if devices is None:
            names = sorted(
                {parsed[0] for p in self.backup_dir.glob("*") if (parsed := parse_backup_name(p))}
            )
        else:
            names = sorted(set(devices))

        drifts: list[Drift] = []
        unchanged: list[str] = []
        no_history: list[str] = []
        for name in names:
            try:
                drift = self.compare(name)
            except BackupNotFound:
                no_history.append(name)
                continue
            drifts.append(drift)
            if not drift.changed:
                unchanged.append(name)
        return DriftReport(
            drifts=tuple(drifts),
            unchanged=tuple(unchanged),
            no_history=tuple(no_history),
        )


def drift_lines(drift: Drift, *, limit: int = 12) -> Sequence[str]:
    """Compact ``+``/``-`` lines for terminal rendering."""
    rendered: list[str] = []
    for line in drift.removed[:limit]:
        rendered.append(f"- {line}")
    for line in drift.added[:limit]:
        rendered.append(f"+ {line}")
    return rendered
