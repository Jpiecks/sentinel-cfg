"""Device selectors shared by rules and waivers.

A selector is a small set of case-insensitive globs over a device's platform and
role (plus optional exclusions). It lives in its own module so both
:mod:`src.checker` and :mod:`src.waivers` can use it without a circular import.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Iterable
from typing import Any


class Selector:
    """Which devices a rule or waiver applies to.

    Values are comma-separated, case-insensitive globs. ``*`` matches anything and
    is the default, so an unscoped rule keeps auditing every device. Platform
    matching is globbed because Netmiko device types (``cisco_ios``, ``cisco_xr``)
    are a closed vocabulary, while roles are free text and often hierarchical
    (``access-switch`` under ``access-*``).
    """

    __slots__ = ("exclude", "platforms", "roles")

    def __init__(
        self,
        *,
        platforms: tuple[str, ...] = ("*",),
        roles: tuple[str, ...] = ("*",),
        exclude: tuple[str, ...] = (),
    ) -> None:
        self.platforms = platforms or ("*",)
        self.roles = roles or ("*",)
        self.exclude = exclude

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Selector):
            return NotImplemented
        return (self.platforms, self.roles, self.exclude) == (
            other.platforms,
            other.roles,
            other.exclude,
        )

    def __hash__(self) -> int:
        return hash((self.platforms, self.roles, self.exclude))

    @property
    def narrowed(self) -> bool:
        """True when this selector is not simply "every device"."""
        return (self.platforms, self.roles, self.exclude) != (("*",), ("*",), ())

    def applies(self, *, platform: str = "", role: str = "") -> bool:
        """True when a device with this platform/role should be audited by the rule.

        A narrowed selector needs a known, matching attribute: an offline sample
        with no inventory has neither platform nor role, so platform-targeted
        rules show as SKIP (visible in every report) instead of a false finding
        on a device of another platform. Unrestricted rules (``*``) always apply.
        """
        platform = (platform or "").strip().lower()
        role = (role or "").strip().lower()
        if not matches(platform, self.platforms):
            return False
        if not matches(role, self.roles):
            return False
        # Exclusions only fire on a known attribute; an unknown device is never
        # excluded by accident.
        return not any(
            value and matches(value, self.exclude) for value in (platform, role)
        )

    def describe(self) -> str:
        """Human-readable summary, e.g. ``platform=cisco_ios role=access-*``."""
        parts: list[str] = []
        if self.platforms != ("*",):
            parts.append("platform=" + ",".join(self.platforms))
        if self.roles != ("*",):
            parts.append("role=" + ",".join(self.roles))
        if self.exclude:
            parts.append("not=" + ",".join(self.exclude))
        return " ".join(parts)

    def __repr__(self) -> str:
        return f"Selector({self.describe() or 'all devices'})"


def matches(value: str, patterns: tuple[str, ...]) -> bool:
    """Glob match one device attribute.

    No patterns -> no match. ``*`` matches anything, including an unknown value.
    A narrowed pattern needs a known value, so an unidentified offline sample is
    skipped rather than guessed at.
    """
    if not patterns:
        return False
    if "*" in patterns:
        return True
    if not value:
        return False
    return any(fnmatch.fnmatchcase(value, pattern) for pattern in patterns)


def split_patterns(raw: Any, field: str, owner: str) -> tuple[str, ...]:
    """Accept a scalar, list, or comma-separated scalar from YAML as lowercase globs."""
    if raw is None:
        return ()
    if isinstance(raw, str):
        items = raw.split(",")
    elif isinstance(raw, Iterable):
        items = [str(item) for item in raw]
    else:
        raise ValueError(f"{owner}: {field!r} must be a string or a list of strings")

    return tuple(str(item).strip().lower() for item in items if str(item).strip())


def first_value(raw: dict[str, Any], *keys: str) -> Any:
    """First present key among aliases (singular preferred over plural)."""
    for key in keys:
        if key in raw:
            return raw[key]
    return None
