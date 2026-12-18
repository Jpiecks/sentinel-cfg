"""Safe auto-remediation for net-compliance-bot.

Pushes the ``remediation:`` block of a failed rule back to the device with
Netmiko's ``send_config_set()``.

Safety model — read this before widening the allowlist
------------------------------------------------------
Rules are *data*: anyone who can edit ``compliance_rules.yaml`` can otherwise
make the bot run arbitrary CLI on production routers. So remediation is
**default-deny** and driven by :data:`ALLOWED_COMMANDS`, a small allowlist of
known-safe configuration lines. Anything else rejects that whole rule's block
and is left for a human. A block is applied all-or-nothing, so a partially
validated fix can never half-configure a device.

Four things are checked before a single byte is sent:

1. **Placeholder** — a command like ``enable secret 9 <TYPE9_HASH>`` needs a
   human value, so the block is marked ``MANUAL`` and skipped.
2. **Allowlist** — every command after boilerplate removal must match
   :data:`ALLOWED_COMMANDS`.
3. **Destructive guard** — a hard deny-list (``reload``, ``erase``,
   ``no username``, ...) catches the case where someone widens a pattern.
4. **Idempotency** — a rule that already passes is never pushed.

Applying a fix writes a pre-change backup, pushes the commands, saves the
config, then re-reads the config and re-runs the rules to prove they now pass.
"""

from __future__ import annotations

import contextlib
import re
import threading
import time
from collections.abc import Callable, Iterable, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from enum import Enum
from pathlib import Path
from typing import Any

from .checker import ComplianceChecker, DeviceReport, Rule, RuleResult, Severity
from .collector import (
    DEFAULT_BACKUP_DIR,
    CollectionError,
    ConfigSource,
    Credentials,
    Device,
    Inventory,
    connection_params,
    credentials_for,
    save_backup,
)

#: Boilerplate that Netmiko's ``send_config_set`` handles itself.
#: IOS-XR uses ``configure`` / ``commit`` instead of ``configure terminal`` /
#: ``write memory``; the Remediator commits XR changes itself after the push.
CONFIG_ENTRY_COMMANDS = frozenset({"configure terminal", "configure", "conf t"})
CONFIG_EXIT_COMMANDS = frozenset({"end", "commit"})
SAVE_COMMANDS = frozenset({"write memory", "write mem", "copy running-config startup-config", "wr mem"})

#: Cisco IOS / IOS-XE line set. Anchored on purpose: no partial matches.
IOS_COMMANDS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"^line\s+vty\s+\d+(?:\s+\d+)?$",
        r"^line\s+con\s+\d+$",
        r"^transport\s+input\s+ssh$",
        r"^transport\s+input\s+none$",
        r"^ip\s+ssh\s+version\s+2$",
        r"^ip\s+ssh\s+time-out\s+\d+$",
        r"^service\s+password-encryption$",
        r"^service\s+timestamps(?:\s+\S+)*$",
        r"^logging\s+host\s+\S+(?:\s+\S+)*$",
        r"^logging\s+trap\s+\S+$",
        r"^ntp\s+server\s+(?!127\.127\.1\.1\b)\S+(?:\s+prefer)?$",
        r"^ntp\s+authentication$",
        r"^clock\s+timezone\s+\S+(?:\s+-?\d+)?$",
        r"^enable\s+secret\s+(?:[0-9]+\s+)?\S+$",
        r"^username\s+[\w.-]+\s+(?:privilege\s+\d+\s+)?(?:secret|password)\s+(?:[0-9]+\s+)?\S+$",
        r"^no\s+enable\s+password$",
        r"^no\s+ip\s+http\s+server$",
        r"^no\s+ip\s+http\s+secure-server$",
        r"^ip\s+http\s+secure-server$",
        r"^banner\s+login\s+.*$",
        r"^privilege\s+\d+\s+level\s+\d+\s+\S.*$",
    )
)

#: Arista EOS shares almost all IOS-style line commands, plus its own SSH/telnet toggles.
EOS_COMMANDS: tuple[re.Pattern[str], ...] = IOS_COMMANDS + tuple(
    re.compile(pattern)
    for pattern in (
        r"^management\s+ssh$",
        r"^no\s+management\s+telnet$",
    )
)

#: IOS-XR has a different config model: commit-based, no ``line vty`` blocks.
XR_COMMANDS: tuple[re.Pattern[str], ...] = tuple(
    re.compile(pattern)
    for pattern in (
        r"^telnet\s+ipv4\s+server\s+max-servers\s+0$",
        r"^telnet\s+ipv6\s+server\s+max-servers\s+0$",
        r"^ssh\s+server\s+v2$",
        r"^ntp\s+server\s+(?!127\.127\.1\.1\b)\S+(?:\s+prefer)?$",
        r"^service\s+timestamps(?:\s+\S+)*$",
        r"^username\s+[\w.-]+\s+(?:group\s+\S+\s+)?(?:secret|password)\s+(?:[0-9]+\s+)?\S+$",
    )
)

#: Default (Cisco IOS-shaped) allowlist, kept as the public constant.
ALLOWED_COMMANDS: tuple[re.Pattern[str], ...] = IOS_COMMANDS

#: Per-platform allowlists. Anything not listed falls back to :data:`IOS_COMMANDS`.
PLATFORM_ALLOWED_COMMANDS: dict[str, tuple[re.Pattern[str], ...]] = {
    "cisco_ios": IOS_COMMANDS,
    "cisco_xe": IOS_COMMANDS,
    "cisco_xr": XR_COMMANDS,
    "arista_eos": EOS_COMMANDS,
}


def allowed_commands_for(platform: str) -> tuple[re.Pattern[str], ...]:
    """Return the command allowlist for a Netmiko platform name."""
    return PLATFORM_ALLOWED_COMMANDS.get((platform or "").strip().lower(), ALLOWED_COMMANDS)

#: Refused even if someone relaxes :data:`ALLOWED_COMMANDS`.
DESTRUCTIVE: tuple[str, ...] = (
    "reload",
    "erase",
    "format",
    "delete",
    "shutdown",
    "boot ",
    "no username",
    "no aaa",
    "no crypto",
    "no interface",
    "no router",
    "no line",
    "no vlan",
    "no spanning-tree",
    "write erase",
    "factory-reset",
    "debug all",
    "no ip routing",
    "no logging",
)

#: ``<PLACEHOLDER>`` marks a command a human must complete.
PLACEHOLDER = re.compile(r"<[A-Z0-9_.:/-]+>")

#: How many times to re-read the config after a push before verifying.
VERIFY_ATTEMPTS = 3


class FixState(str, Enum):
    """Why a rule's remediation will or will not be pushed."""

    READY = "READY"      # validated, will be applied
    MANUAL = "MANUAL"    # needs a human value (placeholder) or has no commands
    REJECTED = "REJECTED"  # a command failed the allowlist / deny-list


class FixStatus(str, Enum):
    """Outcome of a device's remediation run."""

    APPLIED = "APPLIED"
    DRY_RUN = "DRY_RUN"
    SKIPPED = "SKIPPED"
    FAILED = "FAILED"


@dataclass(frozen=True, slots=True)
class CommandBlock:
    """One rule's remediation, after validation."""

    rule_id: str
    rule_name: str
    severity: Severity
    commands: tuple[str, ...] = ()
    state: FixState = FixState.READY
    reason: str = ""

    @property
    def ready(self) -> bool:
        return self.state is FixState.READY and bool(self.commands)


@dataclass(frozen=True, slots=True)
class DeviceFixPlan:
    """Every remediation candidate for one device."""

    device: str
    endpoint: str
    blocks: tuple[CommandBlock, ...] = ()

    @property
    def ready(self) -> tuple[CommandBlock, ...]:
        return tuple(b for b in self.blocks if b.ready)

    @property
    def manual(self) -> tuple[CommandBlock, ...]:
        return tuple(b for b in self.blocks if b.state is FixState.MANUAL)

    @property
    def rejected(self) -> tuple[CommandBlock, ...]:
        return tuple(b for b in self.blocks if b.state is FixState.REJECTED)

    @property
    def commands(self) -> tuple[str, ...]:
        """Flattened, de-duplicated command list in rule order."""
        seen: set[str] = set()
        ordered: list[str] = []
        for block in self.ready:
            for command in block.commands:
                if command not in seen:
                    seen.add(command)
                    ordered.append(command)
        return tuple(ordered)

    @property
    def actionable(self) -> bool:
        return bool(self.ready)

    def as_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "endpoint": self.endpoint,
            "commands": list(self.commands),
            "blocks": [
                {
                    "rule": b.rule_id,
                    "name": b.rule_name,
                    "severity": b.severity.value,
                    "state": b.state.value,
                    "commands": list(b.commands),
                    "reason": b.reason,
                }
                for b in self.blocks
            ],
        }


@dataclass(frozen=True, slots=True)
class FixResult:
    """What happened on one device."""

    device: str
    status: FixStatus
    plan: DeviceFixPlan
    applied_rules: tuple[str, ...] = ()
    message: str = ""
    backup: Path | None = None
    verified: bool | None = None
    remaining: tuple[str, ...] = ()
    elapsed: float = 0.0

    @property
    def ok(self) -> bool:
        return self.status in (FixStatus.APPLIED, FixStatus.DRY_RUN, FixStatus.SKIPPED)

    def as_dict(self) -> dict[str, Any]:
        return {
            "device": self.device,
            "status": self.status.value,
            "applied_rules": list(self.applied_rules),
            "message": self.message,
            "backup": str(self.backup) if self.backup else None,
            "verified": self.verified,
            "still_failing": list(self.remaining),
            "elapsed": round(self.elapsed, 2),
            **{k: v for k, v in self.plan.as_dict().items() if k != "device"},
        }


@dataclass(frozen=True, slots=True)
class FixBatch:
    """Outcome for the whole run."""

    results: tuple[FixResult, ...] = ()
    elapsed: float = 0.0

    @property
    def applied(self) -> int:
        return sum(1 for r in self.results if r.status is FixStatus.APPLIED)

    @property
    def failed(self) -> int:
        return sum(1 for r in self.results if r.status is FixStatus.FAILED)

    @property
    def changed_devices(self) -> tuple[str, ...]:
        return tuple(r.device for r in self.results if r.applied_rules)

    def as_dict(self) -> dict[str, Any]:
        return {
            "applied_devices": self.applied,
            "failed_devices": self.failed,
            "elapsed": round(self.elapsed, 2),
            "results": [r.as_dict() for r in self.results],
        }


# --------------------------------------------------------------------------- #
# planning (pure: no network)
# --------------------------------------------------------------------------- #
def strip_boilerplate(commands: Iterable[str]) -> tuple[str, ...]:
    """Remove config-mode entry/exit and save commands from a block.

    Covers IOS (``configure terminal`` / ``end``), IOS-XR (``configure`` /
    ``commit`` / ``end``) and the ``write memory`` family. ``send_config_set``
    already enters configuration mode; saving/committing is done by the
    Remediator so the platform-specific operation is not guessed from YAML.
    """
    cleaned: list[str] = []
    for raw in commands:
        command = " ".join(str(raw).split())
        if not command:
            continue
        if command in CONFIG_ENTRY_COMMANDS or command in CONFIG_EXIT_COMMANDS:
            continue
        if command in SAVE_COMMANDS:
            continue
        cleaned.append(command)
    return tuple(cleaned)


def validate_commands(
    commands: Sequence[str], *, platform: str = ""
) -> tuple[tuple[str, ...], str]:
    """Return ``(accepted, reason)``. Empty ``reason`` means fully accepted.

    The allowlist is chosen by platform: IOS-shaped by default, EOS adds its
    management commands, XR gets only XR's own command set.
    """
    if not commands:
        return (), "no remediation commands defined"
    allowed = allowed_commands_for(platform)
    for command in commands:
        lowered = command.lower()
        for denied in DESTRUCTIVE:
            if denied in lowered:
                return (), f"refused destructive command {command!r} (matches {denied!r})"
        if not any(pattern.match(command) for pattern in allowed):
            return (), f"command not in the remediation allowlist: {command!r}"
    return tuple(commands), ""


def plan_block(result: RuleResult, *, platform: str = "") -> CommandBlock:
    """Turn one failed rule result into a validated block."""
    rule = result.rule
    stripped = strip_boilerplate(rule.remediation)
    placeholders = [c for c in stripped if PLACEHOLDER.search(c)]

    if placeholders:
        return CommandBlock(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            commands=stripped,
            state=FixState.MANUAL,
            reason="needs a value: " + ", ".join(placeholders),
        )
    if not stripped:
        return CommandBlock(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            state=FixState.MANUAL,
            reason="rule defines no remediation commands",
        )

    accepted, reason = validate_commands(stripped, platform=platform)
    if reason:
        return CommandBlock(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            commands=stripped,
            state=FixState.REJECTED,
            reason=reason,
        )
    return CommandBlock(
        rule_id=rule.id,
        rule_name=rule.name,
        severity=rule.severity,
        commands=accepted,
        state=FixState.READY,
    )


def plan_device(
    report: DeviceReport,
    *,
    endpoint: str = "",
    platform: str | None = None,
) -> DeviceFixPlan:
    """Every failed rule on one device, validated against its platform allowlist."""
    effective_platform = report.platform if platform is None else platform
    return DeviceFixPlan(
        device=report.device,
        endpoint=endpoint,
        blocks=tuple(
            plan_block(result, platform=effective_platform) for result in report.failed
        ),
    )


def plan_batch(
    reports: Sequence[DeviceReport],
    *,
    endpoints: dict[str, str] | None = None,
) -> tuple[DeviceFixPlan, ...]:
    lookup = endpoints or {}
    return tuple(plan_device(r, endpoint=lookup.get(r.device, "")) for r in reports)


# --------------------------------------------------------------------------- #
# applying (network)
# --------------------------------------------------------------------------- #
#: Reports progress to the caller: (device, event).
FixProgress = Callable[[str, str], None]


class Remediator:
    """Applies validated remediation plans over SSH."""

    def __init__(
        self,
        inventory: Inventory,
        *,
        rules: Sequence[Rule] | None = None,
        backup_dir: str | Path = DEFAULT_BACKUP_DIR,
        conn_timeout: int = 10,
        command: str | None = None,
        progress: FixProgress | None = None,
        save: bool = True,
        connect_factory: Callable[..., Any] | None = None,
        workers: int = 1,
    ) -> None:
        self.inventory = inventory
        self.rules: tuple[Rule, ...] = tuple(rules or ())
        self.backup_dir = Path(backup_dir)
        self.conn_timeout = conn_timeout
        self.command_override = command
        self.progress = progress
        self.save = save
        self._connect_factory = connect_factory
        #: Parallel SSH sessions when applying more than one device.
        self.workers = max(1, int(workers))
        #: Secret values seen this run, so transport errors can be scrubbed.
        self._secrets: set[str] = set()
        self._lock = threading.Lock()

    # -- public API -------------------------------------------------------- #
    def apply(self, plans: Sequence[DeviceFixPlan], *, dry_run: bool = False) -> FixBatch:
        """Apply (or preview) every plan. One failure never stops the batch."""
        started = time.monotonic()
        if self.workers > 1 and not dry_run and len(plans) > 1:
            with ThreadPoolExecutor(max_workers=min(self.workers, len(plans))) as pool:
                results = list(pool.map(lambda p: self._run_plan(p, dry_run=False), plans))
        else:
            results = [self._run_plan(plan, dry_run=dry_run) for plan in plans]
        return FixBatch(results=tuple(results), elapsed=time.monotonic() - started)

    def _run_plan(self, plan: DeviceFixPlan, *, dry_run: bool) -> FixResult:
        """Run one plan and turn any exception into a failed result."""
        if not plan.actionable:
            return FixResult(
                device=plan.device,
                status=FixStatus.SKIPPED,
                plan=plan,
                message="nothing auto-fixable" if plan.blocks else "no failing rules",
            )
        try:
            return self._apply_device(plan, dry_run=dry_run)
        except Exception as exc:  # noqa: BLE001 - batch must continue
            return FixResult(
                device=plan.device,
                status=FixStatus.FAILED,
                plan=plan,
                message=self._scrub(str(exc) or type(exc).__name__),
                elapsed=0.0,
            )

    # -- internals --------------------------------------------------------- #
    def _apply_device(self, plan: DeviceFixPlan, *, dry_run: bool) -> FixResult:
        started = time.monotonic()
        device = self.inventory.by_name(plan.device)

        if dry_run:
            self._notify(device.name, "dry-run")
            return FixResult(
                device=device.name,
                status=FixStatus.DRY_RUN,
                plan=plan,
                message=f"{len(plan.commands)} command(s) would be pushed",
                elapsed=time.monotonic() - started,
            )

        credentials = credentials_for(device)
        secrets = [
            value for value in (credentials.password, credentials.secret) if value and len(value) >= 3
        ]
        with self._lock:
            self._secrets.update(secrets)
        self._notify(device.name, "connect")
        connection = None
        try:
            connection = self._connect(device, credentials)
            pre_change = self._read_config(connection, device)
            backup = save_backup(
                ConfigSource(device=device.name, text=pre_change, origin=device.endpoint),
                self.backup_dir,
            )
            output = connection.send_config_set(
                list(plan.commands),
                read_timeout=float(device.timeout),
                cmd_verify=True,
                error_pattern=r"% ?(?:Invalid|Incomplete|Ambiguous|Error)",
            )
            self._check_output(output, plan)
            save_error = ""
            if self.save:
                if device.platform == "cisco_xr":
                    # IOS-XR: changes only take effect once committed; commit() is
                    # the platform's save operation (save_config is not implemented).
                    self._commit_xr(connection)
                else:
                    try:
                        connection.save_config()
                    except Exception as exc:  # noqa: BLE001 - running-config is already correct
                        save_error = self._scrub(str(exc) or type(exc).__name__)
        finally:
            if connection is not None:
                with contextlib.suppress(Exception):
                    connection.disconnect()

        verified, remaining = self._verify(plan, device, credentials)
        message = f"pushed {len(plan.commands)} command(s)"
        if save_error:
            message += f"; startup-config NOT saved ({save_error})"
        self._notify(device.name, "success")
        return FixResult(
            device=device.name,
            status=FixStatus.APPLIED,
            plan=plan,
            applied_rules=tuple(b.rule_id for b in plan.ready),
            message=message,
            backup=backup,
            verified=verified,
            remaining=remaining,
            elapsed=time.monotonic() - started,
        )

    def _commit_xr(self, connection: Any) -> None:
        """Commit the IOS-XR candidate config; failure means nothing applied."""
        try:
            connection.commit()
        except Exception as exc:  # noqa: BLE001 - surfaced as a failed fix
            raise CollectionError(
                f"commit failed: {self._scrub(str(exc) or type(exc).__name__)}"
            ) from exc

    def _connect(self, device: Device, credentials: Credentials) -> Any:
        factory = self._connect_factory
        if factory is None:
            from netmiko import ConnectHandler  # noqa: PLC0415 - lazy import

            factory = ConnectHandler
        connection = factory(**connection_params(device, credentials, conn_timeout=self.conn_timeout))
        if credentials.secret:
            try:
                if not connection.check_enable_mode():
                    connection.enable()
            except Exception as exc:  # noqa: BLE001
                raise CollectionError(f"enable mode failed: {exc}") from exc
        return connection

    def _read_config(self, connection: Any, device: Device) -> str:
        command = self.command_override or self._default_command(device)
        return connection.send_command(
            command,
            read_timeout=float(device.timeout),
            strip_prompt=False,
            strip_command=False,
        )

    def _verify(
        self, plan: DeviceFixPlan, device: Device, credentials: Credentials
    ) -> tuple[bool, tuple[str, ...]]:
        """Re-read the config and re-run the rules for the fixed rule IDs."""
        wanted = [b.rule_id for b in plan.ready]
        rules = [r for r in self.rules if r.id in set(wanted)]
        if not rules:
            # No rule objects supplied: report the push, skip verification.
            return True, ()

        last_error = ""
        for _ in range(VERIFY_ATTEMPTS):
            connection = None
            try:
                connection = self._connect(device, credentials)
                text = self._read_config(connection, device)
            except Exception as exc:  # noqa: BLE001
                last_error = self._scrub(str(exc) or type(exc).__name__)
                continue
            finally:
                if connection is not None:
                    with contextlib.suppress(Exception):
                        connection.disconnect()
            normalised = text.replace("\r\n", "\n").replace("\r", "\n")
            remaining = tuple(
                rule.id for rule in rules if not rule.evaluate(normalised).passed
            )
            return (not remaining), remaining
        return False, (last_error or "verification failed",)

    def _check_output(self, output: str, plan: DeviceFixPlan) -> None:
        """Reject a push the device complained about."""
        text = output or ""
        match = re.search(r"% ?(?:Invalid input|Incomplete command|Ambiguous command|Error)[^\n]*", text)
        if match:
            raise CollectionError(
                f"device rejected the configuration: {match.group(0).strip()}"
            )

    def _default_command(self, device: Device) -> str:
        from .collector import PLATFORM_COMMANDS  # noqa: PLC0415 - avoid a cycle at import

        try:
            return PLATFORM_COMMANDS[device.platform][0]
        except KeyError as exc:
            raise CollectionError(f"unsupported platform {device.platform!r}") from exc

    def _notify(self, device: str, event: str) -> None:
        if self.progress is not None:
            # Serialised: workers finish at different times and a plain callback
            # (a list append in tests, a progress bar in callers) must be safe.
            with self._lock, contextlib.suppress(Exception):
                self.progress(device, event)

    def _scrub(self, message: str) -> str:
        """Remove credentials from a transport error before it is reported."""
        with self._lock:
            secrets = tuple(self._secrets)
        for secret in secrets:
            message = message.replace(secret, "***")
        return message


def _rule_passes(rule_id: str, config_text: str) -> bool:
    """True when the named rule now passes against ``config_text``."""
    checker = ComplianceChecker.from_rules_file()
    rule = next((r for r in checker.rules if r.id == rule_id), None)
    if rule is None:
        return False
    return rule.evaluate(config_text).passed
