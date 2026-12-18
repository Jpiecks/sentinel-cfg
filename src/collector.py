"""Configuration sources for net-compliance-bot.

Two collectors implement the same protocol:

* :class:`OfflineCollector` reads mock/last-known running-configs from disk.
* :class:`LiveCollector` gathers them over SSH with Netmiko (Step 2).

Both return :class:`ConfigSource` objects, so the checker and reporter are
unaware of where a config came from.
"""

from __future__ import annotations

import contextlib
import os
import re
import threading
import time
from collections.abc import Callable, Iterator, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any, Protocol

import yaml

from .checker import Selector

try:  # python-dotenv is optional at runtime: an unset .env is not an error.
    from dotenv import load_dotenv
except ImportError:  # pragma: no cover - dependency is in requirements.txt
    load_dotenv = None  # type: ignore[assignment]

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_INVENTORY_PATH = PROJECT_ROOT / "configs" / "inventory.yaml"
DEFAULT_BACKUP_DIR = PROJECT_ROOT / "backups"
DEFAULT_ENV_FILE = PROJECT_ROOT / ".env"

CONFIG_SUFFIXES: tuple[str, ...] = (".cfg", ".conf", ".txt")

#: Marker appended to the privilege prompt so we can detect enable mode.
ENABLE_VERIFICATION = "net-compliance-bot-enable-check"

#: Netmiko device_type -> (config command, privilege prompt regex).
#: Netmiko derives its CLI behaviour (paging, enable mode, prompt detection)
#: from ``device_type``, so it is per-platform rather than one global command.
PLATFORM_COMMANDS: dict[str, tuple[str, str]] = {
    "cisco_ios": ("show running-config", r"[>#]"),
    "cisco_xe": ("show running-config", r"[>#]"),
    "cisco_xr": ("show running-config", r"[>#]"),
    "cisco_nxos": ("show running-config", r"[>#]"),
    "arista_eos": ("show running-config", r"[>#]"),
    "juniper_junos": ("show configuration | display set", r"[>#%$]"),
    "paloalto_panos": ("show config running", r"[>#]"),
}


class CollectionError(RuntimeError):
    """Raised when a config source cannot be resolved or read."""


class UnsupportedPlatformError(CollectionError):
    """The inventory names a platform without a known config command."""


class _RetryableRead(RuntimeError):
    """Internal marker for a read timeout that is worth retrying once."""


class _DeviceFailed(Exception):
    """Carries a classified CollectionFailure out of a per-device attempt."""

    def __init__(self, failure: CollectionFailure) -> None:
        super().__init__(failure.message)
        self.failure = failure


@dataclass(frozen=True, slots=True)
class Device:
    """One inventory entry. Secrets never live here."""

    name: str
    host: str
    role: str = "unknown"
    site: str = "unknown"
    platform: str = "cisco_ios"
    port: int = 22
    timeout: int = 30
    credential_profile: str = "default"

    def __post_init__(self) -> None:
        if not self.name:
            raise CollectionError("inventory device is missing 'name'")
        if not self.host:
            raise CollectionError(f"device {self.name!r} is missing 'host'")
        if not 0 < int(self.port) < 65536:
            raise CollectionError(f"device {self.name!r}: invalid port {self.port!r}")

    @property
    def credential_env_prefix(self) -> str:
        """Env vars are namespaced per profile, e.g. NET_USER_DEFAULT."""
        return "NET_" + self.credential_profile.upper().replace("-", "_")

    @property
    def endpoint(self) -> str:
        """host:port, used in log lines instead of the credential-bearing params."""
        return f"{self.host}:{self.port}"


@dataclass(frozen=True, slots=True)
class Inventory:
    """Parsed inventory.yaml."""

    devices: tuple[Device, ...]
    defaults: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def load(cls, path: str | Path = DEFAULT_INVENTORY_PATH) -> Inventory:
        inventory_path = Path(path)
        if not inventory_path.is_file():
            raise CollectionError(f"inventory not found: {inventory_path}")

        try:
            document = yaml.safe_load(inventory_path.read_text(encoding="utf-8")) or {}
        except yaml.YAMLError as exc:
            raise CollectionError(f"{inventory_path.name}: invalid YAML: {exc}") from exc

        if not isinstance(document, dict):
            raise CollectionError(f"{inventory_path.name}: expected a mapping at the top level")

        defaults = document.get("defaults") or {}
        if not isinstance(defaults, dict):
            raise CollectionError(f"{inventory_path.name}: 'defaults' must be a mapping")

        raw_devices = document.get("devices") or []
        if not isinstance(raw_devices, list):
            raise CollectionError(f"{inventory_path.name}: 'devices' must be a list")

        devices: list[Device] = []
        for index, raw in enumerate(raw_devices, start=1):
            if not isinstance(raw, dict):
                raise CollectionError(f"device #{index}: expected a mapping")
            merged: dict[str, Any] = {**defaults, **raw}
            allowed = {
                "name", "host", "role", "site", "platform",
                "port", "timeout", "credential_profile",
            }
            devices.append(Device(**{k: v for k, v in merged.items() if k in allowed}))

        names = [d.name for d in devices]
        duplicates = {n for n in names if names.count(n) > 1}
        if duplicates:
            raise CollectionError(f"duplicate device name(s): {', '.join(sorted(duplicates))}")

        return cls(devices=tuple(devices), defaults=defaults)

    def by_name(self, name: str) -> Device:
        for device in self.devices:
            if device.name == name:
                return device
        raise KeyError(f"device not in inventory: {name}")

    def select(self, *, platform: str = "", role: str = "") -> tuple[Device, ...]:
        """Devices matching a platform/role selector (an empty argument is unrestricted)."""
        selector = Selector(
            platforms=(platform,) if platform else ("*",),
            roles=(role,) if role else ("*",),
        )
        return tuple(
            d for d in self.devices if selector.applies(platform=d.platform, role=d.role)
        )


@dataclass(frozen=True, slots=True)
class ConfigSource:
    """A device name plus the raw config text and where it came from."""

    device: str
    text: str
    origin: str
    platform: str = ""
    role: str = ""

    @property
    def lines(self) -> int:
        return self.text.count("\n") + 1


class Collector(Protocol):
    """Anything that can produce configs for the checker."""

    def collect(self) -> Sequence[ConfigSource]: ...


def _read_config(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise CollectionError(f"cannot read {path}: {exc}") from exc


def discover_configs(directory: str | Path, suffixes: Sequence[str] = CONFIG_SUFFIXES) -> tuple[Path, ...]:
    """List config files in ``directory`` (non-recursive, case-insensitive suffix)."""
    root = Path(directory)
    if not root.exists():
        raise CollectionError(f"directory does not exist: {root}")
    if not root.is_dir():
        raise CollectionError(f"not a directory: {root}")

    allowed = {s.lower() for s in suffixes}
    found = tuple(
        sorted(
            (p for p in root.iterdir() if p.is_file() and p.suffix.lower() in allowed),
            key=lambda p: p.name.lower(),
        )
    )
    if not found:
        raise CollectionError(
            f"no config files ({', '.join(sorted(allowed))}) found in {root}"
        )
    return found


@dataclass(slots=True)
class OfflineCollector:
    """Reads mock/last-known running-configs from a local directory.

    This is the only collector wired up in Step 1. It exists so the whole
    pipeline (collect -> check -> render) can be exercised without a lab.
    """

    directory: Path
    suffixes: Sequence[str] = CONFIG_SUFFIXES

    def __init__(self, directory: str | Path, suffixes: Sequence[str] = CONFIG_SUFFIXES) -> None:
        self.directory = Path(directory)
        self.suffixes = suffixes

    def paths(self) -> tuple[Path, ...]:
        return discover_configs(self.directory, self.suffixes)

    def collect(self) -> tuple[ConfigSource, ...]:
        return tuple(
            ConfigSource(device=path.stem, text=_read_config(path), origin=str(path))
            for path in self.paths()
        )
    def __iter__(self) -> Iterator[ConfigSource]:
        return iter(self.collect())


def backup_configs(sources: Sequence[ConfigSource], backup_dir: str | Path = DEFAULT_BACKUP_DIR) -> tuple[Path, ...]:
    """Persist collected configs to ``backup_dir`` so audits are reproducible.

    Written with newline="\\n" and UTF-8 so diffs stay stable across platforms.
    """
    target = Path(backup_dir)
    target.mkdir(parents=True, exist_ok=True)
    written: list[Path] = []
    for source in sources:
        destination = target / f"{source.device}.cfg"
        destination.write_text(source.text, encoding="utf-8", newline="\n")
        written.append(destination)
    return tuple(written)


def timestamp(when: datetime | None = None) -> str:
    """Backup filename stamp, e.g. 20261218_143002."""
    return (when or datetime.now()).strftime("%Y%m%d_%H%M%S")


def timestamped_backup_path(
    device: str,
    backup_dir: str | Path = DEFAULT_BACKUP_DIR,
    *,
    when: datetime | None = None,
) -> Path:
    """``backups/<device>_<YYYYMMDD_HHMMSS>.cfg``, never overwriting an earlier run."""
    target = Path(backup_dir)
    stamp = timestamp(when)
    path = target / f"{_safe_filename(device)}_{stamp}.cfg"
    suffix = 1
    while path.exists():  # two runs inside the same second
        path = target / f"{_safe_filename(device)}_{stamp}-{suffix}.cfg"
        suffix += 1
    return path


def save_backup(
    source: ConfigSource,
    backup_dir: str | Path = DEFAULT_BACKUP_DIR,
    *,
    when: datetime | None = None,
) -> Path:
    """Write one collected config to its timestamped backup path."""
    destination = timestamped_backup_path(source.device, backup_dir, when=when)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text(source.text, encoding="utf-8", newline="\n")
    return destination


def _safe_filename(name: str) -> str:
    """Keep device names filesystem-safe without mangling normal ones."""
    return re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-") or "device"


# --------------------------------------------------------------------------- #
# credentials
# --------------------------------------------------------------------------- #
@dataclass(frozen=True, slots=True)
class Credentials:
    """Resolved login material. ``repr`` is suppressed so it cannot leak."""

    username: str
    password: str = field(repr=False)
    secret: str | None = field(default=None, repr=False)

    def __str__(self) -> str:  # pragma: no cover - defensive
        return f"Credentials(username={self.username!r}, password=***, secret=***)"


def load_environment(env_file: str | Path = DEFAULT_ENV_FILE) -> bool:
    """Load ``.env`` without overriding variables already set in the shell.

    Returns True when a ``.env`` file was actually applied. A missing file is
    not an error: CI normally injects real environment variables instead.
    """
    if load_dotenv is None:
        return False
    path = Path(env_file)
    if not path.is_file():
        return False
    return bool(load_dotenv(dotenv_path=path, override=False))


def _env_first(names: Sequence[str]) -> str | None:
    for name in names:
        value = os.getenv(name)
        if value:
            return value
    return None


def credentials_for(device: Device) -> Credentials:
    """Read credentials from the environment for a device's profile.

    Resolution order per field: ``<PREFIX>_USER`` then ``NET_USER`` (same for
    PASSWORD / SECRET). Secrets never live in YAML, dataclass reprs or logs.
    """
    prefix = device.credential_env_prefix
    username = _env_first([f"{prefix}_USER", "NET_USER"])
    password = _env_first([f"{prefix}_PASSWORD", "NET_PASSWORD"])
    secret = _env_first([f"{prefix}_SECRET", "NET_SECRET"])

    if not username or not password:
        raise CollectionError(
            f"missing credentials for profile {device.credential_profile!r}: "
            f"set {prefix}_USER / {prefix}_PASSWORD (see .env.example)"
        )
    return Credentials(username=username, password=password, secret=secret)


def connection_params(
    device: Device,
    credentials: Credentials,
    *,
    conn_timeout: int = 10,
) -> dict[str, Any]:
    """Keyword arguments for ``netmiko.ConnectHandler``.

    Shared by :class:`LiveCollector` and :class:`~src.remediator.Remediator` so a
    remediation session is opened with exactly the same timeouts as collection.
    """
    params: dict[str, Any] = {
        "device_type": device.platform,
        "host": device.host,
        "port": int(device.port),
        "username": credentials.username,
        "password": credentials.password,
        "timeout": float(device.timeout),
        "auth_timeout": float(device.timeout),
        "banner_timeout": float(device.timeout),
        "conn_timeout": float(min(conn_timeout, device.timeout)),
        "fast_cli": False,  # reliable on slow links / large outputs
    }
    if credentials.secret:
        params["secret"] = credentials.secret
    return params


# --------------------------------------------------------------------------- #
# live collection (SSH via netmiko)
# --------------------------------------------------------------------------- #
#: Reports progress to the caller: (device, event) where event is one of
#: "connect", "success" or "failed". Keeps rich out of this module.
ProgressCallback = Callable[["Device", str], None]


class CollectionFailure:
    """A device that could not be collected, plus the reason and the stage."""

    __slots__ = ("device", "endpoint", "stage", "error_type", "message")

    def __init__(
        self,
        *,
        device: str,
        endpoint: str,
        stage: str,
        error_type: str,
        message: str,
    ) -> None:
        self.device = device
        self.endpoint = endpoint
        self.stage = stage
        self.error_type = error_type
        self.message = message

    def as_dict(self) -> dict[str, str]:
        return {
            "device": self.device,
            "endpoint": self.endpoint,
            "stage": self.stage,
            "error_type": self.error_type,
            "message": self.message,
        }

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"CollectionFailure(device={self.device!r}, {self.error_type}: {self.message})"


@dataclass(frozen=True, slots=True)
class LiveCollectionResult:
    """Outcome of a live batch: configs that worked and devices that did not."""

    sources: tuple[ConfigSource, ...]
    failures: tuple[CollectionFailure, ...]
    backups: tuple[Path, ...] = ()
    elapsed: float = 0.0

    @property
    def attempted(self) -> int:
        return len(self.sources) + len(self.failures)

    @property
    def succeeded(self) -> int:
        return len(self.sources)

    @property
    def ok(self) -> bool:
        return not self.failures

    def __iter__(self) -> Iterator[ConfigSource]:
        return iter(self.sources)


def command_for_platform(platform: str) -> str:
    """Return the config command for a Netmiko ``device_type``."""
    try:
        return PLATFORM_COMMANDS[platform][0]
    except KeyError as exc:
        raise UnsupportedPlatformError(
            f"unsupported platform {platform!r}; supported: "
            f"{', '.join(sorted(PLATFORM_COMMANDS))}"
        ) from exc


def normalise_config(text: str, command: str) -> str:
    """Clean a Netmiko capture into a plain running-config blob.

    Removes carriage returns, ANSI escapes and paging artefacts, and strips the
    echoed command plus the trailing prompt so the checker sees only config.
    """
    cleaned = text.replace("\r\n", "\n").replace("\r", "\n")
    cleaned = re.sub(r"\x1b\[[0-9;?]*[A-Za-z]", "", cleaned)  # ANSI escapes
    cleaned = re.sub(r"\x08+", "", cleaned)  # backspaces from slow terminals

    lines = [line.rstrip() for line in cleaned.split("\n")]
    while lines and not lines[0].strip():
        lines.pop(0)
    if lines and lines[0].strip().endswith(command) and len(lines[0].strip()) <= len(command) + 2:
        lines.pop(0)
    while lines and not lines[-1].strip():
        lines.pop()
    if lines and re.fullmatch(r"[\w.-]+[>#%$]\s*", lines[-1]):
        lines.pop()  # trailing device prompt

    body = "\n".join(lines)
    return body if body.endswith("\n") else body + "\n"


def _redact(message: str, credentials: Credentials | None) -> str:
    """Defensive scrub: never let a password/scalar reach the report."""
    if credentials is None:
        return message
    for value in (credentials.password, credentials.secret):
        if value and len(value) >= 3:
            message = message.replace(value, "***")
    return message


class LiveCollector:
    """Gathers running-configs over SSH with Netmiko.

    Designed for batch runs: one broken device (unreachable, bad password,
    timeout, unsupported platform) is recorded as a :class:`CollectionFailure`
    and the batch continues. Successful configs are written to
    ``backups/<device>_<YYYYMMDD_HHMMSS>.cfg`` before being returned, so an
    audit is always reproducible and drift is visible across runs.
    """

    def __init__(
        self,
        inventory: Inventory,
        *,
        backup_dir: str | Path = DEFAULT_BACKUP_DIR,
        command: str | None = None,
        progress: ProgressCallback | None = None,
        conn_timeout: int = 10,
        retries: int = 1,
        save: bool = True,
        sleep_between: float = 0.0,
        connect_factory: Callable[..., Any] | None = None,
        workers: int = 1,
    ) -> None:
        self.inventory = inventory
        self.backup_dir = Path(backup_dir)
        self.command_override = command
        self.progress = progress
        self.conn_timeout = conn_timeout
        self.retries = max(0, retries)
        self.save = save
        self.sleep_between = sleep_between
        # Injectable for tests: defaults to netmiko.ConnectHandler on first use.
        self._connect_factory = connect_factory
        #: Parallel SSH sessions. 1 keeps the original strictly sequential order.
        self.workers = max(1, int(workers))
        self._notify_lock = threading.Lock()
        self._factory_lock = threading.Lock()

    # -- public API -------------------------------------------------------- #
    def collect(self) -> LiveCollectionResult:
        started = time.monotonic()
        devices = self.inventory.devices

        if self.workers > 1 and len(devices) > 1:
            with ThreadPoolExecutor(max_workers=min(self.workers, len(devices))) as pool:
                outcomes = list(pool.map(self._attempt_device, devices))
        else:
            outcomes = []
            for index, device in enumerate(devices):
                if self.sleep_between and index:
                    time.sleep(self.sleep_between)
                outcomes.append(self._attempt_device(device))

        sources = tuple(source for source, _, _ in outcomes if source is not None)
        failures = tuple(failure for _, failure, _ in outcomes if failure is not None)
        backups = tuple(backup for _, _, backup in outcomes if backup is not None)
        return LiveCollectionResult(
            sources=sources,
            failures=failures,
            backups=backups,
            elapsed=time.monotonic() - started,
        )

    def _attempt_device(
        self, device: Device
    ) -> tuple[ConfigSource | None, CollectionFailure | None, Path | None]:
        """Collect one device; never raises, so one failure cannot stop the batch."""
        try:
            source = self._collect_device(device)
        except _DeviceFailed as exc:  # already classified
            self._notify(device, "failed")
            return None, exc.failure, None
        except CollectionError as exc:  # platform / command problems
            self._notify(device, "failed")
            return (
                None,
                CollectionFailure(
                    device=device.name,
                    endpoint=device.endpoint,
                    stage="platform",
                    error_type=type(exc).__name__,
                    message=str(exc),
                ),
                None,
            )
        except Exception as exc:  # noqa: BLE001 - one bad device never aborts the batch
            self._notify(device, "failed")
            return None, self._failure(device, "unknown", exc), None

        backup: Path | None = None
        if self.save:
            try:
                backup = save_backup(source, self.backup_dir)
            except OSError as exc:
                self._notify(device, "failed")
                return None, self._failure(device, "backup", exc), None
        self._notify(device, "success")
        return source, None, backup

    def __iter__(self) -> Iterator[ConfigSource]:
        return iter(self.collect().sources)

    # -- internals --------------------------------------------------------- #
    @property
    def connect_factory(self) -> Callable[..., Any]:
        if self._connect_factory is None:
            with self._factory_lock:
                if self._connect_factory is None:
                    from netmiko import ConnectHandler  # lazily: offline mode needs no SSH libs

                    self._connect_factory = ConnectHandler
        return self._connect_factory

    def _notify(self, device: Device, event: str) -> None:
        if self.progress is None:
            return
        # Serialised so Rich progress bars and plain-list callbacks are safe
        # when several worker threads finish at once.
        with self._notify_lock, contextlib.suppress(Exception):
            self.progress(device, event)

    def _collect_device(self, device: Device) -> ConfigSource:
        command = self.command_override or command_for_platform(device.platform)
        credentials = self._credentials(device)
        attempt = 0
        while True:
            attempt += 1
            try:
                text = self._fetch(device, credentials, command)
                break
            except _RetryableRead as exc:
                if attempt > self.retries:
                    raise _DeviceFailed(self._failure(device, "read", exc)) from exc
                time.sleep(min(2.0, 0.5 * attempt))
            except Exception as exc:  # noqa: BLE001 - classified below
                raise _DeviceFailed(self._failure(device, self._stage_for(exc), exc)) from exc

        cleaned = normalise_config(text, command)
        if not cleaned.strip():
            raise _DeviceFailed(
                CollectionFailure(
                    device=device.name,
                    endpoint=device.endpoint,
                    stage="read",
                    error_type="EmptyConfig",
                    message=f"'{command}' returned no configuration text",
                )
            )
        return ConfigSource(
            device=device.name,
            text=cleaned,
            origin=f"{device.endpoint} ({device.platform}, {command})",
            platform=device.platform,
            role=device.role,
        )

    def _credentials(self, device: Device) -> Credentials:
        try:
            return credentials_for(device)
        except CollectionError as exc:
            raise _DeviceFailed(
                CollectionFailure(
                    device=device.name,
                    endpoint=device.endpoint,
                    stage="auth",
                    error_type="MissingCredentials",
                    message=str(exc),
                )
            ) from exc

    def _fetch(self, device: Device, credentials: Credentials, command: str) -> str:
        from netmiko import (  # noqa: PLC0415 - lazy, see connect_factory
            NetmikoAuthenticationException,
            NetmikoTimeoutException,
            ReadTimeout,
        )

        self._notify(device, "connect")
        params = connection_params(device, credentials, conn_timeout=self.conn_timeout)

        connection = None
        try:
            connection = self.connect_factory(**params)
            if credentials.secret:
                self._ensure_enable(connection)
            return connection.send_command(
                command,
                read_timeout=float(device.timeout),
                strip_prompt=False,
                strip_command=False,
            )
        except ReadTimeout as exc:
            raise _RetryableRead(str(exc)) from exc
        except NetmikoAuthenticationException as exc:
            raise RuntimeError(f"authentication failed for {credentials.username}@{device.endpoint}") from exc
        except NetmikoTimeoutException as exc:
            raise TimeoutError(f"timed out talking to {device.endpoint}: {exc}") from exc
        finally:
            if connection is not None:
                with contextlib.suppress(Exception):  # teardown must not mask the real error
                    connection.disconnect()

    @staticmethod
    def _ensure_enable(connection: Any) -> None:
        """Enter enable mode only when the device is not already privileged."""
        try:
            if connection.check_enable_mode():
                return
            connection.enable()
        except Exception as exc:  # noqa: BLE001 - non-fatal: many devices don't need enable
            raise CollectionError(f"enable mode failed: {exc}") from exc

    @staticmethod
    def _stage_for(exc: BaseException) -> str:
        name = type(exc).__name__.lower()
        message = str(exc).lower()
        if "authentication" in name or "auth" in message:
            return "auth"
        if "timeout" in name or "timed out" in message or isinstance(exc, TimeoutError):
            return "connect"
        if "refused" in message:
            return "connect"
        if "platform" in message or "device_type" in message:
            return "platform"
        if "enable" in message:
            return "privilege"
        return "read"

    @staticmethod
    def _summarize(exc: BaseException) -> str:
        """One-line reason: Netmiko's connect errors carry a long multi-line essay."""
        text = str(exc) or type(exc).__name__
        if "timed out" in text.lower() or "connection to device failed" in text.lower():
            return "TCP connection failed or timed out (check host, port, firewall or ACL)"
        first = next((line.strip() for line in text.splitlines() if line.strip()), "")
        first = re.sub(r"^\d+\.\s*", "", first) or type(exc).__name__
        return first if len(first) <= 160 else first[:157] + "..."

    def _failure(self, device: Device, stage: str, exc: BaseException) -> CollectionFailure:
        # Rebuild credentials only to redact them; never store them on the failure.
        try:
            creds: Credentials | None = credentials_for(device)
        except CollectionError:
            creds = None
        message = _redact(str(exc) or type(exc).__name__, creds)
        return CollectionFailure(
            device=device.name,
            endpoint=device.endpoint,
            stage=stage,
            error_type=type(exc).__name__,
            message=self._summarize(message),
        )
