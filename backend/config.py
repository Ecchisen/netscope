from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Literal, Mapping

from dotenv import load_dotenv

DetectionMode = Literal["auto", "explicit"]

REQUIRED_ENV_KEYS: tuple[str, ...] = (
    "NETSCOPE_DB",
    "NETSCOPE_HOST",
    "NETSCOPE_PORT",
    "NETSCOPE_ALLOWED_CIDR",
    "NETSCOPE_INTERFACE",
    "NETSCOPE_SCAN_TIMEOUT",
    "NETSCOPE_LIVE_MONITOR",
    "NETSCOPE_MONITOR_INTERVAL",
    "NETSCOPE_INACTIVITY_TIMEOUT",
    "NETSCOPE_MAX_MISSED_CHECKS",
    "NETSCOPE_CORS_ORIGINS",
)

IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,32}$")
HOSTNAME_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)*"
    r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$"
)
INT_RE = re.compile(r"^\d+$")
ORIGIN_RE = re.compile(r"^https?://[a-zA-Z0-9.\[\]:-]+$")


class ConfigValidationError(RuntimeError):
    """Raised immediately at startup when required .env settings fail validation."""

    def __init__(self, issues: list[tuple[str, str, str]]) -> None:
        self.issues = issues
        lines = [
            f"  - {key}: {reason} (received: {received})"
            for key, reason, received in issues
        ]
        super().__init__(
            "NetScope startup aborted due to missing or invalid environment configuration:\n"
            + "\n".join(lines)
            + "\n\nVerify your .env matches .env.example. "
            "Use explicit 'auto' for NETSCOPE_ALLOWED_CIDR / NETSCOPE_INTERFACE to auto-detect; "
            "blank values and silent fallbacks are disabled."
        )


@dataclass(frozen=True)
class NetScopeConfig:
    db_path: str
    host: str
    port: int
    allowed_cidr: str
    allowed_cidr_mode: DetectionMode
    interface: str
    interface_mode: DetectionMode
    scan_timeout: int
    live_monitor: bool
    monitor_interval: int
    inactivity_timeout: int
    max_missed_checks: int
    cors_origins: tuple[str, ...]
    validated_at: str

    def to_summary(
        self,
        *,
        resolved_interface: str | None = None,
        resolved_cidr: str | None = None,
    ) -> dict:
        return {
            "db_path": self.db_path,
            "host": self.host,
            "port": self.port,
            "allowed_cidr": self.allowed_cidr,
            "allowed_cidr_mode": self.allowed_cidr_mode,
            "resolved_allowed_cidr": resolved_cidr or self.allowed_cidr,
            "interface_name": self.interface,
            "interface_mode": self.interface_mode,
            "resolved_interface": resolved_interface or self.interface,
            "scan_timeout_seconds": self.scan_timeout,
            "live_monitor_enabled": self.live_monitor,
            "monitor_interval_seconds": self.monitor_interval,
            "inactivity_timeout_seconds": self.inactivity_timeout,
            "max_missed_checks": self.max_missed_checks,
            "cors_origins": list(self.cors_origins),
            "validated_at": self.validated_at,
            "validation_mode": "strict_no_fallbacks",
            "required_keys": list(REQUIRED_ENV_KEYS),
        }


def _is_valid_ipv4(value: str) -> bool:
    try:
        ipaddress.IPv4Address(value)
        return True
    except ipaddress.AddressValueError:
        return False


def _read_required(
    env: Mapping[str, str], key: str, issues: list[tuple[str, str, str]]
) -> str | None:
    if key not in env:
        issues.append((key, "Missing required environment variable", "<undefined>"))
        return None
    raw = env[key]
    trimmed = raw.strip()
    if not trimmed:
        issues.append((key, "Value must not be empty or whitespace", repr(raw)))
        return None
    return trimmed


def _parse_int(
    env: Mapping[str, str],
    key: str,
    minimum: int,
    maximum: int,
    issues: list[tuple[str, str, str]],
) -> int | None:
    raw = _read_required(env, key, issues)
    if raw is None:
        return None
    if not INT_RE.match(raw):
        issues.append((key, f"Expected integer between {minimum} and {maximum}", repr(raw)))
        return None
    val = int(raw)
    if val < minimum or val > maximum:
        issues.append((key, f"Integer must be between {minimum} and {maximum}", repr(raw)))
        return None
    return val


def _parse_bool(
    env: Mapping[str, str], key: str, issues: list[tuple[str, str, str]]
) -> bool | None:
    raw = _read_required(env, key, issues)
    if raw is None:
        return None
    low = raw.lower()
    if low == "true":
        return True
    if low == "false":
        return False
    issues.append((key, 'Expected strict boolean literal "true" or "false"', repr(raw)))
    return None


def parse_strict_config(env: Mapping[str, str]) -> NetScopeConfig:
    issues: list[tuple[str, str, str]] = []

    db_path = _read_required(env, "NETSCOPE_DB", issues)
    if db_path is not None and "\x00" in db_path:
        issues.append(("NETSCOPE_DB", "Path must not contain null bytes", repr(db_path)))

    host = _read_required(env, "NETSCOPE_HOST", issues)
    if host is not None and not _is_valid_ipv4(host) and not HOSTNAME_RE.match(host):
        issues.append(("NETSCOPE_HOST", "Must be a valid IPv4 address or hostname", repr(host)))

    port = _parse_int(env, "NETSCOPE_PORT", 1, 65535, issues)

    raw_cidr = _read_required(env, "NETSCOPE_ALLOWED_CIDR", issues)
    allowed_cidr: str | None = None
    allowed_cidr_mode: DetectionMode | None = None
    if raw_cidr is not None:
        if raw_cidr.lower() == "auto":
            allowed_cidr = "auto"
            allowed_cidr_mode = "auto"
        else:
            try:
                net = ipaddress.ip_network(raw_cidr, strict=False)
                if net.version != 4:
                    issues.append(("NETSCOPE_ALLOWED_CIDR", "Only IPv4 CIDR blocks are supported", repr(raw_cidr)))
                elif net.num_addresses > 1024:
                    issues.append(
                        (
                            "NETSCOPE_ALLOWED_CIDR",
                            f"Subnet exceeds maximum allowed size of 1024 addresses (got {net.num_addresses})",
                            repr(raw_cidr),
                        )
                    )
                else:
                    allowed_cidr = str(net)
                    allowed_cidr_mode = "explicit"
            except ValueError as exc:
                issues.append(
                    ("NETSCOPE_ALLOWED_CIDR", f'Must be "auto" or a valid IPv4 CIDR: {exc}', repr(raw_cidr))
                )

    raw_iface = _read_required(env, "NETSCOPE_INTERFACE", issues)
    interface: str | None = None
    interface_mode: DetectionMode | None = None
    if raw_iface is not None:
        if raw_iface.lower() == "auto":
            interface = "auto"
            interface_mode = "auto"
        else:
            is_ip_or_cidr = False
            try:
                ipaddress.ip_interface(raw_iface)
                is_ip_or_cidr = True
            except ValueError:
                pass
            if is_ip_or_cidr or "/" in raw_iface:
                issues.append(
                    (
                        "NETSCOPE_INTERFACE",
                        'Expected "auto" or a Linux interface name (e.g. enp7s0, wlp8s0), not an IP or CIDR',
                        repr(raw_iface),
                    )
                )
            elif not IFACE_NAME_RE.match(raw_iface):
                issues.append(
                    (
                        "NETSCOPE_INTERFACE",
                        "Invalid interface characters (allowed: A-Z, a-z, 0-9, ., _, :, -; max 32 chars)",
                        repr(raw_iface),
                    )
                )
            elif raw_iface == "lo":
                issues.append(("NETSCOPE_INTERFACE", "Loopback interface 'lo' cannot be scanned", repr(raw_iface)))
            else:
                interface = raw_iface
                interface_mode = "explicit"

    scan_timeout = _parse_int(env, "NETSCOPE_SCAN_TIMEOUT", 5, 600, issues)
    live_monitor = _parse_bool(env, "NETSCOPE_LIVE_MONITOR", issues)
    monitor_interval = _parse_int(env, "NETSCOPE_MONITOR_INTERVAL", 5, 300, issues)
    inactivity_timeout = _parse_int(env, "NETSCOPE_INACTIVITY_TIMEOUT", 10, 3600, issues)
    max_missed_checks = _parse_int(env, "NETSCOPE_MAX_MISSED_CHECKS", 1, 20, issues)

    if (
        monitor_interval is not None
        and inactivity_timeout is not None
        and inactivity_timeout < monitor_interval
    ):
        issues.append(
            (
                "NETSCOPE_INACTIVITY_TIMEOUT",
                f"Must be >= NETSCOPE_MONITOR_INTERVAL ({monitor_interval}s)",
                str(inactivity_timeout),
            )
        )

    raw_origins = _read_required(env, "NETSCOPE_CORS_ORIGINS", issues)
    cors_origins: list[str] = []
    if raw_origins is not None:
        parts = [p.strip().rstrip("/") for p in raw_origins.split(",") if p.strip()]
        if not parts:
            issues.append(("NETSCOPE_CORS_ORIGINS", "Provide at least one explicit http(s) origin", repr(raw_origins)))
        for origin in parts:
            if origin == "*":
                issues.append(("NETSCOPE_CORS_ORIGINS", "Wildcard '*' is forbidden", repr(raw_origins)))
            elif not ORIGIN_RE.match(origin):
                issues.append(("NETSCOPE_CORS_ORIGINS", f"Invalid origin '{origin}'", repr(raw_origins)))
            else:
                cors_origins.append(origin)

    if (
        issues
        or db_path is None
        or host is None
        or port is None
        or allowed_cidr is None
        or allowed_cidr_mode is None
        or interface is None
        or interface_mode is None
        or scan_timeout is None
        or live_monitor is None
        or monitor_interval is None
        or inactivity_timeout is None
        or max_missed_checks is None
        or not cors_origins
    ):
        raise ConfigValidationError(issues)

    return NetScopeConfig(
        db_path=db_path,
        host=host,
        port=port,
        allowed_cidr=allowed_cidr,
        allowed_cidr_mode=allowed_cidr_mode,
        interface=interface,
        interface_mode=interface_mode,
        scan_timeout=scan_timeout,
        live_monitor=live_monitor,
        monitor_interval=monitor_interval,
        inactivity_timeout=inactivity_timeout,
        max_missed_checks=max_missed_checks,
        cors_origins=tuple(cors_origins),
        validated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
    )


def load_strict_config() -> NetScopeConfig:
    load_dotenv(override=False)
    return parse_strict_config(os.environ)