import asyncio
import ipaddress
import json
import os
import re
import shutil
import socket
import sqlite3
import subprocess
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Literal, Optional

from fastapi import BackgroundTasks, FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field

from config import load_strict_config

CFG = load_strict_config()

DB_PATH = CFG.db_path
HOST = CFG.host
PORT = CFG.port
CONFIG_CIDR = CFG.allowed_cidr
CONFIG_INTERFACE = CFG.interface
SCAN_TIMEOUT = CFG.scan_timeout
MONITOR_ENABLED_DEFAULT = CFG.live_monitor
MONITOR_INTERVAL = CFG.monitor_interval
INACTIVITY_TIMEOUT = CFG.inactivity_timeout
MAX_MISSED_CHECKS = CFG.max_missed_checks
CORS_ORIGINS = list(CFG.cors_origins)

VIRTUAL_IFACE_PREFIXES = (
    "lo",
    "docker",
    "br-",
    "veth",
    "virbr",
    "cni",
    "flannel",
    "podman",
    "cali",
    "tunl",
    "wg",
    "tailscale",
)
IFACE_NAME_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,32}$")
MAC_RE = re.compile(r"^(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}$")

STAGES_ORDER = [
    ("interface_detection", "Interface detection"),
    ("arp_discovery", "ARP discovery"),
    ("nmap_discovery", "Nmap discovery"),
    ("port_detection", "Port & service detection"),
    ("upnp_discovery", "UPnP discovery"),
    ("mdns_discovery", "mDNS discovery"),
    ("database_update", "Database update"),
]

app = FastAPI(title="NetScope API", version="2.1.1")
app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def parse_iso(ts: Optional[str]) -> Optional[datetime]:
    if not ts:
        return None
    try:
        dt = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        return None


def normalize_mac(mac: Optional[str]) -> Optional[str]:
    if not mac:
        return None
    cleaned = str(mac).strip().lower()
    return cleaned if MAC_RE.match(cleaned) else None


def is_valid_unicast_mac(mac: Optional[str]) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return False
    return norm not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")


def ip_in_subnet(ip_str: Optional[str], subnet: Optional[ipaddress.IPv4Network]) -> bool:
    if not ip_str or subnet is None:
        return False
    try:
        return ipaddress.ip_address(ip_str) in subnet
    except ValueError:
        return False


def empty_stages() -> dict:
    return {
        key: {"label": label, "status": "pending", "message": ""}
        for key, label in STAGES_ORDER
    }


scan_state = {
    "running": False,
    "cancel_requested": False,
    "scan_id": None,
    "started_at": None,
    "finished_at": None,
    "duration_seconds": None,
    "current_stage": None,
    "progress": 0,
    "stages": empty_stages(),
    "last_status": None,
    "error": None,
}
monitor_state = {
    "enabled": MONITOR_ENABLED_DEFAULT,
    "running": False,
    "interval_seconds": MONITOR_INTERVAL,
    "inactivity_timeout_seconds": INACTIVITY_TIMEOUT,
    "max_missed_checks": MAX_MISSED_CHECKS,
    "last_check_at": None,
    "last_duration_seconds": None,
    "last_online_count": None,
    "last_pruned_count": 0,
    "error": None,
}

scan_lock = asyncio.Lock()
probe_lock = asyncio.Lock()
cancel_event = threading.Event()
monitor_cancel_event = threading.Event()
monitor_shutdown_event = asyncio.Event()
monitor_task: Optional[asyncio.Task] = None
oui_cache: dict[str, str] = {}


class DeviceUpdate(BaseModel):
    custom_name: Optional[str] = Field(default=None, max_length=100)
    trust_status: Optional[Literal["trusted", "unknown", "ignored"]] = None
    device_type: Optional[
        Literal["router", "computer", "phone", "iot", "printer", "unknown"]
    ] = None
    notes: Optional[str] = Field(default=None, max_length=2000)


class TrustedDeviceCreate(BaseModel):
    mac: str = Field(..., min_length=17, max_length=17)
    custom_name: str = Field(..., min_length=1, max_length=100)
    device_type: Literal["router", "computer", "phone", "iot", "printer", "unknown"] = "unknown"
    notes: str = Field(default="", max_length=2000)
    hostname: Optional[str] = Field(default=None, max_length=255)
    vendor: Optional[str] = Field(default=None, max_length=255)
    last_known_ip: Optional[str] = Field(default=None, max_length=45)


class AlertUpdate(BaseModel):
    action: Literal["acknowledge", "trust", "ignore", "dismiss"]
    custom_name: Optional[str] = Field(default=None, max_length=100)
    device_type: Optional[
        Literal["router", "computer", "phone", "iot", "printer", "unknown"]
    ] = None
    notes: Optional[str] = Field(default=None, max_length=2000)


class MonitorToggle(BaseModel):
    enabled: bool


def db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _table_info(conn: sqlite3.Connection, table: str) -> list[sqlite3.Row]:
    return conn.execute(f"PRAGMA table_info({table})").fetchall()


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row["name"] for row in _table_info(conn, table)}


def _ensure_devices_last_scan_id_nullable(conn: sqlite3.Connection) -> bool:
    """Safely rebuilds legacy devices tables where last_scan_id is NOT NULL.

    Preserves every existing column and row dynamically so upgrades from any
    earlier schema (v1/v2/v3) succeed without losing devices, names, or notes.
    """
    info = _table_info(conn, "devices")
    if not info:
        return False
    col_map = {r["name"]: r for r in info}
    last_scan_col = col_map.get("last_scan_id")
    if last_scan_col is None or last_scan_col["notnull"] == 0:
        return False

    col_defs: list[str] = []
    col_names: list[str] = []
    for r in info:
        name = r["name"]
        col_names.append(name)
        ctype = r["type"] or "TEXT"
        if name == "last_scan_id":
            col_defs.append(f'"{name}" TEXT')
            continue
        parts = [f'"{name}" {ctype}']
        if r["pk"]:
            parts.append("PRIMARY KEY")
        if r["notnull"]:
            parts.append("NOT NULL")
        if r["dflt_value"] is not None:
            parts.append(f"DEFAULT {r['dflt_value']}")
        col_defs.append(" ".join(parts))

    quoted_cols = ", ".join(f'"{c}"' for c in col_names)
    conn.execute("DROP TABLE IF EXISTS devices_v4_migration")
    conn.execute(f"CREATE TABLE devices_v4_migration ({', '.join(col_defs)})")
    conn.execute(
        f"INSERT INTO devices_v4_migration ({quoted_cols}) SELECT {quoted_cols} FROM devices"
    )
    conn.execute("DROP TABLE devices")
    conn.execute("ALTER TABLE devices_v4_migration RENAME TO devices")

    conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip)")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status)")
    if "subnet" in col_map:
        conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_subnet ON devices(subnet)")
    return True


def init_db() -> None:
    conn = db()
    try:
        conn.execute("PRAGMA foreign_keys=OFF")
        conn.execute("BEGIN")
        conn.execute(
            """CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                applied_at TEXT NOT NULL,
                description TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS devices (
                id TEXT PRIMARY KEY,
                ip TEXT NOT NULL,
                mac TEXT,
                vendor TEXT,
                hostname TEXT,
                subnet TEXT,
                sources TEXT NOT NULL DEFAULT '[]',
                ports TEXT NOT NULL DEFAULT '[]',
                services TEXT NOT NULL DEFAULT '[]',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_scan_id TEXT,
                device_type TEXT NOT NULL DEFAULT 'unknown',
                os_guess TEXT,
                status TEXT NOT NULL DEFAULT 'offline',
                last_online_at TEXT,
                first_scan_id TEXT,
                missed_scans INTEGER NOT NULL DEFAULT 0,
                custom_name TEXT,
                trust_status TEXT NOT NULL DEFAULT 'unknown',
                notes TEXT NOT NULL DEFAULT '',
                is_gateway INTEGER NOT NULL DEFAULT 0,
                is_local INTEGER NOT NULL DEFAULT 0,
                is_new INTEGER NOT NULL DEFAULT 0,
                upnp_info TEXT,
                mdns_info TEXT,
                previous_ips TEXT NOT NULL DEFAULT '[]',
                previous_macs TEXT NOT NULL DEFAULT '[]',
                auto_reconnected INTEGER NOT NULL DEFAULT 0
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                duration_seconds REAL,
                subnet TEXT,
                interface TEXT,
                status TEXT NOT NULL,
                stage TEXT,
                stage_results TEXT NOT NULL DEFAULT '{}',
                device_count INTEGER DEFAULT 0,
                new_device_count INTEGER NOT NULL DEFAULT 0,
                online_count INTEGER NOT NULL DEFAULT 0,
                local_host_json TEXT,
                error TEXT
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS device_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                device_id TEXT NOT NULL,
                scan_id TEXT,
                event_type TEXT NOT NULL,
                details TEXT,
                created_at TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS trusted_devices (
                mac TEXT PRIMARY KEY,
                custom_name TEXT NOT NULL,
                hostname TEXT,
                vendor TEXT,
                device_type TEXT NOT NULL DEFAULT 'unknown',
                notes TEXT NOT NULL DEFAULT '',
                last_known_ip TEXT,
                saved_at TEXT NOT NULL,
                last_connected_at TEXT,
                auto_reconnect_count INTEGER NOT NULL DEFAULT 0
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS device_alerts (
                id TEXT PRIMARY KEY,
                device_id TEXT NOT NULL,
                ip TEXT NOT NULL,
                mac TEXT,
                subnet TEXT,
                vendor TEXT,
                hostname TEXT,
                device_type TEXT NOT NULL DEFAULT 'unknown',
                severity TEXT NOT NULL DEFAULT 'high',
                message TEXT NOT NULL,
                created_at TEXT NOT NULL,
                acknowledged INTEGER NOT NULL DEFAULT 0,
                acknowledged_at TEXT,
                resolution TEXT NOT NULL DEFAULT 'open'
            )"""
        )

        dev_cols = _table_columns(conn, "devices")
        device_migrations = [
            ("subnet", "TEXT"),
            ("device_type", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("os_guess", "TEXT"),
            ("status", "TEXT NOT NULL DEFAULT 'offline'"),
            ("last_online_at", "TEXT"),
            ("first_scan_id", "TEXT"),
            ("missed_scans", "INTEGER NOT NULL DEFAULT 0"),
            ("custom_name", "TEXT"),
            ("trust_status", "TEXT NOT NULL DEFAULT 'unknown'"),
            ("notes", "TEXT NOT NULL DEFAULT ''"),
            ("is_gateway", "INTEGER NOT NULL DEFAULT 0"),
            ("is_local", "INTEGER NOT NULL DEFAULT 0"),
            ("is_new", "INTEGER NOT NULL DEFAULT 0"),
            ("upnp_info", "TEXT"),
            ("mdns_info", "TEXT"),
            ("previous_ips", "TEXT NOT NULL DEFAULT '[]'"),
            ("previous_macs", "TEXT NOT NULL DEFAULT '[]'"),
            ("auto_reconnected", "INTEGER NOT NULL DEFAULT 0"),
        ]
        for col, col_def in device_migrations:
            if col not in dev_cols:
                conn.execute(f"ALTER TABLE devices ADD COLUMN {col} {col_def}")

        scan_cols = _table_columns(conn, "scans")
        scan_migrations = [
            ("duration_seconds", "REAL"),
            ("stage", "TEXT"),
            ("stage_results", "TEXT NOT NULL DEFAULT '{}'"),
            ("new_device_count", "INTEGER NOT NULL DEFAULT 0"),
            ("online_count", "INTEGER NOT NULL DEFAULT 0"),
            ("local_host_json", "TEXT"),
        ]
        for col, col_def in scan_migrations:
            if col not in scan_cols:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {col} {col_def}")

        alert_cols = _table_columns(conn, "device_alerts")
        if "subnet" not in alert_cols:
            conn.execute("ALTER TABLE device_alerts ADD COLUMN subnet TEXT")

        rebuilt = _ensure_devices_last_scan_id_nullable(conn)
        if rebuilt:
            print("[netscope] Migrated legacy devices table: last_scan_id is now nullable", flush=True)

        conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_subnet ON devices(subnet)")
        conn.execute("CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC)")
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_device_events_device_id ON device_events(device_id, created_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_created_at ON device_alerts(created_at DESC)"
        )
        conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_alerts_ack ON device_alerts(acknowledged, created_at DESC)"
        )

        applied = {
            r["version"]
            for r in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        migrations_meta = [
            (1, "Add device intelligence, trust, history, events, and stage tracking"),
            (2, "Add trusted_devices registry, device_alerts, and auto_reconnected"),
            (3, "Add subnet scoping columns to devices and device_alerts"),
            (4, "Allow NULL last_scan_id in devices for live-monitor updates"),
        ]
        for ver, desc in migrations_meta:
            if ver not in applied:
                conn.execute(
                    "INSERT INTO schema_migrations(version, applied_at, description) VALUES(?,?,?)",
                    (ver, now(), desc),
                )

        conn.execute(
            "UPDATE devices SET last_online_at = COALESCE(last_online_at, last_seen) WHERE last_online_at IS NULL"
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        try:
            conn.execute("PRAGMA foreign_keys=ON")
        except Exception:
            pass
        conn.close()


def is_virtual_interface(name: str) -> bool:
    return any(name.startswith(p) for p in VIRTUAL_IFACE_PREFIXES)


def load_oui_database() -> dict[str, str]:
    global oui_cache
    if oui_cache:
        return oui_cache
    mapping: dict[str, str] = {}
    candidates = [
        ("/usr/share/nmap/nmap-mac-prefixes", "nmap"),
        ("/usr/share/arp-scan/ieee-oui.txt", "tab"),
        ("/usr/local/share/arp-scan/ieee-oui.txt", "tab"),
        ("/etc/arp-scan/mac-vendor.txt", "tab"),
        ("/usr/share/ieee-data/oui.txt", "ieee"),
        ("/var/lib/ieee-data/oui.txt", "ieee"),
    ]
    for path, fmt in candidates:
        if not os.path.isfile(path):
            continue
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    s = line.strip()
                    if not s or s.startswith("#"):
                        continue
                    if fmt in ("nmap", "tab"):
                        m = re.match(r"^([0-9A-Fa-f]{6})\s+(.+)$", s)
                        if m:
                            mapping.setdefault(m.group(1).upper(), m.group(2).strip())
                    elif fmt == "ieee":
                        m = re.match(r"^([0-9A-Fa-f]{6})\s+\(base 16\)\s+(.+)$", s)
                        if m:
                            mapping.setdefault(m.group(1).upper(), m.group(2).strip())
        except OSError:
            continue
    oui_cache = mapping
    return oui_cache


def lookup_mac_vendor(mac: Optional[str]) -> Optional[str]:
    norm = normalize_mac(mac)
    if not norm:
        return None
    db_map = load_oui_database()
    prefix = norm.replace(":", "").upper()[:6]
    return db_map.get(prefix)


def run_cmd(args: list[str], timeout: int = 25, cancel_evt: Optional[threading.Event] = None):
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError as e:
        return "", str(e), 127
    except Exception as e:
        return "", str(e), 1

    deadline = time.time() + timeout
    while proc.poll() is None:
        if cancel_evt is not None and cancel_evt.is_set():
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
            return "", "Cancelled", 130
        if time.time() > deadline:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
            return "", f"Command timed out after {timeout}s", 124
        time.sleep(0.1)

    out, err = proc.communicate()
    return out or "", err or "", proc.returncode


def validate_interface_name(name: str) -> str:
    clean = (name or "").strip()
    if not IFACE_NAME_RE.match(clean) or clean == "lo":
        raise RuntimeError(f"Invalid network interface name: {name!r}")
    return clean


def list_host_interfaces() -> list[dict]:
    out, _, rc = run_cmd(["ip", "-j", "addr", "show"], timeout=8)
    if rc != 0 or not out.strip():
        return []
    try:
        data = json.loads(out)
    except Exception:
        return []
    result = []
    for item in data:
        ifname = item.get("ifname", "")
        if not ifname or ifname == "lo":
            continue
        state = str(item.get("operstate", "UNKNOWN")).upper()
        mac = normalize_mac(item.get("address"))
        ipv4s = []
        for addr_info in item.get("addr_info", []):
            if addr_info.get("family") == "inet" and addr_info.get("local") and addr_info.get("prefixlen"):
                try:
                    iface_ip = ipaddress.IPv4Interface(
                        f"{addr_info['local']}/{addr_info['prefixlen']}"
                    )
                    ipv4s.append(iface_ip)
                except ValueError:
                    continue
        result.append(
            {
                "name": ifname,
                "state": state,
                "mac": mac,
                "ipv4s": ipv4s,
                "virtual": is_virtual_interface(ifname),
            }
        )
    return result


def default_interface() -> Optional[str]:
    out, _, rc = run_cmd(["ip", "route", "show", "default"], timeout=8)
    if rc == 0:
        for line in out.splitlines():
            m = re.search(r"\bdev\s+([^\s]+)", line)
            if m:
                cand = m.group(1).strip()
                if IFACE_NAME_RE.match(cand) and cand != "lo":
                    return cand
    for info in list_host_interfaces():
        if not info["virtual"] and info["ipv4s"] and info["state"] == "UP":
            return info["name"]
    for info in list_host_interfaces():
        if not info["virtual"] and info["ipv4s"]:
            return info["name"]
    return None


def interface_networks(iface: str) -> list[ipaddress.IPv4Interface]:
    safe = validate_interface_name(iface)
    out, _, rc = run_cmd(["ip", "-4", "-j", "addr", "show", "dev", safe], timeout=8)
    if rc != 0 or not out.strip():
        return []
    try:
        data = json.loads(out)
    except Exception:
        return []
    nets: list[ipaddress.IPv4Interface] = []
    for item in data:
        for addr_info in item.get("addr_info", []):
            if addr_info.get("family") == "inet" and addr_info.get("local") and addr_info.get("prefixlen"):
                try:
                    nets.append(
                        ipaddress.IPv4Interface(
                            f"{addr_info['local']}/{addr_info['prefixlen']}"
                        )
                    )
                except ValueError:
                    continue
    return nets


def scan_network() -> tuple[str, ipaddress.IPv4Network]:
    if CFG.interface_mode == "auto":
        iface = default_interface()
        if not iface:
            raise RuntimeError("Could not auto-detect a default non-loopback network interface")
    else:
        iface = validate_interface_name(CONFIG_INTERFACE)

    if CFG.allowed_cidr_mode == "auto":
        nets = interface_networks(iface)
        if not nets:
            raise RuntimeError(f"No IPv4 subnet found on interface '{iface}'")
        selected = next((n.network for n in nets if n.ip.is_private), nets[0].network)
        if selected.num_addresses > 1024:
            raise RuntimeError(
                f"Auto-detected subnet {selected} on '{iface}' exceeds max size (1024 hosts). "
                "Set NETSCOPE_ALLOWED_CIDR explicitly."
            )
        return iface, selected

    subnet = ipaddress.IPv4Network(CONFIG_CIDR, strict=False)
    return iface, subnet


def gateway_for(iface: str, subnet: Optional[ipaddress.IPv4Network] = None) -> Optional[str]:
    out, _, rc = run_cmd(["ip", "route", "show", "default"], timeout=8)
    if rc == 0:
        for line in out.splitlines():
            m = re.search(r"default\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})\s+dev\s+([^\s]+)", line)
            if m:
                gw_ip, dev = m.group(1), m.group(2)
                if dev == iface and (subnet is None or ip_in_subnet(gw_ip, subnet)):
                    return gw_ip
        for line in out.splitlines():
            m = re.search(r"default\s+via\s+(\d{1,3}(?:\.\d{1,3}){3})", line)
            if m:
                gw_ip = m.group(1)
                if subnet is None or ip_in_subnet(gw_ip, subnet):
                    return gw_ip
    return None


def detect_local_host(selected_iface: str, subnet: ipaddress.IPv4Network) -> dict:
    hostname = socket.gethostname()
    interfaces = list_host_interfaces()
    subnet_interfaces = []
    local_ips = set()
    local_macs = set()
    primary = None

    for info in interfaces:
        for iface_ip in info["ipv4s"]:
            if iface_ip.ip in subnet:
                ip_str = str(iface_ip.ip)
                mac = info["mac"]
                local_ips.add(ip_str)
                if mac:
                    local_macs.add(mac)
                entry = {
                    "interface": info["name"],
                    "ip": ip_str,
                    "cidr": str(iface_ip),
                    "mac": mac,
                    "vendor": lookup_mac_vendor(mac),
                    "state": info["state"],
                    "selected": info["name"] == selected_iface,
                }
                subnet_interfaces.append(entry)
                if info["name"] == selected_iface and primary is None:
                    primary = entry

    if primary is None and subnet_interfaces:
        primary = subnet_interfaces[0]

    return {
        "hostname": hostname,
        "label": hostname,
        "primary_ip": primary["ip"] if primary else None,
        "primary_iface": primary["interface"] if primary else selected_iface,
        "subnet_interfaces": subnet_interfaces,
        "all_ips": sorted(local_ips),
        "all_macs": sorted(local_macs),
    }


def arp_discovery(
    iface: str,
    subnet: ipaddress.IPv4Network,
    cancel_evt: Optional[threading.Event] = None,
):
    found = []
    if not shutil.which("arp-scan"):
        return found, "arp-scan is not installed"
    evt = cancel_evt if cancel_evt is not None else cancel_event
    out, err, rc = run_cmd(
        ["arp-scan", "--interface", iface, "--retry=2", "--plain", "--ignoredups", str(subnet)],
        timeout=min(SCAN_TIMEOUT, 45),
        cancel_evt=evt,
    )
    if rc != 0:
        print(f"[netscope] arp-scan rc={rc} iface={iface} subnet={subnet} stderr={err.strip()}", flush=True)
    for line in out.splitlines():
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s*(.*)$", line.strip())
        if m:
            ip = m.group(1)
            if not ip_in_subnet(ip, subnet):
                continue
            mac = m.group(2).lower()
            raw_vendor = m.group(3).strip()
            if raw_vendor.startswith("(Unknown"):
                raw_vendor = ""
            vendor = raw_vendor or lookup_mac_vendor(mac)
            found.append(
                {
                    "ip": ip,
                    "mac": mac,
                    "vendor": vendor,
                    "source": "ARP",
                }
            )
    err_msg = (
        err.strip()
        if rc and err.strip()
        else (f"arp-scan exited with code {rc}" if rc else None)
    )
    return found, err_msg


def nmap_discovery(
    subnet: ipaddress.IPv4Network,
    fast: bool = False,
    cancel_evt: Optional[threading.Event] = None,
):
    found = []
    if not shutil.which("nmap"):
        return found, "nmap is not installed"
    evt = cancel_evt if cancel_evt is not None else cancel_event
    args = (
        ["nmap", "-sn", "-n", "--max-retries", "1", str(subnet)]
        if fast
        else ["nmap", "-sn", "--reason", str(subnet)]
    )
    out, err, rc = run_cmd(
        args,
        timeout=min(SCAN_TIMEOUT, 25 if fast else 60),
        cancel_evt=evt,
    )
    if rc != 0:
        print(f"[netscope] nmap rc={rc} subnet={subnet} stderr={err.strip()}", flush=True)
    current = None
    for line in out.splitlines():
        m = re.search(
            r"Nmap scan report for (?:([^\s()]+) \()?(\d{1,3}(?:\.\d{1,3}){3})\)?",
            line,
        )
        if m:
            hostname = m.group(1).strip() if m.group(1) else None
            ip = m.group(2)
            if not ip_in_subnet(ip, subnet):
                current = None
                continue
            if hostname and hostname == ip:
                hostname = None
            current = {
                "ip": ip,
                "hostname": hostname,
                "source": "Nmap",
            }
            found.append(current)
        mac_m = re.search(r"MAC Address: ([0-9A-F:]{17})(?: \((.*?)\))?", line, re.I)
        if current and mac_m:
            mac = mac_m.group(1).lower()
            raw_vendor = (mac_m.group(2) or "").strip()
            if raw_vendor.lower() == "unknown":
                raw_vendor = ""
            current["mac"] = mac
            current["vendor"] = raw_vendor or lookup_mac_vendor(mac)
    err_msg = (
        err.strip()
        if rc and err.strip()
        else (f"nmap exited with code {rc}" if rc else None)
    )
    return found, err_msg


def nmap_ports(ip: str):
    if cancel_event.is_set():
        return [], [], None, "Cancelled"
    out, err, rc = run_cmd(
        ["nmap", "-sT", "-sV", "--version-light", "-T3", "--top-ports", "50", "-n", ip],
        timeout=min(SCAN_TIMEOUT, 45),
        cancel_evt=cancel_event,
    )
    ports, services = [], []
    os_guess = None
    for line in out.splitlines():
        s = line.strip()
        m = re.match(r"(\d+)/tcp\s+open\s+(\S+)(?:\s+(.*))?", s)
        if m:
            port_num = int(m.group(1))
            ports.append(port_num)
            services.append(
                {
                    "port": port_num,
                    "protocol": "tcp",
                    "name": m.group(2),
                    "version": (m.group(3) or "").strip(),
                }
            )
        os_m = re.search(r"Service Info:.*\bOS:\s*([^;]+)", s)
        if os_m and not os_guess:
            os_guess = os_m.group(1).strip()
    err_msg = err.strip() if rc and err.strip() else None
    return ports, services, os_guess, err_msg


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "Redirects blocked", headers, fp)


def fetch_upnp_description(
    location: Optional[str], expected_ip: str, subnet: ipaddress.IPv4Network
) -> dict:
    if not location:
        return {}
    try:
        parsed = urllib.parse.urlparse(location)
        if parsed.scheme != "http" or not parsed.hostname:
            return {}
        addr = ipaddress.ip_address(parsed.hostname)
        if str(addr) != expected_ip or addr not in subnet:
            return {}
        opener = urllib.request.build_opener(_NoRedirectHandler())
        req = urllib.request.Request(location, headers={"User-Agent": "NetScope/2.1"})
        with opener.open(req, timeout=1.8) as resp:
            raw = resp.read(65536).decode("utf-8", errors="ignore")
        if "<!DOCTYPE" in raw.upper() or "<!ENTITY" in raw.upper():
            return {}
        root = ET.fromstring(raw)

        def find_text(tag_name: str) -> Optional[str]:
            for el in root.iter():
                local = el.tag.split("}")[-1]
                if local == tag_name and el.text and el.text.strip():
                    return el.text.strip()
            return None

        return {
            "friendly_name": find_text("friendlyName"),
            "manufacturer": find_text("manufacturer"),
            "model_name": find_text("modelName"),
            "model_description": find_text("modelDescription"),
            "device_type": find_text("deviceType"),
        }
    except Exception:
        return {}


def upnp_discovery(subnet: ipaddress.IPv4Network, timeout: int = 3):
    results = {}
    message = (
        "M-SEARCH * HTTP/1.1\r\n"
        "HOST: 239.255.255.250:1900\r\n"
        'MAN: "ssdp:discover"\r\n'
        "MX: 2\r\n"
        "ST: ssdp:all\r\n\r\n"
    ).encode()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_UDP)
    sock.settimeout(0.4)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 2)
        sock.sendto(message, ("239.255.255.250", 1900))
        end = time.time() + timeout
        while time.time() < end and not cancel_event.is_set():
            try:
                data, addr = sock.recvfrom(8192)
                ip = addr[0]
                if not ip_in_subnet(ip, subnet):
                    continue
                text = data.decode("utf-8", "ignore")
                headers = {}
                for line in text.splitlines()[1:]:
                    if ":" in line:
                        k, v = line.split(":", 1)
                        headers[k.strip().lower()] = v.strip()
                if ip not in results:
                    results[ip] = {
                        "ip": ip,
                        "source": "UPnP",
                        "server": headers.get("server"),
                        "location": headers.get("location"),
                        "st": headers.get("st"),
                        "usn": headers.get("usn"),
                    }
            except socket.timeout:
                continue
    except OSError as e:
        return [], str(e)
    finally:
        sock.close()

    items = list(results.values())
    for item in items:
        if cancel_event.is_set():
            break
        desc = fetch_upnp_description(item.get("location"), item["ip"], subnet)
        if desc:
            item["upnp_desc"] = desc
            if desc.get("manufacturer"):
                item["vendor"] = desc["manufacturer"]
    return items, None


def mdns_discovery(subnet: ipaddress.IPv4Network, timeout: int = 4):
    try:
        from zeroconf import ServiceBrowser, ServiceListener, Zeroconf
    except Exception:
        return [], "zeroconf library unavailable"

    found: dict[str, dict] = {}
    lock = threading.Lock()
    service_types = [
        "_http._tcp.local.",
        "_ssh._tcp.local.",
        "_smb._tcp.local.",
        "_rfb._tcp.local.",
        "_ipp._tcp.local.",
        "_printer._tcp.local.",
        "_airplay._tcp.local.",
        "_googlecast._tcp.local.",
        "_spotify-connect._tcp.local.",
        "_hap._tcp.local.",
        "_matter._tcp.local.",
        "_workstation._tcp.local.",
    ]

    class Listener(ServiceListener):
        def __init__(self, zc: Zeroconf):
            self.zc = zc

        def add_service(self, zc, service_type, name):
            try:
                info = zc.get_service_info(service_type, name, timeout=1200)
                if not info:
                    return
                addrs = info.parsed_addresses()
                props = {}
                for k, v in (info.properties or {}).items():
                    ks = k.decode("utf-8", "ignore") if isinstance(k, bytes) else str(k)
                    vs = v.decode("utf-8", "ignore") if isinstance(v, bytes) else str(v)
                    props[ks] = vs
                hostname = info.server.rstrip(".") if info.server else None
                for addr in addrs:
                    if not ip_in_subnet(addr, subnet):
                        continue
                    with lock:
                        entry = found.setdefault(
                            addr,
                            {
                                "ip": addr,
                                "hostname": hostname,
                                "source": "mDNS",
                                "mdns_records": [],
                            },
                        )
                        if hostname and not entry.get("hostname"):
                            entry["hostname"] = hostname
                        entry["mdns_records"].append(
                            {
                                "service": service_type,
                                "name": name,
                                "port": info.port,
                                "properties": props,
                            }
                        )
            except Exception:
                pass

        def update_service(self, zc, service_type, name):
            self.add_service(zc, service_type, name)

        def remove_service(self, zc, service_type, name):
            pass

    zc = None
    try:
        zc = Zeroconf()
        listener = Listener(zc)
        browsers = [ServiceBrowser(zc, st, listener) for st in service_types]
        end = time.time() + timeout
        while time.time() < end and not cancel_event.is_set():
            time.sleep(0.2)
        del browsers
    except Exception as e:
        return [], str(e)
    finally:
        if zc is not None:
            try:
                zc.close()
            except Exception:
                pass

    return list(found.values()), None


def infer_device_type(
    is_gateway: bool,
    vendor: Optional[str],
    hostname: Optional[str],
    ports: list[int],
    services: list[dict],
    upnp_info: dict,
    mdns_info: list[dict],
) -> str:
    if is_gateway:
        return "router"

    upnp_type = " ".join(
        str(upnp_info.get(k) or "")
        for k in ("device_type", "st", "model_description", "model_name")
    ).lower()
    if any(w in upnp_type for w in ("internetgatewaydevice", "wandevice", "router")):
        return "router"
    if "printer" in upnp_type:
        return "printer"
    if any(w in upnp_type for w in ("mediarenderer", "mediaserver", "tv", "speaker")):
        return "iot"

    mdns_services = " ".join(
        str(m.get("service", "")) + " " + str(m.get("name", "")) for m in mdns_info
    ).lower()
    mdns_models = " ".join(
        str(m.get("properties", {}).get(k, ""))
        for m in mdns_info
        for k in ("md", "model", "am", "fn", "ty")
    ).lower()
    host_l = (hostname or "").lower()
    vendor_l = (vendor or "").lower()

    if any(s in mdns_services for s in ("_ipp.", "_printer.", "_pdl-datastream.")) or 9100 in ports or 631 in ports:
        return "printer"
    if any(s in mdns_services for s in ("_airplay.", "_googlecast.", "_spotify-connect.", "_hap.", "_matter.")):
        return "iot"
    if any(w in (host_l + " " + mdns_models) for w in ("iphone", "ipad", "android", "pixel", "galaxy")):
        return "phone"
    if any(
        w in (vendor_l + " " + mdns_models)
        for w in ("roku", "sonos", "philips hue", "espressif", "tuya", "shelly", "chromecast", "nest", "ring", "samsung")
    ):
        return "iot"

    svc_names = {str(s.get("name", "")).lower() for s in services}
    if (
        any(s in mdns_services for s in ("_ssh.", "_smb.", "_rfb.", "_workstation."))
        or any(p in ports for p in (22, 445, 3389, 5900))
        or bool(svc_names & {"ssh", "microsoft-ds", "ms-wbt-server", "vnc"})
    ):
        return "computer"
    return "unknown"


def infer_os_guess(
    nmap_os: Optional[str],
    services: list[dict],
    upnp_info: dict,
) -> Optional[str]:
    if nmap_os:
        return nmap_os
    server = str(upnp_info.get("server") or "").strip()
    if server:
        for token in ("Linux", "Windows", "Darwin", "macOS", "FreeBSD", "Android"):
            if token.lower() in server.lower():
                m = re.search(rf"({token}[^\s,;]*)", server, re.I)
                return m.group(1) if m else token
    for svc in services:
        ver = str(svc.get("version") or "").lower()
        if "ubuntu" in ver:
            return "Linux (Ubuntu)"
        if "debian" in ver:
            return "Linux (Debian)"
        if "fedora" in ver:
            return "Linux (Fedora)"
        if "raspbian" in ver:
            return "Linux (Raspberry Pi OS)"
        if "microsoft windows" in ver or "windows" in ver:
            return "Windows"
        if "freebsd" in ver:
            return "FreeBSD"
    return None


def update_stage(stage_key: str, status: str, message: str = "", progress: Optional[int] = None):
    if stage_key in scan_state["stages"]:
        scan_state["stages"][stage_key]["status"] = status
        scan_state["stages"][stage_key]["message"] = message
    scan_state["current_stage"] = stage_key
    if progress is not None:
        scan_state["progress"] = max(0, min(100, progress))


def _load_json(raw: Optional[str], fallback):
    if not raw:
        return fallback
    try:
        return json.loads(raw)
    except Exception:
        return fallback


def _merge_lists(existing: list, incoming: list) -> list:
    out = list(existing)
    for item in incoming:
        if item not in out:
            out.append(item)
    return out


def format_device_row(row: sqlite3.Row) -> dict:
    d = dict(row)
    sources = _load_json(d.get("sources"), [])
    ports = _load_json(d.get("ports"), [])
    services = _load_json(d.get("services"), [])
    upnp_info = _load_json(d.get("upnp_info"), {})
    mdns_info = _load_json(d.get("mdns_info"), [])
    prev_ips = _load_json(d.get("previous_ips"), [])
    prev_macs = _load_json(d.get("previous_macs"), [])
    display_name = (
        (d.get("custom_name") or "").strip()
        or (d.get("hostname") or "").strip()
        or upnp_info.get("friendly_name")
        or (d.get("vendor") or "").strip()
        or d["ip"]
    )
    return {
        "id": d["id"],
        "ip": d["ip"],
        "mac": d.get("mac"),
        "subnet": d.get("subnet"),
        "vendor": d.get("vendor"),
        "hostname": d.get("hostname"),
        "custom_name": d.get("custom_name"),
        "display_name": display_name,
        "sources": sources,
        "ports": sorted({int(p) for p in ports if str(p).isdigit()}),
        "services": services,
        "device_type": d.get("device_type") or "unknown",
        "os_guess": d.get("os_guess"),
        "status": d.get("status") or "offline",
        "trust_status": d.get("trust_status") or "unknown",
        "notes": d.get("notes") or "",
        "is_gateway": bool(d.get("is_gateway")),
        "is_new": bool(d.get("is_new")),
        "first_seen": d["first_seen"],
        "last_seen": d["last_seen"],
        "last_online_at": d.get("last_online_at") or d["last_seen"],
        "last_scan_id": d.get("last_scan_id"),
        "missed_scans": int(d.get("missed_scans") or 0),
        "upnp_info": upnp_info,
        "mdns_info": mdns_info,
        "previous_ips": prev_ips,
        "previous_macs": prev_macs,
        "auto_reconnected": bool(d.get("auto_reconnected")),
        "expires_at": None,
    }


def _record_event(
    conn: sqlite3.Connection,
    device_id: str,
    event_type: str,
    details: str,
    stamp: str,
    scan_id: Optional[str] = None,
) -> None:
    conn.execute(
        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
        (device_id, scan_id, event_type, details, stamp),
    )


def _raise_unknown_alert(
    conn: sqlite3.Connection,
    device_id: str,
    ip: str,
    mac: Optional[str],
    subnet_str: str,
    vendor: Optional[str],
    hostname: Optional[str],
    device_type: str,
    stamp: str,
) -> None:
    existing = conn.execute(
        "SELECT id FROM device_alerts WHERE device_id=? AND acknowledged=0 AND resolution='open' LIMIT 1",
        (device_id,),
    ).fetchone()
    if existing:
        return
    label = hostname or vendor or ip
    msg = f"Unknown device joined {subnet_str}: {label} ({ip})"
    conn.execute(
        """INSERT INTO device_alerts(
            id, device_id, ip, mac, subnet, vendor, hostname, device_type,
            severity, message, created_at, acknowledged, resolution
        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)""",
        (
            str(uuid.uuid4()),
            device_id,
            ip,
            mac,
            subnet_str,
            vendor,
            hostname,
            device_type,
            "high",
            msg,
            stamp,
            0,
            "open",
        ),
    )
    _record_event(conn, device_id, "alert_raised", msg, stamp, None)


def apply_observed_hosts(
    observed_by_ip: dict[str, dict],
    subnet: ipaddress.IPv4Network,
    gw_ip: Optional[str],
    local_host: dict,
    scan_id: Optional[str] = None,
    is_deep_scan: bool = False,
) -> tuple[int, int, int]:
    """Upsert observed hosts on the active subnet and mark missing hosts idle/offline.

    Never deletes devices from SQLite. Devices from other subnets are untouched
    and hidden by API queries scoped to the active subnet.
    """
    stamp = now()
    now_dt = parse_iso(stamp) or datetime.now(timezone.utc)
    subnet_str = str(subnet)
    local_ips = set(local_host.get("all_ips") or [])

    clean_hosts: dict[str, dict] = {}
    ips_per_mac: dict[str, set[str]] = {}
    for ip, rec in observed_by_ip.items():
        if ip in local_ips or not ip_in_subnet(ip, subnet):
            continue
        mac = normalize_mac(rec.get("mac"))
        if mac and not is_valid_unicast_mac(mac):
            mac = None
        item = dict(rec)
        item["ip"] = ip
        item["mac"] = mac
        clean_hosts[ip] = item
        if mac:
            ips_per_mac.setdefault(mac, set()).add(ip)

    shared_macs = {mac for mac, ips in ips_per_mac.items() if len(ips) > 1}

    new_count = 0
    online_count = 0
    offline_transition_count = 0

    conn = db()
    try:
        conn.execute("BEGIN")
        trusted_map = {
            r["mac"]: dict(r)
            for r in conn.execute("SELECT * FROM trusted_devices").fetchall()
        }
        existing_rows = conn.execute("SELECT * FROM devices WHERE is_local=0").fetchall()
        by_id: dict[str, dict] = {}
        by_ip: dict[str, dict] = {}
        by_mac: dict[str, list[dict]] = {}
        for row in existing_rows:
            d = dict(row)
            by_id[d["id"]] = d
            if ip_in_subnet(d["ip"], subnet):
                by_ip[d["ip"]] = d
            rmac = normalize_mac(d.get("mac"))
            if rmac:
                by_mac.setdefault(rmac, []).append(d)

        for rmac, rlist in by_mac.items():
            subnet_ips = {r["ip"] for r in rlist if ip_in_subnet(r["ip"], subnet)}
            if len(subnet_ips) > 1:
                shared_macs.add(rmac)

        seen_ids: set[str] = set()

        for ip, rec in sorted(clean_hosts.items()):
            mac = rec.get("mac")
            vendor = rec.get("vendor") or lookup_mac_vendor(mac)
            hostname = rec.get("hostname")
            sources = list(rec.get("sources") or ([rec["source"]] if rec.get("source") else []))
            ports = rec.get("ports")
            services = rec.get("services")
            os_guess = rec.get("os_guess")
            upnp_info = rec.get("upnp_info") or {}
            mdns_info = rec.get("mdns_info") or []
            is_gw = 1 if (gw_ip and ip == gw_ip) else 0

            existing = None
            if mac and mac in shared_macs:
                existing = by_id.get(f"ip-{ip}") or by_ip.get(ip)
                dev_id = existing["id"] if existing else f"ip-{ip}"
            elif mac:
                dev_candidates = [
                    r for r in by_mac.get(mac, []) if ip_in_subnet(r["ip"], subnet)
                ]
                if len(dev_candidates) == 1:
                    existing = dev_candidates[0]
                    dev_id = existing["id"]
                else:
                    existing = by_ip.get(ip)
                    dev_id = existing["id"] if existing else mac
            else:
                existing = by_ip.get(ip)
                dev_id = existing["id"] if existing else f"ip-{ip}"

            if dev_id in seen_ids:
                dev_id = f"ip-{ip}"
                existing = by_id.get(dev_id)

            seen_ids.add(dev_id)
            online_count += 1

            trusted = trusted_map.get(mac) if mac else None

            if existing:
                prev_status = existing.get("status") or "offline"
                prev_ips = _load_json(existing.get("previous_ips"), [])
                prev_macs = _load_json(existing.get("previous_macs"), [])
                if existing["ip"] != ip and existing["ip"] not in prev_ips:
                    prev_ips.append(existing["ip"])
                    _record_event(
                        conn,
                        dev_id,
                        "ip_changed",
                        f"IP changed from {existing['ip']} to {ip}",
                        stamp,
                        scan_id,
                    )
                old_mac = normalize_mac(existing.get("mac"))
                if mac and old_mac and old_mac != mac and old_mac not in prev_macs:
                    prev_macs.append(old_mac)
                    _record_event(
                        conn,
                        dev_id,
                        "mac_changed",
                        f"MAC changed from {old_mac} to {mac}",
                        stamp,
                        scan_id,
                    )

                merged_sources = _merge_lists(_load_json(existing.get("sources"), []), sources)
                merged_ports = (
                    sorted({int(p) for p in ports if str(p).isdigit()})
                    if is_deep_scan and ports is not None
                    else _load_json(existing.get("ports"), [])
                )
                merged_services = (
                    services
                    if is_deep_scan and services is not None
                    else _load_json(existing.get("services"), [])
                )
                merged_upnp = _load_json(existing.get("upnp_info"), {})
                if upnp_info:
                    merged_upnp.update({k: v for k, v in upnp_info.items() if v is not None})
                merged_mdns = mdns_info if mdns_info else _load_json(existing.get("mdns_info"), [])
                merged_vendor = vendor or existing.get("vendor")
                merged_hostname = hostname or existing.get("hostname")
                merged_os = os_guess or existing.get("os_guess")

                custom_name = existing.get("custom_name")
                trust_status = existing.get("trust_status") or "unknown"
                notes = existing.get("notes") or ""
                dev_type = existing.get("device_type") or "unknown"
                auto_reconnected = int(existing.get("auto_reconnected") or 0)

                if trusted:
                    if not custom_name:
                        custom_name = trusted["custom_name"]
                    if not notes and trusted.get("notes"):
                        notes = trusted["notes"]
                    trust_status = "trusted"
                    if dev_type == "unknown" and trusted.get("device_type"):
                        dev_type = trusted["device_type"]
                    if prev_status in ("offline", "not_recently_seen"):
                        auto_reconnected = 1
                        conn.execute(
                            "UPDATE trusted_devices SET last_known_ip=?, last_connected_at=?, auto_reconnect_count=auto_reconnect_count+1 WHERE mac=?",
                            (ip, stamp, mac),
                        )
                        _record_event(
                            conn,
                            dev_id,
                            "auto_reconnected",
                            f"Trusted device '{custom_name}' reconnected at {ip}",
                            stamp,
                            scan_id,
                        )
                    else:
                        conn.execute(
                            "UPDATE trusted_devices SET last_known_ip=?, last_connected_at=? WHERE mac=?",
                            (ip, stamp, mac),
                        )
                elif prev_status == "offline":
                    _record_event(
                        conn, dev_id, "online", f"Device came back online at {ip}", stamp, scan_id
                    )

                if dev_type == "unknown":
                    dev_type = infer_device_type(
                        bool(is_gw or existing.get("is_gateway")),
                        merged_vendor,
                        merged_hostname,
                        merged_ports,
                        merged_services,
                        merged_upnp,
                        merged_mdns,
                    )

                if not merged_os:
                    merged_os = infer_os_guess(None, merged_services, merged_upnp)

                conn.execute(
                    """UPDATE devices SET
                        ip=?, mac=?, vendor=?, hostname=?, subnet=?,
                        sources=?, ports=?, services=?, last_seen=?,
                        last_scan_id=COALESCE(?, last_scan_id),
                        device_type=?, os_guess=?, status='online',
                        last_online_at=?, missed_scans=0,
                        custom_name=?, trust_status=?, notes=?,
                        is_gateway=?, is_new=0,
                        upnp_info=?, mdns_info=?, previous_ips=?, previous_macs=?,
                        auto_reconnected=?
                    WHERE id=?""",
                    (
                        ip,
                        mac or existing.get("mac"),
                        merged_vendor,
                        merged_hostname,
                        subnet_str,
                        json.dumps(merged_sources),
                        json.dumps(merged_ports),
                        json.dumps(merged_services),
                        stamp,
                        scan_id,
                        dev_type,
                        merged_os,
                        stamp,
                        custom_name,
                        trust_status,
                        notes,
                        int(bool(is_gw or existing.get("is_gateway"))),
                        json.dumps(merged_upnp),
                        json.dumps(merged_mdns),
                        json.dumps(prev_ips),
                        json.dumps(prev_macs),
                        auto_reconnected,
                        dev_id,
                    ),
                )
            else:
                new_count += 1
                ports_list = sorted({int(p) for p in (ports or []) if str(p).isdigit()})
                svc_list = list(services or [])
                inferred_type = infer_device_type(
                    bool(is_gw), vendor, hostname, ports_list, svc_list, upnp_info, mdns_info
                )
                inferred_os = infer_os_guess(os_guess, svc_list, upnp_info)
                custom_name = None
                trust_status = "unknown"
                notes = ""
                auto_reconnected = 0

                if trusted:
                    custom_name = trusted["custom_name"]
                    notes = trusted.get("notes") or ""
                    trust_status = "trusted"
                    if trusted.get("device_type") and trusted["device_type"] != "unknown":
                        inferred_type = trusted["device_type"]
                    auto_reconnected = 1
                    conn.execute(
                        "UPDATE trusted_devices SET last_known_ip=?, last_connected_at=?, auto_reconnect_count=auto_reconnect_count+1 WHERE mac=?",
                        (ip, stamp, mac),
                    )
                elif is_gw:
                    trust_status = "trusted"

                conn.execute(
                    """INSERT INTO devices(
                        id, ip, mac, vendor, hostname, subnet, sources, ports, services,
                        first_seen, last_seen, last_scan_id, first_scan_id,
                        device_type, os_guess, status, last_online_at, missed_scans,
                        custom_name, trust_status, notes, is_gateway, is_local, is_new,
                        upnp_info, mdns_info, previous_ips, previous_macs, auto_reconnected
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    ON CONFLICT(id) DO UPDATE SET
                        ip=excluded.ip,
                        mac=COALESCE(excluded.mac, devices.mac),
                        vendor=COALESCE(excluded.vendor, devices.vendor),
                        hostname=COALESCE(excluded.hostname, devices.hostname),
                        subnet=excluded.subnet,
                        sources=excluded.sources,
                        ports=excluded.ports,
                        services=excluded.services,
                        last_seen=excluded.last_seen,
                        last_scan_id=COALESCE(excluded.last_scan_id, devices.last_scan_id),
                        status='online',
                        last_online_at=excluded.last_online_at,
                        missed_scans=0,
                        is_gateway=MAX(devices.is_gateway, excluded.is_gateway),
                        auto_reconnected=MAX(devices.auto_reconnected, excluded.auto_reconnected)""",
                    (
                        dev_id,
                        ip,
                        mac,
                        vendor,
                        hostname,
                        subnet_str,
                        json.dumps(sources),
                        json.dumps(ports_list),
                        json.dumps(svc_list),
                        stamp,
                        stamp,
                        scan_id,
                        scan_id,
                        inferred_type,
                        inferred_os,
                        "online",
                        stamp,
                        0,
                        custom_name,
                        trust_status,
                        notes,
                        is_gw,
                        0,
                        1 if trust_status == "unknown" else 0,
                        json.dumps(upnp_info),
                        json.dumps(mdns_info),
                        "[]",
                        "[]",
                        auto_reconnected,
                    ),
                )

                if trusted:
                    _record_event(
                        conn,
                        dev_id,
                        "auto_reconnected",
                        f"Trusted device '{custom_name}' reconnected at {ip}",
                        stamp,
                        scan_id,
                    )
                else:
                    _record_event(
                        conn,
                        dev_id,
                        "discovered",
                        f"Discovered at {ip}" + (f" ({mac})" if mac else ""),
                        stamp,
                        scan_id,
                    )
                    if trust_status == "unknown":
                        _raise_unknown_alert(
                            conn,
                            dev_id,
                            ip,
                            mac,
                            subnet_str,
                            vendor,
                            hostname,
                            inferred_type,
                            stamp,
                        )

        for row in existing_rows:
            if not ip_in_subnet(row["ip"], subnet):
                continue
            rid = row["id"]
            if rid in seen_ids:
                continue
            missed = int(row["missed_scans"] or 0) + 1
            last_online_dt = parse_iso(row["last_online_at"] or row["last_seen"]) or now_dt
            age_sec = max(0.0, (now_dt - last_online_dt).total_seconds())
            prev_status = row["status"] or "offline"

            if missed >= MAX_MISSED_CHECKS or age_sec >= INACTIVITY_TIMEOUT:
                new_status = "offline"
                if prev_status != "offline":
                    offline_transition_count += 1
                    _record_event(
                        conn,
                        rid,
                        "offline",
                        f"Device marked offline after {missed} missed checks ({int(age_sec)}s idle)",
                        stamp,
                        scan_id,
                    )
            else:
                new_status = "not_recently_seen"

            conn.execute(
                "UPDATE devices SET status=?, missed_scans=?, subnet=COALESCE(subnet, ?) WHERE id=?",
                (new_status, missed, subnet_str, rid),
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return online_count, new_count, offline_transition_count


def run_presence_probe_sync() -> tuple[int, float, int]:
    t0 = time.time()
    iface, subnet = scan_network()
    gw_ip = gateway_for(iface, subnet)
    local_host = detect_local_host(iface, subnet)

    arp_hosts, arp_err = arp_discovery(iface, subnet, cancel_evt=monitor_cancel_event)
    nmap_hosts, nmap_err = nmap_discovery(subnet, fast=True, cancel_evt=monitor_cancel_event)

    observed: dict[str, dict] = {}
    for h in arp_hosts:
        ip = h["ip"]
        entry = observed.setdefault(ip, {"ip": ip, "sources": []})
        if h.get("mac"):
            entry["mac"] = h["mac"]
        if h.get("vendor"):
            entry["vendor"] = h["vendor"]
        if "ARP" not in entry["sources"]:
            entry["sources"].append("ARP")
    for h in nmap_hosts:
        ip = h["ip"]
        entry = observed.setdefault(ip, {"ip": ip, "sources": []})
        if h.get("hostname"):
            entry["hostname"] = h["hostname"]
        if h.get("mac") and not entry.get("mac"):
            entry["mac"] = h["mac"]
        if h.get("vendor") and not entry.get("vendor"):
            entry["vendor"] = h["vendor"]
        if "Nmap" not in entry["sources"]:
            entry["sources"].append("Nmap")

    if not observed and (arp_err or nmap_err):
        raise RuntimeError(arp_err or nmap_err)

    online_count, _, offline_transitions = apply_observed_hosts(
        observed, subnet, gw_ip, local_host, scan_id=None, is_deep_scan=False
    )
    return online_count, round(time.time() - t0, 2), offline_transitions


async def live_monitor_loop():
    while not monitor_shutdown_event.is_set():
        if monitor_state["enabled"] and not scan_state["running"]:
            async with probe_lock:
                monitor_state["running"] = True
                monitor_cancel_event.clear()
                try:
                    online, dur, transitioned = await asyncio.to_thread(run_presence_probe_sync)
                    monitor_state["last_check_at"] = now()
                    monitor_state["last_duration_seconds"] = dur
                    monitor_state["last_online_count"] = online
                    monitor_state["last_pruned_count"] = transitioned
                    monitor_state["error"] = None
                except Exception as e:
                    msg = str(e)
                    monitor_state["error"] = msg
                    print(f"[netscope] Live monitor error: {msg}", flush=True)
                finally:
                    monitor_state["running"] = False
        try:
            await asyncio.wait_for(monitor_shutdown_event.wait(), timeout=MONITOR_INTERVAL)
        except asyncio.TimeoutError:
            continue


async def do_scan(scan_id: str):
    t0 = time.time()
    cancel_event.clear()
    scan_state.update(
        {
            "running": True,
            "cancel_requested": False,
            "scan_id": scan_id,
            "started_at": now(),
            "finished_at": None,
            "duration_seconds": None,
            "current_stage": "interface_detection",
            "progress": 5,
            "stages": empty_stages(),
            "last_status": None,
            "error": None,
        }
    )

    iface = None
    subnet = None
    gw_ip = None
    local_host = None
    errors: list[str] = []

    try:
        update_stage("interface_detection", "running", "Resolving network interface...", 8)
        iface, subnet = await asyncio.to_thread(scan_network)
        gw_ip = await asyncio.to_thread(gateway_for, iface, subnet)
        local_host = await asyncio.to_thread(detect_local_host, iface, subnet)
        update_stage("interface_detection", "completed", f"{iface} · {subnet}", 15)

        conn = db()
        try:
            conn.execute(
                """INSERT INTO scans(id, started_at, subnet, interface, status, stage, stage_results, local_host_json)
                   VALUES(?,?,?,?,?,?,?,?)""",
                (
                    scan_id,
                    scan_state["started_at"],
                    str(subnet),
                    iface,
                    "running",
                    "arp_discovery",
                    json.dumps(scan_state["stages"]),
                    json.dumps(local_host),
                ),
            )
            conn.commit()
        finally:
            conn.close()

        observed: dict[str, dict] = {}

        if cancel_event.is_set():
            raise asyncio.CancelledError()
        update_stage("arp_discovery", "running", f"Sending ARP probes on {subnet}...", 22)
        arp_hosts, arp_err = await asyncio.to_thread(arp_discovery, iface, subnet)
        if arp_err:
            errors.append(f"ARP: {arp_err}")
            update_stage("arp_discovery", "failed", arp_err, 32)
        else:
            update_stage("arp_discovery", "completed", f"{len(arp_hosts)} hosts responded", 32)
        for h in arp_hosts:
            entry = observed.setdefault(h["ip"], {"ip": h["ip"], "sources": []})
            if h.get("mac"):
                entry["mac"] = h["mac"]
            if h.get("vendor"):
                entry["vendor"] = h["vendor"]
            if "ARP" not in entry["sources"]:
                entry["sources"].append("ARP")

        if cancel_event.is_set():
            raise asyncio.CancelledError()
        update_stage("nmap_discovery", "running", f"Running Nmap ping sweep on {subnet}...", 40)
        nmap_hosts, nmap_err = await asyncio.to_thread(nmap_discovery, subnet, False)
        if nmap_err:
            errors.append(f"Nmap: {nmap_err}")
            update_stage("nmap_discovery", "failed", nmap_err, 52)
        else:
            update_stage("nmap_discovery", "completed", f"{len(nmap_hosts)} hosts active", 52)
        for h in nmap_hosts:
            entry = observed.setdefault(h["ip"], {"ip": h["ip"], "sources": []})
            if h.get("hostname"):
                entry["hostname"] = h["hostname"]
            if h.get("mac") and not entry.get("mac"):
                entry["mac"] = h["mac"]
            if h.get("vendor") and not entry.get("vendor"):
                entry["vendor"] = h["vendor"]
            if "Nmap" not in entry["sources"]:
                entry["sources"].append("Nmap")

        local_ips = set(local_host.get("all_ips") or [])
        targets = [ip for ip in sorted(observed.keys()) if ip not in local_ips]

        if cancel_event.is_set():
            raise asyncio.CancelledError()
        update_stage(
            "port_detection", "running", f"Scanning top ports on {len(targets)} hosts...", 60
        )

        def scan_ports_batch():
            results = {}
            if not targets:
                return results
            with ThreadPoolExecutor(max_workers=min(6, len(targets))) as ex:
                futs = {ex.submit(nmap_ports, ip): ip for ip in targets}
                for fut in as_completed(futs):
                    ip = futs[fut]
                    try:
                        results[ip] = fut.result()
                    except Exception as e:
                        results[ip] = ([], [], None, str(e))
            return results

        port_results = await asyncio.to_thread(scan_ports_batch)
        open_total = 0
        for ip, (ports, services, os_guess, _err) in port_results.items():
            observed[ip]["ports"] = ports
            observed[ip]["services"] = services
            observed[ip]["os_guess"] = os_guess
            open_total += len(ports)
        update_stage("port_detection", "completed", f"{open_total} open TCP ports found", 74)

        if cancel_event.is_set():
            raise asyncio.CancelledError()
        update_stage("upnp_discovery", "running", "Listening for UPnP / SSDP responses...", 78)
        upnp_hosts, upnp_err = await asyncio.to_thread(upnp_discovery, subnet)
        if upnp_err:
            update_stage("upnp_discovery", "failed", upnp_err, 84)
        else:
            update_stage("upnp_discovery", "completed", f"{len(upnp_hosts)} UPnP replies", 84)
        for u in upnp_hosts:
            entry = observed.setdefault(u["ip"], {"ip": u["ip"], "sources": []})
            if "UPnP" not in entry["sources"]:
                entry["sources"].append("UPnP")
            info = {
                "server": u.get("server"),
                "st": u.get("st"),
                "usn": u.get("usn"),
            }
            info.update(u.get("upnp_desc") or {})
            entry["upnp_info"] = info
            if u.get("vendor") and not entry.get("vendor"):
                entry["vendor"] = u["vendor"]

        if cancel_event.is_set():
            raise asyncio.CancelledError()
        update_stage("mdns_discovery", "running", "Browsing local mDNS services...", 88)
        mdns_hosts, mdns_err = await asyncio.to_thread(mdns_discovery, subnet)
        if mdns_err:
            update_stage("mdns_discovery", "failed", mdns_err, 94)
        else:
            update_stage("mdns_discovery", "completed", f"{len(mdns_hosts)} mDNS responders", 94)
        for m in mdns_hosts:
            entry = observed.setdefault(m["ip"], {"ip": m["ip"], "sources": []})
            if "mDNS" not in entry["sources"]:
                entry["sources"].append("mDNS")
            if m.get("hostname") and not entry.get("hostname"):
                entry["hostname"] = m["hostname"]
            entry["mdns_info"] = m.get("mdns_records") or []

        update_stage("database_update", "running", "Saving subnet inventory...", 96)
        online_count, new_count, _ = await asyncio.to_thread(
            apply_observed_hosts, observed, subnet, gw_ip, local_host, scan_id, True
        )
        update_stage(
            "database_update",
            "completed",
            f"{online_count} online ({new_count} new)",
            100,
        )

        final_status = "completed" if not errors else ("partial" if online_count > 0 else "failed")
        dur = round(time.time() - t0, 2)
        err_str = "; ".join(errors) if errors else None
        scan_state.update(
            {
                "running": False,
                "finished_at": now(),
                "duration_seconds": dur,
                "progress": 100,
                "last_status": final_status,
                "error": err_str,
            }
        )
        conn = db()
        try:
            conn.execute(
                """UPDATE scans SET finished_at=?, duration_seconds=?, status=?, stage=?,
                   stage_results=?, device_count=?, new_device_count=?, online_count=?, error=?
                   WHERE id=?""",
                (
                    scan_state["finished_at"],
                    dur,
                    final_status,
                    "database_update",
                    json.dumps(scan_state["stages"]),
                    online_count,
                    new_count,
                    online_count,
                    err_str,
                    scan_id,
                ),
            )
            conn.commit()
        finally:
            conn.close()

    except asyncio.CancelledError:
        dur = round(time.time() - t0, 2)
        scan_state.update(
            {
                "running": False,
                "finished_at": now(),
                "duration_seconds": dur,
                "last_status": "cancelled",
                "error": "Scan cancelled by user",
            }
        )
        conn = db()
        try:
            conn.execute(
                "UPDATE scans SET finished_at=?, duration_seconds=?, status='cancelled', error='Scan cancelled by user' WHERE id=?",
                (scan_state["finished_at"], dur, scan_id),
            )
            conn.commit()
        finally:
            conn.close()
    except Exception as e:
        dur = round(time.time() - t0, 2)
        msg = str(e)
        print(f"[netscope] Deep scan failed: {msg}", flush=True)
        scan_state.update(
            {
                "running": False,
                "finished_at": now(),
                "duration_seconds": dur,
                "last_status": "failed",
                "error": msg,
            }
        )
        conn = db()
        try:
            conn.execute(
                "UPDATE scans SET finished_at=?, duration_seconds=?, status='failed', error=? WHERE id=?",
                (scan_state["finished_at"], dur, msg, scan_id),
            )
            conn.commit()
        finally:
            conn.close()


def _safe_current_network():
    try:
        iface, subnet = scan_network()
        gw_ip = gateway_for(iface, subnet)
        local_host = detect_local_host(iface, subnet)
        return iface, subnet, gw_ip, local_host
    except Exception:
        return None, None, None, None


@app.on_event("startup")
async def startup():
    init_db()
    load_oui_database()
    try:
        iface, subnet = scan_network()
        print(
            f"[netscope] Started v2.1.1 on {HOST}:{PORT} | iface={iface} ({CFG.interface_mode}) | subnet={subnet} ({CFG.allowed_cidr_mode})",
            flush=True,
        )
    except Exception as e:
        print(f"[netscope] Warning resolving initial network target: {e}", flush=True)
    global monitor_task
    monitor_shutdown_event.clear()
    monitor_task = asyncio.create_task(live_monitor_loop())


@app.on_event("shutdown")
async def shutdown():
    cancel_event.set()
    monitor_cancel_event.set()
    monitor_shutdown_event.set()
    if monitor_task is not None:
        try:
            await asyncio.wait_for(monitor_task, timeout=3)
        except Exception:
            pass


@app.get("/api/health")
def health():
    return {"ok": True, "version": "2.1.1", "time": now()}


@app.get("/api/config")
def config_summary():
    iface, subnet, _, _ = _safe_current_network()
    return {
        "db_path": DB_PATH,
        "host": HOST,
        "port": PORT,
        "allowed_cidr": CONFIG_CIDR,
        "allowed_cidr_mode": CFG.allowed_cidr_mode,
        "resolved_allowed_cidr": str(subnet) if subnet else CONFIG_CIDR,
        "interface_name": CONFIG_INTERFACE,
        "interface_mode": CFG.interface_mode,
        "resolved_interface": iface or CONFIG_INTERFACE,
        "scan_timeout_seconds": SCAN_TIMEOUT,
        "live_monitor_enabled": MONITOR_ENABLED_DEFAULT,
        "monitor_interval_seconds": MONITOR_INTERVAL,
        "inactivity_timeout_seconds": INACTIVITY_TIMEOUT,
        "max_missed_checks": MAX_MISSED_CHECKS,
        "cors_origins": CORS_ORIGINS,
        "validated_at": getattr(CFG, "validated_at", now()),
        "validation_mode": "strict_no_fallbacks",
        "required_keys": list(getattr(CFG, "required_keys", [])),
    }


@app.get("/api/network")
def network_info():
    iface, subnet, gw_ip, local_host = _safe_current_network()
    if not iface or not subnet:
        raise HTTPException(503, "Unable to detect active network interface or IPv4 subnet")
    return {
        "interface": iface,
        "subnet": str(subnet),
        "gateway": gw_ip,
        "mode": "live_lan",
        "same_subnet_interfaces": [s["interface"] for s in (local_host or {}).get("subnet_interfaces", [])],
        "local_host": local_host,
    }


@app.get("/api/devices")
def list_devices():
    _, subnet, _, _ = _safe_current_network()
    conn = db()
    try:
        rows = conn.execute(
            "SELECT * FROM devices WHERE is_local=0 ORDER BY is_gateway DESC, ip ASC"
        ).fetchall()
    finally:
        conn.close()
    if subnet is not None:
        rows = [r for r in rows if ip_in_subnet(r["ip"], subnet)]
    return [format_device_row(r) for r in rows]


@app.get("/api/scans")
def list_scans():
    conn = db()
    try:
        rows = conn.execute("SELECT * FROM scans ORDER BY started_at DESC LIMIT 50").fetchall()
    finally:
        conn.close()
    out = []
    for r in rows:
        d = dict(r)
        d["stage_results"] = _load_json(d.get("stage_results"), {})
        out.append(d)
    return out


@app.delete("/api/scans")
def clear_scans():
    conn = db()
    try:
        cur = conn.execute("DELETE FROM scans")
        conn.commit()
        return {"deleted": cur.rowcount}
    finally:
        conn.close()


@app.get("/api/status")
def status():
    _, subnet, _, _ = _safe_current_network()
    conn = db()
    try:
        alert_rows = conn.execute(
            "SELECT ip FROM device_alerts WHERE acknowledged=0 AND resolution='open'"
        ).fetchall()
    finally:
        conn.close()
    unack = sum(1 for r in alert_rows if subnet is None or ip_in_subnet(r["ip"], subnet))
    return {
        **scan_state,
        "monitor": dict(monitor_state),
        "unacknowledged_alerts": unack,
    }


@app.post("/api/monitor")
def toggle_monitor(payload: MonitorToggle):
    monitor_state["enabled"] = bool(payload.enabled)
    if not monitor_state["enabled"]:
        monitor_cancel_event.set()
    return dict(monitor_state)


@app.post("/api/scan")
async def start_scan(background_tasks: BackgroundTasks):
    if scan_state["running"] or scan_lock.locked():
        raise HTTPException(409, "A scan is already running")
    scan_id = str(uuid.uuid4())
    monitor_cancel_event.set()

    async def runner():
        async with scan_lock:
            async with probe_lock:
                await do_scan(scan_id)

    background_tasks.add_task(runner)
    return {"scan_id": scan_id, "status": "started"}


@app.post("/api/scan/cancel")
async def cancel_scan():
    if not scan_state["running"]:
        return {"cancelled": False, "message": "No scan running"}
    scan_state["cancel_requested"] = True
    cancel_event.set()
    return {"cancelled": True}


@app.get("/api/topology")
def topology():
    iface, subnet, gw_ip, local_host = _safe_current_network()
    conn = db()
    try:
        rows = conn.execute(
            "SELECT * FROM devices WHERE is_local=0 ORDER BY is_gateway DESC, ip ASC"
        ).fetchall()
    finally:
        conn.close()
    if subnet is not None:
        rows = [r for r in rows if ip_in_subnet(r["ip"], subnet)]

    formatted = [format_device_row(r) for r in rows]
    gateway_dev = next((d for d in formatted if d["is_gateway"] or (gw_ip and d["ip"] == gw_ip)), None)

    nodes = []
    edges = []

    if gateway_dev:
        gw_node_id = gateway_dev["id"]
        nodes.append(
            {
                "id": gw_node_id,
                "label": gateway_dev["display_name"],
                "ip": gateway_dev["ip"],
                "mac": gateway_dev["mac"],
                "vendor": gateway_dev["vendor"],
                "kind": "gateway",
                "device_type": "router",
                "status": gateway_dev["status"],
                "trust_status": gateway_dev["trust_status"],
                "is_new": gateway_dev["is_new"],
                "ports": gateway_dev["ports"],
                "sources": gateway_dev["sources"],
            }
        )
    else:
        gw_node_id = "gateway"
        nodes.append(
            {
                "id": gw_node_id,
                "label": "Gateway",
                "ip": gw_ip,
                "mac": None,
                "vendor": None,
                "kind": "gateway",
                "device_type": "router",
                "status": "unknown",
                "trust_status": "unknown",
                "is_new": False,
                "ports": [],
                "sources": [],
            }
        )

    for d in formatted:
        if gateway_dev and d["id"] == gateway_dev["id"]:
            continue
        nodes.append(
            {
                "id": d["id"],
                "label": d["display_name"],
                "ip": d["ip"],
                "mac": d["mac"],
                "vendor": d["vendor"],
                "kind": "device",
                "device_type": d["device_type"],
                "status": d["status"],
                "trust_status": d["trust_status"],
                "is_new": d["is_new"],
                "ports": d["ports"],
                "sources": d["sources"],
            }
        )
        edges.append({"from": gw_node_id, "to": d["id"], "inferred": True})

    return {
        "subnet": str(subnet) if subnet else None,
        "interface": iface,
        "gateway": gw_ip,
        "local_host": local_host,
        "nodes": nodes,
        "edges": edges,
        "relationship_note": (
            f"Logical subnet membership ({subnet}). Links indicate shared IPv4 subnet reachability via the gateway."
            if subnet
            else "Logical subnet membership only."
        ),
    }


def _find_device(conn: sqlite3.Connection, device_ref: str) -> Optional[sqlite3.Row]:
    row = conn.execute("SELECT * FROM devices WHERE id=? AND is_local=0", (device_ref,)).fetchone()
    if row:
        return row
    return conn.execute(
        "SELECT * FROM devices WHERE ip=? AND is_local=0 ORDER BY last_seen DESC LIMIT 1",
        (device_ref,),
    ).fetchone()


@app.get("/api/device/{device_ref}")
def device_detail(device_ref: str):
    if len(device_ref) > 128:
        raise HTTPException(400, "Invalid device identifier")
    conn = db()
    try:
        row = _find_device(conn, device_ref)
        if not row:
            raise HTTPException(404, "Device not found; run a scan first")
        events = conn.execute(
            "SELECT id, scan_id, event_type, details, created_at FROM device_events WHERE device_id=? ORDER BY created_at DESC, id DESC LIMIT 40",
            (row["id"],),
        ).fetchall()
    finally:
        conn.close()
    res = format_device_row(row)
    res["events"] = [dict(e) for e in events]
    return res


@app.patch("/api/device/{device_ref}")
def update_device(device_ref: str, payload: DeviceUpdate):
    if len(device_ref) > 128:
        raise HTTPException(400, "Invalid device identifier")
    conn = db()
    try:
        conn.execute("BEGIN")
        row = _find_device(conn, device_ref)
        if not row:
            raise HTTPException(404, "Device not found")

        updates = []
        params = []
        stamp = now()

        if payload.custom_name is not None:
            clean_name = payload.custom_name.strip() or None
            updates.append("custom_name=?")
            params.append(clean_name)

        new_trust = payload.trust_status if payload.trust_status is not None else row["trust_status"]
        if payload.trust_status is not None and payload.trust_status != row["trust_status"]:
            updates.append("trust_status=?")
            params.append(payload.trust_status)
            _record_event(
                conn,
                row["id"],
                "trust_changed",
                f"Trust status changed from {row['trust_status']} to {payload.trust_status}",
                stamp,
                None,
            )

        if payload.device_type is not None:
            updates.append("device_type=?")
            params.append(payload.device_type)

        if payload.notes is not None:
            updates.append("notes=?")
            params.append(payload.notes.strip())

        if updates:
            params.append(row["id"])
            conn.execute(f"UPDATE devices SET {', '.join(updates)} WHERE id=?", params)

        updated = conn.execute("SELECT * FROM devices WHERE id=?", (row["id"],)).fetchone()
        mac = normalize_mac(updated["mac"])
        if mac and new_trust == "trusted":
            display = updated["custom_name"] or updated["hostname"] or updated["vendor"] or updated["ip"]
            conn.execute(
                """INSERT INTO trusted_devices(
                    mac, custom_name, hostname, vendor, device_type, notes,
                    last_known_ip, saved_at, last_connected_at, auto_reconnect_count
                ) VALUES(?,?,?,?,?,?,?,?,?,0)
                ON CONFLICT(mac) DO UPDATE SET
                    custom_name=excluded.custom_name,
                    hostname=COALESCE(excluded.hostname, trusted_devices.hostname),
                    vendor=COALESCE(excluded.vendor, trusted_devices.vendor),
                    device_type=excluded.device_type,
                    notes=excluded.notes,
                    last_known_ip=excluded.last_known_ip""",
                (
                    mac,
                    display,
                    updated["hostname"],
                    updated["vendor"],
                    updated["device_type"] or "unknown",
                    updated["notes"] or "",
                    updated["ip"],
                    stamp,
                    updated["last_online_at"] or stamp,
                ),
            )
            conn.execute(
                "UPDATE device_alerts SET acknowledged=1, acknowledged_at=?, resolution='trusted' WHERE device_id=? AND resolution='open'",
                (stamp, updated["id"]),
            )
        elif mac and new_trust != "trusted":
            conn.execute("DELETE FROM trusted_devices WHERE mac=?", (mac,))

        events = conn.execute(
            "SELECT id, scan_id, event_type, details, created_at FROM device_events WHERE device_id=? ORDER BY created_at DESC, id DESC LIMIT 40",
            (row["id"],),
        ).fetchall()
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    res = format_device_row(updated)
    res["events"] = [dict(e) for e in events]
    return res


@app.get("/api/trusted-devices")
def list_trusted_devices():
    _, subnet, _, _ = _safe_current_network()
    conn = db()
    try:
        trusted_rows = conn.execute(
            "SELECT * FROM trusted_devices ORDER BY custom_name ASC, saved_at DESC"
        ).fetchall()
        dev_rows = conn.execute("SELECT * FROM devices WHERE is_local=0").fetchall()
    finally:
        conn.close()

    by_mac: dict[str, list[sqlite3.Row]] = {}
    for d in dev_rows:
        m = normalize_mac(d["mac"])
        if m:
            by_mac.setdefault(m, []).append(d)

    out = []
    for t in trusted_rows:
        matches = [d for d in by_mac.get(t["mac"], []) if subnet is None or ip_in_subnet(d["ip"], subnet)]
        active = next((d for d in matches if d["status"] == "online"), matches[0] if matches else None)
        out.append(
            {
                "mac": t["mac"],
                "custom_name": t["custom_name"],
                "hostname": (active["hostname"] if active and active["hostname"] else t["hostname"]),
                "vendor": (active["vendor"] if active and active["vendor"] else t["vendor"]),
                "device_type": t["device_type"],
                "notes": t["notes"],
                "last_known_ip": active["ip"] if active else t["last_known_ip"],
                "saved_at": t["saved_at"],
                "last_connected_at": active["last_online_at"] if active else t["last_connected_at"],
                "auto_reconnect_count": int(t["auto_reconnect_count"] or 0),
                "is_connected": bool(active and active["status"] == "online"),
                "current_status": active["status"] if active else "offline",
            }
        )
    return out


@app.post("/api/trusted-devices")
def add_trusted_device(payload: TrustedDeviceCreate):
    mac = normalize_mac(payload.mac)
    if not mac or not is_valid_unicast_mac(mac):
        raise HTTPException(400, "Invalid unicast MAC address")
    stamp = now()
    conn = db()
    try:
        conn.execute("BEGIN")
        conn.execute(
            """INSERT INTO trusted_devices(
                mac, custom_name, hostname, vendor, device_type, notes,
                last_known_ip, saved_at, last_connected_at, auto_reconnect_count
            ) VALUES(?,?,?,?,?,?,?,?,?,0)
            ON CONFLICT(mac) DO UPDATE SET
                custom_name=excluded.custom_name,
                device_type=excluded.device_type,
                notes=excluded.notes,
                hostname=COALESCE(excluded.hostname, trusted_devices.hostname),
                vendor=COALESCE(excluded.vendor, trusted_devices.vendor),
                last_known_ip=COALESCE(excluded.last_known_ip, trusted_devices.last_known_ip)""",
            (
                mac,
                payload.custom_name.strip(),
                payload.hostname,
                payload.vendor or lookup_mac_vendor(mac),
                payload.device_type,
                payload.notes.strip(),
                payload.last_known_ip,
                stamp,
                None,
            ),
        )
        conn.execute(
            "UPDATE devices SET trust_status='trusted', custom_name=?, device_type=?, notes=?, is_new=0 WHERE lower(mac)=?",
            (payload.custom_name.strip(), payload.device_type, payload.notes.strip(), mac),
        )
        conn.execute(
            "UPDATE device_alerts SET acknowledged=1, acknowledged_at=?, resolution='trusted' WHERE lower(mac)=? AND resolution='open'",
            (stamp, mac),
        )
        row = conn.execute("SELECT * FROM trusted_devices WHERE mac=?", (mac,)).fetchone()
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return dict(row)


@app.delete("/api/trusted-devices/{mac}")
def remove_trusted_device(mac: str):
    norm = normalize_mac(mac)
    if not norm:
        raise HTTPException(400, "Invalid MAC address")
    conn = db()
    try:
        conn.execute("BEGIN")
        conn.execute("DELETE FROM trusted_devices WHERE mac=?", (norm,))
        conn.execute("UPDATE devices SET trust_status='unknown' WHERE lower(mac)=?", (norm,))
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {"removed": norm}


@app.get("/api/alerts")
def list_alerts():
    _, subnet, _, _ = _safe_current_network()
    conn = db()
    try:
        rows = conn.execute("SELECT * FROM device_alerts ORDER BY created_at DESC LIMIT 100").fetchall()
    finally:
        conn.close()
    if subnet is not None:
        rows = [r for r in rows if ip_in_subnet(r["ip"], subnet)]
    return [
        {
            **dict(r),
            "acknowledged": bool(r["acknowledged"]),
        }
        for r in rows
    ]


@app.patch("/api/alerts/{alert_id}")
def resolve_alert(alert_id: str, payload: AlertUpdate):
    stamp = now()
    conn = db()
    try:
        conn.execute("BEGIN")
        alert = conn.execute("SELECT * FROM device_alerts WHERE id=?", (alert_id,)).fetchone()
        if not alert:
            raise HTTPException(404, "Alert not found")

        resolution_map = {
            "acknowledge": "dismissed",
            "dismiss": "dismissed",
            "trust": "trusted",
            "ignore": "ignored",
        }
        resolution = resolution_map[payload.action]
        conn.execute(
            "UPDATE device_alerts SET acknowledged=1, acknowledged_at=?, resolution=? WHERE id=?",
            (stamp, resolution, alert_id),
        )

        if payload.action == "trust":
            dev = conn.execute("SELECT * FROM devices WHERE id=?", (alert["device_id"],)).fetchone()
            name = (
                (payload.custom_name or "").strip()
                or (dev["custom_name"] if dev else None)
                or (dev["hostname"] if dev else None)
                or alert["hostname"]
                or alert["vendor"]
                or alert["ip"]
            )
            dtype = payload.device_type or (dev["device_type"] if dev else alert["device_type"]) or "unknown"
            notes = (payload.notes or "").strip()
            if dev:
                conn.execute(
                    "UPDATE devices SET trust_status='trusted', custom_name=?, device_type=?, notes=?, is_new=0 WHERE id=?",
                    (name, dtype, notes, dev["id"]),
                )
            mac = normalize_mac(alert["mac"])
            if mac:
                conn.execute(
                    """INSERT INTO trusted_devices(
                        mac, custom_name, hostname, vendor, device_type, notes,
                        last_known_ip, saved_at, last_connected_at, auto_reconnect_count
                    ) VALUES(?,?,?,?,?,?,?,?,?,0)
                    ON CONFLICT(mac) DO UPDATE SET
                        custom_name=excluded.custom_name,
                        device_type=excluded.device_type,
                        notes=excluded.notes,
                        last_known_ip=excluded.last_known_ip""",
                    (mac, name, alert["hostname"], alert["vendor"], dtype, notes, alert["ip"], stamp, stamp),
                )
        elif payload.action == "ignore":
            conn.execute(
                "UPDATE devices SET trust_status='ignored', is_new=0 WHERE id=?",
                (alert["device_id"],),
            )

        updated = conn.execute("SELECT * FROM device_alerts WHERE id=?", (alert_id,)).fetchone()
        conn.commit()
    except HTTPException:
        conn.rollback()
        raise
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()
    return {**dict(updated), "acknowledged": bool(updated["acknowledged"])}


@app.post("/api/alerts/acknowledge-all")
def acknowledge_all_alerts():
    _, subnet, _, _ = _safe_current_network()
    stamp = now()
    conn = db()
    try:
        rows = conn.execute(
            "SELECT id, ip FROM device_alerts WHERE acknowledged=0 AND resolution='open'"
        ).fetchall()
        ids = [r["id"] for r in rows if subnet is None or ip_in_subnet(r["ip"], subnet)]
        for aid in ids:
            conn.execute(
                "UPDATE device_alerts SET acknowledged=1, acknowledged_at=?, resolution='dismissed' WHERE id=?",
                (stamp, aid),
            )
        conn.commit()
        return {"acknowledged": len(ids)}
    finally:
        conn.close()


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=HOST, port=PORT)