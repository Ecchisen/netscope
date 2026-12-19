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

DB_PATH = os.getenv("NETSCOPE_DB", "/data/netscope.db")
HOST = os.getenv("NETSCOPE_HOST", "127.0.0.1")
PORT = int(os.getenv("NETSCOPE_PORT", "5051"))
CONFIG_CIDR = os.getenv("NETSCOPE_ALLOWED_CIDR", "").strip()
CONFIG_INTERFACE = os.getenv("NETSCOPE_INTERFACE", "").strip()
SCAN_TIMEOUT = int(os.getenv("NETSCOPE_SCAN_TIMEOUT", "90"))
MONITOR_ENABLED_DEFAULT = (
    os.getenv("NETSCOPE_LIVE_MONITOR", "true").strip().lower() not in ("0", "false", "no")
)
MONITOR_INTERVAL = max(5, int(os.getenv("NETSCOPE_MONITOR_INTERVAL", "15")))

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

app = FastAPI(title="NetScope API", version="1.2.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://127.0.0.1:5050", "http://localhost:5050"],
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["*"],
)


def empty_stages():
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
    "last_check_at": None,
    "last_duration_seconds": None,
    "last_online_count": None,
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


class MonitorToggle(BaseModel):
    enabled: bool


def db():
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=15.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA busy_timeout=5000")
    conn.execute("PRAGMA foreign_keys=ON")
    return conn


def _table_columns(conn: sqlite3.Connection, table: str) -> set[str]:
    return {row["name"] for row in conn.execute(f"PRAGMA table_info({table})").fetchall()}


def init_db():
    conn = db()
    try:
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
                sources TEXT NOT NULL DEFAULT '[]',
                ports TEXT NOT NULL DEFAULT '[]',
                services TEXT NOT NULL DEFAULT '[]',
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                last_scan_id TEXT NOT NULL
            )"""
        )
        conn.execute(
            """CREATE TABLE IF NOT EXISTS scans (
                id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                subnet TEXT,
                interface TEXT,
                status TEXT NOT NULL,
                device_count INTEGER DEFAULT 0,
                error TEXT
            )"""
        )

        applied = {
            r["version"]
            for r in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }

        if 1 not in applied:
            dev_cols = _table_columns(conn, "devices")
            device_migrations = [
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
            conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_mac ON devices(mac)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_ip ON devices(ip)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_devices_status ON devices(status)")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_started_at ON scans(started_at DESC)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_device_events_device_id ON device_events(device_id, created_at DESC)"
            )

            conn.execute(
                "UPDATE devices SET last_online_at = COALESCE(last_online_at, last_seen)"
            )
            conn.execute(
                "UPDATE devices SET first_scan_id = COALESCE(first_scan_id, last_scan_id)"
            )
            latest_scan = conn.execute(
                "SELECT id FROM scans WHERE status IN ('completed', 'partial') ORDER BY started_at DESC LIMIT 1"
            ).fetchone()
            if latest_scan:
                conn.execute(
                    "UPDATE devices SET status = CASE WHEN last_scan_id = ? THEN 'online' ELSE 'offline' END",
                    (latest_scan["id"],),
                )

            conn.execute(
                "INSERT INTO schema_migrations(version, applied_at, description) VALUES(?,?,?)",
                (1, now(), "Add device intelligence, trust, history, events, and stage tracking"),
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def is_virtual_interface(name: str) -> bool:
    return any(name == p or name.startswith(p) for p in VIRTUAL_IFACE_PREFIXES)


def load_oui_database():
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
    if not mac or not MAC_RE.match(mac):
        return None
    db_map = load_oui_database()
    prefix = mac.replace(":", "").upper()[:6]
    return db_map.get(prefix)


def is_valid_unicast_mac(mac: Optional[str]) -> bool:
    if not mac or not MAC_RE.match(mac):
        return False
    low = mac.lower()
    return low not in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff")


def run_cmd(args, timeout=25, cancel_evt: Optional[threading.Event] = None):
    try:
        proc = subprocess.Popen(
            args,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except FileNotFoundError as e:
        return "", str(e), 127

    deadline = time.monotonic() + timeout
    while True:
        if cancel_evt is not None and cancel_evt.is_set():
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
            return out or "", "Cancelled", 130

        rc = proc.poll()
        if rc is not None:
            out, err = proc.communicate()
            return out or "", err or "", rc

        if time.monotonic() > deadline:
            proc.terminate()
            try:
                out, err = proc.communicate(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                out, err = proc.communicate()
            return out or "", f"Command timed out after {timeout}s", 124

        time.sleep(0.15)


def validate_interface_name(name: str):
    if not name:
        return
    try:
        ipaddress.ip_interface(name)
        raise RuntimeError(
            f"Invalid NETSCOPE_INTERFACE '{name}': expected a Linux interface name (e.g. enp7s0), not an IP or CIDR."
        )
    except ValueError:
        pass
    if not IFACE_NAME_RE.match(name):
        raise RuntimeError(f"Invalid interface name '{name}'.")
    if name == "lo":
        raise RuntimeError("Loopback interface 'lo' cannot be scanned.")
    _, err, rc = run_cmd(["ip", "-o", "link", "show", "dev", name], 5)
    if rc != 0:
        raise RuntimeError(f"Network interface '{name}' not found: {err.strip()}")


def list_host_interfaces() -> list[dict]:
    link_out, _, link_rc = run_cmd(["ip", "-o", "link", "show"], 5)
    addr_out, _, _ = run_cmd(["ip", "-o", "-4", "addr", "show"], 5)

    mac_by_iface: dict[str, str] = {}
    state_by_iface: dict[str, str] = {}
    order: list[str] = []

    if link_rc == 0:
        for line in link_out.splitlines():
            m = re.match(r"^\d+:\s+([^:@]+)(?:@[^:]+)?:\s+.*?state\s+(\S+)", line)
            if not m:
                continue
            iface = m.group(1).strip()
            state_by_iface[iface] = m.group(2).upper()
            order.append(iface)
            mac_m = re.search(r"\blink/ether\s+([0-9a-fA-F:]{17})", line)
            if mac_m:
                mac_by_iface[iface] = mac_m.group(1).lower()

    ips_by_iface: dict[str, list[str]] = {}
    for line in addr_out.splitlines():
        m = re.match(r"^\d+:\s+(\S+)\s+inet\s+(\d+\.\d+\.\d+\.\d+/\d+)", line)
        if m:
            iface = m.group(1).split("@")[0]
            ips_by_iface.setdefault(iface, []).append(m.group(2))

    interfaces = []
    for iface in order:
        mac = mac_by_iface.get(iface)
        interfaces.append(
            {
                "interface": iface,
                "mac": mac,
                "vendor": lookup_mac_vendor(mac),
                "state": state_by_iface.get(iface, "UNKNOWN"),
                "cidrs": ips_by_iface.get(iface, []),
                "virtual": is_virtual_interface(iface),
            }
        )
    return interfaces


def default_interface():
    if CONFIG_INTERFACE:
        validate_interface_name(CONFIG_INTERFACE)
        return CONFIG_INTERFACE

    out, _, rc = run_cmd(["ip", "-o", "-4", "route", "show", "default"], 5)
    if rc == 0:
        for line in out.splitlines():
            m = re.search(r"\bdev\s+(\S+)", line)
            if m and not is_virtual_interface(m.group(1)):
                return m.group(1)

    for info in list_host_interfaces():
        if not info["virtual"] and info["cidrs"]:
            return info["interface"]

    for info in list_host_interfaces():
        if not info["virtual"]:
            return info["interface"]

    raise RuntimeError("Could not detect a physical network interface. Set NETSCOPE_INTERFACE.")


def interface_networks(iface: str) -> list[ipaddress.IPv4Interface]:
    out, err, rc = run_cmd(["ip", "-o", "-4", "addr", "show", "dev", iface], 5)
    if rc != 0:
        raise RuntimeError(f"Cannot read IPv4 address for {iface}: {err.strip()}")
    ifaces = []
    for m in re.finditer(r"\binet\s+(\d+\.\d+\.\d+\.\d+/\d+)", out):
        ifaces.append(ipaddress.ip_interface(m.group(1)))
    if not ifaces:
        raise RuntimeError(f"No IPv4 address found on interface {iface}")
    return ifaces


def scan_network():
    iface = default_interface()
    host_ifaces = interface_networks(iface)
    primary_network = host_ifaces[0].network

    if CONFIG_CIDR:
        try:
            allowed = ipaddress.ip_network(CONFIG_CIDR, strict=False)
        except ValueError as e:
            raise RuntimeError(f"Invalid NETSCOPE_ALLOWED_CIDR '{CONFIG_CIDR}': {e}")
        if allowed.version != 4:
            raise RuntimeError("Only IPv4 subnets are supported.")
        if not any(allowed.subnet_of(net.network) for net in host_ifaces):
            raise RuntimeError(
                f"Configured subnet {allowed} is not contained in {iface}'s connected network {primary_network}. "
                "Set a valid NETSCOPE_ALLOWED_CIDR or check your interface."
            )
    else:
        allowed = primary_network

    if allowed.num_addresses > 1024:
        raise RuntimeError("Subnet is larger than 1024 addresses. Narrow NETSCOPE_ALLOWED_CIDR.")
    return iface, allowed


def gateway_for(iface: str, subnet: Optional[ipaddress.IPv4Network] = None) -> Optional[str]:
    out, _, rc = run_cmd(["ip", "-4", "route", "show", "default", "dev", iface], 5)
    if rc == 0:
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", out)
        if m:
            if subnet is None or ipaddress.ip_address(m.group(1)) in subnet:
                return m.group(1)

    out, _, rc = run_cmd(["ip", "-4", "route", "show", "default"], 5)
    if rc == 0:
        for m in re.finditer(r"default via (\d+\.\d+\.\d+\.\d+)\s+dev\s+(\S+)", out):
            gw_ip, dev = m.group(1), m.group(2)
            if is_virtual_interface(dev):
                continue
            if subnet is None or ipaddress.ip_address(gw_ip) in subnet:
                return gw_ip
    return None


def detect_local_host(selected_iface: str, subnet: ipaddress.IPv4Network) -> dict:
    all_ifaces = list_host_interfaces()
    subnet_interfaces = []
    local_ips: set[str] = set()
    local_macs: set[str] = set()

    for info in all_ifaces:
        if info["virtual"] and info["interface"] != selected_iface:
            continue
        for cidr in info["cidrs"]:
            ip_obj = ipaddress.ip_interface(cidr)
            local_ips.add(str(ip_obj.ip))
            if info["mac"]:
                local_macs.add(info["mac"].lower())
            if ip_obj.ip in subnet:
                subnet_interfaces.append(
                    {
                        "interface": info["interface"],
                        "ip": str(ip_obj.ip),
                        "cidr": cidr,
                        "mac": info["mac"],
                        "vendor": info["vendor"],
                        "state": info["state"],
                        "selected": info["interface"] == selected_iface,
                    }
                )

    subnet_interfaces.sort(key=lambda x: (not x["selected"], x["interface"], x["ip"]))
    primary = subnet_interfaces[0] if subnet_interfaces else None

    return {
        "hostname": socket.gethostname(),
        "label": "This device",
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
        ["arp-scan", "--interface", iface, "--retry=1", "--plain", "--ignoredups", str(subnet)],
        timeout=min(SCAN_TIMEOUT, 40),
        cancel_evt=evt,
    )
    for line in out.splitlines():
        m = re.match(r"^(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F:]{17})\s*(.*)$", line.strip())
        if m:
            mac = m.group(2).lower()
            raw_vendor = m.group(3).strip()
            if raw_vendor.startswith("(Unknown"):
                raw_vendor = ""
            vendor = raw_vendor or lookup_mac_vendor(mac)
            found.append(
                {
                    "ip": m.group(1),
                    "mac": mac,
                    "vendor": vendor,
                    "source": "ARP",
                }
            )
    err_msg = err.strip() if rc and err.strip() else (f"arp-scan exited with code {rc}" if rc else None)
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
        timeout=min(SCAN_TIMEOUT, 20 if fast else 60),
        cancel_evt=evt,
    )
    current = None
    for line in out.splitlines():
        m = re.search(
            r"Nmap scan report for (?:([^\s()]+) \()?(\d{1,3}(?:\.\d{1,3}){3})\)?",
            line,
        )
        if m:
            hostname = m.group(1).strip() if m.group(1) else None
            if hostname and hostname == m.group(2):
                hostname = None
            current = {
                "ip": m.group(2),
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
    err_msg = err.strip() if rc and err.strip() else (f"nmap exited with code {rc}" if rc else None)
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


def fetch_upnp_description(location: Optional[str], expected_ip: str, subnet: ipaddress.IPv4Network) -> dict:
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
        req = urllib.request.Request(location, headers={"User-Agent": "NetScope/1.2"})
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


def upnp_discovery(subnet: ipaddress.IPv4Network, timeout=3):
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
                try:
                    if ipaddress.ip_address(ip) not in subnet:
                        continue
                except ValueError:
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


def mdns_discovery(subnet: ipaddress.IPv4Network, timeout=4):
    try:
        from zeroconf import ServiceBrowser, ServiceListener, Zeroconf

        class Listener(ServiceListener):
            def __init__(self):
                self.items = []

            def add_service(self, zc, service_type, name):
                if cancel_event.is_set():
                    return
                info = zc.get_service_info(service_type, name, timeout=900)
                if not info:
                    return
                addresses = []
                for raw in info.addresses:
                    if len(raw) == 4:
                        try:
                            ip_s = socket.inet_ntoa(raw)
                            if ipaddress.ip_address(ip_s) in subnet:
                                addresses.append(ip_s)
                        except (OSError, ValueError):
                            pass
                if not addresses:
                    return
                props = {}
                for k, v in (info.properties or {}).items():
                    try:
                        ks = k.decode("utf-8", "ignore") if isinstance(k, bytes) else str(k)
                        vs = v.decode("utf-8", "ignore") if isinstance(v, bytes) else str(v)
                        if vs:
                            props[ks] = vs
                    except Exception:
                        pass
                server_host = (info.server or "").rstrip(".")
                hostname = server_host or None
                self.items.append(
                    {
                        "ip": addresses[0],
                        "addresses": addresses,
                        "source": "mDNS",
                        "service": service_type,
                        "name": name,
                        "hostname": hostname,
                        "port": info.port,
                        "properties": props,
                    }
                )

            def update_service(self, zc, service_type, name):
                pass

            def remove_service(self, zc, service_type, name):
                pass

        zc = Zeroconf()
        listener = Listener()
        types = [
            "_services._dns-sd._udp.local.",
            "_http._tcp.local.",
            "_ssh._tcp.local.",
            "_smb._tcp.local.",
            "_ipp._tcp.local.",
            "_printer._tcp.local.",
            "_airplay._tcp.local.",
            "_googlecast._tcp.local.",
            "_workstation._tcp.local.",
        ]
        _browsers = [ServiceBrowser(zc, t, listener) for t in types]
        end = time.time() + timeout
        while time.time() < end and not cancel_event.is_set():
            time.sleep(0.2)
        zc.close()
        return listener.items, None
    except Exception as e:
        return [], str(e)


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

    mdns_services = " ".join(m.get("service", "") + " " + m.get("name", "") for m in mdns_info).lower()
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
        for w in ("roku", "sonos", "philips hue", "espressif", "tuya", "shelly", "chromecast", "nest", "ring")
    ):
        return "iot"

    svc_names = {s.get("name", "").lower() for s in services}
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

    server = (upnp_info.get("server") or "").strip()
    if server:
        for token in ("Linux", "Windows", "Darwin", "macOS", "FreeBSD", "Android"):
            if token.lower() in server.lower():
                m = re.search(rf"({token}[^\s,;]*)", server, re.I)
                return m.group(1) if m else token

    for svc in services:
        ver = (svc.get("version") or "").lower()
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
    if status == "running":
        scan_state["current_stage"] = stage_key
    if progress is not None:
        scan_state["progress"] = progress


def apply_presence_update(
    subnet: ipaddress.IPv4Network,
    gateway_ip: Optional[str],
    local_host: dict,
    discoveries: list[dict],
) -> int:
    local_ips = set(local_host.get("all_ips", []))
    local_macs = {m.lower() for m in local_host.get("all_macs", []) if m}

    observed: dict[str, dict] = {}
    for item in discoveries:
        ip = item.get("ip")
        if not ip:
            continue
        try:
            if ipaddress.ip_address(ip) not in subnet:
                continue
        except ValueError:
            continue
        mac = (item.get("mac") or "").lower() or None
        if ip in local_ips or (mac and mac in local_macs):
            continue
        d = observed.setdefault(
            ip,
            {"ip": ip, "mac": mac, "vendor": item.get("vendor"), "source": item.get("source", "ARP")},
        )
        if mac and not d["mac"]:
            d["mac"] = mac
        if item.get("vendor") and not d["vendor"]:
            d["vendor"] = item["vendor"]
        if not d["vendor"] and d["mac"]:
            d["vendor"] = lookup_mac_vendor(d["mac"])

    stamp = now()
    online_count = 0
    seen_ids: set[str] = set()

    conn = db()
    try:
        conn.execute("BEGIN")

        if local_ips or local_macs:
            for r in conn.execute("SELECT id, ip, mac FROM devices").fetchall():
                rmac = (r["mac"] or "").lower()
                if r["ip"] in local_ips or (rmac and rmac in local_macs):
                    conn.execute("DELETE FROM devices WHERE id=?", (r["id"],))

        for ip, d in observed.items():
            mac = d["mac"]
            existing = None
            if is_valid_unicast_mac(mac):
                existing = conn.execute(
                    "SELECT * FROM devices WHERE LOWER(mac)=LOWER(?) AND is_local=0",
                    (mac,),
                ).fetchone()
            if existing is None:
                cand = conn.execute(
                    "SELECT * FROM devices WHERE ip=? AND is_local=0 ORDER BY last_seen DESC LIMIT 1",
                    (ip,),
                ).fetchone()
                if cand is not None:
                    cand_mac = (cand["mac"] or "").lower()
                    if not cand_mac or not mac or cand_mac == mac:
                        existing = cand

            is_gw = 1 if (gateway_ip and ip == gateway_ip) else 0

            if existing is not None:
                dev_id = existing["id"]
                prev_ips = json.loads(existing["previous_ips"] or "[]")
                prev_macs = json.loads(existing["previous_macs"] or "[]")
                old_status = existing["status"] or "offline"

                if existing["ip"] != ip:
                    if existing["ip"] not in prev_ips:
                        prev_ips.append(existing["ip"])
                    conn.execute(
                        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                        (dev_id, None, "ip_changed", f"IP changed from {existing['ip']} to {ip}", stamp),
                    )
                if existing["mac"] and mac and existing["mac"].lower() != mac.lower():
                    if existing["mac"].lower() not in prev_macs:
                        prev_macs.append(existing["mac"].lower())
                    conn.execute(
                        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                        (dev_id, None, "mac_changed", f"MAC changed from {existing['mac']} to {mac}", stamp),
                    )
                if old_status != "online":
                    conn.execute(
                        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                        (dev_id, None, "online", f"Device came online at {ip}", stamp),
                    )

                conn.execute(
                    """UPDATE devices SET
                        ip=?, mac=COALESCE(?, mac), vendor=COALESCE(?, vendor),
                        status='online', last_online_at=?, missed_scans=0,
                        is_gateway=CASE WHEN ?=1 THEN 1 ELSE is_gateway END,
                        device_type=CASE WHEN ?=1 THEN 'router' ELSE device_type END,
                        previous_ips=?, previous_macs=?, last_seen=?
                    WHERE id=?""",
                    (
                        ip,
                        mac,
                        d["vendor"],
                        stamp,
                        is_gw,
                        is_gw,
                        json.dumps(prev_ips),
                        json.dumps(prev_macs),
                        stamp,
                        dev_id,
                    ),
                )
            else:
                dev_id = f"mac:{mac}" if is_valid_unicast_mac(mac) else f"ip:{ip}"
                if conn.execute("SELECT 1 FROM devices WHERE id=?", (dev_id,)).fetchone():
                    dev_id = f"{dev_id}:{uuid.uuid4().hex[:6]}"
                conn.execute(
                    """INSERT INTO devices (
                        id, ip, mac, vendor, hostname, sources, ports, services,
                        first_seen, last_seen, last_scan_id, first_scan_id,
                        device_type, os_guess, status, last_online_at, missed_scans,
                        custom_name, trust_status, notes, is_gateway, is_local, is_new,
                        upnp_info, mdns_info, previous_ips, previous_macs
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        dev_id,
                        ip,
                        mac,
                        d["vendor"],
                        None,
                        json.dumps([d["source"]]),
                        "[]",
                        "[]",
                        stamp,
                        stamp,
                        "live-monitor",
                        "live-monitor",
                        "router" if is_gw else "unknown",
                        None,
                        "online",
                        stamp,
                        0,
                        None,
                        "unknown",
                        "",
                        is_gw,
                        0,
                        1,
                        "{}",
                        "[]",
                        "[]",
                        "[]",
                    ),
                )
                conn.execute(
                    "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                    (dev_id, None, "discovered", f"Live monitor discovered host at {ip}", stamp),
                )

            seen_ids.add(dev_id)
            online_count += 1

        # Update absent devices smoothly without wiping their deep scan info or is_new flag
        for row in conn.execute("SELECT id, status, missed_scans FROM devices WHERE is_local=0").fetchall():
            if row["id"] in seen_ids:
                continue
            missed = int(row["missed_scans"] or 0) + 1
            new_status = "not_recently_seen" if missed == 1 else "offline"
            if row["status"] != "offline" and new_status == "offline":
                conn.execute(
                    "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                    (row["id"], None, "offline", f"Device unreachable for {missed} consecutive live checks", stamp),
                )
            conn.execute(
                "UPDATE devices SET status=?, missed_scans=? WHERE id=?",
                (new_status, missed, row["id"]),
            )

        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return online_count


def run_presence_probe_sync() -> tuple[int, float]:
    t0 = time.monotonic()
    iface, subnet = scan_network()
    gateway_ip = gateway_for(iface, subnet)
    local_host = detect_local_host(iface, subnet)

    items, err = arp_discovery(iface, subnet, cancel_evt=monitor_cancel_event)
    if monitor_cancel_event.is_set():
        return 0, time.monotonic() - t0
    if err and not items:
        items, nmap_err = nmap_discovery(subnet, fast=True, cancel_evt=monitor_cancel_event)
        if monitor_cancel_event.is_set():
            return 0, time.monotonic() - t0
        if nmap_err and not items:
            raise RuntimeError(f"ARP: {err}; Nmap: {nmap_err}")

    online_count = apply_presence_update(subnet, gateway_ip, local_host, items)
    return online_count, time.monotonic() - t0


async def live_monitor_loop():
    # Give startup a moment to finish before first probe
    await asyncio.sleep(2)
    while not monitor_shutdown_event.is_set():
        if monitor_state["enabled"] and not scan_state["running"]:
            async with probe_lock:
                if monitor_state["enabled"] and not scan_state["running"]:
                    monitor_cancel_event.clear()
                    monitor_state["running"] = True
                    try:
                        online_count, dur = await asyncio.to_thread(run_presence_probe_sync)
                        if not monitor_cancel_event.is_set():
                            monitor_state["last_check_at"] = now()
                            monitor_state["last_duration_seconds"] = round(dur, 2)
                            monitor_state["last_online_count"] = online_count
                            monitor_state["error"] = None
                    except Exception as e:
                        if not monitor_cancel_event.is_set():
                            monitor_state["error"] = str(e)
                    finally:
                        monitor_state["running"] = False

        # Sleep in 1s steps so toggling or shutdown reacts promptly
        interval = max(5, int(monitor_state["interval_seconds"]))
        for _ in range(interval):
            if monitor_shutdown_event.is_set():
                break
            await asyncio.sleep(1)


def merge_and_store(
    scan_id: str,
    iface: str,
    subnet: ipaddress.IPv4Network,
    gateway_ip: Optional[str],
    local_host: dict,
    discoveries: list[dict],
    port_results: dict[str, tuple[list[int], list[dict], Optional[str]]],
    stage_results: dict,
    errors: list[str],
    scan_outcome: str,
    duration_seconds: float,
):
    local_ips = set(local_host.get("all_ips", []))
    local_macs = {m.lower() for m in local_host.get("all_macs", []) if m}

    merged: dict[str, dict] = {}
    for item in discoveries:
        ip = item.get("ip")
        if not ip:
            continue
        try:
            if ipaddress.ip_address(ip) not in subnet:
                continue
        except ValueError:
            continue

        mac = (item.get("mac") or "").lower() or None
        if ip in local_ips or (mac and mac in local_macs):
            continue

        d = merged.setdefault(
            ip,
            {
                "ip": ip,
                "mac": None,
                "vendor": None,
                "hostname": None,
                "sources": set(),
                "ports": [],
                "services": [],
                "os_guess": None,
                "upnp_info": {},
                "mdns_info": [],
            },
        )
        d["sources"].add(item.get("source", "unknown"))
        if mac and not d["mac"]:
            d["mac"] = mac
        if item.get("vendor") and not d["vendor"]:
            d["vendor"] = item["vendor"]
        if item.get("hostname") and not d["hostname"]:
            d["hostname"] = item["hostname"]
        if item.get("source") == "UPnP":
            upnp_payload = {
                "server": item.get("server"),
                "st": item.get("st"),
                "usn": item.get("usn"),
                **(item.get("upnp_desc") or {}),
            }
            d["upnp_info"] = {k: v for k, v in upnp_payload.items() if v}
            if not d["vendor"] and d["upnp_info"].get("manufacturer"):
                d["vendor"] = d["upnp_info"]["manufacturer"]
        if item.get("source") == "mDNS":
            d["mdns_info"].append(
                {
                    "service": item.get("service"),
                    "name": item.get("name"),
                    "port": item.get("port"),
                    "properties": item.get("properties") or {},
                }
            )

    if gateway_ip and ipaddress.ip_address(gateway_ip) in subnet and gateway_ip not in local_ips:
        if gateway_ip not in merged and scan_outcome in ("completed", "partial"):
            merged[gateway_ip] = {
                "ip": gateway_ip,
                "mac": None,
                "vendor": None,
                "hostname": None,
                "sources": {"Route"},
                "ports": [],
                "services": [],
                "os_guess": None,
                "upnp_info": {},
                "mdns_info": [],
            }
        elif gateway_ip in merged:
            merged[gateway_ip]["sources"].add("Route")

    for ip, d in merged.items():
        if not d["vendor"] and d["mac"]:
            d["vendor"] = lookup_mac_vendor(d["mac"])
        ports, services, nmap_os = port_results.get(ip, ([], [], None))
        d["ports"] = ports
        d["services"] = services
        d["is_gateway"] = 1 if (gateway_ip and ip == gateway_ip) else 0
        d["device_type"] = infer_device_type(
            bool(d["is_gateway"]),
            d["vendor"],
            d["hostname"],
            ports,
            services,
            d["upnp_info"],
            d["mdns_info"],
        )
        d["os_guess"] = infer_os_guess(nmap_os, services, d["upnp_info"])

    stamp = now()
    new_count = 0
    online_count = 0

    conn = db()
    try:
        conn.execute("BEGIN")

        if local_ips or local_macs:
            for r in conn.execute("SELECT id, ip, mac FROM devices").fetchall():
                rmac = (r["mac"] or "").lower()
                if r["ip"] in local_ips or (rmac and rmac in local_macs):
                    conn.execute("DELETE FROM devices WHERE id=?", (r["id"],))

        seen_device_ids: set[str] = set()

        for ip, d in merged.items():
            mac = d["mac"]
            existing = None
            if is_valid_unicast_mac(mac):
                existing = conn.execute(
                    "SELECT * FROM devices WHERE LOWER(mac)=LOWER(?) AND is_local=0",
                    (mac,),
                ).fetchone()
            if existing is None:
                candidate = conn.execute(
                    "SELECT * FROM devices WHERE ip=? AND is_local=0 ORDER BY last_seen DESC LIMIT 1",
                    (ip,),
                ).fetchone()
                if candidate is not None:
                    cand_mac = (candidate["mac"] or "").lower()
                    if not cand_mac or not mac or cand_mac == mac:
                        existing = candidate

            if existing is not None:
                dev_id = existing["id"]
                prev_ips = json.loads(existing["previous_ips"] or "[]")
                prev_macs = json.loads(existing["previous_macs"] or "[]")
                old_ports = json.loads(existing["ports"] or "[]")
                old_status = existing["status"] or "offline"

                if existing["ip"] != ip:
                    if existing["ip"] not in prev_ips:
                        prev_ips.append(existing["ip"])
                    conn.execute(
                        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                        (dev_id, scan_id, "ip_changed", f"IP changed from {existing['ip']} to {ip}", stamp),
                    )
                if existing["mac"] and mac and existing["mac"].lower() != mac.lower():
                    if existing["mac"].lower() not in prev_macs:
                        prev_macs.append(existing["mac"].lower())
                    conn.execute(
                        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                        (dev_id, scan_id, "mac_changed", f"MAC changed from {existing['mac']} to {mac}", stamp),
                    )
                if old_status != "online":
                    conn.execute(
                        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                        (dev_id, scan_id, "online", f"Device came online at {ip}", stamp),
                    )
                if sorted(old_ports) != sorted(d["ports"]):
                    conn.execute(
                        "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                        (
                            dev_id,
                            scan_id,
                            "ports_changed",
                            f"Open TCP ports updated: {d['ports'] or 'none'}",
                            stamp,
                        ),
                    )

                dev_type = (
                    existing["device_type"]
                    if existing["device_type"] not in (None, "", "unknown") and d["device_type"] == "unknown"
                    else d["device_type"]
                )
                if d["is_gateway"]:
                    dev_type = "router"

                # Preserve is_new if it was just discovered by the live monitor and never part of a full scan yet
                keep_new = 1 if existing["first_scan_id"] == "live-monitor" else 0

                conn.execute(
                    """UPDATE devices SET
                        ip=?, mac=COALESCE(?, mac), vendor=COALESCE(?, vendor),
                        hostname=COALESCE(?, hostname), sources=?, ports=?, services=?,
                        device_type=?, os_guess=COALESCE(?, os_guess),
                        status='online', last_online_at=?, missed_scans=0,
                        first_scan_id=CASE WHEN first_scan_id='live-monitor' THEN ? ELSE first_scan_id END,
                        is_gateway=?, is_local=0, is_new=?,
                        upnp_info=?, mdns_info=?, previous_ips=?, previous_macs=?,
                        last_seen=?, last_scan_id=?
                    WHERE id=?""",
                    (
                        ip,
                        mac,
                        d["vendor"],
                        d["hostname"],
                        json.dumps(sorted(d["sources"])),
                        json.dumps(d["ports"]),
                        json.dumps(d["services"]),
                        dev_type,
                        d["os_guess"],
                        stamp,
                        scan_id,
                        d["is_gateway"],
                        keep_new,
                        json.dumps(d["upnp_info"]),
                        json.dumps(d["mdns_info"]),
                        json.dumps(prev_ips),
                        json.dumps(prev_macs),
                        stamp,
                        scan_id,
                        dev_id,
                    ),
                )
                if keep_new:
                    new_count += 1
            else:
                dev_id = f"mac:{mac}" if is_valid_unicast_mac(mac) else f"ip:{ip}"
                if conn.execute("SELECT 1 FROM devices WHERE id=?", (dev_id,)).fetchone():
                    dev_id = f"{dev_id}:{uuid.uuid4().hex[:6]}"
                new_count += 1
                conn.execute(
                    """INSERT INTO devices (
                        id, ip, mac, vendor, hostname, sources, ports, services,
                        first_seen, last_seen, last_scan_id, first_scan_id,
                        device_type, os_guess, status, last_online_at, missed_scans,
                        custom_name, trust_status, notes, is_gateway, is_local, is_new,
                        upnp_info, mdns_info, previous_ips, previous_macs
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                    (
                        dev_id,
                        ip,
                        mac,
                        d["vendor"],
                        d["hostname"],
                        json.dumps(sorted(d["sources"])),
                        json.dumps(d["ports"]),
                        json.dumps(d["services"]),
                        stamp,
                        stamp,
                        scan_id,
                        scan_id,
                        d["device_type"],
                        d["os_guess"],
                        "online",
                        stamp,
                        0,
                        None,
                        "unknown",
                        "",
                        d["is_gateway"],
                        0,
                        1,
                        json.dumps(d["upnp_info"]),
                        json.dumps(d["mdns_info"]),
                        "[]",
                        "[]",
                    ),
                )
                conn.execute(
                    "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                    (dev_id, scan_id, "discovered", f"First discovered at {ip}", stamp),
                )

            seen_device_ids.add(dev_id)
            online_count += 1

        for row in conn.execute("SELECT id, status, missed_scans FROM devices WHERE is_local=0").fetchall():
            if row["id"] in seen_device_ids:
                continue
            missed = int(row["missed_scans"] or 0) + 1
            new_status = "not_recently_seen" if missed == 1 else "offline"
            if row["status"] != new_status and new_status == "offline":
                conn.execute(
                    "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                    (row["id"], scan_id, "offline", f"Device unreachable for {missed} consecutive checks", stamp),
                )
            conn.execute(
                "UPDATE devices SET status=?, missed_scans=?, is_new=0 WHERE id=?",
                (new_status, missed, row["id"]),
            )

        conn.execute(
            """UPDATE scans SET
                finished_at=?, status=?, device_count=?, new_device_count=?,
                online_count=?, duration_seconds=?, stage='database_update',
                stage_results=?, local_host_json=?, error=?
            WHERE id=?""",
            (
                stamp,
                scan_outcome,
                len(merged),
                new_count,
                online_count,
                round(duration_seconds, 2),
                json.dumps(stage_results),
                json.dumps(local_host),
                "\n".join(errors)[:4000] or None,
                scan_id,
            ),
        )
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()

    return len(merged)


async def do_scan(scan_id: str):
    started_mono = time.monotonic()
    started = now()
    errors: list[str] = []
    iface = None
    subnet = None

    try:
        # Ensure any in-flight background presence probe yields immediately
        monitor_cancel_event.set()
        async with probe_lock:
            pass

        update_stage("interface_detection", "running", "Detecting interface and subnet...", 10)
        iface, subnet = await asyncio.to_thread(scan_network)
        gateway_ip = await asyncio.to_thread(gateway_for, iface, subnet)
        local_host = await asyncio.to_thread(detect_local_host, iface, subnet)
        update_stage("interface_detection", "completed", f"{iface} · {subnet}", 15)

        with db() as conn:
            conn.execute(
                "INSERT INTO scans(id, started_at, subnet, interface, status, stage, local_host_json) VALUES(?,?,?,?,?,?,?)",
                (scan_id, started, str(subnet), iface, "running", "interface_detection", json.dumps(local_host)),
            )

        if cancel_event.is_set():
            raise InterruptedError("Scan cancelled by user")

        update_stage("arp_discovery", "running", f"Scanning ARP on {iface}...", 22)
        arp_items, arp_err = await asyncio.to_thread(arp_discovery, iface, subnet, cancel_event)
        if cancel_event.is_set():
            raise InterruptedError("Scan cancelled by user")
        if arp_err:
            errors.append(f"ARP: {arp_err}")
            update_stage("arp_discovery", "failed", arp_err, 32)
        else:
            update_stage("arp_discovery", "completed", f"{len(arp_items)} ARP responses", 32)

        update_stage("nmap_discovery", "running", f"Running Nmap host discovery on {subnet}...", 38)
        nmap_items, nmap_err = await asyncio.to_thread(nmap_discovery, subnet, False, cancel_event)
        if cancel_event.is_set():
            raise InterruptedError("Scan cancelled by user")
        if nmap_err:
            errors.append(f"Nmap discovery: {nmap_err}")
            update_stage("nmap_discovery", "failed", nmap_err, 48)
        else:
            update_stage("nmap_discovery", "completed", f"{len(nmap_items)} hosts found", 48)

        if arp_err and nmap_err:
            raise RuntimeError(f"Core host discovery failed. ARP: {arp_err}; Nmap: {nmap_err}")

        local_ips = set(local_host.get("all_ips", []))
        target_ips = sorted(
            {
                item["ip"]
                for item in (arp_items + nmap_items)
                if item.get("ip") and item["ip"] not in local_ips
            }
        )
        update_stage("port_detection", "running", f"0 / {len(target_ips)} hosts", 52)
        port_results: dict[str, tuple[list[int], list[dict], Optional[str]]] = {}
        port_errors = 0

        def scan_ports_batch():
            nonlocal port_errors
            if not target_ips:
                return
            completed_count = 0
            with ThreadPoolExecutor(max_workers=4) as pool:
                futures = {pool.submit(nmap_ports, ip): ip for ip in target_ips}
                for fut in as_completed(futures):
                    ip = futures[fut]
                    if cancel_event.is_set():
                        break
                    ports, services, nmap_os, p_err = fut.result()
                    port_results[ip] = (ports, services, nmap_os)
                    if p_err:
                        port_errors += 1
                        errors.append(f"Nmap ports {ip}: {p_err}")
                    completed_count += 1
                    pct = 52 + int((completed_count / max(1, len(target_ips))) * 20)
                    update_stage(
                        "port_detection",
                        "running",
                        f"{completed_count} / {len(target_ips)} hosts",
                        pct,
                    )

        await asyncio.to_thread(scan_ports_batch)
        if cancel_event.is_set():
            raise InterruptedError("Scan cancelled by user")
        if port_errors:
            update_stage(
                "port_detection",
                "failed" if port_errors == len(target_ips) else "completed",
                f"{len(target_ips)} hosts ({port_errors} warnings)",
                72,
            )
        else:
            update_stage("port_detection", "completed", f"{len(target_ips)} hosts scanned", 72)

        update_stage("upnp_discovery", "running", "Querying SSDP multicast...", 76)
        upnp_items, upnp_err = await asyncio.to_thread(upnp_discovery, subnet)
        if cancel_event.is_set():
            raise InterruptedError("Scan cancelled by user")
        if upnp_err:
            errors.append(f"UPnP: {upnp_err}")
            update_stage("upnp_discovery", "failed", upnp_err, 82)
        else:
            update_stage("upnp_discovery", "completed", f"{len(upnp_items)} responders", 82)

        update_stage("mdns_discovery", "running", "Listening for mDNS services...", 85)
        mdns_items, mdns_err = await asyncio.to_thread(mdns_discovery, subnet)
        if cancel_event.is_set():
            raise InterruptedError("Scan cancelled by user")
        if mdns_err:
            errors.append(f"mDNS: {mdns_err}")
            update_stage("mdns_discovery", "failed", mdns_err, 92)
        else:
            update_stage("mdns_discovery", "completed", f"{len(mdns_items)} records", 92)

        update_stage("database_update", "running", "Updating device inventory & history...", 95)

        required_failed = bool(arp_err) or bool(nmap_err)
        optional_failed = bool(upnp_err) or bool(mdns_err) or (port_errors > 0)
        scan_outcome = "partial" if (required_failed or optional_failed) else "completed"

        discoveries = arp_items + nmap_items + upnp_items + mdns_items
        duration = time.monotonic() - started_mono
        stage_snapshot = json.loads(json.dumps(scan_state["stages"]))
        stage_snapshot["database_update"]["status"] = "completed"
        stage_snapshot["database_update"]["message"] = "Saved"

        count = await asyncio.to_thread(
            merge_and_store,
            scan_id,
            iface,
            subnet,
            gateway_ip,
            local_host,
            discoveries,
            port_results,
            stage_snapshot,
            errors,
            scan_outcome,
            duration,
        )
        update_stage("database_update", "completed", f"{count} remote devices saved", 100)
        finished = now()
        monitor_state["last_check_at"] = finished
        scan_state.update(
            {
                "running": False,
                "cancel_requested": False,
                "scan_id": scan_id,
                "started_at": started,
                "finished_at": finished,
                "duration_seconds": round(duration, 2),
                "current_stage": None,
                "progress": 100,
                "last_status": scan_outcome,
                "error": "\n".join(errors) if errors else None,
            }
        )
        return count

    except InterruptedError as e:
        duration = time.monotonic() - started_mono
        finished = now()
        for st in scan_state["stages"].values():
            if st["status"] == "running":
                st["status"] = "cancelled"
                st["message"] = "Cancelled"
        with db() as conn:
            conn.execute(
                """INSERT INTO scans(id, started_at, finished_at, subnet, interface, status, duration_seconds, stage, stage_results, error)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET
                    finished_at=excluded.finished_at, status='cancelled',
                    duration_seconds=excluded.duration_seconds, stage=excluded.stage,
                    stage_results=excluded.stage_results, error=excluded.error""",
                (
                    scan_id,
                    started,
                    finished,
                    str(subnet) if subnet else None,
                    iface,
                    "cancelled",
                    round(duration, 2),
                    scan_state.get("current_stage"),
                    json.dumps(scan_state["stages"]),
                    str(e),
                ),
            )
        scan_state.update(
            {
                "running": False,
                "cancel_requested": False,
                "finished_at": finished,
                "duration_seconds": round(duration, 2),
                "current_stage": None,
                "last_status": "cancelled",
                "error": str(e),
            }
        )
    except Exception as e:
        duration = time.monotonic() - started_mono
        finished = now()
        cur = scan_state.get("current_stage")
        if cur and cur in scan_state["stages"]:
            scan_state["stages"][cur]["status"] = "failed"
            scan_state["stages"][cur]["message"] = str(e)
        with db() as conn:
            conn.execute(
                """INSERT INTO scans(id, started_at, finished_at, subnet, interface, status, duration_seconds, stage, stage_results, error)
                VALUES(?,?,?,?,?,?,?,?,?,?)
                ON CONFLICT(id) DO UPDATE SET
                    finished_at=excluded.finished_at, status='failed',
                    duration_seconds=excluded.duration_seconds, stage=excluded.stage,
                    stage_results=excluded.stage_results, error=excluded.error""",
                (
                    scan_id,
                    started,
                    finished,
                    str(subnet) if subnet else None,
                    iface,
                    "failed",
                    round(duration, 2),
                    cur,
                    json.dumps(scan_state["stages"]),
                    str(e),
                ),
            )
        scan_state.update(
            {
                "running": False,
                "cancel_requested": False,
                "finished_at": finished,
                "duration_seconds": round(duration, 2),
                "current_stage": None,
                "last_status": "failed",
                "error": str(e),
            }
        )
        raise


def format_device_row(row: sqlite3.Row) -> dict:
    d = dict(row)
    for k in ("sources", "ports", "services", "previous_ips", "previous_macs"):
        d[k] = json.loads(d.get(k) or "[]")
    for k in ("upnp_info", "mdns_info"):
        raw = d.get(k)
        try:
            d[k] = json.loads(raw) if raw else ({} if k == "upnp_info" else [])
        except json.JSONDecodeError:
            d[k] = {} if k == "upnp_info" else []
    d["is_gateway"] = bool(d.get("is_gateway"))
    d["is_local"] = bool(d.get("is_local"))
    d["is_new"] = bool(d.get("is_new"))
    d["display_name"] = (
        d.get("custom_name")
        or d.get("hostname")
        or (d.get("upnp_info") or {}).get("friendly_name")
        or d.get("vendor")
        or "Unknown device"
    )
    return d


@app.on_event("startup")
async def startup():
    global monitor_task
    init_db()
    load_oui_database()
    monitor_shutdown_event.clear()
    monitor_task = asyncio.create_task(live_monitor_loop())


@app.on_event("shutdown")
async def shutdown():
    monitor_shutdown_event.set()
    monitor_cancel_event.set()
    if monitor_task is not None:
        monitor_task.cancel()
        try:
            await monitor_task
        except asyncio.CancelledError:
            pass


@app.get("/api/health")
def health():
    db_ok = True
    try:
        with db() as conn:
            conn.execute("SELECT 1").fetchone()
    except Exception:
        db_ok = False
    return {"ok": db_ok, "app": "NetScope", "version": "1.2.0", "db_ok": db_ok}


@app.get("/api/network")
def network_info():
    try:
        iface, subnet = scan_network()
        local_host = detect_local_host(iface, subnet)
        same_subnet_ifaces = [item["interface"] for item in local_host["subnet_interfaces"]]
        return {
            "interface": iface,
            "subnet": str(subnet),
            "gateway": gateway_for(iface, subnet),
            "same_subnet_interfaces": same_subnet_ifaces,
            "local_host": local_host,
        }
    except Exception as e:
        raise HTTPException(400, str(e))


@app.get("/api/devices")
def devices():
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM devices WHERE is_local=0 ORDER BY is_gateway DESC, last_seen DESC"
        ).fetchall()
    return [format_device_row(r) for r in rows]


@app.get("/api/scans")
def scans():
    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM scans ORDER BY started_at DESC LIMIT 50"
        ).fetchall()
    out = []
    for r in rows:
        item = dict(r)
        try:
            item["stage_results"] = json.loads(item.get("stage_results") or "{}")
        except json.JSONDecodeError:
            item["stage_results"] = {}
        out.append(item)
    return out


@app.get("/api/status")
def status():
    payload = dict(scan_state)
    if scan_state["running"] and scan_state["started_at"]:
        try:
            dt = datetime.fromisoformat(scan_state["started_at"])
            elapsed = (datetime.now(timezone.utc) - dt).total_seconds()
            payload["duration_seconds"] = round(max(0.0, elapsed), 1)
        except ValueError:
            pass
    payload["monitor"] = dict(monitor_state)
    return payload


@app.post("/api/monitor")
def toggle_monitor(payload: MonitorToggle):
    monitor_state["enabled"] = payload.enabled
    if not payload.enabled:
        monitor_cancel_event.set()
    else:
        monitor_cancel_event.clear()
    return dict(monitor_state)


@app.post("/api/scan")
async def start_scan(background_tasks: BackgroundTasks):
    async with scan_lock:
        if scan_state["running"]:
            raise HTTPException(409, "A scan is already running")
        scan_id = str(uuid.uuid4())
        cancel_event.clear()
        monitor_cancel_event.set()
        scan_state.update(
            {
                "running": True,
                "cancel_requested": False,
                "scan_id": scan_id,
                "started_at": now(),
                "finished_at": None,
                "duration_seconds": 0.0,
                "current_stage": "interface_detection",
                "progress": 5,
                "stages": empty_stages(),
                "last_status": "running",
                "error": None,
            }
        )

    async def runner():
        try:
            await do_scan(scan_id)
        except Exception:
            pass

    background_tasks.add_task(runner)
    return {"accepted": True, "scan_id": scan_id}


@app.post("/api/scan/cancel")
async def cancel_scan():
    if not scan_state["running"]:
        raise HTTPException(409, "No scan is currently running")
    cancel_event.set()
    scan_state["cancel_requested"] = True
    return {"cancelling": True, "scan_id": scan_state["scan_id"]}


@app.get("/api/topology")
def topology():
    try:
        iface, subnet = scan_network()
        gw_ip = gateway_for(iface, subnet)
        local_host = detect_local_host(iface, subnet)
    except Exception:
        iface, subnet, gw_ip, local_host = None, None, None, None

    with db() as conn:
        rows = conn.execute(
            "SELECT * FROM devices WHERE is_local=0 ORDER BY is_gateway DESC, ip ASC"
        ).fetchall()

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
            f"Logical subnet membership ({subnet}). Links indicate shared IPv4 subnet reachability via the gateway, not physical switch ports or Wi-Fi AP associations."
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
    try:
        addr = ipaddress.ip_address(device_ref)
        _, subnet = scan_network()
        if addr not in subnet:
            raise HTTPException(403, "Device is outside the configured local subnet")
    except ValueError:
        pass

    with db() as conn:
        row = _find_device(conn, device_ref)
        if not row:
            raise HTTPException(404, "Device not found; run a scan first")
        events = conn.execute(
            "SELECT id, scan_id, event_type, details, created_at FROM device_events WHERE device_id=? ORDER BY created_at DESC, id DESC LIMIT 40",
            (row["id"],),
        ).fetchall()

    result = format_device_row(row)
    result["events"] = [dict(e) for e in events]
    return result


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

        if payload.trust_status is not None and payload.trust_status != row["trust_status"]:
            updates.append("trust_status=?")
            params.append(payload.trust_status)
            conn.execute(
                "INSERT INTO device_events(device_id, scan_id, event_type, details, created_at) VALUES(?,?,?,?,?)",
                (
                    row["id"],
                    None,
                    "trust_changed",
                    f"Trust status changed from {row['trust_status']} to {payload.trust_status}",
                    stamp,
                ),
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


if __name__ == "__main__":
    import uvicorn

    uvicorn.run(app, host=HOST, port=PORT)