# NetScope

A lightweight, self-hosted LAN network monitor. NetScope tracks devices on your currently connected IPv4 subnet in real time, runs deep discovery scans on demand, alerts you when unknown devices join, and remembers your trusted home devices across reconnects.

## Features

- **Connected-network-specific inventory** — Displays online, idle, and offline hosts belonging to the currently active subnet while automatically hiding devices from previously scanned networks (data stays stored per subnet in SQLite).
- **Live presence monitoring** — Periodic ARP + fast Nmap checks keep online/idle/offline statuses up to date.
- **On-demand deep scans** — Runs ARP discovery, Nmap ping sweep, TCP top-50 port and service detection, UPnP/SSDP lookup, and mDNS/Zeroconf browsing with stage-by-stage progress.
- **Duplicate-MAC safe tracking** — Hosts sharing a MAC address (such as bridges or repeaters) are tracked separately by IP without database conflicts.
- **Trusted devices registry** — Save known devices by MAC so custom names, device types, and notes restore automatically when they reconnect.
- **Unknown device alerts** — Raises alerts when unrecognized hosts join the active subnet, with trust, ignore, and dismiss actions.
- **Logical topology & history** — View subnet membership around the gateway and review or clear scan logs without wiping saved devices.
- **Strict configuration** — All environment variables are validated on startup with zero silent fallbacks; missing, blank, or invalid values abort startup immediately.
- **Responsive UI** — Dark/light themes with a sticky desktop sidebar and mobile drawer layout.

## Requirements

- **Linux host** (required for Docker `network_mode: host` and raw ARP scanning)
- **Docker** and **Docker Compose**
- `NET_RAW` capability enabled (already configured in `docker-compose.yml`)

## Quick Start

1. **Clone the repository**

   ```bash
   git clone https://github.com/Ecchisen/netscope.git
   cd netscope
   ```

2. **Create your `.env` file**

   ```bash
   cp backend/.env.example .env
   ```

   Review `.env` and set your values (see [Configuration](#configuration) below).

3. **Build and start**

   ```bash
   docker compose up -d --build
   ```

4. **Open the dashboard**

   Visit [http://127.0.0.1:5050](http://127.0.0.1:5050).

## Configuration

NetScope requires **all 11 variables** to be defined in `.env`. Blank or invalid values stop the backend from starting. Use `auto` explicitly to auto-detect the default route interface and its connected IPv4 subnet.

| Variable | Example | Description |
| --- | --- | --- |
| `NETSCOPE_DB` | `/data/netscope.db` | Path to the SQLite database file (persisted via Docker volume) |
| `NETSCOPE_HOST` | `127.0.0.1` | Host interface the FastAPI backend binds to |
| `NETSCOPE_PORT` | `5051` | Port for the backend API |
| `NETSCOPE_ALLOWED_CIDR` | `auto` | Target IPv4 CIDR (e.g. `192.168.1.0/24`) or `auto` (max 1024 hosts) |
| `NETSCOPE_INTERFACE` | `auto` | Network interface name (e.g. `enp7s0`, `eth0`) or `auto` |
| `NETSCOPE_SCAN_TIMEOUT` | `90` | Timeout in seconds for scan commands (`5`–`600`) |
| `NETSCOPE_LIVE_MONITOR` | `true` | Enable background live monitoring (`true` or `false`) |
| `NETSCOPE_MONITOR_INTERVAL` | `15` | Seconds between live presence checks (`5`–`300`) |
| `NETSCOPE_INACTIVITY_TIMEOUT` | `120` | Seconds without response before a host is marked offline (`10`–`3600`) |
| `NETSCOPE_MAX_MISSED_CHECKS` | `3` | Consecutive missed checks before a host is marked offline (`1`–`20`) |
| `NETSCOPE_CORS_ORIGINS` | `http://127.0.0.1:5050,http://localhost:5050` | Comma-separated allowed CORS origins (wildcards `*` are rejected) |

## Common Commands

```bash
# Rebuild and restart after code changes
docker compose up -d --build

# Rebuild only the backend
docker compose up -d --build backend

# View backend logs
docker compose logs -f --tail=50 backend

# Stop containers (preserves SQLite data volume)
docker compose down
```

## API Overview

All endpoints are served by the backend on `http://127.0.0.1:5051` and proxied by Nginx at `http://127.0.0.1:5050/api/`:

- `GET /api/health` — Health check and backend version
- `GET /api/config` — Active validated config and resolved `auto` interface/subnet
- `GET /api/network` — Detected interface, subnet, gateway, and local host details
- `GET /api/devices` — Devices on the currently connected subnet
- `GET /api/device/{id}` / `PATCH /api/device/{id}` — Device details, events, rename, notes, and trust updates
- `GET /api/trusted-devices` / `POST /api/trusted-devices` / `DELETE /api/trusted-devices/{mac}` — Manage trusted home devices
- `GET /api/alerts` / `PATCH /api/alerts/{id}` / `POST /api/alerts/acknowledge-all` — Review and resolve unknown device alerts
- `GET /api/topology` — Logical subnet nodes and gateway links
- `GET /api/scans` / `DELETE /api/scans` — View or clear scan history (keeps saved devices intact)
- `POST /api/scan` / `POST /api/scan/cancel` — Start or cancel a deep scan
- `GET /api/status` / `POST /api/monitor` — Scan progress, live monitor state, and toggle

## Troubleshooting

- **Backend exits on startup with config error:** Check `docker compose logs backend` to see which variable in `.env` is missing, blank, or invalid.
- **No devices discovered:** Verify `network_mode: host` and `cap_add: [NET_RAW]` are intact, and check `NETSCOPE_INTERFACE` / `NETSCOPE_ALLOWED_CIDR` in the Config tab or `/api/config`.
- **Upgrading from an older database volume:** NetScope automatically migrates existing `/data/netscope.db` tables on startup without deleting saved devices, names, or notes.
- **Older Docker Compose syntax error on `env_file`:** If your Compose version rejects the object form of `env_file`, use:
  ```yaml
  env_file:
    - ./.env
  ```

## License

See the [LICENSE](LICENSE) file for details.