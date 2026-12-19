# NetScope — local network discovery dashboard

NetScope is a self-hosted LAN inventory tool for networks you own or are authorized to assess. It combines ARP discovery, Nmap host/service discovery, SSDP/UPnP discovery, mDNS service discovery, SQLite history and a simple topology view.

## Requirements

- Fedora or another Linux host
- Docker Engine and Docker Compose plugin
- A directly connected IPv4 LAN (Wi-Fi or Ethernet)
- Run only on networks you own or have permission to assess

## 1. Configure

```bash
cp .env.example .env
ip -4 route
ip -o -4 addr show
```

Optionally set `NETSCOPE_INTERFACE` to your LAN interface (for example `enp3s0` or `wlp2s0`) and `NETSCOPE_ALLOWED_CIDR` to the exact subnet, such as `192.168.1.0/24`.

NetScope auto-detects the default-route interface if `NETSCOPE_INTERFACE` is blank. It uses that interface's connected IPv4 subnet if `NETSCOPE_ALLOWED_CIDR` is blank. It refuses configured subnets outside the interface's connected subnet and subnets larger than 1024 addresses.

## 2. Start

```bash
docker compose up -d --build
docker compose logs -f
```

Open http://127.0.0.1:5050

The backend listens on `127.0.0.1:5051`; the frontend is served on `127.0.0.1:5050`. Both use host networking so local multicast and ARP discovery can work. Neither port is intentionally exposed on your LAN.

## 3. First scan

Click **Scan network**. The scan runs ARP, Nmap ping discovery, UPnP SSDP and selected mDNS service browsers. NetScope then checks the top 50 TCP ports on discovered IP addresses.

Useful API endpoints:
- `GET /api/health`
- `GET /api/network`
- `GET /api/devices`
- `GET /api/scans`
- `GET /api/topology`
- `POST /api/scan`

## 4. Useful commands

```bash
docker compose ps
docker compose logs -f backend
docker compose logs -f frontend
docker compose down
docker compose up -d
```

Data is stored in the Docker volume `netscope_netscope-data`. To inspect its name:

```bash
docker volume ls | grep netscope
```

## Important limitations

- ARP discovery only sees devices on the same IPv4 broadcast domain/VLAN. It cannot discover devices across routers.
- Nmap host discovery can miss devices that block probes or are asleep.
- UPnP and mDNS only find devices that advertise/respond to those protocols.
- Vendor names depend on the `arp-scan` MAC prefix database bundled in the image and may be unavailable or outdated.
- The topology is an inferred logical view, not a switch-port or physical cabling map.
- "Currently observed" means seen in the latest scan, not a guarantee that the device is online now.
- The port scan is a basic inventory of the top 50 TCP ports, not a full security audit.
- The frontend is designed for localhost use. Do not expose it to the public internet. For remote access, use a private VPN such as Tailscale and add authentication before allowing other users.

## Troubleshooting

### No interface or subnet detected

Check the host:

```bash
ip -4 route
ip -o -4 addr show
```

Set the correct interface and subnet in `.env`, then recreate:

```bash
docker compose down
docker compose up -d --build
```

### ARP scan permission or interface errors

The backend has the `NET_RAW` capability required for ARP packet discovery. Check logs:

```bash
docker compose logs --tail=200 backend
```

Some environments, especially rootless Docker, may not support raw packet access as expected. Use rootful Docker on Linux for this deployment.

### Devices missing

Try checking the host's own visibility:

```bash
sudo arp-scan --interface YOUR_INTERFACE --localnet
nmap -sn YOUR_SUBNET
```

Confirm the target devices are on the same LAN/VLAN and that your Wi-Fi access point does not enable client isolation.

### Port 5050 already in use

Stop the conflicting service or change the frontend Nginx listen port in `frontend/nginx.conf` and rebuild.

## Security

The backend has raw-packet capabilities because ARP discovery requires them. It is not privileged and has `no-new-privileges`, but it still has meaningful network visibility. Keep it on a trusted host, do not publish its ports, and do not scan networks without authorization.
