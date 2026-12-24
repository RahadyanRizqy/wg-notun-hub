# `wg-hub` (`wg-notun-hub`)

A single, zero-dependency static Go binary (`CGO_ENABLED=0`) that runs a **WireGuard Layer-3 LAN server without `/dev/net/tun` and without `systemd`** — purpose-built for unprivileged containers (Docker, Podman, `proot` / Altare) with an embedded WebUI, QR code config scanning, custom per-client TCP port forwarding, and opt-in full-tunnel egress.

> For architecture details, design rationale, API specification, and acceptance criteria, see [PRD.md](PRD.md).

---

## Key Features

- **No `/dev/net/tun`, No `iptables`, No `systemd` Required:** Runs completely in userspace (`CapEff: 0`) using `golang.zx2c4.com/wireguard` + embedded `gVisor` (~14 MB RSS).
- **True Layer-3 Peer-to-Peer Connectivity:** Direct userspace L3 hairpin routing preserves real client source IPs (no SNAT), so **`ping` (ICMP), `traceroute`, TCP, and UDP** work natively between all VPN clients and to the server virtual IP (`172.31.255.1`).
- **Embedded WebUI + Automatic Subnet IPAM:**
  - Automatically calculates usable client IPs for any IPv4 CIDR subnet (`/16`–`/30`), excluding network, broadcast, and server IPs.
  - Create **single** (auto or custom IP) or **batch** client configs up to the remaining subnet capacity with zero-downtime incremental peer updates (never resets handshakes of other active clients).
  - **Scan QR Code** directly into the official WireGuard Android/iOS app (server-rendered PNG, zero external CDN), **Copy Config** (works over both HTTP and HTTPS), or **Download `.conf`**.
  - Live peer telemetry: Online/Idle status, endpoint, latest handshake age, and RX/TX byte counters.
- **Per-Client Custom TCP Port Forwarding:**
  - Expose services on any VPN client (e.g., MikroTik Winbox `172.31.255.3:8291`, SSH `22`, HTTP `80`, HTTPS `443`, RDP `3389`) via custom public ports allocated by your provider.
  - Toggle **Enable / Disable** live from the WebUI or CLI (`/opt/vpn/wg-fwd.sock`) without restarting WireGuard.
  - Optional `--fwd-ports` flag displays your provider's port pool as quick-pick chips in the WebUI.
- **Opt-In Full-Tunnel Egress (`0.0.0.0/0`):**
  - Disabled by default (`egress.enabled = false`) for Tailscale-like split-tunnel LAN behavior.
  - Enable via `--egress` or live in WebUI **Settings**, then toggle individual clients between **Split-Tunnel (`LAN`)** and **Full-Tunnel (`0.0.0.0/0` + `DNS`)** to route internet TCP, UDP, and DNS (`:53`) through the server's outbound IPv4 address.
- **`.env`-Driven Setup & Clean Uninstall (`setup.sh`):**
  - Configure everything in `.env` (copied from `.env.example`) and run `./setup.sh` with no CLI flags required — keeping passwords out of shell history and Git.
  - Automatically migrates existing `/opt/vpn/config.json` and `client-*.conf` files if upgrading, installs standalone lifecycle scripts, and provides `--uninstall` / `--keep-data`.

---

## Quick Start (`.env` + `setup.sh`)

### Option A — Clone & Run on the Server

```bash
git clone https://github.com/RahadyanRizqy/wg-notun-hub.git
cd wg-notun-hub
cp .env.example .env
nano .env
./setup.sh
```

Example `.env`:

```dotenv
VPN_SUBNET=172.31.31.0/24
VPN_PORT_UDP=36887
PUBLIC_IP=170.23.97.50

WEBUI_PORT=36931
WEBUI_USER=admin
WEBUI_PASS=ChangeThisStrongPassword123!

# Optional provider forward ports for quick-pick chips in WebUI (leave empty if none)
FORWARD_PORTS=

# Set 1 to enable opt-in full-tunnel egress (0.0.0.0/0 -> server public IP)
EGRESS_ENABLED=0
EGRESS_BIND_IP=
EGRESS_DNS="1.1.1.1, 8.8.8.8"
```

> If `go` is not installed on the server, `setup.sh` automatically downloads a temporary Go toolchain to `/tmp`, compiles the static `/usr/local/bin/wg-hub` binary, and removes `/tmp` afterward.

### Option B — Cross-Compile Locally (Instant Server Deploy)

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o wg-hub-linux-amd64 .
```

Place `wg-hub-linux-amd64` next to `setup.sh` and `.env` on the server, then run `./setup.sh` — it automatically installs the prebuilt binary without needing Go on the server.

### Updating Settings or Upgrading

Edit `.env` (or pull new code) and re-run `./setup.sh`:

```bash
cd wg-notun-hub && git pull && ./setup.sh
```

Existing clients, keys, forward rules, and auto-generated WebUI passwords (if `WEBUI_PASS` is left blank in `.env`) are preserved automatically.

---

## Configuration Reference (`.env`)

All settings are read from `./.env` (or a custom file via `./setup.sh --env-file /path/to/custom.env`). Precedence: defaults < previous `/opt/vpn/wg-hub.env` < `.env` < optional CLI flags.

| `.env` Variable | Default | Description |
| :--- | :--- | :--- |
| `VPN_SUBNET` | `172.31.255.0/24` | WireGuard IPv4 LAN subnet (`/16`–`/30`). |
| `SERVER_WG_IP` | First usable host | Optional server virtual IP inside `VPN_SUBNET` (e.g., `.1`). |
| `VPN_PORT_UDP` | `26276` | WireGuard UDP listen port. |
| `PUBLIC_IP` | Auto-detected | Public IP/hostname written into generated client `.conf` files. |
| `WEBUI_PORT` | `8080` | WebUI HTTP TCP port (`0` to disable WebUI). |
| `WEBUI_USER` | `admin` | WebUI HTTP Basic Auth username. |
| `WEBUI_PASS` | Auto-generated | WebUI HTTP Basic Auth password (saved in `/opt/vpn/wg-hub.env`). |
| `FORWARD_PORTS` | *(empty)* | Optional preset provider ports shown as quick-pick chips in WebUI (e.g., `26279,26281` or `26279-26285`). |
| `EGRESS_ENABLED` | `0` | Set `1` (or `true`) to enable opt-in userspace full-tunnel egress (`0.0.0.0/0` TCP/UDP/DNS). |
| `EGRESS_BIND_IP` | *(auto)* | Optional outbound IPv4 bind address (auto-falls back in NAT containers). |
| `EGRESS_DNS` | `1.1.1.1, 8.8.8.8` | DNS servers added to full-tunnel client `.conf` files. |
| `WORK_DIR` | `/opt/vpn` | Directory for state, configs, logs, and helper scripts. |
| `BIN_PATH` | `/usr/local/bin/wg-hub` | Target path for the installed binary. |
| `WG_HUB_BIN` | *(auto)* | Optional path to a specific prebuilt binary. |
| `SKIP_BUILD` | `0` | Set `1` to reuse the existing binary at `BIN_PATH`. |

CLI utility flags: `--env-file <PATH>`, `--uninstall`, `--keep-data`, `--help` (optional flag overrides like `--wg-port` / `--web-port` remain supported for backward compatibility).

---

## WebUI & API Highlights

After setup finishes, open `http://<PUBLIC_IP>:<WEBUI_PORT>` and sign in with the credentials printed by `setup.sh` (also stored in `/opt/vpn/wg-hub.env`):

- **Create Clients:** Switch between **Single Client** and **Batch (Multiple IPs)**, pick **Split-Tunnel (LAN only)** or **Full-Tunnel (`0.0.0.0/0` Egress)**, and immediately view/copy `.conf` or switch to the **Scan QR** tab.
- **Scan QR on Mobile:** Click **Scan QR** on any client row → open WireGuard on Android/iOS → **+** → **Scan from QR code** (or download the `.png` image).
- **Port Forwarding:** Click **+ Forward** on a client row, choose a custom public port (or click a provider port chip) and target port (e.g., `8291` Winbox, `22` SSH), and toggle **Enable / Disable** anytime.
- **Settings:** Edit the public endpoint, provider port chips, and toggle global **Full-Tunnel Egress** live without restarting the daemon.

Key REST endpoints (all protected by HTTP Basic Auth):
`GET /api/overview`, `POST /api/settings`, `POST /api/clients`, `GET /api/clients/{id}/config`, `GET /api/clients/{id}/qr`, `POST /api/clients/{id}/mode`, `POST /api/clients/{id}/toggle`, `DELETE /api/clients/{id}`, `POST /api/forwards`, `POST /api/forwards/{id}/toggle`, `DELETE /api/forwards/{id}`.

---

## Service Management (`/opt/vpn/`)

```bash
# Start wg-hub (WireGuard + WebUI + enabled port forwards)
/opt/vpn/start.sh

# Stop wg-hub
/opt/vpn/stop.sh

# Restart wg-hub
/opt/vpn/restart.sh

# Show live WireGuard peer handshakes, transfer counters, and active TCP forwards
/opt/vpn/status.sh

# Follow daemon logs
tail -f /opt/vpn/wg-hub.log
```

## Clean Uninstall

```bash
# Full clean uninstall (stops daemon, removes /usr/local/bin/wg-hub and /opt/vpn)
./setup.sh --uninstall

# Uninstall binary & runtime files while keeping state.json, config.json, keys, and *.conf
./setup.sh --uninstall --keep-data
```

---

## Automated Tests

```bash
go test -v -count=1 ./...
```

The end-to-end test suite verifies:
- HTTP Basic Auth (`401` without credentials, `200` with credentials on `/api/overview` and `/api/clients/{id}/qr`)
- Subnet IPAM capacity, single & batch client creation, subnet exhaustion rejection, and IP release on deletion
- `.conf` generation (split-tunnel & full-tunnel) and PNG QR code rendering
- Client ↔ Server ICMP `ping` and `172.31.255.1` → `127.0.0.1` local TCP forwarding
- Bidirectional Client ↔ Client ICMP `ping` and TCP preserving real source IPs (no SNAT)
- Dynamic per-client TCP port forwarding (`enable` reaches `172.31.255.3:8291` without VPN; `disable` refuses connections)
- Opt-in userspace egress (`0.0.0.0/0` blocked by default; TCP & UDP/DNS work when enabled while peer-to-peer `ping` continues working)

## Sandbox Notes & Limitations

- **External ICMP (`ping 1.1.1.1`):** Unprivileged containers (`CapEff: 0`) cannot open raw ICMP sockets to the internet; external ICMP is intentionally dropped while external TCP, UDP, DNS (`:53`), and all WireGuard LAN `ping` (`172.31.255.0/24`) work normally.
- **NAT & Concurrency Limits:** Outbound egress sessions are bounded (`-egress-max-conns`, default `512`) with idle timeouts (`15s` DNS, `60s` TCP/UDP) to protect sandbox memory and provider conntrack limits.
- **Security:** Keep HTTP Basic Auth enabled when exposing the WebUI publicly, put it behind a TLS reverse proxy if used over untrusted networks, and disable temporary public port forwards (e.g., Winbox `8291`) when no longer needed.
