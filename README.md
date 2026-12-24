# `wg-hub` — Userspace WireGuard L3 LAN + WebUI + Custom Port Forwarding

A single static Go binary (`CGO_ENABLED=0`) that runs a **WireGuard Layer-3 LAN server without `/dev/net/tun` and without `systemd`** — designed for unprivileged containers (Docker, Podman, `proot` / Altare) with an embedded WebUI (`go:embed`).

## Features

1. **Simple WebUI + Automatic Subnet IPAM**:
   - Automatically calculates available client IPs for any IPv4 CIDR subnet (`/16`–`/30`), excluding the network address, broadcast address, and server IP.
   - Create WireGuard client configs **one by one** (auto-assigned or manually selected IP) or in **batch** up to the remaining capacity in the subnet.
   - View, copy (works over both HTTP and HTTPS), and download `.conf` files in split-tunnel mode (`AllowedIPs = <VPN_SUBNET>`, no DNS/internet hijacking).
   - Monitor live peer status (Online/Idle, remote endpoint, latest handshake age, RX/TX transfer) and enable, disable, or delete peers without restarting the daemon.
2. **Per-Client Custom TCP Port Forwarding**:
   - Forward any custom public TCP port provided by your host/provider (e.g., `26279` → `172.31.255.3:8291` for MikroTik Winbox, SSH `22`, HTTP `80`, HTTPS `443`, RDP `3389`) directly into the userspace WireGuard network via gVisor netstack.
   - Add, delete, or toggle **Enable / Disable** live without disrupting active WireGuard tunnels.
   - Optional `--fwd-ports` flag stores your provider's allocated port list as quick-pick chips in the WebUI (while still allowing any custom port `1–65535`).
3. **True Layer-3 Client-to-Client Connectivity (`ping`, TCP, UDP)**:
   - Custom in-memory `hairpinTUN` (`golang.zx2c4.com/wireguard` + `gVisor`) routes peer-to-peer packets directly at Layer 3 (decrementing TTL and recomputing IPv4 checksums without SNAT).
   - `ping` (ICMP), `traceroute`, TCP, and UDP work natively between all VPN clients as well as to the server IP (`172.31.255.1`).
4. **One-Command Setup, Migration & Clean Uninstall (`setup.sh`)**:
   - Automatically imports existing `/opt/vpn/config.json` and `client-*.conf` keys into `/opt/vpn/state.json` when upgrading from an earlier setup.
   - Includes a clean `--uninstall` option (plus `--keep-data` to preserve configs/keys).

---

## Quick Start (`setup.sh`)

### Option A — Clone & Build Directly on the Server

```bash
git clone https://github.com/RahadyanRizqy/wg-notun-hub.git
cd wg-notun-hub
chmod +x setup.sh

./setup.sh \
  --subnet 172.31.255.0/24 \
  --wg-port 26276 \
  --web-port 26280 \
  --web-user admin \
  --web-pass 'ChangeThisStrongPassword123!' \
  --public-ip 172.241.7.165 \
  --fwd-ports 26279,26281
```

> If `go` is not installed on the server, `setup.sh` automatically downloads a temporary Go toolchain into `/tmp`, compiles the static `/usr/local/bin/wg-hub` binary, and cleans up `/tmp` afterward.

### Option B — Cross-Compile Locally (Faster Deploy)

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o wg-hub-linux-amd64 .
```

Copy `setup.sh` and `wg-hub-linux-amd64` to the server and run `./setup.sh ...` — it automatically detects and installs the prebuilt binary without requiring Go on the server.

### `setup.sh` Options

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--subnet <CIDR>` | `172.31.255.0/24` | WireGuard IPv4 LAN subnet (`/16`–`/30`). |
| `--server-ip <IP>` | First usable host | Server virtual IP inside the subnet (e.g. `172.31.255.1`). |
| `--wg-port <PORT>` | `26276` | WireGuard UDP listen port. |
| `--web-port <PORT>` | `8080` | WebUI HTTP TCP port (`0` to disable WebUI). |
| `--web-user <USER>` | `admin` | WebUI HTTP Basic Auth username. |
| `--web-pass <PASS>` | Auto-generated | WebUI HTTP Basic Auth password (saved in `/opt/vpn/wg-hub.env`). |
| `--public-ip <IP>` | Auto-detected | Public IP/hostname used in generated client `.conf` files. |
| `--fwd-ports <PORTS>` | *(empty)* | Optional preset provider ports shown as quick-pick chips in WebUI (e.g. `26279,26281` or `26279-26285`). |
| `--work-dir <DIR>` | `/opt/vpn` | Directory for state, configs, logs, and helper scripts. |
| `--binary <PATH>` | *(auto)* | Install from a specific prebuilt binary path. |
| `--skip-build` | `false` | Reuse existing `/usr/local/bin/wg-hub`. |
| `--uninstall` | `false` | Stop `wg-hub` and cleanly remove `/usr/local/bin/wg-hub` and `WORK_DIR`. |
| `--keep-data` | `false` | Combined with `--uninstall`: keep `state.json`, `config.json`, `keys.env`, and `*.conf`. |

---

## Service Management (`/opt/vpn/`)

Because container/proot environments often lack `systemd`, `setup.sh` creates standalone lifecycle scripts inside `/opt/vpn/`:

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

## Running Automated Tests

```bash
go test -v -count=1 ./...
```

The end-to-end test suite verifies:
- HTTP Basic Auth (`401` without credentials, `200` with credentials)
- Subnet IPAM capacity, single & batch client creation, subnet exhaustion rejection, and IP release on client deletion
- Client ↔ Server ICMP `ping` and bidirectional Client ↔ Client ICMP `ping`
- Dynamic per-client TCP port forwarding (`enable` reaches `172.31.255.3:8291` without VPN; `disable` immediately refuses new connections)
