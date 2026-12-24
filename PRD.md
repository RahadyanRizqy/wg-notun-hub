# Product Requirements Document (PRD) — `wg-hub` (`wg-notun-hub`)

- **Version:** 1.3.0
- **Status:** Implemented & Verified
- **Repository:** `https://github.com/RahadyanRizqy/wg-notun-hub`
- **Target Runtime:** Unprivileged Linux containers & `proot` sandboxes (no `/dev/net/tun`, `CapEff: 0`, no `systemd`, no `iptables`)

---

## 1. Background & Problem Statement

Standard WireGuard deployments require kernel privileges (`CAP_NET_ADMIN`), `/dev/net/tun`, `net.ipv4.ip_forward=1`, and `iptables`/`nftables` NAT rules. Many low-cost container/sandbox hosting providers (such as `proot`-based sandboxes, Altare, and unprivileged Docker/Podman runtimes) expose only a handful of mapped TCP/UDP ports with **zero Linux capabilities (`CapEff: 0`)**, no `/dev/net/tun`, and no `systemd`.

Earlier experiments using `sing-box` v1.14.11 (`system: false` userspace WireGuard endpoint) uncovered three structural limitations:

1. **Peer-to-peer `ping` (ICMP) failed:** Clients could ping the server virtual IP (`172.31.255.1`), but `ICMPForwarder.installFlow()` in `sing-tun/stack_gvisor_icmp.go` rejected forwarding whenever `portAddress` was not `0.0.0.0`, returning ICMP Destination Unreachable on every client-to-client ping.
2. **Peer-to-peer TCP/UDP underwent L4 SNAT:** Userspace L4 proxying rewrote the source IP of inter-client traffic to the server IP (`172.31.255.1`), breaking services and firewall rules that expect real peer IPs.
3. **No kernel route to VPN peers for port forwarding:** Because WireGuard lived exclusively in userspace, host tools (`socat`, `iptables`) could not expose an internal peer service (such as MikroTik Winbox `172.31.255.3:8291`) on a provider-allocated public TCP port (such as `26279`).
4. **Operational friction:** Creating configs, tracking subnet IP usage, scanning configs onto mobile devices, toggling port forwards, and optionally enabling full-tunnel egress (`0.0.0.0/0`) required manual CLI JSON edits and daemon restarts.

---

## 2. Product Vision & Goals

Deliver a **single, zero-dependency static Go binary (`wg-hub`)** with an embedded WebUI and one-command installer (`setup.sh`) that provides:

1. **True Layer-3 peer-to-peer WireGuard LAN** (full client-to-client ICMP `ping`, `traceroute`, TCP, and UDP with real source IPs and zero SNAT) completely in userspace.
2. **Subnet-aware IPAM & effortless client onboarding** via an embedded WebUI supporting single/batch config creation, HTTP-safe clipboard copy, `.conf` download, and **QR code scanning** for mobile apps.
3. **Dynamic per-client custom TCP port forwarding** mapped to provider-supplied public ports, toggled live without restarting WireGuard or dropping active tunnels.
4. **Opt-in userspace full-tunnel egress (`0.0.0.0/0`)** allowing selected clients to route internet TCP/UDP/DNS traffic through the server's outbound IPv4 address while preserving split-tunnel LAN behavior by default.
5. **Simple container-native operations** (`setup.sh`, `start.sh`, `stop.sh`, `restart.sh`, `status.sh`, `--uninstall`, and automatic migration from existing `/opt/vpn/config.json`).

---

## 3. Target Users & Use Cases

- **Network Administrators / Homelab & MikroTik Operators:** Connect branch routers (e.g., MikroTik RouterOS) and admin laptops into a private Tailscale-like split-tunnel LAN (`172.31.255.0/24`), `ping` devices across NAT, and temporarily expose Winbox (`8291`), SSH (`22`), or web panels on a public provider port without needing VPN active on a rescue device.
- **Mobile & Desktop Remote Access Users:** Generate a config in the WebUI and scan the QR code directly from the official WireGuard Android/iOS app.
- **Opt-In Full-Tunnel Users:** Toggle specific peers to `Full-Tunnel (0.0.0.0/0)` to exit via the VPS public IPv4 address while still maintaining full LAN reachability.

---

## 4. Functional Requirements

### FR-1: Userspace WireGuard Layer-3 Hairpin Engine
- Run official `golang.zx2c4.com/wireguard` over a custom in-memory `tun.Device` (`hairpinTUN`) with zero `/dev/net/tun` dependency.
- Route packets destined for another peer inside `VPN_SUBNET` directly back into `wireguard-go` at Layer 3:
  - Decrement IPv4 TTL (emit ICMPv4 Time Exceeded if `TTL <= 1`).
  - Recompute IPv4 header checksum.
  - Preserve original source and destination IP addresses (no SNAT).
  - Use non-blocking buffered channels to avoid deadlocks under load.
- Route packets destined for `SERVER_WG_IP` (e.g., `172.31.255.1`) to an embedded gVisor netstack that natively answers ICMP Echo Requests (`ping`) and forwards TCP/UDP to `127.0.0.1:<port>`.
- Sync peer additions, edits, and deletions incrementally via WireGuard UAPI (`public_key=...`, `remove=true`) so modifying one peer never resets active handshakes on other connected peers.

### FR-2: Subnet IPAM & Client Config Management (WebUI)
- Accept any IPv4 CIDR subnet from `/16` to `/30` (default `172.31.255.0/24`).
- Automatically calculate total usable client IPs (excluding network address, broadcast address, and `SERVER_WG_IP`), currently used count, and remaining available IPs.
- Support creating:
  - **Single client:** custom name, auto-selected or manually chosen available IP, keepalive interval, and tunnel mode (`Split-Tunnel` vs `Full-Tunnel`).
  - **Batch clients:** prefix name + count (capped strictly to available subnet capacity).
- Reject allocations when the subnet is exhausted or when a requested IP is invalid/reserved/already used.
- Support enabling, disabling, switching tunnel mode, and deleting clients (immediately freeing the IP back to the subnet pool and closing any associated port forwards).

### FR-3: Config Export & QR Code Scanning
- Render valid WireGuard `.conf` files:
  - Split-tunnel mode: `AllowedIPs = <VPN_SUBNET>`, no `DNS` override.
  - Full-tunnel mode: `AllowedIPs = 0.0.0.0/0`, `DNS = <egress.dns>` (default `1.1.1.1, 8.8.8.8`).
- Provide three distribution methods inside the WebUI modal (with zero external CDN dependencies):
  1. **Copy Config:** works over both HTTPS (`navigator.clipboard`) and plain HTTP (`<textarea>` + `document.execCommand('copy')` fallback).
  2. **Download `.conf`:** direct attachment download (`GET /api/clients/{id}/config?download=1`).
  3. **Scan QR Code:** server-generated high-contrast PNG QR code (`GET /api/clients/{id}/qr`, plus `?download=1` for `.png` download) with a dedicated **Scan QR** button per client and tab switch inside the config modal.

### FR-4: Per-Client Custom TCP Port Forwarding
- Allow mapping any available public/host TCP port (`1–65535`) to `<client_ip>:<target_port>` inside the userspace WireGuard network using gVisor `gonet.DialContextTCP` (originating from `SERVER_WG_IP`).
- Support live **Enable / Disable** and deletion via both WebUI (`/api/forwards`) and Unix socket CLI (`/opt/vpn/wg-fwd.sock`) **without restarting `wg-hub`**.
- Closing/disabling a forward must immediately close both the TCP listener and any active proxied connections.
- Prevent port collisions against other forwards, WireGuard UDP port, WebUI HTTP port, and SSH `SERVER_PORT`.
- Support optional preset provider ports (`--fwd-ports`) rendered as quick-pick chips in the WebUI (with already-used ports visually marked disabled).
- Persist rules and enabled states in `state.json` and auto-restore enabled forwards on daemon startup.

### FR-5: Opt-In Userspace Full-Tunnel / Egress (`0.0.0.0/0`)
- Disabled by default (`egress.enabled = false`) to preserve split-tunnel behavior for existing setups.
- Configurable via CLI (`-egress`, `-egress-bind-ip`, `-egress-max-conns`, `-egress-dns`), `setup.sh` (`--egress`, `--egress-bind-ip`, `--egress-dns`), `config.json`/`state.json`, or live in WebUI **Settings**.
- When enabled, forward non-LAN TCP (`proto=6`) and UDP (`proto=17`, including DNS `:53`) packets from authenticated WireGuard peers via embedded gVisor promiscuous/spoofing mode to host outbound sockets.
- Safely handle `egress.bind_ip` in NAT containers: bind explicitly only if the IP exists on a local container interface; otherwise log and fall back to the default route automatically.
- Enforce concurrency limit (default `512`), idle timeouts (`15s` for DNS, `60s` for general TCP/UDP), and block loopback/link-local/multicast/unspecified destinations.

### FR-6: Live Observability & Backward Compatibility
- Expose standard WireGuard UAPI over `/opt/vpn/wg-lan.sock` (`wg-hub -status` / `/opt/vpn/status.sh`).
- Display real-time peer status in WebUI (Online/Idle badge, remote endpoint, latest handshake age, RX/TX bytes, active forward count, and active egress session count).
- Persist canonical state atomically in `/opt/vpn/state.json` (`0600`) while syncing `/opt/vpn/config.json` (`0600`) for backward compatibility.
- Automatically migrate legacy `/opt/vpn/config.json` and sibling `client-*.conf` files on first startup.

### FR-7: `.env`-Driven Deployment & Clean Uninstall (`setup.sh`)
- Provide a committed `.env.example` template while gitignoring `.env` so credentials and server IPs are never accidentally committed and never leak into shell command history.
- `setup.sh` reads all configuration directly from `./.env` (or `--env-file <PATH>`) with CRLF-safe parsing, allowing zero-flag execution (`cp .env.example .env && nano .env && ./setup.sh`), while keeping optional CLI overrides backward-compatible.
- Re-running `./setup.sh` after editing `.env` synchronizes updated ports, public endpoint, preset forward ports, and egress settings cleanly into `state.json` + `config.json` without losing existing clients or keys.
- Automatically handle prebuilt binaries (`wg-hub-linux-<arch>`), explicit `WG_HUB_BIN`, or on-server compilation (temporarily downloading Go into `/tmp` if absent and cleaning up afterward).
- Generate standalone container-friendly scripts: `/opt/vpn/{start,stop,restart,status}.sh` and `/opt/vpn/wg-hub.env` (`0600`).
- Support `--uninstall` (clean removal of daemon, binary, and `WORK_DIR` with unsafe-path guardrails) and `--uninstall --keep-data` (preserve `state.json`, `config.json`, `keys.env`, and `*.conf`).

---

## 5. System Architecture

```text
                        ┌───────────────────────────────────────────────┐
                        │               wg-hub (Static Go)              │
  Public Internet       │                                               │
  ───────────────       │  ┌─────────────────────┐   ┌───────────────┐  │
  UDP :wg-port ─────────┼─►│ wireguard-go Device │   │ Embedded WebUI│◄─┼── TCP :web-port
                        │  │  (UAPI: wg-lan.sock)│   │  & REST API   │  │   (Basic Auth)
                        │  └──────────┬──────────┘   │  (QR + IPAM)  │  │
                        │             │ tun.Device   └───────┬───────┘  │
                        │  ┌──────────▼──────────┐           │          │
                        │  │     hairpinTUN      │◄──────────┘          │
                        │  │  • dst ∈ LAN -> L3  │                      │
                        │  │    direct hairpin   │   ┌───────────────┐  │
                        │  │  • dst == serverIP  │◄─►│forwardManager │◄─┼── TCP :custom-port
                        │  │    -> gVisor local  │   │(wg-fwd.sock)  │  │   (e.g. 26279->8291)
                        │  │  • dst ∉ LAN (opt)  │   └───────────────┘  │
                        │  │    -> gVisor egress │                      │
                        │  └──────────┬──────────┘                      │
                        └─────────────┼─────────────────────────────────┘
                                      │ Host TCP/UDP outbound (eth0 -> NAT)
                                      ▼
                               Internet Egress
```

---

## 6. REST API Specification

All `/api/*` endpoints and `/` are protected by HTTP Basic Auth (`constant-time` comparison) when a WebUI password is set.

| Method | Endpoint | Description |
| :--- | :--- | :--- |
| `GET` | `/` | Embedded single-page WebUI (`web/index.html`) |
| `GET` | `/api/overview` | Server info, subnet IPAM stats, live peer telemetry, and active port forwards |
| `POST` | `/api/settings` | Update `public_endpoint`, `available_forward_ports`, `egress_enabled`, `egress_bind_ip`, `egress_dns` |
| `POST` | `/api/clients` | Create 1 client (`name`, optional `ip`, `full_tunnel`, `keepalive`) or batch (`count`) |
| `GET` | `/api/clients/{id}/config` | Render WireGuard `.conf` (`?download=1` for file download) |
| `GET` | `/api/clients/{id}/qr` | Render 300×300 PNG QR code of client `.conf` (`?download=1` for `.png` download) |
| `POST` | `/api/clients/{id}/mode` | Toggle client config mode between Split-Tunnel (`LAN`) and Full-Tunnel (`0.0.0.0/0`) |
| `POST` | `/api/clients/{id}/toggle` | Enable or disable a WireGuard peer live |
| `DELETE` | `/api/clients/{id}` | Delete peer, release IP back to subnet pool, and close its port forwards |
| `POST` | `/api/forwards` | Create and optionally enable a TCP port forward for a client |
| `POST` | `/api/forwards/{id}/toggle` | Dynamically enable or disable a TCP port forward without restarting WireGuard |
| `DELETE` | `/api/forwards/{id}` | Close and remove a TCP port forward |

---

## 7. Non-Functional Requirements & Security Guardrails

- **Portability:** Fully static binary (`CGO_ENABLED=0`), verified on `linux/amd64` (~9.5 MB).
- **Resource Footprint:** Measured at ~14 MB RSS and `<1%` idle CPU inside a `proot` sandbox.
- **Secret Hygiene:** `.env` is excluded via `.gitignore` (only `.env.example` is tracked), avoiding plaintext passwords in shell history or Git commits; `state.json`, `config.json`, `wg-hub.env`, and Unix sockets are created with `0600` permissions; client private keys are never returned in `/api/overview` (only via explicit `/config` or `/qr` endpoints).
- **No Open Unauthenticated Proxy:** `setup.sh` auto-generates a 16-character password if `--web-pass` is omitted; egress traffic is accepted only from cryptographically authenticated WireGuard peers and is disabled by default.
- **Zero External Asset Dependencies:** WebUI HTML/CSS/JS and PNG QR generation are embedded in the binary so everything works offline or behind strict firewalls.

---

## 8. Verification & Acceptance Criteria

Automated end-to-end verification (`go test -v -count=1 ./...`) must pass both locally and inside an unprivileged `proot` sandbox:

1. **Auth:** `/api/overview` and `/api/clients/{id}/qr` return `401` without credentials and `200` with valid Basic Auth.
2. **IPAM:** `/29` subnet reports 5 usable client IPs (`.2`–`.6`), supports single + batch creation, rejects the 6th client with `400`, and restores available count after deletion.
3. **Config & QR:** Generated `.conf` matches split-tunnel or full-tunnel settings accurately; `/qr` returns valid `image/png` with PNG magic bytes.
4. **L3 Hairpin & Server Access:** Bidirectional `ping` (`172.31.255.2` ↔ `172.31.255.3`), peer-to-peer TCP preserving original client IP (`172.31.255.2`, no SNAT), and `172.31.255.1` ping + `127.0.0.1` TCP forwarding all succeed.
5. **Dynamic Port Forward:** Plain non-VPN TCP client connects to forwarded port and reaches `172.31.255.3:8291` when enabled, and receives connection refused immediately after disable.
6. **Opt-In Egress:** External TCP is blocked when `egress.enabled = false`; when enabled (including non-local NAT `bind_ip` fallback), external TCP and UDP/DNS succeed while LAN hairpin `ping` continues working.

---

## 9. Known Limitations

- **External ICMP (`ping 1.1.1.1`) in full-tunnel mode:** Intentionally dropped because `CapEff: 0` containers cannot open raw ICMP sockets to the internet; external TCP, UDP, DNS (`:53`), and all internal WireGuard LAN ICMP (`172.31.255.0/24`) work normally.
- **IPv6 Egress:** Current egress path focuses on IPv4 (`0.0.0.0/0`); IPv6 LAN hairpin is implemented at L3 when an IPv6 server prefix is configured.
- **HTTP WebUI:** Built-in WebUI serves plain HTTP; place behind a TLS reverse proxy if accessing over untrusted public networks.
