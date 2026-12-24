# `wg-hub` — Userspace WireGuard L3 LAN + WebUI + Custom Port Forward

Solusi WireGuard **tanpa `/dev/net/tun` dan tanpa `systemd`** (cocok untuk container Docker/Podman dan sandbox `proot`/Altare) dalam satu binary Go statis dengan WebUI tertanam (`go:embed`).

## Fitur Utama

1. **WebUI Sederhana + IPAM Otomatis per Subnet**:
   - Menghitung otomatis jumlah IP tersedia sesuai CIDR subnet (mis. `/24` → 253 IP klien, `/28` → 13 IP klien, dst., otomatis mengecualikan network, broadcast, dan IP server).
   - Membuat config WireGuard baru **satuan** (pilih IP otomatis atau manual dari daftar IP tersedia) maupun **batch** (generate banyak config sekaligus hingga batas IP tersedia).
   - Preview, Copy, dan Download `.conf` (split-tunnel `AllowedIPs = <SUBNET>`, tanpa membajak DNS/internet klien).
   - Monitor status koneksi live (Online/Idle, endpoint, waktu handshake terakhir, transfer RX/TX), serta Enable/Disable/Hapus klien tanpa restart daemon.
2. **Port Forward Custom per Klien VPN**:
   - Meneruskan port publik custom (sesuai port yang disediakan provider, mis. `26279` → `172.31.255.3:8291` MikroTik Winbox, SSH `22`, HTTP `80`, dll.) langsung ke dalam jaringan WireGuard userspace via gVisor netstack.
   - Toggle **Enable / Disable** dan tambah/hapus aturan port forward **tanpa memutus koneksi VPN aktif**.
   - Mendukung preset daftar port provider (`--fwd-ports 26279,26280`) sekaligus input port custom bebas (`1–65535`).
3. **Client-to-Client Ping & Layer-3 Murni**:
   - Menggunakan custom in-memory `hairpinTUN` (`wireguard-go` + gVisor) yang meneruskan paket antar-klien di Layer 3 (TTL - 1, checksum IPv4 dihitung ulang, IP sumber asli tetap terjaga tanpa SNAT).
   - `ping` (ICMP), `traceroute`, TCP, dan UDP bekerja penuh antar-klien maupun ke IP server (`172.31.255.1`).
4. **Migrasi Otomatis & `setup.sh` One-Command**:
   - Jika `/opt/vpn/config.json` (dari setup `sing-box` / `wg-hub` sebelumnya) sudah ada, `setup.sh` otomatis mengimpor server key, peer, dan private key dari `client-*.conf` ke `/opt/vpn/state.json`.

---

## Cara Deploy dengan `setup.sh`

### Opsi A — Build Langsung di Server

Salin folder `wg-hub/` ke server, lalu jalankan `setup.sh`:

```bash
chmod +x setup.sh
./setup.sh \
  --subnet 172.31.255.0/24 \
  --wg-port 26276 \
  --web-port 26280 \
  --web-user admin \
  --web-pass 'GantiPasswordKuat123!' \
  --public-ip 172.241.7.165 \
  --fwd-ports 26279,26281
```

> Jika `go` belum terpasang di server, `setup.sh` akan mengunduh Go toolchain sementara ke `/tmp`, mengompilasi binary statis `/usr/local/bin/wg-hub`, lalu menghapus toolchain sementara tersebut.

### Opsi B — Cross-Compile di Mesin Lokal (Lebih Cepat)

```bash
# Di mesin lokal (Windows PowerShell / Linux / macOS)
cd wg-hub
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o wg-hub-linux-amd64 .
```

Salin `setup.sh` + `wg-hub-linux-amd64` ke server lalu jalankan `./setup.sh ...` — `setup.sh` otomatis mendeteksi dan memasang `wg-hub-linux-amd64` tanpa perlu kompilasi ulang di server.

---

## Helper Scripts di Server (`/opt/vpn/`)

| Script | Fungsi |
| :--- | :--- |
| `/opt/vpn/start.sh` | Menjalankan `wg-hub` di background (`setsid nohup`) sesuai `/opt/vpn/wg-hub.env` |
| `/opt/vpn/stop.sh` | Menghentikan `wg-hub` |
| `/opt/vpn/restart.sh` | Restart `wg-hub` |
| `/opt/vpn/status.sh` | Menampilkan status live peer WireGuard (handshake, RX/TX) dan daftar TCP port forward aktif |

## Uninstall / Undo Setup

```bash
# Uninstall bersih (hentikan wg-hub, hapus /usr/local/bin/wg-hub & seluruh /opt/vpn)
./setup.sh --uninstall

# Uninstall tanpa menghapus state.json, config.json, keys, dan *.conf
./setup.sh --uninstall --keep-data
```

## Catatan Pengujian

Jalankan seluruh suite pengujian otomatis (ping server, ping & TCP antar-klien tanpa SNAT, WebUI API, subnet IPAM, dan dynamic TCP port forward):

```bash
cd wg-hub
go test -v -count=1 ./...
```
