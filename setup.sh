#!/usr/bin/env bash
# =============================================================================
# wg-hub Setup Script — Userspace WireGuard L3 LAN + WebUI + Custom Port Forward
# =============================================================================
# Works without /dev/net/tun and without systemd (Docker, Podman, proot/Altare).
#
# Recommended usage (via .env file):
#   cp .env.example .env
#   nano .env
#   ./setup.sh
#
# Uninstall:
#   ./setup.sh --uninstall
#   ./setup.sh --uninstall --keep-data
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

log()      { printf '[wg-hub setup] %s\n' "$*"; }
log_warn() { printf '[wg-hub setup] WARNING: %s\n' "$*" >&2; }
log_err()  { printf '[wg-hub setup] ERROR: %s\n' "$*" >&2; }

usage() {
  cat <<'EOF'
Usage:
  cp .env.example .env && nano .env && ./setup.sh

Options:
  --env-file <PATH>      Load configuration from a custom .env file (default: ./.env)
  --uninstall            Stop wg-hub and cleanly remove binary & WORK_DIR (/opt/vpn)
  --keep-data            With --uninstall: keep state.json, config.json, keys & *.conf
  -h, --help             Show this help

All configuration variables can be set in .env (see .env.example):
  VPN_SUBNET, SERVER_WG_IP, VPN_PORT_UDP, PUBLIC_IP,
  WEBUI_PORT, WEBUI_USER, WEBUI_PASS, FORWARD_PORTS,
  EGRESS_ENABLED, EGRESS_BIND_IP, EGRESS_DNS,
  WORK_DIR, BIN_PATH, WG_HUB_BIN, SKIP_BUILD, GO_VERSION

Optional CLI overrides (if preferred over .env):
  --subnet, --server-ip, --wg-port, --web-port, --web-user, --web-pass,
  --public-ip, --fwd-ports, --egress, --egress-bind-ip, --egress-dns,
  --work-dir, --binary, --skip-build
EOF
}

# Safely load KEY=VALUE pairs from a .env file (CRLF-safe, ignores comments/blank lines).
load_env_file() {
  local file="$1"
  [[ -f "$file" ]] || return 0
  local line key val
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%$'\r'}"
    # Skip blank lines and comments
    [[ "$line" =~ ^[[:space:]]*$ || "$line" =~ ^[[:space:]]*# ]] && continue
    # Strip optional leading "export "
    line="${line#export }"
    [[ "$line" == *=* ]] || continue
    key="${line%%=*}"
    val="${line#*=}"
    # Trim whitespace around key
    key="${key#"${key%%[![:space:]]*}"}"
    key="${key%"${key##*[![:space:]]}"}"
    [[ "$key" =~ ^[A-Za-z_][A-Za-z0-9_]*$ ]] || continue
    # Trim leading/trailing spaces on value, then strip matching outer quotes
    val="${val#"${val%%[![:space:]]*}"}"
    val="${val%"${val##*[![:space:]]}"}"
    if [[ ${#val} -ge 2 ]]; then
      if [[ "${val:0:1}" == '"' && "${val: -1}" == '"' ]]; then
        val="${val:1:${#val}-2}"
      elif [[ "${val:0:1}" == "'" && "${val: -1}" == "'" ]]; then
        val="${val:1:${#val}-2}"
      fi
    fi
    printf -v "$key" '%s' "$val"
  done < "$file"
}

# Pre-scan for --env-file, --work-dir, -h/--help before loading .env
ENV_FILE="${ENV_FILE:-${SCRIPT_DIR}/.env}"
CLI_ARGS=("$@")
i=0
while [[ $i -lt ${#CLI_ARGS[@]} ]]; do
  case "${CLI_ARGS[$i]}" in
    --env-file)
      [[ $((i + 1)) -lt ${#CLI_ARGS[@]} ]] || { log_err "--env-file requires a path"; exit 1; }
      ENV_FILE="${CLI_ARGS[$((i + 1))]}"
      i=$((i + 2))
      ;;
    -h|--help)
      usage; exit 0
      ;;
    *)
      i=$((i + 1))
      ;;
  esac
done

# 1) Defaults
WORK_DIR="${WORK_DIR:-/opt/vpn}"
BIN_PATH="${BIN_PATH:-/usr/local/bin/wg-hub}"
WG_HUB_BIN="${WG_HUB_BIN:-}"
VPN_SUBNET="${VPN_SUBNET:-172.31.255.0/24}"
SERVER_WG_IP="${SERVER_WG_IP:-}"
VPN_PORT_UDP="${VPN_PORT_UDP:-26276}"
WEBUI_PORT="${WEBUI_PORT:-8080}"
WEBUI_USER="${WEBUI_USER:-admin}"
WEBUI_PASS="${WEBUI_PASS:-}"
PUBLIC_IP="${PUBLIC_IP:-${SERVER_IP:-}}"
FORWARD_PORTS="${FORWARD_PORTS:-}"
EGRESS_ENABLED="${EGRESS_ENABLED:-0}"
EGRESS_BIND_IP="${EGRESS_BIND_IP:-}"
EGRESS_DNS="${EGRESS_DNS:-}"
SKIP_BUILD="${SKIP_BUILD:-0}"
DO_UNINSTALL="${DO_UNINSTALL:-0}"
KEEP_DATA="${KEEP_DATA:-0}"
GO_VERSION="${GO_VERSION:-1.25.6}"

# 2) Preserve previous runtime settings if re-running setup.sh
if [[ -f "${WORK_DIR}/wg-hub.env" ]]; then
  load_env_file "${WORK_DIR}/wg-hub.env"
fi

# 3) Load .env (overrides defaults and previous wg-hub.env)
if [[ -f "$ENV_FILE" ]]; then
  log "Loading configuration from ${ENV_FILE}"
  load_env_file "$ENV_FILE"
  # Re-check WORK_DIR/wg-hub.env only for preserving WEBUI_PASS if .env left WEBUI_PASS empty
  if [[ -z "$WEBUI_PASS" && -f "${WORK_DIR}/wg-hub.env" ]]; then
    prev_pass="$(awk -F= '/^WEBUI_PASS=/{print substr($0, index($0,$2)); exit}' "${WORK_DIR}/wg-hub.env" 2>/dev/null || true)"
    [[ -n "$prev_pass" ]] && WEBUI_PASS="$prev_pass"
  fi
fi

# 4) Optional CLI flag overrides (highest priority)
PREBUILT_BIN="${WG_HUB_BIN}"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --env-file)       shift 2 ;;
    --subnet)         VPN_SUBNET="$2"; shift 2 ;;
    --server-ip)      SERVER_WG_IP="$2"; shift 2 ;;
    --wg-port)        VPN_PORT_UDP="$2"; shift 2 ;;
    --web-port)       WEBUI_PORT="$2"; shift 2 ;;
    --web-user)       WEBUI_USER="$2"; shift 2 ;;
    --web-pass)       WEBUI_PASS="$2"; shift 2 ;;
    --public-ip)      PUBLIC_IP="$2"; shift 2 ;;
    --fwd-ports)
      if [[ $# -ge 2 && "$2" != --* ]]; then
        FORWARD_PORTS="$2"; shift 2
      else
        FORWARD_PORTS=""; shift
      fi
      ;;
    --egress)         EGRESS_ENABLED=1; shift ;;
    --egress-bind-ip) EGRESS_BIND_IP="$2"; shift 2 ;;
    --egress-dns)     EGRESS_DNS="$2"; shift 2 ;;
    --work-dir)       WORK_DIR="$2"; shift 2 ;;
    --binary)         PREBUILT_BIN="$2"; shift 2 ;;
    --skip-build)     SKIP_BUILD=1; shift ;;
    --uninstall)      DO_UNINSTALL=1; shift ;;
    --keep-data)      KEEP_DATA=1; shift ;;
    -h|--help)        usage; exit 0 ;;
    *)                log_err "Unknown option: $1"; usage >&2; exit 1 ;;
  esac
done

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64)  echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) log_err "Unsupported architecture: $(uname -m)"; exit 1 ;;
  esac
}

detect_public_ip() {
  if [[ -n "$PUBLIC_IP" ]]; then
    return 0
  fi
  if command -v curl >/dev/null 2>&1; then
    PUBLIC_IP="$(curl -fsS -4 --max-time 5 https://ifconfig.me 2>/dev/null || curl -fsS -4 --max-time 5 https://api.ipify.org 2>/dev/null || true)"
  elif command -v wget >/dev/null 2>&1; then
    PUBLIC_IP="$(wget -qO- -T 5 https://ifconfig.me 2>/dev/null || true)"
  fi
  PUBLIC_IP="$(printf '%s' "$PUBLIC_IP" | tr -d '[:space:]')"
}

generate_password() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -base64 18 | tr -dc 'A-Za-z0-9' | head -c 16
  elif [[ -r /dev/urandom ]]; then
    tr -dc 'A-Za-z0-9' < /dev/urandom | head -c 16
  else
    date +%s%N | sha256sum | head -c 16
  fi
}

install_or_build_binary() {
  local arch
  arch="$(detect_arch)"

  if [[ "$SKIP_BUILD" == "1" && -x "$BIN_PATH" ]]; then
    log "Reusing existing binary: ${BIN_PATH}"
    return 0
  fi

  if [[ -n "$PREBUILT_BIN" ]]; then
    [[ -f "$PREBUILT_BIN" ]] || { log_err "Binary not found: $PREBUILT_BIN"; exit 1; }
    install -m 0755 "$PREBUILT_BIN" "$BIN_PATH"
    log "Installed binary from ${PREBUILT_BIN} -> ${BIN_PATH}"
    return 0
  fi

  if [[ -f "${SCRIPT_DIR}/wg-hub-linux-${arch}" ]]; then
    install -m 0755 "${SCRIPT_DIR}/wg-hub-linux-${arch}" "$BIN_PATH"
    log "Installed prebuilt binary from ${SCRIPT_DIR}/wg-hub-linux-${arch} -> ${BIN_PATH}"
    return 0
  fi

  [[ -f "${SCRIPT_DIR}/main.go" && -f "${SCRIPT_DIR}/go.mod" ]] || {
    log_err "Go source (main.go & go.mod) not found in ${SCRIPT_DIR}, and no --binary was provided."
    exit 1
  }

  local go_bin="" tmp_go=""
  if command -v go >/dev/null 2>&1; then
    go_bin="$(command -v go)"
  else
    log "Go compiler not found; downloading temporary Go ${GO_VERSION} (linux/${arch})..."
    tmp_go="$(mktemp -d /tmp/go-toolchain.XXXXXX)"
    local tarball="go${GO_VERSION}.linux-${arch}.tar.gz"
    if command -v curl >/dev/null 2>&1; then
      curl -fsSL "https://go.dev/dl/${tarball}" -o "${tmp_go}/${tarball}"
    elif command -v wget >/dev/null 2>&1; then
      wget -qO "${tmp_go}/${tarball}" "https://go.dev/dl/${tarball}"
    else
      log_err "curl or wget is required to download the Go toolchain."
      rm -rf "$tmp_go"
      exit 1
    fi
    tar -xzf "${tmp_go}/${tarball}" -C "$tmp_go"
    go_bin="${tmp_go}/go/bin/go"
  fi

  log "Compiling wg-hub (static linux/${arch}) with $($go_bin version)..."
  (
    cd "$SCRIPT_DIR"
    CGO_ENABLED=0 GOOS=linux GOARCH="$arch" "$go_bin" build -trimpath -ldflags="-s -w" -o "${BIN_PATH}.new" .
  )
  mv -f "${BIN_PATH}.new" "$BIN_PATH"
  chmod 0755 "$BIN_PATH"

  if [[ -n "$tmp_go" ]]; then
    rm -rf "$tmp_go"
    log "Cleaned up temporary Go toolchain."
  fi
  log "Built wg-hub binary at ${BIN_PATH}"
}

uninstall_wg_hub() {
  local work_clean
  work_clean="${WORK_DIR%/}"
  case "$work_clean" in
    ""|"/"|"/root"|"/home"|"/etc"|"/usr"|"/var"|"/opt"|"/tmp")
      log_err "Refusing to remove unsafe WORK_DIR: '${WORK_DIR}'"
      exit 1
      ;;
  esac

  log "Stopping wg-hub..."
  if pgrep -x wg-hub >/dev/null 2>&1; then
    pkill -x wg-hub 2>/dev/null || true
    sleep 1
    if pgrep -x wg-hub >/dev/null 2>&1; then
      pkill -9 -x wg-hub 2>/dev/null || true
      sleep 1
    fi
  fi

  log "Removing binary ${BIN_PATH}..."
  rm -f "$BIN_PATH" "${BIN_PATH}.new" /root/forward-to-8291.sh

  if [[ "$KEEP_DATA" == "1" ]]; then
    log "Removing wg-hub runtime files in ${work_clean} (keeping configs & keys)..."
    rm -rf "${work_clean}/wg-hub-src"
    rm -f "${work_clean}/wg-hub.env" \
          "${work_clean}/wg-hub.log" \
          "${work_clean}/wg-lan.sock" \
          "${work_clean}/wg-fwd.sock" \
          "${work_clean}/start.sh" \
          "${work_clean}/stop.sh" \
          "${work_clean}/restart.sh" \
          "${work_clean}/status.sh" \
          "${work_clean}/forward-to-8291.sh"
  else
    log "Removing ${work_clean} cleanly..."
    rm -rf "$work_clean"
  fi

  echo ""
  echo "================================================================="
  if [[ "$KEEP_DATA" == "1" ]]; then
    echo " wg-hub UNINSTALL COMPLETE (configs & keys kept in ${work_clean})"
  else
    echo " wg-hub CLEAN UNINSTALL COMPLETE"
  fi
  echo "================================================================="
  if pgrep -af wg-hub >/dev/null 2>&1; then
    log_warn "wg-hub process is still running!"
  else
    echo " Process   : none (clean)"
  fi
  echo " Binary    : ${BIN_PATH} (removed)"
  if [[ "$KEEP_DATA" != "1" ]]; then
    echo " Directory : ${work_clean} (removed)"
  fi
  echo "================================================================="
}

main() {
  if [[ "$DO_UNINSTALL" == "1" ]]; then
    uninstall_wg_hub
    return 0
  fi

  if [[ "$(id -u)" -ne 0 ]]; then
    log_warn "Not running as root; ensure write permissions for ${BIN_PATH} and ${WORK_DIR}."
  fi

  mkdir -p "$WORK_DIR"
  chmod 700 "$WORK_DIR"

  detect_public_ip
  if [[ -z "$WEBUI_PASS" && "$WEBUI_PORT" != "0" ]]; then
    WEBUI_PASS="$(generate_password)"
  fi

  install_or_build_binary

  # Sync source copy to ${WORK_DIR}/wg-hub-src if present next to setup.sh.
  if [[ -f "${SCRIPT_DIR}/main.go" ]]; then
    mkdir -p "${WORK_DIR}/wg-hub-src/web"
    cp -f "${SCRIPT_DIR}"/*.go "${SCRIPT_DIR}/go.mod" "${SCRIPT_DIR}/go.sum" "${WORK_DIR}/wg-hub-src/" 2>/dev/null || true
    cp -f "${SCRIPT_DIR}/web/index.html" "${WORK_DIR}/wg-hub-src/web/" 2>/dev/null || true
  fi

  local web_addr=""
  if [[ "$WEBUI_PORT" != "0" && -n "$WEBUI_PORT" ]]; then
    web_addr="0.0.0.0:${WEBUI_PORT}"
  fi

  # Normalize EGRESS_ENABLED to true/false
  local egress_flag="false"
  case "${EGRESS_ENABLED,,}" in
    1|true|yes|on) egress_flag="true" ;;
  esac

  # Initialize or update state.json + config.json
  local init_args=(
    -init
    -state "${WORK_DIR}/state.json"
    -c "${WORK_DIR}/config.json"
    -subnet "$VPN_SUBNET"
    -port "$VPN_PORT_UDP"
    "-egress=${egress_flag}"
  )
  [[ -n "$SERVER_WG_IP" ]]   && init_args+=(-server-ip "$SERVER_WG_IP")
  [[ -n "$PUBLIC_IP" ]]      && init_args+=(-public-ip "$PUBLIC_IP")
  [[ -n "$FORWARD_PORTS" ]]  && init_args+=(-fwd-ports "$FORWARD_PORTS")
  [[ -n "$EGRESS_BIND_IP" ]] && init_args+=(-egress-bind-ip "$EGRESS_BIND_IP")
  [[ -n "$EGRESS_DNS" ]]     && init_args+=(-egress-dns "$EGRESS_DNS")

  log "Initializing / validating WireGuard state..."
  "$BIN_PATH" "${init_args[@]}"

write_env_kv() {
  local k="$1" v="$2"
  printf "%s='%s'\n" "$k" "${v//\'/\'\\\'\'}"
}

# Save runtime environment file (0600) safely quoted for shell source
  {
    write_env_kv WORK_DIR "$WORK_DIR"
    write_env_kv BIN_PATH "$BIN_PATH"
    write_env_kv VPN_SUBNET "$VPN_SUBNET"
    write_env_kv SERVER_WG_IP "$SERVER_WG_IP"
    write_env_kv VPN_PORT_UDP "$VPN_PORT_UDP"
    write_env_kv WEBUI_PORT "$WEBUI_PORT"
    write_env_kv WEBUI_ADDR "$web_addr"
    write_env_kv WEBUI_USER "$WEBUI_USER"
    write_env_kv WEBUI_PASS "$WEBUI_PASS"
    write_env_kv PUBLIC_IP "$PUBLIC_IP"
    write_env_kv FORWARD_PORTS "$FORWARD_PORTS"
    write_env_kv EGRESS_ENABLED "$EGRESS_ENABLED"
    write_env_kv EGRESS_BIND_IP "$EGRESS_BIND_IP"
    write_env_kv EGRESS_DNS "$EGRESS_DNS"
  } > "${WORK_DIR}/wg-hub.env"
  chmod 0600 "${WORK_DIR}/wg-hub.env"

  # Write helper scripts
  cat > "${WORK_DIR}/start.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
source "${WORK_DIR}/wg-hub.env"
if pgrep -x wg-hub >/dev/null 2>&1; then
  echo "wg-hub is already running (PID: \$(pgrep -x wg-hub))"
  exit 0
fi
pkill -f "sing-box run -c ${WORK_DIR}/config.json" 2>/dev/null || true
export WG_HUB_WEB_USER="\${WEBUI_USER}"
export WG_HUB_WEB_PASS="\${WEBUI_PASS}"
setsid nohup "\${BIN_PATH}" \\
  -state "${WORK_DIR}/state.json" \\
  -c "${WORK_DIR}/config.json" \\
  -uapi "${WORK_DIR}/wg-lan.sock" \\
  -fwd-sock "${WORK_DIR}/wg-fwd.sock" \\
  -web "\${WEBUI_ADDR}" \\
  > "${WORK_DIR}/wg-hub.log" 2>&1 < /dev/null &
sleep 1
pgrep -af wg-hub
EOF
  chmod 0755 "${WORK_DIR}/start.sh"

  cat > "${WORK_DIR}/stop.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
pkill -x wg-hub 2>/dev/null || true
sleep 1
echo "wg-hub stopped."
EOF
  chmod 0755 "${WORK_DIR}/stop.sh"

  cat > "${WORK_DIR}/restart.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
"${WORK_DIR}/stop.sh"
"${WORK_DIR}/start.sh"
EOF
  chmod 0755 "${WORK_DIR}/restart.sh"

  cat > "${WORK_DIR}/status.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
"${BIN_PATH}" -status -uapi "${WORK_DIR}/wg-lan.sock"
echo ""
echo "Active TCP forwards:"
"${BIN_PATH}" -fwd-sock "${WORK_DIR}/wg-fwd.sock" -fwd-list || true
EOF
  chmod 0755 "${WORK_DIR}/status.sh"

  # Restart cleanly with new binary & settings
  log "Starting wg-hub..."
  "${WORK_DIR}/stop.sh" >/dev/null 2>&1 || true
  "${WORK_DIR}/start.sh"

  sleep 1
  echo ""
  echo "================================================================="
  echo " wg-hub IS READY"
  echo "================================================================="
  echo " VPN Subnet     : ${VPN_SUBNET}"
  echo " WireGuard UDP  : ${PUBLIC_IP:-<SERVER_IP>}:${VPN_PORT_UDP}"
  if [[ -n "$web_addr" ]]; then
    echo " WebUI URL      : http://${PUBLIC_IP:-<SERVER_IP>}:${WEBUI_PORT}"
    echo " WebUI User     : ${WEBUI_USER}"
    echo " WebUI Password : ${WEBUI_PASS}"
  else
    echo " WebUI          : disabled (WEBUI_PORT=0)"
  fi
  echo " Peer-to-Peer   : True L3 Hairpin (client-to-client ping/TCP/UDP enabled)"
  echo " Egress Mode    : $([[ "$egress_flag" == "true" ]] && echo "ENABLED (opt-in 0.0.0.0/0 -> ${PUBLIC_IP:-default route})" || echo "disabled (split-tunnel LAN default)")"
  echo " Helper Scripts : ${WORK_DIR}/{start,stop,restart,status}.sh"
  echo " Log            : ${WORK_DIR}/wg-hub.log"
  echo "================================================================="

  if command -v ss >/dev/null 2>&1; then
    echo ""
    echo "Listening sockets:"
    ss -tulnp 2>/dev/null | grep -E "(:${VPN_PORT_UDP}\b|:${WEBUI_PORT}\b)" || true
  fi
}

main "$@"
