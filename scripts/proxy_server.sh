#!/usr/bin/env bash
# Osy Infra: idempotent Xray (VLESS + REALITY + XTLS-Vision over raw TCP, or XHTTP) installer for a VPS.
# Needs no domain and no certificate. Must run as root.
#
# Environment:
#   XRAY_ACTION   install | rotate | status | probe | show | restart | logs | uninstall   (default: install)
#   XRAY_PORT     listen port (default: 443, or the port from a previous install)
#   XRAY_TRANSPORT tcp | xhttp (default: tcp, or the one from a previous install). tcp is the
#                 fastest; xhttp is slower, but long raw TCP sessions are not banned with it.
#   XRAY_SNI      REALITY camouflage host (default: auto-picked from a vetted list)
#   XRAY_VERSION  pin an Xray release, e.g. v26.6.27 (default: latest)
#
# The last stdout line is `OSY_RESULT {json}` for machine consumption.
#
# Diagnostics: every step is written to stderr AND to $LOG_FILE. A failing command is reported
# with its exit code, line number and text (ERR trap), and the EXIT trap always prints a final
# "FAILED" line with the last step, so the script can never die silently.
# 
set -Eeuo pipefail

ACTION="${XRAY_ACTION:-install}"
CONF_DIR=/usr/local/etc/xray
CONF="$CONF_DIR/config.json"
STATE="$CONF_DIR/osy-state.env"
LOG_FILE=/var/log/osy-xray.log
STEP="start"
REPORTED=0

_emit() { # $1 = line; stderr is what the caller sees, the file is for later
  printf '%s\n' "$1" >&2
  printf '%s %s\n' "$(date '+%F %T' 2>/dev/null || true)" "$1" >>"$LOG_FILE" 2>/dev/null || true
}
log() { STEP="$*"; _emit "[xray] $*"; }
die() { REPORTED=1; _emit "[xray] ERROR: $*"; exit 1; }

on_err() { # runs for every command that fails under `set -e` (also inside functions)
  local rc=$? line="${1:-?}" cmd="${2:-?}"
  REPORTED=1
  _emit "[xray] ERROR: command failed with exit code $rc at line $line: $cmd"
}
on_exit() {
  local rc=$?
  if [ "$rc" -ne 0 ]; then
    [ "$REPORTED" = 1 ] || _emit "[xray] ERROR: aborted with exit code $rc"
    _emit "[xray] FAILED (action=$ACTION, exit=$rc), last step: $STEP. Full log: $LOG_FILE"
  fi
}
trap 'on_err "$LINENO" "$BASH_COMMAND"' ERR
trap on_exit EXIT
trap 'REPORTED=1; _emit "[xray] ERROR: interrupted by SIGTERM/SIGINT"; exit 143' TERM INT HUP

[ "$(id -u)" = 0 ] || die "must run as root"
command -v systemctl >/dev/null 2>&1 || die "systemd is required"

# ---------- helpers -------------------------------------------------------

pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq "$@"
  elif command -v dnf >/dev/null 2>&1; then dnf install -y -q "$@"
  elif command -v yum >/dev/null 2>&1; then yum install -y -q "$@"
  elif command -v pacman >/dev/null 2>&1; then pacman -S --needed --noconfirm "$@"
  elif command -v apk >/dev/null 2>&1; then apk add --no-cache "$@"
  else die "unsupported package manager, install manually: $*"; fi
}

ensure_deps() {
  local missing=()
  for t in curl unzip openssl; do command -v "$t" >/dev/null 2>&1 || missing+=("$t"); done
  # `ss` (iproute2) is used for the port checks; minimal images may not have it
  if ! command -v ss >/dev/null 2>&1; then
    if command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then missing+=(iproute); else missing+=(iproute2); fi
  fi
  if [ ${#missing[@]} -gt 0 ]; then
    log "installing: ${missing[*]}"
    pkg_install "${missing[@]}" ca-certificates
  fi
}

ensure_user() {
  if ! id -u xray >/dev/null 2>&1; then
    if command -v useradd >/dev/null 2>&1; then
      useradd -r -s /usr/sbin/nologin -d /nonexistent -M xray 2>/dev/null \
        || useradd -r -s /bin/false -d /nonexistent -M xray
    elif command -v adduser >/dev/null 2>&1; then
      adduser -S -D -H -s /sbin/nologin xray
    else
      die "cannot create system user 'xray': useradd/adduser not found"
    fi
  fi
  if ! getent group xray >/dev/null 2>&1; then
    groupadd -r xray 2>/dev/null || addgroup -S xray 2>/dev/null || true
    usermod -g xray xray 2>/dev/null || true
  fi
}

# Parse `xray x25519` for every known output format:
#   old: "Private key: X" / "Public key: Y"
#   new: "PrivateKey: X" / "Password: Y" / "Hash32: Z"   (Password == public key)
#   mid: "PrivateKey: X" / "Password (PublicKey): Y"
parse_x25519() { # $1 = field (priv|pub), stdin = xray output
  awk -F': *' -v want="$1" '
    { k = tolower($1); gsub(/[ \t]/, "", k); v = $2; gsub(/[ \t\r]/, "", v) }
    want == "priv" && (k == "privatekey") { print v; exit }
    want == "pub"  && (k == "publickey" || k == "password" || k == "password(publickey)") { print v; exit }'
}

# NOTE: never write `cmd | grep -q` / `cmd | head` under `pipefail`: grep/head close the pipe early,
# the producer gets SIGPIPE (exit 141) and the whole pipeline "fails" although it matched.
# Capture the output first, then test it.
is_cloudflare() { # sites behind Cloudflare would turn the VPS into a forwarder for scanners
  local hdr
  hdr=$(curl -sI --max-time 5 "https://$1" 2>/dev/null || true)
  grep -qiE '^(cf-ray:|server: *cloudflare)' <<<"$hdr"
}

# Prints the handshake time in ms if the host supports TLS 1.3 + h2 and is not behind Cloudflare.
probe_sni() {
  local h="$1" t0 t1 out
  t0=$(date +%s%N)
  out=$(timeout 8 openssl s_client -connect "$h:443" -servername "$h" -tls1_3 -alpn h2 </dev/null 2>/dev/null) || return 1
  t1=$(date +%s%N)
  grep -q 'TLSv1.3' <<<"$out" || return 1
  grep -qi 'ALPN protocol: h2' <<<"$out" || return 1
  is_cloudflare "$h" && return 1
  echo $(( (t1 - t0) / 1000000 ))
}

pick_sni() {
  local best="" best_ms=999999 ms h
  for h in www.microsoft.com www.apple.com dl.google.com www.samsung.com www.nvidia.com \
           addons.mozilla.org www.oracle.com www.amd.com www.intel.com www.cisco.com \
           www.asus.com www.sony.com; do
    if ms=$(probe_sni "$h"); then
      log "candidate $h: ${ms}ms"
      if [ "$ms" -lt "$best_ms" ]; then best="$h"; best_ms="$ms"; fi
    fi
  done
  [ -n "$best" ] || { log "no candidate passed the probe, falling back to www.microsoft.com"; best=www.microsoft.com; }
  printf '%s\n' "$best"
}

port_busy_by_other() { # $1 = port
  local line
  line=$(ss -Hltnp "sport = :$1" 2>/dev/null | head -n1 || true)
  [ -n "$line" ] && ! grep -q '"xray"' <<<"$line"
}

listening_on() { # $1 = port; true if anything listens on it
  local out
  out=$(ss -Hltn "sport = :$1" 2>/dev/null || true)
  [ -n "$out" ]
}

open_firewall() { # $1 = port
  local st
  if command -v ufw >/dev/null 2>&1; then
    st=$(ufw status 2>/dev/null || true)
    if grep -q '^Status: active' <<<"$st"; then
      ufw allow "$1/tcp" >/dev/null && log "ufw: allowed $1/tcp"
    fi
  fi
  if command -v firewall-cmd >/dev/null 2>&1 && systemctl is-active --quiet firewalld; then
    firewall-cmd --permanent --add-port="$1/tcp" >/dev/null && firewall-cmd --reload >/dev/null && log "firewalld: allowed $1/tcp"
  fi
}

enable_bbr() {
  if modprobe tcp_bbr 2>/dev/null || grep -qw bbr /proc/sys/net/ipv4/tcp_available_congestion_control 2>/dev/null; then
    printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' >/etc/sysctl.d/99-osy-bbr.conf
    sysctl -q -p /etc/sysctl.d/99-osy-bbr.conf >/dev/null 2>&1 || true
  fi
}

install_xray() {
  local tmp; tmp=$(mktemp)
  log "downloading the official installer"
  curl -fsSL --retry 3 -o "$tmp" https://github.com/XTLS/Xray-install/raw/main/install-release.sh \
    || die "cannot download Xray-install (is GitHub reachable from this VPS?)"
  if [ -n "${XRAY_VERSION:-}" ]; then bash "$tmp" install --version "$XRAY_VERSION"; else bash "$tmp" install; fi
  rm -f "$tmp"
  command -v xray >/dev/null 2>&1 || die "xray binary not found after install"
}

load_state() {
  [ -f "$STATE" ] && . "$STATE" || true
  # a state written before XHTTP existed describes a raw TCP server
  if [ -n "${UUID:-}" ] && [ -z "${TRANSPORT:-}" ]; then TRANSPORT=tcp; fi
  XPATH="${XPATH:-}"
}

save_state() {
  umask 077
  mkdir -p "$CONF_DIR"
  cat >"$STATE" <<EOS
UUID='$UUID'
PRIV='$PRIV'
PUB='$PUB'
SID='$SID'
SNI='$SNI'
PORT='$PORT'
TRANSPORT='$TRANSPORT'
XPATH='$XPATH'
EOS
  chown root:root "$STATE"
  chmod 600 "$STATE"
}

# Always run Xray from OUR unit and OUR config path. A distro package (or an old official
# install) may ship its own unit/drop-ins pointing at another config dir (`-confdir`, /etc/xray, ...),
# which makes the service start with no config at all (it then waits for a config on stdin: "EOF").
# /etc/systemd/system takes precedence over /usr/lib/systemd/system, and stale drop-ins are removed.
ensure_unit() {
  local bin unit=/etc/systemd/system/xray.service tmp
  bin=$(command -v xray) || die "xray binary not found"
  tmp=$(mktemp)
  cat >"$tmp" <<EOU
[Unit]
Description=Xray (managed by Osy)
Documentation=https://github.com/XTLS/Xray-core
After=network.target nss-lookup.target

[Service]
User=xray
NoNewPrivileges=true
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=$bin run -c $CONF
Restart=on-failure
RestartPreventExitStatus=23
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOU
  local changed=0
  if ! cmp -s "$tmp" "$unit"; then install -m 644 "$tmp" "$unit"; changed=1; fi
  rm -f "$tmp"
  if [ -d /etc/systemd/system/xray.service.d ]; then rm -rf /etc/systemd/system/xray.service.d; changed=1; fi
  [ "$changed" = 0 ] || { systemctl daemon-reload; log "systemd unit written: $unit"; }
}

# A config is usable only if it exists, is non-empty and xray accepts it.
config_ok() { [ -s "$CONF" ] && xray run -test -c "$CONF" >/dev/null 2>&1; }

write_config() {
  local tmp NETWORK=tcp CLIENT_FLOW='"flow": "xtls-rprx-vision", ' XHTTP_SETTINGS=""
  if [ "$TRANSPORT" = xhttp ]; then
    # XHTTP carries the stream itself: no Vision flow. mode=auto accepts every client mode.
    NETWORK=xhttp; CLIENT_FLOW=""
    XHTTP_SETTINGS=$'\n        "xhttpSettings": { "path": "'"$XPATH"'", "mode": "auto" },'
  fi
   tmp=$(mktemp /tmp/osy-xray.XXXXXX.json) # WARNING: xray requires .json file extension!
  cat >"$tmp" <<EOC
{
  "log": { "loglevel": "warning" },
  "inbounds": [
    {
      "tag": "vless-reality",
      "listen": "0.0.0.0",
      "port": $PORT,
      "protocol": "vless",
      "settings": {
        "clients": [ { "id": "$UUID", $CLIENT_FLOW"email": "osy" } ],
        "decryption": "none"
      },
      "streamSettings": {
        "network": "$NETWORK",
        "security": "reality",$XHTTP_SETTINGS
        "realitySettings": {
          "show": false,
          "dest": "$SNI:443",
          "xver": 0,
          "serverNames": [ "$SNI" ],
          "privateKey": "$PRIV",
          "shortIds": [ "$SID" ]
        }
      },
      "sniffing": { "enabled": true, "destOverride": [ "http", "tls", "quic" ], "routeOnly": true }
    }
  ],
  "outbounds": [
    { "tag": "direct", "protocol": "freedom" },
    { "tag": "block", "protocol": "blackhole" }
  ],
  "routing": {
    "domainStrategy": "AsIs",
    "rules": [
      { "type": "field", "ip": [ "127.0.0.0/8", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "169.254.0.0/16", "100.64.0.0/10", "::1/128", "fc00::/7", "fe80::/10" ], "outboundTag": "block" },
      { "type": "field", "protocol": [ "bittorrent" ], "outboundTag": "block" }
    ]
  }
}
EOC
  log "validating config"
  local test_out
  if ! test_out=$(xray run -test -c "$tmp" 2>&1); then
    printf '%s\n' "$test_out" >&2
    sed 's/"privateKey": ".*"/"privateKey": "<hidden>"/' "$tmp" >&2
    rm -f "$tmp"
    die "xray rejected the generated config"
  fi
  mkdir -p "$CONF_DIR"
  chmod 750 "$CONF_DIR"
  [ -f "$CONF" ] && cp -a "$CONF" "$CONF.bak" || true
  install -m 640 -o root -g xray "$tmp" "$CONF"
  rm -f "$tmp"
  chown root:xray "$CONF_DIR" "$CONF"
}

emit_result() {
  local ver
  ver=$(xray version 2>/dev/null || true)
  ver=$(awk 'NR == 1 { print $2 }' <<<"$ver")
  printf 'OSY_RESULT {"uuid":"%s","public_key":"%s","short_id":"%s","sni":"%s","port":%s,"version":"%s","transport":"%s","path":"%s"}\n' \
    "$UUID" "$PUB" "$SID" "$SNI" "$PORT" "${ver:-unknown}" "$TRANSPORT" "$XPATH"
}

# ---------- actions -------------------------------------------------------

case "$ACTION" in
  status)
    if ! command -v xray >/dev/null 2>&1; then log "xray is not installed"; exit 0; fi
    echo "service: $(systemctl is-active xray 2>/dev/null || true)"
    xray version 2>/dev/null | head -n1 || true
    if [ ! -s "$CONF" ]; then log "PROBLEM: config $CONF is missing or empty (run install)";
    elif ! xray run -test -c "$CONF" >/dev/null 2>&1; then log "PROBLEM: config $CONF is invalid (run install)"; fi
    exec_line=$(systemctl show xray -p ExecStart --value 2>/dev/null | grep -o 'argv\[\]=[^;]*' | head -n1 || true)
    case "$exec_line" in *"$CONF"*) ;; *) [ -z "$exec_line" ] || log "PROBLEM: unit does not use $CONF ($exec_line); restart/install will fix it" ;; esac
    ss -Hltnp 2>/dev/null | grep xray || log "PROBLEM: xray is not listening"
    journalctl -u xray -n 15 --no-pager 2>/dev/null || true
    load_state
    if [ -n "${UUID:-}" ]; then emit_result; fi
    exit 0 ;;

  show)
    load_state; [ -n "${UUID:-}" ] || die "no osy-managed Xray config on this server"
    emit_result; exit 0 ;;

  probe)
    # Read-only health check used by `install` to decide whether the server needs any work.
    # Exit 0 + OSY_RESULT: configured and working (a second machine can simply join it).
    # Exit 3 + reason: installing/repairing is needed.
    command -v xray >/dev/null 2>&1 || { log "xray is not installed"; exit 3; }
    load_state
    [ -n "${UUID:-}" ] || { log "no osy-managed config on this server"; exit 3; }
    if [ -n "${XRAY_TRANSPORT:-}" ] && [ "$XRAY_TRANSPORT" != "$TRANSPORT" ]; then log "server uses $TRANSPORT, $XRAY_TRANSPORT requested"; exit 3; fi
    config_ok || { log "config $CONF is missing, empty or invalid"; exit 3; }
    exec_line=$(systemctl show xray -p ExecStart --value 2>/dev/null || true)
    grep -qF -- "$CONF" <<<"$exec_line" || { log "systemd unit does not use $CONF"; exit 3; }
    systemctl is-active --quiet xray || { log "xray service is not running"; exit 3; }
    listening_on "${PORT:-443}" || { log "xray is not listening on port ${PORT:-443}"; exit 3; }
    emit_result; exit 0 ;;

  logs)
    journalctl -u xray -n 60 --no-pager 2>&1 || true; exit 0 ;;

  restart)
    command -v xray >/dev/null 2>&1 || die "xray is not installed (run install)"
    config_ok || die "xray config $CONF is missing, empty or invalid (run install to regenerate it)"
    ensure_user
    ensure_unit
    systemctl enable xray >/dev/null 2>&1 || true
    systemctl restart xray && sleep 1 && systemctl is-active --quiet xray \
      || { journalctl -u xray -n 30 --no-pager >&2; die "xray failed to start"; }
    log "xray restarted"; exit 0 ;;

  uninstall)
    systemctl disable --now xray >/dev/null 2>&1 || true
    tmp=$(mktemp)
    curl -fsSL -o "$tmp" https://github.com/XTLS/Xray-install/raw/main/install-release.sh && bash "$tmp" remove --purge || true
    rm -f "$tmp" "$STATE" /etc/sysctl.d/99-osy-bbr.conf /etc/systemd/system/xray.service
    rm -rf /etc/systemd/system/xray.service.d "$CONF_DIR"
    systemctl daemon-reload
    log "xray removed"; exit 0 ;;

  install|rotate) ;;

  *) die "unknown XRAY_ACTION '$ACTION'" ;;
esac

ensure_deps
command -v xray >/dev/null 2>&1 || install_xray
ensure_user

UUID=""; PRIV=""; PUB=""; SID=""; SNI=""; PORT=""; TRANSPORT=""; XPATH=""
load_state
[ "$ACTION" = rotate ] && { UUID=""; PRIV=""; PUB=""; SID=""; }

if [ -z "$PRIV" ] || [ -z "$PUB" ]; then
  out=$(xray x25519)
  PRIV=$(parse_x25519 priv <<<"$out"); PUB=$(parse_x25519 pub <<<"$out")
  [ -n "$PRIV" ] && [ -n "$PUB" ] || die "cannot parse 'xray x25519' output"
fi
[ -n "$UUID" ] || UUID=$(xray uuid)
[ -n "$SID" ]  || SID=$(openssl rand -hex 8)

# raw TCP by default; an explicit XRAY_TRANSPORT wins, otherwise the server keeps the transport it
# already has (a plain `install` never switches a working server). Keys, UUID and port are kept.
TRANSPORT="${XRAY_TRANSPORT:-${TRANSPORT:-tcp}}"
case "$TRANSPORT" in xhttp|tcp) ;; *) die "bad transport '$TRANSPORT' (tcp or xhttp)";; esac
if [ "$TRANSPORT" = xhttp ] && [ -z "$XPATH" ]; then XPATH="/$(openssl rand -hex 6)"; fi
[ "$TRANSPORT" = xhttp ] || XPATH=""

PORT="${XRAY_PORT:-${PORT:-443}}"
case "$PORT" in ''|*[!0-9]*) die "bad port '$PORT'";; esac
[ "$PORT" -ge 1 ] && [ "$PORT" -le 65535 ] || die "port out of range"
port_busy_by_other "$PORT" && die "port $PORT is already used by another process: $(ss -Hltnp "sport = :$PORT" | head -n1)"

if [ -n "${XRAY_SNI:-}" ]; then
  SNI="$XRAY_SNI"
  probe_sni "$SNI" >/dev/null || log "WARNING: $SNI does not look like a good REALITY target (needs TLS 1.3 + h2, not behind Cloudflare)"
elif [ -z "$SNI" ]; then
  log "probing REALITY camouflage candidates"
  SNI=$(pick_sni | awk 'NF { line = $0 } END { gsub(/[[:space:]]/, "", line); print line }')
  [ -n "$SNI" ] || die "failed to determine SNI"
fi
log "camouflage target: $SNI"

ensure_unit
write_config
save_state
open_firewall "$PORT"
enable_bbr
systemctl enable xray >/dev/null 2>&1 || true
systemctl restart xray
sleep 2
systemctl is-active --quiet xray || { journalctl -u xray -n 30 --no-pager >&2; die "xray failed to start"; }
listening_on "$PORT" || die "xray is active but not listening on $PORT"
log "xray is up on port $PORT"
emit_result
