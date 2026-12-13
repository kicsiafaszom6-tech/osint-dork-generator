#!/usr/bin/env bash
# The OSINT Vault on your own Linux laptop, public on the internet through a free Cloudflare tunnel.
#
#   bash deploy/laptop/install.sh                 # public, no password (anyone can use it)
#   bash deploy/laptop/install.sh 'long-password' # public, with a password
#
# What it sets up (systemd user services, no root needed except one 'loginctl enable-linger'):
#   osint-vault.service         the app on 127.0.0.1:8080, restarts by itself, at most 6 GB RAM
#   osint-vault-tunnel.service  cloudflared: a https://….trycloudflare.com address that reaches the app
#   osint-vault-update.timer    hourly: downloads the newest version and restarts the app (same address)
# Both start when the laptop boots. The public address:  bash deploy/laptop/install.sh --url
# Stop: systemctl --user stop osint-vault-tunnel osint-vault   ·   remove: bash deploy/laptop/install.sh --remove
set -euo pipefail

APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
UNIT_DIR="$HOME/.config/systemd/user"
BIN="$APP_DIR/cloudflared"
PORT="${PORT:-8080}"
LOG="$HOME/.cache/osint-vault-tunnel.log"

url() {
  grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' "$LOG" 2>/dev/null | tail -1 || true
}

if [ "${1:-}" = "--url" ]; then
  u="$(url)"
  if [ -n "$u" ]; then echo "$u"; else echo "No address yet (is the tunnel running? systemctl --user status osint-vault-tunnel)"; exit 1; fi
  exit 0
fi
if [ "${1:-}" = "--remove" ]; then
  systemctl --user disable --now osint-vault-update.timer osint-vault-tunnel osint-vault 2>/dev/null || true
  rm -f "$UNIT_DIR/osint-vault.service" "$UNIT_DIR/osint-vault-tunnel.service" "$UNIT_DIR/osint-vault.env" \
        "$UNIT_DIR/osint-vault-update.service" "$UNIT_DIR/osint-vault-update.timer"
  systemctl --user daemon-reload
  echo "Removed. (The program folder was kept: $APP_DIR)"; exit 0
fi

PASSWORD="${1:-}"
case "$PASSWORD" in
  *"'"*|*'\'*|*$'\n'*) echo "The password must not contain an apostrophe ('), backslash (\\) or line break."; exit 1 ;;
esac
if [ -n "$PASSWORD" ] && [ "${#PASSWORD}" -lt 12 ]; then echo "Use a password of at least 12 characters."; exit 1; fi
command -v python3 >/dev/null || { echo "python3 is missing. Install it: sudo apt install python3"; exit 1; }
python3 -c 'import sys; sys.exit(sys.version_info < (3, 8))' || { echo "Python 3.8 or newer is required."; exit 1; }
command -v systemctl >/dev/null || { echo "This needs systemd (Ubuntu, Mint, Debian, Fedora … all have it)."; exit 1; }

# cloudflared: the free tunnel (no account, no router settings)
if [ ! -x "$BIN" ]; then
  case "$(uname -m)" in
    x86_64|amd64) arch=amd64 ;;
    aarch64|arm64) arch=arm64 ;;
    armv7l|armv6l) arch=arm ;;
    *) echo "Unknown processor: $(uname -m)"; exit 1 ;;
  esac
  echo "Downloading cloudflared ($arch)…"
  curl -fsSL -o "$BIN.tmp" "https://github.com/cloudflare/cloudflared/releases/latest/download/cloudflared-linux-$arch"
  chmod +x "$BIN.tmp" && mv "$BIN.tmp" "$BIN"
fi

mkdir -p "$UNIT_DIR" "$(dirname "$LOG")"
umask 077            # the password file is readable only by you
{
  echo "OSINT_VAULT_TRUST_PROXY=1"
  echo "OSINT_VAULT_ALLOWED_HOSTS=.trycloudflare.com"
  echo "NO_COLOR=1"
  if [ -n "$PASSWORD" ]; then echo "OSINT_VAULT_PASSWORD='$PASSWORD'"; fi
} > "$UNIT_DIR/osint-vault.env"
umask 022

cat > "$UNIT_DIR/osint-vault.service" <<EOF
[Unit]
Description=The OSINT Vault (web)
After=network-online.target

[Service]
WorkingDirectory=$APP_DIR
EnvironmentFile=$UNIT_DIR/osint-vault.env
ExecStart=$(command -v python3) $APP_DIR/dork.py --serve --host 127.0.0.1 --port $PORT
Restart=always
RestartSec=3
MemoryMax=6G
Nice=5

[Install]
WantedBy=default.target
EOF

cat > "$UNIT_DIR/osint-vault-tunnel.service" <<EOF
[Unit]
Description=The OSINT Vault public address (Cloudflare tunnel)
After=osint-vault.service network-online.target
Wants=osint-vault.service

[Service]
ExecStartPre=/bin/rm -f $LOG
ExecStart=$BIN tunnel --no-autoupdate --url http://127.0.0.1:$PORT
StandardOutput=append:$LOG
StandardError=append:$LOG
Restart=always
RestartSec=5
MemoryMax=1G

[Install]
WantedBy=default.target
EOF

cat > "$UNIT_DIR/osint-vault-update.service" <<EOF
[Unit]
Description=The OSINT Vault self-update
After=network-online.target

[Service]
Type=oneshot
ExecStart=/bin/bash $APP_DIR/deploy/laptop/update.sh
EOF

cat > "$UNIT_DIR/osint-vault-update.timer" <<EOF
[Unit]
Description=The OSINT Vault self-update, hourly

[Timer]
OnBootSec=5min
OnUnitActiveSec=1h
Persistent=true

[Install]
WantedBy=timers.target
EOF

systemctl --user daemon-reload
systemctl --user enable --now osint-vault.service osint-vault-tunnel.service
systemctl --user enable --now osint-vault-update.timer || true
# a re-run picks up the newest code at once (the tunnel keeps its address)
systemctl --user try-restart osint-vault.service || true
# keep running after logout and start at boot without logging in
if ! loginctl show-user "$USER" -p Linger 2>/dev/null | grep -q yes; then
  echo "Start on boot even if you do not log in (asks for your password once):"
  sudo loginctl enable-linger "$USER" || echo "  (skipped: starts only after you log in)"
fi

echo "Waiting for the public address…"
u=""
for _ in $(seq 1 30); do u="$(url)"; if [ -n "$u" ]; then break; fi; sleep 1; done
echo
if [ -n "$u" ]; then
  echo "DONE. Public address:  $u"
else
  echo "The program is running (http://localhost:$PORT). Query the public address later with:  bash $0 --url"
fi
if [ -z "$PASSWORD" ]; then echo "Warning: running without a password, anyone can use it. With a password: bash $0 'long-password'"; fi
echo "The address changes on every restart. Query it with:  bash $0 --url"
echo "Automatic update: hourly (log: journalctl --user -u osint-vault-update)"
