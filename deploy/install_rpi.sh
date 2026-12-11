#!/usr/bin/env bash
# Idempotent setup script for Raspberry Pi OS Lite (Bookworm / Trixie) on RPi 2
set -euo pipefail

if [[ "${EUID}" -ne 0 ]]; then
  echo "Run as root: sudo bash deploy/install_rpi.sh"
  exit 1
fi

APP_DIR="/opt/pi-sec-archiver"
CFG_DIR="/etc/pi-sec-archiver"
DATA_ROOT="/var/lib/pi-sec-archiver"

echo "[1/5] Ensuring system user 'archiver' exists..."
if ! id -u archiver >/dev/null 2>&1; then
  useradd --system --home-dir "${DATA_ROOT}" --shell /usr/sbin/nologin archiver
fi

echo "[2/5] Installing application files to ${APP_DIR}..."
mkdir -p "${APP_DIR}" "${CFG_DIR}" "${DATA_ROOT}/data"
cp -r archiver main.py README.md ARCHITECTURE.md "${APP_DIR}/"
chmod +x "${APP_DIR}/main.py"

echo "[3/5] Preparing configuration in ${CFG_DIR}/config.toml..."
if [[ ! -f "${CFG_DIR}/config.toml" ]]; then
  sed 's|data_dir = "./data"|data_dir = "/var/lib/pi-sec-archiver/data"|' \
    config.example.toml > "${CFG_DIR}/config.toml"
  echo "Created ${CFG_DIR}/config.toml — edit it with your Basic Auth password, Telegram token, and allowed_user_ids!"
fi
chown -R root:archiver "${CFG_DIR}"
chmod 750 "${CFG_DIR}"
chmod 640 "${CFG_DIR}/config.toml"

echo "[4/5] Setting archive data permissions on ${DATA_ROOT}..."
chown -R archiver:archiver "${DATA_ROOT}"
chmod 750 "${DATA_ROOT}"

echo "[5/5] Installing systemd service..."
cp deploy/pi-sec-archiver.service /etc/systemd/system/pi-sec-archiver.service
systemctl daemon-reload
systemctl enable pi-sec-archiver.service

echo ""
echo "Done! Next steps:"
echo "  1. Edit config:  sudo nano ${CFG_DIR}/config.toml"
echo "  2. Start daemon: sudo systemctl start pi-sec-archiver"
echo "  3. Check logs:   sudo journalctl -u pi-sec-archiver -f"
