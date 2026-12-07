#!/usr/bin/env bash
# =========================================================================
# TernaryMessanger (TM) Netcup RS 2000 Automated Deployment Script
# Domain: tm.polygonal.in
# Polygonal Research & Development Lab Pvt Ltd
# =========================================================================

set -e

echo "=== [1/6] Preparing Deployment Directory ==="
TARGET_DIR="/var/www/tm.polygonal.in"
mkdir -p "$TARGET_DIR"

echo "=== [2/6] Syncing Application Core ==="
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cp -r "$SCRIPT_DIR/crypto" "$TARGET_DIR/"
cp -r "$SCRIPT_DIR/server" "$TARGET_DIR/"
cp -r "$SCRIPT_DIR/web" "$TARGET_DIR/"

echo "=== [3/6] Setting Up Python Virtual Environment ==="
if [ ! -d "$TARGET_DIR/venv" ]; then
    python3 -m venv "$TARGET_DIR/venv"
fi
"$TARGET_DIR/venv/bin/pip" install --upgrade pip
"$TARGET_DIR/venv/bin/pip" install fastapi uvicorn websockets cryptography httpx

echo "=== [4/6] Installing Systemd Service ==="
cp "$SCRIPT_DIR/server/ternarymessanger.service" /etc/systemd/system/
systemctl daemon-reload
systemctl enable ternarymessanger.service
systemctl restart ternarymessanger.service

echo "=== [5/6] Configuring Nginx Reverse Proxy ==="
cp "$SCRIPT_DIR/server/nginx-tm.conf" /etc/nginx/sites-available/tm.polygonal.in
ln -sf /etc/nginx/sites-available/tm.polygonal.in /etc/nginx/sites-enabled/tm.polygonal.in

# Verify Nginx syntax
nginx -t
systemctl reload nginx

echo "=== [6/6] Verifying SSL Certificates ==="
if [ ! -f /etc/letsencrypt/live/tm.polygonal.in/fullchain.pem ]; then
    echo "[INFO] Running Certbot to generate SSL for tm.polygonal.in..."
    certbot --nginx -d tm.polygonal.in --non-interactive --agree-tos --email admin@polygonal.in || true
fi

echo "========================================================="
echo "✅ DEPLOYMENT COMPLETE! TernaryMessanger is LIVE at:"
echo "   https://tm.polygonal.in"
echo "========================================================="
