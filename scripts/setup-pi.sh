#!/usr/bin/env bash
# One-time Raspberry Pi setup for the evil-twin detector. Safe to re-run.
#  - mDNS (avahi) so the Pi is always reachable as <hostname>.local, whatever IP the hotspot hands out
#  - systemd service bound to the USB Wi-Fi dongle: starts when it is plugged in, restarts forever on failure
#  - dashboard binds 0.0.0.0 (no hardcoded IP) with a TLS certificate issued for <hostname>.local
# Usage: sudo scripts/setup-pi.sh [wlxINTERFACE]
set -euo pipefail
[[ $EUID -eq 0 ]] || exec sudo "$0" "$@"
REPO=$(cd "$(dirname "$0")/.." && pwd)
IFACE=${1:-$(ls /sys/class/net | grep "^wlx" | head -1 || true)}
[[ -n "$IFACE" ]] || { echo "No wlx* interface: plug in the USB Wi-Fi dongle or pass its name." >&2; exit 1; }
HOST=$(hostname)
DEVICE="sys-subsystem-net-devices-$(systemd-escape "$IFACE").device"

DEBIAN_FRONTEND=noninteractive apt-get install -y -qq avahi-daemon tcpdump python3-scapy iw openssl >/dev/null
systemctl enable --now avahi-daemon

install -d -m 700 /etc/eviltwin
if [[ ! -s /etc/eviltwin/dashboard-password ]]; then
  read -rsp "Dashboard admin password (min 5 chars): " PASSWORD; echo
  install -m 600 /dev/null /etc/eviltwin/dashboard-password
  printf "%s\n" "$PASSWORD" > /etc/eviltwin/dashboard-password
fi
if ! openssl x509 -in /etc/eviltwin/dashboard.crt -noout -ext subjectAltName 2>/dev/null | grep -q "DNS:$HOST.local"; then
  openssl req -x509 -newkey rsa:2048 -nodes -days 825 -subj "/CN=$HOST.local" \
    -addext "subjectAltName=DNS:$HOST.local,DNS:$HOST,IP:127.0.0.1" \
    -keyout /etc/eviltwin/dashboard.key -out /etc/eviltwin/dashboard.crt 2>/dev/null
  chmod 600 /etc/eviltwin/dashboard.key
fi

cat > /etc/systemd/system/eviltwin-detector.service <<EOF
[Unit]
Description=Wi-Fi evil twin detector and HTTPS dashboard
BindsTo=$DEVICE
After=$DEVICE
StartLimitIntervalSec=0

[Service]
Type=simple
WorkingDirectory=$REPO
ExecStart=/usr/bin/python3 -u $REPO/src/detector.py --interface $IFACE --mode monitor --dashboard-host 0.0.0.0 --dashboard-password-file /etc/eviltwin/dashboard-password --dashboard-cert /etc/eviltwin/dashboard.crt --dashboard-key /etc/eviltwin/dashboard.key
Restart=always
RestartSec=5
KillSignal=SIGINT
TimeoutStopSec=20

[Install]
WantedBy=multi-user.target $DEVICE
EOF
rm -rf /etc/systemd/system/eviltwin-detector.service.d
systemctl daemon-reload
systemctl reenable eviltwin-detector >/dev/null 2>&1
systemctl restart eviltwin-detector
sleep 8
systemctl --no-pager --lines=0 status eviltwin-detector | head -3
echo "Dashboard: https://$HOST.local:8080/"
