#!/usr/bin/env bash
# Production Linux VPS tuning & systemd setup for Leyline Relay (Ubuntu 22.04/24.04, Debian 12+)
# Applies CAKE diffserv4 AQM (honoring DSCP 46 EF gaming packets), UDP buffer tuning, and BBR.
set -euo pipefail

RELAY_PORT="${LEYLINE_RELAY_PORT:-51820}"
STEALTH_MODE="${LEYLINE_STEALTH:-standard}"
IFACE="${LEYLINE_IFACE:-$(ip route show default | awk '/default/ {print $5; exit}')}"

if [[ "${EUID}" -ne 0 ]]; then
    echo "Run as root: sudo bash scripts/setup_linux_vps_relay.sh" >&2
    exit 1
fi

echo "[leyline-vps] Configuring sysctl UDP socket buffers and BBR congestion control..."
cat >/etc/sysctl.d/99-leyline-relay.conf <<'EOF'
net.core.rmem_max = 8388608
net.core.wmem_max = 8388608
net.core.rmem_default = 2097152
net.core.wmem_default = 2097152
net.core.netdev_max_backlog = 16384
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
EOF
sysctl --system >/dev/null

if [[ -n "${IFACE}" ]] && command -v tc >/dev/null 2>&1; then
    echo "[leyline-vps] Enabling CAKE diffserv4 active queue management on ${IFACE}..."
    modprobe sch_cake || true
    tc qdisc replace dev "${IFACE}" root cake diffserv4 nat ack-filter || \
        echo "[leyline-vps] Note: sch_cake unavailable on this kernel/container; falling back to fq."
fi

install -d -m 0750 /etc/leyline
if [[ ! -f /etc/leyline/relay.env ]]; then
    GENERATED_PSK="$(head -c 24 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 32)"
    cat >/etc/leyline/relay.env <<EOF
LEYLINE_RELAY_PSK=${GENERATED_PSK}
EOF
    chmod 0600 /etc/leyline/relay.env
    echo "[leyline-vps] Generated fresh PSK in /etc/leyline/relay.env"
fi

if [[ -f ./target/release/leyline-relay ]]; then
    install -m 0755 ./target/release/leyline-relay /usr/local/bin/leyline-relay
fi

cat >/etc/systemd/system/leyline-relay.service <<EOF
[Unit]
Description=Leyline ChaCha20-Poly1305 Encrypted Gaming UDP Relay
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
DynamicUser=yes
EnvironmentFile=/etc/leyline/relay.env
ExecStart=/usr/local/bin/leyline-relay --bind 0.0.0.0:${RELAY_PORT} --stealth ${STEALTH_MODE}
Restart=always
RestartSec=2
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
echo "[leyline-vps] Setup complete. Open UDP port ${RELAY_PORT} in your VPS firewall, then run:"
echo "  systemctl enable --now leyline-relay"
echo "  cat /etc/leyline/relay.env"
