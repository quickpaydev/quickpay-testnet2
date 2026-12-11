#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="${1:-/opt/quickpay-chain}"
DATA_DIR="/var/lib/quickpay-testnet"
ENV_FILE="/etc/quickpay/testnet.env"
SERVICE_FILE="/etc/systemd/system/quickpay-testnet.service"
P2P_PORT=11151
RPC_PORT=11152
MINING_PORT=11153

if [[ $EUID -ne 0 ]]; then
  echo "Run as root" >&2
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -y
apt-get install -y --no-install-recommends build-essential cmake ninja-build ufw openssl

if ! id -u quickpay >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin quickpay
fi

cmake -S "$SRC_DIR" -B "$SRC_DIR/build" -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build "$SRC_DIR/build"
ctest --test-dir "$SRC_DIR/build" --output-on-failure

mkdir -p "$DATA_DIR" /etc/quickpay
chown -R quickpay:quickpay "$DATA_DIR"
chmod 750 "$DATA_DIR"

if [[ ! -f "$ENV_FILE" ]]; then
  RPC_TOKEN="$(openssl rand -hex 32)"
  cat > "$ENV_FILE" <<EOF
RPC_TOKEN=$RPC_TOKEN
EOF
  chown root:quickpay "$ENV_FILE"
  chmod 640 "$ENV_FILE"
fi

ufw --force reset
ufw default deny incoming
ufw default allow outgoing
ufw allow 22/tcp comment 'SSH'
ufw allow ${P2P_PORT}/tcp comment 'QuickPay Testnet P2P'
ufw allow ${MINING_PORT}/tcp comment 'QuickPay Testnet Public Mining'
ufw --force enable

cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=QuickPay Chain Testnet Node (QKH-TLV-3S)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=quickpay
Group=quickpay
EnvironmentFile=$ENV_FILE
ExecStart=$SRC_DIR/build/quickpay_node --network testnet --daemon --listen 0.0.0.0 --p2p-port $P2P_PORT --rpc-listen 127.0.0.1 --rpc-port $RPC_PORT --rpc-token \${RPC_TOKEN} --mining-listen 0.0.0.0 --mining-port $MINING_PORT --data-dir $DATA_DIR
Restart=on-failure
RestartSec=5
LimitNOFILE=65536
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=$DATA_DIR

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now quickpay-testnet.service
systemctl status quickpay-testnet.service --no-pager
