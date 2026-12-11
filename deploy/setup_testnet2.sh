#!/usr/bin/env bash
set -euo pipefail

SRC_DIR="${1:-/opt/quickpay-chain}"
SEED_PEER="${2:-}"
DATA_DIR="/var/lib/quickpay-testnet2"
ENV_FILE="/etc/quickpay/testnet2.env"
SERVICE_FILE="/etc/systemd/system/quickpay-testnet2.service"
P2P_PORT="${P2P_PORT:-48400}"
RPC_PORT="${RPC_PORT:-48401}"
MINING_PORT="${MINING_PORT:-48402}"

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

ufw allow ${P2P_PORT}/tcp comment 'QuickPay Testnet2 P2P'
ufw allow ${MINING_PORT}/tcp comment 'QuickPay Testnet2 Public Mining'

SEED_FLAG=""
if [[ -n "$SEED_PEER" ]]; then
  SEED_FLAG="--seed $SEED_PEER"
fi

cat > "$SERVICE_FILE" <<EOF
[Unit]
Description=QuickPay Chain Testnet2 Node (Unified QKH-TLV-3S / 6s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=quickpay
Group=quickpay
EnvironmentFile=$ENV_FILE
ExecStart=$SRC_DIR/build/quickpay_node --network testnet2 --daemon --no-dns-seed $SEED_FLAG --listen 0.0.0.0 --p2p-port $P2P_PORT --rpc-listen 127.0.0.1 --rpc-port $RPC_PORT --rpc-token \${RPC_TOKEN} --mining-listen 0.0.0.0 --mining-port $MINING_PORT --data-dir $DATA_DIR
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
systemctl enable --now quickpay-testnet2.service
systemctl status quickpay-testnet2.service --no-pager
