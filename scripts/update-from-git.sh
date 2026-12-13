#!/bin/bash
set -euo pipefail

REPO_DIR="${WAFBOT_REPO_DIR:-/opt/wafbot-ui}"
WAF_DIR="${WAFBOT_WAF_DIR:-/opt/wafbot}"
GIT_URL="${WAFBOT_GIT_URL:-https://github.com/vminova/WafBot.git}"
BRANCH="${WAFBOT_BRANCH:-main}"

echo "==> [WafBot by vminova] A preparar deploy a partir de $GIT_URL ($BRANCH)..."

if ! command -v git &> /dev/null || ! command -v curl &> /dev/null; then
    apt-get update && apt-get install -y curl ca-certificates git
fi

if ! command -v node &> /dev/null || [ "$(node -v | sed 's/v//' | cut -d. -f1)" -lt 20 ]; then
    echo "==> A instalar Node.js 22 LTS..."
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
    apt-get install -y nodejs
fi

if [ ! -d "$REPO_DIR/.git" ]; then
    mkdir -p "$(dirname "$REPO_DIR")"
    git clone -b "$BRANCH" "$GIT_URL" "$REPO_DIR"
else
    git -C "$REPO_DIR" fetch origin "$BRANCH"
    git -C "$REPO_DIR" pull --ff-only origin "$BRANCH"
fi

cd "$REPO_DIR"
npm install --no-audit --no-fund
npm run build

echo "==> A exportar ficheiros de produção para $WAF_DIR (sem alterar o .env)..."
./node_modules/.bin/tsx scripts/export-bundle.ts "$WAF_DIR"

cat <<EOF > /etc/systemd/system/wafbot-ui.service
[Unit]
Description=WafBot by vminova — Internal Web Dashboard
After=network.target

[Service]
Type=simple
WorkingDirectory=$REPO_DIR
Environment=NODE_ENV=production
Environment=PORT=3000
Environment=HOST=0.0.0.0
EnvironmentFile=-/etc/wafbot-ui.env
StateDirectory=wafbot-ui
StateDirectoryMode=0700
ExecStart=$REPO_DIR/node_modules/.bin/tsx $REPO_DIR/server.ts
Restart=always
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable wafbot-ui

echo "==> A executar $WAF_DIR/setup.sh ..."
cd "$WAF_DIR"
./setup.sh

if [ -f "$WAF_DIR/.env" ]; then
    systemctl restart wafbot-ui
fi

echo "==> Deploy WafBot by vminova concluído em $WAF_DIR!"
