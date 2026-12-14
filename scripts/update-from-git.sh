#!/bin/bash
set -euo pipefail

REPO_DIR="${WAFBOT_REPO_DIR:-/opt/wafbot-ui}"
WAF_DIR="${WAFBOT_WAF_DIR:-/opt/wafbot}"
GIT_URL="${WAFBOT_GIT_URL:-https://github.com/vminova/WafBot.git}"
BRANCH="${WAFBOT_BRANCH:-main}"
BACKUP_ROOT="${WAFBOT_BACKUP_DIR:-/var/backups/wafbot-updates}"
PREVIOUS_COMMIT=""
BACKUP_PATH=""
UPDATE_STARTED=0
UPDATE_SUCCEEDED=0

rollback_update() {
    local original_status="$1"
    trap - EXIT
    if [ "$UPDATE_STARTED" -ne 1 ] || [ "$UPDATE_SUCCEEDED" -eq 1 ]; then
        exit "$original_status"
    fi

    echo "ERRO: atualização incompleta; a restaurar a versão anterior..." >&2
    if [ -n "$PREVIOUS_COMMIT" ]; then
        git -C "$REPO_DIR" reset --hard "$PREVIOUS_COMMIT" || echo "ERRO: não foi possível restaurar o checkout anterior." >&2
        (cd "$REPO_DIR" && npm ci --no-audit --no-fund && npm run build) || echo "ERRO: não foi possível reconstruir a versão anterior." >&2
        if [ -x "$REPO_DIR/node_modules/.bin/tsx" ]; then
            "$REPO_DIR/node_modules/.bin/tsx" "$REPO_DIR/scripts/export-bundle.ts" "$WAF_DIR" || echo "ERRO: não foi possível restaurar o bundle anterior." >&2
        fi
    fi
    if [ -n "$BACKUP_PATH" ] && [ -f "$BACKUP_PATH/wafbot-files.tar.gz" ]; then
        tar -xzf "$BACKUP_PATH/wafbot-files.tar.gz" -C "$WAF_DIR" || echo "ERRO: não foi possível restaurar ficheiros/configuração do motor." >&2
    fi
    if [ -n "$BACKUP_PATH" ] && [ -f "$BACKUP_PATH/wafbot-ui.service" ]; then
        install -m 0644 "$BACKUP_PATH/wafbot-ui.service" /etc/systemd/system/wafbot-ui.service
        systemctl daemon-reload || true
    fi
    if [ -x "$WAF_DIR/setup.sh" ]; then
        (cd "$WAF_DIR" && ./setup.sh) || echo "ERRO: serviços do motor não puderam ser restaurados automaticamente." >&2
    fi
    systemctl restart wafbot-ui 2>/dev/null || true
    exit "$original_status"
}

trap 'rollback_update "$?"' EXIT

echo "==> [WafBot by vminova] A preparar deploy a partir de $GIT_URL ($BRANCH)..."

if ! command -v git &> /dev/null || ! command -v curl &> /dev/null; then
    apt-get update && apt-get install -y curl ca-certificates git
fi

if ! command -v node &> /dev/null || [ "$(node -v | sed 's/v//' | cut -d. -f1)" -lt 22 ]; then
    echo "==> A instalar Node.js 22 LTS..."
    curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
    apt-get install -y nodejs
fi

if [ ! -d "$REPO_DIR/.git" ]; then
    mkdir -p "$(dirname "$REPO_DIR")"
    git clone -b "$BRANCH" "$GIT_URL" "$REPO_DIR"
else
    if [ -n "$(git -C "$REPO_DIR" status --porcelain)" ]; then
        echo "ERRO: existem alterações locais em $REPO_DIR; atualização cancelada para não as apagar." >&2
        exit 1
    fi
    PREVIOUS_COMMIT="$(git -C "$REPO_DIR" rev-parse HEAD)"
    git -C "$REPO_DIR" fetch origin "$BRANCH"
fi

mkdir -p "$BACKUP_ROOT"
chmod 700 "$BACKUP_ROOT"
BACKUP_PATH="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ)-$$"
mkdir -m 700 "$BACKUP_PATH"
if [ -d "$WAF_DIR" ]; then
    tar -czf "$BACKUP_PATH/wafbot-files.tar.gz" -C "$WAF_DIR" \
        --ignore-failed-read .env wafbot.config.json app nginx setup.sh import_iis_certs.sh unban.sh update-from-git.sh 2>/dev/null || true
    chmod 600 "$BACKUP_PATH/wafbot-files.tar.gz"
fi
printf '%s\n' "${PREVIOUS_COMMIT:-none}" > "$BACKUP_PATH/previous-commit"
chmod 600 "$BACKUP_PATH/previous-commit"
if [ -f /etc/systemd/system/wafbot-ui.service ]; then
    cp /etc/systemd/system/wafbot-ui.service "$BACKUP_PATH/wafbot-ui.service"
    chmod 600 "$BACKUP_PATH/wafbot-ui.service"
fi

if [ -n "$PREVIOUS_COMMIT" ]; then
    git -C "$REPO_DIR" pull --ff-only origin "$BRANCH"
fi
UPDATE_STARTED=1

cd "$REPO_DIR"
npm ci --no-audit --no-fund
npm run lint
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
Environment=HOST=127.0.0.1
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

if [ ! -s "$WAF_DIR/.env" ]; then
    echo "ERRO: configuração .env inexistente; deploy incompleto." >&2
    exit 1
fi

if ! WAFBOT_REPO_DIR="$REPO_DIR" node --input-type=module - "$WAF_DIR/.env" <<'NODE'
import fs from 'node:fs';
import { createRequire } from 'node:module';
const require = createRequire(`${process.env.WAFBOT_REPO_DIR}/package.json`);
const { parse } = require('dotenv');
const values = parse(fs.readFileSync(process.argv[2], 'utf8'));
if (!values.INTERNAL_SECRET || Buffer.byteLength(values.INTERNAL_SECRET) < 32) {
  console.error('INTERNAL_SECRET ausente ou inferior a 32 bytes.');
  process.exit(1);
}
if (values.PFSENSE_ENABLED === 'true' && (!values.PFSENSE_TOKEN || values.PFSENSE_TOKEN.startsWith('cole_aqui_'))) {
  console.error('pfSense está ativado, mas PFSENSE_TOKEN continua por configurar.');
  process.exit(1);
}
if (values.PFSENSE_ENABLED === 'true' && values.PFSENSE_API_VERSION === 'v1' && (!values.PFSENSE_CLIENT_ID || values.PFSENSE_CLIENT_ID.startsWith('cole_aqui_'))) {
  console.error('pfSense API v1 está ativada, mas PFSENSE_CLIENT_ID continua por configurar.');
  process.exit(1);
}
NODE
then
    echo "ERRO: configuração do motor inválida; deploy incompleto." >&2
    exit 1
fi

systemctl restart wafbot-ui
for service in redis-server ai-waf openresty wafbot-ui; do
    if ! systemctl is-active --quiet "$service"; then
        echo "ERRO: serviço $service não está ativo; deploy incompleto." >&2
        systemctl status "$service" --no-pager || true
        exit 1
    fi
done
if grep -q '^CROWDSEC_ENABLED=true' "$WAF_DIR/.env" 2>/dev/null; then
    if ! systemctl is-active --quiet crowdsec; then
        echo "ERRO: serviço crowdsec não está ativo com CROWDSEC_ENABLED=true." >&2
        systemctl status crowdsec --no-pager || true
        exit 1
    fi
fi

curl --fail --silent --show-error http://127.0.0.1:3000/api/health >/dev/null
ENGINE_HEALTH="$(curl --fail --silent --show-error http://127.0.0.1:8000/health)"
if ! printf '%s' "$ENGINE_HEALTH" | grep -Eq '"status"[[:space:]]*:[[:space:]]*"ok"'; then
    echo "ERRO: health-check do motor Python degradado: $ENGINE_HEALTH" >&2
    exit 1
fi
echo "==> Deploy WafBot by vminova validado; serviços e endpoints estão ativos."
UPDATE_SUCCEEDED=1
