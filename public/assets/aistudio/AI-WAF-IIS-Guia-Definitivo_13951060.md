# AI-WAF para IIS: Guia Definitivo (Instalação 1-Comando + SSL + SNMP + Banimento API pfSense)

Este documento foi otimizado ao máximo para **simplicidade e rapidez**. Inclui um **instalador automático de comando único**, configuração **passo-a-passo no pfSense** (para banir atacantes na firewall via API), **SSL automático**, **deploy contínuo via Git** e **script de validação de ataques**.

---

## 1. Manual Simples: Configurar a API no pfSense (5 Minutos)

Para que o AI-WAF consiga banir o IP de um atacante diretamente na porta da frente (pfSense) assim que detetar um ataque a meio:

### Passo 1: Instalar o pacote API no pfSense
1. Aceda à interface web do **pfSense**.
2. Vá a **System -> Package Manager -> Available Packages**.
3. Procure por **`pfSense-pkg-API`** (ou **`RESTAPI`**) e clique em **Install**.

### Passo 2: Criar uma Chave de API (Token)
1. No menu superior do pfSense, vá a **System -> API**.
2. Em **Settings**, marque **Enable API** e clique em **Save**.
3. Vá ao separador **Keys** (ou **Credentials**) e clique em **+ Add**.
4. Selecione o utilizador `admin` (ou um utilizador dedicado com permissões de Firewall), dê uma descrição (`ai-waf`) e clique em **Generate**.
5. **Copie e guarde** o **Client ID** e o **Client Token** (vai colocá-los no ficheiro `.env` do AI-WAF).

### Passo 3: Criar a Lista Negra (Alias) e Regra de Bloqueio
1. Vá a **Firewall -> Aliases -> IP** e clique em **+ Add**:
   * **Name:** `AI_WAF_BLOCKLIST` (escreva exatamente assim).
   * **Type:** `Host(s)`.
   * Clique em **Save**.
2. Vá a **Firewall -> Rules -> WAN** e clique em **+ Add** (seta para cima, para ficar no **topo** de todas as regras):
   * **Action:** `Block`
   * **Interface:** `WAN`
   * **Protocol:** `Any`
   * **Source:** `Single host or alias` -> escreva `AI_WAF_BLOCKLIST`
   * **Destination:** `Any`
   * Clique em **Save** e depois em **Apply Changes**.

### Passo 4: Redirecionar o Tráfego (NAT)
1. Vá a **Firewall -> NAT -> Port Forward**.
2. Edite as regras das portas **80 (HTTP)** e **443 (HTTPS)** para apontarem para o **IP do contentor LXC AI-WAF** (em vez do IP do Windows IIS).
3. Clique em **Save** e **Apply Changes**.

---

## 2. Estrutura Simplificada do Repositório Git

Crie um repositório Git (GitHub/GitLab/Gitea) com a seguinte estrutura:

```text
ai-waf-iis/
├── app/
│   ├── main.py              # Motor IA (River) + Redis + SNMP + Bloqueio API pfSense
│   └── requirements.txt     # Dependências Python
├── nginx/
│   ├── nginx.conf           # Proxy Reverso SSL + Hooks Lua
│   └── waf.lua              # Interceção de pedidos e feedback
├── setup.sh                 # Instalador tudo-em-um + Atualizador Git (Deploy)
├── test_attack.py           # Script de simulação para validar bloqueio, SNMP e pfSense
└── .env.example             # Ficheiro de configuração simples
```

---

## 3. Código-Fonte Completo

### `app/requirements.txt`
```text
fastapi==0.115.0
uvicorn==0.30.6
redis==5.0.8
river==0.21.2
pysnmp-lextudio==6.3.0
httpx==0.27.2
```

### `app/main.py` (Tudo integrado: IA + SNMP + Banimento API pfSense)
```python
import math
import os
import httpx
import redis.asyncio as redis
from fastapi import FastAPI, BackgroundTasks
from pydantic import BaseModel
from river import anomaly, compose, preprocessing
from pysnmp.hlapi.v3arch.asyncio import (
    SnmpEngine, CommunityData, UdpTransportTarget,
    ContextData, ObjectIdentity, NotificationType, send_notification
)

app = FastAPI(title='AI-WAF IIS All-in-One')

# --- CONFIGURAÇÕES (.env) ---
REDIS_URL = os.getenv('REDIS_URL', 'redis://127.0.0.1:6379/0')
BLOCK_THRESHOLD = float(os.getenv('BLOCK_THRESHOLD', '0.78'))
SHADOW_MODE = os.getenv('SHADOW_MODE', 'true').lower() == 'true'

# SNMP
SNMP_ENABLED = os.getenv('SNMP_ENABLED', 'true').lower() == 'true'
SNMP_HOST = os.getenv('SNMP_HOST', '10.10.10.50')
SNMP_PORT = int(os.getenv('SNMP_PORT', '162'))
SNMP_COMMUNITY = os.getenv('SNMP_COMMUNITY', 'ai-waf-alerts')

# pfSense API
PFSENSE_ENABLED = os.getenv('PFSENSE_ENABLED', 'false').lower() == 'true'
PFSENSE_URL = os.getenv('PFSENSE_URL', 'https://10.10.50.1').rstrip('/')
PFSENSE_CLIENT_ID = os.getenv('PFSENSE_CLIENT_ID', '')
PFSENSE_TOKEN = os.getenv('PFSENSE_TOKEN', '')
PFSENSE_ALIAS = os.getenv('PFSENSE_ALIAS', 'AI_WAF_BLOCKLIST')

r_client = redis.from_url(REDIS_URL, decode_responses=True)

# Modelo IA Incremental (Aprendizagem Contínua)
model = compose.Pipeline(
    preprocessing.MinMaxScaler(),
    anomaly.HalfSpaceTrees(n_trees=25, height=8, window_size=250, seed=42)
)

class RequestData(BaseModel):
    ip: str
    method: str
    url: str
    content_length: int = 0

class FeedbackData(BaseModel):
    ip: str
    method: str
    url: str
    content_length: int = 0
    status_code: int
    initial_score: float

# --- AÇÕES DE RESPOSTA ASSÍNCRONAS ---
async def trigger_snmp(attacker_ip: str, score: float, reason: str, url: str):
    if not SNMP_ENABLED:
        return
    try:
        engine = SnmpEngine()
        trap_oid = ObjectIdentity('1.3.6.1.4.1.99999.0.1')
        iterator = send_notification(
            engine, CommunityData(SNMP_COMMUNITY, mpModel=1),
            await UdpTransportTarget.create((SNMP_HOST, SNMP_PORT)),
            ContextData(), 'trap',
            NotificationType(trap_oid).add_varbinds(
                ('1.3.6.1.4.1.99999.1.1', attacker_ip),
                ('1.3.6.1.4.1.99999.1.2', f'{score:.2f}'),
                ('1.3.6.1.4.1.99999.1.3', reason),
                ('1.3.6.1.4.1.99999.1.4', url[:150])
            )
        )
        await iterator
        engine.close_dispatcher()
    except Exception as e:
        print(f'[SNMP Erro] {e}')

async def ban_ip_pfsense(attacker_ip: str):
    if not PFSENSE_ENABLED or not PFSENSE_TOKEN:
        return
    # Evita chamadas repetidas à API para o mesmo IP nos últimos 10 minutos
    if await r_client.get(f'banned:{attacker_ip}'):
        return
    await r_client.setex(f'banned:{attacker_ip}', 600, '1')

    headers = {'Authorization': f'{PFSENSE_CLIENT_ID} {PFSENSE_TOKEN}', 'Content-Type': 'application/json'}
    try:
        async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
            # 1. Lê o Alias atual
            res = await client.get(f'{PFSENSE_URL}/api/v1/firewall/alias?name={PFSENSE_ALIAS}', headers=headers)
            if res.status_code == 200:
                data = res.json().get('data', {})
                addresses = data.get('address', '').split() if isinstance(data.get('address'), str) else data.get('address', [])
                if attacker_ip not in addresses:
                    addresses.append(attacker_ip)
                    # 2. Atualiza o Alias com o novo IP
                    await client.put(f'{PFSENSE_URL}/api/v1/firewall/alias', headers=headers, json={
                        'id': data.get('id'),
                        'name': PFSENSE_ALIAS,
                        'type': 'host',
                        'address': addresses
                    })
                    # 3. Aplica alterações na Firewall
                    await client.post(f'{PFSENSE_URL}/api/v1/firewall/apply', headers=headers)
                    print(f'[pfSense API] IP {attacker_ip} banido com sucesso!')
    except Exception as e:
        print(f'[pfSense API Erro] {e}')

# --- MOTOR DE ANÁLISE IA ---
def calc_entropy(text: str) -> float:
    if not text:
        return 0.0
    l = len(text)
    return -sum((text.count(c) / l) * math.log2(text.count(c) / l) for c in set(text))

def iis_evasion_boost(url: str) -> float:
    lower_url = url.lower()
    tokens = ['%u00', '..%2f', '..\\', 'web.config', '~1', '.axd', '.ashx', 'viewstate']
    return min(sum(0.25 for t in tokens if t in lower_url), 0.60)

async def extract_features(req: RequestData) -> dict:
    err_5m = int(await r_client.get(f'err:{req.ip}') or 0)
    rate_10s = await r_client.incr(f'rate:{req.ip}')
    if rate_10s == 1:
        await r_client.expire(f'rate:{req.ip}', 10)
    return {
        'url_len': len(req.url),
        'params': req.url.count('&') + (1 if '?' in req.url else 0),
        'entropy': calc_entropy(req.url),
        'body_len': req.content_length,
        'err_5m': err_5m,
        'rate_10s': rate_10s
    }

@app.post('/analyze')
async def analyze(req: RequestData, bg: BackgroundTasks):
    features = await extract_features(req)
    boost = iis_evasion_boost(req.url)
    score = min(model.score_one(features) + boost, 1.0)

    if score >= BLOCK_THRESHOLD:
        reason = 'IIS_Evasion' if boost > 0 else 'AI_Behavioral_Sequence'
        bg.add_task(trigger_snmp, req.ip, score, reason, req.url)
        if not SHADOW_MODE:
            bg.add_task(ban_ip_pfsense, req.ip)
            return {'action': 'BLOCK', 'score': score}

    return {'action': 'ALLOW', 'score': score}

@app.post('/learn')
async def learn(fb: FeedbackData):
    if fb.status_code in (400, 403, 404, 500):
        c = await r_client.incr(f'err:{fb.ip}')
        if c == 1:
            await r_client.expire(f'err:{fb.ip}', 300)
        return {'learned': False}

    if fb.status_code == 200 and fb.initial_score < 0.45:
        features = await extract_features(RequestData(ip=fb.ip, method=fb.method, url=fb.url, content_length=fb.content_length))
        model.learn_one(features)
        return {'learned': True}

    return {'learned': False}
```

### `nginx/waf.lua`
```lua
local http = require 'resty.http'
local cjson = require 'cjson'
local _M = {}

function _M.inspect()
    local httpc = http.new()
    httpc:set_timeout(50)
    local res, _ = httpc:request_uri('http://127.0.0.1:8000/analyze', {
        method = 'POST',
        body = cjson.encode({
            ip = ngx.var.remote_addr,
            method = ngx.req.get_method(),
            url = ngx.var.request_uri,
            content_length = tonumber(ngx.var.content_length) or 0
        }),
        headers = { ['Content-Type'] = 'application/json' }
    })
    if res and res.status == 200 then
        local d = cjson.decode(res.body)
        ngx.ctx.waf_score = d.score or 0.0
        if d.action == 'BLOCK' then return ngx.exit(ngx.HTTP_FORBIDDEN) end
    end
end

function _M.feedback()
    local s, st, ip, m, u, cl = ngx.ctx.waf_score or 0.0, ngx.status, ngx.var.remote_addr, ngx.req.get_method(), ngx.var.request_uri, tonumber(ngx.var.content_length) or 0
    ngx.timer.at(0, function(premature)
        if premature then return end
        local httpc = http.new()
        httpc:set_timeout(100)
        httpc:request_uri('http://127.0.0.1:8000/learn', {
            method = 'POST',
            body = cjson.encode({ ip = ip, method = m, url = u, content_length = cl, status_code = st, initial_score = s }),
            headers = { ['Content-Type'] = 'application/json' }
        })
    end)
end

return _M
```

### `nginx/nginx.conf`
```nginx
worker_processes auto;
events { worker_connections 2048; }

http {
    lua_package_path '/opt/ai-waf-iis/nginx/?.lua;;';
    upstream iis_backend { server __IIS_IP__:80; keepalive 32; }

    server {
        listen 80;
        server_name __DOMAIN__;
        location /.well-known/acme-challenge/ { root /var/www/certbot; }
        location / { return 301 https://$host$request_uri; }
    }

    server {
        listen 443 ssl http2;
        server_name __DOMAIN__;

        ssl_certificate /etc/letsencrypt/live/__DOMAIN__/fullchain.pem;
        ssl_certificate_key /etc/letsencrypt/live/__DOMAIN__/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_ciphers HIGH:!aNULL:!MD5;

        access_by_lua_block { require('waf').inspect() }

        location / {
            proxy_pass http://iis_backend;
            proxy_http_version 1.1;
            proxy_set_header Host $host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
        }

        log_by_lua_block { require('waf').feedback() }
    }
}
```

### `.env.example`
```ini
# Geral & IA
IIS_IP=10.10.50.20
DOMAIN=site.empresa.pt
EMAIL=admin@empresa.pt
BLOCK_THRESHOLD=0.78
SHADOW_MODE=true

# Alertas SNMP
SNMP_ENABLED=true
SNMP_HOST=10.10.10.50
SNMP_PORT=162
SNMP_COMMUNITY=ai-waf-alerts

# Banimento Automático pfSense API
PFSENSE_ENABLED=true
PFSENSE_URL=https://10.10.50.1
PFSENSE_CLIENT_ID=cole_aqui_o_client_id
PFSENSE_TOKEN=cole_aqui_o_client_token
PFSENSE_ALIAS=AI_WAF_BLOCKLIST
```

---

## 4. Script Único de Instalação e Deploy (`setup.sh`)

Este único script serve **tanto para instalar tudo do zero** como para **fazer deploy das atualizações do Git** sempre que alterar o código.

```bash
#!/bin/bash
set -e
DIR="/opt/ai-waf-iis"
cd "$DIR"

# 1. Se já existir repositório Git, puxa atualizações
if [ -d ".git" ]; then
    echo "==> A atualizar código via Git..."
    git pull origin main
fi

# 2. Verifica se é a primeira instalação
if ! command -v openresty &> /dev/null; then
    echo "==> Primeira instalação detetada. A instalar pacotes..."
    apt-get update && apt-get install -y curl gnupg ca-certificates lsb-release git python3-venv python3-pip redis-server certbot
    curl -fsSL https://openresty.org/package/pubkey.gpg | gpg --dearmor -o /usr/share/keyrings/openresty.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/openresty.gpg] http://openresty.org/package/ubuntu $(lsb_release -sc) main" > /etc/apt/sources.list.d/openresty.list
    apt-get update && apt-get install -y openresty
    opm get ledgetech/lua-resty-http
    mkdir -p /var/www/certbot
    python3 -m venv venv
    systemctl enable --now redis-server
fi

# 3. Verifica ficheiro .env
if [ ! -f ".env" ]; then
    cp .env.example .env
    echo "[AVISO] Ficheiro .env criado! Edite o .env com os seus IPs/Tokens e corra ./setup.sh novamente."
    exit 0
fi

# Carrega variáveis do .env
export $(grep -v '^#' .env | xargs)

# 4. Atualiza dependências Python
echo "==> A instalar/atualizar bibliotecas Python..."
./venv/bin/pip install -q -r app/requirements.txt

# 5. Cria/Atualiza serviço Systemd
cat <<EOF > /etc/systemd/system/ai-waf.service
[Unit]
Description=AI-WAF IIS Engine
After=network.target redis-server.service
[Service]
Type=simple
WorkingDirectory=$DIR/app
EnvironmentFile=$DIR/.env
ExecStart=$DIR/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1
Restart=always
[Install]
WantedBy=multi-user.target
EOF

# 6. Emite SSL se ainda não existir
if [ ! -d "/etc/letsencrypt/live/$DOMAIN" ]; then
    echo "==> A gerar certificado SSL Let's Encrypt para $DOMAIN..."
    systemctl stop openresty || true
    certbot certonly --standalone -d "$DOMAIN" --non-interactive --agree-tos -m "$EMAIL"
    (crontab -l 2>/dev/null | grep -v certbot; echo "0 3 * * * certbot renew --quiet --webroot -w /var/www/certbot --post-hook 'systemctl reload openresty'") | crontab -
fi

# 7. Aplica configurações no OpenResty e reinicia serviços
echo "==> A aplicar configurações e reiniciar serviços..."
sed -e "s/__IIS_IP__/$IIS_IP/g" -e "s/__DOMAIN__/$DOMAIN/g" nginx/nginx.conf > /usr/local/openresty/nginx/conf/nginx.conf
openresty -t
systemctl daemon-reload
systemctl enable --now ai-waf openresty
systemctl restart ai-waf
systemctl reload openresty

echo "==> TUDO PRONTO! AI-WAF ativo para https://$DOMAIN -> $IIS_IP (Shadow Mode: $SHADOW_MODE)"
```

---

## 5. Script de Validação (`test_attack.py`)

Execute este script a partir de uma máquina externa (ou use um IP fictício de teste no `.env` temporariamente) para confirmar que a IA deteta a sequência de ataque, bloqueia, envia o SNMP Trap e adiciona o IP à lista negra do pfSense:

```python
import httpx
import time

TARGET = "https://site.empresa.pt"  # Altere para o seu domínio

payloads = [
    "/",                                      # 1. Pedido normal (Passa e treina)
    "/login.aspx",                            # 2. Pedido normal
    "/admin/..%2fweb.config",                 # 3. Tentativa de Path Traversal IIS
    "/admin/%u002e%u002e/web.config",         # 4. Evasão Unicode IIS (Deve bloquear aqui!)
    "/aspnet_client/system_web/4_0_30319/web.config"
]

with httpx.Client(verify=False) as client:
    for i, path in enumerate(payloads, 1):
        try:
            r = client.get(f"{TARGET}{path}", timeout=3.0)
            print(f"[{i}] GET {path} -> Status: {r.status_code}")
        except Exception as e:
            print(f"[{i}] GET {path} -> Ligação cortada (Bloqueado no pfSense/WAF): {e}")
        time.sleep(0.5)
```

---

## 6. Como Fazer Deploy e Auto-Atualizar (Resumo Final)

### No Proxmox (LXC Ubuntu 24.04) — Apenas 3 comandos:
```bash
git clone https://seu-git/ai-waf-iis.git /opt/ai-waf-iis && cd /opt/ai-waf-iis
chmod +x setup.sh && ./setup.sh   # Cria o .env
nano .env && ./setup.sh           # Edita IPs/Tokens, gera SSL e arranca tudo!
```

### Ativar Auto-Deploy pelo Git (Sem precisar de entrar na VM):
Para que o LXC atualize sozinho sempre que fizer `git push` no seu PC, corra este comando uma única vez no LXC:
```bash
(crontab -l 2>/dev/null; echo "*/2 * * * * cd /opt/ai-waf-iis && git fetch origin main && [ \$(git rev-parse HEAD) != \$(git rev-parse @{u}) ] && ./setup.sh >> /var/log/ai-waf-deploy.log 2>&1") | crontab -
```
*A partir deste momento, a cada 2 minutos o LXC verifica se há alterações no Git. Se houver, executa `./setup.sh` automaticamente.*

### Passar de Teste (Shadow Mode) para Bloqueio Real:
1. Deixe o sistema correr **24 horas** com `SHADOW_MODE=true` no `.env` (ele aprende o tráfego normal do IIS e envia alertas SNMP, mas ainda não bloqueia).
2. Quando estiver satisfeito, mude para `SHADOW_MODE=false` no `.env` e corra `./setup.sh`.
