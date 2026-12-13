import type { AuditFinding } from '../types/waf.ts';

export const AUDIT_FINDINGS: AuditFinding[] = [
  {
    id: 'audit-01',
    number: '01',
    title: 'Dupla contagem de rate_10s no endpoint /learn',
    severity: 'Crítico',
    component: 'app/main.py',
    mdReference: 'Secção 3 · app/main.py (linhas 196–236)',
    summary:
      'O endpoint /learn volta a chamar extract_features(), que executa r_client.incr(f"rate:{req.ip}") no Redis uma segunda vez para o mesmo pedido HTTP.',
    impact:
      'Cada pedido legítimo (HTTP 200) é contabilizado duas vezes no contador de rajada de 10 segundos. Isto distorce o modelo HalfSpaceTrees em 200% e dispara falsos positivos de flood quando o tráfego aumenta.',
    originalCode: `@app.post('/learn')
async def learn(fb: FeedbackData):
    if fb.status_code == 200 and fb.initial_score < 0.45:
        # BUG: incrementa novamente rate:{ip} no Redis!
        features = await extract_features(RequestData(...))
        model.learn_one(features)
        return {'learned': True}`,
    improvedCode: `@app.post('/learn')
async def learn(fb: FeedbackData):
    # Reutiliza o vetor de features guardado em cache por request_id no /analyze
    cached = await r_client.getdel(f'feat:{fb.request_id}')
    if fb.status_code in (400, 403, 404, 500):
        pipe = r_client.pipeline()
        pipe.incr(f'err:{fb.ip}')
        pipe.expire(f'err:{fb.ip}', 300, nx=True)
        await pipe.execute()
        return {'learned': False}
    if fb.status_code == 200 and fb.initial_score < 0.45 and cached:
        model.learn_one(json.loads(cached))
        return {'learned': True}`,
    remediationNotes: [
      'Gerar um request_id único no OpenResty ($request_id) e enviá-lo tanto no /analyze como no /learn.',
      'Armazenar o snapshot das features em Redis com TTL de 30s (feat:{request_id}) e ler com GETDEL em /learn.',
      'Separar a leitura passiva de métricas da operação de incremento em Redis.',
    ],
  },
  {
    id: 'audit-02',
    number: '02',
    title: 'Cold-start sem persistência nem período mínimo de aquecimento',
    severity: 'Crítico',
    component: 'app/main.py',
    mdReference: 'Secção 3 · app/main.py (linhas 110–114, 210–223)',
    summary:
      'O pipeline HalfSpaceTrees é inicializado vazio em memória RAM. Ao reiniciar o serviço ai-waf ou o contentor LXC, todo o histórico aprendido desaparece e o modelo pontua pedidos normais com anomalias elevadas.',
    impact:
      'Com SHADOW_MODE=false, um simples systemctl restart ou atualização automática via Git pode causar banimentos imediatos de utilizadores reais no pfSense antes do modelo voltar a estabilizar.',
    originalCode: `# Modelo em memória sem persistência nem guarda de aquecimento
model = compose.Pipeline(
    preprocessing.MinMaxScaler(),
    anomaly.HalfSpaceTrees(n_trees=25, height=8, window_size=250, seed=42)
)

@app.post('/analyze')
async def analyze(req: RequestData, bg: BackgroundTasks):
    score = min(model.score_one(features) + boost, 1.0)
    if score >= BLOCK_THRESHOLD and not SHADOW_MODE:
        bg.add_task(ban_ip_pfsense, req.ip)
        return {'action': 'BLOCK', 'score': score}`,
    improvedCode: `# Persistência periódica do modelo em disco + contador samples_seen
MODEL_PATH = os.getenv('MODEL_PATH', '/var/lib/ai-waf/river_model.pkl')
MIN_WARMUP_SAMPLES = int(os.getenv('MIN_WARMUP_SAMPLES', '500'))

model, samples_seen = load_or_init_model(MODEL_PATH)

@app.post('/analyze')
async def analyze(req: RequestData, bg: BackgroundTasks):
    base_score = model.score_one(features)
    score = min(base_score + boost, 1.0)
    model_ready = samples_seen >= MIN_WARMUP_SAMPLES
    if score >= BLOCK_THRESHOLD:
        if not SHADOW_MODE and (model_ready or boost >= 0.45):
            bg.add_task(ban_ip_pfsense, req.ip, reason, score)
            return {'action': 'BLOCK', 'score': score}`,
    remediationNotes: [
      'Persistir o estado do modelo River em /var/lib/ai-waf/river_model.pkl a cada N amostras e no shutdown.',
      'Exigir MIN_WARMUP_SAMPLES antes de permitir bloqueios puramente comportamentais (permitindo ainda bloqueio determinístico em evasões IIS críticas).',
    ],
  },
  {
    id: 'audit-03',
    number: '03',
    title: 'Risco de auto-banimento de IPs internos e falta de Allowlist CIDR',
    severity: 'Crítico',
    component: 'app/main.py',
    mdReference: 'Secção 3 · app/main.py (linhas 153–182)',
    summary:
      'A função ban_ip_pfsense() não valida se o IP pertence a redes privadas RFC1918, ao gateway pfSense, à equipa de administração ou a sistemas de monitorização.',
    impact:
      'Se um scanner interno, proxy reverso, monitorização Zabbix/PRTG ou administrador disparar um falso positivo, o próprio WAF adiciona o IP interno à lista AI_WAF_BLOCKLIST e bloqueia o acesso administrativo.',
    originalCode: `async def ban_ip_pfsense(attacker_ip: str):
    if not PFSENSE_ENABLED or not PFSENSE_TOKEN:
        return
    if await r_client.get(f'banned:{attacker_ip}'):
        return
    # Sem validação IPv4/IPv6 nem proteção RFC1918 / Allowlist!`,
    improvedCode: `ALLOWLIST_NETS = [ipaddress.ip_network(c) for c in os.getenv('ALLOWLIST_CIDRS', '127.0.0.1/32,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16').split(',') if c.strip()]

def is_protected_ip(raw_ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        return True
    if addr.is_private or addr.is_loopback or addr.is_link_local:
        return True
    return any(addr in net for net in ALLOWLIST_NETS)`,
    remediationNotes: [
      'Validar sintaxe IP com ipaddress.ip_address() para impedir injeção no payload da API pfSense.',
      'Configurar ALLOWLIST_CIDRS no .env para escritórios, VPNs e probes de monitorização.',
      'Bloquear automaticamente qualquer tentativa de banimento contra endereços privados, loopback ou gateway.',
    ],
  },
  {
    id: 'audit-04',
    number: '04',
    title: 'Race condition na API pfSense, ausência de TTL e API v1 legada',
    severity: 'Alto',
    component: 'pfSense API',
    mdReference: 'Secção 1 & 3 · app/main.py (linhas 164–180)',
    summary:
      'O método GET seguido de PUT no Alias AI_WAF_BLOCKLIST não usa lock distribuído. Dois ataques simultâneos sobrescrevem a lista um do outro. Além disso, IPs banidos nunca são removidos do pfSense e o pacote moderno pfSense-pkg-RESTAPI usa endpoints v2.',
    impact:
      'Perda silenciosa de bloqueios sob ataque paralelo, crescimento infinito da tabela pfSense ao longo dos meses e incompatibilidade com instalações novas de pfSense-pkg-RESTAPI v2.',
    originalCode: `# Sem lock Redis, apenas v1, sem remoção após expiração
res = await client.get(f'{PFSENSE_URL}/api/v1/firewall/alias?name={PFSENSE_ALIAS}')
addresses.append(attacker_ip)
await client.put(f'{PFSENSE_URL}/api/v1/firewall/alias', json={'address': addresses})
await client.post(f'{PFSENSE_URL}/api/v1/firewall/apply')`,
    improvedCode: `# Lock distribuído Redis + suporte pfSense RESTAPI v2/v1 + tarefa de expiração TTL
async with r_client.lock('lock:pfsense_alias', timeout=10):
    # v2: PATCH /api/v2/firewall/alias com X-API-Key ou v1 PUT
    await sync_pfsense_alias_add(attacker_ip)
    await r_client.zadd('pfsense:ban_expiries', {attacker_ip: time.time() + BAN_TTL_SECONDS})
# Worker periódico remove IPs expirados do Alias e aplica alterações`,
    remediationNotes: [
      'Usar r_client.lock("lock:pfsense_alias") para serializar atualizações ao Alias.',
      'Suportar tanto pfSense RESTAPI v2 (X-API-Key, /api/v2/firewall/alias) como v1.',
      'Implementar unban automático via Redis Sorted Set (BAN_TTL_SECONDS configurável).',
    ],
  },
  {
    id: 'audit-05',
    number: '05',
    title: 'Falsos positivos em __VIEWSTATE e lacunas de evasão IIS',
    severity: 'Alto',
    component: 'app/main.py',
    mdReference: 'Secção 3 · app/main.py (linhas 191–194)',
    summary:
      'A lista de tokens inclui "viewstate" de forma genérica (+0.25 em qualquer URL que contenha a palavra) e não descodifica URLs duplamente codificados (%252e), bypass com ponto-e-vírgula (;.js/), NTFS ADS (::$DATA) ou payloads no corpo POST.',
    impact:
      'Páginas ASP.NET WebForms legítimas sofrem penalização de score indevida, enquanto atacantes contornam o WAF usando /Scripts;.js/..%252fweb.config ou SQLi no corpo POST.',
    originalCode: `def iis_evasion_boost(url: str) -> float:
    lower_url = url.lower()
    tokens = ['%u00', '..%2f', '..\\\\', 'web.config', '~1', '.axd', '.ashx', 'viewstate']
    return min(sum(0.25 for t in tokens if t in lower_url), 0.60)`,
    improvedCode: `def iis_evasion_boost(url: str, body: str = '') -> tuple[float, list[str]]:
    decoded = recursive_unquote(url, rounds=3)
    # Verifica dupla codificação, IIS semicolon bypass (;.js/), ::$DATA, 8.3 shortnames,
    # ficheiros sensíveis (.config/.axd) e assinaturas SQLi/XSS sem penalizar __VIEWSTATE normal.`,
    remediationNotes: [
      'Executar descodificação URL recursiva (até 3 níveis) antes de aplicar assinaturas.',
      'Adicionar regras para ;.(js|css|png)/, ::$DATA, %252e%252f e payloads de injeção no body.',
      'Remover a palavra genérica "viewstate" da penalização cega de URL; validar apenas padrões de desserialização suspeitos.',
    ],
  },
  {
    id: 'audit-06',
    number: '06',
    title: 'Esgotamento de sockets no Lua (sem keepalive) e SnmpEngine por pedido',
    severity: 'Médio',
    component: 'nginx/waf.lua',
    mdReference: 'Secção 3 · nginx/waf.lua (linhas 248–278) & main.py (linha 135)',
    summary:
      'Cada pedido HTTP no OpenResty abre e fecha uma ligação TCP nova para 127.0.0.1:8000 com timeout fixo de 50ms. No FastAPI, trigger_snmp() instancia um novo SnmpEngine() e carrega MIBs a cada alerta.',
    impact:
      'Sob carga alta no IIS, o OpenResty esgota portas efémeras (TIME_WAIT) e o motor Python sofre picos de CPU/memória ao enviar rajadas de traps SNMP.',
    originalCode: `local httpc = http.new()
httpc:set_timeout(50)
local res, _ = httpc:request_uri('http://127.0.0.1:8000/analyze', ...)
-- Ligação encerrada imediatamente sem set_keepalive()`,
    improvedCode: `local httpc = http.new()
httpc:set_timeout(80)
local ok, err = httpc:connect('127.0.0.1', 8000)
-- ... request com keepalive pool ...
httpc:set_keepalive(60000, 128)
-- No FastAPI: SnmpEngine singleton reutilizado no ciclo de vida da app`,
    remediationNotes: [
      'Utilizar httpc:connect() + httpc:request() + httpc:set_keepalive(60000, 128) no OpenResty.',
      'Reutilizar um único SnmpEngine global no FastAPI lifespan em vez de instanciar por trap.',
    ],
  },
  {
    id: 'audit-07',
    number: '07',
    title: 'API interna sem autenticação e verify=False na ligação ao pfSense',
    severity: 'Médio',
    component: 'app/main.py',
    mdReference: 'Secção 3 · app/main.py (linhas 163, 210–225)',
    summary:
      'Os endpoints /analyze e /learn não exigem segredo partilhado com o Nginx, permitindo que qualquer processo local envenene o modelo via /learn. A chamada httpx ao pfSense força verify=False.',
    impact:
      'Possibilidade de model poisoning local e vulnerabilidade a ataques Man-in-the-Middle na rede de gestão ao enviar o Client Token do pfSense.',
    originalCode: `async with httpx.AsyncClient(verify=False, timeout=5.0) as client:
...
@app.post('/learn')
async def learn(fb: FeedbackData):`,
    improvedCode: `# Dependência FastAPI valida X-WAF-Secret em /analyze e /learn
# TLS configurável via PFSENSE_VERIFY_TLS=true ou CA bundle local
async with httpx.AsyncClient(verify=PFSENSE_CA_BUNDLE or PFSENSE_VERIFY_TLS, timeout=5.0) as client:`,
    remediationNotes: [
      'Validar cabeçalho X-WAF-Secret com comparação em tempo constante (hmac.compare_digest).',
      'Permitir verificação TLS rigorosa ou caminho para o certificado CA interno do pfSense.',
    ],
  },
  {
    id: 'audit-08',
    number: '08',
    title: 'Hardening em falta no nginx.conf e serviço systemd a correr como root',
    severity: 'Médio',
    component: 'nginx/nginx.conf',
    mdReference: 'Secção 3 & 4 · nginx.conf & setup.sh (linhas 387–405)',
    summary:
      'O nginx.conf não define limit_req_zone, client_max_body_size nem cabeçalhos de segurança. O setup.sh executa o uvicorn como root e usa export $(grep ... | xargs), que falha com caracteres especiais.',
    impact:
      'Maior superfície de ataque caso exista vulnerabilidade na stack Python, risco de DoS por uploads gigantes e falhas silenciosas ao carregar tokens do .env.',
    originalCode: `export $(grep -v '^#' .env | xargs)
...
[Service]
Type=simple
WorkingDirectory=$DIR/app
ExecStart=$DIR/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000`,
    improvedCode: `set -a; source "$DIR/.env"; set +a
...
[Service]
User=aiwaf
Group=aiwaf
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=/var/lib/ai-waf`,
    remediationNotes: [
      'Adicionar limit_req_zone, client_max_body_size, HSTS, X-Frame-Options e /waf-health no nginx.conf.',
      'Correr o serviço FastAPI com utilizador dedicado sem privilégios (aiwaf) e diretivas systemd de isolamento.',
      'Substituir export $(grep ... | xargs) por set -a; source .env; set +a.',
    ],
  },
  {
    id: 'audit-09',
    number: '09',
    title: 'Suite de validação test_attack.py insuficiente',
    severity: 'Baixo',
    component: 'test_attack.py',
    mdReference: 'Secção 5 · test_attack.py (linhas 434–456)',
    summary:
      'O script original apenas testa 5 pedidos GET sequenciais sem validar regressões legítimas (ASP.NET __VIEWSTATE), payloads POST, dupla codificação ou rajadas rápidas.',
    impact:
      'Não garante que o WAF não bloqueia formulários WebForms reais nem testa o comportamento do contador rate_10s após ativação em produção.',
    originalCode: `payloads = [
    "/",
    "/login.aspx",
    "/admin/..%2fweb.config",
    "/admin/%u002e%u002e/web.config",
    "/aspnet_client/system_web/4_0_30319/web.config"
]`,
    improvedCode: `# Suite completa com asserções de regressão ASP.NET, dupla codificação,
# IIS semicolon bypass, SQLi POST e teste de rajada controlada.`,
    remediationNotes: [
      'Incluir casos de teste positivos (devem retornar 200) e negativos (devem retornar 403 em Active Mode).',
      'Validar resposta do endpoint /health antes de iniciar o teste.',
    ],
  },
];
