import type { DynamicPatchRule, WafConfig } from '../types/waf.ts';

export interface GeneratedFile {
  path: string;
  language: 'python' | 'lua' | 'nginx' | 'bash' | 'ini' | 'text';
  summary: string;
  content: string;
}

export function generateWafbotBundle(
  config: WafConfig,
  dynamicRules: DynamicPatchRule[] = []
): GeneratedFile[] {
  const allowlistCsv = config.allowlistCidrs.join(',');
  const activeDynamic = dynamicRules.filter((r) => r.enabled);
  const dynamicRulesPyLiteral = JSON.stringify(
    activeDynamic.map((r) => ({
      ruleId: r.ruleId,
      cveId: r.cveId,
      pattern: r.pattern,
      targetField: r.targetField,
      weight: r.weight,
    })),
    null,
    4
  );

  const mainPy = `import asyncio
import hmac
import ipaddress
import json
import logging
import math
import os
import pickle
import re
import time
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote

import httpx
import redis.asyncio as redis
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException
from pydantic import BaseModel
from pysnmp.hlapi.v3arch.asyncio import (
    CommunityData,
    ContextData,
    NotificationType,
    ObjectIdentity,
    SnmpEngine,
    UdpTransportTarget,
    send_notification,
)
from river import anomaly, compose, preprocessing

logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("wafbot")

# --- CONFIGURAÇÕES (.env) ---
REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
BLOCK_THRESHOLD = float(os.getenv("BLOCK_THRESHOLD", "${config.blockThreshold}"))
SHADOW_MODE = os.getenv("SHADOW_MODE", "${config.shadowMode ? 'true' : 'false'}").lower() == "true"
MIN_WARMUP_SAMPLES = int(os.getenv("MIN_WARMUP_SAMPLES", "${config.minWarmupSamples}"))
BAN_TTL_SECONDS = int(os.getenv("BAN_TTL_SECONDS", "${config.banTtlSeconds}"))
MODEL_PATH = Path(os.getenv("MODEL_PATH", "/var/lib/ai-waf/river_model.pkl"))
INTERNAL_SECRET = os.getenv("INTERNAL_SECRET", "${config.internalSecretToken}")
DYNAMIC_RULES_URL = os.getenv("DYNAMIC_RULES_URL", "").strip()
PROTECT_PRIVATE_IPS = os.getenv("PROTECT_PRIVATE_IPS", "${config.protectPrivateIps ? 'true' : 'false'}").lower() == "true"
ALLOWLIST_CIDRS = [
    ipaddress.ip_network(c.strip(), strict=False)
    for c in os.getenv("ALLOWLIST_CIDRS", "${allowlistCsv}").split(",")
    if c.strip()
]

# SNMP
SNMP_ENABLED = os.getenv("SNMP_ENABLED", "${config.snmpEnabled ? 'true' : 'false'}").lower() == "true"
SNMP_HOST = os.getenv("SNMP_HOST", "${config.snmpHost}")
SNMP_PORT = int(os.getenv("SNMP_PORT", "${config.snmpPort}"))
SNMP_COMMUNITY = os.getenv("SNMP_COMMUNITY", "${config.snmpCommunity}")

# pfSense API
PFSENSE_ENABLED = os.getenv("PFSENSE_ENABLED", "${config.pfsenseEnabled ? 'true' : 'false'}").lower() == "true"
PFSENSE_URL = os.getenv("PFSENSE_URL", "${config.pfsenseUrl}").rstrip("/")
PFSENSE_API_VERSION = os.getenv("PFSENSE_API_VERSION", "${config.pfsenseApiVersion}")
PFSENSE_CLIENT_ID = os.getenv("PFSENSE_CLIENT_ID", "")
PFSENSE_TOKEN = os.getenv("PFSENSE_TOKEN", "")
PFSENSE_ALIAS = os.getenv("PFSENSE_ALIAS", "${config.pfsenseAlias}")
PFSENSE_VERIFY_TLS = os.getenv("PFSENSE_VERIFY_TLS", "${config.pfsenseVerifyTls ? 'true' : 'false'}").lower() == "true"

r_client = redis.from_url(REDIS_URL, decode_responses=True)
snmp_engine = SnmpEngine()
samples_seen = 0


def load_or_init_model():
    global samples_seen
    if MODEL_PATH.exists():
        try:
            with MODEL_PATH.open("rb") as f:
                saved = pickle.load(f)
                samples_seen = int(saved.get("samples_seen", 0))
                logger.info("Modelo River restaurado (%s amostras).", samples_seen)
                return saved["model"]
        except Exception as exc:
            logger.warning("Falha ao restaurar modelo River, a iniciar novo: %s", exc)
    return compose.Pipeline(
        preprocessing.MinMaxScaler(),
        anomaly.HalfSpaceTrees(n_trees=25, height=8, window_size=250, seed=42),
    )


def save_model(current_model) -> None:
    try:
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        tmp = MODEL_PATH.with_suffix(".tmp")
        with tmp.open("wb") as f:
            pickle.dump({"model": current_model, "samples_seen": samples_seen}, f)
        tmp.replace(MODEL_PATH)
    except Exception as exc:
        logger.error("Erro ao guardar snapshot do modelo: %s", exc)


model = load_or_init_model()


async def verify_internal_secret(x_waf_secret: str = Header(default="")):
    if INTERNAL_SECRET and not hmac.compare_digest(x_waf_secret, INTERNAL_SECRET):
        raise HTTPException(status_code=401, detail="Unauthorized internal caller")


async def unban_scheduler():
    """Remove automaticamente IPs cujo BAN_TTL_SECONDS já expirou no pfSense."""
    while True:
        try:
            now = time.time()
            expired = await r_client.zrangebyscore("pfsense:ban_expiries", 0, now)
            if expired:
                await sync_pfsense_alias_remove(expired)
                await r_client.zrem("pfsense:ban_expiries", *expired)
        except Exception as exc:
            logger.error("Erro no scheduler de desbloqueio: %s", exc)
        await asyncio.sleep(30)


DYNAMIC_VIRTUAL_PATCHES = []


def compile_dynamic_rules(raw_rules: list[dict]):
    compiled = []
    for item in raw_rules:
        try:
            rx = re.compile(item["pattern"], re.I)
            compiled.append((
                rx,
                float(item.get("weight", 0.55)),
                item.get("ruleId", "VP-DYNAMIC"),
                item.get("targetField", "all"),
            ))
        except Exception as exc:
            logger.warning("Regra dinâmica ignorada (%s): %s", item.get("ruleId"), exc)
    return compiled


DYNAMIC_VIRTUAL_PATCHES = compile_dynamic_rules(${dynamicRulesPyLiteral})


async def dynamic_rules_sync_loop():
    """Sincroniza novos virtual patches CVE a partir do Wafbot Radar sem reiniciar o serviço."""
    global DYNAMIC_VIRTUAL_PATCHES
    while True:
        if DYNAMIC_RULES_URL:
            try:
                async with httpx.AsyncClient(timeout=5.0) as client:
                    res = await client.get(DYNAMIC_RULES_URL)
                    if res.status_code == 200:
                        rules = res.json().get("rules", [])
                        DYNAMIC_VIRTUAL_PATCHES = compile_dynamic_rules(rules)
            except Exception as exc:
                logger.warning("Falha ao sincronizar virtual patches dinâmicos: %s", exc)
        await asyncio.sleep(120)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    unban_task = asyncio.create_task(unban_scheduler())
    sync_task = asyncio.create_task(dynamic_rules_sync_loop())
    yield
    unban_task.cancel()
    sync_task.cancel()
    save_model(model)
    snmp_engine.close_dispatcher()


app = FastAPI(title="WafBot by vminova — AI-WAF IIS v2", lifespan=lifespan)


class RequestData(BaseModel):
    request_id: str
    ip: str
    method: str
    url: str
    content_length: int = 0
    body_sample: str = ""
    headers_sample: str = ""


class FeedbackData(BaseModel):
    request_id: str
    ip: str
    status_code: int
    initial_score: float


class UnbanRequest(BaseModel):
    ip: str
    allowlist: bool = False


def is_protected_ip(raw_ip: str) -> bool:
    try:
        addr = ipaddress.ip_address(raw_ip.strip())
    except ValueError:
        return True
    if PROTECT_PRIVATE_IPS and (addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_reserved):
        return True
    return any(addr in net for net in ALLOWLIST_CIDRS)


def recursive_unquote(value: str, rounds: int = 3) -> str:
    current = value
    for _ in range(rounds):
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
    return current


EVASION_PATTERNS = [
    (re.compile(r"%u00[0-9a-f]{2}", re.I), 0.45, "IIS_UNICODE_U00"),
    (re.compile(r"%25(?:2e|2f|5c|00|3b)", re.I), 0.42, "IIS_DOUBLE_ENCODE"),
    (re.compile(r";\\.(?:js|css|png|jpg|gif|ico|svg)/", re.I), 0.45, "IIS_SEMICOLON_BYPASS"),
    (re.compile(r"(?:%5c|\\\\|/\\.\\.?/|/[^/]+\\.\\s*/|;/)", re.I), 0.52, "IIS_PATH_EQUIV_BYPASS"),
    (re.compile(r"(?:<%@?\\s*(?:page|assembly|import)|runat\\s*=\\s*[\"']?server|compileroptions\\s*=|system\\.diagnostics\\.process|assembly\\.load|objectdataprovider|typeconfusedelegate|binaryformatter|cmd\\.exe\\s*/c)", re.I), 0.65, "ASPNET_NEMESIIS_RCE"),
    (re.compile(r"::\\$data", re.I), 0.55, "IIS_NTFS_ADS"),
    (re.compile(r"~[1-4](?:\\*|\\.|/|$)", re.I), 0.35, "IIS_SHORTNAME_TILDE"),
    (re.compile(r"(?:\\.\\.[/\\\\]|%2e%2e[%2f%5c])", re.I), 0.42, "PATH_TRAVERSAL"),
    (re.compile(r"(?:web\\.config|machine\\.config|global\\.asax|trace\\.axd|elmah\\.axd|aspnet_client/system_web)", re.I), 0.52, "IIS_SENSITIVE_FILE"),
    (re.compile(r"(?:union\\s+select|or\\s+1\\s*=\\s*1|xp_cmdshell|<script[\\s>]|onerror\\s*=|\\$\\{jndi:|powershell\\s+-e)", re.I), 0.48, "WEB_INJECTION"),
]


def iis_evasion_boost(url: str, body_sample: str = "", headers_sample: str = "") -> tuple[float, list[str]]:
    decoded = recursive_unquote(url, rounds=3)
    target = f"{url} {decoded} {body_sample} {headers_sample}"
    reasons = []
    score = 0.0
    for pattern, weight, tag in EVASION_PATTERNS:
        if pattern.search(target):
            score += weight
            reasons.append(tag)
    for rx, weight, tag, field in DYNAMIC_VIRTUAL_PATCHES:
        field_target = (
            f"{url} {decoded}" if field == "url"
            else body_sample if field == "body"
            else headers_sample if field == "headers"
            else target
        )
        if rx.search(field_target):
            score += weight
            reasons.append(tag)
    if re.search(r"range\\s*:\\s*bytes=[^\\n]*(?:,[^\\n]*){4,}", headers_sample, re.I):
        score += 0.55
        reasons.append("HTTP_RANGE_ABUSE")
    return min(score, 0.85), reasons


def calc_entropy(text: str) -> float:
    if not text:
        return 0.0
    l = len(text)
    return -sum((text.count(c) / l) * math.log2(text.count(c) / l) for c in set(text))


async def extract_features(req: RequestData) -> dict:
    pipe = r_client.pipeline()
    pipe.get(f"err:{req.ip}")
    pipe.incr(f"rate:{req.ip}")
    pipe.expire(f"rate:{req.ip}", 10, nx=True)
    err_raw, rate_10s, _ = await pipe.execute()
    return {
        "url_len": len(req.url),
        "params": req.url.count("&") + (1 if "?" in req.url else 0),
        "entropy": calc_entropy(req.url),
        "body_len": req.content_length,
        "err_5m": int(err_raw or 0),
        "rate_10s": int(rate_10s),
    }


async def trigger_snmp(attacker_ip: str, score: float, reason: str, url: str):
    if not SNMP_ENABLED:
        return
    try:
        trap_oid = ObjectIdentity("1.3.6.1.4.1.99999.0.1")
        await send_notification(
            snmp_engine,
            CommunityData(SNMP_COMMUNITY, mpModel=1),
            await UdpTransportTarget.create((SNMP_HOST, SNMP_PORT)),
            ContextData(),
            "trap",
            NotificationType(trap_oid).add_varbinds(
                ("1.3.6.1.4.1.99999.1.1", attacker_ip),
                ("1.3.6.1.4.1.99999.1.2", f"{score:.2f}"),
                ("1.3.6.1.4.1.99999.1.3", reason),
                ("1.3.6.1.4.1.99999.1.4", url[:150]),
            ),
        )
    except Exception as exc:
        logger.error("[SNMP Erro] %s", exc)


def pfsense_headers() -> dict:
    if PFSENSE_API_VERSION == "v2":
        return {"X-API-Key": PFSENSE_TOKEN, "Content-Type": "application/json"}
    return {"Authorization": f"{PFSENSE_CLIENT_ID} {PFSENSE_TOKEN}", "Content-Type": "application/json"}


async def ban_ip_pfsense(attacker_ip: str):
    if not PFSENSE_ENABLED or not PFSENSE_TOKEN or is_protected_ip(attacker_ip):
        return
    if await r_client.get(f"banned:{attacker_ip}"):
        return

    async with r_client.lock("lock:pfsense_alias", timeout=10):
        try:
            async with httpx.AsyncClient(verify=PFSENSE_VERIFY_TLS, timeout=5.0) as client:
                endpoint = (
                    f"{PFSENSE_URL}/api/v2/firewall/aliases"
                    if PFSENSE_API_VERSION == "v2"
                    else f"{PFSENSE_URL}/api/v1/firewall/alias?name={PFSENSE_ALIAS}"
                )
                res = await client.get(endpoint, headers=pfsense_headers())
                if res.status_code != 200:
                    return
                payload = res.json().get("data", {})
                target = (
                    next((a for a in payload if a.get("name") == PFSENSE_ALIAS), None)
                    if isinstance(payload, list)
                    else payload
                )
                if not target:
                    return
                raw_addr = target.get("address", [])
                addresses = raw_addr.split() if isinstance(raw_addr, str) else list(raw_addr)
                if attacker_ip not in addresses:
                    addresses.append(attacker_ip)
                    update_url = (
                        f"{PFSENSE_URL}/api/v2/firewall/alias"
                        if PFSENSE_API_VERSION == "v2"
                        else f"{PFSENSE_URL}/api/v1/firewall/alias"
                    )
                    method = client.patch if PFSENSE_API_VERSION == "v2" else client.put
                    await method(
                        update_url,
                        headers=pfsense_headers(),
                        json={"id": target.get("id"), "name": PFSENSE_ALIAS, "type": "host", "address": addresses},
                    )
                    apply_url = (
                        f"{PFSENSE_URL}/api/v2/firewall/apply"
                        if PFSENSE_API_VERSION == "v2"
                        else f"{PFSENSE_URL}/api/v1/firewall/apply"
                    )
                    await client.post(apply_url, headers=pfsense_headers())
                    await r_client.setex(f"banned:{attacker_ip}", BAN_TTL_SECONDS, "1")
                    await r_client.zadd("pfsense:ban_expiries", {attacker_ip: time.time() + BAN_TTL_SECONDS})
                    logger.info("[pfSense %s] IP %s banido por %ss.", PFSENSE_API_VERSION, attacker_ip, BAN_TTL_SECONDS)
        except Exception as exc:
            logger.error("[pfSense API Erro] %s", exc)


async def sync_pfsense_alias_remove(ips_to_remove: list[str]):
    if not PFSENSE_ENABLED or not PFSENSE_TOKEN:
        return
    async with r_client.lock("lock:pfsense_alias", timeout=10):
        try:
            async with httpx.AsyncClient(verify=PFSENSE_VERIFY_TLS, timeout=5.0) as client:
                endpoint = (
                    f"{PFSENSE_URL}/api/v2/firewall/aliases"
                    if PFSENSE_API_VERSION == "v2"
                    else f"{PFSENSE_URL}/api/v1/firewall/alias?name={PFSENSE_ALIAS}"
                )
                res = await client.get(endpoint, headers=pfsense_headers())
                if res.status_code != 200:
                    return
                payload = res.json().get("data", {})
                target = (
                    next((a for a in payload if a.get("name") == PFSENSE_ALIAS), None)
                    if isinstance(payload, list)
                    else payload
                )
                if not target:
                    return
                raw_addr = target.get("address", [])
                addresses = raw_addr.split() if isinstance(raw_addr, str) else list(raw_addr)
                filtered = [ip for ip in addresses if ip not in ips_to_remove]
                if len(filtered) != len(addresses):
                    update_url = (
                        f"{PFSENSE_URL}/api/v2/firewall/alias"
                        if PFSENSE_API_VERSION == "v2"
                        else f"{PFSENSE_URL}/api/v1/firewall/alias"
                    )
                    method = client.patch if PFSENSE_API_VERSION == "v2" else client.put
                    await method(
                        update_url,
                        headers=pfsense_headers(),
                        json={"id": target.get("id"), "name": PFSENSE_ALIAS, "type": "host", "address": filtered},
                    )
                    apply_url = (
                        f"{PFSENSE_URL}/api/v2/firewall/apply"
                        if PFSENSE_API_VERSION == "v2"
                        else f"{PFSENSE_URL}/api/v1/firewall/apply"
                    )
                    await client.post(apply_url, headers=pfsense_headers())
                    logger.info("[pfSense %s] TTL expirado, removidos: %s", PFSENSE_API_VERSION, ips_to_remove)
        except Exception as exc:
            logger.error("[pfSense Unban Erro] %s", exc)


@app.get("/health")
async def health():
    return {
        "status": "ok",
        "shadow_mode": SHADOW_MODE,
        "samples_seen": samples_seen,
        "model_ready": samples_seen >= MIN_WARMUP_SAMPLES,
    }


@app.post("/analyze", dependencies=[Depends(verify_internal_secret)])
async def analyze(req: RequestData, bg: BackgroundTasks):
    if is_protected_ip(req.ip):
        return {"action": "ALLOW", "score": 0.0, "reason": "allowlist"}

    features = await extract_features(req)
    await r_client.setex(f"feat:{req.request_id}", 30, json.dumps(features))

    boost, reasons = iis_evasion_boost(req.url, req.body_sample, req.headers_sample)
    score = min(model.score_one(features) + boost, 1.0)
    model_ready = samples_seen >= MIN_WARMUP_SAMPLES

    if score >= BLOCK_THRESHOLD:
        reason = "+".join(reasons[:2]) if reasons else "AI_Behavioral_Sequence"
        bg.add_task(trigger_snmp, req.ip, score, reason, req.url)
        if not SHADOW_MODE and (model_ready or boost >= 0.45):
            bg.add_task(ban_ip_pfsense, req.ip)
            return {"action": "BLOCK", "score": score, "reason": reason}

    return {"action": "ALLOW", "score": score}


@app.post("/learn", dependencies=[Depends(verify_internal_secret)])
async def learn(fb: FeedbackData):
    global samples_seen
    cached_raw = await r_client.getdel(f"feat:{fb.request_id}")

    if fb.status_code in (400, 403, 404, 500):
        pipe = r_client.pipeline()
        pipe.incr(f"err:{fb.ip}")
        pipe.expire(f"err:{fb.ip}", 300, nx=True)
        await pipe.execute()
        return {"learned": False}

    if fb.status_code == 200 and fb.initial_score < 0.45 and cached_raw:
        features = json.loads(cached_raw)
        model.learn_one(features)
        samples_seen += 1
        if samples_seen % 100 == 0:
            save_model(model)
        return {"learned": True, "samples_seen": samples_seen}

    return {"learned": False}


@app.get("/bans", dependencies=[Depends(verify_internal_secret)])
async def list_bans():
    now = time.time()
    entries = await r_client.zrange("pfsense:ban_expiries", 0, -1, withscores=True)
    return {
        "bans": [
            {"ip": ip, "remaining_seconds": max(0, int(exp - now))}
            for ip, exp in entries
        ]
    }


@app.post("/unban", dependencies=[Depends(verify_internal_secret)])
async def unban_ip(req: UnbanRequest):
    raw_ip = req.ip.strip()
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="IP inválido")

    await r_client.delete(f"banned:{raw_ip}", f"err:{raw_ip}", f"rate:{raw_ip}")
    await r_client.zrem("pfsense:ban_expiries", raw_ip)
    await sync_pfsense_alias_remove([raw_ip])

    if req.allowlist:
        net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        if net not in ALLOWLIST_CIDRS:
            ALLOWLIST_CIDRS.append(net)

    return {"unbanned": raw_ip, "allowlisted": req.allowlist}
`;

  const wafLua = `local http = require 'resty.http'
local cjson = require 'cjson.safe'
local _M = {}

local WAF_SECRET = '${config.internalSecretToken}'

local function post_engine(path, payload, timeout_ms)
    local httpc = http.new()
    httpc:set_timeout(timeout_ms)
    local ok, err = httpc:connect('127.0.0.1', 8000)
    if not ok then
        ngx.log(ngx.ERR, '[wafbot] engine connect error: ', err)
        return nil
    end

    local res, req_err = httpc:request({
        method = 'POST',
        path = path,
        body = cjson.encode(payload),
        headers = {
            ['Content-Type'] = 'application/json',
            ['X-WAF-Secret'] = WAF_SECRET,
        }
    })

    if not res then
        ngx.log(ngx.ERR, '[wafbot] engine request error: ', req_err)
        return nil
    end

    local body = res:read_body()
    local status = res.status
    httpc:set_keepalive(60000, 128)
    return { status = status, body = body }
end

function _M.inspect()
    local req_id = ngx.var.request_id
    ngx.ctx.waf_req_id = req_id

    local body_sample = ''
    local method = ngx.req.get_method()
    if method == 'POST' or method == 'PUT' then
        ngx.req.read_body()
        local raw = ngx.req.get_body_data()
        if raw then
            body_sample = string.sub(raw, 1, 16384)
        end
    end

    local h = ngx.req.get_headers(20)
    local headers_sample = table.concat({
        'Range: ' .. tostring(h['range'] or ''),
        'X-Original-URL: ' .. tostring(h['x-original-url'] or ''),
        'X-Rewrite-URL: ' .. tostring(h['x-rewrite-url'] or ''),
    }, '\\n')

    local res = post_engine('/analyze', {
        request_id = req_id,
        ip = ngx.var.remote_addr,
        method = method,
        url = ngx.var.request_uri,
        content_length = tonumber(ngx.var.content_length) or 0,
        body_sample = body_sample,
        headers_sample = headers_sample
    }, 80)

    if res and res.status == 200 and res.body then
        local d = cjson.decode(res.body)
        if d then
            ngx.ctx.waf_score = d.score or 0.0
            if d.action == 'BLOCK' then
                return ngx.exit(ngx.HTTP_FORBIDDEN)
            end
        end
    end
end

function _M.feedback()
    local req_id = ngx.ctx.waf_req_id or ngx.var.request_id
    local score = ngx.ctx.waf_score or 0.0
    local status_code = ngx.status
    local ip = ngx.var.remote_addr

    ngx.timer.at(0, function(premature)
        if premature then return end
        post_engine('/learn', {
            request_id = req_id,
            ip = ip,
            status_code = status_code,
            initial_score = score
        }, 120)
    end)
end

return _M
`;

  const sslSniLua = `local ssl = require 'ngx.ssl'
local _M = {}

local BASE_DOMAINS_DIR = '/etc/ai-waf/certs/domains'
local FALLBACK_DIR = '/etc/ai-waf/certs'
local cert_cache = {}

local function read_file(path)
    local f = io.open(path, 'rb')
    if not f then return nil end
    local data = f:read('*a')
    f:close()
    return data
end

local function load_pair(dir)
    if cert_cache[dir] then
        return cert_cache[dir]
    end
    local cert_pem = read_file(dir .. '/fullchain.pem')
    local key_pem = read_file(dir .. '/privkey.pem')
    if not cert_pem or not key_pem then
        return nil
    end
    local cert_der, cerr = ssl.parse_pem_cert(cert_pem)
    local key_der, kerr = ssl.parse_pem_priv_key(key_pem)
    if not cert_der or not key_der then
        ngx.log(ngx.ERR, '[wafbot-sni] parse cert failed in ', dir, ': ', cerr or kerr)
        return nil
    end
    cert_cache[dir] = { cert = cert_der, key = key_der }
    return cert_cache[dir]
end

function _M.serve()
    local sni = ssl.server_name()
    local pair = nil

    if sni and sni:match('^[a-zA-Z0-9.-]+$') and not sni:find('%.%.', 1, true) then
        local host = sni:lower()
        pair = load_pair(BASE_DOMAINS_DIR .. '/' .. host)
        if not pair then
            local parent = host:match('^[^.]+%.(.+)$')
            if parent then
                pair = load_pair(BASE_DOMAINS_DIR .. '/wildcard.' .. parent)
            end
        end
    end

    if not pair then
        pair = load_pair(FALLBACK_DIR)
    end
    if not pair then
        return
    end

    local ok, err = ssl.clear_certs()
    if not ok then
        ngx.log(ngx.ERR, '[wafbot-sni] clear_certs error: ', err)
        return
    end
    ssl.set_cert(pair.cert)
    ssl.set_priv_key(pair.key)
end

return _M
`;

  const redirectTarget =
    config.natPort1 === 443
      ? 'https://$host$request_uri'
      : `https://$host:${config.natPort1}$request_uri`;

  const backend1SslDirectives =
    config.iis1Protocol === 'https'
      ? `            proxy_ssl_server_name on;
            proxy_ssl_verify off;
`
      : '';

  const backend2SslDirectives =
    config.iis2Protocol === 'https'
      ? `            proxy_ssl_server_name on;
            proxy_ssl_verify off;
`
      : '';

  const needsSecondListener =
    config.wafVip2 !== config.wafVip1 || config.natPort2 !== config.natPort1;

  const secondListenerBlock = needsSecondListener
    ? `
    # NAT 2 (${config.wanIp2}:${config.natPort2} -> ${config.wafVip2}:${config.natPort2}) -> IIS Servidor 2 (~10 domínios)
    server {
        listen ${config.wafVip2}:${config.natPort2} ssl;
        http2 on;
        server_name _;

        ssl_certificate /etc/ai-waf/certs/fullchain.pem;
        ssl_certificate_key /etc/ai-waf/certs/privkey.pem;
        ssl_certificate_by_lua_block { require('ssl_sni').serve() }
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers off;
        ssl_session_cache shared:SSL:20m;

        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;

        limit_req zone=waf_rl burst=${Math.max(config.nginxRateLimitRps * 2, 20)} nodelay;

        access_by_lua_block { require('waf').inspect() }

        location / {
            proxy_pass ${config.iis2Protocol}://iis_backend_2;
${backend2SslDirectives}            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header X-Original-URL "";
            proxy_set_header X-Rewrite-URL "";
            proxy_set_header Host $http_host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Forwarded-Port $server_port;
            proxy_set_header X-Request-ID $request_id;
        }

        log_by_lua_block { require('waf').feedback() }
    }`
    : '';

  const nginxConf = `worker_processes auto;
events { worker_connections 4096; }

http {
    lua_package_path '/opt/wafbot/nginx/?.lua;;';
    client_max_body_size ${config.nginxMaxBodyMb}m;
    server_tokens off;

    # Preserva WebSockets/SignalR + Keepalive para apps ASP.NET
    map $http_upgrade $connection_upgrade {
        default upgrade;
        ''      '';
    }

    # Buffers alargados para cookies FormsAuth/OIDC/__VIEWSTATE do IIS
    proxy_buffer_size 16k;
    proxy_buffers 4 32k;
    proxy_busy_buffers_size 64k;
    proxy_read_timeout 120s;
    proxy_send_timeout 120s;

    # Proteção base anti-flood antes da camada Python
    limit_req_zone $binary_remote_addr zone=waf_rl:10m rate=${config.nginxRateLimitRps}r/s;

    upstream iis_backend_1 {
        server ${config.iisIp}:${config.iis1Port};
        keepalive 64;
    }

    upstream iis_backend_2 {
        server ${config.iis2Ip}:${config.iis2Port};
        keepalive 64;
    }

    # HTTP :80 (ACME / Redirect HTTPS) nos dois VIPs
    server {
        listen ${config.wafVip1}:80;
        listen ${config.wafVip2}:80;
        server_name _;
        location /.well-known/acme-challenge/ { root /var/www/certbot; }
        location = /waf-health {
            access_log off;
            return 200 'OK';
        }
        location / { return 301 ${redirectTarget}; }
    }

    # NAT 1 (${config.wanIp1}:${config.natPort1} -> ${config.wafVip1}:${config.natPort1}) -> IIS Servidor 1 (~10 domínios)
    server {
        listen ${config.wafVip1}:${config.natPort1} ssl;
        http2 on;
        server_name _;

        ssl_certificate /etc/ai-waf/certs/fullchain.pem;
        ssl_certificate_key /etc/ai-waf/certs/privkey.pem;
        ssl_certificate_by_lua_block { require('ssl_sni').serve() }
        ssl_protocols TLSv1.2 TLSv1.3;
        ssl_prefer_server_ciphers off;
        ssl_session_cache shared:SSL:20m;

        add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
        add_header X-Content-Type-Options "nosniff" always;
        add_header X-Frame-Options "SAMEORIGIN" always;
        add_header Referrer-Policy "strict-origin-when-cross-origin" always;

        limit_req zone=waf_rl burst=${Math.max(config.nginxRateLimitRps * 2, 20)} nodelay;

        access_by_lua_block { require('waf').inspect() }

        location / {
            proxy_pass ${config.iis1Protocol}://iis_backend_1;
${backend1SslDirectives}            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header X-Original-URL "";
            proxy_set_header X-Rewrite-URL "";
            proxy_set_header Host $http_host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto $scheme;
            proxy_set_header X-Forwarded-Port $server_port;
            proxy_set_header X-Request-ID $request_id;
        }

        log_by_lua_block { require('waf').feedback() }
    }
${secondListenerBlock}

    # INTERFACE WEB WAFBOT BY VMINOVA (APENAS REDE INTERNA / VPN — NUNCA CRIAR NAT PARA :3000 OU :3443!)
    server {
        listen ${config.wafLxcIp}:3443 ssl;
        server_name _;

        ssl_certificate /etc/ai-waf/certs/fullchain.pem;
        ssl_certificate_key /etc/ai-waf/certs/privkey.pem;
        ssl_protocols TLSv1.2 TLSv1.3;

        allow ${config.adminLanCidr};
        allow 127.0.0.1;
        deny all;

        location / {
            proxy_pass http://127.0.0.1:3000;
            proxy_http_version 1.1;
            proxy_set_header Upgrade $http_upgrade;
            proxy_set_header Connection $connection_upgrade;
            proxy_set_header Host $http_host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
        }
    }
}
`;

  const envFile = `# Topologia & Isolamento Interno (2 IPs Públicos :443 -> 2 VIPs LXC -> 2 IIS :443)
WAF_LXC_IP=${config.wafLxcIp}
WAF_VIP_1=${config.wafVip1}
WAF_VIP_2=${config.wafVip2}
WAN_IP_1=${config.wanIp1}
WAN_IP_2=${config.wanIp2}
ADMIN_LAN_CIDR=${config.adminLanCidr}
NAT_PORT_1=${config.natPort1}
IIS_IP=${config.iisIp}
IIS_1_PORT=${config.iis1Port}
IIS_1_PROTOCOL=${config.iis1Protocol}
NAT_PORT_2=${config.natPort2}
IIS_2_IP=${config.iis2Ip}
IIS_2_PORT=${config.iis2Port}
IIS_2_PROTOCOL=${config.iis2Protocol}

# Geral & Motor IA WafBot by vminova v2
DOMAIN=${config.domain}
EMAIL=${config.email}
BLOCK_THRESHOLD=${config.blockThreshold}
SHADOW_MODE=${config.shadowMode ? 'true' : 'false'}
MIN_WARMUP_SAMPLES=${config.minWarmupSamples}
BAN_TTL_SECONDS=${config.banTtlSeconds}
MODEL_PATH=/var/lib/ai-waf/river_model.pkl
INTERNAL_SECRET=${config.internalSecretToken}
# Opcional: URL do endpoint /api/waf/rules.json do Wafbot Radar para hot-reload de CVEs
DYNAMIC_RULES_URL=

# Proteção de Redes & Allowlist
PROTECT_PRIVATE_IPS=${config.protectPrivateIps ? 'true' : 'false'}
ALLOWLIST_CIDRS=${allowlistCsv}

# Alertas SNMP
SNMP_ENABLED=${config.snmpEnabled ? 'true' : 'false'}
SNMP_HOST=${config.snmpHost}
SNMP_PORT=${config.snmpPort}
SNMP_COMMUNITY=${config.snmpCommunity}

# Banimento Automático pfSense API
PFSENSE_ENABLED=${config.pfsenseEnabled ? 'true' : 'false'}
PFSENSE_URL=${config.pfsenseUrl}
PFSENSE_API_VERSION=${config.pfsenseApiVersion}
PFSENSE_CLIENT_ID=cole_aqui_o_client_id_se_v1
PFSENSE_TOKEN=cole_aqui_a_api_key_ou_token
PFSENSE_ALIAS=${config.pfsenseAlias}
PFSENSE_VERIFY_TLS=${config.pfsenseVerifyTls ? 'true' : 'false'}
`;

  const setupSh = `#!/bin/bash
set -euo pipefail
DIR="/opt/wafbot"
cd "$DIR"

if [ -d ".git" ]; then
    echo "==> A atualizar código via Git..."
    git pull --ff-only origin main
fi

if ! command -v openresty &> /dev/null; then
    echo "==> Primeira instalação detetada. A instalar dependências..."
    apt-get update && apt-get install -y curl gnupg ca-certificates lsb-release git python3-venv python3-pip redis-server certbot openssl
    curl -fsSL https://openresty.org/package/pubkey.gpg | gpg --dearmor -o /usr/share/keyrings/openresty.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/openresty.gpg] http://openresty.org/package/ubuntu $(lsb_release -sc) main" > /etc/apt/sources.list.d/openresty.list
    apt-get update && apt-get install -y openresty
    opm get ledgetech/lua-resty-http
    mkdir -p /var/www/certbot /etc/ai-waf/certs/domains
    python3 -m venv venv
    systemctl enable --now redis-server
fi

# Cria utilizador dedicado sem privilégios e diretório persistente do modelo
if ! id -u aiwaf &> /dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin aiwaf
fi
mkdir -p /var/lib/ai-waf /etc/ai-waf/certs/domains /var/www/certbot
chown -R aiwaf:aiwaf /var/lib/ai-waf

if [ ! -f ".env" ]; then
    cp .env.example .env
    chmod 600 .env
    echo "[AVISO] Ficheiro .env criado. Edite IPs/Tokens e execute ./setup.sh novamente."
    exit 0
fi

# Carregamento seguro de .env sem quebra por espaços
set -a
source "$DIR/.env"
set +a

# Permite bind de VIPs mesmo antes de configurar IPs secundários ou verifica VIPs locais
sysctl -w net.ipv4.ip_nonlocal_bind=1 >/dev/null 2>&1 || true

echo "==> A atualizar dependências Python..."
./venv/bin/pip install -q -r app/requirements.txt

cat <<EOF > /etc/systemd/system/ai-waf.service
[Unit]
Description=WafBot by vminova — AI-WAF IIS Engine v2
After=network.target redis-server.service

[Service]
Type=simple
User=aiwaf
Group=aiwaf
WorkingDirectory=$DIR/app
EnvironmentFile=$DIR/.env
ExecStart=$DIR/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000 --workers 1
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ProtectHome=true
ReadWritePaths=/var/lib/ai-waf

[Install]
WantedBy=multi-user.target
EOF

# Garante certificado TLS fallback ANTES da troca do NAT na firewall
if [ ! -f "/etc/ai-waf/certs/fullchain.pem" ] || [ ! -f "/etc/ai-waf/certs/privkey.pem" ]; then
    echo "==> A gerar certificado TLS base em /etc/ai-waf/certs/..."
    openssl req -x509 -nodes -newkey rsa:2048 -days 365 \\
      -keyout /etc/ai-waf/certs/privkey.pem \\
      -out /etc/ai-waf/certs/fullchain.pem \\
      -subj "/CN=$DOMAIN" 2>/dev/null
    chmod 600 /etc/ai-waf/certs/privkey.pem
    echo "    [DICA] Importe os ~20 certificados .pfx dos IIS com: ./import_iis_certs.sh /pasta/pfx/"
fi

echo "==> A validar e aplicar configuração OpenResty..."
cp nginx/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
openresty -t
systemctl daemon-reload
systemctl enable --now ai-waf openresty
systemctl restart ai-waf
systemctl reload openresty

echo "==> WafBot by vminova pronto para Drop-in NAT Cutover (Shadow Mode: $SHADOW_MODE)"
echo "    NAT 1 ($WAN_IP_1:$NAT_PORT_1) -> $WAF_VIP_1:$NAT_PORT_1 -> $IIS_1_PROTOCOL://$IIS_IP:$IIS_1_PORT"
echo "    NAT 2 ($WAN_IP_2:$NAT_PORT_2) -> $WAF_VIP_2:$NAT_PORT_2 -> $IIS_2_PROTOCOL://$IIS_2_IP:$IIS_2_PORT"
echo "    UI Interna (apenas $ADMIN_LAN_CIDR): https://$WAF_LXC_IP:3443"
`;

  const importCertSh = `#!/bin/bash
set -euo pipefail
if [ -z "\${1:-}" ]; then
    echo "Uso: ./import_iis_certs.sh <ficheiro.pfx | pasta_com_pfx>"
    exit 1
fi

TARGET="$1"
DOMAINS_DIR="/etc/ai-waf/certs/domains"
mkdir -p "$DOMAINS_DIR"

import_one() {
    local pfx="$1"
    local base
    base=$(basename "$pfx" .pfx)
    local tmpdir
    tmpdir=$(mktemp -d)

    echo "==> A extrair $pfx ..."
    openssl pkcs12 -in "$pfx" -clcerts -nokeys -out "$tmpdir/cert.pem"
    openssl pkcs12 -in "$pfx" -cacerts -nokeys -chain -out "$tmpdir/chain.pem" 2>/dev/null || true
    openssl pkcs12 -in "$pfx" -nocerts -nodes -out "$tmpdir/privkey.pem"
    cat "$tmpdir/cert.pem" "$tmpdir/chain.pem" > "$tmpdir/fullchain.pem" 2>/dev/null || cp "$tmpdir/cert.pem" "$tmpdir/fullchain.pem"
    chmod 600 "$tmpdir/privkey.pem"

    # Extrai todos os SANs DNS (ou CN) automaticamente para o mapa SNI
    local hosts
    hosts=$(openssl x509 -in "$tmpdir/cert.pem" -noout -ext subjectAltName 2>/dev/null | grep -oE 'DNS:[^,]+' | sed 's/DNS://g' | tr '[:upper:]' '[:lower:]' || true)
    if [ -z "$hosts" ]; then
        hosts=$(openssl x509 -in "$tmpdir/cert.pem" -noout -subject | sed -n 's/.*CN[ ]*=[ ]*\\([^,/]*\\).*/\\1/p' | tr '[:upper:]' '[:lower:]')
    fi

    for h in $hosts; do
        local key="\${h/\\*./wildcard.}"
        mkdir -p "$DOMAINS_DIR/$key"
        cp "$tmpdir/fullchain.pem" "$DOMAINS_DIR/$key/fullchain.pem"
        cp "$tmpdir/privkey.pem" "$DOMAINS_DIR/$key/privkey.pem"
        chmod 600 "$DOMAINS_DIR/$key/privkey.pem"
        echo "    + SNI registado: $h -> $DOMAINS_DIR/$key"
    done

    # Atualiza fallback padrão se ainda for self-signed
    cp "$tmpdir/fullchain.pem" /etc/ai-waf/certs/fullchain.pem
    cp "$tmpdir/privkey.pem" /etc/ai-waf/certs/privkey.pem
    rm -rf "$tmpdir"
}

if [ -d "$TARGET" ]; then
    shopt -s nullglob
    for f in "$TARGET"/*.pfx "$TARGET"/*.PFX; do
        import_one "$f"
    done
else
    import_one "$TARGET"
fi

openresty -t && systemctl reload openresty
echo "==> Todos os certificados SNI ativos no OpenResty! Pronto para alterar os 2 NATs na pfSense."
`;

  const testAttackPy = `import httpx
import time

TARGET = "https://${config.domain}"

CASES = [
    ("GET", "/", None, 200, "Tráfego normal (Home)"),
    ("POST", "/login.aspx", "__VIEWSTATE=dDwtMTI4&user=demo", 200, "Regressão legítima ASP.NET ViewState"),
    ("GET", "/admin/..%2fweb.config", None, 403, "Path Traversal IIS"),
    ("GET", "/admin/%u002e%u002e/web.config", None, 403, "Evasão Unicode %u00 IIS"),
    ("GET", "/Scripts;.js/..%252fMachine.config", None, 403, "Bypass ponto-e-vírgula + dupla codificação"),
    ("GET", "/default.aspx::$DATA", None, 403, "NTFS Alternate Data Stream"),
    ("POST", "/api/pesquisa?q=1", "q=1 union select password from users", 403, "SQL Injection no corpo POST"),
]

with httpx.Client(verify=False, timeout=4.0) as client:
    for idx, (method, path, body, expected_active, label) in enumerate(CASES, 1):
        try:
            r = client.request(method, f"{TARGET}{path}", content=body)
            print(f"[{idx}] {label} -> HTTP {r.status_code} (Esperado Active: {expected_active})")
        except Exception as exc:
            print(f"[{idx}] {label} -> Ligação cortada pelo pfSense/WAF: {exc}")
        time.sleep(0.35)
`;

  const requirementsTxt = `fastapi==0.115.6
uvicorn==0.34.0
redis==5.2.1
river==0.22.0
pysnmp-lextudio==6.3.0
httpx==0.28.1
`;

  const unbanSh = `#!/bin/bash
set -euo pipefail
DIR="/opt/wafbot"
set -a; source "$DIR/.env"; set +a

if [ "\${1:-}" = "--list" ] || [ -z "\${1:-}" ]; then
    echo "==> IPs atualmente banidos:"
    curl -sS -H "X-WAF-Secret: $INTERNAL_SECRET" http://127.0.0.1:8000/bans
    echo ""
    echo "Uso: ./unban.sh <IP> [--allow]"
    exit 0
fi

IP="$1"
ALLOW="false"
if [ "\${2:-}" = "--allow" ]; then
    ALLOW="true"
fi

curl -sS -X POST http://127.0.0.1:8000/unban \\
  -H "Content-Type: application/json" \\
  -H "X-WAF-Secret: $INTERNAL_SECRET" \\
  -d "{\\"ip\\": \\"$IP\\", \\"allowlist\\": $ALLOW}"
echo ""
`;

  const updateFromGitSh = `#!/bin/bash
set -euo pipefail

REPO_DIR="\${WAFBOT_REPO_DIR:-/opt/wafbot-ui}"
WAF_DIR="\${WAFBOT_WAF_DIR:-/opt/wafbot}"
GIT_URL="\${WAFBOT_GIT_URL:-https://github.com/vminova/WafBot.git}"
BRANCH="\${WAFBOT_BRANCH:-main}"

echo "==> [WafBot by vminova] A atualizar a partir de $GIT_URL ($BRANCH)..."

if ! command -v git &> /dev/null || ! command -v curl &> /dev/null; then
    apt-get update && apt-get install -y curl ca-certificates git
fi

if ! command -v node &> /dev/null || [ "$(node -v | sed 's/v//' | cut -d. -f1)" -lt 20 ]; then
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

echo "==> A atualizar ficheiros em $WAF_DIR (sem alterar o .env)..."
./node_modules/.bin/tsx scripts/export-bundle.ts "$WAF_DIR"

if [ -f "$WAF_DIR/.env" ]; then
    cd "$WAF_DIR"
    ./setup.sh
fi

if systemctl list-unit-files | grep -q '^wafbot-ui.service'; then
    systemctl restart wafbot-ui
fi

echo "==> WafBot by vminova atualizado com sucesso!"
`;

  const manualMd = `# Manual de Instalação · WafBot by vminova (Drop-in-Place · 2 IIS :443)

## Topologia de Referência
- **Firewall / Gateway pfSense:** ${config.pfsenseUrl}
- **IIS Servidor 1 (~10 DNS):** ${config.iis1Protocol}://${config.iisIp}:${config.iis1Port}
- **IIS Servidor 2 (~10 DNS):** ${config.iis2Protocol}://${config.iis2Ip}:${config.iis2Port}
- **LXC WafBot by vminova (Proxmox):**
  - IP Principal (Gestão UI :3443 / API pfSense): ${config.wafLxcIp}/24
  - VIP 1 (Destino NAT 1 - ${config.wanIp1}:${config.natPort1}): ${config.wafVip1}/24
  - VIP 2 (Destino NAT 2 - ${config.wanIp2}:${config.natPort2}): ${config.wafVip2}/24
- **Sub-rede Admin (UI apenas interna):** ${config.adminLanCidr}

---

## Passo 1 · Criar LXC no Proxmox & Adicionar os 2 VIPs (systemd-networkd)
1. Criar container LXC **Ubuntu 24.04 LTS** (2 vCPU, 2 GB RAM, 16 GB disco, IP \`${config.wafLxcIp}/24\`, Gateway \`10.0.100.254\`).
2. Dentro da LXC, adicionar os 2 VIPs sem conflito com a configuração do Proxmox:
\`\`\`bash
NETFILE=$(basename "$(ls /etc/systemd/network/*.network | head -n1)")
mkdir -p "/etc/systemd/network/\${NETFILE}.d"
cat << 'EOF' > "/etc/systemd/network/\${NETFILE}.d/vips.conf"
[Address]
Address=${config.wafVip1}/24

[Address]
Address=${config.wafVip2}/24
EOF
systemctl restart systemd-networkd
ip -4 a show eth0
\`\`\`

---

## Passo 2 · Instalar & Atualizar Direto do Git (github.com/vminova/WafBot)

### 2A. Primeira instalação na LXC
\`\`\`bash
curl -fsSL https://deb.nodesource.com/setup_22.x | bash -
apt-get install -y nodejs git
git clone https://github.com/vminova/WafBot.git /opt/wafbot-ui
cd /opt/wafbot-ui
npm install && npm run build
./node_modules/.bin/tsx scripts/export-bundle.ts /opt/wafbot
cd /opt/wafbot
./setup.sh            # instala OpenResty, Redis, Python e gera .env inicial
nano .env             # preencher PFSENSE_TOKEN e PFSENSE_VERIFY_TLS=false
./setup.sh            # aplica configuracao e arranca ai-waf + openresty
\`\`\`

### 2B. Atualizações futuras a partir do Git (1 comando)
\`\`\`bash
/opt/wafbot/update-from-git.sh
\`\`\`
*(Preserva sempre o \`.env\` e os certificados importados em \`/etc/ai-waf/certs/\`.)*

### 2C. (Opcional) Auto-update por Cron (ex: diário às 04:00)
\`\`\`bash
(crontab -l 2>/dev/null; echo '0 4 * * * /opt/wafbot/update-from-git.sh >> /var/log/wafbot-update.log 2>&1') | crontab -
\`\`\`
Em \`.env\`, confirmar:
- \`PFSENSE_TOKEN\` (chave da REST API da pfSense)
- \`PFSENSE_VERIFY_TLS=false\` (se a interface web da pfSense usar certificado auto-assinado)
- Manter \`SHADOW_MODE=true\` inicialmente para arranque sem bloqueios acidentais.

---

## Passo 3 · Validar Serviços & Exportar os ~20 Certificados dos IIS (.pfx)
\`\`\`bash
systemctl status ai-waf openresty redis-server --no-pager
\`\`\`
Nos dois servidores Windows IIS (PowerShell como Administrador):
\`\`\`powershell
mkdir C:\\pfx_export
$pw = ConvertTo-SecureString "SenhaTemp123!" -Force -AsPlainText
Get-ChildItem Cert:\\LocalMachine\\My | Where-Object { $_.HasPrivateKey } | ForEach-Object {
  $name = ($_.FriendlyName -replace '[^a-zA-Z0-9.-]', '_')
  if (-not $name) { $name = $_.Thumbprint }
  Export-PfxCertificate -Cert $_ -FilePath "C:\\pfx_export\\$name.pfx" -Password $pw
}
\`\`\`
Copiar os \`.pfx\` de ambos os IIS para \`/tmp/pfx/\` na LXC (via \`scp\`) e executar:
\`\`\`bash
cd /opt/wafbot
./import_iis_certs.sh /tmp/pfx/
rm -rf /tmp/pfx
\`\`\`

---

## Passo 4 · Pré-Validar na LXC ANTES de Alterar o NAT na pfSense
Testar localmente na LXC para os dois VIPs (substituir pelos teus domínios reais):
\`\`\`bash
curl -Ik --resolve dominio-iis1.pt:${config.natPort1}:${config.wafVip1} https://dominio-iis1.pt:${config.natPort1}/
curl -Ik --resolve dominio-iis2.pt:${config.natPort2}:${config.wafVip2} https://dominio-iis2.pt:${config.natPort2}/
\`\`\`

---

## Passo 5 · Configurar pfSense (${config.pfsenseUrl}) & Fazer Cutover
1. **Firewall ➔ Aliases:** Criar Alias \`${config.pfsenseAlias}\` do tipo \`Host(s)\`.
2. **Firewall ➔ Rules ➔ WAN (Topo):** Criar regra \`Block\` com **Source:** \`${config.pfsenseAlias}\`, **Destination:** \`any\`.
3. **System ➔ REST API ➔ Keys:** Gerar chave API para \`${config.pfsenseApiVersion}\` e colocar no \`.env\`.
4. **Firewall ➔ NAT ➔ Port Forward (Drop-in-Place):**
   - **Regra NAT 1** (${config.wanIp1}:${config.natPort1}): mudar apenas *Redirect target IP* de \`${config.iisIp}\` para **\`${config.wafVip1}\`**
   - **Regra NAT 2** (${config.wanIp2}:${config.natPort2}): mudar apenas *Redirect target IP* de \`${config.iis2Ip}\` para **\`${config.wafVip2}\`**
   - **NUNCA** criar NAT para as portas \`:3000\`, \`:3443\` ou \`:8000\`.

---

## Passo 6 · Validar & Ativar Bloqueio Real
1. Monitorizar em tempo real:
\`\`\`bash
journalctl -u ai-waf -f
\`\`\`
2. Quando os sites estiverem a responder normal e o modelo atingir warm-up (\`${config.minWarmupSamples}\` amostras):
\`\`\`bash
sed -i 's/^SHADOW_MODE=true/SHADOW_MODE=false/' /opt/wafbot/.env
systemctl restart ai-waf
\`\`\`
3. Nos 2 IIS (Windows Firewall), restringir a porta \`${config.iis1Port}\`/\`${config.iis2Port}\` para aceitar ligações **apenas** de \`${config.wafLxcIp}\` (impede bypass direto).

---

## Operação Diária & Rollback (10s)
- Listar IPs banidos: \`./unban.sh --list\`
- Desbloquear um IP: \`./unban.sh <IP>\` (ou \`./unban.sh <IP> --allow\`)
- **Rollback imediato:** Na pfSense, repor o *Redirect target IP* das 2 regras NAT para \`${config.iisIp}\` e \`${config.iis2Ip}\`.
`;

  const gitignoreFile = `.env
venv/
__pycache__/
*.pyc
*.pfx
*.PFX
*.log
.DS_Store
`;

  return [
    {
      path: 'MANUAL_INSTALACAO.md',
      language: 'text',
      summary: 'Manual passo-a-passo completo (Proxmox LXC, Git deploy, 3 IPs, exportação PFX dos IIS, pfSense NAT e rollback).',
      content: manualMd,
    },
    {
      path: '.gitignore',
      language: 'text',
      summary: 'Protege .env (segredos), venv/ e certificados .pfx para o git pull --ff-only nunca falhar.',
      content: gitignoreFile,
    },
    {
      path: 'nginx/nginx.conf',
      language: 'nginx',
      summary: 'Dual-VIP na porta 443 (2 IPs Públicos -> 2 IIS :443), SNI multi-domínio, WebSockets, buffers ASP.NET e UI só interna.',
      content: nginxConf,
    },
    {
      path: 'nginx/ssl_sni.lua',
      language: 'lua',
      summary: 'Carregamento dinâmico SNI por domínio/wildcard em memória para os ~20 certificados SSL sem reiniciar o proxy.',
      content: sslSniLua,
    },
    {
      path: 'import_iis_certs.sh',
      language: 'bash',
      summary: 'Importa 1 ou uma pasta inteira de certificados .pfx dos IIS, deteta SAN/CN automaticamente e regista no mapa SNI.',
      content: importCertSh,
    },
    {
      path: 'setup.sh',
      language: 'bash',
      summary: 'Instalador preparado para Git pull, 2 VIPs LXC e cutover sem downtime (TLS pronto antes de alterar o NAT na pfSense).',
      content: setupSh,
    },
    {
      path: 'update-from-git.sh',
      language: 'bash',
      summary: 'Atualiza a LXC direto de github.com/vminova/WafBot (git pull, build UI, exportação sem tocar no .env e reload).',
      content: updateFromGitSh,
    },
    {
      path: 'app/main.py',
      language: 'python',
      summary: 'Motor FastAPI + River com snapshot sem dupla contagem, guarda cold-start, lock pfSense v1/v2, TTL e /unban.',
      content: mainPy,
    },
    {
      path: 'unban.sh',
      language: 'bash',
      summary: 'Comando único para listar ou desbloquear imediatamente um IP no Redis e no Alias do pfSense.',
      content: unbanSh,
    },
    {
      path: 'nginx/waf.lua',
      language: 'lua',
      summary: 'Hook OpenResty com pool keepalive, correlação X-Request-ID, amostragem POST e autenticação X-WAF-Secret.',
      content: wafLua,
    },
    {
      path: '.env.example',
      language: 'ini',
      summary: 'Configuração completa com 2 IPs Públicos, 2 VIPs LXC na porta 443, protocolo HTTPS por IIS e Allowlist CIDR.',
      content: envFile,
    },
    {
      path: 'test_attack.py',
      language: 'python',
      summary: 'Suite de validação com casos de regressão ASP.NET ViewState, bypass IIS e injeção POST.',
      content: testAttackPy,
    },
    {
      path: 'app/requirements.txt',
      language: 'text',
      summary: 'Dependências Python atualizadas.',
      content: requirementsTxt,
    },
  ];
}

export function generatePackInstallerScript(files: GeneratedFile[]): string {
  const dirs = Array.from(
    new Set(
      files
        .map((f) => {
          const parts = f.path.split('/');
          return parts.length > 1 ? parts.slice(0, -1).join('/') : '';
        })
        .filter(Boolean)
    )
  ).sort();

  const lines: string[] = [
    '#!/bin/bash',
    'set -euo pipefail',
    '',
    'echo "==> A extrair pacote WafBot by vminova no diretório atual: $(pwd)"',
  ];

  if (dirs.length > 0) {
    lines.push(`mkdir -p ${dirs.map((d) => `"${d}"`).join(' ')}`);
  }
  lines.push('');

  files.forEach((file, idx) => {
    let delimiter = `__WAFBOT_EOF_${idx}__`;
    while (file.content.includes(delimiter)) {
      delimiter += '_X';
    }
    const normalized = file.content.endsWith('\n') ? file.content : `${file.content}\n`;
    lines.push(`cat << '${delimiter}' > "${file.path}"`);
    lines.push(normalized.slice(0, -1));
    lines.push(delimiter);
    lines.push('');
  });

  lines.push('chmod +x setup.sh import_iis_certs.sh unban.sh update-from-git.sh');
  lines.push(`echo "==> Ficheiros WafBot by vminova extraídos com sucesso (${files.length} ficheiros)."`);
  lines.push('echo "    Instalar na LXC: ./setup.sh"');
  lines.push('echo "    Atualizar do Git: ./update-from-git.sh"');
  lines.push('');

  return lines.join('\n');
}

