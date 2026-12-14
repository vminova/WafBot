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
  const domainPoliciesJsonLiteral = JSON.stringify(JSON.stringify(config.domainPolicies ?? []));
  const safeInternalCaPath = /^\/[a-zA-Z0-9._/-]+$/.test(config.internalCaPath || '')
    ? config.internalCaPath
    : '/etc/ssl/certs/ca-certificates.crt';
  const engineTimeoutMs = Math.max(100, Math.min(2000, Math.round(config.engineTimeoutMs || 350)));

  const mainPy = `import asyncio
import fcntl
import hmac
import html
import ipaddress
import json
import logging
import math
import os
import pickle
import re
import regex as safe_re
import shutil
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import unquote

import httpx
import redis.asyncio as redis
from fastapi import BackgroundTasks, Depends, FastAPI, Header, HTTPException, Query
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

async def reject_compressed_response(response: httpx.Response) -> None:
    encoding = response.headers.get("content-encoding", "identity").strip().lower()
    if encoding not in {"", "identity"}:
        raise RuntimeError("Resposta HTTP comprimida rejeitada por política de segurança")


def safe_http_client(**kwargs) -> httpx.AsyncClient:
    headers = dict(kwargs.pop("headers", {}))
    headers["Accept-Encoding"] = "identity"
    hooks = dict(kwargs.pop("event_hooks", {}))
    hooks["response"] = [reject_compressed_response, *hooks.get("response", [])]
    return httpx.AsyncClient(headers=headers, event_hooks=hooks, **kwargs)


logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
logger = logging.getLogger("wafbot")

# --- CONFIGURAÇÕES (.env) ---
REDIS_URL = os.getenv("REDIS_URL", "redis://127.0.0.1:6379/0")
BLOCK_THRESHOLD = float(os.getenv("BLOCK_THRESHOLD", "${config.blockThreshold}"))
SHADOW_MODE = os.getenv("SHADOW_MODE", "${config.shadowMode ? 'true' : 'false'}").lower() == "true"
MIN_WARMUP_SAMPLES = int(os.getenv("MIN_WARMUP_SAMPLES", "${config.minWarmupSamples}"))
BAN_TTL_SECONDS = int(os.getenv("BAN_TTL_SECONDS", "${config.banTtlSeconds}"))
MODEL_PATH = Path(os.getenv("MODEL_PATH", "/var/lib/ai-waf/river_model.pkl"))
INTERNAL_SECRET = os.getenv("INTERNAL_SECRET", "")
DYNAMIC_RULES_URL = os.getenv("DYNAMIC_RULES_URL", "").strip() or "http://127.0.0.1:3000/api/waf/rules.json"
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
MAX_PFSENSE_ALIAS_IPS = max(100, min(20000, int(os.getenv("MAX_PFSENSE_ALIAS_IPS", "${config.maxPfsenseAliasIps}"))))
FAIL_OPEN_ON_TIMEOUT = os.getenv("WAF_FAIL_OPEN", "${config.failOpenOnTimeout ? 'true' : 'false'}").lower() == "true"
DOMAIN_POLICIES: list[dict] = json.loads(${domainPoliciesJsonLiteral})

# CrowdSec Unificado (LAPI + CAPI)
CROWDSEC_ENABLED = os.getenv("CROWDSEC_ENABLED", "${config.crowdsecEnabled ? 'true' : 'false'}").lower() == "true"
CROWDSEC_LAPI_URL = os.getenv("CROWDSEC_LAPI_URL", "${config.crowdsecLapiUrl}").rstrip("/")
CROWDSEC_BOUNCER_KEY = os.getenv("CROWDSEC_BOUNCER_KEY", "").strip()
CROWDSEC_LAPI_USER = os.getenv("CROWDSEC_LAPI_USER", "").strip()
CROWDSEC_LAPI_PASSWORD = os.getenv("CROWDSEC_LAPI_PASSWORD", "").strip()
CROWDSEC_SYNC_SECONDS = max(5, min(300, int(os.getenv("CROWDSEC_SYNC_SECONDS", "${config.crowdsecSyncSeconds}"))))
CROWDSEC_BLOCK_ON_CAPI = os.getenv("CROWDSEC_BLOCK_ON_CAPI", "${config.crowdsecBlockOnCapi ? 'true' : 'false'}").lower() == "true"

r_client = redis.from_url(REDIS_URL, decode_responses=True)
snmp_engine = SnmpEngine()
WORKER_ID = uuid.uuid4().hex[:8]
MODEL_LOCK_PATH = MODEL_PATH.with_suffix(".lock")
samples_seen = 0
last_dynamic_rules_sync = None
dynamic_rules_sync_error = None
crowdsec_last_sync = None
crowdsec_sync_error = None
crowdsec_decisions_cache = {"total": 0, "local": 0, "capi": 0}
_local_config_ver = ""
_local_rules_ver = ""
_last_sync_check_at = 0.0
_state_sync_lock = asyncio.Lock()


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


def save_model(current_model, persisted_samples: int | None = None) -> None:
    try:
        MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
        with MODEL_LOCK_PATH.open("w") as lock_file:
            fcntl.flock(lock_file, fcntl.LOCK_EX)
            try:
                tmp = MODEL_PATH.with_suffix(f".{WORKER_ID}.tmp")
                count_to_save = samples_seen if persisted_samples is None else persisted_samples
                with tmp.open("wb") as f:
                    pickle.dump({"model": current_model, "samples_seen": count_to_save}, f)
                tmp.replace(MODEL_PATH)
            finally:
                fcntl.flock(lock_file, fcntl.LOCK_UN)
    except Exception as exc:
        logger.error("Erro ao guardar snapshot do modelo: %s", exc)


model = load_or_init_model()


async def acquire_leader_lease(task_name: str, ttl_seconds: int = 35) -> bool:
    key = f"waf:leader:{task_name}"
    if await r_client.set(key, WORKER_ID, ex=ttl_seconds, nx=True):
        return True
    owner = await r_client.get(key)
    if owner == WORKER_ID:
        await r_client.expire(key, ttl_seconds)
        return True
    return False


async def sync_redis_lua_flags() -> None:
    has_shadow_policy = any(
        bool(p.get("enabled", True)) and str(p.get("mode", "inherit")) == "shadow"
        for p in DOMAIN_POLICIES
    )
    pipe = r_client.pipeline()
    pipe.set("waf:shadow_mode", "1" if SHADOW_MODE else "0")
    pipe.set("waf:fail_open", "1" if FAIL_OPEN_ON_TIMEOUT else "0")
    pipe.set("waf:has_shadow_policy", "1" if has_shadow_policy else "0")
    await pipe.execute()


async def ensure_worker_synced(force: bool = False):
    global DYNAMIC_VIRTUAL_PATCHES, _local_config_ver, _local_rules_ver, _last_sync_check_at
    now = time.monotonic()
    if not force and now - _last_sync_check_at < 2.0:
        return
    async with _state_sync_lock:
        now = time.monotonic()
        if not force and now - _last_sync_check_at < 2.0:
            return
        _last_sync_check_at = now
        cfg_ver, rules_ver = await r_client.mget("waf:config_version", "waf:rules_version")
        cfg_ver = cfg_ver or "0"
        rules_ver = rules_ver or "0"
        if cfg_ver != _local_config_ver:
            saved_config = await r_client.get("waf:runtime_config")
            if saved_config:
                apply_runtime_config(json.loads(saved_config))
            _local_config_ver = cfg_ver
        if rules_ver != _local_rules_ver:
            saved_rules = await r_client.get("waf:dynamic_rules")
            if saved_rules:
                raw_rules = json.loads(saved_rules)
                DYNAMIC_VIRTUAL_PATCHES = compile_dynamic_rules([rule for rule in raw_rules if rule.get("enabled")])
            _local_rules_ver = rules_ver


async def verify_internal_secret(x_waf_secret: str = Header(default="")):
    if not INTERNAL_SECRET or not hmac.compare_digest(x_waf_secret, INTERNAL_SECRET):
        raise HTTPException(status_code=401, detail="Unauthorized internal caller")


async def unban_scheduler():
    """Remove automaticamente IPs cujo BAN_TTL_SECONDS já expirou no pfSense."""
    while True:
        try:
            if await acquire_leader_lease("unban_scheduler", 45):
                now = time.time()
                expired = await r_client.zrangebyscore("pfsense:ban_expiries", 0, now)
                if expired:
                    removed = await sync_pfsense_alias_remove(expired)
                    if removed:
                        pipe = r_client.pipeline()
                        pipe.zrem("pfsense:ban_expiries", *expired)
                        pipe.hdel("waf:ban_meta", *expired)
                        for ip in expired:
                            pipe.delete(f"banned:{ip}")
                        await pipe.execute()
        except Exception as exc:
            logger.error("Erro no scheduler de desbloqueio: %s", exc)
        await asyncio.sleep(30)


def parse_crowdsec_duration(raw: str | None) -> int:
    if not raw or not isinstance(raw, str):
        return BAN_TTL_SECONDS
    if raw.startswith("-"):
        return 0
    total = 0.0
    for amount, unit in re.findall(r"(\\d+(?:\\.\\d+)?)(h|m|s)", raw):
        val = float(amount)
        if unit == "h":
            total += val * 3600
        elif unit == "m":
            total += val * 60
        else:
            total += val
    return max(1, int(total)) if total > 0 else BAN_TTL_SECONDS


def normalize_crowdsec_target(scope: str, value: str) -> tuple[str | None, str | None]:
    cleaned = (value or "").strip()
    if not cleaned:
        return None, None
    try:
        if scope.lower() == "range" or "/" in cleaned:
            net = ipaddress.ip_network(cleaned, strict=False)
            if net.prefixlen == net.max_prefixlen:
                return str(net.network_address), None
            return None, str(net)
        return str(ipaddress.ip_address(cleaned)), None
    except ValueError:
        return None, None


async def crowdsec_lookup_decision(raw_ip: str) -> dict | None:
    if not CROWDSEC_ENABLED:
        return None
    if await r_client.get(f"crowdsec:suppressed:{raw_ip}"):
        return None
    now = time.time()
    entry_raw = await r_client.hget("crowdsec:bans", raw_ip)
    if entry_raw:
        try:
            entry = json.loads(entry_raw)
            if float(entry.get("expires_at", 0)) > now:
                origin = str(entry.get("origin", "crowdsec"))
                if origin.upper() in {"CAPI", "LISTS"} and not CROWDSEC_BLOCK_ON_CAPI:
                    return None
                return entry
            await r_client.hdel("crowdsec:bans", raw_ip)
        except (TypeError, ValueError, json.JSONDecodeError):
            await r_client.hdel("crowdsec:bans", raw_ip)

    if await r_client.hlen("crowdsec:ranges") > 0:
        try:
            addr = ipaddress.ip_address(raw_ip.strip())
        except ValueError:
            return None
        ranges = await r_client.hgetall("crowdsec:ranges")
        expired_cidrs = []
        matched_entry = None
        for cidr, raw in ranges.items():
            try:
                entry = json.loads(raw)
                if float(entry.get("expires_at", 0)) <= now:
                    expired_cidrs.append(cidr)
                    continue
                origin = str(entry.get("origin", "crowdsec"))
                if origin.upper() in {"CAPI", "LISTS"} and not CROWDSEC_BLOCK_ON_CAPI:
                    continue
                if addr in ipaddress.ip_network(cidr, strict=False):
                    matched_entry = entry
                    break
            except (TypeError, ValueError, json.JSONDecodeError):
                expired_cidrs.append(cidr)
        if expired_cidrs:
            await r_client.hdel("crowdsec:ranges", *expired_cidrs)
        return matched_entry
    return None


async def crowdsec_delete_decision(raw_ip: str) -> bool:
    if not CROWDSEC_ENABLED or not CROWDSEC_LAPI_USER or not CROWDSEC_LAPI_PASSWORD:
        return False
    try:
        async with safe_http_client(timeout=5.0) as client:
            login = await client.post(
                f"{CROWDSEC_LAPI_URL}/v1/watchers/login",
                json={"machine_id": CROWDSEC_LAPI_USER, "password": CROWDSEC_LAPI_PASSWORD},
            )
            if login.status_code != 200:
                logger.warning("[CrowdSec Unban] Falha no login LAPI: HTTP %s", login.status_code)
                return False
            token = login.json().get("token")
            if not token:
                return False
            res = await client.delete(
                f"{CROWDSEC_LAPI_URL}/v1/decisions",
                params={"ip": raw_ip},
                headers={"Authorization": f"Bearer {token}"},
            )
            return res.status_code in (200, 204)
    except Exception as exc:
        logger.warning("[CrowdSec Unban] Falha ao remover decisão da LAPI: %s", exc)
        return False


async def crowdsec_lapi_sync_loop():
    global crowdsec_last_sync, crowdsec_sync_error, crowdsec_decisions_cache
    startup = True
    while True:
        if not CROWDSEC_ENABLED or not CROWDSEC_BOUNCER_KEY:
            startup = True
            crowdsec_sync_error = None if not CROWDSEC_ENABLED else "missing_credentials"
            crowdsec_decisions_cache = {"total": 0, "local": 0, "capi": 0}
            await asyncio.sleep(10)
            continue

        try:
            if not await acquire_leader_lease("crowdsec_sync", max(20, CROWDSEC_SYNC_SECONDS + 15)):
                raw_cs_stats = await r_client.get("waf:crowdsec:stats")
                if raw_cs_stats:
                    try:
                        parsed_cs = json.loads(raw_cs_stats)
                        crowdsec_decisions_cache = parsed_cs.get("counts", crowdsec_decisions_cache)
                        crowdsec_last_sync = parsed_cs.get("lastSyncAt", crowdsec_last_sync)
                        crowdsec_sync_error = parsed_cs.get("error")
                    except (TypeError, ValueError, json.JSONDecodeError):
                        pass
                await asyncio.sleep(CROWDSEC_SYNC_SECONDS)
                continue

            async with safe_http_client(timeout=8.0) as client:
                res = await client.get(
                    f"{CROWDSEC_LAPI_URL}/v1/decisions/stream",
                    params={"startup": "true" if startup else "false"},
                    headers={"X-Api-Key": CROWDSEC_BOUNCER_KEY},
                )
            if res.status_code != 200:
                crowdsec_sync_error = f"http_{res.status_code}"
                await r_client.set("waf:crowdsec:stats", json.dumps({
                    "counts": crowdsec_decisions_cache,
                    "lastSyncAt": crowdsec_last_sync,
                    "error": crowdsec_sync_error,
                }), ex=300)
                await asyncio.sleep(CROWDSEC_SYNC_SECONDS)
                continue

            payload = res.json() or {}
            deleted = payload.get("deleted") or []
            added = payload.get("new") or []
            now = time.time()

            pipe = r_client.pipeline()
            if startup:
                pipe.delete("crowdsec:bans", "crowdsec:ranges")

            for item in deleted:
                ip_key, cidr_key = normalize_crowdsec_target(str(item.get("scope", "Ip")), str(item.get("value", "")))
                if ip_key:
                    pipe.hdel("crowdsec:bans", ip_key)
                elif cidr_key:
                    pipe.hdel("crowdsec:ranges", cidr_key)

            local_bans_to_push = []
            for item in added:
                if str(item.get("type", "ban")).lower() != "ban":
                    continue
                ttl = parse_crowdsec_duration(item.get("duration"))
                if ttl <= 0:
                    continue
                ip_key, cidr_key = normalize_crowdsec_target(str(item.get("scope", "Ip")), str(item.get("value", "")))
                origin = str(item.get("origin") or "crowdsec")[:32]
                scenario = str(item.get("scenario") or "crowdsec-decision")[:128]
                record = json.dumps({
                    "origin": origin,
                    "scenario": scenario,
                    "expires_at": now + ttl,
                    "added_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                }, separators=(",", ":"))
                if ip_key:
                    if is_protected_ip(ip_key):
                        continue
                    pipe.hset("crowdsec:bans", ip_key, record)
                    if origin.upper() not in {"CAPI", "LISTS"}:
                        local_bans_to_push.append((ip_key, f"CrowdSec:{origin}:{scenario}"))
                elif cidr_key:
                    pipe.hset("crowdsec:ranges", cidr_key, record)

            await pipe.execute()

            all_bans = await r_client.hgetall("crowdsec:bans")
            all_ranges = await r_client.hgetall("crowdsec:ranges")
            local_count = 0
            capi_count = 0
            expired_ips = []
            for key, raw in all_bans.items():
                try:
                    entry = json.loads(raw)
                    if float(entry.get("expires_at", 0)) <= now:
                        expired_ips.append(key)
                        continue
                    if str(entry.get("origin", "")).upper() in {"CAPI", "LISTS"}:
                        capi_count += 1
                    else:
                        local_count += 1
                except (TypeError, ValueError, json.JSONDecodeError):
                    expired_ips.append(key)
            if expired_ips:
                await r_client.hdel("crowdsec:bans", *expired_ips)

            for key, raw in all_ranges.items():
                try:
                    entry = json.loads(raw)
                    if float(entry.get("expires_at", 0)) > now:
                        if str(entry.get("origin", "")).upper() in {"CAPI", "LISTS"}:
                            capi_count += 1
                        else:
                            local_count += 1
                except (TypeError, ValueError, json.JSONDecodeError):
                    continue

            if not SHADOW_MODE and local_bans_to_push:
                for ip_key, cs_reason in local_bans_to_push[:20]:
                    if not await r_client.get(f"crowdsec:suppressed:{ip_key}"):
                        asyncio.create_task(ban_ip_pfsense(ip_key, cs_reason, "crowdsec", 1.0))

            crowdsec_decisions_cache = {
                "total": local_count + capi_count,
                "local": local_count,
                "capi": capi_count,
            }
            crowdsec_last_sync = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            crowdsec_sync_error = None
            await r_client.set("waf:crowdsec:stats", json.dumps({
                "counts": crowdsec_decisions_cache,
                "lastSyncAt": crowdsec_last_sync,
                "error": None,
            }), ex=300)
            startup = False
        except Exception as exc:
            crowdsec_sync_error = type(exc).__name__
            logger.warning("[CrowdSec LAPI] Erro na sincronização: %s", exc)
            startup = True

        await asyncio.sleep(CROWDSEC_SYNC_SECONDS)


DYNAMIC_VIRTUAL_PATCHES = []


def compile_dynamic_rules(raw_rules: list[dict]):
    compiled = []
    for item in raw_rules:
        try:
            pattern = item["pattern"]
            if not isinstance(pattern, str) or not 4 <= len(pattern) <= 512:
                raise ValueError("comprimento inválido")
            rx = safe_re.compile(pattern, safe_re.I)
            if rx.search("", timeout=0.025):
                raise ValueError("corresponde a string vazia")
            target = item.get("targetField", "all")
            if target not in {"url", "body", "headers", "all"}:
                raise ValueError("campo-alvo inválido")
            weight = float(item.get("weight", 0.55))
            if not 0.0 <= weight <= 0.85:
                raise ValueError("peso fora de limites")
            compiled.append((
                rx,
                weight,
                str(item.get("ruleId", "VP-DYNAMIC"))[:100],
                target,
            ))
        except Exception as exc:
            logger.warning("Regra dinâmica ignorada (%s): %s", item.get("ruleId"), type(exc).__name__)
    return compiled


DYNAMIC_VIRTUAL_PATCHES = compile_dynamic_rules(${dynamicRulesPyLiteral})


async def dynamic_rules_sync_loop():
    global DYNAMIC_VIRTUAL_PATCHES, last_dynamic_rules_sync, dynamic_rules_sync_error
    while True:
        await ensure_worker_synced(force=False)
        if DYNAMIC_RULES_URL and await acquire_leader_lease("dynamic_rules_sync", 140):
            try:
                async with safe_http_client(timeout=5.0) as client:
                    res = await client.get(DYNAMIC_RULES_URL, headers={"X-WAF-Secret": INTERNAL_SECRET})
                    if res.status_code == 200:
                        rules = res.json().get("rules", [])
                        if not isinstance(rules, list):
                            raise ValueError("formato de regras inválido")
                        compiled_rules = compile_dynamic_rules(rules)
                        DYNAMIC_VIRTUAL_PATCHES = compiled_rules
                        await r_client.set("waf:dynamic_rules", json.dumps(rules))
                        await r_client.incr("waf:rules_version")
                        last_dynamic_rules_sync = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
                        dynamic_rules_sync_error = None
                    else:
                        dynamic_rules_sync_error = f"HTTP {res.status_code}"
            except Exception as exc:
                dynamic_rules_sync_error = type(exc).__name__
                logger.warning("Falha ao sincronizar virtual patches dinâmicos: %s", exc)
        await asyncio.sleep(120)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    await r_client.ping()
    await r_client.set("waf:stats:samples_seen", samples_seen, nx=True)
    await ensure_worker_synced(force=True)
    await sync_redis_lua_flags()
    unban_task = asyncio.create_task(unban_scheduler())
    batch_task = asyncio.create_task(pfsense_batch_flusher())
    sync_task = asyncio.create_task(dynamic_rules_sync_loop())
    crowdsec_task = asyncio.create_task(crowdsec_lapi_sync_loop())
    yield
    unban_task.cancel()
    batch_task.cancel()
    sync_task.cancel()
    crowdsec_task.cancel()
    current_total_samples = int(await r_client.get("waf:stats:samples_seen") or samples_seen)
    save_model(model, current_total_samples)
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
    host: str = ""
    backend: str = "unknown"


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


def normalize_for_inspection(value: str, rounds: int = 3) -> str:
    if not value:
        return ""
    current = value[:70000]
    for _ in range(rounds):
        nxt = unquote(current)
        if nxt == current:
            break
        current = nxt
    current = html.unescape(current)
    current = re.sub(
        r"\\\\u00([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)),
        current,
    )
    current = re.sub(
        r"\\\\x([0-9a-fA-F]{2})",
        lambda m: chr(int(m.group(1), 16)),
        current,
    )
    current = re.sub(r"/\\*!(?:\\d+)?(.*?)\\*/", r" \\1 ", current, flags=re.S)
    current = re.sub(r"/\\*.*?\\*/", " ", current, flags=re.S)
    return current


AUTH_PATH_RE = re.compile(
    r"/(?:login|signin|sign-in|logon|auth|account/login|token|oauth|admin)(?:\\.[a-z0-9]+)?(?:$|[/?])",
    re.I,
)

URL_EVASION_PATTERNS = [
    (re.compile(r"%u00[0-9a-f]{2}", re.I), 0.45, "IIS_UNICODE_U00"),
    (re.compile(r"%25(?:2e|2f|5c|00|3b)", re.I), 0.42, "IIS_DOUBLE_ENCODE"),
    (re.compile(r";\\.(?:js|css|png|jpg|gif|ico|svg)/", re.I), 0.45, "IIS_SEMICOLON_BYPASS"),
    (re.compile(r"(?:%5c|\\\\|/\\.\\.?/|/[^/]+\\.\\s*/|;/)", re.I), 0.52, "IIS_PATH_EQUIV_BYPASS"),
    (re.compile(r"::\\$data", re.I), 0.55, "IIS_NTFS_ADS"),
    (re.compile(r"~[1-4](?:\\*|\\.|/|$)", re.I), 0.35, "IIS_SHORTNAME_TILDE"),
]

PAYLOAD_INJECTION_PATTERNS = [
    (re.compile(r"(?:x-original-url|x-rewrite-url)\\s*:\\s*\\S+", re.I), 0.52, "IIS_HEADER_OVERRIDE"),
    (re.compile(r"(?:<%@?\\s*(?:page|assembly|import)|runat\\s*=\\s*[\\x22']?server|compileroptions\\s*=|system\\.diagnostics\\.process|assembly\\.load|objectdataprovider|typeconfusedelegate|binaryformatter|cmd\\.exe\\s*/c)", re.I), 0.65, "ASPNET_NEMESIIS_RCE"),
    (re.compile(r"(?:\\.\\.[/\\\\]|%2e%2e[%2f%5c])", re.I), 0.42, "PATH_TRAVERSAL"),
    (re.compile(r"(?:web\\.config|machine\\.config|global\\.asax|trace\\.axd|elmah\\.axd|aspnet_client/system_web)", re.I), 0.52, "IIS_SENSITIVE_FILE"),
    (re.compile(r"(?:union\\s+(?:all\\s+)?select|waitfor\\s+delay|pg_sleep\\s*\\(|sleep\\s*\\(\\s*\\d+|benchmark\\s*\\(|xp_cmdshell|sp_executesql|;\\s*(?:exec|execute|drop\\s+table|alter\\s+table|shutdown)\\b|information_schema\\.(?:tables|columns)|convert\\s*\\(\\s*int\\s*,|(?:\\x27|\\b)or\\s+[\\x22']?\\d+[\\x22']?\\s*=\\s*[\\x22']?\\d+|\\bor\\s+1\\s*=\\s*1\\b)", re.I), 0.48, "SQL_INJECTION"),
    (re.compile(r"(?:<(?:script|svg|iframe|object|embed)[\\s>/]|\\bon(?:error|load|mouseover|focus|click|pointerenter)\\s*=|(?:javascript|vbscript):|data:text/html)", re.I), 0.48, "XSS_INJECTION"),
    (re.compile(r"(?:<!(?:doctype|entity)[^>]*(?:system|public)\\b|(?:file|php|gopher|dict)://|169\\.254\\.169\\.254|\\{\\{[^}]{1,120}(?:__class__|__mro__|cycler|joiner|lipsum|config\\.items)[^}]{0,120}\\}\\}|\\$\\{jndi:|powershell\\s+-e)", re.I), 0.55, "XXE_SSRF_SSTI_RCE"),
]


def iis_evasion_boost(url: str, body_sample: str = "", headers_sample: str = "") -> tuple[float, list[str]]:
    decoded_url = recursive_unquote(url, rounds=3)
    norm_url = normalize_for_inspection(url, rounds=3)
    norm_body = normalize_for_inspection(body_sample, rounds=2)
    norm_headers = normalize_for_inspection(headers_sample, rounds=2)
    override_lines = "\\n".join(
        line for line in headers_sample.splitlines()
        if line.lower().startswith(("x-original-url:", "x-rewrite-url:", "x-forwarded-host:"))
    )
    url_target = f"{url.split('?', 1)[0]} {decoded_url.split('?', 1)[0]} {norm_url.split('?', 1)[0]} {override_lines}"
    target = f"{url} {decoded_url} {norm_url} {body_sample} {norm_body} {headers_sample} {norm_headers}"
    reasons = []
    score = 0.0
    for pattern, weight, tag in URL_EVASION_PATTERNS:
        if pattern.search(url_target):
            score += weight
            reasons.append(tag)
    for pattern, weight, tag in PAYLOAD_INJECTION_PATTERNS:
        if pattern.search(target):
            score += weight
            reasons.append(tag)
    for rx, weight, tag, field in DYNAMIC_VIRTUAL_PATCHES:
        field_target = (
            f"{url} {decoded_url} {norm_url}" if field == "url"
            else f"{body_sample} {norm_body}" if field == "body"
            else f"{headers_sample} {norm_headers}" if field == "headers"
            else target
        )
        try:
            matched = rx.search(field_target, timeout=0.002)
        except TimeoutError:
            score = 1.0
            reasons.append("VP_REGEX_TIMEOUT")
            continue
        if matched:
            score += weight
            reasons.append(tag)
    if re.search(r"range\\s*:\\s*bytes=[^\\n]*(?:,[^\\n]*){4,}", headers_sample, re.I):
        score += 0.55
        reasons.append("HTTP_RANGE_ABUSE")
    return min(score, 1.0), reasons


def calc_entropy(text: str) -> float:
    if not text:
        return 0.0
    l = len(text)
    return -sum((text.count(c) / l) * math.log2(text.count(c) / l) for c in set(text))


async def extract_features(req: RequestData) -> dict:
    is_auth_post = req.method.upper() == "POST" and bool(AUTH_PATH_RE.search(req.url))
    pipe = r_client.pipeline()
    pipe.get(f"err:{req.ip}")
    pipe.incr(f"rate:{req.ip}")
    pipe.expire(f"rate:{req.ip}", 10, nx=True)
    if is_auth_post:
        pipe.incr(f"auth_rate:{req.ip}")
        pipe.expire(f"auth_rate:{req.ip}", 60, nx=True)
        err_raw, rate_10s, _, auth_rate_60s, _ = await pipe.execute()
    else:
        err_raw, rate_10s, _ = await pipe.execute()
        auth_rate_60s = 0
    return {
        "url_len": len(req.url),
        "params": req.url.count("&") + (1 if "?" in req.url else 0),
        "entropy": calc_entropy(req.url),
        "body_len": req.content_length,
        "err_5m": int(err_raw or 0),
        "rate_10s": int(rate_10s),
        "auth_rate_60s": int(auth_rate_60s or 0),
    }


async def trigger_snmp(attacker_ip: str, score: float, reason: str, url: str):
    if not SNMP_ENABLED:
        return
    try:
        should_send = await r_client.set(f"waf:snmp:dedupe:{attacker_ip}", "1", ex=60, nx=True)
        if not should_send:
            return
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
        await r_client.incr("waf:stats:traps")
    except Exception as exc:
        logger.error("[SNMP Erro] %s", exc)


def pfsense_headers() -> dict:
    if PFSENSE_API_VERSION == "v2":
        return {"X-API-Key": PFSENSE_TOKEN, "Content-Type": "application/json"}
    return {"Authorization": f"{PFSENSE_CLIENT_ID} {PFSENSE_TOKEN}", "Content-Type": "application/json"}


async def ban_ip_pfsense(attacker_ip: str, reason: str = "Bloqueio confirmado no motor Python/Redis", source: str = "wafbot", score: float = 0.0):
    if is_protected_ip(attacker_ip):
        return False
    if await r_client.get(f"banned:{attacker_ip}"):
        return True

    pipe = r_client.pipeline()
    pipe.setex(f"banned:{attacker_ip}", BAN_TTL_SECONDS, "1")
    pipe.zadd("pfsense:ban_expiries", {attacker_ip: time.time() + BAN_TTL_SECONDS})
    pipe.hset("waf:ban_meta", attacker_ip, json.dumps({
        "reason": reason[:160],
        "source": source,
        "score": round(float(score), 4),
        "bannedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }, separators=(",", ":")))
    if PFSENSE_ENABLED and PFSENSE_TOKEN:
        pipe.sadd("pfsense:ban_pending", attacker_ip)
    await pipe.execute()
    logger.info("[Ban L7/pfSense] IP %s marcado (%s) por %ss.", attacker_ip, source, BAN_TTL_SECONDS)
    return True


async def pfsense_batch_flusher():
    """Agrupa múltiplos IPs bloqueados num único GET -> PATCH -> APPLY na API da pfSense com limite LRU."""
    while True:
        try:
            if PFSENSE_ENABLED and PFSENSE_TOKEN and await acquire_leader_lease("pfsense_batch_flusher", 20):
                pending = list(await r_client.smembers("pfsense:ban_pending"))[:50]
                if pending:
                    async with r_client.lock("lock:pfsense_alias", timeout=15):
                        async with safe_http_client(verify=PFSENSE_VERIFY_TLS, timeout=8.0) as client:
                            endpoint = (
                                f"{PFSENSE_URL}/api/v2/firewall/aliases"
                                if PFSENSE_API_VERSION == "v2"
                                else f"{PFSENSE_URL}/api/v1/firewall/alias?name={PFSENSE_ALIAS}"
                            )
                            res = await client.get(endpoint, headers=pfsense_headers())
                            if res.status_code == 200:
                                payload = res.json().get("data", {})
                                target = (
                                    next((a for a in payload if a.get("name") == PFSENSE_ALIAS), None)
                                    if isinstance(payload, list)
                                    else payload
                                )
                                if target:
                                    raw_addr = target.get("address", [])
                                    addresses = raw_addr.split() if isinstance(raw_addr, str) else list(raw_addr)
                                    changed = False
                                    for ip in pending:
                                        if ip not in addresses:
                                            addresses.append(ip)
                                            changed = True
                                    if len(addresses) > MAX_PFSENSE_ALIAS_IPS:
                                        top_active = await r_client.zrevrange("pfsense:ban_expiries", 0, MAX_PFSENSE_ALIAS_IPS - 1)
                                        top_set = set(top_active)
                                        retained = [ip for ip in addresses if ip in top_set]
                                        if len(retained) > MAX_PFSENSE_ALIAS_IPS:
                                            retained = retained[-MAX_PFSENSE_ALIAS_IPS:]
                                        elif not retained:
                                            retained = addresses[-MAX_PFSENSE_ALIAS_IPS:]
                                        if len(retained) != len(addresses):
                                            logger.info(
                                                "[pfSense Alias Cap] Alias limitado a %s IPs (%s antigos removidos; bloqueio L7 mantido em Redis).",
                                                MAX_PFSENSE_ALIAS_IPS,
                                                len(addresses) - len(retained),
                                            )
                                            addresses = retained
                                            changed = True
                                    if changed:
                                        update_url = (
                                            f"{PFSENSE_URL}/api/v2/firewall/alias"
                                            if PFSENSE_API_VERSION == "v2"
                                            else f"{PFSENSE_URL}/api/v1/firewall/alias"
                                        )
                                        method = client.patch if PFSENSE_API_VERSION == "v2" else client.put
                                        update = await method(
                                            update_url,
                                            headers=pfsense_headers(),
                                            json={"id": target.get("id"), "name": PFSENSE_ALIAS, "type": "host", "address": addresses},
                                        )
                                        update.raise_for_status()
                                        apply_url = (
                                            f"{PFSENSE_URL}/api/v2/firewall/apply"
                                            if PFSENSE_API_VERSION == "v2"
                                            else f"{PFSENSE_URL}/api/v1/firewall/apply"
                                        )
                                        applied = await client.post(apply_url, headers=pfsense_headers())
                                        applied.raise_for_status()
                                    await r_client.srem("pfsense:ban_pending", *pending)
                                    logger.info("[pfSense Batch %s] %s IP(s) sincronizado(s) com sucesso.", PFSENSE_API_VERSION, len(pending))
        except Exception as exc:
            logger.error("[pfSense Batch Erro] %s", exc)
        await asyncio.sleep(3)


async def sync_pfsense_alias_remove(ips_to_remove: list[str]):
    if not PFSENSE_ENABLED:
        return True
    if not PFSENSE_TOKEN:
        return False
    async with r_client.lock("lock:pfsense_alias", timeout=10):
        try:
            async with safe_http_client(verify=PFSENSE_VERIFY_TLS, timeout=5.0) as client:
                endpoint = (
                    f"{PFSENSE_URL}/api/v2/firewall/aliases"
                    if PFSENSE_API_VERSION == "v2"
                    else f"{PFSENSE_URL}/api/v1/firewall/alias?name={PFSENSE_ALIAS}"
                )
                res = await client.get(endpoint, headers=pfsense_headers())
                res.raise_for_status()
                payload = res.json().get("data", {})
                target = (
                    next((a for a in payload if a.get("name") == PFSENSE_ALIAS), None)
                    if isinstance(payload, list)
                    else payload
                )
                if not target:
                    return False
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
                    update = await method(
                        update_url,
                        headers=pfsense_headers(),
                        json={"id": target.get("id"), "name": PFSENSE_ALIAS, "type": "host", "address": filtered},
                    )
                    update.raise_for_status()
                    apply_url = (
                        f"{PFSENSE_URL}/api/v2/firewall/apply"
                        if PFSENSE_API_VERSION == "v2"
                        else f"{PFSENSE_URL}/api/v1/firewall/apply"
                    )
                    applied = await client.post(apply_url, headers=pfsense_headers())
                    applied.raise_for_status()
                return True
        except Exception as exc:
            logger.error("[pfSense Unban Erro] %s", exc)
            return False


class RuntimeConfig(BaseModel):
    shadowMode: bool | None = None
    blockThreshold: float | None = None
    minWarmupSamples: int | None = None
    banTtlSeconds: int | None = None
    protectPrivateIps: bool | None = None
    allowlistCidrs: list[str] | None = None
    snmpEnabled: bool | None = None
    snmpHost: str | None = None
    snmpPort: int | None = None
    crowdsecEnabled: bool | None = None
    crowdsecSyncSeconds: int | None = None
    crowdsecBlockOnCapi: bool | None = None
    maxPfsenseAliasIps: int | None = None
    failOpenOnTimeout: bool | None = None
    domainPolicies: list[dict] | None = None


class DynamicRulesRequest(BaseModel):
    rules: list[dict]


def normalize_domain_policy_path(value: str) -> str | None:
    raw_path = (str(value or "/").split("?", 1)[0] or "/")
    if not raw_path.startswith("/") or len(raw_path) > 4096:
        return None
    if re.search(r"%(?:2f|5c)", raw_path, re.IGNORECASE) or re.search(r"%(?![0-9a-f]{2})", raw_path, re.IGNORECASE):
        return None
    try:
        decoded = unquote(raw_path, errors="strict")
    except (UnicodeDecodeError, ValueError):
        return None
    if "%" in decoded or "\\\\" in decoded or any(ord(char) < 32 or ord(char) == 127 for char in decoded):
        return None
    if "//" in decoded or any(part in {".", ".."} for part in decoded.split("/")):
        return None
    return decoded.lower()


def match_domain_policy(host: str, url: str) -> dict | None:
    hostname = (host or "").strip().lower().split(":", 1)[0]
    req_path = normalize_domain_policy_path(url)
    if req_path is None:
        return None
    best_policy = None
    best_domain_score = -1
    best_prefix_len = -1

    for policy in DOMAIN_POLICIES:
        if not policy.get("enabled", True):
            continue
        pattern = str(policy.get("domainPattern") or "").strip().lower()
        if not pattern:
            continue

        domain_score = -1
        if pattern == "*":
            domain_score = 1
        elif pattern.startswith("*."):
            suffix = pattern[2:]
            if suffix and (hostname == suffix or hostname.endswith(f".{suffix}")):
                domain_score = 2 + len(suffix)
        elif hostname == pattern:
            domain_score = 1000 + len(pattern)

        if domain_score < 0:
            continue

        prefix = normalize_domain_policy_path(str(policy.get("pathPrefix") or "/"))
        if prefix is None:
            continue
        path_matches = (
            prefix == "/"
            or req_path == prefix
            or req_path.startswith(prefix if prefix.endswith("/") else f"{prefix}/")
        )
        if not path_matches:
            continue

        if (
            domain_score > best_domain_score
            or (domain_score == best_domain_score and len(prefix) > best_prefix_len)
        ):
            best_policy = policy
            best_domain_score = domain_score
            best_prefix_len = len(prefix)

    return best_policy


def apply_runtime_config(values: dict) -> dict:
    global SHADOW_MODE, BLOCK_THRESHOLD, MIN_WARMUP_SAMPLES, BAN_TTL_SECONDS
    global PROTECT_PRIVATE_IPS, ALLOWLIST_CIDRS, SNMP_ENABLED, SNMP_HOST, SNMP_PORT
    global CROWDSEC_ENABLED, CROWDSEC_SYNC_SECONDS, CROWDSEC_BLOCK_ON_CAPI
    global MAX_PFSENSE_ALIAS_IPS, FAIL_OPEN_ON_TIMEOUT, DOMAIN_POLICIES
    if "shadowMode" in values:
        SHADOW_MODE = bool(values["shadowMode"])
    if "blockThreshold" in values:
        BLOCK_THRESHOLD = float(values["blockThreshold"])
    if "minWarmupSamples" in values:
        MIN_WARMUP_SAMPLES = int(values["minWarmupSamples"])
    if "banTtlSeconds" in values:
        BAN_TTL_SECONDS = int(values["banTtlSeconds"])
    if "protectPrivateIps" in values:
        PROTECT_PRIVATE_IPS = bool(values["protectPrivateIps"])
    if "allowlistCidrs" in values:
        ALLOWLIST_CIDRS = [ipaddress.ip_network(value, strict=False) for value in values["allowlistCidrs"]]
    if "snmpEnabled" in values:
        SNMP_ENABLED = bool(values["snmpEnabled"])
    if "snmpHost" in values:
        SNMP_HOST = str(values["snmpHost"])
    if "snmpPort" in values:
        SNMP_PORT = int(values["snmpPort"])
    if "crowdsecEnabled" in values:
        CROWDSEC_ENABLED = bool(values["crowdsecEnabled"])
    if "crowdsecSyncSeconds" in values:
        CROWDSEC_SYNC_SECONDS = max(5, min(300, int(values["crowdsecSyncSeconds"])))
    if "crowdsecBlockOnCapi" in values:
        CROWDSEC_BLOCK_ON_CAPI = bool(values["crowdsecBlockOnCapi"])
    if "maxPfsenseAliasIps" in values:
        MAX_PFSENSE_ALIAS_IPS = max(100, min(20000, int(values["maxPfsenseAliasIps"])))
    if "failOpenOnTimeout" in values:
        FAIL_OPEN_ON_TIMEOUT = bool(values["failOpenOnTimeout"])
    if "domainPolicies" in values and isinstance(values["domainPolicies"], list):
        DOMAIN_POLICIES = [dict(item) for item in values["domainPolicies"][:64] if isinstance(item, dict)]
    return {
        "shadowMode": SHADOW_MODE,
        "blockThreshold": BLOCK_THRESHOLD,
        "minWarmupSamples": MIN_WARMUP_SAMPLES,
        "banTtlSeconds": BAN_TTL_SECONDS,
        "protectPrivateIps": PROTECT_PRIVATE_IPS,
        "allowlistCidrs": [str(value) for value in ALLOWLIST_CIDRS],
        "snmpEnabled": SNMP_ENABLED,
        "snmpHost": SNMP_HOST,
        "snmpPort": SNMP_PORT,
        "crowdsecEnabled": CROWDSEC_ENABLED,
        "crowdsecLapiUrl": CROWDSEC_LAPI_URL,
        "crowdsecSyncSeconds": CROWDSEC_SYNC_SECONDS,
        "crowdsecBlockOnCapi": CROWDSEC_BLOCK_ON_CAPI,
        "maxPfsenseAliasIps": MAX_PFSENSE_ALIAS_IPS,
        "failOpenOnTimeout": FAIL_OPEN_ON_TIMEOUT,
        "domainPolicies": DOMAIN_POLICIES,
    }


def system_resource_metrics():
    memory_total = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES")
    memory_available = os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_AVPHYS_PAGES")
    try:
        memory_limit = Path("/sys/fs/cgroup/memory.max").read_text().strip()
        memory_current = int(Path("/sys/fs/cgroup/memory.current").read_text().strip())
        if memory_limit != "max" and int(memory_limit) > 0:
            memory_total = int(memory_limit)
            memory_available = max(0, memory_total - memory_current)
    except (OSError, ValueError):
        pass
    cpu_cores = float(os.cpu_count() or 1)
    try:
        quota, period = Path("/sys/fs/cgroup/cpu.max").read_text().split()
        if quota != "max" and int(period) > 0:
            cpu_cores = max(0.1, int(quota) / int(period))
    except (OSError, ValueError):
        pass
    disk = shutil.disk_usage("/")
    try:
        cpu_load_1m = round(os.getloadavg()[0], 2)
    except (AttributeError, OSError):
        cpu_load_1m = None
    return {
        "cpuLoad1m": cpu_load_1m,
        "cpuCores": round(cpu_cores, 2),
        "memoryUsedPercent": round((memory_total - memory_available) / max(memory_total, 1) * 100, 1),
        "diskUsedPercent": round(disk.used / max(disk.total, 1) * 100, 1),
        "observedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


@app.get("/health")
async def health():
    try:
        await r_client.ping()
        redis_ok = True
        total_samples = int(await r_client.get("waf:stats:samples_seen") or samples_seen)
    except Exception:
        redis_ok = False
        total_samples = samples_seen
    return {
        "status": "ok" if redis_ok else "degraded",
        "redis": redis_ok,
        "shadow_mode": SHADOW_MODE,
        "samples_seen": total_samples,
        "model_ready": total_samples >= MIN_WARMUP_SAMPLES,
    }


@app.get("/admin/state", dependencies=[Depends(verify_internal_secret)])
async def admin_state():
    await r_client.ping()
    await ensure_worker_synced(force=True)
    counters = await r_client.mget(
        "waf:stats:total", "waf:stats:allowed", "waf:stats:shadow", "waf:stats:blocked",
        "waf:stats:traps", "waf:stats:latency_sum", "waf:stats:samples_seen", "waf:crowdsec:stats"
    )
    total_samples = int(counters[6] or samples_seen)
    cs_counts = crowdsec_decisions_cache
    if counters[7]:
        try:
            cs_counts = json.loads(counters[7]).get("counts", crowdsec_decisions_cache)
        except (TypeError, ValueError, json.JSONDecodeError):
            pass
    bans = await r_client.zrange("pfsense:ban_expiries", 0, -1, withscores=True)
    ban_meta_map = await r_client.hgetall("waf:ban_meta") if bans else {}
    config_raw = await r_client.get("waf:runtime_config")
    rules_raw = await r_client.get("waf:dynamic_rules")
    event_rows = await r_client.lrange("waf:events", 0, 99)
    events = []
    for row in event_rows:
        try:
            events.append(json.loads(row))
        except (TypeError, json.JSONDecodeError):
            continue
    rules = json.loads(rules_raw) if rules_raw else []
    now = time.time()
    enriched_bans = []
    for ip, expiry in bans:
        meta = {}
        raw_meta = ban_meta_map.get(ip)
        if raw_meta:
            try:
                meta = json.loads(raw_meta)
            except (TypeError, json.JSONDecodeError):
                meta = {}
        enriched_bans.append({
            "ip": ip,
            "remaining_seconds": max(0, int(expiry - now)),
            "reason": meta.get("reason", "Bloqueio confirmado no motor Python/Redis"),
            "source": meta.get("source", "wafbot"),
            "score": meta.get("score", 0),
        })
    return {
        "status": "ok",
        "observed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "shadow_mode": SHADOW_MODE,
        "samples_seen": total_samples,
        "model_ready": total_samples >= MIN_WARMUP_SAMPLES,
        "config": apply_runtime_config(json.loads(config_raw)) if config_raw else apply_runtime_config({}),
        "stats": {
            "totalRequests": int(counters[0] or 0),
            "allowedRequests": int(counters[1] or 0),
            "shadowAlerts": int(counters[2] or 0),
            "blockedRequests": int(counters[3] or 0),
            "samplesLearned": total_samples,
            "activeBans": len(enriched_bans),
            "snmpTrapsSent": int(counters[4] or 0),
            "avgLatencyMs": round(float(counters[5] or 0) / max(int(counters[0] or 0), 1), 2),
            "modelReady": total_samples >= MIN_WARMUP_SAMPLES,
            "activeDynamicRules": sum(1 for rule in rules if rule.get("enabled")),
            "crowdsecDecisions": cs_counts.get("total", 0) if CROWDSEC_ENABLED else 0,
        },
        "bans": enriched_bans,
        "events": events,
        "system": system_resource_metrics(),
        "dynamic_rules": rules,
    }


@app.get("/admin/integrations", dependencies=[Depends(verify_internal_secret)])
async def admin_integrations():
    try:
        await r_client.ping()
        redis_status = "ok"
    except Exception:
        redis_status = "error"

    if not PFSENSE_ENABLED:
        pfsense_status = "disabled"
    elif not PFSENSE_TOKEN or (PFSENSE_API_VERSION == "v1" and not PFSENSE_CLIENT_ID):
        pfsense_status = "missing_credentials"
    else:
        try:
            endpoint = (
                f"{PFSENSE_URL}/api/v2/firewall/aliases"
                if PFSENSE_API_VERSION == "v2"
                else f"{PFSENSE_URL}/api/v1/firewall/alias?name={PFSENSE_ALIAS}"
            )
            async with safe_http_client(verify=PFSENSE_VERIFY_TLS, timeout=5.0) as client:
                response = await client.get(endpoint, headers=pfsense_headers())
            if response.status_code != 200:
                pfsense_status = f"http_{response.status_code}"
            else:
                data = response.json().get("data", {})
                alias = (
                    next((item for item in data if item.get("name") == PFSENSE_ALIAS), None)
                    if isinstance(data, list)
                    else data
                )
                pfsense_status = "ok" if alias else "alias_missing"
        except Exception as exc:
            pfsense_status = type(exc).__name__

    cs_counts = crowdsec_decisions_cache
    cs_last_sync = crowdsec_last_sync
    cs_sync_err = crowdsec_sync_error
    raw_cs_stats = await r_client.get("waf:crowdsec:stats")
    if raw_cs_stats:
        try:
            parsed_cs = json.loads(raw_cs_stats)
            cs_counts = parsed_cs.get("counts", cs_counts)
            cs_last_sync = parsed_cs.get("lastSyncAt", cs_last_sync)
            cs_sync_err = parsed_cs.get("error")
        except (TypeError, ValueError, json.JSONDecodeError):
            pass

    if not CROWDSEC_ENABLED:
        cs_status = "disabled"
    elif not CROWDSEC_BOUNCER_KEY:
        cs_status = "missing_credentials"
    elif cs_sync_err:
        cs_status = cs_sync_err
    elif cs_last_sync:
        cs_status = "ok"
    else:
        cs_status = "initializing"

    return {
        "engine": "ok",
        "redis": redis_status,
        "pfsense": pfsense_status,
        "crowdsec": {
            "status": cs_status,
            "lapiUrl": CROWDSEC_LAPI_URL,
            "activeDecisions": cs_counts.get("total", 0) if CROWDSEC_ENABLED else 0,
            "localDecisions": cs_counts.get("local", 0) if CROWDSEC_ENABLED else 0,
            "capiDecisions": cs_counts.get("capi", 0) if CROWDSEC_ENABLED else 0,
            "lastSyncAt": cs_last_sync,
            "error": cs_sync_err,
        },
        "dynamicRules": {
            "configured": bool(DYNAMIC_RULES_URL),
            "lastSuccessAt": last_dynamic_rules_sync,
            "error": dynamic_rules_sync_error,
        },
    }


@app.get("/admin/metrics", dependencies=[Depends(verify_internal_secret)])
async def admin_metrics(days: int = Query(default=1, ge=1, le=30)):
    now = int(time.time())
    bucket_seconds = 300 if days == 1 else 900 if days == 7 else 3600
    first_bucket = int((now - days * 24 * 60 * 60) // 300) * 300
    last_bucket = int(now // 300) * 300
    buckets = list(range(first_bucket, last_bucket + 1, 300))
    pipe = r_client.pipeline()
    for bucket in buckets:
        pipe.hgetall(f"waf:stats:bucket:{bucket}")
    snapshots = await pipe.execute()
    aggregates = {}
    domain_totals = {}
    server_totals = {
        "iis1": {"requests": 0, "allowed": 0, "shadow": 0, "blocked": 0},
        "iis2": {"requests": 0, "allowed": 0, "shadow": 0, "blocked": 0},
    }
    for bucket, data in zip(buckets, snapshots):
        values = data or {}
        aggregate_bucket = int(bucket // bucket_seconds) * bucket_seconds
        aggregate = aggregates.setdefault(aggregate_bucket, {"total": 0, "allowed": 0, "shadow": 0, "blocked": 0})
        for key in ("total", "allowed", "shadow", "blocked"):
            aggregate[key] += int(values.get(key, 0))
        for key, value in values.items():
            if key.startswith("domain:"):
                domain = key.removeprefix("domain:")
                domain_totals[domain] = domain_totals.get(domain, 0) + int(value)
            elif key.startswith("backend:"):
                _, backend, metric = key.split(":", 2)
                if backend in server_totals and metric in server_totals[backend]:
                    server_totals[backend][metric] += int(value)
    points = [
        {
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(bucket)),
            **values,
        }
        for bucket, values in sorted(aggregates.items())
    ]
    return {
        "source": "python-redis",
        "observedAt": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "rangeDays": days,
        "bucketSeconds": bucket_seconds,
        "points": points,
        "servers": server_totals,
        "domains": sorted(
            [{"domain": domain, "requests": count} for domain, count in domain_totals.items()],
            key=lambda item: item["requests"],
            reverse=True,
        )[:10],
    }


@app.post("/admin/config", dependencies=[Depends(verify_internal_secret)])
async def update_runtime_config(req: RuntimeConfig):
    values = req.dict(exclude_none=True)
    if "blockThreshold" in values and not 0.4 <= values["blockThreshold"] <= 0.98:
        raise HTTPException(status_code=422, detail="blockThreshold fora do intervalo permitido")
    if "minWarmupSamples" in values and not 0 <= values["minWarmupSamples"] <= 5000:
        raise HTTPException(status_code=422, detail="minWarmupSamples fora do intervalo permitido")
    if "banTtlSeconds" in values and not 60 <= values["banTtlSeconds"] <= 604800:
        raise HTTPException(status_code=422, detail="banTtlSeconds fora do intervalo permitido")
    if "snmpPort" in values and not 1 <= values["snmpPort"] <= 65535:
        raise HTTPException(status_code=422, detail="snmpPort fora do intervalo permitido")
    if "crowdsecSyncSeconds" in values and not 5 <= values["crowdsecSyncSeconds"] <= 300:
        raise HTTPException(status_code=422, detail="crowdsecSyncSeconds fora do intervalo permitido")
    if "maxPfsenseAliasIps" in values and not 100 <= values["maxPfsenseAliasIps"] <= 20000:
        raise HTTPException(status_code=422, detail="maxPfsenseAliasIps fora do intervalo permitido")
    if "domainPolicies" in values:
        if not isinstance(values["domainPolicies"], list) or len(values["domainPolicies"]) > 64:
            raise HTTPException(status_code=422, detail="domainPolicies excede o limite permitido")
        sanitized_policies = []
        for item in values["domainPolicies"]:
            if not isinstance(item, dict):
                raise HTTPException(status_code=422, detail="Política por domínio inválida")
            pattern = str(item.get("domainPattern") or "").strip().lower()
            prefix = str(item.get("pathPrefix") or "/").strip() or "/"
            normalized_prefix = normalize_domain_policy_path(prefix)
            mode = str(item.get("mode") or "inherit")
            if not pattern or len(pattern) > 253 or not re.fullmatch(r"(\*|\*\.[a-z0-9.-]+|[a-z0-9.-]+)", pattern):
                raise HTTPException(status_code=422, detail="domainPattern inválido")
            if normalized_prefix is None or len(prefix) > 256:
                raise HTTPException(status_code=422, detail="pathPrefix inválido")
            if mode not in {"inherit", "shadow", "block", "bypass_ml"}:
                raise HTTPException(status_code=422, detail="Modo de política inválido")
            thr = item.get("blockThreshold")
            if thr is not None:
                thr = float(thr)
                if not 0.4 <= thr <= 0.98:
                    raise HTTPException(status_code=422, detail="blockThreshold da política fora dos limites")
            sanitized_policies.append({
                "id": str(item.get("id") or uuid.uuid4().hex[:8])[:64],
                "domainPattern": pattern,
                "pathPrefix": normalized_prefix,
                "mode": mode,
                "blockThreshold": thr,
                "enabled": bool(item.get("enabled", True)),
            })
        values["domainPolicies"] = sanitized_policies
    if "allowlistCidrs" in values:
        try:
            for cidr in values["allowlistCidrs"]:
                ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="CIDR inválido") from exc
    current = await r_client.get("waf:runtime_config")
    merged = json.loads(current) if current else apply_runtime_config({})
    merged.update(values)
    await r_client.set("waf:runtime_config", json.dumps(merged))
    await r_client.incr("waf:config_version")
    applied = apply_runtime_config(merged)
    await sync_redis_lua_flags()
    await ensure_worker_synced(force=True)
    return {"applied": True, "config": applied}


@app.post("/admin/rules", dependencies=[Depends(verify_internal_secret)])
async def update_dynamic_rules(req: DynamicRulesRequest):
    global DYNAMIC_VIRTUAL_PATCHES
    if len(req.rules) > 32:
        raise HTTPException(status_code=413, detail="Limite de 32 regras dinâmicas excedido")
    valid_rules = []
    for rule in req.rules:
        if not isinstance(rule, dict) or not rule.get("ruleId") or not rule.get("pattern"):
            raise HTTPException(status_code=422, detail="Regra dinâmica inválida")
        pattern = rule["pattern"]
        if not isinstance(pattern, str) or not 4 <= len(pattern) <= 512:
            raise HTTPException(status_code=422, detail="Padrão regex fora dos limites permitidos")
        try:
            compiled_rule = safe_re.compile(pattern, safe_re.I)
            if compiled_rule.search("", timeout=0.025):
                raise ValueError("Regex corresponde a string vazia")
        except Exception as exc:
            raise HTTPException(status_code=422, detail="Expressão regular inválida ou insegura") from exc
        valid_rules.append(rule)
    compiled = compile_dynamic_rules([rule for rule in valid_rules if rule.get("enabled")])
    if len(compiled) != sum(1 for rule in valid_rules if rule.get("enabled")):
        raise HTTPException(status_code=422, detail="Uma ou mais regras ativas falharam na validação")
    await r_client.set("waf:dynamic_rules", json.dumps(valid_rules))
    await r_client.incr("waf:rules_version")
    DYNAMIC_VIRTUAL_PATCHES = compiled
    await ensure_worker_synced(force=True)
    return {"applied": True, "active_rules": len(compiled)}


async def record_request_result(action: str, started_at: float, host: str = "", backend: str = "unknown", event: dict | None = None):
    bucket = int(time.time() // 300) * 300
    bucket_key = f"waf:stats:bucket:{bucket}"
    domain = re.sub(r"[^a-z0-9.:-]", "", host.lower()[:253]) or "unknown"
    backend_name = backend if backend in {"iis1", "iis2"} else "unknown"
    pipe = r_client.pipeline()
    pipe.incr("waf:stats:total")
    pipe.hincrby(bucket_key, "total", 1)
    pipe.hincrby(bucket_key, f"domain:{domain}", 1)
    pipe.hincrby(bucket_key, f"backend:{backend_name}:requests", 1)
    if action == "BLOCK":
        pipe.incr("waf:stats:blocked")
        pipe.hincrby(bucket_key, "blocked", 1)
        pipe.hincrby(bucket_key, f"blocked_domain:{domain}", 1)
        pipe.hincrby(bucket_key, f"backend:{backend_name}:blocked", 1)
    elif action == "SHADOW_ALERT":
        pipe.incr("waf:stats:shadow")
        pipe.hincrby(bucket_key, "shadow", 1)
        pipe.hincrby(bucket_key, f"backend:{backend_name}:shadow", 1)
    else:
        pipe.incr("waf:stats:allowed")
        pipe.hincrby(bucket_key, "allowed", 1)
        pipe.hincrby(bucket_key, f"backend:{backend_name}:allowed", 1)
    pipe.hincrbyfloat(bucket_key, "latency_sum", (time.perf_counter() - started_at) * 1000)
    pipe.incrbyfloat("waf:stats:latency_sum", (time.perf_counter() - started_at) * 1000)
    if event is not None:
        pipe.lpush("waf:events", json.dumps(event, separators=(",", ":")))
        pipe.ltrim("waf:events", 0, 499)
    pipe.expire(bucket_key, 31 * 24 * 60 * 60)
    await pipe.execute()


@app.post("/analyze", dependencies=[Depends(verify_internal_secret)])
async def analyze(req: RequestData, bg: BackgroundTasks):
    started_at = time.perf_counter()
    await ensure_worker_synced(force=False)
    timestamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    event_id = req.request_id or uuid.uuid4().hex
    event_url = req.url.split("?", 1)[0][:2048]
    empty_features = {"urlLen": 0, "params": 0, "entropy": 0.0, "bodyLen": 0, "err5m": 0, "rate10s": 0}
    if is_protected_ip(req.ip):
        event = {
            "id": event_id,
            "timestamp": timestamp,
            "ip": req.ip,
            "method": req.method[:16],
            "url": event_url,
            "bodySize": max(req.content_length, 0),
            "statusCode": None,
            "features": empty_features,
            "baseAnomalyScore": 0.0,
            "evasionBoost": 0.0,
            "finalScore": 0.0,
            "decision": "ALLOWLISTED",
            "reason": "allowlist",
            "matches": [],
            "learned": False,
            "warmupBlocked": False,
            "latencyMs": round((time.perf_counter() - started_at) * 1000, 2),
            "backend": req.backend,
        }
        await record_request_result("ALLOW", started_at, req.host, req.backend, event)
        return {"action": "ALLOW", "score": 0.0, "reason": "allowlist"}

    normalized_path = normalize_domain_policy_path(req.url)
    if normalized_path is None:
        raise HTTPException(status_code=400, detail="Caminho de pedido ambíguo ou inválido")
    matched_policy = match_domain_policy(req.host, normalized_path)
    effective_shadow = (
        True if (matched_policy and matched_policy.get("mode") == "shadow")
        else False if (matched_policy and matched_policy.get("mode") == "block")
        else SHADOW_MODE
    )
    effective_threshold = (
        float(matched_policy["blockThreshold"])
        if (matched_policy and matched_policy.get("blockThreshold") is not None)
        else BLOCK_THRESHOLD
    )

    if not effective_shadow and await r_client.get(f"banned:{req.ip}"):
        ban_reason = "IP Banido (Cache L7/pfSense)"
        event = {
            "id": event_id,
            "timestamp": timestamp,
            "ip": req.ip,
            "method": req.method[:16],
            "url": event_url,
            "bodySize": max(req.content_length, 0),
            "statusCode": 403,
            "features": empty_features,
            "baseAnomalyScore": 0.0,
            "evasionBoost": 1.0,
            "finalScore": 1.0,
            "decision": "BLOCK",
            "reason": ban_reason,
            "matches": [],
            "learned": False,
            "warmupBlocked": False,
            "latencyMs": round((time.perf_counter() - started_at) * 1000, 2),
            "backend": req.backend,
        }
        await record_request_result("BLOCK", started_at, req.host, req.backend, event)
        return {"action": "BLOCK", "score": 1.0, "reason": ban_reason}

    cs_decision = await crowdsec_lookup_decision(req.ip)
    if cs_decision:
        cs_origin = str(cs_decision.get("origin") or "crowdsec")
        cs_scenario = str(cs_decision.get("scenario") or "threat-intel")
        reason = f"CrowdSec:{cs_origin}:{cs_scenario}"
        action = "SHADOW_ALERT" if effective_shadow else "BLOCK"
        bg.add_task(trigger_snmp, req.ip, 1.0, reason, req.url)
        if action == "BLOCK":
            bg.add_task(ban_ip_pfsense, req.ip, reason, "crowdsec", 1.0)
        event = {
            "id": event_id,
            "timestamp": timestamp,
            "ip": req.ip,
            "method": req.method[:16],
            "url": event_url,
            "bodySize": max(req.content_length, 0),
            "statusCode": 403 if action == "BLOCK" else None,
            "features": empty_features,
            "baseAnomalyScore": 0.0,
            "evasionBoost": 1.0,
            "finalScore": 1.0,
            "decision": action,
            "reason": reason,
            "matches": [],
            "learned": False,
            "warmupBlocked": False,
            "latencyMs": round((time.perf_counter() - started_at) * 1000, 2),
            "backend": req.backend,
        }
        await record_request_result(action, started_at, req.host, req.backend, event)
        return {"action": action, "score": 1.0, "reason": reason}

    features = await extract_features(req)
    await r_client.setex(f"feat:{req.request_id}", 30, json.dumps(features))
    ml_features = {
        "url_len": features["url_len"],
        "params": features["params"],
        "entropy": features["entropy"],
        "body_len": features["body_len"],
        "err_5m": features["err_5m"],
        "rate_10s": features["rate_10s"],
    }

    boost, reasons = iis_evasion_boost(req.url, req.body_sample, req.headers_sample)
    if features.get("auth_rate_60s", 0) > 12:
        boost = min(boost + 0.55, 1.0)
        reasons.append("AUTH_BRUTEFORCE_RATE")

    raw_base_score = model.score_one(ml_features)
    base_score = 0.0 if (matched_policy and matched_policy.get("mode") == "bypass_ml") else raw_base_score
    score = min(base_score + boost, 1.0)
    total_samples = int(await r_client.get("waf:stats:samples_seen") or samples_seen)
    model_ready = total_samples >= MIN_WARMUP_SAMPLES

    action = "ALLOW"
    reason = ""
    if score >= effective_threshold:
        reason = "+".join(reasons[:2]) if reasons else "AI_Behavioral_Sequence"
        bg.add_task(trigger_snmp, req.ip, score, reason, req.url)
        if effective_shadow or (not model_ready and boost < 0.45):
            action = "SHADOW_ALERT"
        else:
            action = "BLOCK"
            bg.add_task(ban_ip_pfsense, req.ip, reason, "wafbot", score)

    event = {
        "id": event_id,
        "timestamp": timestamp,
        "ip": req.ip,
        "method": req.method[:16],
        "url": event_url,
        "bodySize": max(req.content_length, 0),
        "statusCode": 403 if action == "BLOCK" else None,
        "features": {
            "urlLen": features["url_len"],
            "params": features["params"],
            "entropy": features["entropy"],
            "bodyLen": features["body_len"],
            "err5m": features["err_5m"],
            "rate10s": features["rate_10s"],
        },
        "baseAnomalyScore": base_score,
        "evasionBoost": boost,
        "finalScore": score,
        "decision": action,
        "reason": reason,
        "matches": [],
        "learned": False,
        "warmupBlocked": action == "SHADOW_ALERT" and not model_ready,
        "latencyMs": round((time.perf_counter() - started_at) * 1000, 2),
        "backend": req.backend,
    }
    await record_request_result(action, started_at, req.host, req.backend, event)
    return {"action": action, "score": score, "reason": reason}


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

    if fb.status_code == 200 and fb.initial_score < 0.35 and cached_raw:
        features = json.loads(cached_raw)
        if int(features.get("body_len", 0)) > 16384 or int(features.get("auth_rate_60s", 0)) > 3:
            return {"learned": False}
        pipe = r_client.pipeline()
        pipe.incr(f"learn_quota:{fb.ip}")
        pipe.expire(f"learn_quota:{fb.ip}", 60, nx=True)
        learn_count, _ = await pipe.execute()
        if int(learn_count) > 5:
            return {"learned": False}

        ml_features = {
            "url_len": features["url_len"],
            "params": features["params"],
            "entropy": features["entropy"],
            "body_len": features["body_len"],
            "err_5m": features["err_5m"],
            "rate_10s": features["rate_10s"],
        }
        model.learn_one(ml_features)
        samples_seen = int(await r_client.incr("waf:stats:samples_seen"))
        if samples_seen % 100 == 0:
            save_model(model, samples_seen)
        return {"learned": True, "samples_seen": samples_seen}

    return {"learned": False}


@app.get("/bans", dependencies=[Depends(verify_internal_secret)])
async def list_bans():
    now = time.time()
    entries = await r_client.zrange("pfsense:ban_expiries", 0, -1, withscores=True)
    ban_meta_map = await r_client.hgetall("waf:ban_meta") if entries else {}
    bans = []
    for ip, exp in entries:
        meta = {}
        raw_meta = ban_meta_map.get(ip)
        if raw_meta:
            try:
                meta = json.loads(raw_meta)
            except (TypeError, json.JSONDecodeError):
                meta = {}
        bans.append({
            "ip": ip,
            "remaining_seconds": max(0, int(exp - now)),
            "reason": meta.get("reason", "Bloqueio confirmado no motor Python/Redis"),
            "source": meta.get("source", "wafbot"),
            "score": meta.get("score", 0),
        })
    return {"bans": bans}


@app.post("/unban", dependencies=[Depends(verify_internal_secret)])
async def unban_ip(req: UnbanRequest):
    raw_ip = req.ip.strip()
    try:
        addr = ipaddress.ip_address(raw_ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="IP inválido")

    exists = (
        bool(await r_client.get(f"banned:{raw_ip}"))
        or await r_client.zscore("pfsense:ban_expiries", raw_ip) is not None
        or await r_client.hexists("crowdsec:bans", raw_ip)
    )
    firewall_synced = await sync_pfsense_alias_remove([raw_ip])
    if not firewall_synced:
        raise HTTPException(status_code=502, detail="pfSense não confirmou a remoção do IP; Redis não foi alterado")

    pipe = r_client.pipeline()
    pipe.delete(f"banned:{raw_ip}", f"err:{raw_ip}", f"rate:{raw_ip}", f"auth_rate:{raw_ip}", f"learn_quota:{raw_ip}")
    pipe.srem("pfsense:ban_pending", raw_ip)
    pipe.zrem("pfsense:ban_expiries", raw_ip)
    pipe.hdel("crowdsec:bans", raw_ip)
    pipe.hdel("waf:ban_meta", raw_ip)
    pipe.setex(f"crowdsec:suppressed:{raw_ip}", max(BAN_TTL_SECONDS, 3600), "1")
    await pipe.execute()

    crowdsec_synced = await crowdsec_delete_decision(raw_ip)

    if req.allowlist:
        net = ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=False)
        if net not in ALLOWLIST_CIDRS:
            ALLOWLIST_CIDRS.append(net)
        current = await r_client.get("waf:runtime_config")
        config = json.loads(current) if current else apply_runtime_config({})
        config["allowlistCidrs"] = [str(value) for value in ALLOWLIST_CIDRS]
        await r_client.set("waf:runtime_config", json.dumps(config))
        await r_client.incr("waf:config_version")

    return {
        "unbanned": raw_ip,
        "removed": exists,
        "allowlisted": req.allowlist,
        "firewall_synced": firewall_synced,
        "crowdsec_synced": crowdsec_synced,
    }
`;

  const wafLua = `local http = require 'resty.http'
local redis = require 'resty.redis'
local cjson = require 'cjson.safe'
local _M = {}

local WAF_SECRET = os.getenv('INTERNAL_SECRET') or ''
local ENGINE_TIMEOUT_MS = ${engineTimeoutMs}
local DEFAULT_SHADOW_MODE = ${config.shadowMode ? 'true' : 'false'}
local DEFAULT_FAIL_OPEN = ${config.failOpenOnTimeout ? 'true' : 'false'}
local CROWDSEC_ENABLED = ${config.crowdsecEnabled ? 'true' : 'false'}
local CROWDSEC_BLOCK_ON_CAPI = ${config.crowdsecBlockOnCapi ? 'true' : 'false'}
local BODY_HEAD_LIMIT = 49152
local BODY_TAIL_LIMIT = 16384
local BODY_FULL_LIMIT = BODY_HEAD_LIMIT + BODY_TAIL_LIMIT

local STATIC_EXT = {
    css = true, js = true, mjs = true, png = true, jpg = true, jpeg = true,
    gif = true, ico = true, svg = true, woff = true, woff2 = true, ttf = true,
    eot = true, webp = true, avif = true, map = true
}

local function clip_header(val, max_len)
    if not val then return '' end
    if type(val) == 'table' then
        val = table.concat(val, ', ')
    end
    local s = tostring(val)
    if #s > max_len then
        return string.sub(s, 1, max_len)
    end
    return s
end

local function sample_body_chunk(raw)
    if not raw or raw == '' then return '' end
    if #raw <= BODY_FULL_LIMIT then
        return raw
    end
    return string.sub(raw, 1, BODY_HEAD_LIMIT) .. '\\n...WAF_TRUNCATED...\\n' .. string.sub(raw, -BODY_TAIL_LIMIT)
end

local function is_safe_static_request(method, uri, args, headers)
    if method ~= 'GET' and method ~= 'HEAD' then return false end
    local path_only = uri:match('^([^?]+)') or uri
    local ext = path_only:lower():match('%.([a-z0-9]+)$')
    if not ext or not STATIC_EXT[ext] then return false end
    if uri:find('[;%%\\~]') or uri:find('%.%.', 1, true) then return false end
    if args and not args:match('^[vV]=[a-zA-Z0-9._%-]+$') then return false end
    local range_hdr = clip_header(headers['range'], 256)
    if range_hdr:find(',', 1, true) then return false end
    return true
end

local function check_redis_fast_block(ip)
    local shadow_mode = DEFAULT_SHADOW_MODE
    local fail_open = DEFAULT_FAIL_OPEN
    local red = redis:new()
    red:set_timeout(50)
    local ok, err = red:connect('127.0.0.1', 6379)
    if not ok then
        ngx.log(ngx.WARN, '[wafbot] redis fast-path unavailable: ', err)
        return false, shadow_mode, fail_open
    end

    local vals = red:mget(
        'waf:shadow_mode',
        'waf:fail_open',
        'waf:has_shadow_policy',
        'banned:' .. ip,
        'crowdsec:suppressed:' .. ip
    )
    local cs_raw = CROWDSEC_ENABLED and red:hget('crowdsec:bans', ip) or nil
    red:set_keepalive(60000, 128)

    if type(vals) ~= 'table' then
        return false, shadow_mode, fail_open
    end
    if vals[1] == '1' then
        shadow_mode = true
    elseif vals[1] == '0' then
        shadow_mode = false
    end
    if vals[2] == '1' then
        fail_open = true
    elseif vals[2] == '0' then
        fail_open = false
    end
    local has_shadow_policy = vals[3] == '1'
    if shadow_mode or has_shadow_policy then
        return false, shadow_mode, fail_open
    end
    if vals[4] and vals[4] ~= ngx.null then
        return true, shadow_mode, fail_open
    end
    if CROWDSEC_ENABLED and (not vals[5] or vals[5] == ngx.null) and cs_raw and cs_raw ~= ngx.null then
        local cs = cjson.decode(cs_raw)
        if type(cs) == 'table' and tonumber(cs.expires_at or 0) > ngx.time() then
            local origin = tostring(cs.origin or ''):upper()
            if (origin ~= 'CAPI' and origin ~= 'LISTS') or CROWDSEC_BLOCK_ON_CAPI then
                return true, shadow_mode, fail_open
            end
        end
    end
    return false, shadow_mode, fail_open
end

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

    local h = ngx.req.get_headers(40)
    local raw_host = h['host']
    if type(raw_host) == 'table' then
        ngx.log(ngx.WARN, '[wafbot] rejected multiple Host headers')
        return ngx.exit(ngx.HTTP_BAD_REQUEST)
    end
    local host_hdr = tostring(raw_host or ''):lower():match('^%s*(.-)%s*$')
    if host_hdr == '' or not host_hdr:match('^[a-z0-9.:%-]+$') then
        ngx.log(ngx.WARN, '[wafbot] rejected invalid Host header')
        return ngx.exit(ngx.HTTP_BAD_REQUEST)
    end
    local host_name = host_hdr:match('^([^:]+)') or ''
    local tls_sni = tostring(ngx.var.ssl_server_name or ''):lower()
    if tls_sni ~= '' and host_name ~= tls_sni then
        ngx.log(ngx.WARN, '[wafbot] Host mismatch with TLS SNI: ', host_name, ' vs ', tls_sni)
        return ngx.exit(421)
    end

    local fast_blocked, _shadow_mode, fail_open = check_redis_fast_block(ngx.var.remote_addr)
    if fast_blocked then
        ngx.ctx.waf_skip_feedback = true
        return ngx.exit(ngx.HTTP_FORBIDDEN)
    end

    local method = ngx.req.get_method()
    local uri = ngx.var.request_uri or '/'
    local cl = tonumber(ngx.var.content_length) or 0
    if cl == 0 and is_safe_static_request(method, uri, ngx.var.args, h) then
        ngx.ctx.waf_skip_feedback = true
        return
    end

    local body_sample = ''
    if (method ~= 'GET' and method ~= 'HEAD' and method ~= 'OPTIONS') or cl > 0 then
        ngx.req.read_body()
        local raw = ngx.req.get_body_data()
        if raw then
            body_sample = sample_body_chunk(raw)
        else
            local body_file = ngx.req.get_body_file()
            if body_file then
                local handle = io.open(body_file, 'rb')
                if not handle then
                    ngx.log(ngx.ERR, '[wafbot] request body temp file unavailable')
                    return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
                end
                local file_size = handle:seek('end') or 0
                handle:seek('set', 0)
                if file_size <= BODY_FULL_LIMIT then
                    body_sample = handle:read(BODY_FULL_LIMIT) or ''
                else
                    local head_part = handle:read(BODY_HEAD_LIMIT) or ''
                    handle:seek('end', -BODY_TAIL_LIMIT)
                    local tail_part = handle:read(BODY_TAIL_LIMIT) or ''
                    body_sample = head_part .. '\\n...WAF_TRUNCATED...\\n' .. tail_part
                end
                handle:close()
            elseif cl > 0 then
                ngx.log(ngx.ERR, '[wafbot] request body could not be read')
                return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
            end
        end
    end

    local headers_sample = table.concat({
        'Host: ' .. clip_header(host_hdr, 255),
        'User-Agent: ' .. clip_header(h['user-agent'], 512),
        'Referer: ' .. clip_header(h['referer'], 512),
        'Cookie: ' .. clip_header(h['cookie'], 1024),
        'Authorization: ' .. clip_header(h['authorization'], 512),
        'Content-Type: ' .. clip_header(h['content-type'], 256),
        'Range: ' .. clip_header(h['range'], 512),
        'X-Original-URL: ' .. clip_header(h['x-original-url'], 512),
        'X-Rewrite-URL: ' .. clip_header(h['x-rewrite-url'], 512),
        'X-HTTP-Method-Override: ' .. clip_header(h['x-http-method-override'], 128),
        'X-Forwarded-Host: ' .. clip_header(h['x-forwarded-host'], 255),
    }, '\\n')

    local res = post_engine('/analyze', {
        request_id = req_id,
        ip = ngx.var.remote_addr,
        method = method,
        url = uri,
        content_length = cl,
        body_sample = body_sample,
        headers_sample = headers_sample,
        backend = ngx.var.waf_backend or 'unknown',
        host = host_hdr
    }, ENGINE_TIMEOUT_MS)

    if not res or res.status ~= 200 or not res.body then
        if fail_open then
            ngx.log(ngx.ERR, '[wafbot] inspection engine unavailable; failing open')
            ngx.ctx.waf_skip_feedback = true
            return
        end
        ngx.log(ngx.ERR, '[wafbot] inspection engine unavailable; failing closed')
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end

    local d = cjson.decode(res.body)
    if not d or (d.action ~= 'ALLOW' and d.action ~= 'BLOCK' and d.action ~= 'SHADOW_ALERT') then
        if fail_open then
            ngx.log(ngx.ERR, '[wafbot] invalid inspection response; failing open')
            ngx.ctx.waf_skip_feedback = true
            return
        end
        ngx.log(ngx.ERR, '[wafbot] invalid inspection response; failing closed')
        return ngx.exit(ngx.HTTP_SERVICE_UNAVAILABLE)
    end
    ngx.ctx.waf_score = d.score or 0.0
    if d.action == 'BLOCK' then
        return ngx.exit(ngx.HTTP_FORBIDDEN)
    end
end

function _M.feedback()
    if ngx.ctx.waf_skip_feedback then
        return
    end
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
local CERT_TTL_SECONDS = 60
local cert_cache = {}

local function read_file(path)
    local f = io.open(path, 'rb')
    if not f then return nil end
    local data = f:read('*a')
    f:close()
    return data
end

local function load_pair(dir)
    local cached = cert_cache[dir]
    local now = ngx.now()
    if cached and (now - cached.loaded_at) < CERT_TTL_SECONDS then
        return cached
    end
    local cert_pem = read_file(dir .. '/fullchain.pem')
    local key_pem = read_file(dir .. '/privkey.pem')
    if not cert_pem or not key_pem then
        return cached
    end
    local cert_der, cerr = ssl.parse_pem_cert(cert_pem)
    local key_der, kerr = ssl.parse_pem_priv_key(key_pem)
    if not cert_der or not key_der then
        ngx.log(ngx.ERR, '[wafbot-sni] parse cert failed in ', dir, ': ', cerr or kerr)
        return cached
    end
    cert_cache[dir] = { cert = cert_der, key = key_der, loaded_at = now }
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

  const buildBackendSslDirectives = (protocol: 'http' | 'https'): string => {
    if (protocol !== 'https') return '';
    return `            proxy_ssl_server_name on;
            proxy_ssl_verify on;
            proxy_ssl_verify_depth 2;
            proxy_ssl_trusted_certificate ${safeInternalCaPath};
`;
  };

  const backend1SslDirectives = buildBackendSslDirectives(config.iis1Protocol);
  const backend2SslDirectives = buildBackendSslDirectives(config.iis2Protocol);

  const needsSecondListener =
    config.wafVip2 !== config.wafVip1 || config.natPort2 !== config.natPort1;

  const secondListenerBlock = needsSecondListener
    ? `
    # NAT 2 (${config.wanIp2}:${config.natPort2} -> ${config.wafVip2}:${config.natPort2}) -> IIS Servidor 2 (~10 domínios)
    server {
        listen ${config.wafVip2}:${config.natPort2} ssl;
        http2 on;
        server_name _;
        set $waf_backend iis2;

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
        limit_conn waf_conn 40;

        access_by_lua_block { require('waf').inspect() }

        location / {
            proxy_hide_header Strict-Transport-Security;
            proxy_hide_header X-Content-Type-Options;
            proxy_hide_header X-Frame-Options;
            proxy_hide_header Referrer-Policy;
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
user www-data wafbot-openresty;
env INTERNAL_SECRET;
events { worker_connections 4096; }

http {
    lua_package_path '/opt/wafbot/nginx/?.lua;;';
    access_log /usr/local/openresty/nginx/logs/access.log combined;
    error_log /usr/local/openresty/nginx/logs/error.log warn;
    client_max_body_size ${config.nginxMaxBodyMb}m;
    client_body_buffer_size 128k;
    client_header_timeout 10s;
    client_body_timeout 10s;
    send_timeout 20s;
    keepalive_timeout 30s 15s;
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

    # Proteção anti-flood & anti-Slowloris antes da camada Python
    limit_req_zone $binary_remote_addr zone=waf_rl:10m rate=${config.nginxRateLimitRps}r/s;
    limit_req_zone $binary_remote_addr zone=admin_auth:10m rate=5r/m;
    limit_conn_zone $binary_remote_addr zone=waf_conn:10m;
    limit_req_status 429;
    limit_conn_status 429;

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
        set $waf_backend iis1;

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
        limit_conn waf_conn 40;

        access_by_lua_block { require('waf').inspect() }

        location / {
            proxy_hide_header Strict-Transport-Security;
            proxy_hide_header X-Content-Type-Options;
            proxy_hide_header X-Frame-Options;
            proxy_hide_header Referrer-Policy;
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

        location = /api/auth/login {
            limit_req zone=admin_auth burst=2 nodelay;
            proxy_pass http://127.0.0.1:3000;
            proxy_http_version 1.1;
            proxy_set_header Host $http_host;
            proxy_set_header X-Real-IP $remote_addr;
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto https;
        }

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
INTERNAL_SECRET=
UVICORN_WORKERS=2
# URL de sincronização de virtual patches CVE do Radar WafBot
DYNAMIC_RULES_URL=http://127.0.0.1:3000/api/waf/rules.json

# Proteção de Redes & Allowlist
PROTECT_PRIVATE_IPS=${config.protectPrivateIps ? 'true' : 'false'}
ALLOWLIST_CIDRS=${allowlistCsv}

# Alertas SNMP
SNMP_ENABLED=${config.snmpEnabled ? 'true' : 'false'}
SNMP_HOST=${config.snmpHost}
SNMP_PORT=${config.snmpPort}
SNMP_COMMUNITY=${config.snmpCommunity}

# Banimento Automático pfSense API & Resiliência
PFSENSE_ENABLED=${config.pfsenseEnabled ? 'true' : 'false'}
PFSENSE_URL=${config.pfsenseUrl}
PFSENSE_API_VERSION=${config.pfsenseApiVersion}
PFSENSE_CLIENT_ID=cole_aqui_o_client_id_se_v1
PFSENSE_TOKEN=cole_aqui_a_api_key_ou_token
PFSENSE_ALIAS=${config.pfsenseAlias}
PFSENSE_VERIFY_TLS=${config.pfsenseVerifyTls ? 'true' : 'false'}
MAX_PFSENSE_ALIAS_IPS=${config.maxPfsenseAliasIps}
WAF_FAIL_OPEN=${config.failOpenOnTimeout ? 'true' : 'false'}
WAF_ENGINE_TIMEOUT_MS=${engineTimeoutMs}
INTERNAL_PROXY_VERIFY_TLS=true
INTERNAL_CA_PATH=${safeInternalCaPath}

# CrowdSec Unificado (LAPI + Community Blocklist + WafBot Bouncer)
CROWDSEC_ENABLED=${config.crowdsecEnabled ? 'true' : 'false'}
CROWDSEC_LAPI_URL=${config.crowdsecLapiUrl}
CROWDSEC_SYNC_SECONDS=${config.crowdsecSyncSeconds}
CROWDSEC_BLOCK_ON_CAPI=${config.crowdsecBlockOnCapi ? 'true' : 'false'}
CROWDSEC_BOUNCER_KEY=
CROWDSEC_LAPI_USER=wafbot-unban
CROWDSEC_LAPI_PASSWORD=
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
    apt-get update && apt-get install -y curl gnupg ca-certificates lsb-release git python3-venv python3-pip redis-server certbot openssl sudo
    curl -fsSL https://openresty.org/package/pubkey.gpg | gpg --dearmor -o /usr/share/keyrings/openresty.gpg
    echo "deb [arch=$(dpkg --print-architecture) signed-by=/usr/share/keyrings/openresty.gpg] http://openresty.org/package/ubuntu $(lsb_release -sc) main" > /etc/apt/sources.list.d/openresty.list
    apt-get update && apt-get install -y openresty
    opm get ledgetech/lua-resty-http
    mkdir -p /var/www/certbot /etc/ai-waf/certs/domains
    groupadd --force wafbot-openresty
    usermod -a -G wafbot-openresty www-data
    python3 -m venv venv
    systemctl enable --now redis-server
fi

groupadd --force wafbot-openresty
if ! getent group wafbot-ui >/dev/null; then
    groupadd wafbot-ui
fi
if ! id -u aiwaf &> /dev/null; then
    useradd --system --no-create-home --shell /usr/sbin/nologin aiwaf
fi
usermod -a -G wafbot-openresty aiwaf
usermod -a -G wafbot-openresty www-data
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

if [ ! -s "$DIR/.internal-secret.env" ]; then
    INTERNAL_SECRET="\${INTERNAL_SECRET:-$(openssl rand -hex 32)}"
    printf 'INTERNAL_SECRET=%s\\n' "$INTERNAL_SECRET" > "$DIR/.internal-secret.env"
fi
chmod 600 "$DIR/.internal-secret.env"
if grep -q '^INTERNAL_SECRET=' "$DIR/.env"; then
    sed -i '/^INTERNAL_SECRET=/d' "$DIR/.env"
    chmod 600 "$DIR/.env"
fi
set -a
source "$DIR/.internal-secret.env"
set +a
if [ "\${#INTERNAL_SECRET}" -lt 32 ]; then
    echo "ERRO: INTERNAL_SECRET deve conter pelo menos 32 caracteres."
    exit 1
fi
chown root:wafbot-ui "$DIR/.internal-secret.env"
chmod 640 "$DIR/.internal-secret.env"

ensure_env_key() {
    local key="$1"
    local val="$2"
    if grep -q "^$key=" "$DIR/.env"; then
        sed -i "s|^$key=.*|$key=$val|" "$DIR/.env"
    else
        printf '%s=%s\n' "$key" "$val" >> "$DIR/.env"
    fi
}

if [ "\${1:-}" = "--with-crowdsec" ]; then
    ensure_env_key "CROWDSEC_ENABLED" "true"
    ensure_env_key "CROWDSEC_LAPI_URL" "\${CROWDSEC_LAPI_URL:-http://127.0.0.1:8080}"
    ensure_env_key "CROWDSEC_SYNC_SECONDS" "\${CROWDSEC_SYNC_SECONDS:-15}"
    ensure_env_key "CROWDSEC_BLOCK_ON_CAPI" "\${CROWDSEC_BLOCK_ON_CAPI:-true}"
    ensure_env_key "CROWDSEC_LAPI_USER" "\${CROWDSEC_LAPI_USER:-wafbot-unban}"
    CROWDSEC_ENABLED="true"
fi

# Permite bind de VIPs mesmo antes de configurar IPs secundários ou verifica VIPs locais
sysctl -w net.ipv4.ip_nonlocal_bind=1 >/dev/null 2>&1 || true

echo "==> A atualizar dependências Python..."
./venv/bin/pip install -q -r app/requirements.txt

if [ "\${CROWDSEC_ENABLED:-false}" = "true" ]; then
    echo "==> A configurar CrowdSec unificado (LAPI + Community Blocklist + logs OpenResty)..."
    if ! command -v cscli &> /dev/null; then
        curl -fsSL https://packagecloud.io/install/repositories/crowdsec/crowdsec/script.deb.sh | bash
        apt-get install -y crowdsec
    fi
    mkdir -p /etc/crowdsec/acquis.d
    cat << 'ACQUIS_EOF' > /etc/crowdsec/acquis.d/wafbot-openresty.yaml
filenames:
  - /usr/local/openresty/nginx/logs/access.log
  - /usr/local/openresty/nginx/logs/error.log
labels:
  type: nginx
ACQUIS_EOF
    cscli hub update >/dev/null 2>&1 || true
    cscli collections install crowdsecurity/nginx crowdsecurity/http-cve crowdsecurity/base-http-scenarios >/dev/null 2>&1 || true
    systemctl enable --now crowdsec

    if [ -z "\${CROWDSEC_BOUNCER_KEY:-}" ] || [[ "\${CROWDSEC_BOUNCER_KEY:-}" == cole_aqui_* ]]; then
        cscli bouncers delete wafbot-bouncer >/dev/null 2>&1 || true
        NEW_CS_KEY="$(cscli bouncers add wafbot-bouncer -o raw)"
        ensure_env_key "CROWDSEC_BOUNCER_KEY" "$NEW_CS_KEY"
        CROWDSEC_BOUNCER_KEY="$NEW_CS_KEY"
        echo "    + Bouncer 'wafbot-bouncer' registado em .env"
    fi

    CS_USER="\${CROWDSEC_LAPI_USER:-wafbot-unban}"
    if [ -z "\${CROWDSEC_LAPI_PASSWORD:-}" ] || [[ "\${CROWDSEC_LAPI_PASSWORD:-}" == cole_aqui_* ]]; then
        NEW_CS_PASS="$(openssl rand -hex 24)"
        cscli machines delete "$CS_USER" >/dev/null 2>&1 || true
        cscli machines add "$CS_USER" -p "$NEW_CS_PASS" -f - >/dev/null
        ensure_env_key "CROWDSEC_LAPI_USER" "$CS_USER"
        ensure_env_key "CROWDSEC_LAPI_PASSWORD" "$NEW_CS_PASS"
        echo "    + Watcher '$CS_USER' registado para unban unificado na LAPI"
    fi
    systemctl reload crowdsec 2>/dev/null || systemctl restart crowdsec
fi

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
EnvironmentFile=$DIR/.internal-secret.env
ExecStart=$DIR/venv/bin/uvicorn main:app --host 127.0.0.1 --port 8000 --workers \${UVICORN_WORKERS:-2}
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
    chmod 640 /etc/ai-waf/certs/privkey.pem
    chown root:wafbot-openresty /etc/ai-waf/certs/privkey.pem
    echo "    [DICA] Importe os ~20 certificados .pfx dos IIS com: ./import_iis_certs.sh /pasta/pfx/"
fi

echo "==> A configurar logrotate para OpenResty..."
cat << 'LOGROTATE_EOF' > /etc/logrotate.d/wafbot-openresty
/usr/local/openresty/nginx/logs/*.log {
    daily
    rotate 14
    missingok
    notifempty
    compress
    delaycompress
    sharedscripts
    postrotate
        [ -f /usr/local/openresty/nginx/logs/nginx.pid ] && kill -USR1 "$(cat /usr/local/openresty/nginx/logs/nginx.pid)" 2>/dev/null || true
    endscript
}
LOGROTATE_EOF

echo "==> A validar e aplicar configuração OpenResty..."
mkdir -p /etc/systemd/system/openresty.service.d
cat <<EOF > /etc/systemd/system/openresty.service.d/wafbot-secret.conf
[Service]
EnvironmentFile=$DIR/.internal-secret.env
EOF
chmod 644 /etc/systemd/system/openresty.service.d/wafbot-secret.conf
chown -R root:wafbot-openresty /etc/ai-waf/certs
find /etc/ai-waf/certs -type d -exec chmod 0750 {} +
find /etc/ai-waf/certs -type f -name 'privkey.pem' -exec chmod 0640 {} +
cp nginx/nginx.conf /usr/local/openresty/nginx/conf/nginx.conf
openresty -t
systemctl daemon-reload
systemctl enable --now ai-waf openresty
systemctl restart ai-waf
systemctl restart openresty

echo "==> WafBot by vminova pronto para Drop-in NAT Cutover (Shadow Mode: $SHADOW_MODE | CrowdSec: \${CROWDSEC_ENABLED:-false})"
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
regex==2026.12.10
pysnmp-lextudio==6.3.0
httpx==0.29.0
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
UPDATE_SCRIPT="$REPO_DIR/scripts/update-from-git.sh"

if [ ! -x "$UPDATE_SCRIPT" ]; then
    echo "ERRO: script de atualização do painel não encontrado em $UPDATE_SCRIPT." >&2
    exit 1
fi

exec env WAFBOT_REPO_DIR="$REPO_DIR" WAFBOT_WAF_DIR="$WAF_DIR" bash "$UPDATE_SCRIPT"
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

