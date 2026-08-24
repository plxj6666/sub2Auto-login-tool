"""sub2api AutoAuth workbench.

Talks to sub2api's Postgres directly. Imports accounts from
sub2api.json / cpa.json / OAuth credential batches, stores OAuth
secrets in a local vault, and re-authorizes accounts automatically
when a 401-style auth failure shows up.
"""

import asyncio
import json
import logging
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg2
import psycopg2.extras
import uvicorn
from fastapi import FastAPI, Body
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from oauth_flow import run_oauth

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AUTOAUTH_DATA", str(BASE / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
VAULT_PATH = Path(os.getenv("AUTOAUTH_VAULT", str(DATA_DIR / "vault.json")))
TASKS_PATH = DATA_DIR / "tasks.json"
STATE_PATH = DATA_DIR / "state.json"
CONFIG_PATH = Path(os.getenv("AUTOAUTH_CONFIG", str(DATA_DIR / "config.json")))
SUB2API_LOG = os.getenv("SUB2API_LOG", "/srv/sub2api/data/logs/sub2api.log")
MONITOR_INTERVAL = int(os.getenv("AUTOAUTH_MONITOR_INTERVAL", "60"))
REAUTH_COOLDOWN = int(os.getenv("AUTOAUTH_REAUTH_COOLDOWN", "600"))


# ---------------------------------------------------------------------------
# Config (initialized via setup wizard; env vars are bootstrap fallback)
# ---------------------------------------------------------------------------

def load_config():
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text())
        except Exception:
            pass
    return {}


def save_config(cfg):
    CONFIG_PATH.write_text(json.dumps(cfg, indent=2, ensure_ascii=False))
    CONFIG_PATH.chmod(0o600)


def current_dsn():
    dsn = (load_config().get("sub2api") or {}).get("dsn")
    if dsn:
        return dsn
    return os.getenv("SUB2API_DB_DSN", "")


def current_proxy():
    cfg = load_config().get("proxy")
    if cfg is not None:
        return cfg.get("url") or ""
    return os.getenv("AUTOAUTH_PROXY", "")


def is_initialized():
    return bool(load_config().get("initialized") and current_dsn())


def mask_secret(text, keep=4):
    if not text:
        return ""
    if len(text) <= keep:
        return "•" * len(text)
    return text[:keep] + "•" * 6


def mask_proxy(url):
    """Show scheme + host:port, hide userinfo."""
    if not url:
        return ""
    m = re.match(r"^(\w+)://(?:([^:@/]+):([^@]*)@)?(.+)$", url)
    if not m:
        return mask_secret(url)
    scheme, user, _pw, rest = m.groups()
    if user:
        return f"{scheme}://{user}:•••@{rest}"
    return f"{scheme}://{rest}"


def mask_dsn(dsn):
    return re.sub(r"password=\S+", "password=••••••", dsn or "")


def normalize_proxy(raw):
    """Accept ip:port / ip:port:user:pass / user:pass@ip:port / proto://... """
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        return raw
    if "@" in raw:
        return "http://" + raw
    parts = raw.split(":")
    if len(parts) == 2:
        host, port = parts
        return f"http://{host}:{port}"
    if len(parts) >= 4:
        host, port, user = parts[0], parts[1], parts[2]
        pw = ":".join(parts[3:])
        return f"http://{user}:{pw}@{host}:{port}"
    raise ValueError("无法识别的代理格式，支持 ip:port、ip:port:user:pass、user:pass@ip:port、protocol://…")

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("workbench")

app = FastAPI(title="sub2api AutoAuth")
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

AUTH_PATTERNS = (
    "401", "invalidated", "session has ended", "token revoked",
    "unauthorized", "invalid_grant", "refresh_token_reused",
    "authentication token", "signing in again",
)

# ---------------------------------------------------------------------------
# DB
# ---------------------------------------------------------------------------

def db():
    return psycopg2.connect(current_dsn(), connect_timeout=8)


def q_all(sql, args=()):
    with db() as conn, conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
        cur.execute(sql, args)
        return [dict(r) for r in cur.fetchall()]


def q_one(sql, args=()):
    rows = q_all(sql, args)
    return rows[0] if rows else None


def q_exec(sql, args=()):
    with db() as conn, conn.cursor() as cur:
        cur.execute(sql, args)
        conn.commit()


def _iso_from_any(value):
    """Normalize expires_at-ish values to RFC3339 string or None."""
    if value in (None, "", 0):
        return None
    if isinstance(value, (int, float)):
        return datetime.fromtimestamp(int(value), tz=timezone.utc).isoformat()
    s = str(value).strip()
    if s.isdigit():
        return datetime.fromtimestamp(int(s), tz=timezone.utc).isoformat()
    try:
        return datetime.fromisoformat(s.replace("Z", "+00:00")).isoformat()
    except ValueError:
        return None


def set_account_groups(account_id, group_ids):
    """Add group memberships (never removes existing ones)."""
    if not account_id:
        return
    for gid in group_ids or []:
        try:
            q_exec(
                "INSERT INTO account_groups (account_id, group_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
                (account_id, int(gid)),
            )
        except Exception as e:
            log.warning("set group %s on account %s: %s", gid, account_id, e)


def upsert_account(email, creds, extra=None, name=None):
    """Insert or update an openai/oauth account keyed by credentials.email."""
    existing = q_one(
        "SELECT id, credentials, extra FROM accounts "
        "WHERE deleted_at IS NULL AND platform='openai' AND type='oauth' "
        "AND credentials->>'email' = %s LIMIT 1",
        (email,),
    )
    if existing:
        merged = dict(existing["credentials"] or {})
        merged.update({k: v for k, v in creds.items() if v not in (None, "")})
        merged_extra = dict(existing["extra"] or {})
        if extra:
            merged_extra.update(extra)
        q_exec(
            "UPDATE accounts SET credentials=%s, extra=%s, status='active', "
            "schedulable=true, error_message=NULL, temp_unschedulable_until=NULL, "
            "temp_unschedulable_reason=NULL, updated_at=now() WHERE id=%s",
            (json.dumps(merged), json.dumps(merged_extra), existing["id"]),
        )
        return existing["id"], "updated"
    q_exec(
        "INSERT INTO accounts (name, platform, type, credentials, extra, concurrency, "
        "priority, status, schedulable) VALUES (%s,'openai','oauth',%s,%s,5,50,'active',true)",
        (name or email, json.dumps(creds), json.dumps(extra or {})),
    )
    row = q_one("SELECT id FROM accounts WHERE credentials->>'email'=%s ORDER BY id DESC LIMIT 1", (email,))
    return (row["id"] if row else None), "created"


def apply_tokens(email, tokens, managed_mark=False):
    creds = {
        "access_token": tokens["access_token"],
        "refresh_token": tokens.get("refresh_token", ""),
        "id_token": tokens.get("id_token", ""),
        "client_id": "app_EMoamEEZ73f0CkXaXp7hrann",
        "email": email,
    }
    exp = _iso_from_any(tokens.get("expires_at"))
    if exp:
        creds["expires_at"] = exp
    extra = {"autoauth_managed": True} if managed_mark else None
    return upsert_account(email, creds, extra=extra)


# ---------------------------------------------------------------------------
# Vault
# ---------------------------------------------------------------------------

def vault_all():
    if not VAULT_PATH.exists():
        return {}
    try:
        return json.loads(VAULT_PATH.read_text())
    except Exception:
        return {}


def vault_get(email):
    return vault_all().get((email or "").strip().lower())


def vault_set(email, password, totp_secret):
    data = vault_all()
    data[email.strip().lower()] = {
        "email": email.strip(),
        "password": password,
        "totp_secret": totp_secret.strip().replace(" ", ""),
        "added_at": datetime.now(timezone.utc).isoformat(),
    }
    VAULT_PATH.parent.mkdir(parents=True, exist_ok=True)
    VAULT_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False))
    VAULT_PATH.chmod(0o600)


def vault_delete(email):
    data = vault_all()
    if email.strip().lower() in data:
        del data[email.strip().lower()]
        VAULT_PATH.write_text(json.dumps(data, indent=2, ensure_ascii=False))
        return True
    return False


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------

tasks = {}
task_order = []
auth_queue = None
reauth_cooldown = {}
monitor_state = {"enabled": True, "last_run": None, "last_events": [], "last_log_ts": None}


def _load_tasks():
    if TASKS_PATH.exists():
        try:
            data = json.loads(TASKS_PATH.read_text())
            for t in data:
                if t.get("status") == "running":
                    t["status"] = "failed"
                    t["logs"].append("服务重启，任务中断")
                tasks[t["id"]] = t
                task_order.append(t["id"])
        except Exception:
            pass


def _save_tasks():
    try:
        keep = [tasks[tid] for tid in task_order[-100:]]
        TASKS_PATH.write_text(json.dumps(keep, ensure_ascii=False, indent=1))
    except Exception:
        pass


def new_task(kind, email, source):
    tid = uuid.uuid4().hex[:8]
    task_order.append(tid)
    tasks[tid] = {
        "id": tid, "kind": kind, "email": email, "source": source,
        "status": "running", "logs": [],
        "started_at": datetime.now(timezone.utc).isoformat(),
        "finished_at": None, "result": "",
    }
    return tid


def task_log(tid, msg):
    t = tasks.get(tid)
    if t:
        t["logs"].append(f"{datetime.now().strftime('%H:%M:%S')} {msg}")


def task_done(tid, ok, result=""):
    t = tasks.get(tid)
    if t:
        t["status"] = "success" if ok else "failed"
        t["result"] = result
        t["finished_at"] = datetime.now(timezone.utc).isoformat()
    _save_tasks()


# ---------------------------------------------------------------------------
# Auth worker
# ---------------------------------------------------------------------------

async def auth_worker():
    while True:
        job = await auth_queue.get()
        tid, email, kind = job["task_id"], job["email"], job["kind"]
        cred = vault_get(email)
        if not cred:
            task_done(tid, False, "凭证库中没有该账号")
            continue
        try:
            task_log(tid, f"开始授权（{job['source']}）")
            tokens = await run_oauth(
                email, cred["password"], cred["totp_secret"],
                proxy=current_proxy(), log=lambda m: task_log(tid, m),
            )
            account_id, action = apply_tokens(email, tokens, managed_mark=True)
            set_account_groups(account_id, job.get("group_ids"))
            task_done(tid, True, f"账号 {account_id} {action}")
            log.info("reauth ok: %s -> account %s", email, account_id)
        except Exception as e:
            task_done(tid, False, str(e)[:300])
            log.warning("reauth failed: %s: %s", email, e)
        finally:
            reauth_cooldown[email.lower()] = time.time()
            auth_queue.task_done()


def enqueue_reauth(email, source, kind="reauth", group_ids=None):
    email = email.strip().lower()
    for t in tasks.values():
        if t["email"].lower() == email and t["status"] == "running":
            return None
    tid = new_task(kind, email, source)
    auth_queue.put_nowait({"task_id": tid, "email": email, "kind": kind, "source": source, "group_ids": group_ids})
    return tid


# ---------------------------------------------------------------------------
# Monitor
# ---------------------------------------------------------------------------

LOG_LINE_RE = re.compile(r"^(20\d{2}-\d{2}-\d{2}T[\d:.]+\+\d{4}).*account_disabled_auth_error.*?\"account_id\":\s*(\d+)")


def scan_sub2api_log(since_ts):
    path = Path(SUB2API_LOG)
    if not path.exists():
        return []
    events = []
    size = path.stat().st_size
    with path.open("rb") as f:
        f.seek(max(0, size - 2_000_000))
        text = f.read().decode("utf-8", "replace")
    for line in text.splitlines():
        m = LOG_LINE_RE.search(line)
        if not m:
            continue
        try:
            ts = datetime.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S.%f%z")
        except ValueError:
            continue
        if since_ts and ts <= since_ts:
            continue
        events.append((int(m.group(2)), ts))
    return events


async def monitor_tick():
    flagged = {}
    rows = q_all(
        "SELECT id, credentials->>'email' AS email, status, "
        "coalesce(error_message,'') AS err, coalesce(temp_unschedulable_reason,'') AS temp "
        "FROM accounts WHERE deleted_at IS NULL AND platform='openai' AND type='oauth'"
    )
    for r in rows:
        text = f"{r['err']} {r['temp']}".lower()
        if r["status"] == "error" or any(p in text for p in AUTH_PATTERNS):
            flagged[r["id"]] = (r["email"], "db: " + (r["err"] or r["temp"] or r["status"])[:80])

    events = scan_sub2api_log(monitor_state["last_log_ts"])
    if events:
        monitor_state["last_log_ts"] = max(ts for _, ts in events)
    for account_id, _ts in events:
        if account_id in flagged:
            continue
        row = q_one("SELECT credentials->>'email' AS email FROM accounts WHERE id=%s", (account_id,))
        flagged[account_id] = (row["email"] if row else None, "log: account_disabled_auth_error")

    monitor_state["last_events"] = []
    for account_id, (email, reason) in flagged.items():
        if not email:
            continue
        entry = {"account_id": account_id, "email": email, "reason": reason}
        cred = vault_get(email)
        if not cred:
            entry["action"] = "跳过：凭证库无此账号"
        elif time.time() - reauth_cooldown.get(email.lower(), 0) < REAUTH_COOLDOWN:
            entry["action"] = "跳过：冷却中"
        else:
            tid = enqueue_reauth(email, source="监控")
            entry["action"] = f"已触发重新授权 {tid}" if tid else "已在队列中"
        monitor_state["last_events"].append(entry)
    monitor_state["last_run"] = datetime.now(timezone.utc).isoformat()


async def monitor_loop():
    await asyncio.sleep(10)
    monitor_state["last_log_ts"] = datetime.now(timezone.utc)
    while True:
        if monitor_state["enabled"]:
            try:
                await monitor_tick()
            except Exception as e:
                log.warning("monitor tick: %s", e)
        await asyncio.sleep(MONITOR_INTERVAL)


def _load_state():
    if STATE_PATH.exists():
        try:
            monitor_state["enabled"] = json.loads(STATE_PATH.read_text()).get("monitor_enabled", True)
        except Exception:
            pass


def _save_state():
    try:
        STATE_PATH.write_text(json.dumps({"monitor_enabled": monitor_state["enabled"]}))
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Import parsers
# ---------------------------------------------------------------------------

def parse_sub2api(payload, group_ids=None):
    if isinstance(payload, dict):
        accounts = payload.get("accounts") or []
    elif isinstance(payload, list):
        accounts = payload
    else:
        raise ValueError("无法识别的 sub2api json 结构")
    out = []
    for a in accounts:
        creds = dict(a.get("credentials") or {})
        email = creds.get("email") or (a.get("extra") or {}).get("email") or a.get("name") or ""
        email = email.strip()
        if not email or "@" not in email:
            out.append({"email": email or "(未知)", "ok": False, "msg": "缺少邮箱"})
            continue
        if not creds.get("access_token"):
            out.append({"email": email, "ok": False, "msg": "缺少 access_token"})
            continue
        creds["email"] = email
        exp = _iso_from_any(creds.get("expires_at"))
        if exp:
            creds["expires_at"] = exp
        extra = dict(a.get("extra") or {})
        extra.setdefault("email", email)
        if a.get("plan_type") and "plan_type" not in creds:
            creds["plan_type"] = a["plan_type"]
        account_id, action = upsert_account(email, creds, extra=extra, name=a.get("name") or email)
        set_account_groups(account_id, group_ids)
        out.append({"email": email, "ok": True, "msg": f"{action} (id {account_id})"})
    return out


def parse_cpa(payload, group_ids=None):
    items = payload if isinstance(payload, list) else [payload]
    out = []
    for d in items:
        email = (d.get("email") or "").strip()
        if not email or "@" not in email:
            out.append({"email": email or "(未知)", "ok": False, "msg": "缺少邮箱"})
            continue
        if not d.get("access_token"):
            out.append({"email": email, "ok": False, "msg": "缺少 access_token"})
            continue
        creds = {
            "access_token": d["access_token"],
            "refresh_token": d.get("refresh_token", ""),
            "id_token": d.get("id_token", ""),
            "chatgpt_account_id": d.get("account_id", ""),
            "email": email,
            "client_id": "app_EMoamEEZ73f0CkXaXp7hrann",
        }
        exp = _iso_from_any(d.get("expired"))
        if exp:
            creds["expires_at"] = exp
        account_id, action = upsert_account(email, creds, extra={"email": email, "imported_via": "cpa"})
        set_account_groups(account_id, group_ids)
        out.append({"email": email, "ok": True, "msg": f"{action} (id {account_id})"})
    return out


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------

@app.middleware("http")
async def setup_guard(request, call_next):
    path = request.url.path
    if path.startswith("/api/") and not path.startswith("/api/setup"):
        if not is_initialized():
            return JSONResponse({"needs_setup": True, "msg": "服务未初始化"}, status_code=428)
    return await call_next(request)


@app.on_event("startup")
async def startup():
    global auth_queue
    auth_queue = asyncio.Queue()
    _load_tasks()
    _load_state()
    asyncio.create_task(auth_worker())
    asyncio.create_task(monitor_loop())


# ---------------------------------------------------------------------------
# Setup / settings
# ---------------------------------------------------------------------------

def test_dsn(dsn):
    with psycopg2.connect(dsn, connect_timeout=6) as conn, conn.cursor() as cur:
        cur.execute("SELECT COUNT(*) FROM accounts WHERE deleted_at IS NULL")
        count = cur.fetchone()[0]
    return count


def docker_discover():
    """Find a local postgres container that looks like sub2api's DB."""
    import subprocess
    try:
        ps = subprocess.run(["docker", "ps", "--format", "{{.Names}}"],
                            capture_output=True, text=True, timeout=10)
    except FileNotFoundError:
        return None
    for name in ps.stdout.split():
        if "postgres" not in name.lower():
            continue
        try:
            env = subprocess.run(["docker", "exec", name, "env"],
                                 capture_output=True, text=True, timeout=10).stdout
            envd = dict(l.split("=", 1) for l in env.splitlines() if "=" in l)
            password = envd.get("POSTGRES_PASSWORD", "")
            if not password:
                continue
            ip = subprocess.run(
                ["docker", "inspect", name, "--format",
                 "{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}"],
                capture_output=True, text=True, timeout=10).stdout.strip()
            if not ip:
                continue
            user = envd.get("POSTGRES_USER", "sub2api")
            dbname = envd.get("POSTGRES_DB", "sub2api")
            dsn = f"host={ip} port=5432 dbname={dbname} user={user} password={password}"
            count = test_dsn(dsn)
            return {"container": name, "host": ip, "port": 5432, "dbname": dbname,
                    "user": user, "password": password, "dsn": dsn, "account_count": count}
        except Exception:
            continue
    return None


@app.get("/api/setup/state")
def api_setup_state():
    cfg = load_config()
    return {
        "initialized": is_initialized(),
        "dsn_masked": mask_dsn(current_dsn()),
        "proxy_masked": mask_proxy(current_proxy()),
        "proxy_set": bool(current_proxy()),
        "monitor_enabled": monitor_state["enabled"],
        "monitor_interval": MONITOR_INTERVAL,
        "sub2api_meta": (cfg.get("sub2api") or {}).get("meta") or {},
    }


@app.post("/api/setup/discover-docker")
def api_discover_docker():
    found = docker_discover()
    if not found:
        return JSONResponse({"ok": False, "msg": "本机没找到运行中的 sub2api Postgres 容器"}, status_code=404)
    return {"ok": True, **found}


@app.post("/api/setup/test-db")
def api_test_db(payload=Body(...)):
    dsn = (payload.get("dsn") or "").strip()
    if "•••" in dsn:
        old = current_dsn()
        m = re.search(r"password=(\S+)", old)
        if m:
            dsn = dsn.replace("password=••••••", f"password={m.group(1)}")
    if not dsn:
        return JSONResponse({"ok": False, "msg": "DSN 为空"}, status_code=400)
    try:
        count = test_dsn(dsn)
        return {"ok": True, "account_count": count, "dsn": dsn}
    except Exception as e:
        return JSONResponse({"ok": False, "msg": str(e)[:200]}, status_code=400)


def resolve_test_proxy(payload):
    """Empty input in settings means 'test the saved proxy', not direct."""
    if payload.get("use_current"):
        return current_proxy()
    return normalize_proxy(payload.get("proxy") or "")


@app.post("/api/setup/test-proxy")
async def api_test_proxy(payload=Body(...)):
    try:
        url = resolve_test_proxy(payload)
    except ValueError as e:
        return JSONResponse({"ok": False, "msg": str(e)}, status_code=400)
    if not url:
        return {"ok": True, "direct": True, "msg": "直连（不使用代理）"}
    try:
        t0 = time.time()
        async with httpx.AsyncClient(timeout=12, proxy=url) as c:
            r = await c.get("https://api.ipify.org")
            exit_ip = r.text.strip()
        latency = int((time.time() - t0) * 1000)
        return {"ok": True, "latency_ms": latency, "exit_ip": exit_ip, "normalized": url}
    except Exception as e:
        return JSONResponse({"ok": False, "msg": str(e)[:200]}, status_code=400)


@app.post("/api/setup/test-purity")
async def api_test_purity(payload=Body(...)):
    try:
        url = resolve_test_proxy(payload)
    except ValueError as e:
        return JSONResponse({"ok": False, "msg": str(e)}, status_code=400)
    try:
        async with httpx.AsyncClient(timeout=12, proxy=url or None) as c:
            exit_ip = (await c.get("https://api.ipify.org")).text.strip()
        async with httpx.AsyncClient(timeout=12) as c:
            r = await c.get(
                f"http://ip-api.com/json/{exit_ip}",
                params={"fields": "status,country,regionName,city,isp,org,as,proxy,hosting,query"},
            )
            info = r.json()
    except Exception as e:
        return JSONResponse({"ok": False, "msg": str(e)[:200]}, status_code=400)
    if info.get("status") != "success":
        return JSONResponse({"ok": False, "msg": "IP 信息查询失败"}, status_code=502)
    hosting = bool(info.get("hosting"))
    proxied = bool(info.get("proxy"))
    if hosting:
        verdict, level = "机房 IP", "bad"
        detail = "数据中心出口，Cloudflare 大概率在登录 POST 时拦截，不适合上号"
    elif proxied:
        verdict, level = "代理/VPN 标记", "warn"
        detail = "被 ip-api 标记为代理，可能触发额外验证，谨慎使用"
    else:
        verdict, level = "住宅 / 家庭宽带 IP", "good"
        detail = "未被标记为机房或代理，适合上号"
    return {
        "ok": True, "ip": exit_ip, "country": info.get("country", ""),
        "region": info.get("regionName", ""), "city": info.get("city", ""),
        "isp": info.get("isp", ""), "org": info.get("org", ""), "asn": info.get("as", ""),
        "hosting": hosting, "proxy_flag": proxied,
        "verdict": verdict, "level": level, "detail": detail,
    }


@app.post("/api/setup/save")
def api_setup_save(payload=Body(...)):
    cfg = load_config()
    if "dsn" in payload:
        dsn = (payload.get("dsn") or "").strip()
        if "•••" in dsn:
            m = re.search(r"password=(\S+)", current_dsn())
            if m:
                dsn = dsn.replace("password=••••••", f"password={m.group(1)}")
        if not dsn:
            return JSONResponse({"ok": False, "msg": "sub2api 数据库未配置"}, status_code=400)
        try:
            test_dsn(dsn)
        except Exception as e:
            return JSONResponse({"ok": False, "msg": f"数据库连不上：{str(e)[:150]}"}, status_code=400)
        cfg["sub2api"] = {"dsn": dsn, "meta": payload.get("meta") or (cfg.get("sub2api") or {}).get("meta") or {}}
    if "proxy" in payload:
        try:
            proxy_url = normalize_proxy(payload.get("proxy") or "")
        except ValueError as e:
            return JSONResponse({"ok": False, "msg": str(e)}, status_code=400)
        cfg["proxy"] = {"url": proxy_url}
    cfg["initialized"] = True
    save_config(cfg)
    return {"ok": True}


@app.get("/", response_class=FileResponse)
def index():
    return FileResponse(BASE / "static" / "index.html")


@app.get("/api/status")
async def api_status():
    out = {"db": False, "proxy": "", "chromium": False, "monitor": monitor_state["enabled"],
           "monitor_last_run": monitor_state["last_run"], "vault_count": len(vault_all())}
    try:
        q_one("SELECT 1 AS ok")
        out["db"] = True
    except Exception:
        pass
    proxy = current_proxy()
    if proxy:
        try:
            async with httpx.AsyncClient(timeout=6, proxy=proxy) as c:
                r = await c.get("https://api.ipify.org")
                out["proxy"] = r.text.strip()
        except Exception:
            out["proxy"] = ""
    else:
        out["proxy"] = "直连"
    cache = Path.home() / ".cache/ms-playwright"
    out["chromium"] = bool(cache.exists()) and (
        any(cache.glob("chromium-*/chrome-linux*/chrome"))
        or any(cache.glob("chromium-*/chrome-linux/chrome"))
    )
    return out


@app.get("/api/groups")
def api_groups():
    rows = q_all(
        "SELECT g.id, g.name, g.platform, COUNT(ag.account_id) AS account_count "
        "FROM groups g LEFT JOIN account_groups ag ON ag.group_id = g.id "
        "WHERE g.deleted_at IS NULL "
        "GROUP BY g.id, g.name, g.platform ORDER BY g.id"
    )
    return {"groups": rows}


@app.get("/api/accounts")
def api_accounts():
    rows = q_all(
        "SELECT a.id, a.name, a.status, a.schedulable, a.concurrency, a.priority, "
        "a.credentials->>'email' AS email, a.credentials->>'plan_type' AS plan, "
        "a.credentials->>'expires_at' AS expires_at, "
        "coalesce(a.error_message,'') AS error_message, "
        "coalesce(a.temp_unschedulable_reason,'') AS temp_reason, "
        "a.temp_unschedulable_until, a.last_used_at, a.updated_at, "
        "coalesce((a.extra->>'autoauth_managed')::boolean, false) AS managed, "
        "coalesce((SELECT json_agg(json_build_object('id', g.id, 'name', g.name) ORDER BY g.id) "
        "          FROM account_groups ag JOIN groups g ON g.id = ag.group_id "
        "          WHERE ag.account_id = a.id AND g.deleted_at IS NULL), '[]'::json) AS groups "
        "FROM accounts a WHERE a.deleted_at IS NULL AND a.platform='openai' AND a.type='oauth' "
        "ORDER BY a.id"
    )
    vault = vault_all()
    for r in rows:
        r["has_vault"] = bool((r.get("email") or "").lower() in vault)
        r["expires_at"] = str(r["expires_at"] or "")
        r["last_used_at"] = str(r["last_used_at"] or "")
        r["updated_at"] = str(r["updated_at"] or "")
        r["temp_unschedulable_until"] = str(r["temp_unschedulable_until"] or "")
    return {"accounts": rows}


@app.post("/api/accounts/{account_id}/reauth")
def api_reauth(account_id: int):
    row = q_one("SELECT credentials->>'email' AS email FROM accounts WHERE id=%s", (account_id,))
    if not row or not row["email"]:
        return JSONResponse({"ok": False, "msg": "账号不存在或无邮箱"}, status_code=404)
    if not vault_get(row["email"]):
        return JSONResponse({"ok": False, "msg": "凭证库中没有该账号的密码/2FA，请先在导入页添加"}, status_code=400)
    tid = enqueue_reauth(row["email"], source="手动")
    if not tid:
        return {"ok": False, "msg": "该账号已有进行中的授权任务"}
    return {"ok": True, "task_id": tid}


@app.post("/api/import/oauth")
def api_import_oauth(payload=Body(...)):
    items = payload.get("accounts") if isinstance(payload, dict) else payload
    group_ids = payload.get("group_ids") if isinstance(payload, dict) else None
    if not isinstance(items, list) or not items:
        return JSONResponse({"ok": False, "msg": "空列表"}, status_code=400)
    results = []
    for it in items:
        email = (it.get("email") or "").strip().lower()
        password = it.get("password") or ""
        totp = it.get("2fa") or it.get("totp_secret") or it.get("totp") or ""
        if not email or "@" not in email:
            results.append({"email": email or "(空)", "ok": False, "msg": "邮箱无效"})
            continue
        if not password or not totp:
            results.append({"email": email, "ok": False, "msg": "缺少密码或 2FA"})
            continue
        vault_set(email, password, totp)
        tid = enqueue_reauth(email, source="导入", kind="import", group_ids=group_ids)
        results.append({"email": email, "ok": True,
                        "msg": f"已入凭证库，授权任务 {tid}" if tid else "已入凭证库，授权任务进行中"})
    return {"results": results}


@app.post("/api/import/{kind}")
def api_import(kind: str, payload=Body(...)):
    group_ids = None
    data = payload
    if isinstance(payload, dict) and "data" in payload:
        data = payload["data"]
        group_ids = payload.get("group_ids")
    try:
        if kind == "sub2api":
            return {"results": parse_sub2api(data, group_ids)}
        if kind == "cpa":
            return {"results": parse_cpa(data, group_ids)}
    except ValueError as e:
        return JSONResponse({"ok": False, "msg": str(e)}, status_code=400)
    return JSONResponse({"ok": False, "msg": "未知导入类型"}, status_code=404)


@app.get("/api/vault")
def api_vault():
    data = vault_all()
    return {"items": [{"email": v["email"], "added_at": v.get("added_at", "")} for v in data.values()]}


@app.delete("/api/vault/{email}")
def api_vault_delete(email: str):
    return {"ok": vault_delete(email)}


@app.get("/api/tasks")
def api_tasks():
    ordered = [tasks[tid] for tid in reversed(task_order[-50:])]
    return {"tasks": ordered}


@app.get("/api/monitor")
def api_monitor():
    return monitor_state


@app.post("/api/monitor/toggle")
def api_monitor_toggle():
    monitor_state["enabled"] = not monitor_state["enabled"]
    _save_state()
    return {"enabled": monitor_state["enabled"]}


if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=int(os.getenv("AUTOAUTH_PORT", "8788")), log_level="warning")
