"""sub2api AutoAuth workbench.

Talks to sub2api's Postgres directly. Imports accounts from
sub2api.json / cpa.json / OAuth credential batches, stores OAuth
secrets in a local vault, and re-authorizes accounts automatically
when a 401-style auth failure shows up.

All /api/* routes require the X-AutoAuth-Token header. The token is
generated on first start and stored in data/config.json (mode 600).
"""

import asyncio
import contextlib
import ipaddress
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

import httpx
import psycopg2
import psycopg2.extras
import uvicorn
from fastapi import FastAPI, Body, Request
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from oauth_flow import OAuthFailed, run_oauth

BASE = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("AUTOAUTH_DATA", str(BASE / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
os.chmod(DATA_DIR, 0o700)
VAULT_PATH = Path(os.getenv("AUTOAUTH_VAULT", str(DATA_DIR / "vault.json")))
TASKS_PATH = DATA_DIR / "tasks.json"
STATE_PATH = DATA_DIR / "state.json"
CONFIG_PATH = Path(os.getenv("AUTOAUTH_CONFIG", str(DATA_DIR / "config.json")))
SUB2API_LOG = os.getenv("SUB2API_LOG", "/srv/sub2api/data/logs/sub2api.log")
MONITOR_INTERVAL = int(os.getenv("AUTOAUTH_MONITOR_INTERVAL", "60"))
REAUTH_COOLDOWN = int(os.getenv("AUTOAUTH_REAUTH_COOLDOWN", "600"))
QUEUE_MAX = 100

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
log = logging.getLogger("workbench")

app = FastAPI(title="sub2api AutoAuth", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=BASE / "static"), name="static")

AUTH_PATTERNS = (
    "401", "invalidated", "session has ended", "token revoked",
    "unauthorized", "invalid_grant", "refresh_token_reused",
    "authentication token", "signing in again",
)

VALID_CRED_KEYS = {
    "access_token", "refresh_token", "id_token", "expires_at", "email",
    "client_id", "chatgpt_account_id", "chatgpt_user_id", "organization_id",
    "plan_type", "subscription_expires_at", "token_type", "auth_mode",
}
VALID_EXTRA_KEYS = {"email", "sub", "autoauth_managed", "imported_via"}


# ---------------------------------------------------------------------------
# Small file helpers (atomic, 0600)
# ---------------------------------------------------------------------------

def write_private(path: Path, text: str) -> None:
    import tempfile
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=path.name + ".", suffix=".tmp")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(text)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ---------------------------------------------------------------------------
# Config
# ---------------------------------------------------------------------------

_config_corrupt = False
_ephemeral_token = None


def load_config():
    global _config_corrupt
    if CONFIG_PATH.exists():
        try:
            return json.loads(CONFIG_PATH.read_text())
        except Exception as e:
            if not _config_corrupt:
                log.error("config.json 解析失败（%s），为避免误覆盖，本次运行不再写入该文件", e)
            _config_corrupt = True
            return {}
    return {}


def save_config(cfg):
    if _config_corrupt:
        log.error("config.json 损坏，跳过写入（请手工修复后重启）")
        return
    write_private(CONFIG_PATH, json.dumps(cfg, indent=2, ensure_ascii=False))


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


def api_token():
    global _ephemeral_token
    cfg = load_config()
    tok = cfg.get("api_token")
    if not tok:
        tok = secrets.token_urlsafe(24)
        if _config_corrupt:
            _ephemeral_token = _ephemeral_token or tok
            log.error("config.json 损坏，本次使用临时 token（重启即变）。请修复 %s", CONFIG_PATH)
            return _ephemeral_token
        cfg["api_token"] = tok
        save_config(cfg)
        log.warning("AutoAuth API token 已生成并写入 %s（api_token 字段）", CONFIG_PATH)
    return tok


def mask_dsn(dsn):
    if not dsn:
        return ""
    if "://" in dsn:
        return re.sub(r"(://[^:/@]+:)[^@]+(@)", r"\1••••••\2", dsn)
    dsn = re.sub(r"password='(?:[^'\\]|\\.)*'", "password='••••••'", dsn)
    return re.sub(r"password=\S+", "password=••••••", dsn)


def parse_dsn_fields(dsn):
    """Parse libpq keyword DSN, single-quoted or bare values."""
    out = {}
    for m in re.finditer(r"(\w+)='((?:[^'\\]|\\.)*)'|(\w+)=(\S+)", dsn or ""):
        if m.group(1):
            out[m.group(1)] = m.group(2).replace("\\'", "'").replace("\\\\", "\\")
        else:
            out[m.group(3)] = m.group(4)
    return out


def mask_proxy(url):
    if not url:
        return ""
    m = re.match(r"^(\w+)://(?:([^:@/]+):([^@]*)@)?(.+)$", url)
    if not m:
        return "••••••"
    scheme, user, _pw, rest = m.groups()
    if user:
        return f"{scheme}://{user}:•••@{rest}"
    return f"{scheme}://{rest}"


def normalize_proxy(raw):
    """Accept ip:port / ip:port:user:pass / user:pass@ip:port / proto://... """
    raw = (raw or "").strip()
    if not raw:
        return ""
    if "://" in raw:
        scheme = raw.split("://", 1)[0].lower()
        if scheme not in ("http", "https", "socks5", "socks5h"):
            raise ValueError("代理协议只支持 http/https/socks5")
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


def quote_libpq(value):
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def compose_dsn(fields):
    f = fields or {}
    return (
        f"host={quote_libpq(f.get('host', ''))} "
        f"port={quote_libpq(f.get('port') or 5432)} "
        f"dbname={quote_libpq(f.get('name') or 'sub2api')} "
        f"user={quote_libpq(f.get('user') or 'sub2api')} "
        f"password={quote_libpq(f.get('pass') or '')}"
    )


def resolve_dsn_payload(payload):
    """DSN from explicit string, structured fields, or a discovery handle."""
    handle = (payload or {}).get("discover_handle")
    if handle:
        entry = _discovery_cache.get(handle)
        if entry and time.time() - entry["ts"] < 900:
            return entry["dsn"], entry.get("meta") or {}
        return None, {"error": "自动发现句柄已过期，请重新检测"}
    if isinstance(payload.get("db"), dict):
        fields = dict(payload["db"])
        if not fields.get("pass"):
            # empty password field = keep the saved one, but only when the
            # connection target is unchanged (otherwise we'd send the saved
            # password to an arbitrary host)
            old = parse_dsn_fields(current_dsn())
            same_target = (
                str(fields.get("host") or "") == str(old.get("host") or "")
                and str(fields.get("port") or 5432) == str(old.get("port") or 5432)
                and str(fields.get("name") or "sub2api") == str(old.get("dbname") or "")
                and str(fields.get("user") or "sub2api") == str(old.get("user") or "")
            )
            if same_target and old.get("password"):
                fields["pass"] = old["password"]
        return compose_dsn(fields), {}
    # Raw DSN is accepted as-is (the caller provides the full password).
    # Masked placeholders are never substituted on this path.
    dsn = (payload.get("dsn") or "").strip()
    return dsn, {}

# ---------------------------------------------------------------------------
# DB
# ---------------------------------------------------------------------------

def db():
    return psycopg2.connect(current_dsn(), connect_timeout=8)


def q_all(sql, args=()):
    with contextlib.closing(db()) as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(sql, args)
            rows = [dict(r) for r in cur.fetchall()]
        conn.commit()  # INSERT ... RETURNING goes through here; SELECTs commit harmlessly
        return rows


def q_one(sql, args=()):
    rows = q_all(sql, args)
    return rows[0] if rows else None


def q_exec(sql, args=()):
    with contextlib.closing(db()) as conn:
        with conn.cursor() as cur:
            cur.execute(sql, args)
        conn.commit()


def _iso_from_any(value):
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


def valid_group_ids(group_ids):
    if not group_ids:
        return []
    try:
        ids = [int(g) for g in group_ids][:20]
    except (TypeError, ValueError):
        return []
    rows = q_all(
        "SELECT id FROM groups WHERE deleted_at IS NULL AND platform='openai' AND id = ANY(%s)",
        (ids,),
    )
    return [r["id"] for r in rows]


def set_account_groups(account_id, group_ids, validated=False):
    if not account_id:
        return
    gids = group_ids if validated else valid_group_ids(group_ids)
    for gid in gids:
        try:
            q_exec(
                "INSERT INTO account_groups (account_id, group_id) VALUES (%s,%s) ON CONFLICT DO NOTHING",
                (account_id, gid),
            )
        except Exception as e:
            log.warning("set group %s on account %s: %s", gid, account_id, e)


def upsert_account(email, creds, extra=None, name=None):
    existing = q_one(
        "SELECT id, credentials, extra FROM accounts "
        "WHERE deleted_at IS NULL AND platform='openai' AND type='oauth' "
        "AND credentials->>'email' = %s LIMIT 1",
        (email,),
    )
    clean_creds = {k: v for k, v in creds.items() if k in VALID_CRED_KEYS}
    if extra:
        extra = {k: v for k, v in extra.items() if k in VALID_EXTRA_KEYS}
    name = str(name or email)[:100]
    if existing:
        merged = dict(existing["credentials"] or {})
        merged.update({k: v for k, v in clean_creds.items() if v not in (None, "")})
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
    row = q_one(
        "INSERT INTO accounts (name, platform, type, credentials, extra, concurrency, "
        "priority, status, schedulable) VALUES (%s,'openai','oauth',%s,%s,5,50,'active',true) "
        "RETURNING id",
        (name, json.dumps(clean_creds), json.dumps(extra or {})),
    )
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


_vault_lock = threading.Lock()


def vault_set(email, password, totp_secret):
    with _vault_lock:
        data = vault_all()
        data[email.strip().lower()] = {
            "email": email.strip(),
            "password": password,
            "totp_secret": totp_secret.strip().replace(" ", ""),
            "added_at": datetime.now(timezone.utc).isoformat(),
        }
        VAULT_PATH.parent.mkdir(parents=True, exist_ok=True)
        write_private(VAULT_PATH, json.dumps(data, indent=2, ensure_ascii=False))


def vault_delete(email):
    with _vault_lock:
        data = vault_all()
        if email.strip().lower() in data:
            del data[email.strip().lower()]
            write_private(VAULT_PATH, json.dumps(data, indent=2, ensure_ascii=False))
            return True
        return False


# ---------------------------------------------------------------------------
# Tasks
# ---------------------------------------------------------------------------

tasks = {}
task_order = []
auth_queue = None
reauth_cooldown = {}
fail_streak = {}
MAX_AUTO_FAILS = 8
monitor_state = {"enabled": True, "last_run": None, "last_events": [], "last_log_ts": None}
_discovery_cache = {}


def mark_account_dead(email, reason):
    """Permanent auth failure: pull the account out of scheduling and flag it
    so the monitor never retries it automatically."""
    row = q_one(
        "SELECT id, extra FROM accounts WHERE deleted_at IS NULL "
        "AND platform='openai' AND type='oauth' AND credentials->>'email'=%s LIMIT 1",
        (email,),
    )
    if not row:
        return
    extra = dict(row["extra"] or {})
    extra["autoauth_dead"] = True
    extra["autoauth_dead_reason"] = reason
    extra["autoauth_dead_at"] = datetime.now(timezone.utc).isoformat()
    q_exec(
        "UPDATE accounts SET status='error', schedulable=false, error_message=%s, "
        "extra=%s, updated_at=now() WHERE id=%s",
        (f"autoauth: {reason}", json.dumps(extra), row["id"]),
    )
    log.warning("account marked dead: %s (%s)", email, reason)


def clear_account_dead(email):
    q_exec(
        "UPDATE accounts SET extra = extra - 'autoauth_dead' - 'autoauth_dead_reason' "
        "- 'autoauth_dead_at', updated_at=now() "
        "WHERE deleted_at IS NULL AND platform='openai' AND type='oauth' "
        "AND credentials->>'email'=%s AND extra ? 'autoauth_dead'",
        (email,),
    )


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
        write_private(TASKS_PATH, json.dumps(keep, ensure_ascii=False, indent=1))
    except Exception:
        pass


def new_task(kind, email, source):
    if len(task_order) > 200:
        for old in task_order[:-200]:
            tasks.pop(old, None)
        del task_order[:-200]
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
            fail_streak.pop(email.lower(), None)
            log.info("reauth ok: %s -> account %s", email, account_id)
        except OAuthFailed as e:
            task_done(tid, False, e.reason)
            if e.permanent:
                mark_account_dead(email, e.reason)
                fail_streak.pop(email.lower(), None)
            else:
                fail_streak[email.lower()] = fail_streak.get(email.lower(), 0) + 1
            log.warning("reauth failed: %s: %s (permanent=%s)", email, e.reason, e.permanent)
        except Exception as e:
            log.warning("reauth failed: %s: %s", email, e)
            fail_streak[email.lower()] = fail_streak.get(email.lower(), 0) + 1
            task_done(tid, False, "授权流程异常（网络或页面结构变化），详情见服务端日志")
        finally:
            reauth_cooldown[email.lower()] = time.time()
            auth_queue.task_done()


def enqueue_reauth(email, source, kind="reauth", group_ids=None):
    email = email.strip().lower()
    for t in tasks.values():
        if t["email"].lower() == email and t["status"] == "running":
            return None
    tid = new_task(kind, email, source)
    try:
        auth_queue.put_nowait({"task_id": tid, "email": email, "kind": kind, "source": source, "group_ids": group_ids})
    except asyncio.QueueFull:
        task_done(tid, False, "队列已满")
        return None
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
        "coalesce(error_message,'') AS err, coalesce(temp_unschedulable_reason,'') AS temp, "
        "coalesce((extra->>'autoauth_dead')::boolean, false) AS dead "
        "FROM accounts WHERE deleted_at IS NULL AND platform='openai' AND type='oauth'"
    )
    for r in rows:
        if r["dead"]:
            continue
        text = f"{r['err']} {r['temp']}".lower()
        if r["status"] == "error" or any(p in text for p in AUTH_PATTERNS):
            flagged[r["id"]] = (r["email"], "db: " + (r["err"] or r["temp"] or r["status"])[:80])

    events = scan_sub2api_log(monitor_state["last_log_ts"])
    if events:
        monitor_state["last_log_ts"] = max(ts for _, ts in events)
    for account_id, _ts in events:
        if account_id in flagged:
            continue
        row = q_one(
            "SELECT credentials->>'email' AS email, "
            "coalesce((extra->>'autoauth_dead')::boolean, false) AS dead "
            "FROM accounts WHERE id=%s AND deleted_at IS NULL",
            (account_id,),
        )
        if row and row["dead"]:
            continue
        flagged[account_id] = (row["email"] if row else None, "log: account_disabled_auth_error")

    monitor_state["last_events"] = []
    for account_id, (email, reason) in flagged.items():
        if not email:
            continue
        entry = {"account_id": account_id, "email": email, "reason": reason}
        cred = vault_get(email)
        streak = fail_streak.get(email.lower(), 0)
        if not cred:
            entry["action"] = "跳过：凭证库无此账号"
        elif streak >= MAX_AUTO_FAILS:
            entry["action"] = f"跳过：已连续失败 {streak} 次，暂停自动重试（手动重新授权可解除）"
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
        if monitor_state["enabled"] and is_initialized():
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
        write_private(STATE_PATH, json.dumps({"monitor_enabled": monitor_state["enabled"]}))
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
    gids = valid_group_ids(group_ids)
    out = []
    for a in accounts[:200]:
        if not isinstance(a, dict):
            out.append({"email": "(未知)", "ok": False, "msg": "条目格式错误"})
            continue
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
        set_account_groups(account_id, gids, validated=True)
        out.append({"email": email, "ok": True, "msg": f"{action} (id {account_id})"})
    return out


def parse_cpa(payload, group_ids=None):
    items = payload if isinstance(payload, list) else [payload]
    gids = valid_group_ids(group_ids)
    out = []
    for d in items[:200]:
        if not isinstance(d, dict):
            out.append({"email": "(未知)", "ok": False, "msg": "条目格式错误"})
            continue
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
        set_account_groups(account_id, gids, validated=True)
        out.append({"email": email, "ok": True, "msg": f"{action} (id {account_id})"})
    return out


# ---------------------------------------------------------------------------
# Middleware & startup
# ---------------------------------------------------------------------------

@app.middleware("http")
async def guard(request: Request, call_next):
    path = request.url.path
    if path.startswith("/api/"):
        token = request.headers.get("X-AutoAuth-Token", "")
        if not secrets.compare_digest(token.encode("utf-8", "ignore"), api_token().encode()):
            return JSONResponse({"ok": False, "msg": "未授权：缺少或错误的 API token"}, status_code=401)
        if not is_initialized() and not path.startswith("/api/setup"):
            return JSONResponse({"needs_setup": True, "msg": "服务未初始化"}, status_code=428)
    response = await call_next(request)
    response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; connect-src 'self'"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.on_event("startup")
async def startup():
    global auth_queue
    auth_queue = asyncio.Queue(maxsize=QUEUE_MAX)
    _load_tasks()
    _load_state()
    api_token()
    asyncio.create_task(auth_worker())
    asyncio.create_task(monitor_loop())


# ---------------------------------------------------------------------------
# Setup / settings
# ---------------------------------------------------------------------------

def test_dsn(dsn):
    with contextlib.closing(psycopg2.connect(dsn, connect_timeout=6)) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM accounts WHERE deleted_at IS NULL")
            return cur.fetchone()[0]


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
                    "user": user, "dsn": dsn, "account_count": count}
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
    handle = secrets.token_urlsafe(12)
    _discovery_cache[handle] = {"dsn": found["dsn"], "ts": time.time(),
                                "meta": {"container": found["container"], "discovered": "docker"}}
    return {
        "ok": True, "handle": handle, "container": found["container"],
        "host": found["host"], "port": found["port"], "dbname": found["dbname"],
        "user": found["user"], "account_count": found["account_count"],
    }


@app.post("/api/setup/test-db")
def api_test_db(payload=Body(...)):
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    dsn, meta = resolve_dsn_payload(payload)
    if not dsn:
        return JSONResponse({"ok": False, "msg": meta.get("error") or "DSN 为空"}, status_code=400)
    try:
        count = test_dsn(dsn)
        return {"ok": True, "account_count": count}
    except Exception:
        return JSONResponse({"ok": False, "msg": "连接失败，请检查地址、端口、库名和凭据"}, status_code=400)


@app.post("/api/setup/test-proxy")
async def api_test_proxy(payload=Body(...)):
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    if payload.get("use_current"):
        url = current_proxy()
    else:
        try:
            url = normalize_proxy(payload.get("proxy") or "")
        except ValueError as e:
            return JSONResponse({"ok": False, "msg": str(e)}, status_code=400)
    if not url:
        return {"ok": True, "direct": True, "msg": "直连（不使用代理）"}
    try:
        t0 = time.time()
        async with httpx.AsyncClient(timeout=12, proxy=url) as c:
            r = await c.get("https://api.ipify.org")
            r.raise_for_status()
            exit_ip = r.text.strip()
        if not re.match(r"^[0-9a-fA-F:.%]{3,45}$", exit_ip):
            raise ValueError("bad exit ip")
        latency = int((time.time() - t0) * 1000)
        return {"ok": True, "latency_ms": latency, "exit_ip": exit_ip}
    except Exception:
        return JSONResponse({"ok": False, "msg": "代理连接失败"}, status_code=400)


HOSTING_KEYWORDS = (
    "amazon", "aws", "google", "microsoft", "azure", "oracle", "alibaba", "aliyun",
    "tencent", "digitalocean", "vultr", "hetzner", "linode", "akamai", "ovh",
    "contabo", "choopa", "datacamp", "leaseweb", "scaleway", "upcloud", "kamatera",
    "gcore", "ibm cloud", "huawei", "hostwinds", "rackspace", "equinix", "m247",
    "cloudflare", "fastly", "serverius", "worldstream", "online s.a.s", "ionos",
)


@app.post("/api/setup/test-purity")
async def api_test_purity(payload=Body(...)):
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    if payload.get("use_current"):
        url = current_proxy()
    else:
        try:
            url = normalize_proxy(payload.get("proxy") or "")
        except ValueError as e:
            return JSONResponse({"ok": False, "msg": str(e)}, status_code=400)
    try:
        async with httpx.AsyncClient(timeout=12, proxy=url or None) as c:
            r = await c.get("https://api.ipify.org")
            r.raise_for_status()
            exit_ip = r.text.strip()
        ipaddress.ip_address(exit_ip)
        async with httpx.AsyncClient(timeout=12) as c:
            r = await c.get(f"https://ipinfo.io/{exit_ip}/json")
            r.raise_for_status()
            info = r.json()
    except Exception:
        return JSONResponse({"ok": False, "msg": "纯度查询失败"}, status_code=400)
    org = str(info.get("org", ""))[:120]
    isp = str(info.get("company", {}).get("name", "") if isinstance(info.get("company"), dict) else "")[:120]
    hosting = any(k in org.lower() for k in HOSTING_KEYWORDS)
    if hosting:
        verdict, level = "机房 IP", "bad"
        detail = "数据中心出口，Cloudflare 大概率在登录 POST 时拦截，不适合上号"
    else:
        verdict, level = "住宅 / 家庭宽带 IP", "good"
        detail = "ASN 不属于已知机房/云厂商。免费数据源不含代理/VPN 标记检测，最终以实际上号结果为准"
    return {
        "ok": True, "ip": exit_ip, "country": str(info.get("country", ""))[:60],
        "region": str(info.get("region", ""))[:60], "city": str(info.get("city", ""))[:60],
        "isp": isp, "org": org, "asn": org.split(" ")[0] if org else "",
        "hosting": hosting, "proxy_flag": False,
        "verdict": verdict, "level": level, "detail": detail,
    }


@app.post("/api/setup/save")
def api_setup_save(payload=Body(...)):
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    cfg = load_config()
    if "dsn" in payload or "db" in payload or "discover_handle" in payload:
        dsn, meta = resolve_dsn_payload(payload)
        if not dsn:
            return JSONResponse({"ok": False, "msg": meta.get("error") or "sub2api 数据库未配置"}, status_code=400)
        try:
            test_dsn(dsn)
        except Exception:
            return JSONResponse({"ok": False, "msg": "数据库连不上，请检查配置"}, status_code=400)
        cfg["sub2api"] = {"dsn": dsn, "meta": meta or (cfg.get("sub2api") or {}).get("meta") or {}}
    if "proxy" in payload:
        try:
            proxy_url = normalize_proxy(payload.get("proxy") or "")
        except ValueError as e:
            return JSONResponse({"ok": False, "msg": str(e)}, status_code=400)
        cfg["proxy"] = {"url": proxy_url}
    cfg["initialized"] = True
    save_config(cfg)
    return {"ok": True}


# ---------------------------------------------------------------------------
# Pages & business API
# ---------------------------------------------------------------------------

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
    cache = Path(os.getenv("PLAYWRIGHT_BROWSERS_PATH", str(Path.home() / ".cache/ms-playwright")))
    out["chromium"] = bool(cache.exists()) and any(cache.glob("chromium-*/chrome-linux*/chrome"))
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
        "coalesce((a.extra->>'autoauth_dead')::boolean, false) AS dead, "
        "coalesce(a.extra->>'autoauth_dead_reason','') AS dead_reason, "
        "coalesce((SELECT json_agg(json_build_object('id', g.id, 'name', g.name) ORDER BY g.id) "
        "          FROM account_groups ag JOIN groups g ON g.id = ag.group_id "
        "          WHERE ag.account_id = a.id AND g.deleted_at IS NULL), '[]'::json) AS groups "
        "FROM accounts a WHERE a.deleted_at IS NULL AND a.platform='openai' AND a.type='oauth' "
        "ORDER BY a.id"
    )
    vault = vault_all()
    for r in rows:
        r["has_vault"] = bool((r.get("email") or "").lower() in vault)
        for k in ("expires_at", "last_used_at", "updated_at", "temp_unschedulable_until"):
            r[k] = str(r[k] or "")
    return {"accounts": rows}


@app.post("/api/accounts/{account_id}/reauth")
def api_reauth(account_id: int):
    row = q_one("SELECT credentials->>'email' AS email FROM accounts WHERE id=%s", (account_id,))
    if not row or not row["email"]:
        return JSONResponse({"ok": False, "msg": "账号不存在或无邮箱"}, status_code=404)
    if not vault_get(row["email"]):
        return JSONResponse({"ok": False, "msg": "凭证库中没有该账号的密码/2FA，请先在导入页添加"}, status_code=400)
    email = row["email"]
    clear_account_dead(email)
    fail_streak.pop(email.lower(), None)
    tid = enqueue_reauth(email, source="手动")
    if not tid:
        return {"ok": False, "msg": "该账号已有进行中的授权任务或队列已满"}
    return {"ok": True, "task_id": tid}


@app.post("/api/import/oauth")
def api_import_oauth(payload=Body(...)):
    if not isinstance(payload, dict):
        return JSONResponse({"ok": False, "msg": "请求格式错误"}, status_code=400)
    items = payload.get("accounts")
    group_ids = valid_group_ids(payload.get("group_ids"))
    if not isinstance(items, list) or not items:
        return JSONResponse({"ok": False, "msg": "空列表"}, status_code=400)
    results = []
    for it in items[:50]:
        if not isinstance(it, dict):
            results.append({"email": "(未知)", "ok": False, "msg": "条目格式错误"})
            continue
        email = (it.get("email") or "").strip().lower()
        password = it.get("password") or ""
        totp = it.get("2fa") or it.get("totp_secret") or it.get("totp") or ""
        if not email or "@" not in email or len(email) > 254:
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
