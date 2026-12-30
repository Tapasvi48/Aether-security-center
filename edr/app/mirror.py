"""Laptop -> VM sync: the EDR console on a VM shows the same data as the console on the laptop, read only.

Same pattern as the EASM console (easm/mirror.py), simpler: one gzip'd SQLite snapshot per push, nothing else.
Without any of the variables below the console works exactly as before (standalone, nothing is pushed or accepted).

  laptop   the normal console (CrowdStrike / Splunk syncs, uploads, every page). In its .env:
             EDR_MIRROR_URL=https://10.20.30.40:8765   the VM's EDR console as the laptop reaches it
             EDR_MIRROR_TOKEN=edm_...                  the token the VM accepts
             EDR_MIRROR_SECONDS=300                    how often to check for changes (minimum 30)
             EDR_MIRROR_CA=/certs/vm-ca.crt            optional: the CA (PEM) that signed the VM's HTTPS certificate
             EDR_MIRROR_INSECURE=1                     optional, first test only: do not verify that certificate
             EDR_MIRROR_NAME=SOC laptop                optional: the name the VM shows (default: the host name)
           A background thread pushes when the data changed, every EDR_MIRROR_SECONDS; POST /api/mirror/push-now
           (admin) or `python -m app.mirror --push-now` pushes at once.

  mirror   EDR_ROLE=mirror on the VM, with EDR_MIRROR_TOKEN = the token it accepts (or `python -m app.mirror
           --new-token` on the VM, which keeps only its SHA-256). It serves the UI and every read API. It runs no
           CrowdStrike / Splunk / Splunk MCP schedule, no AI warm-up, opens no outbound connection (only loopback), and
           refuses every data-changing API call with 403 {"detail": "mirror_read_only"}. Sign-in (portal sessions,
           logout, the portal's revoke) and the mirror endpoints stay open: those belong to the VM.

What travels: a consistent copy of the laptop's database made with SQLite's online backup API, then cleaned: any
session / portal ticket / auth table is dropped (they live in edr_auth.db, which never travels) and every stored
credential is blanked (CrowdStrike API client id and secret, Splunk / Splunk MCP tokens, Satellite, ServiceNow and
Tenable credentials, the SOAR key, the Seceon webhook token, VirusTotal / AI / MCP API keys). VACUUM, gzip, SHA-256.
The uploads folder (<data>/uploads) does not travel: it only holds files between an upload's preview and its commit;
everything a page shows is in the database.

On the VM the body is streamed to a temp file (size limit EDR_MIRROR_MAX_MB, default 4096), its SHA-256 checked,
unpacked, PRAGMA integrity_check run, the VM's own stored credentials copied in, the page size matched, then it is
applied into the live database with the backup API (one write transaction: readers see the old data until it
commits; no file is swapped under an open connection). The previous database is kept in <data>/mirror-backups/
(previous-1.db newest .. previous-3.db). Page caches are cleared (db.GEN moves on).

Protocol (Authorization: Bearer <EDR_MIRROR_TOKEN>):
  POST /api/mirror/hello      {source} -> {ok, role, last_snapshot_at, db_fingerprint}
  POST /api/mirror/snapshot   body = gzip(snapshot.db); headers X-Mirror-SHA256 (of the body), X-Mirror-Meta
                              (base64url JSON: source, hostname, created_at, fingerprint) -> {ok, applied_at, counts}
  GET  /api/mirror/status     (signed in) laptop: the last push; VM: the last snapshot and the banner text
  POST /api/mirror/push-now   (admin, laptop) push now in the background; {"force": true} even when unchanged
  POST /api/mirror/check      (admin, laptop) reach the VM and prove the token (hello), without pushing

Command line (from edr/, or `docker exec aether-edr python -m app.mirror ...`):
  --check       reach the VM and prove the token (laptop)
  --push-now    push one snapshot now and print the result (laptop); --force pushes even when unchanged
  --status      the last push (laptop) or the last received snapshot (VM)
  --new-token   on the VM without EDR_MIRROR_TOKEN: make and keep a token (printed once); elsewhere: print a fresh
                random token to put into EDR_MIRROR_TOKEN on both sides
"""
from __future__ import annotations

import base64
import gzip
import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

from fastapi import APIRouter, Body, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from . import config, db

AGENT_PATHS = {"/api/mirror/hello", "/api/mirror/snapshot"}
REQUIRED_TABLES = ("settings", "hosts", "lobs", "inventory_current")
AUTH_TABLES = ("sessions", "portal_users", "portal_jti", "auth_log", "edr_sessions")
# stored credentials: blanked in every snapshot, and the VM keeps its own values
SECRET_KEYS = set(config.SECRET_SETTINGS) | {
    "falcon_client_id", "falcon_client_secret", "soar_api_key", "seceon_webhook_token", "virustotal_api_key",
    "satellite_user", "satellite_token", "servicenow_user", "servicenow_token", "tenable_access_key", "tenable_secret_key",
    "splunk_token", "splunk_mcp_token", "mcp_api_key", "ai_api_key"}
_SECRET_RE = re.compile(r"(token|secret|password|passwd|api_key|apikey|access_key|client_id|credential)$", re.I)
REFUSAL = ("This console is a read-only copy of the laptop console. Make the change on the laptop; "
           "it reaches this copy with the next push.")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
SAFE = ("GET", "HEAD", "OPTIONS")

AFTER_APPLY = []          # callbacks after a snapshot is applied (main.py clears its response cache)
_PUSH_LOCK = threading.Lock()
_APPLY_LOCK = threading.Lock()
_RECEIVE_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_WAKE = threading.Event()
_RUN = {"thread": None, "running": False, "pushed_gen": None}


class MirrorError(Exception):
    """A push could not be made (not set up, VM unreachable, refused)."""


class BadSnapshot(Exception):
    """A pushed snapshot was refused before anything on the VM changed."""


# ------------------------------------------------------------------ settings (read on every call)
def _env(name, default=""):
    return (os.environ.get(name) or default).strip()


def is_mirror():
    return _env("EDR_ROLE").lower() == "mirror"


def role():
    return "mirror" if is_mirror() else "console"


def interval():
    try:
        return max(30, int(_env("EDR_MIRROR_SECONDS", "300")))
    except ValueError:
        return 300


def max_bytes():
    try:
        return int(float(_env("EDR_MIRROR_MAX_MB", "4096")) * 1024 * 1024)
    except ValueError:
        return 4096 * 1024 * 1024


def source_name():
    return _env("EDR_MIRROR_NAME")[:80] or socket.gethostname()


def refuses(method, path):
    """True on the VM for a request that would change data the laptop owns. Sign-in, logout, the portal's revoke and the
    mirror's own endpoints stay open."""
    if not is_mirror() or str(method).upper() in SAFE:
        return False
    path = str(path or "")
    return not (path.startswith("/api/auth/") or path in AGENT_PATHS)


def is_agent_path(method, path):
    """The bearer-token endpoints a laptop calls (the access middleware leaves them to this module)."""
    return str(method).upper() == "POST" and path in AGENT_PATHS


def data_dir():
    return Path(config.DB_PATH).parent


def is_secret_key(key):
    return key in SECRET_KEYS or bool(_SECRET_RE.search(key or ""))


# ------------------------------------------------------------------ outbound guard (mirror role)
_GUARD = {"orig": None}


def _allowed_addr(sock, address):
    if sock.family not in (socket.AF_INET, socket.AF_INET6):
        return True                                   # unix sockets etc.
    host = address[0] if isinstance(address, tuple) and address else ""
    import ipaddress
    try:
        return ipaddress.ip_address(str(host).split("%")[0]).is_loopback
    except ValueError:
        return str(host).lower() == "localhost"


def install_outbound_guard():
    """The VM copy opens no connection to anything but this machine (loopback): no CrowdStrike, Splunk, RDAP, AI..."""
    if _GUARD["orig"] is not None:
        return
    orig = (socket.socket.connect, socket.socket.connect_ex)

    def connect(self, address):
        if not _allowed_addr(self, address):
            raise ConnectionRefusedError(f"outbound connections are off on the read-only VM copy (EDR_ROLE=mirror): {address!r}")
        return orig[0](self, address)

    def connect_ex(self, address):
        if not _allowed_addr(self, address):
            return 111                                # ECONNREFUSED
        return orig[1](self, address)
    socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
    _GUARD["orig"] = orig


def remove_outbound_guard():
    if _GUARD["orig"] is not None:
        socket.socket.connect, socket.socket.connect_ex = _GUARD["orig"]
        _GUARD["orig"] = None


# ------------------------------------------------------------------ small helpers
def _load_json(path, default):
    try:
        with open(path) as fh:
            val = json.load(fh)
        return val if isinstance(val, type(default)) else default
    except (OSError, ValueError):
        return default


def _save_json(path, obj):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = f"{path}.{os.getpid()}.{threading.get_ident()}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(obj, fh, indent=1, default=str)
    os.replace(tmp, path)


def _sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def db_fingerprint(path):
    """SHA-256 of a database file with its change counters zeroed (header bytes 24-27 and 92-95), so two snapshots
    with the same content compare equal."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        head = bytearray(fh.read(100))
        if len(head) == 100:
            head[24:28] = b"\0\0\0\0"
            head[92:96] = b"\0\0\0\0"
        h.update(bytes(head))
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _iso():
    return db.now_iso()


def _tables(conn, schema="main"):
    return {r[0] for r in conn.execute(f"SELECT name FROM {schema}.sqlite_master WHERE type='table'")}


def _counts(path=None):
    out = {}
    try:
        c = sqlite3.connect(f"file:{path or config.DB_PATH}?mode=ro", uri=True, timeout=30)
        try:
            have = _tables(c)
            for t in ("hosts", "lobs", "inventory_current", "vuln_findings", "detections"):
                if t in have:
                    out[t] = c.execute(f"SELECT COUNT(*) FROM {t}").fetchone()[0]
        finally:
            c.close()
    except sqlite3.Error:
        pass
    return out


def _backup(src_path, dst_path, timeout=30):
    src = sqlite3.connect(src_path, timeout=timeout)
    try:
        dst = sqlite3.connect(dst_path, timeout=timeout)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()


# ================================================================== laptop side: build and push
def push_config():
    return {"url": _env("EDR_MIRROR_URL").rstrip("/"), "token": _env("EDR_MIRROR_TOKEN"), "ca_file": _env("EDR_MIRROR_CA"),
            "insecure": _env("EDR_MIRROR_INSECURE").lower() in ("1", "true", "yes", "on")}


def configured(cfg=None):
    if is_mirror():
        return False
    cfg = cfg or push_config()
    return bool(cfg["url"] and cfg["token"])


def _ssl_context(cfg):
    if not cfg["url"].lower().startswith("https"):
        return None
    ctx = ssl.create_default_context()
    if cfg["insecure"]:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif cfg["ca_file"]:
        try:
            ctx.load_verify_locations(cafile=cfg["ca_file"])
        except (OSError, ssl.SSLError) as exc:
            raise MirrorError(f"EDR_MIRROR_CA could not be read ({cfg['ca_file']}): {exc}")
    return ctx


def _request(cfg, path, body=None, data_file=None, headers=None, timeout=60):
    hdrs = {"Authorization": "Bearer " + cfg["token"], "User-Agent": "aether-edr-mirror/1", **(headers or {})}
    fh = None
    try:
        if data_file:
            fh = open(data_file, "rb")
            hdrs["Content-Type"] = "application/gzip"
            hdrs["Content-Length"] = str(os.path.getsize(data_file))
            data = fh
        else:
            data = json.dumps(body or {}).encode()
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(cfg["url"] + path, data=data, method="POST", headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context(cfg)) as resp:  # noqa: S310 - the VM set by the user
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()[:600].decode("utf-8", "replace")
            try:
                detail = json.loads(raw).get("detail") or raw
            except ValueError:
                detail = raw
            raise MirrorError(f"HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            reason = str(getattr(exc, "reason", exc))
            if "CERTIFICATE_VERIFY_FAILED" in reason:
                reason = "the VM's certificate is not trusted: set EDR_MIRROR_CA. " + reason[:120]
            elif "Tunnel connection failed" in reason or "407" in reason:
                reason = "a proxy from HTTPS_PROXY answered instead of the VM: add the VM's address to NO_PROXY. " + reason[:120]
            raise MirrorError(f"the VM could not be reached: {reason}") from exc
        except (TimeoutError, socket.timeout, ConnectionError) as exc:
            raise MirrorError(f"the VM could not be reached: {exc}") from exc
    finally:
        if fh:
            fh.close()


def clean_snapshot(path):
    """Remove from a snapshot copy everything that must not leave the laptop. Returns the integrity check result."""
    c = sqlite3.connect(path, isolation_level=None)
    try:
        c.execute("PRAGMA journal_mode=DELETE")
        have = _tables(c)
        for t in AUTH_TABLES:
            if t in have:
                c.execute(f'DROP TABLE "{t}"')
        if "sqlite_sequence" in have:
            c.execute(f"DELETE FROM sqlite_sequence WHERE name IN ({','.join('?' * len(AUTH_TABLES))})", AUTH_TABLES)
        if "settings" in have:
            keys = [r[0] for r in c.execute("SELECT key FROM settings") if is_secret_key(r[0])]
            if keys:
                c.execute(f"UPDATE settings SET value='' WHERE key IN ({','.join('?' * len(keys))})", keys)
            c.execute("DELETE FROM settings WHERE key='refresh_pending'")   # the laptop's own background job
        c.execute("VACUUM")
        return c.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        c.close()


def build_snapshot(folder):
    """Snapshot of this console's database in `folder`: -> (db file, gzip file, fingerprint)."""
    dbf = os.path.join(folder, "snapshot.db")
    _backup(str(config.DB_PATH), dbf)                 # online backup: consistent even while a sync writes
    check = clean_snapshot(dbf)
    if check != "ok":
        raise MirrorError(f"this console's database failed its integrity check: {str(check)[:200]}")
    gz = dbf + ".gz"
    with open(dbf, "rb") as src, gzip.open(gz, "wb", compresslevel=6) as out:
        shutil.copyfileobj(src, out, 1 << 20)
    return dbf, gz, db_fingerprint(dbf)


def _push_state_path():
    return data_dir() / "mirror-push.json"


def push_state():
    return _load_json(_push_state_path(), {})


def _save_push_state(upd):
    with _STATE_LOCK:
        st = push_state()
        st.update(upd)
        _save_json(_push_state_path(), st)
        return st


def push_once(force=False, log=print):
    """Push one snapshot to the VM; skipped ('unchanged') when the VM already holds exactly this data, unless `force`."""
    if is_mirror():
        raise MirrorError("this console is the read-only VM copy: it receives snapshots, it does not push them")
    cfg = push_config()
    if not configured(cfg):
        raise MirrorError("the push is not set up: EDR_MIRROR_URL and EDR_MIRROR_TOKEN")
    if not _PUSH_LOCK.acquire(blocking=False):
        return {**push_state(), "busy": True}
    _RUN["running"] = True
    gen = db.GEN[0]
    t0 = time.monotonic()
    tmp = None
    _save_push_state({"last_attempt_at": _iso(), "url": cfg["url"]})
    try:
        hello = _request(cfg, "/api/mirror/hello", {"source": source_name()}, timeout=30)
        tmp = tempfile.mkdtemp(prefix="mirror-out-", dir=str(data_dir()))
        dbf, gz, fp = build_snapshot(tmp)
        if not force and fp == hello.get("db_fingerprint"):
            _RUN["pushed_gen"] = gen
            log("mirror: the VM already shows this data; nothing sent")
            return _save_push_state({"last_result": "unchanged", "last_error": "", "last_checked_at": _iso(),
                                     "last_duration_s": round(time.monotonic() - t0, 1)})
        meta = {"source": source_name(), "hostname": socket.gethostname(), "created_at": _iso(), "fingerprint": fp,
                "db_size": os.path.getsize(dbf)}
        size = os.path.getsize(gz)
        res = _request(cfg, "/api/mirror/snapshot", data_file=gz, timeout=int(_env("EDR_MIRROR_UPLOAD_TIMEOUT", "3600")),
                       headers={"X-Mirror-SHA256": _sha_file(gz),
                                "X-Mirror-Meta": base64.urlsafe_b64encode(json.dumps(meta).encode()).decode()})
        _RUN["pushed_gen"] = gen
        st = _save_push_state({"last_result": "ok", "last_error": "", "last_push_at": _iso(), "last_checked_at": _iso(),
                               "last_size": size, "last_db_size": meta["db_size"], "counts": res.get("counts") or {},
                               "last_duration_s": round(time.monotonic() - t0, 1),
                               "pushes": int(push_state().get("pushes") or 0) + 1})
        log(f"mirror: pushed {size / 1048576:.1f} MB to {cfg['url']}")
        return st
    except Exception as exc:  # noqa: BLE001 - recorded in the status; the next round retries
        msg = str(exc)[:400]
        log(f"mirror: push failed, will retry: {msg}")
        return _save_push_state({"last_result": "failed", "last_error": msg, "last_failed_at": _iso(),
                                 "last_duration_s": round(time.monotonic() - t0, 1)})
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
        _RUN["running"] = False
        _PUSH_LOCK.release()


def _seconds_since(iso):
    from datetime import datetime, timezone
    try:
        then = datetime.strptime(iso, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return 1e12
    return (datetime.now(timezone.utc) - then).total_seconds()


def due():
    """Push when the interval passed and the data changed since the last push (or the last push did not succeed)."""
    st = push_state()
    if _seconds_since(st.get("last_attempt_at") or "") < interval():
        return False
    return _RUN["pushed_gen"] != db.GEN[0] or st.get("last_result") not in ("ok", "unchanged")


def wake():
    _WAKE.set()


def start():
    """The laptop's background push (server startup). Idles when EDR_MIRROR_URL / EDR_MIRROR_TOKEN are not set."""
    if is_mirror() or not configured() or (_RUN["thread"] and _RUN["thread"].is_alive()):
        return False
    tick = min(30, interval())

    def loop():
        while True:
            manual = _WAKE.wait(tick)
            _WAKE.clear()
            try:
                if configured() and (manual or due()):
                    push_once(log=lambda m: print("[mirror] " + m, flush=True))
            except Exception as exc:  # noqa: BLE001 - never let the loop die
                print(f"[mirror] {exc}", flush=True)
    th = threading.Thread(target=loop, daemon=True, name="edr-mirror-push")
    th.start()
    _RUN["thread"] = th
    return True


def next_push_at():
    """When the background push next looks for changes (it pushes only when the data changed or the last push failed)."""
    if not configured() or not (_RUN["thread"] and _RUN["thread"].is_alive()):
        return None
    from datetime import datetime, timedelta, timezone
    st = push_state()
    left = max(0.0, interval() - _seconds_since(st.get("last_attempt_at") or ""))
    return (datetime.now(timezone.utc) + timedelta(seconds=left)).strftime("%Y-%m-%dT%H:%M:%SZ")


def push_status():
    cfg = push_config()
    st = push_state()
    return {**st, "configured": configured(cfg), "url": cfg["url"], "running": _RUN["running"],
            "interval_s": interval(), "name": source_name(), "scheduler": bool(_RUN["thread"] and _RUN["thread"].is_alive()),
            "next_push_at": next_push_at(), "pending_changes": _RUN["pushed_gen"] != db.GEN[0],
            "insecure": cfg["insecure"], "ca_file": bool(cfg["ca_file"])}


def test_connection():
    cfg = push_config()
    if not (cfg["url"] and cfg["token"]):
        return {"ok": False, "message": "Set EDR_MIRROR_URL and EDR_MIRROR_TOKEN first."}
    try:
        res = _request(cfg, "/api/mirror/hello", {"source": source_name(), "test": True}, timeout=20)
    except Exception as exc:  # noqa: BLE001 - shown as is
        msg = str(exc)
        if "HTTP 401" in msg:
            msg = "The VM rejected the token (EDR_MIRROR_TOKEN must be the same on the laptop and the VM)."
        elif "HTTP 409" in msg:
            msg = "That console is not a read-only copy: start it with EDR_ROLE=mirror."
        return {"ok": False, "message": msg[:400]}
    last = res.get("last_snapshot_at")
    return {"ok": True, "message": f"Connected to the VM copy ({'last snapshot ' + last if last else 'no snapshot yet'})", "vm": res}


# ================================================================== VM side: receive and apply
def _vm_state_path():
    return data_dir() / "mirror-vm.json"


def vm_state():
    return _load_json(_vm_state_path(), {})


def _save_vm_state(upd):
    with _STATE_LOCK:
        st = vm_state()
        st.update(upd)
        _save_json(_vm_state_path(), st)
        return st


def token_source():
    if _env("EDR_MIRROR_TOKEN"):
        return "environment"
    return "console" if vm_state().get("token_sha256") else ""


def check_token(presented):
    presented = str(presented or "").strip()
    if not presented:
        return False
    env = _env("EDR_MIRROR_TOKEN")
    if env:
        return hmac.compare_digest(hashlib.sha256(presented.encode()).digest(), hashlib.sha256(env.encode()).digest())
    want = vm_state().get("token_sha256") or ""
    return bool(want) and hmac.compare_digest(hashlib.sha256(presented.encode()).hexdigest(), want)


def new_token():
    return "edm_" + secrets.token_urlsafe(32)


def store_new_token():
    """VM without EDR_MIRROR_TOKEN: a new accepted token (only its SHA-256 is kept in <data>/mirror-vm.json)."""
    if _env("EDR_MIRROR_TOKEN"):
        raise MirrorError("EDR_MIRROR_TOKEN is set on this VM; change it there")
    tok = new_token()
    _save_vm_state({"token_sha256": hashlib.sha256(tok.encode()).hexdigest(), "token_created_at": _iso()})
    return tok


def hello_info():
    st = vm_state()
    return {"ok": True, "role": role(), "last_snapshot_at": st.get("last_snapshot_at"), "source": st.get("source") or "",
            "db_fingerprint": st.get("db_fingerprint") or ""}


def _check_db(path):
    try:
        c = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        try:
            res = c.execute("PRAGMA integrity_check").fetchone()[0]
            have = _tables(c)
        finally:
            c.close()
    except sqlite3.DatabaseError as exc:
        raise BadSnapshot(f"the snapshot is not a readable database: {exc}") from exc
    if res != "ok":
        raise BadSnapshot(f"the snapshot failed its integrity check: {str(res)[:200]}")
    missing = [t for t in REQUIRED_TABLES if t not in have]
    if missing:
        raise BadSnapshot("the snapshot is not an Aether Security Center database (no " + ", ".join(missing) + ")")


def _prepare(staged):
    """Make the staged snapshot this VM's: no auth tables, the VM's own stored credentials, the live page size."""
    live = sqlite3.connect(str(config.DB_PATH), timeout=30)
    try:
        live_ps = live.execute("PRAGMA page_size").fetchone()[0]
    finally:
        live.close()
    c = sqlite3.connect(staged, isolation_level=None)
    try:
        c.execute("PRAGMA journal_mode=DELETE")
        have = _tables(c)
        for t in AUTH_TABLES:
            if t in have:
                c.execute(f'DROP TABLE "{t}"')
        c.execute("ATTACH DATABASE ? AS live", (str(config.DB_PATH),))
        if "settings" in have and "settings" in _tables(c, "live"):
            c.execute("BEGIN")
            keys = [r[0] for r in c.execute("SELECT key FROM main.settings UNION SELECT key FROM live.settings") if is_secret_key(r[0])]
            for k in keys:
                c.execute("DELETE FROM main.settings WHERE key=?", (k,))
                c.execute("INSERT INTO main.settings(key, value) SELECT key, value FROM live.settings WHERE key=?", (k,))
            c.execute("COMMIT")
        c.execute("DETACH DATABASE live")
        if c.execute("PRAGMA page_size").fetchone()[0] != live_ps:
            c.execute(f"PRAGMA page_size={int(live_ps)}")
        c.execute("VACUUM")
    finally:
        c.close()


def _restore_into(src_path, dst_path):
    """Copy a whole database into the live one with the backup API: one write transaction on the destination, so every
    other connection sees either the old or the new data, never a mix."""
    src = sqlite3.connect(src_path)
    dst = sqlite3.connect(dst_path, timeout=120)
    try:
        dst.execute("PRAGMA busy_timeout=120000")
        src.backup(dst)
        try:
            dst.execute("PRAGMA wal_checkpoint(PASSIVE)")
        except sqlite3.Error:
            pass
    finally:
        dst.close()
        src.close()


def _keep_previous():
    folder = data_dir() / "mirror-backups"
    folder.mkdir(parents=True, exist_ok=True)
    for i in (2, 1):                                  # previous-1 (newest) .. previous-3 (oldest)
        p = folder / f"previous-{i}.db"
        if p.exists():
            os.replace(p, folder / f"previous-{i + 1}.db")
    prev = folder / "previous-1.db"
    _backup(str(config.DB_PATH), str(prev))
    return str(prev)


def apply_snapshot(gz_path, meta=None, size=None):
    """Verify and apply one pushed snapshot (the caller checked its SHA-256). Nothing changes on the VM until the
    database passed its checks. -> {ok, applied_at, counts}"""
    meta = meta if isinstance(meta, dict) else {}
    inc = data_dir() / "mirror-incoming"
    inc.mkdir(parents=True, exist_ok=True)
    stage = tempfile.mkdtemp(prefix="stage-", dir=str(inc))
    t0 = time.monotonic()
    try:
        staged = os.path.join(stage, "snapshot.db")
        limit, n = max_bytes() * 8, 0
        try:
            with gzip.open(gz_path, "rb") as src, open(staged, "wb") as out:
                for chunk in iter(lambda: src.read(1 << 20), b""):
                    n += len(chunk)
                    if n > limit:
                        raise BadSnapshot("the unpacked snapshot is larger than allowed")
                    out.write(chunk)
        except (OSError, EOFError, gzip.BadGzipFile) as exc:
            raise BadSnapshot(f"the snapshot could not be unpacked: {exc}") from exc
        fp = db_fingerprint(staged)
        _check_db(staged)
        _prepare(staged)
        _check_db(staged)
        with _APPLY_LOCK:
            prev = _keep_previous()
            _restore_into(staged, str(config.DB_PATH))
            try:
                db._init_db()                         # a laptop on an older build: bring the schema to this one's
            except sqlite3.Error as exc:
                print(f"[mirror] schema update after the snapshot: {exc}", flush=True)
            db.bump_gen()
            db._MEMO.clear()
            for cb in AFTER_APPLY:
                try:
                    cb()
                except Exception:  # noqa: BLE001 - a cache that is not cleared only lags
                    pass
        counts = _counts()
        now = _iso()
        source = str(meta.get("source") or "")[:80]
        hist = ([{"at": now, "source": source, "bytes": size, "counts": counts}] + list(vm_state().get("history") or []))[:20]
        _save_vm_state({"last_snapshot_at": now, "snapshot_created_at": str(meta.get("created_at") or "")[:40],
                        "source": source, "source_hostname": str(meta.get("hostname") or "")[:120], "db_fingerprint": fp,
                        "last_size": size, "last_error": "", "counts": counts, "history": hist, "previous_copy": prev,
                        "last_apply_s": round(time.monotonic() - t0, 1)})
        return {"ok": True, "applied_at": now, "counts": counts}
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def receiver_status():
    st = vm_state()
    st.pop("token_sha256", None)
    return {**st, "role": role(), "token_source": token_source()}


def banner():
    st = vm_state()
    src = st.get("source") or "the laptop console"
    last = st.get("last_snapshot_at")
    text = f"Read-only copy of {src}, last updated {last}" if last else f"Read-only copy of {src}, no data received yet"
    return {"source": st.get("source") or "", "last_snapshot_at": last, "snapshot_created_at": st.get("snapshot_created_at"),
            "text": text}


# ================================================================== HTTP routes
router = APIRouter()


def _bearer(request):
    authz = request.headers.get("authorization", "")
    return authz[7:].strip() if authz.lower().startswith("bearer ") else ""


def _agent_guard(request):
    if not is_mirror():
        raise HTTPException(409, "This console is not a read-only copy (start it with EDR_ROLE=mirror)")
    if not token_source():
        raise HTTPException(401, "No mirror token is set on the VM yet (EDR_MIRROR_TOKEN, or python -m app.mirror --new-token)")
    if not check_token(_bearer(request)):
        raise HTTPException(401, "Invalid mirror token")


@router.post("/api/mirror/hello")
def mirror_hello(request: Request, data: dict = Body(default={})):
    _agent_guard(request)
    return hello_info()


@router.post("/api/mirror/snapshot")
async def mirror_snapshot(request: Request):
    """Receive one snapshot (gzip'd SQLite, streamed to disk), verify its SHA-256 and apply it."""
    _agent_guard(request)
    want = request.headers.get("x-mirror-sha256", "").strip().lower()
    if not _HEX64.match(want):
        raise HTTPException(400, "X-Mirror-SHA256 (the body's SHA-256) is required")
    try:
        raw = request.headers.get("x-mirror-meta", "")[:4000]
        meta = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)).decode("utf-8") or "{}")
    except (ValueError, UnicodeDecodeError):
        meta = {}
    limit = max_bytes()
    try:
        if int(request.headers.get("content-length") or 0) > limit:
            raise HTTPException(413, f"the snapshot is larger than EDR_MIRROR_MAX_MB ({limit // 1048576} MB)")
    except ValueError:
        pass
    if not _RECEIVE_LOCK.acquire(blocking=False):
        raise HTTPException(409, "Another snapshot is being applied; try again in a minute")
    path = None
    try:
        inc = data_dir() / "mirror-incoming"
        inc.mkdir(parents=True, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix="push-", suffix=".gz", dir=str(inc))
        h, size = hashlib.sha256(), 0
        with os.fdopen(fd, "wb") as fh:
            async for chunk in request.stream():
                if not chunk:
                    continue
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"the snapshot is larger than EDR_MIRROR_MAX_MB ({limit // 1048576} MB)")
                h.update(chunk)
                fh.write(chunk)
        if not hmac.compare_digest(h.hexdigest(), want):
            _save_vm_state({"last_error": "checksum mismatch (the upload was damaged or cut short)", "last_error_at": _iso()})
            raise HTTPException(400, "Checksum mismatch: the snapshot was damaged or cut short in transit; nothing was changed")
        try:
            return await run_in_threadpool(apply_snapshot, path, meta if isinstance(meta, dict) else {}, size)
        except BadSnapshot as exc:
            _save_vm_state({"last_error": str(exc)[:300], "last_error_at": _iso()})
            raise HTTPException(400, f"Snapshot refused, nothing was changed: {exc}")
        except Exception as exc:  # noqa: BLE001
            _save_vm_state({"last_error": str(exc)[:300], "last_error_at": _iso()})
            raise HTTPException(500, f"The snapshot could not be applied: {exc}")
    finally:
        _RECEIVE_LOCK.release()
        if path:
            try:
                os.remove(path)
            except OSError:
                pass


@router.get("/api/mirror/status")
def mirror_status():
    """VM: what it last received and the banner text. Laptop: the last push (never the token)."""
    if is_mirror():
        st = receiver_status()
        st.pop("history", None)
        return {"role": "mirror", "receiver": st, "banner": banner()}
    return {"role": "console", "push": push_status()}


def _admin_only(request):
    from . import auth  # auth imports this module: late import
    if auth.current_role(request) != "admin":
        raise HTTPException(403, "Only an Aether Security Center admin can push to or check the VM copy")


@router.post("/api/mirror/check")
def mirror_check(request: Request):
    """Laptop (admin): reach the VM and prove the token (the VM's hello), without pushing. Records the result."""
    _admin_only(request)
    if is_mirror():
        raise HTTPException(409, "This console is the read-only VM copy")
    res = test_connection()
    _save_push_state({"last_check_at": _iso(), "last_check_ok": bool(res.get("ok")), "last_check_message": res.get("message", "")[:400]})
    return res


@router.post("/api/mirror/push-now")
def mirror_push_now(request: Request, data: dict = Body(default={})):
    """Laptop (admin): push now, in the background; GET /api/mirror/status shows the result."""
    _admin_only(request)
    if is_mirror():
        raise HTTPException(409, "This console is the read-only VM copy; push from the laptop")
    if not configured():
        raise HTTPException(409, "Set EDR_MIRROR_URL and EDR_MIRROR_TOKEN on this console first")
    force = bool((data or {}).get("force")) if isinstance(data, dict) else False
    if not force and _RUN["thread"] and _RUN["thread"].is_alive():
        wake()
    else:
        threading.Thread(target=lambda: push_once(force=force, log=lambda m: print("[mirror] " + m, flush=True)),
                         daemon=True, name="edr-mirror-push-now").start()
    return {"ok": True, "running": True}


# ================================================================== command line
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if "--new-token" in argv:
        if is_mirror() and not _env("EDR_MIRROR_TOKEN"):
            try:
                tok = store_new_token()
            except MirrorError as exc:
                print(exc)
                return 1
            print("New mirror token for this VM (shown once; the old one stops working):\n" + tok)
            print("Put it on the laptop as EDR_MIRROR_TOKEN, then restart the laptop console.")
        else:
            print("A new random mirror token (put the same value in EDR_MIRROR_TOKEN on the laptop and on the VM):\n" + new_token())
        return 0
    if "--status" in argv:
        print(json.dumps(receiver_status() if is_mirror() else push_status(), indent=2, default=str))
        return 0
    if "--check" in argv:
        if is_mirror():
            print(f"This is the read-only VM copy. Token: {token_source() or 'not set'}. Last snapshot: "
                  f"{vm_state().get('last_snapshot_at') or 'none yet'}")
            return 0
        print(f"VM console: {push_config()['url'] or '(not set)'}")
        res = test_connection()
        print(("OK      : " if res["ok"] else "FAILED  : ") + res["message"])
        return 0 if res["ok"] else 1
    if "--push-now" in argv or "--force" in argv:
        if not Path(config.DB_PATH).exists():
            print(f"No database at {config.DB_PATH}")
            return 1
        try:
            st = push_once(force="--force" in argv)
        except MirrorError as exc:
            print(exc)
            return 1
        print(json.dumps({k: st.get(k) for k in ("last_result", "last_error", "last_push_at", "last_size", "counts",
                                                  "last_duration_s")}, indent=2, default=str))
        return 0 if st.get("last_result") in ("ok", "unchanged") else 1
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
