"""Laptop -> VM mirror: the console on the VM shows the same state as the console on the laptop, and does nothing else.

One image (tapasvi11qwe/aether-scan), two roles:

  laptop   the normal role: the full console and every scan tool. It pushes a snapshot of its whole state to the VM:
           after each finished scan, every EASM_MIRROR_SECONDS (300) when something changed, and on "Push now"
           (Administration -> Central console sync). Set on the laptop, in .env next to docker-compose.yml:
             EASM_MIRROR_URL=https://10.20.30.40         the VM console, reached over the VPN
             EASM_MIRROR_TOKEN=aem_...                   the VM's mirror token
             EASM_MIRROR_CA=/certs/vm-console-ca.crt     optional: the CA that signed the VM's HTTPS certificate
             EASM_MIRROR_INSECURE=1                      optional, first test only: do not verify that certificate
           (or the same fields on the sync page; environment variables, when URL and token are both set, win).

  mirror   EASM_ROLE=mirror, on the air-gapped VM. It serves the UI and the read APIs: no scheduler, no scans, no scan
           tool is started, no outside lookup (it behaves as EASM_OFFLINE=1). Every write that would change scan data
           is refused with 403 "mirror_read_only". Sign-in, users, password changes, single sign-on and the mirror
           token still work: those belong to the VM. EASM_MIRROR_TOKEN on the VM is the token it accepts (or make one
           with `python -m easm.mirror --new-token`, or the "New mirror token" button on the sync page).

What travels (one tar.gz per push, streamed, SHA-256 checked):
  snapshot.db    a consistent copy of the laptop's SQLite database made with SQLite's online backup API (never a copy of
                 the live file), then cleaned on the laptop: sign-in sessions, single sign-on state and the audit log are
                 removed, stored credentials (API keys, webhook URLs, tokens) are blanked, the laptop's users are left
                 out unless the VM asks for them
  cache.db       the passive-lookup cache (RDAP, routing, reputation answers) the pages read, so the VM shows them too
  media/...      screenshots, page snapshots and mirrored pages: only the files the VM does not already hold (a
                 manifest of SHA-256s decides); files gone from the laptop are removed on the VM

On the VM a push is written to a temp file, its checksum verified, the database checked with PRAGMA integrity_check,
then the VM's own users, sessions, audit log and single sign-on settings are copied into it and it is applied with the
backup API into the live database (one transaction: readers see the old state until it commits, then the new one; no
file is swapped under an open connection). The previous database is kept in <data>/mirror-backups/.
EASM_MIRROR_USERS=laptop on the VM takes the laptop's user accounts instead of keeping its own (everyone signed in on
the VM is signed out on the next push).

Protocol, bearer EASM_MIRROR_TOKEN:
  POST /api/easm/mirror/hello      -> {role, take_users, last_snapshot_at, db_fingerprint, cache_fingerprint}
  POST /api/easm/mirror/plan       {manifest: {rel: {size, sha256}}} -> {need: [rel, ...], delete: n}
  POST /api/easm/mirror/snapshot   body = the tar.gz, header X-Mirror-SHA256 -> {ok, applied_at, counts, media}

Command line (inside the container: docker exec aether-easm python -m easm.mirror ...):
  --check        reach the VM and prove the token (laptop)
  --push-now     push one snapshot now and print the result (laptop)
  --status       what the last push / the last received snapshot was
  --new-token    make a mirror token on the VM and print it once (VM, when EASM_MIRROR_TOKEN is not set)
"""
from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

from fastapi import APIRouter, Body, HTTPException, Request
from starlette.concurrency import run_in_threadpool

from . import db

MEDIA_DIRS = ("screenshots", "snapshots", "mirror")
VM_LOCAL_TABLES = ("users", "sessions", "audit_log", "sso_state", "portal_jti")   # portal_jti: used Aether Portal tickets
REQUIRED_TABLES = ("targets", "scans", "hosts", "ports", "vulns", "settings")
INTERVAL = max(30, int(os.environ.get("EASM_MIRROR_SECONDS") or 300))
TICK = min(30, INTERVAL)
MAX_BUNDLE = int(float(os.environ.get("EASM_MIRROR_MAX_MB") or 4096) * 1024 * 1024)
UPLOAD_TIMEOUT = int(os.environ.get("EASM_MIRROR_UPLOAD_TIMEOUT") or 3600)
REFUSAL = ("This console is a read-only mirror of the laptop console. Make the change on the laptop; "
           "it reaches this mirror with the next push.")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")
_AGENT_PATHS = {"/api/easm/mirror/hello", "/api/easm/mirror/plan", "/api/easm/mirror/snapshot"}
_MIRROR_WRITE_OK = _AGENT_PATHS | {"/api/easm/mirror/token"}

AFTER_SWAP = []          # callbacks run after a snapshot is applied (server.py clears its in-process caches)
_PUSH_LOCK = threading.Lock()
_APPLY_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_WAKE = threading.Event()
_RUN = {"thread": None, "running": False}
_HASHES = {}             # laptop: rel path -> (size, mtime_ns, sha256), so an unchanged screenshot is hashed once


class MirrorError(Exception):
    """A push could not be made (not set up, VM unreachable, refused)."""


class BadBundle(Exception):
    """A pushed snapshot was refused before anything on the VM changed."""


# ------------------------------------------------------------------ role
def is_mirror():
    return os.environ.get("EASM_ROLE", "").strip().lower() == "mirror"


def role():
    return "mirror" if is_mirror() else "console"


def refuses(method, path):
    """True when this console is a mirror and the request would change something the laptop owns. Sign-in, users,
    password changes, single sign-on and the mirror's own endpoints stay open."""
    if not is_mirror() or str(method).upper() in ("GET", "HEAD", "OPTIONS"):
        return False
    path = str(path or "")
    if path.startswith("/api/easm/auth/") or path in _MIRROR_WRITE_OK:
        return False
    return True


def is_agent_path(method, path):
    """The token-authenticated endpoints a laptop calls (the auth middleware leaves them to this module)."""
    return str(method).upper() == "POST" and path in _AGENT_PATHS


def data_dir():
    return os.path.dirname(os.path.abspath(db.DB_PATH))


def cache_path():
    return os.path.join(data_dir(), "intel_cache.db")


def version():
    try:
        with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "IMAGE_VERSION")) as fh:
            return fh.read().strip() or "dev"
    except OSError:
        return "dev"


def source_name():
    return (os.environ.get("EASM_MIRROR_NAME") or "").strip()[:80] or socket.gethostname()


# ------------------------------------------------------------------ small file helpers
def _load_json(path, default):
    try:
        with open(path) as fh:
            val = json.load(fh)
        return val if isinstance(val, type(default)) else default
    except (OSError, ValueError):
        return default


def _save_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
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
    with the same content compare equal even when the source was written to in between."""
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


def safe_rel(rel):
    """A media path as it travels: '<screenshots|snapshots|mirror>/<name>[/...]', forward slashes, nothing that climbs."""
    if not isinstance(rel, str) or not rel or len(rel) > 400 or "\\" in rel or "\0" in rel or rel.startswith("/"):
        return False
    parts = rel.split("/")
    return len(parts) >= 2 and parts[0] in MEDIA_DIRS and all(p not in ("", ".", "..") for p in parts)


def _walk_media(base):
    for kind in MEDIA_DIRS:
        root = os.path.join(base, kind)
        if not os.path.isdir(root):
            continue
        for folder, dirs, files in os.walk(root, followlinks=False):
            dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(folder, d))]
            for name in files:
                full = os.path.join(folder, name)
                if os.path.islink(full) or not os.path.isfile(full) or name.endswith(".tmp"):
                    continue
                rel = os.path.relpath(full, base).replace(os.sep, "/")
                if safe_rel(rel):
                    yield rel, full


def media_manifest(base=None):
    """{rel: {size, sha256}} of every screenshot / page snapshot / mirrored page under the data folder."""
    base = base or data_dir()
    out = {}
    for rel, full in _walk_media(base):
        try:
            st = os.stat(full)
        except OSError:
            continue
        hit = _HASHES.get(rel)
        if hit and hit[0] == st.st_size and hit[1] == st.st_mtime_ns:
            sha = hit[2]
        else:
            try:
                sha = _sha_file(full)
            except OSError:
                continue
            _HASHES[rel] = (st.st_size, st.st_mtime_ns, sha)
        out[rel] = {"size": st.st_size, "sha256": sha}
    return out


def _counts(path=None):
    c = sqlite3.connect(path or db.DB_PATH, timeout=30)
    try:
        q = lambda sql: (c.execute(sql).fetchone() or [0])[0]   # noqa: E731
        return {"hosts": q("SELECT COUNT(*) FROM hosts"), "hosts_up": q("SELECT COUNT(*) FROM hosts WHERE up=1"),
                "open_ports": q("SELECT COUNT(*) FROM ports WHERE state='open'"),
                "open_findings": q("SELECT COUNT(*) FROM vulns WHERE status IN ('open','in-progress')"),
                "scans": q("SELECT COUNT(*) FROM scans"), "seeds": q("SELECT COUNT(*) FROM targets")}
    except sqlite3.Error:
        return {}
    finally:
        c.close()


# ================================================================== laptop side: build and push
def env_locked():
    return bool(os.environ.get("EASM_MIRROR_URL", "").strip() and os.environ.get("EASM_MIRROR_TOKEN", "").strip())


def config():
    """The push settings in force: EASM_MIRROR_URL + EASM_MIRROR_TOKEN when both are set, else the console's own
    settings (sync page). -> {enabled, url, token, ca_pem, ca_file, insecure, source}"""
    if env_locked():
        return {"enabled": True, "url": os.environ["EASM_MIRROR_URL"].strip().rstrip("/"),
                "token": os.environ["EASM_MIRROR_TOKEN"].strip(), "ca_pem": "",
                "ca_file": os.environ.get("EASM_MIRROR_CA", "").strip(),
                "insecure": os.environ.get("EASM_MIRROR_INSECURE", "").strip().lower() in ("1", "true", "yes"),
                "source": "environment"}
    s = db.get_settings()
    return {"enabled": s.get("vm_mirror_enabled") == "1", "url": str(s.get("vm_mirror_url") or "").strip().rstrip("/"),
            "token": str(s.get("vm_mirror_token") or "").strip(), "ca_pem": str(s.get("vm_mirror_ca_pem") or ""),
            "ca_file": "", "insecure": s.get("vm_mirror_insecure") == "1", "source": "settings"}


def configured(cfg=None):
    if is_mirror():
        return False
    cfg = cfg or config()
    return bool(cfg["enabled"] and cfg["url"] and cfg["token"])


def _ssl_context(cfg):
    if not cfg["url"].lower().startswith("https"):
        return None
    ctx = ssl.create_default_context()
    if cfg.get("insecure"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    from . import nettrust
    ders = []
    if cfg.get("ca_pem"):
        ders = nettrust.certs_from_bytes(cfg["ca_pem"].encode())
        if not ders:
            raise MirrorError("the VM's CA certificate (sync page) could not be read")
    elif cfg.get("ca_file"):
        ders, errors = nettrust.load_extra_cas(cfg["ca_file"])
        if not ders:
            raise MirrorError("EASM_MIRROR_CA: no certificate could be read (" + "; ".join(errors)[:200] + ")")
    for der in ders:
        ctx.load_verify_locations(cadata=ssl.DER_cert_to_PEM_cert(der))
    return ctx


def _request(cfg, path, body=None, data_file=None, headers=None, timeout=60):
    hdrs = {"Authorization": "Bearer " + cfg["token"], "User-Agent": f"aether-mirror/{version()}", **(headers or {})}
    fh = None
    try:
        if data_file:
            fh = open(data_file, "rb")
            hdrs["Content-Type"] = "application/octet-stream"
            hdrs["Content-Length"] = str(os.path.getsize(data_file))
            data = fh                                  # http.client streams a file body in blocks
        else:
            data = json.dumps(body or {}).encode()
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(cfg["url"] + path, data=data, method="POST", headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context(cfg)) as resp:  # noqa: S310 - the VM the user set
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
                reason = ("the VM's certificate is not trusted: set EASM_MIRROR_CA (or upload the CA on the sync page). "
                          + reason[:120])
            elif "Tunnel connection failed" in reason or "407" in reason:
                reason = ("a proxy from HTTPS_PROXY answered instead of the VM: add the VM's address to NO_PROXY. "
                          + reason[:120])
            raise MirrorError(f"the VM could not be reached: {reason}") from exc
        except (TimeoutError, socket.timeout, ConnectionError) as exc:
            raise MirrorError(f"the VM could not be reached: {exc}") from exc
    finally:
        if fh:
            fh.close()


def build_db_snapshot(dest, include_users=False):
    """A consistent copy of this console's database at `dest`, cleaned of what must not leave the laptop. Returns the
    integrity check result ('ok')."""
    src = sqlite3.connect(db.DB_PATH, timeout=30)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)          # online backup: consistent even while a scan writes
        finally:
            dst.close()
    finally:
        src.close()
    c = sqlite3.connect(dest, isolation_level=None)
    try:
        c.execute("PRAGMA journal_mode=DELETE")
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        cleared = [t for t in ("sessions", "sso_state", "audit_log", "portal_jti") + (() if include_users else ("users",)) if t in tables]
        for t in cleared:
            c.execute(f"DELETE FROM {t}")
        if "sqlite_sequence" in tables and cleared:
            # an AUTOINCREMENT counter (every sign-in writes an audit row) is not a change of the console's state
            c.execute(f"DELETE FROM sqlite_sequence WHERE name IN ({','.join('?' * len(cleared))})", cleared)
        if "settings" in tables:
            secret = sorted(set(db.SECRET_SETTINGS) | {"vm_mirror_token", "sync_token"})
            c.execute(f"UPDATE settings SET value='' WHERE key IN ({','.join('?' * len(secret))})", secret)
            # the VM keeps its own single sign-on; the laptop's push settings mean nothing there
            c.execute(r"DELETE FROM settings WHERE key LIKE 'sso\_%' ESCAPE '\' OR key LIKE 'vm\_mirror\_%' ESCAPE '\'")
            c.execute("UPDATE settings SET value='' WHERE key='console_db'")
        if "pentest_campaigns" in tables:
            c.execute("UPDATE pentest_campaigns SET access_key='' WHERE COALESCE(access_key,'')<>''")
        c.execute("VACUUM")
        return c.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        c.close()


def _copy_cache(dest):
    """A consistent copy of the passive-lookup cache, or None when this console has none."""
    path = cache_path()
    if not os.path.isfile(path):
        return None
    src = sqlite3.connect(path, timeout=10)
    try:
        dst = sqlite3.connect(dest)
        try:
            src.backup(dst)
            if _has_table(dst, "kv"):
                dst.execute("DELETE FROM kv WHERE exp < ?", (time.time(),))   # expired answers are never read
                dst.commit()
            dst.execute("VACUUM")
        finally:
            dst.close()
    except sqlite3.Error:
        return None
    finally:
        src.close()
    return dest


def _has_table(conn, name):
    return bool(conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone())


def build_bundle(path, meta, db_file, cache_file, media_rels, base=None):
    base = base or data_dir()
    raw = json.dumps(meta).encode()
    with tarfile.open(path, "w:gz", compresslevel=6) as tf:
        info = tarfile.TarInfo("manifest.json")
        info.size, info.mtime = len(raw), int(time.time())
        tf.addfile(info, io.BytesIO(raw))
        tf.add(db_file, arcname="snapshot.db", recursive=False)
        if cache_file:
            tf.add(cache_file, arcname="cache.db", recursive=False)
        for rel in media_rels:
            full = os.path.join(base, *rel.split("/"))
            if os.path.isfile(full) and not os.path.islink(full):
                tf.add(full, arcname="media/" + rel, recursive=False)
    return path


def _push_state_path():
    return os.path.join(data_dir(), "mirror-push.json")


def push_state():
    return _load_json(_push_state_path(), {})


def _save_push_state(upd):
    with _STATE_LOCK:
        st = push_state()
        st.update(upd)
        _save_json(_push_state_path(), st)
        return st


def push_once(force=False, log=print):
    """Push one snapshot to the VM. Skipped (result 'unchanged') when the VM already holds exactly this state, unless
    `force`. -> the push state ({last_result, last_error, last_size, ...})."""
    if is_mirror():
        raise MirrorError("this console is the mirror: it receives snapshots, it does not push them")
    cfg = config()
    if not configured(cfg):
        raise MirrorError("The mirror push is not set up: EASM_MIRROR_URL and EASM_MIRROR_TOKEN, or the sync page")
    if not _PUSH_LOCK.acquire(blocking=False):
        return {**push_state(), "busy": True}
    _RUN["running"] = True
    t0 = time.monotonic()
    tmp = None
    _save_push_state({"last_attempt_at": db.iso(), "url": cfg["url"]})
    try:
        hello = _request(cfg, "/api/easm/mirror/hello", {"source": source_name(), "version": version()}, timeout=30)
        include_users = bool(hello.get("take_users"))
        manifest = media_manifest()
        plan = _request(cfg, "/api/easm/mirror/plan", {"manifest": manifest}, timeout=120)
        need = [r for r in (plan.get("need") or []) if r in manifest]
        tmp = tempfile.mkdtemp(prefix="mirror-out-", dir=data_dir())
        dbf = os.path.join(tmp, "snapshot.db")
        check = build_db_snapshot(dbf, include_users)
        if check != "ok":
            raise MirrorError(f"this console's database failed its integrity check: {str(check)[:200]}")
        fp = db_fingerprint(dbf)
        cachef = _copy_cache(os.path.join(tmp, "cache.db"))
        cfp = db_fingerprint(cachef) if cachef else ""
        if (not force and fp == hello.get("db_fingerprint") and cfp == (hello.get("cache_fingerprint") or "")
                and not need and not plan.get("delete")):
            log("mirror: the VM already shows this state; nothing sent")
            return _save_push_state({"last_result": "unchanged", "last_error": "", "last_checked_at": db.iso(),
                                     "last_duration_s": round(time.monotonic() - t0, 1)})
        meta = {"format": 1, "source": {"name": source_name(), "hostname": socket.gethostname(), "version": version()},
                "data_dir": data_dir(), "created_at": db.iso(), "include_users": include_users,
                "media": {rel: info["sha256"] for rel, info in manifest.items()}}
        bundle = build_bundle(os.path.join(tmp, "bundle.tar.gz"), meta, dbf, cachef, need)
        size = os.path.getsize(bundle)
        res = _request(cfg, "/api/easm/mirror/snapshot", data_file=bundle,
                       headers={"X-Mirror-SHA256": _sha_file(bundle)}, timeout=UPLOAD_TIMEOUT)
        st = _save_push_state({"last_result": "ok", "last_error": "", "last_push_at": db.iso(), "last_checked_at": db.iso(),
                               "last_size": size, "last_db_size": os.path.getsize(dbf), "last_media_sent": len(need),
                               "last_media_deleted": int(plan.get("delete") or 0), "media_total": len(manifest),
                               "counts": res.get("counts") or {}, "last_duration_s": round(time.monotonic() - t0, 1),
                               "pushes": int(push_state().get("pushes") or 0) + 1})
        log(f"mirror: pushed {size / 1048576:.1f} MB ({len(need)} media files) to {cfg['url']}")
        return st
    except Exception as exc:  # noqa: BLE001 - recorded and shown on the sync page; the next round retries
        msg = str(exc)[:400]
        log(f"mirror: push failed, will retry: {msg}")
        return _save_push_state({"last_result": "failed", "last_error": msg, "last_failed_at": db.iso(),
                                 "last_duration_s": round(time.monotonic() - t0, 1)})
    finally:
        if tmp:
            shutil.rmtree(tmp, ignore_errors=True)
        _RUN["running"] = False
        _PUSH_LOCK.release()


def _elapsed_since(iso):
    try:
        then = datetime.strptime(iso, db.ISO).replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return 1e12
    return (datetime.now(timezone.utc) - then).total_seconds()


def _scan_finished_since(iso):
    try:
        row = db.one("SELECT MAX(finished_at) m FROM scans WHERE finished_at IS NOT NULL")
    except sqlite3.Error:
        return False
    newest = (row or {}).get("m") or ""
    return bool(newest) and (not iso or newest > iso)


def due(manual=False):
    """Whether the background loop should push now: asked to, the interval passed, or a scan finished since."""
    if manual:
        return True
    last = push_state().get("last_attempt_at") or ""
    return _elapsed_since(last) >= INTERVAL or _scan_finished_since(last)


def wake():
    _WAKE.set()


def start():
    """The background push of a laptop console (server startup). It idles until the push is set up."""
    if is_mirror() or (_RUN["thread"] and _RUN["thread"].is_alive()):
        return False

    def loop():
        while True:
            manual = _WAKE.wait(TICK)
            _WAKE.clear()
            try:
                if configured() and due(manual):
                    push_once(log=lambda m: print("[mirror] " + m, flush=True))
            except Exception as exc:  # noqa: BLE001 - never let the loop die
                print(f"[mirror] {exc}", flush=True)
    th = threading.Thread(target=loop, daemon=True, name="easm-mirror-push")
    th.start()
    _RUN["thread"] = th
    return True


def push_status():
    cfg = config()
    st = push_state()
    return {**st, "configured": configured(cfg), "source": cfg["source"], "url": cfg["url"], "running": _RUN["running"],
            "interval_s": INTERVAL, "name": source_name()}


def test_connection():
    cfg = config()
    if not (cfg["url"] and cfg["token"]):
        return {"ok": False, "message": "Enter the VM console's URL and its mirror token first."}
    try:
        res = _request(cfg, "/api/easm/mirror/hello", {"source": source_name(), "version": version(), "test": True}, timeout=20)
    except Exception as exc:  # noqa: BLE001 - shown as is
        msg = str(exc)
        if "HTTP 401" in msg:
            msg = "The VM rejected the mirror token (EASM_MIRROR_TOKEN on the VM, or New mirror token there)."
        elif "HTTP 409" in msg:
            msg = "That console is not a mirror: start it with EASM_ROLE=mirror (docker-compose.vm.yml)."
        return {"ok": False, "message": msg[:400]}
    last = res.get("last_snapshot_at")
    note = f"last snapshot {last}" if last else "no snapshot yet"
    ver = res.get("version")
    warn = f" · the VM runs {ver}, this laptop {version()}" if ver and ver != version() else ""
    return {"ok": True, "message": f"Connected to the mirror ({note}){warn}", "vm": res}


# ================================================================== VM side: receive and apply
def _vm_state_path():
    return os.path.join(data_dir(), "vm-mirror.json")


def _vm_media_path():
    return os.path.join(data_dir(), "vm-mirror-media.json")


def vm_state():
    return _load_json(_vm_state_path(), {})


def _save_vm_state(upd):
    with _STATE_LOCK:
        st = vm_state()
        st.update(upd)
        _save_json(_vm_state_path(), st)
        return st


def take_users():
    return os.environ.get("EASM_MIRROR_USERS", "").strip().lower() == "laptop"


def token_source():
    if os.environ.get("EASM_MIRROR_TOKEN", "").strip():
        return "environment"
    return "console" if vm_state().get("token_sha256") else ""


def check_token(presented):
    presented = str(presented or "").strip()
    if not presented:
        return False
    env = os.environ.get("EASM_MIRROR_TOKEN", "").strip()
    if env:
        return hmac.compare_digest(presented.encode(), env.encode())
    want = vm_state().get("token_sha256") or ""
    return bool(want) and hmac.compare_digest(hashlib.sha256(presented.encode()).hexdigest(), want)


def new_token():
    """A new mirror token for this VM (only its SHA-256 is kept, in <data>/vm-mirror.json). Shown once."""
    if os.environ.get("EASM_MIRROR_TOKEN", "").strip():
        raise MirrorError("EASM_MIRROR_TOKEN is set on this VM; change it there")
    tok = "aem_" + secrets.token_urlsafe(32)
    _save_vm_state({"token_sha256": hashlib.sha256(tok.encode()).hexdigest(), "token_created_at": db.iso()})
    return tok


def hello_info():
    st = vm_state()
    return {"ok": True, "role": role(), "version": version(), "take_users": take_users(),
            "last_snapshot_at": st.get("last_snapshot_at"), "source": st.get("source") or {},
            "db_fingerprint": st.get("db_fingerprint") or "", "cache_fingerprint": st.get("cache_fingerprint") or ""}


def plan(manifest):
    """Which media files the laptop must send ({rel: {sha256}} -> need), and how many the VM will drop."""
    have = _load_json(_vm_media_path(), {})
    base = data_dir()
    need = []
    for rel, info in (manifest or {}).items():
        if not safe_rel(rel):
            continue
        sha = str((info or {}).get("sha256") or "") if isinstance(info, dict) else str(info or "")
        if have.get(rel) != sha or not os.path.isfile(os.path.join(base, *rel.split("/"))):
            need.append(rel)
    keep = set(manifest or {})
    delete = sum(1 for rel, _full in _walk_media(base) if rel not in keep)
    return {"need": sorted(need), "delete": delete}


def _copy_stream(src, dest, limit):
    n = 0
    with open(dest, "wb") as out:
        for chunk in iter(lambda: src.read(1 << 20), b""):
            n += len(chunk)
            if n > limit:
                raise BadBundle("a file in the snapshot is larger than allowed")
            out.write(chunk)


def _check_db(path):
    try:
        c = sqlite3.connect(path)
        try:
            res = c.execute("PRAGMA integrity_check").fetchone()[0]
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        finally:
            c.close()
    except sqlite3.DatabaseError as exc:
        raise BadBundle(f"the snapshot is not a readable database: {exc}") from exc
    if res != "ok":
        raise BadBundle(f"the snapshot failed its integrity check: {str(res)[:200]}")
    missing = [t for t in REQUIRED_TABLES if t not in tables]
    if missing:
        raise BadBundle("the snapshot is not an Aether console database (no " + ", ".join(missing) + ")")


def _cols(conn, schema, table):
    return [r[1] for r in conn.execute(f"PRAGMA {schema}.table_info({table})")]


def _prepare(staged, meta):
    """Make the staged snapshot this VM's: keep its own users / sessions / audit log / single sign-on, point stored file
    paths at this VM's data folder and match the live database's page size."""
    from . import auth
    live_conn = sqlite3.connect(db.DB_PATH, timeout=30)
    try:
        live_ps = live_conn.execute("PRAGMA page_size").fetchone()[0]
    finally:
        live_conn.close()
    c = sqlite3.connect(staged, isolation_level=None)
    try:
        c.execute("PRAGMA journal_mode=DELETE")
        auth.init_schema(c)       # the VM-local tables exist even when the laptop left them out
        c.execute("ATTACH DATABASE ? AS live", (db.DB_PATH,))
        live_tables = {r[0] for r in c.execute("SELECT name FROM live.sqlite_master WHERE type='table'")}
        laptop_users = c.execute("SELECT COUNT(*) FROM main.users").fetchone()[0]
        use_laptop_users = take_users() and laptop_users > 0
        c.execute("BEGIN")
        for t in VM_LOCAL_TABLES:
            if use_laptop_users and t == "users":
                continue
            c.execute(f"DELETE FROM main.{t}")
            if use_laptop_users and t == "sessions":
                continue          # a VM session would now point at another user with the same id
            if t in live_tables:
                cols = [x for x in _cols(c, "main", t) if x in set(_cols(c, "live", t))]
                if cols:
                    cl = ", ".join(f'"{x}"' for x in cols)
                    c.execute(f"INSERT INTO main.{t} ({cl}) SELECT {cl} FROM live.{t}")
                if "sqlite_sequence" in live_tables:   # the VM's own AUTOINCREMENT counters (ids never reused)
                    c.execute("DELETE FROM main.sqlite_sequence WHERE name=?", (t,))
                    c.execute("INSERT INTO main.sqlite_sequence(name, seq) SELECT name, seq FROM live.sqlite_sequence WHERE name=?", (t,))
        if "settings" in live_tables:
            c.execute(r"DELETE FROM main.settings WHERE key LIKE 'sso\_%' ESCAPE '\'")
            c.execute(r"INSERT INTO main.settings(key, value) SELECT key, value FROM live.settings WHERE key LIKE 'sso\_%' ESCAPE '\'")
        src_dir, dst_dir = str(meta.get("data_dir") or "").rstrip("/"), data_dir().rstrip("/")
        if src_dir and src_dir != dst_dir:
            for table, col in (("web", "snapshot_path"), ("page_shots", "html_path")):
                if col in _cols(c, "main", table):
                    c.execute(f"UPDATE main.{table} SET {col} = ? || substr({col}, ?) WHERE substr({col}, 1, ?) = ?",
                              (dst_dir, len(src_dir) + 1, len(src_dir) + 1, src_dir + "/"))
        c.execute("COMMIT")
        c.execute("DETACH DATABASE live")
        if c.execute("PRAGMA page_size").fetchone()[0] != live_ps:
            c.execute(f"PRAGMA page_size={int(live_ps)}")
            c.execute("VACUUM")
    finally:
        c.close()
    return use_laptop_users


def _restore_into(src_path, dst_path):
    """Copy a whole database into a live one with the backup API: one write transaction on the destination, so every
    other connection (each request thread holds its own) sees either the old or the new state, never a mix."""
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
    folder = os.path.join(data_dir(), "mirror-backups")
    os.makedirs(folder, exist_ok=True)
    prev, older = os.path.join(folder, "previous.db"), os.path.join(folder, "previous-2.db")
    if os.path.exists(prev):
        os.replace(prev, older)
    src = sqlite3.connect(db.DB_PATH, timeout=30)
    try:
        dst = sqlite3.connect(prev)
        try:
            src.backup(dst)
        finally:
            dst.close()
    finally:
        src.close()
    return prev


def apply_bundle(path, size=None):
    """Verify and apply one pushed snapshot (the caller checked the bundle's SHA-256). Nothing on the VM changes until
    the database passed its checks. -> {ok, applied_at, counts, media}"""
    base = data_dir()
    inc = os.path.join(base, "mirror-incoming")
    os.makedirs(inc, exist_ok=True)
    stage = tempfile.mkdtemp(prefix="stage-", dir=inc)
    t0 = time.monotonic()
    try:
        meta, have_db, have_cache, received = None, False, False, []
        try:
            with tarfile.open(path, "r:gz") as tf:
                for m in tf:
                    if not m.isreg():
                        continue        # directories, links and devices are never written
                    name = m.name
                    src = tf.extractfile(m)
                    if src is None:
                        continue
                    if name == "manifest.json":
                        if m.size > 256 * 1024 * 1024:
                            raise BadBundle("the snapshot's manifest is too large")
                        meta = json.loads(src.read().decode("utf-8"))
                    elif name in ("snapshot.db", "cache.db"):
                        _copy_stream(src, os.path.join(stage, name), MAX_BUNDLE * 8)
                        have_db = have_db or name == "snapshot.db"
                        have_cache = have_cache or name == "cache.db"
                    elif name.startswith("media/") and safe_rel(name[6:]):
                        rel = name[6:]
                        dest = os.path.join(stage, "media", *rel.split("/"))
                        os.makedirs(os.path.dirname(dest), exist_ok=True)
                        _copy_stream(src, dest, 512 * 1024 * 1024)
                        received.append(rel)
        except (tarfile.TarError, EOFError, OSError, ValueError, UnicodeDecodeError) as exc:
            raise BadBundle(f"the snapshot could not be read: {exc}") from exc
        if not isinstance(meta, dict) or not have_db:
            raise BadBundle("the snapshot has no manifest or no database")
        manifest = {rel: str(sha) for rel, sha in (meta.get("media") or {}).items() if safe_rel(rel)}
        for rel in received:
            if manifest.get(rel) != _sha_file(os.path.join(stage, "media", *rel.split("/"))):
                raise BadBundle(f"media file {rel} does not match the manifest")
        staged = os.path.join(stage, "snapshot.db")
        fp = db_fingerprint(staged)
        _check_db(staged)
        cfp = ""
        if have_cache:
            cfp = db_fingerprint(os.path.join(stage, "cache.db"))
        users_from_laptop = _prepare(staged, meta)
        _check_db(staged)
        prev = _keep_previous()
        _restore_into(staged, db.DB_PATH)
        if have_cache:
            try:
                _restore_into(os.path.join(stage, "cache.db"), cache_path())
            except sqlite3.Error as exc:     # only look-up answers: the console still shows everything else
                print(f"[mirror] the lookup cache was not applied: {exc}", flush=True)
                cfp = ""
        # media: the new and changed files in, files the laptop no longer has out
        for rel in received:
            dest = os.path.join(base, *rel.split("/"))
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            os.replace(os.path.join(stage, "media", *rel.split("/")), dest)
        deleted = 0
        for rel, full in list(_walk_media(base)):
            if rel not in manifest:
                try:
                    os.remove(full)
                    deleted += 1
                except OSError:
                    pass
        _save_json(_vm_media_path(), {rel: sha for rel, sha in manifest.items()
                                      if os.path.isfile(os.path.join(base, *rel.split("/")))})
        src_ver = str((meta.get("source") or {}).get("version") or "")
        if src_ver and src_ver != version():
            db.init_db(recover=False)   # a laptop on another build: bring the schema to this one's
        for cb in AFTER_SWAP:
            try:
                cb()
            except Exception:  # noqa: BLE001 - a cache that is not cleared only lags
                pass
        counts = _counts()
        now = db.iso()
        st = vm_state()
        hist = ([{"at": now, "source": (meta.get("source") or {}).get("name"), "bundle_size": size,
                  "media_in": len(received), "media_deleted": deleted, "counts": counts}] + list(st.get("history") or []))[:20]
        _save_vm_state({"last_snapshot_at": now, "snapshot_created_at": meta.get("created_at"),
                        "source": meta.get("source") or {}, "db_fingerprint": fp, "cache_fingerprint": cfp,
                        "last_bundle_size": size, "last_error": "", "counts": counts, "history": hist,
                        "users_from_laptop": bool(users_from_laptop), "previous_copy": prev,
                        "media_files": len(manifest), "last_apply_s": round(time.monotonic() - t0, 1)})
        return {"ok": True, "applied_at": now, "counts": counts, "media": {"received": len(received), "deleted": deleted},
                "users": "laptop" if users_from_laptop else "vm"}
    finally:
        shutil.rmtree(stage, ignore_errors=True)


def receiver_status():
    st = vm_state()
    st.pop("token_sha256", None)
    return {**st, "role": role(), "version": version(), "token_source": token_source(), "take_users": take_users()}


def banner_info():
    st = vm_state()
    return {"source": (st.get("source") or {}).get("name") or "", "last_snapshot_at": st.get("last_snapshot_at"),
            "snapshot_created_at": st.get("snapshot_created_at")}


# ================================================================== HTTP routes
router = APIRouter()


def _bearer(request):
    authz = request.headers.get("authorization", "")
    return authz[7:].strip() if authz.lower().startswith("bearer ") else ""


def _agent_guard(request):
    if not is_mirror():
        raise HTTPException(409, "This console is not a mirror (start it with EASM_ROLE=mirror)")
    if not token_source():
        raise HTTPException(401, "No mirror token is set on the VM yet (EASM_MIRROR_TOKEN, or New mirror token)")
    if not check_token(_bearer(request)):
        raise HTTPException(401, "Invalid mirror token")


@router.post("/api/easm/mirror/hello")
def mirror_hello(request: Request, data: dict = Body(default={})):
    _agent_guard(request)
    return hello_info()


@router.post("/api/easm/mirror/plan")
def mirror_plan(request: Request, data: dict = Body(default={})):
    _agent_guard(request)
    manifest = data.get("manifest") or {}
    if not isinstance(manifest, dict):
        raise HTTPException(400, "manifest must be an object")
    return plan(manifest)


@router.post("/api/easm/mirror/snapshot")
async def mirror_snapshot(request: Request):
    """Receive one snapshot (a tar.gz streamed to disk), verify its SHA-256 and apply it."""
    _agent_guard(request)
    want = request.headers.get("x-mirror-sha256", "").strip().lower()
    if not _HEX64.match(want):
        raise HTTPException(400, "X-Mirror-SHA256 (the body's SHA-256) is required")
    try:
        length = int(request.headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > MAX_BUNDLE:
        raise HTTPException(413, f"the snapshot is larger than EASM_MIRROR_MAX_MB ({MAX_BUNDLE // 1048576} MB)")
    if not _APPLY_LOCK.acquire(blocking=False):
        raise HTTPException(409, "Another snapshot is being applied; try again in a minute")
    path = None
    try:
        inc = os.path.join(data_dir(), "mirror-incoming")
        os.makedirs(inc, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix="push-", suffix=".tar.gz", dir=inc)
        h, size = hashlib.sha256(), 0
        with os.fdopen(fd, "wb") as fh:
            async for chunk in request.stream():
                if not chunk:
                    continue
                size += len(chunk)
                if size > MAX_BUNDLE:
                    raise HTTPException(413, f"the snapshot is larger than EASM_MIRROR_MAX_MB ({MAX_BUNDLE // 1048576} MB)")
                h.update(chunk)
                fh.write(chunk)
        if h.hexdigest() != want:
            _save_vm_state({"last_error": "checksum mismatch (the upload was damaged or cut short)", "last_error_at": db.iso()})
            raise HTTPException(400, "Checksum mismatch: the snapshot was damaged or cut short in transit; nothing was changed")
        try:
            res = await run_in_threadpool(apply_bundle, path, size)
        except BadBundle as exc:
            _save_vm_state({"last_error": str(exc)[:300], "last_error_at": db.iso()})
            raise HTTPException(400, f"Snapshot refused, nothing was changed: {exc}")
        except Exception as exc:  # noqa: BLE001
            _save_vm_state({"last_error": str(exc)[:300], "last_error_at": db.iso()})
            raise HTTPException(500, f"The snapshot could not be applied: {exc}")
        try:
            from . import auth
            auth.audit("mirror-push", "mirror snapshot", via="mirror-token", ip=auth.client_ip(request), method="POST",
                       target=str((vm_state().get("source") or {}).get("name") or ""), status=200,
                       detail={"bytes": size, "media_in": res["media"]["received"]})
        except Exception:  # noqa: BLE001 - the audit row is a courtesy here
            pass
        return res
    finally:
        _APPLY_LOCK.release()
        if path:
            try:
                os.remove(path)
            except OSError:
                pass


@router.get("/api/easm/mirror/status")
def mirror_status():
    """The mirror on this console: on the VM what it last received, on a laptop what it last pushed."""
    out = {"role": role()}
    if is_mirror():
        out["receiver"] = receiver_status()
    else:
        out["push"] = push_status()
    return out


@router.post("/api/easm/mirror/token")
def mirror_token():
    """VM only (admin): make a new mirror token, shown once. The old one stops working."""
    if not is_mirror():
        raise HTTPException(409, "Only the VM mirror (EASM_ROLE=mirror) accepts snapshots; there is no token to make here")
    try:
        return {"token": new_token()}
    except MirrorError as exc:
        raise HTTPException(409, str(exc))


def _config_view():
    from . import nettrust
    cfg = config()
    ders = nettrust.certs_from_bytes(cfg["ca_pem"].encode()) if cfg.get("ca_pem") else []
    return {"enabled": cfg["enabled"], "url": cfg["url"], "token_set": bool(cfg["token"]), "insecure": cfg["insecure"],
            "source": cfg["source"], "env_locked": env_locked(), "ca_file": cfg.get("ca_file") or "",
            "ca": [{"subject": nettrust.cert_subject(d), "issuer": nettrust.cert_issuer(d)} for d in ders]}


@router.get("/api/easm/mirror/config")
def mirror_config_get():
    return _config_view()


@router.put("/api/easm/mirror/config")
def mirror_config_put(data: dict = Body(default={})):
    """Save the laptop's push settings (admin). An empty token keeps the saved one."""
    if env_locked():
        raise HTTPException(409, "The mirror push is set by EASM_MIRROR_URL / EASM_MIRROR_TOKEN on this console; change them there")
    from . import nettrust
    upd = {}
    if "url" in data:
        url = str(data.get("url") or "").strip().rstrip("/")
        if url and not re.match(r"^https?://[^\s/?#]+(:\d+)?(/[^\s?#]*)?$", url, re.I):
            raise HTTPException(400, "The VM console URL must look like http://10.20.30.40:8080/easm (the one-port gateway), https://10.20.30.40 or http://10.20.30.40:8770")
        upd["vm_mirror_url"] = url
    tok = str(data.get("token") or "").strip()
    if tok and tok != db.SECRET_MASK:
        upd["vm_mirror_token"] = tok
    if data.get("clear_token"):
        upd["vm_mirror_token"] = ""
    if "ca_b64" in data:
        import base64
        try:
            data["ca_pem"] = base64.b64decode(str(data.get("ca_b64") or ""), validate=False)
        except ValueError:
            raise HTTPException(400, "That file could not be read")
    if "ca_pem" in data:
        raw = data.get("ca_pem") or b""
        raw = raw if isinstance(raw, bytes) else str(raw).encode("utf-8", "ignore")
        if raw.strip():
            ders = nettrust.certs_from_bytes(raw)
            if not ders:
                raise HTTPException(400, "No certificate found in that file (PEM, DER or a Windows .cer export)")
            upd["vm_mirror_ca_pem"] = "".join(nettrust._to_pem(d) for d in ders)
        else:
            upd["vm_mirror_ca_pem"] = ""
    if "insecure" in data:
        upd["vm_mirror_insecure"] = "1" if data.get("insecure") else "0"
    if "enabled" in data:
        upd["vm_mirror_enabled"] = "1" if data.get("enabled") else "0"
    if upd:
        db.set_settings(upd)
    if configured():
        wake()
    return _config_view()


@router.post("/api/easm/mirror/test")
def mirror_test():
    return test_connection()


@router.post("/api/easm/mirror/push")
def mirror_push(data: dict = Body(default={})):
    """Push now (in the background; the sync page polls the status)."""
    if is_mirror():
        raise HTTPException(409, "This console is the mirror; push from the laptop")
    if not configured():
        raise HTTPException(409, "Set the VM console URL and its mirror token (and switch the mirror on) first")
    if data.get("force"):
        threading.Thread(target=lambda: push_once(force=True, log=lambda m: print("[mirror] " + m, flush=True)),
                         daemon=True, name="easm-mirror-push-now").start()
    elif _RUN["thread"] and _RUN["thread"].is_alive():
        wake()
    else:
        threading.Thread(target=lambda: push_once(log=lambda m: print("[mirror] " + m, flush=True)),
                         daemon=True, name="easm-mirror-push-now").start()
    return {"ok": True, "running": True}


# ================================================================== command line
def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    db.init_db(recover=False)   # beside the live console (docker exec): its running scans are not ours
    if "--new-token" in argv:
        if not is_mirror():
            print("This is not the mirror (EASM_ROLE=mirror); make the token on the VM.")
            return 1
        try:
            tok = new_token()
        except MirrorError as exc:
            print(exc)
            return 1
        print("New mirror token (shown once; the old one stops working):\n" + tok)
        print("Put it on the laptop as EASM_MIRROR_TOKEN (in .env next to docker-compose.yml), then restart the laptop console.")
        return 0
    if "--status" in argv:
        print(json.dumps(receiver_status() if is_mirror() else push_status(), indent=2, default=str))
        return 0
    if "--check" in argv:
        cfg = config()
        print(f"VM console: {cfg['url'] or '(not set)'}  ({cfg['source']})")
        res = test_connection()
        print(("OK      : " if res["ok"] else "FAILED  : ") + res["message"])
        return 0 if res["ok"] else 1
    if "--push-now" in argv or "--force" in argv:
        try:
            st = push_once(force="--force" in argv)
        except MirrorError as exc:
            print(exc)
            return 1
        print(json.dumps({k: st.get(k) for k in ("last_result", "last_error", "last_push_at", "last_size", "last_media_sent",
                                                  "counts", "last_duration_s")}, indent=2, default=str))
        return 0 if st.get("last_result") in ("ok", "unchanged") else 1
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
