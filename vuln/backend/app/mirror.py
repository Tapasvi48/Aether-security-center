"""Laptop -> VM sync for Vulnerability Management (docs/sync.md).

The console on the laptop pushes a snapshot of its data to the console on the VM over HTTPS (or HTTP inside a
VPN), with a bearer token. The VM runs in mirror role: it shows the laptop's data, keeps its own users, and changes
nothing else. Without VULN_ROLE / VULN_MIRROR_* nothing here runs and every console works as before.

One image (aether-vuln), two roles:

  laptop   (default role) pushes when its data changed, every VULN_MIRROR_SECONDS (300; 0 = only on demand), and on
           demand (POST /api/mirror/push-now, `python -m app.mirror --push-now`).
             VULN_MIRROR_URL=https://10.20.30.40:8080   the VM console (behind the one-port gateway:
                                                        http://10.20.30.40:8080/vuln; the path is kept)
             VULN_MIRROR_TOKEN=avm_...                  the token the VM accepts
             VULN_MIRROR_SECONDS=300                    0 = push only when asked
             VULN_MIRROR_CA=/certs/vm-ca.crt            optional: the CA that signed the VM's HTTPS certificate
             VULN_MIRROR_INSECURE=1                     optional, first test only: do not verify that certificate
  mirror   VULN_ROLE=mirror on the VM. Offline mode is forced (no outbound call), no scheduler runs, and every request
           that would change data is refused with 403 {"detail": "mirror_read_only"}. Sign-in, the Security Center
           portal sign-in, users and roles, password changes, AD settings and the mirror endpoints stay open: they
           belong to the VM. VULN_MIRROR_TOKEN on the VM is the token it accepts (or `python -m app.mirror
           --new-token`, which keeps only its SHA-256 in VULN_MIRROR_DIR).

What one push carries (one tar.gz, SHA-256 in the X-Mirror-SHA256 header):
  database.dump   pg_dump (custom format) of the laptop database, taken in one REPEATABLE READ snapshot (pg_dump
                  --snapshot), WITHOUT the rows of app_user (accounts), portal_ticket_use (used portal tickets) and
                  app_setting (sent separately, below). Sign-in tokens are signed, not stored: they live nowhere else.
  settings.json   the laptop's app_setting rows with every stored credential blanked (connector API keys and
                  passwords, Jira / ServiceNow / Tenable / CrowdStrike / scanner secrets, the Teams webhook, any key or
                  nested field named like a secret) and without the VM's own keys (auth_secret_key, ldap_settings, ...)
  sqlite/...      consistent copies (SQLite backup API) of External ASM's databases, with its users, sessions, audit
                  log, single sign-on state and stored credentials removed
  files/...       only the uploads / External ASM files the VM does not hold yet (POST /api/mirror/plan decides by
                  SHA-256); files gone from the laptop are removed on the VM
  manifest.json   row counts of every table (the same snapshot as the dump), alembic revision, file index, checksums

How the VM applies it (nothing changes until the last step):
  1. stream to disk (size limit VULN_MIRROR_MAX_MB), verify the SHA-256, extract safely, check every checksum
  2. restore into a staging database <db>__mirror_staging, add the laptop's settings, compare every table's row count
     with the manifest (any difference: refused, staging dropped)
  3. bring the staging database to this image's schema (alembic upgrade head) when the laptop runs an older one; a
     laptop NEWER than the VM is refused (load the new image on the VM first)
  4. copy the VM's own rows into staging: app_user (with each account's portal link), portal_ticket_use, and the
     app_setting keys that belong to the VM (sign-in secret, AD settings, offline switch) and its stored secrets
  5. switch: connections to the live database are refused and closed, the live database is renamed to
     <db>__prev_<time>, staging is renamed to <db>; the engine's pool is emptied (a request during the switch gets a
     503 and the UI retries). The previous databases are kept, the newest VULN_MIRROR_KEEP (2).
  6. External ASM's databases are written into the live files with the SQLite backup API (readers see the old or the
     new state, never a mix), then the files are copied and the stale ones removed.

Command line (inside the container: docker exec <backend> python -m app.mirror ...):
  --check      laptop: reach the VM and prove the token
  --push-now   laptop: push now (--force: even when the VM already shows this state)
  --status     either side: the last push / the last received snapshot
  --new-token  VM: make a mirror token (printed once; only its SHA-256 is kept)
  --export F   laptop: write the same snapshot to a file (all files included), for a VM with no network path
  --apply F    VM: apply such a file exactly like a network push
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import shutil
import socket
import sqlite3
import ssl
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

from fastapi import APIRouter, Body, Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

logger = logging.getLogger(__name__)

FORMAT = 1
KIND = "vuln-mirror"
BACKEND_DIR = Path(__file__).resolve().parent.parent

# Tables whose ROWS never travel: the VM keeps its own. (Their schema does: they are in the dump, empty.)
VM_LOCAL_TABLES = ("app_user", "portal_ticket_use")
SETTINGS_TABLE = "app_setting"
EXCLUDED_DATA = VM_LOCAL_TABLES + (SETTINGS_TABLE,)
# app_setting keys that belong to the VM: never sent, and the VM's own value is kept.
VM_LOCAL_SETTING_KEYS = frozenset({
    "auth_secret_key",      # signs the VM's sign-in tokens
    "ldap_settings",        # the VM's Active Directory sign-in
    "offline_mode",         # the VM's offline switch
    "public_ssl_verify",
    "public_app_url",
    "mirror_applied",       # what the VM last applied (written by the VM itself)
})
APPLIED_KEY = "mirror_applied"
# Settings / fields that hold a credential: blanked before they leave the laptop.
_SECRETISH = re.compile(r"(secret|passw|passwd|pwd|token|api[_-]?key|apikey|access[_-]?key|private[_-]?key|webhook|"
                        r"credential|client[_-]?id|bind[_-]?pw|cookie|session)", re.I)
# External ASM (SQLite) tables that belong to the VM.
EASM_LOCAL_TABLES = ("users", "sessions", "audit_log", "sso_state", "portal_jti")
_DB_SUFFIXES = (".db", ".sqlite", ".sqlite3")
_SIDE_SUFFIXES = ("-wal", "-shm", "-journal")
_SKIP_NAMES = {"secret.key", ".DS_Store"}
_TMP_SUFFIX = ".mirror-tmp"

AGENT_PATHS = frozenset({"/api/mirror/hello", "/api/mirror/plan", "/api/mirror/snapshot"})
# POST requests that only read (previews, counts): allowed on the mirror.
_READ_ONLY_POST = re.compile(r"^/api/.*/(preview|preview-priority|preview-priority-trace|scope-count)/?$")
REFUSAL_MESSAGE = ("This console is a read-only copy of the laptop console. Make the change on the laptop; it reaches "
                   "this VM with the next sync.")
_HEX64 = re.compile(r"^[0-9a-f]{64}$")

_PUSH_LOCK = threading.Lock()
_APPLY_LOCK = threading.Lock()
_STATE_LOCK = threading.Lock()
_SWITCHING = threading.Event()
_WAKE = threading.Event()
_STOP = threading.Event()
_RUN: dict = {"thread": None, "running": False}


class MirrorError(Exception):
    """A push could not be made (not set up, VM unreachable, refused)."""


class BadBundle(Exception):
    """A snapshot was refused before anything on the VM changed."""


# ================================================================== settings
def _truthy(raw: str | None) -> bool:
    return str(raw or "").strip().lower() in ("1", "true", "yes", "on")


def is_mirror() -> bool:
    return os.environ.get("VULN_ROLE", "").strip().lower() == "mirror"


def role() -> str:
    return "mirror" if is_mirror() else "console"


def interval_seconds() -> int:
    """VULN_MIRROR_SECONDS: 300 by default, 0 = push only on demand, at least 30 otherwise."""
    raw = os.environ.get("VULN_MIRROR_SECONDS", "").strip()
    try:
        n = int(float(raw)) if raw else 300
    except ValueError:
        n = 300
    return 0 if n <= 0 else max(30, n)


def max_bundle_bytes() -> int:
    try:
        mb = float(os.environ.get("VULN_MIRROR_MAX_MB") or 4096)
    except ValueError:
        mb = 4096
    return int(mb * 1024 * 1024)


def keep_backups() -> int:
    try:
        return max(0, int(os.environ.get("VULN_MIRROR_KEEP") or 2))
    except ValueError:
        return 2


def version() -> str:
    return os.environ.get("VULN_IMAGE_VERSION", "").strip() or "dev"


def source_name() -> str:
    return os.environ.get("VULN_MIRROR_NAME", "").strip() or socket.gethostname()


def mirror_dir() -> Path:
    from app.config import settings

    raw = os.environ.get("VULN_MIRROR_DIR", "").strip()
    path = Path(raw) if raw else Path(settings.upload_dir).resolve().parent / "mirror"
    path.mkdir(parents=True, exist_ok=True)
    return path


def file_roots() -> dict[str, Path]:
    """The data folders that travel: uploads and External ASM's folder."""
    from app.config import settings

    easm_db = os.environ.get("EASM_DB_PATH", "").strip()
    roots = {"uploads": Path(settings.upload_dir)}
    if easm_db:
        roots["easm"] = Path(easm_db).resolve().parent
    return roots


def easm_db_name() -> str:
    return os.path.basename(os.environ.get("EASM_DB_PATH", "").strip() or "easm.db")


def _vm_base(raw: str) -> str:
    """VULN_MIRROR_URL as the base the API paths are appended to. Its path is KEPT: behind the one-port gateway the VM
    console is http://<vm>:8080/vuln, so the push goes to http://<vm>:8080/vuln/api/mirror/... A query or fragment
    is dropped, and so is a trailing slash."""
    url = (raw or "").strip()
    if not url:
        return ""
    parts = urllib.parse.urlsplit(url)
    if not parts.scheme or not parts.netloc:
        return url.rstrip("/")
    return urllib.parse.urlunsplit((parts.scheme, parts.netloc, parts.path.rstrip("/"), "", ""))


def config() -> dict:
    return {
        "url": _vm_base(os.environ.get("VULN_MIRROR_URL", "")),
        "token": os.environ.get("VULN_MIRROR_TOKEN", "").strip(),
        "ca_file": os.environ.get("VULN_MIRROR_CA", "").strip(),
        "insecure": _truthy(os.environ.get("VULN_MIRROR_INSECURE")),
    }


def configured(cfg: dict | None = None) -> bool:
    if is_mirror():
        return False
    cfg = cfg or config()
    return bool(cfg["url"] and cfg["token"])


# ================================================================== small helpers
def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _load_json(path: Path, default):
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return default


def _save_json(path: Path, obj) -> None:
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(obj, indent=2, default=str))
    os.replace(tmp, path)


def sha256_file(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _db_url(database_url: str | None = None) -> str:
    """The libpq form (postgresql://...) of DATABASE_URL."""
    from app.config import settings

    url = database_url or settings.database_url
    return re.sub(r"^postgresql\+\w+://", "postgresql://", url)


def _with_db(url: str, dbname: str) -> str:
    parts = urllib.parse.urlsplit(url)
    return urllib.parse.urlunsplit(parts._replace(path="/" + dbname))


def _db_name(url: str) -> str:
    return urllib.parse.urlsplit(url).path.lstrip("/")


def _pg_env(url: str) -> tuple[str, dict]:
    """A libpq URL without the password, and the environment that carries it (never on a command line)."""
    parts = urllib.parse.urlsplit(url)
    env = dict(os.environ)
    if parts.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parts.password)
    netloc = parts.hostname or ""
    if ":" in netloc:
        netloc = f"[{netloc}]"
    if parts.port:
        netloc += f":{parts.port}"
    if parts.username:
        netloc = f"{parts.username}@{netloc}"
    env.setdefault("PGCONNECT_TIMEOUT", "15")
    return urllib.parse.urlunsplit(parts._replace(netloc=netloc)), env


def _pg_tool(name: str) -> str:
    folder = os.environ.get("VULN_PG_BIN", "").strip()
    if folder:
        return str(Path(folder) / name)
    found = shutil.which(name)
    if found:
        return found
    for d in ("/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/17/bin", "/usr/pgsql-16/bin"):
        if Path(d, name).exists():
            return str(Path(d, name))
    raise MirrorError(f"{name} is not installed here (the aether-vuln image has it; VULN_PG_BIN names another folder)")


def _run_pg(tool: str, args: list[str], url: str) -> None:
    dsn, env = _pg_env(url)
    res = subprocess.run([_pg_tool(tool), "--dbname", dsn, *args], env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise MirrorError(f"{tool} failed: {(res.stderr or res.stdout or '').strip()[-600:]}")


def _connect(url: str, autocommit: bool = True):
    import psycopg

    return psycopg.connect(url, autocommit=autocommit, connect_timeout=15)


_COUNT_SQL = (
    "select table_name, (xpath('/row/c/text()', query_to_xml(format('select count(*) as c from %I.%I', "
    "table_schema, table_name), false, true, '')))[1]::text::bigint "
    "from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' order by table_name")


def _table_counts(conn) -> dict[str, int]:
    return {name: int(n or 0) for name, n in conn.execute(_COUNT_SQL).fetchall()}


def _columns(conn, table: str) -> list[str]:
    rows = conn.execute("select column_name from information_schema.columns where table_schema = 'public' "
                        "and table_name = %s order by ordinal_position", (table,)).fetchall()
    return [r[0] for r in rows]


def _alembic_revision(conn) -> str | None:
    try:
        row = conn.execute("select string_agg(version_num, ',') from alembic_version").fetchone()
        return row[0] if row else None
    except Exception:  # noqa: BLE001 - no alembic_version table
        conn.rollback() if not conn.autocommit else None
        return None


# ================================================================== secrets
def _secret_setting_keys() -> frozenset[str]:
    keys = {"advisory_github_token", "auth_secret_key"}
    try:
        from app.settings_store import EXPLOIT_INTEL_SECRET_KEYS

        keys |= set(EXPLOIT_INTEL_SECRET_KEYS)
    except Exception:  # noqa: BLE001
        pass
    return frozenset(keys)


def is_secret_key(key: str) -> bool:
    return key in _secret_setting_keys() or bool(_SECRETISH.search(str(key)))


def _blank_nested(value):
    """A JSON setting with every string field named like a secret blanked (recursively)."""
    if isinstance(value, dict):
        out = {}
        for k, v in value.items():
            if isinstance(v, str) and _SECRETISH.search(str(k)) and v:
                out[k] = ""
            else:
                out[k] = _blank_nested(v)
        return out
    if isinstance(value, list):
        return [_blank_nested(v) for v in value]
    return value


def scrub_setting(key: str, value):
    """(send, value): whether the setting travels, and with which value."""
    if key in VM_LOCAL_SETTING_KEYS:
        return False, None
    if is_secret_key(key):
        if isinstance(value, (dict, list)):
            return True, _blank_nested(value) if isinstance(value, dict) else []
        return True, "" if isinstance(value, str) or value is None else None
    return True, _blank_nested(value)


def _easm_secret_keys() -> frozenset[str]:
    try:
        from app.easm.db import SECRET_SETTINGS

        return frozenset(SECRET_SETTINGS)
    except Exception:  # noqa: BLE001
        return frozenset()


def _sqlite_tables(conn) -> set[str]:
    return {r[0] for r in conn.execute("select name from sqlite_master where type = 'table'")}


def scrub_easm_db(path: Path) -> None:
    """In a COPY of External ASM's database: drop the users, sessions, audit log and single sign-on state; blank the
    stored credentials; drop the scanner nodes' token hashes."""
    secret_keys = _easm_secret_keys()
    c = sqlite3.connect(str(path))
    try:
        tables = _sqlite_tables(c)
        for t in EASM_LOCAL_TABLES:
            if t in tables:
                c.execute(f'DELETE FROM "{t}"')
        if "settings" in tables:
            for key, val in c.execute("SELECT key, value FROM settings").fetchall():
                if val and (key in secret_keys or _SECRETISH.search(str(key))):
                    c.execute("UPDATE settings SET value = '' WHERE key = ?", (key,))
        if "scanner_nodes" in tables:
            cols = {r[1] for r in c.execute("PRAGMA table_info(scanner_nodes)")}
            c.execute("UPDATE scanner_nodes SET token_hash = 'removed-' || id")
            if "token_hint" in cols:
                c.execute("UPDATE scanner_nodes SET token_hint = ''")
        c.commit()
        c.execute("VACUUM")
    finally:
        c.close()


def _sqlite_backup(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    s = sqlite3.connect(src.resolve().as_uri() + "?mode=ro", uri=True, timeout=60)
    d = sqlite3.connect(str(dst), timeout=60)
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def _sqlite_counts(path: Path) -> dict[str, int]:
    c = sqlite3.connect(str(path))
    try:
        return {t: c.execute(f'SELECT count(*) FROM "{t}"').fetchone()[0] for t in sorted(_sqlite_tables(c))
                if not t.startswith("sqlite_")}
    finally:
        c.close()


# ================================================================== files
def _skip_file(name: str) -> bool:
    return (name in _SKIP_NAMES or name.endswith(_DB_SUFFIXES) or name.endswith(_SIDE_SUFFIXES)
            or name.endswith(_TMP_SUFFIX))


def _walk(root: Path, *, databases: bool = False):
    """(rel, path) of the files that travel under `root` (databases=False) or of its SQLite databases (True).
    External ASM's own backups/ folder and the mirror folder stay where they are."""
    if not root.is_dir():
        return
    skip_dirs = {mirror_dir().resolve()}
    for dirpath, dirnames, filenames in os.walk(root):
        here = Path(dirpath)
        dirnames[:] = sorted(d for d in dirnames
                             if (here / d).resolve() not in skip_dirs and not (here == root and d == "backups"))
        for name in sorted(filenames):
            full = here / name
            if not full.is_file() or full.is_symlink():
                continue
            if databases:
                if name.endswith(_DB_SUFFIXES):
                    yield full.relative_to(root).as_posix(), full
            elif not _skip_file(name):
                yield full.relative_to(root).as_posix(), full


def files_manifest() -> dict[str, dict]:
    """{"uploads/<rel>": {"size", "sha256"}, "easm/<rel>": ...}. Hashes are cached by size + mtime."""
    cache_path = mirror_dir() / "file-hashes.json"
    cache = _load_json(cache_path, {})
    fresh, out = {}, {}
    for top, root in file_roots().items():
        for rel, full in _walk(root):
            st = full.stat()
            key = str(full)
            hit = cache.get(key)
            if hit and hit[0] == st.st_size and hit[1] == st.st_mtime_ns:
                digest = hit[2]
            else:
                digest = sha256_file(full)
            fresh[key] = [st.st_size, st.st_mtime_ns, digest]
            out[f"{top}/{rel}"] = {"size": st.st_size, "sha256": digest}
    if fresh != cache:
        try:
            _save_json(cache_path, fresh)
        except OSError:
            pass
    return out


def safe_rel(rel: str) -> bool:
    if not isinstance(rel, str) or not rel or rel.startswith("/") or "\\" in rel or "\x00" in rel:
        return False
    parts = rel.split("/")
    return len(parts) >= 2 and parts[0] in ("uploads", "easm") and all(p not in ("", ".", "..") for p in parts)


def _target(rel: str) -> Path | None:
    roots = file_roots()
    top, sub = rel.split("/", 1)
    root = roots.get(top)
    if root is None:
        return None
    dst = (root / sub).resolve()
    return dst if root.resolve() in dst.parents else None


# ================================================================== laptop: change marker and snapshot
def _db_marker(url: str) -> str:
    """Changes whenever a row of the laptop database is inserted, updated or deleted (PostgreSQL's statistics)."""
    with _connect(url) as conn:
        row = conn.execute(
            "select coalesce(sum(n_tup_ins + n_tup_upd + n_tup_del), 0)::text, "
            "(select coalesce(stats_reset::text, '') from pg_stat_database where datname = current_database()), "
            "(select pg_postmaster_start_time()::text) from pg_stat_user_tables").fetchone()
    return "|".join(str(x) for x in row)


def _sqlite_markers() -> dict[str, list]:
    out = {}
    root = file_roots().get("easm")
    if root is None:
        return out
    for rel, full in _walk(root, databases=True):
        parts = []
        for p in (full, Path(str(full) + "-wal")):
            if p.exists():
                st = p.stat()
                parts += [st.st_size, st.st_mtime_ns]
        out[rel] = parts
    return out


def fingerprint(files: dict, database_url: str | None = None) -> str:
    blob = json.dumps({"db": _db_marker(_db_url(database_url)), "sqlite": _sqlite_markers(),
                       "files": {k: v["sha256"] for k, v in files.items()}}, sort_keys=True)
    return hashlib.sha256(blob.encode()).hexdigest()


def build_snapshot(stage: Path, include_files, *, files: dict | None = None, fp: str = "",
                   database_url: str | None = None) -> dict:
    """Write the snapshot's parts into `stage` and return its manifest. include_files: a list of "uploads/..." /
    "easm/..." names to carry, or "all"."""
    import psycopg

    url = _db_url(database_url)
    files = files if files is not None else files_manifest()
    stage.mkdir(parents=True, exist_ok=True)
    conn = psycopg.connect(url, autocommit=False, connect_timeout=15)
    try:
        conn.isolation_level = psycopg.IsolationLevel.REPEATABLE_READ
        conn.read_only = True
        snap = conn.execute("select pg_export_snapshot()").fetchone()[0]
        counts = _table_counts(conn)
        if not counts:
            raise MirrorError("the laptop database has no tables")
        revision = _alembic_revision(conn)
        rows = conn.execute(f'select key, value, updated_at from public."{SETTINGS_TABLE}" order by key').fetchall()
        settings_rows, blanked = [], 0
        for key, value, updated in rows:
            send, clean = scrub_setting(key, value)
            if not send:
                continue
            if clean != value:
                blanked += 1
            settings_rows.append({"key": key, "value": clean, "updated_at": updated.isoformat() if updated else None})
        dump = stage / "database.dump"
        args = ["-Fc", "-Z", "6", "--no-owner", "--no-privileges", f"--snapshot={snap}", "-f", str(dump)]
        for t in EXCLUDED_DATA:
            if t in counts:
                args.append(f"--exclude-table-data=public.{t}")
        _run_pg("pg_dump", args, url)
    finally:
        conn.rollback()
        conn.close()
    tables = {t: n for t, n in counts.items() if t not in EXCLUDED_DATA}
    (stage / "settings.json").write_text(json.dumps(settings_rows, default=str))

    sqlite_info = {}
    easm_root = file_roots().get("easm")
    if easm_root is not None:
        for rel, full in _walk(easm_root, databases=True):
            dst = stage / "sqlite" / rel
            try:
                _sqlite_backup(full, dst)
            except sqlite3.DatabaseError:
                continue        # not a SQLite file after all
            if rel == easm_db_name():
                scrub_easm_db(dst)
            sqlite_info[rel] = {"sha256": sha256_file(dst), "tables": _sqlite_counts(dst)}

    wanted = list(files) if include_files == "all" else [r for r in include_files if r in files]
    included = []
    for rel in wanted:
        top, sub = rel.split("/", 1)
        src = file_roots()[top] / sub
        if not src.is_file():
            continue
        dst = stage / "files" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        digest = sha256_file(dst)
        if digest != files[rel]["sha256"]:   # changed while we read it: send what we copied
            files[rel] = {"size": dst.stat().st_size, "sha256": digest}
        included.append(rel)

    manifest = {
        "format": FORMAT, "kind": KIND, "created_at": _now(),
        "source": {"name": source_name(), "hostname": socket.gethostname(), "version": version()},
        "alembic_revision": revision, "database": _db_name(url),
        "tables": tables, "excluded_tables": list(EXCLUDED_DATA), "settings_rows": len(settings_rows),
        "settings_blanked": blanked,
        "dump_sha256": sha256_file(stage / "database.dump"),
        "settings_sha256": sha256_file(stage / "settings.json"),
        "sqlite": sqlite_info,
        "files_index": {rel: info["sha256"] for rel, info in files.items()},
        "files_included": included,
        "fingerprint": fp,
    }
    (stage / "manifest.json").write_text(json.dumps(manifest, indent=2))
    return manifest


def write_bundle(stage: Path, out: Path) -> Path:
    with tarfile.open(out, "w:gz", compresslevel=6) as tar:
        for p in sorted(stage.iterdir()):
            tar.add(p, arcname=p.name)
    return out


# ================================================================== laptop: HTTP
def _ssl_context(cfg: dict):
    if not cfg["url"].lower().startswith("https"):
        return None
    ctx = ssl.create_default_context()
    if cfg.get("insecure"):
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx
    if cfg.get("ca_file"):
        try:
            ctx.load_verify_locations(cafile=cfg["ca_file"])
        except (OSError, ssl.SSLError) as exc:
            raise MirrorError(f"VULN_MIRROR_CA could not be read: {exc}") from exc
    return ctx


def _request(cfg: dict, path: str, body=None, data_file: Path | None = None, headers=None, timeout: int = 60) -> dict:
    hdrs = {"Authorization": "Bearer " + cfg["token"], "User-Agent": f"aether-vuln-mirror/{version()}",
            **(headers or {})}
    fh = None
    try:
        if data_file is not None:
            fh = open(data_file, "rb")
            hdrs["Content-Type"] = "application/octet-stream"
            hdrs["Content-Length"] = str(os.path.getsize(data_file))
            data = fh
        else:
            data = json.dumps(body or {}).encode()
            hdrs["Content-Type"] = "application/json"
        req = urllib.request.Request(cfg["url"] + path, data=data, method="POST", headers=hdrs)
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=_ssl_context(cfg)) as resp:  # noqa: S310 - the VM the admin set
                return json.loads(resp.read().decode("utf-8") or "{}")
        except urllib.error.HTTPError as exc:
            raw = exc.read()[:800].decode("utf-8", "replace")
            try:
                detail = json.loads(raw).get("detail") or raw
            except ValueError:
                detail = raw
            raise MirrorError(f"HTTP {exc.code}: {detail}") from exc
        except urllib.error.URLError as exc:
            reason = str(getattr(exc, "reason", exc))
            if "CERTIFICATE_VERIFY_FAILED" in reason:
                reason = "the VM's certificate is not trusted: set VULN_MIRROR_CA. " + reason[:160]
            elif "Tunnel connection failed" in reason or "407" in reason:
                reason = "a proxy (HTTPS_PROXY) answered instead of the VM: add the VM's address to NO_PROXY. " + reason[:160]
            raise MirrorError(f"the VM could not be reached: {reason}") from exc
        except (TimeoutError, socket.timeout, ConnectionError) as exc:
            raise MirrorError(f"the VM could not be reached: {exc}") from exc
    finally:
        if fh:
            fh.close()


def _push_state_path() -> Path:
    return mirror_dir() / "push-state.json"


def push_state() -> dict:
    return _load_json(_push_state_path(), {})


def _save_push_state(upd: dict) -> dict:
    with _STATE_LOCK:
        st = push_state()
        st.update(upd)
        _save_json(_push_state_path(), st)
        return st


def push_once(force: bool = False, log=logger.info) -> dict:
    """Push one snapshot to the VM; skipped ("unchanged") when the VM already shows exactly this state."""
    if is_mirror():
        raise MirrorError("this console is the mirror: it receives snapshots, it does not push them")
    cfg = config()
    if not configured(cfg):
        raise MirrorError("the sync is not set up: VULN_MIRROR_URL and VULN_MIRROR_TOKEN")
    if not _PUSH_LOCK.acquire(blocking=False):
        return {**push_state(), "busy": True}
    _RUN["running"] = True
    t0 = time.monotonic()
    tmp = None
    _save_push_state({"last_attempt_at": _now(), "url": cfg["url"]})
    try:
        hello = _request(cfg, "/api/mirror/hello", {"source": source_name(), "version": version()}, timeout=30)
        files = files_manifest()
        fp = fingerprint(files)
        if not force and fp and fp == hello.get("fingerprint"):
            log("mirror: the VM already shows this state; nothing sent")
            return _save_push_state({"last_result": "unchanged", "last_error": "", "last_checked_at": _now(),
                                     "last_duration_s": round(time.monotonic() - t0, 1)})
        plan = _request(cfg, "/api/mirror/plan", {"files": {k: v["sha256"] for k, v in files.items()}}, timeout=120)
        need = [r for r in (plan.get("need") or []) if r in files]
        tmp = Path(tempfile.mkdtemp(prefix="push-", dir=mirror_dir()))
        manifest = build_snapshot(tmp / "stage", need, files=files, fp=fp)
        bundle = write_bundle(tmp / "stage", tmp / "snapshot.tar.gz")
        size = bundle.stat().st_size
        res = _request(cfg, "/api/mirror/snapshot", data_file=bundle,
                       headers={"X-Mirror-SHA256": sha256_file(bundle)},
                       timeout=int(os.environ.get("VULN_MIRROR_UPLOAD_TIMEOUT") or 3600))
        st = _save_push_state({
            "last_result": "ok", "last_error": "", "last_push_at": _now(), "last_checked_at": _now(),
            "last_size": size, "last_files_sent": len(manifest["files_included"]),
            "last_files_deleted": int(plan.get("delete") or 0), "files_total": len(files),
            "rows": sum(manifest["tables"].values()), "settings_blanked": manifest["settings_blanked"],
            "vm_applied_at": res.get("applied_at"), "last_duration_s": round(time.monotonic() - t0, 1),
            "pushes": int(push_state().get("pushes") or 0) + 1})
        log(f"mirror: pushed {size / 1048576:.1f} MB ({len(manifest['files_included'])} files) to {cfg['url']}")
        return st
    except Exception as exc:  # noqa: BLE001 - recorded; the next round retries
        msg = str(exc)[:500]
        log(f"mirror: push failed, will retry: {msg}")
        return _save_push_state({"last_result": "failed", "last_error": msg, "last_failed_at": _now(),
                                 "last_duration_s": round(time.monotonic() - t0, 1)})
    finally:
        if tmp is not None:
            shutil.rmtree(tmp, ignore_errors=True)
        _RUN["running"] = False
        _PUSH_LOCK.release()


def _elapsed_since(iso: str | None) -> float:
    try:
        then = datetime.strptime(str(iso), "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return 1e12
    return (datetime.now(timezone.utc) - then).total_seconds()


def wake() -> None:
    _WAKE.set()


def start() -> bool:
    """The laptop's background push (app start). Pushes every VULN_MIRROR_SECONDS when the data changed; with 0 it
    only pushes when woken (push-now)."""
    if is_mirror() or not configured() or (_RUN["thread"] and _RUN["thread"].is_alive()):
        return False
    _STOP.clear()

    def loop():
        every = interval_seconds()
        tick = min(30, every) if every else 3600
        while not _STOP.is_set():
            manual = _WAKE.wait(tick)
            _WAKE.clear()
            if _STOP.is_set():
                break
            try:
                if manual or (every and _elapsed_since(push_state().get("last_attempt_at")) >= every):
                    push_once(log=logger.info)
            except Exception:  # noqa: BLE001 - never let the loop die
                logger.exception("mirror push loop")

    th = threading.Thread(target=loop, daemon=True, name="vuln-mirror-push")
    th.start()
    _RUN["thread"] = th
    logger.info("Mirror push to %s on (every %s s when changed)", config()["url"], interval_seconds() or "-")
    return True


def stop() -> None:
    _STOP.set()
    _WAKE.set()


def push_status() -> dict:
    cfg = config()
    st = push_state()
    return {**st, "configured": configured(cfg), "url": cfg["url"], "running": _RUN["running"],
            "interval_s": interval_seconds(), "name": source_name()}


def test_connection() -> dict:
    cfg = config()
    if not (cfg["url"] and cfg["token"]):
        return {"ok": False, "message": "Set VULN_MIRROR_URL and VULN_MIRROR_TOKEN first."}
    try:
        res = _request(cfg, "/api/mirror/hello", {"source": source_name(), "version": version(), "test": True},
                       timeout=20)
    except MirrorError as exc:
        msg = str(exc)
        if "HTTP 401" in msg:
            msg = "The VM rejected the mirror token (VULN_MIRROR_TOKEN on the VM, or --new-token there)."
        elif "HTTP 409" in msg:
            msg = "That console is not a mirror: start it with VULN_ROLE=mirror."
        return {"ok": False, "message": msg[:400]}
    last = res.get("last_snapshot_at")
    return {"ok": True, "vm": res,
            "message": f"Connected to the mirror ({'last snapshot ' + last if last else 'no snapshot yet'})"}


# ================================================================== VM: token and state
def _vm_state_path() -> Path:
    return mirror_dir() / "vm-state.json"


def vm_state() -> dict:
    return _load_json(_vm_state_path(), {})


def _save_vm_state(upd: dict) -> dict:
    with _STATE_LOCK:
        st = vm_state()
        st.update(upd)
        _save_json(_vm_state_path(), st)
        return st


def token_source() -> str:
    if os.environ.get("VULN_MIRROR_TOKEN", "").strip():
        return "environment"
    return "file" if vm_state().get("token_sha256") else ""


def check_token(presented: str) -> bool:
    presented = str(presented or "").strip()
    if not presented:
        return False
    env = os.environ.get("VULN_MIRROR_TOKEN", "").strip()
    if env:
        return hmac.compare_digest(presented.encode(), env.encode())
    want = vm_state().get("token_sha256") or ""
    return bool(want) and hmac.compare_digest(hashlib.sha256(presented.encode()).hexdigest(), want)


def new_token() -> str:
    if os.environ.get("VULN_MIRROR_TOKEN", "").strip():
        raise MirrorError("VULN_MIRROR_TOKEN is set on this VM; change it there")
    tok = "avm_" + secrets.token_urlsafe(32)
    _save_vm_state({"token_sha256": hashlib.sha256(tok.encode()).hexdigest(), "token_created_at": _now()})
    return tok


def applied_info(db) -> dict:
    """What the live VM database was last filled with (stored IN that database, so a later vmctl import resets it)."""
    from app.models.app_setting import AppSetting

    row = db.get(AppSetting, APPLIED_KEY)
    return dict(row.value) if row is not None and isinstance(row.value, dict) else {}


def receiver_status(db=None) -> dict:
    st = dict(vm_state())
    st.pop("token_sha256", None)
    if db is not None:
        st["applied"] = applied_info(db)
    return {**st, "role": role(), "version": version(), "token_source": token_source()}


def plan(files: dict) -> dict:
    """{rel: sha256} from the laptop -> which files it must send, and how many the VM will remove."""
    need, keep = [], set()
    for rel, sha in (files or {}).items():
        if not safe_rel(rel) or not isinstance(sha, str):
            continue
        keep.add(rel)
        dst = _target(rel)
        if dst is None:
            continue
        if not dst.is_file() or _cached_sha(dst) != sha:
            need.append(rel)
    delete = 0
    for top, root in file_roots().items():
        for rel, _full in _walk(root):
            if f"{top}/{rel}" not in keep:
                delete += 1
    return {"need": sorted(need), "delete": delete}


def _cached_sha(path: Path) -> str:
    cache_path = mirror_dir() / "file-hashes.json"
    cache = _load_json(cache_path, {})
    st = path.stat()
    hit = cache.get(str(path))
    if hit and hit[0] == st.st_size and hit[1] == st.st_mtime_ns:
        return hit[2]
    digest = sha256_file(path)
    cache[str(path)] = [st.st_size, st.st_mtime_ns, digest]
    try:
        _save_json(cache_path, cache)
    except OSError:
        pass
    return digest


# ================================================================== VM: apply
def _safe_extract(archive: Path, dest: Path) -> None:
    root = dest.resolve()
    try:
        with tarfile.open(archive, "r:*") as tar:
            for m in tar.getmembers():
                target = (root / m.name).resolve()
                if target != root and root not in target.parents:
                    raise BadBundle(f"unsafe path in the snapshot: {m.name}")
                if not (m.isfile() or m.isdir()):
                    raise BadBundle(f"links and devices are not allowed in the snapshot: {m.name}")
            try:
                tar.extractall(dest, filter="data")
            except TypeError:   # Python < 3.12 (members checked above)
                tar.extractall(dest)
    except (tarfile.TarError, EOFError, OSError) as exc:
        raise BadBundle(f"the snapshot could not be read: {exc}") from exc


def _validate(stage: Path) -> dict:
    try:
        manifest = json.loads((stage / "manifest.json").read_text())
    except (OSError, ValueError) as exc:
        raise BadBundle("manifest.json is missing or unreadable") from exc
    if manifest.get("kind") != KIND or int(manifest.get("format") or 0) != FORMAT:
        raise BadBundle("this is not a Vulnerability Management snapshot of a known format")
    for name, key in (("database.dump", "dump_sha256"), ("settings.json", "settings_sha256")):
        p = stage / name
        if not p.is_file() or sha256_file(p) != manifest.get(key):
            raise BadBundle(f"{name} is missing or damaged")
    index = manifest.get("files_index") or {}
    for rel in manifest.get("files_included") or []:
        p = stage / "files" / rel
        if not safe_rel(rel) or not p.is_file() or sha256_file(p) != index.get(rel):
            raise BadBundle(f"file {rel} is missing or damaged")
    for rel, info in (manifest.get("sqlite") or {}).items():
        p = stage / "sqlite" / rel
        if "/" in rel or ".." in rel or not p.is_file() or sha256_file(p) != info.get("sha256"):
            raise BadBundle(f"External ASM database {rel} is missing or damaged")
        c = sqlite3.connect(str(p))
        try:
            ok = c.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            c.close()
        if ok != "ok":
            raise BadBundle(f"External ASM database {rel} failed its integrity check")
    return manifest


def _alembic_plan(revision: str | None) -> str:
    """'same', 'upgrade' or raise: whether the laptop's schema can be brought to this image's."""
    from alembic.script import ScriptDirectory

    script = ScriptDirectory.from_config(_alembic_cfg())
    heads = set(script.get_heads())
    if not revision:
        return "same"           # a database without alembic (tests): nothing to check
    revs = set(revision.split(","))
    if revs == heads:
        return "same"
    for r in revs:
        try:
            if script.get_revision(r) is None:
                raise KeyError(r)
        except Exception as exc:  # noqa: BLE001
            raise BadBundle(f"the laptop runs a newer database version ({revision}) than this VM knows "
                            f"({', '.join(sorted(heads))}): load the laptop's aether-vuln image on the VM first") from exc
    return "upgrade"


def _alembic_cfg():
    from alembic.config import Config

    cfg = Config(str(BACKEND_DIR / "alembic.ini"))
    cfg.set_main_option("script_location", str(BACKEND_DIR / "alembic"))
    return cfg


def _alembic_upgrade(url: str) -> None:
    env = dict(os.environ, DATABASE_URL=re.sub(r"^postgresql://", "postgresql+psycopg://", url))
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=str(BACKEND_DIR), env=env,
                         capture_output=True, text=True)
    if res.returncode != 0:
        raise BadBundle(f"bringing the snapshot to this VM's schema failed: {(res.stderr or res.stdout)[-500:]}")


def _copy_rows(src, dst, table: str, where: str = "", params: tuple = ()) -> int:
    cols = [c for c in _columns(dst, table) if c in set(_columns(src, table))]
    if not cols:
        return 0
    collist = ", ".join(f'"{c}"' for c in cols)
    n = 0
    with src.cursor() as cs, dst.cursor() as cd:
        with cs.copy(f'COPY (SELECT {collist} FROM public."{table}" {where}) TO STDOUT (FORMAT BINARY)', params) as out, \
                cd.copy(f'COPY public."{table}" ({collist}) FROM STDIN (FORMAT BINARY)') as inp:
            for chunk in out:
                inp.write(chunk)
                n += 1
    return n


def _insert_settings(conn, rows: list[dict]) -> None:
    from psycopg.types.json import Jsonb

    with conn.cursor() as cur:
        for r in rows:
            if r["key"] in VM_LOCAL_SETTING_KEYS:
                continue
            cur.execute(f'INSERT INTO public."{SETTINGS_TABLE}" (key, value, updated_at) VALUES (%s, %s, '
                        "coalesce(%s::timestamptz, now())) ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, "
                        "updated_at = EXCLUDED.updated_at", (r["key"], Jsonb(r["value"]), r.get("updated_at")))


def _keep_vm_rows(live, staging) -> dict:
    """Copy the VM's own rows into the staging database: accounts (with their portal links), used portal tickets,
    the VM's settings and its stored secrets."""
    kept = {}
    for t in VM_LOCAL_TABLES:
        staging.execute(f'DELETE FROM public."{t}"')
        kept[t] = _copy_rows(live, staging, t)
    keys = [k for (k,) in live.execute(f'SELECT key FROM public."{SETTINGS_TABLE}"').fetchall()
            if k in VM_LOCAL_SETTING_KEYS or is_secret_key(k)]
    if keys:
        staging.execute(f'DELETE FROM public."{SETTINGS_TABLE}" WHERE key = ANY(%s)', (keys,))
        kept[SETTINGS_TABLE] = _copy_rows(live, staging, SETTINGS_TABLE, "WHERE key = ANY(%s)", (keys,))
    # counts by row, not by COPY chunk
    for t in VM_LOCAL_TABLES:
        kept[t] = staging.execute(f'SELECT count(*) FROM public."{t}"').fetchone()[0]
    kept[SETTINGS_TABLE] = len(keys)
    return kept


def _switch(maint, live: str, staging: str, engine=None) -> str:
    """Make `staging` the live database. Returns the name the previous one now has."""
    import psycopg

    prev = f"{live}__prev_{datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S%f')}"
    maint.execute(f'ALTER DATABASE "{live}" WITH ALLOW_CONNECTIONS false')
    try:
        if engine is not None:
            engine.dispose()
        for attempt in range(25):
            maint.execute("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s "
                          "AND pid <> pg_backend_pid()", (live,))
            try:
                maint.execute(f'ALTER DATABASE "{live}" RENAME TO "{prev}"')
                break
            except psycopg.errors.ObjectInUse:
                time.sleep(0.2)
        else:
            raise MirrorError("the live database stayed in use; nothing was switched")
    except Exception:
        maint.execute(f'ALTER DATABASE "{live}" WITH ALLOW_CONNECTIONS true')
        raise
    try:
        maint.execute(f'ALTER DATABASE "{staging}" RENAME TO "{live}"')
    except Exception:
        maint.execute(f'ALTER DATABASE "{prev}" RENAME TO "{live}"')
        maint.execute(f'ALTER DATABASE "{live}" WITH ALLOW_CONNECTIONS true')
        raise
    maint.execute(f'ALTER DATABASE "{prev}" WITH ALLOW_CONNECTIONS true')
    if engine is not None:
        engine.dispose()
    return prev


def _prune_previous(maint, live: str) -> list[str]:
    names = [r[0] for r in maint.execute("SELECT datname FROM pg_database WHERE datname LIKE %s ORDER BY datname DESC",
                                         (live.replace("_", r"\_") + r"\_\_prev\_%",)).fetchall()]
    dropped = []
    for name in names[keep_backups():]:
        maint.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        dropped.append(name)
    return dropped


def _merge_easm_local(staged: Path, live: Path) -> None:
    """Into the staged External ASM database: the VM's own users, sessions, audit log, SSO state and secrets."""
    if not live.is_file():
        return
    secret_keys = _easm_secret_keys()
    c = sqlite3.connect(str(staged))
    try:
        c.execute("ATTACH DATABASE ? AS vm", (live.resolve().as_uri() + "?mode=ro",))
    except sqlite3.OperationalError:
        c.close()
        c = sqlite3.connect(str(staged), uri=False)
        c.execute("ATTACH DATABASE ? AS vm", (str(live),))
    try:
        mine = _sqlite_tables(c)
        theirs = {r[0] for r in c.execute("SELECT name FROM vm.sqlite_master WHERE type = 'table'")}
        for t in EASM_LOCAL_TABLES:
            if t in mine and t in theirs:
                cols_m = [r[1] for r in c.execute(f'PRAGMA main.table_info("{t}")')]
                cols_v = {r[1] for r in c.execute(f'PRAGMA vm.table_info("{t}")')}
                cols = ", ".join(f'"{x}"' for x in cols_m if x in cols_v)
                c.execute(f'DELETE FROM main."{t}"')
                c.execute(f'INSERT INTO main."{t}" ({cols}) SELECT {cols} FROM vm."{t}"')
        if "settings" in mine and "settings" in theirs:
            for key, val in c.execute("SELECT key, value FROM vm.settings").fetchall():
                if val and (key in secret_keys or _SECRETISH.search(str(key))):
                    c.execute("INSERT INTO main.settings (key, value) VALUES (?, ?) "
                              "ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, val))
        c.commit()
    finally:
        c.close()


def _apply_sqlite(staged: Path, live: Path) -> None:
    live.parent.mkdir(parents=True, exist_ok=True)
    s = sqlite3.connect(str(staged))
    d = sqlite3.connect(str(live), timeout=120)
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def _apply_files(stage: Path, manifest: dict) -> dict:
    index = manifest.get("files_index") or {}
    written = removed = 0
    for rel in manifest.get("files_included") or []:
        dst = _target(rel)
        if dst is None:
            continue
        dst.parent.mkdir(parents=True, exist_ok=True)
        tmp = dst.with_name(dst.name + _TMP_SUFFIX)
        shutil.copyfile(stage / "files" / rel, tmp)
        os.replace(tmp, dst)
        written += 1
    for top, root in file_roots().items():
        for rel, full in list(_walk(root)):
            if f"{top}/{rel}" not in index:
                try:
                    full.unlink()
                    removed += 1
                except OSError:
                    pass
    return {"written": written, "removed": removed}


def _after_apply() -> None:
    try:
        from app import cache

        cache.clear()
    except Exception:  # noqa: BLE001
        logger.exception("mirror: clearing the response cache failed")
    try:
        from app.easm import server as easm_server

        ov = getattr(easm_server, "_OV_CACHE", None)
        if isinstance(ov, dict):
            ov.update({"at": 0.0, "data": None})
    except Exception:  # noqa: BLE001
        pass


def apply_bundle(path: Path, *, database_url: str | None = None, engine=None) -> dict:
    """Apply one snapshot file on the VM (see the module docstring for the steps). BadBundle = nothing changed."""
    import psycopg

    if engine is None and database_url is None:
        from app.db.session import engine as _engine

        engine = _engine
    url = _db_url(database_url)
    live = _db_name(url)
    staging = f"{live}__mirror_staging"
    t0 = time.monotonic()
    work = Path(tempfile.mkdtemp(prefix="apply-", dir=mirror_dir()))
    try:
        stage = work / "stage"
        stage.mkdir()
        _safe_extract(path, stage)
        manifest = _validate(stage)
        how = _alembic_plan(manifest.get("alembic_revision"))
        settings_rows = json.loads((stage / "settings.json").read_text())

        with _connect(_with_db(url, "postgres")) as maint:
            maint.execute(f'DROP DATABASE IF EXISTS "{staging}" WITH (FORCE)')
            maint.execute(f'CREATE DATABASE "{staging}"')
            try:
                staging_url = _with_db(url, staging)
                try:
                    _run_pg("pg_restore", ["--no-owner", "--no-privileges", "--exit-on-error", "--single-transaction",
                                           str(stage / "database.dump")], staging_url)
                except MirrorError as exc:
                    raise BadBundle(str(exc)) from exc
                with _connect(staging_url) as sconn:
                    _insert_settings(sconn, settings_rows)
                    got = _table_counts(sconn)
                want = dict(manifest.get("tables") or {})
                if SETTINGS_TABLE in got:
                    want[SETTINGS_TABLE] = int(manifest.get("settings_rows") or 0)
                diff = {t: (n, got.get(t)) for t, n in want.items() if got.get(t) != n}
                if diff:
                    shown = ", ".join(f"{t}: laptop {a}, restored {b}" for t, (a, b) in sorted(diff.items())[:8])
                    raise BadBundle(f"row counts differ after the restore ({shown})")
                if how == "upgrade":
                    _alembic_upgrade(staging_url)
                with _connect(url) as lconn, _connect(staging_url) as sconn:
                    kept = _keep_vm_rows(lconn, sconn)
                    from psycopg.types.json import Jsonb

                    applied = {"fingerprint": manifest.get("fingerprint") or "", "applied_at": _now(),
                               "snapshot_created_at": manifest.get("created_at"), "source": manifest.get("source"),
                               "alembic_revision": manifest.get("alembic_revision"),
                               "rows": sum((manifest.get("tables") or {}).values())}
                    sconn.execute(f'INSERT INTO public."{SETTINGS_TABLE}" (key, value, updated_at) VALUES (%s, %s, now()) '
                                  "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, updated_at = now()",
                                  (APPLIED_KEY, Jsonb(applied)))
                # External ASM: prepare the staged copies before the switch
                easm_root = file_roots().get("easm")
                for rel in manifest.get("sqlite") or {}:
                    if easm_root is not None and rel == easm_db_name():
                        _merge_easm_local(stage / "sqlite" / rel, easm_root / rel)
            except Exception:
                maint.execute(f'DROP DATABASE IF EXISTS "{staging}" WITH (FORCE)')
                raise

            _SWITCHING.set()
            try:
                prev = _switch(maint, live, staging, engine)
            finally:
                _SWITCHING.clear()
            dropped = _prune_previous(maint, live)

        sqlite_done = []
        easm_root = file_roots().get("easm")
        if easm_root is not None:
            for rel in manifest.get("sqlite") or {}:
                _apply_sqlite(stage / "sqlite" / rel, easm_root / rel)
                sqlite_done.append(rel)
        files = _apply_files(stage, manifest)
        _after_apply()
        result = {"ok": True, "applied_at": applied["applied_at"], "rows": applied["rows"],
                  "tables": len(manifest.get("tables") or {}), "kept_on_vm": kept, "previous_database": prev,
                  "dropped_backups": dropped, "sqlite": sqlite_done, "files": files,
                  "schema": "upgraded" if how == "upgrade" else "same",
                  "duration_s": round(time.monotonic() - t0, 1)}
        _save_vm_state({"last_snapshot_at": applied["applied_at"], "snapshot_created_at": manifest.get("created_at"),
                        "source": manifest.get("source"), "last_result": result, "last_error": "",
                        "snapshots": int(vm_state().get("snapshots") or 0) + 1})
        logger.info("mirror: applied a snapshot from %s (%s rows, %s files written, %s removed)",
                    (manifest.get("source") or {}).get("name"), applied["rows"], files["written"], files["removed"])
        return result
    except psycopg.Error as exc:
        raise MirrorError(f"database error while applying: {exc}") from exc
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ================================================================== HTTP: guards used by app.main
def is_agent_path(method: str, path: str) -> bool:
    return str(method).upper() == "POST" and path in AGENT_PATHS


def refuses(method: str, path: str) -> bool:
    """On the mirror: True for a request that would change data the laptop owns."""
    if not is_mirror() or str(method).upper() in ("GET", "HEAD", "OPTIONS"):
        return False
    path = str(path or "")
    if not path.startswith("/api/"):
        return False
    if (path.startswith("/api/auth/") or path == "/api/users" or path.startswith("/api/users/")
            or path.startswith("/api/mirror/") or _READ_ONLY_POST.match(path)):
        return False
    return True


def refusal_response() -> JSONResponse:
    return JSONResponse({"detail": "mirror_read_only", "message": REFUSAL_MESSAGE}, status_code=403)


def switching() -> bool:
    return _SWITCHING.is_set()


# ================================================================== HTTP routes
router = APIRouter(tags=["mirror"])


def _bearer(request: Request) -> str:
    authz = request.headers.get("authorization", "")
    return authz[7:].strip() if authz.lower().startswith("bearer ") else ""


def _agent_guard(request: Request) -> None:
    if not is_mirror():
        raise HTTPException(409, "This console is not a mirror (start it with VULN_ROLE=mirror)")
    if not token_source():
        raise HTTPException(401, "No mirror token is set on the VM yet (VULN_MIRROR_TOKEN, or python -m app.mirror --new-token)")
    if not check_token(_bearer(request)):
        raise HTTPException(401, "Invalid mirror token")


def _require_admin() -> None:
    from app import auth

    user = auth.current_user.get()
    if user is not None and user.role != "admin":
        raise HTTPException(403, "Admins only")


from app.api.deps import get_db as _get_db_dep  # noqa: E402


@router.post("/api/mirror/hello")
def mirror_hello(request: Request, data: dict = Body(default={}), db=Depends(_get_db_dep)) -> dict:
    _agent_guard(request)
    applied = applied_info(db)
    st = vm_state()
    return {"ok": True, "role": role(), "version": version(), "fingerprint": applied.get("fingerprint") or "",
            "last_snapshot_at": applied.get("applied_at") or st.get("last_snapshot_at"),
            "source": applied.get("source") or st.get("source") or {}}


@router.post("/api/mirror/plan")
def mirror_plan(request: Request, data: dict = Body(default={})) -> dict:
    _agent_guard(request)
    files = data.get("files") or {}
    if not isinstance(files, dict):
        raise HTTPException(400, "files must be an object of name -> sha256")
    return plan(files)


@router.post("/api/mirror/snapshot")
async def mirror_snapshot(request: Request) -> dict:
    """Receive one snapshot (streamed to disk), verify its SHA-256 and apply it."""
    _agent_guard(request)
    want = request.headers.get("x-mirror-sha256", "").strip().lower()
    if not _HEX64.match(want):
        raise HTTPException(400, "X-Mirror-SHA256 (the body's SHA-256) is required")
    limit = max_bundle_bytes()
    try:
        length = int(request.headers.get("content-length") or 0)
    except ValueError:
        length = 0
    if length > limit:
        raise HTTPException(413, f"the snapshot is larger than VULN_MIRROR_MAX_MB ({limit // 1048576} MB)")
    if not _APPLY_LOCK.acquire(blocking=False):
        raise HTTPException(409, "Another snapshot is being applied; try again in a minute")
    path = None
    try:
        inc = mirror_dir() / "incoming"
        inc.mkdir(parents=True, exist_ok=True)
        fd, name = tempfile.mkstemp(prefix="push-", suffix=".tar.gz", dir=inc)
        path = Path(name)
        h, size = hashlib.sha256(), 0
        with os.fdopen(fd, "wb") as fh:
            async for chunk in request.stream():
                if not chunk:
                    continue
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"the snapshot is larger than VULN_MIRROR_MAX_MB ({limit // 1048576} MB)")
                h.update(chunk)
                fh.write(chunk)
        if h.hexdigest() != want:
            _save_vm_state({"last_error": "checksum mismatch (the upload was damaged or cut short)", "last_error_at": _now()})
            raise HTTPException(400, "Checksum mismatch: the snapshot was damaged or cut short; nothing was changed")
        try:
            return await run_in_threadpool(apply_bundle, path)
        except BadBundle as exc:
            _save_vm_state({"last_error": str(exc)[:400], "last_error_at": _now()})
            raise HTTPException(400, f"Snapshot refused, nothing was changed: {exc}") from None
        except Exception as exc:  # noqa: BLE001
            logger.exception("mirror: applying a snapshot failed")
            _save_vm_state({"last_error": str(exc)[:400], "last_error_at": _now()})
            raise HTTPException(500, f"The snapshot could not be applied: {exc}") from None
    finally:
        _APPLY_LOCK.release()
        if path is not None:
            try:
                path.unlink()
            except OSError:
                pass


@router.get("/api/mirror/status")
def mirror_status(db=Depends(_get_db_dep)) -> dict:
    """Any signed-in user: the UI's banner on the VM; the push state on a laptop."""
    out: dict = {"role": role(), "read_only": is_mirror()}
    if is_mirror():
        applied = applied_info(db)
        st = vm_state()
        out["banner"] = {"last_updated_at": applied.get("applied_at") or st.get("last_snapshot_at"),
                         "snapshot_created_at": applied.get("snapshot_created_at") or st.get("snapshot_created_at"),
                         "source": (applied.get("source") or st.get("source") or {}).get("name") or ""}
        out["receiver"] = receiver_status(db)
    else:
        out["push"] = push_status()
    return out


@router.post("/api/mirror/push-now")
def mirror_push_now(data: dict = Body(default={})) -> dict:
    """Laptop, admin: push now (in the background; GET /api/mirror/status shows the result)."""
    _require_admin()
    if is_mirror():
        raise HTTPException(409, "This console is the mirror; push from the laptop")
    if not configured():
        raise HTTPException(409, "Set VULN_MIRROR_URL and VULN_MIRROR_TOKEN on this console first")
    force = bool(data.get("force"))
    if not force and _RUN["thread"] and _RUN["thread"].is_alive():
        wake()
    else:
        threading.Thread(target=lambda: push_once(force=force), daemon=True, name="vuln-mirror-push-now").start()
    return {"ok": True, "running": True}


@router.post("/api/mirror/token")
def mirror_token() -> dict:
    """VM, admin: a new mirror token, shown once (when VULN_MIRROR_TOKEN is not set)."""
    _require_admin()
    if not is_mirror():
        raise HTTPException(409, "Only the VM (VULN_ROLE=mirror) accepts snapshots")
    try:
        return {"token": new_token()}
    except MirrorError as exc:
        raise HTTPException(409, str(exc)) from None


# ================================================================== command line
def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    logging.basicConfig(level=logging.INFO, format="%(message)s")
    if "--new-token" in argv:
        if not is_mirror():
            print("This is not the mirror (VULN_ROLE=mirror): make the token on the VM.")
            return 1
        try:
            tok = new_token()
        except MirrorError as exc:
            print(exc)
            return 1
        print("New mirror token (shown once; the old one stops working):\n" + tok)
        print("Put it on the laptop as VULN_MIRROR_TOKEN, then restart the laptop console.")
        return 0
    if "--status" in argv:
        if is_mirror():
            from app.db.session import SessionLocal

            db = SessionLocal()
            try:
                print(json.dumps(receiver_status(db), indent=2, default=str))
            finally:
                db.close()
        else:
            print(json.dumps(push_status(), indent=2, default=str))
        return 0
    if "--check" in argv:
        cfg = config()
        print(f"VM console: {cfg['url'] or '(VULN_MIRROR_URL not set)'}")
        res = test_connection()
        print(("OK     : " if res["ok"] else "FAILED : ") + res["message"])
        return 0 if res["ok"] else 1
    if "--push-now" in argv or "--force" in argv:
        try:
            st = push_once(force="--force" in argv, log=print)
        except MirrorError as exc:
            print(exc)
            return 1
        print(json.dumps({k: st.get(k) for k in ("last_result", "last_error", "last_push_at", "last_size",
                                                  "last_files_sent", "rows", "settings_blanked", "last_duration_s")},
                         indent=2, default=str))
        return 0 if st.get("last_result") in ("ok", "unchanged") else 1
    if "--export" in argv:
        i = argv.index("--export")
        if i + 1 >= len(argv):
            print("--export needs a file name")
            return 2
        out = Path(argv[i + 1]).resolve()
        with tempfile.TemporaryDirectory(prefix="export-", dir=mirror_dir()) as tmp:
            files = files_manifest()
            manifest = build_snapshot(Path(tmp) / "stage", "all", files=files)
            write_bundle(Path(tmp) / "stage", out)
        Path(str(out) + ".sha256").write_text(f"{sha256_file(out)}  {out.name}\n")
        print(f"wrote {out} ({out.stat().st_size / 1048576:.1f} MB, {sum(manifest['tables'].values())} rows, "
              f"{len(manifest['files_included'])} files) and {out.name}.sha256")
        return 0
    if "--apply" in argv:
        i = argv.index("--apply")
        if i + 1 >= len(argv):
            print("--apply needs a file name")
            return 2
        if not is_mirror():
            print("--apply runs on the VM (VULN_ROLE=mirror)")
            return 1
        src = Path(argv[i + 1]).resolve()
        side = Path(str(src) + ".sha256")
        if side.is_file() and side.read_text().split()[0] != sha256_file(src):
            print(f"{src.name} does not match {side.name}: copy it again")
            return 1
        if not _APPLY_LOCK.acquire(blocking=False):
            print("another snapshot is being applied")
            return 1
        try:
            res = apply_bundle(src)
        except (BadBundle, MirrorError) as exc:
            print(f"refused: {exc}")
            return 1
        finally:
            _APPLY_LOCK.release()
        print(json.dumps(res, indent=2, default=str))
        print("Restart the console container (docker compose restart backend) so it drops cached state.")
        return 0
    print(__doc__)
    return 0


if __name__ == "__main__":
    sys.exit(main() or 0)
