"""Remote scanner nodes: tokens, job dispatch, progress and result ingest.

A scanner node is a machine you control that runs the same `easm/scanner.py` pipeline locally. The central console
keeps ownership of the inventory, the baseline diff, the Events feed and alert delivery — the worker only measures.

Only a SHA-256 hash of a node token is stored. The token is returned once, when the node is created; every worker
request authenticates with `Authorization: Bearer <token>`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import threading
from datetime import datetime, timedelta, timezone

from . import db, evidence, findings, policy, scanner
from . import policy as _policy_mod   # `policy` is shadowed by dispatch()'s argument

NODE_ONLINE_SECONDS = 120
JOB_STALE_SECONDS = int(os.environ.get("EASM_NODE_STALE_SECONDS") or 900)
# a queued job no scanner claims within this long is closed (the scanner was switched off, renamed, never deployed)
QUEUE_TTL_SECONDS = int(os.environ.get("EASM_NODE_QUEUE_TTL") or 86400)
# finished remote jobs kept per scanner (their scans, findings and artifacts stay — only the dispatch record goes)
KEEP_FINISHED = int(os.environ.get("EASM_NODE_KEEP_FINISHED") or 500)
STALE_MESSAGE = "The scanner stopped reporting — the job was closed as failed"
OUTPUT_TAIL = 8000
MAX_ARTIFACTS = 3000
_INGEST_LOCK = threading.Lock()
_DISPATCH_LOCK = threading.Lock()   # the "already queued or running?" check and the insert happen as one step
# a scanner that stops reporting mid-scan gets its job put back in the queue this many times before it is failed
REQUEUE_LIMIT = max(0, int(os.environ.get("EASM_NODE_REQUEUE") or 1))
REQUEUED_MESSAGE = "The scanner stopped reporting — the scan was put back in the queue"
# a worker that sends no worker id (an agent older than worker slots) is slot "0"
LEGACY_WORKER = "0"
PIN_NODE, PIN_POOL, PIN_PREFER = 1, 0, 2   # remote_jobs.pinned (see db.py)


def worker_of(data):
    """The worker slot a request comes from: the agent sends `worker` (EASM_AGENT_SLOTS); older agents send none."""
    w = str((data or {}).get("worker") or "").strip()[:80]
    return w or LEGACY_WORKER


def _claimant(row):
    return str(row.get("claimed_by") or LEGACY_WORKER)


def _now():
    return db.now()


def _iso(dt=None):
    return db.iso(dt)


def _age_seconds(ts):
    if not ts:
        return None
    try:
        return max(0, int((_now() - datetime.strptime(ts, db.ISO).replace(tzinfo=timezone.utc)).total_seconds()))
    except (TypeError, ValueError):
        return None


def hash_token(token):
    return hashlib.sha256(str(token or "").encode("utf-8")).hexdigest()


def create_node(name, actor=""):
    name = str(name or "").strip()[:120]
    if not name:
        raise ValueError("Give the scanner a name")
    token = secrets.token_urlsafe(32)
    hint = token[:6] + "…" + token[-4:]
    cur = db.get_conn().execute(
        "INSERT INTO scanner_nodes(name, token_hash, token_hint, created_at, created_by) VALUES (?,?,?,?,?)",
        (name, hash_token(token), hint, _iso(), str(actor or "")[:120]))
    db.get_conn().commit()
    return db.one("SELECT * FROM scanner_nodes WHERE id=?", (cur.lastrowid,)), token


def list_nodes():
    rows = db.rows("""SELECT n.*,
                             (SELECT COUNT(*) FROM remote_jobs j WHERE j.node_id=n.id AND j.status='queued') queued,
                             (SELECT COUNT(*) FROM remote_jobs j WHERE j.node_id=n.id AND j.status='running') running,
                             (SELECT COUNT(*) FROM remote_jobs j WHERE j.node_id=n.id AND j.status IN ('done','error','cancelled')) finished
                        FROM scanner_nodes n ORDER BY n.id""")
    for r in rows:
        age = _age_seconds(r.get("last_seen_at"))
        r["online"] = age is not None and age <= NODE_ONLINE_SECONDS
        r["seen_seconds"] = age
        r["tools"] = _json(r.get("tools"), [])
        r.pop("token_hash", None)
    return rows


def rotate_token(node_id):
    """A new token for an existing scanner; the old one stops working at once. The scanner keeps its id, name and
    history — only the worker's EASM_NODE_TOKEN has to be updated. Returns (node, token) or None."""
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node:
        return None
    token = secrets.token_urlsafe(32)
    db.get_conn().execute("UPDATE scanner_nodes SET token_hash=?, token_hint=?, token_rotated_at=? WHERE id=?",
                          (hash_token(token), token[:6] + "…" + token[-4:], _iso(), node["id"]))
    db.get_conn().commit()
    return db.one("SELECT * FROM scanner_nodes WHERE id=?", (node["id"],)), token


def delete_node(node_id):
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node:
        return False
    active = db.one("SELECT COUNT(*) n FROM remote_jobs WHERE node_id=? AND status IN ('queued','running','ingesting')", (node["id"],))["n"]
    if active:
        raise ValueError("This scanner still has a queued or running scan — cancel it before deleting the scanner")
    db.get_conn().execute("DELETE FROM scanner_nodes WHERE id=?", (node["id"],))
    db.get_conn().commit()
    return True


def authenticate_node(node_id, token):
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node or not token:
        return None
    if not hmac.compare_digest(node["token_hash"], hash_token(token)):
        return None
    return node


def touch(node, meta=None, ip=""):
    meta = meta or {}
    tools = meta.get("tools")
    tools = json.dumps([str(t)[:40] for t in tools][:60]) if isinstance(tools, list) else None
    try:
        slots = max(1, min(64, int(meta.get("slots")))) if meta.get("slots") not in (None, "") else None
    except (TypeError, ValueError):
        slots = None
    db.get_conn().execute(
        """UPDATE scanner_nodes SET last_seen_at=?, last_ip=?, version=COALESCE(NULLIF(?,''), version), status='online',
           tools=COALESCE(?, tools), hostname=COALESCE(NULLIF(?,''), hostname), slots=COALESCE(?, slots) WHERE id=?""",
        (_iso(), str(ip or "")[:64], str(meta.get("version") or "")[:80], tools, str(meta.get("hostname") or "")[:120],
         slots, node["id"]))
    db.get_conn().commit()


def pick_node():
    """The scanner a remote-only console sends a scan to: the `default_scanner_id` setting when that scanner exists,
    otherwise the online scanner with the shortest queue, otherwise any scanner (the job waits for it to come
    online). None when no scanner is registered."""
    pref = str(db.get_settings().get("default_scanner_id") or "").strip()
    if pref.isdigit():
        node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(pref),))
        if node:
            return node
    rows = list_nodes()
    if not rows:
        return None
    # least loaded per worker slot: a scanner that runs four scans at once takes four times the queue
    rows.sort(key=lambda r: (not r["online"], ((r.get("queued") or 0) + (r.get("running") or 0)) / max(1, r.get("slots") or 1),
                             r["id"]))
    return db.one("SELECT * FROM scanner_nodes WHERE id=?", (rows[0]["id"],))


def _pin_for(node, target):
    """How tightly a job stays on `node` when the caller did not say: a seed pinned to that scanner (targets.scanner_id)
    stays there; a job sent to the default scanner (default_scanner_id) stays there unless that scanner has been
    offline for a while; any other job may be taken by whichever online scanner has a free slot."""
    try:
        if target.get("scanner_id") and int(target["scanner_id"]) == int(node["id"]):
            return PIN_NODE
    except (TypeError, ValueError):
        pass
    if str(db.get_settings().get("default_scanner_id") or "").strip() == str(node["id"]):
        return PIN_PREFER
    return PIN_POOL


def dispatch(node_id, target, mode="full", deep=False, asset_ips=None, policy="ondemand", trigger="manual", profile=None,
             profile_source=None, pinned=None):
    """Queue one scan for a node. Returns (remote_job_id, scan_id). `profile` (a built-in or saved profile key) runs
    that profile's steps instead of the policy's for this scan only; the scanner receives them in the job's settings
    (resolved here when it claims the job, so a saved profile never has to exist on the scanner).
    `profile_source` (run | seed | cadence) is recorded on the scan row: why the run uses those steps.
    `pinned` (PIN_NODE / PIN_POOL / PIN_PREFER): whether another scanner may take the job; None decides from the seed
    and the default scanner (_pin_for)."""
    profile = str(profile).strip().lower() if profile and _policy_mod.is_profile(profile) else None
    if mode != "full":
        profile, profile_source = None, None
    elif profile_source not in ("run", "seed", "cadence") or (profile_source == "cadence" and profile):
        profile_source = "run" if profile else "cadence"
    elif not profile:
        profile_source = "cadence"
    node = db.one("SELECT * FROM scanner_nodes WHERE id=?", (int(node_id),))
    if not node:
        raise ValueError("No such scanner")
    tid = int(target["id"])
    pinned = _pin_for(node, target) if pinned not in (PIN_NODE, PIN_POOL, PIN_PREFER) else pinned
    asset_ips = sorted({str(x).strip() for x in (asset_ips or []) if str(x).strip()})
    label = target.get("label") or target.get("value") or f"target {tid}"
    scope = label if not asset_ips else (", ".join(asset_ips[:3]) + (f" +{len(asset_ips) - 3} more" if len(asset_ips) > 3 else ""))
    # The check and the insert are one step: two Scan-now clicks (or the scheduler and a click) at the same moment used
    # to both pass the check and queue the same seed twice. The lock covers this process's threads, the IMMEDIATE
    # transaction any other process writing the same database.
    with _DISPATCH_LOCK:
        c = db.get_conn()
        c.execute("BEGIN IMMEDIATE")
        try:
            rid, sid = _dispatch_locked(c, node, tid, mode, deep, asset_ips, policy, trigger, profile, profile_source,
                                        pinned, scope)
            c.execute("COMMIT")
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
    return rid, sid


def _dispatch_locked(c, node, tid, mode, deep, asset_ips, policy, trigger, profile, profile_source, pinned, scope):
    if c.execute("SELECT 1 FROM remote_jobs WHERE target_id=? AND status IN ('queued','running','ingesting') LIMIT 1",
                 (tid,)).fetchone():
        raise ValueError("That seed is already queued or running on a remote scanner")
    for j in scanner.jobs_snapshot():
        if j.get("running") and (scanner._job_scope(j) is None or tid in scanner._job_scope(j)):
            raise ValueError("That seed is already being scanned on this server")
    sid = c.execute(
        """INSERT INTO scans(target_id, scope, kind, profile, status, started_at, tool, trigger, asset_ips, message,
                             scan_profile, policy, profile_source)
           VALUES (?,?,?, 'standard', 'running', ?, ?, ?, ?, ?, ?, ?, ?)""",
        (tid, scope, mode, _iso(), f"remote:{node['name']}", str(trigger or "manual"), json.dumps(asset_ips),
         f"Queued on {node['name']}", profile, (policy or "ondemand") if mode == "full" else None,
         profile_source)).lastrowid
    rid = c.execute(
        """INSERT INTO remote_jobs(node_id, scan_id, target_id, mode, deep, policy, asset_ips, status, created_at, message,
                                   profile, pinned, attempts)
           VALUES (?,?,?,?,?,?,?, 'queued', ?, ?, ?, ?, 0)""",
        (node["id"], sid, tid, mode, 1 if deep else 0, policy or "ondemand", json.dumps(asset_ips), _iso(),
         f"Queued on {node['name']}", profile, pinned)).lastrowid
    return rid, sid


def _target_of(row):
    t = db.one("SELECT id, label, kind, value, max_ips, enabled FROM targets WHERE id=?", (row.get("target_id"),))
    return t or {}


def _claim(node, worker):
    """Atomically take the next queued job for one free worker slot of `node`: its own oldest queued job first, else the
    oldest job of another scanner that any scanner may run (pinned 0), or whose default scanner has been offline for
    longer than NODE_ONLINE_SECONDS (pinned 2). Two slots (or two scanners) asking at once never get the same job: the
    UPDATE only succeeds while the job is still queued on the scanner it was read from. -> the claimed row or None."""
    nid = int(node["id"])
    for _ in range(8):
        cand = db.one("SELECT id, node_id FROM remote_jobs WHERE node_id=? AND status='queued' ORDER BY id LIMIT 1", (nid,))
        if not cand:
            cutoff = _iso(_now() - timedelta(seconds=NODE_ONLINE_SECONDS))
            cand = db.one("""SELECT j.id, j.node_id FROM remote_jobs j LEFT JOIN scanner_nodes n ON n.id=j.node_id
                              WHERE j.status='queued' AND j.node_id<>?
                                AND (COALESCE(j.pinned,1)=0
                                     OR (j.pinned=2 AND (n.last_seen_at IS NULL OR n.last_seen_at<?)))
                              ORDER BY j.id LIMIT 1""", (nid, cutoff))
        if not cand:
            return None
        cur = db.get_conn().execute(
            """UPDATE remote_jobs SET status='running', node_id=?, claimed_by=?, started_at=?, heartbeat_at=?, progress=NULL,
                      message=? WHERE id=? AND status='queued' AND node_id=?""",
            (nid, worker, _iso(), _iso(), f"Claimed by {node['name']}", cand["id"], cand["node_id"]))
        db.get_conn().commit()
        if cur.rowcount != 1:
            continue   # another slot or scanner took it a moment earlier: look again
        row = db.one("SELECT * FROM remote_jobs WHERE id=?", (cand["id"],))
        if int(cand["node_id"]) != nid and row.get("scan_id"):
            # taken over from another scanner: the scan says where it really runs
            db.get_conn().execute("UPDATE scans SET tool=?, message=? WHERE id=?",
                                  (f"remote:{node['name']}", f"Taken over by {node['name']}", row["scan_id"]))
            db.get_conn().commit()
        return row
    return None


def next_job(node, meta=None, ip=""):
    """Heartbeat plus claim for one worker slot (`meta["worker"]`): the job this slot already has in flight (it
    restarted mid-scan), else a newly claimed queued job (_claim). A running job is only ever handed back to the slot
    that claimed it: another slot, or a second process with the same token, gets a different job."""
    touch(node, meta, ip)
    sweep_stale()
    worker = worker_of(meta)
    row = db.one("""SELECT * FROM remote_jobs WHERE node_id=? AND status='running' AND COALESCE(claimed_by,?)=?
                    ORDER BY id LIMIT 1""", (node["id"], LEGACY_WORKER, worker))
    if not row:
        row = _claim(node, worker)
    if not row:
        return None
    target = _target_of(row)
    if not target:
        _fail_job(row, "The seed for this job no longer exists")
        return None
    if not target.get("enabled"):
        _fail_job(row, "The seed was disabled before the scanner picked this scan up")
        return None
    try:
        asset_ips = json.loads(row.get("asset_ips") or "[]")
    except (TypeError, ValueError):
        asset_ips = []
    return {
        "id": row["id"],
        "scan_id": row["scan_id"],
        "mode": row.get("mode") or "full",
        "deep": bool(row.get("deep")),
        "policy": row.get("policy") or "ondemand",
        "profile": row.get("profile") or "",
        "asset_ips": asset_ips,
        "cancel_requested": bool(row.get("cancel_requested")),
        "target": target,
        "settings": policy.run_settings(db.get_settings(), row.get("policy") or "ondemand", row.get("profile")),
    }


def progress(node, job_id, data):
    row = db.one("SELECT * FROM remote_jobs WHERE id=? AND node_id=?", (int(job_id), node["id"]))
    if not row or row["status"] not in ("running", "ingesting"):
        return None
    if row["status"] == "running" and _claimant(row) != worker_of(data):
        return None   # the job was put back in the queue and another slot runs it now: that slot's heartbeat counts
    allowed = ("phase", "done", "total", "overall", "hosts", "ports", "vulns", "live")
    payload = {k: data.get(k) for k in allowed if data.get(k) is not None}
    db.get_conn().execute("UPDATE remote_jobs SET progress=?, heartbeat_at=?, message=? WHERE id=?",
                          (json.dumps(payload), _iso(), str(data.get("message") or row.get("message") or "")[:500], row["id"]))
    db.get_conn().execute("UPDATE scanner_nodes SET last_seen_at=?, status='online' WHERE id=?", (_iso(), node["id"]))
    db.get_conn().commit()
    return bool(row.get("cancel_requested"))


def cancel(job_id):
    """Cancel a queued job immediately; ask a running worker to stop at its next checkpoint."""
    row = db.one("SELECT * FROM remote_jobs WHERE id=?", (int(job_id),))
    if not row or row["status"] not in ("queued", "running"):
        return None
    if row["status"] == "queued":
        db.get_conn().execute("UPDATE remote_jobs SET status='cancelled', finished_at=?, message=? WHERE id=?",
                              (_iso(), "Cancelled before a scanner picked it up", row["id"]))
        if row.get("scan_id"):
            db.get_conn().execute("UPDATE scans SET status='cancelled', finished_at=?, message=? WHERE id=?",
                                  (_iso(), "Cancelled before a scanner picked it up", row["scan_id"]))
        db.get_conn().commit()
        return "queued"
    db.get_conn().execute("UPDATE remote_jobs SET cancel_requested=1, message=? WHERE id=?",
                          ("Cancellation requested", row["id"]))
    db.get_conn().commit()
    return "running"


def _fail_job(row, message, cancelled=False):
    status = "cancelled" if cancelled else "error"
    db.get_conn().execute("UPDATE remote_jobs SET status=?, finished_at=?, message=? WHERE id=?",
                          (status, _iso(), str(message or "")[:500], row["id"]))
    if row.get("scan_id"):
        db.get_conn().execute("UPDATE scans SET status=?, finished_at=?, message=? WHERE id=?",
                              (status, _iso(), str(message or "")[:500], row["scan_id"]))
    db.get_conn().commit()


def sweep_stale():
    """A worker that stops heartbeating mid-scan must not leave a job 'running' forever, a job no scanner ever claims
    must not sit 'queued' forever, and the finished-job history is kept bounded."""
    for row in db.rows("SELECT * FROM remote_jobs WHERE status IN ('running','ingesting')"):
        age = _age_seconds(row.get("heartbeat_at") or row.get("started_at"))
        limit = JOB_STALE_SECONDS * (4 if row.get("status") == "ingesting" else 1)
        if age is not None and age > limit:
            if (row["status"] == "running" and not row.get("cancel_requested")
                    and int(row.get("attempts") or 0) < REQUEUE_LIMIT and _requeue(row)):
                continue
            _fail_job(row, STALE_MESSAGE, cancelled=bool(row.get("cancel_requested")))
    pool_alive = None
    for row in db.rows("SELECT * FROM remote_jobs WHERE status='queued'"):
        age = _age_seconds(row.get("created_at"))
        if age is not None and age > QUEUE_TTL_SECONDS:
            if int(row.get("pinned") if row.get("pinned") is not None else PIN_NODE) != PIN_NODE:
                # any online scanner may still take it: it waits, it is not lost
                if pool_alive is None:
                    pool_alive = any(n["online"] for n in list_nodes())
                if pool_alive:
                    continue
            _fail_job(row, f"No scanner picked this scan up within {QUEUE_TTL_SECONDS // 3600} h — check that the scanner is running")
    prune_finished()


def _requeue(row):
    """Put a job whose scanner stopped reporting back in the queue (once, REQUEUE_LIMIT): a restarted worker slot, or
    any other scanner allowed to run it, starts it again. -> True when it was re-queued."""
    cur = db.get_conn().execute(
        """UPDATE remote_jobs SET status='queued', claimed_by=NULL, started_at=NULL, heartbeat_at=NULL, progress=NULL,
                  attempts=COALESCE(attempts,0)+1, created_at=?, message=? WHERE id=? AND status='running'""",
        (_iso(), REQUEUED_MESSAGE, row["id"]))
    if cur.rowcount and row.get("scan_id"):
        db.get_conn().execute("UPDATE scans SET message=? WHERE id=? AND status='running'", (REQUEUED_MESSAGE, row["scan_id"]))
    db.get_conn().commit()
    return bool(cur.rowcount)


def prune_finished(keep=None):
    """Drop the oldest finished dispatch records beyond `keep` per scanner. -> rows deleted."""
    keep = KEEP_FINISHED if keep is None else keep
    n = 0
    for node in db.rows("SELECT id FROM scanner_nodes"):
        n += db.get_conn().execute(
            """DELETE FROM remote_jobs WHERE node_id=? AND status IN ('done','error','cancelled') AND id NOT IN
               (SELECT id FROM remote_jobs WHERE node_id=? AND status IN ('done','error','cancelled') ORDER BY id DESC LIMIT ?)""",
            (node["id"], node["id"], keep)).rowcount
    if n:
        db.get_conn().commit()
    return n


def _json(value, fallback):
    if value in (None, ""):
        return fallback
    if isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except (TypeError, ValueError):
        return fallback


def _port(p):
    return {"port": int(p["port"]), "proto": p.get("proto") or "tcp", "service": p.get("service") or "",
            "product": p.get("product") or "", "version": p.get("version") or "",
            "extrainfo": p.get("extrainfo") or "", "source": p.get("source") or "remote",
            "tls": _json(p.get("tls"), None), "http": _json(p.get("http"), None),
            **({"service_hint": str(p["service_hint"])[:40]} if p.get("service_hint") else {})}


def _vuln(v):
    return {"port": int(v.get("port") or 0), "vuln_id": v.get("vuln_id") or "", "name": v.get("name") or "",
            "severity": v.get("severity") or "unknown", "cvss": v.get("cvss") or 0,
            "source": v.get("source") or "remote", "info": _json(v.get("info"), {}),
            "category": v.get("category") or "", "kev": v.get("kev") or 0, "epss": v.get("epss") or 0,
            "remediation": v.get("remediation") or ""}


def _web(w, files=None):
    files = files or {}
    return {"port": int(w["port"]), "scheme": w.get("scheme") or "http", "status": w.get("status"),
            "title": w.get("title") or "", "server": w.get("server") or "",
            "tech": _json(w.get("tech"), []), "headers": _json(w.get("headers"), {}),
            "missing_headers": _json(w.get("missing_headers"), []), "tls_grade": w.get("tls_grade") or "",
            "tls": _json(w.get("tls"), None), "cdn": w.get("cdn") or "", "waf": w.get("waf") or "",
            "source": w.get("source") or "remote",
            # only a file that came with the upload: the scanner's own path means nothing on this machine
            "screenshot": files.get(("screenshots", os.path.basename(str(w.get("screenshot") or "")))) or ""}


MEDIA_KINDS = ("screenshots", "snapshots", "mirror")
_SAFE_NAME = re.compile(r"[^A-Za-z0-9._-]+")
MEDIA_MAX_FILE = 8 * 1024 * 1024


def store_media(media, prefix):
    """Write the files a scanner sent (screenshots, page snapshots, mirrored pages) into this console's own data folders.
    -> {(kind, original name): stored value} — the file name for a screenshot (served from /shots), the full path for
    the others. Names are reduced to a safe basename with the scanner's prefix, so nothing can be written outside the
    data folders and two scanners never overwrite each other's files."""
    out = {}
    data_dir = os.path.dirname(os.path.abspath(db.DB_PATH))
    for m in media or []:
        kind, name = str(m.get("kind") or ""), os.path.basename(str(m.get("name") or ""))
        if kind not in MEDIA_KINDS or not name or name in (".", ".."):
            continue
        try:
            raw = base64.b64decode(str(m.get("data") or ""), validate=True)
        except (ValueError, TypeError):
            continue
        if not raw or len(raw) > MEDIA_MAX_FILE:
            continue
        safe = (prefix + "-" + _SAFE_NAME.sub("_", name))[:180]
        folder = os.path.join(data_dir, kind)
        os.makedirs(folder, exist_ok=True)
        path = os.path.join(folder, safe)
        try:
            with open(path, "wb") as fh:
                fh.write(raw)
        except OSError:
            continue
        out[(kind, name)] = safe if kind == "screenshots" else path
    return out


def _store_extras(payload, tid, sid, files):
    """The parts of a remote result `_apply_host` does not cover: passive intelligence (RDAP / routing profile,
    reputation verdicts), whois and CDN on hosts, page snapshot facts on web rows, mirrored page rows and e-mail
    identities."""
    c = db.get_conn()
    known = {r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE last_scan_id=?", (sid,))}
    for r in (payload.get("intel") or [])[:20000]:
        ip, src = str(r.get("ip") or ""), str(r.get("source") or "")[:60]
        if ip not in known or not src:
            continue
        data = _json(r.get("data"), {})
        if isinstance(data, dict):
            db.save_intel(c, ip, {src: data})
    for h in payload.get("hosts") or []:
        ip = str(h.get("ip") or "")
        if ip not in known:
            continue
        if h.get("whois"):
            c.execute("UPDATE hosts SET whois=? WHERE ip=?", (h["whois"] if isinstance(h["whois"], str) else json.dumps(h["whois"]), ip))
        if h.get("cdn"):
            c.execute("UPDATE hosts SET cdn=? WHERE ip=?", (str(h["cdn"])[:120], ip))
    for w in payload.get("web") or []:
        ip = str(w.get("ip") or "")
        if ip not in known or not w.get("body_hash"):
            continue
        snap = files.get(("snapshots", os.path.basename(str(w.get("snapshot_path") or ""))))
        c.execute("""UPDATE web SET body_hash=?, favicon_hash=COALESCE(?, favicon_hash), snapshot_path=COALESCE(?, snapshot_path),
                     login_form=? WHERE ip=? AND port=?""",
                  (str(w["body_hash"])[:128], w.get("favicon_hash"), snap, int(w.get("login_form") or 0), ip, int(w.get("port") or 0)))
    t = _iso()
    for ps in (payload.get("page_shots") or [])[:5000]:
        ip, url = str(ps.get("ip") or ""), str(ps.get("url") or "")[:2000]
        if ip not in known or not url.lower().startswith(("http://", "https://")):
            continue
        shot = files.get(("screenshots", os.path.basename(str(ps.get("file") or ""))))
        html = files.get(("mirror", os.path.basename(str(ps.get("html_path") or ""))))
        c.execute("""INSERT INTO page_shots(url, ip, port, file, title, status, first_seen, last_seen, last_scan_id, html_path, body_hash, size, content_type)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
                     ON CONFLICT(url) DO UPDATE SET file=COALESCE(excluded.file, page_shots.file),
                     title=COALESCE(NULLIF(excluded.title,''), page_shots.title), status=excluded.status,
                     html_path=COALESCE(excluded.html_path, page_shots.html_path), body_hash=excluded.body_hash,
                     size=excluded.size, content_type=excluded.content_type, last_seen=excluded.last_seen,
                     last_scan_id=excluded.last_scan_id, ip=excluded.ip, port=excluded.port""",
                  (url, ip, int(ps.get("port") or 0), shot, str(ps.get("title") or "")[:200], ps.get("status") or 0, t, t, sid,
                   html, ps.get("body_hash"), ps.get("size"), ps.get("content_type")))
    for i in (payload.get("identities") or [])[:5000]:
        val = str(i.get("value") or "").strip()[:320]
        if not val:
            continue
        c.execute("""INSERT INTO identities(target_id, value, type, source, context, scan_id, first_seen, last_seen)
                     VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(target_id, value, type, source)
                     DO UPDATE SET last_seen=excluded.last_seen, scan_id=excluded.scan_id""",
                  (tid, val, str(i.get("type") or "email")[:60], str(i.get("source") or "remote scanner")[:80],
                   str(i.get("context") or "")[:500], sid, t, t))
    c.commit()


def ingest(job, payload, cancelled=False):
    """Apply a worker's measured inventory to the central store, then diff/alert exactly like a local scan."""
    sid, tid = int(job["scan_id"]), int(job["target_id"])
    settings = db.get_settings()
    seed_value = (db.one("SELECT value FROM targets WHERE id=?", (tid,)) or {}).get("value")
    # a seed whose range holds hosts an earlier seed found first (hosts.target_id) is not on its first scan
    first_baseline = not (db.one("SELECT 1 FROM ports p JOIN hosts h ON h.ip=p.ip WHERE h.target_id=? LIMIT 1", (tid,))
                          or scanner.seed_range_has_ports(db.get_conn(), seed_value))
    scan_status = str((payload.get("scan") or {}).get("status") or "ok").lower()
    partial = bool(cancelled or scan_status == "error")
    ran = {str(x) for x in (payload.get("ran_engines") or [])}
    close_vulns = bool(payload.get("close_vulns")) and not partial
    close_ports = bool(payload.get("close_ports")) and not partial
    udp_probed = bool(payload.get("udp_probed"))

    failed_by_ip = {}
    for f in payload.get("engine_failures") or []:
        failed_by_ip.setdefault(str(f.get("ip") or ""), set()).add(str(f.get("engine") or "").lower())

    recs = {}
    host_rows = payload.get("hosts") or []

    def rec(ip):
        if ip not in recs:
            recs[ip] = {"ports": [], "vulns": [], "web": [], "hostname": "", "os_guess": "", "os_source": "", "os_detail": ""}
        return recs[ip]

    for h in host_rows:
        ip = str(h.get("ip") or "")
        if not ip:
            continue
        r = rec(ip)
        r["hostname"] = h.get("hostname") or ""
        r["os_guess"] = h.get("os_guess") or ""
        r["os_source"] = h.get("os_source") or ""
        r["os_detail"] = h.get("os_detail") or ""
    refuted = {}   # ip -> {(port, proto)} the worker's nmap probed and did not find open (check_note set)
    for p in payload.get("ports") or []:
        ip = str(p.get("ip") or "")
        if ip:
            rec(ip)["ports"].append(_port(p))
            if p.get("check_note"):
                refuted.setdefault(ip, set()).add((int(p["port"]), p.get("proto") or "tcp"))
    for v in payload.get("vulns") or []:
        ip = str(v.get("ip") or "")
        if ip:
            rec(ip)["vulns"].append(_vuln(v))
    files = store_media(payload.get("media"), f"node{job.get('node_id') or 0}")
    for w in payload.get("web") or []:
        ip = str(w.get("ip") or "")
        if ip:
            rec(ip)["web"].append(_web(w, files))

    # addresses of a domain's names the scanner only asked the internet databases about: nothing it swept, so only
    # those databases may close what they claimed there, and no port of theirs closes on this result
    passive_only = {str(x) for x in (payload.get("passive_only_ips") or [])}
    passive_ran = {x for x in ran if evidence.classify(x) == "passive"} | {"passive"}
    errors = []
    applied = 0
    for ip in sorted(recs):
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            errors.append(f"ignored {ip[:60]}")
            continue
        failed = failed_by_ip.get(ip, set())
        try:
            with _INGEST_LOCK:
                scanner._apply_host(
                    sid, ip, recs[ip], settings, first_baseline, partial=partial, target_id=tid,
                    close_vulns=close_vulns, udp_probed=udp_probed and ip not in passive_only,
                    ran_engines=(ran & passive_ran) if ip in passive_only else ran,
                    close_ports=close_ports and not failed and ip not in passive_only,
                    failed_engines=failed, nuclei_skipped=set(payload.get("nuclei_skipped") or ()),
                    refuted=refuted.get(ip, set()))
            applied += 1
        except Exception as exc:  # noqa: BLE001 - one bad host must not lose the rest of the run
            errors.append(f"{ip}: {exc}")
    if close_ports and (job.get("mode") or "full") in ("full", "fast"):
        # silent addresses of a name or a single address are kept as assets that are not live, as in a local scan
        swept = {str(x.get("ip") or "") for x in payload.get("port_scanned") or [] if isinstance(x, dict)} - passive_only
        # a laptop's list can hold addresses of its other seeds: only this scan's own ones may become assets of this seed
        kind, name = db.parse_scope(seed_value)[0], str(seed_value or "").strip().lower().rstrip(".")
        chosen = {str(x) for x in payload.get("asset_ips") or []}
        own = chosen or ({name} if kind == "ip" else set() if kind != "host" else {str(x) for x in payload.get("scope_ips") or []} | {
            str(r.get("value") or "") for r in payload.get("dns_records") or []
            if r.get("type") in ("A", "AAAA") and str(r.get("host") or "").lower().rstrip(".") == name})
        with _INGEST_LOCK:
            scanner.keep_silent_host(db.get_conn(), [(ip, tid, name if kind == "host" and not chosen else "") for ip in sorted(swept & own)], sid)
            db.mark_port_scanned(db.get_conn(), swept)
    if not partial and recs:
        try:   # why each measured host belongs to the organisation, as a local scan's tail does
            from . import attribution
            attribution.refresh_hosts(sorted(recs), scan_id=sid, s=settings)
        except Exception as exc:  # noqa: BLE001 - attribution is context; it must not fail the ingest
            errors.append(f"attribution: {str(exc)[:120]}")
    offline = 0
    if (not partial and not first_baseline and not payload.get("asset_ips") and close_ports
            and (job.get("mode") or "full") in ("full", "fast")):
        # The worker starts from an empty local DB, so it cannot diff "host no longer answers" itself. Compare the
        # central seed's known-up hosts against the hosts this run measured; a host missing from N consecutive
        # authoritative runs goes offline and closes its surface, exactly like a local scan's tail.
        need = scanner._miss_threshold(settings)
        failed_global = {str(f.get("engine") or "").lower() for f in (payload.get("engine_failures") or [])}
        if not ({"nmap", "discovery", "naabu", "masscan"} & failed_global):
            live = {r["ip"]: dict(r) for r in db.rows("SELECT ip, COALESCE(miss_count,0) mc FROM hosts WHERE up=1 AND target_id=?", (tid,))}
            live.update({r["ip"]: dict(r) for r in scanner.seed_range_live_hosts(db.get_conn(), [seed_value])})
            # a host is seen only when one of the worker's own engines got an answer from it, as in a local scan: an
            # InternetDB record still listing a dead address in the payload kept it up for ever
            # (the worker's host list holds the hosts it found live)
            answered = {str(h.get("ip") or "") for h in host_rows} | {
                ip for ip, r in recs.items()
                if any(evidence.classify(x.get("source")) != "passive" for x in (r.get("ports") or []) + (r.get("web") or []))}
            # a sub-domain's address the worker did not sweep (the domain's own scan covers the apex only)
            scope_ips = {str(x) for x in (payload.get("scope_ips") or [])}
            not_swept = scanner.name_only_addresses(tid, seed_value, scope_ips)
            if scope_ips and db.parse_scope(seed_value)[0] == "host":
                # and any other host filed under the domain that the worker did not cover, as in a local scan
                not_swept |= set(live) - scope_ips
            if not scope_ips:
                not_swept -= {str(r.get("value") or "") for r in (payload.get("dns_records") or [])
                              if str(r.get("host") or "").lower().rstrip(".") == str(seed_value or "").lower().rstrip(".")
                              and r.get("type") == "A"}
            for h in sorted(live.values(), key=lambda r: r["ip"]):
                ip = h["ip"]
                if ip in answered or ip in passive_only or ip in not_swept:
                    continue
                failed = failed_by_ip.get(ip, set())
                if {"nmap", "discovery", "naabu", "masscan"} & failed:
                    continue
                mc = h["mc"] + 1
                if mc < need:
                    db.get_conn().execute("UPDATE hosts SET miss_count=? WHERE ip=?", (mc, ip))
                    continue
                db.get_conn().execute("UPDATE hosts SET up=0, miss_count=? WHERE ip=?", (mc, ip))
                cid = scanner._change(sid, ip, None, "host_down", "low",
                                      f"Host {ip} was reachable before but did not answer in {mc} consecutive scans")
                if settings.get("alert_new_host") == "1":
                    scanner._raise_alert("host_down", "low", ip, None, f"Host offline: {ip}",
                                         "Reachable before, unreachable now", cid)
                live = [(x["port"], x["proto"]) for x in db.rows(
                    "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                for _ in range(need):
                    scanner._miss_ports(sid, ip, live, settings, False)
                    live = [(x["port"], x["proto"]) for x in db.rows(
                        "SELECT port, proto FROM ports WHERE ip=? AND state IN ('open','unverified')", (ip,))]
                    if not live:
                        break
                db.get_conn().execute("UPDATE vulns SET status='fixed', miss_count=? WHERE ip=? AND status IN ('open','in-progress')",
                                      (need, ip))
                db.get_conn().execute("UPDATE hosts SET open_ports=0 WHERE ip=?", (ip,))
                findings.rescore_hosts([ip])   # nothing open is left to score: its old risk no longer applies
                offline += 1
            db.get_conn().commit()

    # ASN / ownership learned by the worker
    for h in host_rows:
        if not h.get("ip"):
            continue
        if any(h.get(k) for k in ("asn", "asn_holder", "netname", "country", "org")):
            db.get_conn().execute("""UPDATE hosts SET asn=COALESCE(NULLIF(?,''),asn), asn_holder=COALESCE(NULLIF(?,''),asn_holder),
                                     netname=COALESCE(NULLIF(?,''),netname), country=COALESCE(NULLIF(?,''),country),
                                     org=COALESCE(NULLIF(?,''),org), identity_at=COALESCE(NULLIF(identity_at,''),?) WHERE ip=?""",
                                  (h.get("asn") or "", h.get("asn_holder") or "", h.get("netname") or "",
                                   h.get("country") or "", h.get("org") or "", _iso(), h["ip"]))

    if payload.get("subdomains"):
        # with DNS records in the result the scanner looked every name up: a name without an address does not resolve
        scanner._store_subdomains(tid, [{**s, "resolved": bool(payload.get("dns_records")), "ips": [x for x in str(s.get("ips") or "").split(",") if x]}
                                         for s in payload["subdomains"]], sid)
    if payload.get("dns_records"):
        scanner._store_dns(tid, payload["dns_records"])
    if payload.get("takeovers"):
        scanner._store_takeovers(tid, sid, payload["takeovers"])

    try:
        _store_extras(payload, tid, sid, files)
    except Exception as exc:  # noqa: BLE001 - the measured inventory is already stored; extras must not undo it
        errors.append(f"extras: {str(exc)[:120]}")
    c = db.get_conn()
    for f in (payload.get("engine_failures") or [])[:5000]:
        c.execute("""INSERT OR REPLACE INTO scan_engine_failures(scan_id, target_id, ip, engine, error, status, attempts, created_at, updated_at)
                     VALUES (?,?,?,?,?,?,?,?,?)""",
                  (sid, tid, str(f.get("ip") or ""), str(f.get("engine") or ""), str(f.get("error") or "")[:1000],
                   str(f.get("status") or "failed"), int(f.get("attempts") or 0), f.get("created_at") or _iso(),
                   f.get("updated_at") or _iso()))
    for a in (payload.get("artifacts") or [])[:MAX_ARTIFACTS]:
        c.execute("""INSERT INTO scan_artifacts(scan_id, job_id, target_id, ip, phase, tool, command, exit_code,
                     duration_ms, bytes_out, truncated, timed_out, cancelled, output, created_at)
                     VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (sid, 0, tid, a.get("ip") or "", a.get("phase") or "", a.get("tool") or "", a.get("command") or "",
                   a.get("exit_code"), a.get("duration_ms") or 0, a.get("bytes_out") or 0,
                   1 if a.get("truncated") else 0, 1 if a.get("timed_out") else 0, 1 if a.get("cancelled") else 0,
                   str(a.get("output") or "")[-OUTPUT_TAIL:], a.get("created_at") or _iso()))
    c.commit()

    # active findings of this scan (open, measured or confirmed / likely); all beside it
    total_up, total_ports, vt_scan = scanner.scan_counts(sid, passive_only)
    total_vulns = vt_scan["active"]
    total_changes = db.one("SELECT COUNT(*) n FROM changes WHERE scan_id=?", (sid,))["n"]
    state = "cancelled" if cancelled else ("error" if scan_status == "error" else "ok")
    # addresses in scope, as a local scan records it (the seed's size): the number of hosts that answered went here, so
    # a /26 synced from the laptop read "5 of 5 hosts answered" instead of "5 of 64", and skewed the time estimates
    seed = db.one("SELECT value FROM targets WHERE id=?", (tid,)) or {}
    scope_total = db.parse_scope(seed.get("value"))[2] or len(recs)
    summary = "Baseline captured" if first_baseline else f"{total_changes} change(s)"
    extra = str((payload.get("scan") or {}).get("message") or "").strip()
    if state == "cancelled":
        base = "Cancelled · " + summary
    elif state == "error":
        base = extra or "The scanner reported an error"
    elif extra and not host_rows and any(f.get("engine") == "discovery" for f in payload.get("engine_failures") or []):
        base = extra   # the seed's name had no address to scan: no "Baseline captured" for a scan of nothing
    else:
        # The worker builds its note from the same diff wording, so its leading summary is ours: say it once.
        if extra.startswith(summary + " ·"):
            extra = extra[len(summary):].lstrip(" ·")
        base = summary + (" · scanner: " + extra[:220] if extra else "")
    if offline:
        base += f" · {offline} host(s) offline"
    if errors:
        base += " · DEGRADED: " + "; ".join(errors[:2])
    c.execute("""UPDATE scans SET status=?, finished_at=?, ips_total=?, ips_up=?, ports_found=?, vulns_found=?, vulns_found_all=?,
                 changes=?, message=? WHERE id=?""",
              (state, _iso(), scope_total, total_up, total_ports, total_vulns, vt_scan["all"], total_changes, base[:2000], sid))
    c.execute("UPDATE targets SET last_scan_at=?, last_scan_id=? WHERE id=?", (_iso(), sid, tid))
    c.commit()
    if state == "ok":   # propose related assets for review in the background, as after a local scan
        from . import attribution
        try:
            ident = _policy_mod.run_settings(settings, job.get("policy") or "ondemand", job.get("profile")).get("policy_identity") == "1"
        except Exception:  # noqa: BLE001 - an unknown profile must not undo a stored result: no registry lookups then
            ident = False
        attribution.schedule([tid], sid, lookup=ident)
        if ident:
            from . import ui_domains
            ui_domains.schedule_owners()   # who owns the addresses of the names this scan found, in the background
    return {"status": state, "hosts": total_up, "ports": total_ports, "vulns": total_vulns, "vulns_all": vt_scan["all"],
            "changes": total_changes, "ingested": applied, "errors": errors[:10]}


class PushRefused(Exception):
    """A laptop push the console will not apply (status code, reason)."""
    def __init__(self, status, reason):
        super().__init__(reason)
        self.status = status


def push(node, body):
    """Apply one finished scan that a full console on a laptop ran itself (easm/sync.py).

    The laptop is the source of its own scans only: each one goes through exactly the same ingest as a remote scanner's
    result (`finish`), so this console keeps its own baseline diff, Events, alerts and the rules on what may close a
    finding. Nothing here overwrites a row wholesale. A push is applied once per (scanner, laptop scan id); a push older
    than one already applied for the same seed is refused, so a late or replayed upload cannot undo newer results. A
    seed this console does not have yet is created, pinned to the laptop's scanner entry and with no schedule of its
    own, so this console never starts scans of it by itself."""
    src_id = int(body.get("source_scan_id") or 0)
    target = body.get("target") or {}
    payload = body.get("payload")
    value = str(target.get("value") or "").strip()
    if src_id <= 0 or not value or not isinstance(payload, dict):
        raise PushRefused(400, "send source_scan_id, target.value and payload")
    kind, _data, size = db.parse_scope(value)
    if not kind:
        raise PushRefused(400, f"{value[:80]} is not a valid seed")
    done = db.one("SELECT scan_id, remote_job_id FROM sync_pushes WHERE node_id=? AND source_scan_id=?", (node["id"], src_id))
    if done:
        rj = (db.one("SELECT status, target_id FROM remote_jobs WHERE id=?", (done["remote_job_id"],))
              if done.get("remote_job_id") else None)
        if rj and rj["status"] == "running":
            # the console restarted while it ingested this push (db.recover_interrupted put the job back to running):
            # the retried push is the result it never stored, not a duplicate
            res = finish(node, done["remote_job_id"], {"ok": True, "cancelled": bool(body.get("cancelled")),
                                                       "message": body.get("message") or "", "payload": payload})
            if res is not None and not res.get("duplicate"):
                return {"ok": True, "scan_id": done["scan_id"], "target_id": rj["target_id"], **res}
        return {"ok": True, "duplicate": True, "scan_id": done["scan_id"]}
    started = str(body.get("started_at") or "")
    newer = db.one("""SELECT MAX(source_started_at) t FROM sync_pushes WHERE node_id=? AND LOWER(target_value)=LOWER(?)""",
                   (node["id"], value))
    if newer and newer.get("t") and started and started < newer["t"]:
        raise PushRefused(409, "a newer scan of this seed was already synced; this older one is not applied over it")
    c = db.get_conn()
    t = db.one("SELECT * FROM targets WHERE LOWER(value)=LOWER(?)", (value,))
    if not t:
        cur = c.execute("""INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, profile,
                                               note, created_at, surface, created_by, scanner_id)
                           VALUES (?,?,?,1,1,0,?, 'standard', ?, ?, 'external', ?, ?)""",
                        (str(target.get("label") or value)[:200], kind, value, int(target.get("max_ips") or max(1, min(size or 1, 65536))),
                         f"Added by the synced console {node['name']}", _iso(), f"sync:{node['name']}"[:80], node["id"]))
        c.commit()
        t = db.one("SELECT * FROM targets WHERE id=?", (cur.lastrowid,))
    tid = int(t["id"])
    if db.one("SELECT 1 FROM remote_jobs WHERE target_id=? AND status IN ('running','ingesting')", (tid,)):
        raise PushRefused(409, "this seed has a scan running here right now; try again when it finishes")
    mode = str(body.get("mode") or "full")
    if mode not in ("full", "fast", "passive", "nessus", "openvas"):
        mode = "full"
    asset_ips = sorted({str(x).strip() for x in (payload.get("asset_ips") or []) if str(x).strip()})
    label = t.get("label") or value
    scope = label if not asset_ips else (", ".join(asset_ips[:3]) + (f" +{len(asset_ips) - 3} more" if len(asset_ips) > 3 else ""))
    pushed_profile = str(body.get("scan_profile") or "").strip().lower()
    # the profile it ran there: a built-in, or a profile saved on that console (recorded by key even when this console
    # has no profile of that name)
    pushed_profile = pushed_profile if _policy_mod.KEY_RX.match(pushed_profile) else None
    pushed_source = str(body.get("profile_source") or "").strip().lower()
    pushed_source = pushed_source if pushed_source in ("run", "seed", "cadence") and mode == "full" else None
    pushed_policy = str(body.get("policy") or "").strip().lower()
    pushed_policy = pushed_policy if pushed_policy in _policy_mod.CADENCES and mode == "full" else None
    sid = c.execute("""INSERT INTO scans(target_id, scope, kind, profile, status, started_at, tool, trigger, asset_ips, message,
                                         scan_profile, profile_source, policy)
                       VALUES (?,?,?, 'standard', 'running', ?, ?, 'sync', ?, ?, ?, ?, ?)""",
                    (tid, scope, mode, started or _iso(), f"remote:{node['name']}", json.dumps(asset_ips),
                     f"Synced from {node['name']}", pushed_profile, pushed_source, pushed_policy)).lastrowid
    rid = c.execute("""INSERT INTO remote_jobs(node_id, scan_id, target_id, mode, deep, policy, asset_ips, status, created_at,
                                               started_at, heartbeat_at, message)
                       VALUES (?,?,?,?,0,?,?, 'running', ?, ?, ?, ?)""",
                    (node["id"], sid, tid, mode, str(body.get("policy") or "ondemand")[:40], json.dumps(asset_ips), _iso(),
                     started or _iso(), _iso(), f"Synced from {node['name']} (scan #{src_id} there)")).lastrowid
    c.execute("""INSERT INTO sync_pushes(node_id, source_scan_id, target_value, source_started_at, scan_id, remote_job_id, created_at)
                 VALUES (?,?,?,?,?,?,?)""", (node["id"], src_id, value, started, sid, rid, _iso()))
    c.commit()
    res = finish(node, rid, {"ok": True, "cancelled": bool(body.get("cancelled")), "message": body.get("message") or "",
                             "payload": payload})
    return {"ok": True, "scan_id": sid, "target_id": tid, **(res or {})}


INGESTING = {"ok": True, "ingesting": True, "status": "ingesting",
             "message": "The console is still storing this result; send it again later to learn the outcome"}


def finish(node, job_id, body):
    """A worker's result. -> the outcome; INGESTING (HTTP 202) while an earlier upload of the same result is still being
    stored, so the worker keeps its copy and asks again; None (HTTP 409) when the job is not this scanner's to close."""
    row = db.one("SELECT * FROM remote_jobs WHERE id=? AND node_id=?", (int(job_id), node["id"]))
    if not row:
        return None
    worker = worker_of(body)
    late = body.get("ok") and not body.get("cancelled")
    if ((row["status"] == "error" and str(row.get("message") or "").startswith(STALE_MESSAGE) and body.get("ok"))
            or (row["status"] == "queued" and int(row.get("attempts") or 0) > 0 and late)):
        # The console gave up on the heartbeat (failed the job, or put it back in the queue), but the scan kept running
        # and finished: its measurement is still good. Re-open the job and ingest it, saying so, instead of dropping a
        # whole scan's results.
        db.get_conn().execute("""UPDATE remote_jobs SET status='running', claimed_by=?, message=?,
                                        started_at=COALESCE(started_at, ?) WHERE id=? AND status=?""",
                              (worker, "Late result accepted after a heartbeat gap", _iso(), row["id"], row["status"]))
        db.get_conn().commit()
        row = db.one("SELECT * FROM remote_jobs WHERE id=?", (row["id"],))
    if row["status"] in ("done", "cancelled", "error"):
        return {"ok": True, "duplicate": True, "status": row["status"]}
    if row["status"] == "ingesting":
        return dict(INGESTING)
    if row["status"] != "running":
        return None
    if _claimant(row) != worker and not late:
        # the job was re-queued and another slot runs it now: a failure or a cancelled partial result from the slot
        # that lost it must not close that slot's scan (a complete result is still taken: the first one wins)
        return {"ok": True, "ignored": True, "status": "running", "message": "Another worker of this scanner runs this scan now"}
    if not body.get("ok"):
        _fail_job(row, body.get("error") or "The scanner could not run this scan", cancelled=bool(row.get("cancel_requested")))
        return {"ok": True, "status": "cancelled" if row.get("cancel_requested") else "error"}
    payload = body.get("payload")
    if not isinstance(payload, dict) or not any(k in payload for k in ("hosts", "ports", "vulns", "web", "subdomains")):
        _fail_job(row, "The scanner returned no measured results")
        return {"ok": False, "status": "error", "message": "The scanner returned no measured results"}
    # one ingest only, even when the worker retries the upload after a dropped response
    cur = db.get_conn().execute("UPDATE remote_jobs SET status='ingesting', heartbeat_at=? WHERE id=? AND status='running'",
                                (_iso(), row["id"]))
    if cur.rowcount == 0:
        now = db.one("SELECT status FROM remote_jobs WHERE id=?", (row["id"],))
        if now and now["status"] == "ingesting":
            return dict(INGESTING)   # the first upload is still being stored (its answer timed out at the worker)
        return {"ok": True, "duplicate": True, "status": now["status"]} if now and now["status"] in ("done", "cancelled", "error") else None
    db.get_conn().commit()
    if not db.one("SELECT 1 FROM targets WHERE id=?", (row["target_id"],)):
        # the seed was deleted while this scan ran: its results have nowhere to go and must not recreate its hosts
        _fail_job(row, "The seed was deleted while this scan ran; its results were discarded", cancelled=True)
        return {"ok": True, "status": "cancelled", "discarded": True}
    cancelled = bool(body.get("cancelled") or row.get("cancel_requested"))
    try:
        stats = ingest(row, body.get("payload") or {}, cancelled=cancelled)
    except Exception as exc:  # noqa: BLE001 - always close the job, then report the failure
        _fail_job(row, f"Could not ingest the scanner's results: {exc}")
        return {"ok": False, "status": "error", "message": str(exc)}
    final = "cancelled" if cancelled else ("error" if stats["status"] == "error" else "done")
    # only the ingest this call started may close the job (a sweep or a cancel in between keeps its own outcome)
    db.get_conn().execute("""UPDATE remote_jobs SET status=?, finished_at=?, heartbeat_at=?, message=?, result=?
                             WHERE id=? AND status='ingesting'""",
                          (final, _iso(), _iso(), str(body.get("message") or "")[:500],
                           json.dumps({k: v for k, v in stats.items() if k != "errors"}), row["id"]))
    db.get_conn().execute("UPDATE scanner_nodes SET last_seen_at=?, status='online' WHERE id=?", (_iso(), node["id"]))
    db.get_conn().commit()
    return {"ok": True, "status": stats["status"], **{k: v for k, v in stats.items() if k != "errors"}}


def remote_views():
    """Active remote jobs shaped like scanner.jobs_snapshot() entries (negative job ids)."""
    sweep_stale()
    rows = db.rows("""SELECT j.*, t.label scope, t.value scope_value, n.name node_name
                        FROM remote_jobs j LEFT JOIN targets t ON t.id=j.target_id
                        LEFT JOIN scanner_nodes n ON n.id=j.node_id
                       WHERE j.status IN ('queued','running','ingesting') ORDER BY j.id""")
    out = []
    for r in rows:
        p = _json(r.get("progress"), {})
        started = r.get("started_at") or r.get("created_at")
        age = _age_seconds(started)
        running = r["status"] in ("running", "ingesting")   # storing the result is still part of the scan
        overall = p.get("overall")
        if overall is None:
            overall = 0.05 if running else 0.02
        try:
            overall = min(max(float(overall), 0.01), 0.99)
        except (TypeError, ValueError):
            overall = 0.05
        live = p.get("live") if isinstance(p.get("live"), dict) else {}
        out.append({
            "job_id": -int(r["id"]), "remote_job_id": int(r["id"]), "remote": True,
            "scan_id": r.get("scan_id"), "target": r.get("scope") or r.get("scope_value") or f"target {r.get('target_id')}",
            "node": r.get("node_name") or "scanner", "mode": r.get("mode") or "full",
            "phase": ("storing results" if r["status"] == "ingesting" else
                      p.get("phase") or ("waiting for scanner" if not running else "remote scan")),
            "started_at": started, "running": True, "overall": overall, "eta": None, "elapsed": age,
            "found_ports": p.get("ports") or 0, "found_vulns": p.get("vulns") or 0,
            "live": {"hosts": p.get("hosts") or 0, "ports": live.get("ports") or [], "vulns": live.get("vulns") or []},
            "cancel_requested": bool(r.get("cancel_requested")),
        })
    return out
