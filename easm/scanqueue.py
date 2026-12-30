"""The scan queue: a scan that cannot start right away waits here instead of being refused.

Before (to v24) a scan beyond `max_concurrent_scans` (3) was refused: the Add seeds form said "scan started" for the first
three seeds and nothing for the rest, Scan now answered "queue is full", and the leftover seeds waited for the next
scheduler pass, which packed them all into ONE batch scan (one slot, one serial port sweep: 20 one-address seeds took
37 minutes on a laptop, with two of the three slots idle).

Now:
  * `submit()` starts the scan when a slot is free, and otherwise stores it in `scan_queue` (one row per request; a seed
    already waiting is not queued twice). The row survives a restart.
  * A dispatcher thread starts queued scans, oldest first, the moment a slot frees (every scan's end wakes it) and every
    few seconds anyway. A queued seed that another job is scanning stays queued and the next row is tried.
  * `max_scans()` is the worker pool size: `max_concurrent_scans`, or with 0 (the default, "auto") a size from this
    machine's CPUs and memory, so a laptop runs several scans at once without falling over. The packet ceiling
    (`scan_rate_pps`) and the heavy-tool cap (`max_tool_procs`) still bound what all of them send and run together.

Remote-only consoles queue on their scanners (easm/remote.py); this queue is for scans that run in this process.
"""
import json
import logging
import os
import threading

from . import db

log = logging.getLogger("easm.queue")

SCHEMA = """
CREATE TABLE IF NOT EXISTS scan_queue (
  id INTEGER PRIMARY KEY AUTOINCREMENT, target_id INTEGER, target_ids TEXT, mode TEXT, policy TEXT, profile TEXT,
  scan_profile TEXT, profile_source TEXT, seed_profiles INTEGER DEFAULT 1, trigger TEXT, deep INTEGER DEFAULT 0,
  asset_ips TEXT, asset_names TEXT, status TEXT DEFAULT 'queued', job_id INTEGER, message TEXT,
  created_at TEXT, started_at TEXT, created_by TEXT);
CREATE INDEX IF NOT EXISTS ix_scan_queue_status ON scan_queue(status, id);
CREATE INDEX IF NOT EXISTS ix_scan_queue_target ON scan_queue(target_id, status);
"""

POLL_SECONDS = 5          # the dispatcher looks at the queue at least this often
_WAKE = threading.Event()
_DRAIN_LOCK = threading.Lock()
_THREAD = {"t": None}
_THREAD_LOCK = threading.Lock()
_SCHEMA_DONE = {"path": None}


def _ensure_schema():
    if _SCHEMA_DONE["path"] == db.DB_PATH:
        return
    db.get_conn().executescript(SCHEMA)
    _SCHEMA_DONE["path"] = db.DB_PATH


# ---- the worker pool size ----
def _mem_gb():
    """Memory this process may use (GB): the container's cgroup limit when there is one, else the machine's."""
    for path in ("/sys/fs/cgroup/memory.max", "/sys/fs/cgroup/memory/memory.limit_in_bytes"):
        try:
            with open(path) as fh:
                raw = fh.read().strip()
            if raw and raw != "max" and int(raw) < (1 << 60):
                return int(raw) / (1 << 30)
        except (OSError, ValueError):
            pass
    try:
        with open("/proc/meminfo") as fh:
            for line in fh:
                if line.startswith("MemTotal:"):
                    return int(line.split()[1]) / (1 << 20)
    except (OSError, ValueError, IndexError):
        pass
    return 4.0


def _cpus():
    try:
        return len(os.sched_getaffinity(0)) or 1
    except (AttributeError, OSError):
        return os.cpu_count() or 1


def auto_scans(cpus=None, mem_gb=None):
    """The pool size for "auto": two scans per CPU, at most one per 0.6 GB of memory (a scan's tools peak near 0.5 GB;
    3 scans at once peaked at 2.5 GB with ZAP and nuclei), between 2 and 24."""
    cpus = cpus or _cpus()
    mem_gb = mem_gb if mem_gb is not None else _mem_gb()
    return max(2, min(24, cpus * 2, int(mem_gb / 0.6)))


def max_scans(s=None):
    """How many scans this process runs at once: `max_concurrent_scans`, 0 = auto (auto_scans)."""
    s = s if s is not None else db.get_settings()
    raw = str(s.get("max_concurrent_scans", "0")).strip().lower()
    if raw in ("", "0", "auto"):
        return auto_scans()
    try:
        return max(1, min(64, int(float(raw))))
    except (TypeError, ValueError):
        return auto_scans()


def auto_tool_procs(cpus=None):
    """`max_tool_procs` 0 = auto: three heavy tools (nmap / masscan / nuclei) per CPU, between 12 and 48. 12 was sized
    for three scans; the packet ceiling still limits what the packet-sending ones put on the wire."""
    return max(12, min(48, (cpus or _cpus()) * 3))


# ---- queue rows ----
def _dumps(v):
    return json.dumps(v) if v else None


def _same_waiting(target_id, target_ids, mode, asset_ips):
    """A queued row that already asks for this scan (so a second click or the scheduler does not queue it twice)."""
    if target_id and not asset_ips:
        return db.one("""SELECT id FROM scan_queue WHERE status='queued' AND target_id=? AND COALESCE(mode,'full')=?
                         AND COALESCE(asset_ips,'') IN ('','[]') ORDER BY id LIMIT 1""", (target_id, mode or "full"))
    if target_ids:
        key = json.dumps(sorted(int(x) for x in target_ids))
        return db.one("SELECT id FROM scan_queue WHERE status='queued' AND target_ids=? AND COALESCE(mode,'full')=? LIMIT 1",
                      (key, mode or "full"))
    if not target_id and not target_ids:
        return db.one("""SELECT id FROM scan_queue WHERE status='queued' AND target_id IS NULL AND target_ids IS NULL
                         AND COALESCE(mode,'full')=? LIMIT 1""", (mode or "full",))
    return None


def enqueue(target_id=None, profile=None, trigger="manual", mode="full", asset_ips=None, deep=False, policy=None,
            target_ids=None, scan_profile=None, profile_source=None, seed_profiles=True, asset_names=None, created_by=""):
    """Store a scan request to start when a slot is free. Returns the queue row id (an existing one when the same
    scan already waits)."""
    _ensure_schema()
    target_ids = sorted({int(x) for x in (target_ids or [])}) if not target_id else []
    with _DRAIN_LOCK:
        same = _same_waiting(target_id, target_ids, mode, asset_ips)
        if same:
            return same["id"]
        cur = db.get_conn().execute(
            """INSERT INTO scan_queue(target_id, target_ids, mode, policy, profile, scan_profile, profile_source,
                                      seed_profiles, trigger, deep, asset_ips, asset_names, status, created_at, created_by)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?, 'queued', ?, ?)""",
            (int(target_id) if target_id else None, json.dumps(target_ids) if target_ids else None, mode or "full",
             policy, profile, scan_profile, profile_source, 1 if seed_profiles else 0, trigger, 1 if deep else 0,
             _dumps(list(asset_ips or [])), _dumps({str(k): list(v) for k, v in (asset_names or {}).items()}),
             db.iso(), str(created_by or "")[:120]))
        qid = cur.lastrowid
    wake()   # the dispatcher thread (started with the scheduler, scanner.start_scheduler) looks at once
    return qid


def queued_rows(limit=500):
    _ensure_schema()
    return db.rows("""SELECT q.*, t.label target_label, t.value target_value FROM scan_queue q
                      LEFT JOIN targets t ON t.id=q.target_id WHERE q.status='queued' ORDER BY q.id LIMIT ?""", (limit,))


def queued_target_ids():
    """Seed ids that wait in the queue (a batch row counts all of its seeds)."""
    _ensure_schema()
    out = set()
    for r in db.rows("SELECT target_id, target_ids FROM scan_queue WHERE status='queued'"):
        if r["target_id"]:
            out.add(int(r["target_id"]))
        for x in json.loads(r["target_ids"] or "[]"):
            out.add(int(x))
    return out


def cancel(qid):
    """Take a waiting scan out of the queue. True when it was still waiting."""
    _ensure_schema()
    with _DRAIN_LOCK:
        n = db.get_conn().execute("UPDATE scan_queue SET status='cancelled', message='Removed from the queue', started_at=? "
                                  "WHERE id=? AND status='queued'", (db.iso(), int(qid))).rowcount
    return bool(n)


def cancel_for_target(tid):
    """A seed that is deleted or disabled leaves the queue (its own rows; it is dropped from batch rows at start)."""
    _ensure_schema()
    with _DRAIN_LOCK:
        return db.get_conn().execute("UPDATE scan_queue SET status='cancelled', message='Seed removed or disabled', "
                                     "started_at=? WHERE target_id=? AND status='queued'", (db.iso(), int(tid))).rowcount


def position(qid):
    """1-based place of a waiting row in the queue, or None."""
    _ensure_schema()
    r = db.one("SELECT COUNT(*) n FROM scan_queue WHERE status='queued' AND id<=? AND "
               "EXISTS (SELECT 1 FROM scan_queue q WHERE q.id=? AND q.status='queued')", (int(qid), int(qid)))
    return (r or {}).get("n") or None


# ---- submit / dispatch ----
def _running_count():
    from . import scanner
    return sum(1 for j in scanner.jobs_snapshot() if j.get("running"))


def submit(target_id=None, profile=None, trigger="manual", mode="full", asset_ips=None, deep=False, policy=None,
           target_ids=None, scan_profile=None, profile_source=None, seed_profiles=True, asset_names=None, created_by=""):
    """Start a scan now, or queue it when every slot is busy or its seed is being scanned.

    Returns ("started", job_id), ("queued", queue_id) or ("refused", reason). A remote-only console (or a seed pinned
    to a remote scanner) hands the scan to easm/remote.py as before: ("started", negative remote job id)."""
    from . import scanner
    kw = dict(target_ids=target_ids, scan_profile=scan_profile, profile_source=profile_source,
              seed_profiles=seed_profiles, asset_names=asset_names)
    jid = scanner.run_scan(target_id, profile, trigger=trigger, mode=mode, asset_ips=asset_ips, deep=deep,
                           policy=policy, **kw)
    if jid is not None and jid is not False:
        return "started", jid
    if scanner.remote_only() or (target_id and scanner._bound_node(int(target_id))):
        return "refused", scanner.refusal_reason(target_id)
    if target_id:
        t = db.one("SELECT enabled FROM targets WHERE id=?", (int(target_id),))
        if not t or not t["enabled"]:
            return "refused", "Seed is disabled"
    qid = enqueue(target_id, profile, trigger, mode, asset_ips, deep, policy, created_by=created_by, **kw)
    return "queued", qid


def _row_args(r):
    ids = json.loads(r["target_ids"] or "[]")
    names = json.loads(r["asset_names"] or "{}")
    return dict(target_id=r["target_id"], profile=r["profile"], trigger=r["trigger"] or "manual", mode=r["mode"] or "full",
                asset_ips=json.loads(r["asset_ips"] or "[]") or None, deep=bool(r["deep"]), policy=r["policy"],
                target_ids=ids or None, scan_profile=r["scan_profile"], profile_source=r["profile_source"],
                seed_profiles=bool(r["seed_profiles"]), asset_names=names or None)


def drain():
    """Start queued scans, oldest first, while slots are free. Returns the job ids started."""
    from . import scanner
    _ensure_schema()
    started = []
    if scanner.remote_only():
        return started
    with _DRAIN_LOCK:
        s = db.get_settings()
        cap = max_scans(s)
        c = db.get_conn()
        for r in db.rows("SELECT * FROM scan_queue WHERE status='queued' ORDER BY id LIMIT 1000"):
            if _running_count() >= cap:
                break
            args = _row_args(r)
            # seeds deleted or disabled while waiting leave the request
            if args["target_id"]:
                t = db.one("SELECT enabled FROM targets WHERE id=?", (args["target_id"],))
                if not t or not t["enabled"]:
                    c.execute("UPDATE scan_queue SET status='cancelled', message='Seed removed or disabled', started_at=? "
                              "WHERE id=?", (db.iso(), r["id"]))
                    continue
            elif args["target_ids"]:
                keep = [x["id"] for x in db.rows(
                    f"SELECT id FROM targets WHERE enabled=1 AND id IN ({','.join('?' * len(args['target_ids']))})",
                    args["target_ids"])]
                if not keep:
                    c.execute("UPDATE scan_queue SET status='cancelled', message='Seeds removed or disabled', started_at=? "
                              "WHERE id=?", (db.iso(), r["id"]))
                    continue
                args["target_ids"] = keep
            try:
                jid = scanner.run_scan(**args)
            except Exception as e:  # noqa: BLE001 - one bad row must not stop the queue
                log.exception("queued scan %s could not start", r["id"])
                c.execute("UPDATE scan_queue SET status='error', message=?, started_at=? WHERE id=?",
                          (str(e)[:300], db.iso(), r["id"]))
                continue
            if jid is None:
                continue   # its seed is being scanned by another job: it keeps its place, the next row may start
            c.execute("UPDATE scan_queue SET status='started', job_id=?, started_at=? WHERE id=?", (jid, db.iso(), r["id"]))
            started.append(jid)
    return started


def wake():
    _WAKE.set()


def start_dispatcher():
    """Start the dispatcher thread once per process."""
    with _THREAD_LOCK:
        if _THREAD["t"] is not None and _THREAD["t"].is_alive():
            return
        t = threading.Thread(target=_loop, daemon=True, name="easm-scan-queue")
        _THREAD["t"] = t
        t.start()


def _loop():
    while True:
        _WAKE.wait(POLL_SECONDS)
        _WAKE.clear()
        try:
            drain()
        except Exception:  # noqa: BLE001 - the loop must survive; a failure is logged
            log.exception("scan queue pass failed")
