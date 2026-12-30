#!/usr/bin/env python3
"""Concurrency benchmark for the EASM console: how many scans really run at the same time, and how long it takes
until N freshly added seeds have each had a finished scan, on a laptop-like setup (one console container, TCP
connect scans as on Docker Desktop).

Unlike bench_scale.py (which mocks every tool) this runs the real console and the real tool chain against real,
local targets, so it measures the scheduler, the concurrency cap, the job threads and SQLite contention end to end.

What it does
  1. starts N small target containers (nginx:alpine, ports 80 and 8080 open) on a dedicated docker bridge network
     (default 172.29.0.0/24; targets at .11, .12, ...)
  2. starts the console from the published image (default tapasvi11qwe/aether-scan:latest) on that network with
     NET_RAW / NET_ADMIN like easm/docker-compose.yml, a fresh data volume, and the easm/ code of ANY checkout
     bind-mounted over the image's /app/easm (--code), so a branch is benchmarked without building an image.
     The API is reached with a random EASM_API_TOKEN (bearer, acts as admin; easm/auth.py).
  3. sets tcp_scan_method=connect (Docker Desktop has no raw SYN) plus any --set key=value
  4. adds the N seeds (one IP each) with POST /api/easm/targets, one request per seed in order, with the same body
     the console's Add seeds form sends (autoscan on: the seed-added on-demand scan). --profile adds scan_profile
     to each seed (the API accepts it; the form has no picker), so before/after runs can use the same steps.
  5. every --poll seconds reads GET /api/easm/scan/status (what the Scan Console shows) and the scans table (via
     `docker exec` + sqlite3 inside the console, so it also works on Docker Desktop), and records:
       - max scans running at once and a timeline of the running count (changes only)
       - per seed: added, first scan start, first finished scan (ok / error / ...), how it was started
         (seed-added at once, or picked up later by the 60 s scheduler, possibly in a batch)
       - time until every seed has a finished scan, per-scan durations, refused / waiting counts
       - console responsiveness: slowest /scan/status answer, failed polls
       - console CPU / memory peaks (docker stats) and 'database is locked' / Traceback lines in its log
  6. prints a JSON summary, saves it (--out) with the console log beside it, and removes every container, the
     network and the volume (--keep leaves them for a look).

Run (from the repository root; needs docker and Python 3.9+, nothing else):
  python3 easm/scripts/bench_concurrency.py                          # this checkout, 24 seeds
  python3 easm/scripts/bench_concurrency.py --code ../other-checkout/easm --out /tmp/after.json
  python3 easm/scripts/bench_concurrency.py -n 20 --profile fast --set max_concurrent_scans=6
Compare two runs: same -n, same --profile, same image, same machine.

Baseline (Dec 30 2026, main bbd64b3 on image v23, 4 CPUs / 15 GB, connect method, default profile, -n 20):
  3 scans start when the seeds are added, 17 are refused (max_concurrent_scans 3); the 60 s scheduler picks the 17 up
  as ONE batch scan once a slot frees (t=356 s), after which only that one scan runs. Every seed had a finished scan
  at 2,244 s (37 min); the batch alone took 1,889 s (its nmap -sT -p- discovery shares one 1,000 packets/s budget
  over all 17 hosts). Max running 3, average 1.3; no 'database is locked'. With -n 24 the run passed 25 minutes.

After (v25 scan queue + auto pool, same machine and settings, -n 20): every seed's first scan started or queued at
  add; the pool (auto: 8 on 4 CPUs / 15 GB) ran 8 at once (average 7.0) and queued scans started as slots freed.
  Every seed had a finished scan at 1,673 s (28 min; median seed 1,025 s vs 2,244 s); all 20 scans ok, no
  'database is locked'. The remaining limit is the shared packet ceiling: a 65,535-port connect sweep of one host
  at 1,000 packets/s is ~65 s, so 20 hosts need ~22 min of sweep however many scans run.

Notes
  * EASM_OFFLINE=1 by default (--online to drop it): no template refresh or CVE back-fill at start-up, so a run does
    not depend on the internet. The targets are private addresses, so the passive lookups have nothing to find.
  * The image's tool chain is used as is; only the Python code comes from --code. If a branch needs a new tool or a
    new Python package, build its image and pass --image.
"""
import argparse
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CODE = os.path.dirname(HERE)   # the easm/ directory this script lives in

# runs inside the console container: one read of the scans and targets tables (python3 + sqlite3 only, no easm import)
DB_PROBE = r"""
import json, sqlite3, sys
c = sqlite3.connect('file:' + sys.argv[1] + '?mode=ro', uri=True, timeout=10)
c.row_factory = sqlite3.Row
cols = {r[1] for r in c.execute('PRAGMA table_info(scans)')}
want = [x for x in ('id', 'target_id', 'target_ids', 'scope', 'status', 'started_at', 'finished_at', 'trigger',
                    'scan_profile', 'profile_source', 'message') if x in cols]
scans = [dict(r) for r in c.execute('SELECT ' + ','.join(want) + ' FROM scans ORDER BY id')]
for s in scans:
    s['message'] = (s.get('message') or '')[:300]
targets = [dict(r) for r in c.execute('SELECT id, value FROM targets ORDER BY id')]
print(json.dumps({'scans': scans, 'targets': targets}))
"""

FINISHED = lambda st: bool(st) and st not in ("running", "queued", "pending")


def sh(args, check=True, capture=True, timeout=600):
    p = subprocess.run(args, capture_output=capture, text=True, timeout=timeout)
    if check and p.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:4])}... failed ({p.returncode}): {(p.stderr or p.stdout or '').strip()[-500:]}")
    return (p.stdout or "").strip()


def iso_to_epoch(s):
    if not s:
        return None
    try:
        return time.mktime(time.strptime(s[:19], "%Y-%m-%dT%H:%M:%S")) - time.timezone
    except ValueError:
        return None


class Api:
    def __init__(self, base, token):
        self.base, self.token = base.rstrip("/"), token
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))   # localhost: never a proxy

    def call(self, method, path, body=None, timeout=60):
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with self.opener.open(req, timeout=timeout) as r:
                return r.status, json.loads(r.read() or b"null")
        except urllib.error.HTTPError as e:
            try:
                return e.code, json.loads(e.read() or b"null")
            except ValueError:
                return e.code, None


class Bench:
    def __init__(self, a):
        self.a = a
        self.run_id = a.run_id or time.strftime("%H%M%S") + secrets.token_hex(2)
        self.prefix = f"easm-bench-{self.run_id}"
        self.net = f"{self.prefix}-net"
        self.vol = f"{self.prefix}-data"
        self.console = f"{self.prefix}-console"
        self.token = secrets.token_urlsafe(24)
        base = a.subnet.split("/")[0].rsplit(".", 1)[0]
        self.console_ip = f"{base}.2"
        self.target_ips = [f"{base}.{11 + i}" for i in range(a.n)]
        self.created = []   # containers
        self.stats = {"cpu_peak_pct": 0.0, "mem_peak_mb": 0.0, "samples": 0}
        self.stop_stats = threading.Event()

    def log(self, msg):
        print(f"[{time.strftime('%H:%M:%S')}] {msg}", file=sys.stderr, flush=True)

    # ------------------------------------------------------------------ setup / teardown
    def ensure_image(self, image):
        if subprocess.run(["docker", "image", "inspect", image], capture_output=True).returncode != 0:
            self.log(f"pulling {image}")
            sh(["docker", "pull", image], capture=False, timeout=3600)

    def setup(self):
        a = self.a
        for img in (a.image, a.target_image):
            self.ensure_image(img)
        sh(["docker", "network", "create", "--subnet", a.subnet, "--label", f"easm-bench={self.run_id}", self.net])
        # nginx listening on 80 and 8080: two open TCP web ports per target
        nginx = ("sed -i -E 's/^([[:space:]]*)listen[[:space:]]+80;/\\1listen 80;\\n\\1listen 8080;/' "
                 "/etc/nginx/conf.d/default.conf && exec nginx -g 'daemon off;'")
        self.log(f"starting {a.n} targets on {a.subnet}")
        for i, ip in enumerate(self.target_ips):
            name = f"{self.prefix}-t{i + 1:02d}"
            sh(["docker", "run", "-d", "--name", name, "--network", self.net, "--ip", ip,
                "--label", f"easm-bench={self.run_id}", "--memory", "64m", "--entrypoint", "sh", a.target_image, "-c", nginx])
            self.created.append(name)
        sh(["docker", "volume", "create", "--label", f"easm-bench={self.run_id}", self.vol])
        code = os.path.abspath(a.code)
        if not os.path.isfile(os.path.join(code, "server.py")):
            raise SystemExit(f"--code {code} is not an easm/ directory (no server.py)")
        env = {"EASM_API_TOKEN": self.token, "EASM_ADMIN_PASSWORD": "B-" + secrets.token_urlsafe(16),
               "EASM_PORT": "8770", "TZ": "UTC"}
        if not a.online:
            env["EASM_OFFLINE"] = "1"
        cmd = ["docker", "run", "-d", "--name", self.console, "--network", self.net, "--ip", self.console_ip,
               "--label", f"easm-bench={self.run_id}", "--cap-add", "NET_RAW", "--cap-add", "NET_ADMIN",
               "--shm-size", "1g", "-p", f"127.0.0.1:{a.port}:8770",
               "-v", f"{self.vol}:/data", "-v", f"{code}:/app/easm:ro"]
        if a.cpus:
            cmd += ["--cpus", str(a.cpus)]
        if a.memory:
            cmd += ["--memory", a.memory]
        for k, v in env.items():
            cmd += ["-e", f"{k}={v}"]
        cmd.append(a.image)
        self.log(f"starting console ({a.image}, code {code})")
        sh(cmd)
        self.created.append(self.console)
        self.api = Api(f"http://127.0.0.1:{a.port}", self.token)
        end = time.time() + 180
        while time.time() < end:
            try:
                st, d = self.api.call("GET", "/api/easm/health", timeout=5)
                if st == 200:
                    break
            except Exception:  # noqa: BLE001 - not up yet
                pass
            time.sleep(2)
        else:
            raise RuntimeError("console did not answer /api/easm/health in 180 s:\n" + self.console_log()[-3000:])
        self.code_rev = ""
        try:
            self.code_rev = sh(["git", "-C", code, "rev-parse", "--short", "HEAD"], check=False)
        except Exception:  # noqa: BLE001 - not a git checkout
            pass

    def console_log(self):
        p = subprocess.run(["docker", "logs", self.console], capture_output=True, text=True)
        return (p.stdout or "") + (p.stderr or "")

    def cleanup(self):
        if self.a.keep:
            self.log(f"--keep: left containers ({self.prefix}-*), network {self.net} and volume {self.vol}")
            return
        ids = sh(["docker", "ps", "-aq", "--filter", f"label=easm-bench={self.run_id}"], check=False).split()
        if ids:
            subprocess.run(["docker", "rm", "-f", *ids], capture_output=True)
        subprocess.run(["docker", "network", "rm", self.net], capture_output=True)
        subprocess.run(["docker", "volume", "rm", self.vol], capture_output=True)
        self.log("cleaned up")

    # ------------------------------------------------------------------ sampling
    def stats_loop(self):
        while not self.stop_stats.wait(5):
            try:
                out = sh(["docker", "stats", "--no-stream", "--format", "{{.CPUPerc}}|{{.MemUsage}}", self.console],
                         check=False, timeout=30)
                cpu, mem = out.split("|", 1)
                cpu = float(cpu.strip().rstrip("%") or 0)
                m = re.match(r"([\d.]+)\s*([KMG]i?B)", mem.strip())
                mb = float(m.group(1)) * {"KiB": 1 / 1024, "MiB": 1, "GiB": 1024, "KB": 1 / 1000, "MB": 1, "GB": 1000}.get(m.group(2), 1) if m else 0
                self.stats["cpu_peak_pct"] = max(self.stats["cpu_peak_pct"], cpu)
                self.stats["mem_peak_mb"] = round(max(self.stats["mem_peak_mb"], mb), 1)
                self.stats["cpu_sum"] = self.stats.get("cpu_sum", 0) + cpu
                self.stats["samples"] += 1
            except Exception:  # noqa: BLE001 - a missed sample is fine
                pass

    def db_probe(self):
        p = subprocess.run(["docker", "exec", self.console, "python3", "-c", DB_PROBE, "/data/easm.db"],
                           capture_output=True, text=True, timeout=60)
        if p.returncode != 0:
            raise RuntimeError(p.stderr.strip()[-300:])
        return json.loads(p.stdout)

    # ------------------------------------------------------------------ the run
    def run(self):
        a = self.a
        settings = {"tcp_scan_method": a.tcp_method}
        for kv in a.set or []:
            k, _, v = kv.partition("=")
            settings[k.strip()] = v.strip()
        st, d = self.api.call("PUT", "/api/easm/settings", settings)
        if st != 200:
            raise RuntimeError(f"PUT /settings -> {st}: {d}")
        st, d = self.api.call("GET", "/api/easm/settings")
        s = (d or {}).get("settings", d) or {}
        eff = {k: s.get(k) for k in ("tcp_scan_method", "max_concurrent_scans", "auto_scan_minutes",
                                     "weekly_scan_enabled", "scan_batch_ips", *settings)}
        self.log(f"settings: {eff}")
        threading.Thread(target=self.stats_loop, daemon=True).start()

        t0 = time.time()
        seeds = {}   # value -> info
        post_ms = []
        for ip in self.target_ips:
            body = {"value": ip, "label": ip, "owner": "", "lob": "", "tags": "", "kind": "ip", "surface": a.surface}
            if a.profile:
                body["scan_profile"] = a.profile
            t = time.time()
            st, d = self.api.call("POST", "/api/easm/targets", body, timeout=120)
            post_ms.append(round((time.time() - t) * 1000))
            seeds[ip] = {"id": (d or {}).get("id"), "added_s": round(t - t0, 1), "post_status": st,
                         "scan_started_at_add": bool((d or {}).get("scan_started")),
                         "error": None if st == 200 else str(d)[:200]}
        self.log(f"added {len(seeds)} seeds in {time.time() - t0:.1f}s; "
                 f"{sum(x['scan_started_at_add'] for x in seeds.values())} scans started at once")
        by_id = {v["id"]: k for k, v in seeds.items() if v["id"]}

        timeline, last_running = [], None
        max_running, max_api_ms, poll_fail, polls = 0, 0, 0, 0
        api_max_concurrent = None
        scans = []
        deadline = t0 + a.timeout_min * 60
        all_done_s = None
        while time.time() < deadline:
            polls += 1
            now = time.time() - t0
            running = None
            try:
                t = time.time()
                st, d = self.api.call("GET", "/api/easm/scan/status", timeout=60)
                max_api_ms = max(max_api_ms, round((time.time() - t) * 1000))
                if st == 200:
                    running = int(d.get("running_count") or 0)
                    api_max_concurrent = d.get("max_concurrent")
                else:
                    poll_fail += 1
            except Exception:  # noqa: BLE001 - an unresponsive console is part of what is measured
                poll_fail += 1
            try:
                snap = self.db_probe()
                scans = snap["scans"]
            except Exception as e:  # noqa: BLE001
                self.log(f"db probe failed: {e}")
            if running is None:
                running = sum(1 for x in scans if x.get("status") == "running")
            max_running = max(max_running, running)
            if running != last_running:
                timeline.append([round(now, 1), running])
                last_running = running
            # per seed: first scan start and first finished scan
            for sc in scans:
                ids = []
                try:
                    ids = [int(x) for x in json.loads(sc.get("target_ids") or "[]")]
                except (TypeError, ValueError):
                    pass
                if sc.get("target_id"):
                    ids.append(int(sc["target_id"]))
                for tid in ids:
                    ip = by_id.get(tid)
                    if not ip:
                        continue
                    info = seeds[ip]
                    if info.get("first_scan_id") is None:
                        info["first_scan_id"] = sc["id"]
                        info["first_scan_trigger"] = sc.get("trigger")
                        info["first_scan_seeds"] = len(set(ids))
                        info["scan_start_seen_s"] = round(now, 1)
                    if FINISHED(sc.get("status")) and info.get("done_s") is None:
                        info["done_s"] = round(now, 1)
                        info["done_status"] = sc.get("status")
                        info["done_scan_id"] = sc["id"]
            done = sum(1 for x in seeds.values() if x.get("done_s") is not None)
            if polls % max(1, int(30 / a.poll)) == 0:
                self.log(f"t={now:6.0f}s running={running} max={max_running} seeds done {done}/{len(seeds)} "
                         f"scans={len(scans)}")
            if done == len(seeds):
                all_done_s = round(now, 1)
                break
            time.sleep(max(0.0, a.poll - (time.time() - t0 - now)))
        self.stop_stats.set()

        # ------------------------------------------------------------------ summary
        logtxt = self.console_log()
        dur = []
        scan_rows = []
        for sc in scans:
            a0, a1 = iso_to_epoch(sc.get("started_at")), iso_to_epoch(sc.get("finished_at"))
            d_s = round(a1 - a0) if (a0 and a1) else None
            if d_s is not None:
                dur.append(d_s)
            try:
                n_ids = len(json.loads(sc.get("target_ids") or "[]")) or (1 if sc.get("target_id") else 0)
            except (TypeError, ValueError):
                n_ids = 1 if sc.get("target_id") else 0
            scan_rows.append({"id": sc["id"], "seeds": n_ids, "scope": sc.get("scope"), "trigger": sc.get("trigger"),
                              "status": sc.get("status"), "scan_profile": sc.get("scan_profile"),
                              "profile_source": sc.get("profile_source"), "started_at": sc.get("started_at"),
                              "finished_at": sc.get("finished_at"), "duration_s": d_s,
                              "message": (sc.get("message") or "")[:200]})
        waits = [x["scan_start_seen_s"] - x["added_s"] for x in seeds.values() if x.get("scan_start_seen_s") is not None]
        dones = sorted(x["done_s"] for x in seeds.values() if x.get("done_s") is not None)

        def pct(v, p):
            return v[min(len(v) - 1, int(round(p / 100 * (len(v) - 1))))] if v else None

        # running count over time, integrated: the average number of scans in flight until the last seed finished
        area, end_t = 0.0, (all_done_s or (time.time() - t0))
        for (ta, ra), (tb, _rb) in zip(timeline, timeline[1:] + [[end_t, 0]]):
            area += ra * max(0.0, tb - ta)
        summary = {
            "run_id": self.run_id,
            "date_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t0)),
            "code": os.path.abspath(a.code), "code_rev": self.code_rev, "image": a.image,
            "host": {"cpus": os.cpu_count(), "console_cpus_limit": a.cpus, "console_memory_limit": a.memory},
            "seeds": len(seeds), "profile": a.profile or "(seed-added default: on-demand policy)",
            "surface": a.surface, "settings": eff,
            "max_concurrent_setting": api_max_concurrent,
            "seeds_scan_started_at_add": sum(x["scan_started_at_add"] for x in seeds.values()),
            "seeds_refused_at_add": sum(1 for x in seeds.values() if x["post_status"] == 200 and not x["scan_started_at_add"]),
            "seed_add_errors": [f"{k}: {v['error']}" for k, v in seeds.items() if v["error"]],
            "seed_add_ms": {"max": max(post_ms) if post_ms else None, "total": sum(post_ms)},
            "max_running": max_running,
            "avg_running": round(area / end_t, 2) if end_t else None,
            "all_seeds_done_s": all_done_s,
            "timed_out": all_done_s is None, "timeout_min": a.timeout_min,
            "seeds_done": len(dones),
            "seed_done_s": {"first": dones[0] if dones else None, "median": pct(dones, 50), "p90": pct(dones, 90),
                            "last": dones[-1] if dones else None},
            "seed_wait_to_first_scan_s": {"median": pct(sorted(waits), 50), "max": max(waits) if waits else None},
            "first_scan_trigger_counts": {},
            "scans_total": len(scans),
            # a sign of overload: nuclei skipping targets it thought unresponsive (the targets are idle nginx)
            "scans_nuclei_gave_up": sum(1 for sc in scans if "nuclei gave up" in (sc.get("message") or "")),
            "scan_status_counts": {},
            "scan_duration_s": {"min": min(dur) if dur else None, "median": pct(sorted(dur), 50),
                                "max": max(dur) if dur else None},
            "console": {"status_poll_max_ms": max_api_ms, "status_poll_failures": poll_fail, "polls": polls,
                        "cpu_peak_pct": self.stats["cpu_peak_pct"],
                        "cpu_avg_pct": round(self.stats.get("cpu_sum", 0) / self.stats["samples"], 1) if self.stats["samples"] else None,
                        "mem_peak_mb": self.stats["mem_peak_mb"],
                        "db_locked_lines": len(re.findall(r"database is locked", logtxt, re.I)),
                        "traceback_lines": logtxt.count("Traceback (most recent call last)"),
                        "http_5xx": len(re.findall(r'" 5\d\d ', logtxt))},
            "running_timeline": timeline,
            "scans": scan_rows,
            "per_seed": seeds,
        }
        for x in seeds.values():
            k = x.get("first_scan_trigger") or "none"
            if x.get("first_scan_seeds", 1) > 1:
                k += " (batch)"
            summary["first_scan_trigger_counts"][k] = summary["first_scan_trigger_counts"].get(k, 0) + 1
        for sc in scans:
            k = sc.get("status") or "none"
            summary["scan_status_counts"][k] = summary["scan_status_counts"].get(k, 0) + 1
        return summary, logtxt


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0], formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-n", type=int, default=24, help="seeds / target containers (default 24, at most 200)")
    ap.add_argument("--code", default=DEFAULT_CODE, help="the easm/ directory to bind-mount over the image's code "
                                                        "(default: the one this script is in)")
    ap.add_argument("--image", default="tapasvi11qwe/aether-scan:latest", help="console image (tool chain)")
    ap.add_argument("--target-image", default="nginx:alpine")
    ap.add_argument("--profile", default="", help="scan profile for every seed (fast / basic / medium / standard / "
                                                  "complete); default: none, i.e. what a seed added from the form runs")
    ap.add_argument("--surface", default="external", choices=("external", "internal"),
                    help="seed surface sent with each seed (the form's default is external)")
    ap.add_argument("--tcp-method", default="connect", choices=("auto", "raw", "connect"),
                    help="tcp_scan_method (default connect, as on Docker Desktop)")
    ap.add_argument("--set", action="append", metavar="KEY=VALUE", help="extra console setting (repeatable), "
                                                                       "e.g. --set max_concurrent_scans=6")
    ap.add_argument("--subnet", default="172.29.0.0/24")
    ap.add_argument("--port", type=int, default=18770, help="host port for the console (127.0.0.1)")
    ap.add_argument("--cpus", type=float, default=None, help="limit the console container's CPUs (e.g. 4)")
    ap.add_argument("--memory", default=None, help="limit the console container's memory (e.g. 8g)")
    ap.add_argument("--poll", type=float, default=2.0, help="seconds between samples (default 2)")
    ap.add_argument("--timeout-min", type=float, default=25.0, help="give up after this many minutes (default 25)")
    ap.add_argument("--online", action="store_true", help="do not set EASM_OFFLINE=1 on the console")
    ap.add_argument("--out", default="bench_concurrency.json", help="where to save the JSON summary")
    ap.add_argument("--keep", action="store_true", help="leave the containers, network and volume")
    ap.add_argument("--run-id", default="", help=argparse.SUPPRESS)
    a = ap.parse_args()
    if not 1 <= a.n <= 200:
        ap.error("-n must be 1..200")
    if not shutil.which("docker"):
        ap.error("docker is not on PATH")
    b = Bench(a)
    summary = None
    try:
        b.setup()
        summary, logtxt = b.run()
        with open(a.out, "w") as f:
            json.dump(summary, f, indent=2)
        with open(os.path.splitext(a.out)[0] + ".console.log", "w") as f:
            f.write(logtxt)
    except KeyboardInterrupt:
        b.log("interrupted")
    finally:
        try:
            b.cleanup()
        except Exception as e:  # noqa: BLE001
            b.log(f"cleanup failed: {e}")
    if summary:
        short = {k: v for k, v in summary.items() if k not in ("scans", "per_seed", "running_timeline")}
        short["running_timeline"] = summary["running_timeline"]
        print(json.dumps(short, indent=2))
        b.log(f"full summary saved to {os.path.abspath(a.out)}")
        return 0 if not summary["timed_out"] else 2
    return 1


if __name__ == "__main__":
    sys.exit(main())
