#!/usr/bin/env python3
"""Move the console, with its data, to an air-gapped VM (docs/offline-vm.md).

Standard library only (Python 3.8+), so the same file runs on the laptop (Linux, macOS, Windows)
and on the VM. Subcommands:

  laptop (has internet)
    bundle        build / pull the images, save them, export the data, and put everything the VM
                  needs in one folder: images, data archive, compose file, this script, the guide
    save-images   only the images -> one tar (docker save)
    export        only the data -> one archive: pg_dump (custom format) of the database,
                  data/uploads and data/easm, manifest.json (app version, alembic revision,
                  row counts, sha256 of every file)
    export --intel-only   only the threat-intel tables (KEV, EPSS, NVD, exploit, CrowdStrike, ...)

  VM (no network)
    load-images   docker load the images tar (checks its sha256 first)
    import        verify the archive, restore the database into a fresh database, copy the data
                  folders, run alembic upgrade head, start the console and check it
    import --intel-only   replace only the threat-intel tables, keep everything else on the VM
    verify        compare the running database with an archive's manifest

Two ways to reach the database:
  --mode compose  (default when Docker is there) pg_dump / pg_restore / psql run inside the `db`
                  service with `docker compose exec`; data folders are the compose bind mounts.
  --mode local    no Docker: pg_dump / pg_restore / psql from PATH (or --pg-bin) against
                  --database-url, alembic from --backend-dir with --python.
"""

from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent if (HERE.parent.parent / "backend").is_dir() else HERE
FORMAT = 1

DB_NAME = "vuln_platform"
DB_USER = "vuln"

# Threat intel the scores are built from. No foreign keys in or out: safe to replace on their own.
INTEL_TABLES = [
    "kev_entry", "epss_cache", "epss_history", "cve_enrichment", "exploit_ref", "greynoise_cache",
    "intel_lookup", "poc_github_cache", "poc_ref_cache", "circl_cache", "crowdstrike_cve",
    "crowdstrike_lookup", "intel_feed_status", "intel_miss", "rlsa_cve_cache",
]

IMAGES_BASE = ["postgres:16-alpine"]
# The console: ONE image (vuln/Dockerfile) serving the UI and the API on 8080. Published as tapasvi11qwe/aether-vuln.
CONSOLE_IMAGE = "aether-vuln"
EASM_SCANNER_IMAGE = "vuln-easm-scanner:latest"


# ------------------------------------------------------------------ helpers
def log(msg: str) -> None:
    print(f"[vmctl] {msg}", flush=True)


def die(msg: str, code: int = 1) -> None:
    print(f"[vmctl] ERROR: {msg}", file=sys.stderr, flush=True)
    sys.exit(code)


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd: list[str], *, stdin=None, stdout=None, check: bool = True, env=None, cwd=None,
        capture: bool = False) -> subprocess.CompletedProcess:
    import re

    shown = " ".join(c if " " not in c else repr(c) for c in cmd)
    shown = re.sub(r"(://[^:/@\s]+:)[^@\s]+@", r"\1***@", shown)  # no database password in the log
    log(f"$ {shown}")
    # Captured output is decoded as UTF-8 (Docker prints UTF-8 on every OS; Windows' default code
    # page would fail on its status glyphs).
    res = subprocess.run(cmd, stdin=stdin, stdout=subprocess.PIPE if capture else stdout,
                         stderr=subprocess.PIPE if capture else None, env=env, cwd=cwd,
                         text=capture, encoding="utf-8" if capture else None,
                         errors="replace" if capture else None)
    if check and res.returncode != 0:
        err = (res.stderr or "").strip() if capture else ""
        die(f"command failed ({res.returncode}): {shown}" + (f"\n{err}" if err else ""))
    return res


def write_lf(path: Path, text: str) -> None:
    """Write a text file with \n line ends, also on Windows: the bundle's .env and checksum files
    are read on the Linux VM (docker compose, sha256sum -c), where a \r would end up in the value."""
    path.write_bytes(text.encode("utf-8"))


def now_tag() -> str:
    return _dt.datetime.now().strftime("%Y%m%d-%H%M%S")


class Db:
    """pg_dump / pg_restore / psql, inside the compose `db` service or local binaries."""

    def __init__(self, args):
        self.mode = args.mode
        self.compose_files = args.compose_file
        self.project_dir = Path(args.project_dir).resolve()
        self.db_name = args.db_name
        self.db_user = args.db_user
        self.url = args.database_url
        self.pg_bin = args.pg_bin
        if self.mode == "auto":
            self.mode = "compose" if shutil.which("docker") and not self.url else "local"
        if self.mode == "local" and not self.url:
            die("--mode local needs --database-url (postgresql://user:password@host:port/dbname)")
        if self.mode == "local":
            parts = urllib.parse.urlsplit(self.url.replace("postgresql+psycopg://", "postgresql://"))
            self.db_name = parts.path.lstrip("/") or self.db_name
            self.db_user = urllib.parse.unquote(parts.username or self.db_user)
            self.url = urllib.parse.urlunsplit(parts)

    # compose
    def compose(self, *args: str) -> list[str]:
        cmd = ["docker", "compose", "--project-directory", str(self.project_dir)]
        for f in self.compose_files:
            cmd += ["-f", str(Path(f) if Path(f).is_absolute() else self.project_dir / f)]
        return cmd + list(args)

    def _tool(self, name: str) -> str:
        if self.pg_bin:
            return str(Path(self.pg_bin) / name)
        found = shutil.which(name)
        if not found:
            for d in ("/usr/lib/postgresql/16/bin", "/usr/lib/postgresql/17/bin", "/usr/pgsql-16/bin"):
                if Path(d, name).exists():
                    return str(Path(d, name))
            die(f"{name} not found: install the PostgreSQL client tools or pass --pg-bin")
        return found

    def _url_for(self, dbname: str) -> str:
        parts = urllib.parse.urlsplit(self.url)
        return urllib.parse.urlunsplit(parts._replace(path="/" + dbname))

    def pg(self, tool: str, args: list[str], *, dbname: str | None = None, stdin=None, stdout=None,
           capture: bool = False, check: bool = True) -> subprocess.CompletedProcess:
        dbname = dbname or self.db_name
        if self.mode == "compose":
            cmd = self.compose("exec", "-T", "db", tool, "-U", self.db_user, "-d", dbname)
            return run(cmd + args, stdin=stdin, stdout=stdout, capture=capture, check=check)
        return run([self._tool(tool), "--dbname", self._url_for(dbname)] + args, stdin=stdin,
                   stdout=stdout, capture=capture, check=check)

    def sql(self, query: str, dbname: str | None = None, check: bool = True) -> str:
        res = self.pg("psql", ["-v", "ON_ERROR_STOP=1", "-tAX", "-c", query], dbname=dbname,
                      capture=True, check=check)
        return (res.stdout or "").strip()

    def wait_ready(self, timeout: int = 120) -> None:
        end = time.time() + timeout
        while time.time() < end:
            res = self.pg("psql", ["-tAXc", "select 1"], dbname="postgres", capture=True, check=False)
            if res.returncode == 0:
                return
            time.sleep(2)
        die("the database did not answer in time")

    def table_counts(self) -> dict[str, int]:
        out = self.sql(
            "select table_name || '|' || (xpath('/row/c/text()', query_to_xml(format("
            "'select count(*) as c from %I.%I', table_schema, table_name), false, true, '')))[1]::text "
            "from information_schema.tables where table_schema = 'public' and table_type = 'BASE TABLE' "
            "order by table_name")
        counts = {}
        for line in out.splitlines():
            if "|" in line:
                name, n = line.split("|", 1)
                counts[name] = int(n or 0)
        return counts

    def alembic_revision(self) -> str | None:
        out = self.sql("select string_agg(version_num, ',') from alembic_version", check=False)
        return out or None


def data_dir(args) -> Path:
    return Path(args.data_dir).resolve() if args.data_dir else Path(args.project_dir).resolve() / "data"


def git_version(project_dir: Path) -> dict:
    out = {}
    if shutil.which("git"):
        for key, cmd in (("commit", ["git", "rev-parse", "HEAD"]), ("describe", ["git", "describe", "--always", "--dirty"]),
                         ("branch", ["git", "rev-parse", "--abbrev-ref", "HEAD"])):
            res = subprocess.run(cmd, cwd=project_dir, capture_output=True, text=True)
            if res.returncode == 0:
                out[key] = res.stdout.strip()
    return out


def sqlite_backup(src: Path, dst: Path) -> None:
    """A consistent copy of a live SQLite database (External ASM's), WAL included."""
    dst.parent.mkdir(parents=True, exist_ok=True)
    # A file: URI built by pathlib: drive letters, backslashes, spaces and % in a Windows path are
    # encoded the way SQLite reads them.
    s = sqlite3.connect(Path(src).resolve().as_uri() + "?mode=ro", uri=True)
    d = sqlite3.connect(str(dst))
    try:
        s.backup(d)
    finally:
        d.close()
        s.close()


def copy_tree(src: Path, dst: Path) -> int:
    """Copy a data folder; SQLite databases through the backup API. Returns the number of files."""
    n = 0
    for root, _dirs, files in os.walk(src):
        rel = Path(root).relative_to(src)
        for name in files:
            p = Path(root, name)
            if name.endswith(("-wal", "-shm", "-journal")):
                continue  # included by the SQLite backup of their database
            target = dst / rel / name
            target.parent.mkdir(parents=True, exist_ok=True)
            if name.endswith((".db", ".sqlite", ".sqlite3")):
                try:
                    sqlite_backup(p, target)
                    n += 1
                    continue
                except sqlite3.DatabaseError:
                    pass  # not a SQLite file after all: plain copy
            shutil.copy2(p, target)
            n += 1
    return n


def file_list(root: Path) -> list[dict]:
    out = []
    for p in sorted(root.rglob("*")):
        if p.is_file() and p.name != "manifest.json":
            out.append({"path": p.relative_to(root).as_posix(), "bytes": p.stat().st_size, "sha256": sha256(p)})
    return out


def verify_files(root: Path, manifest: dict) -> None:
    bad = []
    for f in manifest["files"]:
        p = root / f["path"]
        if not p.is_file():
            bad.append(f"missing {f['path']}")
        elif p.stat().st_size != f["bytes"] or sha256(p) != f["sha256"]:
            bad.append(f"checksum mismatch {f['path']}")
    if bad:
        die("the archive is damaged or incomplete:\n  " + "\n  ".join(bad))
    log(f"checksums ok ({len(manifest['files'])} files)")


def safe_extract(archive: Path, dest: Path) -> None:
    with tarfile.open(archive) as tar:
        for m in tar.getmembers():
            target = (dest / m.name).resolve()
            if not str(target).startswith(str(dest.resolve()) + os.sep) and target != dest.resolve():
                die(f"unsafe path in archive: {m.name}")
            if m.issym() or m.islnk() or m.isdev():
                die(f"links and devices are not allowed in the archive: {m.name}")
        try:
            tar.extractall(dest, filter="data")
        except TypeError:  # Python < 3.12 without extraction filters (members were checked above)
            tar.extractall(dest)


# ------------------------------------------------------------------ export
def cmd_export(args) -> Path:
    db = Db(args)
    stopped = False
    if db.mode == "compose" and not args.no_stop:
        # A consistent copy: nothing writes to PostgreSQL or External ASM's SQLite while we read them.
        run(db.compose("stop", "backend"), check=False)
        stopped = True
    try:
        return _export(args, db, consistent=stopped)
    finally:
        if stopped:
            run(db.compose("start", "backend"), check=False)


def _export(args, db: "Db", consistent: bool) -> Path:
    out = Path(args.output).resolve() if args.output else Path.cwd() / (
        f"vm-{'intel' if args.intel_only else 'data'}-{now_tag()}.tar")
    with tempfile.TemporaryDirectory(prefix="vmctl-export-") as tmp:
        stage = Path(tmp) / "bundle"
        stage.mkdir()
        if db.mode == "compose":
            db.wait_ready()
        revision = db.alembic_revision()
        counts = db.table_counts()
        if not counts:
            die(f"database {db.db_name} has no tables - is this the right database?")
        log(f"database {db.db_name}: {len(counts)} tables, alembic revision {revision}")
        dump = stage / "database.dump"
        dump_args = ["-Fc", "-Z", "6", "--no-owner", "--no-privileges"]
        if args.intel_only:
            present = [t for t in INTEL_TABLES if t in counts]
            for t in present:
                dump_args += ["-t", f"public.{t}"]
            dump_args += ["--data-only"]
            counts = {t: counts[t] for t in present}
        with open(dump, "wb") as f:
            db.pg("pg_dump", dump_args, stdout=f)
        log(f"database dump: {dump.stat().st_size / 1e6:.1f} MB")
        folders = {}
        if not args.intel_only:
            base = data_dir(args)
            for name in ("uploads", "easm"):
                if name == "uploads" and args.skip_uploads:
                    continue
                src = base / name
                if src.is_dir():
                    folders[name] = copy_tree(src, stage / "data" / name)
                    log(f"data/{name}: {folders[name]} files")
                else:
                    log(f"data/{name}: not found at {src} (skipped)")
        manifest = {
            "format": FORMAT,
            "kind": "intel" if args.intel_only else "full",
            "created_at": _dt.datetime.now(_dt.timezone.utc).isoformat(),
            "app": git_version(Path(args.project_dir).resolve()),
            "alembic_revision": revision,
            "database": db.db_name,
            "consistent": consistent,
            "tables": counts,
            "intel_tables": [t for t in INTEL_TABLES if t in counts] if args.intel_only else None,
            "data_folders": folders,
            "files": file_list(stage),
        }
        (stage / "manifest.json").write_text(json.dumps(manifest, indent=2))
        with tarfile.open(out, "w") as tar:
            for p in sorted(stage.iterdir()):
                tar.add(p, arcname=p.name)
    write_lf(out.parent / (out.name + ".sha256"), f"{sha256(out)}  {out.name}\n")
    log(f"wrote {out} ({out.stat().st_size / 1e6:.1f} MB) and {out.name}.sha256")
    return out


# ------------------------------------------------------------------ import
def _check_sidecar(archive: Path) -> None:
    side = archive.parent / (archive.name + ".sha256")
    if side.is_file():
        want = side.read_text().split()[0]
        if sha256(archive) != want:
            die(f"{archive.name} does not match {side.name}: copy it again")
        log(f"{archive.name}: sha256 ok")


def cmd_import(args) -> None:
    archive = Path(args.archive).resolve()
    if not archive.is_file():
        die(f"no such file: {archive}")
    _check_sidecar(archive)
    db = Db(args)
    with tempfile.TemporaryDirectory(prefix="vmctl-import-") as tmp:
        stage = Path(tmp)
        safe_extract(archive, stage)
        manifest = json.loads((stage / "manifest.json").read_text())
        verify_files(stage, manifest)
        intel = manifest.get("kind") == "intel"
        if args.intel_only and not intel:
            die("--intel-only needs an archive made with `export --intel-only`")
        if intel and not args.intel_only:
            log("this is an intel-only archive: importing the intel tables only")
        if db.mode == "compose":
            run(db.compose("up", "-d", "db"))
        db.wait_ready()

        if intel:
            _import_intel(db, stage, manifest)
            return

        # ---- full import: fresh database, data folders, migrations, start, verify
        exists = db.sql(f"select 1 from pg_database where datname = '{db.db_name}'", dbname="postgres")
        if exists:
            tables = db.sql("select count(*) from information_schema.tables where table_schema='public'", check=False)
            if tables and tables != "0" and not args.replace:
                die(f"database {db.db_name} already has {tables} tables. Re-run with --replace to drop it and "
                    "restore the archive (everything in it now is lost).")
        if db.mode == "compose":
            run(db.compose("stop", "backend"), check=False)
        log(f"recreating database {db.db_name}")
        db.sql(f'drop database if exists "{db.db_name}" with (force)', dbname="postgres")
        db.sql(f'create database "{db.db_name}" owner "{db.db_user}"', dbname="postgres")
        with open(stage / "database.dump", "rb") as f:
            db.pg("pg_restore", ["--no-owner", "--no-privileges", "--exit-on-error"], stdin=f)
        _compare_counts(db, manifest["tables"], "after restore", strict=manifest.get("consistent", True))

        base = data_dir(args)
        for name in manifest.get("data_folders") or {}:
            src, dst = stage / "data" / name, base / name
            if dst.exists() and any(dst.iterdir()):
                keep = base / f".before-import-{now_tag()}" / name
                keep.parent.mkdir(parents=True, exist_ok=True)
                shutil.move(str(dst), str(keep))
                log(f"kept the old data/{name} in {keep}")
            shutil.copytree(src, dst, dirs_exist_ok=True)
            log(f"data/{name}: copied")
        for name in ("uploads", "easm"):
            (base / name).mkdir(parents=True, exist_ok=True)

    _migrate_and_start(db, args)
    log("import done")


def _import_intel(db: Db, stage: Path, manifest: dict) -> None:
    tables = manifest.get("intel_tables") or []
    present = set(db.table_counts())
    missing = [t for t in tables if t not in present]
    if missing:
        die(f"this database lacks {', '.join(missing)}: import the full archive first, or update the VM")
    log(f"replacing {len(tables)} intel tables: {', '.join(tables)}")
    db.sql("truncate " + ", ".join(f'public."{t}"' for t in tables))
    with open(stage / "database.dump", "rb") as f:
        db.pg("pg_restore", ["--data-only", "--no-owner", "--no-privileges", "--exit-on-error",
                             "--disable-triggers", "--single-transaction"], stdin=f)
    _compare_counts(db, manifest["tables"], "intel tables", strict=manifest.get("consistent", True))
    log("intel imported. Rescore with it: Vulnerabilities > Prioritize > All (or POST /api/prioritization/run "
        '{"scope": "all"}).')


def _compare_counts(db: Db, expected: dict, when: str, strict: bool = True) -> None:
    got = db.table_counts()
    diff = {t: (n, got.get(t)) for t, n in expected.items() if got.get(t) != n}
    if diff:
        lines = [f"{t}: archive {a}, database {b}" for t, (a, b) in sorted(diff.items())]
        msg = f"row counts differ {when}:\n  " + "\n  ".join(lines)
        if strict:
            die(msg)
        log("WARNING: " + msg + "\n  (expected when the export ran with the backend up, or after the console has run)")
        return
    log(f"row counts match {when} ({len(expected)} tables, {sum(expected.values())} rows)")


def _migrate_and_start(db: Db, args) -> None:
    if db.mode == "compose":
        # The backend service runs `alembic upgrade head` before it starts serving.
        run(db.compose("up", "-d"))
        _wait_health(args.health_url, args.health_timeout)
        rev = db.alembic_revision()
        log(f"alembic revision now {rev}")
        return
    backend = Path(args.backend_dir).resolve() if args.backend_dir else REPO / "backend"
    env = dict(os.environ, DATABASE_URL=args.database_url, OFFLINE_MODE="1", PUBLIC_INTEL_OFFLINE="1")
    run([args.python, "-m", "alembic", "upgrade", "head"], cwd=str(backend), env=env)
    log(f"alembic revision now {db.alembic_revision()}. Start the backend with OFFLINE_MODE=1 (docs/offline-vm.md).")


def _wait_health(url: str, timeout: int) -> None:
    if not url:
        return
    log(f"waiting for {url}")
    end = time.time() + timeout
    last = ""
    while time.time() < end:
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))  # never through a proxy
            with opener.open(url, timeout=5) as r:  # noqa: S310 - local console
                body = json.loads(r.read().decode() or "{}")
                if body.get("status") == "ok":
                    log(f"console healthy: {body}")
                    if not body.get("offline_mode"):
                        log("WARNING: the backend does not report offline_mode - is OFFLINE_MODE=1 set?")
                    return
                last = str(body)
        except Exception as exc:  # noqa: BLE001 - keep waiting
            last = str(exc)
        time.sleep(3)
    die(f"the console did not become healthy in {timeout}s ({last}). See `docker compose logs backend`.")


def cmd_verify(args) -> None:
    archive = Path(args.archive).resolve()
    db = Db(args)
    with tempfile.TemporaryDirectory(prefix="vmctl-verify-") as tmp:
        with tarfile.open(archive) as tar:
            member = tar.getmember("manifest.json")
            tar.extract(member, tmp)
        manifest = json.loads(Path(tmp, "manifest.json").read_text())
    db.wait_ready()
    _compare_counts(db, manifest["tables"], "now", strict=False)
    rev = db.alembic_revision()
    log(f"alembic revision: archive {manifest.get('alembic_revision')}, database {rev}")


# ------------------------------------------------------------------ images
def images_for(args) -> list[str]:
    tag = args.tag
    imgs = IMAGES_BASE + [f"{args.image}:{tag}"]
    if args.with_easm_scanner:
        imgs.append(EASM_SCANNER_IMAGE)
    return imgs


def cmd_save_images(args) -> Path:
    project = Path(args.project_dir).resolve()
    env = dict(os.environ, VM_TAG=args.tag, VULN_IMAGE=args.image)
    if not args.no_build:
        # vuln/Dockerfile, built with the repository root as its context (it also carries portal/).
        run(["docker", "compose", "--project-directory", str(project), "-f", str(project / "docker-compose.offline.yml"),
             "-f", str(project / "docker-compose.offline.build.yml"), "build", "backend"], env=env)
        for img in IMAGES_BASE:
            run(["docker", "pull", img])
        if args.with_easm_scanner:
            run(["docker", "compose", "--project-directory", str(project), "-f", str(project / "docker-compose.yml"),
                 "--profile", "easm", "build", "easm-scanner"])
    imgs = images_for(args)
    out = Path(args.output).resolve() if args.output else Path.cwd() / f"vm-images-{args.tag}.tar"
    run(["docker", "save", "-o", str(out)] + imgs)
    write_lf(out.parent / (out.name + ".sha256"), f"{sha256(out)}  {out.name}\n")
    write_lf(out.parent / (out.name + ".list"), "\n".join(imgs) + "\n")
    log(f"wrote {out} ({out.stat().st_size / 1e9:.2f} GB): {', '.join(imgs)}")
    return out


def cmd_load_images(args) -> None:
    tar = Path(args.images).resolve()
    _check_sidecar(tar)
    run(["docker", "load", "-i", str(tar)])
    listing = tar.parent / (tar.name + ".list")
    if listing.is_file():
        for img in listing.read_text().split():
            res = run(["docker", "image", "inspect", img], capture=True, check=False)
            if res.returncode != 0:
                die(f"{img} is not loaded")
        log("all images present: " + ", ".join(listing.read_text().split()))


# ------------------------------------------------------------------ bundle
def cmd_bundle(args) -> None:
    project = Path(args.project_dir).resolve()
    out = Path(args.output).resolve() if args.output else project / "dist" / f"offline-bundle-{now_tag()}"
    out.mkdir(parents=True, exist_ok=True)
    if not args.data_only:
        a = argparse.Namespace(**vars(args))
        a.output = str(out / f"vm-images-{args.tag}.tar")
        cmd_save_images(a)
    if not args.images_only:
        a = argparse.Namespace(**vars(args))
        a.output = str(out / "vm-data.tar")
        a.compose_file = args.compose_file or ["docker-compose.yml"]
        cmd_export(a)
    shutil.copy2(project / "docker-compose.offline.yml", out / "docker-compose.yml")
    shutil.copy2(Path(__file__).resolve(), out / "vmctl.py")
    guide = project / "docs" / "offline-vm.md"
    if guide.is_file():
        shutil.copy2(guide, out / "offline-vm.md")
    write_lf(out / ".env", (
        f"VULN_IMAGE={args.image}\nVM_TAG={args.tag}\nCONSOLE_PORT=8080\nOFFLINE_ALLOW_HOSTS=\n"
        "# Laptop -> VM sync over the network (docs/sync.md): this VM as the laptop's read-only copy.\n"
        "# VULN_MIRROR_TOKEN = the token the laptop sends (make one: openssl rand -hex 32, or leave it empty and run\n"
        "# docker compose exec backend python -m app.mirror --new-token). Users stay this VM's own.\n"
        "# VULN_ROLE=mirror\n# VULN_MIRROR_TOKEN=\n"
        "# Sign-in through the Aether Portal (docs/offline-vm.md). PORTAL_SECRET = the portal's\n"
        "# PORTAL_VULN_SECRET (32+ characters; empty = off). PORTAL_URL = the portal's address in the\n"
        "# browser (empty = this VM, port 8700). PORTAL_ONLY=1 sends the login page to the portal\n"
        "# (http://<vm>:8080/?local=1 still shows the password form).\n"
        "# PORTAL_SECRET=\n# PORTAL_URL=\n# PORTAL_ONLY=1\n"))
    (out / "data" / "uploads").mkdir(parents=True, exist_ok=True)
    (out / "data" / "easm").mkdir(parents=True, exist_ok=True)
    log(f"bundle ready: {out}\n  copy this folder to the VM, then there:\n"
        f"    cd {out.name}\n"
        f"    python3 vmctl.py load-images vm-images-{args.tag}.tar\n"
        f"    python3 vmctl.py import vm-data.tar\n"
        f"  console: http://<vm>:8080")


# ------------------------------------------------------------------ CLI
def main(argv=None) -> None:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)

    def db_opts(sp, compose_default):
        sp.add_argument("--mode", choices=["auto", "compose", "local"], default="auto")
        sp.add_argument("--project-dir", default=str(REPO if (REPO / "docker-compose.yml").exists() else Path.cwd()),
                        help="folder with the compose file (default: the repository / bundle folder)")
        sp.add_argument("-f", "--compose-file", action="append", default=None,
                        help=f"compose file(s) (default: {compose_default})")
        sp.add_argument("--data-dir", help="the data folder holding uploads/ and easm/ (default: <project>/data)")
        sp.add_argument("--database-url", help="--mode local: postgresql://user:pass@host:port/dbname")
        sp.add_argument("--pg-bin", help="--mode local: folder with pg_dump / pg_restore / psql")
        sp.add_argument("--db-name", default=DB_NAME)
        sp.add_argument("--db-user", default=DB_USER)
        sp.set_defaults(compose_default=compose_default)

    e = sub.add_parser("export", help="laptop: database + data folders -> one archive")
    db_opts(e, "docker-compose.yml")
    e.add_argument("-o", "--output")
    e.add_argument("--intel-only", action="store_true", help="only the threat-intel tables")
    e.add_argument("--skip-uploads", action="store_true", help="leave the uploaded scan files out")
    e.add_argument("--no-stop", action="store_true",
                   help="compose: do not stop the backend while exporting (the copy may then be inconsistent)")

    i = sub.add_parser("import", help="VM: archive -> fresh database + data folders, then start")
    db_opts(i, "docker-compose.yml (the bundle's offline compose file)")
    i.add_argument("archive")
    i.add_argument("--replace", action="store_true", help="drop a database that already has data")
    i.add_argument("--intel-only", action="store_true", help="replace only the threat-intel tables")
    i.add_argument("--health-url", default="http://127.0.0.1:8080/api/health")
    i.add_argument("--health-timeout", type=int, default=600)
    i.add_argument("--backend-dir", help="--mode local: the backend folder (alembic.ini)")
    i.add_argument("--python", default=sys.executable, help="--mode local: python with the backend's packages")

    v = sub.add_parser("verify", help="compare the database with an archive's manifest")
    db_opts(v, "docker-compose.yml")
    v.add_argument("archive")

    def img_opts(sp, project=True):
        if project:
            sp.add_argument("--project-dir", default=str(REPO))
        sp.add_argument("--tag", default="offline")
        sp.add_argument("--image", default=CONSOLE_IMAGE,
                        help=f"console image name (default {CONSOLE_IMAGE}; tapasvi11qwe/aether-vuln for the published one)")
        sp.add_argument("--with-easm-scanner", action="store_true",
                        help=f"also save {EASM_SCANNER_IMAGE} (External ASM scanner; scans stay off in offline mode)")
        sp.add_argument("--no-build", action="store_true", help="save the images already built")

    s = sub.add_parser("save-images", help="laptop: build / pull and docker save the images")
    img_opts(s)
    s.add_argument("-o", "--output")

    li = sub.add_parser("load-images", help="VM: docker load the images tar")
    li.add_argument("images")

    b = sub.add_parser("bundle", help="laptop: images + data + compose file + this script in one folder")
    db_opts(b, "docker-compose.yml")
    img_opts(b, project=False)
    b.add_argument("-o", "--output")
    b.add_argument("--skip-uploads", action="store_true")
    b.add_argument("--images-only", action="store_true")
    b.add_argument("--data-only", action="store_true")
    b.add_argument("--no-stop", action="store_true")
    b.set_defaults(intel_only=False)

    args = p.parse_args(argv)
    if hasattr(args, "compose_file") and args.compose_file is None:
        args.compose_file = ["docker-compose.yml"]
    {"export": cmd_export, "import": cmd_import, "verify": cmd_verify, "save-images": cmd_save_images,
     "load-images": cmd_load_images, "bundle": cmd_bundle}[args.cmd](args)


if __name__ == "__main__":
    main()
