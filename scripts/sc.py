#!/usr/bin/env python3
"""sc.py - Aether Security Center helper. One file, Python 3.8+ standard library only (Linux, WSL, macOS, Windows).

Laptop (in the repository folder), everything in ONE command (one VM, one port):
  python3 scripts/sc.py quick --vm 10.0.0.11 [--port 8080] [--build]
                                                       secrets + .env files, every image, laptop consoles up,
                                                       dist/vm-single-<date>/ to copy to the VM
Laptop, step by step:
  python3 scripts/sc.py doctor                         check Docker, WSL folder, git ownership, .env files
  python3 scripts/sc.py setup --easm-vm 10.0.0.11 --vuln-vm 10.0.0.12 --edr-vm 10.0.0.13
                                                       make every secret once, write deploy/laptop/.env and one .env per VM
  python3 scripts/sc.py up laptop                      start the three consoles on the laptop
  python3 scripts/sc.py build                          build the three images from this checkout
  python3 scripts/sc.py bundle all                     dist/<vm>-<date>/: images + compose + .env + this script, per VM
  python3 scripts/sc.py sync check | push              laptop -> VM: test the three connections / push everything now
  python3 scripts/sc.py status [laptop]                containers and health

Laptop, sync:
  python3 scripts/sc.py sync check | push | status [easm|vuln|edr]     test / push now / last result
  python3 scripts/sc.py sync off|on [easm|vuln|edr|all]              stop or restart a module's pushes to the VM

VM, each module's mode (single VM; in ~/aether-sc/vm-single/):
  python3 sc.py mode                                   show: sync (copy of the laptop) or normal (works on its own)
  python3 sc.py mode <easm|vuln|edr|all> <sync|normal> switch, and restart that module

VM (in a bundle folder copied from the laptop; no internet needed):
  python3 sc.py load                                   check the sha256 and docker load the images
  python3 sc.py up                                     install into ~/aether-sc/<vm>/ and start, wait until healthy
  python3 sc.py status                                 containers and health
  python3 sc.py logs [service]

Why a script and not copy-and-paste: pasted YAML loses its indentation, and a secret typed as $NAME in .env is read by
docker compose as a variable. This script writes the files itself, with plain [A-Za-z0-9_-] secrets and LF endings.
Full guide: docs/README.md
"""
from __future__ import annotations

import argparse
import datetime as _dt
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

HERE = Path(__file__).resolve().parent
IN_BUNDLE = (HERE / "bundle.json").exists()
ROOT = HERE if IN_BUNDLE else HERE.parent
HUB = os.environ.get("SC_HUB_USER", "tapasvi11qwe")

IMAGES = {
    "easm": {"repo": f"{HUB}/aether-scan", "dockerfile": "easm/Dockerfile", "target": "console", "env": "EASM_IMAGE"},
    "vuln": {"repo": f"{HUB}/aether-vuln", "dockerfile": "vuln/Dockerfile", "target": None, "env": "VULN_IMAGE"},
    "edr": {"repo": f"{HUB}/aether-edr", "dockerfile": "edr/Dockerfile", "target": None, "env": "EDR_IMAGE"},
}
TARGETS = {
    "laptop": {"compose": "deploy/laptop/docker-compose.yml", "modules": ["easm", "vuln", "edr"]},
    "vm-easm": {"compose": "deploy/vm-easm/docker-compose.yml", "modules": ["easm"],
                "health": [("EASM", "EASM_HOST_PORT", 8770, "/api/easm/health"),
                           ("Sign-in portal", "PORTAL_HOST_PORT", 8700, "/api/portal/health")]},
    "vm-vuln": {"compose": "vuln/docker-compose.offline.yml", "modules": ["vuln"], "extra_images": ["postgres:16-alpine"],
                "health": [("Vulnerability management", "CONSOLE_PORT", 8080, "/api/health")]},
    "vm-edr": {"compose": "deploy/vm-edr/docker-compose.yml", "modules": ["edr"],
               "health": [("Aether Security Center (EDR)", "EDR_HOST_PORT", 8765, "/api/auth/config")]},
}
TARGETS["vm-single"] = {
    "compose": "deploy/vm-single/docker-compose.yml", "modules": ["easm", "vuln", "edr"], "files": ["Caddyfile", "Caddyfile.https", "normal-easm.yml", "normal-vuln.yml", "normal-edr.yml"],
    "extra_images": ["postgres:16-alpine", "caddy:2-alpine"],
    "health": [("Sign-in portal", "SC_PORT", 8080, "/api/portal/health"),
               ("EASM", "SC_PORT", 8080, "/easm/api/easm/health"),
               ("Vulnerability management", "SC_PORT", 8080, "/vuln/api/health"),
               ("Aether Security Center (EDR)", "SC_PORT", 8080, "/edr/api/auth/config")]}
TARGETS["laptop"]["health"] = [("EASM", "EASM_HOST_PORT", 8770, "/api/easm/health"),
                               ("Vulnerability management", "VULN_HOST_PORT", 8080, "/api/health"),
                               ("Aether Security Center (EDR)", "EDR_HOST_PORT", 8765, "/api/auth/config")]
SECRETS_FILE = ROOT / "deploy" / "secrets.env"
OUT = ROOT / "deploy" / "out"


# ------------------------------------------------------------------ small helpers
def say(msg=""):
    print(msg, flush=True)


def die(msg, code=1):
    print(f"ERROR: {msg}", file=sys.stderr, flush=True)
    sys.exit(code)


def run(cmd, check=True, capture=False, cwd=None):
    say("  $ " + " ".join(str(c) for c in cmd))
    r = subprocess.run([str(c) for c in cmd], cwd=cwd, text=True,
                       stdout=subprocess.PIPE if capture else None, stderr=subprocess.STDOUT if capture else None)
    if check and r.returncode != 0:
        die(f"command failed ({r.returncode}): {' '.join(str(c) for c in cmd)}" + (f"\n{r.stdout}" if capture else ""))
    return r


def docker_cmd():
    """docker, or `sudo docker` on a Linux host where this user is not in the docker group."""
    if shutil.which("docker") is None:
        die("docker is not installed or not on PATH (Windows: start Docker Desktop and turn on WSL integration).")
    r = subprocess.run(["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if r.returncode == 0:
        return ["docker"]
    if "permission denied" in (r.stderr or "").lower() and shutil.which("sudo"):
        return ["sudo", "docker"]
    die("Docker is not running. Start Docker Desktop (Windows / macOS) or `sudo systemctl start docker` (Linux).\n" + (r.stderr or ""))


MODES = {"easm": "EASM_MODE", "vuln": "VULN_MODE", "edr": "EDR_MODE"}   # vm-single: sync (default) | normal


def compose_cmd(d, compose_file, env_file=None, project_dir=None):
    """compose_file: one path, or a list (the base file + the normal-<module>.yml overrides)."""
    files = compose_file if isinstance(compose_file, (list, tuple)) else [compose_file]
    c = d + ["compose"]
    for f in files:
        c += ["-f", str(f)]
    if env_file:
        c += ["--env-file", str(env_file)]
    if project_dir:
        c += ["--project-directory", str(project_dir)]
    return c


def new_secret(prefix=""):
    return prefix + secrets.token_urlsafe(32)           # [A-Za-z0-9_-] only: nothing compose would read as $VAR


def read_env(path):
    out = {}
    p = Path(path)
    if not p.exists():
        return out
    for line in p.read_text(encoding="utf-8-sig").splitlines():
        line = line.strip().rstrip("\r")
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "'\"":
            v = v[1:-1]
        out[k.strip()] = v
    return out


def write_env(path, header, items, keep_extra=True):
    """items: list of (key, value) or ("#", comment). Plain KEY=value lines, LF endings, UTF-8 without BOM.
    keep_extra: keys already in the file that `items` does not set (added by hand, e.g. *_MIRROR_CA) are kept."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if keep_extra and path.exists():
        known = {k for k, _ in items}
        extra = [(k, v) for k, v in read_env(path).items() if k not in known]
        if extra:
            items = list(items) + [("#", "kept from the earlier file (added by hand)")] + extra
    lines = [f"# {h}" for h in header] + [""]
    for k, v in items:
        if k == "#":
            lines += ["", f"# {v}"]
            continue
        v = "" if v is None else str(v)
        if any(ch in v for ch in "$'\"\n\r") or v.startswith("#") or v != v.strip():
            die(f"refusing to write {k}: its value has a character compose would misread ($, quotes, spaces)")
        lines.append(f"{k}={v}")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass
    say(f"  wrote {path}")


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def version():
    v = (ROOT / "VERSION")
    return v.read_text().strip() if v.exists() else "dev"


def url(host, port, scheme="http"):
    if not host:
        return ""
    if re.match(r"^https?://", host):
        return host.rstrip("/")
    return f"{scheme}://{host}:{port}"


# ------------------------------------------------------------------ doctor
def cmd_doctor(args):
    bad = 0

    def warn(msg):
        nonlocal bad
        bad += 1
        say(f"  ! {msg}")

    say(f"Python {platform.python_version()} on {platform.system()} {platform.release()}")
    is_wsl = "microsoft" in platform.release().lower()
    cwd = Path.cwd().resolve()
    if is_wsl:
        say("  WSL: yes")
        if str(ROOT).startswith("/mnt/"):
            warn(f"The repository is on the Windows drive ({ROOT}). Git there fails with 'dubious ownership' and Docker"
                 " is slow. Clone it inside WSL instead:  cd ~ && git clone <repo url>  (see docs/install-laptop.md)")
    if (ROOT / ".git").exists() and shutil.which("git"):
        r = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], stdout=subprocess.DEVNULL,
                           stderr=subprocess.PIPE, text=True)
        if "dubious ownership" in (r.stderr or ""):
            warn("git refuses this folder (dubious ownership). Fix once with:\n"
                 f"      git config --global --add safe.directory {ROOT}")
    try:
        d = docker_cmd()
        r = run(d + ["compose", "version"], check=False, capture=True)
        if r.returncode != 0:
            warn("`docker compose` (v2) is missing: update Docker Desktop / install the compose plugin.")
        else:
            say("  " + r.stdout.strip().splitlines()[0])
    except SystemExit:
        warn("Docker is not usable from here (see the message above).")
    for envf in list((ROOT / "deploy").glob("*/.env")) + list(OUT.glob("*/.env")) + ([ROOT / ".env"] if IN_BUNDLE else []):
        if not envf.exists():
            continue
        raw = envf.read_bytes()
        if b"\r\n" in raw:
            warn(f"{envf} has Windows (CRLF) line endings: values end in an invisible \\r. Re-run setup, or: sed -i 's/\\r$//' {envf}")
        for n, line in enumerate(raw.decode("utf-8", "replace").splitlines(), 1):
            if line.strip().startswith("#") or "=" not in line:
                continue
            v = line.split("=", 1)[1]
            if "$" in v:
                warn(f"{envf}:{n} has a $ in a value: compose reads it as a variable. Re-run `sc.py setup` to write plain secrets.")
            if v != v.strip():
                warn(f"{envf}:{n} has spaces around the value")
    for f in (ROOT / "deploy").glob("*/docker-compose.yml"):
        if "\t" in f.read_text(encoding="utf-8"):
            warn(f"{f} has TAB characters: YAML needs spaces. Use the file from the repository, do not paste it.")
    say("All good." if not bad else f"{bad} thing(s) to fix above.")
    return 1 if bad else 0


# ------------------------------------------------------------------ setup
SHARED = {  # name: prefix
    "PORTAL_EASM_SECRET": "", "PORTAL_VULN_SECRET": "", "PORTAL_EDR_SECRET": "",
    "EASM_MIRROR_TOKEN": "aem_", "VULN_MIRROR_TOKEN": "avm_", "EDR_MIRROR_TOKEN": "edm_",
    "PORTAL_ADMIN_PASSWORD": "", "EASM_VM_ADMIN_PASSWORD": "", "EDR_VM_ADMIN_PASSWORD": "",
    "LAPTOP_EASM_ADMIN_PASSWORD": "", "LAPTOP_EDR_ADMIN_PASSWORD": "", "VM_POSTGRES_PASSWORD": "",
}


def load_or_make_secrets(rotate=False):
    have = {} if rotate else read_env(SECRETS_FILE)
    made = []
    for k, prefix in SHARED.items():
        if not have.get(k):
            have[k] = new_secret(prefix)
            made.append(k)
    write_env(SECRETS_FILE, ["Aether Security Center: every shared secret, made once by `sc.py setup`. Keep this file",
                             "private (it is git-ignored). Re-running setup reuses these values, so laptop and VMs keep matching."],
              [(k, have[k]) for k in SHARED])
    if made:
        say(f"  new secrets: {', '.join(made)}")
    return have


def existing_volumes():
    try:
        d = docker_cmd()
    except SystemExit:
        return set()
    r = subprocess.run(d + ["volume", "ls", "--format", "{{.Name}}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return set(r.stdout.split()) if r.returncode == 0 else set()


def cmd_setup(args):
    s = load_or_make_secrets(args.rotate)
    tag = args.tag or "latest"
    img = {m: f"{IMAGES[m]['repo']}:{tag}" for m in IMAGES}
    sch = args.scheme
    easm_url, vuln_url, edr_url = url(args.easm_vm, 8770, sch), url(args.vuln_vm, 8080, sch), url(args.edr_vm, 8765, sch)
    portal_host = {"easm": args.easm_vm, "vuln": args.vuln_vm, "edr": args.edr_vm}.get(args.portal_on, args.portal_on)
    portal_url = url(portal_host, 8700, sch)
    tz = args.tz
    if args.single_vm:                  # one VM, one port: everything through the gateway
        base = url(args.single_vm, args.port, sch)
        easm_url, vuln_url, edr_url = base + "/easm", base + "/vuln", base + "/edr"
        portal_url = base + "/"

    # laptop: keep using the data of the older compose files when it is there
    vols = existing_volumes()
    laptop_vols = []
    old_vuln = next((v for v in ("vulnmanagement_db_data", "VulnManagement_db_data") if v in vols), "")
    old_edr = next((v for v in ("edr-automate_edr-data", "EDR-automate_edr-data") if v in vols), "")
    if old_vuln and "aether-vuln-db" not in vols:
        laptop_vols.append(("VULN_DB_VOLUME", old_vuln))
        say(f"  laptop: VulnManagement's existing database volume {old_vuln} will be used")
    if old_edr and "aether-edr-data" not in vols:
        laptop_vols.append(("EDR_DATA_VOLUME", old_edr))
        say(f"  laptop: the EDR console's existing data volume {old_edr} will be used")
    write_env(ROOT / "deploy" / "laptop" / ".env",
              ["Laptop: the three consoles + pushes to the VMs. Written by `sc.py setup`; edit values, keep KEY=value form.",
               "Local sign-in on the laptop: EASM admin / EASM_ADMIN_PASSWORD; EDR admin / EDR_ADMIN_PASSWORD;",
               "Vulnerability management asks you to create its first admin in the browser."],
              [("EASM_IMAGE", img["easm"]), ("VULN_IMAGE", img["vuln"]), ("EDR_IMAGE", img["edr"]),
               ("TZ", tz), ("BIND_ADDR", "127.0.0.1"), ("MIRROR_NAME", args.laptop_name),
               ("EASM_ADMIN_USER", "admin"), ("EASM_ADMIN_PASSWORD", s["LAPTOP_EASM_ADMIN_PASSWORD"]),
               ("EDR_ADMIN_USER", "admin"), ("EDR_ADMIN_PASSWORD", s["LAPTOP_EDR_ADMIN_PASSWORD"]),
               ("POSTGRES_PASSWORD", "vuln"),               # local-only database on the laptop (the older compose used this too)
               ("#", "laptop -> VM sync (each console pushes to its VM every 300 s when its data changed)"),
               ("EASM_MIRROR_URL", easm_url), ("EASM_MIRROR_TOKEN", s["EASM_MIRROR_TOKEN"] if easm_url else ""),
               ("VULN_MIRROR_URL", vuln_url), ("VULN_MIRROR_TOKEN", s["VULN_MIRROR_TOKEN"] if vuln_url else ""),
               ("EDR_MIRROR_URL", edr_url), ("EDR_MIRROR_TOKEN", s["EDR_MIRROR_TOKEN"] if edr_url else ""),
               ("#", "optional: the sign-in portal on the laptop too (docs/rbac.md, 'The laptop'). The consoles here keep"),
               ("#", "local sign-in unless you add PORTAL_EASM_SECRET / PORTAL_VULN_SECRET / PORTAL_EDR_SECRET (from deploy/secrets.env)"),
               ("PORTAL_ADMIN_PASSWORD", s["PORTAL_ADMIN_PASSWORD"])] + laptop_vols)

    common_portal = [("PORTAL_URL", portal_url), ("PORTAL_ONLY", "1")]
    write_env(OUT / "vm-easm" / ".env",
              ["EASM VM: read-only EASM copy + the Security Center sign-in portal. Written by `sc.py setup` on the laptop."],
              [("EASM_IMAGE", img["easm"]), ("TZ", tz), ("BIND_ADDR", "0.0.0.0"),
               ("EASM_MIRROR_TOKEN", s["EASM_MIRROR_TOKEN"]),
               ("EASM_ADMIN_USER", "admin"), ("EASM_ADMIN_PASSWORD", s["EASM_VM_ADMIN_PASSWORD"]),
               ("PORTAL_EASM_SECRET", s["PORTAL_EASM_SECRET"])] + common_portal +
              ([("#", "the portal (runs on this VM)"),
                ("PORTAL_ADMIN_USER", "admin"), ("PORTAL_ADMIN_PASSWORD", s["PORTAL_ADMIN_PASSWORD"]),
                ("PORTAL_VULN_SECRET", s["PORTAL_VULN_SECRET"]), ("PORTAL_EDR_SECRET", s["PORTAL_EDR_SECRET"]),
                ("PORTAL_EASM_URL", easm_url), ("PORTAL_VULN_URL", vuln_url), ("PORTAL_EDR_URL", edr_url)]
               if args.portal_on == "easm" else []))
    write_env(OUT / "vm-vuln" / ".env",
              ["Vulnerability management VM: read-only copy of the laptop's console. Written by `sc.py setup`."],
              [("VULN_IMAGE", IMAGES["vuln"]["repo"]), ("VM_TAG", tag), ("TZ", tz),
               ("POSTGRES_PASSWORD", s["VM_POSTGRES_PASSWORD"]),
               ("VULN_ROLE", "mirror"), ("VULN_MIRROR_TOKEN", s["VULN_MIRROR_TOKEN"]),
               ("PORTAL_SECRET", s["PORTAL_VULN_SECRET"])] + common_portal)
    write_env(OUT / "vm-edr" / ".env",
              ["EDR VM: read-only copy of the laptop's EDR asset console (EDR_ROLE= empty: works on its own).",
               "Break-glass sign-in without the portal: http://<vm>:8765/?local=1 with EDR_ADMIN_USER / EDR_ADMIN_PASSWORD."],
              [("EDR_IMAGE", img["edr"]), ("TZ", tz), ("BIND_ADDR", "0.0.0.0"),
               ("EDR_ROLE", "mirror"), ("EDR_MIRROR_TOKEN", s["EDR_MIRROR_TOKEN"]),
               ("EDR_ADMIN_USER", "admin"), ("EDR_ADMIN_PASSWORD", s["EDR_VM_ADMIN_PASSWORD"]),
               ("PORTAL_EDR_SECRET", s["PORTAL_EDR_SECRET"])] + common_portal)
    if args.single_vm:
        write_env(OUT / "vm-single" / ".env",
                  ["ONE VM, ONE port: gateway + portal + EASM + vulnerability management + EDR console. Written by",
                   "`sc.py setup --single-vm` on the laptop. Sign in at the address in the comment below."],
                  [("#", f"sign in at {base}/"),
                   ("EASM_IMAGE", img["easm"]), ("VULN_IMAGE", img["vuln"]), ("EDR_IMAGE", img["edr"]),
                   ("TZ", tz), ("BIND_ADDR", "0.0.0.0"), ("SC_PORT", str(args.port)),
                   ("#", "the gateway: Caddyfile = plain HTTP; Caddyfile.https = HTTPS with Caddy's own CA (setup --scheme https)"),
                   ("SC_CADDYFILE", "Caddyfile.https" if sch == "https" else "Caddyfile"),
                   ("SC_SITE", f"https://{args.single_vm}:{args.port}" if sch == "https" else f":{args.port}"),
                   ("SC_LISTEN_PORT", str(args.port)),
                   ("SC_TLS_HOST", args.single_vm if sch == "https" else ""),
                   ("PORTAL_ADMIN_USER", "admin"), ("PORTAL_ADMIN_PASSWORD", s["PORTAL_ADMIN_PASSWORD"]),
                   ("PORTAL_EASM_SECRET", s["PORTAL_EASM_SECRET"]), ("PORTAL_VULN_SECRET", s["PORTAL_VULN_SECRET"]),
                   ("PORTAL_EDR_SECRET", s["PORTAL_EDR_SECRET"]), ("PORTAL_ONLY", "1"),
                   ("EASM_MIRROR_TOKEN", s["EASM_MIRROR_TOKEN"]), ("VULN_MIRROR_TOKEN", s["VULN_MIRROR_TOKEN"]),
                   ("EDR_MIRROR_TOKEN", s["EDR_MIRROR_TOKEN"]),
                   ("EASM_ADMIN_USER", "admin"), ("EASM_ADMIN_PASSWORD", s["EASM_VM_ADMIN_PASSWORD"]),
                   ("EDR_ADMIN_USER", "admin"), ("EDR_ADMIN_PASSWORD", s["EDR_VM_ADMIN_PASSWORD"]),
                   ("POSTGRES_PASSWORD", s["VM_POSTGRES_PASSWORD"]),
                   ("#", "each module's mode: sync = read-only copy of the laptop; normal = works on its own (sc.py mode)"),
                   ("EASM_MODE", "sync"), ("VULN_MODE", "sync"), ("EDR_MODE", "sync")])
        say("")
        say("Done. Next:  python3 scripts/sc.py up laptop   then   python3 scripts/sc.py bundle single --build")
        say(f"  Sign-in page on the VM: {base}/   portal admin password: {s['PORTAL_ADMIN_PASSWORD']}")
        return
    if args.portal_on != "easm":
        say("  note: the compose files start the portal on the EASM VM. To host it elsewhere see docs/rbac.md.")
    say("")
    say("Done. Next:")
    say("  python3 scripts/sc.py up laptop        (laptop consoles)")
    say("  python3 scripts/sc.py bundle all       (one folder per VM, copy each to its VM)")
    say(f"  Portal admin password (first sign-in at {portal_url or 'the portal'}): {s['PORTAL_ADMIN_PASSWORD']}")
    say(f"  All secrets: {SECRETS_FILE}")


# ------------------------------------------------------------------ build / bundle
def cmd_build(args):
    d = docker_cmd()
    mods = list(IMAGES) if args.module in (None, "all") else [args.module]
    built = []
    for m in mods:
        i = IMAGES[m]
        vf = ROOT / m / "IMAGE_VERSION"                 # each image has its own version (easm v24, vuln v1, edr v1 ...)
        tag = args.tag or (vf.read_text().strip() if vf.exists() else version())
        built.append(f"{i['repo']}:{tag}")
        cmd = d + ["build", "-f", ROOT / i["dockerfile"], "-t", f"{i['repo']}:{tag}", "-t", f"{i['repo']}:latest"]
        if i["target"]:
            cmd += ["--target", i["target"]]
        if args.ca:
            cmd += ["--secret", f"id=build_ca,src={args.ca}"]
        run(cmd + [ROOT])
    say(f"Built {', '.join(built)} (each also tagged latest)")


def image_exists(d, ref):
    return subprocess.run(d + ["image", "inspect", ref], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def cmd_bundle(args):
    d = docker_cmd()
    if args.target == "single":
        args.target = "vm-single"
    names = [t for t in TARGETS if t not in ("laptop", "vm-single")] if args.target == "all" else [args.target]
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M")
    dist = Path(args.out or (ROOT / "dist"))
    for t in names:
        envf = OUT / t / ".env"
        if not envf.exists():
            die(f"{envf} is missing: run `sc.py setup ...` first")
        env = read_env(envf)
        refs = []
        for m in TARGETS[t]["modules"]:
            ref = env.get(IMAGES[m]["env"]) or f"{IMAGES[m]['repo']}:{env.get('VM_TAG', 'latest')}"
            if m == "vuln" and "VM_TAG" in env:      # the vm-vuln compose splits the image name and its tag
                ref = f"{env.get('VULN_IMAGE', IMAGES['vuln']['repo'])}:{env['VM_TAG']}"
            refs.append(ref)
        refs += TARGETS[t].get("extra_images", [])
        if args.build:                  # always rebuild: after a git pull the old :latest must not be reused
            for m in TARGETS[t]["modules"]:
                ns = argparse.Namespace(module=m, tag=refs[TARGETS[t]["modules"].index(m)].rsplit(":", 1)[1], ca=args.ca)
                cmd_build(ns)
        for ref in refs:
            if not image_exists(d, ref):
                say(f"  {ref} is not on this computer: pulling it (or use --build to build it from this checkout)")
                run(d + ["pull", ref])
        out = dist / f"{t}-{stamp}"
        out.mkdir(parents=True, exist_ok=True)
        tar = out / "images.tar"
        run(d + ["save", "-o", tar] + refs)
        say("  compressing (gzip) ...")
        import gzip
        with open(tar, "rb") as src, gzip.open(str(tar) + ".gz", "wb", compresslevel=6) as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        tar.unlink()
        shutil.copy2(ROOT / TARGETS[t]["compose"], out / "docker-compose.yml")
        shutil.copy2(envf, out / ".env")
        for extra in TARGETS[t].get("files", []):
            shutil.copy2((ROOT / TARGETS[t]["compose"]).parent / extra, out / extra)
        shutil.copy2(Path(__file__), out / "sc.py")
        for doc in ("install-single-vm.md", "install-vm.md", "troubleshooting.md"):
            if (ROOT / "docs" / doc).exists():
                shutil.copy2(ROOT / "docs" / doc, out / doc)
        files = ["images.tar.gz", "docker-compose.yml"] + TARGETS[t].get("files", [])
        manifest = {"target": t, "made_at": stamp, "version": version(), "images": refs,
                    "files": {f: sha256_file(out / f) for f in files}}
        (out / "bundle.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        size = (out / "images.tar.gz").stat().st_size / 1e6
        say(f"Bundle for {t}: {out}  ({size:.0f} MB). Copy the whole folder to the VM, then: python3 sc.py load && python3 sc.py up")


def bundle_info():
    p = ROOT / "bundle.json"
    if not p.exists():
        die("run this in a bundle folder (made with `sc.py bundle` on the laptop)")
    return json.loads(p.read_text(encoding="utf-8"))


def cmd_load(args):
    b = bundle_info()
    d = docker_cmd()
    for name, want in b["files"].items():
        got = sha256_file(ROOT / name)
        if got != want:
            die(f"{name} is damaged (sha256 {got[:16]}... expected {want[:16]}...). Copy the bundle again.")
        say(f"  {name}: sha256 ok")
    run(d + ["load", "-i", ROOT / "images.tar.gz"])
    for ref in b["images"]:
        if not image_exists(d, ref):
            die(f"{ref} did not load")
    say("Images loaded. Next: python3 sc.py up")


def install_dir(target):
    return Path(os.environ.get("SC_HOME", Path.home() / "aether-sc")) / target


def resolve_target(args):
    if IN_BUNDLE:
        return bundle_info()["target"]
    t = getattr(args, "target", None) or "laptop"
    if t not in TARGETS:
        die(f"unknown target {t}: {', '.join(TARGETS)}")
    return t


def compose_for(target):
    """(compose files, env file, project dir) for a target, from a bundle install, or from the repository.
    On the single VM a module in normal mode (EASM_MODE / VULN_MODE / EDR_MODE = normal) adds normal-<module>.yml."""
    if IN_BUNDLE:
        dest = install_dir(target)
        base, envf, pd = dest / "docker-compose.yml", dest / ".env", dest
    elif target == "laptop":
        return ROOT / TARGETS[target]["compose"], ROOT / "deploy/laptop/.env", ROOT / "deploy/laptop"
    else:
        base, envf, pd = ROOT / TARGETS[target]["compose"], OUT / target / ".env", (ROOT / TARGETS[target]["compose"]).parent
    files = [base]
    if target == "vm-single":
        env = read_env(envf)
        files += [pd / f"normal-{m}.yml" for m, k in MODES.items() if env.get(k, "sync") == "normal"]
    return files, envf, pd


def wait_health(target, timeout=240):
    env = read_env(compose_for(target)[1])
    checks = [(n, int(env.get(var) or port), path) for n, var, port, path in TARGETS[target].get("health", [])]
    scheme = "https" if env.get("SC_CADDYFILE", "").endswith(".https") else "http"
    t0 = time.time()
    pending = list(checks)
    handlers = [urllib.request.ProxyHandler({})]
    if scheme == "https":           # this machine's own gateway, by 127.0.0.1: its certificate names the VM address
        import ssl
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=ctx))
    opener = urllib.request.build_opener(*handlers)
    while pending and time.time() - t0 < timeout:
        for c in list(pending):
            try:
                with opener.open(f"{scheme}://127.0.0.1:{c[1]}{c[2]}", timeout=4) as r:
                    if r.status == 200:
                        say(f"  {c[0]}: up on port {c[1]}")
                        pending.remove(c)
            except Exception:  # noqa: BLE001 - not up yet
                pass
        if pending:
            time.sleep(4)
    for c in pending:
        say(f"  ! {c[0]} did not answer on port {c[1]} yet: python3 sc.py logs")
    return not pending


def cmd_up(args):
    target = resolve_target(args)
    d = docker_cmd()
    if IN_BUNDLE:
        dest = install_dir(target)
        dest.mkdir(parents=True, exist_ok=True)
        same = dest.resolve() == ROOT.resolve()     # `sc.py up` run again inside ~/aether-sc/<vm>/ itself
        if not same:
            shutil.copy2(ROOT / "docker-compose.yml", dest / "docker-compose.yml")
            for extra in TARGETS[target].get("files", []) + ["sc.py", "bundle.json"]:
                if (ROOT / extra).exists():
                    shutil.copy2(ROOT / extra, dest / extra)
        if same:
            pass
        elif (dest / ".env").exists() and not args.replace_env:
            new, old = read_env(ROOT / ".env"), read_env(dest / ".env")
            if new != old:
                keep = dest / ".env"
                say(f"  keeping the existing {keep} (use --replace-env to take the bundle's)")
                changed = sorted(k for k in set(new) | set(old) if new.get(k) != old.get(k) and not k.endswith(("IMAGE", "VM_TAG")))
                if changed:
                    say(f"  differs from the bundle in: {', '.join(changed)}")
                env = old
                for k in ("EASM_IMAGE", "EDR_IMAGE", "VULN_IMAGE", "VM_TAG"):   # a new bundle brings new images
                    if k in new:
                        env[k] = new[k]
                write_env(dest / ".env", ["Updated by sc.py up (image versions from the newest bundle)."], list(env.items()))
        else:
            shutil.copy2(ROOT / ".env", dest / ".env")
            if target == "vm-vuln" and "vulnmanagement-offline_db_data" in existing_volumes():
                # a database made earlier by vmctl.py, whose .env never set a password: it still uses "vuln"
                env = read_env(dest / ".env")
                env["POSTGRES_PASSWORD"] = "vuln"
                write_env(dest / ".env", ["Installed by sc.py up. POSTGRES_PASSWORD kept at the existing database's (vmctl.py) value."],
                          list(env.items()))
                say("  found the existing VulnManagement database: keeping its password (users and data stay)")
        if args.copy_data_from:
            src = Path(args.copy_data_from).expanduser() / "data"
            if not src.is_dir():
                die(f"{src} is not a folder (give the old offline-bundle-<date> folder)")
            if (dest / "data").exists():
                die(f"{dest / 'data'} exists already: nothing copied")
            shutil.copytree(src, dest / "data", symlinks=True)
            say(f"  copied {src} -> {dest / 'data'}")
        say(f"  installed in {dest}")
    cf, ef, pd = compose_for(target)
    if not ef.exists():
        die(f"{ef} is missing: run `python3 scripts/sc.py setup ...` first")
    cmd = compose_cmd(d, cf, ef, pd) + ["up", "-d"]
    if getattr(args, "build", False):
        cmd.append("--build")
    run(cmd)
    ok = wait_health(target)
    env = read_env(ef)
    if target == "laptop":
        say("Laptop consoles: EASM http://127.0.0.1:8770  |  Vulnerability mgmt http://127.0.0.1:8080  |  EDR http://127.0.0.1:8765")
    else:
        if target == "vm-single":
            where = env.get("SC_SITE", "") if env.get("SC_SITE", "").startswith("https://") else f"http://<this VM>:{env.get('SC_PORT', '8080')}"
            say(f"Started. Sign in at {where}/ (portal admin: PORTAL_ADMIN_PASSWORD in .env)")
        else:
            say(f"Started {target}. Sign in through the portal: {env.get('PORTAL_URL') or 'http://<easm-vm>:8700'}")
    return 0 if ok else 1


def cmd_down(args):
    target = resolve_target(args)
    cf, ef, pd = compose_for(target)
    run(compose_cmd(docker_cmd(), cf, ef, pd) + ["down"])


def cmd_status(args):
    target = resolve_target(args)
    cf, ef, pd = compose_for(target)
    run(compose_cmd(docker_cmd(), cf, ef, pd) + ["ps"], check=False)
    wait_health(target, timeout=5)


def cmd_logs(args):
    target = resolve_target(args)
    cf, ef, pd = compose_for(target)
    run(compose_cmd(docker_cmd(), cf, ef, pd) + ["logs", "--tail", str(args.tail)] + ([args.service] if args.service else []),
        check=False)


SYNC = {
    "easm": ["aether-easm", ["python", "-m", "easm.mirror"]],
    "vuln": ["aether-vuln", ["python", "-m", "app.mirror"]],
    "edr": ["aether-edr", ["python", "-m", "app.mirror"]],
}


def cmd_sync(args):
    if args.action in ("on", "off"):
        return cmd_laptop_sync(args)
    d = docker_cmd()
    flag = {"check": "--check", "push": "--push-now", "status": "--status"}[args.action]
    rc = 0
    for m in ([args.module] if args.module and args.module != "all" else list(SYNC)):
        name, base = SYNC[m]
        say(f"== {m}")
        r = run(d + ["exec", name] + base + [flag], check=False)
        rc |= r.returncode
    return rc


def cmd_quick(args):
    """Laptop, one command: secrets + settings, every image (pulled, or built with --build), the laptop consoles up,
    and one offline bundle for the single VM."""
    say("== 1/3 settings and secrets")
    cmd_setup(argparse.Namespace(easm_vm="", vuln_vm="", edr_vm="", portal_on="easm", scheme=args.scheme, tag=args.tag,
                                 tz=args.tz, laptop_name=args.laptop_name, rotate=False, single_vm=args.vm, port=args.port))
    say("== 2/3 images + the bundle for the VM")
    cmd_bundle(argparse.Namespace(target="single", out=args.out, build=args.build, ca=args.ca))
    if not args.no_laptop:
        say("== 3/3 the laptop consoles")
        cmd_up(argparse.Namespace(target="laptop", build=False, replace_env=False, copy_data_from=""))
    say("")
    say("Copy the dist/vm-single-<date> folder to the VM, then on the VM:  python3 sc.py load && python3 sc.py up")


MODULE_NAMES = {"easm": "EASM", "vuln": "Vulnerability management", "edr": "Aether Security Center (EDR console)"}
LAPTOP_MIRROR = {"easm": "EASM_MIRROR_URL", "vuln": "VULN_MIRROR_URL", "edr": "EDR_MIRROR_URL"}
SERVICE = {"easm": "aether-easm", "vuln": "aether-vuln", "edr": "aether-edr"}


def cmd_mode(args):
    """VM (single VM): show or set each module's mode. sync = read-only copy of the laptop (laptop pushes accepted);
    normal = a full console with its own data on the VM (laptop pushes refused)."""
    target = resolve_target(args) if IN_BUNDLE else "vm-single"
    if target != "vm-single":
        die("modes are for the single VM (deploy/vm-single). On the separate VMs set EDR_ROLE / VULN_ROLE in .env.")
    files, envf, pd = compose_for(target)
    if not envf.exists():
        die(f"{envf} is missing: run `python3 sc.py up` first")
    env = read_env(envf)
    if not args.module:
        for m, k in MODES.items():
            say(f"  {MODULE_NAMES[m]:40s} {env.get(k, 'sync')}")
        say("Change one: python3 sc.py mode <easm|vuln|edr|all> <sync|normal>")
        return 0
    if args.value not in ("sync", "normal"):
        die("give the mode: sync or normal")
    mods = list(MODES) if args.module == "all" else [args.module]
    changed = [m for m in mods if env.get(MODES[m], "sync") != args.value]
    for m in mods:
        env[MODES[m]] = args.value
    write_env(envf, ["Updated by sc.py mode."], list(env.items()), keep_extra=False)
    if not changed:
        say("  nothing to change")
        return 0
    if args.value == "sync":
        say("  sync mode: the next push from the laptop REPLACES this module's data on the VM (the VM keeps its own")
        say("  users; the earlier data is kept as a backup). Push now from the laptop: python3 scripts/sc.py sync push")
    else:
        say("  normal mode: the module works on its own here with the data it has now; laptop pushes are refused")
    d = docker_cmd()
    files, envf, pd = compose_for(target)
    run(compose_cmd(d, files, envf, pd) + ["up", "-d"] + [SERVICE[m] for m in changed])
    wait_health(target)
    for m, k in MODES.items():
        say(f"  {MODULE_NAMES[m]:40s} {env.get(k, 'sync')}")
    return 0


def cmd_laptop_sync(args):
    """Laptop: turn the push of one module (or all) to the VM on or off, then restart that console."""
    envf = ROOT / "deploy" / "laptop" / ".env"
    env = read_env(envf)
    mods = list(LAPTOP_MIRROR) if args.module in (None, "all") else [args.module]
    for m in mods:
        k = LAPTOP_MIRROR[m]
        if args.action == "off" and env.get(k):
            env[k + "_OFF"], env[k] = env[k], ""
        elif args.action == "on" and not env.get(k):
            if not env.get(k + "_OFF"):
                die(f"no earlier {k} to turn back on: run `python3 scripts/sc.py setup --single-vm <vm>` again")
            env[k] = env.pop(k + "_OFF")
    write_env(envf, ["Laptop settings (sc.py sync on/off changed the push URLs)."], list(env.items()), keep_extra=False)
    d = docker_cmd()
    run(compose_cmd(d, ROOT / TARGETS["laptop"]["compose"], envf, ROOT / "deploy/laptop") + ["up", "-d"] + [SERVICE[m] for m in mods])
    for m in mods:
        say(f"  {MODULE_NAMES[m]:40s} push to the VM: {'on' if env.get(LAPTOP_MIRROR[m]) else 'off'}")
    return 0


# ------------------------------------------------------------------ main
def main(argv=None):
    p = argparse.ArgumentParser(prog="sc.py", description="Aether Security Center helper (docs/README.md)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="check this machine and the .env files")
    s = sub.add_parser("setup", help="laptop: make secrets, write deploy/laptop/.env and deploy/out/<vm>/.env")
    s.add_argument("--easm-vm", default="", help="EASM VM address as browsers and the laptop reach it (IP, name or URL)")
    s.add_argument("--vuln-vm", default="", help="Vulnerability management VM address")
    s.add_argument("--edr-vm", default="", help="EDR VM address")
    s.add_argument("--portal-on", default="easm", choices=["easm"], help="which VM hosts the sign-in portal")
    s.add_argument("--scheme", default="http", choices=["http", "https"])
    s.add_argument("--tag", default="", help="image tag to run (default latest)")
    s.add_argument("--tz", default="Asia/Kolkata")
    s.add_argument("--laptop-name", default="laptop", help="how the VMs' banners name the laptop")
    s.add_argument("--rotate", action="store_true", help="make new secrets (then rebuild and copy every VM bundle)")
    s.add_argument("--single-vm", default="", help="ONE VM for everything, behind ONE port: its address (IP or name)")
    s.add_argument("--port", type=int, default=8080, help="the one port open on the single VM (default 8080)")
    q = sub.add_parser("quick", help="laptop, ONE command: setup + all images + laptop up + the single-VM bundle")
    q.add_argument("--vm", required=True, help="the VM's address as the laptop and browsers reach it")
    q.add_argument("--port", type=int, default=8080, help="the one port open on the VM (default 8080)")
    q.add_argument("--scheme", default="http", choices=["http", "https"])
    q.add_argument("--tag", default="")
    q.add_argument("--tz", default="Asia/Kolkata")
    q.add_argument("--laptop-name", default="laptop")
    q.add_argument("--build", action="store_true", help="build the images from this checkout (no Docker Hub needed)")
    q.add_argument("--ca", default="", help="extra root CA (PEM) for a TLS-inspecting proxy during --build")
    q.add_argument("--out", default="")
    q.add_argument("--no-laptop", action="store_true", help="only make the VM bundle")
    b = sub.add_parser("build", help="laptop: build the images from this checkout")
    b.add_argument("module", nargs="?", choices=["all", "easm", "vuln", "edr"])
    b.add_argument("--tag", default="")
    b.add_argument("--ca", default="", help="extra root CA (PEM) for a TLS-inspecting proxy during the build")
    bu = sub.add_parser("bundle", help="laptop: one offline folder per VM (images + compose + .env)")
    bu.add_argument("target", choices=["single", "all", "vm-easm", "vm-vuln", "vm-edr"])
    bu.add_argument("--out", default="")
    bu.add_argument("--build", action="store_true", help="build images missing on this computer from this checkout")
    bu.add_argument("--ca", default="", help="extra root CA (PEM) for a TLS-inspecting proxy during --build")
    sub.add_parser("load", help="VM: check and docker load the bundle's images")
    for name, h in (("up", "start (VM: install into ~/aether-sc/<vm>/ first)"), ("down", "stop"), ("status", "containers + health")):
        x = sub.add_parser(name, help=h)
        x.add_argument("target", nargs="?", choices=list(TARGETS))
        if name == "up":
            x.add_argument("--build", action="store_true", help="laptop: build the images from this checkout first")
            x.add_argument("--replace-env", action="store_true", help="VM: replace the installed .env with the bundle's")
            x.add_argument("--copy-data-from", default="", metavar="OLD_BUNDLE_DIR",
                           help="Vuln VM, first install only: copy the data folder of an earlier vmctl.py bundle folder")
    lg = sub.add_parser("logs", help="recent logs")
    lg.add_argument("service", nargs="?")
    lg.add_argument("--target", choices=list(TARGETS))
    lg.add_argument("--tail", type=int, default=200)
    sy = sub.add_parser("sync", help="laptop: check / push / status of the laptop -> VM sync")
    sy.add_argument("action", choices=["check", "push", "status", "on", "off"],
                    help="check / push / status of the laptop -> VM sync; on / off: turn a module's push on or off")
    sy.add_argument("module", nargs="?", choices=list(SYNC) + ["all"])
    mo = sub.add_parser("mode", help="single VM: show or set each module's mode (sync = copy of the laptop, normal = works on its own)")
    mo.add_argument("module", nargs="?", choices=["easm", "vuln", "edr", "all"])
    mo.add_argument("value", nargs="?", choices=["sync", "normal"])
    a = p.parse_args(argv)
    fn = {"mode": cmd_mode, "quick": cmd_quick, "doctor": cmd_doctor, "setup": cmd_setup, "build": cmd_build, "bundle": cmd_bundle, "load": cmd_load,
          "up": cmd_up, "down": cmd_down, "status": cmd_status, "logs": cmd_logs, "sync": cmd_sync}[a.cmd]
    return fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
