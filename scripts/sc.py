#!/usr/bin/env python3
"""sc.py - Aether Security Center helper. One file, Python 3.8+ standard library only (Linux, WSL, macOS, Windows).

Modules: one folder per module in deploy/modules/<id>/ (module.json, vm.yml, normal.yml, laptop.yml). Add a folder
(and build its image) and every command below picks it up: one sign-in portal (one RBAC) for all of them.
Topology: which VM runs which modules, saved in deploy/topology.json. Each VM opens ONE port (its gateway); the
modules on it sit behind that port at /<module>; the VM with the portal serves the sign-in page at /.

Laptop (in the repository folder), everything in ONE command:
  ONE VM, ONE port (all modules + the portal):
    python3 scripts/sc.py quick --vm 10.0.0.11 [--port 8080] [--scheme https] [--build]
  SEVERAL VMs (each its own port; "portal" marks the VM with the sign-in page, else the first VM):
    python3 scripts/sc.py quick --vm 10.0.0.11:8080=portal,easm --vm 10.0.0.12:8443=vuln,edr [--build]
    python3 scripts/sc.py quick --vm 10.0.0.11=portal,easm --vm 10.0.0.12=vuln --vm https://10.0.0.13:9443=edr
                                     secrets + .env files, every image, laptop consoles up, one dist/<vm>-<date>/
                                     folder per VM (vm-single for one VM; vm1, vm2, ... for several)
Laptop, step by step:
  python3 scripts/sc.py doctor                         check Docker, WSL folder, git ownership, .env files, modules
  python3 scripts/sc.py modules                        list the modules (deploy/modules/) and where they are placed
  python3 scripts/sc.py setup --vm ... [--vm ...]      write deploy/topology.json, make every secret once, write
                                                       deploy/laptop/.env and deploy/out/<vm>/ (one folder per VM)
                                                       (no --vm: reuse deploy/topology.json)
  python3 scripts/sc.py up laptop                      start every module's console on the laptop
  python3 scripts/sc.py build [module|all]             build the module images from this checkout
  python3 scripts/sc.py bundle [all|single|<vm>]       dist/<vm>-<date>/: images + compose + .env + this script, per VM
  python3 scripts/sc.py status [laptop]                containers and health
  Old flags (still work, mapped to the topology): setup --single-vm HOST  = --vm HOST;
  setup --easm-vm A --vuln-vm B --edr-vm C = three gateway VMs, port 8080 each, the portal on the EASM VM.

Laptop, sync (each module pushes to the VM it is placed on, at that VM's gateway + /<module>):
  python3 scripts/sc.py sync check | push | status [module|all]     test / push now / last result
  python3 scripts/sc.py reset-login <module|portal> [user]   forgotten password / locked out: one-time password
  python3 scripts/sc.py status                         each console's address and how you sign in
  python3 scripts/sc.py sync off|on [module|all]                    stop or restart a module's pushes to its VM

VM (in a bundle folder copied from the laptop; no internet needed):
  python3 sc.py load                                   check the sha256 and docker load the images
  python3 sc.py up                                     install into ~/aether-sc/<vm>/ and start, wait until healthy
  python3 sc.py status                                 containers and health
  python3 sc.py logs [service]
  python3 sc.py down
VM, each module's mode (the modules on THIS VM):
  python3 sc.py mode                                   show: sync (copy of the laptop) or normal (works on its own)
  python3 sc.py mode <module|all> <sync|normal>        switch, and restart that module
  python3 sc.py reset-login <module|portal> [user]     forgotten password / locked out: one-time password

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

DEPLOY = ROOT / "deploy"
MODULES_DIR = DEPLOY / "modules"
BASE_DIR = DEPLOY / "base"
LAPTOP_DIR = DEPLOY / "laptop"
TOPOLOGY_FILE = DEPLOY / "topology.json"
SECRETS_FILE = DEPLOY / "secrets.env"
OUT = DEPLOY / "out"

SINGLE = "vm-single"                 # the name (and install folder) of a one-VM install: kept so it upgrades in place
DEFAULT_PORT = 8080
PORTAL_IMAGE_MODULE = "easm"         # the portal runs from this module's image (python -m portal)
GATEWAY_IMAGE = "caddy:2-alpine"
PORTAL_SERVICE = "aether-portal"
PORTAL_HEALTH = "/api/portal/health"
RESERVED_PATHS = {"api", "fonts", "static", "portal", "favicon.ico", "login", "logout"}   # the portal's own paths
ID_RE = re.compile(r"^[a-z][a-z0-9]{1,15}$")
ENV_KEY_RE = re.compile(r"^[A-Z][A-Z0-9_]{0,63}$")
SERVICE_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{0,62}$")
HOST_RE = re.compile(r"^(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?)$")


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


def compose_cmd(d, compose_file, env_file=None, project_dir=None):
    """compose_file: one path, or a list (the base file + fragments + overrides)."""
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


def write_env(path, header, items, keep_extra=True, drop=()):
    """items: list of (key, value) or ("#", comment). Plain KEY=value lines, LF endings, UTF-8 without BOM.
    keep_extra: keys already in the file that `items` does not set (added by hand, e.g. *_MIRROR_CA) are kept,
    except those in `drop` (keys sc.py itself writes, e.g. of a module that moved to another VM).
    A key given twice keeps its first value."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    seen, uniq = set(), []
    for k, v in items:
        if k != "#":
            if k in seen:
                continue
            seen.add(k)
        uniq.append((k, v))
    items = uniq
    if keep_extra and path.exists():
        extra = [(k, v) for k, v in read_env(path).items() if k not in seen and k not in drop]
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


def set_env_keys(path, values):
    """Change or add KEY=value lines in place; every other line (comments included) stays as it is."""
    path = Path(path)
    lines = path.read_text(encoding="utf-8").splitlines() if path.exists() else []
    done = set()
    for i, line in enumerate(lines):
        k = line.split("=", 1)[0].strip()
        if "=" in line and not line.lstrip().startswith("#") and k in values and k not in done:
            lines[i] = f"{k}={values[k]}"
            done.add(k)
    lines += [f"{k}={v}" for k, v in values.items() if k not in done]
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def write_text(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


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


def yq(v):
    """A YAML scalar: JSON strings are valid YAML double-quoted scalars (compose still interpolates ${...} in them)."""
    return json.dumps(v)


# ------------------------------------------------------------------ module registry (deploy/modules/<id>/)
def _req(m, key, kind, where):
    if key not in m or not isinstance(m[key], kind):
        raise ValueError(f"{where}: '{key}' is missing or not {getattr(kind, '__name__', kind)}")
    return m[key]


def validate_module(m, folder):
    """Check one module.json; returns the module with defaults filled in. Raises ValueError."""
    where = f"{folder}/module.json"
    if not isinstance(m, dict):
        raise ValueError(f"{where}: not a JSON object")
    mid = _req(m, "id", str, where)
    if not ID_RE.match(mid):
        raise ValueError(f"{where}: id must match [a-z][a-z0-9]{{1,15}}")
    if mid != folder.name:
        raise ValueError(f"{where}: id '{mid}' must equal the folder name '{folder.name}'")
    for k in ("name", "short", "service", "health", "env_prefix"):
        _req(m, k, str, where)
    m.setdefault("blurb", "")
    m.setdefault("icon", "box")
    m.setdefault("color", ["#6b7280", "#374151"])
    m.setdefault("order", 100)
    m.setdefault("extra_images", [])
    m.setdefault("org_roles", [])
    m.setdefault("base_path", "/" + mid)
    bp = m["base_path"]
    if not isinstance(bp, str) or not re.match(r"^/[a-z0-9][a-z0-9_-]{0,31}$", bp) or bp[1:] in RESERVED_PATHS:
        raise ValueError(f"{where}: base_path must be one path segment such as /{mid} (not /api, /fonts, ...)")
    if not re.match(r"^[A-Z][A-Z0-9]{1,15}$", m["env_prefix"]):
        raise ValueError(f"{where}: env_prefix must be 2-16 upper case letters and digits (no _)")
    if not SERVICE_RE.match(m["service"]) or m["service"] == PORTAL_SERVICE:
        raise ValueError(f"{where}: service is not a valid compose service name")
    if not isinstance(m.get("internal_port"), int) or not 0 < m["internal_port"] < 65536:
        raise ValueError(f"{where}: internal_port must be a port number")
    if not m["health"].startswith("/"):
        raise ValueError(f"{where}: health must start with / (relative to the base path)")
    if not (isinstance(m["color"], list) and len(m["color"]) == 2
            and all(isinstance(c, str) and re.match(r"^#[0-9A-Fa-f]{6}$", c) for c in m["color"])):
        raise ValueError(f"{where}: color must be two hex colors like [\"#22b8a0\", \"#0b6e66\"]")
    if not isinstance(m["order"], int):
        raise ValueError(f"{where}: order must be a number")
    if not isinstance(m["extra_images"], list) or not all(isinstance(x, str) for x in m["extra_images"]):
        raise ValueError(f"{where}: extra_images must be a list of image names")
    roles = _req(m, "roles", list, where)
    ids = []
    for r in roles:
        if not (isinstance(r, dict) and isinstance(r.get("id"), str) and re.match(r"^[a-z][a-z0-9_]{0,15}$", r["id"])
                and r["id"] != "none"):
            raise ValueError(f"{where}: each role needs an id (lower case, not 'none') and a label")
        r.setdefault("label", r["id"])
        ids.append(r["id"])
    if not ids or len(set(ids)) != len(ids) or len(ids) > 16:
        raise ValueError(f"{where}: roles must be a list of 1-16 distinct ids")
    if not isinstance(m["org_roles"], list) or any(o not in ids for o in m["org_roles"]):
        raise ValueError(f"{where}: org_roles must be ids from roles")
    if not set(ids) - set(m["org_roles"]):
        raise ValueError(f"{where}: at least one role must not need an organization")
    if mid in ("portal", "api", "fonts", "static", "none"):
        raise ValueError(f"{where}: id '{mid}' is reserved")
    sso = _req(m, "sso", dict, where)
    for k in ("redeem", "revoke"):
        if not isinstance(sso.get(k), str) or not sso[k].startswith("/"):
            raise ValueError(f"{where}: sso.{k} must be a path relative to the base path")
    img = _req(m, "image", dict, where)
    for k in ("repo", "dockerfile", "env"):
        _req(img, k, str, where + " image")
    img.setdefault("target", None)
    img.setdefault("context", ".")
    img.setdefault("version_file", None)
    if not ENV_KEY_RE.match(img["env"]):
        raise ValueError(f"{where}: image.env must be an env name")
    if not re.match(r"^[a-z0-9][a-z0-9._/-]*$", img["repo"].replace("{hub}", "hub")) or ":" in img["repo"]:
        raise ValueError(f"{where}: image.repo must be an image name without a tag, e.g. {{hub}}/aether-x or aether-x")
    sync = m.setdefault("sync", {"supported": False})
    if not isinstance(sync, dict):
        raise ValueError(f"{where}: sync must be an object")
    if sync.get("supported"):
        for k in ("mode_env", "url_env", "token_env", "container"):
            if not isinstance(sync.get(k), str):
                raise ValueError(f"{where}: sync.{k} is needed when sync.supported is true")
        if not isinstance(sync.get("command"), list):
            push = sync.get("push")
            if not (isinstance(push, list) and push and push[-1] == "--push-now"):
                raise ValueError(f"{where}: sync.command (e.g. [\"python\",\"-m\",\"app.mirror\"]) is needed")
            sync["command"] = push[:-1]
        sync.setdefault("token_prefix", "")
    lap = m.setdefault("laptop", {})
    lap.setdefault("service", m["service"])
    lap.setdefault("host_port_env", f"{m['env_prefix']}_HOST_PORT")
    lap.setdefault("default_port", m["internal_port"])
    lap.setdefault("env", {})
    lap.setdefault("legacy_volumes", [])
    vm = m.setdefault("vm", {})
    vm.setdefault("env", {})
    vm.setdefault("legacy_volumes", [])
    for env in (lap["env"], vm["env"]):
        if not isinstance(env, dict):
            raise ValueError(f"{where}: laptop.env / vm.env must be objects")
        for k, v in env.items():
            if not ENV_KEY_RE.match(k):
                raise ValueError(f"{where}: env key {k!r} is not an env name")
            if isinstance(v, dict) and not (isinstance(v.get("secret"), str) and ENV_KEY_RE.match(v["secret"])):
                raise ValueError(f"{where}: env {k}: use a plain value or {{\"secret\": \"NAME\"}}")
    login = m.setdefault("login", {})
    if not isinstance(login, dict):
        raise ValueError(f"{where}: login must be an object")
    if "exec" in login and not (isinstance(login["exec"], list) and login["exec"]
                                and all(isinstance(x, str) for x in login["exec"])
                                and isinstance(login.get("container"), str) and SERVICE_RE.match(login["container"])):
        raise ValueError(f"{where}: login.exec must be a command list, with login.container")
    if "env" in login and not (isinstance(login["env"], dict) and all(isinstance(login["env"].get(k), str)
                                                                      and ENV_KEY_RE.match(login["env"][k]) for k in ("user", "password"))
                               and isinstance(login.get("service"), str)):
        raise ValueError(f"{where}: login.env needs user and password env names, with login.service")
    if "script" in login and not (isinstance(login["script"], str) and re.match(r"^[A-Za-z0-9_./-]+\.py$", login["script"])
                                  and ".." not in login["script"]):
        raise ValueError(f"{where}: login.script must be a .py path in the repository")
    for k in ("note", "user_label", "default_user", "path"):
        if k in login and not isinstance(login[k], str):
            raise ValueError(f"{where}: login.{k} must be text")
    for f in ("vm.yml", "laptop.yml"):
        if not (folder / f).exists():
            raise ValueError(f"{folder}/{f} is missing")
    m["_dir"] = str(folder)
    m["_normal"] = (folder / "normal.yml").exists()
    return m


def load_registry(strict=True):
    """Every module folder in deploy/modules/, sorted by (order, id). strict: a bad folder stops the command."""
    if not MODULES_DIR.is_dir():
        die(f"{MODULES_DIR} is missing (run this in the repository folder)")
    mods, errors = [], []
    for folder in sorted(p for p in MODULES_DIR.iterdir() if p.is_dir() and not p.name.startswith((".", "_"))):
        mj = folder / "module.json"
        if not mj.exists():
            continue
        try:
            mods.append(validate_module(json.loads(mj.read_text(encoding="utf-8")), folder))
        except (ValueError, json.JSONDecodeError) as e:
            errors.append(str(e))
    for field in ("base_path", "env_prefix", "service"):
        seen = {}
        for m in mods:
            if m[field] in seen:
                errors.append(f"modules {seen[m[field]]} and {m['id']} have the same {field} {m[field]!r}")
            seen[m[field]] = m["id"]
    if errors:
        if strict:
            die("deploy/modules/ has problems:\n  " + "\n  ".join(errors))
        for e in errors:
            say(f"  ! {e}")
    mods.sort(key=lambda m: (m["order"], m["id"]))
    return mods


def reg_map(reg):
    return {m["id"]: m for m in reg}


def image_repo(m):
    """module.json image.repo; "{hub}/" in it stands for the Docker Hub user (SC_HUB_USER, default tapasvi11qwe)."""
    return m["image"]["repo"].replace("{hub}", HUB)


def portal_secret_env(m):
    return f"PORTAL_{m['env_prefix']}_SECRET"


def portal_image_env(reg):
    m = reg_map(reg).get(PORTAL_IMAGE_MODULE)
    return m["image"]["env"] if m else "EASM_IMAGE"


def portal_image_repo(reg):
    m = reg_map(reg).get(PORTAL_IMAGE_MODULE)
    return image_repo(m) if m else f"{HUB}/aether-scan"


# ------------------------------------------------------------------ topology (deploy/topology.json)
def parse_vm_arg(raw, default_scheme="http", default_port=DEFAULT_PORT):
    """'HOST', 'HOST:PORT', 'https://HOST:PORT', each optionally followed by '=mod1,mod2[,portal]'."""
    s = raw.strip()
    spec, eq, mods = s.partition("=")
    scheme = default_scheme
    m = re.match(r"^(https?)://(.*)$", spec)
    if m:
        scheme, spec = m.group(1), m.group(2)
    spec = spec.rstrip("/")
    port = default_port
    m6 = re.match(r"^(\[[0-9A-Fa-f:.]+\])(?::(\d+))?$", spec)
    if m6:
        host, p = m6.group(1), m6.group(2)
    elif spec.count(":") == 1:
        host, p = spec.split(":")
    else:
        host, p = spec, None
    if p is not None:
        if not p.isdigit() or not 0 < int(p) < 65536:
            die(f"--vm {raw}: {p!r} is not a port number")
        port = int(p)
    if not host or not HOST_RE.match(host):
        die(f"--vm {raw}: {host!r} is not an IP address or host name")
    names = [x.strip().lower() for x in mods.split(",") if x.strip()] if eq else []
    return {"host": host, "port": port, "scheme": scheme, "names": names, "has_modules": bool(eq)}


def make_topology(vm_args, reg, default_port=DEFAULT_PORT, default_scheme="http"):
    """vm_args: the --vm values. One --vm without '=' = every module + the portal on that VM (vm-single)."""
    known = [m["id"] for m in reg]
    parsed = [parse_vm_arg(a, default_scheme, default_port) for a in vm_args]
    if not parsed:
        die("give at least one --vm")
    if len(parsed) == 1 and not parsed[0]["has_modules"]:
        parsed[0]["names"] = ["portal"] + known
    elif any(not p["has_modules"] for p in parsed):
        die("with several --vm give each VM its modules: --vm HOST[:PORT]=portal,easm --vm HOST2[:PORT]=vuln,edr")
    placed, hosts, vms = {}, set(), []
    for p in parsed:
        if p["host"].lower() in hosts:
            die(f"--vm {p['host']} is given twice: list all of that VM's modules in one --vm")
        hosts.add(p["host"].lower())
        mods, portal = [], False
        for n in p["names"]:
            if n == "portal":
                portal = True
                continue
            if n not in known:
                die(f"unknown module {n!r} in --vm {p['host']}: the modules are {', '.join(known)} (deploy/modules/)")
            if n in placed:
                die(f"module {n} is placed twice ({placed[n]} and {p['host']}): each module runs on one VM")
            placed[n] = p["host"]
            mods.append(n)
        if not mods and not portal:
            die(f"--vm {p['host']}: no modules given")
        vms.append({"host": p["host"], "port": p["port"], "scheme": p["scheme"], "modules": mods, "portal": portal})
    if sum(1 for v in vms if v["portal"]) > 1:
        die("only ONE VM can host the sign-in portal (put 'portal' in one --vm)")
    if not any(v["portal"] for v in vms):
        vms[0]["portal"] = True
    out = []
    for i, v in enumerate(vms, 1):
        v["modules"].sort(key=known.index)
        out.append({"name": SINGLE if len(vms) == 1 else f"vm{i}", "host": v["host"], "port": v["port"],
                    "scheme": v["scheme"], "modules": v["modules"], "portal": v["portal"]})
    return out


def legacy_topology(args, reg):
    """The old flags: --single-vm HOST, or --easm-vm / --vuln-vm / --edr-vm (three VMs, each now a gateway VM on
    --port, 8080 by default, the portal on the EASM VM)."""
    if getattr(args, "single_vm", ""):
        return make_topology([args.single_vm], reg, args.port, args.scheme)
    order, by_host = [], {}
    for mod, host in (("easm", args.easm_vm), ("vuln", args.vuln_vm), ("edr", args.edr_vm)):
        if not host:
            continue
        p = parse_vm_arg(host, args.scheme, args.port)
        key = (p["scheme"], p["host"].lower())
        if key not in by_host:
            by_host[key] = (p, [])
            order.append(key)
        if mod in reg_map(reg):
            by_host[key][1].append(mod)
    if not order:
        return None
    specs = []
    for i, key in enumerate(order):
        p, mods = by_host[key]
        names = (["portal"] if i == 0 else []) + mods
        specs.append(f"{p['scheme']}://{p['host']}:{args.port}=" + ",".join(names))   # every VM: a gateway on --port
    say("  old flags: mapped to " + "  ".join(f"--vm {s}" for s in specs))
    return make_topology(specs, reg, args.port, args.scheme)


def check_topology(topo, reg, strict=True):
    """Validate a loaded topology.json against the registry. Returns (topology, unplaced module ids)."""
    if not isinstance(topo, list) or not topo:
        die(f"{TOPOLOGY_FILE} is not a list of VMs: run setup --vm ... again")
    known = reg_map(reg)
    names, placed = set(), set()
    for v in topo:
        for k in ("name", "host", "port", "scheme", "modules", "portal"):
            if k not in v:
                die(f"{TOPOLOGY_FILE}: a VM entry has no '{k}'")
        if v["name"] in names:
            die(f"{TOPOLOGY_FILE}: VM name {v['name']} twice")
        names.add(v["name"])
        for mid in list(v["modules"]):
            if mid not in known:
                msg = f"{TOPOLOGY_FILE}: module {mid} on {v['name']} is not in deploy/modules/"
                if strict:
                    die(msg + " (run setup --vm ... again)")
                say("  ! " + msg + ": skipped")
                v["modules"].remove(mid)
            elif mid in placed:
                die(f"{TOPOLOGY_FILE}: module {mid} is placed twice")
            placed.add(mid)
    if sum(1 for v in topo if v["portal"]) != 1:
        die(f"{TOPOLOGY_FILE}: exactly one VM must have \"portal\": true")
    return topo, [m["id"] for m in reg if m["id"] not in placed]


def load_topology(reg, strict=True):
    if not TOPOLOGY_FILE.exists():
        return None, []
    return check_topology(json.loads(TOPOLOGY_FILE.read_text(encoding="utf-8")), reg, strict)


def save_topology(topo):
    write_text(TOPOLOGY_FILE, json.dumps(topo, indent=2) + "\n")
    say(f"  wrote {TOPOLOGY_FILE}")


def vm_url(vm):
    return url(vm["host"], vm["port"], vm["scheme"])


def portal_vm(topo):
    return next(v for v in topo if v["portal"])


def module_vm(topo):
    return {mid: v for v in topo for mid in v["modules"]}


def module_entry(m, url_, internal):
    """One modules.json entry (what the portal needs to show and reach a module)."""
    return {"id": m["id"], "name": m["name"], "short": m["short"], "blurb": m["blurb"], "icon": m["icon"],
            "color": m["color"], "order": m["order"], "env_prefix": m["env_prefix"], "roles": m["roles"],
            "org_roles": m["org_roles"], "sso": m["sso"], "base_path": m["base_path"],
            "url": url_, "internal_url": internal}


def vm_module_urls(m, vm, topo):
    """(browser URL, portal-to-module URL) of module m on VM vm, as the portal (on the portal VM) uses them."""
    if vm["name"] == portal_vm(topo)["name"]:
        return m["base_path"], f"http://{m['service']}:{m['internal_port']}{m['base_path']}"
    remote = vm_url(vm) + m["base_path"]
    return remote, remote


# ------------------------------------------------------------------ generated files
CADDY_ROUTE = """	@{mid} path {bp} {bp}/*
	handle @{mid} {{
		reverse_proxy {service}:{port} {{
			flush_interval -1
			transport http {{
				read_timeout 30m
				write_timeout 30m
			}}
		}}
	}}
"""


def caddyfile(vm, topo, reg, https=False):
    """The gateway config of one VM: /<base>/* to each module on it; the portal VM serves everything else from the
    portal, any other VM redirects / (only /) to the portal VM."""
    rm = reg_map(reg)
    mods = [rm[x] for x in vm["modules"]]
    pv = portal_vm(topo)
    routes = "  ".join(f"{m['base_path']}/*  {m['name']}" for m in mods) or "(no module on this VM)"
    head = [
        "# Aether Security Center gateway of " + vm["name"] + ": the ONE port this VM opens. GENERATED by scripts/sc.py",
        "# (setup / bundle) from deploy/topology.json and deploy/modules/*/module.json: edit those, not this file.",
        "#   " + routes,
        ("#   everything else: the sign-in portal (the landing page with a tile per module)" if vm["portal"] else
         f"#   /: redirect to the sign-in portal on {pv['name']} ({vm_url(pv)}/); anything else: 404"),
        "# Paths go through unchanged: each console serves under its own prefix (its <PREFIX>_BASE_PATH).",
    ]
    if https:
        head.append("# HTTPS variant (SC_CADDYFILE=Caddyfile.https; SC_SITE=https://<vm address>:<port>), certificate from")
        head.append("# Caddy's own CA (no internet needed; browsers warn until that CA is trusted): docs/install-single-vm.md")
    else:
        head.append("# Plain HTTP on SC_SITE (default \":8080\"). For HTTPS, .env selects Caddyfile.https (SC_CADDYFILE).")
    glob = ["{", "\tadmin off"]
    if https:
        glob += ["\t# clients that reach the VM by IP send no TLS server name: answer with the certificate for the VM's address",
                 "\tdefault_sni {$SC_TLS_HOST}"]
    glob += ["\tauto_https disable_redirects", "\tservers {", "\t\ttimeouts {", "\t\t\tread_body 30m", "\t\t\tread_header 30s",
             "\t\t\twrite 30m", "\t\t\tidle 5m", "\t\t}", "\t}", "}", ""]
    site = ["{$SC_SITE::8443} {" if https else "{$SC_SITE::8080} {"]
    if https:
        site.append("\ttls internal")
    site += ["\tencode gzip", "\trequest_body {", "\t\tmax_size 8GB", "\t}", "\theader {", "\t\t-Server",
             "\t\tX-Content-Type-Options nosniff", "\t\tReferrer-Policy same-origin", "\t}", ""]
    body = "".join(CADDY_ROUTE.format(mid=m["id"], bp=m["base_path"], service=m["service"], port=m["internal_port"])
                   for m in mods)
    if vm["portal"]:
        tail = ["\thandle {", f"\t\treverse_proxy {PORTAL_SERVICE}:8700", "\t}"]
    else:
        tail = ["\thandle / {", f"\t\tredir {vm_url(pv)}/ 302", "\t}", "\thandle {", "\t\trespond \"Not found\" 404", "\t}"]
    tail += ["\tlog {", "\t\toutput stdout", "\t\tformat console", "\t}", "}", ""]
    return "\n".join(head + glob + site) + "\n" + body + "\n".join(tail)


def config_hash(*texts):
    """A short hash of generated files a container only bind-mounts (Caddyfile, modules.json). Put in a label, it makes
    `docker compose up -d` recreate that container when the file changes: Caddy and the portal read them only at start."""
    h = hashlib.sha256()
    for t in texts:
        h.update(t.encode("utf-8") + b"\0")
    return h.hexdigest()[:16]


def vm_generated_yml(vm, topo, reg, gateway_hash="", portal_hash=""):
    """generated.yml of one VM: the gateway's depends_on, and on the portal VM each module's secret + addresses.
    gateway_hash / portal_hash: config_hash() of the Caddyfiles / modules.json (labels, see config_hash)."""
    rm = reg_map(reg)
    lines = ["# GENERATED by scripts/sc.py from deploy/topology.json and deploy/modules/: do not edit.", "services:",
             "  aether-gateway:", "    depends_on:"]
    deps = ([PORTAL_SERVICE] if vm["portal"] else []) + [rm[x]["service"] for x in vm["modules"]]
    lines += [f"      - {d}" for d in deps]
    if gateway_hash:
        lines += ["    labels:                     # changes with the Caddyfiles: a new bundle restarts the gateway",
                  f"      aether.config: {yq(gateway_hash)}"]
    if vm["portal"]:
        mv = module_vm(topo)
        lines += [f"  {PORTAL_SERVICE}:"]
        if portal_hash:
            lines += ["    labels:                     # changes with modules.json: a new bundle restarts the portal",
                      f"      aether.modules: {yq(portal_hash)}"]
        lines += ["    environment:"]
        for m in reg:
            if m["id"] not in mv:
                continue
            browser, internal = vm_module_urls(m, mv[m["id"]], topo)
            p = m["env_prefix"]
            lines.append(f"      PORTAL_{p}_SECRET: {yq('${' + portal_secret_env(m) + ':-}')}")
            if mv[m["id"]]["name"] != vm["name"]:
                lines.append(f"      PORTAL_{p}_URL: {yq(browser)}")
            lines.append(f"      PORTAL_{p}_INTERNAL_URL: {yq(internal)}")
        if len(topo) > 1:
            lines += ["    networks: [apps, egress]      # reaches the other VMs' gateways (sign-out pushes)"]
    return "\n".join(lines) + "\n"


def vm_modules_json(topo, reg):
    mv = module_vm(topo)
    return [module_entry(m, *vm_module_urls(m, mv[m["id"]], topo)) for m in reg if m["id"] in mv]


def laptop_generated_yml(reg):
    lines = ["# GENERATED by scripts/sc.py (setup / up laptop) from deploy/modules/: do not edit.",
             "# The optional laptop portal (--profile portal): each module's secret and address on this laptop.",
             "services:", f"  {PORTAL_SERVICE}:", "    environment:"]
    for m in reg:
        p, lap = m["env_prefix"], m["laptop"]
        lines.append(f"      PORTAL_{p}_SECRET: {yq('${' + portal_secret_env(m) + ':-}')}")
        lines.append(f"      PORTAL_{p}_URL: {yq('http://127.0.0.1:${' + lap['host_port_env'] + ':-' + str(lap['default_port']) + '}')}")
        lines.append(f"      PORTAL_{p}_INTERNAL_URL: {yq('http://' + m['service'] + ':' + str(m['internal_port']))}")
    return "\n".join(lines) + "\n"


def laptop_modules_json(reg, env):
    out = []
    for m in reg:
        lap = m["laptop"]
        port = env.get(lap["host_port_env"]) or lap["default_port"]
        out.append(module_entry(m, f"http://127.0.0.1:{port}{m['base_path']}",
                                f"http://{m['service']}:{m['internal_port']}{m['base_path']}"))
    return out


def write_laptop_generated(reg):
    write_text(LAPTOP_DIR / "generated.yml", laptop_generated_yml(reg))
    write_text(LAPTOP_DIR / "modules.json", json.dumps(laptop_modules_json(reg, read_env(LAPTOP_DIR / ".env")), indent=2) + "\n")


def env_value(v, s):
    return s[v["secret"]] if isinstance(v, dict) else v


def vm_env_items(vm, topo, reg, s, tz, tag):
    """The .env of one VM (every key its compose files read)."""
    rm = reg_map(reg)
    mods = [rm[x] for x in vm["modules"]]
    pv = portal_vm(topo)
    https = vm["scheme"] == "https"
    where = ", ".join(m["name"] for m in mods) or "no module"
    items = [("#", f"sign in at {vm_url(pv)}/   (this VM: {vm_url(vm)}/ with {where})")]
    for m in mods:
        items.append((m["image"]["env"], f"{image_repo(m)}:{tag}"))
    if vm["portal"]:
        items.append((portal_image_env(reg), f"{portal_image_repo(reg)}:{tag}"))
    items += [("TZ", tz), ("BIND_ADDR", "0.0.0.0"), ("SC_PORT", str(vm["port"])),
              ("#", "the gateway: Caddyfile = plain HTTP; Caddyfile.https = HTTPS with Caddy's own CA (setup --scheme https)"),
              ("SC_CADDYFILE", "Caddyfile.https" if https else "Caddyfile"),
              ("SC_SITE", f"https://{vm['host']}:{vm['port']}" if https else f":{vm['port']}"),
              ("SC_LISTEN_PORT", str(vm["port"])),
              ("SC_TLS_HOST", vm["host"].strip("[]") if https else ""),
              ("#", "where the modules on this VM send a signed-out browser: / = the portal on this VM"),
              ("PORTAL_URL", "/" if vm["portal"] else vm_url(pv)), ("PORTAL_ONLY", "1")]
    if vm["portal"]:
        items += [("#", "the sign-in portal (one sign-in and RBAC for every module, on every VM)"),
                  ("PORTAL_ADMIN_USER", "admin"), ("PORTAL_ADMIN_PASSWORD", s["PORTAL_ADMIN_PASSWORD"])]
        placed = module_vm(topo)
        items += [(portal_secret_env(m), s[portal_secret_env(m)]) for m in reg if m["id"] in placed]
    for m in mods:
        items.append(("#", m["name"]))
        items.append((portal_secret_env(m), s[portal_secret_env(m)]))
        if m["sync"].get("supported"):
            items.append((m["sync"]["token_env"], s[m["sync"]["token_env"]]))
        items += [(k, env_value(v, s)) for k, v in m["vm"]["env"].items()]
    syncs = [m for m in mods if m["sync"].get("supported")]
    if syncs:
        items.append(("#", "each module's mode: sync = read-only copy of the laptop; normal = works on its own (sc.py mode)"))
        items += [(m["sync"]["mode_env"], "sync") for m in syncs]
    return items


def secret_specs(reg):
    """{secret name: prefix}: the portal admin, each module's portal secret and push token, and every secret its
    vm / laptop env asks for. Names are the ones sc.py has always used, so deploy/secrets.env keeps matching."""
    out = {"PORTAL_ADMIN_PASSWORD": ""}
    for m in reg:
        out.setdefault(portal_secret_env(m), "")
        if m["sync"].get("supported"):
            out.setdefault(m["sync"]["token_env"], m["sync"].get("token_prefix", ""))
        for env in (m["vm"]["env"], m["laptop"]["env"]):
            for v in env.values():
                if isinstance(v, dict):
                    out.setdefault(v["secret"], v.get("prefix", ""))
    return out


def load_or_make_secrets(reg, rotate=False):
    have = {} if rotate else read_env(SECRETS_FILE)
    made = []
    specs = secret_specs(reg)
    for k, prefix in specs.items():
        if not have.get(k):
            have[k] = new_secret(prefix)
            made.append(k)
    write_env(SECRETS_FILE, ["Aether Security Center: every shared secret, made once by `sc.py setup`. Keep this file",
                             "private (it is git-ignored). Re-running setup reuses these values, so laptop and VMs keep matching."],
              [(k, have[k]) for k in specs])
    if made:
        say(f"  new secrets: {', '.join(made)}")
    return have


def stage_vm(vm, topo, reg, dest):
    """Write everything one VM needs except its images and .env into dest (deploy/out/<vm>/): the compose files,
    generated.yml, Caddyfile(s), modules.json (portal VM) and stage.json (what the VM-side commands read)."""
    rm = reg_map(reg)
    dest = Path(dest)
    dest.mkdir(parents=True, exist_ok=True)
    for old in list(dest.glob("*.vm.yml")) + list(dest.glob("*.normal.yml")):
        old.unlink()                         # a module moved to another VM must not stay here
    for old in ("portal.yml", "modules.json"):
        if not vm["portal"] and (dest / old).exists():
            (dest / old).unlink()
    compose = ["vm-base.yml"]
    shutil.copy2(BASE_DIR / "vm-base.yml", dest / "vm-base.yml")
    modules_json = json.dumps(vm_modules_json(topo, reg), indent=2) + "\n" if vm["portal"] else ""
    if vm["portal"]:
        shutil.copy2(BASE_DIR / "portal.yml", dest / "portal.yml")
        compose.append("portal.yml")
        write_text(dest / "modules.json", modules_json)
    info = {}
    for mid in vm["modules"]:
        m = rm[mid]
        src = Path(m["_dir"])
        shutil.copy2(src / "vm.yml", dest / f"{mid}.vm.yml")
        compose.append(f"{mid}.vm.yml")
        normal = None
        if m["_normal"]:
            normal = f"{mid}.normal.yml"
            shutil.copy2(src / "normal.yml", dest / normal)
        info[mid] = {"name": m["name"], "short": m["short"], "base_path": m["base_path"], "service": m["service"],
                     "health": m["health"], "sync": bool(m["sync"].get("supported")),
                     "mode_env": m["sync"].get("mode_env", "") if m["sync"].get("supported") else "",
                     "normal": normal, "image_env": m["image"]["env"], "extra_images": m["extra_images"],
                     "legacy_volumes": m["vm"]["legacy_volumes"], "login": m["login"]}
    caddy, caddy_https = caddyfile(vm, topo, reg, https=False), caddyfile(vm, topo, reg, https=True)
    write_text(dest / "generated.yml", vm_generated_yml(vm, topo, reg, config_hash(caddy, caddy_https),
                                                        config_hash(modules_json) if vm["portal"] else ""))
    compose.append("generated.yml")
    write_text(dest / "Caddyfile", caddy)
    write_text(dest / "Caddyfile.https", caddy_https)
    image_env = [rm[x]["image"]["env"] for x in vm["modules"]]
    if vm["portal"] and portal_image_env(reg) not in image_env:
        image_env.append(portal_image_env(reg))
    config = list(compose) + [i["normal"] for i in info.values() if i["normal"]] + ["Caddyfile", "Caddyfile.https"]
    if vm["portal"]:
        config.append("modules.json")
    meta = {"format": 2, "target": vm["name"], "vm": vm, "topology": topo, "portal": vm["portal"],
            "portal_url": vm_url(portal_vm(topo)) + "/", "modules": list(vm["modules"]), "module_info": info,
            "compose": compose, "config_files": config, "image_env": image_env, "version": version()}
    write_text(dest / "stage.json", json.dumps(meta, indent=2) + "\n")
    return meta


# ------------------------------------------------------------------ doctor / modules
def cmd_doctor(args):
    bad = 0

    def warn(msg):
        nonlocal bad
        bad += 1
        say(f"  ! {msg}")

    say(f"Python {platform.python_version()} on {platform.system()} {platform.release()}")
    is_wsl = "microsoft" in platform.release().lower()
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
    if not IN_BUNDLE:
        reg = load_registry(strict=False)
        say(f"  modules: {', '.join(m['id'] for m in reg) or 'none'}")
        try:
            topo, unplaced = load_topology(reg, strict=False)
            for v in topo or []:
                say(f"  {v['name']}: {vm_url(v)}  {', '.join(v['modules']) or '-'}{'  + portal' if v['portal'] else ''}")
            if topo and unplaced:
                say(f"  not on any VM (laptop only): {', '.join(unplaced)}")
        except SystemExit:
            warn("deploy/topology.json has problems (see above): run setup --vm ... again")
    envs = list(DEPLOY.glob("*/.env")) + list(OUT.glob("*/.env")) + ([ROOT / ".env"] if IN_BUNDLE else [])
    for envf in envs:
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
    for f in list(DEPLOY.glob("**/*.yml")) + (list(ROOT.glob("*.yml")) if IN_BUNDLE else []):
        if "\t" in f.read_text(encoding="utf-8"):
            warn(f"{f} has TAB characters: YAML needs spaces. Use the file from the repository, do not paste it.")
    say("All good." if not bad else f"{bad} thing(s) to fix above.")
    return 1 if bad else 0


def cmd_modules(args):
    reg = load_registry(strict=False)
    topo, unplaced = load_topology(reg, strict=False)
    mv = module_vm(topo) if topo else {}
    for m in reg:
        v = mv.get(m["id"])
        where = f"{v['name']} {vm_url(v)}{m['base_path']}/" if v else "laptop only (not on a VM)"
        say(f"  {m['id']:8s} {m['name']:28s} {m['base_path']:8s} sync {'yes' if m['sync'].get('supported') else 'no ':3s}  {where}")
    if topo:
        say(f"  sign-in portal: {portal_vm(topo)['name']} {vm_url(portal_vm(topo))}/")
    else:
        say("  no topology yet: python3 scripts/sc.py setup --vm ...")
    return 0


# ------------------------------------------------------------------ setup
def existing_volumes():
    try:
        d = docker_cmd()
    except SystemExit:
        return set()
    r = subprocess.run(d + ["volume", "ls", "--format", "{{.Name}}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    return set(r.stdout.split()) if r.returncode == 0 else set()


def laptop_env_items(reg, topo, s, tag, tz, laptop_name, vols):
    mv = module_vm(topo) if topo else {}
    items = [(m["image"]["env"], f"{image_repo(m)}:{tag}") for m in reg]
    items.append((portal_image_env(reg), f"{portal_image_repo(reg)}:{tag}"))       # the laptop portal (optional)
    items += [("TZ", tz), ("BIND_ADDR", "127.0.0.1"), ("MIRROR_NAME", laptop_name)]
    for m in reg:
        items += [(k, env_value(v, s)) for k, v in m["laptop"]["env"].items()]
    items.append(("#", "laptop -> VM sync (each console pushes to the VM it is placed on, every 300 s when its data changed)"))
    for m in reg:
        if not m["sync"].get("supported"):
            continue
        v = mv.get(m["id"])
        mirror = vm_url(v) + m["base_path"] if v else ""
        items += [(m["sync"]["url_env"], mirror), (m["sync"]["token_env"], s[m["sync"]["token_env"]] if mirror else "")]
    items += [("#", "optional: the sign-in portal on the laptop too (docs/rbac.md, 'The laptop'). The consoles here keep"),
              ("#", "local sign-in unless you add their PORTAL_<MODULE>_SECRET (from deploy/secrets.env)"),
              ("PORTAL_ADMIN_PASSWORD", s["PORTAL_ADMIN_PASSWORD"])]
    for m in reg:                       # keep using the data of the older compose files when it is there
        for lv in m["laptop"]["legacy_volumes"]:
            old = next((c for c in lv.get("candidates", []) if c in vols), "")
            if old and lv.get("unless") not in vols:
                items.append((lv["env"], old))
                say(f"  laptop: {lv.get('note', 'an earlier volume')} {old} will be used")
    return items


def cmd_setup(args):
    reg = load_registry()
    vm_args = list(getattr(args, "vm", None) or [])
    legacy = any(getattr(args, k, "") for k in ("single_vm", "easm_vm", "vuln_vm", "edr_vm"))
    if vm_args and legacy:
        die("give either --vm ... or the old --single-vm / --easm-vm / --vuln-vm / --edr-vm flags, not both")
    if vm_args:
        topo = make_topology(vm_args, reg, args.port, args.scheme)
    elif legacy:
        topo = legacy_topology(args, reg)
    else:
        topo, _ = load_topology(reg)
        if topo:
            say(f"  using the VMs in {TOPOLOGY_FILE} (give --vm ... to change them)")
    if topo:
        if len(topo) == 1 and not vm_args and not legacy:
            # one VM holds everything: a module added to deploy/modules/ later goes there too
            new = [mid for mid in reg if mid not in topo[0]["modules"]]
            if new:
                topo[0]["modules"] = list(topo[0]["modules"]) + new
                say(f"  added to {topo[0]['name']}: {', '.join(new)} (new in deploy/modules/)")
        topo, unplaced = check_topology(topo, reg)
        save_topology(topo)
    else:
        unplaced = [m["id"] for m in reg]
        say("  no VM given: only the laptop is set up (add --vm HOST, or --vm HOST:PORT=modules for several VMs)")
    s = load_or_make_secrets(reg, args.rotate)
    tag = args.tag or "latest"
    vols = existing_volumes()
    write_env(LAPTOP_DIR / ".env",
              ["Laptop: every module's console + pushes to the VMs. Written by `sc.py setup`; edit values, keep KEY=value form.",
               "Local sign-in on the laptop: EASM admin / EASM_ADMIN_PASSWORD; EDR admin / EDR_ADMIN_PASSWORD;",
               "Vulnerability management asks you to create its first admin in the browser."],
              laptop_env_items(reg, topo, s, tag, args.tz, args.laptop_name, vols))
    write_laptop_generated(reg)
    if not topo:
        say("Done. Next: python3 scripts/sc.py up laptop")
        return 0
    every = {"name": "all", "host": "x", "port": 1, "scheme": "http", "modules": [m["id"] for m in reg], "portal": True}
    managed = {k for k, _ in vm_env_items(every, [every], reg, s, args.tz, tag) if k != "#"}
    for vm in topo:
        dest = OUT / vm["name"]
        write_env(dest / ".env",
                  [f"{vm['name']}: gateway on ONE port" + (" + the sign-in portal" if vm["portal"] else "") +
                   (f" + {', '.join(vm['modules'])}" if vm["modules"] else "") + ". Written by `sc.py setup` on the laptop.",
                   "Keys set by the topology (images, SC_*, PORTAL_URL) are refreshed by every new bundle; others are kept."],
                  vm_env_items(vm, topo, reg, s, args.tz, tag), drop=managed)
        stage_vm(vm, topo, reg, dest)
    pv = portal_vm(topo)
    say("")
    say("VMs (deploy/topology.json):")
    for vm in topo:
        say(f"  {vm['name']:10s} {vm_url(vm)}/  {', '.join(vm['modules']) or '-'}{'  + sign-in portal' if vm['portal'] else ''}"
            f"   (open port {vm['port']})")
    if unplaced:
        say(f"  not deployed to any VM (laptop only): {', '.join(unplaced)}")
    say("")
    say("Done. Next:  python3 scripts/sc.py up laptop   then   python3 scripts/sc.py bundle all --build")
    say(f"  Sign-in page: {vm_url(pv)}/   portal admin password: {s['PORTAL_ADMIN_PASSWORD']}")
    say(f"  All secrets: {SECRETS_FILE}")
    return 0


# ------------------------------------------------------------------ build / bundle
def cmd_build(args):
    d = docker_cmd()
    reg = load_registry()
    rm = reg_map(reg)
    mods = [m["id"] for m in reg] if args.module in (None, "all") else [args.module]
    built = []
    for mid in mods:
        if mid not in rm:
            die(f"unknown module {mid}: {', '.join(rm)}")
        i = rm[mid]["image"]
        vf = ROOT / i["version_file"] if i.get("version_file") else None
        tag = args.tag or (vf.read_text().strip() if vf and vf.exists() else version())   # each image has its own version
        repo = image_repo(rm[mid])
        built.append(f"{repo}:{tag}")
        cmd = d + ["build", "-f", ROOT / i["dockerfile"], "-t", f"{repo}:{tag}", "-t", f"{repo}:latest"]
        if i.get("target"):
            cmd += ["--target", i["target"]]
        if args.ca:
            cmd += ["--secret", f"id=build_ca,src={args.ca}"]
        run(cmd + [ROOT / (i.get("context") or ".")])
    say(f"Built {', '.join(built)} (each also tagged latest)")


def image_exists(d, ref):
    return subprocess.run(d + ["image", "inspect", ref], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0


def cmd_bundle(args):
    reg = load_registry()
    rm = reg_map(reg)
    topo, unplaced = load_topology(reg)
    if not topo:
        die(f"{TOPOLOGY_FILE} is missing: run `python3 scripts/sc.py setup --vm ...` first")
    names = [v["name"] for v in topo]
    t = args.target or "all"
    if t in ("vm-easm", "vm-vuln", "vm-edr"):
        die(f"{t} is the old three-VM layout: every VM now runs a gateway. Re-run setup with "
            "--vm HOST=portal,easm --vm HOST2=vuln --vm HOST3=edr (or the old flags), then `bundle all`")
    if t == "single":
        if names != [SINGLE]:
            die(f"the topology has {len(names)} VMs ({', '.join(names)}): use `bundle all` or a VM name")
        t = SINGLE
    sel = [v for v in topo if t == "all" or v["name"] == t]
    if not sel:
        die(f"no VM named {t}: {', '.join(names)}")
    d = docker_cmd()
    stamp = _dt.datetime.now().strftime("%Y%m%d-%H%M")
    dist = Path(args.out or (ROOT / "dist"))
    built = set()
    for vm in sel:
        stage = OUT / vm["name"]
        envf = stage / ".env"
        if not envf.exists():
            die(f"{envf} is missing: run `sc.py setup` first")
        env = read_env(envf)
        meta = stage_vm(vm, topo, reg, stage)              # fresh copies of the compose fragments + generated files
        build_mods = list(vm["modules"])
        if vm["portal"] and PORTAL_IMAGE_MODULE in rm and PORTAL_IMAGE_MODULE not in build_mods:
            build_mods.append(PORTAL_IMAGE_MODULE)
        if args.build:                  # always rebuild: after a git pull the old :latest must not be reused
            for mid in build_mods:
                if mid in built:
                    continue
                ref = env.get(rm[mid]["image"]["env"]) or f"{image_repo(rm[mid])}:latest"
                cmd_build(argparse.Namespace(module=mid, tag=ref.rsplit(":", 1)[1], ca=args.ca))
                built.add(mid)
        refs = []
        for key in meta["image_env"]:
            mid = next((x for x in build_mods if rm[x]["image"]["env"] == key), None)
            ref = env.get(key) or (f"{image_repo(rm[mid])}:latest" if mid else "")
            if not ref:
                die(f"{envf} has no {key}: run setup again")
            refs.append(ref)
        for mid in vm["modules"]:
            refs += rm[mid]["extra_images"]
        refs.append(env.get("GATEWAY_IMAGE") or GATEWAY_IMAGE)
        refs = list(dict.fromkeys(refs))
        for ref in refs:
            if not image_exists(d, ref):
                say(f"  {ref} is not on this computer: pulling it (or use --build to build it from this checkout)")
                run(d + ["pull", ref])
        out = dist / f"{vm['name']}-{stamp}"
        out.mkdir(parents=True, exist_ok=True)
        tar = out / "images.tar"
        run(d + ["save", "-o", tar] + refs)
        say("  compressing (gzip) ...")
        import gzip
        with open(tar, "rb") as src, gzip.open(str(tar) + ".gz", "wb", compresslevel=6) as dst:
            shutil.copyfileobj(src, dst, 1 << 20)
        tar.unlink()
        for f in meta["config_files"]:
            shutil.copy2(stage / f, out / f)
        shutil.copy2(envf, out / ".env")
        shutil.copy2(Path(__file__), out / "sc.py")
        if (ROOT / "docs").is_dir():
            if (out / "docs").exists():
                shutil.rmtree(out / "docs")
            shutil.copytree(ROOT / "docs", out / "docs")
        files = ["images.tar.gz"] + meta["config_files"]
        manifest = dict(meta)
        manifest.pop("config_files", None)
        manifest.update({"made_at": stamp, "images": refs, "files": {f: sha256_file(out / f) for f in files}})
        (out / "bundle.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
        size = (out / "images.tar.gz").stat().st_size / 1e6
        say(f"Bundle for {vm['name']} ({vm_url(vm)}: {', '.join(vm['modules']) or '-'}{' + portal' if vm['portal'] else ''}):")
        say(f"  {out}  ({size:.0f} MB). Copy the whole folder to that VM, then: python3 sc.py load && python3 sc.py up")
        if vm["portal"] and PORTAL_IMAGE_MODULE not in vm["modules"]:
            say(f"  note: the portal runs from the {PORTAL_IMAGE_MODULE} image, so this bundle carries that image too")
    if unplaced:
        say(f"Not deployed to any VM (laptop only): {', '.join(unplaced)}")
    return 0


# ------------------------------------------------------------------ VM / laptop context
def bundle_info(path=None):
    p = Path(path) if path else ROOT / "bundle.json"
    if not p.exists():
        die("run this in a bundle folder (made with `sc.py bundle` on the laptop)")
    b = json.loads(p.read_text(encoding="utf-8"))
    if b.get("format") != 2:
        die(f"{p} was made by an older sc.py: use the sc.py that came with that bundle, or make a new bundle")
    return b


def install_dir(target):
    return Path(os.environ.get("SC_HOME", Path.home() / "aether-sc")) / target


def vm_ctx(meta, d):
    d = Path(d)
    return {"kind": "vm", "name": meta["target"], "dir": d, "env": d / ".env", "meta": meta,
            "compose": [d / f for f in meta["compose"]], "modules": meta["module_info"], "portal": meta["portal"],
            "port": meta["vm"]["port"]}


def laptop_ctx(reg=None):
    reg = reg if reg is not None else load_registry()
    info = {m["id"]: {"name": m["name"], "short": m["short"], "base_path": m["base_path"],
                      "service": m["laptop"]["service"], "health": m["health"], "port_env": m["laptop"]["host_port_env"],
                      "port": m["laptop"]["default_port"], "login": m["login"],
                      "portal_secret_env": portal_secret_env(m)} for m in reg}
    files = [BASE_DIR / "laptop-base.yml"] + [Path(m["_dir"]) / "laptop.yml" for m in reg] + [LAPTOP_DIR / "generated.yml"]
    return {"kind": "laptop", "name": "laptop", "dir": LAPTOP_DIR, "env": LAPTOP_DIR / ".env", "compose": files,
            "modules": info, "portal": False, "reg": reg}


def ctx_for(args, for_up=False):
    """The deployment the command acts on. VM: the bundle (for `up`), else the installed copy in ~/aether-sc/<vm>/.
    Laptop: `laptop` (default), or a VM name to run deploy/out/<vm>/ locally (testing)."""
    if IN_BUNDLE:
        meta = bundle_info()
        dest = install_dir(meta["target"])
        if not for_up and (dest / "bundle.json").exists():
            meta = bundle_info(dest / "bundle.json")
        return vm_ctx(meta, dest)
    t = getattr(args, "target", None) or "laptop"
    if t == "laptop":
        return laptop_ctx()
    st = OUT / t / "stage.json"
    if not st.exists():
        die(f"unknown target {t}: 'laptop' or a VM from deploy/topology.json (run setup first)")
    return vm_ctx(json.loads(st.read_text(encoding="utf-8")), OUT / t)


def compose_files(ctx, env=None):
    """The compose files, plus normal.yml of each module on this VM whose <MODULE>_MODE is normal."""
    files = list(ctx["compose"])
    if ctx["kind"] == "vm":
        env = env if env is not None else read_env(ctx["env"])
        for mid, i in ctx["modules"].items():
            if i.get("sync") and i.get("normal") and env.get(i["mode_env"], "sync") == "normal":
                files.append(ctx["dir"] / i["normal"])
    return files


def compose_for_ctx(ctx, d=None):
    d = d or docker_cmd()
    return compose_cmd(d, compose_files(ctx), ctx["env"], ctx["dir"])


def remember_compose_file(ctx):
    """VM: COMPOSE_FILE in .env, so a plain `docker compose ps` in the install folder uses the same files."""
    if not IN_BUNDLE or ctx["kind"] != "vm" or not ctx["env"].exists():
        return
    env = read_env(ctx["env"])
    want = ":".join(f.name for f in compose_files(ctx, env))
    if env.get("COMPOSE_FILE") != want:
        env["COMPOSE_FILE"] = want
        write_env(ctx["env"], ["Updated by sc.py (COMPOSE_FILE: the compose files of this VM, for plain docker compose)."],
                  list(env.items()), keep_extra=False)


def health_checks(ctx):
    env = read_env(ctx["env"])
    out = []
    if ctx["kind"] == "laptop":
        for mid, i in ctx["modules"].items():
            port = int(env.get(i["port_env"]) or i["port"])
            out.append((i["name"], port, i["base_path"] + i["health"]))
        return out, "http"
    port = int(env.get("SC_PORT") or ctx["port"])
    if ctx["portal"]:
        out.append(("Sign-in portal", port, PORTAL_HEALTH))
    for mid, i in ctx["modules"].items():
        out.append((i["name"], port, i["base_path"] + i["health"]))
    return out, ("https" if env.get("SC_CADDYFILE", "").endswith(".https") else "http")


def wait_health(ctx, timeout=240):
    checks, scheme = health_checks(ctx)
    t0 = time.time()
    pending = list(checks)
    handlers = [urllib.request.ProxyHandler({})]
    if scheme == "https":           # this machine's own gateway, by 127.0.0.1: its certificate names the VM address
        import ssl
        sctx = ssl.create_default_context()
        sctx.check_hostname = False
        sctx.verify_mode = ssl.CERT_NONE
        handlers.append(urllib.request.HTTPSHandler(context=sctx))
    opener = urllib.request.build_opener(*handlers)
    while pending and time.time() - t0 < timeout:
        for c in list(pending):
            try:
                with opener.open(f"{scheme}://127.0.0.1:{c[1]}{c[2]}", timeout=4) as r:
                    if r.status == 200:
                        say(f"  {c[0]}: up ({scheme}://127.0.0.1:{c[1]}{c[2]})")
                        pending.remove(c)
            except Exception:  # noqa: BLE001 - not up yet
                pass
        if pending:
            time.sleep(4)
    for c in pending:
        say(f"  ! {c[0]} did not answer on port {c[1]} ({c[2]}) yet: python3 sc.py logs")
    return not pending


# ------------------------------------------------------------------ load / up / down / status / logs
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


TOPOLOGY_KEYS = ("SC_PORT", "SC_LISTEN_PORT", "SC_SITE", "SC_CADDYFILE", "SC_TLS_HOST", "PORTAL_URL")


def sibling_envs(dest):
    """.env files of the other installs on this machine (~/aether-sc/*/.env), newest first."""
    out = []
    for p in sorted(dest.parent.glob("*/.env"), key=lambda p: p.stat().st_mtime, reverse=True):
        if p.parent.resolve() != dest.resolve():
            out.append(read_env(p))
    return out


def install_env(meta, src_env, dest, replace):
    """Install the bundle's .env into dest. An existing one is kept (hand edits, modes), except the keys the topology
    owns (images, gateway port/site, portal address), which come from the new bundle, and keys it lacks, which are added."""
    new = read_env(src_env)
    if (dest / ".env").exists() and not replace:
        old = read_env(dest / ".env")
        owned = set(meta["image_env"]) | set(TOPOLOGY_KEYS)
        updated = sorted(k for k in owned if k in new and old.get(k) != new[k])
        added = sorted(k for k in new if k not in old and k not in owned and k != "COMPOSE_FILE")
        kept = sorted(k for k in set(new) & set(old) if k not in owned and new[k] != old[k] and k != "COMPOSE_FILE")
        say(f"  keeping the existing {dest / '.env'} (use --replace-env to take the bundle's)")
        if not updated and not added:
            if kept:
                say(f"  kept (differs from the bundle): {', '.join(kept)}")
            return
        env = dict(old)
        for k in updated + added:
            env[k] = new[k]
        if updated:
            say(f"  from the new bundle: {', '.join(updated)}")
        if added:
            say(f"  added from the bundle: {', '.join(added)}")
        if kept:
            say(f"  kept (differs from the bundle): {', '.join(kept)}")
        write_env(dest / ".env", ["Updated by sc.py up (topology keys and new keys from the newest bundle)."], list(env.items()),
                  keep_extra=False)
        return
    env = dict(new)
    if not (dest / ".env").exists():          # first install of this VM folder on this machine
        sib = sibling_envs(dest)
        vols = existing_volumes()
        for mid, i in meta["module_info"].items():
            if i.get("mode_env"):              # e.g. a VM that ran vm-single before: keep each module's mode
                prev = next((e[i["mode_env"]] for e in sib if e.get(i["mode_env"])), "")
                if prev in ("sync", "normal"):
                    env[i["mode_env"]] = prev
            for lv in i.get("legacy_volumes", []):
                old = next((c for c in lv.get("candidates", []) if c in vols), "")
                if old and lv.get("unless") not in vols:
                    env[lv["env"]] = old
                    for k, v in lv.get("set", {}).items():
                        env[k] = next((e[k] for e in sib if e.get(k)), v)
                    say(f"  found {lv.get('note', 'an earlier volume')} ({old}): using it, data stays")
    write_env(dest / ".env", ["Installed by sc.py up from the bundle."], list(env.items()), keep_extra=False)


def check_container_names(ctx, d):
    """Containers with this VM's names that belong to another compose project (an older install) block `up`."""
    r = subprocess.run(compose_for_ctx(ctx, d) + ["config", "--format", "json"], stdout=subprocess.PIPE,
                       stderr=subprocess.PIPE, text=True)
    if r.returncode != 0:
        die("docker compose config failed:\n" + r.stderr)
    cfg = json.loads(r.stdout)
    project = cfg.get("name", "aether-sc")
    clash = []
    for svc in cfg.get("services", {}).values():
        n = svc.get("container_name")
        if not n:
            continue
        q = subprocess.run(d + ["ps", "-a", "--filter", f"name=^/{n}$", "--format", '{{.Label "com.docker.compose.project"}}'],
                           stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        other = (q.stdout or "").strip()
        if q.returncode == 0 and other and other != project:
            clash.append((n, other))
    if clash:
        old = {"aether-easm-vm": "vm-easm", "aether-edr-vm": "vm-edr", "vulnmanagement-offline": "vm-vuln",
               "aether-laptop": "(the laptop compose project)"}
        lines = [f"{n} (compose project {p}, e.g. {install_dir(old.get(p, p))})" for n, p in clash]
        die("containers of an earlier install use the same names:\n  " + "\n  ".join(lines) +
            "\nStop that install first (its volumes and data stay): in its folder run  docker compose down"
            "  (or python3 sc.py down), then run python3 sc.py up again.")


def cmd_up(args):
    ctx = ctx_for(args, for_up=True)
    d = docker_cmd()
    if IN_BUNDLE:
        meta = ctx["meta"]
        dest = ctx["dir"]
        dest.mkdir(parents=True, exist_ok=True)
        same = dest.resolve() == ROOT.resolve()     # `sc.py up` run again inside ~/aether-sc/<vm>/ itself
        if not same:
            for f in [f for f in meta["files"] if f != "images.tar.gz"] + ["sc.py", "bundle.json"]:
                if (ROOT / f).exists():
                    shutil.copy2(ROOT / f, dest / f)
            install_env(meta, ROOT / ".env", dest, args.replace_env)
        say(f"  installed in {dest}")
    elif ctx["kind"] == "laptop":
        write_laptop_generated(ctx["reg"])
    if not ctx["env"].exists():
        die(f"{ctx['env']} is missing: run `python3 scripts/sc.py setup ...` first")
    remember_compose_file(ctx)
    cmd = compose_for_ctx(ctx, d) + ["up", "-d"]
    if ctx["kind"] == "vm":
        check_container_names(ctx, d)
        cmd.append("--remove-orphans")          # a module moved to another VM stops here (its volume stays)
    if getattr(args, "build", False):
        cmd.append("--build")
    run(cmd)
    ok = wait_health(ctx)
    env = read_env(ctx["env"])
    if ctx["kind"] == "laptop":
        say("Laptop consoles: " + "  |  ".join(
            f"{i['short']} http://127.0.0.1:{env.get(i['port_env']) or i['port']}{i['base_path']}/" for i in ctx["modules"].values()))
    else:
        meta = ctx["meta"]
        site = env.get("SC_SITE", "")
        here = site if site.startswith("https://") else f"http://<this VM>:{env.get('SC_PORT', ctx['port'])}"
        mods = ", ".join(f"{i['short']} {i['base_path']}/" for i in ctx["modules"].values()) or "no module"
        if ctx["portal"]:
            say(f"Started {ctx['name']}: sign in at {here}/ (portal admin: PORTAL_ADMIN_PASSWORD in .env). Here: {mods}")
        else:
            say(f"Started {ctx['name']}: {mods} on {here}. Sign in at the portal: {meta.get('portal_url', env.get('PORTAL_URL'))}")
    return 0 if ok else 1


def cmd_down(args):
    ctx = ctx_for(args)
    run(compose_for_ctx(ctx) + ["down"])


def cmd_status(args):
    ctx = ctx_for(args)
    run(compose_for_ctx(ctx) + ["ps"], check=False)
    wait_health(ctx, timeout=5)
    print_logins(ctx)


def _host_of(ctx, env):
    if ctx["kind"] == "laptop":
        return "http", "127.0.0.1"
    v = ctx["meta"]["vm"]
    return ("https" if env.get("SC_CADDYFILE", "").endswith(".https") else v.get("scheme", "http")), v["host"]


def print_logins(ctx):
    """Where each console is and how you sign in to it (no passwords printed)."""
    env = read_env(ctx["env"])
    scheme, host = _host_of(ctx, env)
    envname = "deploy/laptop/.env" if ctx["kind"] == "laptop" else str(ctx["env"])
    say("")
    say("Where to sign in:")
    if ctx["kind"] == "vm":
        port = int(env.get("SC_PORT") or ctx["port"])
        portal = ctx["meta"].get("portal_url") or f"{scheme}://{host}:{port}/"
        say(f"  Sign-in portal   {portal}   one sign-in for every module (users and roles are made there)"
            + ("" if ctx["portal"] else "  (on another VM)"))
        if ctx["portal"]:
            say("                   forgot the admin password: python3 sc.py reset-login portal [user]")
        for mid, i in ctx["modules"].items():
            say(f"  {i['name']:<16} {scheme}://{host}:{port}{i['base_path']}/   open it from the portal; "
                f"break-glass: python3 sc.py reset-login {mid}")
        return
    portal_on = bool(env.get("PORTAL_URL"))
    for mid, i in ctx["modules"].items():
        port = int(env.get(i["port_env"]) or i["port"])
        login = i.get("login") or {}
        via_portal = portal_on and bool(env.get(i.get("portal_secret_env", "")))
        if via_portal:
            how = f"through the sign-in portal at {env.get('PORTAL_URL')}"
        elif "env" in login:
            how = (f"the browser asks for {env.get(login['env']['user']) or 'admin'} and the password "
                   f"{login['env']['password']} in {envname}  "
                   f"(break-glass page: {i['base_path']}{login.get('path', '/')})")
        else:
            how = login.get("note") or "see the module's own docs"
        say(f"  {i['name']:<16} {scheme}://{host}:{port}{i['base_path']}/")
        say(f"                   sign-in: {how}")
        if login:
            say(f"                   forgot it / locked out: python3 scripts/sc.py reset-login {mid}"
                + (f" [{login.get('user_label', 'user')}]" if "exec" in login else ""))


def _container_running(d, name):
    r = subprocess.run(d + ["ps", "-q", "--filter", f"name=^{name}$"], stdout=subprocess.PIPE,
                       stderr=subprocess.DEVNULL, text=True)
    return r.returncode == 0 and bool(r.stdout.strip())


def _plain_password(n=20):
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(n))
        if any(c.isdigit() for c in pw) and any(c.isupper() for c in pw) and any(c.islower() for c in pw):
            return pw


def cmd_reset_login(args):
    """A new one-time password for a console's local sign-in (break-glass): the user is switched on again, earlier
    failed attempts stop counting, and a new password must be chosen at the next sign-in where the console asks for
    one. `portal` resets a user of the sign-in portal (VM with the portal, or the laptop's optional portal)."""
    ctx = ctx_for(args)
    d = docker_cmd()
    which = args.module
    if which == "portal":
        if not _container_running(d, PORTAL_SERVICE):
            die("the sign-in portal does not run on this machine" + ("" if ctx["kind"] == "laptop" else
                f": it is on {ctx['meta'].get('portal_url', 'the portal VM')}; run this there"))
        return run(d + ["exec", PORTAL_SERVICE, "python", "-m", "portal", "--reset-admin", args.user or "admin"],
                   check=False).returncode
    info = ctx["modules"].get(which)
    if not info:
        die(f"{which}: not a module on this {'laptop' if ctx['kind'] == 'laptop' else 'VM'} "
            f"(here: {', '.join(list(ctx['modules']) + (['portal'] if ctx['portal'] or ctx['kind'] == 'laptop' else []))})")
    login = info.get("login") or {}
    if "exec" in login:
        if not _container_running(d, login["container"]):
            die(f"{login['container']} is not running: python3 {'scripts/' if not IN_BUNDLE else ''}sc.py up first")
        script = ROOT / login["script"] if login.get("script") and not IN_BUNDLE else None
        if script and script.exists():
            # the laptop feeds the checkout's script to the container's python, so it also works in an older image
            cmd = d + ["exec", "-i", login["container"], "python", "-"] + ([args.user] if args.user else [])
            say(f"  $ {' '.join(cmd)}  < {login['script']}")
            rc = subprocess.run(cmd, input=script.read_text(encoding="utf-8"), text=True).returncode
        else:
            cmd = d + ["exec", login["container"]] + login["exec"] + ([args.user] if args.user else [])
            rc = run(cmd, check=False).returncode
        env = read_env(ctx["env"])
        scheme, host = _host_of(ctx, env)
        port = int(env.get("SC_PORT") or ctx["port"]) if ctx["kind"] == "vm" else int(env.get(info["port_env"]) or info["port"])
        say(f"  Sign in at {scheme}://{host}:{port}{info['base_path']}/")
        return rc
    if "env" in login:
        if args.user:
            die(f"{info['name']} has one break-glass login ({login['env']['user']}); give no user name")
        pw = _plain_password()
        env_path = ctx["env"]
        env = read_env(env_path)
        user = env.get(login["env"]["user"]) or "admin"
        set_env_keys(env_path, {login["env"]["user"]: user, login["env"]["password"]: pw})
        sec = (login.get("secret") or {}).get("laptop" if ctx["kind"] == "laptop" else "vm")
        if ctx["kind"] == "laptop" and sec and SECRETS_FILE.exists():   # so a later setup writes the same password
            set_env_keys(SECRETS_FILE, {sec: pw})
        say(f"  restarting {login['service']} with the new password ...")
        run(compose_for_ctx(ctx, d) + ["up", "-d", "--no-deps", login["service"]])
        scheme, host = _host_of(ctx, env)
        port = int(env.get("SC_PORT") or ctx["port"]) if ctx["kind"] == "vm" else int(env.get(info["port_env"]) or info["port"])
        bar = "=" * 64
        say(f"{bar}\n  {info['name']}: new break-glass login\n  user: {user}\n  password: {pw}\n"
            f"  open {scheme}://{host}:{port}{info['base_path']}{login.get('path', '/')}  (the browser asks for both; "
            f"use a private window if it remembers the old one)\n  saved in {env_path}\n{bar}")
        return 0
    die(f"{info['name']} has no reset command (no \"login\" in its module.json)")


def cmd_logs(args):
    ctx = ctx_for(args)
    run(compose_for_ctx(ctx) + ["logs", "--tail", str(args.tail)] + ([args.service] if args.service else []), check=False)


# ------------------------------------------------------------------ sync (laptop) and modes (VM)
def sync_modules(reg, which):
    mods = [m for m in reg if m["sync"].get("supported")]
    if which and which != "all":
        m = reg_map(reg).get(which)
        if not m:
            die(f"unknown module {which}: {', '.join(x['id'] for x in reg)}")
        if not m["sync"].get("supported"):
            die(f"{which} has no laptop -> VM sync (sync.supported is false in its module.json)")
        mods = [m]
    return mods


def cmd_sync(args):
    if IN_BUNDLE:
        die("sync runs on the laptop (in the repository folder); on the VM use: python3 sc.py mode")
    if args.action in ("on", "off"):
        return cmd_laptop_sync(args)
    reg = load_registry()
    env = read_env(LAPTOP_DIR / ".env")
    d = docker_cmd()
    flag = {"check": "--check", "push": "--push-now", "status": "--status"}[args.action]
    rc = 0
    for m in sync_modules(reg, args.module):
        say(f"== {m['id']}  -> {env.get(m['sync']['url_env']) or 'no VM (push off)'}")
        if not env.get(m["sync"]["url_env"]) and args.action != "status":
            say("  not placed on a VM, or its push is off (sc.py sync on / setup --vm ...): skipped")
            continue
        r = run(d + ["exec", m["sync"]["container"]] + list(m["sync"]["command"]) + [flag], check=False)
        rc |= r.returncode
    return rc


def cmd_laptop_sync(args):
    """Laptop: turn the push of one module (or all) to its VM on or off, then restart that console."""
    reg = load_registry()
    envf = LAPTOP_DIR / ".env"
    env = read_env(envf)
    mods = sync_modules(reg, args.module)
    for m in mods:
        k = m["sync"]["url_env"]
        if args.action == "off" and env.get(k):
            env[k + "_OFF"], env[k] = env[k], ""
        elif args.action == "on" and not env.get(k):
            if not env.get(k + "_OFF"):
                if args.module in (None, "all"):
                    continue                 # `on all`: a module that is not on any VM stays off
                die(f"no earlier {k} to turn back on: place {m['id']} on a VM with `python3 scripts/sc.py setup --vm ...`")
            env[k] = env.pop(k + "_OFF")
    write_env(envf, ["Laptop settings (sc.py sync on/off changed the push URLs)."], list(env.items()), keep_extra=False)
    ctx = laptop_ctx(reg)
    write_laptop_generated(reg)
    run(compose_for_ctx(ctx) + ["up", "-d"] + [m["laptop"]["service"] for m in mods])
    for m in mods:
        say(f"  {m['name']:40s} push to its VM: {'on' if env.get(m['sync']['url_env']) else 'off'}")
    return 0


def cmd_mode(args):
    """VM: show or set the mode of each module on this VM. sync = read-only copy of the laptop (laptop pushes
    accepted); normal = a full console with its own data on the VM (laptop pushes refused)."""
    if IN_BUNDLE:
        ctx = ctx_for(args)
    else:
        t = args.target
        if not t:
            reg = load_registry()
            topo, _ = load_topology(reg)
            if not topo or len(topo) != 1:
                die("on the laptop give the VM: sc.py mode ... --target <vm> (this changes deploy/out/<vm>/.env)")
            t = topo[0]["name"]
        ctx = ctx_for(argparse.Namespace(target=t))
        if ctx["kind"] != "vm":
            die("modes are for a VM: --target <vm>")
    envf = ctx["env"]
    if not envf.exists():
        die(f"{envf} is missing: run `python3 sc.py up` first")
    env = read_env(envf)
    switchable = {mid: i for mid, i in ctx["modules"].items() if i.get("sync") and i.get("mode_env")}

    def show(e):
        for mid, i in ctx["modules"].items():
            mode = e.get(i["mode_env"], "sync") if mid in switchable else "normal (this module has no sync)"
            say(f"  {mid:8s} {i['name']:36s} {mode}")

    if not args.module:
        show(env)
        if switchable:
            say(f"Change one: python3 sc.py mode <{'|'.join(list(switchable) + ['all'])}> <sync|normal>")
        return 0
    if args.value not in ("sync", "normal"):
        die("give the mode: sync or normal")
    if args.module == "all":
        mods = list(switchable)
    elif args.module in switchable:
        mods = [args.module]
    elif args.module in ctx["modules"]:
        die(f"{args.module} has no sync, so no mode to switch (it always works on its own)")
    else:
        die(f"{args.module} is not on this VM ({ctx['name']}: {', '.join(ctx['modules']) or 'no module'})")
    for mid in mods:
        if args.value == "normal" and not switchable[mid].get("normal"):
            die(f"{mid} has no normal.yml in its module folder: it cannot switch to normal mode")
    changed = [m for m in mods if env.get(switchable[m]["mode_env"], "sync") != args.value]
    for m in mods:
        env[switchable[m]["mode_env"]] = args.value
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
    remember_compose_file(ctx)
    run(compose_for_ctx(ctx, d) + ["up", "-d"] + [switchable[m]["service"] for m in changed])
    wait_health(ctx)
    show(read_env(envf))
    return 0


# ------------------------------------------------------------------ quick
def cmd_quick(args):
    """Laptop, one command: topology + secrets + settings, every image (pulled, or built with --build), the laptop
    consoles up, and one offline bundle per VM."""
    say("== 1/3 settings and secrets")
    cmd_setup(argparse.Namespace(vm=args.vm, easm_vm="", vuln_vm="", edr_vm="", single_vm="", portal_on="easm",
                                 scheme=args.scheme, tag=args.tag, tz=args.tz, laptop_name=args.laptop_name,
                                 rotate=False, port=args.port))
    say("== 2/3 images + one bundle per VM")
    cmd_bundle(argparse.Namespace(target="all", out=args.out, build=args.build, ca=args.ca))
    if not args.no_laptop:
        say("== 3/3 the laptop consoles")
        cmd_up(argparse.Namespace(target="laptop", build=False, replace_env=False))
    say("")
    say("Copy each dist/<vm>-<date> folder to its VM (vm-single, or vm1, vm2, ...), then on that VM:")
    say("  python3 sc.py load && python3 sc.py up")
    return 0


# ------------------------------------------------------------------ main
VM_HELP = ("a VM: HOST (one VM, every module, one port) or HOST[:PORT]=mod1,mod2[,portal] (repeat --vm for each VM; "
           "https://HOST:PORT=... for HTTPS on that VM)")


def main(argv=None):
    p = argparse.ArgumentParser(prog="sc.py", description="Aether Security Center helper (docs/README.md)")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("doctor", help="check this machine, the .env files, the modules and the topology")
    sub.add_parser("modules", help="laptop: list the modules (deploy/modules/) and the VM each is placed on")
    s = sub.add_parser("setup", help="laptop: topology + secrets; write deploy/laptop/.env and deploy/out/<vm>/")
    s.add_argument("--vm", action="append", default=[], help=VM_HELP)
    s.add_argument("--port", type=int, default=DEFAULT_PORT, help="default port of a VM given without :PORT (8080)")
    s.add_argument("--scheme", default="http", choices=["http", "https"], help="default scheme of a VM given without one")
    s.add_argument("--tag", default="", help="image tag to run (default latest)")
    s.add_argument("--tz", default="Asia/Kolkata")
    s.add_argument("--laptop-name", default="laptop", help="how the VMs' banners name the laptop")
    s.add_argument("--rotate", action="store_true", help="make new secrets (then rebuild and copy every VM bundle)")
    s.add_argument("--single-vm", default="", help="old: ONE VM for everything (same as --vm HOST)")
    s.add_argument("--easm-vm", default="", help="old three-VM flag: the EASM VM (+ portal), now a gateway VM on --port")
    s.add_argument("--vuln-vm", default="", help="old three-VM flag: the vulnerability management VM")
    s.add_argument("--edr-vm", default="", help="old three-VM flag: the EDR VM")
    s.add_argument("--portal-on", default="easm", choices=["easm"], help="old: the portal is on the EASM VM")
    q = sub.add_parser("quick", help="laptop, ONE command: setup + all images + laptop up + one bundle per VM")
    q.add_argument("--vm", action="append", required=True, help=VM_HELP)
    q.add_argument("--port", type=int, default=DEFAULT_PORT, help="default port of a VM given without :PORT (8080)")
    q.add_argument("--scheme", default="http", choices=["http", "https"])
    q.add_argument("--tag", default="")
    q.add_argument("--tz", default="Asia/Kolkata")
    q.add_argument("--laptop-name", default="laptop")
    q.add_argument("--build", action="store_true", help="build the images from this checkout (no Docker Hub needed)")
    q.add_argument("--ca", default="", help="extra root CA (PEM) for a TLS-inspecting proxy during --build")
    q.add_argument("--out", default="")
    q.add_argument("--no-laptop", action="store_true", help="only make the VM bundles")
    b = sub.add_parser("build", help="laptop: build the module images from this checkout")
    b.add_argument("module", nargs="?", help="a module id from deploy/modules/, or all (default)")
    b.add_argument("--tag", default="")
    b.add_argument("--ca", default="", help="extra root CA (PEM) for a TLS-inspecting proxy during the build")
    bu = sub.add_parser("bundle", help="laptop: one offline folder per VM (images + compose + .env)")
    bu.add_argument("target", nargs="?", default="all", help="all (default), single, or a VM name (vm1, vm2, ...)")
    bu.add_argument("--out", default="")
    bu.add_argument("--build", action="store_true", help="build the VM's images from this checkout first")
    bu.add_argument("--ca", default="", help="extra root CA (PEM) for a TLS-inspecting proxy during --build")
    sub.add_parser("load", help="VM: check and docker load the bundle's images")
    for name, h in (("up", "start (VM: install into ~/aether-sc/<vm>/ first)"), ("down", "stop"), ("status", "containers + health")):
        x = sub.add_parser(name, help=h)
        x.add_argument("target", nargs="?", help="laptop (default) or a VM name to run deploy/out/<vm>/ here; ignored on a VM")
        if name == "up":
            x.add_argument("--build", action="store_true", help="laptop: build the images from this checkout first")
            x.add_argument("--replace-env", action="store_true", help="VM: replace the installed .env with the bundle's")
    lg = sub.add_parser("logs", help="recent logs")
    lg.add_argument("service", nargs="?")
    lg.add_argument("--target", help="laptop (default) or a VM name; ignored on a VM")
    lg.add_argument("--tail", type=int, default=200)
    sy = sub.add_parser("sync", help="laptop: check / push / status of the laptop -> VM sync")
    sy.add_argument("action", choices=["check", "push", "status", "on", "off"],
                    help="check / push / status of the laptop -> VM sync; on / off: turn a module's push on or off")
    sy.add_argument("module", nargs="?", help="a module id, or all (default)")
    rl = sub.add_parser("reset-login", help="laptop or VM: a new one-time password for a console's own sign-in "
                                            "(user switched on, failed attempts cleared), or for the sign-in portal")
    rl.add_argument("module", help="a module id (easm, vuln, edr, ...) or portal")
    rl.add_argument("user", nargs="?", default="", help="user name / email (default: the console's admin)")
    rl.add_argument("--target", help="laptop (default) or a VM name to act on deploy/out/<vm>/ here; ignored on a VM")
    mo = sub.add_parser("mode", help="VM: show or set the mode of the modules on this VM (sync = copy of the laptop, "
                                     "normal = works on its own)")
    mo.add_argument("module", nargs="?", help="a module on this VM, or all")
    mo.add_argument("value", nargs="?", choices=["sync", "normal"])
    mo.add_argument("--target", help="laptop only: the VM folder deploy/out/<vm>/ to change (testing)")
    a = p.parse_args(argv)
    fn = {"mode": cmd_mode, "quick": cmd_quick, "doctor": cmd_doctor, "modules": cmd_modules, "setup": cmd_setup,
          "build": cmd_build, "bundle": cmd_bundle, "load": cmd_load, "up": cmd_up, "down": cmd_down,
          "status": cmd_status, "logs": cmd_logs, "sync": cmd_sync,
          "reset-login": cmd_reset_login}[a.cmd]
    return fn(a) or 0


if __name__ == "__main__":
    sys.exit(main())
