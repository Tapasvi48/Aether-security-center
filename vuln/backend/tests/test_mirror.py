"""Laptop -> VM sync (app/mirror.py, docs/sync.md).

The snapshot / apply tests use two real databases of their own on the test server (built with `alembic upgrade
head`, like a real install), never the test transaction: the apply step renames databases. They need pg_dump /
pg_restore 16 (the aether-vuln image has them; on a workstation /usr/lib/postgresql/16/bin) and are skipped without.
"""

from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
import uuid
from pathlib import Path

import psycopg
import pytest
from psycopg.types.json import Jsonb

from app import mirror
from app.config import settings

BACKEND = Path(__file__).resolve().parent.parent


def _pg_tools_present() -> bool:
    try:
        mirror._pg_tool("pg_dump")
        mirror._pg_tool("pg_restore")
        return True
    except mirror.MirrorError:
        return False


needs_pg_tools = pytest.mark.skipif(not _pg_tools_present(), reason="pg_dump / pg_restore 16 not installed")

_SERVER = mirror._db_url(os.environ.get("TEST_DATABASE_URL") or settings.database_url).rsplit("/", 1)[0]
_TAG = uuid.uuid4().hex[:6]
TEMPLATE = f"vmir_tpl_{_TAG}"


def _url(name: str) -> str:
    return f"{_SERVER}/{name}"


def _maint():
    return psycopg.connect(_url("postgres"), autocommit=True)


@pytest.fixture(scope="module")
def template_db():
    """One database at the current alembic head; each test copies it (CREATE DATABASE ... TEMPLATE)."""
    if not _pg_tools_present():
        pytest.skip("pg_dump / pg_restore 16 not installed")
    with _maint() as c:
        c.execute(f'DROP DATABASE IF EXISTS "{TEMPLATE}" WITH (FORCE)')
        c.execute(f'CREATE DATABASE "{TEMPLATE}"')
    env = dict(os.environ, DATABASE_URL=_url(TEMPLATE).replace("postgresql://", "postgresql+psycopg://"))
    res = subprocess.run([sys.executable, "-m", "alembic", "upgrade", "head"], cwd=str(BACKEND), env=env,
                         capture_output=True, text=True)
    assert res.returncode == 0, res.stderr[-2000:]
    yield TEMPLATE
    with _maint() as c:
        names = [r[0] for r in c.execute("SELECT datname FROM pg_database WHERE datname LIKE %s", (f"vmir_%{_TAG}%",))]
        for n in names:
            c.execute(f'DROP DATABASE IF EXISTS "{n}" WITH (FORCE)')


def _new_db(template: str, name: str) -> str:
    with _maint() as c:
        c.execute(f'DROP DATABASE IF EXISTS "{name}" WITH (FORCE)')
        c.execute(f'CREATE DATABASE "{name}" TEMPLATE "{template}"')
    return _url(name)


def _set(conn, key, value):
    conn.execute("INSERT INTO app_setting (key, value, updated_at) VALUES (%s, %s, now()) "
                 "ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value", (key, Jsonb(value)))


def _user(conn, email, role="admin", portal_sub=None):
    conn.execute("INSERT INTO app_user (id, email, name, role, lob_scope, password_hash, auth_source, portal_sub, "
                 "is_active, must_change_password) VALUES (%s, %s, %s, %s, '{}', 'pbkdf2$x', %s, %s, true, false)",
                 (uuid.uuid4(), email, email.split("@")[0], role, "portal" if portal_sub else "local", portal_sub))


def _lob(conn, name):
    conn.execute("INSERT INTO line_of_business (id, name, is_active, sort_order) VALUES (%s, %s, true, 0)", (uuid.uuid4(), name))


@pytest.fixture()
def sides(tmp_path, monkeypatch, template_db):
    """A laptop and a VM: their own database, data folders and mirror folder. `use(side)` points the module at one."""
    laptop = {"url": _new_db(template_db, f"vmir_lap_{_TAG}"), "root": tmp_path / "laptop"}
    vm = {"url": _new_db(template_db, f"vmir_vm_{_TAG}"), "root": tmp_path / "vm"}
    for side in (laptop, vm):
        for sub in ("uploads", "easm", "mirror"):
            (side["root"] / sub).mkdir(parents=True)

    def use(side):
        monkeypatch.setattr(settings, "upload_dir", str(side["root"] / "uploads"))
        monkeypatch.setenv("EASM_DB_PATH", str(side["root"] / "easm" / "easm.db"))
        monkeypatch.setenv("VULN_MIRROR_DIR", str(side["root"] / "mirror"))

    monkeypatch.setenv("VULN_MIRROR_KEEP", "2")
    return laptop, vm, use


def _fill_laptop(url, root: Path):
    with psycopg.connect(url, autocommit=True) as c:
        _user(c, "laptop-admin@example.test")
        c.execute("INSERT INTO portal_ticket_use (jti, expires_at) VALUES ('laptop-jti', now())")
        _lob(c, "Mobile Core")
        _lob(c, "Broadband")
        _set(c, "auth_secret_key", "laptop-signing-secret")
        _set(c, "ldap_settings", {"enabled": True, "server_url": "ldaps://laptop-dc"})
        _set(c, "nvd_api_key", "NVD-LAPTOP-KEY-123")
        _set(c, "crowdstrike_client_secret", "CS-LAPTOP-SECRET")
        _set(c, "servicenow_ticketing", {"instance": "acme", "username": "svc", "password": "SNOW-PASS-9"})
        _set(c, "dedup_fields", ["ip", "plugin_id"])
    (root / "uploads" / "scans").mkdir()
    (root / "uploads" / "scans" / "a.nessus").write_text("<scan>laptop</scan>")
    (root / "easm" / "screenshots").mkdir()
    (root / "easm" / "screenshots" / "host.png").write_bytes(b"\x89PNG laptop")
    (root / "easm" / "secret.key").write_text("laptop-fernet-key")
    e = sqlite3.connect(str(root / "easm" / "easm.db"))
    e.executescript("""
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);
        CREATE TABLE sessions (id TEXT PRIMARY KEY, username TEXT);
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY, action TEXT);
        CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT);
        CREATE TABLE scanner_nodes (id INTEGER PRIMARY KEY, name TEXT, token_hash TEXT NOT NULL UNIQUE, token_hint TEXT);
        INSERT INTO settings VALUES ('vt_key', 'VT-LAPTOP-KEY'), ('passive_enabled', '1'), ('jira_token', 'JIRA-TOK');
        INSERT INTO users (username) VALUES ('laptop-easm-user');
        INSERT INTO sessions VALUES ('laptop-session', 'laptop-easm-user');
        INSERT INTO audit_log (action) VALUES ('laptop-action');
        INSERT INTO hosts (ip) VALUES ('203.0.113.10'), ('203.0.113.11');
        INSERT INTO scanner_nodes (name, token_hash, token_hint) VALUES ('n1', 'abcdef0123', 'abc');
    """)
    e.commit()
    e.close()


def _fill_vm(url, root: Path):
    with psycopg.connect(url, autocommit=True) as c:
        _user(c, "vm-admin@example.test")
        _user(c, "analyst@example.test", role="analyst", portal_sub="portal-user-7")
        c.execute("INSERT INTO portal_ticket_use (jti, expires_at) VALUES ('vm-jti-1', now() + interval '1 hour')")
        _lob(c, "Old VM LOB")
        _set(c, "auth_secret_key", "vm-signing-secret")
        _set(c, "ldap_settings", {"enabled": True, "server_url": "ldaps://vm-dc"})
        _set(c, "nvd_api_key", "NVD-VM-KEY")
    (root / "uploads" / "stale.csv").write_text("old")
    e = sqlite3.connect(str(root / "easm" / "easm.db"))
    e.executescript("""
        CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT);
        CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT);
        CREATE TABLE sessions (id TEXT PRIMARY KEY, username TEXT);
        CREATE TABLE audit_log (id INTEGER PRIMARY KEY, action TEXT);
        CREATE TABLE hosts (id INTEGER PRIMARY KEY, ip TEXT);
        INSERT INTO settings VALUES ('vt_key', 'VT-VM-KEY');
        INSERT INTO users (username) VALUES ('vm-easm-user');
        INSERT INTO audit_log (action) VALUES ('vm-action-1'), ('vm-action-2');
    """)
    e.commit()
    e.close()


def _snapshot(laptop, use, tmp_path, name="snap", files="all") -> tuple[Path, dict]:
    use(laptop)
    stage = tmp_path / name
    manifest = mirror.build_snapshot(stage, files, fp=f"fp-{name}", database_url=laptop["url"])
    out = mirror.write_bundle(stage, tmp_path / f"{name}.tar.gz")
    return out, manifest


def _pg_restore_text(dump: Path) -> str:
    res = subprocess.run([mirror._pg_tool("pg_restore"), "-f", "-", str(dump)], capture_output=True, text=True)
    assert res.returncode == 0, res.stderr
    return res.stdout


# ------------------------------------------------------------------ the snapshot strips secrets
@needs_pg_tools
def test_snapshot_strips_secrets_and_vm_local_rows(sides, tmp_path):
    laptop, _vm, use = sides
    _fill_laptop(laptop["url"], laptop["root"])
    _bundle, manifest = _snapshot(laptop, use, tmp_path)
    stage = tmp_path / "snap"

    settings_rows = {r["key"]: r["value"] for r in json.loads((stage / "settings.json").read_text())}
    assert "auth_secret_key" not in settings_rows and "ldap_settings" not in settings_rows
    assert settings_rows["nvd_api_key"] == ""
    assert settings_rows["crowdstrike_client_secret"] == ""
    assert settings_rows["servicenow_ticketing"] == {"instance": "acme", "username": "svc", "password": ""}
    assert settings_rows["dedup_fields"] == ["ip", "plugin_id"]
    assert manifest["settings_blanked"] >= 3

    text = _pg_restore_text(stage / "database.dump")
    for leaked in ("laptop-admin@example.test", "laptop-jti", "laptop-signing-secret", "NVD-LAPTOP-KEY-123",
                   "CS-LAPTOP-SECRET", "SNOW-PASS-9"):
        assert leaked not in text, leaked
    assert "Mobile Core" in text                      # the data itself travels
    with psycopg.connect(laptop["url"]) as c:
        assert manifest["tables"]["line_of_business"] == c.execute("SELECT count(*) FROM line_of_business").fetchone()[0]
    assert "app_user" not in manifest["tables"] and "app_setting" not in manifest["tables"]

    e = sqlite3.connect(str(stage / "sqlite" / "easm.db"))
    assert dict(e.execute("SELECT key, value FROM settings")) == {"vt_key": "", "passive_enabled": "1", "jira_token": ""}
    for t in ("users", "sessions", "audit_log"):
        assert e.execute(f"SELECT count(*) FROM {t}").fetchone()[0] == 0
    assert e.execute("SELECT token_hash FROM scanner_nodes").fetchone()[0].startswith("removed-")
    assert e.execute("SELECT count(*) FROM hosts").fetchone()[0] == 2
    e.close()
    assert not (stage / "files" / "easm" / "secret.key").exists()
    assert "easm/secret.key" not in manifest["files_index"]
    assert set(manifest["files_included"]) == {"uploads/scans/a.nessus", "easm/screenshots/host.png"}


def test_scrub_setting_rules():
    assert mirror.scrub_setting("auth_secret_key", "x") == (False, None)
    assert mirror.scrub_setting("teams_webhook_url", "https://hook/abc") == (True, "")
    assert mirror.scrub_setting("advisory_github_token", "ghp_x") == (True, "")
    assert mirror.scrub_setting("jira_settings", {"server": "s", "api_token": "t", "n": 3}) == \
        (True, {"server": "s", "api_token": "", "n": 3})
    assert mirror.scrub_setting("auto_prioritize", True) == (True, True)


# ------------------------------------------------------------------ the token
def test_token_check(monkeypatch, tmp_path):
    monkeypatch.setenv("VULN_MIRROR_DIR", str(tmp_path))
    monkeypatch.setenv("VULN_MIRROR_TOKEN", "avm_right-token")
    assert mirror.check_token("avm_right-token")
    assert not mirror.check_token("avm_right-tokeX")
    assert not mirror.check_token("")
    assert mirror.token_source() == "environment"
    monkeypatch.delenv("VULN_MIRROR_TOKEN")
    assert mirror.token_source() == "" and not mirror.check_token("anything")
    tok = mirror.new_token()
    assert tok.startswith("avm_") and mirror.check_token(tok) and not mirror.check_token(tok + "x")
    assert tok not in (tmp_path / "vm-state.json").read_text()      # only its SHA-256 is kept


def test_agent_endpoints_need_the_token(client, monkeypatch, tmp_path):
    monkeypatch.setenv("VULN_MIRROR_DIR", str(tmp_path))
    r = client.post("/api/mirror/hello", json={})
    assert r.status_code == 409                       # not a mirror
    monkeypatch.setenv("VULN_ROLE", "mirror")
    monkeypatch.setenv("VULN_MIRROR_TOKEN", "avm_t0ken")
    assert client.post("/api/mirror/hello", json={}).status_code == 401
    assert client.post("/api/mirror/hello", json={}, headers={"Authorization": "Bearer nope"}).status_code == 401
    r = client.post("/api/mirror/hello", json={}, headers={"Authorization": "Bearer avm_t0ken"})
    assert r.status_code == 200 and r.json()["role"] == "mirror"
    r = client.post("/api/mirror/snapshot", content=b"x", headers={"Authorization": "Bearer avm_t0ken"})
    assert r.status_code == 400                       # no X-Mirror-SHA256
    r = client.post("/api/mirror/snapshot", content=b"not a tarball",
                    headers={"Authorization": "Bearer avm_t0ken", "X-Mirror-SHA256": "0" * 64})
    assert r.status_code == 400 and "Checksum" in r.json()["detail"]


# ------------------------------------------------------------------ the mirror refuses writes
def test_mirror_refuses_writes(client, monkeypatch, tmp_path):
    monkeypatch.setenv("VULN_MIRROR_DIR", str(tmp_path))
    assert client.post("/api/lobs", json={"name": "x"}).status_code != 403       # a laptop console: as before
    monkeypatch.setenv("VULN_ROLE", "mirror")
    r = client.post("/api/lobs", json={"name": "Not on the mirror"})
    assert r.status_code == 403 and r.json()["detail"] == "mirror_read_only"
    for method, path in (("PATCH", "/api/vulnerabilities/00000000-0000-0000-0000-000000000000"),
                         ("DELETE", "/api/lobs/00000000-0000-0000-0000-000000000000"),
                         ("PUT", "/api/system/offline"), ("POST", "/api/imports/uploads")):
        assert client.request(method, path, json={}).json().get("detail") == "mirror_read_only", path
    assert client.get("/api/lobs").status_code == 200
    # the VM's own: sign-in, users and roles, password change, the mirror endpoints
    for method, path in (("POST", "/api/auth/login"), ("POST", "/api/auth/change-password"),
                         ("POST", "/api/users"), ("PATCH", f"/api/users/{uuid.uuid4()}"),
                         ("POST", "/api/auth/portal/revoke"), ("POST", "/api/mirror/token")):
        assert client.request(method, path, json={}).json().get("detail") != "mirror_read_only", path
    st = client.get("/api/mirror/status").json()
    assert st["role"] == "mirror" and st["read_only"] is True and "banner" in st


def test_refuses_rules(monkeypatch):
    monkeypatch.delenv("VULN_ROLE", raising=False)
    assert not mirror.refuses("POST", "/api/lobs")
    monkeypatch.setenv("VULN_ROLE", "mirror")
    assert mirror.refuses("POST", "/api/lobs") and mirror.refuses("DELETE", "/api/tickets/1")
    assert not mirror.refuses("GET", "/api/lobs")
    assert not mirror.refuses("POST", "/api/scoring-weights/preview")
    assert not mirror.refuses("POST", "/api/auth/setup")
    assert not mirror.refuses("POST", "/assets/x")          # not the API


# ------------------------------------------------------------------ apply keeps the VM's users and portal links
@needs_pg_tools
def test_apply_keeps_vm_users_and_portal_links(sides, tmp_path):
    laptop, vm, use = sides
    _fill_laptop(laptop["url"], laptop["root"])
    _fill_vm(vm["url"], vm["root"])
    bundle, manifest = _snapshot(laptop, use, tmp_path)

    use(vm)
    res = mirror.apply_bundle(bundle, database_url=vm["url"])
    assert res["ok"] and res["schema"] == "same"
    assert res["kept_on_vm"]["app_user"] == 2 and res["kept_on_vm"]["portal_ticket_use"] == 1

    with psycopg.connect(vm["url"], autocommit=True) as c:
        users = dict(c.execute("SELECT email, portal_sub FROM app_user").fetchall())
        assert users == {"vm-admin@example.test": None, "analyst@example.test": "portal-user-7"}
        assert [r[0] for r in c.execute("SELECT jti FROM portal_ticket_use")] == ["vm-jti-1"]
        names = {r[0] for r in c.execute("SELECT name FROM line_of_business")}
        assert {"Broadband", "Mobile Core"} <= names and "Old VM LOB" not in names
        st = dict(c.execute("SELECT key, value FROM app_setting").fetchall())
        assert st["auth_secret_key"] == "vm-signing-secret"            # the VM's sessions stay valid
        assert st["ldap_settings"]["server_url"] == "ldaps://vm-dc"
        assert st["nvd_api_key"] == "NVD-VM-KEY"                       # the VM's own secret, not a blank
        assert st["crowdstrike_client_secret"] == ""                   # the laptop's, blanked
        assert st["servicenow_ticketing"]["password"] == "" and st["servicenow_ticketing"]["instance"] == "acme"
        assert st["dedup_fields"] == ["ip", "plugin_id"]
        assert st[mirror.APPLIED_KEY]["fingerprint"] == "fp-snap"

    # External ASM: the laptop's data, the VM's users / audit / secrets
    e = sqlite3.connect(str(vm["root"] / "easm" / "easm.db"))
    assert e.execute("SELECT count(*) FROM hosts").fetchone()[0] == 2
    assert [r[0] for r in e.execute("SELECT username FROM users")] == ["vm-easm-user"]
    assert e.execute("SELECT count(*) FROM audit_log").fetchone()[0] == 2
    assert dict(e.execute("SELECT key, value FROM settings"))["vt_key"] == "VT-VM-KEY"
    assert dict(e.execute("SELECT key, value FROM settings"))["jira_token"] == ""
    e.close()
    # files: the laptop's arrive, the VM's stale one goes, the VM's own secret.key is never touched
    assert (vm["root"] / "uploads" / "scans" / "a.nessus").read_text() == "<scan>laptop</scan>"
    assert (vm["root"] / "easm" / "screenshots" / "host.png").exists()
    assert not (vm["root"] / "uploads" / "stale.csv").exists()
    assert not (vm["root"] / "easm" / "secret.key").exists()

    # the previous database is kept; at most VULN_MIRROR_KEEP of them
    with _maint() as c:
        prev = [r[0] for r in c.execute("SELECT datname FROM pg_database WHERE datname LIKE %s",
                                        (f"vmir_vm_{_TAG}__prev_%",))]
    assert len(prev) == 1
    with psycopg.connect(_url(prev[0]), autocommit=True) as c:
        names = {r[0] for r in c.execute("SELECT name FROM line_of_business")}
        assert "Old VM LOB" in names and "Mobile Core" not in names

    # a second push only sends what changed; with the VM's plan nothing is needed
    use(vm)
    plan = mirror.plan(manifest["files_index"])
    assert plan == {"need": [], "delete": 0}
    for i in range(2):
        b2, _ = _snapshot(laptop, use, tmp_path, name=f"again{i}", files=[])
        use(vm)
        r2 = mirror.apply_bundle(b2, database_url=vm["url"])
        assert r2["files"] == {"written": 0, "removed": 0}
    with _maint() as c:
        prev = [r[0] for r in c.execute("SELECT datname FROM pg_database WHERE datname LIKE %s",
                                        (f"vmir_vm_{_TAG}__prev_%",))]
    assert len(prev) == 2                                               # the oldest was dropped
    with psycopg.connect(vm["url"], autocommit=True) as c:
        assert c.execute("SELECT count(*) FROM app_user").fetchone()[0] == 2


@needs_pg_tools
def test_apply_refuses_a_bundle_whose_counts_do_not_match(sides, tmp_path):
    laptop, vm, use = sides
    _fill_laptop(laptop["url"], laptop["root"])
    _fill_vm(vm["url"], vm["root"])
    _bundle, manifest = _snapshot(laptop, use, tmp_path)
    stage = tmp_path / "snap"
    manifest["tables"]["line_of_business"] = 99
    (stage / "manifest.json").write_text(json.dumps(manifest))
    bad = mirror.write_bundle(stage, tmp_path / "bad.tar.gz")
    use(vm)
    with pytest.raises(mirror.BadBundle, match="row counts differ"):
        mirror.apply_bundle(bad, database_url=vm["url"])
    with psycopg.connect(vm["url"], autocommit=True) as c:          # nothing changed
        names = {r[0] for r in c.execute("SELECT name FROM line_of_business")}
        assert "Old VM LOB" in names and "Mobile Core" not in names
    with _maint() as c:
        assert not c.execute("SELECT 1 FROM pg_database WHERE datname = %s",
                             (f"vmir_vm_{_TAG}__mirror_staging",)).fetchone()
    assert (vm["root"] / "uploads" / "stale.csv").exists()


@needs_pg_tools
def test_apply_refuses_a_newer_laptop_schema(sides, tmp_path):
    laptop, vm, use = sides
    _fill_laptop(laptop["url"], laptop["root"])
    _bundle, manifest = _snapshot(laptop, use, tmp_path)
    stage = tmp_path / "snap"
    manifest["alembic_revision"] = "9999_from_the_future"
    (stage / "manifest.json").write_text(json.dumps(manifest))
    bad = mirror.write_bundle(stage, tmp_path / "newer.tar.gz")
    use(vm)
    with pytest.raises(mirror.BadBundle, match="newer database version"):
        mirror.apply_bundle(bad, database_url=vm["url"])


def test_unsafe_archive_is_refused(tmp_path, monkeypatch):
    import io
    import tarfile

    monkeypatch.setenv("VULN_MIRROR_DIR", str(tmp_path / "m"))
    bad = tmp_path / "evil.tar.gz"
    with tarfile.open(bad, "w:gz") as tar:
        data = b"x"
        info = tarfile.TarInfo("../../escape.txt")
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))
    with pytest.raises(mirror.BadBundle, match="unsafe path"):
        mirror.apply_bundle(bad, database_url=_url("not_used"))
    assert not (tmp_path / "escape.txt").exists()
