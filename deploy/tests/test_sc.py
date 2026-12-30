"""Checks for scripts/sc.py's module registry, topology and generated files (no Docker needed).

    python3 -m unittest discover -s deploy/tests -v          (from the repository folder; Python 3.8+ stdlib only)
"""
import contextlib
import importlib.util
import io
import json
import shutil
import tempfile
import unittest
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
spec = importlib.util.spec_from_file_location("sc", REPO / "scripts" / "sc.py")
sc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sc)

SECRETS = None


def quiet(fn, *a, **kw):
    with contextlib.redirect_stdout(io.StringIO()):
        return fn(*a, **kw)


def fails(fn, *a):
    with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()) as err:
        try:
            fn(*a)
        except SystemExit:
            return err.getvalue()
    raise AssertionError("expected an error")


class Registry(unittest.TestCase):
    def setUp(self):
        self.reg = quiet(sc.load_registry)

    def test_builtin_modules(self):
        ids = [m["id"] for m in self.reg]
        self.assertEqual(ids[:3], ["easm", "vuln", "edr"])
        rm = sc.reg_map(self.reg)
        self.assertEqual(rm["vuln"]["org_roles"], ["oem", "msp"])
        self.assertEqual(rm["easm"]["sso"]["redeem"], "/api/easm/auth/portal")
        self.assertEqual(sc.image_repo(rm["easm"]), f"{sc.HUB}/aether-scan")
        self.assertEqual(rm["edr"]["sync"]["command"], ["python", "-m", "app.mirror"])

    def test_secret_names_unchanged(self):
        names = set(sc.secret_specs(self.reg))
        for k in ("PORTAL_EASM_SECRET", "PORTAL_VULN_SECRET", "PORTAL_EDR_SECRET", "EASM_MIRROR_TOKEN", "VULN_MIRROR_TOKEN",
                  "EDR_MIRROR_TOKEN", "PORTAL_ADMIN_PASSWORD", "EASM_VM_ADMIN_PASSWORD", "EDR_VM_ADMIN_PASSWORD",
                  "LAPTOP_EASM_ADMIN_PASSWORD", "LAPTOP_EDR_ADMIN_PASSWORD", "VM_POSTGRES_PASSWORD"):
            self.assertIn(k, names)
        self.assertEqual(sc.secret_specs(self.reg)["EDR_MIRROR_TOKEN"], "edm_")


class ExtraModule(unittest.TestCase):
    """A module folder added later (like examples/hello-module/module) is picked up everywhere."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        shutil.copytree(REPO / "deploy" / "modules", self.tmp / "modules")
        hello = REPO / "examples" / "hello-module" / "module"
        dest = self.tmp / "modules" / "hello"
        if hello.is_dir():
            shutil.copytree(hello, dest)
        else:
            dest.mkdir()
            for f in ("vm.yml", "laptop.yml"):
                (dest / f).write_text("services: {}\n")
            (dest / "module.json").write_text(json.dumps({
                "id": "hello", "name": "Hello module", "short": "Hello", "service": "aether-hello",
                "internal_port": 8790, "health": "/api/health", "env_prefix": "HELLO",
                "image": {"repo": "aether-hello", "dockerfile": "x/Dockerfile", "env": "HELLO_IMAGE"},
                "roles": [{"id": "viewer", "label": "Viewer"}], "sso": {"redeem": "/a", "revoke": "/b"},
                "sync": {"supported": False}, "order": 90}))
        self.old = sc.MODULES_DIR
        sc.MODULES_DIR = self.tmp / "modules"

    def tearDown(self):
        sc.MODULES_DIR = self.old
        shutil.rmtree(self.tmp)

    def test_hello_everywhere(self):
        reg = quiet(sc.load_registry)
        self.assertIn("hello", [m["id"] for m in reg])
        topo = quiet(sc.make_topology, ["10.0.0.11=portal,easm,hello", "10.0.0.12:8443=vuln,edr"], reg)
        s = {k: "x" for k in sc.secret_specs(reg)}
        self.assertIn("PORTAL_HELLO_SECRET", s)
        env = dict(i for i in sc.vm_env_items(topo[0], topo, reg, s, "UTC", "latest") if i[0] != "#")
        self.assertIn("HELLO_IMAGE", env)
        self.assertNotIn("HELLO_MODE", env)               # no sync: no mode switch
        self.assertIn("handle @hello", sc.caddyfile(topo[0], topo, reg))
        self.assertIn("PORTAL_HELLO_INTERNAL_URL", sc.vm_generated_yml(topo[0], topo, reg))
        ids = [e["id"] for e in sc.vm_modules_json(topo, reg)]
        self.assertEqual(ids, ["easm", "vuln", "edr", "hello"])
        lap = dict(i for i in sc.laptop_env_items(reg, topo, s, "latest", "UTC", "laptop", set()) if i[0] != "#")
        self.assertIn("HELLO_IMAGE", lap)

    def test_bad_module_rejected(self):
        bad = self.tmp / "modules" / "zzz"
        bad.mkdir()
        (bad / "module.json").write_text(json.dumps({"id": "zzz", "base_path": "/api"}))
        self.assertIn("deploy/modules/ has problems", fails(sc.load_registry))

    def test_duplicate_base_path_rejected(self):
        d = self.tmp / "modules" / "dup"
        shutil.copytree(self.tmp / "modules" / "edr", d)
        m = json.loads((d / "module.json").read_text())
        m.update({"id": "dup", "env_prefix": "DUP", "service": "aether-dup"})
        (d / "module.json").write_text(json.dumps(m))
        self.assertIn("same base_path", fails(sc.load_registry))


class Topology(unittest.TestCase):
    def setUp(self):
        self.reg = quiet(sc.load_registry)
        self.ids = [m["id"] for m in self.reg]

    def test_parse(self):
        p = sc.parse_vm_arg("https://edr-vm.corp:9443=edr,portal")
        self.assertEqual((p["scheme"], p["host"], p["port"], p["names"]), ("https", "edr-vm.corp", 9443, ["edr", "portal"]))
        p = sc.parse_vm_arg("10.0.0.11")
        self.assertEqual((p["scheme"], p["host"], p["port"], p["has_modules"]), ("http", "10.0.0.11", 8080, False))
        p = sc.parse_vm_arg("[fd00::1]:9000=easm")
        self.assertEqual((p["host"], p["port"]), ("[fd00::1]", 9000))

    def test_single(self):
        t = quiet(sc.make_topology, ["10.0.0.11"], self.reg, 9090)
        self.assertEqual(len(t), 1)
        self.assertEqual(t[0]["name"], "vm-single")
        self.assertEqual(t[0]["port"], 9090)
        self.assertTrue(t[0]["portal"])
        self.assertEqual(t[0]["modules"], self.ids)

    def test_two_vms_portal_default_first(self):
        t = quiet(sc.make_topology, ["a:8080=easm", "b:8443=edr,vuln"], self.reg)
        self.assertEqual([v["name"] for v in t], ["vm1", "vm2"])
        self.assertEqual([v["portal"] for v in t], [True, False])
        self.assertEqual(t[1]["modules"], ["vuln", "edr"])         # registry order

    def test_portal_marked(self):
        t = quiet(sc.make_topology, ["a=easm", "b=portal,vuln", "c=edr"], self.reg)
        self.assertEqual([v["portal"] for v in t], [False, True, False])

    def test_errors(self):
        self.assertIn("give each VM its modules", fails(sc.make_topology, ["a", "b"], self.reg))
        self.assertIn("placed twice", fails(sc.make_topology, ["a=easm", "b=easm"], self.reg))
        self.assertIn("unknown module", fails(sc.make_topology, ["a=nope"], self.reg))
        self.assertIn("only ONE VM", fails(sc.make_topology, ["a=portal,easm", "b=portal"], self.reg))
        self.assertIn("given twice", fails(sc.make_topology, ["a=easm", "A=vuln"], self.reg))

    def test_legacy_flags(self):
        ns = type("NS", (), dict(single_vm="", easm_vm="10.0.0.11", vuln_vm="10.0.0.12", edr_vm="http://10.0.0.13:8765",
                                 port=8080, scheme="http"))()
        t = quiet(sc.legacy_topology, ns, self.reg)
        self.assertEqual([(v["name"], v["host"], v["port"], v["modules"], v["portal"]) for v in t],
                         [("vm1", "10.0.0.11", 8080, ["easm"], True), ("vm2", "10.0.0.12", 8080, ["vuln"], False),
                          ("vm3", "10.0.0.13", 8080, ["edr"], False)])
        ns.single_vm = "10.0.0.20"
        self.assertEqual(quiet(sc.legacy_topology, ns, self.reg)[0]["name"], "vm-single")


class Generated(unittest.TestCase):
    def setUp(self):
        self.reg = quiet(sc.load_registry)
        self.s = {k: "S_" + k for k in sc.secret_specs(self.reg)}

    def env(self, vm, topo):
        return dict(i for i in sc.vm_env_items(vm, topo, self.reg, self.s, "UTC", "latest") if i[0] != "#")

    def test_single_vm_matches_legacy_files(self):
        t = quiet(sc.make_topology, ["10.0.0.11"], self.reg)
        strip = lambda txt: [l for l in txt.splitlines() if not l.startswith("#")]   # noqa: E731
        for name, https in (("Caddyfile", False), ("Caddyfile.https", True)):
            legacy = REPO / "deploy" / "vm-single" / name
            if legacy.exists():
                self.assertEqual(strip(sc.caddyfile(t[0], t, self.reg, https)), strip(legacy.read_text()))
        e = self.env(t[0], t)
        self.assertEqual((e["SC_PORT"], e["SC_SITE"], e["SC_CADDYFILE"], e["PORTAL_URL"]), ("8080", ":8080", "Caddyfile", "/"))
        self.assertEqual((e["EASM_MODE"], e["VULN_MODE"], e["EDR_MODE"]), ("sync", "sync", "sync"))
        self.assertEqual(e["POSTGRES_PASSWORD"], "S_VM_POSTGRES_PASSWORD")
        g = sc.vm_generated_yml(t[0], t, self.reg)
        self.assertIn("PORTAL_VULN_INTERNAL_URL: \"http://aether-vuln:8080/vuln\"", g)
        self.assertNotIn("PORTAL_VULN_URL", g)                 # same VM: the portal uses the gateway path
        self.assertNotIn("egress", g)                          # one VM: the portal stays on the internal network

    def test_two_vms(self):
        t = quiet(sc.make_topology, ["10.0.0.11:8080=portal,easm", "10.0.0.12:8443=vuln,edr"], self.reg)
        e1, e2 = self.env(t[0], t), self.env(t[1], t)
        self.assertEqual(e2["PORTAL_URL"], "http://10.0.0.11:8080")
        self.assertNotIn("PORTAL_ADMIN_PASSWORD", e2)
        self.assertNotIn("PORTAL_EASM_SECRET", e2)
        self.assertIn("PORTAL_EDR_SECRET", e1)                 # the portal knows every placed module's secret
        self.assertNotIn("EDR_IMAGE", e1)
        self.assertEqual(e2["SC_SITE"], ":8443")
        c1, c2 = sc.caddyfile(t[0], t, self.reg), sc.caddyfile(t[1], t, self.reg)
        self.assertIn("reverse_proxy aether-portal:8700", c1)
        self.assertNotIn("aether-portal", c2)
        self.assertIn("redir http://10.0.0.11:8080/ 302", c2)
        self.assertIn("reverse_proxy aether-vuln:8080", c2)
        g1 = sc.vm_generated_yml(t[0], t, self.reg)
        self.assertIn("PORTAL_EDR_URL: \"http://10.0.0.12:8443/edr\"", g1)
        self.assertIn("PORTAL_EDR_INTERNAL_URL: \"http://10.0.0.12:8443/edr\"", g1)
        self.assertIn("networks: [apps, egress]", g1)
        mj = {e["id"]: e for e in sc.vm_modules_json(t, self.reg)}
        self.assertEqual(mj["easm"]["url"], "/easm")
        self.assertEqual(mj["vuln"]["url"], "http://10.0.0.12:8443/vuln")
        lap = dict(i for i in sc.laptop_env_items(self.reg, t, self.s, "latest", "UTC", "laptop", set()) if i[0] != "#")
        self.assertEqual(lap["EASM_MIRROR_URL"], "http://10.0.0.11:8080/easm")
        self.assertEqual(lap["EDR_MIRROR_URL"], "http://10.0.0.12:8443/edr")

    def test_https_and_unplaced(self):
        t = quiet(sc.make_topology, ["10.0.0.11=portal,easm", "https://edr-vm:9443=edr"], self.reg)
        e = self.env(t[1], t)
        self.assertEqual((e["SC_CADDYFILE"], e["SC_SITE"], e["SC_TLS_HOST"]), ("Caddyfile.https", "https://edr-vm:9443", "edr-vm"))
        _, unplaced = quiet(sc.check_topology, t, self.reg)
        self.assertEqual(unplaced, ["vuln"])
        lap = dict(i for i in sc.laptop_env_items(self.reg, t, self.s, "latest", "UTC", "laptop", set()) if i[0] != "#")
        self.assertEqual((lap["VULN_MIRROR_URL"], lap["VULN_MIRROR_TOKEN"]), ("", ""))
        self.assertNotIn("vuln", [x["id"] for x in sc.vm_modules_json(t, self.reg)])

    def test_stage(self):
        t = quiet(sc.make_topology, ["10.0.0.11:8080=portal,easm", "10.0.0.12:8443=vuln,edr"], self.reg)
        with tempfile.TemporaryDirectory() as d:
            m1 = quiet(sc.stage_vm, t[0], t, self.reg, Path(d) / "vm1")
            m2 = quiet(sc.stage_vm, t[1], t, self.reg, Path(d) / "vm2")
            self.assertEqual(m1["compose"], ["vm-base.yml", "portal.yml", "easm.vm.yml", "generated.yml"])
            self.assertEqual(m2["compose"], ["vm-base.yml", "vuln.vm.yml", "edr.vm.yml", "generated.yml"])
            self.assertEqual(m1["image_env"], ["EASM_IMAGE"])
            self.assertIn("modules.json", m1["config_files"])
            self.assertNotIn("modules.json", m2["config_files"])
            for f in m2["config_files"]:
                self.assertTrue((Path(d) / "vm2" / f).exists(), f)
            ctx = sc.vm_ctx(m2, Path(d) / "vm2")
            files = [f.name for f in sc.compose_files(ctx, {"EDR_MODE": "normal"})]
            self.assertEqual(files[-1], "edr.normal.yml")
            checks, scheme = sc.health_checks(dict(ctx, env=Path(d) / "none"))
            self.assertEqual([c[2] for c in checks], ["/vuln/api/health", "/edr/api/auth/config"])
            self.assertEqual(checks[0][1], 8443)

    def test_config_change_restarts_gateway_and_portal(self):
        """Caddy and the portal read the Caddyfile / modules.json only at start: their labels carry a hash of those
        files, so `docker compose up -d` with a new bundle (e.g. a module added) recreates them."""
        t1 = quiet(sc.make_topology, ["10.0.0.11:8080=portal,easm", "10.0.0.12:8443=vuln"], self.reg)
        t2 = quiet(sc.make_topology, ["10.0.0.11:8080=portal,easm", "10.0.0.12:8443=vuln,edr"], self.reg)
        with tempfile.TemporaryDirectory() as d:
            def labels(t, i):
                quiet(sc.stage_vm, t[i], t, self.reg, Path(d) / t[i]["name"])
                g = (Path(d) / t[i]["name"] / "generated.yml").read_text()
                return [ln.strip() for ln in g.splitlines() if ln.strip().startswith(("aether.config:", "aether.modules:"))]
            a1, b1, a1again = labels(t1, 0), labels(t1, 1), labels(t1, 0)
            a2, b2 = labels(t2, 0), labels(t2, 1)
        self.assertEqual(len(a1), 2)                           # portal VM: gateway + portal
        self.assertEqual(len(b1), 1)                           # other VM: gateway only
        self.assertEqual(a1, a1again)                          # same files: no restart
        self.assertNotEqual(a1[1], a2[1])                      # modules.json changed: portal restarts
        self.assertNotEqual(b1, b2)                            # a new /edr route: vm2's gateway restarts


if __name__ == "__main__":
    unittest.main()
