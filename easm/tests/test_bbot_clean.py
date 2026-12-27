"""BBOT runs only from an install whose callback code is deleted (egress.clean_bbot / bbot_problems / guard_argv).
A small stand-in package is used: no BBOT binary and no network needed."""
import os
import shutil
import tempfile
import unittest

from easm import bbot_engine, egress


def fake_install():
    venv = tempfile.mkdtemp(prefix="aether-bbot-test-")
    site = os.path.join(venv, "lib", "python3.12", "site-packages")
    files = {
        "bbot/__init__.py": "", "asndb/asndb.py": 'BASE_URL = "https://asndb.api.bbot.io/v1"\n',
        "bbot/core/helpers/interactsh.py": 'server_list = ["oast.pro", "oast.me"]\n',
        "bbot/core/helpers/asn.py": "from asndb import ASNDB\n",
        "bbot/core/helpers/depsinstaller/installer.py":
            "class D:\n    async def install_core_deps(self):\n        run('apt')\n",
        "bbot/modules/generic_ssrf.py": "x = 1\n", "bbot/modules/lightfuzz/lightfuzz.py": "x = 1\n",
        "bbot/modules/github_org.py": "x = 1\n", "bbot/modules/output/json.py": "x = 1\n",
        "bbot/modules/output/webhook.py": "x = 1\n", "bbot/modules/report/asn.py": "x = 1\n",
        "bbot/presets/web/lightfuzz.yml": "modules:\n  - lightfuzz\n", "bbot/presets/code-enum.yml": "flags:\n  - code-enum\n",
    }
    for rel, text in files.items():
        p = os.path.join(site, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w") as fh:
            fh.write(text)
    exe = os.path.join(venv, "bin", "bbot")
    os.makedirs(os.path.dirname(exe))
    with open(exe, "w") as fh:
        fh.write("#!/bin/sh\n")
    return venv, exe, os.path.join(site, "bbot")


class CleanTests(unittest.TestCase):
    def setUp(self):
        self.venv, self.exe, self.pkg = fake_install()
        self.addCleanup(shutil.rmtree, self.venv, True)

    def cmd(self, **kw):
        c = bbot_engine.build_cmd("example.com", dict({"bbot_preset": "aether-free"}, **kw), False, "/tmp/x", "n")
        return [self.exe] + c[1:]

    def test_an_ordinary_install_is_refused(self):
        self.assertTrue(egress.bbot_problems(self.pkg))
        with self.assertRaises(egress.Banned):
            egress.guard_argv(self.cmd())
        with self.assertRaises(egress.Banned):
            egress.guard_argv([self.exe, "--version"])

    def test_a_cleaned_install_runs_and_has_no_callback_code(self):
        egress.clean_bbot(self.pkg)
        self.assertEqual(egress.bbot_problems(self.pkg), [])
        self.assertFalse(os.path.exists(os.path.join(self.pkg, "modules", "lightfuzz")))
        self.assertFalse(os.path.exists(os.path.join(self.pkg, "presets", "web", "lightfuzz.yml")))
        self.assertTrue(os.path.exists(os.path.join(self.pkg, "presets", "code-enum.yml")))
        self.assertTrue(os.path.exists(os.path.join(self.pkg, "modules", "github_org.py")))
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.pkg), "asndb")))
        cmd = self.cmd()
        self.assertEqual(egress.guard_argv(cmd), cmd)
        self.assertEqual(egress.clean_bbot(self.pkg) and egress.bbot_problems(self.pkg), [])   # safe to run twice

    def test_a_module_that_comes_back_is_noticed(self):
        egress.clean_bbot(self.pkg)
        with open(os.path.join(self.pkg, "modules", "host_header.py"), "w") as fh:
            fh.write("x = 1\n")
        with self.assertRaises(egress.Banned):
            egress.guard_argv(self.cmd())

    def test_risky_arguments_are_refused(self):
        egress.clean_bbot(self.pkg)
        ok = self.cmd()
        for bad in ([a for a in ok if a != "interactsh_disable=true"], ok + ["-c", "interactsh_server=x.example"],
                    ok + ["-om", "webhook"], ok + ["-m", "generic_ssrf"]):
            with self.assertRaises(egress.Banned):
                egress.guard_argv(bad)

    def test_only_a_bbot_package_can_be_cleaned(self):
        with self.assertRaises(ValueError):
            egress.clean_bbot(self.venv)

    def test_vendor_host_is_blocked(self):
        self.assertTrue(egress.is_blocked("asndb.api.bbot.io"))


if __name__ == "__main__":
    unittest.main()
