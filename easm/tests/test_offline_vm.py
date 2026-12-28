"""The VM mirror is fully offline: pages load nothing from outside, no tool is started, the container has no way out."""
import os
import re
import tempfile
import unittest
from unittest import mock

os.environ.setdefault("EASM_DB_PATH", os.path.join(tempfile.mkdtemp(), "easm.db"))

from easm import server, sources

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATIC = os.path.join(HERE, "static")


def read(*p):
    with open(os.path.join(*p), encoding="utf-8") as fh:
        return fh.read()


class PageTests(unittest.TestCase):
    def test_the_page_loads_only_files_of_this_server(self):
        refs = re.findall(r'<(?:script|link)[^>]*?(?:src|href)="([^"]+)"', read(STATIC, "index.html"))
        self.assertGreater(len(refs), 10)
        for r in refs:
            self.assertTrue(r.startswith("/static/"), r)
            self.assertTrue(os.path.isfile(os.path.join(STATIC, r.split("?")[0][len("/static/"):])), r)

    def test_style_sheets_name_files_that_are_here(self):
        for d, _s, files in os.walk(os.path.join(STATIC, "vendor")):
            for f in files:
                if f.endswith(".css"):
                    for u in re.findall(r"url\(([^)]+)\)", read(d, f)):
                        self.assertTrue(os.path.isfile(os.path.join(d, u.strip("\"'"))), (f, u))

    def test_the_browser_may_not_load_scripts_styles_or_fonts_from_elsewhere(self):
        for part in ("script-src", "style-src", "font-src", "connect-src"):
            self.assertNotIn("http", re.search(part + r"[^;]*", server._CSP).group(0))


class ToolTests(unittest.TestCase):
    def test_the_mirror_starts_no_tool_for_its_version(self):
        with mock.patch.dict(os.environ, {"EASM_ROLE": "mirror"}), mock.patch.object(sources.subprocess, "run") as run, \
             mock.patch.dict(sources._TOOL_CACHE, {"at": 0, "data": None}), mock.patch.object(sources, "_tool_cache_save"):
            self.assertIn("nmap", sources.tool_status(force=True))
        run.assert_not_called()


class ComposeTests(unittest.TestCase):
    @unittest.skipUnless(os.path.isfile(os.path.join(HERE, "..", "docker-compose.vm.yml")), "repository checkout only")
    def test_the_container_has_no_way_out(self):
        t = read(HERE, "..", "docker-compose.vm.yml")
        self.assertIn('enable_ip_masquerade: "false"', t)
        self.assertIn('dns: ["127.0.0.1"]', t)
        self.assertNotIn("cap_add:", t)


if __name__ == "__main__":
    unittest.main()
