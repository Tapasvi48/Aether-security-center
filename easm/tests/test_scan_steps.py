"""What a scan runs and how it is named: slow tools are not missing tools, dig asks in two rounds, passive recon keeps
its own label beside the port sweep."""
import os
import stat
import tempfile
import unittest
from unittest import mock

from easm import db, egress, enrich, scanner, sources, ui_scanlive


class SlowToolTests(unittest.TestCase):
    def _tool(self, body):
        d = tempfile.mkdtemp()
        p = os.path.join(d, "dnsx")
        with open(p, "w", encoding="utf-8") as fh:
            fh.write("#!/bin/sh\n" + body)
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)
        return p

    def _resolve(self, path, banner):
        t = next(x for x in sources.TOOLS if x["key"] == "dnsx")
        with mock.patch.object(sources, "_candidates", return_value=[path]), \
             mock.patch.object(sources, "_version_banner", side_effect=banner):
            return sources._resolve(t)

    def test_a_slow_first_answer_is_asked_again(self):
        def banner(path, timeout=4, slow=None):
            if timeout < 20:
                slow.append("-version")
                return ""
            return "Current Version: 1.3.1"
        self.assertEqual(self._resolve("/x/dnsx", banner), ("/x/dnsx", "Current Version: 1.3.1"))

    def test_no_answer_keeps_the_last_check(self):
        def banner(path, timeout=4, slow=None):
            slow.append("-version")
            return ""
        with mock.patch.dict(sources._TOOL_CACHE, {"data": {"dnsx": {"path": "/x/dnsx", "version": "Current Version: 1.3.1"}}}):
            self.assertEqual(self._resolve("/x/dnsx", banner)[0], "/x/dnsx")
        with mock.patch.dict(sources._TOOL_CACHE, {"data": None}):
            self.assertEqual(self._resolve("/x/dnsx", banner), ("", ""))

    def test_another_program_of_the_same_name_is_still_refused(self):
        self.assertEqual(self._resolve("/x/dnsx", lambda path, timeout=4, slow=None: "dnsx 9.9"), ("", ""))

    def test_the_banner_reports_a_timeout(self):
        slow = []
        self.assertEqual(sources._version_banner(self._tool("exec sleep 3\n"), timeout=0.2, slow=slow), "")
        self.assertTrue(slow)


class DigTests(unittest.TestCase):
    def test_addresses_first_then_records_of_names_that_answered(self):
        asked = []

        def run(cmd, **kw):
            self.assertTrue(kw.get("partial"))
            out = []
            with open(cmd[2], encoding="utf-8") as fh:
                for line in fh:
                    h, k = line.split()[:2]
                    asked.append((h, k))
                    if (h, k) == ("a.example.com", "A"):
                        out.append("a.example.com.\t60\tIN\tA\t192.0.2.1")
                    if (h, k) == ("example.com", "MX"):
                        out.append("example.com.\t60\tIN\tMX\t5 mx.example.com.")
            return "\n".join(out + [";; communications error to 127.0.0.1#53: timed out"])
        with mock.patch.object(sources, "tool_exe", return_value=None), mock.patch.object(enrich, "_run", side_effect=run), \
             mock.patch("shutil.which", return_value="/usr/bin/dig"):
            recs = enrich.dns_records(["example.com", "a.example.com", "gone.example.com"], {})
        self.assertIn({"host": "a.example.com", "type": "A", "value": "192.0.2.1"}, recs)
        self.assertIn({"host": "example.com", "type": "MX", "value": "mx.example.com"}, recs)
        self.assertIn(("gone.example.com", "CNAME"), asked)       # a dangling CNAME is still found
        self.assertNotIn(("gone.example.com", "TXT"), asked)
        self.assertIn(("a.example.com", "TXT"), asked)

    def test_dns_filter_takes_many_open_questions(self):
        self.assertIn("dns-forward-max=1000", egress.dnsmasq_conf(["10.0.0.1"]))


class LabelTests(unittest.TestCase):
    def test_passive_recon_keeps_its_own_label(self):
        self.assertEqual(scanner._artifact_phase("bbot", "fast ports · nmap"), "passive recon · BBOT")
        self.assertEqual(scanner._artifact_phase("dig", "active scan · nmap 0/2"), "passive recon · sub-domains + DNS")
        self.assertEqual(scanner._artifact_phase("nmap", "fast ports · nmap"), "fast ports · nmap")
        self.assertEqual(scanner._artifact_phase("dnsx", "dnsx records · 5 names"), "dnsx records · 5 names")

    def test_live_phase_names_what_runs_beside_it(self):
        j = scanner._PhaseJob({"running": True, "beside": {"bbot": "BBOT"}})
        j.update(phase="fast ports · nmap")
        self.assertEqual(j["phase"], "fast ports · nmap · also running: BBOT")
        self.assertEqual(ui_scanlive.stage_of_phase(j["phase"]), "ports")
        j["beside"] = {}
        j.update(phase="active scan · nmap 1/2")
        self.assertEqual(j["phase"], "active scan · nmap 1/2")
        j["beside"] = {"bbot": "BBOT"}
        j.update(running=False, phase="done")
        self.assertEqual(j["phase"], "done")

    def test_a_connect_sweep_is_the_port_stage(self):
        c = db.get_conn()
        stage = lambda cmd: c.execute(f"SELECT {ui_scanlive.STAGE_SQL} FROM (SELECT 'nmap' tool, ? command, '' phase)", (cmd,)).fetchone()[0]   # noqa: E731
        self.assertEqual(stage("nmap -sT -n -Pn --open -oX - -p- 192.0.2.1"), "ports")
        self.assertEqual(stage("nmap -sT -sV -Pn -p 80,443 192.0.2.1"), "verify")
        self.assertEqual(stage("nmap -sU -sV -Pn -p 53 192.0.2.1"), "udp")


if __name__ == "__main__":
    unittest.main()
