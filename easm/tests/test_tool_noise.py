"""Two kinds of tool noise that are not findings or failures, on recorded output: wafw00f against a site that does not
answer (its text writer crashes), and nikto's "Hostname '<IP address>' does not match certificate names".
    python -m unittest easm.tests.test_tool_noise
"""
import json
import os
import shutil
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from easm import db, enrich, scanner

URL = "https://192.0.2.12:443"
DOWN = ("ERROR:wafw00f:Something went wrong HTTPSConnectionPool(host='192.0.2.12', port=443): Max retries exceeded with url: / "
        "(Caused by ConnectTimeoutError(<HTTPSConnection(host='192.0.2.12', port=443) at 0x7ffffecadb20>, 'Connection to "
        "192.0.2.12 timed out. (connect timeout=7)'))\nERROR:wafw00f:Site 192.0.2.12 appears to be down\n")
CRASH = DOWN + """Traceback (most recent call last):
  File "/usr/local/bin/wafw00f", line 8, in <module>
    sys.exit(main())
  File "/usr/local/lib/python3.12/site-packages/wafw00f/main.py", line 539, in main
    print(os.linesep.join(getTextResults(results)))
  File "/usr/local/lib/python3.12/site-packages/wafw00f/main.py", line 333, in getTextResults
    for i in range(len(rows[0]))
IndexError: list index out of range
"""
TEXT_NONE = "   http://192.0.2.12:80   None (None)   None\n"


class Wafw00fTests(unittest.TestCase):
    def go(self, code, out, err, rows=None):
        """The web fingerprint step with one recorded wafw00f run -> (web rows, failed engines, notes, artifacts, calls)."""
        rows = rows if rows is not None else [{"scheme": "https", "port": 443, "status": 200, "source": "curl"}]
        failed, notes = set(), []
        t1, t2 = enrich._engine_sink.set(failed), enrich._note_sink.set(notes)
        try:
            with mock.patch.object(enrich.procutil, "run_bounded", return_value=SimpleNamespace(returncode=code, stdout=out, stderr=err)) as rb, \
                    mock.patch.object(enrich, "_artifact") as art, \
                    mock.patch.object(enrich.sources, "tool_exe", side_effect=lambda n: n):
                enrich._augment_web_fingerprint("192.0.2.12", rows, {"whatweb_enabled": "0"}, lambda m: None)
        finally:
            enrich._engine_sink.reset(t1)
            enrich._note_sink.reset(t2)
        return rows, failed, notes, art.call_args_list, rb.call_args_list

    def test_a_site_that_does_not_answer_is_one_calm_line(self):
        for code, out, err in ((1, "", CRASH), (0, "[]", DOWN), (0, "", DOWN)):
            rows, failed, notes, art, _ = self.go(code, out, err)
            self.assertEqual(failed, set())
            self.assertEqual([n["text"] for n in notes], [f"wafw00f: site did not answer, no WAF result ({URL})"])
            self.assertEqual(art[0].args[2:5], (0, enrich.WAFW00F_NO_ANSWER, ""))
            self.assertNotIn("waf", rows[0])
            self.assertEqual(rows[0]["source"], "curl")

    def test_another_crash_is_still_a_failure(self):
        _, failed, notes, art, _ = self.go(1, "", "Traceback (most recent call last):\nImportError: no module named x\n")
        self.assertEqual((failed, notes), ({"wafw00f"}, []))
        self.assertIn("ImportError", art[0].args[4])

    def test_a_named_waf_is_kept_and_none_is_not_a_name(self):
        hit = json.dumps([{"url": URL, "detected": True, "firewall": "Cloudflare", "manufacturer": "Cloudflare Inc."}])
        rows, failed, notes, _, calls = self.go(0, hit, "")
        self.assertEqual((rows[0]["waf"], failed, notes), ("Cloudflare", set(), []))
        self.assertIn("wafw00f", rows[0]["source"])
        self.assertEqual(calls[0].args[0], ["wafw00f", "-a", "-f", "json", "-o", "-", URL])
        none = json.dumps([{"url": URL, "detected": False, "firewall": "None", "manufacturer": "None"}])
        for out in (none, TEXT_NONE):
            rows, failed, notes, _, _ = self.go(0, out, "")
            self.assertNotIn("waf", rows[0])
            self.assertEqual((failed, notes), (set(), []))
        self.assertEqual(enrich.wafw00f_waf("   https://a.example   Cloudflare (Cloudflare Inc.)   https://a.example\n"), "Cloudflare")

    def test_only_a_service_our_probe_got_an_answer_from(self):
        *_, calls = self.go(0, "[]", "", rows=[{"scheme": "https", "port": 443, "status": None}])
        self.assertEqual(calls, [])
        *_, calls = self.go(0, "[]", "", rows=[{"scheme": "https", "port": 443, "status": 0}, {"scheme": "http", "port": 8080, "status": 403}])
        self.assertEqual(calls[0].args[0][-1], "http://192.0.2.12:8080")


BY_IP = ("Hostname '192.0.2.12' does not match certificate names (CN: gateway1.example.net, SAN: gateway1.example.net, "
         "gateway1-backup.example.net)")[:140]
BY_NAME = "Hostname 'www.example.com' does not match certificate names (CN: gateway1.example.net, SAN: gateway1.example.net)"
NO_NAME = "Hostname '192.0.2.12' does not match certificate names (CN: local-target, SAN: none)"
OLD_WORDING = "Hostname '2001:db8::7' does not match certificate's names: *.example.net"


class IpNameMismatchTests(unittest.TestCase):
    def test_the_rule_both_ways(self):
        for msg, noise in ((BY_IP, True), (OLD_WORDING, True), (BY_NAME, False), (NO_NAME, False),
                           ("Hostname '192.0.2.12' does not match certificate names (CN: 192.0.2.99, SAN: none)", False),
                           ("Server version disclosed", False)):
            self.assertEqual(enrich.ip_only_name_mismatch({"name": msg}), noise, msg)

    def test_nikto_and_the_tls_probe(self):
        data = {"vulnerabilities": [{"id": "999993", "msg": m} for m in (BY_IP, BY_NAME, NO_NAME)]}
        self.assertEqual([v["msg"] for v in enrich.nikto_items(data)], [BY_NAME, NO_NAME])
        cert = {"subject_cn": "gateway1.example.net", "subject_an": ["gateway1.example.net"], "tls_version": "tls13"}
        ids = lambda name: {v["vuln_id"] for v in enrich.tls_findings(443, cert, None, verify_name=name)[0]}  # noqa: E731
        self.assertNotIn("tls-hostname-mismatch", ids("192.0.2.12"))
        self.assertIn("tls-hostname-mismatch", ids("www.example.com"))

    def test_stored_rows_are_retired_once_and_can_be_reopened(self):
        tmp, orig = tempfile.mkdtemp(prefix="easm-noise-"), db.DB_PATH

        def close():
            c = getattr(db._local, "conn", None)
            if c is not None:
                c.close()
                db._local.conn = None
        try:
            close()
            db.DB_PATH = os.path.join(tmp, "easm.db")
            db._FERNET["checked"] = False
            db.init_db()
            c = db.get_conn()
            c.execute("INSERT INTO hosts(ip, up, risk) VALUES ('192.0.2.12', 1, 0)")
            rows = [(1, 443, "nikto-999993-a", BY_IP, "open", None), (2, 443, "nikto-999993-b", BY_NAME, "open", None),
                    (3, 443, "nikto-999993-c", NO_NAME, "open", None), (4, 8443, "nikto-999993-a", BY_IP, "accepted", "known"),
                    (5, 9443, "nikto-999993-a", BY_IP, "in-progress", "asked the owner")]
            for i, port, vid, name, st, remark in rows:
                c.execute("INSERT INTO vulns(id, ip, port, vuln_id, name, severity, source, status, remark, first_seen, last_seen) "
                          "VALUES (?,'192.0.2.12',?,?,?,'low','nikto',?,?,?,?)", (i, port, vid, name, st, remark, db.iso(), db.iso()))
            scanner.merge_duplicate_findings()
            got = {r["id"]: r for r in db.rows("SELECT id, status, remark FROM vulns")}
            self.assertEqual({i: r["status"] for i, r in got.items()}, {1: "retired", 2: "open", 3: "open", 4: "accepted", 5: "retired"})
            self.assertIn("IP address", got[1]["remark"])
            self.assertTrue(got[5]["remark"].startswith("asked the owner"))
            self.assertEqual(scanner.retire_ip_name_mismatches(), 0)
            c.execute("UPDATE vulns SET status='open' WHERE id=1")    # a person re-opens it: it stays open
            self.assertEqual(scanner.retire_ip_name_mismatches(), 0)
            # an older remote scanner that still reports it does not bring it back
            scanner._apply_host(1, "192.0.2.12", {"ports": [], "vulns": [{"port": 9443, "vuln_id": "nikto-999993-a", "name": BY_IP,
                                "severity": "low", "source": "nikto"}], "web": []}, db.get_settings(), False, partial=True)
            self.assertEqual(db.one("SELECT status FROM vulns WHERE id=5")["status"], "retired")
        finally:
            close()
            db.DB_PATH = orig
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
