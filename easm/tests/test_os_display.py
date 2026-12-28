"""How the console presents an OS name: the identity fact's kind and source text per hosts.os_source, with the one line
of evidence (hosts.os_detail) appended; the laptop push carries os_detail and the console ingest keeps it in the rec
it hands to the scanner. Throw-away SQLite only. Run:
    python -m pytest -q easm/tests/test_os_display.py
"""
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from easm import agent, db, remote, scanner, server

_TMP = None
_ORIG = None


def setUpModule():
    global _TMP, _ORIG
    _TMP = tempfile.mkdtemp(prefix="easm-osdisplay-")
    _ORIG = db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


def _os_fact(h):
    facts = [f for f in server._host_identity(h, []) if f["label"] == "Device / OS"]
    return facts[0] if facts else None


class OsFactTests(unittest.TestCase):
    def test_host_reported_os_is_measured_and_shows_the_evidence(self):
        f = _os_fact({"os_guess": "Windows Server 2016", "os_source": "host",
                      "os_detail": "smb-os-discovery on 445: Windows Server 2016 Standard 14393"})
        self.assertEqual(f["kind"], "measured")
        self.assertIn("Reported by the host itself", f["source"])
        self.assertIn("smb-os-discovery on 445", f["source"])

    def test_service_detection_is_a_claim(self):
        f = _os_fact({"os_guess": "Windows", "os_source": "service", "os_detail": "nmap -sV on 3389: ostype Windows"})
        self.assertEqual(f["kind"], "claimed")
        self.assertIn("service detection", f["source"])
        self.assertTrue(f["source"].endswith("nmap -sV on 3389: ostype Windows"))

    def test_passive_is_a_claim_without_detail(self):
        f = _os_fact({"os_guess": "Linux", "os_source": "passive", "os_detail": ""})
        self.assertEqual(f["kind"], "claimed")
        self.assertEqual(f["source"], "Shodan InternetDB — not confirmed by our scan")

    def test_nmap_nessus_banner_and_unknown_sources(self):
        self.assertEqual(_os_fact({"os_guess": "Linux 5.x", "os_source": "nmap"})["kind"], "measured")
        self.assertEqual(_os_fact({"os_guess": "Linux 5.x", "os_source": "nessus"})["kind"], "measured")
        b = _os_fact({"os_guess": "Ubuntu", "os_source": "banner"})
        self.assertEqual((b["kind"], b["source"]), ("claimed", "Inferred from a service banner on this host"))
        # an empty / unknown source keeps the old wording (rows from before os_source was recorded came from nmap -O)
        for src in (None, "", "something-new"):
            f = _os_fact({"os_guess": "Linux", "os_source": src})
            self.assertEqual((f["kind"], f["source"]), ("measured", "Nmap OS fingerprint"))

    def test_no_os_no_fact(self):
        self.assertIsNone(_os_fact({"os_guess": "", "os_source": "host", "os_detail": "x"}))


class OsDetailTransportTests(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"os-{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self._notify = mock.patch.object(scanner.notify, "dispatch", return_value={})
        self._notify.start()
        cur = db.get_conn().execute(
            "INSERT INTO targets(label, kind, value, authorized, enabled, schedule_minutes, max_ips, created_at)"
            " VALUES ('seed','cidr','203.0.113.0/30',1,1,0,16,?)", (db.iso(),))
        db.get_conn().commit()
        self.tid = cur.lastrowid

    def tearDown(self):
        self._notify.stop()

    def test_the_laptop_push_carries_os_detail(self):
        c = db.get_conn()
        sid = c.execute("INSERT INTO scans(target_id, status, started_at) VALUES (?,?,?)", (self.tid, "ok", db.iso())).lastrowid
        c.execute("""INSERT INTO hosts(ip, ip_num, target_id, up, os_guess, os_source, os_detail, last_scan_id, first_seen, last_seen)
                     VALUES ('203.0.113.1', 1, ?, 1, 'Windows', 'host', 'rdp-ntlm-info on 3389: Windows 10.0 Build 17763', ?, ?, ?)""",
                  (self.tid, sid, db.iso(), db.iso()))
        c.commit()
        hosts = agent._collect(self.tid, sid, with_media=False)["hosts"]
        self.assertEqual(hosts[0]["os_detail"], "rdp-ntlm-info on 3389: Windows 10.0 Build 17763")
        self.assertEqual(hosts[0]["os_source"], "host")

    def test_the_console_ingest_hands_os_detail_to_the_scanner(self):
        node, token = remote.create_node("probe-os", "tester")
        auth = remote.authenticate_node(node["id"], token)
        target = db.one("SELECT * FROM targets WHERE id=?", (self.tid,))
        rid, _sid = remote.dispatch(node["id"], target, mode="full")
        self.assertEqual(remote.next_job(auth, {}, "127.0.0.1")["id"], rid)
        payload = {
            "scan": {"status": "ok", "message": "measured"},
            "hosts": [{"ip": "203.0.113.1", "hostname": "edge", "os_guess": "Windows Server 2016", "os_source": "host",
                       "os_detail": "smb-os-discovery on 445: Windows Server 2016 Standard 14393"},
                      {"ip": "203.0.113.2", "hostname": "", "os_guess": "Linux", "os_source": "passive"}],
            "ports": [{"ip": "203.0.113.1", "port": 445, "proto": "tcp", "service": "microsoft-ds", "source": "nmap"},
                      {"ip": "203.0.113.2", "port": 22, "proto": "tcp", "service": "ssh", "source": "nmap"}],
            "vulns": [], "web": [], "ran_engines": ["nmap"],
            "close_vulns": True, "close_ports": True, "udp_probed": False,
        }
        seen = {}
        real = scanner._apply_host

        def spy(sid, ip, rec, *a, **kw):
            seen[ip] = dict(rec)
            return real(sid, ip, rec, *a, **kw)

        with mock.patch.object(scanner, "_apply_host", side_effect=spy):
            remote.finish(auth, rid, {"ok": True, "payload": payload})
        self.assertEqual(seen["203.0.113.1"]["os_detail"], "smb-os-discovery on 445: Windows Server 2016 Standard 14393")
        self.assertEqual(seen["203.0.113.1"]["os_source"], "host")
        self.assertEqual(seen["203.0.113.2"]["os_detail"], "")


if __name__ == "__main__":
    unittest.main()
