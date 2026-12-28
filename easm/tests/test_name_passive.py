"""Passive internet-database lookups go by address: a host name is resolved first (InternetDB answers for an IP only),
and a domain seed's names (apex + sub-domains) get the passive lookups on the public addresses they point at, filed
under the seed as known-but-not-live, with no active engine ever handed one. No network: every lookup is mocked."""
import os
import shutil
import socket
import tempfile
import time
import unittest
from unittest import mock

from easm import agent, attribution, db, remote, scanner, sources, ui_domains

_TMP = _ORIG = _AUTO = None
APEX_IP = "203.0.113.10"
SUB_IP = "203.0.113.20"     # a.example.com and c.example.com
CUST_IP = "203.0.113.40"    # cust.example.com, marked customer
CDN_IP = "104.16.0.1"       # cdn.example.com, on a CDN edge
PRIV_IP = "10.0.0.5"        # b.example.com


def setUpModule():
    global _TMP, _ORIG, _AUTO
    _TMP, _ORIG = tempfile.mkdtemp(prefix="easm-namepassive-test-"), db.DB_PATH
    _AUTO, attribution.AUTO_RUN = attribution.AUTO_RUN, False   # no background registry lookups


def tearDownModule():
    attribution.AUTO_RUN = _AUTO
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


DNS = {"example.com": [APEX_IP], "www.example.org": ["203.0.113.77", "198.51.100.8", "192.168.1.9"]}


def fake_getaddrinfo(host, *a, **k):
    if host in DNS:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in DNS[host]]
    if all(p.isdigit() for p in str(host).split(".")):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (host, 0))]
    raise socket.gaierror("Name or service not known")


def fake_lookup(ip, s, sources=None):
    """What InternetDB would say about one address (the test's lookups are by address only)."""
    return {"ports": [{"port": 8443, "proto": "tcp", "service": "", "product": "", "version": "", "source": "internetdb"}],
            "vulns": [{"port": 0, "vuln_id": "CVE-2021-44228", "name": "CVE-2021-44228", "severity": "critical", "cvss": 10,
                       "source": "internetdb", "category": "Known CVE (passive intel)", "kev": 1, "epss": 0.9, "remediation": "",
                       "info": {}}],
            "hostnames": [], "source": "passive", "errors": {},
            "intel": {"internetdb": {"ports": [8443], "vulns": ["CVE-2021-44228"], "hostnames": [], "tags": []}}}


class PassiveLookupResolvesNames(unittest.TestCase):
    def test_a_name_is_resolved_and_each_public_address_looked_up(self):
        asked = []

        def idb(ip):
            asked.append(ip)
            return {"ports": [443] if ip == "203.0.113.77" else [22], "vulns": [], "hostnames": ["www.example.org"], "tags": []}, None
        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), \
             mock.patch.object(sources, "internetdb", side_effect=idb), \
             mock.patch.object(sources, "cached_call", side_effect=lambda ns, key, ttl, fn: fn()):
            rec = sources.passive_lookup("www.example.org", {"passive_sources": "internetdb"})
        self.assertEqual(sorted(asked), ["198.51.100.8", "203.0.113.77"])   # never the name, never the private address
        self.assertEqual(sorted(rec["addresses"]), ["198.51.100.8", "203.0.113.77"])
        self.assertEqual(sorted(p["port"] for p in rec["ports"]), [22, 443])
        self.assertNotIn("intel", rec)   # intel is kept per address, never under the name
        self.assertIn("internetdb", rec["addresses"]["203.0.113.77"]["intel"])
        self.assertEqual(rec["errors"], {})

    def test_a_name_that_does_not_resolve_is_an_honest_error(self):
        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), mock.patch.object(sources, "internetdb") as idb:
            rec = sources.passive_lookup("gone.example.net", {"passive_sources": "internetdb"})
        idb.assert_not_called()
        self.assertEqual(rec["errors"], {"dns": "could not resolve gone.example.net"})

    def test_an_address_is_looked_up_as_before(self):
        with mock.patch.object(sources, "internetdb", return_value=({"ports": [80]}, None)) as idb, \
             mock.patch.object(sources, "cached_call", side_effect=lambda ns, key, ttl, fn: fn()):
            rec = sources.passive_lookup("198.51.100.8", {"passive_sources": "internetdb"})
        idb.assert_called_once_with("198.51.100.8")
        self.assertEqual([p["port"] for p in rec["ports"]], [80])
        self.assertNotIn("addresses", rec)


class DomainSeedNamesGetPassiveLookups(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        c = db.get_conn()
        self.tid = c.execute("INSERT INTO targets(kind, value, label, enabled, max_ips) VALUES ('host','example.com','example.com',1,1024)").lastrowid
        # an analyst marked this name as a customer's before the scan
        c.execute("INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen, attribution) VALUES (?,?,?,?,?,?,?)",
                  (self.tid, "cust.example.com", CUST_IP, "crt.sh", db.iso(), db.iso(), "customer"))
        c.commit()

    def run_scan(self, mode="full", **settings):
        disc, detail_ips, looked = [], [], []

        def fake_disc(value, *a, **k):
            disc.extend(str(value).split())
            return {ip: {443: {"masscan"}} for ip in str(value).split()}, []

        def detail(ip, *a, **k):
            detail_ips.append(ip)
            return {ip: {"ports": [{"port": 443, "proto": "tcp", "service": "https", "source": "nmap"}], "vulns": []}}

        def recon(domain, s, report, emails, records):
            found = [{"host": "a.example.com", "ips": [SUB_IP], "source": "crt.sh", "resolved": True},
                     {"host": "c.example.com", "ips": [SUB_IP], "source": "crt.sh", "resolved": True},
                     {"host": "b.example.com", "ips": [PRIV_IP], "source": "crt.sh", "resolved": True},
                     {"host": "cdn.example.com", "ips": [CDN_IP], "source": "crt.sh", "resolved": True},
                     {"host": "cust.example.com", "ips": [CUST_IP], "source": "crt.sh", "resolved": True}]
            records.extend([{"host": "example.com", "type": "A", "value": APEX_IP}]
                           + [{"host": f["host"], "type": "A", "value": f["ips"][0]} for f in found])
            return found

        def lookup(ip, s, sources_=None):
            looked.append(ip)
            return fake_lookup(ip, s)
        db.set_settings({"snapshot_enabled": "0", "mirror_enabled": "0", "udp_enabled": "0", "bbot_enabled": "0",
                         "passive_sources": "internetdb", "takeover_enabled": "0", **settings})
        with mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo), \
             mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", side_effect=detail), mock.patch.object(scanner, "_run_nuclei", return_value=[]), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch("easm.cdnranges.classify", side_effect=lambda ips: {ip: "cloudflare" for ip in ips if ip == CDN_IP}), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}), \
             mock.patch.object(scanner.enrich, "subdomains", side_effect=recon), \
             mock.patch.object(scanner.sources, "passive_lookup", side_effect=lookup), \
             mock.patch.object(scanner.sources, "tool_exe", side_effect=lambda t: "/bin/true" if t == "subfinder" else None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.intel, "_get", return_value=(None, "offline (test)")), mock.patch.object(scanner.notify, "dispatch", return_value={}), \
             mock.patch.object(scanner, "_warm_profiles"), mock.patch("easm.attribution.schedule"), mock.patch.object(ui_domains, "schedule_owners"):
            job = scanner._new_job("t", mode, self.tid)
            scanner._worker(job, self.tid, None, "manual", mode, None, False)
        return job, disc, detail_ips, looked

    def test_sub_domain_addresses_are_looked_up_by_address_and_stored_passive_only(self):
        job, disc, detail_ips, looked = self.run_scan()
        # the apex (in scope) and the one public, ours, non-CDN sub-domain address; never a name, never CDN / private / customer
        self.assertEqual(sorted(looked), sorted([APEX_IP, SUB_IP]))
        self.assertTrue(all(scanner.db.ip_to_num(x) is not None for x in looked))
        # no active engine was handed the name's address
        self.assertEqual(set(disc), {APEX_IP})
        self.assertNotIn(SUB_IP, detail_ips)
        h = db.one("SELECT * FROM hosts WHERE ip=?", (SUB_IP,))
        self.assertEqual((h["target_id"], h["up"]), (self.tid, 0))   # filed under the seed, known but not live
        p = db.one("SELECT state, source FROM ports WHERE ip=? AND port=8443", (SUB_IP,))
        self.assertEqual(p["state"], "claimed")
        self.assertTrue(db.one("SELECT 1 FROM vulns WHERE ip=? AND vuln_id='CVE-2021-44228'", (SUB_IP,)))
        self.assertIn("internetdb", db.intel_for([SUB_IP]).get(SUB_IP) or {})
        for ip in (CDN_IP, PRIV_IP, CUST_IP):
            self.assertIsNone(db.one("SELECT 1 FROM hosts WHERE ip=?", (ip,)))
        row = db.one("SELECT status, message FROM scans ORDER BY id DESC LIMIT 1")
        self.assertEqual(row["status"], "ok")
        self.assertIn("InternetDB looked up 1 address(es) behind 2 name(s) of example.com", row["message"])
        self.assertIn("1 CDN", row["message"])
        self.assertEqual(job["_passive_only_ips"], (SUB_IP,))
        # only the swept address counts as port-scanned, and only it goes up from a laptop scanner
        self.assertIsNone(h["port_scanned_at"])
        self.assertTrue(db.one("SELECT port_scanned_at a FROM hosts WHERE ip=?", (APEX_IP,))["a"])
        sid = db.one("SELECT MAX(id) i FROM scans")["i"]
        self.assertEqual([r["ip"] for r in agent._collect(self.tid, sid, with_media=False)["port_scanned"]], [APEX_IP])

    def test_a_passive_scan_files_them_too_and_the_cap_holds(self):
        _job, _d, _dt, looked = self.run_scan(mode="passive")
        self.assertIn(SUB_IP, looked)
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip=?", (SUB_IP,))["up"], 0)
        _close()
        self.setUp()
        _job, _d, _dt, looked = self.run_scan(mode="passive", passive_name_ips_max="0")
        self.assertEqual(looked, [APEX_IP])

    def test_a_later_scan_does_not_count_a_sub_domain_host_as_down(self):
        # a scan of a.example.com from the Domains page stored its address live under the seed
        c = db.get_conn()
        c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen, miss_count) VALUES (?,?,?,1,?,?,0)",
                  (SUB_IP, db.ip_to_num(SUB_IP), self.tid, db.iso(), db.iso()))
        c.execute("INSERT INTO ports(ip, port, proto, state, source, first_seen, last_seen, baselined) VALUES (?,?,?,?,?,?,?,1)",
                  (SUB_IP, 443, "tcp", "open", "nmap", db.iso(), db.iso()))
        c.execute("INSERT INTO ports(ip, port, proto, state, source, first_seen, last_seen, baselined) VALUES (?,?,?,?,?,?,?,1)",
                  (APEX_IP, 443, "tcp", "open", "nmap", db.iso(), db.iso()))
        c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen) VALUES (?,?,?,1,?,?)",
                  (APEX_IP, db.ip_to_num(APEX_IP), self.tid, db.iso(), db.iso()))
        c.commit()
        for _ in range(4):
            self.run_scan(port_close_misses="2")
        h = db.one("SELECT up, miss_count FROM hosts WHERE ip=?", (SUB_IP,))
        self.assertEqual((h["up"], h["miss_count"]), (1, 0))
        self.assertEqual(db.one("SELECT state FROM ports WHERE ip=? AND port=443", (SUB_IP,))["state"], "open")
        self.assertFalse(db.one("SELECT 1 FROM changes WHERE kind='host_down'"))


class RemoteIngestKeepsThemPassive(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        c = db.get_conn()
        self.tid = c.execute("INSERT INTO targets(kind, value, label, enabled, max_ips) VALUES ('host','example.com','example.com',1,1024)").lastrowid
        # the console knows this address measured open (another scan of the name)
        c.execute("INSERT INTO hosts(ip, ip_num, target_id, up, first_seen, last_seen) VALUES (?,?,?,1,?,?)",
                  (SUB_IP, db.ip_to_num(SUB_IP), self.tid, db.iso(), db.iso()))
        c.execute("INSERT INTO ports(ip, port, proto, state, source, first_seen, last_seen, baselined) VALUES (?,?,?,?,?,?,?,1)",
                  (SUB_IP, 443, "tcp", "open", "nmap", db.iso(), db.iso()))
        c.execute("INSERT INTO ports(ip, port, proto, state, source, first_seen, last_seen, baselined) VALUES (?,?,?,?,?,?,?,1)",
                  (APEX_IP, 443, "tcp", "open", "nmap", db.iso(), db.iso()))
        self.sid = c.execute("INSERT INTO scans(target_id, scope, kind, profile, status, started_at) VALUES (?,?,?,?,?,?)",
                             (self.tid, "example.com", "full", "standard", "running", db.iso())).lastrowid
        c.commit()

    def test_passive_only_addresses_keep_their_measured_ports_and_get_their_intel(self):
        payload = {"scan": {"status": "ok"}, "hosts": [{"ip": APEX_IP}],
                   "ports": [{"ip": APEX_IP, "port": 443, "proto": "tcp", "service": "https", "source": "nmap"},
                             {"ip": SUB_IP, "port": 8443, "proto": "tcp", "source": "internetdb"}],
                   "vulns": [], "web": [], "intel": [{"ip": SUB_IP, "source": "internetdb", "data": {"ports": [8443]}}],
                   "ran_engines": ["nmap", "masscan", "internetdb", "passive"], "close_vulns": True, "close_ports": True,
                   "passive_only_ips": [SUB_IP], "scope_ips": [APEX_IP]}
        db.set_settings({"port_close_misses": "1"})
        with mock.patch.object(scanner.notify, "dispatch", return_value={}), mock.patch("easm.attribution.refresh_hosts"):
            remote.ingest({"scan_id": self.sid, "target_id": self.tid, "mode": "full"}, payload)
        self.assertEqual(db.one("SELECT state FROM ports WHERE ip=? AND port=443", (SUB_IP,))["state"], "open")
        self.assertEqual(db.one("SELECT state FROM ports WHERE ip=? AND port=8443", (SUB_IP,))["state"], "claimed")
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip=?", (SUB_IP,))["up"], 1)
        self.assertIn("internetdb", db.intel_for([SUB_IP]).get(SUB_IP) or {})

    def test_a_silent_address_the_scanner_swept_is_kept(self):
        new, lookup, other = "198.18.0.1", "198.18.0.2", "198.18.0.3"   # other: a different seed of the same laptop
        payload = {"scan": {"status": "ok"}, "hosts": [], "ports": [{"ip": lookup, "port": 80, "proto": "tcp", "source": "internetdb"}],
                   "vulns": [], "web": [], "ran_engines": ["nmap", "passive"], "close_ports": True, "passive_only_ips": [lookup],
                   "port_scanned": [{"ip": new}, {"ip": lookup}, {"ip": other}],
                   "dns_records": [{"host": "example.com", "type": "A", "value": new}, {"host": "a.example.com", "type": "A", "value": lookup}]}
        with mock.patch.object(scanner.notify, "dispatch", return_value={}), mock.patch("easm.attribution.refresh_hosts"), \
             mock.patch("easm.attribution.schedule"), mock.patch.object(ui_domains, "schedule_owners"):
            remote.ingest({"scan_id": self.sid, "target_id": self.tid, "mode": "full"}, payload)
        got = {r["ip"]: (r["up"], bool(r["port_scanned_at"])) for r in db.rows("SELECT * FROM hosts WHERE ip LIKE '198.18.%'")}
        self.assertEqual(got, {new: (0, True), lookup: (0, False)})

    def test_the_laptop_scanner_sends_the_intel_of_a_passive_only_address(self):
        c = db.get_conn()
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, first_seen, last_seen, last_scan_id)
                     VALUES (?,?,?,?,?,?,'open',?,?,?)""", (CUST_IP, 0, "CVE-2021-44228", "x", "critical", "internetdb", db.iso(), db.iso(), self.sid))
        db.save_intel(c, CUST_IP, {"internetdb": {"vulns": ["CVE-2021-44228"]}})
        c.commit()
        payload = agent._collect(self.tid, self.sid, with_media=False)
        self.assertIn(CUST_IP, {r["ip"] for r in payload["intel"]})


if __name__ == "__main__":
    unittest.main()
