"""The names of the seeds are looked up before a scan: one failed lookup must not leave a seed without a port scan, and
a name is never handed to nmap in place of an address. No network and no waiting: DNS, nmap and the pauses are mocked."""
import os
import shutil
import socket
import tempfile
import threading
import time
import unittest
from datetime import timedelta
from unittest import mock

from easm import attribution, db, enrich, remote, scanner, ui_domains

NAME, IP, OTHER, V6 = "shop.example.com", "198.18.0.10", "198.18.0.77", "2001:db8::10"
NOBODY = ('<nmaprun><runstats><finished time="1" summary="Nmap done; 0 IP addresses (0 hosts up) scanned" exit="success"/>'
          '<hosts up="0" down="0" total="0"/></runstats></nmaprun>')
_TMP = _ORIG = _AUTO = None


def setUpModule():
    global _TMP, _ORIG, _AUTO
    _TMP, _ORIG = tempfile.mkdtemp(prefix="easm-seedlookup-test-"), db.DB_PATH
    _AUTO, attribution.AUTO_RUN = attribution.AUTO_RUN, False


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


def fresh_db():
    _close()
    db.DB_PATH = os.path.join(_TMP, f"{time.time_ns()}.db")
    db._FERNET["checked"] = False
    db.init_db()


def temporary():
    return socket.gaierror(socket.EAI_AGAIN, "Temporary failure in name resolution")


def gone():
    return socket.gaierror(socket.EAI_NONAME, "Name or service not known")


class Dns:
    """getaddrinfo over a table {name: [addresses]}; the first `fail` lookups of a name's IPv4 address fail."""

    def __init__(self, table=None, fail=0, dead=()):
        self.table, self.fail, self.dead, self.asked = table or {}, fail, set(dead), []
        self.lock = threading.Lock()

    def __call__(self, name, port=None, family=0, *a, **k):
        with self.lock:
            self.asked.append((name, family))
            if name in self.dead or (name in self.table and family != socket.AF_INET6 and self.fail > 0):
                self.fail -= 1
                raise temporary()
        got = [x for x in self.table.get(name, []) if family == 0 or (":" in x) == (family == socket.AF_INET6)]
        if not got:
            raise gone()
        return [(family, 1, 6, "", (x, 0)) for x in got]


def nmap_xml(ip, ports):
    ps = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/><service name="https" method="probed"/></port>' for p in ports)
    return (f'<nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>'
            f'<extraports state="closed" count="100"/>{ps}</ports></host>'
            '<runstats><finished exit="success"/><hosts up="1" down="0" total="1"/></runstats></nmaprun>')


class ResolveTests(unittest.TestCase):
    def setUp(self):
        fresh_db()

    def look(self, dns, names=(NAME,), tool=None, **kw):
        self.pauses = []
        with mock.patch("socket.getaddrinfo", side_effect=dns), \
             mock.patch.object(scanner, "_dns_pause", side_effect=lambda n, ev=None: self.pauses.append(n)), \
             mock.patch.object(scanner, "_dns_tool_addresses", side_effect=lambda n, s, ev=None: tool or {}) as self.tool:
            return scanner.resolve_seeds(names, {}, **kw)

    def test_a_temporary_failure_is_tried_again(self):
        got = self.look(Dns({NAME: [IP]}, fail=3))
        self.assertEqual((got[NAME]["v4"], got[NAME]["failed"], got[NAME]["stored"]), ([IP], set(), ""))
        self.assertEqual(self.pauses, [1, 3, 5])
        self.tool.assert_not_called()

    def test_a_name_that_does_not_exist_is_asked_twice_only(self):
        dns = Dns()
        got = self.look(dns)
        self.assertEqual((got[NAME]["v4"], got[NAME]["v6"], got[NAME]["failed"]), ([], [], set()))
        self.assertEqual((self.pauses, len(dns.asked)), ([1], 4))
        self.tool.assert_not_called()

    def test_retries_cover_20_to_30_seconds_then_the_second_way(self):
        got = self.look(Dns(dead=[NAME]), tool={NAME: [IP]})
        self.assertTrue(20 <= sum(self.pauses) <= 30, self.pauses)
        self.assertEqual((got[NAME]["v4"], got[NAME]["failed"]), ([IP], set()))

    def test_last_the_addresses_of_the_latest_stored_pass(self):
        ago = lambda **k: db.iso(db.now() - timedelta(**k))   # noqa: E731
        c = db.get_conn()
        for tid, host, val, seen in ((7, NAME, IP, ago(days=2)), (7, NAME, OTHER, ago(days=5)), (7, "x.example.com", "198.18.0.5", ago(days=1)),
                                     (7, "old.example.com", "198.18.0.6", ago(days=9))):
            c.execute("INSERT INTO dns_records(target_id,host,type,value,first_seen,last_seen) VALUES (?,?,'A',?,?,?)", (tid, host, val, seen, seen))
        c.commit()
        got = self.look(Dns(dead=[NAME, "old.example.com"]), names=[NAME, "old.example.com"])
        self.assertEqual((got[NAME]["v4"], got[NAME]["stored"]), ([IP], ago(days=2)))
        self.assertEqual((got["old.example.com"]["v4"], 4 in got["old.example.com"]["failed"]), ([], True))

    def test_a_missing_ipv6_answer_does_not_hold_up_a_name_with_an_ipv4_address(self):
        def dns(name, port=None, family=0, *a):
            if family == socket.AF_INET6:
                raise temporary()
            return [(family, 1, 6, "", (IP, 0))]
        got = self.look(dns)
        self.assertEqual((got[NAME]["v4"], got[NAME]["failed"], self.pauses), ([IP], {6}, [1]))
        self.look(dns, v6_on=False)
        self.assertEqual(self.pauses, [])

    def test_many_names_are_looked_up_side_by_side(self):
        gate = threading.Barrier(8, timeout=20)   # passes only when eight lookups are under way at once

        def dns(name, port=None, family=0, *a):
            gate.wait()
            return [(family, 1, 6, "", (IP if family == socket.AF_INET else V6, 0))]
        names = [f"n{i}.example.com" for i in range(8)]
        self.assertEqual({n: r["v4"] for n, r in self.look(dns, names=names).items()}, {n: [IP] for n in names})

    def test_a_cancel_ends_it(self):
        ev = threading.Event()
        ev.set()
        with mock.patch("socket.getaddrinfo", side_effect=Dns(dead=[NAME])), self.assertRaises(scanner.ScanCancelled):
            scanner.resolve_seeds([NAME], {}, cancel_event=ev)
        with self.assertRaises(scanner.ScanCancelled):
            scanner._dns_pause(60, ev)

    def test_the_second_way_follows_cnames_and_never_uses_public_resolvers(self):
        recs = {NAME: [{"host": NAME, "type": "CNAME", "value": "edge.example.net"}],
                "edge.example.net": [{"host": "edge.example.net", "type": "A", "value": IP}]}
        with mock.patch.object(enrich, "dns_records", side_effect=lambda hosts, s: [r for h in hosts for r in recs[h]]) as rec, \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None):
            self.assertEqual(scanner._dns_tool_addresses([NAME], {}), {NAME: [IP]})
            rec.reset_mock()
            with mock.patch.object(scanner.sources, "tool_exe", return_value="/x/dnsx"), mock.patch.object(enrich, "pd_resolvers", return_value=None):
                self.assertEqual(scanner._dns_tool_addresses([NAME], {}), {})
            rec.assert_not_called()

    def test_a_failure_for_the_moment_is_not_remembered_as_no(self):
        scanner._RESOLVE_CACHE.clear()
        with mock.patch("socket.getaddrinfo", side_effect=Dns({NAME: [IP]}, fail=1)):
            self.assertFalse(scanner._name_resolves_to(NAME, IP))
            self.assertTrue(scanner._name_resolves_to(NAME, IP))


class NothingScannedTests(unittest.TestCase):
    """nmap ends "0 IP addresses (0 hosts up)", exit success, when it could not resolve its target."""
    S = {"tcp_scan_method": "connect", "nmap_enabled": "1", "tcp_discovery_engine": "nmap"}

    def setUp(self):
        fresh_db()

    def run_with(self, fn, xml=NOBODY):
        with mock.patch.object(scanner, "_run_cancellable", return_value=mock.Mock(stdout=xml, stderr="", returncode=0)), \
             mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), mock.patch.object(scanner, "dial_capped", return_value=False), \
             mock.patch.object(scanner.time, "sleep"):
            return fn()

    def test_every_nmap_step_reports_it(self):
        quiet = lambda m: None   # noqa: E731
        steps = {"verify": lambda e: scanner._nmap_detail(NAME, {443}, "standard", self.S, quiet, errors=e),
                 "udp": lambda e: scanner._nmap_udp(NAME, self.S, quiet, errors=e),
                 "profile": lambda e: scanner._run_nmap(NAME, "standard", quiet, errors=e),
                 "sweep": lambda e: scanner._fast_discover_run(NAME, "standard", self.S, quiet, ports=[443], errors=e),
                 "sweep v6": lambda e: scanner._discover_v6(V6, self.S, quiet, ports=[443], errors=e)}
        for what, step in steps.items():
            errs = []
            self.run_with(lambda: step(errs))
            self.assertTrue(errs, what)
            errs = []   # an address that was looked at and has no open port (--open leaves the host out)
            self.run_with(lambda: step(errs), NOBODY.replace('total="0"', 'total="1"').replace('up="0"', 'up="1"'))
            self.assertEqual(errs, [], what)

    def test_a_range_that_is_excluded_whole_is_no_failure(self):
        ex = scanner.Exclusions({"scan_exclusions": "198.18.0.0/24"}, attributed=[])
        self.assertFalse(scanner._nmap_no_host(NOBODY, "198.18.0.0/28", exclude=ex))
        self.assertTrue(scanner._nmap_no_host(NOBODY, NAME, exclude=ex))

    def test_the_likely_ports_sweep_never_takes_a_name(self):
        errs = []
        with mock.patch("socket.getaddrinfo", side_effect=Dns(dead=[NAME])), mock.patch.object(scanner, "_run_cancellable") as run:
            got = scanner._capped_discover(NAME, "standard", self.S, lambda m: None, None, None, errs, None, None, [])
        self.assertEqual((got, errs), ({}, [f"could not look up {NAME}"]))
        run.assert_not_called()


class ScanTests(unittest.TestCase):
    def setUp(self):
        fresh_db()
        scanner._RESOLVE_CACHE.clear()
        self.tid = self.seed(NAME)

    def seed(self, value, kind="host"):
        c = db.get_conn()
        tid = c.execute("INSERT INTO targets(kind, value, label, enabled, max_ips) VALUES (?,?,?,1,1024)", (kind, value, value)).lastrowid
        c.commit()
        return tid

    def known_host(self, ip=IP, tid=None):
        c = db.get_conn()
        c.execute("INSERT INTO hosts(ip, ip_num, target_id, hostname, up, first_seen, last_seen, open_ports, miss_count) VALUES (?,?,?,?,1,?,?,1,1)",
                  (ip, db.ip_to_num(ip), tid or self.tid, NAME, db.iso(), db.iso()))
        c.execute("INSERT INTO ports(ip,port,proto,state,source,first_seen,last_seen) VALUES (?,443,'tcp','open','nmap',?,?)", (ip, db.iso(), db.iso()))
        c.commit()

    def scan(self, dns, mode="full", recon=(), extra=(), **settings):
        """A scan with nmap answered by a fake that knows what is open: 443 on IP. Returns (row, nmap commands)."""
        self.cmds, self.passive = [], []

        def nmap(cmd, *a, **k):
            self.cmds.append(cmd)
            for x in (IP, *extra):
                if x in cmd:
                    return mock.Mock(stdout=nmap_xml(x, [] if "-sU" in cmd else [443]), stderr="", returncode=0)
            return mock.Mock(stdout=NOBODY, stderr="", returncode=0)

        def lookup(ip, s, sources_=None):
            self.passive.append(ip)
            return {"ports": [], "vulns": [], "hostnames": [], "errors": {}}
        db.set_settings({"snapshot_enabled": "0", "mirror_enabled": "0", "udp_enabled": "1", "bbot_enabled": "0", "nuclei_enabled": "0",
                         "enrich_enabled": "0", "katana_enabled": "0", "passive_sources": "internetdb", "takeover_enabled": "0",
                         "tcp_scan_method": "connect", "tcp_discovery_engine": "nmap", "nmap_enabled": "1", "ipv6_scan_enabled": "0",
                         "port_close_misses": "2", **settings})
        with mock.patch("socket.getaddrinfo", side_effect=dns), mock.patch.object(scanner, "_dns_pause"), \
             mock.patch.object(scanner, "_dns_tool_addresses", return_value={}), \
             mock.patch.object(scanner, "docker_desktop_reason", return_value="Docker Desktop (linuxkit kernel x)"), \
             mock.patch.object(scanner, "_DIALS", scanner._DialBudget()), mock.patch.object(scanner._DialBudget, "take", lambda self, n, *a: [0, n]), \
             mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), mock.patch.object(scanner, "_run_cancellable", side_effect=nmap), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), mock.patch("easm.cdnranges.classify", return_value={}), \
             mock.patch.object(enrich, "subdomains", side_effect=lambda *a: [dict(x) for x in recon]), \
             mock.patch.object(scanner.sources, "passive_lookup", side_effect=lookup), \
             mock.patch.object(scanner.sources, "tool_exe", side_effect=lambda t: "/bin/true" if t == "subfinder" else None), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.intel, "_get", return_value=(None, "offline (test)")), mock.patch.object(scanner.notify, "dispatch", return_value={}), \
             mock.patch.object(scanner, "_warm_profiles"), mock.patch("easm.attribution.schedule"), mock.patch.object(ui_domains, "schedule_owners"):
            job = scanner._new_job("t", mode, self.tid)
            tid = self.tid
            if db.one("SELECT COUNT(*) n FROM targets")["n"] > 1:
                tid = None
            scanner._worker(job, tid, None, "manual", mode, None, False)
        return db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")

    def nmap_targets(self):
        return {x for c in self.cmds for x in c if x.lower() == NAME or x == IP}

    def test_dns_fails_as_the_scan_starts_then_works(self):
        """The reported scan: 443 was found open on the real address and dropped; the scan ended ok with nothing."""
        row = self.scan(Dns({NAME: [IP]}, fail=1))
        self.assertEqual(self.nmap_targets(), {IP})                     # addresses only, in every nmap run
        self.assertTrue(any("-sU" in c for c in self.cmds))
        self.assertIn("-p", self.cmds[0])                               # the likely ports first (_capped_discover)
        self.assertEqual((row["status"], row["ips_up"], row["ports_found"]), ("ok", 1, 1))
        h = db.one("SELECT target_id, up FROM hosts WHERE ip=?", (IP,))
        self.assertEqual((h["target_id"], h["up"]), (self.tid, 1))
        self.assertEqual(db.one("SELECT state FROM ports WHERE ip=? AND port=443", (IP,))["state"], "open")
        self.assertTrue(row["message"].startswith("Baseline captured"))

    def test_a_name_without_an_answer_is_not_scanned_and_nothing_is_closed(self):
        self.known_host()
        row = self.scan(Dns(dead=[NAME]), recon=[{"host": "a." + NAME, "ips": [], "source": "crt.sh", "resolved": False}])
        self.assertEqual(self.cmds, [])
        self.assertEqual(row["status"], "error")
        self.assertTrue(row["message"].startswith(f"Could not look up {NAME}: no port was scanned"), row["message"])
        self.assertNotIn("Baseline captured", row["message"])
        self.assertIn("DEGRADED", row["message"])
        h = db.one("SELECT up, miss_count FROM hosts WHERE ip=?", (IP,))
        self.assertEqual((h["up"], h["miss_count"]), (1, 1))
        self.assertEqual(db.one("SELECT state FROM ports WHERE ip=?", (IP,))["state"], "open")
        self.assertTrue(db.one("SELECT 1 FROM subdomains WHERE host=?", ("a." + NAME,)))    # the rest of the scan went on
        self.assertEqual(self.passive, [NAME])
        self.assertIsNone(db.one("SELECT 1 FROM hosts WHERE ip=?", (NAME,)))
        self.assertEqual(db.one("SELECT ip FROM scan_engine_failures WHERE engine='discovery' AND status='failed'")["ip"], NAME)
        self.scan(Dns({NAME: [IP]}))                                                          # the next scan works
        self.assertIsNone(db.one("SELECT 1 FROM scan_engine_failures WHERE engine='discovery' AND status='failed'"))

    def test_no_first_baseline_and_no_profile_scan_of_the_name(self):
        row = self.scan(Dns(dead=[NAME]), fast_enabled="0")   # no discovery phase: nmap was handed the seed's value
        self.assertEqual(self.cmds, [])
        self.assertNotIn("Baseline captured", row["message"])

    def test_a_domain_without_an_address_of_its_own_keeps_its_sub_domain_run(self):
        row = self.scan(Dns(), recon=[{"host": "a." + NAME, "ips": [], "source": "crt.sh", "resolved": True}])
        self.assertEqual((row["status"], self.cmds), ("ok", []))
        self.assertTrue(row["message"].startswith(f"{NAME} has no address in DNS: no port was scanned"), row["message"])
        self.assertIn("DEGRADED", row["message"])

    def test_a_name_that_does_not_exist_is_no_success(self):
        self.assertEqual(self.scan(Dns())["status"], "error")

    def test_the_other_seeds_of_the_run_are_scanned(self):
        self.known_host(OTHER)
        self.seed(IP, "ip")
        row = self.scan(Dns(dead=[NAME]))
        self.assertEqual((row["status"], row["ports_found"], self.nmap_targets()), ("ok", 1, {IP}))
        self.assertTrue(row["message"].startswith(f"Could not look up {NAME}: no port was scanned"))
        h = db.one("SELECT up, miss_count FROM hosts WHERE ip=?", (OTHER,))
        self.assertEqual((h["up"], h["miss_count"]), (1, 1))

    def test_the_stored_address_is_used_and_said(self):
        db.get_conn().execute("INSERT INTO dns_records(target_id,host,type,value,first_seen,last_seen) VALUES (1,?,'A',?,?,?)",
                              (NAME, IP, db.iso(), db.iso()))
        db.get_conn().commit()
        row = self.scan(Dns(dead=[NAME]))
        self.assertEqual((row["status"], row["ports_found"]), ("ok", 1))
        self.assertIn(f"DNS did not answer for {NAME}: used the address an earlier scan stored ({IP}", row["message"])

    def test_a_result_for_another_address_of_the_name_is_filed_under_the_seed(self):
        for excluded in ("", OTHER):
            with self.subTest(excluded=excluded):
                self.setUp()
                stray = lambda value, *a, **k: {a_: {"ports": [{"port": 443, "proto": "tcp", "service": "https", "source": "nmap"}], "vulns": []}   # noqa: E731
                                                for a_ in (IP, OTHER, "198.18.0.99")}
                # a run that was given the name (no path does that now): it answers with an address DNS gave later
                with mock.patch.object(scanner, "_run_nmap", side_effect=stray), \
                     mock.patch.object(scanner, "resolve_seeds", return_value={NAME: {"v4": [NAME], "v6": [], "failed": set(), "stored": ""}}):
                    self.scan(Dns({NAME: [IP, OTHER]}), fast_enabled="0", udp_enabled="0", scan_exclusions=excluded)
                got = {r["ip"]: r["target_id"] for r in db.rows("SELECT ip, target_id FROM hosts WHERE up=1")}
                self.assertEqual(got, {IP: self.tid} if excluded else {IP: self.tid, OTHER: self.tid})

    def test_a_console_closes_nothing_on_a_remote_scan_of_nothing(self):
        self.known_host()
        c = db.get_conn()
        sid = c.execute("INSERT INTO scans(target_id, scope, kind, status, started_at) VALUES (?,?,'full','running',?)",
                        (self.tid, NAME, db.iso())).lastrowid
        c.commit()
        line = f"{NAME} has no address in DNS: no port was scanned · 0 change(s)"
        remote.ingest({"scan_id": sid, "target_id": self.tid, "mode": "full"},
                      {"scan": {"status": "ok", "message": line}, "ran_engines": ["nmap"], "close_ports": True, "close_vulns": True,
                       "engine_failures": [{"ip": NAME, "engine": "discovery", "error": "x", "status": "failed"}]})
        h = db.one("SELECT up, miss_count FROM hosts WHERE ip=?", (IP,))
        self.assertEqual((h["up"], h["miss_count"]), (1, 1))
        self.assertTrue(db.one("SELECT message FROM scans WHERE id=?", (sid,))["message"].startswith(line))


if __name__ == "__main__":
    unittest.main()
