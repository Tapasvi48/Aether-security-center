"""A scan of a main domain runs its active engines on that name's own addresses only: never on a sub-domain's address,
even when that address is a seed of its own or was scanned before. No network: every engine is mocked."""
import os
import shutil
import socket
import tempfile
import time
import unittest
from unittest import mock

from easm import attribution, db, remote, scanner, ui_domains

_TMP = _ORIG = _AUTO = None
APEX = "198.18.0.10"       # example.com
OTHER = "198.18.0.20"      # x.y.example.com, a seed of its own
SUB = "192.0.2.30"         # sub.example.com, stored under the domain seed by an earlier scan of that name
UNLISTED = "192.0.2.31"    # filed under the domain seed, in no sub-domain record
NAMES = {"example.com": [APEX], "x.y.example.com": [OTHER], "sub.example.com": [SUB]}


def setUpModule():
    global _TMP, _ORIG, _AUTO
    _TMP, _ORIG = tempfile.mkdtemp(prefix="easm-scope-test-"), db.DB_PATH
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


def fake_getaddrinfo(host, *a, **k):
    ips = NAMES.get(host) or ([host] if all(p.isdigit() for p in str(host).split(".")) else None)
    if not ips:
        raise socket.gaierror("Name or service not known")
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in ips]


class ScopeBase(unittest.TestCase):
    deep = True            # with a Nessus pass (which never skips the slow engines)

    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        db.set_settings({"udp_enabled": "1", "bbot_enabled": "0", "passive_sources": "internetdb", "takeover_enabled": "0",
                         "port_close_misses": "2", "deep_recheck_hours": "0", "ipv6_scan_enabled": "0", "cdncheck_enabled": "0"})
        scanner._RESOLVE_CACHE.clear()
        self.open = {APEX: {443, 30443}, OTHER: {443, 8443}, SUB: {443}, UNLISTED: {443}}
        self.answering = {APEX}       # the others answer nothing: a scan that probed them would count misses
        self.sent, self.sweeps, self.details = {}, [], {}
        self.dom = self.seed("host", "example.com")

    def seed(self, kind, value):
        c = db.get_conn()
        tid = c.execute("INSERT INTO targets(kind, value, label, enabled, max_ips) VALUES (?,?,?,1,1024)", (kind, value, value)).lastrowid
        c.commit()
        return tid

    def host(self, ip, tid, name="", ports=(443,)):
        c, t = db.get_conn(), db.iso()
        c.execute("""INSERT INTO hosts(ip, ip_num, target_id, hostname, up, first_seen, last_seen, miss_count, open_ports)
                     VALUES (?,?,?,?,1,?,?,0,?)""", (ip, db.ip_to_num(ip), tid, name, t, t, len(ports)))
        for p in ports:
            c.execute("""INSERT INTO ports(ip, port, proto, state, source, first_seen, last_seen, baselined)
                         VALUES (?,?,'tcp','open','nmap',?,?,1)""", (ip, p, t, t))
        c.execute("""INSERT INTO vulns(ip, port, vuln_id, name, severity, source, status, first_seen, last_seen)
                     VALUES (?,?,'weak-tls','Weak TLS','medium','nuclei','open',?,?)""", (ip, ports[0], t, t))
        c.commit()

    def note(self, engine, value):
        for tok in str(value).replace(",", " ").split():
            self.sent.setdefault(tok, set()).add(engine)

    def run_scan(self, tid=None, mode="full", asset_ips=None, target_ids=None, asset_names=None):
        def disc(value, profile, s, phase, cancel_event=None, ports=None, **k):
            self.note("sweep", value)
            self.sweeps.append((str(value).split(), set(ports) if ports is not None else None))
            return {ip: {443: {"masscan"}} for ip in str(value).split() if ip in self.answering}, "masscan"

        def detail(value, ports, *a, **k):
            self.note("nmap", value)
            out = {}
            for ip in str(value).split():
                self.details.setdefault(ip, set()).update(ports)
                live = (set(ports) or {443}) & self.open.get(ip, set()) if ip in self.answering else set()
                if live:
                    out[ip] = {"ports": [{"port": p, "proto": "tcp", "service": "https", "source": "nmap"} for p in sorted(live)],
                               "vulns": []}
            return out

        def rec(engine, ret):
            def call(first, *a, **k):
                for v in (first if isinstance(first, (list, tuple)) else [first]):
                    self.note(engine, scanner._url_host(v) if "://" in str(v) else v)
                return ret() if callable(ret) else ret
            return call

        def recon(domain, s, report, emails, records):
            found = [{"host": n, "ips": ips, "source": "crt.sh", "resolved": True} for n, ips in NAMES.items() if n != domain]
            records.extend({"host": n, "type": "A", "value": ips[0]} for n, ips in NAMES.items())
            return found

        def lookup(ip, s, sources_=None):
            return {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "", "version": "", "source": "internetdb"}],
                    "vulns": [], "hostnames": [], "source": "passive", "errors": {}, "intel": {}}
        P = mock.patch.object
        patches = [
            mock.patch("socket.getaddrinfo", side_effect=fake_getaddrinfo),
            P(scanner, "have", side_effect=lambda t: t == "nmap"), P(scanner, "_fast_discover", side_effect=disc),
            P(scanner, "_nmap_detail", side_effect=detail), P(scanner, "_run_nmap", side_effect=rec("profile", dict)),
            P(scanner, "_nmap_udp", side_effect=rec("udp", dict)), P(scanner, "_connect_probe", side_effect=rec("connect", set)),
            P(scanner, "_nmap_identify", side_effect=rec("identify", set)), P(scanner, "_run_nuclei", side_effect=rec("nuclei", list)),
            P(scanner, "cdn_classify", return_value={}), P(scanner.enrich, "crawl_ready", return_value=True),
            P(scanner.enrich, "katana_crawl", side_effect=rec("crawl", list)),
            # nikto, ZAP, testssl, TLS, WAF and the service screenshots all start inside enrich_host
            P(scanner.enrich, "enrich_host", side_effect=rec("web/TLS", lambda: {"ports": [], "vulns": [], "web": [], "failed": set()})),
            P(scanner.enrich, "page_snapshot", side_effect=rec("snapshot", None)),
            P(scanner.enrich, "mirror_site", side_effect=rec("mirror", dict)),
            P(scanner.enrich, "page_screenshots", side_effect=rec("screenshots", list)),
            P(scanner.sources, "nessus_run", side_effect=lambda s, hosts, **k: (self.note("nessus", " ".join(hosts)), ({}, None))[1]),
            P(scanner, "deep_engines_to_run", return_value=[("nessus", "Nessus")]),
            P(scanner.enrich, "subdomains", side_effect=recon), P(scanner.sources, "passive_lookup", side_effect=lookup),
            P(scanner.sources, "tool_exe", side_effect=lambda t: "/bin/true" if t == "subfinder" else None),
            P(scanner, "cached_call", return_value={}), P(scanner.intel, "_get", return_value=(None, "offline (test)")),
            P(scanner.intel, "is_public", return_value=True),   # the test ranges stand in for public addresses
            mock.patch("easm.cdnranges.classify", return_value={}),
            P(scanner.notify, "dispatch", return_value={}), P(scanner, "_warm_profiles"),
            mock.patch("easm.attribution.schedule"), P(ui_domains, "schedule_owners")]
        for p in patches:
            p.start()
        try:
            job = scanner._new_job("t", mode, tid)
            if target_ids:
                job["scope_target_ids"] = target_ids
            if asset_names:
                job["asset_names"] = asset_names
            scanner._worker(job, tid, None, "manual", mode, asset_ips, self.deep)
        finally:
            for p in reversed(patches):
                p.stop()
        row = db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")
        self.assertEqual(row["status"], "ok", row["message"])
        return row

    def assert_untouched(self, ip, ports):
        h = db.one("SELECT up, miss_count FROM hosts WHERE ip=?", (ip,))
        self.assertEqual((h["up"], h["miss_count"]), (1, 0), ip)
        got = {r["port"]: (r["state"], r["miss_count"] or 0) for r in db.rows("SELECT port, state, miss_count FROM ports WHERE ip=?", (ip,))}
        self.assertEqual(got, {p: ("open", 0) for p in ports}, ip)
        v = db.one("SELECT status, COALESCE(miss_count,0) mc FROM vulns WHERE ip=? AND vuln_id='weak-tls'", (ip,))
        self.assertEqual((v["status"], v["mc"]), ("open", 0), ip)
        self.assertFalse(db.one("SELECT 1 FROM changes WHERE ip=? AND kind IN ('host_down','closed_port','vuln_fixed')", (ip,)), ip)


class DomainScanStaysOnItsOwnAddresses(ScopeBase):
    def setUp(self):
        super().setUp()
        self.other = self.seed("ip", OTHER)
        self.host(APEX, self.dom, "example.com", (443, 30443))   # so the seed is past its silent first baseline
        self.host(OTHER, self.other, "x.y.example.com", (443, 8443))
        self.host(SUB, self.dom, "sub.example.com")
        self.host(UNLISTED, self.dom, "old.example.com")

    def test_no_active_engine_gets_another_address_and_those_hosts_stay_as_they_were(self):
        for _ in range(3):
            row = self.run_scan(self.dom)
        self.assertEqual(set(self.sent) - {APEX, "example.com"}, set(), self.sent)
        self.assertLessEqual({"sweep", "nmap", "udp", "nuclei", "web/TLS", "nessus"}, self.sent[APEX])
        self.assertIn("crawl", self.sent[APEX] | self.sent.get("example.com", set()))
        self.assert_untouched(OTHER, (443, 8443))
        self.assert_untouched(SUB, (443,))
        self.assert_untouched(UNLISTED, (443,))
        # the scan counts its own address only, though the passive lookups stored a record on the others
        self.assertEqual((row["ips_total"], row["ips_up"], row["ports_found"]), (1, 1, 2))

    def test_the_other_modes_stay_in_scope_too(self):
        self.run_scan(self.dom, mode="fast")
        db.set_settings({"fast_enabled": "0"})   # no sweep: one nmap profile scan
        self.run_scan(self.dom)
        self.run_scan(self.dom, mode="nessus")
        self.assertEqual(set(self.sent) - {APEX, "example.com"}, set(), self.sent)
        self.assertIn("profile", self.sent[APEX])
        self.assert_untouched(OTHER, (443, 8443))
        self.assert_untouched(SUB, (443,))

    def test_a_silent_apex_still_goes_offline_after_two_scans(self):
        self.answering = set()
        self.run_scan(self.dom)
        self.run_scan(self.dom)
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip=?", (APEX,))["up"], 0)
        self.assert_untouched(OTHER, (443, 8443))
        self.assert_untouched(UNLISTED, (443,))

    def test_a_scan_of_the_sub_domains_address_still_works(self):
        self.answering = {SUB}
        self.run_scan(self.dom, asset_ips=[SUB], asset_names={SUB: ["sub.example.com"]})
        self.assertEqual(set(self.sent) - {SUB, "sub.example.com"}, set(), self.sent)
        self.assertLessEqual({"sweep", "nmap", "web/TLS"}, self.sent[SUB])
        self.assertIn(443, self.details[SUB])

    def test_an_all_seeds_scan_covers_each_address_under_its_own_seed(self):
        self.answering = {APEX, OTHER}
        for _ in range(2):
            self.run_scan(target_ids=[self.dom, self.other])
        self.assertEqual({ip for ip in self.sent if ip in (SUB, UNLISTED)}, set())
        self.assertIn("nmap", self.sent[OTHER])
        self.assertIn(8443, self.details[OTHER])
        self.assertEqual(db.one("SELECT state FROM ports WHERE ip=? AND port=8443", (OTHER,))["state"], "open")
        self.assert_untouched(SUB, (443,))


class KnownPortsFollowTheAddress(ScopeBase):
    def test_the_apex_high_port_filed_under_an_ip_seed_is_verified_again(self):
        ip_seed = self.seed("ip", APEX)
        self.host(APEX, ip_seed, "", (443, 30443))   # no host name stored: only the address says it is the apex
        self.host(SUB, self.dom, "sub.example.com")
        self.run_scan(self.dom)
        self.assertIn(30443, self.details[APEX])
        self.assertTrue(any(APEX in ips and (ports is None or 30443 in ports) for ips, ports in self.sweeps))
        p = db.one("SELECT state, miss_count FROM ports WHERE ip=? AND port=30443", (APEX,))
        self.assertEqual((p["state"], p["miss_count"]), ("open", 0))

    def test_an_ip_seed_verifies_the_ports_of_its_address_filed_under_a_domain(self):
        # the sub-domain was scanned by name first; its address became a seed later. The domain's scan does not
        # re-verify it any more, so the seed's own scan must, or the high port would be closed unseen.
        self.host(OTHER, self.dom, "x.y.example.com", (443, 8443))
        for value in (OTHER, "198.18.0.16/28"):
            tid = self.seed("cidr" if "/" in value else "ip", value)
            t = db.one("SELECT * FROM targets WHERE id=?", (tid,))
            self.assertEqual(scanner._known_tcp_many([t])[tid], {OTHER: {443, 8443}})


class RemoteResultKeepsOtherHosts(ScopeBase):
    def test_a_host_the_remote_scan_did_not_cover_is_no_miss(self):
        self.host(APEX, self.dom, "example.com")
        self.host(UNLISTED, self.dom, "old.example.com")
        for _ in range(3):
            sid = db.get_conn().execute("INSERT INTO scans(target_id, scope, kind, profile, status, started_at) VALUES (?,?,?,?,?,?)",
                                        (self.dom, "example.com", "full", "standard", "running", db.iso())).lastrowid
            payload = {"scan": {"status": "ok"}, "hosts": [{"ip": APEX}],
                       "ports": [{"ip": APEX, "port": 443, "proto": "tcp", "service": "https", "source": "nmap"}],
                       "ran_engines": ["nmap", "masscan"], "close_vulns": True, "close_ports": True, "scope_ips": [APEX]}
            with mock.patch.object(scanner.notify, "dispatch", return_value={}), mock.patch("easm.attribution.refresh_hosts"), \
                    mock.patch("easm.attribution.schedule"):
                remote.ingest({"scan_id": sid, "target_id": self.dom, "mode": "full"}, payload)
        self.assert_untouched(UNLISTED, (443,))
        self.assertEqual(db.one("SELECT ips_up FROM scans WHERE id=?", (sid,))["ips_up"], 1)


if __name__ == "__main__":
    unittest.main()
