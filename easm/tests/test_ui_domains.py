"""Domains page (easm/ui_domains.py): the server-side name list, owner look-ups, tags / ownership, and scans of a single
name. No network: every look-up is mocked, throw-away SQLite only."""
import json
import os
import shutil
import socket
import tempfile
import time
import unittest
from unittest import mock

from fastapi import FastAPI
from fastapi.testclient import TestClient

from easm import db, enrich, intel, scanner, server, ui_assetpage, ui_domains, ui_explorer

_TMP = _ORIG = None
IDENT = {"asn": "AS64500", "asn_holder": "EXAMPLE-NET", "netname": "EX-NET", "country": "IN", "org": "Example Org",
         "whois": {"rdap": {"cidr": "198.18.1.0/24", "registry": "APNIC"}, "routing": {}}}


def setUpModule():
    global _TMP, _ORIG
    _TMP, _ORIG = tempfile.mkdtemp(prefix="easm-domains-test-"), db.DB_PATH


def tearDownModule():
    _close()
    db.DB_PATH = _ORIG
    shutil.rmtree(_TMP, ignore_errors=True)


def _close():
    c = getattr(db._local, "conn", None)
    if c is not None:
        c.close()
        db._local.conn = None


class Base(unittest.TestCase):
    def setUp(self):
        _close()
        db.DB_PATH = os.path.join(_TMP, f"{time.time_ns()}.db")
        db._FERNET["checked"] = False
        db.init_db()
        self.tid = self.seed("example.com")
        app = FastAPI()
        app.include_router(ui_domains.router)
        app.include_router(ui_explorer.router)
        app.include_router(ui_assetpage.router)
        app.add_api_route("/api/easm/scan", server.start_scan, methods=["POST"])
        app.add_api_route("/api/easm/tags", server.tags_list, methods=["GET"])
        self.http = TestClient(app)
        p = mock.patch.object(ui_domains, "AUTO_RUN", False)
        p.start()
        self.addCleanup(p.stop)

    def x(self, sql, *prm):
        cur = db.get_conn().execute(sql, prm)
        db.get_conn().commit()
        return cur.lastrowid

    def seed(self, value, kind=None):
        return self.x("INSERT INTO targets(label,value,kind,enabled,authorized,max_ips,created_at) VALUES (?,?,?,1,1,256,?)",
                      value, value, kind or db.parse_scope(value)[0], "2026-01-01T00:00:00Z")

    def names(self, *found, resolved=True):
        scanner._store_subdomains(self.tid, [{"host": h, "ips": ips, "source": "crt.sh", "resolved": resolved} for h, ips in found])

    def host(self, ip, tid=None, up=1, **kw):
        cols = {"ip": ip, "target_id": tid or self.tid, "up": up, "first_seen": db.iso(), "last_seen": db.iso(), **kw}
        self.x(f"INSERT INTO hosts({','.join(cols)}) VALUES ({','.join('?' * len(cols))})", *cols.values())

    def list(self, **p):
        r = self.http.get("/api/easm/domains/list", params=p)
        self.assertEqual(r.status_code, 200, r.text)
        return r.json()

    def one(self, name):
        return next(r for r in self.list(size=500)["rows"] if r["name"] == name)

    def post(self, path, **body):
        return self.http.post("/api/easm/" + path, json=body)


class ListTests(Base):
    def test_comma_separated_addresses_and_their_owner(self):
        self.names(("a.example.com", ["198.18.1.1", "198.18.2.2"]))
        self.x("INSERT INTO ip_owner(ip,asn,asn_holder,netname,org,country,whois,looked_at) VALUES (?,?,?,?,?,?,?,?)", "198.18.1.1",
               "AS64500", "EXAMPLE-NET", "EX-NET", "Example Org", "IN", json.dumps(IDENT["whois"]), db.iso())
        r = self.one("a.example.com")
        self.assertEqual(r["ips"], ["198.18.1.1", "198.18.2.2"])
        self.assertEqual((r["asns"], r["netnames"], r["orgs"], r["countries"], r["unknown"]), (["AS64500"], ["EX-NET"], ["Example Org"], ["IN"], 1))
        d = self.http.get("/api/easm/domains/detail", params={"name": "a.example.com"}).json()
        self.assertEqual((d["addresses"][0]["range"], d["addresses"][0]["registry"]), ("198.18.1.0/24", "APNIC"))

    def test_paging_past_500_and_the_same_total_as_the_overview(self):
        self.names(*[(f"h{i}.example.com", [f"198.18.{i // 200}.{i % 200 + 1}"] if i % 4 else []) for i in range(1200)])
        seen = set()
        for page in (1, 2, 3):
            seen |= {r["name"] for r in self.list(size=500, page=page, facets=0)["rows"]}
        d = self.list(size=1)
        self.assertEqual((len(seen), d["total"], d["total_all"]), (1201, 1201, sum(server._domain_counts())))
        self.assertEqual(len(self.http.get("/api/easm/domains/list", params={"format": "csv"}).text.strip().splitlines()), 1202)

    def test_every_facet_value_returns_the_count_it_shows(self):
        self.names(("a.example.com", ["198.18.1.1"]), ("b.example.com", []), ("c.example.com", ["10.0.0.5"]))
        self.host("198.18.1.1", asn="AS64500", asn_holder="EXAMPLE-NET", netname="EX-NET", country="IN", hostname="ptr.isp.example")
        self.post("domains/tags", names=["b.example.com"], add=["edge"])
        for key, opts in self.list(size=1)["facets"].items():
            for e in opts:
                self.assertEqual(self.list(size=1, facets=0, **{key: e["value"]})["total"], e["n"], (key, e))

    def test_names_that_do_not_resolve_and_private_addresses(self):
        self.names(("gone.example.com", []), ("in.example.com", ["10.0.0.5"]))
        no = {r["name"] for r in self.list(resolves="no")["rows"]}
        self.assertIn("gone.example.com", no)
        self.assertNotIn("in.example.com", no)
        self.assertEqual(self.one("in.example.com")["private"], ["10.0.0.5"])


class OwnerTests(Base):
    def look(self, answer, **kw):
        with mock.patch.object(ui_domains, "offline", return_value=False), \
             mock.patch.object(intel, "host_identity", side_effect=answer) as m:
            return ui_domains.lookup_owners(**kw), [c.args[0] for c in m.call_args_list]

    def test_one_lookup_per_24_and_never_a_private_address(self):
        self.names(("a.example.com", ["198.18.1.1"]), ("b.example.com", ["198.18.1.9"]), ("c.example.com", ["10.1.2.3"]),
                   ("d.example.com", ["192.168.0.4", "198.18.2.2"]))
        got, asked = self.look(lambda ip: IDENT)
        self.assertEqual((got, asked), ((2, 0), ["198.18.1.1", "198.18.2.2"]))
        self.assertEqual(self.http.get("/api/easm/domains/owners").json()["known"], 3)
        self.assertEqual(self.look(lambda ip: IDENT)[1], [])        # nothing left to ask

    def test_failures_are_kept_and_tried_again_later(self):
        self.names(("a.example.com", ["198.18.1.1"]))
        bad = {"errors": {"whois": "timed out"}}
        self.assertEqual(self.look(lambda ip: bad)[0], (0, 1))
        self.assertEqual(self.look(lambda ip: IDENT)[1], [])                       # not again straight away
        self.assertEqual(self.look(lambda ip: IDENT, force=True)[0], (1, 0))       # the button asks at once
        self.assertEqual(self.one("a.example.com")["asns"], ["AS64500"])

    def test_no_400_cap_and_an_unreachable_registry_stops_early(self):
        self.names(*[(f"h{i}.example.com", [f"198.{18 + i // 250}.{i % 250}.1"]) for i in range(450)])
        self.assertLess(len(self.look(lambda ip: {"errors": {"whois": "no route"}})[1]), 40)
        self.x("DELETE FROM ip_owner")
        self.assertEqual(self.look(lambda ip: IDENT)[0], (450, 0))

    def test_offline_asks_nobody(self):
        self.names(("a.example.com", ["198.18.1.1"]))
        with mock.patch.object(ui_domains, "offline", return_value=True), mock.patch.object(intel, "host_identity") as m:
            self.assertEqual(ui_domains.lookup_owners(), (0, 0))
            self.assertFalse(ui_domains.schedule_owners())
        m.assert_not_called()


class TagTests(Base):
    def test_tag_filter_rescan_and_removal(self):
        self.names(("a.example.com", ["198.18.1.1"]), ("b.example.com", ["198.18.1.2"]), ("c.example.com", []))
        self.assertEqual(self.post("domains/tags", names=["a.example.com", "B.example.com"], add=["edge", "vip"]).json()["changed"], 2)
        self.post("domains/ownership", names=["b.example.com"], ownership="customer")
        self.assertEqual({r["name"] for r in self.list(tag="edge")["rows"]}, {"a.example.com", "b.example.com"})
        self.assertEqual(self.http.get("/api/easm/tags").json(), {"library": ["edge", "vip"], "usage": {"edge": 2, "vip": 2}})
        self.names(("a.example.com", ["198.18.1.7"]), ("b.example.com", ["198.18.1.2"]))      # the next scan
        self.assertEqual((self.one("a.example.com")["tags"], self.one("a.example.com")["ips"]), (["edge", "vip"], ["198.18.1.7"]))
        self.assertEqual(self.one("b.example.com")["ownership"], "customer")
        self.post("domains/tags", filter={"tag": "edge"}, remove=["edge"])
        self.assertEqual(self.list(tag="edge")["total"], 0)
        self.assertEqual(self.list(tag="vip")["total"], 2)

    def test_a_finder_without_a_lookup_does_not_blank_the_addresses(self):
        self.names(("a.example.com", ["198.18.1.1"]))
        self.names(("a.example.com", []), resolved=False)          # BBOT reports the name only
        self.assertEqual(self.one("a.example.com")["ips"], ["198.18.1.1"])
        self.names(("a.example.com", []))                          # looked up: it is gone
        self.assertEqual(self.one("a.example.com")["ips"], [])

    def test_assets_table_filters_by_tag(self):
        self.host("198.18.1.1", tags="edge")
        self.host("198.18.1.2")
        d = self.http.get("/api/easm/explore/hosts", params={"tag": "edge", "facets": "tag"}).json()
        self.assertEqual(([r["ip"] for r in d["rows"]], d["facets"]["tag"]), (["198.18.1.1"], [{"value": "edge", "n": 1}]))


class ScanTests(Base):
    def scan(self, *names, now=None, **body):
        """POST /scan with run_scan and the resolver mocked -> (response, run_scan calls)."""
        with mock.patch.object(scanner, "run_scan", return_value=7) as run, \
             mock.patch.object(ui_domains, "_resolve", side_effect=lambda n: (now or {}).get(n)):
            return self.post("scan", ips=list(names), **body), run.call_args_list

    def test_a_sub_domain_scans_only_its_own_public_addresses(self):
        self.names(("a.example.com", ["198.18.1.1", "10.0.0.5"]), ("b.example.com", ["198.18.9.9"]))
        r, calls = self.scan("A.example.com")
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual((calls[0].args[0], calls[0].kwargs["asset_ips"], calls[0].kwargs["asset_names"]),
                         (self.tid, ["198.18.1.1"], {"198.18.1.1": ["a.example.com"]}))
        _r, calls = self.scan("a.example.com", now={"a.example.com": ["198.18.3.3"]})       # it moved since the last scan
        self.assertEqual(calls[0].kwargs["asset_ips"], ["198.18.3.3"])
        self.assertEqual(self.one("a.example.com")["ips"], ["198.18.3.3"])

    def test_names_with_hyphens_and_an_address_inside_belong_to_their_seed(self):
        isp = self.seed("isp.example.net")
        name = "static-ilp-003.192.0.2.10.isp.example.net"
        self.assertEqual(db.parse_scope(name)[0], "host")
        for bad in ("10.0.0.9-10.0.0.1", "10.0.0.1-foo", "10.0.0.1-300"):
            self.assertNotEqual(db.parse_scope(bad)[0], "host", bad)
        self.assertEqual(db.parse_scope("192.0.2.1-192.0.2.9")[0], "range")
        r, calls = self.scan(name, now={name: ["192.0.2.10"]})                              # not listed yet: found by its ending
        self.assertEqual((r.status_code, calls[0].args[0], calls[0].kwargs["asset_ips"]), (200, isp, ["192.0.2.10"]), r.text)

    def test_a_name_known_only_from_a_host_never_leaves_that_host(self):
        net = self.seed("198.18.40.0/24")
        self.host("198.18.40.7", tid=net, hostname="ptr.isp.example")
        for now in (["203.0.113.99"], []):          # the name points elsewhere today, or nowhere: the host itself is what is scanned
            r, calls = self.scan("ptr.isp.example", now={"ptr.isp.example": now})
            self.assertEqual((r.status_code, calls[0].args[0], calls[0].kwargs["asset_ips"]), (200, net, ["198.18.40.7"]), r.text)
        self.assertIsNone(db.one("SELECT 1 FROM subdomains WHERE host='ptr.isp.example'"))

    def test_the_address_record_keeps_ipv6_and_private_addresses(self):
        self.names(("a.example.com", ["198.18.1.1", "2001:db8::1"]))
        _r, calls = self.scan("a.example.com", now={"a.example.com": ["10.0.0.5", "198.18.1.3"]})
        self.assertEqual(calls[0].kwargs["asset_ips"], ["198.18.1.3"])
        self.assertEqual(set(self.one("a.example.com")["ips"]), {"10.0.0.5", "198.18.1.3", "2001:db8::1"})

    def test_crawled_pages_are_photographed_when_the_mirror_saved_none(self):
        self.names(("a.example.com", ["198.18.1.1"]))
        with mock.patch.object(scanner.enrich, "katana_crawl", return_value=["https://a.example.com:443/login", "https://a.example.com:443/x.css",
                                                                            "https://elsewhere.example/"]), \
             mock.patch.object(scanner.enrich, "mirror_site", return_value={}), mock.patch.object(scanner.enrich, "mirror_pages", return_value={}), \
             mock.patch.object(scanner.enrich, "crawl_ready", return_value=True), \
             mock.patch.object(scanner.enrich, "page_screenshots", return_value=[]) as shots:
            self.run_worker(["198.18.1.1"], {"198.18.1.1": ["a.example.com"]}, mirror_enabled="1", page_shots_per_host="5")
        shots.assert_called_once_with("198.18.1.1", ["https://a.example.com:443/login"])    # no stylesheet, no other site

    def test_what_is_not_scanned_and_why(self):
        self.names(("cust.example.com", ["198.18.1.1"]), ("in.example.com", ["10.0.0.5"]), ("gone.example.com", []), ("ok.example.com", ["198.18.1.2"]))
        self.post("domains/ownership", names=["cust.example.com"], ownership="customer")
        for name, why in (("cust.example.com", "marked customer"), ("in.example.com", "private address"), ("gone.example.com", "does not resolve"),
                          ("other.example.org", "is not part of any seed"), ("198.18.1.1", "marked customer")):
            r, calls = self.scan(name)
            self.assertEqual((r.status_code, calls), (400, []), name)
            self.assertIn(why, r.json()["detail"])
        r, calls = self.scan("ok.example.com", "cust.example.com", "other.example.org")
        self.assertEqual(calls[0].kwargs["asset_ips"], ["198.18.1.2"])
        self.assertIn("marked customer", r.json()["message"])

    def test_the_seed_itself_gets_its_whole_scan(self):
        r, calls = self.scan("example.com")
        self.assertEqual((r.status_code, calls[0].args[0], calls[0].kwargs["asset_ips"]), (200, self.tid, None))

    def test_a_customer_address_is_excluded_unless_one_of_our_names_shares_it(self):
        self.names(("cust.example.com", ["198.18.1.1", "198.18.1.2"]), ("www.example.com", ["198.18.1.2"]))
        self.host("198.18.1.1", hostname="cust.example.com")
        self.post("domains/ownership", names=["cust.example.com"], ownership="customer")
        ex = scanner.Exclusions({})
        self.assertTrue(ex.excluded("198.18.1.1"))
        self.assertFalse(ex.excluded("198.18.1.2"))
        self.assertEqual(self.one("cust.example.com")["ownership"], "customer")    # still listed

    def run_worker(self, ips, names, **settings):
        """The real worker with every tool mocked -> (addresses discovery was given, enrich records, nuclei names)."""
        disc, recs, nuc = [], {}, {}

        def fake_disc(value, *a, **k):
            disc.extend(str(value).split())
            return {ip: {443: {"masscan"}} for ip in str(value).split()}, []

        def fake_nuclei(ip, ports, phase, cancel, urls, status, s, names=()):
            nuc[ip] = list(names)
            return []

        def fake_enrich(ip, rec, s, profile, allow_shot=False):
            recs[ip] = rec
            return {"ports": [], "vulns": [], "web": [], "failed": set()}
        detail = lambda ip, *a, **k: {ip: {"ports": [{"port": 443, "proto": "tcp", "service": "https", "source": "nmap"}], "vulns": []}}   # noqa: E731
        db.set_settings({"snapshot_enabled": "0", "mirror_enabled": "0", "udp_enabled": "0", "bbot_enabled": "0", **settings})
        with mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), mock.patch.object(scanner, "_fast_discover", side_effect=fake_disc), \
             mock.patch.object(scanner, "_nmap_detail", side_effect=detail), mock.patch.object(scanner, "_run_nuclei", side_effect=fake_nuclei), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), mock.patch.object(scanner.enrich, "enrich_host", side_effect=fake_enrich), \
             mock.patch.object(scanner.enrich, "subdomains") as recon, mock.patch.object(scanner.sources, "passive_many", return_value=[]), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(scanner.intel, "_get", return_value=(None, "offline (test)")), mock.patch.object(scanner.notify, "dispatch", return_value={}), \
             mock.patch.object(scanner, "_name_resolves_to", return_value=True), mock.patch.object(scanner, "_warm_profiles"), \
             mock.patch("easm.attribution.schedule"), mock.patch.object(ui_domains, "schedule_owners") as owners:
            # _warm_profiles runs in a thread after the scan, outside these mocks: it would ask public databases for real
            job = scanner._new_job("t", "full", self.tid)
            job["asset_names"] = names
            scanner._worker(job, self.tid, None, "manual", "full", ips, False)
        self.assertTrue(owners.called)     # a scan starts the owner look-ups
        recon.assert_not_called()     # a scan of one name does not list the whole domain again
        return disc, recs, nuc

    def test_the_scope_guard_lets_the_names_own_address_through_and_nothing_else(self):
        self.names(("a.example.com", ["198.18.1.1"]))
        disc, recs, nuc = self.run_worker(["198.18.1.1", "198.18.7.7"], {"198.18.1.1": ["a.example.com"]})
        self.assertEqual(set(disc), {"198.18.1.1"})
        self.assertEqual((recs["198.18.1.1"]["scan_name"], recs["198.18.1.1"]["hostname_type"], nuc), ("a.example.com", "user", {"198.18.1.1": ["a.example.com"]}))
        row = db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")
        self.assertEqual((row["status"], row["scope"]), ("ok", "a.example.com"))
        h = db.one("SELECT hostname, port_scanned_at FROM hosts WHERE ip='198.18.1.1'")
        self.assertEqual((h["hostname"], bool(h["port_scanned_at"])), ("a.example.com", True))

    def test_a_customer_name_is_refused_by_the_scanner_too(self):
        self.names(("c.example.com", ["198.18.1.1"]))
        self.post("domains/ownership", names=["c.example.com"], ownership="customer")
        self.assertEqual(self.run_worker(["198.18.1.1"], {"198.18.1.1": ["c.example.com"]})[0], [])

    def test_web_tools_ask_for_the_name(self):
        with mock.patch.object(enrich, "httpx_probe", return_value=([{"port": 443, "scheme": "https", "status": 200}], [])) as hx, \
             mock.patch.object(enrich, "nikto_probe", return_value=[]) as nk, mock.patch.object(enrich, "tls_probe", return_value=(None, [])), \
             mock.patch.object(enrich, "_augment_web_fingerprint"):
            enrich.enrich_host("198.18.1.1", {"ports": [{"port": 443, "proto": "tcp", "service": "https", "state": "open"}], "hostname": "a.example.com",
                                              "scan_name": "a.example.com", "hostname_type": "user"}, {"screenshot_enabled": "0"}, "", allow_shot=False)
        self.assertEqual(hx.call_args.args[0], "a.example.com")
        self.assertEqual([c.args[0] for c in nk.call_args_list], ["a.example.com"])
        with mock.patch.object(scanner, "have", return_value=True), mock.patch.object(scanner.sources, "nuclei_templates", return_value="/x"), \
             mock.patch.object(scanner.egress, "ensure_clean_templates", return_value=0), mock.patch.object(scanner, "_nuclei_pass", return_value=[]) as np:
            scanner._run_nuclei("198.18.1.1", [{"port": 443, "service": "https"}], lambda m: None, names=["a.example.com"])
        self.assertEqual(np.call_args.args[0], ["https://a.example.com:443"])


class SilentTests(Base):
    def scanned(self, kind="full"):
        self.x("INSERT INTO dns_records(target_id,host,type,value,first_seen,last_seen) VALUES (?,?,?,?,?,?)", self.tid, "example.com", "A", "192.0.2.10", db.iso(), db.iso())
        self.x("INSERT INTO scans(target_id,kind,status,started_at,finished_at,asset_ips) VALUES (?,?,'ok',?,?,'[]')", self.tid, kind, db.iso(), db.iso())

    def silent(self):
        return self.http.get("/api/easm/domains/silent").json()["rows"]

    def test_a_seed_without_open_ports_is_shown_but_not_counted(self):
        self.scanned()
        self.assertEqual([(r["ip"], r["name"], r["note"]) for r in self.silent()], [("192.0.2.10", "example.com", "Scanned, no open port found")])
        self.assertEqual((self.one("example.com")["scanned"], self.one("example.com")["note"]), ("silent", "Scanned, no open port found"))
        self.assertEqual(self.http.get("/api/easm/explore/hosts").json()["total_all"], 0)

    def test_ports_a_public_source_lists_are_named(self):
        self.scanned()
        self.host("192.0.2.10", up=0, port_scanned_at=db.iso())
        for p in (80, 443):
            self.x("INSERT INTO ports(ip,port,proto,state,source) VALUES ('192.0.2.10',?,'tcp','claimed','internetdb')", p)
        self.assertEqual(self.silent()[0]["note"], "Shodan lists 80, 443 open; our scan got no answer, so a firewall may be blocking this scanner")

    def test_assets_list_every_address_and_mark_the_ones_without_ports(self):
        self.scanned()
        self.assertEqual(ui_domains.keep_silent(), 1)          # scanned, nothing found: an asset now, not a live one
        self.assertEqual(ui_domains.keep_silent(), 0)
        self.host("198.18.1.1")
        self.x("INSERT INTO ports(ip,port,proto,state,source) VALUES ('198.18.1.1',443,'tcp','open','nmap')")
        self.x("INSERT INTO ports(ip,port,proto,state,source) VALUES ('192.0.2.10',80,'tcp','claimed','internetdb')")
        get = lambda **k: self.http.get("/api/easm/explore/hosts", params={"live": "all", "facets": "active", **k}).json()   # noqa: E731
        d = get()
        self.assertEqual([(r["ip"], len(r["ports"])) for r in d["rows"]], [("198.18.1.1", 1), ("192.0.2.10", 0)])
        self.assertEqual((d["total_all"], [(x["value"], x["n"]) for x in d["facets"]["active"]]), (2, [("1", 1), ("0", 1)]))
        self.assertEqual((d["rows"][1]["hostname"], d["rows"][1]["listed_ports"]),
                         ("example.com", [{"port": 80, "source": "internetdb", "state": "claimed"}]))
        self.assertEqual([r["ip"] for r in get(active="0")["rows"]], ["192.0.2.10"])
        self.assertEqual([r["ip"] for r in get(active="1")["rows"]], ["198.18.1.1"])
        self.assertEqual(self.http.get("/api/easm/explore/hosts").json()["total"], 1)     # other pages: live assets only
        self.assertEqual(self.http.get("/api/easm/host/192.0.2.10/detail").status_code, 200)

    def test_an_address_no_port_scan_covered_is_not_an_asset(self):
        """A sub-domain's address the internet databases list: on the Domains page, never in Assets."""
        self.scanned()
        self.names(("a.example.com", ["198.18.0.7"]))
        self.host("198.18.0.7", up=0, hostname="a.example.com")
        self.x("INSERT INTO ports(ip,port,proto,state,source) VALUES ('198.18.0.7',80,'tcp','claimed','internetdb')")
        self.host("198.18.0.8", up=0, port_scanned_at=db.iso())
        self.host("198.18.0.9")
        d = self.http.get("/api/easm/explore/hosts", params={"live": "all", "facets": "active,ips"}).json()
        self.assertEqual({r["ip"] for r in d["rows"]}, {"198.18.0.8", "198.18.0.9"})
        self.assertEqual((d["total"], d["total_all"], sum(x["n"] for x in d["facets"]["active"])), (2, 2, 2))
        self.assertEqual({x["value"] for x in d["facets"]["ips"]}, {"198.18.0.8", "198.18.0.9"})
        self.assertNotIn("198.18.0.7", self.http.get("/api/easm/explore/hosts", params={"live": "all", "format": "csv"}).text)
        self.assertNotIn("198.18.0.7", {r["ip"] for r in self.silent()})
        r = self.one("a.example.com")
        self.assertEqual((r["scanned"], r["note"], ui_domains.SCANNED[r["scanned"]]), ("no", "", "Not port-scanned"))
        # a scan of just that name: nothing open, so it is an asset without active ports now
        scanner.keep_silent_host(db.get_conn(), [("198.18.0.7", self.tid, "a.example.com")])
        self.assertEqual(self.http.get("/api/easm/explore/hosts?live=all").json()["total"], 3)
        self.assertEqual(self.one("a.example.com")["scanned"], "silent")

    def test_a_failed_sweep_or_a_newer_address_does_not_count_as_scanned(self):
        self.scanned()
        self.x("INSERT INTO dns_records(target_id,host,type,value,first_seen,last_seen) VALUES (?,'example.com','A','192.0.2.11','2099-01-01T00:00:00Z',?)", self.tid, db.iso())
        self.assertEqual([r["ip"] for r in self.silent()], ["192.0.2.10"])
        self.x("UPDATE scans SET message='Baseline captured · DEGRADED: discovery failed (nmap: x)'")
        self.assertEqual(self.silent(), [])

    def backfill(self):
        self.x("DELETE FROM settings WHERE key=?", db._PORT_SCANNED_MARK)
        db.init_db()
        return {r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE port_scanned_at IS NOT NULL")}

    def test_the_upgrade_marks_only_addresses_with_proof_of_a_port_scan(self):
        self.scanned()
        sub, own, live, was, picked, cmd, rng = ("198.18.0.7", "192.0.2.10", "198.18.0.1", "198.18.0.2", "198.18.0.3", "198.18.0.4", "198.18.5.9")
        self.seed("198.18.5.0/24")
        self.seed("198.18.6.0/24")          # never scanned
        self.x("INSERT INTO scans(target_id,kind,status,finished_at,asset_ips) SELECT id,'fast','ok',?,'[]' FROM targets WHERE value='198.18.5.0/24'", db.iso())
        self.x("INSERT INTO scans(target_id,kind,status,finished_at,asset_ips) VALUES (?,'full','ok',?,?)", self.tid, db.iso(), json.dumps([picked]))
        self.x("INSERT INTO scans(target_id,kind,status,finished_at,asset_ips) VALUES (?,'full','cancelled',?,'[\"198.18.0.5\"]')", self.tid, db.iso())
        self.x("INSERT INTO scans(target_id,kind,status,finished_at,asset_ips) VALUES (?,'passive','ok',?,'[\"198.18.0.6\"]')", self.tid, db.iso())
        for ip in (sub, own, was, picked, cmd, rng, "198.18.0.5", "198.18.0.6", "198.18.0.10", "198.18.0.11", "198.18.0.12", "198.18.0.13", "198.18.6.9", "2001:db8::1", "2001:db8::2"):
            self.host(ip, up=0, ip_num=db.ip_to_num(ip))
        self.host(live)
        self.x("INSERT INTO ports(ip,port,proto,state,source) VALUES (?,80,'tcp','closed','internetdb+nmap')", was)
        self.x("INSERT INTO ports(ip,port,proto,state,source) VALUES (?,80,'tcp','claimed','internetdb')", sub)
        self.x("INSERT INTO dns_records(target_id,host,type,value,first_seen,last_seen) VALUES (?,'example.com','AAAA','2001:db8::2',?,?)", self.tid, db.iso(), db.iso())

        def ran(tool, command, code=0, stop=0):
            self.x("INSERT INTO scan_artifacts(tool,command,exit_code,timed_out,cancelled,created_at) VALUES (?,?,?,?,0,?)", tool, command, code, stop, db.iso())
        ran("nmap", f"nmap -sT -n -Pn -p- --exclude 198.18.0.10 {cmd} 198.18.99.1")
        ran("nmap", "nmap -6 -sT -Pn -p 80 2001:db8::1")
        ran("nmap", "nmap -sn 198.18.0.11")
        ran("nmap", "nmap -sU -p 53 198.18.0.11")
        ran("nmap", "nmap -sT -p- 198.18.0.12", stop=1)
        ran("curl", "curl https://198.18.0.13")
        self.assertEqual(self.backfill(), {own, live, was, picked, cmd, rng, "2001:db8::1"})
        # once: a later start does not guess again, and a second run keeps the dates
        self.x("UPDATE hosts SET port_scanned_at='2020-01-01T00:00:00Z' WHERE ip=?", own)
        self.host("198.18.5.10", up=0, ip_num=db.ip_to_num("198.18.5.10"))
        db.init_db()
        self.assertIsNone(db.one("SELECT port_scanned_at a FROM hosts WHERE ip='198.18.5.10'")["a"])
        self.assertIn("198.18.5.10", self.backfill())
        self.assertEqual(db.one("SELECT port_scanned_at a FROM hosts WHERE ip=?", (own,))["a"], "2020-01-01T00:00:00Z")

    def test_a_database_without_the_column_is_upgraded(self):
        self.scanned()
        self.host("192.0.2.10", up=0)
        self.host("198.18.0.7", up=0)
        self.x("ALTER TABLE hosts DROP COLUMN port_scanned_at")
        db.init_db()
        self.assertEqual([r["ip"] for r in db.rows("SELECT ip FROM hosts WHERE port_scanned_at IS NOT NULL")], ["192.0.2.10"])

    def test_not_shown_before_a_port_scan_or_when_live(self):
        self.scanned("passive")
        self.assertEqual(self.silent(), [])
        self.x("UPDATE scans SET kind='full'")
        self.host("192.0.2.10")
        self.assertEqual(self.silent(), [])


class DnsTests(unittest.TestCase):
    def test_names_without_an_answer_are_asked_again_and_ipv6_counts(self):
        names = [f"h{i}.example.com" for i in range(30)]
        first = "\n".join(json.dumps({"host": n, "a": ["198.18.0.1"]}) for n in names[:20])
        second = json.dumps({"host": names[25], "aaaa": ["2001:db8::1"]})
        with mock.patch.object(enrich, "_run", side_effect=[first, second]) as run:
            recs = enrich._dnsx_records("dnsx", names, {}, lambda m: None)
        self.assertEqual(set(run.call_args_list[1].kwargs["stdin"].split()), set(names[20:]))
        self.assertTrue(run.call_args_list[0].kwargs["partial"])      # answers printed before a time limit are kept
        self.assertEqual({(r["type"], r["value"]) for r in recs if r["host"] == names[25]}, {("AAAA", "2001:db8::1")})

    def test_resolver_answers(self):
        with mock.patch.object(ui_domains, "offline", return_value=False), mock.patch.object(socket, "getaddrinfo") as g:
            g.return_value = [(2, 1, 6, "", ("198.18.0.1", 0))]
            self.assertEqual(ui_domains._resolve("a.example.com"), ["198.18.0.1"])
            g.side_effect = socket.gaierror(socket.EAI_NONAME, "no")
            self.assertEqual(ui_domains._resolve("a.example.com"), [])
            g.side_effect = socket.gaierror(socket.EAI_AGAIN, "later")
            self.assertIsNone(ui_domains._resolve("a.example.com"))


if __name__ == "__main__":
    unittest.main()
