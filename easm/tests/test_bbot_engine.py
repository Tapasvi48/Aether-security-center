"""BBOT engine tests: parse a recorded BBOT 3.0.2 `--json` run (passive subdomain-enum against scanme.nmap.org,
tests/fixtures/bbot_scanme_passive.jsonl) plus synthetic active-module events. No BBOT binary or network needed:
    python -m unittest easm.tests.test_bbot_engine"""
import glob
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from easm import bbot_engine, cdnranges, db, evidence, scanner
from easm.tests import test_scan_pipeline as tsp

setUpModule = tsp.setUpModule
tearDownModule = tsp.tearDownModule

FIX = os.path.join(os.path.dirname(__file__), "fixtures", "bbot_scanme_passive.jsonl")
SEED_IP = "45.33.32.156"


def _recorded():
    with open(FIX, encoding="utf-8") as fh:
        return fh.read().splitlines()


def _ev(etype, data=None, data_json=None, module="", dist=0, host="", resolved=(), port=None, tags=(), **kw):
    e = {"type": etype, "id": f"{etype}:x", "scope_distance": dist, "module": module, "tags": list(tags),
         "resolved_hosts": list(resolved)}
    if data is not None:
        e["data"] = data
    if data_json is not None:
        e["data_json"] = data_json
    if host:
        e["host"] = host
    if port is not None:
        e["port"] = port
    e.update(kw)
    return json.dumps(e)


class EvidenceTokenTests(unittest.TestCase):
    def test_passive_module_is_passive(self):
        self.assertEqual(evidence.bbot_token("shodan_idb"), "bbot")
        self.assertEqual(evidence.classify("bbot"), "passive")

    def test_unknown_module_is_never_claimed_active(self):
        self.assertEqual(evidence.bbot_token("some_future_module"), "bbot")
        self.assertEqual(evidence.bbot_token(""), "bbot")

    def test_active_probe_is_active(self):
        self.assertEqual(evidence.bbot_token("http"), "bbot_active")
        self.assertEqual(evidence.classify("bbot_active"), "active")

    def test_portscan_is_discovery_only(self):
        self.assertEqual(evidence.bbot_token("portscan"), "bbot_portscan")
        self.assertEqual(evidence.classify("bbot_portscan"), "unverified")
        self.assertEqual(scanner._port_state("bbot_portscan"), "unverified")
        self.assertEqual(scanner._port_state("bbot"), "claimed")
        self.assertEqual(scanner._port_state("bbot_portscan+nmap"), "open")


class RecordedRunTests(unittest.TestCase):
    """The recorded passive run: Shodan-derived ports/CPEs/CVEs, the seed's DNS records, an ASN one hop out."""

    @classmethod
    def setUpClass(cls):
        cls.p = bbot_engine.parse_events(_recorded())

    def test_seed_dns_name_and_addresses(self):
        self.assertIn("scanme.nmap.org", self.p["subdomains"])
        self.assertIn(SEED_IP, self.p["subdomains"]["scanme.nmap.org"]["ips"])
        self.assertIn({"host": "scanme.nmap.org", "type": "A", "value": SEED_IP}, self.p["dns"])

    def test_open_ports_are_passive_claims(self):
        ports = {port: v for (host, port), v in self.p["ports"].items() if host == "scanme.nmap.org"}
        self.assertEqual(set(ports), {22, 80, 123, 31337})
        for v in ports.values():
            self.assertEqual(v["tokens"], ["bbot"])   # shodan_idb: a database claim, not our measurement

    def test_records_map_to_seed_ip_only(self):
        recs, skipped = bbot_engine.to_records(self.p, in_seed=lambda ip: ip == SEED_IP)
        self.assertEqual(set(recs), {SEED_IP})
        self.assertIn("2600:3c01::f03c:91ff:fe18:bb2f", skipped)  # resolved but not inside the seed
        r = recs[SEED_IP]
        self.assertEqual(r["hostname"], "scanme.nmap.org")
        self.assertEqual({p["port"] for p in r["ports"]}, {22, 80, 123, 31337})
        self.assertTrue(all(scanner._port_state(p["source"]) == "claimed" for p in r["ports"]))
        self.assertEqual(r["web"], [])   # no web record is invented from passive data

    def test_shodan_cve_listing_becves_stay_unrated(self):
        cves = [v for v in self.p["vulns"] if v["vuln_id"].startswith("CVE-")]
        self.assertGreater(len(cves), 10)
        top = next(v for v in cves if v["vuln_id"] == "CVE-2017-3167")
        # a passive database never touched the host, so it cannot rate THIS host: the claim is stored unrated, with
        # the database's own numbers kept as information rather than as the finding's severity
        self.assertEqual(top["severity"], "unknown")
        self.assertEqual(top["cvss"], 0.0)
        self.assertEqual(top["category"], "Known CVE (passive intel)")
        self.assertEqual(top["info"]["database_severity"], "critical")
        self.assertAlmostEqual(top["info"]["database_cvss"], 9.8)
        self.assertEqual(evidence.classify(top["token"]), "passive")

    def test_asn_labels_address_but_is_not_an_asset(self):
        asn = [ip for ip, r in self.p["ips"].items() if r.get("asn")]
        self.assertTrue(asn)
        self.assertEqual(self.p["ips"][asn[0]]["asn"], "AS63949")
        self.assertNotIn("AS63949", self.p["subdomains"])

    def test_technologies_kept_as_events(self):
        techs = {t["technology"] for t in self.p["tech"]}
        self.assertIn("cpe:/a:apache:http_server:2.4.7", techs)
        self.assertTrue(any(e["type"] == "TECHNOLOGY" for e in self.p["events"]))


class SyntheticActiveTests(unittest.TestCase):
    def setUp(self):
        lines = [
            _ev("DNS_NAME", "www.example.com", module="crt", host="www.example.com", resolved=["203.0.113.5"],
                dns_children={"A": ["203.0.113.5"], "CNAME": ["edge.cdn.example.net"]}),
            _ev("DNS_NAME", "evil.other.net", module="crt", dist=1, host="evil.other.net"),   # out of scope
            _ev("OPEN_TCP_PORT", "www.example.com:443", module="portscan", host="www.example.com", port=443,
                resolved=["203.0.113.5"]),
            _ev("PROTOCOL", data_json={"host": "www.example.com", "port": 443, "protocol": "HTTPS"},
                module="fingerprintx", host="www.example.com"),
            _ev("URL", "https://www.example.com/", module="http", host="www.example.com",
                resolved=["203.0.113.5"], tags=["status-200", "cdn-cloudflare"]),
            _ev("TECHNOLOGY", data_json={"host": "www.example.com", "technology": "nginx",
                                         "url": "https://www.example.com/"}, module="http", host="www.example.com"),
            _ev("VULNERABILITY", data_json={"host": "www.example.com", "severity": "HIGH",
                                            "description": "Exposed .git directory", "url": "https://www.example.com/.git/"},
                module="git", host="www.example.com"),
            _ev("FINDING", data_json={"host": "www.example.com", "description": "Login page found"},
                module="hunt", host="www.example.com"),
            _ev("EMAIL_ADDRESS", "Admin@Example.com", module="emailformat"),
            _ev("STORAGE_BUCKET", data_json={"name": "example-assets", "url": "https://example-assets.s3.amazonaws.com"},
                module="bucket_amazon", host="example-assets.s3.amazonaws.com"),
            _ev("URL_UNVERIFIED", "https://www.example.com/old", module="wayback"),
            "not json at all",
        ]
        self.p = bbot_engine.parse_events(lines)

    def test_out_of_scope_dropped(self):
        self.assertNotIn("evil.other.net", self.p["subdomains"])
        self.assertEqual(self.p["out_of_scope"], 1)
        self.assertEqual(self.p["unverified_urls"], 1)

    def test_active_port_web_and_vulns(self):
        recs, _ = bbot_engine.to_records(self.p, in_seed=lambda ip: ip == "203.0.113.5")
        r = recs["203.0.113.5"]
        port = r["ports"][0]
        self.assertEqual((port["port"], port["service"]), (443, "https"))
        self.assertEqual(scanner._port_state(port["source"]), "open")   # portscan + fingerprintx measured it
        w = r["web"][0]
        self.assertEqual((w["port"], w["scheme"], w["status"], w["cdn"], w["tech"]), (443, "https", 200, "cloudflare", ["nginx"]))
        self.assertEqual(evidence.classify(w["source"]), "active")
        sev = {v["name"]: v["severity"] for v in r["vulns"]}
        self.assertEqual(sev["Exposed .git directory"], "high")
        self.assertEqual(sev["Login page found"], "info")
        self.assertTrue(all(v["vuln_id"].startswith("bbot-") for v in r["vulns"]))

    def test_exclusions_drop_addresses(self):
        recs, skipped = bbot_engine.to_records(self.p, in_seed=lambda ip: True, excluded=lambda ip: ip == "203.0.113.5")
        self.assertEqual(recs, {})
        self.assertIn("203.0.113.5", skipped)

    def test_emails_dns_and_unmapped_types(self):
        self.assertEqual(self.p["emails"], {"admin@example.com": "emailformat"})
        self.assertIn({"host": "www.example.com", "type": "CNAME", "value": "edge.cdn.example.net"}, self.p["dns"])
        self.assertTrue(any(e["type"] == "STORAGE_BUCKET" and e["evidence"] == "active" for e in self.p["events"]))

    def test_url_event_without_a_url_is_dropped(self):
        # measured on 45.33.32.156: BBOT's http module emitted URL with data=None, which became a web row on port 80
        # with no host and the literal string "None" in the recon table
        p = bbot_engine.parse_events([
            _ev("URL", None, module="http", host="www.example.com", resolved=["203.0.113.5"], tags=["status-200"]),
            _ev("URL", None, data_json={"url": "http://www.example.com/"}, module="http", host="www.example.com",
                resolved=["203.0.113.5"], tags=["status-200"]),
        ])
        self.assertEqual([("www.example.com", 80)], list(p["web"]))     # the URL-less event was dropped, this one kept
        self.assertEqual(p["web"][("www.example.com", 80)]["url"], "http://www.example.com/")
        self.assertTrue(all(e["data"] != "None" for e in p["events"]))


class CommandTests(unittest.TestCase):
    def test_passive_by_default(self):
        cmd = bbot_engine.build_cmd("scanme.nmap.org", {}, False, "/tmp/o", "n")
        self.assertIn("-rf", cmd)
        self.assertEqual(cmd[cmd.index("-rf") + 1], "passive")
        self.assertEqual(cmd[cmd.index("-p") + 1], "subdomain-enum")
        self.assertIn("--json", cmd)
        self.assertIn("portscan", cmd[cmd.index("-em"):])

    def test_active_only_when_allowed(self):
        cmd = bbot_engine.build_cmd("scanme.nmap.org", {"bbot_preset": "web"}, True, "/tmp/o", "n")
        self.assertNotIn("-rf", cmd)

    def test_curated_profile_passive_when_active_is_off(self):
        cmd = bbot_engine.build_cmd("x.com", {"bbot_preset": "aether-free"}, False, "/o", "n")
        self.assertNotIn("-p", cmd)                       # the curated profile is a module list, not a BBOT preset
        mods = cmd[cmd.index("-m") + 1:cmd.index("-ef")]
        self.assertIn("azure_tenant", mods)
        self.assertNotIn("baddns", mods)                  # active modules are not even requested without bbot_active
        self.assertEqual(cmd[cmd.index("-rf") + 1], "passive")
        ef = cmd[cmd.index("-ef") + 1:]
        self.assertEqual(cmd.count("-ef"), 1)             # one flag: a second -ef would replace the first
        for flag in ("invasive", "loud", "active"):
            self.assertIn(flag, ef)

    def test_curated_profile_adds_safe_active_modules_when_allowed(self):
        # the covering engines are switched off here, or their modules would be dropped as duplicates (see
        # test_modules_covered_by_an_enabled_engine_are_dropped)
        s = {"bbot_preset": "aether-free", "takeover_enabled": "0", "tlsx_enabled": "0", "sslscan_enabled": "0",
             "testssl_enabled": "0"}
        cmd = bbot_engine.build_cmd("x.com", s, True, "/o", "n")
        self.assertNotIn("-rf", cmd)
        mods = cmd[cmd.index("-m") + 1:cmd.index("-ef")]
        self.assertIn("baddns", mods)
        self.assertIn("badsecrets", mods)
        ef = cmd[cmd.index("-ef") + 1:]
        self.assertIn("invasive", ef)
        self.assertIn("loud", ef)
        self.assertNotIn("active", ef)
        for never in ("lightfuzz", "legba", "medusa", "dnsbrute", "portscan", "nuclei"):
            self.assertNotIn(never, mods)

    def test_modules_covered_by_an_enabled_engine_are_dropped(self):
        kept, dropped = bbot_engine.extra_modules({"bbot_preset": "aether-free"}, allow_active=True)
        for dup in ("crt_db", "myssl", "sslcert", "baddns", "baddns_direct", "baddns_zone"):
            self.assertIn(dup, dropped)                    # crt.sh / subfinder, the TLS engines, the takeover check
            self.assertNotIn(dup, kept)
        for extra in ("subdomaincenter", "azure_tenant", "badsecrets", "google_playstore"):
            self.assertIn(extra, kept)                     # nothing else in the pipeline produces these
        self.assertIn("crt.sh / subfinder", dropped["crt_db"])

    def test_a_module_comes_back_when_its_covering_engine_is_off(self):
        off = {"subfinder_enabled": "0", "amass_enabled": "0", "passive_sources": "internetdb"}
        _kept, dropped = bbot_engine.extra_modules(off, allow_active=False)
        self.assertNotIn("crt_db", dropped)                # nobody else queries certificate transparency now
        kept2, dropped2 = bbot_engine.extra_modules({**off, "passive_sources": "internetdb,crtsh"}, False)
        self.assertIn("crt_db", dropped2)
        self.assertNotIn("crt_db", kept2)

    def test_a_user_module_is_never_dropped_as_a_duplicate(self):
        cmd = bbot_engine.build_cmd("x.com", {"bbot_preset": "aether-free", "bbot_modules": "crt_db"}, False, "/o", "n")
        self.assertIn("crt_db", cmd)                        # an explicit request beats the overlap rule

    def test_preset_paths_and_flags_rejected(self):
        cmd = bbot_engine.build_cmd("x.com", {"bbot_preset": "../../etc/evil.yml,--force,subdomain-enum"}, False, "/o", "n")
        i = cmd.index("-p")
        self.assertEqual(cmd[i + 1], "subdomain-enum")
        self.assertNotIn("--force", cmd)

    def test_blacklist_from_exclusions(self):
        ex = scanner.Exclusions({"scan_exclusions": "10.0.0.0/30, 10.0.1.1-10.0.1.2"}, attributed=["198.51.100.7"])
        bl = bbot_engine.blacklist(ex, ["partner.example.com"])
        self.assertIn("10.0.0.0/30", bl)
        self.assertIn("10.0.1.1/32", bl)
        self.assertIn("198.51.100.7", bl)
        self.assertIn("partner.example.com", bl)
        cmd = bbot_engine.build_cmd("x.com", {}, False, "/o", "n", bl)
        self.assertIn("-b", cmd)

    def test_eligibility(self):
        self.assertEqual(bbot_engine.eligible({"value": "scanme.nmap.org"})[0], "scanme.nmap.org")
        # measured on 45.33.32.156: 23 s of BBOT returned 1 port, 1 web record and 4 events, all already known —
        # its sources are keyed by domain name, so an address seed is pure cost
        self.assertIsNone(bbot_engine.eligible({"value": SEED_IP})[0])
        self.assertIn("domain name", bbot_engine.eligible({"value": SEED_IP})[1])
        self.assertIsNone(bbot_engine.eligible({"value": "10.0.0.0/16"})[0])
        self.assertIsNone(bbot_engine.eligible({"value": "10.0.0.1-10.0.0.9"})[0])


class PipelineStepTests(tsp.DBTestCase):
    """What the scan does with one BBOT run: a budget cut is a note, a broken engine is a degradation, and an
    address seed never reaches BBOT at all. run_seed is stubbed — no BBOT binary, no network."""

    def setUp(self):
        super().setUp()
        self.p = [mock.patch.object(bbot_engine, "exe", return_value="/opt/bbot/bin/bbot"),
                  mock.patch.object(bbot_engine, "attributed_out_hosts", return_value=[])]
        for p in self.p:
            p.start()

    def tearDown(self):
        for p in self.p:
            p.stop()
        super().tearDown()

    def _step(self, value, s=None, run_seed=None):
        tid = self.add_target(value, authorized=1)
        kind = db.parse_scope(value)[0]
        by_target = {tid: ({"value": value, "kind": kind, "authorized": 1}, [])}
        s = s or dict(self.s, bbot_preset="aether-free")
        if run_seed is None:
            def run_seed(*a, **kw):
                return bbot_engine.parse_events([]), "", 0, []
        with mock.patch.object(bbot_engine, "run_seed", side_effect=run_seed):
            return bbot_engine.pipeline_step(by_target, s, None, 1, lambda ip: tid,
                                             lambda ip, r: None, lambda ip, partial=False: None,
                                             lambda t, f, sc=None: 0)

    def test_budget_cut_is_a_note_not_a_degradation(self):
        def timed_out(*a, **kw):
            return bbot_engine.parse_events([]), "bbot reached its 15 min limit", 900, []
        notes, ran, errors = self._step("example.com", run_seed=timed_out)
        self.assertEqual(errors, [], "a budget cut must not make the scan DEGRADED")
        self.assertEqual(notes[0], "BBOT reached its 15 min limit on example.com; kept 0 results")
        self.assertIn("bbot", ran)          # it did answer, with what it got round to
        self.assertIsNone(db.one("SELECT 1 FROM scan_engine_failures WHERE engine='bbot'"))

    def test_a_broken_engine_still_degrades(self):
        def boom(*a, **kw):
            return bbot_engine.parse_events([]), "bbot exited 1: no such option", 0, []
        notes, ran, errors = self._step("example.com", run_seed=boom)
        self.assertTrue(errors and "bbot exited" in errors[0])
        self.assertNotIn("bbot", ran)
        self.assertEqual(db.one("SELECT status FROM scan_engine_failures WHERE engine='bbot'")["status"], "failed")

    def test_an_address_seed_is_skipped_before_any_run(self):
        seen = []

        def spy(*a, **kw):
            seen.append(a)
            return bbot_engine.parse_events([]), "", 0, []
        notes, _ran, errors = self._step(SEED_IP, run_seed=spy)
        self.assertEqual(seen, [], "BBOT ran on an address seed")
        self.assertIn("BBOT skipped", " | ".join(notes))
        self.assertEqual(errors, [])

    def test_the_drop_is_reported_to_the_scan(self):
        s = dict(self.s, bbot_preset="aether-free", passive_sources="crtsh,internetdb")
        notes, _ran, _err = self._step("example.com", s=s)
        joined = " | ".join(notes)
        self.assertIn("BBOT modules not run, already covered", joined)
        for m in ("crt_db", "myssl"):        # the two crt.sh mirrors in the passive profile
            self.assertIn(m, joined)
        self.assertNotIn("baddns", joined)   # an active module is not "dropped" when passive-only never asked for it
        keep, dropped = bbot_engine.extra_modules(s)
        self.assertIn("azure_tenant", keep)
        self.assertIn("crt_db", dropped)


class SafeSettingsTests(unittest.TestCase):
    def test_old_settings_cannot_switch_on_active_or_extra_modules(self):
        s = bbot_engine.safe_settings({"bbot_active": "1", "bbot_preset": "kitchen-sink", "bbot_modules": "portscan", "bbot_timeout": "60"})
        self.assertEqual((s["bbot_active"], s["bbot_preset"], s["bbot_modules"], s["bbot_timeout"]), ("0", "aether-free", "", "60"))
        cmd = bbot_engine.build_cmd("example.com", s, False, "/tmp/x", "n")
        self.assertNotIn("kitchen-sink", cmd)
        self.assertIn("passive", cmd[cmd.index("-rf") + 1])


class EmptyRunTests(unittest.TestCase):
    def test_a_run_that_never_started_is_an_error_not_an_empty_result(self):
        proc = mock.Mock(returncode=0, stdout="", stderr='\x1b[1m[ERRR]\x1b[0m Could not find module "x"\n')
        _p, err, _b, _c = bbot_engine.run_seed("example.com", {}, False, runner=lambda *a: proc)
        self.assertIn('Could not find module "x"', err)
        proc.stderr = ""
        self.assertIn("no output", bbot_engine.run_seed("example.com", {}, False, runner=lambda *a: proc)[1])


# ------------------------------------------------------------------ a real child process that behaves like BBOT: writes
# JSON lines slowly, never ends by itself, and starts a child of its own
FAKE = """#!{py}
import json, os, subprocess, sys, time
a = sys.argv
out = os.path.join(a[a.index("-o") + 1], a[a.index("-n") + 1])
os.makedirs(out)
kid = subprocess.Popen(["sleep", "300"])
open({pids!r}, "w").write(str(os.getpid()) + " " + str(kid.pid))
with open(os.path.join(out, "output.json"), "w") as f:
    for i in range({n}):
        f.write(json.dumps({{"type": "EMAIL_ADDRESS", "data": "user%d@example.com" % i, "scope_distance": 0, "host": "example.com", "module": "m"}}) + "\\n")
        f.write(json.dumps({{"type": "DNS_NAME", "data": "h%d.example.com" % i, "scope_distance": 0, "host": "h%d.example.com" % i, "module": "m"}}) + "\\n")
        f.flush()
        time.sleep(0.1)
    time.sleep({after})
kid.kill()
"""


def _alive(pid):
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a zombie not yet reaped by launchd / init is gone for this purpose
    return "Z" not in subprocess.run(["ps", "-o", "stat=", "-p", str(pid)], capture_output=True, text=True).stdout


class LiveRunTests(tsp.DBTestCase):
    """Time limit, partial results, cancel and leftovers, with a real process."""
    N = 5

    def setUp(self):
        super().setUp()
        from easm import egress
        from easm.tests.test_bbot_clean import fake_install
        self.venv, self.exe, pkg = fake_install()
        self.addCleanup(shutil.rmtree, self.venv, True)
        egress.clean_bbot(pkg)
        self.pids = os.path.join(self.venv, "pids")
        self.fake(after=300)
        for p in (mock.patch.object(bbot_engine, "exe", return_value=self.exe),
                  mock.patch.object(bbot_engine, "attributed_out_hosts", return_value=[]),
                  mock.patch.object(bbot_engine, "PARTIAL_SECONDS", 0.2)):
            p.start()
            self.addCleanup(p.stop)
        tmp = tempfile.mkdtemp()          # its own temp folder: other test runs on this machine use the shared one
        self.addCleanup(shutil.rmtree, tmp, True)
        p = mock.patch.object(tempfile, "tempdir", tmp)
        p.start()
        self.addCleanup(p.stop)
        bbot_engine.ensure_schema()
        self.tid = self.add_target("example.com")

    def fake(self, after):
        with open(self.exe, "w") as fh:
            fh.write(FAKE.format(py=sys.executable, pids=self.pids, n=self.N, after=after))
        os.chmod(self.exe, 0o755)

    def step(self, limit="60", cancel=None):
        return bbot_engine.pipeline_step(
            {self.tid: ({"value": "example.com", "kind": "host"}, [])}, dict(self.s, bbot_timeout=limit), None, 7,
            lambda ip: self.tid, lambda ip, r: None, lambda ip, partial=False: None,
            scanner._store_subdomains, runner=scanner._run_bbot, cancel_event=cancel)

    def assertNothingLeft(self):
        for pid in map(int, open(self.pids).read().split()):
            for _ in range(20):
                if not _alive(pid):
                    break
                time.sleep(0.1)
            self.assertFalse(_alive(pid), "a BBOT process was left behind")
        self.assertEqual(glob.glob(os.path.join(tempfile.gettempdir(), "aether-bbot-*", "aether_example_com_*")), [])

    def test_the_limit_keeps_what_was_found_and_leaves_no_process(self):
        with mock.patch.object(bbot_engine, "TIMEOUT_MIN", 1):
            notes, ran, errors = self.step(limit="2")
        self.assertEqual(notes[0], "BBOT reached its 2 s limit on example.com; kept 10 results")
        self.assertEqual((errors, "bbot" in ran), ([], True))
        self.assertNothingLeft()
        # stored about eight times while it ran and once at the end: still one row for each thing found
        self.assertEqual(db.one("SELECT COUNT(*) n FROM bbot_events")["n"], 10)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM identities")["n"], 5)
        self.assertEqual(db.one("SELECT COUNT(*) n FROM subdomains")["n"], 5)
        run = db.one("SELECT status, found, limit_s, scan_id FROM bbot_runs")
        self.assertEqual(run, {"status": "limit", "found": 10, "limit_s": 2, "scan_id": 7})

    def test_results_are_stored_while_it_runs_and_cancel_stops_it(self):
        cancel, out = threading.Event(), {}

        def run():
            try:
                self.step(cancel=cancel)
            except scanner.ScanCancelled as e:
                out["cancelled"] = e
        t = threading.Thread(target=run)
        t.start()
        for _ in range(150):
            if (db.one("SELECT found FROM bbot_runs") or {}).get("found") == 10:
                break
            time.sleep(0.1)
        self.assertTrue(t.is_alive())
        self.assertEqual(db.one("SELECT COUNT(*) n FROM identities")["n"], self.N)
        self.assertEqual(db.one("SELECT status, found FROM bbot_runs"), {"status": "running", "found": 10})
        t0 = time.monotonic()
        cancel.set()
        t.join(15)
        self.assertFalse(t.is_alive())
        self.assertLess(time.monotonic() - t0, 8)
        self.assertIn("cancelled", out)
        self.assertNothingLeft()
        self.assertEqual(db.one("SELECT status FROM bbot_runs")["status"], "stopped")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM bbot_events")["n"], 10)   # what was stored stays

    def _worker(self, during, mode="full"):
        """A whole scan of example.com with BBOT on and no other source; `during(job)` runs inside port discovery."""
        from easm import policy
        pol = dict(policy.PROFILES["standard"], passive=[], bbot=True, nuclei=False, udp=False, katana=False, mirror=False,
                   screenshots=False, web=[], identity=False)
        job = scanner._new_job("t", mode, self.tid)

        def disc(value, profile, s, phase, cancel_event=None, **kw):
            during(job)
            return {"192.0.2.10": {80: {"masscan"}}}, []

        def nmap(ips, *a, **kw):
            return {"192.0.2.10": {"ports": [self.port("192.0.2.10", 80)], "vulns": []}}
        with mock.patch.object(policy, "run_settings", side_effect=lambda st, *a, **k: policy.effective_settings(st, pol)), \
             mock.patch.object(scanner, "have", side_effect=lambda t: t == "nmap"), \
             mock.patch.object(scanner, "_fast_discover", side_effect=disc), \
             mock.patch.object(scanner, "_nmap_detail", side_effect=nmap), \
             mock.patch.object(scanner, "cdn_classify", return_value={}), \
             mock.patch.object(scanner.sources, "tool_exe", return_value=None), \
             mock.patch.object(scanner.enrich, "enrich_host", return_value={"ports": [], "vulns": [], "web": [], "failed": set()}), \
             mock.patch.object(scanner, "cached_call", return_value={}), \
             mock.patch.object(cdnranges, "maybe_refresh"), \
             mock.patch("socket.getaddrinfo", return_value=[(2, 1, 6, "", ("192.0.2.10", 0))]), \
             mock.patch("socket.gethostbyname_ex", return_value=("example.com", [], ["192.0.2.10"])), \
             mock.patch("socket.gethostbyaddr", side_effect=OSError), \
             mock.patch("socket.socket.connect", side_effect=OSError("no network in tests")), \
             mock.patch.object(bbot_engine, "TIMEOUT_MIN", 1):
            self.c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES ('bbot_timeout', '4')")
            if mode != "full":   # such a run has no profile: it follows the settings themselves
                for k, val in (("bbot_enabled", "1"), ("passive_sources", ""), ("subfinder_enabled", "0"), ("dnsx_enabled", "0"),
                               ("takeover_enabled", "0"), ("gau_enabled", "0"), ("findomain_enabled", "0")):
                    self.c.execute("INSERT OR REPLACE INTO settings(key, value) VALUES (?,?)", (k, val))
            scanner._worker(job, self.tid, None, "manual", mode, [], False, "ondemand" if mode == "full" else None)
        return job, db.one("SELECT * FROM scans ORDER BY id DESC LIMIT 1")

    def test_the_port_stage_runs_beside_bbot_and_the_scan_waits_for_its_results(self):
        seen = {}

        def during(_job):
            for _ in range(50):      # BBOT is already running when the ports are swept
                if os.path.exists(self.pids) and db.one("SELECT 1 FROM bbot_runs WHERE status='running'"):
                    seen["beside"] = True
                    return
                time.sleep(0.05)
        _job, scan = self._worker(during)
        self.assertTrue(seen.get("beside"), "port discovery waited for BBOT")
        self.assertEqual(scan["status"], "ok", scan)
        self.assertIn("BBOT reached its 4 s limit on example.com; kept 10 results", scan["message"] or "")
        self.assertNotIn("DEGRADED", scan["message"] or "")
        self.assertEqual(db.one("SELECT COUNT(*) n FROM subdomains WHERE source LIKE '%bbot%'")["n"], 5)
        self.assertEqual(self.changes("new-subdomain"), 0, "the names of a seed's first scan are its baseline")
        self.assertEqual(db.one("SELECT state FROM ports WHERE ip='192.0.2.10' AND port=80")["state"], "open")
        # the command log shows a finished command that says why it stopped, not a failure
        arts = [a for a in db.rows("SELECT * FROM scan_artifacts") if "bbot" in str(a["command"]).lower()]
        self.assertEqual([(a["exit_code"], a["timed_out"]) for a in arts], [(0, 0)])
        self.assertIn("Stopped at its time limit", arts[0]["output"])
        self.assertNothingLeft()

    def test_a_passive_scan_waits_for_bbot_and_new_names_are_reported_once(self):
        self.c.execute("INSERT INTO subdomains(target_id, host, ips, source, first_seen, last_seen) VALUES (?,'old.example.com','','x',?,?)",
                       (self.tid, db.iso(), db.iso()))
        _job, scan = self._worker(lambda job: None, mode="passive")
        self.assertEqual(scan["status"], "ok", scan)
        self.assertIn("kept 10 results", scan["message"])
        self.assertEqual(db.one("SELECT status FROM bbot_runs")["status"], "limit")
        self.assertEqual(self.changes("new-subdomain"), 5, "stored many times, each new name is one change")
        self.assertNothingLeft()

    def test_a_scan_that_fails_or_is_cancelled_leaves_no_bbot(self):
        def wait_started():
            for _ in range(100):
                if os.path.exists(self.pids) and len(open(self.pids).read().split()) == 2:
                    return
                time.sleep(0.05)

        def boom(_job):
            wait_started()
            raise RuntimeError("sweep broke")
        job, _scan = self._worker(boom)
        self.assertFalse(job["running"])
        self.assertNothingLeft()
        os.remove(self.pids)

        def cancel(job):
            wait_started()
            job["cancel_event"].set()
        job, scan = self._worker(cancel)
        self.assertFalse(job["running"])
        self.assertNotEqual(scan["status"], "ok")
        self.assertNothingLeft()


class LimitTests(tsp.DBTestCase):
    def test_only_the_time_limit_passes_and_is_clamped(self):
        for raw, want in (("900", "900"), ("999999", "3600"), ("1", "10"), ("x", "900"), ("", "900"), (None, "900")):
            e = bbot_engine.safe_settings({"bbot_timeout": raw, "bbot_active": "1", "bbot_preset": "kitchen-sink",
                                           "bbot_modules": "nuclei", "bbot_exclude_modules": "x"})
            self.assertEqual(e["bbot_timeout"], want)
            self.assertEqual((e["bbot_active"], e["bbot_modules"], e["bbot_exclude_modules"]), ("0", "", ""))
            self.assertNotEqual(e["bbot_preset"], "kitchen-sink")

    def test_the_old_default_moves_once_and_a_chosen_value_stays(self):
        def value():
            return db.one("SELECT value FROM settings WHERE key='bbot_timeout'")["value"]
        self.assertEqual(value(), "900")
        for before, after in (("180", "900"), ("300", "300")):
            self.c.execute("DELETE FROM settings WHERE key=?", (db._BBOT_LIMIT_MARK,))
            self.c.execute("UPDATE settings SET value=? WHERE key='bbot_timeout'", (before,))
            db.init_db()
            self.assertEqual(value(), after)
        self.c.execute("UPDATE settings SET value='180' WHERE key='bbot_timeout'")
        db.init_db()
        self.assertEqual(value(), "180", "a 180 chosen after the move is the user's own")
        self.assertNotIn(db._BBOT_LIMIT_MARK, db.get_settings())

    def test_a_profile_carries_its_own_limit(self):
        from easm import policy
        base = policy.PROFILES["standard"]
        pol, errs = policy.validate(dict(base, bbot=True, bbot_minutes=30))
        self.assertEqual((errs, pol["bbot_minutes"]), ([], 30))
        self.assertEqual(policy.effective_settings(dict(self.s), pol)["bbot_timeout"], "1800")
        own = policy.effective_settings(dict(self.s, bbot_timeout="420"), dict(pol, bbot_minutes=0))
        self.assertEqual(own["bbot_timeout"], "420")
        for bad in (7, "30", True, -5):
            self.assertTrue(policy.validate(dict(base, bbot_minutes=bad))[1], bad)

    def test_sister_domains_are_kept_for_reading_only(self):
        ev = _ev("DNS_NAME", data="sister.example", module="azure_tenant", dist=1, host="sister.example", tags=["affiliate"], id="DNS_NAME:1")
        other = _ev("DNS_NAME", data="cdn.example", module="dnsresolve", dist=1, host="cdn.example", tags=["affiliate"])
        p = bbot_engine.parse_events([ev, other])
        self.assertEqual([(e["type"], e["data"]) for e in p["events"]], [("SISTER_DOMAIN", "sister.example")])
        self.assertEqual((p["subdomains"], p["hosts"] if "hosts" in p else {}), ({}, {}))


class PageStateTests(tsp.DBTestCase):
    def setUp(self):
        super().setUp()
        bbot_engine.ensure_schema()
        self.on = mock.patch.object(bbot_engine, "_installed", return_value=True)
        self.on.start()
        self.addCleanup(self.on.stop)

    def code(self, bbot=True):
        from easm import policy
        real = policy.for_run
        with mock.patch.object(policy, "for_run", side_effect=lambda *a, **k: dict(real(*a, **k), bbot=bbot)):
            return bbot_engine.page_state()["code"]

    def run_row(self, status, found=0, scan="ok"):
        sid = self.c.execute("INSERT INTO scans(target_id, kind, status, started_at) VALUES (1,'full',?,?)", (scan, db.iso())).lastrowid
        self.c.execute("INSERT INTO bbot_runs(scan_id, target_id, seed, status, limit_s, found, started_at) VALUES (?,1,'example.com',?,900,?,?)",
                       (sid, status, found, db.iso()))

    def test_every_reason(self):
        self.assertEqual(self.code(), "no_seed")
        self.add_target("192.0.2.0/28")
        self.assertEqual(self.code(), "only_ip")
        self.add_target("example.com")
        self.assertEqual(self.code(bbot=False), "off")
        self.assertEqual(bbot_engine.page_state()["profile"], {"key": "", "name": ""}, "no saved profile is in use yet")
        self.assertEqual(self.code(), "not_run")
        with mock.patch.object(bbot_engine, "_installed", return_value=False):
            self.assertEqual(self.code(), "not_installed")
        self.run_row("done")
        self.assertEqual(self.code(), "nothing")
        self.run_row("failed")
        self.assertEqual(self.code(), "failed")
        self.run_row("limit", 63)
        self.assertEqual(self.code(), "found")
        self.run_row("running", scan="interrupted")   # the app restarted during that run
        self.assertEqual(self.code(), "found")
        self.run_row("running", scan="running")
        self.assertEqual(self.code(), "running")


if __name__ == "__main__":
    unittest.main()
