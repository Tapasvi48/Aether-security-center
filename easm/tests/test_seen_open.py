"""A port nmap's sweep saw open and its verify run (90 ports in one burst) then missed: it is asked again on its own, and
its web engines run whatever that second look says. No network: every engine is mocked (test_scan_scope)."""
from unittest import mock

from easm import db, scanner
from easm.tests import test_scan_scope as base

setUpModule, tearDownModule = base.setUpModule, base.tearDownModule
APEX = base.APEX


class SeenOpenPorts(base.ScopeBase):
    def scan(self, second_look, source="nmap"):
        self.asked, self.enriched = [], []

        def sweep(value, *a, **k):
            return {ip: {443: {source}} for ip in str(value).split() if ip == APEX}, source

        def detail(value, ports, profile, s, *a, **k):
            self.asked.append((set(scanner.detail_port_set(ports, s)), k.get("retries")))
            if len(self.asked) == 1 or not second_look:
                return {}
            return {APEX: {"ports": [{"port": 443, "proto": "tcp", "service": "https", "product": "nginx", "source": "nmap"}], "vulns": []}}

        def enrich(ip, rec, *a, **k):
            self.enriched.append((ip, {p["port"] for p in rec["ports"]}))
            return {"ports": [], "vulns": [], "web": [], "failed": set()}
        real = mock.patch.object
        swap = {"_fast_discover": sweep, "_nmap_detail": detail, "enrich_host": enrich}

        def patched(obj, name, *a, **k):   # ScopeBase starts its own mocks: give it these three instead
            return real(obj, name, side_effect=swap[name]) if name in swap else real(obj, name, *a, **k)
        with real(scanner, "RECHECK_WAIT", 0), mock.patch.object(base.mock.patch, "object", patched):
            self.run_scan(self.dom)
        return db.one("SELECT state, service, product FROM ports WHERE ip=? AND port=443", (APEX,))

    def test_the_missed_port_is_asked_again_alone_and_identified(self):
        row = self.scan(True)
        self.assertEqual(len(self.asked), 2)
        self.assertGreater(len(self.asked[0][0]), 50)
        self.assertEqual(self.asked[1], ({443}, 2))
        self.assertEqual((row["state"], row["product"]), ("open", "nginx"))
        self.assertEqual(self.enriched, [(APEX, {443})])

    def test_the_web_engines_still_try_it_when_the_second_look_misses_too(self):
        self.assertEqual(self.scan(False)["state"], "open")
        self.assertEqual(self.enriched, [(APEX, {443})])

    def test_a_masscan_answer_nmap_does_not_see_is_still_dropped(self):
        self.scan(False, source="masscan")
        self.assertEqual(len(self.asked), 1)
        self.assertEqual(self.enriched, [])



class WebToolsBeforeNuclei(base.ScopeBase):
    def test_nuclei_runs_last_and_the_site_is_asked_for_by_its_name(self):
        order, real = [], mock.patch.object

        def enrich(ip, rec, *a, **k):
            order.append(("web", ip, rec.get("scan_name")))
            return {"ports": [], "vulns": [], "web": [], "failed": set()}

        def nuclei(ip, *a, **k):
            order.append(("nuclei", ip, k.get("names")))
            return []
        swap = {"enrich_host": enrich, "_run_nuclei": nuclei}

        def patched(obj, name, *a, **k):
            return real(obj, name, side_effect=swap[name]) if name in swap else real(obj, name, *a, **k)
        with mock.patch.object(base.mock.patch, "object", patched):
            self.run_scan(self.dom)
        self.assertEqual(order, [("web", APEX, "example.com"), ("nuclei", APEX, ["example.com"])])
        self.assertEqual(db.one("SELECT hostname FROM hosts WHERE ip=?", (APEX,))["hostname"], "example.com")
