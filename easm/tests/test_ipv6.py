"""IPv6 scanning: a name's IPv6 addresses are found, swept with nmap -6 in runs of their own, and written in brackets
wherever a tool gets a URL. IPv4 commands stay what they were."""
import socket
import subprocess
import unittest
from unittest import mock

from easm import browsershot, enrich, scanner

V6 = "2001:db8::1"
XML = ('<nmaprun><host><status state="up"/><address addr="%s" addrtype="ipv6"/><ports><port protocol="tcp" portid="443">'
       '<state state="open" reason="syn-ack"/><service name="https"/></port></ports></host></nmaprun>') % V6


class ResolveTests(unittest.TestCase):
    def _names(self, v4, v6):
        def look(name, port, fam=0, *a):
            got = v4 if fam == socket.AF_INET else v6
            if not got:
                raise socket.gaierror("no address")
            return [(fam, 1, 6, "", (a_, 0)) for a_ in got]
        with mock.patch("socket.getaddrinfo", side_effect=look):
            return scanner.seed_addresses("example.com")

    def test_both_families(self):
        self.assertEqual(self._names(["192.0.2.1"], ["2001:DB8::1"]), (["192.0.2.1"], [V6]))
        self.assertEqual(self._names([], [V6]), ([], [V6]))
        self.assertEqual(self._names([], []), ([], []))

    def test_addresses_that_are_no_host_are_left_out(self):
        self.assertEqual(self._names(["192.0.2.1"], ["::", "::1", "fe80::1", "ff02::1", "::ffff:192.0.2.1"])[1], [])

    def test_off_in_settings(self):
        self.assertFalse(scanner.ipv6_ready({"ipv6_scan_enabled": "0"}))


class CommandTests(unittest.TestCase):
    S = {"tcp_scan_method": "raw", "nmap_enabled": "1"}

    def test_each_nmap_run_is_one_family(self):
        for cmd in (scanner._disc_cmd("nmap", V6, True, None, 100, method="connect"),
                    scanner._nmap_detail_cmd(V6, {443}, "standard", self.S), scanner._nmap_udp_cmd(V6, self.S)[0],
                    scanner._nmap_ident_cmd(V6, [443], self.S)):
            self.assertIn("-6", cmd)
            self.assertNotIn("-sS", cmd)
        for cmd in (scanner._disc_cmd("nmap", "192.0.2.1", True, None, 100), scanner._nmap_udp_cmd("192.0.2.1", self.S)[0],
                    scanner._nmap_detail_cmd("192.0.2.1", {443}, "standard", self.S)):
            self.assertNotIn("-6", cmd)

    def test_a_mixed_target_is_split(self):
        seen = []
        with mock.patch.object(scanner, "_run_cancellable", side_effect=lambda cmd, *a, **k: seen.append(cmd) or
                               subprocess.CompletedProcess(cmd, 0, XML if "-6" in cmd else "<nmaprun></nmaprun>", "")):
            recs = scanner._nmap_detail(f"192.0.2.1 {V6}", {443}, "standard", self.S, lambda m: None)
        self.assertEqual(sorted(c[-1] for c in seen), ["192.0.2.1", V6])
        self.assertEqual([p["port"] for p in recs[V6]["ports"]], [443])

    def test_exclusions_keep_to_their_family(self):
        ex = scanner.Exclusions({"scan_exclusions": "192.0.2.9 2001:db8::9"}, attributed=[])
        self.assertEqual(ex.tool_list(), "192.0.2.9")
        self.assertEqual(ex.tool_list(ranges=False, version=6), "2001:db8::9")
        self.assertTrue(ex.excluded("2001:db8::9"))


class SweepTests(unittest.TestCase):
    def test_ipv4_goes_to_the_chosen_engine_and_ipv6_to_nmap(self):
        v4 = []
        with mock.patch.object(scanner, "_fast_discover_run", side_effect=lambda value, *a, **k: v4.append(value) or
                               ({"192.0.2.1": {80: {"masscan"}}}, "masscan")), \
             mock.patch.object(scanner, "have", return_value=True), \
             mock.patch.object(scanner, "_run_cancellable",
                               side_effect=lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 0, XML, "")) as run:
            got = scanner._fast_discover(f"192.0.2.1 {V6}", "standard", {"nmap_enabled": "1"}, lambda m: None, notes=[])[0]
        self.assertEqual(v4, ["192.0.2.1"])
        self.assertEqual(got, {"192.0.2.1": {80: {"masscan"}}, V6: {443: {"nmap"}}})
        self.assertIn("-p-", run.call_args[0][0])

    def test_a_failed_ipv6_sweep_is_not_an_empty_one(self):
        errs = []
        with mock.patch.object(scanner, "have", return_value=True), \
             mock.patch.object(scanner, "_run_cancellable",
                               side_effect=lambda cmd, *a, **k: subprocess.CompletedProcess(cmd, 1, "", "no route")):
            self.assertEqual(scanner._discover_v6(V6, {"nmap_enabled": "1"}, lambda m: None, errors=errs), {})
        self.assertTrue(errs)

    def test_a_cdn_ipv6_address_is_recognised(self):
        self.assertIn("2606:4700::1111", scanner.cdn_classify(["2606:4700::1111"], {}))


class UrlTests(unittest.TestCase):
    def test_brackets(self):
        self.assertEqual(enrich.url_host(V6), f"[{V6}]")
        self.assertEqual(enrich.url_host("192.0.2.1"), "192.0.2.1")
        self.assertIn(f"[{V6}]:443", enrich.tlsx_cmd("tlsx", V6, 443))
        self.assertEqual(scanner._same_host_urls(V6, [f"https://[{V6}]:443/a", "https://other.example/"]), [f"https://[{V6}]:443/a"])

    def test_a_page_opened_by_name_is_pinned_to_the_ipv6_address(self):
        self.assertIn(f"MAP www.example.com [{V6}]", " ".join(browsershot._host_flags("https://www.example.com/", False, V6)))


if __name__ == "__main__":
    unittest.main()
