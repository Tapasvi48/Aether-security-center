"""Scan options (Dec 27 rule): every TCP port on every scan, common or all UDP ports, a masscan rate per profile, and
passive sources chosen one by one."""
import unittest
from unittest import mock

from easm import db, enrich, osint, policy, ratebudget, scanner, sources, ui_assetpage


def _pol(**kw):
    pol, errs = policy.validate(dict(policy.PROFILES["standard"], **kw))
    assert not errs, errs
    return pol


class Ports(unittest.TestCase):
    def test_older_sweep_choices_mean_every_port(self):
        for old in ("top", "auto", "full"):
            self.assertEqual(_pol(ports=old)["ports"], "full")
        self.assertIsNone(policy.validate(dict(policy.PROFILES["standard"], ports="top100"))[0])

    def test_udp_scope_reaches_nmap(self):
        base = dict(db.DEFAULT_SETTINGS)
        common = " ".join(scanner._nmap_udp_cmd("198.51.100.1", policy.effective_settings(base, _pol()))[0])
        every = " ".join(scanner._nmap_udp_cmd("198.51.100.1", policy.effective_settings(base, _pol(udp_scope="all")))[0])
        self.assertNotIn("1-65535", common)
        self.assertIn("1-65535", every)
        self.assertIsNone(policy.validate(dict(policy.PROFILES["standard"], udp_scope="some"))[0])


class Rate(unittest.TestCase):
    def test_profile_rate_reaches_masscan(self):
        base = dict(db.DEFAULT_SETTINGS, fast_rate="1000", scan_rate_pps="1000")
        e = policy.effective_settings(base, _pol(masscan_rate=2500))
        self.assertEqual((e["fast_rate"], e["scan_rate_pps"]), ("2500", "2500"))
        e = policy.effective_settings(base, _pol(masscan_rate=300))
        self.assertEqual((e["fast_rate"], e["scan_rate_pps"]), ("300", "1000"))   # a slower sweep leaves the ceiling
        self.assertEqual(policy.effective_settings(base, _pol())["fast_rate"], "1000")
        for bad in (5, 200000, "1000", True):
            self.assertIsNone(policy.validate(dict(policy.PROFILES["standard"], masscan_rate=bad))[0], bad)

    def test_ceiling_is_raised_only_while_the_scan_runs(self):
        s = {"scan_rate_pps": "1000"}
        ratebudget.raise_ceiling("t", {"scan_rate_pps": "2500"})
        try:
            self.assertEqual(ratebudget.ceiling(s), 2500)
        finally:
            ratebudget.drop_ceiling("t")
        self.assertEqual(ratebudget.ceiling(s), 1000)


class Sources(unittest.TestCase):
    def test_group_switch_follows_its_sources(self):
        self.assertNotIn("reputation", _pol(reputation_feeds=[])["passive"])
        off = _pol(passive=["internetdb"])
        self.assertEqual((off["reputation_feeds"], off["osint_sources"]), ([], []))

    def test_unchosen_source_is_switched_off(self):
        e = policy.effective_settings(dict(db.DEFAULT_SETTINGS), _pol(osint_sources=["anubis"]))
        self.assertEqual((e["osint_anubis"], e["urlscan_enabled"], e["findomain_enabled"]), ("1", "0", "0"))

    def test_every_source_that_knew_a_name_is_kept(self):
        off = {k: "0" for k in ("osint_wayback", "osint_certspotter", "osint_alienvault", "gau_enabled",
                                "findomain_enabled", "urlscan_enabled")}
        with mock.patch.object(osint, "cached_call", side_effect=lambda ns, k, ttl, fn: {"www.example.com"}):
            got = osint.gather_subdomains("example.com", off)
        self.assertEqual(got["www.example.com"], "anubis+hackertarget+rapiddns")

    def test_urlhaus_uses_the_host_lookup_and_keeps_a_clean_answer(self):
        seen = {}

        def call(ns, key, ttl, fn):
            return fn()

        def post(url, *a, **kw):
            seen.update(url=url, data=kw.get("data"))
            return {"query_status": "no_results"}, None
        with mock.patch.object(sources, "cached_call", side_effect=call), mock.patch.object(sources, "_post", side_effect=post):
            out = sources.passive_lookup("198.51.100.1", {"urlhaus_key": "k"}, sources=["urlhaus"])
        self.assertTrue(seen["url"].endswith("/v1/host/"))
        self.assertEqual(seen["data"], {"host": "198.51.100.1"})
        self.assertEqual(out["intel"]["urlhaus"], {"urls": 0, "online": 0})

    def test_plain_lines_for_the_asset_page(self):
        line = ui_assetpage._source_line
        self.assertEqual(line("internetdb", {}), (False, "Nothing recorded"))
        self.assertEqual(line("internetdb", {"ports": [80, 443], "vulns": ["CVE-1"]}), (False, "2 ports seen (80, 443), 1 CVE claimed"))
        self.assertEqual(line("virustotal", {"malicious": 0}), (False, "Not flagged by any vendor"))
        self.assertEqual(line("abuseipdb", {"score": 40, "reports": 1}), (True, "40% abuse confidence, 1 report"))
        self.assertEqual(line("urlhaus", {"urls": 2, "online": 1}), (True, "2 malware URLs, 1 online"))


class VersionChecks(unittest.TestCase):
    def test_xnlinkfinder_is_never_started_for_its_version(self):
        tool = next(t for t in sources.TOOLS if t["key"] == "xnlinkfinder")
        self.assertEqual(tool["version_from"], "package")   # its --version asks GitHub for the newest release


if __name__ == "__main__":
    unittest.main()
