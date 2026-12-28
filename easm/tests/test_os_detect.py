"""OS detection from every signal a scan has: nmap -O where raw packets work, the host's own SMB / NTLM answer,
nmap -sV's service OS, banners and InternetDB - each stored with its source and evidence (easm/osmap.py)."""
import subprocess
import unittest
from unittest import mock

from easm import db, osmap, scanner, sources

XML_CONNECT = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.10" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="3389"><state state="open"/><service name="ms-wbt-server" product="Microsoft Terminal Services" ostype="Windows" method="probed"><cpe>cpe:/o:microsoft:windows</cpe></service>
<script id="rdp-ntlm-info" output="&#xa;  Target_Name: CORP&#xa;  Product_Version: 10.0.17763&#xa;"><elem key="Target_Name">CORP</elem><elem key="Product_Version">10.0.17763</elem></script></port>
<port protocol="tcp" portid="443"><state state="open"/><service name="http" tunnel="ssl" method="probed"/>
<script id="http-headers" output="&#xa;  Server: Microsoft-IIS/10.0&#xa;  X-Powered-By: ASP.NET&#xa;"/></port>
</ports></host></nmaprun>"""

XML_SMB = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.11" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="445"><state state="open"/><service name="microsoft-ds" method="probed"/></port></ports>
<hostscript><script id="smb-os-discovery" output="&#xa;  OS: Windows Server 2016 Standard 14393 (Windows Server 2016 Standard 6.3)&#xa;">
<elem key="os">Windows Server 2016 Standard 14393</elem><elem key="lanmanager">Windows Server 2016 Standard 6.3</elem></script></hostscript>
</host></nmaprun>"""

XML_SSH = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.12" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.9p1 Ubuntu 3ubuntu0.6" extrainfo="Ubuntu Linux; protocol 2.0" ostype="Linux" method="probed"><cpe>cpe:/a:openbsd:openssh:8.9p1</cpe><cpe>cpe:/o:linux:linux_kernel</cpe></service></port></ports>
</host></nmaprun>"""

XML_FP = """<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.0.2.13" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><service name="http" method="probed"/></port></ports>
<os><osmatch name="Linux 4.15 - 5.8" accuracy="96"/><osmatch name="Linux 2.6.32" accuracy="90"/></os>
</host></nmaprun>"""


class OsMap(unittest.TestCase):
    def test_cpe_names(self):
        self.assertEqual(osmap.from_cpe("cpe:/o:microsoft:windows_server_2008:r2"), "Windows Server 2008 R2")
        self.assertEqual(osmap.from_cpe("cpe:/o:linux:linux_kernel"), "Linux")
        self.assertEqual(osmap.from_cpe("cpe:/o:canonical:ubuntu_linux"), "Ubuntu")
        self.assertEqual(osmap.from_cpe("cpe:/o:cisco:ios:15.2"), "Cisco IOS 15.2")
        self.assertEqual(osmap.from_cpe("cpe:/a:apache:http_server:2.4"), "")   # an application, not an OS

    def test_windows_builds(self):
        self.assertEqual(osmap.windows_from_build("10.0.20348"), "Windows Server 2022")
        self.assertEqual(osmap.windows_from_build("10.0.99999"), "Windows (build 10.0.99999)")
        self.assertEqual(osmap.windows_from_build("n/a"), "")

    def test_source_order_and_refinement(self):
        name, src, _d = osmap.pick([("Linux 4.15 - 5.8", "nmap", "fp"), ("Windows Server 2016", "host", "smb")])
        self.assertEqual((name, src), ("Windows Server 2016", "host"))
        name, src, det = osmap.pick([("Linux", "service", "ssh -sV"), ("Ubuntu", "banner", "banner")])
        self.assertEqual((name, src), ("Ubuntu", "service"))           # generic family refined, strength kept
        self.assertIn("banner", det)
        self.assertEqual(osmap.pick([]), ("", "", ""))

    def test_better_os_detail_keeps_stronger(self):
        self.assertEqual(db.better_os_detail("Windows Server 2016", "host", "smb", "Linux", "service", "x"),
                         ("Windows Server 2016", "host", "smb"))
        self.assertEqual(db.better_os_detail("Ubuntu", "banner", "b", "Linux 5.4", "nmap", "fp"), ("Linux 5.4", "nmap", "fp"))
        self.assertEqual(db.better_os("Windows", "nessus", "Linux", "passive"), ("Windows", "nessus"))


class ParseNmap(unittest.TestCase):
    def test_connect_scan_names_os_from_ntlm(self):
        rec = scanner._parse_nmap(XML_CONNECT)["192.0.2.10"]
        self.assertEqual(rec["os_guess"], "Windows 10 1809 / Server 2019")
        self.assertEqual(rec["os_source"], "host")
        self.assertIn("rdp-ntlm-info", rec["os_detail"])
        self.assertTrue(any("Microsoft-IIS" in t for t in rec["os_texts"]))

    def test_smb_hostscript(self):
        rec = scanner._parse_nmap(XML_SMB)["192.0.2.11"]
        self.assertEqual((rec["os_guess"], rec["os_source"]), ("Windows Server 2016 Standard 14393", "host"))

    def test_service_os_refined_by_version_text(self):
        rec = scanner._parse_nmap(XML_SSH)["192.0.2.12"]
        self.assertEqual(rec["os_source"], "service")
        self.assertEqual(rec["os_guess"], "Linux")
        # the banner pass in _apply_host refines it: the SSH version says Ubuntu
        name, src, _d = db.better_os_detail(rec["os_guess"], rec["os_source"], rec["os_detail"],
                                            osmap.from_banners(rec), "banner", "b")
        self.assertEqual((name, src), ("Ubuntu", "service"))

    def test_fingerprint_keeps_accuracy(self):
        rec = scanner._parse_nmap(XML_FP)["192.0.2.13"]
        self.assertEqual((rec["os_guess"], rec["os_source"]), ("Linux 4.15 - 5.8", "nmap"))
        self.assertIn("96%", rec["os_detail"])

    def test_merge_takes_stronger(self):
        dst = {"ports": [], "vulns": [], "web": [], "os_guess": "Linux", "os_source": "passive", "os_detail": "idb"}
        scanner._merge_rec(dst, {"ports": [], "vulns": [], "os_guess": "Windows Server 2019", "os_source": "host", "os_detail": "ntlm"})
        self.assertEqual((dst["os_guess"], dst["os_source"]), ("Windows Server 2019", "host"))


class RawProbe(unittest.TestCase):
    def setUp(self):
        scanner._RAW_PROBE.clear()

    tearDown = setUp

    def _run(self, state):
        xml = (f'<nmaprun><host><ports><port protocol="tcp" portid="22"><state state="{state}"/></port></ports></host></nmaprun>')
        return mock.patch.object(scanner, "_run_cancellable",
                                 return_value=subprocess.CompletedProcess([], 0, stdout=xml, stderr=""))

    def test_answered_raw_syn_allows_os_fingerprint(self):
        with self._run("open") as run:
            self.assertTrue(scanner._raw_probe("192.0.2.1", [22, 80]))
            self.assertTrue(scanner._raw_probe("192.0.2.1", [22]))      # cached: one probe
        self.assertEqual(run.call_count, 1)
        cmd = run.call_args[0][0]
        self.assertIn("-sS", cmd)
        self.assertEqual(cmd[cmd.index("-p") + 1], "22,80")

    def test_lost_raw_syn_skips_os_fingerprint(self):
        with self._run("filtered"):
            self.assertFalse(scanner._raw_probe("192.0.2.1", [22]))

    def test_no_probe_without_raw_right_or_on_ipv6(self):
        with mock.patch.object(scanner, "_has_net_raw", return_value=False), \
                mock.patch.object(scanner, "_raw_probe") as probe:
            self.assertFalse(scanner.os_fingerprint_ok("192.0.2.1", "connect", [22]))
        probe.assert_not_called()
        with mock.patch.object(scanner, "_has_net_raw", return_value=True), \
                mock.patch.object(scanner, "_raw_probe") as probe:
            self.assertFalse(scanner.os_fingerprint_ok("2001:db8::1", "connect", [22]))
        probe.assert_not_called()

    def test_os_scripts_in_every_mode(self):
        with mock.patch.object(scanner, "_raw_probe", return_value=False), \
                mock.patch.object(scanner, "_has_net_raw", return_value=True):
            for mode in ("fast", "standard", "thorough"):
                cmd = scanner._nmap_detail_cmd("192.0.2.1", [445], "standard",
                                               {"nmap_mode": mode, "tcp_scan_method": "connect"})
                scripts = cmd[cmd.index("--script") + 1]
                self.assertIn("smb-os-discovery", scripts)
                self.assertIn("rdp-ntlm-info", scripts)


class InternetDbOs(unittest.TestCase):
    def test_os_cpe_is_a_passive_claim(self):
        data = {"ports": [22], "vulns": [], "hostnames": [], "cpes": ["cpe:/a:openbsd:openssh", "cpe:/o:canonical:ubuntu_linux"], "tags": []}
        with mock.patch.object(sources, "cached_call", return_value=(data, None)):
            rec = sources._passive_lookup_ip("192.0.2.20", {"passive_sources": "internetdb"}, None)
        self.assertEqual((rec.get("os_guess"), rec.get("os_source")), ("Ubuntu", "passive"))
        self.assertIn("InternetDB", rec.get("os_detail"))


if __name__ == "__main__":
    unittest.main()
