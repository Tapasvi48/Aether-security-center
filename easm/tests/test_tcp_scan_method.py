"""TCP scan method (raw SYN or connect), Docker Desktop detection, the connect check of an empty raw sweep, and the
masscan watchdog. The owner's laptop runs the console + scanner in one Docker Desktop container on Windows; there
raw SYN packets do not get through Docker Desktop's network, so masscan and nmap -sS saw every port silent."""
import os
import subprocess as sp
import sys
import tempfile
import unittest
from unittest import mock

from easm import procutil, scanner

NMAP_XML = ('<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/>'
            '<ports>{ports}</ports></host><runstats><finished/></runstats></nmaprun>')
PORT_XML = '<port protocol="tcp" portid="{p}"><state state="open"/><service name="x" method="probed" conf="10"/></port>'
EMPTY_XML = '<?xml version="1.0"?><nmaprun><runstats><finished/></runstats></nmaprun>'


def nmap_xml(ip, ports):
    return NMAP_XML.format(ip=ip, ports="".join(PORT_XML.format(p=p) for p in ports))


class Clean(unittest.TestCase):
    def setUp(self):
        scanner._RAW_STATE["unreliable"] = None
        self._env = mock.patch.dict(os.environ, {"EASM_DOCKER_DESKTOP": "0"})
        self._env.start()

    def tearDown(self):
        self._env.stop()
        scanner._RAW_STATE["unreliable"] = None


class MethodChoice(Clean):
    def test_settings_choose(self):
        with mock.patch.object(scanner, "_has_net_raw", return_value=True):
            self.assertEqual(scanner.tcp_scan_method({"tcp_scan_method": "connect"})[0], "connect")
            self.assertEqual(scanner.tcp_scan_method({"tcp_scan_method": "raw"})[0], "raw")
            self.assertEqual(scanner.tcp_scan_method({})[0], "raw")          # auto, Linux with raw sockets
            self.assertEqual(scanner.tcp_scan_method({"tcp_scan_method": "auto"}), ("raw", ""))

    def test_no_raw_right_is_connect_even_when_raw_is_chosen(self):
        with mock.patch.object(scanner, "_has_net_raw", return_value=False):
            m, why = scanner.tcp_scan_method({"tcp_scan_method": "raw"})
        self.assertEqual(m, "connect")
        self.assertIn("NET_RAW", why)

    def test_auto_under_docker_desktop_is_connect(self):
        with mock.patch.object(scanner, "_has_net_raw", return_value=True), \
                mock.patch.dict(os.environ, {"EASM_DOCKER_DESKTOP": "1"}):
            m, why = scanner.tcp_scan_method({})
            self.assertEqual(m, "connect")
            self.assertIn("Docker Desktop", why)
            # an explicit raw choice wins over the detection
            self.assertEqual(scanner.tcp_scan_method({"tcp_scan_method": "raw"})[0], "raw")

    def test_auto_after_raw_proved_unreliable_is_connect(self):
        with mock.patch.object(scanner, "_has_net_raw", return_value=True):
            self.assertTrue(scanner.mark_raw_unreliable("raw missed 22"))
            self.assertFalse(scanner.mark_raw_unreliable("again"))          # logged once
            self.assertEqual(scanner.tcp_scan_method({}), ("connect", "again"))
            self.assertEqual(scanner.tcp_scan_method({"tcp_scan_method": "raw"})[0], "raw")

    def test_notes(self):
        with mock.patch.object(scanner, "_has_net_raw", return_value=True):
            self.assertIsNone(scanner.tcp_method_note({}))
            note = scanner.tcp_method_note({"tcp_scan_method": "connect"})
            self.assertIn("nmap -sT", note)
            self.assertIn("masscan skipped", note)
            # a connect scan by choice is not a masscan problem
            with mock.patch.object(scanner, "have", return_value=True):
                self.assertIsNone(scanner.masscan_problem({"tcp_scan_method": "connect"}))
        with mock.patch.object(scanner, "_has_net_raw", return_value=False), \
                mock.patch.object(scanner, "have", return_value=True):
            self.assertIsNone(scanner.tcp_method_note({}))                    # masscan_problem says it instead
            self.assertIn("NET_RAW", scanner.masscan_problem({}))


class DockerDesktopDetection(Clean):
    def test_kernels(self):
        none = lambda name: None   # noqa: E731
        self.assertIn("WSL2", scanner.docker_desktop_reason("5.15.167.4-microsoft-standard-WSL2", none))
        self.assertIn("linuxkit", scanner.docker_desktop_reason("6.10.14-linuxkit", none))
        self.assertIsNone(scanner.docker_desktop_reason("6.8.0-50-generic", none))

    def test_host_docker_internal(self):
        self.assertIn("192.168.65.254", scanner.docker_desktop_reason("6.8.0-generic", lambda n: "192.168.65.254"))
        # Docker Engine on Linux with extra_hosts host-gateway: the bridge gateway, not Docker Desktop
        self.assertIsNone(scanner.docker_desktop_reason("6.8.0-generic", lambda n: "172.17.0.1"))
        self.assertIsNone(scanner.docker_desktop_reason("6.8.0-generic", lambda n: "not-an-ip"))

    def test_env_pin_and_cache(self):
        with mock.patch.dict(os.environ, {"EASM_DOCKER_DESKTOP": "1"}):
            self.assertIn("Docker Desktop", scanner.docker_desktop_reason())
        saved = dict(scanner._DD_CACHE)
        try:
            scanner._DD_CACHE.clear()
            with mock.patch.dict(os.environ, {"EASM_DOCKER_DESKTOP": ""}), \
                    mock.patch.object(scanner.platform, "uname") as un, \
                    mock.patch.object(scanner, "_resolve_quick", return_value=None) as rq:
                un.return_value = mock.Mock(release="6.10.14-linuxkit")
                self.assertIn("linuxkit", scanner.docker_desktop_reason())
                un.return_value = mock.Mock(release="6.8.0-generic")
                self.assertIn("linuxkit", scanner.docker_desktop_reason())   # cached for the process
                self.assertEqual(rq.call_count, 0)
        finally:
            scanner._DD_CACHE.clear()
            scanner._DD_CACHE.update(saved)


class Commands(Clean):
    def test_discovery_commands(self):
        with mock.patch.object(scanner.os, "geteuid", return_value=0):
            raw = scanner._disc_cmd("nmap", "192.0.2.1", False, "22,80", 500)
            self.assertIn("-sS", raw)
            con = scanner._disc_cmd("nmap", "192.0.2.1", False, "22,80", 500, method="connect")
            self.assertIn("-sT", con)
            self.assertNotIn("-sS", con)
            self.assertEqual(con[con.index("--max-rate") + 1], "500")      # the rate cap holds in connect mode
            self.assertIsNone(scanner._disc_cmd("masscan", "192.0.2.1", False, "22", 500, method="connect"))
            self.assertEqual(scanner._disc_cmd("masscan", "192.0.2.1", False, "22", 500, method="raw")[0], "masscan")
            nb = scanner._disc_cmd("naabu", "192.0.2.1", False, "22", 500, method="connect")
            self.assertEqual(nb[nb.index("-s") + 1], "c")

    def test_verify_commands(self):
        s = {"os_detect_enabled": "1", "nmap_mode": "standard"}
        with mock.patch.object(scanner.os, "geteuid", return_value=0), \
                mock.patch.object(scanner, "_has_net_raw", return_value=True):
            raw = scanner._nmap_detail_cmd("192.0.2.1", [22], "standard", dict(s))
            self.assertIn("-sS", raw)
            self.assertIn("-O", raw)
            with mock.patch.object(scanner, "_raw_probe", return_value=False) as probe:
                con = scanner._nmap_detail_cmd("192.0.2.1", [22], "standard", dict(s, tcp_scan_method="connect"))
            probe.assert_called_once_with("192.0.2.1", [22])
            self.assertIn("-sT", con)
            self.assertNotIn("-sS", con)
            self.assertNotIn("-O", con)                  # raw SYN unanswered: OS fingerprinting would see nothing
            # WSL2 / a connect scan where raw packets do get through: -O runs alongside -sT
            with mock.patch.object(scanner, "_raw_probe", return_value=True):
                con = scanner._nmap_detail_cmd("192.0.2.1", [22], "standard", dict(s, tcp_scan_method="connect"))
            self.assertIn("-sT", con)
            self.assertIn("-O", con)

    def test_connect_check_command(self):
        cmd = scanner._connect_cmd(["192.0.2.1"], {443, 22}, {"scan_rate_pps": "300", "fast_rate": "300"})
        self.assertEqual(cmd[:2], ["nmap", "-sT"])
        self.assertEqual(cmd[cmd.index("-p") + 1], "22,443")
        self.assertEqual(cmd[cmd.index("--max-rate") + 1], "300")
        self.assertEqual(cmd[-1], "192.0.2.1")


class MasscanWatchdog(unittest.TestCase):
    def test_done_after_wait(self):
        self.assertFalse(scanner._masscan_done(""))
        self.assertFalse(scanner._masscan_done("rate:  0.00-kpps, 16.67% done,  15:37:25 remaining, found=0"))
        self.assertFalse(scanner._masscan_done("rate:  0.00-kpps, 100.00% done, waiting 3-secs, found=1"))
        self.assertFalse(scanner._masscan_done("100.00% done, waiting -1-secs, found=1"))
        self.assertTrue(scanner._masscan_done("100.00% done, waiting 0-secs, found=1   \r"
                                              "rate:  0.00-kpps, 100.00% done, waiting -16-secs, found=1   "))

    def test_line_buffered_masscan(self):
        with mock.patch.object(scanner.shutil, "which", return_value="/usr/bin/stdbuf"):
            self.assertEqual(scanner._masscan_argv(["masscan", "1.2.3.4"])[:3], ["stdbuf", "-oL", "masscan"])
            self.assertEqual(scanner._masscan_argv(["nmap", "x"]), ["nmap", "x"])

    def test_inner_runner_watches_masscan_only(self):
        seen = []

        def fake(cmd, timeout, cancel_event=None, **kw):
            seen.append((cmd, kw.get("stop_when")))
            return sp.CompletedProcess(cmd, 0, "", "")
        with mock.patch.object(scanner.procutil, "run_bounded", side_effect=fake), \
                mock.patch.object(scanner.shutil, "which", return_value="/usr/bin/stdbuf"):
            scanner._run_cancellable_inner(["masscan", "192.0.2.1", "-p", "22"], 10)
            scanner._run_cancellable_inner(["nmap", "192.0.2.1"], 10)
        self.assertEqual(seen[0][0][:3], ["stdbuf", "-oL", "masscan"])
        self.assertIs(seen[0][1], scanner._masscan_done)
        self.assertIsNone(seen[1][1])

    def test_run_bounded_ends_a_hung_tool_and_keeps_its_output(self):
        # a stand-in for masscan: prints a result line, the "past its wait" progress line, then hangs
        script = ("import sys, time\n"
                  "print('open tcp 80 192.0.2.1 1', flush=True)\n"
                  "sys.stderr.write('rate:  0.00-kpps, 100.00% done, waiting -5-secs, found=1\\r'); sys.stderr.flush()\n"
                  "time.sleep(60)\n")
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
            fh.write(script)
        try:
            proc = procutil.run_bounded([sys.executable, fh.name], 30, stop_when=scanner._masscan_done)
        finally:
            os.unlink(fh.name)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("open tcp 80 192.0.2.1", proc.stdout)
        self.assertIn("waiting -5-secs", proc.stderr)

    def test_run_bounded_watched_times_out_with_partial_output(self):
        script = "import time\nprint('open tcp 22 192.0.2.1 1', flush=True)\ntime.sleep(60)\n"
        with tempfile.NamedTemporaryFile("w", suffix=".py", delete=False) as fh:
            fh.write(script)
        try:
            with self.assertRaises(sp.TimeoutExpired) as cm:
                procutil.run_bounded([sys.executable, fh.name], 2, stop_when=lambda err: False)
        finally:
            os.unlink(fh.name)
        self.assertIn("open tcp 22", cm.exception.output)

    def test_run_bounded_watched_normal_exit(self):
        proc = procutil.run_bounded([sys.executable, "-c", "import sys; print('hi'); sys.exit(3)"], 20,
                                    stop_when=lambda err: False)
        self.assertEqual((proc.returncode, proc.stdout.strip()), (3, "hi"))


class MasscanRoute(unittest.TestCase):
    """masscan sends through the default route's interface only; a target routed elsewhere is swept by nmap."""
    SRC = {"198.51.100.1": "192.168.1.20", "10.8.0.5": "10.8.0.2", "10.8.0.128": "10.8.0.2",
           "203.0.113.9": "192.168.1.20"}

    def look(self, addr):
        return self.SRC.get(addr)

    def test_split_tunnel_target(self):
        why = scanner._masscan_route_problem(["masscan", "10.8.0.5", "-p", "22"], self.look)
        self.assertIn("10.8.0.2", why)
        self.assertIn("nmap", why)
        self.assertIsNotNone(scanner._masscan_route_problem(["masscan", "10.8.0.0/24", "-p", "22"], self.look))

    def test_default_route_target_and_unknowns(self):
        self.assertIsNone(scanner._masscan_route_problem(["masscan", "203.0.113.9", "-p", "22"], self.look))
        self.assertIsNone(scanner._masscan_route_problem(["masscan", "192.0.2.1", "-p", "22"], self.look))  # no route
        self.assertIsNone(scanner._masscan_route_problem(["masscan", "10.8.0.5", "-p", "22"], lambda a: None))

    def test_wrong_interface_falls_back_to_nmap(self):
        cmds, notes = [], []

        def run(cmd, timeout, cancel_event=None, **kw):
            cmds.append(cmd[0])
            return sp.CompletedProcess(cmd, 0, stdout=nmap_xml("10.8.0.5", [22]), stderr="")
        with mock.patch.object(scanner, "have", side_effect=lambda t: t in ("masscan", "nmap")), \
                mock.patch.object(scanner, "_has_net_raw", return_value=True), \
                mock.patch.dict(os.environ, {"EASM_DOCKER_DESKTOP": "0"}), \
                mock.patch.object(scanner, "_route_src", side_effect=self.look), \
                mock.patch.object(scanner, "_run_cancellable", side_effect=run):
            found, _ = scanner._fast_discover("10.8.0.5", "standard", {"tcp_discovery_engine": "masscan",
                                                                        "nmap_enabled": "1"},
                                              lambda m: None, ports=[22], errors=[], notes=notes)
        self.assertEqual(cmds, ["nmap"])
        self.assertEqual(found, {"10.8.0.5": {22: {"masscan"}}})
        self.assertIn("default-route interface", notes[0])


class EmptyRawSweep(Clean):
    """A raw sweep that finds nothing gets a connect check; when connect finds ports, the sweep is done again with
    nmap -sT and this process uses connect from then on."""
    IP = "192.0.2.10"

    def run_disc(self, open_to_connect, s=None, raw_sees=()):
        cmds = []

        def run(cmd, timeout, cancel_event=None, **kw):
            cmds.append(list(cmd))
            if cmd[0] == "masscan":
                out = "".join(f"open tcp {p} {self.IP} 1\n" for p in raw_sees)
                return sp.CompletedProcess(cmd, 0, stdout=out, stderr="")
            if "-sT" in cmd:
                return sp.CompletedProcess(cmd, 0, stdout=nmap_xml(self.IP, open_to_connect) if open_to_connect
                                           else EMPTY_XML, stderr="")
            return sp.CompletedProcess(cmd, 0, stdout=EMPTY_XML, stderr="")
        errs, notes = [], []
        s = dict({"tcp_discovery_engine": "masscan", "nmap_enabled": "1"}, **(s or {}))
        with mock.patch.object(scanner, "have", side_effect=lambda t: t in ("masscan", "nmap")), \
                mock.patch.object(scanner, "_has_net_raw", return_value=True), \
                mock.patch.object(scanner, "_run_cancellable", side_effect=run), \
                mock.patch.object(scanner.db, "rows", return_value=[]), \
                mock.patch.object(scanner.time, "sleep"):
            found, src = scanner._fast_discover(self.IP, "standard", s, lambda m: None, ports=[22, 80, 443],
                                                errors=errs, notes=notes)
        return found, src, cmds, errs, notes

    def test_connect_finds_what_raw_missed(self):
        found, src, cmds, errs, notes = self.run_disc([22, 443])
        self.assertEqual(found, {self.IP: {22: {"nmap"}, 443: {"nmap"}}})
        self.assertEqual(src, "nmap")
        tools = [c[0] for c in cmds]
        self.assertEqual(tools[0], "masscan")
        self.assertIn("-sT", cmds[1])                         # the connect check
        self.assertIn("-sT", cmds[2])                         # the sweep again, with connect
        self.assertNotIn("masscan", tools[1:])
        self.assertEqual(scanner.tcp_scan_method({})[0], "connect")
        self.assertTrue(any("raw SYN scanning missed open ports" in n for n in notes))
        self.assertTrue(errs, "a scan that switched method must not close ports on its raw sweeps' silence")

    def test_nothing_anywhere_stays_raw(self):
        found, _src, cmds, errs, notes = self.run_disc([])
        self.assertEqual(found, {})
        self.assertEqual(len(cmds), 2)                        # masscan + one connect check, no second sweep
        self.assertEqual(scanner.tcp_scan_method({})[0], "raw")
        self.assertEqual((errs, notes), ([], []))

    def test_raw_that_answers_gets_no_check(self):
        found, _src, cmds, _errs, _notes = self.run_disc([22], raw_sees=[80])
        self.assertEqual(found, {self.IP: {80: {"masscan"}}})
        self.assertEqual([c[0] for c in cmds], ["masscan"])

    def test_connect_mode_skips_masscan(self):
        found, src, cmds, _errs, _notes = self.run_disc([80], s={"tcp_scan_method": "connect"})
        self.assertEqual([c[0] for c in cmds], ["nmap"])
        self.assertIn("-sT", cmds[0])
        self.assertEqual(found, {self.IP: {80: {"nmap"}}})
        self.assertEqual(src, "nmap")

    def test_checks_per_scan_are_bounded(self):
        job = {"cancel_event": mock.Mock()}
        with mock.patch.object(scanner, "_job_for_event", return_value=job), \
                mock.patch.object(scanner, "have", return_value=True), \
                mock.patch.object(scanner, "_raw_check_targets", return_value=[(self.IP, set())]), \
                mock.patch.object(scanner, "_run_cancellable",
                                  return_value=sp.CompletedProcess([], 0, EMPTY_XML, "")) as run:
            for _ in range(scanner.RAW_CHECK_PER_SCAN + 2):
                scanner._raw_check(self.IP, {"nmap_enabled": "1"}, cancel_event=job["cancel_event"])
            self.assertEqual(run.call_count, scanner.RAW_CHECK_PER_SCAN)
            job["raw_checks"], job["raw_seen"] = 0, True
            scanner._raw_check(self.IP, {"nmap_enabled": "1"}, cancel_event=job["cancel_event"])
            self.assertEqual(run.call_count, scanner.RAW_CHECK_PER_SCAN)   # raw answered in this scan: no check

    def test_check_targets_prefer_known_hosts(self):
        rows = [{"ip": "192.0.2.7", "port": 8443}]
        with mock.patch.object(scanner.db, "rows", return_value=rows):
            picks = scanner._raw_check_targets("192.0.2.0/29", n=2)
        self.assertEqual(picks[0], ("192.0.2.7", {8443}))
        self.assertEqual(len(picks), 2)
        self.assertEqual(scanner._raw_check_targets("example.com"), [])


if __name__ == "__main__":
    unittest.main()
