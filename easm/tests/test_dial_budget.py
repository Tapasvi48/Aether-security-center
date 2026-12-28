"""Docker Desktop carries about 1,024 unanswered connections: the sweep keeps count (easm/scanner.py, _DialBudget)."""
import os
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault("EASM_DB_PATH", os.path.join(tempfile.mkdtemp(), "easm.db"))

from easm import db, scanner

ANSWERS, DROPS = "198.18.0.1", "198.18.0.2"


def xml(ip, opened, closed, filtered):
    ports = "".join(f'<port protocol="tcp" portid="{p}"><state state="open"/></port>' for p in opened)
    return (f'<nmaprun><host><status state="up"/><address addr="{ip}" addrtype="ipv4"/><ports>'
            f'<extraports state="closed" count="{closed}"/><extraports state="filtered" count="{filtered}"/>{ports}</ports></host></nmaprun>')


class BudgetTests(unittest.TestCase):
    def test_waits_until_old_connections_have_expired(self):
        b, clock = scanner._DialBudget(), [100.0]
        waits = []
        with mock.patch.object(scanner.time, "monotonic", lambda: clock[0]), \
             mock.patch.object(scanner.time, "sleep", lambda n: clock.__setitem__(0, clock[0] + 10)):
            b.take(scanner.DIAL_LIMIT)
            b.take(200, None, lambda: waits.append(1))
            self.assertGreaterEqual(clock[0], 100 + scanner.DIAL_HOLD)
            item = b.take(400)
            b.settle(item, 0)            # everything answered: nothing is left waiting
            before = clock[0]
            b.take(500)
            self.assertEqual(clock[0], before)
        self.assertEqual(waits, [1])

    def test_a_cancel_ends_the_wait(self):
        b, ev = scanner._DialBudget(), threading.Event()
        b.take(scanner.DIAL_LIMIT)
        ev.set()
        with self.assertRaises(scanner.ScanCancelled):
            b.take(1, ev)

    def test_only_where_docker_desktop_carries_the_connections(self):
        with mock.patch.object(scanner, "docker_desktop_reason", return_value=None):
            self.assertFalse(scanner.dial_capped({}))
        with mock.patch.object(scanner, "docker_desktop_reason", return_value="Docker Desktop on Windows / WSL2 (kernel x)"):
            self.assertFalse(scanner.dial_capped({}))
        with mock.patch.object(scanner, "docker_desktop_reason", return_value="Docker Desktop (linuxkit kernel x)"):
            self.assertTrue(scanner.dial_capped({"tcp_scan_method": "connect"}))


class SweepTests(unittest.TestCase):
    def sweep(self, hold=80.0, addrs=(ANSWERS, DROPS), **extra):
        db.init_db()
        c = db.get_conn()
        c.execute("INSERT OR REPLACE INTO ports(ip,port,proto,state,source) VALUES (?,55555,'tcp','claimed','internetdb')", (DROPS,))
        c.commit()
        cmds, full, notes, errs = [], [], [], []

        def run(cmd, *_a, **_k):
            cmds.append(cmd)
            return mock.Mock(stdout=xml(DROPS, [443, 7064, 7066], 0, 65532).replace("</nmaprun>", '<runstats><finished exit="success"/></runstats></nmaprun>'),
                             stderr="", returncode=0)

        def rest(value, *_a, **_k):
            full.append(value)
            return {ANSWERS: {8765: {"nmap"}}}, "nmap"
        s = dict(db.get_settings(), nmap_enabled="1")
        with mock.patch.object(scanner, "_DIALS", scanner._DialBudget()), mock.patch.object(scanner, "dial_hold", return_value=hold), \
             mock.patch.object(scanner, "_answers", side_effect=lambda a, *_: [x for x in a if x == ANSWERS]), \
             mock.patch.object(scanner, "have", return_value=True), mock.patch.object(scanner, "_run_cancellable", side_effect=run), \
             mock.patch.object(scanner, "_fast_discover_run", side_effect=rest):
            got = scanner._capped_discover(" ".join(addrs), "standard", s, lambda m: None, None, None, errs, None, None, notes)
        self.assertEqual(errs, [])
        return got, cmds, full, notes

    def test_every_port_in_one_run_also_where_packets_are_dropped(self):
        got, cmds, full, notes = self.sweep()
        self.assertEqual({ip: sorted(p) for ip, p in got.items()}, {ANSWERS: [8765], DROPS: [443, 7064, 7066]})
        self.assertEqual(full, [ANSWERS])
        self.assertEqual(len(cmds), 1)
        self.assertIn("-p-", cmds[0])
        self.assertEqual(cmds[0][cmds[0].index("--max-rate") + 1], "8")      # 700 connections, 80 s each
        self.assertIn("all 65,535", notes[0])
        self.assertIn("keepinit", notes[0])

    def test_faster_when_the_mac_gives_up_sooner(self):
        _got, cmds, _full, notes = self.sweep(hold=7.0)
        self.assertEqual(cmds[0][cmds[0].index("--max-rate") + 1], "100")
        self.assertNotIn("keepinit", notes[0])

    def test_many_quiet_addresses_get_the_likely_and_known_ports(self):
        many = [f"198.18.0.{i}" for i in range(2, 12)]
        _got, cmds, _full, notes = self.sweep(addrs=many)
        self.assertEqual(len(cmds), 1)
        ports = cmds[0][cmds[0].index("-p") + 1].split(",")
        self.assertIn("55555", ports)                 # a port a database lists
        self.assertLess(len(ports), 200)
        self.assertIn("only the", notes[0])


class HoldTests(unittest.TestCase):
    def hold(self, took, err):
        clock = [1000.0]

        def dial(*_a):
            clock[0] += took
            raise err
        with mock.patch.object(scanner, "_DIALS", scanner._DialBudget()), mock.patch.object(scanner, "_HOLD_AT", [0.0]), \
             mock.patch.object(scanner.time, "monotonic", lambda: clock[0]), mock.patch.object(scanner.socket, "create_connection", dial):
            return scanner.dial_hold()

    def test_measured(self):
        self.assertEqual(self.hold(5, ConnectionRefusedError()), 7)
        self.assertEqual(self.hold(20, TimeoutError()), scanner.DIAL_HOLD)       # still waiting: the long default
        self.assertEqual(self.hold(0.1, ConnectionRefusedError()), scanner.DIAL_HOLD)   # a firewall answered, not the Mac
        self.assertEqual(self.hold(0, OSError()), scanner.DIAL_HOLD)


class UdpTests(unittest.TestCase):
    def test_every_udp_port_in_one_run_slow_enough_for_docker_desktop(self):
        s = dict(db.DEFAULT_SETTINGS, udp_all_ports="1")
        with mock.patch.object(scanner, "dial_capped", return_value=True):
            cmd = scanner._nmap_udp_cmd(DROPS, s)[0]
        self.assertEqual(cmd[cmd.index("-p") + 1], "1-65535")
        self.assertLessEqual(int(cmd[cmd.index("--max-rate") + 1]) * scanner.UDP_FLOW_HOLD, scanner.UDP_FLOWS)
        self.assertNotIn("--min-rate", cmd)
        self.assertGreater(int(cmd[cmd.index("--host-timeout") + 1][:-1]), 65535 / int(cmd[cmd.index("--max-rate") + 1]))
        self.assertIn("(default and not external)", cmd[cmd.index("--script") + 1])
        with mock.patch.object(scanner, "dial_capped", return_value=False):
            self.assertIn("--min-rate", scanner._nmap_udp_cmd(DROPS, s)[0])


if __name__ == "__main__":
    unittest.main()
