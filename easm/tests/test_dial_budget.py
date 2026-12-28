"""Docker Desktop carries about 1,024 unanswered connections: the sweep keeps count (easm/scanner.py, _DialBudget)."""
import os
import tempfile
import threading
import unittest
from unittest import mock

os.environ.setdefault("EASM_DB_PATH", os.path.join(tempfile.mkdtemp(), "easm.db"))

from easm import db, scanner

ANSWERS, DROPS = "198.18.0.1", "198.18.0.2"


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
    def test_every_address_is_swept_at_the_normal_rate(self):
        db.init_db()
        full, budget = [], scanner._DialBudget()

        def rest(value, _p, _s, _ph, _c, ports, *_a):
            full.append((value, ports))
            return {ANSWERS: {8765: {"nmap"}}, DROPS: {443: {"nmap"}}}, "nmap"
        s = dict(db.get_settings(), nmap_enabled="1")
        with mock.patch.object(scanner, "_DIALS", budget), mock.patch.object(scanner, "_QUIET", set()) as q, \
             mock.patch.object(scanner, "_answers", side_effect=lambda a, *_: [x for x in a if x == ANSWERS]), \
             mock.patch.object(scanner, "have", return_value=True), mock.patch.object(scanner, "_run_cancellable") as run, \
             mock.patch.object(scanner, "_fast_discover_run", side_effect=rest):
            got = scanner._capped_discover(f"{ANSWERS} {DROPS}", "standard", s, lambda m: None, None, None, [], None, None, [])
        self.assertEqual(full, [(f"{ANSWERS} {DROPS}", None)])      # one run, every port, no pace of its own
        run.assert_not_called()
        self.assertEqual({ip: sorted(p) for ip, p in got.items()}, {ANSWERS: [8765], DROPS: [443]})
        self.assertEqual(q, {DROPS})
        self.assertEqual(sum(n for _t, n in budget.items), scanner.DIAL_LIMIT)   # the service check waits for these


class NearPortTests(unittest.TestCase):
    def test_the_numbers_next_to_a_known_port_are_checked_too(self):
        self.assertEqual(scanner.near_ports({7065}), set(range(7062, 7069)))
        self.assertEqual(min(scanner.near_ports({1})), 1)
        self.assertEqual(max(scanner.near_ports({65535})), 65535)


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
