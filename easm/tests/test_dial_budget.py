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
    def test_likely_ports_first_then_every_port_of_the_address_that_answers(self):
        db.init_db()
        c = db.get_conn()
        c.execute("INSERT OR REPLACE INTO ports(ip,port,proto,state,source) VALUES (?,55555,'tcp','claimed','internetdb')", (DROPS,))
        c.commit()
        cmds, full, notes = [], [], []

        def run(cmd, *_a, **_k):
            cmds.append(cmd)
            hosts = ([xml(ANSWERS, [80], 85, 0)] if ANSWERS in cmd else []) + ([xml(DROPS, [443], 0, 85)] if DROPS in cmd else [])
            body = "".join(h.replace("<nmaprun>", "").replace("</nmaprun>", "") for h in hosts)
            return mock.Mock(stdout=f'<nmaprun>{body}<runstats><finished exit="success"/></runstats></nmaprun>', stderr="", returncode=0)

        def rest(value, *_a, **_k):
            full.append(value)
            return {ANSWERS: {8765: {"nmap"}}}, "nmap"
        s = dict(db.get_settings(), nmap_enabled="1")
        with mock.patch.object(scanner, "_DIALS", scanner._DialBudget()), mock.patch.object(scanner._DialBudget, "take", lambda self, n, *a: [0, n]), \
             mock.patch.object(scanner, "have", return_value=True), mock.patch.object(scanner, "_run_cancellable", side_effect=run), \
             mock.patch.object(scanner, "_nmap_xml_complete", return_value=True), mock.patch.object(scanner, "_fast_discover_run", side_effect=rest):
            got = scanner._capped_discover(f"{ANSWERS} {DROPS}", "standard", s, lambda m: None, None, None, [], None, None, notes)
        self.assertEqual({ip: sorted(p) for ip, p in got.items()}, {ANSWERS: [80, 8765], DROPS: [443]})
        self.assertIn("55555", cmds[0][cmds[0].index("-p") + 1].split(","))      # a port a database lists is asked first
        self.assertEqual(full, [ANSWERS])                                         # 65,535 ports only where probes are answered
        self.assertIn("--top-ports", cmds[-1])
        self.assertEqual([c[-1] for c in cmds if "--top-ports" in c], [DROPS])
        self.assertIn("not all 65,535", notes[0])


if __name__ == "__main__":
    unittest.main()
