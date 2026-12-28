"""A laptop that has just woken up: the scan waits for the network, and a scan without one measures nothing. And a deep pass
in which the site never answered is no reason to skip the next one."""
import unittest
from unittest import mock

from easm import db, scanner
from easm.tests import test_scan_scope as base

setUpModule, tearDownModule = base.setUpModule, base.tearDownModule
APEX = base.APEX


class WaitForNetwork(unittest.TestCase):
    def ask(self, values, online, desktop="Docker Desktop"):
        with mock.patch.object(scanner, "docker_desktop_reason", return_value=desktop), mock.patch.object(scanner, "offline", return_value=False), \
                mock.patch.object(scanner, "_online", side_effect=online) as probe, mock.patch.object(scanner, "NET_WAIT", 0.05), \
                mock.patch.object(scanner.time, "sleep"):
            return scanner.wait_for_network(values), probe.call_count

    def test_it_waits_until_the_network_is_back(self):
        self.assertEqual(self.ask(["example.com"], [False, False, True]), (True, 3))

    def test_it_gives_up_and_says_so(self):
        self.assertFalse(self.ask(["8.8.8.8"], lambda: False)[0])

    def test_private_addresses_and_servers_are_not_asked(self):
        self.assertEqual(self.ask(["10.0.0.0/24", "192.168.1.5"], lambda: False), (True, 0))
        self.assertEqual(self.ask(["example.com"], lambda: False, desktop=""), (True, 0))


class Scans(base.ScopeBase):
    deep = False           # a Nessus pass never skips the slow engines

    def setUp(self):
        super().setUp()
        self.host(APEX, self.dom, "example.com", (443, 30443))

    def test_scans_without_a_network_close_nothing(self):
        self.answering = set()
        with mock.patch.object(scanner, "wait_for_network", return_value=False):
            for _ in range(3):
                row = self.run_scan(self.dom)
        self.assertIn("no internet connection", row["message"])
        self.assertEqual(db.one("SELECT up FROM hosts WHERE ip=?", (APEX,))["up"], 1)
        self.assertEqual({r["state"] for r in db.rows("SELECT state FROM ports WHERE ip=?", (APEX,))}, {"open"})

    def test_a_deep_pass_the_site_was_silent_in_is_run_again(self):
        db.set_settings({"deep_recheck_hours": "12"})
        self.run_scan(self.dom)                       # stamps the pass; the mocked web engines got no answer
        self.sent.clear()
        self.run_scan(self.dom)
        self.assertIn("web/TLS", self.sent[APEX])
        c = db.get_conn()
        c.execute("INSERT INTO web(ip, port, scheme, status, last_scan_id) VALUES (?,443,'https',200,99)", (APEX,))
        c.commit()
        self.sent.clear()
        self.run_scan(self.dom)                       # it did answer, nothing changed: skipped as before
        self.assertNotIn("web/TLS", self.sent[APEX])


if __name__ == "__main__":
    unittest.main()
