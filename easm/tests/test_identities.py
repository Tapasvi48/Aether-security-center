"""E-mail identities: what kind of mailbox an address is, the addresses collected from records already stored, and what
GET /api/easm/identities returns. Throw-away SQLite, no network: python -m unittest easm.tests.test_identities"""
import json
import unittest
from unittest import mock

from easm import bbot_engine, cache, db, identities
from easm.tests import test_scan_pipeline as tsp

setUpModule = tsp.setUpModule
tearDownModule = tsp.tearDownModule


class KindTests(unittest.TestCase):
    def test_kinds(self):
        for addr, want in (("security@example.com", "Privileged"), ("Admin@example.com", "Privileged"),
                           ("info@example.com", "Role mailbox"), ("sales.west@example.com", "Role mailbox"),
                           ("contact-us@example.com", "Role mailbox"), ("asha.rao@example.com", "Person"),
                           ("informatics@example.com", "Person"), ("a.team.lead@example.com", "Person")):
            self.assertEqual(identities.kind_of(addr), want, addr)

    def test_soa_mailbox(self):
        self.assertEqual(identities.soa_mailbox("ns1.example.com. dns\\.admin.example.com. 1 2 3 4 5"), "dns.admin@example.com")
        self.assertEqual(identities.soa_mailbox("hostmaster.example.com."), "hostmaster@example.com")
        self.assertEqual(identities.soa_mailbox(""), "")


class CollectTests(tsp.DBTestCase):
    def setUp(self):
        super().setUp()
        bbot_engine.ensure_schema()
        self.tid = self.add_target("example.com")
        self.net = self.add_target("192.0.2.0/28")
        t = db.iso()
        for typ, val in (("TXT", "v=DMARC1; p=none; rua=mailto:dmarc@example.com,mailto:x1@reports.example.net"),
                         ("TXT", "security_contact=mailto:security@example.com"),
                         ("TXT", "v=spf1 include:_spf.example.net ~all"),
                         ("SOA", "ns1.example.com. hostmaster.example.com. 1 2 3 4 5")):
            self.c.execute("INSERT INTO dns_records(target_id, host, type, value, last_seen) VALUES (?,?,?,?,?)",
                           (self.tid, "example.com", typ, val, t))
        self.host("192.0.2.1", "noc@example.com")
        self.host("192.0.2.2", "abuse@registry.example.net")
        self.c.execute("INSERT INTO ports(ip, port, proto, state, tls) VALUES ('192.0.2.1', 443, 'tcp', 'open', ?)",
                       (json.dumps({"subject": "it@example.com", "sans": ["ca@issuer.example.net"]}),))

    def host(self, ip, abuse):
        self.c.execute("INSERT INTO hosts(ip, target_id, up, whois) VALUES (?,?,1,?)",
                       (ip, self.net, json.dumps({"rdap": {"abuse_email": abuse}})))

    def test_own_addresses_are_listed_and_others_are_left_out(self):
        with mock.patch.object(cache, "peek", return_value=[{"org": "Example", "email": "domains@example.com"}, None]):
            self.assertEqual(identities.collect(), 6)
            identities.collect()     # again: nothing is added twice
        got = {(r["value"], r["source"]) for r in db.rows("SELECT value, source FROM identities")}
        self.assertEqual(got, {("dmarc@example.com", "DNS record"), ("security@example.com", "DNS record"),
                               ("hostmaster@example.com", "DNS record"), ("noc@example.com", "Network registration"),
                               ("it@example.com", "Certificate"), ("domains@example.com", "Domain registration")})

    def test_one_seed_only(self):
        with mock.patch.object(cache, "peek", return_value=None):
            identities.collect([self.net])
        self.assertEqual({r["target_id"] for r in db.rows("SELECT target_id FROM identities")}, {self.net})

    def test_backfill_runs_once(self):
        with mock.patch.object(identities, "collect") as col:
            identities.backfill()
            identities.backfill()
        self.assertEqual(col.call_count, 1)
        self.assertNotIn(identities._BACKFILL_MARK, db.get_settings())

    def test_the_api_merges_sources_and_names_them(self):
        from easm import server
        with mock.patch.object(cache, "peek", return_value=None):
            identities.collect()
        bbot_engine.store_identities(self.tid, 1, {"security@example.com": "m", "asha.rao@example.com": "m"})
        d = server.identities()
        by = {r["name"]: r for r in d["rows"]}
        self.assertEqual((d["total"], len(d["rows"])), (6, 6))
        sec = by["security@example.com"]
        self.assertEqual((sec["type"], sec["domain"], sorted(sec["sources"]), sec["targets"], sec["privileged"]),
                         ("Privileged", "example.com", ["BBOT (public sources)", "DNS record"], ["example.com"], 1))
        self.assertIn("DNS record: TXT record of example.com", sec["evidence"])
        self.assertEqual(by["asha.rao@example.com"]["type"], "Person")
        self.assertEqual(by["dmarc@example.com"]["type"], "Role mailbox")
        self.assertIn(d["state"]["code"], ("off", "not_run", "not_installed"))


if __name__ == "__main__":
    unittest.main()
