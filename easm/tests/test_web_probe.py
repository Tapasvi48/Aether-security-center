"""Web services on ports nmap could not name: the short HTTPS / HTTP check, the second try after a silent first one,
and the scan notes that say why nikto, ZAP and the others did not run."""
import os
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock

os.environ.setdefault("EASM_DB_PATH", os.path.join(tempfile.mkdtemp(prefix="easm-webprobe-"), "t.db"))

from easm import enrich, sources  # noqa: E402

IP = "198.18.0.5"
S = {"screenshot_enabled": "0", "tlsx_enabled": "1", "sslscan_enabled": "0", "testssl_enabled": "0", "nikto_enabled": "1",
     "zap_enabled": "1", "wafw00f_enabled": "0", "whatweb_enabled": "0", "whatweb_tech": "0", "web_exposure_checks": "0"}


def port(n, svc="unknown", **kw):
    return {"port": n, "proto": "tcp", "service": svc, "source": "nmap", **kw}


class CandidateTests(unittest.TestCase):
    def test_only_open_tcp_ports_without_a_name(self):
        ports = [port(9999, "tcpwrapped"), port(7064), port(7065, "", service_hint="dlsrpn"), port(7066, "ssl/unknown"), port(443),
                 port(22, "ssh"), port(8080, "http"), dict(port(53), proto="udp"), port(2067, source="internetdb")]
        self.assertEqual(enrich.web_candidates(ports), [443, 7066, 7064, 7065, 9999])
        self.assertEqual(enrich.web_candidates([]), [])

    def test_names_found_are_filled_in_for_the_next_steps(self):
        ports = [port(7064), port(22, "ssh"), dict(port(7064), proto="udp")]
        er = {"ports": [{"port": 7064, "service": "https"}, {"port": 22, "service": "http"}, {"port": 7064, "service": ""}]}
        got = enrich.name_web_ports(ports, er)
        self.assertEqual([p["service"] for p in got], ["https", "ssh", "unknown"])
        self.assertEqual(ports[0]["service"], "unknown")
        self.assertEqual(enrich.web_targets(got), [(7064, "https")])
        self.assertEqual(enrich.name_web_ports(ports, None), ports)


class Page(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(404)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def log_message(self, *a):
        pass


class CheckTests(unittest.TestCase):
    def test_a_real_http_server_and_a_closed_port(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), Page)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        n = srv.server_address[1]
        try:
            self.assertEqual(enrich.web_check("127.0.0.1", [n]), ({n: "http"}, {}))   # a 404 is an answer
        finally:
            srv.shutdown()
            srv.server_close()
        self.assertEqual(enrich.web_check("127.0.0.1", [n]), ({}, {n: "connection refused"}))

    def test_https_first_and_a_tls_port_that_refuses_plain_http(self):
        asked = []

        def curl(url, **kw):
            asked.append(url)
            self.assertFalse(kw["follow"])
            if url == "https://example.com:7064/":
                return 200, {}, b"", url
            if url == "http://example.com:7065/":   # a TLS version our curl cannot speak
                return 400, {}, b"The plain HTTP request was sent to HTTPS port", url
            return None
        with mock.patch.object(enrich, "_curl_one", side_effect=curl):
            found, silent = enrich.web_check("example.com", [7064, 7065, 7066], {7066})
        self.assertEqual(found, {7064: "https", 7065: "https"})
        self.assertEqual(list(silent), [7066])
        self.assertNotIn("http://example.com:7064/", asked)
        self.assertNotIn("http://example.com:7066/", asked)   # nmap saw TLS: no plain-HTTP request


class HostTests(unittest.TestCase):
    """enrich_host with a fake site: `site` maps a port to [scheme, or a failure, per try]."""

    def host(self, ports, site, s=None, **rec):
        self.asked, tries = [], {}
        lock = threading.Lock()

        def curl(url, timeout=None, follow=True, max_bytes=0):
            sch, n = url.split("://")[0], int(url.rstrip("/").rsplit(":", 1)[1])
            with lock:
                self.asked.append(url)
                seq = site.get(n, ["timed out"])
                now = seq[min(tries.get(url, 0), len(seq) - 1)]
                tries[url] = tries.get(url, 0) + 1
            if now == sch:
                return 200, {}, b"<title>t</title>", url
            enrich._CURL_FAIL[url] = now if now not in ("http", "https") else "TLS handshake failed (x)" if sch == "https" else "empty reply"
            return None
        with mock.patch.object(enrich, "_curl_one", side_effect=curl), \
                mock.patch.object(enrich, "WEB_RETRY_PAUSE", 0), \
                mock.patch.object(enrich, "_known_web", side_effect=lambda ip, p: {k: v for k, v in self.old.items() if k in p}), \
                mock.patch.object(sources, "tool_exe", side_effect=lambda k: "/opt/zap/zap.sh" if k == "zap" else None), \
                mock.patch.object(enrich, "tls_probe", return_value=(None, [])) as tls, \
                mock.patch.object(enrich, "nikto_probe", return_value=[]) as nk, \
                mock.patch.object(enrich, "zap_probe", return_value=[]) as zp:
            out = enrich.enrich_host(IP, {"ports": ports, **rec}, {**S, **(s or {})}, "complete", allow_shot=False)
        self.nikto = sorted(c.args[1:3] for c in nk.call_args_list)
        self.zap = [c.args[1:3] for c in zp.call_args_list]
        self.tls = sorted(c.args[1] for c in tls.call_args_list)
        self.notes = {n["engine"]: n["text"] for n in out.get("tool_notes") or []}
        return out

    def setUp(self):
        self.old = {}

    def test_unnamed_ports_get_every_web_tool_by_name(self):
        out = self.host([port(7064), port(7065, "tcpwrapped"), port(22, "ssh")], {7064: ["https"], 7065: ["http"]},
                        scan_name="example.com")
        self.assertEqual([(w["port"], w["scheme"]) for w in out["web"]], [(7064, "https"), (7065, "http")])
        self.assertEqual(self.nikto, [(7064, "https"), (7065, "http")])
        self.assertEqual(self.zap, [(7064, "https"), (7065, "http")])
        self.assertEqual(self.tls, [7064])
        self.assertEqual({p["port"]: p["service"] for p in out["ports"]}, {7064: "https", 7065: "http"})
        self.assertTrue(all("example.com" in u for u in self.asked))
        self.assertFalse(any(":22/" in u for u in self.asked))
        self.assertEqual((self.notes, out["failed"]), ({}, set()))

    def test_ports_over_the_limit_are_named(self):
        self.host([port(n) for n in (443, 7064, 7065, 7066, 9444, 9445)], {n: ["https"] for n in (443, 7064, 7065, 7066, 9444, 9445)})
        self.assertEqual(self.nikto, [(443, "https"), (7064, "https"), (7065, "https"), (7066, "https")])
        self.assertIn("nikto skipped ports 9444, 9445 · ZAP skipped ports 9444, 9445", self.notes["web-limit"])

    def test_a_silent_unnamed_port_next_to_a_site_changes_nothing(self):
        out = self.host([port(443, "https"), port(5555)], {443: ["https"]})
        self.assertEqual(self.nikto, [(443, "https")])
        self.assertEqual((self.notes, out["failed"], out["silent"]), ({}, set(), {}))
        self.assertEqual(self.asked.count("https://198.18.0.5:5555/"), 1)

    def test_a_port_that_was_a_site_before_keeps_its_findings_while_silent(self):
        self.old = {7064: "https"}
        out = self.host([port(443, "https"), port(7064)], {443: ["https"]})
        self.assertEqual(out["failed"], {"nikto", "zap"})
        self.assertIn("port 7064 (timed out, tried twice): nikto, ZAP not run there", self.notes["web"])

    def test_second_try_after_a_silent_first(self):
        for fail in ("timed out", "connection refused", "connection reset while reading"):
            out = self.host([port(443, "https")], {443: [fail, "https"]})
            self.assertEqual(self.nikto, [(443, "https")], fail)
            self.assertEqual((self.notes, out["failed"], out["silent"]), ({}, set(), {}), fail)

    def test_second_try_of_unnamed_ports(self):
        out = self.host([port(7064)], {7064: ["timed out", "https"]})
        self.assertEqual([w["port"] for w in out["web"]], [7064])
        self.assertEqual(self.nikto, [(7064, "https")])

    def test_silent_twice_says_why_the_tools_did_not_run(self):
        out = self.host([port(443, "https"), port(7064)], {})
        self.assertEqual((self.nikto, self.zap, out["web"]), ([], [], []))
        self.assertEqual(self.notes["web"], "no web answer from 198.18.0.5 on ports 443, 7064 (timed out, tried twice): nikto, ZAP not run there")
        self.assertEqual(out["failed"], {"nikto", "zap"})
        self.assertEqual(self.asked.count("https://198.18.0.5:443/"), 2)

    def test_a_port_that_speaks_something_else_is_not_asked_again(self):
        self.host([port(2222)], {2222: ["answered, but not with HTTP"]})
        self.assertEqual(len(self.asked), 2)
        self.assertIn("port 2222 (answered, but not with HTTP)", self.notes["web"])

    def test_the_number_of_ports_asked_is_bounded(self):
        self.host([port(n) for n in range(20000, 20100)], {n: ["answered, but not with HTTP"] for n in range(20000, 20100)})
        self.assertEqual(len({u.rsplit(":", 1)[1] for u in self.asked}), enrich.WEB_CHECK_MAX)
        self.assertIn("100 ports of unknown service", self.notes["web-cap"])

    def test_web_probe_switched_off_asks_nothing(self):
        out = self.host([port(7064)], {7064: ["https"]}, {"httpx_enabled": "0"})
        self.assertEqual((self.asked, self.notes, out["web"]), ([], {}, []))

    def test_a_cancelled_scan_does_not_wait(self):
        ev = threading.Event()
        ev.set()
        t = time.time()
        with mock.patch.object(enrich.jobctx, "current_cancel", return_value=ev):
            self.assertFalse(enrich._web_pause())
        self.assertLess(time.time() - t, 1)


if __name__ == "__main__":
    unittest.main()
