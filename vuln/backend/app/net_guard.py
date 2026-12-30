"""Fail fast on public sites this network cannot reach.

The public intel layers (GitHub PoC, trickest, CIRCL, NVD, EPSS, CISA KEV, ExploitDB, ...)
make one request per CVE. On a network that blocks those sites every request waits for its
full timeout, so scoring a few thousand CVEs could take hours and the scan looked stuck.

After a few consecutive connection failures to a public host it is marked down for a while
and further requests to it fail at once; scoring carries on with whatever is cached. Hosts
the admin configured (CrowdStrike, Tenable.sc, ServiceNow) are never short-circuited.
The per-host state is also what the UI shows as "public sources reachable or not".
"""

import contextvars
import logging
import threading
import time
from datetime import datetime, timezone

import httpx

logger = logging.getLogger(__name__)

_PUBLIC_SUFFIXES = (
    "github.com", "githubusercontent.com", "gitlab.com", "cisa.gov", "first.org",
    "epss.cyentia.com", "nist.gov", "circl.lu", "sploitus.com", "attackerkb.com", "greynoise.io",
    "vulncheck.com", "projectdiscovery.io", "trickest.com", "exploit-db.com",
    # Vendor advisory sources (app/advisories): keyless, public documents only.
    "osv.dev", "osv-vulnerabilities.storage.googleapis.com", "api.msrc.microsoft.com",
    "www.cisco.com", "cert-portal.siemens.com", "security.access.redhat.com",
)
FAILURES_TO_TRIP = 3
DOWN_SECONDS = 15 * 60

_lock = threading.Lock()
_state: dict[str, dict] = {}


def _public(host: str) -> bool:
    host = (host or "").lower()
    return any(host == s or host.endswith("." + s) for s in _PUBLIC_SUFFIXES)


def _iso_ts(ts: float | None) -> str | None:
    return datetime.fromtimestamp(ts, timezone.utc).isoformat() if ts else None


def status() -> list[dict]:
    """Per public host: ok / down, last success, last error, and when a host marked down is
    tried again (retry_at)."""
    now = time.time()
    with _lock:
        return [
            {"host": host, "reachable": not (s.get("down_until", 0) > now) and s.get("fails", 0) < FAILURES_TO_TRIP,
             "fails": s.get("fails", 0), "down": s.get("down_until", 0) > now,
             "retry_at": _iso_ts(s.get("down_until")) if s.get("down_until", 0) > now else None,
             "last_ok": s.get("last_ok"), "last_error": s.get("last_error"), "last_error_at": s.get("last_error_at")}
            for host, s in sorted(_state.items())
        ]


def host_state(host: str) -> dict | None:
    host = (host or "").lower()
    return next((row for row in status() if row["host"] == host), None)


def reset(host: str | None = None) -> None:
    """Forget the failures of one host (or of every host) so the next request really tries it -
    used by the connectivity test and "Reset and retry all"."""
    with _lock:
        if host is None:
            _state.clear()
        else:
            _state.pop(host.lower(), None)


def _ok(host: str) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s.update(fails=0, down_until=0, last_ok=datetime.now(timezone.utc).isoformat())


def _failed(host: str, exc: Exception) -> None:
    with _lock:
        s = _state.setdefault(host, {})
        s["fails"] = s.get("fails", 0) + 1
        s["last_error"] = CERT_HINT if is_cert_error(exc) else type(exc).__name__
        s["last_error_at"] = datetime.now(timezone.utc).isoformat()
        if s["fails"] >= FAILURES_TO_TRIP and not s.get("down_until", 0) > time.time():
            s["down_until"] = time.time() + DOWN_SECONDS
            logger.warning("Public source %s unreachable (%s); skipping it for %d min",
                           host, s["last_error"], DOWN_SECONDS // 60)


_original = httpx.HTTPTransport.handle_request
_installed = False

# Behind a TLS-inspecting proxy (Zscaler and the like) the public feeds fail certificate checks.
# An admin can switch verification off for the PUBLIC, keyless feeds only - never for hosts that
# carry credentials (CrowdStrike, Tenable.sc, ServiceNow). A saved admin preference overrides the startup default.
PUBLIC_SSL_VERIFY_KEY = "public_ssl_verify"
_verify_public = True  # fail closed until startup loads the deployment settings


def set_public_verify(verify: bool) -> None:
    global _verify_public
    _verify_public = bool(verify)
    logger.info("Anonymous feed certificate fallback: %s", "off" if _verify_public else "enabled")


def public_verify() -> bool:
    return _verify_public


def offline() -> bool:
    """PUBLIC_INTEL_OFFLINE=1: never call the public intel feeds (tests, CI, air-gapped
    installs). Scoring then runs on what is cached - the test fixture fills those caches.
    Full offline mode (OFFLINE_MODE, see offline_mode()) implies it."""
    import os

    return (os.environ.get("PUBLIC_INTEL_OFFLINE", "").strip().lower() in ("1", "true", "yes")
            or offline_mode())


# Per-feed switches (app/prioritization/intel_feeds.py): URL prefixes of the feeds an admin turned
# off. A request under one of them is refused here, before any connection is made, so a feed that
# is off makes no outbound call even from a code path that forgot to check its switch. The
# feed's own Test button runs inside feed_test_bypass(), the one exception.
_feed_blocks: tuple[tuple[str, str], ...] = ()
_feed_bypass = contextvars.ContextVar("feed_test_bypass", default=False)


def set_feed_blocks(blocks) -> None:
    """[(url prefix, feed name)] of the feeds that are switched off; replaces the previous list."""
    global _feed_blocks
    _feed_blocks = tuple((str(p).strip().lower(), str(n)) for p, n in blocks if str(p or "").strip())


def feed_blocks() -> tuple[tuple[str, str], ...]:
    return _feed_blocks


def blocked_feed(url) -> str | None:
    """The name of the switched-off feed this URL belongs to, or None."""
    if not _feed_blocks or _feed_bypass.get():
        return None
    text = str(url).lower()
    for prefix, name in _feed_blocks:
        if text.startswith(prefix):
            return name
    return None


class feed_test_bypass:
    """Context manager: lets one admin connection test reach a feed that is switched off."""

    def __enter__(self):
        self._token = _feed_bypass.set(True)
        return self

    def __exit__(self, *exc):
        _feed_bypass.reset(self._token)
        return False


def public_exception(request: httpx.Request) -> bool:
    """Apply the admin exception only to anonymous reads from known feed hosts."""
    if _verify_public or request.method != "GET" or request.url.scheme != "https":
        return False
    if request.url.host not in {
        "www.cisa.gov", "api.first.org", "epss.cyentia.com", "services.nvd.nist.gov",
        "cve.circl.lu", "gitlab.com", "raw.githubusercontent.com",
    }:
        return False
    safe_headers = {"host", "user-agent", "accept", "accept-encoding", "connection",
                    "if-none-match", "if-modified-since", "cache-control", "range"}
    safe_params = {"cve", "cveid", "startindex", "resultsperpage", "lastmodstartdate",
                   "lastmodenddate", "pubstartdate", "pubenddate", "limit", "offset", "date"}
    return (not request.url.userinfo and set(request.headers) <= safe_headers
            and all(key.lower() in safe_params for key in request.url.params))


def unknown_issuer(exc: BaseException) -> bool:
    """Recognize issuer failures even when httpcore wraps the TLS exception."""
    import ssl

    for _ in range(8):
        if exc is None:
            break
        if isinstance(exc, ssl.SSLCertVerificationError):
            code = getattr(exc, "verify_code", None)
            if code in {2, 18, 19, 20, 21, 27}:
                return True
        message = str(exc).lower()
        if (isinstance(exc, ssl.SSLCertVerificationError) or is_cert_error(exc)) and any(
            marker in message for marker in (
                "unknown ca", "unknown authority", "untrusted root", "not trusted by the trust provider",
                "unable to get local issuer", "self-signed certificate", "self signed certificate",
                "unable to verify the first certificate", "root certificate which is not trusted",
            )
        ):
            return True
        exc = exc.__cause__ or exc.__context__
    return False


def _guarded(self, request: httpx.Request) -> httpx.Response:
    host = request.url.host
    if offline_mode() and not allowed_host(host):
        raise httpx.ConnectError(offline_message(host), request=request)
    switched_off = blocked_feed(request.url)
    if switched_off:
        raise httpx.ConnectError(f"{host} not contacted: {switched_off} is switched off "
                                 "(Feeds & external connections)", request=request)
    if not _public(host):
        return _original(self, request)
    if offline():
        raise httpx.ConnectError(f"{host} skipped: public intel is offline (PUBLIC_INTEL_OFFLINE)", request=request)
    with _lock:
        st = dict(_state.get(host, {}))
    if st.get("down_until", 0) > time.time():
        until = datetime.fromtimestamp(st["down_until"], timezone.utc).strftime("%H:%M UTC")
        raise httpx.ConnectError(
            f"{host} skipped: unreachable from this network ({FAILURES_TO_TRIP} failed attempts, last "
            f"{'certificate not trusted' if st.get('last_error') == CERT_HINT else st.get('last_error') or 'connection error'}; retry after {until} - or run the connectivity test)",
            request=request)
    try:
        try:
            response = _original(self, request)
        except httpx.ConnectError as exc:
            if not public_exception(request) or not unknown_issuer(exc):
                raise
            logger.warning("Retrying anonymous HTTPS feed on %s with an untrusted issuer", host)
            response = _original(_insecure_for(request), request)
    except (httpx.ConnectError, httpx.ConnectTimeout, httpx.ReadTimeout, httpx.ProxyError) as exc:
        _failed(host, exc)
        raise
    _ok(host)
    return response


_insecure_by_proxy: dict[str, httpx.HTTPTransport] = {}


def _insecure_for(request: httpx.Request) -> httpx.HTTPTransport:
    """The fallback transport for a public feed - through the same proxy the
    client would use (HTTPS_PROXY / NO_PROXY), so switching checks off never drops the proxy."""
    proxy = proxy_for(str(request.url))
    key = proxy or ""
    with _lock:
        transport = _insecure_by_proxy.get(key)
        if transport is None:
            transport = httpx.HTTPTransport(verify=False, proxy=proxy)
            _insecure_by_proxy[key] = transport
    return transport


def proxy_for(url: str) -> str | None:
    """The proxy httpx uses for `url` from the environment (HTTPS_PROXY / HTTP_PROXY /
    ALL_PROXY, NO_PROXY honoured), or None for a direct connection. Python does not read PAC
    files or the Windows / macOS proxy settings - see docs/network.md."""
    import urllib.request
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    proxies = urllib.request.getproxies_environment()
    host = parts.hostname or ""
    if proxies.get("no") and urllib.request.proxy_bypass_environment(host, proxies):
        return None
    proxy = proxies.get(parts.scheme) or proxies.get("all")
    if proxy and "://" not in proxy:
        proxy = "http://" + proxy
    return proxy or None


def mask_proxy(proxy: str | None) -> str | None:
    """A proxy URL with any user:password replaced, safe to show and log."""
    if not proxy:
        return None
    from urllib.parse import urlsplit

    parts = urlsplit(proxy)
    if parts.username or parts.password:
        netloc = "***:***@" + (parts.hostname or "") + (f":{parts.port}" if parts.port else "")
        return parts._replace(netloc=netloc).geturl()
    return proxy


_original_async = httpx.AsyncHTTPTransport.handle_async_request


async def _guarded_async(self, request: httpx.Request) -> httpx.Response:
    if offline_mode() and not allowed_host(request.url.host):
        raise httpx.ConnectError(offline_message(request.url.host), request=request)
    switched_off = blocked_feed(request.url)
    if switched_off:
        raise httpx.ConnectError(f"{request.url.host} not contacted: {switched_off} is switched off "
                                 "(Feeds & external connections)", request=request)
    return await _original_async(self, request)


def install() -> None:
    """Idempotent; called once at app start. httpx's transports get the public-feed guard and the
    offline-mode check; the socket layer gets the offline-mode guard (install_socket_guard)."""
    global _installed
    if not _installed:
        httpx.HTTPTransport.handle_request = _guarded
        httpx.AsyncHTTPTransport.handle_async_request = _guarded_async
        _installed = True
    install_socket_guard()


# ---------------------------------------------------------------------------
# Certificate trust (Zscaler and other TLS-inspecting proxies)
# ---------------------------------------------------------------------------
# A TLS-inspecting proxy re-signs every HTTPS site with its own root certificate. That root
# is installed in the laptop's own trust store by IT, but Python does not read the OS store:
# httpx trusts certifi's bundle only, so CISA KEV, FIRST EPSS, NVD and the rest fail with
# CERTIFICATE_VERIFY_FAILED. On Python 3.13 there is a second cause: VERIFY_X509_STRICT is on
# by default and rejects proxy roots whose Basic Constraints are not marked critical
# (Zscaler's root among them).
#
# Fix, applied to every httpx client in the process (certificates are still verified,
# including the host name):
#  1. the OS trust store via `truststore`, when it is installed (pip install truststore);
#  2. plus certifi's bundle;
#  3. plus every extra root CA found in: EXTRA_CA_BUNDLE / SSL_CERT_FILE / REQUESTS_CA_BUNDLE
#     (a PEM file), EXTRA_CA_DIR, /certs (Docker), the repository's certs/ and backend/certs/;
#  4. without the X.509 strict flag (SSL_STRICT_X509=1 keeps it).

_ssl_ctx = None
_trust_info: dict = {"os_store": False, "os_certificates": 0, "extra_files": [], "strict_x509": True, "skipped": []}


def _env_on(name: str, default: bool) -> bool:
    import os

    raw = os.environ.get(name, "").strip().lower()
    if not raw:
        return default
    return raw not in ("0", "false", "no", "off")


def _candidate_ca_files() -> list[str]:
    import glob
    import os

    files: list[str] = []
    for var in ("EXTRA_CA_BUNDLE", "SSL_CERT_FILE", "REQUESTS_CA_BUNDLE"):
        value = os.environ.get(var, "").strip()
        if value and os.path.isfile(value) and value not in files and value != _MERGED_BUNDLE:
            files.append(value)
    here = os.path.dirname(os.path.abspath(__file__))
    folders = [os.environ.get("EXTRA_CA_DIR", "").strip(), "/certs",
               os.path.join(here, "..", "..", "certs"), os.path.join(here, "..", "certs")]
    seen: set[str] = set()
    for folder in folders:
        if not folder:
            continue
        real = os.path.realpath(folder)
        if real in seen or not os.path.isdir(real):
            continue
        seen.add(real)
        for pattern in ("*.pem", "*.crt", "*.cer"):
            for f in sorted(glob.glob(os.path.join(real, pattern))):
                if f not in files:
                    files.append(f)
    return files


def _pem_text(path: str) -> str | None:
    """PEM text of a certificate file; DER files (a Windows .cer export) are converted."""
    import ssl

    data = open(path, "rb").read()
    text = data.decode("utf-8", "ignore")
    if "BEGIN CERTIFICATE" in text:
        return text
    try:
        return ssl.DER_cert_to_PEM_cert(data)
    except Exception:  # noqa: BLE001
        return None


_MERGED_BUNDLE = "/tmp/vuln-platform-ca-bundle.pem"


def build_ssl_context():
    """The SSL context every outbound HTTPS call uses (see the note above). Always verifies."""
    import ssl

    import certifi

    global _trust_info
    info = {"os_store": False, "os_certificates": 0, "extra_files": [],
            "strict_x509": _env_on("SSL_STRICT_X509", False), "skipped": []}
    ctx = None
    if _env_on("SSL_USE_OS_TRUST_STORE", True):
        try:
            import truststore  # optional: pip install truststore

            ctx = truststore.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            ctx.load_verify_locations(cafile=certifi.where())
            info["os_store"] = True
        except ImportError:
            ctx = None
        except Exception:  # noqa: BLE001 - fall back to certifi
            logger.exception("Could not use the OS trust store; using certifi's bundle")
            ctx = None
    if ctx is None:
        ctx = ssl.create_default_context(cafile=certifi.where())
    if _env_on("SSL_USE_OS_TRUST_STORE", True):
        info["os_certificates"] = _load_os_roots(ctx)
        info["os_store"] = info["os_store"] or info["os_certificates"] > 0
    for path in _candidate_ca_files():
        pem = _pem_text(path)
        if not pem:
            info["skipped"].append(path)
            logger.warning("Skipped %s: not a certificate (export it as PEM / Base-64)", path)
            continue
        try:
            ctx.load_verify_locations(cadata=pem)
            info["extra_files"].append(path)
        except ssl.SSLError as exc:
            info["skipped"].append(path)
            logger.warning("Skipped %s: %s", path, exc)
    strict = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict:
        try:
            if info["strict_x509"]:
                ctx.verify_flags |= strict
            else:
                ctx.verify_flags &= ~strict
        except (AttributeError, ValueError):
            info["strict_x509"] = bool(ctx.verify_flags & strict)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    _trust_info = info
    return ctx


def _load_os_roots(ctx) -> int:
    """Adds the operating system's own trusted roots to `ctx` with the standard library alone,
    so a Zscaler or VPN root that IT installed works even where truststore is missing. On
    Windows that is the ROOT and CA stores (the ones the browser uses); elsewhere OpenSSL's
    default locations (/etc/ssl/certs and the like). Returns how many certificates were read."""
    import ssl
    import sys

    count = 0
    if sys.platform == "win32":
        server_auth = "1.3.6.1.5.5.7.3.1"
        for store in ("ROOT", "CA"):
            try:
                found = ssl.enum_certificates(store)  # type: ignore[attr-defined]
            except Exception:  # noqa: BLE001
                continue
            for der, encoding, trust in found:
                if encoding != "x509_asn" or not (trust is True or server_auth in trust):
                    continue
                try:
                    ctx.load_verify_locations(cadata=der)
                    count += 1
                except (ssl.SSLError, ValueError):
                    continue
        return count
    try:
        before = len(ctx.get_ca_certs())
        ctx.load_default_certs(ssl.Purpose.SERVER_AUTH)
        count = max(0, len(ctx.get_ca_certs()) - before)
    except Exception:  # noqa: BLE001 - truststore contexts may not list or load them
        pass
    return count


UPLOAD_DIR_NAME = "certs"


def _upload_dir() -> str:
    """backend/certs: read at start (see _candidate_ca_files) and writable in Docker too,
    where the repository's certs/ is mounted read-only."""
    import os

    return os.path.realpath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", UPLOAD_DIR_NAME))


def add_root_certificate(data: bytes, filename: str = "") -> dict:
    """Trust one more root CA (an admin's upload of the company / Zscaler / VPN root), at once
    and after a restart: it is checked, saved to backend/certs and loaded into the live
    context every client shares, and the "unreachable" marks are cleared so feeds retry now.
    Certificates are still verified; this only adds an issuer to trust."""
    import hashlib
    import os
    import ssl

    text = data.decode("utf-8", "ignore")
    if "BEGIN CERTIFICATE" in text:
        pem = text
    else:
        try:
            pem = ssl.DER_cert_to_PEM_cert(data)
        except Exception as exc:  # noqa: BLE001
            raise ValueError("Not a certificate. Export it from Windows as .cer (DER or Base-64) or as .pem.") from exc
    try:
        probe_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        probe_ctx.load_verify_locations(cadata=pem)
        certs = probe_ctx.get_ca_certs()
    except (ssl.SSLError, ValueError) as exc:
        raise ValueError(f"Not a readable certificate: {exc}") from exc
    if not certs:
        raise ValueError("The file holds no CA certificate (a server's own certificate cannot be used as a root).")
    subject = ", ".join(f"{k}={v}" for rdn in certs[0].get("subject", ()) for k, v in rdn)
    folder = _upload_dir()
    os.makedirs(folder, exist_ok=True)
    digest = hashlib.sha256(pem.encode()).hexdigest()[:12]
    stem = "".join(c if c.isalnum() or c in "-_" else "-" for c in os.path.splitext(os.path.basename(filename))[0])[:40] or "root"
    path = os.path.join(folder, f"uploaded-{stem}-{digest}.pem")
    with open(path, "w") as out:
        out.write(pem.strip() + "\n")
    ctx = ssl_context()
    ctx.load_verify_locations(cadata=pem)
    if path not in _trust_info["extra_files"]:
        _trust_info["extra_files"].append(path)
    reset()
    logger.info("Trusted an uploaded root certificate: %s", subject)
    return {"subject": subject, "file": os.path.basename(path), "certificates": len(certs)}


def ssl_context():
    global _ssl_ctx
    if _ssl_ctx is None:
        _ssl_ctx = build_ssl_context()
    return _ssl_ctx


def trust_info() -> dict:
    """What the process trusts, for the Public sources panel and troubleshooting."""
    import os

    ssl_context()
    return {
        "os_trust_store": _trust_info["os_store"],
        "os_certificates": _trust_info.get("os_certificates", 0),
        "extra_certificates": [os.path.basename(f) for f in _trust_info["extra_files"]],
        "skipped_files": [os.path.basename(f) for f in _trust_info["skipped"]],
        "strict_x509": _trust_info["strict_x509"],
    }


_patched_transports = False


def install_trust() -> None:
    """Make every httpx client that asks for default verification (verify=True) use
    ssl_context(). Explicit contexts and an admin's verify=False for a self-signed internal
    server are left alone. Also writes certifi + the extra CAs to one bundle for libraries
    that read REQUESTS_CA_BUNDLE (requests, urllib)."""
    import os

    global _patched_transports
    if not _patched_transports:
        for cls in (httpx.HTTPTransport, httpx.AsyncHTTPTransport):
            original_init = cls.__init__

            def __init__(self, *args, __orig=original_init, **kwargs):
                if kwargs.get("verify", True) is True and not args:
                    kwargs["verify"] = ssl_context()
                __orig(self, *args, **kwargs)

            cls.__init__ = __init__
        _patched_transports = True
    ctx_files = _candidate_ca_files()
    if ctx_files:
        try:
            import certifi

            with open(_MERGED_BUNDLE, "w") as out:
                out.write(open(certifi.where()).read())
                for f in ctx_files:
                    pem = _pem_text(f)
                    if pem:
                        out.write("\n" + pem.strip() + "\n")
            os.environ.setdefault("REQUESTS_CA_BUNDLE", _MERGED_BUNDLE)
        except Exception:  # noqa: BLE001 - never block startup on this
            logger.exception("Could not write the merged CA bundle")
    info = trust_info()
    logger.info("TLS trust: OS store %s, extra root CAs %s, strict X.509 %s",
                "on" if info["os_trust_store"] else "off (pip install truststore)",
                ", ".join(info["extra_certificates"]) or "none", "on" if info["strict_x509"] else "off")


def install_extra_cas(folder: str | None = None) -> int:
    """Kept for callers of the old name: installs the trust settings above and returns how
    many extra certificate files are trusted. `folder` is added as EXTRA_CA_DIR if given."""
    import os

    global _ssl_ctx
    if folder:
        os.environ.setdefault("EXTRA_CA_DIR", folder)
    _ssl_ctx = None
    install_trust()
    return len(_trust_info["extra_files"])


def is_cert_error(exc: BaseException) -> bool:
    text = f"{type(exc).__name__} {exc}"
    return "CERTIFICATE_VERIFY_FAILED" in text or "certificate verify failed" in text.lower()


CERT_HINT = ("TLS certificate not trusted - a TLS-inspecting proxy such as Zscaler is likely "
             "re-signing this site. Upload its root certificate with Add root certificate on the "
             "connectivity panel (or put it in certs/, see certs/README.md).")


# ---------------------------------------------------------------------------
# Outbound URL checks for admin-configured integrations
# ---------------------------------------------------------------------------
# Every integration that carries credentials (Jira, ServiceNow, CrowdStrike, Teams) is
# configured with a URL an admin types in. The checks below are the common floor applied
# before such a URL is stored or called: https only (credentials never travel in clear
# text), a real host name, no user:password@ part (which would smuggle credentials or
# disguise the real host), no fragment. Where the service lives on a known set of
# domains (Microsoft Teams webhooks), the host must also be on that list - the URL is then
# not a way to make this server call an arbitrary internal address.


class UnsafeUrlError(ValueError):
    """A configured URL failed the outbound checks. The message is safe to show an admin."""


def validate_outbound_url(url: str, *, label: str = "URL",
                          allowed_suffixes: tuple[str, ...] | None = None) -> str:
    """Returns the URL normalised (stripped, no trailing slash) or raises UnsafeUrlError."""
    from urllib.parse import urlsplit

    text = (url or "").strip()
    if not text:
        raise UnsafeUrlError(f"{label} is empty.")
    if any(ch in text for ch in ("\n", "\r", "\t", " ")):
        raise UnsafeUrlError(f"{label} must not contain spaces or line breaks.")
    try:
        parts = urlsplit(text)
        port = parts.port  # raises ValueError on a malformed port
    except ValueError as exc:
        raise UnsafeUrlError(f"{label} is not a valid URL.") from exc
    if parts.scheme.lower() != "https":
        raise UnsafeUrlError(f"{label} must start with https://")
    host = (parts.hostname or "").lower().rstrip(".")
    if not host:
        raise UnsafeUrlError(f"{label} has no host name.")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise UnsafeUrlError(f"{label} must not contain a user name or password.")
    if parts.fragment:
        raise UnsafeUrlError(f"{label} must not contain a # fragment.")
    if port is not None and not (0 < port < 65536):
        raise UnsafeUrlError(f"{label} has an invalid port.")
    if allowed_suffixes is not None and not any(
        host == suffix or host.endswith("." + suffix) for suffix in allowed_suffixes
    ):
        raise UnsafeUrlError(
            f"{label} host {host} is not allowed here (expected a host under: "
            + ", ".join(allowed_suffixes) + ")."
        )
    return text.rstrip("/") if not parts.query else text


# ---------------------------------------------------------------------------
# Offline mode (air-gapped VM): no outbound connection at all
# ---------------------------------------------------------------------------
# OFFLINE_MODE=1 (or the admin setting "offline_mode", System > Offline mode) turns this process
# into one that never talks to anything outside the machine: public feeds, CrowdStrike, Tenable,
# Jira, ServiceNow, Teams, SMTP, IMAP / Graph, LDAP, Ollama, External ASM's sources and webhooks.
#
# One choke point covers every client library: the socket module itself. socket.socket.connect /
# connect_ex / sendto / sendmsg refuse any destination that is not loopback or an allowed host, and
# getaddrinfo / gethostbyname / gethostbyaddr refuse to resolve names that are not allowed, so not
# even a DNS query leaves the box. httpx, requests / urllib3, urllib, smtplib, imaplib and ldap3 all
# open their connections through these functions; httpx is also checked before it starts, for a clear
# message. PostgreSQL is reached by libpq (C) and is not affected; its host is allowed anyway.
# Child processes (nmap, nuclei ... of External ASM) are not Python sockets: External ASM's scans and
# schedulers are switched off in offline mode instead (app/offline.py, app/easm/embedded.py).
#
# Allowed: loopback (localhost, 127.0.0.0/8, ::1), Unix sockets, the database host of DATABASE_URL,
# and names / addresses listed in OFFLINE_ALLOW_HOSTS (comma separated) - e.g. an Ollama on the VM.
# Listening sockets (the API server itself) are never touched: bind / accept are not guarded.

OFFLINE_MODE_KEY = "offline_mode"
_offline_setting = False
_TRUE = ("1", "true", "yes", "on")


class OfflineModeError(ConnectionRefusedError):
    """An outbound connection refused because offline mode is on. An OSError, so every client
    library reports it as an ordinary connection failure."""


def _env_offline() -> bool:
    import os

    return os.environ.get("OFFLINE_MODE", "").strip().lower() in _TRUE


def offline_mode() -> bool:
    """True when this installation must make no outbound call at all (OFFLINE_MODE env or the
    admin setting)."""
    return _offline_setting or _env_offline()


def offline_source() -> str | None:
    """Where offline mode comes from: "env" (OFFLINE_MODE, cannot be switched off in the UI),
    "setting" (the admin switch) or None (off)."""
    if _env_offline():
        return "env"
    return "setting" if _offline_setting else None


def set_offline_setting(on: bool) -> None:
    global _offline_setting
    _offline_setting = bool(on)
    _allowed_cache.clear()
    if _offline_setting:
        _drop_proxy_env()
    elif not _env_offline():
        _restore_proxy_env()
    logger.warning("Offline mode setting %s (environment OFFLINE_MODE: %s)",
                   "on" if _offline_setting else "off", "on" if _env_offline() else "off")


def offline_message(host: str | None = None) -> str:
    where = f"{host} " if host else ""
    return (f"{where}not contacted: offline mode is on (OFFLINE_MODE) - this installation makes no "
            "outbound calls. Data already in the database is used as it is.")


_allowed_cache: dict[str, bool] = {}


def _configured_allow() -> set[str]:
    """Host names / addresses allowed in offline mode besides loopback: the DB host and
    OFFLINE_ALLOW_HOSTS."""
    import os
    from urllib.parse import urlsplit

    names: set[str] = set()
    for raw in os.environ.get("OFFLINE_ALLOW_HOSTS", "").split(","):
        if raw.strip():
            names.add(raw.strip().lower().rstrip("."))
    url = os.environ.get("DATABASE_URL", "")
    if url:
        try:
            host = (urlsplit(url).hostname or "").lower()
            if host:
                names.add(host)
        except ValueError:
            pass
    return names


def _is_loopback(host: str) -> bool:
    import ipaddress

    if host in ("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback") or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host.split("%", 1)[0])
    except ValueError:
        return False
    if ip.is_loopback or ip.is_unspecified:
        return True
    mapped = getattr(ip, "ipv4_mapped", None)
    return bool(mapped and mapped.is_loopback)


def allowed_host(host) -> bool:
    """May this host / address be contacted while offline mode is on?"""
    if host is None:
        return True
    if isinstance(host, bytes):
        host = host.decode("ascii", "ignore")
    import os

    host = str(host).strip().lower().rstrip(".").strip("[]")
    if not host:
        return True
    key = f"{host}|{os.environ.get('OFFLINE_ALLOW_HOSTS', '')}|{os.environ.get('DATABASE_URL', '')}"
    cached = _allowed_cache.get(key)
    if cached is not None:
        return cached
    ok = _is_loopback(host)
    if not ok:
        allow = _configured_allow()
        ok = host in allow
        if not ok:
            # An address an allowed name resolves to (the DB host's container IP, a listed VM host).
            for name in allow:
                try:
                    infos = _orig_getaddrinfo(name, None)
                except OSError:
                    continue
                if any(str(info[4][0]).split("%", 1)[0].lower() == host for info in infos):
                    ok = True
                    break
    if len(_allowed_cache) > 4096:
        _allowed_cache.clear()
    _allowed_cache[key] = ok
    return ok


def _dest_host(address):
    """The host part of a socket address, or None for a Unix socket / unknown form (allowed)."""
    if isinstance(address, tuple) and address:
        return address[0]
    return None


import socket as _socket  # noqa: E402

_orig_getaddrinfo = _socket.getaddrinfo
_orig_gethostbyname = _socket.gethostbyname
_orig_gethostbyname_ex = _socket.gethostbyname_ex
_orig_gethostbyaddr = _socket.gethostbyaddr
_orig_connect = _socket.socket.connect
_orig_connect_ex = _socket.socket.connect_ex
_orig_sendto = _socket.socket.sendto
_orig_sendmsg = getattr(_socket.socket, "sendmsg", None)
_socket_guard_installed = False


def _refuse(host) -> None:
    logger.warning("Offline mode: refused an outbound connection to %s", host)
    raise OfflineModeError(offline_message(str(host)))


def _numeric(host) -> bool:
    import ipaddress

    try:
        ipaddress.ip_address(str(host).split("%", 1)[0].strip("[]"))
        return True
    except ValueError:
        return False


def _g_getaddrinfo(host, *args, **kwargs):
    if offline_mode() and host is not None and not _numeric(host) and not allowed_host(host):
        logger.warning("Offline mode: refused to resolve %s", host)
        raise _socket.gaierror(_socket.EAI_NONAME, offline_message(str(host)))
    return _orig_getaddrinfo(host, *args, **kwargs)


def _g_gethostbyname(host):
    if offline_mode() and not _numeric(host) and not allowed_host(host):
        raise _socket.gaierror(_socket.EAI_NONAME, offline_message(str(host)))
    return _orig_gethostbyname(host)


def _g_gethostbyname_ex(host):
    if offline_mode() and not _numeric(host) and not allowed_host(host):
        raise _socket.gaierror(_socket.EAI_NONAME, offline_message(str(host)))
    return _orig_gethostbyname_ex(host)


def _g_gethostbyaddr(host):
    # A reverse lookup of any address but loopback / an allowed host is a DNS query to the outside.
    if offline_mode() and not allowed_host(host):
        raise _socket.herror(1, offline_message(str(host)))
    return _orig_gethostbyaddr(host)


def _g_connect(self, address):
    if offline_mode() and self.family != getattr(_socket, "AF_UNIX", -1) and not allowed_host(_dest_host(address)):
        _refuse(_dest_host(address))
    return _orig_connect(self, address)


def _g_connect_ex(self, address):
    if offline_mode() and self.family != getattr(_socket, "AF_UNIX", -1) and not allowed_host(_dest_host(address)):
        _refuse(_dest_host(address))
    return _orig_connect_ex(self, address)


def _g_sendto(self, data, *args):
    address = args[-1] if args else None
    if offline_mode() and self.family != getattr(_socket, "AF_UNIX", -1) and not allowed_host(_dest_host(address)):
        _refuse(_dest_host(address))
    return _orig_sendto(self, data, *args)


def _g_sendmsg(self, buffers, ancdata=(), flags=0, address=None):
    if (offline_mode() and address is not None and self.family != getattr(_socket, "AF_UNIX", -1)
            and not allowed_host(_dest_host(address))):
        _refuse(_dest_host(address))
    if address is None:
        return _orig_sendmsg(self, buffers, ancdata, flags)
    return _orig_sendmsg(self, buffers, ancdata, flags, address)


def _url_host(url) -> str | None:
    from urllib.parse import urlsplit

    try:
        return urlsplit(str(url)).hostname
    except ValueError:
        return None


def _patch_url_clients() -> None:
    """A proxy (HTTPS_PROXY) is reached on its own address, so the socket guard alone would let a
    request through a proxy on loopback. requests and urllib are therefore also checked on the URL
    they are asked for (httpx is checked in _guarded)."""
    try:
        import requests.adapters

        orig_send = requests.adapters.HTTPAdapter.send

        def send(self, request, *args, **kwargs):
            host = _url_host(request.url)
            if offline_mode() and not allowed_host(host):
                raise requests.exceptions.ConnectionError(offline_message(host), request=request)
            return orig_send(self, request, *args, **kwargs)

        requests.adapters.HTTPAdapter.send = send
    except ImportError:  # requests is optional
        pass
    import urllib.error
    import urllib.request

    orig_open = urllib.request.OpenerDirector.open

    def open_(self, fullurl, *args, **kwargs):
        url = fullurl.full_url if isinstance(fullurl, urllib.request.Request) else fullurl
        host = _url_host(url)
        if offline_mode() and str(url).lower().startswith(("http:", "https:", "ftp:")) and not allowed_host(host):
            raise urllib.error.URLError(OfflineModeError(offline_message(host)))
        return orig_open(self, fullurl, *args, **kwargs)

    urllib.request.OpenerDirector.open = open_


_PROXY_VARS = ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy")


_dropped_proxy_env: dict[str, str] = {}


def _drop_proxy_env() -> None:
    """In offline mode no proxy is used: a proxy is a way out."""
    import os

    for var in _PROXY_VARS:
        value = os.environ.pop(var, None)
        if value:
            _dropped_proxy_env[var] = value
    if _dropped_proxy_env:
        logger.warning("Offline mode: ignoring the proxy settings %s", ", ".join(sorted(_dropped_proxy_env)))


def _restore_proxy_env() -> None:
    import os

    for var, value in _dropped_proxy_env.items():
        os.environ.setdefault(var, value)
    _dropped_proxy_env.clear()


def install_socket_guard() -> None:
    """Idempotent. The guards check offline_mode() on every call, so switching offline mode on or
    off needs no restart; while it is off they only add one function call."""
    global _socket_guard_installed
    if _env_offline():
        _drop_proxy_env()
    if _socket_guard_installed:
        return
    _patch_url_clients()
    _socket.getaddrinfo = _g_getaddrinfo
    _socket.gethostbyname = _g_gethostbyname
    _socket.gethostbyname_ex = _g_gethostbyname_ex
    _socket.gethostbyaddr = _g_gethostbyaddr
    _socket.socket.connect = _g_connect
    _socket.socket.connect_ex = _g_connect_ex
    _socket.socket.sendto = _g_sendto
    if _orig_sendmsg is not None:
        _socket.socket.sendmsg = _g_sendmsg
    _socket_guard_installed = True


def offline_status() -> dict:
    """For the API and the UI."""
    import os

    return {
        "offline_mode": offline_mode(),
        "source": offline_source(),
        "env": _env_offline(),
        "setting": _offline_setting,
        "public_intel_offline": offline(),
        "allowed_hosts": sorted({"localhost", "127.0.0.1", "::1"} | _configured_allow()),
        "extra_allowed": [h.strip() for h in os.environ.get("OFFLINE_ALLOW_HOSTS", "").split(",") if h.strip()],
    }
