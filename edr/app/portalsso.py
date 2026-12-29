"""Sign-in tickets from Aether Portal (the one Security Center sign-in page for EASM, VulnManagement and this console).

The portal signs a short-lived ticket with a secret it shares with this console only (PORTAL_SECRET here, the portal's
PORTAL_EDR_SECRET there). The browser carries a `login` ticket to GET /api/auth/portal, and the console trades it for
its own session (app/auth.py). When the portal takes someone's access away it posts a `revoke` ticket to
POST /api/auth/portal/revoke. This module only checks tickets; sessions and roles are app/auth.py.

Standard library only, and the same algorithm as portal/ticket.py (each console keeps its own copy):

    token = "pt1." + B + "." + b64url_nopad(HMAC_SHA256(secret_bytes, ("pt1." + B).encode()))
    B     = b64url_nopad(json.dumps(payload, separators=(",", ":")).encode())

payload: typ login|revoke, iss "aether-portal", aud "edr", jti (32 hex), iat, exp (= iat + 60), sub (portal user id),
username, email (str|null), name, role (viewer|admin; null for revoke), org (unused here).

Refused: a secret shorter than 32 characters (the feature is off), a bad signature (constant-time compare), another
typ / issuer / audience, iat more than 30 s in the future, exp more than 30 s in the past, a lifetime above 60 s, and a
jti seen before (the caller passes a replay store that keeps used jti values until exp + 300 s).
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import time

PREFIX = "pt1"
ISSUER = "aether-portal"
AUDIENCE = "edr"
AUDIENCES = ("easm", "vuln", "edr")
TYPES = ("login", "revoke")
TTL = 60              # seconds a ticket lives
LEEWAY = 30           # clock skew allowed on iat (future) and exp (past)
REPLAY_KEEP = 300     # a used jti is remembered until exp + this
MIN_SECRET = 32
MAX_TOKEN = 4096
_JTI_RE = re.compile(r"^[0-9a-f]{32}$")
_B64_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class TicketError(ValueError):
    """The ticket is not acceptable. str(e) is a short reason that is safe to show to the user."""


# ------------------------------------------------------------------ settings (read on every call: tests change them)
def secret():
    return os.environ.get("PORTAL_SECRET", "")


def secret_ok(value):
    return isinstance(value, str) and len(value) >= MIN_SECRET


def enabled():
    """Portal sign-in is on only with a shared secret of at least 32 characters."""
    return secret_ok(secret())


def portal_only():
    return enabled() and os.environ.get("PORTAL_ONLY", "").strip().lower() in ("1", "true", "yes", "on")


def portal_url():
    """PORTAL_URL (the portal as the browser sees it) when it is a plain http(s) address, or a path on this origin
    ("/" behind the Security Center one-port gateway, where the portal is at the root), else ""."""
    raw = os.environ.get("PORTAL_URL", "").strip()
    if re.match(r"^/(?![/\\])[A-Za-z0-9._~/-]*$", raw):      # relative: "/" or "/portal" (never "//host")
        return raw.rstrip("/") or "/"
    u = raw.rstrip("/")
    return u if re.match(r"^https?://[^\s\"'<>]+$", u, re.I) else ""


def portal_url_relative():
    return portal_url().startswith("/")


# ------------------------------------------------------------------ encoding
def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text):
    if not isinstance(text, str) or not _B64_RE.match(text):
        raise TicketError("malformed ticket")
    try:
        return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except ValueError:
        raise TicketError("malformed ticket")


def _sig(key, signed):
    return b64url(hmac.new(key.encode("utf-8"), signed.encode("ascii"), hashlib.sha256).digest())


def sign(payload, key):
    """Encode and sign a payload as-is (used by the tests; the portal mints the real tickets)."""
    if not secret_ok(key):
        raise TicketError("portal sign-in is not configured (secret missing or shorter than 32 characters)")
    body = b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signed = f"{PREFIX}.{body}"
    return f"{signed}.{_sig(key, signed)}"


def mint(key, *, typ, sub, username, role=None, aud=AUDIENCE, name="", email=None, org=None, now=None, ttl=TTL):
    """A signed ticket, exactly as the portal makes one (tests and manual checks)."""
    iat = int(time.time() if now is None else now)
    payload = {"typ": typ, "iss": ISSUER, "aud": aud, "jti": secrets.token_hex(16), "iat": iat, "exp": iat + int(ttl),
               "sub": str(sub), "username": str(username), "email": email or None, "name": str(name or username),
               "role": None if typ == "revoke" else role, "org": org or None}
    return sign(payload, key)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


# ------------------------------------------------------------------ verify
def verify(token, *, typ, key=None, aud=AUDIENCE, now=None, replay=None):
    """The payload of a valid, unused ticket of type `typ`, or TicketError.

    replay: callable (jti, exp) -> bool, False when the jti was already used. It is called only after every other check
    passed, so a forged ticket can never fill the replay store."""
    key = secret() if key is None else key
    if not secret_ok(key):
        raise TicketError("portal sign-in is not switched on for this console (PORTAL_SECRET missing or shorter than 32 characters)")
    if not isinstance(token, str):
        raise TicketError("malformed ticket")
    token = token.strip()
    if not token:
        raise TicketError("no ticket")
    if len(token) > MAX_TOKEN:
        raise TicketError("malformed ticket")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX or not parts[1] or not parts[2]:
        raise TicketError("malformed ticket")
    if not _B64_RE.match(parts[1]) or not _B64_RE.match(parts[2]):
        raise TicketError("malformed ticket")
    expected = _sig(key, f"{PREFIX}.{parts[1]}")
    if not hmac.compare_digest(expected.encode("ascii"), parts[2].encode("ascii")):
        raise TicketError("bad ticket signature")
    try:
        p = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise TicketError("malformed ticket")
    if not isinstance(p, dict):
        raise TicketError("malformed ticket")
    if p.get("typ") not in TYPES or p.get("typ") != typ:
        raise TicketError(f"wrong ticket type (expected {typ})")
    if p.get("iss") != ISSUER:
        raise TicketError("wrong ticket issuer")
    if p.get("aud") != aud:
        raise TicketError("ticket is for another console")
    jti, iat, exp = p.get("jti"), p.get("iat"), p.get("exp")
    if not isinstance(jti, str) or not _JTI_RE.match(jti):
        raise TicketError("malformed ticket")
    if not (_is_int(iat) and _is_int(exp)) or exp <= iat or exp - iat > TTL:
        raise TicketError("malformed ticket")
    t = int(time.time() if now is None else now)
    if iat > t + LEEWAY:
        raise TicketError("ticket issued in the future (check the clocks)")
    if exp < t - LEEWAY:
        raise TicketError("ticket expired — go back to the portal and try again")
    sub, username = p.get("sub"), p.get("username")
    if not (isinstance(sub, str) and sub.strip() and len(sub) <= 128):
        raise TicketError("ticket names no portal user")
    if not (isinstance(username, str) and username.strip()):
        raise TicketError("ticket names no user name")
    if typ == "login" and not (isinstance(p.get("role"), str) and p["role"]):
        raise TicketError("ticket carries no role")
    if typ == "revoke" and p.get("role") is not None:
        raise TicketError("malformed ticket")
    for k in ("email", "org", "name"):
        if p.get(k) is not None and not isinstance(p.get(k), str):
            raise TicketError("malformed ticket")
    if replay is not None and not replay(jti, exp):
        raise TicketError("ticket already used — go back to the portal and try again")
    return p
