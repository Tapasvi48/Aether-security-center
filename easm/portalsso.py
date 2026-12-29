"""Sign-in tickets from Aether Portal (the one sign-in page for the EASM console and VulnManagement on one VM).

The portal signs a short-lived ticket with a secret it shares with this console only (PORTAL_SECRET here, the portal's
PORTAL_EASM_SECRET there); the browser carries it to GET /api/easm/auth/portal and the console trades it for its own
session (easm/auth.py). The portal also posts a `revoke` ticket server-to-server when it takes someone's access away.
This module only checks tickets; who gets which account and role is decided in easm/auth.py.

Ticket format (identical in the portal and in VulnManagement, each with its own copy of the code):
    token = "pt1." + B + "." + b64url_nopad(HMAC_SHA256(secret, ("pt1." + B).encode()))
    B     = b64url_nopad(json.dumps(payload, separators=(",", ":")).encode())
payload: typ login|revoke, iss "aether-portal", aud "easm", jti 32 hex chars, iat, exp (= iat + 60), sub (portal user
id), username, email, name, role (viewer|admin, null for revoke), org (unused here).

Refused: a secret shorter than 32 characters (the feature is off), a bad signature (constant-time compare), another
typ / issuer / audience, iat more than 30 s in the future, exp more than 30 s in the past, a lifetime above
MAX_LIFETIME, and a jti seen before. Used jti values are kept in `portal_jti` until exp + 300 s."""
import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import sqlite3
import time

from . import db

PREFIX = "pt1"
ISSUER = "aether-portal"
AUDIENCE = "easm"
MIN_SECRET = 32
SKEW = 30                # seconds of clock difference accepted on iat / exp
JTI_KEEP = 300           # a used jti is remembered this long after the ticket's exp
MAX_LIFETIME = 120       # the portal issues exp = iat + 60; anything far longer is not one of its tickets
MAX_TICKET = 8192
TYPES = ("login", "revoke")
_JTI_RE = re.compile(r"^[0-9a-f]{32}$")

SCHEMA = """
CREATE TABLE IF NOT EXISTS portal_jti (jti TEXT PRIMARY KEY, keep_until REAL NOT NULL);
CREATE INDEX IF NOT EXISTS idx_portal_jti_keep ON portal_jti(keep_until);
"""


class TicketError(Exception):
    """A ticket that must not be honoured. str(e) is a short reason fit for the audit log and the error page."""


def init_schema(conn):
    conn.executescript(SCHEMA)


def secret():
    return os.environ.get("PORTAL_SECRET", "")


def enabled():
    """Portal sign-in is on only with a shared secret of at least 32 characters."""
    return len(secret()) >= MIN_SECRET


def portal_only():
    return enabled() and os.environ.get("PORTAL_ONLY", "").strip().lower() in ("1", "true", "yes", "on")


def portal_url():
    """The portal's address as the browser sees it (PORTAL_URL), or "" when the page should work it out itself
    (same host, port 8700). Only an http(s) address or a path on this same origin ("/" on the one-port gateway, where
    the portal sits at the root) is passed on."""
    u = os.environ.get("PORTAL_URL", "").strip()
    if re.match(r"^https?://[^\s\"'<>]+$", u, re.I):
        return u
    if re.match(r"^/(?![/\\])[^\s\"'<>\\]*$", u):
        return u
    return ""


def portal_link():
    """Where a "Sign in with Aether Portal" link goes. A same-origin path gets ?app=easm, so the portal knows which
    console sent the browser ("/" -> "/?app=easm"); an absolute address is used as given."""
    u = portal_url()
    if u.startswith("/") and "app=" not in u:
        u += ("&" if "?" in u else "?") + "app=easm"
    return u


def config():
    """What the (unauthenticated) sign-in page needs to know. No secret, no user data."""
    return {"enabled": enabled(), "url": portal_link(), "only": portal_only()}


def b64url(raw):
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _unb64url(s):
    if not re.match(r"^[A-Za-z0-9_-]*$", s):
        raise TicketError("malformed ticket")
    try:
        return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        raise TicketError("malformed ticket")


def sign(body_b64, key):
    """The signature segment for "pt1." + body_b64 (also used by the tests to mint tickets)."""
    return b64url(hmac.new(key.encode("utf-8"), (PREFIX + "." + body_b64).encode("ascii"), hashlib.sha256).digest())


def _int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def _consume_jti(jti, exp, now):
    """Remember a used jti; False when it was already used (a replay)."""
    c = db.get_conn()
    c.execute("DELETE FROM portal_jti WHERE keep_until < ?", (now,))
    try:
        c.execute("INSERT INTO portal_jti(jti, keep_until) VALUES (?, ?)", (jti, float(exp + JTI_KEEP)))
        c.commit()
    except sqlite3.IntegrityError:
        return False
    return True


def verify(token, *, typ, aud=AUDIENCE, now=None, consume=True):
    """The payload of a valid, unused ticket of type `typ`, or TicketError. The jti is spent only once every other
    check has passed, so a forged ticket cannot fill the replay table."""
    key = secret()
    if len(key) < MIN_SECRET:
        raise TicketError("portal sign-in is not switched on here (PORTAL_SECRET is missing or shorter than 32 characters)")
    token = str(token or "").strip()
    if not token:
        raise TicketError("no ticket")
    if len(token) > MAX_TICKET:
        raise TicketError("malformed ticket")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX or not parts[1] or not parts[2]:
        raise TicketError("malformed ticket")
    if not re.match(r"^[A-Za-z0-9_-]+$", parts[1]) or not re.match(r"^[A-Za-z0-9_-]+$", parts[2]):
        raise TicketError("malformed ticket")
    if not hmac.compare_digest(sign(parts[1], key).encode("ascii"), parts[2].encode("ascii")):
        raise TicketError("bad signature")
    try:
        payload = json.loads(_unb64url(parts[1]).decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        raise TicketError("malformed ticket")
    if not isinstance(payload, dict):
        raise TicketError("malformed ticket")
    if payload.get("typ") not in TYPES or payload.get("typ") != typ:
        raise TicketError(f"wrong ticket type (expected {typ})")
    if payload.get("iss") != ISSUER:
        raise TicketError("wrong issuer")
    if payload.get("aud") != aud:
        raise TicketError("ticket is for another console")
    jti, iat, exp = payload.get("jti"), payload.get("iat"), payload.get("exp")
    if not isinstance(jti, str) or not _JTI_RE.match(jti):
        raise TicketError("malformed ticket id")
    if not _int(iat) or not _int(exp) or exp < iat or exp - iat > MAX_LIFETIME:
        raise TicketError("malformed ticket times")
    now = time.time() if now is None else now
    if iat > now + SKEW:
        raise TicketError("ticket is from the future (check the clocks)")
    if exp < now - SKEW:
        raise TicketError("ticket has expired")
    sub = payload.get("sub")
    if not isinstance(sub, str) or not sub.strip() or len(sub) > 128:
        raise TicketError("ticket names no portal user")
    if not isinstance(payload.get("username"), str) or not payload["username"].strip():
        raise TicketError("ticket names no user name")
    for k in ("email", "name"):
        if payload.get(k) is not None and not isinstance(payload.get(k), str):
            raise TicketError(f"malformed {k}")
    if typ == "login" and not isinstance(payload.get("role"), str):
        raise TicketError("ticket carries no role")
    if consume and not _consume_jti(jti, exp, now):
        raise TicketError("ticket was already used")
    return payload
