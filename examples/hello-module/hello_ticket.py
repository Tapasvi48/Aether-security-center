"""Portal sign-in tickets ("pt1"): a verbatim copy of portal/ticket.py, so this example module needs nothing from the
Security Center repository at run time. A real module does the same (copy the file, or import `portal.ticket`).

Portal sign-in tickets ("pt1"), shared by the portal and the consoles that accept it.

Standard library only, so a console can copy this file (or import `portal.ticket`) without pulling in the portal.
The consoles keep their own copies (easm/portalsso.py, vuln/backend/app/portal_ticket.py, the EDR console's); the
algorithm below is the contract they all follow.

    token = "pt1." + B + "." + b64url_nopad(HMAC_SHA256(secret_bytes, ("pt1." + B).encode()))
    B     = b64url_nopad(json.dumps(payload, separators=(",", ":")).encode())

payload: typ ("login" | "revoke"), iss ("aether-portal"), aud (the module id: "easm" | "vuln" | "edr" | any registered), jti (32 hex), iat (int), exp (iat + 60),
sub (portal user id as a string), username, email (str | None), name, role (None for revoke), org (str | None).

A secret shorter than 32 characters means the feature is off: `mint` and `verify` both refuse.
Each console has its own secret, so one console cannot mint a ticket the other would accept.
"""
import base64
import hashlib
import hmac
import json
import re
import secrets
import threading
import time

PREFIX = "pt1"
ISSUER = "aether-portal"
TYPES = ("login", "revoke")
AUDIENCES = ("easm", "vuln", "edr")   # the built-in modules; the portal adds registered ones with set_audiences()
_AUD_RE = re.compile(r"^[a-z][a-z0-9]{1,15}$")
_audiences = set(AUDIENCES)
TTL = 60              # seconds a ticket lives
LEEWAY = 30           # clock skew allowed on iat (future) and exp (past)
REPLAY_KEEP = 300     # a receiver remembers a used jti until exp + this
MIN_SECRET = 32
MAX_TOKEN = 4096
_JTI_RE = re.compile(r"^[0-9a-f]{32}$")
_B64_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class TicketError(ValueError):
    """The ticket is not acceptable. str(e) is a short reason that is safe to show to the user."""


def b64url(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64url_decode(text):
    if not isinstance(text, str) or not _B64_RE.match(text):
        raise TicketError("malformed ticket")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def secret_ok(secret):
    """Whether this secret turns the feature on (a string of at least 32 characters)."""
    return isinstance(secret, str) and len(secret) >= MIN_SECRET


def _sig(secret, signed):
    return b64url(hmac.new(secret.encode("utf-8"), signed.encode("ascii"), hashlib.sha256).digest())


def sign(payload, secret):
    """Encode and sign a payload dict as-is (no checks: use `mint` to build a valid one)."""
    if not secret_ok(secret):
        raise TicketError("portal sign-in is not configured (secret missing or shorter than 32 characters)")
    body = b64url(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signed = f"{PREFIX}.{body}"
    return f"{signed}.{_sig(secret, signed)}"


def new_jti():
    return secrets.token_hex(16)


def set_audiences(ids):
    """The audiences `mint` accepts: the portal's registered module ids (each ^[a-z][a-z0-9]{1,15}$). `verify` does not
    use this list: a receiver only checks that the ticket's aud equals its own id."""
    ids = {str(i) for i in ids}
    bad = [i for i in ids if not _AUD_RE.match(i)]
    if bad:
        raise ValueError(f"bad audience id(s): {bad[:3]}")
    _audiences.clear()
    _audiences.update(ids)


def audiences():
    return tuple(sorted(_audiences))


def mint(secret, *, typ, aud, sub, username, name="", email=None, role=None, org=None, now=None, ttl=TTL):
    """A signed ticket for one console. role must be None for typ="revoke" and a string for typ="login"."""
    if typ not in TYPES:
        raise ValueError(f"typ must be one of {TYPES}")
    if aud not in _audiences:
        raise ValueError(f"aud must be one of {audiences()}")
    if typ == "login" and not (isinstance(role, str) and role):
        raise ValueError("a login ticket needs a role")
    if typ == "revoke":
        role = None
    iat = int(time.time() if now is None else now)
    payload = {"typ": typ, "iss": ISSUER, "aud": aud, "jti": new_jti(), "iat": iat, "exp": iat + int(ttl),
               "sub": str(sub), "username": str(username), "email": email if email else None,
               "name": str(name or username), "role": role, "org": org if org else None}
    return sign(payload, secret)


def _is_int(v):
    return isinstance(v, int) and not isinstance(v, bool)


def verify(token, secret, *, aud, typ=None, now=None, replay=None):
    """Check a ticket and return its payload dict, or raise TicketError.

    aud    the receiving console's module id ("easm", "vuln", "edr", "hello", ...); the ticket's aud must equal it.
    typ    "login" or "revoke" to insist on one kind (None accepts both).
    replay an object with `use(jti, exp) -> bool` (False = already used), e.g. ReplayGuard(); None skips the check
           (the receiver must then keep used jti values itself until exp + 300 s).
    """
    if not secret_ok(secret):
        raise TicketError("portal sign-in is not configured on this console")
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN:
        raise TicketError("malformed ticket")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != PREFIX or not parts[1] or not parts[2]:
        raise TicketError("malformed ticket")
    expected = _sig(secret, f"{PREFIX}.{parts[1]}")
    if not hmac.compare_digest(expected.encode("ascii"), parts[2].encode("utf-8", "replace")):
        raise TicketError("bad ticket signature")
    try:
        payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        raise TicketError("malformed ticket")
    if not isinstance(payload, dict):
        raise TicketError("malformed ticket")
    p = payload
    if p.get("typ") not in TYPES or (typ is not None and p.get("typ") != typ):
        raise TicketError("wrong ticket type")
    if p.get("iss") != ISSUER:
        raise TicketError("wrong ticket issuer")
    if p.get("aud") != aud:
        raise TicketError("ticket is for another console")
    if not isinstance(p.get("jti"), str) or not _JTI_RE.match(p["jti"]):
        raise TicketError("malformed ticket")
    iat, exp = p.get("iat"), p.get("exp")
    if not (_is_int(iat) and _is_int(exp)) or exp <= iat or exp - iat > TTL:
        raise TicketError("malformed ticket")
    t = int(time.time() if now is None else now)
    if iat > t + LEEWAY:
        raise TicketError("ticket issued in the future (check the clocks)")
    if exp < t - LEEWAY:
        raise TicketError("ticket expired — go back to the portal and try again")
    if not (isinstance(p.get("sub"), str) and p["sub"]) or not (isinstance(p.get("username"), str) and p["username"]):
        raise TicketError("malformed ticket")
    if p["typ"] == "login" and not (isinstance(p.get("role"), str) and p["role"]):
        raise TicketError("malformed ticket")
    if p["typ"] == "revoke" and p.get("role") is not None:
        raise TicketError("malformed ticket")
    for k in ("email", "org"):
        if p.get(k) is not None and not isinstance(p.get(k), str):
            raise TicketError("malformed ticket")
    if not isinstance(p.get("name", ""), str):
        raise TicketError("malformed ticket")
    if replay is not None and not replay.use(p["jti"], exp):
        raise TicketError("ticket already used — go back to the portal and try again")
    return payload


class ReplayGuard:
    """In-process memory of used jti values (kept until exp + 300 s). Enough for a single-process receiver; a
    multi-worker receiver should keep them in its database instead (same `use(jti, exp)` contract)."""

    def __init__(self, keep=REPLAY_KEEP, clock=time.time):
        self._seen, self._keep, self._clock, self._lock = {}, keep, clock, threading.Lock()

    def use(self, jti, exp):
        now = self._clock()
        with self._lock:
            if len(self._seen) > 1000:
                for k in [k for k, until in self._seen.items() if until < now]:
                    del self._seen[k]
            until = self._seen.get(jti)
            if until is not None and until >= now:
                return False
            self._seen[jti] = exp + self._keep
            return True
