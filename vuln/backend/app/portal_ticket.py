"""Aether Portal sign-in tickets ("pt1"), as the portal mints them for this console.

    token = "pt1." + B + "." + b64url_nopad(HMAC_SHA256(PORTAL_SECRET, "pt1." + B))
    B     = b64url_nopad(compact JSON payload)

The payload names the portal user (sub, username, email, name), the role to apply here (role,
org for OEM / MSP), what it is for (typ "login" or "revoke"), and is valid for one minute
(iat / exp, 30 s clock slack). Each ticket works once: its jti is kept in portal_ticket_use until
five minutes after it expires. A PORTAL_SECRET shorter than 32 characters switches the whole
feature off, so every ticket is refused.

Standard library only; the portal (EDR-automate easm/portal) holds its own copy of the algorithm.
"""

import base64
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timedelta, timezone

from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

PREFIX = "pt1"
ISSUER = "aether-portal"
AUDIENCE = "vuln"
MIN_SECRET_CHARS = 32
CLOCK_SKEW_SECONDS = 30
MAX_LIFETIME_SECONDS = 60
JTI_KEEP_SECONDS = 300
PORTAL_PORT = 8700

_JTI = re.compile(r"^[0-9a-f]{32}$")


class TicketError(Exception):
    """A ticket that is refused. The message is safe to show to the person signing in."""


def _secret() -> str:
    return os.environ.get("PORTAL_SECRET", "")


def enabled() -> bool:
    return len(_secret()) >= MIN_SECRET_CHARS


def portal_url() -> str:
    """The portal's browser URL from PORTAL_URL; "" = same host, port 8700 (worked out by the browser)."""
    return os.environ.get("PORTAL_URL", "").strip()


def portal_only() -> bool:
    return enabled() and os.environ.get("PORTAL_ONLY", "").strip().lower() in ("1", "true", "yes")


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def _unb64(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def sign(payload: dict, secret: str) -> str:
    """Mint a ticket (the portal's half; used by the tests)."""
    body = _b64(json.dumps(payload, separators=(",", ":")).encode())
    mac = hmac.new(secret.encode("utf-8"), f"{PREFIX}.{body}".encode(), hashlib.sha256).digest()
    return f"{PREFIX}.{body}.{_b64(mac)}"


def _is_int(v) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def verify(token: str, typ: str, *, now: float | None = None) -> dict:
    """The payload of a well-formed, correctly signed, current ticket of type `typ` for this
    console. Does not consume it (see `consume`). Raises TicketError."""
    secret = _secret()
    if len(secret) < MIN_SECRET_CHARS:
        raise TicketError("portal sign-in is not set up on this console (PORTAL_SECRET is missing or too short)")
    parts = (token or "").strip().split(".")
    if len(parts) != 3 or parts[0] != PREFIX or not parts[1] or not parts[2]:
        raise TicketError("the sign-in ticket is malformed")
    good = _b64(hmac.new(secret.encode("utf-8"), f"{PREFIX}.{parts[1]}".encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(good.encode(), parts[2].encode()):
        raise TicketError("the sign-in ticket's signature is not valid")
    try:
        data = json.loads(_unb64(parts[1]))
    except Exception:  # noqa: BLE001
        raise TicketError("the sign-in ticket is malformed") from None
    if not isinstance(data, dict):
        raise TicketError("the sign-in ticket is malformed")
    if data.get("iss") != ISSUER:
        raise TicketError("the sign-in ticket was not issued by the Aether Portal")
    if data.get("aud") != AUDIENCE:
        raise TicketError("the sign-in ticket is for another console")
    if data.get("typ") != typ:
        raise TicketError("the sign-in ticket is of the wrong kind")
    if not isinstance(data.get("jti"), str) or not _JTI.match(data["jti"]):
        raise TicketError("the sign-in ticket is malformed")
    iat, exp = data.get("iat"), data.get("exp")
    if not _is_int(iat) or not _is_int(exp) or exp <= iat or exp - iat > MAX_LIFETIME_SECONDS:
        raise TicketError("the sign-in ticket is malformed")
    t = time.time() if now is None else now
    if iat > t + CLOCK_SKEW_SECONDS:
        raise TicketError("the sign-in ticket is dated in the future (check both clocks)")
    if exp < t - CLOCK_SKEW_SECONDS:
        raise TicketError("the sign-in ticket has expired; open the console from the portal again")
    sub = data.get("sub")
    if not isinstance(sub, str) or not sub.strip() or len(sub) > 64:
        raise TicketError("the sign-in ticket does not name a portal user")
    if typ == "login":
        if not isinstance(data.get("username"), str) or not data["username"].strip():
            raise TicketError("the sign-in ticket does not name a portal user")
        if not isinstance(data.get("role"), str) or not data["role"]:
            raise TicketError("the portal gave no role for this console")
    for key in ("email", "org"):
        if data.get(key) is not None and not isinstance(data[key], str):
            raise TicketError("the sign-in ticket is malformed")
    return data


def consume(db: Session, payload: dict) -> None:
    """Record the ticket's jti; a second use raises TicketError. Also drops jtis past their keep
    time. Commits (the jti must be stored even when the sign-in then fails)."""
    now = datetime.now(timezone.utc)
    from app.models.user import PortalTicketUse

    db.query(PortalTicketUse).filter(PortalTicketUse.expires_at < now).delete(synchronize_session=False)
    keep = datetime.fromtimestamp(int(payload["exp"]), timezone.utc) + timedelta(seconds=JTI_KEEP_SECONDS)
    try:
        with db.begin_nested():
            db.add(PortalTicketUse(jti=payload["jti"], expires_at=keep, used_at=now))
            db.flush()
    except IntegrityError:
        raise TicketError("this sign-in ticket was already used; open the console from the portal again") from None
    db.commit()
