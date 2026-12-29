"""Sign-in, first-run setup, user management, Active Directory settings and sign-in through
the Aether Portal."""

import html
import logging
import os
import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel
from sqlalchemy.orm import Session

from app import auth, portal_ticket
from app.api.deps import get_db
from app.models.user import EXTERNAL_ROLES, ROLE_LABELS, ROLES, User

router = APIRouter(tags=["auth"])
logger = logging.getLogger(__name__)


def _out(u: User) -> dict:
    return {"id": str(u.id), "email": u.email, "name": u.name, "role": u.role, "role_label": ROLE_LABELS.get(u.role, u.role),
            "organization": u.organization, "lob_scope": list(u.lob_scope or []), "auth_source": u.auth_source,
            "portal_linked": bool(u.portal_sub),
            "is_active": u.is_active, "must_change_password": u.must_change_password, "external": u.role in EXTERNAL_ROLES,
            "last_login_at": u.last_login_at.isoformat() if u.last_login_at else None}


def _me(request: Request, db: Session) -> User | None:
    header = request.headers.get("authorization", "")
    token = header[7:] if header.lower().startswith("bearer ") else ""
    return auth.user_from_token(db, token) if token else None


class SetupIn(BaseModel):
    name: str
    email: str
    password: str


class LoginIn(BaseModel):
    email: str
    password: str
    method: str = "local"  # local | ldap


@router.get("/api/auth/status")
def status(request: Request, db: Session = Depends(get_db)) -> dict:
    me = _me(request, db)
    return {"setup_required": db.query(User.id).first() is None, "auth_enabled": auth.auth_enabled(db),
            "ldap_enabled": auth.get_ldap_settings(db)["enabled"], "user": _out(me) if me else None,
            "portal": {"enabled": portal_ticket.enabled(), "url": portal_ticket.portal_url(),
                       "only": portal_ticket.portal_only()}}


@router.post("/api/auth/setup")
def setup(payload: SetupIn, request: Request, db: Session = Depends(get_db)) -> dict:
    """Creates the first admin. Only works while there are no users. When sign-in is forced (VM copy or portal
    sign-in on), only from inside the container, so nobody who merely reaches port 8080 can claim the console."""
    if db.query(User.id).first() is not None:
        raise HTTPException(status_code=409, detail="Setup is already done - sign in instead.")
    if auth.auth_forced() and (request.client.host if request.client else "") not in ("127.0.0.1", "::1"):
        raise HTTPException(status_code=403, detail="Sign in through the Security Center portal. A local admin "
                            "for break-glass is made from inside the container (docs/rbac.md).")
    problem = auth.password_problem(payload.password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    user = User(email=payload.email.strip().lower(), name=payload.name.strip() or payload.email, role="admin",
                password_hash=auth.hash_password(payload.password), last_login_at=datetime.now(timezone.utc))
    db.add(user)
    db.commit()
    return {"token": auth.issue_token(db, user), "user": _out(user)}


@router.post("/api/auth/login")
def login(payload: LoginIn, db: Session = Depends(get_db)) -> dict:
    email = payload.email.strip().lower()
    if payload.method == "ldap":
        ok, message = auth.ldap_authenticate(db, email, payload.password)
        if not ok:
            raise HTTPException(status_code=401, detail=message)
        cfg = auth.get_ldap_settings(db)
        login_id = email if "@" in email else f"{email}@{cfg['allowed_domain'] or 'ad'}"
        user = db.query(User).filter(User.email == login_id).first()
        if user is None:
            user = User(email=login_id, name=email.split("@")[0], role=cfg["default_role"], auth_source="ldap",
                        is_active=True)
            db.add(user)
        elif user.auth_source != "ldap":
            # An AD bind proves the AD account only: it must never open a local (password) account
            # that happens to have the same email.
            raise HTTPException(status_code=403, detail="This account signs in with its password, not Active Directory.")
        if not user.is_active:
            raise HTTPException(status_code=403, detail="This account is disabled.")
    else:
        user = db.query(User).filter(User.email == email).first()
        if user is None or not user.is_active or not auth.verify_password(payload.password, user.password_hash):
            raise HTTPException(status_code=401, detail="Email or password is not right.")
    user.last_login_at = datetime.now(timezone.utc)
    db.commit()
    return {"token": auth.issue_token(db, user), "user": _out(user)}


class PasswordIn(BaseModel):
    current_password: str = ""
    new_password: str


@router.post("/api/auth/change-password")
def change_password(payload: PasswordIn, request: Request, db: Session = Depends(get_db)) -> dict:
    me = _me(request, db)
    if me is None:
        raise HTTPException(status_code=401, detail="Sign in required")
    if me.auth_source == "ldap":
        raise HTTPException(status_code=400, detail="Active Directory accounts change their password in AD.")
    if me.auth_source == "portal":
        raise HTTPException(status_code=400, detail="Aether Portal accounts change their password in the portal.")
    if not me.must_change_password and not auth.verify_password(payload.current_password, me.password_hash):
        raise HTTPException(status_code=400, detail="The current password is not right.")
    problem = auth.password_problem(payload.new_password)
    if problem:
        raise HTTPException(status_code=400, detail=problem)
    me.password_hash = auth.hash_password(payload.new_password)
    me.must_change_password = False
    db.commit()
    return {"ok": True}


# --- Aether Portal sign-in ------------------------------------------------------------------

def _other_active_admins(db: Session, user: User) -> int:
    return db.query(User.id).filter(User.role == "admin", User.is_active.is_(True), User.id != user.id).count()


def _is_last_active_admin(db: Session, user: User) -> bool:
    return user.role == "admin" and user.is_active and _other_active_admins(db, user) == 0


def _portal_link(request: Request) -> str:
    """The portal's address for a browser, opened on this console's tile: PORTAL_URL (may be relative: "/" under the
    one-port gateway, where the portal is at the root) + "?app=vuln", else this host on port 8700."""
    url = portal_ticket.portal_url()
    if not url:
        host = request.url.hostname or "localhost"
        if ":" in host:  # IPv6 literal
            host = f"[{host}]"
        url = f"{request.url.scheme}://{host}:{portal_ticket.PORTAL_PORT}/"
    if "?" not in url and "#" not in url:
        url += "?app=vuln"
    return url


def _portal_failed(request: Request, reason: str, status_code: int = 400) -> HTMLResponse:
    link = html.escape(_portal_link(request), quote=True)
    page = (
        "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Sign-in failed</title>"
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
        "<style>body{font-family:system-ui,sans-serif;background:#0f1419;color:#e6e9ef;display:flex;"
        "align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:460px;padding:28px;"
        "border:1px solid #2a3340;border-radius:12px;background:#161c24}h1{font-size:18px;margin:0 0 12px}"
        "p{line-height:1.5;color:#b8c0cc}a{color:#6ea8fe}</style></head><body><main>"
        "<h1>Sign-in through the portal failed</h1>"
        f"<p>Sign-in through the portal failed: {html.escape(reason)}.</p>"
        f"<p><a href=\"{link}\">Back to the Aether Portal</a></p></main></body></html>"
    )
    return HTMLResponse(page, status_code=status_code, headers={"Cache-Control": "no-store"})


def _apply_portal_ticket(db: Session, data: dict) -> User:
    """Find or create the account for a login ticket and apply what the portal says. Raises
    portal_ticket.TicketError."""
    role = data["role"]
    if role not in ROLES:
        raise portal_ticket.TicketError(f"the portal gave an unknown role ({role[:32]})")
    org = (data.get("org") or "").strip() or None
    if role in EXTERNAL_ROLES and not org:
        raise portal_ticket.TicketError("OEM and MSP accounts need an organization; set it in the portal")
    sub = data["sub"].strip()
    username = data["username"].strip()
    email = (data.get("email") or "").strip().lower() or f"{username.lower()}@portal.local"
    if "@" not in email or len(email) > 255:
        raise portal_ticket.TicketError("the portal user has no usable email")
    name = (data.get("name") or "").strip() or username

    user = db.query(User).filter(User.portal_sub == sub).first()
    if user is None:
        user = db.query(User).filter(User.email == email).first()
        if user is not None and user.portal_sub and user.portal_sub != sub:
            raise portal_ticket.TicketError("this email belongs to an account linked to another portal user")
        if user is None:
            user = User(email=email, name=name[:255], role=role, auth_source="portal", password_hash=None,
                        must_change_password=False, is_active=True, lob_scope=[])
            db.add(user)
            logger.info("Aether Portal: created account %s for portal user %s", email, sub)
        else:
            # An existing local / AD account is linked; it keeps its own password as a way in.
            logger.info("Aether Portal: linked existing account %s to portal user %s", user.email, sub)
        user.portal_sub = sub
    if name:
        user.name = name[:255]
    if user.role != role and _is_last_active_admin(db, user):
        logger.warning("Aether Portal: kept %s as admin (the last active admin) instead of role %s", user.email, role)
    else:
        user.role = role
    if user.role in EXTERNAL_ROLES:
        user.organization = org
    elif role not in EXTERNAL_ROLES:
        user.organization = None
    user.is_active = True
    user.last_login_at = datetime.now(timezone.utc)
    db.flush()
    return user


@router.get("/api/auth/portal")
def portal_sign_in(request: Request, ticket: str = "", db: Session = Depends(get_db)):
    """Redeem a login ticket from the Aether Portal: sign in (creating or linking the account) and
    send the browser to the console with its session token in the URL fragment."""
    try:
        data = portal_ticket.verify(ticket, "login")
        portal_ticket.consume(db, data)
        user = _apply_portal_ticket(db, data)
        db.commit()
    except portal_ticket.TicketError as exc:
        db.rollback()
        logger.warning("Aether Portal sign-in refused: %s", exc)
        return _portal_failed(request, str(exc))
    token = auth.issue_token(db, user)
    return RedirectResponse(f"{_portal_app_base()}/#portal_token={token}", status_code=302,
                            headers={"Cache-Control": "no-store"})


def _portal_app_base() -> str:
    """Where the console's UI is, without a trailing slash. Default: this same address under VULN_BASE_PATH ("/vuln";
    the image serves the UI and /api on one port, the one-port gateway passes /vuln/* here).
    On the laptop the UI (Vite, :5173) and the API (:8000) are separate: PORTAL_APP_URL=http://localhost:5173 (an
    address with no path gets VULN_BASE_PATH added, where Vite serves the UI; one with a path is used as given)."""
    from urllib.parse import urlsplit

    from app.base_path import base_path

    base = os.environ.get("PORTAL_APP_URL", "").strip().rstrip("/")
    if not base.lower().startswith(("http://", "https://")) or any(c in base for c in "#?\\ \r\n"):
        return base_path()
    if not urlsplit(base).path:
        base += base_path()
    return base


class PortalRevokeIn(BaseModel):
    ticket: str


@router.post("/api/auth/portal/revoke")
def portal_revoke(payload: PortalRevokeIn, db: Session = Depends(get_db)) -> dict:
    """The portal removed this console from a user (or disabled / deleted them): disable the
    linked account. Its tokens stop working at once (each request checks is_active). The ticket's
    signature is the authorization. The last active admin is never disabled."""
    try:
        data = portal_ticket.verify(payload.ticket, "revoke")
        portal_ticket.consume(db, data)
    except portal_ticket.TicketError as exc:
        db.rollback()
        raise HTTPException(status_code=401, detail=str(exc)) from None
    user = db.query(User).filter(User.portal_sub == data["sub"].strip()).first()
    if user is None:
        return {"ok": True, "result": "not_linked"}
    if _is_last_active_admin(db, user):
        logger.warning("Aether Portal: refused to disable %s, the last active admin", user.email)
        return {"ok": True, "result": "kept_last_admin"}
    if not user.is_active:
        return {"ok": True, "result": "already_disabled"}
    user.is_active = False
    db.commit()
    logger.info("Aether Portal: disabled %s (portal user %s)", user.email, data["sub"])
    return {"ok": True, "result": "disabled"}


# --- users (admin) -----------------------------------------------------------------------

class UserIn(BaseModel):
    email: str
    name: str
    role: str = "analyst"
    organization: str | None = None
    lob_scope: list[str] = []
    password: str | None = None


class UserPatch(BaseModel):
    name: str | None = None
    role: str | None = None
    organization: str | None = None
    lob_scope: list[str] | None = None
    is_active: bool | None = None
    password: str | None = None


@router.get("/api/users")
def list_users(db: Session = Depends(get_db)) -> list[dict]:
    return [_out(u) for u in db.query(User).order_by(User.role, User.name).all()]


@router.post("/api/users", status_code=201)
def create_user(payload: UserIn, db: Session = Depends(get_db)) -> dict:
    if payload.role not in ROLES:
        raise HTTPException(status_code=400, detail="Unknown role")
    if payload.role in EXTERNAL_ROLES and not (payload.organization or "").strip():
        raise HTTPException(status_code=400, detail="OEM and MSP accounts need an organization (the name tickets are assigned to).")
    email = payload.email.strip().lower()
    if "@" not in email:
        raise HTTPException(status_code=400, detail="Enter a valid email.")
    if db.query(User.id).filter(User.email == email).first():
        raise HTTPException(status_code=409, detail="A user with this email exists.")
    password = payload.password or ""
    if password:
        problem = auth.password_problem(password)
        if problem:
            raise HTTPException(status_code=400, detail=problem)
    user = User(email=email, name=payload.name.strip() or email, role=payload.role,
                organization=(payload.organization or "").strip() or None, lob_scope=payload.lob_scope,
                password_hash=auth.hash_password(password) if password else None,
                must_change_password=bool(password))
    db.add(user)
    db.commit()
    return _out(user)


@router.patch("/api/users/{user_id}")
def update_user(user_id: uuid.UUID, payload: UserPatch, db: Session = Depends(get_db)) -> dict:
    user = db.get(User, user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="User not found")
    data = payload.model_dump(exclude_unset=True)
    if "role" in data and data["role"] not in ROLES:
        raise HTTPException(status_code=400, detail="Unknown role")
    me = auth.current_user.get()
    if me is not None and me.id == user.id and (data.get("is_active") is False or data.get("role", "admin") != "admin"):
        raise HTTPException(status_code=400, detail="You cannot demote or disable your own account.")
    if data.get("password"):
        problem = auth.password_problem(data["password"])
        if problem:
            raise HTTPException(status_code=400, detail=problem)
        user.password_hash = auth.hash_password(data["password"])
        user.must_change_password = True
    for field in ("name", "role", "organization", "lob_scope", "is_active"):
        if field in data and data[field] is not None:
            setattr(user, field, data[field].strip() if isinstance(data[field], str) else data[field])
    db.commit()
    return _out(user)


# --- Active Directory (admin) --------------------------------------------------------------

@router.get("/api/auth/ldap")
def get_ldap(db: Session = Depends(get_db)) -> dict:
    return auth.get_ldap_settings(db)


@router.put("/api/auth/ldap")
def put_ldap(payload: dict, db: Session = Depends(get_db)) -> dict:
    from app.settings_store import set_setting

    current = auth.get_ldap_settings(db)
    for key in current:
        if key in payload:
            current[key] = payload[key]
    if current["default_role"] not in ("analyst", "viewer"):
        current["default_role"] = "viewer"
    set_setting(db, auth.LDAP_SETTINGS_KEY, current)
    return current


@router.post("/api/auth/ldap/test")
def test_ldap(payload: dict, db: Session = Depends(get_db)) -> dict:
    ok, message = auth.ldap_authenticate(db, str(payload.get("username", "")), str(payload.get("password", "")))
    return {"ok": ok, "detail": "Signed in to Active Directory." if ok else message}
