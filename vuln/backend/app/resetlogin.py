"""Break-glass sign-in reset for vulnerability management, run inside its container:

    docker exec -it aether-vuln python -m app.resetlogin [EMAIL]       (or: python3 sc.py reset-login vuln [EMAIL])

Accounts sign in with their email. With no EMAIL, the oldest active local admin is reset (or, when there is none, an
admin "admin@local" is created). The account gets a new one-time password, is switched on again, must choose a new
password at the next sign-in, and becomes a local account (auth_source "local"), so it works even when the sign-in
portal or LDAP is not reachable. Its role is kept; a new account is an admin. This console keeps no failed-attempt
lock-out, so there is nothing else to clear.
"""
from __future__ import annotations

import argparse
import secrets
import string
import sys

from app import auth
from app.db.session import SessionLocal
from app.models.user import User

DEFAULT_EMAIL = "admin@local"


def new_password():
    alphabet = string.ascii_letters + string.digits
    while True:
        pw = "".join(secrets.choice(alphabet) for _ in range(16))
        if not auth.password_problem(pw):
            return pw


def reset(email="", out=sys.stdout):
    email = (email or "").strip().lower()
    password = new_password()
    with SessionLocal() as db:
        if email:
            user = db.query(User).filter(User.email == email).first()
        else:
            user = (db.query(User).filter(User.role == "admin", User.is_active.is_(True))
                    .order_by(User.created_at).first()
                    or db.query(User).filter(User.role == "admin").order_by(User.created_at).first())
        created = user is None
        if created:
            email = email or DEFAULT_EMAIL
            if "@" not in email:
                raise SystemExit(f"'{email}' is not an email address (accounts here sign in with their email)")
            user = User(email=email, name=email.split("@")[0], role="admin", auth_source="local")
            db.add(user)
        user.password_hash = auth.hash_password(password)
        user.is_active = True
        user.must_change_password = True
        user.auth_source = "local"
        db.commit()
        email, role = user.email, user.role
    bar = "=" * 64
    print(f"{bar}\n  Vulnerability management: {'created' if created else 'reset'} '{email}' (role {role})\n"
          f"  Sign in with the email {email} and this one-time password: {password}\n"
          f"  You are asked to choose a new password after signing in.\n{bar}", file=out, flush=True)
    return email, password


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m app.resetlogin", description=__doc__.splitlines()[0])
    ap.add_argument("email", nargs="?", default="", help="the account's email (default: the oldest admin)")
    a = ap.parse_args(argv)
    reset(a.email)
    return 0


if __name__ == "__main__":
    sys.exit(main())
