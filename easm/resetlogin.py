"""Break-glass sign-in reset for the EASM console, run inside its container:

    docker exec -it aether-easm python -m easm.resetlogin [USER]        (or: python3 sc.py reset-login easm [USER])

USER defaults to EASM_ADMIN_USER or "admin". If the user exists it gets a new one-time password, is switched on again
(disabled = 0), must choose a new password at the next sign-in, and every one of its sessions ends; its role is kept.
If it does not exist it is created as an admin. Failed sign-in attempts from before the reset stop counting at once
(login_retry_after ignores failures older than the password change), so a locked-out user can sign in straight away.
A user that signs in through the sign-in portal only (no password of its own) gets a local password too.
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys

from easm import auth, db   # absolute: sc.py can also feed this file to `python -` in an older image


def reset(username, out=sys.stdout):
    username = (username or os.environ.get("EASM_ADMIN_USER") or "admin").strip()
    if not auth.USERNAME_RE.match(username):
        raise SystemExit(f"'{username}' is not a valid user name")
    c = db.get_conn()
    password = auth.generate_password()
    now = db.iso()
    u = c.execute("SELECT id, username, role FROM users WHERE username=? COLLATE NOCASE", (username,)).fetchone()
    if u:
        c.execute("UPDATE users SET password_hash=?, must_change=1, disabled=0, password_changed_at=? WHERE id=?",
                  (auth.hash_password(password), now, u["id"]))
        c.commit()
        auth.end_user_sessions(u["id"])
        created, role, username = False, u["role"], u["username"]
    else:
        try:
            c.execute("""INSERT INTO users(username, password_hash, role, must_change, disabled, created_at, created_by, password_changed_at)
                         VALUES (?,?,?,1,0,?,?,?)""", (username, auth.hash_password(password), "admin", now, "reset-login", now))
            c.commit()
        except sqlite3.IntegrityError as e:
            raise SystemExit(f"could not create '{username}': {e}")
        created, role = True, "admin"
    try:
        auth.audit("system", "reset login", target=username, status=200,
                   detail={"created": created, "via": "python -m easm.resetlogin"})
    except Exception as e:  # noqa: BLE001 - the reset itself is done; the audit line is best effort
        print(f"(audit line not written: {e})", file=out)
    import inspect
    old_image = "since" not in inspect.signature(auth.login_retry_after).parameters
    bar = "=" * 64
    print(f"{bar}\n  Aether EASM: {'created' if created else 'reset'} '{username}' (role {role})\n"
          f"  One-time password: {password}\n"
          f"  Sign in with it and choose a new password. Earlier failed attempts no longer count.\n{bar}", file=out, flush=True)
    if old_image:
        print("  This EASM image is older: if it still says 'Too many failed sign-ins', wait 15 minutes or run\n"
              "  docker restart aether-easm   (this stops a scan that is running)", file=out, flush=True)
    return password


def main(argv=None):
    ap = argparse.ArgumentParser(prog="python -m easm.resetlogin", description=__doc__.splitlines()[0])
    ap.add_argument("user", nargs="?", default="", help='user name (default EASM_ADMIN_USER or "admin")')
    a = ap.parse_args(argv)
    reset(a.user)
    return 0


if __name__ == "__main__":
    sys.exit(main())
