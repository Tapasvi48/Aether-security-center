"""Password hashing, password policy and the sign-in rate limiter for the portal.

Copied from easm/auth.py on purpose (the portal must not import the console's modules, which read the EASM env and DB):
scrypt with a 16-byte random salt per password, parameters stored with the hash; a per-user and per-address failure
window for sign-ins."""
import base64
import hashlib
import hmac
import os
import secrets
import threading
import time

MIN_PASSWORD = 10
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P, _DKLEN = 2 ** 14, 8, 1, 32


def _b64(b):
    return base64.b64encode(b).decode("ascii")


def hash_password(password):
    """`scrypt$n$r$p$salt$hash`."""
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(str(password).encode("utf-8"), salt=salt, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P, dklen=_DKLEN)
    return f"scrypt${_SCRYPT_N}${_SCRYPT_R}${_SCRYPT_P}${_b64(salt)}${_b64(dk)}"


def verify_password(password, stored):
    try:
        algo, n, r, p, salt, expected = str(stored or "").split("$")
        if algo != "scrypt":
            return False
        n, r, p = int(n), int(r), int(p)
        if n > 2 ** 20 or r > 32 or p > 16:   # refuse parameters that would let a tampered row exhaust memory
            return False
        expected = base64.b64decode(expected)
        dk = hashlib.scrypt(str(password).encode("utf-8"), salt=base64.b64decode(salt), n=n, r=r, p=p,
                            dklen=len(expected), maxmem=256 * 1024 * 1024)
    except (ValueError, TypeError):
        return False
    return hmac.compare_digest(dk, expected)


_DUMMY = {}


def dummy_hash():
    """A real hash to verify against when the user does not exist, so a miss costs the same time as a hit."""
    if "h" not in _DUMMY:
        _DUMMY["h"] = hash_password(secrets.token_urlsafe(16))
    return _DUMMY["h"]


def password_problem(password, username=""):
    """Why a new password is not acceptable, or None."""
    pw = str(password or "")
    if len(pw) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters"
    if len(pw) > 256:
        return "Password is too long (256 characters at most)"
    if username and pw.lower() == str(username).lower():
        return "Password must not be the user name"
    return None


def generate_password():
    return secrets.token_urlsafe(15)   # ~120 bits, 20 characters


def env_float(name, default):
    try:
        return float(os.environ.get(name) or default)
    except ValueError:
        return float(default)


class RateLimiter:
    """In-process sign-in failure window: a user name is locked after PORTAL_LOGIN_MAX_FAILS failures (default 5) and an
    address after PORTAL_LOGIN_MAX_FAILS_PER_IP (default 20) inside PORTAL_LOGIN_WINDOW_SECONDS (default 900)."""

    def __init__(self):
        self._fails, self._lock = {}, threading.Lock()

    @staticmethod
    def limits():
        return (int(env_float("PORTAL_LOGIN_MAX_FAILS", 5)), int(env_float("PORTAL_LOGIN_MAX_FAILS_PER_IP", 20)),
                env_float("PORTAL_LOGIN_WINDOW_SECONDS", 900))

    def _keys(self, ip, username):
        per_user, per_ip, _ = self.limits()
        return [(f"u:{str(username or '').lower()}", per_user), (f"ip:{ip}", per_ip)]

    def retry_after(self, ip, username):
        """Seconds until this user/address may try again, or 0."""
        _, _, window = self.limits()
        now, wait = time.time(), 0
        with self._lock:
            for key, limit in self._keys(ip, username):
                hits = [t for t in self._fails.get(key, []) if now - t < window]
                self._fails[key] = hits
                if limit > 0 and len(hits) >= limit:
                    wait = max(wait, int(hits[-limit] + window - now) + 1)
        return wait

    def failure(self, ip, username):
        now = time.time()
        with self._lock:
            for key, _ in self._keys(ip, username):
                self._fails.setdefault(key, []).append(now)
            if len(self._fails) > 10000:   # bound memory under a spray of random names
                _, _, window = self.limits()
                for k in [k for k, v in self._fails.items() if not v or now - v[-1] > window]:
                    self._fails.pop(k, None)

    def success(self, ip, username):
        with self._lock:
            self._fails.pop(f"u:{str(username or '').lower()}", None)

    def reset(self):
        with self._lock:
            self._fails.clear()
