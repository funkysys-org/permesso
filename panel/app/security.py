"""Passwords (PBKDF2, stdlib) and login throttling."""
from __future__ import annotations

import hashlib
import secrets

_ITERATIONS = 300_000


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, _ITERATIONS)
    return f"pbkdf2${_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored: str) -> bool:
    try:
        _, iters, salt_hex, dk_hex = stored.split("$")
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(),
                                  bytes.fromhex(salt_hex), int(iters))
        return secrets.compare_digest(dk.hex(), dk_hex)
    except (ValueError, AttributeError):
        return False


def temp_password() -> str:
    """Human-typeable one-time password for invited users."""
    import string
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(12))


class LoginThrottle:
    """Per-IP failed-login throttle: max 5 failures per 10 minutes."""

    def __init__(self):
        self._failures: dict[str, list[float]] = {}

    def blocked(self, ip: str) -> bool:
        import time
        now = time.monotonic()
        fails = [t for t in self._failures.get(ip, []) if now - t < 600]
        self._failures[ip] = fails
        return len(fails) >= 5

    def record_failure(self, ip: str) -> None:
        import time
        self._failures.setdefault(ip, []).append(time.monotonic())

    def reset(self, ip: str) -> None:
        self._failures.pop(ip, None)
