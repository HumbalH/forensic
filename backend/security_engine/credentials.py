"""Password hashing, session tokens and CSRF tokens."""

import hmac as stdlib_hmac
import os
import secrets

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.hmac import HMAC
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

from .hashing import sha256_bytes
from .results import CheckResult

# Lower-case letters, digits, dot, underscore and hyphen. Rules out look-alike
# Unicode names, spaces, and anything that would need escaping in logs or HTML.
USERNAME_PATTERN = r"^[a-z0-9._-]{3,64}$"
MIN_PASSWORD_LENGTH = 12
MAX_PASSWORD_LENGTH = 256

# OWASP's minimum recommended Argon2id settings.
_ARGON2_MEMORY_KIB = 19456
_ARGON2_ITERATIONS = 2
_ARGON2_LANES = 1
_SALT_BYTES = 16
_HASH_BYTES = 32


def check_password_strength(password: str) -> CheckResult:
    if len(password) < MIN_PASSWORD_LENGTH:
        return CheckResult(
            False,
            "password.too_short",
            f"The password must be at least {MIN_PASSWORD_LENGTH} characters long.",
        )
    if len(password) > MAX_PASSWORD_LENGTH:
        return CheckResult(
            False,
            "password.too_long",
            f"The password must be at most {MAX_PASSWORD_LENGTH} characters long.",
        )
    return CheckResult(True, "password.ok", "The password is acceptable.")


def hash_password(password: str) -> str:
    """Hash with a fresh salt. The result records its own parameters."""
    kdf = Argon2id(
        salt=os.urandom(_SALT_BYTES),
        length=_HASH_BYTES,
        iterations=_ARGON2_ITERATIONS,
        lanes=_ARGON2_LANES,
        memory_cost=_ARGON2_MEMORY_KIB,
    )
    return kdf.derive_phc_encoded(password.encode("utf-8"))


def verify_password(password: str, encoded_hash: str) -> bool:
    try:
        Argon2id.verify_phc_encoded(password.encode("utf-8"), encoded_hash)
    except (InvalidKey, ValueError):
        return False
    return True


# Verified when a username does not exist, so that case takes as long as a wrong
# password and response timing does not reveal which usernames are real.
_DUMMY_HASH = hash_password(secrets.token_urlsafe(32))


def burn_password_check(password: str) -> None:
    verify_password(password, _DUMMY_HASH)


def new_session_token() -> str:
    return secrets.token_urlsafe(32)


def hash_session_token(token: str) -> str:
    return sha256_bytes(token.encode("ascii", errors="replace"))


def csrf_token_for(session_token: str, secret: bytes) -> str:
    """Derive the CSRF token from the session, so it dies with the session."""
    mac = HMAC(secret, hashes.SHA256())
    mac.update(session_token.encode("ascii", errors="replace"))
    return mac.finalize().hex()


def verify_csrf_token(candidate: str | None, session_token: str, secret: bytes) -> bool:
    if not candidate:
        return False
    expected = csrf_token_for(session_token, secret)
    # encode() first: compare_digest refuses non-ASCII str, and this is client input.
    return stdlib_hmac.compare_digest(candidate.encode("utf-8"), expected.encode("utf-8"))
