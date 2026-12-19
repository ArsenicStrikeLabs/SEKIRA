"""Password hashing, TOTP encryption, and credential primitives."""

from __future__ import annotations

import base64
import hashlib
import re
import time
from collections.abc import Sequence
from functools import lru_cache

import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.fernet import Fernet, InvalidToken

PASSWORD_MIN_LENGTH = 12
PASSWORD_MAX_LENGTH = 128
TOTP_CODE_PATTERN = re.compile(r"^[0-9]{6}$")
TOTP_INTERVAL_SECONDS = 30

# OWASP-recommended Argon2id baseline (19 MiB, t=2) rounded up for margins.
# Parameters are stored in the hash string, so verifier upgrades are transparent.
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
)


def validate_password_strength(password: str) -> None:
    """Raise ``ValueError`` when a password does not meet the local policy."""

    if len(password) < PASSWORD_MIN_LENGTH:
        raise ValueError(f"password must be at least {PASSWORD_MIN_LENGTH} characters")
    if len(password) > PASSWORD_MAX_LENGTH:
        raise ValueError(f"password must be at most {PASSWORD_MAX_LENGTH} characters")


def hash_password(password: str) -> str:
    validate_password_strength(password)
    return _hasher.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    try:
        return _hasher.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


@lru_cache(maxsize=1)
def _dummy_password_hash() -> str:
    # Verifying this hash for unknown/inactive users keeps failure timing close to
    # a real password check and limits account enumeration.
    return _hasher.hash("sekira-dummy-password-not-valid")


def dummy_password_hash() -> str:
    return _dummy_password_hash()


def _fernet(secret_key: str) -> Fernet:
    digest = hashlib.sha256(f"sekira:totp:{secret_key}".encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def totp_key_id(secret_key: str) -> str:
    return hashlib.sha256(secret_key.encode()).hexdigest()[:12]


def encrypt_totp_secret(secret: str, secret_key: str) -> str:
    token = _fernet(secret_key).encrypt(secret.encode()).decode()
    return f"v1:{totp_key_id(secret_key)}:{token}"


def decrypt_totp_secret(
    ciphertext: str, secret_key: str, *, previous_keys: Sequence[str] = ()
) -> str:
    keys = [secret_key, *(k for k in previous_keys if k and k != secret_key)]
    parts = ciphertext.split(":", 2)
    if len(parts) == 3 and parts[0] == "v1":
        kid, token = parts[1], parts[2]
        candidates = [key for key in keys if totp_key_id(key) == kid]
    else:
        token = ciphertext
        candidates = keys
    for key in candidates:
        try:
            return _fernet(key).decrypt(token.encode()).decode()
        except InvalidToken:
            continue
    raise ValueError("TOTP secret could not be decrypted")


def generate_totp_secret() -> str:
    return pyotp.random_base32()


def totp_provisioning_uri(secret: str, email: str, issuer: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=email, issuer_name=issuer)


def verify_totp_step(
    secret: str,
    code: str,
    valid_window: int,
    *,
    last_used_step: int | None = None,
    now: float | None = None,
) -> int | None:
    """Return the matching TOTP time-step, rejecting malformed or replayed codes."""

    if not isinstance(code, str) or TOTP_CODE_PATTERN.fullmatch(code) is None:
        return None
    totp = pyotp.TOTP(secret)
    current_step = int((time.time() if now is None else now) // TOTP_INTERVAL_SECONDS)
    for offset in range(-valid_window, valid_window + 1):
        step = current_step + offset
        if step < 0:
            continue
        if totp.generate_otp(step) == code:
            if last_used_step is not None and step <= last_used_step:
                return None
            return step
    return None


def verify_totp(secret: str, code: str, valid_window: int) -> bool:
    return verify_totp_step(secret, code, valid_window) is not None
