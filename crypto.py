"""Cryptography - password hashing and encryption.

The project uses two cryptographic mechanisms, both in this file:

  1) Passwords: Argon2id hashing
     - Hashing is one-way (the original password cannot be recovered).
     - The password itself is never stored or shown.

  2) National ID: AES-256-GCM encryption at rest
     - The key is stored in a file outside the database and source code:
           %USERPROFILE%\\.secure_student_portal\\aes256gcm.key
     - Every encryption uses a fresh random nonce (os.urandom).
     - GCM provides confidentiality and integrity (if the ciphertext is
       modified, decryption fails).
"""

import base64
import binascii
import os
from pathlib import Path

from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ===========================================================================
# 1) Password hashing (Argon2id)
# ===========================================================================
_hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,   # 64 MiB
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID,        # Argon2id
)


def hash_password(password):
    return _hasher.hash(password)


def verify_password(password_hash, password):
    try:
        return _hasher.verify(password_hash, password)
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


# ===========================================================================
# 2) AES-256-GCM field encryption (national ID)
# ===========================================================================
_KEY_ENV = "PORTAL_AES_KEY"          # optional: base64-encoded 32-byte key
_KEY_FILE_ENV = "PORTAL_KEY_FILE"    # optional: custom key file path
_DEFAULT_KEY_FILE = Path.home() / ".secure_student_portal" / "aes256gcm.key"
_AAD = b"secure-student-portal:students:national_id"
_NONCE_SIZE = 12


class DecryptionError(Exception):
    """Raised when a stored ciphertext cannot be decrypted / was modified."""


def _load_or_create_key():
    """Load the 32-byte key from outside the database and source tree."""
    env_key = os.environ.get(_KEY_ENV)
    if env_key:
        try:
            key = base64.urlsafe_b64decode(env_key.strip().encode("ascii"))
        except (binascii.Error, ValueError) as exc:
            raise RuntimeError(_KEY_ENV + " must be a base64-encoded 32-byte key.") from exc
        if len(key) != 32:
            raise RuntimeError(_KEY_ENV + " must decode to exactly 32 bytes.")
        return key

    path = Path(os.environ.get(_KEY_FILE_ENV) or _DEFAULT_KEY_FILE).expanduser()
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        key = os.urandom(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        except FileExistsError:
            pass
        else:
            with os.fdopen(fd, "wb") as handle:
                handle.write(key)
            return key

    key = path.read_bytes()
    if len(key) != 32:
        raise RuntimeError("Encryption key file is invalid (expected exactly 32 raw bytes).")
    return key


class FieldCipher:
    """AES-256-GCM authenticated encryption for one sensitive field."""

    def __init__(self, key):
        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte key.")
        self._aead = AESGCM(key)

    def encrypt(self, plaintext):
        nonce = os.urandom(_NONCE_SIZE)
        ciphertext = self._aead.encrypt(nonce, plaintext.encode("utf-8"), _AAD)
        return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")

    def decrypt(self, token):
        try:
            raw = base64.urlsafe_b64decode(token.encode("ascii"))
            if len(raw) <= _NONCE_SIZE + 16:
                raise ValueError("ciphertext too short")
            nonce, ciphertext = raw[:_NONCE_SIZE], raw[_NONCE_SIZE:]
            return self._aead.decrypt(nonce, ciphertext, _AAD).decode("utf-8")
        except (InvalidTag, ValueError, binascii.Error, UnicodeDecodeError) as exc:
            raise DecryptionError("Stored ciphertext failed integrity verification.") from exc


_cipher = None


def get_cipher():
    global _cipher
    if _cipher is None:
        _cipher = FieldCipher(_load_or_create_key())
    return _cipher
