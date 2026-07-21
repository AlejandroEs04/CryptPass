"""Password-based file encryption and connection-authentication helpers.

Encryption: AES-256-GCM with a key derived from the shared password via
PBKDF2-HMAC-SHA256. A random salt and nonce are generated per file and
stored alongside the ciphertext, so the same password never produces the
same key twice.

Authentication: a simple HMAC challenge-response so the plaintext password
is never sent over the network, only proof that both sides know it.
"""

import hashlib
import hmac
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SALT_SIZE = 16
NONCE_SIZE = 12
KEY_SIZE = 32
KDF_ITERATIONS = 390_000


def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=KDF_ITERATIONS,
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str, aad: bytes = b"") -> bytes:
    """Returns salt || nonce || ciphertext (ciphertext includes the GCM tag)."""
    salt = os.urandom(SALT_SIZE)
    nonce = os.urandom(NONCE_SIZE)
    key = derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, data, aad)
    return salt + nonce + ciphertext


def decrypt_bytes(blob: bytes, password: str, aad: bytes = b"") -> bytes:
    if len(blob) < SALT_SIZE + NONCE_SIZE:
        raise ValueError("Corrupted data: too short to contain salt and nonce")
    salt = blob[:SALT_SIZE]
    nonce = blob[SALT_SIZE:SALT_SIZE + NONCE_SIZE]
    ciphertext = blob[SALT_SIZE + NONCE_SIZE:]
    key = derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except Exception as exc:
        raise ValueError("Decryption failed: wrong password or corrupted/tampered file") from exc


def compute_challenge_response(password: str, nonce: bytes) -> str:
    return hmac.new(password.encode("utf-8"), nonce, hashlib.sha256).hexdigest()


def verify_challenge_response(password: str, nonce: bytes, response_hex: str) -> bool:
    expected = compute_challenge_response(password, nonce)
    try:
        return hmac.compare_digest(expected, response_hex)
    except TypeError:
        return False
