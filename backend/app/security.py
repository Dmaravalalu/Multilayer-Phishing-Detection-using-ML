"""Phase 13 — Secure storage + API hardening primitives.

Provides:
  * AES-256-GCM encryption / decryption for at-rest sensitive fields.
  * HMAC-SHA-256 record integrity over the canonical JSON of a record.
  * RS256 JWT issuance and verification (2048-bit RSA, key kept on disk).
  * bcrypt password hashing for the demo login endpoint.

Keys / secrets are read from environment variables. For dev convenience,
missing keys are generated once and persisted under
`backend/app/cns/data/keys/` (gitignored).

Dependencies: `cryptography`, `python-jose[cryptography]`, `bcrypt`.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import secrets
import time
from pathlib import Path
from typing import Any

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.hazmat.primitives import serialization
    _HAS_CRYPTO = True
except Exception:  # pragma: no cover
    _HAS_CRYPTO = False

try:
    from jose import jwt as jose_jwt  # type: ignore
    _HAS_JOSE = True
except Exception:  # pragma: no cover
    _HAS_JOSE = False

try:
    import bcrypt
    _HAS_BCRYPT = True
except Exception:  # pragma: no cover
    _HAS_BCRYPT = False


logger = logging.getLogger(__name__)

KEYS_DIR = Path(__file__).resolve().parent / "cns" / "data" / "keys"
JWT_ALG = "RS256"
JWT_ISSUER = "phishing-detector"


# --------------------------------------------------------------------------- #
# Key bootstrap
# --------------------------------------------------------------------------- #

def _ensure_keys_dir() -> None:
    KEYS_DIR.mkdir(parents=True, exist_ok=True)


def _storage_key() -> bytes:
    hexkey = os.getenv("STORAGE_KEY_HEX")
    if hexkey:
        try:
            raw = bytes.fromhex(hexkey)
            if len(raw) != 32:
                raise ValueError("STORAGE_KEY_HEX must be 32 bytes (64 hex chars)")
            return raw
        except Exception as exc:
            raise RuntimeError(f"Invalid STORAGE_KEY_HEX: {exc}") from exc

    _ensure_keys_dir()
    cached = KEYS_DIR / "storage.key"
    if cached.exists():
        return cached.read_bytes()
    raw = secrets.token_bytes(32)
    cached.write_bytes(raw)
    os.chmod(cached, 0o600)
    return raw


def _hmac_key() -> bytes:
    hexkey = os.getenv("HMAC_KEY_HEX")
    if hexkey:
        try:
            return bytes.fromhex(hexkey)
        except Exception as exc:
            raise RuntimeError(f"Invalid HMAC_KEY_HEX: {exc}") from exc
    _ensure_keys_dir()
    cached = KEYS_DIR / "hmac.key"
    if cached.exists():
        return cached.read_bytes()
    raw = secrets.token_bytes(32)
    cached.write_bytes(raw)
    os.chmod(cached, 0o600)
    return raw


def _rsa_keypair():
    if not _HAS_CRYPTO:
        raise RuntimeError("cryptography is required for JWT signing")
    _ensure_keys_dir()
    priv_path = KEYS_DIR / "jwt_private.pem"
    pub_path = KEYS_DIR / "jwt_public.pem"

    if priv_path.exists() and pub_path.exists():
        return priv_path.read_bytes(), pub_path.read_bytes()

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    priv_pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = key.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)
    os.chmod(priv_path, 0o600)
    os.chmod(pub_path, 0o644)
    return priv_pem, pub_pem


# --------------------------------------------------------------------------- #
# AES-256-GCM at rest
# --------------------------------------------------------------------------- #

def encrypt_payload(plaintext: str | None) -> dict[str, str] | None:
    """Return {ciphertext_b64, nonce_b64, tag_b64} or None when input is None."""
    if plaintext is None:
        return None
    if not _HAS_CRYPTO:
        raise RuntimeError("cryptography not installed")
    key = _storage_key()
    aes = AESGCM(key)
    nonce = secrets.token_bytes(12)
    ct = aes.encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)
    # AES-GCM in `cryptography` appends a 16-byte tag to the ciphertext.
    if len(ct) < 16:
        raise RuntimeError("Unexpected ciphertext length")
    ciphertext, tag = ct[:-16], ct[-16:]
    return {
        "ciphertext_b64": base64.b64encode(ciphertext).decode("ascii"),
        "nonce_b64":      base64.b64encode(nonce).decode("ascii"),
        "tag_b64":        base64.b64encode(tag).decode("ascii"),
    }


def decrypt_payload(blob: dict[str, str] | None) -> str | None:
    if blob is None:
        return None
    if not _HAS_CRYPTO:
        raise RuntimeError("cryptography not installed")
    try:
        ct  = base64.b64decode(blob["ciphertext_b64"])
        nonce = base64.b64decode(blob["nonce_b64"])
        tag = base64.b64decode(blob["tag_b64"])
    except Exception as exc:
        raise ValueError(f"Malformed encrypted blob: {exc}") from exc
    key = _storage_key()
    return AESGCM(key).decrypt(nonce, ct + tag, associated_data=None).decode("utf-8")


# --------------------------------------------------------------------------- #
# HMAC-SHA-256 record integrity
# --------------------------------------------------------------------------- #

def _canonical(record: dict[str, Any]) -> bytes:
    return json.dumps(record, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def sign_record(record: dict[str, Any]) -> str:
    return hmac.new(_hmac_key(), _canonical(record), hashlib.sha256).hexdigest()


def verify_record(record: dict[str, Any], mac: str) -> bool:
    expected = sign_record(record)
    return hmac.compare_digest(expected, mac or "")


# --------------------------------------------------------------------------- #
# JWT RS256
# --------------------------------------------------------------------------- #

def create_access_token(subject: str, expires_minutes: int = 30) -> str:
    if not _HAS_JOSE:
        raise RuntimeError("python-jose is required for JWT issuance")
    priv_pem, _ = _rsa_keypair()
    now = int(time.time())
    claims = {
        "sub": subject,
        "iss": JWT_ISSUER,
        "iat": now,
        "exp": now + expires_minutes * 60,
    }
    return jose_jwt.encode(claims, priv_pem.decode("utf-8"), algorithm=JWT_ALG)


def verify_access_token(token: str) -> dict[str, Any]:
    if not _HAS_JOSE:
        raise RuntimeError("python-jose is required for JWT verification")
    _, pub_pem = _rsa_keypair()
    return jose_jwt.decode(
        token,
        pub_pem.decode("utf-8"),
        algorithms=[JWT_ALG],
        issuer=JWT_ISSUER,
    )


def jwks() -> dict[str, Any]:
    """Return our public key as a JWKS document."""
    if not _HAS_CRYPTO:
        return {"keys": []}
    _, pub_pem = _rsa_keypair()
    pub_key = serialization.load_pem_public_key(pub_pem)
    numbers = pub_key.public_numbers()  # type: ignore[attr-defined]

    def _b64uint(n: int) -> str:
        length = (n.bit_length() + 7) // 8
        return base64.urlsafe_b64encode(n.to_bytes(length, "big")).rstrip(b"=").decode("ascii")

    return {
        "keys": [
            {
                "kty": "RSA",
                "use": "sig",
                "alg": JWT_ALG,
                "kid": hashlib.sha256(pub_pem).hexdigest()[:16],
                "n":   _b64uint(numbers.n),
                "e":   _b64uint(numbers.e),
            }
        ]
    }


# --------------------------------------------------------------------------- #
# Password hashing
# --------------------------------------------------------------------------- #

def hash_password(password: str) -> str:
    if not _HAS_BCRYPT:
        raise RuntimeError("bcrypt is required for password hashing")
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("ascii")


def verify_password(password: str, hashed: str) -> bool:
    if not _HAS_BCRYPT or not hashed:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("ascii"))
    except Exception:
        return False
