"""Hashing helpers — intentionally exercises weak/legacy algorithms."""

import hashlib


def weak_digests(data: bytes) -> dict:
    """Direct hashlib.<alg> calls; each one is recorded in the crypto inventory."""
    return {
        "md5": hashlib.md5(data).hexdigest(),
        "sha1": hashlib.sha1(data).hexdigest(),
        "sha224": hashlib.sha224(data).hexdigest(),
        "sha256": hashlib.sha256(data).hexdigest(),
        "sha384": hashlib.sha384(data).hexdigest(),
        "sha512": hashlib.sha512(data).hexdigest(),
        "sha3_256": hashlib.sha3_256(data).hexdigest(),
        "sha3_512": hashlib.sha3_512(data).hexdigest(),
        "blake2b": hashlib.blake2b(data).hexdigest(),
        "blake2s": hashlib.blake2s(data).hexdigest(),
        "shake_128": hashlib.shake_128(data).hexdigest(16),
        "shake_256": hashlib.shake_256(data).hexdigest(16),
    }


def legacy_via_new(data: bytes) -> dict:
    """Algorithms selected by name string at runtime."""
    return {
        "md5": hashlib.new("md5", data).hexdigest(),
        "sha1": hashlib.new("sha1", data).hexdigest(),
    }


def stream_digest(f, data: bytes) -> str:
    return hashlib.file_digest(f, "md5").hexdigest()


def derive_password(password: str, salt: bytes) -> bytes:
    """SHA-1 PRF with a small iteration count — legacy KDF setup."""
    return hashlib.pbkdf2_hmac("sha1", password.encode(), salt, 1000)


def derive_password_v2(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations=600000)


def short_blake2b(data: bytes) -> bytes:
    """Truncated 64-bit digest used for legacy fingerprinting."""
    return hashlib.blake2b(data, digest_size=8).digest()