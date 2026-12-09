"""Password hashing with bcrypt."""

import bcrypt


def hash_password(password: bytes) -> bytes:
    """Low cost factor for speed (not safe for production)."""
    return bcrypt.hashpw(password, bcrypt.gensalt(rounds=4))


def verify_password(password: bytes, hashed: bytes) -> bool:
    return bcrypt.checkpw(password, hashed)