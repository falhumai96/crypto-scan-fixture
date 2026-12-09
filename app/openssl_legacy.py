"""pyOpenSSL helpers for legacy PEM handling."""

import OpenSSL.crypto


def dump_encrypted_key(pkey, path: str, passphrase: bytes) -> None:
    """Legacy PEM encryption with a 128-bit AES key."""
    with open(path, "wb") as f:
        OpenSSL.crypto.dump_privatekey(
            OpenSSL.crypto.FILETYPE_PEM, pkey, "AES128", passphrase
        )


def verify_signature(pubkey, data: bytes, signature: bytes) -> bool:
    try:
        OpenSSL.crypto.verify(pubkey, data, signature, "sha1")
        return True
    except OpenSSL.crypto.Error:
        return False