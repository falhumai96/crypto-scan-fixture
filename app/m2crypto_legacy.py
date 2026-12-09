"""Legacy M2Crypto wrappers kept for old integrations."""

import M2Crypto


def rc4_cipher(key: bytes):
    return M2Crypto.RC4.RC4(key)


def legacy_rsa_keygen():
    """512-bit RSA: export-grade, trivially factorable by modern standards."""
    return M2Crypto.RSA.gen_key(bits=512, e=65537, cb=lambda: None)


def evp_aes_cbc(key: bytes, iv: bytes):
    return M2Crypto.EVP.Cipher(alg="AES_128_CBC", key=key, iv=iv)


def evp_aes_ecb(key: bytes, iv: bytes):
    return M2Crypto.EVP.Cipher("AES_256_ECB", key, iv)


def derive_key(password: str, salt: bytes) -> bytes:
    return M2Crypto.EVP.pbkdf2(password.encode(), salt, 1000)