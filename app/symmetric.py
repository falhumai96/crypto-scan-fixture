"""Symmetric ciphers via the `cryptography` package."""

import cryptography.hazmat.primitives.ciphers.algorithms
import cryptography.hazmat.primitives.ciphers.modes
import cryptography.hazmat.primitives.padding

# Bare algorithm/mode references (also recorded by the inventory).
AES = cryptography.hazmat.primitives.ciphers.algorithms.AES
TRIPLE_DES = cryptography.hazmat.primitives.ciphers.algorithms.TripleDES
ARC4 = cryptography.hazmat.primitives.ciphers.algorithms.ARC4
ECB = cryptography.hazmat.primitives.ciphers.modes.ECB
CBC = cryptography.hazmat.primitives.ciphers.modes.CBC
GCM = cryptography.hazmat.primitives.ciphers.modes.GCM


def aes_cbc(key: bytes, iv: bytes):
    return (
        cryptography.hazmat.primitives.ciphers.algorithms.AES(key),
        cryptography.hazmat.primitives.ciphers.modes.CBC(iv),
    )


def aes_ecb(key: bytes):
    """ECB: deterministic output — leaks plaintext patterns."""
    return (
        cryptography.hazmat.primitives.ciphers.algorithms.AES(key),
        cryptography.hazmat.primitives.ciphers.modes.ECB(),
    )


def triple_des_cbc(key: bytes, iv: bytes):
    return (
        cryptography.hazmat.primitives.ciphers.algorithms.TripleDES(key),
        cryptography.hazmat.primitives.ciphers.modes.CBC(iv),
    )


def arc4_stream(key: bytes):
    return cryptography.hazmat.primitives.ciphers.algorithms.ARC4(key)


def pkcs7_padding():
    return cryptography.hazmat.primitives.padding.PKCS7(128)


def ansi_x923_padding():
    return cryptography.hazmat.primitives.padding.ANSIX923(128)