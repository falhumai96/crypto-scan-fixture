"""Legacy pycryptodome usage: weak ciphers, modes, key sizes, hashes, KDFs."""

import Crypto.Cipher
import Crypto.Hash
import Crypto.Protocol.KDF
import Crypto.PublicKey


def aes_ecb(key: bytes):
    return Crypto.Cipher.AES.new(key, Crypto.Cipher.AES.MODE_ECB)


def des_cbc(key: bytes, iv: bytes):
    """DES: 56-bit key, long broken."""
    return Crypto.Cipher.DES.new(key, Crypto.Cipher.DES.MODE_CBC, iv)


def triple_des_cbc(key: bytes, iv: bytes):
    return Crypto.Cipher.DES3.new(key, Crypto.Cipher.DES3.MODE_CBC, iv)


def rc4_stream(key: bytes):
    return Crypto.Cipher.ARC4.new(key)


def blowfish_cbc(key: bytes, iv: bytes):
    return Crypto.Cipher.Blowfish.new(key, Crypto.Cipher.Blowfish.MODE_CBC, iv)


def rsa_oaep(key):
    return Crypto.Cipher.PKCS1_OAEP.new(key)


def rsa_keypair_legacy():
    return Crypto.PublicKey.RSA.generate(1024)


def rsa_keypair_modern():
    return Crypto.PublicKey.RSA.generate(bits=2048)


def legacy_digests(data: bytes):
    return (
        Crypto.Hash.MD5.new(data).digest(),
        Crypto.Hash.SHA1.new(data).digest(),
        Crypto.Hash.RIPEMD160.new(data).digest(),
    )


def pbkdf2_derive(password: bytes, salt: bytes) -> bytes:
    """1000 iterations — far below current guidance."""
    return Crypto.Protocol.KDF.PBKDF2(Crypto.Hash.SHA1, password, salt, 1000)


def bcrypt_derive(password: bytes) -> bytes:
    return Crypto.Protocol.KDF.bcrypt(password, 4)