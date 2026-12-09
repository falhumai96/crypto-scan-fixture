# crypto-scan-fixture

A synthetic test repository used to validate the AgileSec **GIT Repository
sensor** cryptographic-inventory detection.

> **WARNING — ALL KEY MATERIAL HERE IS FAKE.** Every private key, certificate,
> and secret in this repository was generated locally for scanner-validation
> purposes only. Nothing real is protected by it, and nothing here should ever
> be used in a real system.

## What's inside

- `app/` — Python modules exercising the sensor's per-library crypto rules:
  - `hashing.py` — stdlib `hashlib` algorithms (MD5, SHA-1, BLAKE2, Shake, PBKDF2)
  - `rsa_keys.py` — RSA/DH/DSA key generation with recorded key sizes (incl. 1024-bit)
  - `symmetric.py` — `cryptography` ciphers, modes (ECB/CBC/GCM), padding
  - `legacy_crypto_pycryptodome.py` — pycryptodome weak ciphers, hashes, KDFs
  - `kdf_passwords.py` — bcrypt password hashing
  - `m2crypto_legacy.py` — legacy M2Crypto wrappers (RC4, 512-bit RSA, EVP)
  - `openssl_legacy.py` — pyOpenSSL encrypted-key dump and signature verify
  - `embedded_keys.py` — embedded PEM private keys/certs and JCE-style cipher
    transformation strings (the "keys committed to the repo" case)
- `certs/` — fake CA, a weak 1024-bit legacy server key/cert, client cert (self-signed)
- `keys/` — standalone fake RSA / Ed25519 / EC private keys
- `requirements.txt` — pinned deps for the dependency-scan stage

## Usage

Point an AgileSec GIT Repository scan at this repository (default branch
`main`). Expected result: a cryptographic inventory of the algorithms, key
sizes, cipher modes, and libraries in use, plus embedded-key findings
(PEM snippets are redacted in scan output by design).