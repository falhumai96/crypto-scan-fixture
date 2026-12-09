"""Asymmetric key generation — key sizes are recorded by the inventory."""

import cryptography.hazmat.primitives.asymmetric.dh
import cryptography.hazmat.primitives.asymmetric.dsa
import cryptography.hazmat.primitives.asymmetric.rsa


def generate_legacy_rsa():
    """1024-bit RSA — below the 2048-bit modern floor."""
    return cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(
        public_exponent=65537, key_size=1024
    )


def generate_modern_rsa():
    return cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(
        public_exponent=65537, key_size=2048
    )


def generate_large_rsa():
    return cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(
        public_exponent=65537, key_size=4096
    )


def generate_dh_group():
    """Small DH group kept for a legacy TLS cipher suite."""
    return cryptography.hazmat.primitives.asymmetric.dh.generate_parameters(
        key_size=1024, generator=2
    )


def generate_dsa_key():
    return cryptography.hazmat.primitives.asymmetric.dsa.generate_private_key(
        key_size=1024
    )