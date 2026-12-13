"""Cryptographic building blocks.

The design deliberately separates the four primitives:

* RSA-OAEP       - wraps the one-time AES key for the bank only.
* AES-256-GCM    - encrypts and authenticates the payment payload.
* Ed25519        - authenticates the sending device to the bank.
* RSA-PSS        - signs the bank's receipt so the sender can verify it.

Encryption alone does **not** prove who created a packet: the bank's public key
is public, so anybody can encrypt *to* the bank.  The Ed25519 signature closes
that impersonation hole.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

RSA_KEY_SIZE = 2048
AES_KEY_BYTES = 32
GCM_IV_BYTES = 12


class CryptoError(Exception):
    """Base class for cryptographic failures."""


class TamperDetected(CryptoError):
    """An envelope was modified, or was encrypted for a different key."""


class MalformedCrypto(CryptoError):
    """A cryptographic field could not be parsed."""


def generate_rsa_keypair(key_size: int = RSA_KEY_SIZE) -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=key_size)


def generate_ed25519_keypair() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def rsa_public_key(private_key: rsa.RSAPrivateKey) -> rsa.RSAPublicKey:
    return private_key.public_key()


def rsa_public_pem(public_key: rsa.RSAPublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def rsa_private_pem(private_key: rsa.RSAPrivateKey) -> bytes:
    return private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def load_rsa_public_pem(pem: bytes) -> rsa.RSAPublicKey:
    key = serialization.load_pem_public_key(pem)
    if not isinstance(key, rsa.RSAPublicKey):
        raise ValueError("expected an RSA public key")
    return key


def load_rsa_private_pem(pem: bytes) -> rsa.RSAPrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, rsa.RSAPrivateKey):
        raise ValueError("expected an RSA private key")
    return key


def ed25519_public_bytes(public_key: ed25519.Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def load_ed25519_public_bytes(raw: bytes) -> ed25519.Ed25519PublicKey:
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def wrap_key(bank_public_key: rsa.RSAPublicKey, aes_key: bytes) -> bytes:
    """Wrap a one-time AES key with the bank's RSA public key."""
    if len(aes_key) != AES_KEY_BYTES:
        raise ValueError("AES key must be 32 bytes")
    return bank_public_key.encrypt(
        aes_key,
        padding.OAEP(
            mgf=padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )


def unwrap_key(bank_private_key: rsa.RSAPrivateKey, wrapped: bytes) -> bytes:
    try:
        aes_key = bank_private_key.decrypt(
            wrapped,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
    except ValueError as exc:
        raise TamperDetected("wrapped AES key could not be unwrapped") from exc
    if len(aes_key) != AES_KEY_BYTES:
        raise TamperDetected("unwrapped AES key has the wrong length")
    return aes_key


def new_aes_key() -> bytes:
    return AESGCM.generate_key(bit_length=256)


def new_gcm_iv() -> bytes:
    return os.urandom(GCM_IV_BYTES)


def aes_gcm_encrypt(aes_key: bytes, iv: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if len(iv) != GCM_IV_BYTES:
        raise ValueError("GCM IV must be 12 bytes")
    return AESGCM(aes_key).encrypt(iv, plaintext, aad)


def aes_gcm_decrypt(aes_key: bytes, iv: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    if len(iv) != GCM_IV_BYTES:
        raise TamperDetected("GCM IV has the wrong length")
    try:
        return AESGCM(aes_key).decrypt(iv, ciphertext, aad)
    except InvalidTag as exc:
        raise TamperDetected("AES-GCM authentication tag did not verify") from exc
    except ValueError as exc:
        raise TamperDetected("ciphertext could not be decrypted") from exc


def sign_ed25519(private_key: ed25519.Ed25519PrivateKey, message: bytes) -> bytes:
    return private_key.sign(message)


def verify_ed25519(
    public_key: ed25519.Ed25519PublicKey, signature: bytes, message: bytes
) -> bool:
    try:
        public_key.verify(signature, message)
        return True
    except (InvalidSignature, ValueError):
        return False


def sign_rsa_pss(private_key: rsa.RSAPrivateKey, message: bytes) -> bytes:
    return private_key.sign(
        message,
        padding.PSS(
            mgf=padding.MGF1(hashes.SHA256()),
            salt_length=padding.PSS.MAX_LENGTH,
        ),
        hashes.SHA256(),
    )


def verify_rsa_pss(
    public_key: rsa.RSAPublicKey, signature: bytes, message: bytes
) -> bool:
    try:
        public_key.verify(
            signature,
            message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH,
            ),
            hashes.SHA256(),
        )
        return True
    except (InvalidSignature, ValueError):
        return False
