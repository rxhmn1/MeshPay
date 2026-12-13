from __future__ import annotations

import pytest

from meshpaysim import crypto


def test_rsa_oaep_wrap_roundtrip():
    bank_key = crypto.generate_rsa_keypair()
    aes_key = crypto.new_aes_key()
    wrapped = crypto.wrap_key(bank_key.public_key(), aes_key)
    assert crypto.unwrap_key(bank_key, wrapped) == aes_key


def test_rsa_oaep_wrong_key_is_rejected():
    bank_key = crypto.generate_rsa_keypair()
    attacker_key = crypto.generate_rsa_keypair()
    wrapped = crypto.wrap_key(bank_key.public_key(), crypto.new_aes_key())
    with pytest.raises(crypto.TamperDetected):
        crypto.unwrap_key(attacker_key, wrapped)


def test_aes_gcm_roundtrip_and_tamper():
    key = crypto.new_aes_key()
    iv = crypto.new_gcm_iv()
    ciphertext = crypto.aes_gcm_encrypt(key, iv, b"secret payment", b"aad")
    assert crypto.aes_gcm_decrypt(key, iv, ciphertext, b"aad") == b"secret payment"

    tampered = bytearray(ciphertext)
    tampered[0] ^= 0x01
    with pytest.raises(crypto.TamperDetected):
        crypto.aes_gcm_decrypt(key, iv, bytes(tampered), b"aad")
    with pytest.raises(crypto.TamperDetected):
        crypto.aes_gcm_decrypt(key, iv, ciphertext, b"different-aad")


def test_ed25519_sign_and_verify():
    key = crypto.generate_ed25519_keypair()
    signature = crypto.sign_ed25519(key, b"message")
    assert crypto.verify_ed25519(key.public_key(), signature, b"message")
    assert not crypto.verify_ed25519(key.public_key(), signature, b"other")
    assert not crypto.verify_ed25519(
        crypto.generate_ed25519_keypair().public_key(), signature, b"message"
    )


def test_rsa_pss_receipt_signature():
    key = crypto.generate_rsa_keypair()
    signature = crypto.sign_rsa_pss(key, b"approved")
    assert crypto.verify_rsa_pss(key.public_key(), signature, b"approved")
    assert not crypto.verify_rsa_pss(key.public_key(), signature, b"declined")
