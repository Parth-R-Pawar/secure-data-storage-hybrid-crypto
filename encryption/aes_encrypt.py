"""
encryption/aes_encrypt.py
"""
import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad

AES_KEY_SIZE   = 32
AES_BLOCK_SIZE = 16


def generate_aes_key() -> bytes:
    return os.urandom(AES_KEY_SIZE)


def encrypt_file_data(plaintext: bytes) -> tuple:
    if not plaintext:
        raise ValueError("Cannot encrypt empty plaintext.")

    aes_key    = generate_aes_key()
    iv         = os.urandom(AES_BLOCK_SIZE)
    cipher     = AES.new(aes_key, AES.MODE_CBC, iv)
    ciphertext = cipher.encrypt(pad(plaintext, AES_BLOCK_SIZE))
    return iv + ciphertext, aes_key


def encrypt_with_key(plaintext: bytes, aes_key: bytes, iv: bytes) -> bytes:
    if len(aes_key) != AES_KEY_SIZE:
        raise ValueError(f"AES key must be {AES_KEY_SIZE} bytes.")
    if len(iv) != AES_BLOCK_SIZE:
        raise ValueError(f"IV must be {AES_BLOCK_SIZE} bytes.")
    cipher = AES.new(aes_key, AES.MODE_CBC, iv)
    return cipher.encrypt(pad(plaintext, AES_BLOCK_SIZE))
