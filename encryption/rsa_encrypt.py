"""
encryption/rsa_encrypt.py
"""
import os

from Crypto.PublicKey import RSA
from Crypto.Cipher   import PKCS1_OAEP
from Crypto.Hash     import SHA256

RSA_KEY_BITS = 2048


def generate_rsa_keys(public_key_path: str, private_key_path: str) -> None:
    os.makedirs(os.path.dirname(public_key_path),  exist_ok=True)
    os.makedirs(os.path.dirname(private_key_path), exist_ok=True)
    key = RSA.generate(RSA_KEY_BITS)
    with open(private_key_path, "wb") as fh:
        fh.write(key.export_key("PEM"))
    with open(public_key_path, "wb") as fh:
        fh.write(key.publickey().export_key("PEM"))


def load_public_key(public_key_path: str) -> RSA.RsaKey:
    if not os.path.exists(public_key_path):
        raise FileNotFoundError(f"Public key not found: '{public_key_path}'")
    with open(public_key_path, "rb") as fh:
        return RSA.import_key(fh.read())


def encrypt_aes_key(
    aes_key: bytes,
    public_key_path: str = None,
    username: str = None,
) -> bytes:
    """
    Encrypt an AES session key with RSA-2048-OAEP.

    Key resolution:
      - username supplied  →  keys/{username}_public.pem
      - public_key_path    →  used directly
      - username takes priority if both supplied
    """
    if not aes_key:
        raise ValueError("AES key must not be empty.")

    if username:
        resolved_path = os.path.join("keys", f"{username}_public.pem")
    elif public_key_path:
        resolved_path = public_key_path
    else:
        raise ValueError("encrypt_aes_key() requires 'username' or 'public_key_path'.")

    pub_key    = load_public_key(resolved_path)
    cipher_rsa = PKCS1_OAEP.new(pub_key, hashAlgo=SHA256)
    return cipher_rsa.encrypt(aes_key)
