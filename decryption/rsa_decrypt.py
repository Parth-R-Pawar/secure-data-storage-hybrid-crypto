"""
decryption/rsa_decrypt.py
"""
import os

from Crypto.PublicKey import RSA
from Crypto.Cipher   import PKCS1_OAEP
from Crypto.Hash     import SHA256


def load_private_key(private_key_path: str) -> RSA.RsaKey:
    if not os.path.exists(private_key_path):
        raise FileNotFoundError(
            f"Private key not found: '{private_key_path}'. "
            "Cannot decrypt without the private key."
        )
    with open(private_key_path, "rb") as fh:
        raw = fh.read()
    try:
        key = RSA.import_key(raw)
    except (ValueError, IndexError, TypeError) as exc:
        raise ValueError(
            f"'{private_key_path}' is not a valid RSA key. Detail: {exc}"
        ) from exc
    if not key.has_private():
        raise ValueError(
            f"'{private_key_path}' contains a PUBLIC key — private key required."
        )
    return key


def decrypt_aes_key(
    encrypted_aes_key: bytes,
    private_key_path: str = None,
    username: str = None,
) -> bytes:
    """
    Decrypt an RSA-OAEP-encrypted AES session key.

    Key resolution:
      - username supplied  →  keys/{username}_private.pem
      - private_key_path   →  used directly
      - username takes priority if both supplied
    """
    if not encrypted_aes_key:
        raise ValueError("Encrypted AES key blob is empty.")

    if username:
        resolved_path = os.path.join("keys", f"{username}_private.pem")
    elif private_key_path:
        resolved_path = private_key_path
    else:
        raise ValueError("decrypt_aes_key() requires 'username' or 'private_key_path'.")

    priv_key   = load_private_key(resolved_path)
    cipher_rsa = PKCS1_OAEP.new(priv_key, hashAlgo=SHA256)

    try:
        return cipher_rsa.decrypt(encrypted_aes_key)
    except (ValueError, TypeError) as exc:
        raise ValueError(
            "RSA decryption of the AES key failed. "
            "Possible causes: wrong private key, corrupted encrypted-key file. "
            f"Detail: {exc}"
        ) from exc
