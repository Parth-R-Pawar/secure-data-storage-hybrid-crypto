"""
decryption/aes_decrypt.py
"""
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

AES_BLOCK_SIZE = 16


def decrypt_file_data(encrypted_blob: bytes, aes_key: bytes) -> bytes:
    if len(encrypted_blob) < AES_BLOCK_SIZE * 2:
        raise ValueError(
            f"Encrypted blob is too short ({len(encrypted_blob)} bytes). "
            "The file may be corrupted."
        )

    iv         = encrypted_blob[:AES_BLOCK_SIZE]
    ciphertext = encrypted_blob[AES_BLOCK_SIZE:]

    if len(ciphertext) % AES_BLOCK_SIZE != 0:
        raise ValueError(
            "Ciphertext length is not a multiple of the AES block size. "
            "The file may be corrupted or truncated."
        )

    cipher       = AES.new(aes_key, AES.MODE_CBC, iv)
    padded_plain = cipher.decrypt(ciphertext)

    try:
        return unpad(padded_plain, AES_BLOCK_SIZE)
    except (ValueError, KeyError) as exc:
        raise ValueError(
            "PKCS#7 un-padding failed — the AES key is likely wrong "
            f"or the ciphertext is corrupted. Detail: {exc}"
        ) from exc
