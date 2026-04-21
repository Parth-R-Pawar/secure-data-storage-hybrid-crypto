"""
encryption/hash_generate.py
"""
import hashlib
import os

_CHUNK_SIZE = 1024 * 1024


def compute_sha256(filepath: str) -> str:
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"Cannot hash — file not found: '{filepath}'")
    sha = hashlib.sha256()
    with open(filepath, "rb") as fh:
        while chunk := fh.read(_CHUNK_SIZE):
            sha.update(chunk)
    return sha.hexdigest()


def compute_sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def verify_hash(filepath: str, expected_hash: str) -> bool:
    return compute_sha256(filepath).lower() == expected_hash.lower()


def verify_hash_bytes(data: bytes, expected_hash: str) -> bool:
    return compute_sha256_bytes(data).lower() == expected_hash.lower()
