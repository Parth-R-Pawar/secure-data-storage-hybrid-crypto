"""
utils/file_handler.py
"""
import os
import re


def read_file_bytes(filepath: str) -> bytes:
    filepath = os.path.normpath(filepath)
    if not os.path.exists(filepath):
        raise FileNotFoundError(f"File not found: '{filepath}'")
    if not os.path.isfile(filepath):
        raise IsADirectoryError(f"Path is a directory, not a file: '{filepath}'")
    with open(filepath, "rb") as fh:
        return fh.read()


def write_file_bytes(filepath: str, data: bytes) -> None:
    filepath = os.path.normpath(filepath)
    parent = os.path.dirname(filepath)
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(filepath, "wb") as fh:
        fh.write(data)


def get_file_size(filepath: str) -> int:
    return os.path.getsize(os.path.normpath(filepath))


def safe_filename(name: str) -> str:
    return re.sub(r"[^\w.\-]", "_", name)


def ensure_dir(path: str) -> None:
    os.makedirs(os.path.normpath(path), exist_ok=True)


def file_exists(filepath: str) -> bool:
    return os.path.isfile(os.path.normpath(filepath))


def get_filename(filepath: str) -> str:
    return os.path.basename(os.path.normpath(filepath))


def strip_extension(filename: str) -> str:
    return os.path.splitext(filename)[0]
