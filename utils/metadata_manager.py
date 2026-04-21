"""
utils/metadata_manager.py
"""
import json
import os
from datetime import datetime

METADATA_PATH = os.path.join("cloud_storage", "metadata.json")


def _load_raw() -> dict:
    if not os.path.exists(METADATA_PATH):
        return {}
    try:
        with open(METADATA_PATH, "r", encoding="utf-8") as fh:
            content = fh.read().strip()
            return json.loads(content) if content else {}
    except (json.JSONDecodeError, IOError):
        return {}


def _save_raw(data: dict) -> None:
    os.makedirs(os.path.dirname(METADATA_PATH), exist_ok=True)
    with open(METADATA_PATH, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4, ensure_ascii=False)


def add_file_record(
    original_name: str,
    encrypted_path: str,
    encrypted_key_path: str,
    hash_value: str,
    owner: str = "",
) -> str:
    metadata  = _load_raw()
    stem      = os.path.splitext(os.path.basename(encrypted_path))[0]
    record_id = stem

    metadata[record_id] = {
        "original_name":      original_name,
        "encrypted_path":     os.path.normpath(encrypted_path),
        "encrypted_key_path": os.path.normpath(encrypted_key_path),
        "hash":               hash_value,
        "owner":              owner,
        "timestamp":          datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }
    _save_raw(metadata)
    return record_id


def get_file_record(encrypted_filename: str) -> dict | None:
    metadata = _load_raw()
    stem = os.path.splitext(os.path.basename(encrypted_filename))[0]
    return metadata.get(stem)


def list_records() -> dict:
    return _load_raw()


def delete_record(record_id: str) -> bool:
    metadata = _load_raw()
    if record_id in metadata:
        del metadata[record_id]
        _save_raw(metadata)
        return True
    return False


def record_count() -> int:
    return len(_load_raw())


# ── Auth-upgrade helpers ───────────────────────────────────────────────────

def save_metadata(filename: str, owner: str, hash_value: str) -> None:
    metadata = _load_raw()
    record   = metadata.get(filename, {})
    record["owner"]     = owner
    record["hash"]      = hash_value
    record["timestamp"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    metadata[filename]  = record
    _save_raw(metadata)


def get_metadata(filename: str) -> tuple:
    metadata = _load_raw()
    if filename in metadata:
        rec = metadata[filename]
        return rec.get("owner", ""), rec.get("hash", "")
    stem = os.path.splitext(os.path.basename(filename))[0]
    if stem in metadata:
        rec = metadata[stem]
        return rec.get("owner", ""), rec.get("hash", "")
    return None, None
