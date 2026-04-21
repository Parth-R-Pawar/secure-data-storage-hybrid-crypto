"""
auth/auth_manager.py
"""
import hashlib
import json
import os
import secrets

from Crypto.PublicKey import RSA

AUTH_DIR   = "auth"
USERS_FILE = os.path.join(AUTH_DIR, "users.json")
KEYS_DIR   = "keys"
RSA_BITS   = 2048


def _load_users() -> dict:
    if not os.path.exists(USERS_FILE):
        return {}
    try:
        with open(USERS_FILE, "r", encoding="utf-8") as fh:
            content = fh.read().strip()
            return json.loads(content) if content else {}
    except (json.JSONDecodeError, IOError):
        return {}


def _save_users(data: dict) -> None:
    os.makedirs(AUTH_DIR, exist_ok=True)
    with open(USERS_FILE, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=4)


def _hash_password(password: str, salt: str) -> str:
    return hashlib.sha256((salt + password).encode("utf-8")).hexdigest()


def get_public_key_path(username: str) -> str:
    return os.path.join(KEYS_DIR, f"{username}_public.pem")


def get_private_key_path(username: str) -> str:
    return os.path.join(KEYS_DIR, f"{username}_private.pem")


def user_keys_exist(username: str) -> bool:
    return (
        os.path.isfile(get_public_key_path(username))
        and os.path.isfile(get_private_key_path(username))
    )


def _generate_user_keys(username: str) -> None:
    os.makedirs(KEYS_DIR, exist_ok=True)
    key = RSA.generate(RSA_BITS)
    with open(get_private_key_path(username), "wb") as fh:
        fh.write(key.export_key("PEM"))
    with open(get_public_key_path(username), "wb") as fh:
        fh.write(key.publickey().export_key("PEM"))


def register(username: str, password: str) -> tuple:
    if not username or not password:
        return False, "Username and password must not be empty."
    if " " in username:
        return False, "Username must not contain spaces."

    users = _load_users()
    if username in users:
        return False, f"Username '{username}' is already taken."

    salt          = secrets.token_hex(16)
    password_hash = _hash_password(password, salt)
    users[username] = {"salt": salt, "password_hash": password_hash}
    _save_users(users)
    _generate_user_keys(username)
    return True, ""


def login(username: str, password: str) -> tuple:
    if not username or not password:
        return False, "Username and password must not be empty."

    users = _load_users()
    if username not in users:
        return False, "Username not found."

    record        = users[username]
    actual_hash   = _hash_password(password, record["salt"])
    if actual_hash != record["password_hash"]:
        return False, "Incorrect password."

    if not user_keys_exist(username):
        _generate_user_keys(username)
    return True, ""


def user_exists(username: str) -> bool:
    return username in _load_users()
