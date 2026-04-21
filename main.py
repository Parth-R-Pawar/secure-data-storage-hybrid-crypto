"""
main.py
"""
import os
import sys
import tkinter as tk

from utils.logger import setup_logger

KEYS_DIR = "keys"

REQUIRED_DIRS = [
    KEYS_DIR,
    "auth",
    os.path.join("cloud_storage", "encrypted_files"),
    os.path.join("cloud_storage", "encrypted_keys"),
    os.path.join("cloud_storage", "hashes"),
    "input_files",
]

logger = setup_logger()


def initialize_directories() -> None:
    for directory in REQUIRED_DIRS:
        os.makedirs(directory, exist_ok=True)
    logger.debug("Directory structure verified / created.")


def initialize_metadata() -> None:
    meta_path = os.path.join("cloud_storage", "metadata.json")
    if not os.path.exists(meta_path):
        with open(meta_path, "w", encoding="utf-8") as fh:
            fh.write("{}")
        logger.debug("Created empty metadata.json.")


def initialize_auth_dir() -> None:
    users_path = os.path.join("auth", "users.json")
    os.makedirs("auth", exist_ok=True)
    if not os.path.exists(users_path):
        with open(users_path, "w", encoding="utf-8") as fh:
            fh.write("{}")
        logger.debug("Created empty auth/users.json.")


def main() -> None:
    logger.info("=" * 60)
    logger.info("  Secure Data Storage System — Hybrid Cryptography")
    logger.info("=" * 60)

    try:
        initialize_directories()
        initialize_metadata()
        initialize_auth_dir()
    except Exception as exc:
        logger.critical("Startup initialisation failed: %s", exc, exc_info=True)
        sys.exit(1)

    logger.info("Opening login window…")
    try:
        from gui import LoginWindow, SecureStorageApp

        login_root   = tk.Tk()
        login_win    = LoginWindow(login_root)
        current_user = login_win.current_user

        if not current_user:
            logger.info("Login window closed without authentication — exiting.")
            sys.exit(0)

        logger.info("Authenticated as '%s' — launching application…", current_user)

    except ImportError as exc:
        logger.critical("Could not import GUI module: %s", exc)
        sys.exit(1)
    except Exception as exc:
        logger.critical("Login window error: %s", exc, exc_info=True)
        sys.exit(1)

    try:
        app_root = tk.Tk()
        app      = SecureStorageApp(app_root, current_user=current_user)  # noqa: F841
        app_root.mainloop()
    except Exception as exc:
        logger.critical("Unhandled application exception: %s", exc, exc_info=True)
        sys.exit(1)

    logger.info("Application exited cleanly.")


if __name__ == "__main__":
    main()
