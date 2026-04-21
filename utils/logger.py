"""
utils/logger.py
"""
import logging
import os
from logging.handlers import RotatingFileHandler

LOG_FILE     = "secure_storage.log"
MAX_BYTES    = 5 * 1024 * 1024
BACKUP_COUNT = 3


def setup_logger(name: str = "SecureStorage") -> logging.Logger:
    logger = logging.getLogger(name)
    if logger.handlers:
        return logger

    logger.setLevel(logging.DEBUG)

    fh = RotatingFileHandler(LOG_FILE, maxBytes=MAX_BYTES,
                              backupCount=BACKUP_COUNT, encoding="utf-8")
    fh.setLevel(logging.DEBUG)

    ch = logging.StreamHandler()
    ch.setLevel(logging.INFO)

    fmt = logging.Formatter(
        fmt="[%(asctime)s] [%(levelname)-8s] %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )
    fh.setFormatter(fmt)
    ch.setFormatter(fmt)

    logger.addHandler(fh)
    logger.addHandler(ch)
    return logger
