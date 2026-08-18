"""
logger.py
Author: Giruthiga

Description:
    Centralized logging configuration for the String Forensics Tool.

    Provides:
    - Console logging during development
    - Rotating file logging
    - INFO/WARNING/ERROR/DEBUG helpers
    - Consistent timestamps and formatting
    - Safe log-directory creation
"""

from __future__ import annotations

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

PROJECT_ROOT = Path(__file__).resolve().parent.parent

LOG_DIRECTORY = PROJECT_ROOT / "logs"
LOG_FILE = LOG_DIRECTORY / "string_forensics.log"

LOG_DIRECTORY.mkdir(
    parents=True,
    exist_ok=True,
)

LOG_FORMAT = (
    "%(asctime)s | "
    "%(levelname)-8s | "
    "%(name)s | "
    "%(message)s"
)

DATE_FORMAT = "%Y-%m-%d %H:%M:%S"


# ---------------------------------------------------------------------------
# Logger setup
# ---------------------------------------------------------------------------

logger = logging.getLogger("string_forensics")

logger.setLevel(logging.INFO)

logger.propagate = False


def _configure_logger() -> None:
    """
    Configure file and console handlers once.

    The guard prevents duplicate log messages when this module is
    imported by multiple backend components.
    """

    if logger.handlers:
        return

    formatter = logging.Formatter(
        LOG_FORMAT,
        datefmt=DATE_FORMAT,
    )

    # ---------------------------------------------------------------
    # Rotating file handler
    # ---------------------------------------------------------------

    file_handler = RotatingFileHandler(
        LOG_FILE,
        maxBytes=5 * 1024 * 1024,  # 5 MB
        backupCount=5,
        encoding="utf-8",
    )

    file_handler.setLevel(logging.INFO)
    file_handler.setFormatter(formatter)

    # ---------------------------------------------------------------
    # Console handler
    # ---------------------------------------------------------------

    console_handler = logging.StreamHandler()

    console_handler.setLevel(logging.INFO)
    console_handler.setFormatter(formatter)

    # ---------------------------------------------------------------
    # Register handlers
    # ---------------------------------------------------------------

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)


_configure_logger()


# ---------------------------------------------------------------------------
# Public logging helpers
# ---------------------------------------------------------------------------

def log_event(message: str) -> None:
    """
    Record a normal application event.

    This maintains compatibility with the existing project code.
    """

    logger.info(message)


def log_info(message: str) -> None:
    """
    Record an informational event.
    """

    logger.info(message)


def log_warning(message: str) -> None:
    """
    Record a warning.
    """

    logger.warning(message)


def log_error(message: str) -> None:
    """
    Record an error.
    """

    logger.error(message)


def log_exception(message: str) -> None:
    """
    Record an error including the active exception traceback.

    Should normally be called inside an except block.
    """

    logger.exception(message)


def log_debug(message: str) -> None:
    """
    Record a debug message.

    Debug logging is disabled by default because the application
    currently runs at INFO level.
    """

    logger.debug(message)