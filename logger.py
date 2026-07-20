"""
logger.py
=========
Centralized logging configuration for the File Integrity Monitoring Tool.

Provides a single, shared logger instance used across all modules to record
baseline creation, scan events, detected changes, and errors with
timestamps. Logs are written both to a rotating log file and (optionally)
to the console for real-time feedback.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import logging
from logging.handlers import RotatingFileHandler
from pathlib import Path

_LOGGER_NAME = "fim_tool"
_logger_instance: logging.Logger = None  # module-level singleton cache


def get_logger(log_file: str = "logs/fim.log", console_output: bool = False) -> logging.Logger:
    """
    Create (or retrieve) the shared application logger.

    Args:
        log_file: Path to the log file. Parent directories are created
            automatically if they do not exist.
        console_output: If True, also stream log messages to stdout.
            Defaults to False so the CLI menu output stays uncluttered.

    Returns:
        A configured logging.Logger instance shared across the application.
    """
    global _logger_instance

    if _logger_instance is not None:
        return _logger_instance

    logger = logging.getLogger(_LOGGER_NAME)
    logger.setLevel(logging.DEBUG)
    logger.propagate = False

    # Ensure the logs directory exists before attaching a file handler.
    Path(log_file).parent.mkdir(parents=True, exist_ok=True)

    formatter = logging.Formatter(
        fmt="%(asctime)s | %(levelname)-8s | %(module)s | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    # Rotating file handler: caps individual log files at 2 MB, keeps 5 backups.
    file_handler = RotatingFileHandler(
        log_file, maxBytes=2 * 1024 * 1024, backupCount=5, encoding="utf-8"
    )
    file_handler.setFormatter(formatter)
    file_handler.setLevel(logging.DEBUG)
    logger.addHandler(file_handler)

    if console_output:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        console_handler.setLevel(logging.INFO)
        logger.addHandler(console_handler)

    _logger_instance = logger
    return logger


def reset_logger() -> None:
    """
    Clear the cached logger instance and remove its handlers.

    Used when the user changes the log file location in Settings, so a
    fresh logger can be created pointing at the new path.
    """
    global _logger_instance
    if _logger_instance is not None:
        for handler in list(_logger_instance.handlers):
            handler.close()
            _logger_instance.removeHandler(handler)
    _logger_instance = None
