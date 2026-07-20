"""
utils.py
========
Shared helper utilities used across the File Integrity Monitoring Tool:
colorized console output, progress indicators, path validation, and
formatting helpers.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import sys
import time
from pathlib import Path
from typing import Optional


class Colors:
    """ANSI escape codes for colorized terminal output."""

    RESET = "\033[0m"
    BOLD = "\033[1m"
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE = "\033[94m"
    MAGENTA = "\033[95m"
    CYAN = "\033[96m"
    WHITE = "\033[97m"
    GRAY = "\033[90m"


def colorize(text: str, color: str, enabled: bool = True) -> str:
    """
    Wrap text in an ANSI color code if colorized output is enabled.

    Args:
        text: The text to colorize.
        color: One of the Colors class attributes (e.g. Colors.GREEN).
        enabled: If False, returns text unmodified (used when the user
            disables colorized output in Settings).

    Returns:
        The colorized (or plain) string.
    """
    if not enabled:
        return text
    return f"{color}{text}{Colors.RESET}"


def print_header(title: str, enabled_color: bool = True) -> None:
    """Print a consistent, decorative section header to the console."""
    width = 60
    border = "=" * width
    print(colorize(border, Colors.CYAN, enabled_color))
    print(colorize(title.center(width), Colors.CYAN + Colors.BOLD, enabled_color))
    print(colorize(border, Colors.CYAN, enabled_color))


def print_success(message: str, enabled_color: bool = True) -> None:
    """Print a success message in green, prefixed with a checkmark."""
    print(colorize(f"[OK] {message}", Colors.GREEN, enabled_color))


def print_error(message: str, enabled_color: bool = True) -> None:
    """Print an error message in red, prefixed with a marker."""
    print(colorize(f"[ERROR] {message}", Colors.RED, enabled_color))


def print_warning(message: str, enabled_color: bool = True) -> None:
    """Print a warning message in yellow."""
    print(colorize(f"[WARNING] {message}", Colors.YELLOW, enabled_color))


def print_info(message: str, enabled_color: bool = True) -> None:
    """Print an informational message in blue."""
    print(colorize(f"[INFO] {message}", Colors.BLUE, enabled_color))


def validate_folder_path(folder_path: str) -> Optional[str]:
    """
    Validate that a given path exists and is a directory.

    Args:
        folder_path: The user-supplied folder path string.

    Returns:
        An error message string if invalid, or None if the path is valid.
    """
    if not folder_path or not folder_path.strip():
        return "Folder path cannot be empty."

    path = Path(folder_path).expanduser()

    if not path.exists():
        return f"Path does not exist: {folder_path}"

    if not path.is_dir():
        return f"Path is not a directory: {folder_path}"

    return None


def show_progress(current: int, total: int, prefix: str = "Scanning", bar_length: int = 40) -> None:
    """
    Render a simple in-place terminal progress bar.

    Args:
        current: Number of items processed so far.
        total: Total number of items to process.
        prefix: Label displayed before the progress bar.
        bar_length: Width of the progress bar in characters.
    """
    if total == 0:
        percent = 100.0
        filled = bar_length
    else:
        percent = (current / total) * 100
        filled = int(bar_length * current // total)

    bar = "#" * filled + "-" * (bar_length - filled)
    sys.stdout.write(f"\r{prefix}: |{bar}| {percent:5.1f}% ({current}/{total})")
    sys.stdout.flush()

    if current >= total:
        sys.stdout.write("\n")


def format_bytes(size: int) -> str:
    """
    Convert a byte count into a human-readable string (e.g. '1.5 MB').

    Args:
        size: Number of bytes.

    Returns:
        Human-readable size string.
    """
    size_f = float(size)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size_f < 1024.0:
            return f"{size_f:.2f} {unit}"
        size_f /= 1024.0
    return f"{size_f:.2f} PB"


def confirm_action(prompt: str) -> bool:
    """
    Ask the user a yes/no confirmation question.

    Args:
        prompt: The question to display (without a [y/n] suffix).

    Returns:
        True if the user confirmed with 'y' or 'yes', False otherwise.
    """
    response = input(f"{prompt} [y/N]: ").strip().lower()
    return response in ("y", "yes")


def pause(message: str = "\nPress Enter to continue...") -> None:
    """Pause execution until the user presses Enter (used between menu screens)."""
    input(message)


def simulate_delay(seconds: float = 0.15) -> None:
    """
    Introduce a small artificial delay.

    Used to make the progress bar and scheduling simulation visible and
    realistic for demonstration purposes, rather than completing instantly
    on small folders.
    """
    time.sleep(seconds)
