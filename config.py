"""
config.py
=========
Configuration management for the File Integrity Monitoring Tool.

This module loads, stores, and persists user-configurable settings such as
the database location, reports folder, logs folder, and file extension
filters. Settings are persisted to a JSON file (config.json) in the project
root so that user preferences survive across program runs.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional


# Default configuration values used when no config.json exists yet.
DEFAULT_CONFIG: Dict[str, Any] = {
    "database_path": "database/integrity.db",
    "reports_folder": "reports",
    "logs_folder": "logs",
    "logs_file": "logs/fim.log",
    "extension_filter": [],          # empty list = monitor all extensions
    "hash_algorithm": "sha256",      # reserved for future extensibility
    "colorized_output": True,
}

CONFIG_FILE_NAME = "config.json"


class ConfigManager:
    """
    Handles reading, writing, and validating application configuration.

    The configuration is stored as a simple JSON file next to the
    application entry point. This keeps the tool dependency-free for
    configuration handling (no external libraries required).
    """

    def __init__(self, config_path: Optional[str] = None) -> None:
        """
        Initialize the ConfigManager.

        Args:
            config_path: Optional custom path to the config file. If not
                provided, defaults to 'config.json' in the current working
                directory (the project root).
        """
        self.config_path: Path = Path(config_path) if config_path else Path(CONFIG_FILE_NAME)
        self.settings: Dict[str, Any] = {}
        self._load_or_create()

    def _load_or_create(self) -> None:
        """Load settings from disk, creating a default config file if absent."""
        if self.config_path.exists():
            try:
                with open(self.config_path, "r", encoding="utf-8") as f:
                    loaded = json.load(f)
                # Merge with defaults so new keys added in future versions
                # are automatically populated instead of raising KeyErrors.
                self.settings = {**DEFAULT_CONFIG, **loaded}
            except (json.JSONDecodeError, OSError):
                # Corrupted or unreadable config -> fall back to defaults.
                self.settings = dict(DEFAULT_CONFIG)
        else:
            self.settings = dict(DEFAULT_CONFIG)
            self.save()

        self._ensure_directories()

    def _ensure_directories(self) -> None:
        """Create the database, reports, and logs directories if missing."""
        Path(self.settings["reports_folder"]).mkdir(parents=True, exist_ok=True)
        Path(self.settings["logs_folder"]).mkdir(parents=True, exist_ok=True)
        Path(self.settings["database_path"]).parent.mkdir(parents=True, exist_ok=True)

    def save(self) -> None:
        """Persist the current settings to the config JSON file."""
        with open(self.config_path, "w", encoding="utf-8") as f:
            json.dump(self.settings, f, indent=4)

    def get(self, key: str, default: Any = None) -> Any:
        """Retrieve a configuration value by key."""
        return self.settings.get(key, default)

    def set(self, key: str, value: Any) -> None:
        """
        Update a configuration value and persist it immediately.

        Args:
            key: The configuration key to update.
            value: The new value for the key.
        """
        self.settings[key] = value
        self.save()
        self._ensure_directories()

    def get_database_path(self) -> str:
        """Convenience accessor for the database file path."""
        return self.settings["database_path"]

    def get_reports_folder(self) -> str:
        """Convenience accessor for the reports folder path."""
        return self.settings["reports_folder"]

    def get_logs_folder(self) -> str:
        """Convenience accessor for the logs folder path."""
        return self.settings["logs_folder"]

    def get_logs_file(self) -> str:
        """Convenience accessor for the log file path."""
        return self.settings["logs_file"]

    def get_extension_filter(self) -> List[str]:
        """
        Return the list of file extensions to include when scanning.

        An empty list means 'no filter' -> all files are monitored.
        Extensions should be stored without the leading dot, e.g. ['txt', 'pdf'].
        """
        return self.settings.get("extension_filter", [])

    def set_extension_filter(self, extensions: List[str]) -> None:
        """
        Set the file extension filter.

        Args:
            extensions: List of extensions (without dots) to restrict
                scanning to. Pass an empty list to disable filtering.
        """
        cleaned = [ext.lower().lstrip(".") for ext in extensions if ext.strip()]
        self.set("extension_filter", cleaned)

    def is_colorized(self) -> bool:
        """Return whether colorized CLI output is enabled."""
        return bool(self.settings.get("colorized_output", True))
