"""
baseline.py
===========
Baseline creation and management for the File Integrity Monitoring Tool.

A "baseline" is the trusted snapshot of file hashes and metadata for a
monitored folder, against which all future scans are compared. This module
orchestrates scanning a folder and persisting the results as the trusted
baseline in the database.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import logging
from pathlib import Path
from typing import Optional

from database import Database
from scanner import FileScanner


class BaselineManager:
    """Creates and updates trusted baselines for monitored folders."""

    def __init__(self, db: Database, scanner: FileScanner, logger: Optional[logging.Logger] = None) -> None:
        """
        Args:
            db: Shared Database instance.
            scanner: Shared FileScanner instance.
            logger: Optional shared logger.
        """
        self.db = db
        self.scanner = scanner
        self.logger = logger

    def create_baseline(self, folder_path: str, extension_filter: Optional[list] = None) -> dict:
        """
        Create (or overwrite) the trusted baseline for a folder.

        Args:
            folder_path: The folder to baseline.
            extension_filter: Optional list of file extensions to restrict
                the baseline to.

        Returns:
            Dict summary: {'folder_id', 'folder_path', 'file_count'}.
        """
        resolved_path = str(Path(folder_path).expanduser().resolve())

        if self.logger:
            self.logger.info(f"Baseline creation started for: {resolved_path}")

        folder_id = self.db.get_or_create_folder(resolved_path)

        # Clear any pre-existing baseline before writing the new one so that
        # re-running "Create Baseline" behaves as a clean, full reset.
        self.db.clear_baseline(folder_id)

        scan_results = self.scanner.scan_directory(resolved_path, extension_filter=extension_filter)

        for file_info in scan_results.values():
            self.db.insert_baseline_file(folder_id, file_info)

        if self.logger:
            self.logger.info(
                f"Baseline creation completed for '{resolved_path}': {len(scan_results)} files stored."
            )

        return {
            "folder_id": folder_id,
            "folder_path": resolved_path,
            "file_count": len(scan_results),
        }

    def update_baseline(self, folder_id: int, folder_path: str, extension_filter: Optional[list] = None) -> int:
        """
        Manually refresh the baseline for an already-monitored folder
        (Settings > Update Baseline). Functionally equivalent to
        re-running create_baseline but keeps the same folder_id.

        Args:
            folder_id: Existing folder's database ID.
            folder_path: The folder path (used for re-scanning).
            extension_filter: Optional extension filter.

        Returns:
            The number of files stored in the refreshed baseline.
        """
        self.db.clear_baseline(folder_id)
        scan_results = self.scanner.scan_directory(folder_path, extension_filter=extension_filter)

        for file_info in scan_results.values():
            self.db.insert_baseline_file(folder_id, file_info)

        if self.logger:
            self.logger.info(f"Baseline manually updated for folder_id={folder_id}: {len(scan_results)} files.")

        return len(scan_results)
