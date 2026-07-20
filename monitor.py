"""
monitor.py
==========
Scan-and-compare engine for the File Integrity Monitoring Tool.

Performs a fresh scan of a monitored folder and compares the results
against the stored baseline to classify every file as NEW, MODIFIED,
DELETED, or UNCHANGED. Persists the scan summary and individual changes
to the database.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import logging
from pathlib import Path
from typing import Dict, List, Optional

from database import Database
from scanner import FileScanner


class IntegrityMonitor:
    """Compares live folder scans against the trusted baseline."""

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

    def scan_folder(self, folder_path: str, extension_filter: Optional[List[str]] = None) -> Dict:
        """
        Scan a folder, compare against its baseline, persist the results,
        and return a structured summary.

        Args:
            folder_path: The folder to scan. Must already have a baseline;
                if not, an error dict is returned instead.
            extension_filter: Optional list of extensions to restrict the
                scan to.

        Returns:
            Dict with keys: 'success', 'error' (if any), 'scan_id',
            'folder_path', 'total_files', 'new', 'modified', 'deleted',
            'unchanged' (each a list of file paths or change dicts).
        """
        resolved_path = str(Path(folder_path).expanduser().resolve())
        folder_id = self.db.get_or_create_folder(resolved_path)

        if not self.db.baseline_exists(folder_id):
            return {
                "success": False,
                "error": (
                    "No baseline exists for this folder yet. "
                    "Please create a baseline first (Menu Option 1)."
                ),
            }

        if self.logger:
            self.logger.info(f"Scan started for: {resolved_path}")

        baseline = self.db.get_baseline_files(folder_id)
        current_scan = self.scanner.scan_directory(resolved_path, extension_filter=extension_filter)

        new_files: List[Dict] = []
        modified_files: List[Dict] = []
        deleted_files: List[Dict] = []
        unchanged_files: List[str] = []

        # Detect NEW and MODIFIED files by walking the current scan results.
        for rel_path, file_info in current_scan.items():
            baseline_row = baseline.get(rel_path)
            if baseline_row is None:
                new_files.append({
                    "file_path": rel_path,
                    "old_hash": None,
                    "new_hash": file_info["sha256_hash"],
                })
            elif baseline_row["sha256_hash"] != file_info["sha256_hash"]:
                modified_files.append({
                    "file_path": rel_path,
                    "old_hash": baseline_row["sha256_hash"],
                    "new_hash": file_info["sha256_hash"],
                })
            else:
                unchanged_files.append(rel_path)

        # Detect DELETED files: present in baseline but absent from current scan.
        for rel_path, baseline_row in baseline.items():
            if rel_path not in current_scan:
                deleted_files.append({
                    "file_path": rel_path,
                    "old_hash": baseline_row["sha256_hash"],
                    "new_hash": None,
                })

        # Persist the scan summary first to obtain a scan_id.
        scan_id = self.db.create_scan_record(
            folder_id=folder_id,
            total_files=len(current_scan),
            new_count=len(new_files),
            modified_count=len(modified_files),
            deleted_count=len(deleted_files),
            unchanged_count=len(unchanged_files),
        )

        # Persist each individual change linked to this scan.
        for entry in new_files:
            self.db.insert_detected_change(scan_id, entry["file_path"], "NEW", entry["old_hash"], entry["new_hash"])
        for entry in modified_files:
            self.db.insert_detected_change(scan_id, entry["file_path"], "MODIFIED", entry["old_hash"], entry["new_hash"])
        for entry in deleted_files:
            self.db.insert_detected_change(scan_id, entry["file_path"], "DELETED", entry["old_hash"], entry["new_hash"])

        if self.logger:
            self.logger.info(
                f"Scan completed for '{resolved_path}' (scan_id={scan_id}): "
                f"{len(new_files)} new, {len(modified_files)} modified, "
                f"{len(deleted_files)} deleted, {len(unchanged_files)} unchanged."
            )
            if new_files or modified_files or deleted_files:
                self.logger.warning(
                    f"Integrity changes detected in '{resolved_path}' during scan_id={scan_id}."
                )

        return {
            "success": True,
            "scan_id": scan_id,
            "folder_id": folder_id,
            "folder_path": resolved_path,
            "total_files": len(current_scan),
            "new": new_files,
            "modified": modified_files,
            "deleted": deleted_files,
            "unchanged": unchanged_files,
        }
