"""
history.py
==========
Scan history and detected-changes retrieval for the File Integrity
Monitoring Tool.

Thin service layer between the CLI (app.py) and the database, formatting
scan history and change records for display, and supporting filename
search across all historical changes.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

from typing import Dict, List, Optional

from database import Database


class HistoryManager:
    """Provides read access to scan history and detected changes."""

    def __init__(self, db: Database) -> None:
        """
        Args:
            db: Shared Database instance.
        """
        self.db = db

    def get_all_scans(self, folder_id: Optional[int] = None) -> List[Dict]:
        """
        Retrieve all scan history records as plain dicts, most recent first.

        Args:
            folder_id: Optional folder ID to filter to a single monitored folder.

        Returns:
            List of dicts with scan_id, date, time, folder_path, total_files,
            and total_changes (sum of new/modified/deleted).
        """
        rows = self.db.get_scan_history(folder_id)
        results = []
        for row in rows:
            total_changes = row["new_count"] + row["modified_count"] + row["deleted_count"]
            results.append({
                "scan_id": row["scan_id"],
                "date": row["scan_date"],
                "time": row["scan_time"],
                "folder_path": row["folder_path"],
                "total_files": row["total_files"],
                "new_count": row["new_count"],
                "modified_count": row["modified_count"],
                "deleted_count": row["deleted_count"],
                "unchanged_count": row["unchanged_count"],
                "total_changes": total_changes,
            })
        return results

    def get_changes_for_scan(self, scan_id: int) -> List[Dict]:
        """
        Retrieve detailed detected-change records for one scan.

        Args:
            scan_id: The scan to inspect.

        Returns:
            List of dicts: file_path, change_type, old_hash, new_hash, detected_at.
        """
        rows = self.db.get_changes_for_scan(scan_id)
        return [dict(row) for row in rows]

    def get_recent_changes(self, limit: int = 200) -> List[Dict]:
        """Retrieve the most recent detected changes across all folders."""
        rows = self.db.get_all_changes(limit=limit)
        return [dict(row) for row in rows]

    def search_by_filename(self, keyword: str) -> List[Dict]:
        """
        Search detected changes by filename/path substring.

        Args:
            keyword: Substring to match against file paths.

        Returns:
            List of matching detected-change dicts, most recent first.
        """
        rows = self.db.search_changes_by_filename(keyword)
        return [dict(row) for row in rows]

    def get_scan_details(self, scan_id: int) -> Optional[Dict]:
        """Retrieve a single scan's summary record by ID."""
        row = self.db.get_scan_by_id(scan_id)
        return dict(row) if row else None
