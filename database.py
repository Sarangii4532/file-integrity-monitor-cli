"""
database.py
===========
SQLite database layer for the File Integrity Monitoring Tool.

This module owns all direct interaction with the SQLite database. It
creates the required schema (baseline_files, scan_history,
detected_changes, monitored_folders) and exposes typed helper methods used
by the rest of the application (baseline.py, monitor.py, history.py,
report.py) so that no other module needs to write raw SQL.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import sqlite3
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional


class Database:
    """
    Thin wrapper around sqlite3 providing schema management and CRUD
    operations for the FIM tool's three core tables.
    """

    def __init__(self, db_path: str = "database/integrity.db") -> None:
        """
        Initialize the database connection and ensure schema exists.

        Args:
            db_path: Filesystem path to the SQLite database file. Parent
                directories are created automatically if missing.
        """
        self.db_path = db_path
        Path(db_path).parent.mkdir(parents=True, exist_ok=True)
        self._initialize_schema()

    @contextmanager
    def _get_connection(self) -> Iterator[sqlite3.Connection]:
        """
        Context manager yielding a SQLite connection with foreign keys
        enabled and row factory set to sqlite3.Row for dict-like access.
        """
        conn = sqlite3.connect(self.db_path)
        conn.execute("PRAGMA foreign_keys = ON;")
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()

    def _initialize_schema(self) -> None:
        """Create all required tables if they do not already exist."""
        schema = """
        CREATE TABLE IF NOT EXISTS monitored_folders (
            folder_id     INTEGER PRIMARY KEY AUTOINCREMENT,
            folder_path   TEXT UNIQUE NOT NULL,
            created_at    TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS baseline_files (
            file_id         INTEGER PRIMARY KEY AUTOINCREMENT,
            folder_id       INTEGER NOT NULL,
            file_name       TEXT NOT NULL,
            file_path       TEXT NOT NULL,
            file_size       INTEGER NOT NULL,
            last_modified   TEXT NOT NULL,
            sha256_hash     TEXT NOT NULL,
            created_at      TEXT NOT NULL,
            FOREIGN KEY (folder_id) REFERENCES monitored_folders (folder_id) ON DELETE CASCADE,
            UNIQUE (folder_id, file_path)
        );

        CREATE TABLE IF NOT EXISTS scan_history (
            scan_id           INTEGER PRIMARY KEY AUTOINCREMENT,
            folder_id         INTEGER NOT NULL,
            scan_date         TEXT NOT NULL,
            scan_time         TEXT NOT NULL,
            total_files       INTEGER NOT NULL,
            new_count         INTEGER NOT NULL DEFAULT 0,
            modified_count    INTEGER NOT NULL DEFAULT 0,
            deleted_count     INTEGER NOT NULL DEFAULT 0,
            unchanged_count   INTEGER NOT NULL DEFAULT 0,
            FOREIGN KEY (folder_id) REFERENCES monitored_folders (folder_id) ON DELETE CASCADE
        );

        CREATE TABLE IF NOT EXISTS detected_changes (
            change_id       INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id         INTEGER NOT NULL,
            file_path       TEXT NOT NULL,
            change_type     TEXT NOT NULL CHECK (change_type IN ('NEW', 'MODIFIED', 'DELETED')),
            old_hash        TEXT,
            new_hash        TEXT,
            detected_at     TEXT NOT NULL,
            FOREIGN KEY (scan_id) REFERENCES scan_history (scan_id) ON DELETE CASCADE
        );
        """
        with self._get_connection() as conn:
            conn.executescript(schema)

    # ------------------------------------------------------------------
    # Monitored folders
    # ------------------------------------------------------------------

    def get_or_create_folder(self, folder_path: str) -> int:
        """
        Return the folder_id for a monitored folder, creating a record
        if this is the first time the folder has been baselined.

        Args:
            folder_path: Absolute path of the folder being monitored.

        Returns:
            The integer folder_id primary key.
        """
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT folder_id FROM monitored_folders WHERE folder_path = ?",
                (folder_path,),
            ).fetchone()
            if row:
                return row["folder_id"]

            cursor = conn.execute(
                "INSERT INTO monitored_folders (folder_path, created_at) VALUES (?, ?)",
                (folder_path, datetime.now().isoformat()),
            )
            return cursor.lastrowid

    def list_monitored_folders(self) -> List[sqlite3.Row]:
        """Return all monitored folders."""
        with self._get_connection() as conn:
            return conn.execute(
                "SELECT * FROM monitored_folders ORDER BY created_at DESC"
            ).fetchall()

    # ------------------------------------------------------------------
    # Baseline files
    # ------------------------------------------------------------------

    def clear_baseline(self, folder_id: int) -> None:
        """Remove all baseline file records for a given folder (used on reset/update)."""
        with self._get_connection() as conn:
            conn.execute("DELETE FROM baseline_files WHERE folder_id = ?", (folder_id,))

    def insert_baseline_file(self, folder_id: int, file_info: Dict[str, Any]) -> None:
        """
        Insert a single file's baseline record.

        Args:
            folder_id: The parent monitored folder's ID.
            file_info: Dict with keys 'file_name', 'file_path', 'file_size',
                'last_modified', 'sha256_hash'.
        """
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO baseline_files
                    (folder_id, file_name, file_path, file_size, last_modified, sha256_hash, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    folder_id,
                    file_info["file_name"],
                    file_info["file_path"],
                    file_info["file_size"],
                    file_info["last_modified"],
                    file_info["sha256_hash"],
                    datetime.now().isoformat(),
                ),
            )

    def get_baseline_files(self, folder_id: int) -> Dict[str, sqlite3.Row]:
        """
        Return the current baseline for a folder as a dict keyed by file_path
        for O(1) lookups during scan comparison.
        """
        with self._get_connection() as conn:
            rows = conn.execute(
                "SELECT * FROM baseline_files WHERE folder_id = ?", (folder_id,)
            ).fetchall()
        return {row["file_path"]: row for row in rows}

    def baseline_exists(self, folder_id: int) -> bool:
        """Check whether a baseline has been created for the given folder."""
        with self._get_connection() as conn:
            row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM baseline_files WHERE folder_id = ?",
                (folder_id,),
            ).fetchone()
        return row["cnt"] > 0

    # ------------------------------------------------------------------
    # Scan history
    # ------------------------------------------------------------------

    def create_scan_record(
        self,
        folder_id: int,
        total_files: int,
        new_count: int,
        modified_count: int,
        deleted_count: int,
        unchanged_count: int,
    ) -> int:
        """Insert a new scan_history row and return its scan_id."""
        now = datetime.now()
        with self._get_connection() as conn:
            cursor = conn.execute(
                """
                INSERT INTO scan_history
                    (folder_id, scan_date, scan_time, total_files,
                     new_count, modified_count, deleted_count, unchanged_count)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    folder_id,
                    now.strftime("%Y-%m-%d"),
                    now.strftime("%H:%M:%S"),
                    total_files,
                    new_count,
                    modified_count,
                    deleted_count,
                    unchanged_count,
                ),
            )
            return cursor.lastrowid

    def get_scan_history(self, folder_id: Optional[int] = None) -> List[sqlite3.Row]:
        """
        Retrieve scan history records, optionally filtered to a single folder.

        Args:
            folder_id: If provided, only return scans for this folder.

        Returns:
            List of scan_history rows joined with folder_path, most recent first.
        """
        query = """
            SELECT sh.*, mf.folder_path
            FROM scan_history sh
            JOIN monitored_folders mf ON sh.folder_id = mf.folder_id
        """
        params: tuple = ()
        if folder_id is not None:
            query += " WHERE sh.folder_id = ?"
            params = (folder_id,)
        query += " ORDER BY sh.scan_date DESC, sh.scan_time DESC"

        with self._get_connection() as conn:
            return conn.execute(query, params).fetchall()

    def get_scan_by_id(self, scan_id: int) -> Optional[sqlite3.Row]:
        """Fetch a single scan_history row (joined with folder path) by ID."""
        with self._get_connection() as conn:
            return conn.execute(
                """
                SELECT sh.*, mf.folder_path
                FROM scan_history sh
                JOIN monitored_folders mf ON sh.folder_id = mf.folder_id
                WHERE sh.scan_id = ?
                """,
                (scan_id,),
            ).fetchone()

    # ------------------------------------------------------------------
    # Detected changes
    # ------------------------------------------------------------------

    def insert_detected_change(
        self,
        scan_id: int,
        file_path: str,
        change_type: str,
        old_hash: Optional[str],
        new_hash: Optional[str],
    ) -> None:
        """Insert a single detected change row linked to a scan."""
        with self._get_connection() as conn:
            conn.execute(
                """
                INSERT INTO detected_changes
                    (scan_id, file_path, change_type, old_hash, new_hash, detected_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (scan_id, file_path, change_type, old_hash, new_hash, datetime.now().isoformat()),
            )

    def get_changes_for_scan(self, scan_id: int) -> List[sqlite3.Row]:
        """Return all detected changes for a specific scan."""
        with self._get_connection() as conn:
            return conn.execute(
                "SELECT * FROM detected_changes WHERE scan_id = ? ORDER BY change_type, file_path",
                (scan_id,),
            ).fetchall()

    def search_changes_by_filename(self, keyword: str) -> List[sqlite3.Row]:
        """
        Search all detected changes across all scans for a filename keyword.

        Args:
            keyword: Substring to search for within file_path (case-insensitive).
        """
        with self._get_connection() as conn:
            return conn.execute(
                """
                SELECT dc.*, sh.scan_date, sh.scan_time, mf.folder_path
                FROM detected_changes dc
                JOIN scan_history sh ON dc.scan_id = sh.scan_id
                JOIN monitored_folders mf ON sh.folder_id = mf.folder_id
                WHERE dc.file_path LIKE ?
                ORDER BY dc.detected_at DESC
                """,
                (f"%{keyword}%",),
            ).fetchall()

    def get_all_changes(self, limit: int = 200) -> List[sqlite3.Row]:
        """Return the most recent detected changes across all folders/scans."""
        with self._get_connection() as conn:
            return conn.execute(
                """
                SELECT dc.*, sh.scan_date, sh.scan_time, mf.folder_path
                FROM detected_changes dc
                JOIN scan_history sh ON dc.scan_id = sh.scan_id
                JOIN monitored_folders mf ON sh.folder_id = mf.folder_id
                ORDER BY dc.detected_at DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()

    # ------------------------------------------------------------------
    # Statistics
    # ------------------------------------------------------------------

    def get_statistics(self) -> Dict[str, Any]:
        """
        Compute aggregate statistics across the whole database.

        Returns:
            Dict containing total_folders, total_files, total_scans,
            total_modified, total_deleted, total_new, and last_scan_date.
        """
        with self._get_connection() as conn:
            total_folders = conn.execute(
                "SELECT COUNT(*) AS cnt FROM monitored_folders"
            ).fetchone()["cnt"]

            total_files = conn.execute(
                "SELECT COUNT(*) AS cnt FROM baseline_files"
            ).fetchone()["cnt"]

            total_scans = conn.execute(
                "SELECT COUNT(*) AS cnt FROM scan_history"
            ).fetchone()["cnt"]

            sums = conn.execute(
                """
                SELECT
                    COALESCE(SUM(new_count), 0) AS total_new,
                    COALESCE(SUM(modified_count), 0) AS total_modified,
                    COALESCE(SUM(deleted_count), 0) AS total_deleted
                FROM scan_history
                """
            ).fetchone()

            last_scan = conn.execute(
                """
                SELECT scan_date, scan_time FROM scan_history
                ORDER BY scan_date DESC, scan_time DESC LIMIT 1
                """
            ).fetchone()

        last_scan_str = (
            f"{last_scan['scan_date']} {last_scan['scan_time']}" if last_scan else "No scans yet"
        )

        return {
            "total_folders": total_folders,
            "total_files": total_files,
            "total_scans": total_scans,
            "total_new": sums["total_new"],
            "total_modified": sums["total_modified"],
            "total_deleted": sums["total_deleted"],
            "last_scan_date": last_scan_str,
        }

    def reset_folder_baseline(self, folder_id: int) -> None:
        """Delete baseline, scan history, and changes for a folder (Reset Baseline feature)."""
        with self._get_connection() as conn:
            conn.execute("DELETE FROM baseline_files WHERE folder_id = ?", (folder_id,))
            conn.execute("DELETE FROM scan_history WHERE folder_id = ?", (folder_id,))
