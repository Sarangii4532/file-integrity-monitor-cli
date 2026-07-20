"""
test_database.py
=================
Unit tests for database.py - verifies schema creation, baseline storage,
scan history recording, and statistics aggregation.
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from database import Database  # noqa: E402


class TestDatabase(unittest.TestCase):
    """Tests for the Database class."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp())
        self.db_path = str(self.temp_dir / "test_integrity.db")
        self.db = Database(self.db_path)

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_database_file_created(self) -> None:
        """Instantiating Database should create the SQLite file on disk."""
        self.assertTrue(Path(self.db_path).exists())

    def test_get_or_create_folder_is_idempotent(self) -> None:
        """Calling get_or_create_folder twice with the same path returns the same ID."""
        id1 = self.db.get_or_create_folder("/some/folder")
        id2 = self.db.get_or_create_folder("/some/folder")
        self.assertEqual(id1, id2)

    def test_insert_and_retrieve_baseline_file(self) -> None:
        """Inserted baseline files should be retrievable by relative path."""
        folder_id = self.db.get_or_create_folder("/some/folder")
        file_info = {
            "file_name": "test.txt",
            "file_path": "test.txt",
            "file_size": 123,
            "last_modified": "2026-01-01T00:00:00",
            "sha256_hash": "abc123",
        }
        self.db.insert_baseline_file(folder_id, file_info)

        baseline = self.db.get_baseline_files(folder_id)
        self.assertIn("test.txt", baseline)
        self.assertEqual(baseline["test.txt"]["sha256_hash"], "abc123")

    def test_baseline_exists_reflects_state(self) -> None:
        """baseline_exists should be False before insert, True after."""
        folder_id = self.db.get_or_create_folder("/some/folder")
        self.assertFalse(self.db.baseline_exists(folder_id))

        self.db.insert_baseline_file(folder_id, {
            "file_name": "a.txt", "file_path": "a.txt", "file_size": 1,
            "last_modified": "now", "sha256_hash": "x",
        })
        self.assertTrue(self.db.baseline_exists(folder_id))

    def test_create_scan_record_and_retrieve(self) -> None:
        """A created scan record should appear in scan history with correct counts."""
        folder_id = self.db.get_or_create_folder("/some/folder")
        scan_id = self.db.create_scan_record(
            folder_id, total_files=10, new_count=1, modified_count=2,
            deleted_count=0, unchanged_count=7,
        )
        history = self.db.get_scan_history(folder_id)
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0]["scan_id"], scan_id)
        self.assertEqual(history[0]["modified_count"], 2)

    def test_statistics_aggregation(self) -> None:
        """get_statistics should correctly sum values across scans."""
        folder_id = self.db.get_or_create_folder("/some/folder")
        self.db.create_scan_record(folder_id, 5, 1, 1, 1, 2)
        self.db.create_scan_record(folder_id, 5, 0, 2, 0, 3)

        stats = self.db.get_statistics()
        self.assertEqual(stats["total_scans"], 2)
        self.assertEqual(stats["total_new"], 1)
        self.assertEqual(stats["total_modified"], 3)
        self.assertEqual(stats["total_deleted"], 1)


if __name__ == "__main__":
    unittest.main()
