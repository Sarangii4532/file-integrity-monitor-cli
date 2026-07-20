"""
test_monitor.py
================
Unit tests for monitor.py - verifies NEW/MODIFIED/DELETED/UNCHANGED
classification logic end-to-end using real temporary files.
"""

import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from baseline import BaselineManager  # noqa: E402
from database import Database  # noqa: E402
from monitor import IntegrityMonitor  # noqa: E402
from scanner import FileScanner  # noqa: E402


class TestIntegrityMonitor(unittest.TestCase):
    """Tests for the IntegrityMonitor class."""

    def setUp(self) -> None:
        self.temp_root = Path(tempfile.mkdtemp())
        self.target_dir = self.temp_root / "watched"
        self.target_dir.mkdir()

        self.db_path = str(self.temp_root / "test.db")
        self.db = Database(self.db_path)
        self.scanner = FileScanner()
        self.baseline_manager = BaselineManager(self.db, self.scanner)
        self.monitor = IntegrityMonitor(self.db, self.scanner)

        (self.target_dir / "unchanged.txt").write_text("stays the same")
        (self.target_dir / "to_modify.txt").write_text("original content")
        (self.target_dir / "to_delete.txt").write_text("will be deleted")

        self.baseline_manager.create_baseline(str(self.target_dir))

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_root, ignore_errors=True)

    def test_scan_without_changes_reports_all_unchanged(self) -> None:
        """A scan immediately after baselining should show zero changes."""
        result = self.monitor.scan_folder(str(self.target_dir))
        self.assertTrue(result["success"])
        self.assertEqual(len(result["new"]), 0)
        self.assertEqual(len(result["modified"]), 0)
        self.assertEqual(len(result["deleted"]), 0)
        self.assertEqual(len(result["unchanged"]), 3)

    def test_scan_detects_new_modified_deleted(self) -> None:
        """Adding, modifying, and deleting files should be correctly classified."""
        (self.target_dir / "to_modify.txt").write_text("changed content!")
        (self.target_dir / "to_delete.txt").unlink()
        (self.target_dir / "brand_new.txt").write_text("I am new")

        result = self.monitor.scan_folder(str(self.target_dir))
        self.assertTrue(result["success"])

        new_paths = {item["file_path"] for item in result["new"]}
        modified_paths = {item["file_path"] for item in result["modified"]}
        deleted_paths = {item["file_path"] for item in result["deleted"]}

        self.assertIn("brand_new.txt", new_paths)
        self.assertIn("to_modify.txt", modified_paths)
        self.assertIn("to_delete.txt", deleted_paths)
        self.assertIn("unchanged.txt", result["unchanged"])

    def test_scan_without_baseline_returns_error(self) -> None:
        """Scanning a folder with no baseline should return a helpful error, not crash."""
        other_dir = self.temp_root / "no_baseline_here"
        other_dir.mkdir()
        (other_dir / "file.txt").write_text("data")

        result = self.monitor.scan_folder(str(other_dir))
        self.assertFalse(result["success"])
        self.assertIn("No baseline exists", result["error"])


if __name__ == "__main__":
    unittest.main()
