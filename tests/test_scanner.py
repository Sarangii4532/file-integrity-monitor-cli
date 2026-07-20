"""
test_scanner.py
===============
Unit tests for scanner.py - verifies SHA-256 hashing correctness,
directory recursion, and extension filtering.
"""

import hashlib
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scanner import FileScanner  # noqa: E402


class TestFileScanner(unittest.TestCase):
    """Tests for the FileScanner class."""

    def setUp(self) -> None:
        self.temp_dir = Path(tempfile.mkdtemp())
        self.scanner = FileScanner()

        # Create a small test folder structure.
        (self.temp_dir / "sub").mkdir()
        (self.temp_dir / "file1.txt").write_text("hello world")
        (self.temp_dir / "file2.log").write_text("log entry")
        (self.temp_dir / "sub" / "file3.txt").write_text("nested file")

    def tearDown(self) -> None:
        shutil.rmtree(self.temp_dir, ignore_errors=True)

    def test_compute_sha256_matches_hashlib(self) -> None:
        """The scanner's hash output should match hashlib's direct computation."""
        file_path = self.temp_dir / "file1.txt"
        expected = hashlib.sha256(b"hello world").hexdigest()
        actual = FileScanner.compute_sha256(file_path)
        self.assertEqual(expected, actual)

    def test_compute_sha256_missing_file_returns_none(self) -> None:
        """Hashing a nonexistent file should return None, not raise."""
        missing = self.temp_dir / "does_not_exist.txt"
        self.assertIsNone(FileScanner.compute_sha256(missing))

    def test_scan_directory_finds_all_files_recursively(self) -> None:
        """scan_directory should find files in nested subdirectories."""
        results = self.scanner.scan_directory(str(self.temp_dir), show_progress_bar=False)
        self.assertEqual(len(results), 3)
        self.assertIn("file1.txt", results)
        self.assertIn(str(Path("sub") / "file3.txt"), results)

    def test_scan_directory_extension_filter(self) -> None:
        """Extension filtering should restrict results to matching files only."""
        results = self.scanner.scan_directory(
            str(self.temp_dir), extension_filter=["txt"], show_progress_bar=False
        )
        self.assertEqual(len(results), 2)
        for info in results.values():
            self.assertTrue(info["file_name"].endswith(".txt"))

    def test_scan_directory_records_expected_metadata_keys(self) -> None:
        """Each scan result should contain all required metadata fields."""
        results = self.scanner.scan_directory(str(self.temp_dir), show_progress_bar=False)
        sample = next(iter(results.values()))
        for key in ("file_name", "file_path", "file_size", "last_modified", "sha256_hash"):
            self.assertIn(key, sample)


if __name__ == "__main__":
    unittest.main()
