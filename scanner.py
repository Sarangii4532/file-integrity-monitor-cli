"""
scanner.py
==========
Core file-scanning and hashing engine for the File Integrity Monitoring Tool.

Responsible for recursively walking a target directory, computing SHA-256
hashes of every file (subject to an optional extension filter), and
collecting file metadata (size, last modified time) used by baseline.py
and monitor.py.

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import hashlib
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from utils import show_progress


class FileScanner:
    """
    Walks a directory tree and produces SHA-256 hash records for each file.
    """

    #: Read files in 64 KB chunks to avoid loading large files fully into memory.
    CHUNK_SIZE = 65536

    def __init__(self, logger: Optional[logging.Logger] = None) -> None:
        """
        Initialize the scanner.

        Args:
            logger: Optional shared logger instance for recording scan
                progress and errors.
        """
        self.logger = logger

    @staticmethod
    def compute_sha256(file_path: Path) -> Optional[str]:
        """
        Compute the SHA-256 hash of a single file.

        Args:
            file_path: Path object pointing to the file to hash.

        Returns:
            The hex digest string, or None if the file could not be read
            (e.g. due to permission errors or the file being deleted mid-scan).
        """
        sha256 = hashlib.sha256()
        try:
            with open(file_path, "rb") as f:
                while True:
                    chunk = f.read(FileScanner.CHUNK_SIZE)
                    if not chunk:
                        break
                    sha256.update(chunk)
            return sha256.hexdigest()
        except (PermissionError, FileNotFoundError, OSError):
            return None

    def _collect_file_paths(self, root: Path, extension_filter: Optional[List[str]]) -> List[Path]:
        """
        Recursively collect all file paths under root, applying an optional
        extension filter. Directories themselves are ignored (never hashed).

        Args:
            root: The root folder to walk.
            extension_filter: List of extensions (without dots) to include.
                An empty/None list means include every file.

        Returns:
            List of Path objects for every matching file.
        """
        all_files: List[Path] = []
        try:
            for path in root.rglob("*"):
                if path.is_file():
                    if extension_filter:
                        ext = path.suffix.lower().lstrip(".")
                        if ext not in extension_filter:
                            continue
                    all_files.append(path)
        except PermissionError as exc:
            if self.logger:
                self.logger.error(f"Permission denied while walking {root}: {exc}")
        return all_files

    def scan_directory(
        self,
        folder_path: str,
        extension_filter: Optional[List[str]] = None,
        show_progress_bar: bool = True,
    ) -> Dict[str, Dict]:
        """
        Recursively scan a directory and return hash/metadata records for
        every file it contains.

        Args:
            folder_path: The root folder to scan.
            extension_filter: Optional list of extensions to restrict scanning to.
            show_progress_bar: Whether to display a live CLI progress bar.

        Returns:
            Dict mapping the relative file path (POSIX string) to a dict with
            keys: file_name, file_path, file_size, last_modified, sha256_hash.
        """
        root = Path(folder_path).expanduser().resolve()
        files = self._collect_file_paths(root, extension_filter)
        total = len(files)
        results: Dict[str, Dict] = {}

        for index, file_path in enumerate(files, start=1):
            if show_progress_bar:
                show_progress(index, total, prefix="Scanning")

            file_hash = self.compute_sha256(file_path)
            if file_hash is None:
                if self.logger:
                    self.logger.warning(f"Could not read file (skipped): {file_path}")
                continue

            try:
                stat = file_path.stat()
                size = stat.st_size
                modified = datetime.fromtimestamp(stat.st_mtime).isoformat()
            except OSError:
                size = 0
                modified = "unknown"

            # Store paths relative to the scanned root so baselines remain
            # valid even if the parent folder is later moved/renamed.
            try:
                relative_path = str(file_path.relative_to(root))
            except ValueError:
                relative_path = str(file_path)

            results[relative_path] = {
                "file_name": file_path.name,
                "file_path": relative_path,
                "file_size": size,
                "last_modified": modified,
                "sha256_hash": file_hash,
            }

        if self.logger:
            self.logger.info(f"Scan of '{root}' complete: {len(results)} files hashed.")

        return results
