#!/usr/bin/env python3
"""
app.py
======
Main entry point and CLI menu system for the File Integrity Monitoring Tool.

This module wires together all other modules (config, logger, database,
scanner, baseline, monitor, history, report) and presents an interactive,
menu-driven command-line interface. It can also be driven non-interactively
via argparse flags for scripting/automation.

Usage:
    python app.py                  # launch interactive menu
    python app.py --baseline PATH  # create a baseline non-interactively
    python app.py --scan PATH      # run a scan non-interactively

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import argparse
import sys
from pathlib import Path
from typing import List, Optional

from baseline import BaselineManager
from config import ConfigManager
from database import Database
from history import HistoryManager
from logger import get_logger
from monitor import IntegrityMonitor
from report import ReportGenerator
from scanner import FileScanner
from utils import (
    Colors, colorize, confirm_action, format_bytes, pause, print_error,
    print_header, print_info, print_success, print_warning, simulate_delay,
    validate_folder_path,
)


class FIMApplication:
    """Top-level application object owning all managers and the menu loop."""

    def __init__(self) -> None:
        self.config = ConfigManager()
        self.logger = get_logger(self.config.get_logs_file())
        self.db = Database(self.config.get_database_path())
        self.scanner = FileScanner(logger=self.logger)
        self.baseline_manager = BaselineManager(self.db, self.scanner, self.logger)
        self.monitor = IntegrityMonitor(self.db, self.scanner, self.logger)
        self.history_manager = HistoryManager(self.db)
        self.report_generator = ReportGenerator(
            self.db, self.config.get_reports_folder(), self.logger
        )
        self._color = self.config.is_colorized()

    # ------------------------------------------------------------------
    # Menu / display helpers
    # ------------------------------------------------------------------

    def _c(self, text: str, color: str) -> str:
        """Shorthand colorize wrapper honoring the current color setting."""
        return colorize(text, color, self._color)

    def show_main_menu(self) -> None:
        """Print the main menu."""
        print()
        print_header("File Integrity Monitoring Tool", self._color)
        options = [
            "1. Create Baseline",
            "2. Scan Folder",
            "3. View Scan History",
            "4. View Detected Changes",
            "5. Export Report",
            "6. View Statistics",
            "7. Settings",
            "8. Help",
            "9. Exit",
        ]
        for opt in options:
            print(self._c(opt, Colors.WHITE))
        print()

    def run(self) -> None:
        """Main interactive loop."""
        print_success("File Integrity Monitoring Tool started.", self._color)
        self.logger.info("Application started.")

        while True:
            self.show_main_menu()
            choice = input("Select an option (1-9): ").strip()

            if choice == "1":
                self.action_create_baseline()
            elif choice == "2":
                self.action_scan_folder()
            elif choice == "3":
                self.action_view_scan_history()
            elif choice == "4":
                self.action_view_detected_changes()
            elif choice == "5":
                self.action_export_report()
            elif choice == "6":
                self.action_view_statistics()
            elif choice == "7":
                self.action_settings()
            elif choice == "8":
                self.action_help()
            elif choice == "9":
                print_info("Exiting File Integrity Monitoring Tool. Goodbye!", self._color)
                self.logger.info("Application exited by user.")
                break
            else:
                print_warning("Invalid choice. Please select a number from 1 to 9.", self._color)
                pause()

    # ------------------------------------------------------------------
    # 1. Create Baseline
    # ------------------------------------------------------------------

    def action_create_baseline(self) -> None:
        print_header("Create Baseline", self._color)
        folder_path = input("Enter the folder path to baseline: ").strip()

        error = validate_folder_path(folder_path)
        if error:
            print_error(error, self._color)
            self.logger.error(f"Baseline creation failed - invalid path: {folder_path}")
            pause()
            return

        ext_filter = self.config.get_extension_filter()
        if ext_filter:
            print_info(f"Active extension filter: {', '.join(ext_filter)}", self._color)

        if confirm_action(f"Create a trusted baseline for '{folder_path}'?"):
            try:
                result = self.baseline_manager.create_baseline(folder_path, ext_filter or None)
                print_success(
                    f"Baseline created for '{result['folder_path']}' "
                    f"({result['file_count']} files hashed).",
                    self._color,
                )
            except Exception as exc:  # noqa: BLE001 - top-level CLI guard
                print_error(f"Baseline creation failed: {exc}", self._color)
                self.logger.error(f"Baseline creation exception: {exc}")
        else:
            print_info("Baseline creation cancelled.", self._color)
        pause()

    # ------------------------------------------------------------------
    # 2. Scan Folder
    # ------------------------------------------------------------------

    def action_scan_folder(self) -> None:
        print_header("Scan Folder", self._color)
        folder_path = input("Enter the folder path to scan: ").strip()

        error = validate_folder_path(folder_path)
        if error:
            print_error(error, self._color)
            pause()
            return

        ext_filter = self.config.get_extension_filter()
        try:
            result = self.monitor.scan_folder(folder_path, ext_filter or None)
        except Exception as exc:  # noqa: BLE001
            print_error(f"Scan failed: {exc}", self._color)
            self.logger.error(f"Scan exception: {exc}")
            pause()
            return

        if not result["success"]:
            print_error(result["error"], self._color)
            pause()
            return

        print()
        print_success(f"Scan complete for '{result['folder_path']}'", self._color)
        print(self._c(f"  Total files scanned : {result['total_files']}", Colors.WHITE))
        print(self._c(f"  New files            : {len(result['new'])}", Colors.GREEN))
        print(self._c(f"  Modified files       : {len(result['modified'])}", Colors.YELLOW))
        print(self._c(f"  Deleted files        : {len(result['deleted'])}", Colors.RED))
        print(self._c(f"  Unchanged files      : {len(result['unchanged'])}", Colors.GRAY))
        print(self._c(f"  Scan ID              : {result['scan_id']}", Colors.CYAN))

        if result["new"] or result["modified"] or result["deleted"]:
            print()
            print_warning("Integrity changes were detected! See details below:", self._color)
            for item in result["new"]:
                print(self._c(f"  [NEW]      {item['file_path']}", Colors.GREEN))
            for item in result["modified"]:
                print(self._c(f"  [MODIFIED] {item['file_path']}", Colors.YELLOW))
            for item in result["deleted"]:
                print(self._c(f"  [DELETED]  {item['file_path']}", Colors.RED))
        else:
            print_success("No changes detected. All files match the baseline.", self._color)

        pause()

    # ------------------------------------------------------------------
    # 3. View Scan History
    # ------------------------------------------------------------------

    def action_view_scan_history(self) -> None:
        print_header("Scan History", self._color)
        scans = self.history_manager.get_all_scans()

        if not scans:
            print_info("No scans have been performed yet.", self._color)
            pause()
            return

        print(f"{'ID':<5} {'Date':<12} {'Time':<10} {'Folder':<35} {'Files':<8} {'Changes':<8}")
        print("-" * 82)
        for s in scans:
            folder_display = s["folder_path"]
            if len(folder_display) > 33:
                folder_display = "..." + folder_display[-30:]
            print(
                f"{s['scan_id']:<5} {s['date']:<12} {s['time']:<10} "
                f"{folder_display:<35} {s['total_files']:<8} {s['total_changes']:<8}"
            )

        print()
        if confirm_action("Export full scan history to CSV?"):
            path = self.report_generator.export_scan_history_csv(scans)
            print_success(f"Scan history exported to: {path}", self._color)
        pause()

    # ------------------------------------------------------------------
    # 4. View Detected Changes
    # ------------------------------------------------------------------

    def action_view_detected_changes(self) -> None:
        print_header("View Detected Changes", self._color)
        print(self._c("1. View changes for a specific scan ID", Colors.WHITE))
        print(self._c("2. View most recent changes (all scans)", Colors.WHITE))
        print(self._c("3. Search changes by filename", Colors.WHITE))
        sub_choice = input("Select an option (1-3): ").strip()

        if sub_choice == "1":
            self._view_changes_by_scan_id()
        elif sub_choice == "2":
            self._view_recent_changes()
        elif sub_choice == "3":
            self._search_changes_by_filename()
        else:
            print_warning("Invalid choice.", self._color)
        pause()

    def _print_change_table(self, changes: List[dict]) -> None:
        if not changes:
            print_info("No changes found.", self._color)
            return
        print(f"{'Type':<10} {'File Path':<40} {'Detected At':<20}")
        print("-" * 72)
        for c in changes:
            color = {"NEW": Colors.GREEN, "MODIFIED": Colors.YELLOW, "DELETED": Colors.RED}.get(
                c["change_type"], Colors.WHITE
            )
            path_display = c["file_path"]
            if len(path_display) > 38:
                path_display = "..." + path_display[-35:]
            print(self._c(f"{c['change_type']:<10} {path_display:<40} {c['detected_at']:<20}", color))

    def _view_changes_by_scan_id(self) -> None:
        try:
            scan_id = int(input("Enter scan ID: ").strip())
        except ValueError:
            print_error("Scan ID must be a number.", self._color)
            return
        changes = self.history_manager.get_changes_for_scan(scan_id)
        self._print_change_table(changes)

    def _view_recent_changes(self) -> None:
        changes = self.history_manager.get_recent_changes(limit=50)
        self._print_change_table(changes)

    def _search_changes_by_filename(self) -> None:
        keyword = input("Enter filename or keyword to search: ").strip()
        if not keyword:
            print_warning("Search keyword cannot be empty.", self._color)
            return
        changes = self.history_manager.search_by_filename(keyword)
        self._print_change_table(changes)

    # ------------------------------------------------------------------
    # 5. Export Report
    # ------------------------------------------------------------------

    def action_export_report(self) -> None:
        print_header("Export Report", self._color)
        try:
            scan_id = int(input("Enter scan ID to generate a report for: ").strip())
        except ValueError:
            print_error("Scan ID must be a number.", self._color)
            pause()
            return

        scan = self.history_manager.get_scan_details(scan_id)
        if scan is None:
            print_error(f"No scan found with ID {scan_id}.", self._color)
            pause()
            return

        print(self._c("1. TXT", Colors.WHITE))
        print(self._c("2. CSV", Colors.WHITE))
        print(self._c("3. PDF", Colors.WHITE))
        print(self._c("4. All formats", Colors.WHITE))
        fmt_choice = input("Select report format (1-4): ").strip()

        generated: List[str] = []
        if fmt_choice in ("1", "4"):
            path = self.report_generator.generate_txt_report(scan_id)
            if path:
                generated.append(path)
        if fmt_choice in ("2", "4"):
            path = self.report_generator.generate_csv_report(scan_id)
            if path:
                generated.append(path)
        if fmt_choice in ("3", "4"):
            path = self.report_generator.generate_pdf_report(scan_id)
            if path:
                generated.append(path)
            else:
                print_warning(
                    "PDF generation failed (is 'reportlab' installed?). "
                    "Run: pip install reportlab",
                    self._color,
                )

        if not generated and fmt_choice not in ("1", "2", "3", "4"):
            print_warning("Invalid format choice.", self._color)
        else:
            for path in generated:
                print_success(f"Report generated: {path}", self._color)
        pause()

    # ------------------------------------------------------------------
    # 6. View Statistics
    # ------------------------------------------------------------------

    def action_view_statistics(self) -> None:
        print_header("Statistics", self._color)
        stats = self.db.get_statistics()
        print(self._c(f"Total monitored folders : {stats['total_folders']}", Colors.WHITE))
        print(self._c(f"Total files scanned     : {stats['total_files']}", Colors.WHITE))
        print(self._c(f"Total scans performed   : {stats['total_scans']}", Colors.WHITE))
        print(self._c(f"Total new files         : {stats['total_new']}", Colors.GREEN))
        print(self._c(f"Total modified files    : {stats['total_modified']}", Colors.YELLOW))
        print(self._c(f"Total deleted files     : {stats['total_deleted']}", Colors.RED))
        print(self._c(f"Last scan date          : {stats['last_scan_date']}", Colors.CYAN))
        pause()

    # ------------------------------------------------------------------
    # 7. Settings
    # ------------------------------------------------------------------

    def action_settings(self) -> None:
        while True:
            print_header("Settings", self._color)
            print(self._c(f"1. Database location   : {self.config.get_database_path()}", Colors.WHITE))
            print(self._c(f"2. Reports folder      : {self.config.get_reports_folder()}", Colors.WHITE))
            print(self._c(f"3. Logs folder         : {self.config.get_logs_folder()}", Colors.WHITE))
            ext_filter = self.config.get_extension_filter()
            ext_display = ", ".join(ext_filter) if ext_filter else "(none - all files)"
            print(self._c(f"4. Extension filter    : {ext_display}", Colors.WHITE))
            print(self._c(f"5. Colorized output    : {self.config.is_colorized()}", Colors.WHITE))
            print(self._c("6. Update baseline for a monitored folder", Colors.WHITE))
            print(self._c("7. Reset baseline for a monitored folder", Colors.WHITE))
            print(self._c("8. Back to main menu", Colors.WHITE))

            choice = input("Select a setting to change (1-8): ").strip()

            if choice == "1":
                new_path = input("Enter new database path: ").strip()
                if new_path:
                    print_warning(
                        "Changing the database path takes effect on next restart.", self._color
                    )
                    self.config.set("database_path", new_path)
            elif choice == "2":
                new_path = input("Enter new reports folder: ").strip()
                if new_path:
                    self.config.set("reports_folder", new_path)
                    self.report_generator.reports_folder = Path(new_path)
                    self.report_generator.reports_folder.mkdir(parents=True, exist_ok=True)
                    print_success("Reports folder updated.", self._color)
            elif choice == "3":
                new_path = input("Enter new logs folder: ").strip()
                if new_path:
                    self.config.set("logs_folder", new_path)
                    self.config.set("logs_file", str(Path(new_path) / "fim.log"))
                    print_warning("Log file location updates on next restart.", self._color)
            elif choice == "4":
                raw = input("Enter comma-separated extensions (blank = all files): ").strip()
                extensions = [e.strip() for e in raw.split(",")] if raw else []
                self.config.set_extension_filter(extensions)
                print_success("Extension filter updated.", self._color)
            elif choice == "5":
                current = self.config.is_colorized()
                self.config.set("colorized_output", not current)
                self._color = not current
                print_success(f"Colorized output set to {not current}.", self._color)
            elif choice == "6":
                self._settings_update_baseline()
            elif choice == "7":
                self._settings_reset_baseline()
            elif choice == "8":
                break
            else:
                print_warning("Invalid choice.", self._color)
            pause()

    def _settings_update_baseline(self) -> None:
        folders = self.db.list_monitored_folders()
        if not folders:
            print_info("No monitored folders yet.", self._color)
            return
        for f in folders:
            print(self._c(f"  [{f['folder_id']}] {f['folder_path']}", Colors.WHITE))
        try:
            folder_id = int(input("Enter folder ID to update baseline for: ").strip())
        except ValueError:
            print_error("Folder ID must be a number.", self._color)
            return
        matching = next((f for f in folders if f["folder_id"] == folder_id), None)
        if matching is None:
            print_error("No monitored folder with that ID.", self._color)
            return
        count = self.baseline_manager.update_baseline(
            folder_id, matching["folder_path"], self.config.get_extension_filter() or None
        )
        print_success(f"Baseline updated: {count} files stored.", self._color)

    def _settings_reset_baseline(self) -> None:
        folders = self.db.list_monitored_folders()
        if not folders:
            print_info("No monitored folders yet.", self._color)
            return
        for f in folders:
            print(self._c(f"  [{f['folder_id']}] {f['folder_path']}", Colors.WHITE))
        try:
            folder_id = int(input("Enter folder ID to reset: ").strip())
        except ValueError:
            print_error("Folder ID must be a number.", self._color)
            return
        if confirm_action("This will delete the baseline and scan history for this folder. Continue?"):
            self.db.reset_folder_baseline(folder_id)
            print_success("Baseline and scan history reset.", self._color)
            self.logger.info(f"Baseline reset for folder_id={folder_id}")

    # ------------------------------------------------------------------
    # 8. Help
    # ------------------------------------------------------------------

    def action_help(self) -> None:
        print_header("Help", self._color)
        help_text = """
1. Create Baseline   - Scan a folder and store its file hashes as the
                        trusted reference point.
2. Scan Folder       - Re-scan a previously baselined folder and detect
                        new, modified, or deleted files.
3. View Scan History - List every scan that has been performed, with
                        totals and change counts.
4. View Changes      - Inspect exactly which files changed in a given
                        scan, or search history by filename.
5. Export Report     - Generate a TXT, CSV, or PDF report for a scan.
6. View Statistics   - See aggregate totals across all monitored folders.
7. Settings          - Change database/reports/logs locations, extension
                        filters, colorized output, or manage baselines.
8. Help              - Show this screen.
9. Exit              - Close the application.

Tip: Extension filters (Settings > 4) let you monitor only specific file
types, e.g. 'py, txt, docx' to ignore everything else.
"""
        print(self._c(help_text, Colors.WHITE))
        pause()


# ----------------------------------------------------------------------
# Non-interactive CLI entry point (argparse)
# ----------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    """Build the argparse parser for non-interactive/scripted usage."""
    parser = argparse.ArgumentParser(
        description="File Integrity Monitoring Tool - CLI",
    )
    parser.add_argument("--baseline", metavar="PATH", help="Create a baseline for PATH and exit.")
    parser.add_argument("--scan", metavar="PATH", help="Scan PATH against its baseline and exit.")
    return parser


def main() -> None:
    """Application entry point."""
    parser = build_arg_parser()
    args = parser.parse_args()

    app = FIMApplication()

    if args.baseline:
        error = validate_folder_path(args.baseline)
        if error:
            print_error(error, app._color)
            sys.exit(1)
        result = app.baseline_manager.create_baseline(args.baseline)
        print_success(
            f"Baseline created for '{result['folder_path']}' ({result['file_count']} files).",
            app._color,
        )
        return

    if args.scan:
        error = validate_folder_path(args.scan)
        if error:
            print_error(error, app._color)
            sys.exit(1)
        result = app.monitor.scan_folder(args.scan)
        if not result["success"]:
            print_error(result["error"], app._color)
            sys.exit(1)
        print_success(f"Scan complete: {result['total_files']} files scanned.", app._color)
        print(f"New: {len(result['new'])}, Modified: {len(result['modified'])}, "
              f"Deleted: {len(result['deleted'])}")
        return

    # No CLI flags provided -> launch the interactive menu.
    try:
        app.run()
    except KeyboardInterrupt:
        print()
        print_info("Interrupted by user. Exiting.", app._color)
        sys.exit(0)


if __name__ == "__main__":
    main()
