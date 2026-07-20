"""
report.py
=========
Report generation for the File Integrity Monitoring Tool.

Generates human-readable scan reports in three formats:
  - TXT  (plain text, always available, no extra dependencies)
  - CSV  (structured, spreadsheet-friendly)
  - PDF  (formatted document via reportlab, for formal deliverables)

Author: MSc Digital Forensics & Information Security Portfolio Project
"""

import csv
import logging
from datetime import datetime
from pathlib import Path
from typing import Dict, List, Optional

from database import Database


class ReportGenerator:
    """Builds TXT, CSV, and PDF reports from stored scan/change data."""

    def __init__(self, db: Database, reports_folder: str = "reports", logger: Optional[logging.Logger] = None) -> None:
        """
        Args:
            db: Shared Database instance.
            reports_folder: Directory where generated reports are saved.
            logger: Optional shared logger.
        """
        self.db = db
        self.reports_folder = Path(reports_folder)
        self.reports_folder.mkdir(parents=True, exist_ok=True)
        self.logger = logger

    def _gather_report_data(self, scan_id: int) -> Optional[Dict]:
        """
        Collect all data needed for a report: scan summary + change details.

        Args:
            scan_id: The scan to report on.

        Returns:
            Dict with 'scan' (summary row) and 'changes' (list of change rows),
            or None if the scan_id does not exist.
        """
        scan_row = self.db.get_scan_by_id(scan_id)
        if scan_row is None:
            return None
        changes = self.db.get_changes_for_scan(scan_id)
        return {"scan": dict(scan_row), "changes": [dict(c) for c in changes]}

    def _build_filename(self, scan_id: int, extension: str) -> Path:
        """Construct a timestamped output filename for a given report format."""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        return self.reports_folder / f"scan_{scan_id}_report_{timestamp}.{extension}"

    # ------------------------------------------------------------------
    # TXT report
    # ------------------------------------------------------------------

    def generate_txt_report(self, scan_id: int) -> Optional[str]:
        """
        Generate a plain-text report for a scan.

        Args:
            scan_id: The scan to report on.

        Returns:
            The path to the generated file, or None if the scan was not found.
        """
        data = self._gather_report_data(scan_id)
        if data is None:
            return None
        scan, changes = data["scan"], data["changes"]

        output_path = self._build_filename(scan_id, "txt")
        lines = [
            "=" * 60,
            "FILE INTEGRITY MONITORING - SCAN REPORT",
            "=" * 60,
            f"Scan ID        : {scan['scan_id']}",
            f"Date / Time    : {scan['scan_date']} {scan['scan_time']}",
            f"Folder Path    : {scan['folder_path']}",
            f"Total Files    : {scan['total_files']}",
            "-" * 60,
            "SUMMARY OF CHANGES",
            "-" * 60,
            f"New Files      : {scan['new_count']}",
            f"Modified Files : {scan['modified_count']}",
            f"Deleted Files  : {scan['deleted_count']}",
            f"Unchanged Files: {scan['unchanged_count']}",
            "-" * 60,
            "DETAILED CHANGES",
            "-" * 60,
        ]

        if not changes:
            lines.append("No changes detected. All files match the baseline.")
        else:
            for c in changes:
                lines.append(f"[{c['change_type']}] {c['file_path']}")
                lines.append(f"    Old Hash: {c['old_hash'] or 'N/A'}")
                lines.append(f"    New Hash: {c['new_hash'] or 'N/A'}")
                lines.append(f"    Detected: {c['detected_at']}")
                lines.append("")

        lines.append("=" * 60)
        lines.append(f"Report generated: {datetime.now().isoformat()}")

        output_path.write_text("\n".join(lines), encoding="utf-8")

        if self.logger:
            self.logger.info(f"TXT report generated: {output_path}")
        return str(output_path)

    # ------------------------------------------------------------------
    # CSV report
    # ------------------------------------------------------------------

    def generate_csv_report(self, scan_id: int) -> Optional[str]:
        """
        Generate a CSV report listing every detected change for a scan.

        Args:
            scan_id: The scan to report on.

        Returns:
            The path to the generated file, or None if the scan was not found.
        """
        data = self._gather_report_data(scan_id)
        if data is None:
            return None
        scan, changes = data["scan"], data["changes"]

        output_path = self._build_filename(scan_id, "csv")

        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow(["Scan ID", "Scan Date", "Scan Time", "Folder Path", "Total Files"])
            writer.writerow([scan["scan_id"], scan["scan_date"], scan["scan_time"], scan["folder_path"], scan["total_files"]])
            writer.writerow([])
            writer.writerow(["File Path", "Change Type", "Old Hash", "New Hash", "Detected At"])
            for c in changes:
                writer.writerow([
                    c["file_path"], c["change_type"], c["old_hash"] or "N/A", c["new_hash"] or "N/A", c["detected_at"]
                ])

        if self.logger:
            self.logger.info(f"CSV report generated: {output_path}")
        return str(output_path)

    # ------------------------------------------------------------------
    # PDF report
    # ------------------------------------------------------------------

    def generate_pdf_report(self, scan_id: int) -> Optional[str]:
        """
        Generate a formatted PDF report for a scan using reportlab.

        Args:
            scan_id: The scan to report on.

        Returns:
            The path to the generated file, or None if the scan was not found
            or reportlab is unavailable.
        """
        data = self._gather_report_data(scan_id)
        if data is None:
            return None
        scan, changes = data["scan"], data["changes"]

        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import cm
            from reportlab.platypus import (
                SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
            )
        except ImportError:
            if self.logger:
                self.logger.error("reportlab is not installed; cannot generate PDF report.")
            return None

        output_path = self._build_filename(scan_id, "pdf")
        styles = getSampleStyleSheet()
        title_style = ParagraphStyle(
            "TitleStyle", parent=styles["Title"], fontSize=16, spaceAfter=12
        )
        heading_style = ParagraphStyle(
            "HeadingStyle", parent=styles["Heading2"], fontSize=12, spaceBefore=12, spaceAfter=6
        )

        doc = SimpleDocTemplate(str(output_path), pagesize=A4,
                                 topMargin=2 * cm, bottomMargin=2 * cm)
        elements = []

        elements.append(Paragraph("File Integrity Monitoring - Scan Report", title_style))
        elements.append(Spacer(1, 0.3 * cm))

        summary_data = [
            ["Scan ID", str(scan["scan_id"])],
            ["Date / Time", f"{scan['scan_date']} {scan['scan_time']}"],
            ["Folder Path", scan["folder_path"]],
            ["Total Files", str(scan["total_files"])],
            ["New Files", str(scan["new_count"])],
            ["Modified Files", str(scan["modified_count"])],
            ["Deleted Files", str(scan["deleted_count"])],
            ["Unchanged Files", str(scan["unchanged_count"])],
        ]
        summary_table = Table(summary_data, colWidths=[5 * cm, 10 * cm])
        summary_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#2c3e50")),
            ("TEXTCOLOR", (0, 0), (0, -1), colors.white),
            ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 0.6 * cm))

        elements.append(Paragraph("Detailed Changes", heading_style))

        if not changes:
            elements.append(Paragraph("No changes detected. All files match the baseline.", styles["Normal"]))
        else:
            change_data = [["File Path", "Type", "Old Hash", "New Hash"]]
            for c in changes:
                change_data.append([
                    c["file_path"],
                    c["change_type"],
                    (c["old_hash"] or "N/A")[:16] + "...",
                    (c["new_hash"] or "N/A")[:16] + "...",
                ])
            change_table = Table(change_data, colWidths=[6 * cm, 2.5 * cm, 3.5 * cm, 3.5 * cm], repeatRows=1)
            change_table.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#34495e")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 7.5),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.grey),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f2f2f2")]),
            ]))
            elements.append(change_table)

        elements.append(Spacer(1, 0.6 * cm))
        elements.append(Paragraph(
            f"Report generated: {datetime.now().isoformat()}", styles["Normal"]
        ))

        doc.build(elements)

        if self.logger:
            self.logger.info(f"PDF report generated: {output_path}")
        return str(output_path)

    # ------------------------------------------------------------------
    # Scan history export (bonus feature)
    # ------------------------------------------------------------------

    def export_scan_history_csv(self, scans: List[Dict]) -> str:
        """
        Export the full scan history table to CSV (bonus feature).

        Args:
            scans: List of scan summary dicts (as returned by HistoryManager).

        Returns:
            Path to the generated CSV file.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        output_path = self.reports_folder / f"scan_history_{timestamp}.csv"

        with open(output_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.writer(f)
            writer.writerow([
                "Scan ID", "Date", "Time", "Folder Path", "Total Files",
                "New", "Modified", "Deleted", "Unchanged",
            ])
            for s in scans:
                writer.writerow([
                    s["scan_id"], s["date"], s["time"], s["folder_path"], s["total_files"],
                    s["new_count"], s["modified_count"], s["deleted_count"], s["unchanged_count"],
                ])

        if self.logger:
            self.logger.info(f"Scan history exported: {output_path}")
        return str(output_path)
