# File Integrity Monitoring Tool (CLI)

A modular, production-quality **File Integrity Monitoring (FIM)** command-line
application written in Python. It creates a trusted SHA-256 baseline of a
folder's contents, detects new/modified/deleted files on subsequent scans,
logs every event, and exports professional TXT/CSV/PDF reports.

Built as an MSc Digital Forensics & Information Security portfolio project,
demonstrating cryptographic hashing, SQLite persistence, OOP design, and
clean CLI architecture.

---

## Table of Contents

- [Features](#features)
- [Project Architecture](#project-architecture)
- [Database Schema](#database-schema)
- [Installation Guide](#installation-guide)
- [User Guide](#user-guide)
- [Workflow Diagram](#workflow-diagram)
- [Sample Output](#sample-output)
- [Testing](#testing)
- [License](#license)

---

## Features

- **SHA-256 baseline creation** — recursively hashes every file in a folder.
- **Change detection** — classifies files as `NEW`, `MODIFIED`, `DELETED`, or `UNCHANGED`.
- **SQLite persistence** — baselines, scan history, and detected changes are all stored relationally.
- **Reporting** — export scan results as `TXT`, `CSV`, or `PDF` (via ReportLab).
- **Scan history & statistics** — aggregate totals across every monitored folder.
- **Structured logging** — timestamped, rotating log file for every action and error.
- **Extension filtering** — restrict monitoring to specific file types (e.g. `py, docx, txt`).
- **Colorized CLI output** — toggleable ANSI-colored terminal feedback.
- **Filename search** — search detected changes across all scan history.
- **Configurable paths** — change database/reports/logs locations from the Settings menu.
- **Reset/update baseline** — manually refresh or wipe a folder's trusted baseline.
- **Non-interactive mode** — scriptable via `--baseline PATH` / `--scan PATH` flags.
- **Unit tested** — core scanning, database, and change-detection logic covered by `unittest`.

---

## Project Architecture

```
file-integrity-monitor-cli/
├── app.py            # CLI entry point, menu system, argparse (non-interactive mode)
├── scanner.py         # SHA-256 hashing engine, recursive directory walking
├── database.py        # SQLite schema + all data access (CRUD) logic
├── baseline.py         # Baseline creation / manual update logic
├── monitor.py          # Scan-vs-baseline comparison & change classification
├── history.py         # Scan history & detected-change retrieval/search
├── report.py           # TXT / CSV / PDF report generation
├── logger.py            # Centralized rotating file logger
├── config.py            # JSON-backed settings (paths, filters, color toggle)
├── utils.py              # Colorized output, progress bar, validation helpers
├── requirements.txt
├── README.md
├── LICENSE
├── database/            # SQLite database file lives here (integrity.db)
├── reports/              # Generated TXT/CSV/PDF reports land here
├── logs/                 # Rotating log files (fim.log)
└── tests/                # Unit tests (unittest)
    ├── test_scanner.py
    ├── test_database.py
    └── test_monitor.py
```

**Design principles:**
- Each module has a single responsibility (separation of concerns).
- `app.py` contains **no business logic** — it only orchestrates calls to the managers below it.
- All database access goes through `database.py`; no other module writes raw SQL.
- All modules use type hints, docstrings, and PEP 8 formatting.

---

## Database Schema

The tool uses SQLite with four tables:

```
monitored_folders
├── folder_id     (PK)
├── folder_path   (UNIQUE)
└── created_at

baseline_files
├── file_id        (PK)
├── folder_id      (FK -> monitored_folders)
├── file_name
├── file_path      (relative to folder root)
├── file_size
├── last_modified
├── sha256_hash
└── created_at

scan_history
├── scan_id         (PK)
├── folder_id       (FK -> monitored_folders)
├── scan_date
├── scan_time
├── total_files
├── new_count
├── modified_count
├── deleted_count
└── unchanged_count

detected_changes
├── change_id       (PK)
├── scan_id         (FK -> scan_history)
├── file_path
├── change_type     (NEW | MODIFIED | DELETED)
├── old_hash
├── new_hash
└── detected_at
```

Foreign keys cascade on delete, so resetting a folder's baseline via
**Settings > Reset Baseline** cleanly removes its associated history.

---

## Installation Guide

### Prerequisites
- Python 3.12+ (Python 3.9+ will also work, since only standard-library
  features and `reportlab` are required).

### Steps

```bash
# 1. Clone the repository
git clone https://github.com/Sarangii4532/file-integrity-monitor-cli.git
cd file-integrity-monitor-cli

# 2. (Optional but recommended) create a virtual environment
python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run the application
python app.py
```

That's it — the tool creates its own `database/`, `reports/`, and `logs/`
folders (and a `config.json`) automatically on first run.

---

## User Guide

### Interactive Mode

Run `python app.py` to launch the menu:

```
=========================================
      File Integrity Monitoring Tool
=========================================
1. Create Baseline
2. Scan Folder
3. View Scan History
4. View Detected Changes
5. Export Report
6. View Statistics
7. Settings
8. Help
9. Exit
```

**Typical workflow:**
1. **Create Baseline** — point it at a folder you want to monitor. This hashes every file and stores the trusted snapshot.
2. Make changes to the folder (edit, delete, or add files) outside the tool.
3. **Scan Folder** — re-hash the folder and compare against the baseline. Changes are printed immediately and saved to the database.
4. **View Scan History** / **View Detected Changes** — review what happened, or search by filename.
5. **Export Report** — generate a TXT, CSV, or PDF summary of any past scan for a given `scan_id`.
6. **View Statistics** — see totals across every monitored folder.
7. **Settings** — change where the database/reports/logs live, set an extension filter, toggle color, or manually update/reset a folder's baseline.

### Non-Interactive Mode (scripting/automation)

```bash
# Create a baseline for a folder and exit
python app.py --baseline /path/to/folder

# Scan a folder against its baseline and exit
python app.py --scan /path/to/folder
```

This is useful for wiring the tool into a cron job or CI pipeline to
periodically check for unauthorized file changes.

---

## Workflow Diagram

```
                    ┌────────────────────┐
                    │   Create Baseline  │
                    │  (hash every file) │
                    └─────────┬──────────┘
                              │
                              ▼
                    ┌────────────────────┐
                    │  SQLite: baseline_ │
                    │  files table       │
                    └─────────┬──────────┘
                              │
              (time passes; files change)
                              │
                              ▼
                    ┌────────────────────┐
                    │    Scan Folder     │
                    │ (re-hash all files)│
                    └─────────┬──────────┘
                              │
                              ▼
                 ┌────────────────────────────┐
                 │   Compare vs. Baseline     │
                 │  NEW / MODIFIED / DELETED  │
                 │        / UNCHANGED         │
                 └─────────┬──────────────────┘
                              │
              ┌───────────────┼───────────────┐
              ▼               ▼               ▼
      ┌───────────────┐ ┌───────────┐ ┌───────────────┐
      │ scan_history   │ │ detected_ │ │  Log file      │
      │ table updated  │ │ changes   │ │ (fim.log)      │
      │                │ │ table     │ │                │
      └───────────────┘ └───────────┘ └───────────────┘
                              │
                              ▼
                    ┌────────────────────┐
                    │   Export Report     │
                    │  TXT / CSV / PDF    │
                    └────────────────────┘
```

---

## Sample Output

```
[OK] Scan complete for '/home/user/project'
  Total files scanned : 42
  New files            : 1
  Modified files       : 2
  Deleted files        : 1
  Unchanged files      : 38
  Scan ID              : 7

[WARNING] Integrity changes were detected! See details below:
  [NEW]      src/new_module.py
  [MODIFIED] config/settings.yaml
  [MODIFIED] README.md
  [DELETED]  old_script.sh
```

Sample generated report excerpt (TXT):

```
============================================================
FILE INTEGRITY MONITORING - SCAN REPORT
============================================================
Scan ID        : 7
Date / Time    : 2026-07-19 14:31:30
Folder Path    : /home/user/project
Total Files    : 42
------------------------------------------------------------
SUMMARY OF CHANGES
------------------------------------------------------------
New Files      : 1
Modified Files : 2
Deleted Files  : 1
Unchanged Files: 38
```

---

## Testing

Run the full unit test suite with:

```bash
python -m unittest discover -s tests -v
```

Coverage includes:
- `test_scanner.py` — SHA-256 correctness, recursive scanning, extension filtering.
- `test_database.py` — schema creation, baseline CRUD, scan history, statistics.
- `test_monitor.py` — end-to-end NEW/MODIFIED/DELETED/UNCHANGED classification.

---

## License

Released under the [MIT License](LICENSE).
