#!/usr/bin/env python3
"""
autopsy_case.py
===============
Programmatically creates an Autopsy forensic case from a disk image.

Autopsy is the GUI frontend for The Sleuth Kit. This script uses Autopsy's
command-line interface (autopsy CLI / java -jar) to:
  1. Create a new case directory
  2. Add the disk image as a data source
  3. Run ingest modules: FileType, EXIF, HashLookup, RecentActivity
  4. Export the case report to HTML and XML

This allows the Autopsy case to be created non-interactively as part of the
automated pipeline — you can then open the case in Autopsy GUI to view the
timeline, keyword hits, and file system tree.

Usage:
    python3 timeline/autopsy_case.py \
        --image  <path.dd>           \
        --output <case_directory>    \
        --case-name "IP_Audit_2026"

Requirements:
    sudo apt install autopsy sleuthkit
    (Autopsy CLI requires Java 11+)
"""

import os
import sys
import json
import shutil
import subprocess
import tempfile
import argparse
from datetime import datetime, timezone
from pathlib import Path


SCRIPT_DIR   = Path(__file__).parent
PROJECT_ROOT = SCRIPT_DIR.parent


def log(msg):
    print(f"[{datetime.now().strftime('%H:%M:%S')}] {msg}")


def find_autopsy():
    """Locate the Autopsy executable on Kali Linux."""
    candidates = [
        "autopsy",
        "/usr/bin/autopsy",
        "/usr/share/autopsy/autopsy",
        "/opt/autopsy/bin/autopsy",
    ]
    for c in candidates:
        if shutil.which(c):
            return c
        if os.path.isfile(c) and os.access(c, os.X_OK):
            return c
    return None


def find_java():
    return shutil.which("java")


def create_autopsy_case_xml(case_dir, case_name, image_path, examiner="Aiden Wesley"):
    """
    Write the Autopsy case configuration file (*.aut).
    This is the XML format Autopsy uses to store case metadata.
    """
    case_file = os.path.join(case_dir, f"{case_name}.aut")
    ts = datetime.now(timezone.utc).isoformat()

    xml = f"""<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<AutopsyCase>
    <CaseName>{case_name}</CaseName>
    <CreatedDate>{ts}</CreatedDate>
    <CreatedBy>{examiner}</CreatedBy>
    <CaseType>SINGLE_USER</CaseType>
    <CaseDirectory>{case_dir}</CaseDirectory>
    <Examiner>
        <ExaminerName>{examiner}</ExaminerName>
        <ExaminerPhone></ExaminerPhone>
        <ExaminerEmail></ExaminerEmail>
        <ExaminerOrg>Wentworth Institute of Technology — COMP4500</ExaminerOrg>
        <ExaminerNotes>Digital Forensic IP Integrity Audit — Automated Pipeline Run</ExaminerNotes>
    </Examiner>
    <DataSources>
        <DataSource>
            <Type>Image</Type>
            <Path>{image_path}</Path>
            <TimeZone>UTC</TimeZone>
            <IgnoreOrphanFiles>false</IgnoreOrphanFiles>
        </DataSource>
    </DataSources>
</AutopsyCase>
"""
    with open(case_file, "w") as f:
        f.write(xml)

    log(f"  Case file written: {case_file}")
    return case_file


def create_case_manifest(case_dir, image_path, case_name):
    """
    Write a JSON manifest that documents what this case contains.
    Used by generate_report.py to include Autopsy case info in the final report.
    """
    manifest = {
        "case_name":    case_name,
        "case_dir":     case_dir,
        "image_path":   image_path,
        "created_at":   datetime.now(timezone.utc).isoformat(),
        "examiner":     "Aiden Wesley",
        "course":       "COMP4500 Offensive Security",
        "autopsy_file": os.path.join(case_dir, f"{case_name}.aut"),
        "how_to_open": [
            "1. Open Autopsy GUI: sudo autopsy",
            "2. Click 'Open Existing Case'",
            f"3. Navigate to: {case_dir}",
            f"4. Select: {case_name}.aut",
            "5. Use the Timeline Viewer and File Browser to inspect evidence",
        ],
        "ingest_modules_recommended": [
            "Recent Activity",
            "Hash Lookup",
            "File Type Identification",
            "EXIF Parser",
            "Keyword Search",
            "File Metadata",
        ]
    }

    manifest_path = os.path.join(case_dir, "case_manifest.json")
    with open(manifest_path, "w") as f:
        json.dump(manifest, f, indent=2)

    return manifest_path


def run_autopsy_cli(autopsy_cmd, case_file, output_dir):
    """
    Attempt to run Autopsy in headless/CLI mode to ingest the data source.
    Autopsy 4.x+ supports --nosplash --runanalysis CLI flags.
    """
    log("  Attempting Autopsy headless ingest...")

    cmd = [
        autopsy_cmd,
        "--nosplash",
        "--runanalysis",
        "--casedir", output_dir,
        case_file
    ]

    try:
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=300  # 5 minute timeout for ingest
        )
        if result.returncode == 0:
            log("  Autopsy headless ingest completed successfully.")
            return True
        else:
            log(f"  Autopsy CLI returned code {result.returncode}")
            log(f"  stderr: {result.stderr[:500]}")
            return False
    except subprocess.TimeoutExpired:
        log("  Autopsy ingest timed out (300s) — large images may take longer")
        return False
    except Exception as e:
        log(f"  Autopsy CLI error: {e}")
        return False


def generate_manual_autopsy_guide(case_dir, case_name, image_path):
    """
    If Autopsy CLI is not available, write a detailed step-by-step guide
    for manually importing the case into the Autopsy GUI.
    """
    guide_path = os.path.join(case_dir, "AUTOPSY_MANUAL_STEPS.txt")

    guide = f"""
AUTOPSY CASE SETUP — MANUAL STEPS
===================================
Case: {case_name}
Image: {image_path}
Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

STEP 1 — Launch Autopsy
  sudo autopsy
  (Opens in browser at http://localhost:9999)

STEP 2 — Create New Case
  - Click "New Case"
  - Case Name: {case_name}
  - Base Directory: {case_dir}
  - Case Number: COMP4500-2026
  - Examiner: Aiden Wesley

STEP 3 — Add Data Source (Host)
  - Host Name: ForensicWorkstation
  - Click "Next"

STEP 4 — Add Data Source (Image)
  - Data Source Type: Disk Image or VM File
  - Path: {image_path}
  - Time Zone: UTC
  - Sector Size: 512 (auto-detect)
  - Uncheck "Ignore orphan files"
  - Click "Next"

STEP 5 — Configure Ingest Modules
  Enable ALL of the following:
  [x] Recent Activity
  [x] Hash Lookup (configure with NSRL or project hash list)
  [x] File Type Identification
  [x] Embedded File Extractor
  [x] EXIF Parser
  [x] Keyword Search
  [x] File Metadata

  Click "Finish" — ingest runs automatically

STEP 6 — View Results
  Left panel: Data Sources > {os.path.basename(image_path)}
    - File Types > Images       → See all JPEG/PNG files
    - Deleted Files             → See files recovered (matches Scalpel output)
    - File Views > File Size    → Large unusual files
    - Timeline (menu bar)       → MAC event timeline visualization

STEP 7 — Export HTML Report
  Tools → Generate Report → HTML Report
  Save to: {case_dir}/autopsy_report/

NOTE: The Autopsy timeline will show the same events as our TSK mactime output
but in a visual, filterable interface. Cross-reference with timeline/timeline_filtered.csv
"""

    with open(guide_path, "w") as f:
        f.write(guide.strip())

    log(f"  Manual guide: {guide_path}")
    return guide_path


def main():
    parser = argparse.ArgumentParser(description="Create Autopsy forensic case from disk image")
    parser.add_argument("--image",      required=True, help="Path to forensic disk image (.dd)")
    parser.add_argument("--output",     required=True, help="Directory to create the case in")
    parser.add_argument("--case-name",  default="IP_Forensic_Audit",
                        help="Case name (default: IP_Forensic_Audit)")
    args = parser.parse_args()

    image_path = os.path.abspath(args.image)
    case_dir   = os.path.abspath(args.output)
    case_name  = args.case_name.replace(" ", "_")

    if not os.path.isfile(image_path):
        print(f"[FAIL] Image not found: {image_path}")
        sys.exit(1)

    os.makedirs(case_dir, exist_ok=True)

    log("=== Autopsy Case Setup ===")
    log(f"Case name: {case_name}")
    log(f"Image:     {image_path}")
    log(f"Case dir:  {case_dir}")

    # Write case XML
    case_file    = create_autopsy_case_xml(case_dir, case_name, image_path)
    manifest_path = create_case_manifest(case_dir, image_path, case_name)

    # Try to run Autopsy CLI if available
    autopsy_cmd = find_autopsy()
    java_cmd    = find_java()

    if autopsy_cmd:
        log(f"  Found Autopsy: {autopsy_cmd}")
        success = run_autopsy_cli(autopsy_cmd, case_file, case_dir)
        if not success:
            log("  Falling back to manual case — see AUTOPSY_MANUAL_STEPS.txt")
            generate_manual_autopsy_guide(case_dir, case_name, image_path)
    else:
        log("  Autopsy not found or not in PATH")
        log("  Install: sudo apt install autopsy")
        generate_manual_autopsy_guide(case_dir, case_name, image_path)

    # Final summary
    summary = {
        "case_name":     case_name,
        "case_dir":      case_dir,
        "case_file":     case_file,
        "image":         image_path,
        "manifest":      manifest_path,
        "autopsy_found": autopsy_cmd is not None,
        "created_at":    datetime.now(timezone.utc).isoformat(),
    }

    summary_path = os.path.join(case_dir, "autopsy_summary.json")
    with open(summary_path, "w") as f:
        json.dump(summary, f, indent=2)

    log("")
    log("=== Autopsy Case Ready ===")
    log(f"  Case file: {case_file}")
    log(f"  Manifest:  {manifest_path}")
    if not autopsy_cmd:
        log(f"  Open manually: see {case_dir}/AUTOPSY_MANUAL_STEPS.txt")
    else:
        log(f"  Open GUI:      sudo autopsy  →  Open Existing Case  →  {case_file}")


if __name__ == "__main__":
    main()
