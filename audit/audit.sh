#!/bin/bash
# =============================================================================
# audit.sh — Master Forensic Audit Pipeline Orchestrator
# =============================================================================
# Runs all five forensic modules in sequence against a verified disk image:
#
#   Module 1 — Integrity verification (SHA-256 + MD5 vs. baseline)
#   Module 2 — Mount + extract live files (read-only, write-blocked)
#   Module 3 — File carving: Scalpel + MagicRescue
#   Module 4 — PDF threat scan: PDFiD + pdf-parser
#   Module 5 — TSK deep analysis: mmls, fsstat, fls, mactime, istat
#   Module 6 — Autopsy case creation
#   Module 7 — Metadata IP compliance analysis (Python)
#   Module 8 — Final report generation (JSON + text)
#
# Usage:
#   sudo bash audit/audit.sh
#   sudo bash audit/audit.sh --image path/to/image.dd --hashes path/to/hashes.json
#
# Dependencies (all pre-installed or apt-installable on Kali Linux):
#   scalpel  magicrescue  sleuthkit  autopsy  python3  pillow  piexif
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

# ── Defaults ──────────────────────────────────────────────────────────────────
IMAGE="${1:-}"
HASHES_FILE="${2:-}"

# If not passed as args, use defaults
if [[ -z "$IMAGE" ]]; then
    IMAGE="$PROJECT_ROOT/test_assets/test_disk.dd"
fi
if [[ -z "$HASHES_FILE" ]]; then
    HASHES_FILE="$PROJECT_ROOT/test_assets/baseline_hashes.json"
fi

# Parse --image / --hashes flags
while [[ $# -gt 0 ]]; do
    case $1 in
        --image)  IMAGE="$2";       shift 2 ;;
        --hashes) HASHES_FILE="$2"; shift 2 ;;
        *) shift ;;
    esac
done

# ── Output directory ──────────────────────────────────────────────────────────
RUN_ID="$(date +%Y%m%d_%H%M%S)"
RUN_DIR="$PROJECT_ROOT/report/run_${RUN_ID}"
MOUNT_POINT="/mnt/forensic_audit_$$"

mkdir -p "$RUN_DIR/live_files" \
         "$RUN_DIR/carved" \
         "$RUN_DIR/pdf_scan" \
         "$RUN_DIR/timeline" \
         "$RUN_DIR/autopsy_case"

LOG_FILE="$RUN_DIR/pipeline.log"
exec > >(tee -a "$LOG_FILE") 2>&1

log()  { echo "[$(date '+%H:%M:%S')] $*"; }
warn() { echo "[$(date '+%H:%M:%S')] [WARN] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

# ── Root check ────────────────────────────────────────────────────────────────
[[ "$(id -u)" -eq 0 ]] || fail "Must run as root: sudo bash audit/audit.sh"

log "================================================================"
log "  IP FORENSIC AUDIT PIPELINE"
log "================================================================"
log "  Image:      $IMAGE"
log "  Hashes:     $HASHES_FILE"
log "  Run dir:    $RUN_DIR"
log "================================================================"

# ── Validate image ────────────────────────────────────────────────────────────
[[ -f "$IMAGE" ]] || fail "Disk image not found: $IMAGE  (run: sudo python3 acquire/create_test_environment.py)"

# ── MODULE 1: Image Integrity Verification ────────────────────────────────────
log ""
log "MODULE 1/8 — Image Integrity Verification"
log "-------------------------------------------"

ACTUAL_SHA=$(sha256sum "$IMAGE" | awk '{print $1}')
ACTUAL_MD5=$(md5sum    "$IMAGE" | awk '{print $1}')

INTEGRITY_STATUS="PASS"
EXPECTED_SHA=""
EXPECTED_MD5=""

if [[ -f "$HASHES_FILE" ]]; then
    EXPECTED_SHA=$(python3 -c "import json; d=json.load(open('$HASHES_FILE')); print(d.get('sha256',''))" 2>/dev/null || echo "")
    EXPECTED_MD5=$(python3  -c "import json; d=json.load(open('$HASHES_FILE')); print(d.get('md5',''))"    2>/dev/null || echo "")

    if [[ -n "$EXPECTED_SHA" && "$ACTUAL_SHA" != "$EXPECTED_SHA" ]]; then
        INTEGRITY_STATUS="FAIL"
        warn "SHA-256 MISMATCH — image may have been modified after acquisition"
        warn "  Expected: $EXPECTED_SHA"
        warn "  Actual:   $ACTUAL_SHA"
    else
        log "  [PASS] SHA-256: $ACTUAL_SHA"
    fi

    if [[ -n "$EXPECTED_MD5" && "$ACTUAL_MD5" != "$EXPECTED_MD5" ]]; then
        INTEGRITY_STATUS="FAIL"
        warn "MD5 MISMATCH"
    else
        log "  [PASS] MD5:     $ACTUAL_MD5"
    fi
else
    warn "No baseline hash file found at $HASHES_FILE — skipping hash comparison"
    warn "(Run acquire/create_test_environment.py first to establish baseline)"
fi

# Write integrity result
python3 - <<PYEOF
import json
result = {
    "image":          "$IMAGE",
    "actual_sha256":  "$ACTUAL_SHA",
    "actual_md5":     "$ACTUAL_MD5",
    "expected_sha256": "$EXPECTED_SHA",
    "expected_md5":    "$EXPECTED_MD5",
    "status":          "$INTEGRITY_STATUS",
    "checked_at":      "$(date -u +"%Y-%m-%dT%H:%M:%SZ")"
}
json.dump(result, open("$RUN_DIR/integrity.json", "w"), indent=2)
PYEOF

log "  Integrity result: $INTEGRITY_STATUS"
[[ "$INTEGRITY_STATUS" == "FAIL" ]] && warn "Continuing despite hash mismatch — flag in report"

# ── MODULE 2: Mount + Extract Live Files ──────────────────────────────────────
log ""
log "MODULE 2/8 — Mount Image + Extract Live Files (read-only)"
log "----------------------------------------------------------"

mkdir -p "$MOUNT_POINT"

# Detect partition offset
OFFSET_SECTORS=$(mmls "$IMAGE" 2>/dev/null \
    | grep -iE "(FAT|Win95|Primary|Linux|NTFS)" | head -1 \
    | awk '{print $3}' | tr -d '[:space:]' 2>/dev/null || echo "")

MOUNT_OPTS="ro,loop"
if [[ -n "$OFFSET_SECTORS" && "$OFFSET_SECTORS" =~ ^[0-9]+$ && "$OFFSET_SECTORS" -gt 0 ]]; then
    OFFSET_BYTES=$((OFFSET_SECTORS * 512))
    MOUNT_OPTS="ro,loop,offset=$OFFSET_BYTES"
    log "  Partition offset: sector $OFFSET_SECTORS ($OFFSET_BYTES bytes)"
else
    log "  No partition table — mounting at offset 0"
fi

# Unmount any stale mount
umount "$MOUNT_POINT" 2>/dev/null || true

mount -o "$MOUNT_OPTS" "$IMAGE" "$MOUNT_POINT"
FILE_COUNT=$(find "$MOUNT_POINT" -type f | wc -l)
log "  Mounted at $MOUNT_POINT — $FILE_COUNT live files found"

# Copy live files to run directory for analysis
find "$MOUNT_POINT" -type f | while read FPATH; do
    FNAME=$(basename "$FPATH")
    cp "$FPATH" "$RUN_DIR/live_files/${FNAME}" 2>/dev/null || true
done
log "  Copied $FILE_COUNT live files to $RUN_DIR/live_files/"

umount "$MOUNT_POINT"
rmdir  "$MOUNT_POINT" 2>/dev/null || true

# ── MODULE 3: File Carving ────────────────────────────────────────────────────
log ""
log "MODULE 3/8 — Deleted File Recovery (Scalpel + MagicRescue)"
log "-----------------------------------------------------------"

bash "$PROJECT_ROOT/carve/carve_files.sh" \
    --image "$IMAGE" \
    --output "$RUN_DIR/carved"

# Copy carving report to run root for report aggregator
[[ -f "$RUN_DIR/carved/carving_report.json" ]] && \
    cp "$RUN_DIR/carved/carving_report.json" "$RUN_DIR/carving_report.json"

# ── MODULE 4: PDF Threat Scanning ────────────────────────────────────────────
log ""
log "MODULE 4/8 — PDF Threat Scan (PDFiD + pdf-parser)"
log "--------------------------------------------------"

# Scan live PDFs + carved PDFs together
ALL_PDF_DIR="$RUN_DIR/all_pdfs"
mkdir -p "$ALL_PDF_DIR"

find "$RUN_DIR/live_files" -iname "*.pdf" -exec cp {} "$ALL_PDF_DIR/" \; 2>/dev/null || true
find "$RUN_DIR/carved"     -iname "*.pdf" -exec cp {} "$ALL_PDF_DIR/" \; 2>/dev/null || true

PDF_COUNT=$(find "$ALL_PDF_DIR" -type f -iname "*.pdf" | wc -l)
log "  Total PDFs to scan: $PDF_COUNT (live + carved)"

bash "$PROJECT_ROOT/scan/scan_pdfs.sh" \
    --dir "$ALL_PDF_DIR" \
    --output "$RUN_DIR/pdf_scan"

[[ -f "$RUN_DIR/pdf_scan/pdf_results.json" ]] && \
    cp "$RUN_DIR/pdf_scan/pdf_results.json" "$RUN_DIR/pdf_results.json"

# ── MODULE 5: TSK Deep Analysis ───────────────────────────────────────────────
log ""
log "MODULE 5/8 — TSK Deep Disk Analysis (mmls, fsstat, fls, mactime, istat)"
log "------------------------------------------------------------------------"

bash "$PROJECT_ROOT/timeline/tsk_timeline.sh" \
    --image "$IMAGE" \
    --output "$RUN_DIR/timeline"

[[ -f "$RUN_DIR/timeline/tsk_report.json" ]] && \
    cp "$RUN_DIR/timeline/tsk_report.json" "$RUN_DIR/tsk_report.json"

# ── MODULE 6: Autopsy Case ────────────────────────────────────────────────────
log ""
log "MODULE 6/8 — Autopsy Case Setup"
log "--------------------------------"

python3 "$PROJECT_ROOT/timeline/autopsy_case.py" \
    --image "$IMAGE" \
    --output "$RUN_DIR/autopsy_case" \
    --case-name "IP_Audit_${RUN_ID}"

[[ -f "$RUN_DIR/autopsy_case/autopsy_summary.json" ]] && \
    cp "$RUN_DIR/autopsy_case/autopsy_summary.json" "$RUN_DIR/autopsy_summary.json"

# ── MODULE 7: Metadata IP Compliance Analysis ─────────────────────────────────
log ""
log "MODULE 7/8 — Metadata IP Compliance Analysis"
log "---------------------------------------------"

CARVED_COMBINED="$RUN_DIR/carved/combined"
[[ -d "$CARVED_COMBINED" ]] || CARVED_COMBINED="$RUN_DIR/carved"

python3 "$PROJECT_ROOT/analyze/analyze_metadata.py" \
    --live-dir   "$RUN_DIR/live_files" \
    --carved-dir "$CARVED_COMBINED" \
    --output     "$RUN_DIR/metadata_results.json" \
    --cutoff     2003

# Also copy baseline hashes for the report
[[ -f "$HASHES_FILE" ]] && cp "$HASHES_FILE" "$RUN_DIR/hashes.json"

# ── MODULE 8: Final Report ────────────────────────────────────────────────────
log ""
log "MODULE 8/8 — Final Report Generation"
log "--------------------------------------"

python3 "$PROJECT_ROOT/report/generate_report.py" \
    --run-dir    "$RUN_DIR" \
    --output-json "$RUN_DIR/final_report.json" \
    --output-txt  "$RUN_DIR/audit_report.txt"

# ── Pipeline Complete ─────────────────────────────────────────────────────────
log ""
log "================================================================"
log "  PIPELINE COMPLETE"
log "================================================================"
log "  Run directory:  $RUN_DIR"
log "  JSON report:    $RUN_DIR/final_report.json"
log "  Text report:    $RUN_DIR/audit_report.txt"
log "  Pipeline log:   $LOG_FILE"
log "================================================================"
log ""
log "  Directory structure:"
log "  $RUN_DIR/"
log "  ├── integrity.json           (Module 1)"
log "  ├── live_files/              (Module 2)"
log "  ├── carved/                  (Module 3)"
log "  ├── pdf_scan/                (Module 4)"
log "  ├── timeline/                (Module 5)"
log "  ├── autopsy_case/            (Module 6)"
log "  ├── metadata_results.json    (Module 7)"
log "  ├── final_report.json        (Module 8)"
log "  └── audit_report.txt         (Module 8)"
