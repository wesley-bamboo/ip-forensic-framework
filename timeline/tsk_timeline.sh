#!/bin/bash
# =============================================================================
# tsk_timeline.sh — The Sleuth Kit Deep Disk Analysis Module
# =============================================================================
# Uses TSK tools to reconstruct a full file system timeline from a disk image:
#
#   mmls      — Detect partition layout and calculate byte offsets
#   fsstat    — Filesystem type, metadata, timestamps
#   fls       — Recursive file listing in body-file (mactime) format
#   mactime   — Convert body file to human-readable MAC timeline (CSV)
#   istat     — Per-inode metadata for flagged files
#
# Usage:
#   bash timeline/tsk_timeline.sh --image <path.dd> --output <dir>
#
# Output:
#   <o>/partition_layout.txt    — mmls output
#   <o>/fs_stats.txt            — fsstat output
#   <o>/bodyfile.txt            — fls body file (all file system entries)
#   <o>/timeline.csv            — mactime MAC timeline (all events)
#   <o>/timeline_filtered.csv  — Only events for files of interest
#   <o>/istat/                  — Per-file inode stats for flagged files
#   <o>/tsk_report.json         — Structured summary
#
# Dependencies (pre-installed on Kali Linux):
#   sleuthkit  (mmls, fsstat, fls, mactime, istat)
# =============================================================================

set -euo pipefail

IMAGE=""
OUTPUT_DIR=""
TARGET_FILES=""  # comma-separated filenames to focus istat on

log()  { echo "[$(date '+%H:%M:%S')] $*"; }
warn() { echo "[$(date '+%H:%M:%S')] [WARN] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --image)   IMAGE="$2";        shift 2 ;;
        --output)  OUTPUT_DIR="$2";   shift 2 ;;
        --targets) TARGET_FILES="$2"; shift 2 ;;
        *) echo "Usage: bash timeline/tsk_timeline.sh --image <path> --output <dir> [--targets file1,file2]"; exit 1 ;;
    esac
done

[[ -f "$IMAGE" ]]       || fail "Image not found: $IMAGE"
[[ -n "$OUTPUT_DIR" ]]  || fail "--output required"

mkdir -p "$OUTPUT_DIR/istat"

log "=== TSK Deep Disk Analysis ==="
log "Image:  $IMAGE"
log "Output: $OUTPUT_DIR"

# ── Check TSK availability ────────────────────────────────────────────────────
for TOOL in mmls fsstat fls mactime istat; do
    if ! command -v "$TOOL" &>/dev/null; then
        warn "$TOOL not found. Install: sudo apt install sleuthkit"
    fi
done

# ── Step 1: Partition layout with mmls ───────────────────────────────────────
log "Step 1/5: Detecting partition layout (mmls)..."

PARTITION_FILE="$OUTPUT_DIR/partition_layout.txt"
OFFSET_BYTES=0

if command -v mmls &>/dev/null; then
    mmls "$IMAGE" > "$PARTITION_FILE" 2>&1 || true

    # Try to detect partition start offset
    # mmls output format: "000:  Meta  0000000000  0000000000  0000000001  ..."
    # We want the first real data partition
    OFFSET_SECTORS=$(grep -E "(FAT|NTFS|Win95|Linux|Primary)" "$PARTITION_FILE" \
                     | head -1 | awk '{print $3}' | tr -d '[:space:]' 2>/dev/null || echo "")

    if [[ -n "$OFFSET_SECTORS" && "$OFFSET_SECTORS" =~ ^[0-9]+$ ]]; then
        OFFSET_BYTES=$((OFFSET_SECTORS * 512))
        log "  Partition start: sector $OFFSET_SECTORS (byte offset $OFFSET_BYTES)"
    else
        log "  No partition table found — treating as unpartitioned image (offset 0)"
        OFFSET_BYTES=0
    fi
else
    log "  [SKIP] mmls not available"
    echo "mmls not available" > "$PARTITION_FILE"
fi

# Offset flag for TSK tools
OFFSET_FLAG=""
[[ "$OFFSET_BYTES" -gt 0 ]] && OFFSET_FLAG="-o $((OFFSET_BYTES / 512))"

# ── Step 2: Filesystem statistics with fsstat ─────────────────────────────────
log "Step 2/5: Filesystem statistics (fsstat)..."

FSSTAT_FILE="$OUTPUT_DIR/fs_stats.txt"

if command -v fsstat &>/dev/null; then
    # shellcheck disable=SC2086
    fsstat $OFFSET_FLAG "$IMAGE" > "$FSSTAT_FILE" 2>&1 || \
        fsstat "$IMAGE" > "$FSSTAT_FILE" 2>&1 || \
        echo "fsstat error — image may use unsupported filesystem" > "$FSSTAT_FILE"

    FS_TYPE=$(grep -i "^File System Type:" "$FSSTAT_FILE" | head -1 | cut -d: -f2 | tr -d ' ' || echo "Unknown")
    log "  Filesystem type: $FS_TYPE"
else
    log "  [SKIP] fsstat not available"
    echo "fsstat not available" > "$FSSTAT_FILE"
    FS_TYPE="Unknown"
fi

# ── Step 3: File listing body file with fls ───────────────────────────────────
log "Step 3/5: Building file system body file (fls)..."

BODYFILE="$OUTPUT_DIR/bodyfile.txt"

if command -v fls &>/dev/null; then
    # -r = recursive, -m = mactime body format, / = mount point prefix
    # shellcheck disable=SC2086
    fls -r -m "/" $OFFSET_FLAG "$IMAGE" > "$BODYFILE" 2>/dev/null || \
        fls -r -m "/" "$IMAGE" > "$BODYFILE" 2>/dev/null || \
        echo "" > "$BODYFILE"

    FLS_LINES=$(wc -l < "$BODYFILE")
    log "  Body file entries: $FLS_LINES"
else
    log "  [SKIP] fls not available"
    echo "" > "$BODYFILE"
    FLS_LINES=0
fi

# ── Step 4: MAC timeline with mactime ────────────────────────────────────────
log "Step 4/5: Generating MAC timeline (mactime)..."

TIMELINE_FILE="$OUTPUT_DIR/timeline.csv"
TIMELINE_FILTERED="$OUTPUT_DIR/timeline_filtered.csv"

if command -v mactime &>/dev/null && [[ -s "$BODYFILE" ]]; then
    # -b = body file, -d = CSV output, date from beginning of filesystem era
    mactime -b "$BODYFILE" -d > "$TIMELINE_FILE" 2>/dev/null || \
        mactime -b "$BODYFILE" > "$TIMELINE_FILE" 2>/dev/null || true

    EVENT_COUNT=$(wc -l < "$TIMELINE_FILE" 2>/dev/null || echo 0)
    log "  Timeline events: $EVENT_COUNT"

    # Filter for file types of interest
    grep -iE "\.(jpg|jpeg|png|pdf|gif|svg|bmp)\"" "$TIMELINE_FILE" > "$TIMELINE_FILTERED" 2>/dev/null || true
    FILTERED_COUNT=$(wc -l < "$TIMELINE_FILTERED" 2>/dev/null || echo 0)
    log "  Events for design files: $FILTERED_COUNT"
else
    log "  [SKIP] mactime not available or empty body file"
    echo "" > "$TIMELINE_FILE"
    echo "" > "$TIMELINE_FILTERED"
    EVENT_COUNT=0
    FILTERED_COUNT=0
fi

# ── Step 5: istat for individual files ───────────────────────────────────────
log "Step 5/5: Extracting inode metadata (istat)..."

ISTAT_COUNT=0

if command -v istat &>/dev/null && command -v fls &>/dev/null && [[ -s "$BODYFILE" ]]; then
    # Get list of all files from body file (format: |inode|...|name|...)
    # Body file format: MD5|name|inode|perm|uid|gid|size|atime|mtime|ctime|crtime

    # Extract inodes for target files if specified, otherwise for all image/pdf files
    if [[ -n "$TARGET_FILES" ]]; then
        SEARCH_PATTERN=$(echo "$TARGET_FILES" | tr ',' '|')
    else
        SEARCH_PATTERN="\.(jpg|jpeg|png|pdf)"
    fi

    grep -iE "$SEARCH_PATTERN" "$BODYFILE" | while IFS='|' read -r _ NAME INODE _; do
        [[ -z "$INODE" ]] && continue
        SAFE_NAME=$(echo "$NAME" | sed 's|/|_|g' | tr -d '[:space:]')
        ISTAT_FILE="$OUTPUT_DIR/istat/inode_${INODE}_${SAFE_NAME}.txt"

        # shellcheck disable=SC2086
        istat $OFFSET_FLAG "$IMAGE" "$INODE" > "$ISTAT_FILE" 2>/dev/null || true
        ISTAT_COUNT=$((ISTAT_COUNT + 1))
    done

    log "  istat entries created: $ISTAT_COUNT"
else
    log "  [SKIP] istat requires fls output"
fi

# ── Build TSK report ──────────────────────────────────────────────────────────
TS=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

python3 - <<PYEOF
import json, os

# Parse timeline for key events
timeline_events = []
timeline_file = "$TIMELINE_FILTERED"
if os.path.exists(timeline_file) and os.path.getsize(timeline_file) > 0:
    with open(timeline_file) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("Date"):
                parts = line.split(",")
                if len(parts) >= 4:
                    timeline_events.append({
                        "date":    parts[0] if len(parts) > 0 else "",
                        "size":    parts[1] if len(parts) > 1 else "",
                        "type":    parts[2] if len(parts) > 2 else "",
                        "perms":   parts[3] if len(parts) > 3 else "",
                        "file":    parts[-1] if len(parts) > 4 else ""
                    })

report = {
    "image":              "$IMAGE",
    "analysis_timestamp": "$TS",
    "filesystem_type":    "$FS_TYPE",
    "partition_offset_bytes": $OFFSET_BYTES,
    "body_file_entries":  $FLS_LINES,
    "total_timeline_events": $EVENT_COUNT,
    "design_file_events": $FILTERED_COUNT,
    "istat_entries":      $ISTAT_COUNT,
    "files": {
        "partition_layout": "$OUTPUT_DIR/partition_layout.txt",
        "fs_stats":         "$OUTPUT_DIR/fs_stats.txt",
        "body_file":        "$OUTPUT_DIR/bodyfile.txt",
        "timeline":         "$OUTPUT_DIR/timeline.csv",
        "timeline_filtered":"$OUTPUT_DIR/timeline_filtered.csv"
    },
    "timeline_events_sample": timeline_events[:20]
}

with open("$OUTPUT_DIR/tsk_report.json", "w") as f:
    json.dump(report, f, indent=2)

print(f"  TSK report written: $OUTPUT_DIR/tsk_report.json")
PYEOF

log ""
log "=== TSK Analysis Complete ==="
log "  Partition layout:   $OUTPUT_DIR/partition_layout.txt"
log "  Filesystem stats:   $OUTPUT_DIR/fs_stats.txt"
log "  MAC timeline:       $TIMELINE_FILE ($EVENT_COUNT events)"
log "  Design file events: $TIMELINE_FILTERED ($FILTERED_COUNT events)"
log "  inode details:      $OUTPUT_DIR/istat/ ($ISTAT_COUNT files)"
