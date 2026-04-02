#!/bin/bash
# =============================================================================
# carve_files.sh — Deleted File Recovery Module
# =============================================================================
# Runs BOTH Scalpel and MagicRescue against a forensic disk image to recover
# deleted files. Using two tools increases coverage — Scalpel uses file
# header/footer signatures while MagicRescue uses magic byte recipes.
#
# Usage:
#   sudo bash carve/carve_files.sh --image <path.dd> --output <dir>
#
# Output:
#   <output>/scalpel/         — Files recovered by Scalpel
#   <output>/magicrescue/     — Files recovered by MagicRescue
#   <output>/combined/        — Deduplicated union of both sets
#   <output>/carving_report.json
#
# Dependencies:
#   sudo apt install scalpel magicrescue
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

IMAGE=""
OUTPUT_DIR=""

log()  { echo "[$(date '+%H:%M:%S')] $*"; }
fail() { echo "[FAIL] $*" >&2; exit 1; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --image)  IMAGE="$2";      shift 2 ;;
        --output) OUTPUT_DIR="$2"; shift 2 ;;
        *) echo "Usage: sudo bash carve/carve_files.sh --image <path> --output <dir>"; exit 1 ;;
    esac
done

[[ "$(id -u)" -eq 0 ]] || fail "Must run as root."
[[ -f "$IMAGE" ]]       || fail "Image not found: $IMAGE"
[[ -n "$OUTPUT_DIR" ]]  || fail "--output required"

SCALPEL_OUT="$OUTPUT_DIR/scalpel"
MAGICRESCUE_OUT="$OUTPUT_DIR/magicrescue"
COMBINED_OUT="$OUTPUT_DIR/combined"
REPORT="$OUTPUT_DIR/carving_report.json"

mkdir -p "$SCALPEL_OUT" "$MAGICRESCUE_OUT" "$COMBINED_OUT"

TS_START=$(date -u +"%Y-%m-%dT%H:%M:%SZ")
log "=== Deleted File Recovery ==="
log "Image:  $IMAGE"
log "Output: $OUTPUT_DIR"

# ── Scalpel configuration ─────────────────────────────────────────────────────
SCALPEL_CONF="$SCRIPT_DIR/scalpel.conf"

if [[ ! -f "$SCALPEL_CONF" ]]; then
    log "Writing Scalpel config: $SCALPEL_CONF"
    cat > "$SCALPEL_CONF" << 'SCALPELCONF'
# Scalpel configuration for IP Forensic Framework
# Recovers JPEG, PNG, PDF — the file types used in design asset repositories
# Format: extension  case_sensitive  max_size  header  [footer]

# JPEG — three common SOI variants
jpg     y  50000000  \xff\xd8\xff\xe0  \xff\xd9
jpg     y  50000000  \xff\xd8\xff\xe1  \xff\xd9
jpg     y  50000000  \xff\xd8\xff\xdb  \xff\xd9
jpg     y  50000000  \xff\xd8\xff\xee  \xff\xd9

# PNG
png     y  50000000  \x89\x50\x4e\x47\x0d\x0a\x1a\x0a  \x49\x45\x4e\x44\xae\x42\x60\x82

# PDF — header only (variable footer positions in modern PDFs)
pdf     y  10000000  %PDF

# GIF
gif     y  10000000  GIF87a  \x00\x3b
gif     y  10000000  GIF89a  \x00\x3b

# SVG (XML-based, text signature)
svg     y  10000000  <?xml

# BMP
bmp     y  10000000  BM
SCALPELCONF
fi

# ── Run Scalpel ───────────────────────────────────────────────────────────────
log "Step 1/3: Running Scalpel..."

if command -v scalpel &>/dev/null; then
    # -b = carve from beginning, -c = config, -o = output dir
    # Scalpel refuses to overwrite existing output — clear it first
    rm -rf "$SCALPEL_OUT"
    mkdir -p "$SCALPEL_OUT"
    scalpel -b -c "$SCALPEL_CONF" -o "$SCALPEL_OUT" "$IMAGE" \
        > "$OUTPUT_DIR/scalpel.log" 2>&1
    SCALPEL_COUNT=$(find "$SCALPEL_OUT" -type f ! -name "audit.txt" | wc -l)
    log "  Scalpel recovered: $SCALPEL_COUNT files"
    log "  Log: $OUTPUT_DIR/scalpel.log"
else
    log "  [WARN] scalpel not found — skipping. Install: sudo apt install scalpel"
    SCALPEL_COUNT=0
fi

# ── MagicRescue recipes ───────────────────────────────────────────────────────
# MagicRescue uses 'recipe' files — one per file type.
# We write our own recipes to the project for reproducibility.

RECIPE_DIR="$SCRIPT_DIR/magicrescue_recipes"
mkdir -p "$RECIPE_DIR"

# JPEG recipe
cat > "$RECIPE_DIR/jpeg" << 'RECIPE'
# MagicRescue recipe for JPEG files
# Matches JFIF and EXIF JPEG variants
extension jpg
command    cp %i %o

min-output-file 2000

# JFIF header
4    string    \xff\xd8\xff\xe0
4    string    \xff\xd8\xff\xe1
RECIPE

# PNG recipe
cat > "$RECIPE_DIR/png" << 'RECIPE'
# MagicRescue recipe for PNG files
extension png
command    cp %i %o

min-output-file 1000

8    string    \x89PNG\r\n\x1a\n
RECIPE

# PDF recipe
cat > "$RECIPE_DIR/pdf" << 'RECIPE'
# MagicRescue recipe for PDF files
extension pdf
command    cp %i %o

min-output-file 1000

4    string    %PDF
RECIPE

# ── Run MagicRescue ───────────────────────────────────────────────────────────
log "Step 2/3: Running MagicRescue..."

if command -v magicrescue &>/dev/null; then
    mkdir -p "$MAGICRESCUE_OUT"
    # Run for each recipe type; -r specifies recipe file, -d output directory
    for RECIPE_FILE in "$RECIPE_DIR"/*; do
        RECIPE_NAME=$(basename "$RECIPE_FILE")
        SUBDIR="$MAGICRESCUE_OUT/$RECIPE_NAME"
        mkdir -p "$SUBDIR"
        magicrescue -r "$RECIPE_FILE" -d "$SUBDIR" "$IMAGE" \
            >> "$OUTPUT_DIR/magicrescue.log" 2>&1 || true
    done
    MAGICRESCUE_COUNT=$(find "$MAGICRESCUE_OUT" -type f | wc -l)
    log "  MagicRescue recovered: $MAGICRESCUE_COUNT files"
    log "  Log: $OUTPUT_DIR/magicrescue.log"
else
    log "  [WARN] magicrescue not found — skipping. Install: sudo apt install magicrescue"
    MAGICRESCUE_COUNT=0
fi

# ── Combine and deduplicate ───────────────────────────────────────────────────
log "Step 3/3: Combining and deduplicating recovered files..."

# Copy all carved files to combined/, rename to avoid collisions
COMBINED_COUNT=0
SEEN_HASHES=()

copy_unique() {
    local SRC="$1"
    local DEST_DIR="$2"
    local TOOL="$3"
    local EXT="${SRC##*.}"

    HASH=$(sha256sum "$SRC" | awk '{print $1}')

    # Check if we've seen this exact file before
    if printf '%s\n' "${SEEN_HASHES[@]:-}" | grep -q "^$HASH$"; then
        return  # duplicate
    fi

    SEEN_HASHES+=("$HASH")
    FNAME="${TOOL}_$(printf '%04d' $COMBINED_COUNT).${EXT}"
    cp "$SRC" "$DEST_DIR/$FNAME"
    COMBINED_COUNT=$((COMBINED_COUNT + 1))
}

# Collect from Scalpel
find "$SCALPEL_OUT" -type f ! -name "audit.txt" | while read F; do
    copy_unique "$F" "$COMBINED_OUT" "scalpel"
done

# Collect from MagicRescue
find "$MAGICRESCUE_OUT" -type f | while read F; do
    copy_unique "$F" "$COMBINED_OUT" "magicrescue"
done

COMBINED_COUNT=$(find "$COMBINED_OUT" -type f | wc -l)
log "  Combined unique files: $COMBINED_COUNT"

# ── Write carving report ──────────────────────────────────────────────────────
TS_END=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

python3 - <<PYEOF
import json, os

carved_files = []
for f in sorted(os.listdir("$COMBINED_OUT")):
    fpath = os.path.join("$COMBINED_OUT", f)
    if os.path.isfile(fpath):
        carved_files.append({
            "filename": f,
            "size_bytes": os.path.getsize(fpath),
            "extension": os.path.splitext(f)[1].lower()
        })

report = {
    "image":             "$IMAGE",
    "carving_start":     "$TS_START",
    "carving_end":       "$TS_END",
    "scalpel_count":     $SCALPEL_COUNT,
    "magicrescue_count": $MAGICRESCUE_COUNT,
    "combined_unique":   len(carved_files),
    "carved_files":      carved_files
}

with open("$REPORT", "w") as f:
    json.dump(report, f, indent=2)

print(f"  Carved files written to report: {len(carved_files)}")
PYEOF

log ""
log "=== Carving Complete ==="
log "  Scalpel:      $SCALPEL_COUNT files"
log "  MagicRescue:  $MAGICRESCUE_COUNT files"
log "  Combined:     $COMBINED_COUNT unique files"
log "  Report:       $REPORT"
