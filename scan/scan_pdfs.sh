#!/bin/bash
# =============================================================================
# scan_pdfs.sh — PDF Embedded Threat Detection Module
# =============================================================================
# Runs PDFiD and pdf-parser.py against every PDF found in a directory.
#
# PDFiD:      Counts suspicious PDF object types (/JS, /JavaScript, /AA,
#             /OpenAction, /Launch, /EmbeddedFile, /RichMedia)
#
# pdf-parser: Deep inspection — extracts the actual JavaScript content from
#             flagged objects so we can see exactly what the script does
#
# Usage:
#   bash scan/scan_pdfs.sh --dir <pdf_directory> --output <output_dir>
#
# Output:
#   <o>/pdfid/<filename>.pdfid.txt     — Raw PDFiD output per file
#   <o>/pdfparser/<filename>.parsed.txt — pdf-parser deep analysis
#   <o>/pdf_results.json               — Structured results for report
#
# Dependencies (pre-installed on Kali Linux):
#   pdfid      (from didier stevens suite: /usr/bin/pdfid or pdfid.py)
#   pdf-parser (from didier stevens suite: /usr/bin/pdf-parser or pdf-parser.py)
# =============================================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

PDF_DIR=""
OUTPUT_DIR=""

log()  { echo "[$(date '+%H:%M:%S')] $*"; }
warn() { echo "[$(date '+%H:%M:%S')] [WARN] $*"; }

while [[ $# -gt 0 ]]; do
    case $1 in
        --dir)    PDF_DIR="$2";    shift 2 ;;
        --output) OUTPUT_DIR="$2"; shift 2 ;;
        *) echo "Usage: bash scan/scan_pdfs.sh --dir <dir> --output <dir>"; exit 1 ;;
    esac
done

[[ -n "$PDF_DIR" && -d "$PDF_DIR" ]] || { echo "[FAIL] --dir must be an existing directory"; exit 1; }
[[ -n "$OUTPUT_DIR" ]]               || { echo "[FAIL] --output required"; exit 1; }

mkdir -p "$OUTPUT_DIR/pdfid" "$OUTPUT_DIR/pdfparser"
RESULTS_FILE="$OUTPUT_DIR/pdf_results.json"

# ── Locate tool binaries ──────────────────────────────────────────────────────
# Kali may have these as pdfid, pdfid.py, or in /usr/share/
find_tool() {
    local NAME="$1"
    for CANDIDATE in "$NAME" "${NAME}.py" "/usr/bin/${NAME}" "/usr/bin/${NAME}.py" \
                     "/usr/share/diStorm3/${NAME}" \
                     "/usr/share/pdfid/${NAME}" \
                     "/opt/didier/${NAME}"; do
        if command -v "$CANDIDATE" &>/dev/null 2>&1; then
            echo "$CANDIDATE"
            return 0
        fi
        if [[ -f "$CANDIDATE" ]]; then
            echo "python3 $CANDIDATE"
            return 0
        fi
    done
    echo ""
}

PDFID_CMD=$(find_tool "pdfid")
PDFPARSER_CMD=$(find_tool "pdf-parser")

[[ -z "$PDFID_CMD" ]]    && warn "pdfid not found. Install: sudo apt install pdfid  OR  pip install pdfid"
[[ -z "$PDFPARSER_CMD" ]] && warn "pdf-parser not found. Install: sudo apt install pdf-parser"

log "=== PDF Threat Scan ==="
log "Directory: $PDF_DIR"

# ── Suspicious indicators (PDFiD tag names) ───────────────────────────────────
THREAT_TAGS=("/JS" "/JavaScript" "/AA" "/OpenAction" "/Launch" "/EmbeddedFile" "/RichMedia" "/XFA")

# ── Process each PDF ──────────────────────────────────────────────────────────
RESULTS="[]"

process_pdf() {
    local PDF_FILE="$1"
    local BASENAME
    BASENAME=$(basename "$PDF_FILE")
    local SAFE_NAME="${BASENAME// /_}"

    log "  Scanning: $BASENAME"

    local PDFID_OUT=""
    local STATUS="CLEAN"
    local FLAGS_FOUND=()
    local FLAG_COUNTS=()

    # ── PDFiD ─────────────────────────────────────────────────────────────────
    if [[ -n "$PDFID_CMD" ]]; then
        PDFID_OUT=$($PDFID_CMD "$PDF_FILE" 2>/dev/null || echo "pdfid error")
        echo "$PDFID_OUT" > "$OUTPUT_DIR/pdfid/${SAFE_NAME}.pdfid.txt"

        for TAG in "${THREAT_TAGS[@]}"; do
            # Extract count for this tag from PDFiD output
            COUNT=$(echo "$PDFID_OUT" | grep -i "^ *${TAG}" | awk '{print $2}' | tr -d '[:space:]' || echo "0")
            COUNT="${COUNT:-0}"
            # Coerce to integer
            if [[ "$COUNT" =~ ^[0-9]+$ ]] && [[ "$COUNT" -gt 0 ]]; then
                FLAGS_FOUND+=("$TAG")
                FLAG_COUNTS+=("${TAG}:${COUNT}")
                STATUS="SUSPICIOUS"
            fi
        done
    else
        echo "pdfid not available" > "$OUTPUT_DIR/pdfid/${SAFE_NAME}.pdfid.txt"
    fi

    # ── pdf-parser deep extraction ────────────────────────────────────────────
    local PARSER_SUMMARY=""
    if [[ -n "$PDFPARSER_CMD" ]]; then
        # Extract all stream objects — where JS content lives
        PARSER_FULL=$($PDFPARSER_CMD "$PDF_FILE" 2>/dev/null || echo "pdf-parser error")
        echo "$PARSER_FULL" > "$OUTPUT_DIR/pdfparser/${SAFE_NAME}.parsed.txt"

        # Extract just the JavaScript content lines for the summary
        PARSER_SUMMARY=$(echo "$PARSER_FULL" | grep -A5 -i "javascript\|/JS\|/OpenAction" | head -30 || echo "")
    fi

    # ── Build JSON result ─────────────────────────────────────────────────────
    local FLAGS_JSON
    FLAGS_JSON=$(python3 -c "
import json, sys
flags = $(python3 -c "import json; print(json.dumps([f for f in '${FLAGS_FOUND[*]:-}' .split() if f]))") 
counts_raw = '${FLAG_COUNTS[*]:-}'
counts = {}
for item in counts_raw.split():
    if ':' in item:
        tag, count = item.split(':', 1)
        counts[tag] = int(count)
print(json.dumps({'flags': flags, 'counts': counts}))
")

    python3 - <<PYEOF >> "$RESULTS_FILE.tmp" 2>/dev/null
import json, os

flags_data = $FLAGS_JSON

result = {
    "file":         "$BASENAME",
    "path":         "$PDF_FILE",
    "status":       "$STATUS",
    "flags":        flags_data.get("flags", []),
    "flag_counts":  flags_data.get("counts", {}),
    "pdfid_output": open("$OUTPUT_DIR/pdfid/${SAFE_NAME}.pdfid.txt").read() if os.path.exists("$OUTPUT_DIR/pdfid/${SAFE_NAME}.pdfid.txt") else "",
    "js_content":   """${PARSER_SUMMARY:-}""",
    "risk_summary": "Embedded JavaScript/actions detected — potential malware execution vector" if "$STATUS" == "SUSPICIOUS" else "No suspicious objects found"
}
print(json.dumps(result))
PYEOF

    if [[ "$STATUS" == "SUSPICIOUS" ]]; then
        log "    [!!!] SUSPICIOUS — flags: ${FLAG_COUNTS[*]:-none}"
    else
        log "    [ OK] CLEAN"
    fi
}

# Initialize temp file
echo "" > "$RESULTS_FILE.tmp"

# Find all PDFs in the directory tree
PDF_COUNT=0
find "$PDF_DIR" -type f -iname "*.pdf" | while read PDF; do
    process_pdf "$PDF"
    PDF_COUNT=$((PDF_COUNT + 1))
done

# ── Assemble final JSON ───────────────────────────────────────────────────────
python3 - <<PYEOF
import json, os

# Read line-by-line JSON objects from temp file
results = []
if os.path.exists("$RESULTS_FILE.tmp"):
    with open("$RESULTS_FILE.tmp") as f:
        for line in f:
            line = line.strip()
            if line:
                try:
                    results.append(json.loads(line))
                except json.JSONDecodeError:
                    pass

suspicious = [r for r in results if r.get("status") == "SUSPICIOUS"]
clean      = [r for r in results if r.get("status") == "CLEAN"]

report = {
    "scan_timestamp":   "$(date -u +"%Y-%m-%dT%H:%M:%SZ")",
    "directory":        "$PDF_DIR",
    "total_pdfs":       len(results),
    "suspicious_count": len(suspicious),
    "clean_count":      len(clean),
    "results":          results
}

with open("$RESULTS_FILE", "w") as f:
    json.dump(report, f, indent=2)

print(f"  Results written: {len(results)} PDFs ({len(suspicious)} suspicious, {len(clean)} clean)")
PYEOF

rm -f "$RESULTS_FILE.tmp"

TOTAL=$(python3 -c "import json; d=json.load(open('$RESULTS_FILE')); print(d['total_pdfs'])" 2>/dev/null || echo 0)
SUSPICIOUS=$(python3 -c "import json; d=json.load(open('$RESULTS_FILE')); print(d['suspicious_count'])" 2>/dev/null || echo 0)

log ""
log "=== PDF Scan Complete ==="
log "  Total PDFs:  $TOTAL"
log "  Suspicious:  $SUSPICIOUS"
log "  Report:      $RESULTS_FILE"
