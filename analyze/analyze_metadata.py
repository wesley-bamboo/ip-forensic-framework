#!/usr/bin/env python3
"""
analyze_metadata.py
===================
Inspects all image files recovered from the forensic disk image for metadata
that may reveal IP violations — assets claimed as public domain but created
with commercial software or carrying post-cutoff timestamps.

Handles:
  JPEG  — EXIF via Pillow getexif() + get_ifd(ExifIFD) sub-table
  PNG   — tEXt, zTXt, iTXt chunk parsing (PNG does not use EXIF)
  TIFF  — EXIF via Pillow (same IFD structure as JPEG)

Detects:
  - DateTimeOriginal after the public domain cutoff year
  - Commercial software signatures in Software/Make/Model fields
  - Missing metadata (suspicious for assets claiming public domain origin)
  - Discrepancies between live and recovered-deleted versions of the same file

Usage (standalone):
    python3 analyze/analyze_metadata.py --dir <directory> [--cutoff 2003]

Usage (called by audit.sh):
    python3 analyze/analyze_metadata.py \
        --live-dir   <live_files/>   \
        --carved-dir <carved/>       \
        --output     final_report.json \
        --cutoff     2003
"""

import os
import sys
import io
import json
import struct
import zlib
import argparse
import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path

# ── Pillow + piexif ───────────────────────────────────────────────────────────
try:
    from PIL import Image
    from PIL.ExifTags import TAGS
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False
    print("[WARN] Pillow not installed — JPEG/TIFF EXIF disabled.")
    print("       sudo pip install pillow --break-system-packages")

# ── Configuration ─────────────────────────────────────────────────────────────

# Assets with DateTimeOriginal AFTER this year are flagged as IP violations.
# Most public domain material either predates digital photography or was
# explicitly released pre-2000; 2003 gives a reasonable buffer.
DEFAULT_CUTOFF_YEAR = 2003

# Software strings that indicate commercial tools — not what legitimate
# public domain material would carry
COMMERCIAL_SOFTWARE = [
    "adobe photoshop",
    "adobe lightroom",
    "adobe illustrator",
    "adobe indesign",
    "capture one",
    "affinity photo",
    "affinity designer",
    "affinity publisher",
    "canva",
    "figma",
    "sketch",
    "coreldraw",
    "paintshop pro",
]


# ── SHA-256 helper ────────────────────────────────────────────────────────────

def sha256_file(filepath):
    h = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
    except Exception:
        return "unreadable"
    return h.hexdigest()


# ── JPEG / TIFF EXIF extraction ───────────────────────────────────────────────

def extract_jpeg_exif(filepath):
    """
    Extract all EXIF metadata from a JPEG or TIFF.
    Returns a flat dict: tag_name (str) -> value (str).

    DateTimeOriginal lives in the ExifIFD sub-table (pointer tag 0x8769),
    not the root IFD — we merge both tables into a single dict.
    """
    if not PIL_AVAILABLE:
        return {"error": "Pillow not available"}

    try:
        img = Image.open(filepath)
        root_exif = img.getexif()

        if not root_exif:
            return {}

        # Root IFD
        result = {
            TAGS.get(tid, str(tid)): str(val)
            for tid, val in root_exif.items()
        }

        # ExifIFD sub-table (tag 0x8769) — DateTimeOriginal lives here
        try:
            exif_ifd = root_exif.get_ifd(0x8769)
            for tid, val in exif_ifd.items():
                result[TAGS.get(tid, str(tid))] = str(val)
        except Exception:
            pass

        # GPS IFD sub-table (tag 0x8825) — not critical but useful metadata
        try:
            gps_ifd = root_exif.get_ifd(0x8825)
            if gps_ifd:
                result["_has_gps"] = "true"
        except Exception:
            pass

        return result

    except Exception as e:
        return {"error": str(e)}


# ── PNG metadata extraction ───────────────────────────────────────────────────

def extract_png_metadata(filepath):
    """
    Parse PNG tEXt, zTXt, and iTXt chunks directly from binary.
    Returns a dict of keyword -> value.

    Common keys we care about:
      'Creation Time'  — when the PNG was created
      'Software'       — authoring tool
      'Comment'        — arbitrary comment
      'date:create'    — ImageMagick-style creation date
      'date:modify'    — ImageMagick-style modification date
    """
    result = {}
    PNG_SIG = b"\x89PNG\r\n\x1a\n"

    try:
        with open(filepath, "rb") as f:
            sig = f.read(8)
            if sig != PNG_SIG:
                return {"error": "Not a valid PNG signature"}

            while True:
                raw_len = f.read(4)
                if len(raw_len) < 4:
                    break

                length = struct.unpack(">I", raw_len)[0]
                chunk_type = f.read(4)
                data = f.read(length)
                f.read(4)  # CRC

                try:
                    ctype = chunk_type.decode("ascii")
                except Exception:
                    ctype = ""

                if ctype == "tEXt":
                    try:
                        null_pos = data.index(b"\x00")
                        key = data[:null_pos].decode("latin-1")
                        val = data[null_pos + 1:].decode("latin-1", errors="replace")
                        result[key] = val
                    except Exception:
                        pass

                elif ctype == "zTXt":
                    try:
                        null_pos = data.index(b"\x00")
                        key = data[:null_pos].decode("latin-1")
                        # byte after null = compression method (always 0)
                        val = zlib.decompress(data[null_pos + 2:]).decode("latin-1", errors="replace")
                        result[key] = val
                    except Exception:
                        pass

                elif ctype == "iTXt":
                    try:
                        null_pos = data.index(b"\x00")
                        key = data[:null_pos].decode("utf-8", errors="replace")
                        rest = data[null_pos + 1:]
                        comp_flag = rest[0]
                        rest = rest[2:]  # skip comp_flag + comp_method
                        null2 = rest.index(b"\x00")
                        rest = rest[null2 + 1:]  # skip language tag
                        null3 = rest.index(b"\x00")
                        text_data = rest[null3 + 1:]  # skip translated keyword
                        val = (zlib.decompress(text_data) if comp_flag else text_data).decode("utf-8", errors="replace")
                        result[key] = val
                    except Exception:
                        pass

                if ctype == "IEND":
                    break

    except Exception as e:
        result["error"] = str(e)

    return result


# ── Date parsing ──────────────────────────────────────────────────────────────

def parse_year(date_str):
    """
    Extract a 4-digit year from various date formats:
      '2021:11:02 17:45:01'  — EXIF
      '2021-11-02T17:45:01'  — ISO 8601
      '2021-11-02'
      'Tue, 02 Nov 2021 ...'
    Returns int year or None.
    """
    if not date_str:
        return None

    for fmt in (
        "%Y:%m:%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M:%SZ",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
        "%Y/%m/%d",
    ):
        try:
            return datetime.strptime(date_str[:len(fmt)], fmt).year
        except ValueError:
            pass

    # Fallback: find any 4-digit year in range
    match = re.search(r"\b(19[0-9]{2}|20[0-2][0-9])\b", date_str)
    if match:
        return int(match.group(1))
    return None


# ── Single file analysis ──────────────────────────────────────────────────────

def analyze_file(filepath, source="live", cutoff_year=DEFAULT_CUTOFF_YEAR):
    """
    Analyze a single image file for IP compliance.
    Returns a result dict.
    """
    filename = os.path.basename(filepath)
    ext = Path(filepath).suffix.lower()

    result = {
        "file":          filename,
        "path":          filepath,
        "source":        source,   # 'live' | 'carved' | 'carved_scalpel' | 'carved_magicrescue'
        "sha256":        sha256_file(filepath),
        "extension":     ext,
        "date_original": None,
        "date_year":     None,
        "software":      None,
        "make":          None,
        "model":         None,
        "has_gps":       False,
        "ip_status":     "UNKNOWN",   # CLEAN | WARN | FLAG | UNKNOWN | ERROR
        "flags":         [],
        "metadata":      {}
    }

    try:
        if ext in (".jpg", ".jpeg", ".tif", ".tiff"):
            meta = extract_jpeg_exif(filepath)
            result["metadata"] = meta

            if "error" in meta:
                result["ip_status"] = "ERROR"
                result["flags"].append(f"EXIF read error: {meta['error']}")
                return result

            date_str = meta.get("DateTimeOriginal") or meta.get("DateTime")
            software = meta.get("Software", "")
            make     = meta.get("Make", "")
            model    = meta.get("Model", "")

            result["date_original"] = date_str
            result["software"]      = software or None
            result["make"]          = make or None
            result["model"]         = model or None
            result["has_gps"]       = meta.get("_has_gps") == "true"

        elif ext == ".png":
            meta = extract_png_metadata(filepath)
            result["metadata"] = meta

            if "error" in meta:
                result["ip_status"] = "ERROR"
                result["flags"].append(f"PNG read error: {meta['error']}")
                return result

            date_str = (meta.get("Creation Time") or meta.get("date:create")
                        or meta.get("Date") or meta.get("date"))
            software = meta.get("Software") or meta.get("software")
            make     = None
            model    = None

            result["date_original"] = date_str
            result["software"]      = software or None

        else:
            # Unsupported extension for metadata analysis
            result["ip_status"] = "UNKNOWN"
            result["flags"].append(f"No metadata extractor for {ext}")
            return result

        # ── IP assessment ─────────────────────────────────────────────────────
        year = parse_year(date_str) if date_str else None
        result["date_year"] = year

        if year:
            if year > cutoff_year:
                result["ip_status"] = "FLAG"
                result["flags"].append(
                    f"Creation date {year} is after public domain cutoff ({cutoff_year})"
                )
            else:
                result["ip_status"] = "CLEAN"
        else:
            result["flags"].append(
                "No creation date found in metadata — cannot verify public domain claim"
            )
            # No date at all is suspicious for a claimed public domain asset
            result["ip_status"] = "WARN"

        # ── Commercial software check ─────────────────────────────────────────
        sw_check = " ".join([
            str(result.get("software") or ""),
            str(result.get("make") or ""),
            str(result.get("model") or ""),
        ]).lower()

        for commercial in COMMERCIAL_SOFTWARE:
            if commercial in sw_check:
                result["flags"].append(
                    f"Commercial tool detected in metadata: '{commercial}' — "
                    "inconsistent with public domain origin"
                )
                if result["ip_status"] == "CLEAN":
                    result["ip_status"] = "WARN"
                break

        # ── Deleted file note ─────────────────────────────────────────────────
        if source.startswith("carved"):
            result["flags"].append(
                "File was deleted — recovered by forensic carving. "
                "Presence of deleted version may indicate prior unauthorized use."
            )

    except Exception as e:
        result["ip_status"] = "ERROR"
        result["flags"].append(f"Unexpected error: {e}")

    return result


# ── Directory analysis ────────────────────────────────────────────────────────

def analyze_directory(directory, source="live", cutoff_year=DEFAULT_CUTOFF_YEAR):
    """Walk a directory and analyze all image files."""
    results = []
    if not os.path.isdir(directory):
        return results

    for root, _, files in os.walk(directory):
        for fname in sorted(files):
            ext = Path(fname).suffix.lower()
            if ext in (".jpg", ".jpeg", ".png", ".tif", ".tiff"):
                fpath = os.path.join(root, fname)
                results.append(analyze_file(fpath, source=source, cutoff_year=cutoff_year))
    return results


# ── Cross-reference: live vs carved ──────────────────────────────────────────

def cross_reference(live_results, carved_results):
    """
    Find cases where a deleted file has the same name as a live file but
    different metadata — strong evidence of IP tampering (stripping metadata).
    """
    discrepancies = []
    live_by_name = {r["file"]: r for r in live_results}

    for carved in carved_results:
        # Scalpel renames carved files — try to match by extension pattern
        for live_name, live in live_by_name.items():
            # Compare by SHA-256 (identical content = same file)
            if carved["sha256"] == live["sha256"]:
                continue  # exact same file, no discrepancy
            # Same extension — check date discrepancy
            if carved["extension"] == live["extension"]:
                carved_year = carved.get("date_year")
                live_year   = live.get("date_year")
                if carved_year and live_year and carved_year != live_year:
                    discrepancies.append({
                        "live_file":    live_name,
                        "carved_file":  carved["file"],
                        "live_date":    live.get("date_original"),
                        "carved_date":  carved.get("date_original"),
                        "note": (
                            f"Deleted version dated {carved_year}, "
                            f"live version dated {live_year} — "
                            "possible metadata stripping or replacement"
                        )
                    })
    return discrepancies


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Forensic image metadata IP compliance analyzer")
    parser.add_argument("--live-dir",    default=None, help="Live files extracted from disk image")
    parser.add_argument("--carved-dir",  default=None, help="Files carved by Scalpel/MagicRescue")
    parser.add_argument("--dir",         default=None, help="Single directory (sets both live and carved)")
    parser.add_argument("--output",      default="metadata_results.json")
    parser.add_argument("--cutoff",      type=int, default=DEFAULT_CUTOFF_YEAR,
                        help=f"Public domain cutoff year (default: {DEFAULT_CUTOFF_YEAR})")
    args = parser.parse_args()

    cutoff = args.cutoff

    # Allow --dir as shorthand
    live_dir   = args.live_dir  or args.dir
    carved_dir = args.carved_dir

    print(f"[*] Metadata analysis — public domain cutoff: {cutoff}")

    live_results   = analyze_directory(live_dir,   source="live",   cutoff_year=cutoff) if live_dir   else []
    carved_results = analyze_directory(carved_dir, source="carved", cutoff_year=cutoff) if carved_dir else []
    all_results    = live_results + carved_results

    discrepancies  = cross_reference(live_results, carved_results)

    # Counts
    flags  = [r for r in all_results if r["ip_status"] == "FLAG"]
    warns  = [r for r in all_results if r["ip_status"] == "WARN"]
    cleans = [r for r in all_results if r["ip_status"] == "CLEAN"]
    errors = [r for r in all_results if r["ip_status"] == "ERROR"]

    print(f"    Total analyzed: {len(all_results)}")
    print(f"    FLAG (IP):      {len(flags)}")
    print(f"    WARN:           {len(warns)}")
    print(f"    CLEAN:          {len(cleans)}")
    print(f"    UNKNOWN/ERROR:  {len(errors)}")

    if discrepancies:
        print(f"    DISCREPANCIES:  {len(discrepancies)} live/deleted metadata conflicts")

    output = {
        "analysis_timestamp": datetime.now(timezone.utc).isoformat(),
        "cutoff_year":        cutoff,
        "summary": {
            "total":        len(all_results),
            "flagged":      len(flags),
            "warned":       len(warns),
            "clean":        len(cleans),
            "errors":       len(errors),
            "discrepancies": len(discrepancies),
        },
        "results":       all_results,
        "discrepancies": discrepancies,
    }

    os.makedirs(os.path.dirname(os.path.abspath(args.output)), exist_ok=True)
    with open(args.output, "w") as f:
        json.dump(output, f, indent=2)

    print(f"[*] Results written: {args.output}")
    return output


if __name__ == "__main__":
    main()
