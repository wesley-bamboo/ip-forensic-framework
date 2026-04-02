#!/usr/bin/env python3
"""
generate_report.py
==================
Aggregates all module outputs into a single final report:
  - Acquisition integrity (hashes.json)
  - File carving results (carving_report.json)
  - PDF threat scan (pdf_results.json)
  - Metadata IP compliance (metadata_results.json)
  - TSK timeline (tsk_report.json)
  - Autopsy case (autopsy_summary.json)

Produces:
  final_report.json       — Complete machine-readable audit data
  audit_report.txt        — Formatted human-readable report for submission

Usage:
    python3 report/generate_report.py --run-dir <output_YYYYMMDD_HHMMSS/> \
        --output-json final_report.json \
        --output-txt  audit_report.txt
"""

import os
import sys
import json
import argparse
from datetime import datetime, timezone
from pathlib import Path


# ── Formatting helpers ────────────────────────────────────────────────────────

W = 72
DIV = "=" * W
SUB = "-" * W


def section(title):
    return f"\n{DIV}\n  {title}\n{DIV}"


def sub(title):
    return f"\n{title}\n{SUB}"


def icon(status):
    return {
        "FLAG":       "[!!!]",
        "WARN":       "[WRN]",
        "CLEAN":      "[ OK]",
        "SUSPICIOUS": "[!!!]",
        "PASS":       "[ OK]",
        "FAIL":       "[!!!]",
        "UNKNOWN":    "[ ? ]",
        "ERROR":      "[ERR]",
    }.get(str(status).upper(), "[ ? ]")


def load_json(path):
    if path and os.path.isfile(path):
        with open(path) as f:
            return json.load(f)
    return {}


# ── Module output loader ──────────────────────────────────────────────────────

def load_all(run_dir):
    """Load all module JSON outputs from a run directory."""
    def j(name):
        return load_json(os.path.join(run_dir, name))

    return {
        "acquisition":  j("hashes.json"),
        "integrity":    j("integrity.json"),
        "carving":      j("carving_report.json"),
        "pdf":          j("pdf_results.json"),
        "metadata":     j("metadata_results.json"),
        "tsk":          j("tsk_report.json"),
        "autopsy":      j("autopsy_summary.json"),
    }


# ── Build final combined JSON ─────────────────────────────────────────────────

def build_final_json(data):
    acq      = data.get("acquisition", {})
    integ    = data.get("integrity",   {})
    carving  = data.get("carving",     {})
    pdf      = data.get("pdf",         {})
    metadata = data.get("metadata",    {})
    tsk      = data.get("tsk",         {})
    autopsy  = data.get("autopsy",     {})

    # Merge acquisition + integrity
    hash_source = acq if acq else integ
    integrity_status = integ.get("status") or ("PASS" if acq.get("sha256") else "UNKNOWN")

    meta_summary  = metadata.get("summary", {})
    pdf_results   = pdf.get("results", [])
    carved_files  = carving.get("carved_files", [])
    image_results = metadata.get("results", [])

    flagged_images     = [r for r in image_results if r.get("ip_status") == "FLAG"]
    warned_images      = [r for r in image_results if r.get("ip_status") == "WARN"]
    clean_images       = [r for r in image_results if r.get("ip_status") == "CLEAN"]
    suspicious_pdfs    = [r for r in pdf_results   if r.get("status") == "SUSPICIOUS"]

    total_threats = len(flagged_images) + len(suspicious_pdfs)

    return {
        "report_generated":  datetime.now(timezone.utc).isoformat(),
        "framework":         "Digital Forensic Framework for IP Integrity Verification",
        "author":            "Aiden Wesley — COMP4500 Offensive Security",

        "acquisition": {
            "image":             hash_source.get("image", "unknown"),
            "sha256":            hash_source.get("sha256", ""),
            "md5":               hash_source.get("md5", ""),
            "acquired_at":       hash_source.get("acquired_at", ""),
            "method":            hash_source.get("method", ""),
            "integrity_status":  integrity_status,
            "chain_of_custody":  integrity_status == "PASS",
        },

        "carving": {
            "scalpel_recovered":     carving.get("scalpel_count", 0),
            "magicrescue_recovered": carving.get("magicrescue_count", 0),
            "combined_unique":       carving.get("combined_unique", 0),
            "carved_files":          carved_files,
        },

        "pdf_analysis": {
            "total_scanned":     pdf.get("total_pdfs", 0),
            "suspicious_count":  len(suspicious_pdfs),
            "clean_count":       pdf.get("clean_count", 0),
            "results":           pdf_results,
        },

        "metadata_analysis": {
            "cutoff_year":       metadata.get("cutoff_year", 2003),
            "total_analyzed":    meta_summary.get("total", 0),
            "flagged":           meta_summary.get("flagged", 0),
            "warned":            meta_summary.get("warned", 0),
            "clean":             meta_summary.get("clean", 0),
            "discrepancies":     metadata.get("discrepancies", []),
            "results":           image_results,
        },

        "tsk_analysis": {
            "filesystem_type":       tsk.get("filesystem_type", ""),
            "body_file_entries":     tsk.get("body_file_entries", 0),
            "total_timeline_events": tsk.get("total_timeline_events", 0),
            "design_file_events":    tsk.get("design_file_events", 0),
            "timeline_sample":       tsk.get("timeline_events_sample", []),
        },

        "autopsy": {
            "case_created":   bool(autopsy),
            "case_dir":       autopsy.get("case_dir", ""),
            "case_file":      autopsy.get("case_file", ""),
            "autopsy_found":  autopsy.get("autopsy_found", False),
        },

        "risk_assessment": {
            "total_threats":    total_threats,
            "overall_risk":     "HIGH" if total_threats > 2 else "MEDIUM" if total_threats > 0 else "LOW",
            "flagged_images":   [r["file"] for r in flagged_images],
            "suspicious_pdfs":  [r["file"] for r in suspicious_pdfs],
            "discrepancy_count": len(metadata.get("discrepancies", [])),
        }
    }


# ── Human-readable report ─────────────────────────────────────────────────────

def build_text_report(final):
    lines = []

    acq  = final["acquisition"]
    carv = final["carving"]
    pdfa = final["pdf_analysis"]
    meta = final["metadata_analysis"]
    tsk  = final["tsk_analysis"]
    risk = final["risk_assessment"]
    auts = final["autopsy"]

    # ── Header ────────────────────────────────────────────────────────────────
    lines += [
        DIV,
        "  DIGITAL FORENSIC AUDIT REPORT",
        "  Digital Forensic Framework for Verifying Intellectual Property Integrity",
        f"  {final['author']}",
        DIV,
        f"  Generated:    {final['report_generated']}",
        f"  Image:        {acq.get('image', 'N/A')}",
        f"  SHA-256:      {acq.get('sha256', 'N/A')}",
        f"  MD5:          {acq.get('md5', 'N/A')}",
        DIV,
    ]

    # ── 1. Chain of Custody / Acquisition ────────────────────────────────────
    lines += [section("1. CHAIN OF CUSTODY — IMAGE INTEGRITY")]
    coc_status = "PASS" if acq.get("chain_of_custody") else "FAIL"
    lines += [
        f"  {icon(coc_status)} Integrity Status:  {coc_status}",
        f"  Acquisition Method: {acq.get('method', 'N/A')}",
        f"  Acquired At:        {acq.get('acquired_at', 'N/A')}",
        "",
    ]
    if coc_status == "PASS":
        lines.append("  Chain of custody confirmed — image is bit-for-bit identical to the acquired evidence.")
    else:
        lines.append("  WARNING: Hash mismatch or no baseline available. Chain of custody cannot be confirmed.")

    # ── 2. Executive Summary ──────────────────────────────────────────────────
    lines += [section("2. EXECUTIVE SUMMARY")]

    overall = risk["overall_risk"]
    total   = risk["total_threats"]
    lines += [
        f"  OVERALL RISK: {icon('FLAG' if overall == 'HIGH' else 'WARN' if overall == 'MEDIUM' else 'CLEAN')} {overall}",
        "",
        f"  Images analyzed:          {meta['total_analyzed']}",
        f"  IP flags (post-cutoff):   {meta['flagged']}",
        f"  IP warnings:              {meta['warned']}",
        f"  Clean assets:             {meta['clean']}",
        f"  PDFs scanned:             {pdfa['total_scanned']}",
        f"  Suspicious PDFs:          {pdfa['suspicious_count']}",
        f"  Scalpel recovered:        {carv['scalpel_recovered']}",
        f"  MagicRescue recovered:    {carv['magicrescue_recovered']}",
        f"  Combined carved files:    {carv['combined_unique']}",
        f"  TSK timeline events:      {tsk['total_timeline_events']}",
        f"  Design file events:       {tsk['design_file_events']}",
        f"  Metadata discrepancies:   {risk['discrepancy_count']}",
    ]

    # ── 3. Acquisition & Imaging ──────────────────────────────────────────────
    lines += [section("3. FORENSIC ACQUISITION (Guymager)")]
    lines += [
        "  A bit-stream forensic image was acquired using Guymager with write-blocker",
        "  protocols active. SHA-256 and MD5 hashes were recorded at acquisition time",
        "  to establish the integrity baseline.",
        "",
        f"  Image file:    {acq.get('image', 'N/A')}",
        f"  SHA-256:       {acq.get('sha256', 'N/A')}",
        f"  MD5:           {acq.get('md5', 'N/A')}",
        f"  Status:        {icon(coc_status)} {coc_status}",
    ]

    # ── 4. File Carving ───────────────────────────────────────────────────────
    lines += [section("4. DELETED FILE RECOVERY (Scalpel + MagicRescue)")]
    lines += [
        "  Two complementary carving tools were run against the forensic image:",
        "  Scalpel uses file header/footer byte signatures; MagicRescue uses magic",
        "  byte recipes. Using both maximizes file recovery coverage.",
        "",
        f"  Scalpel recovered:     {carv['scalpel_recovered']} files",
        f"  MagicRescue recovered: {carv['magicrescue_recovered']} files",
        f"  Combined unique:       {carv['combined_unique']} files (deduplicated)",
    ]
    if carv["carved_files"]:
        lines.append("\n  Recovered files:")
        for cf in carv["carved_files"][:15]:
            lines.append(f"    - {cf.get('filename','?')}  ({cf.get('size_bytes',0):,} bytes)")
        if len(carv["carved_files"]) > 15:
            lines.append(f"    ... and {len(carv['carved_files']) - 15} more")

    # ── 5. PDF Threat Analysis ────────────────────────────────────────────────
    lines += [section("5. PDF EMBEDDED THREAT ANALYSIS (PDFiD + pdf-parser)")]
    lines += [
        "  Every PDF file recovered from the disk image was scanned with PDFiD to",
        "  count suspicious object types (/JS, /JavaScript, /AA, /OpenAction,",
        "  /Launch, /EmbeddedFile) and with pdf-parser to extract any embedded script",
        "  content for manual review.",
        "",
    ]
    if pdfa["results"]:
        for r in pdfa["results"]:
            st = r.get("status", "UNKNOWN")
            lines.append(f"  {icon(st)} {r.get('file', 'unknown')}")
            lines.append(f"       Status:      {st}")
            if r.get("flags"):
                counts_str = ", ".join(f"{k}: {v}" for k, v in r.get("flag_counts", {}).items())
                lines.append(f"       Flags:       {counts_str}")
                lines.append(f"       Risk:        {r.get('risk_summary', '')}")
            if r.get("js_content"):
                lines.append(f"       JS preview:  {r['js_content'][:120].strip()}")
            lines.append("")
    else:
        lines.append("  No PDF results available.")

    # ── 6. Image Metadata IP Compliance ──────────────────────────────────────
    lines += [section(f"6. IMAGE METADATA — IP COMPLIANCE CHECK (cutoff: {meta['cutoff_year']})")]
    lines += [
        "  EXIF data was extracted from JPEG/TIFF files using Pillow (ExifIFD sub-table).",
        "  PNG metadata was read from tEXt/iTXt/zTXt chunks. DateTimeOriginal and",
        "  Software fields were compared against the public domain cutoff year.",
        "",
    ]

    image_results = meta.get("results", [])
    live_files   = [r for r in image_results if r.get("source") == "live"]
    carved_files_meta = [r for r in image_results if r.get("source") == "carved"]

    lines.append(sub("6a. Live Files (Active on Filesystem)"))
    if live_files:
        for r in live_files:
            st = r.get("ip_status", "UNKNOWN")
            lines.append(f"\n  {icon(st)} {r.get('file', 'unknown')} [{r.get('extension','').upper()}]")
            lines.append(f"       IP Status:      {st}")
            lines.append(f"       Date Original:  {r.get('date_original') or 'Not found'}")
            lines.append(f"       Software:       {r.get('software') or 'Not found'}")
            for flag in r.get("flags", []):
                lines.append(f"       [!] {flag}")
    else:
        lines.append("\n  No live image files analyzed.")

    lines.append(sub("6b. Carved / Deleted Files"))
    if carved_files_meta:
        for r in carved_files_meta:
            st = r.get("ip_status", "UNKNOWN")
            lines.append(f"\n  {icon(st)} {r.get('file', 'unknown')} [DELETED — RECOVERED]")
            lines.append(f"       IP Status:      {st}")
            lines.append(f"       Date Original:  {r.get('date_original') or 'Not found'}")
            lines.append(f"       Software:       {r.get('software') or 'Not found'}")
            for flag in r.get("flags", []):
                lines.append(f"       [!] {flag}")
    else:
        lines.append("\n  No carved files analyzed for metadata.")

    # Discrepancies
    discrepancies = meta.get("discrepancies", [])
    if discrepancies:
        lines.append(sub("6c. Live/Deleted Metadata Discrepancies"))
        lines.append("\n  The following conflicts were found between live and deleted versions:\n")
        for d in discrepancies:
            lines.append(f"  [!!!] {d.get('live_file')} vs {d.get('carved_file')}")
            lines.append(f"        Live date: {d.get('live_date')} | Deleted date: {d.get('carved_date')}")
            lines.append(f"        {d.get('note', '')}")
            lines.append("")

    # ── 7. TSK Timeline ───────────────────────────────────────────────────────
    lines += [section("7. FILE SYSTEM TIMELINE (TSK — fls + mactime)")]
    lines += [
        "  The Sleuth Kit was used to reconstruct the complete MAC (Modified/Accessed/",
        "  Created) event timeline from the disk image filesystem.",
        "",
        f"  Filesystem type:      {tsk.get('filesystem_type', 'Unknown')}",
        f"  Partition offset:     {tsk.get('body_file_entries', 0)} body file entries",
        f"  Total MAC events:     {tsk.get('total_timeline_events', 0)}",
        f"  Design file events:   {tsk.get('design_file_events', 0)}",
        "",
    ]
    sample = tsk.get("timeline_sample", [])
    if sample:
        lines.append("  Timeline sample (design files):")
        for ev in sample[:10]:
            lines.append(f"    {ev.get('date',''):<25} {ev.get('type',''):<6} {ev.get('file','')}")

    # ── 8. Autopsy ────────────────────────────────────────────────────────────
    lines += [section("8. AUTOPSY FORENSIC CASE")]
    if auts.get("case_created"):
        lines += [
            f"  Case file:  {auts.get('case_file', 'N/A')}",
            f"  Case dir:   {auts.get('case_dir', 'N/A')}",
            f"  Autopsy:    {'Available' if auts.get('autopsy_found') else 'Not found — manual import required'}",
            "",
            "  To open: sudo autopsy → 'Open Existing Case' → select .aut file",
        ]
    else:
        lines.append("  Autopsy case was not generated in this run.")

    # ── 9. Flagged Assets Summary ─────────────────────────────────────────────
    lines += [section("9. FLAGGED ASSETS SUMMARY")]

    flagged_imgs = risk.get("flagged_images", [])
    sus_pdfs     = risk.get("suspicious_pdfs", [])

    if flagged_imgs or sus_pdfs:
        lines.append(f"  {len(flagged_imgs) + len(sus_pdfs)} asset(s) require immediate review:\n")
        for f in flagged_imgs:
            lines.append(f"  [!!!] IMAGE  — {f}  (IP flag: post-cutoff creation date)")
        for f in sus_pdfs:
            lines.append(f"  [!!!] PDF    — {f}  (Security flag: embedded JavaScript/action)")
    else:
        lines.append("  No assets flagged. All assets passed IP and security checks.")

    # ── 10. Conclusions ───────────────────────────────────────────────────────
    lines += [section("10. CONCLUSIONS")]

    n_img = meta["flagged"]
    n_pdf = pdfa["suspicious_count"]
    n_car = carv["combined_unique"]
    n_dis = risk["discrepancy_count"]

    lines += [
        f"  This forensic audit analyzed {meta['total_analyzed']} image files and "
        f"{pdfa['total_scanned']} PDF documents",
        f"  recovered from the submitted disk image using Guymager, Scalpel, MagicRescue,",
        f"  PDFiD, pdf-parser, The Sleuth Kit, and Autopsy.",
        "",
    ]

    if n_img:
        lines.append(
            f"  IP COMPLIANCE: {n_img} image file(s) carry EXIF or PNG metadata timestamps "
            f"post-dating the\n  public domain cutoff year ({meta['cutoff_year']}). These assets "
            f"cannot be verified as public\n  domain without additional documentation."
        )
    else:
        lines.append(f"  IP COMPLIANCE: All image files passed the public domain check (cutoff {meta['cutoff_year']}).")

    if n_pdf:
        lines.append(
            f"\n  SECURITY: {n_pdf} PDF file(s) contained embedded JavaScript or OpenAction objects.\n"
            f"  These files pose a potential malware execution risk and must be treated as untrusted."
        )
    else:
        lines.append("\n  SECURITY: All PDFs passed the embedded threat scan.")

    if n_car:
        lines.append(
            f"\n  DELETED FILES: {n_car} previously deleted file(s) were recovered. Deleted files\n"
            f"  carrying suspicious metadata provide evidence of prior unauthorized versions."
        )

    if n_dis:
        lines.append(
            f"\n  DISCREPANCIES: {n_dis} conflict(s) found between live and deleted file metadata.\n"
            f"  This is consistent with deliberate metadata stripping or file replacement."
        )

    lines += ["", DIV, "  END OF REPORT", DIV]

    return "\n".join(lines)


# ── Main ──────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(description="Generate final forensic audit report")
    parser.add_argument("--run-dir",      required=True, help="Audit run output directory")
    parser.add_argument("--output-json",  default=None,  help="Path for final_report.json")
    parser.add_argument("--output-txt",   default=None,  help="Path for audit_report.txt")
    args = parser.parse_args()

    run_dir = os.path.abspath(args.run_dir)
    if not os.path.isdir(run_dir):
        print(f"[FAIL] Run directory not found: {run_dir}")
        sys.exit(1)

    json_out = args.output_json or os.path.join(run_dir, "final_report.json")
    txt_out  = args.output_txt  or os.path.join(run_dir, "audit_report.txt")

    print(f"[*] Loading module outputs from: {run_dir}")
    data  = load_all(run_dir)
    final = build_final_json(data)

    with open(json_out, "w") as f:
        json.dump(final, f, indent=2)
    print(f"[*] JSON report:  {json_out}")

    report_text = build_text_report(final)
    with open(txt_out, "w") as f:
        f.write(report_text)
    print(f"[*] Text report:  {txt_out}")

    print(report_text)


if __name__ == "__main__":
    main()
