# Digital Forensic Framework for Verifying Intellectual Property Integrity

**COMP4500 Offensive Security — Phase III Implementation**
**Author:** Aiden Wesley | Wentworth Institute of Technology

---

## Overview

A fully automated forensic pipeline that audits digital design assets claimed to
be in the public domain for both legal compliance and security risks, implementing
every tool and workflow recommended by the course instructor.

### Tools Implemented

| Tool | Purpose | Module |
|---|---|---|
| Guymager | Bit-stream forensic imaging + cryptographic hashing | `acquire/` |
| SHA-256 / MD5 | Chain-of-custody integrity verification | `audit/` |
| Scalpel | File carving by header/footer byte signatures | `carve/` |
| MagicRescue | File carving by magic byte recipes | `carve/` |
| PDFiD | PDF embedded object threat detection | `scan/` |
| pdf-parser | Deep PDF content extraction and JS analysis | `scan/` |
| TSK — mmls | Partition layout detection | `timeline/` |
| TSK — fsstat | Filesystem type and statistics | `timeline/` |
| TSK — fls | Recursive file listing (body file format) | `timeline/` |
| TSK — mactime | MAC timeline reconstruction (CSV) | `timeline/` |
| TSK — istat | Per-inode metadata for flagged files | `timeline/` |
| Autopsy | GUI case creation + ingest module runner | `timeline/` |
| Python / Pillow | JPEG/TIFF EXIF metadata IP compliance | `analyze/` |
| Python (custom) | PNG tEXt/iTXt/zTXt chunk parser | `analyze/` |
| Bash automation | Full pipeline orchestration | `audit/` |

---

## Repository Structure

```
ip-forensic-framework/
├── acquire/
│   ├── create_test_environment.py   # Creates synthetic FAT32 disk image with evidence
│   └── acquire.sh                   # Guymager wrapper for real device imaging
├── audit/
│   └── audit.sh                     # Master pipeline orchestrator (runs all 8 modules)
├── carve/
│   ├── carve_files.sh               # Scalpel + MagicRescue deleted file recovery
│   └── magicrescue_recipes/         # Custom recipes (auto-generated at runtime)
├── scan/
│   └── scan_pdfs.sh                 # PDFiD + pdf-parser threat scanning
├── analyze/
│   └── analyze_metadata.py          # EXIF + PNG metadata IP compliance checker
├── timeline/
│   ├── tsk_timeline.sh              # TSK: mmls, fsstat, fls, mactime, istat
│   └── autopsy_case.py              # Autopsy case generator
├── report/
│   ├── generate_report.py           # Final JSON + text report aggregator
│   └── run_*/                       # Timestamped run output directories
├── test_assets/
│   ├── test_disk.dd                 # Synthetic disk image (created at runtime)
│   └── baseline_hashes.json         # SHA-256 + MD5 baseline (created at runtime)
└── README.md
```

---

## Setup

### Step 1 — Install Kali Linux in VMware

1. Download the **Kali Linux VMware image** (pre-built, fastest): https://www.kali.org/get-kali/#kali-virtual-machines
2. Unzip and open the `.vmx` file in VMware
3. Boot — default credentials: `kali / kali`
4. Open a terminal

### Step 2 — Install dependencies

All forensic tools are either pre-installed or in the Kali apt repository:

```bash
sudo apt update
sudo apt install -y \
    guymager \
    scalpel \
    magicrescue \
    sleuthkit \
    autopsy \
    python3-pip \
    dosfstools

pip install pillow piexif --break-system-packages
```

### Step 3 — Clone the repository

```bash
git clone https://github.com/aidenwesley/ip-forensic-framework.git
cd ip-forensic-framework
```

---

## Running the Full Pipeline

### Step 1 — Create the synthetic test disk image

```bash
sudo python3 acquire/create_test_environment.py
```

This creates a 64MB FAT32 disk image at `test_assets/test_disk.dd` containing:

**Live files (visible on filesystem):**
| File | EXIF / PNG Date | Expected Result |
|---|---|---|
| `clean_logo.jpg` | 1998 | ✅ CLEAN |
| `public_domain_art.jpg` | 1995 | ✅ CLEAN |
| `watermark_free.png` | 1999, GIMP 1.2 | ✅ CLEAN |
| `banner_design.jpg` | 2021 | 🚩 FLAG |
| `logo_v2.jpg` | 2018 | 🚩 FLAG |
| `graphic_asset.jpg` | 2023 | 🚩 FLAG |
| `icon_set.png` | 2022, Photoshop CC 2021 | 🚩 FLAG + WARN |
| `license_terms.pdf` | No JS objects | ✅ CLEAN |
| `design_brief.pdf` | `/JavaScript` + `/OpenAction` | 🚩 SUSPICIOUS |
| `asset_catalog.pdf` | `/AA` + `/JS` | 🚩 SUSPICIOUS |

**Deleted files (planted for carving recovery):**
| File | EXIF Date | Expected |
|---|---|---|
| `original_draft_v1.jpg` | 2019, Lightroom | 🚩 FLAG when recovered |
| `source_watermarked.jpg` | 2020, Capture One | 🚩 FLAG when recovered |
| `confidential_contract.pdf` | `/JavaScript` | 🚩 SUSPICIOUS when recovered |

### Step 2 — Run the full audit

```bash
sudo bash audit/audit.sh
```

This runs all 8 modules automatically and produces output in `report/run_YYYYMMDD_HHMMSS/`.

### Step 3 — View the report

```bash
cat report/run_*/audit_report.txt
```

Or to open the Autopsy case for visual timeline analysis:

```bash
sudo autopsy
# → Open Existing Case → navigate to report/run_*/autopsy_case/ → select .aut file
```

---

## Running Modules Individually

Each module can be run standalone:

```bash
# Verify image integrity against baseline
bash acquire/acquire.sh --verify test_assets/test_disk.dd

# Carve deleted files only
sudo bash carve/carve_files.sh \
    --image test_assets/test_disk.dd \
    --output /tmp/carved/

# Scan PDFs only
bash scan/scan_pdfs.sh \
    --dir /path/to/pdfs/ \
    --output /tmp/pdf_results/

# TSK timeline only
bash timeline/tsk_timeline.sh \
    --image test_assets/test_disk.dd \
    --output /tmp/timeline/

# Metadata analysis only
python3 analyze/analyze_metadata.py \
    --dir /path/to/images/ \
    --cutoff 2003

# Generate report from existing run
python3 report/generate_report.py \
    --run-dir report/run_YYYYMMDD_HHMMSS/
```

---

## Imaging a Real Device (Guymager)

To image real physical storage media instead of using the synthetic test image:

```bash
# List block devices to find your target
lsblk

# Acquire bit-stream image with Guymager (write-blocked)
sudo bash acquire/acquire.sh --device /dev/sdb --output evidence/

# Run audit against the acquired image
sudo bash audit/audit.sh --image evidence/evidence.dd --hashes evidence/hashes.json
```

Alternatively, use the Guymager GUI:
```bash
sudo guymager
```
Image the device to `evidence/evidence.dd`, then run:
```bash
sudo bash acquire/acquire.sh --verify evidence/evidence.dd
```

---

## Expected Output Structure

```
report/run_20260401_120000/
├── pipeline.log              Pipeline execution log (all modules)
├── integrity.json            SHA-256 + MD5 verification result
├── hashes.json               Baseline hashes copy
├── live_files/               Files extracted from mounted image
├── carved/
│   ├── scalpel/              Scalpel-carved files
│   ├── magicrescue/          MagicRescue-carved files
│   ├── combined/             Deduplicated union
│   ├── carving_report.json
│   ├── scalpel.log
│   └── magicrescue.log
├── pdf_scan/
│   ├── pdfid/                Raw PDFiD output per file
│   ├── pdfparser/            pdf-parser deep analysis per file
│   └── pdf_results.json
├── timeline/
│   ├── partition_layout.txt  mmls output
│   ├── fs_stats.txt          fsstat output
│   ├── bodyfile.txt          fls body file
│   ├── timeline.csv          Full mactime MAC timeline
│   ├── timeline_filtered.csv Design files only
│   ├── istat/                Per-inode metadata
│   └── tsk_report.json
├── autopsy_case/
│   ├── IP_Audit_*.aut        Autopsy case file
│   ├── case_manifest.json
│   └── AUTOPSY_MANUAL_STEPS.txt
├── metadata_results.json     EXIF + PNG IP compliance results
├── final_report.json         Complete machine-readable audit data
└── audit_report.txt          Formatted human-readable report
```

---

## Ethical Notice

All experiments were conducted in a controlled environment using synthetic test data.
No real-world systems, users, or data were affected. All tools were used in accordance
with COMP4500 course ethical guidelines and responsible disclosure practices.
