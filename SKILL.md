---
name: apmx64-analyser
description: Parse and cross-reference Rohitab API Monitor .apmx64 capture files. Query API calls by row number, function name, time, module, and parameters. Supports CSV import and binary record extraction.
risk: low
source: custom
date_added: '2026-04-08'
---

## Use this skill when

- Parsing `.apmx64` API Monitor capture files
- Cross-referencing API call records (by row, API name, time, module, etc.)
- Extracting buffer/hex data from capture records
- Building funcID-to-API mappings from CSV exports
- Analyzing Windows API call sequences for reverse engineering

## Do not use this skill when

- Working with non-API-Monitor capture formats
- The task has nothing to do with API call analysis

## Prerequisites

The user provides 2 inputs:

1. **`.apmx64` dump file** (required) — The raw capture from API Monitor
2. **CSV export** (required) — Exported from API Monitor (Select All → File → Export → CSV)

All user-provided files go into `<skill_dir>/data/`. The extraction script handles the rest.

## Setup Workflow

The skill now supports **multi-package** workflows, keeping each capture organized in its own folder.

### One-Step Initialization (Recommended)

To set up a new capture for analysis, use the `init_package.py` script. You just need to provide the `.apmx64` capture file and the `.csv` export file:

```bash
python <skill_dir>/scripts/init_package.py --apmx64 "C:\path\to\capture.apmx64" --csv "C:\path\to\my_trace.csv"
```

This automated script will:
1. Create a new package directory under `data/` named after the CSV file (e.g. `data/my_trace/`).
2. Copy the `.apmx64` and `.csv` files into this directory.
3. Extract the binary structures using `extract.py`.
4. Build the function mapping JSON using `build_mapping.py`.

### Manual Initialization (Advanced)

If you prefer to initialize components separately:
1. **Extract**: `python <skill_dir>/scripts/extract.py --package my_trace`
2. **Map**: `python <skill_dir>/scripts/build_mapping.py --package my_trace`

## Query Commands

### CSV-based queries (primary method)

> **All row numbers are 1-based**, matching the API Monitor UI's `#` column exactly.
> Row 1 = the first API call in the capture.

Use the `--package <name>` argument to search within a specific capture, or omit it to naturally search **across all loaded packages** at once.

```bash
# Search by row number within a package
python <skill_dir>/scripts/query.py --package my_trace --row 1576

# Search across ALL packages for a specific API
python <skill_dir>/scripts/query.py --api DeviceIoControl

# Search by module
python <skill_dir>/scripts/query.py --package my_trace --module SpiModule.x64.dll

# Combined filters
python <skill_dir>/scripts/query.py --package my_trace --api WriteFile --module THP_Service.dll --limit 10

# Statistics overview 
python <skill_dir>/scripts/query.py --package my_trace --stats

# Output as JSON
python <skill_dir>/scripts/query.py --package my_trace --row 15 --format json
```

### Binary record decoding (for buffer/hex/callstack not in CSV)

```bash
# Decode a specific row
python <skill_dir>/scripts/decode_binary.py --package my_trace --row 1576

# Decode a range of rows
python <skill_dir>/scripts/decode_binary.py --package my_trace --range 100-200

# Decode all to file
python <skill_dir>/scripts/decode_binary.py --package my_trace --output decoded.json
```

### Capture file summary

```bash
# Summary of extracted data
python <skill_dir>/scripts/extract.py --summarize <skill_dir>/data/my_trace/extracted
```

## File Layout

```
<skill_dir>/
├── SKILL.md                      # This file
├── scripts/
│   ├── init_package.py           # 1-step extraction and setup
│   ├── extract.py                # Extract .apmx64 ZIP
│   ├── query.py                  # CSV cross-reference queries
│   ├── decode_binary.py          # Binary record decoder
│   └── build_mapping.py          # CSV + binary → funcid_mapping.json
├── data/                         # Captured workspaces
│   ├── trace_1/                  # Specific package folder
│   │   ├── trace_1.csv           
│   │   ├── capture.apmx64        
│   │   ├── funcid_mapping.json   
│   │   └── extracted/            # Extracted binary
│   └── trace_2/
```

## Key Concepts

### .apmx64 Format (Reverse-Engineered)

`.apmx64` files are **ZIP archives**. The `extract.py` script handles unzipping.

- `process/N/calls` — Array of u64 file offsets into the data blob
- `process/N/data` — Concatenated binary call records
- `process/N/info` — Module/function metadata (funcID entries + DLL paths)
- `definitions` — Compiled API definition binary tree (from XML)
- `log/monitoring.txt` — UTF-16LE log of module loads with base addresses

### Binary Record Layout

```
+0x00: u8[4]   flags
+0x04: u32     param_type (always 3 for normal calls)
+0x08: u32     sequential call index (0-based internally)
+0x0C: u32     parent call ID (0xFFFFFFFF = no parent)
+0x10: u32     funcID (node ID in definitions tree)
+0x30: u64     calling module base address
+0x40: u64     calling return address
+0x48: u64     FILETIME timestamp (100ns since 1601-01-01)
+0x50+: ...    variable: param descriptors, param values, then call stack
```

### funcID Mapping

- `funcID` at record+0x10 references a node in the definitions binary tree
- **Multiple funcIDs can map to the same API** (e.g., different DLL hook points)
- The mapping is **capture-specific** — must be built per .apmx64 file
- Use `build_mapping.py` with a CSV export to auto-generate the mapping

### Parameter Descriptors

Param descriptor block starts at a variable offset (0x88-0xC0 in the record):
- First byte = param_count (1-15)
- Followed by per-param u16 offset/size descriptor pairs
- Parameter values follow immediately after (8-byte aligned)

## Output Format

All scripts support `--format text` (default, human-readable) and `--format json`.
JSON output includes all parsed fields for programmatic consumption.
