# APMX64 Analyser

**APMX64 Analyser** is a Python-based toolkit for extracting, reverse-engineering, and querying [Rohitab API Monitor](http://www.rohitab.com/apimonitor) `.apmx64` capture files without replying on the GUI.

The tools allow you to bypass the monolithic, often slow API Monitor UI when dealing with massive multi-gigabyte captures. It decodes the internal binary structures, joins them with fast CSV-based index tables, and provides a powerful cross-capture querying workflow tailored for heavy reverse engineering, protocol analysis, and debugging tasks.

## Features

- **Binary Extraction (`extract.py`)**: Reconstructs internal tree arrays directly from the proprietary `.apmx64` ZIP boundaries (which contains raw memory buffers and unparsed call-stack offset tables).
- **Mapping Synthesis (`build_mapping.py`)**: Resolves internal `funcID` tree identifiers by matching and coalescing overlapping hooks exposed via API Monitor CSV exports.
- **Cross-package Queries (`query.py`)**: A single CLI to search API traces across multiple sessions. Filter globally by row ID, API function name, time boundaries, call category, or executed DLL module.
- **Deep Decode (`decode_binary.py`)**: For records holding buffers unrepresented in the CSV (e.g. `DeviceIoControl` structs), reads the internal raw memory dumps and restores string layouts and nested structures straight from hex.

---

## 🚀 Quick Start (One-step Setup)

We recommend using the newly introduced `init_package.py` wizard, which automatically handles all the extraction, setup, and mapping. 

To create a new workspace package called `v2_stylus_capture`:
1. Use **API Monitor** to drop your session: `File -> Save As -> v2_stylus_capture.apmx64`
2. Export your session context: `Select All -> File -> Export -> CSV (v2_stylus_capture.csv)`
3. Run the toolkit:

```bash
python scripts/init_package.py --apmx64 "C:\Temp\v2_stylus_capture.apmx64" --csv "C:\Temp\v2_stylus_capture.csv"
```

*This will construct a fully initialized package at `data/v2_stylus_capture/` holding all extracted traces and JSON mapping files.*

---

## 🔍 Querying the Data

Once initialized, querying your data is instantaneous and runs straight from the command line structure.

### Search within a Specific Session

Use the `--package` (or `-p`) parameter to target a unique workspace context. **All rows are 1-based** matching the API Monitor UI.

```bash
# Get details for a specific function call by Row Number
python scripts/query.py -p v2_stylus_capture --row 1576

# Find all HID Input reads inside your trace
python scripts/query.py -p v2_stylus_capture --api ReadFile --args-contain "HID"

# Summarize and output failing functions
python scripts/query.py -p v2_stylus_capture --error-only --stats

# Output into machine-readable JSON format
python scripts/query.py -p v2_stylus_capture --row 15 --format json
```

### Global Cross-Package Searching

If you have multiple captures loaded (e.g., `baseline_trace` and `failure_trace`), just **omit** the `--package` parameter. The script will automatically index across all packages allowing you to find anomalies over disparate tests.

```bash
# Query across ALL packages for DeviceIoControl
python scripts/query.py --api DeviceIoControl
```

### Deep Hex Decoding

If the API arguments exported into the CSV were truncated, you can query the underlying binary buffer arrays.

```bash
# Decodes the memory dump for Row 1576 directly out of the extracted process tree
python scripts/decode_binary.py -p v2_stylus_capture --row 1576
```

---

## 📂 Architecture and Layout

```
apmx64-analyser/
├── README.md                     # You're looking at it
├── SKILL.md                      # Detailed reference guide
├── scripts/                      
│   ├── init_package.py           # Single-stage ingestion
│   ├── extract.py                # Binary unzip parser
│   ├── build_mapping.py          # funcID matching algorithm
│   ├── query.py                  # Analytical search engine
│   └── decode_binary.py          # Buffer/Hex deep-inspector
└── data/                         # Created workspaces
    ├── cache_v1/                 # Example Workspace A
    └── cache_v2/                 # Example Workspace B
```

## .apmx64 Underlying Concepts (Reverse Enumerated)

API Monitor files are standard uncompressed Zip caches wrapped with `.apmx64`. 
- `process/N/data`: Concatenated binary call records storing runtime parameters
- `process/N/calls`: Fixed array of `u64` absolute offsets pointing into the `data` heap 
- `definitions`: A binary tree node structure identifying APIs
- `monitoring.txt`: UTF-16LE log handling process loading bases
