#!/usr/bin/env python3
"""
extract.py — Extract and prepare .apmx64 capture files for analysis.

An .apmx64 file is a ZIP archive containing:
  - process/N/data    — Binary call records
  - process/N/calls   — u64 offset array into data
  - process/N/info    — Module/function metadata
  - definitions       — Compiled API definition tree
  - log/monitoring.txt — Module load log (UTF-16LE)

Usage:
    python extract.py --input capture.apmx64 --output-dir <skill_dir>/data/extracted

After extraction, use:
    - query.py        for CSV-based cross-referencing
    - decode_binary.py for buffer/hex extraction
    - build_mapping.py to join CSV + binary for funcID mapping
"""
import os
import sys
import struct
import zipfile
import argparse
import json


def extract_apmx64(input_path, output_dir):
    """Extract .apmx64 ZIP archive to output directory."""
    if not os.path.exists(input_path):
        print(f'Error: file not found: {input_path}', file=sys.stderr)
        return False

    print(f'Extracting: {input_path}')
    print(f'Target:     {output_dir}')

    os.makedirs(output_dir, exist_ok=True)

    try:
        with zipfile.ZipFile(input_path, 'r') as zf:
            members = zf.namelist()
            print(f'Archive contains {len(members)} entries:')

            for m in sorted(members):
                info = zf.getinfo(m)
                size = info.file_size
                print(f'  {m:<50s} {size:>10,d} B')

            zf.extractall(output_dir)

    except zipfile.BadZipFile:
        print(f'Error: {input_path} is not a valid ZIP/apmx64 file', file=sys.stderr)
        return False

    # Validate extracted structure
    print(f'\nValidating extracted structure...')
    ok = True

    # Find process directories
    process_dirs = []
    process_base = os.path.join(output_dir, 'process')
    if os.path.isdir(process_base):
        for d in sorted(os.listdir(process_base)):
            pdir = os.path.join(process_base, d)
            if os.path.isdir(pdir):
                process_dirs.append((d, pdir))

    if not process_dirs:
        print('  WARNING: no process/ directories found', file=sys.stderr)
        ok = False
    else:
        for pid, pdir in process_dirs:
            data_path = os.path.join(pdir, 'data')
            calls_path = os.path.join(pdir, 'calls')

            has_data = os.path.exists(data_path)
            has_calls = os.path.exists(calls_path)

            if has_data and has_calls:
                data_size = os.path.getsize(data_path)
                calls_size = os.path.getsize(calls_path)
                n_records = calls_size // 8
                print(f'  process/{pid}: {n_records} records, '
                      f'data={data_size:,d}B, calls={calls_size:,d}B')
            else:
                missing = []
                if not has_data:
                    missing.append('data')
                if not has_calls:
                    missing.append('calls')
                print(f'  process/{pid}: MISSING {", ".join(missing)}')
                ok = False

    # Check definitions
    defs_path = os.path.join(output_dir, 'definitions')
    if os.path.exists(defs_path):
        print(f'  definitions: {os.path.getsize(defs_path):,d} B')
    else:
        print(f'  definitions: not found (funcID resolution will be limited)')

    # Check monitoring log
    log_path = os.path.join(output_dir, 'log', 'monitoring.txt')
    if os.path.exists(log_path):
        print(f'  log/monitoring.txt: {os.path.getsize(log_path):,d} B')
    else:
        print(f'  log/monitoring.txt: not found (module resolution will be limited)')

    if ok:
        print(f'\nExtraction successful!')
    else:
        print(f'\nExtraction completed with warnings.')

    return ok


def summarize(output_dir):
    """Print a summary of the extracted capture data."""
    process_base = os.path.join(output_dir, 'process')
    if not os.path.isdir(process_base):
        print('No process data found.', file=sys.stderr)
        return

    for pid in sorted(os.listdir(process_base)):
        pdir = os.path.join(process_base, pid)
        if not os.path.isdir(pdir):
            continue

        calls_path = os.path.join(pdir, 'calls')
        data_path = os.path.join(pdir, 'data')

        if not (os.path.exists(calls_path) and os.path.exists(data_path)):
            continue

        with open(calls_path, 'rb') as f:
            calls = f.read()
        with open(data_path, 'rb') as f:
            data = f.read()

        n = len(calls) // 8
        offsets = [struct.unpack_from('<Q', calls, i * 8)[0] for i in range(n)]

        # Collect funcID statistics
        from collections import Counter
        fid_counts = Counter()
        timestamps = []

        for i in range(n):
            rs = offsets[i]
            if rs + 0x50 > len(data):
                continue

            fid = struct.unpack_from('<I', data, rs + 16)[0]
            fid_counts[fid] += 1

            ft = struct.unpack_from('<Q', data, rs + 0x48)[0]
            if ft > 0:
                timestamps.append(ft)

        # Time range
        time_range = ''
        if timestamps:
            from datetime import datetime, timedelta, timezone
            def ft_to_dt(ft):
                try:
                    ts = (ft - 116444736000000000) / 10_000_000
                    return datetime.fromtimestamp(ts, tz=timezone(timedelta(hours=8)))
                except:
                    return None

            t_start = ft_to_dt(min(timestamps))
            t_end = ft_to_dt(max(timestamps))
            if t_start and t_end:
                duration = (t_end - t_start).total_seconds()
                time_range = f'{t_start.strftime("%H:%M:%S")} - {t_end.strftime("%H:%M:%S")} ({duration:.1f}s)'

        print(f'\n=== Process {pid} Summary ===')
        print(f'Total records: {n}')
        print(f'Data size:     {len(data):,d} bytes')
        print(f'Time range:    {time_range}')
        print(f'Unique funcIDs: {len(fid_counts)}')
        print(f'\nfuncID distribution:')
        for fid, count in fid_counts.most_common():
            pct = count / n * 100
            print(f'  0x{fid:04x}: {count:5d} calls ({pct:5.1f}%)')

    # Check for monitoring log modules
    log_path = os.path.join(output_dir, 'log', 'monitoring.txt')
    if os.path.exists(log_path):
        import re
        with open(log_path, 'rb') as f:
            text = f.read().decode('utf-16-le', errors='replace')

        modules = set()
        for line in text.split('\n'):
            m = re.search(r'Module Loaded:\s+(.+?)\s+\(Base=', line)
            if m:
                path = m.group(1).strip()
                modules.add(os.path.basename(path))

        if modules:
            print(f'\nLoaded modules ({len(modules)}):')
            for mod in sorted(modules):
                print(f'  {mod}')


def main():
    parser = argparse.ArgumentParser(
        description='Extract and prepare .apmx64 capture files for analysis')
    parser.add_argument('--input', '-i',
                        help='Path to .apmx64 file to extract')
    parser.add_argument('--output-dir', '-o',
                        help='Output directory for extracted data '
                             '(default: <skill_dir>/data/<package>/extracted or <skill_dir>/data/extracted)')
    parser.add_argument('--summarize', '-s',
                        help='Summarize already-extracted data at this path')
    parser.add_argument('--package', '-p',
                        help='Use a specific package directory (data/<package>)')

    args = parser.parse_args()

    if args.summarize:
        summarize(args.summarize)
    elif args.input or args.package:
        skill_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        
        # If input not provided but package is, auto-find the .apmx64 file
        if not args.input and args.package:
            pkg_dir = os.path.join(skill_dir, 'data', args.package)
            if not os.path.isdir(pkg_dir):
                print(f"Error: Package directory not found at {pkg_dir}", file=sys.stderr)
                sys.exit(1)
            
            apmx_files = [f for f in os.listdir(pkg_dir) if f.lower().endswith('.apmx64')]
            if not apmx_files:
                print(f"Error: No .apmx64 file found in package {args.package}", file=sys.stderr)
                sys.exit(1)
            args.input = os.path.join(pkg_dir, apmx_files[0])

        if not args.output_dir:
            if args.package:
                args.output_dir = os.path.join(skill_dir, 'data', args.package, 'extracted')
            else:
                args.output_dir = os.path.join(skill_dir, 'data', 'extracted')

        extract_apmx64(args.input, args.output_dir)
        summarize(args.output_dir)
    else:
        parser.print_help()
        sys.exit(1)


if __name__ == '__main__':
    main()
