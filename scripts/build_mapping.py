#!/usr/bin/env python3
"""
build_mapping.py — Build funcID-to-API name mapping by joining CSV export with binary data.

Usage:
    python build_mapping.py --csv <csv_file> --extracted <extracted_dir> [--output <json_file>]

The CSV provides: row# -> API name
The binary provides: row# -> funcID
Join produces: funcID -> API name (saved as JSON)
"""
import struct
import csv
import sys
import os
import re
import json
import argparse
from collections import defaultdict


def build_mapping(csv_path, extracted_dir, output_path=None):
    """Build funcID -> API mapping from CSV + binary data."""

    # 1. Parse CSV
    print(f'Parsing CSV: {csv_path}')
    row_to_api = {}

    with open(csv_path, 'r', encoding='utf-8-sig') as f:
        sample = f.read(4096)
        f.seek(0)
        delimiter = '\t' if '\t' in sample else ','

        reader = csv.reader(f, delimiter=delimiter)
        header = next(reader, None)
        if not header:
            print('Error: empty CSV', file=sys.stderr)
            return None

        col_names = [h.strip().lstrip('#').strip() for h in header]

        # Find columns
        row_col = 0
        api_col = None
        module_col = None

        for i, col in enumerate(col_names):
            if col.upper() == 'API':
                api_col = i
            elif col.upper() == 'MODULE':
                module_col = i

        if api_col is None:
            print(f'Error: no "API" column. Headers: {col_names}', file=sys.stderr)
            return None

        for row in reader:
            if len(row) <= api_col:
                continue

            try:
                row_num = int(row[row_col].strip())
            except (ValueError, IndexError):
                continue

            api_str = row[api_col].strip()
            m = re.match(r'(\w+)\s*\(', api_str)
            api_name = m.group(1) if m else api_str.split('(')[0].strip()
            module = row[module_col].strip() if module_col and len(row) > module_col else ''

            row_to_api[row_num] = {'api': api_name, 'module': module}

    print(f'  {len(row_to_api)} rows from CSV')

    # 2. Read binary
    calls_path = os.path.join(extracted_dir, 'process', '0', 'calls')
    data_path = os.path.join(extracted_dir, 'process', '0', 'data')

    with open(calls_path, 'rb') as f:
        calls = f.read()
    with open(data_path, 'rb') as f:
        data = f.read()

    n = len(calls) // 8
    offsets = [struct.unpack_from('<Q', calls, i * 8)[0] for i in range(n)]

    row_to_fid = {}
    for i in range(n):
        fid = struct.unpack_from('<I', data, offsets[i] + 16)[0]
        row_to_fid[i + 1] = fid

    print(f'  {n} binary records')

    # 3. Join
    fid_to_api = {}
    fid_counts = defaultdict(int)
    fid_modules = defaultdict(set)
    conflicts = []

    for row_num in sorted(row_to_api.keys()):
        if row_num not in row_to_fid:
            continue

        fid = row_to_fid[row_num]
        api_name = row_to_api[row_num]['api']
        module = row_to_api[row_num]['module']

        fid_counts[fid] += 1
        fid_modules[fid].add(module)

        if fid not in fid_to_api:
            fid_to_api[fid] = api_name
        elif fid_to_api[fid] != api_name:
            conflicts.append((fid, fid_to_api[fid], api_name, row_num))

    # Report
    print(f'\n=== Mapping Results ===')
    print(f'{"funcID":<10} {"API":<30} {"Calls":<8} {"Module(s)"}')
    print('-' * 75)

    for fid in sorted(fid_to_api.keys()):
        api = fid_to_api[fid]
        count = fid_counts[fid]
        modules = ', '.join(sorted(fid_modules[fid]))
        print(f'0x{fid:04x}     {api:<30} {count:<8} {modules}')

    if conflicts:
        print(f'\nWARNINGS: {len(conflicts)} funcID conflicts:')
        for fid, api1, api2, row in conflicts:
            print(f'  0x{fid:04x}: "{api1}" vs "{api2}" at row {row}')

    # 4. Save
    mapping = {}
    for fid in sorted(fid_to_api.keys()):
        mapping[f'0x{fid:04x}'] = {
            'api': fid_to_api[fid],
            'count': fid_counts[fid],
            'modules': sorted(fid_modules[fid]),
        }

    out_path = output_path or os.path.join(os.path.dirname(csv_path), 'funcid_mapping.json')
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump(mapping, f, indent=2, ensure_ascii=False)
    print(f'\nSaved to: {out_path}')

    # 5. Also print Python dict
    print('\n# Python dict for embedding:')
    print('FUNC_ID_TO_API = {')
    for fid in sorted(fid_to_api.keys()):
        api = fid_to_api[fid]
        count = fid_counts[fid]
        print(f"    0x{fid:04x}: '{api}',{' ' * max(1, 28 - len(api))}# {count} calls")
    print('}')

    return fid_to_api


def main():
    parser = argparse.ArgumentParser(
        description='Build funcID-to-API mapping from CSV export + binary data')
    parser.add_argument('--csv', help='API Monitor CSV export file')
    parser.add_argument('--extracted', help='Extracted .apmx64 directory')
    parser.add_argument('--output', help='Output JSON path (default: beside CSV)')
    parser.add_argument('--package', '-p', help='Use a specific package directory (data/<package>)')

    args = parser.parse_args()

    if args.package:
        skill_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pkg_dir = os.path.join(skill_dir, 'data', args.package)
        
        if not args.csv:
            if not os.path.isdir(pkg_dir):
                print(f"Error: Package directory not found at {pkg_dir}", file=sys.stderr)
                sys.exit(1)
            csv_files = [f for f in os.listdir(pkg_dir) if f.lower().endswith('.csv')]
            if not csv_files:
                print(f"Error: No .csv file found in package {args.package}", file=sys.stderr)
                sys.exit(1)
            args.csv = os.path.join(pkg_dir, csv_files[0])
            
        if not args.extracted:
            args.extracted = os.path.join(pkg_dir, 'extracted')
            
        if not args.output:
            args.output = os.path.join(pkg_dir, 'funcid_mapping.json')

    if not args.csv or not args.extracted:
        parser.print_help()
        sys.exit(1)

    build_mapping(args.csv, args.extracted, args.output)


if __name__ == '__main__':
    main()
