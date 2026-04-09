#!/usr/bin/env python3
"""
query.py — Cross-reference API Monitor captures by row, API name, time, module, etc.

Primary data source: CSV export from API Monitor.
Secondary: binary records for buffer/hex extraction.

All paths are relative to --data-dir (no hardcoded paths).
"""
import csv
import re
import sys
import os
import json
import argparse
from datetime import datetime


def parse_csv(csv_path, package_name=""):
    """Parse an API Monitor CSV export into a list of record dicts."""
    records = []

    with open(csv_path, 'r', encoding='utf-8-sig') as f:
        # Detect delimiter (tab or comma)
        sample = f.read(4096)
        f.seek(0)
        delimiter = '\t' if '\t' in sample else ','

        reader = csv.reader(f, delimiter=delimiter)
        header = next(reader, None)
        if header is None:
            return []

        # Normalize column names
        col_names = []
        for h in header:
            h = h.strip().lstrip('#').strip()
            col_names.append(h)

        for row in reader:
            if not row or not row[0].strip():
                continue

            rec = {}
            for i, val in enumerate(row):
                if i < len(col_names):
                    rec[col_names[i]] = val.strip()

            # Parse row number
            first_key = col_names[0]
            try:
                rec['_row'] = int(rec.get(first_key, rec.get('', '0')))
            except ValueError:
                continue

            # Parse API name from "FuncName ( args )"
            api_full = rec.get('API', '')
            m = re.match(r'(\w+)\s*\(', api_full)
            rec['_api_name'] = m.group(1) if m else api_full.split('(')[0].strip()

            # Parse arguments from "FuncName ( arg1, arg2, ... )"
            m2 = re.match(r'\w+\s*\(\s*(.*?)\s*\)\s*$', api_full)
            if m2:
                rec['_args_str'] = m2.group(1)
            else:
                rec['_args_str'] = ''

            # Parse time
            rec['_time_str'] = rec.get('Time of Day', '')

            # Module
            rec['_module'] = rec.get('Module', '')

            # Return value
            rec['_return'] = rec.get('Return Value', '')

            # Error
            rec['_error'] = rec.get('Error', '')

            # Duration
            rec['_duration'] = rec.get('Duration', '')

            # Category
            rec['_category'] = rec.get('Full Category', rec.get('Category', ''))

            # Thread
            rec['_thread'] = rec.get('Thread', '')
            
            # Package
            rec['_package'] = package_name

            records.append(rec)

    return records


def load_csv_from_dir(target_dir, package_name=""):
    """Load all CSV files from target_dir."""
    all_records = []
    if not os.path.isdir(target_dir):
        return []

    for fname in sorted(os.listdir(target_dir)):
        if fname.lower().endswith('.csv'):
            csv_path = os.path.join(target_dir, fname)
            # If no package_name provided, use the target internal folder name or file base
            pkg = package_name if package_name else os.path.basename(target_dir)
            if pkg == 'data': # fallback if it's the root data dir
                pkg = os.path.splitext(fname)[0]
                
            records = parse_csv(csv_path, pkg)
            if records:
                print(f'Loaded {len(records)} records from {fname} (package: {pkg})', file=sys.stderr)
                all_records.extend(records)

    return all_records

def load_all_packages(skill_data_dir, specific_package=None):
    if not os.path.isdir(skill_data_dir):
        return []
    
    records = []
    
    if specific_package:
        pkg_dir = os.path.join(skill_data_dir, specific_package)
        if os.path.isdir(pkg_dir):
            records.extend(load_csv_from_dir(pkg_dir, specific_package))
        else:
            print(f"Warning: Package {specific_package} not found at {pkg_dir}", file=sys.stderr)
    else:
        # Load directly from data_dir (legacy)
        records.extend(load_csv_from_dir(skill_data_dir))
        
        # Scan subdirectories for packages
        os.listdir(skill_data_dir)
        for entry in sorted(os.listdir(skill_data_dir)):
            full_path = os.path.join(skill_data_dir, entry)
            if os.path.isdir(full_path) and entry != 'extracted':
                records.extend(load_csv_from_dir(full_path, entry))

    return records


def parse_time(time_str):
    """Parse API Monitor time string like '6:19:23.646 PM' to seconds since midnight."""
    try:
        # Handle "H:MM:SS.mmm PM/AM" format
        m = re.match(r'(\d{1,2}):(\d{2}):(\d{2})\.(\d+)\s*(AM|PM)?', time_str, re.IGNORECASE)
        if m:
            h, mi, s, ms, ampm = m.groups()
            h = int(h)
            if ampm and ampm.upper() == 'PM' and h != 12:
                h += 12
            elif ampm and ampm.upper() == 'AM' and h == 12:
                h = 0
            return h * 3600 + int(mi) * 60 + int(s) + int(ms) / (10 ** len(ms))

        # Handle "HH:MM:SS" format
        m = re.match(r'(\d{1,2}):(\d{2}):(\d{2})', time_str)
        if m:
            h, mi, s = int(m.group(1)), int(m.group(2)), int(m.group(3))
            return h * 3600 + mi * 60 + s

    except (ValueError, AttributeError):
        pass
    return None


def filter_records(records, args):
    """Apply filters to records."""
    result = records

    if args.row:
        result = [r for r in result if r['_row'] == args.row]

    if args.api:
        pattern = args.api.lower()
        result = [r for r in result if pattern in r['_api_name'].lower()]

    if args.module:
        pattern = args.module.lower()
        result = [r for r in result if pattern in r['_module'].lower()]

    if args.thread:
        result = [r for r in result if r['_thread'] == str(args.thread)]

    if args.category:
        pattern = args.category.lower()
        result = [r for r in result if pattern in r['_category'].lower()]

    if args.time_after or args.time_before:
        after = parse_time(args.time_after) if args.time_after else 0
        before = parse_time(args.time_before) if args.time_before else 86400

        filtered = []
        for r in result:
            t = parse_time(r['_time_str'])
            if t is not None and after <= t <= before:
                filtered.append(r)
        result = filtered

    if args.args_contain:
        pattern = args.args_contain.lower()
        result = [r for r in result if pattern in r['_args_str'].lower()]

    if args.error_only:
        result = [r for r in result if r['_error'] and r['_error'].strip()]

    return result


def format_record_text(rec):
    """Format a record as human-readable text."""
    lines = []
    row = rec['_row']
    time = rec['_time_str']
    mod = rec['_module']
    api = rec['_api_name']
    args = rec['_args_str']
    ret = rec['_return']
    err = rec['_error']
    dur = rec['_duration']
    cat = rec['_category']
    thread = rec['_thread']
    pkg = rec.get('_package', '')

    lines.append(f'[{pkg}] [{row:5d}] {time}  Thread={thread}  {mod}')
    lines.append(f'        {api}({args})')
    if ret:
        lines.append(f'        Return: {ret}')
    if err:
        lines.append(f'        Error:  {err}')
    if dur:
        lines.append(f'        Duration: {dur}s')
    if cat:
        lines.append(f'        Category: {cat}')

    return '\n'.join(lines)


def format_record_json(rec):
    """Format a record as a clean dict for JSON output."""
    return {
        'row': rec['_row'],
        'time': rec['_time_str'],
        'thread': rec['_thread'],
        'module': rec['_module'],
        'api': rec['_api_name'],
        'args': rec['_args_str'],
        'return_value': rec['_return'],
        'error': rec['_error'],
        'duration': rec['_duration'],
        'category': rec['_category'],
        'package': rec.get('_package', ''),
    }


def main():
    parser = argparse.ArgumentParser(
        description='Query API Monitor captures by row, API, time, module, etc.')
    parser.add_argument('--data-dir',
                        help='Directory containing CSV exports (legacy fallback)')
    parser.add_argument('--package', '-p',
                        help='Specific package directory to query (queries all if omitted)')
    parser.add_argument('--row', type=int, help='Filter by row number (1-based)')
    parser.add_argument('--api', help='Filter by API name (substring match)')
    parser.add_argument('--module', help='Filter by module name (substring match)')
    parser.add_argument('--thread', type=int, help='Filter by thread ID')
    parser.add_argument('--category', help='Filter by category (substring match)')
    parser.add_argument('--time-after', help='Filter: time >= HH:MM:SS or H:MM:SS.mmm PM')
    parser.add_argument('--time-before', help='Filter: time <= HH:MM:SS or H:MM:SS.mmm PM')
    parser.add_argument('--args-contain', help='Filter: arguments contain this string')
    parser.add_argument('--error-only', action='store_true', help='Show only calls with errors')
    parser.add_argument('--limit', type=int, default=50, help='Max results to show (default 50)')
    parser.add_argument('--format', choices=['text', 'json'], default='text',
                        help='Output format (default: text)')
    parser.add_argument('--stats', action='store_true',
                        help='Show summary statistics instead of individual records')

    args = parser.parse_args()

    skill_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    base_data_dir = args.data_dir if args.data_dir else os.path.join(skill_dir, 'data')

    # Load CSV data
    records = load_all_packages(base_data_dir, args.package)
    if not records:
        print('No CSV data found. Try extracting a package with init_package.py.',
              file=sys.stderr)
        sys.exit(1)

    if args.stats:
        # Show statistics
        from collections import Counter
        api_counts = Counter(r['_api_name'] for r in records)
        mod_counts = Counter(r['_module'] for r in records)

        print(f'Total records: {len(records)}')
        print(f'\nTop APIs:')
        for api, count in api_counts.most_common(20):
            print(f'  {api:<35s} {count:5d}')
        print(f'\nModules:')
        for mod, count in mod_counts.most_common(20):
            print(f'  {mod:<35s} {count:5d}')
        return

    # Apply filters
    result = filter_records(records, args)

    if not result:
        print('No matching records found.', file=sys.stderr)
        sys.exit(0)

    # Limit
    total = len(result)
    result = result[:args.limit]

    if args.format == 'json':
        output = [format_record_json(r) for r in result]
        if len(output) == 1:
            print(json.dumps(output[0], indent=2, ensure_ascii=False))
        else:
            print(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        for r in result:
            print(format_record_text(r))
            print()

        if total > args.limit:
            print(f'... showing {args.limit} of {total} matches. Use --limit to see more.',
                  file=sys.stderr)


if __name__ == '__main__':
    main()
