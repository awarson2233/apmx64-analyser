#!/usr/bin/env python3
"""
decode_binary.py — Decode binary call records from extracted .apmx64 data.

Extracts raw buffer data, call stacks, and parameter values that are NOT
available in the CSV export.

All paths are specified via command-line arguments (no hardcoded paths).
"""
import struct
import os
import sys
import json
import argparse
from datetime import datetime, timedelta, timezone


def filetime_to_datetime(ft):
    """Convert Windows FILETIME (100ns since 1601-01-01) to datetime."""
    if ft == 0:
        return None
    try:
        EPOCH_DIFF = 116444736000000000
        ts = (ft - EPOCH_DIFF) / 10_000_000
        return datetime.fromtimestamp(ts, tz=timezone(timedelta(hours=8)))
    except (OSError, ValueError, OverflowError):
        return None


class BinaryDecoder:
    def __init__(self, extracted_dir, mapping_path=None):
        self.extracted_dir = extracted_dir
        self.process_dir = os.path.join(extracted_dir, 'process', '0')

        # Load binary data
        with open(os.path.join(self.process_dir, 'calls'), 'rb') as f:
            self.calls_data = f.read()
        with open(os.path.join(self.process_dir, 'data'), 'rb') as f:
            self.data_blob = f.read()

        # Parse call offsets
        self.call_offsets = []
        for i in range(0, len(self.calls_data), 8):
            off = struct.unpack_from('<Q', self.calls_data, i)[0]
            self.call_offsets.append(off)

        # Load modules from monitoring.txt
        self.modules = {}
        self._load_modules()

        # Load funcID mapping
        self.funcid_map = {}
        if mapping_path and os.path.exists(mapping_path):
            with open(mapping_path, 'r') as f:
                raw = json.load(f)
            for key, info in raw.items():
                fid = int(key, 16) if isinstance(key, str) else key
                self.funcid_map[fid] = info['api'] if isinstance(info, dict) else info

        print(f'Loaded {len(self.call_offsets)} records, {len(self.modules)} modules',
              file=sys.stderr)

    def _load_modules(self):
        """Load module base addresses from monitoring.txt."""
        log_path = os.path.join(self.extracted_dir, 'log', 'monitoring.txt')
        if not os.path.exists(log_path):
            return

        import re
        with open(log_path, 'rb') as f:
            text = f.read().decode('utf-16-le', errors='replace')

        for line in text.split('\n'):
            m = re.search(
                r'Module Loaded:\s+(.+?)\s+\(Base=0x([0-9a-fA-F]+)',
                line)
            if m:
                path = m.group(1).strip()
                base = int(m.group(2), 16)
                self.modules[base] = path

    def _resolve_module(self, addr):
        """Resolve address to (module_name, rva, full_path)."""
        best_base = 0
        best_path = None
        for base, path in self.modules.items():
            if base <= addr and (addr - base) < 0x10000000:
                if base > best_base:
                    best_base = base
                    best_path = path

        if best_path:
            rva = addr - best_base
            name = os.path.basename(best_path)
            return name, rva, best_path
        return None, None, None

    def _parse_callstack(self, rec, start_off):
        """Parse call stack frames from record."""
        frames = []
        off = start_off
        while off + 16 <= len(rec):
            base = struct.unpack_from('<Q', rec, off)[0]
            addr = struct.unpack_from('<Q', rec, off + 8)[0]

            if not (0x00007F0000000000 <= base <= 0x00007FFFFFFFFFFF and
                    0x00007F0000000000 <= addr <= 0x00007FFFFFFFFFFF):
                break

            mod_name, rva, _ = self._resolve_module(addr)

            # Try to find export name
            export_name = ''
            if mod_name:
                export_name = self._find_nearest_export(base, addr)

            frames.append({
                'module': mod_name or '???',
                'addr': f'0x{addr:016x}',
                'rva': f'0x{rva:06x}' if rva is not None else '???',
                'name': export_name,
            })
            off += 16

        return frames

    def _find_nearest_export(self, base, addr):
        """Find nearest export symbol name (from monitoring.txt exports)."""
        # This is a simplified version; full export resolution requires PE parsing
        return ''

    def _extract_strings(self, data):
        """Extract readable strings from parameter data."""
        strings = []
        # UTF-16LE strings
        i = 0
        while i < len(data) - 3:
            if (0x20 <= data[i] <= 0x7e and data[i+1] == 0 and
                0x20 <= data[i+2] <= 0x7e and data[i+3] == 0):
                chars = []
                j = i
                while j + 1 < len(data) and 0x20 <= data[j] <= 0x7e and data[j+1] == 0:
                    chars.append(chr(data[j]))
                    j += 2
                if len(chars) >= 4:
                    strings.append(('utf16', ''.join(chars)))
                i = j
            i += 1

        # ASCII strings
        i = 0
        while i < len(data) - 4:
            if all(0x20 <= data[i+j] <= 0x7e for j in range(4)):
                chars = []
                j = i
                while j < len(data) and 0x20 <= data[j] <= 0x7e:
                    chars.append(chr(data[j]))
                    j += 1
                if len(chars) >= 6:
                    s = ''.join(chars)
                    if not any(s == us for _, us in strings):
                        strings.append(('ascii', s))
                i = j
            i += 1

        return strings

    def decode_record(self, idx):
        """Decode a single record by 0-based index."""
        if idx >= len(self.call_offsets):
            return None

        rec_start = self.call_offsets[idx]
        rec_end = (self.call_offsets[idx+1] if idx+1 < len(self.call_offsets)
                   else len(self.data_blob))
        rec = self.data_blob[rec_start:rec_end]

        if len(rec) < 48:
            return None

        # Header
        flags = list(rec[0:4])
        func_id = struct.unpack_from('<I', rec, 16)[0]
        call_index = struct.unpack_from('<I', rec, 8)[0]
        parent_id = struct.unpack_from('<I', rec, 12)[0]

        # Module info
        calling_addr = struct.unpack_from('<Q', rec, 0x40)[0] if len(rec) > 0x48 else 0
        mod_name, rva, _ = self._resolve_module(calling_addr) if calling_addr else (None, None, None)

        # Timestamp
        timestamp = None
        if len(rec) > 0x50:
            ft = struct.unpack_from('<Q', rec, 0x48)[0]
            timestamp = filetime_to_datetime(ft)

        # Find call stack
        cs_start = None
        for i in range(0x80, len(rec) - 15):
            base = struct.unpack_from('<Q', rec, i)[0]
            addr = struct.unpack_from('<Q', rec, i + 8)[0]
            if (0x00007F0000000000 <= base <= 0x00007FFFFFFFFFFF and
                0x00007F0000000000 <= addr <= 0x00007FFFFFFFFFFF and
                base & 0xFFFF == 0 and addr & 0xFFFF != 0):
                cs_start = i
                break

        # Parameter data
        param_end = cs_start or len(rec)
        param_data = rec[0x50:param_end]

        # Strings
        strings = self._extract_strings(param_data)

        # Call stack
        callstack = self._parse_callstack(rec, cs_start or 0x80) if cs_start else []

        # Buffer hex dump
        buffer_hex = ''
        if len(param_data) <= 2048:
            buffer_hex = param_data.hex()

        # Resolve API name
        api_name = self.funcid_map.get(func_id)

        return {
            'row': idx + 1,
            'func_id': f'0x{func_id:04x}',
            'api_name': api_name,
            'timestamp': timestamp.isoformat() if timestamp else None,
            'module': mod_name,
            'rva': f'0x{rva:06x}' if rva else None,
            'parent_id': parent_id if parent_id != 0xFFFFFFFF else None,
            'buffer_hex': buffer_hex,
            'strings': strings,
            'callstack': callstack,
        }

    @property
    def total_records(self):
        return len(self.call_offsets)


def main():
    parser = argparse.ArgumentParser(
        description='Decode binary records from extracted .apmx64 data')
    parser.add_argument('--extracted', help='Path to extracted .apmx64 directory')
    parser.add_argument('--mapping', help='Path to funcid_mapping.json')
    parser.add_argument('--package', '-p', help='Use a specific package directory (data/<package>)')
    parser.add_argument('--row', type=int, help='Decode specific row (1-based)')
    parser.add_argument('--range', help='Decode row range (e.g. 100-200)')
    parser.add_argument('--output', help='Output file path')
    parser.add_argument('--format', choices=['text', 'json'], default='json',
                        help='Output format (default: json)')

    args = parser.parse_args()

    if args.package:
        skill_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        pkg_dir = os.path.join(skill_dir, 'data', args.package)
        
        if not args.extracted:
            args.extracted = os.path.join(pkg_dir, 'extracted')
            if not os.path.isdir(args.extracted):
                print(f"Error: Extracted directory not found for package {args.package} at {args.extracted}", file=sys.stderr)
                sys.exit(1)
                
        if not args.mapping:
            args.mapping = os.path.join(pkg_dir, 'funcid_mapping.json')

    if not args.extracted:
        parser.print_help()
        sys.exit(1)

    decoder = BinaryDecoder(args.extracted, args.mapping)

    records = []

    if args.row:
        rec = decoder.decode_record(args.row - 1)
        if rec:
            records.append(rec)
    elif args.range:
        start, end = map(int, args.range.split('-'))
        for i in range(start - 1, min(end, decoder.total_records)):
            rec = decoder.decode_record(i)
            if rec:
                records.append(rec)
    else:
        # Decode all
        for i in range(decoder.total_records):
            rec = decoder.decode_record(i)
            if rec:
                records.append(rec)

    # Output
    if args.format == 'json':
        output = json.dumps(records if len(records) != 1 else records[0],
                           indent=2, ensure_ascii=False)
    else:
        lines = []
        for rec in records:
            lines.append(f'[{rec["row"]:5d}] {rec["timestamp"] or "?"} '
                        f'{rec["module"] or "?"}+{rec["rva"] or "?"} '
                        f'{rec["api_name"] or rec["func_id"]}')
            for stype, sval in rec.get('strings', []):
                lines.append(f'         {stype}: "{sval}"')
            for fr in rec.get('callstack', []):
                lines.append(f'         #{fr["module"]}+{fr["rva"]} {fr["name"]}')
            lines.append('')
        output = '\n'.join(lines)

    if args.output:
        with open(args.output, 'w', encoding='utf-8') as f:
            f.write(output)
        print(f'Written to {args.output}', file=sys.stderr)
    else:
        print(output)


if __name__ == '__main__':
    main()
