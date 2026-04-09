#!/usr/bin/env python3
"""
init_package.py — Initialize a new capture package workspace.

Usage:
    python init_package.py --apmx64 <path_to.apmx64> --csv <path_to.csv>

This script:
1. Derives a package name from the CSV filename.
2. Creates data/<package_name>/
3. Copies the provided .apmx64 and .csv files to the package directory.
4. Auto-extracts the .apmx64 archive.
5. Auto-builds the funcid_mapping.json mapping.
"""
import os
import sys
import shutil
import argparse
import subprocess

def main():
    parser = argparse.ArgumentParser(description="Initialize a new capture package for apmx64-analyser")
    parser.add_argument('--apmx64', required=True, help="Path to the source .apmx64 capture file")
    parser.add_argument('--csv', required=True, help="Path to the source CSV export file")

    args = parser.parse_args()

    apmx64_src = os.path.abspath(args.apmx64)
    csv_src = os.path.abspath(args.csv)

    if not os.path.exists(apmx64_src):
        print(f"Error: APMX64 file not found at {apmx64_src}", file=sys.stderr)
        sys.exit(1)
    
    if not os.path.exists(csv_src):
        print(f"Error: CSV file not found at {csv_src}", file=sys.stderr)
        sys.exit(1)

    # Derive package name from CSV file name
    csv_basename = os.path.basename(csv_src)
    package_name, _ = os.path.splitext(csv_basename)
    
    if not package_name:
        package_name = "default_package"

    script_dir = os.path.dirname(os.path.abspath(__file__))
    skill_dir = os.path.dirname(script_dir)
    package_dir = os.path.join(skill_dir, 'data', package_name)

    print(f"Initializing package: {package_name}")
    print(f"Package directory:    {package_dir}")
    
    # Create directory
    os.makedirs(package_dir, exist_ok=True)
    
    # Copy files
    apmx64_dest = os.path.join(package_dir, os.path.basename(apmx64_src))
    csv_dest = os.path.join(package_dir, csv_basename)
    
    print("Copying files...")
    if apmx64_src != apmx64_dest:
        shutil.copy2(apmx64_src, apmx64_dest)
    if csv_src != csv_dest:
        shutil.copy2(csv_src, csv_dest)
        
    print("Executing extraction...")
    extract_script = os.path.join(script_dir, "extract.py")
    subprocess.run([sys.executable, extract_script, "--package", package_name], check=True)
    
    print("Executing mapping build...")
    build_script = os.path.join(script_dir, "build_mapping.py")
    subprocess.run([sys.executable, build_script, "--package", package_name], check=True)
    
    print("\n" + "="*50)
    print("Initialization Complete!")
    print(f"You can now query this package using:")
    print(f"  python scripts/query.py --package {package_name}")
    print(f"  python scripts/decode_binary.py --package {package_name} --row 1")
    print("="*50)

if __name__ == '__main__':
    main()
