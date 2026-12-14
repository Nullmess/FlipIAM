#!/usr/bin/env python3
"""Check the baseline SDK exports used by FlipIAM against an actual API CSV."""
import csv
import re
import sys
from pathlib import Path

if len(sys.argv) != 2:
    raise SystemExit("Usage: python3 tools/check_sdk.py /path/to/api_symbols.csv")
root = Path(__file__).resolve().parents[1]
with open(sys.argv[1], newline="") as stream:
    entries = {row[2]: row[1] for row in csv.reader(stream) if len(row) > 2 and row[0] in ("Function", "Variable")}
source = "\n".join(p.read_text() for p in (root / "src").rglob("*.c"))
imports = sorted(set(re.findall(r"\b((?:furi_|storage_|view_|canvas_|gui_)[a-zA-Z0-9_]+)\s*\(", source)))
imports = sorted(set(imports) | {"firmware_api_interface", "version_get_firmware_origin", "version_get_version", "memmgr_get_free_heap", "memmgr_heap_get_max_free_block", "furi_log_print_format"})
missing = [name for name in imports if entries.get(name) != "+"]
if missing:
    print("Missing/unexported:", *missing, sep="\n  ")
    raise SystemExit(1)
print(f"{len(imports)} baseline API names exported. This is not an ABI or build test.")

optional = re.findall(r"X\((weave_[a-zA-Z0-9_]+)\)", (root / "src/backends/weave/symbols.h").read_text())
present = [name for name in optional if entries.get(name) == "+"]
print(f"{len(present)}/{len(optional)} optional Weave exports present; absence is allowed for the native backend.")
