#!/usr/bin/env python3
"""Add missing undefined symbols of the 99491 modules to the ko-syms table.

Usage:
  python scripts/update_ko_syms.py [--symbols S25/symbols.json] [--check]

Without --check the table is updated in place. Missing symbols are looked up
in S25/symbols.json. With --check, nothing is written and the exit status is 1
when the table is out of date.
"""
import argparse
import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rmg_elf import elf_undef_symbols

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "app" / "assets"
SYMS = ASSETS / "99491-profiles" / "S9380ZHSFDZL1.ko-syms.txt"
WORKSPACE = ROOT.parent.parent


def module_files():
    files = sorted(ASSETS.glob("99491_module_*.ko"))
    legacy = ASSETS / "99491_ksu_module_6.6.bin"
    if legacy.is_file():
        files.append(legacy)
    return files


def load_table(path):
    raw = Path(path).read_bytes()
    newline = "\r\n" if b"\r\n" in raw else "\n"
    header, entries = [], []
    for line in raw.decode("utf-8").splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#"):
            header.append(line)
            continue
        parts = stripped.split()
        if len(parts) != 2:
            raise SystemExit("bad ko-syms line: " + line)
        entries.append((parts[0], parts[1]))
    return header, entries, newline


def main():
    global SYMS
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--symbols", default=str(WORKSPACE / "S25" / "symbols.json"))
    ap.add_argument("--syms", default=str(SYMS), help="ko-syms file (default: 99491 table)")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()
    SYMS = Path(args.syms)

    if not SYMS.is_file():
        raise SystemExit("missing " + str(SYMS))
    header, entries, newline = load_table(SYMS)
    known = {name for name, _ in entries}
    needed = set()
    for mod in module_files():
        needed |= elf_undef_symbols(mod)
    needed.add("init_cred")
    missing = sorted(needed - known)
    if not missing:
        print("ko-syms OK (%d symbols, %d modules)" % (len(entries), len(module_files())))
        return 0
    if args.check:
        print("ko-syms missing symbols: " + ", ".join(missing), file=sys.stderr)
        return 1

    symbols_path = Path(args.symbols)
    if not symbols_path.is_file():
        raise SystemExit("missing symbols file: " + str(symbols_path))
    data = json.loads(symbols_path.read_text(encoding="utf-8"))
    addr = {s["name"]: s["address"].lower().removeprefix("0x")
            for s in data.get("symbols", [])}
    unknown = [name for name in missing if name not in addr]
    if unknown:
        raise SystemExit("no address in symbols.json for: " + ", ".join(unknown))
    for name in missing:
        entries.append((name, addr[name]))
    entries.sort(key=lambda item: item[0])

    out = []
    for line in header:
        if line.startswith("# symbol_count:"):
            line = "# symbol_count: %d" % len(entries)
        out.append(line)
    out.extend("%s %s" % item for item in entries)
    SYMS.write_bytes((newline.join(out) + newline).encode("utf-8"))
    print("ko-syms updated: added %d symbol(s), total %d" % (len(missing), len(entries)))
    print("added: " + ", ".join(missing))
    return 0


if __name__ == "__main__":
    sys.exit(main())
