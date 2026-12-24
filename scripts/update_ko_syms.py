#!/usr/bin/env python3
"""Add missing undefined symbols of the 99491 modules to the ko-syms table.

Usage:
  python scripts/update_ko_syms.py [--symbols FILE] [--syms FILE] [--check]

Without --check the table is updated in place.  The target ko-syms file and
the module list come from the 99491 profile entries in
app/assets/profiles (profile.ko_syms_asset through assets.json).  Missing
symbols are looked up in the kernel symbol map for that profile,
poc/99491/symbols/<profile id>.json.  With --check, nothing is written and
the exit status is 1 when a table is out of date.  --symbols overrides the
per-profile map for every target.  --syms overrides the target table and uses
all modules referenced by 99491 profiles.
"""
import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rmg_elf import elf_undef_symbols
import gen_profiles

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "app" / "assets"
SYMBOLS_DIR = ROOT / "poc" / "99491" / "symbols"


def symbols_path_for(profile_id):
    return SYMBOLS_DIR / (profile_id + ".json")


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


def collect_targets():
    try:
        model = gen_profiles.load_model(ROOT, ASSETS)
    except gen_profiles.ProfileError as exc:
        raise SystemExit("profile error: " + str(exc))
    targets = {}
    assets = model["assets"]
    for profile in model["profiles"]:
        exp = profile["exploits"].get("99491")
        if not exp:
            continue
        syms_rel = assets[exp["ko_syms_asset"]]["path"]
        syms_path = (ASSETS / syms_rel).resolve()
        modules = [ASSETS / assets[exp["modules"][flavor]]["path"]
                   for flavor in model["flavors"]]
        entry = targets.setdefault(syms_path, {"modules": set(), "profiles": []})
        entry["modules"].update(modules)
        entry["profiles"].append(profile["id"])
    return targets


def process_target(syms_path, modules, symbols_path, check):
    if not syms_path.is_file():
        raise SystemExit("missing " + str(syms_path))
    header, entries, newline = load_table(syms_path)
    known = {name for name, _ in entries}
    needed = set()
    for mod in modules:
        needed |= elf_undef_symbols(mod)
    needed.add("init_cred")
    missing = sorted(needed - known)
    if not missing:
        print("ko-syms OK: %s (%d symbols, %d modules)"
              % (syms_path.relative_to(ROOT) if syms_path.is_relative_to(ROOT)
                 else syms_path, len(entries), len(modules)))
        return 0
    if check:
        print("ko-syms missing symbols in %s: %s"
              % (syms_path, ", ".join(missing)), file=sys.stderr)
        return 1

    if not symbols_path.is_file():
        raise SystemExit("missing kernel symbols file: " + str(symbols_path))
    data = json.loads(symbols_path.read_text(encoding="utf-8"))
    addr = {s["name"]: s["address"].lower().removeprefix("0x")
            for s in data.get("symbols", [])}
    unknown = [name for name in missing if name not in addr]
    if unknown:
        raise SystemExit("no address in %s for: %s"
                         % (symbols_path, ", ".join(unknown)))
    for name in missing:
        entries.append((name, addr[name]))
    entries.sort(key=lambda item: item[0])

    out = []
    for line in header:
        if line.startswith("# symbol_count:"):
            line = "# symbol_count: %d" % len(entries)
        out.append(line)
    out.extend("%s %s" % item for item in entries)
    syms_path.write_bytes((newline.join(out) + newline).encode("utf-8"))
    print("ko-syms updated: %s added %d symbol(s), total %d"
          % (syms_path, len(missing), len(entries)))
    print("added: " + ", ".join(missing))
    return 0


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--symbols", default="",
                    help="override the per-profile kernel symbols file")
    ap.add_argument("--syms", default="",
                    help="override ko-syms file (uses all 99491 modules)")
    ap.add_argument("--check", action="store_true")
    args = ap.parse_args()

    targets = collect_targets()
    if args.syms:
        modules = set()
        profiles = []
        for entry in targets.values():
            modules.update(entry["modules"])
            profiles.extend(entry["profiles"])
        targets = {Path(args.syms).resolve(): {"modules": modules,
                                               "profiles": profiles}}
    if not targets:
        print("no 99491 profile defines a ko-syms table", file=sys.stderr)
        return 1
    rc = 0
    for syms_path, entry in sorted(targets.items()):
        if args.symbols:
            symbols_path = Path(args.symbols)
        else:
            ids = entry["profiles"]
            if len(ids) != 1:
                print("ko-syms: %s is shared by profiles %s; pass --symbols"
                      % (syms_path, ", ".join(ids)), file=sys.stderr)
                rc = 1
                continue
            symbols_path = symbols_path_for(ids[0])
        rc |= process_target(syms_path, entry["modules"], symbols_path,
                             args.check)
    return rc


if __name__ == "__main__":
    sys.exit(main())
