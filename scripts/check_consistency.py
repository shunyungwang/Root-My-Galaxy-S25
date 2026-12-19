#!/usr/bin/env python3
"""Check that app code, scripts, assets, symbols and APK stay in sync.

Usage:
  python scripts/check_consistency.py [--poc-dir DIR] [--skip-apk]
                                      [--ksu-src DIR --patch FILE ...]

The checker works on the current repository. The 99491 source
(poc/99491/src/endgame_s26u.c) and S25/symbols.json live outside this repo in
the full workspace; when they are missing, those checks are skipped with a
warning.
"""
import argparse
import hashlib
import re
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rmg_elf import elf_undef_symbols

ROOT = Path(__file__).resolve().parent.parent
ASSETS = ROOT / "app" / "assets"
MAIN = ROOT / "app" / "src" / "com" / "shunyung" / "rootmygalaxy" / "MainActivity.java"
RUN = ASSETS / "run.sh"
RUN99491 = ASSETS / "run_99491.sh"
SYMS = ASSETS / "99491-profiles" / "S9380ZHSFDZL1.ko-syms.txt"
PROFILE = ASSETS / "99491-profiles" / "S9380ZHSFDZL1.profile"
APK = ROOT / "dist" / "RootMyGalaxy-S25-v1.0.apk"
WORKSPACE = ROOT.parent.parent

errors = []
oks = 0


def ok(msg):
    global oks
    oks += 1
    print("[OK] " + msg)


def fail(msg):
    errors.append(msg)
    print("[FAIL] " + msg)


def check(cond, okmsg, failmsg):
    if cond:
        ok(okmsg)
    else:
        fail(failmsg)


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def java_array(text, name):
    m = re.search(r"\b" + re.escape(name) + r"\s*=\s*\{(.*?)\};", text, re.S)
    if not m:
        return None
    return re.findall(r'"((?:[^"\\]|\\.)*)"', m.group(1))


def java_method_body(text, signature):
    start = text.find(signature)
    if start < 0:
        return ""
    end = text.find("\n    }", start)
    return text[start:end] if end > 0 else text[start:]


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--poc-dir", default=str(WORKSPACE / "poc" / "99491"))
    ap.add_argument("--skip-apk", action="store_true")
    ap.add_argument("--ksu-src", default="")
    ap.add_argument("--patch", action="append", default=[])
    args = ap.parse_args()

    for path in (MAIN, RUN, RUN99491, SYMS, PROFILE):
        if not path.is_file():
            fail("missing required file: " + str(path.relative_to(ROOT)))
    if errors:
        return finish()

    jtext = MAIN.read_text(encoding="utf-8")
    rtext = RUN.read_text(encoding="utf-8")
    r91 = RUN99491.read_text(encoding="utf-8")

    # ---- 1. Manager menus in MainActivity ----
    names98260 = java_array(jtext, "MANAGER_NAMES")
    pkgs98260 = java_array(jtext, "MANAGER_PKGS")
    names99491 = java_array(jtext, "MANAGER_NAMES_99491")
    pkgs99491 = java_array(jtext, "MANAGER_PKGS_99491")
    flavors99491 = java_array(jtext, "FLAVORS_99491")
    aliases = java_array(jtext, "MANAGER_ALIASES") or []

    check(names98260 is not None and pkgs98260 is not None
          and len(names98260) == len(pkgs98260) and len(names98260) > 1
          and pkgs98260[0] == "auto",
          "98260 manager menu arrays are aligned",
          "98260 manager menu arrays missing or misaligned")
    check(names99491 is not None and pkgs99491 is not None
          and flavors99491 is not None
          and len(names99491) == len(pkgs99491) == len(flavors99491)
          and len(names99491) > 1 and flavors99491[0] == "auto",
          "99491 manager menu arrays are aligned",
          "99491 manager menu arrays missing or misaligned")
    if errors:
        return finish()

    for name, pkg in zip(names98260, pkgs98260):
        if not name or pkg == "auto":
            continue
        check(pkg in aliases, "98260 package %s is in MANAGER_ALIASES" % pkg,
              "98260 package %s is not in MANAGER_ALIASES" % pkg)

    for i in range(1, len(names99491)):
        check(bool(names99491[i]) and bool(pkgs99491[i]),
              "99491 row %d has name and package" % i,
              "99491 row %d is missing name or package" % i)
        if pkgs99491[i] != "auto":
            check(pkgs99491[i] in aliases,
                  "99491 package %s is in MANAGER_ALIASES" % pkgs99491[i],
                  "99491 package %s is not in MANAGER_ALIASES" % pkgs99491[i])

    # ---- 2. MainActivity flavor handling ----
    is_flavor_body = java_method_body(jtext, "private boolean isFlavorPkg")
    flavor_cases = set(re.findall(r'case\s+"([^"]+)"\s*:', is_flavor_body))
    installed_body = java_method_body(jtext, "private String installedPkgForFlavor")
    installed_cases = set(re.findall(r'case\s+"([^"]+)"\s*:', installed_body))
    auto_body = java_method_body(jtext, "private String resolve99491Manager")
    auto_m = re.search(r"String\[\]\s*\{([^}]*)\}", auto_body)
    auto_flavors = re.findall(r'"([^"]+)"', auto_m.group(1)) if auto_m else []
    selected_body = java_method_body(jtext, "private String selectedFlavor()")
    selected_flavors = set(re.findall(r'return\s+"([^"]+)"', selected_body))

    for flavor in flavors99491[1:]:
        check(flavor in flavor_cases, "isFlavorPkg handles %s" % flavor,
              "isFlavorPkg has no case for %s" % flavor)
        check(flavor in installed_cases, "installedPkgForFlavor handles %s" % flavor,
              "installedPkgForFlavor has no case for %s" % flavor)
        check(flavor in auto_flavors, "resolve99491Manager auto list has %s" % flavor,
              "resolve99491Manager auto list misses %s" % flavor)

    check(all(f in selected_flavors for f in ("ksu", "ksun", "rsksu")),
          "selectedFlavor returns ksu/ksun/rsksu",
          "selectedFlavor misses one of ksu/ksun/rsksu")

    # ---- 3. 98260 script and assets ----
    ksud_assets = sorted(set(re.findall(r'KSUD_ASSET="([^"]+)"', rtext)))
    check(bool(ksud_assets), "run.sh defines KSUD_ASSET values", "run.sh has no KSUD_ASSET")
    for asset in ksud_assets:
        check((ASSETS / asset).is_file(), "run.sh ksud asset exists: " + asset,
              "run.sh references missing asset: " + asset)
    for flavor in ("ksun", "rsksu"):
        expected = "ksud-%s-pa3q-S9380ZHSFDZL1-kdp" % flavor
        check(expected in ksud_assets, "run.sh has %s ksud" % flavor,
              "run.sh misses %s" % expected)
    for asset in ksud_assets:
        if asset.startswith("ksud-ksu"):
            check(asset in rtext, "ksu asset listed in run.sh", "missing " + asset)

    deploy_body = java_method_body(jtext, "private String[] deployNames()")
    check("BASE_ASSETS" in deploy_body, "deployNames includes BASE_ASSETS",
          "deployNames does not include BASE_ASSETS")
    for asset in ksud_assets:
        check('"%s"' % asset in deploy_body or '"ksud-" + flavor' in deploy_body,
              "deployNames includes or builds " + asset,
              "deployNames does not deploy " + asset)

    # ---- 4. 99491 script, modules and required files ----
    req_m = re.search(r"for f in (.*?); do", r91, re.S)
    required = req_m.group(1).replace("\\\n", " ").split() if req_m else []
    check(bool(required), "run_99491.sh lists required files",
          "run_99491.sh required file list not found")
    for name in required:
        check((ASSETS / name).is_file(), "99491 required asset exists: " + name,
              "run_99491.sh requires missing asset: " + name)
    for name in required:
        if name.startswith("99491_module_") or name == "99491_ksu_module_6.6.bin" \
                or name.startswith("99491-profiles/"):
            check('"%s"' % name in deploy_body, "deployNames deploys " + name,
                  "deployNames does not deploy " + name)

    flavor_m = re.search(r'case "\$MGR_FLAVOR" in(.*?)esac', r91, re.S)
    flavor_modules = {}
    for m in re.finditer(r'(\w+)\)\s*MODULE="\$D/([^"]+)"', flavor_m.group(1) if flavor_m else ""):
        flavor_modules[m.group(1)] = m.group(2)
    for flavor in flavors99491[1:]:
        check(flavor in flavor_modules, "run_99491.sh maps flavor %s to a module" % flavor,
              "run_99491.sh does not map flavor %s" % flavor)
        if flavor in flavor_modules:
            check((ASSETS / flavor_modules[flavor]).is_file(),
                  "99491 module exists for %s: %s" % (flavor, flavor_modules[flavor]),
                  "99491 module missing for %s: %s" % (flavor, flavor_modules[flavor]))
    detected = set(re.findall(r'(?<![A-Za-z_])flavor=(\w+)', r91))
    for flavor in flavors99491[1:]:
        check(flavor in detected, "run_99491.sh can select flavor " + flavor,
              "run_99491.sh never selects flavor " + flavor)

    module_assets = sorted(ASSETS.glob("99491_module_*.ko"))
    if (ASSETS / "99491_ksu_module_6.6.bin").is_file():
        module_assets.append(ASSETS / "99491_ksu_module_6.6.bin")
    mapped_modules = set(flavor_modules.values())
    for mod in module_assets:
        check(mod.name in mapped_modules, "99491 module is mapped in run_99491.sh: " + mod.name,
              "99491 module is not mapped in run_99491.sh: " + mod.name)

    # ---- 5. endgame whitelist ----
    endgame = Path(args.poc_dir) / "src" / "endgame_s26u.c"
    endgame_text = ""
    if endgame.is_file():
        endgame_text = endgame.read_text(encoding="utf-8", errors="replace")
        defs = {}
        for m in re.finditer(r'#define\s+(MODULE_SHA256\w*)\s*\\?\s*"([0-9a-f]{64})"',
                             endgame_text):
            defs[m.group(1)] = m.group(2)
        compared = set(re.findall(r'strcmp\(shabuf,\s*(MODULE_SHA256\w*)\)\s*==\s*0',
                                  endgame_text))
        block_m = re.search(r'6\.6\..*?strcmp\(shabuf,\s*MODULE_SHA256_6_6\)\s*==\s*0(.*?)else\s*\n',
                            endgame_text, re.S)
        whitelist_6_6 = set()
        if block_m:
            whitelist_6_6 = {m.group(1) for m in re.finditer(
                r'strcmp\(shabuf,\s*(MODULE_SHA256\w*)\)\s*==\s*0', block_m.group(0))}
        check("MODULE_SHA256_6_6" in whitelist_6_6,
              "endgame 6.6 whitelist includes OneSU module",
              "endgame 6.6 whitelist does not include MODULE_SHA256_6_6")
        for name, digest in defs.items():
            if name.startswith("MODULE_SHA256_6_6"):
                check(name in compared and name in whitelist_6_6,
                      "endgame whitelist compares " + name,
                      "endgame whitelist does not compare " + name)
        hashes_6_6 = {defs[n] for n in whitelist_6_6 if n in defs}
        for mod in module_assets:
            digest = sha256(mod)
            check(digest in hashes_6_6,
                  "module hash whitelisted: %s (%s)" % (mod.name, digest[:12]),
                  "module hash NOT whitelisted in endgame_s26u.c: %s (%s)"
                  % (mod.name, digest))
        # The binary must contain the new module hashes it can accept.
        s26u = ASSETS / "s26u_99491"
        if s26u.is_file():
            blob = s26u.read_bytes()
            for mod in module_assets:
                check(sha256(mod).encode() in blob,
                      "s26u_99491 contains hash of " + mod.name,
                      "s26u_99491 does NOT contain hash of %s (rebuild needed)" % mod.name)
        # Every module in the 99491 menu must have its hash in the binary.
    else:
        print("[SKIP] endgame_s26u.c not found at %s; whitelist checks skipped" % endgame)

    # ---- 6. ko-syms table ----
    profile_text = PROFILE.read_text(encoding="utf-8")
    rel_m = re.search(r'^release=(.+)$', profile_text, re.M)
    release = rel_m.group(1).strip() if rel_m else ""
    syms_lines = SYMS.read_text(encoding="utf-8").splitlines()
    declared_count = None
    syms_release = None
    entries = []
    for line in syms_lines:
        s = line.strip()
        if not s:
            continue
        if s.startswith("#"):
            m = re.match(r"#\s*symbol_count:\s*(\d+)", s)
            if m:
                declared_count = int(m.group(1))
            m = re.match(r"#\s*kernel_release:\s*(\S+)", s)
            if m:
                syms_release = m.group(1)
            continue
        parts = s.split()
        if len(parts) == 2:
            entries.append((parts[0], parts[1]))
        else:
            fail("bad ko-syms line: " + line)
    names = [n for n, _ in entries]
    bad_addr = [n for n, a in entries if not re.fullmatch(r"[0-9a-f]{16}", a)]
    check(not bad_addr, "ko-syms addresses use 16 lowercase hex digits",
          "ko-syms has bad address format: " + ", ".join(bad_addr[:10]))
    dupes = sorted({n for n in names if names.count(n) > 1})
    check(not dupes, "ko-syms has no duplicate symbols",
          "ko-syms has duplicate symbols: " + ", ".join(dupes[:10]))
    check(declared_count == len(entries),
          "ko-syms symbol_count matches (%d)" % len(entries),
          "ko-syms symbol_count=%s but %d entries" % (declared_count, len(entries)))
    check(syms_release == release,
          "ko-syms release matches profile",
          "ko-syms release %s != profile release %s" % (syms_release, release))
    table = set(names)
    needed = set()
    for mod in module_assets:
        needed |= elf_undef_symbols(mod)
    needed.add("init_cred")
    missing = sorted(needed - table)
    check(not missing, "ko-syms covers all module undefined symbols",
          "ko-syms missing symbols: " + ", ".join(missing))

    # ---- 7. shell syntax ----
    for script in sorted(ASSETS.glob("*.sh")):
        proc = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
        check(proc.returncode == 0, "sh -n " + script.name,
              "sh -n failed for %s: %s" % (script.name, proc.stderr.strip()))

    # ---- 8. APK contents and README SHA-256 ----
    if not args.skip_apk:
        if not APK.is_file():
            fail("missing APK: " + str(APK))
        else:
            digest = sha256(APK)
            with zipfile.ZipFile(APK) as z:
                names_in_apk = set(z.namelist())
                mismatched = []
                missing_in_apk = []
                for path in sorted(ASSETS.rglob("*")):
                    if not path.is_file():
                        continue
                    rel = path.relative_to(ASSETS).as_posix()
                    arc = "assets/" + rel
                    if arc not in names_in_apk:
                        missing_in_apk.append(rel)
                        continue
                    if hashlib.sha256(z.read(arc)).hexdigest() != sha256(path):
                        mismatched.append(rel)
            check(not missing_in_apk, "APK contains all app assets",
                  "APK is missing assets: " + ", ".join(missing_in_apk))
            check(not mismatched, "APK assets match repository files",
                  "APK has stale assets (rebuild APK): " + ", ".join(mismatched))
            for readme in (ROOT / "README.md", ROOT / "README.zh-TW.md"):
                text = readme.read_text(encoding="utf-8")
                check(digest in text, "README lists current APK SHA-256",
                      "%s does not list current APK SHA-256 %s" % (readme.name, digest))

    # ---- 9. Optional: patch applies to a clean KSU source ----
    if args.ksu_src or args.patch:
        if not args.ksu_src or not args.patch:
            fail("--ksu-src and --patch must be used together")
        for patch in args.patch:
            proc = subprocess.run(["git", "-C", args.ksu_src, "apply", "--check",
                                   str(Path(patch).resolve())],
                                  capture_output=True, text=True)
            check(proc.returncode == 0, "patch applies: " + Path(patch).name,
                  "patch does not apply: %s %s" % (patch, proc.stderr.strip()))

    return finish()


def finish():
    print()
    if errors:
        print("FAILED: %d error(s), %d check(s) passed" % (len(errors), oks))
        for e in errors:
            print("  - " + e)
        return 1
    print("PASSED: %d check(s)" % oks)
    return 0


if __name__ == "__main__":
    sys.exit(main())
