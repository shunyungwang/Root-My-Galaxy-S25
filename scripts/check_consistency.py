#!/usr/bin/env python3
"""Check that profiles, app code, scripts, assets, symbols and APK stay in sync.

Usage:
  python scripts/check_consistency.py [--poc-dir DIR] [--skip-apk]
                                      [--ksu-src DIR --patch FILE ...]

Profile/asset validation uses scripts/gen_profiles.py (load_model and
--check), so asset paths, hashes, references and generated files are checked
once by the generator rules.  The 99491 source (poc/99491/src/endgame_s26u.c
and profile_modules.h) is part of this repo; when --poc-dir points elsewhere
and is missing, those checks are skipped with a warning.
"""
import argparse
import hashlib
import re
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rmg_elf import elf_undef_symbols
import gen_profiles as gp
import onesu_module_check as omc

ROOT = Path(__file__).resolve().parent.parent
REPO_POC = ROOT / "poc" / "99491"
ASSETS = ROOT / "app" / "assets"
PROFILES = ASSETS / "profiles"
MAIN = ROOT / "app" / "src" / "com" / "shunyung" / "rootmygalaxy" / "MainActivity.java"
PROFILES_JAVA = ROOT / "app" / "src" / "com" / "shunyung" / "rootmygalaxy" / "KernelProfiles.java"
RUN = ASSETS / "run.sh"
RUN99491 = ASSETS / "run_99491.sh"
PROFILE_ENV = ASSETS / "profile_env.sh"
MANIFEST = ROOT / "app" / "AndroidManifest.xml"
KERNEL_HEADER = ROOT / "src" / "kernel_profile.h"
APK = ROOT / "dist" / "RootMyGalaxy-S25-v2.1.0.apk"
GEN = ROOT / "scripts" / "gen_profiles.py"
BUILD_KSU = ROOT / "scripts" / "build_ksu.sh"
UPDATE_SYMS = ROOT / "scripts" / "update_ko_syms.py"
ONESU_CHECK = ROOT / "scripts" / "onesu_module_check.py"
OLD_MODULE_HASHES = (
    "0a45fdd0e95a3bbf7776a6e404dfd4d736590ed6ef9e3b817696802839215ec2",
    "00a4cd9a77cd3ad7089739baf646328f2b3e4e6a750aa72715f5631b2e81a6d2",
    "a8662e95d01f3a0a07282b7da130a44567b3aab68dca218d48d57d971f06be27",
    "68e6ce03464d8ec692c29509ed756d306c1e2aab0c0e75db251f3f19ccb43ee1",
    "b35ff40b96d393a14c9a96a0a91bc82e5e715c057f55d490936c9ebc8ae5b75d",
)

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


def java_set_constants(text):
    out = {}
    for m in re.finditer(
            r"static\s+final\s+Set<String>\s+(\w+)\s*=\s*Set\.of\((.*?)\);",
            text, re.S):
        out[m.group(1)] = set(re.findall(r'"([^"]+)"', m.group(2)))
    return out


def java_array_constants(text):
    out = {}
    for m in re.finditer(
            r"static\s+final\s+String\[\]\s+(\w+)\s*=\s*\{(.*?)\};",
            text, re.S):
        out[m.group(1)] = re.findall(r'"([^"]+)"', m.group(2))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--poc-dir", default=str(REPO_POC))
    ap.add_argument("--skip-apk", action="store_true")
    ap.add_argument("--ksu-src", default="")
    ap.add_argument("--patch", action="append", default=[])
    args = ap.parse_args()
    poc_dir = Path(args.poc_dir)

    for path in (MAIN, PROFILES_JAVA, RUN, RUN99491, PROFILE_ENV, MANIFEST,
                 GEN, BUILD_KSU, UPDATE_SYMS, ONESU_CHECK,
                 REPO_POC / "src" / "exp.c", REPO_POC / "src" / "hold.c",
                 REPO_POC / "src" / "endgame_s26u.c",
                 REPO_POC / "src" / "profile_modules.h",
                 REPO_POC / "symbols.json", ROOT / "app" / "native" / "ko_patch.c"):
        if not path.is_file():
            fail("missing required file: " + str(path.relative_to(ROOT)))
    if errors:
        return finish()

    jtext = MAIN.read_text(encoding="utf-8")
    pjtext = PROFILES_JAVA.read_text(encoding="utf-8")
    rtext = RUN.read_text(encoding="utf-8")
    r91 = RUN99491.read_text(encoding="utf-8")
    penv = PROFILE_ENV.read_text(encoding="utf-8")
    mtext = MANIFEST.read_text(encoding="utf-8")

    try:
        model = gp.load_model(ROOT, ASSETS)
    except gp.ProfileError as exc:
        fail("profile validation: " + str(exc))
        return finish()
    ok("profiles load and pass generator validation")
    assets = model["assets"]
    profiles = model["profiles"]
    paths = [a["path"] for a in assets.values()]

    proc = subprocess.run(
        [sys.executable, str(GEN), "--check", "--poc-dir", str(poc_dir)],
        cwd=str(ROOT), capture_output=True, text=True)
    check(proc.returncode == 0, "gen_profiles.py --check passes",
          "gen_profiles.py --check failed: "
          + (proc.stderr.strip() or proc.stdout.strip()))
    bad_sha = [aid for aid, a in assets.items()
               if not a.get("sha256") or sha256(ASSETS / a["path"]) != a["sha256"]]
    check(not bad_sha, "assets.json records a valid sha256 for every asset",
          "asset sha256 missing or wrong: " + ", ".join(bad_sha))

    # ---- 0. OneSU module version and official certificate ----
    onesu_targets = []
    for profile in profiles:
        exp98260 = profile["exploits"].get("98260")
        if exp98260 and "onesu" in exp98260.get("ksud", {}):
            aid = exp98260["ksud"]["onesu"]
            onesu_targets.append(("ksud", assets[aid]["path"]))
        exp99491 = profile["exploits"].get("99491")
        if exp99491 and "onesu" in exp99491.get("modules", {}):
            aid = exp99491["modules"]["onesu"]
            onesu_targets.append(("module", assets[aid]["path"]))
    check(any(k == "module" for k, _ in onesu_targets)
          and any(k == "ksud" for k, _ in onesu_targets),
          "profiles reference both OneSU 99491 module and 98260 ksud",
          "profiles miss OneSU 99491 module or 98260 ksud")
    seen_onesu = set()
    for kind, rel in onesu_targets:
        if (kind, rel) in seen_onesu:
            continue
        seen_onesu.add((kind, rel))
        path = ASSETS / rel
        label = rel if kind == "module" else rel + " (embedded module)"
        if not path.is_file():
            fail("missing OneSU %s: %s" % (kind, rel))
            continue
        data = path.read_bytes()
        ver_issues, cert_issues = (omc.check_ko(data) if kind == "module"
                                   else omc.check_ksud(data))
        check(not ver_issues,
              "OneSU %s reports module version 32778" % label,
              "OneSU %s version check failed: %s"
              % (label, "; ".join(ver_issues)))
        check(not cert_issues,
              "OneSU %s uses package one.su.kernelsu and official certificate" % label,
              "OneSU %s certificate check failed: %s"
              % (label, "; ".join(cert_issues)))

    # ---- 1. Manager menus in MainActivity ----
    names98260 = java_array(jtext, "MANAGER_NAMES")
    pkgs98260 = java_array(jtext, "MANAGER_PKGS")
    names99491 = java_array(jtext, "MANAGER_NAMES_99491")
    pkgs99491 = java_array(jtext, "MANAGER_PKGS_99491")
    flavors99491 = java_array(jtext, "FLAVORS_99491")
    aliases = java_array(jtext, "MANAGER_ALIASES") or []
    check(all(p in aliases for p in ("one.su.kernelsu", "one.su.kernelsu.pr")),
          "OneSU Manager packages are in MANAGER_ALIASES",
          "OneSU Manager packages are missing from MANAGER_ALIASES")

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
    check(names98260 is not None and names99491 is not None
          and names98260 == names99491 and pkgs98260 == pkgs99491,
          "98260 and 99491 manager menus are identical",
          "98260 and 99491 manager menus differ")
    if errors:
        return finish()

    for name, pkg in zip(names98260, pkgs98260):
        if name and pkg != "auto":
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
    check(all(f in selected_flavors for f in ("onesu", "ksu332", "ksun")),
          "selectedFlavor returns onesu/ksu332/ksun",
          "selectedFlavor misses one of onesu/ksu332/ksun")

    # ---- 3. Rule parity between gen_profiles.py and KernelProfiles.java ----
    jsets = java_set_constants(pjtext)
    jarrays = java_array_constants(pjtext)
    schema_m = re.search(r"static\s+final\s+int\s+SCHEMA\s*=\s*(\d+)\s*;", pjtext)
    check(schema_m is not None and int(schema_m.group(1)) == gp.SCHEMA,
          "KernelProfiles.java SCHEMA matches gen_profiles.py",
          "KernelProfiles.java SCHEMA does not match gen_profiles.py")
    for cname in ("CORE_FIELDS", "KERNEL_FIELDS", "EXPLOIT_98260_FIELDS",
                  "EXPLOIT_99491_FIELDS", "OFFSET_FIELDS", "TRACE_FIELDS",
                  "STRUCT_FIELDS"):
        check(jsets.get(cname) == set(getattr(gp, cname)),
              "KernelProfiles.java %s matches gen_profiles.py" % cname,
              "KernelProfiles.java %s differs from gen_profiles.py" % cname)
    for cname in ("FLAVORS_98260", "FLAVORS_99491"):
        check(jarrays.get(cname) == list(getattr(gp, cname)),
              "KernelProfiles.java %s matches gen_profiles.py" % cname,
              "KernelProfiles.java %s differs from gen_profiles.py" % cname)
    check(flavors99491 == ["auto"] + list(gp.FLAVORS_99491),
          "MainActivity FLAVORS_99491 matches KernelProfiles.java flavors",
          "MainActivity FLAVORS_99491 differs from KernelProfiles.java flavors")

    # ---- 4. Profile separation ----
    forbidden_core = {"payload", "ksud", "offsets", "struct", "modules",
                      "profile_asset", "ko_syms_asset"}
    forbidden_exploit = {"kernel", "device", "board", "display_name"}
    profile_json_files = []
    for profile in profiles:
        pid = profile["id"]
        core_path = PROFILES / "core" / (pid + ".json")
        profile_json_files.append(core_path)
        core_raw = gp.load_json(core_path, "profiles/core/%s.json" % pid)
        check(not (set(core_raw) & forbidden_core),
              "core profile %s has no exploit fields" % pid,
              "core profile %s contains exploit fields" % pid)
        release = profile["core"]["kernel"]["release"]
        check(release in KERNEL_HEADER.read_text(encoding="utf-8"),
              "kernel_profile.h contains release " + release,
              "kernel_profile.h missing release " + release)
        for exploit in ("98260", "99491"):
            if exploit not in profile["exploits"]:
                continue
            epath = PROFILES / ("exploit_%s" % exploit) / (pid + ".json")
            profile_json_files.append(epath)
            eraw = gp.load_json(epath, "profiles/exploit_%s/%s.json" % (exploit, pid))
            etext = epath.read_text(encoding="utf-8")
            problems = []
            if set(eraw) & forbidden_exploit:
                problems.append("contains core fields")
            if release in etext:
                problems.append("repeats kernel release")
            if profile["core"]["device"] in etext:
                problems.append("repeats device model")
            check(not problems,
                  "%s profile %s stays separate from core data" % (exploit, pid),
                  "%s profile %s: %s" % (exploit, pid, ", ".join(problems)))
    leaks = []
    for p in profile_json_files:
        text = p.read_text(encoding="utf-8")
        for rel in paths:
            if rel in text:
                leaks.append("%s -> %s" % (p.name, rel))
    check(not leaks, "profile JSON files reference asset IDs, not paths",
          "profile files contain asset paths: " + ", ".join(leaks[:4]))

    # ---- 5. App deployment and no hard-coded asset names ----
    check("TARGET_KERNEL" not in jtext,
          "MainActivity has no hard-coded TARGET_KERNEL",
          "MainActivity still has TARGET_KERNEL")
    check("KernelProfiles.load(getAssets())" in jtext
          and "selectByRelease" in jtext,
          "MainActivity loads profiles and selects by kernel release",
          "MainActivity does not load/select profiles")
    check("CVE_PROFILE_ENV" in jtext,
          "MainActivity passes CVE_PROFILE_ENV to the shell",
          "MainActivity does not pass CVE_PROFILE_ENV")
    base_assets = java_array(jtext, "BASE_ASSETS") or []
    deploy_body = java_method_body(jtext, "private String[] deployNames()")
    check("BASE_ASSETS" in deploy_body and "profile_env.sh" in base_assets,
          "deployNames deploys BASE_ASSETS including profile_env.sh",
          "deployNames or BASE_ASSETS misses profile_env.sh")
    check("profileAssetPaths" in deploy_body and "envAssetPath" in deploy_body,
          "deployNames resolves profile asset paths and .env",
          "deployNames does not use profile asset paths/.env")
    check("run_99491.sh" in deploy_body and "s26u_99491" in deploy_body,
          "deployNames deploys 99491 runtime files",
          "deployNames misses 99491 runtime files")

    code = (("MainActivity.java", jtext), ("run.sh", rtext),
            ("run_99491.sh", r91), ("profile_env.sh", penv))
    leaks = []
    for name, text in code:
        for rel in paths:
            if rel in text:
                leaks.append("%s: %s" % (name, rel))
        for p in profiles:
            if p["id"] in text:
                leaks.append("%s: profile id %s" % (name, p["id"]))
    check(not leaks,
          "app and shell code contain no hard-coded asset paths or profile IDs",
          "hard-coded names: " + ", ".join(leaks[:4]))

    releases = [p["core"]["kernel"]["release"] for p in profiles]
    check("profiles/index.json" in mtext and all(r not in mtext for r in releases),
          "AndroidManifest x_kernel_profile refers to the profile index",
          "AndroidManifest hard-codes a kernel release or misses profiles/index.json")
    check("<package android:name=\"one.su.kernelsu\" />" in mtext
          and "<package android:name=\"one.su.kernelsu.pr\" />" in mtext,
          "AndroidManifest queries OneSU Manager packages",
          "AndroidManifest misses OneSU Manager packages")

    legacy_hits = []
    for name, text in (("MainActivity.java", jtext), ("run.sh", rtext),
                       ("run_99491.sh", r91)):
        for marker in ("samsung-v3.3.1", "32795", "is_onesu_ver",
                       "isOneSuPkg", "99491_ksu_module_6.6.bin"):
            if marker in text:
                legacy_hits.append("%s: %s" % (name, marker))
    check(not legacy_hits,
          "legacy OneSU manager support is removed from app and scripts",
          "legacy OneSU markers remain: " + ", ".join(legacy_hits))
    check(all("32778-6" in text for text in (jtext, rtext, r91))
          and all("one.su.kernelsu" in text for text in (rtext, r91)),
          "OneSU Manager package and version checks are present",
          "OneSU Manager package/version check is missing")

    removed_pkgs = ("com.resukisu.resukisu", "com.resukisu.resukisu.pr",
                    "org.bakasu.bakasu")
    removed_hits = [p for p in removed_pkgs
                    if p in aliases or p in mtext or p in rtext or p in r91]
    check(not removed_hits,
          "BakaSU/ReSukiSU packages are removed from app and scripts",
          "BakaSU/ReSukiSU packages remain: " + ", ".join(removed_hits))
    check(all(f not in gp.FLAVORS_98260 and f not in gp.FLAVORS_99491
              for f in ("ksu", "rsksu")),
          "KernelSU v3.3.1 and BakaSU/ReSukiSU flavors are removed",
          "removed manager flavor is still defined")
    v331_hits = [name for name, text in (("MainActivity.java", jtext),
                                          ("run.sh", rtext),
                                          ("run_99491.sh", r91))
                 if "3.3.1" in text]
    check(not v331_hits,
          "KernelSU v3.3.1 version references are removed",
          "KernelSU v3.3.1 references remain: " + ", ".join(v331_hits))

    notice_text = (ROOT / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    check((ROOT / "licenses" / "OneSU-Manager-GPL-3.0.txt").is_file()
          and "OneSU-Manager" in notice_text and "GPL-3.0" in notice_text,
          "OneSU-Manager notice and GPL-3.0 license text are present",
          "OneSU-Manager notice or GPL-3.0 license text is missing")

    # ---- 6. Shell profile loader and scripts ----
    env_keys = set()
    for envp in sorted(PROFILES.glob("*.env")):
        for line in envp.read_text(encoding="utf-8").splitlines():
            if line and not line.startswith("#") and "=" in line:
                env_keys.add(line.split("=", 1)[0])
    helper_missing = [k for k in ("PROFILE_ID", "KERNEL_RELEASE") if k not in penv]
    helper_missing += [k for k in sorted(env_keys) if k not in penv]
    check(env_keys and not helper_missing,
          "profile_env.sh is the shared loader and whitelists every .env key",
          "profile_env.sh misses: " + ", ".join(helper_missing))
    helper_need = ("load_profile_env", "resolve_profile_env", "require_kernel_release",
                   "CVE_PROFILE_ENV", "bad_profile_env", "pwd -P", '"$D"/profiles',
                   "unsupported_kernel", "$KERNEL_RELEASE")
    check(all(s in penv for s in helper_need),
          "profile_env.sh restricts CVE_PROFILE_ENV to $D/profiles/*.env and checks KERNEL_RELEASE",
          "profile_env.sh missing checks: "
          + ", ".join(s for s in helper_need if s not in penv))

    source_issues = []
    for name, text in (("run.sh", rtext), ("run_99491.sh", r91)):
        if 'profile_env.sh' not in text:
            source_issues.append(name + ": does not source profile_env.sh")
        for fn in ("resolve_profile_env", "load_profile_env",
                   "require_kernel_release"):
            if fn not in text:
                source_issues.append("%s: no %s call" % (name, fn))
    check(not source_issues,
          "run.sh and run_99491.sh source the loader and check KERNEL_RELEASE",
          "; ".join(source_issues))

    missing = []
    if "PAYLOAD_98260" not in rtext or "$PAYLOAD_98260" not in rtext \
            or "PAYLOAD_98260_SHA256" not in rtext:
        missing.append("PAYLOAD_98260")
    for flavor in gp.FLAVORS_98260:
        key = "KSUD_98260_" + flavor.upper()
        if key not in rtext or ("$" + key) not in rtext \
                or (key + "_SHA256") not in rtext:
            missing.append(key)
    if "verify_asset_hash" not in rtext:
        missing.append("verify_asset_hash")
    check(not missing,
          "run.sh uses .env payload/ksud variables and verifies hashes",
          "run.sh missing: " + ", ".join(missing))

    req_m = re.search(r"for f in (.*?); do", r91, re.S)
    required = req_m.group(1).replace("\\\n", " ").split() if req_m else []
    check(required == ["s26u_99491"] and (ASSETS / "s26u_99491").is_file(),
          "run_99491.sh requires only the s26u_99491 runtime file",
          "run_99491.sh static requirement changed: %s" % required)
    check("s26u_99491" in deploy_body and "run_99491.sh" in deploy_body,
          "deployNames deploys s26u_99491 and run_99491.sh",
          "deployNames misses s26u_99491 or run_99491.sh")

    flavor_m = re.search(r'case "\$MGR_FLAVOR" in(.*?)esac', r91, re.S)
    flavor_block = flavor_m.group(1) if flavor_m else ""
    detected = set(re.findall(r'(?<![A-Za-z_])flavor=(\w+)', r91))
    map_issues = []
    for flavor in gp.FLAVORS_99491:
        key = "MODULE_99491_" + flavor.upper()
        if re.search(r"\b%s\)\s*MODULE_REL=\"\$%s\""
                     % (re.escape(flavor), key), flavor_block) is None:
            map_issues.append("no MODULE_REL mapping for " + flavor)
        if flavor not in detected:
            map_issues.append("flavor never selected: " + flavor)
    check(not map_issues,
          "run_99491.sh maps and detects every supported flavor",
          "; ".join(map_issues))

    asset_issues = []
    for key in ("PROFILE_99491", "SYMS_99491") + tuple(
            "MODULE_99491_" + f.upper() for f in gp.FLAVORS_99491):
        if ('check_required_asset "$%s" "$%s_SHA256"' % (key, key)) not in r91:
            asset_issues.append(key)
    check(not asset_issues,
          "run_99491.sh checks existence and hash of profile, syms and modules",
          "run_99491.sh missing asset checks: " + ", ".join(asset_issues))
    unset_line = next((line for line in r91.splitlines()
                       if line.strip().startswith("unset ")), "")
    check(all(k in unset_line for k in ("CVE99491_MODULE", "CVE99491_PROFILE",
                                        "CVE99491_SYMS", "CVE99491_KSUD")),
          "run_99491.sh ignores untrusted CVE99491 overrides",
          "run_99491.sh accepts CVE99491 override variables")

    build_text = BUILD_KSU.read_text(encoding="utf-8")
    check(all(s in build_text for s in ("--profile", "--register",
                                        "gen_profiles.py"))
          and "MODULE_SHA256" not in build_text,
          "build_ksu.sh uses profiles/assets.json and does not update the C whitelist",
          "build_ksu.sh not updated for profiles/assets.json")
    check("onesu_module_check.py" in build_text
          and all(s in build_text for s in (
              "ONESU_PACKAGE=\"one.su.kernelsu\"",
              "ONESU_CERT_SIZE=\"0x358\"",
              "ONESU_CERT_HASH=\"bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc\"",
              "ONESU_GIT_VERSION=\"2778\"",
              "KSU_GIT_VERSION_VALID=1")),
          "build_ksu.sh enforces OneSU version 32778 and official certificate",
          "build_ksu.sh misses OneSU version/certificate enforcement")
    check("gen_profiles" in UPDATE_SYMS.read_text(encoding="utf-8")
          and "ko_syms_asset" in UPDATE_SYMS.read_text(encoding="utf-8"),
          "update_ko_syms.py resolves its target from the 99491 profile",
          "update_ko_syms.py not updated for profiles")

    # ---- 7. 99491 whitelist and binary ----
    endgame = poc_dir / "src" / "endgame_s26u.c"
    profile_modules = poc_dir / "src" / "profile_modules.h"
    module_hashes = []
    for profile in profiles:
        exp = profile["exploits"].get("99491")
        if not exp:
            continue
        for flavor in gp.FLAVORS_99491:
            a = assets[exp["modules"][flavor]]
            module_hashes.append((flavor, a["path"], a["sha256"]))

    if (poc_dir / "src").is_dir():
        if profile_modules.is_file():
            pmh = profile_modules.read_text(encoding="utf-8")
            pmh_hashes = set(re.findall(r'"([0-9a-f]{64})"', pmh))
            expected_hashes = {h for _, _, h in module_hashes}
            check(pmh_hashes == expected_hashes,
                  "profile_modules.h contains exactly the profile module hashes",
                  "profile_modules.h hashes differ from profiles: %s"
                  % sorted(pmh_hashes ^ expected_hashes))
            releases_in_pmh = [p["core"]["kernel"]["release"] for p in profiles
                               if "99491" in p["exploits"]
                               and p["core"]["kernel"]["release"] not in pmh]
            check(not releases_in_pmh,
                  "profile_modules.h lists every 99491 profile release",
                  "profile_modules.h misses releases: " + ", ".join(releases_in_pmh))
            old_present = [h[:12] for h in OLD_MODULE_HASHES if h in pmh]
            check(not old_present,
                  "profile_modules.h removed old hard-coded hashes",
                  "profile_modules.h still has old hashes: " + ", ".join(old_present))
        else:
            fail("profile_modules.h is missing: " + str(profile_modules))
        if endgame.is_file():
            etext = endgame.read_text(encoding="utf-8", errors="replace")
            check('#include "profile_modules.h"' in etext
                  and "cve99491_profile_for_release" in etext
                  and "cve99491_profile_allows_module" in etext,
                  "endgame_s26u.c queries the generated profile tables",
                  "endgame_s26u.c does not include/use profile_modules.h")
            check("MODULE_SHA256" not in etext and "KREL_S26U_DEFAULT" not in etext,
                  "endgame_s26u.c has no hard-coded module hashes or default release",
                  "endgame_s26u.c still has hard-coded hashes/default release")
            allow_pos = etext.find("cve99491_profile_allows_module")
            load_pos = etext.find("SYS_finit_module")
            check(allow_pos >= 0 and load_pos >= 0 and allow_pos < load_pos,
                  "endgame_s26u.c checks the whitelist before finit_module",
                  "endgame_s26u.c whitelist check not before finit_module")
        else:
            print("[SKIP] endgame_s26u.c not found at %s; source checks skipped"
                  % endgame)
    if (ASSETS / "s26u_99491").is_file():
        blob = (ASSETS / "s26u_99491").read_bytes()
        missing = [path for _, path, h in module_hashes if h.encode() not in blob]
        check(not missing,
              "s26u_99491 contains every profile module hash",
              "s26u_99491 misses module hashes (rebuild needed): "
              + ", ".join(missing))
        old_found = [h[:12] for h in OLD_MODULE_HASHES if h.encode() in blob]
        check(not old_found,
              "s26u_99491 removed old module hashes",
              "s26u_99491 still contains old hashes: " + ", ".join(old_found))
    else:
        fail("missing s26u_99491 binary")

    # ---- 8. 99491 profile and ko-syms table ----
    for profile in profiles:
        exp = profile["exploits"].get("99491")
        if not exp:
            continue
        pid = profile["id"]
        release = profile["core"]["kernel"]["release"]
        syms_path = ASSETS / assets[exp["ko_syms_asset"]]["path"]
        syms_lines = syms_path.read_text(encoding="utf-8").splitlines()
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
        dupes = sorted({n for n in names if names.count(n) > 1})
        check(syms_release == release,
              "ko-syms release matches core (%s)" % pid,
              "ko-syms release %s != core release %s (%s)"
              % (syms_release, release, pid))
        check(not bad_addr and not dupes,
              "ko-syms addresses are valid and unique (%s)" % pid,
              "ko-syms issues (%s): bad=%s dupes=%s"
              % (pid, ", ".join(bad_addr[:5]), ", ".join(dupes[:5])))
        check(declared_count == len(entries),
              "ko-syms symbol_count matches (%s, %d)" % (pid, len(entries)),
              "ko-syms symbol_count=%s but %d entries (%s)"
              % (declared_count, len(entries), pid))
        table = set(names)
        needed = set()
        for flavor in gp.FLAVORS_99491:
            mod = ASSETS / assets[exp["modules"][flavor]]["path"]
            needed |= elf_undef_symbols(mod)
        needed.add("init_cred")
        missing = sorted(needed - table)
        check(not missing, "ko-syms covers all module undefined symbols (%s)" % pid,
              "ko-syms missing symbols (%s): %s" % (pid, ", ".join(missing)))

    # ---- 9. shell syntax ----
    for script in sorted(ASSETS.glob("*.sh")):
        proc = subprocess.run(["sh", "-n", str(script)], capture_output=True, text=True)
        check(proc.returncode == 0, "sh -n " + script.name,
              "sh -n failed for %s: %s" % (script.name, proc.stderr.strip()))

    # ---- 10. APK contents and README SHA-256 ----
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
                      "%s does not list current APK SHA-256 %s"
                      % (readme.name, digest))

    # ---- 11. Optional: patch applies to a clean KSU source ----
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
