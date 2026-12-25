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
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from rmg_elf import elf_undef_symbols
import gen_profiles as gp
import onesu_module_check as omc
import rmg_version

ROOT = Path(__file__).resolve().parent.parent
REPO_POC = ROOT / "poc" / "99491"
ASSETS = ROOT / "app" / "assets"
PROFILES = ASSETS / "profiles"
JAVA_DIR = ROOT / "app" / "src" / "com" / "shunyung" / "rootmygalaxy"
MAIN = JAVA_DIR / "MainActivity.java"
PROFILES_JAVA = JAVA_DIR / "KernelProfiles.java"
ASSET_DEPLOYER = JAVA_DIR / "AssetDeployer.java"
JOB_CONTROLLER = JAVA_DIR / "JobController.java"
RUN_HISTORY = JAVA_DIR / "RunHistory.java"
DIAGNOSTICS = JAVA_DIR / "Diagnostics.java"
SHIZUKU_SHELL = JAVA_DIR / "ShizukuShell.java"
STRINGS_JAVA = JAVA_DIR / "Strings.java"
JOB_SERVICE = JAVA_DIR / "JobService.java"
RES_VALUES = ROOT / "app" / "res" / "values" / "strings.xml"
RES_VALUES_ZH = ROOT / "app" / "res" / "values-zh-rTW" / "strings.xml"
RUN = ASSETS / "run.sh"
RUN99491 = ASSETS / "run_99491.sh"
PROFILE_ENV = ASSETS / "profile_env.sh"
SHELL_COMMON = ASSETS / "shell_common.sh"
MANAGERS_JAVA = ROOT / "app" / "src" / "com" / "shunyung" / "rootmygalaxy" / "Managers.java"
MANAGERS_SH = ASSETS / "managers.sh"
MANIFEST = ROOT / "app" / "AndroidManifest.xml"
KERNEL_HEADER = ROOT / "src" / "kernel_profile.h"
VERSION_FILE = ROOT / "VERSION"
APP_VERSION_JAVA = JAVA_DIR / "AppVersion.java"
SYNC_VERSION = ROOT / "scripts" / "sync_version.py"
RMG_VERSION = ROOT / "scripts" / "rmg_version.py"
RELEASE_APK = ROOT / "scripts" / "release_apk.sh"
SYNC_APK_SHA = ROOT / "scripts" / "sync_apk_sha.py"
REBUILD_S26U = ROOT / "scripts" / "rebuild_s26u.sh"
ANDROID_ENV = ROOT / "scripts" / "android_env.sh"
BUILD_NATIVE = ROOT / "app" / "native" / "build_native.sh"
LAUNCHER = ROOT / "app" / "native" / "launcher.c"
SHELL_TESTS = ROOT / "tests" / "shell_flows.sh"
CI_WORKFLOW = ROOT / ".github" / "workflows" / "ci.yml"
KO_PATCH = ROOT / "app" / "native" / "ko_patch.c"
CVE98260 = ROOT / "app" / "native" / "cve98260.c"
GEN = ROOT / "scripts" / "gen_profiles.py"
BUILD_KSU = ROOT / "scripts" / "build_ksu.sh"
UPDATE_SYMS = ROOT / "scripts" / "update_ko_syms.py"
ONESU_CHECK = ROOT / "scripts" / "onesu_module_check.py"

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


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--poc-dir", default=str(REPO_POC))
    ap.add_argument("--skip-apk", action="store_true")
    ap.add_argument("--ksu-src", default="")
    ap.add_argument("--patch", action="append", default=[])
    args = ap.parse_args()
    poc_dir = Path(args.poc_dir)

    for path in (MAIN, PROFILES_JAVA, MANAGERS_JAVA, RUN, RUN99491, PROFILE_ENV,
                 SHELL_COMMON, MANAGERS_SH, MANIFEST,
                 ASSET_DEPLOYER, JOB_CONTROLLER, RUN_HISTORY, DIAGNOSTICS,
                 SHIZUKU_SHELL, STRINGS_JAVA,
                 JOB_SERVICE, RES_VALUES, RES_VALUES_ZH,
                 GEN, BUILD_KSU, UPDATE_SYMS, ONESU_CHECK,
                 VERSION_FILE, APP_VERSION_JAVA, SYNC_VERSION, RMG_VERSION,
                 RELEASE_APK, SYNC_APK_SHA, REBUILD_S26U, ANDROID_ENV,
                 BUILD_NATIVE, SHELL_TESTS, CI_WORKFLOW, KO_PATCH, CVE98260,
                 REPO_POC / "src" / "exp.c", REPO_POC / "src" / "hold.c",
                 REPO_POC / "src" / "endgame_s26u.c",
                 REPO_POC / "src" / "profile_modules.h"):
        if not path.is_file():
            fail("missing required file: " + str(path.relative_to(ROOT)))
    if errors:
        return finish()
    try:
        version_name, _ = rmg_version.read_version(ROOT)
    except (OSError, ValueError) as exc:
        fail("VERSION is invalid: " + str(exc))
        return finish()
    apk = rmg_version.apk_path(ROOT, version_name)

    jtext = MAIN.read_text(encoding="utf-8")
    pjtext = PROFILES_JAVA.read_text(encoding="utf-8")
    adtext = ASSET_DEPLOYER.read_text(encoding="utf-8")
    jctext = JOB_CONTROLLER.read_text(encoding="utf-8")
    rhtext = RUN_HISTORY.read_text(encoding="utf-8")
    dgtext = DIAGNOSTICS.read_text(encoding="utf-8")
    shtext = SHIZUKU_SHELL.read_text(encoding="utf-8")
    ltext = LAUNCHER.read_text(encoding="utf-8")
    ctext = CVE98260.read_text(encoding="utf-8")
    sttext = STRINGS_JAVA.read_text(encoding="utf-8")
    svtext = JOB_SERVICE.read_text(encoding="utf-8")
    en_xml = RES_VALUES.read_text(encoding="utf-8")
    zh_xml = RES_VALUES_ZH.read_text(encoding="utf-8")
    rtext = RUN.read_text(encoding="utf-8")
    r91 = RUN99491.read_text(encoding="utf-8")
    penv = PROFILE_ENV.read_text(encoding="utf-8")
    sctext = SHELL_COMMON.read_text(encoding="utf-8")
    mgrtext = MANAGERS_JAVA.read_text(encoding="utf-8")
    msh = MANAGERS_SH.read_text(encoding="utf-8")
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

    # ---- 0b. Version single source, build wiring and CI ----
    proc = subprocess.run(
        [sys.executable, str(SYNC_VERSION), "--check"],
        cwd=str(ROOT), capture_output=True, text=True)
    check(proc.returncode == 0,
          "sync_version.py --check passes (VERSION matches manifest and AppVersion.java)",
          "sync_version.py --check failed: "
          + (proc.stderr.strip() or proc.stdout.strip()))
    check("AppVersion.NAME" in jtext
          and not re.search(r'static\s+final\s+String\s+VERSION\s*=', jtext),
          "MainActivity takes the version from AppVersion.NAME",
          "MainActivity still hard-codes a version")
    en_readme = (ROOT / "README.md").read_text(encoding="utf-8")
    zh_readme = (ROOT / "README.zh-TW.md").read_text(encoding="utf-8")
    check(apk.name in en_readme and apk.name in zh_readme
          and "Releases" in en_readme and "Releases" in zh_readme
          and "included in this repository" not in en_readme
          and "已包含在本倉庫" not in zh_readme,
          "READMEs reference the current APK on GitHub Releases",
          "READMEs do not reference %s on Releases" % apk.name)
    build_apk_text = (ROOT / "build_apk.sh").read_text(encoding="utf-8")
    check("VERSION_NAME" in build_apk_text
          and "RootMyGalaxy-S25-v$VERSION_NAME.apk" in build_apk_text
          and "sync_version.py\" --check" in build_apk_text
          and "rebuild_s26u.sh" in build_apk_text
          and "cmp -s" in build_apk_text and "cp -f" in build_apk_text,
          "build_apk.sh checks VERSION, rebuilds s26u_99491 and updates only on change",
          "build_apk.sh is missing VERSION/sync/rebuild_s26u checks")
    env_text = ANDROID_ENV.read_text(encoding="utf-8")
    env_versions = re.findall(
        r"ANDROID_(?:BUILD_TOOLS|PLATFORM|NDK)_VERSION=\$\{[A-Z_]+:-([^}]+)\}",
        env_text)
    env_leaks = []
    for script in (ROOT / "build_apk.sh", BUILD_KSU, REBUILD_S26U, BUILD_NATIVE):
        stext = script.read_text(encoding="utf-8")
        if "android_env.sh" not in stext or any(
                v in stext for v in env_versions):
            env_leaks.append(str(script.relative_to(ROOT)))
    check(len(env_versions) == 3 and not env_leaks,
          "build scripts use shared android_env.sh for Android versions and paths",
          "build scripts hard-code Android versions: " + ", ".join(env_leaks))
    rel_text = RELEASE_APK.read_text(encoding="utf-8")
    check(all(s in rel_text for s in ("sync_version.py", "build_apk.sh",
                                      "sync_apk_sha.py",
                                      "check_consistency.py")),
          "release_apk.sh syncs version, builds, updates SHA-256 and checks",
          "release_apk.sh misses a step")
    reb_text = REBUILD_S26U.read_text(encoding="utf-8")
    ko_text = KO_PATCH.read_text(encoding="utf-8")
    check("-DKO_PATCH_NO_MAIN" in reb_text
          and "#ifdef KO_PATCH_NO_MAIN" in ko_text
          and "int ko_patch_cli(" in ko_text
          and "ko_patch_cli" in
          (REPO_POC / "src" / "endgame_s26u.c").read_text(encoding="utf-8"),
          "ko_patch.c selects main/ko_patch_cli with #ifdef KO_PATCH_NO_MAIN",
          "ko_patch.c/rebuild_s26u.sh still need a sed main rename")
    ci_text = CI_WORKFLOW.read_text(encoding="utf-8")
    ci_required = ("sync_version.py --check", "py_compile",
                   "gen_profiles.py --check", "tests/shell_flows.sh",
                   "sh -n", "bash -n", "app/assets/*.sh", "build_apk.sh",
                   "scripts/*.sh", "check_consistency.py --skip-apk")
    missing_ci = [s for s in ci_required if s not in ci_text]
    check(not missing_ci,
          "CI workflow runs shell/Python syntax, version, profile and consistency checks",
          "CI workflow misses: " + ", ".join(missing_ci))
    gitignore = (ROOT / ".gitignore").read_text(encoding="utf-8")
    check("!/dist/" not in gitignore,
          ".gitignore does not force-release the APK into git",
          ".gitignore still unignores a file under dist/")

    # ---- 1. SU manager catalog: profiles/managers.json is the single source ----
    managers = model["managers"]
    flavors = list(model["flavors"])
    expected_flavors = [m["flavor"] for m in managers]
    expected_ui_flavors = ["auto"] + expected_flavors
    expected_ui_names = [""] + [m["name"] for m in managers]
    expected_ui_pkgs = ["auto"] + [m["packages"][0] for m in managers]
    expected_ui_note_en = [""] + [m["label_note_en"] for m in managers]
    expected_ui_note_zh = [""] + [m["label_note_zh"] for m in managers]
    expected_pkgs = [m["packages"][0] for m in managers]
    expected_packages = [list(m["packages"]) for m in managers]
    expected_aliases = []
    for m in managers:
        expected_aliases += list(m["packages"])
    expected_vnames = [m["version_name"] for m in managers]
    expected_vcodes = [-1 if m["version_code"] is None else m["version_code"]
                       for m in managers]
    expected_names_zh = "、".join(m["name"] for m in managers)
    expected_names_en = ", ".join(m["name"] for m in managers)

    check("one.su.kernelsu" in expected_aliases
          and "one.su.kernelsu.pr" in expected_aliases,
          "OneSU Manager packages are in managers.json",
          "OneSU Manager packages are missing from managers.json")
    onesu = next((m for m in managers if m["flavor"] == "onesu"), None)
    check(onesu is not None and onesu["version_name"] == "32778-6"
          and onesu["version_code"] == 32778,
          "managers.json OneSU Manager accepts versionName 32778-6 or versionCode 32778",
          "managers.json OneSU Manager version rule is wrong")

    # --- generated Managers.java mirrors managers.json ---
    check("Generated by scripts/gen_profiles.py" in mgrtext
          and "Do not edit" in mgrtext,
          "Managers.java is marked as generated",
          "Managers.java is missing the generated-file header")
    j_auto = re.search(r'static\s+final\s+String\s+AUTO\s*=\s*"([^"]+)"\s*;', mgrtext)
    check(j_auto is not None and j_auto.group(1) == "auto",
          "Managers.AUTO is auto", "Managers.AUTO is missing or wrong")
    j_flavors = java_array(mgrtext, "FLAVORS")
    j_ui_flavors = java_array(mgrtext, "UI_FLAVORS")
    j_ui_names = java_array(mgrtext, "UI_NAMES")
    j_ui_pkgs = java_array(mgrtext, "UI_PKGS")
    j_ui_note_en = java_array(mgrtext, "UI_NOTE_EN")
    j_ui_note_zh = java_array(mgrtext, "UI_NOTE_ZH")
    j_pkgs = java_array(mgrtext, "PKGS")
    j_aliases = java_array(mgrtext, "ALIASES")
    j_vnames = java_array(mgrtext, "VERSION_NAMES")
    j_names_zh = re.search(r'static\s+final\s+String\s+NAMES_ZH\s*=\s*"([^"]*)"\s*;', mgrtext)
    j_names_en = re.search(r'static\s+final\s+String\s+NAMES_EN\s*=\s*"([^"]*)"\s*;', mgrtext)
    j_packages = None
    pm = re.search(r"static\s+final\s+String\[\]\[\]\s+PACKAGES\s*=\s*\{(.*?)\n    \};", mgrtext, re.S)
    if pm:
        j_packages = [re.findall(r'"((?:[^"\\]|\\.)*)"', row)
                      for row in re.findall(r"\{([^{}]*)\}", pm.group(1))]
    j_vcodes = None
    vcm = re.search(r"static\s+final\s+long\[\]\s+VERSION_CODES\s*=\s*\{([^}]*)\}\s*;", mgrtext)
    if vcm:
        j_vcodes = [int(x.strip().rstrip("Ll"))
                    for x in vcm.group(1).split(",") if x.strip()]

    check(j_flavors == expected_flavors,
          "Managers.java FLAVORS matches managers.json",
          "Managers.java flavor array differs from managers.json")
    check(j_ui_flavors == expected_ui_flavors,
          "Managers.java UI_FLAVORS matches managers.json (auto first)",
          "Managers.java UI_FLAVORS differs from managers.json")
    check(j_ui_names == expected_ui_names and j_ui_pkgs == expected_ui_pkgs
          and j_ui_note_en == expected_ui_note_en
          and j_ui_note_zh == expected_ui_note_zh,
          "Managers.java UI names/packages/notes match managers.json",
          "Managers.java UI names/packages/notes differ from managers.json")
    check(j_pkgs == expected_pkgs and j_packages == expected_packages
          and j_aliases == expected_aliases,
          "Managers.java PKGS/PACKAGES/ALIASES match managers.json",
          "Managers.java PKGS/PACKAGES/ALIASES differ from managers.json")
    check(j_vnames == expected_vnames and j_vcodes == expected_vcodes,
          "Managers.java VERSION_NAMES/VERSION_CODES match managers.json",
          "Managers.java VERSION_NAMES/VERSION_CODES differ from managers.json")
    check(j_names_zh is not None and j_names_zh.group(1) == expected_names_zh
          and j_names_en is not None and j_names_en.group(1) == expected_names_en,
          "Managers.java NAMES_ZH/NAMES_EN match managers.json",
          "Managers.java NAMES_ZH/NAMES_EN differ from managers.json")

    for sig, needle in (
            ("static String[] packagesOf", "return PACKAGES[i];"),
            ("static boolean isPackageOfFlavor", "packagesOf(flavor)"),
            ("static String flavorOfPackage", "return FLAVORS[i];"),
            ("static boolean versionMatches",
             "VERSION_CODES[i] >= 0 && versionCode == VERSION_CODES[i]")):
        body = java_method_body(mgrtext, sig)
        name = sig.split()[-1]
        check(bool(body) and needle in body,
              "Managers.java %s helper is implemented" % name,
              "Managers.java %s helper is missing" % name)

    # --- generated managers.sh mirrors managers.json ---
    check("Generated by scripts/gen_profiles.py" in msh
          and "Do not edit" in msh,
          "managers.sh is marked as generated",
          "managers.sh is missing the generated-file header")
    mal = re.search(r'^MANAGER_ALIASES="([^"]*)"$', msh, re.M)
    mdesc = re.search(r'^MANAGERS_DESC="([^"]*)"$', msh, re.M)
    check(mal is not None and mal.group(1).split() == expected_aliases,
          "managers.sh MANAGER_ALIASES matches managers.json",
          "managers.sh MANAGER_ALIASES differs from managers.json")
    check(mdesc is not None and mdesc.group(1) == expected_names_en,
          "managers.sh MANAGERS_DESC matches managers.json names",
          "managers.sh MANAGERS_DESC differs from managers.json names")
    msh_funcs = ("manager_candidates", "manager_flavor_for_pkg",
                 "manager_read_version", "manager_paired_version",
                 "manager_paired_version_code", "manager_version_ok",
                 "manager_load_98260_ksud", "manager_load_99491_module",
                 "manager_check_99491_assets")
    missing_fns = [fn for fn in msh_funcs
                   if not re.search(r"^%s\(\)\s*\{" % re.escape(fn), msh, re.M)]
    check(not missing_fns,
          "managers.sh defines the shared helper functions",
          "managers.sh missing functions: " + ", ".join(missing_fns))
    msh_issues = []
    for m in managers:
        f = m["flavor"]
        if ("echo %s ;;" % f) not in msh:
            msh_issues.append("no flavor mapping for " + f)
        if ('%s) echo "%s" ;;' % (f, m["version_name"])) not in msh:
            msh_issues.append("no paired version for " + f)
        if m["version_code"] is not None and \
                ('%s) echo "%d" ;;' % (f, m["version_code"])) not in msh:
            msh_issues.append("no paired versionCode for " + f)
        key = "KSUD_98260_" + f.upper()
        if ('KSUD_ASSET="$%s"' % key) not in msh or (key + "_SHA256") not in msh:
            msh_issues.append("no 98260 ksud mapping for " + f)
        mkey = "MODULE_99491_" + f.upper()
        if ('MODULE_REL="$%s"' % mkey) not in msh:
            msh_issues.append("no 99491 module mapping for " + f)
        if ('check_required_asset "$%s" "$%s_SHA256"' % (mkey, mkey)) not in msh:
            msh_issues.append("no 99491 asset check for " + mkey)
    for key in ("PROFILE_99491", "SYMS_99491"):
        if ('check_required_asset "$%s" "$%s_SHA256"' % (key, key)) not in msh:
            msh_issues.append("no 99491 asset check for " + key)
    check(not msh_issues,
          "managers.sh maps every flavor to its version, ksud, module and asset checks",
          "managers.sh mapping issues: " + ", ".join(msh_issues))

    # ---- 2. App and scripts consume the generated catalog ----
    handwritten = re.findall(
        r"static\s+final\s+String(?:\[\]|\[\]\[\])?\s+(MANAGER_\w+)\b",
        jtext)
    check(not handwritten,
          "MainActivity has no handwritten manager arrays",
          "MainActivity still has handwritten manager arrays: "
          + ", ".join(handwritten))
    app_uses = ("Managers.UI_PKGS", "Managers.UI_NAMES", "Managers.UI_NOTE_ZH",
                "Managers.UI_NOTE_EN", "Managers.UI_FLAVORS", "Managers.NAMES_ZH",
                "Managers.NAMES_EN", "Managers.PKGS", "Managers.AUTO",
                "Managers.ALIASES", "Managers.FLAVORS",
                "Managers.flavorOfPackage", "Managers.packagesOf",
                "Managers.isPackageOfFlavor", "Managers.versionMatches")
    app_missing = [s for s in app_uses if s not in jtext]
    check(not app_missing,
          "MainActivity builds menus and checks from Managers",
          "MainActivity misses generated manager usage: " + ", ".join(app_missing))
    check("Managers.FLAVORS" in pjtext,
          "KernelProfiles.java takes its flavors from Managers.FLAVORS",
          "KernelProfiles.java does not reference Managers.FLAVORS")

    # Generated files are the only place that carries manager package, version
    # and display name literals.
    non_generated = (("MainActivity.java", jtext), ("KernelProfiles.java", pjtext),
                     ("AssetDeployer.java", adtext), ("JobController.java", jctext),
                     ("RunHistory.java", rhtext), ("Diagnostics.java", dgtext),
                     ("ShizukuShell.java", shtext), ("Strings.java", sttext),
                     ("JobService.java", svtext), ("strings.xml", en_xml),
                     ("strings-zh-rTW.xml", zh_xml),
                     ("run.sh", rtext), ("run_99491.sh", r91),
                     ("profile_env.sh", penv))
    literal_hits = []
    for name, text in non_generated:
        for pkg in expected_aliases:
            if pkg in text:
                literal_hits.append("%s: %s" % (name, pkg))
        for ver in expected_vnames:
            if ver in text:
                literal_hits.append("%s: %s" % (name, ver))
        for m in managers:
            if m["name"] in text:
                literal_hits.append("%s: %s" % (name, m["name"]))
    check(not literal_hits,
          "manager packages, versions and names live only in managers.json and its generated files",
          "hard-coded manager literals: " + ", ".join(literal_hits[:6]))

    manifest_missing = [p for p in expected_aliases
                        if ("<package android:name=\"%s\" />" % p) not in mtext]
    check(not manifest_missing,
          "AndroidManifest queries every manager package from managers.json",
          "AndroidManifest misses manager packages: " + ", ".join(manifest_missing))

    env_src_issues = []
    for name, text in (("run.sh", rtext), ("run_99491.sh", r91)):
        if "managers.sh" not in text:
            env_src_issues.append(name + ": does not source managers.sh")
    check(not env_src_issues,
          "run.sh and run_99491.sh source managers.sh",
          "; ".join(env_src_issues))
    r98_helpers = ("manager_candidates", "manager_read_version",
                   "manager_flavor_for_pkg", "manager_paired_version",
                   "manager_version_ok", "manager_load_98260_ksud")
    r91_helpers = ("manager_candidates", "manager_read_version",
                   "manager_flavor_for_pkg", "manager_version_ok",
                   "manager_load_99491_module", "manager_check_99491_assets")
    helper_issues = (["run.sh: " + h for h in r98_helpers if h not in rtext]
                     + ["run_99491.sh: " + h for h in r91_helpers if h not in r91])
    check(not helper_issues,
          "run.sh and run_99491.sh use the generated manager helpers",
          "shell scripts miss generated helpers: " + ", ".join(helper_issues))

    # ---- 3. Rule parity between gen_profiles.py and KernelProfiles.java ----
    jsets = java_set_constants(pjtext)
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
    check(not re.search(r"static\s+final\s+String\[\]\s+FLAVORS\b", pjtext),
          "KernelProfiles.java has no hard-coded flavor array",
          "KernelProfiles.java still defines a flavor array")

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
    check("KernelProfiles.load(getAssets())" in jtext
          and "selectByRelease" in jtext,
          "MainActivity loads profiles and selects by kernel release",
          "MainActivity does not load/select profiles")
    check("CVE_PROFILE_ENV" in jtext,
          "MainActivity passes CVE_PROFILE_ENV to the shell",
          "MainActivity does not pass CVE_PROFILE_ENV")
    base_assets = java_array(adtext, "BASE_ASSETS") or []
    deploy_body = java_method_body(adtext, "static String[] deployNames(")
    check("BASE_ASSETS" in deploy_body and "profile_env.sh" in base_assets
          and "shell_common.sh" in base_assets,
          "deployNames deploys BASE_ASSETS including profile_env.sh and shell_common.sh",
          "deployNames or BASE_ASSETS misses profile_env.sh/shell_common.sh")
    check("profileAssetPaths" in deploy_body and "envAssetPath" in deploy_body,
          "deployNames resolves profile asset paths and .env",
          "deployNames does not use profile asset paths/.env")
    check("run_99491.sh" in deploy_body and "s26u_99491" in deploy_body,
          "deployNames deploys 99491 runtime files",
          "deployNames misses 99491 runtime files")
    check("ShizukuShell.shellProcess" in adtext and "tar xf -" in adtext
          and "writeTarHeader" in adtext,
          "AssetDeployer deploys every file through one tar stream",
          "AssetDeployer no longer uses one tar stream")

    code = (("MainActivity.java", jtext), ("AssetDeployer.java", adtext),
            ("JobController.java", jctext), ("RunHistory.java", rhtext),
            ("Diagnostics.java", dgtext), ("ShizukuShell.java", shtext),
            ("Strings.java", sttext), ("JobService.java", svtext),
            ("run.sh", rtext), ("run_99491.sh", r91), ("profile_env.sh", penv),
            ("shell_common.sh", sctext))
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

    # ---- 5b. MainActivity split: shell, deploy, job/log state, resources ----
    check("RemoteProcess" not in jtext and "IRemoteProcess" not in jtext
          and "static final class RemoteProcess extends Process" in shtext
          and "service.newProcess" in shtext,
          "ShizukuShell owns shell process creation and RemoteProcess",
          "MainActivity still owns RemoteProcess or ShizukuShell is incomplete")
    check("JobController.start(" in jtext and "JobController.setListener" in jtext
          and "JobController.log" in jtext
          and "JobService.start(app)" in jctext
          and "onLogsChanged" in jctext and "MAX_LINES" in jctext
          and "lines.add(line)" in jctext,
          "JobController owns job state and the process-wide log buffer",
          "JobController is missing job or log ownership")
    check("RunHistory.saveResult" in jtext and "RunHistory.lastResult" in jtext
          and "RunHistory.resetLog" in jctext and "RunHistory.appendLog" in jctext
          and "RunHistory.loadLog" in jctext and "Diagnostics.build" in jtext
          and "Diagnostics.redact" in jtext and "Intent.ACTION_SEND" in jtext
          and "ClipboardManager" in jtext
          and all(s in dgtext for s in ("uname -r", "getenforce",
                                       "/proc/modules", "versionName=",
                                       "app_log_tail:")),
          "run log/result persist and failure diagnostics cover kernel, manager, modules, SELinux and log tail",
          "persistent history or failure diagnostics are incomplete")
    start_body = java_method_body(jtext, "private void startOneClickThread()")
    export_body = java_method_body(jtext, "private void exportLogToSdcard()")
    check("prepareRecoveryReceipt" in start_body
          and "waitForRecoveryReceipt" in start_body
          and "MODULE_RECOVERY_TIMEOUT_MS = 20_000L" in jtext
          and "MODULE_RECOVERY_TIMEOUT_99491_MS = 90_000L" in jtext
          and "MODULE_RECOVERY_TIMEOUT_ONSU_MS = 75_000L" in jtext
          and "MODULE_RECOVERY_POLL_MS = 250L" in jtext
          and "MODULE_RECOVERY_SETTLE_MS" not in jtext
          and "CVE_RECEIPT_FILE" in start_body
          and "CVE_RECEIPT_FILE" in ltext
          and "write_app_receipt" in ltext
          and "write_receipt_file" in ltext
          and "cve98260_grant_root" in ltext
          and "escape_cgroups" in ltext
          and "/sys/fs/cgroup/cgroup.procs" in ltext
          and "int cve98260_grant_root(void)" in ctext
          and "kernelsu_live" in ltext
          and "/proc/modules" in ltext
          and "action_late_load_done" in ltext
          and "outer_rc=" in ltext
          and "CVE_RECEIPT_FILE" in rtext
          and "CVE_98260_FLAVOR" in rtext
          and "write_receipt_su" in rtext
          and "ONE_LATE_RC" in rtext
          and "CVE_98260_FLAVOR" in ltext
          and "trap '' HUP PIPE" not in rtext
          and "CVE_APP_PLOG" not in jtext
          and "CVE_APP_PLOG" not in rtext
          and ltext.count("setsid()") >= 2
          and "pingBinder" not in start_body
          and "R.string.module_recovery_wait" in jtext
          and "root.receipt" in jtext
          and "root.receipt" in dgtext
          and "isReceiptFromCurrentBoot" in jtext
          and "ENDGAME_LOG_NAME = \"root.endgame.log\"" in jtext
          and "ENDGAME_LOG_NAME" in java_method_body(jtext, "private File prepareRecoveryReceipt()")
          and "root.endgame.log" in dgtext
          and "endgame_log_tail:" in dgtext
          and "R.string.root_detail_receipt" in jtext
          and "CVE99491_APP_ROOT_PROOF" in jtext
          and "ShizukuShell.isAvailable()" in export_body
          and "R.string.export_skipped_shizuku" in export_body
          and "static boolean isAvailable()" in shtext
          and '"waitFor: " + err' in shtext,
          "98260 launcher writes one receipt once after module live and UMH late-load, app polls briefly, and export is skipped neutrally when Shizuku is down",
          "98260 single launcher receipt recovery or neutral export skip is incomplete")
    load_body = java_method_body(jtext, "private void loadProfilesAsync()")
    check("KernelProfiles.load(getAssets())" in load_body
          and "new Thread" in load_body and "runOnUiThread" in load_body,
          "profiles load on a background thread and update the UI on the main thread",
          "profiles are not loaded on a background thread")
    check("R.string.job_channel_name" in svtext
          and "R.string.job_notification_running" in svtext
          and all(ord(ch) < 128 for ch in svtext),
          "JobService takes notification strings from resources",
          "JobService has hard-coded notification strings")
    check("createConfigurationContext" in sttext and '"zh-TW"' in sttext
          and "SharedPreferences" in sttext,
          "Strings resolves resources with the in-app language setting",
          "Strings does not select resources by the in-app language")
    en_keys = re.findall(r'<string name="([^"]+)">', en_xml)
    zh_keys = re.findall(r'<string name="([^"]+)">', zh_xml)
    check(en_keys and len(en_keys) == len(set(en_keys))
          and len(zh_keys) == len(set(zh_keys))
          and set(en_keys) == set(zh_keys),
          "English and zh-rTW string resources define the same keys",
          "string resource keys differ between English and zh-rTW")
    res_refs = set()
    for text in (jtext, adtext, jctext, rhtext, dgtext, shtext, sttext, svtext):
        res_refs |= set(re.findall(r"R\.string\.(\w+)", text))
    missing_res = sorted(res_refs - set(en_keys))
    check(not missing_res,
          "every referenced string resource exists",
          "missing string resources: " + ", ".join(missing_res))
    unused_res = sorted(set(en_keys) - res_refs)
    check(not unused_res,
          "every string resource is referenced by app code",
          "unused string resources: " + ", ".join(unused_res))
    check("--java" in build_apk_text and "--auto-add-overlay" in build_apk_text
          and "R.java" in build_apk_text,
          "build_apk.sh compiles generated R.java and overlays both locales",
          "build_apk.sh does not compile generated R.java")
    check("@string/app_name" in mtext,
          "AndroidManifest labels use @string/app_name",
          "AndroidManifest does not use @string/app_name")

    # ---- 5c. Shell runtime helpers, result file and reduced polling ----
    check("shell_common.sh" in base_assets and "shell_common.sh" in rtext
          and "shell_common.sh" in r91,
          "shell_common.sh is deployed and sourced by both runners",
          "shell_common.sh is not deployed/sourced by both runners")
    check(all(fn in sctext for fn in ("result_init()", "result_write()",
                                      "first_pid_of()", "wait_onesu_late_load()",
                                      "wait_pid_exit()"))
          and 'echo "result=$1"' in sctext and 'echo "manager=$2"' in sctext
          and "result_init" in rtext and "result_write" in rtext
          and "result_init" in r91 and "result_write" in r91,
          "run.sh and run_99491.sh write key=value result files through shell_common.sh",
          "shared result helpers are missing from shell_common.sh or the runners")
    check("wait_onesu_late_load()" in sctext
          and "wait_onesu_late_load()" not in rtext
          and 'wait_onesu_late_load "$MGR" "$MGR_PID_BEFORE"' in rtext,
          "OneSU late-load wait lives in the shared helper and run.sh calls it",
          "OneSU late-load wait is not shared or not called correctly")
    check("wait_pid_exit()" in sctext and 'wait_pid_exit "$launcher_pid" 5' in rtext,
          "run.sh uses the shared bounded launcher-exit wait",
          "run.sh does not use the shared launcher-exit wait")
    shell_test_text = SHELL_TESTS.read_text(encoding="utf-8")
    shell_test_markers = ("missing_profile_env", "unsupported_kernel",
                          "unsupported_manager_version", "parked_zombie",
                          "payload failed and parked before loading kernelsu",
                          "result=parked", "wait_onesu_late_load",
                          "OneSU late-load complete", "reboot_required",
                          "rmg-umh-holder")
    missing_shell_tests = [m for m in shell_test_markers
                           if m not in shell_test_text]
    check(not missing_shell_tests,
          "shell flow tests cover profile, kernel, manager, parked marker, "
          "payload parking, late-load and reboot branches",
          "shell flow tests miss: " + ", ".join(missing_shell_tests))
    check("first_pid_of()" in sctext and sctext.count("pidof") == 1
          and "pidof" not in rtext
          and 'MGR_PID_BEFORE=$(first_pid_of "$MGR")' in rtext
          and '_wol_now=$(first_pid_of "$_wol_mgr")' in sctext,
          "manager pid lookup is shared by run.sh and the OneSU late-load wait",
          "duplicate or missing manager pid lookup in run.sh/shell_common.sh")
    marker_issues = []
    # run.sh keeps one manager= line in run-meta.log (file, not stdout).
    meta_mgr = len(re.findall(r'(?m)^\s*echo "manager=\$MGR"\s*$', rtext))
    if meta_mgr != 1:
        marker_issues.append("run.sh: expected one manager= line for run-meta.log only, got %d" % meta_mgr)
    if re.search(r'(?m)^\s*(?:echo|log) "manager=\$MGR"\s*$', r91):
        marker_issues.append("run_99491.sh: manager marker on stdout")
    for name, text in (("run.sh", rtext), ("run_99491.sh", r91)):
        if re.search(r'(?m)^\s*echo DONE\s*$', text):
            marker_issues.append(name + ": DONE marker on stdout")
    if "PARKED=1" in rtext or "PARKED=1" in r91:
        marker_issues.append("run.sh/run_99491.sh: PARKED=1 marker on stdout")
    if not (re.search(r'RUN_RESULT\s*=\s*"result\.env"', jtext)
            and '"rm -f " + ShizukuShell.shellQuote(resultPath)' in jtext):
        marker_issues.append("MainActivity.java: does not clear stale result.env")
    check(not marker_issues,
          "run scripts write the outcome to result.env, not stdout markers",
          "; ".join(marker_issues))
    check("resultField" in jtext and "resultPath" in jtext
          and '"done".equals(result)' in jtext and '"parked".equals(result)' in jtext
          and "PARKED=1" not in jtext and "PARKED=1" not in en_xml
          and "PARKED=1" not in zh_xml,
          "MainActivity reads outcome/manager from result.env and never shows PARKED=1",
          "MainActivity misses result.env or shows PARKED=1")
    check("flush_payload_log" in rtext and "proof_seen" in rtext
          and "park_seen" in rtext and "last_snap" in rtext
          and "new_output" in rtext and "sleep 2" in rtext,
          "run.sh reads only new payload output, snapshots on change/interval and backs off polling",
          "run.sh still snapshots or polls on every loop")

    check("versionMatches" in mgrtext and "manager_version_ok" in msh
          and "Managers.versionMatches(flavor, mv, pi.getLongVersionCode())" in jtext
          and 'manager_version_ok "$FLAVOR" "$MV" "${MGR_VC:-}"' in rtext
          and 'manager_version_ok "$flavor" "$mv" "${vc:-}"' in r91,
          "OneSU versionName/versionCode rule runs through Managers.versionMatches and manager_version_ok",
          "generated OneSU version rule is not used by the app and both scripts")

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
    for flavor in flavors:
        key = "KSUD_98260_" + flavor.upper()
        if key not in msh or ("$" + key) not in msh \
                or (key + "_SHA256") not in msh:
            missing.append(key)
    if "KSUD_ASSET" not in rtext or "KSUD_SHA" not in rtext \
            or "manager_load_98260_ksud" not in rtext:
        missing.append("KSUD_ASSET/KSUD_SHA")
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

    map_issues = []
    if 'MGR_FLAVOR="$flavor"' not in r91 \
            or 'flavor=$(manager_flavor_for_pkg "$p")' not in r91:
        map_issues.append("run_99491.sh does not detect flavors through manager_flavor_for_pkg")
    for flavor in flavors:
        key = "MODULE_99491_" + flavor.upper()
        if ('%s) MODULE_REL="$%s" ;;' % (flavor, key)) not in msh:
            map_issues.append("no MODULE_REL mapping for " + flavor)
        if ("echo %s ;;" % flavor) not in msh:
            map_issues.append("flavor never mapped: " + flavor)
    check(not map_issues,
          "run_99491.sh detects every flavor and managers.sh maps its module",
          "; ".join(map_issues))

    asset_issues = []
    for key in ("PROFILE_99491", "SYMS_99491") + tuple(
            "MODULE_99491_" + f.upper() for f in flavors):
        if ('check_required_asset "$%s" "$%s_SHA256"' % (key, key)) not in msh:
            asset_issues.append(key)
    if "manager_check_99491_assets" not in r91:
        asset_issues.append("run_99491.sh call")
    check(not asset_issues,
          "run_99491.sh checks profile, syms and module hashes through manager_check_99491_assets",
          "run_99491.sh missing 99491 asset checks: " + ", ".join(asset_issues))
    unset_line = next((line for line in r91.splitlines()
                       if line.strip().startswith("unset ")), "")
    check(all(k in unset_line for k in ("CVE99491_MODULE", "CVE99491_PROFILE",
                                        "CVE99491_SYMS", "CVE99491_KSUD")),
          "run_99491.sh ignores untrusted CVE99491 overrides",
          "run_99491.sh accepts CVE99491 override variables")

    build_text = BUILD_KSU.read_text(encoding="utf-8")
    check(all(s in build_text for s in ("--profile", "--register",
                                        "gen_profiles.py")),
          "build_ksu.sh uses profiles/assets.json",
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
    usyms_text = UPDATE_SYMS.read_text(encoding="utf-8")
    check("gen_profiles" in usyms_text and "ko_syms_asset" in usyms_text
          and "symbols_path_for" in usyms_text
          and 'model["flavors"]' in usyms_text,
          "update_ko_syms.py maps each 99491 profile to its own symbols file",
          "update_ko_syms.py not updated for per-profile symbols")

    # ---- 7. 99491 whitelist and binary ----
    endgame = poc_dir / "src" / "endgame_s26u.c"
    profile_modules = poc_dir / "src" / "profile_modules.h"
    module_hashes = []
    for profile in profiles:
        exp = profile["exploits"].get("99491")
        if not exp:
            continue
        for flavor in flavors:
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
        else:
            fail("profile_modules.h is missing: " + str(profile_modules))
        if endgame.is_file():
            etext = endgame.read_text(encoding="utf-8", errors="replace")
            check('#include "profile_modules.h"' in etext
                  and "cve99491_profile_for_release" in etext
                  and "cve99491_profile_allows_module" in etext
                  and "write_app_receipt" in etext
                  and etext.count("write_app_receipt();") == 2
                  and "APP_PROOF \"CVE99491_APP_ROOT_PROOF\"" in etext
                  and "late-load restart observed" in etext
                  and "LATE_LOAD_WAIT_MS 45000L" in etext
                  and "/proc/%s/cmdline" in etext
                  and "elog(" in etext
                  and "elog_reset" in etext
                  and "/root.endgame.log" in etext
                  and "escape_cgroups();" in etext
                  and "cgroup escape writes" in etext
                  and etext.count("parent_take_root()") >= 2
                  and "cleanup runs without su" in etext
                  and "su_cmd_timeout(\"id -u\"" in etext,
                  "endgame_s26u.c queries profile tables, writes the 99491 receipt and caps late-load wait",
                  "endgame_s26u.c misses profile tables, receipt write or late-load cap")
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
    else:
        fail("missing s26u_99491 binary")

    # ---- 7b. 98260 payload offsets version and per-kernel symbol maps ----
    for profile in profiles:
        pid = profile["id"]
        exp = profile["exploits"].get("98260")
        if not exp:
            continue
        expected = gp.payload_offsets_sha256(
            profile["core"]["kernel"]["release"], exp["offsets"], exp["struct"])
        check(exp.get("payload_offsets_sha256") == expected,
              "98260 payload offsets hash matches offsets/struct (%s)" % pid,
              "98260 payload_offsets_sha256 is stale (%s): run "
              "gen_profiles.py --print-payload-offsets-sha %s" % (pid, pid))
    for profile in profiles:
        exp = profile["exploits"].get("99491")
        if not exp:
            continue
        pid = profile["id"]
        spath = REPO_POC / "symbols" / (pid + ".json")
        if not spath.is_file():
            fail("missing per-kernel symbols file: poc/99491/symbols/%s.json" % pid)
            continue
        try:
            sdata = json.loads(spath.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            fail("bad symbols file poc/99491/symbols/%s.json: %s" % (pid, exc))
            continue
        syms = sdata.get("symbols") if isinstance(sdata, dict) else None
        problems = []
        if not isinstance(syms, list) or not syms:
            problems.append("no symbols array")
        else:
            for item in syms:
                if not isinstance(item, dict):
                    problems.append("non-object entry")
                    break
                name = item.get("name")
                addr = item.get("address")
                if not isinstance(name, str) or not name:
                    problems.append("bad symbol name")
                    break
                if not isinstance(addr, str) or not re.fullmatch(r"0x[0-9a-f]+", addr):
                    problems.append("bad address for %s" % name)
                    break
        check(not problems,
              "per-kernel symbols file is valid (%s, %d entries)"
              % (pid, len(syms) if isinstance(syms, list) else 0),
              "poc/99491/symbols/%s.json invalid: %s"
              % (pid, "; ".join(problems)))
    proc = subprocess.run(
        [sys.executable, str(UPDATE_SYMS), "--check"],
        cwd=str(ROOT), capture_output=True, text=True)
    check(proc.returncode == 0,
          "update_ko_syms.py --check passes with per-kernel symbol maps",
          "update_ko_syms.py --check failed: "
          + (proc.stderr.strip() or proc.stdout.strip()))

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
        for flavor in flavors:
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
        if not apk.is_file():
            fail("missing APK: " + str(apk))
        else:
            digest = sha256(apk)
            with zipfile.ZipFile(apk) as z:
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
