# How to add a new manager or version

This file explains which files to change and which assets to rebuild when you
add a new version (for example KernelSU v3.3.3) or a new manager (a new SU app).

Before you change a manager, also read
[`manager-integration-checklist.md`](manager-integration-checklist.md). It
records the OneSU Manager v1.0 problems fixed in v2.1.1 and the checks that
must pass so those problems do not return.

Current support:

- 98260 exploit: OneSU Manager v1.0, KernelSU v3.3.2, KernelSU-Next v3.4.2.
- 99491 exploit: the same managers as 98260, including OneSU Manager v1.0.

Asset paths and SHA-256 values live in `app/assets/profiles/assets.json`.
Profiles, code and scripts refer to asset IDs only and must not hard-code
asset file names. The profiles are in `app/assets/profiles/`:

- `index.json`: list of kernel profiles.
- `assets.json`: kind, path and sha256 of every asset.
- `core/<ID>.json`: kernel data (release, device model, and so on).
- `exploit_98260/<ID>.json`: 98260 payload, ksud, offsets and struct.
- `exploit_99491/<ID>.json`: 99491 profile, ko-syms and module asset IDs.

After you change a profile, run `python scripts/gen_profiles.py` to generate
`src/kernel_profile.h`, the shell `app/assets/profiles/<ID>.env` file and
`poc/99491/src/profile_modules.h`.

## 1. Names and mapping

Each manager has a short flavor name. File names, profile keys and branches
use this name.

| flavor | Manager | Package | Version check |
|---|---|---|---|
| `onesu` | OneSU Manager v1.0 | `one.su.kernelsu` (also `.pr`) | versionName `32778-6` or versionCode 32778 |
| `ksu332` | KernelSU v3.3.2 | `me.weishu.kernelsu` (also `.pr`) | versionName `3.3.2` |
| `ksun` | KernelSU-Next v3.4.2 | `com.rifsxd.ksunext` (also `.pr`) | versionName `3.4.2` |

## 2. Add a new version of an existing manager

Use KernelSU v3.3.2 as the example. Assume the new version is vX.Y.Z and the
new flavor is `ksuXYZ`. Both the 98260 and 99491 exploits must offer it. The
examples use profile ID `S9380ZHSFDZL1`.

If this is a completely new flavor (not only a new version), first add
`ksuXYZ` to `FLAVORS_98260` or `FLAVORS_99491` in
`scripts/gen_profiles.py`, and to the matching constants in
`app/src/com/shunyung/rootmygalaxy/KernelProfiles.java`. The two files must
agree or `check_consistency.py` fails. Also add the asset ID for `ksuXYZ` to
`ksud` (98260) and `modules` (99491) in the profile JSON.

### 2.1 Get the source and the Samsung patch

1. Get the source of the new KernelSU version. Pin the tag or commit.
2. Apply the patch of the previous version to the new source and resolve
   conflicts. The patches are in
   `Root-My-Galaxy-Payloads-main/kernelsu/patches/`.
3. Save the result as
   `kernelsu/patches/KernelSU-vX.Y.Z-samsung-kdp-rkp-defex.patch`.
4. Run `git apply --check` on a clean copy of the new source to confirm that
   the patch applies.
5. Confirm that the Samsung KDP, RKP and DEFEX fixes are still present,
   especially in `kernel/Kbuild`, `kernel/core/init.c`,
   `kernel/hook/tp_marker.c`, `kernel/hook/arm64/patch_memory.c`,
   `kernel/feature/selinux_hide.c` and `userspace/ksud/src/late_load.rs`.

### 2.2 Build the module (for 99491)

In the patched source tree, run:

```bash
bash scripts/build_ksu.sh module --src <patched KSU tree> --flavor ksuXYZ --profile S9380ZHSFDZL1 --register
```

The script builds in the Docker DDK container
(`ghcr.io/ylarod/ddk-min:android15-6.6-20260828`). The release comes from the
core profile's `kernel.release` (`--profile` defaults to the first profile;
`--release` overrides it). It sets `CONFIG_KSU=m`,
`CONFIG_KSU_SAMSUNG_KDP=y`, `CONFIG_KSU_SAMSUNG_RKP=y` and
`CONFIG_KSU_SAMSUNG_DEFEX=y`, checks the vermagic, and writes the module (to
the path registered for the asset ID, or by default
`app/assets/99491_module_ksuXYZ.ko`). It prints the SHA-256 and a JSON entry
for `assets.json`. With `--register`, it adds or updates the `module` entry and
`sha256` in `assets.json` (default ID
`module_99491_<flavor>_<lowercase profile>`); `--asset-id` selects another ID.
It no longer edits `endgame_s26u.c`. Use `--image` or `--out` to change the
defaults. For `--flavor onesu`, the script passes the OneSU package, official
certificate size/hash and `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2778` to
`make`, then runs `scripts/onesu_module_check.py`; it fails if the module
version is not 32778 or the package/certificate is wrong.

### 2.3 Build `ksud` (for 98260)

In the patched source tree, run:

```bash
bash scripts/build_ksu.sh ksud --src <patched KSU tree> --flavor ksuXYZ --profile S9380ZHSFDZL1 --register
```

The script builds `ksud` for `aarch64-linux-android` with Rust. It sets
`LIBCLANG_PATH` to the `bin` folder of the NDK and writes to the registered
asset path, or by default
`app/assets/ksud-ksuXYZ-pa3q-S9380ZHSFDZL1-kdp`. With `--register` (or
`--asset-id <ID>`) it adds or updates the `ksud` entry and `sha256` in
`assets.json` (default ID `ksud_<flavor>_<lowercase profile>`); without it, it
only prints the hash and JSON entry. After the build, confirm the new version
with `strings` or version output. For `--flavor onesu`, the script sets
`KSU_PACKAGE_NAME=one.su.kernelsu`, checks the module to embed before the
build, and checks the module extracted from the built `ksud` afterwards; it
fails if the version is not 32778 or the certificate is wrong.

### 2.4 Update the profiles

1. Put the registered module asset ID in `modules.<flavor>` in
   `app/assets/profiles/exploit_99491/S9380ZHSFDZL1.json`.
2. Put the ksud asset ID in `ksud.<flavor>` in
   `app/assets/profiles/exploit_98260/S9380ZHSFDZL1.json`.
3. Run `python scripts/gen_profiles.py` to regenerate
   `src/kernel_profile.h`, `app/assets/profiles/S9380ZHSFDZL1.env` (with the
   new `KSUD_98260_<FLAVOR>`, `MODULE_99491_<FLAVOR>` and `_SHA256` keys) and
   the `poc/99491/src/profile_modules.h` whitelist. Do not edit the module
   hashes in `endgame_s26u.c` by hand.

### 2.5 Update the 99491 symbol table

After the profile references the new module and you regenerate, run:

```bash
python scripts/update_ko_syms.py --check   # check only, do not write
python scripts/update_ko_syms.py           # add missing symbols
```

The script finds the symbol table from the 99491 profile's `ko_syms_asset`
through `assets.json`, and reads the undefined symbols of every module in
`modules` (no filename glob). For each missing symbol, it takes the address
from `poc/99491/symbols.json`, adds the entry, sorts the table and updates
`symbol_count`. A symbol that is not in `symbols.json` is an error. Use
`--symbols` to set another JSON file and `--syms` to set another ko-syms file.

### 2.6 Rebuild `s26u_99491`

First confirm that `python scripts/gen_profiles.py` ran, then in
`S25/CVE-2026-98260-root`, run:

```bash
bash scripts/rebuild_s26u.sh
```

The script renames `main` in `app/native/ko_patch.c`, compiles the three files
in `poc/99491/src` and the ko_patch file with NDK clang (flags
`-O2 -g0 -fPIE -pie -static -pthread`), strips symbols with `llvm-strip`,
replaces `app/assets/s26u_99491`, and prints the SHA-256. `endgame_s26u.c` and
`ko_patch.c` are in this repository, so the default paths work from a clean
clone; `endgame_s26u.c` uses the `profile_modules.h` whitelist generated by
`scripts/gen_profiles.py` and has no `#define MODULE_SHA256_*`. Use `POC_DIR`,
`KO_PATCH` or `ANDROID_NDK_HOME` to change the paths, or `--out` to write to
another file.

### 2.7 Change the app (`MainActivity.java`, `KernelProfiles.java`)

Check and add each item:

- `KernelProfiles.java`: add a new flavor to `FLAVORS_98260`/`FLAVORS_99491`
  and keep it equal to `scripts/gen_profiles.py`.
- `MANAGER_NAMES`, `MANAGER_PKGS`: add one row to the 98260 menu.
- `MANAGER_NAMES_99491`, `MANAGER_PKGS_99491`, `FLAVORS_99491`: add one row
  and its flavor to the 99491 menu.
- `isFlavorPkg()`: add `case "ksuXYZ": return mv.equals("X.Y.Z");`.
- `installedPkgForFlavor()`: add the new flavor to the same-package branch.
- `resolve99491Manager()`: add the new flavor to the auto-detect list.
- `selectedFlavor()`: if the ksu branch now holds more than one ksud, add the
  new file to that branch.
- `deployNames()`: assets are deployed from the active profile and
  `assets.json`; no file name needs to be added. Change it only for new
  non-asset runtime files such as `s26u_99491`.
- About text and error messages: add the new version.
- Use the label "SU manager" and the name "Root My Galaxy".

### 2.8 Change the scripts

- `app/assets/profile_env.sh` (the `.env` loader shared by `run.sh` and
  `run_99491.sh`): add `KSUD_98260_<FLAVOR>`, `MODULE_99491_<FLAVOR>` and their
  `_SHA256` keys for a new flavor.
- `app/assets/run.sh`: add the new version to `case "$MV"` of the package,
  set `PAIRED_VER`, and set `KSUD_ASSET="$KSUD_98260_<FLAVOR>"` from `.env` (do
  not hard-code a file name).
- `app/assets/run_99491.sh`:
  - Add `elif [ "$mv" = "X.Y.Z" ]; then flavor=ksuXYZ` to the version check.
  - Map the flavor to `MODULE_REL="$MODULE_99491_<FLAVOR>"` in
    `case "$MGR_FLAVOR"`.
  - Update the `for f in ...` list only for new non-asset static files.
  - Update the `FAIL=` messages.

### 2.9 Update docs and build

1. `README.md`, `README.zh-TW.md`: add the version to the support list and
   module list. If you did not test it on a device, say so.
2. `THIRD_PARTY_NOTICES.md`: add the license and source of the new module and
   `ksud`.
3. Run `python scripts/gen_profiles.py` to regenerate, then run
   `bash scripts/release_apk.sh`. It builds the APK, updates the APK SHA-256 in
   both README files with `scripts/sync_apk_sha.py`, and runs all checks.

### 2.10 Check

```bash
python scripts/gen_profiles.py --check              # generated files in sync
python scripts/check_consistency.py                 # all checks
python scripts/check_consistency.py --skip-apk      # skip APK contents
python scripts/check_consistency.py --ksu-src <clean KSU tree> \
    --patch <patch file>                            # also check the patch applies
```

The checker verifies:

- Profile validation; the field and flavor rules in the app and in
  `gen_profiles.py` agree; `gen_profiles.py --check` passes.
- Every `assets.json` path exists, its SHA-256 matches, every reference
  exists with the right kind, and no asset is unused; profiles contain no
  asset paths; core, 98260 and 99491 fields stay separate.
- The 98260 and 99491 manager menus, arrays, flavors and package aliases
  agree.
- `isFlavorPkg`, `installedPkgForFlavor`, `resolve99491Manager` and
  `selectedFlavor` handle every flavor.
- The App and shell scripts contain no hard-coded asset paths or profile IDs;
  `run.sh` and `run_99491.sh` use `.env` variables, the release check and
  hash verification.
- `profile_modules.h` holds only the profile module hashes, `endgame_s26u.c`
  has no `MODULE_SHA256`, and `s26u_99491` contains every current module hash
  and no old hash.
- `ko-syms` has no duplicates, has the right count, matches the profile
  release, and covers all undefined symbols of the profile's modules.
- `sh -n` passes for every script.
- Every file in `app/assets` is in the APK with the same content, and both
  README files list the SHA-256 of the APK in `dist/`.

Test both exploits on a real device. If you did not test, write
"not device-tested" in the docs.

## 3. Add a completely new manager

Do all steps in section 2, plus:

1. Pick a new flavor name that does not exist yet, and add it to
   `FLAVORS_98260`/`FLAVORS_99491` in `scripts/gen_profiles.py` and the
   matching constants in `KernelProfiles.java`.
2. **98260**:
   - Add the same Samsung patch to the new manager source, or confirm that it
     already supports Samsung KDP/RKP/DEFEX.
   - Build the paired `ksud` asset with
     `build_ksu.sh ksud ... --flavor <flavor> --profile <ID> --register`, and
     put the asset ID in the profile's `ksud.<flavor>`.
   - Add a `case` for the package in `run.sh`. Set `PAIRED_VER` and
     `KSUD_ASSET="$KSUD_98260_<FLAVOR>"`.
   - Add the package and its aliases to `MANAGER_VARIANTS` and
     `MANAGER_ALIASES` in `MainActivity.java`. Add the new flavor to
     `selectedFlavor()`.
3. **99491**:
   - Build the android15-6.6 module from this manager version and patch it
     for Samsung; register the asset with
     `build_ksu.sh module ... --flavor <flavor> --profile <ID> --register`,
     then put the asset ID in the profile's `modules.<flavor>`.
   - Run `python scripts/gen_profiles.py` to regenerate the whitelist and
     `.env`.
   - Complete the `ko-syms` table.
   - Add the manager to `ALL_MANAGERS`, the package candidates and the `case`
     blocks in `run_99491.sh`.
   - Add the new flavor to `isFlavorPkg()`, `installedPkgForFlavor()` and
     `resolve99491Manager()`.
4. If the module needs different `ko_patch` handling (for example a module
   has no `ksu_manager_appid` scalar), add a branch in `endgame_s26u.c`.
5. Add the new manager license and source URL to `THIRD_PARTY_NOTICES.md`.
6. Build the APK and test it on a real device.

## 4. Common errors

- `uapi/supercall.h` not found: add `-I$(KSU_KERNEL_DIR)/..` to both
  `ccflags-y` and `KSU_RUNNER_CFLAGS` in `kernel/Kbuild`.
- OneSU-Manager v1.0 build: apply
  `poc/99491/patches/onesu-samsung-rkp-safe.patch` and
  `poc/99491/patches/onesu-manager-kbuild-include.patch`; the default kernel
  package is `one.su.kernelsu`. Before building the paired `ksud`, copy the
  built module to `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko`,
  run the upstream `scripts/setup_cargo_config.py --ndk-root <NDK>`, and
  build with `KSU_PACKAGE_NAME=one.su.kernelsu`. License: GPL-3.0. The official
  OneSU Manager v1.0 release APK certificate is size `0x358` and SHA-256
  `bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc`; pass
  those as `KSU_EXPECTED_SIZE` and `KSU_EXPECTED_HASH` when building the
  module, because the upstream Kbuild defaults do not match the release APK
  and late-load cannot crown the manager without the correct values. Also
  pass `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2778` (or build in a git
  checkout with 2778 commits) so the module reports version `32778`; without
  `.git`, Kbuild falls back to version `16` and the manager shows `16-6`.
- 98260 root succeeds but the manager says "not installed": the module
  certificate does not match the released manager APK. 98260 checks it in
  `track_throne()`; 99491 writes `ksu_manager_appid` through `ko_patch` and
  can hide the mismatch. Rebuild both the module and the module embedded in
  `ksud` with the official certificate (`KSU_EXPECTED_SIZE`,
  `KSU_EXPECTED_HASH`), update `assets.json`, run `gen_profiles.py`, rebuild
  `s26u_99491`, and rebuild the APK.
- OneSU shows `Version: 16-6` instead of `32778-6`: rebuild with
  `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2778`, confirm the build log says
  `KernelSU version: 32778`, and check `do_get_info` in the `.ko`.
- Device freezes after OneSU 99491 root: do not run OneSU stages, module
  mounts, or `service.sh` again after `late-load` succeeds; run them only in
  the `!late_ok` fallback.
- 98260 and 99491 menus differ: keep both menu arrays, labels and order
  identical; `check_consistency.py` checks this. Update
  `PREF_MANAGER_98260_ORDER` migration if the saved order changes.
- bindgen panic: set `LIBCLANG_PATH` to the `bin` folder of the NDK.
- vermagic mismatch: change `utsrelease.h` and `kernel.release` inside the
  container to the target release before you build.
- `gen_profiles.py` reports an unused asset: put the asset ID registered by
  `--register` into the matching exploit profile, then run
  `python scripts/gen_profiles.py` again.
- 99491 rejects the module: check the module SHA-256 in `assets.json` and the
  `modules.<flavor>` asset ID in the profile, then rerun `gen_profiles.py` and
  `rebuild_s26u.sh` (`profile_modules.h` updates the whitelist).
- Script cannot find a file: check `assets.json`, the profile references and
  `.env` are in sync, and redeploy the app.
