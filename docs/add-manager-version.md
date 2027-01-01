# How to add a new manager or version

This file explains which files to change and which assets to rebuild when you
add a new version (for example KernelSU v3.3.3) or a new manager (a new SU app).

Before you change a manager, also read
[`manager-integration-checklist.md`](manager-integration-checklist.md). It
records the checks that must pass so manager problems do not return.

Current support:

- 98260 exploit: KernelSU v3.3.2, KernelSU-Next v3.5.0.
- 99491 exploit: the same managers as 98260.

Asset paths and SHA-256 values live in `app/assets/profiles/assets.json`.
Profiles, code and scripts refer to asset IDs only and must not hard-code
asset file names. The profiles are in `app/assets/profiles/`:

- `index.json`: list of kernel profiles.
- `assets.json`: kind, path and sha256 of every asset.
- `core/<ID>.json`: kernel data (release, device model, and so on).
- `exploit_98260/<ID>.json`: 98260 payload, ksud, offsets and struct.
- `exploit_99491/<ID>.json`: 99491 profile, ko-syms and module asset IDs.
- `managers.json`: SU manager catalog (flavor, name, packages, version rules,
  label notes).

After you change a profile, run `python scripts/gen_profiles.py` to generate
`src/kernel_profile.h`, the shell `app/assets/profiles/<ID>.env` file,
`app/assets/profile_env.sh`, `poc/99491/src/profile_modules.h`,
`app/assets/managers.sh` and `app/src/com/shunyung/rootmygalaxy/Managers.java`.
`profile_env.sh`, `managers.sh` and `Managers.java` are generated files; do
not edit them by hand.

## 1. Names and mapping

Each manager has a short flavor name. File names, profile keys and branches
use this name.

| flavor | Manager | Package | Version check |
|---|---|---|---|
| `ksu332` | KernelSU v3.3.2 | `me.weishu.kernelsu` (also `.pr`) | versionName `3.3.2` |
| `ksun` | KernelSU-Next v3.5.0 | `com.rifsxd.ksunext` (also `.pr`) | versionName `3.5.0` |

## 2. Add a new version of an existing manager

Use KernelSU v3.3.2 as the example. Assume the new version is vX.Y.Z and the
new flavor is `ksuXYZ`. Both the 98260 and 99491 exploits must offer it. The
examples use profile ID `S9380ZHSFDZL1`.

If this is a completely new flavor (not only a new version), add an entry to
the `managers` array in `app/assets/profiles/managers.json` (`flavor`, `name`,
`packages`, `version`), then run `python scripts/gen_profiles.py`. This
updates `Managers.java`, `managers.sh` and `profile_env.sh`. Also add the
asset ID for `ksuXYZ` to `ksud` (98260) and `modules` (99491) in the profile
JSON.

### 2.1 Get the source and the Samsung patch

1. Get the source of the new KernelSU version. Pin the tag or commit.
2. Apply the patch of the previous version to the new source and resolve
   conflicts. Patches are in `Root-My-Galaxy-Payloads-main/kernelsu/patches/`
   (older releases) or this repository's `poc/99491/patches/`.
3. Save the result in this repository under `poc/99491/patches/`
   (`KernelSU-vX.Y.Z-samsung-kdp-rkp-defex.patch` or
   `KernelSU-Next-vX.Y.Z-samsung-kdp-rkp-defex.patch`) without modifying
   `Root-My-Galaxy-Payloads-main/`.
4. Run `git apply --check` on a clean copy of the new source to confirm that
   the patch applies.
5. Confirm that the Samsung KDP, RKP and DEFEX fixes are still present,
   especially in `kernel/Kbuild`, `kernel/core/init.c`,
   `kernel/hook/tp_marker.c`, `kernel/hook/arm64/patch_memory.c`,
   `kernel/feature/selinux_hide.c` and `userspace/ksud/src/late_load.rs`.

#### KernelSU-Next v3.5.0

The conflict-resolved patch for KernelSU-Next v3.5.0 (tag `v3.5.0`, commit
`11c5ff88`) is saved in this repository at
`poc/99491/patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch`
(SHA-256
`25448fb78924daf50f507dece19bc052052908682e5b46dcfea53e653f29687f`).
It changes 19 files: Samsung KDP/RKP/DEFEX support, the SELinux hide and
syscall-hook kprobe fallbacks (including `selinux_inode_setxattr` and
`sel_sidtab_hash_stats_ops.read` for "Hide SELinux modifications"), DEFEX credential synchronization, the
`ksud` `finish_install`/`utils.rs` changes, and `-I$(KSU_KERNEL_DIR)/..`
in both `ccflags-y` and `KSU_RUNNER_CFLAGS` for the new `preinit/runner`.
Without the runner include path the build fails with
`'uapi/supercall.h' file not found`. The patch also backports KernelSU-Next
PR #1819: `ksud late-load --package-name` passes `manager_pkg=` to the
kernel, and the unpinned module filters `/data/app` to that package instead
of inspecting every APK during module init.

To rebuild the module and `ksud` from a clean checkout:

```bash
git clone --branch v3.5.0 --single-branch \
  https://github.com/KernelSU-Next/KernelSU-Next.git ../ksu-next-v3.5.0
cd ../ksu-next-v3.5.0
git rev-list --count HEAD    # must be 3808 -> KernelSU version 33808
PATCH=../CVE-2026-98260-root/poc/99491/patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch
git apply --check "$PATCH"
git apply "$PATCH"
cd ../CVE-2026-98260-root
# The module build needs Docker Desktop running.
bash scripts/build_ksu.sh module --src ../ksu-next-v3.5.0 \
  --flavor ksun --profile S9380ZHSFDZL1 --register
cp app/assets/99491_module_ksun.ko \
  ../ksu-next-v3.5.0/userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko
bash scripts/build_ksu.sh ksud --src ../ksu-next-v3.5.0 \
  --flavor ksun --profile S9380ZHSFDZL1 --register
```

Use a full clone, not `--depth 1`; if the checkout is shallow, run
`git fetch --unshallow` before building so Kbuild derives version `33808`
from 3808 commits. The patch keeps the KernelSU-Next default manager
certificate size `0x3e6` and SHA-256
`79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7`, which
matches the official v3.5.0 APK. `scripts/build_ksu.sh` derives
`KSU_GIT_TAG` from `git describe --tags --abbrev=0` in `--src` and passes it
to Kbuild because the Docker build excludes `.git`. Check that the module
build log prints `KernelSU-Next version: 33808` and
`KernelSU-Next tag: v3.5.0`, and that `ksud` contains `33808`, `3.5.0` and
`manager_pkg=`. `scripts/build_ksu.sh ksud` detects the KernelSU-Next
`userspace/ksud` Cargo layout and sets the NDK linker and bindgen paths
itself; the Rust target `aarch64-linux-android` must be installed.

Both `--register` commands update the `sha256` values for
`module_99491_ksun_s9380zhsfdzl1` and `ksud_ksun_s9380zhsfdzl1` in
`app/assets/profiles/assets.json` and regenerate the generated profiles.
Then run:

```bash
python scripts/gen_profiles.py
python scripts/update_ko_syms.py --check
# Only if symbols are missing:
python scripts/update_ko_syms.py
bash scripts/rebuild_s26u.sh
python scripts/check_consistency.py --skip-apk
```

To build a test APK without changing the release APK:
`OUT="$PWD/.build/check/RootMyGalaxy-S25-v2.2.0-ksun350.apk" bash build_apk.sh`.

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
defaults.

### 2.3 Build `ksud` (for 98260)

In the patched source tree, run:

```bash
bash scripts/build_ksu.sh ksud --src <patched KSU tree> --flavor ksuXYZ --profile S9380ZHSFDZL1 --register
```

The script builds `ksud` for `aarch64-linux-android` with Rust. It sets the
NDK linker and bindgen paths and writes to the registered asset path, or by
default
`app/assets/ksud-ksuXYZ-pa3q-S9380ZHSFDZL1-kdp`. With `--register` (or
`--asset-id <ID>`) it adds or updates the `ksud` entry and `sha256` in
`assets.json` (default ID `ksud_<flavor>_<lowercase profile>`); without it, it
only prints the hash and JSON entry. For KernelSU-Next source trees, which
keep `Cargo.toml` under `userspace/ksud`, the script builds from that
directory and reads the binary from
`userspace/ksud/target/aarch64-linux-android/release/ksud`. After the build,
confirm the new version with `strings` or version output.

### 2.4 Update the profiles

1. Put the registered module asset ID in `modules.<flavor>` in
   `app/assets/profiles/exploit_99491/S9380ZHSFDZL1.json`.
2. Put the ksud asset ID in `ksud.<flavor>` in
   `app/assets/profiles/exploit_98260/S9380ZHSFDZL1.json`.
3. Run `python scripts/gen_profiles.py` to regenerate
   `src/kernel_profile.h`, `app/assets/profiles/S9380ZHSFDZL1.env` (with the
   new `KSUD_98260_<FLAVOR>`, `MODULE_99491_<FLAVOR>` and `_SHA256` keys),
   the `poc/99491/src/profile_modules.h` whitelist, `Managers.java`,
   `managers.sh` and `profile_env.sh`. Do not edit the module hashes in
   `endgame_s26u.c` by hand.

### 2.5 Update the 99491 symbol table

After the profile references the new module and you regenerate, run:

```bash
python scripts/update_ko_syms.py --check   # check only, do not write
python scripts/update_ko_syms.py           # add missing symbols
```

The script finds the symbol table from the 99491 profile's `ko_syms_asset`
through `assets.json`, and reads the undefined symbols of every module in
`modules` (no filename glob). For each missing symbol, it takes the address
from the kernel symbol map of that profile,
`poc/99491/symbols/<profile id>.json`, adds the entry, sorts the table and
updates `symbol_count`. A symbol that is not in the map is an error. Use
`--symbols` to set another JSON file and `--syms` to set another ko-syms file.

### 2.6 Rebuild `s26u_99491`

First confirm that `python scripts/gen_profiles.py` ran, then in
`S25/CVE-2026-98260-root`, run:

```bash
bash scripts/rebuild_s26u.sh
```

The script compiles the three files in `poc/99491/src` and
`app/native/ko_patch.c` with NDK clang (flags
`-O2 -g0 -fPIE -pie -static -pthread -DKO_PATCH_NO_MAIN`), strips symbols with
`llvm-strip`, replaces `app/assets/s26u_99491`, and prints the SHA-256.
`KO_PATCH_NO_MAIN` makes `ko_patch.c` define `ko_patch_cli()` instead of
`main()`; no sed rewrite of the source is needed. `build_apk.sh` runs this
script and updates `app/assets/s26u_99491` only if the rebuilt binary differs.
`endgame_s26u.c` and `ko_patch.c` are in this repository, so the default paths
work from a clean clone; `endgame_s26u.c` uses the `profile_modules.h` whitelist generated by
`scripts/gen_profiles.py` and has no `#define MODULE_SHA256_*`. Use `POC_DIR`,
`KO_PATCH` or `ANDROID_NDK_HOME` to change the paths, or `--out` to write to
another file.

### 2.7 Change the app (`MainActivity.java`, `KernelProfiles.java`, `AssetDeployer.java`)

The manager catalog lives in `app/assets/profiles/managers.json`, and
`gen_profiles.py` generates `Managers.java` from it. To add a flavor or
version:

- Change only `managers.json`, then run `python scripts/gen_profiles.py`. The
  `MainActivity.java` menus, labels, About text, error messages and
  `isFlavorPkg()`, `installedPkgForFlavor()` and `resolve99491Manager()` take
  their data from `Managers`; no list needs a manual edit.
- `KernelProfiles.java` uses `Managers.FLAVORS`; no edit is needed.
- Add the new package (also `.pr`) to the `<queries>` block in
  `app/AndroidManifest.xml`; `check_consistency.py` verifies that it covers
  every package in `managers.json`.
- Do not write package, version or name strings back into app Java source or
  shell scripts; `check_consistency.py` checks this.
- UI strings live in `app/res/values/strings.xml` (English) and
  `app/res/values-zh-rTW/strings.xml` (Traditional Chinese); keep the keys in
  sync. `Strings.java` selects them with the in-app language setting.
- `AssetDeployer.deployNames()`: assets are deployed from the active profile and
  `assets.json`; no file name needs to be added. Change it only for new
  non-asset runtime files such as `s26u_99491`. `AssetDeployer.deploy()`
  verifies every asset, streams them and `libmagicroot.so` through one `tar`
  command, then checks sizes and modes.
- Use the label "SU manager" and the name "Root My Galaxy".

### 2.8 Change the scripts

- `app/assets/profile_env.sh`, `app/assets/managers.sh` and `Managers.java`
  are generated by `gen_profiles.py`; do not edit them by hand. The
  `KSUD_98260_<FLAVOR>`, `MODULE_99491_<FLAVOR>` and `_SHA256` keys for a new
  flavor are added to `.env` and the `profile_env.sh` whitelist
  automatically.
- `app/assets/run.sh` and `run_99491.sh` source `managers.sh` and use
  `manager_candidates`, `manager_read_version`, `manager_flavor_for_pkg`,
  `manager_version_ok`, `manager_load_98260_ksud`/`manager_load_99491_module`
  and `manager_check_99491_assets`; no script edit is needed for a new flavor.
  Update the `for f in ...` list in `run_99491.sh` only for new non-asset
  static files.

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
- `managers.json` agrees with the generated `Managers.java` and `managers.sh`,
  and `run.sh` and `run_99491.sh` use the generated helper functions.
- The app and shell scripts contain no hard-coded manager packages, versions
  or names.
- The version rule in `Managers.versionMatches`/`manager_version_ok` matches
  each manager entry in `managers.json` (for example KernelSU v3.3.2
  versionName `3.3.2` and KernelSU-Next v3.5.0 versionName `3.5.0`).
- The App and shell scripts contain no hard-coded asset paths or profile IDs;
  `run.sh` and `run_99491.sh` use `.env` variables, the release check and
  hash verification.
- `profile_modules.h` holds only the profile module hashes, and
  `s26u_99491` contains every current module hash.
- `VERSION` matches `AndroidManifest.xml` and generated `AppVersion.java`
  (`sync_version.py --check`); `MainActivity` reads `AppVersion.NAME`;
  `build_apk.sh`, `release_apk.sh`, `ko_patch.c` (`KO_PATCH_NO_MAIN`) and
  the CI workflow match this flow (CI runs `sh -n` and `bash -n` shell syntax
  checks, Python syntax, `sync_version.py --check`, `gen_profiles.py --check`,
  `tests/shell_flows.sh` and the skip-APK checks); both READMEs point to the
  current APK on GitHub Releases.
- `ko-syms` has no duplicates, has the right count, matches the profile
  release, and covers all undefined symbols of the profile's modules.
- `sh -n` passes for every app asset script (CI also runs `bash -n` on
  `build_apk.sh`, `scripts/*.sh` and `tests/shell_flows.sh`).
- Every file in `app/assets` is in the APK with the same content, and both
  README files list the SHA-256 of the APK in `dist/`.

Test both exploits on a real device. If you did not test, write
"not device-tested" in the docs.

## 3. Add a completely new manager

Do all steps in section 2, plus:

1. Pick a new flavor name that does not exist yet and add an entry to the
   `managers` array in `app/assets/profiles/managers.json` (`flavor`, `name`,
   `packages`, `version`; optional `label_note_en`/`label_note_zh`, which must
   be a pair), then run `python scripts/gen_profiles.py`. This updates
   `Managers.java`, `managers.sh` and `profile_env.sh`; `KernelProfiles.java`
   and both shell scripts need no edit.
2. **98260**:
   - Add the same Samsung patch to the new manager source, or confirm that it
     already supports Samsung KDP/RKP/DEFEX.
   - Build the paired `ksud` asset with
     `build_ksu.sh ksud ... --flavor <flavor> --profile <ID> --register`, and
     put the asset ID in the profile's `ksud.<flavor>`.
3. **99491**:
   - Build the android15-6.6 module from this manager version and patch it
     for Samsung; register the asset with
     `build_ksu.sh module ... --flavor <flavor> --profile <ID> --register`,
     then put the asset ID in the profile's `modules.<flavor>`.
   - Run `python scripts/gen_profiles.py` to regenerate the whitelist, `.env`,
     `Managers.java`, `managers.sh` and `profile_env.sh`.
   - Complete the `ko-syms` table.
4. Add the new package (also `.pr`) to the `<queries>` block in
   `AndroidManifest.xml`.
5. If the module needs different `ko_patch` handling (for example a module
   has no `ksu_manager_appid` scalar), add a branch in `endgame_s26u.c`.
6. Add the new manager license and source URL to `THIRD_PARTY_NOTICES.md`.
7. Build the APK and test it on a real device.

## 4. Common errors

- `uapi/supercall.h` not found: add `-I$(KSU_KERNEL_DIR)/..` to both
  `ccflags-y` and `KSU_RUNNER_CFLAGS` in `kernel/Kbuild`.
- 98260 root succeeds but the manager says "not installed": the module
  certificate does not match the released manager APK. 98260 checks it in
  `track_throne()`; 99491 writes `ksu_manager_appid` through `ko_patch` and
  can hide the mismatch. Rebuild both the module and the module embedded in
  `ksud` with the official certificate (`KSU_EXPECTED_SIZE`,
  `KSU_EXPECTED_HASH`), update `assets.json`, run `gen_profiles.py`, rebuild
  `s26u_99491`, and rebuild the APK.
- 98260 and 99491 menus differ: both exploits share the same catalog from
  `managers.json`; `check_consistency.py` checks that the generated files
  agree. Update the `PREF_MANAGER_98260_ORDER` migration if the saved order
  changes.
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
