# How to add a new manager or version

This file explains which files to change and which assets to rebuild when you
add a new version (for example KernelSU v3.3.3) or a new manager (a new SU app).

Current support:

- 98260 exploit: KernelSU (v3.3.1, v3.3.2), KernelSU-Next v3.4.2,
  BakaSU/ReSukiSU v4.2.0-rc3.
- 99491 exploit: OneSU v3.3.1, plus all managers of 98260.

## 1. Names and mapping

Each manager has a short flavor name. File names and branches use this name.

| flavor | Manager | Package | Version check |
|---|---|---|---|
| `onesu` | OneSU v3.3.1 | `me.weishu.kernelsu` | versionName `samsung-v3.3.1*`, contains `onesu`, or versionCode 32795 |
| `ksu` | KernelSU v3.3.1 | `me.weishu.kernelsu` (also `.pr`) | versionName `3.3.1` |
| `ksu332` | KernelSU v3.3.2 | `me.weishu.kernelsu` (also `.pr`) | versionName `3.3.2` |
| `ksun` | KernelSU-Next v3.4.2 | `com.rifsxd.ksunext` (also `.pr`) | versionName `3.4.2` |
| `rsksu` | BakaSU/ReSukiSU v4.2.0-rc3 | `com.resukisu.resukisu` (also `.pr`), `org.bakasu.bakasu` | versionName `4.2.0-rc3` |

## 2. Add a new version of an existing manager

Use KernelSU v3.3.2 as the example. Assume the new version is vX.Y.Z and the
new flavor is `ksuXYZ`. Both the 98260 and 99491 exploits must offer it.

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
bash scripts/build_ksu.sh module --src <patched KSU tree> --flavor ksuXYZ
```

The script builds in the Docker DDK container
(`ghcr.io/ylarod/ddk-min:android15-6.6-20260828`). It changes the release to
`6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k` inside the container,
sets `CONFIG_KSU=m`, `CONFIG_KSU_SAMSUNG_KDP=y`,
`CONFIG_KSU_SAMSUNG_RKP=y` and `CONFIG_KSU_SAMSUNG_DEFEX=y`, checks the
vermagic, writes `app/assets/99491_module_ksuXYZ.ko`, and prints the SHA-256.
Use `--release`, `--image` or `--out` to change the defaults.

### 2.3 Build `ksud` (for 98260)

In the patched source tree, run:

```bash
bash scripts/build_ksu.sh ksud --src <patched KSU tree> --flavor ksuXYZ
```

The script builds `ksud` for `aarch64-linux-android` with Rust. It sets
`LIBCLANG_PATH` to the `bin` folder of the NDK and writes
`app/assets/ksud-<flavor>-pa3q-S9380ZHSFDZL1-kdp`. It prints the SHA-256.
After the build, confirm the new version with `strings` or version output.

### 2.4 Update the 99491 module whitelist

1. In `poc/99491/src/endgame_s26u.c`, add
   `#define MODULE_SHA256_6_6_<FLAVOR>` with the module SHA-256.
2. Add the new hash to the whitelist check (around line 726).
3. Add the new flavor to the error message.

### 2.5 Update the 99491 symbol table

After you add the new module to `app/assets/`, run:

```bash
python scripts/update_ko_syms.py --check   # check only, do not write
python scripts/update_ko_syms.py           # add missing symbols
```

The script reads the undefined symbols of every
`app/assets/99491_module_*.ko` and `app/assets/99491_ksu_module_6.6.bin`.
For each missing symbol, it takes the address from `S25/symbols.json`, adds
the entry, sorts the table and updates `symbol_count`. A symbol that is not
in `symbols.json` is an error. Use `--symbols` to set another JSON file
and `--syms` to set another ko-syms file.

### 2.6 Rebuild `s26u_99491`

In `S25/CVE-2026-98260-root`, run:

```bash
bash scripts/rebuild_s26u.sh
```

The script renames `main` in `app/native/ko_patch.c`, compiles the three files
in `poc/99491/src` and the ko_patch file with NDK clang (flags
`-O2 -g0 -fPIE -pie -static -pthread`), strips symbols with `llvm-strip`,
replaces `app/assets/s26u_99491`, and prints the SHA-256.
Use `POC_DIR`, `KO_PATCH` or `ANDROID_NDK_HOME` to change the paths, or `--out`
to write to another file.

### 2.7 Change the app (`MainActivity.java`)

Check and add each item:

- `MANAGER_NAMES`, `MANAGER_PKGS`: add one row to the 98260 menu.
- `MANAGER_NAMES_99491`, `MANAGER_PKGS_99491`, `FLAVORS_99491`: add one row
  and its flavor to the 99491 menu.
- `isFlavorPkg()`: add `case "ksuXYZ": return !onesu && mv.equals("X.Y.Z");`.
- `installedPkgForFlavor()`: add the new flavor to the same-package branch.
- `resolve99491Manager()`: add the new flavor to the auto-detect list.
- `deployNames()`: add the new `ksud-...` for 98260 and the new `.ko` for
  99491.
- `selectedFlavor()`: if the ksu branch now holds more than one ksud, add the
  new file to that branch.
- About text and error messages: add the new version.
- Use the label "SU manager" and the name "Root My Galaxy".

### 2.8 Change the scripts

- `app/assets/run.sh`: add the new version to the `case "$MV"` of the package.
  Set `PAIRED_VER` and `KSUD_ASSET`. Update the `FAIL=` messages.
- `app/assets/run_99491.sh`:
  - Add the new module file name to the required-file `for f in ...` list.
  - Add `elif [ "$mv" = "X.Y.Z" ]; then flavor=ksuXYZ` to the version check.
  - Map the flavor to the new module file name in `case "$MGR_FLAVOR"`.
  - Update the `FAIL=` messages.

### 2.9 Update docs and build

1. `README.md`, `README.zh-TW.md`: add the version to the support list and
   module list. If you did not test it on a device, say so.
2. `THIRD_PARTY_NOTICES.md`: add the license and source of the new module and
   `ksud`.
3. Run `bash scripts/release_apk.sh`. It builds the APK, updates the APK
   SHA-256 in both README files with `scripts/sync_apk_sha.py`, and runs all
   checks.

### 2.10 Check

```bash
python scripts/check_consistency.py                 # all checks
python scripts/check_consistency.py --skip-apk      # skip APK contents
python scripts/check_consistency.py --ksu-src <clean KSU tree> \
    --patch <patch file>                            # also check the patch applies
```

The checker verifies:

- The 98260 and 99491 manager menus, arrays, flavors and package aliases
  agree.
- `isFlavorPkg`, `installedPkgForFlavor`, `resolve99491Manager` and
  `selectedFlavor` handle every flavor.
- Every `KSUD_ASSET` in `run.sh` exists and is deployed by `deployNames()`.
- Every required file in `run_99491.sh` exists, and every flavor maps to an
  existing module and can be selected.
- Every module SHA-256 is in the `endgame_s26u.c` whitelist, and the
  `s26u_99491` binary contains that hash string.
- `ko-syms` has no duplicates, has the right count, matches the profile
  release, and covers all module undefined symbols.
- `sh -n` passes for every script.
- Every file in `app/assets` is in the APK with the same content, and both
  README files list the SHA-256 of the APK in `dist/`.

Test both exploits on a real device. If you did not test, write
"not device-tested" in the docs.

## 3. Add a completely new manager

Do all steps in section 2, plus:

1. Pick a new flavor name that does not exist yet.
2. **98260**:
   - Add the same Samsung patch to the new manager source, or confirm that it
     already supports Samsung KDP/RKP/DEFEX.
   - Build the paired `ksud-<flavor>-pa3q-S9380ZHSFDZL1-kdp`.
   - Add a `case` for the package in `run.sh`. Set `PAIRED_VER` and
     `KSUD_ASSET`.
   - Add the package and its aliases to `MANAGER_VARIANTS` and
     `MANAGER_ALIASES` in `MainActivity.java`. Add the new flavor to
     `selectedFlavor()`.
3. **99491**:
   - Build the android15-6.6 module from this manager version and patch it
     for Samsung.
   - Add the module hash to the `endgame_s26u.c` whitelist.
   - Complete the `ko-syms` table.
   - Add the manager to `ALL_MANAGERS`, the package candidates and the `case`
     blocks in `run_99491.sh`.
   - Add the new flavor to `isFlavorPkg()`, `installedPkgForFlavor()` and
     `resolve99491Manager()`.
4. If the module needs different `ko_patch` handling (for example ReSukiSU
   changes `ksu_cred` to `init_cred`), add a branch in `endgame_s26u.c`.
5. Add the new manager license and source URL to `THIRD_PARTY_NOTICES.md`.
6. Build the APK and test it on a real device.

## 4. Common errors

- `uapi/supercall.h` not found: add `-I$(KSU_KERNEL_DIR)/..` to
  `KSU_RUNNER_CFLAGS` in `kernel/Kbuild`.
- bindgen panic: set `LIBCLANG_PATH` to the `bin` folder of the NDK.
- vermagic mismatch: change `utsrelease.h` and `kernel.release` inside the
  container to the target release before you build.
- 99491 rejects the module: check that the SHA-256 in `endgame_s26u.c` equals
  the real module hash.
- Script cannot find a file: check that both the `for f in` list in
  `run_99491.sh` and `deployNames()` contain the file.
