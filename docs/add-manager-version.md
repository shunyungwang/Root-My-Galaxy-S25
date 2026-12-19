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

1. Use the `ghcr.io/ylarod/ddk-min:android15-6.6-20260828` container.
2. Inside the container, change `include/generated/utsrelease.h` and
   `include/config/kernel.release` to the target release
   `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`.
3. Set `CONFIG_KSU=m`, `CONFIG_KSU_SAMSUNG_KDP=y`,
   `CONFIG_KSU_SAMSUNG_RKP=y` and `CONFIG_KSU_SAMSUNG_DEFEX=y`. Build with
   clang.
4. Confirm that vermagic equals the target release. Record the SHA-256.
5. Copy the module to `app/assets/99491_module_ksuXYZ.ko`.

### 2.3 Build `ksud` (for 98260)

1. Build `ksud` for `aarch64-linux-android` with Rust:
   `cargo build --release --locked --target aarch64-linux-android -p ksud`.
2. Set `LIBCLANG_PATH` to the `bin` folder of the NDK. Without it, bindgen
   fails.
3. Confirm `ksud --version` shows the new version. Record the SHA-256.
4. Copy it to `app/assets/ksud-<flavor>-pa3q-S9380ZHSFDZL1-kdp`.

### 2.4 Update the 99491 module whitelist

1. In `poc/99491/src/endgame_s26u.c`, add
   `#define MODULE_SHA256_6_6_<FLAVOR>` with the module SHA-256.
2. Add the new hash to the whitelist check (around line 726).
3. Add the new flavor to the error message.

### 2.5 Update the 99491 symbol table

1. Use `llvm-nm -u` to list the undefined symbols of the new module.
2. Compare them with
   `app/assets/99491-profiles/S9380ZHSFDZL1.ko-syms.txt`.
3. For each missing symbol, take the address from `S25/symbols.json` and add
   it. Do not add duplicates.
4. Update the `symbol_count` and version comment at the top of the file.

### 2.6 Rebuild `s26u_99491`

1. Rename `main` in `app/native/ko_patch.c`, then compile it with the new
   source files, using NDK clang.
2. Compile `poc/99491/src/exp.c`, `hold.c`, `endgame_s26u.c` and the renamed
   ko_patch file with these flags:
   `-O2 -g0 -fPIE -pie -static -pthread`.
3. Strip symbols with `llvm-strip`.
4. Replace `app/assets/s26u_99491`. Confirm that the binary contains the new
   module SHA-256 string.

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
3. Run `bash build_apk.sh`.
4. Update the APK SHA-256 in the README files.
5. Confirm that the APK contains the new assets and that the package name and
   version did not change.

### 2.10 Check

```bash
sh -n app/assets/run.sh
sh -n app/assets/run_99491.sh
# Confirm that the APK contains the new files:
unzip -l dist/RootMyGalaxy-S25-v1.0.apk | grep ksuXYZ
```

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
