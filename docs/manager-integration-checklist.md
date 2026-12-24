# Manager integration checklist and OneSU postmortem

This file records the OneSU Manager v1.0 problems fixed in the v2.1.1 build
and the checks to repeat whenever you add a manager or update a manager
version. Read it together with `docs/add-manager-version.md`.

## OneSU Manager v1.0 problems fixed in v2.1.1

### 1. 98260 root succeeded, but OneSU Manager showed "not installed"

Cause:

- OneSU `kernel/Kbuild` defaults to an upstream certificate size and hash
  (`0x30c` and
  `14296df529682e1ada0a4a37f2cab5751f0951706051435394d597168f45dd8b`) that
  do not match the released OneSU Manager v1.0 APK.
- The 98260 flow loads the module and lets `track_throne()` find and crown
  the manager. `track_throne()` compares the installed manager package
  signature with the module's expected certificate. A mismatch leaves
  `ksu_manager_appid` invalid, so the manager cannot see the loaded module.
- The 99491 flow patches `ksu_manager_appid` directly through `ko_patch`, so
  99491 can work even when the module certificate is wrong. That can hide
  the bug during development.

Fix in v2.1.1:

- Official OneSU Manager v1.0 APK identity:
  - Package: `one.su.kernelsu` (alias `one.su.kernelsu.pr`)
  - Certificate DER size: `0x358` (856 bytes)
  - Certificate SHA-256:
    `bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc`
- Build the OneSU module with:
  `KSU_PACKAGE_NAME=one.su.kernelsu`, `KSU_EXPECTED_SIZE=0x358`,
  `KSU_EXPECTED_HASH=bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc`.
- Apply `poc/99491/patches/onesu-samsung-rkp-safe.patch` and
  `poc/99491/patches/onesu-manager-kbuild-include.patch` to the OneSU-Manager
  v1.0 source before building.
- Copy the stripped module into
  `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko` and rebuild
  `ksud-onesu` with `KSU_PACKAGE_NAME=one.su.kernelsu`. Do not reuse an old
  `ksud` that embeds the previous module.
- Use the correct module in both places: the 98260 `ksud-onesu` asset
  (`ksud-onesu-pa3q-S9380ZHSFDZL1-kdp`) and the 99491 module asset
  (`app/assets/99491_module_onesu.ko`). Update `assets.json` for both,
  regenerate profiles, rebuild `s26u_99491`, then rebuild the APK.

### 2. OneSU Manager showed `Version: 16-6` instead of `32778-6`

Cause:

- The version line under `Working` is `<module KSU_VERSION>-<UAPI version>`.
- OneSU v1.0 uses `KSU_VERSION = 30000 + git commit count`. With commit
  count 2778 this is `32778`; UAPI is `6`, so the expected string is
  `32778-6`.
- In a source tree without `.git`, OneSU `kernel/Kbuild` falls back to
  `-DKSU_VERSION=16`. The manager then shows `16-6`.
- The kernel release string in the screenshot (`6.12.69-android16-6` on the
  developer's S26 Ultra) is separate. The S25 kernel string is
  `6.6.127-android15-8-...`; only the `Working` Version value must be
  `32778-6`.

Fix in v2.1.1:

- Pass `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2778` to `make`, or build
  inside a git checkout whose commit count gives the same number.
- Confirm the build log contains `-- KernelSU version: 32778`.
- Disassemble `do_get_info` in the stripped `.ko`:
  `llvm-objdump -d --disassemble-symbols=do_get_info kernelsu.ko` must show
  `mov w11, #0x800a // =32778` and `stp w11, w20, [sp, #8]` (version and
  flags); UAPI `6` is stored nearby.
- Confirm the `.ko` contains `one.su.kernelsu` and the official certificate
  SHA-256. Rebuild both the 98260 embedded module and the 99491 module with
  the same flags.

### 3. 99491 crashed or froze after OneSU root

Cause: `endgame_s26u.c` ran OneSU `post-fs-data`, `services`,
`boot-completed`, module mounts and `service.sh` again after `ksud late-load`
had already succeeded. OneSU runs those stages itself.

Fix in v2.1.1: run stages, module mounts, `service.sh` and `sudaemon` only
in the `!late_ok` fallback. When `late-load` succeeds, do not run them again.

### 7. 98260 crashed or rebooted when opening the manager after OneSU root

Cause: OneSU `ksud late-load` daemonizes immediately. The module can appear in
`/proc/modules` while late-load is still running module stages; it restarts
the manager (`am force-stop` / `am start`) only at the end. The 98260 `run.sh`
reported success as soon as the module was visible and `su` worked, so the app
opened OneSU Manager while its `install()` and root-shell startup overlapped
the final late-load restart.

Fix: before writing `result=done` to `result.env`, the 98260 `run.sh` records
the manager's previous pid, waits for OneSU late-load to restart the manager,
and requires the new pid to stay stable before the app opens the manager. On
timeout it stops the manager with `am force-stop` and lets the app start it.
The 99491 flow already waited for the manager pid change and usable `su` after
`late-load`.

### 8. OneSU root succeeded, then the device crashed or rebooted a few seconds later

Cause: OneSU's Samsung compatibility code live-patched kernel text and did not
synchronize DEFEX credentials:

- `compat/defex.c` branch-patched `task_defex_enforce` through
  `aarch64_insn_patch_text()`.
- `arm64/syscall_hook.c` branch-patched `__arm64_sys_ni_syscall` (the
  `sys_call_table` write becomes a function branch patch under RKP).
- `feature/selinux_hide.c` branch-patched `sel_open_handle_status` at module
  init even while the feature was disabled.
- `escape_with_root_profile()`, `escape_to_root_for_init()` and
  `escape_to_root_for_adb_root()` did not call the DEFEX credential sync used
  by the device-tested KernelSU v3.3.2 Samsung build.

Samsung RKP integrity checks reject live kernel text modifications after root,
so root worked briefly and the device then crashed or rebooted.

Fix: apply `poc/99491/patches/onesu-samsung-rkp-safe.patch` to the OneSU
Manager v1.0 source and rebuild both the 99491 module and the module embedded
in `ksud-onesu`:

- `compat/defex.c` registers a kprobe on `task_defex_enforce` to bypass uid-0
  tasks (KernelSU domain, plus `samsung_defex_broad_root`), and adds
  `ksu_samsung_defex_sync_current()` after every root credential change.
- `arm64/patch_memory.c` makes `ksu_patch_text()` refuse live kernel/rodata
  writes with `-EOPNOTSUPP` when `ksu_rkp_key` is enabled (the KernelSU
  v3.3.2 `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT` behavior), so the syscall
  dispatcher, LSM hooks and `selinux_hide` slots cannot be patched through
  any path on RKP. `arm64/syscall_hook.c` then leaves the dispatcher off, and
  `syscall_hook_manager.c` installs kprobe hooks for `execve`, `newfstatat`,
  `faccessat`, `statx`, `faccessat2` and a kretprobe on
  `__arm64_sys_setresuid`, the same mechanism as the device-tested KernelSU
  v3.3.2 Samsung build.
- `feature/selinux_hide.c` is the KernelSU v3.3.2 file unchanged: slot
  patching stays for kernels without RKP; under RKP `ksu_patch_text()`
  refuses the patches, so `sel_open_handle_status`, the `write_op`
  context/access handlers, `selinux_setprocattr` and
  `selinux_inode_setxattr` all fall back to kprobes with a per-task
  recursion guard.

The DEFEX kprobe and RKP-safe OneSU path are not yet device-tested.

### 4. 98260 failed after a marker candidate burst miss

Cause: the payload skipped a candidate page after one burst miss.

Fix in v2.1.1: retry reclaim on the same candidate up to three times and
retry bootstrap, instead of moving on immediately.

### 5. 98260 and 99491 manager menus differed

Fix in v2.1.1: both exploit menus use the same order and labels: auto-detect,
OneSU Manager v1.0, KernelSU v3.3.2, KernelSU Next v3.4.2. Old saved 98260
selection order migrates through `PREF_MANAGER_98260_ORDER`.
`check_consistency.py` fails if the menus differ.

### 6. 99491 falsely reported success after a same-boot manager switch (KernelSU Next showed "not installed")

Cause:

- When `kernelsu` is already live in the same boot, loading the new patched
  module returns `EEXIST` (errno 17). `ksu_finish()` only checked that the
  module was live and `su` worked, so it reported success anyway.
- The old `/data/local/tmp/99491-stage-<boot_id>` marker was an empty file.
  A later run with another manager skipped setup and used the old kernel
  module's `ksu_manager_appid`, so KernelSU Next showed "not installed".

Fix:

- `run_99491.sh` checks `/proc/modules` before the exploit. If `kernelsu` is
  already live, it runs `s26u_99491 --live` instead of loading a second module
  or reporting a false success.
- `--live` runs as root, queries `KSU_IOCTL_GET_MANAGER_APPID`, and verifies
  the live module's `ksu_manager_appid`. On mismatch it tries the KernelSU Next
  reboot-magic `SET_MANAGER_APPID` path and queries again to confirm.
- If the live module belongs to another flavor (OneSU or KernelSU v3.3.2) and
  cannot update its appid, or if the live marker differs from the selected
  manager/module, the run ends with `FAIL=reboot_required` and does not open
  the manager as a false success.
- The new marker records `flavor`, `manager`, `appid`, and `sha256`. A fresh
  module load also queries the appid after setup before writing `result=done`
  to `result.env`.
- Switching between OneSU, KernelSU v3.3.2, and KernelSU Next in one boot still
  requires a reboot; the KernelSU Next module can update its manager appid in
  place.

## Checklist for adding or updating a manager

### A. Collect manager facts before building

- Pin the exact manager release APK and source commit.
- Record package name and aliases (for example `.pr`), `versionName`,
  `versionCode`, UAPI version, and expected UI version string.
- Extract the signing certificate DER size and SHA-256 from the release APK:
  `apksigner verify --print-certs <apk>` or `openssl`.
- Record `KSU_VERSION` (for OneSU: `30000 + commit count`) and check whether
  Kbuild falls back to a default when `.git` is missing.
- Confirm the manager's kernel module expectations: package name, UAPI,
  certificate check, and whether the module uses `track_throne()` signature
  verification.

### B. Build and verify modules

- Apply the Samsung KDP/RKP/DEFEX patches and pass the target kernel release.
- Build with the manager package name, expected certificate size/hash, and
  explicit version variables when the source has no `.git`.
- Strip debug, record the SHA-256, and verify:
  - build log prints the expected `KernelSU version`;
  - the `.ko` contains the manager package name and certificate hash;
  - `do_get_info` contains the expected version constant;
  - vermagic matches the profile kernel release.
- Build the 98260 `ksud` only after copying the new module to
  `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko`; use the same
  `KSU_PACKAGE_NAME` and confirm the embedded module is the new one.
- Build the 99491 module from the same source and flags. Do not assume 99491
  working means the certificate is correct.

`scripts/build_ksu.sh` enforces these checks for `--flavor onesu`. It passes
`KSU_PACKAGE_NAME=one.su.kernelsu`, `KSU_EXPECTED_SIZE=0x358`,
`KSU_EXPECTED_HASH=bc0cca2c...`, `KSU_GIT_VERSION_VALID=1` and
`KSU_GIT_VERSION=2778` to `make`, then runs
`scripts/onesu_module_check.py` on the built module. For `ksud`, it checks
the module to embed before building and extracts/checks the embedded module
in the built `ksud` afterwards. The build fails immediately if the version
is not 32778 or the package/certificate is wrong.

### C. Update assets and generated files

1. Update `app/assets/profiles/assets.json` for both `ksud` and `module`
   entries.
2. Update profile JSON if a new asset ID or flavor was added.
3. Run:
   ```bash
   python scripts/gen_profiles.py
   python scripts/update_ko_syms.py --check
   bash scripts/rebuild_s26u.sh
   python scripts/gen_profiles.py --check
   bash scripts/release_apk.sh
   ```
4. Never hand-edit module hashes in `endgame_s26u.c` or the whitelist in
   `profile_modules.h`; they come from `gen_profiles.py`.
5. `check_consistency.py` also runs `onesu_module_check.py` on both OneSU
   modules (the 99491 `.ko` and the module extracted from `ksud-onesu`) and
   fails if the version is not 32778 or the official certificate is missing.
6. Update `README.md`, `README.zh-TW.md`, `THIRD_PARTY_NOTICES.md`, docs, and
   release notes with the expected manager version string and asset hashes.

### D. Test on a real device

For each exploit, test the manager and check:

- Root succeeds and the manager opens automatically.
- OneSU Manager shows `Working` and `Version: 32778-6` (or the new expected
  version string), not "not installed" and not `16-6`.
- Neither 98260 nor 99491 crashes, freezes, or reboots when the OneSU manager opens after root.
- Running 99491 again in the same boot never reports a false success; after a
  manager switch it must report `FAIL=reboot_required`, and the first run
  after a reboot must work.
- Manager selection, auto-detect and menu order work for every supported
  manager.
- If a path was not device-tested, write "not device-tested" in the docs and
  release notes.

### E. When an existing manager releases a new version

Do not only change the package/version check or replace the APK. Repeat:

1. Extract the new certificate size/hash, versionName/versionCode and UAPI.
2. Recompute the expected module version (`30000 + commit count` for OneSU).
3. Reapply the Samsung patches and rebuild **both** the 98260 embedded module
   in `ksud` and the 99491 module with the new package/cert/version flags.
4. Update both asset entries and hashes, regenerate profiles, rebuild
   `s26u_99491`, rebuild the APK, and run all checks.
5. Update the manager table in `docs/add-manager-version.md`, this checklist,
   README files and release notes.

## Symptom to cause map

| Symptom | Likely cause | Fix |
|---|---|---|
| 98260 root works but manager says "not installed" | Module certificate does not match released manager APK | Build module and embedded `ksud` module with official `KSU_EXPECTED_SIZE` / `KSU_EXPECTED_HASH` |
| OneSU shows `Version: 16-6` | Kbuild fallback because `.git` is missing | Pass `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2778`; verify build log and `do_get_info` |
| 99491 freezes after OneSU root | Stages and `service.sh` run twice | Run them only in the `!late_ok` fallback |
| OneSU root succeeds, then the device crashes or reboots a few seconds later | OneSU live-patches kernel text (DEFEX, syscall table, selinux status hook) and does not sync DEFEX creds; Samsung RKP rejects live text patches | Apply `onesu-samsung-rkp-safe.patch` and rebuild both OneSU modules |
| 98260 crashes or reboots when opening the manager after OneSU root | The manager starts before OneSU `late-load` finishes its restart | Wait for the late-load manager restart and a stable pid before writing `result=done` |
| OneSU package not detected | Wrong package name or cert hash in `.ko` | Check `KSU_PACKAGE_NAME`, `one.su.kernelsu` strings, and cert SHA-256 in the `.ko` |
| 98260 / 99491 menus differ | Only one menu array was updated | Align both arrays and labels; run `check_consistency.py` |
| 99491 rejects module after rebuild | `assets.json`, profile or `s26u_99491` whitelist is stale | Regenerate profiles and rerun `rebuild_s26u.sh` |
| 99491 reports root success but KernelSU Next says "not installed" | Another manager already loaded `kernelsu` this boot (`EEXIST` / errno 17); appid stale | Reboot and retry; new `--live` check verifies or updates appid and fails with `FAIL=reboot_required` if the live module is incompatible |
