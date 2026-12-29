# Root My Galaxy

[English](README.md) | [繁體中文](README.zh-TW.md)

One-tap root APK for the Samsung Galaxy S25 running the kernel built from the
target `boot.img`. It supports two exploits: CVE-2026-98260 (Linux kernel
POSIX CPU timer use-after-free) through the Root My Galaxy SamTimer payload
and the paired `ksud` assets, and CVE-2026-99491 (Wacom HID use-after-free)
through a matching android15-6.6 module (OneSU Manager, KernelSU v3.3.2 or
KernelSU-Next). After root, it opens the selected SU manager.

## Supported kernel

- Release: `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`
- Source: stock `boot.img` (SHA-256
  `0575441098b11ab8d36112696b7d3d3a4b4f2c4a54c8ecb113c14062dd510bb0`)
- The kernel profile is derived from `boot.img`: reconstructed kallsyms, BTF
  struct layouts, disassembled call sites, and confirmed structure offsets.

Kernel offsets derived from `boot.img`:

| Item | Value |
|---|---|
| `timer_site` (`do_timer_create` bl `kmem_cache_alloc` return) | `0xffffffc080196acc` |
| `task_site` (`dup_task_struct` bl `kmem_cache_alloc_node` return) | `0xffffffc0800acc74` |
| `cred_low21` (`prepare_creds` bl `kmem_cache_alloc` return & 0x1fffff) | `0x0e49c8` |
| `selinux_state` | `0xffffffc0825a0810` |
| `root_user` | `0xffffffc08235f220` |
| `init_user_ns` | `0xffffffc08235ef90` |
| `init_groups` | `0xffffffc082360780` |
| `init_ucounts` | `0xffffffc082360d18` |
| `struct cred` size / uid offset / cap_effective offset | `0xb8` / `+8` / `+0x40` |
| `struct k_itimer` size / rb node offset / objects per order-1 slab | `0x108` / `+0x78` / 31 |
| `struct task_struct` size / cred offset | `0x12c0` / `+0x820` |

## APK

Signed APK: `RootMyGalaxy-S25-v2.1.3.apk`, attached to
[GitHub Releases](https://github.com/shunyungwang/Root-My-Galaxy-S25/releases).
Release APKs are not committed to git.

SHA-256: `8c1dc8baa8a67650d39b7a2f8af97a9a091e10c6d59b823bfcfe909a0c6f102e`

Release notes and device-test status: [`CHANGELOG.md`](CHANGELOG.md).

- Package: `com.shunyung.rootmygalaxy.s25`
- App name: `Root My Galaxy` (version 2.1.3)
- Interface language: English by default; Traditional Chinese toggle in the
  top-right corner
- UI: dark interface with status card, separate root status and Shizuku
  status, exploit selector, SU manager selector, primary action button, and
  live log; the last run result/log persists across app restarts, and
  failures offer redacted diagnostics (kernel, manager, module, SELinux and
  log tails) to copy or share
- After root succeeds, the selected SU manager opens automatically

## SU manager support

The app includes an exploit selector (CVE-2026-98260 / CVE-2026-99491) and a
manager selector that changes with the chosen exploit:

- CVE-2026-98260: auto-detect or choose a paired manager:
  - OneSU Manager v1.0 (`one.su.kernelsu`, `.pr`; versionName `32778-6` or
    versionCode 32778)
  - KernelSU v3.3.2 (`me.weishu.kernelsu`, `.pr`)
  - KernelSU Next v3.4.2 (`com.rifsxd.ksunext`, `.pr`)
- CVE-2026-99491: auto-detect or choose any of the supported managers:
  - OneSU Manager v1.0 (`one.su.kernelsu`, `.pr`; versionName `32778-6` or
    versionCode 32778)
  - KernelSU v3.3.2 (`me.weishu.kernelsu`, `.pr`)
  - KernelSU Next v3.4.2 (`com.rifsxd.ksunext`, `.pr`)

Other managers and other versions are rejected before the exploit starts.

Root flow: the 98260 exploit stage uses the Root My Galaxy SamTimer payload
for `pa3q-S9380ZHSFDZL1` (`cve-2026-98260-app.so`): timer UAF -> pipe
read/write -> fake work -> `call_usermodehelper` -> `uhexec` -> paired KSud
late-load. Only the Root My Galaxy paired `ksud` assets are used; the
OneSU Manager asset (`ksud-onesu-pa3q-S9380ZHSFDZL1-kdp`) embeds the S9380
module built from OneSU-Manager v1.0. In this build the OneSU module
is built with the official OneSU Manager v1.0 certificate (`0x358`, SHA-256
`bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc`) so
`track_throne()` can crown `one.su.kernelsu`; the upstream OneSU Kbuild
default certificate values did not match the released APK. Both OneSU
modules are also built with OneSU version 32778 (30000 + commit count
2778), so the manager's `Working` card shows `32778-6` instead of the `16-6`
fallback. The 98260 and 99491 manager menus use the same order: OneSU
Manager, KernelSU v3.3.2, KernelSU Next.

The OneSU module also avoids live kernel text patching on Samsung RKP devices:
it bypasses `task_defex_enforce` with a kprobe instead of a branch patch,
synchronizes the DEFEX credential tuple after every root credential change,
and makes `ksu_patch_text()` refuse live kernel/rodata writes under RKP (the
KernelSU v3.3.2 `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT` behavior). The syscall
dispatcher is therefore not installed and kprobe sucompat plus a `setresuid`
kretprobe are used instead. `feature/selinux_hide.c` is the KernelSU v3.3.2
file unchanged: the refused slot patches fall back to kprobes on
`sel_open_handle_status`, the `write_op` context/access handlers,
`selinux_setprocattr` and `selinux_inode_setxattr` with a per-task recursion
guard. This targets the crash or reboot a few seconds after OneSU root
succeeds. These OneSU changes are not device-tested.

For CVE-2026-99491 the app deploys `s26u_99491`, the S9380 profile and symbol
table (`99491-profiles/S9380ZHSFDZL1.*`), the OneSU Manager module
`99491_module_onesu.ko`, and the Root My Galaxy S9380 kdp android15-6.6
modules for KernelSU v3.3.2 and KernelSU-Next v3.4.2
(`99491_module_ksu332.ko`, `99491_module_ksun.ko`). The Wacom HID UAF
exploit patches the module selected for the installed manager with
`allow_shell=1`, grants root, runs the manager's `libksud.so` `late-load`
userspace stage, and restores enforcing SELinux. The KernelSU v3.3.2 Samsung
module also routes `selinux_inode_setxattr` through a kprobe when
`ksu_lsm_hook()` is refused, so the "hide SELinux modifications" feature no
longer fails with `-38`. The ko-syms table is the
union of the three modules' undefined symbols plus `init_cred`; the loader
also keeps a fallback `init_cred` rewrite for `do_track_throne` on modules
without `ksu_manager_appid`. Before the exploit, `run_99491.sh` checks
`/proc/modules`; if `kernelsu` is already live, `s26u_99491 --live` verifies
`ksu_manager_appid` (and updates it on KernelSU Next where possible), then
reports `FAIL=reboot_required` if the live module is incompatible instead of
reporting a false success. A same-boot switch between different manager
flavors still requires a reboot. After a successful OneSU `late-load`,
`s26u_99491` no longer runs `ksud post-fs-data`, `services`, `boot-completed`,
module mounts, or module `service.sh` scripts, because OneSU already runs
those stages and the duplicate runs could freeze the device. After the OneSU
module becomes visible, the 98260 `run.sh` waits for OneSU `late-load` to
restart the manager and for the new pid to settle before it writes
`result=done` to `result.env` and lets the app open the manager, so manager
startup does not overlap the final late-load restart. The 98260 SamTimer
payload now retries marker page reclamation up to three times on the same
candidate after a burst miss. If the payload fails and parks a zombie before
loading the module (for example `marker pfn verify failed`), `run.sh` now
writes `result=parked` to `result.env` and prints `FAIL=parked_zombie`
immediately instead of waiting 600s, and requires a reboot before another
attempt. The launcher parent detaches into its own session. `kernelsu` is checked in
`/proc/modules` by the shell-context launcher and `run.sh`, not by the app
process. After this run's UMH late-load `outer_rc=` marker exists and
`kernelsu` is live, the launcher first tries to write `root.receipt` into the
app's external files dir (the shell context can write it without `su`). If
that fails, every 500 ms it retries after taking root through GRANT_ROOT (with
the cgroup escape attempt): direct write to the private receipt as root, then
a bounded `su` fallback (dropped back to the original shell uid) until success
or a 60 s timeout after the payload child exits. The launcher stays alive
until the payload child exits so `run.sh` cannot report a failure before the
proof appears. The 99491 binary writes its receipt after its late-load
completion check and ignores SIGHUP/SIGPIPE so it survives Shizuku stopping;
it waits up to 45s for the manager restart by matching the package in
`/proc/*/cmdline` without running `su`, and logs progress to the app-private
`root.endgame.log` (shown in diagnostics). Its receipt is written only after
the full verification and cleanup finish. For 98260 with OneSU, the launcher
skips the receipt and `run.sh` writes it only after `wait_onesu_late_load` and
`su` verification succeed; the app waits up to 75s for OneSU and 90s for
KSUN. The app polls both receipt locations every 250ms and completes
immediately when either appears, with no fixed 15s settle window. If Shizuku
stops during late-load and no receipt is available, the run is recorded as
unverified instead of error; a failed `run.sh` result followed by a successful
root probe completes the run, and the root status check upgrades a same-boot
unverified or failed 98260 result to done once root is confirmed. When Shizuku is not running, log export is skipped with a neutral
message instead of a failure line. An earlier build was device-tested
with KernelSU v3.3.2 on both exploits (CVE-2026-98260 and CVE-2026-99491).
On 2026-12-25, first-run success on SM-S9380 was observed with KernelSU Next
v3.4.2 for CVE-2026-98260 (this APK) and CVE-2026-99491 (an earlier build of
the same changes). The OneSU Manager support, the fixes above (including the
KernelSU v3.3.2 `selinux_inode_setxattr` kprobe fallback), the removal of
KernelSU v3.3.1 and BakaSU / ReSukiSU support, the rebuilt 99491 binary after
its source cleanup, and the other 99491 manager pairs have not been tested on
a real device yet.

## Usage

1. Install and start Shizuku (ADB or wireless debugging authorization).
2. Install a supported SU manager APK (OneSU Manager v1.0, KernelSU v3.3.2,
   or KernelSU-Next v3.4.2).
3. Install `RootMyGalaxy-S25-v2.1.3.apk`.
4. Open Root My Galaxy, choose the exploit (98260 or 99491) and the manager,
   and tap "One-Tap Root".
5. After granting Shizuku permission, the flow deploys assets, elevates
   privileges, loads the module, and opens the manager automatically.

## System updates

A firmware update usually changes the kernel build. For the files to provide,
how to extract `boot.img`, and the data to regenerate, see [`docs/system-update.md`](docs/system-update.md).
To add a new manager or a new version, see
[`docs/add-manager-version.md`](docs/add-manager-version.md) and the
[`manager integration checklist`](docs/manager-integration-checklist.md).
Kernel data lives in extensible profile files. For the design and current
implementation, see [`docs/kernel-profile-design.md`](docs/kernel-profile-design.md).

## Kernel profiles

Kernel and exploit data is in `app/assets/profiles/`: `index.json`,
`assets.json`, `core/`, `exploit_98260/` and `exploit_99491/`. At startup the
app reads the profiles, matches `uname -r` exactly against `kernel.release`,
and refuses to run if no profile matches. The UI and About screen show
`display_name` and each exploit's `verified` state (`verified=false` shows a
confirmation dialog first). Asset paths and SHA-256 values exist only in
`assets.json`; profiles refer to asset IDs. After editing profiles, run
`python scripts/gen_profiles.py` to regenerate `src/kernel_profile.h`, the
`.env` files, `poc/99491/src/profile_modules.h`, `Managers.java`, `managers.sh`
and `profile_env.sh`;
`python scripts/check_consistency.py` checks profiles, generated files,
scripts and the APK. To add a kernel version, see
[`docs/system-update.md`](docs/system-update.md).

## Build from source

The version is defined once in `VERSION`: line 1 is versionName, line 2 is
versionCode. `scripts/sync_version.py` updates `app/AndroidManifest.xml` and
generates `app/src/com/shunyung/rootmygalaxy/AppVersion.java`; run it after
editing `VERSION`.

On Windows Git Bash:

```bash
bash scripts/release_apk.sh
```

This syncs the version, runs `build_apk.sh`, updates the README SHA-256 lines
and runs the full consistency checks. `bash build_apk.sh` alone checks that
the version files are in sync and builds the APK.

Output: `dist/RootMyGalaxy-S25-v<versionName>.apk` (currently
`dist/RootMyGalaxy-S25-v2.1.3.apk`)

`build_apk.sh` rebuilds the 99491 binary with `scripts/rebuild_s26u.sh` and
replaces `app/assets/s26u_99491` only when the rebuilt file differs.
`ko_patch.c` defines `ko_patch_cli()` under `-DKO_PATCH_NO_MAIN`, so the
script does not rewrite `main` with sed. The script uses the in-repo
`poc/99491/src/` and `app/native/ko_patch.c` sources and needs Android NDK
(default 29.0.14206865; see `scripts/android_env.sh`).

CI (`.github/workflows/ci.yml`) runs `sh -n` on `app/assets/*.sh` and
`bash -n` on `build_apk.sh`, `scripts/*.sh` and `tests/shell_flows.sh`.
It also runs `python -m py_compile` on the Python files,
`sync_version.py --check`, `gen_profiles.py --check`,
`bash tests/shell_flows.sh` (fake Android command flow tests) and
`python scripts/check_consistency.py --skip-apk`.

Repository artifacts: release APKs are attached to GitHub Releases, not
committed. The 99491 kernel symbol map
`poc/99491/symbols/S9380ZHSFDZL1.json` stays in git (not LFS) so offline
builds and checks need no LFS client.

Requirements:

- JDK 17
- Android SDK with build-tools 37.0.0 and platform `android-37.0`
  (defaults in `scripts/android_env.sh`)
- Android NDK 29.0.14206865 (default in `scripts/android_env.sh`)
- Python 3
- Shizuku API jars in `deps/libs/` (included)

The build scripts share `scripts/android_env.sh` for SDK, build-tools,
platform and NDK paths. Set `SDK`, `BUILD_TOOLS`, `ANDROID_JAR` or
`ANDROID_NDK_HOME` to override paths, or set
`ANDROID_BUILD_TOOLS_VERSION`, `ANDROID_PLATFORM_VERSION` or
`ANDROID_NDK_VERSION` to use other pinned versions. The build script creates
a local signing key at `.build/shunyung.keystore` if one does not exist.

## Notes

- The current profile supports kernels with `uname -r` equal to
  `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`. Other kernels are
  rejected by the app and by the shell (add profiles to support another
  kernel; see the system update guide).
- Keep a copy of the stock `boot.img` and evaluate the risk before use.
- Some kernel configurations (for example 16 KiB page size or a different
  `k_itimer` slab layout) make the tool stop safely instead of forcing root.
- Use only on devices you own or are authorized to test.

## License

This project is licensed under the MIT License; see [`LICENSE`](LICENSE).
Third-party notices, the Apache-2.0 license text for the Root My Galaxy
assets, the MIT license text for 1Root-S26-derived code, the GPL-2.0 license
text for woshigenm's CVE-2026-99491 work, and the GPL-3.0 license text for
OneSU-Manager are in
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md),
[`licenses/Root-My-Galaxy-Payloads-Apache-2.0.txt`](licenses/Root-My-Galaxy-Payloads-Apache-2.0.txt),
[`licenses/1Root-S26-MIT.txt`](licenses/1Root-S26-MIT.txt),
[`licenses/CVE-2026-99491-GPL-2.0.txt`](licenses/CVE-2026-99491-GPL-2.0.txt), and
[`licenses/OneSU-Manager-GPL-3.0.txt`](licenses/OneSU-Manager-GPL-3.0.txt).

## Credits

- [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) —
  original CVE-2026-98260 exploit flow, app skeleton, and build layout (MIT).
- [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) —
  original CVE-2026-99491 Wacom HID UAF research, PoC/EXP, and `ko_patch`
  module patching (GPL-2.0-only).
- [Root My Galaxy Payloads](https://github.com/rushiranpise/Root-My-Galaxy-Payloads) —
  SamTimer payload and paired Samsung KernelSU ksud assets for this build
  (Apache-2.0).
- [jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26) —
  CVE-2026-99491 exploit/endgame flow (`s26u_99491`), `ko_patch` module
  patching, 99491 profiles, and manager-gated late-load integration (MIT).
- [jonrazta89/OneSU-Manager](https://github.com/jonrazta89/OneSU-Manager) —
  OneSU Manager app and the derived S9380 android15-6.6 module and paired
  ksud (GPL-3.0).
- [Shizuku](https://github.com/RikkaApps/Shizuku) by RikkaApps — shell
  execution API.
- [KernelSU](https://github.com/tiann/KernelSU) and
  [KernelSU Next](https://github.com/KernelSU-Next/KernelSU-Next) — paired SU
  managers.
