# Changelog

Release notes for Root My Galaxy (S25). The APK is attached to
[GitHub Releases](https://github.com/shunyungwang/Root-My-Galaxy-S25/releases),
not committed to git.

## v2.1.3

First-run reliability fix for CVE-2026-98260 when Shizuku stops during
KernelSU Next `late-load`, plus recovery and diagnostics cleanup.

- **98260 first run no longer needs a second One-Tap Root tap**: after the
  late-load marker appears and `kernelsu` is live, the launcher first writes
  `root.receipt` to the app's external files dir (shell context can write it
  without `su`). If that fails, it retries after GRANT_ROOT with the cgroup
  escape attempt, direct private write, then a bounded `su` fallback (dropped
  back to the original shell uid) every 500 ms until success or a 60 s
  timeout after the payload child exits.
- **No more 90-second false wait**: the KSUN receipt window is 90 s to cover
  the KernelSU Next `late-load` stage window. When either receipt exists, the
  app skips reading `result.env`, finishes the run, and opens the manager
  immediately; a same-boot unverified or failed 98260 result is upgraded to
  done once root is confirmed.
- **Recovery and diagnostics**: bounded Shizuku shell execution, deploy and
  log export timeouts, atomic app log writes, redacted exports, a neutral
  skip message when Shizuku is stopped, and clearer failure codes. The
  ineffective app-process `/proc/modules` and `/sys/module/kernelsu` check
  was removed; module checks run in the shell-context launcher and `run.sh`.
- **Cleanup**: `clean.sh` also removes leftover root staging files and the
  `/sdcard/timeroot.log` snapshot while keeping parked exploit processes and
  this boot's 99491 stage marker intact.
- **Version bump**: app 2.1.2 to 2.1.3 (`versionCode` 5 to 6); release
  artifact renamed to `RootMyGalaxy-S25-v2.1.3.apk`.
- Device-tested on 2026-12-29: first-run success on SM-S9380 with KernelSU
  Next v3.4.2 for CVE-2026-98260; the app opened the manager without a
  second tap. OneSU, KernelSU v3.3.2, CVE-2026-99491 rebuilds and other
  manager pairs remain not tested on a real device for this build.

## v2.1.2

First-run one-tap root for both CVE-2026-98260 and CVE-2026-99491: the
98260 launcher and `s26u_99491` now take root with GRANT_ROOT, leave the
Shizuku session cgroup before late-load, and write an app-private receipt
only after verification and cleanup, so Shizuku stopping no longer loses a
successful root. The app polls for that receipt, shows the 99491 endgame log
and the receipt in diagnostics, and skips log export when Shizuku is gone.

- Version is defined once in `VERSION` (versionName, versionCode).
  `scripts/sync_version.py` updates `app/AndroidManifest.xml` and generates
  `AppVersion.java`; the app reads `AppVersion.NAME`.
- `build_apk.sh` checks the version files, rebuilds `s26u_99491` with
  `scripts/rebuild_s26u.sh` and replaces `app/assets/s26u_99491` only when it
  differs. `ko_patch.c` uses `#ifdef KO_PATCH_NO_MAIN`; the script no longer
  rewrites `main` with sed.
- Build scripts share `scripts/android_env.sh` for SDK, build-tools,
  platform and NDK detection and pinned versions.
- `scripts/release_apk.sh` syncs the version, builds the APK, updates the
  README SHA-256 lines and runs the full consistency checks.
- GitHub Actions (`.github/workflows/ci.yml`) runs `sh -n` on the app shell
  scripts and `bash -n` on the build/test shell scripts, Python syntax
  checks, `sync_version.py --check`, `gen_profiles.py --check`,
  `tests/shell_flows.sh` and `check_consistency.py --skip-apk`.
- `tests/shell_flows.sh` uses fake Android commands to test missing profile,
  kernel mismatch, unsupported manager version, same-boot parked marker, payload
  failure parking, late-load success and timeout, 98260 timer holder `reboot_required`
  and 99491 live module `reboot_required` branches on Linux CI.
- The launcher parent detaches into its own session. When `kernelsu` appears
  in `/proc/modules`, it takes root through GRANT_ROOT and moves itself out of
  the shell/Shizuku cgroup (the same `/sys/fs/cgroup`, `/dev/memcg/apps`,
  `/acct` and `/dev/cg2_bpf` switch ksud uses); after this run's UMH late-load
  `outer_rc=` marker appears, it writes a private receipt directly as root.
  If GRANT_ROOT fails it falls back to one `su` call with no retry loop. This
  does not depend on the payload printing its proof, which can be lost when
  Shizuku stops. Android kills the whole Shizuku/adbd session cgroup when the
  session ends during late-load, even after `setsid()`, which is why the
  parent leaves it before the marker. CVE-2026-99491 uses the same app
  recovery: `s26u_99491` ignores SIGHUP/SIGPIPE, detaches with `setsid()`,
  waits up to 45s for the manager restart by matching the package in
  `/proc/*/cmdline` without running `su` inside that wait, and takes root
  through GRANT_ROOT plus the cgroup escape before late-load so a
  restarting-manager `su` prompt cannot block it. KernelSU Next `late-load`
  daemonizes and runs its module stages (35s boot deadline) before it
  force-stops and restarts the manager, so the wait covers that whole window.
  99491 logs each endgame step to the app-private `root.endgame.log`, which
  diagnostics show even when Shizuku is unavailable. A bounded 3s `su` probe
  verifies root before the final cleanup.
  It writes its receipt directly as root only after late-load, full root
  checks, SELinux restore and feature config finalization finish. For 98260
  with OneSU, the launcher skips the receipt; `run.sh` writes it only after
  `wait_onesu_late_load` and `su` verification succeed. The app polls every
  250ms and completes as soon as the receipt appears, with no fixed 15s
  settle window: 20s for KSUN 98260, 75s for OneSU 98260 and 90s for 99491.
  The root status card accepts a current-boot receipt when Shizuku is
  unavailable, and diagnostics include the app-private receipt even without
  Shizuku. Log export is skipped with a neutral message when Shizuku is not
  running, and `waitFor` errors include the binder death cause.
- The app persists the last run log and result across restarts. Root or
  clean failures build a diagnostics report (kernel release, installed
  manager versions, module and SELinux state, log tails), mask sensitive
  values, and offer copy or share; the same report is available from the
  Diagnostics button.
- `check_consistency.py` keeps current invariant checks and drops old
  migration history checks.
- Release APKs are attached to GitHub Releases and removed from git tracking.
  The 99491 symbol map `poc/99491/symbols/S9380ZHSFDZL1.json` stays in git
  (not LFS) so builds and checks work offline without LFS.

## v2.1.1

### English (moved from README)

> Note: this v2.1.1 build includes fixes for OneSU Manager support: both
> OneSU modules report version `32778-6` (not `16-6`), use the official
> OneSU Manager v1.0 certificate, the 98260 and 99491 manager menus match,
> OneSU `late-load` no longer runs duplicate stages, 98260 waits for OneSU
> `late-load` to finish and restart the manager before opening it (avoiding a
> manager/late-load race that could crash or reboot the device), and 98260
> retries marker page reclamation. CVE-2026-99491 now checks an already-live
> `kernelsu` module, verifies or updates `ksu_manager_appid`, records
> flavor/manager/appid/module SHA-256 in the stage marker, and reports
> `FAIL=reboot_required` instead of a false success when the live module is
> incompatible. The KernelSU v3.3.2 Samsung module now has a kprobe fallback
> for `selinux_inode_setxattr`: when the Samsung kernel refuses
> `ksu_lsm_hook()`, the module intercepts the handler with a kprobe so
> "hide SELinux modifications" no longer returns `-38`. These changes and
> this rebuilt APK have not been tested on a real device yet.

### 繁體中文（由 README 移入）

> 注意：本 v2.1.1 建置包含 OneSU Manager 支援修正：兩個 OneSU 模組版本為
> `32778-6`（不是 `16-6`）、使用官方 OneSU Manager v1.0 憑證、98260 與
> 99491 管理器選單一致、OneSU `late-load` 成功後不再重跑重複階段、98260
> 取得 OneSU Root 後會等 `late-load` 完成並重啟管理器後才開啟管理器（避免
> 管理器啟動與 late-load 重疊造成當機重啟），以及 98260 marker page 重試。CVE-2026-99491 會檢查已載入的 `kernelsu` 模組、
> 驗證或更新 `ksu_manager_appid`，並在 stage marker 記錄 flavor／管理器／
> appid／模組 SHA-256；live 模組不相容時會回報 `FAIL=reboot_required`，
> 不再誤報成功。KernelSU v3.3.2 的 Samsung 模組另補上
> `selinux_inode_setxattr` 的 kprobe 備援：Samsung 核心拒絕
> `ksu_lsm_hook()` 時改以 kprobe 攔截，讓「隱藏 SELinux 修改」不再回傳
> `-38`。上述 OneSU 與 KernelSU v3.3.2 修正尚未實機測試；KernelSU Next 的 KSUN 路徑已實機測試（見下）。

### Device-test status

- Earlier builds were device-tested with KernelSU v3.3.2 on CVE-2026-98260
  and CVE-2026-99491.
- On 2026-12-25, first-run success on SM-S9380 (S9380ZHSFDZL1) was observed
  with KernelSU Next v3.4.2 for CVE-2026-98260 (this APK) and CVE-2026-99491
  (an earlier build before the 99491 source cleanup); both wrote the
  app-private receipt.
- The OneSU Manager support, the KernelSU v3.3.2 fixes, the removal of
  KernelSU v3.3.1 and BakaSU / ReSukiSU support, the rebuilt 99491 binary
  after the source cleanup, and the other 99491 manager pairs have not been
  tested on a real device yet.
- 較早版本曾以 KernelSU v3.3.2 在實機測試 CVE-2026-98260 和
  CVE-2026-99491 兩個漏洞。2026-12-25 在 SM-S9380（S9380ZHSFDZL1）上以
  KernelSU Next v3.4.2 第一次執行成功測試兩個漏洞（98260 使用本 APK，99491
  使用整理前的較早建置），兩者都寫入 App 私有收據。OneSU Manager 支援、
  KernelSU v3.3.2 修正、移除 KernelSU v3.3.1 與 BakaSU／ReSukiSU 支援、
  99491 原始碼整理後重建的二進位，以及其他 99491 管理器配對尚未實機驗證。
