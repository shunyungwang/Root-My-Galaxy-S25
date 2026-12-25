# Changelog

Release notes for Root My Galaxy (S25). The APK is attached to
[GitHub Releases](https://github.com/shunyungwang/Root-My-Galaxy-S25/releases),
not committed to git.

## Unreleased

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
  kernel mismatch, unsupported manager version, parked marker, late-load
  success and timeout, 98260 timer holder `reboot_required` and 99491 live
  module `reboot_required` branches on Linux CI.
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
> `-38`。上述修正與本次重建的 APK 尚未實機測試。

### Device-test status

- Earlier builds were device-tested with KernelSU v3.3.2 on CVE-2026-98260
  and CVE-2026-99491.
- The OneSU Manager support, the fixes above (including the KernelSU v3.3.2
  `selinux_inode_setxattr` kprobe fallback), the removal of KernelSU v3.3.1
  and BakaSU / ReSukiSU support, and the rebuilt v2.1.1 APK have not been
  tested on a real device yet; the other 99491 manager pairs are not yet
  device-tested.
- 較早版本曾以 KernelSU v3.3.2 在實機測試 CVE-2026-98260 和
  CVE-2026-99491 兩個漏洞；OneSU Manager 支援、上述修正（含 KernelSU v3.3.2 的
  `selinux_inode_setxattr` kprobe 備援）、移除 KernelSU v3.3.1 與 BakaSU／ReSukiSU
  支援，以及本次重建的 v2.1.1 APK 尚未實機測試，其他 99491 管理器配對也尚未
  實機驗證。
