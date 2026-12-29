# Root My Galaxy

[English](README.md) | [繁體中文](README.zh-TW.md)

適用於 Samsung Galaxy S25 目標 `boot.img` 核心的 Android 一鍵 Root APK。
支援兩種漏洞：CVE-2026-98260（Linux kernel POSIX CPU timer use-after-free），
使用 Root My Galaxy SamTimer payload 與配對 `ksud` 資產；以及
CVE-2026-99491（Wacom HID use-after-free），依管理器使用對應的
android15-6.6 模組（OneSU Manager、KernelSU v3.3.2 或 KernelSU-Next）。
流程完成後自動開啟所選管理器。

## 支援核心

- Release：`6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`
- 來源：原廠 `boot.img`（SHA-256
  `0575441098b11ab8d36112696b7d3d3a4b4f2c4a54c8ecb113c14062dd510bb0`）
- 核心剖面由 `boot.img` 推導：還原 kallsyms、讀取 BTF 結構佈局、反組譯呼叫點、
  確認結構偏移。

由 `boot.img` 取得的偏移：

| 項目 | 值 |
|---|---|
| `timer_site`（`do_timer_create` bl `kmem_cache_alloc` 回傳位址） | `0xffffffc080196acc` |
| `task_site`（`dup_task_struct` bl `kmem_cache_alloc_node` 回傳位址） | `0xffffffc0800acc74` |
| `cred_low21`（`prepare_creds` bl `kmem_cache_alloc` 回傳位址 & 0x1fffff） | `0x0e49c8` |
| `selinux_state` | `0xffffffc0825a0810` |
| `root_user` | `0xffffffc08235f220` |
| `init_user_ns` | `0xffffffc08235ef90` |
| `init_groups` | `0xffffffc082360780` |
| `init_ucounts` | `0xffffffc082360d18` |
| `struct cred` 大小 / uid 偏移 / cap_effective 偏移 | `0xb8` / `+8` / `+0x40` |
| `struct k_itimer` 大小 / rb node 偏移 / 每個 order-1 slab 物件數 | `0x108` / `+0x78` / 31 |
| `struct task_struct` 大小 / cred 偏移 | `0x12c0` / `+0x820` |

## APK

已簽章 APK：`RootMyGalaxy-S25-v2.1.3.apk`，放在
[GitHub Releases](https://github.com/shunyungwang/Root-My-Galaxy-S25/releases)，
不提交到 git。

SHA-256：`8c1dc8baa8a67650d39b7a2f8af97a9a091e10c6d59b823bfcfe909a0c6f102e`

版本說明與實機測試狀態：[`CHANGELOG.md`](CHANGELOG.md)。

- 套件：`com.shunyung.rootmygalaxy.s25`
- 應用程式名稱：`Root My Galaxy`（版本 2.1.3）
- 介面語言：預設英文，右上角可切換繁體中文
- 介面：深色系，含狀態卡、分開的 Root 狀態與 Shizuku 狀態、漏洞選單、SU 管理器選單、主要按鈕與執行日誌；上次執行結果與日誌在重開 App 後仍保留，失敗時可產生已遮罩敏感資料的診斷包（核心、管理器、模組、SELinux 與日誌尾段）並複製或分享
- Root 成功後自動開啟所選的 SU 管理器

## SU 管理器支援

App 內建漏洞選單（CVE-2026-98260 / CVE-2026-99491），管理器選單會依所選
漏洞調整：

- CVE-2026-98260：可自動偵測或選擇配對管理器：
  - OneSU Manager v1.0（`one.su.kernelsu`、`.pr`；versionName `32778-6`
    或 versionCode 32778）
  - KernelSU v3.3.2（`me.weishu.kernelsu`、`.pr`）
  - KernelSU Next v3.4.2（`com.rifsxd.ksunext`、`.pr`）
- CVE-2026-99491：可自動偵測或選擇下列支援的管理器：
  - OneSU Manager v1.0（`one.su.kernelsu`、`.pr`；versionName `32778-6`
    或 versionCode 32778）
  - KernelSU v3.3.2（`me.weishu.kernelsu`、`.pr`）
  - KernelSU Next v3.4.2（`com.rifsxd.ksunext`、`.pr`）

其他管理器與其他版本會在啟動漏洞利用前直接拒絕。

Root 流程：98260 漏洞階段使用 Root My Galaxy 對 `pa3q-S9380ZHSFDZL1` 的
SamTimer payload（`cve-2026-98260-app.so`）：timer UAF → pipe 讀寫 → fake
work → `call_usermodehelper` → `uhexec` → 配對 KSud late-load；只使用
Root My Galaxy 提供的配對 `ksud` 資產，其中 OneSU Manager 資產
（`ksud-onesu-pa3q-S9380ZHSFDZL1-kdp`）內嵌以 OneSU-Manager v1.0 編譯的
S9380 模組。本建置的模組以官方 OneSU Manager v1.0 APK 憑證建置
（大小 `0x358`、SHA-256
`bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc`），讓
`track_throne()` 能將 `one.su.kernelsu` 登記為管理器；上游 OneSU Kbuild
預設憑證與官方釋出的 APK 不符。兩個 OneSU 模組也以 OneSU 版本 32778
（30000 + 提交數 2778）建置，管理器 `Working` 卡片會顯示 `32778-6`，
不再是 fallback 的 `16-6`。98260 與 99491 的管理器選單順序統一為：
OneSU Manager、KernelSU v3.3.2、KernelSU Next。

OneSU 模組在 Samsung RKP 裝置上也不再對核心文字做 live text patch：改用
kprobe 攔截 `task_defex_enforce`（不再 branch patch），每次切換 root 憑證後
同步 DEFEX 憑證狀態，並在 RKP 下讓 `ksu_patch_text()` 直接拒絕核心文字／
rodata 寫入（與 KernelSU v3.3.2 的 `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT` 行為
相同）。因此 syscall dispatcher 不會安裝，改以 kprobe sucompat 與
`setresuid` kretprobe 取代；`feature/selinux_hide.c` 直接使用 KernelSU
v3.3.2 檔案，slot 修補被拒絕後自動改走 kprobe，攔截
`sel_open_handle_status`、`write_op` 的 context／access 處理函式、
`selinux_setprocattr` 與 `selinux_inode_setxattr`，並有每工作 recursion
guard。此變更針對 OneSU 取得 Root 幾秒後當機或重啟的問題，尚未實機驗證。

CVE-2026-99491 會部署 `s26u_99491`、S9380 剖面與符號表
（`99491-profiles/S9380ZHSFDZL1.*`）、OneSU Manager 模組
`99491_module_onesu.ko`，以及 Root My Galaxy 的 S9380 kdp android15-6.6
模組：KernelSU v3.3.2、KernelSU-Next v3.4.2
（`99491_module_ksu332.ko`、`99491_module_ksun.ko`）。
Wacom HID UAF 漏洞會依所選管理器打補丁載入對應模組（`allow_shell=1`）、
取得 root，以管理器 `libksud.so` 執行 `late-load` 使用者空間流程，最後恢復
Enforcing SELinux。KernelSU v3.3.2 的 Samsung 模組另在 `ksu_lsm_hook()`
被拒絕時，改以 kprobe 攔截 `selinux_inode_setxattr`，讓「隱藏 SELinux 修改」
不再因 hook 失敗回傳 `-38`。ko-syms 表是三個模組 undefined symbols 的聯集加上
`init_cred`；載入器仍保留備援，對沒有 `ksu_manager_appid` 的模組改寫
`do_track_throne` 的 `init_cred`。跑 exploit 前，`run_99491.sh` 會檢查
`/proc/modules`；若 `kernelsu` 已載入，`s26u_99491 --live` 會驗證
`ksu_manager_appid`（KernelSU Next 可即時更新），live 模組不相容時回報
`FAIL=reboot_required`，不再誤報成功。同一開機週期在不同管理器 flavor 之間
切換仍需要重新開機。`s26u_99491` 在 OneSU `late-load` 成功後不再執行
`ksud post-fs-data`、`services`、`boot-completed`、模組掛載或模組
`service.sh`，因為 OneSU 已執行這些階段，重複執行可能造成裝置凍結。
98260 的 `run.sh` 在 OneSU 模組出現後，會先等待 OneSU `late-load` 重啟管理器且
新 pid 穩定，才在 `result.env` 寫入 `result=done` 讓 App 開啟管理器；避免管理器
在 `late-load` 尚未套用完階段時啟動而當機或重啟。98260 SamTimer payload 在 marker 候選頁 burst miss 時會對同一候選頁最多重試
3 次；若 payload 在模組載入前失敗並保留 zombie（例如 `marker pfn verify failed`），
`run.sh` 會立即在 `result.env` 寫入 `result=parked` 並輸出 `FAIL=parked_zombie`，
不再等待 600 秒，並要求重新開機後再試。啟動器父程序會另開 session 存活；`/proc/modules` 的 `kernelsu` 檢查由 shell context 的啟動器與 `run.sh` 執行，不是 App 程序。
本次 UMH late-load 的 `outer_rc=` 標記出現且 `kernelsu` 已載入後，啟動器先直接寫入 App 外部專屬檔案的 `root.receipt`（shell 權限可寫，不需要 `su`）；
失敗時每 500ms 重試一次：用 GRANT_ROOT 取得 root 並嘗試移出 cgroup、直接寫私有收據、再退回有逾時的 `su` 呼叫（先降回原 shell uid），直到成功或 payload 子程序結束後 60 秒逾時。
啟動器會等 payload 子程序結束才退出，避免 `run.sh` 在 proof 出現前誤判失敗。
99491 的程式在 late-load 完成檢查後寫入收據，忽略 SIGHUP/SIGPIPE 以在 Shizuku 停止後繼續執行，並以 `/proc/*/cmdline` 比對套件名稱，最多等 45 秒讓管理器重啟（等待期間不呼叫 `su`），進度寫入 App 私有的 `root.endgame.log`；收據只在完整 root 驗證與清理完成後才寫入。
98260 使用 OneSU 時，啟動器不寫收據，改由 `run.sh` 在 `wait_onesu_late_load` 與 `su` 驗證都成功後才寫入；OneSU 最多等 75 秒，KSUN 最多等 90 秒（涵蓋 KernelSU Next late-load 的 35 秒階段視窗）。
App 每 250ms 輪詢內外兩個收據位置，任一出現就立即完成並開啟管理器，沒有固定 15 秒穩定期；若 Shizuku 在 late-load 期間終止且沒有收據，該次執行記為未確認而非錯誤，`run.sh` 回報失敗但 root probe 確認成功時仍會完成，之後 root 狀態檢查也會把同一次開機的未確認或 98260 失敗結果更新為完成。Shizuku 未執行時，日誌匯出會以中性訊息略過，不再顯示失敗。
較早版本曾以 KernelSU v3.3.2 在實機測試 CVE-2026-98260 和 CVE-2026-99491 兩個漏洞。
2026-12-25 在 SM-S9380 上以 KernelSU Next v3.4.2 第一次執行成功測試兩個漏洞
（98260 使用本 APK，99491 使用整理前的較早建置）。OneSU Manager 支援、上述修正
（含 KernelSU v3.3.2 的 `selinux_inode_setxattr` kprobe 備援）、移除 KernelSU v3.3.1
與 BakaSU／ReSukiSU 支援、99491 原始碼整理後重建的二進位，以及其他 99491 管理器配對
尚未實機驗證。

## 使用方式

1. 安裝並啟動 Shizuku（ADB 或無線偵錯授權）。
2. 安裝支援的 SU 管理器 APK（OneSU Manager v1.0、KernelSU v3.3.2、KernelSU-Next v3.4.2）。
3. 安裝 `RootMyGalaxy-S25-v2.1.3.apk`。
4. 開啟 Root My Galaxy，選擇漏洞（98260 或 99491）與管理器，按「一鍵 Root」。
5. 授權 Shizuku 後，流程會自動部署資產、提權、載入模組並開啟管理器。

## 系統更新

系統更新後核心版本通常會改變。要提供的檔案、如何從韌體包取出 `boot.img`，
以及要重新產生的資料，請見 [`docs/system-update.zh-TW.md`](docs/system-update.zh-TW.md)。
要加入新管理器或新版本，請見 [`docs/add-manager-version.zh-TW.md`](docs/add-manager-version.zh-TW.md)（[English](docs/add-manager-version.md)）與[`管理器整合檢查清單`](docs/manager-integration-checklist.zh-TW.md)（[English](docs/manager-integration-checklist.md)）。
核心資料設定檔化的設計與目前實作，請見 [`docs/kernel-profile-design.zh-TW.md`](docs/kernel-profile-design.zh-TW.md)（[English](docs/kernel-profile-design.md)）。

## 核心設定檔

核心與漏洞資料位於 `app/assets/profiles/`：`index.json`、`assets.json`、
`core/`、`exploit_98260/`、`exploit_99491/`。App 啟動時讀取設定檔，以
`uname -r` 精確比對 `kernel.release`，找不到就拒絕執行；UI 與 About 會顯示
`display_name` 與各漏洞的 `verified` 狀態（`verified=false` 時會先顯示確認
對話框）。資產路徑與 SHA-256 只寫在 `assets.json`，設定檔只引用資產 ID。
改完設定檔後執行 `python scripts/gen_profiles.py` 重新產生
`src/kernel_profile.h`、`.env`、`poc/99491/src/profile_modules.h`、
`Managers.java`、`managers.sh` 與 `profile_env.sh`；
`python scripts/check_consistency.py` 會檢查設定檔、產生檔、腳本與 APK。
新增核心版本請見 [`docs/system-update.zh-TW.md`](docs/system-update.zh-TW.md)。

## 從原始碼建置

版本號只寫在 `VERSION`：第 1 行是 versionName，第 2 行是 versionCode。
改完 `VERSION` 後執行 `scripts/sync_version.py`，會更新
`app/AndroidManifest.xml` 並產生 `app/src/com/shunyung/rootmygalaxy/AppVersion.java`。

在 Windows Git Bash 執行：

```bash
bash scripts/release_apk.sh
```

這會同步版本、執行 `build_apk.sh`、更新 README 的 SHA-256 並跑完整一致性檢查。
只執行 `bash build_apk.sh` 會先檢查版本檔是否同步，再建置 APK。

輸出：`dist/RootMyGalaxy-S25-v<versionName>.apk`（目前為
`dist/RootMyGalaxy-S25-v2.1.3.apk`）

`build_apk.sh` 會用 `scripts/rebuild_s26u.sh` 重建 99491 執行檔，且只在重建
結果不同時取代 `app/assets/s26u_99491`。`ko_patch.c` 在 `-DKO_PATCH_NO_MAIN`
時定義 `ko_patch_cli()`，腳本不再用 sed 改 `main`。腳本使用 repo 內的
`poc/99491/src/` 與 `app/native/ko_patch.c`，需要 Android NDK（預設
29.0.14206865，見 `scripts/android_env.sh`）。

CI（`.github/workflows/ci.yml`）會對 `app/assets/*.sh` 跑 `sh -n`，對
`build_apk.sh`、`scripts/*.sh` 與 `tests/shell_flows.sh` 跑 `bash -n`；也會用
`python -m py_compile` 檢查 Python 語法，執行 `sync_version.py --check`、
`gen_profiles.py --check`、`bash tests/shell_flows.sh`（假 Android 命令流程測試），
並執行 `python scripts/check_consistency.py --skip-apk`。

倉庫資產：release APK 放 GitHub Releases，不進 git。99491 核心符號表
`poc/99491/symbols/S9380ZHSFDZL1.json` 保留在 git（不改 LFS），離線建置與
檢查不需要 LFS。

需求：

- JDK 17
- Android SDK（build-tools 37.0.0、platform `android-37.0`，預設值見
  `scripts/android_env.sh`）
- Android NDK 29.0.14206865（預設值見 `scripts/android_env.sh`）
- Python 3
- `deps/libs/` 內的 Shizuku API jars（已隨專案提供）

建置腳本共用 `scripts/android_env.sh` 偵測 SDK、build-tools、platform 與
NDK 路徑。可用 `SDK`、`BUILD_TOOLS`、`ANDROID_JAR` 或 `ANDROID_NDK_HOME`
覆寫路徑，或用 `ANDROID_BUILD_TOOLS_VERSION`、`ANDROID_PLATFORM_VERSION`、
`ANDROID_NDK_VERSION` 改版本。建置腳本會在 `.build/shunyung.keystore`
不存在時自動產生本機簽章金鑰。

## 注意事項

- 目前設定檔支援的核心為 `uname -r` 等於
  `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`；其他核心會被 App
  與 shell 拒絕（可用設定檔新增其他核心，見系統更新指南）。
- 請保留原廠 `boot.img` 並自行評估風險後再使用。
- 部分核心設定（例如 16 KiB 頁面大小、`k_itimer` slab 佈局不同）會讓
  工具安全中止，不會強制執行。
- 僅供在自己的裝置或已獲授權的裝置上測試。

## 授權

本專案採用 MIT 授權，詳見 [`LICENSE`](LICENSE)。Root My Galaxy 協力廠商
資產的 Apache-2.0 授權、1Root-S26 衍生程式的 MIT 授權、woshigenm CVE-2026-99491
程式的 GPL-2.0 授權、OneSU Manager 的 GPL-3.0 授權與來源標註見
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md)、
[`licenses/Root-My-Galaxy-Payloads-Apache-2.0.txt`](licenses/Root-My-Galaxy-Payloads-Apache-2.0.txt)、
[`licenses/1Root-S26-MIT.txt`](licenses/1Root-S26-MIT.txt)、
[`licenses/CVE-2026-99491-GPL-2.0.txt`](licenses/CVE-2026-99491-GPL-2.0.txt) 與
[`licenses/OneSU-Manager-GPL-3.0.txt`](licenses/OneSU-Manager-GPL-3.0.txt)。

## 致謝

- [woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) —
  原始 CVE-2026-98260 提權流程、App 骨架與建置結構（MIT）。
- [woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491) —
  原始 CVE-2026-99491 Wacom HID UAF 研究、PoC／EXP 與 `ko_patch` 模組修補
  （GPL-2.0-only）。
- [Root My Galaxy Payloads](https://github.com/rushiranpise/Root-My-Galaxy-Payloads) —
  此版本的 SamTimer payload 與配對 Samsung KernelSU ksud 資產（Apache-2.0）。
- [jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26) —
  CVE-2026-99491 漏洞／收尾流程（`s26u_99491`）、`ko_patch` 模組修補、
  99491 剖面與管理器 late-load 整合（MIT）。
- [jonrazta89/OneSU-Manager](https://github.com/jonrazta89/OneSU-Manager) —
  OneSU Manager App 與由此編譯的 S9380 android15-6.6 模組及配對 ksud
  （GPL-3.0）。
- [Shizuku](https://github.com/RikkaApps/Shizuku)（RikkaApps）— shell 執行 API。
- [KernelSU](https://github.com/tiann/KernelSU)、
  [KernelSU Next](https://github.com/KernelSU-Next/KernelSU-Next) — 配對 SU 管理器。
