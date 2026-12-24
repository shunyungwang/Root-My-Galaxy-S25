# 管理器整合檢查清單與 OneSU 問題記錄

本文件記錄 v2.1.1 建置修正的 OneSU Manager v1.0 問題，以及以後新增管理器或
更新管理器版本時必須重複檢查的項目。請搭配 `docs/add-manager-version.zh-TW.md`
一起閱讀。

## v2.1.1 修正的 OneSU Manager v1.0 問題

### 1. 98260 取得 Root 後，OneSU Manager 顯示「尚未安裝」

原因：

- OneSU `kernel/Kbuild` 的預設憑證大小與 hash 是上游值（`0x30c` 與
  `14296df529682e1ada0a4a37f2cab5751f0951706051435394d597168f45dd8b`），
  與官方釋出的 OneSU Manager v1.0 APK 不符。
- 98260 流程載入模組後由 `track_throne()` 尋找並登記管理器。
  `track_throne()` 會比對已安裝管理器套件的簽章與模組內設定的預期憑證；
  不符時 `ksu_manager_appid` 保持無效，管理器就看不到已載入的模組。
- 99491 流程透過 `ko_patch` 直接寫入 `ksu_manager_appid`，所以即使模組憑證
  錯誤，99491 仍可能正常運作，容易讓開發時忽略這個問題。

v2.1.1 修正方式：

- 官方 OneSU Manager v1.0 APK 資訊：
  - 套件：`one.su.kernelsu`（別名 `one.su.kernelsu.pr`）
  - 憑證 DER 大小：`0x358`（856 bytes）
  - 憑證 SHA-256：
    `bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc`
- 建置前先套用 `poc/99491/patches/onesu-samsung-rkp-safe.patch` 與
  `poc/99491/patches/onesu-manager-kbuild-include.patch`。
- 建置 OneSU 模組時傳入：
  `KSU_PACKAGE_NAME=one.su.kernelsu`、`KSU_EXPECTED_SIZE=0x358`、
  `KSU_EXPECTED_HASH=bc0cca2c7592bccf4d6f1a382844160d2ad9e8c3eeda4090b50bdbeba0e52abc`。
- 把去符號後的模組複製到
  `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko`，再用
  `KSU_PACKAGE_NAME=one.su.kernelsu` 重建 `ksud-onesu`；不要沿用內嵌舊模組的
  `ksud`。
- 98260 的 `ksud-onesu` 資產（`ksud-onesu-pa3q-S9380ZHSFDZL1-kdp`）與 99491 的
  模組資產（`app/assets/99491_module_onesu.ko`）都要換成正確模組，更新
  `assets.json`，重新產生設定檔，重建 `s26u_99491`，最後重建 APK。

### 2. OneSU Manager 顯示 `Version: 16-6` 而不是 `32778-6`

原因：

- `Working` 下方的版本字串是「模組 `KSU_VERSION`-UAPI 版本」。
- OneSU v1.0 的 `KSU_VERSION = 30000 + git 提交數`；提交數 2778 時為
  `32778`，UAPI 為 `6`，所以正確字串是 `32778-6`。
- 在沒有 `.git` 的原始碼目錄建置時，OneSU `kernel/Kbuild` 會退回
  `-DKSU_VERSION=16`，管理器就顯示 `16-6`。
- 截圖中的核心版本字串（開發者 S26 Ultra 的 `6.12.69-android16-6`）是另一回事。
  S25 的核心字串是 `6.6.127-android15-8-...`；只有 `Working` 的 Version 要一致
  為 `32778-6`。

v2.1.1 修正方式：

- 在 `make` 傳入 `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2778`，或在提交數
  相同的 git 目錄建置。
- 確認建置 log 出現 `-- KernelSU version: 32778`。
- 反組譯去符號後 `.ko` 的 `do_get_info`：
  `llvm-objdump -d --disassemble-symbols=do_get_info kernelsu.ko` 應看到
  `mov w11, #0x800a // =32778` 與 `stp w11, w20, [sp, #8]`（version 與
  flags）；同一函式附近也會寫入 UAPI `6`。
- 確認 `.ko` 內含 `one.su.kernelsu` 與官方憑證 SHA-256；98260 內嵌模組與
  99491 模組都要用相同參數重建。

### 3. 99491 取得 OneSU Root 後當機或凍結

原因：`endgame_s26u.c` 在 `ksud late-load` 成功後又重跑 OneSU 的
`post-fs-data`、`services`、`boot-completed`、模組掛載與 `service.sh`；
OneSU 本身已執行這些階段。

v2.1.1 修正方式：只有 `!late_ok` 時才執行上述階段、模組掛載、`service.sh` 與
`sudaemon`。`late-load` 成功後不再重跑。

### 7. 98260 取得 OneSU Root 後開啟管理器當機或重啟

原因：OneSU `ksud late-load` 會先 daemonize，模組載入後便可能被
`/proc/modules` 看到，但 late-load 還在執行模組階段，最後才
`am force-stop`／`am start` 重啟管理器。98260 的 `run.sh` 在模組出現且
`su` 可用後就回報成功，App 隨即開啟管理器，讓 OneSU Manager 的
`install()` 與 root shell 和 late-load 重啟程序重疊。

修正方式：98260 的 `run.sh` 在寫入 `result.env` 的 `result=done` 前，會記錄
管理器原本的 pid，等待 OneSU late-load 重啟管理器且新 pid 連續穩定後才繼續
開啟管理器；逾時則先 `am force-stop` 再交給 App 啟動。99491 原本就已在
`late-load` 成功後等待管理器 pid 變化與 `su` 可用。

### 8. OneSU 取得 Root 成功後幾秒當機或重啟

原因：OneSU 的 Samsung 相容程式碼對核心文字做 live text patch，且沒有同步
DEFEX 憑證：

- `compat/defex.c` 透過 `aarch64_insn_patch_text()` 對
  `task_defex_enforce` 做 branch patch。
- `arm64/syscall_hook.c` 對 `__arm64_sys_ni_syscall` 做 branch patch（RKP 下
  `sys_call_table` 寫入會轉成函式 branch patch）。
- `feature/selinux_hide.c` 在模組初始化時就對 `sel_open_handle_status` 做
  branch patch，即使功能未啟用。
- `escape_with_root_profile()`、`escape_to_root_for_init()` 與
  `escape_to_root_for_adb_root()` 未呼叫已實機驗證的 KernelSU v3.3.2 Samsung
  建置所使用的 DEFEX 憑證同步。

Samsung RKP 完整性檢查會在 root 後拒絕這些核心文字修改，所以 root 短暫成功，
幾秒後裝置當機或重啟。

修正方式：對 OneSU-Manager v1.0 原始碼套用
`poc/99491/patches/onesu-samsung-rkp-safe.patch`，並重建 99491 模組與
`ksud-onesu` 內嵌模組：

- `compat/defex.c` 改用 kprobe 攔截 `task_defex_enforce`，放行 uid 0 工作
  （KernelSU domain，以及 `samsung_defex_broad_root`），並在每次切換 root
  憑證後呼叫 `ksu_samsung_defex_sync_current()`。
- `arm64/patch_memory.c` 在 `ksu_rkp_key` 啟用時讓 `ksu_patch_text()` 直接
  回傳 `-EOPNOTSUPP` 拒絕核心文字／rodata 寫入（與 KernelSU v3.3.2 的
  `CONFIG_KSU_SAMSUNG_NO_PATCH_TEXT` 行為相同），syscall dispatcher、LSM
  hook 與 `selinux_hide` slot 在 RKP 下都無法走修補路徑。
  `arm64/syscall_hook.c` 因此不安裝 dispatcher，`syscall_hook_manager.c`
  改以 kprobe 攔截 `execve`、`newfstatat`、`faccessat`、`statx`、
  `faccessat2`，並以 kretprobe 攔截 `__arm64_sys_setresuid`，與已實機驗證的
  KernelSU v3.3.2 Samsung 建置相同。
- `feature/selinux_hide.c` 直接使用 KernelSU v3.3.2 檔案：非 RKP 核心仍用
  slot 指標修補；RKP 下因 `ksu_patch_text()` 拒絕而自動改走 kprobe，攔截
  `sel_open_handle_status`、`write_op` 的 context／access 處理函式、
  `selinux_setprocattr` 與 `selinux_inode_setxattr`，搭配每工作 recursion
  guard。

DEFEX kprobe 與 OneSU RKP-safe 路徑尚未實機驗證。

### 4. 98260 marker 候選頁 burst miss 後失敗

原因：payload 在一次 burst miss 後就直接跳過該候選頁。

v2.1.1 修正方式：對同一候選頁最多重試 3 次 reclaim，並重試 bootstrap，不再
立即跳到下一頁。

### 5. 98260 與 99491 管理器選單順序不同

v2.1.1 修正方式：兩個漏洞的選單順序與標籤統一為：自動偵測、OneSU Manager
v1.0、KernelSU v3.3.2、KernelSU Next v3.4.2。舊版 98260 儲存的選單順序以
`PREF_MANAGER_98260_ORDER` 遷移。`check_consistency.py` 會在兩邊選單不一致時
失敗。

### 6. 99491 同一開機週期切換管理器後誤報成功、KernelSU Next 顯示「尚未安裝」

原因：

- 同一開機週期若已載入過 `kernelsu` 模組，新 patched 模組的
  `finit_module` 會回 `EEXIST`（errno 17），但 `ksu_finish()` 只檢查模組存在與
  `su` 可用就判定成功。
- `/data/local/tmp/99491-stage-<boot_id>` 舊 marker 只是一個空檔案，其他管理器
  已載入模組時也會直接跳過重複設定，導致 `ksu_manager_appid` 仍是舊管理器，
  KernelSU Next 管理器就顯示「尚未安裝」。

修正方式：

- `run_99491.sh` 在跑 exploit 前先檢查 `/proc/modules`；若 `kernelsu` 已載入，
  改跑 `s26u_99491 --live`，不再嘗試載入第二個模組，也不會誤報成功。
- `--live` 以 root 呼叫 `KSU_IOCTL_GET_MANAGER_APPID` 驗證目前模組的
  `ksu_manager_appid`。若不符，會嘗試透過 KernelSU Next 的 reboot magic
  `SET_MANAGER_APPID` 即時更新，再查詢確認。
- 若 live 模組屬於其他 flavor（OneSU／KernelSU v3.3.2）而無法更新 appid，
  或 live marker 與目前管理器／模組不符，程式輸出 `FAIL=reboot_required`，
  要求重新開機，不再開啟管理器假裝成功。
- 新 marker 會記錄 `flavor`、`manager`、`appid`、`sha256`；模組第一次載入後
  也會重新查詢 appid 確認，再寫入 `result.env` 的 `result=done`。
- 同一開機週期在 OneSU、KernelSU v3.3.2、KernelSU Next 之間切換仍必須
  重新開機；KernelSU Next 模組本身可在同一 boot 修正 manager appid。

## 新增或更新管理器的檢查清單

### A. 建置前先收集管理器資訊

- 固定要支援的管理器 APK 版本與原始碼 commit。
- 記錄套件名稱與別名（例如 `.pr`）、`versionName`、`versionCode`、UAPI 版本
  及預期顯示版本字串。
- 從官方 APK 取出簽章憑證 DER 大小與 SHA-256：
  `apksigner verify --print-certs <apk>` 或 `openssl`。
- 記錄 `KSU_VERSION`（OneSU 為 `30000 + 提交數`），並確認原始碼沒有 `.git`
  時 Kbuild 是否會退回預設值。
- 確認管理器對模組的要求：套件名稱、UAPI、憑證檢查，以及是否靠
  `track_throne()` 驗證簽章。

### B. 建置並驗證模組

- 套用 Samsung KDP/RKP/DEFEX patch，帶入目標核心 release。
- 建置時傳入管理器套件名稱、預期憑證大小/hash；原始碼沒有 `.git` 時也要明示
  版本變數。
- 去符號後記錄 SHA-256，並確認：
  - 建置 log 印出正確的 `KernelSU version`；
  - `.ko` 內含管理器套件名稱與憑證 hash；
  - `do_get_info` 內有正確的版本常數；
  - vermagic 與設定檔核心 release 一致。
- 98260 的 `ksud` 要先把新模組複製到
  `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko` 再建置，使用相同的
  `KSU_PACKAGE_NAME`，並確認內嵌的是新模組。
- 99491 模組也要用相同原始碼與參數重建。不要因為 99491 可用就認為憑證正確。

`scripts/build_ksu.sh` 對 `--flavor onesu` 會自動執行這些檢查：傳入
`KSU_PACKAGE_NAME=one.su.kernelsu`、`KSU_EXPECTED_SIZE=0x358`、
`KSU_EXPECTED_HASH=bc0cca2c...`、`KSU_GIT_VERSION_VALID=1`、
`KSU_GIT_VERSION=2778`，建置後用 `scripts/onesu_module_check.py` 檢查產生的
模組；建置 `ksud` 前檢查要內嵌的模組，建置後再解出 `ksud` 內的嵌入模組檢查。
版本不是 32778 或套件／憑證不符時會直接失敗。

### C. 更新資產與產生檔

1. 更新 `app/assets/profiles/assets.json` 的 `ksud` 與 `module` 兩筆資料。
2. 若有新增資產 ID 或 flavor，更新對應設定檔 JSON。
3. 依序執行：
   ```bash
   python scripts/gen_profiles.py
   python scripts/update_ko_syms.py --check
   bash scripts/rebuild_s26u.sh
   python scripts/gen_profiles.py --check
   bash scripts/release_apk.sh
   ```
4. 不要手動修改 `endgame_s26u.c` 的模組 hash 或 `profile_modules.h` 白名單；
   它們由 `gen_profiles.py` 產生。
5. `check_consistency.py` 也會用 `onesu_module_check.py` 檢查兩個 OneSU 模組
   （99491 的 `.ko` 與從 `ksud-onesu` 解出的內嵌模組）；版本不是 32778 或缺少
   官方憑證時會失敗。
6. 更新 `README.md`、`README.zh-TW.md`、`THIRD_PARTY_NOTICES.md`、docs 與
   Release notes，寫明預期版本字串與資產 hash。

### D. 實機測試

每個漏洞都要測試並確認：

- Root 成功且管理器自動開啟。
- OneSU Manager 顯示 `Working` 與 `Version: 32778-6`（或新的預期版本字串），
  不顯示「尚未安裝」，也不顯示 `16-6`。
- 98260 與 99491 取得 OneSU Root 後開啟管理器都不當機、不凍結、不重啟。
- 同一開機週期重新執行 99491 不會誤報成功；切換管理器後應顯示
  `FAIL=reboot_required`，重新開機後第一次執行即可正常。
- 所有支援管理器的選單、自動偵測與順序都正常。
- 未實機測試的路徑要在文件與 Release notes 明說「尚未實機測試」。

### E. 既有管理器推出新版本時

不要只改套件/版本判斷或換 APK，要重做：

1. 重新取得新版本的憑證大小/hash、versionName/versionCode 與 UAPI。
2. 重算預期模組版本（OneSU 為 `30000 + 提交數`）。
3. 重套 Samsung patch，並用新的套件/憑證/版本參數重建 **98260 內嵌於 ksud 的
   模組** 與 **99491 模組**。
4. 更新兩個資產項目與 hash，重新產生設定檔，重建 `s26u_99491`、重建 APK，
   並跑完全部檢查。
5. 更新 `docs/add-manager-version.zh-TW.md` 的管理器表格、本檢查清單、兩份
   README 與 Release notes。

## 症狀與原因對照表

| 症狀 | 可能原因 | 修正方式 |
|---|---|---|
| 98260 Root 成功但管理器顯示「尚未安裝」 | 模組憑證與官方管理器 APK 不符 | 用官方 `KSU_EXPECTED_SIZE`／`KSU_EXPECTED_HASH` 重建模組與 `ksud` 內嵌模組 |
| OneSU 顯示 `Version: 16-6` | 沒有 `.git`，Kbuild 退回預設版本 | 傳入 `KSU_GIT_VERSION_VALID=1 KSU_GIT_VERSION=2778`，並檢查 log 與 `do_get_info` |
| 99491 取得 OneSU Root 後凍結 | OneSU 階段與 `service.sh` 被重複執行 | 只在 `!late_ok` 時執行 |
| OneSU 取得 Root 成功後幾秒當機或重啟 | OneSU 對核心文字做 live text patch（DEFEX、syscall table、selinux 狀態 hook）且未同步 DEFEX 憑證；Samsung RKP 拒絕 live text patch | 套用 `onesu-samsung-rkp-safe.patch` 並重建兩個 OneSU 模組 |
| 98260 取得 OneSU Root 後開啟管理器當機／重啟 | 管理器在 OneSU `late-load` 完成前就啟動，與 late-load 重啟重疊 | 等管理器被 late-load 重啟且 pid 穩定後才寫入 `result=done` |
| 找不到 OneSU 套件 | `.ko` 的套件名稱或憑證 hash 錯誤 | 檢查 `KSU_PACKAGE_NAME`、`.ko` 內的 `one.su.kernelsu` 與憑證 SHA-256 |
| 98260／99491 選單不同 | 只更新了一邊的選單陣列 | 兩邊陣列與標籤保持一致，執行 `check_consistency.py` |
| 重建後 99491 拒絕模組 | `assets.json`、設定檔或 `s26u_99491` 白名單過期 | 重新產生設定檔並重跑 `rebuild_s26u.sh` |
| 99491 顯示 Root 成功但 KernelSU Next 顯示「尚未安裝」 | 同一開機週期已有其他管理器載入 `kernelsu`（`EEXIST`／errno 17），appid 仍是舊值 | 重新開機後再試；新的 `--live` 檢查會驗證或更新 appid，不相容時回報 `FAIL=reboot_required` |
