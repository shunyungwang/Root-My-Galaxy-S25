# 管理器整合檢查清單

本文件列出以後新增管理器或更新管理器版本時必須重複檢查的項目。
請搭配 `docs/add-manager-version.zh-TW.md` 一起閱讀。

目前支援的管理器：

- KernelSU v3.3.2（`me.weishu.kernelsu`、`.pr`；versionName `3.3.2`）
- KernelSU-Next v3.5.0（`com.rifsxd.ksunext`、`.pr`；versionName `3.5.0`）

## 新增或更新管理器的檢查清單

### A. 建置前先收集管理器資訊

- 固定要支援的管理器 APK 版本與原始碼 commit。
- 記錄套件名稱與別名（例如 `.pr`）、`versionName`、`versionCode`、UAPI 版本
  及預期顯示版本字串。
- 從官方 APK 取出簽章憑證 DER 大小與 SHA-256：
  `apksigner verify --print-certs <apk>` 或 `openssl`。
- 記錄 `KSU_VERSION`，並確認原始碼沒有 `.git` 時 Kbuild 是否會退回預設值。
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
- 98260 的 `ksud` 要先把新模組放在
  `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko` 再建置，使用相同的
  `KSU_PACKAGE_NAME`，並確認內嵌的是新模組。
- 99491 模組也要用相同原始碼與參數重建。不要因為 99491 可用就認為憑證正確。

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
5. 執行 `python scripts/check_consistency.py --skip-apk`，確認全部通過。
6. 更新 `README.md`、`README.zh-TW.md`、`THIRD_PARTY_NOTICES.md`、docs 與
   Release notes，寫明預期版本字串與資產 hash。

### D. 實機測試

每個漏洞都要測試並確認：

- Root 成功且管理器自動開啟。
- 管理器顯示 `Working` 與正確的版本字串，不顯示「尚未安裝」。
- 98260 與 99491 取得 Root 後開啟管理器都不當機、不凍結、不重啟。
- 同一開機週期重新執行 99491 不會誤報成功；切換管理器後應顯示
  `FAIL=reboot_required`，重新開機後第一次執行即可正常。
- 所有支援管理器的選單、自動偵測與順序都正常。
- 未實機測試的路徑要在文件與 Release notes 明說「尚未實機測試」。

### E. 既有管理器推出新版本時

不要只改套件/版本判斷或換 APK，要重做：

1. 重新取得新版本的憑證大小/hash、versionName/versionCode 與 UAPI。
2. 重算預期模組版本。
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
| 管理器顯示非預期版本字串 | 沒有 `.git`，Kbuild 退回預設版本 | 傳入 `KSU_GIT_VERSION_VALID=1`／`KSU_GIT_VERSION`，並檢查 log 與 `do_get_info` |
| 99491 取得 Root 後凍結 | 階段與 `service.sh` 被重複執行 | 只在 `!late_ok` 時執行 |
| 98260 取得 Root 後開啟管理器當機／重啟 | 管理器在 `late-load` 完成前就啟動 | 等 Live state 才寫入收據 |
| 找不到管理器套件 | `.ko` 的套件名稱或憑證 hash 錯誤 | 檢查 `KSU_PACKAGE_NAME`、`.ko` 內的套件字串與憑證 SHA-256 |
| 98260／99491 選單不同 | 只更新了一邊的選單陣列 | 兩邊陣列與標籤保持一致，執行 `check_consistency.py` |
| 重建後 99491 拒絕模組 | `assets.json`、設定檔或 `s26u_99491` 白名單過期 | 重新產生設定檔並重跑 `rebuild_s26u.sh` |
| 99491 顯示 Root 成功但管理器顯示「尚未安裝」 | 同一開機週期已有其他管理器載入 `kernelsu`（`EEXIST`／errno 17），appid 仍是舊值 | 重新開機後再試；`--live` 會驗證或更新 appid，不相容時回報 `FAIL=reboot_required` |
