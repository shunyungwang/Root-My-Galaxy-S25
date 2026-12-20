# 系統更新指南

系統更新後，核心版本通常會改變。目前設定檔支援
`6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`（見
`app/assets/profiles/index.json`）。App 啟動時用 `uname -r` 精確比對 core
設定檔的 `kernel.release`，不支援的核心會直接拒絕；shell 也會再比對一次。
CVE-2026-98260 與 CVE-2026-99491 都需要用對應的原廠 `boot.img` 產生資料。

## 要提供的檔案

1. `adb shell uname -r` 的輸出，以及「設定 → 關於手機 → 版本號碼」的版本號。
2. 同型號、同 CSC、同版本的 SM-S9380 原廠韌體 AP 檔（最推薦）。
3. 或從該 AP 檔取出的 `boot.img`。

只使用手機目前安裝版本的檔案。不需要提供個人資料。

## 從韌體 AP 取出 `boot.img`

1. 下載 SM-S9380 對應版本的原廠韌體。
2. 解開 AP 的 `.tar.md5` 壓縮檔。
3. 找到 `boot.img.lz4`（或 `boot.img`）。
4. 解壓縮：`lz4 -d boot.img.lz4 boot.img`（也可用 7-Zip）。
5. 把 `boot.img`、AP 檔名與版本號一起保存。

## 要重新產生的資料

1. **新增設定檔**（`app/assets/profiles/`）：
   - `core/<ID>.json`：新的 `id`、`display_name`、`device`、`board`、`kernel`
     （含新的 `release`、`android`、`oneui`、`boot_img_sha256`）。
   - `exploit_98260/<ID>.json`：新的 98260 offsets、struct、payload 與 ksud
     資產 ID；`verified` 在實機測試前保持 `false`。
   - `exploit_99491/<ID>.json`：新的 99491 `profile_asset`、`ko_syms_asset`
     與五個模組資產 ID；`verified` 在實機測試前保持 `false`。
   - 把新設定檔登錄到 `index.json`（core 與各漏洞檔路徑固定為
     `core/<ID>.json`、`exploit_98260/<ID>.json`、`exploit_99491/<ID>.json`）。
2. **CVE-2026-98260**：從新 `boot.img` 重建核心剖面（kallsyms、BTF、呼叫點與
   `timer_site`、`task_site`、`cred_low21`、`selinux_state` 等偏移），再重建
   對應的 SamTimer payload 與配對 `ksud` 資產。新資產先放到 `app/assets/`，
   用 `python scripts/gen_profiles.py --register-asset <ID> <kind> <相對路徑> <SHA256>`
   登錄到 `assets.json`（設定檔尚未引用時會提示先補引用），再把資產 ID 填入
   設定檔。
3. **CVE-2026-99491**：產生新的剖面與符號表，放在
   `app/assets/99491-profiles/<ID>.profile` 與 `<ID>.ko-syms.txt`，並用
   `gen_profiles.py --register-asset`（kind 為 `profile`、`ko_syms`）登錄到
   `assets.json`；在 `exploit_99491/<ID>.json` 引用這兩個資產 ID 與五個模組。
4. **SU 模組與 `ksud`**：若核心版本或 vermagic 改變，重建對應的 `.ko` 模組與
   `ksud` 資產。用新核心設定檔編譯：
   `bash scripts/build_ksu.sh module --src <KSU 來源> --flavor <flavor> --profile <ID> --register`
   與
   `bash scripts/build_ksu.sh ksud --src <KSU 來源> --flavor <flavor> --profile <ID> --register`。
   若既有 flavor 用在新核心，請加 `--asset-id module_99491_<flavor>_<ID小寫>`、
   `--out app/assets/99491-profiles/<ID>/<flavor>.ko`（`ksud` 同理用
   `ksud_<flavor>_<ID小寫>` 與 `app/assets/ksud-<flavor>-<ID>-kdp`），避免覆蓋
   舊核心的模組。把新資產 ID 填入設定檔。
5. **重新產生與重建**：
   - `python scripts/gen_profiles.py`：產生 `src/kernel_profile.h`、`.env` 與
     `poc/99491/src/profile_modules.h`。
   - `python scripts/update_ko_syms.py`：補齊新模組的符號表。
   - `bash scripts/rebuild_s26u.sh`：重建含新模組白名單的 `s26u_99491`。
   - `bash scripts/release_apk.sh`：重建 APK、更新 README 的 APK SHA-256
     並執行完整檢查。
   App 啟動時會依 `uname -r` 自動選到新設定檔，UI 與 About 會顯示
   `display_name` 與各漏洞的 `verified` 狀態；`AndroidManifest.xml` 不必修改。
   若新漏洞的 `verified` 仍為 `false`，App 會先顯示確認對話框。
6. **實機測試**：98260 與 99491 都要在實機測試；通過後才把對應設定檔的
   `verified` 改成 `true`，重新產生、重建 APK 並再跑一次檢查。未測試前，文件
   不可寫成已驗證。

## 限制

- 若更新已修補 CVE-2026-98260 或 CVE-2026-99491，該漏洞就無法搭配新的
  `boot.img` 使用。
- 若 `uname -r` 沒變，目前設定檔可能仍可使用。
- 沒有 `.env` 或設定檔時，shell 會以 `FAIL=missing_profile_env` 拒絕執行；
  不會退回舊的寫死檔名預設。
