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
5. 記下 `sha256sum boot.img`，與 AP 檔名、版本號一起保存。

## 新增設定檔

以下用新的設定檔 ID `<ID>`（只能含 `[A-Za-z0-9_]`）說明；路徑都相對於 repo
根目錄。

1. **`core/<ID>.json`**：填入新的 `id`、`display_name`、`device`、`board`，
   以及 `kernel` 的 `release`（`uname -r` 完整字串）、`android`、`oneui`、
   `boot_img_sha256`（`boot.img` 的 SHA-256）。
2. **`exploit_98260/<ID>.json`**：
   - 從新的 `boot.img` 推導核心剖面（kallsyms、BTF、呼叫點），填入
     `offsets`（`timer_site`、`task_site`、`cred_low21`、`selinux_state` 等）
     與 `struct`（`cred_size`、`k_itimer_size`、`task_size` 等）。
   - `payload_offsets_sha256` 是 payload 對應的 offsets 版本：必須等於這份
     `offsets`、`struct` 與 core `release` 的標準雜湊。先填任意 64 位小寫
     十六進位字串，再執行
     `python scripts/gen_profiles.py --print-payload-offsets-sha <ID>`
     取得正式值填入。之後只要改 offsets／struct，就必須同步更新此欄並重建
     payload，否則 `gen_profiles.py --check` 會失敗。
   - `payload` 與 `ksud` 填入資產 ID；`verified` 在實機測試前保持 `false`。
3. **`exploit_99491/<ID>.json`**：填入新的 `profile_asset`、`ko_syms_asset`
   與五個模組資產 ID；`verified` 在實機測試前保持 `false`。
4. 把新設定檔登錄到 `index.json`（core 與各漏洞檔路徑固定為
   `core/<ID>.json`、`exploit_98260/<ID>.json`、`exploit_99491/<ID>.json`）。

## CVE-2026-98260 payload

98260 的 payload 是每個核心各自一份的 `cve-2026-98260-app.so`，原始碼在
Root My Galaxy Payloads repo 的 `src/targets/<board>-<ID>/`。依該 repo 的
`docs/PORTING.md`「Add and build a target」建立 target 後編譯：

```bash
make TARGET=<board>-<ID> ANDROID_NDK_HOME=/path/to/android-ndk-r29 all
```

`pa3q-S9380ZHSFDZL1` 在該 repo 的 `APP_PUBLISH_RECIPES` 是 `all`；其他
target 請依其 recipe 使用 `all`、`release` 或 `stable`。把產生的
`build/<board>-<ID>/cve-2026-98260-app.so` 複製到 `app/assets/`（新核心請用
不重疊的檔名，例如 `cve-2026-98260-app-<ID 小寫>.so`），再登錄到
`assets.json`：

```bash
python scripts/gen_profiles.py --register-asset payload_98260_<ID 小寫> payload <相對路徑> <SHA256>
```

目前 `app/assets/cve-2026-98260-app.so` 的來源與建置方式記在
`THIRD_PARTY_NOTICES.md`。

## CVE-2026-99491 剖面、符號表與模組

1. 99491 剖面與符號表放在 `app/assets/99491-profiles/<ID>.profile` 與
   `<ID>.ko-syms.txt`，用 `python scripts/gen_profiles.py --register-asset`
   登錄（kind 為 `profile`、`ko_syms`），並在 `exploit_99491/<ID>.json`
   引用這兩個資產 ID。
2. 每個核心各自一份 kernel symbol map，放在
   `poc/99491/symbols/<ID>.json`，內容是由新 `boot.img` 的 kallsyms 還原的
   位址表，例如：

   ```json
   {
     "image": "...",
     "imageSha256": "...",
     "imageBase": "0xffffffc080000000",
     "symbols": [
       { "type": "T", "name": "_text", "address": "0xffffffc080000000" }
     ]
   }
   ```

   `scripts/update_ko_syms.py` 依 99491 設定檔 ID 自動讀取這份檔案，不會讀
   其他核心的位址；需要補符號而缺少這份檔案時會報錯。
3. SU 模組與 `ksud`：若核心版本或 vermagic 改變，用新核心設定檔編譯：

   ```bash
   bash scripts/build_ksu.sh module --src <KSU 來源> --flavor <flavor> --profile <ID> --register
   bash scripts/build_ksu.sh ksud --src <KSU 來源> --flavor <flavor> --profile <ID> --register
   ```

   既有 flavor 用在新核心時，加
   `--asset-id module_99491_<flavor>_<ID小寫>` 與
   `--out app/assets/99491-profiles/<ID>/<flavor>.ko`（`ksud` 用
   `ksud_<flavor>_<ID小寫>` 與 `app/assets/ksud-<flavor>-<ID>-kdp`），避免
   覆蓋舊核心的模組；再把新資產 ID 填入設定檔的 `modules` 與 `ksud`。

## 重新產生、補符號與重建

1. `python scripts/gen_profiles.py`：產生 `src/kernel_profile.h`、所有
   `.env`、`poc/99491/src/profile_modules.h`、`Managers.java`、`managers.sh`
   與 `profile_env.sh`（後三者是產生檔，不要手改）。
2. `python scripts/update_ko_syms.py --check` 與
   `python scripts/update_ko_syms.py`：用
   `poc/99491/symbols/<ID>.json` 補齊各核心模組的符號表（`--symbols FILE`
   可指定其他 symbol map）。
3. `bash scripts/rebuild_s26u.sh`：用 `gen_profiles.py` 產生的
   `profile_modules.h` 重建含新模組白名單的 `s26u_99491`。
4. `bash scripts/release_apk.sh`：重建 APK、更新 README 的 APK SHA-256
   並執行完整檢查；也可先跑
   `python scripts/check_consistency.py --skip-apk`。
   App 啟動時會依 `uname -r` 自動選到新設定檔，UI 與 About 會顯示
   `display_name` 與各漏洞的 `verified` 狀態；`AndroidManifest.xml` 不必修改。
   若新漏洞的 `verified` 仍為 `false`，App 會先顯示確認對話框。
5. **實機測試**：98260 與 99491 都要在實機測試；通過後才把對應設定檔的
   `verified` 改成 `true`，重新產生、重建 APK 並再跑一次檢查。未測試前，文件
   不可寫成已驗證。

## 限制

- 若更新已修補 CVE-2026-98260 或 CVE-2026-99491，該漏洞就無法搭配新的
  `boot.img` 使用。
- 若 `uname -r` 沒變，目前設定檔可能仍可使用。
- 沒有 `.env` 或設定檔時，shell 會以 `FAIL=missing_profile_env` 拒絕執行；
  不會退回舊的寫死檔名預設。
- `poc/99491/symbols/<ID>.json` 不存在時，若符號表需要補符號，
  `update_ko_syms.py` 會報錯，不會拿其他核心的位址替代。
