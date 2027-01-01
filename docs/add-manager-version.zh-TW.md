# 新增管理器和版本的方法

本文件說明以後要加入新版本（例如 KernelSU v3.3.3）或新管理器
（例如新的 SU App）時，要修改的檔案和要重新產生的資產。

修改管理器前，也請先讀
[`manager-integration-checklist.zh-TW.md`](manager-integration-checklist.zh-TW.md)。
裡面記錄避免管理器問題再次發生的檢查項目。

目前支援：

- 98260 漏洞：KernelSU v3.3.2、KernelSU-Next v3.5.0。
- 99491 漏洞：與 98260 相同的管理器。

資產路徑與 SHA-256 集中在 `app/assets/profiles/assets.json`；設定檔、程式與
腳本只引用資產 ID，不可寫死資產檔名。設定檔位於 `app/assets/profiles/`：

- `index.json`：核心設定檔清單。
- `assets.json`：所有資產的 kind、path、sha256。
- `core/<ID>.json`：核心資料（release、裝置型號等）。
- `exploit_98260/<ID>.json`：98260 的 payload、ksud、offsets、struct。
- `exploit_99491/<ID>.json`：99491 的 profile、ko-syms 與模組資產 ID。
- `managers.json`：SU 管理器目錄（flavor、名稱、套件、版本規則、標籤備註）。

修改設定檔後執行 `python scripts/gen_profiles.py`，產生
`src/kernel_profile.h`、`app/assets/profiles/<ID>.env`、
`app/assets/profile_env.sh`、`poc/99491/src/profile_modules.h`、
`app/assets/managers.sh` 與 `app/src/com/shunyung/rootmygalaxy/Managers.java`。
`profile_env.sh`、`managers.sh`、`Managers.java` 是產生檔，不要手改。

## 一、名詞與對應表

每個管理器用一個短的 flavor 名稱代表，所有檔案名稱、設定檔鍵和分支都用它。

| flavor | 管理器 | 套件 | 版本判斷 |
|---|---|---|---|
| `ksu332` | KernelSU v3.3.2 | `me.weishu.kernelsu`（含 `.pr`） | versionName `3.3.2` |
| `ksun` | KernelSU-Next v3.5.0 | `com.rifsxd.ksunext`（含 `.pr`） | versionName `3.5.0` |

## 二、加入同一個管理器的新版本

以 KernelSU v3.3.2 為例。假設新版本是 vX.Y.Z，新 flavor 叫 `ksuXYZ`。
98260 和 99491 兩個漏洞都要能選到它。以下以設定檔 ID `S9380ZHSFDZL1`
為例。

若這是全新的 flavor（不只是換版本），在 `app/assets/profiles/managers.json` 的
`managers` 陣列加入一筆（`flavor`、`name`、`packages`、`version`），再執行
`python scripts/gen_profiles.py`。`Managers.java`、`managers.sh` 與
`profile_env.sh` 會一起更新；設定檔的 `ksud`（98260）和 `modules`
（99491）也要補上 `ksuXYZ` 的資產 ID。

### 1. 準備原始碼與 Samsung patch

1. 取得新版本的 KernelSU 原始碼（tag 或 commit 要固定）。
2. 把上一個版本的 patch 套到新原始碼，解衝突。patch 在
   `Root-My-Galaxy-Payloads-main/kernelsu/patches/`（較舊版本）或本 repo 的
   `poc/99491/patches/`。
3. 把結果存在本 repo 的 `poc/99491/patches/`
   （`KernelSU-vX.Y.Z-samsung-kdp-rkp-defex.patch` 或
   `KernelSU-Next-vX.Y.Z-samsung-kdp-rkp-defex.patch`），不要修改
   `Root-My-Galaxy-Payloads-main/`。
4. 在乾淨的新版本原始碼上執行 `git apply --check` 確認可套用。
5. 確認 Samsung KDP、RKP、DEFEX 相關修正都還在，尤其
   `kernel/Kbuild`、`kernel/core/init.c`、`kernel/hook/tp_marker.c`、
   `kernel/hook/arm64/patch_memory.c`、`kernel/feature/selinux_hide.c`、
   `userspace/ksud/src/late_load.rs`。

#### KernelSU-Next v3.5.0

KernelSU-Next v3.5.0（tag `v3.5.0`、commit `11c5ff88`）解衝突後的 patch
保存在本 repo：
`poc/99491/patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch`
（SHA-256
`25448fb78924daf50f507dece19bc052052908682e5b46dcfea53e653f29687f`）。
它修改 19 個檔案，包含 Samsung KDP/RKP/DEFEX 支援、SELinux hide 與
syscall hook 的 kprobe 備援（含「隱藏 SELinux 修改」用的
`selinux_inode_setxattr` 與 `sel_sidtab_hash_stats_ops.read`）、DEFEX 憑證同步、`ksud` 的
`finish_install`／`utils.rs` 修改，以及 `kernel/Kbuild` 的 `ccflags-y`
與 `KSU_RUNNER_CFLAGS` 都加上 `-I$(KSU_KERNEL_DIR)/..`（v3.5.0 新增的
`preinit/runner` 需要此路徑，否則會出現
`'uapi/supercall.h' file not found`）。patch 另外 backport KernelSU-Next
PR #1819：`ksud late-load --package-name` 會把 `manager_pkg=` 傳給核心，
unpinned 模組只會篩選該套件的 `/data/app` 目錄，不會在模組初始化時檢查
所有 APK。

從乾淨原始碼重建模組與 `ksud`：

```bash
git clone --branch v3.5.0 --single-branch \
  https://github.com/KernelSU-Next/KernelSU-Next.git ../ksu-next-v3.5.0
cd ../ksu-next-v3.5.0
git rev-list --count HEAD    # 必須是 3808（KernelSU 版本 33808）
PATCH=../CVE-2026-98260-root/poc/99491/patches/KernelSU-Next-v3.5.0-samsung-kdp-rkp-defex.patch
git apply --check "$PATCH"
git apply "$PATCH"
cd ../CVE-2026-98260-root
# 編譯模組需要 Docker Desktop 執行中。
bash scripts/build_ksu.sh module --src ../ksu-next-v3.5.0 \
  --flavor ksun --profile S9380ZHSFDZL1 --register
cp app/assets/99491_module_ksun.ko \
  ../ksu-next-v3.5.0/userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko
bash scripts/build_ksu.sh ksud --src ../ksu-next-v3.5.0 \
  --flavor ksun --profile S9380ZHSFDZL1 --register
```

要使用完整 git 歷史（不要用 `--depth 1`）；若是淺層 clone，建置前先執行
`git fetch --unshallow`，讓 Kbuild 由 3808 個提交得到版本 `33808`。patch
沿用 KernelSU-Next 預設管理器憑證大小 `0x3e6` 與 SHA-256
`79e590113c4c4c0c222978e413a5faa801666957b1212a328e46c00c69821bf7`，
與官方 v3.5.0 APK 相符。`scripts/build_ksu.sh` 會從 `--src` 的
`git describe --tags --abbrev=0` 取得 `KSU_GIT_TAG` 並傳給 Kbuild（Docker
建置不含 `.git`）。建置後確認模組 log 顯示 `KernelSU-Next version: 33808`
與 `KernelSU-Next tag: v3.5.0`，`ksud` 內含 `33808`、`3.5.0` 與
`manager_pkg=`。
`scripts/build_ksu.sh ksud` 會自動辨識 KernelSU-Next 的 `userspace/ksud`
目錄配置，並直接設定 NDK 的 linker 與 bindgen 路徑；需已安裝 Rust 的
`aarch64-linux-android` target。

兩個 `--register` 指令會更新 `app/assets/profiles/assets.json` 中
`module_99491_ksun_s9380zhsfdzl1` 與 `ksud_ksun_s9380zhsfdzl1` 的
`sha256`，並重新產生設定檔。接著執行：

```bash
python scripts/gen_profiles.py
python scripts/update_ko_syms.py --check
# 缺符號時才執行：
python scripts/update_ko_syms.py
bash scripts/rebuild_s26u.sh
python scripts/check_consistency.py --skip-apk
```

建置測試 APK 而不覆蓋正式 APK：
`OUT="$PWD/.build/check/RootMyGalaxy-S25-v2.2.0-ksun350.apk" bash build_apk.sh`。

### 2. 編譯模組（99491 用）

在已套好 patch 的來源目錄執行：

```bash
bash scripts/build_ksu.sh module --src <KSU 來源目錄> --flavor ksuXYZ --profile S9380ZHSFDZL1 --register
```

腳本會用 Docker DDK 容器（`ghcr.io/ylarod/ddk-min:android15-6.6-20260828`）
編譯，release 取自核心設定檔的 `kernel.release`（`--profile` 省略時用第一個
設定檔，也可用 `--release` 覆寫）。它會設定 `CONFIG_KSU=m`、
`CONFIG_KSU_SAMSUNG_KDP=y`、`CONFIG_KSU_SAMSUNG_RKP=y`、
`CONFIG_KSU_SAMSUNG_DEFEX=y`，確認 vermagic 後輸出模組（若資產 ID 已存在，
寫到 `assets.json` 登錄的路徑；否則預設 `app/assets/99491_module_ksuXYZ.ko`）。
完成後印出 SHA-256 與可貼進 `assets.json` 的項目；加 `--register` 會直接新增／
更新 `assets.json` 的 `module` 項目與 `sha256`（預設 ID
`module_99491_<flavor>_<profile 小寫>`），也可用 `--asset-id` 指定 ID。
它不再修改 `endgame_s26u.c`。可用 `--image`、`--out` 覆寫預設值。

### 3. 編譯 98260 用 `ksud`

在已套好 patch 的來源目錄執行：

```bash
bash scripts/build_ksu.sh ksud --src <KSU 來源目錄> --flavor ksuXYZ --profile S9380ZHSFDZL1 --register
```

腳本會用 Rust 以 `aarch64-linux-android` 編譯 `ksud`，自動設定 NDK 的
linker 與 bindgen 路徑，並輸出到既有資產路徑，或預設
`app/assets/ksud-ksuXYZ-pa3q-S9380ZHSFDZL1-kdp`。加 `--register`（或
`--asset-id <ID>`）會新增／更新 `assets.json` 的 `ksud` 項目與 `sha256`，
預設 ID 為 `ksud_<flavor>_<profile 小寫>`；不加時只印出 hash 與 JSON 項目。
KernelSU-Next 原始碼的 `Cargo.toml` 位於 `userspace/ksud`，腳本會在該目錄
建置，並從 `userspace/ksud/target/aarch64-linux-android/release/ksud` 取得
執行檔。建置後請用 `strings` 或版本資訊確認是新版本。

### 4. 更新設定檔

1. 在 `app/assets/profiles/exploit_99491/S9380ZHSFDZL1.json` 的
   `modules.<flavor>` 填入剛才登錄的模組資產 ID。
2. 在 `app/assets/profiles/exploit_98260/S9380ZHSFDZL1.json` 的
   `ksud.<flavor>` 填入 `ksud` 的資產 ID。
3. 執行 `python scripts/gen_profiles.py`，重新產生 `src/kernel_profile.h`、
   `app/assets/profiles/S9380ZHSFDZL1.env`（含新的
   `KSUD_98260_<FLAVOR>`、`MODULE_99491_<FLAVOR>` 與 `_SHA256`）、
   `poc/99491/src/profile_modules.h` 白名單、`Managers.java`、`managers.sh`
   與 `profile_env.sh`。不要手動修改 `endgame_s26u.c` 的模組 hash。

### 5. 更新 99491 符號表

在設定檔引用新模組並重新產生後執行：

```bash
python scripts/update_ko_syms.py --check   # 只檢查，不修改
python scripts/update_ko_syms.py           # 自動補上缺少的符號
```

腳本依 99491 設定檔的 `ko_syms_asset` 經 `assets.json` 找到符號表，並讀取
`modules` 內所有模組（不再用 glob 掃檔名）的 undefined symbols。缺少的符號從
該設定檔對應的 kernel symbol map（`poc/99491/symbols/<設定檔 ID>.json`）
取得位址後補上，排序並更新 `symbol_count`。map 找不到的符號會報錯，不會默默
跳過。檔案路徑可用 `--symbols` 指定；`--syms` 可指定其他符號表檔案。

### 6. 重新編譯 `s26u_99491`

先確認已執行 `python scripts/gen_profiles.py`，再於
`S25/CVE-2026-98260-root` 目錄執行：

```bash
bash scripts/rebuild_s26u.sh
```

腳本用 NDK clang 編譯 `poc/99491/src` 的三個檔案和 `app/native/ko_patch.c`，
flags 為 `-O2 -g0 -fPIE -pie -static -pthread -DKO_PATCH_NO_MAIN`，再用
`llvm-strip` 去符號，覆蓋 `app/assets/s26u_99491` 並印出 SHA-256。
`KO_PATCH_NO_MAIN` 會讓 `ko_patch.c` 定義 `ko_patch_cli()` 而不是 `main()`，
不需要用 sed 改原始碼。`build_apk.sh` 會執行此腳本，且只在重建結果不同時
更新 `app/assets/s26u_99491`。`endgame_s26u.c` 與 `ko_patch.c` 都在本
repo 內，預設路徑可直接使用；`profile_modules.h` 白名單由
`scripts/gen_profiles.py` 產生，不再有 `#define MODULE_SHA256_*`。
可用 `POC_DIR`、`KO_PATCH`、`ANDROID_NDK_HOME` 指定路徑，或用 `--out` 輸出到別處。

### 7. 改 App（`MainActivity.java`、`KernelProfiles.java`、`AssetDeployer.java`）

管理器目錄已集中到 `app/assets/profiles/managers.json`，由 `gen_profiles.py`
產生 `Managers.java`。新增 flavor 或版本時：

- 只改 `managers.json`，再執行 `python scripts/gen_profiles.py`；
  `MainActivity.java` 的選單、標籤、About、錯誤訊息與 `isFlavorPkg()`、
  `installedPkgForFlavor()`、`resolve99491Manager()` 都從 `Managers` 取值，
  不需手動加清單。
- `KernelProfiles.java` 直接使用 `Managers.FLAVORS`，不需修改。
- `app/AndroidManifest.xml` 的 `<queries>` 要加上新套件（含 `.pr`）；
  `check_consistency.py` 會檢查是否涵蓋 `managers.json` 所有套件。
- 套件、版本與名稱字串不可寫回 App Java 原始碼或 shell 腳本；
  `check_consistency.py` 會檢查。
- UI 字串放在 `app/res/values/strings.xml`（英文）與
  `app/res/values-zh-rTW/strings.xml`（繁體中文），兩邊 key 要一致；
  `Strings.java` 會依 App 內語言設定選取。
- `AssetDeployer.deployNames()`：會依目前設定檔與 `assets.json` 自動部署資產，
  不需再加檔名；只有新增非資產的執行檔（例如 `s26u_99491`）才要改。
  `AssetDeployer.deploy()` 會驗證每個資產，把資產與 `libmagicroot.so` 用單一
  `tar` 指令串流部署，再檢查大小與權限。
- 標籤用「SU manager」／「SU 管理器」，名稱用「Root My Galaxy」。

### 8. 改腳本

- `app/assets/profile_env.sh`、`app/assets/managers.sh`、`Managers.java`：
  都是 `gen_profiles.py` 的產生檔，不要手改。新 flavor 的
  `KSUD_98260_<FLAVOR>`、`MODULE_99491_<FLAVOR>` 與 `_SHA256` 會自動加入
  `.env` 與 `profile_env.sh` 白名單。
- `app/assets/run.sh`、`run_99491.sh`：已 source `managers.sh`，並使用
  `manager_candidates`、`manager_read_version`、`manager_flavor_for_pkg`、
  `manager_version_ok`、`manager_load_98260_ksud`／`manager_load_99491_module`、
  `manager_check_99491_assets`；新 flavor 不需改腳本。只有新增非資產的靜態檔
  時才更新 `run_99491.sh` 的 `for f in ...` 清單。

### 9. 更新文件與建置

1. `README.md`、`README.zh-TW.md`：支援清單、模組清單、注意事項
   （未實機驗證的要明說）。
2. `THIRD_PARTY_NOTICES.md`：新增模組和 `ksud` 的授權與來源說明。
3. 執行 `python scripts/gen_profiles.py` 重新產生產生檔，再執行
   `bash scripts/release_apk.sh`。它會建置 APK、用
   `scripts/sync_apk_sha.py` 更新兩份 README 的 APK SHA-256，再執行完整檢查。

### 10. 檢查

```bash
python scripts/gen_profiles.py --check              # 產生檔是否同步
python scripts/check_consistency.py                 # 全部檢查
python scripts/check_consistency.py --skip-apk      # 不檢查 APK 內容
python scripts/check_consistency.py --ksu-src <乾淨 KSU 來源> \
    --patch <patch 檔>                              # 另外確認 patch 可套用
```

檢查項目：

- 設定檔驗證、App 與 `gen_profiles.py` 的欄位／flavor 規則一致、
  `gen_profiles.py --check` 通過。
- `assets.json` 每個路徑存在、SHA-256 正確、所有引用存在、kind 正確、沒有
  未使用資產；設定檔不含資產路徑；core／98260／99491 欄位分離。
- `managers.json` 與產生的 `Managers.java`、`managers.sh` 是否一致，
  以及 `run.sh`、`run_99491.sh` 是否使用產生函式。
- App 與 shell 不含寫死的管理器套件、版本與名稱。
- `Managers.versionMatches`／`manager_version_ok` 的版本規則與
  `managers.json` 每筆管理器資料一致（例如 KernelSU v3.3.2 versionName
  `3.3.2`、KernelSU-Next v3.5.0 versionName `3.5.0`）。
- App 與 shell 不含寫死的資產路徑或 profile ID；`run.sh`、
  `run_99491.sh` 使用 `.env` 變數、release 檢查與 hash 驗證。
- `profile_modules.h` 只含設定檔模組 hash，`s26u_99491` 內含所有目前模組 hash。
- `VERSION` 與 `AndroidManifest.xml`、產生的 `AppVersion.java` 一致
  （`sync_version.py --check`）；`MainActivity` 讀 `AppVersion.NAME`；
  `build_apk.sh`、`release_apk.sh`、`ko_patch.c`（`KO_PATCH_NO_MAIN`）與
  CI 流程相符（CI 會跑 `sh -n`／`bash -n` 語法檢查、Python 語法、
  `sync_version.py --check`、`gen_profiles.py --check`、`tests/shell_flows.sh`
  與跳過 APK 的檢查）；兩份 README 指向 GitHub Releases 上的目前 APK。
- `ko-syms` 沒有重複、數量正確、release 與 profile 一致、涵蓋設定檔所有
  模組的 undefined symbols。
- `sh -n` 檢查所有 app 資產腳本語法（CI 另外對 `build_apk.sh`、
  `scripts/*.sh` 與 `tests/shell_flows.sh` 跑 `bash -n`）。
- APK 內每個 `app/assets` 檔案都存在且內容相同，兩份 README 的 APK
  SHA-256 與 `dist/` 的 APK 一致。

最後在實機測試兩個漏洞；沒測試就在文件寫「尚未實機驗證」。

## 三、加入全新的管理器

除了一到十節全部要做，另外還要：

1. 決定新的 flavor 名稱，不能和現有的重複；在
   `app/assets/profiles/managers.json` 的 `managers` 陣列加入一筆
   （`flavor`、`name`、`packages`、`version`，可選 `label_note_en`／
   `label_note_zh`，兩者須成對），再執行 `python scripts/gen_profiles.py`。
   這會更新 `Managers.java`、`managers.sh` 與 `profile_env.sh`；
   `KernelProfiles.java` 與兩支 shell 腳本不需修改。
2. **98260**：
   - 在新管理器原始碼上加入相同的 Samsung patch，或確認它本身支援。
   - 用 `build_ksu.sh ksud ... --flavor <flavor> --profile <ID> --register`
     產生配對 `ksud` 資產，並把資產 ID 填入設定檔的 `ksud.<flavor>`。
3. **99491**：
   - 用該管理器版本編譯 android15-6.6 模組，並 patch 成 Samsung 版；用
     `build_ksu.sh module ... --flavor <flavor> --profile <ID> --register`
     登錄資產，再把資產 ID 填入設定檔的 `modules.<flavor>`。
   - 執行 `python scripts/gen_profiles.py` 重新產生白名單、`.env`、
     `Managers.java`、`managers.sh` 與 `profile_env.sh`。
   - 補齊 `ko-syms` 表。
4. `AndroidManifest.xml` 的 `<queries>` 加入新套件（含 `.pr`）。
5. 若模組需要不同的 `ko_patch` 處理（例如模組沒有 `ksu_manager_appid`），
   在 `endgame_s26u.c` 加上對應分支。
6. 在 `THIRD_PARTY_NOTICES.md` 加上新管理器的授權與來源網址。
7. 建置 APK 並在實機測試。

## 四、常見錯誤

- `uapi/supercall.h` 找不到：在 `kernel/Kbuild` 的 `ccflags-y` 和
  `KSU_RUNNER_CFLAGS` 都加上 `-I$(KSU_KERNEL_DIR)/..`。
- 98260 Root 成功但管理器顯示「尚未安裝」：模組憑證與官方管理器 APK 不符。
  98260 由 `track_throne()` 驗證；99491 透過 `ko_patch` 直接寫入
  `ksu_manager_appid`，可能掩蓋這個問題。請用官方憑證參數
  （`KSU_EXPECTED_SIZE`、`KSU_EXPECTED_HASH`）重建模組與 `ksud` 內嵌模組，
  更新 `assets.json`，執行 `gen_profiles.py`，重建 `s26u_99491` 與 APK。
- 98260 與 99491 選單不同：兩個漏洞共用 `managers.json` 的同一份目錄，
  `check_consistency.py` 會檢查產生檔是否一致；若儲存的選單順序改變，要更新
  `PREF_MANAGER_98260_ORDER` 遷移。
- bindgen panic：設定 `LIBCLANG_PATH` 到 NDK 的 `bin`。
- vermagic 不符：確認容器內的 `utsrelease.h` 和 `kernel.release`
  已改成目標 release 再編譯。
- `gen_profiles.py` 說資產未使用：把 `--register` 登錄的資產 ID 填入對應漏洞
  設定檔後，再執行 `python scripts/gen_profiles.py`。
- 99491 拒絕模組：檢查 `assets.json` 的模組 SHA-256、設定檔的
  `modules.<flavor>` 資產 ID，重新執行 `gen_profiles.py` 與
  `rebuild_s26u.sh`（`profile_modules.h` 會更新白名單）。
- 腳本找不到檔案：檢查 `assets.json`、設定檔引用與 `.env` 是否同步，並重新
  部署 App。
