# 核心資料設定檔化設計

> **歷史設計文件。** 本頁記錄當初把核心資料改成設定檔的設計與遷移計畫。
> 部分欄位名稱與檔案路徑已不再適用。目前的結構與流程請見
> `README.zh-TW.md`、`docs/system-update.zh-TW.md` 與
> `docs/add-manager-version.zh-TW.md`。

本文件定義「把核心資料改成可擴充設定檔」的欄位、需要修改的檔案與遷移步驟。
狀態：已於 2026-12-20 完成實作（7 個遷移步驟）。設定檔在
`app/assets/profiles/`，產生器為 `scripts/gen_profiles.py`。與原設計不同的
實作決定：沒有 `.env` 時採 fail closed，回報 `FAIL=missing_profile_env`，
不保留舊的寫死檔名預設；App 載入設定檔時驗證模組 hash 與 `.env`，其他資產在
部署前驗證 hash。設定檔化後重建的 APK 尚未實機測試。

## 1. 目標與非目標

目標：

- 用分開的設定檔描述核心資料和每個漏洞的資料。
- 所有既有資產路徑集中在一個資產表，設定檔只引用資產 ID，不重複寫路徑。
- 新增核心版本時以新增設定檔為主，不再同時修改 Java、shell 和 C 多處。
- 設定檔是唯一來源（single source of truth）。程式用的 header、shell 用的環境檔和
  檢查腳本都由它產生。

非目標：

- 不改 CVE-2026-98260／CVE-2026-99491 的漏洞流程和偏移推導方法。
- 不支援從網路下載核心資料。
- 不在這次改變管理器選單與管理員版本對應邏輯；那部分是全域設定，不屬於單一核心。

## 2. 目前寫死的位置

| 位置 | 內容 |
|---|---|
| `app/src/.../AssetDeployer.java` | `deployNames()` 裡的 profile、模組與 `ksud` 檔名（由 `MainActivity.java` 移出） |
| `app/AndroidManifest.xml` | `x_kernel_profile` meta-data 的核心版本 |
| `app/assets/run.sh` | `ksud-*-pa3q-S9380ZHSFDZL1-kdp` 檔名、payload 檔名 |
| `app/assets/run_99491.sh` | `99491-profiles/S9380ZHSFDZL1.*`、模組檔名與 flavor 對應 |
| `poc/99491/src/endgame_s26u.c` | `MODULE_SHA256_*` 白名單、預設 release |
| `app/assets/99491-profiles/S9380ZHSFDZL1.profile` | 99491 偏移與核心版本 |
| `app/assets/99491-profiles/S9380ZHSFDZL1.ko-syms.txt` | 符號位址表 |
| `app/assets/boot-info.txt` | 98260 核心資訊與偏移摘要 |
| `src/kernel_profile.h` | 98260 C 結構偏移表與版本選擇 |
| `app/native/cve98260.c`、註解 | 版本說明 |
| `scripts/build_ksu.sh`、`scripts/check_consistency.py`、`scripts/update_ko_syms.py` | 預設 release、profile 與模組檔名 |

## 3. 設定檔位置與結構

不搬動既有的二進位檔與 profile 檔，避免一次改太多。新增一個設定檔目錄，
並把「核心資料」和「漏洞資料」分開放：

```
app/assets/profiles/
  index.json                        # 這支 APK 包含哪些核心設定檔
  assets.json                       # 既有資產路徑與 hash 的集中表
  core/
    S9380ZHSFDZL1.json              # 只放核心資料
  exploit_98260/
    S9380ZHSFDZL1.json              # 只放 98260 資料
  exploit_99491/
    S9380ZHSFDZL1.json              # 只放 99491 資料
```

規則：

- 一個 `id` 對應一份 core、一份 98260、一份 99491 設定檔，三個檔名都用同一個
  `id`。缺任何一份代表這個核心不支援該漏洞。
- core 檔案只放裝置與核心資訊；不可出現 payload、模組、`ksud`、漏洞偏移。
- exploit 檔案只放該漏洞的資料與其 `verified` 狀態；不可重複放核心版本或裝置
  型號。核心版本由 `profile` 欄位對應到 core 檔案。
- 所有資產路徑只寫在 `assets.json`。設定檔和程式都只引用資產 ID，不可再出現
  `cve-2026-98260-app.so`、`ksud-*.ko`、`99491-profiles/*`、`99491_module_*.ko`
  等檔名字串。

既有的二進位檔與 profile 檔先留在原位，由 `assets.json` 指向它們。

### 3.1 `index.json`

```json
{
  "schema": 1,
  "profiles": [
    {
      "id": "S9380ZHSFDZL1",
      "core": "core/S9380ZHSFDZL1.json",
      "exploits": {
        "98260": "exploit_98260/S9380ZHSFDZL1.json",
        "99491": "exploit_99491/S9380ZHSFDZL1.json"
      }
    }
  ]
}
```

### 3.2 資產表 `assets.json`

所有既有資產用穩定的 ID 集中管理。`kind` 限制資產用途，`path` 相對
`app/assets/`，`sha256` 是內容 hash。

```json
{
  "schema": 1,
  "assets": {
    "payload_98260_s9380zhsfdzl1": {
      "kind": "payload",
      "path": "cve-2026-98260-app.so"
    },
    "ksud_onesu_s9380zhsfdzl1": {
      "kind": "ksud",
      "path": "ksud-onesu-pa3q-S9380ZHSFDZL1-kdp"
    },
    "ksud_ksu332_s9380zhsfdzl1": {
      "kind": "ksud",
      "path": "ksud-ksu332-pa3q-S9380ZHSFDZL1-kdp"
    },
    "ksud_ksun_s9380zhsfdzl1": {
      "kind": "ksud",
      "path": "ksud-ksun-pa3q-S9380ZHSFDZL1-kdp"
    },
    "profile_99491_s9380zhsfdzl1": {
      "kind": "profile",
      "path": "99491-profiles/S9380ZHSFDZL1.profile"
    },
    "kosyms_99491_s9380zhsfdzl1": {
      "kind": "ko_syms",
      "path": "99491-profiles/S9380ZHSFDZL1.ko-syms.txt"
    },
    "module_99491_onesu_s9380zhsfdzl1": {
      "kind": "module",
      "path": "99491_module_onesu.ko",
      "sha256": "2f8d304b0e580f7a39583d79563fa0ee75b09c34f501b4457c542b5b979ae512"
    },
    "module_99491_ksu332_s9380zhsfdzl1": {
      "kind": "module",
      "path": "99491_module_ksu332.ko",
      "sha256": "52b5cc22799d50979bb4b0200badb3c68efed6e13d409e8980a0a9f9a2d7202a"
    },
    "module_99491_ksun_s9380zhsfdzl1": {
      "kind": "module",
      "path": "99491_module_ksun.ko",
      "sha256": "4cf4b4fbe6914194fb126c4df769d9f6fbacd864909f44f6f358933a57d2e166"
    }
  }
}
```

欄位說明：

- 物件鍵就是資產 ID，只能含 `[a-z0-9_]`，不可重複，且被設定檔引用時必須存在。
- `kind`：`payload`、`ksud`、`profile`、`ko_syms`、`module` 之一。
- `path`：相對 `app/assets/`，不可有 `..`、絕對路徑或磁碟機代號。
- `sha256`：`kind=module` 時必填；其他種類可選填，有填就要在部署與使用前驗證。
  另外 `check_consistency.py` 要確認 `assets.json` 裡所有 `path` 都存在、檔名
  不重複，且內容符合 hash。

### 3.3 核心設定檔 `core/S9380ZHSFDZL1.json`

只放核心資料，不放任何漏洞資料。

```json
{
  "schema": 1,
  "id": "S9380ZHSFDZL1",
  "display_name": "SM-S9380 S9380ZHSFDZL1",
  "device": "SM-S9380",
  "board": "pa3q",
  "kernel": {
    "release": "6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k",
    "android": 17,
    "oneui": "One UI 9.0",
    "boot_img_sha256": "057544..."
  }
}
```

### 3.4 98260 設定檔 `exploit_98260/S9380ZHSFDZL1.json`

```json
{
  "schema": 1,
  "profile": "S9380ZHSFDZL1",
  "exploit": "98260",
  "verified": true,
  "payload": "payload_98260_s9380zhsfdzl1",
  "payload_offsets_sha256": "bfb599175a340527a5b8e12e18d98c74c2daa035744912cf8cf58335cd1eb46b",
  "ksud": {
    "onesu": "ksud_onesu_s9380zhsfdzl1",
    "ksu332": "ksud_ksu332_s9380zhsfdzl1",
    "ksun": "ksud_ksun_s9380zhsfdzl1"
  },
  "offsets": {
    "trace_kmem_alloc": 0,
    "trace_kmalloc": 0,
    "trace_mm_page_free": 0,
    "trace_mm_page_alloc": 0,
    "timer_site": "0xffffffc080196acc",
    "timer_low21": "0x196acc",
    "task_site": "0xffffffc0800acc74",
    "task_low21": "0x0acc74",
    "cred_low21": "0x0e49c8",
    "cred_site": "0xffffffc0800e49c8",
    "selinux_state": "0xffffffc0825a0810",
    "root_user": "0xffffffc08235f220",
    "init_user_ns": "0xffffffc08235ef90",
    "init_groups": "0xffffffc082360780",
    "init_ucounts": "0xffffffc082360d18"
  },
  "struct": {
    "cred_size": "0xb8",
    "cred_uid_offset": "0x8",
    "cred_cap_effective_offset": "0x40",
    "k_itimer_size": "0x108",
    "k_itimer_rb_offset": "0x78",
    "task_size": "0x12c0",
    "task_cred_offset": "0x820"
  }
}
```

### 3.5 99491 設定檔 `exploit_99491/S9380ZHSFDZL1.json`

```json
{
  "schema": 1,
  "profile": "S9380ZHSFDZL1",
  "exploit": "99491",
  "verified": true,
  "profile_asset": "profile_99491_s9380zhsfdzl1",
  "ko_syms_asset": "kosyms_99491_s9380zhsfdzl1",
  "modules": {
    "onesu": "module_99491_onesu_s9380zhsfdzl1",
    "ksu332": "module_99491_ksu332_s9380zhsfdzl1",
    "ksun": "module_99491_ksun_s9380zhsfdzl1"
  }
}
```

欄位說明：

- `profile`：要對應到存在且相同的 core `id`。
- `exploit`：必須等於所在資料夾的漏洞名稱（`98260` 或 `99491`）。
- `verified`：是否曾在實機驗證。`false` 時 UI 要標示未驗證。
- `payload`、`ksud`、`profile_asset`、`ko_syms_asset`、`modules` 的值都是資產 ID，
  不是路徑；`kind` 必須符合欄位用途。
- `payload_offsets_sha256`（98260 必填）：payload 對應的 offsets 版本，等於
  `release` 與這份 `offsets`、`struct` 的標準雜湊；可由
  `scripts/gen_profiles.py --print-payload-offsets-sha <ID>` 取得。改 offsets
  或 struct 後必須同步更新並重建 payload。
- `ksud` 的鍵必須是目前支援的 98260 flavor；`modules` 的鍵必須和
  `Managers.FLAVORS`（`managers.json`）的 flavor 完全相同。
- 不同設定檔可以引用同一個資產 ID（例如共用模組），但不可各自寫不同路徑。

## 4. 產生物與執行期流程

C 程式不方便解析 JSON，因此用腳本從設定檔產生 C header 和 shell 環境檔。
執行期不解析 JSON。

### 4.1 產生檔案

新增 `scripts/gen_profiles.py`，輸入 `index.json`、`assets.json`、`core/*.json`、
`exploit_98260/*.json`、`exploit_99491/*.json`，先解析資產 ID 再產生：

1. `src/kernel_profile.h`：由 core 和 98260 設定檔產生 `cve98260_profiles[]`
   表格與版本選擇函式。保留原本標頭註解與結構。
2. `app/assets/profiles/S9380ZHSFDZL1.env`：shell 用的 `KEY=VALUE` 檔，值為
   資產表解析後的檔案路徑（相對工作目錄的檔名），例如：

   ```
   PROFILE_ID=S9380ZHSFDZL1
   KERNEL_RELEASE=6.6.127-...
   VERIFIED_98260=1
   VERIFIED_99491=1
   PAYLOAD_98260=cve-2026-98260-app.so
   KSUD_98260_KSU=ksud-ksu-pa3q-S9380ZHSFDZL1-kdp
   ...
   PROFILE_99491=99491-profiles/S9380ZHSFDZL1.profile
   SYMS_99491=99491-profiles/S9380ZHSFDZL1.ko-syms.txt
   MODULE_99491_KSU332=99491_module_ksu332.ko
   ```

3. `poc/99491/src/profile_modules.h`：將 core、99491 設定檔和資產表合併，產生
   白名單表格（profile ID、flavor、模組檔名、SHA-256），取代寫死的
   `MODULE_SHA256_*` 常數。`endgame_s26u.c` 只用表格查詢。

`gen_profiles.py --check` 只檢查產生檔是否和 JSON 一致，不寫入。
`scripts/check_consistency.py` 要呼叫它，避免設定檔和產生檔不同步。

### 4.2 App 啟動

1. App 讀 `index.json`、`assets.json` 和其中的設定檔（Android 內建 JSON 解析）。
2. 用 `uname -r` 找 core `kernel.release` 完全相符的設定檔。
   找不到就拒絕執行，和現在只接受一個核心的行為相同。
3. 依選到的 core 找出同一個 `id` 的漏洞設定檔；缺少該漏洞設定檔時，該漏洞
   選項不可執行。
4. UI 顯示 core 的 `display_name` 和各漏洞的 `verified` 狀態。
5. `deployNames()` 先從目前 core／漏洞設定檔收集資產 ID，再從 `assets.json`
   解析路徑來部署，不再寫死任何 `S9380ZHSFDZL1` 檔名。
6. App 把 `.env` 路徑或各項路徑用環境變數傳給 `run.sh`
   （例如 `CVE_PROFILE_ENV=/.../S9380ZHSFDZL1.env`）。

### 4.3 Shell 流程

- `run.sh` 先載入 `.env`，用 `$PAYLOAD_98260` 取 payload，用
  `$KSUD_98260_<FLAVOR>` 取配對 `ksud`，不再寫死 `pa3q-S9380ZHSFDZL1`。
- `run_99491.sh` 用 `$PROFILE_99491`、`$SYMS_99491` 和
  `$MODULE_99491_<FLAVOR>`，不再寫死 `S9380ZHSFDZL1` 檔名。
- `endgame_s26u.c` 用 `profile_modules.h` 的白名單查詢模組 hash，
  不再用 `#define MODULE_SHA256_*`。

### 4.4 建置工具

- `scripts/build_ksu.sh module` 接收 `--profile <id>`，預設 release 取自 core
  設定檔，完成後印出可貼進 `assets.json` 的模組項目，或加 `--register`
  直接新增／更新 `assets.json` 的 `module` 項目與 `sha256`。
  它不再更新 `endgame_s26u.c`。
- `scripts/build_ksu.sh ksud` 完成後以 `--asset-id` 指定要登錄的 `assets.json`
  項目（或只印出 hash 由使用者加入）；設定檔的 `ksud` 欄位只填資產 ID。
- `scripts/update_ko_syms.py` 的目標檔由 99491 設定檔的 `ko_syms_asset` 經
  `assets.json` 解析後決定。
- `scripts/check_consistency.py` 改成讀設定檔和產生檔：
  - 檢查 `assets.json` 所有路徑與 hash，以及所有設定檔引用的資產 ID 存在、
    `kind` 正確、沒有未使用的資產。
  - 檢查 core、98260、99491 設定檔分離，沒有把核心欄位寫進漏洞檔或反過來。
  - 檢查產生檔與 JSON 一致。
  - 檢查 `s26u_99491` 內含所有模組 hash。
  - 保留原本的選單、flavor、腳本語法與 APK 檢查。

## 5. 遷移步驟

每一步都可單獨提交，完成後 App 行為不變。

1. **加設定檔與資產表**
   - 新增 `app/assets/profiles/index.json`、`assets.json`、
     `core/S9380ZHSFDZL1.json`、`exploit_98260/S9380ZHSFDZL1.json`、
     `exploit_99491/S9380ZHSFDZL1.json`，內容等於目前寫死的值。
   - 先不改任何程式和既有資產的位置。
2. **加產生器**
   - 新增 `scripts/gen_profiles.py`，先產生 `src/kernel_profile.h`
     （和現有內容比對）和 `.env`、`profile_modules.h`。
   - 把產生器接進 `check_consistency.py`。
   - 這步不改 App 和腳本，只是讓設定檔成為來源。
3. **改 99491 流程**
   - `endgame_s26u.c` 改用 `profile_modules.h` 白名單。
   - `run_99491.sh` 改讀 `.env` 的變數。
   - 重新編譯 `s26u_99491`，確認 hash 沒變或只差重建時間，且舊流程照常通過。
4. **改 98260 shell**
   - `run.sh` 改用 `$PAYLOAD_98260` 與 `$KSUD_98260_*`。
   - 沒有 `.env` 時直接拒絕（`FAIL=missing_profile_env`），不保留寫死檔名預設。
5. **改 App**
   - 新增設定檔與資產表讀取、版本選擇。
   - `TARGET_KERNEL` 改成由 core 設定檔清單提供。
   - `deployNames()` 改成依目前設定檔引用的資產 ID 部署。
   - About 顯示目前設定檔名稱與各漏洞驗證狀態。
   - AndroidManifest 的 `x_kernel_profile` 改成多版本或只寫「見 App 設定檔」。
6. **更新工具與文件**
   - `build_ksu.sh`、`update_ko_syms.py` 改吃設定檔與資產表。
   - 更新 `docs/add-manager-version*.md`、`docs/system-update*.md`、
     README 與 `THIRD_PARTY_NOTICES.md` 的流程說明。
7. **驗證**
   - `gen_profiles.py --check` 和 `check_consistency.py` 通過。
   - 用目前的 S9380 設定檔重建 APK，確認資產、APK 行為和原本相同。
   - 在實機再跑一次 98260 與 99491。
   - 用一個假設定檔測試「不支援的核心」會被拒絕。

## 6. 安全與相容性檢查

### 6.1 設定檔欄位驗證

`gen_profiles.py` 和 App 讀取設定檔時都要執行同一套驗證。任何一項失敗就拒絕
整個設定檔，不安裝、不部署、不執行。

- JSON 格式：必須是物件，`schema` 必須是支援的版本（目前為 `1`）。
  拒絕未知或缺少的必要欄位，不要默默忽略。
- `id`：只能含 `[A-Za-z0-9_]`，長度有限制，且所有 core 設定檔不可重複。
  `index.json`、core 檔名、98260 檔名、99491 檔名都要使用同一個 `id`。
- `index.json`：`core`、`exploits.*` 必須是 `profiles/` 下的 `.json` 檔，
  不可有絕對路徑、`..`、磁碟機代號或走出版面的路徑；漏洞鍵只允許
  `98260`、`99491`。
- 分離規則：core 檔案不可出現 `payload`、`ksud`、`offsets`、`struct`、
  `modules`、`profile_asset`、`ko_syms_asset`；exploit 檔案不可出現
  `kernel`、`device`、`board`、`display_name`、`kernel.release`。
- 設定檔的 `profile` 欄位必須存在且等於所在 core 的 `id`；`exploit` 欄位必須
  等於所在資料夾名稱。
- `assets.json`：`assets` 必須是非空物件。每個項目必須有合法的 `kind` 和相對
  `app/assets/` 的 `path`；所有 `path` 不可重複、不可有 `..` 或絕對路徑，
  且對應檔案必須存在。`kind=module` 必須有 `sha256`。
- 資產引用：設定檔引用的每個 ID 必須存在於 `assets.json`，且 `kind` 符合
  用途（`payload`、`ksud`、`profile`、`ko_syms`、`module`）。
  未被任何設定檔引用的資產列為錯誤，避免殘留舊資產。
- `kernel.release`：不可空白，不可重複，格式要符合目前核心版本樣式
  （`6.6.127-android15-8-p51d15ae-abogki...-4k`），並和 `uname -r`
  完全相符才可使用。
- `verified`：只接受 `true` 或 `false`。為 `false` 時不可顯示成已驗證。
- 所有位移和位址：必須是合法的十六進位字串（`0x` 開頭），且不放寬格式。
- `ksud`：每個鍵必須是目前支援的 98260 flavor，值必須是存在的 `ksud` 類
  資產 ID，不可空白。
- `payload_offsets_sha256`（98260 必填）：64 位小寫十六進位，且等於
  `release`、`offsets`、`struct` 的標準雜湊；可由
  `scripts/gen_profiles.py --print-payload-offsets-sha <ID>` 重新計算。
- `offsets` 與 `struct`：欄位要齊全，數值不可為 0（trace ID 欄位除外，
  0 代表執行時探測）。
- `modules`：鍵必須和 `Managers.FLAVORS`（`managers.json`）的 flavor 完全
  相同，不可多、不可少，每個值必須是 `module` 類資產 ID，且不可重複。
- 所有 `sha256`：必須是 64 個小寫十六進位字元，且不得為空。
- 設定檔只能在 APK 簽章範圍內產生和使用；不接受使用者、shell 或外部檔案
  提供替代設定檔。

App 與 `gen_profiles.py` 要共用同一份規則。若其中一方新增欄位，另一邊也要
更新，否則 `check_consistency.py` 要失敗。

### 6.2 模組 hash 與二進位白名單

- `assets.json` 的 `module` 項目 `sha256` 必須等於實際檔案的 SHA-256。
  不符就拒絕該設定檔，不可只警告。
- `profile_modules.h` 只包含設定檔透過 `assets.json` 引用到的模組 hash，
  不可有寫死在 C 裡但不在設定檔的額外 hash。
- `endgame_s26u.c` 載入模組前，必須先算實際模組的 SHA-256，且只能載入
  目前設定檔白名單中的 hash；白名單找不到就拒絕載入，錯誤訊息列出被拒絕的
  hash，不可猜測、不可跳過檢查。
- `s26u_99491` 二進位內要包含目前設定檔所有模組的 hash 字串，
  `check_consistency.py` 要逐一比對；缺少任何一個都算失敗。
- 反過來也要檢查：二進位內若出現舊的、不在設定檔的模組 hash，
  不視為有效白名單；產生器重新產生後要確認舊 hash 已移除。
- 98260 的 payload 與每個 `ksud` 由設定檔的資產 ID 經 `assets.json` 取得，
  實際檔案要存在、在 APK 內與 repo 內容相同。若 `assets.json` 為它們填入
  `sha256`，部署與執行前也要驗證；模組以外建議也填 hash。
- `ko-syms` 表的 kernel release 要和 core 設定檔相同，不得重複符號，且必須
  涵蓋設定檔中所有模組的 undefined symbols。

### 6.3 不得載入未驗證核心資料

- 核心版本只接受 core 設定檔中 `kernel.release` 完全相符者；沒有相符設定檔時，
  App 和 `run.sh` 都要拒絕執行，不可回退到 S9380 的預設值。
- 缺少對應漏洞設定檔（例如只有 core 沒有 99491 檔）時，該漏洞不可執行。
- `verified` 為 `false` 的設定檔只能標示未驗證；不得把它當成已驗證資料
  預設啟用。是否允許執行未驗證設定檔要由 App 明確顯示，且預設拒絕或至少
  需要使用者確認。
- 缺少設定檔、JSON 損壞、欄位不合法、資產 ID 不存在、kind 不符、檔案不存在、
  hash 不符、`ko-syms` 不完整、白名單不符時，全部 fail closed：不載入模組、
  不快取舊結果、不改用其他核心的偏移或模組。
- shell 只使用 App 部署到工作目錄下的設定檔與 `.env`，不可執行任意路徑的
  `CVE_PROFILE_ENV`、`CVE99491_MODULE`、`CVE99491_SYMS` 或
  `CVE99491_KSUD` 覆寫，除非路徑在預期工作目錄內且通過相同 hash 檢查。
- 設定檔不含任何可執行命令或 shell 字串；所有欄位只用於查表、路徑和白名單，
  不可被當成 shell 片段 eval。
- 設定檔驗證失敗時，App 要顯示明確原因（哪個欄位、哪個資產 ID、哪個檔案或
  哪個 hash），不可只顯示一般失敗。

### 6.4 舊版行為不變的驗證條件

完成遷移後，必須同時滿足以下條件才算相容：

- 用目前的 `S9380ZHSFDZL1` core 與 98260 設定檔產生的 `src/kernel_profile.h`
  和現有檔案的 release、結構欄位、偏移數值完全相同。
- `.env` 與 `profile_modules.h` 產生的資產清單，和目前
  `S9380ZHSFDZL1` 的 payload、`ksud`、99491 profile、`ko-syms`、五個模組
  完全一致；`gen_profiles.py --check` 通過。
- `assets.json` 解析出的所有路徑就是目前 `app/assets/` 的檔名，沒有改變或
  重複；既有資產檔案位置與內容都不變。
- `check_consistency.py` 原本 112 項檢查全部通過並配合新設定檔擴充，包含
  選單、flavor、腳本、`ko-syms`、白名單、APK 內容與 README hash。
- 目前五個模組的 SHA-256 不變，且都在白名單內；`s26u_99491` 內仍含這五個
  hash 字串。
- 目前 `S9380ZHSFDZL1` 的 98260 和 99491 `verified` 都是 `true`。
- 用同一個 S9380 設定檔建置 APK，資產檔名與內容和舊版相同；APK 版本改為
  2.1.1，重建檔為 `dist/RootMyGalaxy-S25-v2.1.1.apk`。
- 98260 與 99491 的既有流程與錯誤代碼不變，綁定錯誤核心時仍會拒絕。
- 在實機重新測試 98260 和 99491；沒有實機結果時，文件不可寫成已驗證。
- 若任一項不成立，就停止遷移並修正，不可用相容性例外跳過檢查。

## 7. 風險與注意事項

- 98260 payload 的偏移編在 C 裡，新增核心時一定要重建對應 payload，
  不能只改 JSON。
- 99491 白名單從程式碼移到產生的 header 後，要確認 binary 內的 hash
  檢查仍然先於載入模組。
- `.env` 只是給 shell 用的產生檔，不能手動修改，否則會被
  `gen_profiles.py --check` 抓到。
- `assets.json` 是路徑的唯一來源；若之後把資產搬到 `profiles/<id>/` 下，
  只需改 `assets.json` 的 `path` 並跑檢查，不要改設定檔。
- 這份設計不處理管理員版本表；那部分由 `app/assets/profiles/managers.json`
  產生到 `Managers.java` 與 `managers.sh`。
