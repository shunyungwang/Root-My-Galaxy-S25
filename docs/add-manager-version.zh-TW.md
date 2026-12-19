# 新增管理器和版本的方法

本文件說明以後要加入新版本（例如 KernelSU v3.3.3）或新管理器
（例如新的 SU App）時，要修改的檔案和要重新產生的資產。

目前支援：

- 98260 漏洞：KernelSU（v3.3.1、v3.3.2）、KernelSU-Next v3.4.2、
  BakaSU／ReSukiSU v4.2.0-rc3。
- 99491 漏洞：OneSU v3.3.1，加上 98260 的全部管理器。

## 一、名詞與對應表

每個管理器用一個短的 flavor 名稱代表，所有檔案名稱和分支都用它。

| flavor | 管理器 | 套件 | 版本判斷 |
|---|---|---|---|
| `onesu` | OneSU v3.3.1 | `me.weishu.kernelsu` | versionName `samsung-v3.3.1*`、含 `onesu` 或 versionCode 32795 |
| `ksu` | KernelSU v3.3.1 | `me.weishu.kernelsu`（含 `.pr`） | versionName `3.3.1` |
| `ksu332` | KernelSU v3.3.2 | `me.weishu.kernelsu`（含 `.pr`） | versionName `3.3.2` |
| `ksun` | KernelSU-Next v3.4.2 | `com.rifsxd.ksunext`（含 `.pr`） | versionName `3.4.2` |
| `rsksu` | BakaSU／ReSukiSU v4.2.0-rc3 | `com.resukisu.resukisu`（含 `.pr`）、`org.bakasu.bakasu` | versionName `4.2.0-rc3` |

## 二、加入同一個管理器的新版本

以 KernelSU v3.3.2 為例。假設新版本是 vX.Y.Z，新 flavor 叫 `ksuXYZ`。
98260 和 99491 兩個漏洞都要能選到它。

### 1. 準備原始碼與 Samsung patch

1. 取得新版本的 KernelSU 原始碼（tag 或 commit 要固定）。
2. 把上一個版本的 patch 套到新原始碼，解衝突。
   patch 在 `Root-My-Galaxy-Payloads-main/kernelsu/patches/`。
3. 把結果存成
   `kernelsu/patches/KernelSU-vX.Y.Z-samsung-kdp-rkp-defex.patch`。
4. 在乾淨的新版本原始碼上執行 `git apply --check` 確認可套用。
5. 確認 Samsung KDP、RKP、DEFEX 相關修正都還在，尤其
   `kernel/Kbuild`、`kernel/core/init.c`、`kernel/hook/tp_marker.c`、
   `kernel/hook/arm64/patch_memory.c`、`kernel/feature/selinux_hide.c`、
   `userspace/ksud/src/late_load.rs`。

### 2. 編譯模組（99491 用）

1. 用 `ghcr.io/ylarod/ddk-min:android15-6.6-20260828` 容器。
2. 在容器內把 `include/generated/utsrelease.h` 與
   `include/config/kernel.release` 改成目標 release
   `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`。
3. 設定 `CONFIG_KSU=m`、`CONFIG_KSU_SAMSUNG_KDP=y`、
   `CONFIG_KSU_SAMSUNG_RKP=y`、`CONFIG_KSU_SAMSUNG_DEFEX=y`，
   用 clang 編譯。
4. 確認 vermagic 等於目標 release，並記下 SHA-256。
5. 複製到 `app/assets/99491_module_ksuXYZ.ko`。

### 3. 編譯 98260 用 `ksud`

1. 用 Rust 以 `aarch64-linux-android` 編譯 `ksud`：
   `cargo build --release --locked --target aarch64-linux-android -p ksud`。
2. 需要設定 `LIBCLANG_PATH` 指向 NDK 的 `bin`，否則 bindgen 會失敗。
3. 確認 `ksud --version` 是新版本，記下 SHA-256。
4. 複製到 `app/assets/ksud-<flavor>-pa3q-S9380ZHSFDZL1-kdp`。

### 4. 更新 99491 模組白名單

1. 在 `poc/99491/src/endgame_s26u.c` 新增
   `#define MODULE_SHA256_6_6_<FLAVOR>`，值是剛才的模組 SHA-256。
2. 在模組白名單比對處（約第 726 行）加入新的 hash。
3. 錯誤訊息加入新的 flavor。

### 5. 更新 99491 符號表

1. 用 `llvm-nm -u` 列出新模組的 undefined symbols。
2. 和 `app/assets/99491-profiles/S9380ZHSFDZL1.ko-syms.txt` 比對。
3. 缺少的符號從 `S25/symbols.json` 取得位址後補上，不要重複。
4. 更新檔頭的 symbol_count 與版本註解。

### 6. 重新編譯 `s26u_99491`

1. 把 `app/native/ko_patch.c` 的 `main` 改名後和新原始碼一起用 NDK clang 編譯。
2. 編譯 `poc/99491/src/exp.c`、`hold.c`、`endgame_s26u.c` 和改名後的
   ko_patch 檔，flags：
   `-O2 -g0 -fPIE -pie -static -pthread`。
3. 用 `llvm-strip` 去符號。
4. 覆蓋 `app/assets/s26u_99491`，確認 binary 內有新模組的 SHA-256 字串。

### 7. 改 App（`MainActivity.java`）

依序檢查並新增：

- `MANAGER_NAMES`、`MANAGER_PKGS`：98260 選單加一列。
- `MANAGER_NAMES_99491`、`MANAGER_PKGS_99491`、`FLAVORS_99491`：
  99491 選單加一列和對應 flavor。
- `isFlavorPkg()`：新增 `case "ksuXYZ": return !onesu && mv.equals("X.Y.Z");`。
- `installedPkgForFlavor()`：把新 flavor 加到同一套件的分支。
- `resolve99491Manager()`：自動偵測清單加入新 flavor。
- `deployNames()`：98260 加入新的 `ksud-...`、99491 加入新的 `.ko`。
- `selectedFlavor()`：若 ksu 分支同時放多個 ksud，要把新檔加進該分支。
- About 文字和錯誤訊息：加上新版本。
- 標籤用「SU manager」／「SU 管理器」，名稱用「Root My Galaxy」。

### 8. 改腳本

- `app/assets/run.sh`：在對應套件的 `case "$MV"` 加入新版本，
  設定 `PAIRED_VER` 與 `KSUD_ASSET`，並更新 `FAIL=` 訊息。
- `app/assets/run_99491.sh`：
  - 必要檔案的 `for f in ...` 清單加入新模組檔名。
  - 版本判斷加 `elif [ "$mv" = "X.Y.Z" ]; then flavor=ksuXYZ`。
  - `case "$MGR_FLAVOR"` 把 flavor 對應到新模組檔名。
  - 更新 `FAIL=` 訊息。

### 9. 更新文件與建置

1. `README.md`、`README.zh-TW.md`：支援清單、模組清單、注意事項
   （未實機驗證的要明說）。
2. `THIRD_PARTY_NOTICES.md`：新增模組和 `ksud` 的授權與來源說明。
3. 執行 `bash build_apk.sh`。
4. 更新 README 的 APK SHA-256。
5. 確認 APK 內含新資產、套件與版本沒變。

### 10. 檢查

```bash
sh -n app/assets/run.sh
sh -n app/assets/run_99491.sh
# 確認 APK 內有新檔案：
unzip -l dist/RootMyGalaxy-S25-v1.0.apk | grep ksuXYZ
```

最後在實機測試兩個漏洞；沒測試就在文件寫「尚未實機驗證」。

## 三、加入全新的管理器

除了一到十節全部要做，另外還要：

1. 決定新的 flavor 名稱，不能和現有的重複。
2. **98260**：
   - 在新管理器原始碼上加入相同的 Samsung patch，或確認它本身支援。
   - 產生配對的 `ksud-<flavor>-pa3q-S9380ZHSFDZL1-kdp`。
   - `run.sh` 新增該套件的 `case`，寫好 `PAIRED_VER` 和 `KSUD_ASSET`。
   - `MainActivity.java` 的 `MANAGER_VARIANTS` 和 `MANAGER_ALIASES`
     加入新套件和別名；`selectedFlavor()` 加入新 flavor。
3. **99491**：
   - 用該管理器版本編譯 android15-6.6 模組，並 patch 成 Samsung 版。
   - 把模組 hash 加進 `endgame_s26u.c` 白名單。
   - 補齊 `ko-syms` 表。
   - `run_99491.sh` 的 `ALL_MANAGERS`、候選套件、`case` 全部加入。
   - `isFlavorPkg()`、`installedPkgForFlavor()`、`resolve99491Manager()`
     加入新 flavor。
4. 若模組需要不同的 `ko_patch` 處理（例如 ReSukiSU 把 `ksu_cred` 改成
   `init_cred`），在 `endgame_s26u.c` 加上對應分支。
5. 在 `THIRD_PARTY_NOTICES.md` 加上新管理器的授權與來源網址。
6. 建置 APK 並在實機測試。

## 四、常見錯誤

- `uapi/supercall.h` 找不到：在 `kernel/Kbuild` 的
  `KSU_RUNNER_CFLAGS` 加 `-I$(KSU_KERNEL_DIR)/..`。
- bindgen panic：設定 `LIBCLANG_PATH` 到 NDK 的 `bin`。
- vermagic 不符：確認容器內的 `utsrelease.h` 和 `kernel.release`
  已改成目標 release 再編譯。
- 99491 拒絕模組：檢查 `endgame_s26u.c` 的 SHA-256 是否等於實際模組。
- 腳本找不到檔案：檢查 `run_99491.sh` 的 `for f in` 清單和
  `deployNames()` 是否都加入。
