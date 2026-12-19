# 系統更新指南

系統更新後，核心版本通常會改變。目前 APK 只支援
`6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`。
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

1. **CVE-2026-98260**：從新 `boot.img` 重建核心剖面（kallsyms、BTF、呼叫點與
   `timer_site`、`task_site`、`cred_low21`、`selinux_state` 等偏移），再重建
   對應的 SamTimer payload 與配對 `ksud` 資產。
2. **CVE-2026-99491**：產生新的剖面與符號表，放在
   `app/assets/99491-profiles/<版本>.profile` 與 `<版本>.ko-syms.txt`。
3. **SU 模組與 `ksud`**：若核心版本或 vermagic 改變，重建對應的 `.ko` 模組與
   `ksud` 資產。
4. **App**：更新允許的核心版本檢查、加入新資產、重新建置 APK，並在實機測試。

## 限制

- 若更新已修補 CVE-2026-98260 或 CVE-2026-99491，該漏洞就無法搭配新的
  `boot.img` 使用。
- 若 `uname -r` 沒變，目前 APK 可能仍可使用。
