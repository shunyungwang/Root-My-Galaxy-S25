# System Update Guide

A firmware update usually changes the kernel release. The current APK only
supports `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`. Both
CVE-2026-98260 and CVE-2026-99491 use data derived from the matching stock
`boot.img`.

## Files to provide

1. The output of `adb shell uname -r` and the build number from
   Settings → About phone → Build number.
2. The matching stock firmware AP file for SM-S9380 (same CSC and build).
   This is the preferred option.
3. Or the `boot.img` extracted from that AP file.

Use only files from the exact build installed on the phone. Do not send
personal data.

## Extract `boot.img` from the firmware AP

1. Download the matching stock firmware for SM-S9380.
2. Extract the AP `.tar.md5` archive.
3. Find `boot.img.lz4` (or `boot.img`).
4. Decompress it: `lz4 -d boot.img.lz4 boot.img` (or use 7-Zip).
5. Keep the `boot.img`, AP file name, and build number together.

## Data to regenerate

1. **CVE-2026-98260**: rebuild the kernel profile from the new `boot.img`
   (kallsyms, BTF, call sites, and offsets such as `timer_site`, `task_site`,
   `cred_low21`, and `selinux_state`), then rebuild the matching SamTimer
   payload and paired `ksud` assets.
2. **CVE-2026-99491**: create the new profile and symbol table at
   `app/assets/99491-profiles/<build>.profile` and `<build>.ko-syms.txt`.
3. **SU modules and `ksud`**: rebuild the `.ko` modules and `ksud` assets if
   the kernel release or vermagic changes.
4. **App**: update the allowed kernel check, add the new assets, rebuild the
   APK, and test on the device.

## Limits

- If the update patches CVE-2026-98260 or CVE-2026-99491, that exploit cannot
  be used with the new `boot.img`.
- If `uname -r` does not change, the current APK may still work.
