# System Update Guide

A firmware update usually changes the kernel release. The current profile
supports `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k` (see
`app/assets/profiles/index.json`). At startup the app matches `uname -r`
exactly against the core profile's `kernel.release` and rejects unsupported
kernels; the shell checks the release again. Both CVE-2026-98260 and
CVE-2026-99491 use data derived from the matching stock `boot.img`.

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

1. **Add profiles** in `app/assets/profiles/`:
   - `core/<ID>.json`: new `id`, `display_name`, `device`, `board`, `kernel`
     (with the new `release`, `android`, `oneui`, `boot_img_sha256`).
   - `exploit_98260/<ID>.json`: new 98260 offsets, struct, payload and ksud
     asset IDs. Keep `verified` as `false` until device testing passes.
   - `exploit_99491/<ID>.json`: new 99491 `profile_asset`, `ko_syms_asset` and
     five module asset IDs. Keep `verified` as `false` until device testing
     passes.
   - Add the new profile to `index.json` (paths are fixed as
     `core/<ID>.json`, `exploit_98260/<ID>.json`,
     `exploit_99491/<ID>.json`).
2. **CVE-2026-98260**: rebuild the kernel profile from the new `boot.img`
   (kallsyms, BTF, call sites, and offsets such as `timer_site`, `task_site`,
   `cred_low21`, and `selinux_state`), then rebuild the matching SamTimer
   payload and paired `ksud` assets. Put new assets under `app/assets/` and
   register them with
   `python scripts/gen_profiles.py --register-asset <ID> <kind> <relative path> <SHA256>`
   (if no profile references the asset yet, the command tells you to add the
   reference), then put the asset IDs into the profile.
3. **CVE-2026-99491**: create the new profile and symbol table at
   `app/assets/99491-profiles/<ID>.profile` and `<ID>.ko-syms.txt`, and
   register them with `gen_profiles.py --register-asset` (kinds `profile` and
   `ko_syms`). Reference both asset IDs and the five modules from
   `exploit_99491/<ID>.json`.
4. **SU modules and `ksud`**: rebuild the `.ko` modules and `ksud` assets if
   the kernel release or vermagic changes. Build with the new core profile:
   `bash scripts/build_ksu.sh module --src <KSU tree> --flavor <flavor> --profile <ID> --register`
   and
   `bash scripts/build_ksu.sh ksud --src <KSU tree> --flavor <flavor> --profile <ID> --register`.
   For an existing flavor on a new kernel, also pass
   `--asset-id module_99491_<flavor>_<lowercase ID>` and
   `--out app/assets/99491-profiles/<ID>/<flavor>.ko` (for `ksud`:
   `ksud_<flavor>_<lowercase ID>` and `app/assets/ksud-<flavor>-<ID>-kdp`) so
   the old kernel's modules are not overwritten. Put the new asset IDs into
   the profile.
5. **Regenerate and rebuild**:
   - `python scripts/gen_profiles.py`: generate `src/kernel_profile.h`,
     the `.env` files and `poc/99491/src/profile_modules.h`.
   - `python scripts/update_ko_syms.py`: add the new module symbols.
   - `bash scripts/rebuild_s26u.sh`: rebuild `s26u_99491` with the new module
     whitelist.
   - `bash scripts/release_apk.sh`: rebuild the APK, update the README APK
     SHA-256, and run all checks.
   The app selects the new profile automatically from `uname -r`, and the UI
   and About screen show `display_name` and each exploit's `verified` state.
   `AndroidManifest.xml` does not need changes. If a new exploit has
   `verified=false`, the app shows a confirmation dialog first.
6. **Device test**: test both 98260 and 99491 on the device. Only after they
   pass, set `verified` to `true` in the matching profile, regenerate, rebuild
   the APK, and run the checks again. Until then, docs must not claim the
   build is device-tested.

## Limits

- If the update patches CVE-2026-98260 or CVE-2026-99491, that exploit cannot
  be used with the new `boot.img`.
- If `uname -r` does not change, the current profile may still work.
- Without `.env` or a profile, the shell refuses with
  `FAIL=missing_profile_env`; it does not fall back to old hard-coded file
  names.
