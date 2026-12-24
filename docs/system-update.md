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
5. Record `sha256sum boot.img` together with the AP file name and build
   number.

## Add the profiles

The examples use a new profile ID `<ID>` (only `[A-Za-z0-9_]`). All paths are
relative to the repository root.

1. **`core/<ID>.json`**: fill in the new `id`, `display_name`, `device`,
   `board`, and in `kernel` the `release` (full `uname -r` string), `android`,
   `oneui`, and `boot_img_sha256` (SHA-256 of `boot.img`).
2. **`exploit_98260/<ID>.json`**:
   - Rebuild the kernel profile from the new `boot.img` (kallsyms, BTF, call
     sites) and fill `offsets` (`timer_site`, `task_site`, `cred_low21`,
     `selinux_state`, and so on) and `struct` (`cred_size`, `k_itimer_size`,
     `task_size`, and so on).
   - `payload_offsets_sha256` is the offsets version the payload was built
     for. It must equal the canonical hash of this `offsets`, `struct` and the
     core `release`. Put any 64 lowercase hex characters first, then run
     `python scripts/gen_profiles.py --print-payload-offsets-sha <ID>` and
     paste the result. After any offsets or struct change, update this field
     and rebuild the payload; `gen_profiles.py --check` fails otherwise.
   - Put asset IDs in `payload` and `ksud`. Keep `verified` as `false` until
     device testing passes.
3. **`exploit_99491/<ID>.json`**: fill in the new `profile_asset`,
   `ko_syms_asset` and five module asset IDs. Keep `verified` as `false` until
   device testing passes.
4. Add the new profile to `index.json` (paths are fixed as `core/<ID>.json`,
   `exploit_98260/<ID>.json`, `exploit_99491/<ID>.json`).

## CVE-2026-98260 payload

The 98260 payload is a per-kernel `cve-2026-98260-app.so`. Its source is
`src/targets/<board>-<ID>/` in the Root My Galaxy Payloads repository. Add the
target as described in that repository's `docs/PORTING.md` ("Add and build a
target"), then build:

```bash
make TARGET=<board>-<ID> ANDROID_NDK_HOME=/path/to/android-ndk-r29 all
```

`pa3q-S9380ZHSFDZL1` uses the `all` recipe in that repository's
`APP_PUBLISH_RECIPES`; other targets use their own recipe (`all`, `release`
or `stable`). Copy the resulting
`build/<board>-<ID>/cve-2026-98260-app.so` to `app/assets/` under a distinct
name for a new kernel (for example `cve-2026-98260-app-<lowercase id>.so`),
then register it:

```bash
python scripts/gen_profiles.py --register-asset payload_98260_<lowercase id> payload <relative path> <SHA256>
```

The source and build method of the current `app/assets/cve-2026-98260-app.so`
are recorded in `THIRD_PARTY_NOTICES.md`.

## CVE-2026-99491 profile, symbol table and modules

1. Put the 99491 profile and symbol table at
   `app/assets/99491-profiles/<ID>.profile` and `<ID>.ko-syms.txt`, register
   them with `python scripts/gen_profiles.py --register-asset` (kinds
   `profile` and `ko_syms`), and reference both asset IDs from
   `exploit_99491/<ID>.json`.
2. Each kernel has its own kernel symbol map at
   `poc/99491/symbols/<ID>.json`. It holds the addresses recovered from the
   new `boot.img` kallsyms, for example:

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

   `scripts/update_ko_syms.py` reads this file by the 99491 profile ID. It
   never uses another kernel's addresses. If the file is missing and symbols
   must be added, it fails.
3. SU modules and `ksud`: if the kernel release or vermagic changes, build
   them with the new core profile:

   ```bash
   bash scripts/build_ksu.sh module --src <KSU tree> --flavor <flavor> --profile <ID> --register
   bash scripts/build_ksu.sh ksud --src <KSU tree> --flavor <flavor> --profile <ID> --register
   ```

   For an existing flavor on a new kernel, also pass
   `--asset-id module_99491_<flavor>_<lowercase id>` and
   `--out app/assets/99491-profiles/<ID>/<flavor>.ko` (for `ksud`:
   `ksud_<flavor>_<lowercase id>` and `app/assets/ksud-<flavor>-<ID>-kdp`)
   so the old kernel's modules are not overwritten. Put the new asset IDs
   into `modules` and `ksud` in the profile.

## Regenerate, update symbols and rebuild

1. `python scripts/gen_profiles.py`: generate `src/kernel_profile.h`, every
   `.env` file, `poc/99491/src/profile_modules.h`, `Managers.java`,
   `managers.sh` and `profile_env.sh` (the last three are generated files; do
   not edit them by hand).
2. `python scripts/update_ko_syms.py --check` and
   `python scripts/update_ko_syms.py`: complete each kernel's ko-syms table
   from `poc/99491/symbols/<ID>.json` (`--symbols FILE` selects another
   symbol map).
3. `bash scripts/rebuild_s26u.sh`: rebuild `s26u_99491` with the new module
   whitelist from the generated `profile_modules.h`.
4. `bash scripts/release_apk.sh`: rebuild the APK, update the README APK
   SHA-256, and run all checks. To skip the APK check during development, run
   `python scripts/check_consistency.py --skip-apk`.
   The app selects the new profile automatically from `uname -r`, and the UI
   and About screen show `display_name` and each exploit's `verified` state.
   `AndroidManifest.xml` does not need changes. If a new exploit has
   `verified=false`, the app shows a confirmation dialog first.
5. **Device test**: test both 98260 and 99491 on the device. Only after they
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
- If `poc/99491/symbols/<ID>.json` is missing and the ko-syms table needs new
  symbols, `update_ko_syms.py` fails instead of using another kernel's
  addresses.
