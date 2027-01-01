# Manager integration checklist

This file lists the checks to repeat whenever you add a manager or update a
manager version. Read it together with `docs/add-manager-version.md`.

Current managers:

- KernelSU v3.3.2 (`me.weishu.kernelsu`, `.pr`; versionName `3.3.2`)
- KernelSU-Next v3.5.0 (`com.rifsxd.ksunext`, `.pr`; versionName `3.5.0`)

## Checklist for adding or updating a manager

### A. Collect manager facts before building

- Pin the exact manager release APK and source commit.
- Record package name and aliases (for example `.pr`), `versionName`,
  `versionCode`, UAPI version, and expected UI version string.
- Extract the signing certificate DER size and SHA-256 from the release APK:
  `apksigner verify --print-certs <apk>` or `openssl`.
- Record `KSU_VERSION` and check whether Kbuild falls back to a default when
  `.git` is missing.
- Confirm the manager's kernel module expectations: package name, UAPI,
  certificate check, and whether the module uses `track_throne()` signature
  verification.

### B. Build and verify modules

- Apply the Samsung KDP/RKP/DEFEX patches and pass the target kernel release.
- Build with the manager package name, expected certificate size/hash, and
  explicit version variables when the source has no `.git`.
- Strip debug, record the SHA-256, and verify:
  - build log prints the expected `KernelSU version`;
  - the `.ko` contains the manager package name and certificate hash;
  - `do_get_info` contains the expected version constant;
  - vermagic matches the profile kernel release.
- Build the 98260 `ksud` with the new module embedded at
  `userspace/ksud/bin/aarch64/android15-6.6_kernelsu.ko`; use the same
  `KSU_PACKAGE_NAME` and confirm the embedded module is the new one.
- Build the 99491 module from the same source and flags. Do not assume 99491
  working means the certificate is correct.

### C. Update assets and generated files

1. Update `app/assets/profiles/assets.json` for both `ksud` and `module`
   entries.
2. Update profile JSON if a new asset ID or flavor was added.
3. Run:
   ```bash
   python scripts/gen_profiles.py
   python scripts/update_ko_syms.py --check
   bash scripts/rebuild_s26u.sh
   python scripts/gen_profiles.py --check
   bash scripts/release_apk.sh
   ```
4. Never hand-edit module hashes in `endgame_s26u.c` or the whitelist in
   `profile_modules.h`; they come from `gen_profiles.py`.
5. Run `python scripts/check_consistency.py --skip-apk` and confirm all checks
   pass.
6. Update `README.md`, `README.zh-TW.md`, `THIRD_PARTY_NOTICES.md`, docs, and
   release notes with the expected manager version string and asset hashes.

### D. Test on a real device

For each exploit, test the manager and check:

- Root succeeds and the manager opens automatically.
- The manager shows `Working` and the expected version string, not
  "not installed".
- Neither 98260 nor 99491 crashes, freezes, or reboots when the manager opens
  after root.
- Running 99491 again in the same boot never reports a false success; after a
  manager switch it must report `FAIL=reboot_required`, and the first run
  after a reboot must work.
- Manager selection, auto-detect and menu order work for every supported
  manager.
- If a path was not device-tested, write "not device-tested" in the docs and
  release notes.

### E. When an existing manager releases a new version

Do not only change the package/version check or replace the APK. Repeat:

1. Extract the new certificate size/hash, versionName/versionCode and UAPI.
2. Recompute the expected module version.
3. Reapply the Samsung patches and rebuild **both** the 98260 embedded module
   in `ksud` and the 99491 module with the new package/cert/version flags.
4. Update both asset entries and hashes, regenerate profiles, rebuild
   `s26u_99491`, rebuild the APK, and run all checks.
5. Update the manager table in `docs/add-manager-version.md`, this checklist,
   README files and release notes.

## Symptom to cause map

| Symptom | Likely cause | Fix |
|---|---|---|
| 98260 root works but manager says "not installed" | Module certificate does not match released manager APK | Build module and embedded `ksud` module with official `KSU_EXPECTED_SIZE` / `KSU_EXPECTED_HASH` |
| Manager shows an unexpected version string | Kbuild fallback because `.git` is missing | Pass explicit `KSU_GIT_VERSION_VALID=1` / `KSU_GIT_VERSION`; verify build log and `do_get_info` |
| 99491 freezes after root | Stages and `service.sh` run twice | Run them only in the `!late_ok` fallback |
| 98260 crashes or reboots when opening the manager after root | The manager starts before `late-load` finishes its restart | Wait for the Live state before writing the receipt |
| Manager package not detected | Wrong package name or cert hash in `.ko` | Check `KSU_PACKAGE_NAME`, package strings, and cert SHA-256 in the `.ko` |
| 98260 / 99491 menus differ | Only one menu array was updated | Align both arrays and labels; run `check_consistency.py` |
| 99491 rejects module after rebuild | `assets.json`, profile or `s26u_99491` whitelist is stale | Regenerate profiles and rerun `rebuild_s26u.sh` |
| 99491 reports root success but manager says "not installed" | Another manager already loaded `kernelsu` this boot (`EEXIST` / errno 17); appid stale | Reboot and retry; `--live` verifies or updates appid and fails with `FAIL=reboot_required` if the live module is incompatible |
