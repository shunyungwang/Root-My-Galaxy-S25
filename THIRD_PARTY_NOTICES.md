# Third-party notices

This project includes unmodified binary assets from
[Root My Galaxy Payloads](https://github.com/rushiranpise/Root-My-Galaxy-Payloads),
licensed under the Apache License, Version 2.0. The full license text is
included in this repository at
[`licenses/Root-My-Galaxy-Payloads-Apache-2.0.txt`](licenses/Root-My-Galaxy-Payloads-Apache-2.0.txt).

Asset locations and SHA-256 values are centralized in
`app/assets/profiles/assets.json`. Kernel profile JSON files refer to asset
IDs only; `src/kernel_profile.h`, the shell `.env` files and the 99491
`profile_modules.h` module whitelist are generated from them by
`scripts/gen_profiles.py`.

Included assets:

- `app/assets/cve-2026-98260-app.so`
  (source: `artifacts/pa3q-S9380ZHSFDZL1/cve-2026-98260-app.so`,
  SHA-256 `9cd1958da90053d5a7acc7f305ddaff49494611d0b020900ee12477537f674e5`)
- `app/assets/ksud-ksu-pa3q-S9380ZHSFDZL1-kdp`
  (source: `kernelsu/ksud-pa3q-S9380ZHSFDZL1-kdp`,
  SHA-256 `c954ee8b3b4fe17b2dd6ddd345bf02c96b1848ccfe071e05fe46d658a74c2261`)
- `app/assets/ksud-ksu332-pa3q-S9380ZHSFDZL1-kdp`
  (built from KernelSU v3.3.2 with `KernelSU-v3.3.2-samsung-kdp-rkp-defex.patch`,
  embedding the S9380 kdp module below;
  SHA-256 `b464e06921d80c854493e04a7cf8225f1cec196a56db724ea76f238c363532fa`)
- `app/assets/ksud-ksun-pa3q-S9380ZHSFDZL1-kdp`
  (source: `kernelsu/ksud-next-pa3q-S9380ZHSFDZL1-kdp`,
  SHA-256 `63747cc23b541cabbcb5f66a4e26e2f3bb6bb5253323eaee1935c8f4a967abba`)
- `app/assets/ksud-rsksu-pa3q-S9380ZHSFDZL1-kdp`
  (source: `kernelsu/ksud-rsksu-pa3q-S9380ZHSFDZL1-kdp`,
  SHA-256 `508c589249289308c9429b8209eccbd455801957558cc9d8cb835aaa7999efbb`)
- `app/assets/99491_module_ksu.ko`
  (source: `kernelsu/android15-6.6_kernelsu-pa3q-S9380ZHSFDZL1-kdp.ko`,
  SHA-256 `68e6ce03464d8ec692c29509ed756d306c1e2aab0c0e75db251f3f19ccb43ee1`)
- `app/assets/99491_module_ksu332.ko`
  (built from KernelSU v3.3.2 with `KernelSU-v3.3.2-samsung-kdp-rkp-defex.patch`
  for `6.6.127-android15-8-p51d15ae-abogkiS9380ZHSFDZL1-4k`;
  SHA-256 `4b62e082fcd230b807474b4efe78c1cfc7f386be4f71258a093cbdb7de6faeeb`)
- `app/assets/99491_module_ksun.ko`
  (source: `kernelsu/android15-6.6_kernelsu-next-pa3q-S9380ZHSFDZL1-kdp.ko`,
  SHA-256 `4cf4b4fbe6914194fb126c4df769d9f6fbacd864909f44f6f358933a57d2e166`)
- `app/assets/99491_module_rsksu.ko`
  (source: `kernelsu/android15-6.6_kernelsu-rsksu-pa3q-S9380ZHSFDZL1-kdp.ko`,
  SHA-256 `b35ff40b96d393a14c9a96a0a91bc82e5e715c057f55d490936c9ebc8ae5b75d`)

The KernelSU v3.3.2 module and paired `ksud` are built from
[tiann/KernelSU](https://github.com/tiann/KernelSU) v3.3.2 (GPL-2.0) with the
Root My Galaxy S9380 Samsung KDP/RKP/DEFEX patch. The patch file is kept in
the Root My Galaxy Payloads tree at
`kernelsu/patches/KernelSU-v3.3.2-samsung-kdp-rkp-defex.patch`. KernelSU is
licensed under GPL-2.0; its license applies to those derived binaries.

The exploit flow and app skeleton are based on
[woshigenm/CVE-2026-98260](https://github.com/woshigenm/CVE-2026-98260) (MIT).
See `LICENSE` for this project's MIT license.

## 1Root-S26 (CVE-2026-99491 support)

CVE-2026-99491 support in this project uses technology from
[jonrazta89/1Root-S26](https://github.com/jonrazta89/1Root-S26), licensed under
MIT. Used in this project:

- CVE-2026-99491 (Wacom HID UAF) exploit and endgame flow from `poc/99491/`
  (`exp.c`, `hold.c`, `endgame_s26u.c`), built as `app/assets/s26u_99491`:
  module load with `allow_shell=1`, `GRANT_ROOT`, the manager's `libksud.so`
  `late-load` userspace stage, manager launch, and SELinux enforcement restore.
- The `ko_patch` module patching logic in `s26u_99491`: vermagic and symbol
  resolution, `ksu_manager_appid` seeding for KernelSU/KernelSU-Next, and the
  ReSukiSU `do_track_throne`/`init_cred` rewrite.
- The 99491 profile/symbol table layout (`99491-profiles/S9380ZHSFDZL1.*`) and
  the manager-gated `run_99491.sh` flow adapted for this S25 app.

The upstream MIT license text is included at
[`licenses/1Root-S26-MIT.txt`](licenses/1Root-S26-MIT.txt).

## woshigenm/CVE-2026-99491

The original CVE-2026-99491 research, PoC and EXP come from
[woshigenm/CVE-2026-99491](https://github.com/woshigenm/CVE-2026-99491)
(GPL-2.0-only). This project uses that technology through the 1Root-S26 port:

- The Wacom HID sibling `input_dev` UAF through `/dev/uhid`: the two-device
  pair and report sequence that frees the sibling and re-reports through the
  surviving pad device.
- The skb-spray fake `input_dev` and 8-byte `input_value` write primitive,
  credential/capability patching, the `setenforce` AVC permissive window,
  module slide patching, `finit_module` loading in the permissive window,
  SELinux enforcing restore, and the `GRANT_ROOT`/late-load bootstrap.
- The `ko_patch.c` module patch approach ported into `s26u_99491`.

The upstream GPL-2.0 license text is included at
[`licenses/CVE-2026-99491-GPL-2.0.txt`](licenses/CVE-2026-99491-GPL-2.0.txt).
