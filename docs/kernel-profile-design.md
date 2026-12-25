# Kernel profile configuration design

> **Historical design document.** This page records the original design and
> migration plan for moving kernel data to profile files. Some field names and
> file paths are no longer current. For the current layout and workflow, see
> `README.md`, `docs/system-update.md` and `docs/add-manager-version.md`.

This file defines the fields, files to change, and migration steps for the
"move kernel data to extensible profile files" work. Status: implemented on
2026-12-20 (all 7 migration steps). Profiles are in `app/assets/profiles/`
and the generator is `scripts/gen_profiles.py`. Implementation decision that
differs from this design: when `.env` is absent the shell fails closed with
`FAIL=missing_profile_env`; it does not keep the old hard-coded file-name
defaults. The app validates module hashes and `.env` at load time and other
asset hashes before deployment. The APK rebuilt after this change has not
been tested on a real device yet.

## 1. Goals and non-goals

Goals:

- Use separate profile files for kernel data and for each exploit's data.
- Keep all existing asset paths in one asset table. Profiles refer to asset IDs
  and do not repeat paths.
- Add a new kernel version mainly by adding profile files, without editing
  Java, shell scripts, and C in many places at once.
- Make the profile files the single source of truth. Generated C headers,
  shell environment files, and check scripts come from them.

Non-goals:

- Do not change the CVE-2026-98260 or CVE-2026-99491 exploit flow or how
  offsets are derived.
- Do not download kernel data from the network.
- Do not change the manager menu or manager version mapping in this work. That
  is global data, not data for one kernel.

## 2. Current hard-coded locations

| Location | Content |
|---|---|
| `app/src/.../AssetDeployer.java` | profile, module, and `ksud` names in `deployNames()` (moved from `MainActivity.java`) |
| `app/AndroidManifest.xml` | Kernel release in the `x_kernel_profile` meta-data |
| `app/assets/run.sh` | `ksud-*-pa3q-S9380ZHSFDZL1-kdp` names, payload name |
| `app/assets/run_99491.sh` | `99491-profiles/S9380ZHSFDZL1.*`, module names and flavor map |
| `poc/99491/src/endgame_s26u.c` | `MODULE_SHA256_*` whitelist, default release |
| `app/assets/99491-profiles/S9380ZHSFDZL1.profile` | 99491 offsets and kernel release |
| `app/assets/99491-profiles/S9380ZHSFDZL1.ko-syms.txt` | Symbol address table |
| `app/assets/boot-info.txt` | 98260 kernel info and offset summary |
| `src/kernel_profile.h` | 98260 C struct offset table and release selection |
| `app/native/cve98260.c`, comments | Release comments |
| `scripts/build_ksu.sh`, `scripts/check_consistency.py`, `scripts/update_ko_syms.py` | Default release, profile and module names |

## 3. Profile location and structure

Do not move existing binary and profile files now. Add a profile directory and
separate kernel data from exploit data:

```
app/assets/profiles/
  index.json                        # Kernel profiles in this APK
  assets.json                       # Central table of asset paths and hashes
  core/
    S9380ZHSFDZL1.json              # Kernel data only
  exploit_98260/
    S9380ZHSFDZL1.json              # 98260 data only
  exploit_99491/
    S9380ZHSFDZL1.json              # 99491 data only
```

Rules:

- One `id` maps to one core file, one 98260 file, and one 99491 file, all with
  the same file name. A missing file means that kernel does not support that
  exploit.
- The core file holds device and kernel data only. It must not contain
  payload, modules, `ksud`, or exploit offsets.
- Each exploit file holds only that exploit's data and its `verified` flag. It
  must not repeat the kernel release or device model. The `profile` field
  links to the core file.
- All asset paths exist only in `assets.json`. Profiles and code refer to asset
  IDs only and must not contain file names such as `cve-2026-98260-app.so`,
  `ksud-*.ko`, `99491-profiles/*`, or `99491_module_*.ko`.

Keep existing binary and profile files at their current paths; `assets.json`
points to them.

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

### 3.2 Asset table `assets.json`

All existing assets have stable IDs in one table. `kind` limits the asset use.
`path` is relative to `app/assets/`. `sha256` is the content hash.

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

Field notes:

- The object key is the asset ID. It may contain only `[a-z0-9_]`, must be
  unique, and must exist when a profile refers to it.
- `kind` is one of `payload`, `ksud`, `profile`, `ko_syms`, or `module`.
- `path` is relative to `app/assets/`. It must not contain `..`, an absolute
  path, or a drive letter.
- `sha256` is required when `kind=module`. It is optional for other kinds. If
  present, it must be checked before deploy and use. Also,
  `check_consistency.py` must confirm that every `path` in `assets.json`
  exists, that file names are unique, and that content matches the hash.

### 3.3 Kernel profile `core/S9380ZHSFDZL1.json`

This file holds kernel data only and no exploit data.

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

### 3.4 98260 profile `exploit_98260/S9380ZHSFDZL1.json`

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

### 3.5 99491 profile `exploit_99491/S9380ZHSFDZL1.json`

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

Field notes:

- `profile` must match an existing core `id`.
- `exploit` must equal the folder name of the exploit (`98260` or `99491`).
- `verified` says whether the profile was tested on a real device. If `false`,
  the UI must mark it as not verified.
- Values of `payload`, `ksud`, `profile_asset`, `ko_syms_asset`, and `modules`
  are asset IDs, not paths. The asset `kind` must match the field use.
- `payload_offsets_sha256` (98260 required): the offsets version the payload
  was built for; the canonical hash of the core `release` plus `offsets` and
  `struct`. `scripts/gen_profiles.py --print-payload-offsets-sha <ID>` prints
  it. After an offsets or struct change, update this field and rebuild the
  payload.
- The keys of `ksud` must be the supported 98260 flavors. The keys of
  `modules` must be exactly the flavors in `Managers.FLAVORS` (from
  `managers.json`).
- Different profiles may refer to the same asset ID (for example a shared
  module), but they must not write different paths for it.

## 4. Generated files and runtime flow

C code cannot easily parse JSON, so a script generates C headers and a shell
environment file from the profiles. Runtime code does not parse profiles.

### 4.1 Generated files

Add `scripts/gen_profiles.py`. It reads `index.json`, `assets.json`,
`core/*.json`, `exploit_98260/*.json`, and `exploit_99491/*.json`. It resolves
asset IDs first, then generates:

1. `src/kernel_profile.h`: `cve98260_profiles[]` and the release selection
   function from the core and 98260 profiles. Keep the current header comments
   and struct. 
2. `app/assets/profiles/S9380ZHSFDZL1.env`: a `KEY=VALUE` file for shell. Values
   are file paths resolved from the asset table (names relative to the work
   directory), for example:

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

3. `poc/99491/src/profile_modules.h`: combine the core and 99491 profiles with
   the asset table to make the whitelist table (profile ID, flavor, module file
   name, SHA-256). It replaces the hard-coded `MODULE_SHA256_*` constants.
   `endgame_s26u.c` only looks up this table.

`gen_profiles.py --check` only checks that generated files match the JSON and
does not write. `scripts/check_consistency.py` must call it so profiles and
generated files do not drift.

### 4.2 App startup

1. The App reads `index.json`, `assets.json`, and the profile files (Android
   has a built-in JSON parser).
2. It finds the core profile whose `kernel.release` exactly equals `uname -r`.
   If none matches, it refuses to run, the same as today with one kernel.
3. It finds the exploit profiles with the same `id` as the selected core. If a
   required exploit profile is missing, that exploit is not runnable.
4. The UI shows the core `display_name` and each exploit's `verified` state.
5. `deployNames()` collects asset IDs from the selected core and exploit
   profiles, resolves paths through `assets.json`, and deploys them. It no
   longer hard-codes any `S9380ZHSFDZL1` file name.
6. The App passes the `.env` path or each path to `run.sh` through environment
   variables (for example `CVE_PROFILE_ENV=/.../S9380ZHSFDZL1.env`).

### 4.3 Shell flow

- `run.sh` loads `.env`, uses `$PAYLOAD_98260` for the payload and
  `$KSUD_98260_<FLAVOR>` for the paired `ksud`. It no longer hard-codes
  `pa3q-S9380ZHSFDZL1`.
- `run_99491.sh` uses `$PROFILE_99491`, `$SYMS_99491`, and
  `$MODULE_99491_<FLAVOR>`. It no longer hard-codes `S9380ZHSFDZL1` names.
- `endgame_s26u.c` looks up module hashes in the `profile_modules.h` whitelist
  instead of using `#define MODULE_SHA256_*`.

### 4.4 Build tools

- `scripts/build_ksu.sh module` takes `--profile <id>`. The default release
  comes from the core profile. At the end it prints a module entry for
  `assets.json`, or with `--register` it adds or updates the `module` entry and
  `sha256` in `assets.json`. It no longer edits `endgame_s26u.c`.
- `scripts/build_ksu.sh ksud` takes `--asset-id` for the `assets.json` entry to
  register (or only prints the hash for manual add). The profile `ksud` field
  holds only the asset ID.
- `scripts/update_ko_syms.py` chooses its target file from the 99491 profile's
  `ko_syms_asset`, resolved through `assets.json`.
- `scripts/check_consistency.py` reads profiles and generated files and checks:
  - All paths and hashes in `assets.json`, that every referenced asset ID
    exists, that `kind` matches, and that no asset is unused.
  - Core, 98260, and 99491 profiles are separate. Kernel fields are not in
    exploit files and the reverse.
  - Generated files match the JSON.
  - `s26u_99491` contains every module hash.
  - All current menu, flavor, script syntax, and APK checks still pass.

## 5. Migration steps

Each step can be a separate commit and keeps current App behavior.

1. **Add profiles and the asset table**
   - Add `app/assets/profiles/index.json`, `assets.json`,
     `core/S9380ZHSFDZL1.json`, `exploit_98260/S9380ZHSFDZL1.json`, and
     `exploit_99491/S9380ZHSFDZL1.json` with the current hard-coded values.
   - Do not change code or move existing assets yet.
2. **Add the generator**
   - Add `scripts/gen_profiles.py`. Generate `src/kernel_profile.h` first and
     compare it with the current file, then generate `.env` and
     `profile_modules.h`.
   - Call the generator from `check_consistency.py`.
   - This step uses profiles as the source but does not change the App or
     scripts.
3. **Change the 99491 flow**
   - `endgame_s26u.c` uses the `profile_modules.h` whitelist.
   - `run_99491.sh` reads variables from `.env`.
   - Rebuild `s26u_99491`. Confirm the hash is the same or differs only by build
     time, and the old flow still passes.
4. **Change the 98260 shell**
   - `run.sh` uses `$PAYLOAD_98260` and `$KSUD_98260_*`.
   - When `.env` is absent, refuse with `FAIL=missing_profile_env`; do not
     keep the old hard-coded file-name defaults.
5. **Change the App**
   - Add profile and asset table loading and release selection.
   - `TARGET_KERNEL` comes from the core profile list.
   - `deployNames()` deploys assets by the selected profile's asset IDs.
   - About shows the current profile name and exploit verification states.
   - Change `x_kernel_profile` in AndroidManifest to a list or to a note that
     the App profiles define releases.
6. **Update tools and docs**
   - `build_ksu.sh` and `update_ko_syms.py` use profiles and the asset table.
   - Update `docs/add-manager-version*.md`, `docs/system-update*.md`, README
     and `THIRD_PARTY_NOTICES.md`.
7. **Verify**
   - `gen_profiles.py --check` and `check_consistency.py` pass.
   - Build the APK with the current S9380 profiles. Assets and App behavior
     must match the old version.
   - Test 98260 and 99491 on a real device again.
   - Test with a fake profile that an unsupported kernel is rejected.

## 6. Security and compatibility checks

### 6.1 Profile field validation

`gen_profiles.py` and the App must run the same validation. If any check fails,
reject the whole profile: do not install, deploy, or run.

- JSON format: must be an object, and `schema` must be a supported version
  (currently `1`). Reject unknown or missing required fields. Do not ignore
  them.
- `id`: only `[A-Za-z0-9_]`, with a length limit. Core profile IDs must be
  unique. The `index.json` entry and the core, 98260, and 99491 file names must
  use the same `id`.
- `index.json`: `core` and `exploits.*` must be `.json` files under
  `profiles/`. No absolute paths, `..`, drive letters, or paths outside the
  folder. Exploit keys may only be `98260` and `99491`.
- Separation rule: core files must not contain `payload`, `ksud`, `offsets`,
  `struct`, `modules`, `profile_asset`, or `ko_syms_asset`. Exploit files must
  not contain `kernel`, `device`, `board`, `display_name`, or
  `kernel.release`.
- The `profile` field must name an existing core `id`. The `exploit` field must
  equal the folder name.
- `assets.json`: `assets` must be a non-empty object. Each entry must have a
  valid `kind` and a `path` relative to `app/assets/`. All `path` values must
  be unique, have no `..` or absolute path, and point to an existing file.
  `kind=module` must have `sha256`.
- Asset references: every asset ID used by a profile must exist in
  `assets.json`, and its `kind` must match the field use (`payload`, `ksud`,
  `profile`, `ko_syms`, `module`). An asset that no profile refers to is an
  error, so old assets do not stay around.
- `kernel.release`: not empty, not duplicated, and must match the current
  release style (`6.6.127-android15-8-p51d15ae-abogki...-4k`). It is usable only
  when it exactly equals `uname -r`.
- `verified`: only `true` or `false`. If `false`, it must not show as
  verified.
- All offsets and addresses: valid hex strings (`0x` prefix), with no relaxed
  format.
- `ksud`: every key must be a supported 98260 flavor. Every value must be an
  existing `ksud` asset ID and not empty.
- `payload_offsets_sha256` (98260 required): 64 lowercase hex characters, equal
  to the canonical hash of `release`, `offsets`, and `struct`. Recompute it
  with `scripts/gen_profiles.py --print-payload-offsets-sha <ID>`.
- `offsets` and `struct`: all fields present. Values must not be 0, except the
  trace ID fields, where 0 means probe at runtime.
- `modules`: keys must be exactly the flavors in `Managers.FLAVORS` (from
  `managers.json`), not more and not less. Each value must be a `module` asset
  ID and must be unique.
- All `sha256` values: 64 lowercase hex characters, not empty.
- Profiles may exist and be used only inside the signed APK. Do not accept an
  alternate profile from the user, shell, or an external file.

The App and `gen_profiles.py` must use the same rules. If one side adds a
field, the other side must change too, or `check_consistency.py` must fail.

### 6.2 Module hashes and binary whitelist

- For each `module` entry in `assets.json`, `sha256` must equal the real file
  SHA-256. A mismatch rejects the profile; it is not only a warning.
- `profile_modules.h` contains only module hashes that profiles reference
  through `assets.json`. No extra hash may be hard-coded in C.
- Before loading a module, `endgame_s26u.c` must compute the real module
  SHA-256 and may load only a hash in the current profile whitelist. If the
  whitelist does not contain it, refuse to load and print the rejected hash in
  the error message. Do not guess or skip the check.
- The `s26u_99491` binary must contain every module hash string of the current
  profile. `check_consistency.py` compares each one; a missing hash is an
  error.
- Also check the reverse: an old hash in the binary that is not in a profile
  is not a valid whitelist entry. After regenerating, confirm old hashes are
  removed.
- The 98260 payload and each `ksud` come from profile asset IDs through
  `assets.json`. The files must exist and match the repo content inside the
  APK. If `assets.json` gives them a `sha256`, check it before deploy and use.
  It is best to add hashes for assets other than modules too.
- The `ko-syms` table kernel release must equal the core profile release. It
  must have no duplicate symbols and must cover the undefined symbols of every
  module in the profile.

### 6.3 Do not load unverified kernel data

- Accept only a core profile whose `kernel.release` exactly equals the running
  release. If no profile matches, both the App and `run.sh` refuse to run. Do
  not fall back to the S9380 default.
- If a required exploit profile is missing (for example a core file exists but
  no 99491 file), that exploit is not runnable.
- A profile with `verified=false` is marked not verified. Do not enable it by
  default as verified data. If the App allows unverified profiles to run, it
  must show this clearly and either refuse by default or ask the user first.
- On a missing profile, broken JSON, invalid field, missing asset ID, wrong
  `kind`, missing file, hash mismatch, incomplete `ko-syms`, or whitelist
  mismatch, fail closed: do not load modules, do not reuse old results, and do
  not use offsets or modules from another kernel.
- Shell scripts use only profiles and `.env` that the App deployed to the work
  directory. They must not accept arbitrary paths in `CVE_PROFILE_ENV`,
  `CVE99491_MODULE`, `CVE99491_SYMS`, or `CVE99491_KSUD`, unless the path is
  inside the expected work directory and passes the same hash checks.
- Profiles must not contain executable commands or shell strings. Fields are
  only for table lookup, paths, and whitelists. Never eval them as shell.
- When profile validation fails, the App shows the exact reason (field, asset
  ID, file, or hash). Do not show only a generic failure.

### 6.4 Conditions to confirm old behavior is unchanged

After migration, all of these conditions must hold:

- `src/kernel_profile.h` generated from the current `S9380ZHSFDZL1` core and
  98260 profiles has exactly the same release, struct fields, and offset values
  as the current file.
- Asset lists in `.env` and `profile_modules.h` match the current
  `S9380ZHSFDZL1` payload, `ksud`, 99491 profile, `ko-syms`, and five modules.
  `gen_profiles.py --check` passes.
- All paths resolved from `assets.json` are the current `app/assets/` file
  names, with no changes or duplicates. Existing asset locations and content
  do not change.
- All current 112 checks in `check_consistency.py` pass, extended for the new
  profiles, including menus, flavors, scripts, `ko-syms`, whitelist, APK
  contents, and README hashes.
- The five module SHA-256 values are unchanged and are all in the whitelist.
  `s26u_99491` still contains these five hash strings.
- The current `S9380ZHSFDZL1` 98260 and 99491 profiles both have
  `verified=true`.
- An APK built with the same S9380 profiles keeps the same asset names and
  content as the old version. The app version is now 2.1.1 and the rebuilt
  file is `dist/RootMyGalaxy-S25-v2.1.1.apk`.
- The 98260 and 99491 flows and error codes are unchanged. A wrong kernel is
  still rejected.
- Test 98260 and 99491 again on a real device. Without a device test result,
  docs must not say verified.
- If any condition fails, stop and fix it. Do not skip checks with a
  compatibility exception.

## 7. Risks and notes

- 98260 payload offsets are compiled into C. When adding a kernel, rebuild the
  matching payload. Editing JSON alone is not enough.
- After moving the 99491 whitelist from code to a generated header, confirm the
  binary hash check still runs before module load.
- `.env` is a generated file for shell. Do not edit it by hand, or
  `gen_profiles.py --check` will fail.
- `assets.json` is the only source of paths. If assets move under
  `profiles/<id>/` later, change only the `path` in `assets.json` and run the
  checks. Do not edit profiles.
- This design does not cover the manager version table. That is generated
  from `app/assets/profiles/managers.json` into `Managers.java` and
  `managers.sh`.
