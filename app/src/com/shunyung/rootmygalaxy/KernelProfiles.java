/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — kernel profile loader and validator.
 * Reads app/assets/profiles/*.json from the signed APK, validates them with
 * the same rules as scripts/gen_profiles.py, and resolves asset paths.
 */

package com.shunyung.rootmygalaxy;

import android.content.res.AssetManager;
import android.util.JsonReader;
import android.util.JsonToken;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.Reader;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

final class KernelProfiles {
    // Keep these rule constants in sync with scripts/gen_profiles.py.
    static final int SCHEMA = 1;
    static final Set<String> CORE_FIELDS = Set.of(
            "schema", "id", "display_name", "device", "board", "kernel");
    static final Set<String> KERNEL_FIELDS = Set.of(
            "release", "android", "oneui", "boot_img_sha256");
    static final Set<String> EXPLOIT_98260_FIELDS = Set.of(
            "schema", "profile", "exploit", "verified", "payload",
            "payload_offsets_sha256", "ksud", "offsets", "struct");
    static final Set<String> EXPLOIT_99491_FIELDS = Set.of(
            "schema", "profile", "exploit", "verified", "profile_asset",
            "ko_syms_asset", "modules");
    static final Set<String> OFFSET_FIELDS = Set.of(
            "trace_kmem_alloc", "trace_kmalloc", "trace_mm_page_free",
            "trace_mm_page_alloc", "timer_site", "timer_low21", "task_site",
            "task_low21", "cred_low21", "cred_site", "selinux_state",
            "root_user", "init_user_ns", "init_groups", "init_ucounts");
    static final Set<String> TRACE_FIELDS = Set.of(
            "trace_kmem_alloc", "trace_kmalloc", "trace_mm_page_free",
            "trace_mm_page_alloc");
    static final Set<String> STRUCT_FIELDS = Set.of(
            "cred_size", "cred_uid_offset", "cred_cap_effective_offset",
            "k_itimer_size", "k_itimer_rb_offset", "task_size",
            "task_cred_offset");

    private static final Set<String> ASSET_KINDS =
            Set.of("payload", "ksud", "profile", "ko_syms", "module");
    private static final Set<String> EXPLOITS = Set.of("98260", "99491");
    private static final Set<String> INDEX_FIELDS = Set.of("schema", "profiles");
    private static final Set<String> INDEX_PROFILE_FIELDS =
            Set.of("id", "core", "exploits");
    private static final Set<String> ASSET_ENTRY_FIELDS =
            Set.of("kind", "path", "sha256");
    private static final Pattern ID_RE = Pattern.compile("^[A-Za-z0-9_]{1,64}$");
    private static final Pattern ASSET_ID_RE = Pattern.compile("^[a-z0-9_]{1,128}$");
    private static final Pattern PATH_RE =
            Pattern.compile("^[A-Za-z0-9_][A-Za-z0-9._/-]*$");
    private static final Pattern ENV_VALUE_RE =
            Pattern.compile("^[A-Za-z0-9._/-]*$");
    private static final Pattern HEX_RE = Pattern.compile("^0x[0-9a-f]+$");
    private static final Pattern SHA_RE = Pattern.compile("^[0-9a-f]{64}$");
    private static final Pattern RELEASE_RE = Pattern.compile(
            "^6\\.6\\.\\d+-android15-\\d+-p[0-9a-f]+-abogki[A-Za-z0-9]+-4k$");
    private static final Pattern TEXT_FIELD_RE =
            Pattern.compile("^[^\\x00-\\x1f\\x7f]{1,200}$");
    private static final Pattern INT_RE =
            Pattern.compile("^(0|-?[1-9][0-9]*)$");

    static final class ProfileException extends Exception {
        ProfileException(String message) {
            super(message);
        }
    }

    static final class Asset {
        final String id;
        final String kind;
        final String path;
        final String sha256;

        Asset(String id, String kind, String path, String sha256) {
            this.id = id;
            this.kind = kind;
            this.path = path;
            this.sha256 = sha256;
        }
    }

    static final class CoreProfile {
        String id;
        String displayName;
        String release;
    }

    static final class ExploitProfile {
        boolean verified;
        String payload;
        Map<String, String> ksud = new LinkedHashMap<>();
        String profileAsset;
        String koSymsAsset;
        Map<String, String> modules = new LinkedHashMap<>();
    }

    static final class Profile {
        String id;
        CoreProfile core;
        final Map<String, ExploitProfile> exploits = new LinkedHashMap<>();

        ExploitProfile exploit(String name) {
            return exploits.get(name);
        }
    }

    private static final class JsonNumber {
        final String raw;

        JsonNumber(String raw) {
            this.raw = raw;
        }
    }

    private final AssetManager assetsManager;
    private final Map<String, Asset> assets = new LinkedHashMap<>();
    private final Map<String, Asset> assetsByPath = new LinkedHashMap<>();
    private final List<Profile> profiles = new ArrayList<>();

    private KernelProfiles(AssetManager assetsManager) {
        this.assetsManager = assetsManager;
    }

    static KernelProfiles load(AssetManager assetsManager) throws ProfileException {
        KernelProfiles kp = new KernelProfiles(assetsManager);
        kp.loadAll();
        return kp;
    }

    Profile selectByRelease(String release) {
        if (release == null) {
            return null;
        }
        for (Profile p : profiles) {
            if (p.core.release.equals(release)) {
                return p;
            }
        }
        return null;
    }

    String supportedReleasesText() {
        StringBuilder sb = new StringBuilder();
        for (Profile p : profiles) {
            if (sb.length() > 0) {
                sb.append(", ");
            }
            sb.append(p.core.release);
        }
        return sb.toString();
    }

    String envAssetPath(Profile profile) {
        return "profiles/" + profile.id + ".env";
    }

    List<String> profileAssetPaths(Profile profile, String exploit) throws ProfileException {
        ExploitProfile ep = profile.exploits.get(exploit);
        if (ep == null) {
            throw new ProfileException("profiles/index.json: profile " + profile.id
                    + " has no exploit " + exploit);
        }
        List<String> ids = new ArrayList<>();
        if ("98260".equals(exploit)) {
            ids.add(ep.payload);
            for (String flavor : Managers.FLAVORS) {
                ids.add(ep.ksud.get(flavor));
            }
        } else {
            ids.add(ep.profileAsset);
            ids.add(ep.koSymsAsset);
            for (String flavor : Managers.FLAVORS) {
                ids.add(ep.modules.get(flavor));
            }
        }
        List<String> paths = new ArrayList<>();
        for (String id : ids) {
            Asset a = assets.get(id);
            if (a == null) {
                throw new ProfileException("asset '" + id + "' does not exist");
            }
            paths.add(a.path);
        }
        return paths;
    }

    /** Verify an APK asset against assets.json before deploying it. */
    void verifyAssetHash(String path) throws ProfileException {
        Asset a = assetsByPath.get(path);
        if (a == null || a.sha256 == null) {
            return;
        }
        String actual;
        try (InputStream in = assetsManager.open(path)) {
            actual = sha256(in);
        } catch (IOException e) {
            throw new ProfileException("asset '" + a.id + "': cannot read "
                    + a.path + ": " + e.getMessage());
        }
        if (!a.sha256.equals(actual)) {
            throw new ProfileException("asset '" + a.id + "': sha256 mismatch for "
                    + a.path + " (expected " + a.sha256 + ", actual " + actual + ")");
        }
    }

    // ---------- validation ----------

    private void loadAll() throws ProfileException {
        loadAssets();
        loadIndex();
    }

    private void loadAssets() throws ProfileException {
        String where = "profiles/assets.json";
        Map<String, Object> root = readJsonObject("profiles/assets.json", where);
        requireFields(root, Set.of("schema", "assets"),
                Set.of("schema", "assets"), where);
        requireSchema(root, where);
        Object assetsObj = root.get("assets");
        if (!(assetsObj instanceof Map) || ((Map<?, ?>) assetsObj).isEmpty()) {
            throw new ProfileException(where + ": 'assets' must be a non-empty object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) assetsObj;

        for (Map.Entry<String, Object> e : map.entrySet()) {
            String assetId = e.getKey();
            String awhere = where + ": asset '" + assetId + "'";
            if (!ASSET_ID_RE.matcher(assetId).matches()) {
                throw new ProfileException(where + ": asset ID '" + assetId
                        + "' must match [a-z0-9_]{1,128}");
            }
            Map<String, Object> entry = asObject(e.getValue(), awhere);
            requireFields(entry, ASSET_ENTRY_FIELDS, Set.of("kind", "path"), awhere);
            String kind = requireText(entry, "kind", awhere);
            if (!ASSET_KINDS.contains(kind)) {
                throw new ProfileException(awhere + ": invalid kind '" + kind + "'");
            }
            String path = requireRelPath(entry.get("path"), awhere, "path");
            if (!assetExists(path)) {
                throw new ProfileException(awhere + ": file does not exist: " + path);
            }
            if (assetsByPath.containsKey(path)) {
                throw new ProfileException(awhere + ": path duplicates asset '"
                        + assetsByPath.get(path).id + "': " + path);
            }
            String sha = null;
            if (entry.containsKey("sha256")) {
                sha = requireSha256(entry.get("sha256"), awhere, "sha256");
            } else if ("module".equals(kind)) {
                throw new ProfileException(awhere + ": kind=module requires sha256");
            }
            Asset asset = new Asset(assetId, kind, path, sha);
            assets.put(assetId, asset);
            assetsByPath.put(path, asset);
            if ("module".equals(kind)) {
                String actual;
                try (InputStream in = assetsManager.open(path)) {
                    actual = sha256(in);
                } catch (IOException ex) {
                    throw new ProfileException(awhere + ": cannot read " + path
                            + ": " + ex.getMessage());
                }
                if (!sha.equals(actual)) {
                    throw new ProfileException(awhere + ": sha256 mismatch for "
                            + path + " (expected " + sha + ", actual " + actual + ")");
                }
            }
        }
    }

    private void loadIndex() throws ProfileException {
        String where = "profiles/index.json";
        Map<String, Object> index = readJsonObject("profiles/index.json", where);
        requireFields(index, INDEX_FIELDS, INDEX_FIELDS, where);
        requireSchema(index, where);
        Object listObj = index.get("profiles");
        if (!(listObj instanceof List) || ((List<?>) listObj).isEmpty()) {
            throw new ProfileException(where + ": 'profiles' must be a non-empty array");
        }
        @SuppressWarnings("unchecked")
        List<Object> list = (List<Object>) listObj;
        Set<String> referencedFiles = new LinkedHashSet<>();
        Map<String, String> releaseOwner = new LinkedHashMap<>();
        Set<String> seenIds = new LinkedHashSet<>();

        for (int i = 0; i < list.size(); i++) {
            String ewhere = where + ": profiles[" + i + "]";
            Map<String, Object> entry = asObject(list.get(i), ewhere);
            requireFields(entry, INDEX_PROFILE_FIELDS, INDEX_PROFILE_FIELDS, ewhere);
            String id = requireProfileId(entry.get("id"), ewhere, "id");
            if (!seenIds.add(id)) {
                throw new ProfileException(ewhere + ": duplicate profile id '" + id + "'");
            }
            String coreRel = requireRelPath(entry.get("core"), ewhere, "core");
            if (!coreRel.equals("core/" + id + ".json")) {
                throw new ProfileException(ewhere + ": core path must be 'core/"
                        + id + ".json'");
            }
            Map<String, Object> exploits = asObject(entry.get("exploits"),
                    ewhere + ": exploits");
            for (String key : exploits.keySet()) {
                if (!EXPLOITS.contains(key)) {
                    throw new ProfileException(ewhere + ": unsupported exploit key '"
                            + key + "'");
                }
            }
            Map<String, String> exploitRels = new LinkedHashMap<>();
            for (Map.Entry<String, Object> ee : exploits.entrySet()) {
                String exploit = ee.getKey();
                String rel = requireRelPath(ee.getValue(),
                        ewhere, "exploits." + exploit);
                String expected = "exploit_" + exploit + "/" + id + ".json";
                if (!rel.equals(expected)) {
                    throw new ProfileException(ewhere + ": exploit " + exploit
                            + " path must be '" + expected + "'");
                }
                exploitRels.put(exploit, rel);
            }
            refProfileFile(coreRel, referencedFiles, ewhere);
            for (String rel : exploitRels.values()) {
                refProfileFile(rel, referencedFiles, ewhere);
            }

            CoreProfile core = validateCore(readJsonObject("profiles/" + coreRel,
                    "profiles/" + coreRel), id, "profiles/" + coreRel);
            if (releaseOwner.containsKey(core.release)) {
                throw new ProfileException("profiles/" + coreRel
                        + ": duplicate kernel.release '" + core.release + "'");
            }
            releaseOwner.put(core.release, id);

            Profile profile = new Profile();
            profile.id = id;
            profile.core = core;
            for (Map.Entry<String, String> ee : exploitRels.entrySet()) {
                String exploit = ee.getKey();
                String rel = ee.getValue();
                String iwhere = "profiles/" + rel;
                ExploitProfile ep = validateExploit(readJsonObject(iwhere, iwhere),
                        id, exploit, iwhere, core.release);
                profile.exploits.put(exploit, ep);
                if ("98260".equals(exploit)) {
                    refAsset(ep.payload, "payload", iwhere + ": payload");
                    for (String flavor : Managers.FLAVORS) {
                        refAsset(ep.ksud.get(flavor), "ksud",
                                iwhere + ": ksud." + flavor);
                    }
                } else {
                    refAsset(ep.profileAsset, "profile",
                            iwhere + ": profile_asset");
                    refAsset(ep.koSymsAsset, "ko_syms",
                            iwhere + ": ko_syms_asset");
                    for (String flavor : Managers.FLAVORS) {
                        refAsset(ep.modules.get(flavor), "module",
                                iwhere + ": modules." + flavor);
                    }
                    checkAssetRelease(ep.profileAsset, core.release, iwhere,
                            "profile_asset");
                    checkAssetRelease(ep.koSymsAsset, core.release, iwhere,
                            "ko_syms_asset");
                }
            }
            String envPath = "profiles/" + id + ".env";
            String envText;
            try (InputStream in = assetsManager.open(envPath)) {
                envText = readAll(in);
            } catch (IOException ex) {
                throw new ProfileException("profiles/" + id + ".env: missing generated env file");
            }
            validateEnv(profile, envText);
            profiles.add(profile);
        }

        List<String> unused = new ArrayList<>();
        for (String id : assets.keySet()) {
            if (!referencedAssetKinds.containsKey(id)) {
                unused.add(id);
            }
        }
        if (!unused.isEmpty()) {
            throw new ProfileException("profiles/assets.json: unused asset(s): "
                    + String.join(", ", unused));
        }
    }

    private void refProfileFile(String rel, Set<String> referenced, String where)
            throws ProfileException {
        if (!referenced.add(rel)) {
            throw new ProfileException(where + ": profile file referenced twice: " + rel);
        }
        if (!assetExists("profiles/" + rel)) {
            throw new ProfileException(where + ": missing profile file: profiles/" + rel);
        }
    }

    private final Map<String, String> referencedAssetKinds = new LinkedHashMap<>();

    private void refAsset(String assetId, String kind, String where)
            throws ProfileException {
        Asset a = assets.get(assetId);
        if (a == null) {
            throw new ProfileException(where + ": unknown asset ID '" + assetId + "'");
        }
        if (!a.kind.equals(kind)) {
            throw new ProfileException(where + ": asset '" + assetId
                    + "' has kind '" + a.kind + "', expected '" + kind + "'");
        }
        String old = referencedAssetKinds.get(assetId);
        if (old != null && !old.equals(kind)) {
            throw new ProfileException(where + ": asset '" + assetId
                    + "' is used as both '" + old + "' and '" + kind + "'");
        }
        referencedAssetKinds.put(assetId, kind);
    }

    private CoreProfile validateCore(Map<String, Object> data, String profileId,
                                     String where) throws ProfileException {
        requireFields(data, CORE_FIELDS, CORE_FIELDS, where);
        requireSchema(data, where);
        if (!requireProfileId(data.get("id"), where, "id").equals(profileId)) {
            throw new ProfileException(where + ": id does not match index id '"
                    + profileId + "'");
        }
        CoreProfile core = new CoreProfile();
        core.id = profileId;
        core.displayName = requireText(data, "display_name", where);
        requireText(data, "device", where);
        requireText(data, "board", where);
        Map<String, Object> kernel = asObject(data.get("kernel"), where + ": kernel");
        String kwhere = where + ": kernel";
        requireFields(kernel, KERNEL_FIELDS, KERNEL_FIELDS, kwhere);
        String release = requireText(kernel, "release", kwhere);
        if (!RELEASE_RE.matcher(release).matches()) {
            throw new ProfileException(kwhere + ": field 'release' has an invalid format");
        }
        core.release = release;
        if (requireInt(kernel.get("android"), kwhere, "android") <= 0) {
            throw new ProfileException(kwhere
                    + ": field 'android' must be a positive integer");
        }
        requireText(kernel, "oneui", kwhere);
        requireSha256(kernel.get("boot_img_sha256"), kwhere, "boot_img_sha256");
        return core;
    }

    private ExploitProfile validateExploit(Map<String, Object> data, String profileId,
                                           String exploit, String where,
                                           String coreRelease)
            throws ProfileException {
        Set<String> fields = "98260".equals(exploit)
                ? EXPLOIT_98260_FIELDS : EXPLOIT_99491_FIELDS;
        requireFields(data, fields, fields, where);
        requireSchema(data, where);
        if (!profileId.equals(data.get("profile"))) {
            throw new ProfileException(where + ": 'profile' must equal core id '"
                    + profileId + "'");
        }
        if (!exploit.equals(data.get("exploit"))) {
            throw new ProfileException(where + ": 'exploit' must equal '" + exploit + "'");
        }
        Object verified = data.get("verified");
        if (!(verified instanceof Boolean)) {
            throw new ProfileException(where + ": field 'verified' must be true or false");
        }
        ExploitProfile ep = new ExploitProfile();
        ep.verified = (Boolean) verified;
        if ("98260".equals(exploit)) {
            ep.payload = requireAssetId(data.get("payload"), where, "payload");
            requireSha256(data.get("payload_offsets_sha256"), where,
                    "payload_offsets_sha256");
            Map<String, Object> ksud = asObject(data.get("ksud"), where + ": ksud");
            String kwhere = where + ": ksud";
            requireFields(ksud, Set.of(Managers.FLAVORS), Set.of(Managers.FLAVORS), kwhere);
            Set<String> seen = new LinkedHashSet<>();
            for (String flavor : Managers.FLAVORS) {
                String id = requireAssetId(ksud.get(flavor), kwhere, flavor);
                if (!seen.add(id)) {
                    throw new ProfileException(kwhere
                            + ": ksud asset IDs must be unique");
                }
                ep.ksud.put(flavor, id);
            }
            validateOffsetsStruct(data, where);
        } else {
            ep.profileAsset = requireAssetId(data.get("profile_asset"), where,
                    "profile_asset");
            ep.koSymsAsset = requireAssetId(data.get("ko_syms_asset"), where,
                    "ko_syms_asset");
            Map<String, Object> modules = asObject(data.get("modules"),
                    where + ": modules");
            String mwhere = where + ": modules";
            requireFields(modules, Set.of(Managers.FLAVORS), Set.of(Managers.FLAVORS),
                    mwhere);
            Set<String> seen = new LinkedHashSet<>();
            for (String flavor : Managers.FLAVORS) {
                String id = requireAssetId(modules.get(flavor), mwhere, flavor);
                if (!seen.add(id)) {
                    throw new ProfileException(mwhere
                            + ": module asset IDs must be unique");
                }
                ep.modules.put(flavor, id);
            }
        }
        return ep;
    }

    private void validateOffsetsStruct(Map<String, Object> data, String where)
            throws ProfileException {
        Map<String, Object> offsets = asObject(data.get("offsets"), where + ": offsets");
        String owhere = where + ": offsets";
        requireFields(offsets, OFFSET_FIELDS, OFFSET_FIELDS, owhere);
        for (String field : OFFSET_FIELDS) {
            validateHex(offsets.get(field), owhere, field,
                    TRACE_FIELDS.contains(field));
        }
        Map<String, Object> struct = asObject(data.get("struct"), where + ": struct");
        String swhere = where + ": struct";
        requireFields(struct, STRUCT_FIELDS, STRUCT_FIELDS, swhere);
        for (String field : STRUCT_FIELDS) {
            validateHex(struct.get(field), swhere, field, false);
        }
    }

    private void validateHex(Object value, String where, String field,
                             boolean allowZeroInt) throws ProfileException {
        if (allowZeroInt && value instanceof JsonNumber) {
            JsonNumber n = (JsonNumber) value;
            if (INT_RE.matcher(n.raw).matches() && n.raw.equals("0")) {
                return;
            }
        }
        if (!(value instanceof String) || !HEX_RE.matcher((String) value).matches()) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be a 0x-prefixed lowercase hex string");
        }
        if (!allowZeroInt
                && new BigInteger(((String) value).substring(2), 16).signum() == 0) {
            throw new ProfileException(where + ": field '" + field
                    + "' must not be 0");
        }
    }

    private void checkAssetRelease(String assetId, String release, String where,
                                   String field) throws ProfileException {
        Asset a = assets.get(assetId);
        String text;
        try (InputStream in = assetsManager.open(a.path)) {
            text = readAll(in);
        } catch (IOException ex) {
            throw new ProfileException(where + ": " + field + ": cannot read "
                    + a.path + ": " + ex.getMessage());
        }
        String found = null;
        if ("profile".equals(a.kind)) {
            for (String line : text.split("\n")) {
                if (line.startsWith("release=")) {
                    found = line.substring("release=".length()).trim();
                    break;
                }
            }
            if (found == null) {
                throw new ProfileException(where + ": profile_asset: missing release= line");
            }
        } else {
            for (String line : text.split("\n")) {
                String s = line.trim();
                if (s.startsWith("#")) {
                    String rest = s.substring(1).trim();
                    if (rest.startsWith("kernel_release:")) {
                        String[] parts = rest.substring("kernel_release:".length())
                                .trim().split("\\s+");
                        if (parts.length > 0) {
                            found = parts[0];
                        }
                        break;
                    }
                }
            }
            if (found == null) {
                throw new ProfileException(where
                        + ": ko_syms_asset: missing '# kernel_release:' header");
            }
        }
        if (!found.equals(release)) {
            throw new ProfileException(where + ": " + field + " release '" + found
                    + "' != core release '" + release + "'");
        }
    }

    private void validateEnv(Profile profile, String text) throws ProfileException {
        Map<String, String> actual = new LinkedHashMap<>();
        int lineNo = 0;
        for (String line : text.split("\n")) {
            lineNo++;
            if (line.endsWith("\r")) {
                line = line.substring(0, line.length() - 1);
            }
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            int eq = line.indexOf('=');
            if (eq <= 0) {
                throw new ProfileException("profiles/" + profile.id + ".env: bad line "
                        + lineNo);
            }
            String key = line.substring(0, eq);
            String value = line.substring(eq + 1);
            if (actual.containsKey(key)) {
                throw new ProfileException("profiles/" + profile.id
                        + ".env: duplicate key '" + key + "'");
            }
            if (!key.matches("^[A-Z0-9_]+$")) {
                throw new ProfileException("profiles/" + profile.id
                        + ".env: bad key '" + key + "'");
            }
            if (!ENV_VALUE_RE.matcher(value).matches()) {
                throw new ProfileException("profiles/" + profile.id
                        + ".env: bad value for '" + key + "'");
            }
            if (value.isEmpty() && !key.endsWith("_SHA256")) {
                throw new ProfileException("profiles/" + profile.id
                        + ".env: empty value for '" + key + "'");
            }
            actual.put(key, value);
        }
        Map<String, String> expected = expectedEnv(profile);
        if (!expected.equals(actual)) {
            for (Map.Entry<String, String> e : expected.entrySet()) {
                String got = actual.get(e.getKey());
                if (got == null) {
                    throw new ProfileException("profiles/" + profile.id
                            + ".env: missing key '" + e.getKey() + "'");
                }
                if (!got.equals(e.getValue())) {
                    throw new ProfileException("profiles/" + profile.id
                            + ".env: key '" + e.getKey() + "' does not match profile");
                }
            }
            for (String key : actual.keySet()) {
                if (!expected.containsKey(key)) {
                    throw new ProfileException("profiles/" + profile.id
                            + ".env: unknown key '" + key + "'");
                }
            }
            throw new ProfileException("profiles/" + profile.id
                    + ".env: does not match profile");
        }
    }

    private Map<String, String> expectedEnv(Profile profile) {
        Map<String, String> m = new LinkedHashMap<>();
        m.put("PROFILE_ID", profile.id);
        m.put("KERNEL_RELEASE", profile.core.release);
        ExploitProfile e98 = profile.exploit("98260");
        ExploitProfile e99 = profile.exploit("99491");
        m.put("VERIFIED_98260",
                e98 != null && e98.verified ? "1" : "0");
        m.put("VERIFIED_99491",
                e99 != null && e99.verified ? "1" : "0");
        if (e98 != null) {
            putEnvAsset(m, "PAYLOAD_98260", e98.payload);
            for (String flavor : Managers.FLAVORS) {
                putEnvAsset(m, "KSUD_98260_" + flavor.toUpperCase(), e98.ksud.get(flavor));
            }
        }
        if (e99 != null) {
            putEnvAsset(m, "PROFILE_99491", e99.profileAsset);
            putEnvAsset(m, "SYMS_99491", e99.koSymsAsset);
            for (String flavor : Managers.FLAVORS) {
                putEnvAsset(m, "MODULE_99491_" + flavor.toUpperCase(),
                        e99.modules.get(flavor));
            }
        }
        return m;
    }

    private void putEnvAsset(Map<String, String> m, String key, String assetId) {
        Asset a = assets.get(assetId);
        m.put(key, a.path);
        if (a.sha256 != null) {
            m.put(key + "_SHA256", a.sha256);
        }
    }

    // ---------- JSON helpers ----------

    private boolean assetExists(String path) {
        try (InputStream in = assetsManager.open(path)) {
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0) {
            out.write(buf, 0, n);
        }
        return new String(out.toByteArray(), StandardCharsets.UTF_8);
    }

    private String sha256(InputStream in) throws IOException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) {
                md.update(buf, 0, n);
            }
            StringBuilder sb = new StringBuilder();
            for (byte b : md.digest()) {
                sb.append(String.format("%02x", b & 0xff));
            }
            return sb.toString();
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IOException("SHA-256 unavailable", e);
        }
    }

    private Map<String, Object> readJsonObject(String assetPath, String where)
            throws ProfileException {
        Object value;
        try (InputStream in = assetsManager.open(assetPath);
             Reader reader = new InputStreamReader(in, StandardCharsets.UTF_8)) {
            JsonReader jr = new JsonReader(reader);
            jr.setLenient(false);
            value = readJsonValue(jr, where);
            if (jr.peek() != JsonToken.END_DOCUMENT) {
                throw new ProfileException(where + ": trailing data after JSON value");
            }
        } catch (ProfileException e) {
            throw e;
        } catch (Exception e) {
            throw new ProfileException(where + ": invalid JSON: " + e.getMessage());
        }
        if (!(value instanceof Map)) {
            throw new ProfileException(where + ": top-level value must be an object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) value;
        return map;
    }

    private Object readJsonValue(JsonReader r, String where)
            throws IOException, ProfileException {
        JsonToken token = r.peek();
        switch (token) {
            case BEGIN_OBJECT: {
                Map<String, Object> map = new LinkedHashMap<>();
                r.beginObject();
                while (r.hasNext()) {
                    String name = r.nextName();
                    if (map.containsKey(name)) {
                        throw new ProfileException(where + ": duplicate key '"
                                + name + "'");
                    }
                    map.put(name, readJsonValue(r, where));
                }
                r.endObject();
                return map;
            }
            case BEGIN_ARRAY: {
                List<Object> list = new ArrayList<>();
                r.beginArray();
                while (r.hasNext()) {
                    list.add(readJsonValue(r, where));
                }
                r.endArray();
                return list;
            }
            case STRING:
                return r.nextString();
            case NUMBER:
                return new JsonNumber(r.nextString());
            case BOOLEAN:
                return r.nextBoolean();
            case NULL:
                r.nextNull();
                return null;
            default:
                throw new ProfileException(where + ": unexpected JSON token " + token);
        }
    }

    private Map<String, Object> asObject(Object value, String where)
            throws ProfileException {
        if (!(value instanceof Map)) {
            throw new ProfileException(where + ": must be an object");
        }
        @SuppressWarnings("unchecked")
        Map<String, Object> map = (Map<String, Object>) value;
        return map;
    }

    private void requireFields(Map<String, Object> obj, Set<String> allowed,
                               Set<String> required, String where)
            throws ProfileException {
        for (String field : required) {
            if (!obj.containsKey(field)) {
                throw new ProfileException(where + ": missing field '" + field + "'");
            }
        }
        for (String key : obj.keySet()) {
            if (!allowed.contains(key)) {
                throw new ProfileException(where + ": unknown field '" + key + "'");
            }
        }
    }

    private void requireSchema(Map<String, Object> obj, String where)
            throws ProfileException {
        Object v = obj.get("schema");
        if (!(v instanceof JsonNumber) || !INT_RE.matcher(((JsonNumber) v).raw).matches()
                || !((JsonNumber) v).raw.equals(String.valueOf(SCHEMA))) {
            throw new ProfileException(where + ": unsupported or missing schema "
                    + "(expected " + SCHEMA + ")");
        }
    }

    private String requireText(Map<String, Object> obj, String field, String where)
            throws ProfileException {
        return requireTextValue(obj.get(field), where, field);
    }

    private String requireTextValue(Object value, String where, String field)
            throws ProfileException {
        if (!(value instanceof String) || ((String) value).isEmpty()) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be a non-empty string");
        }
        String s = (String) value;
        if (!TEXT_FIELD_RE.matcher(s).matches()) {
            throw new ProfileException(where + ": field '" + field
                    + "' has invalid characters or is too long");
        }
        return s;
    }

    private long requireInt(Object value, String where, String field)
            throws ProfileException {
        if (!(value instanceof JsonNumber)) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be an integer");
        }
        String raw = ((JsonNumber) value).raw;
        if (!INT_RE.matcher(raw).matches()) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be an integer");
        }
        try {
            return Long.parseLong(raw);
        } catch (NumberFormatException e) {
            throw new ProfileException(where + ": field '" + field
                    + "' is out of range");
        }
    }

    private String requireProfileId(Object value, String where, String field)
            throws ProfileException {
        if (!(value instanceof String) || !ID_RE.matcher((String) value).matches()) {
            throw new ProfileException(where + ": field '" + field
                    + "' must match [A-Za-z0-9_]{1,64}");
        }
        return (String) value;
    }

    private String requireAssetId(Object value, String where, String field)
            throws ProfileException {
        if (!(value instanceof String) || !ASSET_ID_RE.matcher((String) value).matches()) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be an asset ID matching [a-z0-9_]{1,128}");
        }
        return (String) value;
    }

    private String requireSha256(Object value, String where, String field)
            throws ProfileException {
        if (!(value instanceof String) || !SHA_RE.matcher((String) value).matches()) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be 64 lowercase hex characters");
        }
        return (String) value;
    }

    private String requireRelPath(Object value, String where, String field)
            throws ProfileException {
        if (!(value instanceof String) || ((String) value).isEmpty()) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be a non-empty path");
        }
        String s = (String) value;
        if (s.startsWith("/") || s.contains("\\") || s.matches("^[A-Za-z]:.*")) {
            throw new ProfileException(where + ": field '" + field
                    + "' must be a relative path without a drive letter");
        }
        if (!PATH_RE.matcher(s).matches()) {
            throw new ProfileException(where + ": field '" + field
                    + "' has an invalid path");
        }
        for (String part : s.split("/", -1)) {
            if (part.isEmpty() || part.equals(".") || part.equals("..")) {
                throw new ProfileException(where + ": field '" + field
                        + "' must not contain '.', '..' or empty path parts");
            }
        }
        return s;
    }
}
