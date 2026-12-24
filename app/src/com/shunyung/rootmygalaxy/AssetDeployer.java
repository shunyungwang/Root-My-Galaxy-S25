/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Deploys app assets and libmagicroot.so to /data/local/tmp/cve98260 in one tar stream.
 */

package com.shunyung.rootmygalaxy;

import android.content.Context;
import com.shunyung.rootmygalaxy.s25.R;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.TreeSet;

final class AssetDeployer {
    static final String WORK = "/data/local/tmp/cve98260";
    static final String[] BASE_ASSETS = {
            "magicroot", "run.sh", "profile_env.sh", "managers.sh", "shell_common.sh",
            "clean.sh", "root_stage.sh", "boot-info.txt"
    };

    private static final int MODE_SCRIPT = 0755;
    private static final int MODE_FILE = 0644;
    private static final int SHELL_UID = 2000;
    private static final int SHELL_GID = 2000;

    private AssetDeployer() {
    }

    static String[] deployNames(KernelProfiles profiles,
                                KernelProfiles.Profile activeProfile,
                                String mode) throws Exception {
        if (profiles == null || activeProfile == null)
            throw new IllegalStateException("No matching kernel profile");
        if (activeProfile.exploit(mode) == null)
            throw new IllegalStateException("profile " + activeProfile.id
                    + " has no exploit " + mode);
        ArrayList<String> names = new ArrayList<>();
        for (String n : BASE_ASSETS)
            names.add(n);
        if ("99491".equals(mode)) {
            names.add("run_99491.sh");
            names.add("s26u_99491");
        }
        names.add(profiles.envAssetPath(activeProfile));
        names.addAll(profiles.profileAssetPaths(activeProfile, mode));
        Collections.sort(names);
        return names.toArray(new String[0]);
    }

    /** Deploys every asset plus libmagicroot.so through one tar pipe, then verifies. */
    static void deploy(Context context, KernelProfiles profiles,
                       KernelProfiles.Profile activeProfile, String mode) throws Exception {
        JobController.log(Strings.get(context, R.string.deploying_assets, WORK));
        String[] names = deployNames(profiles, activeProfile, mode);
        for (String name : names)
            profiles.verifyAssetHash(name);
        File so = nativeSo(context);

        Map<String, EntryMeta> expected = new LinkedHashMap<>();
        TreeSet<String> dirs = new TreeSet<>();
        for (String name : names) {
            expected.put(name, new EntryMeta(assetMode(name)));
            addParentDirs(dirs, name);
        }
        expected.put("libmagicroot.so", new EntryMeta(MODE_SCRIPT));
        addParentDirs(dirs, "libmagicroot.so");

        StringBuilder cmd = new StringBuilder("mkdir -p ")
                .append(ShizukuShell.shellQuote(WORK))
                .append(" && cd ").append(ShizukuShell.shellQuote(WORK));
        if (!dirs.isEmpty()) {
            cmd.append(" && mkdir -p");
            for (String dir : dirs)
                cmd.append(' ').append(ShizukuShell.shellQuote(dir));
        }
        cmd.append(" && tar xf - 2>&1");
        Process p = ShizukuShell.shellProcess(cmd.toString());
        try {
            try (OutputStream out = p.getOutputStream()) {
                long mtime = System.currentTimeMillis() / 1000L;
                for (String name : names) {
                    EntryMeta meta = expected.get(name);
                    byte[] data = readAsset(context, name);
                    meta.size = data.length;
                    writeTarEntry(out, name, meta.mode, data, mtime);
                }
                EntryMeta soMeta = expected.get("libmagicroot.so");
                byte[] soData = readFile(so);
                soMeta.size = soData.length;
                writeTarEntry(out, "libmagicroot.so", soMeta.mode, soData, mtime);
                out.write(new byte[1024]);
                out.flush();
            }
        } catch (Throwable e) {
            try {
                p.destroy();
            } catch (Throwable ignored) {
            }
            throw e;
        }
        String outText = readAll(p.getInputStream());
        int rc = p.waitFor();
        if (rc != 0)
            throw new IllegalStateException("tar deploy failed rc=" + rc
                    + (outText.trim().isEmpty() ? "" : ": " + outText.trim()));

        verify(expected);
        JobController.log(Strings.get(context, R.string.deploy_complete));
    }

    private static void writeTarEntry(OutputStream out, String name, int mode,
                                      byte[] data, long mtime) throws IOException {
        writeTarHeader(out, name, mode, data.length, mtime);
        out.write(data);
        int pad = (512 - (data.length % 512)) % 512;
        out.write(new byte[pad]);
    }

    /** Native library path that the shell should load, or the deployed fallback. */
    static String magicSoPath(Context context) {
        File f = nativeSoFile(context);
        return f != null && f.isFile() ? f.getAbsolutePath() : WORK + "/libmagicroot.so";
    }

    private static File nativeSo(Context context) {
        File so = nativeSoFile(context);
        if (so == null)
            throw new IllegalStateException(
                    "nativeLibraryDir unavailable; cannot deploy libmagicroot.so");
        if (!so.isFile())
            throw new IllegalStateException("Missing " + so + " — reinstall the APK and retry");
        return so;
    }

    private static File nativeSoFile(Context context) {
        String dir = context.getApplicationInfo().nativeLibraryDir;
        if (dir == null || dir.isEmpty())
            return null;
        return new File(dir, "libmagicroot.so");
    }

    private static final class EntryMeta {
        final int mode;
        long size = -1;

        EntryMeta(int mode) {
            this.mode = mode;
        }
    }

    private static boolean isScript(String name) {
        return name.endsWith(".sh");
    }

    private static boolean isText(String name) {
        return isScript(name) || name.endsWith(".txt") || name.endsWith(".md")
                || name.endsWith(".env") || name.endsWith(".json");
    }

    private static int assetMode(String name) {
        return isScript(name) ? MODE_SCRIPT : MODE_FILE;
    }

    private static void addParentDirs(TreeSet<String> dirs, String name) {
        int slash = name.lastIndexOf('/');
        if (slash > 0)
            dirs.add(name.substring(0, slash));
    }

    private static byte[] readAsset(Context context, String name) throws IOException {
        try (InputStream in = context.getAssets().open(name)) {
            byte[] raw = readAllBytes(in);
            return isText(name) ? normalizeLf(raw) : raw;
        }
    }

    private static byte[] readFile(File file) throws IOException {
        try (InputStream in = new FileInputStream(file)) {
            return readAllBytes(in);
        }
    }

    private static byte[] readAllBytes(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[65536];
        int n;
        while ((n = in.read(buf)) > 0)
            bos.write(buf, 0, n);
        return bos.toByteArray();
    }

    private static String readAll(InputStream in) throws IOException {
        return new String(readAllBytes(in), StandardCharsets.UTF_8);
    }

    /** Strip CR from CRLF line endings so scripts run on Android sh. */
    private static byte[] normalizeLf(byte[] in) {
        ByteArrayOutputStream out = new ByteArrayOutputStream(in.length);
        for (int i = 0; i < in.length; i++) {
            byte b = in[i];
            if (b == '\r' && i + 1 < in.length && in[i + 1] == '\n')
                continue;
            out.write(b);
        }
        return out.toByteArray();
    }

    private static void writeTarHeader(OutputStream out, String name, int mode,
                                       long size, long mtime) throws IOException {
        byte[] nameBytes = name.getBytes(StandardCharsets.US_ASCII);
        if (nameBytes.length > 100)
            throw new IllegalStateException("asset name too long for tar: " + name);
        byte[] header = new byte[512];
        System.arraycopy(nameBytes, 0, header, 0, nameBytes.length);
        putOctal(header, 100, 8, mode);
        putOctal(header, 108, 8, SHELL_UID);
        putOctal(header, 116, 8, SHELL_GID);
        putOctal(header, 124, 12, size);
        putOctal(header, 136, 12, mtime);
        for (int i = 148; i < 156; i++)
            header[i] = ' ';
        header[156] = '0';
        System.arraycopy("ustar\0".getBytes(StandardCharsets.US_ASCII), 0, header, 257, 6);
        header[263] = '0';
        header[264] = '0';
        int sum = 0;
        for (byte b : header)
            sum += b & 0xff;
        putChecksum(header, sum);
        out.write(header);
    }

    private static void putOctal(byte[] header, int offset, int length, long value) {
        String octal = Long.toOctalString(value);
        int digits = length - 1;
        if (octal.length() > digits)
            throw new IllegalArgumentException("tar number too large");
        StringBuilder sb = new StringBuilder();
        for (int i = octal.length(); i < digits; i++)
            sb.append('0');
        sb.append(octal);
        byte[] bytes = sb.toString().getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(bytes, 0, header, offset, digits);
        header[offset + digits] = 0;
    }

    private static void putChecksum(byte[] header, int sum) {
        String octal = Integer.toOctalString(sum);
        StringBuilder sb = new StringBuilder();
        for (int i = octal.length(); i < 6; i++)
            sb.append('0');
        sb.append(octal);
        byte[] bytes = sb.toString().getBytes(StandardCharsets.US_ASCII);
        System.arraycopy(bytes, 0, header, 148, 6);
        header[154] = 0;
        header[155] = ' ';
    }

    private static void verify(Map<String, EntryMeta> expected) throws Exception {
        StringBuilder cmd = new StringBuilder("cd ")
                .append(ShizukuShell.shellQuote(WORK)).append(" && ");
        StringBuilder scripts = new StringBuilder();
        StringBuilder files = new StringBuilder();
        for (Map.Entry<String, EntryMeta> item : expected.entrySet()) {
            StringBuilder target = item.getValue().mode == MODE_SCRIPT ? scripts : files;
            if (target.length() > 0)
                target.append(' ');
            target.append(ShizukuShell.shellQuote(item.getKey()));
        }
        if (scripts.length() > 0)
            cmd.append("chmod 755 ").append(scripts).append(" && ");
        if (files.length() > 0)
            cmd.append("chmod 644 ").append(files).append(" && ");
        cmd.append("stat -c '%n %s %a'");
        for (String name : expected.keySet())
            cmd.append(' ').append(ShizukuShell.shellQuote(name));
        String out = ShizukuShell.shell(cmd.toString());

        int seen = 0;
        for (String line : out.split("\n")) {
            String s = line.trim();
            if (s.isEmpty())
                continue;
            int sp1 = s.indexOf(' ');
            int sp2 = sp1 < 0 ? -1 : s.indexOf(' ', sp1 + 1);
            if (sp1 < 0 || sp2 < 0)
                throw new IllegalStateException("unexpected stat output: " + s);
            String name = s.substring(0, sp1);
            EntryMeta e = expected.get(name);
            if (e == null)
                continue;
            long size;
            int mode;
            try {
                size = Long.parseLong(s.substring(sp1 + 1, sp2));
                mode = Integer.parseInt(s.substring(sp2 + 1), 8);
            } catch (NumberFormatException ex) {
                throw new IllegalStateException("unexpected stat output: " + s);
            }
            if (size != e.size)
                throw new IllegalStateException(name + " write incomplete written="
                        + size + " expected=" + e.size);
            if (mode != e.mode)
                throw new IllegalStateException(name + " mode="
                        + Integer.toOctalString(mode) + " expected="
                        + Integer.toOctalString(e.mode));
            seen++;
        }
        if (seen != expected.size())
            throw new IllegalStateException("deploy verification saw " + seen
                    + " of " + expected.size() + " files");
    }
}
