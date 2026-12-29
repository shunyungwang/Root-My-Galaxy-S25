/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Redacted failure diagnostics: kernel, manager, module and SELinux state plus log tails.
 */

package com.shunyung.rootmygalaxy;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

final class Diagnostics {
    private static final int UI_TAIL_LINES = 120;
    private static final int RAW_TAIL_LINES = 60;
    static final String[][] RAW_LOGS = {
            {"run.log", AssetDeployer.WORK + "/run.log"},
            {"life-worker.log", AssetDeployer.WORK + "/life-worker.log"},
            {"payload.log", AssetDeployer.WORK + "/payload.log"},
            {"receipt.log", AssetDeployer.WORK + "/receipt.log"},
            {"root_stage.log", AssetDeployer.WORK + "/root_stage.log"},
            {"result.env", AssetDeployer.WORK + "/result.env"},
            {"umh-action.log", "/data/local/tmp/w/umh-action.log"}
    };

    private Diagnostics() {
    }

    static String build(Context context, List<String> uiLog) {
        StringBuilder out = new StringBuilder();
        out.append("Root My Galaxy diagnostics\n");
        out.append("generated_at=").append(
                new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
                        .format(new Date())).append('\n');
        out.append("app_version=").append(AppVersion.NAME).append('\n');
        out.append("device=").append(Build.MANUFACTURER).append(' ')
                .append(Build.MODEL).append(" android=").append(Build.VERSION.RELEASE)
                .append(" sdk=").append(Build.VERSION.SDK_INT).append('\n');

        String kernel = shellState("uname -r");
        if (kernel.startsWith("unavailable")) {
            kernel = System.getProperty("os.version", "?");
        }
        out.append("kernel_release=").append(kernel.replace('\n', ' ').trim()).append('\n');
        out.append("selinux=").append(shellState("getenforce").replace('\n', ' ').trim())
                .append('\n');

        out.append("last_result:\n");
        RunHistory.LastResult last = RunHistory.lastResult(context);
        if (last == null) {
            out.append("  none\n");
        } else {
            out.append("  status=").append(last.status).append('\n');
            out.append("  exploit=").append(last.exploit).append('\n');
            out.append("  manager=").append(last.manager).append('\n');
            out.append("  rc=").append(last.rc).append('\n');
            out.append("  time=").append(
                    new SimpleDateFormat("yyyy-MM-dd HH:mm:ss", Locale.US)
                            .format(new Date(last.time))).append('\n');
            if (!last.message.isEmpty()) {
                out.append("  message=").append(last.message).append('\n');
            }
        }

        out.append("managers:\n");
        appendManagers(context, out);

        out.append("module_status:\n");
        String modules = shellState(
                "grep -E '^(kernelsu|ksu)' /proc/modules 2>/dev/null || echo none");
        if (modules.startsWith("unavailable")) {
            out.append("  ").append(modules.trim()).append('\n');
        } else if ("none".equals(modules.trim())) {
            out.append("  kernelsu not loaded\n");
        } else {
            out.append(indent(modules, "  "));
        }

        out.append("app_receipt:\n");
        try {
            File rf = new File(context.getFilesDir(), "root.receipt");
            if (!rf.isFile()) {
                File edir = context.getExternalFilesDir(null);
                rf = edir == null ? null : new File(edir, "root.receipt");
            }
            if (rf == null || !rf.isFile()) {
                out.append("  missing\n");
            } else {
                String txt = new String(Files.readAllBytes(rf.toPath()),
                        StandardCharsets.UTF_8)
                        .replace('\n', ' ').replace('\r', ' ').trim();
                if (txt.length() > 200)
                    txt = txt.substring(0, 200);
                out.append("  ").append(txt).append('\n');
            }
        } catch (Throwable e) {
            out.append("  unavailable (").append(e).append(")\n");
        }

        out.append("endgame_log_tail:\n");
        try {
            File ef = new File(context.getFilesDir(), "root.endgame.log");
            if (!ef.isFile()) {
                out.append("  missing\n");
            } else {
                String txt = new String(Files.readAllBytes(ef.toPath()),
                        StandardCharsets.UTF_8);
                out.append(indent(tail(txt, RAW_TAIL_LINES), "  "));
            }
        } catch (Throwable e) {
            out.append("  unavailable (").append(e).append(")\n");
        }

        out.append("app_log_tail:\n");
        out.append(indent(tail(joinLines(uiLog), UI_TAIL_LINES), "  "));

        for (String[] log : RAW_LOGS) {
            appendRawTail(out, log[0], log[1]);
        }
        return out.toString();
    }

    private static void appendManagers(Context context, StringBuilder out) {
        PackageManager pm = context.getPackageManager();
        boolean found = false;
        for (String flavor : Managers.FLAVORS) {
            for (String pkg : Managers.packagesOf(flavor)) {
                try {
                    PackageInfo pi = pm.getPackageInfo(pkg, 0);
                    String versionName = pi.versionName == null ? "" : pi.versionName;
                    String normalized = versionName.replaceFirst("^[vV]", "");
                    boolean supported = Managers.versionMatches(
                            flavor, normalized, pi.getLongVersionCode());
                    out.append("  ").append(flavor).append(": ").append(pkg)
                            .append(" versionName=")
                            .append(versionName.isEmpty() ? "?" : versionName)
                            .append(" versionCode=").append(pi.getLongVersionCode())
                            .append(" supported=").append(supported).append('\n');
                    found = true;
                } catch (PackageManager.NameNotFoundException ignored) {
                }
            }
        }
        if (!found) {
            out.append("  none installed\n");
        }
    }

    private static void appendRawTail(StringBuilder out, String name, String path) {
        String raw = shellText("tail -n " + RAW_TAIL_LINES + " "
                + ShizukuShell.shellQuote(path) + " 2>/dev/null");
        if (raw == null || raw.isEmpty()) {
            return;
        }
        out.append("raw_log_tail[").append(name).append("]:\n");
        out.append(indent(tail(raw, RAW_TAIL_LINES), "  "));
    }

    private static String shellText(String command) {
        try {
            return ShizukuShell.shell(command);
        } catch (Throwable ignored) {
            return "";
        }
    }

    private static String shellState(String command) {
        try {
            String value = ShizukuShell.shell(command);
            if (value != null && !value.trim().isEmpty()) {
                return value;
            }
            return "unavailable (empty result)";
        } catch (Throwable e) {
            return "unavailable (" + e + ")";
        }
    }

    private static String joinLines(List<String> lines) {
        StringBuilder sb = new StringBuilder();
        for (String line : lines) {
            sb.append(line).append('\n');
        }
        return sb.toString();
    }

    private static String tail(String text, int maxLines) {
        if (text == null || text.isEmpty()) {
            return "(empty)\n";
        }
        String[] lines = text.split("\n", -1);
        int end = lines.length;
        while (end > 0 && lines[end - 1].isEmpty()) {
            end--;
        }
        int start = Math.max(0, end - maxLines);
        StringBuilder sb = new StringBuilder();
        for (int i = start; i < end; i++) {
            sb.append(lines[i]).append('\n');
        }
        return sb.length() == 0 ? "(empty)\n" : sb.toString();
    }

    private static String indent(String text, String prefix) {
        StringBuilder sb = new StringBuilder();
        for (String line : text.split("\n", -1)) {
            if (!line.isEmpty()) {
                sb.append(prefix).append(line).append('\n');
            }
        }
        return sb.toString();
    }

    /** Removes common personal and device identifiers before copy or share. */
    static String redact(String text) {
        if (text == null) {
            return "";
        }
        String out = text;
        out = out.replaceAll("(?i)\\bBearer\\s+\\S+", "Bearer <redacted>");
        out = out.replaceAll(
                "(?i)\\b(password|passwd|pwd|token|secret|api[_-]?key|authorization)\\b"
                        + "(\\s*[:=]\\s*)\\S+", "$1$2<redacted>");
        out = out.replaceAll(
                "(?i)\\b(serial(?:no|number)?|android[_-]?id|imei|meid)\\b"
                        + "(\\s*[:=]\\s*)\\S+", "$1$2<redacted>");
        out = out.replaceAll(
                "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}", "<redacted-email>");
        out = out.replaceAll(
                "(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}(?![0-9A-Fa-f])",
                "<redacted-mac>");
        out = out.replaceAll("\\b(?:\\d{1,3}\\.){3}\\d{1,3}\\b", "<redacted-ip>");
        return out;
    }
}
