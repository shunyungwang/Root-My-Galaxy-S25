/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Persistent last-run log and result summary stored in app-private files.
 */

package com.shunyung.rootmygalaxy;

import android.content.Context;
import android.content.SharedPreferences;

import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

final class RunHistory {
    static final String STATUS_RUNNING = "running";
    static final String STATUS_DONE = "done";
    static final String STATUS_FAILED = "failed";
    static final String STATUS_PARKED = "parked";
    static final String STATUS_UNVERIFIED = "unverified";
    static final String STATUS_ERROR = "error";
    static final String STATUS_CLEAN_OK = "clean_ok";
    static final String STATUS_CLEAN_FAILED = "clean_failed";

    private static final String PREFS = "rootmygalaxy_history";
    private static final String LOG_FILE = "last_run.log";
    private static final String K_TIME = "time";
    private static final String K_STATUS = "status";
    private static final String K_EXPLOIT = "exploit";
    private static final String K_MANAGER = "manager";
    private static final String K_RC = "rc";
    private static final String K_MESSAGE = "message";

    static final class LastResult {
        final long time;
        final String status;
        final String exploit;
        final String manager;
        final int rc;
        final String message;

        LastResult(long time, String status, String exploit, String manager,
                   int rc, String message) {
            this.time = time;
            this.status = status == null ? "" : status;
            this.exploit = exploit == null ? "" : exploit;
            this.manager = manager == null ? "" : manager;
            this.rc = rc;
            this.message = message == null ? "" : message;
        }
    }

    private RunHistory() {
    }

    private static File logFile(Context context) {
        return new File(context.getFilesDir(), LOG_FILE);
    }

    static synchronized void resetLog(Context context) {
        File file = logFile(context);
        if (file.exists()) {
            //noinspection ResultOfMethodCallIgnored
            file.delete();
        }
        File tmp = new File(file.getParentFile(), LOG_FILE + ".tmp");
        if (tmp.exists()) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    static synchronized void saveLog(Context context, List<String> lines) {
        File file = logFile(context);
        File tmp = new File(file.getParentFile(), LOG_FILE + ".tmp");
        try {
            try (FileOutputStream out = new FileOutputStream(tmp, false)) {
                for (String line : lines) {
                    out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
                }
            }
            // Replace atomically so a process kill cannot leave a half log.
            if (!tmp.renameTo(file)) {
                //noinspection ResultOfMethodCallIgnored
                file.delete();
                if (!tmp.renameTo(file)) {
                    //noinspection ResultOfMethodCallIgnored
                    tmp.delete();
                }
            }
        } catch (IOException ignored) {
            //noinspection ResultOfMethodCallIgnored
            tmp.delete();
        }
    }

    static synchronized void appendLog(Context context, String line) {
        try (FileOutputStream out = new FileOutputStream(logFile(context), true)) {
            out.write((line + "\n").getBytes(StandardCharsets.UTF_8));
        } catch (IOException ignored) {
        }
    }

    static synchronized List<String> loadLog(Context context) {
        List<String> lines = new ArrayList<>();
        File file = logFile(context);
        if (!file.isFile()) {
            return lines;
        }
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(
                new FileInputStream(file), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                lines.add(line);
            }
        } catch (IOException ignored) {
        }
        return lines;
    }

    static void saveResult(Context context, String status, String exploit,
                           String manager, int rc, String message) {
        context.getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit()
                .putLong(K_TIME, System.currentTimeMillis())
                .putString(K_STATUS, status)
                .putString(K_EXPLOIT, exploit == null ? "" : exploit)
                .putString(K_MANAGER, manager == null ? "" : manager)
                .putInt(K_RC, rc)
                .putString(K_MESSAGE, message == null ? "" : message)
                .commit();
    }

    static LastResult lastResult(Context context) {
        SharedPreferences prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        long time = prefs.getLong(K_TIME, 0L);
        if (time <= 0L) {
            return null;
        }
        return new LastResult(time,
                prefs.getString(K_STATUS, ""),
                prefs.getString(K_EXPLOIT, ""),
                prefs.getString(K_MANAGER, ""),
                prefs.getInt(K_RC, -1),
                prefs.getString(K_MESSAGE, ""));
    }
}
