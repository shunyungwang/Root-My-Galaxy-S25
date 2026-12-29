/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Process-wide job owner and log buffer, independent of the Activity.
 */

package com.shunyung.rootmygalaxy;

import android.content.Context;
import android.os.Handler;
import android.os.Looper;
import android.util.Log;

import com.shunyung.rootmygalaxy.s25.R;

import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;

final class JobController {
    enum Kind {
        RUN, CLEAN
    }

    interface Task {
        void run() throws Exception;
    }

    interface Listener {
        void onLogsChanged();
        void onJobChanged();
    }

    private static final String TAG = "RootMyGalaxy";
    private static final int MAX_LINES = 600;
    // Compact the persisted log every N trimmed lines instead of rewriting
    // the whole file for each new line after the cap is reached.
    private static final int TRIM_REWRITE_EVERY = 32;
    private static final Handler MAIN = new Handler(Looper.getMainLooper());
    private static final ThreadLocal<SimpleDateFormat> TS = ThreadLocal.withInitial(
            () -> new SimpleDateFormat("HH:mm:ss", Locale.US));

    private static final Object JOB_LOCK = new Object();
    private static boolean jobActive;
    private static Kind jobKind;

    private static final Object LOG_LOCK = new Object();
    private static final ArrayList<String> lines = new ArrayList<>();
    private static int trimmedSinceRewrite;
    private static boolean notifyPosted;
    private static volatile Listener listener;
    private static volatile Context appContext;

    private JobController() {
    }

    static void init(Context context) {
        appContext = context.getApplicationContext();
    }

    /** Restores the persisted log when the process was recreated. */
    static void restoreLog(Context context) {
        init(context);
        synchronized (LOG_LOCK) {
            if (lines.isEmpty()) {
                lines.addAll(RunHistory.loadLog(appContext));
                if (lines.size() > MAX_LINES)
                    lines.subList(0, lines.size() - MAX_LINES).clear();
            }
        }
    }

    static void setListener(Listener l) {
        listener = l;
    }

    static void clearListener(Listener l) {
        if (listener == l)
            listener = null;
    }

    static boolean isActive() {
        synchronized (JOB_LOCK) {
            return jobActive;
        }
    }

    static Kind currentKind() {
        synchronized (JOB_LOCK) {
            return jobActive ? jobKind : null;
        }
    }

    /** Claims the single job slot, starts the foreground service and runs the task. */
    static boolean start(Context context, Kind kind, String threadName, Task task) {
        synchronized (JOB_LOCK) {
            if (jobActive)
                return false;
            jobActive = true;
            jobKind = kind;
        }
        final Context app = context.getApplicationContext();
        appContext = app;
        synchronized (LOG_LOCK) {
            lines.clear();
            trimmedSinceRewrite = 0;
        }
        RunHistory.resetLog(app);
        notifyLogsChanged();
        try {
            JobService.start(app);
        } catch (Throwable e) {
            log(Strings.get(app, R.string.keepalive_failed_prefix) + e);
        }
        notifyJobChanged();
        Thread t = new Thread(() -> {
            try {
                task.run();
            } catch (Throwable e) {
                log(Strings.get(app, R.string.run_failed_prefix) + e);
            } finally {
                try {
                    JobService.stop(app);
                } catch (Throwable ignored) {
                }
                synchronized (JOB_LOCK) {
                    jobActive = false;
                    jobKind = null;
                }
                notifyJobChanged();
            }
        }, threadName);
        t.start();
        return true;
    }

    private static void notifyJobChanged() {
        MAIN.post(() -> {
            Listener l = listener;
            if (l != null)
                l.onJobChanged();
        });
    }

    private static void notifyLogsChanged() {
        MAIN.post(() -> {
            Listener l = listener;
            if (l != null)
                l.onLogsChanged();
        });
    }

    static List<String> lines() {
        synchronized (LOG_LOCK) {
            return new ArrayList<>(lines);
        }
    }

    static void appendRunLine(String line) {
        logRaw(tsPrefix() + line);
    }

    static void log(String s) {
        logRaw(tsPrefix() + s);
    }

    private static void logRaw(String line) {
        if (line == null || line.isEmpty())
            return;
        Log.i(TAG, line);
        synchronized (LOG_LOCK) {
            lines.add(line);
            int excess = lines.size() - MAX_LINES;
            boolean trimmed = excess > 0;
            if (trimmed)
                lines.subList(0, excess).clear();
            Context context = appContext;
            if (context != null) {
                // Append each line and compact only periodically once trimmed;
                // restoreLog drops any excess lines on reload.
                if (trimmed && ++trimmedSinceRewrite >= TRIM_REWRITE_EVERY) {
                    trimmedSinceRewrite = 0;
                    RunHistory.saveLog(context, lines);
                } else {
                    RunHistory.appendLog(context, line);
                }
            }
            if (notifyPosted)
                return;
            notifyPosted = true;
        }
        MAIN.post(() -> {
            synchronized (LOG_LOCK) {
                notifyPosted = false;
            }
            Listener l = listener;
            if (l != null)
                l.onLogsChanged();
        });
    }

    private static String tsPrefix() {
        return "[" + TS.get().format(new Date()) + "] ";
    }
}
