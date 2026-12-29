/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Shizuku shell execution and the RemoteProcess wrapper.
 */

package com.shunyung.rootmygalaxy;

import android.os.IBinder;
import android.os.ParcelFileDescriptor;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import moe.shizuku.server.IRemoteProcess;
import moe.shizuku.server.IShizukuService;
import rikka.shizuku.Shizuku;
import rikka.shizuku.ShizukuBinderWrapper;

final class ShizukuShell {
    static final long SHELL_TIMEOUT_MS = 10_000L;

    interface StdinWriter {
        void write(OutputStream out) throws Exception;
    }

    static final class ExecResult {
        final int rc;
        final String output;

        ExecResult(int rc, String output) {
            this.rc = rc;
            this.output = output;
        }
    }

    private ShizukuShell() {
    }

    static String shellQuote(String s) {
        return "'" + s.replace("'", "'\\''") + "'";
    }

    private static IBinder liveBinder() {
        try {
            IBinder binder = Shizuku.getBinder();
            if (binder != null && binder.pingBinder())
                return binder;
        } catch (Throwable ignored) {
        }
        return null;
    }

    static boolean isAvailable() {
        return liveBinder() != null;
    }

    static Process shellProcess(String cmd) throws Exception {
        IBinder binder = liveBinder();
        if (binder == null)
            throw new RunFailure("shizuku_unavailable", "Shizuku unavailable");
        IShizukuService service = IShizukuService.Stub.asInterface(new ShizukuBinderWrapper(binder));
        IRemoteProcess remote = service.newProcess(
                new String[]{"sh", "-c", cmd},
                new String[]{"PATH=/system/bin:/system/xbin:/data/adb/ksu/bin",
                        "HOME=/data/local/tmp", "TMPDIR=/data/local/tmp"},
                "/data/local/tmp");
        if (remote == null)
            throw new RunFailure("shizuku_refused", "Shizuku refused to start a shell");
        return new RemoteProcess(remote);
    }

    static String shell(String cmd) throws Exception {
        return exec(cmd, null, SHELL_TIMEOUT_MS, "shizuku shell").output;
    }

    static ExecResult exec(String cmd, StdinWriter writer, long timeoutMs,
                           String label) throws Exception {
        Process p = shellProcess(cmd);
        AtomicReference<String> outHolder = new AtomicReference<>("");
        AtomicReference<Throwable> errHolder = new AtomicReference<>();
        String timeoutMessage = label + " timed out after "
                + (timeoutMs / 1000L) + "s";
        long deadline = System.nanoTime()
                + TimeUnit.MILLISECONDS.toNanos(timeoutMs);
        try {
            // Shell I/O can block forever when Shizuku hangs, so write stdin
            // and read stdout on one daemon thread and bound the whole call.
            Thread io = new Thread(() -> {
                try {
                    if (writer != null) {
                        try (OutputStream out = p.getOutputStream()) {
                            writer.write(out);
                            out.flush();
                        }
                    }
                    try (InputStream in = p.getInputStream()) {
                        outHolder.set(readAll(in));
                    }
                } catch (Throwable e) {
                    errHolder.set(e);
                }
            }, "rootmygalaxy-shell-io");
            io.setDaemon(true);
            io.start();
            io.join(remainingMs(deadline));
            if (io.isAlive())
                throw new RunFailure("shizuku_timeout", timeoutMessage);
            Throwable ioError = errHolder.get();
            if (ioError != null)
                throw ioError;
            if (!p.waitFor(remainingMs(deadline), TimeUnit.MILLISECONDS))
                throw new RunFailure("shizuku_timeout", timeoutMessage);
            return new ExecResult(p.exitValue(), outHolder.get());
        } catch (Throwable e) {
            try {
                p.destroy();
            } catch (Throwable ignored) {
            }
            if (e instanceof RunFailure)
                throw (RunFailure) e;
            String code = RunFailure.codeOf(e);
            if (!"internal_error".equals(code))
                throw new RunFailure(code, "shizuku shell interrupted: " + e, e);
            throw new RunFailure("internal_error", "shizuku shell failed: " + e, e);
        }
    }

    private static String readAll(InputStream in) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[8192];
        int n;
        while ((n = in.read(buf)) > 0)
            bos.write(buf, 0, n);
        return new String(bos.toByteArray(), StandardCharsets.UTF_8);
    }

    /** Remaining time until a deadline, clamped to >= 1 ms so join(0) never waits forever. */
    private static long remainingMs(long deadlineNanos) {
        return Math.max(1L,
                TimeUnit.NANOSECONDS.toMillis(deadlineNanos - System.nanoTime()));
    }

    /** Shizuku IRemoteProcess wrapper. */
    private static final class RemoteProcess extends Process {
        private final IRemoteProcess remote;
        private ParcelFileDescriptor.AutoCloseOutputStream stdin;
        private ParcelFileDescriptor.AutoCloseInputStream stdout;
        private ParcelFileDescriptor.AutoCloseInputStream stderr;
        private final CountDownLatch exitLatch = new CountDownLatch(1);
        private final AtomicBoolean waiterStarted = new AtomicBoolean();
        private volatile int exitCode;
        private volatile Throwable waitError;
        private volatile boolean hasExit;

        RemoteProcess(IRemoteProcess remote) {
            this.remote = remote;
        }

        private void ensureWaiter() {
            if (!waiterStarted.compareAndSet(false, true))
                return;
            Thread t = new Thread(() -> {
                try {
                    exitCode = remote.waitFor();
                    hasExit = true;
                } catch (Throwable e) {
                    waitError = e;
                } finally {
                    exitLatch.countDown();
                }
            }, "remote-process-wait");
            t.setDaemon(true);
            t.start();
        }

        @Override public synchronized OutputStream getOutputStream() {
            if (stdin == null) {
                try {
                    stdin = new ParcelFileDescriptor.AutoCloseOutputStream(remote.getOutputStream());
                } catch (Throwable t) { throw new RuntimeException("stdin", t); }
            }
            return stdin;
        }

        @Override public synchronized InputStream getInputStream() {
            if (stdout == null) {
                try {
                    stdout = new ParcelFileDescriptor.AutoCloseInputStream(remote.getInputStream());
                } catch (Throwable t) { throw new RuntimeException("stdout", t); }
            }
            return stdout;
        }

        @Override public synchronized InputStream getErrorStream() {
            if (stderr == null) {
                try {
                    stderr = new ParcelFileDescriptor.AutoCloseInputStream(remote.getErrorStream());
                } catch (Throwable t) { throw new RuntimeException("stderr", t); }
            }
            return stderr;
        }

        @Override public int waitFor() throws InterruptedException {
            ensureWaiter();
            exitLatch.await();
            Throwable err = waitError;
            if (err != null)
                throw new RuntimeException("waitFor: " + err, err);
            return exitCode;
        }

        @Override public int exitValue() {
            if (hasExit)
                return exitCode;
            try {
                int code = remote.exitValue();
                exitCode = code;
                hasExit = true;
                return code;
            } catch (Throwable t) {
                throw new IllegalThreadStateException("process has not exited");
            }
        }

        @Override public void destroy() {
            try { remote.destroy(); } catch (Throwable ignored) { }
        }
    }
}
