/*
 * SPDX-License-Identifier: MIT
 * Root My Galaxy — CVE-2026-98260 / CVE-2026-99491 One-Tap Root (Samsung Galaxy S25)
 * Stage-specific run failure with a stable code for history and diagnostics.
 */

package com.shunyung.rootmygalaxy;

/** Failure raised by an app-side stage; the code names the stage and cause. */
final class RunFailure extends Exception {
    final String code;

    RunFailure(String code, String message) {
        super(message);
        this.code = code;
    }

    RunFailure(String code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    @Override
    public String toString() {
        return code + ": " + getMessage();
    }

    /** Stable code for a failure, including exceptions from lower layers. */
    static String codeOf(Throwable error) {
        if (error instanceof RunFailure)
            return ((RunFailure) error).code;
        String text = String.valueOf(error);
        if (text.contains("Shizuku unavailable"))
            return "shizuku_unavailable";
        if (text.contains("Shizuku refused"))
            return "shizuku_refused";
        if (text.contains("waitFor:"))
            return "shizuku_process_died";
        return "internal_error";
    }

    /** One-line summary (code plus message) for run history and logs. */
    static String describe(Throwable error) {
        if (error instanceof RunFailure)
            return error.toString();
        return codeOf(error) + ": " + error;
    }
}
