/*
 * SPDX-License-Identifier: MIT
 * Copyright (C) 2026 woshigenm <woshigenm@gmail.com>
 *
 * Launcher for the app's native library.
 *
 * The Android app cannot run the exploit in its own (untrusted_app) domain:
 * the tracefs leaks require the shell uid.  The UI therefore deploys this
 * launcher plus libmagicroot.so to /data/local/tmp and runs the launcher
 * through Shizuku, i.e. as uid 2000.
 *
 * Modes:
 *   argv[0] == ""          -> the execing timer thread (exit quietly)
 *   argv[1] == "wait"      -> cve98260_wait(), the exec'd cred child
 *   argv[1] == "payload"   -> dlopen the Root My Galaxy SamTimer payload .so
 *                             in a new session with its output in a log file
 *   otherwise              -> cve98260_main(), the exploit or a helper mode
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

extern int cve98260_main(int argc, char **argv);
extern int cve98260_wait(int shell_mode);

/*
 * Run the Root My Galaxy SamTimer app payload.  The payload constructor runs
 * the timer exploit, stages libtimer.so/uhexec/umh_action.sh under
 * /data/local/tmp/w, waits for the KernelSU module, and calls _exit(1) on
 * failure.  Give it its own session and log file so the parked timer process
 * survives the Shizuku shell.
 */
static int payload_mode(const char *so, const char *pkg, const char *logpath)
{
    pid_t pid;
    int fd;

    if (!so || !*so || !logpath || !*logpath)
        return 2;
    if (pkg && *pkg)
        setenv("CVE98260_KSU_PACKAGE", pkg, 1);
    signal(SIGHUP, SIG_IGN);
    signal(SIGPIPE, SIG_IGN);

    pid = fork();
    if (pid < 0) {
        fprintf(stderr, "fork: %s\n", strerror(errno));
        return 1;
    }
    if (pid == 0) {
        void *h;

        (void)setsid();
        fd = open(logpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0)
            _exit(121);
        (void)dup2(fd, STDOUT_FILENO);
        (void)dup2(fd, STDERR_FILENO);
        if (fd > STDERR_FILENO)
            close(fd);
        setvbuf(stdout, NULL, _IONBF, 0);
        setvbuf(stderr, NULL, _IONBF, 0);
        h = dlopen(so, RTLD_NOW | RTLD_LOCAL);
        if (!h) {
            dprintf(STDOUT_FILENO, "[loader] dlopen %s failed: %s\n",
                    so, dlerror());
            _exit(120);
        }
        dprintf(STDOUT_FILENO, "[loader] payload returned\n");
        _exit(0);
    }

    printf("payload_pid=%d\n", (int)pid);
    fflush(stdout);
    for (;;) {
        int st = 0;
        pid_t w = waitpid(pid, &st, 0);

        if (w == pid) {
            if (WIFEXITED(st))
                return WEXITSTATUS(st);
            if (WIFSIGNALED(st))
                return 128 + WTERMSIG(st);
            return 1;
        }
        if (w < 0 && errno != EINTR)
            return 1;
    }
}

int main(int argc, char **argv)
{
    if (argc > 0 && argv[0] && argv[0][0] == '\0')
        return 42;
    if (argc >= 5 && argv[1] && !strcmp(argv[1], "payload"))
        return payload_mode(argv[2], argv[3], argv[4]);
    if (argc > 1 && argv[1] && !strcmp(argv[1], "wait"))
        return cve98260_wait(argc > 2 && argv[2] && !strcmp(argv[2], "shell"));
    /* Helper modes (ksugrant, --check, ...) are linked in directly. */
    return cve98260_main(argc, argv);
}
