/* SPDX-License-Identifier: MIT */
#ifndef RMG_KSU_LIVE_H
#define RMG_KSU_LIVE_H

#include <stdio.h>
#include <string.h>

/* /proc/modules rows are: name size refcount deps state address.  Only Live
 * means module init has finished; Loading means the kernel is still inside
 * late-load's module init and must not count as loaded. */
static int ksu_module_live(void)
{
    FILE *f = fopen("/proc/modules", "r");
    char line[512];
    char state[16];
    int found = 0;

    if (!f)
        return 0;
    while (fgets(line, sizeof(line), f)) {
        if (sscanf(line, "kernelsu %*s %*s %*s %15s", state) == 1 &&
            !strcmp(state, "Live")) {
            found = 1;
            break;
        }
    }
    fclose(f);
    return found;
}

#endif
