/* How often the threads of this process wake up while nothing happens. */
#pragma once
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

struct thread_wakes { DWORD tid; char name[24], state; ULONGLONG n; };
/* the other threads, how often each went to sleep so far (Linux' counts); not the clock's own thread */
static inline int thread_wakes_now(struct thread_wakes *t, int max)
{
    WIN32_FIND_DATAA fd; char p[MAX_PATH], l[256]; int k = 0;
    HANDLE f = FindFirstFileA("Z:\\proc\\self\\task\\*", &fd);
    if (f == INVALID_HANDLE_VALUE) return -1;
    do {
        if (fd.cFileName[0] == '.' || k == max) continue;
        memset(&t[k], 0, sizeof t[k]);
        t[k].tid = strtoul(fd.cFileName, NULL, 10);
        snprintf(p, sizeof p, "Z:\\proc\\self\\task\\%s\\status", fd.cFileName);
        FILE *s = fopen(p, "r");
        while (s && fgets(l, sizeof l, s)) {
            if (!strncmp(l, "Name:", 5)) sscanf(l + 5, "%23s", t[k].name);
            if (!strncmp(l, "State:", 6)) sscanf(l + 6, " %c", &t[k].state);
            if (!strncmp(l, "voluntary_ctxt_switches:", 24)) t[k].n = _strtoui64(l + 24, NULL, 10);
        }
        if (s) fclose(s);
        if (t[k].tid != linux_id(GetCurrentThreadId()) && strcmp(t[k].name, "tt-kuser")) k++;
    } while (FindNextFileA(f, &fd));
    FindClose(f);
    return k;
}
/* the most any of them woke up within ms; -1: they cannot be counted */
static inline int thread_wakes_most(DWORD ms)
{
    static struct thread_wakes a[256], b[256];
    int na = thread_wakes_now(a, 256), most = 0;
    Sleep(ms);
    int nb = thread_wakes_now(b, 256);
    if (na < 0 || nb < 0) return -1;
    for (int i = 0; i < nb; i++) {
        ULONGLONG n = b[i].n;
        for (int j = 0; j < na; j++) if (a[j].tid == b[i].tid) n -= a[j].n;
        if (n > (ULONGLONG)most) most = (int)n;
    }
    return most;
}
