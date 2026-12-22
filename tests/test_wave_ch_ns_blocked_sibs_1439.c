/*
 * Wave CH (1439) regression test: whole-codebase tt_ns_blocked sibling fixes.
 *
 * Stresses concurrent SuspendThread / ResumeThread across:
 *   1. pipe.cpp ns_open (F_OFD_SETLKW F_WRLCK) + tt_pipe_enum (F_OFD_SETLKW F_RDLCK)
 *      via CreateNamedPipeW/CloseHandle and FindFirstFileW("\\.\pipe\*").
 *   2. shobj.cpp ns_open (tt_flock_eintr_blocked LOCK_SH) + ns_create (LOCK_EX)
 *      via CreateEventW/OpenEventW and CreateFileMappingW/OpenFileMappingW.
 *   3. iocp.cpp port_lock_slow (tt_futex_wait + tt_ns_blocked fences)
 *      via concurrent PostQueuedCompletionStatus / GetQueuedCompletionStatus.
 *
 * Workers avoid CRT heap/stdio calls so SuspendThread never parks a worker
 * inside MinGW CRT locks; all verification happens on the main thread.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

#define NUM_PIPES 4
#define NUM_EVENTS 4
#define NUM_SECS 2

static WCHAR g_pipe_names[NUM_PIPES][96];
static WCHAR g_pipe_sentinel[96];
static WCHAR g_ev_names[NUM_EVENTS][96];
static WCHAR g_sec_names[NUM_SECS][96];
static HANDLE g_iocp = NULL;

static volatile LONG g_stop = 0;
static volatile LONG g_susp_stop = 0;

static volatile LONG g_pipe_create_iters = 0;
static volatile LONG g_pipe_create_errs = 0;
static volatile LONG g_pipe_enum_iters = 0;
static volatile LONG g_pipe_enum_errs = 0;
static volatile LONG g_ev_create_iters = 0;
static volatile LONG g_ev_create_errs = 0;
static volatile LONG g_ev_open_iters = 0;
static volatile LONG g_ev_open_errs = 0;
static volatile LONG g_iocp_iters = 0;
static volatile LONG g_iocp_errs = 0;
static volatile LONG g_susp_iters = 0;
static volatile LONG g_susp_errs = 0;

static DWORD WINAPI pipe_creator_proc(LPVOID arg)
{
    unsigned idx = (unsigned)(ULONG_PTR)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        const WCHAR *name = g_pipe_names[idx & (NUM_PIPES - 1)];
        HANDLE h = CreateNamedPipeW(
            name,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            512, 512, 0, NULL);
        if (h == INVALID_HANDLE_VALUE) {
            InterlockedIncrement(&g_pipe_create_errs);
        } else {
            CloseHandle(h);
        }
        idx++;
        InterlockedIncrement(&g_pipe_create_iters);
    }
    return 0;
}

static DWORD WINAPI pipe_enum_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        WIN32_FIND_DATAW fd;
        HANDLE hf = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
        if (hf == INVALID_HANDLE_VALUE) {
            /* Sentinel pipe stays open throughout the stress window, so enum must see >= 1 pipe. */
            InterlockedIncrement(&g_pipe_enum_errs);
        } else {
            int count = 1;
            while (FindNextFileW(hf, &fd))
                count++;
            FindClose(hf);
            if (count < 1)
                InterlockedIncrement(&g_pipe_enum_errs);
        }
        InterlockedIncrement(&g_pipe_enum_iters);
    }
    return 0;
}

static DWORD WINAPI shobj_creator_proc(LPVOID arg)
{
    unsigned idx = (unsigned)(ULONG_PTR)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        const WCHAR *ev_name = g_ev_names[idx & (NUM_EVENTS - 1)];
        HANDLE he = CreateEventW(NULL, TRUE, FALSE, ev_name);
        if (!he) {
            InterlockedIncrement(&g_ev_create_errs);
        } else {
            SetEvent(he);
            ResetEvent(he);
            CloseHandle(he);
        }
        const WCHAR *sec_name = g_sec_names[idx & (NUM_SECS - 1)];
        HANDLE hs = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, sec_name);
        if (!hs) {
            InterlockedIncrement(&g_ev_create_errs);
        } else {
            CloseHandle(hs);
        }
        idx++;
        InterlockedIncrement(&g_ev_create_iters);
    }
    return 0;
}

static DWORD WINAPI shobj_opener_proc(LPVOID arg)
{
    unsigned idx = (unsigned)(ULONG_PTR)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        const WCHAR *ev_name = g_ev_names[idx & (NUM_EVENTS - 1)];
        HANDLE he = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_name);
        if (he) {
            CloseHandle(he);
        } else {
            DWORD err = GetLastError();
            if (err != ERROR_FILE_NOT_FOUND)
                InterlockedIncrement(&g_ev_open_errs);
        }
        const WCHAR *sec_name = g_sec_names[idx & (NUM_SECS - 1)];
        HANDLE hs = OpenFileMappingW(FILE_MAP_READ, FALSE, sec_name);
        if (hs) {
            CloseHandle(hs);
        } else {
            DWORD err = GetLastError();
            if (err != ERROR_FILE_NOT_FOUND)
                InterlockedIncrement(&g_ev_open_errs);
        }
        idx++;
        InterlockedIncrement(&g_ev_open_iters);
    }
    return 0;
}

static DWORD WINAPI iocp_worker_proc(LPVOID arg)
{
    ULONG_PTR tag = (ULONG_PTR)arg + 1;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        if (!PostQueuedCompletionStatus(g_iocp, 4, tag, NULL)) {
            InterlockedIncrement(&g_iocp_errs);
        } else {
            DWORD bytes = 0;
            ULONG_PTR key = 0;
            LPOVERLAPPED ov = NULL;
            if (!GetQueuedCompletionStatus(g_iocp, &bytes, &key, &ov, 5000)) {
                InterlockedIncrement(&g_iocp_errs);
            }
        }
        InterlockedIncrement(&g_iocp_iters);
    }
    return 0;
}

typedef struct {
    HANDLE *targets;
    int count;
} SuspArgs;

static DWORD WINAPI suspender_proc(LPVOID arg)
{
    SuspArgs *sa = (SuspArgs *)arg;
    int idx = 0;
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        HANDLE h = sa->targets[idx % sa->count];
        DWORD prev = SuspendThread(h);
        if (prev == (DWORD)-1) {
            InterlockedIncrement(&g_susp_errs);
        } else {
            SwitchToThread();
            if (ResumeThread(h) == (DWORD)-1)
                InterlockedIncrement(&g_susp_errs);
        }
        idx++;
        InterlockedIncrement(&g_susp_iters);
    }
    return 0;
}

int main(void)
{
    DWORD pid = GetCurrentProcessId();
    for (int i = 0; i < NUM_PIPES; i++)
        swprintf(g_pipe_names[i], 96, L"\\\\.\\pipe\\tt_wch_%lu_%d", (unsigned long)pid, i);
    swprintf(g_pipe_sentinel, 96, L"\\\\.\\pipe\\tt_wch_sent_%lu", (unsigned long)pid);
    for (int i = 0; i < NUM_EVENTS; i++)
        swprintf(g_ev_names[i], 96, L"Local\\tt_wch_ev_%lu_%d", (unsigned long)pid, i);
    for (int i = 0; i < NUM_SECS; i++)
        swprintf(g_sec_names[i], 96, L"Local\\tt_wch_sec_%lu_%d", (unsigned long)pid, i);

    HANDLE sentinel = CreateNamedPipeW(
        g_pipe_sentinel,
        PIPE_ACCESS_DUPLEX,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
        PIPE_UNLIMITED_INSTANCES,
        512, 512, 0, NULL);
    CHECK(sentinel != INVALID_HANDLE_VALUE, "sentinel pipe failed (%lu)", GetLastError());

    g_iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(g_iocp != NULL, "CreateIoCompletionPort failed (%lu)", GetLastError());
    if (sentinel == INVALID_HANDLE_VALUE || !g_iocp)
        return 1;

    HANDLE workers[10];
    int nw = 0;
    workers[nw++] = CreateThread(NULL, 0, pipe_creator_proc, (LPVOID)(ULONG_PTR)0, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, pipe_creator_proc, (LPVOID)(ULONG_PTR)2, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, pipe_enum_proc, NULL, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, pipe_enum_proc, NULL, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, shobj_creator_proc, (LPVOID)(ULONG_PTR)0, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, shobj_creator_proc, (LPVOID)(ULONG_PTR)2, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, shobj_opener_proc, (LPVOID)(ULONG_PTR)0, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, shobj_opener_proc, (LPVOID)(ULONG_PTR)2, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, iocp_worker_proc, (LPVOID)(ULONG_PTR)0, 0, NULL);
    workers[nw++] = CreateThread(NULL, 0, iocp_worker_proc, (LPVOID)(ULONG_PTR)1, 0, NULL);
    for (int i = 0; i < nw; i++)
        CHECK(workers[i] != NULL, "CreateThread worker %d failed", i);

    SuspArgs sa = { workers, nw };
    HANDLE susp = CreateThread(NULL, 0, suspender_proc, &sa, 0, NULL);
    CHECK(susp != NULL, "CreateThread suspender failed");

    Sleep(1200);

    /* Stop suspender first so no worker remains suspended during shutdown. */
    InterlockedExchange(&g_susp_stop, 1);
    if (susp) {
        DWORD sw = WaitForSingleObject(susp, 10000);
        CHECK(sw == WAIT_OBJECT_0, "suspender join timed out (%lu)", sw);
        CloseHandle(susp);
    }

    InterlockedExchange(&g_stop, 1);
    DWORD ww = WaitForMultipleObjects((DWORD)nw, workers, TRUE, 15000);
    CHECK(ww == WAIT_OBJECT_0, "workers join timed out (%lu) — deadlock under SuspendThread!", ww);
    for (int i = 0; i < nw; i++) {
        if (workers[i]) CloseHandle(workers[i]);
    }

    CHECK(g_pipe_create_iters > 50, "pipe_create_iters=%ld too low", (long)g_pipe_create_iters);
    CHECK(g_pipe_create_errs == 0, "pipe_create_errs=%ld", (long)g_pipe_create_errs);
    CHECK(g_pipe_enum_iters > 20, "pipe_enum_iters=%ld too low", (long)g_pipe_enum_iters);
    CHECK(g_pipe_enum_errs == 0, "pipe_enum_errs=%ld", (long)g_pipe_enum_errs);
    CHECK(g_ev_create_iters > 50, "ev_create_iters=%ld too low", (long)g_ev_create_iters);
    CHECK(g_ev_create_errs == 0, "ev_create_errs=%ld", (long)g_ev_create_errs);
    CHECK(g_ev_open_iters > 50, "ev_open_iters=%ld too low", (long)g_ev_open_iters);
    CHECK(g_ev_open_errs == 0, "ev_open_errs=%ld", (long)g_ev_open_errs);
    CHECK(g_iocp_iters > 50, "iocp_iters=%ld too low", (long)g_iocp_iters);
    CHECK(g_iocp_errs == 0, "iocp_errs=%ld", (long)g_iocp_errs);
    CHECK(g_susp_iters > 50, "susp_iters=%ld too low", (long)g_susp_iters);
    CHECK(g_susp_errs == 0, "susp_errs=%ld", (long)g_susp_errs);

    /* Post-stress lock health check: sentinel pipe enumerable, named event openable, IOCP responsive. */
    WIN32_FIND_DATAW fd;
    HANDLE hf = FindFirstFileW(L"\\\\.\\pipe\\*", &fd);
    CHECK(hf != INVALID_HANDLE_VALUE, "post-stress FindFirstFileW pipe enum failed (%lu)", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) FindClose(hf);

    HANDLE he1 = CreateEventW(NULL, TRUE, FALSE, g_ev_names[0]);
    CHECK(he1 != NULL, "post-stress CreateEventW failed (%lu)", GetLastError());
    HANDLE he2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, g_ev_names[0]);
    CHECK(he2 != NULL, "post-stress OpenEventW failed (%lu)", GetLastError());
    if (he2) CloseHandle(he2);
    if (he1) CloseHandle(he1);

    CHECK(PostQueuedCompletionStatus(g_iocp, 7, 0xCAFE, NULL), "post-stress IOCP post failed");
    DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
    CHECK(GetQueuedCompletionStatus(g_iocp, &bytes, &key, &ov, 2000) && bytes == 7 && key == 0xCAFE,
          "post-stress IOCP get failed");

    CloseHandle(g_iocp);
    CloseHandle(sentinel);

    if (g_fail) {
        fprintf(stderr, "TEST_WAVE_CH_NS_BLOCKED_SIBS_1439 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_CH_NS_BLOCKED_SIBS_1439 OK (pipe_c=%ld pipe_e=%ld ev_c=%ld ev_o=%ld iocp=%ld susp=%ld)\n",
           (long)g_pipe_create_iters, (long)g_pipe_enum_iters, (long)g_ev_create_iters,
           (long)g_ev_open_iters, (long)g_iocp_iters, (long)g_susp_iters);
    return 0;
}
