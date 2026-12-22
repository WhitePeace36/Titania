/*
 * Wave BS (1439) regression test: tt_threads_lock pthread_rwlock_t conversion.
 *
 * Stresses concurrent writers (rapid CreateThread/exit/CloseHandle teardown,
 * SetProcessAffinityMask, SetThreadGroupAffinity), concurrent readers
 * (CreateToolhelp32Snapshot, NtQuerySystemInformation(SystemProcessInformation),
 * OpenThread, TlsAlloc/TlsFree, PostThreadMessageW, EnumThreadWindows,
 * GetGUIThreadInfo, NtAlertThreadByThreadId), and concurrent SuspendThread /
 * ResumeThread targeting active readers and writers.
 *
 * Workers avoid CRT heap/stdio calls so SuspendThread never parks a thread
 * inside MinGW CRT locks; all verification happens on the main thread.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <stdio.h>
#include <stdint.h>

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *PFN_NtQuerySystemInformation)(ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS (WINAPI *PFN_NtAlertThreadByThreadId)(HANDLE);

#define SYSTEM_PROCESS_INFORMATION_CLASS 5
#define STATUS_INFO_LENGTH_MISMATCH_NT ((NTSTATUS)0xC0000004L)

typedef struct {
    ULONG NextEntryOffset;
    ULONG NumberOfThreads;
    BYTE  Reserved1[48];
    USHORT ImageNameLen;
    USHORT ImageNameMaxLen;
    PWSTR  ImageNameBuf;
    LONG   BasePriority;
    HANDLE UniqueProcessId;
} MIN_SYSTEM_PROCESS_INFO;

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static volatile LONG g_susp_stop = 0;
static volatile LONG g_stop = 0;
static volatile LONG g_msg_stop = 0;
static volatile LONG g_msg_target_ready = 0;
static volatile DWORD g_msg_tid = 0;
static volatile LONG g_msg_received = 0;

static volatile LONG g_churn_iters = 0;
static volatile LONG g_churn_errs = 0;
static volatile LONG g_aff_iters = 0;
static volatile LONG g_aff_errs = 0;
static volatile LONG g_snap_iters = 0;
static volatile LONG g_snap_errs = 0;
static volatile LONG g_sysinfo_iters = 0;
static volatile LONG g_sysinfo_errs = 0;
static volatile LONG g_tls_iters = 0;
static volatile LONG g_tls_errs = 0;
static volatile LONG g_u32_iters = 0;
static volatile LONG g_u32_errs = 0;
static volatile LONG g_susp_iters = 0;
static volatile LONG g_susp_errs = 0;

static DWORD_PTR g_orig_proc_mask = 1;
static PFN_NtQuerySystemInformation pNtQuerySystemInformation = NULL;
static PFN_NtAlertThreadByThreadId pNtAlertThreadByThreadId = NULL;
static BYTE *g_sysinfo_buf = NULL;
static ULONG g_sysinfo_buf_sz = 512 * 1024;

static DWORD WINAPI msg_target_proc(LPVOID arg)
{
    (void)arg;
    MSG msg;
    PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE);
    g_msg_tid = GetCurrentThreadId();
    InterlockedExchange(&g_msg_target_ready, 1);

    while (!InterlockedCompareExchange(&g_msg_stop, 0, 0)) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_APP + 1)
                InterlockedIncrement(&g_msg_received);
        }
        Sleep(1);
    }
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        if (msg.message == WM_APP + 1)
            InterlockedIncrement(&g_msg_received);
    }
    return 0;
}

static DWORD WINAPI short_child_proc(LPVOID arg)
{
    DWORD slot = (DWORD)(ULONG_PTR)arg;
    if (slot != TLS_OUT_OF_INDEXES) {
        TlsSetValue(slot, (LPVOID)(ULONG_PTR)0x1234u);
        if (TlsGetValue(slot) != (LPVOID)(ULONG_PTR)0x1234u)
            InterlockedIncrement(&g_churn_errs);
    }
    return 42;
}

/* Writer 1: rapid CreateThread / exit / ended_threads OpenThread / CloseHandle */
static DWORD WINAPI writer_churn_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        DWORD tid = 0;
        HANDLE h = CreateThread(NULL, 64 * 1024, short_child_proc,
                                (LPVOID)(ULONG_PTR)TLS_OUT_OF_INDEXES, 0, &tid);
        if (!h || !tid) {
            InterlockedIncrement(&g_churn_errs);
            break;
        }
        DWORD w = WaitForSingleObject(h, 10000);
        if (w != WAIT_OBJECT_0) {
            InterlockedIncrement(&g_churn_errs);
            CloseHandle(h);
            break;
        }
        /* OpenThread on exited thread whose handle_obj is still on ended_threads */
        HANDLE h2 = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
        if (h2) {
            DWORD ec = 0;
            if (!GetExitCodeThread(h2, &ec) || ec != 42)
                InterlockedIncrement(&g_churn_errs);
            CloseHandle(h2);
        }
        CloseHandle(h);
        InterlockedIncrement(&g_churn_iters);
    }
    return 0;
}

/* Writer 2: SetProcessAffinityMask + SetThreadGroupAffinity */
static DWORD WINAPI writer_affinity_proc(LPVOID arg)
{
    (void)arg;
    DWORD_PTR full = g_orig_proc_mask ? g_orig_proc_mask : 1;
    DWORD_PTR bit0 = full & (~full + 1); /* lowest set bit */
    HANDLE me = GetCurrentThread();
    HANDLE proc = GetCurrentProcess();
    LONG i = 0;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        DWORD_PTR m = (i & 1) ? full : bit0;
        if (!SetProcessAffinityMask(proc, m))
            InterlockedIncrement(&g_aff_errs);
        GROUP_AFFINITY ga = {0}, prev = {0};
        ga.Mask = (KAFFINITY)m;
        ga.Group = 0;
        if (!SetThreadGroupAffinity(me, &ga, &prev))
            InterlockedIncrement(&g_aff_errs);
        i++;
        InterlockedIncrement(&g_aff_iters);
        if ((i & 7) == 0) Sleep(0);
    }
    SetProcessAffinityMask(proc, full);
    return 0;
}

/* Reader 1: CreateToolhelp32Snapshot (TH32CS_SNAPTHREAD | TH32CS_SNAPPROCESS) */
static DWORD WINAPI reader_toolhelp_proc(LPVOID arg)
{
    (void)arg;
    DWORD self_pid = GetCurrentProcessId();
    DWORD self_tid = GetCurrentThreadId();
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD | TH32CS_SNAPPROCESS, 0);
        if (snap == INVALID_HANDLE_VALUE) {
            InterlockedIncrement(&g_snap_errs);
            break;
        }
        THREADENTRY32 te;
        te.dwSize = sizeof(te);
        int seen_self = 0;
        int own_threads = 0;
        if (Thread32First(snap, &te)) {
            do {
                if (te.th32OwnerProcessID == self_pid) {
                    own_threads++;
                    if (te.th32ThreadID == self_tid)
                        seen_self = 1;
                }
            } while (Thread32Next(snap, &te));
        }
        CloseHandle(snap);
        if (!seen_self || own_threads < 1)
            InterlockedIncrement(&g_snap_errs);
        InterlockedIncrement(&g_snap_iters);
    }
    return 0;
}

/* Reader 2: NtQuerySystemInformation(SystemProcessInformation) + OpenThread + NtAlertThreadByThreadId */
static DWORD WINAPI reader_sysinfo_proc(LPVOID arg)
{
    (void)arg;
    DWORD self_pid = GetCurrentProcessId();
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        if (pNtQuerySystemInformation && g_sysinfo_buf) {
            ULONG ret_len = 0;
            NTSTATUS st = pNtQuerySystemInformation(
                SYSTEM_PROCESS_INFORMATION_CLASS, g_sysinfo_buf, g_sysinfo_buf_sz, &ret_len);
            if (st == 0) {
                const BYTE *p = g_sysinfo_buf;
                int found = 0;
                for (;;) {
                    const MIN_SYSTEM_PROCESS_INFO *spi = (const MIN_SYSTEM_PROCESS_INFO *)p;
                    if ((DWORD)(ULONG_PTR)spi->UniqueProcessId == self_pid) {
                        if (spi->NumberOfThreads < 1)
                            InterlockedIncrement(&g_sysinfo_errs);
                        found = 1;
                        break;
                    }
                    if (!spi->NextEntryOffset) break;
                    p += spi->NextEntryOffset;
                }
                if (!found)
                    InterlockedIncrement(&g_sysinfo_errs);
            } else if (st != STATUS_INFO_LENGTH_MISMATCH_NT) {
                InterlockedIncrement(&g_sysinfo_errs);
            }
        }
        DWORD mtid = g_msg_tid;
        if (mtid) {
            HANDLE ht = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, mtid);
            if (!ht)
                InterlockedIncrement(&g_sysinfo_errs);
            else
                CloseHandle(ht);
            if (pNtAlertThreadByThreadId) {
                NTSTATUS ast = pNtAlertThreadByThreadId((HANDLE)(ULONG_PTR)mtid);
                if (ast != 0)
                    InterlockedIncrement(&g_sysinfo_errs);
            }
        }
        InterlockedIncrement(&g_sysinfo_iters);
    }
    return 0;
}

/* Reader 3: TlsAlloc / TlsSetValue / TlsGetValue / TlsFree */
static DWORD WINAPI reader_tls_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        DWORD idx = TlsAlloc();
        if (idx == TLS_OUT_OF_INDEXES) {
            InterlockedIncrement(&g_tls_errs);
            Sleep(1);
            continue;
        }
        /* Newly allocated slot must start out zero */
        if (TlsGetValue(idx) != NULL)
            InterlockedIncrement(&g_tls_errs);
        TlsSetValue(idx, (LPVOID)(ULONG_PTR)0xCAFEu);
        if (TlsGetValue(idx) != (LPVOID)(ULONG_PTR)0xCAFEu)
            InterlockedIncrement(&g_tls_errs);
        if (!TlsFree(idx))
            InterlockedIncrement(&g_tls_errs);
        InterlockedIncrement(&g_tls_iters);
    }
    return 0;
}

static BOOL CALLBACK enum_wnd_cb(HWND hwnd, LPARAM lp)
{
    (void)hwnd;
    (*(int *)lp)++;
    return TRUE;
}

/* Reader 4: PostThreadMessageW + EnumThreadWindows + GetGUIThreadInfo */
static DWORD WINAPI reader_user32_proc(LPVOID arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_stop, 0, 0)) {
        DWORD mtid = g_msg_tid;
        if (mtid) {
            PostThreadMessageW(mtid, WM_APP + 1, 0, 0);
            int cnt = 0;
            if (!EnumThreadWindows(mtid, enum_wnd_cb, (LPARAM)&cnt))
                InterlockedIncrement(&g_u32_errs);
            GUITHREADINFO gti;
            ZeroMemory(&gti, sizeof(gti));
            gti.cbSize = sizeof(gti);
            if (!GetGUIThreadInfo(mtid, &gti))
                InterlockedIncrement(&g_u32_errs);
        }
        InterlockedIncrement(&g_u32_iters);
    }
    return 0;
}

typedef struct {
    HANDLE targets[6];
    int count;
} susp_ctx_t;

/* Suspender: SuspendThread / ResumeThread across active readers and writers */
static DWORD WINAPI suspender_proc(LPVOID arg)
{
    susp_ctx_t *ctx = (susp_ctx_t *)arg;
    int idx = 0;
    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        HANDLE h = ctx->targets[idx % ctx->count];
        idx++;
        DWORD sc = SuspendThread(h);
        if (sc == (DWORD)-1) {
            InterlockedIncrement(&g_susp_errs);
            continue;
        }
        Sleep(0);
        DWORD rc = ResumeThread(h);
        if (rc == (DWORD)-1)
            InterlockedIncrement(&g_susp_errs);
        InterlockedIncrement(&g_susp_iters);
        Sleep(1);
    }
    return 0;
}

int main(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandleA(ntdll.dll) failed");
    pNtQuerySystemInformation = (PFN_NtQuerySystemInformation)
        GetProcAddress(hnt, "NtQuerySystemInformation");
    pNtAlertThreadByThreadId = (PFN_NtAlertThreadByThreadId)
        GetProcAddress(hnt, "NtAlertThreadByThreadId");
    CHECK(pNtQuerySystemInformation != NULL, "NtQuerySystemInformation missing");
    CHECK(pNtAlertThreadByThreadId != NULL, "NtAlertThreadByThreadId missing");

    DWORD_PTR pm = 0, sm = 0;
    CHECK(GetProcessAffinityMask(GetCurrentProcess(), &pm, &sm) && pm != 0,
          "GetProcessAffinityMask failed");
    g_orig_proc_mask = pm;

    g_sysinfo_buf = (BYTE *)VirtualAlloc(NULL, g_sysinfo_buf_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(g_sysinfo_buf != NULL, "VirtualAlloc sysinfo_buf failed");

    HANDLE h_msg = CreateThread(NULL, 0, msg_target_proc, NULL, 0, NULL);
    CHECK(h_msg != NULL, "CreateThread msg_target failed");
    for (int i = 0; i < 2000 && !InterlockedCompareExchange(&g_msg_target_ready, 0, 0); i++)
        Sleep(1);
    CHECK(g_msg_target_ready == 1 && g_msg_tid != 0, "msg_target not ready");

    HANDLE workers[6];
    workers[0] = CreateThread(NULL, 0, writer_churn_proc, NULL, 0, NULL);
    workers[1] = CreateThread(NULL, 0, writer_affinity_proc, NULL, 0, NULL);
    workers[2] = CreateThread(NULL, 0, reader_toolhelp_proc, NULL, 0, NULL);
    workers[3] = CreateThread(NULL, 0, reader_sysinfo_proc, NULL, 0, NULL);
    workers[4] = CreateThread(NULL, 0, reader_tls_proc, NULL, 0, NULL);
    workers[5] = CreateThread(NULL, 0, reader_user32_proc, NULL, 0, NULL);
    for (int i = 0; i < 6; i++)
        CHECK(workers[i] != NULL, "CreateThread worker %d failed", i);

    susp_ctx_t sctx;
    sctx.count = 6;
    for (int i = 0; i < 6; i++) sctx.targets[i] = workers[i];
    HANDLE h_susp = CreateThread(NULL, 0, suspender_proc, &sctx, 0, NULL);
    CHECK(h_susp != NULL, "CreateThread suspender failed");

    /* Run concurrent stress for 700 ms, then stop in strict dependency order:
     * suspender -> workers -> msg_target (so targets stay alive while queried/suspended). */
    Sleep(700);
    InterlockedExchange(&g_susp_stop, 1);

    /* Join suspender first so no worker can remain suspended during join */
    DWORD ws = WaitForSingleObject(h_susp, 15000);
    CHECK(ws == WAIT_OBJECT_0, "suspender deadlock/timeout (w=%lu)", (unsigned long)ws);
    CloseHandle(h_susp);

    InterlockedExchange(&g_stop, 1);
    DWORD ww = WaitForMultipleObjects(6, workers, TRUE, 15000);
    CHECK(ww == WAIT_OBJECT_0, "worker deadlock/timeout (w=%lu)", (unsigned long)ww);
    for (int i = 0; i < 6; i++) CloseHandle(workers[i]);

    InterlockedExchange(&g_msg_stop, 1);
    DWORD wm = WaitForSingleObject(h_msg, 15000);
    CHECK(wm == WAIT_OBJECT_0, "msg_target deadlock/timeout (w=%lu)", (unsigned long)wm);
    CloseHandle(h_msg);

    SetProcessAffinityMask(GetCurrentProcess(), g_orig_proc_mask);
    if (g_sysinfo_buf) VirtualFree(g_sysinfo_buf, 0, MEM_RELEASE);

    /* Verify zero errors and non-starvation across all writers, readers, and suspender */
    CHECK(g_churn_errs == 0, "churn_errs=%ld", (long)g_churn_errs);
    CHECK(g_aff_errs == 0, "aff_errs=%ld", (long)g_aff_errs);
    CHECK(g_snap_errs == 0, "snap_errs=%ld", (long)g_snap_errs);
    CHECK(g_sysinfo_errs == 0, "sysinfo_errs=%ld", (long)g_sysinfo_errs);
    CHECK(g_tls_errs == 0, "tls_errs=%ld", (long)g_tls_errs);
    CHECK(g_u32_errs == 0, "u32_errs=%ld", (long)g_u32_errs);
    CHECK(g_susp_errs == 0, "susp_errs=%ld", (long)g_susp_errs);

    CHECK(g_churn_iters >= 20, "churn writer starved: iters=%ld", (long)g_churn_iters);
    CHECK(g_aff_iters >= 20, "affinity writer starved: iters=%ld", (long)g_aff_iters);
    CHECK(g_snap_iters >= 20, "toolhelp reader starved: iters=%ld", (long)g_snap_iters);
    CHECK(g_sysinfo_iters >= 20, "sysinfo reader starved: iters=%ld", (long)g_sysinfo_iters);
    CHECK(g_tls_iters >= 20, "tls reader starved: iters=%ld", (long)g_tls_iters);
    CHECK(g_u32_iters >= 20, "user32 reader starved: iters=%ld", (long)g_u32_iters);
    CHECK(g_susp_iters >= 20, "suspender starved: iters=%ld", (long)g_susp_iters);
    CHECK(g_msg_received > 0, "msg_target received 0 messages");

    printf("iters: churn=%ld aff=%ld snap=%ld sysinfo=%ld tls=%ld u32=%ld susp=%ld msgs=%ld\n",
           (long)g_churn_iters, (long)g_aff_iters, (long)g_snap_iters,
           (long)g_sysinfo_iters, (long)g_tls_iters, (long)g_u32_iters,
           (long)g_susp_iters, (long)g_msg_received);

    if (g_fail) {
        printf("TEST_WAVE_BS_THREADS_RWLOCK_1439 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_WAVE_BS_THREADS_RWLOCK_1439 OK\n");
    return 0;
}
