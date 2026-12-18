/* wave_1145_tsan_races.c: focused multi-threaded regression tests pinning every
 * ThreadSanitizer (SAN=tsan) data race fixed in Bug-Hunting Pass #2:
 *   1. sync.cpp: q.signaled, obj_maybe_signaled (event/timer/mutex/semaphore/thread),
 *      handle_access/handle_flags, CRITICAL_SECTION::OwningThread/RecursionCount
 *   2. kernel32_vm.cpp: seqlock AVL tree (vm_read/region_find/region_next vs
 *      region_insert/region_erase/region_set/avl_rot_*)
 *   3. kernel32_heap.cpp: xh_csize vs xh_release/xh_take, lfh->pool/npool, peek_inline
 *   4. loader.cpp: modtab_update vs GetModuleHandleExW(FROM_ADDRESS)
 *   5. spawn.cpp: u.process.exited concurrent child/job teardown
 *   6. uring.cpp + iocp.cpp: setup_locked state + overlapped pipe I/O InternalHigh
 *   7. user32_xlate.cpp + user32_msg.cpp: q->sent + w->destroyed
 *   8. winmm_wave.cpp + kernel32_ext.cpp: WAVEHDR::dwFlags (Beep / waveOut)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        InterlockedIncrement(&g_fail); \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
    } \
} while (0)

typedef BOOL (WINAPI *fn_rtl_cs_t)(CRITICAL_SECTION *);

/* ---- 1. sync.cpp races ---- */
struct sync_ctx {
    HANDLE ev_auto, ev_man, sem, mtx, timer;
    CRITICAL_SECTION cs;
    fn_rtl_cs_t is_locked, is_locked_by_thread;
    volatile LONG stop;
};

static DWORD WINAPI sync_signaler(LPVOID arg)
{
    struct sync_ctx *c = (struct sync_ctx *)arg;
    LARGE_INTEGER due;
    due.QuadPart = -10000LL; /* 1 ms */
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        SetEvent(c->ev_auto);
        SetEvent(c->ev_man);
        ResetEvent(c->ev_man);
        PulseEvent(c->ev_man);
        ReleaseSemaphore(c->sem, 1, NULL);
        if (WaitForSingleObject(c->mtx, 0) == WAIT_OBJECT_0) ReleaseMutex(c->mtx);
        if ((i & 31) == 0) SetWaitableTimer(c->timer, &due, 0, NULL, NULL, FALSE);
        SetHandleInformation(c->ev_auto, HANDLE_FLAG_INHERIT, (i & 1) ? HANDLE_FLAG_INHERIT : 0);
        EnterCriticalSection(&c->cs);
        if (c->is_locked_by_thread) CHECK(c->is_locked_by_thread(&c->cs), "cs locked by thread");
        LeaveCriticalSection(&c->cs);
        if (TryEnterCriticalSection(&c->cs)) LeaveCriticalSection(&c->cs);
    }
    return 0;
}

static DWORD WINAPI sync_waiter(LPVOID arg)
{
    struct sync_ctx *c = (struct sync_ctx *)arg;
    HANDLE hs[3] = { c->ev_auto, c->sem, c->mtx };
    DWORD flags = 0;
    for (int i = 0; i < 300 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        DWORD r = WaitForMultipleObjects(3, hs, TRUE, 2);
        if (r == WAIT_OBJECT_0) ReleaseMutex(c->mtx);
        WaitForSingleObject(c->ev_man, 0);
        WaitForSingleObject(c->timer, 0);
        GetHandleInformation(c->ev_auto, &flags);
        if (c->is_locked) (void)c->is_locked(&c->cs);
        if (c->is_locked_by_thread) (void)c->is_locked_by_thread(&c->cs);
        EnterCriticalSection(&c->cs);
        LeaveCriticalSection(&c->cs);
    }
    return 0;
}

static void test_sync_races(void)
{
    struct sync_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ev_auto = CreateEventW(NULL, FALSE, FALSE, NULL);
    ctx.ev_man = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.sem = CreateSemaphoreW(NULL, 0, 64, NULL);
    ctx.mtx = CreateMutexW(NULL, FALSE, NULL);
    ctx.timer = CreateWaitableTimerW(NULL, FALSE, NULL);
    InitializeCriticalSection(&ctx.cs);
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    ctx.is_locked = (fn_rtl_cs_t)(void *)GetProcAddress(ntdll, "RtlIsCriticalSectionLocked");
    ctx.is_locked_by_thread = (fn_rtl_cs_t)(void *)GetProcAddress(ntdll, "RtlIsCriticalSectionLockedByThread");
    CHECK(ctx.ev_auto && ctx.ev_man && ctx.sem && ctx.mtx && ctx.timer, "sync create");

    HANDLE th[4];
    th[0] = CreateThread(NULL, 0, sync_signaler, &ctx, 0, NULL);
    th[1] = CreateThread(NULL, 0, sync_signaler, &ctx, 0, NULL);
    th[2] = CreateThread(NULL, 0, sync_waiter, &ctx, 0, NULL);
    th[3] = CreateThread(NULL, 0, sync_waiter, &ctx, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    DeleteCriticalSection(&ctx.cs);
    CloseHandle(ctx.timer);
    CloseHandle(ctx.mtx);
    CloseHandle(ctx.sem);
    CloseHandle(ctx.ev_man);
    CloseHandle(ctx.ev_auto);
}

/* ---- 2. kernel32_vm.cpp seqlock AVL races ---- */
struct vm_ctx {
    void *volatile bases[16];
    volatile LONG stop;
};

static DWORD WINAPI vm_writer(LPVOID arg)
{
    struct vm_ctx *c = (struct vm_ctx *)arg;
    for (int i = 0; i < 120; i++) {
        int slot = i & 15;
        void *p = VirtualAlloc(NULL, 65536, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (!p) continue;
        InterlockedExchangePointer((PVOID volatile *)&c->bases[slot], p);
        DWORD old = 0;
        VirtualProtect((BYTE *)p + 4096, 4096, PAGE_READONLY, &old);
        VirtualProtect((BYTE *)p + 8192, 4096, PAGE_READWRITE | PAGE_GUARD, &old);
        VirtualProtect((BYTE *)p + 4096, 8192, PAGE_READWRITE, &old);
        void *prev = InterlockedExchangePointer((PVOID volatile *)&c->bases[slot], NULL);
        if (prev) VirtualFree(prev, 0, MEM_RELEASE);
    }
    return 0;
}

static DWORD WINAPI vm_reader(LPVOID arg)
{
    struct vm_ctx *c = (struct vm_ctx *)arg;
    MEMORY_BASIC_INFORMATION mbi;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        for (int i = 0; i < 16; i++) {
            void *p = InterlockedCompareExchangePointer((PVOID volatile *)&c->bases[i], NULL, NULL);
            if (p) {
                VirtualQuery(p, &mbi, sizeof(mbi));
                VirtualQuery((BYTE *)p + 4096, &mbi, sizeof(mbi));
            }
        }
        SwitchToThread();
    }
    return 0;
}

static void test_vm_seqlock_races(void)
{
    struct vm_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    HANDLE w1 = CreateThread(NULL, 0, vm_writer, &ctx, 0, NULL);
    HANDLE w2 = CreateThread(NULL, 0, vm_writer, &ctx, 0, NULL);
    HANDLE r1 = CreateThread(NULL, 0, vm_reader, &ctx, 0, NULL);
    HANDLE r2 = CreateThread(NULL, 0, vm_reader, &ctx, 0, NULL);
    WaitForSingleObject(w1, 15000);
    WaitForSingleObject(w2, 15000);
    InterlockedExchange(&ctx.stop, 1);
    WaitForSingleObject(r1, 15000);
    WaitForSingleObject(r2, 15000);
    CloseHandle(w1); CloseHandle(w2); CloseHandle(r1); CloseHandle(r2);
    for (int i = 0; i < 16; i++) if (ctx.bases[i]) VirtualFree(ctx.bases[i], 0, MEM_RELEASE);
}

/* ---- 3. kernel32_heap.cpp LFH + xheap races ---- */
struct heap_ctx {
    HANDLE priv;
    void *volatile shared[32];
};

static DWORD WINAPI heap_worker(LPVOID arg)
{
    struct heap_ctx *c = (struct heap_ctx *)arg;
    HANDLE ph = GetProcessHeap();
    void *local[32];
    memset(local, 0, sizeof(local));
    for (int round = 0; round < 60; round++) {
        for (int i = 0; i < 32; i++) {
            size_t sz = (i & 3) == 0 ? 20480u + (size_t)((round + i) & 15) * 64u : 24u + (size_t)(i * 48);
            HANDLE h = (i & 1) ? ph : c->priv;
            void *p = HeapAlloc(h, 0, sz);
            CHECK(p != NULL, "HeapAlloc");
            if (p) {
                memset(p, (int)(round + i), sz < 64 ? sz : 64);
                if ((i & 7) == 1) {
                    void *q = HeapReAlloc(h, 0, p, sz + 128);
                    CHECK(q != NULL, "HeapReAlloc");
                    if (q) p = q;
                }
            }
            if ((i & 3) == 2) {
                void *old = InterlockedExchangePointer((PVOID volatile *)&c->shared[i], p);
                if (old) CHECK(HeapFree(h, 0, old), "HeapFree cross-thread");
            } else {
                local[i] = p;
            }
        }
        for (int i = 0; i < 32; i++) {
            if (local[i]) {
                HANDLE h = (i & 1) ? ph : c->priv;
                CHECK(HeapFree(h, 0, local[i]), "HeapFree local");
                local[i] = NULL;
            }
        }
    }
    return 0;
}

static void test_heap_races(void)
{
    struct heap_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.priv = HeapCreate(0, 65536, 0);
    CHECK(ctx.priv != NULL, "HeapCreate");
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, heap_worker, &ctx, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    HANDLE ph = GetProcessHeap();
    for (int i = 0; i < 32; i++) {
        if (ctx.shared[i]) HeapFree((i & 1) ? ph : ctx.priv, 0, ctx.shared[i]);
    }
    CHECK(HeapDestroy(ctx.priv), "HeapDestroy");
}

/* ---- 4. loader.cpp modtab_update vs GetModuleHandleExW(FROM_ADDRESS) ---- */
static volatile LONG g_ldr_stop = 0;

static DWORD WINAPI ldr_reader(LPVOID arg)
{
    (void)arg;
    HMODULE hm = NULL;
    while (!InterlockedCompareExchange(&g_ldr_stop, 0, 0)) {
        if (GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCWSTR)(void *)&test_heap_races, &hm)) {
            CHECK(hm != NULL, "GetModuleHandleExW self");
        }
        SwitchToThread();
    }
    return 0;
}

static void test_loader_modtab_races(void)
{
    static const WCHAR *const dlls[] = { L"version.dll", L"psapi.dll", L"lz32.dll", L"msimg32.dll" };
    g_ldr_stop = 0;
    HANDLE r1 = CreateThread(NULL, 0, ldr_reader, NULL, 0, NULL);
    HANDLE r2 = CreateThread(NULL, 0, ldr_reader, NULL, 0, NULL);
    for (int i = 0; i < 30; i++) {
        HMODULE m = LoadLibraryW(dlls[i & 3]);
        if (m) FreeLibrary(m);
    }
    InterlockedExchange(&g_ldr_stop, 1);
    WaitForSingleObject(r1, 10000);
    WaitForSingleObject(r2, 10000);
    CloseHandle(r1); CloseHandle(r2);
}

/* ---- 5. spawn.cpp u.process.exited concurrent child + job ---- */
struct spawn_ctx {
    WCHAR exe[MAX_PATH];
    HANDLE job;
};

static DWORD WINAPI spawn_worker(LPVOID arg)
{
    struct spawn_ctx *c = (struct spawn_ctx *)arg;
    for (int i = 0; i < 6; i++) {
        WCHAR cmd[MAX_PATH + 32];
        wsprintfW(cmd, L"\"%ls\" --child", c->exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof(si));
        memset(&pi, 0, sizeof(pi));
        si.cb = sizeof(si);
        if (CreateProcessW(c->exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            AssignProcessToJobObject(c->job, pi.hProcess);
            WaitForSingleObject(pi.hProcess, 10000);
            DWORD ec = 99;
            CHECK(GetExitCodeProcess(pi.hProcess, &ec) && ec == 0, "child exit code 0");
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        } else {
            CHECK(0, "CreateProcessW child");
        }
    }
    return 0;
}

static void test_spawn_exited_races(void)
{
    struct spawn_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    CHECK(GetModuleFileNameW(NULL, ctx.exe, MAX_PATH) > 0, "GetModuleFileNameW");
    ctx.job = CreateJobObjectW(NULL, NULL);
    CHECK(ctx.job != NULL, "CreateJobObjectW");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION jli;
    memset(&jli, 0, sizeof(jli));
    jli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    CHECK(SetInformationJobObject(ctx.job, JobObjectExtendedLimitInformation, &jli, sizeof(jli)), "SetInfoJob");
    HANDLE t1 = CreateThread(NULL, 0, spawn_worker, &ctx, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, spawn_worker, &ctx, 0, NULL);
    WaitForSingleObject(t1, 20000);
    WaitForSingleObject(t2, 20000);
    CloseHandle(t1); CloseHandle(t2);
    CloseHandle(ctx.job);
}

/* ---- 6. uring.cpp + iocp.cpp concurrent overlapped pipe I/O ---- */
static DWORD WINAPI pipe_ov_worker(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    WCHAR name[128];
    wsprintfW(name, L"\\\\.\\pipe\\tt_wave1145_%lu_%d", (unsigned long)GetCurrentProcessId(), id);
    HANDLE srv = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    if (srv == INVALID_HANDLE_VALUE) return 0;
    OVERLAPPED ovc, ovr;
    memset(&ovc, 0, sizeof(ovc));
    memset(&ovr, 0, sizeof(ovr));
    ovc.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ovr.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL conn = ConnectNamedPipe(srv, &ovc);
    DWORD gle = GetLastError();
    CHECK(conn || gle == ERROR_IO_PENDING || gle == ERROR_PIPE_CONNECTED, "ConnectNamedPipe");
    HANDLE cli = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe");
    if (cli != INVALID_HANDLE_VALUE) {
        DWORD tr = 0;
        if (!conn && gle == ERROR_IO_PENDING) CHECK(GetOverlappedResult(srv, &ovc, &tr, TRUE), "ConnectNamedPipe GOR");
        for (int i = 0; i < 32; i++) {
            char rbuf[16] = {0}, wbuf[16] = "tsan-uring-ok!";
            DWORD n = 0;
            ResetEvent(ovr.hEvent);
            BOOL rd = ReadFile(srv, rbuf, 14, &n, &ovr);
            DWORD rgle = GetLastError();
            CHECK(rd || rgle == ERROR_IO_PENDING, "ReadFile ov");
            DWORD wn = 0;
            OVERLAPPED ovw;
            memset(&ovw, 0, sizeof(ovw));
            ovw.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            BOOL wr = WriteFile(cli, wbuf, 14, &wn, &ovw);
            if (!wr && GetLastError() == ERROR_IO_PENDING) GetOverlappedResult(cli, &ovw, &wn, TRUE);
            CloseHandle(ovw.hEvent);
            if (!rd && rgle == ERROR_IO_PENDING) CHECK(GetOverlappedResult(srv, &ovr, &n, TRUE), "ReadFile GOR");
            CHECK(n == 14 && memcmp(rbuf, wbuf, 14) == 0, "pipe ov payload");
        }
        CloseHandle(cli);
    }
    CloseHandle(ovr.hEvent);
    CloseHandle(ovc.hEvent);
    CloseHandle(srv);
    return 0;
}

static void test_uring_iocp_races(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, pipe_ov_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
}

/* ---- 7. user32_xlate.cpp + user32_msg.cpp q->sent + w->destroyed ---- */
struct u32_ctx {
    HWND volatile hwnd;
    HANDLE ready;
    volatile LONG stop;
};

static DWORD WINAPI u32_sender(LPVOID arg)
{
    struct u32_ctx *c = (struct u32_ctx *)arg;
    WaitForSingleObject(c->ready, 5000);
    for (int i = 0; i < 200 && !InterlockedCompareExchange(&c->stop, 0, 0); i++) {
        HWND h = (HWND)InterlockedCompareExchangePointer((PVOID volatile *)&c->hwnd, NULL, NULL);
        if (!h) break;
        DWORD_PTR res = 0;
        SendNotifyMessageW(h, WM_NULL, (WPARAM)i, 0);
        SendMessageTimeoutW(h, WM_NULL, (WPARAM)i, 0, SMTO_ABORTIFHUNG, 50, &res);
    }
    return 0;
}

static void test_user32_sent_destroy_races(void)
{
    struct u32_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    HWND h = CreateWindowExW(0, L"STATIC", L"w1145", 0, 0, 0, 16, 16, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExW HWND_MESSAGE");
    if (h) {
        InterlockedExchangePointer((PVOID volatile *)&ctx.hwnd, h);
        HANDLE t = CreateThread(NULL, 0, u32_sender, &ctx, 0, NULL);
        SetEvent(ctx.ready);
        MSG m;
        for (int i = 0; i < 200; i++) {
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
            if (i == 120) {
                InterlockedExchangePointer((PVOID volatile *)&ctx.hwnd, NULL);
                DestroyWindow(h);
                h = NULL;
            }
            Sleep(0);
        }
        InterlockedExchange(&ctx.stop, 1);
        WaitForSingleObject(t, 10000);
        CloseHandle(t);
        if (h) DestroyWindow(h);
    }
    CloseHandle(ctx.ready);
}

/* ---- 8. winmm_wave.cpp + kernel32_ext.cpp WAVEHDR::dwFlags ---- */
static void test_winmm_beep_races(void)
{
    /* Exercises Beep() -> waveOutWrite + pump thread WHDR_DONE polling; succeeds even on null audio. */
    CHECK(Beep(440, 20), "Beep(440, 20)");
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child") == 0) return 0;
    test_sync_races();
    test_vm_seqlock_races();
    test_heap_races();
    test_loader_modtab_races();
    test_spawn_exited_races();
    test_uring_iocp_races();
    test_user32_sent_destroy_races();
    test_winmm_beep_races();
    if (g_fail) {
        fprintf(stderr, "WAVE_1145 FAILED (%ld errors)\n", (long)g_fail);
        return 1;
    }
    printf("WAVE_1145 OK\n");
    return 0;
}
