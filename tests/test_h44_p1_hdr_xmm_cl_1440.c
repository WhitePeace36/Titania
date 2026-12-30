/*
 * Regression test for H44-PRF-01, H44-PRF-02, H46-RMW-01, H46-RMW-04,
 * H46-RMW-10, and H46-SIB-22:
 *   - Zero-RMW empty-port fast paths for GQCS, GQCSEx, NtRemoveIoCompletion(Ex),
 *     and NtQueryIoCompletion (including access rights, probe order, tagged handles,
 *     alertable APC delivery, limited ports, and concurrent close/reuse ABA stress).
 *   - Cache-line partitioned tt_object & tt_thread sync + async pipe/IOCP +
 *     SuspendThread/ResumeThread stress (verifying tt_nosuspend_leave & msgq_region_leave
 *     signal fences and life_seq preservation across tt_object recycling).
 *   - WINAPI ABI parity for codepage, user32 window, CRT invalid-parameter, and
 *     Winsock helpers with x64 XMM6-15 non-volatile register preservation checks.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " __VA_ARGS__, __LINE__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    union { LONG Status; PVOID Pointer; };
    ULONG_PTR Information;
} MY_IOSB;

typedef struct {
    ULONG_PTR CompletionKey;
    ULONG_PTR CompletionValue;
    MY_IOSB IoStatusBlock;
} MY_FIOCI;

typedef LONG (WINAPI *PFN_NtQueryIoCompletion)(HANDLE, ULONG, PVOID, ULONG, ULONG *);
typedef LONG (WINAPI *PFN_NtRemoveIoCompletion)(HANDLE, ULONG_PTR *, PVOID *, MY_IOSB *, LARGE_INTEGER *);
typedef LONG (WINAPI *PFN_NtRemoveIoCompletionEx)(HANDLE, MY_FIOCI *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN);

static PFN_NtQueryIoCompletion pNtQueryIoCompletion;
static PFN_NtRemoveIoCompletion pNtRemoveIoCompletion;
static PFN_NtRemoveIoCompletionEx pNtRemoveIoCompletionEx;

static volatile LONG g_apc_hits = 0;
static void CALLBACK test_apc_fn(ULONG_PTR arg)
{
    InterlockedAdd(&g_apc_hits, (LONG)arg);
}

static void test_iocp_zero_rmw_fastpaths(void)
{
    HANDLE h = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(h != NULL, "CreateIoCompletionPort failed: %lu", GetLastError());
    if (!h) return;

    /* 1. GQCS(0) on empty port: *ov cleared to NULL, WAIT_TIMEOUT */
    DWORD bytes = 0x1234;
    ULONG_PTR key = 0x5678;
    LPOVERLAPPED ov = (LPOVERLAPPED)(uintptr_t)0xDEADBEEFu;
    SetLastError(0);
    BOOL ok = GetQueuedCompletionStatus(h, &bytes, &key, &ov, 0);
    CHECK(!ok && GetLastError() == WAIT_TIMEOUT && ov == NULL,
          "GQCS(0) empty: ok=%d err=%lu ov=%p", ok, GetLastError(), (void *)ov);

    /* Tagged handle (low 2 bits ignored by kernel) */
    HANDLE h_tag = (HANDLE)((uintptr_t)h | 3u);
    ov = (LPOVERLAPPED)(uintptr_t)0xCAFEBABEu;
    SetLastError(0);
    ok = GetQueuedCompletionStatus(h_tag, &bytes, &key, &ov, 0);
    CHECK(!ok && GetLastError() == WAIT_TIMEOUT && ov == NULL,
          "GQCS(0) tagged empty: ok=%d err=%lu ov=%p", ok, GetLastError(), (void *)ov);

    /* 2. GQCSEx(0, FALSE/TRUE) on empty port: *removed = 0, WAIT_TIMEOUT */
    OVERLAPPED_ENTRY entries[4];
    ULONG removed = 777;
    SetLastError(0);
    ok = GetQueuedCompletionStatusEx(h, entries, 4, &removed, 0, FALSE);
    CHECK(!ok && GetLastError() == WAIT_TIMEOUT && removed == 0,
          "GQCSEx(0, FALSE) empty: ok=%d err=%lu removed=%lu", ok, GetLastError(), removed);

    removed = 888;
    SetLastError(0);
    ok = GetQueuedCompletionStatusEx(h, entries, 4, &removed, 0, TRUE);
    CHECK(!ok && GetLastError() == WAIT_TIMEOUT && removed == 0,
          "GQCSEx(0, TRUE) empty: ok=%d err=%lu removed=%lu", ok, GetLastError(), removed);

    /* Alertable GQCSEx(0, TRUE) MUST still deliver queued user APC */
    g_apc_hits = 0;
    CHECK(QueueUserAPC(test_apc_fn, GetCurrentThread(), 3) != 0, "QueueUserAPC failed");
    removed = 555;
    SetLastError(0);
    ok = GetQueuedCompletionStatusEx(h, entries, 4, &removed, 0, TRUE);
    CHECK(!ok && GetLastError() == WAIT_IO_COMPLETION && removed == 0 && g_apc_hits == 3,
          "GQCSEx(0, TRUE) APC: ok=%d err=%lu removed=%lu hits=%ld", ok, GetLastError(), removed, g_apc_hits);

    /* 3. NtQueryIoCompletion empty -> non-empty -> empty */
    ULONG depth = 0x9999, ret_len = 0x8888;
    LONG st = pNtQueryIoCompletion(h, 0, &depth, sizeof(depth), &ret_len);
    CHECK(st == 0 && depth == 0 && ret_len == sizeof(ULONG),
          "NtQueryIoCompletion empty: st=0x%08lx depth=%lu ret=%lu", (unsigned long)st, depth, ret_len);

    /* Unaligned ret_len on empty fast path */
    BYTE unaligned_buf[8];
    memset(unaligned_buf, 0xAA, sizeof(unaligned_buf));
    st = pNtQueryIoCompletion(h, 0, &depth, sizeof(depth), (ULONG *)(unaligned_buf + 1));
    ULONG uret = 0;
    memcpy(&uret, unaligned_buf + 1, sizeof(uret));
    CHECK(st == 0 && depth == 0 && uret == sizeof(ULONG),
          "NtQueryIoCompletion unaligned ret_len: st=0x%08lx uret=%lu", (unsigned long)st, uret);

    /* 4. NtRemoveIoCompletion(0) & NtRemoveIoCompletionEx(0) */
    LARGE_INTEGER zero;
    zero.QuadPart = 0;
    ULONG_PTR rkey = 0;
    PVOID rctx = NULL;
    MY_IOSB iosb;
    memset(&iosb, 0, sizeof(iosb));
    st = pNtRemoveIoCompletion(h, &rkey, &rctx, &iosb, &zero);
    CHECK(st == 0x102L, "NtRemoveIoCompletion(0) empty: st=0x%08lx", (unsigned long)st);

    /* Handle-before-probe precedence: invalid handle + bad out pointers -> INVALID_HANDLE / TYPE_MISMATCH */
    st = pNtRemoveIoCompletion((HANDLE)(LONG_PTR)-1, NULL, NULL, NULL, &zero);
    CHECK(st == (LONG)0xC0000024L, "NtRemoveIoCompletion(-1, NULLs): st=0x%08lx", (unsigned long)st);
    st = pNtRemoveIoCompletion(NULL, NULL, NULL, NULL, &zero);
    CHECK(st == (LONG)0xC0000008L, "NtRemoveIoCompletion(NULL, NULLs): st=0x%08lx", (unsigned long)st);
    /* Valid empty handle + NULL out pointer -> ACCESS_VIOLATION */
    st = pNtRemoveIoCompletion(h, NULL, &rctx, &iosb, &zero);
    CHECK(st == (LONG)0xC0000005L, "NtRemoveIoCompletion(valid, NULL key): st=0x%08lx", (unsigned long)st);

    MY_FIOCI fioci[4];
    ULONG written = 444;
    st = pNtRemoveIoCompletionEx(h, fioci, 4, &written, &zero, FALSE);
    CHECK(st == 0x102L && written == 0, "NtRemoveIoCompletionEx(0) empty: st=0x%08lx w=%lu", (unsigned long)st, written);
    st = pNtRemoveIoCompletionEx((HANDLE)(LONG_PTR)-1, NULL, 1, NULL, &zero, FALSE);
    CHECK(st == (LONG)0xC0000024L, "NtRemoveIoCompletionEx(-1, NULLs): st=0x%08lx", (unsigned long)st);
    st = pNtRemoveIoCompletionEx(h, NULL, 1, &written, &zero, FALSE);
    CHECK(st == (LONG)0xC0000005L, "NtRemoveIoCompletionEx(valid, NULL info): st=0x%08lx", (unsigned long)st);

    /* PAGE_GUARD timeout precedence: invalid handle / bad out ptr must NOT disarm guard; valid empty handle must return 0x80000001 */
    LARGE_INTEGER *gp = (LARGE_INTEGER *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(gp != NULL, "VirtualAlloc PAGE_GUARD timeout failed");
    if (gp) {
        DWORD oldp = 0;
        gp->QuadPart = 0;
        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD 1");
        /* Invalid handle: must fail handle check without disarming guard */
        st = pNtRemoveIoCompletion((HANDLE)(LONG_PTR)-1, &rkey, &rctx, &iosb, gp);
        CHECK(st == (LONG)0xC0000024L, "NtRemoveIoCompletion(-1, PAGE_GUARD): st=0x%08lx", (unsigned long)st);
        /* Bad out pointer on valid empty handle: must fail out-ptr probe without disarming guard */
        st = pNtRemoveIoCompletion(h, NULL, &rctx, &iosb, gp);
        CHECK(st == (LONG)0xC0000005L, "NtRemoveIoCompletion(valid, NULL key, PAGE_GUARD): st=0x%08lx", (unsigned long)st);
        /* Valid empty handle + valid out ptrs: guard must still be armed -> STATUS_GUARD_PAGE_VIOLATION (0x80000001) */
        st = pNtRemoveIoCompletion(h, &rkey, &rctx, &iosb, gp);
        CHECK(st == (LONG)0x80000001L, "NtRemoveIoCompletion(valid, PAGE_GUARD): st=0x%08lx", (unsigned long)st);
        /* Guard now disarmed -> second call succeeds with STATUS_TIMEOUT */
        st = pNtRemoveIoCompletion(h, &rkey, &rctx, &iosb, gp);
        CHECK(st == 0x102L, "NtRemoveIoCompletion(valid, disarmed guard): st=0x%08lx", (unsigned long)st);

        /* Same for NtRemoveIoCompletionEx */
        CHECK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &oldp), "VirtualProtect PAGE_GUARD 2");
        st = pNtRemoveIoCompletionEx((HANDLE)(LONG_PTR)-1, fioci, 4, &written, gp, FALSE);
        CHECK(st == (LONG)0xC0000024L, "NtRemoveIoCompletionEx(-1, PAGE_GUARD): st=0x%08lx", (unsigned long)st);
        st = pNtRemoveIoCompletionEx(h, NULL, 1, &written, gp, FALSE);
        CHECK(st == (LONG)0xC0000005L, "NtRemoveIoCompletionEx(valid, NULL info, PAGE_GUARD): st=0x%08lx", (unsigned long)st);
        st = pNtRemoveIoCompletionEx(h, fioci, 4, &written, gp, FALSE);
        CHECK(st == (LONG)0x80000001L, "NtRemoveIoCompletionEx(valid, PAGE_GUARD): st=0x%08lx", (unsigned long)st);
        st = pNtRemoveIoCompletionEx(h, fioci, 4, &written, gp, FALSE);
        CHECK(st == 0x102L && written == 0, "NtRemoveIoCompletionEx(valid, disarmed guard): st=0x%08lx w=%lu", (unsigned long)st, written);

        /* Non-zero timeout on valid empty handle (already_probed -> slow path) */
        LARGE_INTEGER rel1;
        rel1.QuadPart = -10000LL; /* 1 ms */
        st = pNtRemoveIoCompletion(h, &rkey, &rctx, &iosb, &rel1);
        CHECK(st == 0x102L, "NtRemoveIoCompletion(valid, -1ms): st=0x%08lx", (unsigned long)st);
        st = pNtRemoveIoCompletionEx(h, fioci, 4, &written, &rel1, FALSE);
        CHECK(st == 0x102L && written == 0, "NtRemoveIoCompletionEx(valid, -1ms): st=0x%08lx w=%lu", (unsigned long)st, written);

        VirtualFree(gp, 0, MEM_RELEASE);
    }

    /* Alertable NtRemoveIoCompletionEx(0, TRUE) MUST still deliver APC */
    g_apc_hits = 0;
    CHECK(QueueUserAPC(test_apc_fn, GetCurrentThread(), 5) != 0, "QueueUserAPC failed");
    written = 333;
    st = pNtRemoveIoCompletionEx(h, fioci, 4, &written, &zero, TRUE);
    CHECK(st == 0xC0L && written == 0 && g_apc_hits == 5,
          "NtRemoveIoCompletionEx(0, TRUE) APC: st=0x%08lx w=%lu hits=%ld", (unsigned long)st, written, g_apc_hits);

    /* 5. Access rights enforcement on zero-RMW fast paths */
    HANDLE h_qonly = NULL, h_monly = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &h_qonly, 0x1 /* IO_COMPLETION_QUERY_STATE */, FALSE, 0),
          "DupHandle query-only failed");
    CHECK(DuplicateHandle(GetCurrentProcess(), h, GetCurrentProcess(), &h_monly, 0x2 /* IO_COMPLETION_MODIFY_STATE */, FALSE, 0),
          "DupHandle modify-only failed");

    if (h_qonly) {
        depth = 99;
        st = pNtQueryIoCompletion(h_qonly, 0, &depth, sizeof(depth), NULL);
        CHECK(st == 0 && depth == 0, "NtQueryIoCompletion(qonly): st=0x%08lx depth=%lu", (unsigned long)st, depth);
        SetLastError(0);
        ok = GetQueuedCompletionStatus(h_qonly, &bytes, &key, &ov, 0);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "GQCS(qonly, 0): ok=%d err=%lu", ok, GetLastError());
        SetLastError(0);
        ok = GetQueuedCompletionStatusEx(h_qonly, entries, 4, &removed, 0, FALSE);
        CHECK(!ok && GetLastError() == ERROR_ACCESS_DENIED, "GQCSEx(qonly, 0): ok=%d err=%lu", ok, GetLastError());
        st = pNtRemoveIoCompletion(h_qonly, &rkey, &rctx, &iosb, &zero);
        CHECK(st == (LONG)0xC0000022L, "NtRemoveIoCompletion(qonly, 0): st=0x%08lx", (unsigned long)st);
        st = pNtRemoveIoCompletionEx(h_qonly, fioci, 4, &written, &zero, FALSE);
        CHECK(st == (LONG)0xC0000022L, "NtRemoveIoCompletionEx(qonly, 0): st=0x%08lx", (unsigned long)st);
        CloseHandle(h_qonly);
    }
    if (h_monly) {
        st = pNtQueryIoCompletion(h_monly, 0, &depth, sizeof(depth), NULL);
        CHECK(st == (LONG)0xC0000022L, "NtQueryIoCompletion(monly): st=0x%08lx", (unsigned long)st);
        SetLastError(0);
        ok = GetQueuedCompletionStatus(h_monly, &bytes, &key, &ov, 0);
        CHECK(!ok && GetLastError() == WAIT_TIMEOUT, "GQCS(monly, 0): ok=%d err=%lu", ok, GetLastError());
        CloseHandle(h_monly);
    }

    /* 6. Post -> Query depth -> Dequeue -> Query empty again */
    CHECK(PostQueuedCompletionStatus(h, 42, (ULONG_PTR)0x1122, (LPOVERLAPPED)(uintptr_t)0x3344), "PQCS 1 failed");
    CHECK(PostQueuedCompletionStatus(h, 84, (ULONG_PTR)0x5566, (LPOVERLAPPED)(uintptr_t)0x7788), "PQCS 2 failed");
    st = pNtQueryIoCompletion(h, 0, &depth, sizeof(depth), NULL);
    CHECK(st == 0 && depth == 2, "NtQueryIoCompletion depth==2: st=0x%08lx depth=%lu", (unsigned long)st, depth);

    ok = GetQueuedCompletionStatus(h, &bytes, &key, &ov, 0);
    CHECK(ok && bytes == 42 && key == 0x1122 && ov == (LPOVERLAPPED)(uintptr_t)0x3344,
          "GQCS(0) non-empty 1: ok=%d b=%lu k=%Ix ov=%p", ok, bytes, (size_t)key, (void *)ov);
    st = pNtRemoveIoCompletion(h, &rkey, &rctx, &iosb, &zero);
    CHECK(st == 0 && rkey == 0x5566 && rctx == (PVOID)(uintptr_t)0x7788 && iosb.Information == 84,
          "NtRemoveIoCompletion(0) non-empty 2: st=0x%08lx", (unsigned long)st);

    st = pNtQueryIoCompletion(h, 0, &depth, sizeof(depth), NULL);
    CHECK(st == 0 && depth == 0, "NtQueryIoCompletion drained: st=0x%08lx depth=%lu", (unsigned long)st, depth);
    SetLastError(0);
    ok = GetQueuedCompletionStatus(h, &bytes, &key, &ov, 0);
    CHECK(!ok && GetLastError() == WAIT_TIMEOUT && ov == NULL, "GQCS(0) after drain failed");

    /* 7. Concurrency-limited port (TT_IOCP_SLOW_LIMITED) */
    HANDLE h_lim = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(h_lim != NULL, "CreateIoCompletionPort(limit=1) failed");
    if (h_lim) {
        SetLastError(0);
        ok = GetQueuedCompletionStatus(h_lim, &bytes, &key, &ov, 0);
        CHECK(!ok && GetLastError() == WAIT_TIMEOUT && ov == NULL, "limited GQCS(0) empty");
        CHECK(PostQueuedCompletionStatus(h_lim, 7, 9, NULL), "limited PQCS");
        ok = GetQueuedCompletionStatus(h_lim, &bytes, &key, &ov, 0);
        CHECK(ok && bytes == 7 && key == 9, "limited GQCS(0) non-empty");
        CloseHandle(h_lim);
    }

    CloseHandle(h);
}

/* Concurrent close/reuse ABA stress (H46-RMW-01 + H46-RMW-04) */
static volatile LONG g_aba_stop = 0;
static volatile HANDLE g_aba_h = NULL;

static DWORD WINAPI aba_poller_thread(void *arg)
{
    (void)arg;
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED ov = NULL;
    OVERLAPPED_ENTRY ent[2];
    ULONG rem = 0, depth = 0, written = 0;
    MY_IOSB iosb;
    MY_FIOCI fioci[2];
    LARGE_INTEGER zero;
    zero.QuadPart = 0;

    while (!InterlockedCompareExchange(&g_aba_stop, 0, 0)) {
        HANDLE h = (HANDLE)InterlockedCompareExchangePointer((PVOID volatile *)&g_aba_h, NULL, NULL);
        if (!h) { SwitchToThread(); continue; }
        GetQueuedCompletionStatus(h, &bytes, &key, &ov, 0);
        GetQueuedCompletionStatusEx(h, ent, 2, &rem, 0, FALSE);
        pNtRemoveIoCompletion(h, &key, (PVOID *)&ov, &iosb, &zero);
        pNtRemoveIoCompletionEx(h, fioci, 2, &written, &zero, FALSE);
        pNtQueryIoCompletion(h, 0, &depth, sizeof(depth), NULL);
        WaitForSingleObject(h, 0);
    }
    return 0;
}

static void test_iocp_aba_stress(void)
{
    g_aba_stop = 0;
    g_aba_h = NULL;
    HANDLE th = CreateThread(NULL, 0, aba_poller_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread aba_poller failed");
    if (!th) return;

    for (int i = 0; i < 600; i++) {
        HANDLE p = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
        InterlockedExchangePointer((PVOID volatile *)&g_aba_h, p);
        if ((i & 3) == 0 && p) PostQueuedCompletionStatus(p, 1, 2, NULL);
        if (p) CloseHandle(p);
        HANDLE ev = CreateEventW(NULL, TRUE, (i & 1) != 0, NULL);
        InterlockedExchangePointer((PVOID volatile *)&g_aba_h, ev);
        if (ev) {
            SetEvent(ev);
            ResetEvent(ev);
            CloseHandle(ev);
        }
    }
    InterlockedExchangePointer((PVOID volatile *)&g_aba_h, NULL);
    InterlockedExchange(&g_aba_stop, 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "aba_poller timed out");
    CloseHandle(th);
}

/* H46-RMW-01 / H46-RMW-10 / H46-SIB-22: sync + overlapped pipe IOCP + Suspend/Resume stress */
static volatile LONG g_susp_stop = 0;
static volatile LONG g_susp_iters = 0;
static HANDLE g_susp_ev = NULL;
static HANDLE g_susp_sem = NULL;
static HANDLE g_susp_iocp = NULL;
static HANDLE g_susp_pipe_srv = INVALID_HANDLE_VALUE;
static HANDLE g_susp_pipe_cli = INVALID_HANDLE_VALUE;

static DWORD WINAPI sync_io_worker(void *arg)
{
    (void)arg;
    char wbuf[16] = "0123456789abcdef";
    char rbuf[16];
    OVERLAPPED ov;
    DWORD bytes = 0;
    ULONG_PTR key = 0;
    LPOVERLAPPED got_ov = NULL;

    while (!InterlockedCompareExchange(&g_susp_stop, 0, 0)) {
        SetEvent(g_susp_ev);
        WaitForSingleObject(g_susp_ev, 0);
        ResetEvent(g_susp_ev);
        WaitForSingleObject(g_susp_ev, 0);

        ReleaseSemaphore(g_susp_sem, 1, NULL);
        WaitForSingleObject(g_susp_sem, 100);

        memset(&ov, 0, sizeof(ov));
        DWORD wr = 0;
        WriteFile(g_susp_pipe_cli, wbuf, sizeof(wbuf), &wr, NULL);
        if (!ReadFile(g_susp_pipe_srv, rbuf, sizeof(rbuf), NULL, &ov)) {
            if (GetLastError() == ERROR_IO_PENDING) {
                GetQueuedCompletionStatus(g_susp_iocp, &bytes, &key, &got_ov, 1000);
            }
        } else {
            GetQueuedCompletionStatus(g_susp_iocp, &bytes, &key, &got_ov, 1000);
        }
        InterlockedIncrement(&g_susp_iters);
    }
    return 0;
}

static void test_cacheline_suspend_stress(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\titania_h44_cl_%lu", GetCurrentProcessId());
    g_susp_pipe_srv = CreateNamedPipeA(pname, PIPE_ACCESS_INBOUND | FILE_FLAG_OVERLAPPED,
                                       PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(g_susp_pipe_srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed: %lu", GetLastError());
    g_susp_iocp = CreateIoCompletionPort(g_susp_pipe_srv, NULL, 0xABCD, 0);
    CHECK(g_susp_iocp != NULL, "bind pipe to IOCP failed: %lu", GetLastError());
    g_susp_pipe_cli = CreateFileA(pname, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(g_susp_pipe_cli != INVALID_HANDLE_VALUE, "CreateFileA pipe failed: %lu", GetLastError());
    g_susp_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_susp_sem = CreateSemaphoreW(NULL, 0, 10, NULL);

    g_susp_stop = 0;
    g_susp_iters = 0;
    HANDLE th = CreateThread(NULL, 0, sync_io_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread sync_io_worker failed");
    if (th) {
        for (int i = 0; i < 60; i++) {
            DWORD sc = SuspendThread(th);
            CHECK(sc != (DWORD)-1, "SuspendThread failed: %lu", GetLastError());
            Sleep(1);
            DWORD rc = ResumeThread(th);
            CHECK(rc != (DWORD)-1, "ResumeThread failed: %lu", GetLastError());
            Sleep(1);
        }
        InterlockedExchange(&g_susp_stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "sync_io_worker hung after suspend stress");
        CHECK(g_susp_iters > 0, "sync_io_worker made no progress");
        CloseHandle(th);
    }

    CloseHandle(g_susp_ev);
    CloseHandle(g_susp_sem);
    CloseHandle(g_susp_pipe_cli);
    CloseHandle(g_susp_pipe_srv);
    CloseHandle(g_susp_iocp);
}

/* H44-PRF-01 / H44-PRF-02: WINAPI helper parity + x64 XMM6-15 preservation */
typedef void (__cdecl *PFN_iph)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
typedef PFN_iph (__cdecl *PFN_set_iph)(PFN_iph);
typedef int (__cdecl *PFN_strcpy_s)(char *, size_t, const char *);

static volatile LONG g_iph_called = 0;
static void __cdecl my_iph(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned int d, uintptr_t e)
{
    (void)a; (void)b; (void)c; (void)d; (void)e;
    InterlockedIncrement(&g_iph_called);
}

static void exercise_winapi_helpers(void)
{
    /* 1. Codepage helpers (tt_w2u, tt_u2w, tt_a2w, tt_utf8_to_utf16, tt_cp_ascii) */
    WCHAR wbuf[64];
    int wn = MultiByteToWideChar(CP_UTF8, 0, "hello-\xC3\xA9-world", -1, wbuf, 64);
    CHECK(wn == 14 && wbuf[6] == 0x00E9, "MultiByteToWideChar UTF-8: wn=%d ch=0x%x", wn, wbuf[6]);
    char abuf[64];
    int an = WideCharToMultiByte(CP_UTF8, 0, wbuf, -1, abuf, 64, NULL, NULL);
    CHECK(an == 15 && strcmp(abuf, "hello-\xC3\xA9-world") == 0, "WideCharToMultiByte UTF-8: an=%d", an);

    char evname[64];
    snprintf(evname, sizeof(evname), "Local\\tt_h44_ev_%lu", GetCurrentProcessId());
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, evname);
    CHECK(ev != NULL, "CreateEventA failed: %lu", GetLastError());
    if (ev) CloseHandle(ev);

    /* 2. User32 tt_window_get / tt_xwin_owner / msgq_region_leave */
    HWND hw = CreateWindowExW(0, L"STATIC", L"h44", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hw != NULL && IsWindow(hw), "CreateWindowExW message-only failed: %lu", GetLastError());
    if (hw) {
        CHECK(GetWindowLongW(hw, GWL_STYLE) != 0 || GetLastError() == 0, "GetWindowLongW failed");
        CHECK(!IsWindow((HWND)(uintptr_t)0x12345678u), "IsWindow bogus hwnd");
        CHECK(DestroyWindow(hw), "DestroyWindow failed");
    }

    /* 3. Winsock tt_ws2::not_started / set_wsa / user_writable */
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");
    WSASetLastError(WSAEINVAL);
    CHECK(WSAGetLastError() == WSAEINVAL, "WSASetLastError/GetLastError mismatch");
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "socket failed: %d", WSAGetLastError());
    if (s != INVALID_SOCKET) {
        int bad = sendto(s, "x", 1, 0, (const struct sockaddr *)(uintptr_t)0x1000, 16);
        CHECK(bad == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "sendto bad addr: %d", WSAGetLastError());
        closesocket(s);
    }
    WSACleanup();

    /* 4. CRT invalid parameter handler (WINAPI tt_crt_invalid_parameter) */
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    if (ucrt) {
        PFN_set_iph set_iph = (PFN_set_iph)GetProcAddress(ucrt, "_set_invalid_parameter_handler");
        PFN_strcpy_s pstrcpy_s = (PFN_strcpy_s)GetProcAddress(ucrt, "strcpy_s");
        if (set_iph && pstrcpy_s) {
            g_iph_called = 0;
            PFN_iph old = set_iph(my_iph);
            int rc = pstrcpy_s(NULL, 0, "abc");
            set_iph(old);
            CHECK(rc == 22 /* EINVAL */ && g_iph_called == 1,
                  "ucrtbase strcpy_s(NULL) iph: rc=%d hits=%ld", rc, g_iph_called);
        }
        FreeLibrary(ucrt);
    }
}

#ifdef _WIN64
__attribute__((noinline))
static void test_xmm6_15_preserved(void)
{
    uint64_t before[20], after[20];
    for (int i = 0; i < 20; i++) before[i] = 0xA5A5000000000000ULL | (uint64_t)(i + 1) * 0x010101010101ULL;
    __asm__ volatile(
        "movups 0x00(%0), %%xmm6\n\t"
        "movups 0x10(%0), %%xmm7\n\t"
        "movups 0x20(%0), %%xmm8\n\t"
        "movups 0x30(%0), %%xmm9\n\t"
        "movups 0x40(%0), %%xmm10\n\t"
        "movups 0x50(%0), %%xmm11\n\t"
        "movups 0x60(%0), %%xmm12\n\t"
        "movups 0x70(%0), %%xmm13\n\t"
        "movups 0x80(%0), %%xmm14\n\t"
        "movups 0x90(%0), %%xmm15\n\t"
        : : "r"(before) : "memory");
    exercise_winapi_helpers();
    test_iocp_zero_rmw_fastpaths();
    __asm__ volatile(
        "movups %%xmm6,  0x00(%0)\n\t"
        "movups %%xmm7,  0x10(%0)\n\t"
        "movups %%xmm8,  0x20(%0)\n\t"
        "movups %%xmm9,  0x30(%0)\n\t"
        "movups %%xmm10, 0x40(%0)\n\t"
        "movups %%xmm11, 0x50(%0)\n\t"
        "movups %%xmm12, 0x60(%0)\n\t"
        "movups %%xmm13, 0x70(%0)\n\t"
        "movups %%xmm14, 0x80(%0)\n\t"
        "movups %%xmm15, 0x90(%0)\n\t"
        : : "r"(after) : "memory");
    CHECK(memcmp(before, after, sizeof(before)) == 0, "XMM6-15 clobbered across WINAPI helper calls!");
}
#endif

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryIoCompletion = (PFN_NtQueryIoCompletion)GetProcAddress(nt, "NtQueryIoCompletion");
    pNtRemoveIoCompletion = (PFN_NtRemoveIoCompletion)GetProcAddress(nt, "NtRemoveIoCompletion");
    pNtRemoveIoCompletionEx = (PFN_NtRemoveIoCompletionEx)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    CHECK(pNtQueryIoCompletion && pNtRemoveIoCompletion && pNtRemoveIoCompletionEx, "ntdll IOCP exports missing");
    if (!pNtQueryIoCompletion || !pNtRemoveIoCompletion || !pNtRemoveIoCompletionEx) return 1;

#ifdef _WIN64
    test_xmm6_15_preserved();
#else
    exercise_winapi_helpers();
    test_iocp_zero_rmw_fastpaths();
#endif
    test_iocp_aba_stress();
    test_cacheline_suspend_stress();

    if (g_fails) {
        fprintf(stderr, "TEST_H44_P1_HDR_XMM_CL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H44_P1_HDR_XMM_CL_1440 OK\n");
    return 0;
}
