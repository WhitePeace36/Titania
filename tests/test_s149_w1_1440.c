/*
 * Regression & end-to-end contract test for Sweep 149 W1 + Settled S150 P1 ABI + xmllite golden-red:
 *   1. S149-OPEN-1  (src/threadpool.cpp): SetThreadpoolWait on already-signaled handle + immediate WaitForThreadpoolWaitCallbacks(FALSE)
 *   2. S149-OPEN-2  (src/ntdll_trace_ext.cpp): AlpcRegisterCompletionList duplicate 0xC0000018 & TpTimerOutstandingCallbackCount
 *   3. S149-OPEN-10 (src/ntdll_syscalls_ext.cpp): NtGetNlsSectionPtr(12, 1/2/5/6/13) & (14, 0) sizes, w[17] diff==0, ccc table
 *   4. S149-OPEN-5  (src/nls.cpp): LCMapStringEx(LCMAP_TITLECASE) "hELLO wORLD" -> "Hello World" AND "hello WORLD" -> "Hello WORLD"
 *   5. S150-OPEN-15 (src/rasapi32.cpp): RasRegisterEntryChangeNotification (@24) & RasUnregisterEntryChangeNotification (@4) ABI + inotify
 *   6. S149-OPEN-4 / S149-OPEN-12 (src/snmp_net_ext.cpp): WSDCreateDeviceHost/Proxy/HttpTransport, WSDGenerateFaultEx, query!LoadIFilter
 *   7. S150-OPEN-16 / S149-OPEN-20 (src/powrprof.cpp): DevicePowerSetDeviceState (1168) & PowerGetAdaptiveStandbyDiagnostics (@12, 50 + *arg3)
 *   8. Golden-red bug (src/xmllite.cpp): WriteString/WriteChars/WriteRaw/WriteRawChars pre-validation without partial out_buf_ mutation
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static volatile LONG g_s149_veh_armed = 0;
static volatile DWORD g_s149_veh_code = 0;
static DWORD g_s149_veh_tid = 0;
static jmp_buf g_s149_veh_jb;

static LONG CALLBACK s149_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_s149_veh_armed || GetCurrentThreadId() != g_s149_veh_tid) return EXCEPTION_CONTINUE_SEARCH;
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != 0xC000000Du) return EXCEPTION_CONTINUE_SEARCH;
    g_s149_veh_armed = 0;
    g_s149_veh_code = c;
    longjmp(g_s149_veh_jb, 1);
}

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG NTSTATUS_;

#ifdef __i386__
/* Measure exact __stdcall stack pop count (bytes popped by callee) on i386 */
static __attribute__((noinline)) DWORD call6_pop_i386(void *fn,
    ULONG_PTR a0, ULONG_PTR a1, ULONG_PTR a2, ULONG_PTR a3, ULONG_PTR a4, ULONG_PTR a5, int *out_pop)
{
    DWORD ret = 0;
    DWORD esp_before = 0, esp_after = 0;
    __asm__ __volatile__ (
        "pushl %8\n\t"
        "pushl %7\n\t"
        "pushl %6\n\t"
        "pushl %5\n\t"
        "pushl %4\n\t"
        "pushl %3\n\t"
        "movl %%esp, %1\n\t"
        "call *%9\n\t"
        "movl %%esp, %2\n\t"
        "movl %1, %%esp\n\t"
        "addl $24, %%esp\n\t"
        : "=a"(ret), "=&r"(esp_before), "=&r"(esp_after)
        : "g"(a0), "g"(a1), "g"(a2), "g"(a3), "g"(a4), "g"(a5), "r"(fn)
        : "ecx", "edx", "memory", "cc"
    );
    if (out_pop) *out_pop = (int)(esp_after - esp_before);
    return ret;
}
#endif

/* =========================================================================
 * 1. S149-OPEN-1: src/threadpool.cpp (SetThreadpoolWait + WaitForThreadpoolWaitCallbacks)
 * ========================================================================= */
typedef struct {
    volatile LONG count;
    volatile DWORD last_res;
    HANDLE done;
} TPWaitCtx;

static void WINAPI tp_wait_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait;
    TPWaitCtx *c = (TPWaitCtx *)ctx;
    InterlockedIncrement(&c->count);
    c->last_res = res;
    if (c->done) SetEvent(c->done);
}

static void WINAPI tp_work_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedIncrement((volatile LONG *)ctx);
}

typedef struct {
    PTP_WAIT wt;
    HANDLE ev;
    volatile LONG stop;
} TpRaceArg;

static DWORD WINAPI tp_arm_race_thread(void *p)
{
    TpRaceArg *a = (TpRaceArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        SetThreadpoolWait(a->wt, a->ev, NULL);
    }
    return 0;
}

static void test_threadpool_wait(void)
{
    typedef BOOL (WINAPI *pSetWaitEx)(PTP_WAIT, HANDLE, PFILETIME, void *);
    pSetWaitEx fSetEx = (pSetWaitEx)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "SetThreadpoolWaitEx");
    CHECK(fSetEx != NULL, "SetThreadpoolWaitEx export");

    /* Exact S149-WO-02 repro repeated 30x: already-signaled manual-reset event + immediate WaitForThreadpoolWaitCallbacks(FALSE) */
    for (int iter = 0; iter < 30; iter++) {
        TP_CALLBACK_ENVIRON env;
        InitializeThreadpoolEnvironment(&env);
        PTP_CLEANUP_GROUP cg = CreateThreadpoolCleanupGroup();
        SetThreadpoolCallbackCleanupGroup(&env, cg, NULL);

        volatile LONG wc = 0;
        PTP_WORK wk = CreateThreadpoolWork(tp_work_cb, (void *)&wc, &env);
        CHECK(wk != NULL, "CreateThreadpoolWork iter=%d", iter);
        if (wk) {
            SubmitThreadpoolWork(wk);
            SubmitThreadpoolWork(wk);
            WaitForThreadpoolWorkCallbacks(wk, FALSE);
        }

        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        TPWaitCtx wctx = { 0, 99, NULL };
        PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, &wctx, &env);
        CHECK(ev != NULL && wt != NULL, "CreateThreadpoolWait iter=%d", iter);
        if (ev && wt) {
            SetThreadpoolWait(wt, ev, NULL);
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
        }
        CloseThreadpoolCleanupGroupMembers(cg, FALSE, NULL);
        CloseThreadpoolCleanupGroup(cg);
        DestroyThreadpoolEnvironment(&env);
        if (ev) CloseHandle(ev);

        CHECK(wc == 2 && wctx.count == 1 && wctx.last_res == WAIT_OBJECT_0,
              "S149-OPEN-1 iter=%d wc=%ld wtc=%ld res=%lu", iter, (long)wc, (long)wctx.count, (unsigned long)wctx.last_res);
    }

    /* Already-signaled auto-reset event: fires once AND consumes the signal */
    {
        HANDLE ev = CreateEventW(NULL, FALSE, TRUE, NULL);
        TPWaitCtx wctx = { 0, 99, NULL };
        PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, &wctx, NULL);
        CHECK(ev && wt, "auto-reset setup");
        if (ev && wt) {
            BOOL was = fSetEx ? fSetEx(wt, ev, NULL, NULL) : (SetThreadpoolWait(wt, ev, NULL), FALSE);
            CHECK(!was, "auto-reset initial SetThreadpoolWaitEx was=FALSE");
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
            CHECK(wctx.count == 1 && wctx.last_res == WAIT_OBJECT_0, "auto-reset signaled fired once");
            CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "auto-reset signal consumed");
            CHECK(fSetEx && !fSetEx(wt, NULL, NULL, NULL), "already-fired wait is no longer armed");
            CloseThreadpoolWait(wt);
        }
        if (ev) CloseHandle(ev);
    }

    /* Already-signaled semaphore (count 2 -> 1) */
    {
        HANDLE sem = CreateSemaphoreW(NULL, 2, 2, NULL);
        TPWaitCtx wctx = { 0, 99, NULL };
        PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, &wctx, NULL);
        if (sem && wt) {
            SetThreadpoolWait(wt, sem, NULL);
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
            CHECK(wctx.count == 1 && wctx.last_res == WAIT_OBJECT_0, "semaphore signaled fired once");
            CHECK(WaitForSingleObject(sem, 0) == WAIT_OBJECT_0, "semaphore still has 1 remaining count");
            CHECK(WaitForSingleObject(sem, 0) == WAIT_TIMEOUT, "semaphore count now 0");
            CloseThreadpoolWait(wt);
        }
        if (sem) CloseHandle(sem);
    }

    /* Immediate zero-timeout on unsignaled event fires WAIT_TIMEOUT synchronously */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        TPWaitCtx wctx = { 0, 99, NULL };
        PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, &wctx, NULL);
        if (ev && wt) {
            FILETIME zero = { 0, 0 };
            SetThreadpoolWait(wt, ev, &zero);
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
            CHECK(wctx.count == 1 && wctx.last_res == WAIT_TIMEOUT,
                  "zero timeout WaitForThreadpoolWaitCallbacks(FALSE) count=%ld res=%lu",
                  (long)wctx.count, (unsigned long)wctx.last_res);
            CloseThreadpoolWait(wt);
        }
        if (ev) CloseHandle(ev);
    }

    /* Unsignaled event: WaitForThreadpoolWaitCallbacks(FALSE) does NOT deadlock, then SetEvent triggers it */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
        TPWaitCtx wctx = { 0, 99, done };
        PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, &wctx, NULL);
        if (ev && done && wt) {
            SetThreadpoolWait(wt, ev, NULL);
            DWORD t0 = GetTickCount();
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
            CHECK(GetTickCount() - t0 < 500 && wctx.count == 0, "unsignaled WaitForThreadpoolWaitCallbacks(FALSE) returns promptly");
            CHECK(fSetEx && fSetEx(wt, ev, NULL, NULL) == TRUE, "re-arm while armed returns was=TRUE");
            SetEvent(ev);
            CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0 && wctx.count == 1 && wctx.last_res == WAIT_OBJECT_0,
                  "async signal fires armed wait");
            WaitForThreadpoolWaitCallbacks(wt, FALSE);
            CloseThreadpoolWait(wt);
        }
        if (ev) CloseHandle(ev);
        if (done) CloseHandle(done);
    }

    /* Review regression (#2): concurrent arm on signaled event vs disarm/cancel must never fire after cancel completes */
    {
        HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
        TPWaitCtx wctx = { 0, 99, NULL };
        PTP_WAIT wt = CreateThreadpoolWait(tp_wait_cb, &wctx, NULL);
        if (ev && wt) {
            TpRaceArg arg = { wt, ev, 0 };
            HANDLE th = CreateThread(NULL, 0, tp_arm_race_thread, &arg, 0, NULL);
            CHECK(th != NULL, "spawn concurrent wait arm/disarm thread");
            if (th) {
                for (int i = 0; i < 100; i++) {
                    SetThreadpoolWait(wt, NULL, NULL);
                    WaitForThreadpoolWaitCallbacks(wt, TRUE);
                }
                InterlockedExchange(&arg.stop, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            SetThreadpoolWait(wt, NULL, NULL);
            WaitForThreadpoolWaitCallbacks(wt, TRUE);
            LONG snapped = wctx.count;
            Sleep(30);
            CHECK(wctx.count == snapped, "no late callback after concurrent disarm+cancel (before=%ld after=%ld)",
                  (long)snapped, (long)wctx.count);
            CloseThreadpoolWait(wt);
        }
        if (ev) CloseHandle(ev);
    }
}

/* =========================================================================
 * 2. S149-OPEN-2: src/ntdll_trace_ext.cpp (ALPC CL dup 0xC0000018 & TpTimerOutstandingCallbackCount)
 * ========================================================================= */
typedef struct {
    HANDLE entered;
    HANDLE release;
} GateTimerCtx;

static void WINAPI gate_timer_cb(PTP_CALLBACK_INSTANCE inst, void *ctx, PTP_TIMER timer)
{
    (void)inst; (void)timer;
    GateTimerCtx *g = (GateTimerCtx *)ctx;
    SetEvent(g->entered);
    WaitForSingleObject(g->release, 5000);
}

static void test_alpc_and_tp_timer(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef struct {
        ULONG Flags; SECURITY_QUALITY_OF_SERVICE Qos;
        SIZE_T MaxMsg, MemBw, MaxPool, MaxSec, MaxView, MaxTotSec;
        ULONG DupObj;
#ifdef _WIN64
        ULONG Res;
#endif
    } ALPC_PA_;
    typedef NTSTATUS_ (WINAPI *pCP)(HANDLE *, void *, ALPC_PA_ *);
    typedef NTSTATUS_ (WINAPI *pRCL)(HANDLE, void *, ULONG, ULONG, ULONG);
    typedef NTSTATUS_ (WINAPI *pUCL)(HANDLE);
    typedef ULONG     (WINAPI *pGOC)(void *);
    typedef void *    (WINAPI *pGM)(void *, void **);
    typedef ULONG     (WINAPI *pTTO)(void *);

    pCP  fCP  = (pCP)(void *)GetProcAddress(nt, "NtAlpcCreatePort");
    pRCL fRCL = (pRCL)(void *)GetProcAddress(nt, "AlpcRegisterCompletionList");
    pUCL fUCL = (pUCL)(void *)GetProcAddress(nt, "AlpcUnregisterCompletionList");
    pGOC fGOC = (pGOC)(void *)GetProcAddress(nt, "AlpcGetOutstandingCompletionListMessageCount");
    pGM  fGM  = (pGM)(void *)GetProcAddress(nt, "AlpcGetMessageFromCompletionList");
    pTTO fTTO = (pTTO)(void *)GetProcAddress(nt, "TpTimerOutstandingCallbackCount");
    CHECK(fCP && fRCL && fUCL && fGOC && fGM && fTTO, "ntdll ALPC/TP exports");

    if (fCP && fRCL && fUCL && fGOC && fGM) {
        ALPC_PA_ pa;
        memset(&pa, 0, sizeof pa);
        pa.MaxMsg = 512;
        HANDLE port = NULL;
        CHECK(fCP(&port, NULL, &pa) == 0 && port != NULL, "NtAlpcCreatePort");
        if (port) {
            BYTE *cl1 = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            BYTE *cl2 = (BYTE *)VirtualAlloc(NULL, 65536, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(cl1 && cl2, "VirtualAlloc ALPC CL bufs");
            if (cl1 && cl2) {
                memset(cl2, 0xA5, 256);
                CHECK(fRCL(port, cl1, 65536, 1, 0) == 0, "AlpcRegisterCompletionList #1");
                CHECK(fRCL(port, cl1, 65536, 1, 0) == (NTSTATUS_)0xC0000018u,
                      "AlpcRegisterCompletionList dup same buf -> 0xC0000018 (S149-OPEN-2)");
                CHECK(fRCL(port, cl2, 65536, 1, 0) == (NTSTATUS_)0xC0000018u,
                      "AlpcRegisterCompletionList dup diff buf -> 0xC0000018 (S149-OPEN-2)");
                CHECK(cl2[0] == 0xA5 && cl2[63] == 0xA5, "conflicting reg must not clobber cl2");
                CHECK(fGOC(cl1) == 0, "initial outstanding == 0");
                void *attr = NULL;
                CHECK(fGM(cl1, &attr) == NULL, "empty completion list returns NULL");
                CHECK(fUCL(port) == 0, "AlpcUnregisterCompletionList #1");
                /* Re-registration succeeds after unregister */
                CHECK(fRCL(port, cl2, 65536, 1, 0) == 0, "AlpcRegisterCompletionList after unreg");
                CHECK(fUCL(port) == 0, "AlpcUnregisterCompletionList #2");
            }
            if (cl1) VirtualFree(cl1, 0, MEM_RELEASE);
            if (cl2) VirtualFree(cl2, 0, MEM_RELEASE);
            CloseHandle(port);
        }
    }

    if (fTTO) {
        g_s149_veh_tid = GetCurrentThreadId();
        g_s149_veh_code = 0;
        PVOID vh = AddVectoredExceptionHandler(1, s149_veh);
        if (setjmp(g_s149_veh_jb) == 0) {
            g_s149_veh_armed = 1;
            (void)fTTO(NULL);
            g_s149_veh_armed = 0;
        }
        if (vh) RemoveVectoredExceptionHandler(vh);
        CHECK(g_s149_veh_code == 0xC000000Du,
              "TpTimerOutstandingCallbackCount(NULL) raises 0xC000000D (got 0x%08lx)", (unsigned long)g_s149_veh_code);
        GateTimerCtx gctx;
        gctx.entered = CreateEventW(NULL, TRUE, FALSE, NULL);
        gctx.release = CreateEventW(NULL, TRUE, FALSE, NULL);
        PTP_TIMER t = CreateThreadpoolTimer(gate_timer_cb, &gctx, NULL);
        CHECK(t && gctx.entered && gctx.release, "CreateThreadpoolTimer gate");
        if (t && gctx.entered && gctx.release) {
            CHECK(fTTO(t) == 0, "unset timer outstanding == 0");
            /* Armed 60s in future: Win11 26100 returns 0 (not 1!) */
            LARGE_INTEGER due; due.QuadPart = -600000000LL;
            FILETIME ft = { due.LowPart, (DWORD)due.HighPart };
            SetThreadpoolTimer(t, &ft, 0, 0);
            CHECK(fTTO(t) == 0, "armed future timer outstanding == 0 (S149-OPEN-2, got %lu)", (unsigned long)fTTO(t));
            /* Fire immediately and hold inside callback -> outstanding must be >= 1! */
            FILETIME now = { 0, 0 };
            SetThreadpoolTimer(t, &now, 0, 0);
            CHECK(WaitForSingleObject(gctx.entered, 2000) == WAIT_OBJECT_0, "timer callback entered");
            ULONG active = fTTO(t);
            CHECK(active >= 1, "active running timer callback outstanding >= 1 (got %lu)", (unsigned long)active);
            SetEvent(gctx.release);
            SetThreadpoolTimer(t, NULL, 0, 0);
            WaitForThreadpoolTimerCallbacks(t, TRUE);
            CHECK(fTTO(t) == 0, "disarmed & drained timer outstanding == 0");
            CloseThreadpoolTimer(t);
        }
        if (gctx.entered) CloseHandle(gctx.entered);
        if (gctx.release) CloseHandle(gctx.release);
    }
}

/* =========================================================================
 * 3. S149-OPEN-10: src/ntdll_syscalls_ext.cpp (NtGetNlsSectionPtr types 12 & 14)
 * ========================================================================= */
static void test_nls_sections(void)
{
    typedef NTSTATUS_ (WINAPI *pNls)(ULONG, ULONG, void *, void **, SIZE_T *);
    pNls fNls = (pNls)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtGetNlsSectionPtr");
    CHECK(fNls != NULL, "NtGetNlsSectionPtr export");
    if (!fNls) return;

    static const struct { ULONG t, id; SIZE_T sz; } cs[] = {
        { 12, 1, 0xE000 }, { 12, 2, 0xD000 }, { 12, 5, 0x14000 },
        { 12, 6, 0x12000 }, { 12, 13, 0x14000 }, { 14, 0, 0x3000 }
    };
    uint16_t w17_nfc = 0xFFFF, w17_nfd = 0xFFFE;
    for (int i = 0; i < 6; i++) {
        void *p = NULL; SIZE_T sz = 0;
        NTSTATUS_ st = fNls(cs[i].t, cs[i].id, NULL, &p, &sz);
        CHECK(st == 0 && p != NULL && sz == cs[i].sz, "NtGetNlsSectionPtr(%lu,%lu) st=0x%lx sz=0x%Ix",
              cs[i].t, cs[i].id, (unsigned long)st, sz);
        if (p) {
            const uint16_t *w = (const uint16_t *)p;
            CHECK(!(w[0] == 13 && w[1] == 1252), "not dummy CP-1252");
            CHECK(w[0] >= 1, "valid version word w[0]=%u", w[0]);
            if (cs[i].t == 12 && cs[i].id == 1) w17_nfc = w[17];
            if (cs[i].t == 12 && cs[i].id == 2) w17_nfd = w[17];
            if (cs[i].t == 12) {
                const uint8_t *ccc = (const uint8_t *)p + w[19];
                CHECK(w[19] >= 0x40 && ccc[0x0301] == 230 && ccc['A'] == 0, "combining class table");
            }
            UnmapViewOfFile(p);
        }
    }
    CHECK(w17_nfc == w17_nfd, "S149-OPEN-10 NFC w[17] (0x%x) == NFD w[17] (0x%x)", w17_nfc, w17_nfd);
    void *bp = NULL; SIZE_T bsz = 0;
    CHECK(fNls(12, 99, NULL, &bp, &bsz) == (NTSTATUS_)0xC0000034u, "NtGetNlsSectionPtr(12, 99) -> C0000034");
}

/* =========================================================================
 * 4. S149-OPEN-5: src/nls.cpp (LCMapStringEx LCMAP_TITLECASE)
 * ========================================================================= */
static void test_nls_titlecase(void)
{
    WCHAR out[64] = {0};
    SetLastError(0x13572468u);
    int r1 = LCMapStringEx(L"en-US", LCMAP_TITLECASE, L"hELLO wORLD", -1, out, 64, NULL, NULL, 0);
    CHECK(r1 == 12 && wcscmp(out, L"Hello World") == 0 && GetLastError() == 0x13572468u,
          "S149-OPEN-5 \"hELLO wORLD\" -> \"%ls\" (r=%d err=0x%lx)", out, r1, (unsigned long)GetLastError());

    memset(out, 0, sizeof out);
    int r2 = LCMapStringEx(L"en-US", LCMAP_TITLECASE, L"hello WORLD", -1, out, 64, NULL, NULL, 0);
    CHECK(r2 == 12 && wcscmp(out, L"Hello WORLD") == 0,
          "S136-OPEN-7 acronym preservation \"hello WORLD\" -> \"%ls\" (r=%d)", out, r2);

    memset(out, 0, sizeof out);
    SetLastError(0x13572468u);
    int r3 = LCMapStringEx(L"", LCMAP_TITLECASE, L"foo BAR iPod don't USA", -1, out, 64, NULL, NULL, 0);
    CHECK(r3 == 23 && wcscmp(out, L"Foo BAR Ipod Don't USA") == 0 && GetLastError() == 0,
          "invariant mixed+acronym -> \"%ls\" (r=%d err=%lu)", out, r3, (unsigned long)GetLastError());

    /* General casing + sortkey sanity */
    WCHAR o_tr[8] = {0};
    int rtr = LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"i", -1, o_tr, 8, NULL, NULL, 0);
    CHECK(rtr == 2 && o_tr[0] == 0x0130, "Turkish linguistic i -> 0x0130");
    BYTE sk1[64] = {0}, sk2[64] = {0};
    int k1 = LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"apple", -1, (LPWSTR)sk1, sizeof sk1, NULL, NULL, 0);
    int k2 = LCMapStringEx(L"en-US", LCMAP_SORTKEY, L"banana", -1, (LPWSTR)sk2, sizeof sk2, NULL, NULL, 0);
    CHECK(k1 > 0 && k2 > 0 && memcmp(sk1, sk2, (size_t)(k1 < k2 ? k1 : k2)) < 0, "LCMAP_SORTKEY apple < banana");
    SetLastError(0);
    CHECK(LCMapStringEx(L"xx-NoSuch-S149", LCMAP_UPPERCASE, L"a", -1, out, 64, NULL, NULL, 0) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "bad locale -> 0 / 87");
}

/* =========================================================================
 * 5. S150-OPEN-15 / S149-OPEN-3: src/rasapi32.cpp (@24 / @4 ABI + inotify)
 * ========================================================================= */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize;
    DWORD dwfOptions;
    DWORD dwCountryID;
    DWORD dwCountryCode;
    WCHAR szAreaCode[11];
    WCHAR szLocalPhoneNumber[129];
    DWORD dwAlternateOffset;
    BYTE  ipaddr[4];
    BYTE  ipaddrDns[4];
    BYTE  ipaddrDnsAlt[4];
    BYTE  ipaddrWins[4];
    BYTE  ipaddrWinsAlt[4];
    DWORD dwFrameSize;
    DWORD dwfNetProtocols;
    DWORD dwFramingProtocol;
    WCHAR szScript[MAX_PATH];
    WCHAR szAutodialDll[MAX_PATH];
    WCHAR szAutodialFunc[MAX_PATH];
    WCHAR szDeviceType[17];
    WCHAR szDeviceName[129];
    WCHAR szX25PadType[33];
    WCHAR szX25Address[201];
    WCHAR szX25Facilities[201];
    WCHAR szX25UserData[201];
    DWORD dwChannels;
    DWORD dwReserved1;
    DWORD dwReserved2;
} RASENTRYW_S149_;
#pragma pack(pop)

static void WINAPI s149_ras_notif_cb(void *ctx)
{
    if (ctx) SetEvent((HANDLE)ctx);
}

static void test_rasapi32_abi(const WCHAR *tdir)
{
    HMODULE hr = LoadLibraryW(L"rasapi32.dll");
    CHECK(hr != NULL, "LoadLibraryW(rasapi32.dll)");
    if (!hr) return;

    typedef DWORD (WINAPI *pReg)(const WCHAR *, const WCHAR *, DWORD, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *pUnreg)(HANDLE);
    typedef DWORD (WINAPI *pSet)(const WCHAR *, const WCHAR *, void *, DWORD, BYTE *, DWORD);
    void *rawReg = (void *)GetProcAddress(hr, "RasRegisterEntryChangeNotification");
    void *rawUnr = (void *)GetProcAddress(hr, "RasUnregisterEntryChangeNotification");
    pReg fReg = (pReg)rawReg;
    pUnreg fUnr = (pUnreg)rawUnr;
    pSet fSet = (pSet)(void *)GetProcAddress(hr, "RasSetEntryPropertiesW");
    CHECK(fReg && fUnr && fSet, "rasapi32 exports");
    if (!fReg || !fUnr || !fSet) { FreeLibrary(hr); return; }

#ifdef __i386__
    /* Exact Win11 26100 i386 __stdcall stack pop check: @24 and @4 */
    {
        int pop_r = -1, pop_u = -1;
        DWORD r0 = call6_pop_i386(rawReg, 0, 0, 0, 0, 0, 0, &pop_r);
        DWORD u0 = call6_pop_i386(rawUnr, 0, 0, 0, 0, 0, 0, &pop_u);
        CHECK(r0 == ERROR_INVALID_PARAMETER && pop_r == 24,
              "S150-OPEN-15 i386 RasRegisterEntryChangeNotification r0=%lu pop=%d (want 87/@24)",
              (unsigned long)r0, pop_r);
        CHECK(u0 == ERROR_INVALID_PARAMETER && pop_u == 4,
              "S150-OPEN-15 i386 RasUnregisterEntryChangeNotification u0=%lu pop=%d (want 87/@4)",
              (unsigned long)u0, pop_u);
    }
#endif

    /* All S150-RP-34 NULL-arg6 / NULL-arg shapes return ERROR_INVALID_PARAMETER (87) */
    ULONG_PTR dummy[4] = {0};
    CHECK(fReg(NULL, NULL, 0, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "Reg(all NULL) -> 87");
    CHECK(fReg(L"s149_no.pbk", (const WCHAR *)dummy, 0, (void *)s149_ras_notif_cb, NULL, NULL) == ERROR_INVALID_PARAMETER, "Reg(NULL phNotif) -> 87");
    CHECK(fUnr(NULL) == ERROR_INVALID_PARAMETER, "Unreg(NULL) -> 87");
    CHECK(fUnr((HANDLE)(uintptr_t)0xDEADBEEFu) == ERROR_INVALID_HANDLE, "Unreg(bogus) -> 6");

    /* End-to-end happy path: register -> local write -> external write -> unregister -> double-unregister */
    WCHAR pbk[MAX_PATH];
    _snwprintf(pbk, MAX_PATH, L"%ls\\s149_abi.pbk", tdir);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE hNotif = NULL;
    CHECK(ev && fReg(pbk, NULL, 0, (void *)s149_ras_notif_cb, ev, &hNotif) == 0 && hNotif != NULL,
          "RasRegisterEntryChangeNotification(@24) ok");
    if (ev && hNotif) {
        CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT, "event initially unsignaled");
        RASENTRYW_S149_ e;
        memset(&e, 0, sizeof e);
        e.dwSize = sizeof e;
        wcscpy(e.szLocalPhoneNumber, L"5550149");
        wcscpy(e.szDeviceType, L"vpn");
        wcscpy(e.szDeviceName, L"WAN Miniport (IKEv2)");
        CHECK(fSet(pbk, L"Entry1", &e, sizeof e, NULL, 0) == 0, "RasSetEntryPropertiesW");
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "local write signaled event");

        ResetEvent(ev);
        HANDLE f = CreateFileW(pbk, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
        if (f != INVALID_HANDLE_VALUE) {
            DWORD wr = 0;
            WriteFile(f, "\r\n; ext\r\n", 9, &wr, NULL);
            CloseHandle(f);
        }
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "external write signaled event via inotify");

        CHECK(fUnr(hNotif) == 0, "RasUnregisterEntryChangeNotification(@4) ok");
        CHECK(fUnr(hNotif) == ERROR_INVALID_HANDLE, "double unregister returns ERROR_INVALID_HANDLE");
        ResetEvent(ev);
        wcscpy(e.szLocalPhoneNumber, L"5550150");
        CHECK(fSet(pbk, L"Entry1", &e, sizeof e, NULL, 0) == 0, "post-unregister write");
        CHECK(WaitForSingleObject(ev, 100) == WAIT_TIMEOUT, "no signal after unregister");
    }
    if (ev) CloseHandle(ev);
    DeleteFileW(pbk);
    FreeLibrary(hr);
}

/* =========================================================================
 * 6. S149-OPEN-4 & S149-OPEN-12: src/snmp_net_ext.cpp (WSDAPI + query!LoadIFilter)
 * ========================================================================= */
typedef struct {
    const WCHAR *Uri;
    const WCHAR *PreferredPrefix;
    void *Names;
    WORD NamesCount;
    WORD Encoding;
} WSD_NS_;
typedef struct { void *Space; const WCHAR *LocalName; } WSD_NM_;
typedef struct { const WCHAR *lang; const WCHAR *String; } WSD_LS_;
typedef struct WSD_LL_ { struct WSD_LL_ *Next; WSD_LS_ *Element; } WSD_LL_;

static void test_wsdapi_and_query(void)
{
    HMODULE hw = LoadLibraryW(L"wsdapi.dll");
    CHECK(hw != NULL, "LoadLibraryW(wsdapi.dll)");
    if (hw) {
        typedef HRESULT (WINAPI *pHost)(const WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *pProxy)(const WCHAR *, const WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *pProxyAdv)(const WCHAR *, void *, const WCHAR *, void *, void **);
        typedef HRESULT (WINAPI *pAddr)(void **);
        typedef HRESULT (WINAPI *pHttpTr)(void *, void **);
        typedef HRESULT (WINAPI *pGFE)(void *, void *, void *, const WCHAR *, void **);
        typedef void    (WINAPI *pFree)(void *);
        pHost fHost = (pHost)(void *)GetProcAddress(hw, "WSDCreateDeviceHost");
        pProxy fProxy = (pProxy)(void *)GetProcAddress(hw, "WSDCreateDeviceProxy");
        pProxyAdv fProxyAdv = (pProxyAdv)(void *)GetProcAddress(hw, "WSDCreateDeviceProxyAdvanced");
        pAddr fAddr = (pAddr)(void *)GetProcAddress(hw, "WSDCreateHttpAddress");
        pHttpTr fHttpTr = (pHttpTr)(void *)GetProcAddress(hw, "WSDCreateHttpTransport");
        pGFE fGFE = (pGFE)(void *)GetProcAddress(hw, "WSDGenerateFaultEx");
        pFree fFree = (pFree)(void *)GetProcAddress(hw, "WSDFreeLinkedMemory");
        CHECK(fHost && fProxy && fProxyAdv && fAddr && fHttpTr && fGFE && fFree, "wsdapi exports");
        if (fHost && fProxy && fProxyAdv && fAddr && fHttpTr && fGFE && fFree) {
            void *o = NULL;
            CHECK(fHost(L"urn:uuid:1111", NULL, NULL) == E_POINTER, "DeviceHost NULL out -> E_POINTER");
            CHECK(fHost(L"", NULL, &o) == E_FAIL && o == NULL, "S149-OPEN-4 DeviceHost(\"\") -> E_FAIL");
            CHECK(fHost(L"urn:uuid:1111", NULL, &o) == S_OK && o != NULL, "DeviceHost valid -> S_OK");
            if (o) { ((ULONG (WINAPI *)(void *))(*(void ***)o)[2])(o); o = NULL; }

            CHECK(fProxy(L"urn:uuid:3333", L"urn:uuid:4444", NULL, &o) == E_FAIL && o == NULL,
                  "S149-OPEN-4 DeviceProxy unreachable -> E_FAIL");
            CHECK(fHttpTr(NULL, &o) == E_INVALIDARG && o == NULL,
                  "S149-OPEN-4 HttpTransport(NULL) -> E_INVALIDARG");
            void *ha = NULL;
            CHECK(fAddr(&ha) == S_OK && ha != NULL, "WSDCreateHttpAddress");
            if (ha) {
                CHECK(fProxyAdv(L"urn:uuid:3333", ha, L"urn:uuid:4444", NULL, &o) == S_OK && o != NULL,
                      "DeviceProxyAdvanced(with addr) -> S_OK");
                if (o) { ((ULONG (WINAPI *)(void *))(*(void ***)o)[2])(o); o = NULL; }
                CHECK(fHttpTr(ha, &o) == S_OK && o != NULL, "HttpTransport(with addr) -> S_OK");
                if (o) { ((ULONG (WINAPI *)(void *))(*(void ***)o)[2])(o); o = NULL; }
                ((ULONG (WINAPI *)(void *))(*(void ***)ha)[2])(ha);
            }

            WSD_NS_ ns = { L"http://www.w3.org/2003/05/soap-envelope", L"soap", NULL, 0, 0 };
            WSD_NM_ nm_null_sp = { NULL, L"Sender" };
            WSD_NM_ nm_ok = { &ns, L"Sender" };
            WSD_LS_ ls = { L"en-US", L"bad" };
            WSD_LL_ ll = { NULL, &ls };
            void *flt = NULL;
            CHECK(fGFE(&nm_null_sp, NULL, &ll, L"det", &flt) == E_INVALIDARG && flt == NULL,
                  "S149-OPEN-12 WSDGenerateFaultEx(Space==NULL) -> E_INVALIDARG");
            CHECK(fGFE(&nm_ok, NULL, &ll, L"det", NULL) == E_INVALIDARG,
                  "S149-OPEN-12 WSDGenerateFaultEx(ppFault==NULL) -> E_INVALIDARG");
            CHECK(fGFE(NULL, NULL, &ll, NULL, &flt) == E_INVALIDARG,
                  "WSDGenerateFaultEx(code==NULL) -> E_INVALIDARG");
            CHECK(fGFE(&nm_ok, NULL, &ll, L"det", &flt) == S_OK && flt != NULL,
                  "WSDGenerateFaultEx(valid Space) -> S_OK");
            if (flt) fFree(flt);
        }
        FreeLibrary(hw);
    }

    HMODULE hq = LoadLibraryW(L"query.dll");
    CHECK(hq != NULL, "LoadLibraryW(query.dll)");
    if (hq) {
        typedef HRESULT (WINAPI *pLIF)(const WCHAR *, void *, void **);
        pLIF fLIF = (pLIF)(void *)GetProcAddress(hq, "LoadIFilter");
        CHECK(fLIF != NULL, "LoadIFilter export");
        if (fLIF) {
            void *unk = NULL;
            CHECK(fLIF(L"", NULL, &unk) == E_FAIL && unk == NULL, "LoadIFilter(\"\") -> E_FAIL");
            CHECK(fLIF(L"C:\\no_such_s149.xyz", NULL, &unk) == E_FAIL && unk == NULL, "LoadIFilter(.xyz) -> E_FAIL");
            CHECK(fLIF(L"C:\\no_such_s149.txt", NULL, &unk) == (HRESULT)0x80041703u, "LoadIFilter(.txt) -> FILTER_E_ACCESS");
            CHECK(fLIF(L"C:\\no_such_s149.txt", NULL, NULL) == (HRESULT)0x80041703u, "LoadIFilter(.txt, NULL) -> FILTER_E_ACCESS");
            CHECK(fLIF(L"C:\\no_such_s149.bin", NULL, NULL) == E_POINTER, "S149-OPEN-12 LoadIFilter(.bin, NULL) -> E_POINTER");
            CHECK(fLIF(L"C:\\no_such_s149.bin", NULL, &unk) == S_OK && unk != NULL, "S149-OPEN-12 LoadIFilter(.bin) -> S_OK");
            if (unk) {
                static const GUID IID_IFilter_ = { 0x89BCB740u, 0x6119u, 0x101Au, { 0xBC,0xB7,0x00,0xDD,0x01,0x06,0x55,0xAF } };
                void *iflt = NULL;
                void **vt = *(void ***)unk;
                CHECK(((HRESULT (WINAPI *)(void *, const GUID *, void **))vt[0])(unk, &IID_IFilter_, &iflt) == S_OK && iflt != NULL,
                      "LoadIFilter(.bin) QI(IID_IFilter)");
                if (iflt) {
                    void **fvt = *(void ***)iflt;
                    ULONG flags = 99;
                    CHECK(((HRESULT (WINAPI *)(void *, ULONG, ULONG, const void *, ULONG *))fvt[3])(iflt, 0, 0, NULL, &flags) == S_OK && flags == 0,
                          "NullIFilter::Init -> S_OK");
                    BYTE stat[64] = {0};
                    CHECK(((HRESULT (WINAPI *)(void *, void *))fvt[4])(iflt, stat) == (HRESULT)0x80041700u,
                          "NullIFilter::GetChunk -> FILTER_E_END_OF_CHUNKS");
                    /* Review regression (#1): BindRegion passes 12-byte FILTERREGION by value (x64 hidden ptr + i386 @24) */
                    typedef struct { ULONG idChunk, cwcStart, cwcExtent; } FREG_;
                    FREG_ reg = { 1, 2, 3 };
                    void *bound = (void *)(uintptr_t)0x1234u;
                    HRESULT hbr = ((HRESULT (WINAPI *)(void *, FREG_, const GUID *, void **))fvt[7])(
                        iflt, reg, &IID_IUnknown, &bound);
                    CHECK(hbr == E_NOTIMPL && bound == NULL,
                          "NullIFilter::BindRegion(12B FILTERREGION) hr=0x%lx bound=%p", (unsigned long)hbr, bound);
                    ((ULONG (WINAPI *)(void *))fvt[2])(iflt);
                }
                ((ULONG (WINAPI *)(void *))vt[2])(unk);
            }
        }
        FreeLibrary(hq);
    }
}

/* =========================================================================
 * 7. S150-OPEN-16 / S149-OPEN-20: src/powrprof.cpp
 * ========================================================================= */
static void test_powrprof(void)
{
    HMODULE hp = LoadLibraryW(L"powrprof.dll");
    CHECK(hp != NULL, "LoadLibraryW(powrprof.dll)");
    if (!hp) return;

    typedef BOOLEAN (WINAPI *pOp)(ULONG);
    typedef BOOLEAN (WINAPI *pCl)(void);
    typedef DWORD   (WINAPI *pSS)(const WCHAR *, ULONG, const void *);
    typedef DWORD   (WINAPI *pAD)(DWORD, void *, DWORD *);
    pOp fOp = (pOp)(void *)GetProcAddress(hp, "DevicePowerOpen");
    pCl fCl = (pCl)(void *)GetProcAddress(hp, "DevicePowerClose");
    pSS fSS = (pSS)(void *)GetProcAddress(hp, "DevicePowerSetDeviceState");
    void *rawAD = (void *)GetProcAddress(hp, "PowerGetAdaptiveStandbyDiagnostics");
    pAD fAD = (pAD)rawAD;
    CHECK(fOp && fCl && fSS && fAD, "powrprof exports");
    if (fOp && fCl && fSS) {
        fOp(0);
        CHECK(fSS(NULL, 1u, NULL) == ERROR_NOT_FOUND, "S149-OPEN-20 DevicePowerSetDeviceState(NULL) -> 1168");
        CHECK(fSS(L"S149NoSuchDevice", 1u, NULL) == ERROR_NOT_FOUND, "DevicePowerSetDeviceState(unknown, 1) -> 1168");
        CHECK(fSS(L"S149NoSuchDevice", 0u, NULL) == ERROR_NOT_FOUND, "DevicePowerSetDeviceState(unknown, 0) -> 1168");
        CHECK(fSS(L"System ACPI Power Device", 0u, NULL) == ERROR_INVALID_PARAMETER, "known device bad flags -> 87");
        CHECK(fSS(L"System ACPI Power Device", 1u, NULL) == ERROR_SUCCESS, "known device SET_WAKE -> 0");
        CHECK(fSS(L"ACPI\\PNP0C0C\\0", 0x80000002u, NULL) == ERROR_SUCCESS, "known device CLEAR_WAKE -> 0");
        fCl();
    }
    if (fAD) {
#ifdef __i386__
        int pop_ad = -1;
        DWORD r_pop = call6_pop_i386(rawAD, 0, 0, 0, 0, 0, 0, &pop_ad);
        CHECK(r_pop == ERROR_INVALID_PARAMETER && pop_ad == 12,
              "S150-OPEN-16 i386 PowerGetAdaptiveStandbyDiagnostics r=%lu pop=%d (want 87/@12)",
              (unsigned long)r_pop, pop_ad);
#endif
        BYTE buf[128];
        memset(buf, 0xAA, sizeof buf);
        DWORD sz0 = 0, sz64 = 64, sentinel = 0x55555555u;
        CHECK(fAD(0, NULL, NULL) == ERROR_INVALID_PARAMETER, "AD(0,0,0) -> 87");
        CHECK(fAD(0, &sentinel, NULL) == ERROR_INVALID_PARAMETER && sentinel == 0x55555555u,
              "AD(0,&out,0) -> 87 without touching arg2");
        CHECK(fAD(0, buf, &sz0) == ERROR_NOT_SUPPORTED && sz0 != 0,
              "S150-OPEN-16 AD(0,buf,&0) -> 50 & writes *arg3 (sz0=%lu)", (unsigned long)sz0);
        CHECK(fAD(0, buf, &sz64) == ERROR_NOT_SUPPORTED && sz64 != 64,
              "S150-OPEN-16 AD(0,buf,&64) -> 50 & writes *arg3 (sz64=%lu)", (unsigned long)sz64);
        CHECK(fAD(0, NULL, &sentinel) == ERROR_NOT_SUPPORTED && sentinel != 0x55555555u,
              "S150-OPEN-16 AD(0,NULL,&sentinel) -> 50 & writes *arg3");
    }
    FreeLibrary(hp);
}

/* =========================================================================
 * 8. Golden-red bug: src/xmllite.cpp (no partial out_buf_ mutation on error)
 * ========================================================================= */
typedef struct {
    const void *lpVtbl;
    LONG refs;
    char buf[4096];
    size_t len;
} MemStm_;

static HRESULT WINAPI mem_qi(void *self, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_ISequentialStream) || IsEqualGUID(riid, &IID_IStream)) {
        InterlockedIncrement(&((MemStm_ *)self)->refs);
        *ppv = self;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mem_addref(void *self) { return (ULONG)InterlockedIncrement(&((MemStm_ *)self)->refs); }
static ULONG WINAPI mem_release(void *self) { return (ULONG)InterlockedDecrement(&((MemStm_ *)self)->refs); }
static HRESULT WINAPI mem_read(void *self, void *pv, ULONG cb, ULONG *pcb) { (void)self; (void)pv; (void)cb; if (pcb) *pcb = 0; return E_NOTIMPL; }
static HRESULT WINAPI mem_write(void *self, const void *pv, ULONG cb, ULONG *pcb)
{
    MemStm_ *s = (MemStm_ *)self;
    ULONG take = cb;
    if (s->len + take >= sizeof s->buf) take = (ULONG)(sizeof s->buf - 1 - s->len);
    if (take) { memcpy(s->buf + s->len, pv, take); s->len += take; s->buf[s->len] = '\0'; }
    if (pcb) *pcb = cb;
    return S_OK;
}
static const void *g_mem_stm_vtbl[5] = {
    (const void *)mem_qi, (const void *)mem_addref, (const void *)mem_release,
    (const void *)mem_read, (const void *)mem_write
};

typedef struct XmlWrVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *SetOutput)(void *, void *);
    HRESULT (WINAPI *GetProperty)(void *, UINT, LONG_PTR *);
    HRESULT (WINAPI *SetProperty)(void *, UINT, LONG_PTR);
    HRESULT (WINAPI *WriteAttributes)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteAttributeString)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteCData)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteCharEntity)(void *, WCHAR);
    HRESULT (WINAPI *WriteChars)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteComment)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteDocType)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteElementString)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteEndDocument)(void *);
    HRESULT (WINAPI *WriteEndElement)(void *);
    HRESULT (WINAPI *WriteEntityRef)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteFullEndElement)(void *);
    HRESULT (WINAPI *WriteName)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteNmToken)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteNode)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteNodeShallow)(void *, void *, BOOL);
    HRESULT (WINAPI *WriteProcessingInstruction)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteQualifiedName)(void *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteRaw)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteRawChars)(void *, const WCHAR *, UINT);
    HRESULT (WINAPI *WriteStartDocument)(void *, UINT);
    HRESULT (WINAPI *WriteStartElement)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
    HRESULT (WINAPI *WriteString)(void *, const WCHAR *);
    HRESULT (WINAPI *WriteSurrogateCharEntity)(void *, WCHAR, WCHAR);
    HRESULT (WINAPI *WriteWhitespace)(void *, const WCHAR *);
    HRESULT (WINAPI *Flush)(void *);
} XmlWrVtbl_;
typedef struct { const XmlWrVtbl_ *lpVtbl; } XmlWr_;

static void test_xmllite_atomic_validation(void)
{
    HMODULE hx = LoadLibraryW(L"xmllite.dll");
    CHECK(hx != NULL, "LoadLibraryW(xmllite.dll)");
    if (!hx) return;

    static const GUID IID_IXmlWriter_ = { 0x7279FC88u, 0x709Du, 0x4095u, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
    typedef HRESULT (WINAPI *pCreateWr)(const GUID *, void **, void *);
    pCreateWr fCreate = (pCreateWr)(void *)GetProcAddress(hx, "CreateXmlWriter");
    CHECK(fCreate != NULL, "CreateXmlWriter export");
    if (!fCreate) { FreeLibrary(hx); return; }

    XmlWr_ *wr = NULL;
    CHECK(fCreate(&IID_IXmlWriter_, (void **)&wr, NULL) == S_OK && wr != NULL, "CreateXmlWriter");
    if (wr) {
        MemStm_ stm;
        memset(&stm, 0, sizeof stm);
        stm.lpVtbl = g_mem_stm_vtbl;
        stm.refs = 1;
        CHECK(wr->lpVtbl->SetOutput(wr, &stm) == S_OK, "SetOutput");
        CHECK(wr->lpVtbl->WriteStartElement(wr, NULL, L"r", NULL) == S_OK, "WriteStartElement <r>");

        /* Failed WriteChars / WriteRawChars / WriteString / WriteRaw before closing <r> must NOT leak prefix OR close <r>! */
        WCHAR nul_str[5] = { L'A', L'B', 0, L'C', L'D' };
        WCHAR hi_sur[4]  = { L'P', L'Q', 0xD800, 0 };
        WCHAR lo_sur[4]  = { L'X', L'Y', 0xDC00, 0 };
        CHECK(wr->lpVtbl->WriteChars(wr, nul_str, 5) == (HRESULT)0xC00CEE2Bu, "WriteChars(NUL) -> WC_E_XMLCHARACTER");
        CHECK(wr->lpVtbl->WriteRawChars(wr, nul_str, 5) == (HRESULT)0xC00CEE2Bu, "WriteRawChars(NUL) -> WC_E_XMLCHARACTER");
        CHECK(wr->lpVtbl->WriteString(wr, hi_sur) == (HRESULT)0xC00CEF0Cu, "WriteString(unpaired hi) -> WR_E_INVALIDSURROGATE");
        CHECK(wr->lpVtbl->WriteChars(wr, lo_sur, 3) == (HRESULT)0xC00CEF0Cu, "WriteChars(unpaired lo) -> WR_E_INVALIDSURROGATE");
        CHECK(wr->lpVtbl->WriteRaw(wr, hi_sur) == (HRESULT)0xC00CEF0Cu, "WriteRaw(unpaired hi) -> WR_E_INVALIDSURROGATE");
        CHECK(wr->lpVtbl->WriteRawChars(wr, lo_sur, 3) == (HRESULT)0xC00CEF0Cu, "WriteRawChars(unpaired lo) -> WR_E_INVALIDSURROGATE");

        /* <r> must STILL be open so WriteAttributeString succeeds! */
        CHECK(wr->lpVtbl->WriteAttributeString(wr, NULL, L"ok", NULL, L"1") == S_OK,
              "start tag stayed open after failed validation calls");

        /* Happy-path roundtrip: valid surrogate pair + XML escaping + raw + end + flush */
        WCHAR esc_and_sur[9] = { L'a', L'&', L'<', L'>', L'\r', 0xD83D, 0xDE00, L'z', 0 };
        CHECK(wr->lpVtbl->WriteString(wr, esc_and_sur) == S_OK, "WriteString valid escaping + surrogate");
        CHECK(wr->lpVtbl->WriteChars(wr, L"hi", 2) == S_OK, "WriteChars valid");
        CHECK(wr->lpVtbl->WriteRawChars(wr, L"<x/>", 4) == S_OK, "WriteRawChars valid");
        CHECK(wr->lpVtbl->WriteEndElement(wr) == S_OK, "WriteEndElement");
        CHECK(wr->lpVtbl->Flush(wr) == S_OK, "Flush");

        const char *want = "<r ok=\"1\">a&amp;&lt;&gt;&#xD;\xF0\x9F\x98\x80zhi<x/></r>";
        CHECK(strstr(stm.buf, want) != NULL, "xmllite output clean (no leaked prefix): got '%s'", stm.buf);
        wr->lpVtbl->Release(wr);
    }
    FreeLibrary(hx);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    WCHAR tmp[MAX_PATH] = {0}, tdir[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(tdir, MAX_PATH, L"%ls\\tt_s149w1_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tdir, NULL);

    test_threadpool_wait();
    test_alpc_and_tp_timer();
    test_nls_sections();
    test_nls_titlecase();
    test_rasapi32_abi(tdir);
    test_wsdapi_and_query();
    test_powrprof();
    test_xmllite_atomic_validation();

    RemoveDirectoryW(tdir);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_S149_W1_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_S149_W1_1440 OK (%d checks)\n", g_pass);
    return 0;
}
