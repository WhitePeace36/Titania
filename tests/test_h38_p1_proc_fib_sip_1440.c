/*
 * Regression tests for H38-P1-PROC-FIB-SIP:
 *   H38-KERN-01: thread_context_regs UnwindUndo (at_end=true) + fault-safe CONTEXT copy (zero RW->RO partial clobber)
 *   H37-AC-06:   Set/GetThreadIdealProcessorEx, GetThreadIOPendingFlag, GetProcessPriorityBoost (+ GroupAffinity) probes
 *   H38-KERN-10: rundown_terminated UnwindUndo guard around tt_retire_obj_defer_enter/leave
 *   H39-I386-04: fiber_alloc 16-byte aligned guest-heap allocation <= lpMaximumApplicationAddress on i386
 *   H39-TOC-07:  All 7 CryptSIP* exports accept V1 SIP_SUBJECTINFO (88 B x64 / 52 B i386) abutting PAGE_NOACCESS,
 *                reject cbSize < V1, and impose no artificial 4096 upper cap.
 */
#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " #cond " -- ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef LONG (WINAPI *fn_RegionTest)(int, DWORD);

/* ==================== H38-KERN-01: thread_context_regs UnwindUndo + probes ==================== */
typedef struct {
    volatile LONG stop;
    volatile LONG ticks;
} spin_ctx_t;

static DWORD WINAPI spin_worker(void *p)
{
    spin_ctx_t *s = (spin_ctx_t *)p;
    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        InterlockedIncrement(&s->ticks);
        if ((s->ticks & 0x3FF) == 0) Sleep(0);
    }
    return 0;
}

typedef struct {
    HANDLE target;
    volatile LONG started;
} ctx_caller_t;

static DWORD WINAPI ctx_spam_worker(void *p)
{
    ctx_caller_t *c = (ctx_caller_t *)p;
    CONTEXT ctx;
    InterlockedExchange(&c->started, 1);
    for (;;) {
        memset(&ctx, 0, sizeof ctx);
        ctx.ContextFlags = CONTEXT_FULL;
        GetThreadContext(c->target, &ctx);
    }
    return 0;
}

static void test_h38_kern_01_thread_context(void)
{
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "KERN-01: VirtualAlloc 3 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_READONLY, &oldp), "KERN-01: PAGE_READONLY page 1");
    CHECK(VirtualProtect(pages + 0x2000, 0x1000, PAGE_NOACCESS, &oldp), "KERN-01: PAGE_NOACCESS page 2");
    BYTE *ro_page = pages + 0x1000;
    BYTE *noacc = pages + 0x2000;

    spin_ctx_t sc;
    sc.stop = 0;
    sc.ticks = 0;
    HANDLE th = CreateThread(NULL, 0, spin_worker, &sc, 0, NULL);
    CHECK(th != NULL, "KERN-01: CreateThread spin_worker");
    if (!th) { VirtualFree(pages, 0, MEM_RELEASE); return; }

    /* Wait until spin_worker is actively running */
    for (int i = 0; i < 200 && InterlockedCompareExchange(&sc.ticks, 0, 0) < 10; i++) Sleep(1);

    /* (a) GetThreadContext/SetThreadContext with PAGE_NOACCESS -> ERROR_NOACCESS, worker not hung */
    SetLastError(0);
    CHECK(!GetThreadContext(th, (CONTEXT *)noacc) && GetLastError() == ERROR_NOACCESS,
          "KERN-01a: GetThreadContext noacc err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!SetThreadContext(th, (const CONTEXT *)noacc) && GetLastError() == ERROR_NOACCESS,
          "KERN-01a: SetThreadContext noacc err=%lu", (unsigned long)GetLastError());

    /* (b) RW->RO straddling CONTEXT (16-byte aligned, first 256 B in RW page, rest in RO page):
     *     must fail with ERROR_NOACCESS and leave ALL 256 B in RW page untouched (zero partial clobber!). */
    BYTE *straddle = ro_page - 256;
    memset(straddle, 0xA5, 256);
    ((CONTEXT *)straddle)->ContextFlags = CONTEXT_FULL;
    BYTE snap[256];
    memcpy(snap, straddle, 256);
    SetLastError(0);
    CHECK(!GetThreadContext(th, (CONTEXT *)straddle) && GetLastError() == ERROR_NOACCESS,
          "KERN-01b: GetThreadContext RW->RO straddle err=%lu", (unsigned long)GetLastError());
    CHECK(memcmp(straddle, snap, 256) == 0, "KERN-01b: zero RW->RO partial clobber");

    /* Confirm spin_worker is still running freely after faulting context calls */
    LONG t0 = InterlockedCompareExchange(&sc.ticks, 0, 0);
    for (int i = 0; i < 200 && InterlockedCompareExchange(&sc.ticks, 0, 0) == t0; i++) Sleep(1);
    CHECK(InterlockedCompareExchange(&sc.ticks, 0, 0) > t0, "KERN-01b: worker still alive");

    /* (c) TerminateThread on callers spamming GetThreadContext on running target:
     *     temporary suspension must NEVER leak t->susp_count or hang target! (Also exercises H38-KERN-10.) */
    for (int iter = 0; iter < 16; iter++) {
        ctx_caller_t cc;
        cc.target = th;
        cc.started = 0;
        HANDLE spammer = CreateThread(NULL, 0, ctx_spam_worker, &cc, 0, NULL);
        CHECK(spammer != NULL, "KERN-01c: spawn spammer %d", iter);
        if (!spammer) break;
        for (int i = 0; i < 200 && !InterlockedCompareExchange(&cc.started, 0, 0); i++) Sleep(1);
        Sleep(1);
        CHECK(TerminateThread(spammer, 0x42), "KERN-01c: TerminateThread spammer %d err=%lu", iter, (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(spammer, 5000) == WAIT_OBJECT_0, "KERN-01c: spammer %d exited", iter);
        CloseHandle(spammer);
    }

    LONG t1 = InterlockedCompareExchange(&sc.ticks, 0, 0);
    for (int i = 0; i < 300 && InterlockedCompareExchange(&sc.ticks, 0, 0) == t1; i++) Sleep(1);
    CHECK(InterlockedCompareExchange(&sc.ticks, 0, 0) > t1,
          "KERN-01c: target worker NOT hung after 16 TerminateThread(GetThreadContext) rounds");

    InterlockedExchange(&sc.stop, 1);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "KERN-01: spin_worker exited");
    CloseHandle(th);
    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ==================== H38-KERN-10: deferred self-rundown must not underflow g_retire_obj_defer ==================== */
typedef struct {
    fn_RegionTest region;
    volatile LONG entered;
} region_term_ctx_t;

static DWORD WINAPI region_sleep_worker(void *p)
{
    region_term_ctx_t *rc = (region_term_ctx_t *)p;
    InterlockedExchange(&rc->entered, 1);
    rc->region(0, 80);   /* stays inside tt_nosuspend region for 80 ms so TerminateThread triggers term_deferred_entry self-rundown */
    return 0;
}

typedef struct {
    HANDLE hRead;
    volatile LONG entered;
} pipe_read_ctx_t;

static DWORD WINAPI pipe_read_worker(void *p)
{
    pipe_read_ctx_t *pc = (pipe_read_ctx_t *)p;
    BYTE buf[16];
    DWORD nread = 0;
    InterlockedExchange(&pc->entered, 1);
    ReadFile(pc->hRead, buf, sizeof buf, &nread, NULL);
    return 0;
}

static void test_h38_kern_10_self_rundown_retire_drain(void)
{
    fn_RegionTest region = (fn_RegionTest)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    CHECK(region != NULL && region(0, 0) == 0, "KERN-10: TitaniaRegionTest hook requires TITANIA_TEST_HOOKS=1");
    if (!region || region(0, 0) != 0) return;

    /* 1. Trigger deferred self-rundown: terminate a thread while inside a no-suspend region (term_deferred_entry -> rundown_terminated(self)). */
    region_term_ctx_t rc = { region, 0 };
    HANDLE rth = CreateThread(NULL, 0, region_sleep_worker, &rc, 0, NULL);
    CHECK(rth != NULL, "KERN-10: spawn region_sleep_worker");
    if (!rth) return;
    for (int i = 0; i < 200 && !InterlockedCompareExchange(&rc.entered, 0, 0); i++) Sleep(1);
    Sleep(15);
    CHECK(TerminateThread(rth, 0x10), "KERN-10: TerminateThread inside region err=%lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(rth, 5000) == WAIT_OBJECT_0, "KERN-10: region worker signalled");
    CloseHandle(rth);
    /* Give the terminated thread's 80ms nanosleep time to leave the region and complete term_deferred_entry self-rundown. */
    Sleep(120);

    /* 2. Verify g_retire_obj_defer was NOT underflowed to 0xFFFFFFFFu: terminate a thread blocked in ReadFile on a pipe
     *    (which holds ObjRetireGuard on the read end), close the read handle, and verify WriteFile sees broken pipe
     *    because tt_retire_obj_drain() actually ran and released the retired tt_object ref (closing its Linux fd). */
    HANDLE hRead = NULL, hWrite = NULL;
    CHECK(CreatePipe(&hRead, &hWrite, NULL, 0), "KERN-10: CreatePipe err=%lu", (unsigned long)GetLastError());
    if (!hRead || !hWrite) return;

    pipe_read_ctx_t pc = { hRead, 0 };
    HANDLE pth = CreateThread(NULL, 0, pipe_read_worker, &pc, 0, NULL);
    CHECK(pth != NULL, "KERN-10: spawn pipe_read_worker");
    if (pth) {
        for (int i = 0; i < 200 && !InterlockedCompareExchange(&pc.entered, 0, 0); i++) Sleep(1);
        Sleep(15);
        CHECK(TerminateThread(pth, 0x11), "KERN-10: TerminateThread pipe_read_worker err=%lu", (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(pth, 5000) == WAIT_OBJECT_0, "KERN-10: pipe_read_worker signalled");
        CloseHandle(pth);
    }
    CloseHandle(hRead);

    /* Trigger drain via a dummy WriteFile/ReadFile path or check WriteFile on hWrite directly (WriteFile calls tt_retire_obj_drain). */
    DWORD wrote = 0;
    BYTE b = 'Z';
    SetLastError(0);
    BOOL wok = WriteFile(hWrite, &b, 1, &wrote, NULL);
    DWORD werr = GetLastError();
    CHECK(!wok && (werr == ERROR_BROKEN_PIPE || werr == ERROR_NO_DATA),
          "KERN-10: retired pipe read-end must drain after self-rundown (wok=%d err=%lu)", (int)wok, (unsigned long)werr);
    CloseHandle(hWrite);
}

/* ==================== H37-AC-06: process_thread guest pointer probes ==================== */
typedef struct { WORD Group; BYTE Number; BYTE Reserved; } PROC_NUM_T_;
typedef struct { ULONG_PTR Mask; WORD Group; WORD Reserved[3]; } GRP_AFF_T_;
typedef BOOL (WINAPI *fn_SetIdealEx)(HANDLE, PROC_NUM_T_ *, PROC_NUM_T_ *);
typedef BOOL (WINAPI *fn_GetIdealEx)(HANDLE, PROC_NUM_T_ *);
typedef BOOL (WINAPI *fn_GetIOPending)(HANDLE, BOOL *);
typedef BOOL (WINAPI *fn_GetProcBoost)(HANDLE, BOOL *);
typedef BOOL (WINAPI *fn_GetGrpAff)(HANDLE, GRP_AFF_T_ *);
typedef BOOL (WINAPI *fn_SetGrpAff)(HANDLE, const GRP_AFF_T_ *, GRP_AFF_T_ *);

static void test_h37_ac_06_proc_thread_probes(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_SetIdealEx pSetIdealEx = (fn_SetIdealEx)(void *)GetProcAddress(k32, "SetThreadIdealProcessorEx");
    fn_GetIdealEx pGetIdealEx = (fn_GetIdealEx)(void *)GetProcAddress(k32, "GetThreadIdealProcessorEx");
    fn_GetIOPending pGetIOPend = (fn_GetIOPending)(void *)GetProcAddress(k32, "GetThreadIOPendingFlag");
    fn_GetProcBoost pGetBoost = (fn_GetProcBoost)(void *)GetProcAddress(k32, "GetProcessPriorityBoost");
    fn_GetGrpAff pGetGrp = (fn_GetGrpAff)(void *)GetProcAddress(k32, "GetThreadGroupAffinity");
    fn_SetGrpAff pSetGrp = (fn_SetGrpAff)(void *)GetProcAddress(k32, "SetThreadGroupAffinity");
    CHECK(pSetIdealEx && pGetIdealEx && pGetIOPend && pGetBoost && pGetGrp && pSetGrp,
          "AC-06: resolve kernel32 thread/process exports");
    if (!pSetIdealEx || !pGetIdealEx || !pGetIOPend || !pGetBoost) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x3000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "AC-06: VirtualAlloc 3 pages");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_READONLY, &oldp), "AC-06: PAGE_READONLY");
    CHECK(VirtualProtect(pages + 0x2000, 0x1000, PAGE_NOACCESS, &oldp), "AC-06: PAGE_NOACCESS");
    BYTE *ro = pages + 0x1000;
    BYTE *noacc = pages + 0x2000;

    HANDLE cur_t = GetCurrentThread();
    HANDLE cur_p = GetCurrentProcess();
    PROC_NUM_T_ good_pn = { 0, 0, 0 }, prev_pn = { 0x55, 0x55, 0x55 };

    /* SetThreadIdealProcessorEx */
    SetLastError(0);
    CHECK(!pSetIdealEx(cur_t, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AC-06: SetIdealEx NULL p err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSetIdealEx(cur_t, (PROC_NUM_T_ *)noacc, NULL) && GetLastError() == ERROR_NOACCESS,
          "AC-06: SetIdealEx noacc p err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSetIdealEx(cur_t, &good_pn, (PROC_NUM_T_ *)noacc) && GetLastError() == ERROR_NOACCESS,
          "AC-06: SetIdealEx noacc prev err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pSetIdealEx(cur_t, &good_pn, (PROC_NUM_T_ *)ro) && GetLastError() == ERROR_NOACCESS,
          "AC-06: SetIdealEx RO prev err=%lu", (unsigned long)GetLastError());
    ro[-2] = 0x5A; ro[-1] = 0xA5;
    SetLastError(0);
    CHECK(!pSetIdealEx(cur_t, &good_pn, (PROC_NUM_T_ *)(ro - 2)) && GetLastError() == ERROR_NOACCESS,
          "AC-06: SetIdealEx RW->RO prev err=%lu", (unsigned long)GetLastError());
    CHECK(ro[-2] == 0x5A && ro[-1] == 0xA5, "AC-06: SetIdealEx zero RW->RO partial clobber");
    CHECK(pSetIdealEx(cur_t, &good_pn, &prev_pn), "AC-06: SetIdealEx valid ok");

    /* GetThreadIdealProcessorEx */
    SetLastError(0);
    CHECK(!pGetIdealEx(cur_t, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "AC-06: GetIdealEx NULL err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetIdealEx(cur_t, (PROC_NUM_T_ *)noacc) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetIdealEx noacc err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetIdealEx(cur_t, (PROC_NUM_T_ *)ro) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetIdealEx RO err=%lu", (unsigned long)GetLastError());
    ro[-2] = 0x3C; ro[-1] = 0xC3;
    SetLastError(0);
    CHECK(!pGetIdealEx(cur_t, (PROC_NUM_T_ *)(ro - 2)) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetIdealEx RW->RO err=%lu", (unsigned long)GetLastError());
    CHECK(ro[-2] == 0x3C && ro[-1] == 0xC3, "AC-06: GetIdealEx zero RW->RO partial clobber");
    prev_pn.Group = 9; prev_pn.Number = 99; prev_pn.Reserved = 9;
    CHECK(pGetIdealEx(cur_t, &prev_pn) && prev_pn.Group == 0 && prev_pn.Number == 0 && prev_pn.Reserved == 0,
          "AC-06: GetIdealEx valid ok");

    /* GetThreadIOPendingFlag */
    SetLastError(0);
    CHECK(!pGetIOPend(cur_t, NULL) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetIOPend NULL err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetIOPend(cur_t, (BOOL *)noacc) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetIOPend noacc err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetIOPend(cur_t, (BOOL *)ro) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetIOPend RO err=%lu", (unsigned long)GetLastError());
    ro[-2] = 0x77; ro[-1] = 0x88;
    SetLastError(0);
    CHECK(!pGetIOPend(cur_t, (BOOL *)(ro - 2)) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetIOPend RW->RO err=%lu", (unsigned long)GetLastError());
    CHECK(ro[-2] == 0x77 && ro[-1] == 0x88, "AC-06: GetIOPend zero RW->RO partial clobber");
    BOOL pend = TRUE;
    CHECK(pGetIOPend(cur_t, &pend) && pend == FALSE, "AC-06: GetIOPend valid ok");

    /* GetProcessPriorityBoost */
    SetLastError(0);
    CHECK(!pGetBoost(cur_p, NULL) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetBoost NULL err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetBoost(cur_p, (BOOL *)noacc) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetBoost noacc err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGetBoost(cur_p, (BOOL *)ro) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetBoost RO err=%lu", (unsigned long)GetLastError());
    ro[-2] = 0x11; ro[-1] = 0x22;
    SetLastError(0);
    CHECK(!pGetBoost(cur_p, (BOOL *)(ro - 2)) && GetLastError() == ERROR_NOACCESS,
          "AC-06: GetBoost RW->RO err=%lu", (unsigned long)GetLastError());
    CHECK(ro[-2] == 0x11 && ro[-1] == 0x22, "AC-06: GetBoost zero RW->RO partial clobber");
    BOOL boost = 123;
    CHECK(pGetBoost(cur_p, &boost) && (boost == FALSE || boost == TRUE), "AC-06: GetBoost valid ok");

    /* Sibling: GetThreadGroupAffinity / SetThreadGroupAffinity RW->RO zero partial clobber */
    if (pGetGrp && pSetGrp) {
        ro[-4] = 0xDE; ro[-3] = 0xAD; ro[-2] = 0xBE; ro[-1] = 0xEF;
        SetLastError(0);
        CHECK(!pGetGrp(cur_t, (GRP_AFF_T_ *)(ro - 4)) && GetLastError() == ERROR_NOACCESS,
              "AC-06: GetGrpAff RW->RO err=%lu", (unsigned long)GetLastError());
        CHECK(ro[-4] == 0xDE && ro[-3] == 0xAD && ro[-2] == 0xBE && ro[-1] == 0xEF,
              "AC-06: GetGrpAff zero RW->RO partial clobber");
        GRP_AFF_T_ ga;
        memset(&ga, 0, sizeof ga);
        CHECK(pGetGrp(cur_t, &ga) && ga.Mask != 0, "AC-06: GetGrpAff valid ok");
        SetLastError(0);
        CHECK(!pSetGrp(cur_t, &ga, (GRP_AFF_T_ *)(ro - 4)) && GetLastError() == ERROR_NOACCESS,
              "AC-06: SetGrpAff RW->RO prev err=%lu", (unsigned long)GetLastError());
        CHECK(ro[-4] == 0xDE && ro[-3] == 0xAD && ro[-2] == 0xBE && ro[-1] == 0xEF,
              "AC-06: SetGrpAff zero RW->RO partial clobber");
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ==================== H39-I386-04: fiber_alloc address bounds & 16-byte alignment ==================== */
static void *g_main_fiber = NULL;
static int g_fiber_ran = 0;

static void WINAPI test_fiber_proc(void *param)
{
    void *cur = GetCurrentFiber();
    void *data = GetFiberData();
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    CHECK(cur != NULL && ((uintptr_t)cur & 15u) == 0,
          "I386-04: child fiber %p 16-byte aligned", cur);
    CHECK((uintptr_t)cur <= (uintptr_t)si.lpMaximumApplicationAddress,
          "I386-04: child fiber %p <= max_app %p", cur, si.lpMaximumApplicationAddress);
    CHECK(data == param && data == (void *)(uintptr_t)0x12345678u,
          "I386-04: GetFiberData %p matches param", data);
    g_fiber_ran = 1;
    SwitchToFiber(g_main_fiber);
}

static void test_h39_i386_04_fiber_alloc(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    uintptr_t max_app = (uintptr_t)si.lpMaximumApplicationAddress;

#ifndef _WIN64
    /* Punch a 16 MiB hole above 2 GiB (if non-LAA) so raw glibc aligned_alloc/mmap would land >2 GiB! */
    fn_RegionTest region = (fn_RegionTest)(void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "TitaniaRegionTest");
    if (region && region(0, 0) == 0) {
        (void)region(47, 0);
    }
#endif

    void *main_f = ConvertThreadToFiberEx((void *)(uintptr_t)0xCAFEBABEu, FIBER_FLAG_FLOAT_SWITCH);
    CHECK(main_f != NULL, "I386-04: ConvertThreadToFiberEx err=%lu", (unsigned long)GetLastError());
    if (!main_f) return;
    g_main_fiber = main_f;
    CHECK(((uintptr_t)main_f & 15u) == 0, "I386-04: main fiber %p 16-byte aligned", main_f);
    CHECK((uintptr_t)main_f <= max_app, "I386-04: main fiber %p <= max_app %p", main_f, (void *)max_app);
    CHECK(GetCurrentFiber() == main_f && GetFiberData() == (void *)(uintptr_t)0xCAFEBABEu,
          "I386-04: main GetCurrentFiber/GetFiberData");

    /* Allocate several fibers (including FIBER_FLAG_FLOAT_SWITCH for fxsave/fxrstor 16-byte alignment check) */
    void *fibs[16];
    for (int i = 0; i < 16; i++) {
        fibs[i] = CreateFiberEx(0, 0, FIBER_FLAG_FLOAT_SWITCH, test_fiber_proc, (void *)(uintptr_t)0x12345678u);
        CHECK(fibs[i] != NULL, "I386-04: CreateFiberEx[%d] err=%lu", i, (unsigned long)GetLastError());
        if (fibs[i]) {
            CHECK(((uintptr_t)fibs[i] & 15u) == 0, "I386-04: fib[%d]=%p 16-byte aligned", i, fibs[i]);
            CHECK((uintptr_t)fibs[i] <= max_app, "I386-04: fib[%d]=%p <= max_app %p", i, fibs[i], (void *)max_app);
        }
    }
    if (fibs[0]) {
        g_fiber_ran = 0;
        SwitchToFiber(fibs[0]);
        CHECK(g_fiber_ran == 1, "I386-04: SwitchToFiber with FIBER_FLAG_FLOAT_SWITCH ran");
    }
    for (int i = 0; i < 16; i++) {
        if (fibs[i]) DeleteFiber(fibs[i]);
    }
    CHECK(ConvertFiberToThread(), "I386-04: ConvertFiberToThread ok");
}

/* ==================== H39-TOC-07: CryptSIP* V1 SIP_SUBJECTINFO guard-page parity ==================== */
#pragma pack(push, 8)
typedef struct {
    DWORD cbData;
    BYTE *pbData;
} BLOB_T_;

typedef struct {
    char *pszObjId;
    BLOB_T_ Parameters;
} ALGID_T_;

typedef struct {
    DWORD cbSize;
    GUID *pgSubjectType;
    HANDLE hFile;
    const WCHAR *pwsFileName;
    const WCHAR *pwsDisplayName;
    DWORD dwReserved1;
    DWORD dwIntVersion;
    ULONG_PTR hProv;
    ALGID_T_ DigestAlgorithm;
    DWORD dwFlags;
    DWORD dwEncodingType;
} SIP_SUBJECTINFO_V1_T_;

typedef struct {
    SIP_SUBJECTINFO_V1_T_ v1;
    DWORD dwReserved2;
    DWORD fdwCAPISettings;
    DWORD fdwSecuritySettings;
    DWORD dwIndex;
    DWORD dwUnionChoice;
    void *psUnion;
    void *pClientData;
} SIP_SUBJECTINFO_V2_T_;

typedef struct {
    struct { char *pszObjId; BLOB_T_ Value; } Data;
    ALGID_T_ DigestAlgorithm;
    BLOB_T_ Digest;
} SIP_INDIRECT_DATA_T_;

typedef struct {
    DWORD cbSize;
    DWORD dwVersion;
    BOOL isMultiSign;
    DWORD dwFlags;
} SIP_CAP_SET_V3_T_;
#pragma pack(pop)

typedef BOOL (WINAPI *fn_SipGet)(void *, DWORD *, DWORD, DWORD *, BYTE *);
typedef BOOL (WINAPI *fn_SipPut)(void *, DWORD, DWORD *, DWORD, BYTE *);
typedef BOOL (WINAPI *fn_SipRem)(void *, DWORD);
typedef BOOL (WINAPI *fn_SipCreate)(void *, DWORD *, void *);
typedef BOOL (WINAPI *fn_SipVerify)(void *, void *);
typedef BOOL (WINAPI *fn_SipCaps)(void *, SIP_CAP_SET_V3_T_ *);
typedef BOOL (WINAPI *fn_SipSealed)(void *, const BYTE *, DWORD, BYTE *, DWORD *);

static const GUID GUID_SIP_PE_T = { 0xC689AAB8, 0x8E78, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };
static const GUID GUID_SIP_FLAT_T = { 0xDE351A42, 0x8E59, 0x11D0, { 0x8C, 0x47, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE } };

static void test_h39_toc_07_crypt_sip_v1(void)
{
    HMODULE wt = LoadLibraryA("wintrust.dll");
    CHECK(wt != NULL, "TOC-07: LoadLibrary wintrust.dll");
    if (!wt) return;
    fn_SipGet pGet = (fn_SipGet)(void *)GetProcAddress(wt, "CryptSIPGetSignedDataMsg");
    fn_SipPut pPut = (fn_SipPut)(void *)GetProcAddress(wt, "CryptSIPPutSignedDataMsg");
    fn_SipRem pRem = (fn_SipRem)(void *)GetProcAddress(wt, "CryptSIPRemoveSignedDataMsg");
    fn_SipCreate pCreate = (fn_SipCreate)(void *)GetProcAddress(wt, "CryptSIPCreateIndirectData");
    fn_SipVerify pVerify = (fn_SipVerify)(void *)GetProcAddress(wt, "CryptSIPVerifyIndirectData");
    fn_SipCaps pCaps = (fn_SipCaps)(void *)GetProcAddress(wt, "CryptSIPGetCaps");
    fn_SipSealed pSealed = (fn_SipSealed)(void *)GetProcAddress(wt, "CryptSIPGetSealedDigest");
    CHECK(pGet && pPut && pRem && pCreate && pVerify && pCaps && pSealed, "TOC-07: resolve all 7 CryptSIP* exports");
    if (!pGet || !pPut || !pRem || !pCreate || !pVerify || !pCaps || !pSealed) return;

    const size_t V1_SZ = sizeof(SIP_SUBJECTINFO_V1_T_);
    CHECK(V1_SZ == (sizeof(void *) == 8 ? 88u : 52u), "TOC-07: V1 size=%zu", V1_SZ);

    /* Create a writable temp copy of our own PE executable for Put/Get/Remove/Create/Verify/Sealed tests */
    WCHAR exe_path[MAX_PATH], tmp_dir[MAX_PATH], tmp_pe[MAX_PATH];
    DWORD elen = GetModuleFileNameW(NULL, exe_path, MAX_PATH);
    DWORD dlen = GetTempPathW(MAX_PATH, tmp_dir);
    CHECK(elen > 0 && dlen > 0, "TOC-07: paths");
    if (!elen || !dlen) return;
    CHECK(GetTempFileNameW(tmp_dir, L"sip", 0, tmp_pe) != 0, "TOC-07: GetTempFileNameW");
    CHECK(CopyFileW(exe_path, tmp_pe, FALSE), "TOC-07: CopyFileW err=%lu", (unsigned long)GetLastError());

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "TOC-07: VirtualAlloc 2 pages");
    if (!pages) { DeleteFileW(tmp_pe); return; }
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 0x1000, 0x1000, PAGE_NOACCESS, &oldp), "TOC-07: PAGE_NOACCESS");
    BYTE *guard = pages + 0x1000;

    /* Place V1 SIP_SUBJECTINFO_V1_T_ flush against PAGE_NOACCESS! Any read past V1_SZ faults! */
    SIP_SUBJECTINFO_V1_T_ *v1 = (SIP_SUBJECTINFO_V1_T_ *)(guard - V1_SZ);
    memset(v1, 0, V1_SZ);
    GUID pe_guid = GUID_SIP_PE_T;
    v1->cbSize = (DWORD)V1_SZ;
    v1->pgSubjectType = &pe_guid;
    v1->pwsFileName = tmp_pe;
    v1->DigestAlgorithm.pszObjId = (char *)"2.16.840.1.101.3.4.2.1"; /* SHA-256 */

    /* 1. CryptSIPGetCaps with V1 struct abutting guard page */
    SIP_CAP_SET_V3_T_ caps;
    memset(&caps, 0, sizeof caps);
    caps.cbSize = sizeof caps;
    CHECK(pCaps(v1, &caps) && caps.dwVersion == 2 && caps.isMultiSign,
          "TOC-07: CryptSIPGetCaps V1 guard-abutting err=%lu", (unsigned long)GetLastError());

    /* 2. CryptSIPCreateIndirectData + 3. CryptSIPVerifyIndirectData with V1 struct abutting guard page */
    DWORD cb_ind = 0;
    CHECK(pCreate(v1, &cb_ind, NULL) && cb_ind >= sizeof(SIP_INDIRECT_DATA_T_),
          "TOC-07: CryptSIPCreateIndirectData size query V1 err=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb_ind);
    BYTE *ind_buf = cb_ind ? (BYTE *)malloc(cb_ind) : NULL;
    if (ind_buf) {
        CHECK(pCreate(v1, &cb_ind, ind_buf),
              "TOC-07: CryptSIPCreateIndirectData V1 err=%lu", (unsigned long)GetLastError());
        CHECK(pVerify(v1, ind_buf),
              "TOC-07: CryptSIPVerifyIndirectData V1 err=%lu", (unsigned long)GetLastError());
        free(ind_buf);
    }

    /* 4. CryptSIPGetSignedDataMsg before signing -> TRUST_E_NOSIGNATURE (not ERROR_INVALID_PARAMETER!) */
    DWORD enc = 0, cb_sig = 0;
    SetLastError(0);
    CHECK(!pGet(v1, &enc, 0, &cb_sig, NULL) && GetLastError() == (DWORD)0x800B0100u,
          "TOC-07: CryptSIPGetSignedDataMsg V1 unsigned err=0x%lx", (unsigned long)GetLastError());

    /* 5. CryptSIPPutSignedDataMsg with V1 struct abutting guard page */
    BYTE fake_sig[16] = { 0x30, 0x0E, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14 };
    DWORD put_idx = 99;
    CHECK(pPut(v1, 0x10001u, &put_idx, sizeof fake_sig, fake_sig) && put_idx == 0,
          "TOC-07: CryptSIPPutSignedDataMsg V1 err=%lu idx=%lu", (unsigned long)GetLastError(), (unsigned long)put_idx);

    /* Re-verify CryptSIPGetSignedDataMsg reads back the signature with V1 struct */
    cb_sig = 0;
    CHECK(pGet(v1, &enc, 0, &cb_sig, NULL) && cb_sig >= sizeof fake_sig,
          "TOC-07: CryptSIPGetSignedDataMsg V1 size query err=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb_sig);
    BYTE out_sig[64];
    DWORD out_cb = sizeof out_sig;
    CHECK(pGet(v1, &enc, 0, &out_cb, out_sig) && out_cb == sizeof fake_sig && memcmp(out_sig, fake_sig, sizeof fake_sig) == 0,
          "TOC-07: CryptSIPGetSignedDataMsg V1 readback err=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)out_cb);

    /* 6. CryptSIPGetSealedDigest with V1 struct abutting guard page */
    DWORD cb_dig = 0;
    CHECK(pSealed(v1, fake_sig, sizeof fake_sig, NULL, &cb_dig) && cb_dig == 32,
          "TOC-07: CryptSIPGetSealedDigest V1 size query err=%lu cb=%lu", (unsigned long)GetLastError(), (unsigned long)cb_dig);

    /* 7. CryptSIPRemoveSignedDataMsg with V1 struct abutting guard page */
    CHECK(pRem(v1, 0), "TOC-07: CryptSIPRemoveSignedDataMsg V1 err=%lu", (unsigned long)GetLastError());

    /* Negative: cbSize < V1_SZ must fail with ERROR_INVALID_PARAMETER across exports */
    v1->cbSize = (DWORD)(V1_SZ - 1);
    SetLastError(0);
    CHECK(!pCaps(v1, &caps) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TOC-07: cbSize < V1 rejected err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pGet(v1, &enc, 0, &cb_sig, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TOC-07: Get cbSize < V1 rejected err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!pRem(v1, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TOC-07: Remove cbSize < V1 rejected err=%lu", (unsigned long)GetLastError());

    /* Negative: PAGE_NOACCESS pSubjectInfo must fail cleanly with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!pCaps(guard, &caps) && GetLastError() == ERROR_INVALID_PARAMETER,
          "TOC-07: noacc pSubjectInfo rejected err=%lu", (unsigned long)GetLastError());

    /* Positive: large cbSize (> 4096, no artificial upper cap!) on a full V2 struct succeeds */
    SIP_SUBJECTINFO_V2_T_ v2;
    memset(&v2, 0, sizeof v2);
    GUID flat_guid = GUID_SIP_FLAT_T;
    v2.v1.cbSize = 8192;
    v2.v1.pgSubjectType = &flat_guid;
    v2.v1.pwsFileName = tmp_pe;
    CHECK(pCaps(&v2, &caps) && caps.dwVersion == 2,
          "TOC-07: large cbSize=8192 accepted (no 4096 cap) err=%lu", (unsigned long)GetLastError());

    VirtualFree(pages, 0, MEM_RELEASE);
    DeleteFileW(tmp_pe);
}

int main(void)
{
    test_h38_kern_01_thread_context();
    test_h38_kern_10_self_rundown_retire_drain();
    test_h37_ac_06_proc_thread_probes();
    test_h39_i386_04_fiber_alloc();
    test_h39_toc_07_crypt_sip_v1();
    if (g_fails) {
        fprintf(stderr, "TEST_H38_P1_PROC_FIB_SIP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H38_P1_PROC_FIB_SIP_1440 OK\n");
    return 0;
}
