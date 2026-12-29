/*
 * Regression test for Hunt 42 P1 unwind/suspend fixes:
 *  - H42-CSP-04 (src/seh_host_unwind.cpp): tt_undo_grow() scales tt_undos.limit
 *    with grown cap (e + cap - (cap >> 2)) and avoids O(N^2) cold-path scans at
 *    depth >= 24; verifies deep nesting (> 96), steady-state churn at depth 40/70,
 *    SEH unwind from depth 80, and longjmp recovery.
 *  - H42-CSP-05 (src/process_suspend.cpp): __atomic_signal_fence(__ATOMIC_SEQ_CST)
 *    brackets around tt_unwind_guard in mask_host_context() and tt_pe_take();
 *    verifies host-ELF context masking round-trips and pending SetThreadContext
 *    interaction with SEH/VEH unwind (tt_pe_take).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* Dual-arch SEH try/except helper */
struct seh_node {
    volatile DWORD code;
};
#ifdef __x86_64__
int seh_call(void (*fn)(void *), void *arg, struct seh_node *n);
extern char seh_call_land[];
__asm__(
    ".text\n.globl seh_call\n.def seh_call; .scl 2; .type 32; .endef\n.seh_proc seh_call\nseh_call:\n"
    "\tsubq $56, %rsp\n\t.seh_stackalloc 56\n\t.seh_endprologue\n\t.seh_handler seh_call_handler, @except, @unwind\n"
    "\tmovq %r8, 32(%rsp)\n\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl seh_call_land\nseh_call_land:\n\taddq $56, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION seh_call_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    struct seh_node *n = *(struct seh_node **)((char *)frame + 32);
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    n->code = r->ExceptionCode;
    RtlUnwindEx(frame, seh_call_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
struct seh_frame { struct seh_frame *prev; void *handler; struct seh_node *n; jmp_buf jb; };
static EXCEPTION_DISPOSITION __cdecl seh_call_handler(EXCEPTION_RECORD *r, struct seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    f->n->code = r->ExceptionCode;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int seh_call(void (*fn)(void *), void *arg, struct seh_node *n)
{
    volatile int caught = 0;
    volatile struct seh_frame f;
    f.prev = (struct seh_frame *)__readfsdword(0);
    f.handler = seh_call_handler;
    f.n = n;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

typedef DWORD (WINAPI *pfn_TitaniaSehGuardTest)(void (WINAPI *cb)(void *), void *arg, DWORD only);

static pfn_TitaniaSehGuardTest pGuardTest;

static DWORD query_undo_depth(void)
{
    if (!pGuardTest) return 0;
    return pGuardTest(NULL, (void *)(uintptr_t)1, 0x7E57000Au);
}

/* ---- Test 1: H42-CSP-04 deep UnwindUndo growth, steady-state churn, SEH unwind, longjmp ---- */
typedef struct {
    HDC hdc;
    int target_depth;
    int cur_depth;
    int max_depth;
    DWORD max_undos;
    int churn_iters;
    int raise_at_target;
    int longjmp_at_target;
    jmp_buf *jb;
} undo_nest_ctx_t;

static int CALLBACK undo_leaf_cb(LPWSTR prof, LPARAM ctx)
{
    (void)prof;
    volatile int *hits = (volatile int *)(uintptr_t)ctx;
    (*hits)++;
    return 1;
}

static int CALLBACK undo_nest_cb(LPWSTR prof, LPARAM ctx)
{
    (void)prof;
    undo_nest_ctx_t *st = (undo_nest_ctx_t *)(uintptr_t)ctx;
    st->cur_depth++;
    if (st->cur_depth > st->max_depth) st->max_depth = st->cur_depth;
    DWORD n = query_undo_depth();
    if (n > st->max_undos) st->max_undos = n;

    if (st->cur_depth < st->target_depth) {
        int r = EnumICMProfilesW(st->hdc, undo_nest_cb, (LPARAM)(uintptr_t)st);
        CHECK(r == 1, "nested EnumICMProfilesW depth %d -> %d err=%lu", st->cur_depth, r, GetLastError());
    } else {
        if (st->churn_iters > 0) {
            DWORD before = query_undo_depth();
            volatile int leaf_hits = 0;
            for (int i = 0; i < st->churn_iters; i++) {
                int r = EnumICMProfilesW(st->hdc, undo_leaf_cb, (LPARAM)(uintptr_t)&leaf_hits);
                if (r != 1) {
                    CHECK(r == 1, "churn EnumICMProfilesW iter %d -> %d err=%lu", i, r, GetLastError());
                    break;
                }
            }
            DWORD after = query_undo_depth();
            CHECK(leaf_hits == st->churn_iters, "churn leaf hits %d != %d", (int)leaf_hits, st->churn_iters);
            CHECK(after == before, "undo depth drifted across churn: before=%lu after=%lu",
                  (unsigned long)before, (unsigned long)after);
        }
        if (st->raise_at_target) {
            RaiseException(0xE0001440u, 0, 0, NULL);
        }
        if (st->longjmp_at_target && st->jb) {
            longjmp(*st->jb, 1);
        }
    }
    st->cur_depth--;
    return 1;
}

static void run_deep_raise(void *arg)
{
    undo_nest_ctx_t *st = (undo_nest_ctx_t *)arg;
    EnumICMProfilesW(st->hdc, undo_nest_cb, (LPARAM)(uintptr_t)st);
}

static void test_undo_grow_scaling(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pGuardTest = (pfn_TitaniaSehGuardTest)(void *)GetProcAddress(k32, "TitaniaSehGuardTest");

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (!hdc) return;
    CHECK(SetICMProfileW(hdc, (LPWSTR)L"srgb.icm"), "SetICMProfileW err=%lu", GetLastError());

    /* 1a. Grow tt_undos past 24, 32, 48, 64, 96 -> cap 128, depth 100 */
    undo_nest_ctx_t st;
    memset(&st, 0, sizeof st);
    st.hdc = hdc;
    st.target_depth = 100;
    int r = EnumICMProfilesW(hdc, undo_nest_cb, (LPARAM)(uintptr_t)&st);
    CHECK(r == 1, "depth-100 EnumICMProfilesW -> %d err=%lu", r, GetLastError());
    CHECK(st.max_depth == 100, "reached depth 100 (got %d)", st.max_depth);
    CHECK(st.cur_depth == 0, "returned cleanly to depth 0 (got %d)", st.cur_depth);
    if (pGuardTest) {
        CHECK(st.max_undos >= 100, "tt_undos peak depth >= 100 (got %lu)", (unsigned long)st.max_undos);
        CHECK(query_undo_depth() == 0, "tt_undos drained to 0 after depth-100 (got %lu)", (unsigned long)query_undo_depth());
    }

    /* 1b. Steady-state churn at depth 40 (past old limit=24, cap=64) and depth 70 (cap=128) */
    const int depths[2] = { 40, 70 };
    for (int d = 0; d < 2; d++) {
        memset(&st, 0, sizeof st);
        st.hdc = hdc;
        st.target_depth = depths[d];
        st.churn_iters = 400;
        DWORD t0 = GetTickCount();
        r = EnumICMProfilesW(hdc, undo_nest_cb, (LPARAM)(uintptr_t)&st);
        DWORD dt = GetTickCount() - t0;
        CHECK(r == 1, "churn depth %d -> %d err=%lu", depths[d], r, GetLastError());
        CHECK(st.max_depth == depths[d] && st.cur_depth == 0,
              "churn depth %d balance (max=%d cur=%d)", depths[d], st.max_depth, st.cur_depth);
        CHECK(dt < 5000, "churn at depth %d took too long (%lu ms)", depths[d], (unsigned long)dt);
        if (pGuardTest) {
            CHECK(query_undo_depth() == 0, "tt_undos drained after depth-%d churn (got %lu)",
                  depths[d], (unsigned long)query_undo_depth());
        }
    }

    /* 1c. SEH RaiseException unwind out of depth 80 (must run all 80 UnwindUndo entries cleanly) */
    memset(&st, 0, sizeof st);
    st.hdc = hdc;
    st.target_depth = 80;
    st.raise_at_target = 1;
    struct seh_node sn = { 0 };
    int caught = seh_call(run_deep_raise, &st, &sn);
    CHECK(caught == 1 && sn.code == 0xE0001440u, "SEH caught depth-80 raise (caught=%d code=0x%lx)",
          caught, (unsigned long)sn.code);
    CHECK(st.max_depth == 80, "depth-80 raise reached depth %d", st.max_depth);
    if (pGuardTest) {
        CHECK(query_undo_depth() == 0, "tt_undos drained to 0 after depth-80 SEH unwind (got %lu)",
              (unsigned long)query_undo_depth());
    }

    /* 1d. longjmp out of depth 45 followed by fresh UnwindUndo pushes */
    jmp_buf jb;
    memset(&st, 0, sizeof st);
    st.hdc = hdc;
    st.target_depth = 45;
    st.longjmp_at_target = 1;
    st.jb = &jb;
    if (setjmp(jb) == 0) {
        EnumICMProfilesW(hdc, undo_nest_cb, (LPARAM)(uintptr_t)&st);
        CHECK(0, "longjmp did not jump");
    }
    CHECK(st.max_depth == 45, "depth-45 longjmp reached depth %d", st.max_depth);
    volatile int after_hits = 0;
    r = EnumICMProfilesW(hdc, undo_leaf_cb, (LPARAM)(uintptr_t)&after_hits);
    CHECK(r == 1 && after_hits == 1, "post-longjmp EnumICMProfilesW ok (r=%d hits=%d)", r, (int)after_hits);
    if (pGuardTest) {
        CHECK(query_undo_depth() == 0, "tt_undos drained to 0 after depth-45 longjmp (got %lu)",
              (unsigned long)query_undo_depth());
    }

    DeleteDC(hdc);
}

/* ---- Test 2: H42-CSP-05 mask_host_context & tt_pe_take signal-fence paths ---- */
static volatile LONG g_host_stop;
static HANDLE g_host_ev;

static DWORD WINAPI host_wait_worker(void *arg)
{
    (void)arg;
    while (!InterlockedCompareExchange(&g_host_stop, 0, 0)) {
        WaitForSingleObjectEx(g_host_ev, 1, TRUE);
        SleepEx(0, TRUE);
    }
    return 0;
}

static volatile LONG g_tp_ready;
static HANDLE g_tp_ev;
static HANDLE g_tp_done;

static VOID CALLBACK tp_park_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx)
{
    (void)inst;
    (void)ctx;
    InterlockedExchange(&g_tp_ready, (LONG)GetCurrentThreadId());
    WaitForSingleObject(g_tp_ev, 5000);
    SetEvent(g_tp_done);
}

static void test_mask_host_context(void)
{
    g_host_stop = 0;
    g_host_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_host_ev != NULL, "CreateEvent host_ev");
    if (!g_host_ev) return;

    HANDLE th = CreateThread(NULL, 0, host_wait_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread host_wait_worker");
    if (th) {
        for (int i = 0; i < 60; i++) {
            DWORD prev = SuspendThread(th);
            CHECK(prev != (DWORD)-1, "SuspendThread host_wait_worker iter %d err=%lu", i, GetLastError());
            if (prev != (DWORD)-1) {
                CONTEXT ctx;
                memset(&ctx, 0, sizeof ctx);
                ctx.ContextFlags = CONTEXT_FULL;
                BOOL ok = GetThreadContext(th, &ctx);
                CHECK(ok, "GetThreadContext host_wait_worker iter %d err=%lu", i, GetLastError());
                if (ok) {
#ifdef __x86_64__
                    CHECK(ctx.Rip != 0 && ctx.Rsp != 0, "masked x64 ctx valid (Rip=%llx Rsp=%llx)",
                          (unsigned long long)ctx.Rip, (unsigned long long)ctx.Rsp);
#else
                    CHECK(ctx.Eip != 0 && ctx.Esp != 0, "masked i386 ctx valid (Eip=%lx Esp=%lx)",
                          (unsigned long)ctx.Eip, (unsigned long)ctx.Esp);
#endif
                    CHECK(SetThreadContext(th, &ctx), "SetThreadContext round-trip iter %d err=%lu", i, GetLastError());
                }
                CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread iter %d", i);
            }
            if ((i & 7) == 0) Sleep(1);
        }
        InterlockedExchange(&g_host_stop, 1);
        SetEvent(g_host_ev);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "host_wait_worker exited");
        CloseHandle(th);
    }
    CloseHandle(g_host_ev);

    /* Also suspend a threadpool worker thread while parked in host wait (mask_host_context) */
    g_tp_ready = 0;
    g_tp_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tp_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (g_tp_ev && g_tp_done && TrySubmitThreadpoolCallback(tp_park_cb, NULL, NULL)) {
        DWORD tid = 0;
        for (int i = 0; i < 200; i++) {
            tid = (DWORD)InterlockedCompareExchange(&g_tp_ready, 0, 0);
            if (tid) break;
            Sleep(5);
        }
        CHECK(tid != 0, "threadpool callback started");
        if (tid) {
            HANDLE tp_h = OpenThread(THREAD_SUSPEND_RESUME | THREAD_GET_CONTEXT | THREAD_SET_CONTEXT, FALSE, tid);
            CHECK(tp_h != NULL, "OpenThread threadpool worker err=%lu", GetLastError());
            if (tp_h) {
                for (int i = 0; i < 10; i++) {
                    if (SuspendThread(tp_h) != (DWORD)-1) {
                        CONTEXT ctx;
                        memset(&ctx, 0, sizeof ctx);
                        ctx.ContextFlags = CONTEXT_FULL;
                        BOOL ok = GetThreadContext(tp_h, &ctx);
                        CHECK(ok, "GetThreadContext tp worker iter %d", i);
                        if (ok) {
#ifdef __x86_64__
                            CHECK(ctx.Rip != 0 && ctx.Rsp != 0, "tp x64 ctx valid");
#else
                            CHECK(ctx.Eip != 0 && ctx.Esp != 0, "tp i386 ctx valid");
#endif
                        }
                        ResumeThread(tp_h);
                    }
                }
                CloseHandle(tp_h);
            }
        }
        SetEvent(g_tp_ev);
        CHECK(WaitForSingleObject(g_tp_done, 5000) == WAIT_OBJECT_0, "tp worker finished");
    }
    if (g_tp_ev) CloseHandle(g_tp_ev);
    if (g_tp_done) CloseHandle(g_tp_done);
}

/* 2b. tt_pe_take path: arm pending SetThreadContext (tt_pe_new=1) then raise/catch SEH + VEH */
static HANDLE g_pe_ready;
static HANDLE g_pe_go;
static volatile DWORD g_pe_tid;
static volatile LONG g_pe_veh_hits;

static LONG CALLBACK pe_veh_handler(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() == g_pe_tid &&
        ep->ExceptionRecord->ExceptionCode == 0xE0001442u) {
        InterlockedIncrement(&g_pe_veh_hits);
        /* Nested WaitForSingleObject inside VEH lets main thread arm pe_rec while RaiseException is on stack */
        SetEvent(g_pe_ready);
        WaitForSingleObject(g_pe_go, 5000);
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void pe_raise_fn(void *arg)
{
    (void)arg;
    RaiseException(0xE0001442u, 0, 0, NULL);
}

static DWORD WINAPI pe_take_worker(void *arg)
{
    (void)arg;
    g_pe_tid = GetCurrentThreadId();
    for (int round = 0; round < 12; round++) {
        /* Phase A: wait in Win32 call -> main arms tt_pe_new via SetThreadContext -> immediately raise/catch SEH */
        SetEvent(g_pe_ready);
        WaitForSingleObject(g_pe_go, 5000);
        ResetEvent(g_pe_go);
        struct seh_node sn = { 0 };
        int caught = seh_call(pe_raise_fn, NULL, &sn);
        CHECK(caught == 1 && sn.code == 0xE0001442u,
              "pe_take round %d SEH caught (caught=%d code=0x%lx)", round, caught, (unsigned long)sn.code);
        ResetEvent(g_pe_go);
    }
    return 0;
}

static void test_pe_take_sigfence(void)
{
    g_pe_veh_hits = 0;
    g_pe_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    g_pe_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(g_pe_ready && g_pe_go, "pe events created");
    if (!g_pe_ready || !g_pe_go) return;

    PVOID vh = AddVectoredExceptionHandler(1, pe_veh_handler);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");
    HANDLE th = CreateThread(NULL, 0, pe_take_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread pe_take_worker");

    if (th) {
        for (int round = 0; round < 12; round++) {
            /* Phase A: suspend in WaitForSingleObject, perturb volatile reg to arm pe_rec + tt_pe_new=1 */
            CHECK(WaitForSingleObject(g_pe_ready, 5000) == WAIT_OBJECT_0, "pe ready A round %d", round);
            Sleep(2);
            if (SuspendThread(th) != (DWORD)-1) {
                CONTEXT ctx;
                memset(&ctx, 0, sizeof ctx);
                ctx.ContextFlags = CONTEXT_FULL;
                if (GetThreadContext(th, &ctx)) {
#ifdef __x86_64__
                    ctx.R9 ^= 0x5A5Au;
#else
                    ctx.Ecx ^= 0x5A5Au;
#endif
                    CHECK(SetThreadContext(th, &ctx), "SetThreadContext A round %d err=%lu", round, GetLastError());
                }
                ResumeThread(th);
            }
            SetEvent(g_pe_go);

            /* Phase B: suspend inside VEH's WaitForSingleObject while RaiseException is active on stack */
            CHECK(WaitForSingleObject(g_pe_ready, 5000) == WAIT_OBJECT_0, "pe ready B round %d", round);
            Sleep(2);
            if (SuspendThread(th) != (DWORD)-1) {
                CONTEXT ctx;
                memset(&ctx, 0, sizeof ctx);
                ctx.ContextFlags = CONTEXT_FULL;
                if (GetThreadContext(th, &ctx)) {
#ifdef __x86_64__
                    ctx.R10 ^= 0xA5A5u;
#else
                    ctx.Ecx ^= 0xA5A5u;
#endif
                    CHECK(SetThreadContext(th, &ctx), "SetThreadContext B round %d err=%lu", round, GetLastError());
                }
                ResumeThread(th);
            }
            SetEvent(g_pe_go);
        }
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "pe_take_worker exited");
        CloseHandle(th);
    }
    if (vh) RemoveVectoredExceptionHandler(vh);
    CHECK(g_pe_veh_hits == 12, "pe_veh_hits=%ld (expected 12)", (long)g_pe_veh_hits);
    CloseHandle(g_pe_ready);
    CloseHandle(g_pe_go);
}

int main(void)
{
    test_undo_grow_scaling();
    test_mask_host_context();
    test_pe_take_sigfence();

    if (g_fails) {
        printf("TEST_H42_P1_CSP_UNDO_SUS_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H42_P1_CSP_UNDO_SUS_1440 OK\n");
    return 0;
}
