/*
 * Dual-arch regression test for Bug Hunt 70 Domain 1 fiber/syscall/retire/file_lock fixes:
 *  1. H70-DLK-01 [P0] (x64): SwitchToFiber inside __wine_syscall_dispatcher (__tt_nt_svc_common,
 *     which pivots %rsp back to guest stack with tt_unix_call_n == 0):
 *     (a) Same-thread SwitchToFiber (F1 -> F2 -> F3 -> F1) and nested __tt_nt_svc_common must NOT
 *         reset TEB+0x378 to tt_wine_frame_root or overwrite F1's live syscall frame / %r15.
 *     (b) Cross-thread fiber migration while parked inside __tt_nt_svc_common, with owner Thread A
 *         exiting and 20 worker threads churning reap_threads/block_pool before Thread B resumes F1,
 *         must keep Thread A's SYSSTACK pinned until F1 unwinds past guest saved_rsp (or deletes).
 *  2. H70-DLK-11 [P2] (x64): Cross-thread migrated fiber inside __wine_unix_call_dispatcher
 *     (TEB+0x340 == 0, TEB+0x378 == tt_wine_frame_base on Thread B) must pause SUD (TEB+0x340 = 1)
 *     in VEH and continue_execution so guest Windows syscalls trap to SIGSYS, and restore
 *     TEB+0x340 = 0 on EXCEPTION_CONTINUE_EXECUTION back into the unixcall.
 *  3. H70-DLK-03 [P1] (x64 + i386): coremessaging.dll retire drain must NOT run inside global
 *     tt_retire_obj_drain() (CloseHandle/ReadFile/WriteFile on unrelated threads) and must drain
 *     cleanly at unlocked coremessaging API entry points.
 *  4. H70-DLK-06 [P1] (x64 + i386): wmvcore.dll AsyncState retire drain must NOT run inside global
 *     tt_retire_obj_drain() (CloseHandle/ReadFile/WriteFile on unrelated threads) and must drain
 *     cleanly at unlocked wmvcore API entry points.
 *  5. P3 Note 2 (x64 + i386): file_lock.cpp fl_wait_other() TerminateThread FD-window stress.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *vt_slot(void *obj, int idx) { return (*(void ***)obj)[idx]; }
static ULONG com_rel(void *obj) { return ((ULONG (WINAPI *)(void *))vt_slot(obj, 2))(obj); }

static volatile LONG g_in_unrelated_io = 0;

static void trigger_unrelated_io(void)
{
    HANDLE r = NULL, w = NULL;
    if (CreatePipe(&r, &w, NULL, 0)) {
        char buf[8] = "h70";
        DWORD n = 0;
        WriteFile(w, buf, 3, &n, NULL);
        ReadFile(r, buf, 3, &n, NULL);
        CloseHandle(r);
        CloseHandle(w);
    }
}

/* =========================================================================
 * 1 & 2. H70-DLK-01 (P0) and H70-DLK-11 (P2) — x64 fiber + syscall/unixcall
 * ========================================================================= */
#ifdef _WIN64
typedef LONG (WINAPI *pNtWaitForSingleObject)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
typedef LONG (WINAPI *pNtQuerySystemTime)(LARGE_INTEGER *);
typedef LONG (WINAPI *pNtClose)(HANDLE);
typedef LONG (WINAPI *udisp_t)(uint64_t, unsigned int, void *);
typedef LONG (__attribute__((sysv_abi)) *sysv_ucall_t)(void *);

static pNtWaitForSingleObject g_NtWaitForSingleObject = NULL;
static pNtQuerySystemTime g_NtQuerySystemTime = NULL;
static pNtClose g_NtClose = NULL;

static inline uint8_t *cur_teb(void)
{
    uint8_t *t = NULL;
    __asm__ volatile("movq %%gs:0x30, %0" : "=r"(t));
    return t;
}

/* --- 1a: Same-thread SwitchToFiber inside __tt_nt_svc_common (APC callback) --- */
static void *g_st_f1 = NULL, *g_st_f2 = NULL, *g_st_f3 = NULL;
static uintptr_t g_st_wf0 = 0;
static volatile int g_st_f2_ok = 0, g_st_f3_ok = 0, g_st_apc_ok = 0, g_st_nested_ok = 0;
static HANDLE g_st_ev = NULL;

static void WINAPI st_f2_proc(void *arg)
{
    (void)arg;
    for (;;) {
        uint8_t *teb = cur_teb();
        uintptr_t t378 = *(const uintptr_t *)(teb + 0x378);
        LARGE_INTEGER now = {0};
        LONG qst = g_NtQuerySystemTime(&now);
        LONG cst = g_NtClose((HANDLE)(uintptr_t)0xDEAD);
        uintptr_t t378_after = *(const uintptr_t *)(teb + 0x378);
        if (t378 < g_st_wf0 && t378_after == t378 && qst == 0 && now.QuadPart > 0 && cst == (LONG)0xC0000008L)
            g_st_f2_ok++;
        SwitchToFiber(g_st_f3);
    }
}

static void WINAPI st_f3_proc(void *arg)
{
    (void)arg;
    for (;;) {
        uint8_t *teb = cur_teb();
        uintptr_t t378 = *(const uintptr_t *)(teb + 0x378);
        LARGE_INTEGER now = {0};
        LONG qst = g_NtQuerySystemTime(&now);
        if (t378 < g_st_wf0 && qst == 0 && now.QuadPart > 0)
            g_st_f3_ok++;
        /* Switching back to F1 must NOT reclaim TEB+0x378 to g_st_wf0! */
        SwitchToFiber(g_st_f1);
    }
}

static void CALLBACK st_inner_apc(ULONG_PTR param)
{
    (void)param;
    uint8_t *teb = cur_teb();
    uintptr_t t_before = *(const uintptr_t *)(teb + 0x378);
    SwitchToFiber(g_st_f2);
    uintptr_t t_after = *(const uintptr_t *)(teb + 0x378);
    LARGE_INTEGER now = {0};
    LONG qst = g_NtQuerySystemTime(&now);
    LONG cst = g_NtClose((HANDLE)(uintptr_t)0xDEAD);
    if (t_before == g_st_wf0 - 0x600u && t_after == t_before &&
        qst == 0 && now.QuadPart > 0 && cst == (LONG)0xC0000008L)
        g_st_nested_ok = 1;
}

static void CALLBACK st_outer_apc(ULONG_PTR param)
{
    (void)param;
    uint8_t *teb = cur_teb();
    uintptr_t t_before = *(const uintptr_t *)(teb + 0x378);
    /* Switch F1 -> F2 -> F3 -> F1 while inside __tt_nt_svc_common */
    SwitchToFiber(g_st_f2);
    uintptr_t t_after = *(const uintptr_t *)(teb + 0x378);
    /* Execute syscalls right inside F1's APC: before fix, TEB+0x378 was reset to wf0 so this overwrote F0/%r15! */
    LARGE_INTEGER now = {0};
    LONG qst = g_NtQuerySystemTime(&now);
    LONG cst = g_NtClose((HANDLE)(uintptr_t)0xDEAD);
    if (t_before == g_st_wf0 - 0x300u && t_after == t_before &&
        qst == 0 && now.QuadPart > 0 && cst == (LONG)0xC0000008L)
        g_st_apc_ok = 1;

    /* Nested __tt_nt_svc_common + SwitchToFiber */
    QueueUserAPC(st_inner_apc, GetCurrentThread(), 0);
    LARGE_INTEGER to;
    to.QuadPart = -5000000LL;
    LONG nst = g_NtWaitForSingleObject(g_st_ev, TRUE, &to);
    if (nst != 0x000000C0L /* STATUS_USER_APC */) g_st_nested_ok = 0;
}

static void test_dlk01_same_thread(void)
{
    uint8_t *teb = cur_teb();
    g_st_wf0 = *(const uintptr_t *)(teb + 0x378);
    g_st_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_st_f1 = ConvertThreadToFiber(NULL);
    g_st_f2 = CreateFiber(0, st_f2_proc, NULL);
    g_st_f3 = CreateFiber(0, st_f3_proc, NULL);
    CHECK(g_st_ev && g_st_f1 && g_st_f2 && g_st_f3, "H70-DLK-01a setup");
    if (g_st_ev && g_st_f1 && g_st_f2 && g_st_f3) {
        g_st_f2_ok = g_st_f3_ok = g_st_apc_ok = g_st_nested_ok = 0;
        CHECK(QueueUserAPC(st_outer_apc, GetCurrentThread(), 0) != 0, "QueueUserAPC outer");
        LARGE_INTEGER to;
        to.QuadPart = -5000000LL;
        LONG st = g_NtWaitForSingleObject(g_st_ev, TRUE, &to);
        CHECK(st == 0x000000C0L, "H70-DLK-01a NtWaitForSingleObject st=%#lx", (unsigned long)st);
        CHECK(g_st_f2_ok == 2 && g_st_f3_ok == 2 && g_st_apc_ok == 1 && g_st_nested_ok == 1,
              "H70-DLK-01a flags f2=%d f3=%d apc=%d nested=%d",
              g_st_f2_ok, g_st_f3_ok, g_st_apc_ok, g_st_nested_ok);
        CHECK(*(const uintptr_t *)(teb + 0x378) == g_st_wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "H70-DLK-01a post-return TEB+0x378=%p/%p sel=%u",
              (void *)*(const uintptr_t *)(teb + 0x378), (void *)g_st_wf0, (unsigned)*(const uint8_t *)(teb + 0x340));
        DeleteFiber(g_st_f3);
        DeleteFiber(g_st_f2);
        ConvertFiberToThread();
    }
    if (g_st_ev) CloseHandle(g_st_ev);
}

/* --- 1b: Cross-thread migration inside __tt_nt_svc_common after owner thread exits --- */
static void *g_xm_fa = NULL, *g_xm_fb = NULL, *g_xm_f1 = NULL;
static HANDLE g_xm_ev = NULL;
static uintptr_t g_xm_wf0_a = 0;
static volatile int g_xm_apc_entered = 0, g_xm_resumed_ok = 0, g_xm_returned_ok = 0;

static void CALLBACK xm_svc_apc(ULONG_PTR param)
{
    (void)param;
    uint8_t *teb_a = cur_teb();
    if (*(const uintptr_t *)(teb_a + 0x378) == g_xm_wf0_a - 0x300u)
        g_xm_apc_entered = 1;
    /* Yield back to Thread A's main fiber while still inside __tt_nt_svc_common on SYSSTACK_A */
    SwitchToFiber(g_xm_fa);
    /* Now resumed on Thread B AFTER Thread A exited & 20 threads churned block_pool/reap_threads! */
    LARGE_INTEGER now = {0};
    LONG qst = g_NtQuerySystemTime(&now);
    LONG cst = g_NtClose((HANDLE)(uintptr_t)0xDEAD);
    if (qst == 0 && now.QuadPart > 0 && cst == (LONG)0xC0000008L)
        g_xm_resumed_ok = 1;
}

__attribute__((noinline))
static LONG xm_svc_call_helper(void)
{
    QueueUserAPC(xm_svc_apc, GetCurrentThread(), 0);
    LARGE_INTEGER to;
    to.QuadPart = -5000000LL;
    return g_NtWaitForSingleObject(g_xm_ev, TRUE, &to);
}

static void WINAPI xm_f1_proc(void *arg)
{
    (void)arg;
    LONG st = xm_svc_call_helper();
    /* Returning from xm_svc_call_helper() unwinds guest %rsp past saved_rsp (G1) */
    if (st == 0x000000C0L) g_xm_returned_ok = 1;
    SwitchToFiber(g_xm_fb);
}

static DWORD WINAPI xm_owner_a_proc(LPVOID arg)
{
    (void)arg;
    uint8_t *teb = cur_teb();
    g_xm_wf0_a = *(const uintptr_t *)(teb + 0x378);
    g_xm_fa = ConvertThreadToFiber(NULL);
    g_xm_f1 = CreateFiber(0, xm_f1_proc, NULL);
    if (!g_xm_fa || !g_xm_f1) return 1;
    SwitchToFiber(g_xm_f1);
    /* F1 is now suspended holding a frame on Thread A's SYSSTACK_A. Exit Thread A cleanly! */
    ConvertFiberToThread();
    return 0;
}

static DWORD WINAPI xm_churn_proc(LPVOID arg)
{
    (void)arg;
    LARGE_INTEGER now = {0};
    g_NtQuerySystemTime(&now);
    return 0;
}

static DWORD WINAPI xm_resumer_b_proc(LPVOID arg)
{
    (void)arg;
    uint8_t *teb = cur_teb();
    uintptr_t wf0_b = *(const uintptr_t *)(teb + 0x378);
    g_xm_fb = ConvertThreadToFiber(NULL);
    if (!g_xm_fb) return 1;
    SwitchToFiber(g_xm_f1);
    /* F1 returned through pinned SYSSTACK_A and switched back to g_xm_fb! */
    DeleteFiber(g_xm_f1);
    g_xm_f1 = NULL;
    ConvertFiberToThread();
    if (*(const uintptr_t *)(teb + 0x378) != wf0_b || *(const uint8_t *)(teb + 0x340) != 1u)
        return 2;
    return 0;
}

static void test_dlk01_cross_thread_owner_exit(void)
{
    g_xm_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_xm_apc_entered = g_xm_resumed_ok = g_xm_returned_ok = 0;
    HANDLE hA = CreateThread(NULL, 0, xm_owner_a_proc, NULL, 0, NULL);
    CHECK(g_xm_ev && hA, "H70-DLK-01b CreateThread A");
    if (g_xm_ev && hA) {
        CHECK(WaitForSingleObject(hA, 5000) == WAIT_OBJECT_0, "H70-DLK-01b wait A");
        CloseHandle(hA);
        /* Churn 20 threads to exercise reap_threads() & block_pool while Thread A's SYSSTACK is pinned */
        for (int i = 0; i < 20; i++) {
            HANDLE hc = CreateThread(NULL, 0, xm_churn_proc, NULL, 0, NULL);
            if (hc) { WaitForSingleObject(hc, 5000); CloseHandle(hc); }
        }
        HANDLE hB = CreateThread(NULL, 0, xm_resumer_b_proc, NULL, 0, NULL);
        CHECK(hB != NULL, "H70-DLK-01b CreateThread B");
        if (hB) {
            DWORD ec = 99;
            CHECK(WaitForSingleObject(hB, 5000) == WAIT_OBJECT_0, "H70-DLK-01b wait B");
            GetExitCodeThread(hB, &ec);
            CloseHandle(hB);
            CHECK(ec == 0, "H70-DLK-01b Thread B exit=%lu", (unsigned long)ec);
        }
        /* Reap now-unpinned Thread A */
        for (int i = 0; i < 2; i++) {
            HANDLE hc = CreateThread(NULL, 0, xm_churn_proc, NULL, 0, NULL);
            if (hc) { WaitForSingleObject(hc, 5000); CloseHandle(hc); }
        }
        CHECK(g_xm_apc_entered == 1 && g_xm_resumed_ok == 1 && g_xm_returned_ok == 1,
              "H70-DLK-01b flags entered=%d resumed=%d returned=%d",
              g_xm_apc_entered, g_xm_resumed_ok, g_xm_returned_ok);
    }
    if (g_xm_ev) CloseHandle(g_xm_ev);
}

/* --- 2: H70-DLK-11 — Cross-thread migrated fiber inside __wine_unix_call_dispatcher + VEH/continue --- */
static void *g_u11_fa = NULL, *g_u11_fb = NULL, *g_u11_fm = NULL;
static udisp_t g_u11_udisp = NULL;
static HANDLE g_u11_done_ev = NULL;
static volatile int g_u11_pre_sel0 = 0, g_u11_veh_sel1 = 0, g_u11_veh_ntclose_ok = 0, g_u11_post_sel0 = 0, g_u11_ret_ok = 0;
extern char h70_u11_fault_pc[], h70_u11_resume_pc[];

__attribute__((sysv_abi, noinline))
static LONG h70_u11_ucall(void *arg)
{
    (void)arg;
    /* Yield back to Thread A's fiber while on SYSSTACK_A with TEB+0x340 == 0 */
    SwitchToFiber(g_u11_fa);
    /* Resumed on Thread B! TEB_B+0x340 == 0 while TEB_B+0x378 == tt_wine_frame_base_B */
    uint8_t *teb_b = cur_teb();
    if (teb_b && *(const uint8_t *)(teb_b + 0x340) == 0u)
        g_u11_pre_sel0 = 1;
    /* Trigger a controlled AV caught by VEH -> must pause SUD (TEB_B+0x340=1) and restore 0 on continue! */
    __asm__ volatile(
        "xorl %%eax, %%eax\n"
        ".globl h70_u11_fault_pc\n"
        "h70_u11_fault_pc:\n"
        "movl (%%rax), %%eax\n"
        ".globl h70_u11_resume_pc\n"
        "h70_u11_resume_pc:\n"
        : : : "rax", "memory");
    teb_b = cur_teb();
    if (teb_b && *(const uint8_t *)(teb_b + 0x340) == 0u)
        g_u11_post_sel0 = 1;
    return 0x70110001;
}

static LONG WINAPI h70_u11_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION &&
        ep->ContextRecord->Rip == (DWORD64)(uintptr_t)h70_u11_fault_pc) {
        uint8_t *teb = cur_teb();
        if (teb && *(const uint8_t *)(teb + 0x340) == 1u)
            g_u11_veh_sel1 = 1;
        /* Direct Windows NtClose syscall inside VEH: if TEB+0x340 were 0, raw syscall would hit Linux kernel! */
        if (g_NtClose && g_NtClose((HANDLE)(uintptr_t)0xDEAD) == (LONG)0xC0000008L)
            g_u11_veh_ntclose_ok = 1;
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)h70_u11_resume_pc;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void WINAPI h70_u11_fm_proc(void *arg)
{
    (void)arg;
    sysv_ucall_t tbl[1] = { h70_u11_ucall };
    LONG st = g_u11_udisp((uint64_t)(uintptr_t)tbl, 0u, NULL);
    uint8_t *teb = cur_teb();
    if (st == 0x70110001 && teb && *(const uint8_t *)(teb + 0x340) == 1u)
        g_u11_ret_ok = 1;
    SwitchToFiber(g_u11_fb);
}

static DWORD WINAPI h70_u11_worker_b(LPVOID arg)
{
    (void)arg;
    uint8_t *teb = cur_teb();
    uintptr_t wf0_b = *(const uintptr_t *)(teb + 0x378);
    void *veh = AddVectoredExceptionHandler(1, h70_u11_veh);
    g_u11_fb = ConvertThreadToFiber(NULL);
    if (g_u11_fb) {
        SwitchToFiber(g_u11_fm);
        ConvertFiberToThread();
    }
    if (veh) RemoveVectoredExceptionHandler(veh);
    SetEvent(g_u11_done_ev);
    if (*(const uintptr_t *)(teb + 0x378) != wf0_b || *(const uint8_t *)(teb + 0x340) != 1u)
        return 2;
    return 0;
}

static void test_dlk11_cross_thread_ucall_sud(HMODULE nt)
{
    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    CHECK(p_ud && *p_ud, "resolve __wine_unix_call_dispatcher");
    if (!p_ud || !*p_ud) return;
    g_u11_udisp = *p_ud;
    uint8_t *teb = cur_teb();
    uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
    g_u11_done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_u11_pre_sel0 = g_u11_veh_sel1 = g_u11_veh_ntclose_ok = g_u11_post_sel0 = g_u11_ret_ok = 0;
    g_u11_fa = ConvertThreadToFiber(NULL);
    g_u11_fm = CreateFiber(0, h70_u11_fm_proc, NULL);
    CHECK(g_u11_done_ev && g_u11_fa && g_u11_fm, "H70-DLK-11 setup");
    if (g_u11_done_ev && g_u11_fa && g_u11_fm) {
        SwitchToFiber(g_u11_fm); /* fm parks inside __wine_unix_call_dispatcher on Thread A */
        HANDLE hB = CreateThread(NULL, 0, h70_u11_worker_b, NULL, 0, NULL);
        CHECK(hB != NULL, "H70-DLK-11 CreateThread B");
        if (hB) {
            DWORD ec = 99;
            CHECK(WaitForSingleObject(hB, 5000) == WAIT_OBJECT_0, "H70-DLK-11 wait B");
            GetExitCodeThread(hB, &ec);
            CloseHandle(hB);
            CHECK(ec == 0, "H70-DLK-11 Thread B exit=%lu", (unsigned long)ec);
        }
        DeleteFiber(g_u11_fm);
        ConvertFiberToThread();
        CHECK(g_u11_pre_sel0 == 1 && g_u11_veh_sel1 == 1 && g_u11_veh_ntclose_ok == 1 &&
              g_u11_post_sel0 == 1 && g_u11_ret_ok == 1,
              "H70-DLK-11 flags pre=%d veh_sel=%d ntclose=%d post=%d ret=%d",
              g_u11_pre_sel0, g_u11_veh_sel1, g_u11_veh_ntclose_ok, g_u11_post_sel0, g_u11_ret_ok);
        CHECK(*(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "H70-DLK-11 owner TEB+0x378=%p/%p sel=%u",
              (void *)*(const uintptr_t *)(teb + 0x378), (void *)wf0, (unsigned)*(const uint8_t *)(teb + 0x340));
    }
    if (g_u11_done_ev) CloseHandle(g_u11_done_ev);
}

/* --- Review #1: Non-LIFO 2-fiber __tt_nt_svc_common interleaving --- */
static void *g_nl_f1 = NULL, *g_nl_f2 = NULL, *g_nl_f3 = NULL;
static HANDLE g_nl_ev = NULL;
static uintptr_t g_nl_wf0 = 0;
static volatile int g_nl_f1_ok = 0, g_nl_f2_ok = 0, g_nl_f3_ok = 0;

static void WINAPI nl_f3_proc(void *arg)
{
    (void)arg;
    uint8_t *teb = cur_teb();
    uintptr_t t378 = *(const uintptr_t *)(teb + 0x378);
    LARGE_INTEGER now = {0};
    LONG qst = g_NtQuerySystemTime(&now);
    LONG cst = g_NtClose((HANDLE)(uintptr_t)0xDEAD);
    if (t378 < g_nl_wf0 && *(const uintptr_t *)(teb + 0x378) == t378 &&
        qst == 0 && now.QuadPart > 0 && cst == (LONG)0xC0000008L)
        g_nl_f3_ok = 1;
    SwitchToFiber(g_nl_f1);
}

static void CALLBACK nl_f2_apc(ULONG_PTR param)
{
    (void)param;
    /* Both F1 (at R) and F2 (at R-0x300) are now inside __tt_nt_svc_common; switch back to F1 non-LIFO! */
    SwitchToFiber(g_nl_f1);
    /* Resumed from F1 while F1 is STILL inside its __tt_nt_svc_common at R */
    LARGE_INTEGER now = {0};
    if (g_NtQuerySystemTime(&now) == 0 && now.QuadPart > 0)
        g_nl_f2_ok = 1;
}

static void WINAPI nl_f2_proc(void *arg)
{
    (void)arg;
    QueueUserAPC(nl_f2_apc, GetCurrentThread(), 0);
    LARGE_INTEGER to;
    to.QuadPart = -5000000LL;
    LONG st = g_NtWaitForSingleObject(g_nl_ev, TRUE, &to);
    if (st != 0x000000C0L) g_nl_f2_ok = 0;
    /* F2 has left its __tt_nt_svc_common, while F1 is STILL parked at R -> switching to F3 must NOT reset TEB+0x378 to R! */
    SwitchToFiber(g_nl_f3);
}

static void CALLBACK nl_f1_apc(ULONG_PTR param)
{
    (void)param;
    /* 1. F1 -> F2 (F2 enters __tt_nt_svc_common at R-0x300 and switches back to F1) */
    SwitchToFiber(g_nl_f2);
    /* 2. F1 (still inside APC1 at R) -> F2 (F2 finishes, switches to F3, F3 runs syscalls, switches back to F1) */
    SwitchToFiber(g_nl_f2);
    uint8_t *teb = cur_teb();
    uintptr_t t378 = *(const uintptr_t *)(teb + 0x378);
    LARGE_INTEGER now = {0};
    if (t378 < g_nl_wf0 && g_NtQuerySystemTime(&now) == 0 && now.QuadPart > 0)
        g_nl_f1_ok = 1;
}

static void test_dlk01_nonlifo_2fiber_svc(void)
{
    uint8_t *teb = cur_teb();
    g_nl_wf0 = *(const uintptr_t *)(teb + 0x378);
    g_nl_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_nl_f1 = ConvertThreadToFiber(NULL);
    g_nl_f2 = CreateFiber(0, nl_f2_proc, NULL);
    g_nl_f3 = CreateFiber(0, nl_f3_proc, NULL);
    g_nl_f1_ok = g_nl_f2_ok = g_nl_f3_ok = 0;
    CHECK(g_nl_ev && g_nl_f1 && g_nl_f2 && g_nl_f3, "H70-DLK-01-nl setup");
    if (g_nl_ev && g_nl_f1 && g_nl_f2 && g_nl_f3) {
        QueueUserAPC(nl_f1_apc, GetCurrentThread(), 0);
        LARGE_INTEGER to;
        to.QuadPart = -5000000LL;
        LONG st = g_NtWaitForSingleObject(g_nl_ev, TRUE, &to);
        CHECK(st == 0x000000C0L && g_nl_f1_ok == 1 && g_nl_f2_ok == 1 && g_nl_f3_ok == 1,
              "H70-DLK-01-nl st=%#lx f1=%d f2=%d f3=%d", (unsigned long)st, g_nl_f1_ok, g_nl_f2_ok, g_nl_f3_ok);
        /* Trigger one final reclaim check via DeleteFiber */
        DeleteFiber(g_nl_f3);
        DeleteFiber(g_nl_f2);
        ConvertFiberToThread();
        CHECK(*(const uintptr_t *)(teb + 0x378) == g_nl_wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "H70-DLK-01-nl post TEB+0x378=%p/%p sel=%u",
              (void *)*(const uintptr_t *)(teb + 0x378), (void *)g_nl_wf0, (unsigned)*(const uint8_t *)(teb + 0x340));
    }
    if (g_nl_ev) CloseHandle(g_nl_ev);
}

/* --- Review #2: Nested on_sys unixcall inside __tt_nt_svc_common across owner thread exit --- */
static void *g_ns_fa = NULL, *g_ns_fb = NULL, *g_ns_f1 = NULL;
static HANDLE g_ns_ev = NULL;
static udisp_t g_ns_udisp = NULL;
static volatile int g_ns_inner_ok = 0, g_ns_outer_ok = 0;

__attribute__((sysv_abi, noinline))
static LONG ns_inner_ucall(void *arg)
{
    (void)arg;
    /* Parked while on_sys == true INSIDE an outer __tt_nt_svc_common frame on SYSSTACK_A! */
    SwitchToFiber(g_ns_fa);
    return 0x70220001;
}

static void CALLBACK ns_outer_apc(ULONG_PTR param)
{
    (void)param;
    sysv_ucall_t tbl[1] = { ns_inner_ucall };
    LONG ust = g_ns_udisp((uint64_t)(uintptr_t)tbl, 0u, NULL);
    if (ust == 0x70220001) g_ns_inner_ok = 1;
    /* Now off SYSSTACK_A, STILL inside outer __tt_nt_svc_common! Bounce to F_b (triggers fiber_release_held_slow)
     * and let F_b churn threads — SYSSTACK_A MUST remain pinned until this APC returns! */
    SwitchToFiber(g_ns_fb);
}

static void WINAPI ns_f1_proc(void *arg)
{
    (void)arg;
    QueueUserAPC(ns_outer_apc, GetCurrentThread(), 0);
    LARGE_INTEGER to;
    to.QuadPart = -5000000LL;
    LONG st = g_NtWaitForSingleObject(g_ns_ev, TRUE, &to);
    if (st == 0x000000C0L) g_ns_outer_ok = 1;
    SwitchToFiber(g_ns_fb);
}

static DWORD WINAPI ns_owner_a_proc(LPVOID arg)
{
    (void)arg;
    g_ns_fa = ConvertThreadToFiber(NULL);
    g_ns_f1 = CreateFiber(0, ns_f1_proc, NULL);
    if (!g_ns_fa || !g_ns_f1) return 1;
    SwitchToFiber(g_ns_f1);
    ConvertFiberToThread();
    return 0;
}

static DWORD WINAPI ns_resumer_b_proc(LPVOID arg)
{
    (void)arg;
    g_ns_fb = ConvertThreadToFiber(NULL);
    if (!g_ns_fb) return 1;
    /* First resume: inner unixcall returns -> APC bounces back to g_ns_fb while outer __tt_nt_svc_common is still live */
    SwitchToFiber(g_ns_f1);
    for (int i = 0; i < 10; i++) {
        HANDLE hc = CreateThread(NULL, 0, xm_churn_proc, NULL, 0, NULL);
        if (hc) { WaitForSingleObject(hc, 5000); CloseHandle(hc); }
    }
    /* Second resume: outer __tt_nt_svc_common returns through pinned SYSSTACK_A! */
    SwitchToFiber(g_ns_f1);
    DeleteFiber(g_ns_f1);
    g_ns_f1 = NULL;
    ConvertFiberToThread();
    return 0;
}

static void test_dlk01_nested_onsys_in_svc(HMODULE nt)
{
    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    if (!p_ud || !*p_ud) return;
    g_ns_udisp = *p_ud;
    g_ns_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_ns_inner_ok = g_ns_outer_ok = 0;
    HANDLE hA = CreateThread(NULL, 0, ns_owner_a_proc, NULL, 0, NULL);
    CHECK(g_ns_ev && hA, "H70-DLK-01-ns CreateThread A");
    if (g_ns_ev && hA) {
        WaitForSingleObject(hA, 5000);
        CloseHandle(hA);
        for (int i = 0; i < 10; i++) {
            HANDLE hc = CreateThread(NULL, 0, xm_churn_proc, NULL, 0, NULL);
            if (hc) { WaitForSingleObject(hc, 5000); CloseHandle(hc); }
        }
        HANDLE hB = CreateThread(NULL, 0, ns_resumer_b_proc, NULL, 0, NULL);
        if (hB) { WaitForSingleObject(hB, 5000); CloseHandle(hB); }
        CHECK(g_ns_inner_ok == 1 && g_ns_outer_ok == 1,
              "H70-DLK-01-ns inner=%d outer=%d", g_ns_inner_ok, g_ns_outer_ok);
    }
    if (g_ns_ev) CloseHandle(g_ns_ev);
}

/* --- Review #3: Same-frame SwitchToFiber after migrated __tt_nt_svc_common returns reclaims owner immediately --- */
static void *g_sf_fa = NULL, *g_sf_fb = NULL, *g_sf_f1 = NULL, *g_sf_fa2 = NULL;
static HANDLE g_sf_ev = NULL, g_sf_b_done = NULL;
static volatile int g_sf_ret_ok = 0;

static void CALLBACK sf_apc(ULONG_PTR param)
{
    (void)param;
    SwitchToFiber(g_sf_fa);
}

static void WINAPI sf_f1_proc(void *arg)
{
    (void)arg;
    QueueUserAPC(sf_apc, GetCurrentThread(), 0);
    LARGE_INTEGER to;
    to.QuadPart = -5000000LL;
    /* Direct call in sf_f1_proc (no inner helper!) -> after return, SwitchToFiber runs in the EXACT same frame! */
    LONG st = g_NtWaitForSingleObject(g_sf_ev, TRUE, &to);
    if (st == 0x000000C0L) g_sf_ret_ok = 1;
    SwitchToFiber(g_sf_fb);
}

static void WINAPI sf_fa2_proc(void *arg)
{
    (void)arg;
    SwitchToFiber(g_sf_fa);
}

static DWORD WINAPI sf_worker_b(LPVOID arg)
{
    (void)arg;
    g_sf_fb = ConvertThreadToFiber(NULL);
    if (g_sf_fb) {
        SwitchToFiber(g_sf_f1); /* F1 returns from __tt_nt_svc_common and switches back in the SAME frame; F1 stays alive! */
        ConvertFiberToThread();
    }
    SetEvent(g_sf_b_done);
    return 0;
}

static void test_dlk01_same_frame_reclaim(void)
{
    uint8_t *teb = cur_teb();
    uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
    g_sf_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_sf_b_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_sf_ret_ok = 0;
    g_sf_fa = ConvertThreadToFiber(NULL);
    g_sf_f1 = CreateFiber(0, sf_f1_proc, NULL);
    g_sf_fa2 = CreateFiber(0, sf_fa2_proc, NULL);
    CHECK(g_sf_ev && g_sf_b_done && g_sf_fa && g_sf_f1 && g_sf_fa2, "H70-DLK-01-sf setup");
    if (g_sf_ev && g_sf_b_done && g_sf_fa && g_sf_f1 && g_sf_fa2) {
        SwitchToFiber(g_sf_f1); /* parks on main thread's SYSSTACK */
        HANDLE hB = CreateThread(NULL, 0, sf_worker_b, NULL, 0, NULL);
        if (hB) { WaitForSingleObject(hB, 5000); CloseHandle(hB); }
        /* While F1 is STILL ALIVE (not deleted!), bounce main thread via F_a2 to drain cross_parks & reclaim TEB+0x378! */
        SwitchToFiber(g_sf_fa2);
        uintptr_t wf_alive = *(const uintptr_t *)(teb + 0x378);
        CHECK(g_sf_ret_ok == 1 && wf_alive == wf0,
              "H70-DLK-01-sf same-frame reclaim failed while F1 alive: ret=%d wf=%p/%p",
              g_sf_ret_ok, (void *)wf_alive, (void *)wf0);
        DeleteFiber(g_sf_f1);
        DeleteFiber(g_sf_fa2);
        ConvertFiberToThread();
    }
    if (g_sf_ev) CloseHandle(g_sf_ev);
    if (g_sf_b_done) CloseHandle(g_sf_b_done);
}

/* --- Review #4: Direct longjmp/RtlUnwindEx (no VEH) out of migrated __wine_unix_call_dispatcher restores TEB+0x340=1 --- */
static void *g_lj_fa = NULL, *g_lj_fb = NULL, *g_lj_fm = NULL;
static udisp_t g_lj_udisp = NULL;
static jmp_buf g_lj_jb;
static volatile int g_lj_pre_sel0 = 0, g_lj_post_sel1 = 0, g_lj_ntclose_ok = 0;

__attribute__((sysv_abi, noinline))
static LONG lj_mig_ucall(void *arg)
{
    (void)arg;
    SwitchToFiber(g_lj_fa); /* parks on Thread A's SYSSTACK with TEB+0x340 == 0 */
    uint8_t *teb_b = cur_teb();
    if (teb_b && *(const uint8_t *)(teb_b + 0x340) == 0u)
        g_lj_pre_sel0 = 1;
    longjmp(g_lj_jb, 1); /* unwinds directly to F1's guest stack without VEH! */
    return 0;
}

static void WINAPI lj_fm_proc(void *arg)
{
    (void)arg;
    if (setjmp(g_lj_jb) == 0) {
        sysv_ucall_t tbl[1] = { lj_mig_ucall };
        (void)g_lj_udisp((uint64_t)(uintptr_t)tbl, 0u, NULL);
    } else {
        uint8_t *teb_b = cur_teb();
        if (teb_b && *(const uint8_t *)(teb_b + 0x340) == 1u)
            g_lj_post_sel1 = 1;
        if (g_NtClose && g_NtClose((HANDLE)(uintptr_t)0xDEAD) == (LONG)0xC0000008L)
            g_lj_ntclose_ok = 1;
    }
    SwitchToFiber(g_lj_fb);
}

static DWORD WINAPI lj_worker_b(LPVOID arg)
{
    (void)arg;
    g_lj_fb = ConvertThreadToFiber(NULL);
    if (g_lj_fb) {
        SwitchToFiber(g_lj_fm);
        ConvertFiberToThread();
    }
    return 0;
}

static void test_dlk11_longjmp_migrated_ucall(HMODULE nt)
{
    udisp_t *p_ud = (udisp_t *)(void *)GetProcAddress(nt, "__wine_unix_call_dispatcher");
    if (!p_ud || !*p_ud) return;
    g_lj_udisp = *p_ud;
    uint8_t *teb = cur_teb();
    uintptr_t wf0 = *(const uintptr_t *)(teb + 0x378);
    g_lj_pre_sel0 = g_lj_post_sel1 = g_lj_ntclose_ok = 0;
    g_lj_fa = ConvertThreadToFiber(NULL);
    g_lj_fm = CreateFiber(0, lj_fm_proc, NULL);
    CHECK(g_lj_fa && g_lj_fm, "H70-DLK-11-lj setup");
    if (g_lj_fa && g_lj_fm) {
        SwitchToFiber(g_lj_fm);
        HANDLE hB = CreateThread(NULL, 0, lj_worker_b, NULL, 0, NULL);
        if (hB) { WaitForSingleObject(hB, 5000); CloseHandle(hB); }
        DeleteFiber(g_lj_fm);
        ConvertFiberToThread();
        CHECK(g_lj_pre_sel0 == 1 && g_lj_post_sel1 == 1 && g_lj_ntclose_ok == 1,
              "H70-DLK-11-lj pre_sel0=%d post_sel1=%d ntclose=%d",
              g_lj_pre_sel0, g_lj_post_sel1, g_lj_ntclose_ok);
        CHECK(*(const uintptr_t *)(teb + 0x378) == wf0 && *(const uint8_t *)(teb + 0x340) == 1u,
              "H70-DLK-11-lj owner TEB+0x378=%p/%p sel=%u",
              (void *)*(const uintptr_t *)(teb + 0x378), (void *)wf0, (unsigned)*(const uint8_t *)(teb + 0x340));
    }
}
#endif

/* =========================================================================
 * 3. H70-DLK-03 (P1): coremessaging.dll retire-drain isolation
 * ========================================================================= */
typedef struct {
    DWORD dwSize;
    int threadType;
    int apartmentType;
} DqOptions_;

typedef struct {
    void **vt;
    volatile LONG refs;
    volatile LONG invoke_calls;
    volatile LONG release_calls;
    volatile LONG invoked_during_io;
    volatile LONG released_during_io;
    HANDLE started_ev;
    HANDLE block_ev;
    volatile DWORD worker_tid;
} ProbeDqAsyncCb;

static HRESULT WINAPI pdq_cb_qi(ProbeDqAsyncCb *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    (void)iid;
    InterlockedIncrement(&o->refs);
    *out = o;
    return S_OK;
}
static ULONG WINAPI pdq_cb_addref(ProbeDqAsyncCb *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI pdq_cb_release(ProbeDqAsyncCb *o)
{
    if (InterlockedCompareExchange(&g_in_unrelated_io, 0, 0) != 0)
        InterlockedIncrement(&o->released_during_io);
    InterlockedIncrement(&o->release_calls);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI pdq_cb_invoke_2arg(ProbeDqAsyncCb *o, void *a1, void *a2)
{
    (void)a1; (void)a2;
    if (InterlockedCompareExchange(&g_in_unrelated_io, 0, 0) != 0)
        InterlockedIncrement(&o->invoked_during_io);
    InterlockedIncrement(&o->invoke_calls);
    if (o->started_ev) {
        o->worker_tid = GetCurrentThreadId();
        SetEvent(o->started_ev);
    }
    if (o->block_ev) WaitForSingleObject(o->block_ev, 10000);
    return S_OK;
}
static void *g_pdq_2arg_vt[4] = {
    (void *)pdq_cb_qi, (void *)pdq_cb_addref, (void *)pdq_cb_release, (void *)pdq_cb_invoke_2arg
};

static void test_dlk03_coremessaging_retire(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibraryA coremessaging.dll");
    if (!hcm) return;
    typedef HRESULT (WINAPI *pCreateDqCtrl)(DqOptions_, void **);
    typedef HRESULT (WINAPI *pGetDqCur)(void **);
    pCreateDqCtrl fnCreate = (pCreateDqCtrl)(void *)GetProcAddress(hcm, "CreateDispatcherQueueController");
    pGetDqCur fnGetCur = (pGetDqCur)(void *)GetProcAddress(hcm, "GetDispatcherQueueForCurrentThread");
    CHECK(fnCreate && fnGetCur, "coremessaging exports");
    if (!fnCreate || !fnGetCur) { FreeLibrary(hcm); return; }

    DqOptions_ opt = { sizeof(DqOptions_), 1 /* DQTYPE_THREAD_DEDICATED */, 2 /* DQTAT_COM_STA */ };
    void *ctrl = NULL, *q = NULL, *action = NULL;
    HRESULT hr = fnCreate(opt, &ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL, "H70-DLK-03 CreateDispatcherQueueController hr=%#lx", (unsigned long)hr);
    if (!ctrl) { FreeLibrary(hcm); return; }

    typedef HRESULT (WINAPI *get_dq_t)(void *, void **);
    typedef HRESULT (WINAPI *shutdown_async_t)(void *, void **);
    typedef HRESULT (WINAPI *add_starting_t)(void *, void *, int64_t *);
    typedef HRESULT (WINAPI *put_completed_t)(void *, void *);

    hr = ((get_dq_t)vt_slot(ctrl, 6))(ctrl, &q);
    CHECK(SUCCEEDED(hr) && q != NULL, "H70-DLK-03 get_DispatcherQueue hr=%#lx", (unsigned long)hr);
    if (!q) { com_rel(ctrl); FreeLibrary(hcm); return; }

    HANDLE started_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    ProbeDqAsyncCb starting_cb = { g_pdq_2arg_vt, 1, 0, 0, 0, 0, started_ev, block_ev, 0 };
    ProbeDqAsyncCb completed_cb = { g_pdq_2arg_vt, 1, 0, 0, 0, 0, NULL, NULL, 0 };
    int64_t tok = 0;
    /* IDispatcherQueue::add_ShutdownStarting is slot 9 */
    hr = ((add_starting_t)vt_slot(q, 9))(q, &starting_cb, &tok);
    CHECK(SUCCEEDED(hr), "H70-DLK-03 add_ShutdownStarting hr=%#lx", (unsigned long)hr);

    /* IDispatcherQueueController::ShutdownQueueAsync is slot 7 */
    hr = ((shutdown_async_t)vt_slot(ctrl, 7))(ctrl, &action);
    CHECK(SUCCEEDED(hr) && action != NULL, "H70-DLK-03 ShutdownQueueAsync hr=%#lx", (unsigned long)hr);
    if (action) {
        /* Wait until worker enters ShutdownStarting (inside begin_shutdown_on_thread with fin_end armed) */
        CHECK(WaitForSingleObject(started_ev, 5000) == WAIT_OBJECT_0 && starting_cb.worker_tid != 0,
              "H70-DLK-03 DQ worker entered ShutdownStarting");
        /* Attach IAsyncActionCompletedHandler BEFORE terminating DQ worker so drain_retired_shutdown_begin invokes it! */
        hr = ((put_completed_t)vt_slot(action, 6))(action, &completed_cb);
        CHECK(SUCCEEDED(hr), "H70-DLK-03 IAsyncAction::put_Completed hr=%#lx", (unsigned long)hr);
        if (starting_cb.worker_tid) {
            HANDLE hW = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, starting_cb.worker_tid);
            CHECK(hW != NULL, "H70-DLK-03 OpenThread DQ worker");
            if (hW) {
                TerminateThread(hW, 1);
                WaitForSingleObject(hW, 5000);
                CloseHandle(hW);
            }
        }
        SetEvent(block_ev);

        /* Unrelated CloseHandle/ReadFile/WriteFile must NOT drain retired coremessaging shutdown or invoke guest handler! */
        InterlockedExchange(&g_in_unrelated_io, 1);
        for (int i = 0; i < 16; i++) trigger_unrelated_io();
        InterlockedExchange(&g_in_unrelated_io, 0);

        CHECK(completed_cb.invoked_during_io == 0 && completed_cb.released_during_io == 0 &&
              completed_cb.invoke_calls == 0,
              "H70-DLK-03 coremessaging ran guest Completed::Invoke during unrelated I/O: inv_io=%ld rel_io=%ld inv=%ld",
              (long)completed_cb.invoked_during_io, (long)completed_cb.released_during_io, (long)completed_cb.invoke_calls);

        /* Now drain via unlocked coremessaging API entry point */
        void *cur_q = NULL;
        fnGetCur(&cur_q);
        if (cur_q) com_rel(cur_q);
        CHECK(completed_cb.invoke_calls == 1 && completed_cb.invoked_during_io == 0 &&
              completed_cb.released_during_io == 0,
              "H70-DLK-03 GetDispatcherQueueForCurrentThread drained retired shutdown (inv=%ld inv_io=%ld rel_io=%ld)",
              (long)completed_cb.invoke_calls, (long)completed_cb.invoked_during_io, (long)completed_cb.released_during_io);

        com_rel(action);
    } else {
        SetEvent(block_ev);
    }
    com_rel(q);
    com_rel(ctrl);
    CloseHandle(started_ev);
    CloseHandle(block_ev);
    FreeLibrary(hcm);
}

/* =========================================================================
 * 4. H70-DLK-06 (P1): wmvcore.dll AsyncState retire-drain isolation
 * ========================================================================= */
typedef struct {
    void **vt;
    volatile LONG refs;
    volatile LONG release_calls;
    volatile LONG released_during_io;
    void *reader;
    HANDLE opened_ev;
    HANDLE block_ev;
    volatile DWORD delivery_tid;
} ProbeWmvCb;

static HRESULT WINAPI pwmv_qi(ProbeWmvCb *o, const GUID *iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI pwmv_addref(ProbeWmvCb *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI pwmv_release(ProbeWmvCb *o)
{
    if (InterlockedCompareExchange(&g_in_unrelated_io, 0, 0) != 0)
        InterlockedIncrement(&o->released_during_io);
    InterlockedIncrement(&o->release_calls);
    return (ULONG)InterlockedDecrement(&o->refs);
}
static HRESULT WINAPI pwmv_on_status(ProbeWmvCb *o, int status, HRESULT hr, int type, BYTE *val, void *ctx)
{
    (void)hr; (void)type; (void)val; (void)ctx;
    if (status == 1 /* WMT_OPENED */) {
        o->delivery_tid = GetCurrentThreadId();
        /* Drop the caller's AsyncReader ref from inside the delivery thread so only delivery thread holds AsyncState */
        void *r = InterlockedExchangePointer(&o->reader, NULL);
        if (r) com_rel(r);
        SetEvent(o->opened_ev);
        WaitForSingleObject(o->block_ev, 10000);
    }
    return S_OK;
}
static HRESULT WINAPI pwmv_on_sample(ProbeWmvCb *o, DWORD out_n, UINT64 t, UINT64 dur, DWORD fl, void *smp, void *ctx)
{
    (void)o; (void)out_n; (void)t; (void)dur; (void)fl; (void)smp; (void)ctx;
    return S_OK;
}
static void *g_pwmv_vt[5] = {
    (void *)pwmv_qi, (void *)pwmv_addref, (void *)pwmv_release,
    (void *)pwmv_on_status, (void *)pwmv_on_sample
};

static int write_tiny_wav(WCHAR *path_out, DWORD cap)
{
    WCHAR dir[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir)) return 0;
    if (!GetTempFileNameW(dir, L"h70", 0, path_out)) return 0;
    size_t len = wcslen(path_out);
    if (len + 4 < cap) wcscat(path_out, L".wav");
    HANDLE f = CreateFileW(path_out, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return 0;
    /* 44-byte RIFF/WAVE header + 1600 bytes of 8kHz 8-bit mono PCM silence */
    uint8_t buf[44 + 1600];
    memset(buf, 0x80, sizeof buf);
    memcpy(buf + 0, "RIFF", 4);
    uint32_t riff_sz = sizeof(buf) - 8;
    memcpy(buf + 4, &riff_sz, 4);
    memcpy(buf + 8, "WAVEfmt ", 8);
    uint32_t fmt_sz = 16; memcpy(buf + 16, &fmt_sz, 4);
    uint16_t pcm = 1, ch = 1, align = 1, bps = 8;
    uint32_t sr = 8000, br = 8000;
    memcpy(buf + 20, &pcm, 2); memcpy(buf + 22, &ch, 2);
    memcpy(buf + 24, &sr, 4);  memcpy(buf + 28, &br, 4);
    memcpy(buf + 32, &align, 2); memcpy(buf + 34, &bps, 2);
    memcpy(buf + 36, "data", 4);
    uint32_t data_sz = 1600; memcpy(buf + 40, &data_sz, 4);
    DWORD wn = 0;
    BOOL ok = WriteFile(f, buf, sizeof buf, &wn, NULL) && wn == sizeof buf;
    CloseHandle(f);
    return ok ? 1 : 0;
}

static void test_dlk06_wmvcore_retire(void)
{
    HMODULE hwmv = LoadLibraryA("wmvcore.dll");
    CHECK(hwmv != NULL, "LoadLibraryA wmvcore.dll");
    if (!hwmv) return;
    typedef HRESULT (WINAPI *pWMCreateReader)(void *, DWORD, void **);
    pWMCreateReader fnCreate = (pWMCreateReader)(void *)GetProcAddress(hwmv, "WMCreateReader");
    CHECK(fnCreate != NULL, "WMCreateReader export");
    if (!fnCreate) { FreeLibrary(hwmv); return; }

    WCHAR wav[MAX_PATH] = {0};
    CHECK(write_tiny_wav(wav, MAX_PATH), "write_tiny_wav");
    if (!wav[0]) { FreeLibrary(hwmv); return; }

    void *reader = NULL;
    HRESULT hr = fnCreate(NULL, 0, &reader);
    CHECK(SUCCEEDED(hr) && reader != NULL, "H70-DLK-06 WMCreateReader hr=%#lx", (unsigned long)hr);
    if (reader) {
        HANDLE opened_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE block_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        ProbeWmvCb cb = { g_pwmv_vt, 1, 0, 0, reader, opened_ev, block_ev, 0 };
        /* IWMReader::Open is slot 3 */
        typedef HRESULT (WINAPI *open_t)(void *, const WCHAR *, void *, void *);
        hr = ((open_t)vt_slot(reader, 3))(reader, wav, &cb, NULL);
#ifndef _WIN64
        if (hr == (HRESULT)0xC00D0026u /* NS_E_UNRECOGNIZED_STREAM_TYPE: no 32-bit FFmpeg */) {
            printf("skip H70-DLK-06 Open on i386 (no 32-bit FFmpeg)\n");
            com_rel(reader);
            CloseHandle(opened_ev);
            CloseHandle(block_ev);
            DeleteFileW(wav);
            FreeLibrary(hwmv);
            return;
        }
#endif
        CHECK(SUCCEEDED(hr), "H70-DLK-06 IWMReader::Open hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            CHECK(WaitForSingleObject(opened_ev, 5000) == WAIT_OBJECT_0 && cb.delivery_tid != 0,
                  "H70-DLK-06 delivery thread reached OnStatus(WMT_OPENED)");
            if (cb.delivery_tid) {
                /* Terminate delivery thread while holding the last ref on AsyncState -> calls AsyncState::retire_state */
                HANDLE hD = OpenThread(THREAD_TERMINATE | SYNCHRONIZE, FALSE, cb.delivery_tid);
                CHECK(hD != NULL, "H70-DLK-06 OpenThread delivery");
                if (hD) {
                    TerminateThread(hD, 1);
                    WaitForSingleObject(hD, 5000);
                    CloseHandle(hD);
                }
            }
            SetEvent(block_ev);

            /* Unrelated CloseHandle/ReadFile/WriteFile must NOT drain AsyncState or call IWMReaderCallback::Release! */
            InterlockedExchange(&g_in_unrelated_io, 1);
            for (int i = 0; i < 16; i++) trigger_unrelated_io();
            InterlockedExchange(&g_in_unrelated_io, 0);

            CHECK(cb.released_during_io == 0 && cb.release_calls == 0,
                  "H70-DLK-06 wmvcore ran guest COM Release during unrelated I/O: rel_io=%ld calls=%ld",
                  (long)cb.released_during_io, (long)cb.release_calls);

            /* Now drain via unlocked wmvcore API entry point */
            void *r2 = NULL;
            hr = fnCreate(NULL, 0, &r2);
            CHECK(SUCCEEDED(hr) && r2 != NULL, "H70-DLK-06 second WMCreateReader hr=%#lx", (unsigned long)hr);
            if (r2) com_rel(r2);
            CHECK(cb.release_calls >= 1 && cb.released_during_io == 0,
                  "H70-DLK-06 WMCreateReader drained retired AsyncState (calls=%ld rel_io=%ld)",
                  (long)cb.release_calls, (long)cb.released_during_io);
        } else {
            com_rel(reader);
        }
        CloseHandle(opened_ev);
        CloseHandle(block_ev);
    }
    DeleteFileW(wav);
    FreeLibrary(hwmv);
}

/* =========================================================================
 * 5. P3 Note 2: file_lock.cpp fl_wait_other TerminateThread stress
 * ========================================================================= */
typedef struct {
    HANDLE h;
    HANDLE ready_ev;
} FlWaitCtx;

static DWORD WINAPI fl_shared_waiter(LPVOID arg)
{
    FlWaitCtx *c = (FlWaitCtx *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    SetEvent(c->ready_ev);
    LockFileEx(c->h, 0 /* shared blocking */, 0, 16, 0, &ov);
    return 0;
}

static void test_p3_file_lock_terminate(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, dir) || !GetTempFileNameW(dir, L"flk", 0, path)) {
        CHECK(0, "file_lock temp file");
        return;
    }
    HANDLE h1 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE h2 = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "file_lock open h1/h2");
    if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov),
              "file_lock initial exclusive lock");
        for (int i = 0; i < 8; i++) {
            FlWaitCtx ctx = { h2, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE t = CreateThread(NULL, 0, fl_shared_waiter, &ctx, 0, NULL);
            if (t) {
                WaitForSingleObject(ctx.ready_ev, 2000);
                Sleep(3);
                TerminateThread(t, 1);
                CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "file_lock term %d", i);
                CloseHandle(t);
            }
            CloseHandle(ctx.ready_ev);
        }
        CHECK(UnlockFileEx(h1, 0, 16, 0, &ov), "file_lock unlock h1");
        CHECK(LockFileEx(h2, LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov), "file_lock post-term shared lock h2");
        UnlockFileEx(h2, 0, 16, 0, &ov);
    }
    if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
    DeleteFileW(path);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

#ifdef _WIN64
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll.dll");
    if (nt) {
        g_NtWaitForSingleObject = (pNtWaitForSingleObject)(void *)GetProcAddress(nt, "NtWaitForSingleObject");
        g_NtQuerySystemTime = (pNtQuerySystemTime)(void *)GetProcAddress(nt, "NtQuerySystemTime");
        g_NtClose = (pNtClose)(void *)GetProcAddress(nt, "NtClose");
        CHECK(g_NtWaitForSingleObject && g_NtQuerySystemTime && g_NtClose, "ntdll syscall exports");
        if (g_NtWaitForSingleObject && g_NtQuerySystemTime && g_NtClose) {
            test_dlk01_same_thread();
            test_dlk01_cross_thread_owner_exit();
            test_dlk01_nonlifo_2fiber_svc();
            test_dlk01_nested_onsys_in_svc(nt);
            test_dlk01_same_frame_reclaim();
            test_dlk11_cross_thread_ucall_sud(nt);
            test_dlk11_longjmp_migrated_ucall(nt);
        }
    }
#endif
    test_dlk03_coremessaging_retire();
    test_dlk06_wmvcore_retire();
    test_p3_file_lock_terminate();

    CoUninitialize();
    if (g_fail) {
        printf("TEST_H70_DLK_FIBER_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H70_DLK_FIBER_1440 OK\n");
    return 0;
}
