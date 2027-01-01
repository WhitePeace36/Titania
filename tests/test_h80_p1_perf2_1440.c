/*
 * Focused dual-arch regression test for Bug Hunt 80 Domain 3 Part B:
 *   - H80-PRF-05: src/sync.cpp (*_behind, tt_rwlock_*_ns_ms, block_close),
 *                 src/threadpool.cpp (submit/start_workers/injector_kick/wait_idle_keep/close_async/jobs_remove/jobs_dropped/UnregisterWaitEx/delete_timer),
 *                 src/ntdll_obj.cpp (keyed_wait_slow contended wait/release/timeout/alertable),
 *                 src/winmm_wave.cpp (get_dev/device_session_volume/session_set_volume/dev_message/play/mixer_id/fill_line/check_details)
 *   - H80-PRF-07: src/d3d10.cpp (VarMixin<B>::GetDesc), src/winmm_wave.cpp (waveOutSetVolume, mixerGet/SetControlDetails)
 *   - H80-PRF-08: src/user32_events.cpp (drag_grab_race_hook), src/kernel32_sysinfo.cpp (cached_clk_tck),
 *                 src/gdi_draw.cpp (path_rgn_oom_hook), src/loader.cpp (comctl32_v6_active, dll_override_mode)
 *   - H80-PRF-09 + H80-PRF-10: src/d3dkmt.cpp (D3DKMTShareObjects zero-poke & probe,
 *                              D3DKMTCreateContext/CreateContextVirtual/CreateHwContext &
 *                              D3DKMTCreateSynchronizationObject{,2} single-spill & error-cleanup paths)
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <mmsystem.h>
#include <objbase.h>
#include <initguid.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory"
    );
}
static __attribute__((noinline)) int check_xmm_canary(const xmm128_t *saved)
{
    xmm128_t got[10];
    __asm__ __volatile__ (
        "movdqu %%xmm6,  0x00(%0)\n\t"
        "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t"
        "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t"
        "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t"
        "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t"
        "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"
        "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"
        "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t"
        "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t"
        "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t"
        "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory"
    );
    return memcmp(got, k_xmm_canary, sizeof(got)) == 0;
}
#define XMM_CHECK(label, call_stmt) do { \
    xmm128_t _sv[10]; \
    load_xmm_canary(_sv); \
    call_stmt; \
    CHECK(check_xmm_canary(_sv), "XMM6-15 clobbered in %s", label); \
} while (0)
#else
#define XMM_CHECK(label, call_stmt) do { (void)(label); call_stmt; } while (0)
#endif

typedef LONG NTSTATUS;

/* =========================================================================
 * 1. H80-PRF-05: src/sync.cpp (*_behind, block_close, rwlock)
 * ========================================================================= */
static void test_sync_behind(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    CHECK(hnt != NULL, "GetModuleHandle(ntdll)");
    if (!hnt) return;

    typedef NTSTATUS (WINAPI *nt_wait_single_t)(HANDLE, BOOLEAN, const LARGE_INTEGER *);
    typedef NTSTATUS (WINAPI *nt_set_ev_t)(HANDLE, LONG *);
    typedef NTSTATUS (WINAPI *nt_close_t)(HANDLE);
    nt_wait_single_t pNtWaitSingle = (nt_wait_single_t)(void *)GetProcAddress(hnt, "NtWaitForSingleObject");
    nt_set_ev_t pNtSetEv = (nt_set_ev_t)(void *)GetProcAddress(hnt, "NtSetEvent");
    nt_close_t pNtClose = (nt_close_t)(void *)GetProcAddress(hnt, "NtClose");

    /* Pseudo-handle (-2 current thread, -1 current process) and out-of-range user-object handle range */
    DWORD wr = 0;
    XMM_CHECK("WFSO(-2)", wr = WaitForSingleObject(GetCurrentThread(), 0));
    CHECK(wr == WAIT_TIMEOUT, "WFSO(-2) expected WAIT_TIMEOUT got %lu", (unsigned long)wr);

    LARGE_INTEGER z = { .QuadPart = 0 };
    NTSTATUS st = 0;
    XMM_CHECK("NtWaitForSingleObject(-2)", st = pNtWaitSingle(GetCurrentThread(), FALSE, &z));
    CHECK(st == (NTSTATUS)WAIT_TIMEOUT, "NtWFSO(-2) st=0x%lx", (long)st);

    HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent");
    if (ev) {
        XMM_CHECK("SignalObjectAndWait(ev,-2)", wr = SignalObjectAndWait(ev, GetCurrentThread(), 0, FALSE));
        CHECK(wr == WAIT_TIMEOUT, "SOAW(ev,-2) got %lu", (unsigned long)wr);

        /* High behind-arrays handle values */
        HANDLE bad_hi = (HANDLE)(uintptr_t)0x4E000004u;
        LONG prev = -1;
        XMM_CHECK("NtSetEvent(bad_hi)", st = pNtSetEv(bad_hi, &prev));
        CHECK(st == (NTSTATUS)0xC0000008L, "NtSetEvent(bad_hi) st=0x%lx", (long)st);

        XMM_CHECK("NtClose(bad_hi)", st = pNtClose(bad_hi));
        CHECK(st == (NTSTATUS)0xC0000008L, "NtClose(bad_hi) st=0x%lx", (long)st);

        HANDLE hs[2] = { ev, GetCurrentThread() };
        SetLastError(0);
        XMM_CHECK("WFMO(ev,-2)", wr = WaitForMultipleObjects(2, hs, FALSE, 0));
        CHECK(wr == WAIT_FAILED && GetLastError() == ERROR_INVALID_HANDLE, "WFMO(ev,-2) expected WAIT_FAILED/6 got %lu/%lu", (unsigned long)wr, (unsigned long)GetLastError());
        CloseHandle(ev);
    }

    /* Exercise TLS alloc/free rwlock path (tt_rwlock_*_ns_ms) */
    DWORD slots[32];
    for (int i = 0; i < 32; i++) {
        XMM_CHECK("TlsAlloc", slots[i] = TlsAlloc());
        CHECK(slots[i] != TLS_OUT_OF_INDEXES, "TlsAlloc[%d]", i);
    }
    for (int i = 0; i < 32; i++) {
        if (slots[i] != TLS_OUT_OF_INDEXES) TlsFree(slots[i]);
    }
}

/* =========================================================================
 * 2. H80-PRF-05: src/threadpool.cpp (submit, wait_idle_keep, close_async,
 *                jobs_remove/dropped, UnregisterWaitEx, delete_timer)
 * ========================================================================= */
static volatile LONG g_tp_work_ran = 0;
static volatile LONG g_tp_timer_ran = 0;
static volatile LONG g_tp_wait_ran = 0;
static HANDLE g_tp_started = NULL;
static HANDLE g_tp_gate = NULL;

static void WINAPI tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)ctx; (void)work;
    if (g_tp_started) SetEvent(g_tp_started);
    if (g_tp_gate) WaitForSingleObject(g_tp_gate, 2000);
    InterlockedIncrement(&g_tp_work_ran);
}
static void WINAPI tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
    InterlockedIncrement(&g_tp_timer_ran);
}
static void WINAPI tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)ctx; (void)wait; (void)res;
    InterlockedIncrement(&g_tp_wait_ran);
}
static void WINAPI legacy_wait_cb(PVOID ctx, BOOLEAN timed_out)
{
    (void)timed_out;
    InterlockedIncrement((volatile LONG *)ctx);
}
static void WINAPI legacy_timer_cb(PVOID ctx, BOOLEAN timed_out)
{
    (void)timed_out;
    InterlockedIncrement((volatile LONG *)ctx);
}

static void test_threadpool(void)
{
    PTP_POOL pool = CreateThreadpool(NULL);
    CHECK(pool != NULL, "CreateThreadpool");
    if (!pool) return;
    XMM_CHECK("SetThreadpoolThreadMaximum", SetThreadpoolThreadMaximum(pool, 2));
    BOOL ok = FALSE;
    XMM_CHECK("SetThreadpoolThreadMinimum", ok = SetThreadpoolThreadMinimum(pool, 1));
    CHECK(ok, "SetThreadpoolThreadMinimum");

    TP_CALLBACK_ENVIRON env;
    InitializeThreadpoolEnvironment(&env);
    SetThreadpoolCallbackPool(&env, pool);

    /* Burst submit + cancel queued (jobs_remove/jobs_dropped/wait_idle_keep/close_async) */
    g_tp_work_ran = 0;
    g_tp_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_tp_gate = CreateEventA(NULL, TRUE, FALSE, NULL);
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, NULL, &env);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (w) {
        for (int i = 0; i < 8; i++) XMM_CHECK("SubmitThreadpoolWork", SubmitThreadpoolWork(w));
        WaitForSingleObject(g_tp_started, 2000);
        SetEvent(g_tp_gate);
        XMM_CHECK("WaitForThreadpoolWorkCallbacks(TRUE)", WaitForThreadpoolWorkCallbacks(w, TRUE));
        CHECK(g_tp_work_ran >= 1 && g_tp_work_ran <= 8, "tp_work_ran=%ld", (long)g_tp_work_ran);
        XMM_CHECK("CloseThreadpoolWork", CloseThreadpoolWork(w));
    }
    CloseHandle(g_tp_started);
    CloseHandle(g_tp_gate);
    g_tp_started = NULL;
    g_tp_gate = NULL;

    /* Timer submit + wait + close */
    g_tp_timer_ran = 0;
    PTP_TIMER tm = CreateThreadpoolTimer(tp_timer_cb, NULL, &env);
    CHECK(tm != NULL, "CreateThreadpoolTimer");
    if (tm) {
        FILETIME ft;
        LONGLONG due = -10000LL; /* 1 ms */
        ft.dwLowDateTime = (DWORD)due;
        ft.dwHighDateTime = (DWORD)(due >> 32);
        XMM_CHECK("SetThreadpoolTimer", SetThreadpoolTimer(tm, &ft, 0, 0));
        for (int i = 0; i < 200 && g_tp_timer_ran == 0; i++) Sleep(5);
        XMM_CHECK("WaitForThreadpoolTimerCallbacks", WaitForThreadpoolTimerCallbacks(tm, TRUE));
        CHECK(g_tp_timer_ran >= 1, "tp_timer_ran=%ld", (long)g_tp_timer_ran);
        XMM_CHECK("CloseThreadpoolTimer", CloseThreadpoolTimer(tm));
    }

    /* Wait object + close_wait_pinned_ms */
    g_tp_wait_ran = 0;
    HANDLE wev = CreateEventA(NULL, TRUE, TRUE, NULL);
    PTP_WAIT tw = CreateThreadpoolWait(tp_wait_cb, NULL, &env);
    CHECK(tw != NULL && wev != NULL, "CreateThreadpoolWait");
    if (tw && wev) {
        XMM_CHECK("SetThreadpoolWait", SetThreadpoolWait(tw, wev, NULL));
        for (int i = 0; i < 200 && g_tp_wait_ran == 0; i++) Sleep(5);
        XMM_CHECK("WaitForThreadpoolWaitCallbacks", WaitForThreadpoolWaitCallbacks(tw, TRUE));
        CHECK(g_tp_wait_ran == 1, "tp_wait_ran=%ld", (long)g_tp_wait_ran);
        XMM_CHECK("CloseThreadpoolWait", CloseThreadpoolWait(tw));
    }
    if (wev) CloseHandle(wev);

    /* Legacy RegisterWaitForSingleObject + UnregisterWaitEx */
    volatile LONG lwait_ran = 0;
    HANDLE lev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE rw = NULL;
    XMM_CHECK("RegisterWaitForSingleObject", ok = RegisterWaitForSingleObject(&rw, lev, legacy_wait_cb, (PVOID)&lwait_ran, INFINITE, WT_EXECUTEONLYONCE));
    CHECK(ok && rw != NULL, "RegisterWaitForSingleObject");
    if (rw) {
        SetEvent(lev);
        for (int i = 0; i < 200 && lwait_ran == 0; i++) Sleep(5);
        XMM_CHECK("UnregisterWaitEx", ok = UnregisterWaitEx(rw, INVALID_HANDLE_VALUE));
        CHECK(ok && lwait_ran == 1, "UnregisterWaitEx ok=%d ran=%ld", ok, (long)lwait_ran);
    }
    if (lev) CloseHandle(lev);

    /* Legacy TimerQueue + DeleteTimerQueueTimer */
    HANDLE tq = CreateTimerQueue();
    CHECK(tq != NULL, "CreateTimerQueue");
    if (tq) {
        volatile LONG ltm_ran = 0;
        HANDLE ltm = NULL;
        XMM_CHECK("CreateTimerQueueTimer", ok = CreateTimerQueueTimer(&ltm, tq, legacy_timer_cb, (PVOID)&ltm_ran, 1, 0, WT_EXECUTEONLYONCE));
        CHECK(ok && ltm != NULL, "CreateTimerQueueTimer");
        if (ltm) {
            for (int i = 0; i < 200 && ltm_ran == 0; i++) Sleep(5);
            XMM_CHECK("DeleteTimerQueueTimer", ok = DeleteTimerQueueTimer(tq, ltm, INVALID_HANDLE_VALUE));
            CHECK(ok && ltm_ran == 1, "DeleteTimerQueueTimer ok=%d ran=%ld", ok, (long)ltm_ran);
        }
        DeleteTimerQueueEx(tq, INVALID_HANDLE_VALUE);
    }

    DestroyThreadpoolEnvironment(&env);
    CloseThreadpool(pool);
}

/* =========================================================================
 * 3. H80-PRF-05: src/ntdll_obj.cpp (keyed_wait_slow contended match & timeout)
 * ========================================================================= */
typedef NTSTATUS (WINAPI *nt_create_keyed_t)(HANDLE *, ACCESS_MASK, void *, ULONG);
typedef NTSTATUS (WINAPI *nt_wait_keyed_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);
typedef NTSTATUS (WINAPI *nt_rel_keyed_t)(HANDLE, const void *, BOOLEAN, const LARGE_INTEGER *);

typedef struct {
    HANDLE ke;
    nt_rel_keyed_t pRel;
    int rounds;
} KeyedCtx;

static DWORD WINAPI keyed_releaser_thread(void *arg)
{
    KeyedCtx *c = (KeyedCtx *)arg;
    for (int i = 0; i < c->rounds; i++) {
        void *key = (void *)(uintptr_t)((i + 1) * 16u);
        NTSTATUS st = c->pRel(c->ke, key, FALSE, NULL);
        if (st != 0) return (DWORD)st;
    }
    return 0;
}

static void test_keyed_event(void)
{
    HMODULE hnt = GetModuleHandleA("ntdll.dll");
    nt_create_keyed_t pCreate = (nt_create_keyed_t)(void *)GetProcAddress(hnt, "NtCreateKeyedEvent");
    nt_wait_keyed_t   pWait   = (nt_wait_keyed_t)(void *)GetProcAddress(hnt, "NtWaitForKeyedEvent");
    nt_rel_keyed_t    pRel    = (nt_rel_keyed_t)(void *)GetProcAddress(hnt, "NtReleaseKeyedEvent");
    CHECK(pCreate && pWait && pRel, "keyed event exports");
    if (!pCreate || !pWait || !pRel) return;

    HANDLE ke = NULL;
    NTSTATUS st = pCreate(&ke, 0x000F0003u, NULL, 0);
    CHECK(st == 0 && ke != NULL, "NtCreateKeyedEvent st=0x%lx", (long)st);
    if (st != 0 || !ke) return;

    /* Finite timeout path inside keyed_wait_slow */
    LARGE_INTEGER short_to = { .QuadPart = -20000LL }; /* 2 ms */
    XMM_CHECK("NtWaitForKeyedEvent(timeout)", st = pWait(ke, (void *)(uintptr_t)0x100u, FALSE, &short_to));
    CHECK(st == (NTSTATUS)0x00000102L, "NtWaitForKeyedEvent timeout st=0x%lx", (long)st);

    /* Contended wait/release handoff across threads */
    KeyedCtx ctx = { ke, pRel, 64 };
    HANDLE th = CreateThread(NULL, 0, keyed_releaser_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread(keyed)");
    if (th) {
        for (int i = 0; i < ctx.rounds; i++) {
            void *key = (void *)(uintptr_t)((i + 1) * 16u);
            XMM_CHECK("NtWaitForKeyedEvent(match)", st = pWait(ke, key, FALSE, NULL));
            CHECK(st == 0, "NtWaitForKeyedEvent[%d] st=0x%lx", i, (long)st);
        }
        WaitForSingleObject(th, 5000);
        DWORD ec = 1;
        GetExitCodeThread(th, &ec);
        CHECK(ec == 0, "keyed_releaser_thread ec=0x%lx", (unsigned long)ec);
        CloseHandle(th);
    }
    CloseHandle(ke);
}

/* =========================================================================
 * 4. H80-PRF-05 + H80-PRF-07: src/winmm_wave.cpp
 * ========================================================================= */
static void test_winmm_wave(void)
{
    UINT nwo = waveOutGetNumDevs();
    UINT nmix = mixerGetNumDevs();
    (void)nwo;

    MMRESULT r = 0;
    DWORD vol = 0;
    XMM_CHECK("waveOutGetVolume(0)", r = waveOutGetVolume((HWAVEOUT)(uintptr_t)0, &vol));
    CHECK(r == MMSYSERR_NOERROR || r == MMSYSERR_BADDEVICEID || r == MMSYSERR_NODRIVER, "waveOutGetVolume r=%u", (unsigned)r);
    if (r == MMSYSERR_NOERROR) {
        XMM_CHECK("waveOutSetVolume(0)", r = waveOutSetVolume((HWAVEOUT)(uintptr_t)0, vol));
        CHECK(r == MMSYSERR_NOERROR || r == MMSYSERR_NODRIVER, "waveOutSetVolume r=%u", (unsigned)r);
    }

    /* waveOutMessage(DRV_QUERYMAPPABLE = 0x805) */
    XMM_CHECK("waveOutMessage(DRV_QUERYMAPPABLE)", r = waveOutMessage((HWAVEOUT)(uintptr_t)WAVE_MAPPER, 0x805, 0, 0));
    CHECK(r == MMSYSERR_NOERROR, "waveOutMessage(DRV_QUERYMAPPABLE) r=%u", (unsigned)r);

    /* mixerGetID / mixerGetLineInfoW/A / mixerGetControlDetailsW / mixerSetControlDetails */
    UINT mid = 0xDEADBEEFu;
    XMM_CHECK("mixerGetID(NULL)", r = mixerGetID((HMIXEROBJ)0, NULL, MIXER_OBJECTF_MIXER));
    CHECK(r == MMSYSERR_INVALPARAM, "mixerGetID(NULL) r=%u", (unsigned)r);

    XMM_CHECK("mixerGetLineInfoW(NULL)", r = mixerGetLineInfoW((HMIXEROBJ)0, NULL, MIXER_GETLINEINFOF_DESTINATION));
    CHECK(r == MMSYSERR_INVALPARAM, "mixerGetLineInfoW(NULL) r=%u", (unsigned)r);
    XMM_CHECK("mixerGetLineInfoW(badflag)", r = mixerGetLineInfoW((HMIXEROBJ)0, NULL, 0xFFFFu));
    CHECK(r == MMSYSERR_INVALFLAG, "mixerGetLineInfoW(badflag) r=%u", (unsigned)r);

    if (nmix > 0) {
        XMM_CHECK("mixerGetID(0)", r = mixerGetID((HMIXEROBJ)(uintptr_t)0, &mid, MIXER_OBJECTF_MIXER));
        CHECK(r == MMSYSERR_NOERROR && mid == 0, "mixerGetID(0) r=%u mid=%u", (unsigned)r, mid);

        MIXERLINEW mlw;
        memset(&mlw, 0, sizeof mlw);
        mlw.cbStruct = sizeof mlw;
        mlw.dwDestination = 0;
        XMM_CHECK("mixerGetLineInfoW(0)", r = mixerGetLineInfoW((HMIXEROBJ)(uintptr_t)0, &mlw, MIXER_OBJECTF_MIXER | MIXER_GETLINEINFOF_DESTINATION));
        CHECK(r == MMSYSERR_NOERROR && mlw.cControls == 2, "mixerGetLineInfoW(0) r=%u cControls=%lu", (unsigned)r, (unsigned long)mlw.cControls);

        MIXERLINEA mla;
        memset(&mla, 0, sizeof mla);
        mla.cbStruct = sizeof mla;
        mla.dwDestination = 0;
        XMM_CHECK("mixerGetLineInfoA(0)", r = mixerGetLineInfoA((HMIXEROBJ)(uintptr_t)0, &mla, MIXER_OBJECTF_MIXER | MIXER_GETLINEINFOF_DESTINATION));
        CHECK(r == MMSYSERR_NOERROR && mla.cControls == 2, "mixerGetLineInfoA(0) r=%u", (unsigned)r);

        DWORD det_val = 0;
        MIXERCONTROLDETAILS mcd;
        memset(&mcd, 0, sizeof mcd);
        mcd.cbStruct = sizeof mcd;
        mcd.dwControlID = 0;
        mcd.cChannels = 1;
        mcd.cbDetails = sizeof det_val;
        mcd.paDetails = &det_val;
        XMM_CHECK("mixerGetControlDetailsW", r = mixerGetControlDetailsW((HMIXEROBJ)(uintptr_t)0, &mcd, MIXER_OBJECTF_MIXER | MIXER_GETCONTROLDETAILSF_VALUE));
        CHECK(r == MMSYSERR_NOERROR || r == MMSYSERR_NODRIVER, "mixerGetControlDetailsW r=%u", (unsigned)r);
        if (r == MMSYSERR_NOERROR) {
            XMM_CHECK("mixerSetControlDetails", r = mixerSetControlDetails((HMIXEROBJ)(uintptr_t)0, &mcd, MIXER_OBJECTF_MIXER | MIXER_SETCONTROLDETAILSF_VALUE));
            CHECK(r == MMSYSERR_NOERROR, "mixerSetControlDetails r=%u", (unsigned)r);
        }
    }

    /* PlaySoundW bad flags / purge */
    BOOL pok = TRUE;
    XMM_CHECK("PlaySoundW(badflags)", pok = PlaySoundW(NULL, NULL, 0x80000000u));
    CHECK(!pok, "PlaySoundW(badflags) should fail");
}

/* =========================================================================
 * 5. H80-PRF-07: src/d3d10.cpp VarMixin<B>::GetDesc
 * ========================================================================= */
typedef struct DummyDev { const void *vtbl; LONG refs; } DummyDev;
static HRESULT WINAPI d10_qi(void *s, REFIID r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG WINAPI d10_addref(void *s) { return (ULONG)InterlockedIncrement(&((DummyDev *)s)->refs); }
static ULONG WINAPI d10_rel(void *s) { return (ULONG)InterlockedDecrement(&((DummyDev *)s)->refs); }
static const void *g_d10_dev_vtbl[3] = { (const void *)d10_qi, (const void *)d10_addref, (const void *)d10_rel };

typedef struct Blob10 {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        void *(WINAPI *GetBufferPointer)(void *);
        SIZE_T (WINAPI *GetBufferSize)(void *);
    } *v;
} Blob10;

static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }

static void test_d3d10_varmixin_getdesc(void)
{
    HMODULE hd10 = LoadLibraryA("d3d10.dll");
    CHECK(hd10 != NULL, "LoadLibrary(d3d10.dll)");
    if (!hd10) return;

    typedef HRESULT (WINAPI *compile_t)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, Blob10 **, Blob10 **);
    typedef HRESULT (WINAPI *create_t)(void *, SIZE_T, UINT, void *, void *, void **);
    compile_t pCompile = (compile_t)(void *)GetProcAddress(hd10, "D3D10CompileEffectFromMemory");
    create_t  pCreate  = (create_t)(void *)GetProcAddress(hd10, "D3D10CreateEffectFromMemory");
    if (!pCompile || !pCreate) return;

    static const char fx_src[] =
        "cbuffer CB { float gF; };\n"
        "float4 PS() : SV_Target { return float4(gF, 0, 0, 1); }\n"
        "technique10 T { pass P { SetPixelShader(CompileShader(ps_4_0, PS())); } }\n";

    Blob10 *code = NULL, *err = NULL;
    HRESULT hr = pCompile((void *)fx_src, sizeof(fx_src) - 1, "h80.fx", NULL, NULL, 0, 0, &code, &err);
    if (err) err->v->Release(err);
    if (hr == (HRESULT)0x8007007Eu) return; /* 32-bit libvkd3d-utils optional */
    CHECK(SUCCEEDED(hr) && code != NULL, "D3D10CompileEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !code) return;

    DummyDev dev = { g_d10_dev_vtbl, 1 };
    void *fx = NULL;
    hr = pCreate(code->v->GetBufferPointer(code), code->v->GetBufferSize(code), 0, &dev, NULL, &fx);
    code->v->Release(code);
    CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (!fx) return;

    typedef void *(WINAPI *get_var_t)(void *, const char *);
    typedef void *(WINAPI *as_t)(void *);
    typedef HRESULT (WINAPI *get_desc_t)(void *, void *);
    get_var_t pGetVar = (get_var_t)vt_slot(fx, 10);
    void *vf_raw = pGetVar(fx, "gF");
    void *vf = ((as_t)vt_slot(vf_raw, 10))(vf_raw); /* AsScalar -> VarMixin<ID3D10EffectScalarVariable> */

    struct { const char *Name; const char *Semantic; UINT Flags; UINT Annotations; UINT BufferOffset; UINT ExplicitBindPoint; } desc;
    memset(&desc, 0, sizeof desc);
    XMM_CHECK("VarMixin::GetDesc", hr = ((get_desc_t)vt_slot(vf, 2))(vf, &desc));
    CHECK(hr == S_OK && desc.Name != NULL && strcmp(desc.Name, "gF") == 0, "VarMixin::GetDesc hr=0x%08lx name=%s", (unsigned long)hr, desc.Name ? desc.Name : "(null)");
    com_rel(fx);
}

/* =========================================================================
 * 6. H80-PRF-08: user32_events, kernel32_sysinfo, gdi_draw, loader statics
 * ========================================================================= */
static void test_warm_statics(void)
{
    /* user32_events: SetWindowPos -> drag_by_setwindowpos -> drag_grab_race_hook() */
    HWND hw = CreateWindowExA(0, "STATIC", "h80", WS_OVERLAPPEDWINDOW, 10, 10, 100, 80, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExA");
    if (hw) {
        for (int i = 0; i < 8; i++) {
            BOOL ok = FALSE;
            XMM_CHECK("SetWindowPos", ok = SetWindowPos(hw, NULL, 20 + i, 20 + i, 120, 90, SWP_NOZORDER | SWP_NOACTIVATE));
            CHECK(ok, "SetWindowPos[%d]", i);
        }
        DestroyWindow(hw);
    }

    /* kernel32_sysinfo: GetSystemTimes + GetProcessTimes -> cached_clk_tck() */
    FILETIME ft1, ft2, ft3, ft4;
    for (int i = 0; i < 4; i++) {
        BOOL ok = FALSE;
        XMM_CHECK("GetSystemTimes", ok = GetSystemTimes(&ft1, &ft2, &ft3));
        CHECK(ok, "GetSystemTimes[%d]", i);
        XMM_CHECK("GetProcessTimes", ok = GetProcessTimes(GetCurrentProcess(), &ft1, &ft2, &ft3, &ft4));
        CHECK(ok, "GetProcessTimes[%d]", i);
    }

    /* gdi_draw: PathToRegion + SelectClipPath -> path_rgn_oom_hook() */
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (dc) {
        for (int i = 0; i < 4; i++) {
            BeginPath(dc);
            Rectangle(dc, 0, 0, 20 + i, 20 + i);
            EndPath(dc);
            HRGN rgn = NULL;
            XMM_CHECK("PathToRegion", rgn = PathToRegion(dc));
            CHECK(rgn != NULL, "PathToRegion[%d]", i);
            if (rgn) DeleteObject(rgn);
        }
        DeleteDC(dc);
    }

    /* loader: dll_override_mode() cache hit & env-change invalidation + comctl32_v6_active() */
    SetEnvironmentVariableA("WINEDLLOVERRIDES", "h80_fake_mod=b");
    HMODULE hm = NULL;
    XMM_CHECK("LoadLibraryA(comctl32)", hm = LoadLibraryA("comctl32.dll"));
    CHECK(hm != NULL, "LoadLibraryA(comctl32.dll)");
    if (hm) FreeLibrary(hm);
    SetEnvironmentVariableA("WINEDLLOVERRIDES", NULL);
    XMM_CHECK("LoadLibraryA(comctl32 #2)", hm = LoadLibraryA("comctl32.dll"));
    CHECK(hm != NULL, "LoadLibraryA(comctl32.dll #2)");
    if (hm) FreeLibrary(hm);
}

/* =========================================================================
 * 7. H80-PRF-09 + H80-PRF-10: src/d3dkmt.cpp
 * ========================================================================= */
static void test_d3dkmt(void *ro_page)
{
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    if (!hgdi) hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "gdi32.dll");
    if (!hgdi) return;

    typedef NTSTATUS (WINAPI *kmt_share_t)(UINT, const UINT *, void *, DWORD, HANDLE *);
    typedef NTSTATUS (WINAPI *kmt_p_t)(void *);
    kmt_share_t pShare   = (kmt_share_t)(void *)GetProcAddress(hgdi, "D3DKMTShareObjects");
    kmt_p_t pOpenHdc     = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTOpenAdapterFromHdc");
    kmt_p_t pCloseAd     = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTCloseAdapter");
    kmt_p_t pCreateDev   = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTCreateDevice");
    kmt_p_t pDestroyDev  = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTDestroyDevice");
    kmt_p_t pCreateCtx   = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTCreateContext");
    kmt_p_t pCreateCtxV  = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTCreateContextVirtual");
    kmt_p_t pDestroyCtx  = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTDestroyContext");
    kmt_p_t pCreateHwCtx = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTCreateHwContext");
    kmt_p_t pDestroyHw   = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTDestroyHwContext");
    kmt_p_t pCreateSync  = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTCreateSynchronizationObject");
    kmt_p_t pCreateSync2 = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTCreateSynchronizationObject2");
    kmt_p_t pDestroySync = (kmt_p_t)(void *)GetProcAddress(hgdi, "D3DKMTDestroySynchronizationObject");
    CHECK(pShare && pCreateCtx && pCreateCtxV && pDestroyCtx && pCreateHwCtx && pDestroyHw && pCreateSync && pCreateSync2 && pDestroySync, "D3DKMT exports");
    if (!pShare || !pCreateCtx || !pCreateSync || !pCreateSync2) return;

    /* H80-PRF-09: D3DKMTShareObjects zero-poke & invalid-param / RO-page probe */
    NTSTATUS st = 0;
    XMM_CHECK("D3DKMTShareObjects(NULL)", st = pShare(1, NULL, NULL, 0, NULL));
    CHECK(st == (NTSTATUS)0xC000000DL, "D3DKMTShareObjects(NULL) st=0x%lx", (long)st);

    XMM_CHECK("D3DKMTShareObjects(ro_page)", st = pShare(1, NULL, NULL, 0, (HANDLE *)ro_page));
    CHECK(st == (NTSTATUS)0xC000000DL, "D3DKMTShareObjects(ro_page) st=0x%lx", (long)st);

    HANDLE sh = (HANDLE)(uintptr_t)0x12345678u;
    XMM_CHECK("D3DKMTShareObjects(count=0)", st = pShare(0, NULL, NULL, 0, &sh));
    CHECK(st == (NTSTATUS)0xC000000DL && sh == NULL, "D3DKMTShareObjects(count=0) st=0x%lx sh=%p", (long)st, sh);

    /* H80-PRF-10: CreateContext / CreateContextVirtual / CreateHwContext / CreateSynchronizationObject{,2} */
    XMM_CHECK("D3DKMTCreateContext(NULL)", st = pCreateCtx(NULL));
    CHECK(st == (NTSTATUS)0xC000000DL, "CreateContext(NULL) st=0x%lx", (long)st);
    XMM_CHECK("D3DKMTCreateContext(ro)", st = pCreateCtx(ro_page));
    CHECK(st == (NTSTATUS)0xC000000DL, "CreateContext(ro) st=0x%lx", (long)st);
    XMM_CHECK("D3DKMTCreateHwContext(ro)", st = pCreateHwCtx(ro_page));
    CHECK(st == (NTSTATUS)0xC000000DL, "CreateHwContext(ro) st=0x%lx", (long)st);
    XMM_CHECK("D3DKMTCreateSync(ro)", st = pCreateSync(ro_page));
    CHECK(st == (NTSTATUS)0xC000000DL, "CreateSync(ro) st=0x%lx", (long)st);
    XMM_CHECK("D3DKMTCreateSync2(ro)", st = pCreateSync2(ro_page));
    CHECK(st == (NTSTATUS)0xC000000DL, "CreateSync2(ro) st=0x%lx", (long)st);

    HDC hdc = GetDC(NULL);
    if (hdc && pOpenHdc && pCreateDev) {
        struct { HDC hDc; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } oa = { hdc, 0, {0, 0}, 0 };
        st = pOpenHdc(&oa);
        if (st == 0 && oa.hAdapter) {
            struct { UINT hAdapter; UINT Flags; UINT hDevice; void *pCmd; UINT CmdSz; void *pAlloc; UINT AllocSz; void *pPatch; UINT PatchSz; } cd;
            memset(&cd, 0, sizeof cd);
            cd.hAdapter = oa.hAdapter;
            st = pCreateDev(&cd);
            if (st == 0 && cd.hDevice) {
                struct { UINT hDevice; UINT Node; UINT Aff; UINT Flags; void *pPriv; UINT PrivSz; UINT Hint; UINT hContext; } cc;
                memset(&cc, 0, sizeof cc);
                cc.hDevice = cd.hDevice;
                XMM_CHECK("D3DKMTCreateContext", st = pCreateCtx(&cc));
                CHECK(st == 0 && cc.hContext != 0, "CreateContext st=0x%lx h=%u", (long)st, cc.hContext);
                if (cc.hContext) {
                    UINT hc = cc.hContext;
                    XMM_CHECK("D3DKMTDestroyContext", st = pDestroyCtx(&hc));
                    CHECK(st == 0, "DestroyContext st=0x%lx", (long)st);
                }

                memset(&cc, 0, sizeof cc);
                cc.hDevice = cd.hDevice;
                XMM_CHECK("D3DKMTCreateContextVirtual", st = pCreateCtxV(&cc));
                CHECK(st == 0 && cc.hContext != 0, "CreateContextVirtual st=0x%lx h=%u", (long)st, cc.hContext);
                if (cc.hContext) { UINT hc = cc.hContext; pDestroyCtx(&hc); }

                struct { UINT hDevice; UINT Node; UINT Aff; UINT Flags; UINT PrivSz; void *pPriv; UINT hHwContext; } hw;
                memset(&hw, 0, sizeof hw);
                hw.hDevice = cd.hDevice;
                XMM_CHECK("D3DKMTCreateHwContext", st = pCreateHwCtx(&hw));
                CHECK(st == 0 && hw.hHwContext != 0, "CreateHwContext st=0x%lx h=%u", (long)st, hw.hHwContext);
                if (hw.hHwContext) {
                    UINT hh = hw.hHwContext;
                    XMM_CHECK("D3DKMTDestroyHwContext", st = pDestroyHw(&hh));
                    CHECK(st == 0, "DestroyHwContext st=0x%lx", (long)st);
                }

                struct { UINT hDevice; struct { UINT Type; union { struct { BOOL InitialState; } Mutex; struct { UINT MaxCount; UINT InitialCount; } Sem; UINT Reserved[16]; }; } Info; UINT hSyncObject; } cs1;
                _Static_assert(sizeof(cs1) == 76, "cs1 size");
                memset(&cs1, 0, sizeof cs1);
                cs1.hDevice = cd.hDevice;
                cs1.Info.Type = 1; /* KMT_SYNC_MUTEX */
                cs1.Info.Mutex.InitialState = TRUE;
                XMM_CHECK("D3DKMTCreateSync1", st = pCreateSync(&cs1));
                CHECK(st == 0 && cs1.hSyncObject != 0, "CreateSync1 st=0x%lx h=%u", (long)st, cs1.hSyncObject);
                if (cs1.hSyncObject) {
                    UINT hs = cs1.hSyncObject;
                    XMM_CHECK("D3DKMTDestroySync1", st = pDestroySync(&hs));
                    CHECK(st == 0, "DestroySync1 st=0x%lx", (long)st);
                }

                struct { UINT hDevice; struct { UINT Type; UINT Flags; union { struct { BOOL InitialState; } Mutex; struct { UINT64 InitialFenceValue; } Fence; UINT64 Reserved[8]; }; UINT SharedHandle; } Info; UINT hSyncObject; } cs2;
                _Static_assert(sizeof(cs2) == 96, "cs2 size");
                memset(&cs2, 0, sizeof cs2);
                cs2.hDevice = cd.hDevice;
                cs2.Info.Type = 1; /* KMT_SYNC_MUTEX */
                cs2.Info.Mutex.InitialState = FALSE;
                XMM_CHECK("D3DKMTCreateSync2", st = pCreateSync2(&cs2));
                CHECK(st == 0 && cs2.hSyncObject != 0, "CreateSync2 st=0x%lx h=%u", (long)st, cs2.hSyncObject);
                if (cs2.hSyncObject) {
                    UINT hs = cs2.hSyncObject;
                    XMM_CHECK("D3DKMTDestroySync2", st = pDestroySync(&hs));
                    CHECK(st == 0, "DestroySync2 st=0x%lx", (long)st);
                }

                UINT hd = cd.hDevice;
                pDestroyDev(&hd);
            }
            UINT ha = oa.hAdapter;
            pCloseAd(&ha);
        }
        ReleaseDC(NULL, hdc);
    }
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc(RO)");
    if (!ro_page) return 1;

    test_sync_behind();
    test_threadpool();
    test_keyed_event();
    test_winmm_wave();
    test_d3d10_varmixin_getdesc();
    test_warm_statics();
    test_d3dkmt(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fails != 0) {
        fprintf(stderr, "TEST_H80_P1_PERF2_1440 FAILED (%ld/%ld)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H80_P1_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
