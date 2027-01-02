/*
 * Dual-arch regression test for w1440-cod-cw-ctxpin:
 *  1. Cold War mid-match anti-tamper race: multiple threads concurrently calling
 *     GetThreadContext(flags=0x10001b / CONTEXT_FULL|DEBUG) and
 *     GetThreadContext(flags=0x100010 / CONTEXT_DEBUG_REGISTERS) on a live busy
 *     target thread without SuspendThread -> zero ERROR_NOT_SUPPORTED / zero failures.
 *  2. Concurrent GetThreadContext + ResumeThread on a running target thread:
 *     ResumeThread must never steal TempResume's internal ctx_pins stop and must
 *     never return bogus prev >= 1 when user suspend count == 0.
 *  3. Concurrent GetThreadContext + SuspendThread + ResumeThread +
 *     NtQueryInformationThread(ThreadSuspendCount): ThreadSuspendCount never
 *     exposes transient ctx_pins (always 0 on running target, always 1 on
 *     1x-suspended target, always 0 or 1 during suspend/resume cycling), and
 *     SuspendThread/ResumeThread always see exact user prev counts.
 *  4. GetThreadContext (single and concurrent) on a thread suspended 127 times
 *     (MAXIMUM_SUSPEND_COUNT) must still succeed.
 *  5. x64 XMM6-15 callee-saved register preservation across GetThreadContext,
 *     SuspendThread, ResumeThread, and NtQueryInformationThread(ThreadSuspendCount).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

typedef LONG (NTAPI *nt_qit_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
static nt_qit_t pNtQueryInformationThread = NULL;

static ULONG query_susp_count(HANDLE h, LONG *st_out)
{
    ULONG cnt = 0xDEADBEEFu, ret = 0;
    LONG st = pNtQueryInformationThread(h, 35 /* ThreadSuspendCount */, &cnt, sizeof(cnt), &ret);
    if (st_out) *st_out = st;
    return cnt;
}

#ifdef _WIN64
#define FLAGS_CW_FULL (CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS)
#define FLAGS_CW_DBG  (CONTEXT_AMD64 | CONTEXT_DEBUG_REGISTERS)
#else
#define FLAGS_CW_FULL (CONTEXT_i386 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS)
#define FLAGS_CW_DBG  (CONTEXT_i386 | CONTEXT_DEBUG_REGISTERS)
#endif

static volatile LONG g_stop_target = 0;
static volatile LONG g_target_ticks = 0;

static DWORD WINAPI busy_target_proc(LPVOID arg)
{
    HANDLE ready = (HANDLE)arg;
    SetEvent(ready);
    uint64_t acc = 0x123456789ABCDEF0ULL;
    while (!InterlockedCompareExchange(&g_stop_target, 0, 0)) {
        for (int i = 0; i < 64; i++) {
            acc = (acc * 6364136223846793005ULL) + 1442695040888963407ULL;
        }
        InterlockedIncrement(&g_target_ticks);
        if ((acc & 0xFFu) == 0) Sleep(0);
    }
    return (DWORD)(acc & 0xFFFFu);
}

typedef struct {
    HANDLE target;
    HANDLE go_ev;
    DWORD flags;
    int iters;
    volatile LONG *stop_flag;
    LONG ok_cnt;
    LONG err_cnt;
    DWORD first_err;
} ctx_worker_arg;

static DWORD WINAPI ctx_hammer_proc(LPVOID p)
{
    ctx_worker_arg *a = (ctx_worker_arg *)p;
    WaitForSingleObject(a->go_ev, 5000);
    for (int i = 0; i < a->iters; i++) {
        if (a->stop_flag && InterlockedCompareExchange(a->stop_flag, 0, 0)) break;
        CONTEXT ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.ContextFlags = a->flags;
        SetLastError(0);
        if (GetThreadContext(a->target, &ctx)) {
            a->ok_cnt++;
#ifdef _WIN64
            if ((a->flags & CONTEXT_CONTROL) == CONTEXT_CONTROL && (ctx.Rip == 0 || ctx.Rsp == 0)) {
                a->err_cnt++;
                if (!a->first_err) a->first_err = 0xBAD00001u;
            }
#else
            if ((a->flags & CONTEXT_CONTROL) == CONTEXT_CONTROL && (ctx.Eip == 0 || ctx.Esp == 0)) {
                a->err_cnt++;
                if (!a->first_err) a->first_err = 0xBAD00001u;
            }
#endif
        } else {
            DWORD e = GetLastError();
            a->err_cnt++;
            if (!a->first_err) a->first_err = e ? e : 0xBAD00002u;
        }
    }
    return 0;
}

typedef struct {
    HANDLE target;
    HANDLE go_ev;
    volatile LONG *stop_flag;
    int mode; /* 0=resume_running, 1=query_eq0, 2=query_eq1, 3=cycle_susp_resume */
    LONG ops;
    LONG bad;
    DWORD first_bad;
} race_worker_arg;

static DWORD WINAPI race_worker_proc(LPVOID p)
{
    race_worker_arg *a = (race_worker_arg *)p;
    WaitForSingleObject(a->go_ev, 5000);
    while (!InterlockedCompareExchange(a->stop_flag, 0, 0) || a->ops < 50) {
        if (a->mode == 0) {
            SetLastError(0);
            DWORD prev = ResumeThread(a->target);
            a->ops++;
            if (prev != 0) {
                a->bad++;
                if (!a->first_bad) a->first_bad = prev;
            }
        } else if (a->mode == 1) {
            LONG st = 0;
            ULONG c = query_susp_count(a->target, &st);
            a->ops++;
            if (st != 0 || c != 0) {
                a->bad++;
                if (!a->first_bad) a->first_bad = (st != 0) ? (DWORD)st : c;
            }
        } else if (a->mode == 2) {
            LONG st = 0;
            ULONG c = query_susp_count(a->target, &st);
            a->ops++;
            if (st != 0 || c != 1) {
                a->bad++;
                if (!a->first_bad) a->first_bad = (st != 0) ? (DWORD)st : (c + 1000u);
            }
        } else if (a->mode == 3) {
            DWORD p1 = SuspendThread(a->target);
            LONG st1 = 0;
            ULONG q1 = query_susp_count(a->target, &st1);
            DWORD p2 = ResumeThread(a->target);
            LONG st2 = 0;
            ULONG q2 = query_susp_count(a->target, &st2);
            a->ops++;
            if (p1 != 0 || st1 != 0 || q1 != 1 || p2 != 1 || st2 != 0 || q2 != 0) {
                a->bad++;
                if (!a->first_bad) a->first_bad = (p1 << 24) | ((q1 & 0xFF) << 16) | ((p2 & 0xFF) << 8) | (q2 & 0xFF);
            }
        }
    }
    return 0;
}

#ifdef _WIN64
static const uint64_t g_xmm_can[10][2] __attribute__((aligned(16))) = {
    { 0x0606060606060606ULL, 0x1616161616161616ULL },
    { 0x0707070707070707ULL, 0x1717171717171717ULL },
    { 0x0808080808080808ULL, 0x1818181818181818ULL },
    { 0x0909090909090909ULL, 0x1919191919191919ULL },
    { 0x0a0a0a0a0a0a0a0aULL, 0x1a1a1a1a1a1a1a1aULL },
    { 0x0b0b0b0b0b0b0b0bULL, 0x1b1b1b1b1b1b1b1bULL },
    { 0x0c0c0c0c0c0c0c0cULL, 0x1c1c1c1c1c1c1c1cULL },
    { 0x0d0d0d0d0d0d0d0dULL, 0x1d1d1d1d1d1d1d1dULL },
    { 0x0e0e0e0e0e0e0e0eULL, 0x1e1e1e1e1e1e1e1eULL },
    { 0x0f0f0f0f0f0f0f0fULL, 0x1f1f1f1f1f1f1f1fULL },
};

static int check_xmm6_15_preserved(HANDLE target)
{
    uint64_t after[10][2] __attribute__((aligned(16)));
    CONTEXT ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ContextFlags = FLAGS_CW_FULL;
    ULONG sc = 0, ret = 0;

    __asm__ volatile(
        "movdqa 0x00(%0), %%xmm6\n\t"
        "movdqa 0x10(%0), %%xmm7\n\t"
        "movdqa 0x20(%0), %%xmm8\n\t"
        "movdqa 0x30(%0), %%xmm9\n\t"
        "movdqa 0x40(%0), %%xmm10\n\t"
        "movdqa 0x50(%0), %%xmm11\n\t"
        "movdqa 0x60(%0), %%xmm12\n\t"
        "movdqa 0x70(%0), %%xmm13\n\t"
        "movdqa 0x80(%0), %%xmm14\n\t"
        "movdqa 0x90(%0), %%xmm15\n\t"
        : : "r"(g_xmm_can) : "memory"
    );

    BOOL ok = GetThreadContext(target, &ctx);
    DWORD s1 = SuspendThread(target);
    LONG st = pNtQueryInformationThread(target, 35, &sc, sizeof(sc), &ret);
    DWORD r1 = ResumeThread(target);

    __asm__ volatile(
        "movdqa %%xmm6,  0x00(%0)\n\t"
        "movdqa %%xmm7,  0x10(%0)\n\t"
        "movdqa %%xmm8,  0x20(%0)\n\t"
        "movdqa %%xmm9,  0x30(%0)\n\t"
        "movdqa %%xmm10, 0x40(%0)\n\t"
        "movdqa %%xmm11, 0x50(%0)\n\t"
        "movdqa %%xmm12, 0x60(%0)\n\t"
        "movdqa %%xmm13, 0x70(%0)\n\t"
        "movdqa %%xmm14, 0x80(%0)\n\t"
        "movdqa %%xmm15, 0x90(%0)\n\t"
        : : "r"(after) : "memory"
    );

    CHECK(ok, "XMM test GetThreadContext failed err=%lu", (unsigned long)GetLastError());
    CHECK(s1 == 0, "XMM test SuspendThread prev=%lu", (unsigned long)s1);
    CHECK(st == 0 && sc == 1, "XMM test ThreadSuspendCount st=0x%lx sc=%lu", (unsigned long)st, (unsigned long)sc);
    CHECK(r1 == 1, "XMM test ResumeThread prev=%lu", (unsigned long)r1);
    return memcmp(after, g_xmm_can, sizeof(after)) == 0;
}
#endif

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll)");
    pNtQueryInformationThread = (nt_qit_t)GetProcAddress(ntdll, "NtQueryInformationThread");
    CHECK(pNtQueryInformationThread != NULL, "GetProcAddress(NtQueryInformationThread)");
    if (!pNtQueryInformationThread) return 1;

    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE target = CreateThread(NULL, 0, busy_target_proc, ready, 0, NULL);
    CHECK(target != NULL, "CreateThread(target)");
    WaitForSingleObject(ready, 5000);
    CloseHandle(ready);

    /* Phase 1: 4 threads concurrently hammering GetThreadContext(0x10001b & 0x100010) on live running thread */
    {
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx_worker_arg wa[4];
        HANDLE th[4];
        for (int i = 0; i < 4; i++) {
            memset(&wa[i], 0, sizeof(wa[i]));
            wa[i].target = target;
            wa[i].go_ev = go;
            wa[i].flags = (i & 1) ? FLAGS_CW_DBG : FLAGS_CW_FULL;
            wa[i].iters = 1500;
            th[i] = CreateThread(NULL, 0, ctx_hammer_proc, &wa[i], 0, NULL);
            CHECK(th[i] != NULL, "CreateThread(p1 %d)", i);
        }
        SetEvent(go);
        WaitForMultipleObjects(4, th, TRUE, 30000);
        for (int i = 0; i < 4; i++) {
            CloseHandle(th[i]);
            CHECK(wa[i].err_cnt == 0 && wa[i].ok_cnt == wa[i].iters,
                  "Phase 1 worker %d: ok=%ld err=%ld first_err=%lu",
                  i, (long)wa[i].ok_cnt, (long)wa[i].err_cnt, (unsigned long)wa[i].first_err);
        }
        CloseHandle(go);
    }

    /* Phase 2: Concurrent GetThreadContext + ResumeThread + ThreadSuspendCount on running target (user susp == 0) */
    {
        volatile LONG stop = 0;
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx_worker_arg cw[2];
        race_worker_arg rw[2];
        HANDLE th[4];
        for (int i = 0; i < 2; i++) {
            memset(&cw[i], 0, sizeof(cw[i]));
            cw[i].target = target;
            cw[i].go_ev = go;
            cw[i].flags = i ? FLAGS_CW_DBG : FLAGS_CW_FULL;
            cw[i].iters = 1200;
            th[i] = CreateThread(NULL, 0, ctx_hammer_proc, &cw[i], 0, NULL);
        }
        memset(&rw[0], 0, sizeof(rw[0]));
        rw[0].target = target; rw[0].go_ev = go; rw[0].stop_flag = &stop; rw[0].mode = 0; /* ResumeThread == 0 */
        memset(&rw[1], 0, sizeof(rw[1]));
        rw[1].target = target; rw[1].go_ev = go; rw[1].stop_flag = &stop; rw[1].mode = 1; /* ThreadSuspendCount == 0 */
        th[2] = CreateThread(NULL, 0, race_worker_proc, &rw[0], 0, NULL);
        th[3] = CreateThread(NULL, 0, race_worker_proc, &rw[1], 0, NULL);
        SetEvent(go);
        WaitForMultipleObjects(2, th, TRUE, 30000);
        InterlockedExchange(&stop, 1);
        WaitForMultipleObjects(2, th + 2, TRUE, 10000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
        CloseHandle(go);
        for (int i = 0; i < 2; i++) {
            CHECK(cw[i].err_cnt == 0 && cw[i].ok_cnt == cw[i].iters,
                  "Phase 2 ctx worker %d: ok=%ld err=%ld first_err=%lu",
                  i, (long)cw[i].ok_cnt, (long)cw[i].err_cnt, (unsigned long)cw[i].first_err);
        }
        CHECK(rw[0].bad == 0 && rw[0].ops > 0,
              "Phase 2 ResumeThread stole pin or non-zero prev: ops=%ld bad=%ld first_bad=%lu",
              (long)rw[0].ops, (long)rw[0].bad, (unsigned long)rw[0].first_bad);
        CHECK(rw[1].bad == 0 && rw[1].ops > 0,
              "Phase 2 ThreadSuspendCount exposed ctx_pins: ops=%ld bad=%ld first_bad=%lu",
              (long)rw[1].ops, (long)rw[1].bad, (unsigned long)rw[1].first_bad);
    }

    /* Phase 3: Concurrent GetThreadContext + ThreadSuspendCount on 1x-suspended target (always 1) */
    {
        DWORD p = SuspendThread(target);
        CHECK(p == 0, "Phase 3 initial SuspendThread prev=%lu", (unsigned long)p);
        volatile LONG stop = 0;
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx_worker_arg cw[2];
        race_worker_arg rw;
        HANDLE th[3];
        for (int i = 0; i < 2; i++) {
            memset(&cw[i], 0, sizeof(cw[i]));
            cw[i].target = target; cw[i].go_ev = go;
            cw[i].flags = i ? FLAGS_CW_DBG : FLAGS_CW_FULL;
            cw[i].iters = 1000;
            th[i] = CreateThread(NULL, 0, ctx_hammer_proc, &cw[i], 0, NULL);
        }
        memset(&rw, 0, sizeof(rw));
        rw.target = target; rw.go_ev = go; rw.stop_flag = &stop; rw.mode = 2; /* ThreadSuspendCount == 1 */
        th[2] = CreateThread(NULL, 0, race_worker_proc, &rw, 0, NULL);
        SetEvent(go);
        WaitForMultipleObjects(2, th, TRUE, 30000);
        InterlockedExchange(&stop, 1);
        WaitForSingleObject(th[2], 10000);
        for (int i = 0; i < 3; i++) CloseHandle(th[i]);
        CloseHandle(go);
        DWORD r = ResumeThread(target);
        CHECK(r == 1, "Phase 3 final ResumeThread prev=%lu", (unsigned long)r);
        for (int i = 0; i < 2; i++) {
            CHECK(cw[i].err_cnt == 0 && cw[i].ok_cnt == cw[i].iters,
                  "Phase 3 ctx worker %d: ok=%ld err=%ld first_err=%lu",
                  i, (long)cw[i].ok_cnt, (long)cw[i].err_cnt, (unsigned long)cw[i].first_err);
        }
        CHECK(rw.bad == 0 && rw.ops > 0,
              "Phase 3 ThreadSuspendCount on 1x-suspended: ops=%ld bad=%ld first_bad=%lu",
              (long)rw.ops, (long)rw.bad, (unsigned long)rw.first_bad);
    }

    /* Phase 4: Concurrent GetThreadContext + SuspendThread/ResumeThread cycling */
    {
        volatile LONG stop = 0;
        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx_worker_arg cw[2];
        race_worker_arg rw;
        HANDLE th[3];
        for (int i = 0; i < 2; i++) {
            memset(&cw[i], 0, sizeof(cw[i]));
            cw[i].target = target; cw[i].go_ev = go;
            cw[i].flags = i ? FLAGS_CW_DBG : FLAGS_CW_FULL;
            cw[i].iters = 800;
            th[i] = CreateThread(NULL, 0, ctx_hammer_proc, &cw[i], 0, NULL);
        }
        memset(&rw, 0, sizeof(rw));
        rw.target = target; rw.go_ev = go; rw.stop_flag = &stop; rw.mode = 3; /* cycle Suspend/Resume + query */
        th[2] = CreateThread(NULL, 0, race_worker_proc, &rw, 0, NULL);
        SetEvent(go);
        WaitForMultipleObjects(2, th, TRUE, 30000);
        InterlockedExchange(&stop, 1);
        WaitForSingleObject(th[2], 10000);
        for (int i = 0; i < 3; i++) CloseHandle(th[i]);
        CloseHandle(go);
        for (int i = 0; i < 2; i++) {
            CHECK(cw[i].err_cnt == 0 && cw[i].ok_cnt == cw[i].iters,
                  "Phase 4 ctx worker %d: ok=%ld err=%ld first_err=%lu",
                  i, (long)cw[i].ok_cnt, (long)cw[i].err_cnt, (unsigned long)cw[i].first_err);
        }
        CHECK(rw.bad == 0 && rw.ops > 0,
              "Phase 4 Suspend/Resume cycle race: ops=%ld bad=%ld first_bad=0x%lx",
              (long)rw.ops, (long)rw.bad, (unsigned long)rw.first_bad);
    }

    /* Phase 5: Thread suspended 127 times (user max) -> GetThreadContext (single & concurrent) must succeed */
    {
        for (DWORD i = 0; i < 127; i++) {
            DWORD prev = SuspendThread(target);
            CHECK(prev == i, "Phase 5 SuspendThread #%lu prev=%lu", (unsigned long)i, (unsigned long)prev);
        }
        SetLastError(0);
        DWORD over = SuspendThread(target);
        DWORD over_err = GetLastError();
        CHECK(over == (DWORD)-1 && over_err == 156 /* ERROR_SIGNAL_REFUSED */,
              "Phase 5 128th SuspendThread over=%lu err=%lu", (unsigned long)over, (unsigned long)over_err);

        LONG st = 0;
        ULONG sc = query_susp_count(target, &st);
        CHECK(st == 0 && sc == 127, "Phase 5 ThreadSuspendCount st=0x%lx sc=%lu", (unsigned long)st, (unsigned long)sc);

        HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
        ctx_worker_arg cw[2];
        HANDLE th[2];
        for (int i = 0; i < 2; i++) {
            memset(&cw[i], 0, sizeof(cw[i]));
            cw[i].target = target; cw[i].go_ev = go;
            cw[i].flags = i ? FLAGS_CW_DBG : FLAGS_CW_FULL;
            cw[i].iters = 200;
            th[i] = CreateThread(NULL, 0, ctx_hammer_proc, &cw[i], 0, NULL);
        }
        SetEvent(go);
        WaitForMultipleObjects(2, th, TRUE, 15000);
        for (int i = 0; i < 2; i++) {
            CloseHandle(th[i]);
            CHECK(cw[i].err_cnt == 0 && cw[i].ok_cnt == cw[i].iters,
                  "Phase 5 (127-susp) ctx worker %d: ok=%ld err=%ld first_err=%lu",
                  i, (long)cw[i].ok_cnt, (long)cw[i].err_cnt, (unsigned long)cw[i].first_err);
        }
        CloseHandle(go);

        for (DWORD i = 127; i > 0; i--) {
            DWORD prev = ResumeThread(target);
            CHECK(prev == i, "Phase 5 ResumeThread #%lu prev=%lu", (unsigned long)i, (unsigned long)prev);
        }
        LONG t0 = InterlockedCompareExchange(&g_target_ticks, 0, 0);
        Sleep(20);
        LONG t1 = InterlockedCompareExchange(&g_target_ticks, 0, 0);
        CHECK(t1 > t0, "Phase 5 target thread did not resume after 127 resumes (%ld -> %ld)", (long)t0, (long)t1);
    }

#ifdef _WIN64
    /* Phase 6: x64 XMM6-15 callee-saved preservation */
    CHECK(check_xmm6_15_preserved(target), "Phase 6 x64 XMM6-15 clobbered");
#endif

    /* Phase 7 (SIB-CTX-06): MiniDumpWriteDump on process containing a 127x-suspended thread must include that thread and preserve count=127 */
    {
        HMODULE dbghelp = LoadLibraryA("dbghelp.dll");
        if (dbghelp) {
            typedef BOOL (WINAPI *mdwd_t)(HANDLE, DWORD, HANDLE, ULONG, void *, void *, void *);
            mdwd_t pMiniDumpWriteDump = (mdwd_t)GetProcAddress(dbghelp, "MiniDumpWriteDump");
            if (pMiniDumpWriteDump) {
                DWORD target_tid = GetThreadId(target);
                for (DWORD i = 0; i < 127; i++) {
                    DWORD prev = SuspendThread(target);
                    CHECK(prev == i, "Phase 7 SuspendThread #%lu prev=%lu", (unsigned long)i, (unsigned long)prev);
                }
                char tmpdir[MAX_PATH], dmp_path[MAX_PATH];
                GetTempPathA(sizeof(tmpdir), tmpdir);
                snprintf(dmp_path, sizeof(dmp_path), "%s\\cw_ctxpin_%lu.dmp", tmpdir, (unsigned long)GetCurrentProcessId());
                HANDLE hf = CreateFileA(dmp_path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
                CHECK(hf != INVALID_HANDLE_VALUE, "Phase 7 CreateFileA dmp err=%lu", (unsigned long)GetLastError());
                if (hf != INVALID_HANDLE_VALUE) {
                    BOOL ok = pMiniDumpWriteDump(GetCurrentProcess(), GetCurrentProcessId(), hf, 0 /* MiniDumpNormal */, NULL, NULL, NULL);
                    CHECK(ok, "Phase 7 MiniDumpWriteDump failed err=%lu", (unsigned long)GetLastError());
                    DWORD sz = GetFileSize(hf, NULL);
                    CHECK(sz > 64, "Phase 7 dmp too small: %lu", (unsigned long)sz);
                    if (ok && sz > 64) {
                        uint8_t *buf = (uint8_t *)malloc(sz);
                        SetFilePointer(hf, 0, NULL, FILE_BEGIN);
                        DWORD rd = 0;
                        if (buf && ReadFile(hf, buf, sz, &rd, NULL) && rd == sz) {
                            /* Parse MINIDUMP_HEADER -> StreamDirectory -> ThreadListStream (type 3) */
                            uint32_t nstreams = *(uint32_t *)(buf + 8);
                            uint32_t dir_rva = *(uint32_t *)(buf + 12);
                            int found_target = 0;
                            for (uint32_t s = 0; s < nstreams && dir_rva + (s + 1) * 12u <= sz; s++) {
                                uint32_t stype = *(uint32_t *)(buf + dir_rva + s * 12u);
                                uint32_t srva = *(uint32_t *)(buf + dir_rva + s * 12u + 8u);
                                if (stype == 3 /* ThreadListStream */ && srva + 4u <= sz) {
                                    uint32_t nt = *(uint32_t *)(buf + srva);
                                    for (uint32_t ti = 0; ti < nt && srva + 4u + (ti + 1) * 48u <= sz; ti++) {
                                        uint32_t tid = *(uint32_t *)(buf + srva + 4u + ti * 48u);
                                        if (tid == target_tid) found_target = 1;
                                    }
                                }
                            }
                            CHECK(found_target, "Phase 7 127x-suspended thread %lu missing from MiniDumpWriteDump", (unsigned long)target_tid);
                        }
                        free(buf);
                    }
                    CloseHandle(hf);
                    DeleteFileA(dmp_path);
                }
                LONG st = 0;
                ULONG sc = query_susp_count(target, &st);
                CHECK(st == 0 && sc == 127, "Phase 7 post-minidump suspend count=%lu (expected 127)", (unsigned long)sc);
                for (DWORD i = 127; i > 0; i--) {
                    DWORD prev = ResumeThread(target);
                    CHECK(prev == i, "Phase 7 ResumeThread #%lu prev=%lu", (unsigned long)i, (unsigned long)prev);
                }
            }
            FreeLibrary(dbghelp);
        }
    }

    /* Phase 8 (SIB-CTX-09): ReadThreadProfilingData reports Suspended bit 5 on CREATE_SUSPENDED thread */
    {
        typedef DWORD (WINAPI *etp_t)(HANDLE, DWORD, DWORD64, HANDLE *);
        typedef DWORD (WINAPI *rtp_t)(HANDLE, DWORD, void *);
        typedef DWORD (WINAPI *dtp_t)(HANDLE);
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        etp_t pEnable = (etp_t)GetProcAddress(k32, "EnableThreadProfiling");
        rtp_t pRead = (rtp_t)GetProcAddress(k32, "ReadThreadProfilingData");
        dtp_t pDisable = (dtp_t)GetProcAddress(k32, "DisableThreadProfiling");
        if (pEnable && pRead && pDisable) {
            HANDLE cs = CreateThread(NULL, 0, busy_target_proc, NULL, CREATE_SUSPENDED, NULL);
            CHECK(cs != NULL, "Phase 8 CREATE_SUSPENDED thread");
            if (cs) {
                HANDLE ph = NULL;
                if (pEnable(cs, 0, 0, &ph) == ERROR_SUCCESS && ph) {
                    struct {
                        DWORD Size;
                        DWORD Flags;
                        DWORD64 HardwareCounters;
                        DWORD64 PerformanceFrequency;
                        DWORD64 CycleTime;
                        DWORD64 ContextSwitches;
                        DWORD64 WaitReasonBitMap;
                    } pd;
                    memset(&pd, 0, sizeof(pd));
                    pd.Size = sizeof(pd);
                    DWORD rc = pRead(ph, 1 /* READ_THREAD_PROFILING_FLAG_DISPATCHING */, &pd);
                    CHECK(rc == ERROR_SUCCESS, "Phase 8 ReadThreadProfilingData rc=%lu", (unsigned long)rc);
                    /* WaitReasonBitMap bit 5 = Suspended; note bit 5 only set when prof_switches_split succeeds */
                    if (rc == ERROR_SUCCESS && (pd.WaitReasonBitMap != 0 || pd.ContextSwitches != 0)) {
                        CHECK((pd.WaitReasonBitMap & (1ULL << 5)) != 0,
                              "Phase 8 CREATE_SUSPENDED missing Suspended bit (mask=0x%llx)",
                              (unsigned long long)pd.WaitReasonBitMap);
                    }
                    pDisable(ph);
                }
                CHECK(TerminateThread(cs, 0), "Phase 8 TerminateThread(cs)");
                WaitForSingleObject(cs, 5000);
                CloseHandle(cs);
            }
        }
    }

    /* Phase 9 (SIB-CTX-01): TerminateThread on a running thread suspended 127 times must succeed cleanly */
    {
        HANDLE r2 = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE t2 = CreateThread(NULL, 0, busy_target_proc, r2, 0, NULL);
        CHECK(t2 != NULL, "Phase 9 CreateThread");
        if (t2) {
            WaitForSingleObject(r2, 5000);
            for (DWORD i = 0; i < 127; i++) {
                DWORD prev = SuspendThread(t2);
                CHECK(prev == i, "Phase 9 SuspendThread #%lu prev=%lu", (unsigned long)i, (unsigned long)prev);
            }
            CHECK(TerminateThread(t2, 0x42), "Phase 9 TerminateThread at 127 suspends failed err=%lu", (unsigned long)GetLastError());
            CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "Phase 9 terminated thread wait failed");
            DWORD ec = 0;
            CHECK(GetExitCodeThread(t2, &ec) && ec == 0x42, "Phase 9 exit code=0x%lx", (unsigned long)ec);
            CloseHandle(t2);
        }
        CloseHandle(r2);
    }

    /* Phase 10 (SIB-CTX-05): PssCaptureSnapshot(PSS_CAPTURE_THREADS) never exposes transient ctx_pins */
    {
        typedef DWORD (WINAPI *pss_cap_t)(HANDLE, DWORD, DWORD, void **);
        typedef DWORD (WINAPI *pss_free_t)(HANDLE, void *);
        typedef DWORD (WINAPI *pss_mk_t)(const void *, void **);
        typedef DWORD (WINAPI *pss_fm_t)(void *);
        typedef DWORD (WINAPI *pss_walk_t)(void *, DWORD, void *, void *, DWORD);
        HMODULE k32 = GetModuleHandleA("kernel32.dll");
        pss_cap_t pCap = (pss_cap_t)GetProcAddress(k32, "PssCaptureSnapshot");
        pss_free_t pFree = (pss_free_t)GetProcAddress(k32, "PssFreeSnapshot");
        pss_mk_t pMk = (pss_mk_t)GetProcAddress(k32, "PssWalkMarkerCreate");
        pss_fm_t pFm = (pss_fm_t)GetProcAddress(k32, "PssWalkMarkerFree");
        pss_walk_t pWalk = (pss_walk_t)GetProcAddress(k32, "PssWalkSnapshot");
        if (pCap && pFree && pMk && pFm && pWalk) {
            DWORD target_tid = GetThreadId(target);
            HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
            ctx_worker_arg cw[2];
            HANDLE th[2];
            for (int i = 0; i < 2; i++) {
                memset(&cw[i], 0, sizeof(cw[i]));
                cw[i].target = target; cw[i].go_ev = go;
                cw[i].flags = i ? FLAGS_CW_DBG : FLAGS_CW_FULL;
                cw[i].iters = 400;
                th[i] = CreateThread(NULL, 0, ctx_hammer_proc, &cw[i], 0, NULL);
            }
            SetEvent(go);
            int pss_checks = 0, pss_bad = 0;
            for (int iter = 0; iter < 40; iter++) {
                void *snap = NULL, *wm = NULL;
                if (pCap(GetCurrentProcess(), 0x00000080 /* PSS_CAPTURE_THREADS */, 0, &snap) == ERROR_SUCCESS && snap) {
                    if (pMk(NULL, &wm) == ERROR_SUCCESS && wm) {
                        /* PSS_THREAD_ENTRY: ExitStatus(0), TebBaseAddress, ProcessId, ThreadId, AffinityMask,
                         * Priority, BasePriority, LastSyscallFirstArgument, LastSyscallNumber, CreateTime,
                         * ExitTime, KernelTime, UserTime, Win32StartAddress, CaptureTime, Flags, SuspendCount */
                        struct pss_th_ent {
                            DWORD ExitStatus;
                            void *TebBaseAddress;
                            DWORD ProcessId;
                            DWORD ThreadId;
                            ULONG_PTR AffinityMask;
                            int Priority;
                            int BasePriority;
                            void *LastSyscallFirstArgument;
                            WORD LastSyscallNumber;
                            FILETIME CreateTime;
                            FILETIME ExitTime;
                            FILETIME KernelTime;
                            FILETIME UserTime;
                            void *Win32StartAddress;
                            FILETIME CaptureTime;
                            DWORD Flags;
                            WORD SuspendCount;
                            WORD SizeOfContextRecord;
                            void *ContextRecord;
                        } ent;
                        memset(&ent, 0, sizeof(ent));
                        while (pWalk(snap, 3 /* PSS_WALK_THREADS */, wm, &ent, sizeof(ent)) == ERROR_SUCCESS) {
                            if (ent.ThreadId == target_tid) {
                                pss_checks++;
                                if (ent.SuspendCount != 0) pss_bad++;
                            }
                            memset(&ent, 0, sizeof(ent));
                        }
                        pFm(wm);
                    }
                    pFree(GetCurrentProcess(), snap);
                }
            }
            WaitForMultipleObjects(2, th, TRUE, 15000);
            for (int i = 0; i < 2; i++) {
                CloseHandle(th[i]);
                CHECK(cw[i].err_cnt == 0 && cw[i].ok_cnt == cw[i].iters,
                      "Phase 10 ctx worker %d: ok=%ld err=%ld first_err=%lu",
                      i, (long)cw[i].ok_cnt, (long)cw[i].err_cnt, (unsigned long)cw[i].first_err);
            }
            CloseHandle(go);
            CHECK(pss_checks > 0 && pss_bad == 0, "Phase 10 PssCaptureSnapshot checks=%d bad=%d", pss_checks, pss_bad);
        }
    }

    InterlockedExchange(&g_stop_target, 1);
    CHECK(WaitForSingleObject(target, 5000) == WAIT_OBJECT_0, "target thread join");
    CloseHandle(target);

    if (g_fail) {
        fprintf(stderr, "TEST_COD_CW_CTXPIN_1440 FAILED (%ld errors)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_COD_CW_CTXPIN_1440 OK\n");
    return 0;
}
