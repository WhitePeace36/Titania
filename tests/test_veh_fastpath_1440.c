/* Wave 1440: Aion 2 SEH/VEH hot-path fastpath regression & latency benchmark.
 *
 * Verifies:
 *  1. INT3 -> VEH (EXCEPTION_CONTINUE_EXECUTION) with RIP/EIP advance, GP register edit,
 *     and both main-image (.text) and dynamic VirtualAlloc code paths.
 *  2. AVX YMM upper-half preservation across INT3->VEH (CONTEXT_XSTATE) AND plain-CONTEXT
 *     NtContinue (without CONTEXT_XSTATE, verifying lazy tt_xstate_raise_ymmh).
 *  3. NtContinue directly out of VEH (verifies veh_calls.unwind & clean handler removal).
 *  4. Nested INT3 inside VEH.
 *  5. VEH self-removal (+ double-remove == 0) and peer-removal skipping next sibling.
 *  6. VCH dispatch & PEB.CrossProcessFlags (USING_VEH / USING_VCH) cleanup.
 *  7. Concurrent 8-thread INT3 storm + Add/RemoveVectoredExceptionHandler churn (0 UAF/leaks).
 *  8. Single-thread and 8-thread INT3->VEH latency benchmark (us/exception).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

#ifdef _WIN64
#define PEB_CPF_OFF 0x050u
#define CTX_IP(c)   ((c)->Rip)
#define CTX_AX(c)   ((c)->Rax)
#define CTX_XSTATE_BIT (CONTEXT_AMD64 | 0x40u)
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%gs:0x60, %0" : "=r"(p)); return p; }
#else
#define PEB_CPF_OFF 0x028u
#define CTX_IP(c)   ((c)->Eip)
#define CTX_AX(c)   ((c)->Eax)
#define CTX_XSTATE_BIT (CONTEXT_i386 | 0x40u)
static inline BYTE *get_peb(void) { BYTE *p; __asm__ volatile("mov %%fs:0x30, %0" : "=r"(p)); return p; }
#endif
#define CPF_USING_VEH 0x4u
#define CPF_USING_VCH 0x8u
static inline uint32_t peb_cpf(void) { return *(const volatile uint32_t *)(get_peb() + PEB_CPF_OFF); }

typedef LONG (NTAPI *pNtContinue_t)(CONTEXT *, BOOLEAN);
static pNtContinue_t pNtContinue;

/* ---- Helpers emitting INT3 inside main image .text (tests modtab fast-hit cache) ---- */
static __attribute__((noinline)) uintptr_t trigger_int3_text(void)
{
    uintptr_t res = 0x1111u;
#ifdef _WIN64
    __asm__ volatile(
        "mov %1, %%rax\n\t"
        "int3\n\t"
        "mov %%rax, %0\n\t"
        : "=r"(res)
        : "r"(res)
        : "rax", "memory"
    );
#else
    __asm__ volatile(
        "mov %1, %%eax\n\t"
        "int3\n\t"
        "mov %%eax, %0\n\t"
        : "=r"(res)
        : "r"(res)
        : "eax", "memory"
    );
#endif
    return res;
}

static __attribute__((noinline)) void trigger_int3_plain(void)
{
    __asm__ volatile("int3" ::: "memory");
}

/* ---- 1. Basic INT3 + GP edit + VCH ---- */
static volatile LONG g_basic_veh = 0;
static volatile LONG g_basic_vch = 0;
static LONG CALLBACK basic_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_basic_veh);
    CTX_AX(ep->ContextRecord) = 0x4242u;
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK basic_vch(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == STATUS_BREAKPOINT)
        InterlockedIncrement(&g_basic_vch);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 2. AVX YMM preservation (CONTEXT_XSTATE + plain CONTEXT NtContinue) ---- */
#ifdef _WIN64
static __attribute__((noinline)) void ymm_load2(const uint8_t *buf32)
{
    /* vmovdqu (%rcx), %ymm2 */
    __asm__ volatile(".byte 0xc5, 0xfe, 0x6f, 0x11" : : "c"(buf32) : "memory");
}
static __attribute__((noinline)) void ymm_store2(uint8_t *buf32)
{
    /* vmovdqu %ymm2, (%rcx) */
    __asm__ volatile(".byte 0xc5, 0xfe, 0x7f, 0x11" : : "c"(buf32) : "memory");
}
static __attribute__((noinline)) void ymm_zero_upper(void)
{
    /* vzeroupper */
    __asm__ volatile(".byte 0xc5, 0xf8, 0x77" ::: "memory");
}
static volatile LONG g_ymm_veh_hits = 0;
static LONG CALLBACK ymm_int3_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_ymm_veh_hits);
    ep->ContextRecord->Rip += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static uint8_t g_ymm_plain_in[32];
static volatile LONG g_ymm_plain_hits = 0;
static LONG CALLBACK ymm_plain_ntcont_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_ymm_plain_hits);
    CONTEXT c = *ep->ContextRecord;
    c.ContextFlags &= ~0x40u; /* strip CONTEXT_XSTATE: NtContinue must preserve caller's live YMMH */
    c.Rip += 1;
    ymm_load2(g_ymm_plain_in);
    pNtContinue(&c, FALSE);
    return EXCEPTION_CONTINUE_SEARCH;
}
static void test_avx_ymm(void)
{
    if (!IsProcessorFeaturePresent(39 /* PF_AVX_INSTRUCTIONS_AVAILABLE */)) return;

    uint8_t in[32], out[32];
    for (int i = 0; i < 32; i++) in[i] = (uint8_t)(0xA0 + i);
    memset(out, 0, sizeof out);

    /* 2a. INT3 -> VEH -> NtContinue (with CONTEXT_XSTATE) preserves YMM2 upper half */
    PVOID h = AddVectoredExceptionHandler(1, ymm_int3_veh);
    CHECK(h != NULL, "AddVEH ymm_int3_veh");
    g_ymm_veh_hits = 0;
    ymm_load2(in);
    __asm__ volatile("int3" ::: "memory");
    ymm_store2(out);
    ymm_zero_upper();
    RemoveVectoredExceptionHandler(h);
    CHECK(g_ymm_veh_hits == 1, "ymm INT3 hits=%ld", g_ymm_veh_hits);
    CHECK(memcmp(in, out, 32) == 0, "YMM2 corrupted across INT3->VEH->NtContinue (hi0=0x%02x want 0x%02x)",
          out[16], in[16]);

    /* 2b. Plain CONTEXT NtContinue (NO CONTEXT_XSTATE) preserves caller live YMM2 upper half */
    if (pNtContinue) {
        for (int i = 0; i < 32; i++) g_ymm_plain_in[i] = (uint8_t)(0x50 + i);
        memset(out, 0, sizeof out);
        g_ymm_plain_hits = 0;
        PVOID hp = AddVectoredExceptionHandler(1, ymm_plain_ntcont_veh);
        CHECK(hp != NULL, "AddVEH ymm_plain_ntcont_veh");
        __asm__ volatile("int3" ::: "memory");
        ymm_store2(out);
        ymm_zero_upper();
        RemoveVectoredExceptionHandler(hp);
        CHECK(g_ymm_plain_hits == 1, "plain NtContinue hits=%ld", g_ymm_plain_hits);
        CHECK(memcmp(g_ymm_plain_in + 16, out + 16, 16) == 0,
              "YMM2 upper half lost across plain-CONTEXT NtContinue (hi0=0x%02x want 0x%02x)",
              out[16], g_ymm_plain_in[16]);
    }
}
#endif

/* ---- 3. NtContinue directly out of VEH ---- */
static volatile LONG g_cont_hits = 0;
static LONG CALLBACK ntcont_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_cont_hits);
    CONTEXT c = *ep->ContextRecord;
    c.ContextFlags &= ~0x40u;
    CTX_AX(&c) = 0x7777u;
    CTX_IP(&c) += 1;
    pNtContinue(&c, FALSE);
    return EXCEPTION_CONTINUE_SEARCH;
}

/* ---- 4. Nested INT3 inside VEH ---- */
static volatile LONG g_nest_depth = 0;
static volatile LONG g_nest_max = 0;
static volatile LONG g_nest_total = 0;
static LONG CALLBACK nested_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    LONG d = InterlockedIncrement(&g_nest_depth);
    if (d > g_nest_max) g_nest_max = d;
    InterlockedIncrement(&g_nest_total);
    if (d == 1)
        trigger_int3_plain();
    InterlockedDecrement(&g_nest_depth);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ---- 5. Self-remove + double-remove + peer-remove ---- */
static PVOID volatile g_self_h = NULL;
static volatile LONG g_self_r1 = -1, g_self_r2 = -1, g_self_hits = 0;
static LONG CALLBACK self_rm_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_self_hits);
    g_self_r1 = (LONG)RemoveVectoredExceptionHandler(g_self_h);
    g_self_r2 = (LONG)RemoveVectoredExceptionHandler(g_self_h);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static PVOID volatile g_peer_h1 = NULL;
static volatile LONG g_peer_h0 = 0, g_peer_h1_hits = 0, g_peer_h2 = 0, g_peer_rm = -1;
static LONG CALLBACK peer_h0(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_peer_h0);
    g_peer_rm = (LONG)RemoveVectoredExceptionHandler(g_peer_h1);
    return EXCEPTION_CONTINUE_SEARCH;
}
static LONG CALLBACK peer_h1(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_peer_h1_hits);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK peer_h2(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_peer_h2);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

/* ---- 7 & 8. Concurrent 8-thread INT3 storm + churn + benchmark ---- */
enum { NTHREADS = 8, STORM_ITERS = 4000, BENCH_1T_ITERS = 10000, BENCH_8T_ITERS = 5000 };
static volatile LONG g_storm_hits = 0;
static volatile LONG g_churn_stop = 0;
static HANDLE g_start_ev = NULL;

static LONG CALLBACK fast_int3_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK storm_int3_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != STATUS_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&g_storm_hits);
    CTX_IP(ep->ContextRecord) += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG CALLBACK noop_veh(EXCEPTION_POINTERS *ep)
{
    (void)ep;
    return EXCEPTION_CONTINUE_SEARCH;
}

static DWORD WINAPI storm_worker(LPVOID arg)
{
    int iters = (int)(intptr_t)arg;
    WaitForSingleObject(g_start_ev, 10000);
    for (int i = 0; i < iters; i++)
        trigger_int3_plain();
    return 0;
}
static DWORD WINAPI churn_worker(LPVOID arg)
{
    (void)arg;
    WaitForSingleObject(g_start_ev, 10000);
    ULONG n = 0;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        PVOID h = AddVectoredExceptionHandler(n++ & 1u, noop_veh);
        if (h) RemoveVectoredExceptionHandler(h);
    }
    return 0;
}

int main(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pNtContinue = ntdll ? (pNtContinue_t)(void *)GetProcAddress(ntdll, "NtContinue") : NULL;
    CHECK(pNtContinue != NULL, "GetProcAddress(NtContinue)");

    /* 1. Basic INT3 (.text + VirtualAlloc JIT page) + GP edit + VCH */
    {
        PVOID vh = AddVectoredExceptionHandler(1, basic_veh);
        PVOID vc = AddVectoredContinueHandler(1, basic_vch);
        CHECK(vh != NULL && vc != NULL, "AddVEH/AddVCH");
        CHECK((peb_cpf() & CPF_USING_VEH) != 0, "USING_VEH not set");
        CHECK((peb_cpf() & CPF_USING_VCH) != 0, "USING_VCH not set");

        uintptr_t v = trigger_int3_text();
        CHECK(v == 0x4242u, "basic INT3 GP edit got 0x%Ix want 0x4242", v);
        CHECK(g_basic_veh == 1 && g_basic_vch == 1, "basic veh=%ld vch=%ld", g_basic_veh, g_basic_vch);

        /* Dynamic VirtualAlloc page (not in any PE module range) */
        BYTE *jit = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
        CHECK(jit != NULL, "VirtualAlloc JIT");
        if (jit) {
            jit[0] = 0xCC; /* int3 */
            jit[1] = 0xC3; /* ret */
            ((void (*)(void))jit)();
            VirtualFree(jit, 0, MEM_RELEASE);
            CHECK(g_basic_veh == 2 && g_basic_vch == 2, "jit veh=%ld vch=%ld", g_basic_veh, g_basic_vch);
        }

        CHECK(RemoveVectoredContinueHandler(vc) != 0, "RemoveVCH");
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "RemoveVEH");
        CHECK((peb_cpf() & (CPF_USING_VEH | CPF_USING_VCH)) == 0, "CPF leaked: 0x%x", peb_cpf());
    }

#ifdef _WIN64
    /* 2. AVX YMM preservation */
    test_avx_ymm();
#endif

    /* 3. NtContinue directly out of VEH */
    if (pNtContinue) {
        g_cont_hits = 0;
        PVOID vh = AddVectoredExceptionHandler(1, ntcont_veh);
        CHECK(vh != NULL, "AddVEH ntcont_veh");
        uintptr_t v = trigger_int3_text();
        CHECK(v == 0x7777u, "ntcont_veh got 0x%Ix want 0x7777", v);
        CHECK(g_cont_hits == 1, "ntcont_veh hits=%ld", g_cont_hits);
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "RemoveVEH after NtContinue");
        CHECK(RemoveVectoredExceptionHandler(vh) == 0, "double RemoveVEH after NtContinue");
        CHECK((peb_cpf() & CPF_USING_VEH) == 0, "USING_VEH leaked after NtContinue (0x%x)", peb_cpf());
    }

    /* 4. Nested INT3 inside VEH */
    {
        g_nest_depth = g_nest_max = g_nest_total = 0;
        PVOID vh = AddVectoredExceptionHandler(1, nested_veh);
        CHECK(vh != NULL, "AddVEH nested_veh");
        trigger_int3_plain();
        CHECK(g_nest_depth == 0 && g_nest_max == 2 && g_nest_total == 2,
              "nested INT3 depth=%ld max=%ld total=%ld", g_nest_depth, g_nest_max, g_nest_total);
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "RemoveVEH nested_veh");
    }

    /* 5. Self-remove + double-remove + peer-remove */
    {
        g_self_hits = 0; g_self_r1 = g_self_r2 = -1;
        g_self_h = AddVectoredExceptionHandler(1, self_rm_veh);
        CHECK(g_self_h != NULL, "AddVEH self_rm_veh");
        trigger_int3_plain();
        CHECK(g_self_hits == 1 && g_self_r1 != 0 && g_self_r2 == 0,
              "self_rm hits=%ld r1=%ld r2=%ld", g_self_hits, g_self_r1, g_self_r2);
        CHECK(RemoveVectoredExceptionHandler(g_self_h) == 0, "post-self-remove");
        CHECK((peb_cpf() & CPF_USING_VEH) == 0, "USING_VEH leaked after self-remove");

        g_peer_h0 = g_peer_h1_hits = g_peer_h2 = 0; g_peer_rm = -1;
        PVOID p0 = AddVectoredExceptionHandler(0, peer_h0);
        g_peer_h1 = AddVectoredExceptionHandler(0, peer_h1);
        PVOID p2 = AddVectoredExceptionHandler(0, peer_h2);
        CHECK(p0 && g_peer_h1 && p2, "AddVEH peer");
        trigger_int3_plain();
        CHECK(g_peer_h0 == 1 && g_peer_rm != 0 && g_peer_h1_hits == 0 && g_peer_h2 == 1,
              "peer h0=%ld rm=%ld h1=%ld h2=%ld", g_peer_h0, g_peer_rm, g_peer_h1_hits, g_peer_h2);
        CHECK(RemoveVectoredExceptionHandler(p0) != 0, "RemoveVEH p0");
        CHECK(RemoveVectoredExceptionHandler(p2) != 0, "RemoveVEH p2");
        CHECK((peb_cpf() & CPF_USING_VEH) == 0, "USING_VEH leaked after peer-remove");
    }

    /* 7. Concurrent 8-thread INT3 storm + Add/Remove VEH churn (exercises i >= 1 veh_snap_gen path) */
    {
        g_storm_hits = 0;
        g_churn_stop = 0;
        g_start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        PVOID vh_head = AddVectoredExceptionHandler(1, noop_veh);
        PVOID vh = AddVectoredExceptionHandler(0, storm_int3_veh);
        CHECK(vh_head != NULL && vh != NULL && g_start_ev != NULL, "storm setup");
        HANDLE workers[NTHREADS], churn;
        for (int i = 0; i < NTHREADS; i++)
            workers[i] = CreateThread(NULL, 0, storm_worker, (LPVOID)(intptr_t)STORM_ITERS, 0, NULL);
        churn = CreateThread(NULL, 0, churn_worker, NULL, 0, NULL);
        SetEvent(g_start_ev);
        WaitForMultipleObjects(NTHREADS, workers, TRUE, 60000);
        InterlockedExchange(&g_churn_stop, 1);
        if (churn) { WaitForSingleObject(churn, 10000); CloseHandle(churn); }
        for (int i = 0; i < NTHREADS; i++) if (workers[i]) CloseHandle(workers[i]);
        CloseHandle(g_start_ev);
        CHECK(RemoveVectoredExceptionHandler(vh_head) != 0, "RemoveVEH storm head");
        CHECK(RemoveVectoredExceptionHandler(vh) != 0, "RemoveVEH storm");
        CHECK((peb_cpf() & CPF_USING_VEH) == 0, "USING_VEH leaked after storm (0x%x)", peb_cpf());
        CHECK(g_storm_hits == NTHREADS * STORM_ITERS, "storm hits=%ld want %d",
              g_storm_hits, NTHREADS * STORM_ITERS);
    }

    /* 8. Benchmark: 1-thread and 8-thread INT3 -> VEH -> EXCEPTION_CONTINUE_EXECUTION latency */
    {
        LARGE_INTEGER freq, t0, t1;
        QueryPerformanceFrequency(&freq);
        PVOID vh = AddVectoredExceptionHandler(1, fast_int3_veh);
        CHECK(vh != NULL, "bench AddVEH");

        /* Warm up */
        for (int i = 0; i < 200; i++) trigger_int3_plain();

        /* 1-thread */
        QueryPerformanceCounter(&t0);
        for (int i = 0; i < BENCH_1T_ITERS; i++) trigger_int3_plain();
        QueryPerformanceCounter(&t1);
        double us_1t = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)freq.QuadPart;
        printf("BENCH 1T: %d INT3 in %.2f ms = %.3f us/exc (%.0f exc/s)\n",
               BENCH_1T_ITERS, us_1t / 1000.0, us_1t / BENCH_1T_ITERS,
               (double)BENCH_1T_ITERS * 1e6 / us_1t);

        /* 8-thread concurrent */
        g_start_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE workers[NTHREADS];
        for (int i = 0; i < NTHREADS; i++)
            workers[i] = CreateThread(NULL, 0, storm_worker, (LPVOID)(intptr_t)BENCH_8T_ITERS, 0, NULL);
        Sleep(10);
        QueryPerformanceCounter(&t0);
        SetEvent(g_start_ev);
        WaitForMultipleObjects(NTHREADS, workers, TRUE, 60000);
        QueryPerformanceCounter(&t1);
        for (int i = 0; i < NTHREADS; i++) if (workers[i]) CloseHandle(workers[i]);
        CloseHandle(g_start_ev);
        double us_8t = (double)(t1.QuadPart - t0.QuadPart) * 1e6 / (double)freq.QuadPart;
        int total_8t = NTHREADS * BENCH_8T_ITERS;
        printf("BENCH 8T: %d INT3 (%dx%d) in %.2f ms = %.3f us/exc wall (%.3f us/exc/thread, %.0f exc/s)\n",
               total_8t, NTHREADS, BENCH_8T_ITERS, us_8t / 1000.0,
               us_8t / total_8t, us_8t / BENCH_8T_ITERS,
               (double)total_8t * 1e6 / us_8t);

        RemoveVectoredExceptionHandler(vh);
    }

    if (g_fail) {
        printf("TEST_VEH_FASTPATH_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_VEH_FASTPATH_1440 OK\n");
    return 0;
}
