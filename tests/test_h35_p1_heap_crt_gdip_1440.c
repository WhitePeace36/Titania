/*
 * Regression test for Bug Hunt 34 + 35 P1/P2 Heap, CRT, C99 math & GDI+ batch:
 *  - H35-CONT-02: g_heap_user_info_bloom gate (LFH fast path + exact Rtl*UserInfoHeap parity)
 *  - H35-CONT-12: xheap read-mostly fast-path cache line isolation (HeapLock/offlock/LFH stress)
 *  - H35-CONT-03: msvcrt crt_locks[64] wake-1 + tt_blocked_futex SuspendThread relay
 *  - H34-PERF-14: crt_c99 inline/0-spill fminl/fmaxl/fdim{f,l}/sqrtl/floorl/ceill/truncl/ilogb{,f,l}/scalb{,l}n{,f,l}/ldexpl
 *  - H34-PERF-08: gdiplus sharded live object table + lock-free seqlock cache + 0-spill Gdip* APIs
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <math.h>
#include <limits.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

static uint64_t f64_bits(double v) { uint64_t u; memcpy(&u, &v, 8); return u; }
static uint32_t f32_bits(float v)  { uint32_t u; memcpy(&u, &v, 4); return u; }
static double   bits_f64(uint64_t u) { double v; memcpy(&v, &u, 8); return v; }
static float    bits_f32(uint32_t u) { float v; memcpy(&v, &u, 4); return v; }

/* ================================================================== 1. Heap (H35-CONT-02 + H35-CONT-12) */
typedef BOOLEAN (WINAPI *fn_RtlGetUserInfoHeap)(HANDLE, ULONG, PVOID, PVOID *, PULONG);
typedef BOOLEAN (WINAPI *fn_RtlSetUserValueHeap)(HANDLE, ULONG, PVOID, PVOID);
typedef BOOLEAN (WINAPI *fn_RtlSetUserFlagsHeap)(HANDLE, ULONG, PVOID, ULONG, ULONG);
typedef BOOLEAN (WINAPI *fn_RtlLockHeap)(HANDLE);
typedef BOOLEAN (WINAPI *fn_RtlUnlockHeap)(HANDLE);

static volatile LONG g_heap_stop = 0;
static volatile LONG g_heap_errs = 0;

static DWORD WINAPI heap_lfh_worker(LPVOID arg)
{
    HANDLE h = (HANDLE)arg;
    for (int iter = 0; iter < 4000 && !g_heap_stop; iter++) {
        void *a = HeapAlloc(h, 0, (SIZE_T)(16 + (iter & 255)));
        void *b = HeapAlloc(h, HEAP_ZERO_MEMORY, (SIZE_T)(32 + ((iter * 7) & 511)));
        if (!a || !b) { InterlockedIncrement(&g_heap_errs); break; }
        ((unsigned char *)a)[0] = (unsigned char)iter;
        void *a2 = HeapReAlloc(h, 0, a, (SIZE_T)(24 + ((iter * 3) & 255)));
        if (!a2 || ((unsigned char *)a2)[0] != (unsigned char)iter) {
            InterlockedIncrement(&g_heap_errs);
            if (a2) HeapFree(h, 0, a2);
            HeapFree(h, 0, b);
            break;
        }
        HeapFree(h, 0, a2);
        HeapFree(h, 0, b);
        if ((iter & 63) == 0) {
            /* Large block exercises xheap::offlock concurrently with LFH fast path */
            void *big = HeapAlloc(h, 0, 32768);
            if (!big) { InterlockedIncrement(&g_heap_errs); break; }
            ((unsigned char *)big)[0] = 0x5A;
            HeapFree(h, 0, big);
        }
    }
    return 0;
}

static void test_heap_user_info_and_xheap(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    fn_RtlGetUserInfoHeap pGet = (fn_RtlGetUserInfoHeap)GetProcAddress(ntdll, "RtlGetUserInfoHeap");
    fn_RtlSetUserValueHeap pSetVal = (fn_RtlSetUserValueHeap)GetProcAddress(ntdll, "RtlSetUserValueHeap");
    fn_RtlSetUserFlagsHeap pSetFlags = (fn_RtlSetUserFlagsHeap)GetProcAddress(ntdll, "RtlSetUserFlagsHeap");
    fn_RtlLockHeap pLock = (fn_RtlLockHeap)GetProcAddress(ntdll, "RtlLockHeap");
    fn_RtlUnlockHeap pUnlock = (fn_RtlUnlockHeap)GetProcAddress(ntdll, "RtlUnlockHeap");
    CHECK(pGet && pSetVal && pSetFlags && pLock && pUnlock, "ntdll heap user-info/lock exports missing");
    if (!pGet || !pSetVal || !pSetFlags) return;

    HANDLE ph = GetProcessHeap();
    /* 1a. Allocate with HEAP_ADD_USER_INFO (0x100) + HEAP_SETTABLE_USER_FLAG1 (0x200) */
    void *u1 = HeapAlloc(ph, 0x100u | 0x200u, 64);
    void *plain = HeapAlloc(ph, 0, 64);
    CHECK(u1 != NULL && plain != NULL, "HeapAlloc failed");

    CHECK(pSetVal(ph, 0, u1, (PVOID)(uintptr_t)0xCAFEBABEu), "RtlSetUserValueHeap(u1)");
    CHECK(pSetFlags(ph, 0, u1, 0, 0x400u), "RtlSetUserFlagsHeap(u1)");

    PVOID out_val = (PVOID)(uintptr_t)0xDEADBEEFu;
    ULONG out_flags = 0xFFFFFFFFu;
    CHECK(pGet(ph, 0, u1, &out_val, &out_flags) && out_val == (PVOID)(uintptr_t)0xCAFEBABEu && (out_flags & 0x600u) == 0x600u,
          "RtlGetUserInfoHeap(u1) got val=%p flags=0x%lx", out_val, (unsigned long)out_flags);

    /* Unrelated block should have 0 flags and untouched user_val */
    out_val = (PVOID)(uintptr_t)0x12345678u;
    out_flags = 0xFFFFFFFFu;
    CHECK(pGet(ph, 0, plain, &out_val, &out_flags) && out_flags == 0u,
          "RtlGetUserInfoHeap(plain) got flags=0x%lx", (unsigned long)out_flags);

    /* 1b. Move u1 via HeapReAlloc (grow to force move across size class) */
    memset(u1, 0xA5, 64);
    void *u1_moved = HeapReAlloc(ph, 0, u1, 4096);
    CHECK(u1_moved != NULL, "HeapReAlloc(u1) failed");
    out_val = NULL; out_flags = 0;
    CHECK(pGet(ph, 0, u1_moved, &out_val, &out_flags) && out_val == (PVOID)(uintptr_t)0xCAFEBABEu && (out_flags & 0x600u) == 0x600u,
          "RtlGetUserInfoHeap(u1_moved) lost user info: val=%p flags=0x%lx", out_val, (unsigned long)out_flags);
    CHECK(((unsigned char *)u1_moved)[63] == 0xA5, "HeapReAlloc(u1) data corrupted");

    /* 1c. Concurrent LFH + offlock + Bloom rebuild stress while user-info blocks are live */
    HANDLE workers[4];
    g_heap_stop = 0;
    g_heap_errs = 0;
    for (int i = 0; i < 4; i++)
        workers[i] = CreateThread(NULL, 0, heap_lfh_worker, ph, 0, NULL);

    void *ui_arr[128];
    for (int round = 0; round < 20; round++) {
        for (int i = 0; i < 128; i++) {
            ui_arr[i] = HeapAlloc(ph, 0, (SIZE_T)(32 + (i & 63)));
            if (ui_arr[i]) {
                pSetVal(ph, 0, ui_arr[i], (PVOID)(uintptr_t)(0x10000u + round * 256 + i));
                pSetFlags(ph, 0, ui_arr[i], 0, 0x200u);
            }
        }
        for (int i = 0; i < 128; i++) {
            if (!ui_arr[i]) continue;
            PVOID v = NULL; ULONG fl = 0;
            if (!pGet(ph, 0, ui_arr[i], &v, &fl) || v != (PVOID)(uintptr_t)(0x10000u + round * 256 + i) || fl != 0x200u)
                InterlockedIncrement(&g_heap_errs);
            HeapFree(ph, 0, ui_arr[i]);
        }
    }
    WaitForMultipleObjects(4, workers, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(workers[i]);
    CHECK(g_heap_errs == 0, "concurrent heap user-info/LFH stress had %ld errors", (long)g_heap_errs);

    /* Verify u1_moved survived all Bloom rebuilds intact! */
    out_val = NULL; out_flags = 0;
    CHECK(pGet(ph, 0, u1_moved, &out_val, &out_flags) && out_val == (PVOID)(uintptr_t)0xCAFEBABEu && (out_flags & 0x600u) == 0x600u,
          "u1_moved survived Bloom rebuilds: val=%p flags=0x%lx", out_val, (unsigned long)out_flags);

    /* 1d. Private heap destroy purges its user-info without harming process heap u1_moved */
    HANDLE priv = HeapCreate(0, 0, 0);
    CHECK(priv != NULL, "HeapCreate failed");
    void *pu = HeapAlloc(priv, 0, 48);
    CHECK(pu && pSetVal(priv, 0, pu, (PVOID)(uintptr_t)0x55AAu), "priv RtlSetUserValueHeap");
    CHECK(pLock(priv) && pUnlock(priv), "RtlLockHeap/RtlUnlockHeap(priv)");
    CHECK(HeapDestroy(priv), "HeapDestroy(priv)");

    out_val = NULL; out_flags = 0;
    CHECK(pGet(ph, 0, u1_moved, &out_val, &out_flags) && out_val == (PVOID)(uintptr_t)0xCAFEBABEu,
          "u1_moved intact after priv HeapDestroy");

    /* 1e. Freeing u1_moved drops its user info and resets bloom cleanly */
    CHECK(HeapFree(ph, 0, u1_moved), "HeapFree(u1_moved)");
    CHECK(HeapFree(ph, 0, plain), "HeapFree(plain)");
}

/* ================================================================== 2. MSVCRT _lock/_unlock (H35-CONT-03) */
typedef void (__cdecl *fn_crt_lock)(int);
typedef void (__cdecl *fn_crt_unlock)(int);

static fn_crt_lock g_crt_lock = NULL;
static fn_crt_unlock g_crt_unlock = NULL;
static volatile LONG g_crt_counter = 0;
static volatile LONG g_crt_in_cs = 0;
static volatile LONG g_crt_overlap = 0;

static DWORD WINAPI crt_lock_worker(LPVOID arg)
{
    int slot = (int)(intptr_t)arg;
    for (int i = 0; i < 4000; i++) {
        g_crt_lock(slot);
        if ((i & 7) == 0) g_crt_lock(slot); /* recursive re-entry */
        LONG prev = InterlockedIncrement(&g_crt_in_cs);
        if (prev != 1) InterlockedIncrement(&g_crt_overlap);
        /* Non-atomic read-modify-write under lock */
        LONG v = g_crt_counter;
        g_crt_counter = v + 1;
        InterlockedDecrement(&g_crt_in_cs);
        if ((i & 7) == 0) g_crt_unlock(slot);
        g_crt_unlock(slot);
    }
    return 0;
}

static HANDLE g_susp_ready_ev = NULL;
static volatile LONG g_susp_done = 0;

static DWORD WINAPI crt_lock_susp_waiter(LPVOID arg)
{
    int slot = (int)(intptr_t)arg;
    SetEvent(g_susp_ready_ev);
    g_crt_lock(slot);
    InterlockedIncrement(&g_susp_done);
    g_crt_unlock(slot);
    return 0;
}

static void test_msvcrt_lock_wake1(void)
{
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    g_crt_lock = (fn_crt_lock)GetProcAddress(msvcrt, "_lock");
    g_crt_unlock = (fn_crt_unlock)GetProcAddress(msvcrt, "_unlock");
    CHECK(g_crt_lock && g_crt_unlock, "msvcrt _lock/_unlock missing");
    if (!g_crt_lock || !g_crt_unlock) return;

    const int slot = 11; /* non-stdio CRT lock slot */
    g_crt_counter = 0;
    g_crt_in_cs = 0;
    g_crt_overlap = 0;
    HANDLE th[6];
    for (int i = 0; i < 6; i++)
        th[i] = CreateThread(NULL, 0, crt_lock_worker, (LPVOID)(intptr_t)slot, 0, NULL);
    DWORD w = WaitForMultipleObjects(6, th, TRUE, 30000);
    CHECK(w == WAIT_OBJECT_0, "crt_lock_worker timed out (lost wake? w=%lu)", (unsigned long)w);
    for (int i = 0; i < 6; i++) CloseHandle(th[i]);
    CHECK(g_crt_overlap == 0 && g_crt_counter == 6 * 4000,
          "crt_lock mutual exclusion: overlap=%ld counter=%ld", (long)g_crt_overlap, (long)g_crt_counter);

    /* SuspendThread relay check (SUSP-FUTEX-1 with wake-1):
     * Hold slot, park W1 and W2 on slot, suspend W1, unlock slot -> W2 MUST acquire without deadlock! */
    g_susp_done = 0;
    g_susp_ready_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    g_crt_lock(slot);
    HANDLE w1 = CreateThread(NULL, 0, crt_lock_susp_waiter, (LPVOID)(intptr_t)slot, 0, NULL);
    WaitForSingleObject(g_susp_ready_ev, 5000);
    Sleep(20);
    HANDLE w2 = CreateThread(NULL, 0, crt_lock_susp_waiter, (LPVOID)(intptr_t)slot, 0, NULL);
    WaitForSingleObject(g_susp_ready_ev, 5000);
    Sleep(20);

    DWORD sc = SuspendThread(w1);
    CHECK(sc != (DWORD)-1, "SuspendThread(w1) failed");
    g_crt_unlock(slot);

    DWORD w2_res = WaitForSingleObject(w2, 5000);
    CHECK(w2_res == WAIT_OBJECT_0, "W2 deadlocked while W1 suspended on wake-1 crt_lock! res=%lu", (unsigned long)w2_res);

    ResumeThread(w1);
    DWORD w1_res = WaitForSingleObject(w1, 5000);
    CHECK(w1_res == WAIT_OBJECT_0 && g_susp_done == 2, "W1 finish res=%lu done=%ld", (unsigned long)w1_res, (long)g_susp_done);
    CloseHandle(w1);
    CloseHandle(w2);
    CloseHandle(g_susp_ready_ev);
}

/* ================================================================== 3. C99 Math (H34-PERF-14) */
static void test_crt_c99_math(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(ucrt != NULL, "LoadLibraryA(ucrtbase.dll)");
    if (!ucrt) return;

    typedef double (__cdecl *fn_d1)(double);
    typedef double (__cdecl *fn_d2)(double, double);
    typedef float  (__cdecl *fn_f2)(float, float);
    typedef int    (__cdecl *fn_id)(double);
    typedef int    (__cdecl *fn_if)(float);
    typedef double (__cdecl *fn_di)(double, int);
    typedef float  (__cdecl *fn_fi)(float, int);
    typedef double (__cdecl *fn_dl)(double, long);
    typedef float  (__cdecl *fn_fl)(float, long);
    typedef int *  (__cdecl *fn_errno)(void);

    fn_d2 p_fminl   = (fn_d2)GetProcAddress(ucrt, "fminl");
    fn_d2 p_fmaxl   = (fn_d2)GetProcAddress(ucrt, "fmaxl");
    fn_d2 p_fdiml   = (fn_d2)GetProcAddress(ucrt, "fdiml");
    fn_f2 p_fdimf   = (fn_f2)GetProcAddress(ucrt, "fdimf");
    fn_d1 p_sqrtl   = (fn_d1)GetProcAddress(ucrt, "sqrtl");
    fn_d1 p_floorl  = (fn_d1)GetProcAddress(ucrt, "floorl");
    fn_d1 p_ceill   = (fn_d1)GetProcAddress(ucrt, "ceill");
    fn_d1 p_truncl  = (fn_d1)GetProcAddress(ucrt, "truncl");
    fn_id p_ilogb   = (fn_id)GetProcAddress(ucrt, "ilogb");
    fn_if p_ilogbf  = (fn_if)GetProcAddress(ucrt, "ilogbf");
    fn_id p_ilogbl  = (fn_id)GetProcAddress(ucrt, "ilogbl");
    fn_di p_scalbn  = (fn_di)GetProcAddress(ucrt, "scalbn");
    fn_fi p_scalbnf = (fn_fi)GetProcAddress(ucrt, "scalbnf");
    fn_di p_scalbnl = (fn_di)GetProcAddress(ucrt, "scalbnl");
    fn_dl p_scalbln = (fn_dl)GetProcAddress(ucrt, "scalbln");
    fn_fl p_scalblnf = (fn_fl)GetProcAddress(ucrt, "scalblnf");
    fn_dl p_scalblnl = (fn_dl)GetProcAddress(ucrt, "scalblnl");
    fn_di p_ldexpl  = (fn_di)GetProcAddress(ucrt, "ldexpl");
    fn_errno p_errno = (fn_errno)GetProcAddress(ucrt, "_errno");

    CHECK(p_fminl && p_fmaxl && p_fdiml && p_fdimf && p_sqrtl && p_floorl && p_ceill && p_truncl &&
          p_ilogb && p_ilogbf && p_ilogbl && p_scalbn && p_scalbnf && p_scalbnl &&
          p_scalbln && p_scalblnf && p_scalblnl && p_ldexpl && p_errno, "ucrtbase math exports missing");
    if (!p_fminl || !p_errno) return;

    const double pzero = 0.0, nzero = -0.0;
    const double pinf = bits_f64(0x7FF0000000000000ull);
    const double ninf = bits_f64(0xFFF0000000000000ull);
    const double qnan = bits_f64(0x7FF8000000000001ull);
    const float  fqnan = bits_f32(0x7FC00001u);

    /* fminl / fmaxl */
    CHECK(p_fminl(1.5, 2.5) == 1.5 && p_fminl(2.5, 1.5) == 1.5, "fminl basic");
    CHECK(p_fmaxl(1.5, 2.5) == 2.5 && p_fmaxl(2.5, 1.5) == 2.5, "fmaxl basic");
    CHECK(f64_bits(p_fminl(pzero, nzero)) == f64_bits(nzero), "fminl(+0,-0) == -0");
    CHECK(f64_bits(p_fminl(nzero, pzero)) == f64_bits(nzero), "fminl(-0,+0) == -0");
    CHECK(f64_bits(p_fmaxl(pzero, nzero)) == f64_bits(pzero), "fmaxl(+0,-0) == +0");
    CHECK(f64_bits(p_fmaxl(nzero, pzero)) == f64_bits(pzero), "fmaxl(-0,+0) == +0");
    CHECK(p_fminl(qnan, 3.0) == 3.0 && p_fminl(3.0, qnan) == 3.0 && isnan(p_fminl(qnan, qnan)), "fminl NaN");
    CHECK(p_fmaxl(qnan, 3.0) == 3.0 && p_fmaxl(3.0, qnan) == 3.0 && isnan(p_fmaxl(qnan, qnan)), "fmaxl NaN");
    CHECK(p_fminl(ninf, pinf) == ninf && p_fmaxl(ninf, pinf) == pinf, "fminl/fmaxl Inf");

    /* fdiml / fdimf */
    CHECK(p_fdiml(5.0, 2.0) == 3.0 && p_fdiml(2.0, 5.0) == 0.0, "fdiml basic");
    CHECK(f64_bits(p_fdiml(nzero, nzero)) == f64_bits(pzero), "fdiml(-0,-0) == +0");
    CHECK(p_fdiml(pinf, pinf) == 0.0 && isnan(p_fdiml(qnan, 1.0)) && isnan(p_fdiml(1.0, qnan)), "fdiml Inf/NaN");
    CHECK(p_fdimf(5.0f, 2.0f) == 3.0f && p_fdimf(2.0f, 5.0f) == 0.0f && isnan(p_fdimf(fqnan, 1.0f)), "fdimf");

    /* sqrtl */
    *p_errno() = 0;
    CHECK(p_sqrtl(9.0) == 3.0 && f64_bits(p_sqrtl(nzero)) == f64_bits(nzero) && p_sqrtl(pinf) == pinf, "sqrtl normal/-0/+inf");
    CHECK(isnan(p_sqrtl(qnan)) && *p_errno() == 0, "sqrtl(NaN) no EDOM");
    *p_errno() = 0;
    CHECK(isnan(p_sqrtl(-1.0)) && *p_errno() == 33 /* EDOM */, "sqrtl(-1.0) sets EDOM (got %d)", *p_errno());

    /* truncl / floorl / ceill */
    CHECK(p_truncl(2.9) == 2.0 && p_truncl(-2.9) == -2.0 &&
          f64_bits(p_truncl(0.5)) == f64_bits(pzero) && f64_bits(p_truncl(-0.5)) == f64_bits(nzero), "truncl");
    CHECK(p_floorl(2.9) == 2.0 && p_floorl(-2.1) == -3.0 && p_floorl(-2.0) == -2.0 &&
          f64_bits(p_floorl(0.5)) == f64_bits(pzero) && p_floorl(-0.5) == -1.0 &&
          f64_bits(p_floorl(nzero)) == f64_bits(nzero), "floorl");
    CHECK(p_ceill(2.1) == 3.0 && p_ceill(2.0) == 2.0 && p_ceill(-2.9) == -2.0 &&
          p_ceill(0.5) == 1.0 && f64_bits(p_ceill(-0.5)) == f64_bits(nzero) &&
          f64_bits(p_ceill(pzero)) == f64_bits(pzero), "ceill");
    /* Boundary at 2^52 - 0.5 and large integers */
    double big_half = 4503599627370495.5; /* 2^52 - 0.5 */
    CHECK(p_floorl(big_half) == 4503599627370495.0 && p_ceill(big_half) == 4503599627370496.0 &&
          p_floorl(-big_half) == -4503599627370496.0 && p_ceill(-big_half) == -4503599627370495.0 &&
          p_truncl(big_half) == 4503599627370495.0 && p_truncl(-big_half) == -4503599627370495.0, "2^52-0.5 boundary");
    CHECK(p_floorl(pinf) == pinf && p_ceill(ninf) == ninf && isnan(p_truncl(qnan)), "trunc/floor/ceil Inf/NaN");

    /* ilogb / ilogbf / ilogbl */
    CHECK(p_ilogb(1.0) == 0 && p_ilogb(8.0) == 3 && p_ilogb(-0.25) == -2 && p_ilogbl(1024.0) == 10, "ilogb normal");
    CHECK(p_ilogb(bits_f64(1ull)) == -1074 && p_ilogb(bits_f64(1ull << 51)) == -1023, "ilogb subnormal");
    CHECK(p_ilogb(0.0) == INT_MIN && p_ilogb(pinf) == INT_MAX && p_ilogb(ninf) == INT_MAX, "ilogb 0/Inf");
    CHECK(p_ilogbf(1.0f) == 0 && p_ilogbf(8.0f) == 3 && p_ilogbf(-0.25f) == -2, "ilogbf normal");
    CHECK(p_ilogbf(bits_f32(1u)) == -149 && p_ilogbf(bits_f32(1u << 22)) == -127, "ilogbf subnormal");
    CHECK(p_ilogbf(0.0f) == INT_MIN && p_ilogbf((float)pinf) == INT_MAX, "ilogbf 0/Inf");

    /* scalbn / scalbnf / scalbnl / scalbln / scalblnf / scalblnl / ldexpl */
    CHECK(p_scalbn(1.5, 4) == 24.0 && p_scalbnl(1.5, -2) == 0.375 && p_scalbln(3.0, 10) == 3072.0 && p_scalblnl(3.0, -1) == 1.5, "scalbn double normal");
    CHECK(f64_bits(p_scalbn(nzero, INT_MAX)) == f64_bits(nzero) && f64_bits(p_scalbn(nzero, INT_MIN)) == f64_bits(nzero), "scalbn(-0, extreme)");
    CHECK(p_scalbn(1.0, 2000) == pinf && p_scalbn(1.0, -1074) == bits_f64(1ull) && p_scalbn(bits_f64(1ull), 1074) == 1.0, "scalbn over/under/sub");
    CHECK(p_scalbnf(1.5f, 4) == 24.0f && p_scalblnf(3.0f, -1) == 1.5f && p_scalbnf(bits_f32(1u), 149) == 1.0f, "scalbnf");
    *p_errno() = 0;
    CHECK(p_ldexpl(1.5, 3) == 12.0 && *p_errno() == 0, "ldexpl normal");
    CHECK(isinf(p_ldexpl(1.0, 5000)) && *p_errno() == 34 /* ERANGE */, "ldexpl overflow ERANGE (got %d)", *p_errno());
}

/* ================================================================== 4. GDI+ (H34-PERF-08) */
typedef int GpStatus;
struct GdiplusStartupInput_ { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread, SuppressExternalCodecs; };
struct GpRect_ { INT X, Y, Width, Height; };
struct GpBitmapData_ { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; };

static volatile LONG g_gp_errs = 0;
typedef GpStatus (WINAPI *fn_GdipCreateSolidFill)(DWORD, void **);
typedef GpStatus (WINAPI *fn_GdipGetSolidFillColor)(void *, DWORD *);
typedef GpStatus (WINAPI *fn_GdipSetSolidFillColor)(void *, DWORD);
typedef GpStatus (WINAPI *fn_GdipDeleteBrush)(void *);
typedef GpStatus (WINAPI *fn_GdipCreateMatrix)(void **);
typedef GpStatus (WINAPI *fn_GdipDeleteMatrix)(void *);
typedef GpStatus (WINAPI *fn_GdipCreatePath)(INT, void **);
typedef GpStatus (WINAPI *fn_GdipAddPathLine)(void *, float, float, float, float);
typedef GpStatus (WINAPI *fn_GdipGetPointCount)(void *, INT *);
typedef GpStatus (WINAPI *fn_GdipDeletePath)(void *);

static fn_GdipCreateSolidFill p_GdipCreateSolidFill;
static fn_GdipGetSolidFillColor p_GdipGetSolidFillColor;
static fn_GdipSetSolidFillColor p_GdipSetSolidFillColor;
static fn_GdipDeleteBrush p_GdipDeleteBrush;
static fn_GdipCreateMatrix p_GdipCreateMatrix;
static fn_GdipDeleteMatrix p_GdipDeleteMatrix;
static fn_GdipCreatePath p_GdipCreatePath;
static fn_GdipAddPathLine p_GdipAddPathLine;
static fn_GdipGetPointCount p_GdipGetPointCount;
static fn_GdipDeletePath p_GdipDeletePath;

static DWORD WINAPI gdip_stripe_worker(LPVOID arg)
{
    DWORD base_c = 0xFF000000u | ((DWORD)(uintptr_t)arg << 16);
    for (int i = 0; i < 400; i++) {
        void *br = NULL, *mx = NULL, *pt = NULL;
        DWORD c = 0;
        INT cnt = 0;
        if (p_GdipCreateSolidFill(base_c | (DWORD)i, &br) != 0 || !br) { InterlockedIncrement(&g_gp_errs); break; }
        if (p_GdipGetSolidFillColor(br, &c) != 0 || c != (base_c | (DWORD)i)) InterlockedIncrement(&g_gp_errs);
        if (p_GdipSetSolidFillColor(br, c ^ 0xFFu) != 0) InterlockedIncrement(&g_gp_errs);
        if (p_GdipGetSolidFillColor(br, &c) != 0 || c != ((base_c | (DWORD)i) ^ 0xFFu)) InterlockedIncrement(&g_gp_errs);

        if (p_GdipCreateMatrix(&mx) != 0 || !mx) { InterlockedIncrement(&g_gp_errs); p_GdipDeleteBrush(br); break; }
        if (p_GdipCreatePath(0, &pt) != 0 || !pt) { InterlockedIncrement(&g_gp_errs); p_GdipDeleteMatrix(mx); p_GdipDeleteBrush(br); break; }
        if (p_GdipAddPathLine(pt, 0.0f, 0.0f, 10.0f, 10.0f) != 0) InterlockedIncrement(&g_gp_errs);
        if (p_GdipGetPointCount(pt, &cnt) != 0 || cnt != 2) InterlockedIncrement(&g_gp_errs);

        /* Cross-kind rejection */
        if (p_GdipGetPointCount(br, &cnt) != 2 /* InvalidParameter */) InterlockedIncrement(&g_gp_errs);

        p_GdipDeletePath(pt);
        p_GdipDeleteMatrix(mx);
        p_GdipDeleteBrush(br);
    }
    return 0;
}

static void test_gdiplus_fast_paths(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus.dll)");
    if (!gp) return;

    typedef GpStatus (WINAPI *fn_Startup)(ULONG_PTR *, const struct GdiplusStartupInput_ *, void *);
    typedef void     (WINAPI *fn_Shutdown)(ULONG_PTR);
    typedef void *   (WINAPI *fn_Alloc)(SIZE_T);
    typedef void     (WINAPI *fn_Free)(void *);
    typedef GpStatus (WINAPI *fn_CreateBmp)(INT, INT, INT, INT, BYTE *, void **);
    typedef GpStatus (WINAPI *fn_DisposeImg)(void *);
    typedef GpStatus (WINAPI *fn_GetPx)(void *, INT, INT, DWORD *);
    typedef GpStatus (WINAPI *fn_SetPx)(void *, INT, INT, DWORD);
    typedef GpStatus (WINAPI *fn_GetDim)(void *, float *, float *);
    typedef GpStatus (WINAPI *fn_GetUInt)(void *, UINT *);
    typedef GpStatus (WINAPI *fn_GetReal)(void *, float *);
    typedef GpStatus (WINAPI *fn_GetRawFmt)(void *, GUID *);
    typedef GpStatus (WINAPI *fn_LockBits)(void *, const struct GpRect_ *, UINT, INT, struct GpBitmapData_ *);
    typedef GpStatus (WINAPI *fn_UnlockBits)(void *, struct GpBitmapData_ *);

    fn_Startup pStartup = (fn_Startup)GetProcAddress(gp, "GdiplusStartup");
    fn_Shutdown pShutdown = (fn_Shutdown)GetProcAddress(gp, "GdiplusShutdown");
    fn_Alloc pAlloc = (fn_Alloc)GetProcAddress(gp, "GdipAlloc");
    fn_Free pFree = (fn_Free)GetProcAddress(gp, "GdipFree");
    fn_CreateBmp pCreateBmp = (fn_CreateBmp)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    fn_DisposeImg pDisposeImg = (fn_DisposeImg)GetProcAddress(gp, "GdipDisposeImage");
    fn_GetPx pGetPx = (fn_GetPx)GetProcAddress(gp, "GdipBitmapGetPixel");
    fn_SetPx pSetPx = (fn_SetPx)GetProcAddress(gp, "GdipBitmapSetPixel");
    fn_GetDim pGetDim = (fn_GetDim)GetProcAddress(gp, "GdipGetImageDimension");
    fn_GetUInt pGetW = (fn_GetUInt)GetProcAddress(gp, "GdipGetImageWidth");
    fn_GetUInt pGetH = (fn_GetUInt)GetProcAddress(gp, "GdipGetImageHeight");
    fn_GetReal pGetHRes = (fn_GetReal)GetProcAddress(gp, "GdipGetImageHorizontalResolution");
    fn_GetReal pGetVRes = (fn_GetReal)GetProcAddress(gp, "GdipGetImageVerticalResolution");
    fn_GetRawFmt pGetRaw = (fn_GetRawFmt)GetProcAddress(gp, "GdipGetImageRawFormat");
    fn_LockBits pLockBits = (fn_LockBits)GetProcAddress(gp, "GdipBitmapLockBits");
    fn_UnlockBits pUnlockBits = (fn_UnlockBits)GetProcAddress(gp, "GdipBitmapUnlockBits");

    p_GdipCreateSolidFill = (fn_GdipCreateSolidFill)GetProcAddress(gp, "GdipCreateSolidFill");
    p_GdipGetSolidFillColor = (fn_GdipGetSolidFillColor)GetProcAddress(gp, "GdipGetSolidFillColor");
    p_GdipSetSolidFillColor = (fn_GdipSetSolidFillColor)GetProcAddress(gp, "GdipSetSolidFillColor");
    p_GdipDeleteBrush = (fn_GdipDeleteBrush)GetProcAddress(gp, "GdipDeleteBrush");
    p_GdipCreateMatrix = (fn_GdipCreateMatrix)GetProcAddress(gp, "GdipCreateMatrix");
    p_GdipDeleteMatrix = (fn_GdipDeleteMatrix)GetProcAddress(gp, "GdipDeleteMatrix");
    p_GdipCreatePath = (fn_GdipCreatePath)GetProcAddress(gp, "GdipCreatePath");
    p_GdipAddPathLine = (fn_GdipAddPathLine)GetProcAddress(gp, "GdipAddPathLine");
    p_GdipGetPointCount = (fn_GdipGetPointCount)GetProcAddress(gp, "GdipGetPointCount");
    p_GdipDeletePath = (fn_GdipDeletePath)GetProcAddress(gp, "GdipDeletePath");

    /* Before startup: gp_initialized() must be false */
    void *bmp0 = NULL;
    CHECK(pAlloc(32) == NULL, "GdipAlloc before startup must be NULL");
    CHECK(pCreateBmp(4, 4, 0, 0x26200A, NULL, &bmp0) == 18 /* GdiplusNotInitialized */, "CreateBitmap before startup");

    ULONG_PTR tok = 0;
    struct GdiplusStartupInput_ in = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &in, NULL) == 0 && tok != 0, "GdiplusStartup");

    void *mem = pAlloc(128);
    CHECK(mem != NULL, "GdipAlloc after startup");
    memset(mem, 0xCC, 128);
    pFree(mem);
    pFree(NULL);

    /* 32bppARGB & 32bppRGB GetPixel/SetPixel fast paths + LockBits WrongState */
    void *bmpA = NULL, *bmpR = NULL;
    CHECK(pCreateBmp(8, 6, 0, 0x26200A /* 32bppARGB */, NULL, &bmpA) == 0 && bmpA, "CreateBmp 32bppARGB");
    CHECK(pCreateBmp(8, 6, 0, 0x22009  /* 32bppRGB  */, NULL, &bmpR) == 0 && bmpR, "CreateBmp 32bppRGB");

    DWORD px = 0;
    CHECK(pSetPx(bmpA, 3, 2, 0x80123456u) == 0 && pGetPx(bmpA, 3, 2, &px) == 0 && px == 0x80123456u,
          "32bppARGB Set/GetPixel got 0x%08lx", (unsigned long)px);
    CHECK(pSetPx(bmpR, 3, 2, 0x12345678u) == 0 && pGetPx(bmpR, 3, 2, &px) == 0 && px == 0xFF345678u,
          "32bppRGB Set/GetPixel forces alpha 0xFF, got 0x%08lx", (unsigned long)px);
    CHECK(pGetPx(bmpA, -1, 0, &px) == 2 && pGetPx(bmpA, 8, 0, &px) == 2 && pGetPx(bmpA, 0, 0, NULL) == 2, "GetPixel bounds/NULL");

    /* LockBits -> GetPixel/SetPixel must return WrongState (8) */
    struct GpBitmapData_ bd = {};
    struct GpRect_ rc = { 0, 0, 8, 6 };
    CHECK(pLockBits(bmpA, &rc, 1 /* Read */, 0x26200A, &bd) == 0, "LockBits");
    CHECK(pGetPx(bmpA, 0, 0, &px) == 8 /* WrongState */, "GetPixel while locked");
    CHECK(pSetPx(bmpA, 0, 0, 0xFFFFFFFFu) == 8 /* WrongState */, "SetPixel while locked");
    CHECK(pUnlockBits(bmpA, &bd) == 0, "UnlockBits");

    /* Image info getters */
    UINT iw = 0, ih = 0; float fw = 0, fh = 0, hr = 0, vr = 0; GUID raw = {};
    CHECK(pGetW(bmpA, &iw) == 0 && iw == 8 && pGetH(bmpA, &ih) == 0 && ih == 6, "GetImageWidth/Height");
    CHECK(pGetDim(bmpA, &fw, &fh) == 0 && fw == 8.0f && fh == 6.0f, "GetImageDimension");
    CHECK(pGetHRes(bmpA, &hr) == 0 && hr > 0.0f && pGetVRes(bmpA, &vr) == 0 && vr > 0.0f, "GetImageResolution");
    CHECK(pGetRaw(bmpA, &raw) == 0 && raw.Data1 != 0, "GetImageRawFormat");

    /* Exceed 1024-slot per-stripe cache (>1280 live brushes) to verify BOTH cache-hit AND slow-map-hit paths */
    enum { N_LIVE = 1280 };
    void **brushes = (void **)calloc(N_LIVE, sizeof(void *));
    CHECK(brushes != NULL, "calloc brushes");
    int live_ok = 1;
    for (int i = 0; i < N_LIVE; i++) {
        if (p_GdipCreateSolidFill(0xFF000000u | (DWORD)i, &brushes[i]) != 0 || !brushes[i]) { live_ok = 0; break; }
    }
    for (int i = 0; i < N_LIVE && live_ok; i++) {
        DWORD c = 0;
        if (p_GdipGetSolidFillColor(brushes[i], &c) != 0 || c != (0xFF000000u | (DWORD)i)) live_ok = 0;
    }
    CHECK(live_ok, "1280 live brushes cache-hit + overflow map-hit verification");
    /* Delete first brush, verify immediate invalidation (no stale cache hit!) */
    void *dead_br = brushes[0];
    CHECK(p_GdipDeleteBrush(dead_br) == 0, "GdipDeleteBrush(dead_br)");
    DWORD dummy_c = 0;
    CHECK(p_GdipGetSolidFillColor(dead_br, &dummy_c) == 2 /* InvalidParameter */, "deleted brush rejected immediately");
    for (int i = 1; i < N_LIVE; i++) p_GdipDeleteBrush(brushes[i]);
    free(brushes);

    /* Multi-threaded stripe contention stress */
    g_gp_errs = 0;
    HANDLE gth[4];
    for (int i = 0; i < 4; i++)
        gth[i] = CreateThread(NULL, 0, gdip_stripe_worker, (LPVOID)(uintptr_t)(i + 1), 0, NULL);
    WaitForMultipleObjects(4, gth, TRUE, 30000);
    for (int i = 0; i < 4; i++) CloseHandle(gth[i]);
    CHECK(g_gp_errs == 0, "concurrent GDI+ live-object stress errs=%ld", (long)g_gp_errs);

    pDisposeImg(bmpA);
    pDisposeImg(bmpR);
    pShutdown(tok);
    CHECK(pAlloc(16) == NULL, "GdipAlloc after shutdown must be NULL");
}

int main(void)
{
    test_heap_user_info_and_xheap();
    test_msvcrt_lock_wake1();
    test_crt_c99_math();
    test_gdiplus_fast_paths();
    printf("test_h35_p1_heap_crt_gdip_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H35_P1_HEAP_CRT_GDIP_1440 OK\n");
    return g_fail ? 1 : 0;
}
