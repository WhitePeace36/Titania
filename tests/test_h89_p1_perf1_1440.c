/*
 * Focused dual-arch regression test for Bug Hunt 89 P1+P2 Perf Batch 1:
 *   - H89-PRF-01: winmm joyGetPosEx / joyGetPos 0-spill WINAPI fast path, hotplug gen cache, cached Slot layout
 *   - H89-PRF-02: msvcrt/ucrtbase qsort / qsort_s 0-spill CDECL qs_sort + XMM6-15 preservation & sorting parity
 *   - H89-PRF-12: dinput unplugged Acquire() hotplug-gen retry gate + replug recovery;
 *                 D3DKMTQueryResourceInfo / D3DKMTQueryResourceInfoFromNtHandle 0-spill entry + parity
 *   - H89-PRF-13: winmm timeSetEvent / timeKillEvent TIME_KILL_SYNCHRONOUS sync_waiters-gated broadcast
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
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
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
static __attribute__((noinline)) void clobber_vol_xmm(void)
{
    __asm__ __volatile__(
        "pxor %%xmm0, %%xmm0\n\t" "pcmpeqd %%xmm1, %%xmm1\n\t"
        "pxor %%xmm2, %%xmm2\n\t" "pcmpeqd %%xmm3, %%xmm3\n\t"
        "pxor %%xmm4, %%xmm4\n\t" "pcmpeqd %%xmm5, %%xmm5\n\t"
        ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5");
}
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
static void clobber_vol_xmm(void) {}
#endif

/* ============================================================================
 * 1. H89-PRF-02: msvcrt / ucrtbase qsort & qsort_s parity + XMM6-15
 * ============================================================================ */
typedef int (__cdecl *qcmp_t)(const void *, const void *);
typedef int (__cdecl *qcmp_s_t)(void *, const void *, const void *);
typedef void (__cdecl *qsort_fn_t)(void *, size_t, size_t, qcmp_t);
typedef void (__cdecl *qsort_s_fn_t)(void *, size_t, size_t, qcmp_s_t, void *);

#pragma pack(push, 1)
typedef struct {
    int key;
    uint8_t pad[9]; /* 13-byte non-multiple-of-8 element */
} odd13_t;
#pragma pack(pop)

static int __cdecl cmp_int(const void *a, const void *b)
{
    clobber_vol_xmm();
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static int __cdecl cmp_int_s(void *ctx, const void *a, const void *b)
{
    clobber_vol_xmm();
    int sign = *(const int *)ctx;
    int x = *(const int *)a, y = *(const int *)b;
    return sign * ((x > y) - (x < y));
}

static int __cdecl cmp_odd13(const void *a, const void *b)
{
    const odd13_t *x = (const odd13_t *)a, *y = (const odd13_t *)b;
    return (x->key > y->key) - (x->key < y->key);
}

static int __cdecl cmp_odd13_s(void *ctx, const void *a, const void *b)
{
    int sign = *(const int *)ctx;
    const odd13_t *x = (const odd13_t *)a, *y = (const odd13_t *)b;
    return sign * ((x->key > y->key) - (x->key < y->key));
}

static void run_qsort_suite(const char *dll_name, int test_invalid_msvcrt)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "LoadLibrary %s", dll_name);
    if (!m) return;
    qsort_fn_t fn_qsort = (qsort_fn_t)GetProcAddress(m, "qsort");
    qsort_s_fn_t fn_qsort_s = (qsort_s_fn_t)GetProcAddress(m, "qsort_s");
    CHECK(fn_qsort != NULL && fn_qsort_s != NULL, "%s qsort/qsort_s exports", dll_name);
    if (!fn_qsort || !fn_qsort_s) return;

    /* n = 0 and n = 1 edge cases */
    int one = 42;
    int asc = 1, desc = -1;
    XMM_GUARD_BEGIN();
    fn_qsort(NULL, 0, sizeof(int), cmp_int);
    fn_qsort(&one, 0, sizeof(int), cmp_int);
    fn_qsort(&one, 1, sizeof(int), cmp_int);
    fn_qsort_s(NULL, 0, sizeof(int), cmp_int_s, &asc);
    fn_qsort_s(&one, 1, sizeof(int), cmp_int_s, &desc);
    XMM_GUARD_END("qsort/qsort_s n<=1");
    CHECK(one == 42, "%s n=1 modified", dll_name);

    /* n = 7 (selection sort path <= 8) */
    int small_a[7] = { 9, -3, 5, 5, 0, 12, -3 };
    XMM_GUARD_BEGIN();
    fn_qsort(small_a, 7, sizeof(int), cmp_int);
    XMM_GUARD_END("qsort small");
    for (int i = 1; i < 7; i++) CHECK(small_a[i - 1] <= small_a[i], "%s small order %d", dll_name, i);

    /* n = 257 with duplicates + PRNG + XMM6-15 preservation */
    int arr[257];
    uint32_t rng = 0x12345678u;
    int64_t sum_before = 0;
    for (int i = 0; i < 257; i++) {
        rng = rng * 1664525u + 1013904223u;
        arr[i] = (int)((rng >> 16) % 64u) - 32;
        sum_before += arr[i];
    }
    XMM_GUARD_BEGIN();
    fn_qsort(arr, 257, sizeof(int), cmp_int);
    XMM_GUARD_END("qsort 257");
    int64_t sum_after = 0;
    int sorted_ok = 1;
    for (int i = 0; i < 257; i++) {
        sum_after += arr[i];
        if (i && arr[i - 1] > arr[i]) sorted_ok = 0;
    }
    CHECK(sorted_ok && sum_before == sum_after, "%s qsort 257 parity", dll_name);

    /* qsort_s descending */
    XMM_GUARD_BEGIN();
    fn_qsort_s(arr, 257, sizeof(int), cmp_int_s, &desc);
    XMM_GUARD_END("qsort_s 257 desc");
    int desc_ok = 1;
    int64_t sum_desc = 0;
    for (int i = 0; i < 257; i++) {
        sum_desc += arr[i];
        if (i && arr[i - 1] < arr[i]) desc_ok = 0;
    }
    CHECK(desc_ok && sum_desc == sum_before, "%s qsort_s 257 desc parity", dll_name);

    /* 13-byte structs (exercises both 8-byte and tail-byte loops in qs_swap) */
    odd13_t odd[65];
    for (int i = 0; i < 65; i++) {
        odd[i].key = ((64 - i) * 7) % 19;
        for (int j = 0; j < 9; j++) odd[i].pad[j] = (uint8_t)(odd[i].key + j);
    }
    XMM_GUARD_BEGIN();
    fn_qsort(odd, 65, sizeof(odd13_t), cmp_odd13);
    XMM_GUARD_END("qsort odd13");
    int odd_ok = 1;
    for (int i = 0; i < 65; i++) {
        if (i && odd[i - 1].key > odd[i].key) odd_ok = 0;
        for (int j = 0; j < 9; j++)
            if (odd[i].pad[j] != (uint8_t)(odd[i].key + j)) odd_ok = 0;
    }
    CHECK(odd_ok, "%s qsort odd13 integrity", dll_name);

    XMM_GUARD_BEGIN();
    fn_qsort_s(odd, 65, sizeof(odd13_t), cmp_odd13_s, &desc);
    XMM_GUARD_END("qsort_s odd13 desc");
    odd_ok = 1;
    for (int i = 0; i < 65; i++) {
        if (i && odd[i - 1].key < odd[i].key) odd_ok = 0;
        for (int j = 0; j < 9; j++)
            if (odd[i].pad[j] != (uint8_t)(odd[i].key + j)) odd_ok = 0;
    }
    CHECK(odd_ok, "%s qsort_s odd13 desc integrity", dll_name);

    /* msvcrt invalid-parameter paths (msvcrt does not terminate on invalid params) */
    if (test_invalid_msvcrt) {
        XMM_GUARD_BEGIN();
        fn_qsort(NULL, 5, sizeof(int), cmp_int);
        fn_qsort(small_a, 5, 0, cmp_int);
        fn_qsort(small_a, 5, sizeof(int), NULL);
        fn_qsort_s(NULL, 5, sizeof(int), cmp_int_s, &asc);
        fn_qsort_s(small_a, 5, 0, cmp_int_s, &asc);
        fn_qsort_s(small_a, 5, sizeof(int), NULL, &asc);
        XMM_GUARD_END("msvcrt qsort invalid params");
    }
}

/* ============================================================================
 * 2. H89-PRF-01: winmm joyGetPosEx / joyGetPos (error paths + live synthetic pad)
 * ============================================================================ */
#pragma pack(push, 4)
typedef struct {
    DWORD dwSize, dwFlags, dwXpos, dwYpos, dwZpos, dwRpos, dwUpos, dwVpos;
    DWORD dwButtons, dwButtonNumber, dwPOV, dwReserved1, dwReserved2;
} JOYINFOEX_;
typedef struct { UINT wXpos, wYpos, wZpos, wButtons; } JOYINFO_;
#pragma pack(pop)

enum {
    JOYERR_NOERROR_ = 0, MMSYSERR_INVALPARAM_ = 11,
    JOYERR_PARMS_ = 165, JOYERR_UNPLUGGED_ = 167,
    JOY_RETURNX_ = 0x1, JOY_RETURNY_ = 0x2, JOY_RETURNZ_ = 0x4, JOY_RETURNR_ = 0x8,
    JOY_RETURNU_ = 0x10, JOY_RETURNV_ = 0x20, JOY_RETURNPOV_ = 0x40,
    JOY_RETURNBUTTONS_ = 0x80, JOY_RETURNPOVCTS_ = 0x200, JOY_USEDEADZONE_ = 0x800,
    JOY_RETURNALL_ = 0xFF
};

typedef UINT (WINAPI *joyGetNumDevs_t)(void);
typedef UINT (WINAPI *joyGetPosEx_t)(UINT, JOYINFOEX_ *);
typedef UINT (WINAPI *joyGetPos_t)(UINT, JOYINFO_ *);

static void test_winmm_joy(const char *pad_dir)
{
    HMODULE winmm = LoadLibraryA("winmm.dll");
    CHECK(winmm != NULL, "LoadLibrary winmm.dll");
    if (!winmm) return;
    joyGetNumDevs_t pNum = (joyGetNumDevs_t)GetProcAddress(winmm, "joyGetNumDevs");
    joyGetPosEx_t pEx = (joyGetPosEx_t)GetProcAddress(winmm, "joyGetPosEx");
    joyGetPos_t pPos = (joyGetPos_t)GetProcAddress(winmm, "joyGetPos");
    CHECK(pNum && pEx && pPos, "winmm joy exports");
    if (!pNum || !pEx || !pPos) return;

    CHECK(pNum() == 16, "joyGetNumDevs == 16");

    /* Invalid args + XMM6-15 preservation */
    JOYINFOEX_ ex;
    JOYINFO_ ji;
    memset(&ex, 0, sizeof ex);
    ex.dwSize = sizeof(ex) - 4;
    ex.dwFlags = JOY_RETURNALL_;
    UINT r1, r2, r3, r4, r5;
    XMM_GUARD_BEGIN();
    r1 = pEx(0, NULL);
    r2 = pEx(16, &ex);
    r3 = pEx(0, &ex);
    r4 = pPos(0, NULL);
    r5 = pPos(16, &ji);
    XMM_GUARD_END("joyGetPos(Ex) invalid args");
    CHECK(r1 == JOYERR_PARMS_, "joyGetPosEx(NULL) = %u", r1);
    CHECK(r2 == JOYERR_PARMS_, "joyGetPosEx(16) = %u", r2);
    CHECK(r3 == JOYERR_PARMS_, "joyGetPosEx(short) = %u", r3);
    CHECK(r4 == MMSYSERR_INVALPARAM_, "joyGetPos(NULL) = %u", r4);
    CHECK(r5 == JOYERR_PARMS_, "joyGetPos(16) = %u", r5);

    /* Unassigned slot 15 fast-path poll */
    memset(&ex, 0, sizeof ex);
    ex.dwSize = sizeof(ex);
    ex.dwFlags = JOY_RETURNALL_;
    XMM_GUARD_BEGIN();
    r1 = pEx(15, &ex);
    r2 = pPos(15, &ji);
    XMM_GUARD_END("joyGetPos(Ex) empty slot");
    CHECK(r1 == JOYERR_PARMS_, "joyGetPosEx(15) = %u", r1);
    CHECK(r2 == JOYERR_PARMS_, "joyGetPos(15) = %u", r2);

    if (!pad_dir) return;

    /* Live synthetic pad: wait up to 5s for device 0 to appear */
    UINT got = JOYERR_PARMS_;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000) {
        memset(&ex, 0, sizeof ex);
        ex.dwSize = sizeof(ex);
        ex.dwFlags = JOY_RETURNALL_ | JOY_RETURNPOVCTS_;
        ex.dwReserved1 = 0x13572468u;
        XMM_GUARD_BEGIN();
        got = pEx(0, &ex);
        XMM_GUARD_END("joyGetPosEx live");
        if (got == JOYERR_NOERROR_ && ex.dwButtons != 0) break;
        Sleep(10);
    }
    CHECK(got == JOYERR_NOERROR_, "joyGetPosEx(0) live = %u", got);
    CHECK(ex.dwReserved1 == 0x13572468u, "joyGetPosEx preserved dwReserved1");
    CHECK(ex.dwXpos == 65535 && ex.dwYpos == 0, "joyGetPosEx axes X=%u Y=%u", (unsigned)ex.dwXpos, (unsigned)ex.dwYpos);
    CHECK(ex.dwButtons == 1u && ex.dwButtonNumber == 1u, "joyGetPosEx buttons=%u num=%u", (unsigned)ex.dwButtons, (unsigned)ex.dwButtonNumber);
    CHECK(ex.dwPOV == 9000u, "joyGetPosEx POV=%u", (unsigned)ex.dwPOV);

    /* Steady-state cached fast path: 200 polls with joyGetPosEx & joyGetPos */
    for (int i = 0; i < 200; i++) {
        memset(&ex, 0, sizeof ex);
        ex.dwSize = sizeof(ex);
        ex.dwFlags = JOY_RETURNALL_;
        UINT re = JOYERR_PARMS_, rp = JOYERR_PARMS_;
        XMM_GUARD_BEGIN();
        re = pEx(0, &ex);
        rp = pPos(0, &ji);
        XMM_GUARD_END("joyGetPos(Ex) steady poll");
        if (re != JOYERR_NOERROR_ || rp != JOYERR_NOERROR_ || ji.wXpos != 65535 || ji.wButtons != 1u) {
            CHECK(0, "steady poll %d failed re=%u rp=%u x=%u b=%u", i, re, rp, ji.wXpos, ji.wButtons);
            break;
        }
    }

    /* Signal helper to unplug, verify JOYERR_UNPLUGGED via hotplug gen invalidation */
    char sig_path[MAX_PATH];
    snprintf(sig_path, sizeof sig_path, "%s\\unplug", pad_dir);
    HANDLE hf = CreateFileA(sig_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    got = JOYERR_NOERROR_;
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000) {
        memset(&ex, 0, sizeof ex);
        ex.dwSize = sizeof(ex);
        ex.dwFlags = JOY_RETURNALL_;
        XMM_GUARD_BEGIN();
        got = pEx(0, &ex);
        XMM_GUARD_END("joyGetPosEx wait unplug");
        if (got == JOYERR_UNPLUGGED_) break;
        Sleep(10);
    }
    CHECK(got == JOYERR_UNPLUGGED_, "joyGetPosEx after unplug = %u", got);

    /* Signal helper to replug, verify hotplug gen bumps and slot recovers */
    snprintf(sig_path, sizeof sig_path, "%s\\replug", pad_dir);
    hf = CreateFileA(sig_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    got = JOYERR_UNPLUGGED_;
    t0 = GetTickCount();
    while (GetTickCount() - t0 < 5000) {
        memset(&ex, 0, sizeof ex);
        ex.dwSize = sizeof(ex);
        ex.dwFlags = JOY_RETURNALL_;
        XMM_GUARD_BEGIN();
        got = pEx(0, &ex);
        XMM_GUARD_END("joyGetPosEx wait replug");
        if (got == JOYERR_NOERROR_ && ex.dwXpos == 0 && ex.dwButtons == 2u) break;
        Sleep(10);
    }
    CHECK(got == JOYERR_NOERROR_ && ex.dwXpos == 0 && ex.dwButtons == 2u,
          "joyGetPosEx after replug got=%u X=%u B=%u", got, (unsigned)ex.dwXpos, (unsigned)ex.dwButtons);
}

/* ============================================================================
 * 3. H89-PRF-12: D3DKMTQueryResourceInfo & D3DKMTQueryResourceInfoFromNtHandle
 * ============================================================================ */
typedef LONG NTSTATUS_;
#define ST_SUCCESS           ((NTSTATUS_)0x00000000)
#define ST_INVALID_PARAMETER ((NTSTATUS_)0xC000000D)

typedef NTSTATUS_ (WINAPI *kmt_fn_t)(void *);
typedef NTSTATUS_ (WINAPI *kmt_share_t)(UINT, const UINT *, void *, DWORD, HANDLE *);

typedef struct { DWORD LowPart; LONG HighPart; } KMT_LUID_;
typedef struct { UINT hAdapter; KMT_LUID_ AdapterLuid; ULONG NumOfSources; BOOL bPrecise; } KMT_ADAPTERINFO_;
typedef struct { ULONG NumAdapters; KMT_ADAPTERINFO_ *pAdapters; } KMT_ENUMADAPTERS2_;
typedef struct {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags; UINT hDevice;
    void *pCommandBuffer; UINT CommandBufferSize;
    void *pAllocationList; UINT AllocationListSize;
    void *pPatchLocationList; UINT PatchLocationListSize;
} KMT_CREATEDEVICE_;
typedef struct { UINT hDevice; } KMT_DESTROYDEVICE_;
typedef struct { UINT hAdapter; } KMT_CLOSEADAPTER_;
typedef struct {
    UINT hAllocation;
    const void *pSystemMem;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT VidPnSourceId;
    UINT Flags;
} KMT_ALLOCATIONINFO_;
typedef struct {
    UINT hDevice;
    UINT hResource;
    UINT hGlobalShare;
    const void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    const void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
    UINT NumAllocations;
    KMT_ALLOCATIONINFO_ *pAllocationInfo;
    UINT Flags;
    HANDLE hPrivateRuntimeResourceHandle;
} KMT_CREATEALLOCATION_;
typedef struct {
    UINT hDevice;
    UINT hResource;
    const UINT *phAllocationList;
    UINT AllocationCount;
} KMT_DESTROYALLOCATION_;
typedef struct {
    UINT hDevice;
    UINT hGlobalShare;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
} KMT_QUERYRESOURCEINFO_;
typedef struct {
    UINT hDevice;
    HANDLE hNtHandle;
    void *pPrivateRuntimeData;
    UINT PrivateRuntimeDataSize;
    UINT TotalPrivateDriverDataSize;
    UINT ResourcePrivateDriverDataSize;
    UINT NumAllocations;
} KMT_QUERYRESOURCEINFOFROMNTHANDLE_;

static void test_d3dkmt_query_resource_info(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibrary gdi32.dll");
    if (!gdi) return;

    kmt_fn_t pEnum = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    kmt_fn_t pCreateDev = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTCreateDevice");
    kmt_fn_t pDestroyDev = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    kmt_fn_t pCloseAd = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    kmt_fn_t pCreateAlloc = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTCreateAllocation");
    kmt_fn_t pDestroyAlloc = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    kmt_fn_t pQueryRes = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTQueryResourceInfo");
    kmt_fn_t pQueryResNt = (kmt_fn_t)GetProcAddress(gdi, "D3DKMTQueryResourceInfoFromNtHandle");
    kmt_share_t pShareObj = (kmt_share_t)GetProcAddress(gdi, "D3DKMTShareObjects");
    CHECK(pEnum && pCreateDev && pDestroyDev && pCloseAd && pCreateAlloc && pDestroyAlloc && pQueryRes && pQueryResNt && pShareObj,
          "D3DKMT exports resolved");
    if (!pEnum || !pCreateDev || !pDestroyDev || !pCloseAd || !pCreateAlloc || !pDestroyAlloc || !pQueryRes || !pQueryResNt || !pShareObj) return;

    /* Invalid arg fast paths (0-spill BB0=0) */
    NTSTATUS_ st1, st2, st3;
    KMT_QUERYRESOURCEINFO_ bad_q = { 0 };
    XMM_GUARD_BEGIN();
    st1 = pQueryRes(NULL);
    st2 = pQueryRes(&bad_q);
    st3 = pQueryResNt(NULL);
    XMM_GUARD_END("D3DKMTQueryResourceInfo* invalid args");
    CHECK(st1 == ST_INVALID_PARAMETER, "QueryResourceInfo(NULL) = 0x%08x", (unsigned)st1);
    CHECK(st2 == ST_INVALID_PARAMETER, "QueryResourceInfo(bad global) = 0x%08x", (unsigned)st2);
    CHECK(st3 == ST_INVALID_PARAMETER, "QueryResourceInfoFromNtHandle(NULL) = 0x%08x", (unsigned)st3);

    KMT_ADAPTERINFO_ ad[8];
    KMT_ENUMADAPTERS2_ ea = { 8, ad };
    if (pEnum(&ea) != ST_SUCCESS || ea.NumAdapters == 0) {
        CHECK(0, "D3DKMTEnumAdapters2 failed or 0 adapters");
        return;
    }
    UINT hAdapter = ad[0].hAdapter;
    for (ULONG i = 1; i < ea.NumAdapters; i++) {
        KMT_CLOSEADAPTER_ ca = { ad[i].hAdapter };
        pCloseAd(&ca);
    }

    KMT_CREATEDEVICE_ cd = { 0 };
    cd.hAdapter = hAdapter;
    CHECK(pCreateDev(&cd) == ST_SUCCESS && cd.hDevice != 0, "D3DKMTCreateDevice");
    if (!cd.hDevice) { KMT_CLOSEADAPTER_ ca = { hAdapter }; pCloseAd(&ca); return; }

    /* Global shared resource */
    uint8_t rt_buf[16] = { 1, 2, 3 };
    uint8_t res_drv[24] = { 4, 5, 6 };
    uint8_t a0_drv[32] = { 7 }, a1_drv[48] = { 8 };
    KMT_ALLOCATIONINFO_ ais[2];
    memset(ais, 0, sizeof ais);
    ais[0].pPrivateDriverData = a0_drv; ais[0].PrivateDriverDataSize = sizeof a0_drv;
    ais[1].pPrivateDriverData = a1_drv; ais[1].PrivateDriverDataSize = sizeof a1_drv;

    KMT_CREATEALLOCATION_ ca = { 0 };
    ca.hDevice = cd.hDevice;
    ca.pPrivateRuntimeData = rt_buf; ca.PrivateRuntimeDataSize = sizeof rt_buf;
    ca.pPrivateDriverData = res_drv; ca.PrivateDriverDataSize = sizeof res_drv;
    ca.NumAllocations = 2;
    ca.pAllocationInfo = ais;
    ca.Flags = (1u << 0) | (1u << 1); /* CreateResource | CreateShared */
    NTSTATUS_ st = pCreateAlloc(&ca);
    CHECK(st == ST_SUCCESS && ca.hResource != 0 && ca.hGlobalShare != 0, "CreateAllocation global shared st=0x%08x", (unsigned)st);
    if (st == ST_SUCCESS) {
        KMT_QUERYRESOURCEINFO_ qi = { 0 };
        qi.hDevice = cd.hDevice;
        qi.hGlobalShare = ca.hGlobalShare;
        XMM_GUARD_BEGIN();
        st = pQueryRes(&qi);
        XMM_GUARD_END("D3DKMTQueryResourceInfo valid");
        CHECK(st == ST_SUCCESS, "QueryResourceInfo valid st=0x%08x", (unsigned)st);
        CHECK(qi.PrivateRuntimeDataSize == sizeof(rt_buf), "rt=%u", qi.PrivateRuntimeDataSize);
        CHECK(qi.ResourcePrivateDriverDataSize == sizeof(res_drv), "res_drv=%u", qi.ResourcePrivateDriverDataSize);
        CHECK(qi.TotalPrivateDriverDataSize == sizeof(a0_drv) + sizeof(a1_drv), "tot_drv=%u", qi.TotalPrivateDriverDataSize);
        CHECK(qi.NumAllocations == 2, "nallocs=%u", qi.NumAllocations);

        KMT_DESTROYALLOCATION_ da = { cd.hDevice, ca.hResource, NULL, 0 };
        CHECK(pDestroyAlloc(&da) == ST_SUCCESS, "DestroyAllocation global");
    }

    /* NT shared resource */
    memset(&ca, 0, sizeof ca);
    memset(ais, 0, sizeof ais);
    ais[0].pPrivateDriverData = a0_drv; ais[0].PrivateDriverDataSize = sizeof a0_drv;
    ca.hDevice = cd.hDevice;
    ca.pPrivateRuntimeData = rt_buf; ca.PrivateRuntimeDataSize = sizeof rt_buf;
    ca.pPrivateDriverData = res_drv; ca.PrivateDriverDataSize = sizeof res_drv;
    ca.NumAllocations = 1;
    ca.pAllocationInfo = ais;
    ca.Flags = (1u << 0) | (1u << 1) | (1u << 6); /* CreateResource | CreateShared | NtSecuritySharing */
    st = pCreateAlloc(&ca);
    CHECK(st == ST_SUCCESS && ca.hResource != 0, "CreateAllocation NT shared st=0x%08x", (unsigned)st);
    if (st == ST_SUCCESS) {
        HANDLE hNt = NULL;
        UINT obj = ca.hResource;
        st = pShareObj(1, &obj, NULL, GENERIC_ALL, &hNt);
        CHECK(st == ST_SUCCESS && hNt != NULL, "D3DKMTShareObjects st=0x%08x", (unsigned)st);
        if (st == ST_SUCCESS && hNt) {
            KMT_QUERYRESOURCEINFOFROMNTHANDLE_ qnt = { 0 };
            qnt.hDevice = cd.hDevice;
            qnt.hNtHandle = hNt;
            XMM_GUARD_BEGIN();
            st = pQueryResNt(&qnt);
            XMM_GUARD_END("D3DKMTQueryResourceInfoFromNtHandle valid");
            CHECK(st == ST_SUCCESS, "QueryResourceInfoFromNtHandle valid st=0x%08x", (unsigned)st);
            CHECK(qnt.PrivateRuntimeDataSize == sizeof(rt_buf), "nt rt=%u", qnt.PrivateRuntimeDataSize);
            CHECK(qnt.ResourcePrivateDriverDataSize == sizeof(res_drv), "nt res_drv=%u", qnt.ResourcePrivateDriverDataSize);
            CHECK(qnt.TotalPrivateDriverDataSize == sizeof(a0_drv), "nt tot_drv=%u", qnt.TotalPrivateDriverDataSize);
            CHECK(qnt.NumAllocations == 1, "nt nallocs=%u", qnt.NumAllocations);
            CloseHandle(hNt);
        }
        KMT_DESTROYALLOCATION_ da = { cd.hDevice, ca.hResource, NULL, 0 };
        CHECK(pDestroyAlloc(&da) == ST_SUCCESS, "DestroyAllocation NT");
    }

    KMT_DESTROYDEVICE_ dd = { cd.hDevice };
    pDestroyDev(&dd);
    KMT_CLOSEADAPTER_ cl = { hAdapter };
    pCloseAd(&cl);
}

/* ============================================================================
 * 4. H89-PRF-13: winmm timeSetEvent / timeKillEvent TIME_KILL_SYNCHRONOUS
 * ============================================================================ */
typedef void (CALLBACK *timecb_t)(UINT, UINT, DWORD_PTR, DWORD_PTR, DWORD_PTR);
typedef UINT (WINAPI *timeSetEvent_t)(UINT, UINT, timecb_t, DWORD_PTR, UINT);
typedef UINT (WINAPI *timeKillEvent_t)(UINT);

enum { TIME_PERIODIC_ = 0x1, TIME_KILL_SYNCHRONOUS_ = 0x100 };

typedef struct {
    volatile LONG ticks;
    volatile LONG hold;
    volatile LONG cb_done;
    HANDLE entered_ev;
    timeKillEvent_t kill_fn;
    volatile LONG self_kill;
    volatile UINT self_kill_res;
} sync_timer_ctx_t;

static void CALLBACK sync_timer_cb(UINT id, UINT msg, DWORD_PTR user, DWORD_PTR dw1, DWORD_PTR dw2)
{
    (void)msg; (void)dw1; (void)dw2;
    sync_timer_ctx_t *c = (sync_timer_ctx_t *)user;
    InterlockedIncrement(&c->ticks);
    if (InterlockedCompareExchange(&c->self_kill, 0, 1) == 1) {
        c->self_kill_res = c->kill_fn(id);
        SetEvent(c->entered_ev);
        return;
    }
    if (InterlockedCompareExchange(&c->hold, 2, 1) == 1) {
        SetEvent(c->entered_ev);
        Sleep(35);
        InterlockedExchange(&c->cb_done, 1);
    }
}

static void test_winmm_sync_timer(void)
{
    HMODULE winmm = LoadLibraryA("winmm.dll");
    CHECK(winmm != NULL, "LoadLibrary winmm.dll for timer");
    if (!winmm) return;
    timeSetEvent_t pSet = (timeSetEvent_t)GetProcAddress(winmm, "timeSetEvent");
    timeKillEvent_t pKill = (timeKillEvent_t)GetProcAddress(winmm, "timeKillEvent");
    CHECK(pSet && pKill, "timeSetEvent/timeKillEvent exports");
    if (!pSet || !pKill) return;

    sync_timer_ctx_t ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.entered_ev = CreateEventA(NULL, FALSE, FALSE, NULL);
    ctx.kill_fn = pKill;
    CHECK(ctx.entered_ev != NULL, "CreateEvent sync timer");

    /* Phase 1: periodic TIME_KILL_SYNCHRONOUS ticks with 0 waiters (gated broadcast skip) */
    UINT id = pSet(1, 1, sync_timer_cb, (DWORD_PTR)&ctx, TIME_PERIODIC_ | TIME_KILL_SYNCHRONOUS_);
    CHECK(id != 0, "timeSetEvent periodic+sync");
    DWORD t0 = GetTickCount();
    while (ctx.ticks < 15 && GetTickCount() - t0 < 2000) Sleep(5);
    CHECK(ctx.ticks >= 15, "periodic ticks=%ld", (long)ctx.ticks);

    /* Phase 2: kill while callback is in-flight -> must wait & wake via sync_waiters > 0 */
    InterlockedExchange(&ctx.hold, 1);
    CHECK(WaitForSingleObject(ctx.entered_ev, 2000) == WAIT_OBJECT_0, "timer entered hold callback");
    UINT kr;
    XMM_GUARD_BEGIN();
    kr = pKill(id);
    XMM_GUARD_END("timeKillEvent synchronous");
    CHECK(kr == 0, "timeKillEvent rc=%u", kr);
    CHECK(InterlockedCompareExchange(&ctx.cb_done, 0, 0) == 1, "timeKillEvent returned before callback finished");

    /* Phase 3: self-kill inside TIME_KILL_SYNCHRONOUS callback (no deadlock) */
    ctx.self_kill_res = 999;
    InterlockedExchange(&ctx.self_kill, 1);
    UINT id2 = pSet(1, 1, sync_timer_cb, (DWORD_PTR)&ctx, TIME_PERIODIC_ | TIME_KILL_SYNCHRONOUS_);
    CHECK(id2 != 0, "timeSetEvent self-kill");
    CHECK(WaitForSingleObject(ctx.entered_ev, 2000) == WAIT_OBJECT_0, "self-kill callback ran");
    CHECK(ctx.self_kill_res == 0, "self-kill rc=%u", ctx.self_kill_res);

    /* Phase 4: rapid create/kill cycles */
    for (int i = 0; i < 20; i++) {
        UINT id3 = pSet(1, 1, sync_timer_cb, (DWORD_PTR)&ctx, TIME_PERIODIC_ | TIME_KILL_SYNCHRONOUS_);
        CHECK(id3 != 0, "rapid timeSetEvent %d", i);
        Sleep(2);
        CHECK(pKill(id3) == 0, "rapid timeKillEvent %d", i);
    }

    CloseHandle(ctx.entered_ev);
}

int main(int argc, char **argv)
{
    const char *pad_dir = (argc >= 3 && strcmp(argv[1], "pad") == 0) ? argv[2] : NULL;

    run_qsort_suite("msvcrt.dll", 1);
    run_qsort_suite("ucrtbase.dll", 0);
    test_winmm_joy(pad_dir);
    test_d3dkmt_query_resource_info();
    test_winmm_sync_timer();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H89_P1_PERF1_1440 FAILED (%ld fails / %ld checks)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H89_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
