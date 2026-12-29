/*
 * test_p3_heap_crt_sec_w3u_1440:
 *   1. H33-PERF-16 + HOT-2b: HeapCreate/HeapAlloc LFH, HeapLock/HeapUnlock/RtlLockHeap/RtlUnlockHeap
 *      (HEAP_NO_SERIALIZE, recursive lock/unlock, LastError preservation, multi-thread exclusion).
 *   2. CRTN-3 / CRTN-3b: msvcrt/ucrtbase 0-spill math fast paths (lround*, llround*, lrint*, llrint*,
 *      logb, _logb, frexp, frexpf, fdim, modf, modff, _copysign) and boundary/NaN/Inf edge cases.
 *   3. RMB-3: NtGdiGetDCObject(hdc, 0x090000) returns OBJ_COLORSPACE (not bitmap); 0x050000 returns bitmap.
 *   4. SD-210: NtCreateToken without SeCreateTokenPrivilege returns STATUS_PRIVILEGE_NOT_HELD (0xC0000061).
 *   5. SEC-26: ReplaceFileW (tt_sd_file_copy) succeeds cleanly without a 64 KiB guest-stack frame.
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <float.h>
#include <limits.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef BOOLEAN (WINAPI *rtl_lock_heap_t)(HANDLE);
typedef BOOLEAN (WINAPI *rtl_unlock_heap_t)(HANDLE);

struct lock_ctx {
    HANDLE heap;
    HANDLE ready;
    volatile LONG acquired;
};

static DWORD WINAPI contender_thread(void *arg)
{
    struct lock_ctx *c = (struct lock_ctx *)arg;
    SetEvent(c->ready);
    if (!HeapLock(c->heap)) return 1;
    InterlockedExchange(&c->acquired, 1);
    if (!HeapUnlock(c->heap)) return 2;
    return 0;
}

static void test_heap_lock_and_alloc(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    rtl_lock_heap_t pRtlLockHeap = (rtl_lock_heap_t)GetProcAddress(ntdll, "RtlLockHeap");
    rtl_unlock_heap_t pRtlUnlockHeap = (rtl_unlock_heap_t)GetProcAddress(ntdll, "RtlUnlockHeap");
    CHECK(pRtlLockHeap && pRtlUnlockHeap, "RtlLockHeap/RtlUnlockHeap missing");

    /* Invalid handle error handling & LastError preservation */
    SetLastError(0x11223344u);
    CHECK(!HeapLock(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "HeapLock(NULL) err=%lu", GetLastError());
    SetLastError(0x11223344u);
    CHECK(!HeapUnlock(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "HeapUnlock(NULL) err=%lu", GetLastError());
    SetLastError(0x12345678u);
    CHECK(!pRtlLockHeap(NULL) && GetLastError() == 0x12345678u, "RtlLockHeap(NULL) clobbered err=%lu", GetLastError());
    CHECK(!pRtlUnlockHeap(NULL) && GetLastError() == 0x12345678u, "RtlUnlockHeap(NULL) clobbered err=%lu", GetLastError());

    /* HEAP_NO_SERIALIZE private heap: fast-path lock/unlock */
    HANDLE hns = HeapCreate(HEAP_NO_SERIALIZE, 0, 0);
    CHECK(hns != NULL, "HeapCreate(HEAP_NO_SERIALIZE) failed");
    if (hns) {
        CHECK(HeapLock(hns), "HeapLock(noser)");
        CHECK(HeapUnlock(hns), "HeapUnlock(noser)");
        SetLastError(0x23456789u);
        CHECK(pRtlLockHeap(hns) && GetLastError() == 0x23456789u, "RtlLockHeap(noser)");
        CHECK(pRtlUnlockHeap(hns) && GetLastError() == 0x23456789u, "RtlUnlockHeap(noser)");
        void *p = HeapAlloc(hns, HEAP_ZERO_MEMORY, 64);
        CHECK(p != NULL, "HeapAlloc(noser)");
        if (p) HeapFree(hns, 0, p);
        CHECK(HeapDestroy(hns), "HeapDestroy(noser)");
    }

    /* Serialized private heap: LFH activation (HOT-2b) + recursive lock/unlock + contention */
    HANDLE hp = HeapCreate(0, 0, 0);
    CHECK(hp != NULL, "HeapCreate(0) failed");
    if (!hp) return;

    void *ptrs[32];
    for (int i = 0; i < 32; i++) {
        ptrs[i] = HeapAlloc(hp, HEAP_ZERO_MEMORY, 48);
        CHECK(ptrs[i] != NULL, "HeapAlloc private #%d", i);
        if (ptrs[i]) memset(ptrs[i], (unsigned char)(0xA0 + i), 48);
    }
    for (int i = 0; i < 32; i++) {
        if (ptrs[i]) {
            CHECK(((unsigned char *)ptrs[i])[0] == (unsigned char)(0xA0 + i), "private data #%d", i);
            CHECK(HeapFree(hp, 0, ptrs[i]), "HeapFree private #%d", i);
        }
    }

    /* Unlock when not owner */
    SetLastError(0x33445566u);
    CHECK(!HeapUnlock(hp) && GetLastError() == ERROR_NOT_OWNER, "HeapUnlock unlocked err=%lu", GetLastError());
    SetLastError(0x33445566u);
    CHECK(!pRtlUnlockHeap(hp) && GetLastError() == 0x33445566u, "RtlUnlockHeap unlocked err=%lu", GetLastError());

    /* Nested lock/unlock mixing HeapLock/RtlLockHeap + cross-thread exclusion */
    CHECK(HeapLock(hp), "HeapLock #1");
    SetLastError(0x44556677u);
    CHECK(pRtlLockHeap(hp) && GetLastError() == 0x44556677u, "RtlLockHeap nested #2");
    CHECK(HeapLock(hp), "HeapLock nested #3");

    struct lock_ctx ctx = { hp, CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE th = CreateThread(NULL, 0, contender_thread, &ctx, 0, NULL);
    CHECK(th != NULL && ctx.ready != NULL, "CreateThread contender");
    WaitForSingleObject(ctx.ready, 5000);
    Sleep(20);
    CHECK(InterlockedCompareExchange(&ctx.acquired, 0, 0) == 0, "contender acquired while locked (depth 3)");

    CHECK(HeapUnlock(hp), "HeapUnlock nested #3");
    Sleep(10);
    CHECK(InterlockedCompareExchange(&ctx.acquired, 0, 0) == 0, "contender acquired while locked (depth 2)");

    SetLastError(0x55667788u);
    CHECK(pRtlUnlockHeap(hp) && GetLastError() == 0x55667788u, "RtlUnlockHeap nested #2");
    Sleep(10);
    CHECK(InterlockedCompareExchange(&ctx.acquired, 0, 0) == 0, "contender acquired while locked (depth 1)");

    CHECK(HeapUnlock(hp), "HeapUnlock final #1");
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "contender wait");
    DWORD rc = 99;
    GetExitCodeThread(th, &rc);
    CHECK(rc == 0 && InterlockedCompareExchange(&ctx.acquired, 0, 0) == 1, "contender rc=%lu acq=%ld", rc, ctx.acquired);
    CloseHandle(th);
    CloseHandle(ctx.ready);

    CHECK(HeapDestroy(hp), "HeapDestroy(hp)");
}

static void test_crt_math(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(ucrt && msvcrt, "LoadLibrary ucrtbase/msvcrt");
    if (!ucrt || !msvcrt) return;

    LONG (__cdecl *p_lround)(double) = (void *)GetProcAddress(ucrt, "lround");
    long long (__cdecl *p_llround)(double) = (void *)GetProcAddress(ucrt, "llround");
    LONG (__cdecl *p_lroundf)(float) = (void *)GetProcAddress(ucrt, "lroundf");
    long long (__cdecl *p_llroundf)(float) = (void *)GetProcAddress(ucrt, "llroundf");
    LONG (__cdecl *p_lrint)(double) = (void *)GetProcAddress(ucrt, "lrint");
    long long (__cdecl *p_llrint)(double) = (void *)GetProcAddress(ucrt, "llrint");
    LONG (__cdecl *p_lrintf)(float) = (void *)GetProcAddress(ucrt, "lrintf");
    long long (__cdecl *p_llrintf)(float) = (void *)GetProcAddress(ucrt, "llrintf");
    double (__cdecl *p_u_logb)(double) = (void *)GetProcAddress(ucrt, "logb");
    double (__cdecl *p_m_logb)(double) = (void *)GetProcAddress(msvcrt, "_logb");
    double (__cdecl *p_u_frexp)(double, int *) = (void *)GetProcAddress(ucrt, "frexp");
    double (__cdecl *p_m_frexp)(double, int *) = (void *)GetProcAddress(msvcrt, "frexp");
    float (__cdecl *p_m_frexpf)(float, int *) = (void *)GetProcAddress(msvcrt, "frexpf");
    double (__cdecl *p_fdim)(double, double) = (void *)GetProcAddress(ucrt, "fdim");
    double (__cdecl *p_modf)(double, double *) = (void *)GetProcAddress(msvcrt, "modf");
    float (__cdecl *p_modff)(float, float *) = (void *)GetProcAddress(msvcrt, "modff");
    double (__cdecl *p_copysign)(double, double) = (void *)GetProcAddress(msvcrt, "_copysign");

    CHECK(p_lround && p_llround && p_lroundf && p_llroundf, "lround family missing");
    CHECK(p_lrint && p_llrint && p_lrintf && p_llrintf, "lrint family missing");
    CHECK(p_u_logb && p_m_logb && p_u_frexp && p_m_frexp && p_m_frexpf && p_fdim && p_modf && p_modff && p_copysign,
          "math exports missing");
    if (!p_lround || !p_llround || !p_lroundf || !p_llroundf || !p_u_logb || !p_m_logb ||
        !p_u_frexp || !p_m_frexp || !p_m_frexpf || !p_fdim || !p_modf || !p_modff || !p_copysign)
        return;

    /* lround / lroundf / llround / llroundf */
    CHECK(p_lround(0.0) == 0 && p_lround(-0.0) == 0, "lround(0)");
    CHECK(p_lround(0.49999999999999994) == 0 && p_lround(-0.49999999999999994) == 0, "lround(+-0.499..)");
    CHECK(p_lround(0.5) == 1 && p_lround(-0.5) == -1, "lround(+-0.5)");
    CHECK(p_lround(2.5) == 3 && p_lround(-2.5) == -3, "lround(+-2.5)");
    CHECK(p_lround(2147483647.0) == 2147483647L && p_lround(2147483647.4) == 2147483647L, "lround(INT_MAX)");
    CHECK(p_lround(2147483647.5) == 0 && p_lround(-2147483648.0) == (-2147483647L - 1L), "lround(bounds)");
    CHECK(p_lround(-2147483648.5) == 0 && p_lround(NAN) == 0 && p_lround(INFINITY) == 0 && p_lround(-INFINITY) == 0,
          "lround(overflow/specials)");

    CHECK(p_lroundf(0.5f) == 1 && p_lroundf(-0.5f) == -1 && p_lroundf(2.5f) == 3 && p_lroundf(-2.5f) == -3, "lroundf");
    CHECK(p_lroundf(NAN) == 0 && p_lroundf(INFINITY) == 0 && p_lroundf(1e20f) == 0, "lroundf specials");

    CHECK(p_llround(2.5) == 3LL && p_llround(-2.5) == -3LL, "llround(+-2.5)");
    CHECK(p_llround(-9223372036854775808.0) == LLONG_MIN, "llround(LLONG_MIN)");
    CHECK(p_llround(9223372036854775808.0) == 0 && p_llround(NAN) == 0 && p_llround(-INFINITY) == 0, "llround(overflow)");
    CHECK(p_llroundf(2.5f) == 3LL && p_llroundf(-2.5f) == -3LL && p_llroundf(NAN) == 0 && p_llroundf(1e30f) == 0, "llroundf");

    /* lrint / lrintf / llrint / llrintf */
    CHECK(p_lrint(2.5) == 2 && p_lrint(3.5) == 4 && p_lrint(NAN) == 0 && p_lrint(INFINITY) == 0, "lrint");
    CHECK(p_lrintf(2.5f) == 2 && p_lrintf(3.5f) == 4 && p_lrintf(NAN) == 0, "lrintf");
    CHECK(p_llrint(2.5) == 2LL && p_llrintf(-2.5f) == -2LL && p_llrint(INFINITY) == 0, "llrint/llrintf");

    /* logb / _logb */
    CHECK(p_u_logb(1.0) == 0.0 && p_u_logb(-8.0) == 3.0 && p_u_logb(0.25) == -2.0, "ucrt logb normal");
    CHECK(p_u_logb(DBL_MIN) == -1022.0 && p_u_logb(DBL_MAX) == 1023.0, "ucrt logb min/max");
    CHECK(isinf(p_u_logb(0.0)) && signbit(p_u_logb(0.0)), "ucrt logb(0)");
    CHECK(p_m_logb(1.0) == 0.0 && p_m_logb(-8.0) == 3.0 && p_m_logb(0.25) == -2.0, "msvcrt _logb normal");
    CHECK(isinf(p_m_logb(-INFINITY)) && signbit(p_m_logb(-INFINITY)), "msvcrt _logb(-Inf)");

    /* frexp / frexpf */
    int e = -999;
    CHECK(p_u_frexp(1.0, &e) == 0.5 && e == 1, "ucrt frexp(1.0) e=%d", e);
    CHECK(p_u_frexp(0.5, &e) == 0.5 && e == 0, "ucrt frexp(0.5) e=%d", e);
    CHECK(p_u_frexp(-3.0, &e) == -0.75 && e == 2, "ucrt frexp(-3.0) e=%d", e);
    CHECK(p_u_frexp(DBL_MIN, &e) == 0.5 && e == -1021, "ucrt frexp(DBL_MIN) e=%d", e);
    double rmax = p_u_frexp(DBL_MAX, &e);
    CHECK(rmax > 0.999 && rmax < 1.0 && e == 1024, "ucrt frexp(DBL_MAX) r=%g e=%d", rmax, e);
    double rz = p_u_frexp(-0.0, &e);
    CHECK(rz == 0.0 && signbit(rz) && e == 0, "ucrt frexp(-0.0)");
    double mz = p_m_frexp(-0.0, &e);
    CHECK(mz == 0.0 && !signbit(mz) && e == 0, "msvcrt frexp(-0.0)");
    CHECK(p_m_frexp(-3.0, &e) == -0.75 && e == 2, "msvcrt frexp(-3.0)");
    CHECK(p_m_frexpf(-6.0f, &e) == -0.75f && e == 3, "msvcrt frexpf(-6.0f) e=%d", e);
    CHECK(p_m_frexpf(0.0f, &e) == 0.0f && e == 0, "msvcrt frexpf(0.0f)");

    /* fdim */
    CHECK(p_fdim(5.0, 2.0) == 3.0 && p_fdim(2.0, 5.0) == 0.0 && !signbit(p_fdim(2.0, 5.0)), "fdim basic");
    CHECK(p_fdim(3.0, 3.0) == 0.0 && p_fdim(-1.0, -5.0) == 4.0, "fdim eq/neg");
    CHECK(isnan(p_fdim(NAN, 1.0)) && isnan(p_fdim(1.0, NAN)), "fdim NaN");
    CHECK(isinf(p_fdim(DBL_MAX, -DBL_MAX)), "fdim overflow");

    /* modf / modff / _copysign */
    double ip = 0.0;
    CHECK(p_modf(3.75, &ip) == 0.75 && ip == 3.0, "modf(3.75)");
    float ipf = 0.0f;
    CHECK(p_modff(-2.25f, &ipf) == -0.25f && ipf == -2.0f, "modff(-2.25f)");
    CHECK(p_copysign(3.0, -1.0) == -3.0 && p_copysign(-3.0, 1.0) == 3.0, "_copysign");
}

static void test_win32u_dc_object(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "LoadLibrary win32u.dll");
    if (!w32) return;
    HANDLE (WINAPI *pGetDCObject)(HDC, UINT) = (void *)GetProcAddress(w32, "NtGdiGetDCObject");
    CHECK(pGetDCObject != NULL, "NtGdiGetDCObject missing");
    if (!pGetDCObject) return;

    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    HBITMAP bmp = CreateBitmap(8, 8, 1, 32, NULL);
    CHECK(bmp != NULL, "CreateBitmap");
    HGDIOBJ old_bmp = SelectObject(hdc, bmp);
    CHECK(old_bmp != NULL, "SelectObject(bmp)");

    /* 0x050000 = NTGDI_OBJ_SURF -> bitmap; 0x090000 = color space (NOT bitmap!) */
    HANDLE surf = pGetDCObject(hdc, 0x050000u);
    HANDLE cs = pGetDCObject(hdc, 0x090000u);
    HANDLE cur_cs = GetCurrentObject(hdc, OBJ_COLORSPACE);
    HANDLE gcs = (HANDLE)GetColorSpace(hdc);

    CHECK(surf == bmp, "NtGdiGetDCObject(0x050000)=%p expected bmp=%p", surf, bmp);
    CHECK(cs != NULL && cs != bmp, "NtGdiGetDCObject(0x090000)=%p must be color space, not bmp=%p", cs, bmp);
    CHECK(cs == cur_cs && cs == gcs, "NtGdiGetDCObject(0x090000)=%p cur_cs=%p GetColorSpace=%p", cs, cur_cs, gcs);

    LOGCOLORSPACEW lcs;
    memset(&lcs, 0, sizeof lcs);
    lcs.lcsSignature = 0x50534F43u; /* 'PSOC' */
    lcs.lcsVersion = 0x400;
    lcs.lcsSize = sizeof lcs;
    lcs.lcsCSType = 0x73524742u; /* 'sRGB' */
    lcs.lcsIntent = LCS_GM_IMAGES;
    HCOLORSPACE hcs = CreateColorSpaceW(&lcs);
    CHECK(hcs != NULL, "CreateColorSpaceW err=%lu", GetLastError());
    if (hcs) {
        HCOLORSPACE old_cs = SetColorSpace(hdc, hcs);
        CHECK(old_cs != NULL, "SetColorSpace err=%lu", GetLastError());
        HANDLE cs2 = pGetDCObject(hdc, 0x090000u);
        CHECK(cs2 == (HANDLE)hcs, "NtGdiGetDCObject(0x090000)=%p expected custom hcs=%p", cs2, hcs);
        SetColorSpace(hdc, old_cs);
        DeleteColorSpace(hcs);
    }

    SelectObject(hdc, old_bmp);
    DeleteObject(bmp);
    DeleteDC(hdc);
}

static void test_nt_create_token_priv(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    LONG (WINAPI *pNtCreateToken)(HANDLE *, DWORD, void *, int, void *, void *, void *, void *,
                                  void *, void *, void *, void *, void *) =
        (void *)GetProcAddress(ntdll, "NtCreateToken");
    CHECK(pNtCreateToken != NULL, "NtCreateToken missing");
    if (!pNtCreateToken) return;

    BYTE ev_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 }; /* S-1-1-0 Everyone */
    struct { void *sid; ULONG attrs; } user = { ev_sid, 0 };
    void *pg = ev_sid;
    ULONG none[4] = { 0 };
    LUID auth = { 0x3e7, 0 };
    LARGE_INTEGER never;
    never.QuadPart = 0x7fffffffffffffffLL;
    TOKEN_SOURCE src = { "p3test0", { 0, 0 } };
    HANDLE tok = NULL;
    LONG st = pNtCreateToken(&tok, TOKEN_ALL_ACCESS, NULL, TokenPrimary, &auth, &never,
                             &user, none, none, &pg, &pg, NULL, &src);
    CHECK(st == (LONG)0xC0000061 && tok == NULL, "NtCreateToken without SeCreateTokenPrivilege: st=0x%lx tok=%p",
          (unsigned long)st, tok);
    if (tok) CloseHandle(tok);
}

static void test_replace_file_sd_copy(void)
{
    WCHAR dir[MAX_PATH], dst[MAX_PATH], src[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    swprintf(dst, MAX_PATH, L"%sp3_sd_dst_%lu.tmp", dir, GetCurrentProcessId());
    swprintf(src, MAX_PATH, L"%sp3_sd_src_%lu.tmp", dir, GetCurrentProcessId());

    HANDLE f1 = CreateFileW(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    HANDLE f2 = CreateFileW(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f1 != INVALID_HANDLE_VALUE && f2 != INVALID_HANDLE_VALUE, "CreateFileW dst/src");
    DWORD w = 0;
    WriteFile(f1, "old", 3, &w, NULL);
    WriteFile(f2, "new", 3, &w, NULL);
    CloseHandle(f1);
    CloseHandle(f2);

    CHECK(ReplaceFileW(dst, src, NULL, 0, NULL, NULL), "ReplaceFileW err=%lu", GetLastError());
    HANDLE f3 = CreateFileW(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(f3 != INVALID_HANDLE_VALUE, "open replaced dst");
    if (f3 != INVALID_HANDLE_VALUE) {
        char buf[8] = { 0 };
        DWORD r = 0;
        CHECK(ReadFile(f3, buf, 3, &r, NULL) && r == 3 && memcmp(buf, "new", 3) == 0, "replaced contents");
        CloseHandle(f3);
    }
    DeleteFileW(dst);
    DeleteFileW(src);
}

int main(void)
{
    test_heap_lock_and_alloc();
    test_crt_math();
    test_win32u_dc_object();
    test_nt_create_token_priv();
    test_replace_file_sd_copy();
    if (g_fails) {
        fprintf(stderr, "TEST_P3_HEAP_CRT_SEC_W3U_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_P3_HEAP_CRT_SEC_W3U_1440 OK\n");
    return 0;
}
