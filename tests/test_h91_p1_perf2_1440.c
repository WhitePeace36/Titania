/*
 * Focused dual-arch regression test for Bug Hunt 91 P1 perf2:
 *   - H91-PRF-02: GetTimeZoneInformation / GetDynamicTimeZoneInformation lock-free seqlock
 *     fast path (cold->warm parity, immediate invalidation on SetTimeZoneInformation /
 *     SetDynamicTimeZoneInformation including consecutive overrides & DynamicDaylightTimeDisabled,
 *     SetEnvironmentVariableA("TZ", ...) non-interference, bad/NULL/RO pointers, XMM6-15).
 *   - H91-PRF-04: RtlGetVersion, GetVersionExW, GetVersionExA, RtlGetNtVersionNumbers,
 *     RtlGetDeviceFamilyInfoEnum, GetSystemTimeAdjustment 0-spill fast paths, live PEB
 *     version canary parity (zero shadow divergence), SetSystemTimeAdjustment immediate
 *     visibility, atomic bad-pointer probing, and XMM6-15 preservation.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "raises.h"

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
#define XMM_GUARD_BEGIN() xmm128_t xmm_saved_[10]; load_xmm_canary(xmm_saved_)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(xmm_saved_), "XMM6-15 clobbered in %s", (tag))
#else
#define XMM_GUARD_BEGIN() do {} while (0)
#define XMM_GUARD_END(tag) do { (void)(tag); } while (0)
#endif

static uint8_t *get_guest_peb(void)
{
    uint8_t *peb = NULL;
#ifdef __x86_64__
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(peb));
#else
    __asm__ __volatile__("movl %%fs:0x30, %0" : "=r"(peb));
#endif
    return peb;
}

typedef LONG (WINAPI *RtlGetVersion_t)(OSVERSIONINFOEXW *);
typedef void (WINAPI *RtlGetNtVersionNumbers_t)(DWORD *, DWORD *, DWORD *);
typedef void (WINAPI *RtlGetDeviceFamilyInfoEnum_t)(ULONGLONG *, DWORD *, DWORD *);

static void test_timezone_fastpath(void *ro_page, void *na_page)
{
    DYNAMIC_TIME_ZONE_INFORMATION orig_dtz;
    TIME_ZONE_INFORMATION tz1, tz2;
    DYNAMIC_TIME_ZONE_INFORMATION dtz1, dtz2;
    DWORD id_orig, id1, id2, did1, did2;

    memset(&orig_dtz, 0, sizeof(orig_dtz));
    id_orig = GetDynamicTimeZoneInformation(&orig_dtz);
    CHECK(id_orig != TIME_ZONE_ID_INVALID, "initial GetDynamicTimeZoneInformation failed");

    /* Cold -> warm parity & XMM6-15 preservation */
    memset(&tz1, 0xCC, sizeof(tz1));
    memset(&tz2, 0xDD, sizeof(tz2));
    memset(&dtz1, 0xCC, sizeof(dtz1));
    memset(&dtz2, 0xDD, sizeof(dtz2));
    {
        XMM_GUARD_BEGIN();
        id1 = GetTimeZoneInformation(&tz1);
        id2 = GetTimeZoneInformation(&tz2);
        did1 = GetDynamicTimeZoneInformation(&dtz1);
        did2 = GetDynamicTimeZoneInformation(&dtz2);
        XMM_GUARD_END("Get(Dynamic)TimeZoneInformation warm");
    }
    CHECK(id1 == id2 && id1 == did1 && did1 == did2 && id1 == id_orig,
          "TZ id mismatch: orig=%lu tz1=%lu tz2=%lu dtz1=%lu dtz2=%lu",
          (unsigned long)id_orig, (unsigned long)id1, (unsigned long)id2,
          (unsigned long)did1, (unsigned long)did2);
    CHECK(memcmp(&tz1, &tz2, sizeof(tz1)) == 0, "GetTimeZoneInformation warm mismatch");
    CHECK(memcmp(&dtz1, &dtz2, sizeof(dtz1)) == 0, "GetDynamicTimeZoneInformation warm mismatch");
    CHECK(tz1.Bias == dtz1.Bias && tz1.StandardBias == dtz1.StandardBias && tz1.DaylightBias == dtz1.DaylightBias,
          "TZ vs DTZ bias mismatch");

    /* Bad pointers: NULL -> ERROR_INVALID_PARAMETER; RO/NOACCESS -> ERROR_NOACCESS */
    SetLastError(0);
    CHECK(GetTimeZoneInformation(NULL) == TIME_ZONE_ID_INVALID && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetTimeZoneInformation(NULL) expected INVALID_PARAMETER");
    SetLastError(0);
    CHECK(GetDynamicTimeZoneInformation(NULL) == TIME_ZONE_ID_INVALID && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetDynamicTimeZoneInformation(NULL) expected INVALID_PARAMETER");
    SetLastError(0);
    CHECK(GetTimeZoneInformation((TIME_ZONE_INFORMATION *)ro_page) == TIME_ZONE_ID_INVALID &&
          GetLastError() == ERROR_NOACCESS, "GetTimeZoneInformation(RO) expected ERROR_NOACCESS");
    SetLastError(0);
    CHECK(GetDynamicTimeZoneInformation((DYNAMIC_TIME_ZONE_INFORMATION *)ro_page) == TIME_ZONE_ID_INVALID &&
          GetLastError() == ERROR_NOACCESS, "GetDynamicTimeZoneInformation(RO) expected ERROR_NOACCESS");
    SetLastError(0);
    CHECK(GetTimeZoneInformation((TIME_ZONE_INFORMATION *)na_page) == TIME_ZONE_ID_INVALID &&
          GetLastError() == ERROR_NOACCESS, "GetTimeZoneInformation(NOACCESS) expected ERROR_NOACCESS");
    SetLastError(0);
    CHECK(GetDynamicTimeZoneInformation((DYNAMIC_TIME_ZONE_INFORMATION *)na_page) == TIME_ZONE_ID_INVALID &&
          GetLastError() == ERROR_NOACCESS, "GetDynamicTimeZoneInformation(NOACCESS) expected ERROR_NOACCESS");

    /* Win11 parity: SetEnvironmentVariableA("TZ", ...) must NOT alter GetTimeZoneInformation */
    CHECK(SetEnvironmentVariableA("TZ", "GMT0") != 0, "SetEnvironmentVariableA(TZ=GMT0) failed");
    memset(&tz2, 0, sizeof(tz2));
    CHECK(GetTimeZoneInformation(&tz2) == id1 && tz2.Bias == tz1.Bias,
          "SetEnvironmentVariableA(TZ) unexpectedly altered GetTimeZoneInformation");
    CHECK(SetEnvironmentVariableA("TZ", NULL) != 0, "SetEnvironmentVariableA(TZ=NULL) failed");

    /* Immediate invalidation on SetTimeZoneInformation #1 (no DST -> TIME_ZONE_ID_UNKNOWN) */
    TIME_ZONE_INFORMATION custom1;
    memset(&custom1, 0, sizeof(custom1));
    custom1.Bias = 300;
    wcscpy(custom1.StandardName, L"H91 Std One");
    wcscpy(custom1.DaylightName, L"H91 Dst One");
    CHECK(SetTimeZoneInformation(&custom1), "SetTimeZoneInformation #1 failed");

    memset(&tz1, 0, sizeof(tz1));
    memset(&tz2, 0, sizeof(tz2));
    memset(&dtz1, 0, sizeof(dtz1));
    id1 = GetTimeZoneInformation(&tz1);
    id2 = GetTimeZoneInformation(&tz2);
    did1 = GetDynamicTimeZoneInformation(&dtz1);
    CHECK(id1 == TIME_ZONE_ID_UNKNOWN && id2 == TIME_ZONE_ID_UNKNOWN && did1 == TIME_ZONE_ID_UNKNOWN,
          "SetTimeZoneInformation #1 expected UNKNOWN, got %lu/%lu/%lu",
          (unsigned long)id1, (unsigned long)id2, (unsigned long)did1);
    CHECK(tz1.Bias == 300 && tz2.Bias == 300 && dtz1.Bias == 300,
          "SetTimeZoneInformation #1 Bias mismatch: %ld/%ld/%ld",
          (long)tz1.Bias, (long)tz2.Bias, (long)dtz1.Bias);
    CHECK(wcscmp(tz1.StandardName, L"H91 Std One") == 0 && wcscmp(dtz1.StandardName, L"H91 Std One") == 0,
          "SetTimeZoneInformation #1 StandardName mismatch");

    /* Consecutive SetTimeZoneInformation #2 while override is ALREADY active -> immediate invalidation */
    TIME_ZONE_INFORMATION custom2;
    memset(&custom2, 0, sizeof(custom2));
    custom2.Bias = -120;
    wcscpy(custom2.StandardName, L"H91 Std Two");
    wcscpy(custom2.DaylightName, L"H91 Dst Two");
    CHECK(SetTimeZoneInformation(&custom2), "SetTimeZoneInformation #2 failed");

    memset(&tz1, 0, sizeof(tz1));
    memset(&dtz1, 0, sizeof(dtz1));
    id1 = GetTimeZoneInformation(&tz1);
    did1 = GetDynamicTimeZoneInformation(&dtz1);
    CHECK(id1 == TIME_ZONE_ID_UNKNOWN && did1 == TIME_ZONE_ID_UNKNOWN,
          "SetTimeZoneInformation #2 id mismatch: %lu/%lu", (unsigned long)id1, (unsigned long)did1);
    CHECK(tz1.Bias == -120 && dtz1.Bias == -120,
          "SetTimeZoneInformation #2 stale Bias: %ld/%ld", (long)tz1.Bias, (long)dtz1.Bias);
    CHECK(wcscmp(tz1.StandardName, L"H91 Std Two") == 0, "SetTimeZoneInformation #2 name mismatch");

    /* Immediate invalidation on SetDynamicTimeZoneInformation (DynamicDaylightTimeDisabled = TRUE) */
    DYNAMIC_TIME_ZONE_INFORMATION custom_dtz;
    memset(&custom_dtz, 0, sizeof(custom_dtz));
    custom_dtz.Bias = 420;
    wcscpy(custom_dtz.StandardName, L"H91 Dyn Std");
    wcscpy(custom_dtz.DaylightName, L"H91 Dyn Dst");
    custom_dtz.StandardDate.wMonth = 11;
    custom_dtz.StandardDate.wDay = 1;
    custom_dtz.StandardDate.wHour = 2;
    custom_dtz.DaylightDate.wMonth = 3;
    custom_dtz.DaylightDate.wDay = 2;
    custom_dtz.DaylightDate.wHour = 2;
    custom_dtz.DaylightBias = -60;
    wcscpy(custom_dtz.TimeZoneKeyName, L"H91 Custom Key");
    custom_dtz.DynamicDaylightTimeDisabled = TRUE;
    CHECK(SetDynamicTimeZoneInformation(&custom_dtz), "SetDynamicTimeZoneInformation(disabled=TRUE) failed");

    memset(&tz1, 0, sizeof(tz1));
    memset(&dtz1, 0, sizeof(dtz1));
    memset(&dtz2, 0, sizeof(dtz2));
    id1 = GetTimeZoneInformation(&tz1);
    did1 = GetDynamicTimeZoneInformation(&dtz1);
    did2 = GetDynamicTimeZoneInformation(&dtz2);
    CHECK(id1 == TIME_ZONE_ID_UNKNOWN && did1 == TIME_ZONE_ID_UNKNOWN && did2 == TIME_ZONE_ID_UNKNOWN,
          "DTZ disabled expected UNKNOWN, got %lu/%lu/%lu",
          (unsigned long)id1, (unsigned long)did1, (unsigned long)did2);
    CHECK(tz1.Bias == 420 && dtz1.Bias == 420 && dtz2.Bias == 420, "DTZ disabled Bias mismatch");
    CHECK(dtz1.DynamicDaylightTimeDisabled == TRUE && dtz2.DynamicDaylightTimeDisabled == TRUE,
          "DTZ disabled flag lost");
    CHECK(wcscmp(dtz1.TimeZoneKeyName, L"H91 Custom Key") == 0 &&
          wcscmp(dtz2.TimeZoneKeyName, L"H91 Custom Key") == 0, "DTZ TimeZoneKeyName mismatch");

    /* Flip DynamicDaylightTimeDisabled = FALSE -> immediate transition to STANDARD or DAYLIGHT */
    custom_dtz.DynamicDaylightTimeDisabled = FALSE;
    CHECK(SetDynamicTimeZoneInformation(&custom_dtz), "SetDynamicTimeZoneInformation(disabled=FALSE) failed");
    memset(&tz1, 0, sizeof(tz1));
    memset(&dtz1, 0, sizeof(dtz1));
    id1 = GetTimeZoneInformation(&tz1);
    did1 = GetDynamicTimeZoneInformation(&dtz1);
    CHECK((id1 == TIME_ZONE_ID_STANDARD || id1 == TIME_ZONE_ID_DAYLIGHT) && id1 == did1,
          "DTZ enabled expected STANDARD/DAYLIGHT, got %lu/%lu", (unsigned long)id1, (unsigned long)did1);
    CHECK(dtz1.DynamicDaylightTimeDisabled == FALSE, "DTZ enabled flag not cleared");

    /* Restore original zone immediately */
    CHECK(SetDynamicTimeZoneInformation(&orig_dtz), "restore SetDynamicTimeZoneInformation failed");
    memset(&dtz1, 0, sizeof(dtz1));
    memset(&tz1, 0, sizeof(tz1));
    did1 = GetDynamicTimeZoneInformation(&dtz1);
    id1 = GetTimeZoneInformation(&tz1);
    CHECK(did1 == id_orig && id1 == id_orig && dtz1.Bias == orig_dtz.Bias && tz1.Bias == orig_dtz.Bias,
          "restore TZ mismatch: orig_bias=%ld got=%ld/%ld",
          (long)orig_dtz.Bias, (long)tz1.Bias, (long)dtz1.Bias);
}

static void test_sysinfo_version_fastpaths(void *ro_page, int is_win10_manifested)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandleA(ntdll) failed");
    RtlGetVersion_t pRtlGetVersion = (RtlGetVersion_t)GetProcAddress(ntdll, "RtlGetVersion");
    RtlGetNtVersionNumbers_t pRtlGetNtVersionNumbers = (RtlGetNtVersionNumbers_t)GetProcAddress(ntdll, "RtlGetNtVersionNumbers");
    RtlGetDeviceFamilyInfoEnum_t pRtlGetDeviceFamilyInfoEnum = (RtlGetDeviceFamilyInfoEnum_t)GetProcAddress(ntdll, "RtlGetDeviceFamilyInfoEnum");
    CHECK(pRtlGetVersion && pRtlGetNtVersionNumbers && pRtlGetDeviceFamilyInfoEnum, "missing ntdll version exports");
    if (!pRtlGetVersion || !pRtlGetNtVersionNumbers || !pRtlGetDeviceFamilyInfoEnum) return;

    /* 1. RtlGetVersion: NULL, RO, base, Ex, size=0 preservation, XMM6-15 */
    CHECK(pRtlGetVersion(NULL) == (LONG)0xC000000D, "RtlGetVersion(NULL) expected STATUS_INVALID_PARAMETER");
    CHECK(pRtlGetVersion((OSVERSIONINFOEXW *)ro_page) == (LONG)0xC0000005, "RtlGetVersion(RO) expected STATUS_ACCESS_VIOLATION");

    OSVERSIONINFOEXW rv_ex, rv_base, rv_zero;
    memset(&rv_ex, 0xAA, sizeof(rv_ex));
    rv_ex.dwOSVersionInfoSize = sizeof(rv_ex);
    memset(&rv_base, 0xBB, sizeof(rv_base));
    rv_base.dwOSVersionInfoSize = sizeof(OSVERSIONINFOW);
    memset(&rv_zero, 0xCC, sizeof(rv_zero));
    rv_zero.dwOSVersionInfoSize = 0;
    {
        XMM_GUARD_BEGIN();
        LONG s1 = pRtlGetVersion(&rv_ex);
        LONG s2 = pRtlGetVersion(&rv_base);
        LONG s3 = pRtlGetVersion(&rv_zero);
        XMM_GUARD_END("RtlGetVersion");
        CHECK(s1 == 0 && s2 == 0 && s3 == 0, "RtlGetVersion failed: %lx/%lx/%lx",
              (unsigned long)s1, (unsigned long)s2, (unsigned long)s3);
    }
    CHECK(rv_ex.dwMajorVersion >= 10 && rv_ex.dwPlatformId == VER_PLATFORM_WIN32_NT,
          "RtlGetVersion Ex bad version %lu.%lu.%lu",
          (unsigned long)rv_ex.dwMajorVersion, (unsigned long)rv_ex.dwMinorVersion, (unsigned long)rv_ex.dwBuildNumber);
    CHECK(rv_ex.szCSDVersion[0] == 0 && rv_ex.szCSDVersion[127] == 0, "RtlGetVersion did not zero szCSDVersion");
    CHECK(rv_ex.wProductType != 0 && rv_ex.wReserved == 0, "RtlGetVersion Ex product/reserved invalid");
    CHECK(rv_base.dwMajorVersion == rv_ex.dwMajorVersion && rv_base.wProductType == 0xBB,
          "RtlGetVersion base touched Ex tail");
    CHECK(rv_zero.dwOSVersionInfoSize == 0 && rv_zero.dwMajorVersion == rv_ex.dwMajorVersion &&
          rv_zero.wProductType == 0xCC, "RtlGetVersion(sz=0) failed to preserve size or touched tail");

    /* 2. GetVersionExW & GetVersionExA: NULL, bad size, RO, base, Ex, XMM6-15 */
    SetLastError(0);
    CHECK(!GetVersionExW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetVersionExW(NULL)");
    SetLastError(0);
    CHECK(!GetVersionExA(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetVersionExA(NULL)");

    OSVERSIONINFOEXW vw_bad;
    memset(&vw_bad, 0, sizeof(vw_bad));
    vw_bad.dwOSVersionInfoSize = 123;
    SetLastError(0);
    CHECK(!GetVersionExW((OSVERSIONINFOW *)&vw_bad) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetVersionExW(bad sz)");
    OSVERSIONINFOEXA va_bad;
    memset(&va_bad, 0, sizeof(va_bad));
    va_bad.dwOSVersionInfoSize = 123;
    SetLastError(0);
    CHECK(!GetVersionExA((OSVERSIONINFOA *)&va_bad) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetVersionExA(bad sz)");

    /* RO page starts with 0 (bad size) so check RO page holding valid size? Allocate RW, write size, protect RO! */
    void *ro_sz_w = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro_sz_a = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_sz_w && ro_sz_a, "VirtualAlloc ro_sz failed");
    if (ro_sz_w && ro_sz_a) {
        DWORD oldp = 0;
        *(DWORD *)ro_sz_w = sizeof(OSVERSIONINFOEXW);
        *(DWORD *)ro_sz_a = sizeof(OSVERSIONINFOEXA);
        VirtualProtect(ro_sz_w, 4096, PAGE_READONLY, &oldp);
        VirtualProtect(ro_sz_a, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!GetVersionExW((OSVERSIONINFOW *)ro_sz_w) && GetLastError() == ERROR_NOACCESS, "GetVersionExW(RO)");
        SetLastError(0);
        CHECK(!GetVersionExA((OSVERSIONINFOA *)ro_sz_a) && GetLastError() == ERROR_NOACCESS, "GetVersionExA(RO)");
        VirtualFree(ro_sz_w, 0, MEM_RELEASE);
        VirtualFree(ro_sz_a, 0, MEM_RELEASE);
    }

    OSVERSIONINFOEXW vw_ex, vw_base;
    OSVERSIONINFOEXA va_ex, va_base;
    memset(&vw_ex, 0xAA, sizeof(vw_ex)); vw_ex.dwOSVersionInfoSize = sizeof(vw_ex);
    memset(&vw_base, 0xBB, sizeof(vw_base)); vw_base.dwOSVersionInfoSize = sizeof(OSVERSIONINFOW);
    memset(&va_ex, 0xAA, sizeof(va_ex)); va_ex.dwOSVersionInfoSize = sizeof(va_ex);
    memset(&va_base, 0xBB, sizeof(va_base)); va_base.dwOSVersionInfoSize = sizeof(OSVERSIONINFOA);
    {
        XMM_GUARD_BEGIN();
        BOOL ok1 = GetVersionExW((OSVERSIONINFOW *)&vw_ex);
        BOOL ok2 = GetVersionExW((OSVERSIONINFOW *)&vw_base);
        BOOL ok3 = GetVersionExA((OSVERSIONINFOA *)&va_ex);
        BOOL ok4 = GetVersionExA((OSVERSIONINFOA *)&va_base);
        XMM_GUARD_END("GetVersionExW/A");
        CHECK(ok1 && ok2 && ok3 && ok4, "GetVersionExW/A failed");
    }
    DWORD exp_maj = is_win10_manifested ? rv_ex.dwMajorVersion : 6u;
    DWORD exp_min = is_win10_manifested ? rv_ex.dwMinorVersion : 2u;
    DWORD exp_bld = is_win10_manifested ? rv_ex.dwBuildNumber : 9200u;
    CHECK(vw_ex.dwMajorVersion == exp_maj && vw_ex.dwMinorVersion == exp_min &&
          vw_ex.dwBuildNumber == exp_bld && vw_ex.wSuiteMask == rv_ex.wSuiteMask &&
          vw_ex.wProductType == rv_ex.wProductType,
          "GetVersionExW Ex mismatch (win10=%d): got %lu.%lu.%lu expected %lu.%lu.%lu",
          is_win10_manifested, (unsigned long)vw_ex.dwMajorVersion, (unsigned long)vw_ex.dwMinorVersion,
          (unsigned long)vw_ex.dwBuildNumber, (unsigned long)exp_maj, (unsigned long)exp_min, (unsigned long)exp_bld);
    CHECK(va_ex.dwMajorVersion == exp_maj && va_ex.dwMinorVersion == exp_min &&
          va_ex.dwBuildNumber == exp_bld && va_ex.wSuiteMask == rv_ex.wSuiteMask &&
          va_ex.wProductType == rv_ex.wProductType && va_ex.szCSDVersion[0] == 0 && va_ex.szCSDVersion[127] == 0,
          "GetVersionExA Ex mismatch (win10=%d): got %lu.%lu.%lu expected %lu.%lu.%lu",
          is_win10_manifested, (unsigned long)va_ex.dwMajorVersion, (unsigned long)va_ex.dwMinorVersion,
          (unsigned long)va_ex.dwBuildNumber, (unsigned long)exp_maj, (unsigned long)exp_min, (unsigned long)exp_bld);
    CHECK(vw_base.wProductType == 0xBB && va_base.wProductType == 0xBB, "GetVersionEx base touched Ex tail");

    /* 3. Live PEB version canary parity (MUST read live guest PEB, zero shadow divergence!) */
    uint8_t *peb = get_guest_peb();
    CHECK(peb != NULL, "get_guest_peb NULL");
    if (peb) {
#ifdef __x86_64__
        const size_t off_maj = 0x118, off_min = 0x11C, off_bld = 0x120, off_csd = 0x122, off_plat = 0x124;
#else
        const size_t off_maj = 0x0A4, off_min = 0x0A8, off_bld = 0x0AC, off_csd = 0x0AE, off_plat = 0x0B0;
#endif
        uint32_t orig_maj = *(volatile uint32_t *)(peb + off_maj);
        uint32_t orig_min = *(volatile uint32_t *)(peb + off_min);
        uint16_t orig_bld = *(volatile uint16_t *)(peb + off_bld);
        uint16_t orig_csd = *(volatile uint16_t *)(peb + off_csd);
        uint32_t orig_plat = *(volatile uint32_t *)(peb + off_plat);

        *(volatile uint32_t *)(peb + off_maj) = 11u;
        *(volatile uint32_t *)(peb + off_min) = 3u;
        *(volatile uint16_t *)(peb + off_bld) = 29999u;
        *(volatile uint16_t *)(peb + off_csd) = 0x0407u; /* SP 4.7 */
        *(volatile uint32_t *)(peb + off_plat) = 2u;

        OSVERSIONINFOEXW c_rtl, c_w;
        OSVERSIONINFOEXA c_a;
        memset(&c_rtl, 0, sizeof(c_rtl)); c_rtl.dwOSVersionInfoSize = sizeof(c_rtl);
        memset(&c_w, 0, sizeof(c_w));     c_w.dwOSVersionInfoSize = sizeof(c_w);
        memset(&c_a, 0, sizeof(c_a));     c_a.dwOSVersionInfoSize = sizeof(c_a);
        LONG st_c = pRtlGetVersion(&c_rtl);
        BOOL ok_w = GetVersionExW((OSVERSIONINFOW *)&c_w);
        BOOL ok_a = GetVersionExA((OSVERSIONINFOA *)&c_a);
        DWORD gv_c = GetVersion();

        /* Restore PEB immediately before CHECK printing */
        *(volatile uint32_t *)(peb + off_maj) = orig_maj;
        *(volatile uint32_t *)(peb + off_min) = orig_min;
        *(volatile uint16_t *)(peb + off_bld) = orig_bld;
        *(volatile uint16_t *)(peb + off_csd) = orig_csd;
        *(volatile uint32_t *)(peb + off_plat) = orig_plat;

        DWORD c_exp_maj = is_win10_manifested ? 11u : 6u;
        DWORD c_exp_min = is_win10_manifested ? 3u : 2u;
        DWORD c_exp_bld = is_win10_manifested ? 29999u : 9200u;
        CHECK(st_c == 0 && c_rtl.dwMajorVersion == 11 && c_rtl.dwMinorVersion == 3 &&
              c_rtl.dwBuildNumber == 29999 && c_rtl.wServicePackMajor == 4 && c_rtl.wServicePackMinor == 7,
              "RtlGetVersion missed live PEB canary: %lu.%lu.%lu SP %u.%u",
              (unsigned long)c_rtl.dwMajorVersion, (unsigned long)c_rtl.dwMinorVersion,
              (unsigned long)c_rtl.dwBuildNumber, c_rtl.wServicePackMajor, c_rtl.wServicePackMinor);
        CHECK(ok_w && c_w.dwMajorVersion == c_exp_maj && c_w.dwMinorVersion == c_exp_min &&
              c_w.dwBuildNumber == c_exp_bld && c_w.wServicePackMajor == 4 && c_w.wServicePackMinor == 7,
              "GetVersionExW (win10=%d) missed live PEB canary: %lu.%lu.%lu SP %u.%u",
              is_win10_manifested, (unsigned long)c_w.dwMajorVersion, (unsigned long)c_w.dwMinorVersion,
              (unsigned long)c_w.dwBuildNumber, c_w.wServicePackMajor, c_w.wServicePackMinor);
        CHECK(ok_a && c_a.dwMajorVersion == c_exp_maj && c_a.dwMinorVersion == c_exp_min &&
              c_a.dwBuildNumber == c_exp_bld && c_a.wServicePackMajor == 4 && c_a.wServicePackMinor == 7,
              "GetVersionExA (win10=%d) missed live PEB canary: %lu.%lu.%lu SP %u.%u",
              is_win10_manifested, (unsigned long)c_a.dwMajorVersion, (unsigned long)c_a.dwMinorVersion,
              (unsigned long)c_a.dwBuildNumber, c_a.wServicePackMajor, c_a.wServicePackMinor);
        CHECK(gv_c == ((c_exp_bld << 16) | (c_exp_min << 8) | c_exp_maj),
              "GetVersion (win10=%d) missed live PEB canary: 0x%08lx",
              is_win10_manifested, (unsigned long)gv_c);

        /* Verify restored PEB values read back immediately */
        memset(&c_rtl, 0, sizeof(c_rtl)); c_rtl.dwOSVersionInfoSize = sizeof(c_rtl);
        CHECK(pRtlGetVersion(&c_rtl) == 0 && c_rtl.dwMajorVersion == orig_maj && c_rtl.dwBuildNumber == orig_bld,
              "RtlGetVersion after PEB restore mismatch");
    }

    /* 4. RtlGetNtVersionNumbers: normal, partial NULL, KUSER parity, atomic RO AV, XMM6-15 */
    DWORD nt_maj = 0, nt_min = 0, nt_bld = 0;
    {
        XMM_GUARD_BEGIN();
        pRtlGetNtVersionNumbers(&nt_maj, &nt_min, &nt_bld);
        pRtlGetNtVersionNumbers(NULL, NULL, NULL);
        XMM_GUARD_END("RtlGetNtVersionNumbers");
    }
    DWORD kuser_maj = *(const volatile DWORD *)(uintptr_t)0x7FFE026Cu;
    DWORD kuser_min = *(const volatile DWORD *)(uintptr_t)0x7FFE0270u;
    DWORD kuser_bld = *(const volatile DWORD *)(uintptr_t)0x7FFE0260u;
    CHECK(nt_maj == kuser_maj && nt_min == kuser_min && nt_bld == (kuser_bld | 0xF0000000u),
          "RtlGetNtVersionNumbers mismatch vs KUSER: %lu.%lu.0x%lx vs %lu.%lu.0x%lx",
          (unsigned long)nt_maj, (unsigned long)nt_min, (unsigned long)nt_bld,
          (unsigned long)kuser_maj, (unsigned long)kuser_min, (unsigned long)(kuser_bld | 0xF0000000u));

    DWORD probe_untouched = 0x5A5A5A5Au;
    CHECK(RAISES_AV(pRtlGetNtVersionNumbers(&probe_untouched, (DWORD *)ro_page, &nt_bld)),
          "RtlGetNtVersionNumbers(RO) did not raise AV");
    CHECK(probe_untouched == 0x5A5A5A5Au, "RtlGetNtVersionNumbers partially clobbered arg1 on arg2 RO");

    /* 5. RtlGetDeviceFamilyInfoEnum: normal, partial NULL, atomic RO AV, XMM6-15 */
    ULONGLONG uap = 0;
    DWORD fam = 99, form = 99;
    {
        XMM_GUARD_BEGIN();
        pRtlGetDeviceFamilyInfoEnum(&uap, &fam, &form);
        pRtlGetDeviceFamilyInfoEnum(NULL, NULL, NULL);
        XMM_GUARD_END("RtlGetDeviceFamilyInfoEnum");
    }
    CHECK(((uap >> 48) & 0xFFFFu) == (kuser_maj & 0xFFFFu) &&
          ((uap >> 32) & 0xFFFFu) == (kuser_min & 0xFFFFu) &&
          ((uap >> 16) & 0xFFFFu) == (kuser_bld & 0xFFFFu) &&
          fam == 3u && form == 0u,
          "RtlGetDeviceFamilyInfoEnum mismatch: uap=0x%llx fam=%lu form=%lu",
          (unsigned long long)uap, (unsigned long)fam, (unsigned long)form);

    ULONGLONG uap_untouched = 0x1122334455667788ULL;
    CHECK(RAISES_AV(pRtlGetDeviceFamilyInfoEnum(&uap_untouched, (DWORD *)ro_page, &form)),
          "RtlGetDeviceFamilyInfoEnum(RO) did not raise AV");
    CHECK(uap_untouched == 0x1122334455667788ULL, "RtlGetDeviceFamilyInfoEnum clobbered uap on family RO");

    /* 6. GetSystemTimeAdjustment: defaults, SetSystemTimeAdjustment immediate visibility, atomic RO, XMM6-15 */
    DWORD adj = 0, incr = 0;
    BOOL dis = FALSE;
    {
        XMM_GUARD_BEGIN();
        BOOL ok = GetSystemTimeAdjustment(&adj, &incr, &dis);
        XMM_GUARD_END("GetSystemTimeAdjustment");
        CHECK(ok && adj == 156250u && incr == 156250u && dis == TRUE,
              "GetSystemTimeAdjustment default mismatch: ok=%d adj=%lu incr=%lu dis=%d",
              ok, (unsigned long)adj, (unsigned long)incr, dis);
    }
    CHECK(SetSystemTimeAdjustment(156000u, FALSE), "SetSystemTimeAdjustment(156000, FALSE) failed");
    adj = 0; incr = 0; dis = TRUE;
    CHECK(GetSystemTimeAdjustment(&adj, &incr, &dis) && adj == 156000u && incr == 156250u && dis == FALSE,
          "GetSystemTimeAdjustment after enable mismatch: adj=%lu incr=%lu dis=%d",
          (unsigned long)adj, (unsigned long)incr, dis);

    CHECK(SetSystemTimeAdjustment(0, TRUE), "SetSystemTimeAdjustment(0, TRUE) failed");
    adj = 0; incr = 0; dis = FALSE;
    CHECK(GetSystemTimeAdjustment(&adj, &incr, &dis) && adj == 156000u && incr == 156250u && dis == TRUE,
          "GetSystemTimeAdjustment after disable mismatch: adj=%lu incr=%lu dis=%d",
          (unsigned long)adj, (unsigned long)incr, dis);

    /* Restore default 156250, disabled=TRUE */
    CHECK(SetSystemTimeAdjustment(156250u, FALSE) && SetSystemTimeAdjustment(0, TRUE),
          "restore SetSystemTimeAdjustment failed");

    /* Partial NULLs & atomic RO failure */
    DWORD only_incr = 0;
    CHECK(GetSystemTimeAdjustment(NULL, &only_incr, NULL) && only_incr == 156250u,
          "GetSystemTimeAdjustment partial NULL failed");
    DWORD adj_untouched = 0xCAFEBABEu;
    SetLastError(0);
    CHECK(!GetSystemTimeAdjustment(&adj_untouched, (DWORD *)ro_page, &dis) &&
          GetLastError() == ERROR_NOACCESS && adj_untouched == 0xCAFEBABEu,
          "GetSystemTimeAdjustment(RO) failed atomic pre-probe");
}

static void run_win10_manifested_child(void)
{
    WCHAR self[MAX_PATH], tdir[MAX_PATH], child_exe[MAX_PATH], child_man[MAX_PATH], cmd[MAX_PATH + 32];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH) || !GetTempPathW(MAX_PATH, tdir)) {
        CHECK(0, "GetModuleFileNameW/GetTempPathW failed");
        return;
    }
    swprintf(child_exe, MAX_PATH, L"%ls\\h91_perf2_w10_%lu.exe", tdir, (unsigned long)GetCurrentProcessId());
    swprintf(child_man, MAX_PATH, L"%ls.manifest", child_exe);
    CHECK(CopyFileW(self, child_exe, FALSE), "CopyFileW child_exe failed");
    HANDLE hf = CreateFileW(child_man, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW child_man failed");
    if (hf != INVALID_HANDLE_VALUE) {
        static const char man[] =
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
            "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
            "  <compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">\r\n"
            "    <application><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application>\r\n"
            "  </compatibility>\r\n"
            "</assembly>\r\n";
        DWORD nw = 0;
        CHECK(WriteFile(hf, man, (DWORD)(sizeof(man) - 1), &nw, NULL) && nw == sizeof(man) - 1, "WriteFile manifest failed");
        CloseHandle(hf);
    }
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --win10", child_exe);
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si)); si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    CHECK(CreateProcessW(child_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcessW win10 child failed");
    if (pi.hProcess) {
        DWORD w = WaitForSingleObject(pi.hProcess, 15000);
        DWORD ec = 999;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "win10 manifested child failed: wait=%lu ec=%lu",
              (unsigned long)w, (unsigned long)ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    DeleteFileW(child_man);
    DeleteFileW(child_exe);
}

int main(int argc, char **argv)
{
    int is_win10 = (argc > 1 && strcmp(argv[1], "--win10") == 0);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && na_page, "VirtualAlloc guard pages failed");
    if (ro_page && na_page) {
        if (!is_win10) test_timezone_fastpath(ro_page, na_page);
        test_sysinfo_version_fastpaths(ro_page, is_win10);
        if (!is_win10) run_win10_manifested_child();
        VirtualFree(ro_page, 0, MEM_RELEASE);
        VirtualFree(na_page, 0, MEM_RELEASE);
    }

    if (g_fails) {
        fprintf(stderr, "TEST_H91_P1_PERF2_1440%s FAILED: %ld/%ld checks failed\n",
                is_win10 ? " (WIN10)" : "", (long)g_fails, (long)g_checks);
        return 1;
    }
    if (!is_win10)
        printf("TEST_H91_P1_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
