/*
 * Focused dual-arch regression test for Bug Hunt 78 Domain 3 Part A + D2D1/display/heap/GDI/D3D10:
 *   - H78-PRF-01/06: msvcrt/ucrtbase fmod/fmodf/remainder/ldexp/ldexpf/_scalb/_scalbf (0 XMM spills, exact math/edge cases)
 *   - H78-PRF-02 / H78-WSI-06 / H78-AV-07: d2d1_effect Effect::SetValue & CustomEffect::SetValue SBO (4-64B) + >64B TryBuf,
 *     ResourceTexture::Update TOCTOU-safe peek, EffectContext::GetDpi/GetMaximumSupportedFeatureLevel, Output::GetFactory/GetOutput
 *   - H78-PRF-03/06 / H78-AV-04 / H78-WSI-06: user32_display GetMonitorInfoW/A single-spill + precedence,
 *     EnumDisplayMonitors, GetAutoRotationState/Preferences, SystemParametersInfoA/W/ForDpi (logfont_w2a, RO/unmapped probes),
 *     ChangeDisplaySettingsW/A
 *   - H78-PRF-03/06: kernel32_heap large xheap free/size/realloc + invalid pointer rejection
 *   - H78-PRF-04: gdi_draw Ellipse fast empty path & normal fill/stroke & invalid handle
 *   - H78-PRF-06: d2d1 D2D1GetGradientMeshInteriorPointsFromCoonsPatch
 *   - H78-PRF-07: user32_rawpads RegisterRawInputDevices coalesced wakeup & teardown
 *   - H78-PRF-08: d3d10 ScalarView::SetFloat/SetInt/SetBool & GetFloat/GetInt/GetBool direct 4B fast path
 *   - H78-WSI-05: d2d1_geom Sink::AddArc, Rect/RoundedRect/Ellipse/Group/Transformed geometry & Simplify
 *   - H78-WSI-06: d2d1_ink InkStyle & Ink Set/Get/AddSegments/SetSegments/GetBounds TOCTOU-safe probes
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <errno.h>
#include <float.h>
#include <limits.h>
#include <math.h>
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

static uint64_t dbl_bits(double d) { uint64_t u; memcpy(&u, &d, 8); return u; }
static uint32_t flt_bits(float f)  { uint32_t u; memcpy(&u, &f, 4); return u; }

/* =========================================================================
 * 1. H78-PRF-01: msvcrt / ucrtbase fmod, fmodf, remainder, ldexp, ldexpf, _scalb*
 * ========================================================================= */
typedef double (__cdecl *d2_t)(double, double);
typedef float  (__cdecl *f2_t)(float, float);
typedef double (__cdecl *di_t)(double, int);
typedef float  (__cdecl *fi_t)(float, int);
typedef double (__cdecl *dl_t)(double, long);
typedef float  (__cdecl *fl_t)(float, long);

static __attribute__((noinline)) double call_d2_xmm(const char *lbl, d2_t fn, volatile double a, volatile double b)
{
    volatile double r = 0.0;
    XMM_CHECK(lbl, r = fn(a, b));
    return r;
}
static __attribute__((noinline)) float call_f2_xmm(const char *lbl, f2_t fn, volatile float a, volatile float b)
{
    volatile float r = 0.0f;
    XMM_CHECK(lbl, r = fn(a, b));
    return r;
}
static __attribute__((noinline)) double call_di_xmm(const char *lbl, di_t fn, volatile double a, volatile int b)
{
    volatile double r = 0.0;
    XMM_CHECK(lbl, r = fn(a, b));
    return r;
}
static __attribute__((noinline)) float call_fi_xmm(const char *lbl, fi_t fn, volatile float a, volatile int b)
{
    volatile float r = 0.0f;
    XMM_CHECK(lbl, r = fn(a, b));
    return r;
}
static __attribute__((noinline)) double call_dl_xmm(const char *lbl, dl_t fn, volatile double a, volatile long b)
{
    volatile double r = 0.0;
    XMM_CHECK(lbl, r = fn(a, b));
    return r;
}
static __attribute__((noinline)) float call_fl_xmm(const char *lbl, fl_t fn, volatile float a, volatile long b)
{
    volatile float r = 0.0f;
    XMM_CHECK(lbl, r = fn(a, b));
    return r;
}

static void test_h78_prf01_crt_math(void)
{
    typedef int   *(__cdecl *errno_t_fn)(void);

    HMODULE hm = LoadLibraryA("msvcrt.dll");
    HMODULE hu = LoadLibraryA("ucrtbase.dll");
    CHECK(hm != NULL && hu != NULL, "LoadLibrary msvcrt=%p ucrtbase=%p", (void *)hm, (void *)hu);
    if (!hm || !hu) return;

    d2_t m_fmod  = (d2_t)(void *)GetProcAddress(hm, "fmod");
    f2_t m_fmodf = (f2_t)(void *)GetProcAddress(hm, "fmodf");
    d2_t u_fmod  = (d2_t)(void *)GetProcAddress(hu, "fmod");
    d2_t u_rem   = (d2_t)(void *)GetProcAddress(hu, "remainder");
    di_t m_ldexp = (di_t)(void *)GetProcAddress(hm, "ldexp");
    di_t u_ldexp = (di_t)(void *)GetProcAddress(hu, "ldexp");
    fi_t u_ldexpf = (fi_t)(void *)GetProcAddress(hu, "ldexpf");
    dl_t m_scalb = (dl_t)(void *)GetProcAddress(hm, "_scalb");
    fl_t m_scalbf = (fl_t)(void *)GetProcAddress(hm, "_scalbf");
    errno_t_fn m_errno = (errno_t_fn)(void *)GetProcAddress(hm, "_errno");
    errno_t_fn u_errno = (errno_t_fn)(void *)GetProcAddress(hu, "_errno");
    CHECK(m_fmod && u_fmod && u_rem && m_ldexp && u_ldexp && u_ldexpf && m_scalb && m_errno && u_errno,
          "resolve CRT math exports");

    double r = 0.0;
    float rf = 0.0f;

    if (m_fmod) {
        r = call_d2_xmm("msvcrt.fmod(5.5, 2.0)", m_fmod, 5.5, 2.0);
        CHECK(r == 1.5, "msvcrt fmod(5.5,2)=%g", r);
        r = call_d2_xmm("msvcrt.fmod(-5.5, 2.0)", m_fmod, -5.5, 2.0);
        CHECK(r == -1.5, "msvcrt fmod(-5.5,2)=%g", r);
        r = call_d2_xmm("msvcrt.fmod(-4.0, 2.0)", m_fmod, -4.0, 2.0);
        CHECK(dbl_bits(r) == dbl_bits(-0.0), "msvcrt fmod(-4,2) signbit=0x%llx", (unsigned long long)dbl_bits(r));
        r = call_d2_xmm("msvcrt.fmod(1e300, 3.0)", m_fmod, 1e300, 3.0);
        CHECK(isfinite(r) && r >= 0.0 && r < 3.0, "msvcrt fmod(1e300,3)=%g", r);
        r = call_d2_xmm("msvcrt.fmod(1.0, 0.0)", m_fmod, 1.0, 0.0);
        CHECK(isnan(r), "msvcrt fmod(1,0) isnan");
        r = call_d2_xmm("msvcrt.fmod(inf, 2.0)", m_fmod, INFINITY, 2.0);
        CHECK(isnan(r), "msvcrt fmod(inf,2) isnan");
    }
    if (u_fmod) {
        r = call_d2_xmm("ucrt.fmod(7.25, 2.5)", u_fmod, 7.25, 2.5);
        CHECK(r == 2.25, "ucrt fmod(7.25,2.5)=%g", r);
        r = call_d2_xmm("ucrt.fmod(-0.0, 3.0)", u_fmod, -0.0, 3.0);
        CHECK(dbl_bits(r) == dbl_bits(-0.0), "ucrt fmod(-0,3) signbit");
        r = call_d2_xmm("ucrt.fmod(1.0, 0.0)", u_fmod, 1.0, 0.0);
        CHECK(isnan(r), "ucrt fmod(1,0) isnan");
    }
    if (m_fmodf) {
        rf = call_f2_xmm("msvcrt.fmodf(5.5f, 2.0f)", m_fmodf, 5.5f, 2.0f);
        CHECK(rf == 1.5f, "msvcrt fmodf(5.5,2)=%g", rf);
        rf = call_f2_xmm("msvcrt.fmodf(-4.0f, 2.0f)", m_fmodf, -4.0f, 2.0f);
        CHECK(flt_bits(rf) == flt_bits(-0.0f), "msvcrt fmodf(-4,2) signbit");
        rf = call_f2_xmm("msvcrt.fmodf(1e38f, 3.0f)", m_fmodf, 1e38f, 3.0f);
        CHECK(isfinite(rf) && rf >= 0.0f && rf < 3.0f, "msvcrt fmodf(1e38,3)=%g", rf);
        rf = call_f2_xmm("msvcrt.fmodf(1.0f, 0.0f)", m_fmodf, 1.0f, 0.0f);
        CHECK(isnan(rf), "msvcrt fmodf(1,0) isnan");
    }
    if (u_rem) {
        r = call_d2_xmm("ucrt.remainder(3.5, 2.0)", u_rem, 3.5, 2.0);
        CHECK(r == -0.5, "remainder(3.5,2)=%g", r);
        r = call_d2_xmm("ucrt.remainder(2.5, 2.0)", u_rem, 2.5, 2.0);
        CHECK(r == 0.5, "remainder(2.5,2)=%g", r);
        r = call_d2_xmm("ucrt.remainder(-4.0, 2.0)", u_rem, -4.0, 2.0);
        CHECK(dbl_bits(r) == dbl_bits(-0.0), "remainder(-4,2) signbit");
        r = call_d2_xmm("ucrt.remainder(1.0, 0.0)", u_rem, 1.0, 0.0);
        CHECK(isnan(r), "remainder(1,0) isnan");
    }
    if (u_ldexp && m_ldexp && u_ldexpf && m_scalb) {
        r = call_di_xmm("ucrt.ldexp(1.5, 4)", u_ldexp, 1.5, 4);
        CHECK(r == 24.0, "ucrt ldexp(1.5,4)=%g", r);
        r = call_di_xmm("ucrt.ldexp(-3.0, -2)", u_ldexp, -3.0, -2);
        CHECK(r == -0.75, "ucrt ldexp(-3,-2)=%g", r);
        r = call_di_xmm("ucrt.ldexp(-0.0, 999)", u_ldexp, -0.0, 999);
        CHECK(dbl_bits(r) == dbl_bits(-0.0), "ucrt ldexp(-0,999)");
        r = call_di_xmm("ucrt.ldexp(1.0, 1023)", u_ldexp, 1.0, 1023);
        CHECK(r == 0x1p+1023, "ucrt ldexp(1,1023)=%g", r);
        r = call_di_xmm("ucrt.ldexp(1.0, -1022)", u_ldexp, 1.0, -1022);
        CHECK(r == 0x1p-1022, "ucrt ldexp(1,-1022)=%g", r);
        /* Overflow / underflow / INT_MAX / INT_MIN / subnormal / NaN */
        *u_errno() = 0;
        r = call_di_xmm("ucrt.ldexp(1e300, 100)", u_ldexp, 1e300, 100);
        CHECK(isinf(r) && r > 0 && *u_errno() == ERANGE, "ucrt ldexp overflow r=%g err=%d", r, *u_errno());
        *u_errno() = 0;
        r = call_di_xmm("ucrt.ldexp(1.0, INT_MAX)", u_ldexp, 1.0, INT_MAX);
        CHECK(isinf(r) && r > 0 && *u_errno() == ERANGE, "ucrt ldexp INT_MAX r=%g err=%d", r, *u_errno());
        *u_errno() = 0;
        r = call_di_xmm("ucrt.ldexp(1.0, INT_MIN)", u_ldexp, 1.0, INT_MIN);
        CHECK(r == 0.0 && *u_errno() == 0, "ucrt ldexp INT_MIN r=%g err=%d", r, *u_errno());
        r = call_di_xmm("ucrt.ldexp(subnormal)", u_ldexp, 0x1p-1074, 10);
        CHECK(r == 0x1p-1064, "ucrt ldexp subnormal=%g", r);
        *u_errno() = 0;
        r = call_di_xmm("ucrt.ldexp(NaN)", u_ldexp, NAN, 3);
        CHECK(isnan(r) && *u_errno() == 0, "ucrt ldexp NaN quiet err=%d", *u_errno());

        /* msvcrt ldexp & _scalb */
        r = call_di_xmm("msvcrt.ldexp(1.25, 3)", m_ldexp, 1.25, 3);
        CHECK(r == 10.0, "msvcrt ldexp(1.25,3)=%g", r);
        *m_errno() = 0;
        r = call_di_xmm("msvcrt.ldexp(NaN)", m_ldexp, NAN, 2);
        CHECK(isnan(r) && *m_errno() == EDOM, "msvcrt ldexp NaN EDOM=%d", *m_errno());
        r = call_dl_xmm("msvcrt._scalb(2.5, -1)", m_scalb, 2.5, -1);
        CHECK(r == 1.25, "msvcrt _scalb(2.5,-1)=%g", r);

        /* ldexpf & _scalbf */
        rf = call_fi_xmm("ucrt.ldexpf(1.5f, 3)", u_ldexpf, 1.5f, 3);
        CHECK(rf == 12.0f, "ldexpf(1.5,3)=%g", rf);
        rf = call_fi_xmm("ucrt.ldexpf(1.0f, 127)", u_ldexpf, 1.0f, 127);
        CHECK(rf == 0x1p+127f, "ldexpf(1,127)=%g", rf);
        rf = call_fi_xmm("ucrt.ldexpf(1.0f, -126)", u_ldexpf, 1.0f, -126);
        CHECK(rf == 0x1p-126f, "ldexpf(1,-126)=%g", rf);
        rf = call_fi_xmm("ucrt.ldexpf(-0.0f, 42)", u_ldexpf, -0.0f, 42);
        CHECK(flt_bits(rf) == flt_bits(-0.0f), "ldexpf(-0,42) signbit");
        *u_errno() = 0;
        rf = call_fi_xmm("ucrt.ldexpf(1e30f, 100)", u_ldexpf, 1e30f, 100);
        CHECK(isinf(rf) && rf > 0 && *u_errno() == ERANGE, "ldexpf overflow");
        if (m_scalbf) {
            rf = call_fl_xmm("msvcrt._scalbf(3.0f, 2)", m_scalbf, 3.0f, 2);
            CHECK(rf == 12.0f, "_scalbf(3,2)=%g", rf);
        }
    }
}

/* =========================================================================
 * 2. H78-PRF-03/06 + H78-AV-04 + H78-WSI-06: user32_display
 * ========================================================================= */
static BOOL CALLBACK dummy_mon_enum(HMONITOR m, HDC dc, LPRECT r, LPARAM lp)
{
    (void)m; (void)dc; (void)r;
    (*(int *)lp)++;
    return TRUE;
}

static void test_h78_display(void *ro_page)
{
    HMONITOR hmon = MonitorFromPoint((POINT){ 0, 0 }, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hmon != NULL, "MonitorFromPoint primary");

    /* GetMonitorInfoW/A: valid, EX, precedence (invalid handle beats NULL/RO mi!) */
    SetLastError(0);
    BOOL ok = FALSE;
    XMM_CHECK("GetMonitorInfoW(bad,NULL)", ok = GetMonitorInfoW((HMONITOR)(uintptr_t)0xdead, NULL));
    CHECK(!ok && GetLastError() == ERROR_INVALID_MONITOR_HANDLE, "bad handle beats NULL gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    XMM_CHECK("GetMonitorInfoA(bad,ro)", ok = GetMonitorInfoA((HMONITOR)(uintptr_t)0xdead, (LPMONITORINFO)ro_page));
    CHECK(!ok && GetLastError() == ERROR_INVALID_MONITOR_HANDLE, "bad handle beats RO gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(!GetMonitorInfoW(hmon, NULL) && GetLastError() == ERROR_NOACCESS, "valid handle + NULL mi -> NOACCESS");
    SetLastError(0);
    MONITORINFOEXW miw;
    memset(&miw, 0, sizeof miw);
    miw.cbSize = 12;
    CHECK(!GetMonitorInfoW(hmon, (LPMONITORINFO)&miw) && GetLastError() == ERROR_INVALID_PARAMETER, "bad cbSize");
    miw.cbSize = sizeof(MONITORINFOEXW);
    XMM_CHECK("GetMonitorInfoW(ok)", ok = GetMonitorInfoW(hmon, (LPMONITORINFO)&miw));
    CHECK(ok && miw.rcMonitor.right > miw.rcMonitor.left && miw.szDevice[0] != 0, "GetMonitorInfoW EX ok");

    MONITORINFOEXA mia;
    memset(&mia, 0, sizeof mia);
    mia.cbSize = sizeof(MONITORINFOEXA);
    XMM_CHECK("GetMonitorInfoA(ok)", ok = GetMonitorInfoA(hmon, (LPMONITORINFO)&mia));
    CHECK(ok && mia.rcMonitor.right > mia.rcMonitor.left && mia.szDevice[0] != 0, "GetMonitorInfoA EX ok");

    /* Read-only MONITORINFO page (cbSize set via temporary RW -> RO) */
    void *ro_mi = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_mi != NULL, "VirtualAlloc ro_mi");
    if (ro_mi) {
        ((MONITORINFOEXA *)ro_mi)->cbSize = sizeof(MONITORINFOEXA);
        DWORD oldp = 0;
        VirtualProtect(ro_mi, 4096, PAGE_READONLY, &oldp);
        SetLastError(0);
        CHECK(!GetMonitorInfoA(hmon, (LPMONITORINFO)ro_mi) && GetLastError() == ERROR_NOACCESS,
              "GetMonitorInfoA RO -> NOACCESS gle=%lu", (unsigned long)GetLastError());
        VirtualFree(ro_mi, 0, MEM_RELEASE);
    }

    /* EnumDisplayMonitors valid + unmapped clip */
    int mcnt = 0;
    CHECK(EnumDisplayMonitors(NULL, NULL, dummy_mon_enum, (LPARAM)&mcnt) && mcnt >= 1, "EnumDisplayMonitors cnt=%d", mcnt);
    SetLastError(0);
    CHECK(!EnumDisplayMonitors(NULL, (const RECT *)(uintptr_t)0x1000, dummy_mon_enum, (LPARAM)&mcnt) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "EnumDisplayMonitors bad clip");

    /* AutoRotationState / Preferences: valid & RO */
    HMODULE hu32 = GetModuleHandleA("user32.dll");
    typedef BOOL (WINAPI *gar_t)(UINT32 *);
    gar_t pGetAR = (gar_t)(void *)GetProcAddress(hu32, "GetAutoRotationState");
    gar_t pGetARP = (gar_t)(void *)GetProcAddress(hu32, "GetDisplayAutoRotationPreferences");
    if (pGetAR) {
        UINT32 st = 0;
        CHECK(pGetAR(&st) && (st & 0x10u), "GetAutoRotationState st=0x%x", st);
        SetLastError(0);
        CHECK(!pGetAR((UINT32 *)ro_page) && GetLastError() == ERROR_NOACCESS, "GetAutoRotationState RO");
    }
    if (pGetARP) {
        UINT32 pr = 99;
        CHECK(pGetARP(&pr), "GetDisplayAutoRotationPreferences");
        SetLastError(0);
        CHECK(!pGetARP((UINT32 *)ro_page) && GetLastError() == ERROR_NOACCESS, "GetDisplayAutoRotationPreferences RO");
    }

    /* SystemParametersInfoA/W: NONCLIENTMETRICS (logfont_w2a), ICONMETRICS, ICONTITLELOGFONT, MOUSE, WORKAREA, RO probes */
    NONCLIENTMETRICSA ncma;
    memset(&ncma, 0, sizeof ncma);
    ncma.cbSize = sizeof ncma;
    CHECK(SystemParametersInfoA(SPI_GETNONCLIENTMETRICS, sizeof ncma, &ncma, 0), "SPI_GETNONCLIENTMETRICSA");
    CHECK(ncma.lfCaptionFont.lfFaceName[31] == 0 && ncma.lfMessageFont.lfFaceName[0] != 0,
          "logfont_w2a face='%s'", ncma.lfMessageFont.lfFaceName);

    ICONMETRICSA ima;
    memset(&ima, 0, sizeof ima);
    ima.cbSize = sizeof ima;
    CHECK(SystemParametersInfoA(SPI_GETICONMETRICS, sizeof ima, &ima, 0), "SPI_GETICONMETRICSA");
    CHECK(ima.lfFont.lfFaceName[31] == 0, "ICONMETRICSA NUL-terminated");

    LOGFONTA lfa;
    memset(&lfa, 0xaa, sizeof lfa);
    CHECK(SystemParametersInfoA(SPI_GETICONTITLELOGFONT, sizeof lfa, &lfa, 0), "SPI_GETICONTITLELOGFONTA");
    CHECK(lfa.lfFaceName[31] == 0, "LOGFONTA NUL-terminated");

    RECT wa;
    memset(&wa, 0, sizeof wa);
    CHECK(SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0) && wa.right > wa.left, "SPI_GETWORKAREA");
    SetLastError(0);
    CHECK(!SystemParametersInfoW(SPI_GETWORKAREA, 0, ro_page, 0) && GetLastError() == ERROR_NOACCESS, "SPI_GETWORKAREA RO");
    SetLastError(0);
    CHECK(!SystemParametersInfoW(SPI_GETMOUSE, 0, ro_page, 0) && GetLastError() == ERROR_NOACCESS, "SPI_GETMOUSE RO");
    SetLastError(0);
    CHECK(!SystemParametersInfoW(SPI_GETBEEP, 0, ro_page, 0) && GetLastError() == ERROR_NOACCESS, "SPI_GETBEEP RO");
    SetLastError(0);
    CHECK(!SystemParametersInfoA(SPI_GETICONTITLELOGFONT, sizeof(LOGFONTA), ro_page, 0) && GetLastError() == ERROR_NOACCESS,
          "SPI_GETICONTITLELOGFONTA RO");

    typedef BOOL (WINAPI *spidpi_t)(UINT, UINT, void *, UINT, UINT);
    spidpi_t pSpiDpi = (spidpi_t)(void *)GetProcAddress(hu32, "SystemParametersInfoForDpi");
    if (pSpiDpi) {
        LOGFONTW lfw;
        memset(&lfw, 0, sizeof lfw);
        CHECK(pSpiDpi(SPI_GETICONTITLELOGFONT, sizeof lfw, &lfw, 0, 144), "SPIForDpi LOGFONTW");
        SetLastError(0);
        CHECK(!pSpiDpi(SPI_GETICONTITLELOGFONT, sizeof lfw, ro_page, 0, 144) && GetLastError() == ERROR_NOACCESS,
              "SPIForDpi LOGFONTW RO");
    }

    /* ChangeDisplaySettingsW/A with RO DEVMODE -> DISP_CHANGE_BADMODE (-2) + ERROR_NOACCESS */
    SetLastError(0);
    LONG cds = ChangeDisplaySettingsW((DEVMODEW *)ro_page, CDS_TEST);
    CHECK(cds == DISP_CHANGE_BADMODE && GetLastError() == ERROR_NOACCESS, "ChangeDisplaySettingsW RO cds=%ld", cds);
    SetLastError(0);
    cds = ChangeDisplaySettingsA((DEVMODEA *)ro_page, CDS_TEST);
    CHECK(cds == DISP_CHANGE_BADMODE && GetLastError() == ERROR_NOACCESS, "ChangeDisplaySettingsA RO cds=%ld", cds);
}

/* =========================================================================
 * 3. H78-PRF-03/06: kernel32_heap large xheap free/size/realloc
 * ========================================================================= */
static void test_h78_heap(void)
{
    HANDLE h = GetProcessHeap();
    /* Large blocks (> 16 KiB) exercise ms_heap_free_fallback & ms_heap_size_slow */
    void *big1 = HeapAlloc(h, HEAP_ZERO_MEMORY, 64 * 1024);
    void *big2 = HeapAlloc(h, 0, 512 * 1024);
    CHECK(big1 != NULL && big2 != NULL, "HeapAlloc large blocks");
    if (big1) {
        SIZE_T sz = 0;
        XMM_CHECK("HeapSize(64K)", sz = HeapSize(h, 0, big1));
        CHECK(sz == 64 * 1024, "HeapSize 64K got=%zu", (size_t)sz);
        void *grown = HeapReAlloc(h, HEAP_ZERO_MEMORY, big1, 128 * 1024);
        CHECK(grown != NULL, "HeapReAlloc 64K->128K");
        if (grown) {
            CHECK(HeapSize(h, 0, grown) == 128 * 1024, "HeapSize 128K");
            BOOL freed = FALSE;
            XMM_CHECK("HeapFree(128K)", freed = HeapFree(h, 0, grown));
            CHECK(freed, "HeapFree 128K");
        }
    }
    if (big2) {
        BOOL freed = FALSE;
        XMM_CHECK("HeapFree(512K)", freed = HeapFree(h, 0, big2));
        CHECK(freed, "HeapFree 512K");
    }
    /* Small -> large realloc crossing LFH -> xheap (hits ms_heap_realloc_ms_slow) */
    void *sm = HeapAlloc(h, HEAP_ZERO_MEMORY, 128);
    CHECK(sm != NULL, "HeapAlloc 128B");
    if (sm) {
        memset(sm, 0x5a, 128);
        void *lg = HeapReAlloc(h, HEAP_ZERO_MEMORY, sm, 64 * 1024);
        CHECK(lg != NULL && ((BYTE *)lg)[0] == 0x5a && ((BYTE *)lg)[127] == 0x5a && ((BYTE *)lg)[4096] == 0,
              "HeapReAlloc 128B->64K");
        if (lg) CHECK(HeapFree(h, 0, lg), "HeapFree relocated 64K");
    }
    /* Invalid pointer free must fail cleanly without crashing */
    int stack_var = 0;
    CHECK(!HeapFree(h, 0, &stack_var), "HeapFree(stack_var) rejected");
}

/* =========================================================================
 * 4. H78-PRF-04: gdi_draw Ellipse fast empty path & normal fill/stroke
 * ========================================================================= */
static void test_h78_gdi_ellipse(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    BITMAPINFO bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bmi.bmiHeader.biWidth = 32;
    bmi.bmiHeader.biHeight = -32;
    bmi.bmiHeader.biPlanes = 1;
    bmi.bmiHeader.biBitCount = 32;
    bmi.bmiHeader.biCompression = BI_RGB;
    uint32_t *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(bmp != NULL && bits != NULL, "CreateDIBSection 32x32");
    if (bmp && bits) {
        HGDIOBJ oldb = SelectObject(dc, bmp);
        memset(bits, 0, 32 * 32 * 4);
        HBRUSH br = CreateSolidBrush(RGB(0x11, 0x22, 0x33));
        HGDIOBJ oldbr = SelectObject(dc, br);

        /* Degenerate empty rect takes 0-spill fast path & draws nothing */
        BOOL ok = FALSE;
        XMM_CHECK("Ellipse(empty-x)", ok = Ellipse(dc, 8, 4, 8, 24));
        CHECK(ok, "Ellipse l==r");
        XMM_CHECK("Ellipse(empty-y)", ok = Ellipse(dc, 4, 12, 24, 12));
        CHECK(ok, "Ellipse t==b");
        int non_zero = 0;
        for (int i = 0; i < 32 * 32; i++) if (bits[i]) non_zero++;
        CHECK(non_zero == 0, "empty Ellipse drew 0 pixels (got %d)", non_zero);

        /* Real ellipse draws pixels at center */
        XMM_CHECK("Ellipse(normal)", ok = Ellipse(dc, 2, 2, 30, 30));
        CHECK(ok, "Ellipse(2,2,30,30)");
        CHECK((bits[16 * 32 + 16] & 0x00ffffffu) == 0x00112233u,
              "Ellipse center px=0x%08x", bits[16 * 32 + 16]);

        /* Invalid HDC returns FALSE + ERROR_INVALID_HANDLE */
        SetLastError(0);
        CHECK(!Ellipse(NULL, 0, 0, 10, 10) && GetLastError() == ERROR_INVALID_HANDLE, "Ellipse(NULL)");

        SelectObject(dc, oldbr);
        DeleteObject(br);
        SelectObject(dc, oldb);
        DeleteObject(bmp);
    }
    DeleteDC(dc);
}

/* =========================================================================
 * 5. H78-PRF-07: user32_rawpads RegisterRawInputDevices coalesced wakeup
 * ========================================================================= */
static void test_h78_rawpads(void)
{
    RAWINPUTDEVICE reg[2];
    memset(reg, 0, sizeof reg);
    reg[0].usUsagePage = 1; reg[0].usUsage = 4; /* Joystick */
    reg[1].usUsagePage = 1; reg[1].usUsage = 5; /* Gamepad */
    for (int i = 0; i < 8; i++) {
        reg[0].dwFlags = 0; reg[1].dwFlags = 0;
        CHECK(RegisterRawInputDevices(reg, 2, sizeof(RAWINPUTDEVICE)), "RegisterRawInputDevices on iter=%d", i);
        reg[0].dwFlags = RIDEV_REMOVE; reg[1].dwFlags = RIDEV_REMOVE;
        CHECK(RegisterRawInputDevices(reg, 2, sizeof(RAWINPUTDEVICE)), "RegisterRawInputDevices off iter=%d", i);
    }
}

/* =========================================================================
 * 6. H78-PRF-08: d3d10 ScalarView::SetFloat/SetInt/SetBool & Get*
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

typedef struct EffVar10 {
    struct {
        BOOL (WINAPI *IsValid)(void *);
        void *(WINAPI *GetType)(void *);
        HRESULT (WINAPI *GetDesc)(void *, void *);
        void *(WINAPI *GetAnnotationByIndex)(void *, UINT);
        void *(WINAPI *GetAnnotationByName)(void *, const char *);
        void *(WINAPI *GetMemberByIndex)(void *, UINT);
        void *(WINAPI *GetMemberByName)(void *, const char *);
        void *(WINAPI *GetMemberBySemantic)(void *, const char *);
        void *(WINAPI *GetElement)(void *, UINT);
        void *(WINAPI *GetParentConstantBuffer)(void *);
        void *(WINAPI *AsScalar)(void *);
        void *(WINAPI *AsVector)(void *);
        void *(WINAPI *AsMatrix)(void *);
        void *(WINAPI *AsString)(void *);
        void *(WINAPI *AsShaderResource)(void *);
        void *(WINAPI *AsRenderTargetView)(void *);
        void *(WINAPI *AsDepthStencilView)(void *);
        void *(WINAPI *AsConstantBuffer)(void *);
        void *(WINAPI *AsShader)(void *);
        void *(WINAPI *AsBlend)(void *);
        void *(WINAPI *AsDepthStencil)(void *);
        void *(WINAPI *AsRasterizer)(void *);
        void *(WINAPI *AsSampler)(void *);
        HRESULT (WINAPI *SetRawValue)(void *, void *, UINT, UINT);
        HRESULT (WINAPI *GetRawValue)(void *, void *, UINT, UINT);
        /* ScalarVariable slots 25..36 */
        HRESULT (WINAPI *SetFloat)(void *, float);
        HRESULT (WINAPI *GetFloat)(void *, float *);
        HRESULT (WINAPI *SetFloatArray)(void *, float *, UINT, UINT);
        HRESULT (WINAPI *GetFloatArray)(void *, float *, UINT, UINT);
        HRESULT (WINAPI *SetInt)(void *, int);
        HRESULT (WINAPI *GetInt)(void *, int *);
        HRESULT (WINAPI *SetIntArray)(void *, int *, UINT, UINT);
        HRESULT (WINAPI *GetIntArray)(void *, int *, UINT, UINT);
        HRESULT (WINAPI *SetBool)(void *, BOOL);
        HRESULT (WINAPI *GetBool)(void *, BOOL *);
        HRESULT (WINAPI *SetBoolArray)(void *, BOOL *, UINT, UINT);
        HRESULT (WINAPI *GetBoolArray)(void *, BOOL *, UINT, UINT);
    } *v;
} EffVar10;

typedef struct Eff10 {
    struct {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG (WINAPI *AddRef)(void *);
        ULONG (WINAPI *Release)(void *);
        BOOL (WINAPI *IsValid)(void *);
        BOOL (WINAPI *IsPool)(void *);
        HRESULT (WINAPI *GetDevice)(void *, void **);
        HRESULT (WINAPI *GetDesc)(void *, void *);
        void *(WINAPI *GetConstantBufferByIndex)(void *, UINT);
        void *(WINAPI *GetConstantBufferByName)(void *, const char *);
        void *(WINAPI *GetVariableByIndex)(void *, UINT);
        EffVar10 *(WINAPI *GetVariableByName)(void *, const char *);
    } *v;
} Eff10;

static void test_h78_prf08_d3d10(void *ro_page)
{
    HMODULE hd10 = LoadLibraryA("d3d10.dll");
    CHECK(hd10 != NULL, "LoadLibrary(d3d10.dll)");
    if (!hd10) return;

    typedef HRESULT (WINAPI *compile_t)(void *, SIZE_T, const char *, const void *, void *, UINT, UINT, Blob10 **, Blob10 **);
    typedef HRESULT (WINAPI *create_t)(void *, SIZE_T, UINT, void *, void *, Eff10 **);
    compile_t pCompile = (compile_t)(void *)GetProcAddress(hd10, "D3D10CompileEffectFromMemory");
    create_t  pCreate  = (create_t)(void *)GetProcAddress(hd10, "D3D10CreateEffectFromMemory");
    if (!pCompile || !pCreate) return;

    static const char fx_src[] =
        "cbuffer CB { float gF; int gI; bool gB; };\n"
        "float4 PS() : SV_Target { return float4(gF, gI, gB ? 1.0 : 0.0, 1.0); }\n"
        "technique10 T { pass P { SetPixelShader(CompileShader(ps_4_0, PS())); } }\n";

    Blob10 *code = NULL, *err = NULL;
    HRESULT hr = pCompile((void *)fx_src, sizeof(fx_src) - 1, "h78.fx", NULL, NULL, 0, 0, &code, &err);
    if (err) err->v->Release(err);
    if (FAILED(hr) || !code) return;

    DummyDev dev = { g_d10_dev_vtbl, 1 };
    Eff10 *fx = NULL;
    hr = pCreate(code->v->GetBufferPointer(code), code->v->GetBufferSize(code), 0, &dev, NULL, &fx);
    code->v->Release(code);
    CHECK(hr == S_OK && fx != NULL, "D3D10CreateEffectFromMemory hr=0x%08lx", (unsigned long)hr);
    if (!fx) return;

    EffVar10 *vf = (EffVar10 *)fx->v->GetVariableByName(fx, "gF")->v->AsScalar(fx->v->GetVariableByName(fx, "gF"));
    EffVar10 *vi = (EffVar10 *)fx->v->GetVariableByName(fx, "gI")->v->AsScalar(fx->v->GetVariableByName(fx, "gI"));
    EffVar10 *vb = (EffVar10 *)fx->v->GetVariableByName(fx, "gB")->v->AsScalar(fx->v->GetVariableByName(fx, "gB"));
    CHECK(vf && vf->v->IsValid(vf) && vi && vi->v->IsValid(vi) && vb && vb->v->IsValid(vb), "AsScalar valid");
    if (vf && vi && vb) {
        float fv = 0.0f; int iv = 0; BOOL bv = FALSE;
        XMM_CHECK("ScalarView::SetFloat", hr = vf->v->SetFloat(vf, 3.25f));
        CHECK(hr == S_OK, "SetFloat hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("ScalarView::GetFloat", hr = vf->v->GetFloat(vf, &fv));
        CHECK(hr == S_OK && fv == 3.25f, "GetFloat=%g", fv);
        CHECK(vf->v->GetFloat(vf, (float *)ro_page) == E_INVALIDARG, "GetFloat(RO)");
        CHECK(vf->v->GetFloat(vf, NULL) == E_INVALIDARG, "GetFloat(NULL)");

        XMM_CHECK("ScalarView::SetInt", hr = vi->v->SetInt(vi, -42));
        CHECK(hr == S_OK, "SetInt hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("ScalarView::GetInt", hr = vi->v->GetInt(vi, &iv));
        CHECK(hr == S_OK && iv == -42, "GetInt=%d", iv);

        XMM_CHECK("ScalarView::SetBool", hr = vb->v->SetBool(vb, TRUE));
        CHECK(hr == S_OK, "SetBool hr=0x%08lx", (unsigned long)hr);
        XMM_CHECK("ScalarView::GetBool", hr = vb->v->GetBool(vb, &bv));
        CHECK(hr == S_OK && bv != 0, "GetBool=%d", bv);

        /* Cross-type conversion: SetInt on float var, SetFloat on int var */
        CHECK(vf->v->SetInt(vf, 7) == S_OK && vf->v->GetFloat(vf, &fv) == S_OK && fv == 7.0f, "SetInt->GetFloat=%g", fv);
        CHECK(vi->v->SetFloat(vi, 9.75f) == S_OK && vi->v->GetInt(vi, &iv) == S_OK && iv == 9, "SetFloat->GetInt=%d", iv);
    }
    fx->v->Release(fx);
}

/* =========================================================================
 * 7. H78-PRF-02/06 + H78-AV-07 + H78-WSI-05/06: D2D1 (Effect, Geom, Ink, Coons)
 * ========================================================================= */
static const GUID IID_IUnknown_T            = { 0x00000000, 0x0000, 0x0000, { 0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID IID_ID3D11Device_T        = { 0xdb6f6ddb, 0xac77, 0x4e88, { 0x82, 0x53, 0x81, 0x9d, 0xf9, 0xbb, 0xf1, 0x40 } };
static const GUID IID_ID3D11Device1_T       = { 0xa04bfb29, 0x08ef, 0x43d6, { 0xa4, 0x9c, 0xa9, 0xbd, 0xbd, 0xcb, 0xe6, 0x86 } };
static const GUID IID_ID3D11DeviceContext1_T= { 0xbb2c6faa, 0xb5fb, 0x4082, { 0x8e, 0x6b, 0x38, 0x8b, 0x8c, 0xfa, 0x90, 0xe1 } };
static const GUID IID_IDXGIDevice_T         = { 0x54ec77fa, 0x1377, 0x44e6, { 0x8c, 0x32, 0x88, 0xfd, 0x5f, 0x44, 0xc8, 0x4c } };
static const GUID IID_ID2D1Factory1_T       = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f } };
static const GUID IID_ID2D1Device2_T        = { 0xa44472e1, 0x8dfb, 0x4e60, { 0x84, 0x92, 0x6e, 0x28, 0x61, 0xc9, 0xca, 0x8b } };
static const GUID IID_ID2D1EffectImpl_T     = { 0xa248fd3f, 0x3e6c, 0x4e63, { 0x9f, 0x03, 0x7f, 0x68, 0xec, 0xc9, 0x1d, 0xb9 } };
static const GUID CLSID_D2D1ColorMatrix_T   = { 0x921f03d6, 0x641c, 0x47df, { 0x85, 0x2d, 0xb4, 0xbb, 0x61, 0x53, 0xae, 0x11 } };
static const GUID CLSID_D2D1GaussianBlur_T  = { 0x1feb6d69, 0x2fe6, 0x4ac9, { 0x8c, 0x58, 0x1d, 0x7f, 0x93, 0xe7, 0xa6, 0xa5 } };
static const GUID CLSID_D2D1Convolve_T      = { 0x407f8c08, 0x5533, 0x4331, { 0xa3, 0x41, 0x23, 0xcc, 0x38, 0x77, 0x84, 0x3e } };
static const GUID CLSID_H78CustomFx_T       = { 0x781440ab, 0x2345, 0x4678, { 0x89, 0xab, 0xcd, 0xef, 0x11, 0x22, 0x33, 0x78 } };

static int guid_eq(const GUID *a, const GUID *b) { return a && b && memcmp(a, b, sizeof(GUID)) == 0; }
static void *vt_slot(void *obj, int slot) { return (*(void ***)obj)[slot]; }
static ULONG com_rel(void *p) { return p ? ((ULONG (WINAPI *)(void *))vt_slot(p, 2))(p) : 0; }
static HRESULT com_qi(void *p, const GUID *iid, void **out) { return ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(p, 0))(p, iid, out); }

typedef struct MockD3D { void **vt; LONG refs; int kind; } MockD3D;
static void *g_dev_vt[64];
static void *g_ctx_vt[140];
static void *g_res_vt[8];
static MockD3D *md3d_new(void **vt, int kind) { MockD3D *o = (MockD3D *)calloc(1, sizeof *o); o->vt = vt; o->refs = 1; o->kind = kind; return o; }
static ULONG WINAPI md3d_addref(MockD3D *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI md3d_release(MockD3D *o) { LONG r = InterlockedDecrement(&o->refs); if (!r) free(o); return (ULONG)r; }
static HRESULT WINAPI md3d_qi(MockD3D *o, const GUID *iid, void **out)
{
    *out = NULL;
    if (guid_eq(iid, &IID_IUnknown_T)) { md3d_addref(o); *out = o; return S_OK; }
    if (o->kind == 1 && (guid_eq(iid, &IID_ID3D11Device_T) || guid_eq(iid, &IID_ID3D11Device1_T) || guid_eq(iid, &IID_IDXGIDevice_T))) {
        md3d_addref(o); *out = o; return S_OK;
    }
    if (o->kind == 2 && guid_eq(iid, &IID_ID3D11DeviceContext1_T)) { md3d_addref(o); *out = o; return S_OK; }
    return E_NOINTERFACE;
}
static HRESULT WINAPI md3d_create_buf(MockD3D *d, const void *a, const void *b, void **o) { (void)d;(void)a;(void)b; *o = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_sh(MockD3D *d, const void *a, SIZE_T b, void *c, void **o) { (void)d;(void)a;(void)b;(void)c; *o = md3d_new(g_res_vt, 3); return S_OK; }
static HRESULT WINAPI md3d_create_st(MockD3D *d, const void *a, void **o) { (void)d;(void)a; *o = md3d_new(g_res_vt, 3); return S_OK; }
static UINT WINAPI md3d_fl(MockD3D *d) { (void)d; return 0xb000; }
static HRESULT WINAPI md3d_removed(MockD3D *d) { (void)d; return S_OK; }
static void WINAPI md3d_imm_ctx(MockD3D *d, void **o) { (void)d; *o = md3d_new(g_ctx_vt, 2); }
static HRESULT WINAPI md3d_ctx_state(MockD3D *d, UINT f, const UINT *fl, UINT n, UINT sdk, const GUID *iid, UINT *ch, void **o)
{ (void)d;(void)f;(void)fl;(void)n;(void)sdk;(void)iid; if (ch) *ch = 0xb000; *o = md3d_new(g_res_vt, 3); return S_OK; }

typedef struct { void **vt; LONG refs; void *ectx_seen; } MockFxImpl;
static void *g_ro_for_fx = NULL;
static HRESULT WINAPI mfx_qi(MockFxImpl *m, const GUID *iid, void **o)
{
    *o = NULL;
    if (guid_eq(iid, &IID_IUnknown_T) || guid_eq(iid, &IID_ID2D1EffectImpl_T)) {
        InterlockedIncrement(&m->refs); *o = m; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mfx_addref(MockFxImpl *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI mfx_release(MockFxImpl *m) { LONG r = InterlockedDecrement(&m->refs); if (!r) free(m); return (ULONG)r; }
static HRESULT WINAPI mfx_init(MockFxImpl *m, void *ectx, void *graph)
{
    (void)m; (void)graph;
    /* Exercise EffectContext::GetDpi, GetMaximumSupportedFeatureLevel, and ResourceTexture::Update (H78-WSI-06, H78-AV-07) */
    float dx = 0.0f, dy = 0.0f;
    ((void (WINAPI *)(void *, float *, float *))vt_slot(ectx, 3))(ectx, &dx, &dy);
    CHECK(dx == 96.0f && dy == 96.0f, "EffectContext::GetDpi=%g,%g", dx, dy);
    ((void (WINAPI *)(void *, float *, float *))vt_slot(ectx, 3))(ectx, (float *)g_ro_for_fx, (float *)g_ro_for_fx);

    UINT32 lvls[2] = { 0xa000u, 0xb000u }, maxl = 0;
    HRESULT hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, UINT32, UINT32 *))vt_slot(ectx, 5))(ectx, lvls, 2, &maxl);
    CHECK(hr == S_OK && maxl == 0xb000u, "GetMaximumSupportedFeatureLevel hr=0x%08lx max=0x%x", (unsigned long)hr, maxl);
    hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, UINT32, UINT32 *))vt_slot(ectx, 5))(ectx, lvls, 2, (UINT32 *)g_ro_for_fx);
    CHECK(hr == E_INVALIDARG, "GetMaximumSupportedFeatureLevel RO hr=0x%08lx", (unsigned long)hr);

    /* CreateResourceTexture (slot 15) + ResourceTexture::Update (slot 3) */
    struct { const UINT32 *extents; UINT32 dimensions, bufferPrecision, channelDepth, filter; const UINT32 *extendModes; } rtp;
    UINT32 exts[2] = { 4, 4 }, em[2] = { 0, 0 };
    rtp.extents = exts; rtp.dimensions = 2; rtp.bufferPrecision = 1 /* 8BPC_UNORM */; rtp.channelDepth = 4; rtp.filter = 0; rtp.extendModes = em;
    BYTE init_px[4 * 4 * 4];
    memset(init_px, 0x11, sizeof init_px);
    void *rtex = NULL;
    hr = ((HRESULT (WINAPI *)(void *, const GUID *, const void *, const BYTE *, const UINT32 *, UINT32, void **))vt_slot(ectx, 15))(
        ectx, NULL, &rtp, init_px, NULL, sizeof init_px, &rtex);
    CHECK(hr == S_OK && rtex != NULL, "CreateResourceTexture hr=0x%08lx", (unsigned long)hr);
    if (rtex) {
        UINT32 lo[2] = { 1, 1 }, hi[2] = { 3, 3 }, st[1] = { 8 };
        BYTE patch[16]; memset(patch, 0x55, sizeof patch);
        hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, const UINT32 *, const UINT32 *, UINT32, const BYTE *, UINT32))vt_slot(rtex, 3))(
            rtex, lo, hi, st, 2, patch, sizeof patch);
        CHECK(hr == S_OK, "ResourceTexture::Update ok hr=0x%08lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, const UINT32 *, const UINT32 *, UINT32, const BYTE *, UINT32))vt_slot(rtex, 3))(
            rtex, (const UINT32 *)(uintptr_t)0x1000, hi, st, 2, patch, sizeof patch);
        CHECK(hr == E_INVALIDARG, "ResourceTexture::Update bad min_ext hr=0x%08lx", (unsigned long)hr);
        hr = ((HRESULT (WINAPI *)(void *, const UINT32 *, const UINT32 *, const UINT32 *, UINT32, const BYTE *, UINT32))vt_slot(rtex, 3))(
            rtex, lo, hi, (const UINT32 *)(uintptr_t)0x1000, 2, patch, sizeof patch);
        CHECK(hr == E_INVALIDARG, "ResourceTexture::Update bad strides hr=0x%08lx", (unsigned long)hr);
        com_rel(rtex);
    }
    return S_OK;
}
static HRESULT WINAPI mfx_prep(MockFxImpl *m, UINT32 c) { (void)m; (void)c; return S_OK; }
static HRESULT WINAPI mfx_setg(MockFxImpl *m, void *g) { (void)m; (void)g; return S_OK; }
static void *g_mfx_vt[6] = { (void *)mfx_qi, (void *)mfx_addref, (void *)mfx_release, (void *)mfx_init, (void *)mfx_prep, (void *)mfx_setg };
static HRESULT WINAPI create_h78_fx_impl(void **o) { MockFxImpl *m = (MockFxImpl *)calloc(1, sizeof *m); m->vt = g_mfx_vt; m->refs = 1; *o = m; return S_OK; }

typedef struct { float x, y; } PT2F;
typedef struct { float l, t, r, b; } RC_F;
typedef struct { RC_F rect; float rx, ry; } RRC_F;
typedef struct { PT2F c; float rx, ry; } ELL_F;
typedef struct { float _11, _12, _21, _22, _31, _32; } MAT32;
typedef struct { PT2F point; PT2F size; float rot; UINT32 sweep; UINT32 arcSize; } ARC_SEG;
typedef struct { float x, y, radius; } INK_PT;
typedef struct { INK_PT p1, p2, p3; } INK_SEG;
typedef struct { UINT32 shape; MAT32 xf; } INK_STYLE_P;

static void test_h78_d2d1(void *ro_page)
{
    g_ro_for_fx = ro_page;
    g_res_vt[0] = (void *)md3d_qi; g_res_vt[1] = (void *)md3d_addref; g_res_vt[2] = (void *)md3d_release;
    g_ctx_vt[0] = (void *)md3d_qi; g_ctx_vt[1] = (void *)md3d_addref; g_ctx_vt[2] = (void *)md3d_release;
    g_dev_vt[0] = (void *)md3d_qi; g_dev_vt[1] = (void *)md3d_addref; g_dev_vt[2] = (void *)md3d_release;
    g_dev_vt[3] = (void *)md3d_create_buf; g_dev_vt[5] = (void *)md3d_create_buf;
    g_dev_vt[7] = (void *)md3d_create_buf; g_dev_vt[9] = (void *)md3d_create_buf;
    g_dev_vt[12] = (void *)md3d_create_sh; g_dev_vt[15] = (void *)md3d_create_sh;
    g_dev_vt[20] = (void *)md3d_create_st; g_dev_vt[22] = (void *)md3d_create_st;
    g_dev_vt[23] = (void *)md3d_create_st;
    g_dev_vt[37] = (void *)md3d_fl; g_dev_vt[39] = (void *)md3d_removed;
    g_dev_vt[40] = (void *)md3d_imm_ctx; g_dev_vt[47] = (void *)md3d_ctx_state;

    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "LoadLibrary(d2d1.dll)");
    if (!hd2d) return;

    /* H78-PRF-06: D2D1GetGradientMeshInteriorPointsFromCoonsPatch */
    typedef void (WINAPI *coons_t)(const PT2F *, const PT2F *, const PT2F *, const PT2F *,
                                   const PT2F *, const PT2F *, const PT2F *, const PT2F *,
                                   const PT2F *, const PT2F *, const PT2F *, const PT2F *,
                                   PT2F *, PT2F *, PT2F *, PT2F *);
    coons_t pCoons = (coons_t)(void *)GetProcAddress(hd2d, "D2D1GetGradientMeshInteriorPointsFromCoonsPatch");
    CHECK(pCoons != NULL, "D2D1GetGradientMeshInteriorPointsFromCoonsPatch");
    if (pCoons) {
        PT2F p[12] = { {0,0},{1,0},{2,0},{3,0},{3,1},{3,2},{3,3},{2,3},{1,3},{0,3},{0,2},{0,1} };
        PT2F o[4] = {};
        pCoons(&p[0],&p[1],&p[2],&p[3],&p[4],&p[5],&p[6],&p[7],&p[8],&p[9],&p[10],&p[11],&o[0],&o[1],&o[2],&o[3]);
        CHECK(fabsf(o[0].x - 1.0f) < 1e-4f && fabsf(o[0].y - 1.0f) < 1e-4f &&
              fabsf(o[3].x - 2.0f) < 1e-4f && fabsf(o[3].y - 2.0f) < 1e-4f,
              "Coons interior (%.2f,%.2f) (%.2f,%.2f)", o[0].x, o[0].y, o[3].x, o[3].y);
        /* RO outputs must not crash */
        pCoons(&p[0],&p[1],&p[2],&p[3],&p[4],&p[5],&p[6],&p[7],&p[8],&p[9],&p[10],&p[11],
               (PT2F *)ro_page, NULL, (PT2F *)ro_page, NULL);
    }

    typedef HRESULT (WINAPI *cf_t)(UINT32, const GUID *, const void *, void **);
    cf_t pCF = (cf_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");
    void *fac = NULL;
    HRESULT hr = pCF ? pCF(1, &IID_ID2D1Factory1_T, NULL, &fac) : E_FAIL;
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory hr=0x%08lx", (unsigned long)hr);
    if (!fac) return;

    /* H78-WSI-05: Rect, RoundedRect, Ellipse, Path+AddArc, Group, Transformed geometries */
    RC_F rc = { 0, 0, 10, 20 };
    RRC_F rrc = { { 0, 0, 20, 20 }, 4, 4 };
    ELL_F ell = { { 10, 10 }, 5, 5 };
    void *g_rect = NULL, *g_rrect = NULL, *g_ell = NULL, *g_path = NULL, *g_grp = NULL, *g_xf = NULL;
    CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, const RC_F *, void **))vt_slot(fac, 5))(fac, &rc, &g_rect)) && g_rect, "CreateRectangleGeometry");
    CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, const RRC_F *, void **))vt_slot(fac, 6))(fac, &rrc, &g_rrect)) && g_rrect, "CreateRoundedRectangleGeometry");
    CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, const ELL_F *, void **))vt_slot(fac, 7))(fac, &ell, &g_ell)) && g_ell, "CreateEllipseGeometry");
    if (g_rect) {
        RC_F got = {};
        ((void (WINAPI *)(void *, RC_F *))vt_slot(g_rect, 17))(g_rect, &got);
        CHECK(got.r == 10.0f && got.b == 20.0f, "RectGeometry::GetRect");
        ((void (WINAPI *)(void *, RC_F *))vt_slot(g_rect, 17))(g_rect, (RC_F *)ro_page); /* RO must not crash */
    }
    CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vt_slot(fac, 10))(fac, &g_path)) && g_path, "CreatePathGeometry");
    if (g_path) {
        void *sink = NULL;
        hr = ((HRESULT (WINAPI *)(void *, void **))vt_slot(g_path, 17))(g_path, &sink);
        CHECK(hr == S_OK && sink != NULL, "PathGeometry::Open");
        if (sink) {
            ((void (WINAPI *)(void *, PT2F, UINT32))vt_slot(sink, 5))(sink, (PT2F){ 0, 0 }, 0);
            ARC_SEG arc = { { 10, 10 }, { 10, 10 }, 0.0f, 1, 0 };
            ((void (WINAPI *)(void *, const ARC_SEG *))vt_slot(sink, 14))(sink, &arc);
            ((void (WINAPI *)(void *, UINT32))vt_slot(sink, 8))(sink, 1);
            CHECK(((HRESULT (WINAPI *)(void *))vt_slot(sink, 9))(sink) == S_OK, "Sink::Close after AddArc");
            com_rel(sink);
        }
        /* Simplify path into a second sink (exercises simplify_bezier) */
        void *g_path2 = NULL, *sink2 = NULL;
        if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vt_slot(fac, 10))(fac, &g_path2)) && g_path2) {
            if (SUCCEEDED(((HRESULT (WINAPI *)(void *, void **))vt_slot(g_path2, 17))(g_path2, &sink2)) && sink2) {
                hr = ((HRESULT (WINAPI *)(void *, UINT32, const MAT32 *, float, void *))vt_slot(g_path, 9))(g_path, 0 /* LINES */, NULL, 0.25f, sink2);
                CHECK(hr == S_OK, "PathGeometry::Simplify hr=0x%08lx", (unsigned long)hr);
                ((HRESULT (WINAPI *)(void *))vt_slot(sink2, 9))(sink2);
                com_rel(sink2);
            }
            com_rel(g_path2);
        }
    }
    void *arr[2] = { g_rect, g_ell };
    if (g_rect && g_ell) {
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, UINT32, void **, UINT32, void **))vt_slot(fac, 8))(fac, 0, arr, 2, &g_grp)) && g_grp,
              "CreateGeometryGroup");
        MAT32 m = { 2, 0, 0, 2, 5, 5 };
        CHECK(SUCCEEDED(((HRESULT (WINAPI *)(void *, void *, const MAT32 *, void **))vt_slot(fac, 9))(fac, g_ell, &m, &g_xf)) && g_xf,
              "CreateTransformedGeometry");
    }
    com_rel(g_xf); com_rel(g_grp); com_rel(g_path); com_rel(g_ell); com_rel(g_rrect); com_rel(g_rect);

    /* Headless Device + DeviceContext2 for Effects (H78-PRF-02) & Ink (H78-WSI-06) */
    MockD3D *mdev = md3d_new(g_dev_vt, 1);
    void *dev = NULL, *dev2 = NULL, *dc = NULL;
    hr = ((HRESULT (WINAPI *)(void *, void *, void **))vt_slot(fac, 17))(fac, mdev, &dev);
    if (SUCCEEDED(hr) && dev) hr = com_qi(dev, &IID_ID2D1Device2_T, &dev2);
    if (SUCCEEDED(hr) && dev2) hr = ((HRESULT (WINAPI *)(void *, UINT32, void **))vt_slot(dev2, 12))(dev2, 0, &dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "Headless D2D1 DeviceContext2 hr=0x%08lx", (unsigned long)hr);

    if (dc) {
        /* H78-PRF-02: Effect::SetValue SBO fast path (4B float, 64B matrix) & >64B heap fallback (80B 5x4 color matrix) */
        void *fx_blur = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1GaussianBlur_T, &fx_blur);
        CHECK(hr == S_OK && fx_blur != NULL, "CreateEffect(GaussianBlur) hr=0x%08lx", (unsigned long)hr);
        if (fx_blur) {
            float sd = 4.5f, got_sd = 0.0f;
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(fx_blur, 9))(fx_blur, 0, 0, (const BYTE *)&sd, sizeof sd);
            CHECK(hr == S_OK, "Effect::SetValue 4B SBO hr=0x%08lx", (unsigned long)hr);
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, BYTE *, UINT32))vt_slot(fx_blur, 11))(fx_blur, 0, 0, (BYTE *)&got_sd, sizeof got_sd);
            CHECK(hr == S_OK && got_sd == 4.5f, "Effect::GetValue 4B got=%g", got_sd);
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(fx_blur, 9))(fx_blur, 0, 0, (const BYTE *)(uintptr_t)0x1000, 4);
            CHECK(hr == E_INVALIDARG, "Effect::SetValue bad ptr hr=0x%08lx", (unsigned long)hr);
            com_rel(fx_blur);
        }

        void *fx_cm = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_D2D1ColorMatrix_T, &fx_cm);
        CHECK(hr == S_OK && fx_cm != NULL, "CreateEffect(ColorMatrix) hr=0x%08lx", (unsigned long)hr);
        if (fx_cm) {
            float m54[20] = { 1,0,0,0, 0,1,0,0, 0,0,1,0, 0,0,0,1, 0.25f,0.5f,0.75f,0.0f };
            float got54[20] = {};
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(fx_cm, 9))(fx_cm, 0, 0, (const BYTE *)m54, sizeof m54);
            CHECK(hr == S_OK, "Effect::SetValue 80B >64B fallback hr=0x%08lx", (unsigned long)hr);
            hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, BYTE *, UINT32))vt_slot(fx_cm, 11))(fx_cm, 0, 0, (BYTE *)got54, sizeof got54);
            CHECK(hr == S_OK && got54[16] == 0.25f && got54[18] == 0.75f, "Effect::GetValue 80B");
            com_rel(fx_cm);
        }

        /* CustomEffect::SetValue (SBO <=64B + >64B string) + Output::GetFactory/GetOutput (RO safe) + EffectContext + ResourceTexture */
        static const WCHAR k_xml[] =
            L"<?xml version='1.0'?><Effect>"
            L"<Property name='DisplayName' type='string' value='H78'/>"
            L"<Property name='Author' type='string' value='T'/>"
            L"<Property name='Category' type='string' value='T'/>"
            L"<Property name='Description' type='string' value='T'/>"
            L"<Inputs minimum='0' maximum='1'><Input name='In0'/></Inputs></Effect>";
        hr = ((HRESULT (WINAPI *)(void *, const GUID *, const WCHAR *, const void *, UINT32, void *))vt_slot(fac, 23))(
            fac, &CLSID_H78CustomFx_T, k_xml, NULL, 0, (void *)create_h78_fx_impl);
        CHECK(hr == S_OK, "RegisterEffectFromString hr=0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            void *cfx = NULL;
            hr = ((HRESULT (WINAPI *)(void *, const GUID *, void **))vt_slot(dc, 63))(dc, &CLSID_H78CustomFx_T, &cfx);
            CHECK(hr == S_OK && cfx != NULL, "CreateEffect(H78Custom) hr=0x%08lx", (unsigned long)hr);
            if (cfx) {
                /* D2D1_PROPERTY_CACHED = 0x80000006 (BOOL 4B -> SBO fast path) */
                UINT32 idx_cached = ((UINT32 (WINAPI *)(void *, const WCHAR *))vt_slot(cfx, 7))(cfx, L"Cached");
                BOOL cval = TRUE, cgot = FALSE;
                hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, const BYTE *, UINT32))vt_slot(cfx, 9))(cfx, idx_cached, 0, (const BYTE *)&cval, sizeof cval);
                CHECK(hr == S_OK, "CustomEffect::SetValue(CACHED) hr=0x%08lx", (unsigned long)hr);
                hr = ((HRESULT (WINAPI *)(void *, UINT32, UINT32, BYTE *, UINT32))vt_slot(cfx, 11))(cfx, idx_cached, 0, (BYTE *)&cgot, sizeof cgot);
                CHECK(hr == S_OK && cgot == TRUE, "CustomEffect::GetValue(CACHED)=%d", cgot);

                /* GetOutput (slot 18) with RO out ptr must not crash or leak */
                ((void (WINAPI *)(void *, void **))vt_slot(cfx, 18))(cfx, (void **)ro_page);
                void *out_img = NULL;
                ((void (WINAPI *)(void *, void **))vt_slot(cfx, 18))(cfx, &out_img);
                CHECK(out_img != NULL, "CustomEffect::GetOutput ok");
                if (out_img) {
                    /* Output::GetFactory (slot 3) with RO out ptr must not crash or leak */
                    ((void (WINAPI *)(void *, void **))vt_slot(out_img, 3))(out_img, (void **)ro_page);
                    com_rel(out_img);
                }
                com_rel(cfx);
            }
            ((HRESULT (WINAPI *)(void *, const GUID *))vt_slot(fac, 24))(fac, &CLSID_H78CustomFx_T);
        }

        /* H78-WSI-06: ID2D1InkStyle & ID2D1Ink (slots 95=CreateInk, 96=CreateInkStyle on ID2D1DeviceContext2) */
        INK_STYLE_P sp = { 0, { 1, 0, 0, 1, 0, 0 } };
        void *istyle = NULL, *ink = NULL;
        hr = ((HRESULT (WINAPI *)(void *, const void *, void **))vt_slot(dc, 96))(dc, &sp, &istyle);
        CHECK(hr == S_OK && istyle != NULL, "CreateInkStyle hr=0x%08lx", (unsigned long)hr);
        if (istyle) {
            MAT32 m2 = { 2, 0, 0, 3, 1, 2 }, mgot = {};
            ((void (WINAPI *)(void *, const MAT32 *))vt_slot(istyle, 4))(istyle, &m2);
            ((void (WINAPI *)(void *, MAT32 *))vt_slot(istyle, 5))(istyle, &mgot);
            CHECK(mgot._11 == 2.0f && mgot._22 == 3.0f, "InkStyle GetNibTransform");
            ((void (WINAPI *)(void *, MAT32 *))vt_slot(istyle, 5))(istyle, (MAT32 *)ro_page);
            ((void (WINAPI *)(void *, const MAT32 *))vt_slot(istyle, 4))(istyle, (const MAT32 *)(uintptr_t)0x1000);
        }
        INK_PT stpt = { 1.0f, 2.0f, 3.0f };
        hr = ((HRESULT (WINAPI *)(void *, const void *, void **))vt_slot(dc, 95))(dc, &stpt, &ink);
        CHECK(hr == S_OK && ink != NULL, "CreateInk hr=0x%08lx", (unsigned long)hr);
        if (ink) {
            INK_PT pnew = { 5.0f, 6.0f, 2.0f }, pgot = {};
            ((void (WINAPI *)(void *, const INK_PT *))vt_slot(ink, 4))(ink, &pnew);
            ((INK_PT *(WINAPI *)(void *, INK_PT *))vt_slot(ink, 5))(ink, &pgot);
            CHECK(pgot.x == 5.0f && pgot.y == 6.0f && pgot.radius == 2.0f, "Ink GetStartPoint");
            ((INK_PT *(WINAPI *)(void *, INK_PT *))vt_slot(ink, 5))(ink, (INK_PT *)ro_page);

            INK_SEG seg = { { 6, 6, 2 }, { 8, 8, 2 }, { 10, 10, 2 } }, sgot = {};
            CHECK(((HRESULT (WINAPI *)(void *, const INK_SEG *, UINT32))vt_slot(ink, 6))(ink, &seg, 1) == S_OK, "Ink::AddSegments");
            CHECK(((HRESULT (WINAPI *)(void *, UINT32, INK_SEG *, UINT32))vt_slot(ink, 11))(ink, 0, &sgot, 1) == S_OK && sgot.p3.x == 10.0f,
                  "Ink::GetSegments");
            CHECK(((HRESULT (WINAPI *)(void *, UINT32, INK_SEG *, UINT32))vt_slot(ink, 11))(ink, 0, (INK_SEG *)ro_page, 1) == E_INVALIDARG,
                  "Ink::GetSegments RO");
            RC_F bounds = {};
            CHECK(((HRESULT (WINAPI *)(void *, void *, const MAT32 *, RC_F *))vt_slot(ink, 13))(ink, istyle, NULL, &bounds) == S_OK &&
                  bounds.r > bounds.l, "Ink::GetBounds");
            CHECK(((HRESULT (WINAPI *)(void *, void *, const MAT32 *, RC_F *))vt_slot(ink, 13))(ink, istyle, NULL, (RC_F *)ro_page) == E_INVALIDARG,
                  "Ink::GetBounds RO");
            com_rel(ink);
        }
        com_rel(istyle);
    }
    com_rel(dc); com_rel(dev2); com_rel(dev); md3d_release(mdev);
    com_rel(fac);
}

int main(void)
{
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc ro_page");
    if (!ro_page) return 1;

    test_h78_prf01_crt_math();
    test_h78_display(ro_page);
    test_h78_heap();
    test_h78_gdi_ellipse();
    test_h78_rawpads();
    test_h78_prf08_d3d10(ro_page);
    test_h78_d2d1(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    printf("checks=%ld fails=%ld\n", (long)g_checks, (long)g_fails);
    if (g_fails == 0) {
        printf("TEST_H78_P1_PERF1_1440 OK\n");
        return 0;
    }
    return 1;
}
