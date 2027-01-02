/*
 * Focused dual-arch regression test for Bug Hunt 89 P2 perf2:
 *   - H89-PRF-03: LocalReAlloc / GlobalReAlloc fixed & moveable paths
 *   - H89-PRF-05: GetMonitorInfoW / GetMonitorInfoA handle-first validation & info
 *   - H89-PRF-06: RtlIsThreadWithinLoaderCallout, GetModuleFileNameW / GetModuleFileNameA
 *   - H89-PRF-07: CreateSolidBrush, ExtCreatePen, CreateCompatibleBitmap,
 *                 ExtTextOutW, TextOutW, DrawTextW, DrawTextExW
 * Pins x64 XMM6-15 callee-saved preservation and Win11 behavioral/LastError parity.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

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
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void test_heap_realloc(void)
{
    /* Fixed LFH block: LMEM_MODIFY, LMEM_DISCARDABLE, in-place refuse, relocate+zero */
    HLOCAL h = LocalAlloc(LMEM_FIXED | LMEM_ZEROINIT, 32);
    CHECK(h != NULL, "LocalAlloc fixed");
    if (!h) return;
    memset(h, 0x5A, 32);

    HLOCAL r;
    XMM_GUARD_BEGIN();
    r = LocalReAlloc(h, 0, LMEM_MODIFY);
    XMM_GUARD_END("LocalReAlloc fixed LMEM_MODIFY");
    CHECK(r == h, "LocalReAlloc LMEM_MODIFY returns same handle");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    r = LocalReAlloc(h, 64, LMEM_DISCARDABLE);
    XMM_GUARD_END("LocalReAlloc fixed LMEM_DISCARDABLE");
    CHECK(r == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "LocalReAlloc LMEM_DISCARDABLE");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    r = LocalReAlloc(h, 64, 0);
    XMM_GUARD_END("LocalReAlloc fixed LFH in-place refuse");
    CHECK(r == NULL && GetLastError() == ERROR_NOT_ENOUGH_MEMORY, "LocalReAlloc LFH fixed without LMEM_MOVEABLE");

    XMM_GUARD_BEGIN();
    r = LocalReAlloc(h, 128, LMEM_MOVEABLE | LMEM_ZEROINIT);
    XMM_GUARD_END("LocalReAlloc fixed LMEM_MOVEABLE|ZEROINIT");
    CHECK(r != NULL, "LocalReAlloc relocate");
    if (r) {
        const unsigned char *b = (const unsigned char *)r;
        int ok_copy = 1, ok_zero = 1;
        for (int i = 0; i < 32; i++) if (b[i] != 0x5A) ok_copy = 0;
        for (int i = 32; i < 128; i++) if (b[i] != 0) ok_zero = 0;
        CHECK(ok_copy && ok_zero, "LocalReAlloc preserved 32B and zeroed 96B");
        h = r;
    }
    LocalFree(h);

    /* Invalid pointers: NULL -> ERROR_NOACCESS, unaligned -> ERROR_INVALID_HANDLE */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    r = LocalReAlloc(NULL, 16, LMEM_MOVEABLE);
    XMM_GUARD_END("LocalReAlloc NULL");
    CHECK(r == NULL && GetLastError() == ERROR_NOACCESS, "LocalReAlloc(NULL) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    XMM_GUARD_BEGIN();
    r = LocalReAlloc((HLOCAL)(uintptr_t)0x12345, 16, LMEM_MOVEABLE);
    XMM_GUARD_END("LocalReAlloc unaligned");
    CHECK(r == NULL && GetLastError() == ERROR_INVALID_HANDLE, "LocalReAlloc(unaligned) gle=%lu", (unsigned long)GetLastError());

    /* Moveable handle via GlobalAlloc / GlobalReAlloc */
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, 48);
    CHECK(g != NULL, "GlobalAlloc moveable");
    if (g) {
        void *p = GlobalLock(g);
        CHECK(p != NULL, "GlobalLock");
        if (p) {
            memset(p, 0x3C, 48);
            GlobalUnlock(g);
        }
        HGLOBAL g2;
        XMM_GUARD_BEGIN();
        g2 = GlobalReAlloc(g, 512, GMEM_MOVEABLE | GMEM_ZEROINIT);
        XMM_GUARD_END("GlobalReAlloc moveable grow");
        CHECK(g2 == g, "GlobalReAlloc keeps moveable handle");
        p = GlobalLock(g);
        if (p) {
            const unsigned char *b = (const unsigned char *)p;
            int ok = 1;
            for (int i = 0; i < 48; i++) if (b[i] != 0x3C) ok = 0;
            for (int i = 48; i < 512; i++) if (b[i] != 0) ok = 0;
            CHECK(ok, "GlobalReAlloc moveable content+zero");
            GlobalUnlock(g);
        }
        XMM_GUARD_BEGIN();
        g2 = GlobalReAlloc(g, 0, GMEM_MODIFY | GMEM_DISCARDABLE);
        XMM_GUARD_END("GlobalReAlloc moveable LMEM_MODIFY");
        CHECK(g2 == g, "GlobalReAlloc moveable modify");
        GlobalFree(g);
    }

    /* GlobalReAlloc fixed -> moveable conversion */
    HGLOBAL gf = GlobalAlloc(GMEM_FIXED, 24);
    if (gf) {
        memset(gf, 0x7E, 24);
        HGLOBAL gm;
        XMM_GUARD_BEGIN();
        gm = GlobalReAlloc(gf, 0, GMEM_MOVEABLE | GMEM_MODIFY);
        XMM_GUARD_END("GlobalReAlloc fixed->moveable");
        CHECK(gm != NULL && gm != gf, "GlobalReAlloc fixed->moveable returned new handle");
        if (gm) {
            void *p = GlobalLock(gm);
            CHECK(p != NULL && ((const unsigned char *)p)[0] == 0x7E && ((const unsigned char *)p)[23] == 0x7E, "fixed->moveable preserved data");
            if (p) GlobalUnlock(gm);
            GlobalFree(gm);
        }
    }
}

static void test_monitor_info(void)
{
    BOOL ok;
    /* Handle-first validation: invalid handle with NULL mi -> ERROR_INVALID_MONITOR_HANDLE (1461) */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetMonitorInfoW(NULL, NULL);
    XMM_GUARD_END("GetMonitorInfoW NULL/NULL");
    CHECK(!ok && GetLastError() == ERROR_INVALID_MONITOR_HANDLE, "GetMonitorInfoW(NULL,NULL) gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetMonitorInfoA((HMONITOR)(uintptr_t)0x1234, NULL);
    XMM_GUARD_END("GetMonitorInfoA bad/NULL");
    CHECK(!ok && GetLastError() == ERROR_INVALID_MONITOR_HANDLE, "GetMonitorInfoA(bad,NULL) gle=%lu", (unsigned long)GetLastError());

    /* Plausible-range nonexistent handle with NULL mi -> still ERROR_INVALID_MONITOR_HANDLE */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetMonitorInfoW((HMONITOR)(uintptr_t)0x6DFFF, NULL);
    XMM_GUARD_END("GetMonitorInfoW 0x6DFFF/NULL");
    CHECK(!ok && GetLastError() == ERROR_INVALID_MONITOR_HANDLE, "GetMonitorInfoW(0x6DFFF,NULL) gle=%lu", (unsigned long)GetLastError());

    POINT pt = { 0, 0 };
    HMONITOR hm = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    CHECK(hm != NULL, "MonitorFromPoint primary");
    if (!hm) return;

    /* Valid handle + NULL mi -> ERROR_NOACCESS */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetMonitorInfoW(hm, NULL);
    XMM_GUARD_END("GetMonitorInfoW valid/NULL");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetMonitorInfoW(hm,NULL) gle=%lu", (unsigned long)GetLastError());

    /* Bad cbSize -> ERROR_INVALID_PARAMETER */
    MONITORINFOEXW miw;
    memset(&miw, 0, sizeof(miw));
    miw.cbSize = 12;
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetMonitorInfoW(hm, (LPMONITORINFO)&miw);
    XMM_GUARD_END("GetMonitorInfoW bad cbSize");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetMonitorInfoW bad cbSize gle=%lu", (unsigned long)GetLastError());

    /* Valid MONITORINFOEXW */
    memset(&miw, 0, sizeof(miw));
    miw.cbSize = sizeof(miw);
    XMM_GUARD_BEGIN();
    ok = GetMonitorInfoW(hm, (LPMONITORINFO)&miw);
    XMM_GUARD_END("GetMonitorInfoW EXW");
    CHECK(ok && (miw.dwFlags & MONITORINFOF_PRIMARY) != 0 &&
          miw.rcMonitor.right > miw.rcMonitor.left && miw.rcMonitor.bottom > miw.rcMonitor.top &&
          miw.szDevice[0] != 0, "GetMonitorInfoW EXW valid");

    /* Valid MONITORINFOEXA */
    MONITORINFOEXA mia;
    memset(&mia, 0, sizeof(mia));
    mia.cbSize = sizeof(mia);
    XMM_GUARD_BEGIN();
    ok = GetMonitorInfoA(hm, (LPMONITORINFO)&mia);
    XMM_GUARD_END("GetMonitorInfoA EXA");
    CHECK(ok && mia.dwFlags == miw.dwFlags &&
          memcmp(&mia.rcMonitor, &miw.rcMonitor, sizeof(RECT)) == 0 &&
          mia.szDevice[0] != 0, "GetMonitorInfoA EXA matches EXW");
}

static void test_loader_apis(void)
{
    typedef BOOLEAN (WINAPI *pfn_RtlIsThreadWithinLoaderCallout)(void);
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    pfn_RtlIsThreadWithinLoaderCallout pInCallout = ntdll
        ? (pfn_RtlIsThreadWithinLoaderCallout)GetProcAddress(ntdll, "RtlIsThreadWithinLoaderCallout")
        : NULL;
    CHECK(pInCallout != NULL, "GetProcAddress RtlIsThreadWithinLoaderCallout");
    if (pInCallout) {
        BOOLEAN inside = 1;
        XMM_GUARD_BEGIN();
        inside = pInCallout();
        XMM_GUARD_END("RtlIsThreadWithinLoaderCallout");
        CHECK(inside == 0, "RtlIsThreadWithinLoaderCallout outside DllMain == 0 (got %u)", (unsigned)inside);
    }

    WCHAR wpath[MAX_PATH * 2];
    char apath[MAX_PATH * 2];
    DWORD wn, an;

    SetLastError(ERROR_INVALID_DATA);
    XMM_GUARD_BEGIN();
    wn = GetModuleFileNameW(NULL, wpath, (DWORD)(sizeof(wpath) / sizeof(wpath[0])));
    XMM_GUARD_END("GetModuleFileNameW(NULL)");
    CHECK(wn > 0 && GetLastError() == 0 && wpath[wn] == 0, "GetModuleFileNameW(NULL) wn=%lu", (unsigned long)wn);

    SetLastError(ERROR_INVALID_DATA);
    XMM_GUARD_BEGIN();
    an = GetModuleFileNameA(NULL, apath, (DWORD)sizeof(apath));
    XMM_GUARD_END("GetModuleFileNameA(NULL)");
    CHECK(an > 0 && GetLastError() == 0 && apath[an] == 0, "GetModuleFileNameA(NULL) an=%lu", (unsigned long)an);

    /* Truncation parity */
    WCHAR wshort[4];
    char ashort[4];
    DWORD wtr, atr, wz, az, wbad, abad;
    SetLastError(0);
    XMM_GUARD_BEGIN();
    wtr = GetModuleFileNameW(NULL, wshort, 4);
    XMM_GUARD_END("GetModuleFileNameW truncate");
    CHECK(wtr == 4 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wshort[3] == 0 &&
          wshort[0] == wpath[0] && wshort[1] == wpath[1] && wshort[2] == wpath[2], "GetModuleFileNameW truncate");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    atr = GetModuleFileNameA(NULL, ashort, 4);
    XMM_GUARD_END("GetModuleFileNameA truncate");
    CHECK(atr == 4 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && ashort[3] == 0 &&
          ashort[0] == apath[0] && ashort[1] == apath[1] && ashort[2] == apath[2], "GetModuleFileNameA truncate");

    /* size == 0 -> ERROR_INSUFFICIENT_BUFFER */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    wz = GetModuleFileNameW(NULL, wpath, 0);
    XMM_GUARD_END("GetModuleFileNameW size=0");
    CHECK(wz == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetModuleFileNameW size=0");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    az = GetModuleFileNameA(NULL, apath, 0);
    XMM_GUARD_END("GetModuleFileNameA size=0");
    CHECK(az == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetModuleFileNameA size=0");

    /* Invalid HMODULE -> ERROR_MOD_NOT_FOUND */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    wbad = GetModuleFileNameW((HMODULE)(uintptr_t)0x12345, wpath, 64);
    XMM_GUARD_END("GetModuleFileNameW bad h");
    CHECK(wbad == 0 && GetLastError() == ERROR_MOD_NOT_FOUND, "GetModuleFileNameW bad h");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    abad = GetModuleFileNameA((HMODULE)(uintptr_t)0x12345, apath, 64);
    XMM_GUARD_END("GetModuleFileNameA bad h");
    CHECK(abad == 0 && GetLastError() == ERROR_MOD_NOT_FOUND, "GetModuleFileNameA bad h");

    /* Valid DLL HMODULE */
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    CHECK(k32 != NULL, "GetModuleHandleW(kernel32)");
    if (k32) {
        XMM_GUARD_BEGIN();
        wn = GetModuleFileNameW(k32, wpath, (DWORD)(sizeof(wpath) / sizeof(wpath[0])));
        XMM_GUARD_END("GetModuleFileNameW(k32)");
        XMM_GUARD_BEGIN();
        an = GetModuleFileNameA(k32, apath, (DWORD)sizeof(apath));
        XMM_GUARD_END("GetModuleFileNameA(k32)");
        CHECK(wn > 0 && an > 0 && wn == an, "kernel32 W/A len match (%lu vs %lu)", (unsigned long)wn, (unsigned long)an);
    }
}

static void test_gdi_and_text(void)
{
    /* CreateSolidBrush */
    HBRUSH hbr;
    XMM_GUARD_BEGIN();
    hbr = CreateSolidBrush(RGB(0x12, 0x34, 0x56));
    XMM_GUARD_END("CreateSolidBrush");
    CHECK(hbr != NULL, "CreateSolidBrush");
    if (hbr) {
        LOGBRUSH lb;
        memset(&lb, 0, sizeof(lb));
        CHECK(GetObjectW(hbr, sizeof(lb), &lb) == sizeof(lb) &&
              lb.lbStyle == BS_SOLID && lb.lbColor == RGB(0x12, 0x34, 0x56), "CreateSolidBrush GetObjectW");
        CHECK(DeleteObject(hbr), "DeleteObject brush");
    }

    /* ExtCreatePen: NULL lb, PS_NULL stock, BS_NULL stock, valid cosmetic & userstyle geometric */
    HPEN hp;
    SetLastError(0);
    XMM_GUARD_BEGIN();
    hp = ExtCreatePen(PS_COSMETIC | PS_SOLID, 1, NULL, 0, NULL);
    XMM_GUARD_END("ExtCreatePen NULL lb");
    CHECK(hp == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "ExtCreatePen NULL lb");

    LOGBRUSH lb_solid = { BS_SOLID, RGB(0xAA, 0xBB, 0xCC), 0 };
    XMM_GUARD_BEGIN();
    hp = ExtCreatePen(PS_COSMETIC | PS_NULL, 1, &lb_solid, 0, NULL);
    XMM_GUARD_END("ExtCreatePen PS_NULL");
    CHECK(hp == (HPEN)GetStockObject(NULL_PEN), "ExtCreatePen PS_NULL returns stock NULL_PEN");

    LOGBRUSH lb_null = { BS_NULL, 0, 0 };
    XMM_GUARD_BEGIN();
    hp = ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 4, &lb_null, 0, NULL);
    XMM_GUARD_END("ExtCreatePen geometric BS_NULL");
    CHECK(hp == (HPEN)GetStockObject(NULL_PEN), "ExtCreatePen geometric BS_NULL returns stock NULL_PEN");

    DWORD ustyle[2] = { 4, 2 };
    XMM_GUARD_BEGIN();
    hp = ExtCreatePen(PS_GEOMETRIC | PS_USERSTYLE, 3, &lb_solid, 2, ustyle);
    XMM_GUARD_END("ExtCreatePen geometric USERSTYLE");
    CHECK(hp != NULL, "ExtCreatePen geometric USERSTYLE");
    if (hp) CHECK(DeleteObject(hp), "DeleteObject extpen");

    /* CreateCompatibleBitmap */
    HBITMAP hbm;
    XMM_GUARD_BEGIN();
    hbm = CreateCompatibleBitmap(NULL, 16, 16);
    XMM_GUARD_END("CreateCompatibleBitmap NULL dc");
    CHECK(hbm == NULL, "CreateCompatibleBitmap(NULL)");

    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    SetLastError(0);
    XMM_GUARD_BEGIN();
    hbm = CreateCompatibleBitmap(dc, -1, 8);
    XMM_GUARD_END("CreateCompatibleBitmap neg w");
    CHECK(hbm == NULL, "CreateCompatibleBitmap(-1, 8)");
#ifdef __x86_64__
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "CreateCompatibleBitmap(-1,8) x64 gle=%lu", (unsigned long)GetLastError());
#endif

    XMM_GUARD_BEGIN();
    hbm = CreateCompatibleBitmap(dc, 0, 8);
    XMM_GUARD_END("CreateCompatibleBitmap zero w");
    CHECK(hbm != NULL, "CreateCompatibleBitmap(0, 8) returns stock 1x1");

    XMM_GUARD_BEGIN();
    hbm = CreateCompatibleBitmap(dc, 64, 32);
    XMM_GUARD_END("CreateCompatibleBitmap 64x32");
    CHECK(hbm != NULL, "CreateCompatibleBitmap(64, 32)");
    if (hbm) {
        BITMAP bm;
        memset(&bm, 0, sizeof(bm));
        CHECK(GetObjectW(hbm, sizeof(bm), &bm) == sizeof(bm) && bm.bmWidth == 64 && bm.bmHeight == 32, "CreateCompatibleBitmap dims");
        HGDIOBJ oldbm = SelectObject(dc, hbm);

        /* ExtTextOutW & TextOutW fast-rejects and valid draws */
        BOOL ok;
        XMM_GUARD_BEGIN();
        ok = ExtTextOutW(dc, 0, 0, 0, NULL, NULL, 3, NULL);
        XMM_GUARD_END("ExtTextOutW NULL str n=3");
        CHECK(!ok, "ExtTextOutW(NULL, 3) fails");

        XMM_GUARD_BEGIN();
        ok = ExtTextOutW(dc, 0, 0, ETO_PDY, NULL, L"ab", 2, NULL);
        XMM_GUARD_END("ExtTextOutW ETO_PDY no dx");
        CHECK(!ok, "ExtTextOutW(ETO_PDY, NULL dx) fails");

        SetLastError(ERROR_INVALID_DATA);
        XMM_GUARD_BEGIN();
        ok = ExtTextOutW(dc, 2, 2, 0, NULL, L"Hi", 2, NULL);
        XMM_GUARD_END("ExtTextOutW valid");
        CHECK(ok && GetLastError() == 0, "ExtTextOutW valid ok & gle==0");

        SetLastError(0);
        XMM_GUARD_BEGIN();
        ok = TextOutW(dc, 0, 0, NULL, 2);
        XMM_GUARD_END("TextOutW NULL n=2");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "TextOutW(NULL, 2) ERROR_INVALID_PARAMETER");

        XMM_GUARD_BEGIN();
        ok = TextOutW(dc, 0, 0, L"a", -1);
        XMM_GUARD_END("TextOutW neg n");
        CHECK(!ok, "TextOutW(n=-1) fails");

        SetLastError(ERROR_INVALID_DATA);
        XMM_GUARD_BEGIN();
        ok = TextOutW(dc, 4, 4, L"OK", 2);
        XMM_GUARD_END("TextOutW valid");
        CHECK(ok && GetLastError() == 0, "TextOutW valid");

        /* DrawTextW & DrawTextExW fast-rejects and valid calls */
        RECT rc = { 0, 0, 64, 32 };
        int h_dt;
        XMM_GUARD_BEGIN();
        h_dt = DrawTextW(dc, NULL, 1, &rc, DT_SINGLELINE);
        XMM_GUARD_END("DrawTextW NULL");
        CHECK(h_dt == 0, "DrawTextW(NULL) == 0");

        XMM_GUARD_BEGIN();
        h_dt = DrawTextExW(dc, (LPWSTR)L"Hi", -2, &rc, DT_SINGLELINE, NULL);
        XMM_GUARD_END("DrawTextExW n=-2");
        CHECK(h_dt == 0, "DrawTextExW(n=-2) == 0");

        RECT calc = { 0, 0, 0, 0 };
        XMM_GUARD_BEGIN();
        h_dt = DrawTextW(dc, L"Hello\tWorld", -1, &calc, DT_SINGLELINE | DT_CALCRECT | DT_EXPANDTABS);
        XMM_GUARD_END("DrawTextW CALCRECT");
        CHECK(h_dt > 0 && calc.right > 0 && calc.bottom > 0, "DrawTextW CALCRECT h=%d r=%ld b=%ld", h_dt, (long)calc.right, (long)calc.bottom);

        /* DT_TABSTOP uses bits 8-15 for tab width in DrawTextW (separate from DT_CALCRECT) */
        XMM_GUARD_BEGIN();
        h_dt = DrawTextW(dc, L"A\tB", -1, &rc, DT_SINGLELINE | DT_EXPANDTABS | DT_TABSTOP | (4 << 8));
        XMM_GUARD_END("DrawTextW TABSTOP");
        CHECK(h_dt > 0, "DrawTextW TABSTOP h=%d", h_dt);

        DRAWTEXTPARAMS dtp;
        memset(&dtp, 0, sizeof(dtp));
        dtp.cbSize = sizeof(dtp);
        dtp.iTabLength = 4;
        WCHAR txt[] = L"Test";
        XMM_GUARD_BEGIN();
        h_dt = DrawTextExW(dc, txt, 4, &rc, DT_SINGLELINE, &dtp);
        XMM_GUARD_END("DrawTextExW valid");
        CHECK(h_dt > 0, "DrawTextExW valid h=%d", h_dt);

        SelectObject(dc, oldbm);
        DeleteObject(hbm);
    }
    DeleteDC(dc);
}

int main(void)
{
    test_heap_realloc();
    test_monitor_info();
    test_loader_apis();
    test_gdi_and_text();

    if (g_fails == 0) {
        printf("TEST_H89_P2_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H89_P2_PERF2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
