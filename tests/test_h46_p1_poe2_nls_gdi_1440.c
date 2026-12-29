#define UNICODE
#define _UNICODE
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <math.h>

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s (err=%lu)\n", __FILE__, __LINE__, #cond, (unsigned long)GetLastError()); g_fail++; } } while (0)

typedef struct {
    int tid;
    int errs;
} nls_thr_arg;

static DWORD WINAPI nls_worker(LPVOID p)
{
    nls_thr_arg *a = (nls_thr_arg *)p;
    static const WCHAR *const locs[] = {
        L"en-US", L"EN-us", L"en-Latn-US", L"de-DE", L"De-De", L"tr-TR", L"zh-Hans-CN", L"x-iv-mathan", L"!x-sys-default-locale"
    };
    WCHAR out[64];
    for (int i = 0; i < 400; i++) {
        const WCHAR *loc = locs[(i + a->tid) % (sizeof(locs) / sizeof(locs[0]))];
        int r = LCMapStringEx(loc, LCMAP_UPPERCASE, L"PathOfExile2", -1, out, 64, NULL, NULL, 0);
        if (r != 13 || wcscmp(out, L"PATHOFEXILE2") != 0) a->errs++;
        int c = CompareStringEx(loc, NORM_IGNORECASE, L"PoE2", -1, L"poe2", -1, NULL, NULL, 0);
        if (c != CSTR_EQUAL) a->errs++;
        if ((i & 7) == 0) {
            /* Repeat same locale consecutively to hit TLS 1-entry fast path */
            r = LCMapStringEx(loc, LCMAP_LOWERCASE, L"HELLO", -1, out, 64, NULL, NULL, 0);
            if (r != 6 || wcscmp(out, L"hello") != 0) a->errs++;
            c = CompareStringEx(loc, 0, L"Alpha", -1, L"Beta", -1, NULL, NULL, 0);
            if (c != CSTR_LESS_THAN) a->errs++;
        }
    }
    /* Transient BCP-47 locale */
    for (int i = 0; i < 32; i++) {
        int r = LCMapStringEx(L"zz-ZZ", LCMAP_UPPERCASE, L"abc", -1, out, 64, NULL, NULL, 0);
        if (r != 4 || wcscmp(out, L"ABC") != 0) a->errs++;
    }
    return 0;
}

static void test_nls_fast_named_locale(void)
{
    WCHAR out[64];

    /* Named locale en-US repeated hits (fast path) */
    for (int i = 0; i < 16; i++) {
        CHECK(LCMapStringEx(L"en-US", LCMAP_LOWERCASE, L"HelloWorld", -1, out, 64, NULL, NULL, 0) == 11);
        CHECK(wcscmp(out, L"helloworld") == 0);
        CHECK(CompareStringEx(L"en-US", NORM_IGNORECASE, L"Item", -1, L"item", -1, NULL, NULL, 0) == CSTR_EQUAL);
        CHECK(CompareStringEx(L"en-US", 0, L"Apple", -1, L"Banana", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
        CHECK(CompareStringEx(L"en-US", 0, L"Zebra", -1, L"Apple", -1, NULL, NULL, 0) == CSTR_GREATER_THAN);
    }

    /* Mixed-case canonical aliases */
    for (int i = 0; i < 8; i++) {
        CHECK(LCMapStringEx(L"EN-us", LCMAP_UPPERCASE, L"abc", -1, out, 64, NULL, NULL, 0) == 4 && wcscmp(out, L"ABC") == 0);
        CHECK(CompareStringEx(L"en-us", NORM_IGNORECASE, L"Foo", -1, L"FOO", -1, NULL, NULL, 0) == CSTR_EQUAL);
    }

    /* Locale switch to de-DE and back (move-to-front + TLS 1-entry fast path) */
    for (int i = 0; i < 8; i++) {
        CHECK(LCMapStringEx(L"de-DE", LCMAP_UPPERCASE, L"hallo", -1, out, 64, NULL, NULL, 0) == 6 && wcscmp(out, L"HALLO") == 0);
        CHECK(CompareStringEx(L"de-DE", 0, L"gleich", -1, L"gleich", -1, NULL, NULL, 0) == CSTR_EQUAL);
        CHECK(CompareStringEx(L"De-De", 0, L"a", -1, L"b", -1, NULL, NULL, 0) == CSTR_LESS_THAN);
    }

    /* Turkic linguistic casing must still fall back properly */
    CHECK(LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE | LCMAP_LINGUISTIC_CASING, L"i", 1, out, 64, NULL, NULL, 0) == 1 && out[0] == 0x0130);
    CHECK(LCMapStringEx(L"tr-TR", LCMAP_UPPERCASE, L"i", 1, out, 64, NULL, NULL, 0) == 1 && out[0] == L'I');

    /* Non-canonical aliases repeated hits */
    const WCHAR *aliases[] = { L"en-Latn-US", L"en-latn-us", L"zh-Hans-CN", L"x-iv-mathan", L"!x-sys-default-locale" };
    for (size_t k = 0; k < sizeof(aliases) / sizeof(aliases[0]); k++) {
        for (int i = 0; i < 4; i++) {
            CHECK(LCMapStringEx(aliases[k], LCMAP_UPPERCASE, L"test", -1, out, 64, NULL, NULL, 0) == 5 && wcscmp(out, L"TEST") == 0);
            CHECK(CompareStringEx(aliases[k], NORM_IGNORECASE, L"Test", -1, L"test", -1, NULL, NULL, 0) == CSTR_EQUAL);
        }
    }

    /* Invalid locale name preserves exact Win11 error */
    SetLastError(0);
    CHECK(CompareStringEx(L"zz-INVALID-999", 0, L"a", -1, L"b", -1, NULL, NULL, 0) == 0);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(LCMapStringEx(L"zz-INVALID-999", LCMAP_UPPERCASE, L"a", 1, out, 64, NULL, NULL, 0) == 0);
    CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

    /* PAGE_NOACCESS and page-straddling locale name pointers */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
        const WCHAR *bad_loc = (const WCHAR *)(pages + 4096);
        SetLastError(0);
        CHECK(CompareStringEx(bad_loc, 0, L"a", -1, L"b", -1, NULL, NULL, 0) == 0);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(LCMapStringEx(bad_loc, LCMAP_UPPERCASE, L"a", 1, out, 64, NULL, NULL, 0) == 0);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(LCMapStringEx(bad_loc, LCMAP_KATAKANA, L"\x3042", 1, out, 64, NULL, NULL, 0) == 0);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

        /* Straddle valid prefix "en-" into PAGE_NOACCESS page */
        WCHAR *straddle = (WCHAR *)(pages + 4096 - 6);
        straddle[0] = L'e'; straddle[1] = L'n'; straddle[2] = L'-';
        /* Warm en-US first so fast_loc_name matches prefix "en-" before hitting page boundary */
        CHECK(LCMapStringEx(L"en-US", LCMAP_UPPERCASE, L"x", 1, out, 64, NULL, NULL, 0) == 1);
        SetLastError(0);
        CHECK(CompareStringEx(straddle, 0, L"a", -1, L"b", -1, NULL, NULL, 0) == 0);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);
        SetLastError(0);
        CHECK(LCMapStringEx(straddle, LCMAP_UPPERCASE, L"a", 1, out, 64, NULL, NULL, 0) == 0);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER);

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* Multi-thread concurrent named-locale fast path */
    HANDLE th[4];
    nls_thr_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i; args[i].errs = 0;
        th[i] = CreateThread(NULL, 0, nls_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL);
    }
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(th[i]);
        CHECK(args[i].errs == 0);
    }
}

typedef struct {
    HWND hwnd;
    HDC windc;
    HDC memdc;
    volatile LONG stop;
    int errs;
} gdi_thr_arg;

static DWORD WINAPI gdi_reader_worker(LPVOID p)
{
    gdi_thr_arg *a = (gdi_thr_arg *)p;
    for (int i = 0; i < 2000; i++) {
        if (WindowFromDC(a->windc) != a->hwnd) a->errs++;
        if (WindowFromDC(a->memdc) != NULL) a->errs++;
        POINT pt;
        SIZE sz;
        XFORM xf;
        float ml = 0.0f;
        if (!GetWindowOrgEx(a->memdc, &pt) || pt.x != 11 || pt.y != -7) a->errs++;
        if (!GetViewportOrgEx(a->memdc, &pt) || pt.x != 23 || pt.y != 31) a->errs++;
        if (!GetWindowExtEx(a->memdc, &sz) || sz.cx != 100 || sz.cy != 200) a->errs++;
        if (!GetViewportExtEx(a->memdc, &sz) || sz.cx != 300 || sz.cy != 400) a->errs++;
        if (!GetBrushOrgEx(a->memdc, &pt) || pt.x != 5 || pt.y != 9) a->errs++;
        if (!GetCurrentPositionEx(a->memdc, &pt) || pt.x != 42 || pt.y != 84) a->errs++;
        if (GetTextCharacterExtra(a->memdc) != 3) a->errs++;
        if (GetArcDirection(a->memdc) != AD_CLOCKWISE) a->errs++;
        if (!GetMiterLimit(a->memdc, &ml) || fabsf(ml - 7.5f) > 0.01f) a->errs++;
        if (!GetWorldTransform(a->memdc, &xf) || fabsf(xf.eM11 - 2.0f) > 0.01f || fabsf(xf.eDx - 10.0f) > 0.01f) a->errs++;
        POINT pts[2] = { { 11, -7 }, { 21, 3 } };
        if (!LPtoDP(a->memdc, pts, 2)) a->errs++;
        if (!DPtoLP(a->memdc, pts, 2)) a->errs++;
    }
    return 0;
}

static DWORD WINAPI gdi_churn_worker(LPVOID p)
{
    gdi_thr_arg *a = (gdi_thr_arg *)p;
    HBITMAP bmp = CreateBitmap(4, 4, 1, 32, NULL);
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        HDC dc = CreateCompatibleDC(NULL);
        if (dc) {
            HGDIOBJ old = SelectObject(dc, bmp);
            POINT pt;
            GetWindowOrgEx(dc, &pt);
            GetViewportOrgEx(dc, &pt);
            if (old) SelectObject(dc, old);
            DeleteDC(dc);
        }
    }
    if (bmp) DeleteObject(bmp);
    return 0;
}

static void test_gdi_shared_getters_and_rgn_probe(void)
{
    /* H45-GGU-08: CreateRectRgnIndirect / CreateEllipticRgnIndirect fault-safe probe */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
        const RECT *bad_rc = (const RECT *)(pages + 4096);
        const RECT *straddle_rc = (const RECT *)(pages + 4096 - 8);

        CHECK(CreateRectRgnIndirect(NULL) == NULL);
        CHECK(CreateRectRgnIndirect(bad_rc) == NULL);
        CHECK(CreateRectRgnIndirect(straddle_rc) == NULL);

        CHECK(CreateEllipticRgnIndirect(NULL) == NULL);
        CHECK(CreateEllipticRgnIndirect(bad_rc) == NULL);
        CHECK(CreateEllipticRgnIndirect(straddle_rc) == NULL);

        RECT good_rc = { 10, 20, 50, 70 };
        HRGN r1 = CreateRectRgnIndirect(&good_rc);
        CHECK(r1 != NULL);
        if (r1) {
            RECT box = {};
            CHECK(GetRgnBox(r1, &box) == SIMPLEREGION);
            CHECK(box.left == 10 && box.top == 20 && box.right == 50 && box.bottom == 70);
            DeleteObject(r1);
        }
        HRGN r2 = CreateEllipticRgnIndirect(&good_rc);
        CHECK(r2 != NULL);
        if (r2) {
            RECT box = {};
            int rt = GetRgnBox(r2, &box);
            CHECK(rt == SIMPLEREGION || rt == COMPLEXREGION);
            CHECK(box.right > box.left && box.bottom > box.top);
            DeleteObject(r2);
        }

        /* Also test pure-read DC getters with PAGE_NOACCESS output pointers */
        HDC mdc = CreateCompatibleDC(NULL);
        CHECK(mdc != NULL);
        if (mdc) {
            CHECK(!GetWindowOrgEx(mdc, (POINT *)bad_rc));
            CHECK(!GetViewportOrgEx(mdc, (POINT *)bad_rc));
            CHECK(!GetWindowExtEx(mdc, (SIZE *)bad_rc));
            CHECK(!GetViewportExtEx(mdc, (SIZE *)bad_rc));
            CHECK(!GetBrushOrgEx(mdc, (POINT *)bad_rc));
            CHECK(!GetCurrentPositionEx(mdc, (POINT *)bad_rc));
            CHECK(!GetWorldTransform(mdc, (XFORM *)bad_rc));
            SetLastError(0);
            CHECK(!GetMiterLimit(mdc, (float *)bad_rc));
            CHECK(GetLastError() == ERROR_NOACCESS);
            DeleteDC(mdc);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* H46-PRF-05: WindowFromDC + pure-read DC getters under concurrent threads */
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H46Prf05Class";
    RegisterClassW(&wc);
    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"h46", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL);
    HDC windc = GetDC(hwnd);
    CHECK(windc != NULL);
    CHECK(WindowFromDC(windc) == hwnd);

    HDC deskdc = GetDC(NULL);
    CHECK(deskdc != NULL);
    CHECK(WindowFromDC(deskdc) == GetDesktopWindow());
    ReleaseDC(NULL, deskdc);

    HDC memdc = CreateCompatibleDC(NULL);
    CHECK(memdc != NULL);
    CHECK(WindowFromDC(memdc) == NULL);
    CHECK(WindowFromDC((HDC)(uintptr_t)0xdeadbeef) == NULL);

    CHECK(SetMapMode(memdc, MM_ANISOTROPIC) != 0);
    CHECK(SetWindowOrgEx(memdc, 11, -7, NULL));
    CHECK(SetViewportOrgEx(memdc, 23, 31, NULL));
    CHECK(SetWindowExtEx(memdc, 100, 200, NULL));
    CHECK(SetViewportExtEx(memdc, 300, 400, NULL));
    CHECK(SetBrushOrgEx(memdc, 5, 9, NULL));
    CHECK(MoveToEx(memdc, 42, 84, NULL));
    CHECK(SetTextCharacterExtra(memdc, 3) != (int)0x80000000);
    CHECK(SetArcDirection(memdc, AD_CLOCKWISE) != 0);
    CHECK(SetMiterLimit(memdc, 7.5f, NULL));
    CHECK(SetGraphicsMode(memdc, GM_ADVANCED) != 0);
    XFORM xf = { 2.0f, 0.0f, 0.0f, 1.0f, 10.0f, -5.0f };
    CHECK(SetWorldTransform(memdc, &xf));

    /* Verify GetLayout on valid/invalid DC */
    CHECK(GetLayout(memdc) == 0);
    CHECK(GetLayout(NULL) == GDI_ERROR);

    /* Concurrent readers + concurrent memdc churn */
    gdi_thr_arg rargs[3];
    HANDLE rth[3];
    gdi_thr_arg carg = { hwnd, windc, memdc, 0, 0 };
    HANDLE cth = CreateThread(NULL, 0, gdi_churn_worker, &carg, 0, NULL);
    CHECK(cth != NULL);
    for (int i = 0; i < 3; i++) {
        rargs[i].hwnd = hwnd;
        rargs[i].windc = windc;
        rargs[i].memdc = memdc;
        rargs[i].stop = 0;
        rargs[i].errs = 0;
        rth[i] = CreateThread(NULL, 0, gdi_reader_worker, &rargs[i], 0, NULL);
        CHECK(rth[i] != NULL);
    }
    WaitForMultipleObjects(3, rth, TRUE, 15000);
    InterlockedExchange(&carg.stop, 1);
    WaitForSingleObject(cth, 5000);
    CloseHandle(cth);
    for (int i = 0; i < 3; i++) {
        CloseHandle(rth[i]);
        CHECK(rargs[i].errs == 0);
    }

    DeleteDC(memdc);
    ReleaseDC(hwnd, windc);
    DestroyWindow(hwnd);
}

int main(void)
{
    test_nls_fast_named_locale();
    test_gdi_shared_getters_and_rgn_probe();
    if (g_fail) {
        printf("TEST_H46_P1_POE2_NLS_GDI_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P1_POE2_NLS_GDI_1440 OK\n");
    return 0;
}
