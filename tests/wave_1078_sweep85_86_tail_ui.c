/* Wave 1078: live Windows 11 26100 sweep85/sweep86 UI and ordinal tail.
 *  1. urlmon #111 IsProtectedModeURL: a stub returning 1 for every URL, NULL too; i386 pops no argument.
 *  2. uxtheme #1 QueryThemeServices: x64 3, i386 (WOW64) 0; #29 CheckThemeSignature absent on x64.
 *  3. comctl32 #382 SmoothScrollWindow empties the update rectangle before the dwSize check.
 *  4. comctl32 #414 MirrorIcon is always TRUE; both originals are destroyed, their mirrors are distinct handles.
 *  5. DrawStateW: DST_ICON is TRUE whatever the icon or DC; DSS_UNION/DISABLED/MONO are applied to DST_BITMAP
 *     (and DST_COMPLEX) through a 1-bpp mask, as Windows draws them.
 *  6. i386 stdcall arity of all of the above. */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include "abi32.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)
#define ORD(n) ((LPCSTR)(ULONG_PTR)(n))
static HMODULE comctl32, urlmon, uxtheme;

/* ------------------------------------------------------------ 1. urlmon #111 */
static void test_protected_mode_url(void)
{
    /* __cdecl: the caller pops the argument the i386 stub leaves (as Windows'), balanced on both architectures */
    HRESULT (__cdecl *pm)(const WCHAR *) = (void *)GetProcAddress(urlmon, ORD(111));
    CHECK(pm != NULL);
    if (!pm) return;
    static const WCHAR *const urls[] = { L"http://www.example.com/", L"about:blank", L"file:///C:/Windows/",
                                         L"res://shell32.dll/1", L"", L"https://127.0.0.1/", L"sw85:opaque" };
    for (unsigned i = 0; i < sizeof urls / sizeof *urls; i++) CHECK(pm(urls[i]) == 1);
    CHECK(pm(NULL) == 1);
}

/* ------------------------------------------------------------ 2. uxtheme #1 / #29 */
static void test_uxtheme(void)
{
    DWORD (WINAPI *services)(void) = (void *)GetProcAddress(uxtheme, ORD(1));
    FARPROC signature = GetProcAddress(uxtheme, ORD(29));
    CHECK(services != NULL);
    if (services) CHECK(services() == (sizeof(void *) == 8 ? 3u : 0u));
    CHECK((signature != NULL) == (sizeof(void *) == 4));
}

/* ------------------------------------------------------------ 3. comctl32 #382 */
typedef struct {
    DWORD size, x2; HWND hwnd; int dx, dy; const RECT *scroll, *clip; HRGN rgn; RECT *update;
    DWORD flags, interval, dx_step, dy_step;
    INT (WINAPI *fn)(HWND, INT, INT, const RECT *, const RECT *, HRGN, LPRECT, UINT);
} smooth_t;
static void test_smooth_scroll(void)
{
    BOOL (WINAPI *smooth)(const smooth_t *) = (void *)GetProcAddress(comctl32, ORD(382));
    CHECK(smooth != NULL);
    if (!smooth) return;
    RECT upd = { 1, 2, 3, 4 }, sc = { 0, 0, 40, 30 };
    smooth_t s = { 0, 0, NULL, -4, 5, &sc, NULL, NULL, &upd, 0x20000, 1, 0, 0, NULL };
    CHECK(!smooth(&s));   /* dwSize 0 fails ... */
    CHECK(upd.left == 0 && upd.top == 0 && upd.right == 0 && upd.bottom == 0);   /* ... after emptying the update rect */
    upd.left = 1; upd.top = 2; upd.right = 3; upd.bottom = 4;
    s.size = sizeof s + 4;
    CHECK(!smooth(&s));
    CHECK(upd.left == 0 && upd.right == 0);
    upd.left = 7;
    s.update = NULL;   /* no update rect: nothing written */
    CHECK(!smooth(&s));
    CHECK(upd.left == 7);
    CHECK(!smooth(NULL));
    HWND w = CreateWindowExW(0, L"STATIC", L"w1078", WS_POPUP, 0, 0, 80, 60, NULL, NULL, NULL, NULL);
    CHECK(w != NULL);
    if (w) {
        s.size = sizeof s; s.x2 = 1; s.hwnd = w; s.dx = 10; s.dy = 3;
        CHECK(smooth(&s));
        DestroyWindow(w);
    }
}

/* ------------------------------------------------------------ 4. comctl32 #414 */
static HICON make_icon(int sz)
{
    static DWORD bits[32 * 32];
    static BYTE mask[32 * 4];
    for (int i = 0; i < sz * sz; i++) bits[i] = 0xFF000000u | ((i % sz) < sz / 3 ? 0xFF0000u : 0x0000FFu);
    memset(mask, 0, sizeof mask);
    ICONINFO ii = { TRUE, 0, 0, CreateBitmap(sz, sz, 1, 1, mask), CreateBitmap(sz, sz, 1, 32, bits) };
    HICON h = (ii.hbmColor && ii.hbmMask) ? CreateIconIndirect(&ii) : NULL;
    DeleteObject(ii.hbmColor);
    DeleteObject(ii.hbmMask);
    return h;
}
static void test_mirror_icon(void)
{
    BOOL (WINAPI *mirror)(HICON *, HICON *) = (void *)GetProcAddress(comctl32, ORD(414));
    CHECK(mirror != NULL);
    if (!mirror) return;
    CHECK(mirror(NULL, NULL));
    HICON none1 = NULL, none2 = NULL;
    CHECK(mirror(&none1, &none2) && !none1 && !none2);
    HICON i1 = make_icon(16), i2 = make_icon(32), o1 = i1, o2 = i2;
    CHECK(i1 && i2);
    CHECK(mirror(&i1, &i2));
    CHECK(i1 && i2 && i1 != o1 && i2 != o2 && i1 != i2);
    CHECK(i2 != o1 && i1 != o2);   /* no mirror reuses a destroyed original's handle */
    CHECK(!DestroyIcon(o1) && !DestroyIcon(o2));   /* the originals are gone */
    CHECK(DestroyIcon(i1) && DestroyIcon(i2));
    HICON i3 = make_icon(16), o3 = i3, null_icon = NULL;
    CHECK(mirror(&i3, &null_icon));   /* a NULL icon is skipped */
    CHECK(i3 && i3 != o3 && !null_icon);
    DestroyIcon(i3);
    HICON i4 = make_icon(16), o4 = i4, i5 = i4;   /* one icon in two slots: two mirrors, the original destroyed once */
    CHECK(mirror(&i4, &i5));
    CHECK(i4 && i5 && i4 != o4 && i5 != o4 && i4 != i5);
    CHECK(!DestroyIcon(o4));
    CHECK(DestroyIcon(i4) && DestroyIcon(i5));
}

/* ------------------------------------------------------------ 5. DrawStateW */
static DWORD *px;
static DWORD at(int x, int y) { GdiFlush(); return px[y * 48 + x] & 0xFFFFFF; }
static DWORD dib(COLORREF c) { return (GetRValue(c) << 16) | (GetGValue(c) << 8) | GetBValue(c); }
static void clear(HDC dc) { PatBlt(dc, 0, 0, 48, 48, BLACKNESS); }
static HDC g_dc, g_cb_dc;
static BOOL CALLBACK complex_cb(HDC hdc, LPARAM l, WPARAM w, int cx, int cy)
{
    g_cb_dc = hdc;
    return PatBlt(hdc, 0, 0, 4, 4, BLACKNESS);   /* the image: a black 4x4 square */
}
static void test_drawstate(void)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 48, -48, 1, 32, BI_RGB, 0, 0, 0, 0, 0 } };
    void *bits = NULL;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP canvas = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(dc && canvas && bits);
    if (!dc || !canvas || !bits) return;
    px = bits;
    g_dc = dc;
    HGDIOBJ old = SelectObject(dc, canvas);
    HBRUSH br = CreateSolidBrush(RGB(30, 160, 90));
    const DWORD brush = 0x1EA05A, shadow = dib(GetSysColor(COLOR_3DSHADOW)), hilite = dib(GetSysColor(COLOR_3DHILIGHT));

    /* DST_ICON: TRUE for a NULL icon, a NULL DC, any state or size; nothing is drawn */
    clear(dc);
    SetLastError(0xdead);
    CHECK(DrawStateW(dc, br, NULL, 0, 0, 1, 0, 32, 32, DST_ICON | DSS_RIGHT));
    CHECK(DrawStateW(dc, br, NULL, 0, 0, 18, -2, 32, 32, DST_ICON | DSS_DISABLED | DSS_RIGHT));
    CHECK(DrawStateW(dc, br, NULL, 0, 0, -4, 3, 0, 32, DST_ICON | DSS_DISABLED));
    CHECK(DrawStateW(dc, br, NULL, 0, 0, 4, 14, 16, 16, DST_ICON | DSS_UNION));
    CHECK(DrawStateW(dc, br, NULL, 0, 0, 16, 28, 16, 0, DST_ICON | DSS_MONO));
    CHECK(DrawStateW(NULL, NULL, NULL, 0, 0, 0, 0, 0, 0, DST_ICON));
    CHECK(DrawStateW(NULL, br, NULL, (LPARAM)LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION), 0, 0, 0, 0, 0, DST_ICON | DSS_DISABLED));
    CHECK(at(20, 20) == 0 && at(2, 2) == 0 && at(40, 30) == 0);

    /* a 16x16 bitmap: columns 0-7 white, 8-15 a colour */
    static DWORD src[16 * 16];
    for (int i = 0; i < 256; i++) src[i] = (i % 16) < 8 ? 0x00FFFFFF : 0x00102030;
    HBITMAP bm = CreateBitmap(16, 16, 1, 32, src);
    CHECK(bm != NULL);

    clear(dc);   /* DSS_NORMAL copies */
    CHECK(DrawStateW(dc, br, NULL, (LPARAM)bm, 0, 4, 4, 0, 0, DST_BITMAP));
    CHECK(at(4, 4) == 0xFFFFFF && at(12, 4) == 0x102030 && at(20, 4) == 0);

    clear(dc);   /* DSS_MONO: the image's non-white pixels in the brush, white ones leave the destination */
    CHECK(DrawStateW(dc, br, NULL, (LPARAM)bm, 0, 4, 4, 0, 0, DST_BITMAP | DSS_MONO));
    CHECK(at(4, 4) == 0 && at(11, 19) == 0 && at(12, 4) == brush && at(19, 19) == brush && at(20, 4) == 0);

    clear(dc);   /* DSS_MONO without a brush: black */
    PatBlt(dc, 0, 0, 48, 48, WHITENESS);
    CHECK(DrawStateW(dc, NULL, NULL, (LPARAM)bm, 0, 4, 4, 0, 0, DST_BITMAP | DSS_MONO));
    CHECK(at(12, 4) == 0 && at(4, 4) == 0xFFFFFF);

    clear(dc);   /* DSS_UNION: a 55AA dither (mask pixels with odd x + y turn white) */
    CHECK(DrawStateW(dc, br, NULL, (LPARAM)bm, 0, 4, 4, 0, 0, DST_BITMAP | DSS_UNION));
    CHECK(at(12, 4) == brush && at(13, 4) == 0 && at(13, 5) == brush && at(12, 5) == 0 && at(4, 4) == 0);

    clear(dc);   /* DSS_DISABLED: COLOR_3DHILIGHT one pixel down-right, then COLOR_3DSHADOW */
    CHECK(DrawStateW(dc, br, NULL, (LPARAM)bm, 0, 4, 4, 0, 0, DST_BITMAP | DSS_DISABLED));
    CHECK(at(12, 4) == shadow && at(19, 19) == shadow && at(20, 5) == hilite && at(13, 20) == hilite);
    CHECK(at(20, 4) == 0 && at(4, 4) == 0);

    clear(dc);   /* cx/cy crop the state mask */
    CHECK(DrawStateW(dc, br, NULL, (LPARAM)bm, 0, 0, 0, 10, 8, DST_BITMAP | DSS_MONO));
    CHECK(at(9, 7) == brush && at(10, 0) == 0 && at(9, 8) == 0);

    /* DST_COMPLEX in a state: the callback draws onto the mask, not the target DC */
    clear(dc);
    g_cb_dc = NULL;
    CHECK(DrawStateW(dc, br, complex_cb, 0, 0, 30, 30, 8, 8, DST_COMPLEX | DSS_MONO));
    CHECK(g_cb_dc != NULL && g_cb_dc != dc);
    CHECK(at(30, 30) == brush && at(33, 33) == brush && at(34, 30) == 0);
    g_cb_dc = NULL;   /* DSS_NORMAL keeps drawing on the target */
    CHECK(DrawStateW(dc, br, complex_cb, 0, 0, 2, 2, 8, 8, DST_COMPLEX));
    CHECK(g_cb_dc == dc);

    /* misuse: an invalid bitmap fails in a state */
    CHECK(!DrawStateW(dc, br, NULL, (LPARAM)(ULONG_PTR)0xDEAD0000u, 0, 0, 0, 0, 0, DST_BITMAP | DSS_MONO));
    /* misuse: a NULL/invalid bitmap fails even with an explicit size, normal or in a state (no stock 1x1 blit) */
    CHECK(!DrawStateW(dc, br, NULL, 0, 0, 0, 0, 16, 16, DST_BITMAP));
    CHECK(!DrawStateW(dc, br, NULL, (LPARAM)(ULONG_PTR)0xDEAD0000u, 0, 0, 0, 16, 16, DST_BITMAP));
    CHECK(!DrawStateW(dc, br, NULL, (LPARAM)(ULONG_PTR)0xDEAD0000u, 0, 0, 0, 16, 16, DST_BITMAP | DSS_MONO));

    /* DST_ICON in a state with a NULL icon: still TRUE, but the destination (alpha too) is not touched */
    for (int i = 0; i < 48 * 48; i++) px[i] = 0x80123456;
    CHECK(DrawStateW(dc, br, NULL, 0, 0, 4, 4, 16, 16, DST_ICON | DSS_DISABLED));
    GdiFlush();
    CHECK(px[4 * 48 + 4] == 0x80123456 && px[5 * 48 + 5] == 0x80123456 && px[19 * 48 + 19] == 0x80123456 && px[20 * 48 + 20] == 0x80123456);

    DeleteObject(bm);
    DeleteObject(br);
    SelectObject(dc, old);
    DeleteObject(canvas);
    DeleteDC(dc);
}

/* ------------------------------------------------------------ 6. i386 stdcall arity */
#ifdef __i386__
static void test_i386_arity(void)
{
    static const struct { HMODULE *mod; int ord; int n; } calls[] = {
        { &urlmon, 111, 0 },   /* Win11's stub pops nothing */
        { &uxtheme, 1, 0 }, { &uxtheme, 29, 1 }, { &comctl32, 382, 1 }, { &comctl32, 414, 2 },
    };
    for (unsigned i = 0; i < sizeof calls / sizeof *calls; i++) {
        unsigned args[2] = { 0 }, eax = 0xdead;
        FARPROC fn = GetProcAddress(*calls[i].mod, ORD(calls[i].ord));
        CHECK(fn != NULL);
        if (fn) CHECK(abi32_esp_drift((const void *)fn, args, calls[i].n, 0, &eax) == 0);
        if (calls[i].ord == 111 && fn) CHECK(eax == 1);
    }
    unsigned url = (unsigned)(ULONG_PTR)L"http://www.example.com/", eax = 0;
    CHECK(abi32_esp_drift((const void *)GetProcAddress(urlmon, ORD(111)), &url, 1, 4 /* the caller pops */, &eax) == 0 && eax == 1);
    unsigned ds[10] = { 0, 0, 0, 0, 0, 0, 0, 0, 0, DST_ICON };
    eax = 0;
    CHECK(abi32_esp_drift((const void *)GetProcAddress(GetModuleHandleA("user32.dll"), "DrawStateW"), ds, 10, 0, &eax) == 0 && eax == 1);
}
#endif

int main(void)
{
    comctl32 = LoadLibraryA("comctl32.dll");
    urlmon = LoadLibraryA("urlmon.dll");
    uxtheme = LoadLibraryA("uxtheme.dll");
    CHECK(comctl32 && urlmon && uxtheme);
    if (!comctl32 || !urlmon || !uxtheme) return 1;
    test_protected_mode_url();
    test_uxtheme();
    test_smooth_scroll();
    test_mirror_icon();
    test_drawstate();
#ifdef __i386__
    test_i386_arity();
#endif
    if (fails) { printf("WAVE_1078 FAILED %d\n", fails); return 1; }
    printf("WAVE_1078 OK\n");
    return 0;
}
