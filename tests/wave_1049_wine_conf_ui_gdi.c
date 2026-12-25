/*
 * Wave 1049: Wine conformance burn-down (gdi32:bitmap, user32:class, user32:sysparams), Windows 11 26100 behaviour.
 *
 *   1. CreateDIBSection takes any header size from BITMAPINFOHEADER to BITMAPV5HEADER (41, 44, 45), not 39 or 999.
 *   2. SetDIBitsToDevice of a top-down DIB returns the lines passed (not cut to the DIB) and places them as Windows.
 *   3. D3DKMTCreateDCFromMemory / D3DKMTDestroyDCFromMemory: a memory DC over the caller's pixels (pitch > stride),
 *      the DIBSECTION Windows reports, a DC that keeps its bitmap, parameter checks that leave hDc/hBitmap alone.
 *   4. GetClassInfoExA/W(NULL buffer): ERROR_NOACCESS; GetClassInfo with a NULL instance finds no module class;
 *      an instance names its module by the 64K base; system class styles (MDIClient 0, #32771, #32772);
 *      the class's own small icon made from hIcon (GetClassInfoEx, GCLP_HICONSM, SetClassLongPtr).
 *   5. SystemParametersInfo settings that were read-only constants: SHOWSOUNDS, SCREENSAVEACTIVE/TIMEOUT,
 *      ICONTITLEWRAP, LOW/POWEROFFACTIVE, DOUBLECLKWIDTH/HEIGHT, DOUBLECLICKTIME, MOUSEBUTTONSWAP,
 *      ICONHORIZONTAL/VERTICALSPACING (min 32), SETICONMETRICS (A and W), MENUDROPALIGNMENT -> GetSystemMetrics,
 *      SPIF_UPDATEINIFILE writes HKCU; NULL GET buffers fail with ERROR_NOACCESS.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)
#define SENTINEL 0x55AA1234u

/* ------------------------------------------------------------------ 1. CreateDIBSection header sizes */
static void test_dib_header_sizes(void)
{
    BYTE buf[sizeof(BITMAPV5HEADER) + 16] = {0};
    BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)buf;
    h->biWidth = 4; h->biHeight = 4; h->biPlanes = 1; h->biBitCount = 32;
    /* recorded on Windows 11 26100 (own-tests wave_1049:48): biSize=125 succeeds, 39 and 999 fail */
    static const DWORD good[] = { 40, 41, 44, 45, 108, 124, 125 };
    for (int i = 0; i < (int)(sizeof good / sizeof good[0]); i++) {
        void *bits = NULL;
        h->biSize = good[i];
        HBITMAP b = CreateDIBSection(NULL, (BITMAPINFO *)buf, DIB_RGB_COLORS, &bits, NULL, 0);
        CHECK(b && bits, "CreateDIBSection biSize %lu", good[i]);
        DeleteObject(b);
    }
    static const DWORD bad[] = { 39, 999 };
    for (int i = 0; i < (int)(sizeof bad / sizeof bad[0]); i++) {
        h->biSize = bad[i];
        SetLastError(SENTINEL);
        CHECK(!CreateDIBSection(NULL, (BITMAPINFO *)buf, DIB_RGB_COLORS, NULL, NULL, 0), "CreateDIBSection biSize %lu", bad[i]);
    }
}

/* ------------------------------------------------------------------ 2. SetDIBitsToDevice top-down */
static void test_setdibits_topdown(void)
{
    BITMAPINFO bi = {{ sizeof(BITMAPINFOHEADER), 8, 8, 1, 32, BI_RGB }};   /* bottom-up 8x8 destination */
    DWORD *dst = NULL, data[128];
    HBITMAP dib = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&dst, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    SelectObject(dc, dib);
    for (int i = 0; i < 128; i++) data[i] = 0x100 + i;
    BITMAPINFO src = {{ sizeof(BITMAPINFOHEADER), 8, -16, 1, 32, BI_RGB }};

    memset(dst, 0xaa, 64 * 4);
    int ret = SetDIBitsToDevice(dc, 0, 0, 8, 8, 0, 0, 5, 12, data, &src, DIB_RGB_COLORS);
    CHECK(ret == 12, "top-down start 5 lines 12: %d", ret);
    int ok = 1;
    for (int i = 0; i < 40; i++) ok &= dst[i] == 0xaaaaaaaa;
    for (int i = 40; i < 64; i++) ok &= dst[i] == data[(7 - i / 8) * 8 + 72 + i % 8];   /* lines 9..11 of the passed ones */
    CHECK(ok, "top-down start 5 lines 12 pixels");

    src.bmiHeader.biHeight = -5;
    memset(dst, 0xaa, 64 * 4);
    ret = SetDIBitsToDevice(dc, 5, 4, 2, 2, 6, 3, 1, 5, data, &src, DIB_RGB_COLORS);
    CHECK(ret == 5, "top-down -5 start 1 lines 5: %d", ret);
    int drawn = 0;
    for (int i = 0; i < 64; i++) drawn += dst[i] != 0xaaaaaaaa;
    CHECK(drawn == 4 && dst[21] != 0xaaaaaaaa && dst[22] != 0xaaaaaaaa && dst[29] != 0xaaaaaaaa && dst[30] != 0xaaaaaaaa,
          "top-down -5 placement (%d drawn)", drawn);

    /* start past the DIB: nothing */
    CHECK(SetDIBitsToDevice(dc, 0, 0, 8, 8, 0, 0, 5, 3, data, &src, DIB_RGB_COLORS) == 0, "start >= height");
    DeleteDC(dc); DeleteObject(dib);
}

/* ------------------------------------------------------------------ 3. D3DKMTCreateDCFromMemory */
typedef struct { void *pMemory; UINT Format, Width, Height, Pitch; HDC hDeviceDc; PALETTEENTRY *pColorTable; HDC hDc; HANDLE hBitmap; } KMT_CREATEDC;
typedef struct { HDC hDc; HANDLE hBitmap; } KMT_DESTROYDC;
typedef LONG (WINAPI *create_t)(KMT_CREATEDC *);
typedef LONG (WINAPI *destroy_t)(const KMT_DESTROYDC *);
#define ST_INVALID ((LONG)0xC000000D)
static void test_kmt_dc(void)
{
    HMODULE g = GetModuleHandleA("gdi32.dll");
    create_t create = (create_t)GetProcAddress(g, "D3DKMTCreateDCFromMemory");
    destroy_t destroy = (destroy_t)GetProcAddress(g, "D3DKMTDestroyDCFromMemory");
    CHECK(create && destroy, "exports");
    if (!create || !destroy) return;
    CHECK(create(NULL) == ST_INVALID, "create NULL");
    CHECK(destroy(NULL) == ST_INVALID, "destroy NULL");

    static BYTE mem[12][48];
    KMT_CREATEDC d = { mem, 21 /* A8R8G8B8 */, 9, 7, 48, NULL, NULL, (HDC)0x010baade, (HANDLE)0x020baade };
    CHECK(create(&d) == ST_INVALID && d.hDc == (HDC)0x010baade && d.hBitmap == (HANDLE)0x020baade, "no device DC");
    d.hDeviceDc = CreateCompatibleDC(NULL);
    d.Pitch = 32;   /* less than 9 * 4 */
    CHECK(create(&d) == ST_INVALID && d.hDc == (HDC)0x010baade, "pitch < stride");
    d.Pitch = 48; d.Height = 0;
    CHECK(create(&d) == ST_INVALID, "height 0");
    d.Height = 7; d.Format = 32 /* A8B8G8R8 */;
    CHECK(create(&d) == ST_INVALID, "unsupported format");
    d.Format = 21; d.pMemory = NULL;
    CHECK(create(&d) == ST_INVALID, "no memory");
    d.pMemory = mem;

    memset(mem, 0xaa, sizeof mem);
    CHECK(create(&d) == 0 && d.hDc && d.hBitmap, "create A8R8G8B8");
    CHECK(GetObjectType(d.hDc) == OBJ_MEMDC && GetObjectType(d.hBitmap) == OBJ_BITMAP && GetCurrentObject(d.hDc, OBJ_BITMAP) == d.hBitmap, "types");
    DIBSECTION ds;
    CHECK(GetObjectA(d.hBitmap, sizeof ds, &ds) == sizeof ds, "GetObject");
    CHECK(ds.dsBm.bmWidth == 9 && ds.dsBm.bmHeight == 7 && ds.dsBm.bmWidthBytes == 36 && ds.dsBm.bmBits == mem && ds.dsBm.bmBitsPixel == 32,
          "BITMAP %ld %ld %ld %p", ds.dsBm.bmWidth, ds.dsBm.bmHeight, ds.dsBm.bmWidthBytes, ds.dsBm.bmBits);
    CHECK(ds.dsBmih.biHeight == 7 && ds.dsBmih.biSizeImage == 0 && ds.dsBmih.biCompression == BI_RGB && !ds.dshSection,
          "BITMAPINFOHEADER %ld %lu", ds.dsBmih.biHeight, ds.dsBmih.biSizeImage);
    CHECK(BitBlt(d.hDc, 0, 0, 4, 10, NULL, 0, 0, BLACKNESS) && BitBlt(d.hDc, 1, 1, 2, 2, NULL, 0, 0, WHITENESS), "blits");
    DWORD px11, px00, px08; memcpy(&px11, &mem[1][4], 4); memcpy(&px00, &mem[0][0], 4); memcpy(&px08, &mem[8][0], 4);
    CHECK((px11 & 0xFFFFFF) == 0xFFFFFF && (px00 & 0xFFFFFF) == 0 && px08 == 0xaaaaaaaa && mem[0][40] == 0xaa, "top-down rows at pitch");
    HBITMAP other = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(!SelectObject(d.hDc, other) && GetCurrentObject(d.hDc, OBJ_BITMAP) == d.hBitmap, "keeps its bitmap");
    /* only its own pair: a plain memory DC, or the KMT DC with another bitmap, is refused and left alone */
    HDC plain = CreateCompatibleDC(NULL);
    SelectObject(plain, other);
    KMT_DESTROYDC dd = { plain, other };
    CHECK(destroy(&dd) == ST_INVALID && GetObjectType(plain) == OBJ_MEMDC && GetObjectType(other) == OBJ_BITMAP, "non-KMT pair");
    dd.hDc = d.hDc;
    CHECK(destroy(&dd) == ST_INVALID && GetObjectType(d.hDc) == OBJ_MEMDC && GetObjectType(other) == OBJ_BITMAP, "mismatched bitmap");
    dd.hDc = plain; dd.hBitmap = d.hBitmap;
    CHECK(destroy(&dd) == ST_INVALID && GetObjectType(d.hBitmap) == OBJ_BITMAP, "mismatched DC");
    DeleteDC(plain);
    DeleteObject(other);
    dd.hDc = d.hDc; dd.hBitmap = d.hBitmap;
    CHECK(destroy(&dd) == 0, "destroy");
    CHECK(destroy(&dd) == ST_INVALID, "destroy twice");
    CHECK(mem[1][4] == 0xff, "memory stays");

    /* P8 with a colour table; 16 bpp with masks */
    PALETTEENTRY pal[256] = {{0}};
    pal[3].peRed = 0x12; pal[3].peGreen = 0x34; pal[3].peBlue = 0x56;
    memset(mem, 3, sizeof mem);
    d.Format = 41; d.pColorTable = pal; d.hDc = NULL;
    CHECK(create(&d) == 0, "create P8");
    CHECK(GetObjectA(d.hBitmap, sizeof ds, &ds) == sizeof ds && ds.dsBmih.biClrUsed == 256 && ds.dsBm.bmWidthBytes == 12, "P8 header");
    CHECK(GetPixel(d.hDc, 2, 2) == RGB(0x12, 0x34, 0x56), "P8 colour %06lx", GetPixel(d.hDc, 2, 2));
    dd.hDc = d.hDc; dd.hBitmap = d.hBitmap; destroy(&dd);
    d.Format = 23; d.pColorTable = NULL;   /* R5G6B5 */
    CHECK(create(&d) == 0 && GetObjectA(d.hBitmap, sizeof ds, &ds) == sizeof ds && ds.dsBmih.biCompression == BI_BITFIELDS &&
          ds.dsBitfields[0] == 0xF800 && ds.dsBitfields[1] == 0x07E0 && ds.dsBitfields[2] == 0x001F, "R5G6B5 masks");
    dd.hDc = d.hDc; dd.hBitmap = d.hBitmap; destroy(&dd);

    /* 32 bpp with a pitch that is not a multiple of 4: rows at the byte pitch, the 2 padding bytes untouched */
    static BYTE odd[3 * 10 + 4];
    memset(odd, 0xaa, sizeof odd);
    d.pMemory = odd; d.Format = 21; d.Width = 2; d.Height = 3; d.Pitch = 10;
    CHECK(create(&d) == 0, "create pitch 10");
    CHECK(BitBlt(d.hDc, 0, 0, 2, 3, NULL, 0, 0, WHITENESS) && SetPixel(d.hDc, 1, 2, RGB(1, 2, 3)) != (COLORREF)-1, "draw pitch 10");
    int ok = 1;
    for (int r = 0; r < 3; r++) {
        for (int c = 0; c < 2; c++) {
            const BYTE *q = odd + r * 10 + c * 4, *want = r == 2 && c == 1 ? (const BYTE *)"\x03\x02\x01" : (const BYTE *)"\xff\xff\xff";
            if (memcmp(q, want, 3)) ok = 0;
        }
        if (odd[r * 10 + 8] != 0xaa || odd[r * 10 + 9] != 0xaa) ok = 0;
    }
    CHECK(ok && odd[30] == 0xaa, "pitch 10 rows %02x %02x %02x %02x", odd[8], odd[9], odd[24], odd[30]);
    CHECK(GetPixel(d.hDc, 1, 2) == RGB(1, 2, 3) && GetPixel(d.hDc, 0, 1) == RGB(255, 255, 255), "pitch 10 GetPixel");
    dd.hDc = d.hDc; dd.hBitmap = d.hBitmap; destroy(&dd);
    DeleteDC(d.hDeviceDc);
}

/* ------------------------------------------------------------------ 4. classes */
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void test_classes(void)
{
    HINSTANCE hi = GetModuleHandleW(NULL), hi2 = (HINSTANCE)(((ULONG_PTR)hi & ~0xffff) | 0xdead);
    SetLastError(SENTINEL);
    CHECK(!GetClassInfoExA(NULL, "static", NULL) && GetLastError() == ERROR_NOACCESS, "GetClassInfoExA NULL gle=%lu", GetLastError());
    SetLastError(SENTINEL);
    CHECK(!GetClassInfoExW(NULL, L"static", NULL) && GetLastError() == ERROR_NOACCESS, "GetClassInfoExW NULL gle=%lu", GetLastError());

    WNDCLASSEXW wc = { sizeof wc }, out = { sizeof out };
    wc.lpfnWndProc = proc; wc.hInstance = hi; wc.lpszClassName = L"Wave1049Local";
    wc.hIcon = LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION);
    ATOM atom = RegisterClassExW(&wc);
    CHECK(atom, "register");
    WNDCLASSW w;
    SetLastError(SENTINEL);
    CHECK(!GetClassInfoW(NULL, L"Wave1049Local", &w) && GetLastError() == ERROR_CLASS_DOES_NOT_EXIST, "NULL instance: no module class");
    CHECK(GetClassInfoW(hi2, L"Wave1049Local", &w), "instance | 0xdead finds the module's class");
    CHECK(!RegisterClassExW(&wc) && GetLastError() == ERROR_CLASS_ALREADY_EXISTS, "twice");

    /* the class's own small icon */
    CHECK(GetClassInfoExW(hi, L"Wave1049Local", &out) && out.hIcon == wc.hIcon && out.hIconSm, "hIconSm made from hIcon");
    HWND hwnd = CreateWindowExW(0, L"Wave1049Local", NULL, WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, hi, NULL);
    CHECK(hwnd != NULL, "window");
    HICON own = (HICON)GetClassLongPtrW(hwnd, GCLP_HICONSM);
    CHECK(own != NULL, "GCLP_HICONSM own copy");
    HICON mine = (HICON)CopyImage(wc.hIcon, IMAGE_ICON, 16, 16, 0);
    CHECK(SetClassLongPtrW(hwnd, GCLP_HICONSM, (LONG_PTR)mine) == 0, "previous program hIconSm is 0");
    CHECK((HICON)GetClassLongPtrW(hwnd, GCLP_HICONSM) == mine, "explicit small icon");
    ICONINFO ii;
    CHECK(!GetIconInfo(own, &ii), "own copy destroyed");
    CHECK(SetClassLongPtrW(hwnd, GCLP_HICONSM, 0) == (LONG_PTR)mine && GetClassLongPtrW(hwnd, GCLP_HICONSM), "cleared: own copy again");
    SetClassLongPtrW(hwnd, GCLP_HICON, 0);
    CHECK(!GetClassLongPtrW(hwnd, GCLP_HICONSM), "no icon, no small one");
    SetClassLongPtrW(hwnd, GCLP_HICON, (LONG_PTR)LoadIconW(NULL, (LPCWSTR)IDI_QUESTION));
    CHECK(GetClassLongPtrW(hwnd, GCLP_HICONSM), "new icon, new small one");
    DestroyWindow(hwnd);
    DestroyIcon(mine);
    CHECK(UnregisterClassW(L"Wave1049Local", hi2), "unregister by instance | 0xdead");

    /* system class styles (bug: took RichEdit's 0xB) */
    WNDCLASSA a;
    CHECK(GetClassInfoA(NULL, "MDIClient", &a) && a.style == 0, "MDIClient style %#x", a.style);
    CHECK(GetClassInfoA(NULL, "#32771", &a) && a.style == (CS_SAVEBITS | CS_HREDRAW | CS_VREDRAW), "#32771 style %#x", a.style);
    CHECK(GetClassInfoA(NULL, "#32772", &a) && a.style == 0, "#32772 style %#x", a.style);
    CHECK(GetClassInfoA(NULL, "#32769", &a) && a.style == CS_DBLCLKS, "#32769 style %#x", a.style);
}

/* ------------------------------------------------------------------ 5. SystemParametersInfo */
static UINT get_uint(UINT action) { UINT v = 0xdeadbeef; SystemParametersInfoW(action, 0, &v, 0); return v; }
static int reg_str(const char *key, const char *val, char *out, DWORD n)
{
    HKEY k; DWORD type = 0;
    if (RegOpenKeyExA(HKEY_CURRENT_USER, key, 0, KEY_READ, &k)) return 0;
    LONG r = RegQueryValueExA(k, val, NULL, &type, (BYTE *)out, &n);
    RegCloseKey(k);
    return !r && type == REG_SZ;
}
static void test_spi(void)
{
    char buf[32];
    /* plain BOOLs (SPI_GETSCREENSAVEACTIVE requires SCRNSAVE.EXE on Win11 26100: windows-26100-x86_64.tsv user32:sysparams 1019) */
    struct { UINT get, set; int metric; } bools[] = { { SPI_GETSHOWSOUNDS, SPI_SETSHOWSOUNDS, SM_SHOWSOUNDS },
        { SPI_GETICONTITLEWRAP, SPI_SETICONTITLEWRAP, -1 },
        { SPI_GETKEYBOARDPREF, SPI_SETKEYBOARDPREF, -1 }, { SPI_GETSCREENREADER, SPI_SETSCREENREADER, -1 },
        { SPI_GETLOWPOWERACTIVE, SPI_SETLOWPOWERACTIVE, -1 }, { SPI_GETPOWEROFFACTIVE, SPI_SETPOWEROFFACTIVE, -1 },
        { SPI_GETSNAPTODEFBUTTON, SPI_SETSNAPTODEFBUTTON, -1 } };
    for (int i = 0; i < (int)(sizeof bools / sizeof bools[0]); i++) {
        UINT old = get_uint(bools[i].get);
        CHECK(old <= 1, "action %#x old %u", bools[i].get, old);
        for (UINT v = 0; v < 2; v++) {
            CHECK(SystemParametersInfoW(bools[i].set, v ? 7 : 0, NULL, 0), "set %#x", bools[i].set);
            CHECK(get_uint(bools[i].get) == v, "get %#x = %u", bools[i].get, get_uint(bools[i].get));
            if (bools[i].metric >= 0) CHECK(GetSystemMetrics(bools[i].metric) == (int)v, "metric %d", bools[i].metric);
        }
        SystemParametersInfoW(bools[i].set, old, NULL, 0);
        if (bools[i].get == SPI_GETLOWPOWERACTIVE || bools[i].get == SPI_GETPOWEROFFACTIVE) continue;   /* NULL: not probed on 26100 yet */
        SetLastError(SENTINEL);
        CHECK(!SystemParametersInfoW(bools[i].get, 0, NULL, 0) && GetLastError() == ERROR_NOACCESS, "get %#x NULL", bools[i].get);
    }
    /* SPIF_UPDATEINIFILE writes the registry */
    UINT old = get_uint(SPI_GETSCREENSAVETIMEOUT);
    CHECK(SystemParametersInfoW(SPI_SETSCREENSAVETIMEOUT, 32767, NULL, SPIF_UPDATEINIFILE), "set timeout");
    CHECK(get_uint(SPI_GETSCREENSAVETIMEOUT) == 32767, "timeout");
    CHECK(reg_str("Control Panel\\Desktop", "ScreenSaveTimeOut", buf, sizeof buf) && !strcmp(buf, "32767"), "timeout in registry");
    SystemParametersInfoW(SPI_SETSCREENSAVETIMEOUT, old, NULL, SPIF_UPDATEINIFILE);

    /* double click */
    CHECK(SystemParametersInfoW(SPI_SETDOUBLECLKWIDTH, 7, NULL, SPIF_UPDATEINIFILE) && GetSystemMetrics(SM_CXDOUBLECLK) == 7, "SM_CXDOUBLECLK");
    CHECK(reg_str("Control Panel\\Mouse", "DoubleClickWidth", buf, sizeof buf) && !strcmp(buf, "7") &&
          reg_str("Control Panel\\Desktop", "DoubleClickWidth", buf, sizeof buf) && !strcmp(buf, "7"), "width in both keys");
    CHECK(SystemParametersInfoW(SPI_SETDOUBLECLKHEIGHT, 9, NULL, 0) && GetSystemMetrics(SM_CYDOUBLECLK) == 9, "SM_CYDOUBLECLK");
    SystemParametersInfoW(SPI_SETDOUBLECLKWIDTH, 4, NULL, SPIF_UPDATEINIFILE);
    SystemParametersInfoW(SPI_SETDOUBLECLKHEIGHT, 4, NULL, 0);
    UINT dct = GetDoubleClickTime();
    CHECK(SystemParametersInfoW(SPI_SETDOUBLECLICKTIME, 0, NULL, 0) && GetDoubleClickTime() == 500, "double click 0 -> 500");
    CHECK(SystemParametersInfoW(SPI_SETDOUBLECLICKTIME, 1000, NULL, 0) && GetDoubleClickTime() == 1000, "double click 1000");
    SetDoubleClickTime(dct);

    /* button swap: SwapMouseButton returns the state SPI set */
    BOOL sw = GetSystemMetrics(SM_SWAPBUTTON);
    CHECK(SystemParametersInfoW(SPI_SETMOUSEBUTTONSWAP, TRUE, NULL, 0) && GetSystemMetrics(SM_SWAPBUTTON) == 1, "swap on");
    CHECK(SwapMouseButton(FALSE) == TRUE && !GetSystemMetrics(SM_SWAPBUTTON), "SwapMouseButton previous");
    SwapMouseButton(sw);

    /* menu drop alignment */
    UINT md = get_uint(SPI_GETMENUDROPALIGNMENT);
    CHECK(SystemParametersInfoW(SPI_SETMENUDROPALIGNMENT, 1, NULL, 0) && GetSystemMetrics(SM_MENUDROPALIGNMENT) == 1, "SM_MENUDROPALIGNMENT");
    SystemParametersInfoW(SPI_SETMENUDROPALIGNMENT, md, NULL, 0);

    /* icon spacing and metrics */
    int hs = 0, vs = 0;
    CHECK(SystemParametersInfoW(SPI_ICONHORIZONTALSPACING, 0, &hs, 0) && hs == GetSystemMetrics(SM_CXICONSPACING), "get h spacing %d", hs);
    CHECK(SystemParametersInfoW(SPI_ICONVERTICALSPACING, 0, &vs, 0) && vs == GetSystemMetrics(SM_CYICONSPACING), "get v spacing %d", vs);
    CHECK(SystemParametersInfoW(SPI_ICONHORIZONTALSPACING, 10, NULL, SPIF_UPDATEINIFILE) && GetSystemMetrics(SM_CXICONSPACING) == 32, "min 32");
    CHECK(reg_str("Control Panel\\Desktop\\WindowMetrics", "IconSpacing", buf, sizeof buf) && !strcmp(buf, "-480"), "twips %s", buf);
    SystemParametersInfoW(SPI_ICONHORIZONTALSPACING, hs, NULL, SPIF_UPDATEINIFILE);

    ICONMETRICSA orig = { sizeof orig }, cur, got = { sizeof got };
    CHECK(SystemParametersInfoA(SPI_GETICONMETRICS, sizeof orig, &orig, 0) && orig.iHorzSpacing == hs, "get icon metrics");
    cur = orig;
    cur.iHorzSpacing += 10; cur.iVertSpacing += 6; cur.iTitleWrap = !cur.iTitleWrap;
    cur.lfFont.lfHeight += 1; cur.lfFont.lfItalic = !cur.lfFont.lfItalic;
    strcpy(cur.lfFont.lfFaceName, "MS Serif");
    CHECK(SystemParametersInfoA(SPI_SETICONMETRICS, sizeof cur, &cur, 0), "set icon metrics A");
    CHECK(SystemParametersInfoA(SPI_GETICONMETRICS, sizeof got, &got, 0) && got.iHorzSpacing == cur.iHorzSpacing &&
          got.iVertSpacing == cur.iVertSpacing && got.iTitleWrap == cur.iTitleWrap && got.lfFont.lfHeight == cur.lfFont.lfHeight &&
          got.lfFont.lfItalic == cur.lfFont.lfItalic && !strcmp(got.lfFont.lfFaceName, "MS Serif"), "icon metrics round trip");
    CHECK(GetSystemMetrics(SM_CYICONSPACING) == cur.iVertSpacing && get_uint(SPI_GETICONTITLEWRAP) == (UINT)cur.iTitleWrap, "metrics follow");
    LOGFONTW lf;
    CHECK(SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof lf, &lf, 0) && !wcscmp(lf.lfFaceName, L"MS Serif"), "icon title font");
    ICONMETRICSW bad = { sizeof bad - 1 };
    SetLastError(SENTINEL);
    CHECK(!SystemParametersInfoW(SPI_SETICONMETRICS, 0, &bad, 0), "bad cbSize");
    /* a face name of 32 characters without a NUL: the ANSI GET stays inside LOGFONT (it read past the stored copy) */
    ICONMETRICSW wm = { sizeof wm };
    CHECK(SystemParametersInfoW(SPI_GETICONMETRICS, sizeof wm, &wm, 0), "get icon metrics W");
    for (int i = 0; i < 32; i++) wm.lfFont.lfFaceName[i] = L'A';
    CHECK(SystemParametersInfoW(SPI_SETICONMETRICS, sizeof wm, &wm, 0), "set unterminated face");
    memset(&got, 0x55, sizeof got); got.cbSize = sizeof got;
    CHECK(SystemParametersInfoA(SPI_GETICONMETRICS, sizeof got, &got, 0) && memchr(got.lfFont.lfFaceName, 0, 32) &&
          got.lfFont.lfFaceName[0] == 'A', "unterminated face A");
    CHECK(SystemParametersInfoW(SPI_GETICONTITLELOGFONT, sizeof lf, &lf, 0) && !lf.lfFaceName[31] && lf.lfFaceName[0] == L'A', "unterminated face W");
    CHECK(SystemParametersInfoA(SPI_SETICONMETRICS, sizeof orig, &orig, 0), "restore icon metrics");
}

int main(void)
{
    test_dib_header_sizes();
    test_setdibits_topdown();
    test_kmt_dc();
    test_classes();
    test_spi();
    if (g_fail) {
        printf("WAVE_1049 FAIL (%d pass, %d fail)\n", g_pass, g_fail);
        return 1;
    }
    printf("WAVE_1049 OK (%d checks)\n", g_pass);
    return 0;
}
