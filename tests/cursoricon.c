/* Icons and cursors (src/cursoricon.cpp): directory lookup, CreateIconFromResource(Ex) with DIB and
 * PNG images, CreateIconIndirect/CreateIcon/CreateCursor, copies and scaling, GetIconInfo(Ex),
 * DestroyIcon/DestroyCursor rules, DrawIconEx (alpha and AND/XOR masks), LoadImage/LoadIcon/LoadCursor
 * from resources (shared) and from .ico/.cur/.ani files. At least one successful and one failing
 * case per function. */
#include <stdio.h>
#include <string.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static HINSTANCE inst;

static int bmp_size(HBITMAP b, int *w, int *h, int *bpp)
{
    BITMAP bm;
    if (!GetObjectA(b, sizeof bm, &bm)) return 0;
    *w = bm.bmWidth; *h = bm.bmHeight; *bpp = bm.bmBitsPixel;
    return 1;
}
static DWORD bmp_pixel(HBITMAP b, int x, int y, int h)
{
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 0, 0, 1, 32 } };
    int w, hh, bpp; bmp_size(b, &w, &hh, &bpp);
    bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h;
    DWORD *px = malloc((size_t)w * h * 4);
    HDC dc = CreateCompatibleDC(NULL);
    GetDIBits(dc, b, 0, (UINT)h, px, &bi, DIB_RGB_COLORS);
    DeleteDC(dc);
    DWORD v = px[y * w + x];
    free(px);
    return v;
}
/* a 32x32 32-bit icon image: opaque red 16x16 centre, transparent border (as tests/make_icons.py) */
static BYTE *make_dib_icon(int n, DWORD *size, int cursor)
{
    int stride = ((n + 31) / 32) * 4;
    *size = (cursor ? 4 : 0) + 40 + n * n * 4 + stride * n;
    BYTE *b = calloc(1, *size), *p = b;
    if (cursor) { ((WORD *)p)[0] = 3; ((WORD *)p)[1] = 9; p += 4; }
    BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)p;
    h->biSize = 40; h->biWidth = n; h->biHeight = 2 * n; h->biPlanes = 1; h->biBitCount = 32;
    DWORD *px = (DWORD *)(p + 40);
    BYTE *andm = p + 40 + n * n * 4;
    for (int y = 0; y < n; y++) for (int x = 0; x < n; x++) {
        int inner = x >= n / 4 && x < n - n / 4 && y >= n / 4 && y < n - n / 4;
        px[(n - 1 - y) * n + x] = inner ? 0xFFFF0000 : 0;
        if (!inner) andm[(n - 1 - y) * stride + x / 8] |= (BYTE)(0x80 >> (x % 8));
    }
    return b;
}

static void test_lookup(void)
{
#pragma pack(push, 1)
    struct { WORD r, t, n; struct { BYTE w, h, c, r; WORD planes, bpp; DWORD bytes; WORD id; } e[3]; } dir = { 0, 1, 3, {
        { 16, 16, 0, 0, 1, 32, 100, 1 }, { 32, 32, 0, 0, 1, 32, 100, 2 }, { 48, 48, 0, 0, 1, 32, 100, 3 } } };
#pragma pack(pop)
    CHECK(LookupIconIdFromDirectoryEx((BYTE *)&dir, TRUE, 32, 32, 0) == 2);
    CHECK(LookupIconIdFromDirectoryEx((BYTE *)&dir, TRUE, 16, 16, 0) == 1);
    CHECK(LookupIconIdFromDirectoryEx((BYTE *)&dir, TRUE, 64, 64, 0) == 3);
    CHECK(LookupIconIdFromDirectoryEx((BYTE *)&dir, TRUE, 0, 0, 0) == 2);       /* SM_CXICON */
    CHECK(LookupIconIdFromDirectory((BYTE *)&dir, TRUE) == 2);
    CHECK(LookupIconIdFromDirectoryEx((BYTE *)&dir, FALSE, 32, 32, 0) != 0);    /* Win11 26100 ignores hdr.type (p8r5 mut_ico_dir) */
    dir.r = 1;
    CHECK(LookupIconIdFromDirectoryEx((BYTE *)&dir, TRUE, 32, 32, 0) == 0);     /* non-zero reserved is rejected */
    dir.r = 0;
    CHECK(LookupIconIdFromDirectoryEx(NULL, TRUE, 32, 32, 0) == 0);
}

static void test_from_resource(void)
{
    DWORD size;
    BYTE *bits = make_dib_icon(32, &size, 0);
    HICON ic = CreateIconFromResourceEx(bits, size, TRUE, 0x30000, 0, 0, 0);
    CHECK(ic != NULL);
    ICONINFO ii;
    CHECK(GetIconInfo(ic, &ii));
    int w, h, bpp;
    CHECK(ii.fIcon && ii.xHotspot == 16 && ii.yHotspot == 16 && ii.hbmColor && ii.hbmMask);
    CHECK(bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 32 && h == 32);
    CHECK(bmp_size(ii.hbmMask, &w, &h, &bpp) && w == 32 && h == 32 && bpp == 1);
    CHECK(bmp_pixel(ii.hbmColor, 16, 16, 32) == 0xFFFF0000 && (bmp_pixel(ii.hbmColor, 0, 0, 32) >> 24) == 0);
    CHECK((bmp_pixel(ii.hbmMask, 0, 0, 32) & 0xFFFFFF) == 0xFFFFFF && (bmp_pixel(ii.hbmMask, 16, 16, 32) & 0xFFFFFF) == 0);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    HICON small = CreateIconFromResourceEx(bits, size, TRUE, 0x30000, 16, 16, 0);  /* scaled */
    CHECK(small && GetIconInfo(small, &ii) && bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 16 && h == 16);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    SetLastError(0xdeadbeef);
    CHECK(CreateIconFromResourceEx(bits, size, TRUE, 0x10000, 0, 0, 0) == NULL && GetLastError() == 0xdeadbeef);   /* Win11 26100: LastError untouched */
    BYTE junk[64] = { 1, 2, 3 };
    CHECK(CreateIconFromResourceEx(junk, sizeof junk, TRUE, 0x30000, 0, 0, 0) == NULL);
    CHECK(CreateIconFromResource(bits, 8, TRUE, 0x30000) == NULL);              /* too small */
    HICON def = CreateIconFromResource(bits, size, TRUE, 0x30000);
    CHECK(def && GetIconInfo(def, &ii) && bmp_size(ii.hbmColor, &w, &h, &bpp) && w == GetSystemMetrics(SM_CXICON));
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    free(bits);
    bits = make_dib_icon(32, &size, 1);
    HCURSOR cur = CreateIconFromResourceEx(bits, size, FALSE, 0x30000, 0, 0, 0);
    CHECK(cur && GetIconInfo(cur, &ii) && !ii.fIcon && ii.xHotspot == 3 && ii.yHotspot == 9);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    free(bits);
    CHECK(DestroyIcon(ic) && DestroyIcon(small) && DestroyIcon(def) && DestroyCursor(cur));
}

static HICON test_indirect(void)
{
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 8, -8, 1, 32 } };
    DWORD *px;
    HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    for (int i = 0; i < 64; i++) px[i] = i < 32 ? 0x80000080 : 0xFF00FF00;      /* half translucent blue, half green */
    BYTE mbits[16] = { 0 };
    HBITMAP mask = CreateBitmap(8, 8, 1, 1, mbits);
    ICONINFO ii = { FALSE, 2, 3, mask, color };
    HICON c = CreateIconIndirect(&ii);
    CHECK(c != NULL);
    ICONINFO back;
    CHECK(GetIconInfo(c, &back) && !back.fIcon && back.xHotspot == 2 && back.yHotspot == 3);
    CHECK(bmp_pixel(back.hbmColor, 0, 0, 8) == 0x80000080 && bmp_pixel(back.hbmColor, 0, 7, 8) == 0xFF00FF00);
    DeleteObject(back.hbmColor); DeleteObject(back.hbmMask);
    /* monochrome: AND over XOR in one 8x16 bitmap */
    BYTE mono[32]; memset(mono, 0xFF, 16); memset(mono + 16, 0x00, 16);
    mono[16] = 0xF0;                                                            /* XOR: first 4 pixels of row 0 */
    HBITMAP m2 = CreateBitmap(8, 16, 1, 1, mono);
    ICONINFO mi = { TRUE, 0, 0, m2, NULL };
    HICON mic = CreateIconIndirect(&mi);
    int w, h, bpp;
    CHECK(mic && GetIconInfo(mic, &back) && back.hbmColor == NULL && bmp_size(back.hbmMask, &w, &h, &bpp) && w == 8 && h == 16);
    DeleteObject(back.hbmMask);
    ICONINFO bad = { TRUE, 0, 0, NULL, color };
    SetLastError(0xdeadbeef);
    CHECK(CreateIconIndirect(&bad) == NULL && GetLastError() == 0xdeadbeef);   /* no mask: fails, last error untouched (Win11) */
    CHECK(DestroyIcon(mic));
    DeleteObject(color); DeleteObject(mask); DeleteObject(m2);
    return c;
}

static void test_create_cursor_icon(void)
{
    BYTE andb[32 * 4], xorb[32 * 4];
    memset(andb, 0xFF, sizeof andb); memset(xorb, 0, sizeof xorb);
    HCURSOR c = CreateCursor(inst, 4, 5, 32, 32, andb, xorb);
    ICONINFO ii;
    int w, h, bpp;
    CHECK(c && GetIconInfo(c, &ii) && !ii.fIcon && ii.xHotspot == 4 && ii.yHotspot == 5 && ii.hbmColor == NULL);
    CHECK(bmp_size(ii.hbmMask, &w, &h, &bpp) && w == 32 && h == 64);
    DeleteObject(ii.hbmMask);
    CHECK(CreateCursor(inst, 0, 0, 0, 32, andb, xorb) == NULL);
    DWORD px32[16 * 16]; for (int i = 0; i < 256; i++) px32[i] = 0xFF123456;
    BYTE and16[16 * 2] = { 0 };
    HICON ic = CreateIcon(inst, 16, 16, 1, 32, and16, (BYTE *)px32);
    CHECK(ic && GetIconInfo(ic, &ii) && ii.fIcon && bmp_pixel(ii.hbmColor, 5, 5, 16) == 0xFF123456);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    SetLastError(0xdeadbeef);
    CHECK(CreateIcon(inst, 16, 16, 1, 8, and16, (BYTE *)px32) == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(DestroyCursor(c) && DestroyIcon(ic));
}

static void test_copy_destroy(HICON c)
{
    HICON copy = CopyIcon(c);
    CHECK(copy && copy != c);
    ICONINFO ii;
    CHECK(GetIconInfo(copy, &ii) && ii.xHotspot == 2);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    HICON big = CopyImage(copy, IMAGE_CURSOR, 16, 16, 0);
    int w, h, bpp;
    CHECK(big && GetIconInfo(big, &ii) && bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 16 && ii.xHotspot == 4);   /* hotspot scales */
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    HICON moved = CopyImage(big, IMAGE_CURSOR, 0, 0, LR_COPYDELETEORG);
    SetLastError(0xdeadbeef);
    CHECK(moved && !GetIconInfo(big, &ii) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(CopyIcon((HICON)0x7777000) == NULL && GetLastError() == ERROR_INVALID_CURSOR_HANDLE);
    CHECK(CopyImage(copy, 9, 0, 0, 0) == NULL);
    /* destruction rules */
    CHECK(DestroyIcon(copy));
    SetLastError(0xdeadbeef);
    CHECK(!DestroyIcon(copy) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE);
    CHECK(DestroyCursor(LoadCursorA(NULL, (LPCSTR)IDC_ARROW)));                  /* system cursors: shared, no-op */
    HCURSOR prev = SetCursor(moved);
    CHECK(GetCursor() == moved);
    CURSORINFO ci = { sizeof ci };
    CHECK(GetCursorInfo(&ci) && ci.hCursor != NULL);   /* Win11: without a window, GetCursorInfo keeps the desktop cursor */
    SetLastError(0xdeadbeef);   /* the active cursor: FALSE without an error, yet destroyed (Windows) */
    CHECK(!DestroyCursor(moved) && GetLastError() == 0xdeadbeef && GetCursor() == moved);
    CHECK(!GetIconInfo(moved, &ii) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE);
    CHECK(SetCursor(prev) == NULL && GetCursor() == prev);                        /* the old one is no cursor */
    SetLastError(0xdeadbeef);
    CHECK(!DestroyCursor(moved));
    SetLastError(0xdeadbeef);
    CHECK(!GetIconInfo((HICON)0x12340, &ii) && GetLastError() == ERROR_INVALID_CURSOR_HANDLE);
    CHECK(GetIconInfo(LoadCursorA(NULL, (LPCSTR)IDC_IBEAM), &ii) && ii.xHotspot == 16 && ii.hbmMask);
    DeleteObject(ii.hbmMask);
}

static void test_draw(void)
{
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 64, -64, 1, 32 } };
    DWORD *px;
    HBITMAP target = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, target);
    for (int i = 0; i < 64 * 64; i++) px[i] = 0xFFFFFF;
    DWORD size;
    BYTE *bits = make_dib_icon(32, &size, 0);
    HICON ic = CreateIconFromResourceEx(bits, size, TRUE, 0x30000, 0, 0, 0);
    free(bits);
    CHECK(DrawIconEx(dc, 0, 0, ic, 0, 0, 0, NULL, DI_NORMAL));
    GdiFlush();
    CHECK((px[16 * 64 + 16] & 0xFFFFFF) == 0xFF0000 && (px[0] & 0xFFFFFF) == 0xFFFFFF);   /* red centre, border untouched */
    HBRUSH green = CreateSolidBrush(RGB(0, 255, 0));
    CHECK(DrawIconEx(dc, 32, 32, ic, 32, 32, 0, green, DI_NORMAL));               /* composed on the brush */
    GdiFlush();
    CHECK((px[33 * 64 + 33] & 0xFFFFFF) == 0x00FF00 && (px[48 * 64 + 48] & 0xFFFFFF) == 0xFF0000);
    CHECK(DrawIcon(dc, 0, 32, ic));
    CHECK(!DrawIconEx(dc, 0, 0, (HICON)0x4321000, 0, 0, 0, NULL, DI_NORMAL));
    CHECK(!DrawIconEx(NULL, 0, 0, ic, 0, 0, 0, NULL, DI_NORMAL));
    DestroyIcon(ic);
    /* an inverting monochrome cursor: AND 1 + XOR 1 inverts, AND 0 + XOR 0 paints black */
    HCURSOR cur = LoadImageA(NULL, "test.cur", IMAGE_CURSOR, 0, 0, LR_LOADFROMFILE);
    CHECK(cur != NULL);
    for (int i = 0; i < 64 * 64; i++) px[i] = 0xFFFFFF;
    CHECK(DrawIconEx(dc, 0, 0, cur, 0, 0, 0, NULL, DI_NORMAL));
    GdiFlush();
    CHECK((px[0] & 0xFFFFFF) == 0 && (px[8 * 64 + 8] & 0xFFFFFF) == 0 && (px[20 * 64 + 20] & 0xFFFFFF) == 0xFFFFFF);
    for (int i = 0; i < 64 * 64; i++) px[i] = 0x000000;
    CHECK(DrawIconEx(dc, 0, 0, cur, 0, 0, 0, NULL, DI_NORMAL));
    GdiFlush();
    CHECK((px[0] & 0xFFFFFF) == 0xFFFFFF && (px[20 * 64 + 20] & 0xFFFFFF) == 0);  /* inverted black -> white */
    DestroyCursor(cur);
    SelectObject(dc, old); DeleteDC(dc); DeleteObject(target); DeleteObject(green);
}

/* corrupt .ani/.ico files: bounds checked without 32-bit wrap (i386) and against the end of the file */
static DWORD read_whole(const char *name, BYTE *buf, DWORD cap)
{
    HANDLE f = CreateFileA(name, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    DWORD got = 0;
    if (f == INVALID_HANDLE_VALUE) return 0;
    ReadFile(f, buf, cap, &got, NULL);
    CloseHandle(f);
    return got;
}
static void write_whole(const char *name, const BYTE *buf, DWORD n)
{
    HANDLE f = CreateFileA(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    DWORD put = 0;
    WriteFile(f, buf, n, &put, NULL);
    CloseHandle(f);
}
static void test_corrupt_files(void)
{
    static BYTE ani[16384], buf[16384 + 64];
    DWORD n = read_whole("test.ani", ani, sizeof ani);
    CHECK(n > 100 && n < sizeof ani && !memcmp(ani + 12, "anih", 4));
    if (n <= 100 || n >= sizeof ani) return;
    typedef HCURSOR (WINAPI *gcfi_t)(HCURSOR, DWORD, DWORD, DWORD *, DWORD *);
    gcfi_t gcfi = (gcfi_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetCursorFrameInfo");
    DWORD rate, steps;
    ICONINFO ii;
    /* a second anih chunk of 36 bytes cut by the end of the file after 8 (bug: read past the end): not a cursor */
    memcpy(buf, ani, n);
    memcpy(buf + n, "anih\x24\0\0\0\x24\0\0\0\x02\0\0\0", 16);
    write_whole("cut.ani", buf, n + 16);
    CHECK(LoadCursorFromFileA("cut.ani") == NULL);
    /* a chunk whose length nearly wraps 32 bits (bug: on i386 the offset came back to the same chunk, endless loop) */
    memcpy(buf, ani, n);
    memcpy(buf + n, "junk\xf8\xff\xff\xff\0\0\0\0", 12);
    write_whole("wrap.ani", buf, n + 12);
    HCURSOR c = LoadCursorFromFileA("wrap.ani");
    CHECK(c && GetIconInfo(c, &ii) && ii.xHotspot == 3);   /* the chunks before it are whole */
    if (c) { DeleteObject(ii.hbmMask); DestroyCursor(c); }
    /* the same inside the frame list: an icon chunk claiming nearly 4 GiB */
    memcpy(buf, ani, n);
    BYTE *list = NULL;
    for (DWORD i = 12; i + 12 <= n; i++) if (!memcmp(buf + i, "LIST", 4) && !memcmp(buf + i + 8, "fram", 4)) { list = buf + i; break; }
    CHECK(list != NULL);
    if (list) {
        DWORD huge = 0xFFFFFFF8;
        memcpy(list + 16, &huge, 4);   /* the first icon's length */
        write_whole("wrap2.ani", buf, n);
        CHECK(LoadCursorFromFileA("wrap2.ani") == NULL);   /* no frame left */
    }
    /* anih with 0x7FFFFFFF steps and no sequence (bug: 2^31 steps allocated): as many steps as frames */
    memcpy(buf, ani, n);
    DWORD many = 0x7FFFFFFF;
    memcpy(buf + 20 + 8, &many, 4);
    write_whole("steps.ani", buf, n);
    c = LoadCursorFromFileA("steps.ani");
    CHECK(c && gcfi && gcfi(c, 0, 0, &rate, &steps) != NULL && gcfi(c, 0, 0, &rate, &steps) != c && steps == 2);
    if (c) DestroyCursor(c);
    /* an .ico entry at offset 0xFFFFFF00 of 0x200 bytes (bug: the sum wrapped to 0x100 on i386, decoded far out of bounds) */
    n = read_whole("test.ico", buf, sizeof buf);
    CHECK(n > 6 + 16 * 3);
    WORD count = *(WORD *)(buf + 4);
    for (WORD i = 0; i < count; i++) { DWORD off = 0xFFFFFF00, bytes = 0x200; memcpy(buf + 6 + 16 * i + 8, &bytes, 4); memcpy(buf + 6 + 16 * i + 12, &off, 4); }
    write_whole("wrap.ico", buf, n);
    SetLastError(0xdeadbeef);
    CHECK(LoadImageA(NULL, "wrap.ico", IMAGE_ICON, 0, 0, LR_LOADFROMFILE) == NULL);
    /* an entry ending exactly at the end of the file still loads; one byte more does not */
    n = read_whole("test.ico", buf, sizeof buf);
    DWORD off16, bytes16;
    memcpy(&bytes16, buf + 6 + 8, 4); memcpy(&off16, buf + 6 + 12, 4);
    CHECK(off16 + bytes16 <= n);
    write_whole("exact.ico", buf, off16 + bytes16);
    HICON i16 = LoadImageA(NULL, "exact.ico", IMAGE_ICON, 16, 16, LR_LOADFROMFILE);
    CHECK(i16 != NULL);
    if (i16) DestroyIcon(i16);
    write_whole("exact.ico", buf, off16 + bytes16 - 1);
    CHECK(LoadImageA(NULL, "exact.ico", IMAGE_ICON, 16, 16, LR_LOADFROMFILE) == NULL);
    DeleteFileA("cut.ani"); DeleteFileA("wrap.ani"); DeleteFileA("wrap2.ani"); DeleteFileA("steps.ani"); DeleteFileA("wrap.ico"); DeleteFileA("exact.ico");
}

static void test_load(void)
{
    ICONINFO ii;
    int w, h, bpp;
    HICON f32 = LoadImageA(NULL, "test.ico", IMAGE_ICON, 0, 0, LR_LOADFROMFILE);
    CHECK(f32 && GetIconInfo(f32, &ii) && bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 32 && bmp_pixel(ii.hbmColor, 16, 16, 32) == 0xFFFF0000);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    HICON f16 = LoadImageA(NULL, "test.ico", IMAGE_ICON, 16, 16, LR_LOADFROMFILE);
    CHECK(f16 && GetIconInfo(f16, &ii) && bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 16 && bmp_pixel(ii.hbmColor, 8, 8, 16) == 0xFF00FF00);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    HICON f48 = LoadImageA(NULL, "test.ico", IMAGE_ICON, 48, 48, LR_LOADFROMFILE);   /* the PNG entry */
    CHECK(f48 && GetIconInfo(f48, &ii) && bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 48 && bmp_pixel(ii.hbmColor, 2, 2, 48) == 0xFF0000FF);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    HCURSOR cf = LoadCursorFromFileA("test.cur");
    CHECK(cf && GetIconInfo(cf, &ii) && !ii.fIcon && ii.xHotspot == 5 && ii.yHotspot == 7 && ii.hbmColor == NULL);
    DeleteObject(ii.hbmMask);
    HCURSOR ani = LoadCursorFromFileA("test.ani");
    CHECK(ani && GetIconInfo(ani, &ii) && ii.xHotspot == 3 && ii.yHotspot == 4);   /* first frame */
    DeleteObject(ii.hbmMask);
    /* animated cursors keep every frame: the steps, their rates, DrawIconEx of a step */
    typedef HCURSOR (WINAPI *gcfi_t)(HCURSOR, DWORD, DWORD, DWORD *, DWORD *);
    gcfi_t gcfi = (gcfi_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetCursorFrameInfo");
    DWORD rate = 0, steps = 0;
    CHECK(gcfi && gcfi(ani, 0, 1, &rate, &steps) != NULL && gcfi(ani, 0, 1, &rate, &steps) != ani && steps == 2 && rate == 10);
    HCURSOR ani2 = LoadCursorFromFileA("test2.ani");
    CHECK(ani2 && GetIconInfo(ani2, &ii) && ii.xHotspot == 9 && ii.yHotspot == 9);   /* step 0 shows frame 1 */
    DeleteObject(ii.hbmMask);
    CHECK(gcfi && gcfi(ani2, 0, 1, &rate, &steps) != NULL && gcfi(ani2, 0, 1, &rate, &steps) != ani2 && steps == 3 && rate == 6);
    CHECK(gcfi && gcfi(ani2, 0, 3, &rate, &steps) == NULL);   /* failure: past the last step */
    {
        HDC adc = CreateCompatibleDC(NULL);
        BITMAPINFO abi = { { sizeof(BITMAPINFOHEADER), 32, -32, 1, 32, BI_RGB } }; void *abits;
        HBITMAP abm = CreateDIBSection(NULL, &abi, DIB_RGB_COLORS, &abits, NULL, 0);
        SelectObject(adc, abm);
        CHECK(DrawIconEx(adc, 0, 0, ani2, 0, 0, 2, NULL, DI_NORMAL));
        SetLastError(0);
        CHECK(!DrawIconEx(adc, 0, 0, ani2, 0, 0, 3, NULL, DI_NORMAL) && GetLastError() == ERROR_INVALID_PARAMETER);
        DeleteDC(adc); DeleteObject(abm);
    }
    HCURSOR prev = SetCursor(ani2);   /* plays on a timer thread; the next SetCursor stops it */
    Sleep(250);
    SetCursor(prev);
    CHECK(DestroyCursor(ani2));
    SetLastError(0xdeadbeef);
    CHECK(LoadImageA(NULL, "missing.ico", IMAGE_ICON, 0, 0, LR_LOADFROMFILE) == NULL && GetLastError() == ERROR_FILE_NOT_FOUND);
    CHECK(LoadCursorFromFileA("missing.cur") == NULL);
    SetLastError(0xdeadbeef);
    CHECK(LoadImageA(inst, MAKEINTRESOURCEA(100), 7, 0, 0, 0) == NULL && GetLastError() == 0xdeadbeef);   /* Win11 26100: LastError untouched (own-tests/classified.tsv cursoricon.c:359 & S132-WO-50) */

    /* resources: LoadIcon/LoadCursor are shared */
    HICON r1 = LoadIconA(inst, MAKEINTRESOURCEA(100)), r2 = LoadIconA(inst, MAKEINTRESOURCEA(100));
    CHECK(r1 && r1 == r2);
    CHECK(DestroyIcon(r1) && GetIconInfo(r1, &ii));                              /* shared icons survive DestroyIcon */
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    ICONINFOEXA ix = { sizeof ix };
    CHECK(GetIconInfoExA(r1, &ix) && ix.wResID == 100 && strstr(ix.szModName, "cursoricon.exe") != NULL);
    DeleteObject(ix.hbmColor); DeleteObject(ix.hbmMask);
    ix.cbSize = 4;
    SetLastError(0xdeadbeef);
    CHECK(!GetIconInfoExA(r1, &ix) && GetLastError() == ERROR_INVALID_PARAMETER);
    HICON r16 = LoadImageA(inst, MAKEINTRESOURCEA(100), IMAGE_ICON, 16, 16, 0);
    CHECK(r16 && r16 != r1 && GetIconInfo(r16, &ii) && bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 16);
    DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    HCURSOR rc = LoadCursorA(inst, MAKEINTRESOURCEA(101));
    CHECK(rc && GetIconInfo(rc, &ii) && ii.xHotspot == 5 && ii.yHotspot == 7);
    DeleteObject(ii.hbmMask);
    HCURSOR ra = LoadCursorA(inst, MAKEINTRESOURCEA(102));                        /* RT_ANICURSOR */
    CHECK(ra && GetIconInfo(ra, &ii) && ii.xHotspot == 3);
    DeleteObject(ii.hbmMask);
    SetLastError(0xdeadbeef);
    CHECK(LoadIconA(inst, MAKEINTRESOURCEA(999)) == NULL && GetLastError() == ERROR_RESOURCE_NAME_NOT_FOUND);
    CHECK(LoadIconA(NULL, (LPCSTR)IDI_APPLICATION) != NULL);
    CHECK(LoadCursorA(NULL, MAKEINTRESOURCEA(12345)) == NULL);
    CHECK(DestroyIcon(f32) && DestroyIcon(f16) && DestroyIcon(f48) && DestroyCursor(cf) && DestroyCursor(ani) && DestroyIcon(r16));
}

/* data ending exactly at a no-access page: a decoder reading past the end of the program's bits faults */
static BYTE *guarded_copy(const void *data, DWORD n, BYTE **base)
{
    SIZE_T span = (n + 4095) & ~(SIZE_T)4095;
    BYTE *m = VirtualAlloc(NULL, span + 4096, MEM_RESERVE, PAGE_NOACCESS);
    VirtualAlloc(m, span ? span : 4096, MEM_COMMIT, PAGE_READWRITE);
    *base = m;
    BYTE *p = m + span - n;
    memcpy(p, data, n);
    return p;
}
static void test_bits_at_page_end(void)
{
    BYTE *base, *p;
    /* an 8x8 8bpp icon whose biClrUsed is 0x40000001: four bytes of palette are there (bug: ncol * 4 wrapped to 4 in
     * 32 bits, pixel index 255 read the palette 1020 bytes on, past the end of the bits) */
    enum { W = 8 };
    BYTE ic[40 + 4 + W * W + 4 * W];
    memset(ic, 0xff, sizeof ic);
    BITMAPINFOHEADER h = { 40, W, 2 * W, 1, 8, BI_RGB };
    h.biClrUsed = 0x40000001;
    memcpy(ic, &h, 40);
    memset(ic + 40 + 4 + W * W, 0, 4 * W);   /* AND mask: opaque */
    p = guarded_copy(ic, sizeof ic, &base);
    SetLastError(0xdeadbeef);
    HICON i = CreateIconFromResourceEx(p, sizeof ic, TRUE, 0x30000, 0, 0, 0);
    CHECK(i == NULL && GetLastError() == 0xdeadbeef);   /* Win11 26100: bad data leaves LastError (sweep86 u32_cur_ico) */
    if (i) DestroyIcon(i);
    VirtualFree(base, 0, MEM_RELEASE);
    /* biClrUsed 300 with 256 colours present: as 256 (GDI's DIB size), the bits after them */
    BYTE ic2[40 + 1024 + W * W + 4 * W];
    memset(ic2, 0, sizeof ic2);
    h.biClrUsed = 300;
    memcpy(ic2, &h, 40);
    DWORD blue = 0x0000ff;
    memcpy(ic2 + 40 + 4 * 7, &blue, 4);
    memset(ic2 + 40 + 1024, 7, W * W);
    p = guarded_copy(ic2, sizeof ic2, &base);
    i = CreateIconFromResourceEx(p, sizeof ic2, TRUE, 0x30000, 0, 0, 0);
    CHECK(i != NULL);
    if (i) DestroyIcon(i);
    VirtualFree(base, 0, MEM_RELEASE);
    /* every prefix of a DIB icon, a DIB cursor and the same with one byte of the header set to 0xff: no read past the end */
    for (int cursor = 0; cursor < 2; cursor++) {
        DWORD size; BYTE *b = make_dib_icon(16, &size, cursor), *c = malloc(size);
        for (DWORD len = 0; len <= size; len++) {
            p = guarded_copy(b, len, &base);
            i = CreateIconFromResourceEx(len ? p : NULL, len, !cursor, 0x30000, 0, 0, 0);
            CHECK(len < size ? 1 : i != NULL);
            if (i) DestroyIcon(i);
            VirtualFree(base, 0, MEM_RELEASE);
        }
        for (DWORD at = 0; at < 44 + (cursor ? 4u : 0u); at++) {
            memcpy(c, b, size); c[at] = 0xff;
            p = guarded_copy(c, size, &base);
            i = CreateIconFromResourceEx(p, size, !cursor, 0x30000, 0, 0, 0);
            if (i) DestroyIcon(i);
            VirtualFree(base, 0, MEM_RELEASE);
        }
        free(b); free(c);
    }
}
/* SDL3 WIN_CreateColorCursor pattern (BITMAPV5HEADER + BI_BITFIELDS 32bpp top-down + 1bpp NULL-bits
 * CreateBitmap mask -> CreateIconIndirect -> SetCursor) and DestroyCursor/LR_COPYDELETEORG handle reuse */
static HCURSOR make_sdl3_cursor(DWORD fill_argb, DWORD hx, DWORD hy)
{
    BITMAPV5HEADER v5;
    memset(&v5, 0, sizeof v5);
    v5.bV5Size = sizeof v5;
    v5.bV5Width = 32;
    v5.bV5Height = -32;
    v5.bV5Planes = 1;
    v5.bV5BitCount = 32;
    v5.bV5Compression = BI_BITFIELDS;
    v5.bV5RedMask = 0x00FF0000;
    v5.bV5GreenMask = 0x0000FF00;
    v5.bV5BlueMask = 0x000000FF;
    v5.bV5AlphaMask = 0xFF000000;
    HDC scrdc = GetDC(NULL);
    DWORD *bits = NULL;
    HBITMAP color = CreateDIBSection(scrdc, (const BITMAPINFO *)&v5, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    ReleaseDC(NULL, scrdc);
    if (!color || !bits) { if (color) DeleteObject(color); return NULL; }
    memset(bits, 0, 32 * 32 * 4);
    for (int y = 2; y < 12; y++) for (int x = 2; x < 12; x++) bits[y * 32 + x] = fill_argb;
    for (int y = 14; y < 22; y++) for (int x = 14; x < 22; x++) bits[y * 32 + x] = 0x800000FF;   /* 50% translucent blue */
    HBITMAP mask = CreateBitmap(32, 32, 1, 1, NULL);
    ICONINFO ii = { FALSE, hx, hy, mask, color };
    HCURSOR cur = mask ? CreateIconIndirect(&ii) : NULL;
    DeleteObject(color);
    if (mask) DeleteObject(mask);
    return cur;
}
static void test_sdl3_and_reuse(void)
{
    HCURSOR c1 = make_sdl3_cursor(0xFFFF0000, 4, 6);
    CHECK(c1 != NULL);
    ICONINFO ii;
    CHECK(c1 && GetIconInfo(c1, &ii) && !ii.fIcon && ii.xHotspot == 4 && ii.yHotspot == 6 && ii.hbmColor && ii.hbmMask);
    if (c1) {
        CHECK(bmp_pixel(ii.hbmColor, 0, 0, 32) == 0x00000000);
        CHECK(bmp_pixel(ii.hbmColor, 5, 5, 32) == 0xFFFF0000);
        CHECK(bmp_pixel(ii.hbmColor, 16, 16, 32) == 0x800000FF);
        DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask);
    }
    /* verify DrawIconEx renders non-blank opaque + translucent pixels from the BITMAPV5HEADER cursor */
    BITMAPINFO bi = { { sizeof bi.bmiHeader, 32, -32, 1, 32 } };
    DWORD *px = NULL;
    HBITMAP target = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, target);
    for (int i = 0; i < 32 * 32; i++) px[i] = 0x00FFFFFF;
    CHECK(DrawIconEx(dc, 0, 0, c1, 32, 32, 0, NULL, DI_NORMAL));
    GdiFlush();
    CHECK((px[0] & 0xFFFFFF) == 0xFFFFFF);          /* transparent corner stays white */
    CHECK((px[5 * 32 + 5] & 0xFFFFFF) == 0xFF0000); /* opaque red block */
    DWORD bpx = px[16 * 32 + 16];
    CHECK((bpx & 0xFF) > 0xE0 && ((bpx >> 16) & 0xFF) < 0xA0 && ((bpx >> 16) & 0xFF) > 0x50);   /* blended blue */
    SelectObject(dc, old); DeleteDC(dc); DeleteObject(target);

    /* handle reuse across DestroyCursor and LR_COPYDELETEORG */
    HCURSOR saved = SetCursor(c1);
    CHECK(GetCursor() == c1);
    HCURSOR arrow = LoadCursorA(NULL, (LPCSTR)IDC_ARROW);
    SetCursor(arrow);
    CHECK(DestroyCursor(c1));
    HCURSOR c2 = make_sdl3_cursor(0xFF00FF00, 11, 13);
    CHECK(c2 != NULL);
    CHECK(c2 && GetIconInfo(c2, &ii) && ii.xHotspot == 11 && ii.yHotspot == 13 && bmp_pixel(ii.hbmColor, 5, 5, 32) == 0xFF00FF00);
    if (c2) { DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask); }
    SetCursor(c2);
    CHECK(GetCursor() == c2);
    /* LR_COPYDELETEORG deletes the slot while SetCursor still holds the old handle */
    HCURSOR moved = CopyImage(c2, IMAGE_CURSOR, 0, 0, LR_COPYDELETEORG);
    CHECK(moved != NULL && moved != c2);
    HCURSOR c3 = make_sdl3_cursor(0xFF0000FF, 1, 2);
    CHECK(c3 != NULL);
    CHECK(c3 && GetIconInfo(c3, &ii) && ii.xHotspot == 1 && ii.yHotspot == 2 && bmp_pixel(ii.hbmColor, 5, 5, 32) == 0xFF0000FF);
    if (c3) { DeleteObject(ii.hbmColor); DeleteObject(ii.hbmMask); }
    SetCursor(c3);
    CHECK(GetCursor() == c3);
    SetCursor(saved);
    CHECK(DestroyCursor(c3) && DestroyCursor(moved));
}
/* BITMAPV4HEADER + BI_BITFIELDS (4 DWORD masks R/G/B/A) in CreateDIBSection -> CreateIconIndirect
 * with both BGRA and RGBA masks, plus BI_ALPHABITFIELDS (6) CreateIconFromResourceEx DIB decoding
 * and Win11 CreateDIBSection BI_ALPHABITFIELDS rejection */
static void test_alphabitfields(void)
{
    BITMAPV4HEADER v4;
    memset(&v4, 0, sizeof v4);
    v4.bV4Size = sizeof(BITMAPV4HEADER);
    v4.bV4Width = 16;
    v4.bV4Height = -16;
    v4.bV4Planes = 1;
    v4.bV4BitCount = 32;
    v4.bV4V4Compression = BI_BITFIELDS;
    /* standard BGRA masks */
    v4.bV4RedMask = 0x00FF0000; v4.bV4GreenMask = 0x0000FF00; v4.bV4BlueMask = 0x000000FF; v4.bV4AlphaMask = 0xFF000000;
    DWORD *bits = NULL;
    HBITMAP color = CreateDIBSection(NULL, (const BITMAPINFO *)&v4, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(color != NULL && bits != NULL);
    HBITMAP mask = CreateBitmap(16, 16, 1, 1, NULL);
    if (color && bits && mask) {
        memset(bits, 0, 16 * 16 * 4);
        bits[2 * 16 + 3] = 0xFFFF0000;   /* opaque red */
        bits[4 * 16 + 5] = 0x800000FF;   /* translucent blue */
        ICONINFO ii = { FALSE, 3, 2, mask, color };
        HCURSOR cur = CreateIconIndirect(&ii);
        CHECK(cur != NULL);
        ICONINFO got;
        if (cur && GetIconInfo(cur, &got)) {
            CHECK(!got.fIcon && got.xHotspot == 3 && got.yHotspot == 2 && got.hbmColor && got.hbmMask);
            CHECK(bmp_pixel(got.hbmColor, 0, 0, 16) == 0x00000000);
            CHECK(bmp_pixel(got.hbmColor, 3, 2, 16) == 0xFFFF0000);
            CHECK(bmp_pixel(got.hbmColor, 5, 4, 16) == 0x800000FF);
            DeleteObject(got.hbmColor); DeleteObject(got.hbmMask);
        }
        if (cur) CHECK(DestroyCursor(cur));
    }
    if (color) DeleteObject(color);
    /* RGBA byte order (R in low byte, B in byte 2, A in high byte) */
    v4.bV4RedMask = 0x000000FF; v4.bV4GreenMask = 0x0000FF00; v4.bV4BlueMask = 0x00FF0000; v4.bV4AlphaMask = 0xFF000000;
    bits = NULL;
    color = CreateDIBSection(NULL, (const BITMAPINFO *)&v4, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    CHECK(color != NULL && bits != NULL);
    if (color && bits && mask) {
        memset(bits, 0, 16 * 16 * 4);
        bits[1 * 16 + 1] = 0xFF0000FF;   /* RGBA opaque red -> BGRA 0xFFFF0000 */
        bits[3 * 16 + 2] = 0x80FF0000;   /* RGBA translucent blue -> BGRA 0x800000FF */
        ICONINFO ii = { FALSE, 1, 1, mask, color };
        HCURSOR cur = CreateIconIndirect(&ii);
        CHECK(cur != NULL);
        ICONINFO got;
        if (cur && GetIconInfo(cur, &got)) {
            CHECK(bmp_pixel(got.hbmColor, 1, 1, 16) == 0xFFFF0000);
            CHECK(bmp_pixel(got.hbmColor, 2, 3, 16) == 0x800000FF);
            DeleteObject(got.hbmColor); DeleteObject(got.hbmMask);
        }
        if (cur) CHECK(DestroyCursor(cur));
    }
    if (color) DeleteObject(color);
    if (mask) DeleteObject(mask);
    /* BI_ALPHABITFIELDS inside a CreateIconFromResourceEx cursor DIB (4-byte hotspot + 40-byte BIH + 16-byte masks) */
    {
        int n = 8, astride = ((n + 31) / 32) * 4;
        DWORD sz = 4 + 40 + 16 + n * n * 4 + astride * n;
        BYTE *buf = calloc(1, sz);
        ((WORD *)buf)[0] = 2; ((WORD *)buf)[1] = 4;
        BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)(buf + 4);
        h->biSize = 40; h->biWidth = n; h->biHeight = 2 * n; h->biPlanes = 1; h->biBitCount = 32; h->biCompression = 6;
        DWORD *m = (DWORD *)(buf + 44);
        m[0] = 0x000000FF; m[1] = 0x0000FF00; m[2] = 0x00FF0000; m[3] = 0xFF000000;   /* RGBA */
        DWORD *px = (DWORD *)(buf + 60);
        px[(n - 1 - 1) * n + 2] = 0xFF00FF00;   /* opaque green at (2, 1) */
        px[(n - 1 - 3) * n + 4] = 0x800000FF;   /* translucent red at (4, 3) */
        HCURSOR cur = CreateIconFromResourceEx(buf, sz, FALSE, 0x30000, 0, 0, 0);
        CHECK(cur != NULL);
        ICONINFO got;
        if (cur && GetIconInfo(cur, &got)) {
            CHECK(!got.fIcon && got.xHotspot == 2 && got.yHotspot == 4);
            CHECK(bmp_pixel(got.hbmColor, 2, 1, n) == 0xFF00FF00);
            CHECK(bmp_pixel(got.hbmColor, 4, 3, n) == 0x80FF0000);
            DeleteObject(got.hbmColor); DeleteObject(got.hbmMask);
        }
        if (cur) CHECK(DestroyCursor(cur));
        free(buf);
    }
    /* failure cases: Win11 rejects BI_ALPHABITFIELDS (6) in CreateDIBSection without setting LastError */
    {
        struct { BITMAPINFOHEADER h; DWORD masks[4]; } bmi;
        memset(&bmi, 0, sizeof bmi);
        bmi.h.biSize = sizeof(BITMAPINFOHEADER);
        bmi.h.biWidth = 16; bmi.h.biHeight = -16; bmi.h.biPlanes = 1;
        bmi.h.biBitCount = 24; bmi.h.biCompression = 6 /* BI_ALPHABITFIELDS */;
        bmi.masks[0] = 0x00FF0000; bmi.masks[1] = 0x0000FF00; bmi.masks[2] = 0x000000FF; bmi.masks[3] = 0xFF000000;
        SetLastError(0);
        CHECK(CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0) == NULL && GetLastError() == 0);
        bmi.h.biBitCount = 32; bmi.masks[0] = 0;
        SetLastError(0);
        CHECK(CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0) == NULL && GetLastError() == 0);
    }

    /* L2: 16-bpp BITMAPV4HEADER ARGB4444 and custom 16-bpp BI_BITFIELDS (BGR565) in GDI + cursoricon */
    {
        BITMAPV4HEADER b16;
        memset(&b16, 0, sizeof b16);
        b16.bV4Size = sizeof(BITMAPV4HEADER); b16.bV4Width = 4; b16.bV4Height = -4; b16.bV4Planes = 1; b16.bV4BitCount = 16;
        b16.bV4V4Compression = BI_BITFIELDS;
        b16.bV4RedMask = 0x0F00; b16.bV4GreenMask = 0x00F0; b16.bV4BlueMask = 0x000F; b16.bV4AlphaMask = 0xF000;   /* ARGB4444 */
        WORD *px16 = NULL;
        HBITMAP bm16 = CreateDIBSection(NULL, (const BITMAPINFO *)&b16, DIB_RGB_COLORS, (void **)&px16, NULL, 0);
        CHECK(bm16 != NULL && px16 != NULL);
        if (bm16 && px16) {
            memset(px16, 0, 4 * 8);
            px16[0] = 0xFF00;   /* opaque red -> 0xFFFF0000 */
            px16[1] = 0x800F;   /* ~53% alpha blue (0x880000FF) */
            DWORD p0 = bmp_pixel(bm16, 0, 0, 4), p1 = bmp_pixel(bm16, 1, 0, 4);
            CHECK(p0 == 0xFFFF0000 && (p1 & 0xFFFFFF) == 0x0000FF && (p1 >> 24) >= 0x80 && (p1 >> 24) <= 0x90);
            DeleteObject(bm16);
        }
        /* BGR565 (R=0x001F, G=0x07E0, B=0xF800) */
        struct { BITMAPINFOHEADER h; DWORD masks[4]; } bf16;
        memset(&bf16, 0, sizeof bf16);
        bf16.h.biSize = 40; bf16.h.biWidth = 4; bf16.h.biHeight = -4; bf16.h.biPlanes = 1; bf16.h.biBitCount = 16;
        bf16.h.biCompression = BI_BITFIELDS;
        bf16.masks[0] = 0x001F; bf16.masks[1] = 0x07E0; bf16.masks[2] = 0xF800; bf16.masks[3] = 0;
        px16 = NULL;
        bm16 = CreateDIBSection(NULL, (const BITMAPINFO *)&bf16, DIB_RGB_COLORS, (void **)&px16, NULL, 0);
        CHECK(bm16 != NULL && px16 != NULL);
        if (bm16 && px16) {
            memset(px16, 0, 4 * 8);
            px16[0] = 0x001F;   /* red in BGR565 -> 0x00FF0000 */
            px16[1] = 0xF800;   /* blue in BGR565 -> 0x000000FF */
            CHECK((bmp_pixel(bm16, 0, 0, 4) & 0xFFFFFF) == 0xFF0000 && (bmp_pixel(bm16, 1, 0, 4) & 0xFFFFFF) == 0x0000FF);
            DeleteObject(bm16);
        }
        /* 16-bpp ARGB4444 inside CreateIconFromResourceEx cursor DIB */
        int n = 4, xstride = ((n * 16 + 31) / 32) * 4, astride = ((n + 31) / 32) * 4;
        DWORD sz = 4 + 40 + 16 + (DWORD)(xstride * n + astride * n);
        BYTE *buf = calloc(1, sz);
        ((WORD *)buf)[0] = 1; ((WORD *)buf)[1] = 2;
        BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)(buf + 4);
        h->biSize = 40; h->biWidth = n; h->biHeight = 2 * n; h->biPlanes = 1; h->biBitCount = 16; h->biCompression = 6;
        DWORD *m = (DWORD *)(buf + 44);
        m[0] = 0x0F00; m[1] = 0x00F0; m[2] = 0x000F; m[3] = 0xF000;
        WORD *row0 = (WORD *)(buf + 60 + xstride * (n - 1));
        row0[0] = 0xF0F0;   /* opaque green at (0, 0) */
        row0[1] = 0x8F00;   /* translucent red at (1, 0) */
        HCURSOR c16 = CreateIconFromResourceEx(buf, sz, FALSE, 0x30000, 0, 0, 0);
        CHECK(c16 != NULL);
        ICONINFO got;
        if (c16 && GetIconInfo(c16, &got)) {
            DWORD g0 = bmp_pixel(got.hbmColor, 0, 0, n), g1 = bmp_pixel(got.hbmColor, 1, 0, n);
            CHECK(g0 == 0xFF00FF00 && (g1 & 0xFFFFFF) == 0xFF0000 && (g1 >> 24) >= 0x80 && (g1 >> 24) <= 0x90);
            DeleteObject(got.hbmColor); DeleteObject(got.hbmMask);
        }
        if (c16) CHECK(DestroyCursor(c16));
        free(buf);
    }

    /* M3: LoadImageW(IMAGE_BITMAP, LR_LOADFROMFILE) with BITMAPV2INFOHEADER (biSize=52) + BI_ALPHABITFIELDS (6):
     * pixel bits start at offset 56 (max(52, 56)), and a truncated 52-byte header fails cleanly without OOB read */
    {
        WCHAR tmpdir[MAX_PATH], path[MAX_PATH];
        GetTempPathW(MAX_PATH, tmpdir);
        GetTempFileNameW(tmpdir, L"abm", 0, path);
        BYTE bmp[14 + 56 + 16];
        memset(bmp, 0, sizeof bmp);
        bmp[0] = 'B'; bmp[1] = 'M';
        *(DWORD *)(bmp + 2) = sizeof bmp;
        *(DWORD *)(bmp + 10) = 14 + 56;
        BITMAPINFOHEADER *h = (BITMAPINFOHEADER *)(bmp + 14);
        h->biSize = 52; h->biWidth = 2; h->biHeight = -2; h->biPlanes = 1; h->biBitCount = 32; h->biCompression = 6;
        DWORD *m = (DWORD *)(bmp + 14 + 40);
        m[0] = 0x000000FF; m[1] = 0x0000FF00; m[2] = 0x00FF0000; m[3] = 0xFF000000;   /* RGBA; alpha mask at offset 52 */
        DWORD *px = (DWORD *)(bmp + 14 + 56);
        px[0] = 0xFF0000FF;   /* RGBA opaque red at (0, 0) -> BGRA 0x00FF0000/0xFFFF0000 */
        px[1] = 0xFF00FF00;   /* RGBA opaque green at (1, 0) -> BGRA 0x0000FF00/0xFF00FF00 */
        HANDLE fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        DWORD nw = 0;
        if (fh != INVALID_HANDLE_VALUE) { WriteFile(fh, bmp, sizeof bmp, &nw, NULL); CloseHandle(fh); }
        HBITMAP lb = (HBITMAP)LoadImageW(NULL, path, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE);
        CHECK(lb != NULL);
        if (lb) {
            CHECK((bmp_pixel(lb, 0, 0, 2) & 0xFFFFFF) == 0xFF0000 && (bmp_pixel(lb, 1, 0, 2) & 0xFFFFFF) == 0x00FF00);
            DeleteObject(lb);
        }
        /* truncated at 52 bytes (missing alpha mask DWORD): must fail cleanly */
        fh = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (fh != INVALID_HANDLE_VALUE) { WriteFile(fh, bmp, 14 + 52, &nw, NULL); CloseHandle(fh); }
        CHECK(LoadImageW(NULL, path, IMAGE_BITMAP, 0, 0, LR_LOADFROMFILE) == NULL);
        DeleteFileW(path);
    }
}
static void test_ani_and_dib_variants(void)
{
    typedef HCURSOR (WINAPI *gcfi_t)(HCURSOR, DWORD, DWORD, DWORD *, DWORD *);
    gcfi_t gcfi = (gcfi_t)GetProcAddress(GetModuleHandleW(L"user32.dll"), "GetCursorFrameInfo");
    ICONINFO ii;
    int w = 0, h = 0, bpp = 0;
    DWORD rate = 0, steps = 0;

    /* 1. CreateIconFromResourceEx with RIFF/ACON (.ani) bytes directly (AF_ICON = 1, no 4-byte hotspot prefix) */
    BYTE ani[8192];
    DWORD n = read_whole("test.ani", ani, sizeof ani);
    CHECK(n > 100 && !memcmp(ani, "RIFF", 4));
    if (n > 100) {
        HCURSOR c = (HCURSOR)CreateIconFromResourceEx(ani, n, FALSE, 0x30000, 0, 0, 0);
        CHECK(c != NULL);
        if (c) {
            CHECK(GetIconInfo(c, &ii) && !ii.fIcon && ii.xHotspot == 3 && ii.yHotspot == 4);
            if (ii.hbmColor) DeleteObject(ii.hbmColor);
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            CHECK(gcfi && gcfi(c, 0, 1, &rate, &steps) != NULL && gcfi(c, 0, 1, &rate, &steps) != c && steps == 2 && rate == 10);
            DestroyCursor(c);
        }
        /* Deadlock pattern: non-square cx=48, cy=58 scaling of .ani resource */
        HCURSOR c48 = (HCURSOR)CreateIconFromResourceEx(ani, n, FALSE, 0x30000, 48, 58, 0);
        CHECK(c48 != NULL);
        if (c48) {
            CHECK(GetIconInfo(c48, &ii) && !ii.fIcon && ii.hbmMask != NULL);
            if (ii.hbmColor) {
                CHECK(bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 48 && h == 58);
                DeleteObject(ii.hbmColor);
            } else if (ii.hbmMask) {
                CHECK(bmp_size(ii.hbmMask, &w, &h, &bpp) && w == 48 && h == 116);
            }
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            DestroyCursor(c48);
        }
    }

    /* 2. RIFF/ACON (.ani) with AF_ICON clear (dwFlags == 0): raw DIB frames without icondir wrapper */
    {
        /* build two 4x4 32bpp DIB frames (40 header + 64 XOR + 16 AND = 120 bytes each) */
        BYTE f0[120], f1[120];
        memset(f0, 0, sizeof f0); memset(f1, 0, sizeof f1);
        BITMAPINFOHEADER bh = { 40, 4, 8, 1, 32, BI_RGB };
        memcpy(f0, &bh, 40); memcpy(f1, &bh, 40);
        DWORD *p0 = (DWORD *)(f0 + 40), *p1 = (DWORD *)(f1 + 40);
        for (int i = 0; i < 16; i++) { p0[i] = 0xFFFF0000; p1[i] = 0xFF00FF00; }
        /* RIFF(12) + anih(8+36=44) + LIST fram(12 + 2*(8+120)=268) = 324 bytes */
        BYTE raw_ani[324];
        memset(raw_ani, 0, sizeof raw_ani);
        BYTE *q = raw_ani;
        memcpy(q, "RIFF", 4); *(DWORD *)(q + 4) = sizeof raw_ani - 8; memcpy(q + 8, "ACON", 4); q += 12;
        memcpy(q, "anih", 4); *(DWORD *)(q + 4) = 36; q += 8;
        *(DWORD *)(q + 0) = 36;   /* cbSize */
        *(DWORD *)(q + 4) = 2;    /* nFrames */
        *(DWORD *)(q + 8) = 2;    /* nSteps */
        *(DWORD *)(q + 28) = 12;  /* iDispRate */
        *(DWORD *)(q + 32) = 0;   /* dwFlags: AF_ICON clear */
        q += 36;
        memcpy(q, "LIST", 4); *(DWORD *)(q + 4) = 4 + 2 * (8 + 120); memcpy(q + 8, "fram", 4); q += 12;
        memcpy(q, "icon", 4); *(DWORD *)(q + 4) = 120; memcpy(q + 8, f0, 120); q += 128;
        memcpy(q, "icon", 4); *(DWORD *)(q + 4) = 120; memcpy(q + 8, f1, 120); q += 128;
        HCURSOR rc = (HCURSOR)CreateIconFromResourceEx(raw_ani, sizeof raw_ani, FALSE, 0x30000, 0, 0, 0);
        CHECK(rc != NULL);
        if (rc) {
            CHECK(GetIconInfo(rc, &ii) && !ii.fIcon && ii.hbmColor != NULL);
            if (ii.hbmColor) {
                CHECK(bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 4 && h == 4);
                CHECK(bmp_pixel(ii.hbmColor, 1, 1, 4) == 0xFFFF0000);
                DeleteObject(ii.hbmColor);
            }
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            CHECK(gcfi && gcfi(rc, 0, 0, &rate, &steps) != NULL && gcfi(rc, 0, 0, &rate, &steps) != rc && steps == 2 && rate == 12);
            DestroyCursor(rc);
        }
    }

    /* 3. BITMAPCOREHEADER (biSize == 12, 8-bpp with 3-byte RGBTRIPLE palette) */
    {
        /* 12 header + 256*3 palette + 4x4 XOR (16) + 4x4 AND (16) = 812 bytes */
        BYTE core[12 + 256 * 3 + 16 + 16];
        memset(core, 0, sizeof core);
        *(DWORD *)(core + 0) = 12;   /* bcSize */
        *(WORD *)(core + 4) = 4;     /* bcWidth */
        *(WORD *)(core + 6) = 8;     /* bcHeight (doubled) */
        *(WORD *)(core + 8) = 1;     /* bcPlanes */
        *(WORD *)(core + 10) = 8;    /* bcBitCount */
        /* palette index 5 = BGR(0x11, 0x22, 0xEE) -> RGB 0xEE2211 */
        core[12 + 5 * 3 + 0] = 0x11;
        core[12 + 5 * 3 + 1] = 0x22;
        core[12 + 5 * 3 + 2] = 0xEE;
        memset(core + 12 + 256 * 3, 5, 16);
        HICON ci = CreateIconFromResourceEx(core, sizeof core, TRUE, 0x30000, 0, 0, 0);
        CHECK(ci != NULL);
        if (ci) {
            CHECK(GetIconInfo(ci, &ii) && ii.fIcon && ii.hbmColor != NULL);
            if (ii.hbmColor) {
                CHECK(bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 4 && h == 4);
                CHECK((bmp_pixel(ii.hbmColor, 2, 2, 4) & 0xFFFFFF) == 0xEE2211);
                DeleteObject(ii.hbmColor);
            }
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            DestroyIcon(ci);
        }
    }

    /* 4. Top-down DIB cursor (biHeight = -8 for 4x4 32-bpp): row 0 red at top, row 3 blue at bottom */
    {
        BYTE td[4 + 40 + 64 + 16];
        memset(td, 0, sizeof td);
        *(WORD *)(td + 0) = 1; *(WORD *)(td + 2) = 2;   /* hotspot (1, 2) */
        BITMAPINFOHEADER bh = { 40, 4, -8, 1, 32, BI_RGB };
        memcpy(td + 4, &bh, 40);
        DWORD *px = (DWORD *)(td + 44);
        for (int x = 0; x < 4; x++) {
            px[0 * 4 + x] = 0xFFFF0000;   /* top row: red */
            px[1 * 4 + x] = 0xFF00FF00;
            px[2 * 4 + x] = 0xFF00FF00;
            px[3 * 4 + x] = 0xFF0000FF;   /* bottom row: blue */
        }
        HCURSOR tc = (HCURSOR)CreateIconFromResourceEx(td, sizeof td, FALSE, 0x30000, 0, 0, 0);
        CHECK(tc != NULL);
        if (tc) {
            CHECK(GetIconInfo(tc, &ii) && !ii.fIcon && ii.xHotspot == 1 && ii.yHotspot == 2 && ii.hbmColor != NULL);
            if (ii.hbmColor) {
                CHECK(bmp_size(ii.hbmColor, &w, &h, &bpp) && w == 4 && h == 4);
                CHECK(bmp_pixel(ii.hbmColor, 0, 0, 4) == 0xFFFF0000);
                CHECK(bmp_pixel(ii.hbmColor, 0, 3, 4) == 0xFF0000FF);
                DeleteObject(ii.hbmColor);
            }
            if (ii.hbmMask) DeleteObject(ii.hbmMask);
            DestroyCursor(tc);
        }
    }
}

/* Cursor SHM cache & eviction/invalidation stress: >32 custom cursors, rapid NULL <-> custom swaps,
 * DestroyCursor + handle slot reuse, and LR_COPYDELETEORG while active */
static void test_cursor_cache_swaps(void)
{
    HCURSOR orig = GetCursor();
    HCURSOR arrow = LoadCursorW(NULL, (LPCWSTR)IDC_ARROW);
    HCURSOR list[40];
    BYTE and_bits[32 * 4];
    memset(and_bits, 0, sizeof and_bits);
    BITMAPINFO bi; memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 16; bi.bmiHeader.biHeight = -16;
    bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; bi.bmiHeader.biCompression = BI_RGB;
    for (int i = 0; i < 40; i++) {
        void *px = NULL;
        HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &px, NULL, 0);
        HBITMAP mask = CreateBitmap(16, 16, 1, 1, and_bits);
        CHECK(color && px && mask);
        if (px) {
            DWORD col = 0xFF000000u | ((DWORD)(i * 6) << 16) | ((DWORD)(255 - i * 5) << 8) | (DWORD)(i * 3);
            for (int k = 0; k < 16 * 16; k++) ((DWORD *)px)[k] = col;
        }
        ICONINFO ii = { FALSE, (DWORD)(i % 16), (DWORD)((i * 3) % 16), mask, color };
        list[i] = CreateIconIndirect(&ii);
        CHECK(list[i] != NULL);
        DeleteObject(color); DeleteObject(mask);
    }
    /* cycle through all 40 cursors (> 32 LRU cache slots) with NULL and shape interleaving */
    for (int r = 0; r < 3; r++) {
        for (int i = 0; i < 40; i++) {
            SetCursor(NULL);
            CHECK(GetCursor() == NULL);
            SetCursor(list[i]);
            CHECK(GetCursor() == list[i]);
            if ((i & 7) == 0) { SetCursor(arrow); CHECK(GetCursor() == arrow); }
        }
    }
    /* destroy half while inactive (cache invalidation) and recreate reusing handle slots */
    SetCursor(arrow);
    for (int i = 0; i < 20; i++) { CHECK(DestroyCursor(list[i])); list[i] = NULL; }
    for (int i = 0; i < 20; i++) {
        void *px = NULL;
        HBITMAP color = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &px, NULL, 0);
        HBITMAP mask = CreateBitmap(16, 16, 1, 1, and_bits);
        if (px) for (int k = 0; k < 16 * 16; k++) ((DWORD *)px)[k] = 0xFF804020u + (DWORD)i;
        ICONINFO ii = { FALSE, 4, 5, mask, color };
        list[i] = CreateIconIndirect(&ii);
        CHECK(list[i] != NULL);
        DeleteObject(color); DeleteObject(mask);
        SetCursor(list[i]);
        CHECK(GetCursor() == list[i]);
    }
    /* LR_COPYDELETEORG while active, then swap away and destroy cleanly */
    SetCursor(list[0]);
    HCURSOR moved = (HCURSOR)CopyImage(list[0], IMAGE_CURSOR, 0, 0, LR_COPYDELETEORG);
    CHECK(moved != NULL && moved != list[0]);
    list[0] = moved;
    SetCursor(list[1]);
    CHECK(GetCursor() == list[1]);
    SetCursor(orig ? orig : arrow);
    for (int i = 0; i < 40; i++) CHECK(DestroyCursor(list[i]));
}

/* Fuzz regressions (Topic 354): DrawIconEx negative/oversized dims, nested RIFF ACON rejection,
 * huge .ani rate jiffies without int overflow, extreme LookupIconIdFromDirectoryEx / hotspot scaling */
static void test_fuzz_regressions(void)
{
    /* 1. DrawIconEx rejects negative and GDI-overflowing dimensions cleanly, while allowing >1024px valid sizes */
    {
        BYTE and_b[32] = { 0 }, xor_b[32] = { 0 };
        HICON ic = CreateIcon(inst, 4, 4, 1, 1, and_b, xor_b);
        CHECK(ic != NULL);
        if (ic) {
            HDC dc = CreateCompatibleDC(NULL);
            HBITMAP bm = CreateCompatibleBitmap(dc, 16, 16);
            HGDIOBJ old = SelectObject(dc, bm);
            SetLastError(0);
            CHECK(!DrawIconEx(dc, 0, 0, ic, -4, 16, 0, NULL, DI_NORMAL) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!DrawIconEx(dc, 0, 0, ic, 16, -4, 0, NULL, DI_NORMAL) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!DrawIconEx(dc, 0, 0, ic, 65536, 65536, 0, NULL, DI_NORMAL) && GetLastError() == ERROR_INVALID_PARAMETER);
            SetLastError(0);
            CHECK(!DrawIconEx(dc, 0, 0, ic, 0x7FFFFFFF, 0x7FFFFFFF, 0, NULL, DI_NORMAL) && GetLastError() == ERROR_INVALID_PARAMETER);
            CHECK(DrawIconEx(dc, 0, 0, ic, 2048, 16, 0, NULL, DI_NORMAL));
            CHECK(DrawIconEx(dc, 0, 0, ic, 8, 8, 0, NULL, DI_NORMAL));
            SelectObject(dc, old);
            DeleteObject(bm);
            DeleteDC(dc);
            DestroyIcon(ic);
        }
    }

    /* 2. .ani with huge rate jiffies (0x7FFFFFFF) loads without signed int overflow in jiffies*1000/60 */
    {
        /* Minimal 2x2 32bpp DIB frame (AF_ICON=0) with rate = 0x7FFFFFFF */
        BYTE dib[40 + 16 + 8];
        memset(dib, 0, sizeof dib);
        *(DWORD *)(dib + 0) = 40;
        *(LONG *)(dib + 4) = 2;
        *(LONG *)(dib + 8) = 4;
        *(WORD *)(dib + 12) = 1;
        *(WORD *)(dib + 14) = 32;
        memset(dib + 40, 0xFF, 16);

        BYTE ani[256];
        DWORD p = 0;
        memcpy(ani + p, "RIFF\0\0\0\0ACON", 12); p += 12;
        /* anih: cbSize=36, frames=1, steps=1, ..., dispRate=0x7FFFFFFF, flags=0 */
        memcpy(ani + p, "anih", 4); *(DWORD *)(ani + p + 4) = 36; p += 8;
        memset(ani + p, 0, 36);
        *(DWORD *)(ani + p + 0) = 36;
        *(DWORD *)(ani + p + 4) = 1;
        *(DWORD *)(ani + p + 8) = 1;
        *(DWORD *)(ani + p + 28) = 0x7FFFFFFFu;
        *(DWORD *)(ani + p + 32) = 0;
        p += 36;
        /* rate chunk with huge jiffies */
        memcpy(ani + p, "rate", 4); *(DWORD *)(ani + p + 4) = 4; p += 8;
        *(DWORD *)(ani + p) = 0x7FFFFFFFu; p += 4;
        /* LIST fram -> icon */
        DWORD flen = 4 + 8 + sizeof dib;
        memcpy(ani + p, "LIST", 4); *(DWORD *)(ani + p + 4) = flen; p += 8;
        memcpy(ani + p, "fram", 4); p += 4;
        memcpy(ani + p, "icon", 4); *(DWORD *)(ani + p + 4) = sizeof dib; p += 8;
        memcpy(ani + p, dib, sizeof dib); p += sizeof dib;
        *(DWORD *)(ani + 4) = p - 8;

        HCURSOR cur = CreateIconFromResourceEx(ani, p, FALSE, 0x30000, 0, 0, 0);
        CHECK(cur != NULL);
        if (cur) {
            typedef HCURSOR (WINAPI *gcfi_t)(HCURSOR, DWORD, DWORD, DWORD *, DWORD *);
            gcfi_t gcfi = (gcfi_t)GetProcAddress(GetModuleHandleA("user32"), "GetCursorFrameInfo");
            if (gcfi) {
                DWORD rate = 0, steps = 0;
                CHECK(gcfi(cur, 0, 0, &rate, &steps) == cur && rate == 0 && steps == 1);   /* one frame: the cursor itself, rate 0 (Win11) */
            }
            DestroyCursor(cur);
        }

        /* 3. Nested RIFF ACON inside AF_ICON LIST fram must be rejected cleanly (no recursion) */
        BYTE outer[512];
        DWORD op = 0;
        memcpy(outer + op, "RIFF\0\0\0\0ACON", 12); op += 12;
        memcpy(outer + op, "anih", 4); *(DWORD *)(outer + op + 4) = 36; op += 8;
        memset(outer + op, 0, 36);
        *(DWORD *)(outer + op + 0) = 36;
        *(DWORD *)(outer + op + 4) = 1;
        *(DWORD *)(outer + op + 8) = 1;
        *(DWORD *)(outer + op + 28) = 10;
        *(DWORD *)(outer + op + 32) = 1; /* AF_ICON */
        op += 36;
        DWORD oflen = 4 + 8 + p + (p & 1);
        memcpy(outer + op, "LIST", 4); *(DWORD *)(outer + op + 4) = oflen; op += 8;
        memcpy(outer + op, "fram", 4); op += 4;
        memcpy(outer + op, "icon", 4); *(DWORD *)(outer + op + 4) = p; op += 8;
        memcpy(outer + op, ani, p); op += p;
        if (p & 1) outer[op++] = 0;
        *(DWORD *)(outer + 4) = op - 8;
        CHECK(CreateIconFromResourceEx(outer, op, FALSE, 0x30000, 0, 0, 0) == NULL);
    }

    /* 4. LookupIconIdFromDirectoryEx with extreme INT_MIN/large dimensions & CopyImage extreme hotspot scaling */
    {
        #pragma pack(push, 1)
        struct { WORD res, type, count; struct { BYTE w, h, col, r; WORD pl, bpp; DWORD bytes; WORD id; } e[2]; } d = {
            0, 1, 2, { { 16, 16, 0, 0, 1, 32, 100, 11 }, { 32, 32, 0, 0, 1, 32, 200, 22 } }
        };
        #pragma pack(pop)
        CHECK(LookupIconIdFromDirectoryEx((BYTE *)&d, TRUE, -2147483647 - 1, -2147483647 - 1, 0) == 11);
        CHECK(LookupIconIdFromDirectoryEx((BYTE *)&d, TRUE, 10000000, 10000000, 0) == 22);

        /* M1: RT_GROUP_ICON 256x256 (0x0) and exact non-halved heights (bug: sizeof(grpiconentry) == sizeof(grpcursorentry)) */
        #pragma pack(push, 1)
        struct { WORD res, type, count; struct { BYTE w, h, col, r; WORD pl, bpp; DWORD bytes; WORD id; } e[3]; } d256 = {
            0, 1, 3, {
                { 48, 48, 0, 0, 1, 32, 4096, 101 },
                { 0,  0,  0, 0, 1, 32, 8192, 102 },   /* 256x256 PNG icon */
                { 32, 64, 0, 0, 1, 32, 2048, 103 },   /* non-square 32x64 icon */
            }
        };
        #pragma pack(pop)
        CHECK(LookupIconIdFromDirectoryEx((BYTE *)&d256, TRUE, 256, 256, 0) == 102);
        CHECK(LookupIconIdFromDirectoryEx((BYTE *)&d256, TRUE, 48, 48, 0) == 101);
        CHECK(LookupIconIdFromDirectoryEx((BYTE *)&d256, TRUE, 32, 64, 0) == 103);

        BYTE and_b[32] = { 0 }, xor_b[32] = { 0 };
        HCURSOR c = CreateCursor(inst, 0x10000000, 0x10000000, 8, 8, and_b, xor_b);
        CHECK(c != NULL);
        if (c) {
            HCURSOR scaled = (HCURSOR)CopyImage(c, IMAGE_CURSOR, 16, 16, 0);
            CHECK(scaled != NULL);
            if (scaled) {
                ICONINFO ii = { 0 };
                CHECK(GetIconInfo(scaled, &ii) && ii.xHotspot == 0x20000000u && ii.yHotspot == 0x20000000u);
                if (ii.hbmMask) DeleteObject(ii.hbmMask);
                if (ii.hbmColor) DeleteObject(ii.hbmColor);
                DestroyCursor(scaled);
            }
            DestroyCursor(c);
        }
        /* L3: extreme INT_MAX hotspot clamps cleanly instead of wrapping modulo 2^32 */
        HCURSOR cmax = CreateCursor(inst, 0x7FFFFFFF, -0x7FFFFFFF - 1, 8, 8, and_b, xor_b);
        CHECK(cmax != NULL);
        if (cmax) {
            HCURSOR scaled = (HCURSOR)CopyImage(cmax, IMAGE_CURSOR, 16, 16, 0);
            CHECK(scaled != NULL);
            if (scaled) {
                ICONINFO ii = { 0 };
                CHECK(GetIconInfo(scaled, &ii) && ii.xHotspot == 0x7FFFFFFFu && ii.yHotspot == 0x80000000u);
                if (ii.hbmMask) DeleteObject(ii.hbmMask);
                if (ii.hbmColor) DeleteObject(ii.hbmColor);
                DestroyCursor(scaled);
            }
            DestroyCursor(cmax);
        }
    }
}
int main(void)
{
    inst = GetModuleHandleA(NULL);
    test_lookup();
    test_from_resource();
    HICON c = test_indirect();
    test_create_cursor_icon();
    test_copy_destroy(c);
    test_draw();
    test_load();
    test_corrupt_files();
    test_bits_at_page_end();
    test_sdl3_and_reuse();
    test_alphabitfields();
    test_ani_and_dib_variants();
    test_cursor_cache_swaps();
    test_fuzz_regressions();
    if (!fails) printf("CURSORICON OK\n");
    return fails;
}
