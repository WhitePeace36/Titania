/*
 * sweep144_oracle.c - suite "q1440gdi2": bad pointers, overlapping memory and mappings in GDI (questions 131, 136, 113).
 *   overlap    the five calls that copy rows, source and destination in the same memory
 *   ptr        one bad pointer at a time (null, noaccess, tail: good up to a page end, readonly)
 *   misc       stock object 21, ETO flags with a bad rectangle, FrameRect in mapping modes, line counts whose size overflows
 *   section    CreateDIBSection on reserved pages; protections of sections and of DIB bits
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <usp10.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "usp10.lib")
#endif

typedef struct { BITMAPINFOHEADER h; DWORD c[256]; } Bmi;
static void bmi(Bmi *b, int w, int h, int bpp) { int i; memset(b, 0, sizeof *b); b->h.biSize = sizeof b->h; b->h.biWidth = w; b->h.biHeight = h; b->h.biPlanes = 1; b->h.biBitCount = (WORD)bpp; for (i = 0; i < 256; i++) b->c[i] = (DWORD)i * 0x010101; }

/* ==== overlap ==== */
enum { OW = 64, OH = 8 };
static DWORD o_before[OW * OH * 2 + 64], o_want[OW * OH * 2 + 64], o_fwd[OW * OH * 2 + 64];
static const char *shape(const DWORD *now, int n)
{
    int i, same = 1, asmove = 1, fwd = 1;
    for (i = 0; i < n; i++) { if (now[i] != o_before[i]) same = 0; if (now[i] != o_want[i]) asmove = 0; if (now[i] != o_fwd[i]) fwd = 0; }
    return asmove ? "as_with_a_copy_of_the_source" : same ? "unchanged" : fwd ? "smeared_forward" : "other";
}
static void grp_overlap(int arg)
{
    static const char *const n[] = { "SetDIBitsToDevice", "StretchDIBits", "StretchDIBits.half_size", "SetDIBits", "GetDIBits", "SetBitmapBits", "GetBitmapBits", "BitBlt_of_the_dc_to_itself" };
    static const int sh[] = { 1, 4, 16, -1, -4, -16, 64, -64 };
    int k, s, i, y;
    (void)arg;
    for (k = 0; k < 8; k++) for (s = 0; s < 8; s++) {
        Bmi b;
        DWORD *p = NULL;
        HBITMAP bm;
        HDC dc;
        int d = sh[s], cnt = OW * OH, wrong = 0, rows = abs(d) == 64;
        LONGLONG r;
        if (!CASE("%s.32bpp.shift_%s%d_%s", n[k], d < 0 ? "minus_" : "", rows ? 1 : abs(d), rows ? "row" : "pixels")) continue;
        bmi(&b, OW, -OH * 2, 32);
        dc = CreateCompatibleDC(NULL);
        bm = CreateDIBSection(dc, (BITMAPINFO *)&b, DIB_RGB_COLORS, (void **)&p, NULL, 0);
        if (!bm) { SKIPROW("section"); continue; }
        for (i = 0; i < OW * OH * 2; i++) p[i] = (DWORD)i * 7 + 1;
        GdiFlush();
        memcpy(o_before, p, OW * OH * 8); memcpy(o_want, p, OW * OH * 8); memcpy(o_fwd, p, OW * OH * 8);
        if (k < 3 || k == 7) {      /* the picture itself, moved by d pixels to the right (or a row down) */
            int dx = rows ? 0 : d, dy = rows ? d / 64 : 0, w = k == 2 ? OW / 2 : OW;
            SelectObject(dc, bm);
            for (y = 0; y < OH * 2; y++) for (i = 0; i < w; i++) {
                int x2 = i + dx, y2 = y + dy;
                if (x2 < 0 || x2 >= OW || y2 < 0 || y2 >= OH * 2) continue;
                if (k == 2) continue;
                o_want[y2 * OW + x2] = o_before[y * OW + i];
                o_fwd[y2 * OW + x2] = o_fwd[y * OW + i];
            }
            cnt = OW * OH * 2;
            if (k == 0) CALL(SetDIBitsToDevice(dc, dx, dy, OW, OH * 2, 0, 0, 0, OH * 2, p, (BITMAPINFO *)&b, DIB_RGB_COLORS));
            else if (k == 1) CALL(StretchDIBits(dc, dx, dy, OW, OH * 2, 0, 0, OW, OH * 2, p, (BITMAPINFO *)&b, DIB_RGB_COLORS, SRCCOPY));
            else if (k == 2) CALL(StretchDIBits(dc, dx, dy, OW / 2, OH, 0, 0, OW, OH * 2, p, (BITMAPINFO *)&b, DIB_RGB_COLORS, SRCCOPY));
            else CALL(BitBlt(dc, dx, dy, OW, OH * 2, dc, 0, 0, SRCCOPY));
        } else {                    /* a memory copy: rows 0 to 7 of a bitmap over its own bits, the buffer lies d pixels away */
            static DWORD tmp[OW * 16 + 64];
            Bmi c;
            HBITMAP b2;
            DWORD *q = NULL;
            int base = 0;
            bmi(&c, OW, -16, 32);       /* a top-down section of 16 rows; the call moves 4 of them */
            b2 = CreateDIBSection(dc, (BITMAPINFO *)&c, DIB_RGB_COLORS, (void **)&q, NULL, 0);
            if (abs(d) == 64 || !b2 || (k == 5 && d < 0) || (k == 6 && d < 0)) { SKIPROW("not_for_this_call"); DeleteObject(bm); DeleteObject(b2); DeleteDC(dc); continue; }
            cnt = OW * 16;
            if (k == 3) {               /* where does the call write? then with a copy of the source, then with the overlap */
                memset(tmp, 0xFF, sizeof tmp); memset(q, 0, (size_t)cnt * 4);
                SetDIBits(dc, b2, 4, 4, tmp, (BITMAPINFO *)&c, DIB_RGB_COLORS); GdiFlush();
                while (base < cnt - 256 && !q[base]) base++;
            } else if (k == 4) {        /* which rows does it read? */
                for (i = 0; i < cnt; i++) q[i] = (DWORD)i;
                GetDIBits(dc, b2, 4, 4, tmp, (BITMAPINFO *)&c, DIB_RGB_COLORS); base = (int)(tmp[0] & 0xFFFF) % (cnt - 255);
            }
            for (i = 0; i < cnt; i++) q[i] = (DWORD)i * 7 + 1;
            memcpy(o_before, q, (size_t)cnt * 4);
            if (k == 3 || k == 5) {
                memcpy(tmp, q + base + d, 1024);
                if (k == 3) SetDIBits(dc, b2, 4, 4, tmp, (BITMAPINFO *)&c, DIB_RGB_COLORS); else SetBitmapBits(b2, 1024, tmp);
                GdiFlush(); memcpy(o_want, q, (size_t)cnt * 4); memcpy(q, o_before, (size_t)cnt * 4); memcpy(o_fwd, o_before, (size_t)cnt * 4);
                for (i = 0; i < 256; i++) o_fwd[base + i] = o_fwd[base + d + i];
                if (k == 3) CALL(SetDIBits(dc, b2, 4, 4, q + base + d, (BITMAPINFO *)&c, DIB_RGB_COLORS)); else CALL(SetBitmapBits(b2, 1024, q + d));
            } else {
                if (k == 4) GetDIBits(dc, b2, 4, 4, tmp, (BITMAPINFO *)&c, DIB_RGB_COLORS); else GetBitmapBits(b2, 1024, tmp);
                memcpy(o_want, o_before, (size_t)cnt * 4); memcpy(o_want + base + d, tmp, 1024); memcpy(o_fwd, o_before, (size_t)cnt * 4);
                for (i = 0; i < 256; i++) o_fwd[base + d + i] = o_fwd[base + i];
                if (k == 4) CALL(GetDIBits(dc, b2, 4, 4, q + base + d, (BITMAPINFO *)&c, DIB_RGB_COLORS)); else CALL(GetBitmapBits(b2, 1024, q + d));
            }
            GdiFlush();
            r = g_ret;
            for (i = 0; i < cnt; i++) wrong += q[i] != o_want[i];
            g_ret = r;
            ROW("%s different_pixels=%d first_row=%d", shape(q, cnt), wrong, base / 64);
            DeleteObject(b2); DeleteObject(bm); DeleteDC(dc);
            continue;
        }
        GdiFlush();
        for (i = 0; i < cnt; i++) wrong += p[i] != o_want[i];
        if (k == 2) { unsigned h = 0; for (i = 0; i < cnt; i++) h = h * 31 + p[i]; ROW("hash=%08X changed_pixels=%d", h, wrong); }
        else ROW("%s different_pixels=%d", shape(p, cnt), wrong);
        DeleteDC(dc); DeleteObject(bm);
    }
}

/* ==== ptr ==== */
enum { B_NULL, B_NOACCESS, B_TAIL, B_READONLY, BADS };
static const char *const bn[] = { "null", "noaccess", "tail", "readonly" };
static BYTE *bad(int k, const void *good, size_t n, size_t keep)       /* tail: only the first keep bytes are readable */
{
    BYTE *na = NULL, *p;
    DWORD old;
    if (k == B_NULL) return NULL;
    p = guarded(0x4000, 0x4000, &na);
    if (k == B_NOACCESS) return na;
    if (k == B_TAIL) { if (good) memcpy(na - keep, good, keep); return na - keep; }
    if (good) memcpy(p, good, n);
    VirtualProtect(p, 0x4000, PAGE_READONLY, &old);
    return p;
}
static int count(HDC dc, int w, int h, COLORREF not) { int x, y, n = 0; for (y = 0; y < h; y++) for (x = 0; x < w; x++) n += GetPixel(dc, x, y) != not; return n; }
static void grp_ptr(int arg)
{
    int k;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(32, 32, 1, 32, NULL);
    Bmi b;
    static DWORD bits[32 * 32];
    HWND w = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    (void)arg;
    SelectObject(dc, bm);
    memset(bits, 0xFF, sizeof bits);
    for (k = 0; k < BADS; k++) {
        bmi(&b, 8, 8, 32);
        if (CASE("CreateDIBPatternBrushPt.packed_dib.%s", bn[k])) {
            static BYTE pk[40 + 256]; void *p; memcpy(pk, &b.h, 40); memset(pk + 40, 0x77, 256);
            p = bad(k, pk, sizeof pk, 40 + 100);
            PCALL(CreateDIBPatternBrushPt(p, DIB_RGB_COLORS));
            { HBRUSH br = g_exc ? NULL : (HBRUSH)(ULONG_PTR)g_ret; HGDIOBJ o; int drew = -1; LOGBRUSH lb; memset(&lb, 0, sizeof lb); if (br) { DWORD e = g_err; GetObjectW(br, sizeof lb, &lb); PatBlt(dc, 0, 0, 32, 32, WHITENESS); o = SelectObject(dc, br); PatBlt(dc, 0, 0, 16, 16, PATCOPY); SelectObject(dc, o); drew = count(dc, 32, 32, 0xFFFFFF); DeleteObject(br); g_err = e; g_ret = 1; } ROW("brush_draws_pixels=%d style=%u", drew, lb.lbStyle); }
        }
        if (CASE("CreateDIBPatternBrushPt.header.%s", bn[k])) { void *p = bad(k, &b, 40 + 256, 20); PCALL(CreateDIBPatternBrushPt(p, DIB_RGB_COLORS)); if (g_ret) { DeleteObject((HBRUSH)(ULONG_PTR)g_ret); g_ret = 1; } ROW(NULL); }
        if (CASE("CreateDIBSection.header.%s", bn[k])) { void *p = bad(k, &b, sizeof b, 20); void *o = (void *)1; HBITMAP h; PCALL(CreateDIBSection(dc, (BITMAPINFO *)p, DIB_RGB_COLORS, &o, NULL, 0)); h = (HBITMAP)(ULONG_PTR)g_ret; if (h) { DWORD e = g_err; DeleteObject(h); g_ret = 1; g_err = e; } ROW("bits_pointer=%s", o == (void *)1 ? "untouched" : o ? "set" : "null"); }
        if (CASE("CreateDIBSection.bits_out.%s", bn[k])) { void *p = bad(k, NULL, 0, 2); HBITMAP h; PCALL(CreateDIBSection(dc, (BITMAPINFO *)&b, DIB_RGB_COLORS, (void **)p, NULL, 0)); h = (HBITMAP)(ULONG_PTR)g_ret; if (h) { DWORD e = g_err; DeleteObject(h); g_ret = 1; g_err = e; } ROW(NULL); }
        if (CASE("SetDIBits.bits.%s", bn[k])) { void *p; HBITMAP t = CreateBitmap(8, 8, 1, 32, NULL); static DWORD z[64], q[64]; int i, n = 0; SetBitmapBits(t, 256, z); p = bad(k, bits, 256, 112); CALL(SetDIBits(dc, t, 0, 8, p, (BITMAPINFO *)&b, DIB_RGB_COLORS)); GetBitmapBits(t, 256, q); for (i = 0; i < 64; i++) n += q[i] != 0; ROW("pixels_changed=%d", n); DeleteObject(t); }
        if (CASE("SetDIBitsToDevice.bits.%s", bn[k])) { void *p = bad(k, bits, 256, 112); PatBlt(dc, 0, 0, 32, 32, BLACKNESS); CALL(SetDIBitsToDevice(dc, 0, 0, 8, 8, 0, 0, 0, 8, p, (BITMAPINFO *)&b, DIB_RGB_COLORS)); ROW("pixels_changed=%d", count(dc, 32, 32, 0)); }
        if (CASE("StretchDIBits.bits.%s", bn[k])) { void *p = bad(k, bits, 256, 112); PatBlt(dc, 0, 0, 32, 32, BLACKNESS); CALL(StretchDIBits(dc, 0, 0, 16, 16, 0, 0, 8, 8, p, (BITMAPINFO *)&b, DIB_RGB_COLORS, SRCCOPY)); ROW("pixels_changed=%d", count(dc, 32, 32, 0)); }
        if (CASE("CreateDIBitmap.bits.%s", bn[k])) { void *p = bad(k, bits, 256, 112); HBITMAP h; PCALL(CreateDIBitmap(dc, &b.h, CBM_INIT, p, (BITMAPINFO *)&b, DIB_RGB_COLORS)); h = (HBITMAP)(ULONG_PTR)g_ret; { int i, n = -1; static DWORD q[64]; DWORD e = g_err; if (h) { n = 0; GetBitmapBits(h, 256, q); for (i = 0; i < 64; i++) n += q[i] == 0xFFFFFFFF; DeleteObject(h); g_ret = 1; g_err = e; } ROW("white_pixels=%d", n); } }
        if (CASE("CreateBitmap.bits.%s", bn[k])) { void *p = bad(k, bits, 256, 112); HBITMAP h; PCALL(CreateBitmap(8, 8, 1, 32, p)); h = (HBITMAP)(ULONG_PTR)g_ret; if (h) { DWORD e = g_err; DeleteObject(h); g_ret = 1; g_err = e; } ROW(NULL); }
        if (CASE("GetDIBits.header_to_fill.%s", bn[k])) { BITMAPINFOHEADER z; void *p; memset(&z, 0, sizeof z); z.biSize = sizeof z; p = bad(k, &z, sizeof z, 20); CALL(GetDIBits(dc, bm, 0, 0, NULL, (BITMAPINFO *)p, DIB_RGB_COLORS)); ROW(NULL); }
        if (CASE("GetDIBits.header_and_bits.%s", bn[k])) { void *p; bmi(&b, 32, 32, 32); p = bad(k, &b, sizeof b, 20); CALL(GetDIBits(dc, bm, 0, 32, bits, (BITMAPINFO *)p, DIB_RGB_COLORS)); ROW(NULL); memset(bits, 0xFF, sizeof bits); }
        bmi(&b, 8, 8, 32);
        if (CASE("DrawTextA.string.%s", bn[k])) { RECT r = { 0, 0, 30, 30 }; void *p = bad(k, "abcdef", 7, 3); CALL(DrawTextA(dc, p, 6, &r, 0)); ROW(NULL); }
        if (CASE("DrawTextA.string.counted_by_zero.%s", bn[k])) { RECT r = { 0, 0, 30, 30 }; void *p = bad(k, "abcdef", 7, 3); CALL(DrawTextA(dc, p, -1, &r, 0)); ROW(NULL); }
        if (CASE("DrawTextA.rect.%s", bn[k])) { RECT r = { 0, 0, 30, 30 }; void *p = bad(k, &r, sizeof r, 8); CALL(DrawTextA(dc, "abc", 3, p, 0)); ROW(NULL); }
        if (CASE("DrawTextW.CALCRECT.rect.%s", bn[k])) { RECT r = { 0, 0, 30, 30 }; void *p = bad(k, &r, sizeof r, 8); CALL(DrawTextW(dc, L"abc", 3, p, DT_CALCRECT)); ROW(NULL); }
        if (CASE("DrawTextA.CALCRECT.rect.%s", bn[k])) { RECT r = { 0, 0, 30, 30 }; void *p = bad(k, &r, sizeof r, 8); CALL(DrawTextA(dc, "abc", 3, p, DT_CALCRECT)); ROW(NULL); }
        if (CASE("DrawTextExW.params.%s", bn[k])) { RECT r = { 0, 0, 30, 30 }; DRAWTEXTPARAMS d; WCHAR t[] = L"abc"; void *p; memset(&d, 0, sizeof d); d.cbSize = sizeof d; p = bad(k, &d, sizeof d, 8); CALL(DrawTextExW(dc, t, 3, &r, 0, p)); ROW(NULL); }
        if (CASE("BeginPaint.%s", bn[k])) { PAINTSTRUCT z; void *p = bad(k, NULL, 0, 8); InvalidateRect(w, NULL, TRUE); PCALL(BeginPaint(w, p)); { DWORD e = g_err, x = g_exc; int got = g_ret != 0; RECT u; BOOL left = GetUpdateRect(w, &u, FALSE); if (BeginPaint(w, &z)) EndPaint(w, &z); g_ret = got; g_err = e; g_exc = x; ROW("update_region_left=%d", left); } }
        if (CASE("EndPaint.%s", bn[k])) { PAINTSTRUCT z; void *p; InvalidateRect(w, NULL, TRUE); BeginPaint(w, &z); p = bad(k, &z, sizeof z, 4); CALL(EndPaint(w, p)); { LONGLONG a = g_ret; DWORD e = g_err, x = g_exc; EndPaint(w, &z); g_ret = a; g_err = e; g_exc = x; } ROW(NULL); }
        if (CASE("ScriptGetGlyphABCWidth.cache.%s", bn[k])) { ABC a; SCRIPT_CACHE c = NULL; void *p = bad(k, &c, sizeof c, 2); CALL((LONG)ScriptGetGlyphABCWidth(dc, p, 5, &a)); ROWST(NULL); }
        if (CASE("ScriptGetGlyphABCWidth.abc.%s", bn[k])) { SCRIPT_CACHE c = NULL; void *p = bad(k, NULL, 0, 4); CALL((LONG)ScriptGetGlyphABCWidth(dc, &c, 5, p)); ROWST(NULL); }
        if (CASE("ScriptGetFontProperties.%s", bn[k])) { SCRIPT_CACHE c = NULL; SCRIPT_FONTPROPERTIES f; void *p; memset(&f, 0, sizeof f); f.cBytes = sizeof f; p = bad(k, &f, sizeof f, 6); CALL((LONG)ScriptGetFontProperties(dc, &c, p)); ROWST(NULL); }
        if (CASE("ScriptItemize.string.%s", bn[k])) { SCRIPT_ITEM it[8]; int n = 0; void *p = bad(k, L"abcdef", 14, 6); CALL((LONG)ScriptItemize(p, 6, 7, NULL, NULL, it, &n)); ROWST("items=%d", n); }
        if (CASE("ScriptGetCMap.glyphs.%s", bn[k])) { SCRIPT_CACHE c = NULL; void *p = bad(k, NULL, 0, 2); CALL((LONG)ScriptGetCMap(dc, &c, L"abc", 3, 0, p)); ROWST(NULL); }
    }
    DestroyWindow(w); DeleteDC(dc); DeleteObject(bm);
}

/* ==== misc ==== */
static void grp_misc(int arg)
{
    static const struct { const char *n; int m; } mm[] = { { "MM_TEXT", MM_TEXT }, { "MM_LOMETRIC", MM_LOMETRIC }, { "MM_HIENGLISH", MM_HIENGLISH }, { "ANISOTROPIC_2x2", MM_ANISOTROPIC }, { "ANISOTROPIC_y_up", MM_ISOTROPIC } };
    static const DWORD ln[] = { 7, 8, 9, 0x4000, 0x10000, 0x3FFFFFFF, 0x40000000, 0x40000001, 0x7FFFFFFF, 0x80000000 };
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(64, 64, 1, 32, NULL);
    int i, k;
    (void)arg;
    SelectObject(dc, bm);
    for (i = 18; i < 23; i++) if (CASE("GetStockObject.%d", i)) { HGDIOBJ o; PCALL(GetStockObject(i)); o = (HGDIOBJ)(ULONG_PTR)g_ret; g_ret = o != NULL; ROW("GetObjectType=%lu GetObjectW_size=%d", GetObjectType(o), GetObjectW(o, 0, NULL)); }
    for (i = 0; i < 4; i++) for (k = 0; k < BADS; k++) {
        static const UINT fl[] = { ETO_OPAQUE, ETO_CLIPPED, ETO_OPAQUE | ETO_CLIPPED, 0 };
        static const char *const fn[] = { "OPAQUE", "CLIPPED", "OPAQUE_CLIPPED", "none" };
        if (CASE("ExtTextOutW.rect.%s.%s", fn[i], bn[k])) { RECT r = { 0, 0, 40, 40 }; void *p = bad(k, &r, sizeof r, 8); PatBlt(dc, 0, 0, 64, 64, BLACKNESS); SetBkColor(dc, 0xFFFFFF); CALL(ExtTextOutW(dc, 0, 0, fl[i], p, L"HHH", 3, NULL)); ROW("drew=%d", count(dc, 64, 64, 0) != 0); }
        if (CASE("ExtTextOutA.rect.%s.%s", fn[i], bn[k])) { RECT r = { 0, 0, 40, 40 }; void *p = bad(k, &r, sizeof r, 8); PatBlt(dc, 0, 0, 64, 64, BLACKNESS); SetBkColor(dc, 0xFFFFFF); CALL(ExtTextOutA(dc, 0, 0, fl[i], p, "HHH", 3, NULL)); ROW("drew=%d", count(dc, 64, 64, 0) != 0); }
    }
    for (i = 0; i < 5; i++) for (k = 0; k < 2; k++) {
        RECT r, bx = { 64, 64, 0, 0 };
        int x, y;
        if (!CASE("FrameRect.%s.%s", mm[i].n, k ? "upside_down" : "normal")) continue;
        PatBlt(dc, 0, 0, 64, 64, BLACKNESS);
        SaveDC(dc);
        SetMapMode(dc, mm[i].m == MM_ISOTROPIC ? MM_ANISOTROPIC : mm[i].m);
        if (i == 3) { SetWindowExtEx(dc, 1, 1, NULL); SetViewportExtEx(dc, 2, 2, NULL); }
        if (i == 4) { SetWindowExtEx(dc, 1, 1, NULL); SetViewportExtEx(dc, 1, -1, NULL); }
        SetViewportOrgEx(dc, 32, 32, NULL);
        { POINT q[2] = { { 10, 10 }, { 26, 22 } }; DPtoLP(dc, q, 2); r.left = q[0].x; r.right = q[1].x; r.top = k ? max(q[0].y, q[1].y) : min(q[0].y, q[1].y); r.bottom = k ? min(q[0].y, q[1].y) : max(q[0].y, q[1].y); }
        CALL(FrameRect(dc, &r, GetStockObject(WHITE_BRUSH)));
        RestoreDC(dc, -1);
        for (y = 0; y < 64; y++) for (x = 0; x < 64; x++) if (GetPixel(dc, x, y)) { if (x < bx.left) bx.left = x; if (y < bx.top) bx.top = y; if (x > bx.right) bx.right = x; if (y > bx.bottom) bx.bottom = y; }
        ROW("pixels=%d box=%ld,%ld,%ld,%ld", count(dc, 64, 64, 0), bx.left, bx.top, bx.right, bx.bottom);
    }
    for (i = 0; i < 10; i++) for (k = 0; k < 4; k++) {
        static const char *const fn[] = { "SetDIBits", "SetDIBitsToDevice", "GetDIBits", "StretchDIBits_height" };
        Bmi b;
        BYTE *na, *p;
        HBITMAP t;
        if (!CASE("lines.%s.%lX", fn[k], ln[i])) continue;
        p = guarded(0x10000, 0x1000, &na);
        t = CreateBitmap(1, 8, 1, 32, NULL);
        bmi(&b, 1, k == 3 ? (LONG)ln[i] : 0x7FFFFFF0, 32);
        if (k != 3) b.h.biHeight = 8;
        if (k == 0) CALL(SetDIBits(dc, t, 0, ln[i], p, (BITMAPINFO *)&b, DIB_RGB_COLORS));
        if (k == 1) CALL(SetDIBitsToDevice(dc, 0, 0, 1, 8, 0, 0, 0, ln[i], p, (BITMAPINFO *)&b, DIB_RGB_COLORS));
        if (k == 2) CALL(GetDIBits(dc, t, 0, ln[i], p, (BITMAPINFO *)&b, DIB_RGB_COLORS));
        if (k == 3) CALL(StretchDIBits(dc, 0, 0, 1, 8, 0, 0, 1, 8, p, (BITMAPINFO *)&b, DIB_RGB_COLORS, SRCCOPY));
        ROW(NULL);
        DeleteObject(t); VirtualFree(p, 0, MEM_RELEASE);
    }
    for (k = 0; k < 3; k++) if (CASE("GetCharacterPlacementW.nGlyphs_0.%s", k == 0 ? "no_arrays" : k == 1 ? "lpGlyphs_set" : "lpDx_set")) {
        GCP_RESULTSW g; WCHAR gl[8]; int dx[8];
        memset(&g, 0, sizeof g); g.lStructSize = sizeof g; gl[0] = 0x5555; dx[0] = 0x5555; if (k == 1) g.lpGlyphs = gl; if (k == 2) g.lpDx = dx;
        CALL(GetCharacterPlacementW(dc, L"abc", 3, 0, &g, 0));
        g_ret = g_ret != 0;
        ROW("nGlyphs=%u nMaxFit=%d glyphs_written=%d dx_written=%d", g.nGlyphs, g.nMaxFit, gl[0] != 0x5555, dx[0] != 0x5555);
    }
}

/* ==== section ==== */
static NTS prot(void *p, SIZE_T n, ULONG v, ULONG *old)
{
    PF(NTS, (NTAPI *f))(HANDLE, void **, SIZE_T *, ULONG, ULONG *) = GET(g_nt, "NtProtectVirtualMemory");
    return f(GetCurrentProcess(), &p, &n, v, old);
}
static void grp_section(int arg)
{
    static const char *const cm[] = { "nothing_committed", "first_page_committed", "all_committed" };
    HDC dc = CreateCompatibleDC(NULL);
    Bmi b;
    int k, i;
    (void)arg;
    bmi(&b, 64, 64, 32);        /* 16 KiB */
    for (k = 0; k < 3; k++) {
        HANDLE m;
        void *v, *bits = NULL;
        HBITMAP h;
        LONGLONG r;
        DWORD e, x;
        char st[80] = "-";
        if (!CASE("CreateDIBSection.SEC_RESERVE.%s", cm[k])) continue;
        m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | SEC_RESERVE, 0, 0x10000, NULL);
        v = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
        if (k) VirtualAlloc(v, k == 1 ? 0x1000 : 0x10000, MEM_COMMIT, PAGE_READWRITE);
        PCALL(CreateDIBSection(dc, (BITMAPINFO *)&b, DIB_RGB_COLORS, &bits, m, 0));
        h = (HBITMAP)(ULONG_PTR)g_ret; r = g_ret != 0; e = g_err; x = g_exc;
        if (h && bits) {
            MEMORY_BASIC_INFORMATION mi;
            HGDIOBJ o = SelectObject(dc, h);
            BOOL s;
            VirtualQuery((BYTE *)bits + 0x3000, &mi, sizeof mi);
            CALL(PatBlt(dc, 0, 0, 64, 64, WHITENESS)); GdiFlush(); s = (BOOL)g_ret;
            snprintf(st, sizeof st, "last_page_state=%lX PatBlt=%d exception=%lX pixel=%lX", mi.State, s, g_exc, GetPixel(dc, 5, 60));
            SelectObject(dc, o);
        }
        g_ret = r; g_err = e; g_exc = x;
        ROW("bits=%d %s", bits != NULL, st);
        DeleteObject(h); UnmapViewOfFile(v); CloseHandle(m);
    }
    for (k = 0; k < 4; k++) {
        static const DWORD pv[] = { PAGE_WRITECOPY, PAGE_EXECUTE_WRITECOPY, PAGE_READWRITE | PAGE_WRITECOMBINE, PAGE_READWRITE | PAGE_NOCACHE };
        static const char *const pn[] = { "WRITECOPY", "EXECUTE_WRITECOPY", "READWRITE_WRITECOMBINE", "READWRITE_NOCACHE" };
        if (CASE("VirtualAlloc.free_memory.%s", pn[k])) { MEMORY_BASIC_INFORMATION mi; void *p; memset(&mi, 0, sizeof mi); PCALL(VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, pv[k])); p = (void *)(ULONG_PTR)g_ret; if (p) VirtualQuery(p, &mi, sizeof mi); g_ret = p != NULL; ROW("protect=%lX", mi.Protect); if (p) VirtualFree(p, 0, MEM_RELEASE); }
        for (i = 0; i < 3; i++) {
            static const DWORD sf[] = { SEC_COMMIT, SEC_COMMIT | SEC_NOCACHE, SEC_COMMIT | SEC_WRITECOMBINE };
            static const char *const sn[] = { "SEC_COMMIT", "SEC_NOCACHE", "SEC_WRITECOMBINE" };
            HANDLE m;
            void *v;
            ULONG old = 0xDEADBEEF;
            MEMORY_BASIC_INFORMATION mi;
            if (!CASE("NtProtectVirtualMemory.view_of_%s.%s", sn[i], pn[k])) continue;
            m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE | sf[i], 0, 0x10000, NULL);
            v = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, 0) : NULL;
            if (!v) { SKIPROW("no_view"); continue; }
            CALL(prot(v, 0x1000, pv[k], &old));
            VirtualQuery(v, &mi, sizeof mi);
            ROWST("old=%lX protect_now=%lX second_page=%lX", old, mi.Protect, (VirtualQuery((BYTE *)v + 0x1000, &mi, sizeof mi), mi.Protect));
            UnmapViewOfFile(v); CloseHandle(m);
        }
    }
    for (k = 0; k < 4; k++) {
        static const DWORD pv[] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS, PAGE_EXECUTE_READWRITE };
        PF(NTS, (NTAPI *cs))(HANDLE *, ACCESS_MASK, void *, LARGE_INTEGER *, ULONG, ULONG, HANDLE) = GET(g_nt, "NtCreateSection");
        PF(NTS, (NTAPI *mv))(HANDLE, HANDLE, void **, ULONG_PTR, SIZE_T, LARGE_INTEGER *, SIZE_T *, ULONG, ULONG, ULONG) = GET(g_nt, "NtMapViewOfSection");
        HANDLE s = NULL;
        LARGE_INTEGER z;
        void *v = NULL;
        SIZE_T n = 0;
        ULONG old = 0xDEADBEEF, w;
        NTS a, c;
        if (!CASE("NtProtectVirtualMemory.SEC_NO_CHANGE.%lX", pv[k])) continue;
        z.QuadPart = 0x10000;
        a = cs(&s, SECTION_ALL_ACCESS, NULL, &z, PAGE_READWRITE, SEC_COMMIT | 0x400000 /* SEC_NO_CHANGE */, NULL);
        c = a ? a : mv(s, GetCurrentProcess(), &v, 0, 0, NULL, &n, 1, 0x400000, PAGE_READWRITE);
        if (c || !v) { g_exc = 0; g_ret = a; ROWST("NtCreateSection; NtMapViewOfSection=%08lX", c); continue; }
        CALL(prot(v, 0x1000, pv[k], &old)); w = old;
        ROWST("old=%lX", w);
    }
    for (k = 0; k < 4; k++) {
        static const DWORD pv[] = { PAGE_READWRITE, PAGE_READONLY, PAGE_NOACCESS, PAGE_EXECUTE_READ };
        void *bits = NULL, *r;
        HBITMAP h;
        MEMORY_BASIC_INFORMATION mi;
        if (!CASE("VirtualAlloc.MEM_COMMIT_on_DIB_bits.%lX", pv[k])) continue;
        h = CreateDIBSection(dc, (BITMAPINFO *)&b, DIB_RGB_COLORS, &bits, NULL, 0);
        PCALL(VirtualAlloc(bits, 0x1000, MEM_COMMIT, pv[k])); r = (void *)(ULONG_PTR)g_ret; g_ret = r != NULL;
        VirtualQuery(bits, &mi, sizeof mi);
        ROW("protect_afterwards=%lX", mi.Protect);
        DeleteObject(h);
    }
    if (CASE("VirtualAlloc.MEM_RESET_on_DIB_bits")) { void *bits = NULL; HBITMAP h = CreateDIBSection(dc, (BITMAPINFO *)&b, DIB_RGB_COLORS, &bits, NULL, 0); PCALL(VirtualAlloc(bits, 0x1000, MEM_RESET, PAGE_READWRITE)); g_ret = g_ret != 0; ROW(NULL); DeleteObject(h); }
}

static const Group groups[] = {
    { "gdi2_env", grp_env, 0, 0, 5000 },
    { "overlap", grp_overlap, 0, 0, 15000 },
    { "ptr", grp_ptr, 0, 0, 20000 },
    { "misc", grp_misc, 0, 0, 20000 },
    { "section", grp_section, 0, 0, 10000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440gdi2"); }
