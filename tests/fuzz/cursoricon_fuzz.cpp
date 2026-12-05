/*
 * libFuzzer harness for src/cursoricon.cpp:
 *   - .ico / .cur / .ani file parsers (from_file_data, ani_parse, from_ani, from_ani_data):
 *     RIFF/ACON/anih/rate/seq/LIST fram/icon chunks, AF_ICON on & off, odd chunk padding,
 *     nested LISTs/RIFFs, malformed chunk sizes & step counts
 *   - DIB & PNG image decoders (decode_image, decode_dib, decode_png):
 *     BITMAPCOREHEADER (12B), BITMAPINFOHEADER/V4/V5 (>=40B), top-down & bottom-up DIBs,
 *     1/4/8/16/24/32 bpp, BI_RGB/BI_BITFIELDS/BI_ALPHABITFIELDS, RLE4/RLE8 rejection,
 *     PNG-in-ICO, AND-mask + XOR-mask row stride & truncation
 *   - Public Win32 entry points & lifecycle:
 *     LookupIconIdFromDirectoryEx, CreateIconFromResourceEx, CreateIconIndirect,
 *     CreateIcon, CreateCursor, GetIconInfo, GetIconInfoExW/A, CopyIcon,
 *     tt_cursoricon_copy (CopyImage), DrawIconEx, GetCursorFrameInfo,
 *     DestroyIcon / DestroyCursor
 *
 * Byte 0 selects the fuzz mode (0..6); byte 1 supplies flags/selectors; remaining bytes are payload.
 * Every input slice is placed in an exact-sized heap allocation so ASan catches 1-byte overreads,
 * and icon/bitmap/DC counts are checked after every iteration to catch leaks on all paths.
 */
#define FUZZ_NO_EXPORTS
#include "fuzz_common.h"
#include "cursoricon.cpp"
#include <stdlib.h>
#include <string.h>
#include <unordered_map>
#include <vector>

/* Minimal Wayland stubs (never present in standalone fuzz binary). */
bool tt_wl_available(void) { return false; }
void tt_wl_set_cursor_shape(int) {}
void tt_wl_set_cursor_image(const uint32_t *, int, int, int, int) {}
bool tt_wl_try_set_cached_cursor(uintptr_t, uint64_t, int, int, int, int) { return false; }
void tt_wl_set_cursor_image_keyed(uintptr_t, uint64_t, const uint32_t *, int, int, int, int) {}
void tt_wl_invalidate_cursor_cache(uintptr_t, uint64_t) {}

namespace {

struct FakeBitmap {
    int w = 0, h = 0, bpp = 32;
    std::vector<uint32_t> px; /* top-down 0xAARRGGBB */
};

std::unordered_map<uintptr_t, FakeBitmap *> g_bitmaps;
uintptr_t g_next_bm = 0x2000;
int g_live_dcs = 0;

HBITMAP alloc_fake_bitmap(int w, int h, int bpp, const uint32_t *init_px)
{
    if (w <= 0 || h <= 0 || w > 2048 || h > 2048) return nullptr;
    auto *bm = new FakeBitmap();
    bm->w = w;
    bm->h = h;
    bm->bpp = bpp;
    bm->px.assign((size_t)w * (size_t)h, 0);
    if (init_px) memcpy(bm->px.data(), init_px, bm->px.size() * 4);
    uintptr_t id = g_next_bm;
    g_next_bm += 4;
    if (g_next_bm > 0x70000000u) g_next_bm = 0x2000;
    g_bitmaps[id] = bm;
    return (HBITMAP)id;
}

WINAPI int stub_GetSystemMetrics(int idx)
{
    (void)idx;
    return 32;
}
WINAPI HCURSOR stub_GetCursor(void) { return nullptr; }
WINAPI int stub_FillRect(HDC, const RECT *, HBRUSH) { return 1; }
WINAPI DWORD stub_GetModuleFileNameW(HMODULE, WCHAR *out, DWORD n)
{
    if (out && n) out[0] = 0;
    return 0;
}

WINAPI HDC stub_CreateCompatibleDC(HDC)
{
    g_live_dcs++;
    return (HDC)(uintptr_t)0x1111;
}
WINAPI BOOL stub_DeleteDC(HDC dc)
{
    if (!dc) return FALSE;
    if (g_live_dcs <= 0) __builtin_trap();
    g_live_dcs--;
    return TRUE;
}
WINAPI HGDIOBJ stub_SelectObject(HDC, HGDIOBJ obj) { return obj; }
WINAPI BOOL stub_BitBlt(HDC, int, int, int, int, HDC, int, int, DWORD) { return TRUE; }
WINAPI BOOL stub_GdiAlphaBlend(HDC, int, int, int, int, HDC, int, int, int, int, DWORD) { return TRUE; }

WINAPI HBITMAP stub_CreateDIBSection(HDC, const void *bmi, UINT, void **bits, HANDLE, DWORD)
{
    if (!bmi) return nullptr;
    const BMI_ *b = (const BMI_ *)bmi;
    int w = (int)b->biWidth;
    int h = b->biHeight < 0 ? (int)(-b->biHeight) : (int)b->biHeight;
    HBITMAP hbm = alloc_fake_bitmap(w, h, b->biBitCount ? (int)b->biBitCount : 32, nullptr);
    if (hbm && bits) {
        *bits = g_bitmaps[(uintptr_t)hbm]->px.data();
    } else if (bits) {
        *bits = nullptr;
    }
    return hbm;
}

WINAPI HBITMAP stub_CreateBitmap(int w, int h, UINT planes, UINT bpp, const void *bits)
{
    if (w <= 0 || h <= 0 || w > 2048 || h > 2048) return nullptr;
    int depth = (int)(planes * bpp);
    HBITMAP hbm = alloc_fake_bitmap(w, h, depth > 0 ? depth : 1, nullptr);
    if (!hbm) return nullptr;
    FakeBitmap *bm = g_bitmaps[(uintptr_t)hbm];
    if (bits && depth == 1) {
        const BYTE *src = (const BYTE *)bits;
        size_t stride = (((size_t)w + 15) / 16) * 2;
        for (int y = 0; y < h; y++) {
            for (int x = 0; x < w; x++) {
                bool white = ((src[stride * (size_t)y + (size_t)(x / 8)] >> (7 - (x % 8))) & 1) != 0;
                bm->px[(size_t)y * (size_t)w + (size_t)x] = white ? 0x00FFFFFFu : 0u;
            }
        }
    }
    return hbm;
}

WINAPI BOOL stub_DeleteObject(HGDIOBJ obj)
{
    auto it = g_bitmaps.find((uintptr_t)obj);
    if (it == g_bitmaps.end()) return FALSE;
    delete it->second;
    g_bitmaps.erase(it);
    return TRUE;
}

WINAPI int stub_GetObjectW(HANDLE h, int sz, void *out)
{
    auto it = g_bitmaps.find((uintptr_t)h);
    if (it == g_bitmaps.end() || !out || sz < (int)sizeof(BITMAP_)) return 0;
    BITMAP_ bm = {};
    bm.bmWidth = it->second->w;
    bm.bmHeight = it->second->h;
    bm.bmPlanes = 1;
    bm.bmBitsPixel = (WORD)it->second->bpp;
    bm.bmWidthBytes = (LONG)((((size_t)bm.bmWidth * bm.bmBitsPixel + 15) / 16) * 2);
    memcpy(out, &bm, sizeof bm);
    return (int)sizeof(BITMAP_);
}

WINAPI int stub_GetDIBits(HDC, HBITMAP h, UINT start, UINT lines, void *out, void *bmi, UINT)
{
    auto it = g_bitmaps.find((uintptr_t)h);
    if (it == g_bitmaps.end() || !bmi) return 0;
    const FakeBitmap *bm = it->second;
    const BMI_ *bi = (const BMI_ *)bmi;
    int dst_w = (int)bi->biWidth;
    int dst_h = bi->biHeight < 0 ? (int)(-bi->biHeight) : (int)bi->biHeight;
    if (dst_w <= 0 || dst_h <= 0 || !out) return 0;
    if (start >= (UINT)bm->h) return 0;
    UINT copy_lines = lines;
    if (copy_lines > (UINT)dst_h) copy_lines = (UINT)dst_h;
    if (start + copy_lines > (UINT)bm->h) copy_lines = (UINT)bm->h - start;
    uint32_t *dst = (uint32_t *)out;
    int cw = dst_w < bm->w ? dst_w : bm->w;
    for (UINT y = 0; y < copy_lines; y++) {
        memcpy(dst + (size_t)y * (size_t)dst_w, bm->px.data() + (size_t)(start + y) * (size_t)bm->w, (size_t)cw * 4);
    }
    return (int)copy_lines;
}

uint8_t *exact_copy(const uint8_t *p, size_t n)
{
    uint8_t *b = (uint8_t *)malloc(n ? n : 1);
    if (b && n) memcpy(b, p, n);
    return b;
}

void destroy_icon_info_bitmaps(const ICONINFO_ &ii)
{
    if (ii.hbmMask) stub_DeleteObject(ii.hbmMask);
    if (ii.hbmColor) stub_DeleteObject(ii.hbmColor);
}

void exercise_icon_handle(HICON h, uint8_t sub)
{
    if (!h) return;

    /* 1. GetIconInfo + CreateIconIndirect round-trip */
    ICONINFO_ ii = {};
    if (tt_GetIconInfo(h, &ii)) {
        HICON rt = tt_CreateIconIndirect(&ii);
        if (rt) tt_DestroyIcon(rt);
        destroy_icon_info_bitmaps(ii);
    }

    /* 2. GetIconInfoExW and GetIconInfoExA */
    ICONINFOEX_<WCHAR> iiw = {};
    iiw.cbSize = sizeof iiw;
    if (tt_GetIconInfoExW(h, &iiw)) {
        if (iiw.hbmMask) stub_DeleteObject(iiw.hbmMask);
        if (iiw.hbmColor) stub_DeleteObject(iiw.hbmColor);
    }
    ICONINFOEX_<char> iia = {};
    iia.cbSize = sizeof iia;
    if (tt_GetIconInfoExA(h, &iia)) {
        if (iia.hbmMask) stub_DeleteObject(iia.hbmMask);
        if (iia.hbmColor) stub_DeleteObject(iia.hbmColor);
    }

    /* 3. tt_cursoricon_pixels & GetCursorFrameInfo */
    std::vector<uint32_t> pm;
    int pw = 0, ph = 0;
    (void)tt_cursoricon_pixels(h, pm, &pw, &ph);
    DWORD rate = 0, steps = 0;
    if (tt_GetCursorFrameInfo((HCURSOR)h, 0, 0, &rate, &steps) && steps > 1) {
        DWORD probe = steps > 4 ? 4 : steps;
        for (DWORD s = 0; s < probe; s++) {
            DWORD r2 = 0, s2 = 0;
            (void)tt_GetCursorFrameInfo((HCURSOR)h, 0, s, &r2, &s2);
        }
        /* Past-end step must fail cleanly */
        (void)tt_GetCursorFrameInfo((HCURSOR)h, 0, steps, &rate, &steps);
    }

    /* 4. DrawIconEx (with and without brush, normal/mask/image, and step 0..1; includes negative/large cx/cy) */
    HDC dummy_dc = (HDC)(uintptr_t)0x9999;
    static const UINT di_flags[4] = { DI_NORMAL, DI_MASK, DI_IMAGE, DI_NORMAL | DI_DEFAULTSIZE };
    UINT df = di_flags[sub & 3u];
    static const int dims[8] = { 0, 16, 32, 64, -1, -16, 2048, 65536 };
    int dcx = dims[(sub >> 2) & 7u];
    int dcy = dims[(sub >> 3) & 7u];
    (void)tt_DrawIconEx(dummy_dc, 0, 0, h, dcx, dcy, 0, (sub & 0x10u) ? (HBRUSH)(uintptr_t)1 : nullptr, df);
    if (steps > 1) (void)tt_DrawIconEx(dummy_dc, 0, 0, h, 0, 0, 1, nullptr, DI_NORMAL);

    /* 5. CopyIcon & CopyImage (tt_cursoricon_copy) with scaling & LR_COPYDELETEORG */
    HICON dup = tt_CopyIcon(h);
    if (dup) tt_DestroyIcon(dup);

    int scx = dims[(sub >> 4) & 7u];
    int scy = dims[(sub >> 5) & 7u];
    UINT cflags = (sub & 0x80u) ? (LR_DEFAULTSIZE | LR_COPYDELETEORG) : 0;
    HICON copied = (HICON)tt_cursoricon_copy(h, 1, scx, scy, cflags);
    if (copied) {
        tt_DestroyIcon(copied);
        if (!(cflags & LR_COPYDELETEORG)) tt_DestroyIcon(h);
    } else {
        tt_DestroyIcon(h);
    }
}

void assert_no_leaks()
{
    if (!g_bitmaps.empty()) __builtin_trap();
    if (g_live_dcs != 0) __builtin_trap();
    pthread_mutex_lock(&icons_lock);
    bool leaked = false;
    for (icon_obj *o : icons) {
        if (o != nullptr) { leaked = true; break; }
    }
    pthread_mutex_unlock(&icons_lock);
    if (leaked) __builtin_trap();
}

} // namespace

void *fuzz_lookup_hook(const char *dll, const char *fn)
{
    if (!strcmp(dll, "user32")) {
        if (!strcmp(fn, "GetSystemMetrics")) return (void *)stub_GetSystemMetrics;
        if (!strcmp(fn, "GetCursor")) return (void *)stub_GetCursor;
        if (!strcmp(fn, "FillRect")) return (void *)stub_FillRect;
    } else if (!strcmp(dll, "gdi32")) {
        if (!strcmp(fn, "CreateCompatibleDC")) return (void *)stub_CreateCompatibleDC;
        if (!strcmp(fn, "DeleteDC")) return (void *)stub_DeleteDC;
        if (!strcmp(fn, "SelectObject")) return (void *)stub_SelectObject;
        if (!strcmp(fn, "DeleteObject")) return (void *)stub_DeleteObject;
        if (!strcmp(fn, "BitBlt")) return (void *)stub_BitBlt;
        if (!strcmp(fn, "GdiAlphaBlend")) return (void *)stub_GdiAlphaBlend;
        if (!strcmp(fn, "CreateDIBSection")) return (void *)stub_CreateDIBSection;
        if (!strcmp(fn, "CreateBitmap")) return (void *)stub_CreateBitmap;
        if (!strcmp(fn, "GetObjectW")) return (void *)stub_GetObjectW;
        if (!strcmp(fn, "GetDIBits")) return (void *)stub_GetDIBits;
    } else if (!strcmp(dll, "kernel32")) {
        if (!strcmp(fn, "GetModuleFileNameW")) return (void *)stub_GetModuleFileNameW;
    }
    return nullptr;
}

extern "C" int LLVMFuzzerInitialize(int *, char ***)
{
    fuzz_init();
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    if (size < 2 || size > 262144) return 0;
    fuzz_input f{ data, size };
    uint8_t mode = f.byte() % 7;
    uint8_t sub = f.byte();

    switch (mode) {
    case 0: {
        /* Mode 0: .ico / .cur / .ani file parser (from_file_data) */
        uint8_t *buf = exact_copy(f.p, f.n);
        bool is_icon = (sub & 1u) != 0;
        int cx = (sub & 2u) ? 16 : ((sub & 4u) ? 48 : 0);
        int cy = (sub & 2u) ? 16 : ((sub & 4u) ? 48 : 0);
        UINT flags = ((sub & 8u) ? LR_DEFAULTSIZE : 0) | ((sub & 0x10u) ? LR_MONOCHROME : 0);
        HICON h = from_file_data(buf, f.n, is_icon, cx, cy, flags);
        exercise_icon_handle(h, sub >> 2);
        free(buf);
        break;
    }
    case 1: {
        /* Mode 1: CreateIconFromResourceEx (DIB, PNG-in-ICO, cursor hotspot prefix, RIFF ACON) */
        uint8_t *buf = exact_copy(f.p, f.n);
        BOOL is_icon = (sub & 1u) ? TRUE : FALSE;
        DWORD ver = (sub & 2u) ? 0x20000u : 0x30000u;
        int cx = (sub & 4u) ? 32 : ((sub & 8u) ? 16 : 0);
        int cy = (sub & 4u) ? 32 : ((sub & 8u) ? 16 : 0);
        UINT flags = ((sub & 0x10u) ? LR_DEFAULTSIZE : 0) | ((sub & 0x20u) ? LR_MONOCHROME : 0);
        HICON h = tt_CreateIconFromResourceEx(buf, (DWORD)f.n, is_icon, ver, cx, cy, flags);
        exercise_icon_handle(h, sub);
        free(buf);
        break;
    }
    case 2: {
        /* Mode 2: Direct decode_image (decode_dib / decode_png) + scale_icon + premultiplied */
        uint8_t *buf = exact_copy(f.p, f.n);
        icon_obj o;
        if (decode_image(buf, f.n, &o)) {
            if (o.w <= 0 || o.h <= 0 || o.argb.size() != (size_t)o.w * (size_t)o.h || o.and_mask.size() != o.argb.size())
                __builtin_trap();
            auto pm = premultiplied(&o);
            if (pm.size() != o.argb.size()) __builtin_trap();
            int tw = (sub & 0x0Fu) ? (int)(sub & 0x0Fu) * 4 : 0;
            int th = ((sub >> 4) & 0x0Fu) ? (int)((sub >> 4) & 0x0Fu) * 4 : 0;
            scale_icon(&o, tw, th);
        }
        free(buf);
        break;
    }
    case 3: {
        /* Mode 3: Direct ani_parse + from_ani_data */
        uint8_t *buf = exact_copy(f.p, f.n);
        bool is_icon = (sub & 1u) != 0;
        int cx = (sub & 2u) ? 32 : 0;
        int cy = (sub & 2u) ? 32 : 0;
        UINT flags = (sub & 4u) ? LR_DEFAULTSIZE : 0;
        HICON h = from_ani_data(buf, f.n, is_icon, cx, cy, flags);
        exercise_icon_handle(h, sub >> 1);
        free(buf);
        break;
    }
    case 4: {
        /* Mode 4: LookupIconIdFromDirectoryEx (clamp count so exact buffer honors API contract) */
        if (f.n < sizeof(icondir)) break;
        uint8_t *buf = exact_copy(f.p, f.n);
        BOOL is_icon = (sub & 1u) ? TRUE : FALSE;
        size_t esz = is_icon ? sizeof(grpiconentry) : sizeof(grpcursorentry);
        size_t max_cnt = (f.n - sizeof(icondir)) / esz;
        icondir *d = (icondir *)buf;
        if (d->count > max_cnt) d->count = (WORD)max_cnt;
        int cx = (sub & 2u) ? 0 : ((sub & 4u) ? 16 : ((sub & 8u) ? -2147483648 : 10000000));
        int cy = (sub & 2u) ? 0 : ((sub & 4u) ? 16 : ((sub & 8u) ? -2147483648 : 10000000));
        UINT flags = (sub & 0x10u) ? LR_MONOCHROME : 0;
        (void)tt_LookupIconIdFromDirectoryEx(buf, is_icon, cx, cy, flags);
        free(buf);
        break;
    }
    case 5: {
        /* Mode 5: CreateIconIndirect with fuzzed mask/color bitmaps (mismatched dims, mono, 32bpp alpha, full 32-bit hotspots) */
        if (f.n < 12) break;
        int mw = (int)(f.byte() % 65);
        int mh = (int)(f.byte() % 65);
        int cw = (int)(f.byte() % 65);
        int ch = (int)(f.byte() % 65);
        DWORD hx = f.u32();
        DWORD hy = f.u32();
        bool has_color = (sub & 1u) != 0;
        bool is_icon = (sub & 2u) != 0;
        int cbpp = (sub & 4u) ? 32 : 24;

        std::vector<uint32_t> mpx((size_t)(mw > 0 ? mw : 1) * (size_t)(mh > 0 ? mh : 1), 0);
        for (size_t i = 0; i < mpx.size() && f.n > 0; i++) mpx[i] = (f.byte() & 1u) ? 0x00FFFFFFu : 0u;
        HBITMAP hmask = alloc_fake_bitmap(mw, mh, 1, mpx.data());

        HBITMAP hcolor = nullptr;
        if (has_color) {
            std::vector<uint32_t> cpx((size_t)(cw > 0 ? cw : 1) * (size_t)(ch > 0 ? ch : 1), 0);
            for (size_t i = 0; i < cpx.size() && f.n >= 4; i++) cpx[i] = f.u32();
            hcolor = alloc_fake_bitmap(cw, ch, cbpp, cpx.data());
        }

        ICONINFO_ ii = {};
        ii.fIcon = is_icon ? TRUE : FALSE;
        ii.xHotspot = (DWORD)hx;
        ii.yHotspot = (DWORD)hy;
        ii.hbmMask = hmask;
        ii.hbmColor = hcolor;
        HICON h = tt_CreateIconIndirect(&ii);
        if (hmask) stub_DeleteObject(hmask);
        if (hcolor) stub_DeleteObject(hcolor);
        exercise_icon_handle(h, sub >> 2);
        break;
    }
    case 6: {
        /* Mode 6: CreateIcon / CreateCursor with exact-sized AND and XOR planes */
        if (f.n < 4) break;
        int w = (int)(f.byte() % 49);
        int h = (int)(f.byte() % 49);
        int hx = (int)(int8_t)f.byte();
        int hy = (int)(int8_t)f.byte();
        static const BYTE bpps[4] = { 1, 24, 32, 8 };
        BYTE bpp = bpps[sub & 3u];
        size_t astride = w > 0 ? (((size_t)w + 15) / 16) * 2 : 0;
        size_t xstride = (w > 0 && bpp > 0) ? (((size_t)w * bpp + 15) / 16) * 2 : 0;
        size_t asz = h > 0 ? astride * (size_t)h : 0;
        size_t xsz = h > 0 ? xstride * (size_t)h : 0;
        if (asz + xsz > 65536) break;
        uint8_t *ab = (uint8_t *)calloc(1, asz ? asz : 1);
        uint8_t *xb = (uint8_t *)calloc(1, xsz ? xsz : 1);
        if (asz && f.n) {
            size_t c = f.n < asz ? f.n : asz;
            memcpy(ab, f.p, c);
            f.p += c; f.n -= c;
        }
        if (xsz && f.n) {
            size_t c = f.n < xsz ? f.n : xsz;
            memcpy(xb, f.p, c);
        }
        HICON ic = (sub & 4u)
            ? tt_CreateIcon(nullptr, w, h, 1, bpp, ab, xb)
            : (HICON)tt_CreateCursor(nullptr, hx, hy, w, h, ab, xb);
        free(ab);
        free(xb);
        exercise_icon_handle(ic, sub >> 3);
        break;
    }
    }

    assert_no_leaks();
    return 0;
}
