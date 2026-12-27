/*
 * Focused regression tests for Wave 1440 (Bug Hunt 21 Slice 2 + Slice 4 + Sweep 133 W1):
 *   - H21-S2-08  (src/dwrite.cpp):         build_analysis stack frame < 3.5 KiB (no guard-page skip)
 *   - H21-S2-11  (src/gdi.cpp):            5 DIB functions stack frames < 3.5 KiB + 256px chunked row conversion
 *   - H21-S2-19  (src/gdi.cpp):            GetBitmapBits 64-bit size calculation without signed 32-bit overflow
 *   - H21-S2-16  (src/wic.cpp):            CreateBitmapFromSource probes/zeros *b & releases bm on tt_poke fault
 *   - H21-S4-04  (src/console_output.cpp): SetConsoleTitleW/A < 3 KiB stack, >4M cell buffer, >64 KiB ANSI write
 *   - H21-S4-29  (src/comm.cpp):           long >260-char port name not artificially rejected with ERROR_INVALID_PARAMETER
 *   - S133-OPEN-2 (src/comm.cpp):          BuildCommDCBA/W("") & BuildCommDCBAndTimeoutsA/W("") -> TRUE, LastError/DCB untouched
 *   - S133-OPEN-5 (src/stdctrls.cpp):      EDIT WM_SETTEXT & WM_NCCREATE apply ES_UPPERCASE / ES_LOWERCASE
 *   - S133-OPEN-7 (src/console_input.cpp): ReadConsoleInputW/A on NUL -> FALSE + ERROR_INVALID_FUNCTION (1)
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <dwrite.h>
#include <wincodec.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0, g_checks = 0;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

/* =========================================================================
 * Guard-page & 64 KiB stack runner (catches >= 4 KiB unprobed frames via AV)
 * ========================================================================= */
static volatile DWORD g_guard_tid = 0;
static volatile DWORD g_guard_exc = 0;
static volatile LONG g_guard_active = 0;
static volatile uintptr_t g_guard_safe_sp = 0;

static void __attribute__((noreturn)) guard_av_trampoline(void)
{
    ExitThread(0xC0000005u);
}

static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS ep)
{
    if (g_guard_active && GetCurrentThreadId() == g_guard_tid &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_guard_exc = ep->ExceptionRecord->ExceptionCode;
        g_guard_active = 0;
#ifdef _WIN64
        ep->ContextRecord->Rsp = (DWORD64)(g_guard_safe_sp & ~(uintptr_t)15u);
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)guard_av_trampoline;
#else
        ep->ContextRecord->Esp = (DWORD)(g_guard_safe_sp & ~(uintptr_t)15u);
        ep->ContextRecord->Eip = (DWORD)(uintptr_t)guard_av_trampoline;
#endif
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    void (*fn)(void *);
    void *arg;
    int ran;
    int guard_found;
    int check_guard;
} StackTask;

static __attribute__((noinline)) void recurse_to_guard(uintptr_t limit, StackTask *t)
{
    volatile char pad[128];
    pad[0] = (char)(limit & 0xFF);
    if ((uintptr_t)pad > limit + 220) {
        recurse_to_guard(limit, t);
        return;
    }
    t->ran = 1;
    t->fn(t->arg);
    (void)pad[0];
}

static DWORD WINAPI stack_worker(LPVOID lp)
{
    StackTask *t = (StackTask *)lp;
    volatile uintptr_t anchor = 0;
    g_guard_safe_sp = (uintptr_t)&anchor;
    if (t->check_guard) {
        ULONG_PTR limit = (ULONG_PTR)((NT_TIB *)NtCurrentTeb())->StackLimit;
        MEMORY_BASIC_INFORMATION below;
        if (!limit || !VirtualQuery((const void *)(limit - 0x1000), &below, sizeof below)) return 3;
        if (!(below.Protect & PAGE_GUARD)) return 4;
        t->guard_found = 1;
        g_guard_tid = GetCurrentThreadId();
        g_guard_exc = 0;
        g_guard_active = 1;
        recurse_to_guard((uintptr_t)limit, t);
        g_guard_active = 0;
    } else {
        t->guard_found = 1;
        t->ran = 1;
        t->fn(t->arg);
    }
    return 0;
}

static void run_on_tight_stacks(const char *name, void (*fn)(void *), void *arg)
{
    /* 1. Right above the 4 KiB PAGE_GUARD page: catches any unprobed >= 4 KiB frame */
    StackTask t;
    memset(&t, 0, sizeof t);
    t.fn = fn;
    t.arg = arg;
    t.check_guard = 1;
    HANDLE th = CreateThread(NULL, 16384, stack_worker, &t, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread(guard) failed", name);
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 0xDEAD;
        if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
        else TerminateThread(th, 0xDEAD);
        CloseHandle(th);
        CHECK(w == WAIT_OBJECT_0 && t.guard_found && t.ran && ec == 0,
              "%s: guard-page stack test failed (wait=%lu found=%d ran=%d ec=0x%lx exc=0x%lx)",
              name, (unsigned long)w, t.guard_found, t.ran, (unsigned long)ec, (unsigned long)g_guard_exc);
    }

    /* 2. Fresh 64 KiB reserved stack */
    memset(&t, 0, sizeof t);
    t.fn = fn;
    t.arg = arg;
    t.check_guard = 0;
    th = CreateThread(NULL, 65536, stack_worker, &t, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
    CHECK(th != NULL, "%s: CreateThread(64K) failed", name);
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 0xDEAD;
        if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
        else TerminateThread(th, 0xDEAD);
        CloseHandle(th);
        CHECK(w == WAIT_OBJECT_0 && t.ran && ec == 0,
              "%s: 64K stack test failed (wait=%lu ran=%d ec=0x%lx)",
              name, (unsigned long)w, t.ran, (unsigned long)ec);
    }
}

/* =========================================================================
 * 1. H21-S2-08: src/dwrite.cpp build_analysis (< 3.5 KiB frame)
 * ========================================================================= */
typedef struct {
    IDWriteFactory *fac;
    IDWriteFontFace *face;
    UINT16 glyphs[80];
    FLOAT adv[80];
    int ok_small;
    int ok_chunked;
} DWriteCtx;

static void dwrite_guard_fn(void *arg)
{
    DWriteCtx *c = (DWriteCtx *)arg;
    DWRITE_GLYPH_RUN run;
    memset(&run, 0, sizeof run);
    run.fontFace = c->face;
    run.fontEmSize = 16.0f;
    run.glyphIndices = c->glyphs;
    run.glyphAdvances = c->adv;

    /* Small run (n <= 64 inline stack buffers) */
    run.glyphCount = 12;
    IDWriteGlyphRunAnalysis *ana = NULL;
    HRESULT hr = IDWriteFactory_CreateGlyphRunAnalysis(c->fac, &run, 1.0f, NULL,
                                                       DWRITE_RENDERING_MODE_ALIASED,
                                                       DWRITE_MEASURING_MODE_NATURAL,
                                                       0.0f, 0.0f, &ana);
    if (SUCCEEDED(hr) && ana) {
        RECT r = { 0, 0, 0, 0 };
        IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ana, DWRITE_TEXTURE_ALIASED_1x1, &r);
        c->ok_small = 1;
        REL(ana);
    }

    /* Larger run (n = 80 > 64 heap-staged + multi-chunk gmet[64] loop) */
    run.glyphCount = 80;
    hr = IDWriteFactory_CreateGlyphRunAnalysis(c->fac, &run, 1.0f, NULL,
                                               DWRITE_RENDERING_MODE_NATURAL,
                                               DWRITE_MEASURING_MODE_NATURAL,
                                               0.0f, 0.0f, &ana);
    if (SUCCEEDED(hr) && ana) {
        RECT r = { 0, 0, 0, 0 };
        IDWriteGlyphRunAnalysis_GetAlphaTextureBounds(ana, DWRITE_TEXTURE_CLEARTYPE_3x1, &r);
        c->ok_chunked = 1;
        REL(ana);
    }
}

static void test_dwrite_stack(void)
{
    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteFontCollection *col = NULL;
    hr = IDWriteFactory_GetSystemFontCollection(fac, &col, FALSE);
    CHECK(SUCCEEDED(hr) && col != NULL, "GetSystemFontCollection hr=0x%lx", (unsigned long)hr);
    if (!col) { REL(fac); return; }

    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    UINT32 cnt = IDWriteFontCollection_GetFontFamilyCount(col);
    CHECK(cnt > 0, "font family count=%u", (unsigned)cnt);
    if (cnt > 0) {
        hr = IDWriteFontCollection_GetFontFamily(col, 0, &fam);
        if (SUCCEEDED(hr) && fam) hr = IDWriteFontFamily_GetFont(fam, 0, &font);
        if (SUCCEEDED(hr) && font) hr = IDWriteFont_CreateFontFace(font, &face);
    }
    CHECK(face != NULL, "CreateFontFace failed hr=0x%lx", (unsigned long)hr);
    if (face) {
        DWriteCtx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.fac = fac;
        ctx.face = face;
        UINT32 cps[80];
        for (int i = 0; i < 80; i++) {
            cps[i] = (UINT32)('A' + (i % 26));
            ctx.adv[i] = 10.0f;
        }
        IDWriteFontFace_GetGlyphIndices(face, cps, 80, ctx.glyphs);
        run_on_tight_stacks("H21-S2-08 dwrite CreateGlyphRunAnalysis", dwrite_guard_fn, &ctx);
        CHECK(ctx.ok_small && ctx.ok_chunked,
              "CreateGlyphRunAnalysis results small=%d chunked=%d", ctx.ok_small, ctx.ok_chunked);
    }
    REL(face);
    REL(font);
    REL(fam);
    REL(col);
    REL(fac);
}

/* =========================================================================
 * 2. H21-S2-11 & H21-S2-19: src/gdi.cpp DIB stack frames & GetBitmapBits
 * ========================================================================= */
typedef struct {
    HDC hdc;
    HBITMAP hbm;
    BYTE *src32;
    BYTE *src24;
    BYTE *dst32;
    BYTE *dst8;
    BYTE *packed8;
    int set_ok;
    int get_ok;
    int brush_ok;
} GdiCtx;

static void gdi_setdibits_fn(void *arg)
{
    GdiCtx *c = (GdiCtx *)arg;
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 512;
    bi.bmiHeader.biHeight = -2;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 24;
    bi.bmiHeader.biCompression = BI_RGB;
    int r1 = SetDIBits(c->hdc, c->hbm, 0, 2, c->src24, &bi, DIB_RGB_COLORS);

    /* Also test 32bpp custom bitfields (exercises guest_row_to32 / guest_row_from32 chunking > 256 px) */
    struct {
        BITMAPINFOHEADER h;
        DWORD masks[3];
    } bf;
    memset(&bf, 0, sizeof bf);
    bf.h.biSize = sizeof(BITMAPINFOHEADER);
    bf.h.biWidth = 512;
    bf.h.biHeight = -2;
    bf.h.biPlanes = 1;
    bf.h.biBitCount = 32;
    bf.h.biCompression = BI_BITFIELDS;
    bf.masks[0] = 0x000000FFu; /* R in low byte (non-standard BGRA) */
    bf.masks[1] = 0x0000FF00u;
    bf.masks[2] = 0x00FF0000u;
    int r2 = SetDIBits(c->hdc, c->hbm, 0, 2, c->src32, (const BITMAPINFO *)&bf, DIB_RGB_COLORS);
    if (r1 == 2 && r2 == 2) c->set_ok = 1;
}

static void gdi_getdibits_fn(void *arg)
{
    GdiCtx *c = (GdiCtx *)arg;
    struct {
        BITMAPINFOHEADER h;
        RGBQUAD pal[256];
    } bi8;
    memset(&bi8, 0, sizeof bi8);
    bi8.h.biSize = sizeof(BITMAPINFOHEADER);
    bi8.h.biWidth = 512;
    bi8.h.biHeight = -2;
    bi8.h.biPlanes = 1;
    bi8.h.biBitCount = 8;
    bi8.h.biCompression = BI_RGB;
    int r8 = GetDIBits(c->hdc, c->hbm, 0, 2, c->dst8, (BITMAPINFO *)&bi8, DIB_RGB_COLORS);

    BITMAPINFO bi32;
    memset(&bi32, 0, sizeof bi32);
    bi32.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi32.bmiHeader.biWidth = 512;
    bi32.bmiHeader.biHeight = -2;
    bi32.bmiHeader.biPlanes = 1;
    bi32.bmiHeader.biBitCount = 32;
    bi32.bmiHeader.biCompression = BI_RGB;
    int r32 = GetDIBits(c->hdc, c->hbm, 0, 2, c->dst32, &bi32, DIB_RGB_COLORS);
    if (r8 == 2 && r32 == 2) c->get_ok = 1;
}

static void gdi_brush_fn(void *arg)
{
    GdiCtx *c = (GdiCtx *)arg;
    HBRUSH br = CreateDIBPatternBrushPt(c->packed8, DIB_RGB_COLORS);
    if (br) {
        c->brush_ok = 1;
        DeleteObject(br);
    }
}

static void test_gdi_dib_and_bits(void)
{
    HDC hdc = CreateCompatibleDC(NULL);
    CHECK(hdc != NULL, "CreateCompatibleDC");
    if (!hdc) return;

    /* Create a 512x2 32bpp DIB section + custom-bitfields test */
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 512;
    bi.bmiHeader.biHeight = -2;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *dib_bits = NULL;
    HBITMAP hbm = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
    CHECK(hbm != NULL && dib_bits != NULL, "CreateDIBSection 512x2");
    if (!hbm) { DeleteDC(hdc); return; }

    GdiCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.hdc = hdc;
    ctx.hbm = hbm;
    ctx.src32 = (BYTE *)calloc(512 * 2, 4);
    ctx.src24 = (BYTE *)calloc(512 * 2, 3);
    ctx.dst32 = (BYTE *)calloc(512 * 2, 4);
    ctx.dst8 = (BYTE *)calloc(512 * 2, 1);
    size_t packed_sz = sizeof(BITMAPINFOHEADER) + 256 * sizeof(RGBQUAD) + 8 * 8;
    ctx.packed8 = (BYTE *)calloc(1, packed_sz);

    /* Fill distinct RGB pattern across all 512 pixels (past 256px chunk boundary) */
    for (int i = 0; i < 512 * 2; i++) {
        BYTE r = (BYTE)((i * 7) & 0xFF);
        BYTE g = (BYTE)((i * 13) & 0xFF);
        BYTE b = (BYTE)((i * 19) & 0xFF);
        /* Custom bitfields in gdi_setdibits_fn has R in low byte, G in byte 1, B in byte 2 */
        ctx.src32[i * 4 + 0] = r;
        ctx.src32[i * 4 + 1] = g;
        ctx.src32[i * 4 + 2] = b;
        ctx.src32[i * 4 + 3] = 0xFF;
        ctx.src24[i * 3 + 0] = b;
        ctx.src24[i * 3 + 1] = g;
        ctx.src24[i * 3 + 2] = r;
    }
    BITMAPINFOHEADER *ph = (BITMAPINFOHEADER *)ctx.packed8;
    ph->biSize = sizeof(BITMAPINFOHEADER);
    ph->biWidth = 8;
    ph->biHeight = 8;
    ph->biPlanes = 1;
    ph->biBitCount = 8;
    ph->biCompression = BI_RGB;

    run_on_tight_stacks("H21-S2-11 gdi SetDIBits", gdi_setdibits_fn, &ctx);
    CHECK(ctx.set_ok, "SetDIBits failed");

    run_on_tight_stacks("H21-S2-11 gdi GetDIBits", gdi_getdibits_fn, &ctx);
    CHECK(ctx.get_ok, "GetDIBits failed");

    /* Verify pixel at index 300 (>256 chunk boundary) round-tripped R/G/B accurately */
    {
        int idx = 300;
        BYTE exp_r = (BYTE)((idx * 7) & 0xFF);
        BYTE exp_g = (BYTE)((idx * 13) & 0xFF);
        BYTE exp_b = (BYTE)((idx * 19) & 0xFF);
        /* dst32 is standard BGRA */
        CHECK(ctx.dst32[idx * 4 + 0] == exp_b &&
              ctx.dst32[idx * 4 + 1] == exp_g &&
              ctx.dst32[idx * 4 + 2] == exp_r,
              "pixel 300 mismatch: got BGR=(%u,%u,%u) exp=(%u,%u,%u)",
              ctx.dst32[idx * 4 + 0], ctx.dst32[idx * 4 + 1], ctx.dst32[idx * 4 + 2],
              exp_b, exp_g, exp_r);
    }

    run_on_tight_stacks("H21-S2-11 gdi CreateDIBPatternBrushPt", gdi_brush_fn, &ctx);
    CHECK(ctx.brush_ok, "CreateDIBPatternBrushPt failed");

    /* H21-S2-19: GetBitmapBits size query & copy */
    {
        LONG sz_q = GetBitmapBits(hbm, 0, NULL);
        CHECK(sz_q == 512 * 2 * 4, "GetBitmapBits(NULL) got %ld exp %d", (long)sz_q, 512 * 2 * 4);
        BYTE out16[16] = { 0 };
        LONG copied = GetBitmapBits(hbm, 16, out16);
        CHECK(copied == 16 && memcmp(out16, ctx.dst32, 16) == 0,
              "GetBitmapBits(16) copied=%ld", (long)copied);
    }

    free(ctx.src32);
    free(ctx.src24);
    free(ctx.dst32);
    free(ctx.dst8);
    free(ctx.packed8);
    DeleteObject(hbm);
    DeleteDC(hdc);
}

/* =========================================================================
 * 3. H21-S2-16: src/wic.cpp CreateBitmapFromSource probing & leak safety
 * ========================================================================= */
typedef struct MockWicSource {
    IWICBitmapSourceVtbl *lpVtbl;
    LONG refs;
    int return_bmp;
    void *protect_page;
    LONG child_refs;
} MockWicSource;

typedef struct MockWicBitmap {
    IWICBitmapVtbl *lpVtbl;
    MockWicSource *owner;
} MockWicBitmap;

static HRESULT WINAPI mb_qi(IWICBitmap *self, REFIID riid, void **ppv)
{
    (void)self; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mb_addref(IWICBitmap *self)
{
    MockWicBitmap *m = (MockWicBitmap *)self;
    return (ULONG)InterlockedIncrement(&m->owner->child_refs);
}
static ULONG WINAPI mb_release(IWICBitmap *self)
{
    MockWicBitmap *m = (MockWicBitmap *)self;
    return (ULONG)InterlockedDecrement(&m->owner->child_refs);
}
static HRESULT WINAPI mb_get_size(IWICBitmap *self, UINT *w, UINT *h) { (void)self; *w = 1; *h = 1; return S_OK; }
static HRESULT WINAPI mb_get_pf(IWICBitmap *self, WICPixelFormatGUID *g) { (void)self; *g = GUID_WICPixelFormat32bppBGRA; return S_OK; }
static HRESULT WINAPI mb_get_res(IWICBitmap *self, double *x, double *y) { (void)self; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI mb_copy_pal(IWICBitmap *self, IWICPalette *p) { (void)self; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI mb_copy_px(IWICBitmap *self, const WICRect *r, UINT s, UINT sz, BYTE *b) { (void)self; (void)r; (void)s; (void)sz; (void)b; return S_OK; }

static IWICBitmapVtbl g_mock_bmp_vtbl = {
    mb_qi, mb_addref, mb_release,
    mb_get_size, mb_get_pf, mb_get_res, mb_copy_pal, mb_copy_px,
    NULL, NULL, NULL
};
static MockWicBitmap g_mock_bmp = { &g_mock_bmp_vtbl, NULL };

static HRESULT WINAPI ms_qi(IWICBitmapSource *self, REFIID riid, void **ppv)
{
    MockWicSource *m = (MockWicSource *)self;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (m->return_bmp && IsEqualGUID(riid, &IID_IWICBitmap)) {
        if (m->protect_page) {
            DWORD oldp = 0;
            VirtualProtect(m->protect_page, 4096, PAGE_READONLY, &oldp);
        }
        g_mock_bmp.owner = m;
        InterlockedIncrement(&m->child_refs);
        *ppv = &g_mock_bmp;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IWICBitmapSource *self) { return (ULONG)InterlockedIncrement(&((MockWicSource *)self)->refs); }
static ULONG WINAPI ms_release(IWICBitmapSource *self) { return (ULONG)InterlockedDecrement(&((MockWicSource *)self)->refs); }
static HRESULT WINAPI ms_get_size(IWICBitmapSource *self, UINT *w, UINT *h) { (void)self; *w = 1; *h = 1; return S_OK; }
static HRESULT WINAPI ms_get_pf(IWICBitmapSource *self, WICPixelFormatGUID *g) { (void)self; *g = GUID_WICPixelFormat32bppBGRA; return S_OK; }
static HRESULT WINAPI ms_get_res(IWICBitmapSource *self, double *x, double *y) { (void)self; *x = 96; *y = 96; return S_OK; }
static HRESULT WINAPI ms_copy_pal(IWICBitmapSource *self, IWICPalette *p) { (void)self; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI ms_copy_px(IWICBitmapSource *self, const WICRect *r, UINT s, UINT sz, BYTE *b) { (void)self; (void)r; (void)s; (void)sz; (void)b; return S_OK; }

static IWICBitmapSourceVtbl g_mock_src_vtbl = {
    ms_qi, ms_addref, ms_release,
    ms_get_size, ms_get_pf, ms_get_res, ms_copy_pal, ms_copy_px
};

static void test_wic_create_from_source(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance WICImagingFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IWICBitmap *bmp = NULL;
    hr = IWICImagingFactory_CreateBitmap(fac, 2, 2, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
    CHECK(SUCCEEDED(hr) && bmp != NULL, "CreateBitmap hr=0x%lx", (unsigned long)hr);
    if (!bmp) { REL(fac); return; }

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro_page) {
        ULONG before = get_refcount(bmp);
        hr = IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)bmp,
                                                       WICBitmapNoCache, (IWICBitmap **)ro_page);
        ULONG after = get_refcount(bmp);
        CHECK(hr == E_INVALIDARG, "CreateBitmapFromSource(NoCache, RO) hr=0x%lx exp E_INVALIDARG", (unsigned long)hr);
        CHECK(after == before, "CreateBitmapFromSource(NoCache, RO) leaked ref: before=%lu after=%lu",
              (unsigned long)before, (unsigned long)after);

        hr = IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)bmp,
                                                       WICBitmapCacheOnLoad, (IWICBitmap **)ro_page);
        CHECK(hr == E_INVALIDARG, "CreateBitmapFromSource(CacheOnLoad, RO) hr=0x%lx exp E_INVALIDARG", (unsigned long)hr);
        VirtualFree(ro_page, 0, MEM_RELEASE);
    }

    /* Check *b zeroed at entry even when QI fails (WICBitmapNoCache -> E_NOTIMPL) */
    {
        MockWicSource src = { &g_mock_src_vtbl, 1, 0, NULL, 0 };
        IWICBitmap *out = (IWICBitmap *)(uintptr_t)0x1234;
        hr = IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)&src, WICBitmapNoCache, &out);
        CHECK(hr == E_NOTIMPL && out == NULL,
              "CreateBitmapFromSource(NoCache, non-bmp) hr=0x%lx out=%p", (unsigned long)hr, (void *)out);
    }

    /* Check mid-call page protection change (tt_poke fault) releases bm without leaking */
    {
        void *rw_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(rw_page != NULL, "VirtualAlloc PAGE_READWRITE");
        if (rw_page) {
            MockWicSource src = { &g_mock_src_vtbl, 1, 1, rw_page, 0 };
            hr = IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)&src,
                                                           WICBitmapNoCache, (IWICBitmap **)rw_page);
            CHECK(hr == E_INVALIDARG, "CreateBitmapFromSource mid-call RO hr=0x%lx exp E_INVALIDARG", (unsigned long)hr);
            CHECK(src.child_refs == 0, "CreateBitmapFromSource mid-call RO leaked child_refs=%ld", (long)src.child_refs);
            VirtualFree(rw_page, 0, MEM_RELEASE);
        }
    }

    /* Normal valid path */
    {
        IWICBitmap *out = NULL;
        hr = IWICImagingFactory_CreateBitmapFromSource(fac, (IWICBitmapSource *)bmp, WICBitmapNoCache, &out);
        CHECK(hr == S_OK && out != NULL, "CreateBitmapFromSource valid hr=0x%lx out=%p", (unsigned long)hr, (void *)out);
        REL(out);
    }

    REL(bmp);
    REL(fac);
}

/* =========================================================================
 * 4. H21-S4-04: src/console_output.cpp stack frame, >4M cells, >64 KiB ANSI
 * ========================================================================= */
static void console_title_fn(void *arg)
{
    int *ok = (int *)arg;
    BOOL r1 = SetConsoleTitleW(L"H21\x01\x07\x1f" L"TitleW");
    WCHAR got[128] = { 0 };
    DWORD n = GetConsoleTitleW(got, 128);
    BOOL r2 = SetConsoleTitleA("H21\x01\x07" "TitleA");
    if (r1 && r2 && n == 12 && memcmp(got, L"H21\x01\x07\x1fTitleW", 12 * sizeof(WCHAR)) == 0)
        *ok = 1;
}

static void test_console_output(void)
{
    int title_ok = 0;
    run_on_tight_stacks("H21-S4-04 SetConsoleTitleW/A", console_title_fn, &title_ok);
    CHECK(title_ok, "SetConsoleTitleW/A + GetConsoleTitleW mismatch");

    HANDLE hcsb = CreateConsoleScreenBuffer(GENERIC_READ | GENERIC_WRITE,
                                            FILE_SHARE_READ | FILE_SHARE_WRITE,
                                            NULL, CONSOLE_TEXTMODE_BUFFER, NULL);
    CHECK(hcsb != INVALID_HANDLE_VALUE, "CreateConsoleScreenBuffer err=%lu", GetLastError());
    if (hcsb != INVALID_HANDLE_VALUE) {
        /* Exceeds old MAX_CONSOLE_CELLS = 4 * 1024 * 1024 = 4,194,304 cells */
        COORD big = { 2048, 2050 };
        BOOL resized = SetConsoleScreenBufferSize(hcsb, big);
        CHECK(resized, "SetConsoleScreenBufferSize(2048x2050 > 4M cells) failed err=%lu", GetLastError());
        if (resized) {
            CONSOLE_SCREEN_BUFFER_INFO csbi;
            CHECK(GetConsoleScreenBufferInfo(hcsb, &csbi) &&
                  csbi.dwSize.X == 2048 && csbi.dwSize.Y == 2050,
                  "CSBI after >4M resize: %dx%d", csbi.dwSize.X, csbi.dwSize.Y);

            SMALL_RECT sr = { 0, 0, 7, 1 };
            COORD dst = { 0, 1 };
            CHAR_INFO fill;
            fill.Char.UnicodeChar = L' ';
            fill.Attributes = 0x07;
            CHECK(ScrollConsoleScreenBufferW(hcsb, &sr, NULL, dst, &fill),
                  "ScrollConsoleScreenBufferW on >4M buffer failed err=%lu", GetLastError());
        }

        /* Shrink back to normal before writing 128 KiB ANSI text */
        COORD small_sz = { 80, 25 };
        SetConsoleScreenBufferSize(hcsb, small_sz);
        size_t big_n = 131072;
        char *buf = (char *)malloc(big_n);
        CHECK(buf != NULL, "malloc 128K");
        if (buf) {
            memset(buf, 'A', big_n);
            DWORD wr = 0;
            BOOL wok = WriteConsoleA(hcsb, buf, (DWORD)big_n, &wr, NULL);
            CHECK(wok && wr == (DWORD)big_n, "WriteConsoleA 128K ok=%d wr=%lu err=%lu",
                  wok, (unsigned long)wr, GetLastError());
            free(buf);
        }

        /* Review #2: UTF-8 multi-byte sequence straddling 2048 B chunk boundary under CP_UTF8 */
        {
            COORD mb_sz = { 80, 40 };
            SetConsoleScreenBufferSize(hcsb, mb_sz);
            COORD origin = { 0, 0 };
            SetConsoleCursorPosition(hcsb, origin);
            UINT old_cp = GetConsoleOutputCP();
            SetConsoleOutputCP(CP_UTF8);
            char mb[2060];
            memset(mb, 'B', 2047);
            /* 3-byte UTF-8 U+20AC (Euro sign: E2 82 AC) straddling bytes 2047..2049 across 2048 B chunk */
            mb[2047] = (char)0xE2;
            mb[2048] = (char)0x82;
            mb[2049] = (char)0xAC;
            /* 2-byte UTF-8 U+00E9 (e-acute: C3 A9) immediately after */
            mb[2050] = (char)0xC3;
            mb[2051] = (char)0xA9;
            mb[2052] = 'Z';
            DWORD wr = 0;
            BOOL wok = WriteConsoleA(hcsb, mb, 2053, &wr, NULL);
            CHECK(wok && wr == 2053, "WriteConsoleA UTF-8 straddle 2048 ok=%d wr=%lu", wok, (unsigned long)wr);
            WCHAR out_ch[4] = { 0 };
            DWORD rd = 0;
            COORD at = { (SHORT)(2047 % 80), (SHORT)(2047 / 80) };
            CHECK(ReadConsoleOutputCharacterW(hcsb, out_ch, 3, at, &rd) && rd == 3 &&
                  out_ch[0] == 0x20AC && out_ch[1] == 0x00E9 && out_ch[2] == L'Z',
                  "UTF-8 2048-boundary decode got 0x%04x 0x%04x 0x%04x (rd=%lu)",
                  (unsigned)out_ch[0], (unsigned)out_ch[1], (unsigned)out_ch[2], (unsigned long)rd);
            if (old_cp) SetConsoleOutputCP(old_cp);
        }
        CloseHandle(hcsb);
    }
}

/* =========================================================================
 * 5. H21-S4-29 & S133-OPEN-2: src/comm.cpp empty BuildCommDCB & long port name
 * ========================================================================= */
static void test_comm_fixes(void)
{
    DCB d, d0;
    COMMTIMEOUTS to, to0;
    memset(&d0, 0x5A, sizeof d0);
    d0.DCBlength = sizeof d0;
    d0.BaudRate = 777;
    d0.ByteSize = 7;
    memset(&to0, 0x33, sizeof to0);
    to0.ReadIntervalTimeout = 1234;

    /* Empty string "" -> TRUE, LastError untouched, DCB & COMMTIMEOUTS untouched */
    d = d0; SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBA("", &d) && GetLastError() == 0xdeadbeef && memcmp(&d, &d0, sizeof d) == 0,
          "BuildCommDCBA(\"\") err=0x%lx baud=%lu", GetLastError(), (unsigned long)d.BaudRate);

    d = d0; SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBW(L"", &d) && GetLastError() == 0xdeadbeef && memcmp(&d, &d0, sizeof d) == 0,
          "BuildCommDCBW(L\"\") err=0x%lx baud=%lu", GetLastError(), (unsigned long)d.BaudRate);

    d = d0; to = to0; SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBAndTimeoutsA("", &d, &to) && GetLastError() == 0xdeadbeef &&
          memcmp(&d, &d0, sizeof d) == 0 && memcmp(&to, &to0, sizeof to) == 0,
          "BuildCommDCBAndTimeoutsA(\"\") err=0x%lx", GetLastError());

    d = d0; to = to0; SetLastError(0xdeadbeef);
    CHECK(BuildCommDCBAndTimeoutsW(L"", &d, &to) && GetLastError() == 0xdeadbeef &&
          memcmp(&d, &d0, sizeof d) == 0 && memcmp(&to, &to0, sizeof to) == 0,
          "BuildCommDCBAndTimeoutsW(L\"\") err=0x%lx", GetLastError());

    /* Whitespace-only " " still fails with ERROR_INVALID_PARAMETER (87) */
    d = d0; SetLastError(0xdeadbeef);
    CHECK(!BuildCommDCBA(" ", &d) && GetLastError() == ERROR_INVALID_PARAMETER &&
          memcmp(&d, &d0, sizeof d) == 0,
          "BuildCommDCBA(\" \") err=%lu", GetLastError());

    d = d0; SetLastError(0xdeadbeef);
    CHECK(!BuildCommDCBW(L" ", &d) && GetLastError() == ERROR_INVALID_PARAMETER &&
          memcmp(&d, &d0, sizeof d) == 0,
          "BuildCommDCBW(L\" \") err=%lu", GetLastError());

    /* Long \\?\ port name (>260 chars): must NOT fail with artificial 260-char ERROR_INVALID_PARAMETER */
    WCHAR longw[420];
    char longa[420];
    memcpy(longw, L"\\\\?\\COM999_", 11 * sizeof(WCHAR));
    memcpy(longa, "\\\\?\\COM999_", 11);
    for (int i = 11; i < 400; i++) {
        longw[i] = L'X';
        longa[i] = 'X';
    }
    longw[400] = 0;
    longa[400] = 0;

    COMMCONFIG cc;
    memset(&cc, 0, sizeof cc);
    DWORD sz = sizeof cc;
    SetLastError(0xdeadbeef);
    BOOL okw = GetDefaultCommConfigW(longw, &cc, &sz);
    DWORD errw = GetLastError();
    CHECK(!okw && errw == ERROR_FILE_NOT_FOUND,
          "GetDefaultCommConfigW(400-char) ok=%d err=%lu exp ERROR_FILE_NOT_FOUND(2)", okw, (unsigned long)errw);

    sz = sizeof cc;
    SetLastError(0xdeadbeef);
    BOOL oka = GetDefaultCommConfigA(longa, &cc, &sz);
    DWORD erra = GetLastError();
    CHECK(!oka && erra == ERROR_FILE_NOT_FOUND,
          "GetDefaultCommConfigA(400-char) ok=%d err=%lu exp ERROR_FILE_NOT_FOUND(2)", oka, (unsigned long)erra);

    SetLastError(0xdeadbeef);
    BOOL sw = SetDefaultCommConfigW(longw, &cc, sizeof cc);
    CHECK(!sw && GetLastError() == ERROR_FILE_NOT_FOUND,
          "SetDefaultCommConfigW(400-char) ok=%d err=%lu", sw, GetLastError());

    SetLastError(0xdeadbeef);
    BOOL sa = SetDefaultCommConfigA(longa, &cc, sizeof cc);
    CHECK(!sa && GetLastError() == ERROR_FILE_NOT_FOUND,
          "SetDefaultCommConfigA(400-char) ok=%d err=%lu", sa, GetLastError());
}

/* =========================================================================
 * 6. S133-OPEN-5: src/stdctrls.cpp EDIT ES_UPPERCASE / ES_LOWERCASE WM_SETTEXT
 * ========================================================================= */
static void test_edit_case_styles(void)
{
    WCHAR buf[64];
    char abuf[64];

    HWND hu = CreateWindowExW(0, L"EDIT", L"InitAbC1", WS_OVERLAPPED | ES_UPPERCASE,
                              0, 0, 100, 24, NULL, NULL, NULL, NULL);
    CHECK(hu != NULL, "CreateWindowExW EDIT ES_UPPERCASE");
    if (hu) {
        buf[0] = 0;
        GetWindowTextW(hu, buf, 64);
        CHECK(wcscmp(buf, L"INITABC1") == 0, "ES_UPPERCASE create got '%ls'", buf);
        SetWindowTextW(hu, L"abc123");
        buf[0] = 0;
        GetWindowTextW(hu, buf, 64);
        CHECK(wcscmp(buf, L"ABC123") == 0, "ES_UPPERCASE WM_SETTEXT got '%ls'", buf);
        DestroyWindow(hu);
    }

    HWND hl = CreateWindowExW(0, L"EDIT", L"InitAbC2", WS_OVERLAPPED | ES_LOWERCASE,
                              0, 0, 100, 24, NULL, NULL, NULL, NULL);
    CHECK(hl != NULL, "CreateWindowExW EDIT ES_LOWERCASE");
    if (hl) {
        buf[0] = 0;
        GetWindowTextW(hl, buf, 64);
        CHECK(wcscmp(buf, L"initabc2") == 0, "ES_LOWERCASE create got '%ls'", buf);
        SetWindowTextW(hl, L"XYZ789");
        buf[0] = 0;
        GetWindowTextW(hl, buf, 64);
        CHECK(wcscmp(buf, L"xyz789") == 0, "ES_LOWERCASE WM_SETTEXT got '%ls'", buf);
        DestroyWindow(hl);
    }

    /* Exact S133-WO-16 combo: ES_NUMBER | ES_UPPERCASE */
    HWND hnu = CreateWindowExW(0, L"EDIT", L"", WS_OVERLAPPED | ES_NUMBER | ES_UPPERCASE,
                               0, 0, 100, 24, NULL, NULL, NULL, NULL);
    CHECK(hnu != NULL, "CreateWindowExW EDIT ES_NUMBER|ES_UPPERCASE");
    if (hnu) {
        SetWindowTextW(hnu, L"abc123");
        buf[0] = 0;
        GetWindowTextW(hnu, buf, 64);
        CHECK(wcscmp(buf, L"ABC123") == 0, "ES_NUMBER|ES_UPPERCASE WM_SETTEXT got '%ls'", buf);
        DestroyWindow(hnu);
    }

    /* ANSI EDIT window with ES_UPPERCASE */
    HWND ha = CreateWindowExA(0, "EDIT", "aBc", WS_OVERLAPPED | ES_UPPERCASE,
                              0, 0, 100, 24, NULL, NULL, NULL, NULL);
    CHECK(ha != NULL, "CreateWindowExA EDIT ES_UPPERCASE");
    if (ha) {
        abuf[0] = 0;
        GetWindowTextA(ha, abuf, 64);
        CHECK(strcmp(abuf, "ABC") == 0, "ANSI ES_UPPERCASE create got '%s'", abuf);
        SetWindowTextA(ha, "mixEd9");
        abuf[0] = 0;
        GetWindowTextA(ha, abuf, 64);
        CHECK(strcmp(abuf, "MIXED9") == 0, "ANSI ES_UPPERCASE WM_SETTEXT got '%s'", abuf);
        DestroyWindow(ha);
    }
}

/* =========================================================================
 * 7. S133-OPEN-7: src/console_input.cpp ReadConsoleInputW/A on NUL handle
 * ========================================================================= */
static void test_console_nul_handle(void)
{
    HANDLE hNul = CreateFileW(L"NUL", GENERIC_READ | GENERIC_WRITE,
                              FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hNul != INVALID_HANDLE_VALUE, "CreateFileW(NUL) err=%lu", GetLastError());
    if (hNul == INVALID_HANDLE_VALUE) return;

    INPUT_RECORD rec;
    DWORD got = 99;
    SetLastError(0xdeadbeef);
    BOOL rw = ReadConsoleInputW(hNul, &rec, 1, &got);
    DWORD ew = GetLastError();
    CHECK(!rw && ew == ERROR_INVALID_FUNCTION,
          "ReadConsoleInputW(NUL) ok=%d err=%lu exp ERROR_INVALID_FUNCTION(1)", rw, (unsigned long)ew);

    got = 99;
    SetLastError(0xdeadbeef);
    BOOL ra = ReadConsoleInputA(hNul, &rec, 1, &got);
    DWORD ea = GetLastError();
    CHECK(!ra && ea == ERROR_INVALID_FUNCTION,
          "ReadConsoleInputA(NUL) ok=%d err=%lu exp ERROR_INVALID_FUNCTION(1)", ra, (unsigned long)ea);

    SetLastError(0xdeadbeef);
    CHECK(!FlushConsoleInputBuffer(hNul) && GetLastError() == ERROR_INVALID_HANDLE,
          "FlushConsoleInputBuffer(NUL) err=%lu exp 6", GetLastError());

    CONSOLE_SCREEN_BUFFER_INFO csbi;
    SetLastError(0xdeadbeef);
    CHECK(!GetConsoleScreenBufferInfo(hNul, &csbi) && GetLastError() == ERROR_INVALID_HANDLE,
          "GetConsoleScreenBufferInfo(NUL) err=%lu exp 6", GetLastError());

    COORD c0 = { 0, 0 };
    SetLastError(0xdeadbeef);
    CHECK(!SetConsoleCursorPosition(hNul, c0) && GetLastError() == ERROR_INVALID_HANDLE,
          "SetConsoleCursorPosition(NUL) err=%lu exp 6", GetLastError());

    CloseHandle(hNul);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, guard_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_dwrite_stack();
    test_gdi_dib_and_bits();
    test_wic_create_from_source();
    test_console_output();
    test_comm_fixes();
    test_edit_case_styles();
    test_console_nul_handle();

    CoUninitialize();
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        printf("TEST_H21_S2S4_S133W1_1440 FAILED (%d/%d checks failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H21_S2S4_S133W1_1440 OK (%d checks)\n", g_checks);
    return 0;
}
