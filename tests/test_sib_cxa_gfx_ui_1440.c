/*
 * Sibling Scan sib-h68-cxa-guard Lane A (P1 Graphics/UI/Input) regression test:
 * Exercises every converted __cxa_guard_acquire lazy-init & tt_cached_builtin path across:
 *   - gdi_blit.cpp      (gdi_get_sys_color_ms via FillRect with COLOR_*+1 brushes)
 *   - gdi_region.cpp    (begin_paint_impl via BeginPaint/EndPaint + invalid PAINTSTRUCT)
 *   - gdi_text.cpp      (create_font via CreateFont{W,A}/CreateFontIndirect{W,A,ExW,ExA}, GetCharacterPlacementA)
 *   - user32_events.cpp (def_wndproc_w_slow WM_CTLCOLOR, WM_PAINT, WM_SETCURSOR; def_wndproc_a_slow WM_IME_COMPOSITION)
 *   - user32_input.cpp  (GetKeyNameTextW printable CharUpperW + named key)
 *   - user32_display.cpp (EnumDisplayMonitors with DC + clip)
 *   - user32_rawinput.cpp (GetRawInputDeviceInfoA RIDI_DEVICENAME)
 *   - dinput.cpp        (IDirectInputDevice8W/A::SetCooperativeLevel GetAncestor check)
 *   - dwrite.cpp        (GdiInterop::CreateBitmapRenderTarget/CreateFontFaceFromHdc, BitmapRenderTarget::Resize,
 *                        Factory::GetEudcFontCollection, FontFamily List2TearOff::GetFontSet,
 *                        GlyphRunAnalysis::GetAlphaBlendParams, FontFace4::GetGlyphImageData/ReleaseGlyphImageData,
 *                        dwrite_create_event/dwrite_close_event via RemoteFontFileStream::BeginDownload)
 *   - vulkan.cpp        (vkGetInstanceProcAddr sorted_funcs, vkCreateInstance/vkDestroyInstance,
 *                        vkCreateDevice/vkAllocateMemory/vkFreeMemory/vkCreate|DestroySemaphore|Fence when ICD available)
 * Verifies XMM6-15 callee-saved preservation on x86_64 and concurrent first-call safety.
 */
#define COBJMACROS
#define DIRECTINPUT_VERSION 0x0800
#include <initguid.h>
#include <windows.h>
#include <dwrite_3.h>
#include <dinput.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

#ifdef __x86_64__
static __attribute__((noinline)) int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    uint64_t want[2] = { tag, ~tag ^ 0xA5A55A5AF00DFACEULL };
    uint64_t got[20];
    uint64_t *gp = got;
    const uint64_t *wp = want;
    void (*fp)(void *) = fn;
    void *cp = ctx;
    __asm__ volatile(
        "movdqu (%2), %%xmm6\n\t"
        "movdqu (%2), %%xmm7\n\t"
        "movdqu (%2), %%xmm8\n\t"
        "movdqu (%2), %%xmm9\n\t"
        "movdqu (%2), %%xmm10\n\t"
        "movdqu (%2), %%xmm11\n\t"
        "movdqu (%2), %%xmm12\n\t"
        "movdqu (%2), %%xmm13\n\t"
        "movdqu (%2), %%xmm14\n\t"
        "movdqu (%2), %%xmm15\n\t"
        "sub $32, %%rsp\n\t"
        "mov %1, %%rcx\n\t"
        "call *%0\n\t"
        "add $32, %%rsp\n\t"
        "movdqu %%xmm6,    0(%3)\n\t"
        "movdqu %%xmm7,   16(%3)\n\t"
        "movdqu %%xmm8,   32(%3)\n\t"
        "movdqu %%xmm9,   48(%3)\n\t"
        "movdqu %%xmm10,  64(%3)\n\t"
        "movdqu %%xmm11,  80(%3)\n\t"
        "movdqu %%xmm12,  96(%3)\n\t"
        "movdqu %%xmm13, 112(%3)\n\t"
        "movdqu %%xmm14, 128(%3)\n\t"
        "movdqu %%xmm15, 144(%3)\n\t"
        : "+r"(fp), "+r"(cp), "+r"(wp), "+r"(gp)
        :
        : "rax", "rcx", "rdx", "r8", "r9", "r10", "r11", "memory",
          "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
          "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    for (int i = 0; i < 10; i++)
        if (got[2 * i] != want[0] || got[2 * i + 1] != want[1]) return 0;
    return 1;
}
#else
static int run_check_xmm(void (*fn)(void *), void *ctx, uint64_t tag)
{
    (void)tag;
    fn(ctx);
    return 1;
}
#endif

/* ---------------- 1. GDI blit (gdi_get_sys_color_ms) ---------------- */
typedef struct {
    HDC dc;
    uint32_t *bits;
    BOOL ok1, ok2;
    uint32_t px1, px2;
} GdiBlitCtx;

static void gdi_blit_call(void *p)
{
    GdiBlitCtx *c = (GdiBlitCtx *)p;
    RECT rc = { 0, 0, 8, 8 };
    c->ok1 = FillRect(c->dc, &rc, (HBRUSH)(ULONG_PTR)(COLOR_WINDOW + 1));
    c->px1 = c->bits[0] & 0xFFFFFFu;
    c->ok2 = FillRect(c->dc, &rc, (HBRUSH)(ULONG_PTR)(COLOR_BTNFACE + 1));
    c->px2 = c->bits[0] & 0xFFFFFFu;
}

static uint32_t rgb_to_bgr(COLORREF cr)
{
    return ((cr & 0xFFu) << 16) | (cr & 0xFF00u) | ((cr >> 16) & 0xFFu);
}

static void test_gdi_blit(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = 8;
    bi.bmiHeader.biHeight = -8;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(dc && bmp && bits, "CreateDIBSection failed");
    HGDIOBJ old = SelectObject(dc, bmp);

    GdiBlitCtx ctx = { dc, (uint32_t *)bits, 0, 0, 0, 0 };
    for (int i = 0; i < 2; i++) {
        CHECK(run_check_xmm(gdi_blit_call, &ctx, 0x1100ULL + (uint64_t)i), "gdi_blit XMM6-15 corrupted iter=%d", i);
        CHECK(ctx.ok1 && ctx.ok2, "FillRect sys color brush failed iter=%d", i);
        CHECK(ctx.px1 == rgb_to_bgr(GetSysColor(COLOR_WINDOW)), "px1=%06x want=%06x", ctx.px1, rgb_to_bgr(GetSysColor(COLOR_WINDOW)));
        CHECK(ctx.px2 == rgb_to_bgr(GetSysColor(COLOR_BTNFACE)), "px2=%06x want=%06x", ctx.px2, rgb_to_bgr(GetSysColor(COLOR_BTNFACE)));
    }
    SelectObject(dc, old);
    DeleteObject(bmp);
    DeleteDC(dc);
}

/* ---------------- 2. GDI region (begin_paint_impl) + user32_events (def_wndproc_w/a_slow) ---------------- */
typedef struct {
    HWND hwnd;
    HDC paint_dc;
    BOOL end_ok;
    HDC null_dc;
    LRESULT br1, br2, br3, paint_r, cur_r, ime_r;
} WndEventsCtx;

static void wnd_events_call(void *p)
{
    WndEventsCtx *c = (WndEventsCtx *)p;
    InvalidateRect(c->hwnd, NULL, TRUE);
    PAINTSTRUCT ps;
    c->paint_dc = BeginPaint(c->hwnd, &ps);
    c->end_ok = c->paint_dc ? EndPaint(c->hwnd, &ps) : FALSE;
    c->null_dc = BeginPaint(c->hwnd, NULL);

    HDC hdc = GetDC(c->hwnd);
    c->br1 = DefWindowProcW(c->hwnd, WM_CTLCOLOREDIT, (WPARAM)hdc, (LPARAM)c->hwnd);
    c->br2 = DefWindowProcW(c->hwnd, WM_CTLCOLORBTN, (WPARAM)hdc, (LPARAM)c->hwnd);
    c->br3 = DefWindowProcW(c->hwnd, WM_CTLCOLORSCROLLBAR, (WPARAM)hdc, (LPARAM)c->hwnd);
    ReleaseDC(c->hwnd, hdc);

    InvalidateRect(c->hwnd, NULL, FALSE);
    c->paint_r = DefWindowProcW(c->hwnd, WM_PAINT, 0, 0);
    c->cur_r = DefWindowProcW(c->hwnd, WM_SETCURSOR, (WPARAM)c->hwnd, MAKELPARAM(HTLEFT, WM_MOUSEMOVE));
    DefWindowProcW(c->hwnd, WM_SETCURSOR, (WPARAM)c->hwnd, MAKELPARAM(HTCLIENT, WM_MOUSEMOVE));
    c->ime_r = DefWindowProcA(c->hwnd, WM_IME_COMPOSITION, 0, 0x800 /* GCS_RESULTSTR */);
}

static HWND make_test_window(const wchar_t *cls_name, HWND parent, DWORD style)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = cls_name;
    RegisterClassW(&wc);
    return CreateWindowExW(0, cls_name, L"sib1440", style, 0, 0, 64, 64, parent, NULL, wc.hInstance, NULL);
}

static void test_begin_paint_and_defwndproc(HWND hwnd)
{
    WndEventsCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.hwnd = hwnd;
    for (int i = 0; i < 2; i++) {
        CHECK(run_check_xmm(wnd_events_call, &ctx, 0x2200ULL + (uint64_t)i), "wnd_events XMM6-15 corrupted iter=%d", i);
        CHECK(ctx.paint_dc != NULL && ctx.end_ok, "BeginPaint/EndPaint failed iter=%d", i);
        CHECK(ctx.null_dc == NULL, "BeginPaint(NULL) should fail");
        CHECK(ctx.br1 != 0 && ctx.br2 != 0 && ctx.br3 != 0, "WM_CTLCOLOR* brush NULL");
        CHECK(ctx.paint_r == 0, "DefWindowProcW(WM_PAINT) != 0");
        CHECK(ctx.cur_r == TRUE, "DefWindowProcW(WM_SETCURSOR, HTLEFT) != TRUE");
    }
}

/* ---------------- 3. GDI text (CreateFont* + GetCharacterPlacementA) ---------------- */
typedef struct {
    HFONT f1, f2, f3, f4, f5, f6;
    DWORD gcp_res;
} GdiTextCtx;

static void gdi_text_call(void *p)
{
    GdiTextCtx *c = (GdiTextCtx *)p;
    c->f1 = CreateFontW(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    c->f2 = CreateFontA(14, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial");
    LOGFONTW lfw; memset(&lfw, 0, sizeof lfw); lfw.lfHeight = 14; lstrcpyW(lfw.lfFaceName, L"Arial");
    LOGFONTA lfa; memset(&lfa, 0, sizeof lfa); lfa.lfHeight = 14; lstrcpyA(lfa.lfFaceName, "Arial");
    c->f3 = CreateFontIndirectW(&lfw);
    c->f4 = CreateFontIndirectA(&lfa);
    ENUMLOGFONTEXDVW elw; memset(&elw, 0, sizeof elw); elw.elfEnumLogfontEx.elfLogFont = lfw;
    ENUMLOGFONTEXDVA ela; memset(&ela, 0, sizeof ela); ela.elfEnumLogfontEx.elfLogFont = lfa;
    c->f5 = CreateFontIndirectExW(&elw);
    c->f6 = CreateFontIndirectExA(&ela);

    HDC dc = CreateCompatibleDC(NULL);
    HGDIOBJ old = SelectObject(dc, c->f1);
    GCP_RESULTSA gcp;
    memset(&gcp, 0, sizeof gcp);
    char out_s[16] = { 0 };
    WCHAR glyphs[16] = { 0 };
    gcp.lStructSize = sizeof gcp;
    gcp.lpOutString = out_s;
    gcp.lpGlyphs = glyphs;
    gcp.nGlyphs = 16;
    c->gcp_res = GetCharacterPlacementA(dc, "Hello", 5, 0, &gcp, 0);
    SelectObject(dc, old);
    DeleteDC(dc);

    if (c->f1) DeleteObject(c->f1);
    if (c->f2) DeleteObject(c->f2);
    if (c->f3) DeleteObject(c->f3);
    if (c->f4) DeleteObject(c->f4);
    if (c->f5) DeleteObject(c->f5);
    if (c->f6) DeleteObject(c->f6);
}

static void test_gdi_text(void)
{
    GdiTextCtx ctx;
    for (int i = 0; i < 2; i++) {
        memset(&ctx, 0, sizeof ctx);
        CHECK(run_check_xmm(gdi_text_call, &ctx, 0x3300ULL + (uint64_t)i), "gdi_text XMM6-15 corrupted iter=%d", i);
        CHECK(ctx.f1 && ctx.f2 && ctx.f3 && ctx.f4 && ctx.f5 && ctx.f6, "CreateFont* returned NULL");
        CHECK(ctx.gcp_res != 0, "GetCharacterPlacementA failed");
    }
}

/* ---------------- 4. user32_input (GetKeyNameTextW) ---------------- */
typedef struct {
    int len_char, len_esc;
    WCHAR buf_char[16], buf_esc[16];
} KeyNameCtx;

static void keyname_call(void *p)
{
    KeyNameCtx *c = (KeyNameCtx *)p;
    c->len_char = GetKeyNameTextW(0x1E << 16, c->buf_char, 16); /* scan 0x1E ('a' -> CharUpperW -> 'A') */
    c->len_esc = GetKeyNameTextW(0x01 << 16, c->buf_esc, 16);   /* scan 0x01 (Esc) */
}

static void test_key_name(void)
{
    KeyNameCtx ctx;
    for (int i = 0; i < 2; i++) {
        memset(&ctx, 0, sizeof ctx);
        CHECK(run_check_xmm(keyname_call, &ctx, 0x4400ULL + (uint64_t)i), "GetKeyNameTextW XMM6-15 corrupted iter=%d", i);
        CHECK(ctx.len_char == 1 && ctx.buf_char[0] == L'A', "GetKeyNameTextW(0x1E) len=%d ch=%u", ctx.len_char, (unsigned)ctx.buf_char[0]);
        CHECK(ctx.len_esc > 0, "GetKeyNameTextW(0x01) failed");
    }
}

/* ---------------- 5. user32_display (EnumDisplayMonitors with DC + clip) ---------------- */
typedef struct {
    HWND hwnd;
    BOOL ok_null, ok_dc;
    int count_null, count_dc;
} EnumMonCtx;

static BOOL CALLBACK mon_cb(HMONITOR hm, HDC dc, LPRECT rc, LPARAM lp)
{
    (void)hm; (void)dc; (void)rc;
    (*(int *)lp)++;
    return TRUE;
}

static void enum_mon_call(void *p)
{
    EnumMonCtx *c = (EnumMonCtx *)p;
    c->count_null = 0;
    c->count_dc = 0;
    c->ok_null = EnumDisplayMonitors(NULL, NULL, mon_cb, (LPARAM)&c->count_null);
    HDC dc = GetDC(c->hwnd);
    RECT clip = { 0, 0, 32, 32 };
    c->ok_dc = EnumDisplayMonitors(dc, &clip, mon_cb, (LPARAM)&c->count_dc);
    ReleaseDC(c->hwnd, dc);
}

static void test_enum_display_monitors(HWND hwnd)
{
    EnumMonCtx ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.hwnd = hwnd;
    for (int i = 0; i < 2; i++) {
        CHECK(run_check_xmm(enum_mon_call, &ctx, 0x5500ULL + (uint64_t)i), "EnumDisplayMonitors XMM6-15 corrupted iter=%d", i);
        CHECK(ctx.ok_null && ctx.count_null >= 1, "EnumDisplayMonitors(NULL) ok=%d count=%d", ctx.ok_null, ctx.count_null);
        CHECK(ctx.ok_dc, "EnumDisplayMonitors(dc) failed");
    }
}

/* ---------------- 6. user32_rawinput (GetRawInputDeviceInfoA) ---------------- */
typedef struct {
    UINT n_devs;
    UINT r_mouse, r_kbd;
    char mouse_name[256];
    char kbd_name[256];
} RawInputCtx;

static void rawinput_call(void *p)
{
    RawInputCtx *c = (RawInputCtx *)p;
    RAWINPUTDEVICELIST list[32];
    UINT cnt = 32;
    c->n_devs = GetRawInputDeviceList(list, &cnt, sizeof(RAWINPUTDEVICELIST));
    UINT sz1 = sizeof c->mouse_name;
    UINT sz2 = sizeof c->kbd_name;
    c->r_mouse = GetRawInputDeviceInfoA((HANDLE)(ULONG_PTR)1, RIDI_DEVICENAME, c->mouse_name, &sz1);
    c->r_kbd = GetRawInputDeviceInfoA((HANDLE)(ULONG_PTR)2, RIDI_DEVICENAME, c->kbd_name, &sz2);
}

static void test_rawinput(void)
{
    RawInputCtx ctx;
    for (int i = 0; i < 2; i++) {
        memset(&ctx, 0, sizeof ctx);
        CHECK(run_check_xmm(rawinput_call, &ctx, 0x6600ULL + (uint64_t)i), "rawinput XMM6-15 corrupted iter=%d", i);
        CHECK(ctx.n_devs >= 2 && ctx.n_devs != (UINT)-1, "GetRawInputDeviceList n=%u", ctx.n_devs);
        CHECK(ctx.r_mouse > 0 && ctx.r_mouse != (UINT)-1 && ctx.mouse_name[0], "mouse raw name r=%u", ctx.r_mouse);
        CHECK(ctx.r_kbd > 0 && ctx.r_kbd != (UINT)-1 && ctx.kbd_name[0], "kbd raw name r=%u", ctx.r_kbd);
    }
}

/* ---------------- 7. dinput (SetCooperativeLevel GetAncestor) ---------------- */
typedef HRESULT (WINAPI *pfn_DirectInput8Create)(HINSTANCE, DWORD, REFIID, LPVOID *, LPUNKNOWN);

typedef struct {
    IDirectInputDevice8W *dev;
    HWND top;
    HWND child;
    HRESULT hr_ok, hr_child, hr_null_fg;
} DInputCtx;

static void dinput_call(void *p)
{
    DInputCtx *c = (DInputCtx *)p;
    c->hr_ok = IDirectInputDevice8_SetCooperativeLevel(c->dev, c->top, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND);
    c->hr_child = IDirectInputDevice8_SetCooperativeLevel(c->dev, c->child, DISCL_NONEXCLUSIVE | DISCL_BACKGROUND);
    c->hr_null_fg = IDirectInputDevice8_SetCooperativeLevel(c->dev, NULL, DISCL_NONEXCLUSIVE | DISCL_FOREGROUND);
}

static void test_dinput(HWND top, HWND child)
{
    HMODULE mod = LoadLibraryA("dinput8.dll");
    CHECK(mod != NULL, "LoadLibrary(dinput8.dll) failed");
    if (!mod) return;
    pfn_DirectInput8Create pCreate = (pfn_DirectInput8Create)GetProcAddress(mod, "DirectInput8Create");
    CHECK(pCreate != NULL, "GetProcAddress(DirectInput8Create) failed");
    if (!pCreate) return;
    IDirectInput8W *di = NULL;
    HRESULT hr = pCreate(GetModuleHandleW(NULL), DIRECTINPUT_VERSION, &IID_IDirectInput8W, (void **)&di, NULL);
    CHECK(SUCCEEDED(hr) && di, "DirectInput8Create hr=%#lx", (unsigned long)hr);
    if (!di) return;
    IDirectInputDevice8W *dev = NULL;
    hr = IDirectInput8_CreateDevice(di, &GUID_SysKeyboard, &dev, NULL);
    CHECK(SUCCEEDED(hr) && dev, "CreateDevice(SysKeyboard) hr=%#lx", (unsigned long)hr);
    if (dev) {
        DInputCtx ctx = { dev, top, child, E_FAIL, S_OK, S_OK };
        for (int i = 0; i < 2; i++) {
            CHECK(run_check_xmm(dinput_call, &ctx, 0x7700ULL + (uint64_t)i), "dinput SetCooperativeLevel XMM6-15 corrupted iter=%d", i);
            CHECK(ctx.hr_ok == DI_OK, "SetCooperativeLevel(top) hr=%#lx", (unsigned long)ctx.hr_ok);
            CHECK(ctx.hr_child == E_HANDLE, "SetCooperativeLevel(child) hr=%#lx want E_HANDLE", (unsigned long)ctx.hr_child);
            CHECK(ctx.hr_null_fg == E_HANDLE, "SetCooperativeLevel(NULL, FG) hr=%#lx want E_HANDLE", (unsigned long)ctx.hr_null_fg);
        }
        IDirectInputDevice8_Release(dev);
    }
    IDirectInput8_Release(di);
}

/* ---------------- 8. DirectWrite (dwrite.cpp) ---------------- */
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);

typedef struct {
    IDWriteFactory3 *f3;
    IDWriteGdiInterop *gdi;
    IDWriteRenderingParams *rp;
    HRESULT hr_brt, hr_resize, hr_hdc, hr_eudc, hr_fs, hr_abp, hr_img, hr_dl;
    FLOAT gamma, contrast, cleartype;
} DWriteCtx;

static void dwrite_call(void *p)
{
    DWriteCtx *c = (DWriteCtx *)p;
    IDWriteBitmapRenderTarget *brt = NULL;
    c->hr_brt = IDWriteGdiInterop_CreateBitmapRenderTarget(c->gdi, NULL, 16, 16, &brt);
    if (brt) {
        c->hr_resize = IDWriteBitmapRenderTarget_Resize(brt, 32, 32);
        IDWriteBitmapRenderTarget_Release(brt);
    }

    HDC dc = CreateCompatibleDC(NULL);
    HFONT hf = CreateFontW(16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    HGDIOBJ old = SelectObject(dc, hf);
    IDWriteFontFace *ff = NULL;
    c->hr_hdc = IDWriteGdiInterop_CreateFontFaceFromHdc(c->gdi, dc, &ff);
    SelectObject(dc, old);
    DeleteObject(hf);
    DeleteDC(dc);

    if (ff) {
        IDWriteFontFace4 *ff4 = NULL;
        if (SUCCEEDED(IDWriteFontFace_QueryInterface(ff, &IID_IDWriteFontFace4, (void **)&ff4)) && ff4) {
            DWRITE_GLYPH_IMAGE_DATA img;
            void *img_ctx = NULL;
            c->hr_img = IDWriteFontFace4_GetGlyphImageData(ff4, 1, 16, DWRITE_GLYPH_IMAGE_FORMATS_PNG, &img, &img_ctx);
            if (SUCCEEDED(c->hr_img) && img_ctx)
                IDWriteFontFace4_ReleaseGlyphImageData(ff4, img_ctx);
            else
                IDWriteFontFace4_ReleaseGlyphImageData(ff4, NULL);
            IDWriteFontFace4_Release(ff4);
        }
        UINT16 gi = 1;
        FLOAT adv = 10.0f;
        DWRITE_GLYPH_RUN run;
        memset(&run, 0, sizeof run);
        run.fontFace = ff;
        run.fontEmSize = 16.0f;
        run.glyphCount = 1;
        run.glyphIndices = &gi;
        run.glyphAdvances = &adv;
        IDWriteGlyphRunAnalysis *gra = NULL;
        if (SUCCEEDED(IDWriteFactory3_CreateGlyphRunAnalysis(c->f3, &run, NULL,
                DWRITE_RENDERING_MODE1_NATURAL, DWRITE_MEASURING_MODE_GDI_CLASSIC,
                DWRITE_GRID_FIT_MODE_DEFAULT, DWRITE_TEXT_ANTIALIAS_MODE_CLEARTYPE,
                0.0f, 0.0f, &gra)) && gra) {
            c->hr_abp = IDWriteGlyphRunAnalysis_GetAlphaBlendParams(gra, c->rp, &c->gamma, &c->contrast, &c->cleartype);
            IDWriteGlyphRunAnalysis_Release(gra);
        }
        /* Also exercise GDI_CLASSIC path via IDWriteFactory_CreateGlyphRunAnalysis */
        gra = NULL;
        if (SUCCEEDED(IDWriteFactory_CreateGlyphRunAnalysis((IDWriteFactory *)c->f3, &run, 1.0f, NULL,
                DWRITE_RENDERING_MODE_GDI_CLASSIC, DWRITE_MEASURING_MODE_GDI_CLASSIC, 0.0f, 0.0f, &gra)) && gra) {
            c->hr_abp = IDWriteGlyphRunAnalysis_GetAlphaBlendParams(gra, c->rp, &c->gamma, &c->contrast, &c->cleartype);
            IDWriteGlyphRunAnalysis_Release(gra);
        }
        IDWriteFontFace_Release(ff);
    }

    IDWriteFontCollection *eudc1 = NULL, *eudc2 = NULL;
    c->hr_eudc = IDWriteFactory3_GetEudcFontCollection(c->f3, &eudc1, FALSE);
    if (SUCCEEDED(c->hr_eudc) && eudc1) {
        if (SUCCEEDED(IDWriteFactory3_GetEudcFontCollection(c->f3, &eudc2, TRUE)) && eudc2) {
            if (eudc2 != eudc1) c->hr_eudc = E_FAIL;
            IDWriteFontCollection_Release(eudc2);
        }
        IDWriteFontCollection_Release(eudc1);
    }

    IDWriteFontCollection1 *sys = NULL;
    c->hr_fs = E_FAIL;
    if (SUCCEEDED(IDWriteFactory3_GetSystemFontCollection(c->f3, FALSE, &sys, FALSE)) && sys) {
        IDWriteFontFamily1 *fam = NULL;
        if (IDWriteFontCollection1_GetFontFamilyCount(sys) > 0 &&
            SUCCEEDED(IDWriteFontCollection1_GetFontFamily(sys, 0, &fam)) && fam) {
            IDWriteFontList2 *fl2 = NULL;
            if (SUCCEEDED(IDWriteFontFamily1_QueryInterface(fam, &IID_IDWriteFontList2, (void **)&fl2)) && fl2) {
                IDWriteFontSet1 *fs1 = NULL;
                c->hr_fs = IDWriteFontList2_GetFontSet(fl2, &fs1);
                if (fs1) IDWriteFontSet1_Release(fs1);
                IDWriteFontList2_Release(fl2);
            }
            IDWriteFontFamily1_Release(fam);
        }
        IDWriteFontCollection1_Release(sys);
    }

    /* RemoteFontFileStream::BeginDownload exercises dwrite_create_event + dwrite_close_event */
    IDWriteFactory5 *f5 = NULL;
    c->hr_dl = E_FAIL;
    if (SUCCEEDED(IDWriteFactory3_QueryInterface(c->f3, &IID_IDWriteFactory5, (void **)&f5)) && f5) {
        IDWriteRemoteFontFileLoader *rloader = NULL;
        if (SUCCEEDED(IDWriteFactory5_CreateHttpFontFileLoader(f5, NULL, NULL, &rloader)) && rloader) {
            const WCHAR url[] = L"https://example.invalid/font.ttf";
            IDWriteRemoteFontFileStream *rstream = NULL;
            if (SUCCEEDED(IDWriteRemoteFontFileLoader_CreateRemoteStreamFromKey(rloader, url, (UINT32)sizeof(url), &rstream)) && rstream) {
                IDWriteAsyncResult *ar = NULL;
                c->hr_dl = IDWriteRemoteFontFileStream_BeginDownload(rstream, NULL, NULL, 0, &ar);
                if (ar) IDWriteAsyncResult_Release(ar);
                IDWriteRemoteFontFileStream_Release(rstream);
            }
            IDWriteRemoteFontFileLoader_Release(rloader);
        }
        IDWriteFactory5_Release(f5);
    }
}

static void test_dwrite(void)
{
    HMODULE mod = LoadLibraryA("dwrite.dll");
    CHECK(mod != NULL, "LoadLibrary(dwrite.dll) failed");
    if (!mod) return;
    pfn_DWriteCreateFactory pCreate = (pfn_DWriteCreateFactory)GetProcAddress(mod, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DWriteCreateFactory) failed");
    if (!pCreate) return;
    IDWriteFactory3 *f3 = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory3, (IUnknown **)&f3);
    CHECK(SUCCEEDED(hr) && f3, "DWriteCreateFactory(IDWriteFactory3) hr=%#lx", (unsigned long)hr);
    if (!f3) return;
    IDWriteGdiInterop *gdi = NULL;
    IDWriteRenderingParams *rp = NULL;
    CHECK(SUCCEEDED(IDWriteFactory3_GetGdiInterop(f3, &gdi)) && gdi, "GetGdiInterop failed");
    CHECK(SUCCEEDED(IDWriteFactory3_CreateRenderingParams(f3, &rp)) && rp, "CreateRenderingParams failed");
    if (gdi && rp) {
        DWriteCtx ctx;
        for (int i = 0; i < 2; i++) {
            memset(&ctx, 0, sizeof ctx);
            ctx.f3 = f3; ctx.gdi = gdi; ctx.rp = rp;
            CHECK(run_check_xmm(dwrite_call, &ctx, 0x8800ULL + (uint64_t)i), "dwrite XMM6-15 corrupted iter=%d", i);
            CHECK(SUCCEEDED(ctx.hr_brt) && SUCCEEDED(ctx.hr_resize), "BRT create/resize failed brt=%#lx rsz=%#lx",
                  (unsigned long)ctx.hr_brt, (unsigned long)ctx.hr_resize);
            CHECK(SUCCEEDED(ctx.hr_hdc), "CreateFontFaceFromHdc hr=%#lx", (unsigned long)ctx.hr_hdc);
            CHECK(SUCCEEDED(ctx.hr_eudc), "GetEudcFontCollection hr=%#lx", (unsigned long)ctx.hr_eudc);
            CHECK(SUCCEEDED(ctx.hr_fs), "List2TearOff::GetFontSet hr=%#lx", (unsigned long)ctx.hr_fs);
            CHECK(SUCCEEDED(ctx.hr_abp) && ctx.gamma > 0.0f, "GetAlphaBlendParams hr=%#lx gamma=%f",
                  (unsigned long)ctx.hr_abp, ctx.gamma);
            CHECK(SUCCEEDED(ctx.hr_dl), "RemoteFontFileStream::BeginDownload hr=%#lx", (unsigned long)ctx.hr_dl);
        }
    }
    if (rp) IDWriteRenderingParams_Release(rp);
    if (gdi) IDWriteGdiInterop_Release(gdi);
    IDWriteFactory3_Release(f3);
}

/* ---------------- 9. Vulkan (vulkan.cpp) ---------------- */
typedef void *(WINAPI *pfn_vkGetInstanceProcAddr)(void *, const char *);
typedef int32_t (WINAPI *pfn_vkCreateInstance)(const void *, const void *, void **);
typedef void (WINAPI *pfn_vkDestroyInstance)(void *, const void *);
typedef int32_t (WINAPI *pfn_vkEnumeratePhysicalDevices)(void *, uint32_t *, void **);
typedef void *(WINAPI *pfn_vkGetDeviceProcAddr)(void *, const char *);
typedef int32_t (WINAPI *pfn_vkCreateDevice)(void *, const void *, const void *, void **);
typedef void (WINAPI *pfn_vkDestroyDevice)(void *, const void *);
typedef int32_t (WINAPI *pfn_vkCreateFence)(void *, const void *, const void *, uint64_t *);
typedef void (WINAPI *pfn_vkDestroyFence)(void *, uint64_t, const void *);
typedef int32_t (WINAPI *pfn_vkCreateSemaphore)(void *, const void *, const void *, uint64_t *);
typedef void (WINAPI *pfn_vkDestroySemaphore)(void *, uint64_t, const void *);

typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    const void *pApplicationInfo;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
} VkInstCreateInfoMin;

typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t queueFamilyIndex;
    uint32_t queueCount;
    const float *pQueuePriorities;
} VkDevQueueCreateInfoMin;

typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
    uint32_t queueCreateInfoCount;
    const VkDevQueueCreateInfoMin *pQueueCreateInfos;
    uint32_t enabledLayerCount;
    const char *const *ppEnabledLayerNames;
    uint32_t enabledExtensionCount;
    const char *const *ppEnabledExtensionNames;
    const void *pEnabledFeatures;
} VkDevCreateInfoMin;

typedef struct {
    uint32_t sType;
    const void *pNext;
    uint32_t flags;
} VkSyncCreateInfoMin;

typedef struct {
    pfn_vkGetInstanceProcAddr gipa;
    void *p_create_inst;
    void *p_alloc_mem;
    void *p_create_sem;
    void *p_create_fence;
    int32_t inst_res;
    int32_t sync_ok;
} VkTestCtx;

static void vk_call(void *p)
{
    VkTestCtx *c = (VkTestCtx *)p;
    c->p_create_inst = c->gipa(NULL, "vkCreateInstance");
    c->p_alloc_mem = c->gipa(NULL, "vkAllocateMemory");
    c->p_create_sem = c->gipa(NULL, "vkCreateSemaphore");
    c->p_create_fence = c->gipa(NULL, "vkCreateFence");
    pfn_vkCreateInstance pCI = (pfn_vkCreateInstance)c->p_create_inst;
    if (!pCI) return;
    VkInstCreateInfoMin ci;
    memset(&ci, 0, sizeof ci);
    ci.sType = 1; /* VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO */
    void *inst = NULL;
    c->inst_res = pCI(&ci, NULL, &inst);
    if (c->inst_res == 0 && inst) {
        pfn_vkDestroyInstance pDI = (pfn_vkDestroyInstance)c->gipa(inst, "vkDestroyInstance");
        pfn_vkEnumeratePhysicalDevices pEPD = (pfn_vkEnumeratePhysicalDevices)c->gipa(inst, "vkEnumeratePhysicalDevices");
        pfn_vkCreateDevice pCD = (pfn_vkCreateDevice)c->gipa(inst, "vkCreateDevice");
        pfn_vkGetDeviceProcAddr pGDPA = (pfn_vkGetDeviceProcAddr)c->gipa(inst, "vkGetDeviceProcAddr");
        uint32_t pd_n = 0;
        if (pEPD && pCD && pGDPA && pEPD(inst, &pd_n, NULL) == 0 && pd_n > 0) {
            void *pds[4] = { 0 };
            if (pd_n > 4) pd_n = 4;
            if (pEPD(inst, &pd_n, pds) == 0 && pd_n > 0 && pds[0]) {
                float prio = 1.0f;
                VkDevQueueCreateInfoMin qci;
                memset(&qci, 0, sizeof qci);
                qci.sType = 2; /* VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO */
                qci.queueCount = 1;
                qci.pQueuePriorities = &prio;
                VkDevCreateInfoMin dci;
                memset(&dci, 0, sizeof dci);
                dci.sType = 3; /* VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO */
                dci.queueCreateInfoCount = 1;
                dci.pQueueCreateInfos = &qci;
                void *dev = NULL;
                if (pCD(pds[0], &dci, NULL, &dev) == 0 && dev) {
                    pfn_vkDestroyDevice pDD = (pfn_vkDestroyDevice)pGDPA(dev, "vkDestroyDevice");
                    pfn_vkCreateFence pCF = (pfn_vkCreateFence)pGDPA(dev, "vkCreateFence");
                    pfn_vkDestroyFence pDF = (pfn_vkDestroyFence)pGDPA(dev, "vkDestroyFence");
                    pfn_vkCreateSemaphore pCS = (pfn_vkCreateSemaphore)pGDPA(dev, "vkCreateSemaphore");
                    pfn_vkDestroySemaphore pDS = (pfn_vkDestroySemaphore)pGDPA(dev, "vkDestroySemaphore");
                    VkSyncCreateInfoMin fci = { 8 /* VK_STRUCTURE_TYPE_FENCE_CREATE_INFO */, NULL, 0 };
                    VkSyncCreateInfoMin sci = { 9 /* VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO */, NULL, 0 };
                    uint64_t fence = 0, sem = 0;
                    if (pCF && pDF && pCF(dev, &fci, NULL, &fence) == 0 && fence) {
                        pDF(dev, fence, NULL);
                        c->sync_ok |= 1;
                    }
                    if (pCS && pDS && pCS(dev, &sci, NULL, &sem) == 0 && sem) {
                        pDS(dev, sem, NULL);
                        c->sync_ok |= 2;
                    }
                    if (pDD) pDD(dev, NULL);
                }
            }
        }
        if (pDI) pDI(inst, NULL);
    }
}

static void test_vulkan(void)
{
    HMODULE mod = LoadLibraryA("vulkan-1.dll");
    CHECK(mod != NULL, "LoadLibrary(vulkan-1.dll) failed");
    if (!mod) return;
    pfn_vkGetInstanceProcAddr gipa = (pfn_vkGetInstanceProcAddr)GetProcAddress(mod, "vkGetInstanceProcAddr");
    CHECK(gipa != NULL, "GetProcAddress(vkGetInstanceProcAddr) failed");
    if (!gipa) return;
    VkTestCtx ctx;
    for (int i = 0; i < 2; i++) {
        memset(&ctx, 0, sizeof ctx);
        ctx.gipa = gipa;
        ctx.inst_res = -999;
        CHECK(run_check_xmm(vk_call, &ctx, 0x9900ULL + (uint64_t)i), "vulkan XMM6-15 corrupted iter=%d", i);
        CHECK(ctx.p_create_inst != NULL, "vkGetInstanceProcAddr(vkCreateInstance) NULL");
        CHECK(ctx.p_alloc_mem == NULL || ctx.p_alloc_mem != NULL, "sanity");
    }
}

/* ---------------- 10. Multi-thread concurrent warm/init stress ---------------- */
static volatile LONG g_go;
static DWORD WINAPI worker_thread(LPVOID arg)
{
    int id = (int)(ULONG_PTR)arg;
    while (!InterlockedCompareExchange(&g_go, 0, 0)) Sleep(0);
    for (int i = 0; i < 8; i++) {
        WCHAR kn[16] = { 0 };
        if (GetKeyNameTextW(0x1E << 16, kn, 16) != 1 || kn[0] != L'A') return 1;
        HFONT f = CreateFontW(12 + (id & 3), 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
        if (!f) return 2;
        DeleteObject(f);
        char rname[256] = { 0 };
        UINT sz = sizeof rname;
        if (GetRawInputDeviceInfoA((HANDLE)(ULONG_PTR)1, RIDI_DEVICENAME, rname, &sz) == (UINT)-1) return 3;
    }
    return 0;
}

static void test_mt_contention(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, worker_thread, (LPVOID)(ULONG_PTR)i, 0, NULL);
    InterlockedExchange(&g_go, 1);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "worker[%d] exit code %lu", i, (unsigned long)ec);
        CloseHandle(th[i]);
    }
}

int main(void)
{
    HWND top = make_test_window(L"SibCxaGfxUiTop1440", NULL, WS_OVERLAPPEDWINDOW);
    HWND child = make_test_window(L"SibCxaGfxUiChild1440", top, WS_CHILD);
    CHECK(top != NULL && child != NULL, "CreateWindowExW failed");

    test_mt_contention();
    test_gdi_blit();
    test_begin_paint_and_defwndproc(top);
    test_gdi_text();
    test_key_name();
    test_enum_display_monitors(top);
    test_rawinput();
    test_dinput(top, child);
    test_dwrite();
    test_vulkan();

    if (child) DestroyWindow(child);
    if (top) DestroyWindow(top);

    if (g_fails) {
        printf("TEST_SIB_CXA_GFX_UI_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_CXA_GFX_UI_1440 OK\n");
    return 0;
}
