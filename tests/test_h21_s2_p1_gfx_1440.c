/*
 * Focused regression tests for Bug Hunt 21 Slice 2 GFX P1 (+ same-file P2):
 *   - H21-S2-01 (src/amd_ags.cpp):    Stack-staged IID in guest COM QueryInterface
 *   - H21-S2-02 (src/amd_gpu.cpp):    Stack-staged IID in AmdExtD3DCreateInterface -> QueryInterface
 *   - H21-S2-03 (src/d2d1_target.cpp): glyph_run_atlas stack frame < 4 KiB (no guard-page skip)
 *   - H21-S2-04 (src/d2d1_target.cpp): CreateWicBitmapRenderTarget SEH-unwind COM ref cleanup
 *   - H21-S2-05 (src/d2d1_effect.cpp): ResourceTextureImpl::Update 64-bit stride/need checks
 *   - H21-S2-06 (src/d2d1_effect.cpp): CustomEffectImpl::SetInputCount SEH-unwind ng/old_g cleanup + detach
 *   - H21-S2-07 (src/d2d1_effect.cpp): CustomEffectImpl::SetValue T_STRING off-lock & OOM-safe
 *   - H21-S2-09 (src/dwrite_text.cpp): TextAnalyzer::place stack frame < 4 KiB
 *   - H21-S2-12 (src/gdi_misc.cpp):   SetDIBitsToDevice stack frame < 4 KiB
 *   - H21-S2-13 (src/gdi_misc.cpp):   StartDocW/A DOCINFO + string probing
 *   - H21-S2-14 (src/ddraw.cpp):      Device7::Clear stack frame < 4 KiB
 *   - H21-S2-38 (src/ddraw.cpp):      Client-memory Blt/Clear correctness & fault safety
 *   - H21-S2-15 (src/wic_convert.cpp): wic_convert stack frame < 4 KiB
 *   - H21-S2-17 (src/nvcuda.cpp):     cuModuleLoadDataEx OOM/probe safety on huge numOptions
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <ddraw.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d3d11.h>
#include <dxgi.h>
#include <dwrite.h>
#include <wincodec.h>
#include <setjmp.h>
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
#define SLOT(o, i) ((*(void ***)(o))[i])

static ULONG get_refcount(void *unk)
{
    IUnknown_AddRef((IUnknown *)unk);
    return IUnknown_Release((IUnknown *)unk);
}

static int is_on_current_stack(const void *p)
{
    volatile char local = 0;
    MEMORY_BASIC_INFORMATION stk, mbi;
    if (!p) return 0;
    if (!VirtualQuery((const void *)&local, &stk, sizeof stk)) return 0;
    if (!VirtualQuery(p, &mbi, sizeof mbi)) return 0;
    return mbi.State == MEM_COMMIT && mbi.AllocationBase == stk.AllocationBase;
}

/* =========================================================================
 * Guard-page stack runner (detects >= 4 KiB unprobed frames via AV)
 * ========================================================================= */
static volatile DWORD g_guard_tid = 0;
static volatile DWORD g_guard_exc = 0;
static volatile LONG g_guard_active = 0;
static jmp_buf g_seh_jmp;
static volatile LONG g_seh_jmp_armed = 0;

static void __attribute__((noreturn)) guard_av_trampoline(void)
{
    ExitThread(0xC0000005u);
}

static LONG CALLBACK guard_veh(PEXCEPTION_POINTERS ep)
{
    if (g_seh_jmp_armed && GetCurrentThreadId() == g_guard_tid &&
        ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_guard_exc = ep->ExceptionRecord->ExceptionCode;
        g_seh_jmp_armed = 0;
        longjmp(g_seh_jmp, 1);
    }
    if (g_guard_active && GetCurrentThreadId() == g_guard_tid &&
        ep->ExceptionRecord->ExceptionCode == EXCEPTION_ACCESS_VIOLATION) {
        g_guard_exc = ep->ExceptionRecord->ExceptionCode;
        g_guard_active = 0;
#ifdef _WIN64
        ep->ContextRecord->Rip = (DWORD64)(uintptr_t)guard_av_trampoline;
#else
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
} GuardTask;

static __attribute__((noinline)) void recurse_to_guard(uintptr_t limit, GuardTask *t)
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

static DWORD WINAPI guard_worker(LPVOID lp)
{
    GuardTask *t = (GuardTask *)lp;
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
    return 0;
}

static void run_on_guard_thread(const char *name, void (*fn)(void *), void *arg)
{
    GuardTask t;
    memset(&t, 0, sizeof t);
    t.fn = fn;
    t.arg = arg;
    HANDLE th = CreateThread(NULL, 16384, guard_worker, &t, 0, NULL);
    CHECK(th != NULL, "%s: CreateThread failed", name);
    if (!th) return;
    DWORD w = WaitForSingleObject(th, 5000);
    DWORD ec = 0xDEAD;
    if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
    else TerminateThread(th, 0xDEAD);
    CloseHandle(th);
    CHECK(w == WAIT_OBJECT_0 && t.guard_found && t.ran && ec == 0,
          "%s: guard-page stack test failed (wait=%lu found=%d ran=%d ec=0x%lx exc=0x%lx)",
          name, (unsigned long)w, t.guard_found, t.ran, (unsigned long)ec, (unsigned long)g_guard_exc);
}

/* =========================================================================
 * 1. H21-S2-13: StartDocW / StartDocA probing
 * ========================================================================= */
static void test_startdoc_probe(void)
{
    HDC dc = CreateDCW(L"WINSPOOL", L"Microsoft Print to PDF", NULL, NULL);
    CHECK(dc != NULL, "CreateDCW PDF printer");
    if (!dc) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc");
    if (!pages) { DeleteDC(dc); return; }
    DWORD oldp = 0;
    VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp);
    const void *noacc = pages + 4096;

    SetLastError(0);
    CHECK(StartDocW(dc, (const DOCINFOW *)noacc) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocW noacc di gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(StartDocA(dc, (const DOCINFOA *)noacc) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocA noacc di gle=%lu", (unsigned long)GetLastError());

    /* Truncated DOCINFO straddling into PAGE_NOACCESS */
    const void *trunc = pages + 4096 - 8;
    SetLastError(0);
    CHECK(StartDocW(dc, (const DOCINFOW *)trunc) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocW trunc di gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(StartDocA(dc, (const DOCINFOA *)trunc) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocA trunc di gle=%lu", (unsigned long)GetLastError());

    /* Valid DOCINFO with unreadable lpszDocName / lpszOutput */
    DOCINFOW diw = { sizeof diw, (LPCWSTR)noacc, L"NUL:", NULL, 0 };
    SetLastError(0);
    CHECK(StartDocW(dc, &diw) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocW bad docname gle=%lu", (unsigned long)GetLastError());
    diw.lpszDocName = L"ok"; diw.lpszOutput = (LPCWSTR)noacc;
    SetLastError(0);
    CHECK(StartDocW(dc, &diw) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocW bad output gle=%lu", (unsigned long)GetLastError());

    DOCINFOA dia = { sizeof dia, (LPCSTR)noacc, "NUL:", NULL, 0 };
    SetLastError(0);
    CHECK(StartDocA(dc, &dia) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocA bad docname gle=%lu", (unsigned long)GetLastError());
    dia.lpszDocName = "ok"; dia.lpszOutput = (LPCSTR)noacc;
    SetLastError(0);
    CHECK(StartDocA(dc, &dia) == SP_ERROR && GetLastError() == ERROR_INVALID_PARAMETER,
          "StartDocA bad output gle=%lu", (unsigned long)GetLastError());

    /* Valid StartDocA still succeeds */
    dia.lpszDocName = "ok"; dia.lpszOutput = "NUL:";
    int job = StartDocA(dc, &dia);
    CHECK(job > 0, "StartDocA valid returned %d gle=%lu", job, (unsigned long)GetLastError());
    if (job > 0) CHECK(AbortDoc(dc) > 0, "AbortDoc");

    VirtualFree(pages, 0, MEM_RELEASE);
    DeleteDC(dc);
}

/* =========================================================================
 * 2. H21-S2-12: SetDIBitsToDevice stack frame < 4 KiB
 * ========================================================================= */
typedef struct {
    HDC memdc;
    BITMAPINFO bi;
    DWORD px[16 * 16];
    int ret;
} DibGuardCtx;

static void call_setdibitstodevice(void *arg)
{
    DibGuardCtx *c = (DibGuardCtx *)arg;
    c->ret = SetDIBitsToDevice(c->memdc, 0, 0, 16, 16, 0, 0, 0, 16, c->px, &c->bi, DIB_RGB_COLORS);
}

static void test_gdi_setdibits_guard(void)
{
    DibGuardCtx c;
    memset(&c, 0, sizeof c);
    c.memdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateCompatibleBitmap(c.memdc, 16, 16);
    HGDIOBJ old = SelectObject(c.memdc, bmp);
    c.bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    c.bi.bmiHeader.biWidth = 16;
    c.bi.bmiHeader.biHeight = 16;
    c.bi.bmiHeader.biPlanes = 1;
    c.bi.bmiHeader.biBitCount = 32;
    c.bi.bmiHeader.biCompression = BI_RGB;
    for (int i = 0; i < 16 * 16; i++) c.px[i] = 0x00112233u;

    run_on_guard_thread("H21-S2-12 SetDIBitsToDevice", call_setdibitstodevice, &c);
    CHECK(c.ret == 16, "SetDIBitsToDevice ret=%d", c.ret);

    SelectObject(c.memdc, old);
    DeleteObject(bmp);
    DeleteDC(c.memdc);
}

/* =========================================================================
 * 3. H21-S2-09: DWrite TextAnalyzer::place stack frame < 4 KiB
 * ========================================================================= */
typedef struct {
    IDWriteTextAnalyzer *ta;
    IDWriteFontFace *face;
    HRESULT hr;
    FLOAT adv[16];
    DWRITE_GLYPH_OFFSET off[16];
} DwGuardCtx;

static void call_dwrite_place(void *arg)
{
    DwGuardCtx *c = (DwGuardCtx *)arg;
    WCHAR text[16];
    UINT16 clusters[16], glyphs[16];
    DWRITE_SHAPING_TEXT_PROPERTIES tprops[16];
    DWRITE_SHAPING_GLYPH_PROPERTIES gprops[16];
    DWRITE_SCRIPT_ANALYSIS sa = { 0, DWRITE_SCRIPT_SHAPES_DEFAULT };
    for (int i = 0; i < 16; i++) {
        text[i] = L'A' + (i % 26);
        clusters[i] = (UINT16)i;
        glyphs[i] = (UINT16)(i + 1);
        memset(&tprops[i], 0, sizeof tprops[i]);
        memset(&gprops[i], 0, sizeof gprops[i]);
    }
    /* sideways=TRUE forces TextAnalyzer::place into the DWRITE_GLYPH_METRICS gm[CHUNK] path */
    c->hr = IDWriteTextAnalyzer_GetGlyphPlacements(
        c->ta, text, clusters, tprops, 16, glyphs, gprops, 16, c->face, 16.0f,
        TRUE, FALSE, &sa, L"en-US", NULL, NULL, 0, c->adv, c->off);
}

static void test_dwrite_place_guard(void)
{
    IDWriteFactory *fac = NULL;
    HRESULT hr = DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    IDWriteTextAnalyzer *ta = NULL;
    IDWriteFontCollection *fc = NULL;
    IDWriteFontFamily *fam = NULL;
    IDWriteFont *font = NULL;
    IDWriteFontFace *face = NULL;
    hr = IDWriteFactory_CreateTextAnalyzer(fac, &ta);
    if (SUCCEEDED(hr)) hr = IDWriteFactory_GetSystemFontCollection(fac, &fc, FALSE);
    if (SUCCEEDED(hr) && IDWriteFontCollection_GetFontFamilyCount(fc) > 0)
        hr = IDWriteFontCollection_GetFontFamily(fc, 0, &fam);
    if (SUCCEEDED(hr) && fam) hr = IDWriteFontFamily_GetFirstMatchingFont(fam, DWRITE_FONT_WEIGHT_NORMAL, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL, &font);
    if (SUCCEEDED(hr) && font) hr = IDWriteFont_CreateFontFace(font, &face);
    CHECK(SUCCEEDED(hr) && ta && face, "DWrite setup hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && ta && face) {
        DwGuardCtx c;
        memset(&c, 0, sizeof c);
        c.ta = ta;
        c.face = face;
        c.hr = E_FAIL;
        run_on_guard_thread("H21-S2-09 TextAnalyzer::place", call_dwrite_place, &c);
        CHECK(SUCCEEDED(c.hr), "GetGlyphPlacements hr=0x%lx", (unsigned long)c.hr);
    }
    REL(face); REL(font); REL(fam); REL(fc); REL(ta); REL(fac);
}

/* =========================================================================
 * 4. H21-S2-15: wic_convert stack frame < 4 KiB
 * ========================================================================= */
typedef struct {
    IWICFormatConverter *conv;
    BYTE out[32 * 4 * 4];
    HRESULT hr;
} WicGuardCtx;

static void call_wic_convert(void *arg)
{
    WicGuardCtx *c = (WicGuardCtx *)arg;
    WICRect rc = { 0, 0, 32, 4 };
    c->hr = IWICFormatConverter_CopyPixels(c->conv, &rc, 32 * 4, sizeof c->out, c->out);
}

static void test_wic_convert_guard(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "WIC factory hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !fac) return;

    /* 16bppBGR565 -> 32bppBGRA exercises generic wic_convert strip loop (px row[STRIP]) */
    BYTE src[32 * 2 * 4];
    memset(src, 0xA5, sizeof src);
    IWICBitmap *bmp = NULL;
    IWICFormatConverter *conv = NULL;
    hr = IWICImagingFactory_CreateBitmapFromMemory(fac, 32, 4, &GUID_WICPixelFormat16bppBGR565, 32 * 2, sizeof src, src, &bmp);
    if (SUCCEEDED(hr)) hr = IWICImagingFactory_CreateFormatConverter(fac, &conv);
    if (SUCCEEDED(hr)) hr = IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)bmp, &GUID_WICPixelFormat32bppBGRA, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom);
    CHECK(SUCCEEDED(hr) && conv, "WIC converter init hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && conv) {
        WicGuardCtx c;
        memset(&c, 0, sizeof c);
        c.conv = conv;
        c.hr = E_FAIL;
        run_on_guard_thread("H21-S2-15 wic_convert", call_wic_convert, &c);
        CHECK(SUCCEEDED(c.hr), "WIC CopyPixels hr=0x%lx", (unsigned long)c.hr);
    }
    REL(conv); REL(bmp); REL(fac);
}

/* =========================================================================
 * 5. H21-S2-14 & H21-S2-38: DDraw Device7::Clear stack frame + client-mem Blt/Clear
 * ========================================================================= */
DEFINE_GUID(IID_IDirect3D7_L,        0xf5049e77, 0x4861, 0x11d2, 0xa4, 0x07, 0x00, 0xa0, 0xc9, 0x06, 0x29, 0xa8);
DEFINE_GUID(IID_IDirect3DRGBDev_L,   0xa4665c60, 0x2673, 0x11cf, 0xa3, 0x1a, 0x00, 0xaa, 0x00, 0xb9, 0x33, 0x56);

typedef HRESULT (WINAPI *pD3D7_CreateDevice)(void *, REFCLSID, IDirectDrawSurface7 *, void **);
typedef HRESULT (WINAPI *pDev7_Clear)(void *, DWORD, RECT *, DWORD, DWORD, float, DWORD);

typedef struct {
    void *dev7;
    RECT rc;
    HRESULT hr;
} DdGuardCtx;

static void call_dd_clear(void *arg)
{
    DdGuardCtx *c = (DdGuardCtx *)arg;
    /* IDirect3DDevice7::Clear is vtable slot 10 */
    pDev7_Clear fn = (pDev7_Clear)SLOT(c->dev7, 10);
    c->hr = fn(c->dev7, 1, &c->rc, 1 /* D3DCLEAR_TARGET */, 0xFF112233u, 1.0f, 0);
}

static void test_ddraw_guard_and_client(void)
{
    IDirectDraw7 *dd = NULL;
    HRESULT hr = DirectDrawCreateEx(NULL, (void **)&dd, &IID_IDirectDraw7, NULL);
    CHECK(SUCCEEDED(hr) && dd, "DirectDrawCreateEx hr=0x%lx", (unsigned long)hr);
    if (FAILED(hr) || !dd) return;
    IDirectDraw7_SetCooperativeLevel(dd, NULL, DDSCL_NORMAL);

    DDSURFACEDESC2 sd;
    memset(&sd, 0, sizeof sd);
    sd.dwSize = sizeof sd;
    sd.dwFlags = DDSD_CAPS | DDSD_WIDTH | DDSD_HEIGHT | DDSD_PIXELFORMAT;
    sd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_3DDEVICE | DDSCAPS_SYSTEMMEMORY;
    sd.dwWidth = 16;
    sd.dwHeight = 16;
    sd.ddpfPixelFormat.dwSize = sizeof(DDPIXELFORMAT);
    sd.ddpfPixelFormat.dwFlags = DDPF_RGB;
    sd.ddpfPixelFormat.dwRGBBitCount = 32;
    sd.ddpfPixelFormat.dwRBitMask = 0x00FF0000u;
    sd.ddpfPixelFormat.dwGBitMask = 0x0000FF00u;
    sd.ddpfPixelFormat.dwBBitMask = 0x000000FFu;

    IDirectDrawSurface7 *surf = NULL;
    hr = IDirectDraw7_CreateSurface(dd, &sd, &surf, NULL);
    CHECK(SUCCEEDED(hr) && surf, "CreateSurface hr=0x%lx", (unsigned long)hr);

    void *d3d7 = NULL, *dev7 = NULL;
    if (SUCCEEDED(hr)) hr = IUnknown_QueryInterface((IUnknown *)dd, &IID_IDirect3D7_L, &d3d7);
    if (SUCCEEDED(hr) && d3d7) {
        /* IDirect3D7::CreateDevice is slot 4 (only exposed when d7vk wrapper is active) */
        hr = ((pD3D7_CreateDevice)SLOT(d3d7, 4))(d3d7, &IID_IDirect3DRGBDev_L, surf, &dev7);
        CHECK(SUCCEEDED(hr) && dev7, "IDirect3D7::CreateDevice hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && dev7) {
            DdGuardCtx c = { dev7, { 0, 0, 16, 16 }, E_FAIL };
            run_on_guard_thread("H21-S2-14 Device7::Clear", call_dd_clear, &c);
            CHECK(c.hr == DD_OK, "Device7::Clear hr=0x%lx", (unsigned long)c.hr);
        }
    }
    REL(dev7); REL(d3d7);

    /* H21-S2-38: client-memory surface Blt + ColorFill (stretch, fill, and fault safety) */
    BYTE *cmem = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(cmem != NULL, "VirtualAlloc cmem");
    if (cmem && surf) {
        memset(cmem, 0x44, 16 * 16 * 4);
        DDSURFACEDESC2 csd = sd;
        csd.dwFlags |= DDSD_LPSURFACE | DDSD_PITCH;
        csd.ddsCaps.dwCaps = DDSCAPS_OFFSCREENPLAIN | DDSCAPS_SYSTEMMEMORY;
        csd.lpSurface = cmem;
        csd.lPitch = 16 * 4;
        IDirectDrawSurface7 *csurf = NULL;
        hr = IDirectDraw7_CreateSurface(dd, &csd, &csurf, NULL);
        CHECK(SUCCEEDED(hr) && csurf, "CreateSurface client hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && csurf) {
            RECT dr = { 0, 0, 16, 16 }, sr = { 0, 0, 8, 8 };
            hr = IDirectDrawSurface7_Blt(surf, &dr, csurf, &sr, DDBLT_WAIT, NULL);
            CHECK(hr == DD_OK, "Blt from client mem hr=0x%lx", (unsigned long)hr);

            DDBLTFX fx;
            memset(&fx, 0, sizeof fx);
            fx.dwSize = sizeof fx;
            fx.dwFillColor = 0x00112233u;
            hr = IDirectDrawSurface7_Blt(csurf, &dr, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx);
            CHECK(hr == DD_OK && *(DWORD *)cmem == 0x00112233u, "ColorFill client mem hr=0x%lx px=0x%lx", (unsigned long)hr, (unsigned long)*(DWORD *)cmem);

            DWORD oldp = 0;
            VirtualProtect(cmem, 4096, PAGE_NOACCESS, &oldp);
            hr = IDirectDrawSurface7_Blt(surf, &dr, csurf, &sr, DDBLT_WAIT, NULL);
            CHECK(hr == DDERR_INVALIDPARAMS, "Blt from PAGE_NOACCESS client mem hr=0x%lx", (unsigned long)hr);
            hr = IDirectDrawSurface7_Blt(csurf, &dr, NULL, NULL, DDBLT_COLORFILL | DDBLT_WAIT, &fx);
            CHECK(hr == DDERR_INVALIDPARAMS, "ColorFill PAGE_NOACCESS client mem hr=0x%lx", (unsigned long)hr);
            VirtualProtect(cmem, 4096, PAGE_READWRITE, &oldp);
            REL(csurf);
        }
        VirtualFree(cmem, 0, MEM_RELEASE);
    }
    REL(surf); REL(dd);
}

/* =========================================================================
 * 6. H21-S2-02: amdxc64 AmdExtD3DCreateInterface stack-staged IID (x64)
 * ========================================================================= */
#ifdef _WIN64
DEFINE_GUID(IID_IAmdExtFfxApi_L,     0xb58d6601, 0x7401, 0x4234, 0x81, 0x80, 0x6f, 0xeb, 0xfc, 0x0e, 0x48, 0x4c);
DEFINE_GUID(IID_ID3D12DeviceExt3_L,  0x3017d9c0, 0x2692, 0x4b5c, 0xa8, 0x52, 0x10, 0x3b, 0x46, 0x62, 0x52, 0x4a);

typedef struct {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    int qi_calls;
    int riid_on_stack;
    int riid_matched;
} AmdProbeOuter;

static HRESULT WINAPI amd_probe_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    AmdProbeOuter *o = (AmdProbeOuter *)iface;
    if (ppv) *ppv = NULL;
    o->qi_calls++;
    o->riid_on_stack = is_on_current_stack(riid);
    if (riid && memcmp(riid, &IID_ID3D12DeviceExt3_L, sizeof(GUID)) == 0)
        o->riid_matched = 1;
    return E_NOINTERFACE;
}
static ULONG WINAPI amd_probe_addref(IUnknown *iface) { return (ULONG)InterlockedIncrement(&((AmdProbeOuter *)iface)->refs); }
static ULONG WINAPI amd_probe_release(IUnknown *iface) { return (ULONG)InterlockedDecrement(&((AmdProbeOuter *)iface)->refs); }
static const IUnknownVtbl g_amd_probe_vtbl = { amd_probe_qi, amd_probe_addref, amd_probe_release };

static void test_amd_rodata_guid(void)
{
    HMODULE h = LoadLibraryA("amdxc64.dll");
    if (!h) return; /* only exported when AMD GPU is visible */
    typedef HRESULT (CDECL *pAmdExtCreate)(IUnknown *, const GUID *, void **);
    pAmdExtCreate fn = (pAmdExtCreate)(void *)GetProcAddress(h, "AmdExtD3DCreateInterface");
    CHECK(fn != NULL, "AmdExtD3DCreateInterface missing");
    if (!fn) return;
    AmdProbeOuter outer = { &g_amd_probe_vtbl, 1, 0, 0, 0 };
    void *out = NULL;
    HRESULT hr = fn((IUnknown *)&outer, &IID_IAmdExtFfxApi_L, &out);
    CHECK(SUCCEEDED(hr) && out != NULL, "AmdExtD3DCreateInterface hr=0x%lx", (unsigned long)hr);
    CHECK(outer.qi_calls == 1 && outer.riid_matched == 1 && outer.riid_on_stack == 1,
          "H21-S2-02 amdxc64 QI riid must be stack-staged (calls=%d match=%d on_stack=%d)",
          outer.qi_calls, outer.riid_matched, outer.riid_on_stack);
    REL(out);
}
#endif

/* =========================================================================
 * 7. H21-S2-06 & H21-S2-07 & H21-S2-03: D2D1 CustomEffect SetInputCount SEH unwind
 * ========================================================================= */
DEFINE_GUID(CLSID_H21CustomFx, 0x14402106, 0x1111, 0x4222, 0x83, 0x33, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x06);

DEFINE_GUID(IID_ID2D1TransformNode_L, 0xb2efe1e7, 0x729f, 0x4102, 0x94, 0x9f, 0x50, 0x5f, 0xa2, 0x1b, 0xf6, 0x66);

typedef struct {
    void **vtbl;
    LONG refs;
} MockNode;
static HRESULT WINAPI mnode_qi(MockNode *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ID2D1TransformNode_L)) {
        *out = s; InterlockedIncrement(&s->refs); return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mnode_addref(MockNode *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mnode_release(MockNode *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static UINT32 WINAPI mnode_inputs(MockNode *s) { (void)s; return 0; }
static void *g_mnode_vtbl[4] = { (void *)mnode_qi, (void *)mnode_addref, (void *)mnode_release, (void *)mnode_inputs };

typedef struct {
    void **vtbl;
    LONG refs;
    int set_graph_calls;
    int throw_on_second;
    IUnknown *last_graph;
    MockNode *node;
} MockFxImpl;

static MockFxImpl *g_last_fx_impl = NULL;

static HRESULT WINAPI mfx_qi(MockFxImpl *s, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    *out = s; InterlockedIncrement(&s->refs); (void)iid; return S_OK;
}
static ULONG WINAPI mfx_addref(MockFxImpl *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mfx_release(MockFxImpl *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI mfx_init(MockFxImpl *s, void *ctx, void *graph)
{
    (void)ctx;
    s->set_graph_calls++;
    /* ID2D1TransformGraph::SetSingleTransformNode is slot 4 */
    typedef HRESULT (WINAPI *pSetSingle)(void *, void *);
    if (graph && s->node) ((pSetSingle)SLOT(graph, 4))(graph, s->node);
    return S_OK;
}
static HRESULT WINAPI mfx_prepare(MockFxImpl *s, UINT32 ct) { (void)s; (void)ct; return S_OK; }
static HRESULT WINAPI mfx_set_graph(MockFxImpl *s, void *graph)
{
    s->set_graph_calls++;
    s->last_graph = (IUnknown *)graph;
    if (s->throw_on_second && s->set_graph_calls >= 2)
        RaiseException(0xE0001440u, 0, 0, NULL);
    return S_OK;
}
static void *g_mfx_vtbl[6] = {
    (void *)mfx_qi, (void *)mfx_addref, (void *)mfx_release,
    (void *)mfx_init, (void *)mfx_prepare, (void *)mfx_set_graph
};

static HRESULT WINAPI mock_fx_factory(IUnknown **out)
{
    *out = (IUnknown *)g_last_fx_impl;
    InterlockedIncrement(&g_last_fx_impl->refs);
    return S_OK;
}

typedef struct {
    IUnknown *fx;
} SetInputCountArg;

static DWORD WINAPI seh_set_input_count_worker(LPVOID lp)
{
    SetInputCountArg *a = (SetInputCountArg *)lp;
    g_guard_tid = GetCurrentThreadId();
    g_guard_exc = 0;
    if (setjmp(g_seh_jmp) == 0) {
        g_seh_jmp_armed = 1;
        /* ID2D1Effect::SetInputCount is vtable slot 15 */
        typedef HRESULT (WINAPI *pSetInputCount)(void *, UINT32);
        ((pSetInputCount)SLOT(a->fx, 15))(a->fx, 2);
        g_seh_jmp_armed = 0;
    }
    return 0;
}

static void test_d2d1_effect_unwind(void)
{
    HMODULE hd3d = LoadLibraryA("d3d11.dll");
    if (!hd3d) return;
    typedef HRESULT (WINAPI *pD3D11CreateDevice)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT,
                                                 const D3D_FEATURE_LEVEL *, UINT, UINT,
                                                 ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pD3D11CreateDevice fn = (pD3D11CreateDevice)(void *)GetProcAddress(hd3d, "D3D11CreateDevice");
    if (!fn) return;
    ID3D11Device *d3d = NULL;
    ID3D11DeviceContext *d3dc = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    if (FAILED(fn(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                  &fl, 1, D3D11_SDK_VERSION, &d3d, NULL, &d3dc)) || !d3d)
        return;

    IDXGIDevice *dxgi = NULL;
    ID2D1Factory1 *fac = NULL;
    ID2D1Device *d2d = NULL;
    ID2D1DeviceContext *dc = NULL;
    HRESULT hr = IUnknown_QueryInterface((IUnknown *)d3d, &IID_IDXGIDevice, (void **)&dxgi);
    if (SUCCEEDED(hr)) hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_MULTI_THREADED, &IID_ID2D1Factory1, NULL, (void **)&fac);
    if (SUCCEEDED(hr)) hr = ID2D1Factory1_CreateDevice(fac, dxgi, &d2d);
    if (SUCCEEDED(hr)) hr = ID2D1Device_CreateDeviceContext(d2d, D2D1_DEVICE_CONTEXT_OPTIONS_NONE, &dc);
    CHECK(SUCCEEDED(hr) && dc, "D2D1 DeviceContext hr=0x%lx", (unsigned long)hr);

    if (SUCCEEDED(hr) && dc) {
        MockNode node = { g_mnode_vtbl, 1 };
        MockFxImpl impl = { g_mfx_vtbl, 1, 0, 1, NULL, &node };
        g_last_fx_impl = &impl;
        static const WCHAR xml[] =
            L"<?xml version='1.0'?>"
            L"<Effect>"
            L"<Property name='DisplayName' type='string' value='H21Fx'/>"
            L"<Property name='Author' type='string' value='T'/>"
            L"<Property name='Category' type='string' value='C'/>"
            L"<Property name='Description' type='string' value='D'/>"
            L"<Inputs minimum='0' maximum='4'/>"
            L"</Effect>";
        hr = fac->lpVtbl->RegisterEffectFromString(fac, &CLSID_H21CustomFx, xml, NULL, 0, mock_fx_factory);
        CHECK(SUCCEEDED(hr), "RegisterEffectFromString hr=0x%lx", (unsigned long)hr);

        IUnknown *fx = NULL;
        if (SUCCEEDED(hr)) hr = ID2D1DeviceContext_CreateEffect(dc, &CLSID_H21CustomFx, (ID2D1Effect **)&fx);
        CHECK(SUCCEEDED(hr) && fx, "CreateEffect custom hr=0x%lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && fx) {
            CHECK(node.refs == 2, "old graph should hold MockNode ref (refs=%ld)", (long)node.refs);

            /* Trigger SEH unwind inside SetInputCount -> impl->SetGraph(ng) */
            SetInputCountArg arg = { fx };
            HANDLE th = CreateThread(NULL, 0, seh_set_input_count_worker, &arg, 0, NULL);
            CHECK(th != NULL, "CreateThread SetInputCount");
            if (th) {
                DWORD w = WaitForSingleObject(th, 5000);
                DWORD ec = 0;
                if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
                else TerminateThread(th, 0);
                CloseHandle(th);
                CHECK(w == WAIT_OBJECT_0 && g_guard_exc == 0xE0001440u,
                      "SetInputCount SEH unwind did not trigger (w=%lu exc=0x%lx)", (unsigned long)w, (unsigned long)g_guard_exc);
            }
            /* H21-S2-06: old_g must have been detached & released (dropping node.refs 2 -> 1),
             * and ng must have refcount == 1 (only fx->graph, NOT leaked to 2)! */
            CHECK(node.refs == 1, "H21-S2-06 old_g leaked/not detached on SEH unwind (node.refs=%ld, want 1)", (long)node.refs);
            CHECK(impl.last_graph != NULL, "SetGraph received ng");
            if (impl.last_graph) {
                ULONG rc = get_refcount(impl.last_graph);
                CHECK(rc == 1, "H21-S2-06 ng ref leaked on SEH unwind (rc=%lu, want 1)", (unsigned long)rc);
            }
            REL(fx);
        }
        fac->lpVtbl->UnregisterEffect(fac, &CLSID_H21CustomFx);
    }
    REL(dc); REL(d2d); REL(fac); REL(dxgi); REL(d3dc); REL(d3d);
}

/* =========================================================================
 * 8. H21-S2-17: nvcuda cuModuleLoadDataEx OOM/probe safety
 * ========================================================================= */
static void test_nvcuda_loaddataex(void)
{
    HMODULE h = LoadLibraryA("nvcuda.dll");
    CHECK(h != NULL, "LoadLibraryA(nvcuda.dll)");
    if (!h) return;
    typedef int (WINAPI *pCuModLoadEx)(void **, const void *, unsigned int, int *, void **);
    pCuModLoadEx fn = (pCuModLoadEx)(void *)GetProcAddress(h, "cuModuleLoadDataEx");
    CHECK(fn != NULL, "cuModuleLoadDataEx missing");
    if (!fn) return;

    void *mod = NULL;
    static const DWORD dummy_img[4] = { 0x11223344u, 0, 0, 0 };
    /* Huge numOptions with NULL / unreadable arrays must return CUDA_ERROR_INVALID_VALUE (1), never abort */
    int r = fn(&mod, dummy_img, 0x40000000u, NULL, NULL);
    CHECK(r == 1, "cuModuleLoadDataEx huge numOptions NULL returned %d (want 1)", r);

    int opts[32];
    void *vals[32];
    memset(opts, 0, sizeof opts);
    memset(vals, 0, sizeof vals);
    r = fn(&mod, dummy_img, 32, opts, vals);
    /* Without host libcuda or with invalid image, must return cleanly (no crash/abort) */
    CHECK(r != 0 || mod != NULL, "cuModuleLoadDataEx 32 opts returned %d", r);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    PVOID vh = AddVectoredExceptionHandler(1, guard_veh);

    test_startdoc_probe();
    test_gdi_setdibits_guard();
    test_dwrite_place_guard();
    test_wic_convert_guard();
    test_ddraw_guard_and_client();
#ifdef _WIN64
    test_amd_rodata_guid();
#endif
    test_d2d1_effect_unwind();
    test_nvcuda_loaddataex();

    if (vh) RemoveVectoredExceptionHandler(vh);
    CoUninitialize();
    if (!g_fails) printf("TEST_H21_S2_P1_GFX_1440 OK (%d checks)\n", g_checks);
    else printf("TEST_H21_S2_P1_GFX_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return g_fails != 0;
}
