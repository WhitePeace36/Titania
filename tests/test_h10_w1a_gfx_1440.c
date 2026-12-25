/* Hunt-10 Wave 1A regression test:
 *  - H10G-1:  wayland_surface.cpp 32-bit w*h*4 / w*4 overflow guards (wl mode)
 *  - H10G-2:  opengl.cpp use_font_bitmaps 2nd glyph outline check & pitch*h bounds
 *  - H10G-3:  gdiplus_image.cpp GdipCreateBitmapFromDirectDrawSurface COM/AppCall/lpSurface/lPitch probes
 *  - H10G-4:  wic.cpp Scaler::make_taps / scale_from int offset overflow & fallible tap allocs
 *  - H10G-5:  wic_codecs.cpp FrameEncode::WritePixels & wic.cpp CreateBitmapFromMemory guest buffer probes
 *  - H10G-10: wic_convert.cpp strip conversion & fallible median cut + PNG/BMP/GIF/TIFF TryBuf encoders
 */
#define COBJMACROS
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <windows.h>
#include <GL/gl.h>
#include <wincodec.h>
#include <initguid.h>
#include <wincodecsdk.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECKHR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = 0x%08lx, want 0x%08lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)
#define MY_WIC_INTERP_HQCUBIC ((WICBitmapInterpolationMode)4)

/* ===================================================================== H10G-3: GDI+ DirectDrawSurface7 */
typedef int GpStatus;
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GpStartupIn;
typedef GpStatus (WINAPI *fn_GdiplusStartup)(ULONG_PTR *, const GpStartupIn *, void *);
typedef void (WINAPI *fn_GdiplusShutdown)(ULONG_PTR);
typedef GpStatus (WINAPI *fn_GdipCreateBitmapFromDD)(IUnknown *, void **);
typedef GpStatus (WINAPI *fn_GdipBitmapGetPixel)(void *, INT, INT, DWORD *);
typedef GpStatus (WINAPI *fn_GdipDisposeImage)(void *);

static const GUID MY_IID_IDDS7 = { 0x06675a80, 0x3b9b, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };

typedef struct {
    DWORD dwSize, dwFlags, dwFourCC, dwRGBBitCount, dwRBitMask, dwGBitMask, dwBBitMask, dwRGBAlphaBitMask;
} MyDDPF;
typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG lPitch;
    DWORD dwBackBufferCount, dwRefreshRate, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ckDestOverlay[2], ckDestBlt[2], ckSrcOverlay[2], ckSrcBlt[2];
    MyDDPF ddpf;
    DWORD caps[4];
    DWORD dwTextureStage;
} MyDDSD2;

typedef struct MockDDS7 MockDDS7;
struct MockDDS7 {
    void *const *vtbl;
    LONG refs;
    int mode; /* 0=valid pos pitch, 1=valid neg pitch, 2=null surf, 3=unmapped surf, 4=guard pos, 5=guard neg, 6=huge pitch, 7=short pitch, 8=h1 zero pitch */
    void *qi_override;
    void *px_base;
    LONG pitch;
    DWORD w, h;
    int unlock_calls;
    int release_calls;
};

static HRESULT WINAPI dds_qi(MockDDS7 *self, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    *out = NULL;
    if (IsEqualGUID(riid, &MY_IID_IDDS7)) {
        if (self->qi_override) { *out = self->qi_override; return S_OK; }
        self->refs++;
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI dds_addref(MockDDS7 *self) { return (ULONG)++self->refs; }
static ULONG WINAPI dds_release(MockDDS7 *self) { self->release_calls++; return (ULONG)--self->refs; }
static HRESULT WINAPI dds_stub(void) { return E_NOTIMPL; }
static HRESULT WINAPI dds_lock(MockDDS7 *self, void *rc, MyDDSD2 *d, DWORD fl, HANDLE ev)
{
    (void)rc; (void)fl; (void)ev;
    memset(d, 0, sizeof(*d));
    d->dwSize = sizeof(*d);
    d->dwWidth = self->w;
    d->dwHeight = self->h;
    d->lPitch = self->pitch;
    d->lpSurface = self->px_base;
    d->ddpf.dwSize = sizeof(d->ddpf);
    d->ddpf.dwFlags = 0x40 /* DDPF_RGB */ | 0x1 /* DDPF_ALPHAPIXELS */;
    d->ddpf.dwRGBBitCount = 32;
    d->ddpf.dwRBitMask = 0x00ff0000;
    d->ddpf.dwGBitMask = 0x0000ff00;
    d->ddpf.dwBBitMask = 0x000000ff;
    d->ddpf.dwRGBAlphaBitMask = 0xff000000;
    return S_OK;
}
static HRESULT WINAPI dds_unlock(MockDDS7 *self, void *rc)
{
    (void)rc;
    self->unlock_calls++;
    return S_OK;
}

static void *const dds7_vtbl[33] = {
    (void *)dds_qi, (void *)dds_addref, (void *)dds_release,
    (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub,
    (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub,
    (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub,
    (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub,
    (void *)dds_stub, (void *)dds_stub,
    (void *)dds_lock,   /* slot 25 */
    (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub, (void *)dds_stub,
    (void *)dds_unlock  /* slot 32 */
};

static void test_h10g3_gdiplus_dd(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL);
    if (!gp) return;
    fn_GdiplusStartup pStart = (fn_GdiplusStartup)GetProcAddress(gp, "GdiplusStartup");
    fn_GdiplusShutdown pStop = (fn_GdiplusShutdown)GetProcAddress(gp, "GdiplusShutdown");
    fn_GdipCreateBitmapFromDD pFromDD = (fn_GdipCreateBitmapFromDD)GetProcAddress(gp, "GdipCreateBitmapFromDirectDrawSurface");
    fn_GdipBitmapGetPixel pGetPx = (fn_GdipBitmapGetPixel)GetProcAddress(gp, "GdipBitmapGetPixel");
    fn_GdipDisposeImage pDispose = (fn_GdipDisposeImage)GetProcAddress(gp, "GdipDisposeImage");
    CHECK(pStart && pStop && pFromDD && pGetPx && pDispose);
    if (!pStart || !pStop || !pFromDD || !pGetPx || !pDispose) return;

    ULONG_PTR tok = 0;
    GpStartupIn in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0);

    /* Unmapped outer surf pointer must fail cleanly (InvalidParameter = 2) */
    void *bmp = (void *)0x1;
    CHECK(pFromDD((IUnknown *)(uintptr_t)0x12340000u, &bmp) == 2);
    CHECK(bmp == NULL);

    /* Allocate 3 pages: [NOACCESS][RW][NOACCESS] for guard-page boundary tests */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 3 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages, 4096, PAGE_NOACCESS, &oldp));
    CHECK(VirtualProtect(pages + 2 * 4096, 4096, PAGE_NOACCESS, &oldp));

    /* QI returning unmapped IDDS7 pointer */
    MockDDS7 m = { dds7_vtbl, 1, 0, (void *)(uintptr_t)0x12340000u, NULL, 16, 4, 2, 0, 0 };
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(bmp == NULL);

    /* QI returning truncated 3-slot vtable right before NOACCESS page (slot 25/32 unmapped) */
    void **trunc_vtbl = (void **)(pages + 2 * 4096 - 3 * sizeof(void *));
    trunc_vtbl[0] = (void *)dds_qi;
    trunc_vtbl[1] = (void *)dds_addref;
    trunc_vtbl[2] = (void *)dds_release;
    MockDDS7 trunc_obj = { trunc_vtbl, 1, 0, NULL, NULL, 16, 4, 2, 0, 0 };
    m.qi_override = &trunc_obj;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(trunc_obj.release_calls == 1);
    m.qi_override = NULL;

    /* NULL lpSurface */
    m.px_base = NULL; m.w = 4; m.h = 2; m.pitch = 16; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(m.unlock_calls == 1 && m.release_calls == 1);

    /* Unmapped lpSurface */
    m.px_base = (void *)(uintptr_t)0x12340000u; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(m.unlock_calls == 1 && m.release_calls == 1);

    /* Positive pitch crossing into NOACCESS guard page */
    m.px_base = pages + 4096; m.w = 4; m.h = 2; m.pitch = 4096; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(m.unlock_calls == 1 && m.release_calls == 1);

    /* Negative pitch crossing into lower NOACCESS guard page */
    m.px_base = pages + 4096; m.w = 4; m.h = 2; m.pitch = -4096; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(m.unlock_calls == 1 && m.release_calls == 1);

    /* Huge overflowing pitch */
    m.px_base = pages + 4096; m.w = 4; m.h = 100; m.pitch = 0x7fffffff; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(m.unlock_calls == 1 && m.release_calls == 1);

    /* |lPitch| < row when h > 1 */
    m.px_base = pages + 4096; m.w = 4; m.h = 2; m.pitch = 8; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 2);
    CHECK(m.unlock_calls == 1 && m.release_calls == 1);

    /* Valid positive pitch */
    DWORD *px = (DWORD *)(pages + 4096);
    px[0] = 0xff112233u; px[1] = 0xff445566u;
    px[4] = 0xff778899u; px[5] = 0xffaabbccu;
    m.px_base = px; m.w = 2; m.h = 2; m.pitch = 16; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 0 && bmp != NULL);
    CHECK(m.unlock_calls == 1 && m.release_calls == 1);
    if (bmp) {
        DWORD c0 = 0, c1 = 0;
        CHECK(pGetPx(bmp, 0, 0, &c0) == 0 && c0 == 0xff112233u);
        CHECK(pGetPx(bmp, 1, 1, &c1) == 0 && c1 == 0xffaabbccu);
        pDispose(bmp);
        bmp = NULL;
    }

    /* Valid negative (bottom-up) pitch */
    m.px_base = px + 4; m.w = 2; m.h = 2; m.pitch = -16; m.unlock_calls = 0; m.release_calls = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 0 && bmp != NULL);
    if (bmp) {
        DWORD c0 = 0, c1 = 0;
        CHECK(pGetPx(bmp, 0, 0, &c0) == 0 && c0 == 0xff778899u);
        CHECK(pGetPx(bmp, 1, 1, &c1) == 0 && c1 == 0xff445566u);
        pDispose(bmp);
        bmp = NULL;
    }

    /* Valid 1-row surface with lPitch == 0 */
    m.px_base = px; m.w = 2; m.h = 1; m.pitch = 0;
    CHECK(pFromDD((IUnknown *)&m, &bmp) == 0 && bmp != NULL);
    if (bmp) {
        DWORD c0 = 0;
        CHECK(pGetPx(bmp, 0, 0, &c0) == 0 && c0 == 0xff112233u);
        pDispose(bmp);
        bmp = NULL;
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    pStop(tok);
}

/* ===================================================================== H10G-2: OpenGL wglUseFontBitmaps */
struct FontRace { HDC dc; HFONT f_small, f_big; volatile LONG stop; };
static DWORD WINAPI font_race_thread(void *arg)
{
    struct FontRace *r = (struct FontRace *)arg;
    int k = 0;
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        SelectObject(r->dc, (k++ & 1) ? r->f_big : r->f_small);
    }
    return 0;
}

static void test_h10g2_gl_font_bitmaps(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H10G2GL";
    RegisterClassA(&wc);
    HWND hw = CreateWindowExA(0, "H10G2GL", "gl", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);
    HDC dc = GetDC(hw);
    PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
    int pf = ChoosePixelFormat(dc, &pfd);
    CHECK(pf > 0);
    CHECK(SetPixelFormat(dc, pf, &pfd));
    HGLRC rc = wglCreateContext(dc);
    CHECK(rc != NULL);
    if (rc && wglMakeCurrent(dc, rc)) {
        HFONT f_small = CreateFontA(10, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial");
        HFONT f_big = CreateFontA(180, 0, 0, 0, FW_BOLD, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial");
        HFONT old = (HFONT)SelectObject(dc, f_small);
        /* Normal glyphs including blank space glyph */
        CHECK(wglUseFontBitmapsW(dc, ' ', 34, 100));
        CHECK(!wglUseFontBitmapsW(NULL, 'A', 4, 200));

        /* Concurrent DC font size toggling: must never crash / read OOB / leave GL display list open */
        struct FontRace fr = { dc, f_small, f_big, 0 };
        HANDLE th = CreateThread(NULL, 0, font_race_thread, &fr, 0, NULL);
        for (int i = 0; i < 40; i++) {
            wglUseFontBitmapsW(dc, 'A', 16, 300);
        }
        InterlockedExchange(&fr.stop, 1);
        WaitForSingleObject(th, 5000);
        CloseHandle(th);

        /* Verify GL display list state is clean (not stuck inside glNewList) */
        SelectObject(dc, f_small);
        CHECK(wglUseFontBitmapsW(dc, 'A', 4, 400));
        CHECK(glGetError() == GL_NO_ERROR);
        SelectObject(dc, old);
        DeleteObject(f_small);
        DeleteObject(f_big);
        wglMakeCurrent(NULL, NULL);
    }
    if (rc) wglDeleteContext(rc);
    ReleaseDC(hw, dc);
    DestroyWindow(hw);
}

/* ===================================================================== H10G-4 / H10G-5 / H10G-10: WIC */
typedef struct FakeSource {
    const IWICBitmapSourceVtbl *lpVtbl;
    LONG refs;
    UINT w, h;
    GUID fmt;
    BYTE fill;
} FakeSource;

static HRESULT WINAPI fs_qi(IWICBitmapSource *iface, REFIID riid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IWICBitmapSource)) {
        *out = iface;
        ((FakeSource *)iface)->refs++;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fs_addref(IWICBitmapSource *iface) { return (ULONG)++((FakeSource *)iface)->refs; }
static ULONG WINAPI fs_release(IWICBitmapSource *iface) { return (ULONG)--((FakeSource *)iface)->refs; }
static HRESULT WINAPI fs_get_size(IWICBitmapSource *iface, UINT *pw, UINT *ph)
{
    FakeSource *s = (FakeSource *)iface;
    *pw = s->w; *ph = s->h;
    return S_OK;
}
static HRESULT WINAPI fs_get_fmt(IWICBitmapSource *iface, WICPixelFormatGUID *pf)
{
    *pf = ((FakeSource *)iface)->fmt;
    return S_OK;
}
static HRESULT WINAPI fs_get_res(IWICBitmapSource *iface, double *dx, double *dy)
{
    (void)iface; *dx = 96.0; *dy = 96.0; return S_OK;
}
static HRESULT WINAPI fs_copy_pal(IWICBitmapSource *iface, IWICPalette *p) { (void)iface; (void)p; return WINCODEC_ERR_PALETTEUNAVAILABLE; }
static HRESULT WINAPI fs_copy_px(IWICBitmapSource *iface, const WICRect *rc, UINT stride, UINT size, BYTE *buf)
{
    FakeSource *s = (FakeSource *)iface;
    UINT h = rc ? (UINT)rc->Height : s->h;
    if (h && size) memset(buf, s->fill, size < (UINT64)stride * h ? size : stride * h);
    return S_OK;
}
static const IWICBitmapSourceVtbl fake_src_vtbl = {
    fs_qi, fs_addref, fs_release, fs_get_size, fs_get_fmt, fs_get_res, fs_copy_pal, fs_copy_px
};

static IStream *make_mem_stream(void)
{
    IStream *s = NULL;
    CreateStreamOnHGlobal(NULL, TRUE, &s);
    return s;
}

static void test_h10_wic(void)
{
    CHECKHR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK);
    IWICImagingFactory *fac = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac), S_OK);
    if (!fac) return;

    /* ---- H10G-5: direct COM vtable buffer probing ---- */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 2 * 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp));
    memset(pages, 0x5a, 4096);

    IWICBitmap *bm = NULL;
    /* Unmapped buf */
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, 16, 64, (BYTE *)(uintptr_t)0x12340000u, &bm), E_INVALIDARG);
    CHECK(bm == NULL);
    /* Guard page on row 1 */
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 4, 2, &GUID_WICPixelFormat32bppBGRA, 4096, 8192, pages, &bm), E_INVALIDARG);
    CHECK(bm == NULL);
    /* Unmapped fmt pointer */
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 4, 1, (const GUID *)(uintptr_t)0x12340000u, 16, 16, pages, &bm), E_INVALIDARG);
    /* Valid CreateBitmapFromMemory */
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 4, 1, &GUID_WICPixelFormat32bppBGRA, 16, 16, pages, &bm), S_OK);
    if (bm) {
        BYTE out[16] = { 0 };
        CHECKHR(IWICBitmap_CopyPixels(bm, NULL, 16, 16, out), S_OK);
        CHECK(out[0] == 0x5a && out[15] == 0x5a);
        IWICBitmap_Release(bm);
        bm = NULL;
    }

    /* FrameEncode::WritePixels with unmapped and guard-page buffers */
    {
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        IStream *st = make_mem_stream();
        CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc), S_OK);
        CHECKHR(IWICBitmapEncoder_Initialize(enc, st, WICBitmapEncoderNoCache), S_OK);
        CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 4, 2), S_OK);
        GUID pf = GUID_WICPixelFormat32bppBGRA;
        CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 2, 16, 32, (BYTE *)(uintptr_t)0x12340000u), E_INVALIDARG);
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 2, 4096, 8192, pages), E_INVALIDARG);
        /* Valid write after rejected calls still succeeds */
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 2, 16, 32, pages), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Commit(fe), S_OK);
        CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);
        IStream_Release(st);
    }

    /* ---- H10G-4: Scaler tap offset overflow & fallible allocation ---- */
    {
        /* Huge downscale: 10,000,000 x 1 -> 1000 x 1 HighQualityCubic (~40M taps > 16M cap) -> E_OUTOFMEMORY */
        FakeSource fs = { &fake_src_vtbl, 1, 10000000u, 1u, GUID_WICPixelFormat8bppGray, 0x80 };
        IWICBitmapScaler *sc = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapScaler(fac, &sc), S_OK);
        CHECKHR(IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)&fs, 1000u, 1u, MY_WIC_INTERP_HQCUBIC), S_OK);
        BYTE dst[1024];
        CHECKHR(IWICBitmapScaler_CopyPixels(sc, NULL, 1000, 1000, dst), E_OUTOFMEMORY);
        IWICBitmapScaler_Release(sc);

        /* Huge upscales past MAX_TAPS (16,777,217 and 500,000,000): must fail promptly with E_OUTOFMEMORY without allocating GiBs */
        FakeSource fs2 = { &fake_src_vtbl, 1, 1u, 1u, GUID_WICPixelFormat8bppGray, 0x80 };
        WICRect r1 = { 0, 0, 1, 1 };
        const UINT big_dn[2] = { 16777217u, 500000000u };
        for (int bi = 0; bi < 2; bi++) {
            sc = NULL;
            CHECKHR(IWICImagingFactory_CreateBitmapScaler(fac, &sc), S_OK);
            CHECKHR(IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)&fs2, big_dn[bi], 1u, MY_WIC_INTERP_HQCUBIC), S_OK);
            ULONGLONG t0 = GetTickCount64();
            CHECKHR(IWICBitmapScaler_CopyPixels(sc, &r1, 4, 4, dst), E_OUTOFMEMORY);
            CHECK(GetTickCount64() - t0 < 1000);
            IWICBitmapScaler_Release(sc);
        }

        /* Valid downscale & upscale across modes */
        BYTE src8[8 * 8];
        for (int i = 0; i < 64; i++) src8[i] = (BYTE)((i & 7) * 32);
        IWICBitmap *sbm = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 8, 8, &GUID_WICPixelFormat8bppGray, 8, 64, src8, &sbm), S_OK);
        const WICBitmapInterpolationMode modes[] = {
            WICBitmapInterpolationModeNearestNeighbor, WICBitmapInterpolationModeLinear,
            WICBitmapInterpolationModeCubic, WICBitmapInterpolationModeFant, MY_WIC_INTERP_HQCUBIC
        };
        for (size_t mi = 0; mi < sizeof(modes) / sizeof(modes[0]); mi++) {
            sc = NULL;
            CHECKHR(IWICImagingFactory_CreateBitmapScaler(fac, &sc), S_OK);
            CHECKHR(IWICBitmapScaler_Initialize(sc, (IWICBitmapSource *)sbm, 4, 4, modes[mi]), S_OK);
            BYTE out4[16] = { 0 };
            CHECKHR(IWICBitmapScaler_CopyPixels(sc, NULL, 4, 16, out4), S_OK);
            CHECK(out4[3] > out4[0]);
            IWICBitmapScaler_Release(sc);
        }
        IWICBitmap_Release(sbm);
    }

    /* ---- H10G-10: wic_convert strip chunking (sub-byte + byte), median cut, and TryBuf encoders ---- */
    {
        /* 1030-pixel-wide 1bpp BlackWhite -> 4bppGray (crosses 256-pixel strip boundaries at 256, 512, 768, 1024!) */
        UINT w = 1030, sstride = (w + 7) / 8, dstride = (w + 1) / 2;
        BYTE *src1 = (BYTE *)calloc(1, sstride * 2);
        BYTE *dst4 = (BYTE *)calloc(1, dstride * 2);
        CHECK(src1 && dst4);
        for (UINT y = 0; y < 2; y++) {
            for (UINT x = 0; x < w; x++) {
                if (((x + y) & 1) == 0) src1[y * sstride + (x >> 3)] |= (BYTE)(0x80u >> (x & 7));
            }
        }
        IWICBitmap *b1 = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, w, 2, &GUID_WICPixelFormatBlackWhite, sstride, sstride * 2, src1, &b1), S_OK);
        IWICFormatConverter *cv = NULL;
        CHECKHR(IWICImagingFactory_CreateFormatConverter(fac, &cv), S_OK);
        CHECKHR(IWICFormatConverter_Initialize(cv, (IWICBitmapSource *)b1, &GUID_WICPixelFormat4bppGray, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), S_OK);
        CHECKHR(IWICFormatConverter_CopyPixels(cv, NULL, dstride, dstride * 2, dst4), S_OK);
        int bad_px = 0;
        for (UINT y = 0; y < 2; y++) {
            for (UINT x = 0; x < w; x++) {
                unsigned got = (x & 1) ? (dst4[y * dstride + (x >> 1)] & 0xf) : (dst4[y * dstride + (x >> 1)] >> 4);
                unsigned want = (((x + y) & 1) == 0) ? 15u : 0u;
                if (got != want) bad_px++;
            }
        }
        CHECK(bad_px == 0);
        IWICFormatConverter_Release(cv);

        /* Also 1bpp BlackWhite -> 16bppBGR565 across strip boundaries */
        BYTE *dst16 = (BYTE *)calloc(1, w * 2);
        CHECKHR(IWICImagingFactory_CreateFormatConverter(fac, &cv), S_OK);
        CHECKHR(IWICFormatConverter_Initialize(cv, (IWICBitmapSource *)b1, &GUID_WICPixelFormat16bppBGR565, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), S_OK);
        WICRect r0 = { 0, 0, (INT)w, 1 };
        CHECKHR(IWICFormatConverter_CopyPixels(cv, &r0, w * 2, w * 2, dst16), S_OK);
        uint16_t p255, p256, p257, p1029;
        memcpy(&p255, dst16 + 255 * 2, 2);
        memcpy(&p256, dst16 + 256 * 2, 2);
        memcpy(&p257, dst16 + 257 * 2, 2);
        memcpy(&p1029, dst16 + 1029 * 2, 2);
        CHECK(p255 == 0x0000 && p256 == 0xffff && p257 == 0x0000 && p1029 == 0x0000);
        IWICFormatConverter_Release(cv);

        /* Also 128bppRGBAFloat -> 8bppGray across 256-pixel strip boundaries (64-bit byte-offset math) */
        {
            float *src128 = (float *)calloc((size_t)w * 4u, sizeof(float));
            BYTE *dst8 = (BYTE *)calloc(w, 1);
            CHECK(src128 && dst8);
            for (UINT x = 0; x < w; x++) {
                float v = (x & 1) ? 1.0f : 0.0f;
                src128[x * 4u + 0] = v; src128[x * 4u + 1] = v; src128[x * 4u + 2] = v; src128[x * 4u + 3] = 1.0f;
            }
            IWICBitmap *bf = NULL;
            CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, w, 1, &GUID_WICPixelFormat128bppRGBAFloat, w * 16, w * 16, (BYTE *)src128, &bf), S_OK);
            CHECKHR(IWICImagingFactory_CreateFormatConverter(fac, &cv), S_OK);
            CHECKHR(IWICFormatConverter_Initialize(cv, (IWICBitmapSource *)bf, &GUID_WICPixelFormat8bppGray, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), S_OK);
            CHECKHR(IWICFormatConverter_CopyPixels(cv, NULL, w, w, dst8), S_OK);
            CHECK(dst8[0] == 0 && dst8[255] == 255 && dst8[256] == 0 && dst8[257] == 255 && dst8[1029] == 255);
            IWICFormatConverter_Release(cv);
            IWICBitmap_Release(bf);
            free(src128); free(dst8);
        }
        IWICBitmap_Release(b1);
        free(src1); free(dst4); free(dst16);

        /* Median cut: valid 8x8 + transparent entry */
        BYTE bgra[8 * 8 * 4];
        for (int i = 0; i < 64; i++) {
            bgra[i * 4 + 0] = (BYTE)((i * 37) & 255);
            bgra[i * 4 + 1] = (BYTE)((i * 73) & 255);
            bgra[i * 4 + 2] = (BYTE)((i * 19) & 255);
            bgra[i * 4 + 3] = 255;
        }
        IWICBitmap *bm8 = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 8, 8, &GUID_WICPixelFormat32bppBGRA, 32, sizeof(bgra), bgra, &bm8), S_OK);
        IWICPalette *pal = NULL;
        CHECKHR(IWICImagingFactory_CreatePalette(fac, &pal), S_OK);
        CHECKHR(IWICPalette_InitializeFromBitmap(pal, (IWICBitmapSource *)bm8, 16, TRUE), S_OK);
        UINT pcnt = 0;
        WICColor pcols[16] = { 0 };
        CHECKHR(IWICPalette_GetColors(pal, 16, pcols, &pcnt), S_OK);
        CHECK(pcnt == 16 && pcols[15] == 0);
        IWICPalette_Release(pal);

        /* Median cut on huge source: must fail cleanly with E_OUTOFMEMORY */
        FakeSource huge_mc = { &fake_src_vtbl, 1, 65536u, 16384u, GUID_WICPixelFormat32bppBGRA, 0x42 };
        CHECKHR(IWICImagingFactory_CreatePalette(fac, &pal), S_OK);
        CHECKHR(IWICPalette_InitializeFromBitmap(pal, (IWICBitmapSource *)&huge_mc, 16, FALSE), E_OUTOFMEMORY);
        IWICPalette_Release(pal);

        /* Round-trip encode+decode for PNG, BMP, GIF (2 frames), TIFF (2 frames: 24bppBGR swap + 8bppGray) */
        const GUID *fmts[4] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatBmp, &GUID_ContainerFormatGif, &GUID_ContainerFormatTiff };
        for (int ci = 0; ci < 4; ci++) {
            IStream *st = make_mem_stream();
            IWICBitmapEncoder *enc = NULL;
            CHECKHR(IWICImagingFactory_CreateEncoder(fac, fmts[ci], NULL, &enc), S_OK);
            CHECKHR(IWICBitmapEncoder_Initialize(enc, st, WICBitmapEncoderNoCache), S_OK);
            int nframes = (ci >= 2) ? 2 : 1;
            for (int fi = 0; fi < nframes; fi++) {
                IWICBitmapFrameEncode *fe = NULL;
                CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
                CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
                CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 8, 8), S_OK);
                GUID pf = (ci == 2) ? GUID_WICPixelFormat8bppIndexed :
                          (ci == 3 && fi == 1) ? GUID_WICPixelFormat8bppGray : GUID_WICPixelFormat24bppBGR;
                CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
                CHECKHR(IWICBitmapFrameEncode_WriteSource(fe, (IWICBitmapSource *)bm8, NULL), S_OK);
                CHECKHR(IWICBitmapFrameEncode_Commit(fe), S_OK);
                IWICBitmapFrameEncode_Release(fe);
            }
            CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
            IWICBitmapEncoder_Release(enc);

            LARGE_INTEGER z = { 0 };
            IStream_Seek(st, z, STREAM_SEEK_SET, NULL);
            IWICBitmapDecoder *dec = NULL;
            CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, st, NULL, WICDecodeMetadataCacheOnLoad, &dec), S_OK);
            if (dec) {
                UINT fc = 0;
                CHECKHR(IWICBitmapDecoder_GetFrameCount(dec, &fc), S_OK);
                CHECK(fc == (UINT)nframes);
                IWICBitmapFrameDecode *fd = NULL;
                CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fd), S_OK);
                if (fd) {
                    UINT dw = 0, dh = 0;
                    CHECKHR(IWICBitmapFrameDecode_GetSize(fd, &dw, &dh), S_OK);
                    CHECK(dw == 8 && dh == 8);
                    IWICBitmapFrameDecode_Release(fd);
                }
                IWICBitmapDecoder_Release(dec);
            }
            IStream_Release(st);
        }

        /* Oversized encoder WritePixels must return E_OUTOFMEMORY cleanly */
        {
            IStream *st = make_mem_stream();
            IWICBitmapEncoder *enc = NULL;
            IWICBitmapFrameEncode *fe = NULL;
            CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc), S_OK);
            CHECKHR(IWICBitmapEncoder_Initialize(enc, st, WICBitmapEncoderNoCache), S_OK);
            CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
            CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
            CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 1, 0x7fffffffu), S_OK);
            GUID pf = GUID_WICPixelFormat8bppGray;
            CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
            BYTE one[4] = { 0 };
            CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 1, 4, 4, one), E_OUTOFMEMORY);
            IWICBitmapFrameEncode_Release(fe);
            IWICBitmapEncoder_Release(enc);
            IStream_Release(st);
        }

        IWICBitmap_Release(bm8);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
    IWICImagingFactory_Release(fac);
    CoUninitialize();
}

/* ===================================================================== H10G-1: Wayland surface overflow guard */
static LRESULT CALLBACK wl_wndproc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(hw, &ps);
        RECT rc;
        GetClientRect(hw, &rc);
        HBRUSH br = CreateSolidBrush(RGB(0x20, 0x80, 0xe0));
        FillRect(dc, &rc, br);
        DeleteObject(br);
        EndPaint(hw, &ps);
        return 0;
    }
    return DefWindowProcA(hw, msg, wp, lp);
}

static void pump_msgs(void)
{
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&m);
        DispatchMessageA(&m);
    }
}

static void test_h10g1_wayland(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = wl_wndproc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "H10G1WL";
    RegisterClassA(&wc);
    HWND hw = CreateWindowExA(0, "H10G1WL", "h10g1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              0, 0, 64, 64, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw != NULL);
    if (!hw) return;
    ShowWindow(hw, SW_SHOW);
    UpdateWindow(hw);
    pump_msgs();

    /* Set a normal 32x32 icon to exercise apply_icon checked accumulation */
    ICONINFO ii = { 0 };
    ii.fIcon = TRUE;
    ii.hbmMask = CreateBitmap(32, 32, 1, 1, NULL);
    ii.hbmColor = CreateBitmap(32, 32, 1, 32, NULL);
    HICON hi = CreateIconIndirect(&ii);
    CHECK(hi != NULL);
    if (hi) {
        SendMessageA(hw, WM_SETICON, ICON_BIG, (LPARAM)hi);
        pump_msgs();
    }

    /* Resize to i386-wrapping (32769 x 32768 -> 4GiB+128KiB) and stride-wrapping (536870912 x 1) sizes */
    SetWindowPos(hw, NULL, 0, 0, 32769, 32768, SWP_NOMOVE | SWP_NOZORDER);
    InvalidateRect(hw, NULL, TRUE);
    UpdateWindow(hw);
    pump_msgs();

    SetWindowPos(hw, NULL, 0, 0, 536870912, 1, SWP_NOMOVE | SWP_NOZORDER);
    InvalidateRect(hw, NULL, TRUE);
    UpdateWindow(hw);
    pump_msgs();

    /* Recover to normal 64x64 and paint cleanly */
    SetWindowPos(hw, NULL, 0, 0, 64, 64, SWP_NOMOVE | SWP_NOZORDER);
    InvalidateRect(hw, NULL, TRUE);
    UpdateWindow(hw);
    pump_msgs();

    if (hi) DestroyIcon(hi);
    DeleteObject(ii.hbmMask);
    DeleteObject(ii.hbmColor);
    DestroyWindow(hw);
    pump_msgs();
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "wl") == 0) {
        test_h10g1_wayland();
        if (fails) { printf("TEST_H10_W1A_GFX_1440 WL FAIL (%d)\n", fails); return 1; }
        printf("TEST_H10_W1A_GFX_1440 WL OK\n");
        return 0;
    }
    test_h10g3_gdiplus_dd();
    test_h10g2_gl_font_bitmaps();
    test_h10_wic();
    if (fails) { printf("TEST_H10_W1A_GFX_1440 FAIL (%d)\n", fails); return 1; }
    printf("TEST_H10_W1A_GFX_1440 OK\n");
    return 0;
}
