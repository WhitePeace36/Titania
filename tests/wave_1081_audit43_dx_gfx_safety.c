/* wave_1081_audit43_dx_gfx_safety: Deep Audit #43 (graphics/imaging). A count larger than the caller's array used to
 * size a std::vector copy (std::bad_alloc -> std::terminate, the process died) instead of failing the call:
 *   - IWICPalette::InitializeCustom, IWICColorContext::InitializeFromMemory -> E_INVALIDARG, object unchanged
 *   - ID2D1Factory::CreateStrokeStyle (D2D1_DASH_STYLE_CUSTOM) -> E_INVALIDARG, *out NULL
 *   - IWICBitmapFrameEncode::WritePixels: the frame buffer is calloc'd (S_OK or E_OUTOFMEMORY, never terminate)
 * The arrays end right before a PAGE_NOACCESS page so the over-long count reaches unreadable memory. */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <wincodec.h>
#include <d2d1.h>
#include <stdio.h>
#include <string.h>

static int failures, checks;
#define ok(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)

/* `bytes` usable bytes that end exactly at a PAGE_NOACCESS page */
static BYTE *edge_buf(SIZE_T bytes)
{
    DWORD old;
    BYTE *p = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p || !VirtualProtect(p + 0x1000, 0x1000, PAGE_NOACCESS, &old)) return NULL;
    memset(p, 0x11, 0x1000);
    return p + 0x1000 - bytes;
}

static void test_wic(IWICImagingFactory *fac)
{
    WICColor *cols = (WICColor *)edge_buf(2 * sizeof(WICColor));
    IWICPalette *pal = NULL;
    UINT n = 0;
    HRESULT hr;
    ok(cols != NULL, "edge_buf");
    if (!cols) return;
    cols[0] = 0xff000000; cols[1] = 0xffffffff;

    hr = IWICImagingFactory_CreatePalette(fac, &pal);
    ok(hr == S_OK && pal, "CreatePalette %#lx", hr);
    if (pal) {
        ok(IWICPalette_InitializeCustom(pal, cols, 2) == S_OK, "InitializeCustom 2");
        hr = IWICPalette_InitializeCustom(pal, cols, 0x40000000);
        ok(hr == E_INVALIDARG, "InitializeCustom past the array %#lx", hr);
        ok(IWICPalette_InitializeCustom(pal, NULL, 3) == E_INVALIDARG, "InitializeCustom NULL");
        ok(IWICPalette_GetColorCount(pal, &n) == S_OK && n == 2, "palette kept (%u colours)", n);
        ok(IWICPalette_InitializeCustom(pal, NULL, 0) == S_OK, "InitializeCustom empty");
        IWICPalette_Release(pal);
    }

    BYTE *icc = edge_buf(16);
    IWICColorContext *cc = NULL;
    UINT got = 0;
    hr = IWICImagingFactory_CreateColorContext(fac, &cc);
    ok(hr == S_OK && cc, "CreateColorContext %#lx", hr);
    if (cc && icc) {
        hr = IWICColorContext_InitializeFromMemory(cc, icc, 0xfffffff0u);
        ok(hr == E_INVALIDARG, "InitializeFromMemory past the buffer %#lx", hr);
        ok(IWICColorContext_InitializeFromMemory(cc, NULL, 4) == E_INVALIDARG, "InitializeFromMemory NULL");
        ok(IWICColorContext_GetProfileBytes(cc, 0, NULL, &got) == WINCODEC_ERR_NOTINITIALIZED, "still uninitialised");
        ok(IWICColorContext_InitializeFromMemory(cc, icc, 16) == S_OK, "InitializeFromMemory 16");
        ok(IWICColorContext_GetProfileBytes(cc, 0, NULL, &got) == S_OK && got == 16, "profile %u bytes", got);
    }
    if (cc) IWICColorContext_Release(cc);
}

/* a 1 GiB frame (16384 x 16384 BGRA): either allocated or E_OUTOFMEMORY, the process lives */
static void test_big_encoder_frame(IWICImagingFactory *fac)
{
    IStream *s = NULL;
    IWICBitmapEncoder *e = NULL;
    IWICBitmapFrameEncode *f = NULL;
    IPropertyBag2 *bag = NULL;
    WICPixelFormatGUID g = GUID_WICPixelFormat32bppBGRA;
    static BYTE line[16384 * 4];
    HRESULT hr;

    ok(CreateStreamOnHGlobal(NULL, TRUE, &s) == S_OK, "stream");
    hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatBmp, NULL, &e);
    ok(hr == S_OK && e, "CreateEncoder %#lx", hr);
    if (e && s) {
        ok(IWICBitmapEncoder_Initialize(e, s, WICBitmapEncoderNoCache) == S_OK, "encoder Initialize");
        ok(IWICBitmapEncoder_CreateNewFrame(e, &f, &bag) == S_OK && f, "CreateNewFrame");
        if (f) {
            ok(IWICBitmapFrameEncode_Initialize(f, bag) == S_OK, "frame Initialize");
            ok(IWICBitmapFrameEncode_SetSize(f, 16384, 16384) == S_OK, "SetSize");
            ok(IWICBitmapFrameEncode_SetPixelFormat(f, &g) == S_OK, "SetPixelFormat");
            hr = IWICBitmapFrameEncode_WritePixels(f, 1, sizeof line, sizeof line, line);
            ok(hr == S_OK || hr == E_OUTOFMEMORY, "WritePixels big frame %#lx", hr);
            hr = IWICBitmapFrameEncode_WritePixels(f, 1, 4, 4, line);
            ok(hr == E_INVALIDARG, "WritePixels short stride %#lx", hr);
            IWICBitmapFrameEncode_Release(f);
        }
        if (bag) IPropertyBag2_Release(bag);
    }
    if (e) IWICBitmapEncoder_Release(e);
    if (s) IStream_Release(s);
}

static void test_d2d1_dashes(void)
{
    ID2D1Factory *fac = NULL;
    ID2D1StrokeStyle *ss = (ID2D1StrokeStyle *)(ULONG_PTR)1;
    D2D1_STROKE_STYLE_PROPERTIES sp = { D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT, D2D1_CAP_STYLE_FLAT,
                                        D2D1_LINE_JOIN_MITER, 10.0f, D2D1_DASH_STYLE_CUSTOM, 0.0f };
    FLOAT *d = (FLOAT *)edge_buf(2 * sizeof(FLOAT));
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory, NULL, (void **)&fac);
    ok(hr == S_OK && fac, "D2D1CreateFactory %#lx", hr);
    ok(d != NULL, "edge_buf");
    if (!fac || !d) return;
    d[0] = 2.0f; d[1] = 1.0f;

    hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, d, 0x40000000, &ss);
    ok(hr == E_INVALIDARG && ss == NULL, "CreateStrokeStyle past the array %#lx %p", hr, (void *)ss);
    ss = NULL;
    ok(ID2D1Factory_CreateStrokeStyle(fac, &sp, NULL, 2, &ss) == E_INVALIDARG && !ss, "custom dashes NULL");
    hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, d, 2, &ss);
    ok(hr == S_OK && ss, "CreateStrokeStyle 2 dashes %#lx", hr);
    if (ss) {
        FLOAT out[2] = { 0 };
        ok(ID2D1StrokeStyle_GetDashesCount(ss) == 2, "dash count %u", ID2D1StrokeStyle_GetDashesCount(ss));
        ID2D1StrokeStyle_GetDashes(ss, out, 2);
        ok(out[0] == 2.0f && out[1] == 1.0f, "dashes %g %g", out[0], out[1]);
        ID2D1StrokeStyle_Release(ss);
    }
    ID2D1Factory_Release(fac);
}

int main(void)
{
    IWICImagingFactory *fac = NULL;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    ok(hr == S_OK && fac, "WIC factory %#lx", hr);
    if (fac) {
        test_wic(fac);
        test_big_encoder_frame(fac);
        IWICImagingFactory_Release(fac);
    }
    test_d2d1_dashes();
    CoUninitialize();
    if (failures) { printf("WAVE_1081 FAIL %d/%d\n", failures, checks); return 1; }
    printf("WAVE_1081 OK %d checks\n", checks);
    return 0;
}
