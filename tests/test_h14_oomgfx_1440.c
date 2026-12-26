/* Regression tests for SIB-OOM-7/8 & guest-probe/NX hardening in WIC & Direct2D:
 *   - wic_codecs.cpp: CreateEncoderPropertyBag opts/pstrName/bag probes & count cap,
 *                     PropBag Read/Write bad-pointer safety, oversized PNG tRNS cap,
 *                     fallible decoder/encoder/component-info/color-context factories.
 *   - wic_proxy.cpp:  wic_iface_valid enforces tt_code_callable (rejects NX vtable slots).
 *   - wic.cpp:        WicStream/ColorContext InitializeFromFilename bad-pointer probe,
 *                     fallible ColorContext profile & Palette storage, GetColors/GetProfileBytes probes.
 *   - wic_formats.cpp / wic_meta.cpp: fallible backend & metadata reader/writer/handler factories.
 *   - d2d1_effect.cpp: RegisterEffectFromString tt_code_callable on factory/set/get callbacks &
 *                     xml/propertyName probes; PropsT GetPropertyIndex/GetPropertyName/GetValue/
 *                     GetSubProperties probes & fallible Bag allocation.
 *   - d2d1.cpp / d2d1_geom.cpp / d2d1_list.cpp / d2d1_target.cpp: fallible bitmap/brush/stroke/
 *                     mesh/list allocations and bounds checks.
 */
#define CINTERFACE
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oaidl.h>
#include <ocidl.h>
#include <wincodec.h>
#include <d2d1.h>
#include <d2d1_1.h>
#include <d2d1effects.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); fflush(stderr); } \
} while (0)
#define REL(o) do { if (o) { IUnknown_Release((IUnknown *)(o)); (o) = NULL; } } while (0)
#define BAD_PTR ((void *)(uintptr_t)0x1234u)

DEFINE_GUID(IID_ID2D1Factory1_T,         0xbb12d362, 0xdaee, 0x4b9a, 0xaa, 0x1d, 0x14, 0xba, 0x40, 0x1c, 0xfa, 0x1f);
DEFINE_GUID(CLSID_D2D12DAffine_T,        0x6aa97485, 0x6354, 0x4cfc, 0x90, 0x8c, 0xe4, 0xa7, 0x4f, 0x62, 0xc9, 0x6c);
DEFINE_GUID(CLSID_CustomNx1_T,           0xa1144001, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x01);
DEFINE_GUID(CLSID_CustomNx2_T,           0xa1144002, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x02);
DEFINE_GUID(CLSID_CustomNx3_T,           0xa1144003, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x03);
DEFINE_GUID(CLSID_CustomNx4_T,           0xa1144004, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x04);
DEFINE_GUID(CLSID_CustomNx5_T,           0xa1144005, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x05);
DEFINE_GUID(CLSID_CustomOk_T,            0xa1144006, 0x1111, 0x2222, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0x06);
DEFINE_GUID(IID_IWICComponentFactory_T,  0x412d0c3a, 0x9650, 0x44fa, 0xaf, 0x5b, 0xdd, 0x2a, 0x06, 0xc8, 0xe8, 0xfb);
DEFINE_GUID(CLSID_WICImagingFactory2_T,  0x317d06e8, 0x5f24, 0x433d, 0xbd, 0xf7, 0x79, 0xce, 0x68, 0xd8, 0xab, 0xc2);
DEFINE_GUID(GUID_ContainerFormatDds_T,   0x9967cb95, 0x2e85, 0x4ac8, 0x8c, 0xa2, 0x83, 0xd7, 0xcc, 0xd4, 0x25, 0xc9);
DEFINE_GUID(GUID_MetadataFormatChunktEXt_T, 0x568d8936, 0xc0a9, 0x4923, 0x90, 0x5d, 0xdf, 0x2b, 0x38, 0x23, 0x8f, 0xbc);

typedef struct D2D1PropVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    UINT32  (WINAPI *GetPropertyCount)(void *);
    HRESULT (WINAPI *GetPropertyName)(void *, UINT32, WCHAR *, UINT32);
    UINT32  (WINAPI *GetPropertyNameLength)(void *, UINT32);
    UINT32  (WINAPI *GetType)(void *, UINT32);
    UINT32  (WINAPI *GetPropertyIndex)(void *, const WCHAR *);
    HRESULT (WINAPI *SetValueByName)(void *, const WCHAR *, UINT32, const BYTE *, UINT32);
    HRESULT (WINAPI *SetValue)(void *, UINT32, UINT32, const BYTE *, UINT32);
    HRESULT (WINAPI *GetValueByName)(void *, const WCHAR *, UINT32, BYTE *, UINT32);
    HRESULT (WINAPI *GetValue)(void *, UINT32, UINT32, BYTE *, UINT32);
    UINT32  (WINAPI *GetValueSize)(void *, UINT32);
    HRESULT (WINAPI *GetSubProperties)(void *, UINT32, void **);
} D2D1PropVtbl;
typedef struct D2D1Prop { D2D1PropVtbl *lpVtbl; } D2D1Prop;

typedef struct D2D1PropBinding {
    const WCHAR *propertyName;
    HRESULT (WINAPI *setFunction)(IUnknown *, const BYTE *, UINT32);
    HRESULT (WINAPI *getFunction)(const IUnknown *, BYTE *, UINT32, UINT32 *);
} D2D1PropBinding;

typedef HRESULT (WINAPI *RegisterEffectFromString_fn)(void *, const GUID *, const WCHAR *, const D2D1PropBinding *, UINT32, void *);
typedef HRESULT (WINAPI *UnregisterEffect_fn)(void *, const GUID *);
typedef HRESULT (WINAPI *GetEffectProperties_fn)(void *, const GUID *, void **);
typedef HRESULT (WINAPI *CreateEncoderPropertyBag_fn)(void *, PROPBAG2 *, UINT, IPropertyBag2 **);

static HRESULT WINAPI dummy_effect_factory(IUnknown **out)
{
    if (out) *out = NULL;
    return E_NOTIMPL;
}

static HRESULT WINAPI dummy_prop_set(IUnknown *e, const BYTE *d, UINT32 n)
{
    (void)e; (void)d; (void)n;
    return S_OK;
}

static HRESULT WINAPI dummy_prop_get(const IUnknown *e, BYTE *d, UINT32 n, UINT32 *a)
{
    (void)e; (void)d; (void)n;
    if (a) *a = 0;
    return S_OK;
}

/* Minimal valid 1x1 8-bit indexed PNG with an oversized 4096-byte tRNS chunk */
static uint32_t crc32_png(const BYTE *p, size_t n)
{
    uint32_t c = 0xffffffffu;
    for (size_t i = 0; i < n; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++) c = (c >> 1) ^ (0xedb88320u & (uint32_t)-(int32_t)(c & 1u));
    }
    return c ^ 0xffffffffu;
}
static void put_be32(BYTE *p, uint32_t v)
{
    p[0] = (BYTE)(v >> 24); p[1] = (BYTE)(v >> 16); p[2] = (BYTE)(v >> 8); p[3] = (BYTE)v;
}
static size_t append_png_chunk(BYTE *dst, const char tag[4], const BYTE *data, uint32_t len)
{
    put_be32(dst, len);
    memcpy(dst + 4, tag, 4);
    if (len) memcpy(dst + 8, data, len);
    uint32_t crc = crc32_png(dst + 4, 4 + len);
    put_be32(dst + 8 + len, crc);
    return 12 + len;
}

static void test_wic_probes_and_factories(BYTE *ro_page, BYTE *nx_page)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory2_T, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "CoCreateInstance(WICFactory2) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* 1. CreateEncoderPropertyBag probes & count cap (wic_codecs.cpp) */
    IUnknown *comp_fac = NULL;
    hr = IUnknown_QueryInterface((IUnknown *)fac, &IID_IWICComponentFactory_T, (void **)&comp_fac);
    CHECK(SUCCEEDED(hr) && comp_fac != NULL, "QI IWICComponentFactory hr=%#lx", (unsigned long)hr);
    if (comp_fac) {
        /* IWICComponentFactory slot 34 = CreateEncoderPropertyBag (IWICImagingFactory has 28 slots: 0..27,
         * IWICComponentFactory adds 7 slots: 28..34) */
        CreateEncoderPropertyBag_fn create_bag = (CreateEncoderPropertyBag_fn)((*(void ***)comp_fac)[34]);
        IPropertyBag2 *bag = (IPropertyBag2 *)(uintptr_t)0xdeadbeefu;

        hr = create_bag(comp_fac, (PROPBAG2 *)BAD_PTR, 1, &bag);
        CHECK(hr == E_INVALIDARG && bag == NULL, "CreateEncoderPropertyBag(bad opts) hr=%#lx bag=%p", (unsigned long)hr, (void *)bag);

        PROPBAG2 bad_name = {0};
        bad_name.pstrName = (LPOLESTR)BAD_PTR;
        bad_name.vt = VT_R4;
        bag = (IPropertyBag2 *)(uintptr_t)0xdeadbeefu;
        hr = create_bag(comp_fac, &bad_name, 1, &bag);
        CHECK(hr == E_INVALIDARG && bag == NULL, "CreateEncoderPropertyBag(bad pstrName) hr=%#lx", (unsigned long)hr);

        hr = create_bag(comp_fac, NULL, 0, (IPropertyBag2 **)ro_page);
        CHECK(hr == E_INVALIDARG, "CreateEncoderPropertyBag(ro out) hr=%#lx", (unsigned long)hr);

        PROPBAG2 good_opt = {0};
        good_opt.pstrName = (LPOLESTR)L"ImageQuality";
        good_opt.vt = VT_R4;
        bag = (IPropertyBag2 *)(uintptr_t)0xdeadbeefu;
        hr = create_bag(comp_fac, &good_opt, 0x40000000u, &bag);
        CHECK(hr == E_INVALIDARG && bag == NULL, "CreateEncoderPropertyBag(huge count) hr=%#lx", (unsigned long)hr);

        bag = NULL;
        hr = create_bag(comp_fac, &good_opt, 1, &bag);
        CHECK(SUCCEEDED(hr) && bag != NULL, "CreateEncoderPropertyBag(valid) hr=%#lx", (unsigned long)hr);
        if (bag) {
            /* PropBag Read/Write with unreadable pstrName */
            VARIANT val;
            VariantInit(&val);
            HRESULT err = S_OK;
            hr = IPropertyBag2_Read(bag, 1, &bad_name, NULL, &val, &err);
            CHECK(FAILED(hr), "PropBag::Read(bad pstrName) should fail hr=%#lx", (unsigned long)hr);

            val.vt = VT_R4;
            val.fltVal = 0.75f;
            hr = IPropertyBag2_Write(bag, 1, &bad_name, &val);
            CHECK(FAILED(hr), "PropBag::Write(bad pstrName) should fail hr=%#lx", (unsigned long)hr);

            /* Valid round-trip */
            hr = IPropertyBag2_Write(bag, 1, &good_opt, &val);
            CHECK(SUCCEEDED(hr), "PropBag::Write(valid) hr=%#lx", (unsigned long)hr);
            VARIANT outv;
            VariantInit(&outv);
            hr = IPropertyBag2_Read(bag, 1, &good_opt, NULL, &outv, &err);
            CHECK(SUCCEEDED(hr) && outv.vt == VT_R4 && outv.fltVal == 0.75f, "PropBag::Read(valid) hr=%#lx", (unsigned long)hr);
            VariantClear(&outv);

            ULONG cnt = 0;
            hr = IPropertyBag2_CountProperties(bag, &cnt);
            CHECK(SUCCEEDED(hr) && cnt == 1, "PropBag::CountProperties hr=%#lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
            PROPBAG2 info = {0};
            ULONG got = 0;
            hr = IPropertyBag2_GetPropertyInfo(bag, 0, 1, &info, &got);
            CHECK(SUCCEEDED(hr) && got == 1 && info.pstrName && wcscmp(info.pstrName, L"ImageQuality") == 0,
                  "PropBag::GetPropertyInfo hr=%#lx", (unsigned long)hr);
            CoTaskMemFree(info.pstrName);
            REL(bag);
        }
        REL(comp_fac);
    }

    /* 2. WIC proxy tt_code_callable check (wic_proxy.cpp) */
    HMODULE wic_mod = GetModuleHandleA("windowscodecs.dll");
    if (!wic_mod) wic_mod = LoadLibraryA("windowscodecs.dll");
    CHECK(wic_mod != NULL, "windowscodecs.dll loaded");
    if (wic_mod) {
        typedef HRESULT (WINAPI *GetSizeProxy_fn)(void *, UINT *, UINT *);
        typedef HRESULT (WINAPI *GetColorCountProxy_fn)(void *, UINT *);
        GetSizeProxy_fn pGetSize = (GetSizeProxy_fn)(void *)GetProcAddress(wic_mod, "IWICBitmapSource_GetSize_Proxy");
        GetColorCountProxy_fn pGetCnt = (GetColorCountProxy_fn)(void *)GetProcAddress(wic_mod, "IWICPalette_GetColorCount_Proxy");
        CHECK(pGetSize && pGetCnt, "WIC proxy exports resolved");
        if (pGetSize && pGetCnt) {
            void *fake_vtbl[16];
            for (int i = 0; i < 16; i++) fake_vtbl[i] = nx_page;
            void *fake_obj = fake_vtbl;
            UINT w = 0, h = 0, cnt = 0;
            hr = pGetSize(&fake_obj, &w, &h);
            CHECK(hr == E_INVALIDARG, "IWICBitmapSource_GetSize_Proxy(NX vtable) hr=%#lx", (unsigned long)hr);
            hr = pGetCnt(&fake_obj, &cnt);
            CHECK(hr == E_INVALIDARG, "IWICPalette_GetColorCount_Proxy(NX vtable) hr=%#lx", (unsigned long)hr);
        }
    }

    /* 3. WicStream & ColorContext InitializeFromFilename probes + fallible profile (wic.cpp) */
    IWICStream *stm = NULL;
    hr = IWICImagingFactory_CreateStream(fac, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStream hr=%#lx", (unsigned long)hr);
    if (stm) {
        hr = IWICStream_InitializeFromFilename(stm, (LPCWSTR)BAD_PTR, GENERIC_READ);
        CHECK(hr == E_INVALIDARG, "WicStream::InitializeFromFilename(BAD_PTR) hr=%#lx", (unsigned long)hr);
        REL(stm);
    }

    IWICColorContext *cc = NULL;
    hr = IWICImagingFactory_CreateColorContext(fac, &cc);
    CHECK(SUCCEEDED(hr) && cc != NULL, "CreateColorContext hr=%#lx", (unsigned long)hr);
    if (cc) {
        hr = IWICColorContext_InitializeFromFilename(cc, (LPCWSTR)BAD_PTR);
        CHECK(hr == E_INVALIDARG, "ColorContext::InitializeFromFilename(BAD_PTR) hr=%#lx", (unsigned long)hr);

        BYTE prof[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        hr = IWICColorContext_InitializeFromMemory(cc, prof, sizeof prof);
        CHECK(SUCCEEDED(hr), "ColorContext::InitializeFromMemory hr=%#lx", (unsigned long)hr);

        UINT actual = 0;
        hr = IWICColorContext_GetProfileBytes(cc, sizeof prof, ro_page, &actual);
        CHECK(hr == E_INVALIDARG, "ColorContext::GetProfileBytes(ro buf) hr=%#lx", (unsigned long)hr);
        hr = IWICColorContext_GetProfileBytes(cc, 0, NULL, (UINT *)ro_page);
        CHECK(hr == E_INVALIDARG, "ColorContext::GetProfileBytes(ro actual) hr=%#lx", (unsigned long)hr);

        BYTE got_prof[16] = {0};
        hr = IWICColorContext_GetProfileBytes(cc, sizeof got_prof, got_prof, &actual);
        CHECK(SUCCEEDED(hr) && actual == sizeof prof && memcmp(got_prof, prof, sizeof prof) == 0,
              "ColorContext::GetProfileBytes(valid) hr=%#lx actual=%u", (unsigned long)hr, actual);
        REL(cc);
    }

    /* 4. Palette fallible allocation (> 256 colors heap path) & GetColors probes (wic.cpp) */
    IWICPalette *pal = NULL;
    hr = IWICImagingFactory_CreatePalette(fac, &pal);
    CHECK(SUCCEEDED(hr) && pal != NULL, "CreatePalette hr=%#lx", (unsigned long)hr);
    if (pal) {
        WICColor big_pal[300];
        for (UINT i = 0; i < 300; i++) big_pal[i] = 0xff000000u | (i * 0x010101u & 0xffffffu);
        hr = IWICPalette_InitializeCustom(pal, big_pal, 300);
        CHECK(SUCCEEDED(hr), "Palette::InitializeCustom(300) hr=%#lx", (unsigned long)hr);

        UINT got = 0;
        hr = IWICPalette_GetColors(pal, 300, (WICColor *)ro_page, &got);
        CHECK(hr == E_INVALIDARG, "Palette::GetColors(ro out) hr=%#lx", (unsigned long)hr);
        WICColor out_pal[300];
        hr = IWICPalette_GetColors(pal, 300, out_pal, (UINT *)ro_page);
        CHECK(hr == E_INVALIDARG, "Palette::GetColors(ro actual) hr=%#lx", (unsigned long)hr);
        hr = IWICPalette_GetColors(pal, 300, out_pal, &got);
        CHECK(SUCCEEDED(hr) && got == 300 && memcmp(out_pal, big_pal, sizeof big_pal) == 0,
              "Palette::GetColors(300) hr=%#lx got=%u", (unsigned long)hr, got);

        /* Overflowing count rejected cleanly */
        hr = IWICPalette_InitializeCustom(pal, big_pal, 0x40000001u);
        CHECK(hr == E_INVALIDARG, "Palette::InitializeCustom(overflow) hr=%#lx", (unsigned long)hr);
        REL(pal);
    }

    /* 5. Oversized tRNS PNG decode + factory/codec/metadata/component-info smoke */
    {
        BYTE png_buf[5120];
        size_t pos = 0;
        static const BYTE sig[8] = { 0x89, 'P', 'N', 'G', 0x0d, 0x0a, 0x1a, 0x0a };
        memcpy(png_buf + pos, sig, 8); pos += 8;
        BYTE ihdr[13] = { 0, 0, 0, 1, 0, 0, 0, 1, 8, 3, 0, 0, 0 }; /* 1x1 8-bit indexed */
        pos += append_png_chunk(png_buf + pos, "IHDR", ihdr, 13);
        BYTE plte[3] = { 0x11, 0x22, 0x33 };
        pos += append_png_chunk(png_buf + pos, "PLTE", plte, 3);
        BYTE trns[4096];
        memset(trns, 0x80, sizeof trns);
        pos += append_png_chunk(png_buf + pos, "tRNS", trns, sizeof trns);
        /* Valid zlib stream for 1 row of filter=0, pixel=0 (2 bytes: 0x00, 0x00) */
        static const BYTE idat[] = { 0x78, 0x9c, 0x63, 0x60, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01 };
        pos += append_png_chunk(png_buf + pos, "IDAT", idat, sizeof idat);
        pos += append_png_chunk(png_buf + pos, "IEND", NULL, 0);

        IWICStream *ps = NULL;
        hr = IWICImagingFactory_CreateStream(fac, &ps);
        CHECK(SUCCEEDED(hr) && ps, "CreateStream(png)");
        if (ps) {
            hr = IWICStream_InitializeFromMemory(ps, png_buf, (DWORD)pos);
            CHECK(SUCCEEDED(hr), "InitializeFromMemory(png) hr=%#lx", (unsigned long)hr);
            IWICBitmapDecoder *dec = NULL;
            hr = IWICImagingFactory_CreateDecoderFromStream(fac, (IStream *)ps, NULL, WICDecodeMetadataCacheOnDemand, &dec);
            CHECK(SUCCEEDED(hr) && dec, "CreateDecoderFromStream(oversized tRNS PNG) hr=%#lx", (unsigned long)hr);
            if (dec) {
                IWICBitmapFrameDecode *fr = NULL;
                hr = IWICBitmapDecoder_GetFrame(dec, 0, &fr);
                CHECK(SUCCEEDED(hr) && fr, "PNG GetFrame hr=%#lx", (unsigned long)hr);
                if (fr) {
                    IWICMetadataQueryReader *qr = NULL;
                    hr = IWICBitmapFrameDecode_GetMetadataQueryReader(fr, &qr);
                    CHECK(SUCCEEDED(hr) && qr, "PNG Frame GetMetadataQueryReader hr=%#lx", (unsigned long)hr);
                    REL(qr);
                    REL(fr);
                }
                REL(dec);
            }
            REL(ps);
        }
    }

    /* Smoke every converted factory path */
    {
        IWICBitmap *bmp = NULL;
        hr = IWICImagingFactory_CreateBitmap(fac, 4, 4, &GUID_WICPixelFormat32bppBGRA, WICBitmapCacheOnLoad, &bmp);
        CHECK(SUCCEEDED(hr) && bmp, "CreateBitmap hr=%#lx", (unsigned long)hr);
        REL(bmp);

        IEnumUnknown *en = NULL;
        hr = IWICImagingFactory_CreateComponentEnumerator(fac, WICDecoder, 0, &en);
        CHECK(SUCCEEDED(hr) && en, "CreateComponentEnumerator hr=%#lx", (unsigned long)hr);
        REL(en);

        const GUID *dec_fmts[] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatBmp, &GUID_ContainerFormatGif,
                                   &GUID_ContainerFormatIco, &GUID_ContainerFormatTiff, &GUID_ContainerFormatDds_T };
        for (size_t i = 0; i < sizeof(dec_fmts) / sizeof(dec_fmts[0]); i++) {
            IWICBitmapDecoder *d = NULL;
            hr = IWICImagingFactory_CreateDecoder(fac, dec_fmts[i], NULL, &d);
            CHECK(SUCCEEDED(hr) && d, "CreateDecoder[%u] hr=%#lx", (unsigned)i, (unsigned long)hr);
            REL(d);
        }
        const GUID *enc_fmts[] = { &GUID_ContainerFormatPng, &GUID_ContainerFormatBmp, &GUID_ContainerFormatGif,
                                   &GUID_ContainerFormatTiff, &GUID_ContainerFormatDds_T };
        for (size_t i = 0; i < sizeof(enc_fmts) / sizeof(enc_fmts[0]); i++) {
            IWICBitmapEncoder *e = NULL;
            hr = IWICImagingFactory_CreateEncoder(fac, enc_fmts[i], NULL, &e);
            CHECK(SUCCEEDED(hr) && e, "CreateEncoder[%u] hr=%#lx", (unsigned)i, (unsigned long)hr);
            REL(e);
        }

        IWICComponentInfo *ci = NULL;
        hr = IWICImagingFactory_CreateComponentInfo(fac, &GUID_WICPixelFormat32bppBGRA, &ci);
        CHECK(SUCCEEDED(hr) && ci, "CreateComponentInfo(PF) hr=%#lx", (unsigned long)hr);
        if (ci) {
            IWICPixelFormatInfo *pfi = NULL;
            if (SUCCEEDED(IUnknown_QueryInterface((IUnknown *)ci, &IID_IWICPixelFormatInfo, (void **)&pfi)) && pfi) {
                IWICColorContext *pcc = NULL;
                hr = IWICPixelFormatInfo_GetColorContext(pfi, &pcc);
                CHECK(SUCCEEDED(hr) && pcc, "PixelFormatInfo::GetColorContext hr=%#lx", (unsigned long)hr);
                REL(pcc);
                REL(pfi);
            }
            REL(ci);
        }

        IWICMetadataQueryWriter *qw = NULL;
        hr = IWICImagingFactory_CreateQueryWriter(fac, &GUID_MetadataFormatChunktEXt_T, NULL, &qw);
        CHECK(SUCCEEDED(hr) && qw, "CreateQueryWriter hr=%#lx", (unsigned long)hr);
        REL(qw);

        /* End-to-end PNG encoder option via IPropertyBag2 (pins host-stack wic_property_bag_get -> PropBag::find on i386/x64) */
        IStream *mem_stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &mem_stm);
        CHECK(SUCCEEDED(hr) && mem_stm, "CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
        if (mem_stm) {
            IWICBitmapEncoder *enc = NULL;
            hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc);
            CHECK(SUCCEEDED(hr) && enc, "CreateEncoder(PNG) hr=%#lx", (unsigned long)hr);
            if (enc) {
                hr = IWICBitmapEncoder_Initialize(enc, mem_stm, WICBitmapEncoderNoCache);
                CHECK(SUCCEEDED(hr), "PNG Encoder::Initialize hr=%#lx", (unsigned long)hr);
                IWICBitmapFrameEncode *fe = NULL;
                IPropertyBag2 *opts = NULL;
                hr = IWICBitmapEncoder_CreateNewFrame(enc, &fe, &opts);
                CHECK(SUCCEEDED(hr) && fe && opts, "PNG CreateNewFrame hr=%#lx", (unsigned long)hr);
                if (fe && opts) {
                    PROPBAG2 opt_name = {0};
                    opt_name.pstrName = (LPOLESTR)L"InterlaceOption";
                    VARIANT opt_val;
                    VariantInit(&opt_val);
                    opt_val.vt = VT_BOOL;
                    opt_val.boolVal = VARIANT_TRUE;
                    hr = IPropertyBag2_Write(opts, 1, &opt_name, &opt_val);
                    CHECK(SUCCEEDED(hr), "PNG InterlaceOption Write hr=%#lx", (unsigned long)hr);
                    hr = IWICBitmapFrameEncode_Initialize(fe, opts);
                    CHECK(SUCCEEDED(hr), "PNG FrameEncode::Initialize hr=%#lx", (unsigned long)hr);
                    hr = IWICBitmapFrameEncode_SetSize(fe, 2, 2);
                    CHECK(SUCCEEDED(hr), "PNG FrameEncode::SetSize hr=%#lx", (unsigned long)hr);
                    GUID pf = GUID_WICPixelFormat32bppBGRA;
                    hr = IWICBitmapFrameEncode_SetPixelFormat(fe, &pf);
                    CHECK(SUCCEEDED(hr), "PNG FrameEncode::SetPixelFormat hr=%#lx", (unsigned long)hr);
                    BYTE px[16] = { 0x10, 0x20, 0x30, 0xff, 0x40, 0x50, 0x60, 0xff,
                                    0x70, 0x80, 0x90, 0xff, 0xa0, 0xb0, 0xc0, 0xff };
                    hr = IWICBitmapFrameEncode_WritePixels(fe, 2, 8, sizeof px, px);
                    CHECK(SUCCEEDED(hr), "PNG FrameEncode::WritePixels hr=%#lx", (unsigned long)hr);
                    hr = IWICBitmapFrameEncode_Commit(fe);
                    CHECK(SUCCEEDED(hr), "PNG FrameEncode::Commit hr=%#lx", (unsigned long)hr);
                    hr = IWICBitmapEncoder_Commit(enc);
                    CHECK(SUCCEEDED(hr), "PNG Encoder::Commit hr=%#lx", (unsigned long)hr);

                    LARGE_INTEGER zero = {0};
                    IStream_Seek(mem_stm, zero, STREAM_SEEK_SET, NULL);
                    BYTE hdr[32] = {0};
                    ULONG got_hdr = 0;
                    hr = IStream_Read(mem_stm, hdr, sizeof hdr, &got_hdr);
                    /* PNG signature (8) + IHDR len (4) + "IHDR" (4) + width(4)+height(4)+depth(1)+ct(1)+comp(1)+filt(1)+interlace(1) -> byte 28 */
                    CHECK(SUCCEEDED(hr) && got_hdr >= 29 && memcmp(hdr + 12, "IHDR", 4) == 0 && hdr[28] == 1,
                          "PNG IHDR interlace byte=%u (want 1)", (unsigned)hdr[28]);
                }
                REL(opts);
                REL(fe);
                REL(enc);
            }
            REL(mem_stm);
        }
    }

    REL(fac);
}

static void test_d2d1_probes_and_factories(BYTE *ro_page, BYTE *nx_page)
{
    ID2D1Factory *fac = NULL;
    HRESULT hr = D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, &IID_ID2D1Factory1_T, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "D2D1CreateFactory(Factory1) hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    /* ID2D1Factory1 vtable slots:
     * ID2D1Factory has 17 slots (0..16).
     * ID2D1Factory1 adds: 17=CreateDevice, 18=CreateStrokeStyle1, 19=CreatePathGeometry1,
     * 20=CreateDrawingStateBlock1, 21=CreateGdiMetafile, 22=RegisterEffectFromStream,
     * 23=RegisterEffectFromString, 24=UnregisterEffect, 25=GetRegisteredEffects, 26=GetEffectProperties */
    void **vt = *(void ***)fac;
    RegisterEffectFromString_fn pReg = (RegisterEffectFromString_fn)vt[23];
    UnregisterEffect_fn pUnreg = (UnregisterEffect_fn)vt[24];
    GetEffectProperties_fn pGetProps = (GetEffectProperties_fn)vt[26];

    static const WCHAR kValidXml[] =
        L"<?xml version='1.0'?>"
        L"<Effect>"
        L"<Property name='DisplayName' type='string' value='Test'/>"
        L"<Property name='Author' type='string' value='Test'/>"
        L"<Property name='Category' type='string' value='Test'/>"
        L"<Property name='Description' type='string' value='Test'/>"
        L"<Inputs><Input name='Source'/></Inputs>"
        L"<Property name='Val' type='float' value='1.0'/>"
        L"</Effect>";

    /* 1. RegisterEffectFromString NX callback & bad-pointer probes (d2d1_effect.cpp) */
    hr = pReg(fac, &CLSID_CustomNx1_T, kValidXml, NULL, 0, nx_page);
    CHECK(hr == E_INVALIDARG, "RegisterEffectFromString(NX factory_fn) hr=%#lx", (unsigned long)hr);

    hr = pReg(fac, &CLSID_CustomNx2_T, (const WCHAR *)BAD_PTR, NULL, 0, (void *)dummy_effect_factory);
    CHECK(hr == E_INVALIDARG, "RegisterEffectFromString(BAD_PTR xml) hr=%#lx", (unsigned long)hr);

    D2D1PropBinding b_badname = { (const WCHAR *)BAD_PTR, dummy_prop_set, dummy_prop_get };
    hr = pReg(fac, &CLSID_CustomNx3_T, kValidXml, &b_badname, 1, (void *)dummy_effect_factory);
    CHECK(hr == E_INVALIDARG, "RegisterEffectFromString(BAD_PTR binding name) hr=%#lx", (unsigned long)hr);

    D2D1PropBinding b_nxset = { L"Val", (HRESULT (WINAPI *)(IUnknown *, const BYTE *, UINT32))(void *)nx_page, dummy_prop_get };
    hr = pReg(fac, &CLSID_CustomNx4_T, kValidXml, &b_nxset, 1, (void *)dummy_effect_factory);
    CHECK(hr == E_INVALIDARG, "RegisterEffectFromString(NX setFunction) hr=%#lx", (unsigned long)hr);

    D2D1PropBinding b_nxget = { L"Val", dummy_prop_set, (HRESULT (WINAPI *)(const IUnknown *, BYTE *, UINT32, UINT32 *))(void *)nx_page };
    hr = pReg(fac, &CLSID_CustomNx5_T, kValidXml, &b_nxget, 1, (void *)dummy_effect_factory);
    CHECK(hr == E_INVALIDARG, "RegisterEffectFromString(NX getFunction) hr=%#lx", (unsigned long)hr);

    /* Positive registration with valid executable factory + property binding callbacks */
    D2D1PropBinding b_ok = { L"Val", dummy_prop_set, dummy_prop_get };
    hr = pReg(fac, &CLSID_CustomOk_T, kValidXml, &b_ok, 1, (void *)dummy_effect_factory);
    CHECK(SUCCEEDED(hr), "RegisterEffectFromString(valid callbacks) hr=%#lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        D2D1Prop *cprops = NULL;
        hr = pGetProps(fac, &CLSID_CustomOk_T, (void **)&cprops);
        CHECK(SUCCEEDED(hr) && cprops != NULL, "GetEffectProperties(custom) hr=%#lx", (unsigned long)hr);
        REL(cprops);
        hr = pUnreg(fac, &CLSID_CustomOk_T);
        CHECK(SUCCEEDED(hr), "UnregisterEffect(custom) hr=%#lx", (unsigned long)hr);
    }

    /* 2. ID2D1Properties probes & GetSubProperties (d2d1_effect.cpp) */
    D2D1Prop *props = NULL;
    hr = pGetProps(fac, &CLSID_D2D12DAffine_T, (void **)&props);
    CHECK(SUCCEEDED(hr) && props != NULL, "GetEffectProperties hr=%#lx", (unsigned long)hr);
    if (props) {
        UINT32 idx = props->lpVtbl->GetPropertyIndex(props, (const WCHAR *)BAD_PTR);
        CHECK(idx == 0xffffffffu, "GetPropertyIndex(BAD_PTR) idx=%#x", idx);

        hr = props->lpVtbl->GetPropertyName(props, 0, (WCHAR *)ro_page, 64);
        CHECK(hr == E_INVALIDARG, "GetPropertyName(ro buf) hr=%#lx", (unsigned long)hr);

        UINT32 vsz = props->lpVtbl->GetValueSize(props, 0);
        if (vsz > 0 && vsz <= 4096) {
            hr = props->lpVtbl->GetValue(props, 0, 0, ro_page, vsz);
            CHECK(hr == E_INVALIDARG, "GetValue(ro buf) hr=%#lx", (unsigned long)hr);
        }

        hr = props->lpVtbl->GetSubProperties(props, 0, (void **)ro_page);
        CHECK(hr == E_POINTER, "GetSubProperties(ro out) hr=%#lx", (unsigned long)hr);

        D2D1Prop *sub = NULL;
        hr = props->lpVtbl->GetSubProperties(props, 0, (void **)&sub);
        CHECK(SUCCEEDED(hr) && sub != NULL, "GetSubProperties(valid) hr=%#lx", (unsigned long)hr);
        REL(sub);
        REL(props);
    }

    /* 3. CreateStrokeStyle custom dashes overflow & valid smoke (d2d1_geom.cpp) */
    {
        D2D1_STROKE_STYLE_PROPERTIES sp = {0};
        sp.dashStyle = D2D1_DASH_STYLE_CUSTOM;
        FLOAT dashes[2] = { 2.0f, 1.0f };
        ID2D1StrokeStyle *ss = NULL;
        hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, dashes, 0x40000001u, &ss);
        CHECK(hr == E_INVALIDARG && ss == NULL, "CreateStrokeStyle(overflow) hr=%#lx", (unsigned long)hr);

        hr = ID2D1Factory_CreateStrokeStyle(fac, &sp, dashes, 2, &ss);
        CHECK(SUCCEEDED(hr) && ss != NULL, "CreateStrokeStyle(valid) hr=%#lx", (unsigned long)hr);
        REL(ss);
    }

    REL(fac);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);

    BYTE *ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    BYTE *nx_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL && nx_page != NULL, "VirtualAlloc ro/nx pages");
    if (ro_page && nx_page) {
        memset(nx_page, 0xC3, 4096); /* ret instruction in NX memory */
        test_wic_probes_and_factories(ro_page, nx_page);
        test_d2d1_probes_and_factories(ro_page, nx_page);
    }
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);
    if (nx_page) VirtualFree(nx_page, 0, MEM_RELEASE);

    CoUninitialize();
    if (g_fail) {
        printf("TEST_H14_OOMGFX_1440 FAIL (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_H14_OOMGFX_1440 OK (%d checks)\n", g_pass);
    return 0;
}
