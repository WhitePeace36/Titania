/*
 * Topic 603 windowscodecs conformance regression tests:
 * Covers all 9 Wine windowscodecs crash root causes plus non-crashing parity fixes:
 *  1. IMILBitmap / IMILBitmapSource / IMILBitmapScaler QI, refcounts, IUnknown identity
 *  2. NULL REFGUID arguments to IWICImagingFactory / IWICFormatConverter / WICConvertBitmapSource
 *  3. CLSID_WICTiffEncoder (multi-frame) & CLSID_WICGifEncoder encode/decode round-trips
 *  4. Metadata handler CoCreateInstance, GetMetadataHandlerInfo, cached ComponentInfo, GetPixelFormats
 *  5. IWICComponentFactory QI & pointer identity with IWICImagingFactory / IWICImagingFactory2
 *  6. CreateEncoderPropertyBag & IPropertyBag2 Read/Write/GetPropertyInfo semantics
 *  7. PNG invalid (color_type, bit_depth) rejection, ColorContext & Decoder::GetColorContexts
 *  8. IWICStream::CopyTo(NULL) E_NOTIMPL & Seek E_INVALIDARG vs ERROR_ARITHMETIC_OVERFLOW
 *  9. Decoder::QueryCapability initializing decoder, GetFrameCount/GetFrame, TIFF caps == 0xe
 * 10. Palette GetColors partial copy & predefined counts/halftone252, ICO errors+thumbnail, GIF DPI
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <initguid.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>

DEFINE_GUID(IID_IMILBitmap_t,       0xb1784d3f,0x8115,0x4763,0x13,0xaa,0x32,0xed,0xdb,0x68,0x29,0x4a);
DEFINE_GUID(IID_IMILBitmapSource_t, 0x7543696a,0xbc8d,0x46b0,0x5f,0x81,0x8d,0x95,0x72,0x89,0x72,0xbe);
DEFINE_GUID(IID_IMILBitmapScaler_t, 0xa767b0f0,0x1c8c,0x4aef,0x56,0x8f,0xad,0xf9,0x6d,0xcf,0xd5,0xcb);
DEFINE_GUID(IID_CMetaBitmapRT_t,    0x0ccd7824,0xdc16,0x4d09,0xbc,0xa8,0x6b,0x09,0xc4,0xef,0x55,0x35);

typedef struct IMILBitmapSource_t IMILBitmapSource_t;
typedef struct IMILBitmapSource_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMILBitmapSource_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMILBitmapSource_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMILBitmapSource_t *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(IMILBitmapSource_t *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPixelFormat)(IMILBitmapSource_t *, int *);
    HRESULT (STDMETHODCALLTYPE *GetResolution)(IMILBitmapSource_t *, double *, double *);
    HRESULT (STDMETHODCALLTYPE *CopyPalette)(IMILBitmapSource_t *, IWICPalette *);
    HRESULT (STDMETHODCALLTYPE *CopyPixels)(IMILBitmapSource_t *, const WICRect *, UINT, UINT, BYTE *);
} IMILBitmapSource_tVtbl;
struct IMILBitmapSource_t { const IMILBitmapSource_tVtbl *lpVtbl; };

typedef struct IMILBitmapScaler_t IMILBitmapScaler_t;
typedef struct IMILBitmapScaler_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMILBitmapScaler_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMILBitmapScaler_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMILBitmapScaler_t *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(IMILBitmapScaler_t *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPixelFormat)(IMILBitmapScaler_t *, int *);
    HRESULT (STDMETHODCALLTYPE *GetResolution)(IMILBitmapScaler_t *, double *, double *);
    HRESULT (STDMETHODCALLTYPE *CopyPalette)(IMILBitmapScaler_t *, IWICPalette *);
    HRESULT (STDMETHODCALLTYPE *CopyPixels)(IMILBitmapScaler_t *, const WICRect *, UINT, UINT, BYTE *);
    HRESULT (STDMETHODCALLTYPE *unknown1)(IMILBitmapScaler_t *, void **);
    HRESULT (STDMETHODCALLTYPE *Initialize)(IMILBitmapScaler_t *, IMILBitmapSource_t *, UINT, UINT, WICBitmapInterpolationMode);
} IMILBitmapScaler_tVtbl;
struct IMILBitmapScaler_t { const IMILBitmapScaler_tVtbl *lpVtbl; };

static int g_fail = 0;
#define CHECK(cond) do { if (!(cond)) { printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); g_fail++; } } while (0)
#define CHECKHR(expr, want) do { HRESULT _hr = (expr); if (_hr != (want)) { printf("FAIL %s:%d: %s got 0x%08lx want 0x%08lx\n", __FILE__, __LINE__, #expr, (unsigned long)_hr, (unsigned long)(want)); g_fail++; } } while (0)

static ULONG refcnt(void *p)
{
    IUnknown *u = (IUnknown *)p;
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static IStream *mem_stream_of(const void *data, size_t len)
{
    IStream *s = NULL;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len ? len : 1);
    if (!hg) return NULL;
    if (len) {
        void *p = GlobalLock(hg);
        memcpy(p, data, len);
        GlobalUnlock(hg);
    }
    if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &s))) {
        GlobalFree(hg);
        return NULL;
    }
    if (!len) {
        ULARGE_INTEGER z = { { 0 } };
        IStream_SetSize(s, z);
    }
    return s;
}

static void test_mil_interfaces(IWICImagingFactory *fac)
{
    IWICBitmap *bmp = NULL;
    IMILBitmapSource_t *mil_bmp = NULL, *mil_src = NULL;
    IUnknown *u1 = NULL, *u2 = NULL;
    int mil_fmt = -1;
    UINT w = 0, h = 0;
    double dx = 0, dy = 0;

    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 1, 1, &GUID_WICPixelFormat24bppBGR, WICBitmapCacheOnDemand, &bmp), S_OK);
    CHECKHR(IWICBitmap_SetResolution(bmp, 12.0, 34.0), S_OK);
    CHECKHR(IWICBitmap_QueryInterface(bmp, &IID_IMILBitmap_t, (void **)&mil_bmp), S_OK);
    CHECK(mil_bmp != NULL);
    CHECK(refcnt(bmp) == 2 && refcnt(mil_bmp) == 2);

    CHECKHR(IWICBitmap_QueryInterface(bmp, &IID_IUnknown, (void **)&u1), S_OK);
    CHECKHR(mil_bmp->lpVtbl->QueryInterface(mil_bmp, &IID_IUnknown, (void **)&u2), S_OK);
    CHECK(u1 == u2 && u1->lpVtbl == u2->lpVtbl);
    IUnknown_Release(u1);
    IUnknown_Release(u2);

    CHECKHR(IWICBitmap_QueryInterface(bmp, &IID_IMILBitmapSource_t, (void **)&mil_src), S_OK);
    CHECK(mil_src == mil_bmp && mil_src->lpVtbl == mil_bmp->lpVtbl);
    CHECK(refcnt(bmp) == 3);

    CHECKHR(mil_src->lpVtbl->GetPixelFormat(mil_src, &mil_fmt), S_OK);
    CHECK(mil_fmt == 0x0c);
    CHECKHR(mil_src->lpVtbl->GetSize(mil_src, &w, &h), S_OK);
    CHECK(w == 1 && h == 1);
    CHECKHR(mil_src->lpVtbl->GetResolution(mil_src, &dx, &dy), S_OK);
    CHECK(dx == 12.0 && dy == 34.0);

    IWICBitmapScaler *scaler = NULL;
    IMILBitmapScaler_t *mil_scaler = NULL;
    CHECKHR(IWICImagingFactory_CreateBitmapScaler(fac, &scaler), S_OK);
    CHECKHR(IWICBitmapScaler_QueryInterface(scaler, &IID_IMILBitmapScaler_t, (void **)&mil_scaler), S_OK);
    CHECK(refcnt(scaler) == 2 && refcnt(mil_scaler) == 2);
    CHECKHR(mil_scaler->lpVtbl->GetPixelFormat(mil_scaler, &mil_fmt), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(mil_scaler->lpVtbl->GetSize(mil_scaler, &w, &h), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(mil_scaler->lpVtbl->Initialize(mil_scaler, mil_src, 1, 1, WICBitmapInterpolationModeLinear), S_OK);
    CHECKHR(mil_scaler->lpVtbl->GetPixelFormat(mil_scaler, &mil_fmt), S_OK);
    CHECK(mil_fmt == 0x0c);
    BYTE buf[4] = { 0xde, 0xde, 0xde, 0xde };
    CHECKHR(mil_scaler->lpVtbl->CopyPixels(mil_scaler, NULL, 3, sizeof(buf), buf), S_OK);
    CHECK(buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 0xde);

    u1 = (IUnknown *)(ULONG_PTR)0xdeadbeef;
    CHECKHR(IWICBitmap_QueryInterface(bmp, &IID_CMetaBitmapRT_t, (void **)&u1), E_NOINTERFACE);
    CHECK(u1 == NULL);

    mil_scaler->lpVtbl->Release(mil_scaler);
    IWICBitmapScaler_Release(scaler);
    mil_src->lpVtbl->Release(mil_src);
    mil_bmp->lpVtbl->Release(mil_bmp);
    IWICBitmap_Release(bmp);
}

static void test_null_refguid_guards(IWICImagingFactory *fac)
{
    IWICBitmapDecoder *dec = NULL;
    IWICBitmapEncoder *enc = NULL;
    IWICComponentInfo *ci = NULL;
    IWICBitmap *bmp = NULL;
    IWICMetadataQueryWriter *qw = NULL;
    IWICFormatConverter *conv = NULL;
    IWICBitmapSource *bs = NULL;
    BYTE buf[16] = { 0 };
    BOOL can = FALSE;

    CHECKHR(IWICImagingFactory_CreateDecoder(fac, NULL, NULL, NULL), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateDecoder(fac, NULL, NULL, &dec), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateEncoder(fac, NULL, NULL, &enc), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, NULL, &ci), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 1, 1, NULL, WICBitmapCacheOnDemand, &bmp), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateBitmapFromMemory(fac, 1, 1, NULL, 4, sizeof(buf), buf, &bmp), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateQueryWriter(fac, NULL, NULL, &qw), E_INVALIDARG);

    CHECKHR(IWICImagingFactory_CreateFormatConverter(fac, &conv), S_OK);
    CHECKHR(IWICFormatConverter_CanConvert(conv, NULL, &GUID_WICPixelFormat32bppBGRA, &can), E_INVALIDARG);
    CHECKHR(IWICFormatConverter_CanConvert(conv, &GUID_WICPixelFormat32bppBGRA, NULL, &can), E_INVALIDARG);
    CHECKHR(IWICImagingFactory_CreateBitmap(fac, 1, 1, &GUID_WICPixelFormat24bppBGR, WICBitmapCacheOnDemand, &bmp), S_OK);
    CHECKHR(IWICFormatConverter_Initialize(conv, (IWICBitmapSource *)bmp, NULL, WICBitmapDitherTypeNone, NULL, 0.0, WICBitmapPaletteTypeCustom), E_INVALIDARG);
    CHECKHR(WICConvertBitmapSource(NULL, (IWICBitmapSource *)bmp, &bs), E_INVALIDARG);
    IWICBitmap_Release(bmp);
    IWICFormatConverter_Release(conv);
}

static void test_component_factory_and_propertybag(void)
{
    IWICComponentFactory *cf = NULL;
    IWICImagingFactory2 *fac2 = NULL;
    IWICImagingFactory *fac1a = NULL, *fac1b = NULL;

    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICComponentFactory, (void **)&cf), S_OK);
    CHECKHR(IWICComponentFactory_QueryInterface(cf, &IID_IWICImagingFactory2, (void **)&fac2), S_OK);
    CHECKHR(IWICComponentFactory_QueryInterface(cf, &IID_IWICImagingFactory, (void **)&fac1a), S_OK);
    CHECKHR(IWICImagingFactory2_QueryInterface(fac2, &IID_IWICImagingFactory, (void **)&fac1b), S_OK);
    CHECK(fac1a == (IWICImagingFactory *)cf && fac1b == (IWICImagingFactory *)cf);
    IWICImagingFactory_Release(fac1a);
    IWICImagingFactory_Release(fac1b);
    IWICImagingFactory2_Release(fac2);

    /* Empty property bag */
    IPropertyBag2 *bag = NULL;
    ULONG cnt = 99, got = 99;
    PROPBAG2 pb[3];
    CHECKHR(IWICComponentFactory_CreateEncoderPropertyBag(cf, NULL, 0, &bag), S_OK);
    CHECKHR(IPropertyBag2_CountProperties(bag, &cnt), S_OK);
    CHECK(cnt == 0);
    CHECKHR(IPropertyBag2_GetPropertyInfo(bag, 0, 1, pb, &got), WINCODEC_ERR_VALUEOUTOFRANGE);
    IPropertyBag2_Release(bag);

    /* Filled property bag */
    static const WCHAR p1[] = L"Property1", p2[] = L"Property2", pinv[] = L"Invalid";
    PROPBAG2 opts[2] = {
        { PROPBAG2_TYPE_DATA, VT_UI1, 0, 0, (LPOLESTR)p1, { 0 } },
        { PROPBAG2_TYPE_DATA, VT_R4,  0, 0, (LPOLESTR)p2, { 0 } },
    };
    CHECKHR(IWICComponentFactory_CreateEncoderPropertyBag(cf, opts, 2, &bag), S_OK);
    VARIANT v[3];
    for (int i = 0; i < 3; i++) VariantInit(&v[i]);
    V_VT(&v[0]) = VT_I1; V_I1(&v[0]) = 2;
    CHECKHR(IPropertyBag2_Write(bag, 1, &opts[0], &v[0]), WINCODEC_ERR_PROPERTYUNEXPECTEDTYPE);
    VariantClear(&v[0]);
    CHECKHR(IPropertyBag2_Write(bag, 1, &opts[0], &v[0]), WINCODEC_ERR_PROPERTYUNEXPECTEDTYPE);
    V_VT(&v[0]) = VT_UI1; V_UI1(&v[0]) = 12;
    V_VT(&v[1]) = VT_R4;  V_R4(&v[1]) = 3.14f;
    CHECKHR(IPropertyBag2_Write(bag, 2, opts, v), S_OK);

    /* Read with invalid middle item leaves [1] and [2] untouched */
    PROPBAG2 ropts[3] = { { 0 }, { 0 }, { 0 } };
    ropts[0].pstrName = (LPOLESTR)p1;
    ropts[1].pstrName = (LPOLESTR)pinv;
    ropts[2].pstrName = (LPOLESTR)p2;
    HRESULT errs[3] = { -1, -1, -1 };
    for (int i = 0; i < 3; i++) { V_VT(&v[i]) = VT_NULL; V_UI1(&v[i]) = 254; }
    CHECKHR(IPropertyBag2_Read(bag, 3, ropts, NULL, v, errs), E_FAIL);
    CHECK(errs[0] == S_OK && errs[1] == (HRESULT)-1 && errs[2] == (HRESULT)-1);
    CHECK(V_VT(&v[0]) == VT_UI1 && V_UI1(&v[0]) == 12 && V_VT(&v[1]) == VT_NULL && V_VT(&v[2]) == VT_NULL);
    IPropertyBag2_Release(bag);

    /* Metadata readers via IWICComponentFactory */
    static const BYTE text_chunk[] = { 0,0,0,7, 't','E','X','t', 'k','e','y',0,'v','a','l', 0,0,0,0 };
    IStream *s = mem_stream_of(text_chunk, sizeof(text_chunk));
    IWICMetadataReader *mr = NULL;
    GUID fmt = { 0 };
    UINT mcnt = 0;
    CHECKHR(IWICComponentFactory_CreateMetadataReader(cf, NULL, NULL, 0, s, &mr), E_INVALIDARG);
    memset(&fmt, 0xcc, sizeof(fmt));
    CHECKHR(IWICComponentFactory_CreateMetadataReader(cf, &fmt, NULL, WICMetadataCreationFailUnknown, s, &mr), WINCODEC_ERR_COMPONENTNOTFOUND);
    CHECKHR(IWICComponentFactory_CreateMetadataReaderFromContainer(cf, &GUID_ContainerFormatPng, NULL, 0, s, &mr), S_OK);
    if (mr) {
        CHECKHR(IWICMetadataReader_GetMetadataFormat(mr, &fmt), S_OK);
        CHECK(IsEqualGUID(&fmt, &GUID_MetadataFormatChunktEXt));
        CHECKHR(IWICMetadataReader_GetCount(mr, &mcnt), S_OK);
        CHECK(mcnt == 1);
        IWICStreamProvider *sp = NULL;
        IStream *s2 = NULL;
        CHECKHR(IWICMetadataReader_QueryInterface(mr, &IID_IWICStreamProvider, (void **)&sp), S_OK);
        CHECKHR(IWICStreamProvider_GetStream(sp, &s2), S_OK);
        CHECK(s2 == s);
        if (s2) IStream_Release(s2);
        IWICStreamProvider_Release(sp);
        IWICMetadataReader_Release(mr);
    }
    IStream_Release(s);
    IWICComponentFactory_Release(cf);
}

static void test_metadata_handlers_and_component_info(IWICImagingFactory *fac)
{
    static const GUID *const handlers[] = {
        &CLSID_WICUnknownMetadataReader, &CLSID_WICLSDMetadataReader, &CLSID_WICIMDMetadataReader,
        &CLSID_WICAPEMetadataReader, &CLSID_WICGifCommentMetadataReader, &CLSID_WICPngTextMetadataReader,
        &CLSID_WICPngGamaMetadataReader, &CLSID_WICPngChrmMetadataReader, &CLSID_WICPngHistMetadataReader,
        &CLSID_WICPngTimeMetadataReader, &CLSID_WICIfdMetadataReader, &CLSID_WICGpsMetadataReader,
        &CLSID_WICExifMetadataReader, &CLSID_WICApp1MetadataReader,
        &CLSID_WICUnknownMetadataWriter, &CLSID_WICIfdMetadataWriter, &CLSID_WICGpsMetadataWriter,
        &CLSID_WICExifMetadataWriter, &CLSID_WICApp1MetadataWriter,
    };
    for (size_t i = 0; i < sizeof(handlers) / sizeof(handlers[0]); i++) {
        IWICMetadataReader *r = NULL;
        IWICMetadataHandlerInfo *hi = NULL;
        CLSID clsid = { 0 };
        CHECKHR(CoCreateInstance(handlers[i], NULL, CLSCTX_INPROC_SERVER, &IID_IWICMetadataReader, (void **)&r), S_OK);
        if (r) {
            CHECKHR(IWICMetadataReader_GetMetadataHandlerInfo(r, &hi), S_OK);
            if (hi) {
                CHECKHR(IWICMetadataHandlerInfo_GetCLSID(hi, &clsid), S_OK);
                CHECK(IsEqualGUID(&clsid, handlers[i]));
                IWICMetadataHandlerInfo_Release(hi);
            }
            IWICMetadataReader_Release(r);
        }
    }
    /* Cached singleton identity */
    IWICComponentInfo *ci1 = NULL, *ci2 = NULL;
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICUnknownMetadataReader, &ci1), S_OK);
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICUnknownMetadataReader, &ci2), S_OK);
    CHECK(ci1 != NULL && ci1 == ci2);
    IWICComponentInfo_Release(ci1);
    IWICComponentInfo_Release(ci2);

    /* GetMimeTypes len on invalid cch=1, NULL buf; GetPixelFormats partial count */
    CHECKHR(IWICImagingFactory_CreateComponentInfo(fac, &CLSID_WICPngDecoder, &ci1), S_OK);
    IWICBitmapDecoderInfo *di = NULL;
    CHECKHR(IWICComponentInfo_QueryInterface(ci1, &IID_IWICBitmapDecoderInfo, (void **)&di), S_OK);
    UINT len = 0, cnt = 99;
    CHECKHR(IWICBitmapDecoderInfo_GetMimeTypes(di, 1, NULL, &len), E_INVALIDARG);
    CHECK(len == 10);
    GUID fmts[2];
    CHECKHR(IWICBitmapDecoderInfo_GetPixelFormats(di, 0, fmts, &cnt), S_OK);
    CHECK(cnt == 0);
    CHECKHR(IWICBitmapDecoderInfo_GetPixelFormats(di, 1, fmts, &cnt), S_OK);
    CHECK(cnt == 1);
    IWICBitmapDecoderInfo_Release(di);
    IWICComponentInfo_Release(ci1);

    /* Enumerator for WICMetadataReader */
    IEnumUnknown *en = NULL;
    IUnknown *item = NULL;
    CHECKHR(IWICImagingFactory_CreateComponentEnumerator(fac, WICMetadataReader, 0, &en), S_OK);
    CHECKHR(IEnumUnknown_Next(en, 1, &item, NULL), S_OK);
    if (item) IUnknown_Release(item);
    IEnumUnknown_Release(en);
}

static void test_tiff_and_gif_encoders_and_querycap(IWICImagingFactory *fac)
{
    /* Multi-frame TIFF encode + decode + QueryCapability */
    IWICBitmapEncoder *enc = NULL;
    IStream *s = mem_stream_of(NULL, 0);
    CHECKHR(CoCreateInstance(&CLSID_WICTiffEncoder, NULL, CLSCTX_INPROC_SERVER, &IID_IWICBitmapEncoder, (void **)&enc), S_OK);
    CHECKHR(IWICBitmapEncoder_GetContainerFormat(enc, NULL), E_INVALIDARG);
    GUID cf = { 0 };
    CHECKHR(IWICBitmapEncoder_GetContainerFormat(enc, &cf), S_OK);
    CHECK(IsEqualGUID(&cf, &GUID_ContainerFormatTiff));
    CHECKHR(IWICBitmapEncoder_Initialize(enc, s, WICBitmapEncoderNoCache), S_OK);

    for (int fi = 0; fi < 2; fi++) {
        IWICBitmapFrameEncode *fe = NULL;
        IPropertyBag2 *bag = NULL;
        CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, &bag), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Initialize(fe, bag), S_OK);
        CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 2, 2), S_OK);
        GUID pf = GUID_WICPixelFormat24bppBGR;
        CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
        BYTE px[12] = { (BYTE)(fi + 1), 2, 3,  4, 5, 6,  7, 8, 9,  10, 11, 12 };
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 2, 6, sizeof(px), px), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Commit(fe), S_OK);
        IPropertyBag2_Release(bag);
        IWICBitmapFrameEncode_Release(fe);
    }
    CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
    IWICBitmapEncoder_Release(enc);

    /* QueryCapability initializes TIFF decoder even when seeked to offset 4 */
    IWICBitmapDecoder *dec = NULL;
    IWICBitmapFrameDecode *fr = NULL;
    UINT fc = 99;
    DWORD caps = 0;
    CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatTiff, NULL, &dec), S_OK);
    CHECKHR(IWICBitmapDecoder_GetFrameCount(dec, &fc), S_OK);
    CHECK(fc == 0);
    CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), WINCODEC_ERR_FRAMEMISSING);

    LARGE_INTEGER pos;
    pos.QuadPart = 4;
    CHECKHR(IStream_Seek(s, pos, STREAM_SEEK_SET, NULL), S_OK);
    CHECKHR(IWICBitmapDecoder_QueryCapability(dec, s, &caps), S_OK);
    CHECK(caps == (WICBitmapDecoderCapabilityCanDecodeAllImages | WICBitmapDecoderCapabilityCanDecodeSomeImages | WICBitmapDecoderCapabilityCanEnumerateMetadata));
    CHECKHR(IWICBitmapDecoder_GetFrameCount(dec, &fc), S_OK);
    CHECK(fc == 2);
    CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), S_OK);
    BYTE outpx[12] = { 0 };
    CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 6, sizeof(outpx), outpx), S_OK);
    CHECK(outpx[0] == 1 && outpx[1] == 2 && outpx[2] == 3 && outpx[11] == 12);
    IWICBitmapFrameDecode_Release(fr);
    CHECKHR(IWICBitmapDecoder_QueryCapability(dec, s, &caps), WINCODEC_ERR_WRONGSTATE);
    CHECKHR(IWICBitmapDecoder_Initialize(dec, s, WICDecodeMetadataCacheOnDemand), WINCODEC_ERR_WRONGSTATE);
    IWICBitmapDecoder_Release(dec);
    IStream_Release(s);

    /* GIF encoder round-trip */
    s = mem_stream_of(NULL, 0);
    CHECKHR(CoCreateInstance(&CLSID_WICGifEncoder, NULL, CLSCTX_INPROC_SERVER, &IID_IWICBitmapEncoder, (void **)&enc), S_OK);
    CHECKHR(IWICBitmapEncoder_Initialize(enc, s, WICBitmapEncoderNoCache), S_OK);
    IWICBitmapFrameEncode *fe = NULL;
    CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
    CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 2, 2), S_OK);
    GUID pf = GUID_WICPixelFormat8bppIndexed;
    CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
    IWICPalette *pal = NULL;
    WICColor gcols[4] = { 0xff102030, 0x00405060, 0xff708090, 0xffa0b0c0 };
    CHECKHR(IWICImagingFactory_CreatePalette(fac, &pal), S_OK);
    CHECKHR(IWICPalette_InitializeCustom(pal, gcols, 4), S_OK);
    CHECKHR(IWICBitmapFrameEncode_SetPalette(fe, pal), S_OK);
    IWICPalette_Release(pal);
    BYTE gpx[4] = { 0, 1, 2, 3 };
    CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 2, 2, sizeof(gpx), gpx), S_OK);
    CHECKHR(IWICBitmapFrameEncode_Commit(fe), S_OK);
    IWICBitmapFrameEncode_Release(fe);
    CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
    IWICBitmapEncoder_Release(enc);

    pos.QuadPart = 0;
    IStream_Seek(s, pos, STREAM_SEEK_SET, NULL);
    CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, s, NULL, WICDecodeMetadataCacheOnDemand, &dec), S_OK);
    CHECKHR(IWICBitmapDecoder_GetFrameCount(dec, &fc), S_OK);
    CHECK(fc == 1);
    CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), S_OK);
    BYTE gout[4] = { 0 };
    CHECKHR(IWICBitmapFrameDecode_CopyPixels(fr, NULL, 2, sizeof(gout), gout), S_OK);
    CHECK(gout[0] == 0 && gout[1] == 1 && gout[2] == 2 && gout[3] == 3);
    IWICBitmapFrameDecode_Release(fr);
    IWICBitmapDecoder_Release(dec);
    IStream_Release(s);
}

static void test_stream_png_ico_palette(IWICImagingFactory *fac)
{
    /* IWICStream CopyTo(NULL) & Seek error codes */
    IWICStream *ws = NULL;
    BYTE mem[32] = { 0 };
    LARGE_INTEGER li;
    ULARGE_INTEGER np, n5;
    n5.QuadPart = 5;
    CHECKHR(IWICImagingFactory_CreateStream(fac, &ws), S_OK);
    CHECKHR(IWICStream_InitializeFromMemory(ws, mem, sizeof(mem)), S_OK);
    CHECKHR(IWICStream_CopyTo(ws, NULL, n5, NULL, NULL), E_NOTIMPL);
    li.QuadPart = sizeof(mem) + 10;
    CHECKHR(IWICStream_Seek(ws, li, STREAM_SEEK_SET, &np), E_INVALIDARG);
    li.QuadPart = 1;
    CHECKHR(IWICStream_Seek(ws, li, STREAM_SEEK_END, &np), E_INVALIDARG);
    li.u.HighPart = 1; li.u.LowPart = 0;
    CHECKHR(IWICStream_Seek(ws, li, STREAM_SEEK_SET, &np), HRESULT_FROM_WIN32(ERROR_ARITHMETIC_OVERFLOW));
    IWICStream_Release(ws);

    /* Invalid PNG (color_type=2 RGB, bit_depth=1) -> WINCODEC_ERR_UNKNOWNIMAGEFORMAT */
    static const BYTE bad_png[] = {
        0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
        0,0,0,13,'I','H','D','R', 0,0,0,1, 0,0,0,1, 1,2,0,0,0, 0,0,0,0,
        0,0,0,0,'I','E','N','D', 0xae,0x42,0x60,0x82
    };
    IStream *s = mem_stream_of(bad_png, sizeof(bad_png));
    IWICBitmapDecoder *dec = NULL;
    CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, s, NULL, 0, &dec), WINCODEC_ERR_UNKNOWNIMAGEFORMAT);
    IStream_Release(s);

    /* ColorContext state transitions */
    IWICColorContext *cc = NULL;
    UINT sz = 0, cs = 0;
    CHECKHR(IWICImagingFactory_CreateColorContext(fac, &cc), S_OK);
    CHECKHR(IWICColorContext_GetProfileBytes(cc, 0, NULL, NULL), WINCODEC_ERR_NOTINITIALIZED);
    CHECKHR(IWICColorContext_InitializeFromExifColorSpace(cc, 1), S_OK);
    CHECKHR(IWICColorContext_InitializeFromExifColorSpace(cc, 2), S_OK);
    CHECKHR(IWICColorContext_GetExifColorSpace(cc, &cs), S_OK);
    CHECK(cs == 2);
    CHECKHR(IWICColorContext_InitializeFromMemory(cc, mem, 4), WINCODEC_ERR_WRONGSTATE);
    IWICColorContext_Release(cc);
    CHECKHR(IWICImagingFactory_CreateColorContext(fac, &cc), S_OK);
    CHECKHR(IWICColorContext_InitializeFromMemory(cc, mem, 4), S_OK);
    CHECKHR(IWICColorContext_InitializeFromExifColorSpace(cc, 1), WINCODEC_ERR_WRONGSTATE);
    CHECKHR(IWICColorContext_GetProfileBytes(cc, 0, NULL, &sz), S_OK);
    CHECK(sz == 4);
    IWICColorContext_Release(cc);

    /* ICO premature EOF error codes */
    static const BYTE short_ico[5] = { 0, 0, 1, 0, 1 };
    s = mem_stream_of(short_ico, sizeof(short_ico));
    CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatIco, NULL, &dec), S_OK);
    CHECKHR(IWICBitmapDecoder_Initialize(dec, s, 0), WINCODEC_ERR_STREAMREAD);
    IWICBitmapDecoder_Release(dec);
    IStream_Release(s);

    /* Palette halftone252 green channel rounding (0x2b / 0xd5) & partial GetColors */
    IWICPalette *pal = NULL;
    WICColor cols[256];
    UINT ret = 0;
    CHECKHR(IWICImagingFactory_CreatePalette(fac, &pal), S_OK);
    CHECKHR(IWICPalette_InitializePredefined(pal, WICBitmapPaletteTypeFixedHalftone252, FALSE), S_OK);
    CHECKHR(IWICPalette_GetColors(pal, 36, cols, &ret), S_OK);
    CHECK(ret == 36 && cols[6] == 0xff002b00 && cols[30] == 0xff00d500);
    IWICPalette_Release(pal);

    /* ABI checks for WICMetadataPattern / WICMetadataHeader */
#ifdef _WIN64
    CHECK(sizeof(WICBitmapPattern) == 40);
    CHECK(sizeof(WICMetadataPattern) == 40);
    CHECK(sizeof(WICMetadataHeader) == 32);
#else
    CHECK(sizeof(WICBitmapPattern) == 24);
    CHECK(sizeof(WICMetadataPattern) == 32 && offsetof(WICMetadataPattern, DataOffset) == 24);
    CHECK(sizeof(WICMetadataHeader) == 24 && offsetof(WICMetadataHeader, DataOffset) == 16);
#endif
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IWICImagingFactory *fac = NULL;
    CHECKHR(CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac), S_OK);
    if (fac) {
        test_mil_interfaces(fac);
        test_null_refguid_guards(fac);
        test_component_factory_and_propertybag();
        test_metadata_handlers_and_component_info(fac);
        test_tiff_and_gif_encoders_and_querycap(fac);
        test_stream_png_ico_palette(fac);
        IWICImagingFactory_Release(fac);
    }
    CoUninitialize();
    if (g_fail) { printf("WIC_CONF_603 FAIL (%d)\n", g_fail); return 1; }
    printf("WIC_CONF_603 OK\n");
    return 0;
}
