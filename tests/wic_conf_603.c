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
#include <oleauto.h>
#include <initguid.h>
#include <wincodec.h>
#include <wincodecsdk.h>
#include <stdio.h>
#include <string.h>
#include <stddef.h>
#include <stdlib.h>

DEFINE_GUID(IID_IMILBitmap_t,       0xb1784d3f,0x8115,0x4763,0x13,0xaa,0x32,0xed,0xdb,0x68,0x29,0x4a);
DEFINE_GUID(IID_IMILBitmapSource_t, 0x7543696a,0xbc8d,0x46b0,0x5f,0x81,0x8d,0x95,0x72,0x89,0x72,0xbe);
DEFINE_GUID(IID_IMILBitmapLock_t,   0xa67b2b53,0x8fa1,0x4155,0x8f,0x64,0x0c,0x24,0x7a,0x8f,0x84,0xcd);
DEFINE_GUID(IID_IMILBitmapScaler_t, 0xa767b0f0,0x1c8c,0x4aef,0x56,0x8f,0xad,0xf9,0x6d,0xcf,0xd5,0xcb);
DEFINE_GUID(IID_CMetaBitmapRT_t,    0x0ccd7824,0xdc16,0x4d09,0xbc,0xa8,0x6b,0x09,0xc4,0xef,0x55,0x35);

typedef struct IMILBitmapLock_t IMILBitmapLock_t;
typedef struct IMILBitmapLock_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMILBitmapLock_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMILBitmapLock_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMILBitmapLock_t *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(IMILBitmapLock_t *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetStride)(IMILBitmapLock_t *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetDataPointer)(IMILBitmapLock_t *, UINT *, BYTE **);
    HRESULT (STDMETHODCALLTYPE *GetPixelFormat)(IMILBitmapLock_t *, int *);
} IMILBitmapLock_tVtbl;
struct IMILBitmapLock_t { const IMILBitmapLock_tVtbl *lpVtbl; };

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

typedef struct IMILBitmap_t IMILBitmap_t;
typedef struct IMILBitmap_tVtbl {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(IMILBitmap_t *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(IMILBitmap_t *);
    ULONG   (STDMETHODCALLTYPE *Release)(IMILBitmap_t *);
    HRESULT (STDMETHODCALLTYPE *GetSize)(IMILBitmap_t *, UINT *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetPixelFormat)(IMILBitmap_t *, int *);
    HRESULT (STDMETHODCALLTYPE *GetResolution)(IMILBitmap_t *, double *, double *);
    HRESULT (STDMETHODCALLTYPE *CopyPalette)(IMILBitmap_t *, IWICPalette *);
    HRESULT (STDMETHODCALLTYPE *CopyPixels)(IMILBitmap_t *, const WICRect *, UINT, UINT, BYTE *);
    HRESULT (STDMETHODCALLTYPE *unknown1)(IMILBitmap_t *, void **);
    HRESULT (STDMETHODCALLTYPE *Lock)(IMILBitmap_t *, const WICRect *, DWORD, IMILBitmapLock_t **);
    HRESULT (STDMETHODCALLTYPE *Unlock)(IMILBitmap_t *, IMILBitmapLock_t *);
    HRESULT (STDMETHODCALLTYPE *SetPalette)(IMILBitmap_t *, IWICPalette *);
    HRESULT (STDMETHODCALLTYPE *SetResolution)(IMILBitmap_t *, double, double);
    HRESULT (STDMETHODCALLTYPE *AddDirtyRect)(IMILBitmap_t *, const WICRect *);
} IMILBitmap_tVtbl;
struct IMILBitmap_t { const IMILBitmap_tVtbl *lpVtbl; };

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

/* ---- Minimal tear-off IWICMetadataReader + BlockReader (H4 regression) ---- */
static LONG g_tearoff_alive = 0;

typedef struct TearoffChild {
    IWICMetadataReader iface;
    LONG refs;
    int poisoned;
} TearoffChild;

static HRESULT STDMETHODCALLTYPE tc_QI(IWICMetadataReader *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader)) {
        IWICMetadataReader_AddRef(self); *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tc_AddRef(IWICMetadataReader *self)
{
    TearoffChild *t = (TearoffChild *)self;
    return (ULONG)InterlockedIncrement(&t->refs);
}
static ULONG STDMETHODCALLTYPE tc_Release(IWICMetadataReader *self)
{
    TearoffChild *t = (TearoffChild *)self;
    ULONG r = (ULONG)InterlockedDecrement(&t->refs);
    if (!r) { t->poisoned = 1; t->iface.lpVtbl = NULL; InterlockedDecrement(&g_tearoff_alive); free(t); }
    return r;
}
static HRESULT STDMETHODCALLTYPE tc_GetMetadataFormat(IWICMetadataReader *self, GUID *g)
{
    TearoffChild *t = (TearoffChild *)self;
    if (t->poisoned || !g) return E_FAIL;
    *g = GUID_MetadataFormatIfd;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tc_GetMetadataHandlerInfo(IWICMetadataReader *self, IWICMetadataHandlerInfo **info)
{
    (void)self; if (info) *info = NULL; return E_NOTIMPL;
}
static HRESULT STDMETHODCALLTYPE tc_GetCount(IWICMetadataReader *self, UINT *n)
{
    TearoffChild *t = (TearoffChild *)self;
    if (t->poisoned || !n) return E_FAIL;
    *n = 1; return S_OK;
}
static HRESULT STDMETHODCALLTYPE tc_GetValueByIndex(IWICMetadataReader *self, UINT i, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    TearoffChild *t = (TearoffChild *)self;
    if (t->poisoned || i != 0) return E_INVALIDARG;
    if (sc) PropVariantInit(sc);
    if (id) { PropVariantInit(id); id->vt = VT_UI2; id->uiVal = 274; }
    if (val) { PropVariantInit(val); val->vt = VT_UI2; val->uiVal = 6; }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tc_GetValue(IWICMetadataReader *self, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *val)
{
    TearoffChild *t = (TearoffChild *)self;
    (void)sc;
    if (t->poisoned || !id) return E_FAIL;
    if (id->vt == VT_UI2 && id->uiVal == 274) {
        if (val) { PropVariantInit(val); val->vt = VT_UI2; val->uiVal = 6; }
        return S_OK;
    }
    return WINCODEC_ERR_PROPERTYNOTFOUND;
}
static HRESULT STDMETHODCALLTYPE tc_GetEnumerator(IWICMetadataReader *self, IWICEnumMetadataItem **e)
{
    (void)self; if (e) *e = NULL; return E_NOTIMPL;
}
static IWICMetadataReaderVtbl g_tc_vtbl = {
    tc_QI, tc_AddRef, tc_Release, tc_GetMetadataFormat, tc_GetMetadataHandlerInfo,
    tc_GetCount, tc_GetValueByIndex, tc_GetValue, tc_GetEnumerator
};

/* Outer VT_UNKNOWN stub whose QI(IID_IWICMetadataReader) mints a fresh tear-off with refcount 1 */
typedef struct TearoffHost {
    IUnknown iface;
    LONG refs;
} TearoffHost;
static HRESULT STDMETHODCALLTYPE th_QI(IUnknown *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown)) { IUnknown_AddRef(self); *out = self; return S_OK; }
    if (IsEqualIID(iid, &IID_IWICMetadataReader)) {
        TearoffChild *t = (TearoffChild *)calloc(1, sizeof(*t));
        t->iface.lpVtbl = &g_tc_vtbl;
        t->refs = 1;
        InterlockedIncrement(&g_tearoff_alive);
        *out = &t->iface;
        return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE th_AddRef(IUnknown *self) { return (ULONG)InterlockedIncrement(&((TearoffHost *)self)->refs); }
static ULONG STDMETHODCALLTYPE th_Release(IUnknown *self)
{
    TearoffHost *h = (TearoffHost *)self;
    ULONG r = (ULONG)InterlockedDecrement(&h->refs);
    if (!r) free(h);
    return r;
}
static IUnknownVtbl g_th_vtbl = { th_QI, th_AddRef, th_Release };

typedef struct OuterReader {
    IWICMetadataReader iface;
    LONG refs;
    IUnknown *child_host;
} OuterReader;
static HRESULT STDMETHODCALLTYPE or_QI(IWICMetadataReader *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataReader)) {
        IWICMetadataReader_AddRef(self); *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE or_AddRef(IWICMetadataReader *self) { return (ULONG)InterlockedIncrement(&((OuterReader *)self)->refs); }
static ULONG STDMETHODCALLTYPE or_Release(IWICMetadataReader *self)
{
    OuterReader *o = (OuterReader *)self;
    ULONG r = (ULONG)InterlockedDecrement(&o->refs);
    if (!r) { if (o->child_host) IUnknown_Release(o->child_host); free(o); }
    return r;
}
static HRESULT STDMETHODCALLTYPE or_GetMetadataFormat(IWICMetadataReader *self, GUID *g) { (void)self; *g = GUID_MetadataFormatApp1; return S_OK; }
static HRESULT STDMETHODCALLTYPE or_GetMetadataHandlerInfo(IWICMetadataReader *self, IWICMetadataHandlerInfo **i) { (void)self; if (i) *i = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE or_GetCount(IWICMetadataReader *self, UINT *n) { (void)self; *n = 1; return S_OK; }
static HRESULT STDMETHODCALLTYPE or_GetValueByIndex(IWICMetadataReader *self, UINT i, PROPVARIANT *sc, PROPVARIANT *id, PROPVARIANT *val)
{
    OuterReader *o = (OuterReader *)self;
    if (i != 0) return E_INVALIDARG;
    if (sc) PropVariantInit(sc);
    if (id) { PropVariantInit(id); id->vt = VT_UI2; id->uiVal = 1; }
    if (val) { PropVariantInit(val); val->vt = VT_UNKNOWN; val->punkVal = o->child_host; IUnknown_AddRef(o->child_host); }
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE or_GetValue(IWICMetadataReader *self, const PROPVARIANT *sc, const PROPVARIANT *id, PROPVARIANT *val)
{
    OuterReader *o = (OuterReader *)self;
    (void)sc;
    if (id && ((id->vt == VT_UI2 && id->uiVal == 1) ||
               (id->vt == VT_CLSID && id->puuid && IsEqualGUID(id->puuid, &GUID_MetadataFormatIfd)))) {
        if (val) { PropVariantInit(val); val->vt = VT_UNKNOWN; val->punkVal = o->child_host; IUnknown_AddRef(o->child_host); }
        return S_OK;
    }
    return WINCODEC_ERR_PROPERTYNOTFOUND;
}
static HRESULT STDMETHODCALLTYPE or_GetEnumerator(IWICMetadataReader *self, IWICEnumMetadataItem **e) { (void)self; if (e) *e = NULL; return E_NOTIMPL; }
static IWICMetadataReaderVtbl g_or_vtbl = {
    or_QI, or_AddRef, or_Release, or_GetMetadataFormat, or_GetMetadataHandlerInfo,
    or_GetCount, or_GetValueByIndex, or_GetValue, or_GetEnumerator
};

/* Minimal IWICMetadataBlockWriter (also implements IWICMetadataBlockReader) for H4 & L4 */
typedef struct TestBlockWriter {
    IWICMetadataBlockWriter iface;
    LONG refs;
    GUID container;
    IWICMetadataWriter *writers[8];
    UINT count;
} TestBlockWriter;
static HRESULT STDMETHODCALLTYPE tbw_QI(IWICMetadataBlockWriter *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_IWICMetadataBlockReader) || IsEqualIID(iid, &IID_IWICMetadataBlockWriter)) {
        IWICMetadataBlockWriter_AddRef(self); *out = self; return S_OK;
    }
    *out = NULL; return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tbw_AddRef(IWICMetadataBlockWriter *self) { return (ULONG)InterlockedIncrement(&((TestBlockWriter *)self)->refs); }
static ULONG STDMETHODCALLTYPE tbw_Release(IWICMetadataBlockWriter *self)
{
    TestBlockWriter *b = (TestBlockWriter *)self;
    ULONG r = (ULONG)InterlockedDecrement(&b->refs);
    if (!r) { for (UINT i = 0; i < b->count; i++) IWICMetadataWriter_Release(b->writers[i]); free(b); }
    return r;
}
static HRESULT STDMETHODCALLTYPE tbw_GetContainerFormat(IWICMetadataBlockWriter *self, GUID *g) { *g = ((TestBlockWriter *)self)->container; return S_OK; }
static HRESULT STDMETHODCALLTYPE tbw_GetCount(IWICMetadataBlockWriter *self, UINT *n) { *n = ((TestBlockWriter *)self)->count; return S_OK; }
static HRESULT STDMETHODCALLTYPE tbw_GetReaderByIndex(IWICMetadataBlockWriter *self, UINT i, IWICMetadataReader **r)
{
    TestBlockWriter *b = (TestBlockWriter *)self;
    if (i >= b->count) return E_INVALIDARG;
    *r = (IWICMetadataReader *)b->writers[i];
    IWICMetadataReader_AddRef(*r);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbw_GetEnumerator(IWICMetadataBlockWriter *self, IEnumUnknown **e) { (void)self; if (e) *e = NULL; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tbw_InitFromBR(IWICMetadataBlockWriter *self, IWICMetadataBlockReader *r) { (void)self; (void)r; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE tbw_GetWriterByIndex(IWICMetadataBlockWriter *self, UINT i, IWICMetadataWriter **w)
{
    TestBlockWriter *b = (TestBlockWriter *)self;
    if (i >= b->count) return E_INVALIDARG;
    *w = b->writers[i];
    IWICMetadataWriter_AddRef(*w);
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbw_AddWriter(IWICMetadataBlockWriter *self, IWICMetadataWriter *w)
{
    TestBlockWriter *b = (TestBlockWriter *)self;
    if (!w || b->count >= 8) return E_INVALIDARG;
    IWICMetadataWriter_AddRef(w);
    b->writers[b->count++] = w;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbw_SetWriterByIndex(IWICMetadataBlockWriter *self, UINT i, IWICMetadataWriter *w)
{
    TestBlockWriter *b = (TestBlockWriter *)self;
    if (!w || i >= b->count) return E_INVALIDARG;
    IWICMetadataWriter_AddRef(w);
    IWICMetadataWriter_Release(b->writers[i]);
    b->writers[i] = w;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tbw_RemoveWriterByIndex(IWICMetadataBlockWriter *self, UINT i)
{
    TestBlockWriter *b = (TestBlockWriter *)self;
    if (i >= b->count) return E_INVALIDARG;
    IWICMetadataWriter_Release(b->writers[i]);
    for (UINT k = i + 1; k < b->count; k++) b->writers[k - 1] = b->writers[k];
    b->count--;
    return S_OK;
}
static IWICMetadataBlockWriterVtbl g_tbw_vtbl = {
    tbw_QI, tbw_AddRef, tbw_Release, tbw_GetContainerFormat, tbw_GetCount,
    tbw_GetReaderByIndex, tbw_GetEnumerator, tbw_InitFromBR, tbw_GetWriterByIndex,
    tbw_AddWriter, tbw_SetWriterByIndex, tbw_RemoveWriterByIndex
};

/* ---- Re-entrant IStream for R1 (Decoder must not hold lock across guest IStream callbacks) ---- */
typedef struct ReentrantStream {
    IStream iface;
    LONG refs;
    IStream *inner;
    IWICBitmapDecoder *dec;
    int reentered;
    HRESULT reenter_hr;
    UINT seen_frames;
} ReentrantStream;

static HRESULT STDMETHODCALLTYPE rs_QI(IStream *self, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualIID(iid, &IID_IUnknown) || IsEqualIID(iid, &IID_ISequentialStream) || IsEqualIID(iid, &IID_IStream)) {
        IStream_AddRef(self); *out = self; return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE rs_AddRef(IStream *self) { return (ULONG)InterlockedIncrement(&((ReentrantStream *)self)->refs); }
static ULONG STDMETHODCALLTYPE rs_Release(IStream *self)
{
    ReentrantStream *rs = (ReentrantStream *)self;
    LONG r = InterlockedDecrement(&rs->refs);
    if (r == 0) { if (rs->inner) IStream_Release(rs->inner); free(rs); }
    return (ULONG)r;
}
static HRESULT STDMETHODCALLTYPE rs_Read(IStream *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    ReentrantStream *rs = (ReentrantStream *)self;
    if (rs->dec) {
        UINT n = 99;
        rs->reenter_hr = IWICBitmapDecoder_GetFrameCount(rs->dec, &n);
        rs->seen_frames = n;
        rs->reentered++;
    }
    return IStream_Read(rs->inner, pv, cb, pcbRead);
}
static HRESULT STDMETHODCALLTYPE rs_Write(IStream *s, const void *pv, ULONG cb, ULONG *w) { (void)s; (void)pv; (void)cb; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rs_Seek(IStream *self, LARGE_INTEGER move, DWORD org, ULARGE_INTEGER *np)
{
    return IStream_Seek(((ReentrantStream *)self)->inner, move, org, np);
}
static HRESULT STDMETHODCALLTYPE rs_SetSize(IStream *s, ULARGE_INTEGER sz) { (void)s; (void)sz; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rs_CopyTo(IStream *s, IStream *p, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)s; (void)p; (void)cb; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rs_Commit(IStream *s, DWORD f) { (void)s; (void)f; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rs_Revert(IStream *s) { (void)s; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rs_LockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rs_UnlockRegion(IStream *s, ULARGE_INTEGER o, ULARGE_INTEGER cb, DWORD t) { (void)s; (void)o; (void)cb; (void)t; return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE rs_Stat(IStream *self, STATSTG *st, DWORD f)
{
    return IStream_Stat(((ReentrantStream *)self)->inner, st, f);
}
static HRESULT STDMETHODCALLTYPE rs_Clone(IStream *s, IStream **p) { (void)s; if (p) *p = NULL; return E_NOTIMPL; }
static IStreamVtbl g_rs_vtbl = {
    rs_QI, rs_AddRef, rs_Release, rs_Read, rs_Write, rs_Seek, rs_SetSize,
    rs_CopyTo, rs_Commit, rs_Revert, rs_LockRegion, rs_UnlockRegion, rs_Stat, rs_Clone
};

static void test_rev603_regressions(IWICImagingFactory *fac)
{
    IWICComponentFactory *cf = NULL;
    CHECKHR(IWICImagingFactory_QueryInterface(fac, &IID_IWICComponentFactory, (void **)&cf), S_OK);

    /* H1: Non-ICO >= 22B buffer with valid-looking directory offsets must return WINCODEC_ERR_BADIMAGE */
    {
        BYTE bad_ico[32] = { 0 };
        bad_ico[0] = 0x34; bad_ico[1] = 0x12; /* idReserved != 0 */
        bad_ico[2] = 1; bad_ico[3] = 0;       /* idType = 1 */
        bad_ico[4] = 1; bad_ico[5] = 0;       /* idCount = 1 */
        bad_ico[6 + 8] = 10;                  /* dwBytesInRes = 10 */
        bad_ico[6 + 12] = 22;                 /* dwImageOffset = 22 */
        IStream *s = mem_stream_of(bad_ico, sizeof(bad_ico));
        IWICBitmapDecoder *dec = NULL;
        CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatIco, NULL, &dec), S_OK);
        CHECKHR(IWICBitmapDecoder_Initialize(dec, s, 0), WINCODEC_ERR_BADIMAGE);
        IWICBitmapDecoder_Release(dec);
        IStream_Release(s);

        bad_ico[0] = 0; bad_ico[1] = 0; bad_ico[2] = 3; /* idType = 3 (invalid) */
        s = mem_stream_of(bad_ico, sizeof(bad_ico));
        CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatIco, NULL, &dec), S_OK);
        CHECKHR(IWICBitmapDecoder_Initialize(dec, s, 0), WINCODEC_ERR_BADIMAGE);
        IWICBitmapDecoder_Release(dec);
        IStream_Release(s);
    }

    /* H2: PropBag deep copy & destruction with VT_BSTR (no UAF/double-free/leak) */
    {
        PROPBAG2 opt;
        memset(&opt, 0, sizeof(opt));
        opt.pstrName = (LPOLESTR)L"Title";
        opt.vt = VT_BSTR;
        IPropertyBag2 *bag = NULL;
        CHECKHR(IWICComponentFactory_CreateEncoderPropertyBag(cf, &opt, 1, &bag), S_OK);

        VARIANT vin, vout1, vout2;
        HRESULT err = S_OK;
        VariantInit(&vin);
        vin.vt = VT_BSTR;
        vin.bstrVal = SysAllocString(L"Hello WIC");
        CHECKHR(IPropertyBag2_Write(bag, 1, &opt, &vin), S_OK);
        VariantClear(&vin); /* must NOT dangle PropBag's stored BSTR */

        memset(&vout1, 0xaa, sizeof(vout1));
        CHECKHR(IPropertyBag2_Read(bag, 1, &opt, NULL, &vout1, &err), S_OK);
        CHECK(err == S_OK && vout1.vt == VT_BSTR && vout1.bstrVal && wcscmp(vout1.bstrVal, L"Hello WIC") == 0);
        VariantClear(&vout1); /* must NOT free PropBag's internal copy */

        memset(&vout2, 0xbb, sizeof(vout2));
        CHECKHR(IPropertyBag2_Read(bag, 1, &opt, NULL, &vout2, &err), S_OK);
        CHECK(err == S_OK && vout2.vt == VT_BSTR && vout2.bstrVal && wcscmp(vout2.bstrVal, L"Hello WIC") == 0);
        VariantClear(&vout2);

        vin.vt = VT_BSTR;
        vin.bstrVal = SysAllocString(L"Updated");
        CHECKHR(IPropertyBag2_Write(bag, 1, &opt, &vin), S_OK);
        VariantClear(&vin);

        memset(&vout1, 0, sizeof(vout1));
        CHECKHR(IPropertyBag2_Read(bag, 1, &opt, NULL, &vout1, &err), S_OK);
        CHECK(vout1.vt == VT_BSTR && vout1.bstrVal && wcscmp(vout1.bstrVal, L"Updated") == 0);
        VariantClear(&vout1);
        IPropertyBag2_Release(bag);
    }

    /* H3: IWICMetadataWriter NULL-pointer PROPVARIANT guards & VT_BSTR ownership */
    {
        IWICMetadataWriter *mw = NULL;
        CHECKHR(IWICComponentFactory_CreateMetadataWriter(cf, &GUID_MetadataFormatIfd, NULL, 0, &mw), S_OK);
        PROPVARIANT id, val, got;
        PropVariantInit(&id); id.vt = VT_UI2; id.uiVal = 100;

        /* VT_LPSTR with NULL pointer */
        PropVariantInit(&val); val.vt = VT_LPSTR; val.pszVal = NULL;
        CHECKHR(IWICMetadataWriter_SetValue(mw, NULL, &id, &val), S_OK);
        PropVariantInit(&got);
        CHECKHR(IWICMetadataWriter_GetValue(mw, NULL, &id, &got), S_OK);
        CHECK(got.vt == VT_LPSTR && got.pszVal == NULL);
        PropVariantClear(&got);

        /* VT_LPWSTR NULL as id (exercises wic_pv_equal with NULL pointers) */
        PROPVARIANT null_wid;
        PropVariantInit(&null_wid); null_wid.vt = VT_LPWSTR; null_wid.pwszVal = NULL;
        PropVariantInit(&val); val.vt = VT_UI4; val.ulVal = 42;
        CHECKHR(IWICMetadataWriter_SetValue(mw, NULL, &null_wid, &val), S_OK);
        PropVariantInit(&got);
        CHECKHR(IWICMetadataWriter_GetValue(mw, NULL, &null_wid, &got), S_OK);
        CHECK(got.vt == VT_UI4 && got.ulVal == 42);
        CHECKHR(IWICMetadataWriter_RemoveValue(mw, NULL, &null_wid), S_OK);

        /* VT_CLSID with NULL puuid -> E_INVALIDARG */
        PropVariantInit(&val); val.vt = VT_CLSID; val.puuid = NULL;
        CHECKHR(IWICMetadataWriter_SetValue(mw, NULL, &id, &val), E_INVALIDARG);

        /* VT_BLOB with cbSize > 0 and pBlobData == NULL -> E_INVALIDARG */
        PropVariantInit(&val); val.vt = VT_BLOB; val.blob.cbSize = 4; val.blob.pBlobData = NULL;
        CHECKHR(IWICMetadataWriter_SetValue(mw, NULL, &id, &val), E_INVALIDARG);

        /* VT_VECTOR | VT_UI1 with cElems > 0 and pElems == NULL -> E_INVALIDARG */
        PropVariantInit(&val); val.vt = VT_VECTOR | VT_UI1; val.caub.cElems = 4; val.caub.pElems = NULL;
        CHECKHR(IWICMetadataWriter_SetValue(mw, NULL, &id, &val), E_INVALIDARG);

        /* VT_VECTOR | VT_LPSTR with a NULL element */
        char *strs[2] = { (char *)"ok", NULL };
        PropVariantInit(&val); val.vt = VT_VECTOR | VT_LPSTR; val.calpstr.cElems = 2; val.calpstr.pElems = strs;
        CHECKHR(IWICMetadataWriter_SetValue(mw, NULL, &id, &val), S_OK);
        PropVariantInit(&got);
        CHECKHR(IWICMetadataWriter_GetValue(mw, NULL, &id, &got), S_OK);
        CHECK(got.vt == (VT_VECTOR | VT_LPSTR) && got.calpstr.cElems == 2 &&
              got.calpstr.pElems[0] && strcmp(got.calpstr.pElems[0], "ok") == 0 && got.calpstr.pElems[1] == NULL);
        PropVariantClear(&got);

        /* VT_BSTR deep copy & free */
        PropVariantInit(&val); val.vt = VT_BSTR; val.bstrVal = SysAllocString(L"meta_bstr");
        CHECKHR(IWICMetadataWriter_SetValue(mw, NULL, &id, &val), S_OK);
        PropVariantClear(&val);
        PropVariantInit(&got);
        CHECKHR(IWICMetadataWriter_GetValue(mw, NULL, &id, &got), S_OK);
        CHECK(got.vt == VT_BSTR && got.bstrVal && wcscmp(got.bstrVal, L"meta_bstr") == 0);
        PropVariantClear(&got);

        IWICMetadataWriter_Release(mw);
    }

    /* H4: Tear-off IWICMetadataReader in CreateQueryReaderFromBlockReader (no UAF, no leak) */
    {
        g_tearoff_alive = 0;
        TearoffHost *host = (TearoffHost *)calloc(1, sizeof(*host));
        host->iface.lpVtbl = &g_th_vtbl; host->refs = 1;
        OuterReader *outer = (OuterReader *)calloc(1, sizeof(*outer));
        outer->iface.lpVtbl = &g_or_vtbl; outer->refs = 1; outer->child_host = &host->iface;

        TestBlockWriter *bw = (TestBlockWriter *)calloc(1, sizeof(*bw));
        bw->iface.lpVtbl = &g_tbw_vtbl; bw->refs = 1; bw->container = GUID_ContainerFormatJpeg;
        bw->writers[0] = (IWICMetadataWriter *)&outer->iface;
        bw->count = 1;

        IWICMetadataQueryReader *qr = NULL;
        CHECKHR(IWICComponentFactory_CreateQueryReaderFromBlockReader(cf, (IWICMetadataBlockReader *)&bw->iface, &qr), S_OK);
        PROPVARIANT v;
        PropVariantInit(&v);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(qr, L"/app1/ifd/{ushort=274}", &v), S_OK);
        CHECK(v.vt == VT_UI2 && v.uiVal == 6);
        PropVariantClear(&v);

        /* Also exercise GetMetadataByName returning nested query reader via id and GetEnumerator */
        PropVariantInit(&v);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(qr, L"/app1/{ushort=1}", &v), S_OK);
        CHECK(v.vt == VT_UNKNOWN && v.punkVal != NULL);
        PropVariantClear(&v);

        PropVariantInit(&v);
        CHECKHR(IWICMetadataQueryReader_GetMetadataByName(qr, L"/app1", &v), S_OK);
        if (v.vt == VT_UNKNOWN && v.punkVal) {
            IWICMetadataQueryReader *nqr = NULL;
            CHECKHR(IUnknown_QueryInterface(v.punkVal, &IID_IWICMetadataQueryReader, (void **)&nqr), S_OK);
            IEnumString *es = NULL;
            CHECKHR(IWICMetadataQueryReader_GetEnumerator(nqr, &es), S_OK);
            LPOLESTR name = NULL; ULONG got = 0;
            CHECKHR(IEnumString_Next(es, 1, &name, &got), S_OK);
            CHECK(got == 1 && name && wcscmp(name, L"/{ushort=1}") == 0);
            CoTaskMemFree(name);
            IEnumString_Release(es);
            IWICMetadataQueryReader_Release(nqr);
        }
        PropVariantClear(&v);

        IWICMetadataQueryReader_Release(qr);
        IWICMetadataBlockWriter_Release(&bw->iface);
        CHECK(g_tearoff_alive == 0);
    }

    /* M1: Failed QueryCapability on PNG with tRNS + missing PLTE must not pollute subsequent Initialize */
    {
        /* Malformed indexed PNG with tRNS chunk and NO PLTE */
        static const BYTE trns_no_plte[] = {
            0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
            0,0,0,13,'I','H','D','R', 0,0,0,1, 0,0,0,1, 8,3,0,0,0, 0,0,0,0,
            0,0,0,1,'t','R','N','S', 0, 0,0,0,0,
            0,0,0,0,'I','E','N','D', 0xae,0x42,0x60,0x82
        };
        /* Encode a valid 1x1 8bppGray PNG with no tRNS */
        IStream *gs = mem_stream_of(NULL, 0);
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        WICPixelFormatGUID pf = GUID_WICPixelFormat8bppGray;
        BYTE gpx = 128;
        CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatPng, NULL, &enc), S_OK);
        CHECKHR(IWICBitmapEncoder_Initialize(enc, gs, WICBitmapEncoderNoCache), S_OK);
        CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 1, 1), S_OK);
        CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 1, 1, 1, &gpx), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Commit(fe), S_OK);
        CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);

        LARGE_INTEGER z0 = { { 0 } };
        IStream_Seek(gs, z0, STREAM_SEEK_SET, NULL);
        IStream *bad_s = mem_stream_of(trns_no_plte, sizeof(trns_no_plte));

        IWICBitmapDecoder *dec = NULL;
        DWORD caps = 0xff;
        CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatPng, NULL, &dec), S_OK);
        CHECKHR(IWICBitmapDecoder_QueryCapability(dec, bad_s, &caps), S_OK);
        CHECK(caps == 0);
        CHECKHR(IWICBitmapDecoder_Initialize(dec, gs, WICDecodeMetadataCacheOnDemand), S_OK);
        IWICBitmapFrameDecode *fr = NULL;
        CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), S_OK);
        GUID dec_pf = { 0 };
        CHECKHR(IWICBitmapFrameDecode_GetPixelFormat(fr, &dec_pf), S_OK);
        CHECK(IsEqualGUID(&dec_pf, &GUID_WICPixelFormat8bppGray));
        IWICBitmapFrameDecode_Release(fr);
        IWICBitmapDecoder_Release(dec);
        IStream_Release(bad_s);
        IStream_Release(gs);
    }

    /* M2: GIF encoder frame 0 local palette vs global palette */
    {
        IStream *gs = mem_stream_of(NULL, 0);
        IWICBitmapEncoder *enc = NULL;
        IWICPalette *gpal = NULL, *f0pal = NULL;
        WICColor gc[2] = { 0xff102030, 0xff405060 };
        WICColor f0c[2] = { 0xffaa0000, 0x0000bb00 };
        CHECKHR(IWICImagingFactory_CreatePalette(fac, &gpal), S_OK);
        CHECKHR(IWICPalette_InitializeCustom(gpal, gc, 2), S_OK);
        CHECKHR(IWICImagingFactory_CreatePalette(fac, &f0pal), S_OK);
        CHECKHR(IWICPalette_InitializeCustom(f0pal, f0c, 2), S_OK);

        CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatGif, NULL, &enc), S_OK);
        CHECKHR(IWICBitmapEncoder_Initialize(enc, gs, WICBitmapEncoderNoCache), S_OK);
        CHECKHR(IWICBitmapEncoder_SetPalette(enc, gpal), S_OK);
        for (int i = 0; i < 2; i++) {
            IWICBitmapFrameEncode *fe = NULL;
            WICPixelFormatGUID pf = GUID_WICPixelFormat8bppIndexed;
            BYTE px[2] = { 0, 1 };
            CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
            CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
            CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 2, 1), S_OK);
            CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
            if (i == 0) CHECKHR(IWICBitmapFrameEncode_SetPalette(fe, f0pal), S_OK);
            CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 1, 2, 2, px), S_OK);
            CHECKHR(IWICBitmapFrameEncode_Commit(fe), S_OK);
            IWICBitmapFrameEncode_Release(fe);
        }
        CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
        IWICBitmapEncoder_Release(enc);
        IWICPalette_Release(gpal);
        IWICPalette_Release(f0pal);

        LARGE_INTEGER z0 = { { 0 } };
        IStream_Seek(gs, z0, STREAM_SEEK_SET, NULL);
        IWICBitmapDecoder *dec = NULL;
        CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, gs, NULL, 0, &dec), S_OK);
        IWICBitmapFrameDecode *fr0 = NULL, *fr1 = NULL;
        IWICPalette *rp = NULL;
        WICColor rc[256]; UINT got = 0;
        CHECKHR(IWICImagingFactory_CreatePalette(fac, &rp), S_OK);
        CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr0), S_OK);
        CHECKHR(IWICBitmapFrameDecode_CopyPalette(fr0, rp), S_OK);
        CHECKHR(IWICPalette_GetColors(rp, 2, rc, &got), S_OK);
        CHECK(got == 2 && rc[0] == 0xffaa0000 && rc[1] == 0xff00bb00);
        CHECKHR(IWICBitmapDecoder_GetFrame(dec, 1, &fr1), S_OK);
        CHECKHR(IWICBitmapFrameDecode_CopyPalette(fr1, rp), S_OK);
        CHECKHR(IWICPalette_GetColors(rp, 2, rc, &got), S_OK);
        CHECK(got == 2 && rc[0] == 0xff102030 && rc[1] == 0xff405060);
        IWICPalette_Release(rp);
        IWICBitmapFrameDecode_Release(fr0);
        IWICBitmapFrameDecode_Release(fr1);
        IWICBitmapDecoder_Release(dec);
        IStream_Release(gs);
    }

    /* M4: IMILBitmap::Lock returns IMILBitmapLock with 4-byte GetPixelFormat (no 12-byte stack overflow) */
    {
        IWICBitmap *bmp = NULL;
        IMILBitmap_t *mil_bmp = NULL;
        IMILBitmapLock_t *mil_lock = NULL;
        IWICBitmapLock *wic_lock = NULL;
        CHECKHR(IWICImagingFactory_CreateBitmap(fac, 2, 2, &GUID_WICPixelFormat24bppBGR, WICBitmapCacheOnDemand, &bmp), S_OK);
        CHECKHR(IWICBitmap_QueryInterface(bmp, &IID_IMILBitmap_t, (void **)&mil_bmp), S_OK);
        CHECKHR(mil_bmp->lpVtbl->Lock(mil_bmp, NULL, WICBitmapLockRead, &mil_lock), S_OK);
        int guard[4] = { 0x5a5a5a5a, -1, 0x5a5a5a5a, 0x5a5a5a5a };
        CHECKHR(mil_lock->lpVtbl->GetPixelFormat(mil_lock, &guard[1]), S_OK);
        CHECK(guard[0] == 0x5a5a5a5a && guard[1] == 0x0c && guard[2] == 0x5a5a5a5a && guard[3] == 0x5a5a5a5a);
        CHECKHR(mil_lock->lpVtbl->QueryInterface(mil_lock, &IID_IWICBitmapLock, (void **)&wic_lock), S_OK);
        GUID gfmt = { 0 };
        CHECKHR(IWICBitmapLock_GetPixelFormat(wic_lock, &gfmt), S_OK);
        CHECK(IsEqualGUID(&gfmt, &GUID_WICPixelFormat24bppBGR));
        IUnknown *lu1 = NULL, *lu2 = NULL;
        CHECKHR(mil_lock->lpVtbl->QueryInterface(mil_lock, &IID_IUnknown, (void **)&lu1), S_OK);
        CHECKHR(IWICBitmapLock_QueryInterface(wic_lock, &IID_IUnknown, (void **)&lu2), S_OK);
        CHECK(lu1 == lu2);
        IUnknown_Release(lu1);
        IUnknown_Release(lu2);
        IWICBitmapLock_Release(wic_lock);
        mil_lock->lpVtbl->Release(mil_lock);
        mil_bmp->lpVtbl->Release(mil_bmp);
        IWICBitmap_Release(bmp);
    }

    /* M5 & L1: FrameEncode::WritePixels huge size overflow guard & SetResolution NaN rejection */
    {
        IStream *ts = mem_stream_of(NULL, 0);
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        WICPixelFormatGUID pf = GUID_WICPixelFormat32bppBGRA;
        BYTE dummy[16] = { 0 };
        CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatTiff, NULL, &enc), S_OK);
        CHECKHR(IWICBitmapEncoder_Initialize(enc, ts, WICBitmapEncoderNoCache), S_OK);
        CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
        volatile double z = 0.0;
        CHECKHR(IWICBitmapFrameEncode_SetResolution(fe, z / z, 96.0), E_INVALIDARG);
        CHECKHR(IWICBitmapFrameEncode_SetResolution(fe, 1.0 / z, 96.0), E_INVALIDARG);
        CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 0x40000001u, 2), S_OK);
        CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 1, 16, sizeof(dummy), dummy), E_OUTOFMEMORY);
        /* Also test 32-bit stride * h wrap (0x10000 * 4 * 0x10000 = 16 GiB) */
        CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 0x10000u, 0x10000u), S_OK);
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 0, 0x40000u, 0, NULL), E_OUTOFMEMORY);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);
        IStream_Release(ts);
    }

    /* M3: PNG iCCP zlib bomb (>4 MiB) must be rejected (GetColorContexts returns 0, not truncated profile) */
    {
        /* Build a ~28 KB fixed-Huffman zlib stream expanding to ~4.3 MiB of zeros */
        size_t cap = 32768, zlen = 0;
        BYTE *zbuf = (BYTE *)calloc(1, cap);
        unsigned bitbuf = 0, bitcnt = 0;
        zbuf[zlen++] = 0x78; zbuf[zlen++] = 0x01;
        /* BFINAL=1 (1b), BTYPE=01 (2b) -> 0b011 = 3 */
        bitbuf = 3u; bitcnt = 3;
        /* Literal 0x00: 8-bit code 00110000 reversed = 00001100 = 0x0c */
        bitbuf |= (0x0cu << bitcnt); bitcnt += 8;
        while (bitcnt >= 8) { zbuf[zlen++] = (BYTE)(bitbuf & 0xffu); bitbuf >>= 8; bitcnt -= 8; }
        /* Repeat (len=258 [code 285: 8-bit 11000101 rev = 0xa3], dist=1 [5-bit 00000]) 17000 times */
        for (int r = 0; r < 17000; r++) {
            bitbuf |= (0xa3u << bitcnt); bitcnt += 13;
            while (bitcnt >= 8) { zbuf[zlen++] = (BYTE)(bitbuf & 0xffu); bitbuf >>= 8; bitcnt -= 8; }
        }
        /* EOB code 256 (7-bit 0000000) + flush + 4-byte adler32 (1) */
        bitcnt += 7;
        while (bitcnt >= 8) { zbuf[zlen++] = (BYTE)(bitbuf & 0xffu); bitbuf >>= 8; bitcnt -= 8; }
        if (bitcnt) zbuf[zlen++] = (BYTE)(bitbuf & 0xffu);
        zbuf[zlen++] = 0; zbuf[zlen++] = 0; zbuf[zlen++] = 0; zbuf[zlen++] = 1;

        /* Wrap in minimal valid 1x1 8bppGray PNG with iCCP chunk ("p\0" + comp method 0 + zbuf) */
        size_t iccp_len = 3 + zlen;
        static const BYTE png_head[] = {
            0x89,'P','N','G',0x0d,0x0a,0x1a,0x0a,
            0,0,0,13,'I','H','D','R', 0,0,0,1, 0,0,0,1, 8,0,0,0,0, 0x3a,0x7e,0x9b,0x55
        };
        static const BYTE png_tail[] = {
            0,0,0,10,'I','D','A','T', 0x78,0x9c,0x63,0x60,0x00,0x00,0x00,0x02,0x00,0x01, 0x48,0xaf,0xa4,0x71,
            0,0,0,0,'I','E','N','D', 0xae,0x42,0x60,0x82
        };
        size_t png_sz = sizeof(png_head) + 12 + iccp_len + sizeof(png_tail);
        BYTE *png = (BYTE *)calloc(1, png_sz);
        size_t po = 0;
        memcpy(png + po, png_head, sizeof(png_head)); po += sizeof(png_head);
        png[po++] = (BYTE)(iccp_len >> 24); png[po++] = (BYTE)(iccp_len >> 16);
        png[po++] = (BYTE)(iccp_len >> 8);  png[po++] = (BYTE)iccp_len;
        memcpy(png + po, "iCCP", 4); po += 4;
        png[po++] = 'p'; png[po++] = 0; png[po++] = 0;
        memcpy(png + po, zbuf, zlen); po += zlen;
        po += 4; /* CRC */
        memcpy(png + po, png_tail, sizeof(png_tail)); po += sizeof(png_tail);

        IStream *ps = mem_stream_of(png, po);
        IWICBitmapDecoder *dec = NULL;
        IWICBitmapFrameDecode *fr = NULL;
        UINT cc_cnt = 99;
        CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, ps, NULL, 0, &dec), S_OK);
        CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), S_OK);
        CHECKHR(IWICBitmapFrameDecode_GetColorContexts(fr, 0, NULL, &cc_cnt), S_OK);
        CHECK(cc_cnt == 0);
        IWICBitmapFrameDecode_Release(fr);
        IWICBitmapDecoder_Release(dec);
        IStream_Release(ps);
        free(png);
        free(zbuf);
    }

    /* L3 & L4 & L5: wic_meta_reader has_clsid, QueryWriterFromBlockWriter live wiring, empty ColorContext */
    {
        /* L4: CreateQueryWriterFromBlockWriter propagates writes & removes to block writer */
        TestBlockWriter *bw = (TestBlockWriter *)calloc(1, sizeof(*bw));
        bw->iface.lpVtbl = &g_tbw_vtbl; bw->refs = 1; bw->container = GUID_ContainerFormatTiff;
        IWICMetadataQueryWriter *qw = NULL;
        CHECKHR(IWICComponentFactory_CreateQueryWriterFromBlockWriter(cf, &bw->iface, &qw), S_OK);
        PROPVARIANT vin, vout;
        PropVariantInit(&vin); vin.vt = VT_UI2; vin.uiVal = 3;
        CHECKHR(IWICMetadataQueryWriter_SetMetadataByName(qw, L"/ifd/{ushort=274}", &vin), S_OK);
        CHECK(bw->count == 1);
        PropVariantInit(&vout);
        CHECKHR(IWICMetadataQueryWriter_GetMetadataByName(qw, L"/ifd/{ushort=274}", &vout), S_OK);
        CHECK(vout.vt == VT_UI2 && vout.uiVal == 3);
        PropVariantClear(&vout);
        CHECKHR(IWICMetadataQueryWriter_RemoveMetadataByName(qw, L"/ifd/{ushort=274}"), S_OK);
        CHECKHR(IWICMetadataQueryWriter_GetMetadataByName(qw, L"/ifd/{ushort=274}", &vout), WINCODEC_ERR_PROPERTYNOTFOUND);
        IWICMetadataQueryWriter_Release(qw);
        IWICMetadataBlockWriter_Release(&bw->iface);

        /* L3: Decoded TIFF frame metadata reader has valid CLSID / GetMetadataHandlerInfo */
        IStream *ts = mem_stream_of(NULL, 0);
        IWICBitmapEncoder *enc = NULL;
        IWICBitmapFrameEncode *fe = NULL;
        WICPixelFormatGUID pf = GUID_WICPixelFormat24bppBGR;
        BYTE px[4] = { 1, 2, 3, 0 };
        CHECKHR(IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatTiff, NULL, &enc), S_OK);
        CHECKHR(IWICBitmapEncoder_Initialize(enc, ts, WICBitmapEncoderNoCache), S_OK);
        CHECKHR(IWICBitmapEncoder_CreateNewFrame(enc, &fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Initialize(fe, NULL), S_OK);
        CHECKHR(IWICBitmapFrameEncode_SetSize(fe, 1, 1), S_OK);
        CHECKHR(IWICBitmapFrameEncode_SetPixelFormat(fe, &pf), S_OK);
        CHECKHR(IWICBitmapFrameEncode_WritePixels(fe, 1, 4, 4, px), S_OK);
        CHECKHR(IWICBitmapFrameEncode_Commit(fe), S_OK);
        CHECKHR(IWICBitmapEncoder_Commit(enc), S_OK);
        IWICBitmapFrameEncode_Release(fe);
        IWICBitmapEncoder_Release(enc);
        LARGE_INTEGER z0 = { { 0 } };
        IStream_Seek(ts, z0, STREAM_SEEK_SET, NULL);
        IWICBitmapDecoder *dec = NULL;
        IWICBitmapFrameDecode *fr = NULL;
        IWICMetadataBlockReader *br = NULL;
        IWICMetadataReader *mr = NULL;
        IWICMetadataHandlerInfo *hi = NULL;
        CHECKHR(IWICImagingFactory_CreateDecoderFromStream(fac, ts, NULL, 0, &dec), S_OK);
        CHECKHR(IWICBitmapDecoder_GetFrame(dec, 0, &fr), S_OK);
        CHECKHR(IWICBitmapFrameDecode_QueryInterface(fr, &IID_IWICMetadataBlockReader, (void **)&br), S_OK);
        CHECKHR(IWICMetadataBlockReader_GetReaderByIndex(br, 0, &mr), S_OK);
        CHECKHR(IWICMetadataReader_GetMetadataHandlerInfo(mr, &hi), S_OK);
        CHECK(hi != NULL);
        if (hi) IWICMetadataHandlerInfo_Release(hi);
        IWICMetadataReader_Release(mr);
        IWICMetadataBlockReader_Release(br);
        IWICBitmapFrameDecode_Release(fr);
        IWICBitmapDecoder_Release(dec);

        /* R1: Re-entrant IStream::Read calling Decoder::GetFrameCount during QueryCapability & Initialize */
        {
            ReentrantStream *rs = (ReentrantStream *)calloc(1, sizeof(*rs));
            rs->iface.lpVtbl = &g_rs_vtbl;
            rs->refs = 1;
            rs->inner = ts;
            IStream_AddRef(ts);

            IWICBitmapDecoder *d1 = NULL, *d2 = NULL;
            DWORD caps = 0;
            UINT fc = 0;
            IStream_Seek(ts, z0, STREAM_SEEK_SET, NULL);
            CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatTiff, NULL, &d1), S_OK);
            rs->dec = d1;
            CHECKHR(IWICBitmapDecoder_QueryCapability(d1, &rs->iface, &caps), S_OK);
            CHECK(caps != 0 && rs->reentered > 0 && rs->reenter_hr == S_OK && rs->seen_frames == 0);
            CHECKHR(IWICBitmapDecoder_GetFrameCount(d1, &fc), S_OK);
            CHECK(fc == 1);
            rs->dec = NULL;
            IWICBitmapDecoder_Release(d1);

            IStream_Seek(ts, z0, STREAM_SEEK_SET, NULL);
            rs->reentered = 0; rs->reenter_hr = E_FAIL; rs->seen_frames = 99;
            CHECKHR(IWICImagingFactory_CreateDecoder(fac, &GUID_ContainerFormatTiff, NULL, &d2), S_OK);
            rs->dec = d2;
            CHECKHR(IWICBitmapDecoder_Initialize(d2, &rs->iface, 0), S_OK);
            CHECK(rs->reentered > 0 && rs->reenter_hr == S_OK && rs->seen_frames == 0);
            CHECKHR(IWICBitmapDecoder_GetFrameCount(d2, &fc), S_OK);
            CHECK(fc == 1);
            rs->dec = NULL;
            IWICBitmapDecoder_Release(d2);

            CHECK(rs->refs == 1);
            IStream_Release(&rs->iface);
        }
        IStream_Release(ts);

        /* R2: QueryWriter::SetMetadataByName rejects invalid trailing-slash paths without adding stray root writer */
        {
            TestBlockWriter *bw2 = (TestBlockWriter *)calloc(1, sizeof(*bw2));
            bw2->iface.lpVtbl = &g_tbw_vtbl; bw2->refs = 1; bw2->container = GUID_ContainerFormatPng;
            IWICMetadataQueryWriter *qw2 = NULL;
            CHECKHR(IWICComponentFactory_CreateQueryWriterFromBlockWriter(cf, &bw2->iface, &qw2), S_OK);
            PROPVARIANT v2;
            PropVariantInit(&v2); v2.vt = VT_UI2; v2.uiVal = 7;
            CHECKHR(IWICMetadataQueryWriter_SetMetadataByName(qw2, L"/tEXt/", &v2), WINCODEC_ERR_INVALIDQUERYREQUEST);
            CHECK(bw2->count == 0);
            CHECKHR(IWICMetadataQueryWriter_SetMetadataByName(qw2, L"/ifd/exif/", &v2), WINCODEC_ERR_INVALIDQUERYREQUEST);
            CHECK(bw2->count == 0);
            CHECKHR(IWICMetadataQueryWriter_SetMetadataByName(qw2, L"/ifd/bogus/leaf", &v2), WINCODEC_ERR_PROPERTYNOTFOUND);
            CHECK(bw2->count == 0);
            IWICMetadataQueryWriter_Release(qw2);
            IWICMetadataBlockWriter_Release(&bw2->iface);
        }

        /* L5: ColorContext empty profile GetProfileBytes */
        IWICColorContext *cc = NULL;
        BYTE dummy = 0, outbuf[4] = { 0 };
        UINT actual = 99;
        CHECKHR(IWICImagingFactory_CreateColorContext(fac, &cc), S_OK);
        CHECKHR(IWICColorContext_InitializeFromMemory(cc, &dummy, 0), S_OK);
        CHECKHR(IWICColorContext_GetProfileBytes(cc, sizeof(outbuf), outbuf, &actual), S_OK);
        CHECK(actual == 0);
        IWICColorContext_Release(cc);
    }

    IWICComponentFactory_Release(cf);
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
        test_rev603_regressions(fac);
        IWICImagingFactory_Release(fac);
    }
    CoUninitialize();
    if (g_fail) { printf("WIC_CONF_603 FAIL (%d)\n", g_fail); return 1; }
    printf("WIC_CONF_603 OK\n");
    return 0;
}
