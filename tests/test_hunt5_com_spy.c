/*
 * Wave 1424 regression test:
 *   1. Shifting/header-tagging IMallocSpy (+16 bytes, magic header check, exact alloc/free parity)
 *      across PropVariantCopy/Clear, WIC IWICMetadataQueryWriter/Reader (VT_VECTOR|VT_FILETIME,
 *      VT_VECTOR|VT_VARIANT, VT_LPWSTR, IEnumString) & IPropertyBag2::GetPropertyInfo,
 *      ProgIDFromCLSID, SHStrDupW, NdrOleAllocate/NdrOleFree, IStorage/IStream::Stat &
 *      IEnumSTATSTG, CreateFileMoniker/CreateGenericComposite & GetDisplayName, IStream_ReadStr,
 *      FindMimeFromData & CopyBindInfo/ReleaseBindInfo (including static non-heap literals),
 *      DirectShow IAMFilterData CreateFilterData/ParseFilterData.
 *   2. SEH unwind out of guest callbacks under recursive mutexes (ole32_storage ILockBytes,
 *      ole32_propset IStream, winmm_driver DriverProc, dshow_base InputPin::ReceiveConnection &
 *      Renderer::receive, wmvcore WmCore::lock on OpenStream & SetRange) verifying cross-thread
 *      lock acquisition completes without deadlocking.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <mmsystem.h>
#include <strmif.h>
#include <vfwmsgs.h>
#include <wincodec.h>
#include <initguid.h>
#include <wincodecsdk.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ================================================================ 1. Shifting IMallocSpy */
#define SPY_SHIFT 16u
#define SPY_MAGIC 0x5350593157313432ull
#define SPY_FREED 0xDEAD5059DEAD1424ull

typedef struct {
    uint64_t magic;
    uint64_t req_cb;
} SpyHdr;

static volatile LONG g_spy_allocs = 0;
static volatile LONG g_spy_frees = 0;
static volatile LONG g_spy_bad_hdr = 0;
static volatile LONG g_spy_unspied_frees = 0;
static DWORD g_spy_tls = TLS_OUT_OF_INDEXES;

typedef struct {
    IMallocSpy iface;
    LONG refs;
} ShiftSpy;

static HRESULT WINAPI sspy_qi(IMallocSpy *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        InterlockedIncrement(&((ShiftSpy *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sspy_addref(IMallocSpy *This) { return InterlockedIncrement(&((ShiftSpy *)This)->refs); }
static ULONG WINAPI sspy_release(IMallocSpy *This) { return InterlockedDecrement(&((ShiftSpy *)This)->refs); }

static SIZE_T WINAPI sspy_pre_alloc(IMallocSpy *This, SIZE_T cb)
{
    (void)This;
    if (cb > (SIZE_T)-1 - SPY_SHIFT) return 0;
    TlsSetValue(g_spy_tls, (void *)(uintptr_t)cb);
    return cb + SPY_SHIFT;
}
static void *WINAPI sspy_post_alloc(IMallocSpy *This, void *p)
{
    (void)This;
    if (!p) return NULL;
    SpyHdr *h = (SpyHdr *)p;
    h->magic = SPY_MAGIC;
    h->req_cb = (uint64_t)(uintptr_t)TlsGetValue(g_spy_tls);
    InterlockedIncrement(&g_spy_allocs);
    return (BYTE *)p + SPY_SHIFT;
}
static void *WINAPI sspy_pre_free(IMallocSpy *This, void *p, BOOL fSpyed)
{
    (void)This;
    if (!p) return NULL;
    if (!fSpyed) {
        InterlockedIncrement(&g_spy_unspied_frees);
        return p;
    }
    SpyHdr *h = (SpyHdr *)((BYTE *)p - SPY_SHIFT);
    if (h->magic != SPY_MAGIC) {
        InterlockedIncrement(&g_spy_bad_hdr);
        return p;
    }
    h->magic = SPY_FREED;
    InterlockedIncrement(&g_spy_frees);
    return h;
}
static void WINAPI sspy_post_free(IMallocSpy *This, BOOL fSpyed) { (void)This; (void)fSpyed; }

static SIZE_T WINAPI sspy_pre_realloc(IMallocSpy *This, void *p, SIZE_T cb, void **ppNew, BOOL fSpyed)
{
    (void)This;
    if (!p) {
        *ppNew = NULL;
        return sspy_pre_alloc(This, cb);
    }
    if (fSpyed) {
        SpyHdr *h = (SpyHdr *)((BYTE *)p - SPY_SHIFT);
        if (h->magic != SPY_MAGIC) {
            InterlockedIncrement(&g_spy_bad_hdr);
            *ppNew = p;
        } else {
            *ppNew = h;
        }
    } else {
        *ppNew = p;
    }
    if (cb == 0) {
        if (fSpyed) {
            SpyHdr *h = (SpyHdr *)((BYTE *)p - SPY_SHIFT);
            if (h->magic == SPY_MAGIC) {
                h->magic = SPY_FREED;
                InterlockedIncrement(&g_spy_frees);
            }
        }
        return 0;
    }
    if (cb > (SIZE_T)-1 - SPY_SHIFT) return 0;
    TlsSetValue(g_spy_tls, (void *)(uintptr_t)cb);
    return fSpyed ? (cb + SPY_SHIFT) : cb;
}
static void *WINAPI sspy_post_realloc(IMallocSpy *This, void *p, BOOL fSpyed)
{
    (void)This;
    if (!p) return NULL;
    if (!fSpyed) return p;
    SpyHdr *h = (SpyHdr *)p;
    h->magic = SPY_MAGIC;
    h->req_cb = (uint64_t)(uintptr_t)TlsGetValue(g_spy_tls);
    return (BYTE *)p + SPY_SHIFT;
}
static void *WINAPI sspy_pre_getsize(IMallocSpy *This, void *p, BOOL fSpyed)
{
    (void)This;
    return (p && fSpyed) ? ((BYTE *)p - SPY_SHIFT) : p;
}
static SIZE_T WINAPI sspy_post_getsize(IMallocSpy *This, SIZE_T cb, BOOL fSpyed)
{
    (void)This;
    return (fSpyed && cb >= SPY_SHIFT) ? (cb - SPY_SHIFT) : cb;
}
static void *WINAPI sspy_pre_didalloc(IMallocSpy *This, void *p, BOOL fSpyed)
{
    (void)This;
    return (p && fSpyed) ? ((BYTE *)p - SPY_SHIFT) : p;
}
static int WINAPI sspy_post_didalloc(IMallocSpy *This, void *p, BOOL fSpyed, int r)
{
    (void)This; (void)p; (void)fSpyed; return r;
}
static void WINAPI sspy_pre_heapmin(IMallocSpy *This) { (void)This; }
static void WINAPI sspy_post_heapmin(IMallocSpy *This) { (void)This; }

static IMallocSpyVtbl g_sspy_vtbl = {
    sspy_qi, sspy_addref, sspy_release,
    sspy_pre_alloc, sspy_post_alloc,
    sspy_pre_free, sspy_post_free,
    sspy_pre_realloc, sspy_post_realloc,
    sspy_pre_getsize, sspy_post_getsize,
    sspy_pre_didalloc, sspy_post_didalloc,
    sspy_pre_heapmin, sspy_post_heapmin
};

static void spy_reset(void)
{
    g_spy_allocs = 0;
    g_spy_frees = 0;
    g_spy_bad_hdr = 0;
    g_spy_unspied_frees = 0;
}

static void spy_expect(const char *tag, LONG min_allocs)
{
    CHECK(g_spy_bad_hdr == 0, "%s: bad spy header count = %ld", tag, (long)g_spy_bad_hdr);
    CHECK(g_spy_unspied_frees == 0, "%s: unspied free count = %ld", tag, (long)g_spy_unspied_frees);
    CHECK(g_spy_allocs >= min_allocs, "%s: allocs=%ld < min=%ld", tag, (long)g_spy_allocs, (long)min_allocs);
    CHECK(g_spy_allocs == g_spy_frees, "%s: alloc/free mismatch allocs=%ld frees=%ld",
          tag, (long)g_spy_allocs, (long)g_spy_frees);
}

/* ================================================================ 2. PropVariant & WIC */
static void test_propvariant_spy(void)
{
    spy_reset();
    /* VT_LPWSTR */
    PROPVARIANT src, dst;
    PropVariantInit(&src);
    PropVariantInit(&dst);
    src.vt = VT_LPWSTR;
    src.pwszVal = L"propvariant-wide-spy";
    CHECK(PropVariantCopy(&dst, &src) == S_OK, "PropVariantCopy VT_LPWSTR");
    CHECK(dst.vt == VT_LPWSTR && dst.pwszVal && wcscmp(dst.pwszVal, L"propvariant-wide-spy") == 0, "VT_LPWSTR value");
    CHECK(PropVariantClear(&dst) == S_OK, "PropVariantClear VT_LPWSTR");

    /* VT_VECTOR | VT_FILETIME */
    FILETIME fts[2] = { { 0x11111111u, 0x22222222u }, { 0x33333333u, 0x44444444u } };
    PropVariantInit(&src);
    src.vt = VT_VECTOR | VT_FILETIME;
    src.cafiletime.cElems = 2;
    src.cafiletime.pElems = fts;
    CHECK(PropVariantCopy(&dst, &src) == S_OK, "PropVariantCopy VT_VECTOR|VT_FILETIME");
    CHECK(dst.vt == (VT_VECTOR | VT_FILETIME) && dst.cafiletime.cElems == 2 &&
          dst.cafiletime.pElems[0].dwLowDateTime == 0x11111111u &&
          dst.cafiletime.pElems[1].dwHighDateTime == 0x44444444u, "VT_VECTOR|VT_FILETIME value");
    CHECK(PropVariantClear(&dst) == S_OK, "PropVariantClear VT_VECTOR|VT_FILETIME");

    /* VT_VECTOR | VT_VARIANT (nested VT_LPWSTR + VT_FILETIME) */
    PROPVARIANT elems[2];
    PropVariantInit(&elems[0]);
    PropVariantInit(&elems[1]);
    elems[0].vt = VT_LPWSTR;
    elems[0].pwszVal = L"nested-elem";
    elems[1].vt = VT_FILETIME;
    elems[1].filetime = fts[0];
    PropVariantInit(&src);
    src.vt = VT_VECTOR | VT_VARIANT;
    src.capropvar.cElems = 2;
    src.capropvar.pElems = elems;
    CHECK(PropVariantCopy(&dst, &src) == S_OK, "PropVariantCopy VT_VECTOR|VT_VARIANT");
    CHECK(dst.vt == (VT_VECTOR | VT_VARIANT) && dst.capropvar.cElems == 2 &&
          dst.capropvar.pElems[0].vt == VT_LPWSTR &&
          wcscmp(dst.capropvar.pElems[0].pwszVal, L"nested-elem") == 0 &&
          dst.capropvar.pElems[1].vt == VT_FILETIME &&
          dst.capropvar.pElems[1].filetime.dwLowDateTime == 0x11111111u, "VT_VECTOR|VT_VARIANT value");
    CHECK(PropVariantClear(&dst) == S_OK, "PropVariantClear VT_VECTOR|VT_VARIANT");

    /* VT_CF */
    BYTE cf_payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };
    CLIPDATA cd = { 4 + sizeof(cf_payload), -1, cf_payload };
    PropVariantInit(&src);
    src.vt = VT_CF;
    src.pclipdata = &cd;
    CHECK(PropVariantCopy(&dst, &src) == S_OK, "PropVariantCopy VT_CF");
    CHECK(dst.vt == VT_CF && dst.pclipdata && dst.pclipdata->cbSize == 12 &&
          memcmp(dst.pclipdata->pClipData, cf_payload, 8) == 0, "VT_CF value");
    CHECK(PropVariantClear(&dst) == S_OK, "PropVariantClear VT_CF");

    spy_expect("PropVariantCopy/Clear", 6);
}

static void test_wic_metadata_spy(void)
{
    IWICImagingFactory *fac = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IWICImagingFactory, (void **)&fac);
    CHECK(hr == S_OK && fac != NULL, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (!fac) return;

    IWICMetadataQueryWriter *qw = NULL;
    hr = IWICImagingFactory_CreateQueryWriter(fac, &GUID_MetadataFormatIfd, NULL, &qw);
    CHECK(hr == S_OK && qw != NULL, "CreateQueryWriter hr=%#lx", (unsigned long)hr);
    if (!qw) { IWICImagingFactory_Release(fac); return; }

    spy_reset();

    /* 1) VT_LPWSTR */
    PROPVARIANT v, out;
    PropVariantInit(&v);
    v.vt = VT_LPWSTR;
    v.pwszVal = L"TitaniaWIC";
    hr = IWICMetadataQueryWriter_SetMetadataByName(qw, L"/{ushort=270}", &v);
    CHECK(hr == S_OK, "WIC SetMetadata VT_LPWSTR hr=%#lx", (unsigned long)hr);
    PropVariantInit(&out);
    hr = IWICMetadataQueryWriter_GetMetadataByName(qw, L"/{ushort=270}", &out);
    CHECK(hr == S_OK && out.vt == VT_LPWSTR && out.pwszVal && wcscmp(out.pwszVal, L"TitaniaWIC") == 0,
          "WIC GetMetadata VT_LPWSTR hr=%#lx vt=%u", (unsigned long)hr, out.vt);
    PropVariantClear(&out);

    /* 2) VT_VECTOR | VT_FILETIME (previously rejected by buggy wic_pv_copy!) */
    FILETIME fts[2] = { { 0xAAAA0001u, 0xBBBB0002u }, { 0xCCCC0003u, 0xDDDD0004u } };
    PropVariantInit(&v);
    v.vt = VT_VECTOR | VT_FILETIME;
    v.cafiletime.cElems = 2;
    v.cafiletime.pElems = fts;
    hr = IWICMetadataQueryWriter_SetMetadataByName(qw, L"/{ushort=306}", &v);
    CHECK(hr == S_OK, "WIC SetMetadata VT_VECTOR|VT_FILETIME hr=%#lx", (unsigned long)hr);
    PropVariantInit(&out);
    hr = IWICMetadataQueryWriter_GetMetadataByName(qw, L"/{ushort=306}", &out);
    CHECK(hr == S_OK && out.vt == (VT_VECTOR | VT_FILETIME) && out.cafiletime.cElems == 2 &&
          out.cafiletime.pElems[1].dwHighDateTime == 0xDDDD0004u,
          "WIC GetMetadata VT_VECTOR|VT_FILETIME hr=%#lx vt=%u", (unsigned long)hr, out.vt);
    PropVariantClear(&out);

    /* 3) VT_VECTOR | VT_VARIANT (previously rejected by buggy wic_pv_copy!) */
    PROPVARIANT inner[2];
    PropVariantInit(&inner[0]);
    PropVariantInit(&inner[1]);
    inner[0].vt = VT_LPWSTR;
    inner[0].pwszVal = L"wic-inner-str";
    inner[1].vt = VT_UI4;
    inner[1].ulVal = 1424u;
    PropVariantInit(&v);
    v.vt = VT_VECTOR | VT_VARIANT;
    v.capropvar.cElems = 2;
    v.capropvar.pElems = inner;
    hr = IWICMetadataQueryWriter_SetMetadataByName(qw, L"/{ushort=315}", &v);
    CHECK(hr == S_OK, "WIC SetMetadata VT_VECTOR|VT_VARIANT hr=%#lx", (unsigned long)hr);
    PropVariantInit(&out);
    hr = IWICMetadataQueryWriter_GetMetadataByName(qw, L"/{ushort=315}", &out);
    CHECK(hr == S_OK && out.vt == (VT_VECTOR | VT_VARIANT) && out.capropvar.cElems == 2 &&
          out.capropvar.pElems[0].vt == VT_LPWSTR &&
          wcscmp(out.capropvar.pElems[0].pwszVal, L"wic-inner-str") == 0 &&
          out.capropvar.pElems[1].vt == VT_UI4 && out.capropvar.pElems[1].ulVal == 1424u,
          "WIC GetMetadata VT_VECTOR|VT_VARIANT hr=%#lx vt=%u", (unsigned long)hr, out.vt);
    PropVariantClear(&out);

    /* 4) Enumerator (IEnumString::Next -> CoTaskMemFree) */
    IEnumString *es = NULL;
    hr = IWICMetadataQueryWriter_GetEnumerator(qw, &es);
    CHECK(hr == S_OK && es != NULL, "WIC GetEnumerator hr=%#lx", (unsigned long)hr);
    if (es) {
        LPOLESTR name = NULL;
        ULONG got = 0, total = 0;
        while (IEnumString_Next(es, 1, &name, &got) == S_OK && got == 1) {
            CHECK(name != NULL, "WIC enum name");
            CoTaskMemFree(name);
            name = NULL;
            total++;
        }
        CHECK(total == 3, "WIC enum count=%lu want 3", (unsigned long)total);
        IEnumString_Release(es);
    }

    IWICMetadataQueryWriter_Release(qw);
    spy_expect("WIC MetadataQueryWriter/Reader", 10);

    /* 5) WIC encoder IPropertyBag2::GetPropertyInfo (exercises wic_codecs tt_co_wcsdup_alloc) */
    IWICBitmapEncoder *enc = NULL;
    hr = IWICImagingFactory_CreateEncoder(fac, &GUID_ContainerFormatJpeg, NULL, &enc);
    CHECK(hr == S_OK && enc != NULL, "WIC CreateEncoder(JPEG) hr=%#lx", (unsigned long)hr);
    if (enc) {
        IStream *ms = SHCreateMemStream(NULL, 0);
        if (ms) {
            hr = IWICBitmapEncoder_Initialize(enc, ms, WICBitmapEncoderNoCache);
            CHECK(hr == S_OK, "WIC Encoder Initialize hr=%#lx", (unsigned long)hr);
            IWICBitmapFrameEncode *frame = NULL;
            IPropertyBag2 *bag = NULL;
            hr = IWICBitmapEncoder_CreateNewFrame(enc, &frame, &bag);
            CHECK(hr == S_OK && frame && bag, "WIC CreateNewFrame hr=%#lx", (unsigned long)hr);
            if (bag) {
                ULONG cnt = 0;
                if (IPropertyBag2_CountProperties(bag, &cnt) == S_OK && cnt > 0) {
                    spy_reset();
                    PROPBAG2 pb;
                    ULONG got = 0;
                    memset(&pb, 0, sizeof pb);
                    hr = IPropertyBag2_GetPropertyInfo(bag, 0, 1, &pb, &got);
                    CHECK(hr == S_OK && got == 1 && pb.pstrName != NULL, "WIC PropBag GetPropertyInfo hr=%#lx", (unsigned long)hr);
                    if (pb.pstrName) CoTaskMemFree(pb.pstrName);
                    spy_expect("WIC IPropertyBag2::GetPropertyInfo", 1);
                }
                IPropertyBag2_Release(bag);
            }
            if (frame) IWICBitmapFrameEncode_Release(frame);
            IStream_Release(ms);
        }
        IWICBitmapEncoder_Release(enc);
    }
    IWICImagingFactory_Release(fac);
}

/* ================================================================ 3. Core COM/OLE/RPC/Shell/URLMon/DShow */
static const CLSID CLSID_DOMDocument60_t = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const CLSID CLSID_FilterMapper2_t = { 0xcda42200, 0xbd88, 0x11d0, { 0xbd, 0x4e, 0x00, 0xa0, 0xc9, 0x11, 0xce, 0x86 } };
static const IID   IID_IAMFilterData_t   = { 0x97f7c4d4, 0x547b, 0x4a5f, { 0x83, 0x32, 0x53, 0x64, 0x30, 0xad, 0x2e, 0x4d } };
static const GUID  MEDIATYPE_Video_t     = { 0x73646976, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xaa, 0x00, 0x38, 0x9b, 0x71 } };
static const GUID  MEDIASUBTYPE_RGB24_t  = { 0xe436eb7d, 0x524f, 0x11ce, { 0x9f, 0x53, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };

typedef struct { const GUID *clsMajorType; const GUID *clsMinorType; } REGPINTYPES_t;
typedef struct {
    DWORD dwFlags;
    UINT cInstances;
    UINT nMediaTypes;
    const REGPINTYPES_t *lpMediaType;
    UINT nMediums;
    const void *lpMedium;
    const GUID *clsPinCategory;
} REGFILTERPINS2_t;
typedef struct {
    DWORD dwVersion;
    DWORD dwMerit;
    ULONG cPins2;
    const REGFILTERPINS2_t *rgPins2;
} REGFILTER2_t;

typedef struct IAMFilterData_t IAMFilterData_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAMFilterData_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAMFilterData_t *);
    ULONG   (WINAPI *Release)(IAMFilterData_t *);
    HRESULT (WINAPI *ParseFilterData)(IAMFilterData_t *, BYTE *, ULONG, BYTE **);
    HRESULT (WINAPI *CreateFilterData)(IAMFilterData_t *, const REGFILTER2_t *, BYTE **, ULONG *);
} IAMFilterDataVtbl_t;
struct IAMFilterData_t { IAMFilterDataVtbl_t *lpVtbl; };

typedef void *(WINAPI *pfn_NdrOleAllocate)(SIZE_T);
typedef void  (WINAPI *pfn_NdrOleFree)(void *);
typedef HRESULT (WINAPI *pfn_IStream_ReadStr)(IStream *, PWSTR *);
typedef HRESULT (WINAPI *pfn_FindMimeFromData)(LPBC, LPCWSTR, LPVOID, DWORD, LPCWSTR, DWORD, LPWSTR *, DWORD);
typedef HRESULT (WINAPI *pfn_CopyBindInfo)(const BINDINFO *, BINDINFO *);
typedef void    (WINAPI *pfn_ReleaseBindInfo)(BINDINFO *);

static void test_com_ole_rpc_shell_urlmon_dshow_spy(void)
{
    /* ProgIDFromCLSID */
    spy_reset();
    LPOLESTR progid = NULL;
    HRESULT hr = ProgIDFromCLSID(&CLSID_DOMDocument60_t, &progid);
    CHECK(hr == S_OK && progid && wcscmp(progid, L"Msxml2.DOMDocument.6.0") == 0,
          "ProgIDFromCLSID hr=%#lx", (unsigned long)hr);
    CoTaskMemFree(progid);
    spy_expect("ProgIDFromCLSID", 1);

    /* SHStrDupW */
    spy_reset();
    LPWSTR sdup = NULL;
    hr = SHStrDupW(L"shlwapi-spy-test", &sdup);
    CHECK(hr == S_OK && sdup && wcscmp(sdup, L"shlwapi-spy-test") == 0, "SHStrDupW hr=%#lx", (unsigned long)hr);
    CoTaskMemFree(sdup);
    spy_expect("SHStrDupW", 1);

    /* NdrOleAllocate / NdrOleFree */
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4.dll");
    if (rpc) {
        pfn_NdrOleAllocate pAlloc = (pfn_NdrOleAllocate)GetProcAddress(rpc, "NdrOleAllocate");
        pfn_NdrOleFree pFree = (pfn_NdrOleFree)GetProcAddress(rpc, "NdrOleFree");
        CHECK(pAlloc && pFree, "NdrOleAllocate/Free exports");
        if (pAlloc && pFree) {
            spy_reset();
            void *p1 = pAlloc(48);
            CHECK(p1 != NULL, "NdrOleAllocate(48)");
            if (p1) { memset(p1, 0xAB, 48); pFree(p1); }
            void *p2 = pAlloc(32);
            CHECK(p2 != NULL, "NdrOleAllocate(32)");
            if (p2) CoTaskMemFree(p2);
            void *p3 = CoTaskMemAlloc(24);
            CHECK(p3 != NULL, "CoTaskMemAlloc(24)");
            if (p3) pFree(p3);
            spy_expect("NdrOleAllocate/Free", 3);
        }
    }

    /* IStorage / IStream::Stat & IEnumSTATSTG */
    spy_reset();
    ILockBytes *lb = NULL;
    IStorage *stg = NULL;
    IStream *stm = NULL;
    hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    CHECK(hr == S_OK && lb, "CreateILockBytesOnHGlobal hr=%#lx", (unsigned long)hr);
    if (lb) {
        hr = StgCreateDocfileOnILockBytes(lb, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
        CHECK(hr == S_OK && stg, "StgCreateDocfileOnILockBytes hr=%#lx", (unsigned long)hr);
        if (stg) {
            hr = IStorage_CreateStream(stg, L"SpyStream", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
            CHECK(hr == S_OK && stm, "IStorage::CreateStream hr=%#lx", (unsigned long)hr);
            if (stm) {
                STATSTG st;
                memset(&st, 0, sizeof st);
                hr = IStream_Stat(stm, &st, STATFLAG_DEFAULT);
                CHECK(hr == S_OK && st.pwcsName && wcscmp(st.pwcsName, L"SpyStream") == 0,
                      "IStream::Stat hr=%#lx", (unsigned long)hr);
                CoTaskMemFree(st.pwcsName);
                IStream_Release(stm);
            }
            IEnumSTATSTG *en = NULL;
            hr = IStorage_EnumElements(stg, 0, NULL, 0, &en);
            CHECK(hr == S_OK && en, "IStorage::EnumElements hr=%#lx", (unsigned long)hr);
            if (en) {
                STATSTG st;
                ULONG got = 0;
                memset(&st, 0, sizeof st);
                hr = IEnumSTATSTG_Next(en, 1, &st, &got);
                CHECK(hr == S_OK && got == 1 && st.pwcsName && wcscmp(st.pwcsName, L"SpyStream") == 0,
                      "IEnumSTATSTG::Next hr=%#lx", (unsigned long)hr);
                CoTaskMemFree(st.pwcsName);
                IEnumSTATSTG_Release(en);
            }
            IStorage_Release(stg);
        }
        ILockBytes_Release(lb);
    }
    spy_expect("IStorage/IStream::Stat", 2);

    /* CreateFileMoniker + CreateItemMoniker + CreateGenericComposite + GetDisplayName */
    spy_reset();
    IMoniker *mk = NULL, *mk2 = NULL, *comp = NULL;
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc, "CreateBindCtx");
    CHECK(CreateFileMoniker(L"C:\\wave1424\\spy.dat", &mk) == S_OK && mk, "CreateFileMoniker");
    CHECK(CreateItemMoniker(L"!", L"item1", &mk2) == S_OK && mk2, "CreateItemMoniker");
    if (bc && mk && mk2) {
        LPOLESTR disp = NULL;
        hr = IMoniker_GetDisplayName(mk, bc, NULL, &disp);
        CHECK(hr == S_OK && disp && wcsstr(disp, L"spy.dat") != NULL, "GetDisplayName hr=%#lx", (unsigned long)hr);
        CoTaskMemFree(disp);

        hr = CreateGenericComposite(mk, mk2, &comp);
        CHECK(hr == S_OK && comp, "CreateGenericComposite hr=%#lx", (unsigned long)hr);
        if (comp) {
            LPOLESTR cdisp = NULL;
            hr = IMoniker_GetDisplayName(comp, bc, NULL, &cdisp);
            CHECK(hr == S_OK && cdisp && wcsstr(cdisp, L"item1") != NULL, "Composite GetDisplayName hr=%#lx", (unsigned long)hr);
            CoTaskMemFree(cdisp);
            IMoniker_Release(comp);
        }
    }
    if (mk2) IMoniker_Release(mk2);
    if (mk) IMoniker_Release(mk);
    if (bc) IBindCtx_Release(bc);
    spy_expect("Moniker/Composite GetDisplayName", 4);

    /* IStream_ReadStr (shcore.dll) */
    HMODULE shc = LoadLibraryW(L"shcore.dll");
    CHECK(shc != NULL, "LoadLibrary shcore.dll");
    if (shc) {
        pfn_IStream_ReadStr pReadStr = (pfn_IStream_ReadStr)GetProcAddress(shc, "IStream_ReadStr");
        CHECK(pReadStr != NULL, "shcore!IStream_ReadStr export");
        if (pReadStr) {
            spy_reset();
            IStream *ms = SHCreateMemStream(NULL, 0);
            CHECK(ms != NULL, "SHCreateMemStream");
            if (ms) {
                uint16_t cch = 5;
                const WCHAR txt[5] = { L'S', L'P', L'Y', L'O', L'K' };
                ULONG wr = 0;
                IStream_Write(ms, &cch, sizeof(cch), &wr);
                IStream_Write(ms, txt, sizeof(txt), &wr);
                LARGE_INTEGER zero = { { 0, 0 } };
                IStream_Seek(ms, zero, STREAM_SEEK_SET, NULL);
                PWSTR out_s = NULL;
                hr = pReadStr(ms, &out_s);
                CHECK(hr == S_OK && out_s && wcscmp(out_s, L"SPYOK") == 0, "IStream_ReadStr hr=%#lx", (unsigned long)hr);
                CoTaskMemFree(out_s);
                IStream_Release(ms);
            }
            spy_expect("IStream_ReadStr", 1);
        }
    }

    /* FindMimeFromData + CopyBindInfo / ReleaseBindInfo (urlmon.dll) */
    HMODULE um = LoadLibraryW(L"urlmon.dll");
    CHECK(um != NULL, "LoadLibrary urlmon.dll");
    if (um) {
        pfn_FindMimeFromData pFindMime = (pfn_FindMimeFromData)GetProcAddress(um, "FindMimeFromData");
        pfn_CopyBindInfo pCopyBI = (pfn_CopyBindInfo)GetProcAddress(um, "CopyBindInfo");
        pfn_ReleaseBindInfo pRelBI = (pfn_ReleaseBindInfo)GetProcAddress(um, "ReleaseBindInfo");
        CHECK(pFindMime && pCopyBI && pRelBI, "urlmon exports");
        if (pFindMime && pCopyBI && pRelBI) {
            spy_reset();
            LPWSTR mime = NULL;
            hr = pFindMime(NULL, L"page.html", NULL, 0, NULL, 0, &mime, 0);
            CHECK(hr == S_OK && mime && wcscmp(mime, L"text/html") == 0, "FindMimeFromData hr=%#lx", (unsigned long)hr);
            CoTaskMemFree(mime);

            BINDINFO bi_src, bi_dst;
            memset(&bi_src, 0, sizeof bi_src);
            memset(&bi_dst, 0, sizeof bi_dst);
            bi_src.cbSize = sizeof(bi_src);
            bi_dst.cbSize = sizeof(bi_dst);
            bi_src.szExtraInfo = (LPWSTR)CoTaskMemAlloc(sizeof(L"extra=1"));
            bi_src.szCustomVerb = (LPWSTR)CoTaskMemAlloc(sizeof(L"PATCH"));
            CHECK(bi_src.szExtraInfo && bi_src.szCustomVerb, "BINDINFO CoTaskMemAlloc");
            if (bi_src.szExtraInfo) memcpy(bi_src.szExtraInfo, L"extra=1", sizeof(L"extra=1"));
            if (bi_src.szCustomVerb) memcpy(bi_src.szCustomVerb, L"PATCH", sizeof(L"PATCH"));

            hr = pCopyBI(&bi_src, &bi_dst);
            CHECK(hr == S_OK && bi_dst.szExtraInfo && wcscmp(bi_dst.szExtraInfo, L"extra=1") == 0 &&
                  bi_dst.szCustomVerb && wcscmp(bi_dst.szCustomVerb, L"PATCH") == 0,
                  "CopyBindInfo hr=%#lx", (unsigned long)hr);
            pRelBI(&bi_dst);
            pRelBI(&bi_src);
            spy_expect("urlmon FindMimeFromData/CopyBindInfo/ReleaseBindInfo", 5);

            /* ReleaseBindInfo with static (non-heap) string literals under active shifting IMallocSpy:
             * must NOT crash, corrupt heap, or invoke IMallocSpy free on static pointers. */
            spy_reset();
            BINDINFO bi_lit;
            memset(&bi_lit, 0, sizeof bi_lit);
            bi_lit.cbSize = sizeof(bi_lit);
            bi_lit.szExtraInfo = (LPWSTR)L"static-extra-literal";
            bi_lit.szCustomVerb = (LPWSTR)L"STATICVERB";
            pRelBI(&bi_lit);
            CHECK(bi_lit.szExtraInfo == NULL && bi_lit.szCustomVerb == NULL && bi_lit.cbSize == sizeof(bi_lit),
                  "ReleaseBindInfo(static literals) cleared fields");
            CHECK(g_spy_bad_hdr == 0 && g_spy_unspied_frees == 0 && g_spy_allocs == 0 && g_spy_frees == 0,
                  "ReleaseBindInfo(static literals) spy clean (bad=%ld unspied=%ld a=%ld f=%ld)",
                  (long)g_spy_bad_hdr, (long)g_spy_unspied_frees, (long)g_spy_allocs, (long)g_spy_frees);
        }
    }

    /* DirectShow IAMFilterData::CreateFilterData / ParseFilterData */
    IAMFilterData_t *fd = NULL;
    hr = CoCreateInstance(&CLSID_FilterMapper2_t, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IAMFilterData_t, (void **)&fd);
    CHECK(hr == S_OK && fd != NULL, "CoCreateInstance FilterMapper2(IAMFilterData) hr=%#lx", (unsigned long)hr);
    if (fd) {
        spy_reset();
        REGPINTYPES_t ptype = { &MEDIATYPE_Video_t, &MEDIASUBTYPE_RGB24_t };
        REGFILTERPINS2_t pin = { 0, 1, 1, &ptype, 0, NULL, NULL };
        REGFILTER2_t rf2 = { 2, 0x00600000u, 1, &pin };
        BYTE *blob = NULL;
        ULONG cb = 0;
        hr = fd->lpVtbl->CreateFilterData(fd, &rf2, &blob, &cb);
        CHECK(hr == S_OK && blob && cb > 0, "CreateFilterData hr=%#lx cb=%lu", (unsigned long)hr, (unsigned long)cb);
        if (blob) {
            BYTE *parsed = NULL;
            hr = fd->lpVtbl->ParseFilterData(fd, blob, cb, &parsed);
            CHECK(hr == S_OK && parsed != NULL, "ParseFilterData hr=%#lx", (unsigned long)hr);
            if (parsed) {
                /* IAMFilterData::ParseFilterData returns a REGFILTER2** slot; caller frees *(REGFILTER2**)parsed */
                REGFILTER2_t *out_rf = *(REGFILTER2_t **)parsed;
                CHECK(out_rf && out_rf->dwVersion == 2 && out_rf->cPins2 == 1, "ParseFilterData fields");
                CoTaskMemFree(out_rf);
            }
            CoTaskMemFree(blob);
        }
        spy_expect("DirectShow CreateFilterData/ParseFilterData", 2);
        fd->lpVtbl->Release(fd);
    }
}

/* ================================================================ 4. SEH Unwind Lock Release Tests */
#define TEST_SEH_CODE 0xE0001424u

static jmp_buf g_seh_jmp;
static volatile DWORD g_seh_tid = 0;
static volatile LONG g_seh_caught = 0;

static LONG CALLBACK veh_handler(PEXCEPTION_POINTERS ep)
{
    if (GetCurrentThreadId() == g_seh_tid &&
        ep->ExceptionRecord->ExceptionCode == TEST_SEH_CODE) {
        InterlockedIncrement(&g_seh_caught);
        longjmp(g_seh_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

/* --- 4a. ole32_storage: ILockBytes callback faults under Doc::lock --- */
typedef struct {
    ILockBytes iface;
    LONG refs;
    ILockBytes *inner;
    volatile LONG arm_fault;
} FaultLockBytes;

static HRESULT WINAPI flb_qi(ILockBytes *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ILockBytes)) {
        InterlockedIncrement(&((FaultLockBytes *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI flb_addref(ILockBytes *T) { return InterlockedIncrement(&((FaultLockBytes *)T)->refs); }
static ULONG WINAPI flb_release(ILockBytes *T)
{
    FaultLockBytes *s = (FaultLockBytes *)T;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) { if (s->inner) ILockBytes_Release(s->inner); free(s); }
    return (ULONG)r;
}
static HRESULT WINAPI flb_read(ILockBytes *T, ULARGE_INTEGER off, void *pv, ULONG cb, ULONG *rd)
{
    FaultLockBytes *s = (FaultLockBytes *)T;
    return ILockBytes_ReadAt(s->inner, off, pv, cb, rd);
}
static HRESULT WINAPI flb_write(ILockBytes *T, ULARGE_INTEGER off, const void *pv, ULONG cb, ULONG *wr)
{
    FaultLockBytes *s = (FaultLockBytes *)T;
    if (InterlockedCompareExchange(&s->arm_fault, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return ILockBytes_WriteAt(s->inner, off, pv, cb, wr);
}
static HRESULT WINAPI flb_flush(ILockBytes *T) { return ILockBytes_Flush(((FaultLockBytes *)T)->inner); }
static HRESULT WINAPI flb_setsize(ILockBytes *T, ULARGE_INTEGER cb) { return ILockBytes_SetSize(((FaultLockBytes *)T)->inner, cb); }
static HRESULT WINAPI flb_lock(ILockBytes *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return ILockBytes_LockRegion(((FaultLockBytes *)T)->inner, o, c, t); }
static HRESULT WINAPI flb_unlock(ILockBytes *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return ILockBytes_UnlockRegion(((FaultLockBytes *)T)->inner, o, c, t); }
static HRESULT WINAPI flb_stat(ILockBytes *T, STATSTG *st, DWORD f) { return ILockBytes_Stat(((FaultLockBytes *)T)->inner, st, f); }

static ILockBytesVtbl g_flb_vtbl = {
    flb_qi, flb_addref, flb_release,
    flb_read, flb_write, flb_flush, flb_setsize, flb_lock, flb_unlock, flb_stat
};

static DWORD WINAPI stg_worker(void *arg)
{
    IStorage *stg = (IStorage *)arg;
    STATSTG st;
    memset(&st, 0, sizeof st);
    HRESULT hr = IStorage_Stat(stg, &st, STATFLAG_NONAME);
    return (hr == S_OK) ? 0 : 1;
}

static void test_storage_seh_unwind(void)
{
    ILockBytes *inner = NULL;
    CHECK(CreateILockBytesOnHGlobal(NULL, TRUE, &inner) == S_OK && inner, "storage inner ILockBytes");
    if (!inner) return;
    FaultLockBytes *flb = (FaultLockBytes *)calloc(1, sizeof(*flb));
    flb->iface.lpVtbl = &g_flb_vtbl;
    flb->refs = 1;
    flb->inner = inner;

    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfileOnILockBytes(&flb->iface, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == S_OK && stg, "StgCreateDocfileOnILockBytes(FaultLockBytes) hr=%#lx", (unsigned long)hr);
    if (stg) {
        IStream *stm = NULL;
        CHECK(IStorage_CreateStream(stg, L"S", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm) == S_OK && stm,
              "CreateStream for SEH test");
        if (stm) {
            BYTE buf[1024];
            memset(buf, 0x42, sizeof buf);
            ULONG wr = 0;
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            flb->arm_fault = 1;
            if (setjmp(g_seh_jmp) == 0) {
                IStream_Write(stm, buf, sizeof buf, &wr);
                IStorage_Commit(stg, STGC_DEFAULT);
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "ole32_storage SEH unwind caught=%ld", (long)g_seh_caught);

            /* Cross-thread acquisition of Doc::lock MUST NOT deadlock! */
            HANDLE th = CreateThread(NULL, 0, stg_worker, stg, 0, NULL);
            CHECK(th != NULL, "CreateThread stg_worker");
            if (th) {
                DWORD w = WaitForSingleObject(th, 5000);
                DWORD ec = 99;
                if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
                CHECK(w == WAIT_OBJECT_0 && ec == 0, "ole32_storage cross-thread Stat after SEH unwind wait=%lu ec=%lu",
                      (unsigned long)w, (unsigned long)ec);
                CloseHandle(th);
            }
            IStream_Release(stm);
        }
        IStorage_Release(stg);
    }
    ILockBytes_Release(&flb->iface);
}

/* --- 4b. ole32_propset: IStream callback faults under PropStg::lock --- */
typedef struct {
    IStream iface;
    LONG refs;
    IStream *inner;
    volatile LONG arm_fault;
} FaultStream;

static HRESULT WINAPI fstm_qi(IStream *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((FaultStream *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fstm_addref(IStream *T) { return InterlockedIncrement(&((FaultStream *)T)->refs); }
static ULONG WINAPI fstm_release(IStream *T)
{
    FaultStream *s = (FaultStream *)T;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) { if (s->inner) IStream_Release(s->inner); free(s); }
    return (ULONG)r;
}
static HRESULT WINAPI fstm_read(IStream *T, void *pv, ULONG cb, ULONG *rd) { return IStream_Read(((FaultStream *)T)->inner, pv, cb, rd); }
static HRESULT WINAPI fstm_write(IStream *T, const void *pv, ULONG cb, ULONG *wr) { return IStream_Write(((FaultStream *)T)->inner, pv, cb, wr); }
static HRESULT WINAPI fstm_seek(IStream *T, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np) { return IStream_Seek(((FaultStream *)T)->inner, m, o, np); }
static HRESULT WINAPI fstm_setsize(IStream *T, ULARGE_INTEGER n) { return IStream_SetSize(((FaultStream *)T)->inner, n); }
static HRESULT WINAPI fstm_copyto(IStream *T, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { return IStream_CopyTo(((FaultStream *)T)->inner, d, cb, r, w); }
static HRESULT WINAPI fstm_commit(IStream *T, DWORD f) { return IStream_Commit(((FaultStream *)T)->inner, f); }
static HRESULT WINAPI fstm_revert(IStream *T) { return IStream_Revert(((FaultStream *)T)->inner); }
static HRESULT WINAPI fstm_lock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return IStream_LockRegion(((FaultStream *)T)->inner, o, c, t); }
static HRESULT WINAPI fstm_unlock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return IStream_UnlockRegion(((FaultStream *)T)->inner, o, c, t); }
static HRESULT WINAPI fstm_stat(IStream *T, STATSTG *st, DWORD f)
{
    FaultStream *s = (FaultStream *)T;
    if (InterlockedCompareExchange(&s->arm_fault, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return IStream_Stat(s->inner, st, f);
}
static HRESULT WINAPI fstm_clone(IStream *T, IStream **o) { return IStream_Clone(((FaultStream *)T)->inner, o); }

static IStreamVtbl g_fstm_vtbl = {
    fstm_qi, fstm_addref, fstm_release,
    fstm_read, fstm_write, fstm_seek, fstm_setsize, fstm_copyto,
    fstm_commit, fstm_revert, fstm_lock, fstm_unlock, fstm_stat, fstm_clone
};

static DWORD WINAPI propstg_worker(void *arg)
{
    IPropertyStorage *ps = (IPropertyStorage *)arg;
    STATPROPSETSTG st;
    memset(&st, 0, sizeof st);
    HRESULT hr = IPropertyStorage_Stat(ps, &st);
    return (hr == S_OK) ? 0 : 1;
}

static void test_propset_seh_unwind(void)
{
    IStream *inner = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &inner) == S_OK && inner, "propset inner IStream");
    if (!inner) return;
    FaultStream *fs = (FaultStream *)calloc(1, sizeof(*fs));
    fs->iface.lpVtbl = &g_fstm_vtbl;
    fs->refs = 1;
    fs->inner = inner;

    static const GUID fmtid = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
    IPropertyStorage *ps = NULL;
    HRESULT hr = StgCreatePropStg((IUnknown *)&fs->iface, &fmtid, NULL, PROPSETFLAG_DEFAULT, 0, &ps);
    CHECK(hr == S_OK && ps, "StgCreatePropStg(FaultStream) hr=%#lx", (unsigned long)hr);
    if (ps) {
        STATPROPSETSTG st;
        memset(&st, 0, sizeof st);
        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        fs->arm_fault = 1;
        if (setjmp(g_seh_jmp) == 0) {
            IPropertyStorage_Stat(ps, &st);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "ole32_propset SEH unwind caught=%ld", (long)g_seh_caught);

        /* Cross-thread acquisition of PropStg::lock MUST NOT deadlock! */
        HANDLE th = CreateThread(NULL, 0, propstg_worker, ps, 0, NULL);
        CHECK(th != NULL, "CreateThread propstg_worker");
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0, "ole32_propset cross-thread Stat after SEH unwind wait=%lu ec=%lu",
                  (unsigned long)w, (unsigned long)ec);
            CloseHandle(th);
        }
        IPropertyStorage_Release(ps);
    }
    IStream_Release(&fs->iface);
}

/* --- 4c. winmm_driver: DriverProc faults under recursive seq mutex --- */
static volatile LONG g_drv_arm_fault = 0;

__declspec(dllexport) LRESULT WINAPI DriverProc(DWORD_PTR id, HDRVR h, UINT msg, LPARAM lp1, LPARAM lp2)
{
    if (msg == DRV_OPEN && InterlockedCompareExchange(&g_drv_arm_fault, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    switch (msg) {
    case DRV_LOAD:
    case DRV_ENABLE:
    case DRV_OPEN:
    case DRV_CLOSE:
    case DRV_DISABLE:
    case DRV_FREE:
        return 1;
    default:
        return DefDriverProc(id, h, msg, lp1, lp2);
    }
}

static WCHAR g_self_path[MAX_PATH];

static DWORD WINAPI driver_worker(void *arg)
{
    (void)arg;
    HDRVR h = OpenDriver(g_self_path, NULL, 0);
    if (!h) return 1;
    CloseDriver(h, 0, 0);
    return 0;
}

static void test_winmm_driver_seh_unwind(void)
{
    DWORD n = GetModuleFileNameW(NULL, g_self_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameW");
    if (!n) return;

    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    g_drv_arm_fault = 1;
    if (setjmp(g_seh_jmp) == 0) {
        OpenDriver(g_self_path, NULL, 0);
    }
    g_seh_tid = 0;
    CHECK(g_seh_caught == 1, "winmm_driver DriverProc SEH unwind caught=%ld", (long)g_seh_caught);

    /* Cross-thread OpenDriver acquires winmm_driver's recursive seq mutex: MUST NOT deadlock! */
    HANDLE th = CreateThread(NULL, 0, driver_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread driver_worker");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 99;
        if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0, "winmm_driver cross-thread OpenDriver after SEH unwind wait=%lu ec=%lu",
              (unsigned long)w, (unsigned long)ec);
        CloseHandle(th);
    }
}

/* --- 4d. dshow_base: InputPin::ReceiveConnection & Renderer::receive SEH unwind --- */
static const CLSID CLSID_NullRenderer_t = { 0xc1f400a4, 0x3f08, 0x11d3, { 0x9f, 0x0b, 0x00, 0x60, 0x08, 0x03, 0x9e, 0x37 } };

typedef struct {
    IPin iface;
    LONG refs;
    volatile LONG arm_fault;
} FaultPin;

static HRESULT WINAPI fpin_qi(IPin *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPin)) {
        InterlockedIncrement(&((FaultPin *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fpin_addref(IPin *T) { return InterlockedIncrement(&((FaultPin *)T)->refs); }
static ULONG WINAPI fpin_release(IPin *T)
{
    FaultPin *s = (FaultPin *)T;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI fpin_connect(IPin *T, IPin *p, const AM_MEDIA_TYPE *m) { (void)T; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fpin_recv_conn(IPin *T, IPin *p, const AM_MEDIA_TYPE *m) { (void)T; (void)p; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI fpin_disconnect(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI fpin_conn_to(IPin *T, IPin **p) { (void)T; if (p) *p = NULL; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fpin_conn_mt(IPin *T, AM_MEDIA_TYPE *m) { (void)T; (void)m; return VFW_E_NOT_CONNECTED; }
static HRESULT WINAPI fpin_qinfo(IPin *T, PIN_INFO *pi)
{
    (void)T;
    memset(pi, 0, sizeof *pi);
    pi->dir = PINDIR_OUTPUT;
    return S_OK;
}
static HRESULT WINAPI fpin_qdir(IPin *T, PIN_DIRECTION *d)
{
    FaultPin *s = (FaultPin *)T;
    if (InterlockedCompareExchange(&s->arm_fault, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *d = PINDIR_OUTPUT;
    return S_OK;
}
static HRESULT WINAPI fpin_qid(IPin *T, LPWSTR *id) { (void)T; *id = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fpin_qacc(IPin *T, const AM_MEDIA_TYPE *m) { (void)T; (void)m; return S_OK; }
static HRESULT WINAPI fpin_enum_mt(IPin *T, IEnumMediaTypes **e) { (void)T; *e = NULL; return E_NOTIMPL; }
static HRESULT WINAPI fpin_qic(IPin *T, IPin **p, ULONG *n) { (void)T; (void)p; if (n) *n = 0; return E_NOTIMPL; }
static HRESULT WINAPI fpin_eos(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI fpin_bflush(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI fpin_eflush(IPin *T) { (void)T; return S_OK; }
static HRESULT WINAPI fpin_newseg(IPin *T, REFERENCE_TIME s, REFERENCE_TIME e, double r) { (void)T; (void)s; (void)e; (void)r; return S_OK; }

static IPinVtbl g_fpin_vtbl = {
    fpin_qi, fpin_addref, fpin_release,
    fpin_connect, fpin_recv_conn, fpin_disconnect, fpin_conn_to, fpin_conn_mt,
    fpin_qinfo, fpin_qdir, fpin_qid, fpin_qacc, fpin_enum_mt, fpin_qic,
    fpin_eos, fpin_bflush, fpin_eflush, fpin_newseg
};

typedef struct {
    IReferenceClock iface;
    LONG refs;
    volatile LONG arm_fault;
} FaultClock;

static HRESULT WINAPI fclk_qi(IReferenceClock *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IReferenceClock)) {
        InterlockedIncrement(&((FaultClock *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fclk_addref(IReferenceClock *T) { return InterlockedIncrement(&((FaultClock *)T)->refs); }
static ULONG WINAPI fclk_release(IReferenceClock *T)
{
    FaultClock *s = (FaultClock *)T;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI fclk_gettime(IReferenceClock *T, REFERENCE_TIME *t)
{
    FaultClock *s = (FaultClock *)T;
    if (InterlockedCompareExchange(&s->arm_fault, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    *t = 0;
    return S_OK;
}
static HRESULT WINAPI fclk_adv_t(IReferenceClock *T, REFERENCE_TIME b, REFERENCE_TIME o, HEVENT e, DWORD_PTR *c) { (void)T; (void)b; (void)o; (void)e; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fclk_adv_p(IReferenceClock *T, REFERENCE_TIME s, REFERENCE_TIME p, HSEMAPHORE m, DWORD_PTR *c) { (void)T; (void)s; (void)p; (void)m; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI fclk_unadv(IReferenceClock *T, DWORD_PTR c) { (void)T; (void)c; return S_OK; }

static IReferenceClockVtbl g_fclk_vtbl = {
    fclk_qi, fclk_addref, fclk_release, fclk_gettime, fclk_adv_t, fclk_adv_p, fclk_unadv
};

typedef struct {
    IMediaSample iface;
    LONG refs;
    BYTE buf[16];
} DummySample;

static HRESULT WINAPI dsmp_qi(IMediaSample *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IMediaSample)) {
        InterlockedIncrement(&((DummySample *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI dsmp_addref(IMediaSample *T) { return InterlockedIncrement(&((DummySample *)T)->refs); }
static ULONG WINAPI dsmp_release(IMediaSample *T)
{
    DummySample *s = (DummySample *)T;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) free(s);
    return (ULONG)r;
}
static HRESULT WINAPI dsmp_getptr(IMediaSample *T, BYTE **p) { *p = ((DummySample *)T)->buf; return S_OK; }
static LONG    WINAPI dsmp_getsize(IMediaSample *T) { (void)T; return 16; }
static HRESULT WINAPI dsmp_gettime(IMediaSample *T, REFERENCE_TIME *s, REFERENCE_TIME *e) { (void)T; *s = 1000000; *e = 2000000; return S_OK; }
static HRESULT WINAPI dsmp_settime(IMediaSample *T, REFERENCE_TIME *s, REFERENCE_TIME *e) { (void)T; (void)s; (void)e; return S_OK; }
static HRESULT WINAPI dsmp_issync(IMediaSample *T) { (void)T; return S_OK; }
static HRESULT WINAPI dsmp_setsync(IMediaSample *T, BOOL v) { (void)T; (void)v; return S_OK; }
static HRESULT WINAPI dsmp_ispre(IMediaSample *T) { (void)T; return S_FALSE; }
static HRESULT WINAPI dsmp_setpre(IMediaSample *T, BOOL v) { (void)T; (void)v; return S_OK; }
static LONG    WINAPI dsmp_getact(IMediaSample *T) { (void)T; return 16; }
static HRESULT WINAPI dsmp_setact(IMediaSample *T, LONG n) { (void)T; (void)n; return S_OK; }
static HRESULT WINAPI dsmp_getmt(IMediaSample *T, AM_MEDIA_TYPE **m) { (void)T; *m = NULL; return S_FALSE; }
static HRESULT WINAPI dsmp_setmt(IMediaSample *T, AM_MEDIA_TYPE *m) { (void)T; (void)m; return S_OK; }
static HRESULT WINAPI dsmp_isdisc(IMediaSample *T) { (void)T; return S_FALSE; }
static HRESULT WINAPI dsmp_setdisc(IMediaSample *T, BOOL v) { (void)T; (void)v; return S_OK; }
static HRESULT WINAPI dsmp_getmtime(IMediaSample *T, LONGLONG *s, LONGLONG *e) { (void)T; (void)s; (void)e; return VFW_E_MEDIA_TIME_NOT_SET; }
static HRESULT WINAPI dsmp_setmtime(IMediaSample *T, LONGLONG *s, LONGLONG *e) { (void)T; (void)s; (void)e; return S_OK; }

static IMediaSampleVtbl g_dsmp_vtbl = {
    dsmp_qi, dsmp_addref, dsmp_release,
    dsmp_getptr, dsmp_getsize, dsmp_gettime, dsmp_settime,
    dsmp_issync, dsmp_setsync, dsmp_ispre, dsmp_setpre,
    dsmp_getact, dsmp_setact, dsmp_getmt, dsmp_setmt,
    dsmp_isdisc, dsmp_setdisc, dsmp_getmtime, dsmp_setmtime
};

static DWORD WINAPI dshow_getstate_worker(void *arg)
{
    IBaseFilter *flt = (IBaseFilter *)arg;
    FILTER_STATE st = State_Stopped;
    HRESULT hr = IBaseFilter_GetState(flt, 100, &st);
    return (hr >= 0) ? 0 : 1;
}

static void test_dshow_base_seh_unwind(void)
{
    IBaseFilter *flt = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NullRenderer_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_IBaseFilter, (void **)&flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance NullRenderer hr=%#lx", (unsigned long)hr);
    if (!flt) return;

    IEnumPins *ep = NULL;
    IPin *in_pin = NULL;
    CHECK(IBaseFilter_EnumPins(flt, &ep) == S_OK && ep, "NullRenderer EnumPins");
    if (ep) {
        ULONG got = 0;
        CHECK(IEnumPins_Next(ep, 1, &in_pin, &got) == S_OK && got == 1 && in_pin, "NullRenderer EnumPins Next");
        IEnumPins_Release(ep);
    }
    if (!in_pin) { IBaseFilter_Release(flt); return; }

    FaultPin *fp = (FaultPin *)calloc(1, sizeof(*fp));
    fp->iface.lpVtbl = &g_fpin_vtbl;
    fp->refs = 1;

    AM_MEDIA_TYPE mt;
    memset(&mt, 0, sizeof mt);
    mt.majortype = MEDIATYPE_Video_t;
    mt.subtype = MEDIASUBTYPE_RGB24_t;

    /* 1) InputPin::ReceiveConnection SEH unwind under BaseFilter::lock_ */
    g_seh_caught = 0;
    g_seh_tid = GetCurrentThreadId();
    fp->arm_fault = 1;
    if (setjmp(g_seh_jmp) == 0) {
        IPin_ReceiveConnection(in_pin, &fp->iface, &mt);
    }
    g_seh_tid = 0;
    CHECK(g_seh_caught == 1, "dshow_base InputPin::ReceiveConnection SEH unwind caught=%ld", (long)g_seh_caught);

    HANDLE th = CreateThread(NULL, 0, dshow_getstate_worker, flt, 0, NULL);
    CHECK(th != NULL, "CreateThread dshow_getstate_worker (ReceiveConnection)");
    if (th) {
        DWORD w = WaitForSingleObject(th, 5000);
        DWORD ec = 99;
        if (w == WAIT_OBJECT_0) GetExitCodeThread(th, &ec);
        CHECK(w == WAIT_OBJECT_0 && ec == 0,
              "dshow_base cross-thread GetState after ReceiveConnection SEH unwind wait=%lu ec=%lu",
              (unsigned long)w, (unsigned long)ec);
        CloseHandle(th);
    }

    /* 2) Renderer::receive SEH unwind under BaseFilter::lock_ (clock_->GetTime faults in wait_until) */
    hr = IPin_ReceiveConnection(in_pin, &fp->iface, &mt);
    CHECK(hr == S_OK, "NullRenderer ReceiveConnection unarmed hr=%#lx", (unsigned long)hr);
    IMemInputPin *mip = NULL;
    hr = IPin_QueryInterface(in_pin, &IID_IMemInputPin, (void **)&mip);
    CHECK(hr == S_OK && mip, "NullRenderer QI IMemInputPin hr=%#lx", (unsigned long)hr);
    if (mip) {
        FaultClock *fc = (FaultClock *)calloc(1, sizeof(*fc));
        fc->iface.lpVtbl = &g_fclk_vtbl;
        fc->refs = 1;
        DummySample *ds = (DummySample *)calloc(1, sizeof(*ds));
        ds->iface.lpVtbl = &g_dsmp_vtbl;
        ds->refs = 1;

        CHECK(IBaseFilter_SetSyncSource(flt, &fc->iface) == S_OK, "NullRenderer SetSyncSource");
        CHECK(IBaseFilter_Run(flt, 0) >= 0, "NullRenderer Run");

        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        fc->arm_fault = 1;
        if (setjmp(g_seh_jmp) == 0) {
            IMemInputPin_Receive(mip, &ds->iface);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "dshow_base Renderer::receive SEH unwind caught=%ld", (long)g_seh_caught);

        HANDLE th2 = CreateThread(NULL, 0, dshow_getstate_worker, flt, 0, NULL);
        CHECK(th2 != NULL, "CreateThread dshow_getstate_worker (Renderer::receive)");
        if (th2) {
            DWORD w = WaitForSingleObject(th2, 5000);
            DWORD ec = 99;
            if (w == WAIT_OBJECT_0) GetExitCodeThread(th2, &ec);
            CHECK(w == WAIT_OBJECT_0 && ec == 0,
                  "dshow_base cross-thread GetState after Renderer::receive SEH unwind wait=%lu ec=%lu",
                  (unsigned long)w, (unsigned long)ec);
            CloseHandle(th2);
        }

        IBaseFilter_Stop(flt);
        IBaseFilter_SetSyncSource(flt, NULL);
        IMediaSample_Release(&ds->iface);
        IReferenceClock_Release(&fc->iface);
        IMemInputPin_Release(mip);
    }

    IPin_Disconnect(in_pin);
    IPin_Release(&fp->iface);
    IPin_Release(in_pin);
    IBaseFilter_Release(flt);
}

/* --- 4e. wmvcore: WmCore::lock SEH unwind on guest IStream fault --- */
typedef struct IWMSyncReader_t IWMSyncReader_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IWMSyncReader_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IWMSyncReader_t *);
    ULONG   (WINAPI *Release)(IWMSyncReader_t *);
    HRESULT (WINAPI *Open)(IWMSyncReader_t *, const WCHAR *);
    HRESULT (WINAPI *Close)(IWMSyncReader_t *);
    HRESULT (WINAPI *SetRange)(IWMSyncReader_t *, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *SetRangeByFrame)(IWMSyncReader_t *, WORD, ULONGLONG, LONGLONG);
    HRESULT (WINAPI *GetNextSample)(IWMSyncReader_t *, WORD, void **, ULONGLONG *, ULONGLONG *, DWORD *, DWORD *, WORD *);
    HRESULT (WINAPI *SetStreamsSelected)(IWMSyncReader_t *, WORD, WORD *, int *);
    HRESULT (WINAPI *GetStreamSelected)(IWMSyncReader_t *, WORD, int *);
    HRESULT (WINAPI *SetReadStreamSamples)(IWMSyncReader_t *, WORD, BOOL);
    HRESULT (WINAPI *GetReadStreamSamples)(IWMSyncReader_t *, WORD, BOOL *);
    HRESULT (WINAPI *GetOutputSetting)(IWMSyncReader_t *, DWORD, const WCHAR *, int *, BYTE *, WORD *);
    HRESULT (WINAPI *SetOutputSetting)(IWMSyncReader_t *, DWORD, const WCHAR *, int, const BYTE *, WORD);
    HRESULT (WINAPI *GetOutputCount)(IWMSyncReader_t *, DWORD *);
    HRESULT (WINAPI *GetOutputProps)(IWMSyncReader_t *, DWORD, void **);
    HRESULT (WINAPI *SetOutputProps)(IWMSyncReader_t *, DWORD, void *);
    HRESULT (WINAPI *GetOutputFormatCount)(IWMSyncReader_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputFormat)(IWMSyncReader_t *, DWORD, DWORD, void **);
    HRESULT (WINAPI *GetOutputNumberForStream)(IWMSyncReader_t *, WORD, DWORD *);
    HRESULT (WINAPI *GetStreamNumberForOutput)(IWMSyncReader_t *, DWORD, WORD *);
    HRESULT (WINAPI *GetMaxOutputSampleSize)(IWMSyncReader_t *, DWORD, DWORD *);
    HRESULT (WINAPI *GetMaxStreamSampleSize)(IWMSyncReader_t *, WORD, DWORD *);
    HRESULT (WINAPI *OpenStream)(IWMSyncReader_t *, IStream *);
} IWMSyncReaderVtbl_t;
struct IWMSyncReader_t { IWMSyncReaderVtbl_t *lpVtbl; };

typedef HRESULT (WINAPI *pfn_WMCreateSyncReader)(IUnknown *, DWORD, IWMSyncReader_t **);

typedef struct {
    IStream iface;
    LONG refs;
    IStream *inner;
    volatile LONG arm_read_seek;
} WmFaultStream;

static HRESULT WINAPI wmfs_qi(IStream *T, REFIID r, void **o)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        InterlockedIncrement(&((WmFaultStream *)T)->refs); *o = T; return S_OK;
    }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI wmfs_addref(IStream *T) { return InterlockedIncrement(&((WmFaultStream *)T)->refs); }
static ULONG WINAPI wmfs_release(IStream *T)
{
    WmFaultStream *s = (WmFaultStream *)T;
    LONG r = InterlockedDecrement(&s->refs);
    if (!r) { if (s->inner) IStream_Release(s->inner); free(s); }
    return (ULONG)r;
}
static HRESULT WINAPI wmfs_read(IStream *T, void *pv, ULONG cb, ULONG *rd)
{
    WmFaultStream *s = (WmFaultStream *)T;
    if (InterlockedCompareExchange(&s->arm_read_seek, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return IStream_Read(s->inner, pv, cb, rd);
}
static HRESULT WINAPI wmfs_write(IStream *T, const void *pv, ULONG cb, ULONG *wr) { return IStream_Write(((WmFaultStream *)T)->inner, pv, cb, wr); }
static HRESULT WINAPI wmfs_seek(IStream *T, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *np)
{
    WmFaultStream *s = (WmFaultStream *)T;
    if (InterlockedCompareExchange(&s->arm_read_seek, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return IStream_Seek(s->inner, m, o, np);
}
static HRESULT WINAPI wmfs_setsize(IStream *T, ULARGE_INTEGER n) { return IStream_SetSize(((WmFaultStream *)T)->inner, n); }
static HRESULT WINAPI wmfs_copyto(IStream *T, IStream *d, ULARGE_INTEGER cb, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { return IStream_CopyTo(((WmFaultStream *)T)->inner, d, cb, r, w); }
static HRESULT WINAPI wmfs_commit(IStream *T, DWORD f) { return IStream_Commit(((WmFaultStream *)T)->inner, f); }
static HRESULT WINAPI wmfs_revert(IStream *T) { return IStream_Revert(((WmFaultStream *)T)->inner); }
static HRESULT WINAPI wmfs_lock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return IStream_LockRegion(((WmFaultStream *)T)->inner, o, c, t); }
static HRESULT WINAPI wmfs_unlock(IStream *T, ULARGE_INTEGER o, ULARGE_INTEGER c, DWORD t) { return IStream_UnlockRegion(((WmFaultStream *)T)->inner, o, c, t); }
static HRESULT WINAPI wmfs_stat(IStream *T, STATSTG *st, DWORD f)
{
    WmFaultStream *s = (WmFaultStream *)T;
    if (InterlockedCompareExchange(&s->arm_read_seek, 0, 1) == 1)
        RaiseException(TEST_SEH_CODE, 0, 0, NULL);
    return IStream_Stat(s->inner, st, f);
}
static HRESULT WINAPI wmfs_clone(IStream *T, IStream **o) { return IStream_Clone(((WmFaultStream *)T)->inner, o); }

static IStreamVtbl g_wmfs_vtbl = {
    wmfs_qi, wmfs_addref, wmfs_release,
    wmfs_read, wmfs_write, wmfs_seek, wmfs_setsize, wmfs_copyto,
    wmfs_commit, wmfs_revert, wmfs_lock, wmfs_unlock, wmfs_stat, wmfs_clone
};

static DWORD WINAPI wmv_worker(void *arg)
{
    IWMSyncReader_t *r = (IWMSyncReader_t *)arg;
    DWORD cnt = 0;
    /* GetOutputCount acquires core_.lock regardless of open/closed state */
    r->lpVtbl->GetOutputCount(r, &cnt);
    return 0;
}

static void test_wmvcore_seh_unwind(void)
{
    HMODULE wmv = LoadLibraryW(L"wmvcore.dll");
    CHECK(wmv != NULL, "LoadLibrary wmvcore.dll");
    if (!wmv) return;
    pfn_WMCreateSyncReader pCreate = (pfn_WMCreateSyncReader)GetProcAddress(wmv, "WMCreateSyncReader");
    CHECK(pCreate != NULL, "wmvcore!WMCreateSyncReader export");
    if (!pCreate) return;

    /* Build a minimal 8 kHz 16-bit mono PCM WAV (>64 KiB so seeking passes FFmpeg's 32 KiB AVIO buffer) */
    const uint32_t data_sz = 4u << 20;   /* (128 KB were in the reader's buffer as a whole after the opening: no read was left to fault) */
    const uint32_t wav_sz = 44 + data_sz;
    BYTE *wav = (BYTE *)calloc(1, wav_sz);
    CHECK(wav != NULL, "calloc WAV");
    if (!wav) return;
    uint32_t riff_sz = wav_sz - 8;
    uint32_t fmt_sz = 16, sample_rate = 8000, byte_rate = 16000;
    uint16_t audio_fmt = 1, channels = 1, block_align = 2, bits = 16;
    memcpy(wav + 0, "RIFF", 4); memcpy(wav + 4, &riff_sz, 4); memcpy(wav + 8, "WAVE", 4);
    memcpy(wav + 12, "fmt ", 4); memcpy(wav + 16, &fmt_sz, 4);
    memcpy(wav + 20, &audio_fmt, 2); memcpy(wav + 22, &channels, 2);
    memcpy(wav + 24, &sample_rate, 4); memcpy(wav + 28, &byte_rate, 4);
    memcpy(wav + 32, &block_align, 2); memcpy(wav + 34, &bits, 2);
    memcpy(wav + 36, "data", 4); memcpy(wav + 40, &data_sz, 4);

    /* 1) OpenStream SEH unwind under WmCore::lock */
    IWMSyncReader_t *r1 = NULL;
    CHECK(pCreate(NULL, 0, &r1) == S_OK && r1, "WMCreateSyncReader (OpenStream)");
    if (r1) {
        IStream *ms = SHCreateMemStream(wav, wav_sz);
        WmFaultStream *fs = (WmFaultStream *)calloc(1, sizeof(*fs));
        fs->iface.lpVtbl = &g_wmfs_vtbl;
        fs->refs = 1;
        fs->inner = ms;

        g_seh_caught = 0;
        g_seh_tid = GetCurrentThreadId();
        fs->arm_read_seek = 1;
        if (setjmp(g_seh_jmp) == 0) {
            r1->lpVtbl->OpenStream(r1, &fs->iface);
        }
        g_seh_tid = 0;
        CHECK(g_seh_caught == 1, "wmvcore OpenStream SEH unwind caught=%ld", (long)g_seh_caught);

        HANDLE th = CreateThread(NULL, 0, wmv_worker, r1, 0, NULL);
        CHECK(th != NULL, "CreateThread wmv_worker (OpenStream)");
        if (th) {
            DWORD w = WaitForSingleObject(th, 5000);
            CHECK(w == WAIT_OBJECT_0, "wmvcore cross-thread GetOutputCount after OpenStream SEH unwind wait=%lu", (unsigned long)w);
            CloseHandle(th);
        }
        IStream_Release(&fs->iface);
        r1->lpVtbl->Release(r1);
    }

    /* 2) SetRange / GetNextSample SEH unwind under WmCore::lock after opening WAV stream */
    IWMSyncReader_t *r2 = NULL;
    CHECK(pCreate(NULL, 0, &r2) == S_OK && r2, "WMCreateSyncReader (SetRange)");
    if (r2) {
        IStream *ms = SHCreateMemStream(wav, wav_sz);
        WmFaultStream *fs = (WmFaultStream *)calloc(1, sizeof(*fs));
        fs->iface.lpVtbl = &g_wmfs_vtbl;
        fs->refs = 1;
        fs->inner = ms;

        HRESULT ohr = r2->lpVtbl->OpenStream(r2, &fs->iface);
        CHECK(ohr == S_OK, "wmvcore OpenStream(WAV) hr=%#lx", (unsigned long)ohr);
        if (ohr == S_OK) {
            g_seh_caught = 0;
            g_seh_tid = GetCurrentThreadId();
            fs->arm_read_seek = 1;
            if (setjmp(g_seh_jmp) == 0) {
                r2->lpVtbl->SetRange(r2, 2000000000ull /* 200 s: byte 3200000 */, 0);
                void *smp = NULL;
                ULONGLONG ts = 0, dur = 0;
                DWORD fl = 0, out = 0;
                WORD strm = 0;
                r2->lpVtbl->GetNextSample(r2, 0, &smp, &ts, &dur, &fl, &out, &strm);
                if (smp) ((IUnknown *)smp)->lpVtbl->Release((IUnknown *)smp);
            }
            g_seh_tid = 0;
            CHECK(g_seh_caught == 1, "wmvcore SetRange/GetNextSample SEH unwind caught=%ld", (long)g_seh_caught);

            HANDLE th = CreateThread(NULL, 0, wmv_worker, r2, 0, NULL);
            CHECK(th != NULL, "CreateThread wmv_worker (SetRange)");
            if (th) {
                DWORD w = WaitForSingleObject(th, 5000);
                CHECK(w == WAIT_OBJECT_0, "wmvcore cross-thread GetOutputCount after SetRange SEH unwind wait=%lu", (unsigned long)w);
                CloseHandle(th);
            }
            r2->lpVtbl->Close(r2);
        }
        IStream_Release(&fs->iface);
        r2->lpVtbl->Release(r2);
    }
    free(wav);
}

int main(void)
{
    g_spy_tls = TlsAlloc();
    CHECK(g_spy_tls != TLS_OUT_OF_INDEXES, "TlsAlloc");
    CHECK(CoInitializeEx(NULL, COINIT_MULTITHREADED) == S_OK, "CoInitializeEx");

    ShiftSpy spy = { { &g_sspy_vtbl }, 1 };
    HRESULT hr = CoRegisterMallocSpy(&spy.iface);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=%#lx", (unsigned long)hr);

    test_propvariant_spy();
    test_wic_metadata_spy();
    test_com_ole_rpc_shell_urlmon_dshow_spy();

    hr = CoRevokeMallocSpy();
    CHECK(hr == S_OK, "CoRevokeMallocSpy hr=%#lx (E_ACCESSDENIED means leaked spied allocs!)", (unsigned long)hr);

    PVOID vh = AddVectoredExceptionHandler(1, veh_handler);
    test_storage_seh_unwind();
    test_propset_seh_unwind();
    test_winmm_driver_seh_unwind();
    test_dshow_base_seh_unwind();
    test_wmvcore_seh_unwind();
    RemoveVectoredExceptionHandler(vh);

    CoUninitialize();
    TlsFree(g_spy_tls);

    if (g_fails == 0) {
        printf("TEST_HUNT5_COM_SPY OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_HUNT5_COM_SPY FAILED (%ld failures)\n", (long)g_fails);
    return 1;
}
