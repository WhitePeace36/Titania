/*
 * Wave 1424 regression test:
 *   1. Shifting/header-tagging IMallocSpy (+16 bytes, magic header check, exact alloc/free parity)
 *      across PropVariantCopy/Clear, WIC IWICMetadataQueryWriter/Reader (VT_VECTOR|VT_FILETIME,
 *      VT_VECTOR|VT_VARIANT, VT_LPWSTR, IEnumString), ProgIDFromCLSID, SHStrDupW,
 *      NdrOleAllocate/NdrOleFree, IStorage/IStream::Stat & IEnumSTATSTG, CreateFileMoniker &
 *      GetDisplayName & BindCtx::EnumObjectParam, IStream_ReadStr, FindMimeFromData &
 *      CopyBindInfo/ReleaseBindInfo, DirectShow IAMFilterData CreateFilterData/ParseFilterData &
 *      AsyncReader GetCurFile.
 *   2. SEH unwind out of guest callbacks under recursive mutexes (ole32_storage ILockBytes,
 *      ole32_propset IStream, winmm_driver DriverProc) verifying cross-thread lock acquisition
 *      completes without deadlocking.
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
