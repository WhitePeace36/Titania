#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        failures++; \
    } \
} while (0)

static const GUID kTestAttrKey1 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x01 } };
static const GUID kTestAttrKey2 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x02 } };
static const GUID kTestAttrKey3 = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x03 } };

/* ---- Custom guest IUnknown for H51-UNI-02 (mf_attr.h ComBoxNode/ComBoxPin) & mfplat.cpp ---- */
typedef struct GuestUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
    LONG total_addrefs;
    LONG total_releases;
    BOOL raise_on_qi;
} GuestUnk;

static HRESULT WINAPI gu_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    GuestUnk *self = (GuestUnk *)iface;
    if (self->raise_on_qi)
        RaiseException(0xE0001440u, 0, 0, NULL);
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        self->lpVtbl->AddRef(iface);
        *ppv = iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gu_addref(IUnknown *iface)
{
    GuestUnk *self = (GuestUnk *)iface;
    InterlockedIncrement(&self->total_addrefs);
    return (ULONG)InterlockedIncrement(&self->refs);
}
static ULONG WINAPI gu_release(IUnknown *iface)
{
    GuestUnk *self = (GuestUnk *)iface;
    InterlockedIncrement(&self->total_releases);
    return (ULONG)InterlockedDecrement(&self->refs);
}
static const IUnknownVtbl g_gu_vtbl = { gu_qi, gu_addref, gu_release };

/* Minimal IMFAttributes vtable (only methods needed by test) */
typedef struct IMFAttributes_T IMFAttributes_T;
typedef struct IMFAttributesVtbl_T {
    HRESULT (WINAPI *QueryInterface)(IMFAttributes_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFAttributes_T *);
    ULONG   (WINAPI *Release)(IMFAttributes_T *);
    HRESULT (WINAPI *GetItem)(IMFAttributes_T *, REFGUID, PROPVARIANT *);
    HRESULT (WINAPI *GetItemType)(IMFAttributes_T *, REFGUID, DWORD *);
    HRESULT (WINAPI *CompareItem)(IMFAttributes_T *, REFGUID, const PROPVARIANT *, BOOL *);
    HRESULT (WINAPI *Compare)(IMFAttributes_T *, IMFAttributes_T *, int, BOOL *);
    HRESULT (WINAPI *GetUINT32)(IMFAttributes_T *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetUINT64)(IMFAttributes_T *, REFGUID, UINT64 *);
    HRESULT (WINAPI *GetDouble)(IMFAttributes_T *, REFGUID, double *);
    HRESULT (WINAPI *GetGUID)(IMFAttributes_T *, REFGUID, GUID *);
    HRESULT (WINAPI *GetStringLength)(IMFAttributes_T *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetString)(IMFAttributes_T *, REFGUID, LPWSTR, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedString)(IMFAttributes_T *, REFGUID, LPWSTR *, UINT32 *);
    HRESULT (WINAPI *GetBlobSize)(IMFAttributes_T *, REFGUID, UINT32 *);
    HRESULT (WINAPI *GetBlob)(IMFAttributes_T *, REFGUID, BYTE *, UINT32, UINT32 *);
    HRESULT (WINAPI *GetAllocatedBlob)(IMFAttributes_T *, REFGUID, BYTE **, UINT32 *);
    HRESULT (WINAPI *GetUnknown)(IMFAttributes_T *, REFGUID, REFIID, void **);
    HRESULT (WINAPI *SetItem)(IMFAttributes_T *, REFGUID, const PROPVARIANT *);
    HRESULT (WINAPI *DeleteItem)(IMFAttributes_T *, REFGUID);
    HRESULT (WINAPI *DeleteAllItems)(IMFAttributes_T *);
    HRESULT (WINAPI *SetUINT32)(IMFAttributes_T *, REFGUID, UINT32);
    HRESULT (WINAPI *SetUINT64)(IMFAttributes_T *, REFGUID, UINT64);
    HRESULT (WINAPI *SetDouble)(IMFAttributes_T *, REFGUID, double);
    HRESULT (WINAPI *SetGUID)(IMFAttributes_T *, REFGUID, REFGUID);
    HRESULT (WINAPI *SetString)(IMFAttributes_T *, REFGUID, LPCWSTR);
    HRESULT (WINAPI *SetBlob)(IMFAttributes_T *, REFGUID, const BYTE *, UINT32);
    HRESULT (WINAPI *SetUnknown)(IMFAttributes_T *, REFGUID, IUnknown *);
    HRESULT (WINAPI *LockStore)(IMFAttributes_T *);
    HRESULT (WINAPI *UnlockStore)(IMFAttributes_T *);
    HRESULT (WINAPI *GetCount)(IMFAttributes_T *, UINT32 *);
    HRESULT (WINAPI *GetItemByIndex)(IMFAttributes_T *, UINT32, GUID *, PROPVARIANT *);
    HRESULT (WINAPI *CopyAllItems)(IMFAttributes_T *, IMFAttributes_T *);
} IMFAttributesVtbl_T;
struct IMFAttributes_T { const IMFAttributesVtbl_T *lpVtbl; };

/* Minimal IMFSample / IMFMediaBuffer / IMFCollection */
typedef struct IMFMediaBuffer_T IMFMediaBuffer_T;
typedef struct IMFMediaBufferVtbl_T {
    HRESULT (WINAPI *QueryInterface)(IMFMediaBuffer_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFMediaBuffer_T *);
    ULONG   (WINAPI *Release)(IMFMediaBuffer_T *);
    HRESULT (WINAPI *Lock)(IMFMediaBuffer_T *, BYTE **, DWORD *, DWORD *);
    HRESULT (WINAPI *Unlock)(IMFMediaBuffer_T *);
    HRESULT (WINAPI *GetCurrentLength)(IMFMediaBuffer_T *, DWORD *);
    HRESULT (WINAPI *SetCurrentLength)(IMFMediaBuffer_T *, DWORD);
    HRESULT (WINAPI *GetMaxLength)(IMFMediaBuffer_T *, DWORD *);
} IMFMediaBufferVtbl_T;
struct IMFMediaBuffer_T { const IMFMediaBufferVtbl_T *lpVtbl; };

typedef struct IMFSample_T IMFSample_T;
typedef struct IMFSampleVtbl_T {
    IMFAttributesVtbl_T base;
    HRESULT (WINAPI *GetSampleFlags)(IMFSample_T *, DWORD *);
    HRESULT (WINAPI *SetSampleFlags)(IMFSample_T *, DWORD);
    HRESULT (WINAPI *GetSampleTime)(IMFSample_T *, LONGLONG *);
    HRESULT (WINAPI *SetSampleTime)(IMFSample_T *, LONGLONG);
    HRESULT (WINAPI *GetSampleDuration)(IMFSample_T *, LONGLONG *);
    HRESULT (WINAPI *SetSampleDuration)(IMFSample_T *, LONGLONG);
    HRESULT (WINAPI *GetBufferCount)(IMFSample_T *, DWORD *);
    HRESULT (WINAPI *GetBufferByIndex)(IMFSample_T *, DWORD, IMFMediaBuffer_T **);
    HRESULT (WINAPI *ConvertToContiguousBuffer)(IMFSample_T *, IMFMediaBuffer_T **);
    HRESULT (WINAPI *AddBuffer)(IMFSample_T *, IMFMediaBuffer_T *);
    HRESULT (WINAPI *RemoveBufferByIndex)(IMFSample_T *, DWORD);
    HRESULT (WINAPI *RemoveAllBuffers)(IMFSample_T *);
    HRESULT (WINAPI *GetTotalLength)(IMFSample_T *, DWORD *);
    HRESULT (WINAPI *CopyToBuffer)(IMFSample_T *, IMFMediaBuffer_T *);
} IMFSampleVtbl_T;
struct IMFSample_T { const IMFSampleVtbl_T *lpVtbl; };

typedef struct IMFCollection_T IMFCollection_T;
typedef struct IMFCollectionVtbl_T {
    HRESULT (WINAPI *QueryInterface)(IMFCollection_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFCollection_T *);
    ULONG   (WINAPI *Release)(IMFCollection_T *);
    HRESULT (WINAPI *GetElementCount)(IMFCollection_T *, DWORD *);
    HRESULT (WINAPI *GetElement)(IMFCollection_T *, DWORD, IUnknown **);
    HRESULT (WINAPI *AddElement)(IMFCollection_T *, IUnknown *);
    HRESULT (WINAPI *RemoveElement)(IMFCollection_T *, DWORD, IUnknown **);
    HRESULT (WINAPI *InsertElementAt)(IMFCollection_T *, DWORD, IUnknown *);
    HRESULT (WINAPI *RemoveAllElements)(IMFCollection_T *);
} IMFCollectionVtbl_T;
struct IMFCollection_T { const IMFCollectionVtbl_T *lpVtbl; };

/* 1. H51-UNI-02: mf_attr.h UnkBox -> tt::ComBoxNode / tt::ComBoxPin + mfplat.cpp callers */
static void test_mf_attr_combox(void)
{
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    CHECK(mfp != NULL, "LoadLibraryW(mfplat.dll) failed");
    if (!mfp) return;

    typedef HRESULT (WINAPI *pfn_CreateAttrs)(IMFAttributes_T **, UINT32);
    typedef HRESULT (WINAPI *pfn_CreateSample)(IMFSample_T **);
    typedef HRESULT (WINAPI *pfn_CreateBuf)(DWORD, IMFMediaBuffer_T **);
    typedef HRESULT (WINAPI *pfn_CreateColl)(IMFCollection_T **);
    pfn_CreateAttrs fnAttrs = (pfn_CreateAttrs)GetProcAddress(mfp, "MFCreateAttributes");
    pfn_CreateSample fnSample = (pfn_CreateSample)GetProcAddress(mfp, "MFCreateSample");
    pfn_CreateBuf fnBuf = (pfn_CreateBuf)GetProcAddress(mfp, "MFCreateMemoryBuffer");
    pfn_CreateColl fnColl = (pfn_CreateColl)GetProcAddress(mfp, "MFCreateCollection");
    CHECK(fnAttrs && fnSample && fnBuf && fnColl, "mfplat core exports missing");
    if (!fnAttrs || !fnSample || !fnBuf || !fnColl) { FreeLibrary(mfp); return; }

    IMFAttributes_T *attrs = NULL;
    HRESULT hr = fnAttrs(&attrs, 4);
    CHECK(SUCCEEDED(hr) && attrs, "MFCreateAttributes failed: 0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && attrs) {
        GuestUnk u = { &g_gu_vtbl, 1, 0, 0, FALSE };
        hr = attrs->lpVtbl->SetUnknown(attrs, &kTestAttrKey1, (IUnknown *)&u);
        CHECK(SUCCEEDED(hr) && u.refs == 2, "SetUnknown failed: hr=0x%08lx refs=%ld", (unsigned long)hr, u.refs);

        /* GetUnknown round-trip */
        IUnknown *got = NULL;
        hr = attrs->lpVtbl->GetUnknown(attrs, &kTestAttrKey1, &IID_IUnknown, (void **)&got);
        CHECK(SUCCEEDED(hr) && got == (IUnknown *)&u && u.refs == 3,
              "GetUnknown failed: hr=0x%08lx refs=%ld", (unsigned long)hr, u.refs);
        if (got) got->lpVtbl->Release(got);

        /* GetItem & GetItemByIndex with VT_UNKNOWN */
        PROPVARIANT pv;
        memset(&pv, 0, sizeof(pv));
        hr = attrs->lpVtbl->GetItem(attrs, &kTestAttrKey1, &pv);
        CHECK(SUCCEEDED(hr) && pv.vt == VT_UNKNOWN && pv.punkVal == (IUnknown *)&u && u.refs == 3,
              "GetItem(VT_UNKNOWN) failed: hr=0x%08lx vt=%u refs=%ld", (unsigned long)hr, pv.vt, u.refs);
        PropVariantClear(&pv);
        CHECK(u.refs == 2, "PropVariantClear did not release VT_UNKNOWN: refs=%ld", u.refs);

        GUID gk = {0};
        memset(&pv, 0, sizeof(pv));
        hr = attrs->lpVtbl->GetItemByIndex(attrs, 0, &gk, &pv);
        CHECK(SUCCEEDED(hr) && IsEqualGUID(&gk, &kTestAttrKey1) && pv.vt == VT_UNKNOWN && pv.punkVal == (IUnknown *)&u,
              "GetItemByIndex(VT_UNKNOWN) failed: hr=0x%08lx", (unsigned long)hr);
        PropVariantClear(&pv);

        /* DeleteItem & Release must balance guest refcount to 1 */
        hr = attrs->lpVtbl->DeleteItem(attrs, &kTestAttrKey1);
        CHECK(SUCCEEDED(hr) && u.refs == 1, "DeleteItem refcount mismatch: refs=%ld", u.refs);
        attrs->lpVtbl->Release(attrs);
    }

    /* Sample + Collection exercise mfplat.cpp UnkBox::ptr paths */
    IMFSample_T *samp = NULL;
    IMFMediaBuffer_T *b1 = NULL, *b2 = NULL;
    if (SUCCEEDED(fnSample(&samp)) && SUCCEEDED(fnBuf(16, &b1)) && SUCCEEDED(fnBuf(16, &b2))) {
        BYTE *p1 = NULL, *p2 = NULL;
        if (SUCCEEDED(b1->lpVtbl->Lock(b1, &p1, NULL, NULL))) { memcpy(p1, "ABCD", 4); b1->lpVtbl->Unlock(b1); b1->lpVtbl->SetCurrentLength(b1, 4); }
        if (SUCCEEDED(b2->lpVtbl->Lock(b2, &p2, NULL, NULL))) { memcpy(p2, "EFGH", 4); b2->lpVtbl->Unlock(b2); b2->lpVtbl->SetCurrentLength(b2, 4); }
        CHECK(SUCCEEDED(samp->lpVtbl->AddBuffer(samp, b1)) && SUCCEEDED(samp->lpVtbl->AddBuffer(samp, b2)), "AddBuffer failed");
        DWORD tot = 0;
        CHECK(SUCCEEDED(samp->lpVtbl->GetTotalLength(samp, &tot)) && tot == 8, "GetTotalLength=%lu", (unsigned long)tot);
        IMFMediaBuffer_T *contig = NULL;
        hr = samp->lpVtbl->ConvertToContiguousBuffer(samp, &contig);
        CHECK(SUCCEEDED(hr) && contig, "ConvertToContiguousBuffer failed: 0x%08lx", (unsigned long)hr);
        if (contig) {
            BYTE *pc = NULL; DWORD clen = 0;
            if (SUCCEEDED(contig->lpVtbl->Lock(contig, &pc, NULL, &clen))) {
                CHECK(clen == 8 && memcmp(pc, "ABCDEFGH", 8) == 0, "Contiguous payload mismatch");
                contig->lpVtbl->Unlock(contig);
            }
            contig->lpVtbl->Release(contig);
        }
        b1->lpVtbl->Release(b1);
        b2->lpVtbl->Release(b2);
        samp->lpVtbl->base.Release((IMFAttributes_T *)samp);
    }

    IMFCollection_T *coll = NULL;
    if (SUCCEEDED(fnColl(&coll)) && coll) {
        GuestUnk u2 = { &g_gu_vtbl, 1, 0, 0, FALSE };
        CHECK(SUCCEEDED(coll->lpVtbl->AddElement(coll, (IUnknown *)&u2)) && u2.refs == 2, "AddElement failed");
        IUnknown *out_e = NULL;
        CHECK(SUCCEEDED(coll->lpVtbl->GetElement(coll, 0, &out_e)) && out_e == (IUnknown *)&u2 && u2.refs == 3, "GetElement failed");
        if (out_e) out_e->lpVtbl->Release(out_e);
        IUnknown *rem_e = NULL;
        CHECK(SUCCEEDED(coll->lpVtbl->RemoveElement(coll, 0, &rem_e)) && rem_e == (IUnknown *)&u2 && u2.refs == 2, "RemoveElement failed");
        if (rem_e) rem_e->lpVtbl->Release(rem_e);
        CHECK(u2.refs == 1, "Collection refcount leak: %ld", u2.refs);
        coll->lpVtbl->Release(coll);
    }

    FreeLibrary(mfp);
}

/* ---- Guest IMFAttributes for MFCreatePropertiesFromMediaType (<2 GiB staging check!) ---- */
typedef struct GuestAttrs {
    const IMFAttributesVtbl_T *lpVtbl;
    LONG refs;
    BOOL saw_high_ptr;
} GuestAttrs;

static HRESULT WINAPI ga_qi(IMFAttributes_T *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown)) { i->lpVtbl->AddRef(i); *p = i; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI ga_addref(IMFAttributes_T *i) { return (ULONG)InterlockedIncrement(&((GuestAttrs *)i)->refs); }
static ULONG WINAPI ga_release(IMFAttributes_T *i) { return (ULONG)InterlockedDecrement(&((GuestAttrs *)i)->refs); }
static HRESULT WINAPI ga_stub(IMFAttributes_T *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI ga_get_count(IMFAttributes_T *i, UINT32 *cnt)
{
    GuestAttrs *self = (GuestAttrs *)i;
#ifndef _WIN64
    if ((uintptr_t)cnt >= 0x80000000u) self->saw_high_ptr = TRUE;
#endif
    *cnt = 2;
    return S_OK;
}
static HRESULT WINAPI ga_get_by_idx(IMFAttributes_T *i, UINT32 idx, GUID *key, PROPVARIANT *pv)
{
    GuestAttrs *self = (GuestAttrs *)i;
#ifndef _WIN64
    if ((uintptr_t)key >= 0x80000000u || (uintptr_t)pv >= 0x80000000u) self->saw_high_ptr = TRUE;
#endif
    memset(pv, 0, sizeof(*pv));
    if (idx == 0) {
        *key = kTestAttrKey2;
        pv->vt = VT_UI4;
        pv->ulVal = 0x12345678u;
        return S_OK;
    }
    if (idx == 1) {
        *key = kTestAttrKey3;
        pv->vt = VT_LPWSTR;
        WCHAR *s = (WCHAR *)CoTaskMemAlloc(12);
        if (!s) return E_OUTOFMEMORY;
        memcpy(s, L"hello", 12);
        pv->pwszVal = s;
        return S_OK;
    }
    return E_INVALIDARG;
}

typedef struct IPropertyStore_T IPropertyStore_T;
typedef struct PROPERTYKEY_T { GUID fmtid; DWORD pid; } PROPERTYKEY_T;
typedef struct IPropertyStoreVtbl_T {
    HRESULT (WINAPI *QueryInterface)(IPropertyStore_T *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPropertyStore_T *);
    ULONG   (WINAPI *Release)(IPropertyStore_T *);
    HRESULT (WINAPI *GetCount)(IPropertyStore_T *, DWORD *);
    HRESULT (WINAPI *GetAt)(IPropertyStore_T *, DWORD, PROPERTYKEY_T *);
    HRESULT (WINAPI *GetValue)(IPropertyStore_T *, const PROPERTYKEY_T *, PROPVARIANT *);
    HRESULT (WINAPI *SetValue)(IPropertyStore_T *, const PROPERTYKEY_T *, const PROPVARIANT *);
    HRESULT (WINAPI *Commit)(IPropertyStore_T *);
} IPropertyStoreVtbl_T;
struct IPropertyStore_T { const IPropertyStoreVtbl_T *lpVtbl; };

static const GUID IID_IPropertyStore_T = { 0x886d8eeb, 0x8cf2, 0x4446, { 0x8d, 0x02, 0xcd, 0xba, 0x1d, 0xbd, 0xcf, 0x99 } };

/* 2. #3703 + H51-UNI-09: mf_ext.cpp (MFCreatePropertiesFromMediaType staging + long config/cred strings) */
static void test_mf_ext_fixes(void)
{
    HMODULE mfp = LoadLibraryW(L"mfplat.dll");
    HMODULE mf = LoadLibraryW(L"mf.dll");
    CHECK(mfp != NULL && mf != NULL, "LoadLibrary(mfplat/mf) failed");
    if (!mfp || !mf) { if (mfp) FreeLibrary(mfp); if (mf) FreeLibrary(mf); return; }

    typedef HRESULT (WINAPI *pfn_PropsFromMT)(void *, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_GetCfgStore)(LPCWSTR, LPCWSTR, DWORD, void **);
    typedef HRESULT (WINAPI *pfn_CreateCredCache)(void **);
    pfn_PropsFromMT fnProps = (pfn_PropsFromMT)GetProcAddress(mfp, "MFCreatePropertiesFromMediaType");
    pfn_GetCfgStore fnCfg = (pfn_GetCfgStore)GetProcAddress(mfp, "MFGetConfigurationStore");
    pfn_CreateCredCache fnCred = (pfn_CreateCredCache)GetProcAddress(mf, "MFCreateCredentialCache");
    CHECK(fnProps && fnCfg && fnCred, "mf_ext exports missing");

    if (fnProps) {
        IMFAttributesVtbl_T vtbl;
        void **slots = (void **)&vtbl;
        for (size_t i = 0; i < sizeof(vtbl) / sizeof(void *); i++) slots[i] = (void *)ga_stub;
        vtbl.QueryInterface = ga_qi;
        vtbl.AddRef = ga_addref;
        vtbl.Release = ga_release;
        vtbl.GetCount = ga_get_count;
        vtbl.GetItemByIndex = ga_get_by_idx;

        GuestAttrs ga = { &vtbl, 1, FALSE };
        IPropertyStore_T *ps = NULL;
        HRESULT hr = fnProps(&ga, &IID_IPropertyStore_T, (void **)&ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "MFCreatePropertiesFromMediaType failed: 0x%08lx", (unsigned long)hr);
        CHECK(!ga.saw_high_ptr, "MFCreatePropertiesFromMediaType passed >=2GiB pointer to guest IMFAttributes!");
        if (SUCCEEDED(hr) && ps) {
            DWORD cnt = 0;
            CHECK(SUCCEEDED(ps->lpVtbl->GetCount(ps, &cnt)) && cnt == 2, "PropertyStore GetCount=%lu", (unsigned long)cnt);
            PROPERTYKEY_T pk = { kTestAttrKey2, 0 };
            PROPVARIANT pv; memset(&pv, 0, sizeof(pv));
            CHECK(SUCCEEDED(ps->lpVtbl->GetValue(ps, &pk, &pv)) && pv.vt == VT_UI4 && pv.ulVal == 0x12345678u,
                  "PropertyStore VT_UI4 mismatch");
            PropVariantClear(&pv);
            ps->lpVtbl->Release(ps);
        }
    }

    /* H51-UNI-09: subkey > 1024 WCHARs accepted by MFGetConfigurationStore */
    if (fnCfg) {
        WCHAR *long_sub = (WCHAR *)malloc(1600 * sizeof(WCHAR));
        CHECK(long_sub != NULL, "malloc long_sub failed");
        if (long_sub) {
            for (int i = 0; i < 1500; i++) long_sub[i] = L'a';
            long_sub[1500] = 0;
            IUnknown *st = NULL;
            HRESULT hr = fnCfg(long_sub, L"Val", 0, (void **)&st);
            CHECK(SUCCEEDED(hr) && st != NULL, "MFGetConfigurationStore(>1024 subkey) failed: 0x%08lx", (unsigned long)hr);
            if (st) st->lpVtbl->Release(st);
            free(long_sub);
        }
    }

    /* H51-UNI-09: URL > 8192 WCHARs accepted by CredentialCache::GetCredential */
    if (fnCred) {
        typedef struct IMFNetCredCacheVtbl_T {
            HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetCredential)(void *, LPCWSTR, LPCWSTR, DWORD, IUnknown **, DWORD *);
        } IMFNetCredCacheVtbl_T;
        typedef struct IMFNetCredCache_T { const IMFNetCredCacheVtbl_T *lpVtbl; } IMFNetCredCache_T;

        IMFNetCredCache_T *cc = NULL;
        HRESULT hr = fnCred((void **)&cc);
        CHECK(SUCCEEDED(hr) && cc != NULL, "MFCreateCredentialCache failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && cc) {
            WCHAR *url1 = (WCHAR *)malloc(9100 * sizeof(WCHAR));
            WCHAR *url2 = (WCHAR *)malloc(9100 * sizeof(WCHAR));
            if (url1 && url2) {
                for (int i = 0; i < 9000; i++) { url1[i] = L'A'; url2[i] = L'a'; }
                url1[9000] = 0; url2[9000] = 0;
                IUnknown *c1 = NULL, *c2 = NULL;
                DWORD req1 = 0, req2 = 0;
                hr = cc->lpVtbl->GetCredential(cc, url1, L"Realm", 0, &c1, &req1);
                CHECK(SUCCEEDED(hr) && c1 != NULL, "GetCredential(>8192 url) failed: 0x%08lx", (unsigned long)hr);
                HRESULT hr2 = cc->lpVtbl->GetCredential(cc, url2, L"realm", 0, &c2, &req2);
                CHECK(SUCCEEDED(hr2) && c2 == c1, "GetCredential(>8192 case-insensitive) mismatch");
                if (c1) c1->lpVtbl->Release(c1);
                if (c2) c2->lpVtbl->Release(c2);
            }
            free(url1);
            free(url2);
            cc->lpVtbl->Release(cc);
        }
    }

    FreeLibrary(mf);
    FreeLibrary(mfp);
}

/* 3. #3703 windows_storage.cpp: RandomAccessStreamReference::CreateFromStream destroy() */
typedef struct GuestRas {
    const void *const *lpVtbl;
    LONG refs;
    LONG releases;
} GuestRas;
static const GUID IID_IRandomAccessStream_T = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c, 0x49, 0x00, 0x1e, 0x4f, 0xc6, 0x86, 0xda } };
static HRESULT WINAPI gras_qi(void *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRandomAccessStream_T)) {
        InterlockedIncrement(&((GuestRas *)i)->refs);
        *p = i;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI gras_addref(void *i) { return (ULONG)InterlockedIncrement(&((GuestRas *)i)->refs); }
static ULONG WINAPI gras_release(void *i)
{
    GuestRas *self = (GuestRas *)i;
    InterlockedIncrement(&self->releases);
    return (ULONG)InterlockedDecrement(&self->refs);
}
static HRESULT WINAPI gras_stub(void *i) { (void)i; return E_NOTIMPL; }

static void test_windows_storage_destroy(void)
{
    HMODULE cb = LoadLibraryW(L"combase.dll");
    if (!cb) return;
    typedef HRESULT (WINAPI *pfn_WinCreateStr)(LPCWSTR, UINT32, void **);
    typedef HRESULT (WINAPI *pfn_WinDelStr)(void *);
    typedef HRESULT (WINAPI *pfn_RoGetFactory)(void *, REFIID, void **);
    pfn_WinCreateStr fnWcs = (pfn_WinCreateStr)GetProcAddress(cb, "WindowsCreateString");
    pfn_WinDelStr fnWds = (pfn_WinDelStr)GetProcAddress(cb, "WindowsDeleteString");
    pfn_RoGetFactory fnFac = (pfn_RoGetFactory)GetProcAddress(cb, "RoGetActivationFactory");
    if (!fnWcs || !fnWds || !fnFac) { FreeLibrary(cb); return; }

    /* IID_IRandomAccessStreamReferenceStatics = {857309dc-3fbf-4e7d-986f-ef3b1a07a964} */
    static const GUID IID_RasRefStatics = { 0x857309dc, 0x3fbf, 0x4e7d, { 0x98, 0x6f, 0xef, 0x3b, 0x1a, 0x07, 0xa9, 0x64 } };
    const WCHAR *cls = L"Windows.Storage.Streams.RandomAccessStreamReference";
    void *hs = NULL;
    if (SUCCEEDED(fnWcs(cls, (UINT32)wcslen(cls), &hs)) && hs) {
        typedef struct IRasRefStaticsVtbl_T {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG   (WINAPI *AddRef)(void *);
            ULONG   (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetClassName)(void *, void **);
            HRESULT (WINAPI *GetTrustLevel)(void *, int *);
            HRESULT (WINAPI *CreateFromFile)(void *, void *, IUnknown **);
            HRESULT (WINAPI *CreateFromUri)(void *, void *, IUnknown **);
            HRESULT (WINAPI *CreateFromStream)(void *, void *, IUnknown **);
        } IRasRefStaticsVtbl_T;
        typedef struct IRasRefStatics_T { const IRasRefStaticsVtbl_T *lpVtbl; } IRasRefStatics_T;

        IRasRefStatics_T *stat = NULL;
        HRESULT hr = fnFac(hs, &IID_RasRefStatics, (void **)&stat);
        CHECK(SUCCEEDED(hr) && stat != NULL, "RoGetActivationFactory(RasRefStatics) failed: 0x%08lx", (unsigned long)hr);
        if (SUCCEEDED(hr) && stat) {
            const void *ras_vtbl[16];
            for (int k = 0; k < 16; k++) ras_vtbl[k] = (const void *)gras_stub;
            ras_vtbl[0] = (const void *)gras_qi;
            ras_vtbl[1] = (const void *)gras_addref;
            ras_vtbl[2] = (const void *)gras_release;
            GuestRas gr = { ras_vtbl, 1, 0 };

            IUnknown *refobj = NULL;
            hr = stat->lpVtbl->CreateFromStream(stat, &gr, &refobj);
            CHECK(SUCCEEDED(hr) && refobj != NULL && gr.refs == 2,
                  "CreateFromStream failed: hr=0x%08lx refs=%ld", (unsigned long)hr, gr.refs);
            if (refobj) {
                refobj->lpVtbl->Release(refobj);
                CHECK(gr.refs == 1 && gr.releases >= 1,
                      "RandomAccessStreamRefObj::destroy did not release guest stream: refs=%ld", gr.refs);
            }
            stat->lpVtbl->Release(stat);
        }
        fnWds(hs);
    }
    FreeLibrary(cb);
}

/* 4. H51-UNI-07: p4_tail_w4.cpp MimeOleConvertEnrichedToHTML (xml_esc.h) + mlang.cpp + shlwapi_ext.cpp (tt_alloc_bstr) */
static void test_xml_and_bstr(void)
{
    /* MimeOleConvertEnrichedToHTML */
    HMODULE ic = LoadLibraryW(L"inetcomm.dll");
    CHECK(ic != NULL, "LoadLibraryW(inetcomm.dll) failed");
    if (ic) {
        typedef HRESULT (WINAPI *pfn_Enriched)(UINT, IStream *, IStream *);
        pfn_Enriched fnEnr = (pfn_Enriched)GetProcAddress(ic, "MimeOleConvertEnrichedToHTML");
        CHECK(fnEnr != NULL, "MimeOleConvertEnrichedToHTML missing");
        if (fnEnr) {
            IStream *in_s = NULL, *out_s = NULL;
            if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &in_s)) &&
                SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &out_s))) {
                const char *src = "<bold>a & b << c > d</bold>\r\n<italic>hi</italic>";
                const char *exp = "<html><body><b>a &amp; b &lt; c &gt; d</b><br><i>hi</i></body></html>";
                ULONG wr = 0;
                in_s->lpVtbl->Write(in_s, src, (ULONG)strlen(src), &wr);
                LARGE_INTEGER z = {{0, 0}};
                in_s->lpVtbl->Seek(in_s, z, STREAM_SEEK_SET, NULL);

                HRESULT hr = fnEnr(65001, in_s, out_s);
                CHECK(SUCCEEDED(hr), "MimeOleConvertEnrichedToHTML failed: 0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr)) {
                    out_s->lpVtbl->Seek(out_s, z, STREAM_SEEK_SET, NULL);
                    char got[256] = {0};
                    ULONG rd = 0;
                    out_s->lpVtbl->Read(out_s, got, sizeof(got) - 1, &rd);
                    got[rd] = 0;
                    CHECK(strcmp(got, exp) == 0, "EnrichedToHTML mismatch: got='%s' exp='%s'", got, exp);
                }
            }
            if (in_s) in_s->lpVtbl->Release(in_s);
            if (out_s) out_s->lpVtbl->Release(out_s);
        }
        FreeLibrary(ic);
    }

    /* mlang IMultiLanguage::GetRfc1766FromLcid -> tt_alloc_bstr */
    static const GUID CLSID_CMultiLanguage_T = { 0x275c23e2, 0x3747, 0x11d0, { 0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46 } };
    static const GUID IID_IMultiLanguage_T   = { 0x275c23e1, 0x3747, 0x11d0, { 0x9f, 0xea, 0x00, 0xaa, 0x00, 0x3f, 0x86, 0x46 } };
    typedef struct IMultiLangVtbl_T {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        void *s[10];
        HRESULT (WINAPI *GetRfc1766FromLcid)(void *, DWORD, BSTR *);
    } IMultiLangVtbl_T;
    typedef struct IMultiLang_T { const IMultiLangVtbl_T *lpVtbl; } IMultiLang_T;
    IMultiLang_T *ml = NULL;
    if (SUCCEEDED(CoCreateInstance(&CLSID_CMultiLanguage_T, NULL, CLSCTX_INPROC_SERVER, &IID_IMultiLanguage_T, (void **)&ml)) && ml) {
        BSTR rfc = NULL;
        HRESULT hr = ml->lpVtbl->GetRfc1766FromLcid(ml, 0x0409, &rfc);
        CHECK(SUCCEEDED(hr) && rfc != NULL && SysStringLen(rfc) > 0,
              "GetRfc1766FromLcid failed: 0x%08lx", (unsigned long)hr);
        if (rfc) SysFreeString(rfc);
        ml->lpVtbl->Release(ml);
    }

    /* shlwapi_ext SHCreatePropertyBagOnRegKey REG_EXPAND_SZ -> tt_alloc_bstr */
    HMODULE shl = LoadLibraryW(L"shlwapi.dll");
    if (shl) {
        typedef HRESULT (WINAPI *pfn_CreatePBReg)(HKEY, LPCWSTR, DWORD, REFIID, void **);
        pfn_CreatePBReg fnPb = (pfn_CreatePBReg)GetProcAddress(shl, "SHCreatePropertyBagOnRegKey");
        if (!fnPb) fnPb = (pfn_CreatePBReg)GetProcAddress(shl, (LPCSTR)(ULONG_PTR)471);
        if (fnPb) {
            const WCHAR *sub = L"Software\\TitaniaTestH51P0MfAttr";
            HKEY hk = NULL;
            if (RegCreateKeyExW(HKEY_CURRENT_USER, sub, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL) == ERROR_SUCCESS) {
                const WCHAR *val = L"pre_%TITANIA_H51_ENV%_post";
                SetEnvironmentVariableW(L"TITANIA_H51_ENV", L"EXPANDED");
                RegSetValueExW(hk, L"ExpVal", 0, REG_EXPAND_SZ, (const BYTE *)val, (DWORD)((wcslen(val) + 1) * sizeof(WCHAR)));
                RegCloseKey(hk);

                static const GUID IID_IPropBag_T = { 0x55272a00, 0x42cb, 0x11ce, { 0x81, 0x35, 0x00, 0xaa, 0x00, 0x4b, 0xb8, 0x51 } };
                typedef struct IPropBagVtbl_T {
                    HRESULT (WINAPI *QI)(void *, REFIID, void **);
                    ULONG   (WINAPI *AddRef)(void *);
                    ULONG   (WINAPI *Release)(void *);
                    HRESULT (WINAPI *Read)(void *, LPCWSTR, VARIANT *, void *);
                } IPropBagVtbl_T;
                typedef struct IPropBag_T { const IPropBagVtbl_T *lpVtbl; } IPropBag_T;

                IPropBag_T *pb = NULL;
                HRESULT hr = fnPb(HKEY_CURRENT_USER, sub, 0, &IID_IPropBag_T, (void **)&pb);
                CHECK(SUCCEEDED(hr) && pb != NULL, "SHCreatePropertyBagOnRegKey failed: 0x%08lx", (unsigned long)hr);
                if (SUCCEEDED(hr) && pb) {
                    VARIANT v; VariantInit(&v);
                    hr = pb->lpVtbl->Read(pb, L"ExpVal", &v, NULL);
                    CHECK(SUCCEEDED(hr) && v.vt == VT_BSTR && v.bstrVal && wcscmp(v.bstrVal, L"pre_EXPANDED_post") == 0,
                          "IPropertyBag::Read(REG_EXPAND_SZ) failed: 0x%08lx", (unsigned long)hr);
                    VariantClear(&v);
                    pb->lpVtbl->Release(pb);
                }
                RegDeleteKeyW(HKEY_CURRENT_USER, sub);
            }
        }
        FreeLibrary(shl);
    }
}

/* 5. H50-UNI-04: msxml_http.cpp guest IStream staging (<2 GiB on i386!) */
typedef struct GuestHttpStream {
    const IStreamVtbl *lpVtbl;
    LONG refs;
    BOOL seekable;
    BOOL saw_high_ptr;
    BOOL called_seek;
    BOOL called_read;
    ULONG pos;
    const char *data;
    ULONG len;
} GuestHttpStream;

static HRESULT WINAPI ghs_qi(IStream *i, REFIID r, void **p)
{
    if (!p) return E_POINTER;
    *p = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) || IsEqualIID(r, &IID_IStream)) {
        i->lpVtbl->AddRef(i); *p = i; return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ghs_addref(IStream *i) { return (ULONG)InterlockedIncrement(&((GuestHttpStream *)i)->refs); }
static ULONG WINAPI ghs_release(IStream *i) { return (ULONG)InterlockedDecrement(&((GuestHttpStream *)i)->refs); }
static HRESULT WINAPI ghs_read(IStream *i, void *pv, ULONG cb, ULONG *pcbRead)
{
    GuestHttpStream *self = (GuestHttpStream *)i;
    self->called_read = TRUE;
#ifndef _WIN64
    if ((uintptr_t)pv >= 0x80000000u || (pcbRead && (uintptr_t)pcbRead >= 0x80000000u))
        self->saw_high_ptr = TRUE;
#endif
    ULONG rem = self->pos < self->len ? self->len - self->pos : 0;
    ULONG n = cb < rem ? cb : rem;
    if (n) memcpy(pv, self->data + self->pos, n);
    self->pos += n;
    if (pcbRead) *pcbRead = n;
    return n < cb ? S_FALSE : S_OK;
}
static HRESULT WINAPI ghs_write(IStream *i, const void *p, ULONG c, ULONG *w) { (void)i; (void)p; (void)c; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ghs_seek(IStream *i, LARGE_INTEGER move, DWORD origin, ULARGE_INTEGER *newpos)
{
    GuestHttpStream *self = (GuestHttpStream *)i;
    self->called_seek = TRUE;
#ifndef _WIN64
    if (newpos && (uintptr_t)newpos >= 0x80000000u) self->saw_high_ptr = TRUE;
#endif
    if (!self->seekable) return E_NOTIMPL;
    int64_t base = (origin == STREAM_SEEK_SET) ? 0 : (origin == STREAM_SEEK_CUR ? (int64_t)self->pos : (int64_t)self->len);
    int64_t np = base + move.QuadPart;
    if (np < 0) return STG_E_INVALIDFUNCTION;
    self->pos = (ULONG)np;
    if (newpos) newpos->QuadPart = (ULONGLONG)np;
    return S_OK;
}
static HRESULT WINAPI ghs_setsize(IStream *i, ULARGE_INTEGER s) { (void)i; (void)s; return E_NOTIMPL; }
static HRESULT WINAPI ghs_copyto(IStream *i, IStream *t, ULARGE_INTEGER c, ULARGE_INTEGER *r, ULARGE_INTEGER *w) { (void)i; (void)t; (void)c; (void)r; (void)w; return E_NOTIMPL; }
static HRESULT WINAPI ghs_commit(IStream *i, DWORD f) { (void)i; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ghs_revert(IStream *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI ghs_lock(IStream *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)i; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ghs_unlock(IStream *i, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)i; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ghs_stat(IStream *i, STATSTG *s, DWORD f) { (void)i; (void)s; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI ghs_clone(IStream *i, IStream **o) { (void)i; (void)o; return E_NOTIMPL; }
static const IStreamVtbl g_ghs_vtbl = {
    ghs_qi, ghs_addref, ghs_release, ghs_read, ghs_write, ghs_seek,
    ghs_setsize, ghs_copyto, ghs_commit, ghs_revert, ghs_lock, ghs_unlock, ghs_stat, ghs_clone
};

static void test_msxml_http_istream(void)
{
    static const GUID CLSID_XMLHTTP60_T = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
    static const GUID IID_IXMLHTTPReq_T = { 0xed8c108d, 0x4349, 0x11d2, { 0x91, 0xa4, 0x00, 0xc0, 0x4f, 0x79, 0x69, 0xe8 } };
    typedef struct IXmlHttpVtbl_T {
        HRESULT (WINAPI *QI)(void *, REFIID, void **);
        ULONG   (WINAPI *AddRef)(void *);
        ULONG   (WINAPI *Release)(void *);
        void *disp[4];
        HRESULT (WINAPI *open)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
        HRESULT (WINAPI *setRequestHeader)(void *, BSTR, BSTR);
        HRESULT (WINAPI *getResponseHeader)(void *, BSTR, BSTR *);
        HRESULT (WINAPI *getAllResponseHeaders)(void *, BSTR *);
        HRESULT (WINAPI *send)(void *, VARIANT);
    } IXmlHttpVtbl_T;
    typedef struct IXmlHttp_T { const IXmlHttpVtbl_T *lpVtbl; } IXmlHttp_T;

    IXmlHttp_T *req = NULL;
    if (FAILED(CoCreateInstance(&CLSID_XMLHTTP60_T, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPReq_T, (void **)&req)) || !req)
        return;

    BSTR m = SysAllocString(L"POST");
    BSTR u = SysAllocString(L"http://127.0.0.1:1/");
    VARIANT vfalse, vempty;
    VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
    VariantInit(&vempty);

    /* Case A: seekable guest IStream */
    if (SUCCEEDED(req->lpVtbl->open(req, m, u, vfalse, vempty, vempty))) {
        GuestHttpStream s1 = { &g_ghs_vtbl, 1, TRUE, FALSE, FALSE, FALSE, 0, "payload123", 10 };
        VARIANT vbody; VariantInit(&vbody);
        vbody.vt = VT_UNKNOWN;
        vbody.punkVal = (IUnknown *)&s1;
        (void)req->lpVtbl->send(req, vbody);
        CHECK(s1.called_seek && !s1.saw_high_ptr, "msxml_http seekable IStream: seek=%d high=%d", s1.called_seek, s1.saw_high_ptr);
        CHECK(s1.refs == 1, "msxml_http seekable IStream refcount leak: %ld", s1.refs);
    }

    /* Case B: forward-only guest IStream (exercises tt_istream_read_exact <2 GiB staging) */
    if (SUCCEEDED(req->lpVtbl->open(req, m, u, vfalse, vempty, vempty))) {
        GuestHttpStream s2 = { &g_ghs_vtbl, 1, FALSE, FALSE, FALSE, FALSE, 0, "forward_only_body", 17 };
        VARIANT vbody; VariantInit(&vbody);
        vbody.vt = VT_UNKNOWN;
        vbody.punkVal = (IUnknown *)&s2;
        (void)req->lpVtbl->send(req, vbody);
        CHECK(s2.called_read && !s2.saw_high_ptr, "msxml_http forward IStream: read=%d high=%d", s2.called_read, s2.saw_high_ptr);
        CHECK(s2.refs == 1, "msxml_http forward IStream refcount leak: %ld", s2.refs);
    }

    SysFreeString(m);
    SysFreeString(u);
    req->lpVtbl->Release(req);
}

/* 6. H51-UNI-06: file.cpp GetFileInformationByHandleEx(FileNameInfo) via tt_readlink_str */
static void test_file_readlink_info(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, dir);
    if (!n || n >= MAX_PATH) wcscpy(dir, L"C:\\");
    _snwprintf(path, MAX_PATH, L"%sh51_uni6_readlink_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW(readlink tmp) failed");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE buf[1024];
        memset(buf, 0, sizeof(buf));
        BOOL ok = GetFileInformationByHandleEx(hf, FileNameInfo, buf, sizeof(buf));
        CHECK(ok, "GetFileInformationByHandleEx(FileNameInfo) failed: gle=%lu", GetLastError());
        if (ok) {
            DWORD flen = 0;
            memcpy(&flen, buf, sizeof(flen));
            CHECK(flen > 0 && flen < sizeof(buf) - sizeof(flen), "FileNameInfo len=%lu", (unsigned long)flen);
        }
        CloseHandle(hf);
        DeleteFileW(path);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_mf_attr_combox();
    test_mf_ext_fixes();
    test_windows_storage_destroy();
    test_xml_and_bstr();
    test_msxml_http_istream();
    test_file_readlink_info();

    CoUninitialize();
    if (failures) {
        fprintf(stderr, "TEST_H51_P0_MFATTR_SIBS_1440 FAILED (%d failures)\n", failures);
        return 1;
    }
    printf("TEST_H51_P0_MFATTR_SIBS_1440 OK\n");
    return 0;
}
