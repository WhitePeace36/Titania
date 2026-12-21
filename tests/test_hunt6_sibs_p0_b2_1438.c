/*
 * Hunt-6 Sibling Scanwave P0 Batch 2 regression test (1438)
 *
 * Covers:
 *  1. Forged vtable / hostile-QI rejection:
 *     - ole32_storage: IStorage::CopyTo & MoveElementTo with stolen Storage vtable
 *     - ole32_lockbytes: GetHGlobalFromILockBytes with stolen HGlobalLockBytes vtable (+ hostile QI)
 *     - wbemdisp: ISWbemObject::CompareTo_ with stolen SWbemObject vtable & ctx_from_disp with stolen SWbemNamedValueSet vtable
 *     - dplay: IDirectPlay8Address::IsEqual & SetEqual with stolen DP8AddressObj vtable
 *     - combase_internal_ext: InternalCStdIdentityUpdateFlags & InternalCAggIdSetHandler hostile-QI token spoofing + refcount preservation
 *  2. Cyclic JsArray (a[0] = a) & JsError (e.message = e) JsConvertValueToString without stack overflow
 *  3. Deeply nested RTTI (".?A" + "PA"*2000 + "H") & truncated (".?AP", ".?A_", ".?APE") without stack overflow / OOB read
 *  4. Deeply nested MSXML DOM getElementsByTagName (5000 levels) & deep GDI+ GdipCombineRegionRectI -> GdipGetRegionData without stack overflow
 *  5. mmioRenameA refusing to clobber an existing file
 *  6. Eventless overlapped ReadDirectoryChangesW keeping WaitForSingleObject(hDir, 0) == WAIT_TIMEOUT while pending
 *  7. NtSubmitIoRing handle-before-optional-timeout precedence (Win11 10.0.26100)
 *  8. AtlMarshalPtrInProc / AtlAxAttachControl (wave_873:171-172)
 */
#define COBJMACROS
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <mmsystem.h>
#include <msxml6.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s\n", __LINE__, (msg)); \
        g_fails++; \
    } \
} while (0)

#define CHECK_HR(expr, exp, msg) do { \
    HRESULT _hr = (expr); \
    if (_hr != (exp)) { \
        printf("FAIL line %d: %s (got 0x%08lx, expected 0x%08lx)\n", \
               __LINE__, (msg), (unsigned long)_hr, (unsigned long)(exp)); \
        g_fails++; \
    } \
} while (0)

/* ===================================================================== 8. ATL (must run before CoInitializeEx) */
static void test_atl_uninit(void)
{
    HMODULE m = LoadLibraryA("atl.dll");
    CHECK(m != NULL, "LoadLibrary(atl.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *mp_t)(void *, const GUID *, void **);
    typedef HRESULT (WINAPI *attach_t)(void *, HWND, void **);
    mp_t pMP = (mp_t)GetProcAddress(m, "AtlMarshalPtrInProc");
    attach_t pAttach = (attach_t)GetProcAddress(m, "AtlAxAttachControl");
    CHECK(pMP != NULL && pAttach != NULL, "ATL exports present");
    if (pMP && pAttach) {
        BYTE fake_unk[32];
        memset(fake_unk, 0, sizeof(fake_unk));
        GUID g = { 0 };
        void *stm = NULL;
        CHECK_HR(pMP(fake_unk, &g, &stm), CO_E_NOTINITIALIZED,
                 "AtlMarshalPtrInProc uninit COM -> CO_E_NOTINITIALIZED before vtable probe");
        CHECK_HR(pAttach(fake_unk, (HWND)(uintptr_t)0xfff4, &stm), S_FALSE,
                 "AtlAxAttachControl invalid hwnd -> S_FALSE before vtable probe");
    }
    FreeLibrary(m);
}

/* ===================================================================== 1a. ole32_storage forged vtable */
static void test_ole32_storage_forged(void)
{
    IStorage *stg = NULL, *dst = NULL;
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg),
             S_OK, "StgCreateDocfile src");
    CHECK_HR(StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &dst),
             S_OK, "StgCreateDocfile dst");
    if (!stg || !dst) return;

    IStream *stm = NULL;
    CHECK_HR(IStorage_CreateStream(stg, L"s1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm),
             S_OK, "CreateStream s1");
    if (stm) {
        ULONG written = 0;
        IStream_Write(stm, "hello", 5, &written);
        IStream_Release(stm);
    }

    /* Forge an IStorage carrying our real Storage's vtable + zeroed/garbage payload */
    struct {
        IStorageVtbl *lpVtbl;
        BYTE pad[256];
    } fake_stg;
    memset(&fake_stg, 0xCC, sizeof(fake_stg));
    fake_stg.lpVtbl = stg->lpVtbl;

    CHECK_HR(IStorage_CopyTo(stg, 0, NULL, NULL, (IStorage *)&fake_stg), STG_E_INVALIDPOINTER,
             "IStorage::CopyTo rejects forged Storage vtable");
    CHECK_HR(IStorage_MoveElementTo(stg, L"s1", (IStorage *)&fake_stg, L"s2", STGMOVE_COPY), STG_E_INVALIDPOINTER,
             "IStorage::MoveElementTo rejects forged Storage vtable");

    /* Real CopyTo / MoveElementTo still works */
    CHECK_HR(IStorage_CopyTo(stg, 0, NULL, NULL, dst), S_OK, "IStorage::CopyTo real dst S_OK");
    CHECK_HR(IStorage_MoveElementTo(stg, L"s1", dst, L"s2", STGMOVE_COPY), S_OK, "IStorage::MoveElementTo real dst S_OK");

    IStorage_Release(dst);
    IStorage_Release(stg);
}

/* ===================================================================== 1b. ole32_lockbytes forged vtable */
typedef struct {
    ILockBytesVtbl *lpVtbl;
    void *forged_target;
    LONG refs;
} HostileLbWrapper;

static HRESULT WINAPI hlb_qi(ILockBytes *iface, REFIID riid, void **out)
{
    HostileLbWrapper *self = (HostileLbWrapper *)iface;
    if (IsEqualIID(riid, &IID_ILockBytes)) {
        *out = self->forged_target;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI hlb_addref(ILockBytes *iface) { return InterlockedIncrement(&((HostileLbWrapper *)iface)->refs); }
static ULONG WINAPI hlb_release(ILockBytes *iface) { return InterlockedDecrement(&((HostileLbWrapper *)iface)->refs); }
static HRESULT WINAPI hlb_read(ILockBytes *i, ULARGE_INTEGER o, void *b, ULONG n, ULONG *g) { (void)i;(void)o;(void)b;(void)n;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI hlb_write(ILockBytes *i, ULARGE_INTEGER o, const void *b, ULONG n, ULONG *p) { (void)i;(void)o;(void)b;(void)n;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI hlb_flush(ILockBytes *i) { (void)i; return S_OK; }
static HRESULT WINAPI hlb_setsize(ILockBytes *i, ULARGE_INTEGER n) { (void)i;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI hlb_lock(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)i;(void)o;(void)n;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI hlb_unlock(ILockBytes *i, ULARGE_INTEGER o, ULARGE_INTEGER n, DWORD t) { (void)i;(void)o;(void)n;(void)t; return E_NOTIMPL; }
static HRESULT WINAPI hlb_stat(ILockBytes *i, STATSTG *s, DWORD f) { (void)i;(void)s;(void)f; return E_NOTIMPL; }

static ILockBytesVtbl g_hlb_vtbl = {
    hlb_qi, hlb_addref, hlb_release, hlb_read, hlb_write,
    hlb_flush, hlb_setsize, hlb_lock, hlb_unlock, hlb_stat
};

static void test_ole32_lockbytes_forged(void)
{
    ILockBytes *lb = NULL;
    CHECK_HR(CreateILockBytesOnHGlobal(NULL, TRUE, &lb), S_OK, "CreateILockBytesOnHGlobal");
    if (!lb) return;

    HGLOBAL hg = NULL;
    CHECK_HR(GetHGlobalFromILockBytes(lb, &hg), S_OK, "GetHGlobalFromILockBytes valid");
    CHECK(hg != NULL, "GetHGlobalFromILockBytes returned non-NULL HGLOBAL");

    /* Copy the real object's first 64 bytes (vtable + magic if any + fields) into a forged stack buffer */
    BYTE forged_lb[128];
    memcpy(forged_lb, lb, 64);
    hg = (HGLOBAL)(uintptr_t)0x1234;
    CHECK_HR(GetHGlobalFromILockBytes((ILockBytes *)forged_lb, &hg), E_INVALIDARG,
             "GetHGlobalFromILockBytes rejects forged vtable directly");
    CHECK(hg == NULL, "GetHGlobalFromILockBytes nulls out on forged direct");

    /* Also test hostile QI wrapper returning the forged buffer */
    HostileLbWrapper wrap = { &g_hlb_vtbl, forged_lb, 1 };
    hg = (HGLOBAL)(uintptr_t)0x1234;
    CHECK_HR(GetHGlobalFromILockBytes((ILockBytes *)&wrap, &hg), E_INVALIDARG,
             "GetHGlobalFromILockBytes rejects hostile QI returning forged vtable");
    CHECK(hg == NULL, "GetHGlobalFromILockBytes nulls out on forged QI");

    ILockBytes_Release(lb);
}

/* ===================================================================== 1c. wbemdisp forged vtable */
static const GUID kCLSID_SWbemLocator       = { 0x76a64158, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kCLSID_SWbemNamedValueSet = { 0x9aed384e, 0xce8b, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_ISWbemLocator        = { 0x76a6415b, 0xcb41, 0x11d1, { 0x8b, 0x02, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };
static const GUID kIID_ISWbemNamedValueSet  = { 0xcf2376ea, 0xce8c, 0x11d1, { 0x8b, 0x05, 0x00, 0x60, 0x08, 0x06, 0xd9, 0xb6 } };

typedef struct ISWbemLocator_L ISWbemLocator_L;
typedef struct ISWbemServices_L ISWbemServices_L;
typedef struct ISWbemObject_L ISWbemObject_L;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISWbemLocator_L *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISWbemLocator_L *);
    ULONG   (WINAPI *Release)(ISWbemLocator_L *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISWbemLocator_L *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISWbemLocator_L *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISWbemLocator_L *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISWbemLocator_L *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *ConnectServer)(ISWbemLocator_L *, BSTR, BSTR, BSTR, BSTR, BSTR, BSTR, LONG, IDispatch *, ISWbemServices_L **);
} ISWbemLocator_LVtbl;
struct ISWbemLocator_L { ISWbemLocator_LVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISWbemServices_L *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISWbemServices_L *);
    ULONG   (WINAPI *Release)(ISWbemServices_L *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISWbemServices_L *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISWbemServices_L *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISWbemServices_L *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISWbemServices_L *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *Get)(ISWbemServices_L *, BSTR, LONG, IDispatch *, ISWbemObject_L **);
} ISWbemServices_LVtbl;
struct ISWbemServices_L { ISWbemServices_LVtbl *lpVtbl; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(ISWbemObject_L *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ISWbemObject_L *);
    ULONG   (WINAPI *Release)(ISWbemObject_L *);
    HRESULT (WINAPI *GetTypeInfoCount)(ISWbemObject_L *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(ISWbemObject_L *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(ISWbemObject_L *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(ISWbemObject_L *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    void *pad[18]; /* Put_ .. SpawnInstance_ (slots 7..24) */
    HRESULT (WINAPI *CompareTo_)(ISWbemObject_L *, IDispatch *, LONG, VARIANT_BOOL *); /* slot 25 */
} ISWbemObject_LVtbl;
struct ISWbemObject_L { ISWbemObject_LVtbl *lpVtbl; };

static void test_wbemdisp_forged(void)
{
    IUnknown *nvs = NULL;
    CHECK_HR(CoCreateInstance(&kCLSID_SWbemNamedValueSet, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemNamedValueSet, (void **)&nvs),
             S_OK, "CoCreateInstance SWbemNamedValueSet");
    ISWbemLocator_L *loc = NULL;
    CHECK_HR(CoCreateInstance(&kCLSID_SWbemLocator, NULL, CLSCTX_INPROC_SERVER, &kIID_ISWbemLocator, (void **)&loc),
             S_OK, "CoCreateInstance SWbemLocator");
    if (!nvs || !loc) {
        if (nvs) IUnknown_Release(nvs);
        if (loc) loc->lpVtbl->Release(loc);
        return;
    }

    BSTR ns = SysAllocString(L"root\\cimv2");
    ISWbemServices_L *svc = NULL;
    CHECK_HR(loc->lpVtbl->ConnectServer(loc, NULL, ns, NULL, NULL, NULL, NULL, 0, NULL, &svc),
             S_OK, "SWbemLocator::ConnectServer");
    SysFreeString(ns);

    if (svc) {
        /* Forge SWbemNamedValueSet vtable and pass as context IDispatch */
        struct { void *vtbl; BYTE pad[64]; } fake_nvs;
        memset(&fake_nvs, 0xCC, sizeof(fake_nvs));
        fake_nvs.vtbl = *(void **)nvs;

        BSTR cls = SysAllocString(L"Win32_OperatingSystem");
        ISWbemObject_L *obj = NULL;
        HRESULT hr = svc->lpVtbl->Get(svc, cls, 0, (IDispatch *)&fake_nvs, &obj);
        CHECK(SUCCEEDED(hr) && obj != NULL, "SWbemServices::Get ignores forged SWbemNamedValueSet vtable safely");
        SysFreeString(cls);

        if (obj) {
            /* Forge SWbemObject vtable and pass to CompareTo_ */
            struct { void *vtbl; BYTE pad[128]; } fake_obj;
            memset(&fake_obj, 0xCC, sizeof(fake_obj));
            fake_obj.vtbl = *(void **)obj;

            VARIANT_BOOL same = VARIANT_TRUE;
            CHECK_HR(obj->lpVtbl->CompareTo_(obj, (IDispatch *)&fake_obj, 0, &same), E_INVALIDARG,
                     "ISWbemObject::CompareTo_ rejects forged SWbemObject vtable");

            same = VARIANT_FALSE;
            CHECK_HR(obj->lpVtbl->CompareTo_(obj, (IDispatch *)obj, 0, &same), S_OK,
                     "ISWbemObject::CompareTo_ real self S_OK");
            CHECK(same == VARIANT_TRUE, "ISWbemObject::CompareTo_ real self == VARIANT_TRUE");
            obj->lpVtbl->Release(obj);
        }
        svc->lpVtbl->Release(svc);
    }

    loc->lpVtbl->Release(loc);
    IUnknown_Release(nvs);
}

/* ===================================================================== 1d. dplay DP8Address forged vtable */
static const GUID kCLSID_DirectPlay8Address = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad, 0xa0, 0xd6, 0xd9, 0x5d, 0x97, 0x94, 0x21 } };
static const GUID kIID_IDirectPlay8Address  = { 0x83783300, 0x4063, 0x4c8a, { 0x9d, 0xb3, 0x82, 0x83, 0x0a, 0x7f, 0xeb, 0x31 } };

typedef struct IDP8Addr_L IDP8Addr_L;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDP8Addr_L *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDP8Addr_L *);
    ULONG   (WINAPI *Release)(IDP8Addr_L *);
    HRESULT (WINAPI *BuildFromURLW)(IDP8Addr_L *, WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(IDP8Addr_L *, char *);
    HRESULT (WINAPI *Duplicate)(IDP8Addr_L *, IDP8Addr_L **);
    HRESULT (WINAPI *SetEqual)(IDP8Addr_L *, IDP8Addr_L *);
    HRESULT (WINAPI *IsEqual)(IDP8Addr_L *, IDP8Addr_L *);
} IDP8Addr_LVtbl;
struct IDP8Addr_L { IDP8Addr_LVtbl *lpVtbl; };

static void test_dplay_forged(void)
{
    HMODULE m = LoadLibraryA("dpnaddr.dll");
    CHECK(m != NULL, "LoadLibrary(dpnaddr.dll)");
    if (!m) return;
    typedef HRESULT (WINAPI *dp8ac_t)(const GUID *, void **, IUnknown *);
    dp8ac_t pCreate = (dp8ac_t)GetProcAddress(m, "DirectPlay8AddressCreate");
    CHECK(pCreate != NULL, "DirectPlay8AddressCreate present");
    if (pCreate) {
        IDP8Addr_L *a1 = NULL, *a2 = NULL;
        CHECK_HR(pCreate(&kIID_IDirectPlay8Address, (void **)&a1, NULL), S_OK, "DirectPlay8AddressCreate a1");
        CHECK_HR(pCreate(&kIID_IDirectPlay8Address, (void **)&a2, NULL), S_OK, "DirectPlay8AddressCreate a2");
        if (a1 && a2) {
            struct { IDP8Addr_LVtbl *lpVtbl; BYTE pad[128]; } fake_addr;
            memset(&fake_addr, 0xCC, sizeof(fake_addr));
            fake_addr.lpVtbl = a1->lpVtbl;

            CHECK_HR(a1->lpVtbl->IsEqual(a1, (IDP8Addr_L *)&fake_addr), E_INVALIDARG,
                     "IDirectPlay8Address::IsEqual rejects forged vtable");
            CHECK_HR(a1->lpVtbl->SetEqual(a1, (IDP8Addr_L *)&fake_addr), E_INVALIDARG,
                     "IDirectPlay8Address::SetEqual rejects forged vtable");
            CHECK_HR(a1->lpVtbl->IsEqual(a1, a2), (HRESULT)0x00158005 /* DPNSUCCESS_EQUAL */,
                     "IDirectPlay8Address::IsEqual real equal addresses");
        }
        if (a2) a2->lpVtbl->Release(a2);
        if (a1) a1->lpVtbl->Release(a1);
    }
    FreeLibrary(m);
}

/* ===================================================================== 1e. combase_internal_ext hostile QI */
static const GUID kIID_IMarshal_L = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
static const GUID kCLSID_Dummy    = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00 } };

typedef struct {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    IUnknown *victim;
} SpoofProxy;

static HRESULT WINAPI spoof_qi(IUnknown *iface, REFIID riid, void **out)
{
    SpoofProxy *self = (SpoofProxy *)iface;
    /* Try to trick any scalar TLS QI token: call victim->QI, release immediately, return victim un-AddRef'd */
    void *tmp = NULL;
    if (self->victim && SUCCEEDED(IUnknown_QueryInterface(self->victim, riid, &tmp)) && tmp)
        IUnknown_Release((IUnknown *)tmp);
    *out = self->victim;
    return S_OK;
}
static ULONG WINAPI spoof_addref(IUnknown *iface) { return InterlockedIncrement(&((SpoofProxy *)iface)->refs); }
static ULONG WINAPI spoof_release(IUnknown *iface) { return InterlockedDecrement(&((SpoofProxy *)iface)->refs); }
static IUnknownVtbl g_spoof_vtbl = { spoof_qi, spoof_addref, spoof_release };

static ULONG refcount_of(IUnknown *u)
{
    IUnknown_AddRef(u);
    return IUnknown_Release(u);
}

static void test_combase_internal_spoof(void)
{
    HMODULE h = LoadLibraryA("combase.dll");
    CHECK(h != NULL, "LoadLibrary(combase.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *fn_create_stdid)(IUnknown *, DWORD, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_create_aggid)(const GUID *, DWORD, IUnknown *, const GUID *, void **);
    typedef HRESULT (WINAPI *fn_std_upd)(IUnknown *, DWORD);
    typedef HRESULT (WINAPI *fn_std_getpm)(IUnknown *, void **);
    typedef HRESULT (WINAPI *fn_std_getiu)(IUnknown *, IUnknown **);
    typedef HRESULT (WINAPI *fn_agg_seth)(IUnknown *, IUnknown *);
    typedef ULONG   (WINAPI *fn_agg_rel)(IUnknown *);

    fn_create_stdid pCreateStd = (fn_create_stdid)GetProcAddress(h, "InternalCreateIdentityHandler");
    fn_create_aggid pCreateAgg = (fn_create_aggid)GetProcAddress(h, "InternalCreateCAggId");
    fn_std_upd pStdUpd = (fn_std_upd)GetProcAddress(h, "InternalCStdIdentityUpdateFlags");
    fn_std_getpm pStdGetPM = (fn_std_getpm)GetProcAddress(h, "InternalCStdIdentityGetIProxyManager");
    fn_std_getiu pStdGetIU = (fn_std_getiu)GetProcAddress(h, "InternalCStdIdentityGetInternalUnk");
    fn_agg_seth pAggSetH = (fn_agg_seth)GetProcAddress(h, "InternalCAggIdSetHandler");
    fn_agg_rel pAggRel = (fn_agg_rel)GetProcAddress(h, "InternalCAggIdRelease");

    void *vt_std = NULL, *vt_std_to = NULL, *vt_agg = NULL, *vt_agg_to = NULL;

    if (pCreateStd && pStdUpd && pStdGetPM && pStdGetIU) {
        IUnknown *std_unk = NULL;
        CHECK_HR(pCreateStd(NULL, 0, NULL, 0, &IID_IUnknown, (void **)&std_unk), S_OK, "InternalCreateIdentityHandler");
        if (std_unk) {
            vt_std = *(void **)std_unk;
            /* Real inner IUnknown and real IMarshal tear-off both accepted */
            CHECK_HR(pStdUpd(std_unk, 1), S_OK, "InternalCStdIdentityUpdateFlags(real inner)");
            IUnknown *pm = NULL;
            CHECK_HR(pStdGetPM(std_unk, (void **)&pm), S_OK, "InternalCStdIdentityGetIProxyManager");
            if (pm) {
                vt_std_to = *(void **)pm;
                CHECK_HR(pStdUpd(pm, 2), S_OK, "InternalCStdIdentityUpdateFlags(real tear-off)");
                IUnknown *iu = NULL;
                CHECK_HR(pStdGetIU(pm, &iu), S_OK, "InternalCStdIdentityGetInternalUnk(real tear-off)");
                if (iu) IUnknown_Release(iu);
                IUnknown_Release(pm);
            }
            /* Hostile QI spoof proxy must be rejected without touching std_unk's refcount */
            SpoofProxy sp = { &g_spoof_vtbl, 1, std_unk };
            CHECK_HR(pStdUpd((IUnknown *)&sp, 4), E_INVALIDARG, "InternalCStdIdentityUpdateFlags rejects spoof proxy");
            CHECK(refcount_of(std_unk) == 1, "StdIdentityHandler refcount intact (1) after spoof attempt");
            IUnknown_Release(std_unk);
        }
    }
    if (pCreateAgg && pAggSetH && pAggRel) {
        IUnknown *agg_unk = NULL;
        CHECK_HR(pCreateAgg(&kCLSID_Dummy, 0, NULL, &IID_IUnknown, (void **)&agg_unk), S_OK, "InternalCreateCAggId");
        if (agg_unk) {
            vt_agg = *(void **)agg_unk;
            IUnknown *agg_m = NULL;
            CHECK_HR(IUnknown_QueryInterface(agg_unk, &kIID_IMarshal_L, (void **)&agg_m), S_OK, "AggId QI IMarshal");
            if (agg_m) {
                vt_agg_to = *(void **)agg_m;
                CHECK_HR(pAggSetH(agg_m, NULL), S_OK, "InternalCAggIdSetHandler(real tear-off)");
                IUnknown_Release(agg_m);
            }
            SpoofProxy sp = { &g_spoof_vtbl, 1, agg_unk };
            CHECK_HR(pAggSetH((IUnknown *)&sp, NULL), E_INVALIDARG, "InternalCAggIdSetHandler rejects spoof proxy");
            CHECK(refcount_of(agg_unk) == 1, "AggIdHandler refcount intact (1) after spoof attempt");
            CHECK(pAggRel(agg_unk) == 0, "InternalCAggIdRelease(real agg_unk) drops last ref -> 0");
        }
    }

    /* Forged vtable buffers for all 4 host classes must be rejected without invoking host vtable slots */
    void *vtbls[4] = { vt_std, vt_std_to, vt_agg, vt_agg_to };
    for (int i = 0; i < 4; i++) {
        if (!vtbls[i]) continue;
        struct { void *vtbl; BYTE pad[128]; } forged;
        memset(&forged, 0xCC, sizeof(forged));
        forged.vtbl = vtbls[i];
        void *out_pm = (void *)(uintptr_t)0x1234;
        IUnknown *out_iu = (IUnknown *)(uintptr_t)0x1234;
        if (pStdGetPM) {
            CHECK_HR(pStdGetPM((IUnknown *)&forged, &out_pm), E_INVALIDARG,
                     "InternalCStdIdentityGetIProxyManager rejects forged host vtable");
            CHECK(out_pm == NULL, "InternalCStdIdentityGetIProxyManager nulls out on forged vtable");
        }
        if (pStdGetIU) {
            CHECK_HR(pStdGetIU((IUnknown *)&forged, &out_iu), E_INVALIDARG,
                     "InternalCStdIdentityGetInternalUnk rejects forged host vtable");
            CHECK(out_iu == NULL, "InternalCStdIdentityGetInternalUnk nulls out on forged vtable");
        }
        if (pAggRel) {
            CHECK(pAggRel((IUnknown *)&forged) == 0,
                  "InternalCAggIdRelease rejects forged host vtable -> 0 without invoking Release");
            CHECK(forged.pad[0] == 0xCC, "InternalCAggIdRelease did not mutate forged buffer");
        }
    }
    FreeLibrary(h);
}

/* ===================================================================== 2. Cyclic JsArray & JsError */
static void test_js_cyclic_tostring(void)
{
    HMODULE m = LoadLibraryA("chakra.dll");
    CHECK(m != NULL, "LoadLibrary(chakra.dll)");
    if (!m) return;

    typedef int (WINAPI *JsCreateRuntime_t)(unsigned, void *, void **);
    typedef int (WINAPI *JsCreateContext_t)(void *, void **);
    typedef int (WINAPI *JsSetCurrentContext_t)(void *);
    typedef int (WINAPI *JsDisposeRuntime_t)(void *);
    typedef int (WINAPI *JsCreateArray_t)(unsigned, void **);
    typedef int (WINAPI *JsIntToNumber_t)(int, void **);
    typedef int (WINAPI *JsSetIndexedProperty_t)(void *, void *, void *);
    typedef int (WINAPI *JsCreateError_t)(void *, void **);
    typedef int (WINAPI *JsPointerToString_t)(const WCHAR *, size_t, void **);
    typedef int (WINAPI *JsGetPropertyIdFromName_t)(const WCHAR *, void **);
    typedef int (WINAPI *JsSetProperty_t)(void *, void *, void *, unsigned char);
    typedef int (WINAPI *JsConvertValueToString_t)(void *, void **);
    typedef int (WINAPI *JsStringToPointer_t)(void *, const WCHAR **, size_t *);

    JsCreateRuntime_t pCreateRt = (JsCreateRuntime_t)GetProcAddress(m, "JsCreateRuntime");
    JsCreateContext_t pCreateCtx = (JsCreateContext_t)GetProcAddress(m, "JsCreateContext");
    JsSetCurrentContext_t pSetCtx = (JsSetCurrentContext_t)GetProcAddress(m, "JsSetCurrentContext");
    JsDisposeRuntime_t pDisposeRt = (JsDisposeRuntime_t)GetProcAddress(m, "JsDisposeRuntime");
    JsCreateArray_t pCreateArr = (JsCreateArray_t)GetProcAddress(m, "JsCreateArray");
    JsIntToNumber_t pIntToNum = (JsIntToNumber_t)GetProcAddress(m, "JsIntToNumber");
    JsSetIndexedProperty_t pSetIdx = (JsSetIndexedProperty_t)GetProcAddress(m, "JsSetIndexedProperty");
    JsCreateError_t pCreateErr = (JsCreateError_t)GetProcAddress(m, "JsCreateError");
    JsPointerToString_t pPtrToStr = (JsPointerToString_t)GetProcAddress(m, "JsPointerToString");
    JsGetPropertyIdFromName_t pGetPid = (JsGetPropertyIdFromName_t)GetProcAddress(m, "JsGetPropertyIdFromName");
    JsSetProperty_t pSetProp = (JsSetProperty_t)GetProcAddress(m, "JsSetProperty");
    JsConvertValueToString_t pToStr = (JsConvertValueToString_t)GetProcAddress(m, "JsConvertValueToString");
    JsStringToPointer_t pStrPtr = (JsStringToPointer_t)GetProcAddress(m, "JsStringToPointer");

    CHECK(pCreateRt && pCreateCtx && pSetCtx && pDisposeRt && pCreateArr && pIntToNum &&
          pSetIdx && pCreateErr && pPtrToStr && pGetPid && pSetProp && pToStr && pStrPtr,
          "chakra exports present");
    if (!pCreateRt || !pToStr) { FreeLibrary(m); return; }

    void *rt = NULL, *ctx = NULL;
    CHECK(pCreateRt(0, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime");
    CHECK(pCreateCtx(rt, &ctx) == 0 && ctx != NULL, "JsCreateContext");
    CHECK(pSetCtx(ctx) == 0, "JsSetCurrentContext");

    /* Cyclic JsArray: a = []; a[0] = a; */
    void *arr = NULL, *idx0 = NULL, *strv = NULL;
    CHECK(pCreateArr(1, &arr) == 0 && arr != NULL, "JsCreateArray");
    CHECK(pIntToNum(0, &idx0) == 0 && idx0 != NULL, "JsIntToNumber(0)");
    CHECK(pSetIdx(arr, idx0, arr) == 0, "a[0] = a");
    CHECK(pToStr(arr, &strv) == 0 && strv != NULL, "JsConvertValueToString(cyclic array) no stack overflow");
    const WCHAR *ws = NULL; size_t wlen = 999;
    CHECK(pStrPtr(strv, &ws, &wlen) == 0 && wlen == 0, "cyclic array toString == empty string");

    /* Cyclic JsError: e = new Error("x"); e.message = e; */
    void *init_msg = NULL, *err = NULL, *msg_pid = NULL, *err_str = NULL;
    CHECK(pPtrToStr(L"x", 1, &init_msg) == 0, "JsPointerToString");
    CHECK(pCreateErr(init_msg, &err) == 0 && err != NULL, "JsCreateError");
    CHECK(pGetPid(L"message", &msg_pid) == 0 && msg_pid != NULL, "JsGetPropertyIdFromName(message)");
    CHECK(pSetProp(err, msg_pid, err, 0) == 0, "e.message = e");
    CHECK(pToStr(err, &err_str) == 0 && err_str != NULL, "JsConvertValueToString(cyclic error) no stack overflow");
    ws = NULL; wlen = 0;
    CHECK(pStrPtr(err_str, &ws, &wlen) == 0 && wlen == 5 && memcmp(ws, L"Error", 10) == 0,
          "cyclic error toString == L\"Error\"");

    pSetCtx(NULL);
    pDisposeRt(rt);
    FreeLibrary(m);
}

/* ===================================================================== 3. RTTI deep & truncated */
static void test_rtti_undecorate(void)
{
    HMODULE m = LoadLibraryA("msvcrt.dll");
    CHECK(m != NULL, "LoadLibrary(msvcrt.dll)");
    if (!m) return;

    typedef const char *(__cdecl *ti_name_t)(void *, void *);
    typedef void (__cdecl *ti_destroy_t)(void *);
    ti_name_t pName = (ti_name_t)GetProcAddress(m, "__std_type_info_name");
    ti_destroy_t pDestroy = (ti_destroy_t)GetProcAddress(m, "__std_type_info_destroy_list");
    CHECK(pName != NULL, "__std_type_info_name present");
    if (!pName) { FreeLibrary(m); return; }

    __attribute__((aligned(16))) SLIST_HEADER list;
    InitializeSListHead(&list);

    /* Deeply nested pointer type: ".?A" + "PA"*2000 + "H" */
    size_t deep_len = 3 + 4000 + 1;
    struct { char *undec; char dec[4100]; } *deep = calloc(1, sizeof(*deep));
    CHECK(deep != NULL, "alloc deep RTTI");
    if (deep) {
        memcpy(deep->dec, ".?A", 3);
        for (int i = 0; i < 2000; i++) {
            deep->dec[3 + i * 2] = 'P';
            deep->dec[3 + i * 2 + 1] = 'A';
        }
        deep->dec[3 + 4000] = 'H';
        deep->dec[deep_len] = '\0';
        const char *res = pName(deep, &list);
        CHECK(res != NULL && strcmp(res, deep->dec) == 0,
              "deeply nested RTTI falls back cleanly without stack overflow");
    }

    /* Truncated inputs placed at end of a guard-bordered page to catch OOB reads */
    const char *truncs[] = { ".?AP", ".?A_", ".?APE", ".?AQ", ".?AA", ".?A$" };
    BYTE *page = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc guard page");
    if (page) {
        DWORD oldp = 0;
        VirtualProtect(page + 4096, 4096, PAGE_NOACCESS, &oldp);
        for (size_t i = 0; i < sizeof(truncs) / sizeof(truncs[0]); i++) {
            size_t n = strlen(truncs[i]) + 1;
            /* Place struct so decorated string's NUL sits on the very last byte of the readable page */
            BYTE *slot = page + 4096 - sizeof(char *) - n;
            *(char **)slot = NULL;
            memcpy(slot + sizeof(char *), truncs[i], n);
            const char *res = pName(slot, &list);
            CHECK(res != NULL && strcmp(res, truncs[i]) == 0, "truncated RTTI no OOB read past NUL");
            if (pDestroy) pDestroy(&list);
        }
        VirtualFree(page, 0, MEM_RELEASE);
    }

    if (pDestroy) pDestroy(&list);
    free(deep);
    FreeLibrary(m);
}

/* ===================================================================== 4a. MSXML 5000-deep DOM */
static const GUID kCLSID_DOMDocument60  = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };

static void test_msxml_deep_dom(void)
{
    IXMLDOMDocument *doc = NULL, *doc2 = NULL;
    CHECK_HR(CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument, (void **)&doc),
             S_OK, "CoCreateInstance DOMDocument60");
    CHECK_HR(CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument, (void **)&doc2),
             S_OK, "CoCreateInstance DOMDocument60 #2");
    if (!doc || !doc2) {
        if (doc) IXMLDOMDocument_Release(doc);
        if (doc2) IXMLDOMDocument_Release(doc2);
        return;
    }

    const int DEPTH = 5000;
    BSTR tag = SysAllocString(L"e");
    IXMLDOMElement *root = NULL;
    CHECK_HR(IXMLDOMDocument_createElement(doc, tag, &root), S_OK, "createElement root");
    IXMLDOMNode *cur = (IXMLDOMNode *)root;
    if (cur) IXMLDOMNode_AddRef(cur);
    for (int i = 1; i < DEPTH && cur; i++) {
        IXMLDOMElement *child = NULL;
        IXMLDOMNode *appended = NULL;
        HRESULT hr = IXMLDOMDocument_createElement(doc, tag, &child);
        if (FAILED(hr) || !child) { CHECK(0, "createElement child"); break; }
        hr = IXMLDOMNode_appendChild(cur, (IXMLDOMNode *)child, &appended);
        if (FAILED(hr)) { CHECK(0, "appendChild"); IXMLDOMElement_Release(child); break; }
        IXMLDOMNode_Release(cur);
        cur = (IXMLDOMNode *)child;
        if (appended) IXMLDOMNode_Release(appended);
    }
    if (cur) IXMLDOMNode_Release(cur);
    if (root) {
        IXMLDOMNode *out = NULL;
        CHECK_HR(IXMLDOMDocument_appendChild(doc, (IXMLDOMNode *)root, &out), S_OK, "doc->appendChild(root)");
        if (out) IXMLDOMNode_Release(out);

        IXMLDOMNodeList *list = NULL;
        CHECK_HR(IXMLDOMDocument_getElementsByTagName(doc, tag, &list), S_OK, "getElementsByTagName on 5000-deep DOM");
        if (list) {
            LONG len = 0;
            CHECK_HR(IXMLDOMNodeList_get_length(list, &len), S_OK, "NodeList::get_length");
            CHECK(len == DEPTH, "getElementsByTagName returned all 5000 nested elements");
            IXMLDOMNodeList_Release(list);
        }

        /* Also exercise rebind_subtree by moving root into doc2 */
        IXMLDOMNode *out2 = NULL;
        CHECK_HR(IXMLDOMDocument_appendChild(doc2, (IXMLDOMNode *)root, &out2), S_OK, "rebind_subtree 5000-deep DOM across docs");
        if (out2) IXMLDOMNode_Release(out2);
        IXMLDOMElement_Release(root);
    }
    SysFreeString(tag);
    IXMLDOMDocument_Release(doc2);
    IXMLDOMDocument_Release(doc);
}

/* ===================================================================== 4b. GDI+ deep region */
typedef struct {
    UINT32 GdiplusVersion;
    void *DebugEventCallback;
    BOOL SuppressBackgroundThread;
    BOOL SuppressExternalCodecs;
} GdiplusStartupInput_L;

typedef struct { int X, Y, Width, Height; } GpRectI_L;

static void test_gdiplus_deep_region(void)
{
    HMODULE m = LoadLibraryA("gdiplus.dll");
    CHECK(m != NULL, "LoadLibrary(gdiplus.dll)");
    if (!m) return;

    typedef int (WINAPI *startup_t)(ULONG_PTR *, const GdiplusStartupInput_L *, void *);
    typedef void (WINAPI *shutdown_t)(ULONG_PTR);
    typedef int (WINAPI *create_rgn_t)(void **);
    typedef int (WINAPI *del_rgn_t)(void *);
    typedef int (WINAPI *comb_recti_t)(void *, const GpRectI_L *, int);
    typedef int (WINAPI *get_sz_t)(void *, UINT *);
    typedef int (WINAPI *get_data_t)(void *, BYTE *, UINT, UINT *);

    startup_t pStart = (startup_t)GetProcAddress(m, "GdiplusStartup");
    shutdown_t pShut = (shutdown_t)GetProcAddress(m, "GdiplusShutdown");
    create_rgn_t pCreate = (create_rgn_t)GetProcAddress(m, "GdipCreateRegion");
    del_rgn_t pDel = (del_rgn_t)GetProcAddress(m, "GdipDeleteRegion");
    comb_recti_t pComb = (comb_recti_t)GetProcAddress(m, "GdipCombineRegionRectI");
    get_sz_t pGetSz = (get_sz_t)GetProcAddress(m, "GdipGetRegionDataSize");
    get_data_t pGetData = (get_data_t)GetProcAddress(m, "GdipGetRegionData");

    CHECK(pStart && pShut && pCreate && pDel && pComb && pGetSz && pGetData, "gdiplus exports present");
    if (!pStart || !pComb || !pGetSz || !pGetData) { FreeLibrary(m); return; }

    ULONG_PTR tok = 0;
    GdiplusStartupInput_L in = { 1, NULL, FALSE, FALSE };
    CHECK(pStart(&tok, &in, NULL) == 0, "GdiplusStartup");

    void *rgn = NULL;
    CHECK(pCreate(&rgn) == 0 && rgn != NULL, "GdipCreateRegion");
    if (rgn) {
        /* 5000 nested unions (Replace first so root isn't INFINITE, then CombineModeUnion = 2) */
        for (int i = 0; i < 5000; i++) {
            GpRectI_L rc = { i * 2, 0, 1, 10 };
            if (pComb(rgn, &rc, i == 0 ? 0 : 2) != 0) { CHECK(0, "GdipCombineRegionRectI"); break; }
        }
        UINT sz = 0;
        CHECK(pGetSz(rgn, &sz) == 0 && sz > 10000, "GdipGetRegionDataSize on 5000-deep region");
        if (sz > 0) {
            BYTE *buf = (BYTE *)malloc(sz);
            UINT filled = 0;
            CHECK(buf != NULL, "malloc region data");
            if (buf) {
                CHECK(pGetData(rgn, buf, sz, &filled) == 0 && filled == sz,
                      "GdipGetRegionData on 5000-deep region without stack overflow");
                free(buf);
            }
        }
        pDel(rgn);
    }

    pShut(tok);
    FreeLibrary(m);
}

/* ===================================================================== 5. mmioRename no-clobber */
static void test_mmio_rename_noclobber(void)
{
    char dir[MAX_PATH], src[MAX_PATH], dst[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(dir), dir);
    CHECK(n > 0 && n < sizeof(dir) - 64, "GetTempPathA");
    snprintf(src, sizeof(src), "%stt_mmio_src_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    snprintf(dst, sizeof(dst), "%stt_mmio_dst_%lu.tmp", dir, (unsigned long)GetCurrentProcessId());
    DeleteFileA(src);
    DeleteFileA(dst);

    HANDLE hf = CreateFileA(src, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD w = 0;
    CHECK(hf != INVALID_HANDLE_VALUE, "create mmio src");
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "SRC", 3, &w, NULL); CloseHandle(hf); }

    hf = CreateFileA(dst, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create mmio dst");
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "DST", 3, &w, NULL); CloseHandle(hf); }

    /* Must refuse to clobber existing dst */
    UINT rc = mmioRenameA(src, dst, NULL, 0);
    CHECK(rc != 0, "mmioRenameA refuses to clobber existing file");

    /* Verify dst still holds "DST" */
    char buf[8] = { 0 };
    hf = CreateFileA(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open dst after refused rename");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD r = 0;
        ReadFile(hf, buf, 3, &r, NULL);
        CloseHandle(hf);
        CHECK(r == 3 && memcmp(buf, "DST", 3) == 0, "existing dst content preserved");
    }

    /* Now delete dst and verify rename succeeds */
    DeleteFileA(dst);
    rc = mmioRenameA(src, dst, NULL, 0);
    CHECK(rc == 0, "mmioRenameA succeeds when dst does not exist");
    memset(buf, 0, sizeof(buf));
    hf = CreateFileA(dst, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD r = 0;
        ReadFile(hf, buf, 3, &r, NULL);
        CloseHandle(hf);
        CHECK(r == 3 && memcmp(buf, "SRC", 3) == 0, "renamed dst has src content");
    }
    DeleteFileA(src);
    DeleteFileA(dst);
}

/* ===================================================================== 6. Eventless overlapped ReadDirectoryChangesW */
static void test_dirwatch_eventless_ov(void)
{
    char tmp[MAX_PATH], dpath[MAX_PATH], fpath[MAX_PATH];
    GetTempPathA(sizeof(tmp), tmp);
    snprintf(dpath, sizeof(dpath), "%stt_dw1438_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CreateDirectoryA(dpath, NULL);

    HANDLE hDir = CreateFileA(dpath, FILE_LIST_DIRECTORY,
                              FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                              NULL, OPEN_EXISTING,
                              FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL);
    CHECK(hDir != INVALID_HANDLE_VALUE, "open temp dir for ReadDirectoryChangesW");
    if (hDir == INVALID_HANDLE_VALUE) { RemoveDirectoryA(dpath); return; }

    BYTE buf[1024];
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov)); /* hEvent == NULL (eventless) */
    BOOL ok = ReadDirectoryChangesW(hDir, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
    CHECK(ok, "ReadDirectoryChangesW eventless overlapped started");
    CHECK(WaitForSingleObject(hDir, 0) == WAIT_TIMEOUT,
          "WaitForSingleObject(hDir, 0) == WAIT_TIMEOUT while eventless ReadDirectoryChangesW is pending");

    /* Trigger a change and confirm hDir becomes signaled */
    snprintf(fpath, sizeof(fpath), "%s\\ping.txt", dpath);
    HANDLE hf = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    DWORD wres = WaitForSingleObject(hDir, 2000);
    CHECK(wres == WAIT_OBJECT_0, "WaitForSingleObject(hDir, 2000) == WAIT_OBJECT_0 after change");
    DWORD got = 0;
    CHECK(GetOverlappedResult(hDir, &ov, &got, FALSE) && got > 0, "GetOverlappedResult succeeded with bytes > 0");

    /* Start a second eventless watch, check WAIT_TIMEOUT, then CancelIo -> WAIT_OBJECT_0 */
    memset(&ov, 0, sizeof(ov));
    ok = ReadDirectoryChangesW(hDir, buf, sizeof(buf), FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL);
    CHECK(ok, "second eventless ReadDirectoryChangesW started");
    CHECK(WaitForSingleObject(hDir, 0) == WAIT_TIMEOUT, "hDir WAIT_TIMEOUT before CancelIo");
    CHECK(CancelIo(hDir), "CancelIo(hDir)");
    CHECK(WaitForSingleObject(hDir, 2000) == WAIT_OBJECT_0, "hDir WAIT_OBJECT_0 after CancelIo");

    CloseHandle(hDir);
    DeleteFileA(fpath);
    RemoveDirectoryA(dpath);
}

/* ===================================================================== 7. NtSubmitIoRing handle-before-timeout */
static void test_nt_submit_ioring_probe_order(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;
    typedef LONG (WINAPI *nt_create_t)(HANDLE *, ULONG, const void *, ULONG, PVOID);
    typedef LONG (WINAPI *nt_submit_t)(HANDLE, ULONG, ULONG, const LONGLONG *);
    nt_create_t pCreate = (nt_create_t)(void *)GetProcAddress(nt, "NtCreateIoRing");
    nt_submit_t pSubmit = (nt_submit_t)(void *)GetProcAddress(nt, "NtSubmitIoRing");
    CHECK(pCreate != NULL && pSubmit != NULL, "NtCreateIoRing & NtSubmitIoRing exported");
    if (!pCreate || !pSubmit) return;

    /* Win11 10.0.26100 validates handles before probing the optional timeout pointer */
    LONG st = pSubmit((HANDLE)(uintptr_t)0xdeadbeef, 0, 0, (const LONGLONG *)(uintptr_t)0x1000);
    CHECK((DWORD)st == 0xC0000008u, "NtSubmitIoRing(bad handle, bad timeout) -> STATUS_INVALID_HANDLE");

    st = pSubmit((HANDLE)(LONG_PTR)-2, 0, 0, (const LONGLONG *)(uintptr_t)0x1000);
    CHECK((DWORD)st == 0xC0000024u, "NtSubmitIoRing(pseudo -2, bad timeout) -> STATUS_OBJECT_TYPE_MISMATCH");

    st = pSubmit((HANDLE)(uintptr_t)0xdeadbeef, 0, 0, NULL);
    CHECK((DWORD)st == 0xC0000008u, "NtSubmitIoRing(bad handle, NULL timeout) -> STATUS_INVALID_HANDLE");

    HANDLE hRing = NULL;
    ULONG ver = 300;
    st = pCreate(&hRing, sizeof(ver), &ver, 0, NULL);
    CHECK(st == 0 && hRing != NULL, "NtCreateIoRing succeeded");
    if (hRing) {
        st = pSubmit(hRing, 0, 0, (const LONGLONG *)(uintptr_t)0x1000);
        CHECK((DWORD)st == 0xC0000005u, "NtSubmitIoRing(valid handle, bad timeout) -> STATUS_ACCESS_VIOLATION");
        CloseHandle(hRing);
    }
}

int main(void)
{
    test_atl_uninit();

    CHECK_HR(CoInitializeEx(NULL, COINIT_MULTITHREADED), S_OK, "CoInitializeEx");
    test_ole32_storage_forged();
    test_ole32_lockbytes_forged();
    test_wbemdisp_forged();
    test_dplay_forged();
    test_combase_internal_spoof();
    test_js_cyclic_tostring();
    test_rtti_undecorate();
    test_msxml_deep_dom();
    test_gdiplus_deep_region();
    test_mmio_rename_noclobber();
    test_dirwatch_eventless_ov();
    test_nt_submit_ioring_probe_order();
    CoUninitialize();

    if (g_fails) {
        printf("TEST_HUNT6_SIBS_P0_B2_1438 FAIL (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_HUNT6_SIBS_P0_B2_1438 OK\n");
    return 0;
}
