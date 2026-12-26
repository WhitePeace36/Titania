/*
 * Bug Hunt 18 Slice 5 — H18E-3 (.rodata/host-heap IIDs passed to guest COM)
 * and H18E-12 (remaining OLE/COM/WinRT/BITS artificial limits):
 *   1. combase_winrt_co_ext.cpp: CoCancelCall/CoTestCancel stack IIDs + CoGetModuleType pe_off > 256 MiB
 *   2. marshal.cpp: CoGetMarshalSizeMax/CoMarshalInterface/CoDisconnectObject/StdMarshal stack IIDs
 *   3. ole32_oleobj.cpp: OleCreate stack IIDs (IOleObject/IPersistStorage/IOleCache)
 *   4. oleaut32.cpp: VariantChangeType stack IIDs (IDispatch QI + IDispatch::Invoke null_iid)
 *   5. oleaut32_record.cpp: GetRecordInfoFromTypeInfo > 1M total fields (MAX_FIELDS removed)
 *   6. oleaut32_typelib.cpp: PSOAStubBuffer::Connect & ITypeInfo::Invoke stack IIDs,
 *                            LoadTypeLibEx > 32 MiB .tlb, RegisterTypeLibForUser > 65536 typeinfos
 *   7. qmgr.cpp: BITS callback stack IID, AddFileSet > 65536 files + > 4 MiB / > 4096-file job reload
 *   8. winrt.cpp: SetRestrictedErrorInfo/GetRestrictedErrorInfo stack IIDs + RoRegisterActivationFactories > 65536
 *   9. combase_proxy_ext.cpp: HSTRING_UserSize64 > 16M chars (Win11 0x7FFFFFF0/2 limit) + NdrpFindInterface > 4096
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <ole2.h>
#include <oaidl.h>
#include <ocidl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static int ptr_on_current_stack(const void *p)
{
    volatile char anchor = 0;
    uintptr_t a = (uintptr_t)&anchor;
    uintptr_t x = (uintptr_t)p;
    uintptr_t diff = (x > a) ? (x - a) : (a - x);
    return diff < (1u << 20);
}

/* ==================================================================
 * 1. H18E-3: combase_winrt_co_ext (CoCancelCall / CoTestCancel)
 * ================================================================== */
static const GUID kIID_ICancelMethodCalls = { 0x00000029, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef struct CancelMock CancelMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(CancelMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(CancelMock *);
    ULONG   (WINAPI *Release)(CancelMock *);
    HRESULT (WINAPI *Cancel)(CancelMock *, ULONG);
    HRESULT (WINAPI *TestCancel)(CancelMock *);
} CancelMockVtbl;
struct CancelMock {
    const CancelMockVtbl *vt;
    LONG refs;
    int qi_calls;
    int bad_iid;
    int canceled;
};
static HRESULT WINAPI cm_qi(CancelMock *s, REFIID riid, void **ppv)
{
    s->qi_calls++;
    if (!ptr_on_current_stack(riid)) s->bad_iid++;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_ICancelMethodCalls)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI cm_ar(CancelMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI cm_rel(CancelMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI cm_cancel(CancelMock *s, ULONG t) { (void)t; s->canceled = 1; return S_OK; }
static HRESULT WINAPI cm_test(CancelMock *s) { return s->canceled ? (HRESULT)0x80010002 : (HRESULT)0x00000000; }
static const CancelMockVtbl g_cm_vt = { cm_qi, cm_ar, cm_rel, cm_cancel, cm_test };

static void test_h18e3_combase_cancel(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (!hcb) hcb = LoadLibraryA("ole32.dll");
    CHECK(hcb != NULL, "load combase/ole32");
    if (!hcb) return;
    typedef HRESULT (WINAPI *pSet)(IUnknown *);
    typedef HRESULT (WINAPI *pCancel)(DWORD, ULONG);
    typedef HRESULT (WINAPI *pTest)(void);
    pSet fSet = (pSet)(void *)GetProcAddress(hcb, "CoSetCancelObject");
    pCancel fCancel = (pCancel)(void *)GetProcAddress(hcb, "CoCancelCall");
    pTest fTest = (pTest)(void *)GetProcAddress(hcb, "CoTestCancel");
    CHECK(fSet && fCancel && fTest, "resolve CoSetCancelObject/CoCancelCall/CoTestCancel");
    if (!fSet || !fCancel || !fTest) return;

    CancelMock cm = { &g_cm_vt, 1, 0, 0, 0 };
    CHECK(fSet((IUnknown *)&cm) == S_OK, "CoSetCancelObject(set)");
    (void)fTest();
    CHECK(fCancel(0, 0) == S_OK, "CoCancelCall(0, 0)");
    CHECK(fSet(NULL) == S_OK, "CoSetCancelObject(NULL)");
    CHECK(cm.qi_calls >= 2 && cm.bad_iid == 0,
          "H18E-3 combase cancel QI stack IID: calls=%d bad=%d", cm.qi_calls, cm.bad_iid);
}

/* ==================================================================
 * 2. H18E-3: marshal.cpp (CoGetMarshalSizeMax / CoMarshalInterface / CoDisconnectObject)
 * ================================================================== */
typedef struct MarshalMock MarshalMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MarshalMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MarshalMock *);
    ULONG   (WINAPI *Release)(MarshalMock *);
} MarshalMockVtbl;
struct MarshalMock {
    const MarshalMockVtbl *vt;
    LONG refs;
    int qi_calls;
    int bad_iid;
};
static HRESULT WINAPI mm_qi(MarshalMock *s, REFIID riid, void **ppv)
{
    s->qi_calls++;
    if (!ptr_on_current_stack(riid)) s->bad_iid++;
    if (IsEqualGUID(riid, &IID_IUnknown)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mm_ar(MarshalMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI mm_rel(MarshalMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static const MarshalMockVtbl g_mm_vt = { mm_qi, mm_ar, mm_rel };

static void test_h18e3_marshal(void)
{
    MarshalMock mm = { &g_mm_vt, 1, 0, 0 };
    ULONG sz = 0;
    HRESULT hr = CoGetMarshalSizeMax(&sz, &IID_IUnknown, (IUnknown *)&mm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    CHECK(SUCCEEDED(hr) && sz > 0, "CoGetMarshalSizeMax hr=0x%08lx sz=%lu", (unsigned long)hr, (unsigned long)sz);

    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
    CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal hr=0x%08lx", (unsigned long)hr);
    if (stm) {
        hr = CoMarshalInterface(stm, &IID_IUnknown, (IUnknown *)&mm, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
        CHECK(SUCCEEDED(hr), "CoMarshalInterface hr=0x%08lx", (unsigned long)hr);
        LARGE_INTEGER z = { { 0, 0 } };
        IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
        CoReleaseMarshalData(stm);
        IStream_Release(stm);
    }
    hr = CoDisconnectObject((IUnknown *)&mm, 0);
    CHECK(SUCCEEDED(hr), "CoDisconnectObject hr=0x%08lx", (unsigned long)hr);
    CHECK(mm.qi_calls >= 4 && mm.bad_iid == 0,
          "H18E-3 marshal QI stack IID: calls=%d bad=%d", mm.qi_calls, mm.bad_iid);
}

/* ==================================================================
 * 3. H18E-3: ole32_oleobj.cpp (OleCreate -> IOleObject/IPersistStorage/IOleCache)
 * ================================================================== */
static const GUID kCLSID_H18OleObj = { 0x18144031, 0x1234, 0x5678, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x31 } };

typedef struct OleObjMock OleObjMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(OleObjMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(OleObjMock *);
    ULONG   (WINAPI *Release)(OleObjMock *);
    HRESULT (WINAPI *GetClassID)(OleObjMock *, CLSID *);
    HRESULT (WINAPI *IsDirty)(OleObjMock *);
    HRESULT (WINAPI *InitNew)(OleObjMock *, IStorage *);
    HRESULT (WINAPI *Load)(OleObjMock *, IStorage *);
    HRESULT (WINAPI *Save)(OleObjMock *, IStorage *, BOOL);
    HRESULT (WINAPI *SaveCompleted)(OleObjMock *, IStorage *);
    HRESULT (WINAPI *HandsOffStorage)(OleObjMock *);
} OleObjMockVtbl;
struct OleObjMock {
    const OleObjMockVtbl *vt;
    LONG refs;
    int qi_calls;
    int bad_iid;
};
static const GUID kIID_IRunnableObject = { 0x00000126, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static HRESULT WINAPI oo_qi(OleObjMock *s, REFIID riid, void **ppv)
{
    /* OleRun (src/ole32_ole.cpp) queries IID_IRunnableObject outside this slice's allowlist. */
    if (!IsEqualGUID(riid, &kIID_IRunnableObject)) {
        s->qi_calls++;
        if (!ptr_on_current_stack(riid)) s->bad_iid++;
    }
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IPersistStorage)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI oo_ar(OleObjMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI oo_rel(OleObjMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI oo_gcid(OleObjMock *s, CLSID *c) { (void)s; *c = kCLSID_H18OleObj; return S_OK; }
static HRESULT WINAPI oo_dirty(OleObjMock *s) { (void)s; return S_FALSE; }
static HRESULT WINAPI oo_initnew(OleObjMock *s, IStorage *stg) { (void)s; (void)stg; return S_OK; }
static HRESULT WINAPI oo_load(OleObjMock *s, IStorage *stg) { (void)s; (void)stg; return S_OK; }
static HRESULT WINAPI oo_save(OleObjMock *s, IStorage *stg, BOOL f) { (void)s; (void)stg; (void)f; return S_OK; }
static HRESULT WINAPI oo_savec(OleObjMock *s, IStorage *stg) { (void)s; (void)stg; return S_OK; }
static HRESULT WINAPI oo_ho(OleObjMock *s) { (void)s; return S_OK; }
static const OleObjMockVtbl g_oo_vt = { oo_qi, oo_ar, oo_rel, oo_gcid, oo_dirty, oo_initnew, oo_load, oo_save, oo_savec, oo_ho };

typedef struct OleCFMock OleCFMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(OleCFMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(OleCFMock *);
    ULONG   (WINAPI *Release)(OleCFMock *);
    HRESULT (WINAPI *CreateInstance)(OleCFMock *, IUnknown *, REFIID, void **);
    HRESULT (WINAPI *LockServer)(OleCFMock *, BOOL);
} OleCFMockVtbl;
struct OleCFMock {
    const OleCFMockVtbl *vt;
    LONG refs;
    OleObjMock *obj;
};
static HRESULT WINAPI ocf_qi(OleCFMock *s, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI ocf_ar(OleCFMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI ocf_rel(OleCFMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI ocf_ci(OleCFMock *s, IUnknown *outer, REFIID riid, void **ppv)
{
    if (outer) return CLASS_E_NOAGGREGATION;
    return s->obj->vt->QueryInterface(s->obj, riid, ppv);
}
static HRESULT WINAPI ocf_ls(OleCFMock *s, BOOL f) { (void)s; (void)f; return S_OK; }
static const OleCFMockVtbl g_ocf_vt = { ocf_qi, ocf_ar, ocf_rel, ocf_ci, ocf_ls };

static void test_h18e3_oleobj(void)
{
    OleObjMock obj = { &g_oo_vt, 1, 0, 0 };
    OleCFMock cf = { &g_ocf_vt, 1, &obj };
    DWORD reg = 0;
    HRESULT hr = CoRegisterClassObject(&kCLSID_H18OleObj, (IUnknown *)&cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &reg);
    CHECK(SUCCEEDED(hr), "CoRegisterClassObject hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr)) return;

    IStorage *stg = NULL;
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile hr=0x%08lx", (unsigned long)hr);
    if (stg) {
        MarshalMock site = { &g_mm_vt, 1, 0, 0 };
        IUnknown *out = NULL;
        hr = OleCreate(&kCLSID_H18OleObj, &IID_IUnknown, OLERENDER_DRAW, NULL, (IOleClientSite *)&site, stg, (void **)&out);
        CHECK(SUCCEEDED(hr) && out != NULL, "OleCreate hr=0x%08lx", (unsigned long)hr);
        if (out) IUnknown_Release(out);
        IStorage_Release(stg);
    }
    CoRevokeClassObject(reg);
    CHECK(obj.qi_calls >= 3 && obj.bad_iid == 0,
          "H18E-3 ole32_oleobj QI stack IID: calls=%d bad=%d", obj.qi_calls, obj.bad_iid);
}

/* ==================================================================
 * 4. H18E-3: oleaut32.cpp (VariantChangeType QI + IDispatch::Invoke)
 * ================================================================== */
typedef struct DispMock DispMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DispMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(DispMock *);
    ULONG   (WINAPI *Release)(DispMock *);
    HRESULT (WINAPI *GetTypeInfoCount)(DispMock *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(DispMock *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(DispMock *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(DispMock *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
} DispMockVtbl;
struct DispMock {
    const DispMockVtbl *vt;
    LONG refs;
    int qi_calls;
    int inv_calls;
    int bad_iid;
};
static HRESULT WINAPI dm_qi(DispMock *s, REFIID riid, void **ppv)
{
    s->qi_calls++;
    if (!ptr_on_current_stack(riid)) s->bad_iid++;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dm_ar(DispMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI dm_rel(DispMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI dm_gtic(DispMock *s, UINT *c) { (void)s; *c = 0; return S_OK; }
static HRESULT WINAPI dm_gti(DispMock *s, UINT i, LCID l, ITypeInfo **o) { (void)s; (void)i; (void)l; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI dm_gid(DispMock *s, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)s; (void)r; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI dm_inv(DispMock *s, DISPID id, REFIID riid, LCID l, WORD f, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *ae)
{
    (void)id; (void)l; (void)f; (void)dp; (void)ei; (void)ae;
    s->inv_calls++;
    if (!ptr_on_current_stack(riid)) s->bad_iid++;
    if (res) { VariantInit(res); V_VT(res) = VT_I4; V_I4(res) = 42; }
    return S_OK;
}
static const DispMockVtbl g_dm_vt = { dm_qi, dm_ar, dm_rel, dm_gtic, dm_gti, dm_gid, dm_inv };

static void test_h18e3_oleaut(void)
{
    DispMock dm = { &g_dm_vt, 1, 0, 0, 0 };
    VARIANT src, dst;
    VariantInit(&src); VariantInit(&dst);
    V_VT(&src) = VT_UNKNOWN;
    V_UNKNOWN(&src) = (IUnknown *)&dm;
    dm_ar(&dm);
    HRESULT hr = VariantChangeType(&dst, &src, 0, VT_DISPATCH);
    CHECK(hr == S_OK && V_VT(&dst) == VT_DISPATCH, "VariantChangeType(VT_UNKNOWN->VT_DISPATCH) hr=0x%08lx", (unsigned long)hr);
    VariantClear(&dst);
    VariantClear(&src);

    VariantInit(&src); VariantInit(&dst);
    V_VT(&src) = VT_DISPATCH;
    V_DISPATCH(&src) = (IDispatch *)&dm;
    dm_ar(&dm);
    hr = VariantChangeType(&dst, &src, 0, VT_I4);
    CHECK(hr == S_OK && V_VT(&dst) == VT_I4 && V_I4(&dst) == 42, "VariantChangeType(VT_DISPATCH->VT_I4) hr=0x%08lx val=%ld", (unsigned long)hr, (long)V_I4(&dst));
    VariantClear(&dst);
    VariantClear(&src);

    CHECK(dm.qi_calls >= 1 && dm.inv_calls >= 1 && dm.bad_iid == 0,
          "H18E-3 oleaut32 stack IID: qi=%d inv=%d bad=%d", dm.qi_calls, dm.inv_calls, dm.bad_iid);
}

/* ==================================================================
 * 5. H18E-3: oleaut32_typelib.cpp (PSOAStubBuffer::Connect + ITypeInfo::Invoke)
 * ================================================================== */
static const GUID kCLSID_PSOAInterface = { 0x00020424, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IPSFactoryBuffer = { 0xD5F569D0, 0x593B, 0x101A, { 0xB5,0x69,0x08,0x00,0x2B,0x2D,0xBF,0x7A } };

typedef struct IPSF_t IPSF_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IPSF_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPSF_t *);
    ULONG   (WINAPI *Release)(IPSF_t *);
    HRESULT (WINAPI *CreateProxy)(IPSF_t *, IUnknown *, REFIID, void **, void **);
    HRESULT (WINAPI *CreateStub)(IPSF_t *, REFIID, IUnknown *, void **);
} IPSF_vtbl;
struct IPSF_t { const IPSF_vtbl *vt; };

typedef struct IStub_t IStub_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IStub_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IStub_t *);
    ULONG   (WINAPI *Release)(IStub_t *);
    HRESULT (WINAPI *Connect)(IStub_t *, IUnknown *);
    void    (WINAPI *Disconnect)(IStub_t *);
} IStub_vtbl;
struct IStub_t { const IStub_vtbl *vt; };

static void make_minimal_tlb_path(WCHAR *out_path, DWORD cch, const WCHAR *tag)
{
    WCHAR tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(out_path, cch, L"%sh18_oleiid_%lu_%s.tlb", tmp, (unsigned long)GetCurrentProcessId(), tag);
}

static HRESULT create_disp_tlb(const WCHAR *path, const GUID *lib_guid, const GUID *disp_guid)
{
    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, path, &ctl);
    if (FAILED(hr) || !ctl) return hr;
    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"H18TestLib");
    ICreateTypeLib2_SetGuid(ctl, (GUID *)lib_guid);
    ICreateTypeLib2_SetVersion(ctl, 1, 0);

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IH18Disp", TKIND_DISPATCH, &cti);
    if (SUCCEEDED(hr) && cti) {
        ICreateTypeInfo_SetGuid(cti, (GUID *)disp_guid);
        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 100;
        fd.funckind = FUNC_DISPATCH;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_I4;
        ICreateTypeInfo_AddFuncDesc(cti, 0, &fd);
        LPOLESTR fn_names[1] = { (LPOLESTR)L"Ping" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 0, fn_names, 1);
        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }
    hr = ICreateTypeLib2_SaveAllChanges(ctl);
    ICreateTypeLib2_Release(ctl);
    return hr;
}

static void test_h18e3_typelib(void)
{
    /* 5a: PSOAStubBuffer::Connect passing host-heap iid_ */
    IPSF_t *psf = NULL;
    HRESULT hr = CoGetClassObject(&kCLSID_PSOAInterface, CLSCTX_INPROC_SERVER, NULL, &kIID_IPSFactoryBuffer, (void **)&psf);
    CHECK(SUCCEEDED(hr) && psf != NULL, "CoGetClassObject(CLSID_PSOAInterface) hr=0x%08lx", (unsigned long)hr);
    if (psf) {
        DispMock dm = { &g_dm_vt, 1, 0, 0, 0 };
        IStub_t *stub = NULL;
        hr = psf->vt->CreateStub(psf, &IID_IDispatch, (IUnknown *)&dm, (void **)&stub);
        CHECK(SUCCEEDED(hr) && stub != NULL, "PSOA CreateStub hr=0x%08lx", (unsigned long)hr);
        if (stub) {
            hr = stub->vt->Connect(stub, (IUnknown *)&dm);
            CHECK(SUCCEEDED(hr), "PSOAStubBuffer::Connect hr=0x%08lx", (unsigned long)hr);
            stub->vt->Disconnect(stub);
            stub->vt->Release(stub);
        }
        psf->vt->Release(psf);
        CHECK(dm.qi_calls >= 1 && dm.bad_iid == 0,
              "H18E-3 PSOAStubBuffer::Connect stack IID: qi=%d bad=%d", dm.qi_calls, dm.bad_iid);
    }

    /* 5b: ITypeInfo::Invoke on TKIND_DISPATCH (IID_IDispatch_ + null_iid) */
    WCHAR tlb_path[MAX_PATH];
    make_minimal_tlb_path(tlb_path, MAX_PATH, L"disp");
    static const GUID kLibG = { 0x18144051, 1, 2, { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x51 } };
    static const GUID kDispG = { 0x18144052, 1, 2, { 0x10,0x20,0x30,0x40,0x50,0x60,0x70,0x52 } };
    hr = create_disp_tlb(tlb_path, &kLibG, &kDispG);
    CHECK(SUCCEEDED(hr), "create_disp_tlb hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        ITypeLib *tl = NULL;
        hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl);
        CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLibEx(disp) hr=0x%08lx", (unsigned long)hr);
        if (tl) {
            ITypeInfo *ti = NULL;
            hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
            CHECK(SUCCEEDED(hr) && ti != NULL, "GetTypeInfo(0) hr=0x%08lx", (unsigned long)hr);
            if (ti) {
                DispMock dm = { &g_dm_vt, 1, 0, 0, 0 };
                DISPPARAMS dp = { NULL, NULL, 0, 0 };
                VARIANT res; VariantInit(&res);
                hr = ITypeInfo_Invoke(ti, &dm, 100, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                CHECK(hr == S_OK && V_VT(&res) == VT_I4 && V_I4(&res) == 42,
                      "ITypeInfo::Invoke(disp) hr=0x%08lx val=%ld", (unsigned long)hr, (long)V_I4(&res));
                VariantClear(&res);
                CHECK(dm.qi_calls >= 1 && dm.inv_calls >= 1 && dm.bad_iid == 0,
                      "H18E-3 typelib Invoke stack IID: qi=%d inv=%d bad=%d", dm.qi_calls, dm.inv_calls, dm.bad_iid);
                ITypeInfo_Release(ti);
            }
            ITypeLib_Release(tl);
        }
        DeleteFileW(tlb_path);
    }
}

/* ==================================================================
 * 6. H18E-3: winrt.cpp (SetRestrictedErrorInfo / GetRestrictedErrorInfo)
 * ================================================================== */
static const GUID kIID_IRestrictedErrorInfo = { 0x82BA7092, 0x4C88, 0x427D, { 0xA7,0xBC,0x16,0xDD,0x93,0xFE,0xB6,0x7E } };

typedef struct ReiMock ReiMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(ReiMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ReiMock *);
    ULONG   (WINAPI *Release)(ReiMock *);
    HRESULT (WINAPI *GetErrorDetails)(ReiMock *, BSTR *, HRESULT *, BSTR *, BSTR *);
    HRESULT (WINAPI *GetReference)(ReiMock *, BSTR *);
} ReiMockVtbl;
struct ReiMock {
    const ReiMockVtbl *vt;
    LONG refs;
    int qi_calls;
    int bad_iid;
};
static HRESULT WINAPI rm_qi(ReiMock *s, REFIID riid, void **ppv)
{
    s->qi_calls++;
    if (!ptr_on_current_stack(riid)) s->bad_iid++;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IErrorInfo) || IsEqualGUID(riid, &kIID_IRestrictedErrorInfo)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI rm_ar(ReiMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI rm_rel(ReiMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI rm_det(ReiMock *s, BSTR *d, HRESULT *e, BSTR *r, BSTR *c)
{
    (void)s;
    if (d) *d = SysAllocString(L"err");
    if (e) *e = E_FAIL;
    if (r) *r = SysAllocString(L"rerr");
    if (c) *c = NULL;
    return S_OK;
}
static HRESULT WINAPI rm_ref(ReiMock *s, BSTR *r) { (void)s; if (r) *r = NULL; return S_OK; }
static const ReiMockVtbl g_rm_vt = { rm_qi, rm_ar, rm_rel, rm_det, rm_ref };

static void test_h18e3_winrt(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "load combase.dll for winrt");
    if (!hcb) return;
    typedef HRESULT (WINAPI *pSetREI)(IUnknown *);
    typedef HRESULT (WINAPI *pGetREI)(IUnknown **);
    pSetREI fSet = (pSetREI)(void *)GetProcAddress(hcb, "SetRestrictedErrorInfo");
    pGetREI fGet = (pGetREI)(void *)GetProcAddress(hcb, "GetRestrictedErrorInfo");
    CHECK(fSet && fGet, "resolve SetRestrictedErrorInfo/GetRestrictedErrorInfo");
    if (!fSet || !fGet) return;

    ReiMock rm = { &g_rm_vt, 1, 0, 0 };
    CHECK(fSet((IUnknown *)&rm) == S_OK, "SetRestrictedErrorInfo");
    IUnknown *got = NULL;
    CHECK(fGet(&got) == S_OK && got == (IUnknown *)&rm, "GetRestrictedErrorInfo");
    if (got) IUnknown_Release(got);
    CHECK(rm.qi_calls >= 2 && rm.bad_iid == 0,
          "H18E-3 winrt Set/GetRestrictedErrorInfo stack IID: calls=%d bad=%d", rm.qi_calls, rm.bad_iid);
}

/* ==================================================================
 * 7. H18E-3 + H18E-12: qmgr.cpp (BITS callback stack IID, AddFileSet > 65536, > 4 MiB job reload)
 * ================================================================== */
static const GUID kCLSID_BCM  = { 0x4991D34B, 0x80A1, 0x4291, { 0x83,0xB6,0x33,0x28,0x36,0x6B,0x90,0x97 } };
static const GUID kIID_IBCM   = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89,0x7C,0xDA,0xA1,0xB7,0x8C,0xEE,0x7C } };
static const GUID kIID_IBCCb  = { 0x97EA99C7, 0x0186, 0x4AD4, { 0x8D,0xF9,0xC5,0xB4,0xE0,0xED,0x6B,0x22 } };

typedef struct { LPWSTR RemoteName; LPWSTR LocalName; } BG_FILE_INFO_T;

typedef struct IMyEnumF_t IMyEnumF_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyEnumF_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyEnumF_t *);
    ULONG   (WINAPI *Release)(IMyEnumF_t *);
    HRESULT (WINAPI *Next)(IMyEnumF_t *, ULONG, void **, ULONG *);
    HRESULT (WINAPI *Skip)(IMyEnumF_t *, ULONG);
    HRESULT (WINAPI *Reset)(IMyEnumF_t *);
    HRESULT (WINAPI *Clone)(IMyEnumF_t *, IMyEnumF_t **);
    HRESULT (WINAPI *GetCount)(IMyEnumF_t *, ULONG *);
} IMyEnumF_vtbl;
struct IMyEnumF_t { const IMyEnumF_vtbl *vt; };

typedef struct IMyBCJ_t IMyBCJ_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyBCJ_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyBCJ_t *);
    ULONG   (WINAPI *Release)(IMyBCJ_t *);
    HRESULT (WINAPI *AddFileSet)(IMyBCJ_t *, ULONG, BG_FILE_INFO_T *);
    HRESULT (WINAPI *AddFile)(IMyBCJ_t *, LPCWSTR, LPCWSTR);
    HRESULT (WINAPI *EnumFiles)(IMyBCJ_t *, IMyEnumF_t **);
    HRESULT (WINAPI *Suspend)(IMyBCJ_t *);
    HRESULT (WINAPI *Resume)(IMyBCJ_t *);
    HRESULT (WINAPI *Cancel)(IMyBCJ_t *);
    HRESULT (WINAPI *Complete)(IMyBCJ_t *);
    HRESULT (WINAPI *GetId)(IMyBCJ_t *, GUID *);
    HRESULT (WINAPI *GetType)(IMyBCJ_t *, DWORD *);
    HRESULT (WINAPI *GetProgress)(IMyBCJ_t *, void *);
    HRESULT (WINAPI *GetTimes)(IMyBCJ_t *, void *);
    HRESULT (WINAPI *GetState)(IMyBCJ_t *, DWORD *);
    HRESULT (WINAPI *GetError)(IMyBCJ_t *, void **);
    HRESULT (WINAPI *GetOwner)(IMyBCJ_t *, LPWSTR *);
    HRESULT (WINAPI *SetDisplayName)(IMyBCJ_t *, LPCWSTR);
    HRESULT (WINAPI *GetDisplayName)(IMyBCJ_t *, LPWSTR *);
    HRESULT (WINAPI *SetDescription)(IMyBCJ_t *, LPCWSTR);
    HRESULT (WINAPI *GetDescription)(IMyBCJ_t *, LPWSTR *);
    HRESULT (WINAPI *SetPriority)(IMyBCJ_t *, DWORD);
    HRESULT (WINAPI *GetPriority)(IMyBCJ_t *, DWORD *);
    HRESULT (WINAPI *SetNotifyFlags)(IMyBCJ_t *, ULONG);
    HRESULT (WINAPI *GetNotifyFlags)(IMyBCJ_t *, ULONG *);
    HRESULT (WINAPI *SetNotifyInterface)(IMyBCJ_t *, IUnknown *);
} IMyBCJ_vtbl;
struct IMyBCJ_t { const IMyBCJ_vtbl *vt; };

typedef struct IMyBCM_t IMyBCM_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyBCM_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMyBCM_t *);
    ULONG   (WINAPI *Release)(IMyBCM_t *);
    HRESULT (WINAPI *CreateJob)(IMyBCM_t *, LPCWSTR, DWORD, GUID *, IMyBCJ_t **);
    HRESULT (WINAPI *GetJob)(IMyBCM_t *, const GUID *, IMyBCJ_t **);
} IMyBCM_vtbl;
struct IMyBCM_t { const IMyBCM_vtbl *vt; };

typedef struct BitsCbMock BitsCbMock;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(BitsCbMock *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(BitsCbMock *);
    ULONG   (WINAPI *Release)(BitsCbMock *);
    HRESULT (WINAPI *JobTransferred)(BitsCbMock *, IMyBCJ_t *);
    HRESULT (WINAPI *JobError)(BitsCbMock *, IMyBCJ_t *, void *);
    HRESULT (WINAPI *JobModification)(BitsCbMock *, IMyBCJ_t *, DWORD);
} BitsCbMockVtbl;
struct BitsCbMock {
    const BitsCbMockVtbl *vt;
    LONG refs;
    HANDLE ev;
    volatile LONG qi_calls;
    volatile LONG bad_iid;
    volatile LONG transferred;
};
static HRESULT WINAPI bcb_qi(BitsCbMock *s, REFIID riid, void **ppv)
{
    InterlockedIncrement(&s->qi_calls);
    if (!ptr_on_current_stack(riid)) InterlockedIncrement(&s->bad_iid);
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &kIID_IBCCb)) {
        InterlockedIncrement(&s->refs);
        *ppv = s;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI bcb_ar(BitsCbMock *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI bcb_rel(BitsCbMock *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI bcb_xfer(BitsCbMock *s, IMyBCJ_t *j) { (void)j; InterlockedIncrement(&s->transferred); SetEvent(s->ev); return S_OK; }
static HRESULT WINAPI bcb_err(BitsCbMock *s, IMyBCJ_t *j, void *e) { (void)j; (void)e; SetEvent(s->ev); return S_OK; }
static HRESULT WINAPI bcb_mod(BitsCbMock *s, IMyBCJ_t *j, DWORD r) { (void)s; (void)j; (void)r; return S_OK; }
static const BitsCbMockVtbl g_bcb_vt = { bcb_qi, bcb_ar, bcb_rel, bcb_xfer, bcb_err, bcb_mod };

static void test_h18_qmgr(void)
{
    IMyBCM_t *mgr = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_BCM, NULL, CLSCTX_LOCAL_SERVER, &kIID_IBCM, (void **)&mgr);
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(BITS) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    /* 7a: H18E-3 BITS callback stack IID */
    WCHAR tmp[MAX_PATH], src_path[MAX_PATH], dst_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(src_path, MAX_PATH, L"%sh18_bits_src_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    _snwprintf(dst_path, MAX_PATH, L"%sh18_bits_dst_%lu.bin", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(src_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, "bits18", 6, &wr, NULL);
        CloseHandle(hf);
    }

    GUID jid1 = { 0 };
    IMyBCJ_t *job1 = NULL;
    hr = mgr->vt->CreateJob(mgr, L"H18BitsCb", 0, &jid1, &job1);
    CHECK(SUCCEEDED(hr) && job1 != NULL, "BITS CreateJob(cb) hr=0x%08lx", (unsigned long)hr);
    if (job1) {
        BitsCbMock cb = { &g_bcb_vt, 1, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 0, 0 };
        CHECK(job1->vt->AddFile(job1, src_path, dst_path) == S_OK, "BITS AddFile(local)");
        CHECK(job1->vt->SetNotifyInterface(job1, (IUnknown *)&cb) == S_OK, "BITS SetNotifyInterface");
        CHECK(job1->vt->SetNotifyFlags(job1, 1 /* BG_NOTIFY_JOB_TRANSFERRED */ | 2 /* ERROR */) == S_OK, "BITS SetNotifyFlags");
        CHECK(job1->vt->Resume(job1) == S_OK, "BITS Resume");
        /* Pump STA messages while waiting for callback */
        DWORD deadline = GetTickCount() + 4000;
        while (WaitForSingleObject(cb.ev, 10) == WAIT_TIMEOUT && (int)(deadline - GetTickCount()) > 0) {
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&m);
                DispatchMessageW(&m);
            }
        }
        CHECK(cb.qi_calls >= 1 && cb.bad_iid == 0,
              "H18E-3 qmgr callback QI stack IID: calls=%ld bad=%ld xfer=%ld",
              (long)cb.qi_calls, (long)cb.bad_iid, (long)cb.transferred);
        job1->vt->SetNotifyInterface(job1, NULL);
        job1->vt->Cancel(job1);
        job1->vt->Release(job1);
        CloseHandle(cb.ev);
    }
    DeleteFileW(src_path);
    DeleteFileW(dst_path);

    /* 7b: H18E-12 AddFileSet(65537) + >4 MiB / >4096-file job persistence & reload */
    GUID jid2 = { 0 };
    IMyBCJ_t *job2 = NULL;
    hr = mgr->vt->CreateJob(mgr, L"H18BitsBig", 0, &jid2, &job2);
    CHECK(SUCCEEDED(hr) && job2 != NULL, "BITS CreateJob(big) hr=0x%08lx", (unsigned long)hr);
    if (job2) {
        const ULONG nfiles = 65537u;
        BG_FILE_INFO_T *arr = (BG_FILE_INFO_T *)VirtualAlloc(NULL, (SIZE_T)nfiles * sizeof(BG_FILE_INFO_T),
                                                             MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(arr != NULL, "VirtualAlloc(65537 BG_FILE_INFO)");
        if (arr) {
            for (ULONG i = 0; i < nfiles; i++) {
                arr[i].RemoteName = (LPWSTR)L"http://example.invalid/h18/file.bin";
                arr[i].LocalName  = (LPWSTR)L"C:\\h18_bits_big_out.bin";
            }
            hr = job2->vt->AddFileSet(job2, nfiles, arr);
            CHECK(hr == S_OK, "H18E-12 BITS AddFileSet(65537) hr=0x%08lx", (unsigned long)hr);
            VirtualFree(arr, 0, MEM_RELEASE);
        }
        /* Trigger bits_mutate_job -> bits_read_job_file on the >4 MiB, 65537-file persisted job! */
        if (hr == S_OK) {
            CHECK(job2->vt->SetDescription(job2, L"reloaded_big_job") == S_OK,
                  "H18E-12 BITS SetDescription after >4 MiB persist");
            IMyEnumF_t *ef = NULL;
            hr = job2->vt->EnumFiles(job2, &ef);
            CHECK(hr == S_OK && ef != NULL, "BITS EnumFiles hr=0x%08lx", (unsigned long)hr);
            if (ef) {
                ULONG cnt = 0;
                CHECK(ef->vt->GetCount(ef, &cnt) == S_OK && cnt == nfiles,
                      "H18E-12 BITS EnumFiles count=%lu expected=%lu", (unsigned long)cnt, (unsigned long)nfiles);
                ef->vt->Release(ef);
            }
        }
        job2->vt->Cancel(job2);
        job2->vt->Release(job2);
    }
    mgr->vt->Release(mgr);
}

/* ==================================================================
 * 8. H18E-12: combase_winrt_co_ext.cpp (CoGetModuleType pe_off > 256 MiB)
 * ================================================================== */
static void test_h18e12_combase_pe_off(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (!hcb) hcb = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *pGetModType)(LPCWSTR, int *);
    pGetModType fGetModType = hcb ? (pGetModType)(void *)GetProcAddress(hcb, "CoGetModuleType") : NULL;
    CHECK(fGetModType != NULL, "resolve CoGetModuleType");
    if (!fGetModType) return;

    WCHAR tmp[MAX_PATH], pe_path[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    _snwprintf(pe_path, MAX_PATH, L"%sh18_big_peoff_%lu.exe", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(pe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create sparse PE file");
    if (hf != INVALID_HANDLE_VALUE) {
        BYTE dos[64];
        memset(dos, 0, sizeof(dos));
        dos[0] = 'M'; dos[1] = 'Z';
        DWORD pe_off = 0x10001000u; /* 256 MiB + 4 KiB */
        memcpy(dos + 60, &pe_off, 4);
        DWORD wr = 0;
        WriteFile(hf, dos, sizeof(dos), &wr, NULL);
        LARGE_INTEGER pos;
        pos.QuadPart = (LONGLONG)pe_off;
        SetFilePointerEx(hf, pos, NULL, FILE_BEGIN);
        BYTE pe_hdr[6] = { 'P', 'E', 0, 0, 0x64, 0x86 }; /* IMAGE_FILE_MACHINE_AMD64 */
        WriteFile(hf, pe_hdr, sizeof(pe_hdr), &wr, NULL);
        CloseHandle(hf);

        int mtype = 0;
        HRESULT hr = fGetModType(pe_path, &mtype);
        CHECK(hr == S_OK && mtype == 2, "H18E-12 CoGetModuleType(pe_off=256MiB+4KiB) hr=0x%08lx type=%d", (unsigned long)hr, mtype);

        /* Negative e_lfanew (0x80000000) must still fail with ERROR_BAD_EXE_FORMAT */
        hf = CreateFileW(pe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD neg_off = 0x80000000u;
            memcpy(dos + 60, &neg_off, 4);
            WriteFile(hf, dos, sizeof(dos), &wr, NULL);
            CloseHandle(hf);
            mtype = 99;
            hr = fGetModType(pe_path, &mtype);
            CHECK(hr == (HRESULT)0x800700C1 && mtype == 0,
                  "CoGetModuleType(neg e_lfanew) hr=0x%08lx type=%d", (unsigned long)hr, mtype);
        }
        DeleteFileW(pe_path);
    }
}

/* ==================================================================
 * 9. H18E-12: combase_proxy_ext.cpp (HSTRING_UserSize64 > 16M chars + NdrpFindInterface > 4096)
 * ================================================================== */
typedef struct {
    UINT32 flags;
    UINT32 len;
    UINT32 reserved[2];
    const WCHAR *buf;
} HSTR_HDR_T;

typedef struct {
    const GUID *piid;
    const void *pServerInfo;
    ULONG DispatchTableCount;
    const void *const *pDispatchTable;
} CIfSbufHdr_T;
typedef struct {
    CIfSbufHdr_T header;
    void *Vtbl[10];
} CIfSbufVtbl_T;
typedef struct {
    void *const *pProxyVtblList;
    CIfSbufVtbl_T *const *pStubVtblList;
    const char *const *pNamesArray;
    const GUID **pDelegatedIIDs;
    void *pIIDLookupRtn;
    USHORT TableSize;
    USHORT TableVersion;
    const GUID **pAsyncIIDLookup;
    LONG_PTR Filler2, Filler3, Filler4;
} ProxyFileInfo_T;

static void test_h18e12_combase_proxy(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "load combase.dll for proxy_ext");
    if (!hcb) return;

    /* 9a: HSTRING_UserSize64 > 16M WCHARs */
    typedef ULONG (WINAPI *pHSz64)(ULONG *, ULONG, void **);
    pHSz64 fHSz64 = (pHSz64)(void *)GetProcAddress(hcb, "HSTRING_UserSize64");
    CHECK(fHSz64 != NULL, "resolve HSTRING_UserSize64");
    if (fHSz64) {
        const UINT32 big_chars = (16u << 20) + 1u; /* 16,777,217 WCHARs (~32 MiB + 2B) */
        WCHAR *wbuf = (WCHAR *)VirtualAlloc(NULL, (SIZE_T)(big_chars + 1u) * sizeof(WCHAR),
                                            MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
        CHECK(wbuf != NULL, "VirtualAlloc(32MiB HSTRING buf)");
        if (wbuf) {
            HSTR_HDR_T hdr = { 1u /* fast-pass */, big_chars, { 0, 0 }, wbuf };
            void *h = &hdr;
            ULONG flags = 0; /* MSHCTX_LOCAL -> wire size = 8 + big_chars*2 */
            ULONG sz = fHSz64(&flags, 0, &h);
            CHECK(sz == 8u + big_chars * 2u,
                  "H18E-12 HSTRING_UserSize64(16M+1 chars) got=%lu expected=%lu",
                  (unsigned long)sz, (unsigned long)(8u + big_chars * 2u));
            VirtualFree(wbuf, 0, MEM_RELEASE);
        }
    }

    /* 9b: NdrpFindInterface beyond 4096 ProxyFileInfo entries */
    typedef BOOL (WINAPI *pNdrFind)(const ProxyFileInfo_T **, const GUID *, const ProxyFileInfo_T **, LONG *);
    pNdrFind fNdrFind = (pNdrFind)(void *)GetProcAddress(hcb, "NdrpFindInterface");
    CHECK(fNdrFind != NULL, "resolve NdrpFindInterface");
    if (fNdrFind) {
        static const GUID kTargetIID = { 0x18144099, 0xABCD, 0x1234, { 1,2,3,4,5,6,7,9 } };
        CIfSbufVtbl_T sv;
        memset(&sv, 0, sizeof(sv));
        sv.header.piid = &kTargetIID;
        CIfSbufVtbl_T *sv_list[1] = { &sv };
        ProxyFileInfo_T empty_pf, hit_pf;
        memset(&empty_pf, 0, sizeof(empty_pf));
        memset(&hit_pf, 0, sizeof(hit_pf));
        hit_pf.pStubVtblList = sv_list;
        hit_pf.TableSize = 1;

        const ProxyFileInfo_T *list[4105];
        for (int i = 0; i < 4100; i++) list[i] = &empty_pf;
        list[4100] = &hit_pf;
        list[4101] = NULL;

        const ProxyFileInfo_T *found_pf = NULL;
        LONG found_idx = -1;
        BOOL ok = fNdrFind(list, &kTargetIID, &found_pf, &found_idx);
        CHECK(ok && found_pf == &hit_pf && found_idx == 0,
              "H18E-12 NdrpFindInterface(idx 4100 > 4096) ok=%d pf=%p idx=%ld", (int)ok, (void *)found_pf, (long)found_idx);
    }
}

/* ==================================================================
 * 10. H18E-12: oleaut32_record.cpp (GetRecordInfoFromTypeInfo > 1M fields)
 * ================================================================== */
typedef struct RecTIMock RecTIMock;
struct RecTIMock {
    const ITypeInfoVtbl *lpVtbl;
    LONG refs;
    TYPEATTR ta;
    VARDESC vd_static;
    VARDESC vd_child;
    RecTIMock **children;
    int nchildren;
};
static HRESULT WINAPI rti_qi(ITypeInfo *T, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITypeInfo)) { InterlockedIncrement(&((RecTIMock *)T)->refs); *o = T; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI rti_ar(ITypeInfo *T) { return (ULONG)InterlockedIncrement(&((RecTIMock *)T)->refs); }
static ULONG WINAPI rti_rel(ITypeInfo *T) { return (ULONG)InterlockedDecrement(&((RecTIMock *)T)->refs); }
static HRESULT WINAPI rti_gta(ITypeInfo *T, TYPEATTR **o) { *o = &((RecTIMock *)T)->ta; return S_OK; }
static HRESULT WINAPI rti_gtc(ITypeInfo *T, ITypeComp **o) { (void)T; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rti_gfd(ITypeInfo *T, UINT i, FUNCDESC **o) { (void)T; (void)i; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rti_gvd(ITypeInfo *T, UINT i, VARDESC **o)
{
    RecTIMock *m = (RecTIMock *)T;
    if (m->children) {
        m->vd_child.oInst = i * 4;
        m->vd_child.elemdescVar.tdesc.vt = VT_USERDEFINED;
        m->vd_child.elemdescVar.tdesc.hreftype = (HREFTYPE)(i + 1);
        *o = &m->vd_child;
    } else {
        *o = &m->vd_static;
    }
    return S_OK;
}
static HRESULT WINAPI rti_gn(ITypeInfo *T, MEMBERID id, BSTR *n, UINT mx, UINT *g)
{
    (void)T; (void)id;
    if (mx && n) n[0] = SysAllocString(L"f");
    if (g) *g = mx ? 1 : 0;
    return S_OK;
}
static HRESULT WINAPI rti_grt(ITypeInfo *T, UINT i, HREFTYPE *h) { (void)T; (void)i; *h = 0; return E_NOTIMPL; }
static HRESULT WINAPI rti_gitf(ITypeInfo *T, UINT i, INT *f) { (void)T; (void)i; *f = 0; return E_NOTIMPL; }
static HRESULT WINAPI rti_gid(ITypeInfo *T, LPOLESTR *n, UINT c, MEMBERID *m) { (void)T; (void)n; (void)c; (void)m; return E_NOTIMPL; }
static HRESULT WINAPI rti_inv(ITypeInfo *T, PVOID p, MEMBERID id, WORD f, DISPPARAMS *dp, VARIANT *r, EXCEPINFO *e, UINT *a) { (void)T; (void)p; (void)id; (void)f; (void)dp; (void)r; (void)e; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI rti_gdoc(ITypeInfo *T, MEMBERID id, BSTR *nm, BSTR *dc, DWORD *hc, BSTR *hf)
{
    (void)T; (void)id;
    if (nm) *nm = SysAllocString(L"BigRec");
    if (dc) *dc = NULL;
    if (hc) *hc = 0;
    if (hf) *hf = NULL;
    return S_OK;
}
static HRESULT WINAPI rti_gde(ITypeInfo *T, MEMBERID id, INVOKEKIND k, BSTR *d, BSTR *n, WORD *o) { (void)T; (void)id; (void)k; (void)d; (void)n; (void)o; return E_NOTIMPL; }
static HRESULT WINAPI rti_grti(ITypeInfo *T, HREFTYPE h, ITypeInfo **o)
{
    RecTIMock *m = (RecTIMock *)T;
    if (m->children && h >= 1 && (int)h <= m->nchildren) {
        RecTIMock *c = m->children[h - 1];
        InterlockedIncrement(&c->refs);
        *o = (ITypeInfo *)c;
        return S_OK;
    }
    *o = NULL;
    return TYPE_E_ELEMENTNOTFOUND;
}
static HRESULT WINAPI rti_aom(ITypeInfo *T, MEMBERID id, INVOKEKIND k, PVOID *p) { (void)T; (void)id; (void)k; *p = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rti_ci(ITypeInfo *T, IUnknown *u, REFIID r, PVOID *o) { (void)T; (void)u; (void)r; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI rti_gm(ITypeInfo *T, MEMBERID id, BSTR *m) { (void)T; (void)id; *m = NULL; return S_OK; }
static HRESULT WINAPI rti_gctl(ITypeInfo *T, ITypeLib **tl, UINT *i) { (void)T; *tl = NULL; *i = 0; return E_NOTIMPL; }
static void WINAPI rti_rta(ITypeInfo *T, TYPEATTR *a) { (void)T; (void)a; }
static void WINAPI rti_rfd(ITypeInfo *T, FUNCDESC *f) { (void)T; (void)f; }
static void WINAPI rti_rvd(ITypeInfo *T, VARDESC *v) { (void)T; (void)v; }

static const ITypeInfoVtbl g_rti_vt = {
    rti_qi, rti_ar, rti_rel, rti_gta, rti_gtc, rti_gfd, rti_gvd, rti_gn, rti_grt, rti_gitf,
    rti_gid, rti_inv, rti_gdoc, rti_gde, rti_grti, rti_aom, rti_ci, rti_gm, rti_gctl, rti_rta, rti_rfd, rti_rvd
};

static void test_h18e12_oleaut_record(void)
{
    /* 17 distinct child records × 65000 VAR_STATIC = 1,105,000 > MAX_FIELDS (1,048,576) */
    RecTIMock kids[17];
    RecTIMock *kid_ptrs[17];
    memset(kids, 0, sizeof(kids));
    for (int i = 0; i < 17; i++) {
        kids[i].lpVtbl = &g_rti_vt;
        kids[i].refs = 1;
        kids[i].ta.typekind = TKIND_RECORD;
        kids[i].ta.cbSizeInstance = 4;
        kids[i].ta.cVars = 65000;
        kids[i].ta.guid.Data1 = 0x18144100u + (DWORD)i;
        kids[i].vd_static.varkind = VAR_STATIC;
        kid_ptrs[i] = &kids[i];
    }
    RecTIMock outer;
    memset(&outer, 0, sizeof(outer));
    outer.lpVtbl = &g_rti_vt;
    outer.refs = 1;
    outer.ta.typekind = TKIND_RECORD;
    outer.ta.cbSizeInstance = 17 * 4;
    outer.ta.cVars = 17;
    outer.ta.guid.Data1 = 0x181441FFu;
    outer.vd_child.varkind = VAR_PERINSTANCE;
    outer.children = kid_ptrs;
    outer.nchildren = 17;

    IRecordInfo *ri = NULL;
    HRESULT hr = GetRecordInfoFromTypeInfo((ITypeInfo *)&outer, &ri);
    CHECK(hr == S_OK && ri != NULL, "H18E-12 GetRecordInfoFromTypeInfo(>1M vars) hr=0x%08lx", (unsigned long)hr);
    if (ri) IRecordInfo_Release(ri);
}

/* ==================================================================
 * 11. H18E-12: oleaut32_typelib.cpp (LoadTypeLibEx > 32 MiB + RegisterTypeLib > 65536 typeinfos)
 * ================================================================== */
typedef struct BigTLMock BigTLMock;
struct BigTLMock {
    const ITypeLibVtbl *lpVtbl;
    LONG refs;
    TLIBATTR tla;
    RecTIMock *enum_ti;
    RecTIMock *disp_ti;
    UINT count;
    UINT last_idx_visited;
};
static HRESULT WINAPI btl_qi(ITypeLib *T, REFIID r, void **o)
{
    if (IsEqualGUID(r, &IID_IUnknown) || IsEqualGUID(r, &IID_ITypeLib)) { InterlockedIncrement(&((BigTLMock *)T)->refs); *o = T; return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI btl_ar(ITypeLib *T) { return (ULONG)InterlockedIncrement(&((BigTLMock *)T)->refs); }
static ULONG WINAPI btl_rel(ITypeLib *T) { return (ULONG)InterlockedDecrement(&((BigTLMock *)T)->refs); }
static UINT WINAPI btl_gtic(ITypeLib *T) { return ((BigTLMock *)T)->count; }
static HRESULT WINAPI btl_gti(ITypeLib *T, UINT i, ITypeInfo **o)
{
    BigTLMock *m = (BigTLMock *)T;
    if (i >= m->count) { *o = NULL; return TYPE_E_ELEMENTNOTFOUND; }
    if (i > m->last_idx_visited) m->last_idx_visited = i;
    if (i == 0 || i == m->count - 1) {
        RecTIMock *ti = (i == m->count - 1) ? m->disp_ti : m->enum_ti;
        InterlockedIncrement(&ti->refs);
        *o = (ITypeInfo *)ti;
        return S_OK;
    }
    *o = NULL;
    return S_OK;
}
static HRESULT WINAPI btl_gtit(ITypeLib *T, UINT i, TYPEKIND *k) { (void)T; (void)i; *k = TKIND_ENUM; return S_OK; }
static HRESULT WINAPI btl_gtig(ITypeLib *T, REFGUID g, ITypeInfo **o) { (void)T; (void)g; *o = NULL; return TYPE_E_ELEMENTNOTFOUND; }
static HRESULT WINAPI btl_gla(ITypeLib *T, TLIBATTR **o) { *o = &((BigTLMock *)T)->tla; return S_OK; }
static HRESULT WINAPI btl_gtc(ITypeLib *T, ITypeComp **o) { (void)T; *o = NULL; return E_NOTIMPL; }
static HRESULT WINAPI btl_gdoc(ITypeLib *T, INT i, BSTR *nm, BSTR *dc, DWORD *hc, BSTR *hf)
{
    (void)T; (void)i;
    if (nm) *nm = SysAllocString(L"BigH18Lib");
    if (dc) *dc = NULL;
    if (hc) *hc = 0;
    if (hf) *hf = NULL;
    return S_OK;
}
static HRESULT WINAPI btl_in(ITypeLib *T, LPOLESTR n, ULONG h, BOOL *b) { (void)T; (void)n; (void)h; *b = FALSE; return S_OK; }
static HRESULT WINAPI btl_fn(ITypeLib *T, LPOLESTR n, ULONG h, ITypeInfo **t, MEMBERID *m, USHORT *c) { (void)T; (void)n; (void)h; (void)t; (void)m; *c = 0; return S_OK; }
static void WINAPI btl_rla(ITypeLib *T, TLIBATTR *a) { (void)T; (void)a; }
static const ITypeLibVtbl g_btl_vt = {
    btl_qi, btl_ar, btl_rel, btl_gtic, btl_gti, btl_gtit, btl_gtig, btl_gla, btl_gtc, btl_gdoc, btl_in, btl_fn, btl_rla
};

static void test_h18e12_oleaut_typelib(void)
{
    /* 11a: LoadTypeLibEx on valid MSFT .tlb padded > 32 MiB (32 MiB + 4 KiB) */
    WCHAR tlb_path[MAX_PATH];
    make_minimal_tlb_path(tlb_path, MAX_PATH, L"big32m");
    static const GUID kBigLibG = { 0x18144061, 1, 2, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x61 } };
    static const GUID kBigDispG = { 0x18144062, 1, 2, { 0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x62 } };
    HRESULT hr = create_disp_tlb(tlb_path, &kBigLibG, &kBigDispG);
    CHECK(SUCCEEDED(hr), "create_disp_tlb(big32m) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        HANDLE hf = CreateFileW(tlb_path, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "open big32m.tlb for pad");
        if (hf != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER sz;
            sz.QuadPart = (LONGLONG)(32u << 20) + 4096;
            SetFilePointerEx(hf, sz, NULL, FILE_BEGIN);
            SetEndOfFile(hf);
            CloseHandle(hf);
        }
        ITypeLib *tl = NULL;
        hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl);
        CHECK(hr == S_OK && tl != NULL, "H18E-12 LoadTypeLibEx(>32MiB tlb) hr=0x%08lx", (unsigned long)hr);
        if (tl) ITypeLib_Release(tl);
        DeleteFileW(tlb_path);
    }

    /* 11b: RegisterTypeLibForUser with 65538 typeinfos (> MAX_TYPEINFOS = 65536) */
    HMODULE hoa = LoadLibraryA("oleaut32.dll");
    typedef HRESULT (WINAPI *pRegTLU)(ITypeLib *, LPCOLESTR, LPCOLESTR);
    typedef HRESULT (WINAPI *pUnregTLU)(REFGUID, WORD, WORD, LCID, SYSKIND);
    pRegTLU fReg = hoa ? (pRegTLU)(void *)GetProcAddress(hoa, "RegisterTypeLibForUser") : NULL;
    pUnregTLU fUnreg = hoa ? (pUnregTLU)(void *)GetProcAddress(hoa, "UnRegisterTypeLibForUser") : NULL;
    CHECK(fReg && fUnreg, "resolve RegisterTypeLibForUser/UnRegisterTypeLibForUser");
    if (fReg && fUnreg) {
        static const GUID kRegLibG  = { 0x18144071, 1, 2, { 0xAA,0xBB,0xCC,0xDD,0x11,0x22,0x33,0x71 } };
        static const GUID kRegDispG = { 0x18144072, 1, 2, { 0xAA,0xBB,0xCC,0xDD,0x11,0x22,0x33,0x72 } };
        RecTIMock enum_ti, disp_ti;
        memset(&enum_ti, 0, sizeof(enum_ti));
        memset(&disp_ti, 0, sizeof(disp_ti));
        enum_ti.lpVtbl = &g_rti_vt; enum_ti.refs = 1; enum_ti.ta.typekind = TKIND_ENUM;
        disp_ti.lpVtbl = &g_rti_vt; disp_ti.refs = 1; disp_ti.ta.typekind = TKIND_DISPATCH; disp_ti.ta.guid = kRegDispG;

        BigTLMock btl;
        memset(&btl, 0, sizeof(btl));
        btl.lpVtbl = &g_btl_vt; btl.refs = 1;
        btl.tla.guid = kRegLibG; btl.tla.syskind = SYS_WIN32; btl.tla.wMajorVerNum = 1;
        btl.enum_ti = &enum_ti; btl.disp_ti = &disp_ti;
        btl.count = 65538u;

        hr = fReg((ITypeLib *)&btl, L"C:\\h18_big_ti.tlb", NULL);
        CHECK(hr == S_OK && btl.last_idx_visited == 65537u,
              "H18E-12 RegisterTypeLibForUser(>65536 typeinfos) hr=0x%08lx last=%u",
              (unsigned long)hr, btl.last_idx_visited);
        fUnreg(&kRegLibG, 1, 0, 0, SYS_WIN32);
    }
}

/* ==================================================================
 * 12. H18E-12: winrt.cpp (RoRegisterActivationFactories > 65536)
 * ================================================================== */
static HRESULT WINAPI dummy_act_factory(void *cls, IUnknown **out) { (void)cls; *out = NULL; return E_NOTIMPL; }

static void test_h18e12_winrt_reg(void)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    if (!hcb) return;
    typedef HRESULT (WINAPI *pCreateRef)(PCWSTR, UINT32, void *, void **);
    typedef HRESULT (WINAPI *pRegAF)(void **, void **, UINT32, void **);
    typedef void    (WINAPI *pRevAF)(void *);
    pCreateRef fCreateRef = (pCreateRef)(void *)GetProcAddress(hcb, "WindowsCreateStringReference");
    pRegAF fRegAF = (pRegAF)(void *)GetProcAddress(hcb, "RoRegisterActivationFactories");
    pRevAF fRevAF = (pRevAF)(void *)GetProcAddress(hcb, "RoRevokeActivationFactories");
    CHECK(fCreateRef && fRegAF && fRevAF, "resolve WinRT factory registration APIs");
    if (!fCreateRef || !fRegAF || !fRevAF) return;

    const UINT32 N = 65537u;
    void **ids = (void **)calloc(N, sizeof(void *));
    void **fns = (void **)calloc(N, sizeof(void *));
    HSTR_HDR_T *hdrs = (HSTR_HDR_T *)calloc(N, sizeof(HSTR_HDR_T));
    WCHAR *names = (WCHAR *)calloc(N, 24 * sizeof(WCHAR));
    CHECK(ids && fns && hdrs && names, "alloc 65537 WinRT factory entries");
    if (ids && fns && hdrs && names) {
        for (UINT32 i = 0; i < N; i++) {
            WCHAR *s = names + (SIZE_T)i * 24;
            int len = _snwprintf(s, 24, L"H18.Cls.%06u", i);
            fCreateRef(s, (UINT32)len, &hdrs[i], &ids[i]);
            fns[i] = (void *)(uintptr_t)dummy_act_factory;
        }
        void *cookie = NULL;
        HRESULT hr = fRegAF(ids, fns, N, &cookie);
        CHECK(hr == S_OK && cookie != NULL,
              "H18E-12 RoRegisterActivationFactories(65537) hr=0x%08lx cookie=%p", (unsigned long)hr, cookie);
        if (cookie) fRevAF(cookie);
    }
    free(names); free(hdrs); free(fns); free(ids);
}

static DWORD WINAPI r1_small_stack_thread(LPVOID param)
{
    const WCHAR *tlb_path = (const WCHAR *)param;
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    if (FAILED(hr)) return 1;
    ITypeLib *tl = NULL;
    hr = LoadTypeLibEx(tlb_path, REGKIND_NONE, &tl);
    if (FAILED(hr) || !tl) { CoUninitialize(); return 2; }
    ITypeLib_Release(tl);

    IMyBCM_t *mgr = NULL;
    hr = CoCreateInstance(&kCLSID_BCM, NULL, CLSCTX_LOCAL_SERVER, &kIID_IBCM, (void **)&mgr);
    if (FAILED(hr) || !mgr) { CoUninitialize(); return 3; }
    GUID jid = { 0 };
    IMyBCJ_t *job = NULL;
    hr = mgr->vt->CreateJob(mgr, L"H18SmallStackBits", 0, &jid, &job);
    if (FAILED(hr) || !job) { mgr->vt->Release(mgr); CoUninitialize(); return 4; }
    /* SetDescription invokes bits_mutate_job -> bits_read_job_file on the small-commit thread */
    hr = job->vt->SetDescription(job, L"r1_small_stack");
    job->vt->Cancel(job);
    job->vt->Release(job);
    mgr->vt->Release(mgr);
    CoUninitialize();
    return SUCCEEDED(hr) ? 0 : 5;
}

static void test_r1_small_stack_guard_page(void)
{
    WCHAR tlb_path[MAX_PATH];
    make_minimal_tlb_path(tlb_path, MAX_PATH, L"r1stk");
    static const GUID kLibG  = { 0x18144081, 1, 2, { 0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x81 } };
    static const GUID kDispG = { 0x18144082, 1, 2, { 0x31,0x32,0x33,0x34,0x35,0x36,0x37,0x82 } };
    HRESULT hr = create_disp_tlb(tlb_path, &kLibG, &kDispG);
    CHECK(SUCCEEDED(hr), "R1 create_disp_tlb hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        HANDLE th = CreateThread(NULL, 4096, r1_small_stack_thread, tlb_path, 0, NULL);
        CHECK(th != NULL, "R1 CreateThread(4096 commit)");
        if (th) {
            DWORD w = WaitForSingleObject(th, 4000);
            DWORD rc = 99;
            GetExitCodeThread(th, &rc);
            CloseHandle(th);
            CHECK(w == WAIT_OBJECT_0 && rc == 0,
                  "R1 small-commit thread LoadTypeLib+BITS read: wait=%lu rc=%lu", (unsigned long)w, (unsigned long)rc);
        }
        DeleteFileW(tlb_path);
    }
}

int main(int argc, char **argv)
{
    int run_core = 1, run_typelib = 1, run_scale = 1;
    if (argc >= 2 && strcmp(argv[1], "--core") == 0) { run_typelib = 0; run_scale = 0; }
    else if (argc >= 2 && strcmp(argv[1], "--typelib") == 0) { run_core = 0; run_scale = 0; }
    else if (argc >= 2 && strcmp(argv[1], "--scale") == 0) { run_core = 0; run_typelib = 0; }

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    if (run_core) {
        test_h18e3_combase_cancel();
        test_h18e3_marshal();
        test_h18e3_oleobj();
        test_h18e3_oleaut();
        test_h18e3_typelib();
        test_h18e3_winrt();
        test_h18e12_combase_pe_off();
        test_h18e12_combase_proxy();
        test_r1_small_stack_guard_page();
    }
    if (run_typelib) {
        test_h18e12_oleaut_typelib();
        test_h18e12_winrt_reg();
    }
    if (run_scale) {
        test_h18_qmgr();
        test_h18e12_oleaut_record();
    }

    CoUninitialize();
    if (g_fails) {
        fprintf(stderr, "TEST_H18_OLEIID_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H18_OLEIID_1440 OK\n");
    return 0;
}
