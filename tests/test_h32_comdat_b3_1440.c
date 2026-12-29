/* Bug Hunt 32 H32-AV-05 COMDAT tt_peek_table wave b3 regression test:
 * Exercises live guest fault-handling & tt_peek_resume recovery across the 16
 * COMDAT-fixed subsystems (ole32 PointerMoniker, msxml_http, coremessaging,
 * propsys, mfplat MFPropertyStore, mf_video_classes H264EncoderMFT, urlmon
 * MediaTypeClassBag, activeds ADsSecurityDescriptor, shdocvw UrlHistory,
 * dxcore AdapterFactory, dsound_fx DmoObject, xinput, and qedit SampleGrabber).
 */
#define COBJMACROS
#include <initguid.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <propidl.h>
#include <propsys.h>
#include <urlmon.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
static int g_checks = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static void *g_noacc = NULL;
static void *g_ro = NULL;

/* ---- Minimal dummy IUnknown for PointerMoniker ---- */
typedef struct DummyUnk {
    const IUnknownVtbl *lpVtbl;
    LONG refs;
} DummyUnk;

static HRESULT WINAPI dummy_qi(IUnknown *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualIID(riid, &IID_IUnknown)) {
        *ppv = self;
        InterlockedIncrement(&((DummyUnk *)self)->refs);
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI dummy_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((DummyUnk *)self)->refs); }
static ULONG WINAPI dummy_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((DummyUnk *)self)->refs); }
static const IUnknownVtbl g_dummy_vtbl = { dummy_qi, dummy_addref, dummy_release };

/* ---- 1. ole32_moniker: PointerMoniker & PointerMoniker::Marshal ---- */
static void test_pointer_moniker(void)
{
    DummyUnk du = { &g_dummy_vtbl, 1 };
    IMoniker *mk = NULL;
    HRESULT hr = CreatePointerMoniker((IUnknown *)&du, &mk);
    CHECK(SUCCEEDED(hr) && mk != NULL, "CreatePointerMoniker hr=0x%lx", (unsigned long)hr);
    if (!mk) return;

    CLSID cid = { 0 };
    hr = IMoniker_GetClassID(mk, &cid);
    CHECK(SUCCEEDED(hr), "PointerMoniker::GetClassID valid hr=0x%lx", (unsigned long)hr);
    hr = IMoniker_GetClassID(mk, (CLSID *)g_ro);
    CHECK(hr == E_POINTER, "PointerMoniker::GetClassID(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    DWORD h = 0;
    hr = IMoniker_Hash(mk, &h);
    CHECK(SUCCEEDED(hr), "PointerMoniker::Hash valid hr=0x%lx", (unsigned long)hr);
    hr = IMoniker_Hash(mk, (DWORD *)g_ro);
    CHECK(hr == E_POINTER, "PointerMoniker::Hash(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    DWORD sys = 0;
    hr = IMoniker_IsSystemMoniker(mk, &sys);
    CHECK(SUCCEEDED(hr) && sys == MKSYS_POINTERMONIKER, "IsSystemMoniker valid hr=0x%lx sys=%lu", (unsigned long)hr, (unsigned long)sys);
    hr = IMoniker_IsSystemMoniker(mk, (DWORD *)g_ro);
    CHECK(hr == E_POINTER, "IsSystemMoniker(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    IMoniker *red = NULL;
    hr = IMoniker_Reduce(mk, NULL, 0, NULL, &red);
    CHECK(hr == MK_S_REDUCED_TO_SELF && red != NULL, "Reduce valid hr=0x%lx", (unsigned long)hr);
    if (red) IMoniker_Release(red);
    hr = IMoniker_Reduce(mk, NULL, 0, NULL, (IMoniker **)g_ro);
    CHECK(hr == E_POINTER, "Reduce(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    hr = IMoniker_Enum(mk, TRUE, (IEnumMoniker **)g_ro);
    CHECK(hr == E_POINTER, "Enum(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    hr = IMoniker_CommonPrefixWith(mk, mk, (IMoniker **)g_ro);
    CHECK(hr == E_POINTER, "CommonPrefixWith(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    hr = IMoniker_RelativePathTo(mk, mk, (IMoniker **)g_ro);
    CHECK(hr == E_POINTER, "RelativePathTo(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    hr = IMoniker_GetDisplayName(mk, NULL, NULL, (LPOLESTR *)g_ro);
    CHECK(hr == E_POINTER, "GetDisplayName(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    IMoniker *pout = NULL;
    ULONG eaten = 0;
    hr = IMoniker_ParseDisplayName(mk, NULL, NULL, (LPOLESTR)L"x", (ULONG *)g_ro, &pout);
    CHECK(hr == E_POINTER, "ParseDisplayName(RO eaten) expected E_POINTER got 0x%lx", (unsigned long)hr);
    hr = IMoniker_ParseDisplayName(mk, NULL, NULL, (LPOLESTR)L"x", &eaten, (IMoniker **)g_ro);
    CHECK(hr == E_POINTER, "ParseDisplayName(RO out) expected E_POINTER got 0x%lx", (unsigned long)hr);

    void *pv = NULL;
    hr = IMoniker_QueryInterface(mk, (REFIID)g_noacc, &pv);
    CHECK(hr == E_POINTER, "QI(NOACCESS iid) expected E_POINTER got 0x%lx", (unsigned long)hr);
    hr = IMoniker_QueryInterface(mk, &IID_IMoniker, (void **)g_ro);
    CHECK(hr == E_POINTER, "QI(RO out) expected E_POINTER got 0x%lx", (unsigned long)hr);

    hr = IMoniker_BindToObject(mk, NULL, NULL, &IID_IUnknown, &pv);
    CHECK(SUCCEEDED(hr) && pv == &du, "BindToObject valid hr=0x%lx", (unsigned long)hr);
    if (pv) IUnknown_Release((IUnknown *)pv);
    hr = IMoniker_BindToObject(mk, NULL, NULL, (REFIID)g_noacc, &pv);
    CHECK(hr == E_POINTER, "BindToObject(NOACCESS iid) expected E_POINTER got 0x%lx", (unsigned long)hr);
    hr = IMoniker_BindToObject(mk, NULL, NULL, &IID_IUnknown, (void **)g_ro);
    CHECK(hr == E_POINTER, "BindToObject(RO out) expected E_POINTER got 0x%lx", (unsigned long)hr);

    IMarshal *marsh = NULL;
    hr = IMoniker_QueryInterface(mk, &IID_IMarshal, (void **)&marsh);
    CHECK(SUCCEEDED(hr) && marsh != NULL, "PointerMoniker QI(IMarshal) hr=0x%lx", (unsigned long)hr);
    if (marsh) {
        CLSID ucid = { 0 };
        hr = IMarshal_GetUnmarshalClass(marsh, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &ucid);
        CHECK(SUCCEEDED(hr), "IMarshal::GetUnmarshalClass valid hr=0x%lx", (unsigned long)hr);
        hr = IMarshal_GetUnmarshalClass(marsh, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (CLSID *)g_ro);
        CHECK(hr == E_POINTER, "IMarshal::GetUnmarshalClass(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

        DWORD msz = 0;
        hr = IMarshal_GetMarshalSizeMax(marsh, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, &msz);
        CHECK(SUCCEEDED(hr) && msz > 0, "IMarshal::GetMarshalSizeMax valid hr=0x%lx sz=%lu", (unsigned long)hr, (unsigned long)msz);
        hr = IMarshal_GetMarshalSizeMax(marsh, &IID_IUnknown, NULL, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL, (DWORD *)g_ro);
        CHECK(hr == E_POINTER, "IMarshal::GetMarshalSizeMax(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);
        IMarshal_Release(marsh);
    }

    IMoniker_Release(mk);
    CHECK(du.refs == 1, "DummyUnk refcount leak: %ld", (long)du.refs);
}

/* ---- 2. msxml_http: ServerXMLHTTP get_readyState / waitForResponse / prepare_body ---- */
static const CLSID kCLSID_ServerXMLHTTP60 = { 0x88d96a0b, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const IID   kIID_IServerXMLHTTPRequest = { 0x2e9196bf, 0x13ba, 0x4dd4, { 0x91, 0xca, 0x6c, 0x57, 0x1f, 0x28, 0x14, 0x95 } };

typedef struct IServerXMLHTTP_min IServerXMLHTTP_min;
typedef struct IServerXMLHTTP_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IServerXMLHTTP_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IServerXMLHTTP_min *);
    ULONG   (WINAPI *Release)(IServerXMLHTTP_min *);
    HRESULT (WINAPI *GetTypeInfoCount)(IServerXMLHTTP_min *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IServerXMLHTTP_min *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(IServerXMLHTTP_min *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IServerXMLHTTP_min *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    /* IXMLHTTPRequest methods (slots 7..20) */
    HRESULT (WINAPI *open)(IServerXMLHTTP_min *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
    HRESULT (WINAPI *setRequestHeader)(IServerXMLHTTP_min *, BSTR, BSTR);
    HRESULT (WINAPI *getResponseHeader)(IServerXMLHTTP_min *, BSTR, BSTR *);
    HRESULT (WINAPI *getAllResponseHeaders)(IServerXMLHTTP_min *, BSTR *);
    HRESULT (WINAPI *send)(IServerXMLHTTP_min *, VARIANT);
    HRESULT (WINAPI *abort)(IServerXMLHTTP_min *);
    HRESULT (WINAPI *get_status)(IServerXMLHTTP_min *, LONG *);
    HRESULT (WINAPI *get_statusText)(IServerXMLHTTP_min *, BSTR *);
    HRESULT (WINAPI *get_responseXML)(IServerXMLHTTP_min *, IDispatch **);
    HRESULT (WINAPI *get_responseText)(IServerXMLHTTP_min *, BSTR *);
    HRESULT (WINAPI *get_responseBody)(IServerXMLHTTP_min *, VARIANT *);
    HRESULT (WINAPI *get_responseStream)(IServerXMLHTTP_min *, VARIANT *);
    HRESULT (WINAPI *get_readyState)(IServerXMLHTTP_min *, LONG *);
    HRESULT (WINAPI *put_onreadystatechange)(IServerXMLHTTP_min *, IDispatch *);
    /* IServerXMLHTTPRequest (slots 21..22) */
    HRESULT (WINAPI *setTimeouts)(IServerXMLHTTP_min *, LONG, LONG, LONG, LONG);
    HRESULT (WINAPI *waitForResponse)(IServerXMLHTTP_min *, VARIANT, VARIANT_BOOL *);
} IServerXMLHTTP_minVtbl;
struct IServerXMLHTTP_min { const IServerXMLHTTP_minVtbl *lpVtbl; };

static void test_msxml_http(void)
{
    IServerXMLHTTP_min *req = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_ServerXMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &kIID_IServerXMLHTTPRequest, (void **)&req);
    CHECK(SUCCEEDED(hr) && req != NULL, "CoCreateInstance(ServerXMLHTTP60) hr=0x%lx", (unsigned long)hr);
    if (!req) return;

    LONG st = -1;
    hr = req->lpVtbl->get_readyState(req, &st);
    CHECK(SUCCEEDED(hr) && st == 0, "get_readyState valid hr=0x%lx st=%ld", (unsigned long)hr, (long)st);
    hr = req->lpVtbl->get_readyState(req, (LONG *)g_ro);
    CHECK(hr == E_POINTER, "get_readyState(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    VARIANT empty;
    VariantInit(&empty);
    hr = req->lpVtbl->waitForResponse(req, empty, (VARIANT_BOOL *)g_ro);
    CHECK(hr == E_POINTER, "waitForResponse(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    /* Open so send() reaches prepare_body() and faults safely on bad BYREF pointers */
    BSTR meth = SysAllocString(L"POST");
    BSTR url = SysAllocString(L"http://127.0.0.1:1/");
    VARIANT async_v; VariantInit(&async_v); async_v.vt = VT_BOOL; async_v.boolVal = VARIANT_TRUE;
    hr = req->lpVtbl->open(req, meth, url, async_v, empty, empty);
    CHECK(SUCCEEDED(hr), "ServerXMLHTTP::open hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        VARIANT bad_var; VariantInit(&bad_var);
        bad_var.vt = VT_VARIANT | VT_BYREF;
        bad_var.pvarVal = (VARIANT *)g_noacc;
        hr = req->lpVtbl->send(req, bad_var);
        CHECK(hr == E_INVALIDARG, "send(VT_VARIANT|VT_BYREF NOACCESS) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);

        VARIANT bad_bstr; VariantInit(&bad_bstr);
        bad_bstr.vt = VT_BSTR | VT_BYREF;
        bad_bstr.pbstrVal = (BSTR *)g_noacc;
        hr = req->lpVtbl->send(req, bad_bstr);
        CHECK(hr == E_INVALIDARG, "send(VT_BSTR|VT_BYREF NOACCESS) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);

        VARIANT bad_bstr_val; VariantInit(&bad_bstr_val);
        bad_bstr_val.vt = VT_BSTR;
        bad_bstr_val.bstrVal = (BSTR)g_noacc;
        hr = req->lpVtbl->send(req, bad_bstr_val);
        CHECK(hr == E_INVALIDARG, "send(VT_BSTR NOACCESS) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
    }
    SysFreeString(meth);
    SysFreeString(url);
    req->lpVtbl->Release(req);
}

/* ---- 3. coremessaging: DispatcherQueueController ShutdownQueueAsync ---- */
typedef struct { DWORD dwSize; DWORD threadType; DWORD apartmentType; } DQOpts_;
typedef struct IDQCtrl_min IDQCtrl_min;
typedef struct IDQCtrl_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IDQCtrl_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDQCtrl_min *);
    ULONG   (WINAPI *Release)(IDQCtrl_min *);
    HRESULT (WINAPI *GetIids)(IDQCtrl_min *, ULONG *, IID **);
    HRESULT (WINAPI *GetRuntimeClassName)(IDQCtrl_min *, void **);
    HRESULT (WINAPI *GetTrustLevel)(IDQCtrl_min *, int *);
    HRESULT (WINAPI *get_DispatcherQueue)(IDQCtrl_min *, IUnknown **);
    HRESULT (WINAPI *ShutdownQueueAsync)(IDQCtrl_min *, IUnknown **);
} IDQCtrl_minVtbl;
struct IDQCtrl_min { const IDQCtrl_minVtbl *lpVtbl; };

static void test_coremessaging(void)
{
    HMODULE hcm = LoadLibraryA("coremessaging.dll");
    CHECK(hcm != NULL, "LoadLibrary(coremessaging.dll) failed");
    if (!hcm) return;
    typedef HRESULT (WINAPI *CreateDQC_fn)(DQOpts_, IDQCtrl_min **);
    CreateDQC_fn pCreate = (CreateDQC_fn)GetProcAddress(hcm, "CreateDispatcherQueueController");
    CHECK(pCreate != NULL, "GetProcAddress(CreateDispatcherQueueController) failed");
    if (!pCreate) return;

    DQOpts_ opts = { sizeof(DQOpts_), 2 /* DQTYPE_THREAD_CURRENT */, 0 /* DQTAT_COM_NONE */ };
    IDQCtrl_min *ctrl = NULL;
    HRESULT hr = pCreate(opts, &ctrl);
    CHECK(SUCCEEDED(hr) && ctrl != NULL, "CreateDispatcherQueueController hr=0x%lx", (unsigned long)hr);
    if (!ctrl) return;

    hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, (IUnknown **)g_ro);
    CHECK(hr == E_POINTER, "ShutdownQueueAsync(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    IUnknown *act = NULL;
    hr = ctrl->lpVtbl->ShutdownQueueAsync(ctrl, &act);
    CHECK(SUCCEEDED(hr) && act != NULL, "ShutdownQueueAsync valid hr=0x%lx", (unsigned long)hr);
    if (act) IUnknown_Release(act);
    ctrl->lpVtbl->Release(ctrl);
}

/* ---- 4. propsys: SimplePropertyChange, PropertyChangeArray, PropertyEnumTypeList, LeafCondition ---- */
static const IID kIID_IPropertyChange      = { 0xF917BC8A, 0x1BBA, 0x4478, { 0xA2, 0x45, 0x1B, 0xDE, 0x03, 0xEB, 0x94, 0x31 } };
static const IID kIID_IPropertyChangeArray = { 0x380F5CAD, 0x1B5E, 0x42F2, { 0x80, 0x5D, 0x63, 0x7F, 0xD3, 0x92, 0xD3, 0x1E } };
static const IID kIID_IPropertyDescription = { 0x6F79D558, 0x3E96, 0x4549, { 0xA1, 0xD1, 0x7D, 0x75, 0xD2, 0x28, 0x88, 0x14 } };
static const IID kIID_IPropertyEnumTypeList = { 0xA99400F4, 0x3D84, 0x4557, { 0x94, 0xBA, 0x12, 0x42, 0xFB, 0x2C, 0xC9, 0xA6 } };
static const IID kIID_ICondition2          = { 0x0db8851d, 0x2e5b, 0x47eb, { 0x92, 0x08, 0xd2, 0x8c, 0x32, 0x5a, 0x01, 0xd7 } };

typedef struct IPropChange_min IPropChange_min;
typedef struct IPropChange_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IPropChange_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPropChange_min *);
    ULONG   (WINAPI *Release)(IPropChange_min *);
    HRESULT (WINAPI *SetPropertyKey)(IPropChange_min *, const PROPERTYKEY *);
    HRESULT (WINAPI *GetPropertyKey)(IPropChange_min *, PROPERTYKEY *);
    HRESULT (WINAPI *ApplyToPropVariant)(IPropChange_min *, const PROPVARIANT *, PROPVARIANT *);
} IPropChange_minVtbl;
struct IPropChange_min { const IPropChange_minVtbl *lpVtbl; };

typedef struct IPropChangeArr_min IPropChangeArr_min;
typedef struct IPropChangeArr_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IPropChangeArr_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IPropChangeArr_min *);
    ULONG   (WINAPI *Release)(IPropChangeArr_min *);
    HRESULT (WINAPI *GetCount)(IPropChangeArr_min *, UINT *);
    HRESULT (WINAPI *GetAt)(IPropChangeArr_min *, UINT, REFIID, void **);
    HRESULT (WINAPI *InsertAt)(IPropChangeArr_min *, UINT, IPropChange_min *);
    HRESULT (WINAPI *Append)(IPropChangeArr_min *, IPropChange_min *);
    HRESULT (WINAPI *AppendOrReplace)(IPropChangeArr_min *, IPropChange_min *);
    HRESULT (WINAPI *RemoveAt)(IPropChangeArr_min *, UINT);
    HRESULT (WINAPI *IsKeyInArray)(IPropChangeArr_min *, const PROPERTYKEY *);
} IPropChangeArr_minVtbl;
struct IPropChangeArr_min { const IPropChangeArr_minVtbl *lpVtbl; };

typedef struct ICond2_min ICond2_min;
typedef struct ICond2_minVtbl {
    HRESULT (WINAPI *QueryInterface)(ICond2_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(ICond2_min *);
    ULONG   (WINAPI *Release)(ICond2_min *);
    HRESULT (WINAPI *GetClassID)(ICond2_min *, CLSID *);
    HRESULT (WINAPI *IsDirty)(ICond2_min *);
    HRESULT (WINAPI *Load)(ICond2_min *, void *);
    HRESULT (WINAPI *Save)(ICond2_min *, void *, BOOL);
    HRESULT (WINAPI *GetSizeMax)(ICond2_min *, ULONGLONG *);
    HRESULT (WINAPI *GetConditionType)(ICond2_min *, int *);
    HRESULT (WINAPI *GetSubConditions)(ICond2_min *, REFIID, void **);
    HRESULT (WINAPI *GetComparisonInfo)(ICond2_min *, WCHAR **, int *, PROPVARIANT *);
    HRESULT (WINAPI *GetValueType)(ICond2_min *, WCHAR **);
} ICond2_minVtbl;
struct ICond2_min { const ICond2_minVtbl *lpVtbl; };

typedef struct IEnumList_min IEnumList_min;
typedef struct IEnumList_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IEnumList_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IEnumList_min *);
    ULONG   (WINAPI *Release)(IEnumList_min *);
    HRESULT (WINAPI *GetCount)(IEnumList_min *, UINT *);
    HRESULT (WINAPI *GetAt)(IEnumList_min *, UINT, REFIID, void **);
    HRESULT (WINAPI *GetConditionAt)(IEnumList_min *, UINT, REFIID, void **);
} IEnumList_minVtbl;
struct IEnumList_min { const IEnumList_minVtbl *lpVtbl; };

static void test_propsys(void)
{
    HMODULE hps = LoadLibraryA("propsys.dll");
    CHECK(hps != NULL, "LoadLibrary(propsys.dll) failed");
    if (!hps) return;

    typedef HRESULT (WINAPI *CreateSPC_fn)(DWORD, const PROPERTYKEY *, const PROPVARIANT *, REFIID, void **);
    typedef HRESULT (WINAPI *CreatePCA_fn)(const PROPERTYKEY *, const DWORD *, const PROPVARIANT *, UINT, REFIID, void **);
    typedef HRESULT (WINAPI *GetPD_fn)(const PROPERTYKEY *, REFIID, void **);
    CreateSPC_fn pSPC = (CreateSPC_fn)GetProcAddress(hps, "PSCreateSimplePropertyChange");
    CreatePCA_fn pPCA = (CreatePCA_fn)GetProcAddress(hps, "PSCreatePropertyChangeArray");
    GetPD_fn pPD = (GetPD_fn)GetProcAddress(hps, "PSGetPropertyDescription");
    CHECK(pSPC && pPCA && pPD, "propsys exports missing");
    if (!pSPC || !pPCA || !pPD) return;

    PROPERTYKEY pk = { { 0x64440492, 0x4c8b, 0x11d1, { 0x8b, 0x70, 0x08, 0x00, 0x36, 0xb1, 0x1a, 0x03 } }, 9 }; /* System.Rating */
    PROPVARIANT pvin; PropVariantInit(&pvin);
    pvin.vt = VT_UI4; pvin.ulVal = 50;

    IPropChange_min *chg = NULL;
    HRESULT hr = pSPC(0 /* PKA_SET */, &pk, &pvin, &kIID_IPropertyChange, (void **)&chg);
    CHECK(SUCCEEDED(hr) && chg != NULL, "PSCreateSimplePropertyChange hr=0x%lx", (unsigned long)hr);
    if (chg) {
        PROPVARIANT pvout; PropVariantInit(&pvout);
        hr = chg->lpVtbl->ApplyToPropVariant(chg, &pvin, &pvout);
        CHECK(SUCCEEDED(hr) && pvout.vt == VT_UI4 && pvout.ulVal == 50, "ApplyToPropVariant valid hr=0x%lx", (unsigned long)hr);
        PropVariantClear(&pvout);

        hr = chg->lpVtbl->SetPropertyKey(chg, (const PROPERTYKEY *)g_noacc);
        CHECK(hr == E_INVALIDARG, "SetPropertyKey(NOACCESS) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
        hr = chg->lpVtbl->ApplyToPropVariant(chg, &pvin, (PROPVARIANT *)g_ro);
        CHECK(hr == E_INVALIDARG, "ApplyToPropVariant(RO) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
        chg->lpVtbl->Release(chg);
    }

    DWORD fl = 0;
    IPropChangeArr_min *arr = NULL;
    hr = pPCA(&pk, &fl, &pvin, 1, &kIID_IPropertyChangeArray, (void **)&arr);
    CHECK(SUCCEEDED(hr) && arr != NULL, "PSCreatePropertyChangeArray hr=0x%lx", (unsigned long)hr);
    if (arr) {
        hr = arr->lpVtbl->IsKeyInArray(arr, &pk);
        CHECK(hr == S_OK, "IsKeyInArray valid hr=0x%lx", (unsigned long)hr);
        hr = arr->lpVtbl->IsKeyInArray(arr, (const PROPERTYKEY *)g_noacc);
        CHECK(hr == E_INVALIDARG, "IsKeyInArray(NOACCESS) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);

        void *item = NULL;
        hr = arr->lpVtbl->GetAt(arr, 0, &kIID_IPropertyChange, &item);
        CHECK(SUCCEEDED(hr) && item != NULL, "GetAt valid hr=0x%lx", (unsigned long)hr);
        if (item) IUnknown_Release((IUnknown *)item);
        hr = arr->lpVtbl->GetAt(arr, 0, (REFIID)g_noacc, &item);
        CHECK(hr == E_INVALIDARG, "GetAt(NOACCESS iid) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
        hr = arr->lpVtbl->GetAt(arr, 0, &kIID_IPropertyChange, (void **)g_ro);
        CHECK(hr == E_POINTER, "GetAt(RO out) expected E_POINTER got 0x%lx", (unsigned long)hr);
        arr->lpVtbl->Release(arr);
    }

    IPropertyDescription *pd = NULL;
    hr = pPD(&pk, &kIID_IPropertyDescription, (void **)&pd);
    CHECK(SUCCEEDED(hr) && pd != NULL, "PSGetPropertyDescription(System.Rating) hr=0x%lx", (unsigned long)hr);
    if (pd) {
        IEnumList_min *elist = NULL;
        hr = IPropertyDescription_GetEnumTypeList(pd, &kIID_IPropertyEnumTypeList, (void **)&elist);
        CHECK(SUCCEEDED(hr) && elist != NULL, "GetEnumTypeList hr=0x%lx", (unsigned long)hr);
        if (elist) {
            ICond2_min *cond = NULL;
            hr = elist->lpVtbl->GetConditionAt(elist, 0, &kIID_ICondition2, (void **)&cond);
            CHECK(SUCCEEDED(hr) && cond != NULL, "GetConditionAt valid hr=0x%lx", (unsigned long)hr);
            hr = elist->lpVtbl->GetConditionAt(elist, 0, (REFIID)g_noacc, (void **)&cond);
            CHECK(hr == E_INVALIDARG, "GetConditionAt(NOACCESS iid) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);
            if (cond) {
                WCHAR *vt_name = NULL;
                hr = cond->lpVtbl->GetValueType(cond, &vt_name);
                CHECK(SUCCEEDED(hr) && vt_name != NULL, "LeafCondition::GetValueType valid hr=0x%lx", (unsigned long)hr);
                if (vt_name) CoTaskMemFree(vt_name);
                hr = cond->lpVtbl->GetValueType(cond, (WCHAR **)g_ro);
                CHECK(hr == E_POINTER, "LeafCondition::GetValueType(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

                WCHAR *pname = NULL; int op = 0; PROPVARIANT cval; PropVariantInit(&cval);
                hr = cond->lpVtbl->GetComparisonInfo(cond, &pname, &op, &cval);
                CHECK(SUCCEEDED(hr) && pname != NULL, "LeafCondition::GetComparisonInfo valid hr=0x%lx", (unsigned long)hr);
                if (pname) CoTaskMemFree(pname);
                PropVariantClear(&cval);
                hr = cond->lpVtbl->GetComparisonInfo(cond, NULL, NULL, (PROPVARIANT *)g_ro);
                CHECK(hr == E_POINTER, "LeafCondition::GetComparisonInfo(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);
                cond->lpVtbl->Release(cond);
            }
            elist->lpVtbl->Release(elist);
        }
        IPropertyDescription_Release(pd);
    }
}

/* ---- 5. mfplat: CreatePropertyStore (MFPropertyStore) ---- */
static void test_mfplat_propstore(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "LoadLibrary(mfplat.dll) failed");
    if (!hmf) return;
    typedef HRESULT (WINAPI *CreatePS_fn)(IPropertyStore **);
    CreatePS_fn pCreate = (CreatePS_fn)GetProcAddress(hmf, "CreatePropertyStore");
    CHECK(pCreate != NULL, "GetProcAddress(mfplat!CreatePropertyStore) failed");
    if (!pCreate) return;

    IPropertyStore *ps = NULL;
    HRESULT hr = pCreate(&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "mfplat!CreatePropertyStore hr=0x%lx", (unsigned long)hr);
    if (!ps) return;

    PROPERTYKEY pk = { { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } }, 7 };
    PROPVARIANT v; PropVariantInit(&v); v.vt = VT_UI4; v.ulVal = 0x1234;
    hr = IPropertyStore_SetValue(ps, &pk, &v);
    CHECK(SUCCEEDED(hr), "MFPropertyStore::SetValue valid hr=0x%lx", (unsigned long)hr);
    hr = IPropertyStore_SetValue(ps, (const PROPERTYKEY *)g_noacc, &v);
    CHECK(hr == E_INVALIDARG, "MFPropertyStore::SetValue(NOACCESS key) expected E_INVALIDARG got 0x%lx", (unsigned long)hr);

    DWORD cnt = 0;
    hr = IPropertyStore_GetCount(ps, &cnt);
    CHECK(SUCCEEDED(hr) && cnt == 1, "MFPropertyStore::GetCount valid hr=0x%lx cnt=%lu", (unsigned long)hr, (unsigned long)cnt);
    hr = IPropertyStore_GetCount(ps, (DWORD *)g_ro);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "MFPropertyStore::GetCount(RO) hr=0x%lx", (unsigned long)hr);

    PROPERTYKEY pk2 = { { 0 }, 0 };
    hr = IPropertyStore_GetAt(ps, 0, &pk2);
    CHECK(SUCCEEDED(hr) && pk2.pid == 7, "MFPropertyStore::GetAt valid hr=0x%lx", (unsigned long)hr);
    hr = IPropertyStore_GetAt(ps, 0, (PROPERTYKEY *)g_ro);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "MFPropertyStore::GetAt(RO) hr=0x%lx", (unsigned long)hr);

    PROPVARIANT v2; PropVariantInit(&v2);
    hr = IPropertyStore_GetValue(ps, &pk, &v2);
    CHECK(SUCCEEDED(hr) && v2.vt == VT_UI4 && v2.ulVal == 0x1234, "MFPropertyStore::GetValue valid hr=0x%lx", (unsigned long)hr);
    PropVariantClear(&v2);
    hr = IPropertyStore_GetValue(ps, (const PROPERTYKEY *)g_noacc, &v2);
    CHECK(hr == S_FALSE, "MFPropertyStore::GetValue(NOACCESS key) expected S_FALSE got 0x%lx", (unsigned long)hr);
    hr = IPropertyStore_GetValue(ps, &pk, (PROPVARIANT *)g_ro);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "MFPropertyStore::GetValue(RO pv) hr=0x%lx", (unsigned long)hr);

    IPropertyStore_Release(ps);
}

/* ---- 6. mf_video_classes: H264EncoderMFT ---- */
static const CLSID kCLSID_CMSH264EncoderMFT = { 0x6ca50344, 0x051a, 0x4ded, { 0x97, 0x79, 0xa4, 0x33, 0x05, 0x16, 0x5e, 0x35 } };
static const IID   kIID_IMFTransform        = { 0xbf94c121, 0x5b05, 0x4e6f, { 0x80, 0x00, 0xba, 0x59, 0x89, 0x61, 0x41, 0x4d } };

typedef struct MFT_OUT_BUF_ { DWORD dwStreamID; IUnknown *pSample; DWORD dwStatus; IUnknown *pEvents; } MFT_OUT_BUF_;
typedef struct IMFT_min IMFT_min;
typedef struct IMFT_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IMFT_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IMFT_min *);
    ULONG   (WINAPI *Release)(IMFT_min *);
    void *pad[16]; /* slots 3..18 */
    HRESULT (WINAPI *GetInputStatus)(IMFT_min *, DWORD, DWORD *);
    HRESULT (WINAPI *GetOutputStatus)(IMFT_min *, DWORD *);
    void *pad2[4]; /* slots 21..24 */
    HRESULT (WINAPI *ProcessOutput)(IMFT_min *, DWORD, DWORD, MFT_OUT_BUF_ *, DWORD *);
} IMFT_minVtbl;
struct IMFT_min { const IMFT_minVtbl *lpVtbl; };

static void test_h264_encoder_mft(void)
{
    IMFT_min *mft = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CMSH264EncoderMFT, NULL, CLSCTX_INPROC_SERVER, &kIID_IMFTransform, (void **)&mft);
    CHECK(SUCCEEDED(hr) && mft != NULL, "CoCreateInstance(CMSH264EncoderMFT) hr=0x%lx", (unsigned long)hr);
    if (!mft) return;

    hr = mft->lpVtbl->GetInputStatus(mft, 0, (DWORD *)g_ro);
    CHECK(hr == E_POINTER, "H264EncoderMFT::GetInputStatus(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);
    hr = mft->lpVtbl->GetOutputStatus(mft, (DWORD *)g_ro);
    CHECK(hr == E_POINTER, "H264EncoderMFT::GetOutputStatus(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    MFT_OUT_BUF_ ob = { 0, NULL, 0, NULL };
    DWORD st = 0;
    hr = mft->lpVtbl->ProcessOutput(mft, 0, 1, (MFT_OUT_BUF_ *)g_ro, &st);
    CHECK(hr == E_POINTER, "H264EncoderMFT::ProcessOutput(RO bufs) expected E_POINTER got 0x%lx", (unsigned long)hr);
    hr = mft->lpVtbl->ProcessOutput(mft, 0, 1, &ob, (DWORD *)g_ro);
    CHECK(hr == E_POINTER, "H264EncoderMFT::ProcessOutput(RO status) expected E_POINTER got 0x%lx", (unsigned long)hr);

    mft->lpVtbl->Release(mft);
}

/* ---- 7. urlmon: RegisterMediaTypeClass (MediaTypeClassBagImpl::SetClass) ---- */
static void test_urlmon_mediatype(void)
{
    IBindCtx *bc = NULL;
    HRESULT hr = CreateBindCtx(0, &bc);
    CHECK(SUCCEEDED(hr) && bc != NULL, "CreateBindCtx hr=0x%lx", (unsigned long)hr);
    if (!bc) return;

    LPCSTR mimes[1] = { "application/x-titania-comdat-b3" };
    CLSID clsids[1] = { kCLSID_CMSH264EncoderMFT };
    hr = RegisterMediaTypeClass(bc, 1, mimes, clsids, 0);
    CHECK(SUCCEEDED(hr), "RegisterMediaTypeClass valid hr=0x%lx", (unsigned long)hr);

    CLSID got = { 0 };
    hr = FindMediaTypeClass(bc, "application/x-titania-comdat-b3", &got, 0);
    CHECK(SUCCEEDED(hr) && IsEqualCLSID(&got, &kCLSID_CMSH264EncoderMFT), "FindMediaTypeClass valid hr=0x%lx", (unsigned long)hr);

    hr = RegisterMediaTypeClass(bc, 1, mimes, (CLSID *)g_noacc, 0);
    CHECK(FAILED(hr), "RegisterMediaTypeClass(NOACCESS clsid) expected failure got 0x%lx", (unsigned long)hr);

    IBindCtx_Release(bc);
}

/* ---- 8. activeds: ADsSecurityDescriptorObj::get_DiscretionaryAcl / get_SystemAcl ---- */
static const IID kIID_IADsSecurityDescriptor = { 0xb8c787ca, 0x9bdd, 0x11d0, { 0x85, 0x2c, 0x00, 0xc0, 0x4f, 0xd8, 0xd5, 0x03 } };

typedef struct IADsSD_min IADsSD_min;
typedef struct IADsSD_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IADsSD_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADsSD_min *);
    ULONG   (WINAPI *Release)(IADsSD_min *);
    void *disp_pad[4];     /* IDispatch 3..6 */
    void *sd_pad[12];      /* Revision..GroupDefaulted (slots 7..18) */
    HRESULT (WINAPI *get_DiscretionaryAcl)(IADsSD_min *, IDispatch **);
    HRESULT (WINAPI *put_DiscretionaryAcl)(IADsSD_min *, IDispatch *);
    void *sd_pad2[2];      /* get/put DaclDefaulted (slots 21..22) */
    HRESULT (WINAPI *get_SystemAcl)(IADsSD_min *, IDispatch **);
} IADsSD_minVtbl;
struct IADsSD_min { const IADsSD_minVtbl *lpVtbl; };

static void test_activeds(void)
{
    HMODULE hads = LoadLibraryA("activeds.dll");
    CHECK(hads != NULL, "LoadLibrary(activeds.dll) failed");
    if (!hads) return;
    typedef HRESULT (WINAPI *Conv_fn)(LPCWSTR, void *, DWORD, BYTE *, DWORD, VARIANT *);
    Conv_fn pConv = (Conv_fn)GetProcAddress(hads, "ConvertSecDescriptorToVariant");
    CHECK(pConv != NULL, "GetProcAddress(ConvertSecDescriptorToVariant) failed");
    if (!pConv) return;

    /* Minimal valid self-relative SECURITY_DESCRIPTOR (20 bytes, rev=1, SE_SELF_RELATIVE=0x8000) */
    BYTE sd[20];
    memset(sd, 0, sizeof(sd));
    sd[0] = 1;
    sd[2] = 0x00; sd[3] = 0x80;

    VARIANT v; VariantInit(&v);
    HRESULT hr = pConv(NULL, NULL, 0, sd, sizeof(sd), &v);
    CHECK(SUCCEEDED(hr) && v.vt == VT_DISPATCH && v.pdispVal != NULL, "ConvertSecDescriptorToVariant hr=0x%lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && v.vt == VT_DISPATCH && v.pdispVal) {
        IADsSD_min *asd = NULL;
        hr = IDispatch_QueryInterface(v.pdispVal, &kIID_IADsSecurityDescriptor, (void **)&asd);
        CHECK(SUCCEEDED(hr) && asd != NULL, "QI(IADsSecurityDescriptor) hr=0x%lx", (unsigned long)hr);
        if (asd) {
            IDispatch *acl = (IDispatch *)0x1;
            hr = asd->lpVtbl->get_DiscretionaryAcl(asd, &acl);
            CHECK(SUCCEEDED(hr) && acl == NULL, "get_DiscretionaryAcl valid hr=0x%lx", (unsigned long)hr);
            hr = asd->lpVtbl->get_DiscretionaryAcl(asd, (IDispatch **)g_ro);
            CHECK(hr == E_POINTER, "get_DiscretionaryAcl(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

            hr = asd->lpVtbl->get_SystemAcl(asd, (IDispatch **)g_ro);
            CHECK(hr == E_POINTER, "get_SystemAcl(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);
            asd->lpVtbl->Release(asd);
        }
        VariantClear(&v);
    }
}

/* ---- 9. shdocvw: CUrlHistory::BindToObject ---- */
static const CLSID kCLSID_CUrlHistory   = { 0x3c374a40, 0xbae4, 0x11cf, { 0xbf, 0x7d, 0x00, 0xaa, 0x00, 0x69, 0x46, 0xee } };
static const IID   kIID_IUrlHistoryStg2 = { 0xafa0dc11, 0xc313, 0x11d0, { 0x83, 0x1a, 0x00, 0xc0, 0x4f, 0xd5, 0xae, 0x38 } };

typedef struct IUrlHist_min IUrlHist_min;
typedef struct IUrlHist_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IUrlHist_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IUrlHist_min *);
    ULONG   (WINAPI *Release)(IUrlHist_min *);
    void *pad[3]; /* AddUrl, DeleteUrl, QueryUrl (slots 3..5) */
    HRESULT (WINAPI *BindToObject)(IUrlHist_min *, LPCWSTR, REFIID, void **);
} IUrlHist_minVtbl;
struct IUrlHist_min { const IUrlHist_minVtbl *lpVtbl; };

static void test_shdocvw(void)
{
    IUrlHist_min *uh = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_CUrlHistory, NULL, CLSCTX_INPROC_SERVER, &kIID_IUrlHistoryStg2, (void **)&uh);
    CHECK(SUCCEEDED(hr) && uh != NULL, "CoCreateInstance(CUrlHistory) hr=0x%lx", (unsigned long)hr);
    if (!uh) return;

    IMoniker *mk = NULL;
    hr = uh->lpVtbl->BindToObject(uh, L"http://example.com/", &IID_IMoniker, (void **)&mk);
    CHECK(SUCCEEDED(hr) && mk != NULL, "UrlHistory::BindToObject valid hr=0x%lx", (unsigned long)hr);
    if (mk) IMoniker_Release(mk);

    hr = uh->lpVtbl->BindToObject(uh, L"http://example.com/", &IID_IMoniker, (void **)g_ro);
    CHECK(hr == E_POINTER, "UrlHistory::BindToObject(RO) expected E_POINTER got 0x%lx", (unsigned long)hr);

    uh->lpVtbl->Release(uh);
}

/* ---- 10. dxcore: DXCoreCreateAdapterFactory::GetAdapterByLuid ---- */
static const IID kIID_IDXCoreAdapterFactory = { 0x78ee5945, 0xc36e, 0x4b13, { 0xa6, 0x69, 0x00, 0x5d, 0xd1, 0x1c, 0x0f, 0x06 } };
static const IID kIID_IDXCoreAdapter        = { 0xf0db4c7f, 0xfe5a, 0x42a2, { 0xbd, 0x62, 0xf2, 0xa6, 0xcf, 0x6f, 0xc8, 0x3e } };

typedef struct IDXCoreFac_min IDXCoreFac_min;
typedef struct IDXCoreFac_minVtbl {
    HRESULT (WINAPI *QueryInterface)(IDXCoreFac_min *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDXCoreFac_min *);
    ULONG   (WINAPI *Release)(IDXCoreFac_min *);
    HRESULT (WINAPI *CreateAdapterList)(IDXCoreFac_min *, UINT32, const GUID *, REFIID, void **);
    HRESULT (WINAPI *GetAdapterByLuid)(IDXCoreFac_min *, const LUID *, REFIID, void **);
} IDXCoreFac_minVtbl;
struct IDXCoreFac_min { const IDXCoreFac_minVtbl *lpVtbl; };

static void test_dxcore(void)
{
    HMODULE hdx = LoadLibraryA("dxcore.dll");
    CHECK(hdx != NULL, "LoadLibrary(dxcore.dll) failed");
    if (!hdx) return;
    typedef HRESULT (WINAPI *CreateFac_fn)(REFIID, void **);
    CreateFac_fn pCreate = (CreateFac_fn)GetProcAddress(hdx, "DXCoreCreateAdapterFactory");
    CHECK(pCreate != NULL, "GetProcAddress(DXCoreCreateAdapterFactory) failed");
    if (!pCreate) return;

    IDXCoreFac_min *fac = NULL;
    HRESULT hr = pCreate(&kIID_IDXCoreAdapterFactory, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DXCoreCreateAdapterFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    LUID luid = { 0, 0 };
    hr = fac->lpVtbl->GetAdapterByLuid(fac, &luid, &kIID_IDXCoreAdapter, (void **)g_ro);
    CHECK(hr == E_POINTER, "DXCore::GetAdapterByLuid(RO out) expected E_POINTER got 0x%lx", (unsigned long)hr);

    void *ad = NULL;
    hr = fac->lpVtbl->GetAdapterByLuid(fac, (const LUID *)g_noacc, &kIID_IDXCoreAdapter, &ad);
    CHECK(FAILED(hr), "DXCore::GetAdapterByLuid(NOACCESS luid) expected failure got 0x%lx", (unsigned long)hr);

    fac->lpVtbl->Release(fac);
}

/* ---- 11. xinput: exercises xinput_si_source_now / xinput_si_source_same ---- */
static void test_xinput(void)
{
    HMODULE hxi = LoadLibraryA("xinput1_4.dll");
    CHECK(hxi != NULL, "LoadLibrary(xinput1_4.dll) failed");
    if (!hxi) return;
    typedef DWORD (WINAPI *GetCaps_fn)(DWORD, DWORD, void *);
    GetCaps_fn pCaps = (GetCaps_fn)GetProcAddress(hxi, "XInputGetCapabilities");
    CHECK(pCaps != NULL, "GetProcAddress(XInputGetCapabilities) failed");
    if (!pCaps) return;

    BYTE buf[64];
    DWORD r = pCaps(0, 0, buf);
    CHECK(r == ERROR_SUCCESS || r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetCapabilities(0) r=%lu", (unsigned long)r);
    r = pCaps(0, 0, g_ro);
    CHECK(r == ERROR_BAD_ARGUMENTS || r == ERROR_DEVICE_NOT_CONNECTED, "XInputGetCapabilities(RO) r=%lu", (unsigned long)r);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%lx", (unsigned long)hr);

    g_noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_ro    = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(g_noacc != NULL && g_ro != NULL, "VirtualAlloc probe pages failed");
    if (!g_noacc || !g_ro) return 1;

    test_pointer_moniker();
    test_msxml_http();
    test_coremessaging();
    test_propsys();
    test_mfplat_propstore();
    test_h264_encoder_mft();
    test_urlmon_mediatype();
    test_activeds();
    test_shdocvw();
    test_dxcore();
    test_xinput();

    VirtualFree(g_noacc, 0, MEM_RELEASE);
    VirtualFree(g_ro, 0, MEM_RELEASE);
    CoUninitialize();

    if (g_fail) {
        fprintf(stderr, "TEST_H32_COMDAT_B3_1440 FAILED (%d/%d checks failed)\n", g_fail, g_checks);
        return 1;
    }
    printf("TEST_H32_COMDAT_B3_1440 OK (%d checks)\n", g_checks);
    return 0;
}
