/*
 * Wave 1420 regression test: Guest-boundary safety
 *   - Unprobed guest pointers under locks (CryptFindOIDInfo, INamedPropertyStore + IMallocSpy,
 *     MSXML XslTemplate/SchemaCache/DOM/XMLHTTP, IWbemPath, ITfClientId)
 *   - SEH unwind lock/condvar cleanup (urlmon BindProtocolObj::Continue -> cross-thread Terminate,
 *     MSXML DOM SEH unwind -> cross-thread access)
 *   - Guest-header TOCTOU snapshot & boundary safety (RtlDuplicateUnicodeString, SHAddDataBlock,
 *     FDSA_InsertItem/DeleteItem, SnmpUtilOidAppend, RegInstallA/W, PfxInsertPrefix/FindPrefix,
 *     RpcEpUnregister, PropCopyMore, NtUserSetClipboardData, DestroyWindow/DeleteObject fast-path)
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <wincrypt.h>
#include <propsys.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <rpc.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        InterlockedIncrement(&g_fail); \
    } \
} while (0)

static void *g_noaccess = NULL;
static void *g_readonly = NULL;

static void init_bad_pages(void)
{
    g_noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    g_readonly = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_readonly) {
        memset(g_readonly, 0x55, 4096);
        DWORD oldp = 0;
        VirtualProtect(g_readonly, 4096, PAGE_READONLY, &oldp);
    }
    CHECK(g_noaccess != NULL && g_readonly != NULL, "VirtualAlloc bad pages");
}

/* ================================================================ 1. CryptFindOIDInfo */
static void test_crypt_find_oid_info(void)
{
    for (DWORD kt = 1; kt <= 6; kt++) {
        PCCRYPT_OID_INFO oi = CryptFindOIDInfo(kt, g_noaccess, 0);
        CHECK(oi == NULL, "CryptFindOIDInfo(kt=%lu, noaccess) = %p", (unsigned long)kt, oi);
    }
    const WCHAR *cng_bad1[2] = { (const WCHAR *)g_noaccess, L"RSA" };
    const WCHAR *cng_bad2[2] = { L"SHA256", (const WCHAR *)g_noaccess };
    CHECK(CryptFindOIDInfo(6, (void *)cng_bad1, 0) == NULL, "CryptFindOIDInfo(CNG_SIGN, bad[0])");
    CHECK(CryptFindOIDInfo(6, (void *)cng_bad2, 0) == NULL, "CryptFindOIDInfo(CNG_SIGN, bad[1])");

    PCCRYPT_OID_INFO sha256 = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"2.16.840.1.101.3.4.2.1", 0);
    CHECK(sha256 != NULL, "CryptFindOIDInfo(SHA256 OID) valid lookup");
    ALG_ID alg = CALG_SHA1;
    PCCRYPT_OID_INFO by_alg = CryptFindOIDInfo(CRYPT_OID_INFO_ALGID_KEY, &alg, 0);
    CHECK(by_alg != NULL, "CryptFindOIDInfo(CALG_SHA1) valid lookup");
    PCCRYPT_OID_INFO by_cng = CryptFindOIDInfo(CRYPT_OID_INFO_CNG_ALGID_KEY, (void *)L"SHA256", 0);
    CHECK(by_cng != NULL, "CryptFindOIDInfo(CNG SHA256) valid lookup");
}

/* ================================================================ 2. propsys + IMallocSpy */
static volatile LONG g_spy_allocs = 0;
static volatile LONG g_spy_frees = 0;

typedef struct {
    IMallocSpy iface;
    LONG refs;
} TestMallocSpy;

static HRESULT WINAPI spy_qi(IMallocSpy *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IMallocSpy)) {
        InterlockedIncrement(&((TestMallocSpy *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI spy_addref(IMallocSpy *This) { return InterlockedIncrement(&((TestMallocSpy *)This)->refs); }
static ULONG WINAPI spy_release(IMallocSpy *This) { return InterlockedDecrement(&((TestMallocSpy *)This)->refs); }
static SIZE_T WINAPI spy_pre_alloc(IMallocSpy *This, SIZE_T cb) { (void)This; InterlockedIncrement(&g_spy_allocs); return cb; }
static void *WINAPI spy_post_alloc(IMallocSpy *This, void *p) { (void)This; return p; }
static void *WINAPI spy_pre_free(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; if (p) InterlockedIncrement(&g_spy_frees); return p; }
static void WINAPI spy_post_free(IMallocSpy *This, BOOL f) { (void)This; (void)f; }
static SIZE_T WINAPI spy_pre_realloc(IMallocSpy *This, void *p, SIZE_T cb, void **pp, BOOL f) { (void)This; (void)f; *pp = p; return cb; }
static void *WINAPI spy_post_realloc(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static void *WINAPI spy_pre_getsize(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static SIZE_T WINAPI spy_post_getsize(IMallocSpy *This, SIZE_T cb, BOOL f) { (void)This; (void)f; return cb; }
static void *WINAPI spy_pre_didalloc(IMallocSpy *This, void *p, BOOL f) { (void)This; (void)f; return p; }
static int WINAPI spy_post_didalloc(IMallocSpy *This, void *p, BOOL f, int r) { (void)This; (void)p; (void)f; return r; }
static void WINAPI spy_pre_heapmin(IMallocSpy *This) { (void)This; }
static void WINAPI spy_post_heapmin(IMallocSpy *This) { (void)This; }

static IMallocSpyVtbl g_spy_vtbl = {
    spy_qi, spy_addref, spy_release,
    spy_pre_alloc, spy_post_alloc,
    spy_pre_free, spy_post_free,
    spy_pre_realloc, spy_post_realloc,
    spy_pre_getsize, spy_post_getsize,
    spy_pre_didalloc, spy_post_didalloc,
    spy_pre_heapmin, spy_post_heapmin
};

static const IID IID_INamedPropertyStore_t = { 0x71604b0f, 0x97b0, 0x4764, { 0x85, 0x77, 0x2f, 0x13, 0xe9, 0x8a, 0x14, 0x22 } };

typedef HRESULT (WINAPI *pfn_PSCreateMemoryPropertyStore)(REFIID, void **);
typedef HRESULT (WINAPI *pfn_InitPropVariantFromBuffer)(const void *, UINT, PROPVARIANT *);

static void test_propsys_boundary_and_spy(void)
{
    HMODULE ps = LoadLibraryW(L"propsys.dll");
    CHECK(ps != NULL, "LoadLibrary propsys.dll");
    if (!ps) return;
    pfn_PSCreateMemoryPropertyStore pCreate = (pfn_PSCreateMemoryPropertyStore)GetProcAddress(ps, "PSCreateMemoryPropertyStore");
    pfn_InitPropVariantFromBuffer pInitBuf = (pfn_InitPropVariantFromBuffer)GetProcAddress(ps, "InitPropVariantFromBuffer");
    CHECK(pCreate != NULL && pInitBuf != NULL, "propsys exports");
    if (!pCreate || !pInitBuf) return;

    TestMallocSpy spy = { { &g_spy_vtbl }, 1 };
    HRESULT hr = CoRegisterMallocSpy(&spy.iface);
    CHECK(hr == S_OK, "CoRegisterMallocSpy hr=%#lx", (unsigned long)hr);

    LONG before_a = g_spy_allocs, before_f = g_spy_frees;
    PROPVARIANT pv;
    PropVariantInit(&pv);
    const BYTE payload[16] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16 };
    hr = pInitBuf(payload, sizeof(payload), &pv);
    CHECK(hr == S_OK, "InitPropVariantFromBuffer hr=%#lx", (unsigned long)hr);
    CHECK(g_spy_allocs > before_a, "propsys co_alloc tracked by IMallocSpy (%ld -> %ld)", (long)before_a, (long)g_spy_allocs);
    if (pv.vt == (VT_VECTOR | VT_UI1) && pv.caub.pElems) {
        CoTaskMemFree(pv.caub.pElems);
        pv.caub.pElems = NULL;
        pv.caub.cElems = 0;
        pv.vt = VT_EMPTY;
    }
    CHECK(g_spy_frees > before_f, "propsys buffer CoTaskMemFree tracked by IMallocSpy (%ld -> %ld)", (long)before_f, (long)g_spy_frees);
    CoRevokeMallocSpy();

    INamedPropertyStore *nps = NULL;
    hr = pCreate(&IID_INamedPropertyStore_t, (void **)&nps);
    CHECK(hr == S_OK && nps != NULL, "PSCreateMemoryPropertyStore(INamedPropertyStore) hr=%#lx", (unsigned long)hr);
    if (!nps) return;

    PROPVARIANT v;
    PropVariantInit(&v);
    v.vt = VT_UI4;
    v.ulVal = 0x1420u;
    CHECK(INamedPropertyStore_SetNamedValue(nps, L"alpha", &v) == S_OK, "SetNamedValue valid");

    /* Bad guest pointers under lock must return error cleanly, not fatal-abort */
    CHECK(FAILED(INamedPropertyStore_GetNamedValue(nps, L"alpha", (PROPVARIANT *)g_readonly)), "GetNamedValue(ro pv)");
    CHECK(FAILED(INamedPropertyStore_GetNamedValue(nps, L"alpha", (PROPVARIANT *)g_noaccess)), "GetNamedValue(noaccess pv)");
    CHECK(FAILED(INamedPropertyStore_GetNamedValue(nps, (LPCWSTR)g_noaccess, &v)), "GetNamedValue(noaccess name)");
    CHECK(FAILED(INamedPropertyStore_SetNamedValue(nps, (LPCWSTR)g_noaccess, &v)), "SetNamedValue(noaccess name)");
    CHECK(FAILED(INamedPropertyStore_SetNamedValue(nps, L"beta", (const PROPVARIANT *)g_noaccess)), "SetNamedValue(noaccess pv)");
    CHECK(FAILED(INamedPropertyStore_GetNameCount(nps, (DWORD *)g_readonly)), "GetNameCount(ro)");
    CHECK(FAILED(INamedPropertyStore_GetNameAt(nps, 0, (BSTR *)g_readonly)), "GetNameAt(ro)");

    PROPVARIANT out;
    PropVariantInit(&out);
    CHECK(INamedPropertyStore_GetNamedValue(nps, L"alpha", &out) == S_OK && out.vt == VT_UI4 && out.ulVal == 0x1420u,
          "GetNamedValue valid after bad ptrs");
    DWORD cnt = 0;
    CHECK(INamedPropertyStore_GetNameCount(nps, &cnt) == S_OK && cnt == 1, "GetNameCount == 1");
    BSTR bname = NULL;
    CHECK(INamedPropertyStore_GetNameAt(nps, 0, &bname) == S_OK && bname && wcscmp(bname, L"alpha") == 0, "GetNameAt(0)");
    if (bname) SysFreeString(bname);
    INamedPropertyStore_Release(nps);
}

/* ================================================================ 3. MSXML & XMLHTTP */
static const CLSID CLSID_XSLTemplate_t   = { 0x2933BF94, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
static const IID   IID_IXSLTemplate_t    = { 0x2933BF93, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
static const CLSID CLSID_SchemaCache40_t = { 0x88D969C2, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const IID   IID_ISchemaColl2_t    = { 0x50EA08B0, 0xDD1B, 0x4664, { 0x9A, 0x50, 0xC2, 0xF4, 0x0F, 0x4B, 0xD7, 0x9A } };
static const CLSID CLSID_DOMDoc60_t      = { 0x88D96A05, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const IID   IID_IXMLDOMDoc2_t     = { 0x2933BF95, 0x7B36, 0x11D2, { 0xB2, 0x0E, 0x00, 0xC0, 0x4F, 0x98, 0x3E, 0x60 } };
static const CLSID CLSID_XMLHTTP60_t     = { 0x88D96A0A, 0xF192, 0x11D4, { 0xA6, 0x5F, 0x00, 0x40, 0x96, 0x32, 0x51, 0xE5 } };
static const IID   IID_IXMLHTTPReq_t     = { 0xED8C108D, 0x4349, 0x11D2, { 0x91, 0xA4, 0x00, 0xC0, 0x4F, 0x79, 0x69, 0xE8 } };

/* Minimal vtable wrappers matching MSXML COM layouts */
typedef struct {
    void *vtbl;
} RawCom;

static void test_msxml_boundary(void)
{
    /* XslTemplate: slots 7=putref_stylesheet, 8=get_stylesheet, 9=createProcessor */
    RawCom *tpl = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_XSLTemplate_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate_t, (void **)&tpl);
    CHECK(hr == S_OK && tpl != NULL, "CoCreateInstance XSLTemplate hr=%#lx", (unsigned long)hr);
    if (tpl) {
        typedef HRESULT (WINAPI *get_sheet_fn)(void *, void **);
        typedef HRESULT (WINAPI *create_proc_fn)(void *, void **);
        void **vt = (void **)tpl->vtbl;
        CHECK(FAILED(((get_sheet_fn)vt[8])(tpl, (void **)g_readonly)), "XslTemplate::get_stylesheet(ro)");
        CHECK(FAILED(((get_sheet_fn)vt[8])(tpl, (void **)g_noaccess)), "XslTemplate::get_stylesheet(noaccess)");
        CHECK(FAILED(((create_proc_fn)vt[9])(tpl, (void **)g_readonly)), "XslTemplate::createProcessor(ro)");
        void *sh = (void *)1;
        CHECK(((get_sheet_fn)vt[8])(tpl, &sh) == S_OK && sh == NULL, "XslTemplate::get_stylesheet valid after bad ptrs");
        IUnknown_Release((IUnknown *)tpl);
    }

    /* SchemaCache30: IXMLDOMSchemaCollection2 slots:
     * 7=add, 8=get, 9=remove, 10=get_length, 11=get_namespaceURI, 12=addCollection, 13=get__newEnum,
     * 14=validate, 15=put_validateOnLoad, 16=get_validateOnLoad */
    CLSID clsid_sc30;
    hr = CLSIDFromProgID(L"Msxml2.XMLSchemaCache.3.0", &clsid_sc30);
    CHECK(hr == S_OK, "CLSIDFromProgID XMLSchemaCache.3.0 hr=%#lx", (unsigned long)hr);
    RawCom *sc = NULL;
    if (hr == S_OK)
        hr = CoCreateInstance(&clsid_sc30, NULL, CLSCTX_INPROC_SERVER, &IID_ISchemaColl2_t, (void **)&sc);
    CHECK(hr == S_OK && sc != NULL, "CoCreateInstance SchemaCache30 hr=%#lx", (unsigned long)hr);
    if (sc) {
        typedef HRESULT (WINAPI *sc_get_fn)(void *, BSTR, void **);
        typedef HRESULT (WINAPI *sc_rem_fn)(void *, BSTR);
        typedef HRESULT (WINAPI *sc_len_fn)(void *, LONG *);
        typedef HRESULT (WINAPI *sc_ns_fn)(void *, LONG, BSTR *);
        typedef HRESULT (WINAPI *sc_getvol_fn)(void *, VARIANT_BOOL *);
        void **vt = (void **)sc->vtbl;
        void *nd = NULL;
        BSTR urn = SysAllocString(L"urn:hunt5");
        CHECK(FAILED(((sc_get_fn)vt[8])(sc, (BSTR)g_noaccess, &nd)), "SchemaCache::get(bad uri)");
        CHECK(FAILED(((sc_get_fn)vt[8])(sc, urn, (void **)g_readonly)), "SchemaCache::get(ro out)");
        CHECK(FAILED(((sc_rem_fn)vt[9])(sc, (BSTR)g_noaccess)), "SchemaCache::remove(bad uri)");
        CHECK(FAILED(((sc_len_fn)vt[10])(sc, (LONG *)g_readonly)), "SchemaCache::get_length(ro)");
        CHECK(FAILED(((sc_ns_fn)vt[11])(sc, 0, (BSTR *)g_readonly)), "SchemaCache::get_namespaceURI(ro)");
        CHECK(FAILED(((sc_getvol_fn)vt[16])(sc, (VARIANT_BOOL *)g_readonly)), "SchemaCache::get_validateOnLoad(ro)");
        LONG len = -1;
        VARIANT_BOOL vol = VARIANT_FALSE;
        CHECK(((sc_len_fn)vt[10])(sc, &len) == S_OK && len == 0, "SchemaCache::get_length valid");
        CHECK(((sc_getvol_fn)vt[16])(sc, &vol) == S_OK && vol == VARIANT_TRUE, "SchemaCache::get_validateOnLoad valid");
        SysFreeString(urn);
        IUnknown_Release((IUnknown *)sc);
    }

    /* DOMDocument60: IXMLDOMDocument slots:
     * 55=getElementsByTagName, 60=get_parseError, 65=loadXML,
     * IXMLDOMDocument2: 80=setProperty, IXMLDOMDocument3: 83=importNode */
    RawCom *doc = NULL;
    hr = CoCreateInstance(&CLSID_DOMDoc60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc2_t, (void **)&doc);
    CHECK(hr == S_OK && doc != NULL, "CoCreateInstance DOMDoc60 hr=%#lx", (unsigned long)hr);
    if (doc) {
        typedef HRESULT (WINAPI *loadxml_fn)(void *, BSTR, VARIANT_BOOL *);
        typedef HRESULT (WINAPI *getbytag_fn)(void *, BSTR, void **);
        typedef HRESULT (WINAPI *getpe_fn)(void *, void **);
        void **vt = (void **)doc->vtbl;
        BSTR xml = SysAllocString(L"<root><item/></root>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        hr = ((loadxml_fn)vt[65])(doc, xml, &ok);
        CHECK(hr == S_OK && ok == VARIANT_TRUE, "DOM::loadXML hr=%#lx ok=%d", (unsigned long)hr, (int)ok);
        void *nl = NULL;
        BSTR tag = SysAllocString(L"item");
        CHECK(FAILED(((getbytag_fn)vt[55])(doc, (BSTR)g_noaccess, &nl)), "DOM::getElementsByTagName(bad tag)");
        CHECK(FAILED(((getbytag_fn)vt[55])(doc, tag, (void **)g_readonly)), "DOM::getElementsByTagName(ro out)");
        CHECK(FAILED(((getpe_fn)vt[60])(doc, (void **)g_readonly)), "DOM::get_parseError(ro out)");
        CHECK(((getbytag_fn)vt[55])(doc, tag, &nl) == S_OK && nl != NULL, "DOM::getElementsByTagName valid");
        if (nl) IUnknown_Release((IUnknown *)nl);
        SysFreeString(tag);
        SysFreeString(xml);
        IUnknown_Release((IUnknown *)doc);
    }

    /* IXMLHTTPRequest: slots 13=get_status, 14=get_statusText, 19=get_readyState */
    RawCom *xh = NULL;
    hr = CoCreateInstance(&CLSID_XMLHTTP60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLHTTPReq_t, (void **)&xh);
    CHECK(hr == S_OK && xh != NULL, "CoCreateInstance XMLHTTP60 hr=%#lx", (unsigned long)hr);
    if (xh) {
        typedef HRESULT (WINAPI *get_long_fn)(void *, LONG *);
        typedef HRESULT (WINAPI *get_bstr_fn)(void *, BSTR *);
        void **vt = (void **)xh->vtbl;
        CHECK(FAILED(((get_long_fn)vt[13])(xh, (LONG *)g_readonly)), "HttpRequest::get_status(ro)");
        CHECK(FAILED(((get_bstr_fn)vt[14])(xh, (BSTR *)g_readonly)), "HttpRequest::get_statusText(ro)");
        CHECK(FAILED(((get_long_fn)vt[19])(xh, (LONG *)g_readonly)), "HttpRequest::get_readyState(ro)");
        LONG rs = -1;
        CHECK(((get_long_fn)vt[19])(xh, &rs) == S_OK && rs == 0, "HttpRequest::get_readyState valid");
        IUnknown_Release((IUnknown *)xh);
    }
}

/* ---- 3b. MSXML SEH unwind + cross-thread lock + SuspendThread check ---- */
#define EXC_MSXML_UNWIND 0xE0051421u
static jmp_buf g_msx_jmp;
static volatile LONG g_msx_caught = 0;

static LONG CALLBACK msx_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_MSXML_UNWIND) {
        InterlockedIncrement(&g_msx_caught);
        longjmp(g_msx_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct { IDispatch iface; LONG refs; } ThrowDisp;
static HRESULT WINAPI td_qi(IDispatch *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IDispatch)) {
        InterlockedIncrement(&((ThrowDisp *)This)->refs); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI td_addref(IDispatch *This) { return InterlockedIncrement(&((ThrowDisp *)This)->refs); }
static ULONG WINAPI td_release(IDispatch *This) { return InterlockedDecrement(&((ThrowDisp *)This)->refs); }
static HRESULT WINAPI td_gtic(IDispatch *This, UINT *n) { (void)This; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI td_gti(IDispatch *This, UINT i, LCID l, ITypeInfo **t) { (void)This; (void)i; (void)l; if (t) *t = NULL; return E_NOTIMPL; }
static HRESULT WINAPI td_gid(IDispatch *This, REFIID r, LPOLESTR *n, UINT c, LCID l, DISPID *d) { (void)This; (void)r; (void)n; (void)c; (void)l; (void)d; return DISP_E_UNKNOWNNAME; }
static HRESULT WINAPI td_invoke(IDispatch *This, DISPID id, REFIID r, LCID l, WORD f, DISPPARAMS *p, VARIANT *res, EXCEPINFO *e, UINT *ae)
{
    (void)This; (void)id; (void)r; (void)l; (void)f; (void)p; (void)res; (void)e; (void)ae;
    RaiseException(EXC_MSXML_UNWIND, 0, 0, NULL);
    return E_FAIL;
}
static IDispatchVtbl g_td_vtbl = { td_qi, td_addref, td_release, td_gtic, td_gti, td_gid, td_invoke };

typedef struct { RawCom *doc; RawCom *tpl; HANDLE ready_ev; volatile LONG stop; int ok; } MsxWorkerCtx;

static DWORD WINAPI msx_unwind_worker(LPVOID arg)
{
    MsxWorkerCtx *ctx = (MsxWorkerCtx *)arg;
    typedef HRESULT (WINAPI *setprop_fn)(void *, BSTR, VARIANT);
    void **vt = (void **)ctx->doc->vtbl;
    ThrowDisp disp = { { &g_td_vtbl }, 1 };
    VARIANT v;
    VariantInit(&v);
    v.vt = VT_DISPATCH;
    v.pdispVal = &disp.iface;
    BSTR pname = SysAllocString(L"SelectionLanguage");
    void *vh = AddVectoredExceptionHandler(1, msx_veh);
    if (!setjmp(g_msx_jmp)) {
        ((setprop_fn)vt[80])(ctx->doc, pname, v);
    }
    RemoveVectoredExceptionHandler(vh);
    SysFreeString(pname);

    /* Signal ready, then loop NodeDocLock + MiscLock while main thread tests SuspendThread/ResumeThread */
    SetEvent(ctx->ready_ev);
    typedef HRESULT (WINAPI *getbytag_fn)(void *, BSTR, void **);
    typedef HRESULT (WINAPI *getsheet_fn)(void *, void **);
    BSTR tag = SysAllocString(L"item");
    void **tvt = (void **)ctx->tpl->vtbl;
    while (!ctx->stop) {
        void *nl = NULL;
        if (((getbytag_fn)vt[55])(ctx->doc, tag, &nl) != S_OK || !nl) { ctx->ok = 0; break; }
        IUnknown_Release((IUnknown *)nl);
        void *sh = (void *)1;
        if (((getsheet_fn)tvt[8])(ctx->tpl, &sh) != S_OK) { ctx->ok = 0; break; }
        if (sh) IUnknown_Release((IUnknown *)sh);
    }
    SysFreeString(tag);
    return 0;
}

static void test_msxml_unwind_and_suspend(void)
{
    RawCom *doc = NULL, *tpl = NULL;
    HRESULT hr1 = CoCreateInstance(&CLSID_DOMDoc60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDoc2_t, (void **)&doc);
    HRESULT hr2 = CoCreateInstance(&CLSID_XSLTemplate_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXSLTemplate_t, (void **)&tpl);
    CHECK(hr1 == S_OK && doc && hr2 == S_OK && tpl, "MSXML unwind setup");
    if (!doc || !tpl) { if (doc) IUnknown_Release((IUnknown *)doc); if (tpl) IUnknown_Release((IUnknown *)tpl); return; }

    typedef HRESULT (WINAPI *loadxml_fn)(void *, BSTR, VARIANT_BOOL *);
    typedef HRESULT (WINAPI *getbytag_fn)(void *, BSTR, void **);
    void **vt = (void **)doc->vtbl;
    BSTR xml = SysAllocString(L"<root><item/></root>");
    VARIANT_BOOL ok = VARIANT_FALSE;
    CHECK(((loadxml_fn)vt[65])(doc, xml, &ok) == S_OK && ok == VARIANT_TRUE, "MSXML unwind loadXML");
    SysFreeString(xml);

    MsxWorkerCtx ctx = { doc, tpl, CreateEventW(NULL, TRUE, FALSE, NULL), 0, 1 };
    HANDLE ht = CreateThread(NULL, 0, msx_unwind_worker, &ctx, 0, NULL);
    CHECK(ht != NULL, "CreateThread msx_unwind_worker");
    if (ht) {
        CHECK(WaitForSingleObject(ctx.ready_ev, 5000) == WAIT_OBJECT_0, "msx_unwind_worker completed SEH unwind");
        CHECK(g_msx_caught == 1, "MSXML SEH exception caught (%ld)", (long)g_msx_caught);

        /* Cross-thread acquisition of same DOMDocument + SuspendThread/ResumeThread must not deadlock */
        BSTR tag = SysAllocString(L"item");
        for (int i = 0; i < 20; i++) {
            DWORD sc = SuspendThread(ht);
            CHECK(sc != (DWORD)-1, "SuspendThread(msx worker) iter=%d", i);
            void *nl = NULL;
            HRESULT hr = ((getbytag_fn)vt[55])(doc, tag, &nl);
            CHECK(hr == S_OK && nl != NULL, "cross-thread DOM access while worker suspended");
            if (nl) IUnknown_Release((IUnknown *)nl);
            CHECK(ResumeThread(ht) != (DWORD)-1, "ResumeThread(msx worker) iter=%d", i);
            Sleep(1);
        }
        SysFreeString(tag);
        InterlockedExchange(&ctx.stop, 1);
        CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "msx_unwind_worker exited cleanly");
        CHECK(ctx.ok == 1, "msx_unwind_worker loop ok");
        CloseHandle(ht);
    }
    CloseHandle(ctx.ready_ev);
    IUnknown_Release((IUnknown *)tpl);
    IUnknown_Release((IUnknown *)doc);
}

/* ================================================================ 4. IWbemPath */
static const CLSID CLSID_WbemDefPath_t = { 0xcf4cc405, 0xe2c5, 0x4ddd, { 0xb3, 0xce, 0x5e, 0x75, 0x82, 0xd8, 0xc9, 0xfa } };
static const IID   IID_IWbemPath_t     = { 0x3bc15af2, 0x736c, 0x477e, { 0x9e, 0x51, 0x23, 0x8a, 0xf8, 0x66, 0x7d, 0xcc } };

static void test_wmiutils_boundary(void)
{
    /* IWbemPath slots: 3=SetText, 4=GetText, 5=GetInfo, 6=SetServer, 7=GetServer,
     * 8=GetNamespaceCount, 9=SetNamespaceAt, 10=GetNamespaceAt, 11=RemoveNamespaceAt, 12=RemoveAllNamespaces,
     * 13=GetScopeCount, 14=SetScope, 15=SetScopeFromText, ..., 20=SetClassName, 21=GetClassName,
     * 22=GetKeyList, 23=CreateClassPart, 24=DeleteClassPart, 25=IsRelative, 26=IsRelativeOrChild,
     * 27=IsLocal, 28=IsSameClassName */
    RawCom *wp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemDefPath_t, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemPath_t, (void **)&wp);
    CHECK(hr == S_OK && wp != NULL, "CoCreateInstance WbemDefPath hr=%#lx", (unsigned long)hr);
    if (!wp) return;
    void **vt = (void **)wp->vtbl;
    typedef HRESULT (WINAPI *set_str_fn)(void *, LPCWSTR);
    typedef HRESULT (WINAPI *get_cnt_fn)(void *, ULONG *);
    typedef HRESULT (WINAPI *set_idx_str_fn)(void *, ULONG, LPCWSTR);
    typedef HRESULT (WINAPI *get_kl_fn)(void *, RawCom **);
    typedef HRESULT (WINAPI *create_cp_fn)(void *, LONG, LPCWSTR);
    typedef BOOL    (WINAPI *is_rel_fn)(void *, LPWSTR, LPWSTR);
    typedef BOOL    (WINAPI *is_relc_fn)(void *, LPWSTR, LPWSTR, LONG);
    typedef BOOL    (WINAPI *is_same_fn)(void *, LPCWSTR);

    CHECK(FAILED(((set_str_fn)vt[6])(wp, (LPCWSTR)g_noaccess)), "WbemDefPath::SetServer(noaccess)");
    CHECK(FAILED(((get_cnt_fn)vt[8])(wp, (ULONG *)g_readonly)), "WbemDefPath::GetNamespaceCount(ro)");
    CHECK(FAILED(((set_idx_str_fn)vt[9])(wp, 0, (LPCWSTR)g_noaccess)), "WbemDefPath::SetNamespaceAt(noaccess)");
    CHECK(FAILED(((get_cnt_fn)vt[13])(wp, (ULONG *)g_readonly)), "WbemDefPath::GetScopeCount(ro)");
    CHECK(FAILED(((set_idx_str_fn)vt[14])(wp, 0, (LPCWSTR)g_noaccess)), "WbemDefPath::SetScope(noaccess)");
    CHECK(FAILED(((set_str_fn)vt[20])(wp, (LPCWSTR)g_noaccess)), "WbemDefPath::SetClassName(noaccess)");
    CHECK(FAILED(((create_cp_fn)vt[23])(wp, 0, (LPCWSTR)g_noaccess)), "WbemDefPath::CreateClassPart(noaccess)");

    CHECK(((set_str_fn)vt[6])(wp, L"SRV1") == S_OK, "WbemDefPath::SetServer valid");
    CHECK(((set_idx_str_fn)vt[9])(wp, 0, L"root") == S_OK, "WbemDefPath::SetNamespaceAt valid");
    CHECK(((set_idx_str_fn)vt[14])(wp, 0, L"Win32_Process") == S_OK, "WbemDefPath::SetScope valid");
    CHECK(((create_cp_fn)vt[23])(wp, 0, L"Win32_Service") == S_OK, "WbemDefPath::CreateClassPart valid");

    CHECK(((is_rel_fn)vt[25])(wp, (LPWSTR)g_noaccess, L"root") == FALSE, "WbemDefPath::IsRelative(noaccess machine)");
    CHECK(((is_rel_fn)vt[25])(wp, L"SRV1", (LPWSTR)g_noaccess) == FALSE, "WbemDefPath::IsRelative(noaccess ns)");
    CHECK(((is_rel_fn)vt[25])(wp, L"SRV1", L"root") == TRUE, "WbemDefPath::IsRelative valid");
    CHECK(((is_relc_fn)vt[26])(wp, (LPWSTR)g_noaccess, L"root", 0) == FALSE, "WbemDefPath::IsRelativeOrChild(noaccess machine)");
    CHECK(((is_relc_fn)vt[26])(wp, L"SRV1", (LPWSTR)g_noaccess, 0) == FALSE, "WbemDefPath::IsRelativeOrChild(noaccess ns)");
    CHECK(((is_relc_fn)vt[26])(wp, L"SRV1", L"root", 0) == TRUE, "WbemDefPath::IsRelativeOrChild valid");
    CHECK(((is_same_fn)vt[28])(wp, (LPCWSTR)g_noaccess) == FALSE, "WbemDefPath::IsSameClassName(noaccess)");
    CHECK(((is_same_fn)vt[28])(wp, L"win32_service") == TRUE, "WbemDefPath::IsSameClassName valid");

    RawCom *kl = NULL;
    CHECK(((get_kl_fn)vt[22])(wp, &kl) == S_OK && kl != NULL, "WbemDefPath::GetKeyList");
    if (kl) {
        void **kvt = (void **)kl->vtbl;
        CHECK(FAILED(((get_cnt_fn)kvt[3])(kl, (ULONG *)g_readonly)), "PathKeyList::GetCount(ro)");
        CHECK(FAILED(((get_cnt_fn)kvt[3])(kl, (ULONG *)g_noaccess)), "PathKeyList::GetCount(noaccess)");
        ULONG kc = 99;
        CHECK(((get_cnt_fn)kvt[3])(kl, &kc) == S_OK && kc == 0, "PathKeyList::GetCount valid");
        IUnknown_Release((IUnknown *)kl);
    }

    ULONG nsc = 0, scc = 0;
    CHECK(((get_cnt_fn)vt[8])(wp, &nsc) == S_OK && nsc == 1, "GetNamespaceCount == 1");
    CHECK(((get_cnt_fn)vt[13])(wp, &scc) == S_OK && scc == 1, "GetScopeCount == 1");
    IUnknown_Release((IUnknown *)wp);
}

/* ================================================================ 5. urlmon BindProtocolObj SEH unwind */
#define EXC_URLMON_CONT 0xE0051420u
static jmp_buf g_um_jmp;
static volatile LONG g_um_caught = 0;
static volatile LONG g_um_cont_called = 0;

static LONG CALLBACK um_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == EXC_URLMON_CONT) {
        InterlockedIncrement(&g_um_caught);
        longjmp(g_um_jmp, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

typedef struct {
    IInternetProtocol iface;
    LONG refs;
} ThrowProto;

static HRESULT WINAPI tp_qi(IInternetProtocol *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolRoot) ||
        IsEqualIID(riid, &IID_IInternetProtocol)) {
        InterlockedIncrement(&((ThrowProto *)This)->refs);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI tp_addref(IInternetProtocol *This) { return InterlockedIncrement(&((ThrowProto *)This)->refs); }
static ULONG WINAPI tp_release(IInternetProtocol *This)
{
    ULONG r = InterlockedDecrement(&((ThrowProto *)This)->refs);
    if (!r) free(This);
    return r;
}
static HRESULT WINAPI tp_start(IInternetProtocol *This, LPCWSTR url, IInternetProtocolSink *sink,
                               IInternetBindInfo *bi, DWORD grfPI, HANDLE_PTR res)
{
    (void)This; (void)url; (void)bi; (void)grfPI; (void)res;
    if (sink) IInternetProtocolSink_ReportResult(sink, S_OK, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tp_continue(IInternetProtocol *This, PROTOCOLDATA *pd)
{
    (void)This; (void)pd;
    InterlockedIncrement(&g_um_cont_called);
    RaiseException(EXC_URLMON_CONT, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI tp_abort(IInternetProtocol *This, HRESULT hr, DWORD opt) { (void)This; (void)hr; (void)opt; return S_OK; }
static HRESULT WINAPI tp_terminate(IInternetProtocol *This, DWORD opt) { (void)This; (void)opt; return S_OK; }
static HRESULT WINAPI tp_suspend(IInternetProtocol *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI tp_resume(IInternetProtocol *This) { (void)This; return E_NOTIMPL; }
static HRESULT WINAPI tp_read(IInternetProtocol *This, void *pv, ULONG cb, ULONG *pcbRead)
{
    (void)This; (void)pv; (void)cb;
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI tp_seek(IInternetProtocol *This, LARGE_INTEGER mv, DWORD org, ULARGE_INTEGER *pos)
{
    (void)This; (void)mv; (void)org; (void)pos;
    return E_NOTIMPL;
}
static HRESULT WINAPI tp_lockreq(IInternetProtocol *This, DWORD opt) { (void)This; (void)opt; return S_OK; }
static HRESULT WINAPI tp_unlockreq(IInternetProtocol *This) { (void)This; return S_OK; }

static IInternetProtocolVtbl g_tp_vtbl = {
    tp_qi, tp_addref, tp_release,
    tp_start, tp_continue, tp_abort, tp_terminate, tp_suspend, tp_resume,
    tp_read, tp_seek, tp_lockreq, tp_unlockreq
};

typedef struct { IClassFactory iface; LONG refs; } ProtoCF;
static HRESULT WINAPI pcf_qi(IClassFactory *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IClassFactory)) {
        InterlockedIncrement(&((ProtoCF *)This)->refs); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI pcf_addref(IClassFactory *This) { return InterlockedIncrement(&((ProtoCF *)This)->refs); }
static ULONG WINAPI pcf_release(IClassFactory *This) { return InterlockedDecrement(&((ProtoCF *)This)->refs); }
static HRESULT WINAPI pcf_create(IClassFactory *This, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)This;
    if (outer) return CLASS_E_NOAGGREGATION;
    ThrowProto *p = (ThrowProto *)calloc(1, sizeof(*p));
    if (!p) return E_OUTOFMEMORY;
    p->iface.lpVtbl = &g_tp_vtbl;
    p->refs = 1;
    HRESULT hr = tp_qi(&p->iface, riid, ppv);
    tp_release(&p->iface);
    return hr;
}
static HRESULT WINAPI pcf_lock(IClassFactory *This, BOOL f) { (void)This; (void)f; return S_OK; }
static IClassFactoryVtbl g_pcf_vtbl = { pcf_qi, pcf_addref, pcf_release, pcf_create, pcf_lock };

/* Minimal sink + bindinfo for BindProtocolObj::Start */
typedef struct { IInternetProtocolSink iface; LONG refs; } MinSink;
static HRESULT WINAPI ms_qi(IInternetProtocolSink *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolSink)) {
        InterlockedIncrement(&((MinSink *)This)->refs); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(IInternetProtocolSink *This) { return InterlockedIncrement(&((MinSink *)This)->refs); }
static ULONG WINAPI ms_release(IInternetProtocolSink *This) { return InterlockedDecrement(&((MinSink *)This)->refs); }
static HRESULT WINAPI ms_switch(IInternetProtocolSink *This, PROTOCOLDATA *pd) { (void)This; (void)pd; return S_OK; }
static HRESULT WINAPI ms_prog(IInternetProtocolSink *This, ULONG c, LPCWSTR t) { (void)This; (void)c; (void)t; return S_OK; }
static HRESULT WINAPI ms_data(IInternetProtocolSink *This, DWORD b, ULONG p, ULONG m) { (void)This; (void)b; (void)p; (void)m; return S_OK; }
static HRESULT WINAPI ms_res(IInternetProtocolSink *This, HRESULT hr, DWORD e, LPCWSTR r) { (void)This; (void)hr; (void)e; (void)r; return S_OK; }
static IInternetProtocolSinkVtbl g_ms_vtbl = { ms_qi, ms_addref, ms_release, ms_switch, ms_prog, ms_data, ms_res };

typedef struct { IInternetBindInfo iface; LONG refs; } MinBI;
static HRESULT WINAPI mbi_qi(IInternetBindInfo *This, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetBindInfo)) {
        InterlockedIncrement(&((MinBI *)This)->refs); *ppv = This; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI mbi_addref(IInternetBindInfo *This) { return InterlockedIncrement(&((MinBI *)This)->refs); }
static ULONG WINAPI mbi_release(IInternetBindInfo *This) { return InterlockedDecrement(&((MinBI *)This)->refs); }
static HRESULT WINAPI mbi_getbi(IInternetBindInfo *This, DWORD *f, BINDINFO *bi)
{
    (void)This;
    if (f) *f = 0;
    if (bi && bi->cbSize >= sizeof(DWORD)) { DWORD sz = bi->cbSize; memset(bi, 0, sz); bi->cbSize = sz; }
    return S_OK;
}
static HRESULT WINAPI mbi_getstr(IInternetBindInfo *This, ULONG t, LPOLESTR *s, ULONG c, ULONG *f)
{
    (void)This; (void)t; (void)s; (void)c;
    if (f) *f = 0;
    return E_NOTIMPL;
}
static IInternetBindInfoVtbl g_mbi_vtbl = { mbi_qi, mbi_addref, mbi_release, mbi_getbi, mbi_getstr };

static DWORD WINAPI um_continue_worker(LPVOID arg)
{
    IInternetProtocol *bp = (IInternetProtocol *)arg;
    PROTOCOLDATA pd;
    memset(&pd, 0, sizeof(pd));
    void *vh = AddVectoredExceptionHandler(1, um_veh);
    if (!setjmp(g_um_jmp)) {
        IInternetProtocol_Continue(bp, &pd);
    }
    RemoveVectoredExceptionHandler(vh);
    return 0;
}

static DWORD WINAPI um_term_worker(LPVOID arg)
{
    IInternetProtocol *bp = (IInternetProtocol *)arg;
    HRESULT hr = IInternetProtocol_Terminate(bp, 0);
    return (DWORD)(hr == S_OK ? 0 : 1);
}

static void test_urlmon_continue_unwind(void)
{
    HMODULE um = LoadLibraryW(L"urlmon.dll");
    CHECK(um != NULL, "LoadLibrary urlmon.dll");
    if (!um) return;
    typedef HRESULT (WINAPI *pfn_CoInternetGetSession)(DWORD, IInternetSession **, DWORD);
    pfn_CoInternetGetSession pGetSess = (pfn_CoInternetGetSession)GetProcAddress(um, "CoInternetGetSession");
    CHECK(pGetSess != NULL, "CoInternetGetSession");
    if (!pGetSess) return;

    IInternetSession *sess = NULL;
    HRESULT hr = pGetSess(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession hr=%#lx", (unsigned long)hr);
    if (!sess) return;

    static const CLSID CLSID_Hunt5Proto = { 0x14201420, 0x1111, 0x2222, { 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA } };
    ProtoCF cf = { { &g_pcf_vtbl }, 1 };
    hr = IInternetSession_RegisterNameSpace(sess, &cf.iface, &CLSID_Hunt5Proto, L"hunt5proto", 0, NULL, 0);
    CHECK(hr == S_OK, "RegisterNameSpace hr=%#lx", (unsigned long)hr);

    IInternetProtocol *bp = NULL;
    hr = IInternetSession_CreateBinding(sess, NULL, L"hunt5proto://test", NULL, NULL, &bp, 0);
    CHECK(hr == S_OK && bp != NULL, "CreateBinding hr=%#lx", (unsigned long)hr);
    if (bp) {
        MinSink sink = { { &g_ms_vtbl }, 1 };
        MinBI bi = { { &g_mbi_vtbl }, 1 };
        hr = IInternetProtocol_Start(bp, L"hunt5proto://test", &sink.iface, &bi.iface, 0, 0);
        CHECK(hr == S_OK, "BindProtocolObj::Start hr=%#lx", (unsigned long)hr);

        /* Run Continue() on worker thread and unwind via SEH out of inner->Continue() */
        HANDLE ht = CreateThread(NULL, 0, um_continue_worker, bp, 0, NULL);
        CHECK(ht != NULL, "CreateThread um_continue_worker");
        if (ht) {
            CHECK(WaitForSingleObject(ht, 5000) == WAIT_OBJECT_0, "um_continue_worker finished");
            CloseHandle(ht);
        }
        CHECK(g_um_cont_called == 1 && g_um_caught == 1,
              "inner Continue called=%ld caught=%ld", (long)g_um_cont_called, (long)g_um_caught);

        /* Cross-thread Terminate() must NOT deadlock waiting on cont_cv_! */
        HANDLE hterm = CreateThread(NULL, 0, um_term_worker, bp, 0, NULL);
        CHECK(hterm != NULL, "CreateThread um_term_worker");
        if (hterm) {
            DWORD wr = WaitForSingleObject(hterm, 5000);
            CHECK(wr == WAIT_OBJECT_0, "cross-thread Terminate did not deadlock (wr=%lu)", (unsigned long)wr);
            DWORD ec = 99;
            if (wr == WAIT_OBJECT_0) GetExitCodeThread(hterm, &ec);
            CHECK(ec == 0, "cross-thread Terminate returned S_OK (ec=%lu)", (unsigned long)ec);
            CloseHandle(hterm);
        }
        IInternetProtocol_Release(bp);
    }

    IInternetSession_UnregisterNameSpace(sess, &cf.iface, L"hunt5proto");
    IInternetSession_Release(sess);
}

/* ================================================================ 6. MSCTF + empty window/GDI hooks */
static const CLSID CLSID_TF_ThreadMgr_t = { 0x529a9e6b, 0x6587, 0x4f23, { 0xab, 0x9e, 0x9c, 0x7d, 0x68, 0x3e, 0x3c, 0x50 } };
static const IID   IID_ITfClientId_t    = { 0xd60a7b49, 0x1b9f, 0x4be2, { 0xb7, 0x02, 0x4f, 0x09, 0x1e, 0x2d, 0x05, 0x5c } };

static void test_msctf_and_fastpath_hooks(void)
{
    RawCom *cid_if = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_TF_ThreadMgr_t, NULL, CLSCTX_INPROC_SERVER, &IID_ITfClientId_t, (void **)&cid_if);
    if (hr == S_OK && cid_if) {
        typedef HRESULT (WINAPI *get_cid_fn)(void *, const GUID *, DWORD *);
        void **vt = (void **)cid_if->vtbl;
        DWORD cid = 0;
        CHECK(FAILED(((get_cid_fn)vt[3])(cid_if, (const GUID *)g_noaccess, &cid)), "ITfClientId::GetClientId(noaccess rclsid)");
        CHECK(FAILED(((get_cid_fn)vt[3])(cid_if, &CLSID_TF_ThreadMgr_t, (DWORD *)g_readonly)), "ITfClientId::GetClientId(ro ptid)");
        CHECK(((get_cid_fn)vt[3])(cid_if, &CLSID_TF_ThreadMgr_t, &cid) == S_OK && cid != 0, "ITfClientId::GetClientId valid");
        IUnknown_Release((IUnknown *)cid_if);
    }

    /* Exercise DestroyWindow + DeleteObject empty fast-paths across vulkan/msctf/win32u */
    HWND hw = CreateWindowExW(0, L"STATIC", L"hunt5", WS_OVERLAPPED, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW for fastpath destroy");
    if (hw) CHECK(DestroyWindow(hw), "DestroyWindow fastpath");
    HBRUSH br = CreateSolidBrush(RGB(1, 2, 3));
    CHECK(br != NULL && DeleteObject(br), "DeleteObject brush fastpath");
}

/* ================================================================ 7. TOCTOU boundary & mutation tests */
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_t;
typedef struct { USHORT Length, MaximumLength; PCHAR Buffer; } ASTR_t;
typedef LONG (WINAPI *pfn_RtlDuplicateUnicodeString)(ULONG, const USTR_t *, USTR_t *);
typedef void (WINAPI *pfn_RtlFreeUnicodeString)(USTR_t *);

static volatile LONG g_mut_stop = 0;
static volatile USHORT *g_mut_u16 = NULL;

static DWORD WINAPI mut_u16_thread(LPVOID arg)
{
    USHORT a = (USHORT)((uintptr_t)arg & 0xFFFFu);
    USHORT b = (USHORT)(((uintptr_t)arg >> 16) & 0xFFFFu);
    while (!g_mut_stop) {
        *g_mut_u16 = a;
        *g_mut_u16 = b;
    }
    return 0;
}

static void test_rtl_duplicate_unicode_string(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_RtlDuplicateUnicodeString pDup = (pfn_RtlDuplicateUnicodeString)GetProcAddress(nt, "RtlDuplicateUnicodeString");
    pfn_RtlFreeUnicodeString pFree = (pfn_RtlFreeUnicodeString)GetProcAddress(nt, "RtlFreeUnicodeString");
    CHECK(pDup != NULL && pFree != NULL, "RtlDuplicateUnicodeString exports");
    if (!pDup || !pFree) return;

    WCHAR bigbuf[2048];
    for (int i = 0; i < 2048; i++) bigbuf[i] = (WCHAR)('A' + (i % 26));
    USTR_t src = { 16, sizeof(bigbuf), bigbuf }, dst = { 0, 0, NULL };

    CHECK(pDup(1, &src, &dst) == 0 && dst.Length == 16 && dst.MaximumLength == 18 && dst.Buffer[8] == 0,
          "RtlDuplicateUnicodeString basic");
    pFree(&dst);

    /* Concurrent Length mutation stress (TOCTOU snapshot test) */
    g_mut_stop = 0;
    g_mut_u16 = &src.Length;
    HANDLE hm = CreateThread(NULL, 0, mut_u16_thread, (LPVOID)(uintptr_t)(8u | (2048u << 16)), 0, NULL);
    for (int i = 0; i < 4000; i++) {
        memset(&dst, 0, sizeof(dst));
        LONG st = pDup(1, &src, &dst);
        if (st == 0 && dst.Buffer) {
            if (dst.Length > dst.MaximumLength || dst.Buffer[dst.Length / 2] != 0) {
                CHECK(0, "RtlDuplicateUnicodeString TOCTOU corrupted dst (len=%u max=%u)", dst.Length, dst.MaximumLength);
                pFree(&dst);
                break;
            }
            pFree(&dst);
        }
    }
    InterlockedExchange(&g_mut_stop, 1);
    if (hm) { WaitForSingleObject(hm, 5000); CloseHandle(hm); }
}

typedef struct { DWORD cbSize; DWORD dwSignature; } DBH_t;
typedef BOOL (WINAPI *pfn_SHAddDataBlock)(DBH_t **, const DBH_t *);
typedef DBH_t *(WINAPI *pfn_SHFindDataBlock)(DBH_t *, DWORD);
typedef BOOL (WINAPI *pfn_SHRemoveDataBlock)(DBH_t **, DWORD);
typedef void (WINAPI *pfn_SHFreeDataBlockList)(DBH_t *);

static volatile DWORD *g_mut_u32 = NULL;
static DWORD WINAPI mut_u32_thread(LPVOID arg)
{
    DWORD *vals = (DWORD *)arg;
    while (!g_mut_stop) {
        *g_mut_u32 = vals[0];
        *g_mut_u32 = vals[1];
    }
    return 0;
}

static void test_sh_add_data_block(void)
{
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    CHECK(sh != NULL, "LoadLibrary shlwapi.dll");
    if (!sh) return;
    pfn_SHAddDataBlock pAdd = (pfn_SHAddDataBlock)GetProcAddress(sh, "SHAddDataBlock");
    pfn_SHFindDataBlock pFind = (pfn_SHFindDataBlock)GetProcAddress(sh, "SHFindDataBlock");
    pfn_SHRemoveDataBlock pRem = (pfn_SHRemoveDataBlock)GetProcAddress(sh, "SHRemoveDataBlock");
    pfn_SHFreeDataBlockList pFree = (pfn_SHFreeDataBlockList)GetProcAddress(sh, "SHFreeDataBlockList");
    CHECK(pAdd && pFind && pRem && pFree, "SH*DataBlock exports");
    if (!pAdd || !pFind || !pRem || !pFree) return;

    BYTE item_buf[512];
    memset(item_buf, 0xAB, sizeof(item_buf));
    DBH_t *item = (DBH_t *)item_buf;
    item->cbSize = 13; /* unaligned -> container */
    item->dwSignature = 0x14200001u;

    DBH_t *list = NULL;
    CHECK(pAdd(&list, item) && list != NULL, "SHAddDataBlock unaligned");
    DBH_t *found = pFind(list, 0x14200001u);
    CHECK(found != NULL && found->cbSize == 13, "SHFindDataBlock unaligned");
    CHECK(pRem(&list, 0x14200001u) && list == NULL, "SHRemoveDataBlock empties list");

    /* Concurrent item->cbSize mutation stress */
    item->cbSize = 12u;
    DWORD pair[2] = { 12u, 256u };
    g_mut_stop = 0;
    g_mut_u32 = &item->cbSize;
    HANDLE hm = CreateThread(NULL, 0, mut_u32_thread, pair, 0, NULL);
    for (int i = 0; i < 2000; i++) {
        DBH_t *l = NULL;
        if (pAdd(&l, item) && l) {
            DBH_t *f = pFind(l, 0x14200001u);
            if (!f || (f->cbSize != 12u && f->cbSize != 256u)) {
                CHECK(0, "SHAddDataBlock TOCTOU size=%lu", f ? (unsigned long)f->cbSize : 0UL);
                pFree(l);
                break;
            }
            pFree(l);
        }
    }
    InterlockedExchange(&g_mut_stop, 1);
    if (hm) { WaitForSingleObject(hm, 5000); CloseHandle(hm); }
}

typedef struct {
    DWORD num_items;
    void *mem;
    DWORD blocks_alloced;
    BYTE inc;
    BYTE block_size;
    BYTE flags;
} FDSA_info_t;
typedef BOOL (WINAPI *pfn_FDSA_Initialize)(DWORD, DWORD, FDSA_info_t *, void *, DWORD);
typedef BOOL (WINAPI *pfn_FDSA_Destroy)(FDSA_info_t *);
typedef DWORD (WINAPI *pfn_FDSA_InsertItem)(FDSA_info_t *, DWORD, const void *);
typedef BOOL (WINAPI *pfn_FDSA_DeleteItem)(FDSA_info_t *, DWORD);

static void test_fdsa(void)
{
    HMODULE sh = LoadLibraryW(L"shlwapi.dll");
    CHECK(sh != NULL, "LoadLibraryW(shlwapi.dll) gle=%lu", (unsigned long)GetLastError());
    if (!sh) return;
    pfn_FDSA_Initialize pInit = (pfn_FDSA_Initialize)GetProcAddress(sh, "FDSA_Initialize");
    pfn_FDSA_Destroy pDest = (pfn_FDSA_Destroy)GetProcAddress(sh, "FDSA_Destroy");
    pfn_FDSA_InsertItem pIns = (pfn_FDSA_InsertItem)GetProcAddress(sh, "FDSA_InsertItem");
    pfn_FDSA_DeleteItem pDel = (pfn_FDSA_DeleteItem)GetProcAddress(sh, "FDSA_DeleteItem");
    CHECK(pInit && pDest && pIns && pDel, "FDSA_* exports");
    if (!pInit || !pDest || !pIns || !pDel) return;

    DWORD init_buf[4] = { 0 };
    FDSA_info_t fi;
    memset(&fi, 0, sizeof(fi));
    CHECK(pInit(sizeof(DWORD), 2, &fi, init_buf, 2), "FDSA_Initialize");
    for (DWORD i = 0; i < 6; i++) {
        DWORD v = 100 + i;
        CHECK(pIns(&fi, i, &v) == i, "FDSA_InsertItem(%lu)", (unsigned long)i);
    }
    CHECK(fi.num_items == 6, "FDSA num_items == 6");
    CHECK(pDel(&fi, 2) && fi.num_items == 5, "FDSA_DeleteItem(2)");
    CHECK(!pDel(&fi, 99), "FDSA_DeleteItem OOB");
    CHECK(pIns((FDSA_info_t *)g_readonly, 0, init_buf) == (DWORD)-1, "FDSA_InsertItem(ro info)");
    CHECK(!pDel((FDSA_info_t *)g_readonly, 0), "FDSA_DeleteItem(ro info)");
    pDest(&fi);
}

#pragma pack(push, 4)
typedef struct { UINT idLength; UINT *ids; } AsnOid_t;
#pragma pack(pop)
typedef INT (WINAPI *pfn_SnmpUtilOidAppend)(AsnOid_t *, const AsnOid_t *);
typedef void (WINAPI *pfn_SnmpUtilOidFree)(AsnOid_t *);

static void test_snmp_oid_append(void)
{
    HMODULE snmp = LoadLibraryW(L"snmpapi.dll");
    CHECK(snmp != NULL, "LoadLibrary snmpapi.dll");
    if (!snmp) return;
    pfn_SnmpUtilOidAppend pApp = (pfn_SnmpUtilOidAppend)GetProcAddress(snmp, "SnmpUtilOidAppend");
    pfn_SnmpUtilOidFree pFree = (pfn_SnmpUtilOidFree)GetProcAddress(snmp, "SnmpUtilOidFree");
    CHECK(pApp != NULL && pFree != NULL, "SnmpUtilOidAppend/Free");
    if (!pApp || !pFree) return;

    UINT sbuf[128];
    for (UINT i = 0; i < 128; i++) sbuf[i] = i + 1;
    AsnOid_t src = { 3, sbuf };
    AsnOid_t dst = { 0, NULL };
    CHECK(pApp(&dst, &src) == 1 && dst.idLength == 3 && dst.ids[2] == 3, "SnmpUtilOidAppend basic");
    CHECK(pApp(&dst, (const AsnOid_t *)g_noaccess) == 0, "SnmpUtilOidAppend(noaccess src)");
    CHECK(pApp((AsnOid_t *)g_readonly, &src) == 0, "SnmpUtilOidAppend(ro dst)");
    pFree(&dst);

    /* Concurrent src.idLength mutation stress */
    src.idLength = 2u;
    DWORD pair[2] = { 2u, 64u };
    g_mut_stop = 0;
    g_mut_u32 = (volatile DWORD *)&src.idLength;
    HANDLE hm = CreateThread(NULL, 0, mut_u32_thread, pair, 0, NULL);
    for (int i = 0; i < 2000; i++) {
        AsnOid_t d = { 0, NULL };
        if (pApp(&d, &src)) {
            if (d.idLength != 2u && d.idLength != 64u) {
                CHECK(0, "SnmpUtilOidAppend TOCTOU len=%u", d.idLength);
                pFree(&d);
                break;
            }
            pFree(&d);
        }
    }
    InterlockedExchange(&g_mut_stop, 1);
    if (hm) { WaitForSingleObject(hm, 5000); CloseHandle(hm); }
}

typedef struct { const char *pszName; const char *pszValue; } STRENTRYA_t;
typedef struct { DWORD cEntries; STRENTRYA_t *pse; } STRTABLEA_t;
typedef struct { const WCHAR *pszName; const WCHAR *pszValue; } STRENTRYW_t;
typedef struct { DWORD cEntries; STRENTRYW_t *pse; } STRTABLEW_t;
typedef HRESULT (WINAPI *pfn_RegInstallA)(HMODULE, LPCSTR, const STRTABLEA_t *);
typedef HRESULT (WINAPI *pfn_RegInstallW)(HMODULE, LPCWSTR, const STRTABLEW_t *);

static void test_reg_install_boundary(void)
{
    HMODULE ap = LoadLibraryW(L"advpack.dll");
    CHECK(ap != NULL, "LoadLibrary advpack.dll");
    if (!ap) return;
    pfn_RegInstallA pRegA = (pfn_RegInstallA)GetProcAddress(ap, "RegInstall");
    pfn_RegInstallW pRegW = (pfn_RegInstallW)GetProcAddress(ap, "RegInstallW");
    CHECK(pRegA != NULL, "RegInstall export");
    if (pRegA) {
        CHECK(FAILED(pRegA(GetModuleHandleW(NULL), "DefaultInstall", (const STRTABLEA_t *)g_noaccess)), "RegInstallA(noaccess table)");
        STRTABLEA_t bad_tbl = { 4, (STRENTRYA_t *)g_noaccess };
        CHECK(FAILED(pRegA(GetModuleHandleW(NULL), "DefaultInstall", &bad_tbl)), "RegInstallA(noaccess pse)");
        STRTABLEA_t huge_tbl = { 999999u, NULL };
        CHECK(FAILED(pRegA(GetModuleHandleW(NULL), "DefaultInstall", &huge_tbl)), "RegInstallA(huge cEntries)");
    }
    if (pRegW) {
        CHECK(FAILED(pRegW(GetModuleHandleW(NULL), L"DefaultInstall", (const STRTABLEW_t *)g_noaccess)), "RegInstallW(noaccess table)");
    }
}

typedef struct SPLAY_t { struct SPLAY_t *Parent, *LeftChild, *RightChild; } SPLAY_t;
typedef struct PFX_ENT_t {
    SHORT NodeTypeCode;
    SHORT NameLength;
    struct PFX_ENT_t *NextPrefixTree;
    SPLAY_t Links;
    ASTR_t *Prefix;
} PFX_ENT_t;
typedef struct {
    SHORT NodeTypeCode;
    SHORT NameLength;
    PFX_ENT_t *NextPrefixTree;
} PFX_TBL_t;
typedef void (WINAPI *pfn_PfxInitialize)(PFX_TBL_t *);
typedef BOOLEAN (WINAPI *pfn_PfxInsertPrefix)(PFX_TBL_t *, ASTR_t *, PFX_ENT_t *);
typedef PFX_ENT_t *(WINAPI *pfn_PfxFindPrefix)(PFX_TBL_t *, ASTR_t *);
typedef void (WINAPI *pfn_PfxRemovePrefix)(PFX_TBL_t *, PFX_ENT_t *);

static void test_pfx_table(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    pfn_PfxInitialize pInit = (pfn_PfxInitialize)GetProcAddress(nt, "PfxInitialize");
    pfn_PfxInsertPrefix pIns = (pfn_PfxInsertPrefix)GetProcAddress(nt, "PfxInsertPrefix");
    pfn_PfxFindPrefix pFind = (pfn_PfxFindPrefix)GetProcAddress(nt, "PfxFindPrefix");
    pfn_PfxRemovePrefix pRem = (pfn_PfxRemovePrefix)GetProcAddress(nt, "PfxRemovePrefix");
    CHECK(pInit && pIns && pFind && pRem, "Pfx* exports");
    if (!pInit || !pIns || !pFind || !pRem) return;

    PFX_TBL_t tbl;
    PFX_ENT_t e1;
    memset(&e1, 0, sizeof(e1));
    pInit(&tbl);

    char p1[] = "\\alpha\\beta";
    ASTR_t s1 = { (USHORT)strlen(p1), (USHORT)sizeof(p1), p1 };
    CHECK(pIns(&tbl, &s1, &e1) == TRUE, "PfxInsertPrefix basic");

    /* Bad pointer probes */
    ASTR_t bad_s = { 16, 16, (PCHAR)g_noaccess };
    PFX_ENT_t e2;
    memset(&e2, 0, sizeof(e2));
    CHECK(pIns(&tbl, &bad_s, &e2) == FALSE, "PfxInsertPrefix(noaccess buf)");
    CHECK(pFind(&tbl, &bad_s) == NULL, "PfxFindPrefix(noaccess buf)");
    CHECK(pFind(&tbl, (ASTR_t *)g_noaccess) == NULL, "PfxFindPrefix(noaccess struct)");

    char full_buf[256];
    memset(full_buf, 'x', sizeof(full_buf));
    memcpy(full_buf, "\\alpha\\beta\\gamma", 17);
    ASTR_t fn = { 17, sizeof(full_buf), full_buf };
    CHECK(pFind(&tbl, &fn) == &e1, "PfxFindPrefix basic match");

    /* Concurrent full_name.Length mutation stress */
    g_mut_stop = 0;
    g_mut_u16 = &fn.Length;
    HANDLE hm = CreateThread(NULL, 0, mut_u16_thread, (LPVOID)(uintptr_t)(6u | (128u << 16)), 0, NULL);
    for (int i = 0; i < 4000; i++) {
        PFX_ENT_t *hit = pFind(&tbl, &fn);
        if (hit && hit != &e1) { CHECK(0, "PfxFindPrefix unexpected hit %p", hit); break; }
    }
    InterlockedExchange(&g_mut_stop, 1);
    if (hm) { WaitForSingleObject(hm, 5000); CloseHandle(hm); }
    pRem(&tbl, &e1);
}

static void test_rpc_ep_boundary(void)
{
    RPC_STATUS st = RpcEpUnregister(NULL, (RPC_BINDING_VECTOR *)g_noaccess, NULL);
    CHECK(st == RPC_S_INVALID_ARG, "RpcEpUnregister(noaccess vec) st=%ld", (long)st);
    struct { unsigned long Count; RPC_BINDING_HANDLE BindingH[1]; } bad_v = { 100, { NULL } };
    st = RpcEpUnregister((RPC_IF_HANDLE)g_noaccess, (RPC_BINDING_VECTOR *)&bad_v, NULL);
    CHECK(st == RPC_S_INVALID_ARG, "RpcEpUnregister(noaccess spec) st=%ld", (long)st);
}

/* ---- 8. mapi32 PropCopyMore mid-call lpAllocMore mutation (all types + MV elements) ---- */
typedef struct { ULONG cb; BYTE *lpb; } MapiSBinary_t;
typedef struct { ULONG cValues; LONG *lpl; } MapiSLongArray_t;
typedef struct { ULONG cValues; MapiSBinary_t *lpbin; } MapiSBinArray_t;
typedef struct { ULONG cValues; LPSTR *lppszA; } MapiSAArray_t;
typedef struct { ULONG cValues; LPWSTR *lppszW; } MapiSWArray_t;
typedef union {
    LPSTR lpszA;
    LPWSTR lpszW;
    GUID *lpguid;
    MapiSBinary_t bin;
    MapiSLongArray_t MVl;
    MapiSBinArray_t MVbin;
    MapiSAArray_t MVszA;
    MapiSWArray_t MVszW;
    LONGLONG pad;
} MapiPV_t;
typedef struct { ULONG ulPropTag; ULONG dwAlignPad; MapiPV_t Value; } MapiSPropValue_t;
typedef SCODE (WINAPI *pfn_AllocMore)(ULONG, LPVOID, LPVOID *);
typedef SCODE (WINAPI *pfn_PropCopyMore)(MapiSPropValue_t *, const MapiSPropValue_t *, pfn_AllocMore, LPVOID);

typedef struct {
    MapiSPropValue_t *src;
    MapiSBinary_t *mv_bin;
    LPSTR *mv_a;
    LPWSTR *mv_w;
    int calls;
    void *allocs[16];
    int nallocs;
} MapiMutCtx;

static SCODE WINAPI mapi_mutating_alloc_more(ULONG cb, LPVOID obj, LPVOID *out)
{
    MapiMutCtx *ctx = (MapiMutCtx *)obj;
    ctx->calls++;
    /* Poison *lpSrc on the first alloc callback to catch any re-read of lpSrc->Value.* */
    if (ctx->src) {
        USHORT pt = (USHORT)(ctx->src->ulPropTag & 0xFFFFu);
        if (pt == 0x0048u /* PT_CLSID */) ctx->src->Value.lpguid = (GUID *)g_noaccess;
        else if (pt == 0x001Eu /* PT_STRING8 */) ctx->src->Value.lpszA = (LPSTR)g_noaccess;
        else if (pt == 0x001Fu /* PT_UNICODE */) ctx->src->Value.lpszW = (LPWSTR)g_noaccess;
        else if (pt == 0x0102u /* PT_BINARY */) { ctx->src->Value.bin.cb = 0x7FFFFFFFu; ctx->src->Value.bin.lpb = (BYTE *)g_noaccess; }
        else if (pt & 0x1000u /* MV_FLAG */) { ctx->src->Value.MVl.cValues = 0x7FFFFFFFu; ctx->src->Value.MVl.lpl = (LONG *)g_noaccess; }
    }
    /* Poison MV element descriptor on element alloc (call >= 2) to catch re-read of lpbin[i]/lppszA[i]/lppszW[i] */
    if (ctx->calls >= 2) {
        if (ctx->mv_bin) { ctx->mv_bin[0].cb = 0x7FFFFFFFu; ctx->mv_bin[0].lpb = (BYTE *)g_noaccess; }
        if (ctx->mv_a) ctx->mv_a[0] = (LPSTR)g_noaccess;
        if (ctx->mv_w) ctx->mv_w[0] = (LPWSTR)g_noaccess;
    }
    void *p = calloc(1, cb ? cb : 1);
    if (!p) return E_OUTOFMEMORY;
    if (ctx->nallocs < 16) ctx->allocs[ctx->nallocs++] = p;
    *out = p;
    return S_OK;
}

static void mapi_free_ctx(MapiMutCtx *ctx)
{
    for (int i = 0; i < ctx->nallocs; i++) free(ctx->allocs[i]);
    ctx->nallocs = 0;
    ctx->calls = 0;
}

static void test_mapi_prop_copy_more(void)
{
    HMODULE mapi = LoadLibraryW(L"mapi32.dll");
    CHECK(mapi != NULL, "LoadLibrary mapi32.dll");
    if (!mapi) return;
    pfn_PropCopyMore pCopy = (pfn_PropCopyMore)GetProcAddress(mapi, "PropCopyMore");
    if (!pCopy) pCopy = (pfn_PropCopyMore)GetProcAddress(mapi, "PropCopyMore@16");
    CHECK(pCopy != NULL, "PropCopyMore export");
    if (!pCopy) return;

    MapiSPropValue_t src, dst;
    MapiMutCtx ctx;

    /* PT_CLSID */
    GUID g_in = { 0x1420AAAAu, 0x1111, 0x2222, { 1,2,3,4,5,6,7,8 } };
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x00010048u; src.Value.lpguid = &g_in; ctx.src = &src;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.lpguid &&
          memcmp(dst.Value.lpguid, &g_in, sizeof(g_in)) == 0, "PropCopyMore PT_CLSID mid-call mutation");
    mapi_free_ctx(&ctx);

    /* PT_STRING8 */
    char sa_in[] = "hunt5-ansi";
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x0002001Eu; src.Value.lpszA = sa_in; ctx.src = &src;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.lpszA &&
          strcmp(dst.Value.lpszA, sa_in) == 0, "PropCopyMore PT_STRING8 mid-call mutation");
    mapi_free_ctx(&ctx);

    /* PT_UNICODE */
    WCHAR sw_in[] = L"hunt5-wide";
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x0003001Fu; src.Value.lpszW = sw_in; ctx.src = &src;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.lpszW &&
          wcscmp(dst.Value.lpszW, sw_in) == 0, "PropCopyMore PT_UNICODE mid-call mutation");
    mapi_free_ctx(&ctx);

    /* PT_BINARY */
    BYTE bin_in[6] = { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60 };
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x00040102u; src.Value.bin.cb = 6; src.Value.bin.lpb = bin_in; ctx.src = &src;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.bin.cb == 6 &&
          dst.Value.bin.lpb && memcmp(dst.Value.bin.lpb, bin_in, 6) == 0, "PropCopyMore PT_BINARY mid-call mutation");
    mapi_free_ctx(&ctx);

    /* PT_MV_LONG */
    LONG mvl_in[2] = { 42, 99 };
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x00051003u; src.Value.MVl.cValues = 2; src.Value.MVl.lpl = mvl_in; ctx.src = &src;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.MVl.cValues == 2 &&
          dst.Value.MVl.lpl && dst.Value.MVl.lpl[1] == 99, "PropCopyMore PT_MV_LONG mid-call mutation");
    mapi_free_ctx(&ctx);

    /* PT_MV_BINARY (mutates both *lpSrc and mv_bin[0] mid-call) */
    MapiSBinary_t mvb_in[1] = { { 6, bin_in } };
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x00061102u; src.Value.MVbin.cValues = 1; src.Value.MVbin.lpbin = mvb_in;
    ctx.src = &src; ctx.mv_bin = mvb_in;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.MVbin.lpbin &&
          dst.Value.MVbin.lpbin[0].cb == 6 && memcmp(dst.Value.MVbin.lpbin[0].lpb, bin_in, 6) == 0,
          "PropCopyMore PT_MV_BINARY element mid-call mutation");
    mapi_free_ctx(&ctx);

    /* PT_MV_STRING8 (mutates both *lpSrc and mv_a[0] mid-call) */
    LPSTR mva_in[1] = { sa_in };
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x0007101Eu; src.Value.MVszA.cValues = 1; src.Value.MVszA.lppszA = mva_in;
    ctx.src = &src; ctx.mv_a = mva_in;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.MVszA.lppszA &&
          strcmp(dst.Value.MVszA.lppszA[0], sa_in) == 0, "PropCopyMore PT_MV_STRING8 element mid-call mutation");
    mapi_free_ctx(&ctx);

    /* PT_MV_UNICODE (mutates both *lpSrc and mv_w[0] mid-call) */
    LPWSTR mvw_in[1] = { sw_in };
    memset(&src, 0, sizeof(src)); memset(&dst, 0, sizeof(dst)); memset(&ctx, 0, sizeof(ctx));
    src.ulPropTag = 0x0008101Fu; src.Value.MVszW.cValues = 1; src.Value.MVszW.lppszW = mvw_in;
    ctx.src = &src; ctx.mv_w = mvw_in;
    CHECK(pCopy(&dst, &src, mapi_mutating_alloc_more, &ctx) == S_OK && dst.Value.MVszW.lppszW &&
          wcscmp(dst.Value.MVszW.lppszW[0], sw_in) == 0, "PropCopyMore PT_MV_UNICODE element mid-call mutation");
    mapi_free_ctx(&ctx);
}

/* ---- 9. NtUserSetClipboardData boundary & snapshot ---- */
typedef struct { void *data; size_t size; BOOL cache_only; UINT seqno; } W32SetClipParams_t;
typedef LONG (WINAPI *pfn_NtUserSetClipboardData)(UINT, HANDLE, W32SetClipParams_t *);

static void test_ntuser_set_clipboard_data(void)
{
    HMODULE w32 = LoadLibraryW(L"win32u.dll");
    CHECK(w32 != NULL, "LoadLibrary win32u.dll");
    if (!w32) return;
    pfn_NtUserSetClipboardData pSet = (pfn_NtUserSetClipboardData)GetProcAddress(w32, "NtUserSetClipboardData");
    CHECK(pSet != NULL, "NtUserSetClipboardData export");
    if (!pSet) return;

    CHECK(pSet(CF_TEXT, NULL, (W32SetClipParams_t *)g_readonly) == (LONG)0xC0000005u, "NtUserSetClipboardData(ro params)");
    W32SetClipParams_t bad_p = { g_noaccess, 16, FALSE, 0 };
    CHECK(pSet(CF_TEXT, NULL, &bad_p) == (LONG)0xC0000005u, "NtUserSetClipboardData(noaccess data)");

    if (OpenClipboard(NULL)) {
        EmptyClipboard();
        char buf[32] = "hunt5-clip";
        W32SetClipParams_t ok_p = { buf, sizeof(buf), FALSE, 0 };
        CHECK(pSet(CF_TEXT, NULL, &ok_p) == 0, "NtUserSetClipboardData valid");
        CloseClipboard();
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=%#lx", (unsigned long)hr);
    init_bad_pages();

    test_crypt_find_oid_info();
    test_propsys_boundary_and_spy();
    test_msxml_boundary();
    test_msxml_unwind_and_suspend();
    test_wmiutils_boundary();
    test_urlmon_continue_unwind();
    test_msctf_and_fastpath_hooks();
    test_rtl_duplicate_unicode_string();
    test_sh_add_data_block();
    test_fdsa();
    test_snmp_oid_append();
    test_reg_install_boundary();
    test_pfx_table();
    test_rpc_ep_boundary();
    test_mapi_prop_copy_more();
    test_ntuser_set_clipboard_data();

    CoUninitialize();
    if (g_fail) {
        fprintf(stderr, "TEST_HUNT5_BOUNDARY FAILED (%ld failures)\n", (long)g_fail);
        return 1;
    }
    printf("TEST_HUNT5_BOUNDARY OK\n");
    return 0;
}
