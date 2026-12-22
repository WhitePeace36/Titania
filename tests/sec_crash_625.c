/*
 * Wave 625 regression test: secondary Wine conformance crash & timeout fixes
 * across avifil32, dplayx, inetcomm, urlmon, taskschd, and qasf (DMOWrapperFilter).
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); g_fail++; } \
} while (0)

/* ---- Minimal mock outer IUnknown for COM aggregation checks ---- */
typedef struct MockOuter {
    const IUnknownVtbl *lpVtbl;
    LONG ref;
} MockOuter;

static HRESULT WINAPI mock_outer_qi(IUnknown *iface, REFIID riid, void **ppv)
{
    (void)iface; (void)riid;
    if (ppv) *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mock_outer_addref(IUnknown *iface)
{
    MockOuter *o = (MockOuter *)iface;
    return (ULONG)InterlockedIncrement(&o->ref);
}
static ULONG WINAPI mock_outer_release(IUnknown *iface)
{
    MockOuter *o = (MockOuter *)iface;
    return (ULONG)InterlockedDecrement(&o->ref);
}
static const IUnknownVtbl k_mock_outer_vtbl = {
    mock_outer_qi, mock_outer_addref, mock_outer_release
};

/* ================================================================== 1. avifil32 */
static void test_avifil32_init_com(void)
{
    static const GUID CLSID_AVIFile_t = { 0x00020000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
    HMODULE h = LoadLibraryA("avifil32.dll");
    CHECK(h != NULL, "LoadLibrary(avifil32.dll)");
    if (!h) return;

    typedef void (WINAPI *PFN_Void)(void);
    PFN_Void pInit = (PFN_Void)GetProcAddress(h, "AVIFileInit");
    PFN_Void pExit = (PFN_Void)GetProcAddress(h, "AVIFileExit");
    CHECK(pInit && pExit, "AVIFileInit/AVIFileExit exports");
    if (!pInit || !pExit) return;

    /* AVIFileInit must initialize COM/OLE so CoCreateInstance does NOT fail with CO_E_NOTINITIALIZED */
    pInit();
    MockOuter outer = { &k_mock_outer_vtbl, 10 };
    IUnknown *inner = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_AVIFile_t, (IUnknown *)&outer, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&inner);
    CHECK(hr == S_OK && inner != NULL, "AVIFileInit enables CoCreateInstance(CLSID_AVIFile, agg)");
    if (inner) IUnknown_Release(inner);
    pExit();
}

/* ================================================================== 2. dplayx */
static const GUID k_CLSID_DirectPlay      = { 0xd1eb6d20, 0x8923, 0x11d0, { 0x9d,0x97,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID k_IID_IDirectPlay4A     = { 0x0ab1c531, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID k_CLSID_DirectPlayLobby = { 0x2fe8f810, 0xb2a5, 0x11d0, { 0xa7,0x87,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID k_IID_IDirectPlayLobby3A= { 0x2db72491, 0x652c, 0x11d1, { 0xa7,0xa8,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID k_DPAID_TotalSize       = { 0x1318f560, 0x912c, 0x11d0, { 0x9d,0xaa,0x00,0xa0,0xc9,0x0a,0x43,0xcb } };
static const GUID k_DPAID_ServiceProvider = { 0x07d916c0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID k_DPAID_INet            = { 0xc4a54da0, 0xe0af, 0x11cf, { 0x9c,0x4e,0x00,0xa0,0xc9,0x05,0x42,0x5e } };
static const GUID k_DPSPGUID_TCPIP        = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };

#define DPCONNECTION_DIRECTPLAY_      1u
#define DPCONNECTION_DIRECTPLAYLOBBY_ 2u
#define DPERR_ALREADYINITIALIZED_     ((HRESULT)0x88770005)
#define DPERR_BUFFERTOOSMALL_         ((HRESULT)0x8877001E)
#define DPERR_INVALIDFLAGS_           ((HRESULT)0x88770078)
#define DPERR_UNINITIALIZED_          ((HRESULT)0x88770140)

typedef struct DPAddrCtx {
    int chunks;
    DWORD total_size;
    int saw_sp;
} DPAddrCtx;

static BOOL WINAPI dp_enum_addr_cb(const GUID *type, DWORD sz, const void *data, void *ctx_raw)
{
    DPAddrCtx *c = (DPAddrCtx *)ctx_raw;
    if (c->chunks == 0 && IsEqualGUID(type, &k_DPAID_TotalSize) && sz == 4 && data) {
        c->total_size = *(const DWORD *)data;
    } else if (c->chunks == 1 && IsEqualGUID(type, &k_DPAID_ServiceProvider) && sz == 16 && data) {
        c->saw_sp = 1;
    }
    c->chunks++;
    return TRUE;
}

typedef struct DPConnCtx {
    int count;
    int flags_ok;
    int addr_ok;
    void *dpl;
} DPConnCtx;

static BOOL WINAPI dp_enum_conn_cb(const GUID *sp, void *conn, DWORD csz, const void *nm, DWORD flags, void *ctx_raw)
{
    (void)sp; (void)nm;
    DPConnCtx *c = (DPConnCtx *)ctx_raw;
    if (flags != DPCONNECTION_DIRECTPLAY_) c->flags_ok = 0;
    DPAddrCtx ac = { 0, 0, 0 };
    typedef HRESULT (WINAPI *PFN_EnumAddr)(void *, void *, const void *, DWORD, void *);
    void **dpl_v = *(void ***)c->dpl;
    ((PFN_EnumAddr)dpl_v[5])(c->dpl, (void *)dp_enum_addr_cb, conn, csz, &ac);
    if (ac.chunks != 3 || ac.total_size != 80 || !ac.saw_sp) c->addr_ok = 0;
    c->count++;
    return TRUE;
}

static void test_dplayx(void)
{
    void *dp = NULL, *dpl = NULL;
    HRESULT hr = CoCreateInstance(&k_CLSID_DirectPlay, NULL, CLSCTX_INPROC_SERVER, &k_IID_IDirectPlay4A, &dp);
    CHECK(hr == S_OK && dp != NULL, "CoCreateInstance(CLSID_DirectPlay, IDirectPlay4A)");
    hr = CoCreateInstance(&k_CLSID_DirectPlayLobby, NULL, CLSCTX_INPROC_SERVER, &k_IID_IDirectPlayLobby3A, &dpl);
    CHECK(hr == S_OK && dpl != NULL, "CoCreateInstance(CLSID_DirectPlayLobby, IDirectPlayLobby3A)");
    if (!dp || !dpl) {
        if (dp) IUnknown_Release((IUnknown *)dp);
        if (dpl) IUnknown_Release((IUnknown *)dpl);
        return;
    }

    void **dpv = *(void ***)dp;
    void **dplv = *(void ***)dpl;

    /* GetCaps before InitializeConnection -> DPERR_UNINITIALIZED */
    typedef HRESULT (WINAPI *PFN_GetCaps)(void *, void *, DWORD);
    DWORD caps[26];
    memset(caps, 0, sizeof(caps));
    caps[0] = sizeof(caps);
    hr = ((PFN_GetCaps)dpv[14])(dp, caps, 0);
    CHECK(hr == DPERR_UNINITIALIZED_, "IDirectPlay4A::GetCaps uninitialized -> DPERR_UNINITIALIZED");

    /* EnumConnections slot 35 */
    typedef HRESULT (WINAPI *PFN_EnumConn)(void *, const GUID *, void *, void *, DWORD);
    DPConnCtx ctx = { 0, 1, 1, dpl };
    hr = ((PFN_EnumConn)dpv[35])(dp, NULL, (void *)dp_enum_conn_cb, &ctx, 0);
    CHECK(hr == S_OK && (ctx.count == 3 || ctx.count == 4) && ctx.flags_ok && ctx.addr_ok,
          "EnumConnections(0): 3-4 SPs, DPCONNECTION_DIRECTPLAY, 3-chunk 80B compound address");

    ctx.count = 0;
    hr = ((PFN_EnumConn)dpv[35])(dp, NULL, (void *)dp_enum_conn_cb, &ctx, DPCONNECTION_DIRECTPLAYLOBBY_);
    CHECK(hr == S_OK && ctx.count == 0, "EnumConnections(LOBBY): 0 callbacks");

    ctx.count = 0;
    hr = ((PFN_EnumConn)dpv[35])(dp, NULL, (void *)dp_enum_conn_cb, &ctx, ~(DPCONNECTION_DIRECTPLAY_ | DPCONNECTION_DIRECTPLAYLOBBY_));
    CHECK(hr == DPERR_INVALIDFLAGS_ && ctx.count == 0, "EnumConnections(invalid flags) -> DPERR_INVALIDFLAGS, 0 callbacks");

    /* CreateCompoundAddress slot 14 */
    typedef struct DPCompoundElem { GUID guid; DWORD sz; void *data; } DPCompoundElem;
    const char *ip = "127.0.0.1";
    DPCompoundElem elems[2] = {
        { k_DPAID_ServiceProvider, sizeof(GUID), (void *)&k_DPSPGUID_TCPIP },
        { k_DPAID_INet, (DWORD)(strlen(ip) + 1), (void *)ip },
    };
    typedef HRESULT (WINAPI *PFN_CreateCompound)(void *, const void *, DWORD, void *, DWORD *);
    DWORD addr_sz = 0;
    hr = ((PFN_CreateCompound)dplv[14])(dpl, elems, 2, NULL, &addr_sz);
    CHECK(hr == DPERR_BUFFERTOOSMALL_ && addr_sz >= 60, "CreateCompoundAddress size query");
    BYTE *addr_buf = (BYTE *)calloc(1, addr_sz ? addr_sz : 1);
    if (addr_buf) {
        hr = ((PFN_CreateCompound)dplv[14])(dpl, elems, 2, addr_buf, &addr_sz);
        CHECK(hr == S_OK, "CreateCompoundAddress fill buffer");

        /* InitializeConnection slot 38 */
        typedef HRESULT (WINAPI *PFN_InitConn)(void *, void *, DWORD);
        CHECK(((PFN_InitConn)dpv[38])(dp, NULL, 1) == E_INVALIDARG, "InitializeConnection(NULL, 1) -> E_INVALIDARG");
        CHECK(((PFN_InitConn)dpv[38])(dp, (void *)(uintptr_t)0xdeadbeefu, 0) == E_INVALIDARG, "InitializeConnection(bad ptr, 0) -> E_INVALIDARG");
        CHECK(((PFN_InitConn)dpv[38])(dp, addr_buf, 1) == DPERR_INVALIDFLAGS_, "InitializeConnection(addr, 1) -> DPERR_INVALIDFLAGS");
        CHECK(((PFN_InitConn)dpv[38])(dp, addr_buf, 0) == S_OK, "InitializeConnection(addr, 0) -> S_OK");
        CHECK(((PFN_InitConn)dpv[38])(dp, addr_buf, 0) == DPERR_ALREADYINITIALIZED_, "InitializeConnection second -> DPERR_ALREADYINITIALIZED");
        free(addr_buf);
    }

    IUnknown_Release((IUnknown *)dpl);
    IUnknown_Release((IUnknown *)dp);
}

/* ================================================================== 3. inetcomm */
static const GUID k_CLSID_MimeHtmlProtocol   = { 0x05300401, 0xbcbc, 0x11d0, { 0x85,0xe3,0x00,0xc0,0x4f,0xd8,0x5a,0xb4 } };
static const GUID k_IID_IInternetProtocol    = { 0x79eac9e4, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };
static const GUID k_IID_IInternetProtocolInfo= { 0x79eac9ec, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };

static void test_inetcomm(void)
{
    HMODULE h = LoadLibraryA("inetcomm.dll");
    CHECK(h != NULL, "LoadLibrary(inetcomm.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *PFN_MimeOleObjFromMon)(DWORD, IMoniker *, IBindCtx *, REFIID, void **, IMoniker **);
    PFN_MimeOleObjFromMon pFromMon = (PFN_MimeOleObjFromMon)(void *)GetProcAddress(h, "MimeOleObjectFromMoniker");
    CHECK(pFromMon != NULL, "MimeOleObjectFromMoniker export");

    static const struct { const WCHAR *in; const WCHAR *want; } cases[] = {
        { L"file:///x:\\dir\\file.mht", L"mhtml:file://x:\\dir\\file.mht" },
        { L"mhtml:file://x:\\dir\\file.mht", L"mhtml:file://x:\\dir\\file.mht" },
        { L"file:///x:/dir/file.mht", L"mhtml:file://x:\\dir\\file.mht" },
        { L"http://www.winehq.org/index.html?query#hash", L"mhtml:http://www.winehq.org/index.html?query#hash" },
        { L"../test.mht", L"mhtml:../test.mht" },
    };
    if (pFromMon) {
        for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
            IMoniker *mon = NULL, *new_mon = NULL;
            IBindCtx *bc = NULL;
            IUnknown *unk = NULL;
            HRESULT hr = CreateURLMoniker(NULL, cases[i].in, &mon);
            CHECK(hr == S_OK && mon != NULL, "CreateURLMoniker for MimeOleObjectFromMoniker");
            hr = CreateBindCtx(0, &bc);
            CHECK(hr == S_OK && bc != NULL, "CreateBindCtx");
            if (mon && bc) {
                hr = pFromMon(0, mon, bc, &IID_IUnknown, (void **)&unk, &new_mon);
                CHECK(hr == S_OK && unk != NULL && new_mon != NULL, "MimeOleObjectFromMoniker S_OK");
                if (new_mon) {
                    LPOLESTR disp = NULL;
                    hr = IMoniker_GetDisplayName(new_mon, NULL, NULL, &disp);
                    CHECK(hr == S_OK && disp != NULL && lstrcmpW(disp, cases[i].want) == 0, "MimeOleObjectFromMoniker normalized mhtml URL");
                    if (disp) CoTaskMemFree(disp);
                    IMoniker_Release(new_mon);
                }
                if (unk) IUnknown_Release(unk);
            }
            if (bc) IBindCtx_Release(bc);
            if (mon) IMoniker_Release(mon);
        }
    }

    /* CLSID_IMimeHtmlProtocol aggregation + IInternetProtocolInfo */
    IClassFactory *cf = NULL;
    HRESULT hr = CoGetClassObject(&k_CLSID_MimeHtmlProtocol, CLSCTX_INPROC_SERVER, NULL, &IID_IClassFactory, (void **)&cf);
    CHECK(hr == S_OK && cf != NULL, "CoGetClassObject(CLSID_IMimeHtmlProtocol)");
    if (cf) {
        MockOuter outer = { &k_mock_outer_vtbl, 5 };
        IUnknown *unk = NULL, *proto = NULL;
        hr = IClassFactory_CreateInstance(cf, (IUnknown *)&outer, &IID_IUnknown, (void **)&unk);
        CHECK(hr == S_OK && unk != NULL, "MimeHtmlProtocol aggregated creation");
        if (unk) {
            hr = IUnknown_QueryInterface(unk, &k_IID_IInternetProtocol, (void **)&proto);
            CHECK(hr == S_OK && proto != NULL, "MimeHtmlProtocol QI IInternetProtocol");
            if (proto) IUnknown_Release(proto);
            IUnknown_Release(unk);
        }
        hr = IClassFactory_CreateInstance(cf, (IUnknown *)&outer, &k_IID_IInternetProtocol, (void **)&proto);
        CHECK(hr == CLASS_E_NOAGGREGATION, "MimeHtmlProtocol agg non-IUnknown -> CLASS_E_NOAGGREGATION");
        hr = IClassFactory_CreateInstance(cf, (IUnknown *)(uintptr_t)0xdeadbeefu, &IID_IUnknown, (void **)&unk);
        CHECK(hr == E_INVALIDARG, "MimeHtmlProtocol agg bad outer -> E_INVALIDARG");
        /* 3-slot IUnknown-only vtable sitting at end of a page before a PAGE_NOACCESS guard page */
        BYTE *pg = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (pg) {
            DWORD oldp = 0;
            VirtualProtect(pg + 4096, 4096, PAGE_NOACCESS, &oldp);
            IUnknownVtbl *edge_vtbl = (IUnknownVtbl *)(pg + 4096 - sizeof(IUnknownVtbl));
            *edge_vtbl = k_mock_outer_vtbl;
            MockOuter edge_outer = { edge_vtbl, 5 };
            unk = NULL;
            hr = IClassFactory_CreateInstance(cf, (IUnknown *)&edge_outer, &IID_IUnknown, (void **)&unk);
            CHECK(hr == S_OK && unk != NULL, "MimeHtmlProtocol agg with 3-slot IUnknown vtable at page edge");
            if (unk) IUnknown_Release(unk);
            VirtualFree(pg, 0, MEM_RELEASE);
        }
        IClassFactory_Release(cf);
    }

    IInternetProtocolInfo *pi = NULL;
    hr = CoCreateInstance(&k_CLSID_MimeHtmlProtocol, NULL, CLSCTX_INPROC_SERVER, &k_IID_IInternetProtocolInfo, (void **)&pi);
    CHECK(hr == S_OK && pi != NULL, "CoCreateInstance(CLSID_IMimeHtmlProtocol, IInternetProtocolInfo)");
    if (pi) {
        WCHAR buf[256];
        DWORD len = 0;
        buf[0] = 0;
        hr = IInternetProtocolInfo_ParseUrl(pi, L"mhtml:file://C:\\sample.mht", PARSE_CANONICALIZE, 0x10000, buf, 256, &len, 0);
        CHECK(hr == (HRESULT)0x800C0011 && buf[0] == 0, "ParseUrl(PARSE_CANONICALIZE) -> INET_E_USE_DEFAULT_PROTOCOLHANDLER");
        hr = IInternetProtocolInfo_ParseUrl(pi, L"mhtml:file://C:\\sample.mht", PARSE_SECURITY_URL, 0, buf, 256, &len, 0);
        CHECK(hr == S_OK && lstrcmpW(buf, L"file:///C:/sample.mht") == 0, "ParseUrl(PARSE_SECURITY_URL) single mhtml");
        hr = IInternetProtocolInfo_ParseUrl(pi, L"mhtml:mhtml:file://C:\\sample.mht", PARSE_SECURITY_URL, 0, buf, 256, &len, 0);
        CHECK(hr == E_FAIL, "ParseUrl(PARSE_SECURITY_URL) double mhtml -> E_FAIL");
        hr = IInternetProtocolInfo_ParseUrl(pi, L"mhtml:file://C:\\sample.mht", PARSE_SECURITY_DOMAIN, 0, buf, 256, &len, 0);
        CHECK(hr == E_FAIL, "ParseUrl(PARSE_SECURITY_DOMAIN) -> E_FAIL");
        hr = IInternetProtocolInfo_CombineUrl(pi, L"mhtml:file:///c:/dir/test.mht!x-usc:http://test.org", L"123abc", 0, buf, 256, &len, 0);
        CHECK(hr == S_OK && lstrcmpW(buf, L"mhtml:file:///c:/dir/test.mht!x-usc:123abc") == 0, "CombineUrl !x-usc:");
        IInternetProtocolInfo_Release(pi);
    }
}

/* ================================================================== 4. urlmon */
static void test_urlmon_compose(void)
{
    static const struct { const WCHAR *l, *r, *want; } cases[] = {
        { L"http://", L"tests.winehq.org", L"http:///tests.winehq.org" },
        { L"http://a/b/c/d;p?q#f", L"//g", L"http://g/" },
        { L"http://a/b/c/d;p?q#f", L"?y", L"http://a/b/c/d;p?y" },
        { L"http://a/b/c/d;p?q#f", L"#s", L"http://a/b/c/d;p?q#s" },
        { L"http://a/b/c/d;p?q#f", L".", L"http://a/b/c/" },
        { L"http://a/b/c/d;p?q#f", L"../..", L"http://a/" },
        { L"http://a/b/c/d;p?q#f", L"g/../h", L"http://a/b/c/h" },
        { L"file://a/b/c/d;p?q#f", L"http:g", L"http:g" },
    };
    IBindCtx *bc = NULL;
    CreateBindCtx(0, &bc);
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        IMoniker *lm = NULL, *rm = NULL, *out = NULL;
        HRESULT h1 = CreateURLMoniker(NULL, cases[i].l, &lm);
        HRESULT h2 = CreateURLMoniker(NULL, cases[i].r, &rm);
        CHECK(h1 == S_OK && lm != NULL && h2 == S_OK && rm != NULL, "CreateURLMoniker pair");
        if (lm && rm) {
            HRESULT h3 = IMoniker_ComposeWith(lm, rm, FALSE, &out);
            CHECK(h3 == S_OK && out != NULL, "IMoniker::ComposeWith S_OK");
            if (out) {
                LPOLESTR disp = NULL;
                HRESULT h4 = IMoniker_GetDisplayName(out, bc, NULL, &disp);
                CHECK(h4 == S_OK && disp != NULL && lstrcmpW(disp, cases[i].want) == 0, "ComposeWith expected display name");
                if (disp) CoTaskMemFree(disp);
                IMoniker_Release(out);
            }
        }
        if (lm) IMoniker_Release(lm);
        if (rm) IMoniker_Release(rm);
    }
    if (bc) IBindCtx_Release(bc);
}

/* ================================================================== 5. taskschd */
static const GUID k_CLSID_TaskScheduler = { 0x0f87369f, 0xa4e5, 0x4cfc, { 0xbd,0x3e,0x73,0xe6,0x15,0x45,0x72,0xdd } };
static const GUID k_IID_ITaskService    = { 0x2faba4c7, 0x4da9, 0x4013, { 0x96,0x97,0x20,0xcc,0x3f,0xd4,0x0f,0x85 } };

static void test_taskschd(void)
{
    void *svc = NULL;
    HRESULT hr = CoCreateInstance(&k_CLSID_TaskScheduler, NULL, CLSCTX_INPROC_SERVER, &k_IID_ITaskService, &svc);
    CHECK(hr == S_OK && svc != NULL, "CoCreateInstance(CLSID_TaskScheduler)");
    if (!svc) return;

    void **sv = *(void ***)svc;
    VARIANT vnull;
    VariantInit(&vnull);
    V_VT(&vnull) = VT_NULL;

    /* ITaskService::Connect is slot 10 (after IDispatch[0..6], GetFolder[7], GetRunningTasks[8], NewTask[9]) */
    typedef HRESULT (WINAPI *PFN_Connect)(void *, VARIANT, VARIANT, VARIANT, VARIANT);
    typedef HRESULT (WINAPI *PFN_GetFolder)(void *, BSTR, void **);
    typedef HRESULT (WINAPI *PFN_NewTask)(void *, DWORD, void **);
    hr = ((PFN_Connect)sv[10])(svc, vnull, vnull, vnull, vnull);
    CHECK(hr == S_OK, "ITaskService::Connect(VT_NULL...)");

    /* ITaskDefinition::get_Triggers identity (slot 9) */
    void *def = NULL;
    hr = ((PFN_NewTask)sv[9])(svc, 0, &def);
    CHECK(hr == S_OK && def != NULL, "ITaskService::NewTask");
    if (def) {
        void **dv = *(void ***)def;
        typedef HRESULT (WINAPI *PFN_GetTriggers)(void *, void **);
        void *t1 = NULL, *t2 = NULL;
        hr = ((PFN_GetTriggers)dv[9])(def, &t1);
        CHECK(hr == S_OK && t1 != NULL, "get_Triggers #1");
        if (t1) IUnknown_Release((IUnknown *)t1);
        hr = ((PFN_GetTriggers)dv[9])(def, &t2);
        CHECK(hr == S_OK && t2 == t1, "get_Triggers returns cached collection (t1 == t2)");
        if (t2) IUnknown_Release((IUnknown *)t2);
        IUnknown_Release((IUnknown *)def);
    }

    /* Non-root RegisterTask(folder, NULL, xml) -> E_INVALIDARG, so DeleteFolder succeeds */
    void *root = NULL, *folder = NULL;
    BSTR bRoot = SysAllocString(L"\\");
    BSTR bSub  = SysAllocString(L"\\Wine625Test");
    hr = ((PFN_GetFolder)sv[7])(svc, bRoot, &root);
    CHECK(hr == S_OK && root != NULL, "ITaskService::GetFolder(\\)");
    if (root) {
        void **rv = *(void ***)root;
        /* ITaskFolder slots: [7]get_Name [8]get_Path [9]GetFolder [10]GetFolders [11]CreateFolder [12]DeleteFolder [16]RegisterTask */
        typedef HRESULT (WINAPI *PFN_CreateFolder)(void *, BSTR, VARIANT, void **);
        typedef HRESULT (WINAPI *PFN_DeleteFolder)(void *, BSTR, LONG);
        typedef HRESULT (WINAPI *PFN_RegisterTask)(void *, BSTR, BSTR, LONG, VARIANT, VARIANT, int, VARIANT, void **);
        ((PFN_DeleteFolder)rv[12])(root, bSub, 0); /* clean up any prior run */
        hr = ((PFN_CreateFolder)rv[11])(root, bSub, vnull, &folder);
        CHECK(hr == S_OK && folder != NULL, "ITaskFolder::CreateFolder(\\Wine625Test)");
        if (folder) {
            void **fv = *(void ***)folder;
            BSTR bXml = SysAllocString(
                L"<?xml version=\"1.0\" encoding=\"UTF-16\"?>"
                L"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">"
                L"<Actions><Exec><Command>cmd.exe</Command></Exec></Actions></Task>");
            void *task = NULL;
            hr = ((PFN_RegisterTask)fv[16])(folder, NULL, bXml, 2 /* TASK_CREATE */, vnull, vnull, 0, vnull, &task);
            CHECK(hr == E_INVALIDARG && task == NULL, "RegisterTask(subfolder, NULL) -> E_INVALIDARG");
            if (task) IUnknown_Release((IUnknown *)task);
            SysFreeString(bXml);
            IUnknown_Release((IUnknown *)folder);
        }
        hr = ((PFN_DeleteFolder)rv[12])(root, bSub, 0);
        CHECK(hr == S_OK, "DeleteFolder(\\Wine625Test) succeeds cleanly (no stray GUID task)");
        IUnknown_Release((IUnknown *)root);
    }
    SysFreeString(bRoot);
    SysFreeString(bSub);
    IUnknown_Release((IUnknown *)svc);
}

/* ================================================================== 6. qasf DMOWrapperFilter */
static const GUID k_CLSID_DMOWrapperFilter  = { 0x94297043, 0xbd82, 0x4dfd, { 0xb0,0xde,0x81,0x77,0x73,0x9c,0x6d,0x20 } };
static const GUID k_IID_IDMOWrapperFilter   = { 0x52d6f586, 0x9f0f, 0x4824, { 0x8f,0xc8,0xe3,0x2c,0xa0,0x49,0x30,0xc2 } };
static const GUID k_IID_IBaseFilter         = { 0x56a86895, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID k_IID_IMediaObject        = { 0xd8ad0f58, 0x5494, 0x4102, { 0x97,0xc5,0xec,0x79,0x8e,0x59,0xbc,0xf4 } };
static const GUID k_IID_IMemInputPin        = { 0x56a8689d, 0x0ad4, 0x11ce, { 0xb0,0x3a,0x00,0x20,0xaf,0x0b,0xa7,0x70 } };
static const GUID k_CLSID_TestDMO625        = { 0x62500001, 0x1111, 0x2222, { 0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa } };

static HRESULT g_dmo_alloc_hr = S_OK;
static int g_dmo_flush = 0, g_dmo_free = 0;

typedef struct MockDmo { const void *const *vtbl; } MockDmo;
static HRESULT WINAPI mdmo_qi(void *self, REFIID riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &k_IID_IMediaObject)) { *ppv = self; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdmo_addref(void *self) { (void)self; return 2; }
static ULONG WINAPI mdmo_release(void *self) { (void)self; return 1; }
static HRESULT WINAPI mdmo_get_stream_count(void *self, DWORD *nin, DWORD *nout) { (void)self; *nin = 1; *nout = 1; return S_OK; }
static HRESULT WINAPI mdmo_get_info(void *self, DWORD idx, DWORD *fl) { (void)self; (void)idx; *fl = 0; return S_OK; }
static HRESULT WINAPI mdmo_get_type(void *self, DWORD idx, DWORD ti, void *mt) { (void)self; (void)idx; (void)ti; (void)mt; return (HRESULT)0x80040203; }
static HRESULT WINAPI mdmo_set_type(void *self, DWORD idx, const void *mt, DWORD fl) { (void)self; (void)idx; (void)mt; (void)fl; return S_OK; }
static HRESULT WINAPI mdmo_cur_type(void *self, DWORD idx, void *mt) { (void)self; (void)idx; (void)mt; return (HRESULT)0x80040203; }
static HRESULT WINAPI mdmo_in_sz(void *self, DWORD idx, DWORD *a, DWORD *b, DWORD *c) { (void)self; (void)idx; *a = 256; *b = 0; *c = 1; return S_OK; }
static HRESULT WINAPI mdmo_out_sz(void *self, DWORD idx, DWORD *a, DWORD *b) { (void)self; (void)idx; *a = 256; *b = 1; return S_OK; }
static HRESULT WINAPI mdmo_get_lat(void *self, DWORD idx, LONGLONG *p) { (void)self; (void)idx; *p = 0; return S_OK; }
static HRESULT WINAPI mdmo_set_lat(void *self, DWORD idx, LONGLONG p) { (void)self; (void)idx; (void)p; return S_OK; }
static HRESULT WINAPI mdmo_flush(void *self) { (void)self; g_dmo_flush++; return S_OK; }
static HRESULT WINAPI mdmo_disc(void *self, DWORD idx) { (void)self; (void)idx; return S_OK; }
static HRESULT WINAPI mdmo_alloc(void *self) { (void)self; return g_dmo_alloc_hr; }
static HRESULT WINAPI mdmo_free(void *self) { (void)self; g_dmo_free++; return (HRESULT)0xdeadbeef; }
static HRESULT WINAPI mdmo_status(void *self, DWORD idx, DWORD *fl) { (void)self; (void)idx; *fl = 1; return S_OK; }
static DWORD g_dmo_in_flags = 0;
static LONGLONG g_dmo_in_tlen = -1;
static DWORD g_dmo_po_flags = 0;
static HRESULT WINAPI mdmo_proc_in(void *self, DWORD idx, void *b, DWORD f, LONGLONG t, LONGLONG l) { (void)self; (void)idx; (void)b; (void)t; g_dmo_in_flags = f; g_dmo_in_tlen = l; return S_OK; }
static HRESULT WINAPI mdmo_proc_out(void *self, DWORD f, DWORD c, void *b, DWORD *s) { (void)self; (void)c; (void)b; g_dmo_po_flags = f; if (s) *s = 0; return S_OK; }
static HRESULT WINAPI mdmo_lock(void *self, LONG b) { (void)self; (void)b; return S_OK; }

static const void *const k_mdmo_vtbl[] = {
    (const void *)mdmo_qi, (const void *)mdmo_addref, (const void *)mdmo_release,
    (const void *)mdmo_get_stream_count, (const void *)mdmo_get_info, (const void *)mdmo_get_info,
    (const void *)mdmo_get_type, (const void *)mdmo_get_type,
    (const void *)mdmo_set_type, (const void *)mdmo_set_type,
    (const void *)mdmo_cur_type, (const void *)mdmo_cur_type,
    (const void *)mdmo_in_sz, (const void *)mdmo_out_sz,
    (const void *)mdmo_get_lat, (const void *)mdmo_set_lat,
    (const void *)mdmo_flush, (const void *)mdmo_disc,
    (const void *)mdmo_alloc, (const void *)mdmo_free,
    (const void *)mdmo_status, (const void *)mdmo_proc_in, (const void *)mdmo_proc_out,
    (const void *)mdmo_lock,
};
static MockDmo g_mdmo = { k_mdmo_vtbl };

static HRESULT WINAPI mdmo_cf_qi(IClassFactory *iface, REFIID riid, void **ppv)
{
    if (IsEqualGUID(riid, &IID_IUnknown) || IsEqualGUID(riid, &IID_IClassFactory)) { *ppv = iface; return S_OK; }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdmo_cf_addref(IClassFactory *iface) { (void)iface; return 2; }
static ULONG WINAPI mdmo_cf_release(IClassFactory *iface) { (void)iface; return 1; }
static HRESULT WINAPI mdmo_cf_create(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)iface;
    if (outer) return CLASS_E_NOAGGREGATION;
    return mdmo_qi(&g_mdmo, riid, ppv);
}
static HRESULT WINAPI mdmo_cf_lock(IClassFactory *iface, BOOL lock) { (void)iface; (void)lock; return S_OK; }
static IClassFactoryVtbl k_mdmo_cf_vtbl = {
    mdmo_cf_qi, mdmo_cf_addref, mdmo_cf_release, mdmo_cf_create, mdmo_cf_lock
};
static IClassFactory g_mdmo_cf = { &k_mdmo_cf_vtbl };

static HRESULT WINAPI dp_qi(void *p, REFIID r, void **o) { (void)r; *o = p; return S_OK; }
static ULONG WINAPI dp_ar(void *p) { (void)p; return 2; }
static ULONG WINAPI dp_rel(void *p) { (void)p; return 1; }
static HRESULT WINAPI dp_qdir(void *p, int *dir) { (void)p; if (dir) *dir = 1 /* PINDIR_OUTPUT */; return S_OK; }
static HRESULT WINAPI dp_ok(void *p) { (void)p; return S_OK; }
static void *g_dummy_pin_vtbl[18] = {
    (void *)dp_qi, (void *)dp_ar, (void *)dp_rel,
    (void *)dp_ok, (void *)dp_ok, (void *)dp_ok, (void *)dp_ok, (void *)dp_ok,
    (void *)dp_ok, (void *)dp_qdir, (void *)dp_ok, (void *)dp_ok, (void *)dp_ok,
    (void *)dp_ok, (void *)dp_ok, (void *)dp_ok, (void *)dp_ok, (void *)dp_ok,
};
static struct { void **lpVtbl; } g_dummy_peer = { g_dummy_pin_vtbl };

static void test_dmowrapper(void)
{
    DWORD cookie = 0;
    HRESULT hr = CoRegisterClassObject(&k_CLSID_TestDMO625, (IUnknown *)&g_mdmo_cf, CLSCTX_INPROC_SERVER, REGCLS_MULTIPLEUSE, &cookie);
    CHECK(hr == S_OK, "CoRegisterClassObject(TestDMO625)");
    if (FAILED(hr)) return;

    void *flt = NULL;
    hr = CoCreateInstance(&k_CLSID_DMOWrapperFilter, NULL, CLSCTX_INPROC_SERVER, &k_IID_IBaseFilter, &flt);
    CHECK(hr == S_OK && flt != NULL, "CoCreateInstance(CLSID_DMOWrapperFilter)");
    if (flt) {
        void **fv = *(void ***)flt;
        /* IBaseFilter slots: [4]Stop [5]Pause [6]Run [7]GetState [10]EnumPins [11]FindPin */
        typedef HRESULT (WINAPI *PFN_StopPause)(void *);
        typedef HRESULT (WINAPI *PFN_GetState)(void *, DWORD, DWORD *);
        typedef HRESULT (WINAPI *PFN_FindPin)(void *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *PFN_Init)(void *, const GUID *, const GUID *);

        /* Uninitialized Pause/Stop -> E_FAIL */
        CHECK(((PFN_StopPause)fv[5])(flt) == E_FAIL, "DMOWrapper uninitialized Pause -> E_FAIL");
        CHECK(((PFN_StopPause)fv[4])(flt) == E_FAIL, "DMOWrapper uninitialized Stop -> E_FAIL");

        void *init = NULL;
        hr = IUnknown_QueryInterface((IUnknown *)flt, &k_IID_IDMOWrapperFilter, &init);
        CHECK(hr == S_OK && init != NULL, "QI IDMOWrapperFilter");
        if (init) {
            void **iv = *(void ***)init;
            GUID zero_cat;
            memset(&zero_cat, 0, sizeof(zero_cat));
            hr = ((PFN_Init)iv[3])(init, &k_CLSID_TestDMO625, &zero_cat);
            CHECK(hr == S_OK, "IDMOWrapperFilter::Init");
            IUnknown_Release((IUnknown *)init);

            /* Pause propagates AllocateStreamingResources failure and stays State_Stopped (0) */
            g_dmo_alloc_hr = (HRESULT)0xdeadbeef;
            DWORD st = 99;
            CHECK(((PFN_StopPause)fv[5])(flt) == (HRESULT)0xdeadbeef, "Pause propagates AllocateStreamingResources 0xdeadbeef");
            CHECK(((PFN_GetState)fv[7])(flt, 0, &st) == S_OK && st == 0, "State stays State_Stopped after failed Pause");

            /* Get input pin's allocator before Pause and configure 1 buffer, NOT committed */
            void *in_pin = NULL, *mem_in = NULL, *alloc = NULL;
            hr = ((PFN_FindPin)fv[11])(flt, L"in0", &in_pin);
            CHECK(hr == S_OK && in_pin != NULL, "FindPin(in0)");
            if (in_pin) {
                /* EndOfStream while State_Stopped -> VFW_E_WRONG_STATE (0x80040227) */
                typedef HRESULT (WINAPI *PFN_Eos)(void *);
                typedef HRESULT (WINAPI *PFN_RecvConn)(void *, void *, const void *);
                void **pv = *(void ***)in_pin;
                CHECK(((PFN_Eos)pv[14])(in_pin) == (HRESULT)0x80040227, "IPin::EndOfStream while stopped -> VFW_E_WRONG_STATE");
                /* Connect in0 via ReceiveConnection with a valid 18-slot mock IPin (PINDIR_OUTPUT) so Receive reaches DmoWrapperFilter::receive */
                struct { GUID major, sub; BOOL fixed, temp; ULONG sample_sz; GUID fmt; void *unk; ULONG cb; void *pb; } mt;
                memset(&mt, 0, sizeof(mt));
                mt.fixed = TRUE;
                mt.sample_sz = 16;
                CHECK(((PFN_RecvConn)pv[4])(in_pin, &g_dummy_peer, &mt) == S_OK, "IPin::ReceiveConnection(in0)");
                hr = IUnknown_QueryInterface((IUnknown *)in_pin, &k_IID_IMemInputPin, &mem_in);
                CHECK(hr == S_OK && mem_in != NULL, "QI IMemInputPin on in0");
                if (mem_in) {
                    typedef HRESULT (WINAPI *PFN_GetAlloc)(void *, void **);
                    void **mv = *(void ***)mem_in;
                    hr = ((PFN_GetAlloc)mv[3])(mem_in, &alloc);
                    CHECK(hr == S_OK && alloc != NULL, "IMemInputPin::GetAllocator");
                    if (alloc) {
                        struct { LONG cBuffers, cbBuffer, cbAlign, cbPrefix; } req = { 1, 256, 1, 0 }, act = { 0, 0, 0, 0 };
                        typedef HRESULT (WINAPI *PFN_SetProps)(void *, void *, void *);
                        void **av = *(void ***)alloc;
                        CHECK(((PFN_SetProps)av[3])(alloc, &req, &act) == S_OK, "IMemAllocator::SetProperties");
                    }
                }
            }

            /* Pause with positive SUCCEEDED hr (0xbeef) returns S_OK, enters State_Paused (1),
             * and does NOT prematurely commit input pin's allocator (fixes GetBuffer hang!) */
            g_dmo_alloc_hr = (HRESULT)0xbeef;
            CHECK(((PFN_StopPause)fv[5])(flt) == S_OK, "Pause normalizes 0xbeef -> S_OK");
            CHECK(((PFN_GetState)fv[7])(flt, 0, &st) == S_OK && st == 1, "State is State_Paused");

            if (alloc) {
                typedef HRESULT (WINAPI *PFN_GetBuf)(void *, void **, void *, void *, DWORD);
                typedef HRESULT (WINAPI *PFN_Commit)(void *);
                void **av = *(void ***)alloc;
                void *smp = NULL;
                /* Must be VFW_E_NOT_COMMITTED (0x80040211), NOT S_OK! */
                CHECK(((PFN_GetBuf)av[7])(alloc, &smp, NULL, NULL, 0) == (HRESULT)0x80040211, "Input allocator NOT committed by Pause()");
                CHECK(((PFN_Commit)av[5])(alloc) == S_OK, "Commit input allocator");
                CHECK(((PFN_GetBuf)av[7])(alloc, &smp, NULL, NULL, 0) == S_OK && smp != NULL, "GetBuffer succeeds without hanging");
                if (smp && mem_in) {
                    typedef HRESULT (WINAPI *PFN_SetTime)(void *, LONGLONG *, LONGLONG *);
                    typedef HRESULT (WINAPI *PFN_SetLen)(void *, LONG);
                    typedef HRESULT (WINAPI *PFN_Receive)(void *, void *);
                    void **sv = *(void ***)smp;
                    void **mv = *(void ***)mem_in;
                    LONGLONG t0 = 1000;
                    ((PFN_SetTime)sv[6])(smp, &t0, NULL);
                    ((PFN_SetLen)sv[12])(smp, 16);
                    g_dmo_in_flags = 0;
                    g_dmo_in_tlen = -1;
                    g_dmo_po_flags = 0;
                    CHECK(((PFN_Receive)mv[6])(mem_in, smp) == S_OK, "IMemInputPin::Receive -> S_OK");
                    CHECK((g_dmo_in_flags & 0x6u) == 0x6u && g_dmo_in_tlen == 1, "ProcessInput sets TIME|TIMELENGTH on VFW_S_NO_STOP_TIME");
                    CHECK(g_dmo_po_flags == 1u, "ProcessOutput passes DMO_PROCESS_OUTPUT_DISCARD_WHEN_NO_BUFFER");
                }
                if (smp) IUnknown_Release((IUnknown *)smp);
                IUnknown_Release((IUnknown *)alloc);
            }
            if (mem_in) IUnknown_Release((IUnknown *)mem_in);

            /* Stop calls IMediaObject::Flush() and FreeStreamingResources() */
            g_dmo_flush = 0;
            g_dmo_free = 0;
            CHECK(((PFN_StopPause)fv[4])(flt) == S_OK, "Stop -> S_OK");
            CHECK(g_dmo_flush == 1 && g_dmo_free == 1, "Stop calls Flush() and FreeStreamingResources()");
            if (in_pin) {
                typedef HRESULT (WINAPI *PFN_Disc)(void *);
                void **pv = *(void ***)in_pin;
                ((PFN_Disc)pv[5])(in_pin);
                IUnknown_Release((IUnknown *)in_pin);
            }
        }
        IUnknown_Release((IUnknown *)flt);
    }

    CoRevokeClassObject(cookie);
}

int main(void)
{
    /* Run avifil32 test BEFORE CoInitializeEx so we verify AVIFileInit initializes OLE/COM! */
    test_avifil32_init_com();

    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_dplayx();
    test_inetcomm();
    test_urlmon_compose();
    test_taskschd();
    test_dmowrapper();

    CoUninitialize();
    printf("sec_crash_625: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) puts("SEC_CRASH_625 OK");
    return g_fail ? 1 : 0;
}
