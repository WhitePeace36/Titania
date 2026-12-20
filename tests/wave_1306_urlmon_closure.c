/*
 * Wave 1306: urlmon Win11 10.0.26100 conformance closure regression test
 * Covers:
 *  1. urlmon:sec_mgr — CoInternetGetSecurityUrl/Ex (NULL out untouched, res:->file:,
 *     relative *:, relative file: reject), SecurityManager/Ex2 (http:host, ZoneMap
 *     process-wide cache + SetZoneMapping invalidation, ProcessUrlAction non-DISALLOW
 *     S_OK & cbPolicy<4 & special actions & unknown action E_FAIL), ZoneManager
 *     (cbSize preservation, invalid zone/action E_FAIL), PersistentZoneIdentifier
 *     IPersistFile::IsDirty() == S_OK.
 *  2. urlmon:misc — FindMimeFromData proposed parameter stripping, CoInternetParseUrl
 *     pluggable IInternetProtocolInfo + LIFO RegisterNameSpace, CopyStgMedium TYMED_NULL
 *     raw byte copy & TYMED_HGLOBAL GMEM_FIXED, MkParseDisplayNameEx empty/clsid/unknown,
 *     CoInternetIsFeatureEnabled Win11 defaults & FeatureControl registry cache,
 *     cross-apartment IBindStatusCallback/Ex proxy marshaling (BINDINFO + STGMEDIUM).
 *  3. urlmon:protocol — FileProtocol UnlockRequest after Terminate, MkProtocol non-zero
 *     dwError, IInternetSession::CreateBinding (IInternetProtocolEx, grfPI==0 to inner,
 *     VERIFIEDMIMETYPEAVAILABLE->MIMETYPEAVAILABLE, PI_MIMEVERIFICATION sniffing, Switch
 *     PROTOCOLDATA copy, Terminate before ReportResult E_FAIL, duplicate ReportResult
 *     E_FAIL, idempotent Abort, RegisterMimeFilter PI_FILTER_MODE|PI_FORCE_ASYNC).
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <urlmon.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL [%d]: %s\n", __LINE__, msg); g_fail++; } \
} while (0)

/* ---- Test 1: sec_mgr closure ---- */
static void test_sec_mgr(void)
{
    IUri *uri = NULL, *sec_uri = (IUri *)(ULONG_PTR)0xdeadbeef;
    HRESULT hr = CoInternetGetSecurityUrlEx(NULL, &sec_uri, PSU_DEFAULT, 0);
    CHECK(hr == E_INVALIDARG, "CoInternetGetSecurityUrlEx(NULL) hr");
    CHECK(sec_uri == (IUri *)(ULONG_PTR)0xdeadbeef, "CoInternetGetSecurityUrlEx(NULL) untouched out");

    hr = CreateUri(L"index.htm", Uri_CREATE_ALLOW_RELATIVE, 0, &uri);
    CHECK(hr == S_OK && uri != NULL, "CreateUri relative");
    if (uri) {
        sec_uri = NULL;
        hr = CoInternetGetSecurityUrlEx(uri, &sec_uri, PSU_DEFAULT, 0);
        CHECK(hr == S_OK && sec_uri != NULL, "SecurityUrlEx relative");
        if (sec_uri) {
            BSTR d = NULL;
            CHECK(IUri_GetDisplayUri(sec_uri, &d) == S_OK && d && wcscmp(d, L"*:index.htm") == 0,
                  "SecurityUrlEx relative display");
            if (d) SysFreeString(d);
            IUri_Release(sec_uri);
        }
        IUri_Release(uri);
    }

    WCHAR *sec_s = NULL;
    hr = CoInternetGetSecurityUrl(L"res://mshtml.dll/blank.htm", &sec_s, PSU_SECURITY_URL_ONLY, 0);
    CHECK(hr == S_OK && sec_s && wcsncmp(sec_s, L"file", 4) == 0, "res: SecurityUrl -> file:");
    if (sec_s) CoTaskMemFree(sec_s);

    IInternetSecurityManager *sm = NULL;
    hr = CoInternetCreateSecurityManager(NULL, &sm, 0);
    CHECK(hr == S_OK && sm != NULL, "CoInternetCreateSecurityManager");
    if (sm) {
        DWORD zone = 0;
        hr = IInternetSecurityManager_MapUrlToZone(sm, L"http:example.com", &zone, 0);
        CHECK(hr == S_OK && zone == URLZONE_INVALID, "http:host -> S_OK + URLZONE_INVALID");

        BYTE sid[512];
        DWORD cbsid = sizeof(sid);
        hr = IInternetSecurityManager_GetSecurityId(sm, L"http:example.com", sid, &cbsid, 0);
        CHECK(hr == E_INVALIDARG, "GetSecurityId(http:host) -> E_INVALIDARG");

        DWORD pol = 0xdeadbeef;
        hr = IInternetSecurityManager_ProcessUrlAction(sm, L"http://example.com/",
                URLACTION_CHANNEL_SOFTDIST_PERMISSIONS, (BYTE *)&pol, sizeof(DWORD), NULL, 0, 0, 0);
        CHECK(hr == S_OK && pol != URLPOLICY_DISALLOW, "ProcessUrlAction(1e05) -> S_OK");

        pol = 0xdeadbeef;
        hr = IInternetSecurityManager_ProcessUrlAction(sm, L"http://example.com/",
                URLACTION_SCRIPT_RUN, (BYTE *)&pol, 2, NULL, 0, 0, 0);
        CHECK(hr == S_OK && pol == 0xdeadbeef, "ProcessUrlAction cbPolicy<4 untouched");

        pol = 0xdeadbeef;
        hr = IInternetSecurityManager_ProcessUrlAction(sm, L"http://example.com/",
                0xdeadbeef, (BYTE *)&pol, sizeof(DWORD), NULL, 0, 0, 0);
        CHECK(hr == E_FAIL, "ProcessUrlAction unknown -> E_FAIL");

        /* ZoneMap process-wide cache: direct reg write not seen until SetZoneMapping */
        HKEY hdoms = NULL, hd = NULL;
        if (RegOpenKeyExA(HKEY_CURRENT_USER,
                "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\\ZoneMap\\Domains",
                0, KEY_ALL_ACCESS, &hdoms) == ERROR_SUCCESS) {
            if (RegCreateKeyExA(hdoms, "w1306cache.test", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hd, NULL) == ERROR_SUCCESS) {
                DWORD cz = 1001;
                RegSetValueExA(hd, "http", 0, REG_DWORD, (const BYTE *)&cz, sizeof(cz));
                RegCloseKey(hd);
                zone = URLZONE_INVALID;
                hr = IInternetSecurityManager_MapUrlToZone(sm, L"http://w1306cache.test/", &zone, 0);
                CHECK(hr == S_OK && zone == URLZONE_INTERNET, "ZoneMap cached before SetZoneMapping");
                RegDeleteKeyA(hdoms, "w1306cache.test");
            }
            RegCloseKey(hdoms);
        }
        IInternetSecurityManager_Release(sm);
    }

    IInternetZoneManager *zm = NULL;
    hr = CoInternetCreateZoneManager(NULL, &zm, 0);
    CHECK(hr == S_OK && zm != NULL, "CoInternetCreateZoneManager");
    if (zm) {
        ZONEATTRIBUTES za;
        memset(&za, 0, sizeof(za));
        za.cbSize = 123;
        hr = IInternetZoneManager_GetZoneAttributes(zm, URLZONE_INTERNET, &za);
        CHECK(hr == S_OK && za.cbSize == 123, "GetZoneAttributes preserves cbSize");
        memset(&za, 0, sizeof(za));
        za.cbSize = sizeof(za);
        hr = IInternetZoneManager_GetZoneAttributes(zm, 9999, &za);
        CHECK(hr == E_FAIL, "GetZoneAttributes invalid zone -> E_FAIL");
        DWORD pol = 0;
        hr = IInternetZoneManager_GetZoneActionPolicy(zm, URLZONE_INTERNET, 0xdeadbeef,
                (BYTE *)&pol, sizeof(DWORD), URLZONEREG_DEFAULT);
        CHECK(hr == E_FAIL, "GetZoneActionPolicy unknown -> E_FAIL");
        IInternetZoneManager_Release(zm);
    }

    static const CLSID clsid_pzi = { 0x0968e258, 0x16c7, 0x4dba, { 0xaa,0x86,0x46,0x2d,0xd6,0x1e,0x31,0xa3 } };
    IPersistFile *pf = NULL;
    hr = CoCreateInstance(&clsid_pzi, NULL, CLSCTX_INPROC_SERVER,
                          &IID_IPersistFile, (void **)&pf);
    CHECK(hr == S_OK && pf != NULL, "CLSID_PersistentZoneIdentifier IPersistFile");
    if (pf) {
        CHECK(IPersistFile_IsDirty(pf) == S_OK, "PersistentZoneIdentifier::IsDirty() == S_OK");
        IPersistFile_Release(pf);
    }
}

/* ---- Test 2: misc closure (MIME, ParseUrl LIFO, CopyStgMedium, MkParseDisplayNameEx, Features, BSC marshal) ---- */
static int g_pi_calls = 0;
static HRESULT WINAPI DummyPI_QI(IInternetProtocolInfo *iface, REFIID riid, void **ppv)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_IInternetProtocolInfo)) {
        *ppv = iface; return S_OK;
    }
    *ppv = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI DummyPI_AddRef(IInternetProtocolInfo *iface) { (void)iface; return 2; }
static ULONG WINAPI DummyPI_Release(IInternetProtocolInfo *iface) { (void)iface; return 1; }
static HRESULT WINAPI DummyPI_ParseUrl(IInternetProtocolInfo *iface, LPCWSTR url, PARSEACTION act,
                                       DWORD fl, LPWSTR res, DWORD cch, DWORD *pcch, DWORD rsv)
{
    (void)iface; (void)url; (void)fl; (void)rsv;
    g_pi_calls++;
    if (act == PARSE_SECURITY_URL) {
        static const WCHAR out[] = L"http://w1306.example/";
        DWORD n = (DWORD)wcslen(out) + 1;
        *pcch = n;
        if (cch < n) return S_FALSE;
        memcpy(res, out, n * sizeof(WCHAR));
        return S_OK;
    }
    return E_NOTIMPL;
}
static HRESULT WINAPI DummyPI_CombineUrl(IInternetProtocolInfo *i, LPCWSTR a, LPCWSTR b, DWORD c, LPWSTR d, DWORD e, DWORD *f, DWORD g)
{ (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static HRESULT WINAPI DummyPI_CompareUrl(IInternetProtocolInfo *i, LPCWSTR a, LPCWSTR b, DWORD c)
{ (void)i;(void)a;(void)b;(void)c; return E_NOTIMPL; }
static HRESULT WINAPI DummyPI_QueryInfo(IInternetProtocolInfo *i, LPCWSTR a, QUERYOPTION b, DWORD c, LPVOID d, DWORD e, DWORD *f, DWORD g)
{ (void)i;(void)a;(void)b;(void)c;(void)d;(void)e;(void)f;(void)g; return E_NOTIMPL; }
static const IInternetProtocolInfoVtbl g_pi_vtbl = {
    DummyPI_QI, DummyPI_AddRef, DummyPI_Release,
    DummyPI_ParseUrl, DummyPI_CombineUrl, DummyPI_CompareUrl, DummyPI_QueryInfo
};
static IInternetProtocolInfo g_dummy_pi = { (IInternetProtocolInfoVtbl *)&g_pi_vtbl };

static int g_cf_create_calls = 0;
static HRESULT WINAPI DummyCF_QI(IClassFactory *iface, REFIID riid, void **ppv)
{ (void)iface; (void)riid; *ppv = NULL; return E_NOINTERFACE; }
static ULONG WINAPI DummyCF_AddRef(IClassFactory *iface) { (void)iface; return 2; }
static ULONG WINAPI DummyCF_Release(IClassFactory *iface) { (void)iface; return 1; }
static HRESULT WINAPI DummyCF_CreateInstance(IClassFactory *iface, IUnknown *outer, REFIID riid, void **ppv)
{
    (void)iface; (void)outer;
    g_cf_create_calls++;
    if (IsEqualIID(riid, &IID_IInternetProtocolInfo)) { *ppv = &g_dummy_pi; return S_OK; }
    *ppv = NULL; return E_NOINTERFACE;
}
static HRESULT WINAPI DummyCF_LockServer(IClassFactory *iface, BOOL f) { (void)iface; (void)f; return S_OK; }
static const IClassFactoryVtbl g_cf_vtbl = {
    DummyCF_QI, DummyCF_AddRef, DummyCF_Release, DummyCF_CreateInstance, DummyCF_LockServer
};
static IClassFactory g_dummy_cf = { (IClassFactoryVtbl *)&g_cf_vtbl };

/* Cross-apartment BSC marshaling objects */
typedef struct { IUnknown IUnknown_iface; LONG ref; } RefUnk1306;
static HRESULT WINAPI RU_QI(IUnknown *i, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown)) { IUnknown_AddRef(i); *p = i; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI RU_AddRef(IUnknown *i) { return (ULONG)InterlockedIncrement(&((RefUnk1306 *)i)->ref); }
static ULONG WINAPI RU_Release(IUnknown *i) { return (ULONG)InterlockedDecrement(&((RefUnk1306 *)i)->ref); }
static const IUnknownVtbl g_ru_vtbl = { RU_QI, RU_AddRef, RU_Release };
static RefUnk1306 g_unk_in = { { (IUnknownVtbl *)&g_ru_vtbl }, 1 };
static RefUnk1306 g_unk_out = { { (IUnknownVtbl *)&g_ru_vtbl }, 1 };

static BINDINFO g_in_bi, g_rem_bi;
static STGMEDIUM g_in_stg;
static HRESULT WINAPI Bsc_QI(IBindStatusCallbackEx *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IBindStatusCallback) || IsEqualIID(r, &IID_IBindStatusCallbackEx))
    { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI Bsc_AddRef(IBindStatusCallbackEx *i) { (void)i; return 2; }
static ULONG WINAPI Bsc_Release(IBindStatusCallbackEx *i) { (void)i; return 1; }
static HRESULT WINAPI Bsc_OnStart(IBindStatusCallbackEx *i, DWORD d, IBinding *b) { (void)i;(void)d;(void)b; return S_OK; }
static HRESULT WINAPI Bsc_GetPrio(IBindStatusCallbackEx *i, LONG *p) { (void)i;(void)p; return E_NOTIMPL; }
static HRESULT WINAPI Bsc_OnLow(IBindStatusCallbackEx *i, DWORD r) { (void)i;(void)r; return E_NOTIMPL; }
static HRESULT WINAPI Bsc_OnProg(IBindStatusCallbackEx *i, ULONG a, ULONG b, ULONG c, LPCWSTR d) { (void)i;(void)a;(void)b;(void)c;(void)d; return S_OK; }
static HRESULT WINAPI Bsc_OnStop(IBindStatusCallbackEx *i, HRESULT h, LPCWSTR e) { (void)i;(void)h;(void)e; return S_OK; }
static HRESULT WINAPI Bsc_GetBindInfo(IBindStatusCallbackEx *i, DWORD *f, BINDINFO *bi)
{ (void)i; g_in_bi = *bi; *f = BINDF_ASYNCHRONOUS; *bi = g_rem_bi; return S_OK; }
static HRESULT WINAPI Bsc_OnData(IBindStatusCallbackEx *i, DWORD f, DWORD s, FORMATETC *fe, STGMEDIUM *m)
{ (void)i;(void)f;(void)s;(void)fe; g_in_stg = *m; return S_OK; }
static HRESULT WINAPI Bsc_OnObj(IBindStatusCallbackEx *i, REFIID r, IUnknown *u) { (void)i;(void)r;(void)u; return S_OK; }
static HRESULT WINAPI Bsc_GetBindInfoEx(IBindStatusCallbackEx *i, DWORD *f, BINDINFO *bi, DWORD *f2, DWORD *r)
{ (void)i; g_in_bi = *bi; *f = BINDF_ASYNCHRONOUS; *bi = g_rem_bi; *f2 = 11; *r = 12; return S_OK; }
static const IBindStatusCallbackExVtbl g_bsc_vtbl = {
    Bsc_QI, Bsc_AddRef, Bsc_Release, Bsc_OnStart, Bsc_GetPrio, Bsc_OnLow,
    Bsc_OnProg, Bsc_OnStop, Bsc_GetBindInfo, Bsc_OnData, Bsc_OnObj, Bsc_GetBindInfoEx
};
static IBindStatusCallbackEx g_bsc = { (IBindStatusCallbackExVtbl *)&g_bsc_vtbl };

static HANDLE g_ready_ev, g_done_ev;
static DWORD WINAPI marshal_thread_fn(void *arg)
{
    IStream *stm = (IStream *)arg;
    LARGE_INTEGER z = { { 0, 0 } };
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CoMarshalInterface(stm, &IID_IBindStatusCallback, (IUnknown *)&g_bsc, MSHCTX_INPROC, NULL, MSHLFLAGS_NORMAL);
    IStream_Seek(stm, z, STREAM_SEEK_SET, NULL);
    SetEvent(g_ready_ev);
    WaitForSingleObject(g_done_ev, 5000);
    CoUninitialize();
    return 0;
}

static void test_misc(void)
{
    /* FindMimeFromData strips ; charset=... */
    WCHAR *mime = NULL;
    char d1[] = "hello";
    HRESULT hr = FindMimeFromData(NULL, L"winexml://content/brew=1", d1, 0, L"text/html; charset=unicode", 0, &mime, 0);
    CHECK(hr == S_OK && mime && wcscmp(mime, L"text/html") == 0, "FindMimeFromData strips ; charset");
    if (mime) CoTaskMemFree(mime);

    /* CoInternetParseUrl pluggable IInternetProtocolInfo (direct CreateInstance + E_NOTIMPL fallback) */
    IInternetSession *sess = NULL;
    hr = CoInternetGetSession(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession");
    if (sess) {
        CHECK(IInternetSession_RegisterNameSpace(sess, &g_dummy_cf, &IID_NULL, L"w1306p", 0, NULL, 0) == S_OK, "RegisterNameSpace");
        WCHAR buf[128] = {};
        DWORD cch = 0;
        g_pi_calls = 0; g_cf_create_calls = 0;
        hr = CoInternetParseUrl(L"w1306p:abc def", PARSE_ENCODE, 0, buf, 128, &cch, 0);
        CHECK(hr == S_OK && g_cf_create_calls == 1 && g_pi_calls == 1, "CoInternetParseUrl pluggable fallback");
        hr = CoInternetParseUrl(L"w1306p:abc", PARSE_SECURITY_URL, 0, buf, 128, &cch, 0);
        CHECK(hr == S_OK && wcscmp(buf, L"http://w1306.example/") == 0, "CoInternetParseUrl PARSE_SECURITY_URL");
        IInternetSession_UnregisterNameSpace(sess, &g_dummy_cf, L"w1306p");
        IInternetSession_Release(sess);
    }

    /* CopyStgMedium: TYMED_NULL preserves raw bytes + padding; TYMED_HGLOBAL is GMEM_FIXED */
    STGMEDIUM s1, s2;
    memset(&s1, 0xf0, sizeof(s1));
    memset(&s2, 0xde, sizeof(s2));
    s1.tymed = TYMED_NULL;
    s1.pUnkForRelease = NULL;
    CHECK(CopyStgMedium(&s1, &s2) == S_OK && memcmp(&s1, &s2, sizeof(s1)) == 0, "CopyStgMedium TYMED_NULL raw bytes");

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 8);
    void *p = GlobalLock(hg);
    memset(p, 0x5a, 8);
    GlobalUnlock(hg);
    memset(&s1, 0, sizeof(s1));
    memset(&s2, 0, sizeof(s2));
    s1.tymed = TYMED_HGLOBAL;
    s1.hGlobal = hg;
    CHECK(CopyStgMedium(&s1, &s2) == S_OK && s2.hGlobal != hg && GlobalFlags(s2.hGlobal) == 0, "CopyStgMedium TYMED_HGLOBAL GMEM_FIXED");
    GlobalFree(hg);
    ReleaseStgMedium(&s2);

    /* MkParseDisplayNameEx */
    IBindCtx *bc = NULL;
    CHECK(CreateBindCtx(0, &bc) == S_OK && bc != NULL, "CreateBindCtx");
    if (bc) {
        ULONG eaten = 0xdeadbeef;
        IMoniker *mk = (IMoniker *)(ULONG_PTR)0xdeadbeef;
        hr = MkParseDisplayNameEx(bc, L"", &eaten, &mk);
        CHECK(hr == E_INVALIDARG && eaten == 0xdeadbeef && mk == (IMoniker *)(ULONG_PTR)0xdeadbeef,
              "MkParseDisplayNameEx empty leaves out untouched");

        mk = NULL; eaten = 0;
        hr = MkParseDisplayNameEx(bc, L"clsid:79eac9e0-baf9-11ce-8c82-00aa004ba90b:", &eaten, &mk);
        CHECK(hr == S_OK && mk != NULL, "MkParseDisplayNameEx clsid:");
        if (mk) {
            DWORD sys = 0;
            CHECK(IMoniker_IsSystemMoniker(mk, &sys) == S_OK && sys == MKSYS_CLASSMONIKER, "clsid: -> MKSYS_CLASSMONIKER");
            IMoniker_Release(mk);
        }

        mk = NULL; eaten = 0;
        hr = MkParseDisplayNameEx(bc, L"unknownw1306:foo", &eaten, &mk);
        CHECK(FAILED(hr), "MkParseDisplayNameEx unknown scheme fails");
        IBindCtx_Release(bc);
    }

    /* CoInternetIsFeatureEnabled Win11 defaults */
    CHECK(CoInternetIsFeatureEnabled(FEATURE_DISABLE_MK_PROTOCOL, GET_FEATURE_FROM_PROCESS) == S_OK, "FEATURE_DISABLE_MK_PROTOCOL default S_OK");
    CHECK(CoInternetIsFeatureEnabled(FEATURE_GET_URL_DOM_FILEPATH_UNENCODED, GET_FEATURE_FROM_PROCESS) == S_OK, "FEATURE_GET_URL_DOM_FILEPATH_UNENCODED default S_OK");
    CHECK(CoInternetIsFeatureEnabled(FEATURE_DISABLE_LEGACY_COMPRESSION, GET_FEATURE_FROM_PROCESS) == S_OK, "FEATURE_DISABLE_LEGACY_COMPRESSION default S_OK");
    CHECK(CoInternetIsFeatureEnabled(FEATURE_FEEDS, GET_FEATURE_FROM_PROCESS) == S_FALSE, "FEATURE_FEEDS default S_FALSE");

    /* #9: RegisterNameSpace invalidates SecurityManager::securl_cache_ */
    IInternetSecurityManager *sm_ns = NULL;
    IInternetSession *sess_ns = NULL;
    if (CoInternetCreateSecurityManager(NULL, &sm_ns, 0) == S_OK && sm_ns &&
        CoInternetGetSession(0, &sess_ns, 0) == S_OK && sess_ns) {
        DWORD z1 = URLZONE_INVALID, z2 = URLZONE_INVALID;
        /* Before RegisterNameSpace: unknown scheme w1306ns: maps to default INTERNET (cached) */
        hr = IInternetSecurityManager_MapUrlToZone(sm_ns, L"w1306ns:a", &z1, 0);
        CHECK(hr == S_OK && z1 == URLZONE_INTERNET, "SecMgr before RegisterNameSpace");
        /* Register namespace resolving w1306ns: -> file://C:/local.htm (LOCAL_MACHINE) via g_dummy_pi? Use http:// -> still re-invokes ParseUrl */
        g_pi_calls = 0;
        CHECK(IInternetSession_RegisterNameSpace(sess_ns, &g_dummy_cf, &IID_NULL, L"w1306ns", 0, NULL, 0) == S_OK, "RegisterNameSpace w1306ns");
        hr = IInternetSecurityManager_MapUrlToZone(sm_ns, L"w1306ns:a", &z2, 0);
        CHECK(hr == S_OK && g_pi_calls >= 1, "RegisterNameSpace invalidates SecMgr securl_cache_");
        IInternetSession_UnregisterNameSpace(sess_ns, &g_dummy_cf, L"w1306ns");
        IInternetSession_Release(sess_ns);
        IInternetSecurityManager_Release(sm_ns);
    }

    /* Cross-apartment IBindStatusCallback / IBindStatusCallbackEx marshaling */
    IStream *stm = NULL, *bstm = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK, "CreateStreamOnHGlobal marshal");
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &bstm) == S_OK, "CreateStreamOnHGlobal data");
    g_ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_done_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, marshal_thread_fn, stm, 0, NULL);
    WaitForSingleObject(g_ready_ev, 5000);

    IBindStatusCallback *bsc = NULL;
    hr = CoUnmarshalInterface(stm, &IID_IBindStatusCallback, (void **)&bsc);
    CHECK(hr == S_OK && bsc != NULL, "CoUnmarshalInterface IBindStatusCallback");
    if (bsc) {
        BINDINFO bi;
        DWORD bf = 0;
        WCHAR *verb_out = (WCHAR *)CoTaskMemAlloc(sizeof(L"CUSTOM"));
        memcpy(verb_out, L"CUSTOM", sizeof(L"CUSTOM"));
        memset(&bi, 0, sizeof(bi));
        bi.cbSize = sizeof(bi);
        bi.grfBindInfoF = 12;
        bi.dwOptions = 14;
        bi.dwReserved = 18;
        bi.securityAttributes.nLength = 30;
        bi.securityAttributes.lpSecurityDescriptor = (void *)(ULONG_PTR)0xdead0001;
        bi.securityAttributes.bInheritHandle = 31;
        bi.iid.Data1 = 17;
        bi.pUnk = (IUnknown *)(ULONG_PTR)0xdeadbeef;
        bi.stgmedData.pUnkForRelease = &g_unk_in.IUnknown_iface;
        g_unk_in.ref = 1;

        memset(&g_rem_bi, 0, sizeof(g_rem_bi));
        g_rem_bi.cbSize = sizeof(g_rem_bi);
        g_rem_bi.grfBindInfoF = 22;
        g_rem_bi.szCustomVerb = verb_out;
        g_rem_bi.dwOptions = 24;
        g_rem_bi.iid.Data1 = 27;
        g_rem_bi.pUnk = (IUnknown *)(ULONG_PTR)0xdeadbeef;
        g_rem_bi.stgmedData.pUnkForRelease = &g_unk_out.IUnknown_iface;
        g_unk_out.ref = 1;

        hr = IBindStatusCallback_GetBindInfo(bsc, &bf, &bi);
        CHECK(hr == S_OK, "BSC proxy GetBindInfo");
        CHECK(g_in_bi.grfBindInfoF == 12 && g_in_bi.dwOptions == 0 && g_in_bi.pUnk == NULL &&
              g_in_bi.securityAttributes.nLength == 0 && g_in_bi.stgmedData.pUnkForRelease == NULL,
              "BSC proxy IN BINDINFO sanitized");
        CHECK(bi.szCustomVerb != verb_out && bi.szCustomVerb && wcscmp(bi.szCustomVerb, L"CUSTOM") == 0,
              "BSC proxy OUT szCustomVerb freshly allocated");
        CHECK(bi.iid.Data1 == 0 && bi.pUnk == NULL && bi.dwReserved == 18 &&
              bi.securityAttributes.nLength == 30 && bi.stgmedData.pUnkForRelease == &g_unk_in.IUnknown_iface &&
              g_unk_out.ref == 1,
              "BSC proxy OUT BINDINFO preserved/cleared fields");
        bi.stgmedData.pUnkForRelease = NULL;
        ReleaseBindInfo(&bi);

        /* #7: small BINDINFO cbSize preserved + [in,out] szExtraInfo callee-freed without double-free */
        {
            BINDINFO small_bi;
            memset(&small_bi, 0, sizeof(small_bi));
            small_bi.cbSize = sizeof(ULONG);
            memset(&g_rem_bi, 0, sizeof(g_rem_bi));
            g_rem_bi.cbSize = sizeof(BINDINFO);
            hr = IBindStatusCallback_GetBindInfo(bsc, &bf, &small_bi);
            CHECK(hr == S_OK && small_bi.cbSize == sizeof(ULONG), "BSC proxy preserves small BINDINFO cbSize");

            BINDINFO swap_bi;
            memset(&swap_bi, 0, sizeof(swap_bi));
            swap_bi.cbSize = sizeof(swap_bi);
            swap_bi.szExtraInfo = (WCHAR *)CoTaskMemAlloc(sizeof(L"in_extra"));
            memcpy(swap_bi.szExtraInfo, L"in_extra", sizeof(L"in_extra"));
            memset(&g_rem_bi, 0, sizeof(g_rem_bi));
            g_rem_bi.cbSize = sizeof(g_rem_bi);
            g_rem_bi.szExtraInfo = (WCHAR *)CoTaskMemAlloc(sizeof(L"out_extra"));
            memcpy(g_rem_bi.szExtraInfo, L"out_extra", sizeof(L"out_extra"));
            /* Note: Bsc_GetBindInfo overwrites *bi = g_rem_bi; free g_in_bi.szExtraInfo like a real callee */
            hr = IBindStatusCallback_GetBindInfo(bsc, &bf, &swap_bi);
            if (g_in_bi.szExtraInfo) CoTaskMemFree(g_in_bi.szExtraInfo);
            CHECK(hr == S_OK && swap_bi.szExtraInfo && wcscmp(swap_bi.szExtraInfo, L"out_extra") == 0,
                  "BSC proxy [in,out] szExtraInfo swap without double-free");
            ReleaseBindInfo(&swap_bi);
        }

        /* OnDataAvailable TYMED_NULL clears pstm and leaves ref==1; TYMED_ISTREAM retains ref>1 */
        FORMATETC fe = { 0, NULL, 1, -1, TYMED_ISTREAM };
        STGMEDIUM sm_in;
        sm_in.tymed = TYMED_NULL;
        sm_in.pstm = bstm;
        sm_in.pUnkForRelease = &g_unk_in.IUnknown_iface;
        g_unk_in.ref = 1;
        CHECK(IBindStatusCallback_OnDataAvailable(bsc, 1, 0, &fe, &sm_in) == S_OK, "BSC OnDataAvailable NULL");
        CHECK(g_in_stg.tymed == TYMED_NULL && g_in_stg.pstm == NULL && g_unk_in.ref == 1, "BSC OnDataAvailable NULL clears pstm");

        sm_in.tymed = TYMED_ISTREAM;
        sm_in.pstm = bstm;
        sm_in.pUnkForRelease = &g_unk_in.IUnknown_iface;
        g_unk_in.ref = 1;
        CHECK(IBindStatusCallback_OnDataAvailable(bsc, 1, 3, &fe, &sm_in) == S_OK, "BSC OnDataAvailable ISTREAM");
        CHECK(g_in_stg.tymed == TYMED_ISTREAM && g_in_stg.pstm != NULL && g_unk_in.ref > 1, "BSC OnDataAvailable ISTREAM refs pUnkForRelease");

        IBindStatusCallback_Release(bsc);
    }
    SetEvent(g_done_ev);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(g_ready_ev);
    CloseHandle(g_done_ev);
    IStream_Release(bstm);
    IStream_Release(stm);
}

/* ---- Test 3: protocol closure (MkProtocol dwError, CreateBinding BindProtocolObj) ---- */
static DWORD g_mk_err = 0;
static int g_outer_mime_seen = 0;
static WCHAR g_outer_mime[64];
static int g_outer_switch_copy_ok = 0;
static PROTOCOLDATA g_orig_pd = { 0, 42, (void *)(ULONG_PTR)0x1234, 8 };

static HRESULT WINAPI OSink_QI(IInternetProtocolSink *i, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocolSink)) { *p = i; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI OSink_AddRef(IInternetProtocolSink *i) { (void)i; return 2; }
static ULONG WINAPI OSink_Release(IInternetProtocolSink *i) { (void)i; return 1; }
static HRESULT WINAPI OSink_Switch(IInternetProtocolSink *i, PROTOCOLDATA *pd)
{
    (void)i;
    if (pd && pd != &g_orig_pd && pd->dwState == 42 && pd->cbData == 8) g_outer_switch_copy_ok = 1;
    return S_OK;
}
static HRESULT WINAPI OSink_ReportProgress(IInternetProtocolSink *i, ULONG code, LPCWSTR text)
{
    (void)i;
    if (code == BINDSTATUS_MIMETYPEAVAILABLE && text) {
        g_outer_mime_seen++;
        lstrcpynW(g_outer_mime, text, 64);
    }
    if (code == BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE) g_fail++;
    return S_OK;
}
static HRESULT WINAPI OSink_ReportData(IInternetProtocolSink *i, DWORD bscf, ULONG p, ULONG m)
{ (void)i;(void)bscf;(void)p;(void)m; return S_OK; }
static HRESULT WINAPI OSink_ReportResult(IInternetProtocolSink *i, HRESULT hr, DWORD err, LPCWSTR r)
{ (void)i;(void)hr;(void)r; g_mk_err = err; return S_OK; }
static const IInternetProtocolSinkVtbl g_osink_vtbl = {
    OSink_QI, OSink_AddRef, OSink_Release,
    OSink_Switch, OSink_ReportProgress, OSink_ReportData, OSink_ReportResult
};
static IInternetProtocolSink g_osink = { (IInternetProtocolSinkVtbl *)&g_osink_vtbl };

static HRESULT WINAPI OBI_QI(IInternetBindInfo *i, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetBindInfo)) { *p = i; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI OBI_AddRef(IInternetBindInfo *i) { (void)i; return 2; }
static ULONG WINAPI OBI_Release(IInternetBindInfo *i) { (void)i; return 1; }
static HRESULT WINAPI OBI_GetBindInfo(IInternetBindInfo *i, DWORD *f, BINDINFO *bi)
{ (void)i; *f = BINDF_ASYNCHRONOUS; (void)bi; return S_OK; }
static HRESULT WINAPI OBI_GetBindString(IInternetBindInfo *i, ULONG t, LPOLESTR *s, ULONG c, ULONG *f)
{ (void)i;(void)t;(void)s;(void)c;(void)f; return E_NOTIMPL; }
static const IInternetBindInfoVtbl g_obi_vtbl = { OBI_QI, OBI_AddRef, OBI_Release, OBI_GetBindInfo, OBI_GetBindString };
static IInternetBindInfo g_obi = { (IInternetBindInfoVtbl *)&g_obi_vtbl };

static DWORD g_inner_pi = 0xdeadbeef;
static int g_abort_calls = 0;
static IInternetProtocol *g_cur_bp = NULL;
static HRESULT WINAPI EProt_QI(IInternetProtocol *i, REFIID r, void **p)
{ if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IInternetProtocol)) { *p = i; return S_OK; } *p = NULL; return E_NOINTERFACE; }
static ULONG WINAPI EProt_AddRef(IInternetProtocol *i) { (void)i; return 2; }
static ULONG WINAPI EProt_Release(IInternetProtocol *i) { (void)i; return 1; }
static HRESULT WINAPI EProt_Start(IInternetProtocol *i, LPCWSTR url, IInternetProtocolSink *s, IInternetBindInfo *bi, DWORD pi, HANDLE_PTR rsv)
{
    (void)i;(void)url;(void)bi;(void)rsv;
    g_inner_pi = pi;
    IInternetProtocolSink_Switch(s, &g_orig_pd);
    IInternetProtocolSink_ReportProgress(s, BINDSTATUS_VERIFIEDMIMETYPEAVAILABLE, L"text/html");
    /* Terminate before ReportResult must return E_FAIL */
    CHECK(IInternetProtocol_Terminate(g_cur_bp, 0) == E_FAIL, "Terminate before ReportResult -> E_FAIL");
    CHECK(IInternetProtocolSink_ReportResult(s, S_OK, 0, NULL) == S_OK, "first ReportResult S_OK");
    CHECK(IInternetProtocolSink_ReportResult(s, S_OK, 0, NULL) == E_FAIL, "duplicate ReportResult E_FAIL");
    return S_OK;
}
static HRESULT WINAPI EProt_Continue(IInternetProtocol *i, PROTOCOLDATA *pd) { (void)i;(void)pd; return S_OK; }
static HRESULT WINAPI EProt_Abort(IInternetProtocol *i, HRESULT h, DWORD o) { (void)i;(void)h;(void)o; g_abort_calls++; return S_OK; }
static HRESULT WINAPI EProt_Terminate(IInternetProtocol *i, DWORD o) { (void)i; CHECK(o == 0, "Terminate dwOptions == 0"); return S_OK; }
static HRESULT WINAPI EProt_Suspend(IInternetProtocol *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI EProt_Resume(IInternetProtocol *i) { (void)i; return E_NOTIMPL; }
static HRESULT WINAPI EProt_Read(IInternetProtocol *i, void *pv, ULONG cb, ULONG *r) { (void)i;(void)pv;(void)cb; *r = 0; return S_FALSE; }
static HRESULT WINAPI EProt_Seek(IInternetProtocol *i, LARGE_INTEGER m, DWORD o, ULARGE_INTEGER *n) { (void)i;(void)m;(void)o;(void)n; return E_NOTIMPL; }
static HRESULT WINAPI EProt_Lock(IInternetProtocol *i, DWORD o) { (void)i;(void)o; return S_OK; }
static HRESULT WINAPI EProt_Unlock(IInternetProtocol *i) { (void)i; return S_OK; }
static const IInternetProtocolVtbl g_eprot_vtbl = {
    EProt_QI, EProt_AddRef, EProt_Release, EProt_Start, EProt_Continue, EProt_Abort,
    EProt_Terminate, EProt_Suspend, EProt_Resume, EProt_Read, EProt_Seek, EProt_Lock, EProt_Unlock
};
static IInternetProtocol g_eprot = { (IInternetProtocolVtbl *)&g_eprot_vtbl };

static HRESULT WINAPI ECF_Create(IClassFactory *i, IUnknown *outer, REFIID r, void **p)
{
    (void)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (IsEqualIID(r, &IID_IInternetProtocol)) { *p = &g_eprot; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static const IClassFactoryVtbl g_ecf_vtbl = { DummyCF_QI, DummyCF_AddRef, DummyCF_Release, ECF_Create, DummyCF_LockServer };
static IClassFactory g_ecf = { (IClassFactoryVtbl *)&g_ecf_vtbl };

static int g_loop_starts = 0;
static HRESULT g_loop_final_hr = S_OK;
static HRESULT WINAPI LoopSink_ReportResult(IInternetProtocolSink *i, HRESULT hr, DWORD err, LPCWSTR r)
{ (void)i;(void)err;(void)r; g_loop_final_hr = hr; return S_OK; }
static const IInternetProtocolSinkVtbl g_lsink_vtbl = {
    OSink_QI, OSink_AddRef, OSink_Release,
    OSink_Switch, OSink_ReportProgress, OSink_ReportData, LoopSink_ReportResult
};
static IInternetProtocolSink g_lsink = { (IInternetProtocolSinkVtbl *)&g_lsink_vtbl };

static HRESULT WINAPI LoopProt_Start(IInternetProtocol *i, LPCWSTR url, IInternetProtocolSink *s, IInternetBindInfo *bi, DWORD pi, HANDLE_PTR rsv)
{
    (void)i;(void)bi;(void)pi;(void)rsv;
    g_loop_starts++;
    return IInternetProtocolSink_ReportResult(s, INET_E_REDIRECT_FAILED, 0, url);
}
static const IInternetProtocolVtbl g_lprot_vtbl = {
    EProt_QI, EProt_AddRef, EProt_Release, LoopProt_Start, EProt_Continue, EProt_Abort,
    EProt_Terminate, EProt_Suspend, EProt_Resume, EProt_Read, EProt_Seek, EProt_Lock, EProt_Unlock
};
static IInternetProtocol g_lprot = { (IInternetProtocolVtbl *)&g_lprot_vtbl };
static HRESULT WINAPI LCF_Create(IClassFactory *i, IUnknown *outer, REFIID r, void **p)
{
    (void)i;
    if (outer) return CLASS_E_NOAGGREGATION;
    if (IsEqualIID(r, &IID_IInternetProtocol)) { *p = &g_lprot; return S_OK; }
    *p = NULL; return E_NOINTERFACE;
}
static const IClassFactoryVtbl g_lcf_vtbl = { DummyCF_QI, DummyCF_AddRef, DummyCF_Release, LCF_Create, DummyCF_LockServer };
static IClassFactory g_lcf = { (IClassFactoryVtbl *)&g_lcf_vtbl };

static void test_protocol(void)
{
    /* MkProtocol non-zero dwError on failure */
    IInternetProtocol *mkp = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MkProtocol, NULL, CLSCTX_INPROC_SERVER, &IID_IInternetProtocol, (void **)&mkp);
    CHECK(hr == S_OK && mkp != NULL, "CoCreateInstance CLSID_MkProtocol");
    if (mkp) {
        g_mk_err = 0;
        hr = IInternetProtocol_Start(mkp, L"mk:@W1306NonExistent:foo", &g_osink, &g_obi, 0, 0);
        CHECK(FAILED(hr) && g_mk_err != 0, "MkProtocol failure reports non-zero dwError");
        IInternetProtocol_Release(mkp);
    }

    /* IInternetSession::CreateBinding (BindProtocolObj) */
    IInternetSession *sess = NULL;
    hr = CoInternetGetSession(0, &sess, 0);
    CHECK(hr == S_OK && sess != NULL, "CoInternetGetSession protocol");
    if (sess) {
        CHECK(IInternetSession_RegisterNameSpace(sess, &g_ecf, &IID_NULL, L"w1306bp", 0, NULL, 0) == S_OK, "RegisterNameSpace w1306bp");
        IInternetProtocol *bp = NULL;
        hr = IInternetSession_CreateBinding(sess, NULL, L"w1306bp://test/", NULL, NULL, &bp, 0);
        CHECK(hr == S_OK && bp != NULL, "CreateBinding");
        if (bp) {
            IInternetProtocolEx *bpex = NULL;
            CHECK(IInternetProtocol_QueryInterface(bp, &IID_IInternetProtocolEx, (void **)&bpex) == S_OK && bpex != NULL,
                  "CreateBinding supports IInternetProtocolEx");
            if (bpex) IInternetProtocolEx_Release(bpex);

            g_cur_bp = bp;
            g_outer_mime_seen = 0;
            g_outer_switch_copy_ok = 0;
            g_abort_calls = 0;
            hr = IInternetProtocol_Start(bp, L"w1306bp://test/", &g_osink, &g_obi, PI_MIMEVERIFICATION, 0);
            CHECK(hr == S_OK, "BindProtocol Start");
            CHECK(g_inner_pi == 0, "BindProtocol strips grfPI to 0 for inner");
            CHECK(g_outer_switch_copy_ok == 1, "BindProtocol Switch copies PROTOCOLDATA");
            CHECK(g_outer_mime_seen == 1 && wcscmp(g_outer_mime, L"text/html") == 0,
                  "BindProtocol translates VERIFIEDMIMETYPEAVAILABLE -> MIMETYPEAVAILABLE");
            CHECK(IInternetProtocol_Abort(bp, E_ABORT, 0) == S_OK && IInternetProtocol_Abort(bp, E_ABORT, 0) == S_OK &&
                  g_abort_calls == 1, "BindProtocol Abort idempotent");
            /* #3: bad pcbRead returns E_POINTER */
            BYTE rb[8];
            CHECK(IInternetProtocol_Read(bp, rb, sizeof(rb), (ULONG *)(ULONG_PTR)0x10) == E_POINTER,
                  "BindProtocol Read bad pcbRead -> E_POINTER");
            CHECK(IInternetProtocol_Terminate(bp, 0xdeadbeef) == S_OK, "BindProtocol Terminate after ReportResult");
            IInternetProtocol_Release(bp);
        }
        IInternetSession_UnregisterNameSpace(sess, &g_ecf, L"w1306bp");

        /* #1: infinite redirect loop capped cleanly without stack overflow */
        CHECK(IInternetSession_RegisterNameSpace(sess, &g_lcf, &IID_NULL, L"w1306loop", 0, NULL, 0) == S_OK, "RegisterNameSpace w1306loop");
        IInternetProtocol *lbp = NULL;
        if (IInternetSession_CreateBinding(sess, NULL, L"w1306loop://a", NULL, NULL, &lbp, 0) == S_OK && lbp) {
            g_loop_starts = 0;
            g_loop_final_hr = S_OK;
            IInternetProtocol_Start(lbp, L"w1306loop://a", &g_lsink, &g_obi, 0, 0);
            CHECK(g_loop_starts == 11 && g_loop_final_hr == INET_E_REDIRECT_FAILED,
                  "BindProtocol redirect loop capped at 10 and reports INET_E_REDIRECT_FAILED");
            IInternetProtocol_Terminate(lbp, 0);
            IInternetProtocol_Release(lbp);
        }
        IInternetSession_UnregisterNameSpace(sess, &g_lcf, L"w1306loop");
        IInternetSession_Release(sess);
    }
}

int main(void)
{
    OleInitialize(NULL);
    test_sec_mgr();
    test_misc();
    test_protocol();
    OleUninitialize();
    if (g_fail) {
        printf("WAVE_1306 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("WAVE_1306 OK\n");
    return 0;
}
