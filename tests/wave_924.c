/*
 * Wave 924: Combined Win11 10.0.26100 conformance regression tests for
 * wldap32, oledb32, wmvcore, explorerframe (NamespaceTreeControl), and credui.
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <ole2.h>
#include <winldap.h>
#include <stdio.h>
#include <string.h>

static int g_pass, g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- 1. wldap32 ---- */
static void test_wldap32(void)
{
    LDAP *ld = ldap_initA(NULL, 389);
    CHECK(ld != NULL, "ldap_initA(NULL, 389) failed");
    if (!ld) return;

    ULONG ver = 0;
    ULONG rc = ldap_get_optionW(ld, LDAP_OPT_PROTOCOL_VERSION, &ver);
    CHECK(rc == LDAP_SUCCESS && ver == LDAP_VERSION2, "default protocol version got rc=%#lx ver=%lu", rc, ver);

    char *host = (char *)"sentinel";
    rc = ldap_get_option(ld, LDAP_OPT_HOST_NAME, &host);
    CHECK(rc == LDAP_SUCCESS && host == NULL, "initial NULL host got rc=%#lx host=%p", rc, host);

    char *want = (char *)"example.test";
    rc = ldap_set_option(ld, LDAP_OPT_HOST_NAME, &want);
    CHECK(rc == LDAP_SUCCESS, "set LDAP_OPT_HOST_NAME got %#lx", rc);
    host = NULL;
    rc = ldap_get_option(ld, LDAP_OPT_HOST_NAME, &host);
    CHECK(rc == LDAP_SUCCESS && host && strcmp(host, "example.test") == 0, "get LDAP_OPT_HOST_NAME got rc=%#lx host=%s", rc, host ? host : "(null)");

    ULONG bad_ar = 2;
    rc = ldap_set_option(ld, LDAP_OPT_AUTO_RECONNECT, &bad_ar);
    CHECK(rc == LDAP_PARAM_ERROR, "auto_reconnect=2 expected LDAP_PARAM_ERROR got %#lx", rc);

    ULONG good_ar = 1, got_ar = 99;
    rc = ldap_set_option(ld, LDAP_OPT_AUTO_RECONNECT, &good_ar);
    CHECK(rc == LDAP_SUCCESS, "auto_reconnect=1 got %#lx", rc);
    rc = ldap_get_option(ld, LDAP_OPT_AUTO_RECONNECT, &got_ar);
    CHECK(rc == LDAP_SUCCESS && got_ar == 1, "get auto_reconnect got rc=%#lx v=%lu", rc, got_ar);

    /* Async _ext APIs reject NULL MessageNumber with LDAP_PARAM_ERROR */
    char *vals[] = { (char *)"", NULL };
    LDAPModA mod = { 0, (char *)"cn", { vals } };
    LDAPModA *mods[] = { &mod, NULL };
    struct berval bv = { 0, NULL };
    ULONG msgid = 0;

    CHECK(ldap_add_extA(ld, (char *)"", mods, NULL, NULL, NULL) == LDAP_PARAM_ERROR, "ldap_add_extA NULL id");
    CHECK(ldap_modify_extA(ld, (char *)"", mods, NULL, NULL, NULL) == LDAP_PARAM_ERROR, "ldap_modify_extA NULL id");
    CHECK(ldap_delete_extA(ld, (char *)"", NULL, NULL, NULL) == LDAP_PARAM_ERROR, "ldap_delete_extA NULL id");
    CHECK(ldap_compare_extA(ld, (char *)"", (char *)"cn", (char *)"", &bv, NULL, NULL, NULL) == LDAP_PARAM_ERROR, "ldap_compare_extA NULL id");
    CHECK(ldap_compare_extA(ld, (char *)"", NULL, (char *)"", &bv, NULL, NULL, &msgid) == LDAP_NO_MEMORY, "ldap_compare_extA NULL attr");

    ldap_unbind(ld);
}

/* ---- 2. oledb32 ---- */
static const GUID CLSID_EXTENDEDERRORINFO_ = { 0xc8b522cf, 0x5cf3, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID IID_IErrorRecords_       = { 0x0c733a67, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };
static const GUID CLSID_MSDAINITIALIZE_    = { 0x2206cdb0, 0x19c1, 0x11d1, { 0x89, 0xe0, 0x00, 0xc0, 0x4f, 0xd7, 0xa8, 0x29 } };
static const GUID IID_IDataInitialize_     = { 0x2206ccb1, 0x19c1, 0x11d1, { 0x89, 0xe0, 0x00, 0xc0, 0x4f, 0xd7, 0xa8, 0x29 } };
static const GUID IID_IDBInitialize_       = { 0x0c733a8b, 0x2a1c, 0x11ce, { 0xad, 0xe5, 0x00, 0xaa, 0x00, 0x44, 0x77, 0x3d } };

typedef struct { HRESULT hrError; DWORD dwMinor; CLSID clsid; IID iid; DISPID dispid; } OLEDB_ERRORINFO_;
typedef struct IErrorRecords_ IErrorRecords_;
typedef struct IErrorRecordsVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IErrorRecords_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IErrorRecords_ *);
    ULONG   (WINAPI *Release)(IErrorRecords_ *);
    HRESULT (WINAPI *AddErrorRecord)(IErrorRecords_ *, OLEDB_ERRORINFO_ *, DWORD, DISPPARAMS *, IUnknown *, DWORD);
    HRESULT (WINAPI *GetBasicErrorInfo)(IErrorRecords_ *, ULONG, OLEDB_ERRORINFO_ *);
    HRESULT (WINAPI *GetCustomErrorObject)(IErrorRecords_ *, ULONG, REFIID, IUnknown **);
    HRESULT (WINAPI *GetErrorInfo)(IErrorRecords_ *, ULONG, LCID, IErrorInfo **);
    HRESULT (WINAPI *GetErrorParameters)(IErrorRecords_ *, ULONG, DISPPARAMS *);
    HRESULT (WINAPI *GetRecordCount)(IErrorRecords_ *, ULONG *);
} IErrorRecordsVtbl_;
struct IErrorRecords_ { const IErrorRecordsVtbl_ *lpVtbl; };

typedef struct IDataInitialize_ IDataInitialize_;
typedef struct IDataInitializeVtbl_ {
    HRESULT (WINAPI *QueryInterface)(IDataInitialize_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDataInitialize_ *);
    ULONG   (WINAPI *Release)(IDataInitialize_ *);
    HRESULT (WINAPI *GetDataSource)(IDataInitialize_ *, IUnknown *, DWORD, LPCWSTR, REFIID, IUnknown **);
    HRESULT (WINAPI *GetInitializationString)(IDataInitialize_ *, IUnknown *, BYTE, LPWSTR *);
} IDataInitializeVtbl_;
struct IDataInitialize_ { const IDataInitializeVtbl_ *lpVtbl; };

static void test_oledb32(void)
{
    IErrorRecords_ *er = NULL;
    IErrorInfo *ei = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_EXTENDEDERRORINFO_, NULL, CLSCTX_INPROC_SERVER, &IID_IErrorRecords_, (void **)&er);
    CHECK(hr == S_OK && er, "CoCreateInstance EXTENDEDERRORINFO hr=%#lx", hr);
    if (er) {
        hr = er->lpVtbl->QueryInterface(er, &IID_IErrorInfo, (void **)&ei);
        CHECK(hr == S_OK && ei, "QI IErrorInfo hr=%#lx", hr);
        if (ei) {
            CHECK(IErrorInfo_GetGUID(ei, NULL) == E_INVALIDARG, "GetGUID(NULL)");
            CHECK(IErrorInfo_GetSource(ei, NULL) == E_INVALIDARG, "GetSource(NULL)");
            CHECK(IErrorInfo_GetDescription(ei, NULL) == E_INVALIDARG, "GetDescription(NULL)");
            CHECK(IErrorInfo_GetHelpFile(ei, NULL) == E_INVALIDARG, "GetHelpFile(NULL)");
            CHECK(IErrorInfo_GetHelpContext(ei, NULL) == E_INVALIDARG, "GetHelpContext(NULL)");

            BSTR s = (BSTR)1;
            CHECK(IErrorInfo_GetSource(ei, &s) == E_FAIL && s == NULL, "empty GetSource");
            s = (BSTR)1;
            CHECK(IErrorInfo_GetDescription(ei, &s) == E_FAIL && s == NULL, "empty GetDescription");
            s = (BSTR)1;
            CHECK(IErrorInfo_GetHelpFile(ei, &s) == E_FAIL && s == NULL, "empty GetHelpFile");
            DWORD ctx = 1;
            CHECK(IErrorInfo_GetHelpContext(ei, &ctx) == E_FAIL && ctx == 0, "empty GetHelpContext");

            OLEDB_ERRORINFO_ info = { 0 };
            CHECK(er->lpVtbl->GetBasicErrorInfo(er, 0, &info) == (HRESULT)0x80040E42, "DB_E_BADRECORDNUM");
            info.dwMinor = 7;
            info.iid = IID_IUnknown;
            CHECK(er->lpVtbl->AddErrorRecord(er, &info, 0x10002, NULL, NULL, 0) == S_OK, "AddErrorRecord");
            s = NULL;
            CHECK(IErrorInfo_GetDescription(ei, &s) == S_OK && s != NULL, "non-empty GetDescription");
            if (s) SysFreeString(s);
            s = (BSTR)1;
            CHECK(IErrorInfo_GetSource(ei, &s) == E_FAIL && s == NULL, "non-empty GetSource");
            IErrorInfo_Release(ei);
        }
        er->lpVtbl->Release(er);
    }

    IDataInitialize_ *di = NULL;
    hr = CoCreateInstance(&CLSID_MSDAINITIALIZE_, NULL, CLSCTX_INPROC_SERVER, &IID_IDataInitialize_, (void **)&di);
    CHECK(hr == S_OK && di, "CoCreateInstance MSDAINITIALIZE hr=%#lx", hr);
    if (di) {
        IUnknown *ds = NULL;
        LPWSTR init = NULL;
        hr = di->lpVtbl->GetDataSource(di, NULL, CLSCTX_INPROC_SERVER, L"Data Source=dummy;", &IID_IDBInitialize_, &ds);
        CHECK(hr == S_OK && ds, "GetDataSource default hr=%#lx", hr);
        if (ds) {
            hr = di->lpVtbl->GetInitializationString(di, ds, 0, &init);
            CHECK(hr == S_OK && init && wcscmp(init, L"Provider=MSDASQL.1;Data Source=dummy") == 0, "initstring=%ls", init ? init : L"(null)");
            if (init) CoTaskMemFree(init);
            IUnknown_Release(ds);
        }

        ds = NULL;
        hr = di->lpVtbl->GetDataSource(di, NULL, CLSCTX_INPROC_SERVER, L"Provider=MSDASQL.1;Data Source=dummy;Mode=invalid", &IID_IDBInitialize_, &ds);
        CHECK(FAILED(hr) && ds == NULL, "invalid Mode should fail hr=%#lx", hr);

        ds = NULL;
        hr = di->lpVtbl->GetDataSource(di, NULL, CLSCTX_INPROC_SERVER, L"Provider=MSDASQL.1;Data Source=dummy;Mode=ReadWRITE|Share Deny None", &IID_IDBInitialize_, &ds);
        CHECK(hr == S_OK && ds, "valid Mode should succeed hr=%#lx", hr);
        if (ds) IUnknown_Release(ds);

        ds = NULL;
        init = NULL;
        const WCHAR *quoted = L"Provider=MSDASQL.1;Data Source=dummy;Extended Properties=\"A=1;B=2;\"";
        hr = di->lpVtbl->GetDataSource(di, NULL, CLSCTX_INPROC_SERVER, quoted, &IID_IDBInitialize_, &ds);
        CHECK(hr == S_OK && ds, "quoted initstring hr=%#lx", hr);
        if (ds) {
            hr = di->lpVtbl->GetInitializationString(di, ds, 0, &init);
            CHECK(hr == S_OK && init && wcscmp(init, quoted) == 0, "quoted roundtrip=%ls", init ? init : L"(null)");
            if (init) CoTaskMemFree(init);
            IUnknown_Release(ds);
        }
        di->lpVtbl->Release(di);
    }
}

/* ---- 3. wmvcore ---- */
static void test_wmvcore_ifaces(void)
{
    HMODULE hm = LoadLibraryA("wmvcore.dll");
    CHECK(hm != NULL, "LoadLibraryA(wmvcore.dll)");
    if (!hm) return;
    typedef HRESULT (WINAPI *pfn_create)(IUnknown *, DWORD, IUnknown **);
    pfn_create fn_r = (pfn_create)GetProcAddress(hm, "WMCreateReader");
    pfn_create fn_s = (pfn_create)GetProcAddress(hm, "WMCreateSyncReader");
    CHECK(fn_r && fn_s, "WMCreateReader / WMCreateSyncReader exports");
    if (!fn_r || !fn_s) return;

    static const GUID kRefClock = { 0x56a86897, 0x0ad4, 0x11ce, { 0xb0, 0x3a, 0x00, 0x20, 0xaf, 0x0b, 0xa7, 0x70 } };
    static const GUID kLangList = { 0xdf683f00, 0x2d49, 0x4d8e, { 0x92, 0xb7, 0xfb, 0x19, 0xf6, 0xa0, 0xdc, 0x57 } };
    static const GUID kPkt2     = { 0x8bfc2b9e, 0xb646, 0x4233, { 0xa8, 0x77, 0x1c, 0x6a, 0x07, 0x96, 0x69, 0xdc } };
    static const GUID kAdv6     = { 0x18a2e7f8, 0x428f, 0x4acd, { 0x8a, 0x00, 0xe6, 0x46, 0x39, 0xbc, 0x93, 0xde } };
    static const GUID kNetCfg2  = { 0xd979a853, 0x042b, 0x4050, { 0x83, 0x87, 0xc9, 0x39, 0xdb, 0x22, 0x01, 0x3f } };
    static const GUID kTimecode = { 0xf369e2f0, 0xe081, 0x4fe6, { 0x84, 0x50, 0xb8, 0x10, 0xb2, 0xf4, 0x10, 0xd1 } };
    static const GUID kBurn     = { 0xf28c0300, 0x9baa, 0x4477, { 0xa8, 0x46, 0x17, 0x44, 0xd9, 0xcb, 0xf5, 0x33 } };

    IUnknown *r = NULL, *q = NULL;
    CHECK(fn_r(NULL, 0, &r) == S_OK && r, "WMCreateReader");
    if (r) {
        const GUID *want[] = { &kRefClock, &kLangList, &kPkt2, &kAdv6, &kNetCfg2, &kTimecode, &kBurn };
        for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
            q = NULL;
            CHECK(IUnknown_QueryInterface(r, want[i], (void **)&q) == S_OK && q, "WMReader QI[%zu]", i);
            if (q) IUnknown_Release(q);
        }
        IUnknown_Release(r);
    }

    r = NULL;
    CHECK(fn_s(NULL, 0, &r) == S_OK && r, "WMCreateSyncReader");
    if (r) {
        q = NULL;
        CHECK(IUnknown_QueryInterface(r, &kRefClock, (void **)&q) == E_NOINTERFACE, "SyncReader rejects IReferenceClock");
        CHECK(IUnknown_QueryInterface(r, &kAdv6, (void **)&q) == E_NOINTERFACE, "SyncReader rejects IWMReaderAdvanced6");
        CHECK(IUnknown_QueryInterface(r, &kLangList, (void **)&q) == S_OK && q, "SyncReader QI IWMLanguageList");
        if (q) IUnknown_Release(q);
        q = NULL;
        CHECK(IUnknown_QueryInterface(r, &kPkt2, (void **)&q) == S_OK && q, "SyncReader QI IWMPacketSize2");
        if (q) IUnknown_Release(q);
        IUnknown_Release(r);
    }
}

/* ---- 4. explorerframe (NamespaceTreeControl) ---- */
static const GUID CLSID_NamespaceTreeControl_ = { 0xae054212, 0x3535, 0x4430, { 0x83, 0xed, 0xd5, 0x01, 0xaa, 0x66, 0x80, 0xe6 } };
static const GUID IID_INameSpaceTreeControl_  = { 0x028212a3, 0xb627, 0x47e9, { 0x88, 0x56, 0xc1, 0x42, 0x65, 0x55, 0x4e, 0x4f } };
static const GUID IID_IShellItem_             = { 0x43826d1e, 0xe718, 0x42ee, { 0xbc, 0x55, 0xa1, 0xe2, 0x61, 0xc3, 0x7b, 0xfe } };

typedef struct INameSpaceTreeControl_ INameSpaceTreeControl_;
typedef struct INameSpaceTreeControlVtbl_ {
    HRESULT (WINAPI *QueryInterface)(INameSpaceTreeControl_ *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(INameSpaceTreeControl_ *);
    ULONG   (WINAPI *Release)(INameSpaceTreeControl_ *);
    HRESULT (WINAPI *Initialize)(INameSpaceTreeControl_ *, HWND, RECT *, DWORD);
    HRESULT (WINAPI *TreeAdvise)(INameSpaceTreeControl_ *, IUnknown *, DWORD *);
    HRESULT (WINAPI *TreeUnadvise)(INameSpaceTreeControl_ *, DWORD);
    HRESULT (WINAPI *AppendRoot)(INameSpaceTreeControl_ *, IUnknown *, DWORD, DWORD, IUnknown *);
    HRESULT (WINAPI *InsertRoot)(INameSpaceTreeControl_ *, int, IUnknown *, DWORD, DWORD, IUnknown *);
    HRESULT (WINAPI *RemoveRoot)(INameSpaceTreeControl_ *, IUnknown *);
    HRESULT (WINAPI *RemoveAllRoots)(INameSpaceTreeControl_ *);
    HRESULT (WINAPI *GetRootItems)(INameSpaceTreeControl_ *, IUnknown **);
    HRESULT (WINAPI *SetItemState)(INameSpaceTreeControl_ *, IUnknown *, DWORD, DWORD);
    HRESULT (WINAPI *GetItemState)(INameSpaceTreeControl_ *, IUnknown *, DWORD, DWORD *);
    HRESULT (WINAPI *GetSelectedItems)(INameSpaceTreeControl_ *, IUnknown **);
    HRESULT (WINAPI *GetItemCustomState)(INameSpaceTreeControl_ *, IUnknown *, int *);
    HRESULT (WINAPI *SetItemCustomState)(INameSpaceTreeControl_ *, IUnknown *, int);
} INameSpaceTreeControlVtbl_;
struct INameSpaceTreeControl_ { const INameSpaceTreeControlVtbl_ *lpVtbl; };

static void test_explorerframe_nstc(void)
{
    INameSpaceTreeControl_ *nstc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_NamespaceTreeControl_, NULL, CLSCTX_INPROC_SERVER, &IID_INameSpaceTreeControl_, (void **)&nstc);
    CHECK(hr == S_OK && nstc, "CoCreateInstance NamespaceTreeControl hr=%#lx", hr);
    if (!nstc) return;

    CHECK(nstc->lpVtbl->RemoveAllRoots(nstc) == E_INVALIDARG, "uninit RemoveAllRoots");
    CHECK(nstc->lpVtbl->RemoveRoot(nstc, NULL) == E_NOINTERFACE, "RemoveRoot(NULL)");

    HWND parent = CreateWindowExW(0, L"STATIC", L"w924", WS_OVERLAPPEDWINDOW, 0, 0, 220, 220, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "CreateWindowExW parent");
    RECT rc = { 0, 0, 200, 200 };
    hr = nstc->lpVtbl->Initialize(nstc, parent, &rc, 0);
    CHECK(hr == S_OK, "NSTC Initialize hr=%#lx", hr);

    IOleWindow *ow = NULL;
    HWND host = NULL, tv = NULL;
    CHECK(nstc->lpVtbl->QueryInterface(nstc, &IID_IOleWindow, (void **)&ow) == S_OK && ow, "NSTC QI IOleWindow");
    if (ow) {
        CHECK(IOleWindow_GetWindow(ow, &host) == S_OK && host, "GetWindow");
        tv = FindWindowExW(host, NULL, L"SysTreeView32", NULL);
        CHECK(tv != NULL, "SysTreeView32 child exists");
        if (tv) {
            LRESULT ex = SendMessageW(tv, TVM_GETEXTENDEDSTYLE, 0, 0);
            CHECK(ex == 0x0415, "TVM_GETEXTENDEDSTYLE expected 0x0415 got %#Ix", (size_t)ex);
        }
        IOleWindow_Release(ow);
    }

    /* Host window holds a COM reference until destroyed */
    nstc->lpVtbl->AddRef(nstc);
    ULONG rc_live = nstc->lpVtbl->Release(nstc);
    CHECK(rc_live > 1, "refcount while host alive expected >1 got %lu", rc_live);

    /* Custom state masks to 4 bits */
    HMODULE sh = LoadLibraryA("shell32.dll");
    typedef HRESULT (WINAPI *pfn_scipn)(LPCWSTR, void *, REFIID, void **);
    pfn_scipn scipn = sh ? (pfn_scipn)GetProcAddress(sh, "SHCreateItemFromParsingName") : NULL;
    if (scipn) {
        IUnknown *psi = NULL;
        if (scipn(L"C:\\", NULL, &IID_IShellItem_, (void **)&psi) == S_OK && psi) {
            CHECK(nstc->lpVtbl->AppendRoot(nstc, psi, 0, 0, NULL) == S_OK, "AppendRoot");
            CHECK(nstc->lpVtbl->SetItemCustomState(nstc, psi, 0xFFF) == S_OK, "SetItemCustomState");
            int cs = -1;
            CHECK(nstc->lpVtbl->GetItemCustomState(nstc, psi, &cs) == S_OK && cs == 0xF, "GetItemCustomState got %d", cs);
            CHECK(nstc->lpVtbl->SetItemState(nstc, psi, 0x2, 0x2) == S_OK, "SetItemState expand");
            CHECK(nstc->lpVtbl->SetItemState(nstc, psi, 0x2, 0x0) == S_OK, "SetItemState collapse");
            DWORD st = 0xFF;
            CHECK(nstc->lpVtbl->GetItemState(nstc, psi, 0xFFFF, &st) == S_OK && !(st & 0x2), "collapsed state got %#lx", st);
            CHECK(nstc->lpVtbl->RemoveAllRoots(nstc) == S_OK, "RemoveAllRoots");
            CHECK(nstc->lpVtbl->RemoveAllRoots(nstc) == E_INVALIDARG, "RemoveAllRoots when empty");
            IUnknown_Release(psi);
        }
    }

    if (host) DestroyWindow(host);
    ULONG rc_end = nstc->lpVtbl->Release(nstc);
    CHECK(rc_end == 0, "final Release after DestroyWindow got %lu", rc_end);
    if (parent) DestroyWindow(parent);
}

/* ---- 5. credui ---- */
static void test_credui(void)
{
    HMODULE hm = LoadLibraryA("credui.dll");
    CHECK(hm != NULL, "LoadLibraryA(credui.dll)");
    if (!hm) return;
    typedef BOOL (WINAPI *pfn_init)(void);
    typedef DWORD (WINAPI *pfn_parseW)(LPCWSTR, LPWSTR, ULONG, LPWSTR, ULONG);
    pfn_init fn_init = (pfn_init)GetProcAddress(hm, "CredUIInitControls");
    pfn_parseW fn_parse = (pfn_parseW)GetProcAddress(hm, "CredUIParseUserNameW");
    CHECK(fn_init && fn_init() == TRUE, "CredUIInitControls");
    if (fn_parse) {
        WCHAR user[64] = { 0 }, dom[64] = { 0 };
        CHECK(fn_parse(L"DOM\\alice", user, 64, dom, 64) == NO_ERROR &&
              wcscmp(dom, L"DOM") == 0 && wcscmp(user, L"alice") == 0, "CredUIParseUserNameW");
        CHECK(fn_parse(NULL, user, 64, dom, 64) == ERROR_INVALID_PARAMETER, "CredUIParseUserNameW(NULL)");
    }
}

int main(void)
{
    CoInitialize(NULL);
    test_wldap32();
    test_oledb32();
    test_wmvcore_ifaces();
    test_explorerframe_nstc();
    test_credui();
    CoUninitialize();

    printf("wave_924: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("WAVE_924 OK\n");
        return 0;
    }
    return 1;
}
