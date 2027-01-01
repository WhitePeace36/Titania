/*
 * Regression test for locked STL container OOM guards across Tier 3 Part C
 * (18 ODBC/OLE/RPC/URLMon/WebSocket/WinINet/WinRT/VFW/WBEM/WinTrust files).
 * Exercises the guarded locked mutation paths end-to-end on both x64 and i386.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <wininet.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. ole32_lockbytes: CreateILockBytesOnHGlobal / GetHGlobalFromILockBytes ---- */
static void test_ole32_lockbytes(void)
{
    ILockBytes *lb = NULL;
    HRESULT hr = CreateILockBytesOnHGlobal(NULL, TRUE, &lb);
    CHECK(SUCCEEDED(hr) && lb != NULL, "CreateILockBytesOnHGlobal");
    if (lb) {
        HGLOBAL hg = NULL;
        hr = GetHGlobalFromILockBytes(lb, &hg);
        CHECK(SUCCEEDED(hr) && hg != NULL, "GetHGlobalFromILockBytes");
        ILockBytes_Release(lb);
    }
}

/* ---- 2. ole32_propset: StgCreateStorageEx + IPropertySetStorage/IPropertyStorage ---- */
static void test_ole32_propset(void)
{
    IStorage *stg = NULL;
    HRESULT hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(SUCCEEDED(hr) && stg != NULL, "StgCreateDocfile for propset");
    if (!stg) return;

    IPropertySetStorage *pss = NULL;
    hr = IStorage_QueryInterface(stg, &IID_IPropertySetStorage, (void **)&pss);
    CHECK(SUCCEEDED(hr) && pss != NULL, "QI IPropertySetStorage");
    if (pss) {
        static const GUID fmt = { 0x11223344, 0x5566, 0x7788, { 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01 } };
        IPropertyStorage *ps = NULL;
        hr = IPropertySetStorage_Create(pss, &fmt, NULL, PROPSETFLAG_DEFAULT,
                                        STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, &ps);
        CHECK(SUCCEEDED(hr) && ps != NULL, "IPropertySetStorage::Create");
        if (ps) {
            PROPSPEC specs[2];
            PROPVARIANT vals[2];
            memset(specs, 0, sizeof specs);
            memset(vals, 0, sizeof vals);
            specs[0].ulKind = PRSPEC_LPWSTR;
            specs[0].lpwstr = (LPOLESTR)L"AlphaKey";
            vals[0].vt = VT_I4;
            vals[0].lVal = 42;
            specs[1].ulKind = PRSPEC_PROPID;
            specs[1].propid = 100;
            vals[1].vt = VT_UI4;
            vals[1].ulVal = 0x1234u;
            hr = IPropertyStorage_WriteMultiple(ps, 2, specs, vals, PID_FIRST_USABLE);
            CHECK(SUCCEEDED(hr), "IPropertyStorage::WriteMultiple");

            PROPVARIANT out[2];
            memset(out, 0, sizeof out);
            hr = IPropertyStorage_ReadMultiple(ps, 2, specs, out);
            CHECK(SUCCEEDED(hr) && out[0].vt == VT_I4 && out[0].lVal == 42 &&
                  out[1].vt == VT_UI4 && out[1].ulVal == 0x1234u, "IPropertyStorage::ReadMultiple roundtrip");
            PropVariantClear(&out[0]);
            PropVariantClear(&out[1]);

            PROPID pid = 100;
            LPOLESTR nm = (LPOLESTR)L"HundredKey";
            hr = IPropertyStorage_WritePropertyNames(ps, 1, &pid, &nm);
            CHECK(SUCCEEDED(hr), "IPropertyStorage::WritePropertyNames");
            IPropertyStorage_Release(ps);
        }
        IPropertySetStorage_Release(pss);
    }
    IStorage_Release(stg);
}

/* ---- 3. ole32_ext: CreateDataCache + IOleCache::Cache / DiscardCache / IPersistStorage::InitNew ---- */
static void test_ole32_datacache(void)
{
    static const GUID CLSID_Pic_Dib = { 0x00000316, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IOleCache *cache = NULL;
    HRESULT hr = CreateDataCache(NULL, &CLSID_Pic_Dib, &IID_IOleCache, (void **)&cache);
    CHECK(SUCCEEDED(hr) && cache != NULL, "CreateDataCache");
    if (!cache) return;

    FORMATETC fmt;
    memset(&fmt, 0, sizeof fmt);
    fmt.cfFormat = CF_METAFILEPICT;
    fmt.dwAspect = DVASPECT_ICON;
    fmt.lindex = -1;
    fmt.tymed = TYMED_MFPICT;
    DWORD conn = 0;
    hr = IOleCache_Cache(cache, &fmt, 0, &conn);
    CHECK(SUCCEEDED(hr) && conn != 0, "IOleCache::Cache");

    IStorage *stg = NULL;
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    if (SUCCEEDED(hr) && stg) {
        IPersistStorage *ps = NULL;
        if (SUCCEEDED(IOleCache_QueryInterface(cache, &IID_IPersistStorage, (void **)&ps)) && ps) {
            hr = IPersistStorage_InitNew(ps, stg);
            CHECK(SUCCEEDED(hr), "DataCache IPersistStorage::InitNew");
            hr = IPersistStorage_Save(ps, stg, TRUE);
            CHECK(SUCCEEDED(hr), "DataCache IPersistStorage::Save");
            IPersistStorage_Release(ps);
        }
        IStorage_Release(stg);
    }

    IOleCache2 *cache2 = NULL;
    if (SUCCEEDED(IOleCache_QueryInterface(cache, &IID_IOleCache2, (void **)&cache2)) && cache2) {
        hr = IOleCache2_DiscardCache(cache2, DISCARDCACHE_NOSAVE);
        CHECK(SUCCEEDED(hr), "IOleCache2::DiscardCache");
        IOleCache2_Release(cache2);
    }
    IOleCache_Release(cache);
}

/* ---- 4. oleaut32_ext + oleaut32_typelib: CreateTypeLib2 -> SaveAllChanges -> LoadTypeLib -> GetFuncDesc/GetVarDesc ---- */
static void test_oleaut_typelib(void)
{
    WCHAR tmpdir[MAX_PATH], tlbpath[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 32, "GetTempPathW for tlb");
    if (!n) return;
    swprintf(tlbpath, MAX_PATH, L"%ls\\tt_sib_stl_t3c_%lu.tlb", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(tlbpath);

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = CreateTypeLib2(SYS_WIN32, tlbpath, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2");
    if (!ctl) return;

    static const GUID lib_guid = { 0xAABBCC01, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x01 } };
    static const GUID if_guid  = { 0xAABBCC02, 0x1122, 0x3344, { 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0x02 } };
    ICreateTypeLib2_SetGuid(ctl, &lib_guid);
    ICreateTypeLib2_SetName(ctl, (LPOLESTR)L"T3CLib");

    ICreateTypeInfo *cti = NULL;
    hr = ICreateTypeLib2_CreateTypeInfo(ctl, (LPOLESTR)L"IT3CDisp", TKIND_DISPATCH, &cti);
    CHECK(SUCCEEDED(hr) && cti != NULL, "CreateTypeInfo");
    if (cti) {
        ICreateTypeInfo_SetGuid(cti, &if_guid);
        FUNCDESC fd;
        memset(&fd, 0, sizeof fd);
        fd.memid = 1;
        fd.funckind = FUNC_DISPATCH;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.elemdescFunc.tdesc.vt = VT_I4;
        hr = ICreateTypeInfo_AddFuncDesc(cti, 0, &fd);
        CHECK(SUCCEEDED(hr), "AddFuncDesc");
        LPOLESTR fn_names[1] = { (LPOLESTR)L"Ping" };
        ICreateTypeInfo_SetFuncAndParamNames(cti, 0, fn_names, 1);

        VARDESC vd;
        memset(&vd, 0, sizeof vd);
        vd.memid = 2;
        vd.varkind = VAR_DISPATCH;
        vd.elemdescVar.tdesc.vt = VT_I4;
        hr = ICreateTypeInfo_AddVarDesc(cti, 0, &vd);
        CHECK(SUCCEEDED(hr), "AddVarDesc");
        ICreateTypeInfo_SetVarName(cti, 0, (LPOLESTR)L"Count");

        ITypeInfo *ti_view = NULL;
        if (SUCCEEDED(ICreateTypeInfo_QueryInterface(cti, &IID_ITypeInfo, (void **)&ti_view)) && ti_view) {
            BSTR got_names[2] = { NULL, NULL };
            UINT got_cnt = 0;
            hr = ITypeInfo_GetNames(ti_view, 1, got_names, 2, &got_cnt);
            CHECK(SUCCEEDED(hr) && got_cnt == 1 && got_names[0] && wcscmp(got_names[0], L"Ping") == 0,
                  "CreateTypeInfoView::GetNames");
            if (got_names[0]) SysFreeString(got_names[0]);
            ITypeInfo_Release(ti_view);
        }
        ICreateTypeInfo_LayOut(cti);
        ICreateTypeInfo_Release(cti);
    }

    hr = ICreateTypeLib2_SaveAllChanges(ctl);
    CHECK(SUCCEEDED(hr), "ICreateTypeLib2::SaveAllChanges");
    ICreateTypeLib2_Release(ctl);

    ITypeLib *tl = NULL;
    hr = LoadTypeLibEx(tlbpath, REGKIND_NONE, &tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLibEx saved tlb");
    if (tl) {
        ITypeInfo *ti = NULL;
        hr = ITypeLib_GetTypeInfo(tl, 0, &ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "ITypeLib::GetTypeInfo");
        if (ti) {
            FUNCDESC *pfd = NULL;
            hr = ITypeInfo_GetFuncDesc(ti, 0, &pfd);
            CHECK(SUCCEEDED(hr) && pfd != NULL && pfd->memid == 1, "TypeInfoImpl::GetFuncDesc");
            if (pfd) ITypeInfo_ReleaseFuncDesc(ti, pfd);

            VARDESC *pvd = NULL;
            hr = ITypeInfo_GetVarDesc(ti, 0, &pvd);
            CHECK(SUCCEEDED(hr) && pvd != NULL && pvd->memid == 2, "TypeInfoImpl::GetVarDesc");
            if (pvd) ITypeInfo_ReleaseVarDesc(ti, pvd);

            ITypeInfo_Release(ti);
        }
        ITypeLib_Release(tl);
    }
    DeleteFileW(tlbpath);
}

/* ---- 5. odbc32: SQLAllocHandle(ENV/DBC/STMT/DESC), SQLSetStmtAttr, SQLSetDescField, SQLGetDiagField, PostComponentError ---- */
typedef short SQLSMALLINT;
typedef long SQLINTEGER;
typedef unsigned short SQLUSMALLINT;
typedef unsigned long SQLUINTEGER;
typedef uintptr_t SQLULEN;
typedef intptr_t SQLLEN;
typedef void *SQLHANDLE;
typedef void *SQLPOINTER;
typedef SQLSMALLINT SQLRETURN;

static void test_odbc32(void)
{
    HMODULE h = LoadLibraryA("odbc32.dll");
    CHECK(h != NULL, "LoadLibraryA(odbc32.dll)");
    if (!h) return;

    typedef SQLRETURN (WINAPI *pAlloc)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *);
    typedef SQLRETURN (WINAPI *pFree)(SQLSMALLINT, SQLHANDLE);
    typedef SQLRETURN (WINAPI *pSetEnv)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER);
    typedef SQLRETURN (WINAPI *pSetConnW)(SQLHANDLE, SQLINTEGER, SQLPOINTER, SQLINTEGER);
    typedef SQLRETURN (WINAPI *pGetDiagW)(SQLSMALLINT, SQLHANDLE, SQLSMALLINT, SQLSMALLINT, SQLPOINTER, SQLSMALLINT, SQLSMALLINT *);
    typedef void (WINAPI *pPostComp)(void *);

    pAlloc fnAlloc = (pAlloc)GetProcAddress(h, "SQLAllocHandle");
    pFree fnFree = (pFree)GetProcAddress(h, "SQLFreeHandle");
    pSetEnv fnSetEnv = (pSetEnv)GetProcAddress(h, "SQLSetEnvAttr");
    pSetConnW fnSetConnW = (pSetConnW)GetProcAddress(h, "SQLSetConnectAttrW");
    pGetDiagW fnGetDiagW = (pGetDiagW)GetProcAddress(h, "SQLGetDiagFieldW");
    pPostComp fnPostComp = (pPostComp)GetProcAddress(h, "PostComponentError");

    CHECK(fnAlloc && fnFree && fnSetEnv && fnSetConnW && fnGetDiagW, "odbc32 core procs");
    if (!fnAlloc || !fnFree || !fnSetEnv || !fnSetConnW || !fnGetDiagW) return;

    SQLHANDLE env = NULL, dbc = NULL;
    CHECK(fnAlloc(1 /* ENV */, NULL, &env) == 0 && env != NULL, "SQLAllocHandle ENV");
    CHECK(fnSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (SQLPOINTER)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr v3");
    CHECK(fnAlloc(2 /* DBC */, env, &dbc) == 0 && dbc != NULL, "SQLAllocHandle DBC");

    WCHAR qual[] = L"TestCatalog";
    CHECK(fnSetConnW(dbc, 109 /* SQL_ATTR_CURRENT_CATALOG */, qual, -3 /* SQL_NTS */) == 0,
          "SQLSetConnectAttrW string attr");

    /* Trigger a diagnostic (invalid attr < 1000 -> HY092) and read SQL_DIAG_MESSAGE_TEXT */
    CHECK(fnSetConnW(dbc, 999, NULL, 0) == -1 /* SQL_ERROR */, "invalid attr triggers diag");
    WCHAR msg[256];
    SQLSMALLINT len = 0;
    memset(msg, 0, sizeof msg);
    SQLRETURN rc = fnGetDiagW(2 /* DBC */, dbc, 1, 6 /* SQL_DIAG_MESSAGE_TEXT */, msg, (SQLSMALLINT)sizeof(msg), &len);
    CHECK(rc == 0 && len > 0 && msg[0] != 0, "SQLGetDiagFieldW MESSAGE_TEXT");

    if (fnPostComp) {
        int dummy_q = 0;
        fnPostComp(&dummy_q);
    }

    CHECK(fnFree(2, dbc) == 0, "SQLFreeHandle DBC");
    CHECK(fnFree(1, env) == 0, "SQLFreeHandle ENV");
}

/* ---- 6. rpcrt4_ext: I_RpcRequestMutex / Clear / Delete, I_RpcNsInterfaceExported, I_RpcSetSystemHandle / FreeCollection ---- */
static void test_rpcrt4_ext(void)
{
    HMODULE h = LoadLibraryA("rpcrt4.dll");
    CHECK(h != NULL, "LoadLibraryA(rpcrt4.dll)");
    if (!h) return;

    typedef void (WINAPI *pReqMu)(void **);
    typedef void (WINAPI *pClrMu)(void *);
    typedef void (WINAPI *pDelMu)(void *);
    typedef LONG (WINAPI *pNsExp)(ULONG, WCHAR *, void *);
    typedef LONG (WINAPI *pNsUnexp)(ULONG, WCHAR *, void *);
    typedef LONG (WINAPI *pSetSysH)(void *, BYTE, ULONG, void *, ULONG *);
    typedef LONG (WINAPI *pFreeSysC)(void *, ULONG);

    pReqMu fnReq = (pReqMu)GetProcAddress(h, "I_RpcRequestMutex");
    pClrMu fnClr = (pClrMu)GetProcAddress(h, "I_RpcClearMutex");
    pDelMu fnDel = (pDelMu)GetProcAddress(h, "I_RpcDeleteMutex");
    pNsExp fnExp = (pNsExp)GetProcAddress(h, "I_RpcNsInterfaceExported");
    pNsUnexp fnUnexp = (pNsUnexp)GetProcAddress(h, "I_RpcNsInterfaceUnexported");
    pSetSysH fnSetH = (pSetSysH)GetProcAddress(h, "I_RpcSetSystemHandle");
    pFreeSysC fnFreeC = (pFreeSysC)GetProcAddress(h, "I_RpcFreeSystemHandleCollection");

    if (fnReq && fnClr && fnDel) {
        void *mu = NULL;
        fnReq(&mu);
        CHECK(mu != NULL, "I_RpcRequestMutex allocates mutex");
        fnClr(mu);
        fnDel(mu);
    }

    if (fnExp && fnUnexp) {
        ULONG fake_if[4] = { 16, 0, 0, 0 };
        WCHAR nm[] = L"/.:/t3c_test_entry";
        LONG st = fnExp(3, nm, fake_if);
        CHECK(st == 0, "I_RpcNsInterfaceExported");
        st = fnUnexp(3, nm, fake_if);
        CHECK(st == 0, "I_RpcNsInterfaceUnexported");
    }

    if (fnSetH && fnFreeC) {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW for rpc sys handle");
        if (ev) {
            int call_cookie = 0;
            ULONG idx = 0;
            LONG st = fnSetH(ev, 1, 0, &call_cookie, &idx);
            CHECK(st == 0 && idx != 0, "I_RpcSetSystemHandle");
            st = fnFreeC(&call_cookie, 0);
            CHECK(st == 0, "I_RpcFreeSystemHandleCollection");
            CloseHandle(ev);
        }
    }
}

/* ---- 7. websocket: BeginClientHandshake -> BeginServerHandshake -> EndClientHandshake ---- */
typedef struct {
    char *pcName;
    ULONG ulNameLength;
    char *pcValue;
    ULONG ulValueLength;
} WS_HDR;

static void test_websocket(void)
{
    HMODULE h = LoadLibraryA("websocket.dll");
    CHECK(h != NULL, "LoadLibraryA(websocket.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pCreate)(const void *, ULONG, void **);
    typedef void (WINAPI *pDelete)(void *);
    typedef HRESULT (WINAPI *pBegCli)(void *, const char **, ULONG, const char **, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);
    typedef HRESULT (WINAPI *pEndCli)(void *, const WS_HDR *, ULONG, ULONG *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *pBegSrv)(void *, const char *, const char **, ULONG, const WS_HDR *, ULONG, WS_HDR **, ULONG *);

    pCreate fnCli = (pCreate)GetProcAddress(h, "WebSocketCreateClientHandle");
    pCreate fnSrv = (pCreate)GetProcAddress(h, "WebSocketCreateServerHandle");
    pDelete fnDel = (pDelete)GetProcAddress(h, "WebSocketDeleteHandle");
    pBegCli fnBegCli = (pBegCli)GetProcAddress(h, "WebSocketBeginClientHandshake");
    pEndCli fnEndCli = (pEndCli)GetProcAddress(h, "WebSocketEndClientHandshake");
    pBegSrv fnBegSrv = (pBegSrv)GetProcAddress(h, "WebSocketBeginServerHandshake");
    CHECK(fnCli && fnSrv && fnDel && fnBegCli && fnEndCli && fnBegSrv, "websocket exports");
    if (!fnCli || !fnSrv || !fnDel || !fnBegCli || !fnEndCli || !fnBegSrv) return;

    void *hc = NULL, *hs = NULL;
    CHECK(SUCCEEDED(fnCli(NULL, 0, &hc)) && hc, "WebSocketCreateClientHandle");
    CHECK(SUCCEEDED(fnSrv(NULL, 0, &hs)) && hs, "WebSocketCreateServerHandle");
    if (hc && hs) {
        const char *subs[2] = { "chat", "superchat" };
        const char *exts[1] = { "permessage-deflate" };
        WS_HDR *cli_hdrs = NULL;
        ULONG cli_cnt = 0;
        HRESULT hr = fnBegCli(hc, subs, 2, exts, 1, NULL, 0, &cli_hdrs, &cli_cnt);
        CHECK(SUCCEEDED(hr) && cli_hdrs && cli_cnt >= 6, "WebSocketBeginClientHandshake");

        if (SUCCEEDED(hr) && cli_cnt <= 8) {
            WS_HDR req[10];
            for (ULONG i = 0; i < cli_cnt; i++) req[i] = cli_hdrs[i];
            req[cli_cnt].pcName = (char *)"Host";
            req[cli_cnt].ulNameLength = 4;
            req[cli_cnt].pcValue = (char *)"example.com";
            req[cli_cnt].ulValueLength = 11;

            const char *sel_ext[1] = { "permessage-deflate" };
            WS_HDR *srv_hdrs = NULL;
            ULONG srv_cnt = 0;
            hr = fnBegSrv(hs, "superchat", sel_ext, 1, req, cli_cnt + 1, &srv_hdrs, &srv_cnt);
            CHECK(SUCCEEDED(hr) && srv_hdrs && srv_cnt >= 5, "WebSocketBeginServerHandshake");

            if (SUCCEEDED(hr)) {
                ULONG sel_exts[2] = { 99, 99 };
                ULONG sel_ext_cnt = 2;
                ULONG sel_sub = 99;
                hr = fnEndCli(hc, srv_hdrs, srv_cnt, sel_exts, &sel_ext_cnt, &sel_sub);
                CHECK(SUCCEEDED(hr) && sel_sub == 1 && sel_ext_cnt == 1 && sel_exts[0] == 0,
                      "WebSocketEndClientHandshake selects superchat + permessage-deflate");
            }
        }
    }
    if (hc) fnDel(hc);
    if (hs) fnDel(hs);
}

/* ---- 8. urlmon: RegisterMediaTypes / FindMediaType / RegisterMediaTypeClass / SetSoftwareUpdateAdvertisementState ---- */
static void test_urlmon(void)
{
    HMODULE h = LoadLibraryA("urlmon.dll");
    CHECK(h != NULL, "LoadLibraryA(urlmon.dll)");
    if (!h) return;

    typedef HRESULT (WINAPI *pRegMT)(UINT, const char *const *, WORD *);
    typedef HRESULT (WINAPI *pFindMT)(const char *, WORD *);
    typedef HRESULT (WINAPI *pRegMTC)(void *, UINT, const char *const *, const GUID *, DWORD);
    typedef HRESULT (WINAPI *pSetAd)(const WCHAR *, DWORD, DWORD, DWORD);

    pRegMT fnRegMT = (pRegMT)GetProcAddress(h, "RegisterMediaTypes");
    pFindMT fnFindMT = (pFindMT)GetProcAddress(h, "FindMediaType");
    pRegMTC fnRegMTC = (pRegMTC)GetProcAddress(h, "RegisterMediaTypeClass");
    pSetAd fnSetAd = (pSetAd)GetProcAddress(h, "SetSoftwareUpdateAdvertisementState");

    if (fnRegMT && fnFindMT) {
        const char *types[1] = { "application/x-tt-t3c-test" };
        WORD cf = 0, cf2 = 0;
        CHECK(SUCCEEDED(fnRegMT(1, types, &cf)) && cf != 0, "RegisterMediaTypes");
        CHECK(SUCCEEDED(fnFindMT("application/x-tt-t3c-test", &cf2)) && cf2 == cf, "FindMediaType");
    }
    if (fnRegMTC) {
        const char *types[1] = { "application/x-tt-t3c-cls" };
        static const GUID g = { 0xCAFE0001, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } };
        CHECK(SUCCEEDED(fnRegMTC(NULL, 1, types, &g, 0)), "RegisterMediaTypeClass global");
    }
    if (fnSetAd) {
        CHECK(SUCCEEDED(fnSetAd(L"t3c_dist_unit", 1, 1, 0)), "SetSoftwareUpdateAdvertisementState");
    }
}

/* ---- 9. wininet: InternetOpenW + QueryOption(UA) + HttpOpenRequestW + HttpAddRequestHeadersW + HttpQueryInfoW ---- */
static void test_wininet(void)
{
    HINTERNET hi = InternetOpenW(L"TitaniaT3C-Agent/1.0", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hi != NULL, "InternetOpenW");
    if (!hi) return;

    WCHAR ua[128];
    DWORD ualen = sizeof(ua);
    memset(ua, 0, sizeof ua);
    BOOL ok = InternetQueryOptionW(hi, INTERNET_OPTION_USER_AGENT, ua, &ualen);
    CHECK(ok && wcscmp(ua, L"TitaniaT3C-Agent/1.0") == 0, "InternetQueryOptionW USER_AGENT");

    HINTERNET hc = InternetConnectW(hi, L"127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    if (hc) {
        HINTERNET hr = HttpOpenRequestW(hc, L"GET", L"/test", NULL, NULL, NULL, 0, 0);
        if (hr) {
            CHECK(HttpAddRequestHeadersW(hr, L"X-T3C: hello\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD),
                  "HttpAddRequestHeadersW");
            WCHAR qbuf[128] = L"X-T3C";
            DWORD qlen = sizeof(qbuf);
            ok = HttpQueryInfoW(hr, HTTP_QUERY_CUSTOM | HTTP_QUERY_FLAG_REQUEST_HEADERS, qbuf, &qlen, NULL);
            CHECK(ok && wcscmp(qbuf, L"hello") == 0, "HttpQueryInfoW REQUEST_HEADERS");
            InternetCloseHandle(hr);
        }
        InternetCloseHandle(hc);
    }
    InternetCloseHandle(hi);
}

/* ---- 10. vfw_codecs: iyuv_32.dll DriverProc DRV_OPEN / DRV_CLOSE ---- */
static void test_vfw_codecs(void)
{
    HMODULE h = LoadLibraryA("iyuv_32.dll");
    CHECK(h != NULL, "LoadLibraryA(iyuv_32.dll)");
    if (!h) return;
    typedef LRESULT (WINAPI *pDrvProc)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
    pDrvProc fn = (pDrvProc)GetProcAddress(h, "DriverProc");
    CHECK(fn != NULL, "iyuv_32 DriverProc");
    if (fn) {
        LRESULT id = fn(0, NULL, 0x0003 /* DRV_OPEN */, 0, 0);
        CHECK(id != 0, "iyuv_32 DRV_OPEN");
        if (id) CHECK(fn((DWORD_PTR)id, NULL, 0x0004 /* DRV_CLOSE */, 0, 0) != 0, "iyuv_32 DRV_CLOSE");
    }
}

/* ---- 11. wintrust_cat: WTHelperGetKnownUsages ---- */
static void test_wintrust_cat(void)
{
    HMODULE h = LoadLibraryA("wintrust.dll");
    CHECK(h != NULL, "LoadLibraryA(wintrust.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *pKnown)(DWORD, const void ***);
    pKnown fn = (pKnown)GetProcAddress(h, "WTHelperGetKnownUsages");
    CHECK(fn != NULL, "WTHelperGetKnownUsages export");
    if (fn) {
        const void **usages = NULL;
        CHECK(fn(1, &usages) && usages != NULL, "WTHelperGetKnownUsages(1)");
        if (usages) CHECK(fn(2, &usages), "WTHelperGetKnownUsages(2)");
    }
}

/* ---- 12. winrt: RoInitialize + RoRegisterActivationFactories + RoRevokeActivationFactories ---- */
static HRESULT WINAPI dummy_get_factory(void *cls_id, void **out)
{
    (void)cls_id;
    if (out) *out = NULL;
    return E_NOINTERFACE;
}

static void test_winrt(void)
{
    HMODULE h = LoadLibraryA("api-ms-win-core-winrt-l1-1-0.dll");
    HMODULE hs = LoadLibraryA("api-ms-win-core-winrt-string-l1-1-0.dll");
    if (!h || !hs) return;

    typedef HRESULT (WINAPI *pRoInit)(int);
    typedef void (WINAPI *pRoUninit)(void);
    typedef HRESULT (WINAPI *pRoReg)(void **, void **, UINT32, void **);
    typedef void (WINAPI *pRoRev)(void *);
    typedef HRESULT (WINAPI *pCreateStr)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *pDelStr)(void *);

    pRoInit fnInit = (pRoInit)GetProcAddress(h, "RoInitialize");
    pRoUninit fnUninit = (pRoUninit)GetProcAddress(h, "RoUninitialize");
    pRoReg fnReg = (pRoReg)GetProcAddress(h, "RoRegisterActivationFactories");
    pRoRev fnRev = (pRoRev)GetProcAddress(h, "RoRevokeActivationFactories");
    pCreateStr fnCS = (pCreateStr)GetProcAddress(hs, "WindowsCreateString");
    pDelStr fnDS = (pDelStr)GetProcAddress(hs, "WindowsDeleteString");
    if (!fnInit || !fnUninit || !fnReg || !fnRev || !fnCS || !fnDS) return;

    HRESULT ihr = fnInit(1 /* RO_INIT_MULTITHREADED */);
    CHECK(SUCCEEDED(ihr) || ihr == RPC_E_CHANGED_MODE, "RoInitialize");
    void *hstr = NULL;
    if (SUCCEEDED(fnCS(L"Titania.T3C.TestClass", 21, &hstr)) && hstr) {
        void *ids[1] = { hstr };
        void *fns[1] = { (void *)dummy_get_factory };
        void *cookie = NULL;
        HRESULT hr = fnReg(ids, fns, 1, &cookie);
        CHECK(SUCCEEDED(hr) && cookie != NULL, "RoRegisterActivationFactories");
        if (cookie) fnRev(cookie);
        fnDS(hstr);
    }
    if (SUCCEEDED(ihr)) fnUninit();
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx");

    test_ole32_lockbytes();
    test_ole32_propset();
    test_ole32_datacache();
    test_oleaut_typelib();
    test_odbc32();
    test_rpcrt4_ext();
    test_websocket();
    test_urlmon();
    test_wininet();
    test_vfw_codecs();
    test_wintrust_cat();
    test_winrt();

    CoUninitialize();
    if (g_fail != 0) {
        fprintf(stderr, "TEST_SIB_STL_T3C_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_STL_T3C_1440 OK\n");
    return 0;
}
