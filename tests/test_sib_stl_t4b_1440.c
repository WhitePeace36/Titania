/*
 * Focused dual-arch regression test for Sibling Hunt H69 locked-STL Tier 4 Part B
 * (15 P1-P4 satellite files):
 *   p4_tail_w2, p4_doc_satellites, p2_security_ext, p3_com_sat, p4_tail_w1,
 *   p2_web_ext, p2_web_ifaces, p3_nobuiltin_c, p3_adsldpc, p3_nobuiltin_b,
 *   p4_tail_w4, p3_nobuiltin_a, p3_kernel_sat, p123_com_classes, p4_satellites.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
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

typedef HRESULT (WINAPI *fn_CoInitEx)(LPVOID, DWORD);
typedef void    (WINAPI *fn_CoUninit)(void);
typedef HRESULT (WINAPI *fn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef void    (WINAPI *fn_CoTaskMemFree)(LPVOID);
typedef WCHAR * (WINAPI *fn_SysAllocString)(const WCHAR *);
typedef void    (WINAPI *fn_SysFreeString)(WCHAR *);

static fn_CoCreateInstance pCoCreateInstance = NULL;
static fn_CoTaskMemFree    pCoTaskMemFree    = NULL;
static fn_SysAllocString   pSysAllocString   = NULL;
static fn_SysFreeString    pSysFreeString    = NULL;

/* 1. src/p4_tail_w2.cpp: connect.dll RegisterPageWithPage / UnregisterPagesLink */
static void test_p4_tail_w2(void)
{
    HMODULE h = LoadLibraryA("connect.dll");
    CHECK(h != NULL, "LoadLibraryA(connect.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_reg)(const GUID *, const GUID *, LPCWSTR, LPCWSTR, DWORD, DWORD, LPCWSTR);
    typedef HRESULT (WINAPI *fn_unreg)(const GUID *, const GUID *);
    fn_reg pReg = (fn_reg)(void *)GetProcAddress(h, "RegisterPageWithPage");
    fn_unreg pUnreg = (fn_unreg)(void *)GetProcAddress(h, "UnregisterPagesLink");
    CHECK(pReg && pUnreg, "connect.dll exports resolved");
    if (!pReg || !pUnreg) return;
    GUID g1 = { 0x11111111, 0x2222, 0x3333, { 1,2,3,4,5,6,7,8 } };
    GUID g2 = { 0x44444444, 0x5555, 0x6666, { 8,7,6,5,4,3,2,1 } };
    HRESULT hr = pReg(&g1, &g2, L"testmod.dll", L"TestPage", 0, 0, L"--arg");
    CHECK(SUCCEEDED(hr), "RegisterPageWithPage hr=0x%08lx", (unsigned long)hr);
    hr = pUnreg(&g1, &g2);
    CHECK(SUCCEEDED(hr), "UnregisterPagesLink hr=0x%08lx", (unsigned long)hr);
}

/* 2. src/p4_doc_satellites.cpp: msdrm.dll DRMSetRevocationPoint / DRMGetRevocationPoint */
static void test_p4_doc_satellites(void)
{
    HMODULE h = LoadLibraryA("msdrm.dll");
    CHECK(h != NULL, "LoadLibraryA(msdrm.dll)");
    if (!h) return;
    typedef DWORD DRMPUBHANDLE_;
    typedef HRESULT (WINAPI *fn_create)(SYSTEMTIME *, SYSTEMTIME *, WCHAR *, WCHAR *, DRMPUBHANDLE_, WCHAR *, DWORD, DRMPUBHANDLE_ *);
    typedef HRESULT (WINAPI *fn_set_rev)(DRMPUBHANDLE_, BOOL, WCHAR *, WCHAR *, WCHAR *, SYSTEMTIME *, WCHAR *, WCHAR *);
    typedef HRESULT (WINAPI *fn_get_rev)(DRMPUBHANDLE_, UINT *, WCHAR *, UINT *, WCHAR *, UINT *, WCHAR *, SYSTEMTIME *, UINT *, WCHAR *, UINT *, WCHAR *);
    typedef HRESULT (WINAPI *fn_close)(DRMPUBHANDLE_);
    fn_create pCreate = (fn_create)(void *)GetProcAddress(h, "DRMCreateIssuanceLicense");
    fn_set_rev pSetRev = (fn_set_rev)(void *)GetProcAddress(h, "DRMSetRevocationPoint");
    fn_get_rev pGetRev = (fn_get_rev)(void *)GetProcAddress(h, "DRMGetRevocationPoint");
    fn_close pClose = (fn_close)(void *)GetProcAddress(h, "DRMClosePubHandle");
    CHECK(pCreate && pSetRev && pGetRev && pClose, "msdrm exports resolved");
    if (!pCreate || !pSetRev || !pGetRev || !pClose) return;

    DRMPUBHANDLE_ lic = 0;
    HRESULT hr = pCreate(NULL, NULL, NULL, NULL, 0, NULL, 0, &lic);
    CHECK(SUCCEEDED(hr) && lic != 0, "DRMCreateIssuanceLicense hr=0x%08lx lic=%lu", (unsigned long)hr, (unsigned long)lic);
    if (SUCCEEDED(hr) && lic) {
        hr = pSetRev(lic, FALSE, L"rev-id-1", L"GUID", L"https://example.invalid/rev", NULL, L"RevName", L"PubKey123");
        CHECK(SUCCEEDED(hr), "DRMSetRevocationPoint hr=0x%08lx", (unsigned long)hr);
        UINT l1 = 64, l2 = 64, l3 = 64, l4 = 64, l5 = 64;
        WCHAR b1[64] = {0}, b2[64] = {0}, b3[64] = {0}, b4[64] = {0}, b5[64] = {0};
        hr = pGetRev(lic, &l1, b1, &l2, b2, &l3, b3, NULL, &l4, b4, &l5, b5);
        CHECK(SUCCEEDED(hr), "DRMGetRevocationPoint hr=0x%08lx", (unsigned long)hr);
        CHECK(wcscmp(b1, L"rev-id-1") == 0 && wcscmp(b3, L"https://example.invalid/rev") == 0 && wcscmp(b5, L"PubKey123") == 0,
              "DRMGetRevocationPoint values mismatch");
        pClose(lic);
    }
}

/* 3. src/p2_security_ext.cpp: davclnt.dll DavRegisterAuthCallback + authz.dll AuthzEnumerateSecurityEventSources */
static DWORD WINAPI dummy_dav_cb(LPWSTR srv, void *creds, DWORD flags, BOOL first, DWORD *ctx, DWORD *status)
{
    (void)srv; (void)creds; (void)flags; (void)first; (void)ctx; (void)status;
    return ERROR_SUCCESS;
}
static void test_p2_security_ext(void)
{
    HMODULE hdav = LoadLibraryA("davclnt.dll");
    CHECK(hdav != NULL, "LoadLibraryA(davclnt.dll)");
    if (hdav) {
        typedef DWORD (WINAPI *fn_reg)(void *, ULONG);
        typedef void  (WINAPI *fn_unreg)(DWORD);
        fn_reg pReg = (fn_reg)(void *)GetProcAddress(hdav, "DavRegisterAuthCallback");
        fn_unreg pUnreg = (fn_unreg)(void *)GetProcAddress(hdav, "DavUnregisterAuthCallback");
        CHECK(pReg && pUnreg, "davclnt exports resolved");
        if (pReg && pUnreg) {
            DWORD h1 = pReg((void *)dummy_dav_cb, 1);
            DWORD h2 = pReg((void *)dummy_dav_cb, 1);
            CHECK(h1 != 0 && h2 != 0 && h1 != h2, "DavRegisterAuthCallback handles=%lu,%lu", (unsigned long)h1, (unsigned long)h2);
            if (h1) pUnreg(h1);
            if (h2) pUnreg(h2);
        }
    }
    HMODULE hauthz = LoadLibraryA("authz.dll");
    CHECK(hauthz != NULL, "LoadLibraryA(authz.dll)");
    if (hauthz) {
        typedef BOOL (WINAPI *fn_enum)(DWORD, void *, DWORD *, DWORD *);
        fn_enum pEnum = (fn_enum)(void *)GetProcAddress(hauthz, "AuthzEnumerateSecurityEventSources");
        CHECK(pEnum != NULL, "AuthzEnumerateSecurityEventSources resolved");
        if (pEnum) {
            DWORD cnt = 0, sz = 0;
            BOOL ok = pEnum(0, NULL, &cnt, &sz);
            CHECK(ok || GetLastError() == ERROR_INSUFFICIENT_BUFFER, "AuthzEnumerateSecurityEventSources ok=%d err=%lu", ok, (unsigned long)GetLastError());
        }
    }
}

/* 4. src/p3_com_sat.cpp: rometadata.dll MetaDataGetDispenser::SetOption/GetOption + olecli32 */
typedef struct IMetaDataDispenserExVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *DefineScope)(void *, const GUID *, DWORD, const GUID *, void **);
    HRESULT (WINAPI *OpenScope)(void *, const WCHAR *, DWORD, const GUID *, void **);
    HRESULT (WINAPI *OpenScopeOnMemory)(void *, const void *, ULONG, DWORD, const GUID *, void **);
    HRESULT (WINAPI *SetOption)(void *, const GUID *, const VARIANT *);
    HRESULT (WINAPI *GetOption)(void *, const GUID *, VARIANT *);
} IMetaDataDispenserExVtbl_t;
typedef struct IMetaDataDispenserEx_t { IMetaDataDispenserExVtbl_t *lpVtbl; } IMetaDataDispenserEx_t;

static void test_p3_com_sat(void)
{
    HMODULE h = LoadLibraryA("rometadata.dll");
    CHECK(h != NULL, "LoadLibraryA(rometadata.dll)");
    if (h) {
        typedef HRESULT (WINAPI *fn_get_disp)(const GUID *, const GUID *, void **);
        fn_get_disp pGet = (fn_get_disp)(void *)GetProcAddress(h, "MetaDataGetDispenser");
        CHECK(pGet != NULL, "MetaDataGetDispenser resolved");
        if (pGet) {
            static const GUID CLSID_CorMD = { 0xE5CB7A31, 0x7512, 0x11D2, { 0x89,0xCE,0x00,0x80,0xC7,0x92,0xE5,0xD8 } };
            static const GUID IID_IMDEx   = { 0x31BCFCE2, 0xDAFB, 0x11D2, { 0x9F,0x81,0x00,0xC0,0x4F,0x79,0xA0,0xA3 } };
            static const GUID OPT_Test    = { 0xAABBCCDD, 0x1234, 0x5678, { 1,2,3,4,5,6,7,8 } };
            IMetaDataDispenserEx_t *disp = NULL;
            HRESULT hr = pGet(&CLSID_CorMD, &IID_IMDEx, (void **)&disp);
            CHECK(SUCCEEDED(hr) && disp != NULL, "MetaDataGetDispenser hr=0x%08lx", (unsigned long)hr);
            if (disp) {
                VARIANT v, out;
                memset(&v, 0, sizeof(v));
                memset(&out, 0, sizeof(out));
                v.vt = VT_UI4;
                v.ulVal = 0x42u;
                hr = disp->lpVtbl->SetOption(disp, &OPT_Test, &v);
                CHECK(SUCCEEDED(hr), "SetOption #1 hr=0x%08lx", (unsigned long)hr);
                v.ulVal = 0x99u;
                hr = disp->lpVtbl->SetOption(disp, &OPT_Test, &v);
                CHECK(SUCCEEDED(hr), "SetOption #2 overwrite hr=0x%08lx", (unsigned long)hr);
                hr = disp->lpVtbl->GetOption(disp, &OPT_Test, &out);
                CHECK(SUCCEEDED(hr) && out.vt == VT_UI4 && out.ulVal == 0x99u, "GetOption hr=0x%08lx vt=%u val=0x%lx",
                      (unsigned long)hr, (unsigned)out.vt, (unsigned long)out.ulVal);
                disp->lpVtbl->Release(disp);
            }
        }
    }
    HMODULE hole = LoadLibraryA("olecli32.dll");
    CHECK(hole != NULL, "LoadLibraryA(olecli32.dll)");
    if (hole) {
        typedef LONG (WINAPI *fn_regdoc)(const char *, const char *, LONG, LONG_PTR *);
        typedef LONG (WINAPI *fn_revdoc)(LONG_PTR);
        fn_regdoc pReg = (fn_regdoc)(void *)GetProcAddress(hole, "OleRegisterClientDoc");
        fn_revdoc pRev = (fn_revdoc)(void *)GetProcAddress(hole, "OleRevokeClientDoc");
        CHECK(pReg && pRev, "olecli32 exports resolved");
        if (pReg && pRev) {
            LONG_PTR hdoc = 0;
            LONG r = pReg("TestClass", "TestDoc", 0, &hdoc);
            CHECK(r == 0 && hdoc != 0, "OleRegisterClientDoc r=%ld", (long)r);
            if (r == 0 && hdoc) {
                r = pRev(hdoc);
                CHECK(r == 0, "OleRevokeClientDoc r=%ld", (long)r);
            }
        }
    }
}

/* 5. src/p4_tail_w1.cpp: rtutils.dll CreateWaitEvent / CreateWaitEventBinding / CreateWaitTimer / WTFreeEvent */
static VOID WINAPI dummy_wt_worker(PVOID ctx) { (void)ctx; }
static void test_p4_tail_w1(void)
{
    HMODULE h = LoadLibraryA("rtutils.dll");
    CHECK(h != NULL, "LoadLibraryA(rtutils.dll)");
    if (!h) return;
    typedef void *(WINAPI *fn_cwe)(HANDLE, void *, BOOL, BOOL, LPCWSTR, BOOL, void *, PVOID, DWORD, BOOL);
    typedef void *(WINAPI *fn_cwb)(void *, void *, PVOID, DWORD, BOOL);
    typedef void *(WINAPI *fn_cwt)(void *, PVOID, DWORD, BOOL);
    typedef void  (WINAPI *fn_free_ev)(void *);
    fn_cwe pCwe = (fn_cwe)(void *)GetProcAddress(h, "CreateWaitEvent");
    fn_cwb pCwb = (fn_cwb)(void *)GetProcAddress(h, "CreateWaitEventBinding");
    fn_cwt pCwt = (fn_cwt)(void *)GetProcAddress(h, "CreateWaitTimer");
    fn_free_ev pFree = (fn_free_ev)(void *)GetProcAddress(h, "WTFreeEvent");
    CHECK(pCwe && pCwb && pCwt && pFree, "rtutils wait exports resolved");
    if (!pCwe || !pCwb || !pCwt || !pFree) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW");
    if (ev) {
        void *we = pCwe(ev, NULL, TRUE, FALSE, NULL, FALSE, (void *)dummy_wt_worker, NULL, 0, FALSE);
        CHECK(we != NULL, "CreateWaitEvent");
        if (we) {
            void *wb = pCwb(we, (void *)dummy_wt_worker, NULL, 0, FALSE);
            CHECK(wb != NULL, "CreateWaitEventBinding");
            pFree(we);
        }
        CloseHandle(ev);
    }
    void *wt = pCwt((void *)dummy_wt_worker, NULL, 0, FALSE);
    CHECK(wt != NULL, "CreateWaitTimer");
}

/* 6. src/p2_web_ext.cpp: bcp47langs.dll Append/Get/RemoveUserLanguageInputMethods */
static void test_p2_web_ext(void)
{
    HMODULE hbcp = LoadLibraryA("bcp47langs.dll");
    HMODULE hcb  = LoadLibraryA("combase.dll");
    CHECK(hbcp != NULL && hcb != NULL, "LoadLibraryA(bcp47langs/combase)");
    if (!hbcp || !hcb) return;
    typedef HRESULT (WINAPI *fn_wcs)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *fn_wds)(void *);
    typedef const WCHAR *(WINAPI *fn_wbuf)(void *, UINT32 *);
    typedef HRESULT (WINAPI *fn_app)(void *, void *);
    typedef HRESULT (WINAPI *fn_get)(void *, WCHAR, void **);
    typedef HRESULT (WINAPI *fn_rem)(void *, void *);
    fn_wcs pWcs = (fn_wcs)(void *)GetProcAddress(hcb, "WindowsCreateString");
    fn_wds pWds = (fn_wds)(void *)GetProcAddress(hcb, "WindowsDeleteString");
    fn_wbuf pWbuf = (fn_wbuf)(void *)GetProcAddress(hcb, "WindowsGetStringRawBuffer");
    fn_app pApp = (fn_app)(void *)GetProcAddress(hbcp, "AppendUserLanguageInputMethods");
    fn_get pGet = (fn_get)(void *)GetProcAddress(hbcp, "GetUserLanguageInputMethods");
    fn_rem pRem = (fn_rem)(void *)GetProcAddress(hbcp, "RemoveUserLanguageInputMethods");
    CHECK(pWcs && pWds && pWbuf && pApp && pGet && pRem, "bcp47langs/combase exports resolved");
    if (!pWcs || !pWds || !pWbuf || !pApp || !pGet || !pRem) return;

    void *hLang = NULL, *hM1 = NULL, *hM2 = NULL, *hOut = NULL;
    pWcs(L"en-US", 5, &hLang);
    pWcs(L"0409:00000409", 13, &hM1);
    pWcs(L"0409:00020409", 13, &hM2);
    CHECK(SUCCEEDED(pApp(hLang, hM1)), "AppendUserLanguageInputMethods #1");
    CHECK(SUCCEEDED(pApp(hLang, hM2)), "AppendUserLanguageInputMethods #2");
    HRESULT hr = pGet(hLang, L';', &hOut);
    CHECK(SUCCEEDED(hr) && hOut != NULL, "GetUserLanguageInputMethods hr=0x%08lx", (unsigned long)hr);
    if (hOut) {
        UINT32 len = 0;
        const WCHAR *raw = pWbuf(hOut, &len);
        CHECK(raw && wcsstr(raw, L"0409:00020409") != NULL, "GetUserLanguageInputMethods missing appended method");
        pWds(hOut);
    }
    CHECK(SUCCEEDED(pRem(hLang, hM2)), "RemoveUserLanguageInputMethods");
    pWds(hLang); pWds(hM1); pWds(hM2);
}

/* 7. src/p2_web_ifaces.cpp: urlmon CLSID_SoftDistExt / ISoftDistExt */
typedef struct ISoftDistExtVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ProcessSoftDist)(void *, const WCHAR *, void *, void *);
    HRESULT (WINAPI *GetFirstCodeBase)(void *, WCHAR **, DWORD *);
    HRESULT (WINAPI *GetNextCodeBase)(void *, WCHAR **, DWORD *);
} ISoftDistExtVtbl_t;
typedef struct ISoftDistExt_t { ISoftDistExtVtbl_t *lpVtbl; } ISoftDistExt_t;

static void test_p2_web_ifaces(void)
{
    if (!pCoCreateInstance || !pCoTaskMemFree) return;
    static const GUID CLSID_SoftDist = { 0xB15B8DC0, 0xC7E1, 0x11D0, { 0x86,0x80,0x00,0xAA,0x00,0xBD,0xCB,0x71 } };
    static const GUID IID_ISoftDist  = { 0xB15B8DC1, 0xC7E1, 0x11D0, { 0x86,0x80,0x00,0xAA,0x00,0xBD,0xCB,0x71 } };
    ISoftDistExt_t *sd = NULL;
    HRESULT hr = pCoCreateInstance(&CLSID_SoftDist, NULL, CLSCTX_INPROC_SERVER, &IID_ISoftDist, (void **)&sd);
    CHECK(SUCCEEDED(hr) && sd != NULL, "CoCreateInstance(SoftDistExt) hr=0x%08lx", (unsigned long)hr);
    if (!sd) return;
    hr = sd->lpVtbl->ProcessSoftDist(sd, L"https://example.invalid/app.cdf", NULL, NULL);
    CHECK(SUCCEEDED(hr), "ProcessSoftDist hr=0x%08lx", (unsigned long)hr);
    WCHAR *cb = NULL;
    DWORD maxsz = 0;
    hr = sd->lpVtbl->GetFirstCodeBase(sd, &cb, &maxsz);
    CHECK(SUCCEEDED(hr) && cb && wcscmp(cb, L"https://example.invalid/app.cdf") == 0,
          "GetFirstCodeBase hr=0x%08lx", (unsigned long)hr);
    if (cb) pCoTaskMemFree(cb);
    WCHAR *cb2 = NULL;
    hr = sd->lpVtbl->GetNextCodeBase(sd, &cb2, &maxsz);
    CHECK(hr == S_FALSE && cb2 == NULL, "GetNextCodeBase expected S_FALSE got 0x%08lx", (unsigned long)hr);
    sd->lpVtbl->Release(sd);
}

/* 8. src/p3_nobuiltin_c.cpp: npptools.dll CreateBlob / SetStringInBlob / GetStringFromBlob / DestroyBlob */
static void test_p3_nobuiltin_c(void)
{
    HMODULE h = LoadLibraryA("npptools.dll");
    CHECK(h != NULL, "LoadLibraryA(npptools.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *fn_cb)(void **);
    typedef DWORD (WINAPI *fn_db)(void *);
    typedef DWORD (WINAPI *fn_set)(void *, const char *, const char *, const char *, const char *);
    typedef DWORD (WINAPI *fn_get)(void *, const char *, const char *, const char *, const char **);
    fn_cb pCb = (fn_cb)(void *)GetProcAddress(h, "CreateBlob");
    fn_db pDb = (fn_db)(void *)GetProcAddress(h, "DestroyBlob");
    fn_set pSet = (fn_set)(void *)GetProcAddress(h, "SetStringInBlob");
    fn_get pGet = (fn_get)(void *)GetProcAddress(h, "GetStringFromBlob");
    CHECK(pCb && pDb && pSet && pGet, "npptools blob exports resolved");
    if (!pCb || !pDb || !pSet || !pGet) return;

    void *blob = NULL;
    DWORD r = pCb(&blob);
    CHECK(r == 0 && blob != NULL, "CreateBlob r=%lu", (unsigned long)r);
    if (r == 0 && blob) {
        CHECK(pSet(blob, "OwnerA", "Cat1", "Tag1", "Val1") == 0, "SetStringInBlob #1");
        CHECK(pSet(blob, "OwnerA", "Cat1", "Tag1", "Val2") == 0, "SetStringInBlob overwrite");
        CHECK(pSet(blob, "OwnerA", "Cat1", "Tag2", "Other") == 0, "SetStringInBlob #2");
        const char *got = NULL;
        CHECK(pGet(blob, "OwnerA", "Cat1", "Tag1", &got) == 0 && got && strcmp(got, "Val2") == 0,
              "GetStringFromBlob mismatch");
        pDb(blob);
    }
}

/* 9. src/p3_adsldpc.cpp: adsldpc.dll ADsCreate/Write/DeleteAttributeDefinition + ClassDefinition */
static void test_p3_adsldpc(void)
{
    HMODULE h = LoadLibraryA("adsldpc.dll");
    CHECK(h != NULL, "LoadLibraryA(adsldpc.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_def)(const WCHAR *, const void *);
    typedef HRESULT (WINAPI *fn_del)(const WCHAR *);
    fn_def pCA = (fn_def)(void *)GetProcAddress(h, "ADsCreateAttributeDefinition");
    fn_def pWA = (fn_def)(void *)GetProcAddress(h, "ADsWriteAttributeDefinition");
    fn_del pDA = (fn_del)(void *)GetProcAddress(h, "ADsDeleteAttributeDefinition");
    fn_def pCC = (fn_def)(void *)GetProcAddress(h, "ADsCreateClassDefinition");
    fn_del pDC = (fn_del)(void *)GetProcAddress(h, "ADsDeleteClassDefinition");
    CHECK(pCA && pWA && pDA && pCC && pDC, "adsldpc schema exports resolved");
    if (!pCA || !pWA || !pDA || !pCC || !pDC) return;
    DWORD dummy[16] = {0};
    CHECK(SUCCEEDED(pCA(L"t4bCustomAttr", dummy)), "ADsCreateAttributeDefinition");
    CHECK(SUCCEEDED(pWA(L"t4bCustomAttr", dummy)), "ADsWriteAttributeDefinition");
    CHECK(SUCCEEDED(pDA(L"t4bCustomAttr")), "ADsDeleteAttributeDefinition");
    CHECK(SUCCEEDED(pCC(L"t4bCustomClass", dummy)), "ADsCreateClassDefinition");
    CHECK(SUCCEEDED(pDC(L"t4bCustomClass")), "ADsDeleteClassDefinition");
}

/* 10. src/p3_nobuiltin_b.cpp: netcfgx.dll LanaCfgFromCommandArgs */
static void test_p3_nobuiltin_b(void)
{
    HMODULE h = LoadLibraryA("netcfgx.dll");
    CHECK(h != NULL, "LoadLibraryA(netcfgx.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_lana)(const WCHAR *);
    fn_lana pLana = (fn_lana)(void *)GetProcAddress(h, "LanaCfgFromCommandArgs");
    CHECK(pLana != NULL, "LanaCfgFromCommandArgs resolved");
    if (!pLana) return;
    CHECK(SUCCEEDED(pLana(L"showlanapaths")), "LanaCfgFromCommandArgs #1");
    CHECK(SUCCEEDED(pLana(L"setlananumber 1 2")), "LanaCfgFromCommandArgs #2");
}

/* 11. src/p4_tail_w4.cpp: atmlib.dll ATMAddFontW / ATMRemoveFontW */
static void test_p4_tail_w4(void)
{
    HMODULE h = LoadLibraryA("atmlib.dll");
    CHECK(h != NULL, "LoadLibraryA(atmlib.dll)");
    if (!h) return;
    typedef int (WINAPI *fn_add)(LPCWSTR, LPCWSTR, int);
    typedef int (WINAPI *fn_rem)(LPCWSTR, int);
    fn_add pAdd = (fn_add)(void *)GetProcAddress(h, "ATMAddFontW");
    fn_rem pRem = (fn_rem)(void *)GetProcAddress(h, "ATMRemoveFontW");
    CHECK(pAdd && pRem, "atmlib exports resolved");
    if (!pAdd || !pRem) return;
    int r = pAdd(L"C:\\t4b_font.pfm", L"C:\\t4b_font.pfb", 1);
    CHECK(r == 0, "ATMAddFontW r=%d (expected ATM_NOERR=0)", r);
    pRem(L"t4b_font", 0);
}

/* 12. src/p3_nobuiltin_a.cpp: wdscore.dll StartMajorTask/EndMajorTask + regapi.dll RegOpenServerW/RegCloseServer */
static void test_p3_nobuiltin_a(void)
{
    HMODULE hwds = LoadLibraryA("wdscore.dll");
    CHECK(hwds != NULL, "LoadLibraryA(wdscore.dll)");
    if (hwds) {
        typedef BOOL (WINAPI *fn_log_init)(HMODULE, DWORD, const WCHAR *);
        typedef BOOL (WINAPI *fn_log_destroy)(void);
        typedef BOOL (WINAPI *fn_sm)(const WCHAR *);
        typedef BOOL (WINAPI *fn_em)(void);
        fn_log_init pLi = (fn_log_init)(void *)GetProcAddress(hwds, "WdsSetupLogInit");
        fn_log_destroy pLd = (fn_log_destroy)(void *)GetProcAddress(hwds, "WdsSetupLogDestroy");
        fn_sm pSm = (fn_sm)(void *)GetProcAddress(hwds, "StartMajorTask");
        fn_em pEm = (fn_em)(void *)GetProcAddress(hwds, "EndMajorTask");
        CHECK(pLi && pLd && pSm && pEm, "wdscore task exports resolved");
        if (pLi && pLd && pSm && pEm) {
            CHECK(pLi(NULL, 0, NULL), "WdsSetupLogInit");
            CHECK(pSm(L"T4BMajorTask"), "StartMajorTask");
            CHECK(pEm(), "EndMajorTask");
            CHECK(pLd(), "WdsSetupLogDestroy");
        }
    }
    HMODULE hreg = LoadLibraryA("regapi.dll");
    CHECK(hreg != NULL, "LoadLibraryA(regapi.dll)");
    if (hreg) {
        typedef HANDLE (WINAPI *fn_open)(const WCHAR *);
        typedef DWORD  (WINAPI *fn_close)(HANDLE);
        fn_open pOpen = (fn_open)(void *)GetProcAddress(hreg, "RegOpenServerW");
        fn_close pClose = (fn_close)(void *)GetProcAddress(hreg, "RegCloseServer");
        CHECK(pOpen && pClose, "regapi exports resolved");
        if (pOpen && pClose) {
            HANDLE s = pOpen(NULL);
            CHECK(s != NULL, "RegOpenServerW");
            if (s) CHECK(pClose(s) == ERROR_SUCCESS, "RegCloseServer");
        }
    }
}

/* 13. src/p3_kernel_sat.cpp: winsta.dll WinStationOpenServerW + srclient.dll SRSetRestorePointW */
#pragma pack(push, 1)
typedef struct {
    DWORD   dwEventType;
    DWORD   dwRestorePtType;
    int64_t llSequenceNumber;
    WCHAR   szDescription[256];
} MY_RESTOREPOINTINFOW;
typedef struct {
    DWORD   nStatus;
    int64_t llSequenceNumber;
} MY_STATEMGRSTATUS;
#pragma pack(pop)

static void test_p3_kernel_sat(void)
{
    HMODULE hws = LoadLibraryA("winsta.dll");
    CHECK(hws != NULL, "LoadLibraryA(winsta.dll)");
    if (hws) {
        typedef HANDLE  (WINAPI *fn_open)(const WCHAR *);
        typedef BOOLEAN (WINAPI *fn_close)(HANDLE);
        fn_open pOpen = (fn_open)(void *)GetProcAddress(hws, "WinStationOpenServerW");
        fn_close pClose = (fn_close)(void *)GetProcAddress(hws, "WinStationCloseServer");
        CHECK(pOpen && pClose, "winsta exports resolved");
        if (pOpen && pClose) {
            HANDLE s = pOpen(L"LOCALHOST");
            CHECK(s != NULL, "WinStationOpenServerW");
            if (s) CHECK(pClose(s), "WinStationCloseServer");
        }
    }
    HMODULE hsr = LoadLibraryA("srclient.dll");
    CHECK(hsr != NULL, "LoadLibraryA(srclient.dll)");
    if (hsr) {
        typedef BOOL (WINAPI *fn_sr)(MY_RESTOREPOINTINFOW *, MY_STATEMGRSTATUS *);
        fn_sr pSr = (fn_sr)(void *)GetProcAddress(hsr, "SRSetRestorePointW");
        CHECK(pSr != NULL, "SRSetRestorePointW resolved");
        if (pSr) {
            MY_RESTOREPOINTINFOW info;
            MY_STATEMGRSTATUS st;
            memset(&info, 0, sizeof(info));
            memset(&st, 0, sizeof(st));
            info.dwEventType = 100; /* BEGIN_SYSTEM_CHANGE */
            info.dwRestorePtType = 0;
            wcscpy(info.szDescription, L"T4B Restore Point");
            CHECK(pSr(&info, &st) && st.nStatus == ERROR_SUCCESS && st.llSequenceNumber > 0,
                  "SRSetRestorePointW begin st=%lu seq=%lld", (unsigned long)st.nStatus, (long long)st.llSequenceNumber);
            info.dwEventType = 101; /* END_SYSTEM_CHANGE */
            info.llSequenceNumber = st.llSequenceNumber;
            CHECK(pSr(&info, &st) && st.nStatus == ERROR_SUCCESS, "SRSetRestorePointW end st=%lu", (unsigned long)st.nStatus);
        }
    }
}

/* 14. src/p123_com_classes.cpp: activeds CLSID_Pathname / IADsPathname */
typedef struct IADsPathnameVtbl_t {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetTypeInfoCount)(void *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(void *, UINT, LCID, void **);
    HRESULT (WINAPI *GetIDsOfNames)(void *, const GUID *, WCHAR **, UINT, LCID, LONG *);
    HRESULT (WINAPI *Invoke)(void *, LONG, const GUID *, LCID, WORD, void *, void *, void *, UINT *);
    HRESULT (WINAPI *Set)(void *, WCHAR *, LONG);
    HRESULT (WINAPI *SetDisplayType)(void *, LONG);
    HRESULT (WINAPI *Retrieve)(void *, LONG, WCHAR **);
    HRESULT (WINAPI *GetNumElements)(void *, LONG *);
    HRESULT (WINAPI *GetElement)(void *, LONG, WCHAR **);
    HRESULT (WINAPI *AddLeafElement)(void *, WCHAR *);
    HRESULT (WINAPI *RemoveLeafElement)(void *);
    HRESULT (WINAPI *CopyPath)(void *, void **);
} IADsPathnameVtbl_t;
typedef struct IADsPathname_t { IADsPathnameVtbl_t *lpVtbl; } IADsPathname_t;

static void test_p123_com_classes(void)
{
    if (!pCoCreateInstance || !pSysAllocString || !pSysFreeString) return;
    static const GUID CLSID_Pathname  = { 0x080D0D78, 0xF421, 0x11D0, { 0xA3,0x6E,0x00,0xC0,0x4F,0xB9,0x50,0xDC } };
    static const GUID IID_IADsPath    = { 0xD592AED4, 0xF420, 0x11D0, { 0xA3,0x6E,0x00,0xC0,0x4F,0xB9,0x50,0xDC } };
    IADsPathname_t *pn = NULL;
    HRESULT hr = pCoCreateInstance(&CLSID_Pathname, NULL, CLSCTX_INPROC_SERVER, &IID_IADsPath, (void **)&pn);
    CHECK(SUCCEEDED(hr) && pn != NULL, "CoCreateInstance(Pathname) hr=0x%08lx", (unsigned long)hr);
    if (!pn) return;

    WCHAR *bIn = pSysAllocString(L"LDAP://srv/CN=Users,DC=test,DC=local");
    WCHAR *bLeaf = pSysAllocString(L"CN=Alice");
    CHECK(SUCCEEDED(pn->lpVtbl->Set(pn, bIn, 1)), "IADsPathname::Set");
    CHECK(SUCCEEDED(pn->lpVtbl->AddLeafElement(pn, bLeaf)), "IADsPathname::AddLeafElement");

    LONG cnt = 0;
    CHECK(SUCCEEDED(pn->lpVtbl->GetNumElements(pn, &cnt)) && cnt == 4, "GetNumElements=%ld", (long)cnt);
    WCHAR *bOut = NULL;
    CHECK(SUCCEEDED(pn->lpVtbl->Retrieve(pn, 5, &bOut)) && bOut && wcsstr(bOut, L"CN=Alice") != NULL,
          "IADsPathname::Retrieve");
    if (bOut) pSysFreeString(bOut);

    void *dispCopy = NULL;
    CHECK(SUCCEEDED(pn->lpVtbl->CopyPath(pn, &dispCopy)) && dispCopy != NULL, "IADsPathname::CopyPath");
    if (dispCopy) {
        IADsPathname_t *pn2 = NULL;
        hr = ((IADsPathname_t *)dispCopy)->lpVtbl->QueryInterface(dispCopy, &IID_IADsPath, (void **)&pn2);
        CHECK(SUCCEEDED(hr) && pn2 != NULL, "CopyPath QI IADsPathname");
        if (pn2) {
            LONG cnt2 = 0;
            CHECK(SUCCEEDED(pn2->lpVtbl->GetNumElements(pn2, &cnt2)) && cnt2 == 4, "CopyPath GetNumElements=%ld", (long)cnt2);
            pn2->lpVtbl->Release(pn2);
        }
        ((IADsPathname_t *)dispCopy)->lpVtbl->Release(dispCopy);
    }

    CHECK(SUCCEEDED(pn->lpVtbl->RemoveLeafElement(pn)), "IADsPathname::RemoveLeafElement");
    pSysFreeString(bIn);
    pSysFreeString(bLeaf);
    pn->lpVtbl->Release(pn);
}

/* 15. src/p4_satellites.cpp: ctl3d32, cryptdll CDBuildVect, rtutils TraceRegisterExW */
static void test_p4_satellites(void)
{
    HMODULE hctl = LoadLibraryA("ctl3d32.dll");
    CHECK(hctl != NULL, "LoadLibraryA(ctl3d32.dll)");
    if (hctl) {
        typedef BOOL (WINAPI *fn_reg)(HINSTANCE);
        fn_reg pReg = (fn_reg)(void *)GetProcAddress(hctl, "Ctl3dRegister");
        fn_reg pUnreg = (fn_reg)(void *)GetProcAddress(hctl, "Ctl3dUnregister");
        CHECK(pReg && pUnreg, "ctl3d32 exports resolved");
        if (pReg && pUnreg) {
            HINSTANCE hi = GetModuleHandleA(NULL);
            CHECK(pReg(hi), "Ctl3dRegister");
            CHECK(pUnreg(hi), "Ctl3dUnregister");
        }
    }
    HMODULE hcd = LoadLibraryA("cryptdll.dll");
    CHECK(hcd != NULL, "LoadLibraryA(cryptdll.dll)");
    if (hcd) {
        typedef LONG (WINAPI *fn_bv)(ULONG *, ULONG *);
        fn_bv pBv = (fn_bv)(void *)GetProcAddress(hcd, "CDBuildVect");
        CHECK(pBv != NULL, "CDBuildVect resolved");
        if (pBv) {
            ULONG cnt = 0;
            LONG st = pBv(&cnt, NULL);
            CHECK(st == 0 && cnt > 0, "CDBuildVect size query st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
            if (cnt > 0 && cnt <= 64) {
                ULONG etypes[64] = {0};
                st = pBv(&cnt, etypes);
                CHECK(st == 0 && cnt > 0, "CDBuildVect fill st=0x%lx cnt=%lu", (unsigned long)st, (unsigned long)cnt);
            }
        }
    }
    HMODULE hrt = LoadLibraryA("rtutils.dll");
    if (hrt) {
        typedef DWORD (WINAPI *fn_treg)(LPCWSTR, DWORD);
        typedef DWORD (WINAPI *fn_tdereg)(DWORD);
        fn_treg pTreg = (fn_treg)(void *)GetProcAddress(hrt, "TraceRegisterExW");
        fn_tdereg pTdereg = (fn_tdereg)(void *)GetProcAddress(hrt, "TraceDeregisterW");
        CHECK(pTreg && pTdereg, "rtutils trace exports resolved");
        if (pTreg && pTdereg) {
            DWORD tid = pTreg(L"T4BTraceCaller", 0);
            CHECK(tid != 0 && tid != (DWORD)-1, "TraceRegisterExW tid=%lu", (unsigned long)tid);
            if (tid && tid != (DWORD)-1) pTdereg(tid);
        }
    }
}

int main(void)
{
    HMODULE hole32 = LoadLibraryA("ole32.dll");
    HMODULE holeaut = LoadLibraryA("oleaut32.dll");
    fn_CoInitEx pCoInit = hole32 ? (fn_CoInitEx)(void *)GetProcAddress(hole32, "CoInitializeEx") : NULL;
    fn_CoUninit pCoUninit = hole32 ? (fn_CoUninit)(void *)GetProcAddress(hole32, "CoUninitialize") : NULL;
    pCoCreateInstance = hole32 ? (fn_CoCreateInstance)(void *)GetProcAddress(hole32, "CoCreateInstance") : NULL;
    pCoTaskMemFree = hole32 ? (fn_CoTaskMemFree)(void *)GetProcAddress(hole32, "CoTaskMemFree") : NULL;
    pSysAllocString = holeaut ? (fn_SysAllocString)(void *)GetProcAddress(holeaut, "SysAllocString") : NULL;
    pSysFreeString = holeaut ? (fn_SysFreeString)(void *)GetProcAddress(holeaut, "SysFreeString") : NULL;
    CHECK(pCoInit && pCoUninit && pCoCreateInstance && pCoTaskMemFree && pSysAllocString && pSysFreeString,
          "COM runtime helpers resolved");
    if (pCoInit) pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);

    test_p4_tail_w2();
    test_p4_doc_satellites();
    test_p2_security_ext();
    test_p3_com_sat();
    test_p4_tail_w1();
    test_p2_web_ext();
    test_p2_web_ifaces();
    test_p3_nobuiltin_c();
    test_p3_adsldpc();
    test_p3_nobuiltin_b();
    test_p4_tail_w4();
    test_p3_nobuiltin_a();
    test_p3_kernel_sat();
    test_p123_com_classes();
    test_p4_satellites();

    if (pCoUninit) pCoUninit();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_SIB_STL_T4B_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_STL_T4B_1440 OK\n");
    return 0;
}
