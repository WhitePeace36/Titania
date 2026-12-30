/*
 * Regression tests for Wave 1440 (P2 TOCTOU / limits / spin):
 *   1. H47-AV-09 (src/p4_doc_satellites.cpp):
 *      - Fault-safe guest reads/writes & leak-free handle rollback under concurrent
 *        VirtualProtect PAGE_READWRITE <-> PAGE_READONLY/PAGE_NOACCESS TOCTOU races
 *        across msdrm.dll and rasdlg.dll exports (verified by msdrm DllCanUnloadNow == S_OK).
 *   2. H47-UNI-08 remaining (src/p2_web_mshtml_classes.cpp):
 *      - CLSID_CUri IPersistStream::Load accepts > 32 serialized IUri properties (48 props)
 *        and rejects truncated streams claiming huge prop_count cleanly with E_FAIL.
 *   3. H46-SPN-11 (src/debugapi.cpp, src/ntdll_proc_rtl.cpp):
 *      - AlertWakeGuard::disarm bounded backoff under concurrent QueueUserAPC wakeups
 *        on NtWaitForDebugEvent(Alertable=TRUE).
 *      - rcu_wait_lookups_quiesce bounded FUTEX_WAIT_PRIVATE backoff under concurrent
 *        RtlRcuAllocate / RtlRcuReadLock / RtlRcuReadUnlock / RtlRcuFree contention.
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%d]: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H47-AV-09: msdrm.dll & rasdlg.dll TOCTOU + rollback ---- */

typedef ULONG DRMHANDLE_T;
typedef ULONG DRMENVHANDLE_T;
typedef ULONG DRMPUBHANDLE_T;
typedef ULONG DRMQUERYHANDLE_T;

typedef struct {
    UINT  uStructVersion;
    DWORD dwVersion[4];
    WCHAR wszHierarchy[256];
    WCHAR wszProductId[256];
    WCHAR wszProductDescription[256];
} DRM_CLIENT_VERSION_INFO_T;

#pragma pack(push, 4)
typedef struct {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    LONG      xDlg;
    LONG      yDlg;
    WCHAR     szEntry[257];
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
} RASENTRYDLGW_T;

typedef struct {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    LONG      xDlg;
    LONG      yDlg;
    DWORD     dwSubEntry;
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
} RASDIALDLG_T;

typedef struct {
    DWORD     dwSize;
    HWND      hwndOwner;
    DWORD     dwFlags;
    LONG      xDlg;
    LONG      yDlg;
    ULONG_PTR dwCallbackId;
    void     *pCallback;
    DWORD     dwError;
    ULONG_PTR reserved;
    ULONG_PTR reserved2;
} RASPBDLGW_T;
#pragma pack(pop)

typedef HRESULT (WINAPI *fn_DRMGetClientVersion)(DRM_CLIENT_VERSION_INFO_T *);
typedef HRESULT (WINAPI *fn_DRMInitEnvironment)(UINT, UINT, WCHAR *, WCHAR *, WCHAR *, DRMENVHANDLE_T *, DRMHANDLE_T *);
typedef HRESULT (WINAPI *fn_DRMCloseEnvironmentHandle)(DRMENVHANDLE_T);
typedef HRESULT (WINAPI *fn_DRMCloseHandle)(DRMHANDLE_T);
typedef HRESULT (WINAPI *fn_DRMDuplicateEnvironmentHandle)(DRMENVHANDLE_T, DRMENVHANDLE_T *);
typedef HRESULT (WINAPI *fn_DRMGetEnvironmentInfo)(DRMENVHANDLE_T, WCHAR *, UINT *, UINT *, BYTE *);
typedef HRESULT (WINAPI *fn_DRMGetTime)(DRMENVHANDLE_T, UINT, SYSTEMTIME *);
typedef HRESULT (WINAPI *fn_DRMGetProcAddress)(DRMHANDLE_T, WCHAR *, void **);
typedef HRESULT (WINAPI *fn_DRMCreateUser)(WCHAR *, WCHAR *, WCHAR *, DRMPUBHANDLE_T *);
typedef HRESULT (WINAPI *fn_DRMGetUserInfo)(DRMPUBHANDLE_T, UINT *, WCHAR *, UINT *, WCHAR *, UINT *, WCHAR *);
typedef HRESULT (WINAPI *fn_DRMClosePubHandle)(DRMPUBHANDLE_T);
typedef HRESULT (WINAPI *fn_DRMCreateRight)(WCHAR *, SYSTEMTIME *, SYSTEMTIME *, UINT, WCHAR **, WCHAR **, DRMPUBHANDLE_T *);
typedef HRESULT (WINAPI *fn_DRMGetRightInfo)(DRMPUBHANDLE_T, UINT *, WCHAR *, SYSTEMTIME *, SYSTEMTIME *);
typedef HRESULT (WINAPI *fn_DRMCreateIssuanceLicense)(SYSTEMTIME *, SYSTEMTIME *, WCHAR *, WCHAR *, DRMPUBHANDLE_T, WCHAR *, DRMHANDLE_T, DRMPUBHANDLE_T *);
typedef HRESULT (WINAPI *fn_DRMGetIssuanceLicenseInfo)(DRMPUBHANDLE_T, SYSTEMTIME *, SYSTEMTIME *, UINT, UINT *, WCHAR *, UINT *, WCHAR *, DRMPUBHANDLE_T *, BOOL *);
typedef HRESULT (WINAPI *fn_DRMParseUnboundLicense)(WCHAR *, DRMQUERYHANDLE_T *);
typedef HRESULT (WINAPI *fn_DRMCloseQueryHandle)(DRMQUERYHANDLE_T);
typedef HRESULT (WINAPI *fn_DRMGetUnboundLicenseAttributeCount)(DRMQUERYHANDLE_T, WCHAR *, UINT *);
typedef HRESULT (WINAPI *fn_DRMGetUnboundLicenseAttribute)(DRMQUERYHANDLE_T, WCHAR *, UINT, UINT *, UINT *, BYTE *);
typedef HRESULT (WINAPI *fn_DRMEncode)(WCHAR *, UINT, BYTE *, UINT *, WCHAR *);
typedef HRESULT (WINAPI *fn_DRMDecode)(WCHAR *, WCHAR *, UINT *, BYTE *);
typedef HRESULT (WINAPI *fn_DllCanUnloadNow)(void);

typedef BOOL  (WINAPI *fn_RasEntryDlgW)(WCHAR *, WCHAR *, RASENTRYDLGW_T *);
typedef BOOL  (WINAPI *fn_RasDialDlgW)(WCHAR *, WCHAR *, WCHAR *, RASDIALDLG_T *);
typedef BOOL  (WINAPI *fn_RasPhonebookDlgW)(WCHAR *, WCHAR *, RASPBDLGW_T *);
typedef BOOL  (WINAPI *fn_RasAutodialQueryDlgW)(HWND, const WCHAR *, WCHAR *, DWORD, DWORD *);
typedef DWORD (WINAPI *fn_RasSrvIsServiceRunning)(BOOL *);
typedef DWORD (WINAPI *fn_RasSrvEnumConnections)(void *, DWORD *, DWORD *);
typedef DWORD (WINAPI *fn_RasWizGetSuggestedEntryName)(DWORD, void *, WCHAR *);
typedef DWORD (WINAPI *fn_RasWizGetUserInputConnectionName)(void *, WCHAR *);

typedef struct {
    void *page;
    volatile LONG stop;
    int use_noaccess;
} ProtFlipCtx;

static DWORD WINAPI prot_flip_thread(void *arg)
{
    ProtFlipCtx *ctx = (ProtFlipCtx *)arg;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, ctx->use_noaccess ? PAGE_NOACCESS : PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void test_h47_av09_msdrm_rasdlg(void)
{
    HMODULE hm = LoadLibraryA("msdrm.dll");
    HMODULE hr = LoadLibraryA("rasdlg.dll");
    CHECK(hm != NULL, "LoadLibraryA(msdrm.dll)");
    CHECK(hr != NULL, "LoadLibraryA(rasdlg.dll)");
    if (!hm || !hr) return;

    fn_DRMGetClientVersion pGetVer = (fn_DRMGetClientVersion)GetProcAddress(hm, "DRMGetClientVersion");
    fn_DRMInitEnvironment pInitEnv = (fn_DRMInitEnvironment)GetProcAddress(hm, "DRMInitEnvironment");
    fn_DRMCloseEnvironmentHandle pCloseEnv = (fn_DRMCloseEnvironmentHandle)GetProcAddress(hm, "DRMCloseEnvironmentHandle");
    fn_DRMCloseHandle pCloseH = (fn_DRMCloseHandle)GetProcAddress(hm, "DRMCloseHandle");
    fn_DRMDuplicateEnvironmentHandle pDupEnv = (fn_DRMDuplicateEnvironmentHandle)GetProcAddress(hm, "DRMDuplicateEnvironmentHandle");
    fn_DRMGetEnvironmentInfo pGetEnvInfo = (fn_DRMGetEnvironmentInfo)GetProcAddress(hm, "DRMGetEnvironmentInfo");
    fn_DRMGetTime pGetTime = (fn_DRMGetTime)GetProcAddress(hm, "DRMGetTime");
    fn_DRMGetProcAddress pDrmGetProc = (fn_DRMGetProcAddress)GetProcAddress(hm, "DRMGetProcAddress");
    fn_DRMCreateUser pCreateUser = (fn_DRMCreateUser)GetProcAddress(hm, "DRMCreateUser");
    fn_DRMGetUserInfo pGetUserInfo = (fn_DRMGetUserInfo)GetProcAddress(hm, "DRMGetUserInfo");
    fn_DRMClosePubHandle pClosePub = (fn_DRMClosePubHandle)GetProcAddress(hm, "DRMClosePubHandle");
    fn_DRMCreateRight pCreateRight = (fn_DRMCreateRight)GetProcAddress(hm, "DRMCreateRight");
    fn_DRMGetRightInfo pGetRightInfo = (fn_DRMGetRightInfo)GetProcAddress(hm, "DRMGetRightInfo");
    fn_DRMCreateIssuanceLicense pCreateIL = (fn_DRMCreateIssuanceLicense)GetProcAddress(hm, "DRMCreateIssuanceLicense");
    fn_DRMGetIssuanceLicenseInfo pGetILInfo = (fn_DRMGetIssuanceLicenseInfo)GetProcAddress(hm, "DRMGetIssuanceLicenseInfo");
    fn_DRMParseUnboundLicense pParseUnbound = (fn_DRMParseUnboundLicense)GetProcAddress(hm, "DRMParseUnboundLicense");
    fn_DRMCloseQueryHandle pCloseQ = (fn_DRMCloseQueryHandle)GetProcAddress(hm, "DRMCloseQueryHandle");
    fn_DRMGetUnboundLicenseAttributeCount pGetAttrCnt = (fn_DRMGetUnboundLicenseAttributeCount)GetProcAddress(hm, "DRMGetUnboundLicenseAttributeCount");
    fn_DRMGetUnboundLicenseAttribute pGetAttr = (fn_DRMGetUnboundLicenseAttribute)GetProcAddress(hm, "DRMGetUnboundLicenseAttribute");
    fn_DRMEncode pEncode = (fn_DRMEncode)GetProcAddress(hm, "DRMEncode");
    fn_DRMDecode pDecode = (fn_DRMDecode)GetProcAddress(hm, "DRMDecode");
    fn_DllCanUnloadNow pCanUnload = (fn_DllCanUnloadNow)GetProcAddress(hm, "DllCanUnloadNow");

    CHECK(pGetVer && pInitEnv && pCloseEnv && pCloseH && pDupEnv && pGetEnvInfo && pGetTime &&
          pDrmGetProc && pCreateUser && pGetUserInfo && pClosePub && pCreateRight && pGetRightInfo &&
          pCreateIL && pGetILInfo && pParseUnbound && pCloseQ && pGetAttrCnt && pGetAttr &&
          pEncode && pDecode && pCanUnload, "msdrm exports resolved");

    /* Baseline functional check + leak-free cleanup */
    DRM_CLIENT_VERSION_INFO_T vi;
    memset(&vi, 0, sizeof(vi));
    vi.uStructVersion = 1;
    CHECK(pGetVer(&vi) == S_OK && vi.dwVersion[0] == 10, "DRMGetClientVersion baseline");

    DRMENVHANDLE_T hEnv = 0;
    DRMHANDLE_T hLib = 0;
    CHECK(pInitEnv(0, 0, NULL, L"man", L"mach", &hEnv, &hLib) == S_OK && hEnv && hLib, "DRMInitEnvironment baseline");

    /* Query string attribute (no vector alloc path) */
    UINT enc = 0, cb = 0;
    CHECK(pGetEnvInfo(hEnv, L"security-provider", &enc, &cb, NULL) == S_OK && enc == 1 && cb > 2,
          "DRMGetEnvironmentInfo size query enc=%u cb=%u", enc, cb);
    BYTE attrbuf[128];
    cb = sizeof(attrbuf);
    CHECK(pGetEnvInfo(hEnv, L"security-provider", &enc, &cb, attrbuf) == S_OK &&
          wcscmp((const WCHAR *)attrbuf, L"SoftwareSecRep") == 0, "DRMGetEnvironmentInfo value");

    /* Direct PAGE_READONLY rejection tests */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc ro");
    if (ro) {
        DWORD oldp = 0;
        ((DRM_CLIENT_VERSION_INFO_T *)ro)->uStructVersion = 1;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldp);
        CHECK(pGetVer((DRM_CLIENT_VERSION_INFO_T *)ro) == E_INVALIDARG, "DRMGetClientVersion RO");
        CHECK(pInitEnv(0, 0, NULL, NULL, NULL, (DRMENVHANDLE_T *)ro, &hLib) == E_INVALIDARG, "DRMInitEnvironment RO");
        CHECK(pCreateUser(L"alice", NULL, NULL, (DRMPUBHANDLE_T *)ro) == E_INVALIDARG, "DRMCreateUser RO");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Concurrent VirtualProtect TOCTOU race across msdrm APIs + verify 0 leaked handles */
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(race_page != NULL, "VirtualAlloc race_page");
    if (race_page) {
        ProtFlipCtx fctx = { race_page, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fctx, 0, NULL);
        CHECK(th != NULL, "CreateThread prot_flip msdrm");
        if (th) {
            for (int i = 0; i < 400; i++) {
                DRMENVHANDLE_T *pe = (DRMENVHANDLE_T *)race_page;
                DRMHANDLE_T *pl = (DRMHANDLE_T *)((BYTE *)race_page + 16);
                DRMENVHANDLE_T e2 = 0;
                DRMHANDLE_T l2 = 0;
                /* Race second out-pointer so handle allocation succeeds then poke can fault */
                HRESULT r = pInitEnv(0, 0, NULL, NULL, NULL, &e2, pl);
                if (SUCCEEDED(r)) {
                    pCloseEnv(e2);
                    /* Safely read l2 only after ensuring readable? Wait: pl may be RO, reading is safe! */
                    l2 = *pl;
                    pCloseH(l2);
                }
                r = pDupEnv(hEnv, pe);
                if (SUCCEEDED(r)) {
                    DRMENVHANDLE_T d = *pe;
                    pCloseEnv(d);
                }
                DRMPUBHANDLE_T *pu = (DRMPUBHANDLE_T *)((BYTE *)race_page + 32);
                r = pCreateUser(L"bob", L"bob@example.com", L"Windows", pu);
                if (SUCCEEDED(r)) {
                    DRMPUBHANDLE_T u = *pu;
                    UINT cch = 32;
                    (void)pGetUserInfo(u, &cch, (WCHAR *)((BYTE *)race_page + 64), NULL, NULL, NULL, NULL);
                    pClosePub(u);
                }
                DRMQUERYHANDLE_T *pq = (DRMQUERYHANDLE_T *)((BYTE *)race_page + 48);
                r = pParseUnbound(L"<XrML version=\"1.2\"><BODY>ok</BODY></XrML>", pq);
                if (SUCCEEDED(r)) {
                    DRMQUERYHANDLE_T q = *pq;
                    UINT cnt = 0, qenc = 0, qcb = 64;
                    (void)pGetAttrCnt(q, L"version", (UINT *)((BYTE *)race_page + 128));
                    (void)pGetAttr(q, L"version", 0, (UINT *)((BYTE *)race_page + 132), &qcb, (BYTE *)race_page + 160);
                    (void)cnt; (void)qenc;
                    pCloseQ(q);
                }
                (void)pGetTime(hEnv, 0, (SYSTEMTIME *)((BYTE *)race_page + 256));
                (void)pDrmGetProc(hLib, L"DRMRepair", (void **)((BYTE *)race_page + 288));
                UINT elen = 64;
                BYTE raw[4] = { 'A', 'B', 'C', 'D' };
                (void)pEncode(L"base64", 4, raw, &elen, (WCHAR *)((BYTE *)race_page + 320));
                UINT dlen = 64;
                (void)pDecode(L"base64", L"QUJDRA==", &dlen, (BYTE *)race_page + 512);
                DRM_CLIENT_VERSION_INFO_T *pvi = (DRM_CLIENT_VERSION_INFO_T *)((BYTE *)race_page + 1024);
                (void)pGetVer(pvi);
            }
            InterlockedExchange(&fctx.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }
        VirtualFree(race_page, 0, MEM_RELEASE);
    }

    CHECK(pCloseEnv(hEnv) == S_OK, "DRMCloseEnvironmentHandle");
    CHECK(pCloseH(hLib) == S_OK, "DRMCloseHandle");
    /* If ANY handle leaked on a faulting tt_poke_copy rollback, DllCanUnloadNow returns S_FALSE! */
    CHECK(pCanUnload() == S_OK, "msdrm DllCanUnloadNow == S_OK (zero leaked handles after TOCTOU races)");

    /* rasdlg.dll TOCTOU stress */
    fn_RasEntryDlgW pEntryDlgW = (fn_RasEntryDlgW)GetProcAddress(hr, "RasEntryDlgW");
    fn_RasDialDlgW pDialDlgW = (fn_RasDialDlgW)GetProcAddress(hr, "RasDialDlgW");
    fn_RasPhonebookDlgW pPbDlgW = (fn_RasPhonebookDlgW)GetProcAddress(hr, "RasPhonebookDlgW");
    fn_RasAutodialQueryDlgW pAdDlgW = (fn_RasAutodialQueryDlgW)GetProcAddress(hr, "RasAutodialQueryDlgW");
    fn_RasSrvIsServiceRunning pSrvRun = (fn_RasSrvIsServiceRunning)GetProcAddress(hr, "RasSrvIsServiceRunning");
    fn_RasSrvEnumConnections pSrvEnum = (fn_RasSrvEnumConnections)GetProcAddress(hr, "RasSrvEnumConnections");
    fn_RasWizGetSuggestedEntryName pWizSug = (fn_RasWizGetSuggestedEntryName)GetProcAddress(hr, "RasWizGetSuggestedEntryName");
    fn_RasWizGetUserInputConnectionName pWizUsr = (fn_RasWizGetUserInputConnectionName)GetProcAddress(hr, "RasWizGetUserInputConnectionName");
    CHECK(pEntryDlgW && pDialDlgW && pPbDlgW && pAdDlgW && pSrvRun && pSrvEnum && pWizSug && pWizUsr,
          "rasdlg exports resolved");

    void *rpage = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(rpage != NULL, "VirtualAlloc rpage");
    if (rpage) {
        RASENTRYDLGW_T *ed = (RASENTRYDLGW_T *)rpage;
        RASDIALDLG_T *dd = (RASDIALDLG_T *)((BYTE *)rpage + 1024);
        RASPBDLGW_T *pd = (RASPBDLGW_T *)((BYTE *)rpage + 1536);
        ed->dwSize = sizeof(*ed);
        dd->dwSize = sizeof(*dd);
        pd->dwSize = sizeof(*pd);

        ProtFlipCtx fctx = { rpage, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, prot_flip_thread, &fctx, 0, NULL);
        CHECK(th != NULL, "CreateThread prot_flip rasdlg");
        if (th) {
            for (int i = 0; i < 400; i++) {
                (void)pEntryDlgW(NULL, L"MyVPN", ed);
                (void)pDialDlgW(NULL, NULL, L"555-0100", dd);
                (void)pPbDlgW(NULL, NULL, pd);
                (void)pAdDlgW(NULL, L"example.com", (WCHAR *)((BYTE *)rpage + 2048), 64, (DWORD *)((BYTE *)rpage + 2200));
                (void)pSrvRun((BOOL *)((BYTE *)rpage + 2208));
                (void)pSrvEnum(NULL, (DWORD *)((BYTE *)rpage + 2216), (DWORD *)((BYTE *)rpage + 2224));
                (void)pWizSug(2, NULL, (WCHAR *)((BYTE *)rpage + 2560));
                (void)pWizUsr(NULL, (WCHAR *)((BYTE *)rpage + 3200));
            }
            InterlockedExchange(&fctx.stop, 1);
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
        }
        VirtualFree(rpage, 0, MEM_RELEASE);
    }

    FreeLibrary(hr);
    FreeLibrary(hm);
}

/* ---- 2. H47-UNI-08: CUri IPersistStream::Load > 32 properties ---- */

static const GUID kCLSID_CUri = { 0xDF2FCE13, 0x25EC, 0x45BB, { 0x9D,0x4C,0xCE,0xCD,0x47,0xC2,0x43,0x0C } };
static const GUID kIID_IUri   = { 0xA39EE748, 0x6A27, 0x4817, { 0xA6,0xF2,0x13,0x91,0x4B,0xEF,0x58,0x90 } };

typedef struct IUriMinVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetPropertyBSTR)(void *, DWORD, BSTR *, DWORD);
} IUriMinVtbl;

typedef struct { IUriMinVtbl *lpVtbl; } IUriMin;

static void test_h47_uni08_curi_over32_props(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    IPersistStream *ps = NULL;
    hr = CoCreateInstance(&kCLSID_CUri, NULL, CLSCTX_INPROC_SERVER, &IID_IPersistStream, (void **)&ps);
    CHECK(SUCCEEDED(hr) && ps != NULL, "CoCreateInstance(CLSID_CUri) hr=0x%08lx", (unsigned long)hr);
    if (ps) {
        /* Build serialized IUri stream with 48 properties (> 32 old artificial cap) */
        IStream *stm = NULL;
        hr = CreateStreamOnHGlobal(NULL, TRUE, &stm);
        CHECK(SUCCEEDED(hr) && stm != NULL, "CreateStreamOnHGlobal");
        if (stm) {
            DWORD hdr[7] = { 1000u, 0u, 0u, 0x00000001u /* Uri_CREATE_CANONICALIZE */, 0u, 0u, 0u };
            DWORD prop_count = 48u;
            ULONG wr = 0;
            IStream_Write(stm, hdr, sizeof(hdr), &wr);
            IStream_Write(stm, &prop_count, sizeof(prop_count), &wr);
            /* 47 dummy non-RAW_URI properties */
            for (DWORD i = 0; i < 47u; i++) {
                DWORD ph[2] = { 100u + i, 4u };
                DWORD payload = i;
                IStream_Write(stm, ph, sizeof(ph), &wr);
                IStream_Write(stm, &payload, sizeof(payload), &wr);
            }
            /* 48th property: Uri_PROPERTY_RAW_URI (11) */
            static const WCHAR kUrl[] = L"https://example.com/over32";
            DWORD raw_ph[2] = { 11u, (DWORD)sizeof(kUrl) };
            IStream_Write(stm, raw_ph, sizeof(raw_ph), &wr);
            IStream_Write(stm, kUrl, sizeof(kUrl), &wr);

            LARGE_INTEGER zero = { 0 };
            IStream_Seek(stm, zero, STREAM_SEEK_SET, NULL);

            hr = IPersistStream_Load(ps, stm);
            CHECK(hr == S_OK, "CUri::Load with 48 properties (>32) hr=0x%08lx", (unsigned long)hr);

            IUriMin *uri = NULL;
            hr = IPersistStream_QueryInterface(ps, &kIID_IUri, (void **)&uri);
            CHECK(SUCCEEDED(hr) && uri != NULL, "QI IUri hr=0x%08lx", (unsigned long)hr);
            if (uri) {
                BSTR b = NULL;
                hr = uri->lpVtbl->GetPropertyBSTR(uri, 11u /* Uri_PROPERTY_RAW_URI */, &b, 0);
                CHECK(hr == S_OK && b != NULL && wcscmp(b, kUrl) == 0,
                      "CUri loaded raw URI matches (hr=0x%08lx)", (unsigned long)hr);
                if (b) SysFreeString(b);
                uri->lpVtbl->Release(uri);
            }
            IStream_Release(stm);
        }

        /* Truncated stream claiming prop_count = 1000000 must fail fast with E_FAIL */
        IStream *bad = NULL;
        if (SUCCEEDED(CreateStreamOnHGlobal(NULL, TRUE, &bad)) && bad) {
            DWORD hdr[7] = { 64u, 0, 0, 0, 0, 0, 0 };
            DWORD huge_count = 1000000u;
            ULONG wr = 0;
            IStream_Write(bad, hdr, sizeof(hdr), &wr);
            IStream_Write(bad, &huge_count, sizeof(huge_count), &wr);
            LARGE_INTEGER zero = { 0 };
            IStream_Seek(bad, zero, STREAM_SEEK_SET, NULL);
            hr = IPersistStream_Load(ps, bad);
            CHECK(hr == E_FAIL, "CUri::Load truncated huge prop_count -> E_FAIL (got 0x%08lx)", (unsigned long)hr);
            IStream_Release(bad);
        }
        IPersistStream_Release(ps);
    }
    CoUninitialize();
}

/* ---- 3. H46-SPN-11: AlertWakeGuard::disarm & rcu_wait_lookups_quiesce ---- */

typedef LONG NTSTATUS_T;
typedef NTSTATUS_T (WINAPI *fn_NtCreateDebugObject)(HANDLE *, ACCESS_MASK, void *, ULONG);
typedef NTSTATUS_T (WINAPI *fn_NtWaitForDebugEvent)(HANDLE, BOOLEAN, LARGE_INTEGER *, void *);
typedef void    *(WINAPI *fn_RtlRcuAllocate)(SIZE_T);
typedef void     (WINAPI *fn_RtlRcuFree)(void *);
typedef void    *(WINAPI *fn_RtlRcuReadLock)(void *);
typedef void     (WINAPI *fn_RtlRcuReadUnlock)(void *, void *);

static volatile LONG g_apc_hits = 0;
static void CALLBACK dummy_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc_hits);
}

typedef struct {
    HANDLE target;
    volatile LONG stop;
} ApcStormCtx;

static DWORD WINAPI apc_storm_thread(void *arg)
{
    ApcStormCtx *c = (ApcStormCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        QueueUserAPC(dummy_apc, c->target, 0);
        SwitchToThread();
    }
    return 0;
}

typedef struct {
    fn_RtlRcuReadLock pLock;
    fn_RtlRcuReadUnlock pUnlock;
    void *volatile *slots;
    volatile LONG stop;
} RcuReaderCtx;

static DWORD WINAPI rcu_reader_thread(void *arg)
{
    RcuReaderCtx *c = (RcuReaderCtx *)arg;
    unsigned i = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *d = c->slots[i & 7u];
        if (d) {
            void *tok = c->pLock(d);
            c->pUnlock(d, tok);
        }
        i++;
    }
    return 0;
}

static void test_h46_spn11_debug_and_rcu(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;

    /* (a) AlertWakeGuard::disarm race with QueueUserAPC */
    fn_NtCreateDebugObject pCreateDbg = (fn_NtCreateDebugObject)GetProcAddress(nt, "NtCreateDebugObject");
    fn_NtWaitForDebugEvent pWaitDbg = (fn_NtWaitForDebugEvent)GetProcAddress(nt, "NtWaitForDebugEvent");
    CHECK(pCreateDbg && pWaitDbg, "NtCreateDebugObject / NtWaitForDebugEvent resolved");
    if (pCreateDbg && pWaitDbg) {
        HANDLE dbg = NULL;
        NTSTATUS_T st = pCreateDbg(&dbg, 0x001F000Fu /* DEBUG_ALL_ACCESS */, NULL, 0);
        CHECK(st == 0 && dbg != NULL, "NtCreateDebugObject st=0x%08lx", (unsigned long)st);
        if (st == 0 && dbg) {
            HANDLE me = NULL;
            DuplicateHandle(GetCurrentProcess(), GetCurrentThread(),
                            GetCurrentProcess(), &me, 0, FALSE, DUPLICATE_SAME_ACCESS);
            ApcStormCtx actx = { me, 0 };
            HANDLE ath = CreateThread(NULL, 0, apc_storm_thread, &actx, 0, NULL);
            CHECK(ath != NULL, "CreateThread apc_storm");
            int got_apc = 0, got_to = 0;
            BYTE sc[256];
            for (int i = 0; i < 300; i++) {
                LARGE_INTEGER to;
                to.QuadPart = -10000; /* 1 ms */
                memset(sc, 0, sizeof(sc));
                NTSTATUS_T wr = pWaitDbg(dbg, TRUE, &to, sc);
                if (wr == 0x000000C0L /* STATUS_USER_APC */) got_apc++;
                else if (wr == 0x00000102L /* STATUS_TIMEOUT */) got_to++;
                else CHECK(0, "unexpected NtWaitForDebugEvent status 0x%08lx", (unsigned long)wr);
            }
            InterlockedExchange(&actx.stop, 1);
            if (ath) {
                WaitForSingleObject(ath, INFINITE);
                CloseHandle(ath);
            }
            /* Drain any remaining queued APCs */
            SleepEx(0, TRUE);
            if (me) CloseHandle(me);
            CloseHandle(dbg);
            CHECK(got_apc > 0 && g_apc_hits > 0, "AlertWakeGuard delivered APCs (got_apc=%d hits=%ld to=%d)",
                  got_apc, (long)g_apc_hits, got_to);
        }
    }

    /* (b) RtlRcuFree / rcu_wait_lookups_quiesce under multi-thread reader lookup contention */
    fn_RtlRcuAllocate pAlloc = (fn_RtlRcuAllocate)GetProcAddress(nt, "RtlRcuAllocate");
    fn_RtlRcuFree pFree = (fn_RtlRcuFree)GetProcAddress(nt, "RtlRcuFree");
    fn_RtlRcuReadLock pLock = (fn_RtlRcuReadLock)GetProcAddress(nt, "RtlRcuReadLock");
    fn_RtlRcuReadUnlock pUnlock = (fn_RtlRcuReadUnlock)GetProcAddress(nt, "RtlRcuReadUnlock");
    CHECK(pAlloc && pFree && pLock && pUnlock, "RtlRcu* exports resolved");
    if (pAlloc && pFree && pLock && pUnlock) {
        void *volatile slots[8] = { 0 };
        for (int i = 0; i < 8; i++) {
            slots[i] = pAlloc(64);
            CHECK(slots[i] != NULL, "RtlRcuAllocate initial %d", i);
        }
        RcuReaderCtx rctx = { pLock, pUnlock, slots, 0 };
        HANDLE readers[4] = { 0 };
        for (int t = 0; t < 4; t++) {
            readers[t] = CreateThread(NULL, 0, rcu_reader_thread, &rctx, 0, NULL);
            CHECK(readers[t] != NULL, "CreateThread rcu_reader %d", t);
        }
        /* Repeatedly allocate/free domains while readers hammer g_rcu_lookup cache stripes */
        for (int i = 0; i < 200; i++) {
            void *d = pAlloc(64);
            CHECK(d != NULL, "RtlRcuAllocate cycle %d", i);
            if (d) {
                void *tok = pLock(d);
                pUnlock(d, tok);
                pFree(d);
            }
        }
        InterlockedExchange(&rctx.stop, 1);
        for (int t = 0; t < 4; t++) {
            if (readers[t]) {
                WaitForSingleObject(readers[t], INFINITE);
                CloseHandle(readers[t]);
            }
        }
        for (int i = 0; i < 8; i++) {
            if (slots[i]) pFree(slots[i]);
        }
    }
}

int main(void)
{
    test_h47_av09_msdrm_rasdlg();
    test_h47_uni08_curi_over32_props();
    test_h46_spn11_debug_and_rcu();
    if (g_fail != 0) {
        fprintf(stderr, "TEST_H47_P2_AV09_SPN11_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H47_P2_AV09_SPN11_1440 OK\n");
    return 0;
}
