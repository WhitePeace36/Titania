/*
 * Regression test for sib-h68-cxa-guard P1/P2 fixes across 9 files:
 *   1. msxml.cpp: NodeImpl<I>::get_text without empty_ws static guard
 *   2. shcore_ext.cpp: concurrent first-touch init of scale_reg, feature_state, ras_live_map, StreamOverRas::live
 *   3. credui.cpp: concurrent first-touch init of credui_state + cached CredWriteW/GetCurrentProcess/OpenProcessToken
 *   4. licensing.cpp: cached kernel32 builtins (GetFileType, CloseHandle, WriteFile, ReadFile, SetEvent)
 *   5. shlwapi_ext.cpp: concurrent first-touch init of ml_state and sw_state
 *   6. p2_launcher_ui_classes.cpp: concurrent NSTC/ExplorerBrowser init (tv_map, NstcRegInit, EbRegInit),
 *      distinct cached lookup_api slots (no same-signature aliasing), FileOperation MoveTask empty req_name
 *   7. p3_nobuiltin_c.cpp: concurrent first-touch init of js_state, mph_reg, rnh_state, npp_state
 *   8. winrt_classes_ext.cpp: ThreadPool RunAsync (tp_worker_proc TpMtaInit), PackageManager reg_pkgs, cached lookup_api
 *   9. d2d1_target.cpp: CreateLookupTable3D sRGB8 LUT cold init (precision=2 & precision=1) + concurrent calls
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <msxml2.h>
#include <wincodec.h>
#include <d2d1_1.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0, g_fails = 0;
#define CHECK(cond, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
    } \
} while (0)

#define SLOT(o, i) ((*(void ***)(o))[i])

/* ---- 1. msxml.cpp: NodeImpl<I>::get_text without empty_ws guard ---- */
static const GUID kCLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f, 0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const GUID kIID_IXMLDOMDocument2 = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2,0x0e, 0x00,0xc0,0x4f,0x98,0x3e,0x60 } };

static DWORD WINAPI msxml_worker(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    IXMLDOMDocument2 *doc = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc != NULL, "MSXML CoCreateInstance hr=%#lx", (unsigned long)hr);
    if (doc) {
        BSTR xml = SysAllocString(L"<root a=\"v\">  <x>hello</x>  <y><![CDATA[  world  ]]></y><!--c--></root>");
        VARIANT_BOOL ok = VARIANT_FALSE;
        hr = IXMLDOMDocument2_loadXML(doc, xml, &ok);
        SysFreeString(xml);
        CHECK(hr == S_OK && ok == VARIANT_TRUE, "MSXML loadXML hr=%#lx ok=%d", (unsigned long)hr, (int)ok);
        BSTR txt = NULL;
        hr = IXMLDOMDocument2_get_text(doc, &txt);
        CHECK(hr == S_OK && txt && wcscmp(txt, L"hello   world  ") == 0,
              "MSXML doc get_text hr=%#lx txt='%ls'", (unsigned long)hr, txt ? txt : L"(null)");
        if (txt) SysFreeString(txt);

        IXMLDOMElement *root = NULL;
        hr = IXMLDOMDocument2_get_documentElement(doc, &root);
        CHECK(hr == S_OK && root != NULL, "MSXML get_documentElement hr=%#lx", (unsigned long)hr);
        if (root) {
            BSTR etxt = NULL;
            hr = IXMLDOMElement_get_text(root, &etxt);
            CHECK(hr == S_OK && etxt && wcscmp(etxt, L"hello   world  ") == 0,
                  "MSXML elem get_text hr=%#lx", (unsigned long)hr);
            if (etxt) SysFreeString(etxt);
            IXMLDOMElement_Release(root);
        }

        /* DocumentFragment (no preserve_ws / detached node coverage) */
        IXMLDOMDocumentFragment *frag = NULL;
        hr = IXMLDOMDocument2_createDocumentFragment(doc, &frag);
        CHECK(hr == S_OK && frag != NULL, "MSXML createDocumentFragment hr=%#lx", (unsigned long)hr);
        if (frag) {
            IXMLDOMText *tn = NULL;
            BSTR ts = SysAllocString(L"  frag text  ");
            if (SUCCEEDED(IXMLDOMDocument2_createTextNode(doc, ts, &tn)) && tn) {
                IXMLDOMNode *app = NULL;
                IXMLDOMDocumentFragment_appendChild(frag, (IXMLDOMNode *)tn, &app);
                if (app) IXMLDOMNode_Release(app);
                IXMLDOMText_Release(tn);
            }
            SysFreeString(ts);
            BSTR ftxt = NULL;
            hr = IXMLDOMDocumentFragment_get_text(frag, &ftxt);
            CHECK(hr == S_OK && ftxt && wcscmp(ftxt, L"frag text") == 0,
                  "MSXML frag get_text hr=%#lx txt='%ls'", (unsigned long)hr, ftxt ? ftxt : L"(null)");
            if (ftxt) SysFreeString(ftxt);
            IXMLDOMDocumentFragment_Release(frag);
        }
        IXMLDOMDocument2_Release(doc);
    }
    CoUninitialize();
    return 0;
}

/* ---- 2. shcore_ext.cpp ---- */
static const GUID kIID_IRandomAccessStream = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49, 0x00,0x1e,0x4f,0xc6,0x86,0xda } };
static const GUID kIID_IStream = { 0x0000000c, 0x0000, 0x0000, { 0xc0,0x00, 0x00,0x00,0x00,0x00,0x00,0x46 } };

typedef HRESULT (WINAPI *pfn_RegScaleNotif)(int, HWND, UINT, DWORD *);
typedef HRESULT (WINAPI *pfn_RevScaleNotif)(int, DWORD);
typedef uint32_t (WINAPI *pfn_GetFeatState)(uint32_t, uint32_t);
typedef void (WINAPI *pfn_RecFeatUsage)(uint32_t, uint32_t, uint32_t, const char *);
typedef HRESULT (WINAPI *pfn_CreateRasOverStm)(IStream *, DWORD, REFIID, void **);
typedef HRESULT (WINAPI *pfn_CreateStmOverRas)(IUnknown *, REFIID, void **);
typedef IStream *(WINAPI *pfn_SHCreateMemStream)(const BYTE *, UINT);

static HMODULE g_hShcore = NULL, g_hShlwapi = NULL;

static DWORD WINAPI shcore_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    pfn_RegScaleNotif pReg = (pfn_RegScaleNotif)(void *)GetProcAddress(g_hShcore, "RegisterScaleChangeNotifications");
    pfn_RevScaleNotif pRev = (pfn_RevScaleNotif)(void *)GetProcAddress(g_hShcore, "RevokeScaleChangeNotifications");
    pfn_GetFeatState pGetF = (pfn_GetFeatState)(void *)GetProcAddress(g_hShcore, "GetFeatureEnabledState");
    pfn_RecFeatUsage pRecU = (pfn_RecFeatUsage)(void *)GetProcAddress(g_hShcore, "RecordFeatureUsage");
    pfn_CreateRasOverStm pRas = (pfn_CreateRasOverStm)(void *)GetProcAddress(g_hShcore, "CreateRandomAccessStreamOverStream");
    pfn_CreateStmOverRas pStm = (pfn_CreateStmOverRas)(void *)GetProcAddress(g_hShcore, "CreateStreamOverRandomAccessStream");
    pfn_SHCreateMemStream pMem = (pfn_SHCreateMemStream)(void *)GetProcAddress(g_hShlwapi, "SHCreateMemStream");

    CHECK(pReg && pRev && pGetF && pRecU && pRas && pStm && pMem, "shcore/shlwapi procs");
    if (!pReg || !pRev || !pGetF || !pRecU || !pRas || !pStm || !pMem) return 0;

    HWND hw = CreateWindowExW(0, L"STATIC", L"sc", 0, 0, 0, 10, 10, HWND_MESSAGE, NULL, NULL, NULL);
    CHECK(hw != NULL, "shcore msg hwnd");
    if (hw) {
        DWORD cookie = 0;
        HRESULT hr = pReg(0, hw, WM_APP + 1, &cookie);
        CHECK(SUCCEEDED(hr) && cookie != 0, "RegisterScaleChangeNotifications hr=%#lx", (unsigned long)hr);
        if (SUCCEEDED(hr)) {
            hr = pRev(0, cookie);
            CHECK(SUCCEEDED(hr), "RevokeScaleChangeNotifications hr=%#lx", (unsigned long)hr);
        }
        DestroyWindow(hw);
    }

    (void)pGetF(0x144000u + (uint32_t)id, 0);
    pRecU(0x144000u + (uint32_t)id, 1, 1, "cxa_test");

    static const BYTE payload[] = "titania-shcore-cxa-guard-stream";
    IStream *mem = pMem(payload, (UINT)(sizeof(payload) - 1));
    CHECK(mem != NULL, "SHCreateMemStream");
    if (mem) {
        IUnknown *ras = NULL;
        HRESULT hr = pRas(mem, 0, &kIID_IRandomAccessStream, (void **)&ras);
        CHECK(SUCCEEDED(hr) && ras != NULL, "CreateRandomAccessStreamOverStream hr=%#lx", (unsigned long)hr);
        if (ras) {
            /* CloneStream is slot 12 on IRandomAccessStream (6 IInspectable + get_Size,put_Size,GetInputStreamAt,GetOutputStreamAt,get_Position,Seek,CloneStream) */
            IUnknown *ras2 = NULL;
            hr = ((HRESULT (WINAPI *)(void *, IUnknown **))SLOT(ras, 12))(ras, &ras2);
            CHECK(SUCCEEDED(hr) && ras2 != NULL, "IRandomAccessStream::CloneStream hr=%#lx", (unsigned long)hr);
            IStream *wrap = NULL;
            hr = pStm(ras2 ? ras2 : ras, &kIID_IStream, (void **)&wrap);
            CHECK(SUCCEEDED(hr) && wrap != NULL, "CreateStreamOverRandomAccessStream hr=%#lx", (unsigned long)hr);
            if (wrap) {
                IStream *wclone = NULL;
                hr = IStream_Clone(wrap, &wclone);
                CHECK(SUCCEEDED(hr) && wclone != NULL, "StreamOverRas::Clone hr=%#lx", (unsigned long)hr);
                if (wclone) {
                    IStream *dst = pMem(NULL, 0);
                    ULARGE_INTEGER cb, rd, wr;
                    cb.QuadPart = sizeof(payload) - 1;
                    rd.QuadPart = 0; wr.QuadPart = 0;
                    hr = IStream_CopyTo(wclone, dst, cb, &rd, &wr);
                    CHECK(SUCCEEDED(hr) && wr.QuadPart == sizeof(payload) - 1,
                          "StreamOverRas::CopyTo hr=%#lx wr=%llu", (unsigned long)hr, (unsigned long long)wr.QuadPart);
                    LARGE_INTEGER zero = {{ 0, 0 }};
                    IStream_Seek(dst, zero, STREAM_SEEK_SET, NULL);
                    char got[64] = {0};
                    ULONG got_n = 0;
                    IStream_Read(dst, got, sizeof(got), &got_n);
                    CHECK(got_n == sizeof(payload) - 1 && memcmp(got, payload, got_n) == 0,
                          "StreamOverRas roundtrip mismatch");
                    IStream_Release(dst);
                    IStream_Release(wclone);
                }
                IStream_Release(wrap);
            }
            if (ras2) IUnknown_Release(ras2);
            IUnknown_Release(ras);
        }
        IStream_Release(mem);
    }
    return 0;
}

/* ---- 3. credui.cpp ---- */
static HMODULE g_hCredui = NULL;
typedef BOOL (WINAPI *pfn_CredUIInitControls)(void);
typedef DWORD (WINAPI *pfn_CredUIStoreSSOCredW)(const WCHAR *, const WCHAR *, const WCHAR *, BOOL);
typedef DWORD (WINAPI *pfn_CredUIReadSSOCredW)(const WCHAR *, WCHAR **);
typedef DWORD (WINAPI *pfn_CredUIReadSSOCredA)(const char *, char **);
typedef DWORD (WINAPI *pfn_CredUIConfirmCredentialsW)(const WCHAR *, BOOL);
typedef ULONG (WINAPI *pfn_SspiGetCredUIContext)(HANDLE, const void *, void *, void **, HANDLE *);
typedef void  (WINAPI *pfn_SspiLocalFree)(void *);

static DWORD WINAPI credui_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    pfn_CredUIInitControls pInit = (pfn_CredUIInitControls)(void *)GetProcAddress(g_hCredui, "CredUIInitControls");
    pfn_CredUIStoreSSOCredW pStore = (pfn_CredUIStoreSSOCredW)(void *)GetProcAddress(g_hCredui, "CredUIStoreSSOCredW");
    pfn_CredUIReadSSOCredW pReadW = (pfn_CredUIReadSSOCredW)(void *)GetProcAddress(g_hCredui, "CredUIReadSSOCredW");
    pfn_CredUIReadSSOCredA pReadA = (pfn_CredUIReadSSOCredA)(void *)GetProcAddress(g_hCredui, "CredUIReadSSOCredA");
    pfn_CredUIConfirmCredentialsW pConf = (pfn_CredUIConfirmCredentialsW)(void *)GetProcAddress(g_hCredui, "CredUIConfirmCredentialsW");
    CHECK(pInit && pStore && pReadW && pReadA && pConf, "credui procs");
    if (!pInit || !pStore || !pReadW || !pReadA || !pConf) return 0;

    CHECK(pInit() == TRUE, "CredUIInitControls");
    WCHAR realmW[64];
    char realmA[64];
    wsprintfW(realmW, L"titania.cxa.realm.%d", id);
    wsprintfA(realmA, "titania.cxa.realm.%d", id);
    DWORD e = pStore(realmW, L"user1440", L"pass1440", TRUE);
    CHECK(e == ERROR_SUCCESS, "CredUIStoreSSOCredW err=%lu", (unsigned long)e);
    WCHAR *uW = NULL;
    e = pReadW(realmW, &uW);
    CHECK(e == ERROR_SUCCESS && uW && wcscmp(uW, L"user1440") == 0, "CredUIReadSSOCredW err=%lu", (unsigned long)e);
    if (uW) LocalFree(uW);
    char *uA = NULL;
    e = pReadA(realmA, &uA);
    CHECK(e == ERROR_SUCCESS && uA && strcmp(uA, "user1440") == 0, "CredUIReadSSOCredA err=%lu", (unsigned long)e);
    if (uA) LocalFree(uA);
    (void)pConf(realmW, TRUE);
    return 0;
}

/* ---- 4. licensing.cpp ---- */
static void test_licensing(void)
{
    HMODULE hSlc = LoadLibraryA("sppc.dll");
    CHECK(hSlc != NULL, "LoadLibrary sppc.dll");
    if (!hSlc) return;

    typedef HRESULT (WINAPI *pfn_SLOpen)(HANDLE *);
    typedef HRESULT (WINAPI *pfn_SLClose)(HANDLE);
    typedef HRESULT (WINAPI *pfn_SLGatherEx)(DWORD, LPCWSTR, HANDLE);
    typedef HRESULT (WINAPI *pfn_SLDeposit)(HANDLE);
    typedef HRESULT (WINAPI *pfn_SLRegEv)(HANDLE, LPCWSTR, const GUID *, HANDLE);
    typedef HRESULT (WINAPI *pfn_SLFireEv)(HANDLE, LPCWSTR, const GUID *);
    typedef HRESULT (WINAPI *pfn_SLWorker)(DWORD);

    pfn_SLOpen pOpen = (pfn_SLOpen)(void *)GetProcAddress(hSlc, "SLOpen");
    pfn_SLClose pClose = (pfn_SLClose)(void *)GetProcAddress(hSlc, "SLClose");
    pfn_SLGatherEx pGather = (pfn_SLGatherEx)(void *)GetProcAddress(hSlc, "SLGatherMigrationBlobEx");
    pfn_SLDeposit pDeposit = (pfn_SLDeposit)(void *)GetProcAddress(hSlc, "SLDepositMigrationBlob");
    pfn_SLRegEv pRegEv = (pfn_SLRegEv)(void *)GetProcAddress(hSlc, "SLRegisterEvent");
    pfn_SLFireEv pFireEv = (pfn_SLFireEv)(void *)GetProcAddress(hSlc, "SLFireEvent");
    pfn_SLWorker pWorker = (pfn_SLWorker)(void *)GetProcAddress(hSlc, "SLpTriggerServiceWorker");
    CHECK(pOpen && pClose && pGather && pDeposit && pRegEv && pFireEv && pWorker, "slc procs");
    if (!pOpen || !pClose || !pGather || !pDeposit || !pRegEv || !pFireEv || !pWorker) return;

    HANDLE hslc = NULL;
    CHECK(pOpen(&hslc) == S_OK && hslc != NULL, "SLOpen");

    WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
    GetTempPathW(MAX_PATH, tdir);
    GetTempFileNameW(tdir, L"slc", 0, tfile);
    HANDLE hf = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp for SL migration");
    if (hf != INVALID_HANDLE_VALUE) {
        /* Call twice to exercise both first-miss and cached fast-path of WriteFile/ReadFile/GetFileType */
        for (int iter = 0; iter < 2; iter++) {
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            HRESULT hr = pGather(0, NULL, hf);
            CHECK(hr == S_OK, "SLGatherMigrationBlobEx[%d] hr=%#lx", iter, (unsigned long)hr);
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            hr = pDeposit(hf);
            CHECK(hr == S_OK, "SLDepositMigrationBlob[%d] hr=%#lx", iter, (unsigned long)hr);
        }
        CloseHandle(hf);
    }

    /* Closed/invalid handle must fail via cached GetFileType */
    CHECK(FAILED(pDeposit((HANDLE)(uintptr_t)0x123456)), "SLDepositMigrationBlob invalid handle");

    static const GUID kApp = { 0x55c92734, 0xd682, 0x4d71, { 0x98,0x3e, 0xd6,0xec,0x3f,0x16,0x05,0x9f } };
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW for SLFireEvent");
    if (hslc && ev) {
        CHECK(pRegEv(hslc, L"msft:spp/statechange/1.0", &kApp, ev) == S_OK, "SLRegisterEvent");
        CHECK(pFireEv(hslc, L"msft:spp/statechange/1.0", &kApp) == S_OK, "SLFireEvent");
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "SLFireEvent signaled event");
        ResetEvent(ev);
        CHECK(pWorker(0) == S_OK, "SLpTriggerServiceWorker");
        CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "SLpTriggerServiceWorker signaled event");
        CHECK(pClose(hslc) == S_OK, "SLClose");
        CloseHandle(ev);
    }
    FreeLibrary(hSlc);
}

/* ---- 5. shlwapi_ext.cpp ---- */
static DWORD WINAPI shlwapi_worker(void *arg)
{
    (void)arg;
    typedef DWORD (WINAPI *pfn_SWMode)(void);
    typedef DWORD (WINAPI *pfn_SWFlush)(void);
    typedef DWORD (WINAPI *pfn_SWA)(DWORD, const char *, DWORD, DWORD, DWORD);
    typedef DWORD (WINAPI *pfn_SWW)(DWORD, const WCHAR *, DWORD, DWORD, DWORD);
    typedef BOOL  (WINAPI *pfn_MLIs)(HMODULE);
    typedef HRESULT (WINAPI *pfn_SHGetInvCmap)(BYTE *, ULONG);

    pfn_SWMode pMode = (pfn_SWMode)(void *)GetProcAddress(g_hShlwapi, "StopWatchMode");
    pfn_SWFlush pFlush = (pfn_SWFlush)(void *)GetProcAddress(g_hShlwapi, "StopWatchFlush");
    pfn_SWA pA = (pfn_SWA)(void *)GetProcAddress(g_hShlwapi, "StopWatchA");
    pfn_SWW pW = (pfn_SWW)(void *)GetProcAddress(g_hShlwapi, "StopWatchW");
    pfn_MLIs pML = (pfn_MLIs)(void *)GetProcAddress(g_hShlwapi, "MLIsMLHInstance");
    pfn_SHGetInvCmap pCmap = (pfn_SHGetInvCmap)(void *)GetProcAddress(g_hShlwapi, "SHGetInverseCMAP");
    CHECK(pMode && pFlush && pA && pW && pML && pCmap, "shlwapi_ext procs");
    if (!pMode || !pFlush || !pA || !pW || !pML || !pCmap) return 0;

    (void)pMode();
    CHECK(pA(1, "cxa_a", 0, 0, 0) == 0, "StopWatchA");
    CHECK(pW(2, L"cxa_w", 0, 0, 0) == 0, "StopWatchW");
    CHECK(pFlush() == 0, "StopWatchFlush");
    CHECK(pML(GetModuleHandleW(NULL)) == FALSE, "MLIsMLHInstance non-ML");
    BYTE *cmap = NULL;
    HRESULT hr_cm = pCmap((BYTE *)&cmap, (ULONG)sizeof(cmap));
    CHECK(hr_cm == S_OK && cmap != NULL, "SHGetInverseCMAP ptr hr=%#lx", (unsigned long)hr_cm);
    if (cmap) {
        /* 32768-byte 5-5-5 inverse colormap: entry 0 (black) != entry 0x7FFF (white) */
        CHECK(cmap[0] != cmap[0x7FFF], "SHGetInverseCMAP black!=white");
    }
    return 0;
}

/* ---- 6. p2_launcher_ui_classes.cpp ---- */
static const GUID kClsid_NSTC = { 0xae054212, 0x3535, 0x4430, { 0x83,0xed, 0xd5,0x01,0xaa,0x66,0x80,0xe6 } };
static const GUID kIID_NSTC = { 0x028212a3, 0xb627, 0x47e9, { 0x88,0x56, 0xc1,0x42,0x65,0x55,0x4e,0x4f } };
static const GUID kClsid_EB = { 0x71f96385, 0xddd6, 0x48d3, { 0xa0,0xc1, 0xae,0x06,0xe8,0xb0,0x55,0xfb } };
static const GUID kIID_EB = { 0xdfd3b6b5, 0xc10c, 0x4be9, { 0x85,0xf6, 0xa6,0x69,0x69,0xf4,0x02,0xf6 } };

static DWORD WINAPI launcher_ui_worker(void *arg)
{
    (void)arg;
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    HWND parent = CreateWindowExW(0, L"STATIC", L"p2host", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "launcher_ui parent hwnd");
    if (parent) {
        RECT rc = { 0, 0, 160, 160 };
        void *nstc = NULL;
        HRESULT hr = CoCreateInstance(&kClsid_NSTC, NULL, CLSCTX_INPROC_SERVER, &kIID_NSTC, &nstc);
        CHECK(SUCCEEDED(hr) && nstc != NULL, "CoCreateInstance NSTC hr=%#lx", (unsigned long)hr);
        if (nstc) {
            /* Invalid HWND verifies IsWindow lookup_api slot works and isn't aliased with DestroyWindow */
            HRESULT hr_bad = ((HRESULT (WINAPI *)(void *, HWND, RECT *, DWORD))SLOT(nstc, 3))(nstc, (HWND)(uintptr_t)0xdeadbeef, &rc, 0);
            CHECK(FAILED(hr_bad), "NSTC::Initialize invalid hwnd must fail");
            hr = ((HRESULT (WINAPI *)(void *, HWND, RECT *, DWORD))SLOT(nstc, 3))(nstc, parent, &rc, 0);
            CHECK(SUCCEEDED(hr), "NSTC::Initialize hr=%#lx", (unsigned long)hr);
            /* Parent must STILL be a valid window (proves IsWindow != DestroyWindow!) */
            CHECK(IsWindow(parent) != FALSE, "parent still valid after NSTC::Initialize");
            IUnknown_Release((IUnknown *)nstc);
        }

        void *eb = NULL;
        hr = CoCreateInstance(&kClsid_EB, NULL, CLSCTX_INPROC_SERVER, &kIID_EB, &eb);
        CHECK(SUCCEEDED(hr) && eb != NULL, "CoCreateInstance ExplorerBrowser hr=%#lx", (unsigned long)hr);
        if (eb) {
            hr = ((HRESULT (WINAPI *)(void *, HWND, const RECT *, const void *))SLOT(eb, 3))(eb, parent, &rc, NULL);
            CHECK(SUCCEEDED(hr), "ExplorerBrowser::Initialize hr=%#lx", (unsigned long)hr);
            CHECK(IsWindow(parent) != FALSE, "parent still valid after ExplorerBrowser::Initialize");
            hr = ((HRESULT (WINAPI *)(void *))SLOT(eb, 4))(eb);
            CHECK(SUCCEEDED(hr), "ExplorerBrowser::Destroy hr=%#lx", (unsigned long)hr);
            IUnknown_Release((IUnknown *)eb);
        }
        DestroyWindow(parent);
    }
    CoUninitialize();
    return 0;
}

/* ---- 7. p3_nobuiltin_c.cpp ---- */
static HMODULE g_hChakra = NULL;

static DWORD WINAPI chakra_worker(void *arg)
{
    (void)arg;
    typedef HRESULT (WINAPI *pfn_MphCreate)(HANDLE *, DWORD);
    typedef HRESULT (WINAPI *pfn_MphDestroy)(HANDLE);
    typedef void   *(WINAPI *pfn_RnhAlloc)(void *, size_t);
    typedef void   *(WINAPI *pfn_RnhReal)(void *, void *);
    typedef void    (WINAPI *pfn_RnhExt)(void *, intptr_t);

    pfn_MphCreate pCreate = (pfn_MphCreate)(void *)GetProcAddress(g_hChakra, "MemProtectHeapCreate");
    pfn_MphDestroy pDestroy = (pfn_MphDestroy)(void *)GetProcAddress(g_hChakra, "MemProtectHeapDestroy");
    pfn_RnhAlloc pAlloc = (pfn_RnhAlloc)(void *)GetProcAddress(g_hChakra, "RecyclerNativeHeapAllocLeaf");
    pfn_RnhReal pReal = (pfn_RnhReal)(void *)GetProcAddress(g_hChakra, "RecyclerNativeHeapGetRealAddressFromInterior");
    pfn_RnhExt pExt = (pfn_RnhExt)(void *)GetProcAddress(g_hChakra, "RecyclerNativeHeapAddExternalMemoryUsage");
    CHECK(pCreate && pDestroy && pAlloc && pReal && pExt, "chakra procs");
    if (!pCreate || !pDestroy || !pAlloc || !pReal || !pExt) return 0;

    HANDLE h = NULL;
    CHECK(SUCCEEDED(pCreate(&h, 0)) && h != NULL, "MemProtectHeapCreate");
    if (h) CHECK(SUCCEEDED(pDestroy(h)), "MemProtectHeapDestroy");

    void *blk = pAlloc(NULL, 64);
    CHECK(blk != NULL, "RecyclerNativeHeapAllocLeaf");
    if (blk) {
        void *real = pReal(NULL, (char *)blk + 17);
        CHECK(real == blk, "RecyclerNativeHeapGetRealAddressFromInterior");
    }
    pExt(NULL, 128);
    pExt(NULL, -128);
    return 0;
}

/* ---- 8. winrt_classes_ext.cpp ---- */
typedef void *HSTRING_t;
static const GUID kIID_IThreadPoolStatics = { 0xb6bf67dd, 0x84bd, 0x44f8, { 0xac,0x1c, 0x93,0xeb,0xcb,0x9d,0xba,0x91 } };
static const GUID kIID_IPackageManager2 = { 0xf7aad08d, 0x0840, 0x46f2, { 0xb5,0xd8, 0xca,0xd4,0x76,0x93,0xa0,0x95 } };
static const GUID kIID_IGraphicsCaptureItemInterop = { 0x3628e81b, 0x3cac, 0x4c60, { 0xb7,0xf4, 0x23,0xce,0x0e,0x0c,0x33,0x56 } };
static const GUID kIID_IGraphicsCaptureItem = { 0x79c3f95b, 0x31f7, 0x4ec2, { 0xa4,0x64, 0x63,0x2e,0xf5,0xd3,0x07,0x60 } };

typedef struct {
    const void *vtbl;
    LONG refs;
    HANDLE ev;
    volatile LONG invoked;
} WorkHandler;

static HRESULT WINAPI wh_qi(void *s, REFIID iid, void **o)
{
    if (!o) return E_POINTER;
    (void)iid;
    InterlockedIncrement(&((WorkHandler *)s)->refs);
    *o = s;
    return S_OK;
}
static ULONG WINAPI wh_ar(void *s) { return (ULONG)InterlockedIncrement(&((WorkHandler *)s)->refs); }
static ULONG WINAPI wh_rel(void *s)
{
    WorkHandler *w = (WorkHandler *)s;
    ULONG r = (ULONG)InterlockedDecrement(&w->refs);
    if (!r) free(w);
    return r;
}
static HRESULT WINAPI wh_invoke(void *s, void *op)
{
    (void)op;
    WorkHandler *w = (WorkHandler *)s;
    InterlockedIncrement(&w->invoked);
    if (w->ev) SetEvent(w->ev);
    return S_OK;
}
static const void *const kWorkHandlerVtbl[4] = {
    (const void *)wh_qi, (const void *)wh_ar, (const void *)wh_rel, (const void *)wh_invoke
};

static void test_winrt_classes_ext(void)
{
    HMODULE hCb = LoadLibraryA("combase.dll");
    CHECK(hCb != NULL, "LoadLibrary combase.dll");
    if (!hCb) return;

    typedef HRESULT (WINAPI *pfn_RoInit)(int);
    typedef void    (WINAPI *pfn_RoUninit)(void);
    typedef HRESULT (WINAPI *pfn_WCS)(const WCHAR *, UINT32, HSTRING_t *);
    typedef HRESULT (WINAPI *pfn_WDS)(HSTRING_t);
    typedef HRESULT (WINAPI *pfn_RoGetAF)(HSTRING_t, REFIID, void **);
    typedef HRESULT (WINAPI *pfn_RoAct)(HSTRING_t, IUnknown **);

    pfn_RoInit pRoInit = (pfn_RoInit)(void *)GetProcAddress(hCb, "RoInitialize");
    pfn_RoUninit pRoUninit = (pfn_RoUninit)(void *)GetProcAddress(hCb, "RoUninitialize");
    pfn_WCS pWCS = (pfn_WCS)(void *)GetProcAddress(hCb, "WindowsCreateString");
    pfn_WDS pWDS = (pfn_WDS)(void *)GetProcAddress(hCb, "WindowsDeleteString");
    pfn_RoGetAF pGetAF = (pfn_RoGetAF)(void *)GetProcAddress(hCb, "RoGetActivationFactory");
    pfn_RoAct pAct = (pfn_RoAct)(void *)GetProcAddress(hCb, "RoActivateInstance");
    CHECK(pRoInit && pRoUninit && pWCS && pWDS && pGetAF && pAct, "combase WinRT procs");
    if (!pRoInit || !pRoUninit || !pWCS || !pWDS || !pGetAF || !pAct) return;

    pRoInit(1 /* RO_INIT_MULTITHREADED */);

    /* ThreadPool::RunAsync (exercises tp_worker_proc + TpMtaInit + cached lookup_api CreateThread/CloseHandle) */
    HSTRING_t htp = NULL;
    static const WCHAR kTpName[] = L"Windows.System.Threading.ThreadPool";
    pWCS(kTpName, (UINT32)wcslen(kTpName), &htp);
    void *tps = NULL;
    HRESULT hr = pGetAF(htp, &kIID_IThreadPoolStatics, &tps);
    pWDS(htp);
    CHECK(SUCCEEDED(hr) && tps != NULL, "RoGetActivationFactory ThreadPool hr=%#lx", (unsigned long)hr);
    if (tps) {
        HANDLE evs[4];
        WorkHandler *whs[4];
        for (int i = 0; i < 4; i++) {
            evs[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
            whs[i] = (WorkHandler *)calloc(1, sizeof(WorkHandler));
            whs[i]->vtbl = kWorkHandlerVtbl;
            whs[i]->refs = 1;
            whs[i]->ev = evs[i];
            void *op = NULL;
            hr = ((HRESULT (WINAPI *)(void *, void *, void **))SLOT(tps, 6))(tps, whs[i], &op);
            CHECK(SUCCEEDED(hr) && op != NULL, "ThreadPool::RunAsync[%d] hr=%#lx", i, (unsigned long)hr);
            if (op) IUnknown_Release((IUnknown *)op);
        }
        for (int i = 0; i < 4; i++) {
            CHECK(WaitForSingleObject(evs[i], 5000) == WAIT_OBJECT_0 && whs[i]->invoked == 1,
                  "ThreadPool work item [%d] executed", i);
            CloseHandle(evs[i]);
            wh_rel(whs[i]);
        }
        IUnknown_Release((IUnknown *)tps);
    }

    /* PackageManager (exercises reg_pkgs cold init + cached lookup_api) */
    HSTRING_t hpm = NULL;
    static const WCHAR kPmName[] = L"Windows.Management.Deployment.PackageManager";
    pWCS(kPmName, (UINT32)wcslen(kPmName), &hpm);
    IUnknown *pm = NULL;
    hr = pAct(hpm, &pm);
    pWDS(hpm);
    CHECK(SUCCEEDED(hr) && pm != NULL, "RoActivateInstance PackageManager hr=%#lx", (unsigned long)hr);
    if (pm) {
        void *pm2 = NULL;
        hr = IUnknown_QueryInterface(pm, &kIID_IPackageManager2, &pm2);
        CHECK(SUCCEEDED(hr) && pm2 != NULL, "QI IPackageManager2 hr=%#lx", (unsigned long)hr);
        if (pm2) {
            HSTRING_t hpkg = NULL;
            static const WCHAR kPkgName[] = L"CxaTestPkg_1.0.0.0_x64__abc";
            pWCS(kPkgName, (UINT32)wcslen(kPkgName), &hpkg);
            void *op = NULL;
            hr = ((HRESULT (WINAPI *)(void *, HSTRING_t, uint32_t, void **))SLOT(pm2, 6))(pm2, hpkg, 0, &op);
            CHECK(SUCCEEDED(hr) && op != NULL, "PM2::RemovePackageWithOptionsAsync hr=%#lx", (unsigned long)hr);
            if (op) IUnknown_Release((IUnknown *)op);
            pWDS(hpkg);
            IUnknown_Release((IUnknown *)pm2);
        }
        IUnknown_Release(pm);
    }

    /* GraphicsCaptureItemInterop (exercises make_item_for_hwnd & make_item_for_monitor non-static lookup_api) */
    HSTRING_t hwgc = NULL;
    static const WCHAR kWgcName[] = L"Windows.Graphics.Capture.GraphicsCaptureItem";
    pWCS(kWgcName, (UINT32)wcslen(kWgcName), &hwgc);
    void *wgc_interop = NULL;
    hr = pGetAF(hwgc, &kIID_IGraphicsCaptureItemInterop, &wgc_interop);
    pWDS(hwgc);
    CHECK(SUCCEEDED(hr) && wgc_interop != NULL, "RoGetActivationFactory GraphicsCaptureItemInterop hr=%#lx", (unsigned long)hr);
    if (wgc_interop) {
        HWND w = CreateWindowExW(0, L"STATIC", L"WgcTest", WS_POPUP, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
        CHECK(w != NULL, "WGC test hwnd");
        if (w) {
            void *item = NULL;
            hr = ((HRESULT (WINAPI *)(void *, HWND, REFIID, void **))SLOT(wgc_interop, 3))(wgc_interop, w, &kIID_IGraphicsCaptureItem, &item);
            CHECK(SUCCEEDED(hr) && item != NULL, "CreateForWindow hr=%#lx", (unsigned long)hr);
            if (item) IUnknown_Release((IUnknown *)item);
            HMONITOR hm = MonitorFromWindow(w, MONITOR_DEFAULTTOPRIMARY);
            if (hm) {
                void *mitem = NULL;
                hr = ((HRESULT (WINAPI *)(void *, HMONITOR, REFIID, void **))SLOT(wgc_interop, 4))(wgc_interop, hm, &kIID_IGraphicsCaptureItem, &mitem);
                CHECK(SUCCEEDED(hr) && mitem != NULL, "CreateForMonitor hr=%#lx", (unsigned long)hr);
                if (mitem) IUnknown_Release((IUnknown *)mitem);
            }
            DestroyWindow(w);
        }
        IUnknown_Release((IUnknown *)wgc_interop);
    }
    pRoUninit();
}

/* ---- 9. d2d1_target.cpp: CreateLookupTable3D sRGB8 LUT cold init ---- */
static const GUID kIID_ID2D1Factory1 = { 0xbb12d362, 0xdaee, 0x4b9a, { 0xaa,0x1d, 0x14,0xba,0x40,0x1c,0xfa,0x1f } };
static const GUID kIID_ID2D1DeviceContext5 = { 0x7836d248, 0x68cc, 0x4df6, { 0xb9,0xe8, 0xde,0x99,0x1b,0xf6,0x2e,0xb7 } };
static const GUID kIID_ID2D1LookupTable3D = { 0x53dd9855, 0xa3b0, 0x4d5b, { 0x82,0xe1, 0x26,0xe2,0x5c,0x5e,0x57,0x97 } };
static const GUID kCLSID_LookupTable3D = { 0x349e0eda, 0x0088, 0x4a79, { 0x9c,0xa3, 0xc7,0xe3,0x00,0x20,0x20,0x20 } };

#define DC_BASE ((int)(sizeof(ID2D1DeviceContextVtbl) / sizeof(void *)))
#define DC2_CREATE_LUT3D (DC_BASE + 7)

static void *g_dc5 = NULL;

static DWORD WINAPI d2d_lut_worker(void *arg)
{
    (void)arg;
    BYTE lut_data[2 * 2 * 2 * 4];
    for (int i = 0; i < 8; i++) {
        lut_data[i * 4 + 0] = 128;
        lut_data[i * 4 + 1] = 64;
        lut_data[i * 4 + 2] = 255;
        lut_data[i * 4 + 3] = 255;
    }
    UINT32 ext[3] = { 2, 2, 2 }, str[2] = { 8, 16 };
    typedef HRESULT (WINAPI *clut_t)(void *, UINT32, const UINT32 *, const BYTE *, UINT32, const UINT32 *, void **);
    for (UINT32 prec = 1; prec <= 2; prec++) {
        void *lut = NULL;
        HRESULT hr = ((clut_t)SLOT(g_dc5, DC2_CREATE_LUT3D))(g_dc5, prec, ext, lut_data, sizeof(lut_data), str, &lut);
        CHECK(hr == S_OK && lut != NULL, "CreateLookupTable3D(prec=%u) hr=%#lx", prec, (unsigned long)hr);
        if (lut) {
            void *q = NULL;
            CHECK(IUnknown_QueryInterface((IUnknown *)lut, &kIID_ID2D1LookupTable3D, &q) == S_OK && q != NULL,
                  "LUT3D QI (prec=%u)", prec);
            if (q) IUnknown_Release((IUnknown *)q);
            IUnknown_Release((IUnknown *)lut);
        }
    }
    return 0;
}

static void test_d2d1_target(void)
{
    HMODULE hd2d = LoadLibraryA("d2d1.dll");
    CHECK(hd2d != NULL, "load d2d1.dll");
    if (!hd2d) return;

    typedef HRESULT (WINAPI *d2d_cf_t)(D2D1_FACTORY_TYPE, REFIID, const D2D1_FACTORY_OPTIONS *, void **);
    d2d_cf_t pD2D = (d2d_cf_t)(void *)GetProcAddress(hd2d, "D2D1CreateFactory");

    ID2D1Factory1 *fac = NULL;
    IWICImagingFactory *wf = NULL;
    IWICBitmap *wb = NULL;
    ID2D1RenderTarget *rt = NULL;

    HRESULT hr = pD2D(D2D1_FACTORY_TYPE_MULTI_THREADED, &kIID_ID2D1Factory1, NULL, (void **)&fac);
    CHECK(SUCCEEDED(hr) && fac, "D2D1CreateFactory hr=%#lx", (unsigned long)hr);
    hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&wf);
    CHECK(SUCCEEDED(hr) && wf, "CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
    if (wf) hr = IWICImagingFactory_CreateBitmap(wf, 16, 16, &GUID_WICPixelFormat32bppPBGRA, WICBitmapCacheOnLoad, &wb);
    CHECK(SUCCEEDED(hr) && wb, "WIC CreateBitmap hr=%#lx", (unsigned long)hr);
    if (fac && wb) {
        D2D1_RENDER_TARGET_PROPERTIES p = { D2D1_RENDER_TARGET_TYPE_DEFAULT, { DXGI_FORMAT_B8G8R8A8_UNORM, D2D1_ALPHA_MODE_PREMULTIPLIED }, 0, 0, 0, 0 };
        hr = ID2D1Factory_CreateWicBitmapRenderTarget((ID2D1Factory *)fac, wb, &p, &rt);
        if (hr == (HRESULT)0x8899000Bu /* D2DERR_NO_HARDWARE_DEVICE: DXVK d3d11.dll absent */) {
            printf("skip d2d1_target: no DXVK d3d11.dll on TITANIA_DLL_PATH\n");
        } else {
            CHECK(SUCCEEDED(hr) && rt, "CreateWicBitmapRenderTarget hr=%#lx", (unsigned long)hr);
        }
    }
    if (rt) {
        IUnknown_QueryInterface((IUnknown *)rt, &kIID_ID2D1DeviceContext5, &g_dc5);
        CHECK(g_dc5 != NULL, "QI ID2D1DeviceContext5 on WIC RT");
    }

    if (g_dc5) {
        /* Concurrent first-touch sRGB8 LUT init across 4 threads */
        HANDLE th[4];
        for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, d2d_lut_worker, NULL, 0, NULL);
        WaitForMultipleObjects(4, th, TRUE, 10000);
        for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    }

    if (g_dc5) { IUnknown_Release((IUnknown *)g_dc5); g_dc5 = NULL; }
    if (rt) ID2D1RenderTarget_Release(rt);
    if (wb) IWICBitmap_Release(wb);
    if (wf) IWICImagingFactory_Release(wf);
    if (fac) ID2D1Factory1_Release(fac);
}

static void run_mt(LPTHREAD_START_ROUTINE fn, int n)
{
    HANDLE th[8];
    if (n > 8) n = 8;
    for (int i = 0; i < n; i++) th[i] = CreateThread(NULL, 0, fn, (void *)(intptr_t)i, 0, NULL);
    WaitForMultipleObjects((DWORD)n, th, TRUE, 15000);
    for (int i = 0; i < n; i++) CloseHandle(th[i]);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    g_hShcore = LoadLibraryA("shcore.dll");
    g_hShlwapi = LoadLibraryA("shlwapi.dll");
    g_hCredui = LoadLibraryA("credui.dll");
    g_hChakra = LoadLibraryA("chakra.dll");
    CHECK(g_hShcore && g_hShlwapi && g_hCredui && g_hChakra, "load core DLLs");

    /* 1. msxml */
    run_mt(msxml_worker, 4);
    /* 2. shcore_ext */
    if (g_hShcore && g_hShlwapi) run_mt(shcore_worker, 4);
    /* 3. credui */
    if (g_hCredui) run_mt(credui_worker, 4);
    /* 4. licensing */
    test_licensing();
    /* 5. shlwapi_ext */
    if (g_hShlwapi) run_mt(shlwapi_worker, 4);
    /* 6. p2_launcher_ui_classes */
    run_mt(launcher_ui_worker, 4);
    /* 7. p3_nobuiltin_c */
    if (g_hChakra) run_mt(chakra_worker, 4);
    /* 8. winrt_classes_ext */
    test_winrt_classes_ext();
    /* 9. d2d1_target */
    test_d2d1_target();

    CoUninitialize();
    if (g_fails == 0) {
        printf("TEST_SIB_CXA_P2_EXT1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_SIB_CXA_P2_EXT1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
