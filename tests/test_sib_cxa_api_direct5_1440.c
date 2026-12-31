/*
 * Regression test for cached builtin lookup slots (per-call-site tt_cached_builtin,
 * zero __cxa_guard_acquire) across 14 subsystems:
 *   fusion, user32_xproc, mfplat, marshal, actctx, rasapi32, p2_web_ifaces,
 *   odbc32, mfengine, dplay, mpr, licensing, imagehlp, shdocvw.
 * Exercises each path across multiple iterations to verify both initial slow-path
 * slot population and repeated cached fast-path execution on both x64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL: %s (line %d, err=0x%lx)\n", msg, __LINE__, (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct UnkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *This, const GUID *riid, void **ppv);
    ULONG   (WINAPI *AddRef)(void *This);
    ULONG   (WINAPI *Release)(void *This);
} UnkVtbl;
typedef struct UnkObj { UnkVtbl *lpVtbl; } UnkObj;

static ULONG unk_release(void *p) { return p ? ((UnkObj *)p)->lpVtbl->Release(p) : 0; }
static HRESULT unk_qi(void *p, const GUID *iid, void **out) { return ((UnkObj *)p)->lpVtbl->QueryInterface(p, iid, out); }

/* Minimal IMFMediaEngineNotify for mfengine test */
typedef struct NotifyVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *EventNotify)(void *, DWORD, DWORD_PTR, DWORD);
} NotifyVtbl;
typedef struct NotifyObj { NotifyVtbl *lpVtbl; LONG ref; } NotifyObj;

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMoniker = { 0x0000000F, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IMFMediaEngineNotify = { 0xfee7c112, 0xe776, 0x42b5, { 0x9b,0xbf,0x00,0x48,0x52,0x4e,0x2b,0xd5 } };

static HRESULT WINAPI notify_qi(void *This, const GUID *riid, void **ppv)
{
    if (!ppv) return E_POINTER;
    if (memcmp(riid, &kIID_IUnknown, sizeof(GUID)) == 0 ||
        memcmp(riid, &kIID_IMFMediaEngineNotify, sizeof(GUID)) == 0) {
        InterlockedIncrement(&((NotifyObj *)This)->ref);
        *ppv = This;
        return S_OK;
    }
    *ppv = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI notify_addref(void *This) { return (ULONG)InterlockedIncrement(&((NotifyObj *)This)->ref); }
static ULONG WINAPI notify_release(void *This) { return (ULONG)InterlockedDecrement(&((NotifyObj *)This)->ref); }
static HRESULT WINAPI notify_event(void *This, DWORD ev, DWORD_PTR p1, DWORD p2) { (void)This; (void)ev; (void)p1; (void)p2; return S_OK; }
static NotifyVtbl g_notify_vtbl = { notify_qi, notify_addref, notify_release, notify_event };

static void test_fusion(void)
{
    HMODULE h = LoadLibraryA("fusion.dll");
    CHECK(h != NULL, "load fusion.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *gcp_t)(DWORD, LPWSTR, DWORD *);
    typedef HRESULT (WINAPI *cac_t)(void **, DWORD);
    gcp_t pGcp = (gcp_t)GetProcAddress(h, "GetCachePath");
    cac_t pCac = (cac_t)GetProcAddress(h, "CreateAssemblyCache");
    CHECK(pGcp != NULL && pCac != NULL, "fusion exports");
    if (pGcp && pCac) {
        for (int i = 0; i < 3; i++) {
            WCHAR buf[MAX_PATH] = {0};
            DWORD cch = MAX_PATH;
            HRESULT hr = pGcp(2 /* ASM_CACHE_GAC */, buf, &cch);
            CHECK(SUCCEEDED(hr) && buf[0] != 0, "fusion GetCachePath");
            void *ac = NULL;
            hr = pCac(&ac, 0);
            CHECK(SUCCEEDED(hr) && ac != NULL, "fusion CreateAssemblyCache");
            if (ac) unk_release(ac);
        }
    }
}

static void test_user32_xproc(void)
{
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = LoadLibraryA("user32.dll");
    CHECK(u32 != NULL, "user32 handle");
    if (!u32) return;
    typedef LPARAM (WINAPI *pack_t)(UINT, UINT_PTR, UINT_PTR);
    typedef BOOL (WINAPI *free_t)(UINT, LPARAM);
    pack_t pPack = (pack_t)GetProcAddress(u32, "PackDDElParam");
    free_t pFree = (free_t)GetProcAddress(u32, "FreeDDElParam");
    CHECK(pPack != NULL && pFree != NULL, "DDE lParam exports");
    if (pPack && pFree) {
        for (int i = 0; i < 3; i++) {
            LPARAM lp = pPack(0x03E4 /* WM_DDE_ACK */, 0x11, 0x22);
            CHECK(lp != 0, "PackDDElParam");
            if (lp) CHECK(pFree(0x03E4, lp), "FreeDDElParam");
        }
    }
}

static void test_mfplat(void)
{
    HMODULE h = LoadLibraryA("mfplat.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(h != NULL && ole != NULL, "load mfplat + ole32");
    if (!h || !ole) return;
    typedef HRESULT (WINAPI *mfstart_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mfshut_t)(void);
    typedef HRESULT (WINAPI *pcfu_t)(LPCWSTR, LPWSTR *);
    typedef HRESULT (WINAPI *mfa_t)(void **, UINT32);
    typedef HRESULT (WINAPI *mfser_t)(void *, DWORD, void *);
    typedef HRESULT (WINAPI *mfdeser_t)(void *, DWORD, void *);
    typedef HRESULT (WINAPI *csog_t)(HGLOBAL, BOOL, void **);
    typedef void (WINAPI *ctmf_t)(void *);

    mfstart_t pStart = (mfstart_t)GetProcAddress(h, "MFStartup");
    mfshut_t pShut = (mfshut_t)GetProcAddress(h, "MFShutdown");
    pcfu_t pUrl = (pcfu_t)GetProcAddress(h, "MFCreatePathFromURL");
    mfa_t pAttr = (mfa_t)GetProcAddress(h, "MFCreateAttributes");
    mfser_t pSer = (mfser_t)GetProcAddress(h, "MFSerializeAttributesToStream");
    mfdeser_t pDeser = (mfdeser_t)GetProcAddress(h, "MFDeserializeAttributesFromStream");
    csog_t pStm = (csog_t)GetProcAddress(ole, "CreateStreamOnHGlobal");
    ctmf_t pFree = (ctmf_t)GetProcAddress(ole, "CoTaskMemFree");
    CHECK(pStart && pShut && pUrl && pAttr && pSer && pDeser && pStm && pFree, "mfplat exports");
    if (!pStart || !pShut || !pUrl || !pAttr || !pSer || !pDeser || !pStm || !pFree) return;

    CHECK(SUCCEEDED(pStart(0x00020070, 0)), "MFStartup");
    for (int i = 0; i < 3; i++) {
        LPWSTR path = NULL;
        HRESULT hr = pUrl(L"file:///C:/Windows/win.ini", &path);
        CHECK(SUCCEEDED(hr) && path != NULL, "MFCreatePathFromURL");
        if (path) pFree(path);

        /* Exercise CoMarshalInterface + CoUnmarshalInterface via MFSerialize/Deserialize with VT_UNKNOWN */
        void *a1 = NULL, *a2 = NULL, *inner = NULL, *stm = NULL;
        CHECK(SUCCEEDED(pAttr(&a1, 2)) && a1 != NULL, "MFCreateAttributes a1");
        CHECK(SUCCEEDED(pAttr(&a2, 2)) && a2 != NULL, "MFCreateAttributes a2");
        CHECK(SUCCEEDED(pAttr(&inner, 1)) && inner != NULL, "MFCreateAttributes inner");
        CHECK(SUCCEEDED(pStm(NULL, TRUE, &stm)) && stm != NULL, "CreateStreamOnHGlobal");
        if (a1 && a2 && inner && stm) {
            /* IMFAttributes::SetUnknown is slot 27 (3 IUnknown + 24) */
            static const GUID kTestAttr = { 0x11223344, 0x5566, 0x7788, { 0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x01 } };
            typedef HRESULT (WINAPI *setunk_t)(void *, const GUID *, void *);
            typedef HRESULT (WINAPI *seek_t)(void *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
            void **vt_a1 = *(void ***)a1;
            void **vt_stm = *(void ***)stm;
            CHECK(SUCCEEDED(((setunk_t)vt_a1[27])(a1, &kTestAttr, inner)), "IMFAttributes::SetUnknown");
            CHECK(SUCCEEDED(pSer(a1, 0, stm)), "MFSerializeAttributesToStream");
            LARGE_INTEGER zero = {0};
            ((seek_t)vt_stm[5])(stm, zero, 0, NULL);
            CHECK(SUCCEEDED(pDeser(a2, 0, stm)), "MFDeserializeAttributesFromStream");
        }
        if (stm) unk_release(stm);
        if (inner) unk_release(inner);
        if (a2) unk_release(a2);
        if (a1) unk_release(a1);
    }
    pShut();
}

static void test_marshal(void)
{
    HMODULE ole = GetModuleHandleA("ole32.dll");
    if (!ole) ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "ole32 handle");
    if (!ole) return;
    typedef HRESULT (WINAPI *cgpsc_t)(const GUID *, GUID *);
    typedef HRESULT (WINAPI *cftm_t)(void *, void **);
    typedef HRESULT (WINAPI *cmit_t)(const GUID *, void *, void **);
    typedef HRESULT (WINAPI *cgirs_t)(void *, const GUID *, void **);
    cgpsc_t pGetPS = (cgpsc_t)GetProcAddress(ole, "CoGetPSClsid");
    cftm_t pFtm = (cftm_t)GetProcAddress(ole, "CoCreateFreeThreadedMarshaler");
    cmit_t pMar = (cmit_t)GetProcAddress(ole, "CoMarshalInterThreadInterfaceInStream");
    cgirs_t pUnm = (cgirs_t)GetProcAddress(ole, "CoGetInterfaceAndReleaseStream");
    CHECK(pGetPS && pFtm && pMar && pUnm, "marshal exports");
    if (!pGetPS || !pFtm || !pMar || !pUnm) return;

    for (int i = 0; i < 3; i++) {
        GUID clsid = {0};
        (void)pGetPS(&kIID_IUnknown, &clsid);
        void *ftm = NULL;
        HRESULT hr = pFtm(NULL, &ftm);
        CHECK(SUCCEEDED(hr) && ftm != NULL, "CoCreateFreeThreadedMarshaler");
        if (ftm) {
            void *stm = NULL;
            hr = pMar(&kIID_IUnknown, ftm, &stm);
            CHECK(SUCCEEDED(hr) && stm != NULL, "CoMarshalInterThreadInterfaceInStream");
            if (stm) {
                void *out = NULL;
                hr = pUnm(stm, &kIID_IUnknown, &out);
                CHECK(SUCCEEDED(hr) && out != NULL, "CoGetInterfaceAndReleaseStream");
                if (out) unk_release(out);
            }
            unk_release(ftm);
        }
    }
}

static void test_actctx(void)
{
    WCHAR tmpdir[MAX_PATH] = {0}, mpath[MAX_PATH] = {0};
    DWORD n = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW for actctx");
    if (!n) return;
    swprintf(mpath, MAX_PATH, L"%ls\\sib_cxa5_%lu.manifest", tmpdir, (unsigned long)GetCurrentProcessId());
    static const char kManifest[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <assemblyIdentity type=\"win32\" name=\"SibCxa5.Test\" version=\"1.0.0.0\"/>\r\n"
        "</assembly>\r\n";
    HANDLE hf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create manifest file");
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, kManifest, (DWORD)(sizeof(kManifest) - 1), &wr, NULL);
        CloseHandle(hf);
    }
    for (int i = 0; i < 3; i++) {
        ACTCTXW ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.cbSize = sizeof(ctx);
        ctx.lpSource = mpath;
        HANDLE hctx = CreateActCtxW(&ctx);
        CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxW manifest");
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            CHECK(ActivateActCtx(hctx, &cookie), "ActivateActCtx");
            CHECK(DeactivateActCtx(0, cookie), "DeactivateActCtx");
            ReleaseActCtx(hctx);
        }
    }
    DeleteFileW(mpath);
}

static void test_rasapi32(void)
{
    HMODULE h = LoadLibraryA("rasapi32.dll");
    CHECK(h != NULL, "load rasapi32.dll");
    if (!h) return;
    typedef DWORD (WINAPI *ges_t)(UINT, LPWSTR, DWORD);
    typedef DWORD (WINAPI *gap_t)(DWORD, LPVOID, LPDWORD);
    typedef DWORD (WINAPI *sap_t)(DWORD, LPVOID, DWORD);
    ges_t pGes = (ges_t)GetProcAddress(h, "RasGetErrorStringW");
    gap_t pGap = (gap_t)GetProcAddress(h, "RasGetAutodialParamW");
    sap_t pSap = (sap_t)GetProcAddress(h, "RasSetAutodialParamW");
    CHECK(pGes && pGap && pSap, "rasapi32 exports");
    if (pGes && pGap && pSap) {
        for (int i = 0; i < 3; i++) {
            WCHAR msg[256] = {0};
            DWORD r = pGes(ERROR_INVALID_HANDLE, msg, 256);
            CHECK(r == 0 && msg[0] != 0, "RasGetErrorStringW(ERROR_INVALID_HANDLE)");
            DWORD val = 0, cb = sizeof(val);
            r = pGap(0 /* RASADP_DisableConnectionQuery */, &val, &cb);
            CHECK(r == 0, "RasGetAutodialParamW");
            r = pSap(0, &val, sizeof(val));
            CHECK(r == 0, "RasSetAutodialParamW");
        }
    }
}

static void test_p2_web_ifaces(void)
{
    HMODULE h = LoadLibraryA("urlmon.dll");
    CHECK(h != NULL, "load urlmon.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *cu_t)(LPCWSTR, DWORD, DWORD_PTR, void **);
    cu_t pCreateUri = (cu_t)GetProcAddress(h, "CreateUri");
    CHECK(pCreateUri != NULL, "urlmon CreateUri");
    if (!pCreateUri) return;
    static const GUID kIID_IUriBuilderFactory = { 0xE982CE48, 0x0B96, 0x440C, { 0xBC,0x37,0x0C,0x86,0x9B,0x27,0xA2,0x9E } };
    for (int i = 0; i < 3; i++) {
        void *uri = NULL;
        HRESULT hr = pCreateUri(L"https://example.com/path?q=1", 0, 0, &uri);
        CHECK(SUCCEEDED(hr) && uri != NULL, "CreateUri");
        if (uri) {
            void *bf = NULL;
            hr = unk_qi(uri, &kIID_IUriBuilderFactory, &bf);
            CHECK(SUCCEEDED(hr) && bf != NULL, "QI IUriBuilderFactory");
            if (bf) {
                typedef HRESULT (WINAPI *cb_t)(void *, DWORD, ULONG_PTR, void **);
                void **vt = *(void ***)bf;
                void *b1 = NULL, *b2 = NULL;
                CHECK(SUCCEEDED(((cb_t)vt[3])(bf, 0, 0, &b1)) && b1 != NULL, "CreateIUriBuilder");
                CHECK(SUCCEEDED(((cb_t)vt[4])(bf, 0, 0, &b2)) && b2 != NULL, "CreateInitializedIUriBuilder");
                if (b1) unk_release(b1);
                if (b2) unk_release(b2);
                unk_release(bf);
            }
            unk_release(uri);
        }
    }
}

static void test_odbc32(void)
{
    HMODULE h = LoadLibraryA("odbccp32.dll");
    CHECK(h != NULL, "load odbccp32.dll");
    if (!h) return;
    typedef BOOL (WINAPI *scds_t)(HWND, WORD, LPCWSTR, LPCWSTR);
    scds_t pCfg = (scds_t)GetProcAddress(h, "SQLConfigDataSourceW");
    CHECK(pCfg != NULL, "SQLConfigDataSourceW export");
    if (pCfg) {
        for (int i = 0; i < 3; i++) {
            /* Invalid non-null HWND exercises odbc_check_hwnd -> cached user32!IsWindow */
            BOOL ok = pCfg((HWND)(ULONG_PTR)0x12345, 1, L"SQL Server", L"DSN=sib_cxa5\0");
            CHECK(!ok, "SQLConfigDataSourceW rejects invalid HWND");
        }
    }
}

static void test_mfengine(void)
{
    HMODULE ole = GetModuleHandleA("ole32.dll");
    HMODULE mf = GetModuleHandleA("mfplat.dll");
    if (!mf) mf = LoadLibraryA("mfplat.dll");
    if (!ole || !mf) return;
    typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
    typedef HRESULT (WINAPI *mfstart_t)(ULONG, DWORD);
    typedef HRESULT (WINAPI *mfshut_t)(void);
    typedef HRESULT (WINAPI *mfa_t)(void **, UINT32);
    cci_t pCci = (cci_t)GetProcAddress(ole, "CoCreateInstance");
    mfstart_t pStart = (mfstart_t)GetProcAddress(mf, "MFStartup");
    mfshut_t pShut = (mfshut_t)GetProcAddress(mf, "MFShutdown");
    mfa_t pAttr = (mfa_t)GetProcAddress(mf, "MFCreateAttributes");
    if (!pCci || !pStart || !pShut || !pAttr) return;

    static const GUID kCLSID_MECF = { 0xb44392da, 0x499b, 0x446b, { 0xa4,0xcb,0x00,0x5f,0xea,0xd0,0xe6,0xd5 } };
    static const GUID kIID_MECF   = { 0x4d645ace, 0x26aa, 0x4688, { 0x9b,0xe1,0xdf,0x35,0x16,0x99,0x0b,0x93 } };
    static const GUID kIID_MEEx   = { 0x83015ead, 0xb1e6, 0x40d0, { 0xa9,0x8a,0x37,0x14,0x5f,0xfe,0x1a,0xd1 } };
    static const GUID kAttrCb     = { 0xc60381b8, 0x83a4, 0x41f8, { 0xa3,0xd0,0xde,0x05,0x07,0x68,0x49,0xa9 } };

    CHECK(SUCCEEDED(pStart(0x00020070, 0)), "MFStartup for mfengine");
    void *cf = NULL;
    HRESULT hr = pCci(&kCLSID_MECF, NULL, 1 /* CLSCTX_INPROC_SERVER */, &kIID_MECF, &cf);
    CHECK(SUCCEEDED(hr) && cf != NULL, "CoCreateInstance MFMediaEngineClassFactory");
    if (cf) {
        for (int i = 0; i < 2; i++) {
            NotifyObj notify = { &g_notify_vtbl, 1 };
            void *attr = NULL;
            CHECK(SUCCEEDED(pAttr(&attr, 2)) && attr != NULL, "MFCreateAttributes for mfengine");
            if (attr) {
                typedef HRESULT (WINAPI *setunk_t)(void *, const GUID *, void *);
                ((setunk_t)(*(void ***)attr)[27])(attr, &kAttrCb, &notify);
                typedef HRESULT (WINAPI *ci_t)(void *, DWORD, void *, void **);
                void *eng = NULL;
                hr = ((ci_t)(*(void ***)cf)[3])(cf, 0, attr, &eng);
                CHECK(SUCCEEDED(hr) && eng != NULL, "MFMediaEngineClassFactory::CreateInstance");
                if (eng) {
                    void *ex = NULL;
                    hr = unk_qi(eng, &kIID_MEEx, &ex);
                    CHECK(SUCCEEDED(hr) && ex != NULL, "QI IMFMediaEngineEx");
                    if (ex) {
                        void **vt = *(void ***)ex;
                        typedef HRESULT (WINAPI *ewsm_t)(void *, BOOL);
                        typedef HRESULT (WINAPI *gvsh_t)(void *, HANDLE *);
                        typedef HRESULT (WINAPI *shut_t)(void *);
                        hr = ((ewsm_t)vt[71])(ex, TRUE);
                        CHECK(SUCCEEDED(hr), "EnableWindowlessSwapchainMode(TRUE)");
                        if (SUCCEEDED(hr)) {
                            HANDLE hsc = NULL;
                            hr = ((gvsh_t)vt[72])(ex, &hsc);
                            CHECK(SUCCEEDED(hr) && hsc != NULL, "GetVideoSwapchainHandle");
                            if (hsc) CloseHandle(hsc);
                            CHECK(SUCCEEDED(((ewsm_t)vt[71])(ex, FALSE)), "EnableWindowlessSwapchainMode(FALSE)");
                        }
                        ((shut_t)vt[42])(ex);
                        unk_release(ex);
                    }
                    unk_release(eng);
                }
                unk_release(attr);
            }
        }
        unk_release(cf);
    }
    pShut();
}

static void test_dplay(void)
{
    HMODULE h = LoadLibraryA("dplayx.dll");
    CHECK(h != NULL, "load dplayx.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *dpc_t)(const GUID *, void **, void *);
    dpc_t pDpc = (dpc_t)GetProcAddress(h, "DirectPlayCreate");
    CHECK(pDpc != NULL, "DirectPlayCreate export");
    static const GUID kDPSPGUID_TCPIP = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
    if (pDpc) {
        for (int i = 0; i < 3; i++) {
            void *dp = NULL;
            HRESULT hr = pDpc(&kDPSPGUID_TCPIP, &dp, NULL);
            CHECK(SUCCEEDED(hr) && dp != NULL, "DirectPlayCreate(TCPIP)");
            if (dp) unk_release(dp);
        }
    }
}

static void test_mpr(void)
{
    HMODULE h = LoadLibraryA("mpr.dll");
    CHECK(h != NULL, "load mpr.dll");
    if (!h) return;
    typedef DWORD (WINAPI *woe_t)(DWORD, DWORD, DWORD, void *, HANDLE *);
    typedef DWORD (WINAPI *wce_t)(HANDLE);
    woe_t pOpen = (woe_t)GetProcAddress(h, "WNetOpenEnumW");
    wce_t pClose = (wce_t)GetProcAddress(h, "WNetCloseEnum");
    CHECK(pOpen && pClose, "mpr exports");
    if (pOpen && pClose) {
        for (int i = 0; i < 3; i++) {
            HANDLE he = NULL;
            DWORD r = pOpen(2 /* RESOURCE_GLOBALNET */, 1 /* RESOURCETYPE_DISK */, 0, NULL, &he);
            CHECK(r == NO_ERROR && he != NULL, "WNetOpenEnumW");
            if (he) CHECK(pClose(he) == NO_ERROR, "WNetCloseEnum");
        }
    }
}

static void test_licensing(void)
{
    HMODULE hslc = LoadLibraryA("slc.dll");
    HMODULE hsppc = LoadLibraryA("sppc.dll");
    CHECK(hslc != NULL && hsppc != NULL, "load slc + sppc");
    if (!hslc || !hsppc) return;
    typedef HRESULT (WINAPI *slopen_t)(HANDLE *);
    typedef HRESULT (WINAPI *slclose_t)(HANDLE);
    typedef HRESULT (WINAPI *slreg_t)(HANDLE, LPCWSTR, const GUID *, HANDLE);
    typedef HRESULT (WINAPI *slfire_t)(HANDLE, LPCWSTR, const GUID *);
    typedef HRESULT (WINAPI *slgath_t)(BOOL, LPCWSTR, HANDLE);
    typedef HRESULT (WINAPI *sldep_t)(HANDLE);
    slopen_t pOpen = (slopen_t)GetProcAddress(hslc, "SLOpen");
    slclose_t pClose = (slclose_t)GetProcAddress(hslc, "SLClose");
    slreg_t pReg = (slreg_t)GetProcAddress(hslc, "SLRegisterEvent");
    slfire_t pFire = (slfire_t)GetProcAddress(hslc, "SLFireEvent");
    slgath_t pGath = (slgath_t)GetProcAddress(hsppc, "SLGatherMigrationBlob");
    sldep_t pDep = (sldep_t)GetProcAddress(hsppc, "SLDepositMigrationBlob");
    CHECK(pOpen && pClose && pReg && pFire && pGath && pDep, "licensing exports");
    if (!pOpen || !pClose || !pReg || !pFire || !pGath || !pDep) return;

    WCHAR tmpdir[MAX_PATH] = {0}, fpath[MAX_PATH] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(fpath, MAX_PATH, L"%ls\\sib_cxa5_sl_%lu.bin", tmpdir, (unsigned long)GetCurrentProcessId());
    static const GUID kAppId = { 0x55c92734, 0xd682, 0x4d71, { 0x98,0x3e,0xd6,0xec,0x3f,0x16,0x05,0x9f } };

    for (int i = 0; i < 3; i++) {
        HANDLE hs = NULL;
        CHECK(SUCCEEDED(pOpen(&hs)) && hs != NULL, "SLOpen");
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        CHECK(ev != NULL, "CreateEventW for SL");
        if (hs && ev) {
            CHECK(SUCCEEDED(pReg(hs, L"msft:rm/algorithm/flags/1.0", &kAppId, ev)), "SLRegisterEvent");
            CHECK(SUCCEEDED(pFire(hs, L"msft:rm/algorithm/flags/1.0", &kAppId)), "SLFireEvent");
            CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "SLFireEvent signaled event");
        }
        if (hs) CHECK(SUCCEEDED(pClose(hs)), "SLClose");
        if (ev) CloseHandle(ev);

        HANDLE hf = CreateFileW(fpath, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(hf != INVALID_HANDLE_VALUE, "create SL migration file");
        if (hf != INVALID_HANDLE_VALUE) {
            CHECK(SUCCEEDED(pGath(FALSE, NULL, hf)), "SLGatherMigrationBlob");
            SetFilePointer(hf, 0, NULL, FILE_BEGIN);
            CHECK(SUCCEEDED(pDep(hf)), "SLDepositMigrationBlob");
            CloseHandle(hf);
        }
    }
    DeleteFileW(fpath);
}

static void test_imagehlp(void)
{
    HMODULE h = LoadLibraryA("imagehlp.dll");
    CHECK(h != NULL, "load imagehlp.dll");
    if (!h) return;
    typedef BOOL (WINAPI *bie_t)(DWORD, const char *, const char *, const char *, void *);
    bie_t pBind = (bie_t)GetProcAddress(h, "BindImageEx");
    CHECK(pBind != NULL, "BindImageEx export");
    if (!pBind) return;
    char self_path[MAX_PATH] = {0}, tmpdir[MAX_PATH] = {0}, copy_path[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, self_path, MAX_PATH);
    GetTempPathA(MAX_PATH, tmpdir);
    snprintf(copy_path, sizeof(copy_path), "%s\\sib_cxa5_img_%lu.exe", tmpdir, (unsigned long)GetCurrentProcessId());
    if (CopyFileA(self_path, copy_path, FALSE)) {
        for (int i = 0; i < 2; i++) {
            /* BIND_NO_UPDATE=0x2 | BIND_NO_BOUND_IMPORTS=0x1: exercises dep lookup without rewriting */
            BOOL ok = pBind(0x3, copy_path, NULL, NULL, NULL);
            CHECK(ok, "BindImageEx");
        }
        DeleteFileA(copy_path);
    }
}

static void test_shdocvw(void)
{
    HMODULE ole = GetModuleHandleA("ole32.dll");
    if (!ole) ole = LoadLibraryA("ole32.dll");
    if (!ole) return;
    typedef HRESULT (WINAPI *cci_t)(const GUID *, void *, DWORD, const GUID *, void **);
    cci_t pCci = (cci_t)GetProcAddress(ole, "CoCreateInstance");
    if (!pCci) return;
    static const GUID kCLSID_CUrlHistory = { 0x3c374a40, 0xbae4, 0x11cf, { 0xbf,0x7d,0x00,0xaa,0x00,0x69,0x46,0xee } };
    static const GUID kIID_IUrlHistoryStg = { 0x3c374a41, 0xbae4, 0x11cf, { 0xbf,0x7d,0x00,0xaa,0x00,0x69,0x46,0xee } };

    void *uh = NULL;
    HRESULT hr = pCci(&kCLSID_CUrlHistory, NULL, 1 /* CLSCTX_INPROC_SERVER */, &kIID_IUrlHistoryStg, &uh);
    CHECK(SUCCEEDED(hr) && uh != NULL, "CoCreateInstance CUrlHistory");
    if (uh) {
        void **vt = *(void ***)uh;
        typedef HRESULT (WINAPI *addurl_t)(void *, LPCWSTR, LPCWSTR, DWORD);
        typedef HRESULT (WINAPI *bind_t)(void *, LPCWSTR, const GUID *, void **);
        for (int i = 0; i < 3; i++) {
            CHECK(SUCCEEDED(((addurl_t)vt[3])(uh, L"https://example.com/sib5", L"Sib5", 0)), "IUrlHistoryStg::AddUrl");
            void *mk = NULL;
            hr = ((bind_t)vt[6])(uh, L"https://example.com/sib5", &kIID_IMoniker, &mk);
            CHECK(SUCCEEDED(hr) && mk != NULL, "IUrlHistoryStg::BindToObject(IMoniker)");
            if (mk) unk_release(mk);
        }
        unk_release(uh);
    }
}

int main(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    typedef void (WINAPI *couninit_t)(void);
    coinit_t pCoInit = ole ? (coinit_t)GetProcAddress(ole, "CoInitializeEx") : NULL;
    couninit_t pCoUninit = ole ? (couninit_t)GetProcAddress(ole, "CoUninitialize") : NULL;
    if (pCoInit) pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);

    test_fusion();
    test_user32_xproc();
    test_mfplat();
    test_marshal();
    test_actctx();
    test_rasapi32();
    test_p2_web_ifaces();
    test_odbc32();
    test_mfengine();
    test_dplay();
    test_mpr();
    test_licensing();
    test_imagehlp();
    test_shdocvw();

    if (pCoUninit) pCoUninit();
    if (g_fail) {
        printf("TEST_SIB_CXA_API_DIRECT5_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT5_1440 OK\n");
    return 0;
}
