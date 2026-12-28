/*
 * Regression test for Sweep 147 P2 Win11 26100 Parity Mismatches (S147-OPEN-8..15, 17):
 *  1. S147-OPEN-8  (setupapi, cfgmgr32): SetupDiLoadDeviceIcon(INVALID, NULL) fallback 1/0,
 *     pSetupGetDriverDate(INVALID) 0/0, CM_Duplicate_PowerScheme & CM_Move_DevNode[_Ex] -> 52.
 *  2. S147-OPEN-9  (dbgeng): IDebugSymbols::GetSymbolOptions non-zero default,
 *     unattached IDebugAdvanced::GetThreadContext -> E_UNEXPECTED (0x8000FFFF).
 *  3. S147-OPEN-10 (dbghelp): SymGetDiaSession unmapped base -> LastError 0x80070057.
 *  4. S147-OPEN-11 (winspool, msisip): GetPrintOutputInfo(NULL, NULL) -> 0x80070057,
 *     MsiSIPCreateIndirectData zeroed subject -> LastError 87 (vs missing file -> 2).
 *  5. S147-OPEN-12 (shell32): Desktop IShellFolder rejects IPersistFolder3 (E_NOINTERFACE)
 *     while keeping IPersistFolder2 and filesystem folder IPersistFolder3.
 *  6. S147-OPEN-13 (uxtheme): GetTheme{TimingFunction,AnimationProperty,AnimationTransform}(NULL)
 *     -> 0x80070057; DrawThemeParentBackgroundEx(NULL, NULL) -> 0x80070006.
 *  7. S147-OPEN-14 (mfplat, msdmo): MFCreateStagingSurfaceWrapper(NULL, NULL, &out) -> E_POINTER;
 *     DMORegister(NULL, valid, valid) -> E_FAIL vs (NULL, valid, GUID_NULL) -> E_INVALIDARG;
 *     DMOUnregister(missing, missing_cat) -> S_OK vs existing_cat -> S_FALSE.
 *  8. S147-OPEN-15 (msxml6): DOMDocument60 IDispatchEx::GetNextDispID -> E_NOTIMPL;
 *     XSLTemplate60::createProcessor without stylesheet -> E_FAIL.
 *  9. S147-OPEN-17 (gdi32): GetAspectRatioFilterEx (0,0) when ASPECT_FILTERING off and (1,1) when on;
 *     SetTextCharacterExtra(dc, 0x80000000) rejected returning 0x80000000 leaving state intact.
 */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <shlobj.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* 1. S147-OPEN-8: setupapi & cfgmgr32 */
static void test_s147_open8(void)
{
    HMODULE hsp = LoadLibraryA("setupapi.dll");
    HMODULE hcm = LoadLibraryA("cfgmgr32.dll");
    CHECK(hsp != NULL && hcm != NULL, "load setupapi/cfgmgr32");
    if (!hsp || !hcm) return;

    typedef BOOL (WINAPI *ldi_t)(void *, void *, UINT, UINT, DWORD, HICON *);
    typedef BOOL (WINAPI *dd_t)(HANDLE, const WCHAR *, FILETIME *);
    typedef DWORD (WINAPI *dup_t)(const GUID *, GUID **, void *);
    typedef DWORD (WINAPI *mv_t)(DWORD, DWORD, ULONG);
    typedef DWORD (WINAPI *mvx_t)(DWORD, DWORD, ULONG, void *);

    ldi_t pLdi = (ldi_t)(void *)GetProcAddress(hsp, "SetupDiLoadDeviceIcon");
    dd_t  pDd  = (dd_t)(void *)GetProcAddress(hsp, "pSetupGetDriverDate");
    dup_t pDup = (dup_t)(void *)GetProcAddress(hcm, "CM_Duplicate_PowerScheme");
    mv_t  pMv  = (mv_t)(void *)GetProcAddress(hcm, "CM_Move_DevNode");
    mvx_t pMvx = (mvx_t)(void *)GetProcAddress(hcm, "CM_Move_DevNode_Ex");
    CHECK(pLdi && pDd && pDup && pMv && pMvx, "open8 exports");
    if (!pLdi || !pDd || !pDup || !pMv || !pMvx) return;

    HICON ico = NULL;
    SetLastError(0x13572468u);
    BOOL ok = pLdi(INVALID_HANDLE_VALUE, NULL, 32, 32, 0, &ico);
    CHECK(ok && GetLastError() == 0 && ico != NULL, "SetupDiLoadDeviceIcon(INVALID, NULL) ok=%d gle=%lu ico=%p",
          ok, (unsigned long)GetLastError(), (void *)ico);
    if (ico) DestroyIcon(ico);

    ico = NULL;
    SetLastError(0x13572468u);
    ok = pLdi(NULL, NULL, 16, 16, 0, &ico);
    CHECK(ok && GetLastError() == 0 && ico != NULL, "SetupDiLoadDeviceIcon(NULL, NULL) ok=%d gle=%lu",
          ok, (unsigned long)GetLastError());
    if (ico) DestroyIcon(ico);

    SetLastError(0);
    CHECK(!pLdi(INVALID_HANDLE_VALUE, NULL, 32, 32, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetupDiLoadDeviceIcon(NULL out) -> 87");

    FILETIME ft = { 0x11111111u, 0x22222222u };
    SetLastError(0x13572468u);
    ok = pDd(INVALID_HANDLE_VALUE, NULL, &ft);
    CHECK(!ok && GetLastError() == 0 && ft.dwLowDateTime == 0 && ft.dwHighDateTime == 0,
          "pSetupGetDriverDate(INVALID) ok=%d gle=%lu", ok, (unsigned long)GetLastError());

    static const GUID kBal = { 0x381b4222u, 0xf694u, 0x41f0u, { 0x96,0x85,0xff,0x5b,0xb2,0x60,0xdf,0x2e } };
    GUID *out_g = NULL;
    CHECK(pDup(NULL, NULL, NULL) == 52u, "CM_Duplicate_PowerScheme(NULL) -> 52");
    CHECK(pDup(&kBal, &out_g, NULL) == 52u && out_g == NULL, "CM_Duplicate_PowerScheme(valid) -> 52");
    CHECK(pMv(0, 0, 0) == 52u, "CM_Move_DevNode(0,0,0) -> 52");
    CHECK(pMvx(1, 2, 0, NULL) == 52u, "CM_Move_DevNode_Ex -> 52");

    FreeLibrary(hcm);
    FreeLibrary(hsp);
}

/* 2. S147-OPEN-9: dbgeng */
static void test_s147_open9(void)
{
    static const GUID kIID_IDebugClient   = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
    static const GUID kIID_IDebugSymbols  = { 0x8c31e98c, 0x983a, 0x48a5, { 0x90,0x16,0x6f,0xe5,0xd6,0x67,0xa9,0x50 } };
    static const GUID kIID_IDebugAdvanced = { 0xf2df5f53, 0x071f, 0x47bd, { 0x9d,0xe6,0x57,0x34,0xc3,0xfe,0xd6,0x89 } };

    HMODULE m = LoadLibraryA("dbgeng.dll");
    CHECK(m != NULL, "load dbgeng.dll");
    if (!m) return;
    typedef HRESULT (WINAPI *dc_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG   (WINAPI *rel_t)(void *);
    typedef HRESULT (WINAPI *gso_t)(void *, ULONG *);
    typedef HRESULT (WINAPI *gtc_t)(void *, void *, ULONG);
    typedef HRESULT (WINAPI *att_t)(void *, ULONG64, ULONG, ULONG);

    dc_t pCreate = (dc_t)(void *)GetProcAddress(m, "DebugCreate");
    CHECK(pCreate != NULL, "DebugCreate export");
    if (!pCreate) { FreeLibrary(m); return; }

    void *client = NULL;
    CHECK(pCreate(&kIID_IDebugClient, &client) == S_OK && client, "DebugCreate");
    if (client) {
        void **cv = *(void ***)client;
        void *sym = NULL, *adv = NULL;
        CHECK(((qi_t)cv[0])(client, &kIID_IDebugSymbols, &sym) == S_OK && sym, "QI IDebugSymbols");
        if (sym) {
            void **sv = *(void ***)sym;
            ULONG opts = 0;
            CHECK(((gso_t)sv[3])(sym, &opts) == S_OK && opts != 0,
                  "IDebugSymbols::GetSymbolOptions non-zero default (0x%08lx)", (unsigned long)opts);
            ((rel_t)sv[2])(sym);
        }
        CHECK(((qi_t)cv[0])(client, &kIID_IDebugAdvanced, &adv) == S_OK && adv, "QI IDebugAdvanced");
        if (adv) {
            void **av = *(void ***)adv;
            CONTEXT ctx;
            memset(&ctx, 0, sizeof ctx);
            CHECK(((gtc_t)av[3])(adv, NULL, 0) == (HRESULT)0x8000FFFF,
                  "unattached GetThreadContext(NULL, 0) -> E_UNEXPECTED");
            CHECK(((gtc_t)av[3])(adv, &ctx, sizeof ctx) == (HRESULT)0x8000FFFF,
                  "unattached GetThreadContext(&ctx) -> E_UNEXPECTED");

            /* Once attached, NULL buffer -> E_INVALIDARG and valid buffer -> S_OK */
            CHECK(((att_t)cv[12])(client, 0, GetCurrentProcessId(), 1 /* NONINVASIVE */) == S_OK, "AttachProcess(self)");
            CHECK(((gtc_t)av[3])(adv, NULL, 0) == E_INVALIDARG, "attached GetThreadContext(NULL, 0) -> E_INVALIDARG");
            CHECK(((gtc_t)av[3])(adv, &ctx, sizeof ctx) == S_OK, "attached GetThreadContext(&ctx) -> S_OK");
            ((rel_t)av[2])(adv);
        }
        ((rel_t)cv[2])(client);
    }
    FreeLibrary(m);
}

/* 3. S147-OPEN-10: dbghelp */
static void test_s147_open10(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    CHECK(dh != NULL, "load dbghelp.dll");
    if (!dh) return;
    typedef BOOL (WINAPI *gdia_t)(HANDLE, DWORD64, void **);
    gdia_t pGetDia = (gdia_t)(void *)GetProcAddress(dh, "SymGetDiaSession");
    CHECK(pGetDia != NULL, "SymGetDiaSession export");
    if (pGetDia) {
        HANDLE proc = GetCurrentProcess();
        CHECK(SymInitialize(proc, NULL, FALSE), "SymInitialize");
        void *sess = (void *)(uintptr_t)1;
        SetLastError(0);
        BOOL ok = pGetDia(proc, 0x77770000ULL, &sess);
        CHECK(!ok && GetLastError() == 0x80070057u && sess == NULL,
              "SymGetDiaSession unmapped base ok=%d gle=0x%08lx sess=%p", ok, (unsigned long)GetLastError(), sess);
        SetLastError(0);
        CHECK(!pGetDia(proc, 0x77770000ULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SymGetDiaSession(NULL out) -> 87");
        SymCleanup(proc);
    }
    FreeLibrary(dh);
}

/* 4. S147-OPEN-11: winspool & msisip */
static void test_s147_open11(void)
{
    HMODULE hws = LoadLibraryA("winspool.drv");
    CHECK(hws != NULL, "load winspool.drv");
    if (hws) {
        typedef LONG (WINAPI *gpoi_t)(HWND, LPCWSTR, HANDLE *, LPWSTR *);
        gpoi_t pGpoi = (gpoi_t)(void *)GetProcAddress(hws, "GetPrintOutputInfo");
        CHECK(pGpoi != NULL, "GetPrintOutputInfo export");
        if (pGpoi) {
            HANDLE hf = (HANDLE)(uintptr_t)1;
            LPWSTR ps = (LPWSTR)(uintptr_t)1;
            CHECK(pGpoi(NULL, NULL, &hf, &ps) == (LONG)0x80070057 && hf == NULL && ps == NULL,
                  "GetPrintOutputInfo(NULL, NULL) -> 0x80070057");
            CHECK(pGpoi(NULL, L"", &hf, &ps) == (LONG)0x80070057,
                  "GetPrintOutputInfo(empty) -> 0x80070057");
            CHECK(pGpoi(NULL, L"TestPrinter", NULL, &ps) == (LONG)0x80070057,
                  "GetPrintOutputInfo(NULL ph_file) -> 0x80070057");
        }
        FreeLibrary(hws);
    }

    HMODULE hms = LoadLibraryA("msisip.dll");
    CHECK(hms != NULL, "load msisip.dll");
    if (hms) {
        typedef struct { DWORD cbData; BYTE *pbData; } BLOB_T;
        typedef struct { char *pszObjId; BLOB_T Parameters; } ALGID_T;
        typedef struct {
            DWORD cbSize;
            GUID *pgSubjectType;
            HANDLE hFile;
            const WCHAR *pwsFileName;
            const WCHAR *pwsDisplayName;
            DWORD dwReserved1;
            DWORD dwIntVersion;
            ULONG_PTR hProv;
            ALGID_T DigestAlgorithm;
            DWORD dwFlags;
            DWORD dwEncodingType;
            DWORD dwReserved2;
            DWORD fdwCAPISettings;
            DWORD fdwSecuritySettings;
            DWORD dwIndex;
            DWORD dwUnionChoice;
            void *psUnion;
            void *pClientData;
        } SUBJ_T;
        typedef BOOL (WINAPI *cid_t)(SUBJ_T *, DWORD *, void *);
        cid_t pCid = (cid_t)(void *)GetProcAddress(hms, "MsiSIPCreateIndirectData");
        CHECK(pCid != NULL, "MsiSIPCreateIndirectData export");
        if (pCid) {
            SUBJ_T z;
            memset(&z, 0, sizeof z);
            DWORD cb = 0;
            SetLastError(0);
            CHECK(!pCid(&z, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "MsiSIPCreateIndirectData(zeroed) -> 87 (gle=%lu)", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!pCid(NULL, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "MsiSIPCreateIndirectData(NULL) -> 87");
            z.cbSize = sizeof z;
            z.pwsFileName = L"C:\\no_such_file_s147_w2.msi";
            SetLastError(0);
            CHECK(!pCid(&z, &cb, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "MsiSIPCreateIndirectData(NULL DigestAlgorithm OID) -> 87 (gle=%lu)", (unsigned long)GetLastError());
            static const GUID kMsiSipGuid = { 0x000C10F1, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
            GUID sg = kMsiSipGuid;
            z.pgSubjectType = &sg;
            z.DigestAlgorithm.pszObjId = (char *)"1.3.14.3.2.26";
            BYTE out_buf[256];
            cb = sizeof(out_buf);
            SetLastError(0);
            CHECK(!pCid(&z, &cb, out_buf) && GetLastError() == ERROR_BAD_FORMAT,
                  "MsiSIPCreateIndirectData(missing file fill) -> 11 (gle=%lu)", (unsigned long)GetLastError());
        }
        FreeLibrary(hms);
    }
}

/* 5. S147-OPEN-12: shell32 Desktop IPersistFolder3 */
static void test_s147_open12(void)
{
    static const GUID kIID_IPersistFolder2 = { 0x1ac3d9f0, 0x175c, 0x11d1, { 0x95,0xbe,0x00,0x60,0x97,0x97,0xea,0x4f } };
    static const GUID kIID_IPersistFolder3 = { 0xcef04fdf, 0xfe72, 0x11d2, { 0x87,0xa5,0x00,0xc0,0x4f,0x68,0x37,0xcf } };

    IShellFolder *desk = NULL;
    CHECK(SHGetDesktopFolder(&desk) == S_OK && desk != NULL, "SHGetDesktopFolder");
    if (!desk) return;

    void *pf3 = (void *)(uintptr_t)1;
    CHECK(IShellFolder_QueryInterface(desk, &kIID_IPersistFolder3, &pf3) == E_NOINTERFACE && pf3 == NULL,
          "Desktop QI(IPersistFolder3) -> E_NOINTERFACE");

    IUnknown *pf2 = NULL;
    CHECK(IShellFolder_QueryInterface(desk, &kIID_IPersistFolder2, (void **)&pf2) == S_OK && pf2 != NULL,
          "Desktop QI(IPersistFolder2) -> S_OK");
    if (pf2) {
        void *pf3b = (void *)(uintptr_t)1;
        CHECK(IUnknown_QueryInterface(pf2, &kIID_IPersistFolder3, &pf3b) == E_NOINTERFACE && pf3b == NULL,
              "Desktop IPersistFolder2 QI(IPersistFolder3) -> E_NOINTERFACE");
        IUnknown_Release(pf2);
    }

    /* Non-Desktop filesystem folder must still expose IPersistFolder3 */
    LPITEMIDLIST pidl = NULL;
    WCHAR path[MAX_PATH] = L"C:\\Windows";
    if (SUCCEEDED(IShellFolder_ParseDisplayName(desk, NULL, NULL, path, NULL, &pidl, NULL)) && pidl) {
        IShellFolder *fsf = NULL;
        if (SUCCEEDED(IShellFolder_BindToObject(desk, pidl, NULL, &IID_IShellFolder, (void **)&fsf)) && fsf) {
            IUnknown *fpf3 = NULL;
            CHECK(IShellFolder_QueryInterface(fsf, &kIID_IPersistFolder3, (void **)&fpf3) == S_OK && fpf3 != NULL,
                  "Filesystem folder QI(IPersistFolder3) -> S_OK");
            if (fpf3) IUnknown_Release(fpf3);
            IShellFolder_Release(fsf);
        }
        CoTaskMemFree(pidl);
    }
    IShellFolder_Release(desk);
}

/* 6. S147-OPEN-13: uxtheme */
static void test_s147_open13(void)
{
    HMODULE hux = LoadLibraryA("uxtheme.dll");
    CHECK(hux != NULL, "load uxtheme.dll");
    if (!hux) return;

    typedef HRESULT (WINAPI *gttf_t)(HANDLE, int, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *gtap_t)(HANDLE, int, int, int, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *gtat_t)(HANDLE, int, int, DWORD, void *, DWORD, DWORD *);
    typedef HRESULT (WINAPI *dtpb_t)(HWND, HDC, DWORD, const RECT *);

    gttf_t pTf = (gttf_t)(void *)GetProcAddress(hux, "GetThemeTimingFunction");
    gtap_t pAp = (gtap_t)(void *)GetProcAddress(hux, "GetThemeAnimationProperty");
    gtat_t pAt = (gtat_t)(void *)GetProcAddress(hux, "GetThemeAnimationTransform");
    dtpb_t pBg = (dtpb_t)(void *)GetProcAddress(hux, "DrawThemeParentBackgroundEx");
    CHECK(pTf && pAp && pAt && pBg, "uxtheme exports");
    if (pTf && pAp && pAt && pBg) {
        BYTE buf[64];
        DWORD sz = 0;
        CHECK(pTf(NULL, 1, buf, sizeof buf, &sz) == (HRESULT)0x80070057, "GetThemeTimingFunction(NULL) -> E_INVALIDARG");
        CHECK(pAp(NULL, 1, 1, 1, buf, 4, &sz) == (HRESULT)0x80070057, "GetThemeAnimationProperty(NULL) -> E_INVALIDARG");
        CHECK(pAt(NULL, 1, 1, 0, buf, sizeof buf, &sz) == (HRESULT)0x80070057, "GetThemeAnimationTransform(NULL) -> E_INVALIDARG");
        CHECK(pBg(NULL, NULL, 0, NULL) == (HRESULT)0x80070006, "DrawThemeParentBackgroundEx(NULL, NULL) -> E_HANDLE");
        HDC dc = CreateCompatibleDC(NULL);
        CHECK(pBg(NULL, dc, 0, NULL) == (HRESULT)0x80070006, "DrawThemeParentBackgroundEx(NULL, dc) -> E_HANDLE");
        if (dc) DeleteDC(dc);
    }
    FreeLibrary(hux);
}

/* 7. S147-OPEN-14: mfplat & msdmo */
static void test_s147_open14(void)
{
    HMODULE hmf = LoadLibraryA("mfplat.dll");
    CHECK(hmf != NULL, "load mfplat.dll");
    if (hmf) {
        typedef HRESULT (WINAPI *stg_t)(void *, void *, void **);
        stg_t pStg = (stg_t)(void *)GetProcAddress(hmf, "MFCreateStagingSurfaceWrapper");
        CHECK(pStg != NULL, "MFCreateStagingSurfaceWrapper export");
        if (pStg) {
            void *out = (void *)(uintptr_t)1;
            CHECK(pStg(NULL, NULL, NULL) == E_POINTER, "MFCreateStagingSurfaceWrapper(NULL out) -> E_POINTER");
            CHECK(pStg(NULL, NULL, &out) == E_POINTER && out == NULL,
                  "MFCreateStagingSurfaceWrapper(NULL, NULL, &out) -> E_POINTER");
        }
        FreeLibrary(hmf);
    }

    HMODULE hdmo = LoadLibraryA("msdmo.dll");
    CHECK(hdmo != NULL, "load msdmo.dll");
    if (hdmo) {
        typedef HRESULT (WINAPI *reg_t)(LPCWSTR, const GUID *, const GUID *, DWORD, DWORD, const void *, DWORD, const void *);
        typedef HRESULT (WINAPI *unr_t)(const GUID *, const GUID *);
        reg_t pReg = (reg_t)(void *)GetProcAddress(hdmo, "DMORegister");
        unr_t pUnr = (unr_t)(void *)GetProcAddress(hdmo, "DMOUnregister");
        CHECK(pReg && pUnr, "msdmo exports");
        if (pReg && pUnr) {
            static const GUID kNull = { 0 };
            static const GUID kDmo  = { 0x5147a001u, 0x1440, 0x4000, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x07 } };
            static const GUID kCat  = { 0x5147c001u, 0x1440, 0x4000, { 0x80,0x01,0x02,0x03,0x04,0x05,0x06,0x08 } };
            CHECK(pReg(NULL, &kDmo, &kCat, 0, 0, NULL, 0, NULL) == E_FAIL,
                  "DMORegister(NULL, valid, valid) -> E_FAIL");
            CHECK(pReg(NULL, &kDmo, &kNull, 0, 0, NULL, 0, NULL) == E_INVALIDARG,
                  "DMORegister(NULL, valid, GUID_NULL) -> E_INVALIDARG");
            CHECK(pUnr(&kDmo, &kCat) == S_OK, "DMOUnregister(missing, missing_cat) -> S_OK");

            /* Register then unregister twice: first S_OK, second S_FALSE (category key now exists, S140-RP-08) */
            CHECK(pReg(L"S147W2TestDMO", &kDmo, &kCat, 0, 0, NULL, 0, NULL) == S_OK, "DMORegister valid");
            CHECK(pUnr(&kDmo, &kCat) == S_OK, "DMOUnregister registered -> S_OK");
            CHECK(pUnr(&kDmo, &kCat) == S_FALSE, "DMOUnregister existing empty cat -> S_FALSE");
            RegDeleteKeyW(HKEY_CLASSES_ROOT, L"DirectShow\\MediaObjects\\Categories\\5147C001-1440-4000-8001-020304050608");
        }
        FreeLibrary(hdmo);
    }
}

/* 8. S147-OPEN-15: msxml6 */
typedef struct IDispEx_S147 IDispEx_S147;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDispEx_S147 *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDispEx_S147 *);
    ULONG   (WINAPI *Release)(IDispEx_S147 *);
    HRESULT (WINAPI *GetTypeInfoCount)(IDispEx_S147 *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IDispEx_S147 *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IDispEx_S147 *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IDispEx_S147 *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *GetDispID)(IDispEx_S147 *, BSTR, DWORD, DISPID *);
    HRESULT (WINAPI *InvokeEx)(IDispEx_S147 *, DISPID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, IServiceProvider *);
    HRESULT (WINAPI *DeleteMemberByName)(IDispEx_S147 *, BSTR, DWORD);
    HRESULT (WINAPI *DeleteMemberByDispID)(IDispEx_S147 *, DISPID);
    HRESULT (WINAPI *GetMemberProperties)(IDispEx_S147 *, DISPID, DWORD, DWORD *);
    HRESULT (WINAPI *GetMemberName)(IDispEx_S147 *, DISPID, BSTR *);
    HRESULT (WINAPI *GetNextDispID)(IDispEx_S147 *, DWORD, DISPID, DISPID *);
    HRESULT (WINAPI *GetNameSpaceParent)(IDispEx_S147 *, IUnknown **);
} IDispEx_S147Vtbl;
struct IDispEx_S147 { const IDispEx_S147Vtbl *lpVtbl; };

#ifndef DISPID_STARTENUM
#define DISPID_STARTENUM ((DISPID)-1)
#endif

static void test_s147_open15(void)
{
    static const CLSID kCLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
    static const CLSID kCLSID_XSLTemplate60 = { 0x88d96a08, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
    static const IID   kIID_IDispatchEx     = { 0xa6ef9860, 0xc720, 0x11d0, { 0x93,0x37,0x00,0xa0,0xc9,0x0d,0xca,0xa9 } };
    static const IID   kIID_IXSLTemplate    = { 0x2933bf93, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };

    IDispEx_S147 *dex = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &kIID_IDispatchEx, (void **)&dex);
    CHECK(hr == S_OK && dex != NULL, "CoCreateInstance DOMDocument60 IDispatchEx hr=0x%08lx", (unsigned long)hr);
    if (dex) {
        BSTR nm = SysAllocString(L"nodeName");
        DISPID id = -1;
        CHECK(dex->lpVtbl->GetDispID(dex, nm, 0, &id) == S_OK && id != -1, "DOMDocument60::GetDispID");
        SysFreeString(nm);
        DISPID next_id = 0x1234;
        CHECK(dex->lpVtbl->GetNextDispID(dex, 0, DISPID_STARTENUM, &next_id) == E_NOTIMPL,
              "DOMDocument60::GetNextDispID -> E_NOTIMPL");
        dex->lpVtbl->Release(dex);
    }

    void *tpl = NULL;
    hr = CoCreateInstance(&kCLSID_XSLTemplate60, NULL, CLSCTX_INPROC_SERVER, &kIID_IXSLTemplate, &tpl);
    CHECK(hr == S_OK && tpl != NULL, "CoCreateInstance XSLTemplate60 hr=0x%08lx", (unsigned long)hr);
    if (tpl) {
        void **vt = *(void ***)tpl;
        typedef HRESULT (WINAPI *cp_t)(void *, void **);
        typedef ULONG   (WINAPI *rel_t)(void *);
        void *proc = (void *)(uintptr_t)1;
        hr = ((cp_t)vt[9])(tpl, &proc);
        CHECK(hr == E_FAIL && proc == NULL, "XSLTemplate60::createProcessor(no stylesheet) -> E_FAIL (got 0x%08lx)", (unsigned long)hr);
        ((rel_t)vt[2])(tpl);
    }
}

/* 9. S147-OPEN-17: gdi32 */
static int CALLBACK emf_check_no_mapper_flags(HDC hdc, HANDLETABLE *ht, const ENHMETARECORD *rec, int nobj, LPARAM lp)
{
    (void)hdc; (void)ht; (void)nobj;
    if (rec && rec->iType == 16 /* EMR_SETMAPPERFLAGS */)
        *(int *)lp += 1;
    return 1;
}

static void test_s147_open17(void)
{
    HDC dc1 = CreateCompatibleDC(NULL);
    HDC dc2 = CreateCompatibleDC(NULL);
    CHECK(dc1 && dc2, "CreateCompatibleDC");
    if (!dc1 || !dc2) { if (dc1) DeleteDC(dc1); if (dc2) DeleteDC(dc2); return; }

    SIZE ar = { 99, 99 };
    CHECK(GetAspectRatioFilterEx(dc1, &ar) && ar.cx == 0 && ar.cy == 0,
          "GetAspectRatioFilterEx default (%ld,%ld)", (long)ar.cx, (long)ar.cy);

    CHECK(SetMapperFlags(dc1, 1 /* ASPECT_FILTERING */) == 0, "SetMapperFlags(1)");
    ar.cx = 99; ar.cy = 99;
    CHECK(GetAspectRatioFilterEx(dc1, &ar) && ar.cx == 1 && ar.cy == 1,
          "GetAspectRatioFilterEx on (%ld,%ld)", (long)ar.cx, (long)ar.cy);

#ifdef _WIN64
    /* R1 regression: non-canonical upper 32 bits in x64 HDC must hit canonical mapper_flags entry */
    {
        HDC hi_dc = (HDC)((uintptr_t)dc1 | ((uintptr_t)0xCAFEBABEULL << 32));
        ar.cx = 99; ar.cy = 99;
        CHECK(GetAspectRatioFilterEx(hi_dc, &ar) && ar.cx == 1 && ar.cy == 1,
              "GetAspectRatioFilterEx x64 high-bits HDC (%ld,%ld)", (long)ar.cx, (long)ar.cy);
    }
#endif

    /* R1 regression: querying a recording EMF DC while mapper_flags is non-empty emits no EMR_SETMAPPERFLAGS */
    {
        HDC emf_dc = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        CHECK(emf_dc != NULL, "CreateEnhMetaFileW");
        if (emf_dc) {
            ar.cx = 99; ar.cy = 99;
            CHECK(GetAspectRatioFilterEx(emf_dc, &ar) && ar.cx == 0 && ar.cy == 0,
                  "GetAspectRatioFilterEx on recording EMF DC (%ld,%ld)", (long)ar.cx, (long)ar.cy);
            HENHMETAFILE hemf = CloseEnhMetaFile(emf_dc);
            CHECK(hemf != NULL, "CloseEnhMetaFile");
            if (hemf) {
                int mapper_recs = 0;
                RECT rc = { 0, 0, 100, 100 };
                CHECK(EnumEnhMetaFile(NULL, hemf, emf_check_no_mapper_flags, &mapper_recs, &rc), "EnumEnhMetaFile");
                CHECK(mapper_recs == 0, "GetAspectRatioFilterEx emitted %d spurious EMR_SETMAPPERFLAGS", mapper_recs);
                DeleteEnhMetaFile(hemf);
            }
        }
    }

    /* Second DC stays unaffected (per-DC mapper flags) */
    ar.cx = 99; ar.cy = 99;
    CHECK(GetAspectRatioFilterEx(dc2, &ar) && ar.cx == 0 && ar.cy == 0,
          "GetAspectRatioFilterEx dc2 stays (0,0) (%ld,%ld)", (long)ar.cx, (long)ar.cy);

    CHECK(SetMapperFlags(dc1, 0) == 1, "SetMapperFlags(0)");
    ar.cx = 99; ar.cy = 99;
    CHECK(GetAspectRatioFilterEx(dc1, &ar) && ar.cx == 0 && ar.cy == 0,
          "GetAspectRatioFilterEx off again (%ld,%ld)", (long)ar.cx, (long)ar.cy);

    /* SetTextCharacterExtra INT_MIN (0x80000000) rejection */
    CHECK(GetTextCharacterExtra(dc1) == 0, "GetTextCharacterExtra default 0");
    CHECK(SetTextCharacterExtra(dc1, -2) == 0, "SetTextCharacterExtra(-2) -> 0");
    CHECK(GetTextCharacterExtra(dc1) == -2, "GetTextCharacterExtra == -2");
    SetLastError(0);
    int r = SetTextCharacterExtra(dc1, (int)0x80000000u);
    CHECK((unsigned)r == 0x80000000u && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetTextCharacterExtra(0x80000000) -> 0x%08x gle=%lu", (unsigned)r, (unsigned long)GetLastError());
    CHECK(GetTextCharacterExtra(dc1) == -2, "SetTextCharacterExtra(0x80000000) preserved -2");

    DeleteDC(dc2);
    DeleteDC(dc1);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_s147_open8();
    test_s147_open9();
    test_s147_open10();
    test_s147_open11();
    test_s147_open12();
    test_s147_open13();
    test_s147_open14();
    test_s147_open15();
    test_s147_open17();

    CoUninitialize();

    if (g_fails == 0) {
        printf("TEST_S147_W2_1440 OK\n");
        return 0;
    }
    printf("TEST_S147_W2_1440 FAILED (%d)\n", g_fails);
    return 1;
}
