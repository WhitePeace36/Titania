/*
 * Regression test for Hunt 60 P0 H60-AV-03:
 *  - Post-registration global-table/handle/mapping leaks & unguarded -fno-exceptions
 *    locked map inserts across winspool, cryptui, fwpuclnt, etw, bluetooth_bth,
 *    tapi32, winbio, imagehlp, credman, p2_security_ext, p3_com_sat,
 *    p3_nobuiltin_c, snmp_net_ext, setupapi_inf.
 *  - Post-publish() raw *out = obj writes in d2d1*.cpp & dwrite_fontset.cpp/dwrite_text.cpp.
 *
 * Exercises both direct RO/unmapped outputs and concurrent VirtualProtect(PAGE_READONLY <->
 * PAGE_READWRITE) flip races to catch post-probe/post-registration TOCTOU SIGSEGVs and verify
 * clean rollback without leaking registered handles/COM objects/mappings.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s (gle=%lu)\n", __FILE__, __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    void *page;
    volatile LONG stop;
} FlipCtx;

static DWORD WINAPI flipper_thread(LPVOID param)
{
    FlipCtx *ctx = (FlipCtx *)param;
    DWORD oldp = 0;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        VirtualProtect(ctx->page, 4096, PAGE_READONLY, &oldp);
        SwitchToThread();
        VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    }
    VirtualProtect(ctx->page, 4096, PAGE_READWRITE, &oldp);
    return 0;
}

static void *alloc_ro_page(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!p) return NULL;
    DWORD oldp = 0;
    VirtualProtect(p, 4096, PAGE_READONLY, &oldp);
    return p;
}

/* ---- 1. winspool.drv ---- */
typedef BOOL (WINAPI *pfn_OpenPrinterW)(LPWSTR, HANDLE *, void *);
typedef BOOL (WINAPI *pfn_ClosePrinter)(HANDLE);

static void test_winspool(void *ro_page, FlipCtx *fc)
{
    HMODULE m = LoadLibraryA("winspool.drv");
    CHECK(m != NULL, "LoadLibrary(winspool.drv)");
    if (!m) return;
    pfn_OpenPrinterW pOpen = (pfn_OpenPrinterW)(void *)GetProcAddress(m, "OpenPrinterW");
    pfn_ClosePrinter pClose = (pfn_ClosePrinter)(void *)GetProcAddress(m, "ClosePrinter");
    CHECK(pOpen && pClose, "winspool exports");
    if (!pOpen || !pClose) return;

    CHECK(!pOpen(NULL, (HANDLE *)ro_page, NULL), "OpenPrinterW(RO out) fails");
    HANDLE h = NULL;
    CHECK(pOpen(NULL, &h, NULL) && h != NULL, "OpenPrinterW(valid)");
    if (h) CHECK(pClose(h), "ClosePrinter");

    /* Race flip on out slot */
    HANDLE *slot = (HANDLE *)fc->page;
    for (int i = 0; i < 60; i++) {
        HANDLE tmp = NULL;
        DWORD oldp = 0;
        VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
        *slot = NULL;
        if (pOpen(NULL, slot, NULL)) {
            tmp = *slot;
            if (tmp) pClose(tmp);
        }
    }
}

/* ---- 2. cryptui.dll ---- */
typedef BOOL (WINAPI *pfn_CryptUIWizCreateCertRequestNoDS)(DWORD, const void *, void **);
typedef BOOL (WINAPI *pfn_CryptUIWizFreeCertRequestNoDS)(void *);

static void test_cryptui(void *ro_page, FlipCtx *fc)
{
    HMODULE m = LoadLibraryA("cryptui.dll");
    CHECK(m != NULL, "LoadLibrary(cryptui.dll)");
    if (!m) return;
    pfn_CryptUIWizCreateCertRequestNoDS pCreate = (pfn_CryptUIWizCreateCertRequestNoDS)(void *)GetProcAddress(m, "CryptUIWizCreateCertRequestNoDS");
    pfn_CryptUIWizFreeCertRequestNoDS pFree = (pfn_CryptUIWizFreeCertRequestNoDS)(void *)GetProcAddress(m, "CryptUIWizFreeCertRequestNoDS");
    CHECK(pCreate && pFree, "cryptui exports");
    if (!pCreate || !pFree) return;

    DWORD req[4] = { sizeof(req), 0, 0, 0 };
    CHECK(!pCreate(0, req, (void **)ro_page), "CryptUIWizCreateCertRequestNoDS(RO out) fails");
    void *ctx = NULL;
    CHECK(pCreate(0, req, &ctx) && ctx != NULL, "CryptUIWizCreateCertRequestNoDS(valid)");
    if (ctx) CHECK(pFree(ctx), "CryptUIWizFreeCertRequestNoDS");

    void **slot = (void **)fc->page;
    for (int i = 0; i < 60; i++) {
        if (pCreate(0, req, slot)) {
            void *c = *slot;
            if (c) pFree(c);
        }
    }
}

/* ---- 3. fwpuclnt.dll ---- */
typedef DWORD (WINAPI *pfn_FwpmEngineOpen0)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
typedef DWORD (WINAPI *pfn_FwpmEngineClose0)(HANDLE);

static void test_fwpuclnt(void *ro_page, FlipCtx *fc)
{
    HMODULE m = LoadLibraryA("fwpuclnt.dll");
    CHECK(m != NULL, "LoadLibrary(fwpuclnt.dll)");
    if (!m) return;
    pfn_FwpmEngineOpen0 pOpen = (pfn_FwpmEngineOpen0)(void *)GetProcAddress(m, "FwpmEngineOpen0");
    pfn_FwpmEngineClose0 pClose = (pfn_FwpmEngineClose0)(void *)GetProcAddress(m, "FwpmEngineClose0");
    CHECK(pOpen && pClose, "fwpuclnt exports");
    if (!pOpen || !pClose) return;

    CHECK(pOpen(NULL, 10, NULL, NULL, (HANDLE *)ro_page) != 0, "FwpmEngineOpen0(RO out) fails");
    HANDLE h = NULL;
    CHECK(pOpen(NULL, 10, NULL, NULL, &h) == 0 && h != NULL, "FwpmEngineOpen0(valid)");
    if (h) CHECK(pClose(h) == 0, "FwpmEngineClose0");

    HANDLE *slot = (HANDLE *)fc->page;
    for (int i = 0; i < 60; i++) {
        if (pOpen(NULL, 10, NULL, NULL, slot) == 0) {
            HANDLE c = *slot;
            if (c) pClose(c);
        }
    }
}

/* ---- 4. etw (WmiOpenBlock / WmiCloseBlock) & credman (CredMarshalCredentialW/A) ---- */
typedef ULONG (WINAPI *pfn_WmiOpenBlock)(GUID *, ULONG, HANDLE *);
typedef ULONG (WINAPI *pfn_WmiCloseBlock)(HANDLE);
typedef BOOL (WINAPI *pfn_CredMarshalCredentialW)(DWORD, void *, WCHAR **);
typedef BOOL (WINAPI *pfn_CredMarshalCredentialA)(DWORD, void *, char **);
typedef void (WINAPI *pfn_CredFree)(void *);

typedef struct {
    DWORD cbBlob;
    BYTE *pbBlob;
} BINARY_BLOB_CRED_INFO_T;

static void test_etw_and_credman(void *ro_page, FlipCtx *fc)
{
    HMODULE m = LoadLibraryA("advapi32.dll");
    CHECK(m != NULL, "LoadLibrary(advapi32.dll)");
    if (!m) return;

    pfn_WmiOpenBlock pWmiOpen = (pfn_WmiOpenBlock)(void *)GetProcAddress(m, "WmiOpenBlock");
    pfn_WmiCloseBlock pWmiClose = (pfn_WmiCloseBlock)(void *)GetProcAddress(m, "WmiCloseBlock");
    if (pWmiOpen && pWmiClose) {
        GUID g = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(pWmiOpen(&g, 0, (HANDLE *)ro_page) != 0, "WmiOpenBlock(RO out) fails");
        HANDLE h = NULL;
        CHECK(pWmiOpen(&g, 0, &h) == 0 && h != NULL, "WmiOpenBlock(valid)");
        if (h) CHECK(pWmiClose(h) == 0, "WmiCloseBlock");

        HANDLE *slot = (HANDLE *)fc->page;
        for (int i = 0; i < 60; i++) {
            if (pWmiOpen(&g, 0, slot) == 0) {
                HANDLE c = *slot;
                if (c) pWmiClose(c);
            }
        }
    }

    pfn_CredMarshalCredentialW pCredW = (pfn_CredMarshalCredentialW)(void *)GetProcAddress(m, "CredMarshalCredentialW");
    pfn_CredMarshalCredentialA pCredA = (pfn_CredMarshalCredentialA)(void *)GetProcAddress(m, "CredMarshalCredentialA");
    pfn_CredFree pCredFree = (pfn_CredFree)(void *)GetProcAddress(m, "CredFree");
    CHECK(pCredW && pCredA && pCredFree, "credman exports");
    if (pCredW && pCredA && pCredFree) {
        BYTE secret[16] = "H60AV03SECRET!!";
        BINARY_BLOB_CRED_INFO_T bi = { sizeof(secret), secret };
        CHECK(!pCredW(3 /* BinaryBlobCredential */, &bi, (WCHAR **)ro_page), "CredMarshalCredentialW(RO out) fails");
        CHECK(!pCredA(3, &bi, (char **)ro_page), "CredMarshalCredentialA(RO out) fails");

        WCHAR *wout = NULL;
        CHECK(pCredW(3, &bi, &wout) && wout != NULL, "CredMarshalCredentialW(valid)");
        if (wout) pCredFree(wout);
        char *aout = NULL;
        CHECK(pCredA(3, &bi, &aout) && aout != NULL, "CredMarshalCredentialA(valid)");
        if (aout) pCredFree(aout);

        void **slot = (void **)fc->page;
        for (int i = 0; i < 60; i++) {
            if (pCredW(3, &bi, (WCHAR **)slot)) {
                void *p = *slot;
                if (p) pCredFree(p);
            }
            if (pCredA(3, &bi, (char **)slot)) {
                void *p = *slot;
                if (p) pCredFree(p);
            }
        }
    }
}

/* ---- 5. bluetooth, tapi32, winbio ---- */
static BOOL WINAPI dummy_bt_cb(void *p, void *d) { (void)p; (void)d; return TRUE; }
static void WINAPI dummy_tapi_cb(DWORD a, DWORD b, ULONG_PTR c, ULONG_PTR d, ULONG_PTR e, ULONG_PTR f)
{ (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; }
static void WINAPI dummy_wb_cb(void *a) { (void)a; }

typedef DWORD (WINAPI *pfn_BthRegAuth)(const void *, HANDLE *, void *, void *);
typedef BOOL (WINAPI *pfn_BthUnregAuth)(HANDLE);
typedef LONG (WINAPI *pfn_lineInitExW)(DWORD *, HINSTANCE, void *, const WCHAR *, DWORD *, DWORD *, void *);
typedef LONG (WINAPI *pfn_lineShutdown)(DWORD);
typedef LONG (WINAPI *pfn_MMCInit)(const WCHAR *, DWORD *, void *, void *);
typedef LONG (WINAPI *pfn_MMCShutdown)(DWORD);
typedef HRESULT (WINAPI *pfn_WinBioOpenSession)(ULONG, ULONG, ULONG, ULONG *, SIZE_T, GUID *, ULONG *);
typedef HRESULT (WINAPI *pfn_WinBioCloseSession)(ULONG);
typedef HRESULT (WINAPI *pfn_WinBioNgcOpen)(HANDLE *);
typedef HRESULT (WINAPI *pfn_WinBioNgcClose)(HANDLE);
typedef HRESULT (WINAPI *pfn_WinBioRegMon)(void *, void *, void **);
typedef HRESULT (WINAPI *pfn_WinBioUnregMon)(void *);

typedef struct {
    DWORD dwTotalSize;
    DWORD dwNeededSize;
    DWORD dwUsedSize;
    DWORD dwOptions;
    union {
        HANDLE hEvent;
        HANDLE hCompletionPort;
    } Handles;
    DWORD dwCompletionKey;
} LINEINITEX_T;

static void test_bt_tapi_winbio(void *ro_page, FlipCtx *fc)
{
    HMODULE mbt = LoadLibraryA("bthprops.cpl");
    if (mbt) {
        pfn_BthRegAuth pReg = (pfn_BthRegAuth)(void *)GetProcAddress(mbt, "BluetoothRegisterForAuthentication");
        pfn_BthRegAuth pRegEx = (pfn_BthRegAuth)(void *)GetProcAddress(mbt, "BluetoothRegisterForAuthenticationEx");
        pfn_BthUnregAuth pUnreg = (pfn_BthUnregAuth)(void *)GetProcAddress(mbt, "BluetoothUnregisterAuthentication");
        if (pReg && pRegEx && pUnreg) {
            CHECK(pReg(NULL, (HANDLE *)ro_page, (void *)dummy_bt_cb, NULL) != 0, "BluetoothRegisterForAuthentication(RO)");
            CHECK(pRegEx(NULL, (HANDLE *)ro_page, (void *)dummy_bt_cb, NULL) != 0, "BluetoothRegisterForAuthenticationEx(RO)");
            HANDLE h = NULL;
            CHECK(pRegEx(NULL, &h, (void *)dummy_bt_cb, NULL) == 0 && h != NULL, "BluetoothRegisterForAuthenticationEx(valid)");
            if (h) CHECK(pUnreg(h), "BluetoothUnregisterAuthentication");
            HANDLE *slot = (HANDLE *)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pRegEx(NULL, slot, (void *)dummy_bt_cb, NULL) == 0) {
                    HANDLE c = *slot;
                    if (c) pUnreg(c);
                }
            }
        }
    }

    HMODULE mt = LoadLibraryA("tapi32.dll");
    CHECK(mt != NULL, "LoadLibrary(tapi32.dll)");
    if (mt) {
        pfn_lineInitExW pInit = (pfn_lineInitExW)(void *)GetProcAddress(mt, "lineInitializeExW");
        pfn_lineShutdown pShut = (pfn_lineShutdown)(void *)GetProcAddress(mt, "lineShutdown");
        pfn_MMCInit pMmcInit = (pfn_MMCInit)(void *)GetProcAddress(mt, "MMCInitialize");
        pfn_MMCShutdown pMmcShut = (pfn_MMCShutdown)(void *)GetProcAddress(mt, "MMCShutdown");
        if (pInit && pShut) {
            DWORD nd = 0, ver = 0x00020002u, app = 0;
            LINEINITEX_T par;
            memset(&par, 0, sizeof(par));
            par.dwTotalSize = sizeof(par);
            par.dwOptions = 2; /* LINEINITIALIZEEXOPTION_USEEVENT */
            CHECK(pInit((DWORD *)ro_page, NULL, (void *)dummy_tapi_cb, NULL, &nd, &ver, &par) != 0, "lineInitializeExW(RO ph_app)");
            ver = 0x00020002u;
            CHECK(pInit(&app, NULL, (void *)dummy_tapi_cb, NULL, &nd, &ver, &par) == 0 && app != 0, "lineInitializeExW(valid)");
            if (app) CHECK(pShut(app) == 0, "lineShutdown");

            DWORD *slot = (DWORD *)fc->page;
            for (int i = 0; i < 40; i++) {
                DWORD v = 0x00020002u, n = 0;
                LINEINITEX_T p2;
                memset(&p2, 0, sizeof(p2));
                p2.dwTotalSize = sizeof(p2);
                p2.dwOptions = 2;
                if (pInit(slot, NULL, (void *)dummy_tapi_cb, NULL, &n, &v, &p2) == 0) {
                    DWORD a = *slot;
                    if (a) pShut(a);
                }
            }
        }
        if (pMmcInit && pMmcShut) {
            CHECK(pMmcInit(NULL, (DWORD *)ro_page, NULL, NULL) != 0, "MMCInitialize(RO)");
            DWORD h = 0;
            CHECK(pMmcInit(NULL, &h, NULL, NULL) == 0 && h != 0, "MMCInitialize(valid)");
            if (h) CHECK(pMmcShut(h) == 0, "MMCShutdown");
        }
    }

    HMODULE mwb = LoadLibraryA("winbio.dll");
    CHECK(mwb != NULL, "LoadLibrary(winbio.dll)");
    if (mwb) {
        pfn_WinBioOpenSession pOpen = (pfn_WinBioOpenSession)(void *)GetProcAddress(mwb, "WinBioOpenSession");
        pfn_WinBioCloseSession pClose = (pfn_WinBioCloseSession)(void *)GetProcAddress(mwb, "WinBioCloseSession");
        pfn_WinBioNgcOpen pNgcOpen = (pfn_WinBioNgcOpen)(void *)GetProcAddress(mwb, "WinBioNgcOpenAuthorizationSession");
        pfn_WinBioNgcClose pNgcClose = (pfn_WinBioNgcClose)(void *)GetProcAddress(mwb, "WinBioNgcCloseAuthorizationSession");
        pfn_WinBioRegMon pRegMon = (pfn_WinBioRegMon)(void *)GetProcAddress(mwb, "WinBioRegisterServiceMonitor");
        pfn_WinBioUnregMon pUnregMon = (pfn_WinBioUnregMon)(void *)GetProcAddress(mwb, "WinBioUnregisterServiceMonitor");
        if (pOpen && pClose) {
            CHECK(FAILED(pOpen(0x00000008u, 1, 0x00010000u, NULL, 0, (GUID *)(uintptr_t)1, (ULONG *)ro_page)), "WinBioOpenSession(RO)");
            ULONG sh = 0;
            CHECK(SUCCEEDED(pOpen(0x00000008u, 1, 0x00010000u, NULL, 0, (GUID *)(uintptr_t)1, &sh)) && sh != 0, "WinBioOpenSession(valid)");
            if (sh) CHECK(SUCCEEDED(pClose(sh)), "WinBioCloseSession");
        }
        if (pNgcOpen && pNgcClose) {
            CHECK(FAILED(pNgcOpen((HANDLE *)ro_page)), "WinBioNgcOpenAuthorizationSession(RO)");
            HANDLE h = NULL;
            CHECK(SUCCEEDED(pNgcOpen(&h)) && h != NULL, "WinBioNgcOpenAuthorizationSession(valid)");
            if (h) CHECK(SUCCEEDED(pNgcClose(h)), "WinBioNgcCloseAuthorizationSession");
        }
        if (pRegMon && pUnregMon) {
            CHECK(FAILED(pRegMon((void *)dummy_wb_cb, NULL, (void **)ro_page)), "WinBioRegisterServiceMonitor(RO)");
            void *mh = NULL;
            CHECK(SUCCEEDED(pRegMon((void *)dummy_wb_cb, NULL, &mh)) && mh != NULL, "WinBioRegisterServiceMonitor(valid)");
            if (mh) CHECK(SUCCEEDED(pUnregMon(mh)), "WinBioUnregisterServiceMonitor");
        }
    }
}

/* ---- 6. imagehlp.dll MapAndLoad ---- */
typedef struct {
    char *ModuleName;
    HANDLE hFile;
    BYTE *MappedAddress;
    void *FileHeader;
    void *LastRvaSection;
    ULONG NumberOfSections;
    void *Sections;
    ULONG Characteristics;
    BOOLEAN fSystemImage;
    BOOLEAN fDOSImage;
    BOOLEAN fReadOnly;
    UCHAR Version;
    LIST_ENTRY Links;
    ULONG SizeOfImage;
} LOADED_IMAGE_T;

typedef BOOL (WINAPI *pfn_MapAndLoad)(const char *, const char *, LOADED_IMAGE_T *, BOOL, BOOL);
typedef BOOL (WINAPI *pfn_UnMapAndLoad)(LOADED_IMAGE_T *);

static void test_imagehlp(void *ro_page, FlipCtx *fc)
{
    HMODULE m = LoadLibraryA("imagehlp.dll");
    CHECK(m != NULL, "LoadLibrary(imagehlp.dll)");
    if (!m) return;
    pfn_MapAndLoad pMap = (pfn_MapAndLoad)(void *)GetProcAddress(m, "MapAndLoad");
    pfn_UnMapAndLoad pUnmap = (pfn_UnMapAndLoad)(void *)GetProcAddress(m, "UnMapAndLoad");
    CHECK(pMap && pUnmap, "imagehlp exports");
    if (!pMap || !pUnmap) return;

    char exe_path[MAX_PATH];
    DWORD n = GetModuleFileNameA(NULL, exe_path, MAX_PATH);
    CHECK(n > 0 && n < MAX_PATH, "GetModuleFileNameA");
    if (!n) return;

    CHECK(!pMap(exe_path, NULL, (LOADED_IMAGE_T *)ro_page, FALSE, TRUE), "MapAndLoad(RO LoadedImage) fails");
    LOADED_IMAGE_T li;
    memset(&li, 0, sizeof(li));
    CHECK(pMap(exe_path, NULL, &li, FALSE, TRUE) && li.MappedAddress != NULL, "MapAndLoad(valid)");
    if (li.MappedAddress) CHECK(pUnmap(&li), "UnMapAndLoad");

    LOADED_IMAGE_T *slot = (LOADED_IMAGE_T *)fc->page;
    for (int i = 0; i < 40; i++) {
        if (pMap(exe_path, NULL, slot, FALSE, TRUE)) {
            DWORD oldp = 0;
            VirtualProtect(fc->page, 4096, PAGE_READWRITE, &oldp);
            pUnmap(slot);
        }
    }
}

/* ---- 7. p2_security_ext, p3_com_sat, p3_nobuiltin_c, snmp_net_ext, setupapi_inf ---- */
typedef BOOL (WINAPI *pfn_AuthzInitRM)(DWORD, void *, void *, void *, const WCHAR *, HANDLE *);
typedef BOOL (WINAPI *pfn_AuthzFreeRM)(HANDLE);
typedef BOOL (WINAPI *pfn_AuthziAllocParams)(void **, USHORT);
typedef BOOL (WINAPI *pfn_AuthziFreeParams)(void *);
typedef DWORD (WINAPI *pfn_DsMakePwdCredW)(const WCHAR *, const WCHAR *, const WCHAR *, void **);
typedef void (WINAPI *pfn_DsFreePwdCred)(void *);
typedef LONG (WINAPI *pfn_OleRegClientDoc)(const char *, const char *, LONG, LONG_PTR *);
typedef LONG (WINAPI *pfn_OleRevClientDoc)(LONG_PTR);
typedef LONG (WINAPI *pfn_OleCreate1)(const char *, void *, const char *, LONG_PTR, const char *, void **, LONG, UINT);
typedef LONG (WINAPI *pfn_OleDelete1)(void *);
typedef DWORD (WINAPI *pfn_JsCreateRuntime)(DWORD, void *, void **);
typedef DWORD (WINAPI *pfn_JsDisposeRuntime)(void *);
typedef DWORD (WINAPI *pfn_CreateBlob)(void **);
typedef DWORD (WINAPI *pfn_DestroyBlob)(void *);
typedef HRESULT (WINAPI *pfn_NdfCreateConn)(HANDLE *);
typedef HRESULT (WINAPI *pfn_NdfClose)(HANDLE);
typedef ULONG (WINAPI *pfn_TcRegClient)(ULONG, HANDLE, void *, HANDLE *);
typedef ULONG (WINAPI *pfn_TcDeregClient)(HANDLE);
typedef BOOL (WINAPI *pfn_SetupCreateEvtGrp)(uint64_t, DWORD, DWORD, uint64_t *);
typedef BOOL (WINAPI *pfn_SetupCloseEvtGrp)(uint64_t, DWORD);

static void test_misc_tables(void *ro_page, FlipCtx *fc)
{
    /* p2_security_ext: authz + ntdsapi */
    HMODULE ma = LoadLibraryA("authz.dll");
    if (ma) {
        pfn_AuthzInitRM pInit = (pfn_AuthzInitRM)(void *)GetProcAddress(ma, "AuthzInitializeResourceManager");
        pfn_AuthzFreeRM pFree = (pfn_AuthzFreeRM)(void *)GetProcAddress(ma, "AuthzFreeResourceManager");
        pfn_AuthziAllocParams pAP = (pfn_AuthziAllocParams)(void *)GetProcAddress(ma, "AuthziAllocateAuditParams");
        pfn_AuthziFreeParams pFP = (pfn_AuthziFreeParams)(void *)GetProcAddress(ma, "AuthziFreeAuditParams");
        if (pInit && pFree) {
            CHECK(!pInit(1 /* AUTHZ_RM_FLAG_NO_AUDIT */, NULL, NULL, NULL, L"test", (HANDLE *)ro_page), "AuthzInitRM(RO)");
            HANDLE rm = NULL;
            CHECK(pInit(1, NULL, NULL, NULL, L"test", &rm) && rm != NULL, "AuthzInitRM(valid)");
            if (rm) CHECK(pFree(rm), "AuthzFreeRM");
        }
        if (pAP && pFP) {
            CHECK(!pAP((void **)ro_page, 2), "AuthziAllocateAuditParams(RO)");
            void *p = NULL;
            CHECK(pAP(&p, 2) && p != NULL, "AuthziAllocateAuditParams(valid)");
            if (p) CHECK(pFP(p), "AuthziFreeAuditParams");
        }
    }
    HMODULE mds = LoadLibraryA("ntdsapi.dll");
    if (mds) {
        pfn_DsMakePwdCredW pMk = (pfn_DsMakePwdCredW)(void *)GetProcAddress(mds, "DsMakePasswordCredentialsW");
        pfn_DsFreePwdCred pFr = (pfn_DsFreePwdCred)(void *)GetProcAddress(mds, "DsFreePasswordCredentials");
        if (pMk && pFr) {
            CHECK(pMk(L"u", L"d", L"p", (void **)ro_page) != 0, "DsMakePasswordCredentialsW(RO)");
            void *id = NULL;
            CHECK(pMk(L"u", L"d", L"p", &id) == 0 && id != NULL, "DsMakePasswordCredentialsW(valid)");
            if (id) pFr(id);
        }
    }

    /* p3_com_sat: olecli32 */
    HMODULE moc = LoadLibraryA("olecli32.dll");
    if (moc) {
        pfn_OleRegClientDoc pReg = (pfn_OleRegClientDoc)(void *)GetProcAddress(moc, "OleRegisterClientDoc");
        pfn_OleRevClientDoc pRev = (pfn_OleRevClientDoc)(void *)GetProcAddress(moc, "OleRevokeClientDoc");
        pfn_OleCreate1 pCr = (pfn_OleCreate1)(void *)GetProcAddress(moc, "OleCreate");
        pfn_OleDelete1 pDel = (pfn_OleDelete1)(void *)GetProcAddress(moc, "OleDelete");
        if (pReg && pRev && pCr && pDel) {
            CHECK(pReg("cls", "doc", 0, (LONG_PTR *)ro_page) != 0, "OleRegisterClientDoc(RO)");
            LONG_PTR lh = 0;
            CHECK(pReg("cls", "doc", 0, &lh) == 0 && lh != 0, "OleRegisterClientDoc(valid)");
            if (lh) {
                CHECK(pCr("StdFileEditing", NULL, "cls", lh, "obj", (void **)ro_page, 0, 0) != 0, "OleCreate(RO)");
                void *obj = NULL;
                CHECK(pCr("StdFileEditing", NULL, "cls", lh, "obj", &obj, 0, 0) == 0 && obj != NULL, "OleCreate(valid)");
                if (obj) pDel(obj);
                pRev(lh);
            }
        }
    }

    /* p3_nobuiltin_c: jscript9 + npptools */
    HMODULE mjs = LoadLibraryA("jscript9.dll");
    if (mjs) {
        pfn_JsCreateRuntime pCr = (pfn_JsCreateRuntime)(void *)GetProcAddress(mjs, "JsCreateRuntime");
        pfn_JsDisposeRuntime pDp = (pfn_JsDisposeRuntime)(void *)GetProcAddress(mjs, "JsDisposeRuntime");
        if (pCr && pDp) {
            CHECK(pCr(0, NULL, (void **)ro_page) != 0, "JsCreateRuntime(RO)");
            void *rt = NULL;
            CHECK(pCr(0, NULL, &rt) == 0 && rt != NULL, "JsCreateRuntime(valid)");
            if (rt) CHECK(pDp(rt) == 0, "JsDisposeRuntime");
        }
    }
    HMODULE mnpp = LoadLibraryA("npptools.dll");
    if (mnpp) {
        pfn_CreateBlob pCr = (pfn_CreateBlob)(void *)GetProcAddress(mnpp, "CreateBlob");
        pfn_DestroyBlob pDs = (pfn_DestroyBlob)(void *)GetProcAddress(mnpp, "DestroyBlob");
        if (pCr && pDs) {
            CHECK(pCr((void **)ro_page) != 0, "CreateBlob(RO)");
            void *b = NULL;
            CHECK(pCr(&b) == 0 && b != NULL, "CreateBlob(valid)");
            if (b) CHECK(pDs(b) == 0, "DestroyBlob");
        }
    }

    /* snmp_net_ext: ndfapi + traffic */
    HMODULE mndf = LoadLibraryA("ndfapi.dll");
    if (mndf) {
        pfn_NdfCreateConn pCr = (pfn_NdfCreateConn)(void *)GetProcAddress(mndf, "NdfCreateConnectivityIncident");
        pfn_NdfClose pCl = (pfn_NdfClose)(void *)GetProcAddress(mndf, "NdfCloseIncident");
        if (pCr && pCl) {
            CHECK(FAILED(pCr((HANDLE *)ro_page)), "NdfCreateConnectivityIncident(RO)");
            HANDLE h = NULL;
            CHECK(SUCCEEDED(pCr(&h)) && h != NULL, "NdfCreateConnectivityIncident(valid)");
            if (h) CHECK(SUCCEEDED(pCl(h)), "NdfCloseIncident");
        }
    }
    HMODULE mtc = LoadLibraryA("traffic.dll");
    if (mtc) {
        pfn_TcRegClient pReg = (pfn_TcRegClient)(void *)GetProcAddress(mtc, "TcRegisterClient");
        pfn_TcDeregClient pDereg = (pfn_TcDeregClient)(void *)GetProcAddress(mtc, "TcDeregisterClient");
        if (pReg && pDereg) {
            void *handlers[4] = { (void *)dummy_bt_cb, NULL, NULL, NULL };
            CHECK(pReg(2, NULL, handlers, (HANDLE *)ro_page) != 0, "TcRegisterClient(RO)");
            HANDLE h = NULL;
            CHECK(pReg(2, NULL, handlers, &h) == 0 && h != NULL, "TcRegisterClient(valid)");
            if (h) CHECK(pDereg(h) == 0, "TcDeregisterClient");
            HANDLE *slot = (HANDLE *)fc->page;
            for (int i = 0; i < 40; i++) {
                if (pReg(2, NULL, handlers, slot) == 0) {
                    HANDLE c = *slot;
                    if (c) pDereg(c);
                }
            }
        }
    }

    /* setupapi_inf */
    HMODULE msa = LoadLibraryA("setupapi.dll");
    if (msa) {
        pfn_SetupCreateEvtGrp pCr = (pfn_SetupCreateEvtGrp)(void *)GetProcAddress(msa, "SetupInstallLogCreateEventGroup");
        pfn_SetupCloseEvtGrp pCl = (pfn_SetupCloseEvtGrp)(void *)GetProcAddress(msa, "SetupInstallLogCloseEventGroup");
        if (pCr && pCl) {
            CHECK(!pCr(0, 0, 0, (uint64_t *)ro_page), "SetupInstallLogCreateEventGroup(RO)");
            uint64_t id = 0;
            CHECK(pCr(0, 0, 0, &id) && id != 0, "SetupInstallLogCreateEventGroup(valid)");
            if (id) CHECK(pCl(id, 0), "SetupInstallLogCloseEventGroup");
        }
    }
}

/* ---- 8. D2D1 & DirectWrite post-publish() rollback + race ---- */
typedef struct { float left, top, right, bottom; } D2D_RECT_F_T;
typedef struct { D2D_RECT_F_T rect; float radiusX, radiusY; } D2D_RRECT_T;
typedef struct { float x, y; } D2D_PT_T;
typedef struct { D2D_PT_T point; float radiusX, radiusY; } D2D_ELLIPSE_T;
typedef struct { float _11, _12, _21, _22, _31, _32; } D2D_MAT_T;

typedef struct IUnkVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl;
typedef struct IUnkObj { IUnkVtbl *lpVtbl; } IUnkObj;

typedef struct ID2D1FactoryVtbl_T {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *ReloadSystemMetrics)(void *);
    void    (WINAPI *GetDesktopDpi)(void *, float *, float *);
    HRESULT (WINAPI *CreateRectangleGeometry)(void *, const D2D_RECT_F_T *, void **);
    HRESULT (WINAPI *CreateRoundedRectangleGeometry)(void *, const D2D_RRECT_T *, void **);
    HRESULT (WINAPI *CreateEllipseGeometry)(void *, const D2D_ELLIPSE_T *, void **);
    HRESULT (WINAPI *CreateGeometryGroup)(void *, UINT32, void **, UINT32, void **);
    HRESULT (WINAPI *CreateTransformedGeometry)(void *, void *, const D2D_MAT_T *, void **);
    HRESULT (WINAPI *CreatePathGeometry)(void *, void **);
    HRESULT (WINAPI *CreateStrokeStyle)(void *, const void *, const float *, UINT32, void **);
} ID2D1FactoryVtbl_T;
typedef struct { ID2D1FactoryVtbl_T *lpVtbl; } ID2D1Factory_T;

typedef HRESULT (WINAPI *pfn_D2D1CreateFactory)(UINT32, const GUID *, const void *, void **);
typedef HRESULT (WINAPI *pfn_DWriteCreateFactory)(UINT32, const GUID *, void **);

static const GUID kIID_ID2D1Factory =
    { 0x06152247, 0x6f50, 0x465a, { 0x92, 0x45, 0x11, 0x8b, 0xfd, 0x3b, 0x60, 0x07 } };
static const GUID kIID_IDWriteFactory3 =
    { 0x9a1b41c3, 0xd3bb, 0x466a, { 0x87, 0xfc, 0xfe, 0x67, 0x55, 0x6a, 0x3b, 0x65 } };

static void test_d2d1_and_dwrite(void *ro_page, FlipCtx *fc)
{
    HMODULE md2d = LoadLibraryA("d2d1.dll");
    CHECK(md2d != NULL, "LoadLibrary(d2d1.dll)");
    if (md2d) {
        pfn_D2D1CreateFactory pCr = (pfn_D2D1CreateFactory)(void *)GetProcAddress(md2d, "D2D1CreateFactory");
        CHECK(pCr != NULL, "D2D1CreateFactory export");
        ID2D1Factory_T *fac = NULL;
        if (pCr && SUCCEEDED(pCr(1 /* MULTI_THREADED */, &kIID_ID2D1Factory, NULL, (void **)&fac)) && fac) {
            D2D_RECT_F_T rc = { 0.f, 0.f, 10.f, 10.f };
            D2D_RRECT_T rrc = { rc, 2.f, 2.f };
            D2D_ELLIPSE_T el = { { 5.f, 5.f }, 3.f, 3.f };
            D2D_MAT_T idm = { 1.f, 0.f, 0.f, 1.f, 0.f, 0.f };
            void *g = NULL;

            CHECK(fac->lpVtbl->CreateRectangleGeometry(fac, &rc, (void **)ro_page) == E_POINTER, "CreateRectangleGeometry(RO)");
            CHECK(fac->lpVtbl->CreateRoundedRectangleGeometry(fac, &rrc, (void **)ro_page) == E_POINTER, "CreateRoundedRectangleGeometry(RO)");
            CHECK(fac->lpVtbl->CreateEllipseGeometry(fac, &el, (void **)ro_page) == E_POINTER, "CreateEllipseGeometry(RO)");
            CHECK(fac->lpVtbl->CreatePathGeometry(fac, (void **)ro_page) == E_POINTER, "CreatePathGeometry(RO)");

            CHECK(SUCCEEDED(fac->lpVtbl->CreateRectangleGeometry(fac, &rc, &g)) && g != NULL, "CreateRectangleGeometry(valid)");
            if (g) {
                CHECK(fac->lpVtbl->CreateTransformedGeometry(fac, g, &idm, (void **)ro_page) == E_POINTER, "CreateTransformedGeometry(RO)");
                CHECK(fac->lpVtbl->CreateGeometryGroup(fac, 0, &g, 1, (void **)ro_page) == E_POINTER, "CreateGeometryGroup(RO)");
                ((IUnkObj *)g)->lpVtbl->Release(g);
            }

            /* Concurrent VirtualProtect race on D2D1 geometry outputs */
            void **slot = (void **)fc->page;
            for (int i = 0; i < 80; i++) {
                if (SUCCEEDED(fac->lpVtbl->CreateRectangleGeometry(fac, &rc, slot))) {
                    void *obj = *slot;
                    if (obj) ((IUnkObj *)obj)->lpVtbl->Release(obj);
                }
                if (SUCCEEDED(fac->lpVtbl->CreatePathGeometry(fac, slot))) {
                    void *obj = *slot;
                    if (obj) ((IUnkObj *)obj)->lpVtbl->Release(obj);
                }
            }
            fac->lpVtbl->Release(fac);
        } else {
            CHECK(0, "D2D1CreateFactory(valid)");
        }
    }

    HMODULE mdw = LoadLibraryA("dwrite.dll");
    CHECK(mdw != NULL, "LoadLibrary(dwrite.dll)");
    if (mdw) {
        pfn_DWriteCreateFactory pDw = (pfn_DWriteCreateFactory)(void *)GetProcAddress(mdw, "DWriteCreateFactory");
        CHECK(pDw != NULL, "DWriteCreateFactory export");
        void *dwf = NULL;
        if (pDw && SUCCEEDED(pDw(0 /* SHARED */, &kIID_IDWriteFactory3, &dwf)) && dwf) {
            /* IDWriteFactory::CreateNumberSubstitution is slot 22; IDWriteFactory3::CreateFontSetBuilder is slot 36 */
            void **vt = *(void ***)dwf;
            typedef HRESULT (WINAPI *pfn_CreateNumSub)(void *, UINT32, const WCHAR *, BOOL, void **);
            typedef HRESULT (WINAPI *pfn_CreateFSB)(void *, void **);
            pfn_CreateNumSub pNumSub = (pfn_CreateNumSub)vt[22];
            pfn_CreateFSB pCreateFSB = (pfn_CreateFSB)vt[36];

            CHECK(pNumSub(dwf, 2 /* NONE */, L"en-US", FALSE, (void **)ro_page) == E_INVALIDARG, "CreateNumberSubstitution(RO) == E_INVALIDARG");
            void *ns = NULL;
            CHECK(SUCCEEDED(pNumSub(dwf, 2, L"en-US", FALSE, &ns)) && ns != NULL, "CreateNumberSubstitution(valid)");
            if (ns) ((IUnkObj *)ns)->lpVtbl->Release(ns);

            void *fsb = NULL;
            if (SUCCEEDED(pCreateFSB(dwf, &fsb)) && fsb) {
                /* IDWriteFontSetBuilder::CreateFontSet is slot 6 (QI,AddRef,Release,AddFontFaceRef,AddFontFaceRef2,AddFontSet,CreateFontSet) */
                void **fvt = *(void ***)fsb;
                typedef HRESULT (WINAPI *pfn_CreateFS)(void *, void **);
                pfn_CreateFS pCreateFS = (pfn_CreateFS)fvt[6];
                CHECK(FAILED(pCreateFS(fsb, (void **)ro_page)), "FontSetBuilder::CreateFontSet(RO)");
                void *fs = NULL;
                CHECK(SUCCEEDED(pCreateFS(fsb, &fs)) && fs != NULL, "FontSetBuilder::CreateFontSet(valid)");
                if (fs) {
                    /* IDWriteFontSet::GetMatchingFonts(props, count, &out) is slot 12 */
                    void **svt = *(void ***)fs;
                    typedef HRESULT (WINAPI *pfn_GetMatch)(void *, const void *, UINT32, void **);
                    pfn_GetMatch pMatch = (pfn_GetMatch)svt[12];
                    CHECK(FAILED(pMatch(fs, NULL, 0, (void **)ro_page)), "FontSet::GetMatchingFonts(RO)");
                    void **slot = (void **)fc->page;
                    for (int i = 0; i < 60; i++) {
                        if (SUCCEEDED(pMatch(fs, NULL, 0, slot))) {
                            void *sub = *slot;
                            if (sub) ((IUnkObj *)sub)->lpVtbl->Release(sub);
                        }
                    }
                    ((IUnkObj *)fs)->lpVtbl->Release(fs);
                }
                ((IUnkObj *)fsb)->lpVtbl->Release(fsb);
            }
            ((IUnkObj *)dwf)->lpVtbl->Release(dwf);
        } else {
            CHECK(0, "DWriteCreateFactory(IDWriteFactory3)");
        }
    }
}

/* ---- 9. powrprof.dll ---- */
typedef ULONG (WINAPI *pfn_PwrRegSusp)(DWORD, HANDLE, HANDLE *);
typedef ULONG (WINAPI *pfn_PwrUnregSusp)(HANDLE);
typedef void (WINAPI *pfn_EffModeCb)(int, void *);
typedef HRESULT (WINAPI *pfn_PwrRegEff)(ULONG, pfn_EffModeCb, void *, void **);
typedef HRESULT (WINAPI *pfn_PwrUnregEff)(void *);
static void WINAPI dummy_eff_cb(int mode, void *ctx) { (void)mode; (void)ctx; }

static void test_powrprof(void *ro_page, FlipCtx *fc)
{
    HMODULE m = LoadLibraryA("powrprof.dll");
    CHECK(m != NULL, "LoadLibrary(powrprof.dll)");
    if (!m) return;
    pfn_PwrRegSusp pReg = (pfn_PwrRegSusp)(void *)GetProcAddress(m, "PowerRegisterSuspendResumeNotification");
    pfn_PwrUnregSusp pUnreg = (pfn_PwrUnregSusp)(void *)GetProcAddress(m, "PowerUnregisterSuspendResumeNotification");
    pfn_PwrRegEff pRegE = (pfn_PwrRegEff)(void *)GetProcAddress(m, "PowerRegisterForEffectivePowerModeNotifications");
    pfn_PwrUnregEff pUnregE = (pfn_PwrUnregEff)(void *)GetProcAddress(m, "PowerUnregisterFromEffectivePowerModeNotifications");
    if (pReg && pUnreg) {
        CHECK(pReg(0, (HANDLE)(uintptr_t)1, (HANDLE *)ro_page) != 0, "PowerRegisterSuspendResumeNotification(RO)");
        HANDLE h = NULL;
        CHECK(pReg(0, (HANDLE)(uintptr_t)1, &h) == 0 && h != NULL, "PowerRegisterSuspendResumeNotification(valid)");
        if (h) CHECK(pUnreg(h) == 0, "PowerUnregisterSuspendResumeNotification");
        HANDLE *slot = (HANDLE *)fc->page;
        for (int i = 0; i < 40; i++) {
            if (pReg(0, (HANDLE)(uintptr_t)1, slot) == 0) {
                HANDLE c = *slot;
                if (c) pUnreg(c);
            }
        }
    }
    if (pRegE && pUnregE) {
        CHECK(FAILED(pRegE(1, dummy_eff_cb, NULL, (void **)ro_page)), "PowerRegisterForEffectivePowerModeNotifications(RO)");
        void *h = NULL;
        CHECK(SUCCEEDED(pRegE(1, dummy_eff_cb, NULL, &h)) && h != NULL, "PowerRegisterForEffectivePowerModeNotifications(valid)");
        if (h) CHECK(SUCCEEDED(pUnregE(h)), "PowerUnregisterFromEffectivePowerModeNotifications");
        void **slot = (void **)fc->page;
        for (int i = 0; i < 40; i++) {
            if (SUCCEEDED(pRegE(1, dummy_eff_cb, NULL, slot))) {
                void *c = *slot;
                if (c) pUnregE(c);
            }
        }
    }
}

int main(void)
{
    void *ro_page = alloc_ro_page();
    void *race_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro_page != NULL && race_page != NULL, "VirtualAlloc test pages");
    if (!ro_page || !race_page) return 1;

    FlipCtx fc = { race_page, 0 };
    HANDLE th = CreateThread(NULL, 0, flipper_thread, &fc, 0, NULL);
    CHECK(th != NULL, "CreateThread flipper");

    test_winspool(ro_page, &fc);
    test_cryptui(ro_page, &fc);
    test_fwpuclnt(ro_page, &fc);
    test_etw_and_credman(ro_page, &fc);
    test_bt_tapi_winbio(ro_page, &fc);
    test_imagehlp(ro_page, &fc);
    test_misc_tables(ro_page, &fc);
    test_d2d1_and_dwrite(ro_page, &fc);
    test_powrprof(ro_page, &fc);

    InterlockedExchange(&fc.stop, 1);
    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(race_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H60_P0_AV3_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H60_P0_AV3_1440 OK\n");
    return 0;
}
