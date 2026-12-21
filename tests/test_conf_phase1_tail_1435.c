/*
 * Regression test for Wave 1435 Phase 1 Win11 10.0.26100 conformance tail:
 *  - win32u:d3dkmt: D3DKMTShareObjects NT object type names (DxgkSharedResource / DxgkSharedSyncObject)
 *  - user32:sysparams: Segoe UI font enumeration + GetWindowDC full-window GetClipBox
 *  - comctl32: ReBar cxHeader padding, Toolbar TBSTYLE_LIST sizing, IDD_PROPSHEET (1006) RT_DIALOG resource
 *  - userenv: GetProfilesDirectoryA (NULL -> ERROR_INVALID_PARAMETER, return count) & GetUserProfileDirectoryA (NULL leaves len)
 *  - kernelbase:process: GetMachineTypeAttributes(IMAGE_FILE_MACHINE_I386) == 0x5
 *  - netcfgx: INetCfgLock::AcquireWriteLock after INetCfg::Initialize -> NETCFG_E_ALREADY_INITIALIZED (0x8004A020)
 *  - schtasks: schtasks /create /tn <name> (missing /tr and /sc) -> exit code E_FAIL (0x80004005)
 *  - windows.storage: InMemoryRandomAccessStream 0-byte WriteAsync past EOF does not extend stream size
 *  - windows.applicationmodel: PackageManager RegisterPackageAsync/FindPackagesByNamePublisher/IPackage3/RemovePackageAsync
 *  - ndis.sys: HKLM\...\NetworkCards + \Device\{GUID} IOCTL_NDIS_QUERY_GLOBAL_STATS
 *  - cmd.exe: rd on regular file -> ERRORLEVEL 267, cls redirected -> '\f'
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>

static int fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR *ObjectName; ULONG Attributes; void *SecurityDescriptor; void *SecurityQualityOfService; } OA;
typedef struct { union { LONG Status; void *Pointer; }; ULONG_PTR Information; } IOSB;
typedef struct { USTR TypeName; ULONG pad[24]; } OTI;

typedef struct { USTR Name; USTR TypeName; } ODI;

typedef LONG (WINAPI *pNtQueryObject_t)(HANDLE, int, void *, ULONG, ULONG *);
typedef LONG (WINAPI *pNtOpenFile_t)(HANDLE *, ACCESS_MASK, OA *, IOSB *, ULONG, ULONG);
typedef LONG (WINAPI *pNtDeviceIoControlFile_t)(HANDLE, HANDLE, void *, void *, IOSB *, ULONG, void *, ULONG, void *, ULONG);
typedef LONG (WINAPI *pNtOpenDirectoryObject_t)(HANDLE *, ACCESS_MASK, OA *);
typedef LONG (WINAPI *pNtQueryDirectoryObject_t)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *);

/* 1. D3DKMT NT object type names */
static void test_d3dkmt_obj_types(void)
{
    HMODULE gdi = GetModuleHandleA("gdi32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (!gdi || !nt) { CHECK(0, "missing gdi32/ntdll"); return; }

    typedef struct { UINT hAdapter; LUID luid; UINT nSrc; UINT nVidPn; } ENUM_ADAPTER_INFO;
    typedef struct { ULONG num; ENUM_ADAPTER_INFO adapters[16]; } ENUM_ADAPTERS;
    typedef struct { union { UINT hAdapter; void *pAdapter; }; UINT flags; UINT hDevice; void *pCmdBuf; UINT cmdSz; void *pAlloc; UINT allocSz; void *pPatch; UINT patchSz; } CREATE_DEV;
    typedef struct { UINT hDevice; } DESTROY_DEV;
    typedef struct { UINT hAdapter; } CLOSE_ADAPTER;
    typedef struct { UINT hAlloc; const void *pSysMem; void *pPrivDrv; UINT privDrvSz; UINT vidPnSrc; UINT flags; } ALLOC_INFO;
    typedef struct { UINT hDevice; UINT hResource; UINT hGlobalShare; const void *pPrivRuntime; UINT privRuntimeSz; const void *pPrivRes; UINT privResSz; UINT numAllocs; ALLOC_INFO *pAllocInfo; UINT flags; HANDLE hStandard; } CREATE_ALLOC;
    typedef struct { UINT hDevice; UINT hResource; const UINT *phAllocList; UINT allocCount; } DESTROY_ALLOC;
    typedef struct { UINT type; UINT flags; union { UINT64 reserved[8]; } u; UINT sharedHandle; } SYNC_INFO2;
    typedef struct { UINT hDevice; SYNC_INFO2 info; UINT hSync; } CREATE_SYNC2;
    typedef struct { UINT hSync; } DESTROY_SYNC;

    typedef LONG (WINAPI *enum_t)(ENUM_ADAPTERS *);
    typedef LONG (WINAPI *cdev_t)(CREATE_DEV *);
    typedef LONG (WINAPI *ddev_t)(DESTROY_DEV *);
    typedef LONG (WINAPI *cad_t)(CLOSE_ADAPTER *);
    typedef LONG (WINAPI *calloc_t)(CREATE_ALLOC *);
    typedef LONG (WINAPI *dalloc_t)(DESTROY_ALLOC *);
    typedef LONG (WINAPI *csync2_t)(CREATE_SYNC2 *);
    typedef LONG (WINAPI *dsync_t)(DESTROY_SYNC *);
    typedef LONG (WINAPI *share_t)(UINT, const UINT *, OA *, DWORD, HANDLE *);

    enum_t pEnum = (enum_t)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    cdev_t pCDev = (cdev_t)GetProcAddress(gdi, "D3DKMTCreateDevice");
    ddev_t pDDev = (ddev_t)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    cad_t pCAd = (cad_t)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    calloc_t pCAlloc = (calloc_t)GetProcAddress(gdi, "D3DKMTCreateAllocation");
    dalloc_t pDAlloc = (dalloc_t)GetProcAddress(gdi, "D3DKMTDestroyAllocation");
    csync2_t pCSync2 = (csync2_t)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    dsync_t pDSync = (dsync_t)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    share_t pShare = (share_t)GetProcAddress(gdi, "D3DKMTShareObjects");
    pNtQueryObject_t pNtQO = (pNtQueryObject_t)GetProcAddress(nt, "NtQueryObject");
    CHECK(pEnum && pCDev && pCAlloc && pCSync2 && pShare && pNtQO, "d3dkmt exports missing");
    if (!pEnum || !pCDev || !pCAlloc || !pCSync2 || !pShare || !pNtQO) return;

    ENUM_ADAPTERS ea = {0};
    LONG st = pEnum(&ea);
    CHECK(st == 0 && ea.num > 0, "D3DKMTEnumAdapters st=%#lx num=%lu", (unsigned long)st, (unsigned long)ea.num);
    if (st != 0 || ea.num == 0) return;

    CREATE_DEV cd = {0};
    cd.hAdapter = ea.adapters[0].hAdapter;
    st = pCDev(&cd);
    CHECK(st == 0 && cd.hDevice != 0, "D3DKMTCreateDevice st=%#lx", (unsigned long)st);
    if (st != 0) goto done_ad;

    /* Shared resource */
    {
        BYTE drv[16] = {0};
        ALLOC_INFO ai = {0};
        ai.pPrivDrv = drv;
        ai.privDrvSz = sizeof(drv);
        CREATE_ALLOC ca = {0};
        ca.hDevice = cd.hDevice;
        ca.numAllocs = 1;
        ca.pAllocInfo = &ai;
        /* CreateResource (bit 0) | CreateShared (bit 1) | NtSecuritySharing (bit 6) -> 0x43 */
        ca.flags = 0x43u;
        st = pCAlloc(&ca);
        CHECK(st == 0 && ca.hResource != 0, "D3DKMTCreateAllocation st=%#lx", (unsigned long)st);
        if (st == 0) {
            HANDLE h = NULL;
            OA oa = { sizeof(OA), NULL, NULL, 0, NULL, NULL };
            st = pShare(1, &ca.hResource, &oa, STANDARD_RIGHTS_ALL, &h);
            CHECK(st == 0 && h != NULL, "D3DKMTShareObjects(res) st=%#lx", (unsigned long)st);
            if (st == 0 && h) {
                char buf[512] = {0};
                ULONG ret = 0;
                st = pNtQO(h, 2 /* ObjectTypeInformation */, buf, sizeof(buf), &ret);
                OTI *oti = (OTI *)buf;
                CHECK(st == 0 && oti->TypeName.Buffer && wcscmp(oti->TypeName.Buffer, L"DxgkSharedResource") == 0,
                      "shared res type got st=%#lx name=%ls", (unsigned long)st, oti->TypeName.Buffer ? oti->TypeName.Buffer : L"(null)");
                CloseHandle(h);
            }
            DESTROY_ALLOC da = { cd.hDevice, ca.hResource, NULL, 0 };
            pDAlloc(&da);
        }
    }

    /* Shared sync object */
    {
        CREATE_SYNC2 cs = {0};
        cs.hDevice = cd.hDevice;
        cs.info.type = 5 /* D3DDDI_MONITORED_FENCE */;
        /* Shared (bit 0) | NtSecuritySharing (bit 1) = 0x3 */
        cs.info.flags = 0x3u;
        st = pCSync2(&cs);
        CHECK(st == 0 && cs.hSync != 0, "D3DKMTCreateSynchronizationObject2 st=%#lx", (unsigned long)st);
        if (st == 0) {
            HANDLE h = NULL;
            WCHAR sname[64], full_sname[96];
            swprintf(sname, 64, L"tt1435_sync_%lu", (unsigned long)GetCurrentProcessId());
            swprintf(full_sname, 96, L"\\BaseNamedObjects\\%ls", sname);
            USTR us = { (USHORT)(wcslen(full_sname) * 2), (USHORT)((wcslen(full_sname) + 1) * 2), full_sname };
            OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
            st = pShare(1, &cs.hSync, &oa, STANDARD_RIGHTS_ALL, &h);
            CHECK(st == 0 && h != NULL, "D3DKMTShareObjects(sync) st=%#lx", (unsigned long)st);
            if (st == 0 && h) {
                char buf[512] = {0};
                ULONG ret = 0;
                st = pNtQO(h, 2 /* ObjectTypeInformation */, buf, sizeof(buf), &ret);
                OTI *oti = (OTI *)buf;
                CHECK(st == 0 && oti->TypeName.Buffer && wcscmp(oti->TypeName.Buffer, L"DxgkSharedSyncObject") == 0,
                      "shared sync type got st=%#lx name=%ls", (unsigned long)st, oti->TypeName.Buffer ? oti->TypeName.Buffer : L"(null)");

                /* NtQueryDirectoryObject on \BaseNamedObjects must also report DxgkSharedSyncObject */
                pNtOpenDirectoryObject_t pOpenDir = (pNtOpenDirectoryObject_t)GetProcAddress(nt, "NtOpenDirectoryObject");
                pNtQueryDirectoryObject_t pQDir = (pNtQueryDirectoryObject_t)GetProcAddress(nt, "NtQueryDirectoryObject");
                CHECK(pOpenDir && pQDir, "NtOpen/QueryDirectoryObject missing");
                if (pOpenDir && pQDir) {
                    WCHAR bno[] = L"\\BaseNamedObjects";
                    USTR bno_us = { (USHORT)(wcslen(bno) * 2), (USHORT)((wcslen(bno) + 1) * 2), bno };
                    OA bno_oa = { sizeof(OA), NULL, &bno_us, 0, NULL, NULL };
                    HANDLE hdir = NULL;
                    st = pOpenDir(&hdir, 1 /* DIRECTORY_QUERY */, &bno_oa);
                    CHECK(st == 0 && hdir != NULL, "NtOpenDirectoryObject st=%#lx", (unsigned long)st);
                    if (st == 0 && hdir) {
                        char dbuf[4096];
                        ULONG ctx = 0, dret = 0;
                        BOOLEAN first = TRUE;
                        int found_sync = 0;
                        while (pQDir(hdir, dbuf, sizeof(dbuf), TRUE, first, &ctx, &dret) == 0) {
                            first = FALSE;
                            ODI *e = (ODI *)dbuf;
                            if (e->Name.Buffer && e->Name.Length == wcslen(sname) * 2 &&
                                _wcsnicmp(e->Name.Buffer, sname, wcslen(sname)) == 0) {
                                found_sync = 1;
                                CHECK(e->TypeName.Buffer && e->TypeName.Length == wcslen(L"DxgkSharedSyncObject") * 2 &&
                                      wcsncmp(e->TypeName.Buffer, L"DxgkSharedSyncObject", wcslen(L"DxgkSharedSyncObject")) == 0,
                                      "NtQueryDirectoryObject sync type got %.*ls",
                                      (int)(e->TypeName.Length / 2), e->TypeName.Buffer ? e->TypeName.Buffer : L"(null)");
                                break;
                            }
                        }
                        CHECK(found_sync == 1, "named D3DKMT sync %ls not found in NtQueryDirectoryObject", sname);
                        CloseHandle(hdir);
                    }
                }
                CloseHandle(h);
            }
            DESTROY_SYNC ds = { cs.hSync };
            pDSync(&ds);
        }
    }

    DESTROY_DEV dd = { cd.hDevice };
    pDDev(&dd);
done_ad:
    for (ULONG i = 0; i < ea.num; i++) {
        CLOSE_ADAPTER ca = { ea.adapters[i].hAdapter };
        pCAd(&ca);
    }
}

/* 2. user32:sysparams: Segoe UI font enumeration + GetWindowDC clip box */
static int CALLBACK enum_font_cb(const LOGFONTA *lf, const TEXTMETRICA *tm, DWORD type, LPARAM lp)
{
    (void)lf; (void)tm; (void)type;
    *(int *)lp = 1;
    return 0;
}

static void test_sysparams_tail(void)
{
    HDC hdc = GetDC(NULL);
    int found = 0;
    EnumFontFamiliesA(hdc, "Segoe UI", enum_font_cb, (LPARAM)&found);
    CHECK(found == 1, "Segoe UI should be enumerated by EnumFontFamiliesA");
    ReleaseDC(NULL, hdc);

    HWND w = CreateWindowExA(0, "STATIC", "tail1435", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             50, 50, 295, 303, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(w != NULL, "CreateWindowExA failed");
    if (w) {
        HDC wdc = GetWindowDC(w);
        RECT rc = {0};
        int r = GetClipBox(wdc, &rc);
        CHECK(r != ERROR && rc.left == 0 && rc.top == 0 && rc.right == 295 && rc.bottom == 303,
              "GetWindowDC GetClipBox got (%ld,%ld)-(%ld,%ld) r=%d",
              (long)rc.left, (long)rc.top, (long)rc.right, (long)rc.bottom, r);
        ReleaseDC(w, wdc);
        DestroyWindow(w);
    }
}

/* 3. comctl32: rebar cxHeader, toolbar TBSTYLE_LIST, IDD_PROPSHEET resource */
static void test_comctl32_tail(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_BAR_CLASSES | ICC_COOL_CLASSES };
    InitCommonControlsEx(&icc);

    /* IDD_PROPSHEET (1006) RT_DIALOG resource */
    HMODULE cctl = GetModuleHandleA("comctl32.dll");
    CHECK(cctl != NULL, "comctl32.dll not loaded");
    if (cctl) {
        HRSRC hr = FindResourceA(cctl, MAKEINTRESOURCEA(1006), (LPCSTR)RT_DIALOG);
        DWORD sz = hr ? SizeofResource(cctl, hr) : 0;
        CHECK(hr != NULL && sz > 0 && 2 * sz <= 1024, "IDD_PROPSHEET hr=%p sz=%lu", hr, (unsigned long)sz);
    }

    HWND par = CreateWindowExA(0, "STATIC", "par", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               0, 0, 672, 200, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(par != NULL, "parent window failed");
    if (!par) return;

    /* Rebar cxHeader */
    HDC cdc = CreateCompatibleDC(NULL);
    TEXTMETRICA tm = {0};
    GetTextMetricsA(cdc, &tm);
    DeleteDC(cdc);
    int sysh = tm.tmHeight;

    HWND rb = CreateWindowExA(0, REBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE,
                              0, 0, 400, 100, par, (HMENU)17, GetModuleHandleA(NULL), NULL);
    CHECK(rb != NULL, "rebar create failed");
    if (rb) {
        REBARBANDINFOA bi = {0};
        bi.cbSize = REBARBANDINFOA_V6_SIZE;
        bi.fMask = RBBIM_TEXT;
        bi.lpText = "ABC";
        CHECK(SendMessageA(rb, RB_INSERTBANDA, 0, (LPARAM)&bi) != 0, "RB_INSERTBANDA 0 failed");
        REBARBANDINFOA got = {0};
        got.cbSize = REBARBANDINFOA_V6_SIZE;
        got.fMask = RBBIM_HEADERSIZE;
        SendMessageA(rb, RB_GETBANDINFOA, 0, (LPARAM)&got);
        CHECK((int)got.cxHeader == 3 + 2 * sysh || (int)got.cxHeader == 4 + 2 * sysh,
              "rebar single-band cxHeader=%u expected %d", got.cxHeader, 3 + 2 * sysh);

        bi.fMask = 0;
        CHECK(SendMessageA(rb, RB_INSERTBANDA, 1, (LPARAM)&bi) != 0, "RB_INSERTBANDA 1 failed");
        got.cxHeader = 0;
        SendMessageA(rb, RB_GETBANDINFOA, 0, (LPARAM)&got);
        CHECK((int)got.cxHeader == 8 + 2 * sysh || (int)got.cxHeader == 9 + 2 * sysh,
              "rebar multi-band cxHeader=%u expected %d", got.cxHeader, 8 + 2 * sysh);
        DestroyWindow(rb);
    }

    /* Toolbar TBSTYLE_LIST sizing */
    HWND tb = CreateWindowExA(0, TOOLBARCLASSNAMEA, NULL, WS_CHILD | WS_VISIBLE | TBSTYLE_LIST,
                              0, 0, 672, 42, par, (HMENU)18, GetModuleHandleA(NULL), NULL);
    CHECK(tb != NULL, "toolbar create failed");
    if (tb) {
        SendMessageA(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        SendMessageA(tb, TB_SETBITMAPSIZE, 0, MAKELPARAM(32, 32));
        SendMessageA(tb, TB_SETBUTTONSIZE, 0, MAKELPARAM(100, 100));
        TBBUTTON b0 = { 0, 20, TBSTATE_ENABLED, 0, {0}, 0, -1 };
        TBBUTTON b1 = { 0, 32, TBSTATE_ENABLED, BTNS_AUTOSIZE, {0}, 0, 1 };
        TBBUTTON b2 = { 0, 33, TBSTATE_ENABLED, BTNS_AUTOSIZE, {0}, 0, (INT_PTR)"Tst" };
        SendMessageA(tb, TB_ADDBUTTONSA, 1, (LPARAM)&b0);
        SendMessageA(tb, TB_ADDBUTTONSA, 1, (LPARAM)&b1);
        SendMessageA(tb, TB_ADDBUTTONSA, 1, (LPARAM)&b2);
        SendMessageA(tb, TB_AUTOSIZE, 0, 0);
        RECT r0 = {0}, r1 = {0};
        SendMessageA(tb, TB_GETITEMRECT, 0, (LPARAM)&r0);
        SendMessageA(tb, TB_GETITEMRECT, 1, (LPARAM)&r1);
        CHECK(r0.left == 0 && r0.right == 75 && r1.left == 75 && r1.right == 118,
              "toolbar TBSTYLE_LIST r0=(%ld,%ld) r1=(%ld,%ld)",
              (long)r0.left, (long)r0.right, (long)r1.left, (long)r1.right);
        DestroyWindow(tb);
    }

    DestroyWindow(par);
}

/* 4. userenv & kernelbase:process */
static void test_userenv_and_kbase(void)
{
    HMODULE uenv = LoadLibraryA("userenv.dll");
    CHECK(uenv != NULL, "LoadLibrary(userenv) failed");
    if (uenv) {
        typedef BOOL (WINAPI *gpdA_t)(LPSTR, LPDWORD);
        typedef BOOL (WINAPI *gupdA_t)(HANDLE, LPSTR, LPDWORD);
        gpdA_t pGpdA = (gpdA_t)GetProcAddress(uenv, "GetProfilesDirectoryA");
        gupdA_t pGupdA = (gupdA_t)GetProcAddress(uenv, "GetUserProfileDirectoryA");
        CHECK(pGpdA && pGupdA, "userenv exports missing");
        if (pGpdA) {
            DWORD cch = 0;
            SetLastError(0xdeadbeef);
            CHECK(!pGpdA(NULL, &cch) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "GetProfilesDirectoryA(NULL, &cch) gle=%lu", GetLastError());
            char small[1];
            cch = 1;
            SetLastError(0xdeadbeef);
            CHECK(!pGpdA(small, &cch) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cch > 1,
                  "GetProfilesDirectoryA small gle=%lu cch=%lu", GetLastError(), cch);
            char buf[MAX_PATH] = {0};
            DWORD cch2 = sizeof(buf);
            BOOL r = pGpdA(buf, &cch2);
            CHECK(r == (BOOL)(strlen(buf) + 1) && cch2 == strlen(buf) + 1,
                  "GetProfilesDirectoryA ret=%d len+1=%u cch=%lu", r, (unsigned)(strlen(buf) + 1), cch2);
        }
        if (pGupdA) {
            HANDLE tok = NULL;
            CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok), "OpenProcessToken failed");
            if (tok) {
                DWORD len = 0;
                SetLastError(0xdeadbeef);
                CHECK(!pGupdA(tok, NULL, &len) && GetLastError() == ERROR_INVALID_PARAMETER && len == 0,
                      "GetUserProfileDirectoryA(NULL,0) gle=%lu len=%lu", GetLastError(), len);
                len = SHRT_MAX;
                SetLastError(0xdeadbeef);
                CHECK(!pGupdA(tok, NULL, &len) && GetLastError() == ERROR_INVALID_PARAMETER && len == SHRT_MAX,
                      "GetUserProfileDirectoryA(NULL,SHRT_MAX) gle=%lu len=%lu", GetLastError(), len);
                CloseHandle(tok);
            }
        }
        FreeLibrary(uenv);
    }

    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    typedef HRESULT (WINAPI *gmta_t)(USHORT, int *);
    gmta_t pGmta = kb ? (gmta_t)GetProcAddress(kb, "GetMachineTypeAttributes") : NULL;
    CHECK(pGmta != NULL, "GetMachineTypeAttributes missing");
    if (pGmta) {
        int attr = -1;
        HRESULT hr = pGmta(0x014C /* IMAGE_FILE_MACHINE_I386 */, &attr);
        CHECK(hr == S_OK && attr == 5, "GetMachineTypeAttributes(I386) hr=%#lx attr=%#x", (unsigned long)hr, attr);
    }
}

/* 5. netcfgx */
static void test_netcfgx_tail(void)
{
    static const GUID CLSID_CNetCfg_ = { 0x5b035261, 0x40f9, 0x11d1, { 0xaa,0xec,0x00,0x80,0x5f,0xc1,0x27,0x0e } };
    static const GUID IID_INetCfg_   = { 0xc0e8ae93, 0x306e, 0x11d1, { 0xaa,0xcf,0x00,0x80,0x5f,0xc1,0x27,0x0e } };
    static const GUID IID_INetCfgLock_ = { 0xc0e8ae9f, 0x306e, 0x11d1, { 0xaa,0xcf,0x00,0x80,0x5f,0xc1,0x27,0x0e } };

    typedef struct INetCfg_t INetCfg_t;
    typedef struct {
        HRESULT (WINAPI *QI)(INetCfg_t *, REFIID, void **);
        ULONG (WINAPI *AddRef)(INetCfg_t *);
        ULONG (WINAPI *Release)(INetCfg_t *);
        HRESULT (WINAPI *Initialize)(INetCfg_t *, void *);
        HRESULT (WINAPI *Uninitialize)(INetCfg_t *);
    } INetCfgVtbl_t;
    struct INetCfg_t { const INetCfgVtbl_t *v; };

    typedef struct INetCfgLock_t INetCfgLock_t;
    typedef struct {
        HRESULT (WINAPI *QI)(INetCfgLock_t *, REFIID, void **);
        ULONG (WINAPI *AddRef)(INetCfgLock_t *);
        ULONG (WINAPI *Release)(INetCfgLock_t *);
        HRESULT (WINAPI *AcquireWriteLock)(INetCfgLock_t *, DWORD, LPCWSTR, LPWSTR *);
        HRESULT (WINAPI *ReleaseWriteLock)(INetCfgLock_t *);
    } INetCfgLockVtbl_t;
    struct INetCfgLock_t { const INetCfgLockVtbl_t *v; };

    INetCfg_t *cfg = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_CNetCfg_, NULL, CLSCTX_ALL, &IID_INetCfg_, (void **)&cfg);
    CHECK(hr == S_OK && cfg, "CoCreateInstance(CNetCfg) hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && cfg) {
        INetCfgLock_t *lk = NULL;
        hr = cfg->v->QI(cfg, &IID_INetCfgLock_, (void **)&lk);
        CHECK(hr == S_OK && lk, "QI(INetCfgLock) hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && lk) {
            LPWSTR holder = NULL;
            hr = lk->v->AcquireWriteLock(lk, 5000, L"T1435", &holder);
            CHECK(hr == S_OK, "1st AcquireWriteLock hr=%#lx", (unsigned long)hr);
            if (holder) CoTaskMemFree(holder);
            hr = cfg->v->Initialize(cfg, NULL);
            CHECK(hr == S_OK, "Initialize hr=%#lx", (unsigned long)hr);
            holder = NULL;
            hr = lk->v->AcquireWriteLock(lk, 5000, L"T1435", &holder);
            CHECK(hr == (HRESULT)0x8004A020 /* NETCFG_E_ALREADY_INITIALIZED */,
                  "2nd AcquireWriteLock after Initialize got %#lx", (unsigned long)hr);
            if (holder) CoTaskMemFree(holder);
            cfg->v->Uninitialize(cfg);
            lk->v->ReleaseWriteLock(lk);
            lk->v->Release(lk);
        }
        cfg->v->Release(cfg);
    }
}

/* 6. schtasks /create missing args -> E_FAIL */
static void test_schtasks_tail(void)
{
    STARTUPINFOA si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    char cmd[] = "schtasks.exe /create /tn titania_tail_1435_missing";
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(schtasks) failed gle=%lu", GetLastError());
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == (DWORD)E_FAIL, "schtasks missing args exit=%#lx expected E_FAIL", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
}

/* 7. windows.storage 0-byte WriteAsync past EOF + windows.applicationmodel RegisterPackageAsync */
typedef void *HSTRING_t;
typedef HRESULT (WINAPI *pWindowsCreateString_t)(LPCWSTR, UINT32, HSTRING_t *);
typedef HRESULT (WINAPI *pWindowsDeleteString_t)(HSTRING_t);
typedef LPCWSTR (WINAPI *pWindowsGetStringRawBuffer_t)(HSTRING_t, UINT32 *);
typedef HRESULT (WINAPI *pRoActivateInstance_t)(HSTRING_t, IUnknown **);
typedef HRESULT (WINAPI *pRoGetActivationFactory_t)(HSTRING_t, REFIID, void **);

static void test_winrt_storage_and_appmodel(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibrary(combase) failed");
    if (!cb) return;
    pWindowsCreateString_t pWcs = (pWindowsCreateString_t)GetProcAddress(cb, "WindowsCreateString");
    pWindowsDeleteString_t pWds = (pWindowsDeleteString_t)GetProcAddress(cb, "WindowsDeleteString");
    pWindowsGetStringRawBuffer_t pWgb = (pWindowsGetStringRawBuffer_t)GetProcAddress(cb, "WindowsGetStringRawBuffer");
    pRoActivateInstance_t pRoAct = (pRoActivateInstance_t)GetProcAddress(cb, "RoActivateInstance");
    pRoGetActivationFactory_t pRoFact = (pRoGetActivationFactory_t)GetProcAddress(cb, "RoGetActivationFactory");
    CHECK(pWcs && pWds && pWgb && pRoAct && pRoFact, "combase winrt exports missing");
    if (!pWcs || !pWds || !pWgb || !pRoAct || !pRoFact) return;

    /* 7a. InMemoryRandomAccessStream 0-byte write past EOF */
    {
        static const GUID IID_IRAS = { 0x905a0fe1, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
        static const GUID IID_IOut = { 0x905a0fe6, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };
        static const GUID IID_IBufFact = { 0x71af914d, 0xc10f, 0x484b, { 0xbc,0x50,0x14,0xbc,0x62,0x3b,0x3a,0x27 } };
        static const GUID IID_IBuf = { 0x905a0fe0, 0xbc53, 0x11df, { 0x8c,0x49,0x00,0x1e,0x4f,0xc6,0x86,0xda } };

        typedef struct { void *v; } Obj_t;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetRCN)(void *, HSTRING_t *);
            HRESULT (WINAPI *GetTL)(void *, int *);
            HRESULT (WINAPI *get_Size)(void *, UINT64 *);
            HRESULT (WINAPI *put_Size)(void *, UINT64);
            HRESULT (WINAPI *GetInAt)(void *, UINT64, void **);
            HRESULT (WINAPI *GetOutAt)(void *, UINT64, void **);
            HRESULT (WINAPI *get_Pos)(void *, UINT64 *);
            HRESULT (WINAPI *Seek)(void *, UINT64);
        } IRasVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetRCN)(void *, HSTRING_t *);
            HRESULT (WINAPI *GetTL)(void *, int *);
            HRESULT (WINAPI *WriteAsync)(void *, void *, void **);
        } IOutVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetRCN)(void *, HSTRING_t *);
            HRESULT (WINAPI *GetTL)(void *, int *);
            HRESULT (WINAPI *Create)(void *, UINT32, void **);
        } IBufFactVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **);
            ULONG (WINAPI *AddRef)(void *);
            ULONG (WINAPI *Release)(void *);
            HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
            HRESULT (WINAPI *GetRCN)(void *, HSTRING_t *);
            HRESULT (WINAPI *GetTL)(void *, int *);
            HRESULT (WINAPI *get_Cap)(void *, UINT32 *);
            HRESULT (WINAPI *get_Len)(void *, UINT32 *);
            HRESULT (WINAPI *put_Len)(void *, UINT32);
        } IBufVtbl;

        HSTRING_t cls = NULL;
        pWcs(L"Windows.Storage.Streams.InMemoryRandomAccessStream", 50, &cls);
        IUnknown *inst = NULL;
        HRESULT hr = pRoAct(cls, &inst);
        pWds(cls);
        CHECK(hr == S_OK && inst, "RoActivateInstance(InMemoryRAS) hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && inst) {
            Obj_t *ras = NULL, *out = NULL;
            IUnknown_QueryInterface(inst, &IID_IRAS, (void **)&ras);
            IUnknown_QueryInterface(inst, &IID_IOut, (void **)&out);
            CHECK(ras && out, "QI IRAS/IOutputStream failed");
            HSTRING_t bcls = NULL;
            pWcs(L"Windows.Storage.Streams.Buffer", 30, &bcls);
            Obj_t *bf = NULL;
            hr = pRoFact(bcls, &IID_IBufFact, (void **)&bf);
            pWds(bcls);
            CHECK(hr == S_OK && bf, "RoGetActivationFactory(Buffer) hr=%#lx", (unsigned long)hr);
            if (ras && out && bf) {
                Obj_t *buf = NULL;
                hr = ((IBufFactVtbl *)bf->v)->Create(bf, 64, (void **)&buf);
                CHECK(hr == S_OK && buf, "Buffer.Create hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && buf) {
                    Obj_t *ibuf = NULL;
                    ((IBufVtbl *)buf->v)->QI(buf, &IID_IBuf, (void **)&ibuf);
                    ((IRasVtbl *)ras->v)->Seek(ras, 16);
                    ((IBufVtbl *)ibuf->v)->put_Len(ibuf, 0);
                    IUnknown *op = NULL;
                    hr = ((IOutVtbl *)out->v)->WriteAsync(out, ibuf, (void **)&op);
                    CHECK(hr == S_OK && op, "WriteAsync(0) hr=%#lx", (unsigned long)hr);
                    if (op) IUnknown_Release(op);
                    UINT64 sz = 999;
                    ((IRasVtbl *)ras->v)->get_Size(ras, &sz);
                    CHECK(sz == 0, "0-byte WriteAsync at pos 16 changed size to %llu", (unsigned long long)sz);

                    ((IBufVtbl *)ibuf->v)->put_Len(ibuf, 1);
                    op = NULL;
                    hr = ((IOutVtbl *)out->v)->WriteAsync(out, ibuf, (void **)&op);
                    CHECK(hr == S_OK && op, "WriteAsync(1) hr=%#lx", (unsigned long)hr);
                    if (op) IUnknown_Release(op);
                    ((IRasVtbl *)ras->v)->get_Size(ras, &sz);
                    CHECK(sz == 17, "1-byte WriteAsync at pos 16 gave size %llu expected 17", (unsigned long long)sz);

                    if (ibuf) ((IBufVtbl *)ibuf->v)->Release(ibuf);
                    ((IBufVtbl *)buf->v)->Release(buf);
                }
                ((IBufFactVtbl *)bf->v)->Release(bf);
            }
            if (out) ((IOutVtbl *)out->v)->Release(out);
            if (ras) ((IRasVtbl *)ras->v)->Release(ras);
            IUnknown_Release(inst);
        }
    }

    /* 7b. PackageManager RegisterPackageAsync / FindPackagesByNamePublisher / RemovePackageAsync */
    {
        static const GUID IID_IUriFact = { 0x44a9796f, 0x723e, 0x4fdf, { 0xa2,0x18,0x03,0x3e,0x75,0xb0,0xc0,0x84 } };
        static const GUID IID_IPM = { 0x9a7d4b65, 0x5e8f, 0x4fc7, { 0xa2,0xe5,0x7f,0x69,0x25,0xcb,0x8b,0x53 } };
        static const GUID IID_IPkg3 = { 0x5f738b61, 0xf86a, 0x4917, { 0x93,0xd1,0xf1,0xee,0x9d,0x3b,0x35,0xd9 } };
        static const GUID IID_IStorageItem = { 0x4207a996, 0xca2f, 0x42f7, { 0xbd,0xe8,0x8b,0x10,0x45,0x7a,0x7f,0x30 } };

        typedef struct { void *v; } Obj_t;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; HRESULT (WINAPI *CreateUri)(void *, HSTRING_t, void **); } IUriFactVtbl;
        typedef struct {
            HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3];
            HRESULT (WINAPI *AddPkg)(void *, void *, void *, UINT32, void **);
            HRESULT (WINAPI *UpdPkg)(void *, void *, void *, UINT32, void **);
            HRESULT (WINAPI *RemPkg)(void *, HSTRING_t, void **);
            HRESULT (WINAPI *StgPkg)(void *, void *, void *, void **);
            HRESULT (WINAPI *RegPkg)(void *, void *, void *, UINT32, void **);
            HRESULT (WINAPI *FindPkgs)(void *, void **);
            HRESULT (WINAPI *FindBySid)(void *, HSTRING_t, void **);
            HRESULT (WINAPI *FindByNP)(void *, HSTRING_t, HSTRING_t, void **);
        } IPMVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *p[4]; HRESULT (WINAPI *GetResults)(void *, void **); } IDeployOpVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *errTxt; void *actId; HRESULT (WINAPI *get_ExtErr)(void *, HRESULT *); } IDeployResVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; HRESULT (WINAPI *First)(void *, void **); } IIterableVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; HRESULT (WINAPI *get_Current)(void *, void **); HRESULT (WINAPI *get_HasCurrent)(void *, BYTE *); } IIteratorVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; HRESULT (WINAPI *get_Id)(void *, void **); HRESULT (WINAPI *get_InstalledLocation)(void *, void **); } IPkgVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *get_Status; void *get_InstalledDate; HRESULT (WINAPI *GetAppListEntriesAsync)(void *, void **); } IPkg3Vtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *get_Completed; void *put_Completed; HRESULT (WINAPI *GetResults)(void *, void **); } IAsyncOpVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; HRESULT (WINAPI *GetAt)(void *, UINT32, void **); HRESULT (WINAPI *get_Size)(void *, UINT32 *); } IVecViewVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *get_DisplayInfo; HRESULT (WINAPI *LaunchAsync)(void *, void **); } IAppEntryVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *get_Id; void *get_Status; HRESULT (WINAPI *get_ErrorCode)(void *, HRESULT *); } IAsyncInfoVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *m[6]; HRESULT (WINAPI *get_FullName)(void *, HSTRING_t *); } IPkgIdVtbl;
        typedef struct { HRESULT (WINAPI *QI)(void *, REFIID, void **); ULONG (WINAPI *AddRef)(void *); ULONG (WINAPI *Release)(void *); void *i[3]; void *m[5]; HRESULT (WINAPI *get_Name)(void *, HSTRING_t *); HRESULT (WINAPI *get_Path)(void *, HSTRING_t *); } IItemVtbl;
        static const GUID IID_IAsyncInfo = { 0x00000036, 0x0000, 0x0000, { 0xc0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };

        WCHAR tmp[MAX_PATH], dir[MAX_PATH], mpath[MAX_PATH], uriw[MAX_PATH + 32];
        GetTempPathW(MAX_PATH, tmp);
        swprintf(dir, MAX_PATH, L"%ls\\tt1435 pkg_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dir, NULL);
        swprintf(mpath, MAX_PATH, L"%ls\\appxmanifest.xml", dir);
        HANDLE mf = CreateFileW(mpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(mf != INVALID_HANDLE_VALUE, "create appxmanifest failed");
        if (mf != INVALID_HANDLE_VALUE) {
            const char *xml =
                "<!-- <Identity Name=\"Commented\" Publisher=\"CN=Bad\"/> -->"
                "<Package><IdentityFoo Name=\"BadPrefix\" Publisher=\"CN=Bad\"/>"
                "<Identity FullName=\"Ignored\" Name=\"T1435Pkg\" Publisher=\"CN=Titania\" Version=\"1.0.0.0\"/>"
                "<Applications><Application Id=\"App\" Executable=\"app.exe\"/></Applications></Package>";
            DWORD wr = 0;
            WriteFile(mf, xml, (DWORD)strlen(xml), &wr, NULL);
            CloseHandle(mf);
        }
        /* Encode space as %20 in file:/// URI to verify percent-decoding */
        {
            WCHAR *dst = uriw;
            wcscpy(dst, L"file:///");
            dst += 8;
            for (const WCHAR *s = mpath; *s && (size_t)(dst - uriw) < MAX_PATH + 26; s++) {
                if (*s == L' ') { *dst++ = L'%'; *dst++ = L'2'; *dst++ = L'0'; }
                else if (*s == L'\\') *dst++ = L'/';
                else *dst++ = *s;
            }
            *dst = 0;
        }

        HSTRING_t ucls = NULL, uris = NULL, pmcls = NULL;
        pWcs(L"Windows.Foundation.Uri", 22, &ucls);
        pWcs(uriw, (UINT32)wcslen(uriw), &uris);
        pWcs(L"Windows.Management.Deployment.PackageManager", 44, &pmcls);
        Obj_t *uf = NULL, *uri = NULL, *pm = NULL;
        IUnknown *pminst = NULL;
        pRoFact(ucls, &IID_IUriFact, (void **)&uf);
        if (uf) ((IUriFactVtbl *)uf->v)->CreateUri(uf, uris, (void **)&uri);
        pRoAct(pmcls, &pminst);
        if (pminst) IUnknown_QueryInterface(pminst, &IID_IPM, (void **)&pm);
        pWds(ucls); pWds(uris); pWds(pmcls);

        CHECK(uri && pm, "Uri/PackageManager create failed");
        if (uri && pm) {
            Obj_t *op = NULL, *res = NULL;
            HRESULT hr = ((IPMVtbl *)pm->v)->RegPkg(pm, uri, NULL, 2 /* DevelopmentMode */, (void **)&op);
            CHECK(hr == S_OK && op, "RegisterPackageAsync hr=%#lx", (unsigned long)hr);
            if (op) {
                ((IDeployOpVtbl *)op->v)->GetResults(op, (void **)&res);
                HRESULT ext = E_FAIL;
                if (res) { ((IDeployResVtbl *)res->v)->get_ExtErr(res, &ext); ((IDeployResVtbl *)res->v)->Release(res); }
                CHECK(ext == S_OK, "RegisterPackageAsync ext_hr=%#lx", (unsigned long)ext);
                ((IDeployOpVtbl *)op->v)->Release(op);
            }
            HSTRING_t hn = NULL, hp = NULL;
            pWcs(L"T1435Pkg", 8, &hn); pWcs(L"CN=Titania", 10, &hp);
            Obj_t *pkgs = NULL, *iter = NULL, *pkg = NULL;
            hr = ((IPMVtbl *)pm->v)->FindByNP(pm, hn, hp, (void **)&pkgs);
            CHECK(hr == S_OK && pkgs, "FindPackagesByNamePublisher hr=%#lx", (unsigned long)hr);
            if (pkgs) {
                ((IIterableVtbl *)pkgs->v)->First(pkgs, (void **)&iter);
                if (iter) {
                    hr = ((IIteratorVtbl *)iter->v)->get_Current(iter, (void **)&pkg);
                    CHECK(hr == S_OK && pkg, "iter->Current hr=%#lx", (unsigned long)hr);
                    ((IIteratorVtbl *)iter->v)->Release(iter);
                }
                ((IIterableVtbl *)pkgs->v)->Release(pkgs);
            }
            if (pkg) {
                Obj_t *sf = NULL, *si = NULL, *pkg3 = NULL, *pid = NULL;
                ((IPkgVtbl *)pkg->v)->get_InstalledLocation(pkg, (void **)&sf);
                if (sf) {
                    ((IItemVtbl *)sf->v)->QI(sf, &IID_IStorageItem, (void **)&si);
                    if (si) {
                        HSTRING_t pth = NULL;
                        ((IItemVtbl *)si->v)->get_Path(si, &pth);
                        const WCHAR *raw = pth ? pWgb(pth, NULL) : L"";
                        CHECK(wcscmp(raw, dir) == 0, "InstalledLocation got %ls expected %ls", raw, dir);
                        if (pth) pWds(pth);
                        ((IItemVtbl *)si->v)->Release(si);
                    }
                    ((IItemVtbl *)sf->v)->Release(sf);
                }
                hr = ((IPkgVtbl *)pkg->v)->QI(pkg, &IID_IPkg3, (void **)&pkg3);
                CHECK(hr == S_OK && pkg3, "QI(IPackage3) hr=%#lx", (unsigned long)hr);
                if (pkg3) {
                    Obj_t *aop = NULL, *view = NULL, *entry = NULL, *lop = NULL, *linfo = NULL;
                    hr = ((IPkg3Vtbl *)pkg3->v)->GetAppListEntriesAsync(pkg3, (void **)&aop);
                    CHECK(hr == S_OK && aop, "GetAppListEntriesAsync hr=%#lx", (unsigned long)hr);
                    if (aop) {
                        hr = ((IAsyncOpVtbl *)aop->v)->GetResults(aop, (void **)&view);
                        CHECK(hr == S_OK && view, "GetAppListEntriesAsync.GetResults hr=%#lx", (unsigned long)hr);
                        if (view) {
                            UINT32 cnt = 0;
                            ((IVecViewVtbl *)view->v)->get_Size(view, &cnt);
                            CHECK(cnt == 1, "AppListEntries.Size=%u", cnt);
                            hr = ((IVecViewVtbl *)view->v)->GetAt(view, 0, (void **)&entry);
                            CHECK(hr == S_OK && entry, "AppListEntries.GetAt(0) hr=%#lx", (unsigned long)hr);
                            if (entry) {
                                hr = ((IAppEntryVtbl *)entry->v)->LaunchAsync(entry, (void **)&lop);
                                CHECK(hr == S_OK && lop, "LaunchAsync hr=%#lx", (unsigned long)hr);
                                if (lop) {
                                    if (((IAsyncOpVtbl *)lop->v)->QI(lop, &IID_IAsyncInfo, (void **)&linfo) == S_OK && linfo) {
                                        HRESULT ec = S_OK;
                                        ((IAsyncInfoVtbl *)linfo->v)->get_ErrorCode(linfo, &ec);
                                        CHECK(ec == E_ACCESSDENIED, "LaunchAsync ErrorCode=%#lx", (unsigned long)ec);
                                        ((IAsyncInfoVtbl *)linfo->v)->Release(linfo);
                                    }
                                    ((IAsyncOpVtbl *)lop->v)->Release(lop);
                                }
                                ((IAppEntryVtbl *)entry->v)->Release(entry);
                            }
                            ((IVecViewVtbl *)view->v)->Release(view);
                        }
                        ((IAsyncOpVtbl *)aop->v)->Release(aop);
                    }
                    ((IPkg3Vtbl *)pkg3->v)->Release(pkg3);
                }

                ((IPkgVtbl *)pkg->v)->get_Id(pkg, (void **)&pid);
                if (pid) {
                    HSTRING_t fn = NULL;
                    ((IPkgIdVtbl *)pid->v)->get_FullName(pid, &fn);
                    CHECK(fn != NULL, "PackageId.FullName NULL");
                    if (fn) {
                        Obj_t *rop = NULL;
                        hr = ((IPMVtbl *)pm->v)->RemPkg(pm, fn, (void **)&rop);
                        CHECK(hr == S_OK && rop, "RemovePackageAsync hr=%#lx", (unsigned long)hr);
                        if (rop) ((IDeployOpVtbl *)rop->v)->Release(rop);
                        pWds(fn);

                        /* Verify FindPackagesByNamePublisher is empty after RemovePackageAsync */
                        Obj_t *pkgs2 = NULL, *iter2 = NULL;
                        hr = ((IPMVtbl *)pm->v)->FindByNP(pm, hn, hp, (void **)&pkgs2);
                        CHECK(hr == S_OK && pkgs2, "FindByNP after remove hr=%#lx", (unsigned long)hr);
                        if (pkgs2) {
                            ((IIterableVtbl *)pkgs2->v)->First(pkgs2, (void **)&iter2);
                            if (iter2) {
                                BYTE has = 1;
                                ((IIteratorVtbl *)iter2->v)->get_HasCurrent(iter2, &has);
                                CHECK(has == 0, "expected empty package list after RemovePackageAsync, HasCurrent=%u", has);
                                ((IIteratorVtbl *)iter2->v)->Release(iter2);
                            }
                            ((IIterableVtbl *)pkgs2->v)->Release(pkgs2);
                        }
                    }
                    ((IPkgIdVtbl *)pid->v)->Release(pid);
                }
                ((IPkgVtbl *)pkg->v)->Release(pkg);
            }
            pWds(hn); pWds(hp);
        }
        if (pm) ((IPMVtbl *)pm->v)->Release(pm);
        if (pminst) IUnknown_Release(pminst);
        if (uri) ((IUriFactVtbl *)uri->v)->Release(uri);
        if (uf) ((IUriFactVtbl *)uf->v)->Release(uf);
        DeleteFileW(mpath);
        RemoveDirectoryW(dir);
    }
}

/* 8. ndis.sys: NetworkCards key + \Device\{GUID} IOCTL_NDIS_QUERY_GLOBAL_STATS */
static void test_ndis_tail(void)
{
    HKEY nics = NULL;
    LSTATUS ls = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                               L"Software\\Microsoft\\Windows NT\\CurrentVersion\\NetworkCards",
                               0, KEY_READ, &nics);
    CHECK(ls == ERROR_SUCCESS && nics, "NetworkCards key missing ls=%ld", (long)ls);
    if (ls != ERROR_SUCCESS) return;

    WCHAR card[32] = {0};
    DWORD csz = 32;
    ls = RegEnumKeyExW(nics, 0, card, &csz, NULL, NULL, NULL, NULL);
    CHECK(ls == ERROR_SUCCESS, "NetworkCards has no subkeys ls=%ld", (long)ls);
    if (ls == ERROR_SUCCESS) {
        HKEY sub = NULL;
        ls = RegOpenKeyExW(nics, card, 0, KEY_READ, &sub);
        CHECK(ls == ERROR_SUCCESS && sub, "open NetworkCards subkey failed");
        if (ls == ERROR_SUCCESS) {
            WCHAR svc[64] = {0};
            DWORD ssz = sizeof(svc), type = 0;
            ls = RegQueryValueExW(sub, L"ServiceName", NULL, &type, (BYTE *)svc, &ssz);
            CHECK(ls == ERROR_SUCCESS && type == REG_SZ && svc[0] == L'{', "ServiceName invalid");

            HMODULE nt = GetModuleHandleA("ntdll.dll");
            pNtOpenFile_t pOpen = (pNtOpenFile_t)GetProcAddress(nt, "NtOpenFile");
            pNtDeviceIoControlFile_t pIoctl = (pNtDeviceIoControlFile_t)GetProcAddress(nt, "NtDeviceIoControlFile");
            WCHAR devp[80];
            swprintf(devp, 80, L"\\Device\\%ls", svc);
            USTR us = { (USHORT)(wcslen(devp) * 2), (USHORT)((wcslen(devp) + 1) * 2), devp };
            OA oa = { sizeof(OA), NULL, &us, 0, NULL, NULL };
            IOSB iosb = {0};
            HANDLE hsec = NULL;
            LONG sec_st = pOpen(&hsec, 0x01000000u /* ACCESS_SYSTEM_SECURITY */, &oa, &iosb, FILE_SHARE_READ, 0);
            CHECK(sec_st == (LONG)0xC0000061 && hsec == NULL, "ACCESS_SYSTEM_SECURITY without privilege st=%#lx", (unsigned long)sec_st);
            if (hsec) CloseHandle(hsec);

            HANDLE h = NULL;
            LONG st = pOpen(&h, GENERIC_READ, &oa, &iosb, FILE_SHARE_READ, 0);
            CHECK(st == 0 && h != NULL, "NtOpenFile(%ls) st=%#lx", devp, (unsigned long)st);
            if (st == 0 && h) {
                DWORD bad_oid = 0xdeadbeef, media = 0x55555555;
                iosb.Status = (LONG)0xdeadbeef;
                iosb.Information = (ULONG_PTR)0xdeadbeef;
                st = pIoctl(h, NULL, NULL, NULL, &iosb, 0x00170002u, &bad_oid, sizeof(bad_oid), &media, sizeof(media));
                CHECK(st == (LONG)0xC000000D && (DWORD)iosb.Status == 0xdeadbeef && (DWORD)iosb.Information == 0xdeadbeef,
                      "unknown OID st=%#lx iosb.Status=%#lx", (unsigned long)st, (unsigned long)iosb.Status);

                DWORD oid = 0x00010103u /* OID_GEN_MEDIA_SUPPORTED */, sz = 0;
                BOOL ok = DeviceIoControl(h, 0x00170002u, &oid, sizeof(oid), &media, sizeof(media), &sz, NULL);
                CHECK(ok && sz == sizeof(DWORD), "OID_GEN_MEDIA_SUPPORTED ok=%d sz=%lu", ok, (unsigned long)sz);

                /* Invalid guest in/out buffers must fail with ERROR_NOACCESS without crashing */
                SetLastError(0);
                ok = DeviceIoControl(h, 0x00170002u, (void *)(uintptr_t)0x1, sizeof(oid), &media, sizeof(media), &sz, NULL);
                CHECK(!ok && GetLastError() == ERROR_NOACCESS, "bad in buf ok=%d err=%lu", ok, (unsigned long)GetLastError());
                SetLastError(0);
                ok = DeviceIoControl(h, 0x00170002u, &oid, sizeof(oid), (void *)(uintptr_t)0x1, sizeof(media), &sz, NULL);
                CHECK(!ok && GetLastError() == ERROR_NOACCESS, "bad out buf ok=%d err=%lu", ok, (unsigned long)GetLastError());

                BYTE mac[32] = {0};
                oid = 0x01010101u /* OID_802_3_PERMANENT_ADDRESS */;
                ok = DeviceIoControl(h, 0x00170002u, &oid, sizeof(oid), mac, sizeof(mac), &sz, NULL);
                CHECK(ok && sz <= 8, "OID_802_3_PERMANENT_ADDRESS ok=%d sz=%lu", ok, (unsigned long)sz);
                CloseHandle(h);
            }
            RegCloseKey(sub);
        }
    }
    RegCloseKey(nics);
}

/* 9. cmd.exe: rd on regular file -> 267, cls redirected -> '\f' */
static void test_cmd_tail(void)
{
    WCHAR tmp[MAX_PATH], fpath[MAX_PATH], cl[MAX_PATH + 64];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(fpath, MAX_PATH, L"%ls\\tt1435_rdfile_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "create temp file for rd failed");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    swprintf(cl, MAX_PATH + 64, L"cmd.exe /c rd \"%ls\"", fpath);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    BOOL ok = CreateProcessW(NULL, cl, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess(cmd rd) failed");
    if (ok) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD code = 0;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 267, "cmd rd on file exit=%lu expected 267", (unsigned long)code);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    DeleteFileW(fpath);

    /* cls redirected to pipe outputs '\f' */
    SECURITY_ATTRIBUTES sa = { sizeof(sa), NULL, TRUE };
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, &sa, 0), "CreatePipe failed");
    if (pr && pw) {
        SetHandleInformation(pr, HANDLE_FLAG_INHERIT, 0);
        STARTUPINFOA sia = { sizeof(sia) };
        sia.dwFlags = STARTF_USESTDHANDLES;
        sia.hStdOutput = pw;
        sia.hStdError = pw;
        sia.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
        PROCESS_INFORMATION pia = {0};
        char cl2[] = "cmd.exe /c cls";
        ok = CreateProcessA(NULL, cl2, NULL, NULL, TRUE, 0, NULL, NULL, &sia, &pia);
        CloseHandle(pw);
        CHECK(ok, "CreateProcess(cmd cls) failed");
        if (ok) {
            WaitForSingleObject(pia.hProcess, 10000);
            char out[32] = {0};
            DWORD got = 0;
            ReadFile(pr, out, sizeof(out), &got, NULL);
            CHECK(got >= 1 && out[0] == '\f', "cmd /c cls redirected got %lu bytes first=%#x", (unsigned long)got, (unsigned char)out[0]);
            CloseHandle(pia.hThread);
            CloseHandle(pia.hProcess);
        }
        CloseHandle(pr);
    }
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    test_d3dkmt_obj_types();
    test_sysparams_tail();
    test_comctl32_tail();
    test_userenv_and_kbase();
    test_netcfgx_tail();
    test_schtasks_tail();
    test_winrt_storage_and_appmodel();
    test_ndis_tail();
    test_cmd_tail();
    CoUninitialize();
    if (fails) {
        printf("CONF_PHASE1_TAIL_1435 FAIL (%d)\n", fails);
        return 1;
    }
    printf("CONF_PHASE1_TAIL_1435 OK\n");
    return 0;
}
