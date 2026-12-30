/* Regression test for Bug Hunt 48 P1 i386/ABI/Win11 parity (H48-ABI-01..04):
 *   H48-ABI-01: win32u_ext NTSTATUS parity (PAGE_GUARD -> STATUS_GUARD_PAGE_VIOLATION,
 *               faulting ptrs -> STATUS_ACCESS_VIOLATION, fault-safe NtUserBuildHwndList writeback)
 *   H48-ABI-02: <2 GiB guest-heap pointers on non-LAA i386 for CryptFindOIDInfo / CryptFindLocalizedName,
 *               cfgmgr32 DevGetObjects / DevGetObjectProperties / DevCreateObjectQuery callbacks,
 *               and dbghelp SymSrv* TLS string returns
 *   H48-ABI-03: <2 GiB guest-mirrored static tables/strings in win32u, lpk, odbc32, proton_ntdll
 *               (plus fault-safe wine_get_host_version), cabinet, glu32, odbcbcp, wintrust
 *   H48-ABI-04: <2 GiB staged SendMessage LPARAMs/payloads across listview, statusbar, updown,
 *               toolbar, treeview, stdctrls, ui.h notify()
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <wincrypt.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(cond) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, #cond, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static int ptr_guest_ok(const void *p)
{
    if (!p) return 0;
#ifndef _WIN64
    if ((uintptr_t)p >= 0x80000000u) return 0;
#endif
    return 1;
}

#define ST_SUCCESS              ((LONG)0x00000000L)
#define ST_GUARD_PAGE_VIOLATION ((LONG)0x80000001L)
#define ST_ACCESS_VIOLATION     ((LONG)0xC0000005L)
#define ST_INVALID_PARAMETER    ((LONG)0xC000000DL)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} US_;

typedef struct {
    void *data;
    size_t size;
    size_t data_size;
    UINT seqno;
    BOOL data_only;
} SET_CLIP_PARAMS_;

static void arm_guard(void *page)
{
    DWORD old = 0;
    CHECK(VirtualProtect(page, 4096, PAGE_READWRITE | PAGE_GUARD, &old));
}

/* ---- H48-ABI-01: win32u NTSTATUS / PAGE_GUARD parity ---- */
static void test_h48_abi_01_win32u(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL);
    if (!w32) return;

    void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(gp && ro);
    if (!gp || !ro) return;

    /* 1. NtUserBuildHwndList */
    typedef LONG (WINAPI *BuildHwndList_t)(HANDLE, HWND, BOOLEAN, BOOLEAN, ULONG, ULONG, HWND *, ULONG *);
    BuildHwndList_t pBuildHwnd = (BuildHwndList_t)GetProcAddress(w32, "NtUserBuildHwndList");
    CHECK(pBuildHwnd != NULL);
    if (pBuildHwnd) {
        HWND list[4] = {};
        ULONG needed = 0;
        arm_guard(gp);
        CHECK(pBuildHwnd(NULL, NULL, FALSE, FALSE, 0, 4, list, (ULONG *)gp) == ST_GUARD_PAGE_VIOLATION);
        arm_guard(gp);
        CHECK(pBuildHwnd(NULL, NULL, FALSE, FALSE, 0, 4, (HWND *)gp, &needed) == ST_GUARD_PAGE_VIOLATION);
        CHECK(pBuildHwnd(NULL, NULL, FALSE, FALSE, 0, 4, list, (ULONG *)ro) == ST_ACCESS_VIOLATION);
        CHECK(pBuildHwnd(NULL, NULL, FALSE, FALSE, 0, 4, (HWND *)ro, &needed) == ST_ACCESS_VIOLATION);
        needed = 0;
        LONG st = pBuildHwnd(NULL, NULL, FALSE, FALSE, GetCurrentThreadId(), 4, list, &needed);
        CHECK((st == ST_SUCCESS || st == (LONG)0xC0000023L /* BUFFER_TOO_SMALL */) && needed >= 1);
    }

    /* 2. NtUserDisplayConfigGetDeviceInfo */
    typedef LONG (WINAPI *DispCfg_t)(void *);
    DispCfg_t pDispCfg = (DispCfg_t)GetProcAddress(w32, "NtUserDisplayConfigGetDeviceInfo");
    CHECK(pDispCfg != NULL);
    if (pDispCfg) {
        CHECK(pDispCfg(NULL) == ST_INVALID_PARAMETER);
        CHECK(pDispCfg(ro) == ST_ACCESS_VIOLATION);
        CHECK(pDispCfg((void *)(uintptr_t)0x1000) == ST_ACCESS_VIOLATION);
        memset(gp, 0, 64);
        ((UINT *)gp)[1] = 20;
        arm_guard(gp);
        CHECK(pDispCfg(gp) == ST_GUARD_PAGE_VIOLATION);
    }

    /* 3. NtUserEnumDisplayDevices */
    typedef LONG (WINAPI *EnumDisp_t)(US_ *, DWORD, void *, DWORD);
    EnumDisp_t pEnumDisp = (EnumDisp_t)GetProcAddress(w32, "NtUserEnumDisplayDevices");
    CHECK(pEnumDisp != NULL);
    if (pEnumDisp) {
        BYTE info_ok[840];
        memset(info_ok, 0, sizeof(info_ok));
        *(DWORD *)info_ok = sizeof(info_ok);

        arm_guard(gp);
        CHECK(pEnumDisp((US_ *)gp, 0, info_ok, 0) == ST_GUARD_PAGE_VIOLATION);

        memset(gp, 0, 840);
        *(DWORD *)gp = 840;
        arm_guard(gp);
        CHECK(pEnumDisp(NULL, 0, gp, 0) == ST_GUARD_PAGE_VIOLATION);

        CHECK(pEnumDisp(NULL, 0, (void *)(uintptr_t)0x1000, 0) == ST_ACCESS_VIOLATION);

        void *ro_disp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(ro_disp != NULL);
        if (ro_disp) {
            *(DWORD *)ro_disp = 840;
            DWORD old = 0;
            CHECK(VirtualProtect(ro_disp, 4096, PAGE_READONLY, &old));
            CHECK(pEnumDisp(NULL, 0, ro_disp, 0) == ST_ACCESS_VIOLATION);
            VirtualFree(ro_disp, 0, MEM_RELEASE);
        }
    }

    /* 4. NtUserInitializeClientPfnArrays */
    typedef LONG (WINAPI *InitPfn_t)(const uint64_t *, const uint64_t *, const uint64_t *, HINSTANCE);
    InitPfn_t pInitPfn = (InitPfn_t)GetProcAddress(w32, "NtUserInitializeClientPfnArrays");
    CHECK(pInitPfn != NULL);
    if (pInitPfn) {
        arm_guard(gp);
        CHECK(pInitPfn((const uint64_t *)gp, NULL, NULL, NULL) == ST_GUARD_PAGE_VIOLATION);
        arm_guard(gp);
        CHECK(pInitPfn(NULL, (const uint64_t *)gp, NULL, NULL) == ST_GUARD_PAGE_VIOLATION);
        arm_guard(gp);
        CHECK(pInitPfn(NULL, NULL, (const uint64_t *)gp, NULL) == ST_GUARD_PAGE_VIOLATION);
        CHECK(pInitPfn((const uint64_t *)(uintptr_t)0x1000, NULL, NULL, NULL) == ST_ACCESS_VIOLATION);
    }

    /* 5. NtUserSetClipboardData */
    typedef LONG (WINAPI *SetClip_t)(UINT, HANDLE, SET_CLIP_PARAMS_ *);
    SetClip_t pSetClip = (SetClip_t)GetProcAddress(w32, "NtUserSetClipboardData");
    CHECK(pSetClip != NULL);
    if (pSetClip) {
        arm_guard(gp);
        CHECK(pSetClip(CF_TEXT, NULL, (SET_CLIP_PARAMS_ *)gp) == ST_GUARD_PAGE_VIOLATION);
        CHECK(pSetClip(CF_TEXT, NULL, (SET_CLIP_PARAMS_ *)ro) == ST_ACCESS_VIOLATION);
        SET_CLIP_PARAMS_ par = {};
        par.data = gp;
        par.size = 16;
        arm_guard(gp);
        CHECK(pSetClip(CF_TEXT, NULL, &par) == ST_GUARD_PAGE_VIOLATION);
    }

    VirtualFree(gp, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ---- H48-ABI-02: CryptFindOIDInfo, cfgmgr32 Dev*, dbghelp SymSrv* ---- */
typedef struct { GUID fmtid; ULONG pid; } DEVPROPKEY_T;
typedef struct { DEVPROPKEY_T Key; DWORD Store; const WCHAR *LocaleName; } DEVPROPCOMPKEY_T;
typedef struct { DEVPROPCOMPKEY_T CompKey; ULONG Type; ULONG BufferSize; void *Buffer; } DEVPROPERTY_T;
typedef struct { DWORD ObjectType; const WCHAR *pszObjectId; ULONG cPropertyCount; const DEVPROPERTY_T *pProperties; } DEV_OBJECT_T;
typedef struct {
    DWORD Action;
    union {
        DWORD State;
        DEV_OBJECT_T DeviceObject;
    } Data;
} DEV_QUERY_RESULT_ACTION_DATA_T;

typedef struct {
    HANDLE done_ev;
    int saw_add;
    int saw_complete;
    int bad_ptr;
} dq_test_ctx;

static void WINAPI dq_cb(HANDLE hq, void *ctx, const DEV_QUERY_RESULT_ACTION_DATA_T *act)
{
    (void)hq;
    dq_test_ctx *c = (dq_test_ctx *)ctx;
    if (!ptr_guest_ok(act)) c->bad_ptr++;
    if (act->Action == 1 /* DevQueryResultAdd */) {
        c->saw_add++;
        if (!ptr_guest_ok(act->Data.DeviceObject.pszObjectId)) c->bad_ptr++;
        if (act->Data.DeviceObject.cPropertyCount && !ptr_guest_ok(act->Data.DeviceObject.pProperties))
            c->bad_ptr++;
        for (ULONG i = 0; i < act->Data.DeviceObject.cPropertyCount; i++) {
            const DEVPROPERTY_T *pr = &act->Data.DeviceObject.pProperties[i];
            if (pr->CompKey.LocaleName && !ptr_guest_ok(pr->CompKey.LocaleName)) c->bad_ptr++;
            if (pr->BufferSize && !ptr_guest_ok(pr->Buffer)) c->bad_ptr++;
        }
    } else if (act->Action == 0 /* StateChange */ && act->Data.State == 1 /* EnumCompleted */) {
        c->saw_complete++;
        SetEvent(c->done_ev);
    }
}

static void test_h48_abi_02_heap_tls(void)
{
    /* 1. CryptFindOIDInfo & CryptFindLocalizedName */
    typedef struct {
        DWORD cbSize;
        LPCSTR pszOID;
        LPCWSTR pwszName;
        DWORD dwGroupId;
        DWORD Algid;
        CRYPT_DATA_BLOB ExtraInfo;
        LPCWSTR pwszCNGAlgid;
        LPCWSTR pwszCNGExtraAlgid;
    } OID_INFO_EXT_;
    const OID_INFO_EXT_ *oi = (const OID_INFO_EXT_ *)CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)"1.2.840.113549.1.1.11", 0);
    CHECK(oi != NULL && ptr_guest_ok(oi));
    if (oi) {
        CHECK(ptr_guest_ok(oi->pszOID) && strcmp(oi->pszOID, "1.2.840.113549.1.1.11") == 0);
        CHECK(ptr_guest_ok(oi->pwszName));
        if (oi->ExtraInfo.cbData) CHECK(ptr_guest_ok(oi->ExtraInfo.pbData));
        if (oi->cbSize >= sizeof(OID_INFO_EXT_)) {
            if (oi->pwszCNGAlgid) CHECK(ptr_guest_ok(oi->pwszCNGAlgid));
            if (oi->pwszCNGExtraAlgid) CHECK(ptr_guest_ok(oi->pwszCNGExtraAlgid));
        }
    }
    HMODULE cr = LoadLibraryA("crypt32.dll");
    CHECK(cr != NULL);
    if (cr) {
        typedef const WCHAR *(WINAPI *FindLoc_t)(const WCHAR *);
        FindLoc_t pLoc = (FindLoc_t)GetProcAddress(cr, "CryptFindLocalizedName");
        CHECK(pLoc != NULL);
        if (pLoc) {
            const WCHAR *loc = pLoc(L"ROOT");
            CHECK(loc != NULL && ptr_guest_ok(loc) && wcslen(loc) > 0);
        }
    }

    /* 2. cfgmgr32 DevGetObjects / DevGetObjectProperties / DevCreateObjectQuery */
    HMODULE cfg = LoadLibraryA("cfgmgr32.dll");
    CHECK(cfg != NULL);
    if (cfg) {
        typedef HRESULT (WINAPI *DevGetObjects_t)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, ULONG *, const DEV_OBJECT_T **);
        typedef void (WINAPI *DevFreeObjects_t)(ULONG, const DEV_OBJECT_T *);
        typedef HRESULT (WINAPI *DevGetProps_t)(DWORD, const WCHAR *, ULONG, ULONG, const void *, ULONG *, const DEVPROPERTY_T **);
        typedef void (WINAPI *DevFreeProps_t)(ULONG, const DEVPROPERTY_T *);
        typedef HRESULT (WINAPI *DevCreateQ_t)(DWORD, ULONG, ULONG, const void *, ULONG, const void *, void *, void *, HANDLE *);
        typedef void (WINAPI *DevCloseQ_t)(HANDLE);
        DevGetObjects_t pGet = (DevGetObjects_t)GetProcAddress(cfg, "DevGetObjects");
        DevFreeObjects_t pFree = (DevFreeObjects_t)GetProcAddress(cfg, "DevFreeObjects");
        DevGetProps_t pGetP = (DevGetProps_t)GetProcAddress(cfg, "DevGetObjectProperties");
        DevFreeProps_t pFreeP = (DevFreeProps_t)GetProcAddress(cfg, "DevFreeObjectProperties");
        DevCreateQ_t pCQ = (DevCreateQ_t)GetProcAddress(cfg, "DevCreateObjectQuery");
        DevCloseQ_t pCloseQ = (DevCloseQ_t)GetProcAddress(cfg, "DevCloseObjectQuery");
        CHECK(pGet && pFree && pGetP && pFreeP && pCQ && pCloseQ);
        if (pGet && pFree && pGetP && pFreeP && pCQ && pCloseQ) {
            ULONG cnt = 0;
            const DEV_OBJECT_T *objs = NULL;
            /* DevObjectTypeDevice = 3, DevQueryFlagAllProperties = 4 */
            HRESULT hr = pGet(3, 4, 0, NULL, 0, NULL, &cnt, &objs);
            CHECK(hr == S_OK);
            if (hr == S_OK && cnt > 0) {
                CHECK(ptr_guest_ok(objs));
                CHECK(ptr_guest_ok(objs[0].pszObjectId));
                if (objs[0].cPropertyCount) {
                    CHECK(ptr_guest_ok(objs[0].pProperties));
                    for (ULONG i = 0; i < objs[0].cPropertyCount; i++) {
                        if (objs[0].pProperties[i].BufferSize)
                            CHECK(ptr_guest_ok(objs[0].pProperties[i].Buffer));
                    }
                }
                ULONG pcnt = 0;
                const DEVPROPERTY_T *props = NULL;
                HRESULT hr2 = pGetP(3, objs[0].pszObjectId, 4, 0, NULL, &pcnt, &props);
                CHECK(hr2 == S_OK);
                if (hr2 == S_OK && pcnt > 0) {
                    CHECK(ptr_guest_ok(props));
                    for (ULONG i = 0; i < pcnt; i++) {
                        if (props[i].BufferSize) CHECK(ptr_guest_ok(props[i].Buffer));
                    }
                    pFreeP(pcnt, props);
                }
                pFree(cnt, objs);
            }
            dq_test_ctx dctx = {};
            dctx.done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
            HANDLE hq = NULL;
            hr = pCQ(3, 4, 0, NULL, 0, NULL, (void *)dq_cb, &dctx, &hq);
            CHECK(hr == S_OK && hq != NULL);
            if (hr == S_OK && hq) {
                CHECK(WaitForSingleObject(dctx.done_ev, 5000) == WAIT_OBJECT_0);
                pCloseQ(hq);
                CHECK(dctx.saw_complete >= 1 && dctx.bad_ptr == 0);
            }
            CloseHandle(dctx.done_ev);
        }
    }

    /* 3. dbghelp SymSrvStoreFile / SymSrvStoreFileW */
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    CHECK(dbg != NULL);
    if (dbg) {
        typedef const char *(WINAPI *StoreA_t)(HANDLE, const char *, const char *, DWORD);
        typedef const WCHAR *(WINAPI *StoreW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD);
        StoreA_t pStoreA = (StoreA_t)GetProcAddress(dbg, "SymSrvStoreFile");
        StoreW_t pStoreW = (StoreW_t)GetProcAddress(dbg, "SymSrvStoreFileW");
        CHECK(pStoreA && pStoreW);
        if (pStoreA && pStoreW) {
            char exeA[MAX_PATH] = {};
            WCHAR exeW[MAX_PATH] = {};
            char tmpA[MAX_PATH] = {};
            WCHAR tmpW[MAX_PATH] = {};
            GetModuleFileNameA(NULL, exeA, MAX_PATH);
            GetModuleFileNameW(NULL, exeW, MAX_PATH);
            GetTempPathA(MAX_PATH, tmpA);
            GetTempPathW(MAX_PATH, tmpW);
            /* SYMSTOREOPT_RETURNINDEX = 0x04 returns the index string without copying */
            const char *idxA = pStoreA(GetCurrentProcess(), tmpA, exeA, 0x04);
            CHECK(idxA != NULL && ptr_guest_ok(idxA) && strlen(idxA) > 0);
            const WCHAR *idxW = pStoreW(GetCurrentProcess(), tmpW, exeW, 0x04);
            CHECK(idxW != NULL && ptr_guest_ok(idxW) && wcslen(idxW) > 0);
        }
    }
}

/* ---- H48-ABI-03: static tables & constant strings < 2 GiB + fault-safe host_version ---- */
static void test_h48_abi_03_static_ptrs(void)
{
    /* win32u */
    HMODULE w32 = LoadLibraryA("win32u.dll");
    if (w32) {
        typedef void *(WINAPI *GetPtr_t)(void);
        GetPtr_t pW = (GetPtr_t)GetProcAddress(w32, "ABI_Get_apfnClientWorkerNtDll");
        GetPtr_t pT = (GetPtr_t)GetProcAddress(w32, "ABI_Get_tooltipStrings");
        CHECK(pW && ptr_guest_ok(pW()));
        CHECK(pT && ptr_guest_ok(pT()));
    }
    /* lpk */
    HMODULE lpk = LoadLibraryA("lpk.dll");
    if (lpk) {
        typedef void *(WINAPI *LpkGet_t)(void);
        LpkGet_t pL = (LpkGet_t)GetProcAddress(lpk, "LpkGetEditControl");
        CHECK(pL && ptr_guest_ok(pL()));
        CHECK(GetProcAddress(lpk, "LpkEditControl") != NULL);
    }
    /* odbc32 */
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    if (odbc) {
        typedef void *(WINAPI *OdbcGet_t)(void);
        OdbcGet_t pO = (OdbcGet_t)GetProcAddress(odbc, "GetODBCSharedData");
        CHECK(pO && ptr_guest_ok(pO()));
    }
    /* proton_ntdll */
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL);
    if (ntdll) {
        typedef const char *(CDECL *WineStr_t)(void);
        typedef void (CDECL *WineHost_t)(const char **, const char **);
        WineStr_t pVer = (WineStr_t)GetProcAddress(ntdll, "wine_get_version");
        WineStr_t pBld = (WineStr_t)GetProcAddress(ntdll, "wine_get_build_id");
        WineHost_t pHost = (WineHost_t)GetProcAddress(ntdll, "wine_get_host_version");
        CHECK(pVer && pBld && pHost);
        if (pVer && pBld && pHost) {
            const char *v = pVer(), *b = pBld();
            CHECK(ptr_guest_ok(v) && strcmp(v, "10.0") == 0);
            CHECK(ptr_guest_ok(b) && strcmp(b, "wine-10.0") == 0);
            const char *sys = NULL, *rel = NULL;
            pHost(&sys, &rel);
            CHECK(ptr_guest_ok(sys) && strcmp(sys, "Linux") == 0);
            CHECK(ptr_guest_ok(rel) && strlen(rel) > 0);
            /* RO pointer must not crash */
            void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
            if (ro) {
                pHost((const char **)ro, (const char **)ro);
                VirtualFree(ro, 0, MEM_RELEASE);
            }
        }
    }
    /* cabinet */
    HMODULE cab = LoadLibraryA("cabinet.dll");
    if (cab) {
        typedef const char *(WINAPI *GetVer_t)(void);
        GetVer_t pV = (GetVer_t)GetProcAddress(cab, "GetDllVersion");
        CHECK(pV != NULL);
        if (pV) {
            const char *s = pV();
            CHECK(ptr_guest_ok(s) && strcmp(s, "5.0.2147.1") == 0);
        }
    }
    /* glu32 */
    HMODULE glu = LoadLibraryA("glu32.dll");
    if (glu) {
        typedef const unsigned char *(WINAPI *GluErr_t)(unsigned int);
        typedef const WCHAR *(WINAPI *GluErrW_t)(unsigned int);
        typedef const unsigned char *(WINAPI *GluStr_t)(unsigned int);
        GluErr_t pE = (GluErr_t)GetProcAddress(glu, "gluErrorString");
        GluErrW_t pEW = (GluErrW_t)GetProcAddress(glu, "gluErrorUnicodeStringEXT");
        GluStr_t pS = (GluStr_t)GetProcAddress(glu, "gluGetString");
        CHECK(pE && pEW && pS);
        if (pE && pEW && pS) {
            const unsigned char *e = pE(0);
            const WCHAR *ew = pEW(0);
            const unsigned char *sv = pS(100800);
            const unsigned char *se = pS(100801);
            CHECK(ptr_guest_ok(e) && strcmp((const char *)e, "no error") == 0);
            CHECK(ptr_guest_ok(ew) && wcscmp(ew, L"no error") == 0);
            CHECK(ptr_guest_ok(sv) && strstr((const char *)sv, "1.2.2.0") != NULL);
            CHECK(ptr_guest_ok(se) && se[0] == 0);
        }
    }
    /* odbcbcp */
    HMODULE bcp = LoadLibraryA("odbcbcp.dll");
    if (bcp) {
        typedef const char *(WINAPI *DbA_t)(int);
        typedef const WCHAR *(WINAPI *DbW_t)(int);
        DbA_t pA = (DbA_t)GetProcAddress(bcp, "dbprtypeA");
        DbW_t pW = (DbW_t)GetProcAddress(bcp, "dbprtypeW");
        CHECK(pA && pW);
        if (pA && pW) {
            const char *a1 = pA(56), *a2 = pA(9999);
            const WCHAR *w1 = pW(56), *w2 = pW(9999);
            CHECK(ptr_guest_ok(a1) && strcmp(a1, "int") == 0);
            CHECK(ptr_guest_ok(a2) && a2[0] == 0);
            CHECK(ptr_guest_ok(w1) && wcscmp(w1, L"int") == 0);
            CHECK(ptr_guest_ok(w2) && w2[0] == 0);
        }
    }
    /* wintrust */
    HMODULE wt = LoadLibraryA("wintrust.dll");
    if (wt) {
        typedef const WCHAR *(WINAPI *WtFn_t)(void *);
        WtFn_t pFn = (WtFn_t)GetProcAddress(wt, "WTHelperGetFileName");
        CHECK(pFn != NULL);
        if (pFn) {
            BYTE zero_data[128];
            memset(zero_data, 0, sizeof(zero_data));
            const WCHAR *fn = pFn(zero_data);
            CHECK(ptr_guest_ok(fn) && fn[0] == 0);
        }
    }
}

/* ---- H48-ABI-04: UI SendMessage LPARAMs < 2 GiB ---- */
static int g_ui_notif_seen = 0;
static int g_ui_bad_ptrs = 0;
static int g_hdr_msgs_seen = 0;
static int g_hdr_layout_seen = 0;
static int g_hdr_item_notifs_seen = 0;
static int g_buddy_gettext_seen = 0;
static WNDPROC g_orig_hdr_proc = NULL;
static WNDPROC g_orig_buddy_proc = NULL;

static LRESULT CALLBACK buddy_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_GETTEXT || m == WM_SETTEXT) {
        if (m == WM_GETTEXT) g_buddy_gettext_seen++;
        if (lp && !ptr_guest_ok((const void *)lp)) g_ui_bad_ptrs++;
    }
    return CallWindowProcW(g_orig_buddy_proc, h, m, wp, lp);
}

static LRESULT CALLBACK hdr_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == HDM_INSERTITEMW || m == HDM_SETITEMW) {
        g_hdr_msgs_seen++;
        HDITEMW *hi = (HDITEMW *)lp;
        if (!ptr_guest_ok(hi)) g_ui_bad_ptrs++;
        else if ((hi->mask & HDI_TEXT) && hi->pszText && !ptr_guest_ok(hi->pszText)) g_ui_bad_ptrs++;
    } else if (m == HDM_GETORDERARRAY || m == HDM_GETITEMRECT) {
        g_hdr_msgs_seen++;
        if (lp && !ptr_guest_ok((const void *)lp)) g_ui_bad_ptrs++;
    } else if (m == HDM_LAYOUT) {
        g_hdr_layout_seen++;
        HDLAYOUT *hl = (HDLAYOUT *)lp;
        if (!ptr_guest_ok(hl)) g_ui_bad_ptrs++;
        else {
            if (!ptr_guest_ok(hl->prc) || !ptr_guest_ok(hl->pwpos)) g_ui_bad_ptrs++;
        }
    }
    return CallWindowProcW(g_orig_hdr_proc, h, m, wp, lp);
}

static LRESULT CALLBACK ui_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY || m == WM_DRAWITEM || m == WM_MEASUREITEM) {
        g_ui_notif_seen++;
        if (!ptr_guest_ok((const void *)lp)) g_ui_bad_ptrs++;
        if (m == WM_NOTIFY && ptr_guest_ok((const void *)lp)) {
            NMHDR *nh = (NMHDR *)lp;
            if (nh->code == (UINT)HDN_ITEMCHANGINGW || nh->code == (UINT)HDN_ITEMCHANGEDW ||
                nh->code == (UINT)HDN_ITEMCHANGINGA || nh->code == (UINT)HDN_ITEMCHANGEDA) {
                g_hdr_item_notifs_seen++;
                NMHEADERW *nmh = (NMHEADERW *)lp;
                if (nmh->pitem) {
                    if (!ptr_guest_ok(nmh->pitem)) g_ui_bad_ptrs++;
                    else if ((nmh->pitem->mask & HDI_TEXT) && nmh->pitem->pszText && !ptr_guest_ok(nmh->pitem->pszText))
                        g_ui_bad_ptrs++;
                }
            }
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_h48_abi_04_ui_lparams(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_UPDOWN_CLASS | ICC_TREEVIEW_CLASSES | ICC_LINK_CLASS };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = {};
    wc.lpfnWndProc = ui_parent_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H48Abi04Parent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"H48Abi04Parent", L"P", WS_OVERLAPPEDWINDOW,
                               0, 0, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL);
    if (!par) return;

    /* ListView + subclassed Header */
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_OWNERDRAWFIXED,
                              0, 0, 280, 120, par, (HMENU)101, wc.hInstance, NULL);
    CHECK(lv != NULL);
    if (lv) {
        HWND hdr = (HWND)SendMessageW(lv, LVM_GETHEADER, 0, 0);
        if (hdr) g_orig_hdr_proc = (WNDPROC)SetWindowLongPtrW(hdr, GWLP_WNDPROC, (LONG_PTR)hdr_sub_proc);
        LVCOLUMNW col = {};
        col.mask = LVCF_TEXT | LVCF_WIDTH;
        col.cx = 80;
        col.pszText = (LPWSTR)L"Col0";
        CHECK(SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col) == 0);
        col.pszText = (LPWSTR)L"Col0Renamed";
        CHECK(SendMessageW(lv, LVM_SETCOLUMNW, 0, (LPARAM)&col) != 0);
        col.mask = LVCF_ORDER;
        CHECK(SendMessageW(lv, LVM_GETCOLUMNW, 0, (LPARAM)&col) != 0);
        LVITEMW it = {};
        it.mask = LVIF_TEXT;
        it.iItem = 0;
        it.pszText = (LPWSTR)L"Row0";
        CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0);
        RECT ir = { LVIR_BOUNDS, 0, 0, 0 };
        SendMessageW(lv, LVM_GETITEMRECT, 0, (LPARAM)&ir);
        /* Trigger HDM_LAYOUT via LV resize */
        SetWindowPos(lv, NULL, 0, 0, 300, 140, SWP_NOMOVE | SWP_NOZORDER);
        /* Direct cross-charset HDM_SETITEMA on Unicode standalone header -> HDN_ITEMCHANGINGW/CHANGEDW with converted pszText */
        HWND shdr = CreateWindowExW(0, WC_HEADERW, L"", WS_CHILD | WS_VISIBLE | HDS_BUTTONS,
                                    0, 0, 200, 24, par, (HMENU)105, wc.hInstance, NULL);
        if (shdr) {
            SendMessageW(shdr, CCM_SETUNICODEFORMAT, TRUE, 0);
            HDITEMW hi = {};
            hi.mask = HDI_TEXT | HDI_WIDTH;
            hi.cxy = 60;
            hi.pszText = (LPWSTR)L"H0";
            SendMessageW(shdr, HDM_INSERTITEMW, 0, (LPARAM)&hi);
            HDITEMA hia = {};
            hia.mask = HDI_TEXT | HDI_WIDTH;
            hia.cxy = 70;
            hia.pszText = (LPSTR)"H0Ansi";
            SendMessageW(shdr, HDM_SETITEMA, 0, (LPARAM)&hia);
        }
    }

    /* StatusBar */
    HWND sb = CreateWindowExW(0, STATUSCLASSNAMEW, L"Ready", WS_CHILD | WS_VISIBLE | SBARS_TOOLTIPS,
                              0, 0, 0, 0, par, (HMENU)102, wc.hInstance, NULL);
    CHECK(sb != NULL);
    if (sb) {
        SendMessageW(sb, SB_SIMPLE, TRUE, 0);
        SendMessageW(sb, SB_SIMPLE, FALSE, 0);
        SendMessageW(sb, SB_SETTIPTEXTW, 0, (LPARAM)L"TipText");
        WCHAR tipbuf[64] = {};
        SendMessageW(sb, SB_GETTIPTEXTW, MAKEWPARAM(0, 64), (LPARAM)tipbuf);
    }

    /* UpDown with subclassed Edit buddy -> buddy_text WM_GETTEXT & set_buddy_int WM_SETTEXT */
    HWND buddy = CreateWindowExW(0, L"Edit", L"10", WS_CHILD | WS_VISIBLE,
                                 0, 140, 60, 20, par, (HMENU)106, wc.hInstance, NULL);
    if (buddy) g_orig_buddy_proc = (WNDPROC)SetWindowLongPtrW(buddy, GWLP_WNDPROC, (LONG_PTR)buddy_sub_proc);
    HWND ud = CreateWindowExW(0, UPDOWN_CLASSW, L"", WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT,
                              60, 140, 20, 40, par, (HMENU)103, wc.hInstance, NULL);
    CHECK(ud != NULL);
    if (ud) {
        if (buddy) SendMessageW(ud, UDM_SETBUDDY, (WPARAM)buddy, 0);
        SendMessageW(ud, UDM_SETRANGE32, 0, 100);
        SendMessageW(ud, UDM_SETPOS32, 0, 10);
        SendMessageW(ud, UDM_GETPOS32, 0, 0);
        SendMessageW(ud, WM_LBUTTONDOWN, 0, MAKELPARAM(5, 5));
        SendMessageW(ud, WM_LBUTTONUP, 0, MAKELPARAM(5, 5));
    }

    /* TreeView */
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE,
                              0, 0, 100, 100, par, (HMENU)104, wc.hInstance, NULL);
    CHECK(tv != NULL);
    if (tv) {
        TVINSERTSTRUCTW tvis = {};
        tvis.hParent = TVI_ROOT;
        tvis.hInsertAfter = TVI_LAST;
        tvis.item.mask = TVIF_TEXT;
        tvis.item.pszText = (LPWSTR)L"Root";
        HTREEITEM hti = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&tvis);
        CHECK(hti != NULL);
        if (hti) SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hti);
    }

    CHECK(g_ui_notif_seen > 0);
    CHECK(g_hdr_msgs_seen > 0);
    CHECK(g_hdr_layout_seen > 0);
    CHECK(g_hdr_item_notifs_seen > 0);
    CHECK(g_buddy_gettext_seen > 0);
    CHECK(g_ui_bad_ptrs == 0);
    DestroyWindow(par);
}

int main(void)
{
    test_h48_abi_01_win32u();
    test_h48_abi_02_heap_tls();
    test_h48_abi_03_static_ptrs();
    test_h48_abi_04_ui_lparams();
    if (g_fails) {
        printf("TEST_H48_P1_ABI01_04_I386_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H48_P1_ABI01_04_I386_1440 OK\n");
    return 0;
}
