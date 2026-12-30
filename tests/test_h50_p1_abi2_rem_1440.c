/*
 * Dual-arch regression test for Bug Hunt 50 (H50-ABI-02, H50-AV-08, H50-UNI-07,
 * H50-AV-10, H50-DLK-07, H50-PRF-10):
 *   1. H50-ABI-02 (9 remaining i386 <2 GiB pointer-leak modules):
 *      - windows.storage: all 28 Global_WindowsStorage_* accessors
 *      - apphelp: SdbTagToString (known + invalid tags)
 *      - utildll: GetUnknownString, StrConnectState, StrAsyncConnectState,
 *        StrProcessState, StrSdClass, StrSystemWaitReason
 *      - snmpapi: SnmpUtilIdsToA, SnmpUtilOidToA, SnmpSvcGetEnterpriseOID (struct + ids)
 *      - setupapi: StringTableStringFromId (valid + invalid-ID empty string)
 *      - kernelbase: KernelBaseGetGlobalData
 *      - localspl / localui: InitializePrintMonitor / InitializePrintMonitorUI
 *      - wdscore: WdsGetPointer(default)
 *      - mmcndmgr: GetAllocCounters (sync with CreateExecutivePlatform)
 *   2. H50-UNI-07 (p2_web_script_classes + setupapi):
 *      - WshNetwork get_UserProfile (>512 chars) and get_UserDomain (>256 chars)
 *      - setupapi DuplicateString / MultiByteToUnicode round-trip
 *   3. H50-AV-10 (d3drm + dplay):
 *      - Direct3DRM GetSearchPath / Load bad-pointer safety
 *      - DirectPlayLobby RunApplication / CreateCompoundAddress valid + bad-pointer safety
 *   4. H50-DLK-07 (com_runtime):
 *      - CoFreeUnusedLibrariesEx clean execution
 *   5. H50-PRF-10 (richedit):
 *      - Multi-edit replace_range (grow / equal / shrink) + undo/redo with embedded OLE objects
 *        verifying exact character positions via IRichEditOle::GetObject (indexed + REO_IOB_USE_CP).
 */
#define CINTERFACE
#define COBJMACROS
#define INITGUID
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <windows.h>
#include <initguid.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass = 0;
static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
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

/* ---- 1. H50-ABI-02: windows.storage (28 Global_WindowsStorage_* accessors) ---- */
static void test_windows_storage(void)
{
    HMODULE m = LoadLibraryA("windows.storage.dll");
    CHECK(m != NULL, "LoadLibraryA(windows.storage.dll) failed (%lu)", GetLastError());
    if (!m) return;

    static const char *const kNames[] = {
        "Global_WindowsStorage_MaxIcons",
        "Global_WindowsStorage_Untyped_FileClassSRWLock",
        "Global_WindowsStorage_Untyped_MountPoint",
        "Global_WindowsStorage_Untyped_pFileClassCacheTable",
        "Global_WindowsStorage_Untyped_pFileHanderMap",
        "Global_WindowsStorage_Untyped_rgshil",
        "Global_WindowsStorage_afNotRedirected",
        "Global_WindowsStorage_ccIcon",
        "Global_WindowsStorage_csIconCache",
        "Global_WindowsStorage_csSCN",
        "Global_WindowsStorage_dwThreadBindCtx",
        "Global_WindowsStorage_dwThreadInitializing",
        "Global_WindowsStorage_esServerMode",
        "Global_WindowsStorage_fEndInitialized",
        "Global_WindowsStorage_fIconCacheHasBeenSuccessfullyCreated",
        "Global_WindowsStorage_fIconCacheIsValid",
        "Global_WindowsStorage_fNeedsInitBroadcast",
        "Global_WindowsStorage_hwndSCN",
        "Global_WindowsStorage_iLastSysIcon",
        "Global_WindowsStorage_iLastSystemColorDepth",
        "Global_WindowsStorage_iUseLinkPrefix",
        "Global_WindowsStorage_lProcessClassCount",
        "Global_WindowsStorage_lrFlags",
        "Global_WindowsStorage_nImageManagerVersion",
        "Global_WindowsStorage_tlsChangeClientProxy",
        "Global_WindowsStorage_tlsIconCache",
        "Global_WindowsStorage_tlsThreadFlags",
        "Global_WindowsStorage_ulNextID",
    };
    typedef void *(WINAPI *acc_t)(void);
    for (size_t i = 0; i < sizeof(kNames) / sizeof(kNames[0]); i++) {
        acc_t fn = (acc_t)(void *)GetProcAddress(m, kNames[i]);
        CHECK(fn != NULL, "GetProcAddress(%s) failed", kNames[i]);
        if (!fn) continue;
        void *p = fn();
        CHECK(ptr_guest_ok(p), "%s returned bad/high ptr %p", kNames[i], p);
        if (strcmp(kNames[i], "Global_WindowsStorage_MaxIcons") == 0 && p) {
            CHECK(*(int *)p == 500, "MaxIcons=%d expected 500", *(int *)p);
        } else if ((strcmp(kNames[i], "Global_WindowsStorage_csIconCache") == 0 ||
                    strcmp(kNames[i], "Global_WindowsStorage_csSCN") == 0) && p) {
            EnterCriticalSection((CRITICAL_SECTION *)p);
            LeaveCriticalSection((CRITICAL_SECTION *)p);
            g_pass++;
        }
    }
    FreeLibrary(m);
}

/* ---- 2. H50-ABI-02: apphelp SdbTagToString ---- */
static void test_apphelp(void)
{
    HMODULE m = LoadLibraryA("apphelp.dll");
    CHECK(m != NULL, "LoadLibraryA(apphelp.dll) failed");
    if (!m) return;
    typedef LPCWSTR (WINAPI *t2s_t)(WORD);
    t2s_t fn = (t2s_t)(void *)GetProcAddress(m, "SdbTagToString");
    CHECK(fn != NULL, "GetProcAddress(SdbTagToString) failed");
    if (fn) {
        LPCWSTR s_name = fn(0x6001); /* TAG_NAME */
        LPCWSTR s_plat = fn(0x4023); /* TAG_OS_PLATFORM */
        LPCWSTR s_inv  = fn(0xFFFF);
        CHECK(ptr_guest_ok(s_name) && wcscmp(s_name, L"NAME") == 0, "SdbTagToString(NAME) bad ptr=%p", (const void *)s_name);
        CHECK(ptr_guest_ok(s_plat) && wcscmp(s_plat, L"GUEST_TARGET_PLATFORM") == 0, "SdbTagToString(0x4023) bad ptr=%p", (const void *)s_plat);
        CHECK(ptr_guest_ok(s_inv) && wcscmp(s_inv, L"InvalidTag") == 0, "SdbTagToString(0xFFFF) bad ptr=%p", (const void *)s_inv);
        CHECK(fn(0x6001) == s_name, "SdbTagToString pointer not stable");
    }
    FreeLibrary(m);
}

/* ---- 3. H50-ABI-02: utildll 6 string exports ---- */
static void test_utildll(void)
{
    HMODULE m = LoadLibraryA("utildll.dll");
    CHECK(m != NULL, "LoadLibraryA(utildll.dll) failed");
    if (!m) return;
    typedef LPCWSTR (WINAPI *u0_t)(void);
    typedef LPCWSTR (WINAPI *u1_t)(ULONG);
    typedef LPCWSTR (WINAPI *u2_t)(ULONG, BOOL);
    u0_t get_unk = (u0_t)(void *)GetProcAddress(m, "GetUnknownString");
    u2_t str_cs  = (u2_t)(void *)GetProcAddress(m, "StrConnectState");
    u2_t str_acs = (u2_t)(void *)GetProcAddress(m, "StrAsyncConnectState");
    u1_t str_ps  = (u1_t)(void *)GetProcAddress(m, "StrProcessState");
    u1_t str_sd  = (u1_t)(void *)GetProcAddress(m, "StrSdClass");
    u1_t str_swr = (u1_t)(void *)GetProcAddress(m, "StrSystemWaitReason");
    CHECK(get_unk && str_cs && str_acs && str_ps && str_sd && str_swr, "missing utildll exports");
    if (get_unk && str_cs && str_acs && str_ps && str_sd && str_swr) {
        LPCWSTR s0 = get_unk();
        LPCWSTR s1 = str_cs(1, FALSE);
        LPCWSTR s2 = str_cs(1, TRUE);
        LPCWSTR s3 = str_acs(2, TRUE);
        LPCWSTR s4 = str_ps(2);
        LPCWSTR s5 = str_sd(1);
        LPCWSTR s6 = str_swr(18);
        CHECK(ptr_guest_ok(s0) && wcscmp(s0, L"Unknown") == 0, "GetUnknownString=%p", (const void *)s0);
        CHECK(ptr_guest_ok(s1) && wcscmp(s1, L"Connected") == 0, "StrConnectState(1,0)=%p", (const void *)s1);
        CHECK(ptr_guest_ok(s2) && wcscmp(s2, L"Conn") == 0, "StrConnectState(1,1)=%p", (const void *)s2);
        CHECK(ptr_guest_ok(s3) && wcscmp(s3, L"Dial") == 0, "StrAsyncConnectState(2,1)=%p", (const void *)s3);
        CHECK(ptr_guest_ok(s4) && wcscmp(s4, L"Running") == 0, "StrProcessState(2)=%p", (const void *)s4);
        CHECK(ptr_guest_ok(s5) && wcscmp(s5, L"Network") == 0, "StrSdClass(1)=%p", (const void *)s5);
        CHECK(ptr_guest_ok(s6) && wcscmp(s6, L"VirtualMemory") == 0, "StrSystemWaitReason(18)=%p", (const void *)s6);
    }
    FreeLibrary(m);
}

/* ---- 4. H50-ABI-02: snmpapi SnmpUtilIdsToA / SnmpUtilOidToA / SnmpSvcGetEnterpriseOID ---- */
#pragma pack(push, 4)
typedef struct {
    UINT idLength;
    UINT *ids;
} TEST_ASN_OID;
#pragma pack(pop)

static void test_snmpapi(void)
{
    HMODULE m = LoadLibraryA("snmpapi.dll");
    CHECK(m != NULL, "LoadLibraryA(snmpapi.dll) failed");
    if (!m) return;
    typedef char *(WINAPI *ids2a_t)(const UINT *, UINT);
    typedef char *(WINAPI *oid2a_t)(const TEST_ASN_OID *);
    typedef TEST_ASN_OID *(WINAPI *ent_t)(void);
    ids2a_t ids2a = (ids2a_t)(void *)GetProcAddress(m, "SnmpUtilIdsToA");
    oid2a_t oid2a = (oid2a_t)(void *)GetProcAddress(m, "SnmpUtilOidToA");
    ent_t   ent   = (ent_t)(void *)GetProcAddress(m, "SnmpSvcGetEnterpriseOID");
    CHECK(ids2a && oid2a && ent, "missing snmpapi exports");
    if (ids2a && oid2a && ent) {
        UINT nums[4] = { 1, 3, 6, 1 };
        char *s1 = ids2a(nums, 4);
        CHECK(ptr_guest_ok(s1) && strcmp(s1, "1.3.6.1") == 0, "SnmpUtilIdsToA bad ptr=%p str=%s", (void *)s1, s1 ? s1 : "(null)");
        char *s2 = ids2a(NULL, 0);
        CHECK(ptr_guest_ok(s2) && strcmp(s2, "<null oid>") == 0, "SnmpUtilIdsToA(null) bad ptr=%p", (void *)s2);
        TEST_ASN_OID *eoid = ent();
        CHECK(ptr_guest_ok(eoid), "SnmpSvcGetEnterpriseOID struct ptr=%p", (void *)eoid);
        if (eoid) {
            CHECK(eoid->idLength == 12 && ptr_guest_ok(eoid->ids), "EnterpriseOID len=%u ids=%p", eoid->idLength, (void *)eoid->ids);
            if (eoid->ids) CHECK(eoid->ids[0] == 1 && eoid->ids[6] == 311, "EnterpriseOID content mismatch");
            char *s3 = oid2a(eoid);
            CHECK(ptr_guest_ok(s3) && strncmp(s3, "1.3.6.1.4.1.311", 15) == 0, "SnmpUtilOidToA ptr=%p", (void *)s3);
        }
    }
    FreeLibrary(m);
}

/* ---- 5. H50-ABI-02 + H50-UNI-07: setupapi StringTableStringFromId / DuplicateString ---- */
static void test_setupapi(void)
{
    HMODULE m = LoadLibraryA("setupapi.dll");
    CHECK(m != NULL, "LoadLibraryA(setupapi.dll) failed");
    if (!m) return;
    typedef void *(WINAPI *sti_t)(void);
    typedef void (WINAPI *std_t)(void *);
    typedef DWORD (WINAPI *sta_t)(void *, const WCHAR *, DWORD);
    typedef WCHAR *(WINAPI *sts_t)(void *, DWORD);
    typedef WCHAR *(WINAPI *dup_t)(const WCHAR *);
    typedef WCHAR *(WINAPI *mb2u_t)(const char *, UINT);
    typedef void (WINAPI *myfree_t)(void *);
    sti_t sti = (sti_t)(void *)GetProcAddress(m, "pSetupStringTableInitialize");
    std_t std = (std_t)(void *)GetProcAddress(m, "pSetupStringTableDestroy");
    sta_t sta = (sta_t)(void *)GetProcAddress(m, "pSetupStringTableAddString");
    sts_t sts = (sts_t)(void *)GetProcAddress(m, "pSetupStringTableStringFromId");
    dup_t dup = (dup_t)(void *)GetProcAddress(m, "pSetupDuplicateString");
    mb2u_t mb2u = (mb2u_t)(void *)GetProcAddress(m, "pSetupMultiByteToUnicode");
    myfree_t myfree = (myfree_t)(void *)GetProcAddress(m, "pSetupFree");
    if (!sti) sti = (sti_t)(void *)GetProcAddress(m, "StringTableInitialize");
    if (!std) std = (std_t)(void *)GetProcAddress(m, "StringTableDestroy");
    if (!sta) sta = (sta_t)(void *)GetProcAddress(m, "StringTableAddString");
    if (!sts) sts = (sts_t)(void *)GetProcAddress(m, "StringTableStringFromId");
    if (!dup) dup = (dup_t)(void *)GetProcAddress(m, "DuplicateString");
    if (!mb2u) mb2u = (mb2u_t)(void *)GetProcAddress(m, "MultiByteToUnicode");
    if (!myfree) myfree = (myfree_t)(void *)GetProcAddress(m, "MyFree");
    CHECK(sti && std && sta && sts, "missing setupapi string table exports");
    if (sti && std && sta && sts) {
        void *ht = sti();
        CHECK(ptr_guest_ok(ht), "StringTableInitialize ptr=%p", ht);
        if (ht) {
            DWORD id = sta(ht, L"TitaniaH50", 1);
            CHECK(id != (DWORD)-1, "StringTableAddString failed");
            WCHAR *valid = sts(ht, id);
            CHECK(ptr_guest_ok(valid) && wcscmp(valid, L"TitaniaH50") == 0, "valid string ptr=%p", (void *)valid);
            WCHAR *inv = sts(ht, 0xDEADBEEFu);
            CHECK(ptr_guest_ok(inv) && inv[0] == 0, "invalid-ID empty string ptr=%p", (void *)inv);
            std(ht);
        }
    }
    if (dup && mb2u && myfree) {
        WCHAR *d1 = dup(L"HelloSetup");
        CHECK(ptr_guest_ok(d1) && wcscmp(d1, L"HelloSetup") == 0, "DuplicateString failed");
        if (d1) myfree(d1);
        WCHAR *d2 = mb2u("AnsiSetup", CP_ACP);
        CHECK(ptr_guest_ok(d2) && wcscmp(d2, L"AnsiSetup") == 0, "MultiByteToUnicode failed");
        if (d2) myfree(d2);
    }
    FreeLibrary(m);
}

/* ---- 6. H50-ABI-02: kernelbase, localspl, localui, wdscore, mmcndmgr ---- */
static void test_misc_low_ptrs(void)
{
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(kb != NULL, "LoadLibraryA(kernelbase.dll) failed");
    if (kb) {
        typedef void *(WINAPI *kbgd_t)(void);
        kbgd_t fn = (kbgd_t)(void *)GetProcAddress(kb, "KernelBaseGetGlobalData");
        CHECK(fn != NULL, "GetProcAddress(KernelBaseGetGlobalData) failed");
        if (fn) {
            void *p = fn();
            CHECK(ptr_guest_ok(p) && *(DWORD *)p == 1u, "KernelBaseGetGlobalData ptr=%p", p);
            CHECK(fn() == p, "KernelBaseGetGlobalData not stable");
        }
        FreeLibrary(kb);
    }

    HMODULE spl = LoadLibraryA("localspl.dll");
    CHECK(spl != NULL, "LoadLibraryA(localspl.dll) failed");
    if (spl) {
        typedef void *(WINAPI *ipm_t)(LPWSTR);
        ipm_t fn = (ipm_t)(void *)GetProcAddress(spl, "InitializePrintMonitor");
        CHECK(fn != NULL, "GetProcAddress(InitializePrintMonitor) failed");
        if (fn) {
            void *p = fn(NULL);
            CHECK(ptr_guest_ok(p) && *(DWORD *)p > 0, "InitializePrintMonitor ptr=%p", p);
        }
        FreeLibrary(spl);
    }

    HMODULE lui = LoadLibraryA("localui.dll");
    CHECK(lui != NULL, "LoadLibraryA(localui.dll) failed");
    if (lui) {
        typedef void *(WINAPI *ipmui_t)(void);
        ipmui_t fn = (ipmui_t)(void *)GetProcAddress(lui, "InitializePrintMonitorUI");
        CHECK(fn != NULL, "GetProcAddress(InitializePrintMonitorUI) failed");
        if (fn) {
            void *p = fn();
            CHECK(ptr_guest_ok(p) && *(DWORD *)p >= sizeof(DWORD) + 3 * sizeof(void *), "InitializePrintMonitorUI ptr=%p", p);
        }
        FreeLibrary(lui);
    }

    HMODULE wds = LoadLibraryA("wdscore.dll");
    CHECK(wds != NULL, "LoadLibraryA(wdscore.dll) failed");
    if (wds) {
        typedef void *(WINAPI *wgp_t)(DWORD);
        wgp_t fn = (wgp_t)(void *)GetProcAddress(wds, "WdsGetPointer");
        CHECK(fn != NULL, "GetProcAddress(WdsGetPointer) failed");
        if (fn) {
            void *p = fn(99);
            CHECK(ptr_guest_ok(p), "WdsGetPointer(99) ptr=%p", p);
        }
        FreeLibrary(wds);
    }

    HMODULE mmc = LoadLibraryA("mmcndmgr.dll");
    CHECK(mmc != NULL, "LoadLibraryA(mmcndmgr.dll) failed");
    if (mmc) {
        typedef struct { uint32_t sz, allocs, frees, live; } MMC_CNT;
        typedef MMC_CNT *(WINAPI *gac_t)(void);
        typedef HRESULT (WINAPI *cep_t)(void **);
        gac_t gac = (gac_t)(void *)GetProcAddress(mmc, "GetAllocCounters");
        cep_t cep = (cep_t)(void *)GetProcAddress(mmc, "CreateExecutivePlatform");
        CHECK(gac != NULL && cep != NULL, "missing mmcndmgr exports");
        if (gac && cep) {
            MMC_CNT *c = gac();
            CHECK(ptr_guest_ok(c) && c->sz == sizeof(MMC_CNT), "GetAllocCounters ptr=%p", (void *)c);
            if (c) {
                uint32_t before = c->allocs;
                IUnknown *u = NULL;
                HRESULT hr = cep((void **)&u);
                CHECK(SUCCEEDED(hr) && u != NULL, "CreateExecutivePlatform hr=0x%08lx", (unsigned long)hr);
                if (u) {
                    CHECK(c->allocs == before + 1 && c->live >= 1, "MMC counters didn't track alloc");
                    IUnknown_Release(u);
                    CHECK(c->frees >= 1, "MMC counters didn't track free");
                }
            }
        }
        FreeLibrary(mmc);
    }
}

/* ---- 7. H50-UNI-07: WshNetwork long USERPROFILE (>512) & USERDOMAIN (>256) ---- */
static void test_wsh_network_long_env(void)
{
    WCHAR old_prof[1024] = { 0 }, old_dom[1024] = { 0 };
    DWORD has_prof = GetEnvironmentVariableW(L"USERPROFILE", old_prof, 1024);
    DWORD has_dom  = GetEnvironmentVariableW(L"USERDOMAIN", old_dom, 1024);

    WCHAR long_prof[720];
    for (int i = 0; i < 700; i++) long_prof[i] = (WCHAR)(L'A' + (i % 26));
    long_prof[700] = 0;
    WCHAR long_dom[320];
    for (int i = 0; i < 300; i++) long_dom[i] = (WCHAR)(L'a' + (i % 26));
    long_dom[300] = 0;

    CHECK(SetEnvironmentVariableW(L"USERPROFILE", long_prof), "SetEnvironmentVariableW(USERPROFILE) failed");
    CHECK(SetEnvironmentVariableW(L"USERDOMAIN", long_dom), "SetEnvironmentVariableW(USERDOMAIN) failed");

    CLSID clsid;
    HRESULT hr = CLSIDFromProgID(L"WScript.Network", &clsid);
    CHECK(SUCCEEDED(hr), "CLSIDFromProgID(WScript.Network) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr)) {
        IDispatch *disp = NULL;
        hr = CoCreateInstance(&clsid, NULL, CLSCTX_INPROC_SERVER, &IID_IDispatch, (void **)&disp);
        CHECK(SUCCEEDED(hr) && disp != NULL, "CoCreateInstance(WScript.Network) hr=0x%08lx", (unsigned long)hr);
        if (disp) {
            static const GUID kGuidNull = { 0 };
            /* UserDomain */
            LPOLESTR dom_name = (LPOLESTR)L"UserDomain";
            DISPID did = 0;
            hr = IDispatch_GetIDsOfNames(disp, &kGuidNull, &dom_name, 1, 0, &did);
            CHECK(SUCCEEDED(hr), "GetIDsOfNames(UserDomain) hr=0x%08lx", (unsigned long)hr);
            if (SUCCEEDED(hr)) {
                DISPPARAMS dp = { NULL, NULL, 0, 0 };
                VARIANT res;
                VariantInit(&res);
                hr = IDispatch_Invoke(disp, did, &kGuidNull, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
                CHECK(SUCCEEDED(hr) && res.vt == VT_BSTR && res.bstrVal &&
                      SysStringLen(res.bstrVal) == 300 && wcscmp(res.bstrVal, long_dom) == 0,
                      "WshNetwork.UserDomain truncated/failed hr=0x%08lx len=%u",
                      (unsigned long)hr, (res.vt == VT_BSTR && res.bstrVal) ? SysStringLen(res.bstrVal) : 0u);
                VariantClear(&res);
            }
            /* UserProfile via IWshNetwork vtable or IDispatch if exposed — check via GetIDsOfNames */
            LPOLESTR prof_name = (LPOLESTR)L"UserProfile";
            hr = IDispatch_GetIDsOfNames(disp, &kGuidNull, &prof_name, 1, 0, &did);
            if (SUCCEEDED(hr)) {
                DISPPARAMS dp = { NULL, NULL, 0, 0 };
                VARIANT res;
                VariantInit(&res);
                hr = IDispatch_Invoke(disp, did, &kGuidNull, 0, DISPATCH_PROPERTYGET, &dp, &res, NULL, NULL);
                CHECK(SUCCEEDED(hr) && res.vt == VT_BSTR && res.bstrVal &&
                      SysStringLen(res.bstrVal) == 700 && wcscmp(res.bstrVal, long_prof) == 0,
                      "WshNetwork.UserProfile truncated/failed hr=0x%08lx len=%u",
                      (unsigned long)hr, (res.vt == VT_BSTR && res.bstrVal) ? SysStringLen(res.bstrVal) : 0u);
                VariantClear(&res);
            }
            IDispatch_Release(disp);
        }
    }

    SetEnvironmentVariableW(L"USERPROFILE", has_prof ? old_prof : NULL);
    SetEnvironmentVariableW(L"USERDOMAIN", has_dom ? old_dom : NULL);
}

/* ---- 8. H50-AV-10: d3drm & dplay bad-pointer / valid copy safety ---- */
typedef struct TEST_ID3DRM_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[22]; /* slots 3..24: CreateObject .. LoadTextureFromResource */
    HRESULT (WINAPI *SetSearchPath)(void *, const char *);    /* 25 */
    HRESULT (WINAPI *AddSearchPath)(void *, const char *);    /* 26 */
    HRESULT (WINAPI *GetSearchPath)(void *, DWORD *, char *); /* 27 */
} TEST_ID3DRM_VTBL;
typedef struct { const TEST_ID3DRM_VTBL *lpVtbl; } TEST_ID3DRM;

typedef struct TEST_IDPLOBBY_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *pad[7]; /* 3..9 */
    HRESULT (WINAPI *RunApplication)(void *, DWORD, DWORD *, void *, HANDLE); /* 10 */
    void   *pad2[3]; /* 11..13 */
    HRESULT (WINAPI *CreateCompoundAddress)(void *, const void *, DWORD, void *, DWORD *); /* 14 */
} TEST_IDPLOBBY_VTBL;
typedef struct { const TEST_IDPLOBBY_VTBL *lpVtbl; } TEST_IDPLOBBY;

typedef struct {
    GUID guidDataType;
    DWORD dwDataSize;
    void *lpData;
} TEST_DP_ELEM;

static void test_d3drm_dplay(void)
{
    HMODULE m = LoadLibraryA("d3drm.dll");
    CHECK(m != NULL, "LoadLibraryA(d3drm.dll) failed");
    if (m) {
        typedef HRESULT (WINAPI *create_t)(void **);
        create_t fn = (create_t)(void *)GetProcAddress(m, "Direct3DRMCreate");
        CHECK(fn != NULL, "Direct3DRMCreate missing");
        if (fn) {
            TEST_ID3DRM *drm = NULL;
            HRESULT hr = fn((void **)&drm);
            CHECK(SUCCEEDED(hr) && drm != NULL, "Direct3DRMCreate hr=0x%08lx", (unsigned long)hr);
            if (drm) {
                CHECK(SUCCEEDED(drm->lpVtbl->SetSearchPath(drm, "C:\\d3drm")), "SetSearchPath failed");
                DWORD sz = 64;
                char buf[64] = { 0 };
                hr = drm->lpVtbl->GetSearchPath(drm, &sz, buf);
                CHECK(SUCCEEDED(hr) && strcmp(buf, "C:\\d3drm") == 0, "GetSearchPath valid failed");
                sz = 64;
                hr = drm->lpVtbl->GetSearchPath(drm, &sz, (char *)(uintptr_t)0x1234);
                CHECK(hr == E_INVALIDARG, "GetSearchPath bad out returned 0x%08lx", (unsigned long)hr);
                hr = drm->lpVtbl->GetSearchPath(drm, (DWORD *)(uintptr_t)0x1234, buf);
                CHECK(hr == E_INVALIDARG, "GetSearchPath bad sz returned 0x%08lx", (unsigned long)hr);
                drm->lpVtbl->Release(drm);
            }
        }
        FreeLibrary(m);
    }

    HMODULE dp = LoadLibraryA("dplayx.dll");
    CHECK(dp != NULL, "LoadLibraryA(dplayx.dll) failed");
    if (dp) {
        typedef HRESULT (WINAPI *dplc_t)(void *, void **, void *, void *, DWORD);
        dplc_t fn = (dplc_t)(void *)GetProcAddress(dp, "DirectPlayLobbyCreateA");
        CHECK(fn != NULL, "DirectPlayLobbyCreateA missing");
        if (fn) {
            TEST_IDPLOBBY *lob = NULL;
            HRESULT hr = fn(NULL, (void **)&lob, NULL, NULL, 0);
            CHECK(SUCCEEDED(hr) && lob != NULL, "DirectPlayLobbyCreateA hr=0x%08lx", (unsigned long)hr);
            if (lob) {
                DWORD app_id = 0;
                hr = lob->lpVtbl->RunApplication(lob, 0, &app_id, (void *)(uintptr_t)0x1234, NULL);
                CHECK(FAILED(hr), "RunApplication bad lpConn unexpectedly succeeded");

                char payload[] = "127.0.0.1";
                TEST_DP_ELEM elem = { { 1, 2, 3, { 4, 5, 6, 7, 8, 9, 10, 11 } }, (DWORD)sizeof(payload), payload };
                DWORD csz = 0;
                hr = lob->lpVtbl->CreateCompoundAddress(lob, &elem, 1, NULL, &csz);
                CHECK(csz == 24 + 20 + sizeof(payload), "CreateCompoundAddress size=%lu", (unsigned long)csz);
                BYTE out[128] = { 0 };
                DWORD cap = sizeof(out);
                hr = lob->lpVtbl->CreateCompoundAddress(lob, &elem, 1, out, &cap);
                CHECK(SUCCEEDED(hr) && memcmp(out + 44, payload, sizeof(payload)) == 0,
                      "CreateCompoundAddress valid copy hr=0x%08lx", (unsigned long)hr);
                cap = sizeof(out);
                hr = lob->lpVtbl->CreateCompoundAddress(lob, &elem, 1, (void *)(uintptr_t)0x1234, &cap);
                CHECK(hr == E_INVALIDARG, "CreateCompoundAddress bad out hr=0x%08lx", (unsigned long)hr);
                lob->lpVtbl->Release(lob);
            }
        }
        FreeLibrary(dp);
    }
}

/* ---- 9. H50-DLK-07: CoFreeUnusedLibrariesEx ---- */
static void test_com_free_unused(void)
{
    CoFreeUnusedLibrariesEx(0, 0);
    g_pass++;
}

/* ---- 10. H50-PRF-10: RichEdit replace_range + sorted ole_pos + undo/redo ---- */
typedef struct {
    DWORD cbStruct;
    LONG  cp;
    CLSID clsid;
    void *poleobj;
    void *pstg;
    void *polesite;
    SIZE  sizel;
    DWORD dvaspect;
    DWORD dwFlags;
    DWORD dwUser;
} TEST_REOBJECT;

typedef struct TEST_REOLE_VTBL {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetClientSite)(void *, void **);
    LONG    (WINAPI *GetObjectCount)(void *);
    LONG    (WINAPI *GetLinkCount)(void *);
    HRESULT (WINAPI *GetObject)(void *, LONG, TEST_REOBJECT *, DWORD);
    HRESULT (WINAPI *InsertObject)(void *, TEST_REOBJECT *);
} TEST_REOLE_VTBL;
typedef struct { const TEST_REOLE_VTBL *lpVtbl; } TEST_REOLE;

#define TEST_EM_REPLACESEL     0x00C2u
#define TEST_EM_SETSEL         0x00B1u
#define TEST_EM_UNDO           0x00C7u
#define TEST_EM_REDO           (WM_USER + 84)
#define TEST_EM_GETOLEINTERFACE (WM_USER + 60)

static void test_richedit_replace_and_ole(void)
{
    HMODULE m = LoadLibraryA("msftedit.dll");
    CHECK(m != NULL, "LoadLibraryA(msftedit.dll) failed");
    if (!m) return;

    HWND hw = CreateWindowExW(0, L"RICHEDIT50W", L"", WS_CHILD | ES_MULTILINE,
                              0, 0, 200, 100, HWND_MESSAGE, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExW(RICHEDIT50W) failed (%lu)", GetLastError());
    if (!hw) { FreeLibrary(m); return; }

    TEST_REOLE *reole = NULL;
    LRESULT ok_ole = SendMessageW(hw, TEST_EM_GETOLEINTERFACE, 0, (LPARAM)&reole);
    CHECK(ok_ole != 0 && reole != NULL, "EM_GETOLEINTERFACE failed");
    if (reole) {
        /* Start with "AAAAABBBBBCCCCC" (15 chars) */
        SetWindowTextW(hw, L"AAAAABBBBBCCCCC");

        /* Insert 3 OLE objects at cp=2, cp=8, cp=14 (indices shift as each inserts) */
        TEST_REOBJECT ro;
        memset(&ro, 0, sizeof(ro));
        ro.cbStruct = sizeof(ro);
        ro.dvaspect = 1;
        ro.cp = 2;  ro.dwUser = 101;
        CHECK(SUCCEEDED(reole->lpVtbl->InsertObject(reole, &ro)), "InsertObject #0 failed");
        ro.cp = 9;  ro.dwUser = 202;
        CHECK(SUCCEEDED(reole->lpVtbl->InsertObject(reole, &ro)), "InsertObject #1 failed");
        ro.cp = 16; ro.dwUser = 303;
        CHECK(SUCCEEDED(reole->lpVtbl->InsertObject(reole, &ro)), "InsertObject #2 failed");
        CHECK(reole->lpVtbl->GetObjectCount(reole) == 3, "GetObjectCount=%ld", reole->lpVtbl->GetObjectCount(reole));

        /* 1) Growing edit before obj #0: replace [0, 1) with "XYZ123" (+5 chars) -> objs at 7, 14, 21 */
        SendMessageW(hw, TEST_EM_SETSEL, 0, 1);
        SendMessageW(hw, TEST_EM_REPLACESEL, TRUE, (LPARAM)L"XYZ123");

        /* 2) Equal-length edit between obj #0 and obj #1: replace [8, 12) with "1234" (0 delta) -> objs stay 7, 14, 21 */
        SendMessageW(hw, TEST_EM_SETSEL, 8, 12);
        SendMessageW(hw, TEST_EM_REPLACESEL, TRUE, (LPARAM)L"1234");

        /* 3) Shrinking edit deleting obj #1: replace [13, 16) with "Q" (-2 chars, deletes obj #1) -> objs at 7, 19 */
        SendMessageW(hw, TEST_EM_SETSEL, 13, 16);
        SendMessageW(hw, TEST_EM_REPLACESEL, TRUE, (LPARAM)L"Q");

        CHECK(reole->lpVtbl->GetObjectCount(reole) == 2, "after delete GetObjectCount=%ld", reole->lpVtbl->GetObjectCount(reole));
        TEST_REOBJECT q0, q1, qcp;
        memset(&q0, 0, sizeof(q0)); q0.cbStruct = sizeof(q0);
        memset(&q1, 0, sizeof(q1)); q1.cbStruct = sizeof(q1);
        CHECK(SUCCEEDED(reole->lpVtbl->GetObject(reole, 0, &q0, 0)) && q0.cp == 7 && q0.dwUser == 101,
              "obj0 cp=%ld user=%lu expected 7/101", q0.cp, (unsigned long)q0.dwUser);
        CHECK(SUCCEEDED(reole->lpVtbl->GetObject(reole, 1, &q1, 0)) && q1.cp == 19 && q1.dwUser == 303,
              "obj1 cp=%ld user=%lu expected 19/303", q1.cp, (unsigned long)q1.dwUser);

        memset(&qcp, 0, sizeof(qcp)); qcp.cbStruct = sizeof(qcp); qcp.cp = 19;
        CHECK(SUCCEEDED(reole->lpVtbl->GetObject(reole, -2 /* REO_IOB_USE_CP */, &qcp, 0)) && qcp.dwUser == 303,
              "REO_IOB_USE_CP(19) user=%lu expected 303", (unsigned long)qcp.dwUser);

        /* 4) Undo edit #3: restores obj #1 at cp=14 and shifts obj #2 back to cp=21 */
        CHECK(SendMessageW(hw, TEST_EM_UNDO, 0, 0) != 0, "EM_UNDO failed");
        CHECK(reole->lpVtbl->GetObjectCount(reole) == 3, "after undo GetObjectCount=%ld", reole->lpVtbl->GetObjectCount(reole));
        memset(&q1, 0, sizeof(q1)); q1.cbStruct = sizeof(q1);
        CHECK(SUCCEEDED(reole->lpVtbl->GetObject(reole, 1, &q1, 0)) && q1.cp == 14 && q1.dwUser == 202,
              "after undo obj1 cp=%ld user=%lu expected 14/202", q1.cp, (unsigned long)q1.dwUser);
        memset(&qcp, 0, sizeof(qcp)); qcp.cbStruct = sizeof(qcp); qcp.cp = 21;
        CHECK(SUCCEEDED(reole->lpVtbl->GetObject(reole, -2, &qcp, 0)) && qcp.dwUser == 303,
              "after undo REO_IOB_USE_CP(21) user=%lu expected 303", (unsigned long)qcp.dwUser);

        /* 5) Redo edit #3: back to 2 objects at 7 and 19 */
        CHECK(SendMessageW(hw, TEST_EM_REDO, 0, 0) != 0, "EM_REDO failed");
        CHECK(reole->lpVtbl->GetObjectCount(reole) == 2, "after redo GetObjectCount=%ld", reole->lpVtbl->GetObjectCount(reole));

        reole->lpVtbl->Release(reole);
    }

    DestroyWindow(hw);
    FreeLibrary(m);
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx failed 0x%08lx", (unsigned long)hr);

    test_windows_storage();
    test_apphelp();
    test_utildll();
    test_snmpapi();
    test_setupapi();
    test_misc_low_ptrs();
    test_wsh_network_long_env();
    test_d3drm_dplay();
    test_com_free_unused();
    test_richedit_replace_and_ole();

    CoUninitialize();

    if (g_fail == 0) {
        printf("TEST_H50_P1_ABI2_REM_1440 OK (%d checks)\n", g_pass);
        return 0;
    }
    fprintf(stderr, "TEST_H50_P1_ABI2_REM_1440 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
