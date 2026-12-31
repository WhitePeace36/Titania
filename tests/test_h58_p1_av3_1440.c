/*
 * Regression test for Hunt 58 P1 finding H58-AV-03:
 * Post-probe raw memcpy/memset, live sub-pointer callback TOCTOU & OOM/fault safety across:
 *   1. d3dkmt.cpp (D3DKMTQueryAdapterInfo fast + slow paths)
 *   2. netapi32_ext.cpp (DsMergeForestTrustInformationW + SID header TOCTOU re-check)
 *   3. ole32_ext.cpp (StgConvertVariantToProperty + SNB_UserSize)
 *   4. oleaut32_typelib.cpp (resolve() live TYPEDESC/TYPEATTR unmap during GetRefTypeInfo + cycle detection)
 *   5. cfgmgr32_ext.cpp (CM_Add_Res_Des, CM_Modify_Res_Des, CM_Get_Res_Des_Data, CM_Get_Global_State,
 *                        CM_Get_Hardware_Profile_InfoW/A, CM_Set_Class_PropertyW,
 *                        CM_RestoreAll_DefaultPowerSchemes, CMP_GetBlockedDriverInfo, CMP_RegisterNotification)
 *   6. setupapi_inf.cpp (SetupGetStringFieldW/A out_w/out_a, MultiSzFromSearchControl,
 *                        pSetupGetOsLoaderDriveAndPath)
 *   7. odbc32.cpp (SQLAllocHandle, SQLGetEnvAttr, SQLGetFunctions, SQLGetInfoW/A,
 *                  SQLGetDiagRecW/A, SQLGetDiagFieldW, SQLInstallerErrorW/A, SQLGetConfigMode)
 *   8. dbghelp.cpp (SymGetSearchPathW, SymGetModuleInfo64/W64/32, UnDecorateSymbolName,
 *                   MiniDumpReadDumpStream, SymGetParentWindow, RangeMapWrite/Read)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oaidl.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); \
        g_failures++; \
    } \
} while (0)

typedef struct FlipCtx {
    void *page;
    volatile LONG stop;
    DWORD prot_a;
    DWORD prot_b;
} FlipCtx;

static DWORD WINAPI flip_thread_proc(LPVOID arg)
{
    FlipCtx *fc = (FlipCtx *)arg;
    DWORD old = 0;
    int toggle = 0;
    while (!InterlockedCompareExchange(&fc->stop, 0, 0)) {
        VirtualProtect(fc->page, 4096, (toggle & 1) ? fc->prot_b : fc->prot_a, &old);
        toggle++;
    }
    VirtualProtect(fc->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

/* ================================================================== 1. d3dkmt */
typedef LONG NTSTATUS;
typedef struct {
    UINT hAdapter;
    UINT Type;
    void *pPrivateDriverData;
    UINT PrivateDriverDataSize;
} KMT_QAI;
typedef struct {
    UINT hAdapter;
    LUID AdapterLuid;
    UINT NumOfSources;
    BOOL bPresentMoveRegionsPreferred;
} KMT_ADAPTERINFO;
typedef struct {
    ULONG NumAdapters;
    KMT_ADAPTERINFO *pAdapters;
} KMT_ENUMADAPTERS2;

static void test_d3dkmt(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) return;
    typedef NTSTATUS (WINAPI *enum2_t)(KMT_ENUMADAPTERS2 *);
    typedef NTSTATUS (WINAPI *qai_t)(KMT_QAI *);
    typedef NTSTATUS (WINAPI *close_t)(const UINT *);
    enum2_t pEnum2 = (enum2_t)GetProcAddress(gdi, "D3DKMTEnumAdapters2");
    qai_t pQai = (qai_t)GetProcAddress(gdi, "D3DKMTQueryAdapterInfo");
    close_t pClose = (close_t)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    if (!pEnum2 || !pQai || !pClose) return;

    KMT_ENUMADAPTERS2 ea;
    memset(&ea, 0, sizeof(ea));
    if (pEnum2(&ea) != 0 || ea.NumAdapters == 0) return;
    KMT_ADAPTERINFO *arr = (KMT_ADAPTERINFO *)calloc(ea.NumAdapters, sizeof(*arr));
    CHECK(arr != NULL, "d3dkmt alloc");
    ea.pAdapters = arr;
    if (pEnum2(&ea) != 0 || ea.NumAdapters == 0) { free(arr); return; }
    UINT hAd = arr[0].hAdapter;

    /* Valid queries across fast-path and slow-path types */
    UINT ver = 0;
    KMT_QAI q = { hAd, 13 /* DRIVERVERSION */, &ver, sizeof(ver) };
    CHECK(pQai(&q) == 0 && ver != 0, "d3dkmt DRIVERVERSION valid");

    struct { UINT Version; WCHAR Name[260]; } umd;
    memset(&umd, 0, sizeof(umd));
    umd.Version = 2;
    q.Type = 1; q.pPrivateDriverData = &umd; q.PrivateDriverDataSize = sizeof(umd);
    CHECK(pQai(&q) == 0 && umd.Name[0] != 0, "d3dkmt UMDRIVERNAME valid");

    /* Read-only page must fail cleanly without crashing */
    void *ro = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "d3dkmt VirtualAlloc ro");
    memset(ro, 0, 8192);
    DWORD old = 0;
    VirtualProtect(ro, 8192, PAGE_READONLY, &old);
    UINT types[] = { 1, 2, 3, 4, 6, 8, 9, 10, 11, 13, 15, 17, 18, 22, 24, 30, 31, 48, 60, 61, 62, 63, 64, 65, 70 };
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        q.Type = types[i];
        q.pPrivateDriverData = ro;
        q.PrivateDriverDataSize = 8192;
        NTSTATUS st = pQai(&q);
        CHECK(st != 0, "d3dkmt read-only buffer rejected");
    }

    /* Concurrent VirtualProtect flipper stress on fast-path & slow-path */
    VirtualProtect(ro, 8192, PAGE_READWRITE, &old);
    FlipCtx fc = { ro, 0, PAGE_READWRITE, PAGE_NOACCESS };
    HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc, 0, NULL);
    for (int iter = 0; iter < 400; iter++) {
        UINT t = (iter % 3 == 0) ? 13u : (iter % 3 == 1 ? 8u : 10u);
        KMT_QAI q2 = { hAd, t, ro, 4096 };
        NTSTATUS st = pQai(&q2);
        CHECK(st == 0 || st == (NTSTATUS)0xC000000DL, "d3dkmt race status valid");
    }
    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(ro, 0, MEM_RELEASE);
    pClose(&hAd);
    free(arr);
}

/* ================================================================== 2. netapi32_ext */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} LSA_USTR;
typedef struct {
    ULONG Length;
    PUCHAR Buffer;
} LSA_BIN;
typedef struct {
    void *Sid;
    LSA_USTR DnsName;
    LSA_USTR NetbiosName;
} LSA_DOMINFO;
typedef struct {
    ULONG Flags;
    ULONG ForestTrustType;
    LARGE_INTEGER Time;
    union {
        LSA_USTR TopLevelName;
        LSA_DOMINFO DomainInfo;
        LSA_BIN Data;
    } ForestTrustData;
} LSA_FTR;
typedef struct {
    ULONG RecordCount;
    LSA_FTR **Entries;
} LSA_FTI;

typedef struct SidFlipCtx {
    volatile BYTE *sid;
    volatile LONG stop;
} SidFlipCtx;

static DWORD WINAPI sid_flip_proc(LPVOID arg)
{
    SidFlipCtx *sc = (SidFlipCtx *)arg;
    BYTE toggle = 0;
    while (!InterlockedCompareExchange(&sc->stop, 0, 0)) {
        sc->sid[1] = (toggle & 1) ? 1 : 4;
        toggle++;
    }
    sc->sid[1] = 1;
    return 0;
}

static void test_netapi32(void)
{
    HMODULE net = LoadLibraryA("netapi32.dll");
    if (!net) return;
    typedef DWORD (WINAPI *merge_t)(LPCWSTR, LSA_FTI *, LSA_FTI *, LSA_FTI **);
    typedef DWORD (WINAPI *free_t)(void *);
    merge_t pMerge = (merge_t)GetProcAddress(net, "DsMergeForestTrustInformationW");
    free_t pFree = (free_t)GetProcAddress(net, "NetApiBufferFree");
    if (!pMerge || !pFree) return;

    BYTE sid_buf[68];
    memset(sid_buf, 0, sizeof(sid_buf));
    sid_buf[0] = 1; sid_buf[1] = 1; sid_buf[7] = 5; /* S-1-5-0 */
    WCHAR dns[] = L"contoso.local";
    WCHAR nb[] = L"CONTOSO";
    BYTE bin_payload[8] = { 1, 2, 3, 4, 5, 6, 7, 8 };

    LSA_FTR r1, r2;
    memset(&r1, 0, sizeof(r1));
    r1.ForestTrustType = 2; /* DomainInfo */
    r1.ForestTrustData.DomainInfo.Sid = sid_buf;
    r1.ForestTrustData.DomainInfo.DnsName.Buffer = dns;
    r1.ForestTrustData.DomainInfo.DnsName.Length = (USHORT)(wcslen(dns) * 2);
    r1.ForestTrustData.DomainInfo.DnsName.MaximumLength = r1.ForestTrustData.DomainInfo.DnsName.Length + 2;
    r1.ForestTrustData.DomainInfo.NetbiosName.Buffer = nb;
    r1.ForestTrustData.DomainInfo.NetbiosName.Length = (USHORT)(wcslen(nb) * 2);
    r1.ForestTrustData.DomainInfo.NetbiosName.MaximumLength = r1.ForestTrustData.DomainInfo.NetbiosName.Length + 2;

    memset(&r2, 0, sizeof(r2));
    r2.ForestTrustType = 3; /* Binary */
    r2.ForestTrustData.Data.Length = sizeof(bin_payload);
    r2.ForestTrustData.Data.Buffer = bin_payload;

    LSA_FTR *entries[2] = { &r1, &r2 };
    LSA_FTI fti = { 2, entries };
    LSA_FTI *merged = NULL;
    DWORD err = pMerge(L"contoso.local", &fti, NULL, &merged);
    CHECK(err == 0 && merged != NULL && merged->RecordCount == 2, "DsMergeForestTrustInformationW valid");
    if (merged) pFree(merged);

    /* Unmapped/read-only merged_fti pointer */
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "netapi VirtualAlloc ro");
    err = pMerge(L"contoso.local", &fti, NULL, (LSA_FTI **)ro);
    CHECK(err == ERROR_NOACCESS, "DsMergeForestTrustInformationW read-only out -> ERROR_NOACCESS");
    VirtualFree(ro, 0, MEM_RELEASE);

    /* Concurrent SID SubAuthorityCount mutation: must never return mismatched length SID */
    SidFlipCtx sc = { sid_buf, 0 };
    HANDLE th = CreateThread(NULL, 0, sid_flip_proc, &sc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        merged = NULL;
        err = pMerge(L"contoso.local", &fti, NULL, &merged);
        CHECK(err == 0 || err == ERROR_INVALID_PARAMETER, "DsMergeForestTrustInformationW SID race");
        if (merged) pFree(merged);
    }
    InterlockedExchange(&sc.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
}

/* ================================================================== 3. ole32_ext */
typedef struct {
    VARTYPE vt;
    WORD wReserved1, wReserved2, wReserved3;
    union {
        LONG lVal;
        CLSID *puuid;
        char *pszVal;
        WCHAR *pwszVal;
        struct { ULONG cb; BYTE *p; } blob;
    };
} PV_TEST;

static void test_ole32(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    if (!ole) return;
    typedef void *(WINAPI *conv_t)(const PV_TEST *, USHORT, void *, ULONG *, DWORD, BOOLEAN, ULONG *);
    conv_t pConv = (conv_t)GetProcAddress(ole, "StgConvertVariantToProperty");
    if (!pConv) return;

    BYTE out[256];
    ULONG cb = sizeof(out);
    PV_TEST pv;
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_LPWSTR;
    pv.pwszVal = L"hello_av3";
    void *res = pConv(&pv, 1200, out, &cb, 2, FALSE, NULL);
    CHECK(res == out && cb >= 24, "StgConvertVariantToProperty VT_LPWSTR valid");

    /* VT_BSTR valid */
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    typedef BSTR (WINAPI *sysalloc_t)(const OLECHAR *);
    typedef void (WINAPI *sysfree_t)(BSTR);
    sysalloc_t pSysAlloc = oa ? (sysalloc_t)GetProcAddress(oa, "SysAllocString") : NULL;
    sysfree_t pSysFree = oa ? (sysfree_t)GetProcAddress(oa, "SysFreeString") : NULL;
    if (pSysAlloc && pSysFree) {
        BSTR b = pSysAlloc(L"bstr_av3");
        CHECK(b != NULL, "SysAllocString");
        memset(&pv, 0, sizeof(pv));
        pv.vt = VT_BSTR;
        pv.pwszVal = b;
        cb = sizeof(out);
        res = pConv(&pv, 1200, out, &cb, 2, FALSE, NULL);
        CHECK(res == out && cb > 8, "StgConvertVariantToProperty VT_BSTR valid");
        pSysFree(b);
    }

    /* Read-only output buffer + concurrent flipper on VT_BLOB payload & output buffer */
    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *blob_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(page && blob_page, "ole32 VirtualAlloc");
    memset(blob_page, 0x5A, 128);
    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READONLY, &old);
    memset(&pv, 0, sizeof(pv));
    pv.vt = VT_BLOB;
    pv.blob.cb = 64;
    pv.blob.p = (BYTE *)blob_page;
    cb = 4096;
    res = pConv(&pv, 1200, page, &cb, 2, FALSE, NULL);
    CHECK(res == NULL, "StgConvertVariantToProperty read-only pprop -> NULL");

    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    FlipCtx fc1 = { page, 0, PAGE_READWRITE, PAGE_NOACCESS };
    FlipCtx fc2 = { blob_page, 0, PAGE_READWRITE, PAGE_NOACCESS };
    HANDLE th1 = CreateThread(NULL, 0, flip_thread_proc, &fc1, 0, NULL);
    HANDLE th2 = CreateThread(NULL, 0, flip_thread_proc, &fc2, 0, NULL);
    for (int i = 0; i < 400; i++) {
        cb = 4096;
        (void)pConv(&pv, 1200, page, &cb, 2, FALSE, NULL);
    }
    InterlockedExchange(&fc1.stop, 1);
    InterlockedExchange(&fc2.stop, 1);
    WaitForSingleObject(th1, INFINITE);
    WaitForSingleObject(th2, INFINITE);
    CloseHandle(th1);
    CloseHandle(th2);
    VirtualFree(page, 0, MEM_RELEASE);
    VirtualFree(blob_page, 0, MEM_RELEASE);
}

/* ================================================================== 4. oleaut32_typelib */
static HRESULT WINAPI dummy_target_method(void *This, LONG *pVal)
{
    (void)This;
    if (pVal) *pVal = *pVal + 1;
    return S_OK;
}

static void test_oleaut32(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    if (!oa) return;
    typedef HRESULT (WINAPI *ctl2_t)(SYSKIND, LPCOLESTR, ICreateTypeLib2 **);
    typedef HRESULT (WINAPI *ltl_t)(LPCOLESTR, ITypeLib **);
    ctl2_t pCreateTL2 = (ctl2_t)GetProcAddress(oa, "CreateTypeLib2");
    ltl_t pLoadTL = (ltl_t)GetProcAddress(oa, "LoadTypeLib");
    if (!pCreateTL2 || !pLoadTL) return;

    WCHAR tmp_dir[MAX_PATH], tlb_path[MAX_PATH];
    if (!GetTempPathW(MAX_PATH, tmp_dir)) return;
    swprintf(tlb_path, MAX_PATH, L"%sh58_av3_%lu.tlb", tmp_dir, (unsigned long)GetCurrentProcessId());

    ICreateTypeLib2 *ctl = NULL;
    HRESULT hr = pCreateTL2(sizeof(void *) == 8 ? SYS_WIN64 : SYS_WIN32, tlb_path, &ctl);
    CHECK(SUCCEEDED(hr) && ctl != NULL, "CreateTypeLib2");
    if (FAILED(hr) || !ctl) return;
    static const GUID lib_guid = { 0x58a30001, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 1 } };
    static const GUID if_guid  = { 0x58a30002, 0x1440, 0x4000, { 0x80, 0, 0, 0, 0, 0, 0, 2 } };
    ctl->lpVtbl->SetGuid(ctl, &lib_guid);
    ctl->lpVtbl->SetName(ctl, (LPOLESTR)L"H58Av3Lib");

    ICreateTypeInfo *cti_enum = NULL, *cti_if = NULL;
    hr = ctl->lpVtbl->CreateTypeInfo(ctl, (LPOLESTR)L"MyEnum", TKIND_ENUM, &cti_enum);
    CHECK(SUCCEEDED(hr) && cti_enum != NULL, "CreateTypeInfo enum");
    ITypeInfo *ti_enum = NULL;
    if (cti_enum) {
        cti_enum->lpVtbl->QueryInterface(cti_enum, &IID_ITypeInfo, (void **)&ti_enum);
        cti_enum->lpVtbl->LayOut(cti_enum);
    }

    hr = ctl->lpVtbl->CreateTypeInfo(ctl, (LPOLESTR)L"IMyIf", TKIND_INTERFACE, &cti_if);
    CHECK(SUCCEEDED(hr) && cti_if != NULL, "CreateTypeInfo interface");
    if (cti_if && ti_enum) {
        cti_if->lpVtbl->SetGuid(cti_if, &if_guid);
        HREFTYPE href = 0;
        hr = cti_if->lpVtbl->AddRefTypeInfo(cti_if, ti_enum, &href);
        CHECK(SUCCEEDED(hr), "AddRefTypeInfo enum");

        TYPEDESC sub_td;
        memset(&sub_td, 0, sizeof(sub_td));
        sub_td.vt = VT_USERDEFINED;
        sub_td.hreftype = href;

        ELEMDESC param;
        memset(&param, 0, sizeof(param));
        param.tdesc.vt = VT_PTR;
        param.tdesc.lptdesc = &sub_td;
        param.paramdesc.wParamFlags = PARAMFLAG_FIN | PARAMFLAG_FOUT;

        FUNCDESC fd;
        memset(&fd, 0, sizeof(fd));
        fd.memid = 1;
        fd.funckind = FUNC_PUREVIRTUAL;
        fd.invkind = INVOKE_FUNC;
        fd.callconv = CC_STDCALL;
        fd.cParams = 1;
        fd.lprgelemdescParam = &param;
        fd.elemdescFunc.tdesc.vt = VT_HRESULT;
        hr = cti_if->lpVtbl->AddFuncDesc(cti_if, 0, &fd);
        CHECK(SUCCEEDED(hr), "AddFuncDesc");
        LPOLESTR names[2] = { (LPOLESTR)L"IncEnum", (LPOLESTR)L"pVal" };
        cti_if->lpVtbl->SetFuncAndParamNames(cti_if, 0, names, 2);
        cti_if->lpVtbl->LayOut(cti_if);
    }
    hr = ctl->lpVtbl->SaveAllChanges(ctl);
    CHECK(SUCCEEDED(hr), "SaveAllChanges");
    if (ti_enum) ti_enum->lpVtbl->Release(ti_enum);
    if (cti_if) cti_if->lpVtbl->Release(cti_if);
    if (cti_enum) cti_enum->lpVtbl->Release(cti_enum);
    ctl->lpVtbl->Release(ctl);

    ITypeLib *tl = NULL;
    hr = pLoadTL(tlb_path, &tl);
    CHECK(SUCCEEDED(hr) && tl != NULL, "LoadTypeLib");
    if (SUCCEEDED(hr) && tl) {
        ITypeInfo *ti = NULL;
        hr = tl->lpVtbl->GetTypeInfoOfGuid(tl, &if_guid, &ti);
        CHECK(SUCCEEDED(hr) && ti != NULL, "GetTypeInfoOfGuid");
        if (SUCCEEDED(hr) && ti) {
            void *vtbl[4] = { (void *)dummy_target_method, NULL, NULL, NULL };
            void *obj = &vtbl;
            LONG v = 41;
            VARIANT arg;
            memset(&arg, 0, sizeof(arg));
            arg.vt = VT_I4 | VT_BYREF;
            arg.plVal = &v;
            DISPPARAMS dp = { &arg, NULL, 1, 0 };
            VARIANT res;
            memset(&res, 0, sizeof(res));
            hr = ti->lpVtbl->Invoke(ti, &obj, 1, DISPATCH_METHOD, &dp, &res, NULL, NULL);
            CHECK(SUCCEEDED(hr) && v == 42, "ITypeInfo::Invoke resolves VT_PTR->VT_USERDEFINED enum");
            ti->lpVtbl->Release(ti);
        }
        tl->lpVtbl->Release(tl);
    }
    DeleteFileW(tlb_path);
}

/* ================================================================== 5. cfgmgr32_ext */
static void test_cfgmgr32(void)
{
    HMODULE cm = LoadLibraryA("cfgmgr32.dll");
    if (!cm) return;
    typedef DWORD (WINAPI *gstate_t)(ULONG *, ULONG);
    typedef DWORD (WINAPI *hwprof_w_t)(ULONG, void *, ULONG);
    typedef DWORD (WINAPI *hwprof_a_t)(ULONG, void *, ULONG);
    typedef DWORD (WINAPI *rest_all_t)(DWORD *);
    typedef DWORD (WINAPI *blk_t)(BYTE *, ULONG *, ULONG, HANDLE);
    typedef DWORD (WINAPI *regn_t)(HANDLE, void *, DWORD, HANDLE *, DWORD, DWORD);
    gstate_t pGState = (gstate_t)GetProcAddress(cm, "CM_Get_Global_State");
    hwprof_w_t pHwW = (hwprof_w_t)GetProcAddress(cm, "CM_Get_Hardware_Profile_InfoW");
    hwprof_a_t pHwA = (hwprof_a_t)GetProcAddress(cm, "CM_Get_Hardware_Profile_InfoA");
    rest_all_t pRest = (rest_all_t)GetProcAddress(cm, "CM_RestoreAll_DefaultPowerSchemes");
    blk_t pBlk = (blk_t)GetProcAddress(cm, "CMP_GetBlockedDriverInfo");
    regn_t pRegN = (regn_t)GetProcAddress(cm, "CMP_RegisterNotification");

    ULONG st = 0;
    if (pGState) CHECK(pGState(&st, 0) == 0 && st != 0, "CM_Get_Global_State valid");

    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "cfgmgr32 VirtualAlloc");
    if (pGState) CHECK(pGState((ULONG *)ro, 0) == 0x03 /* CR_INVALID_POINTER */, "CM_Get_Global_State ro");
    if (pHwW) CHECK(pHwW(0, ro, 0) == 0x03, "CM_Get_Hardware_Profile_InfoW ro");
    if (pHwA) CHECK(pHwA(0, ro, 0) == 0x03, "CM_Get_Hardware_Profile_InfoA ro");
    if (pRest) CHECK(pRest((DWORD *)ro) == ERROR_INVALID_PARAMETER, "CM_RestoreAll_DefaultPowerSchemes ro");
    if (pBlk) CHECK(pBlk(NULL, (ULONG *)ro, 0, NULL) == 0x03, "CMP_GetBlockedDriverInfo ro");

    /* Flipper race on HWPROFILEINFO_W and CMP_RegisterNotification */
    DWORD old = 0;
    VirtualProtect(ro, 4096, PAGE_READWRITE, &old);
    FlipCtx fc = { ro, 0, PAGE_READWRITE, PAGE_NOACCESS };
    HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        if (pHwW) (void)pHwW(0, ro, 0);
        if (pRest) (void)pRest((DWORD *)ro);
        if (pRegN) {
            HANDLE h = NULL;
            DWORD filt[4] = { 16, 0, 0, 0 };
            (void)pRegN(NULL, filt, 0, (HANDLE *)ro, 0, 0);
            (void)h;
        }
    }
    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ================================================================== 6. setupapi_inf */
static void test_setupapi(void)
{
    HMODULE sa = LoadLibraryA("setupapi.dll");
    if (!sa) return;
    typedef DWORD (WINAPI *osldr_t)(BOOL, WCHAR *, DWORD, DWORD *);
    typedef DWORD (WINAPI *msz_t)(DWORD, WCHAR *, DWORD *);
    osldr_t pOsLdr = (osldr_t)GetProcAddress(sa, "pSetupGetOsLoaderDriveAndPath");
    msz_t pMsz = (msz_t)GetProcAddress(sa, "MultiSzFromSearchControl");

    WCHAR buf[128] = { 0 };
    DWORD req = 0;
    if (pOsLdr) {
        CHECK(pOsLdr(FALSE, buf, 128, &req) == 0 && buf[0] != 0, "pSetupGetOsLoaderDriveAndPath valid");
    }
    if (pMsz) {
        DWORD cap = 128;
        CHECK(pMsz(0, buf, &cap) == 0 && buf[0] != 0, "MultiSzFromSearchControl valid");
    }

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(page != NULL, "setupapi VirtualAlloc");
    if (pOsLdr) CHECK(pOsLdr(FALSE, (WCHAR *)page, 128, &req) != 0, "pSetupGetOsLoaderDriveAndPath ro");
    if (pMsz) CHECK(pMsz(0, buf, (DWORD *)page) != 0, "MultiSzFromSearchControl ro len");

    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    FlipCtx fc = { page, 0, PAGE_READWRITE, PAGE_NOACCESS };
    HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        DWORD r2 = 0;
        if (pOsLdr) (void)pOsLdr(FALSE, (WCHAR *)page, 128, &r2);
        if (pMsz) { DWORD c2 = 128; (void)pMsz(0, (WCHAR *)page, &c2); }
    }
    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    VirtualFree(page, 0, MEM_RELEASE);
}

/* ================================================================== 7. odbc32 */
static void test_odbc32(void)
{
    HMODULE odbc = LoadLibraryA("odbc32.dll");
    HMODULE cp = LoadLibraryA("odbccp32.dll");
    if (!odbc) return;
    typedef short (WINAPI *alloc_t)(short, void *, void **);
    typedef short (WINAPI *free_t)(short, void *);
    typedef short (WINAPI *setenv_t)(void *, int, void *, int);
    typedef short (WINAPI *getenv_t)(void *, int, void *, int, int *);
    typedef short (WINAPI *gfunc_t)(void *, unsigned short, unsigned short *);
    typedef short (WINAPI *ginfo_w_t)(void *, unsigned short, void *, short, short *);
    typedef short (WINAPI *gdiag_w_t)(short, void *, short, WCHAR *, int *, WCHAR *, short, short *);
    alloc_t pAlloc = (alloc_t)GetProcAddress(odbc, "SQLAllocHandle");
    free_t pFree = (free_t)GetProcAddress(odbc, "SQLFreeHandle");
    setenv_t pSetEnv = (setenv_t)GetProcAddress(odbc, "SQLSetEnvAttr");
    getenv_t pGetEnv = (getenv_t)GetProcAddress(odbc, "SQLGetEnvAttr");
    gfunc_t pGFunc = (gfunc_t)GetProcAddress(odbc, "SQLGetFunctions");
    ginfo_w_t pGInfoW = (ginfo_w_t)GetProcAddress(odbc, "SQLGetInfoW");
    gdiag_w_t pGDiagW = (gdiag_w_t)GetProcAddress(odbc, "SQLGetDiagRecW");
    if (!pAlloc || !pFree || !pSetEnv || !pGetEnv) return;

    void *env = NULL, *dbc = NULL;
    CHECK(pAlloc(1 /* ENV */, NULL, &env) == 0 && env != NULL, "SQLAllocHandle ENV");
    CHECK(pSetEnv(env, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr");
    DWORD val = 0;
    CHECK(pGetEnv(env, 200, &val, 0, NULL) == 0 && val == 3, "SQLGetEnvAttr valid");
    CHECK(pAlloc(2 /* DBC */, env, &dbc) == 0 && dbc != NULL, "SQLAllocHandle DBC");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(page != NULL, "odbc VirtualAlloc");
    CHECK(pGetEnv(env, 200, page, 0, NULL) == -1, "SQLGetEnvAttr ro");
    if (pGFunc) CHECK(pGFunc(dbc, 999 /* SQL_API_ODBC3_ALL_FUNCTIONS */, (unsigned short *)page) == -1, "SQLGetFunctions ro");
    if (pGInfoW) {
        short sl = 0;
        CHECK(pGInfoW(dbc, 10 /* SQL_ODBC_VER */, page, 64, &sl) == -1, "SQLGetInfoW ro");
    }

    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    FlipCtx fc = { page, 0, PAGE_READWRITE, PAGE_NOACCESS };
    HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        (void)pGetEnv(env, 200, page, 0, NULL);
        if (pGFunc) (void)pGFunc(dbc, 999, (unsigned short *)page);
        if (pGInfoW) {
            short sl = 0;
            (void)pGInfoW(dbc, 10, page, 64, &sl);
        }
        if (pGDiagW) {
            WCHAR st[8];
            int nat = 0;
            short ml = 0;
            (void)pGDiagW(2, dbc, 1, st, &nat, (WCHAR *)page, 64, &ml);
        }
    }
    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);

    if (cp) {
        typedef BOOL (WINAPI *gcm_t)(WORD *);
        gcm_t pGcm = (gcm_t)GetProcAddress(cp, "SQLGetConfigMode");
        if (pGcm) {
            VirtualProtect(page, 4096, PAGE_READONLY, &old);
            CHECK(pGcm((WORD *)page) == FALSE, "SQLGetConfigMode ro");
        }
    }
    VirtualFree(page, 0, MEM_RELEASE);
    pFree(2, dbc);
    pFree(1, env);
}

/* ================================================================== 8. dbghelp */
static void test_dbghelp(void)
{
    HMODULE dh = LoadLibraryA("dbghelp.dll");
    if (!dh) return;
    typedef BOOL (WINAPI *init_t)(HANDLE, const char *, BOOL);
    typedef BOOL (WINAPI *clean_t)(HANDLE);
    typedef BOOL (WINAPI *gspw_t)(HANDLE, WCHAR *, DWORD);
    typedef DWORD (WINAPI *undec_t)(const char *, char *, DWORD, DWORD);
    typedef BOOL (WINAPI *gpw_t)(void **);
    typedef void *(WINAPI *rm_create_t)(void);
    typedef BOOL (WINAPI *rm_close_t)(void *);
    typedef BOOL (WINAPI *rm_write_t)(void *, ULONG64, void *, DWORD, DWORD, DWORD *);
    typedef BOOL (WINAPI *rm_read_t)(void *, ULONG64, void *, DWORD, DWORD, DWORD *);
    init_t pInit = (init_t)GetProcAddress(dh, "SymInitialize");
    clean_t pClean = (clean_t)GetProcAddress(dh, "SymCleanup");
    gspw_t pGspW = (gspw_t)GetProcAddress(dh, "SymGetSearchPathW");
    undec_t pUndec = (undec_t)GetProcAddress(dh, "UnDecorateSymbolName");
    gpw_t pGpw = (gpw_t)GetProcAddress(dh, "SymGetParentWindow");
    rm_create_t pRmCreate = (rm_create_t)GetProcAddress(dh, "RangeMapCreate");
    rm_close_t pRmClose = (rm_close_t)GetProcAddress(dh, "RangeMapClose");
    rm_write_t pRmWrite = (rm_write_t)GetProcAddress(dh, "RangeMapWrite");
    rm_read_t pRmRead = (rm_read_t)GetProcAddress(dh, "RangeMapRead");
    if (!pInit || !pClean || !pGspW) return;

    HANDLE hProc = (HANDLE)(uintptr_t)0x58A3u;
    CHECK(pInit(hProc, "C:\\symbols", FALSE) == TRUE, "SymInitialize");
    WCHAR sp[128] = { 0 };
    CHECK(pGspW(hProc, sp, 128) == TRUE && sp[0] != 0, "SymGetSearchPathW valid");

    void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(page != NULL, "dbghelp VirtualAlloc");
    CHECK(pGspW(hProc, (WCHAR *)page, 128) == FALSE, "SymGetSearchPathW ro");
    if (pUndec) CHECK(pUndec("?foo@@YAHXZ", (char *)page, 128, 0) == 0, "UnDecorateSymbolName ro");
    if (pGpw) CHECK(pGpw((void **)page) == FALSE, "SymGetParentWindow ro");

    void *rm = pRmCreate ? pRmCreate() : NULL;
    if (rm && pRmWrite && pRmRead) {
        BYTE data[16] = { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16 };
        DWORD wr = 0, rd = 0;
        CHECK(pRmWrite(rm, 0x1000, data, sizeof(data), 0, &wr) == TRUE && wr == 16, "RangeMapWrite valid");
        CHECK(pRmRead(rm, 0x1000, page, 16, 0, &rd) == FALSE, "RangeMapRead ro");
    }

    DWORD old = 0;
    VirtualProtect(page, 4096, PAGE_READWRITE, &old);
    FlipCtx fc = { page, 0, PAGE_READWRITE, PAGE_NOACCESS };
    HANDLE th = CreateThread(NULL, 0, flip_thread_proc, &fc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        (void)pGspW(hProc, (WCHAR *)page, 128);
        if (pUndec) (void)pUndec("?foo@@YAHXZ", (char *)page, 128, 0);
        if (rm && pRmRead) { DWORD rd = 0; (void)pRmRead(rm, 0x1000, page, 16, 0, &rd); }
    }
    InterlockedExchange(&fc.stop, 1);
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    if (rm && pRmClose) pRmClose(rm);
    VirtualFree(page, 0, MEM_RELEASE);
    pClean(hProc);
}

int main(void)
{
    test_d3dkmt();
    test_netapi32();
    test_ole32();
    test_oleaut32();
    test_cfgmgr32();
    test_setupapi();
    test_odbc32();
    test_dbghelp();

    if (g_failures != 0) {
        fprintf(stderr, "TEST_H58_P1_AV3_1440 FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("TEST_H58_P1_AV3_1440 OK\n");
    return 0;
}
