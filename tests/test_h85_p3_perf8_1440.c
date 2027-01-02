/*
 * Focused dual-arch regression test for Bug Hunt 85 P3 high-volume
 * SysvScoped{,Rd,Wr}Lock sweep (Wave 8, 12 TUs):
 *   1. cfgmgr32_ext  (cfgmgr32.dll): CM_Create/Add/Test/Free_Range_List, CM_Get_Log_Conf_Priority, SwDeviceClose
 *   2. setupapi_inf  (setupapi.dll): StringTableInitialize/AddString/LookUpString/Trim/Destroy, SetupCreate/DestroyDiskSpaceListW
 *   3. p2_inst_ext   (wimgapi.dll, sxs.dll): WIMGetImageCount/WIMGetMessageCallbackCount, CreateAssemblyNameObject
 *   4. shell_ext     (uxtheme.dll, oleacc.dll): OpenThemeData/CloseThemeData/IsThemeActive, GetOleaccVersionInfo
 *   5. dbgeng        (dbgeng.dll): DebugCreate + IDebugClient Get/SetOutputMask, Get/SetOutputWidth, Get/Add/RemoveProcessOptions
 *   6. netapi32      (netapi32.dll, srvcli.dll): NetShareEnum, LocalShareEnum, NetSessionEnum, LocalSessionEnum, NetApiBufferFree
 *   7. iphlpapi      (iphlpapi.dll): Create/Lookup/DeletePersistentTcpPortReservation, ConvertCompartmentIdToGuid, FreeMibTable
 *   8. mf_ext_asf    (mf.dll): MFCreateASFContentInfo/MFCreateASFProfile + GetProfile/SetProfile/GeneratePresentationDescriptor
 *   9. msls31        (msls31.dll): LsDestroyContext/LsGetSpecialEffectsSubline/LsFinishCurrentSubline
 *  10. powrprof      (powrprof.dll): PowerGetActiveScheme, GetPwrDiskSpindownRange, DevicePowerOpen/Close, IsAdminOverrideActive
 *  11. p4_doc_sat    (msdrm.dll, msctfmonitor.dll): DRMRegisterContent, DRMCheckSecurity, InitLocal/UnInitLocalMsCtfMonitor, DllCanUnloadNow
 *  12. security      (advapi32.dll): OpenProcessToken, GetTokenInformation, RevertToSelf
 *  13. 4-thread concurrency stress across converted SysvScoped{,Rd,Wr}Lock paths
 *
 * Verifies XMM6-15 preservation on x64 and smoke/concurrency behavior on both x64 & i386.
 */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() do { xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag); } while (0)
#else
#define XMM_GUARD_BEGIN() do {
#define XMM_GUARD_END(tag) } while (0)
#endif

static void test_cfgmgr32_ext(void)
{
    HMODULE m = LoadLibraryA("cfgmgr32.dll");
    CHECK(m != NULL, "cfgmgr32.dll loaded");
    if (!m) return;

    typedef DWORD (WINAPI *pCreateRL)(DWORD_PTR *, ULONG);
    typedef DWORD (WINAPI *pAddR)(DWORDLONG, DWORDLONG, DWORD_PTR, ULONG);
    typedef DWORD (WINAPI *pTestR)(DWORDLONG, DWORDLONG, DWORD_PTR, ULONG);
    typedef DWORD (WINAPI *pFreeRL)(DWORD_PTR, ULONG);
    typedef DWORD (WINAPI *pGetPrio)(DWORD_PTR, ULONG *, ULONG);
    typedef void  (WINAPI *pSwClose)(HANDLE);

    pCreateRL fnCreate = (pCreateRL)GetProcAddress(m, "CM_Create_Range_List");
    pAddR     fnAdd    = (pAddR)GetProcAddress(m, "CM_Add_Range");
    pTestR    fnTest   = (pTestR)GetProcAddress(m, "CM_Test_Range_Available");
    pFreeRL   fnFree   = (pFreeRL)GetProcAddress(m, "CM_Free_Range_List");
    pGetPrio  fnPrio   = (pGetPrio)GetProcAddress(m, "CM_Get_Log_Conf_Priority");
    pSwClose  fnSwCl   = (pSwClose)GetProcAddress(m, "SwDeviceClose");
    CHECK(fnCreate && fnAdd && fnTest && fnFree && fnPrio && fnSwCl, "cfgmgr32 exports resolved");
    if (!fnCreate || !fnAdd || !fnTest || !fnFree || !fnPrio || !fnSwCl) return;

    DWORD_PTR rlh = 0;
    DWORD cr1 = 1, cr2 = 1, cr3 = 0, cr4 = 1, cr5 = 1, cr6 = 0;
    ULONG prio = 0;
    XMM_GUARD_BEGIN();
    cr1 = fnCreate(&rlh, 0);
    cr2 = fnAdd(0x1000, 0x1fff, rlh, 0);
    cr3 = fnTest(0x1500, 0x1600, rlh, 0);
    cr4 = fnTest(0x3000, 0x3fff, rlh, 0);
    cr5 = fnFree(rlh, 0);
    cr6 = fnPrio(0, &prio, 0);
    fnSwCl(NULL);
    XMM_GUARD_END("cfgmgr32_ext");

    CHECK(cr1 == 0 && rlh != 0, "CM_Create_Range_List ok cr=%lu", (unsigned long)cr1);
    CHECK(cr2 == 0, "CM_Add_Range ok cr=%lu", (unsigned long)cr2);
    CHECK(cr3 != 0, "CM_Test_Range_Available overlap cr=%lu", (unsigned long)cr3);
    CHECK(cr4 == 0, "CM_Test_Range_Available free cr=%lu", (unsigned long)cr4);
    CHECK(cr5 == 0, "CM_Free_Range_List ok cr=%lu", (unsigned long)cr5);
    CHECK(cr6 != 0, "CM_Get_Log_Conf_Priority(0) rejects invalid handle");
}

static void test_setupapi_inf(void)
{
    HMODULE m = LoadLibraryA("setupapi.dll");
    CHECK(m != NULL, "setupapi.dll loaded");
    if (!m) return;

    typedef void *(WINAPI *pStInit)(void);
    typedef DWORD (WINAPI *pStAdd)(void *, const WCHAR *, DWORD);
    typedef DWORD (WINAPI *pStLook)(void *, const WCHAR *, DWORD);
    typedef void  (WINAPI *pStTrim)(void *);
    typedef void  (WINAPI *pStFree)(void *);
    typedef void *(WINAPI *pDslCreate)(void *, DWORD, UINT);
    typedef BOOL  (WINAPI *pDslDestroy)(void *);

    pStInit     fnInit = (pStInit)GetProcAddress(m, "StringTableInitialize");
    pStAdd      fnAdd  = (pStAdd)GetProcAddress(m, "StringTableAddString");
    pStLook     fnLook = (pStLook)GetProcAddress(m, "StringTableLookUpString");
    pStTrim     fnTrim = (pStTrim)GetProcAddress(m, "StringTableTrim");
    pStFree     fnFree = (pStFree)GetProcAddress(m, "StringTableDestroy");
    pDslCreate  fnDslC = (pDslCreate)GetProcAddress(m, "SetupCreateDiskSpaceListW");
    pDslDestroy fnDslD = (pDslDestroy)GetProcAddress(m, "SetupDestroyDiskSpaceList");
    CHECK(fnInit && fnAdd && fnLook && fnTrim && fnFree && fnDslC && fnDslD, "setupapi exports resolved");
    if (!fnInit || !fnAdd || !fnLook || !fnTrim || !fnFree || !fnDslC || !fnDslD) return;

    static const WCHAR kStr[] = { 'p','e','r','f','8','_','k','e','y', 0 };
    void *st = NULL, *dsl = NULL;
    DWORD id1 = (DWORD)-1, id2 = (DWORD)-1;
    BOOL dok = FALSE;
    XMM_GUARD_BEGIN();
    st = fnInit();
    if (st) {
        id1 = fnAdd(st, kStr, 1);
        id2 = fnLook(st, kStr, 1);
        fnTrim(st);
        fnFree(st);
    }
    dsl = fnDslC(NULL, 0, 0);
    if (dsl) dok = fnDslD(dsl);
    XMM_GUARD_END("setupapi_inf");

    CHECK(st != NULL && id1 != (DWORD)-1 && id1 == id2, "StringTable roundtrip id1=%lu id2=%lu", (unsigned long)id1, (unsigned long)id2);
    CHECK(dsl != NULL && dok, "SetupCreate/DestroyDiskSpaceListW ok");
}

static void test_p2_inst_ext(void)
{
    HMODULE wim = LoadLibraryA("wimgapi.dll");
    HMODULE sxs = LoadLibraryA("sxs.dll");
    CHECK(wim != NULL && sxs != NULL, "wimgapi.dll & sxs.dll loaded");

    if (wim) {
        typedef DWORD (WINAPI *pWimU32)(HANDLE);
        pWimU32 fnCnt = (pWimU32)GetProcAddress(wim, "WIMGetImageCount");
        pWimU32 fnCb  = (pWimU32)GetProcAddress(wim, "WIMGetMessageCallbackCount");
        CHECK(fnCnt && fnCb, "wimgapi exports resolved");
        if (fnCnt && fnCb) {
            DWORD c1 = 1, c2 = 1;
            XMM_GUARD_BEGIN();
            c1 = fnCnt(NULL);
            c2 = fnCb(NULL);
            XMM_GUARD_END("p2_inst_ext/wimgapi");
            CHECK(c1 == 0 && c2 == 0, "WIMGetImageCount/CallbackCount(NULL) == 0");
        }
    }
    if (sxs) {
        typedef HRESULT (WINAPI *pCreateAsm)(void **, const WCHAR *, DWORD, void *);
        pCreateAsm fnAsm = (pCreateAsm)GetProcAddress(sxs, "CreateAssemblyNameObject");
        CHECK(fnAsm != NULL, "CreateAssemblyNameObject resolved");
        if (fnAsm) {
            static const WCHAR kAsm[] = { 'T','e','s','t','A','s','m',',','v','e','r','s','i','o','n','=','"','1','.','0','.','0','.','0','"',',','t','y','p','e','=','"','w','i','n','3','2','"', 0 };
            void *obj = NULL;
            HRESULT hr = E_FAIL;
            XMM_GUARD_BEGIN();
            hr = fnAsm(&obj, kAsm, 1 /* CANOF_PARSE_DISPLAY_NAME */, NULL);
            if (SUCCEEDED(hr) && obj) {
                typedef ULONG (WINAPI *pRel)(void *);
                void **vt = *(void ***)obj;
                ((pRel)vt[2])(obj);
            }
            XMM_GUARD_END("p2_inst_ext/sxs");
            CHECK(SUCCEEDED(hr) && obj != NULL, "CreateAssemblyNameObject hr=0x%lx", (unsigned long)hr);
        }
    }
}

static void test_shell_ext(void)
{
    HMODULE ux  = LoadLibraryA("uxtheme.dll");
    HMODULE acc = LoadLibraryA("oleacc.dll");
    CHECK(ux != NULL && acc != NULL, "uxtheme.dll & oleacc.dll loaded");

    if (ux) {
        typedef HANDLE  (WINAPI *pOpenT)(HWND, const WCHAR *);
        typedef HRESULT (WINAPI *pCloseT)(HANDLE);
        typedef BOOL    (WINAPI *pActive)(void);
        pOpenT  fnOpen  = (pOpenT)GetProcAddress(ux, "OpenThemeData");
        pCloseT fnClose = (pCloseT)GetProcAddress(ux, "CloseThemeData");
        pActive fnAct   = (pActive)GetProcAddress(ux, "IsThemeActive");
        CHECK(fnOpen && fnClose && fnAct, "uxtheme exports resolved");
        if (fnOpen && fnClose && fnAct) {
            static const WCHAR kBtn[] = { 'B','u','t','t','o','n', 0 };
            BOOL act = FALSE;
            HANDLE th = NULL;
            HRESULT hr = E_FAIL;
            XMM_GUARD_BEGIN();
            act = fnAct();
            th = fnOpen(NULL, kBtn);
            if (th) hr = fnClose(th);
            XMM_GUARD_END("shell_ext/uxtheme");
            CHECK(act && th != NULL && SUCCEEDED(hr), "Open/CloseThemeData act=%d th=%p hr=0x%lx", act, th, (unsigned long)hr);
        }
    }
    if (acc) {
        typedef void (WINAPI *pVer)(DWORD *, DWORD *);
        pVer fnVer = (pVer)GetProcAddress(acc, "GetOleaccVersionInfo");
        CHECK(fnVer != NULL, "GetOleaccVersionInfo resolved");
        if (fnVer) {
            DWORD v = 0, b = 0;
            XMM_GUARD_BEGIN();
            fnVer(&v, &b);
            XMM_GUARD_END("shell_ext/oleacc");
            CHECK(v != 0, "GetOleaccVersionInfo ver=0x%lx build=0x%lx", (unsigned long)v, (unsigned long)b);
        }
    }
}

static void test_dbgeng(void)
{
    HMODULE m = LoadLibraryA("dbgeng.dll");
    CHECK(m != NULL, "dbgeng.dll loaded");
    if (!m) return;

    typedef HRESULT (WINAPI *pDebugCreate)(const GUID *, void **);
    pDebugCreate fnCreate = (pDebugCreate)GetProcAddress(m, "DebugCreate");
    CHECK(fnCreate != NULL, "DebugCreate resolved");
    if (!fnCreate) return;

    static const GUID IID_IDebugClient_t = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
    void *cli = NULL;
    typedef ULONG   (WINAPI *pRel)(void *);
    typedef HRESULT (WINAPI *pGetU32)(void *, ULONG *);
    typedef HRESULT (WINAPI *pSetU32)(void *, ULONG);

    HRESULT hr = E_FAIL;
    ULONG width = 0, mask = 0, opts = 0;
    HRESULT hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL, hr4 = E_FAIL, hr5 = E_FAIL, hr6 = E_FAIL;
    XMM_GUARD_BEGIN();
    hr = fnCreate(&IID_IDebugClient_t, &cli);
    if (SUCCEEDED(hr) && cli) {
        void **vt = *(void ***)cli;
        hr1 = ((pSetU32)vt[40])(cli, 120);
        hr2 = ((pGetU32)vt[39])(cli, &width);
        hr3 = ((pSetU32)vt[36])(cli, 0x55);
        hr4 = ((pGetU32)vt[35])(cli, &mask);
        hr5 = ((pSetU32)vt[16])(cli, 0x10);
        hr6 = ((pGetU32)vt[15])(cli, &opts);
        ((pSetU32)vt[17])(cli, 0x10);
        ((pRel)vt[2])(cli);
    }
    XMM_GUARD_END("dbgeng");

    CHECK(SUCCEEDED(hr) && cli != NULL, "DebugCreate hr=0x%lx", (unsigned long)hr);
    CHECK(SUCCEEDED(hr1) && SUCCEEDED(hr2) && width == 120, "IDebugClient OutputWidth=%lu", (unsigned long)width);
    CHECK(SUCCEEDED(hr3) && SUCCEEDED(hr4) && mask == 0x55, "IDebugClient OutputMask=0x%lx", (unsigned long)mask);
    CHECK(SUCCEEDED(hr5) && SUCCEEDED(hr6) && (opts & 0x10), "IDebugClient ProcessOptions=0x%lx", (unsigned long)opts);
}

static void test_netapi32(void)
{
    HMODULE net = LoadLibraryA("netapi32.dll");
    HMODULE srv = LoadLibraryA("srvcli.dll");
    CHECK(net != NULL && srv != NULL, "netapi32.dll & srvcli.dll loaded");
    if (!net) return;

    typedef DWORD (WINAPI *pShareEnum)(const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *pSessEnum)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, BYTE **, DWORD, DWORD *, DWORD *, DWORD *);
    typedef DWORD (WINAPI *pBufFree)(void *);

    pShareEnum fnNetSh  = (pShareEnum)GetProcAddress(net, "NetShareEnum");
    pSessEnum  fnNetSe  = (pSessEnum)GetProcAddress(net, "NetSessionEnum");
    pBufFree   fnFree   = (pBufFree)GetProcAddress(net, "NetApiBufferFree");
    pShareEnum fnLocSh  = srv ? (pShareEnum)GetProcAddress(srv, "LocalShareEnum") : NULL;
    pSessEnum  fnLocSe  = srv ? (pSessEnum)GetProcAddress(srv, "LocalSessionEnum") : NULL;
    CHECK(fnNetSh && fnNetSe && fnFree && fnLocSh && fnLocSe, "netapi32/srvcli exports resolved");
    if (!fnNetSh || !fnNetSe || !fnFree || !fnLocSh || !fnLocSe) return;

    BYTE *b1 = NULL, *b2 = NULL, *b3 = NULL, *b4 = NULL;
    DWORD r1 = 0, t1 = 0, r2 = 0, t2 = 0, r3 = 0, t3 = 0, r4 = 0, t4 = 0;
    DWORD e1 = 1, e2 = 1, e3 = 1, e4 = 1;
    XMM_GUARD_BEGIN();
    e1 = fnNetSh(NULL, 0, &b1, (DWORD)-1, &r1, &t1, NULL);
    e2 = fnLocSh(NULL, 0, &b2, (DWORD)-1, &r2, &t2, NULL);
    e3 = fnNetSe(NULL, NULL, NULL, 0, &b3, (DWORD)-1, &r3, &t3, NULL);
    e4 = fnLocSe(NULL, NULL, NULL, 0, &b4, (DWORD)-1, &r4, &t4, NULL);
    if (b1) fnFree(b1);
    if (b2) fnFree(b2);
    if (b3) fnFree(b3);
    if (b4) fnFree(b4);
    XMM_GUARD_END("netapi32");

    CHECK(e1 == 0 && e2 == 0 && e3 == 0 && e4 == 0, "Net/LocalShareEnum & SessionEnum e=%lu,%lu,%lu,%lu",
          (unsigned long)e1, (unsigned long)e2, (unsigned long)e3, (unsigned long)e4);
}

static void test_iphlpapi(void)
{
    HMODULE m = LoadLibraryA("iphlpapi.dll");
    CHECK(m != NULL, "iphlpapi.dll loaded");
    if (!m) return;

    typedef ULONG (WINAPI *pCreatePR)(USHORT, USHORT, uint64_t *);
    typedef ULONG (WINAPI *pLookupPR)(USHORT, USHORT, uint64_t *);
    typedef ULONG (WINAPI *pDeletePR)(USHORT, USHORT);
    typedef DWORD (WINAPI *pCompGuid)(DWORD, GUID *);
    typedef void  (WINAPI *pFreeMib)(void *);

    pCreatePR fnC = (pCreatePR)GetProcAddress(m, "CreatePersistentTcpPortReservation");
    pLookupPR fnL = (pLookupPR)GetProcAddress(m, "LookupPersistentTcpPortReservation");
    pDeletePR fnD = (pDeletePR)GetProcAddress(m, "DeletePersistentTcpPortReservation");
    pCompGuid fnG = (pCompGuid)GetProcAddress(m, "ConvertCompartmentIdToGuid");
    pFreeMib  fnF = (pFreeMib)GetProcAddress(m, "FreeMibTable");
    CHECK(fnC && fnL && fnD && fnG && fnF, "iphlpapi exports resolved");
    if (!fnC || !fnL || !fnD || !fnG || !fnF) return;

    USHORT port_net = (USHORT)(((42123u & 0xffu) << 8) | ((42123u >> 8) & 0xffu));
    uint64_t tok1 = 0, tok2 = 0;
    GUID g;
    memset(&g, 0, sizeof(g));
    ULONG e1 = 1, e2 = 1, e3 = 1;
    DWORD e4 = 1;
    XMM_GUARD_BEGIN();
    e1 = fnC(port_net, 2, &tok1);
    e2 = fnL(port_net, 2, &tok2);
    e3 = fnD(port_net, 2);
    e4 = fnG(1, &g);
    fnF(NULL);
    XMM_GUARD_END("iphlpapi");

    CHECK(e1 == 0 && e2 == 0 && tok1 != 0 && tok1 == tok2 && e3 == 0,
          "TcpPortReservation e=%lu,%lu,%lu tok=%llu/%llu",
          (unsigned long)e1, (unsigned long)e2, (unsigned long)e3,
          (unsigned long long)tok1, (unsigned long long)tok2);
    CHECK(e4 == 0, "ConvertCompartmentIdToGuid(1) e=%lu", (unsigned long)e4);
}

static void test_mf_ext_asf(void)
{
    HMODULE m = LoadLibraryA("mf.dll");
    CHECK(m != NULL, "mf.dll loaded");
    if (!m) return;

    typedef HRESULT (WINAPI *pCreateCI)(void **);
    typedef HRESULT (WINAPI *pCreateProf)(void **);
    pCreateCI   fnCI = (pCreateCI)GetProcAddress(m, "MFCreateASFContentInfo");
    pCreateProf fnPr = (pCreateProf)GetProcAddress(m, "MFCreateASFProfile");
    CHECK(fnCI && fnPr, "MFCreateASFContentInfo/Profile resolved");
    if (!fnCI || !fnPr) return;

    typedef ULONG   (WINAPI *pRel)(void *);
    typedef HRESULT (WINAPI *pGetProf)(void *, void **);
    typedef HRESULT (WINAPI *pSetProf)(void *, void *);
    typedef HRESULT (WINAPI *pGenPD)(void *, void **);

    void *ci = NULL, *pr = NULL, *pr2 = NULL, *pd = NULL;
    HRESULT hrCI = E_FAIL, hrPr = E_FAIL, hrSet = E_FAIL, hrGet = E_FAIL, hrPD = E_FAIL;
    XMM_GUARD_BEGIN();
    hrCI = fnCI(&ci);
    hrPr = fnPr(&pr);
    if (SUCCEEDED(hrCI) && ci && SUCCEEDED(hrPr) && pr) {
        void **vt = *(void ***)ci;
        hrSet = ((pSetProf)vt[7])(ci, pr);
        hrGet = ((pGetProf)vt[6])(ci, &pr2);
        hrPD  = ((pGenPD)vt[8])(ci, &pd);
    }
    if (pd)  ((pRel)(*(void ***)pd)[2])(pd);
    if (pr2) ((pRel)(*(void ***)pr2)[2])(pr2);
    if (pr)  ((pRel)(*(void ***)pr)[2])(pr);
    if (ci)  ((pRel)(*(void ***)ci)[2])(ci);
    XMM_GUARD_END("mf_ext_asf");

    CHECK(SUCCEEDED(hrCI) && SUCCEEDED(hrPr) && SUCCEEDED(hrSet) && SUCCEEDED(hrGet) && pr2 != NULL,
          "MF ASF ContentInfo/Profile hr=0x%lx,0x%lx,0x%lx,0x%lx",
          (unsigned long)hrCI, (unsigned long)hrPr, (unsigned long)hrSet, (unsigned long)hrGet);
    CHECK(SUCCEEDED(hrPD) || hrPD == E_INVALIDARG, "GeneratePresentationDescriptor hr=0x%lx", (unsigned long)hrPD);
}

static void test_msls31(void)
{
    HMODULE m = LoadLibraryA("msls31.dll");
    CHECK(m != NULL, "msls31.dll loaded");
    if (!m) return;

    typedef int (WINAPI *pLsDestroy)(void *);
    typedef int (WINAPI *pLsFinish)(void *, void **);
    typedef int (WINAPI *pLsFx)(void *, UINT *);

    pLsDestroy fnDes = (pLsDestroy)GetProcAddress(m, "LsDestroyContext");
    pLsFinish  fnFin = (pLsFinish)GetProcAddress(m, "LsFinishCurrentSubline");
    pLsFx      fnFx  = (pLsFx)GetProcAddress(m, "LsGetSpecialEffectsSubline");
    CHECK(fnDes && fnFin && fnFx, "msls31 exports resolved");
    if (!fnDes || !fnFin || !fnFx) return;

    void *sub = (void *)(uintptr_t)0xdeadbeef;
    UINT fx = 0;
    int r1 = 0, r2 = 0, r3 = 0;
    XMM_GUARD_BEGIN();
    r1 = fnDes((void *)(uintptr_t)0x1234);
    r2 = fnFin(NULL, &sub);
    r3 = fnFx(NULL, &fx);
    XMM_GUARD_END("msls31");

    CHECK(r1 != 0 && r2 != 0 && sub == NULL && r3 != 0, "msls31 invalid-handle checks r=%d,%d,%d", r1, r2, r3);
}

static void test_powrprof(void)
{
    HMODULE m = LoadLibraryA("powrprof.dll");
    CHECK(m != NULL, "powrprof.dll loaded");
    if (!m) return;

    typedef DWORD   (WINAPI *pGetScheme)(HANDLE, GUID **);
    typedef BOOLEAN (WINAPI *pSpindown)(UINT *, UINT *);
    typedef BOOLEAN (WINAPI *pDevOpen)(ULONG);
    typedef BOOLEAN (WINAPI *pDevClose)(void);
    typedef BOOLEAN (WINAPI *pAdmin)(void *);

    pGetScheme fnScheme = (pGetScheme)GetProcAddress(m, "PowerGetActiveScheme");
    pSpindown  fnSpin   = (pSpindown)GetProcAddress(m, "GetPwrDiskSpindownRange");
    pDevOpen   fnOpen   = (pDevOpen)GetProcAddress(m, "DevicePowerOpen");
    pDevClose  fnClose  = (pDevClose)GetProcAddress(m, "DevicePowerClose");
    pAdmin     fnAdmin  = (pAdmin)GetProcAddress(m, "IsAdminOverrideActive");
    CHECK(fnScheme && fnSpin && fnOpen && fnClose && fnAdmin, "powrprof exports resolved");
    if (!fnScheme || !fnSpin || !fnOpen || !fnClose || !fnAdmin) return;

    GUID *active = NULL;
    UINT maxv = 0, minv = 0;
    BYTE admin_buf[64];
    memset(admin_buf, 0, sizeof(admin_buf));
    DWORD e1 = 1;
    BOOLEAN b1 = FALSE, b2 = FALSE, b3 = FALSE;
    XMM_GUARD_BEGIN();
    e1 = fnScheme(NULL, &active);
    b1 = fnSpin(&maxv, &minv);
    b2 = fnOpen(0);
    b3 = fnClose();
    (void)fnAdmin(admin_buf);
    XMM_GUARD_END("powrprof");

    if (active) LocalFree(active);
    CHECK(e1 == 0 && active != NULL, "PowerGetActiveScheme e=%lu", (unsigned long)e1);
    CHECK(b1 && maxv >= minv, "GetPwrDiskSpindownRange ok min=%u max=%u", minv, maxv);
    CHECK(b2 && b3, "DevicePowerOpen/Close ok");
}

static void test_p4_doc_satellites(void)
{
    HMODULE drm = LoadLibraryA("msdrm.dll");
    HMODULE ctf = LoadLibraryA("msctfmonitor.dll");
    CHECK(drm != NULL && ctf != NULL, "msdrm.dll & msctfmonitor.dll loaded");

    if (drm) {
        typedef HRESULT (WINAPI *pReg)(BOOL);
        typedef HRESULT (WINAPI *pChk)(DWORD, UINT);
        pReg fnReg = (pReg)GetProcAddress(drm, "DRMRegisterContent");
        pChk fnChk = (pChk)GetProcAddress(drm, "DRMCheckSecurity");
        CHECK(fnReg && fnChk, "msdrm exports resolved");
        if (fnReg && fnChk) {
            HRESULT hr1 = E_FAIL, hr2 = S_OK;
            XMM_GUARD_BEGIN();
            hr1 = fnReg(TRUE);
            hr2 = fnChk(0, 0);
            XMM_GUARD_END("p4_doc_satellites/msdrm");
            CHECK(SUCCEEDED(hr1), "DRMRegisterContent hr=0x%lx", (unsigned long)hr1);
            CHECK(FAILED(hr2), "DRMCheckSecurity(0) fails cleanly hr=0x%lx", (unsigned long)hr2);
        }
    }
    if (ctf) {
        typedef HRESULT (WINAPI *pInit)(DWORD);
        typedef HRESULT (WINAPI *pUninit)(void);
        typedef HRESULT (WINAPI *pCan)(void);
        pInit   fnInit = (pInit)GetProcAddress(ctf, "InitLocalMsCtfMonitor");
        pUninit fnUn   = (pUninit)GetProcAddress(ctf, "UnInitLocalMsCtfMonitor");
        pCan    fnCan  = (pCan)GetProcAddress(ctf, "DllCanUnloadNow");
        CHECK(fnInit && fnUn && fnCan, "msctfmonitor exports resolved");
        if (fnInit && fnUn && fnCan) {
            HRESULT hr1 = E_FAIL, hr2 = E_FAIL, hr3 = E_FAIL, hr4 = E_FAIL;
            XMM_GUARD_BEGIN();
            hr1 = fnInit(0);
            hr2 = fnCan();
            hr3 = fnUn();
            hr4 = fnCan();
            XMM_GUARD_END("p4_doc_satellites/msctfmonitor");
            CHECK(SUCCEEDED(hr1) && hr2 == S_FALSE && SUCCEEDED(hr3) && hr4 == S_OK,
                  "MsCtfMonitor refcount hr=0x%lx,0x%lx,0x%lx,0x%lx",
                  (unsigned long)hr1, (unsigned long)hr2, (unsigned long)hr3, (unsigned long)hr4);
        }
    }
}

static void test_security(void)
{
    HANDLE tok = NULL;
    BYTE buf[512];
    DWORD elev = 0, needed = 0;
    BOOL ok1 = FALSE, ok2 = FALSE, ok3 = FALSE, ok4 = FALSE;
    XMM_GUARD_BEGIN();
    ok1 = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok);
    if (ok1) {
        ok2 = GetTokenInformation(tok, TokenUser, buf, sizeof(buf), &needed);
        ok3 = GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &needed);
    }
    ok4 = RevertToSelf();
    if (tok) CloseHandle(tok);
    XMM_GUARD_END("security");

    CHECK(ok1 && tok != NULL && ok2 && ok3 && ok4, "security OpenProcessToken/GetTokenInformation/RevertToSelf ok=%d,%d,%d,%d", ok1, ok2, ok3, ok4);
}

static DWORD WINAPI stress_worker(LPVOID arg)
{
    int tid = (int)(intptr_t)arg;
    HMODULE cfg = GetModuleHandleA("cfgmgr32.dll");
    HMODULE stp = GetModuleHandleA("setupapi.dll");
    HMODULE pwr = GetModuleHandleA("powrprof.dll");

    typedef DWORD (WINAPI *pCreateRL)(DWORD_PTR *, ULONG);
    typedef DWORD (WINAPI *pAddR)(DWORDLONG, DWORDLONG, DWORD_PTR, ULONG);
    typedef DWORD (WINAPI *pFreeRL)(DWORD_PTR, ULONG);
    typedef void *(WINAPI *pStInit)(void);
    typedef DWORD (WINAPI *pStAdd)(void *, const WCHAR *, DWORD);
    typedef void  (WINAPI *pStFree)(void *);
    typedef BOOLEAN (WINAPI *pSpindown)(UINT *, UINT *);

    pCreateRL fnCRL = cfg ? (pCreateRL)GetProcAddress(cfg, "CM_Create_Range_List") : NULL;
    pAddR     fnAR  = cfg ? (pAddR)GetProcAddress(cfg, "CM_Add_Range") : NULL;
    pFreeRL   fnFRL = cfg ? (pFreeRL)GetProcAddress(cfg, "CM_Free_Range_List") : NULL;
    pStInit   fnSI  = stp ? (pStInit)GetProcAddress(stp, "StringTableInitialize") : NULL;
    pStAdd    fnSA  = stp ? (pStAdd)GetProcAddress(stp, "StringTableAddString") : NULL;
    pStFree   fnSF  = stp ? (pStFree)GetProcAddress(stp, "StringTableDestroy") : NULL;
    pSpindown fnSp  = pwr ? (pSpindown)GetProcAddress(pwr, "GetPwrDiskSpindownRange") : NULL;

    WCHAR key[16] = { 't', (WCHAR)('0' + tid), 0 };
    for (int i = 0; i < 64; i++) {
        XMM_GUARD_BEGIN();
        if (fnCRL && fnAR && fnFRL) {
            DWORD_PTR rlh = 0;
            if (fnCRL(&rlh, 0) == 0) {
                fnAR((DWORDLONG)i * 0x100, (DWORDLONG)i * 0x100 + 0x7f, rlh, 0);
                fnFRL(rlh, 0);
            }
        }
        if (fnSI && fnSA && fnSF) {
            void *st = fnSI();
            if (st) { fnSA(st, key, 1); fnSF(st); }
        }
        if (fnSp) {
            UINT mx = 0, mn = 0;
            fnSp(&mx, &mn);
        }
        HANDLE tok = NULL;
        if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
            DWORD elev = 0, got = 0;
            GetTokenInformation(tok, TokenElevation, &elev, sizeof(elev), &got);
            CloseHandle(tok);
        }
        XMM_GUARD_END("stress_worker");
    }
    return 0;
}

int main(void)
{
    test_cfgmgr32_ext();
    test_setupapi_inf();
    test_p2_inst_ext();
    test_shell_ext();
    test_dbgeng();
    test_netapi32();
    test_iphlpapi();
    test_mf_ext_asf();
    test_msls31();
    test_powrprof();
    test_p4_doc_satellites();
    test_security();

    HANDLE th[4];
    for (int i = 0; i < 4; i++) {
        th[i] = CreateThread(NULL, 0, stress_worker, (LPVOID)(intptr_t)i, 0, NULL);
        CHECK(th[i] != NULL, "CreateThread(%d)", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 30000);
    for (int i = 0; i < 4; i++) if (th[i]) CloseHandle(th[i]);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF8_1440 FAILED (%ld/%ld checks failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF8_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
