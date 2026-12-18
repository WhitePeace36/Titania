/*
 * Wave 1159: P2 stub burndown regression test across:
 *   - coremessaging.dll   (12 un-stubbed exports)
 *   - twinapi.appcore.dll (1 un-stubbed export: ValidateSystemShutdown)
 *   - netapi32.dll        (31 un-stubbed exports)
 *   - bluetoothapis.dll   (40 un-stubbed exports)
 *   - cryptui.dll         (4 un-stubbed exports)
 *   - newdev.dll          (3 un-stubbed exports)
 *
 * Tests authentic success, failure, misuse, and guest-memory probing paths
 * on both x86_64 and i386 ABIs.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static void *gpa(HMODULE m, const char *name)
{
    void *p = (void *)GetProcAddress(m, name);
    CHECK(p != NULL, "GetProcAddress(%s) == NULL", name);
    return p;
}

/* ---- 1. coremessaging.dll (12) + twinapi.appcore.dll (1) ---- */
static void test_coremessaging_and_twinapi(void *noaccess, void *ro_page)
{
    HMODULE cm = LoadLibraryA("coremessaging.dll");
    CHECK(cm != NULL, "LoadLibrary(coremessaging.dll)");
    if (cm) {
        typedef HRESULT (__cdecl *call_fn_t)(void *, int, int);
        static const char *const nonnull_calls[] = {
            "CoreUICallComputeMaximumMessageSize",
            "CoreUICallCreateConversationHost",
            "CoreUICallCreateEndpointHost",
            "CoreUICallCreateEndpointHostWithSendPriority",
            "CoreUICallGetAddressOfParameterInBuffer",
            "CoreUICallReceive",
            "CoreUICallSendVaList",
        };
        DWORD dummy_host[4] = { 1, 2, 3, 4 };
        for (size_t i = 0; i < sizeof(nonnull_calls) / sizeof(nonnull_calls[0]); i++) {
            call_fn_t fn = (call_fn_t)gpa(cm, nonnull_calls[i]);
            if (!fn) continue;
            CHECK(fn(NULL, 1, 2) == E_INVALIDARG, "%s(NULL) != E_INVALIDARG", nonnull_calls[i]);
            CHECK(fn(noaccess, 1, 2) == E_POINTER, "%s(noaccess) != E_POINTER", nonnull_calls[i]);
            CHECK(fn(dummy_host, 1, 2) == E_NOTIMPL, "%s(valid) != E_NOTIMPL", nonnull_calls[i]);
        }
        call_fn_t pSend = (call_fn_t)gpa(cm, "CoreUICallSend");
        if (pSend) {
            CHECK(pSend(NULL, 1, 2) == E_NOTIMPL, "CoreUICallSend(NULL) != E_NOTIMPL");
            CHECK(pSend(noaccess, 1, 2) == E_POINTER, "CoreUICallSend(noaccess) != E_POINTER");
            CHECK(pSend(dummy_host, 1, 2) == E_NOTIMPL, "CoreUICallSend(valid) != E_NOTIMPL");
        }

        typedef HRESULT (WINAPI *cfg_ui_t)(DWORD);
        cfg_ui_t pCfg = (cfg_ui_t)gpa(cm, "CoreUIConfigureUserIntegration");
        if (pCfg) {
            CHECK(pCfg(0) == S_OK, "CoreUIConfigureUserIntegration(0)");
            CHECK(pCfg(1) == S_OK, "CoreUIConfigureUserIntegration(1)");
            CHECK(pCfg(0xFFFF0000u) == E_INVALIDARG, "CoreUIConfigureUserIntegration(bad)");
        }

        typedef HRESULT (WINAPI *init_ts_t)(void *, void *, void *);
        init_ts_t pInitTs = (init_ts_t)gpa(cm, "CoreUIInitializeTestService");
        if (pInitTs) {
            void *out = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(pInitTs(NULL, NULL, NULL) == E_NOTIMPL, "CoreUIInitializeTestService(NULLs)");
            CHECK(pInitTs(NULL, NULL, ro_page) == E_POINTER, "CoreUIInitializeTestService(ro out)");
            CHECK(pInitTs(noaccess, NULL, &out) == E_INVALIDARG && out == NULL,
                  "CoreUIInitializeTestService(noaccess a1)");
            out = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(pInitTs(L"test", noaccess, &out) == E_INVALIDARG && out == NULL,
                  "CoreUIInitializeTestService(noaccess a2)");
            out = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(pInitTs(L"test", dummy_host, &out) == E_NOTIMPL && out == NULL,
                  "CoreUIInitializeTestService(valid)");
        }

        typedef HRESULT (WINAPI *route_ts_t)(void *, void *);
        route_ts_t pRoute = (route_ts_t)gpa(cm, "CoreUIRouteToTestRegistrar");
        if (pRoute) {
            void *out = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(pRoute(NULL, ro_page) == E_POINTER, "CoreUIRouteToTestRegistrar(ro out)");
            CHECK(pRoute(noaccess, &out) == E_INVALIDARG && out == NULL,
                  "CoreUIRouteToTestRegistrar(noaccess a1)");
            out = (void *)(uintptr_t)0xdeadbeefu;
            CHECK(pRoute(L"ep", &out) == E_NOTIMPL && out == NULL,
                  "CoreUIRouteToTestRegistrar(valid)");
        }

        typedef void (WINAPI *push_g_t)(void *);
        push_g_t pPush = (push_g_t)gpa(cm, "SvchostPushServiceGlobals");
        if (pPush) {
            void *fake_globals = (void *)(uintptr_t)0x1234;
            pPush(&fake_globals);
            pPush(noaccess);
            pPush(NULL);
        }
        FreeLibrary(cm);
    }

    HMODULE ta = LoadLibraryA("twinapi.appcore.dll");
    CHECK(ta != NULL, "LoadLibrary(twinapi.appcore.dll)");
    if (ta) {
        typedef HRESULT (WINAPI *val_shut_t)(DWORD);
        val_shut_t pVal = (val_shut_t)gpa(ta, "ValidateSystemShutdown");
        if (pVal) {
            CHECK(pVal(0) == S_OK, "ValidateSystemShutdown(0)");
            CHECK(pVal(0x00000001u) == S_OK, "ValidateSystemShutdown(EWX_SHUTDOWN)");
            CHECK(pVal(0x80000000u) == E_INVALIDARG, "ValidateSystemShutdown(0x80000000)");
            CHECK(pVal(0x00000100u) == E_INVALIDARG, "ValidateSystemShutdown(0x100)");
        }
        FreeLibrary(ta);
    }
}

/* ---- 2. netapi32.dll (31 exports) ---- */
static void test_netapi32(void *noaccess, void *ro_page)
{
    HMODULE na = LoadLibraryA("netapi32.dll");
    CHECK(na != NULL, "LoadLibrary(netapi32.dll)");
    if (!na) return;

    /* Debug / diagnostic helpers (4) */
    typedef void (WINAPI *assert_t)(LPCSTR, LPCSTR, DWORD, LPCSTR);
    typedef void (WINAPI *disp_t)(DWORD, LPVOID);
    typedef void (__cdecl *dbg_t)(LPCSTR, ...);
    typedef void (WINAPI *hex_t)(LPBYTE, DWORD);
    assert_t pAssert = (assert_t)gpa(na, "NetpAssertFailed");
    disp_t pDisp = (disp_t)gpa(na, "NetpDbgDisplayServerInfo");
    dbg_t pDbg = (dbg_t)gpa(na, "NetpDbgPrint");
    hex_t pHex = (hex_t)gpa(na, "NetpHexDump");
    if (pAssert) {
        pAssert(NULL, NULL, 0, NULL);
        pAssert((LPCSTR)noaccess, (LPCSTR)noaccess, 42, "msg");
        pAssert("x != 0", "test.c", 1159, "wave1159 check");
    }
    if (pDisp) {
        struct { DWORD platform; LPWSTR name; } si100 = { 500, (LPWSTR)L"TESTSRV" };
        pDisp(100, NULL);
        pDisp(999, &si100);
        pDisp(100, noaccess);
        pDisp(100, &si100);
    }
    if (pDbg) {
        pDbg(NULL);
        pDbg((LPCSTR)noaccess);
        pDbg("wave1159 dbg %d\n", 1159);
    }
    if (pHex) {
        BYTE sample[20];
        memset(sample, 0xA5, sizeof(sample));
        pHex(NULL, 16);
        pHex(sample, 0);
        pHex((LPBYTE)noaccess, 16);
        pHex(sample, sizeof(sample));
    }

    /* I_NetDatabaseRedo (1) */
    typedef LONG (WINAPI *db_redo_t)(LPCWSTR, LPCWSTR, LPVOID, LPVOID, LPVOID, DWORD, LPVOID);
    db_redo_t pRedo = (db_redo_t)gpa(na, "I_NetDatabaseRedo");
    if (pRedo) {
        BYTE auth[12] = { 1 }, rauth[12] = { 0xFF }, logent[8] = { 2 };
        void *retbuf = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(pRedo(NULL, L"PC1", auth, rauth, logent, sizeof(logent), NULL) == (LONG)0xC000000Du,
              "I_NetDatabaseRedo NULL retbuf");
        CHECK(pRedo(NULL, L"PC1", auth, rauth, logent, sizeof(logent), ro_page) == (LONG)0xC0000005u,
              "I_NetDatabaseRedo ro retbuf");
        CHECK(pRedo(NULL, NULL, auth, rauth, logent, sizeof(logent), &retbuf) == (LONG)0xC000000Du && retbuf == NULL,
              "I_NetDatabaseRedo NULL comp");
        retbuf = (void *)(uintptr_t)0xdeadbeefu;
        rauth[0] = 0x55;
        CHECK(pRedo(L"\\\\PDC", L"PC1", auth, rauth, logent, sizeof(logent), &retbuf) == (LONG)0xC00000BBu &&
              retbuf == NULL && rauth[0] == 0, "I_NetDatabaseRedo valid");
    }

    /* I_NetDfs* (7) */
    GUID uid = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    WCHAR short_pfx[32] = { 0 };
    typedef DWORD (WINAPI *dfs_ce_t)(LPCWSTR, LPVOID, LPCWSTR, DWORD, DWORD, LPVOID);
    typedef DWORD (WINAPI *dfs_cp_t)(LPCWSTR, LPCWSTR, LPVOID, LPCWSTR, LPCWSTR, LPVOID, DWORD);
    typedef DWORD (WINAPI *dfs_de_t)(LPCWSTR, LPVOID, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *dfs_dp_t)(LPCWSTR, LPVOID, LPCWSTR);
    dfs_ce_t pDfsCE = (dfs_ce_t)gpa(na, "I_NetDfsCreateExitPoint");
    dfs_cp_t pDfsCP = (dfs_cp_t)gpa(na, "I_NetDfsCreateLocalPartition");
    dfs_de_t pDfsDE = (dfs_de_t)gpa(na, "I_NetDfsDeleteExitPoint");
    dfs_dp_t pDfsDP = (dfs_dp_t)gpa(na, "I_NetDfsDeleteLocalPartition");
    dfs_dp_t pDfsMP = (dfs_dp_t)gpa(na, "I_NetDfsModifyPrefix");
    dfs_de_t pDfsSV = (dfs_de_t)gpa(na, "I_NetDfsSetLocalVolumeState");
    dfs_dp_t pDfsSI = (dfs_dp_t)gpa(na, "I_NetDfsSetServerInfo");
    if (pDfsCE) {
        CHECK(pDfsCE(NULL, &uid, NULL, 1, 32, short_pfx) == ERROR_INVALID_PARAMETER, "I_NetDfsCreateExitPoint NULL pfx");
        CHECK(pDfsCE(NULL, &uid, L"\\pfx", 1, 32, ro_page) == ERROR_NOACCESS, "I_NetDfsCreateExitPoint ro out");
        CHECK(pDfsCE(L"\\\\no-such-dfs-1159", &uid, L"\\pfx", 1, 32, short_pfx) == RPC_S_SERVER_UNAVAILABLE, "I_NetDfsCreateExitPoint remote");
        CHECK(pDfsCE(NULL, &uid, L"\\pfx", 1, 32, short_pfx) == ERROR_NOT_SUPPORTED, "I_NetDfsCreateExitPoint local");
    }
    if (pDfsCP) {
        CHECK(pDfsCP(NULL, NULL, &uid, L"\\pfx", NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "I_NetDfsCreateLocalPartition NULL share");
        CHECK(pDfsCP(NULL, L"share", noaccess, L"\\pfx", NULL, NULL, 0) == ERROR_NOACCESS, "I_NetDfsCreateLocalPartition bad uid");
        CHECK(pDfsCP(NULL, L"share", &uid, L"\\pfx", L"sh", NULL, 0) == ERROR_NOT_SUPPORTED, "I_NetDfsCreateLocalPartition valid");
    }
    if (pDfsDE) {
        CHECK(pDfsDE(NULL, NULL, L"\\pfx", 1) == ERROR_INVALID_PARAMETER, "I_NetDfsDeleteExitPoint NULL uid");
        CHECK(pDfsDE(NULL, &uid, L"\\pfx", 1) == ERROR_NOT_SUPPORTED, "I_NetDfsDeleteExitPoint valid");
    }
    if (pDfsDP) {
        CHECK(pDfsDP(NULL, &uid, L"") == ERROR_INVALID_PARAMETER, "I_NetDfsDeleteLocalPartition empty pfx");
        CHECK(pDfsDP(NULL, &uid, L"\\pfx") == ERROR_NOT_SUPPORTED, "I_NetDfsDeleteLocalPartition valid");
    }
    if (pDfsMP) {
        CHECK(pDfsMP(NULL, noaccess, L"\\pfx") == ERROR_NOACCESS, "I_NetDfsModifyPrefix bad uid");
        CHECK(pDfsMP(NULL, &uid, L"\\pfx") == ERROR_NOT_SUPPORTED, "I_NetDfsModifyPrefix valid");
    }
    if (pDfsSV) {
        CHECK(pDfsSV(NULL, &uid, L"\\pfx", 0) == ERROR_INVALID_PARAMETER, "I_NetDfsSetLocalVolumeState state=0");
        CHECK(pDfsSV(NULL, &uid, L"\\pfx", 1) == ERROR_NOT_SUPPORTED, "I_NetDfsSetLocalVolumeState valid");
    }
    if (pDfsSI) {
        CHECK(pDfsSI(NULL, &uid, NULL) == ERROR_INVALID_PARAMETER, "I_NetDfsSetServerInfo NULL pfx");
        CHECK(pDfsSI(NULL, &uid, L"\\pfx") == ERROR_NOT_SUPPORTED, "I_NetDfsSetServerInfo valid");
    }

    /* I_NetLogon* & I_NetServer* (7) */
    typedef LONG  (WINAPI *sam_lo_t)(LPCWSTR, LPCWSTR, LPVOID, LPVOID, DWORD, LPVOID);
    typedef DWORD (WINAPI *uas_lo_t)(LPCWSTR, LPCWSTR, LPVOID);
    typedef LONG  (WINAPI *srv_a1_t)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID);
    typedef LONG  (WINAPI *srv_a2_t)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID, LPDWORD);
    typedef LONG  (WINAPI *srv_pw_t)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID, LPVOID);
    typedef LONG  (WINAPI *srv_rc_t)(LPCWSTR, LPCWSTR, LPVOID, LPVOID);
    sam_lo_t pSamLo = (sam_lo_t)gpa(na, "I_NetLogonSamLogoff");
    uas_lo_t pUasLo = (uas_lo_t)gpa(na, "I_NetLogonUasLogoff");
    uas_lo_t pUasLi = (uas_lo_t)gpa(na, "I_NetLogonUasLogon");
    srv_a1_t pSrvA1 = (srv_a1_t)gpa(na, "I_NetServerAuthenticate");
    srv_a2_t pSrvA2 = (srv_a2_t)gpa(na, "I_NetServerAuthenticate2");
    srv_pw_t pSrvPw = (srv_pw_t)gpa(na, "I_NetServerPasswordSet");
    srv_rc_t pSrvRc = (srv_rc_t)gpa(na, "I_NetServerReqChallenge");
    {
        BYTE a12[12] = { 1 }, ra12[12] = { 0xCC }, c8[8] = { 2 }, s8[8] = { 0xDD }, pw16[16] = { 3 };
        void *linfo = &c8;
        DWORD neg = 0;
        if (pSamLo) {
            CHECK(pSamLo(NULL, NULL, a12, ra12, 2, linfo) == (LONG)0xC000000Du, "I_NetLogonSamLogoff NULL comp");
            CHECK(pSamLo(NULL, L"PC1", a12, ra12, 99, linfo) == (LONG)0xC000000Du, "I_NetLogonSamLogoff bad level");
            CHECK(pSamLo(NULL, L"PC1", a12, ro_page, 2, linfo) == (LONG)0xC0000005u, "I_NetLogonSamLogoff ro rauth");
            ra12[0] = 0xCC;
            CHECK(pSamLo(NULL, L"PC1", a12, ra12, 2, linfo) == (LONG)0xC000005Eu && ra12[0] == 0,
                  "I_NetLogonSamLogoff valid");
        }
        if (pUasLo) {
            CHECK(pUasLo(NULL, NULL, (LPVOID)L"WK") == ERROR_INVALID_PARAMETER, "I_NetLogonUasLogoff NULL user");
            CHECK(pUasLo(NULL, L"u", (LPVOID)L"WK") == ERROR_NO_LOGON_SERVERS, "I_NetLogonUasLogoff valid");
        }
        if (pUasLi) {
            CHECK(pUasLi(NULL, L"u", NULL) == ERROR_INVALID_PARAMETER, "I_NetLogonUasLogon NULL wksta");
            CHECK(pUasLi(NULL, L"u", (LPVOID)L"WK") == ERROR_NO_LOGON_SERVERS, "I_NetLogonUasLogon valid");
        }
        if (pSrvA1) {
            CHECK(pSrvA1(NULL, L"PC1$", 2, L"PC1", c8, ro_page) == (LONG)0xC0000005u, "I_NetServerAuthenticate ro");
            CHECK(pSrvA1(NULL, L"PC1$", 99, L"PC1", c8, s8) == (LONG)0xC000000Du, "I_NetServerAuthenticate bad type");
            s8[0] = 0xDD;
            CHECK(pSrvA1(NULL, L"PC1$", 2, L"PC1", c8, s8) == (LONG)0xC000005Eu && s8[0] == 0,
                  "I_NetServerAuthenticate valid");
        }
        if (pSrvA2) {
            CHECK(pSrvA2(NULL, L"PC1$", 2, L"PC1", c8, s8, NULL) == (LONG)0xC000000Du, "I_NetServerAuthenticate2 NULL neg");
            CHECK(pSrvA2(NULL, L"PC1$", 2, L"PC1", c8, s8, (LPDWORD)ro_page) == (LONG)0xC0000005u, "I_NetServerAuthenticate2 ro neg");
            CHECK(pSrvA2(NULL, L"PC1$", 2, L"PC1", c8, s8, &neg) == (LONG)0xC000005Eu, "I_NetServerAuthenticate2 valid");
        }
        if (pSrvPw) {
            CHECK(pSrvPw(NULL, L"PC1$", 2, L"PC1", a12, ra12, NULL) == (LONG)0xC000000Du, "I_NetServerPasswordSet NULL pw");
            ra12[0] = 0xCC;
            CHECK(pSrvPw(NULL, L"PC1$", 2, L"PC1", a12, ra12, pw16) == (LONG)0xC000005Eu && ra12[0] == 0,
                  "I_NetServerPasswordSet valid");
        }
        if (pSrvRc) {
            CHECK(pSrvRc(NULL, L"PC1", NULL, s8) == (LONG)0xC000000Du, "I_NetServerReqChallenge NULL cli");
            s8[0] = 0xDD;
            CHECK(pSrvRc(NULL, L"PC1", c8, s8) == (LONG)0xC000005Eu && s8[0] == 0,
                  "I_NetServerReqChallenge valid");
        }
    }

    /* NetRpl* (10) */
    {
        void *dummy_h = (void *)(uintptr_t)0x1234;
        typedef DWORD (WINAPI *rpl_close_t)(LPVOID);
        typedef DWORD (WINAPI *rpl_sec_t)(LPVOID, LPCWSTR, DWORD, DWORD);
        typedef DWORD (WINAPI *rpl_del1_t)(LPVOID, LPCWSTR);
        typedef DWORD (WINAPI *rpl_del2_t)(LPVOID, LPCWSTR, LPCWSTR);
        typedef DWORD (WINAPI *rpl_pc_t)(LPVOID, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef DWORD (WINAPI *rpl_wc_t)(LPVOID, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
        rpl_close_t pClose = (rpl_close_t)gpa(na, "NetRplClose");
        rpl_sec_t pSec = (rpl_sec_t)gpa(na, "NetRplSetSecurity");
        rpl_del1_t pAdDel = (rpl_del1_t)gpa(na, "NetRplAdapterDel");
        rpl_del2_t pBtDel = (rpl_del2_t)gpa(na, "NetRplBootDel");
        rpl_del1_t pCfDel = (rpl_del1_t)gpa(na, "NetRplConfigDel");
        rpl_pc_t pPrCln = (rpl_pc_t)gpa(na, "NetRplProfileClone");
        rpl_del1_t pPrDel = (rpl_del1_t)gpa(na, "NetRplProfileDel");
        rpl_del1_t pVnDel = (rpl_del1_t)gpa(na, "NetRplVendorDel");
        rpl_wc_t pWkCln = (rpl_wc_t)gpa(na, "NetRplWkstaClone");
        rpl_del1_t pWkDel = (rpl_del1_t)gpa(na, "NetRplWkstaDel");

        if (pClose) {
            CHECK(pClose(NULL) == ERROR_INVALID_HANDLE, "NetRplClose(NULL)");
            CHECK(pClose(dummy_h) == ERROR_INVALID_HANDLE, "NetRplClose(dummy)");
        }
        if (pSec) {
            CHECK(pSec(NULL, L"n", 0, 0) == ERROR_INVALID_HANDLE, "NetRplSetSecurity(NULL h)");
            CHECK(pSec(dummy_h, (LPCWSTR)noaccess, 0, 0) == ERROR_NOACCESS, "NetRplSetSecurity(noaccess)");
            CHECK(pSec(dummy_h, L"n", 0, 0) == 2184u, "NetRplSetSecurity(valid)");
        }
        if (pAdDel) {
            CHECK(pAdDel(dummy_h, NULL) == ERROR_INVALID_PARAMETER, "NetRplAdapterDel(NULL)");
            CHECK(pAdDel(NULL, L"a") == ERROR_INVALID_HANDLE, "NetRplAdapterDel(NULL h)");
            CHECK(pAdDel(dummy_h, L"a") == 2184u, "NetRplAdapterDel(valid)");
        }
        if (pBtDel) {
            CHECK(pBtDel(dummy_h, L"b", NULL) == ERROR_INVALID_PARAMETER, "NetRplBootDel(NULL v)");
            CHECK(pBtDel(dummy_h, L"b", L"v") == 2184u, "NetRplBootDel(valid)");
        }
        if (pCfDel) {
            CHECK(pCfDel(dummy_h, NULL) == ERROR_INVALID_PARAMETER, "NetRplConfigDel(NULL)");
            CHECK(pCfDel(dummy_h, L"c") == 2184u, "NetRplConfigDel(valid)");
        }
        if (pPrCln) {
            CHECK(pPrCln(dummy_h, L"s", NULL, NULL) == ERROR_INVALID_PARAMETER, "NetRplProfileClone(NULL dst)");
            CHECK(pPrCln(dummy_h, L"s", L"d", L"c") == 2184u, "NetRplProfileClone(valid)");
        }
        if (pPrDel) {
            CHECK(pPrDel(dummy_h, NULL) == ERROR_INVALID_PARAMETER, "NetRplProfileDel(NULL)");
            CHECK(pPrDel(dummy_h, L"p") == 2184u, "NetRplProfileDel(valid)");
        }
        if (pVnDel) {
            CHECK(pVnDel(dummy_h, NULL) == ERROR_INVALID_PARAMETER, "NetRplVendorDel(NULL)");
            CHECK(pVnDel(dummy_h, L"v") == 2184u, "NetRplVendorDel(valid)");
        }
        if (pWkCln) {
            CHECK(pWkCln(dummy_h, NULL, L"d", NULL, NULL, 0) == ERROR_INVALID_PARAMETER, "NetRplWkstaClone(NULL src)");
            CHECK(pWkCln(dummy_h, L"s", L"d", L"c", L"a", 0) == 2184u, "NetRplWkstaClone(valid)");
        }
        if (pWkDel) {
            CHECK(pWkDel(dummy_h, NULL) == ERROR_INVALID_PARAMETER, "NetRplWkstaDel(NULL)");
            CHECK(pWkDel(dummy_h, L"w") == 2184u, "NetRplWkstaDel(valid)");
        }
    }

    /* RxNet* (2) */
    {
        typedef DWORD (WINAPI *rx_del_t)(LPCWSTR, LPCWSTR);
        typedef DWORD (WINAPI *rx_pwd_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);
        rx_del_t pRxDel = (rx_del_t)gpa(na, "RxNetAccessDel");
        rx_pwd_t pRxPwd = (rx_pwd_t)gpa(na, "RxNetUserPasswordSet");
        if (pRxDel) {
            CHECK(pRxDel(NULL, NULL) == ERROR_INVALID_PARAMETER, "RxNetAccessDel(NULL)");
            CHECK(pRxDel(NULL, (LPCWSTR)noaccess) == ERROR_NOACCESS, "RxNetAccessDel(noaccess)");
            CHECK(pRxDel(L"\\\\no-such-rx-1159", L"C:\\") == RPC_S_SERVER_UNAVAILABLE, "RxNetAccessDel(remote)");
            CHECK(pRxDel(NULL, L"C:\\test") == ERROR_NOT_SUPPORTED, "RxNetAccessDel(valid)");
        }
        if (pRxPwd) {
            CHECK(pRxPwd(NULL, NULL, L"old", L"new") == ERROR_INVALID_PARAMETER, "RxNetUserPasswordSet(NULL user)");
            CHECK(pRxPwd(L"\\\\no-such-rx-1159", L"u", L"old", L"new") == RPC_S_SERVER_UNAVAILABLE, "RxNetUserPasswordSet(remote)");
            CHECK(pRxPwd(NULL, L"no_such_user_wave1159", L"old", L"new") == 2221u /* NERR_UserNotFound */,
                  "RxNetUserPasswordSet(unknown user -> NERR_UserNotFound)");
        }
    }

    FreeLibrary(na);
}

/* ---- 3. bluetoothapis.dll (40 exports) ---- */
static BOOL WINAPI dummy_bth_auth_cb(void *pvParam, void *pDevice)
{
    (void)pvParam; (void)pDevice;
    return FALSE;
}

static void test_bluetoothapis(void *noaccess, void *ro_page)
{
    HMODULE bt = LoadLibraryA("bluetoothapis.dll");
    CHECK(bt != NULL, "LoadLibrary(bluetoothapis.dll)");
    if (!bt) return;

    /* Radio & device close / enable (4) */
    typedef BOOL (WINAPI *close_t)(HANDLE);
    typedef BOOL (WINAPI *en_t)(HANDLE, BOOL);
    close_t pCloseR = (close_t)gpa(bt, "BluetoothFindRadioClose");
    close_t pCloseD = (close_t)gpa(bt, "BluetoothFindDeviceClose");
    en_t pEnDisc = (en_t)gpa(bt, "BluetoothEnableDiscovery");
    en_t pEnConn = (en_t)gpa(bt, "BluetoothEnableIncomingConnections");
    if (pCloseR) {
        SetLastError(0);
        CHECK(!pCloseR(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "BluetoothFindRadioClose(NULL)");
        SetLastError(0);
        CHECK(!pCloseR((HANDLE)(uintptr_t)0x1234) && GetLastError() == ERROR_INVALID_HANDLE, "BluetoothFindRadioClose(bad)");
    }
    if (pCloseD) {
        SetLastError(0);
        CHECK(!pCloseD(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "BluetoothFindDeviceClose(NULL)");
        SetLastError(0);
        CHECK(!pCloseD((HANDLE)(uintptr_t)0x1234) && GetLastError() == ERROR_INVALID_HANDLE, "BluetoothFindDeviceClose(bad)");
    }
    if (pEnDisc) {
        SetLastError(0);
        CHECK(!pEnDisc(NULL, FALSE) && GetLastError() == (DWORD)E_INVALIDARG, "BluetoothEnableDiscovery(NULL)");
        SetLastError(0);
        CHECK(!pEnDisc((HANDLE)(uintptr_t)0x1234, TRUE) && GetLastError() == ERROR_INVALID_HANDLE,
              "BluetoothEnableDiscovery(bad handle)");
    }
    if (pEnConn) {
        SetLastError(0);
        CHECK(!pEnConn(NULL, FALSE) && GetLastError() == (DWORD)E_INVALIDARG, "BluetoothEnableIncomingConnections(NULL)");
        SetLastError(0);
        CHECK(!pEnConn((HANDLE)(uintptr_t)0x1234, TRUE) && GetLastError() == ERROR_INVALID_HANDLE,
              "BluetoothEnableIncomingConnections(bad handle)");
    }

    /* BLUETOOTH_DEVICE_INFO layout (560 bytes on both x64 & i386) */
    BYTE dev_info[560];
    memset(dev_info, 0, sizeof(dev_info));
    *(DWORD *)dev_info = sizeof(dev_info);
    GUID svc_guid = { 0x00001101, 0, 0x1000, { 0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB } };

    /* BluetoothGetServicePnpInstance (1) */
    typedef DWORD (WINAPI *get_pnp_t)(const void *, const GUID *, ULONG, WCHAR *, DWORD *, DWORD);
    get_pnp_t pGetPnp = (get_pnp_t)gpa(bt, "BluetoothGetServicePnpInstance");
    if (pGetPnp) {
        WCHAR buf[64] = { 0 };
        DWORD cch = 64;
        CHECK(pGetPnp(NULL, &svc_guid, 0, buf, &cch, 0) == ERROR_INVALID_PARAMETER, "GetServicePnpInstance NULL dev");
        CHECK(pGetPnp(dev_info, &svc_guid, 0, buf, (DWORD *)ro_page, 0) == ERROR_INVALID_PARAMETER, "GetServicePnpInstance ro cch");
        CHECK(pGetPnp(dev_info, &svc_guid, 0, buf, &cch, 0) == ERROR_NOT_FOUND && cch == 0, "GetServicePnpInstance valid");
    }

    /* 6 SDP FindFirst/FindNext/FindClose families + ServiceEx (19) */
    struct { const char *first; const char *next; const char *close; } fams[] = {
        { "BluetoothFindFirstBrowseGroup",             "BluetoothFindNextBrowseGroup",             "BluetoothFindBrowseGroupClose" },
        { "BluetoothFindFirstClassId",                 "BluetoothFindNextClassId",                 "BluetoothFindClassIdClose" },
        { "BluetoothFindFirstProfileDescriptor",       "BluetoothFindNextProfileDescriptor",       "BluetoothFindProfileDescriptorClose" },
        { "BluetoothFindFirstProtocolDescriptorStack", "BluetoothFindNextProtocolDescriptorStack", "BluetoothFindProtocolDescriptorStackClose" },
        { "BluetoothFindFirstProtocolEntry",           "BluetoothFindNextProtocolEntry",           "BluetoothFindProtocolEntryClose" },
        { "BluetoothFindFirstService",                 "BluetoothFindNextService",                 "BluetoothFindServiceClose" },
    };
    typedef HANDLE (WINAPI *ff_t)(void *, void *);
    typedef BOOL   (WINAPI *fn_t)(HANDLE, void *);
    DWORD sp_bad[4] = { 0 };
    DWORD sp_ok[4] = { sizeof(sp_ok), 0, 0, 0 };
    DWORD out_buf[8] = { 0 };
    for (size_t i = 0; i < sizeof(fams) / sizeof(fams[0]); i++) {
        ff_t pFirst = (ff_t)gpa(bt, fams[i].first);
        fn_t pNext  = (fn_t)gpa(bt, fams[i].next);
        close_t pCl = (close_t)gpa(bt, fams[i].close);
        if (pFirst) {
            SetLastError(0);
            CHECK(pFirst(NULL, out_buf) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "%s(NULL)", fams[i].first);
            SetLastError(0);
            CHECK(pFirst(sp_bad, out_buf) == NULL && GetLastError() == ERROR_REVISION_MISMATCH, "%s(dwSize=0)", fams[i].first);
            SetLastError(0);
            CHECK(pFirst(sp_ok, ro_page) == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "%s(ro out)", fams[i].first);
            SetLastError(0);
            CHECK(pFirst(sp_ok, out_buf) == NULL && GetLastError() == ERROR_NO_MORE_ITEMS, "%s(valid)", fams[i].first);
        }
        if (pNext) {
            SetLastError(0);
            CHECK(!pNext(NULL, out_buf) && GetLastError() == ERROR_INVALID_HANDLE, "%s(NULL)", fams[i].next);
            SetLastError(0);
            CHECK(!pNext((HANDLE)(uintptr_t)0x1234, out_buf) && GetLastError() == ERROR_INVALID_HANDLE, "%s(bad)", fams[i].next);
        }
        if (pCl) {
            SetLastError(0);
            CHECK(!pCl(NULL) && GetLastError() == ERROR_INVALID_HANDLE, "%s(NULL)", fams[i].close);
            SetLastError(0);
            CHECK(!pCl((HANDLE)(uintptr_t)0x1234) && GetLastError() == ERROR_INVALID_HANDLE, "%s(bad)", fams[i].close);
        }
    }
    typedef HANDLE (WINAPI *ff_ex_t)(void *, void *, void *);
    ff_ex_t pFirstSvcEx = (ff_ex_t)gpa(bt, "BluetoothFindFirstServiceEx");
    if (pFirstSvcEx) {
        SetLastError(0);
        CHECK(pFirstSvcEx(sp_ok, out_buf, noaccess) == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "BluetoothFindFirstServiceEx(noaccess extra)");
        SetLastError(0);
        CHECK(pFirstSvcEx(sp_ok, out_buf, NULL) == NULL && GetLastError() == ERROR_NO_MORE_ITEMS,
              "BluetoothFindFirstServiceEx(valid)");
    }

    /* Internal Bthp* + InstallIncomingComPort + ShouldForceAuthentication (16) */
    DWORD d_arg = 1;
    typedef DWORD (WINAPI *c2_t)(void *, void *);
    typedef DWORD (WINAPI *c1_t)(void *);
    typedef DWORD (WINAPI *c4_t)(void *, void *, void *, void *);
    c2_t pCleanBR = (c2_t)gpa(bt, "BthpCleanupBRDeviceNode");
    c1_t pCleanLoc = (c1_t)gpa(bt, "BthpCleanupDeviceLocalServices");
    c1_t pCleanRem = (c1_t)gpa(bt, "BthpCleanupDeviceRemoteServices");
    c4_t pCleanLE = (c4_t)gpa(bt, "BthpCleanupLEDeviceNodes");
    if (pCleanBR) {
        CHECK(pCleanBR(NULL, NULL) == ERROR_INVALID_PARAMETER, "BthpCleanupBRDeviceNode(NULL)");
        CHECK(pCleanBR(&d_arg, NULL) == ERROR_NOT_FOUND, "BthpCleanupBRDeviceNode(valid)");
    }
    if (pCleanLoc) {
        CHECK(pCleanLoc(noaccess) == ERROR_INVALID_PARAMETER, "BthpCleanupDeviceLocalServices(noaccess)");
        CHECK(pCleanLoc(&d_arg) == ERROR_NOT_FOUND, "BthpCleanupDeviceLocalServices(valid)");
    }
    if (pCleanRem) {
        CHECK(pCleanRem(NULL) == ERROR_INVALID_PARAMETER, "BthpCleanupDeviceRemoteServices(NULL)");
        CHECK(pCleanRem(&d_arg) == ERROR_NOT_FOUND, "BthpCleanupDeviceRemoteServices(valid)");
    }
    if (pCleanLE) {
        CHECK(pCleanLE(NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "BthpCleanupLEDeviceNodes(NULL)");
        CHECK(pCleanLE(&d_arg, noaccess, NULL, NULL) == ERROR_INVALID_PARAMETER, "BthpCleanupLEDeviceNodes(bad a2)");
        CHECK(pCleanLE(&d_arg, NULL, NULL, NULL) == ERROR_NOT_FOUND, "BthpCleanupLEDeviceNodes(valid)");
    }

    typedef DWORD (WINAPI *en_all_t)(HANDLE, const void *);
    en_all_t pEnAll = (en_all_t)gpa(bt, "BthpEnableAllServices");
    if (pEnAll) {
        CHECK(pEnAll(NULL, NULL) == ERROR_INVALID_PARAMETER, "BthpEnableAllServices(NULL)");
        CHECK(pEnAll(INVALID_HANDLE_VALUE, dev_info) == ERROR_INVALID_HANDLE, "BthpEnableAllServices(INVALID_HANDLE)");
        CHECK(pEnAll(NULL, dev_info) == ERROR_NOT_FOUND, "BthpEnableAllServices(valid)");
    }

    typedef DWORD (WINAPI *en_cd_t)(HANDLE, BOOL, BOOL);
    en_cd_t pEnCD = (en_cd_t)gpa(bt, "BthpEnableConnectableAndDiscoverable");
    if (pEnCD) {
        CHECK(pEnCD(NULL, FALSE, TRUE) == ERROR_INVALID_PARAMETER, "BthpEnableConnectableAndDiscoverable(!conn && disc)");
        CHECK(pEnCD(NULL, TRUE, TRUE) == ERROR_NO_MORE_ITEMS, "BthpEnableConnectableAndDiscoverable(NULL)");
        CHECK(pEnCD((HANDLE)(uintptr_t)0x1234, TRUE, TRUE) == ERROR_INVALID_HANDLE, "BthpEnableConnectableAndDiscoverable(bad)");
    }

    typedef DWORD (WINAPI *en_sw_t)(BOOL);
    en_sw_t pEnSw = (en_sw_t)gpa(bt, "BthpEnableRadioSoftware");
    if (pEnSw) {
        CHECK(pEnSw(TRUE) == ERROR_NOT_SUPPORTED, "BthpEnableRadioSoftware(TRUE)");
        CHECK(pEnSw(FALSE) == ERROR_NOT_FOUND, "BthpEnableRadioSoftware(FALSE)");
    }

    c4_t pFindPnp = (c4_t)gpa(bt, "BthpFindPnpInfo");
    if (pFindPnp) {
        uint64_t addr = 0x001122334455ULL;
        void *pOut = (void *)(uintptr_t)0xdeadbeefu;
        DWORD dwOut = 0xdeadbeefu;
        CHECK(pFindPnp(&addr, &svc_guid, ro_page, &dwOut) == ERROR_INVALID_PARAMETER, "BthpFindPnpInfo(ro)");
        CHECK(pFindPnp(NULL, &svc_guid, &pOut, &dwOut) == ERROR_INVALID_PARAMETER && pOut == NULL && dwOut == 0,
              "BthpFindPnpInfo(NULL addr)");
        pOut = (void *)(uintptr_t)0xdeadbeefu;
        dwOut = 0xdeadbeefu;
        CHECK(pFindPnp(&addr, &svc_guid, &pOut, &dwOut) == ERROR_NOT_FOUND && pOut == NULL && dwOut == 0,
              "BthpFindPnpInfo(valid)");
    }

    typedef DWORD (WINAPI *gatt_cl_t)(HANDLE, ULONG);
    gatt_cl_t pGattCl = (gatt_cl_t)gpa(bt, "BthpGATTCloseSession");
    if (pGattCl) {
        CHECK(pGattCl((HANDLE)(uintptr_t)0x1234, 1) == ERROR_INVALID_PARAMETER, "BthpGATTCloseSession(bad flags)");
        CHECK(pGattCl(NULL, 0) == ERROR_INVALID_HANDLE, "BthpGATTCloseSession(NULL)");
        CHECK(pGattCl((HANDLE)(uintptr_t)0x1234, 0) == ERROR_INVALID_HANDLE, "BthpGATTCloseSession(unknown)");
    }

    /* Real SDP BthpInnerRecord & BthpNextRecord traversal */
    typedef DWORD (WINAPI *inner_t)(const void *, uintptr_t, void **);
    typedef DWORD (WINAPI *next_t)(const void *, void **);
    inner_t pInner = (inner_t)gpa(bt, "BthpInnerRecord");
    next_t pNextRec = (next_t)gpa(bt, "BthpNextRecord");
    if (pInner && pNextRec) {
        /* SDP Sequence (0x35, len=5): [UINT8 0x11 (0x08, 0x11), UINT16 0x2233 (0x09, 0x22, 0x33)] */
        BYTE sdp_seq[7] = { 0x35, 0x05, 0x08, 0x11, 0x09, 0x22, 0x33 };
        BYTE non_seq[2] = { 0x08, 0x42 };
        void *inner = NULL, *nxt1 = NULL, *nxt2 = NULL;
        CHECK(pInner(NULL, 7, &inner) == ERROR_INVALID_PARAMETER, "BthpInnerRecord(NULL)");
        CHECK(pInner(sdp_seq, 7, (void **)ro_page) == ERROR_INVALID_PARAMETER, "BthpInnerRecord(ro)");
        CHECK(pInner(non_seq, sizeof(non_seq), &inner) == ERROR_NOT_FOUND, "BthpInnerRecord(non-seq)");
        CHECK(pInner(sdp_seq, sizeof(sdp_seq), &inner) == ERROR_SUCCESS && inner == (void *)(sdp_seq + 2),
              "BthpInnerRecord(valid seq)");
        CHECK(pNextRec(NULL, &nxt1) == ERROR_INVALID_PARAMETER, "BthpNextRecord(NULL)");
        CHECK(pNextRec(inner, &nxt1) == ERROR_SUCCESS && nxt1 == (void *)(sdp_seq + 4), "BthpNextRecord(elem 1)");
        CHECK(pNextRec(nxt1, &nxt2) == ERROR_SUCCESS && nxt2 == (void *)(sdp_seq + 7), "BthpNextRecord(elem 2)");
    }

    typedef BOOL (WINAPI *is_disc_t)(HANDLE);
    is_disc_t pBthpDisc = (is_disc_t)gpa(bt, "BthpIsDiscoverable");
    if (pBthpDisc) {
        SetLastError(0);
        CHECK(!pBthpDisc(NULL) && GetLastError() == ERROR_NO_MORE_ITEMS, "BthpIsDiscoverable(NULL)");
        SetLastError(0);
        CHECK(!pBthpDisc((HANDLE)(uintptr_t)0x1234) && GetLastError() == ERROR_INVALID_HANDLE, "BthpIsDiscoverable(bad)");
    }

    typedef BOOL (WINAPI *top_sg_t)(void *, void *, void *, void *, void *, void *);
    top_sg_t pTopSg = (top_sg_t)gpa(bt, "BthpIsTopOfServiceGroup");
    if (pTopSg) {
        SetLastError(0);
        CHECK(!pTopSg(NULL, NULL, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
              "BthpIsTopOfServiceGroup(NULL)");
        SetLastError(0);
        CHECK(!pTopSg(&d_arg, &d_arg, NULL, NULL, NULL, NULL) && GetLastError() == ERROR_NOT_FOUND,
              "BthpIsTopOfServiceGroup(valid)");
    }

    /* Real BthpRegisterForAuthentication + BluetoothUnregisterAuthentication round-trip */
    typedef DWORD (WINAPI *reg_auth_t)(const void *, HANDLE *, void *, void *, void *, void *, void *);
    typedef BOOL  (WINAPI *unreg_auth_t)(HANDLE);
    reg_auth_t pRegAuth = (reg_auth_t)gpa(bt, "BthpRegisterForAuthentication");
    unreg_auth_t pUnregAuth = (unreg_auth_t)gpa(bt, "BluetoothUnregisterAuthentication");
    if (pRegAuth && pUnregAuth) {
        HANDLE hReg = NULL;
        CHECK(pRegAuth(dev_info, (HANDLE *)ro_page, (void *)dummy_bth_auth_cb, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER,
              "BthpRegisterForAuthentication(ro)");
        CHECK(pRegAuth(dev_info, &hReg, (void *)dummy_bth_auth_cb, NULL, NULL, NULL, NULL) == ERROR_SUCCESS && hReg != NULL,
              "BthpRegisterForAuthentication(valid)");
        if (hReg) CHECK(pUnregAuth(hReg) == TRUE, "BluetoothUnregisterAuthentication(hReg)");
    }

    c2_t pInstCom = (c2_t)gpa(bt, "InstallIncomingComPort");
    if (pInstCom) {
        DWORD out_port = 0;
        CHECK(pInstCom(NULL, &out_port) == ERROR_INVALID_PARAMETER, "InstallIncomingComPort(NULL)");
        CHECK(pInstCom(&d_arg, ro_page) == ERROR_INVALID_PARAMETER, "InstallIncomingComPort(ro)");
        CHECK(pInstCom(&d_arg, &out_port) == ERROR_NOT_SUPPORTED, "InstallIncomingComPort(valid)");
    }

    typedef BOOL (WINAPI *force_auth_t)(const void *);
    force_auth_t pForceAuth = (force_auth_t)gpa(bt, "ShouldForceAuthentication");
    if (pForceAuth) {
        SetLastError(0);
        CHECK(!pForceAuth(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "ShouldForceAuthentication(NULL)");
        /* Offset 16 = ulClassofDevice, Offset 28 = fAuthenticated */
        *(ULONG *)(dev_info + 16) = 0x000540u; /* HID keyboard (Major Class 0x05) */
        *(BOOL *)(dev_info + 28) = FALSE;
        CHECK(pForceAuth(dev_info) == TRUE, "ShouldForceAuthentication(unauth HID) == TRUE");
        *(BOOL *)(dev_info + 28) = TRUE;
        CHECK(pForceAuth(dev_info) == FALSE, "ShouldForceAuthentication(auth HID) == FALSE");
        *(BOOL *)(dev_info + 28) = FALSE;
        *(ULONG *)(dev_info + 16) = 0x000400u; /* Audio/Video (Major Class 0x04) */
        CHECK(pForceAuth(dev_info) == FALSE, "ShouldForceAuthentication(non-HID) == FALSE");
    }

    FreeLibrary(bt);
}

/* ---- 4. cryptui.dll (4 exports) ---- */
static void test_cryptui(void *noaccess)
{
    HMODULE cu = LoadLibraryA("cryptui.dll");
    CHECK(cu != NULL, "LoadLibrary(cryptui.dll)");
    if (!cu) return;

    typedef BOOL (WINAPI *free_sig_t)(void *, DWORD);
    typedef void (WINAPI *start_cm_t)(HWND, HINSTANCE, char *, int);
    typedef void (WINAPI *wiz_free_t)(void *);
    free_sig_t pFreeA = (free_sig_t)gpa(cu, "CryptUIFreeViewSignaturesPagesA");
    free_sig_t pFreeW = (free_sig_t)gpa(cu, "CryptUIFreeViewSignaturesPagesW");
    start_cm_t pStart = (start_cm_t)gpa(cu, "CryptUIStartCertMgr");
    wiz_free_t pWizFree = (wiz_free_t)gpa(cu, "WizardFree");

    DWORD dummy_page = 0;
    if (pFreeA) {
        CHECK(pFreeA(NULL, 0) == TRUE, "CryptUIFreeViewSignaturesPagesA(NULL, 0)");
        SetLastError(0);
        CHECK(!pFreeA(NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptUIFreeViewSignaturesPagesA(NULL, 1)");
        SetLastError(0);
        CHECK(!pFreeA(noaccess, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptUIFreeViewSignaturesPagesA(noaccess, 1)");
        CHECK(pFreeA(&dummy_page, 1) == TRUE, "CryptUIFreeViewSignaturesPagesA(valid, 1)");
    }
    if (pFreeW) {
        CHECK(pFreeW(NULL, 0) == TRUE, "CryptUIFreeViewSignaturesPagesW(NULL, 0)");
        SetLastError(0);
        CHECK(!pFreeW(NULL, 1) && GetLastError() == ERROR_INVALID_PARAMETER, "CryptUIFreeViewSignaturesPagesW(NULL, 1)");
        CHECK(pFreeW(&dummy_page, 1) == TRUE, "CryptUIFreeViewSignaturesPagesW(valid, 1)");
    }
    if (pStart) {
        SetLastError(0);
        pStart(NULL, NULL, (char *)noaccess, SW_SHOW);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "CryptUIStartCertMgr(noaccess)");
        SetLastError(0);
        pStart(NULL, NULL, (char *)"1.3.6.1.5.5.7.3.1", SW_SHOW);
        CHECK(GetLastError() == ERROR_CANCELLED, "CryptUIStartCertMgr(valid)");
    }
    if (pWizFree) {
        pWizFree(NULL);
        void *mem = LocalAlloc(LPTR, 64);
        CHECK(mem != NULL, "LocalAlloc for WizardFree");
        pWizFree(mem);
    }

    FreeLibrary(cu);
}

/* ---- 5. newdev.dll (3 exports) ---- */
static void test_newdev(void *noaccess)
{
    HMODULE nd = LoadLibraryA("newdev.dll");
    CHECK(nd != NULL, "LoadLibrary(newdev.dll)");
    if (!nd) return;

    typedef void  (WINAPI *inet_ui_t)(HWND, HINSTANCE, LPCWSTR, int);
    typedef DWORD (WINAPI *di_act_t)(HWND, HINSTANCE, LPCWSTR, int);
    inet_ui_t pInet = (inet_ui_t)gpa(nd, "DeviceInternetSettingUiW");
    di_act_t pAct   = (di_act_t)gpa(nd, "pDiDeviceInstallActionW");
    di_act_t pNotif = (di_act_t)gpa(nd, "pDiDeviceInstallNotificationW");

    if (pInet) {
        SetLastError(0);
        pInet(NULL, NULL, (LPCWSTR)noaccess, SW_SHOW);
        CHECK(GetLastError() == ERROR_INVALID_PARAMETER, "DeviceInternetSettingUiW(noaccess)");
        SetLastError(0);
        pInet(NULL, NULL, L"/s", SW_SHOW);
        DWORD e = GetLastError();
        CHECK(e == ERROR_CANCELLED || e == ERROR_ACCESS_DENIED, "DeviceInternetSettingUiW(valid) gle=%lu", (unsigned long)e);
    }
    if (pAct) {
        CHECK(pAct(NULL, NULL, NULL, SW_HIDE) == ERROR_INVALID_PARAMETER, "pDiDeviceInstallActionW(NULL)");
        CHECK(pAct(NULL, NULL, L"", SW_HIDE) == ERROR_INVALID_PARAMETER, "pDiDeviceInstallActionW(empty)");
        CHECK(pAct(NULL, NULL, (LPCWSTR)noaccess, SW_HIDE) == ERROR_INVALID_PARAMETER, "pDiDeviceInstallActionW(noaccess)");
        DWORD rc = pAct(NULL, NULL, L"PCI\\VEN_1234&DEV_5678", SW_HIDE);
        CHECK(rc == 0xE000020Bu || rc == ERROR_ACCESS_DENIED, "pDiDeviceInstallActionW(valid) rc=0x%lx", (unsigned long)rc);
    }
    if (pNotif) {
        CHECK(pNotif(NULL, NULL, NULL, SW_HIDE) == ERROR_INVALID_PARAMETER, "pDiDeviceInstallNotificationW(NULL)");
        CHECK(pNotif(NULL, NULL, L"", SW_HIDE) == ERROR_INVALID_PARAMETER, "pDiDeviceInstallNotificationW(empty)");
        CHECK(pNotif(NULL, NULL, (LPCWSTR)noaccess, SW_HIDE) == ERROR_INVALID_PARAMETER, "pDiDeviceInstallNotificationW(noaccess)");
        DWORD rc = pNotif(NULL, NULL, L"PCI\\VEN_1234&DEV_5678", SW_HIDE);
        CHECK(rc == 0xE000020Bu || rc == ERROR_ACCESS_DENIED, "pDiDeviceInstallNotificationW(valid) rc=0x%lx", (unsigned long)rc);
    }

    FreeLibrary(nd);
}

int main(void)
{
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noaccess != NULL && ro_page != NULL, "VirtualAlloc guard pages");
    if (!noaccess || !ro_page) return 1;

    test_coremessaging_and_twinapi(noaccess, ro_page);
    test_netapi32(noaccess, ro_page);
    test_bluetoothapis(noaccess, ro_page);
    test_cryptui(noaccess);
    test_newdev(noaccess);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noaccess, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "WAVE_1159 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1159 OK\n");
    return 0;
}
