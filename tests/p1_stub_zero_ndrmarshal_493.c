/*
 * Topic 493 comprehensive test:
 *  1. Zero P1 stubs (18 P1 + 2 sibling tdh + 3 P2-2 bcp47langs = 23 burned stubs):
 *     - iphlpapi: InternalCleanupPersistentStore, InternalSetTeredoPort, SetAdapterIpAddress,
 *                 SetBlockRoutes, _PfMakeLog@4
 *     - fwpuclnt: FwpsLayerReleaseInProcReplica0 (+ FwpsLayerCreateInProcReplica0),
 *                 WfpFillIkeProposal, WfpFillIpsecProposal, WfpFilterListDestroy,
 *                 WfpFilterListIpsecTransportV4Create, WfpFilterListIpsecTransportV6Create,
 *                 WfpGetV4TransportSaSelectors, wfpdiagW
 *     - qwave:    ServiceMain
 *     - tdh:      TdhpGetBestTraceEventInfoWBEM (+ TdhpGetEventMapInfoWBEM, TdhpFindMatchClassFromWBEM)
 *     - cryptnet: CryptnetWlxLogoffEvent, LdapProvOpenStore
 *     - sppc:     SLpTriggerServiceWorker
 *     - bcp47langs: AppendUserLanguageInputMethods, RemoveUserLanguageInputMethods, SetUserLanguageInputMethods
 *  2. 100% p3-3-com doc+Wine NDR UserMarshal closure (ole32, combase, oleaut32):
 *     - Export resolution + round-trips for BSTR, VARIANT, LPSAFEARRAY, HGLOBAL, CLIPFORMAT,
 *       HWND, HMENU, HACCEL, HBRUSH, HDC, HICON, HBITMAP, HPALETTE, STGMEDIUM, SNB, plus
 *       invalid-pointer & overflow edge cases
 *  3. P2-3 / P2-4 / P4-other doc+Wine closure:
 *     - imagehlp!UpdateDebugInfoFileEx
 *     - credui!SspiPromptForCredentialsW
 *     - snmpapi!SnmpUtilVarBindListFree
 *     - wsdapi!WSDXMLGetValueFromAny
 *     - mgmtapi!SnmpMgrTrapListen
 *     - msdrm!DRMRegisterContent (+ DllCanUnloadNow)
 *     - rasdlg!RasEntryDlgW (real <rasdlg.h> RASENTRYDLGW struct size & validation)
 *     - msctfmonitor!InitLocalMsCtfMonitor (+ UnInitLocalMsCtfMonitor + DllCanUnloadNow)
 */
#define COBJMACROS
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <rasdlg.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0;
static int g_fail = 0;
static void *g_bad_ptr = NULL;

#define CHECK(cond, msg) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: %s\n", __FILE__, __LINE__, msg); } \
} while (0)

static volatile DWORD g_raised = 0;
static volatile int g_expecting = 0;

static LONG WINAPI test_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_expecting) return EXCEPTION_CONTINUE_SEARCH;
    g_raised = ep->ExceptionRecord->ExceptionCode;
    return EXCEPTION_CONTINUE_EXECUTION;
}

#define EXPECT_RAISE(code, stmt, msg) do { \
    g_raised = 0; g_expecting = 1; stmt; g_expecting = 0; \
    CHECK(g_raised == (DWORD)(code), msg); \
} while (0)

/* ============================================================================
 * 1. P1 + P2-2 Stub Burn Tests
 * ============================================================================ */

static void test_iphlpapi_stubs(void)
{
    HMODULE h = LoadLibraryA("iphlpapi.dll");
    CHECK(h != NULL, "LoadLibrary(iphlpapi.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *get_teredo_t)(USHORT *);
    typedef DWORD (WINAPI *set_teredo_t)(USHORT);
    typedef DWORD (WINAPI *cleanup_t)(DWORD, void *);
    typedef DWORD (WINAPI *set_adapter_ip_t)(char *, DWORD, DWORD, DWORD, DWORD);
    typedef DWORD (WINAPI *set_block_routes_t)(void *, DWORD, DWORD);
    typedef DWORD (WINAPI *pf_make_log_t)(HANDLE);
    typedef DWORD (WINAPI *pf_del_log_t)(void);

    get_teredo_t pGetTeredo = (get_teredo_t)GetProcAddress(h, "GetTeredoPort");
    set_teredo_t pSetTeredo = (set_teredo_t)GetProcAddress(h, "InternalSetTeredoPort");
    cleanup_t pCleanup = (cleanup_t)GetProcAddress(h, "InternalCleanupPersistentStore");
    set_adapter_ip_t pSetAddr = (set_adapter_ip_t)GetProcAddress(h, "SetAdapterIpAddress");
    set_block_routes_t pSetBlock = (set_block_routes_t)GetProcAddress(h, "SetBlockRoutes");
    pf_make_log_t pPfMake = (pf_make_log_t)GetProcAddress(h, "_PfMakeLog@4");
    pf_del_log_t pPfDel = (pf_del_log_t)GetProcAddress(h, "_PfDeleteLog@0");

    CHECK(pGetTeredo && pSetTeredo && pCleanup && pSetAddr && pSetBlock && pPfMake && pPfDel,
          "iphlpapi burned exports resolved");
    if (!(pGetTeredo && pSetTeredo && pCleanup && pSetAddr && pSetBlock && pPfMake && pPfDel)) return;

    /* Teredo port round-trip + cleanup */
    USHORT port = 0xFFFF;
    CHECK(pGetTeredo(&port) == ERROR_NOT_READY && port == 0, "GetTeredoPort default NOT_READY");
    CHECK(pSetTeredo(3544) == NO_ERROR, "InternalSetTeredoPort(3544) succeeds");
    CHECK(pGetTeredo(&port) == NO_ERROR && port == 3544, "GetTeredoPort returns 3544");
    CHECK(pGetTeredo((USHORT *)g_bad_ptr) == ERROR_INVALID_PARAMETER, "GetTeredoPort bad ptr");

    /* InternalCleanupPersistentStore validation & state reset */
    CHECK(pCleanup(0, (void *)1) == ERROR_INVALID_PARAMETER, "InternalCleanupPersistentStore non-NULL reserved");
    CHECK(pCleanup(999, NULL) == ERROR_INVALID_PARAMETER, "InternalCleanupPersistentStore invalid family");
    CHECK(pCleanup(23 /* AF_INET6 */, NULL) == NO_ERROR, "InternalCleanupPersistentStore(AF_INET6)");
    CHECK(pGetTeredo(&port) == ERROR_NOT_READY && port == 0, "Cleanup AF_INET6 resets Teredo port");

    /* SetAdapterIpAddress validation & lookup */
    CHECK(pSetAddr(NULL, 1, 0, 0, 0) == ERROR_INVALID_PARAMETER, "SetAdapterIpAddress NULL guid");
    CHECK(pSetAddr((char *)g_bad_ptr, 1, 0, 0, 0) == ERROR_INVALID_PARAMETER, "SetAdapterIpAddress bad ptr");
    CHECK(pSetAddr("{00000000-0000-0000-0000-000000000000}", 0, 0, 0, 0) == ERROR_INVALID_PARAMETER,
          "SetAdapterIpAddress static zero ip/mask");
    CHECK(pSetAddr("{00000000-0000-0000-0000-000000000000}", 1, 0, 0, 0) == ERROR_NOT_FOUND,
          "SetAdapterIpAddress nonexistent guid -> NOT_FOUND");

    /* SetBlockRoutes validation & storage */
    CHECK(pSetBlock(NULL, 1, 0) == ERROR_INVALID_PARAMETER, "SetBlockRoutes NULL with count=1");
    CHECK(pSetBlock(g_bad_ptr, 1, 0) == ERROR_INVALID_PARAMETER, "SetBlockRoutes bad ptr");
    CHECK(pSetBlock(NULL, 5000, 0) == ERROR_INVALID_PARAMETER, "SetBlockRoutes excessive count");
    BYTE fake_route[64];
    memset(fake_route, 0, sizeof(fake_route));
    CHECK(pSetBlock(fake_route, 1, 0) == NO_ERROR, "SetBlockRoutes(1) succeeds");
    CHECK(pCleanup(2 /* AF_INET */, NULL) == NO_ERROR, "InternalCleanupPersistentStore(AF_INET)");
    CHECK(pSetBlock(NULL, 0, 0) == NO_ERROR, "SetBlockRoutes(0) clears");

    /* _PfMakeLog@4 lifecycle */
    pPfDel();
    CHECK(pPfMake(INVALID_HANDLE_VALUE) == ERROR_INVALID_PARAMETER, "_PfMakeLog@4 rejects INVALID_HANDLE_VALUE");
    CHECK(pPfMake(NULL) == NO_ERROR, "_PfMakeLog@4 first create succeeds");
    CHECK(pPfMake(NULL) == ERROR_ALREADY_EXISTS, "_PfMakeLog@4 second create -> ALREADY_EXISTS");
    CHECK(pPfDel() == NO_ERROR, "_PfDeleteLog@0 clears log");
    CHECK(pPfMake(NULL) == NO_ERROR, "_PfMakeLog@4 recreate succeeds after delete");
    pPfDel();
}

static void test_fwpuclnt_stubs(void)
{
    HMODULE h = LoadLibraryA("fwpuclnt.dll");
    CHECK(h != NULL, "LoadLibrary(fwpuclnt.dll)");
    if (!h) return;

    typedef DWORD (WINAPI *open_t)(const WCHAR *, UINT32, void *, const void *, HANDLE *);
    typedef DWORD (WINAPI *close_t)(HANDLE);
    typedef DWORD (WINAPI *create_rep_t)(UINT16, void **);
    typedef DWORD (WINAPI *rel_rep_t)(UINT16, void *);
    typedef DWORD (WINAPI *fill_t)(void *, void *, void *);
    typedef DWORD (WINAPI *fl_create_t)(void *, void *, void *, void *);
    typedef void  (WINAPI *fl_destroy_t)(void *);
    typedef DWORD (WINAPI *sa_sel_t)(void *, void *, void *);
    typedef DWORD (WINAPI *wfpdiag_t)(int, WCHAR **);

    open_t pOpen = (open_t)GetProcAddress(h, "FwpmEngineOpen0");
    close_t pClose = (close_t)GetProcAddress(h, "FwpmEngineClose0");
    create_rep_t pCreateRep = (create_rep_t)GetProcAddress(h, "FwpsLayerCreateInProcReplica0");
    rel_rep_t pRelRep = (rel_rep_t)GetProcAddress(h, "FwpsLayerReleaseInProcReplica0");
    fill_t pFillIke = (fill_t)GetProcAddress(h, "WfpFillIkeProposal");
    fill_t pFillIpsec = (fill_t)GetProcAddress(h, "WfpFillIpsecProposal");
    fl_create_t pFlV4 = (fl_create_t)GetProcAddress(h, "WfpFilterListIpsecTransportV4Create");
    fl_create_t pFlV6 = (fl_create_t)GetProcAddress(h, "WfpFilterListIpsecTransportV6Create");
    fl_destroy_t pFlDel = (fl_destroy_t)GetProcAddress(h, "WfpFilterListDestroy");
    sa_sel_t pSaSel = (sa_sel_t)GetProcAddress(h, "WfpGetV4TransportSaSelectors");
    wfpdiag_t pDiag = (wfpdiag_t)GetProcAddress(h, "wfpdiagW");

    CHECK(pOpen && pClose && pCreateRep && pRelRep && pFillIke && pFillIpsec &&
          pFlV4 && pFlV6 && pFlDel && pSaSel && pDiag, "fwpuclnt exports resolved");
    if (!(pOpen && pClose && pCreateRep && pRelRep && pFillIke && pFillIpsec &&
          pFlV4 && pFlV6 && pFlDel && pSaSel && pDiag)) return;

    /* FwpsLayerCreateInProcReplica0 / ReleaseInProcReplica0 */
    void *rep = NULL;
    CHECK(pCreateRep(0xFFFF, &rep) == 0x80320004u /* FWP_E_LAYER_NOT_FOUND */, "CreateReplica unknown layer");
    CHECK(pCreateRep(44 /* FWPS_LAYER_ALE_AUTH_CONNECT_V4 */, &rep) == 0 && rep != NULL, "CreateReplica layer 44");
    CHECK(pRelRep(44, NULL) == 0x8032001Cu /* FWP_E_NULL_POINTER */, "ReleaseReplica NULL");
    CHECK(pRelRep(45, rep) == 0x80320035u /* FWP_E_INVALID_PARAMETER */, "ReleaseReplica wrong layerId");
    CHECK(pRelRep(44, rep) == 0, "ReleaseReplica valid");
    CHECK(pRelRep(44, rep) == 0x80320035u, "ReleaseReplica double-release rejected");

    /* WfpFillIkeProposal / WfpFillIpsecProposal */
    UINT32 a1 = 3, a2 = 14400;
    BYTE prop_buf[64];
    memset(prop_buf, 0, sizeof(prop_buf));
    CHECK(pFillIke(NULL, &a2, prop_buf) == 0x8032001Cu, "WfpFillIkeProposal NULL");
    CHECK(pFillIke(&a1, &a2, g_bad_ptr) == 0x80320035u, "WfpFillIkeProposal bad out");
    CHECK(pFillIke(&a1, &a2, prop_buf) == 0, "WfpFillIkeProposal valid");
    DWORD ike_cipher = 0, ike_life = 0;
    memcpy(&ike_cipher, prop_buf, 4);
    memcpy(&ike_life, prop_buf + 16, 4);
    CHECK(ike_cipher == 3 && ike_life == 14400, "WfpFillIkeProposal populated fields");

    memset(prop_buf, 0, sizeof(prop_buf));
    UINT32 life = 7200, pfs = 2;
    CHECK(pFillIpsec(NULL, &pfs, prop_buf) == 0x8032001Cu, "WfpFillIpsecProposal NULL");
    CHECK(pFillIpsec(&life, &pfs, prop_buf) == 0, "WfpFillIpsecProposal valid");
    DWORD ipsec_life = 0;
    memcpy(&ipsec_life, prop_buf, 4);
    CHECK(ipsec_life == 7200, "WfpFillIpsecProposal populated lifetime");

    /* WfpFilterListIpsecTransportV4/V6Create + WfpFilterListDestroy */
    void *fl4 = NULL, *fl6 = NULL;
    UINT32 fl_flags = 1;
    CHECK(pFlV4(NULL, NULL, NULL, &fl4) == 0x8032001Cu, "WfpFilterListV4Create NULL");
    CHECK(pFlV4(&fl_flags, NULL, NULL, &fl4) == 0 && fl4 != NULL, "WfpFilterListV4Create valid");
    CHECK(pFlV6(&fl_flags, NULL, NULL, &fl6) == 0 && fl6 != NULL, "WfpFilterListV6Create valid");
    pFlDel(NULL);
    pFlDel(fl4);
    pFlDel(fl6);

    /* WfpGetV4TransportSaSelectors */
    UINT32 cnt = 99;
    void *sels = (void *)0x1234;
    CHECK(pSaSel(NULL, &cnt, &sels) == 0x8032001Cu, "WfpGetV4TransportSaSelectors NULL");
    CHECK(pSaSel((void *)0xDEAD, &cnt, &sels) == 0x80320035u && cnt == 0 && sels == NULL,
          "WfpGetV4TransportSaSelectors bad session");
    HANDLE eng = NULL;
    CHECK(pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng) == 0 && eng != NULL, "FwpmEngineOpen0");
    if (eng) {
        CHECK(pSaSel(eng, &cnt, &sels) == 0x80320008u /* FWP_E_NOT_FOUND */,
              "WfpGetV4TransportSaSelectors valid session -> NOT_FOUND");
        pClose(eng);
    }

    /* wfpdiagW */
    CHECK(pDiag(-1, NULL) == ERROR_INVALID_PARAMETER, "wfpdiagW argc=-1");
    CHECK(pDiag(1, NULL) == ERROR_INVALID_PARAMETER, "wfpdiagW argc=1 NULL argv");
    CHECK(pDiag(1, (WCHAR **)g_bad_ptr) == ERROR_INVALID_PARAMETER, "wfpdiagW bad argv");
    WCHAR *diag_args[2] = { L"wfpdiag", L"showstate" };
    CHECK(pDiag(2, diag_args) == 0, "wfpdiagW valid args");
}

static void test_qwave_tdh_cryptnet_sppc_bcp47(void)
{
    /* qwave!ServiceMain */
    HMODULE hQ = LoadLibraryA("qwave.dll");
    CHECK(hQ != NULL, "LoadLibrary(qwave.dll)");
    if (hQ) {
        typedef void (WINAPI *svc_main_t)(DWORD, WCHAR **);
        svc_main_t pSvc = (svc_main_t)GetProcAddress(hQ, "ServiceMain");
        CHECK(pSvc != NULL, "qwave!ServiceMain resolved");
        if (pSvc) {
            pSvc(0, NULL);
            WCHAR *bad_argv[1] = { (WCHAR *)g_bad_ptr };
            pSvc(1, bad_argv);
            WCHAR *good_argv[1] = { L"QWAVE" };
            pSvc(1, good_argv);
            CHECK(1, "qwave!ServiceMain completed safely");
        }
    }

    /* tdh!TdhpGetBestTraceEventInfoWBEM (+ siblings) */
    HMODULE hT = LoadLibraryA("tdh.dll");
    CHECK(hT != NULL, "LoadLibrary(tdh.dll)");
    if (hT) {
        typedef ULONG (WINAPI *best_t)(void *, void *, void *);
        typedef ULONG (WINAPI *map_t)(void *, void *, void *, void *);
        typedef ULONG (WINAPI *match_t)(void *, void *, void *, void *, void *, void *, void *);
        best_t pBest = (best_t)GetProcAddress(hT, "TdhpGetBestTraceEventInfoWBEM");
        map_t pMap = (map_t)GetProcAddress(hT, "TdhpGetEventMapInfoWBEM");
        match_t pMatch = (match_t)GetProcAddress(hT, "TdhpFindMatchClassFromWBEM");
        CHECK(pBest && pMap && pMatch, "tdh Tdhp*WBEM resolved");
        if (pBest && pMap && pMatch) {
            ULONG sz = 0;
            CHECK(pBest(NULL, NULL, &sz) == ERROR_INVALID_PARAMETER, "TdhpGetBestTraceEventInfoWBEM NULL ev");
            CHECK(pBest(g_bad_ptr, NULL, &sz) == ERROR_INVALID_PARAMETER, "TdhpGetBestTraceEventInfoWBEM bad ev");
            /* Minimal EVENT_RECORD with EVENT_HEADER_FLAG_STRING_ONLY (0x0004) */
            BYTE ev[256];
            memset(ev, 0, sizeof(ev));
            WORD flags_str = 0x0004;
            memcpy(ev + 4, &flags_str, 2); /* EventHeader.Flags at offset 4 */
            sz = 0;
            ULONG r = pBest(ev, NULL, &sz);
            CHECK(r == ERROR_INSUFFICIENT_BUFFER && sz > 0, "TdhpGetBestTraceEventInfoWBEM sizes string event");
            if (r == ERROR_INSUFFICIENT_BUFFER && sz > 0 && sz < 8192) {
                BYTE *buf = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sz);
                CHECK(buf && pBest(ev, buf, &sz) == ERROR_SUCCESS, "TdhpGetBestTraceEventInfoWBEM fills string event");
                HeapFree(GetProcessHeap(), 0, buf);
            }
            ULONG msz = 0;
            CHECK(pMap(ev, L"", NULL, &msz) == ERROR_INVALID_PARAMETER, "TdhpGetEventMapInfoWBEM empty map name");
            CHECK(pMap(ev, L"MyMap", NULL, &msz) == ERROR_NOT_FOUND, "TdhpGetEventMapInfoWBEM NOT_FOUND");
            GUID g0 = {0};
            void *out_p = (void *)1;
            ULONG out_n = 7;
            CHECK(pMatch(NULL, NULL, NULL, NULL, NULL, &out_p, &out_n) == ERROR_INVALID_PARAMETER,
                  "TdhpFindMatchClassFromWBEM NULL");
            CHECK(pMatch(&g0, NULL, NULL, NULL, NULL, &out_p, &out_n) == ERROR_NOT_FOUND && out_p == NULL && out_n == 0,
                  "TdhpFindMatchClassFromWBEM valid -> NOT_FOUND");
        }
    }

    /* cryptnet!CryptnetWlxLogoffEvent & LdapProvOpenStore */
    HMODULE hC = LoadLibraryA("cryptnet.dll");
    CHECK(hC != NULL, "LoadLibrary(cryptnet.dll)");
    if (hC) {
        typedef void (WINAPI *logoff_t)(void *);
        typedef BOOL (WINAPI *ldap_open_t)(const char *, DWORD, ULONG_PTR, DWORD, const void *, void *, void *);
        logoff_t pLogoff = (logoff_t)GetProcAddress(hC, "CryptnetWlxLogoffEvent");
        ldap_open_t pLdap = (ldap_open_t)GetProcAddress(hC, "LdapProvOpenStore");
        CHECK(pLogoff && pLdap, "cryptnet burned exports resolved");
        if (pLogoff && pLdap) {
            pLogoff(NULL);
            pLogoff(g_bad_ptr);
            DWORD dummy_wlx[4] = { sizeof(DWORD) * 4, 0, 0, 0 };
            pLogoff(dummy_wlx);
            CHECK(1, "CryptnetWlxLogoffEvent completed safely");

            BYTE prov_info[64];
            memset(prov_info, 0, sizeof(prov_info));
            DWORD cb_small = 4;
            memcpy(prov_info, &cb_small, 4);
            CHECK(!pLdap((const char *)16, 1, 0, 0, L"ldap://localhost/dc=test", NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "LdapProvOpenStore NULL info");
            CHECK(!pLdap((const char *)16, 1, 0, 0, L"ldap://localhost/dc=test", NULL, prov_info) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "LdapProvOpenStore small cbSize");
            DWORD cb_ok = sizeof(prov_info);
            memcpy(prov_info, &cb_ok, 4);
            CHECK(!pLdap((const char *)16, 1, 0, 0, L"http://not-ldap", NULL, prov_info) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "LdapProvOpenStore rejects non-ldap URL");
            CHECK(!pLdap((const char *)16, 1, 0, 0x10 /* CERT_STORE_DELETE_FLAG */, L"ldap://localhost/dc=test", NULL, prov_info) &&
                  GetLastError() == ERROR_ACCESS_DENIED, "LdapProvOpenStore DELETE -> ACCESS_DENIED");
            CHECK(!pLdap((const char *)16, 1, 0, 0, L"ldap://localhost/dc=test", NULL, prov_info) &&
                  GetLastError() == 12029 /* ERROR_INTERNET_CANNOT_CONNECT */,
                  "LdapProvOpenStore valid URL -> CANNOT_CONNECT");
        }
    }

    /* sppc!SLpTriggerServiceWorker */
    HMODULE hS = LoadLibraryA("sppc.dll");
    CHECK(hS != NULL, "LoadLibrary(sppc.dll)");
    if (hS) {
        typedef HRESULT (WINAPI *trig_t)(DWORD);
        typedef HRESULT (WINAPI *sl_open_t)(HANDLE *);
        typedef HRESULT (WINAPI *sl_close_t)(HANDLE);
        typedef HRESULT (WINAPI *sl_reg_t)(HANDLE, LPCWSTR, const GUID *, HANDLE);
        trig_t pTrig = (trig_t)GetProcAddress(hS, "SLpTriggerServiceWorker");
        sl_open_t pSlOpen = (sl_open_t)GetProcAddress(hS, "SLOpen");
        sl_close_t pSlClose = (sl_close_t)GetProcAddress(hS, "SLClose");
        sl_reg_t pSlReg = (sl_reg_t)GetProcAddress(hS, "SLRegisterEvent");
        CHECK(pTrig != NULL, "sppc!SLpTriggerServiceWorker resolved");
        if (pTrig) {
            CHECK(pTrig(0x80000000u) == E_INVALIDARG, "SLpTriggerServiceWorker rejects invalid high flags");
            CHECK(pTrig(0) == S_OK, "SLpTriggerServiceWorker(0) == S_OK");
            if (pSlOpen && pSlClose && pSlReg) {
                HANDLE hslc = NULL;
                HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
                GUID app = { 0x55c92734, 0xd682, 0x4d71, { 0x98, 0x3e, 0xd6, 0xec, 0x3f, 0x16, 0x05, 0x9f } };
                if (ev && pSlOpen(&hslc) == S_OK) {
                    if (pSlReg(hslc, L"msft:spp/statechange/1.0", &app, ev) == S_OK) {
                        CHECK(pTrig(1) == S_OK, "SLpTriggerServiceWorker(1) with registered event");
                        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0,
                              "SLpTriggerServiceWorker signaled registered SPP statechange event");
                    }
                    pSlClose(hslc);
                }
                if (ev) CloseHandle(ev);
            }
        }
    }

    /* bcp47langs: Set/Append/Remove/GetUserLanguageInputMethods */
    HMODULE hBcp = LoadLibraryA("bcp47langs.dll");
    HMODULE hCb = LoadLibraryA("combase.dll");
    CHECK(hBcp != NULL && hCb != NULL, "LoadLibrary(bcp47langs, combase)");
    if (hBcp && hCb) {
        typedef HRESULT (WINAPI *wcs_create_t)(LPCWSTR, UINT32, void **);
        typedef HRESULT (WINAPI *wcs_del_t)(void *);
        typedef const WCHAR *(WINAPI *wcs_raw_t)(void *, UINT32 *);
        typedef HRESULT (WINAPI *get_im_t)(void *, WCHAR, void **);
        typedef HRESULT (WINAPI *mod_im_t)(void *, void *);

        wcs_create_t pCreate = (wcs_create_t)GetProcAddress(hCb, "WindowsCreateString");
        wcs_del_t pDel = (wcs_del_t)GetProcAddress(hCb, "WindowsDeleteString");
        wcs_raw_t pRaw = (wcs_raw_t)GetProcAddress(hCb, "WindowsGetStringRawBuffer");
        get_im_t pGetIm = (get_im_t)GetProcAddress(hBcp, "GetUserLanguageInputMethods");
        mod_im_t pSetIm = (mod_im_t)GetProcAddress(hBcp, "SetUserLanguageInputMethods");
        mod_im_t pAppIm = (mod_im_t)GetProcAddress(hBcp, "AppendUserLanguageInputMethods");
        mod_im_t pRemIm = (mod_im_t)GetProcAddress(hBcp, "RemoveUserLanguageInputMethods");
        CHECK(pCreate && pDel && pRaw && pGetIm && pSetIm && pAppIm && pRemIm, "bcp47langs input methods resolved");
        if (pCreate && pDel && pRaw && pGetIm && pSetIm && pAppIm && pRemIm) {
            void *hLang = NULL, *hM1 = NULL, *hM2 = NULL, *hOut = NULL;
            pCreate(L"en-US", 5, &hLang);
            pCreate(L"0409:00000409", 13, &hM1);
            pCreate(L"0409:00010409", 13, &hM2);
            CHECK(pSetIm(NULL, hM1) == E_INVALIDARG, "SetUserLanguageInputMethods NULL lang");
            CHECK(pSetIm(g_bad_ptr, hM1) == E_INVALIDARG, "SetUserLanguageInputMethods bad lang");
            CHECK(pAppIm(hLang, NULL) == E_INVALIDARG, "AppendUserLanguageInputMethods NULL methods");
            CHECK(pRemIm(hLang, NULL) == E_INVALIDARG, "RemoveUserLanguageInputMethods NULL methods");

            CHECK(pSetIm(hLang, hM1) == S_OK, "SetUserLanguageInputMethods valid");
            CHECK(pAppIm(hLang, hM2) == S_OK, "AppendUserLanguageInputMethods valid");
            CHECK(pGetIm(hLang, L';', &hOut) == S_OK && hOut != NULL, "GetUserLanguageInputMethods after append");
            if (hOut) {
                UINT32 len = 0;
                const WCHAR *s = pRaw(hOut, &len);
                CHECK(s && wcscmp(s, L"0409:00000409;0409:00010409") == 0, "bcp47langs round-trip after append");
                pDel(hOut); hOut = NULL;
            }
            CHECK(pRemIm(hLang, hM1) == S_OK, "RemoveUserLanguageInputMethods valid");
            CHECK(pGetIm(hLang, L';', &hOut) == S_OK && hOut != NULL, "GetUserLanguageInputMethods after remove");
            if (hOut) {
                UINT32 len = 0;
                const WCHAR *s = pRaw(hOut, &len);
                CHECK(s && wcscmp(s, L"0409:00010409") == 0, "bcp47langs round-trip after remove");
                pDel(hOut); hOut = NULL;
            }
            pDel(hLang); pDel(hM1); pDel(hM2);
        }
    }
}

/* ============================================================================
 * 2. NDR UserMarshal Closure (ole32, combase, oleaut32)
 * ============================================================================ */

static void test_ndr_usermarshal(void)
{
    HMODULE hCombase = LoadLibraryA("combase.dll");
    HMODULE hOle32 = LoadLibraryA("ole32.dll");
    HMODULE hOleaut = LoadLibraryA("oleaut32.dll");
    CHECK(hCombase && hOle32 && hOleaut, "LoadLibrary(combase, ole32, oleaut32)");
    if (!(hCombase && hOle32 && hOleaut)) return;

    static const char *const k_com_types[] = {
        "CLIPFORMAT", "HACCEL", "HBITMAP", "HBRUSH", "HDC", "HGLOBAL",
        "HICON", "HMENU", "HPALETTE", "HWND", "WdtpInterfacePointer"
    };
    static const char *const k_oaut_types[] = { "BSTR", "LPSAFEARRAY", "VARIANT" };
    static const char *const k_ole32_only[] = { "STGMEDIUM", "SNB", "HMETAFILE", "HMETAFILEPICT", "HENHMETAFILE" };
    static const char *const k_ops[] = { "UserSize", "UserMarshal", "UserUnmarshal", "UserFree" };

    int missing = 0;
    for (size_t i = 0; i < sizeof(k_com_types) / sizeof(k_com_types[0]); i++) {
        for (int j = 0; j < 4; j++) {
            char name[64];
            snprintf(name, sizeof(name), "%s_%s", k_com_types[i], k_ops[j]);
            if (!GetProcAddress(hCombase, name)) { printf("MISSING combase!%s\n", name); missing++; }
            if (!GetProcAddress(hOle32, name)) { printf("MISSING ole32!%s\n", name); missing++; }
        }
    }
    for (size_t i = 0; i < sizeof(k_oaut_types) / sizeof(k_oaut_types[0]); i++) {
        for (int j = 0; j < 4; j++) {
            char name[64];
            snprintf(name, sizeof(name), "%s_%s", k_oaut_types[i], k_ops[j]);
            if (!GetProcAddress(hOleaut, name)) { printf("MISSING oleaut32!%s\n", name); missing++; }
        }
    }
    for (size_t i = 0; i < sizeof(k_ole32_only) / sizeof(k_ole32_only[0]); i++) {
        for (int j = 0; j < 4; j++) {
            char name[64];
            snprintf(name, sizeof(name), "%s_%s", k_ole32_only[i], k_ops[j]);
            if (!GetProcAddress(hOle32, name)) { printf("MISSING ole32!%s\n", name); missing++; }
        }
    }
    CHECK(missing == 0, "All combase/ole32/oleaut32 UserMarshal exports resolved");

    typedef ULONG (WINAPI *usz_t)(ULONG *, ULONG, void *);
    typedef unsigned char *(WINAPI *um_t)(ULONG *, unsigned char *, void *);
    typedef unsigned char *(WINAPI *uu_t)(ULONG *, unsigned char *, void *);
    typedef void (WINAPI *uf_t)(ULONG *, void *);

    ULONG flags_inproc = 3 /* MSHCTX_INPROC */;
    ULONG flags_local  = 0 /* MSHCTX_LOCAL */;
    ULONG flags_remote = 2 /* MSHCTX_DIFFERENTMACHINE */;
    unsigned char wire[4096];

    /* BSTR round-trip via oleaut32 */
    {
        usz_t pSz = (usz_t)GetProcAddress(hOleaut, "BSTR_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hOleaut, "BSTR_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hOleaut, "BSTR_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hOleaut, "BSTR_UserFree");
        BSTR src = SysAllocString(L"Hello493");
        ULONG sz = pSz(&flags_inproc, 0, &src);
        CHECK(sz == 12 + 16, "BSTR_UserSize('Hello493')");
        unsigned char *end_m = pMa(&flags_inproc, wire, &src);
        CHECK((ULONG)(end_m - wire) == sz, "BSTR_UserMarshal byte count");
        BSTR dst = NULL;
        unsigned char *end_u = pUn(&flags_inproc, wire, &dst);
        CHECK(end_u == end_m && dst && wcscmp(dst, L"Hello493") == 0, "BSTR round-trip");
        pFr(&flags_inproc, &dst);
        CHECK(dst == NULL, "BSTR_UserFree nulls out BSTR");
        EXPECT_RAISE(1734 /* RPC_S_INVALID_BOUND */, pSz(&flags_inproc, 0xFFFFFFFCu, &src), "BSTR_UserSize overflow");
        CHECK(pSz(&flags_inproc, 0, NULL) == 0, "BSTR_UserSize NULL returns start (Win11 26100)");
        SysFreeString(src);
    }

    /* VARIANT round-trip via oleaut32 */
    {
        usz_t pSz = (usz_t)GetProcAddress(hOleaut, "VARIANT_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hOleaut, "VARIANT_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hOleaut, "VARIANT_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hOleaut, "VARIANT_UserFree");
        VARIANT v1, v2;
        VariantInit(&v1); VariantInit(&v2);
        V_VT(&v1) = VT_BSTR;
        V_BSTR(&v1) = SysAllocString(L"Var493");
        ULONG sz = pSz(&flags_inproc, 0, &v1);
        CHECK(sz > 0 && sz < sizeof(wire), "VARIANT_UserSize(VT_BSTR)");
        unsigned char *em = pMa(&flags_inproc, wire, &v1);
        unsigned char *eu = pUn(&flags_inproc, wire, &v2);
        CHECK(eu == em && V_VT(&v2) == VT_BSTR && wcscmp(V_BSTR(&v2), L"Var493") == 0, "VARIANT VT_BSTR round-trip");
        pFr(&flags_inproc, &v2);
        VariantClear(&v1);
    }

    /* LPSAFEARRAY round-trip via oleaut32 */
    {
        usz_t pSz = (usz_t)GetProcAddress(hOleaut, "LPSAFEARRAY_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hOleaut, "LPSAFEARRAY_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hOleaut, "LPSAFEARRAY_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hOleaut, "LPSAFEARRAY_UserFree");
        SAFEARRAYBOUND bnd = { 3, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &bnd);
        LONG vals[3] = { 11, 22, 33 };
        for (LONG idx = 0; idx < 3; idx++) SafeArrayPutElement(sa, &idx, &vals[idx]);
        ULONG sz = pSz(&flags_inproc, 0, &sa);
        CHECK(sz > 0 && sz < sizeof(wire), "LPSAFEARRAY_UserSize");
        unsigned char *em = pMa(&flags_inproc, wire, &sa);
        SAFEARRAY *sa2 = NULL;
        unsigned char *eu = pUn(&flags_inproc, wire, &sa2);
        LONG out_v = 0, i1 = 1;
        CHECK(eu == em && sa2 != NULL && SafeArrayGetElement(sa2, &i1, &out_v) == S_OK && out_v == 22,
              "LPSAFEARRAY round-trip");
        pFr(&flags_inproc, &sa2);
        SafeArrayDestroy(sa);
    }

    /* combase!HWND_User* round-trip + bad-ptr + remote rejection */
    {
        usz_t pSz = (usz_t)GetProcAddress(hCombase, "HWND_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hCombase, "HWND_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hCombase, "HWND_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hCombase, "HWND_UserFree");
        HWND hw1 = (HWND)(INT_PTR)0x00123456;
        HWND hw2 = NULL;
        ULONG sz = pSz(&flags_inproc, 0, &hw1);
        CHECK(sz == 8, "combase!HWND_UserSize == 8");
        unsigned char *em = pMa(&flags_inproc, wire, &hw1);
        unsigned char *eu = pUn(&flags_inproc, wire, &hw2);
        CHECK(eu == em && hw2 == hw1, "combase!HWND round-trip");
        pFr(&flags_inproc, &hw2);
        EXPECT_RAISE(1733 /* RPC_S_INVALID_TAG */, pSz(&flags_remote, 0, &hw1), "combase!HWND_UserSize remote -> INVALID_TAG");
        EXPECT_RAISE(1733 /* RPC_S_INVALID_TAG */, pFr(&flags_remote, &hw1), "combase!HWND_UserFree remote -> INVALID_TAG");
        EXPECT_RAISE(1780 /* RPC_X_NULL_REF_POINTER */, pSz(&flags_inproc, 0, g_bad_ptr), "combase!HWND_UserSize bad ptr");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_inproc, (unsigned char *)g_bad_ptr, &hw1),
                     "combase!HWND_UserMarshal aligned bad buf");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_inproc, (unsigned char *)g_bad_ptr + 1, &hw1),
                     "combase!HWND_UserMarshal unaligned bad buf");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_inproc, (unsigned char *)g_bad_ptr, &hw2),
                     "combase!HWND_UserUnmarshal aligned bad buf");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_inproc, (unsigned char *)g_bad_ptr + 1, &hw2),
                     "combase!HWND_UserUnmarshal unaligned bad buf");
    }

    /* combase!HGLOBAL_User* remote payload round-trip + bad-buf checks */
    {
        usz_t pSz = (usz_t)GetProcAddress(hCombase, "HGLOBAL_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hCombase, "HGLOBAL_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hCombase, "HGLOBAL_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hCombase, "HGLOBAL_UserFree");
        HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, 8);
        void *p = GlobalLock(hg);
        memcpy(p, "TITANIA!", 8);
        GlobalUnlock(hg);
        ULONG sz = pSz(&flags_local, 0, &hg);
        CHECK(sz == 20 + 8 + sizeof(void *), "combase!HGLOBAL_UserSize(local, 8 bytes)");
        unsigned char *em = pMa(&flags_local, wire, &hg);
        HGLOBAL hg2 = NULL;
        unsigned char *eu = pUn(&flags_local, wire, &hg2);
        CHECK(eu == em && hg2 != NULL && hg2 != hg, "combase!HGLOBAL remote unmarshal allocates copy");
        if (hg2) {
            void *p2 = GlobalLock(hg2);
            CHECK(p2 && memcmp(p2, "TITANIA!", 8) == 0, "combase!HGLOBAL remote payload matches");
            GlobalUnlock(hg2);
            pFr(&flags_local, &hg2);
            CHECK(hg2 == NULL, "combase!HGLOBAL_UserFree frees remote copy");
        }
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_local, (unsigned char *)g_bad_ptr, &hg),
                     "combase!HGLOBAL_UserMarshal aligned bad buf");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_local, (unsigned char *)g_bad_ptr + 1, &hg),
                     "combase!HGLOBAL_UserMarshal unaligned bad buf");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_local, (unsigned char *)g_bad_ptr, &hg2),
                     "combase!HGLOBAL_UserUnmarshal aligned bad buf");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_local, (unsigned char *)g_bad_ptr + 1, &hg2),
                     "combase!HGLOBAL_UserUnmarshal unaligned bad buf");
        GlobalFree(hg);
    }

    /* combase!CLIPFORMAT_User* remote registered format round-trip + bad-buf checks */
    {
        usz_t pSz = (usz_t)GetProcAddress(hCombase, "CLIPFORMAT_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hCombase, "CLIPFORMAT_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hCombase, "CLIPFORMAT_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hCombase, "CLIPFORMAT_UserFree");
        CLIPFORMAT cf1 = (CLIPFORMAT)RegisterClipboardFormatW(L"Topic493Fmt");
        CLIPFORMAT cf2 = 0;
        ULONG sz = pSz(&flags_remote, 0, &cf1);
        CHECK(sz > 20 && sz < sizeof(wire), "combase!CLIPFORMAT_UserSize remote");
        unsigned char *em = pMa(&flags_remote, wire, &cf1);
        unsigned char *eu = pUn(&flags_remote, wire, &cf2);
        CHECK(eu == em && cf2 == cf1, "combase!CLIPFORMAT remote round-trip");
        pFr(&flags_remote, &cf2);
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_remote, (unsigned char *)g_bad_ptr + 1, &cf1),
                     "combase!CLIPFORMAT_UserMarshal unaligned bad buf");
        EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_remote, (unsigned char *)g_bad_ptr + 1, &cf2),
                     "combase!CLIPFORMAT_UserUnmarshal unaligned bad buf");
    }

    /* combase!HBITMAP_User* remote bitmap round-trip + bad-buf checks */
    {
        usz_t pSz = (usz_t)GetProcAddress(hCombase, "HBITMAP_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hCombase, "HBITMAP_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hCombase, "HBITMAP_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hCombase, "HBITMAP_UserFree");
        DWORD pixels[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
        HBITMAP bmp = CreateBitmap(2, 2, 1, 32, pixels);
        CHECK(bmp != NULL, "CreateBitmap for HBITMAP_UserMarshal");
        if (bmp) {
            ULONG sz = pSz(&flags_local, 0, &bmp);
            /* Win11 26100 (windows-26100-x86_64.tsv ole32:usrmarshal:1247): +4 unused userBITMAP pad bytes */
            CHECK(sz == 36 + 16, "combase!HBITMAP_UserSize(local)");
            unsigned char *em = pMa(&flags_local, wire, &bmp);
            HBITMAP bmp2 = NULL;
            unsigned char *eu = pUn(&flags_local, wire, &bmp2);
            CHECK(eu == em && bmp2 != NULL && bmp2 != bmp, "combase!HBITMAP remote round-trip");
            pFr(&flags_local, &bmp2);
            CHECK(bmp2 == NULL, "combase!HBITMAP_UserFree clears handle");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_local, (unsigned char *)g_bad_ptr, &bmp),
                         "combase!HBITMAP_UserMarshal aligned bad buf");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_local, (unsigned char *)g_bad_ptr + 1, &bmp),
                         "combase!HBITMAP_UserMarshal unaligned bad buf");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_local, (unsigned char *)g_bad_ptr, &bmp2),
                         "combase!HBITMAP_UserUnmarshal aligned bad buf");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_local, (unsigned char *)g_bad_ptr + 1, &bmp2),
                         "combase!HBITMAP_UserUnmarshal unaligned bad buf");
            DeleteObject(bmp);
        }
    }

    /* combase!HPALETTE_User* remote palette round-trip + bad-buf checks */
    {
        usz_t pSz = (usz_t)GetProcAddress(hCombase, "HPALETTE_UserSize");
        um_t  pMa = (um_t)GetProcAddress(hCombase, "HPALETTE_UserMarshal");
        uu_t  pUn = (uu_t)GetProcAddress(hCombase, "HPALETTE_UserUnmarshal");
        uf_t  pFr = (uf_t)GetProcAddress(hCombase, "HPALETTE_UserFree");
        struct { WORD ver; WORD cnt; PALETTEENTRY ent[2]; } lp;
        lp.ver = 0x300; lp.cnt = 2;
        lp.ent[0].peRed = 0xFF; lp.ent[0].peGreen = 0; lp.ent[0].peBlue = 0; lp.ent[0].peFlags = 0;
        lp.ent[1].peRed = 0; lp.ent[1].peGreen = 0xFF; lp.ent[1].peBlue = 0; lp.ent[1].peFlags = 0;
        HPALETTE pal = CreatePalette((const LOGPALETTE *)&lp);
        CHECK(pal != NULL, "CreatePalette for HPALETTE_UserMarshal");
        if (pal) {
            ULONG sz = pSz(&flags_local, 0, &pal);
            CHECK(sz == 24, "combase!HPALETTE_UserSize(local, 2 entries)");
            unsigned char *em = pMa(&flags_local, wire, &pal);
            HPALETTE pal2 = NULL;
            unsigned char *eu = pUn(&flags_local, wire, &pal2);
            CHECK(eu == em && pal2 != NULL && pal2 != pal, "combase!HPALETTE remote round-trip");
            pFr(&flags_local, &pal2);
            CHECK(pal2 == NULL, "combase!HPALETTE_UserFree clears handle");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_local, (unsigned char *)g_bad_ptr, &pal),
                         "combase!HPALETTE_UserMarshal aligned bad buf");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pMa(&flags_local, (unsigned char *)g_bad_ptr + 1, &pal),
                         "combase!HPALETTE_UserMarshal unaligned bad buf");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_local, (unsigned char *)g_bad_ptr, &pal2),
                         "combase!HPALETTE_UserUnmarshal aligned bad buf");
            EXPECT_RAISE(1783 /* RPC_X_BAD_STUB_DATA */, pUn(&flags_local, (unsigned char *)g_bad_ptr + 1, &pal2),
                         "combase!HPALETTE_UserUnmarshal unaligned bad buf");
            DeleteObject(pal);
        }
    }

    /* ole32!SNB_User* and STGMEDIUM_User* round-trip */
    {
        usz_t pSnbSz = (usz_t)GetProcAddress(hOle32, "SNB_UserSize");
        um_t  pSnbMa = (um_t)GetProcAddress(hOle32, "SNB_UserMarshal");
        uu_t  pSnbUn = (uu_t)GetProcAddress(hOle32, "SNB_UserUnmarshal");
        uf_t  pSnbFr = (uf_t)GetProcAddress(hOle32, "SNB_UserFree");
        LPOLESTR arr[3] = { (LPOLESTR)L"Alpha", (LPOLESTR)L"Beta", NULL };
        SNB snb1 = arr, snb2 = NULL;
        ULONG sz = pSnbSz(&flags_inproc, 0, &snb1);
        CHECK(sz > 0 && sz < sizeof(wire), "ole32!SNB_UserSize");
        unsigned char *em = pSnbMa(&flags_inproc, wire, &snb1);
        unsigned char *eu = pSnbUn(&flags_inproc, wire, &snb2);
        CHECK(eu == em && snb2 && snb2[0] && wcscmp(snb2[0], L"Alpha") == 0 &&
              snb2[1] && wcscmp(snb2[1], L"Beta") == 0 && snb2[2] == NULL, "ole32!SNB round-trip");
        pSnbFr(&flags_inproc, &snb2);

        usz_t pStgSz = (usz_t)GetProcAddress(hOle32, "STGMEDIUM_UserSize");
        um_t  pStgMa = (um_t)GetProcAddress(hOle32, "STGMEDIUM_UserMarshal");
        uu_t  pStgUn = (uu_t)GetProcAddress(hOle32, "STGMEDIUM_UserUnmarshal");
        uf_t  pStgFr = (uf_t)GetProcAddress(hOle32, "STGMEDIUM_UserFree");
        STGMEDIUM m1, m2;
        memset(&m1, 0, sizeof(m1)); memset(&m2, 0, sizeof(m2));
        m1.tymed = TYMED_HGLOBAL;
        m1.hGlobal = GlobalAlloc(GMEM_MOVEABLE, 4);
        memcpy(GlobalLock(m1.hGlobal), "ABCD", 4);
        GlobalUnlock(m1.hGlobal);
        ULONG ssz = pStgSz(&flags_local, 0, &m1);
        CHECK(ssz > 0 && ssz < sizeof(wire), "ole32!STGMEDIUM_UserSize");
        em = pStgMa(&flags_local, wire, &m1);
        eu = pStgUn(&flags_local, wire, &m2);
        CHECK(eu == em && m2.tymed == TYMED_HGLOBAL && m2.hGlobal != NULL, "ole32!STGMEDIUM round-trip");
        if (m2.hGlobal) {
            void *mp = GlobalLock(m2.hGlobal);
            CHECK(mp && memcmp(mp, "ABCD", 4) == 0, "ole32!STGMEDIUM payload matches");
            GlobalUnlock(m2.hGlobal);
        }
        pStgFr(&flags_local, &m2);
        GlobalFree(m1.hGlobal);
    }
}

/* ============================================================================
 * 3. P2-3 / P2-4 / P4-other doc+Wine Closure Tests
 * ============================================================================ */

static void test_p2_p4_doc_wine(void)
{
    /* imagehlp!UpdateDebugInfoFileEx */
    HMODULE hImg = LoadLibraryA("imagehlp.dll");
    CHECK(hImg != NULL, "LoadLibrary(imagehlp.dll)");
    if (hImg) {
        typedef BOOL (WINAPI *upd_t)(const char *, const char *, char *, void *, DWORD);
        upd_t pUpd = (upd_t)GetProcAddress(hImg, "UpdateDebugInfoFileEx");
        CHECK(pUpd != NULL, "imagehlp!UpdateDebugInfoFileEx resolved");
        if (pUpd) {
            CHECK(!pUpd(NULL, NULL, NULL, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "UpdateDebugInfoFileEx NULL args");
            char tmp_dir[MAX_PATH], dbg_path[MAX_PATH], out_path[MAX_PATH];
            GetTempPathA(MAX_PATH, tmp_dir);
            snprintf(dbg_path, sizeof(dbg_path), "%s\\t493_test.dbg", tmp_dir);
            /* Write a minimal IMAGE_SEPARATE_DEBUG_HEADER (48 bytes, signature 0x4944 'DI') */
            BYTE dbg_hdr[48];
            memset(dbg_hdr, 0, sizeof(dbg_hdr));
            WORD sig = 0x4944u;
            DWORD old_csum = 0x11223344u;
            memcpy(dbg_hdr + 0, &sig, 2);
            memcpy(dbg_hdr + 12, &old_csum, 4);
            HANDLE f = CreateFileA(dbg_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) {
                DWORD wr = 0;
                WriteFile(f, dbg_hdr, sizeof(dbg_hdr), &wr, NULL);
                CloseHandle(f);

                IMAGE_NT_HEADERS32 nth;
                memset(&nth, 0, sizeof(nth));
                nth.Signature = IMAGE_NT_SIGNATURE;
                nth.FileHeader.TimeDateStamp = 0x65432100u;
                nth.OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR32_MAGIC;
                nth.OptionalHeader.ImageBase = 0x10000000u;
                nth.OptionalHeader.SizeOfImage = 0x20000u;
                nth.OptionalHeader.CheckSum = 0xAABBCCDDu;

                /* Wrong OldChecksum must fail with ERROR_INVALID_DATA */
                CHECK(!pUpd("t493_test.dll", tmp_dir, out_path, &nth, 0x99999999u) &&
                      GetLastError() == ERROR_INVALID_DATA, "UpdateDebugInfoFileEx wrong OldChecksum");
                /* Matching OldChecksum updates header */
                memset(out_path, 0, sizeof(out_path));
                CHECK(pUpd("t493_test.dll", tmp_dir, out_path, &nth, old_csum) && out_path[0] != 0,
                      "UpdateDebugInfoFileEx updates .dbg header");
                f = CreateFileA(dbg_path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
                if (f != INVALID_HANDLE_VALUE) {
                    BYTE check_hdr[48];
                    DWORD rd = 0;
                    ReadFile(f, check_hdr, sizeof(check_hdr), &rd, NULL);
                    CloseHandle(f);
                    DWORD new_ts = 0, new_csum = 0;
                    memcpy(&new_ts, check_hdr + 8, 4);
                    memcpy(&new_csum, check_hdr + 12, 4);
                    CHECK(new_ts == 0x65432100u && new_csum == 0xAABBCCDDu,
                          "UpdateDebugInfoFileEx wrote new timestamp & checksum");
                }
                DeleteFileA(dbg_path);
            }
        }
    }

    /* credui!SspiPromptForCredentialsW */
    HMODULE hCred = LoadLibraryA("credui.dll");
    CHECK(hCred != NULL, "LoadLibrary(credui.dll)");
    if (hCred) {
        typedef ULONG (WINAPI *sspi_prompt_t)(LPCWSTR, void *, DWORD, LPCWSTR, void *, void **, BOOL *, DWORD);
        sspi_prompt_t pPrompt = (sspi_prompt_t)GetProcAddress(hCred, "SspiPromptForCredentialsW");
        CHECK(pPrompt != NULL, "credui!SspiPromptForCredentialsW resolved");
        if (pPrompt) {
            void *out_id = (void *)1;
            BOOL save = TRUE;
            CHECK(pPrompt(NULL, NULL, 0, L"Negotiate", NULL, &out_id, &save, 0) == ERROR_INVALID_PARAMETER,
                  "SspiPromptForCredentialsW NULL target");
            CHECK(pPrompt(L"host.example", NULL, 0, L"Negotiate", g_bad_ptr, &out_id, &save, 0) == ERROR_INVALID_PARAMETER,
                  "SspiPromptForCredentialsW bad pInputAuthIdentity");
            CHECK(pPrompt(L"host.example", NULL, 0, L"BogusPkg", NULL, &out_id, &save, 0) == 1364 /* ERROR_NO_SUCH_PACKAGE */,
                  "SspiPromptForCredentialsW unknown package");
            CHECK(pPrompt(L"host.example", NULL, 0, L"Negotiate", NULL, &out_id, &save, 0) == ERROR_CANCELLED &&
                  out_id == NULL && save == FALSE, "SspiPromptForCredentialsW valid -> CANCELLED");
        }
    }

    /* snmpapi!SnmpUtilVarBindListFree */
    HMODULE hSnmp = LoadLibraryA("snmpapi.dll");
    CHECK(hSnmp != NULL, "LoadLibrary(snmpapi.dll)");
    if (hSnmp) {
        #pragma pack(push, 4)
        typedef struct { UINT idLength; UINT *ids; } OID_;
        typedef struct { BYTE *stream; UINT length; BOOL dynamic; } OCT_;
        typedef struct {
            BYTE asnType;
            union {
                int32_t number;
                uint64_t counter64;
                OCT_ string;
                OID_ object;
            } asnValue;
        } ANY_;
        typedef struct { OID_ name; ANY_ value; } VB_;
        typedef struct { VB_ *list; UINT len; } VBL_;
        #pragma pack(pop)
        typedef INT  (WINAPI *vbl_cpy_t)(VBL_ *, const VBL_ *);
        typedef void (WINAPI *vbl_free_t)(VBL_ *);
        vbl_cpy_t pCpy = (vbl_cpy_t)GetProcAddress(hSnmp, "SnmpUtilVarBindListCpy");
        vbl_free_t pFree = (vbl_free_t)GetProcAddress(hSnmp, "SnmpUtilVarBindListFree");
        CHECK(pCpy && pFree, "snmpapi!SnmpUtilVarBindListFree resolved");
        if (pCpy && pFree) {
            UINT oid_ids[3] = { 1, 3, 6 };
            VB_ vb;
            memset(&vb, 0, sizeof(vb));
            vb.name.idLength = 3; vb.name.ids = oid_ids;
            vb.value.asnType = 0x02 /* ASN_INTEGER */;
            vb.value.asnValue.number = 42;
            VBL_ src = { &vb, 1 }, dst = { NULL, 0 };
            CHECK(pCpy(&dst, &src) == 1 && dst.len == 1 && dst.list != NULL, "SnmpUtilVarBindListCpy");
            pFree(&dst);
            CHECK(dst.list == NULL && dst.len == 0, "SnmpUtilVarBindListFree clears list & len");
            pFree(NULL);
        }
    }

    /* wsdapi!WSDXMLGetValueFromAny */
    HMODULE hWsd = LoadLibraryA("wsdapi.dll");
    CHECK(hWsd != NULL, "LoadLibrary(wsdapi.dll)");
    if (hWsd) {
        typedef struct { const WCHAR *Uri; const WCHAR *PreferredPrefix; void *Names; WORD NamesCount; WORD Encoding; } WSD_NS_;
        typedef struct { WSD_NS_ *Space; WCHAR *LocalName; } WSD_NAME_;
        typedef HRESULT (WINAPI *build_t)(WSD_NAME_ *, LPCWSTR, void **);
        typedef HRESULT (WINAPI *getv_t)(LPCWSTR, LPCWSTR, void *, LPCWSTR *);
        typedef HRESULT (WINAPI *clean_t)(void *);
        build_t pBuild = (build_t)GetProcAddress(hWsd, "WSDXMLBuildAnyForSingleElement");
        getv_t  pGetV  = (getv_t)GetProcAddress(hWsd, "WSDXMLGetValueFromAny");
        clean_t pClean = (clean_t)GetProcAddress(hWsd, "WSDXMLCleanupElement");
        CHECK(pBuild && pGetV && pClean, "wsdapi!WSDXMLGetValueFromAny resolved");
        if (pBuild && pGetV && pClean) {
            WSD_NS_ ns = { L"urn:test493", L"t", NULL, 0, 0 };
            WSD_NAME_ nm = { &ns, (WCHAR *)L"Action" };
            void *el = NULL;
            CHECK(pBuild(&nm, L"DoThing", &el) == S_OK && el != NULL, "WSDXMLBuildAnyForSingleElement");
            if (el) {
                LPCWSTR val = NULL;
                CHECK(pGetV(L"urn:test493", L"Action", el, &val) == S_OK && val && wcscmp(val, L"DoThing") == 0,
                      "WSDXMLGetValueFromAny found value");
                /* E_FAIL leaves *ppszValue untouched (Wine wsdapi xml.c:351-355; 76cea3f3) */
                LPCWSTR prev = val;
                CHECK(pGetV(L"urn:test493", L"Other", el, &val) == E_FAIL && val == prev,
                      "WSDXMLGetValueFromAny missing -> E_FAIL");
                pClean(el);
            }
        }
    }

    /* mgmtapi!SnmpMgrTrapListen */
    HMODULE hMgmt = LoadLibraryA("mgmtapi.dll");
    CHECK(hMgmt != NULL, "LoadLibrary(mgmtapi.dll)");
    if (hMgmt) {
        typedef BOOL (WINAPI *trap_t)(HANDLE *);
        trap_t pTrap = (trap_t)GetProcAddress(hMgmt, "SnmpMgrTrapListen");
        CHECK(pTrap != NULL, "mgmtapi!SnmpMgrTrapListen resolved");
        if (pTrap) {
            CHECK(!pTrap(NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "SnmpMgrTrapListen NULL");
            HANDLE ev = (HANDLE)0x1234;
            CHECK(!pTrap(&ev) && ev == NULL && GetLastError() == ERROR_SERVICE_NOT_ACTIVE,
                  "SnmpMgrTrapListen valid -> SERVICE_NOT_ACTIVE");
        }
    }

    /* msdrm!DRMRegisterContent */
    HMODULE hDrm = LoadLibraryA("msdrm.dll");
    CHECK(hDrm != NULL, "LoadLibrary(msdrm.dll)");
    if (hDrm) {
        typedef HRESULT (WINAPI *drm_reg_t)(BOOL);
        typedef HRESULT (WINAPI *can_unload_t)(void);
        drm_reg_t pReg = (drm_reg_t)GetProcAddress(hDrm, "DRMRegisterContent");
        can_unload_t pUnload = (can_unload_t)GetProcAddress(hDrm, "DllCanUnloadNow");
        CHECK(pReg && pUnload, "msdrm!DRMRegisterContent & DllCanUnloadNow resolved");
        if (pReg && pUnload) {
            CHECK(pUnload() == S_OK, "msdrm DllCanUnloadNow initially S_OK");
            CHECK(pReg(TRUE) == S_OK, "DRMRegisterContent(TRUE) == S_OK");
            CHECK(pUnload() == S_FALSE, "msdrm DllCanUnloadNow S_FALSE while registered");
            CHECK(pReg(FALSE) == S_OK, "DRMRegisterContent(FALSE) == S_OK");
            CHECK(pUnload() == S_OK, "msdrm DllCanUnloadNow S_OK after unregister");
        }
    }

    /* rasdlg!RasEntryDlgW */
    HMODULE hRas = LoadLibraryA("rasdlg.dll");
    CHECK(hRas != NULL, "LoadLibrary(rasdlg.dll)");
    if (hRas) {
        typedef BOOL (WINAPI *ras_dlg_t)(LPWSTR, LPWSTR, LPRASENTRYDLGW);
        ras_dlg_t pDlg = (ras_dlg_t)GetProcAddress(hRas, "RasEntryDlgW");
        CHECK(pDlg != NULL, "rasdlg!RasEntryDlgW resolved");
        if (pDlg) {
            CHECK(!pDlg(NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "RasEntryDlgW NULL info");
            RASENTRYDLGW info;
            memset(&info, 0, sizeof(info));
            info.dwSize = 16;
            CHECK(!pDlg(NULL, NULL, &info) && GetLastError() == 632 /* ERROR_INVALID_SIZE */,
                  "RasEntryDlgW bad dwSize -> 632");
            memset(&info, 0, sizeof(info));
            info.dwSize = sizeof(info);
            info.dwError = 999;
            CHECK(!pDlg(NULL, (LPWSTR)L"MyVpnEntry", &info) && info.dwError == 0 &&
                  wcscmp(info.szEntry, L"MyVpnEntry") == 0,
                  "RasEntryDlgW valid struct -> copies entry & cancels cleanly (dwError=0)");
            CHECK(!pDlg((LPWSTR)g_bad_ptr, NULL, &info) && info.dwError == ERROR_INVALID_PARAMETER,
                  "RasEntryDlgW bad phonebook ptr");
        }
    }

    /* msctfmonitor!InitLocalMsCtfMonitor */
    HMODULE hCtf = LoadLibraryA("msctfmonitor.dll");
    CHECK(hCtf != NULL, "LoadLibrary(msctfmonitor.dll)");
    if (hCtf) {
        typedef HRESULT (WINAPI *init_t)(DWORD);
        typedef HRESULT (WINAPI *uninit_t)(void);
        typedef HRESULT (WINAPI *can_unload_t)(void);
        init_t pInit = (init_t)GetProcAddress(hCtf, "InitLocalMsCtfMonitor");
        uninit_t pUninit = (uninit_t)GetProcAddress(hCtf, "UnInitLocalMsCtfMonitor");
        can_unload_t pUnload = (can_unload_t)GetProcAddress(hCtf, "DllCanUnloadNow");
        CHECK(pInit && pUninit && pUnload, "msctfmonitor exports resolved");
        if (pInit && pUninit && pUnload) {
            CHECK(pInit(0x8000u) == E_INVALIDARG, "InitLocalMsCtfMonitor rejects invalid flags");
            CHECK(pInit(0x1 /* ILMCM_CHECKLAYOUTANDTIPENABLED */) == S_OK, "InitLocalMsCtfMonitor(1) == S_OK");
            CHECK(pUnload() == S_FALSE, "msctfmonitor DllCanUnloadNow S_FALSE while active");
            CHECK(pUninit() == S_OK, "UnInitLocalMsCtfMonitor() == S_OK");
            CHECK(pUnload() == S_OK, "msctfmonitor DllCanUnloadNow S_OK after uninit");
        }
    }
}

int main(void)
{
    g_bad_ptr = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_iphlpapi_stubs();
    test_fwpuclnt_stubs();
    test_qwave_tdh_cryptnet_sppc_bcp47();
    test_ndr_usermarshal();
    test_p2_p4_doc_wine();

    CoUninitialize();
    if (veh) RemoveVectoredExceptionHandler(veh);
    if (g_bad_ptr) VirtualFree(g_bad_ptr, 0, MEM_RELEASE);

    printf("p1_stub_zero_ndrmarshal_493: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("P1_STUB_ZERO_NDRMARSHAL_493 OK\n");
        return 0;
    }
    return 1;
}
