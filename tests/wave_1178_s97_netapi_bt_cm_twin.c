/*
 * Wave 1178: Sweep97 Domains 3 & 4 Win11 26100 parity regression test:
 *   - netapi32.dll: I_NetDatabaseRedo (STATUS_NOT_SUPPORTED, no out-param mutation),
 *     I_NetLogonSamLogoff / I_NetLogonUasLogoff / I_NetLogonUasLogon (AV on RO/NULL outbuf,
 *     1722 when writable) / I_NetServerAuthenticate(2) / I_NetServerPasswordSet /
 *     I_NetServerReqChallenge (RPC_NT_SERVER_UNAVAILABLE / x86 RPC_NT_INVALID_BOUND &
 *     RPC_NT_NULL_REF_POINTER, no out-param zeroing), RxNetAccessDel / RxNetUserPasswordSet (50).
 *   - twinapi.appcore.dll: ValidateSystemShutdown (all EWX masks -> S_OK),
 *     BiGetCancellationTimeoutInMs (AV on NULL, 0+ms>0 on valid),
 *     BiIsApplicationTerminateSensitive (0xC000000D + *sens=0),
 *     BiPtCreateEvent (0xC0030009 on NULL trigger/out, 0 on valid pair),
 *     BiQueryWorkItemForUser (AV on NULL sid),
 *     PsmQueryCurrentAppState (*state=0 unpackaged),
 *     PsmIsProcessInApplication (0xFFFFFF00, arg3 untouched),
 *     PsmTimerInitialize (in-place zero-init *timer=NULL + lifecycle).
 *   - bluetoothapis.dll: BluetoothEnableDiscovery / BluetoothEnableIncomingConnections
 *     (stateful toggle TRUE/0 on change, FALSE/E_INVALIDARG on no-op),
 *     BluetoothGetServicePnpInstance (AV on NULL dev, 1243 leaving cch intact),
 *     SDP BluetoothFindFirst* (dwSize<24 -> 1306 before out-probe; FirstService AV on NULL;
 *     FirstServiceEx bad arg3 -> NULL with GLE=0),
 *     BthpInnerRecord / BthpNextRecord (AV on NULL/RO, 0 + *out=NULL on raw bytes),
 *     BthpRegisterForAuthentication (87 when mode args NULL),
 *     BthpGATTCloseSession (E_NOTIMPL), BthpFindPnpInfo (0, no out writes),
 *     BthpEnableAllServices (AV on NULL dev, 1168 on INVALID_HANDLE_VALUE/NULL hRadio),
 *     BthpCleanupBRDeviceNode (0), BthpCleanupDeviceLocalServices (20), BthpCleanupLEDeviceNodes (0).
 *   - cryptui.dll: CryptUIFreeViewSignaturesPagesA/W (NULL + non-zero cPages -> TRUE, GLE=0).
 *   - sfc.dll: SfcGetNextProtectedFile (Vista+/Win11 WRP: FALSE + ERROR_NO_MORE_FILES on NULL/RO/0/end).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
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

static volatile LONG g_veh_armed = 0;
static volatile DWORD g_veh_code = 0;
static DWORD g_main_tid = 0;
static jmp_buf g_veh_jb;

static LONG CALLBACK veh_catch(EXCEPTION_POINTERS *ep)
{
    if (!g_veh_armed || GetCurrentThreadId() != g_main_tid)
        return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_veh_armed = 0;
    g_veh_code = code;
    longjmp(g_veh_jb, 1);
}

#define EXPECT_AV(label, call_expr) do { \
    g_veh_code = 0; \
    if (setjmp(g_veh_jb) == 0) { \
        g_veh_armed = 1; \
        (void)(call_expr); \
        g_veh_armed = 0; \
    } \
    CHECK(g_veh_code == EXCEPTION_ACCESS_VIOLATION, "%s: expected AV, got 0x%08lX", (label), (unsigned long)g_veh_code); \
} while (0)

static void *gpa(HMODULE m, const char *name)
{
    void *p = (void *)GetProcAddress(m, name);
    CHECK(p != NULL, "GetProcAddress(%s) == NULL", name);
    return p;
}

static BOOL WINAPI dummy_auth_cb(void *pv, void *dev) { (void)pv; (void)dev; return FALSE; }

static void test_netapi(void *noaccess, void *ro_page)
{
    HMODULE na = LoadLibraryA("netapi32.dll");
    CHECK(na != NULL, "LoadLibrary(netapi32.dll)");
    if (!na) return;

    typedef LONG  (WINAPI *redo_t)(LPCWSTR, LPCWSTR, LPVOID, LPVOID, LPVOID, DWORD, LPVOID);
    typedef LONG  (WINAPI *sam_lo_t)(LPCWSTR, LPCWSTR, LPVOID, LPVOID, DWORD, LPVOID);
    typedef DWORD (WINAPI *uas_t)(LPCWSTR, LPCWSTR, LPVOID);
    typedef LONG  (WINAPI *auth1_t)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID);
    typedef LONG  (WINAPI *auth2_t)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID, LPDWORD);
    typedef LONG  (WINAPI *pwset_t)(LPCWSTR, LPCWSTR, DWORD, LPCWSTR, LPVOID, LPVOID, LPVOID);
    typedef LONG  (WINAPI *reqch_t)(LPCWSTR, LPCWSTR, LPVOID, LPVOID);
    typedef DWORD (WINAPI *rxdel_t)(LPCWSTR, LPCWSTR);
    typedef DWORD (WINAPI *rxpwd_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR);

    redo_t  pRedo  = (redo_t)gpa(na, "I_NetDatabaseRedo");
    sam_lo_t pSam  = (sam_lo_t)gpa(na, "I_NetLogonSamLogoff");
    uas_t   pUasLo = (uas_t)gpa(na, "I_NetLogonUasLogoff");
    uas_t   pUasLi = (uas_t)gpa(na, "I_NetLogonUasLogon");
    auth1_t pA1    = (auth1_t)gpa(na, "I_NetServerAuthenticate");
    auth2_t pA2    = (auth2_t)gpa(na, "I_NetServerAuthenticate2");
    pwset_t pPw    = (pwset_t)gpa(na, "I_NetServerPasswordSet");
    reqch_t pCh    = (reqch_t)gpa(na, "I_NetServerReqChallenge");
    rxdel_t pRxDel = (rxdel_t)gpa(na, "RxNetAccessDel");
    rxpwd_t pRxPwd = (rxpwd_t)gpa(na, "RxNetUserPasswordSet");

    BYTE a12[12] = { 1 }, ra12[12] = { 0x55 }, c8[8] = { 2 }, s8[8] = { 0xDD }, pw16[16] = { 3 };
    void *retbuf = (void *)(uintptr_t)0xdeadbeefu;
    DWORD neg = 0;

    if (pRedo) {
        CHECK(pRedo(NULL, L"SW97PC", a12, ra12, c8, 8, NULL) == (LONG)0xC00000BBu, "Redo(NULL)");
        CHECK(pRedo(NULL, L"SW97PC", a12, ra12, c8, 8, ro_page) == (LONG)0xC00000BBu, "Redo(ro)");
        CHECK(pRedo(NULL, NULL, a12, ra12, c8, 8, &retbuf) == (LONG)0xC00000BBu &&
              retbuf == (void *)(uintptr_t)0xdeadbeefu && ra12[0] == 0x55, "Redo(NULL comp, untouched)");
        CHECK(pRedo(NULL, L"SW97PC", a12, ra12, c8, 8, &retbuf) == (LONG)0xC00000BBu &&
              retbuf == (void *)(uintptr_t)0xdeadbeefu && ra12[0] == 0x55, "Redo(valid, untouched)");
    }
    if (pSam) {
#ifdef _WIN64
        CHECK(pSam(NULL, NULL, a12, ra12, 2, c8) == (LONG)0xC0020017u && ra12[0] == 0x55, "SamLogoff(NULL) x64");
#else
        CHECK(pSam(NULL, NULL, a12, ra12, 2, c8) == (LONG)0xC0020023u && ra12[0] == 0x55, "SamLogoff(NULL) x86");
#endif
        CHECK(pSam(NULL, L"PC1", a12, ra12, 99, c8) == (LONG)0xC0020017u && ra12[0] == 0x55, "SamLogoff(99)");
    }
    if (pUasLo) {
        CHECK(pUasLo(NULL, NULL, (LPVOID)L"WK") == 1722u, "UasLogoff(NULL)");
        CHECK(pUasLo(NULL, L"u", (LPVOID)L"WK") == 1722u, "UasLogoff(valid)");
    }
    if (pUasLi) {
        EXPECT_AV("I_NetLogonUasLogon(RO out)", pUasLi(NULL, L"u", ro_page));
        EXPECT_AV("I_NetLogonUasLogon(NULL out)", pUasLi(NULL, L"u", NULL));
        void *out = (void *)(uintptr_t)0xdeadbeefu;
        CHECK(pUasLi(NULL, L"u", &out) == 1722u && out == NULL, "UasLogon(writable)");
    }
    if (pA1) {
        CHECK(pA1(NULL, L"PC1$", 99, L"PC1", c8, s8) == (LONG)0xC0020017u && s8[0] == 0xDD, "SrvAuth(99)");
        CHECK(pA1(NULL, L"PC1$", 2, L"PC1", c8, ro_page) == (LONG)0xC0020017u, "SrvAuth(ro)");
    }
    if (pA2) {
#ifdef _WIN64
        CHECK(pA2(NULL, L"PC1$", 2, L"PC1", c8, s8, NULL) == (LONG)0xC0020017u, "SrvAuth2(NULL) x64");
#else
        CHECK(pA2(NULL, L"PC1$", 2, L"PC1", c8, s8, NULL) == (LONG)0xC0030009u, "SrvAuth2(NULL) x86");
#endif
        CHECK(pA2(NULL, L"PC1$", 2, L"PC1", c8, s8, (LPDWORD)ro_page) == (LONG)0xC0020017u, "SrvAuth2(ro)");
        CHECK(pA2(NULL, L"PC1$", 2, L"PC1", c8, s8, &neg) == (LONG)0xC0020017u, "SrvAuth2(valid)");
    }
    if (pPw) {
        CHECK(pPw(NULL, L"PC1$", 2, L"PC1", a12, ra12, pw16) == (LONG)0xC0020017u && ra12[0] == 0x55, "SrvPwdSet");
    }
    if (pCh) {
        CHECK(pCh(NULL, L"PC1", c8, s8) == (LONG)0xC0020017u && s8[0] == 0xDD, "SrvReqChallenge");
    }
    if (pRxDel) {
        CHECK(pRxDel(NULL, NULL) == 50u, "RxNetAccessDel(NULL)");
        CHECK(pRxDel(NULL, (LPCWSTR)noaccess) == 50u, "RxNetAccessDel(noaccess)");
        CHECK(pRxDel(NULL, L"C:\\x") == 50u, "RxNetAccessDel(valid)");
    }
    if (pRxPwd) {
        CHECK(pRxPwd(NULL, NULL, L"o", L"n") == 50u, "RxNetUserPasswordSet(NULL)");
        CHECK(pRxPwd(NULL, (LPCWSTR)noaccess, L"o", L"n") == 50u, "RxNetUserPasswordSet(noaccess)");
        CHECK(pRxPwd(NULL, L"nosuch", L"o", L"n") == 50u, "RxNetUserPasswordSet(valid)");
    }
    FreeLibrary(na);
}

static void test_twinapi(void)
{
    HMODULE tw = LoadLibraryA("twinapi.appcore.dll");
    CHECK(tw != NULL, "LoadLibrary(twinapi.appcore.dll)");
    if (!tw) return;

    typedef HRESULT (WINAPI *shut_t)(DWORD);
    typedef DWORD   (WINAPI *to_t)(DWORD *);
    typedef LONG    (WINAPI *ts_t)(const WCHAR *, BOOLEAN *);
    typedef LONG    (WINAPI *evcr_t)(const GUID *, DWORD, GUID *);
    typedef LONG    (WINAPI *evdl_t)(const GUID *);
    typedef LONG    (WINAPI *qwi_t)(void *, const GUID *, void **);
    typedef LONG    (WINAPI *psmq_t)(HANDLE, DWORD *);
    typedef LONG    (WINAPI *psmi_t)(HANDLE, const WCHAR *, BOOLEAN *);
    typedef LONG    (WINAPI *tmi_t)(void **);
    typedef LONG    (WINAPI *tms_t)(void *, uint64_t);
    typedef LONG    (WINAPI *tmc_t)(void *);

    shut_t pShut = (shut_t)gpa(tw, "ValidateSystemShutdown");
    to_t   pTo   = (to_t)gpa(tw, "BiGetCancellationTimeoutInMs");
    ts_t   pTs   = (ts_t)gpa(tw, "BiIsApplicationTerminateSensitive");
    evcr_t pEvCr = (evcr_t)gpa(tw, "BiPtCreateEvent");
    evdl_t pEvDl = (evdl_t)gpa(tw, "BiPtDeleteEvent");
    qwi_t  pQwi  = (qwi_t)gpa(tw, "BiQueryWorkItemForUser");
    psmq_t pPsmQ = (psmq_t)gpa(tw, "PsmQueryCurrentAppState");
    psmi_t pPsmI = (psmi_t)gpa(tw, "PsmIsProcessInApplication");
    tmi_t  pTmI  = (tmi_t)gpa(tw, "PsmTimerInitialize");
    tms_t  pTmS  = (tms_t)gpa(tw, "PsmTimerStart");
    tmc_t  pTmC  = (tmc_t)gpa(tw, "PsmTimerCleanup");

    if (pShut) {
        CHECK(pShut(0x00000100u) == S_OK, "ValidateSystemShutdown(0x100)");
        CHECK(pShut(0x80000000u) == S_OK, "ValidateSystemShutdown(0x80000000)");
        CHECK(pShut(0xFFFFFFFFu) == S_OK, "ValidateSystemShutdown(0xFFFFFFFF)");
    }
    if (pTo) {
        DWORD ms = 0;
        EXPECT_AV("BiGetCancellationTimeoutInMs(NULL)", pTo(NULL));
        CHECK(pTo(&ms) == 0 && ms > 0, "BiGetCancellationTimeoutInMs(valid)");
    }
    if (pTs) {
        BOOLEAN sens = 0xAA;
        CHECK(pTs(L"SW97Pkg", NULL) == (LONG)0xC000000Du, "BiIsAppTermSens(NULL)");
        CHECK(pTs(L"SW97Pkg", &sens) == (LONG)0xC000000Du && sens == 0, "BiIsAppTermSens(pkg)");
    }
    if (pEvCr && pEvDl) {
        GUID trig = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        GUID out = { 0 };
        CHECK(pEvCr(NULL, 0, NULL) == (LONG)0xC0030009u, "BiPtCreateEvent(NULL,NULL)");
        CHECK(pEvCr(&trig, 0, NULL) == (LONG)0xC0030009u, "BiPtCreateEvent(trig,NULL)");
        CHECK(pEvCr(&trig, 0, &out) == 0 && out.Data1 != 0, "BiPtCreateEvent(valid)");
        CHECK(pEvDl(&out) == 0 && pEvDl(&out) == (LONG)0xC0000225u, "BiPtDeleteEvent");
    }
    if (pQwi) {
        GUID g = { 1, 2, 3, { 4 } };
        void *out = (void *)(uintptr_t)0xdead;
        EXPECT_AV("BiQueryWorkItemForUser(NULL sid)", pQwi(NULL, &g, &out));
    }
    if (pPsmQ && pPsmI) {
        DWORD st = 77;
        BOOLEAN ina = 0xAA;
        CHECK(pPsmQ(GetCurrentProcess(), &st) == 0 && st == 0, "PsmQueryCurrentAppState == 0");
        CHECK(pPsmI(GetCurrentProcess(), L"SW97App", &ina) == (LONG)0xFFFFFF00u && ina == 0xAA,
              "PsmIsProcessInApplication == 0xFFFFFF00, ina untouched");
    }
    if (pTmI && pTmS && pTmC) {
        void *tm = (void *)(uintptr_t)0xdead;
        CHECK(pTmI(&tm) == 0 && tm == NULL, "PsmTimerInitialize zeros in-place");
        CHECK(pTmS(&tm, 10000000ULL) == 0 && pTmC(&tm) == 0, "PsmTimer in-place start/cleanup");
    }
    FreeLibrary(tw);
}

static void test_bt_cryptui_sfc(void *noaccess, void *ro_page)
{
    HMODULE bt = LoadLibraryA("bluetoothapis.dll");
    CHECK(bt != NULL, "LoadLibrary(bluetoothapis.dll)");
    if (bt) {
        typedef BOOL   (WINAPI *en_t)(HANDLE, BOOL);
        typedef DWORD  (WINAPI *pnp_t)(const void *, const GUID *, ULONG, WCHAR *, DWORD *, DWORD);
        typedef HANDLE (WINAPI *ff_t)(void *, void *);
        typedef HANDLE (WINAPI *ffx_t)(void *, void *, void *);
        typedef DWORD  (WINAPI *in_t)(const void *, uintptr_t, void **);
        typedef DWORD  (WINAPI *nx_t)(const void *, void **);
        typedef DWORD  (WINAPI *reg_t)(const void *, HANDLE *, void *, void *, void *, void *, void *);
        typedef DWORD  (WINAPI *gatt_t)(HANDLE, ULONG);
        typedef DWORD  (WINAPI *fpnp_t)(void *, void *, void *, void *);
        typedef DWORD  (WINAPI *eas_t)(HANDLE, const void *);
        typedef DWORD  (WINAPI *c2_t)(void *, void *);
        typedef DWORD  (WINAPI *c1_t)(void *);
        typedef DWORD  (WINAPI *c4_t)(void *, void *, void *, void *);

        BYTE dev[560];
        memset(dev, 0, sizeof(dev));
        *(DWORD *)dev = sizeof(dev);
        GUID spp = { 0x00001101, 0, 0x1000, { 0x80, 0, 0, 0x80, 0x5F, 0x9B, 0x34, 0xFB } };

        en_t pEd = (en_t)gpa(bt, "BluetoothEnableDiscovery");
        en_t pEc = (en_t)gpa(bt, "BluetoothEnableIncomingConnections");
        if (pEd && pEc) {
            SetLastError(0);
            CHECK(pEc((HANDLE)(uintptr_t)0x1234, TRUE) && GetLastError() == 0, "EnableIncoming TRUE");
            SetLastError(0);
            CHECK(pEc(NULL, FALSE) && GetLastError() == 0, "EnableIncoming FALSE");
            SetLastError(0);
            CHECK(!pEc(NULL, FALSE) && GetLastError() == (DWORD)E_INVALIDARG, "EnableIncoming FALSE repeat");
            SetLastError(0);
            CHECK(pEd(NULL, TRUE) && GetLastError() == 0, "EnableDiscovery TRUE");
            SetLastError(0);
            CHECK(!pEd((HANDLE)(uintptr_t)0x1234, TRUE) && GetLastError() == (DWORD)E_INVALIDARG, "EnableDiscovery TRUE repeat");
            SetLastError(0);
            CHECK(pEd(NULL, FALSE) && GetLastError() == 0, "EnableDiscovery FALSE restore");
        }

        pnp_t pPnp = (pnp_t)gpa(bt, "BluetoothGetServicePnpInstance");
        if (pPnp) {
            WCHAR buf[32] = { 0 };
            DWORD cch = 64;
            EXPECT_AV("BluetoothGetServicePnpInstance(NULL)", pPnp(NULL, &spp, 0, buf, &cch, 0));
            CHECK(pPnp(dev, &spp, 0, buf, (DWORD *)ro_page, 0) == 1243u, "PnpInstance(ro)");
            CHECK(pPnp(dev, &spp, 0, buf, &cch, 0) == 1243u && cch == 64, "PnpInstance(valid)");
        }

        ff_t pBg = (ff_t)gpa(bt, "BluetoothFindFirstBrowseGroup");
        ff_t pSvc = (ff_t)gpa(bt, "BluetoothFindFirstService");
        ffx_t pSvcEx = (ffx_t)gpa(bt, "BluetoothFindFirstServiceEx");
        DWORD sp16[4] = { 16, 0, 0, 0 };
        DWORD out[8] = { 0 };
        if (pBg) {
            SetLastError(0);
            CHECK(pBg(sp16, ro_page) == NULL && GetLastError() == ERROR_REVISION_MISMATCH, "BrowseGroup(16,ro)->1306");
        }
        if (pSvc) {
            EXPECT_AV("BluetoothFindFirstService(NULL)", pSvc(NULL, out));
        }
        if (pSvcEx) {
            SetLastError(0);
            CHECK(pSvcEx(sp16, out, noaccess) == NULL && GetLastError() == 0, "FirstServiceEx(noaccess)->GLE 0");
            SetLastError(0);
            CHECK(pSvcEx(sp16, out, NULL) == NULL && GetLastError() == ERROR_REVISION_MISMATCH, "FirstServiceEx(16)->1306");
        }

        in_t pIn = (in_t)gpa(bt, "BthpInnerRecord");
        nx_t pNx = (nx_t)gpa(bt, "BthpNextRecord");
        if (pIn && pNx) {
            BYTE seq[7] = { 0x35, 0x05, 0x08, 0x11, 0x09, 0x22, 0x33 };
            void *p = (void *)(uintptr_t)0xdead;
            EXPECT_AV("BthpInnerRecord(NULL)", pIn(NULL, 7, &p));
            EXPECT_AV("BthpInnerRecord(ro)", pIn(seq, 7, (void **)ro_page));
            CHECK(pIn(seq, 7, &p) == 0 && p == NULL, "BthpInnerRecord(seq) -> 0, NULL");
            EXPECT_AV("BthpNextRecord(NULL)", pNx(NULL, &p));
        }

        reg_t pReg = (reg_t)gpa(bt, "BthpRegisterForAuthentication");
        if (pReg) {
            HANDLE h = NULL;
            CHECK(pReg(dev, (HANDLE *)ro_page, (void *)dummy_auth_cb, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER, "BthpReg(ro)");
            CHECK(pReg(dev, &h, (void *)dummy_auth_cb, NULL, NULL, NULL, NULL) == ERROR_INVALID_PARAMETER && h == NULL, "BthpReg(null mode)");
        }

        gatt_t pGatt = (gatt_t)gpa(bt, "BthpGATTCloseSession");
        if (pGatt) {
            CHECK(pGatt(NULL, 0) == (DWORD)E_NOTIMPL, "BthpGATTCloseSession(0)");
            CHECK(pGatt(NULL, 1) == (DWORD)E_NOTIMPL, "BthpGATTCloseSession(1)");
        }

        fpnp_t pFpnp = (fpnp_t)gpa(bt, "BthpFindPnpInfo");
        if (pFpnp) {
            uint64_t addr = 0x001122334455ULL;
            DWORD dw = 0xdead;
            CHECK(pFpnp(&addr, &spp, ro_page, &dw) == 0 && dw == 0xdead, "BthpFindPnpInfo(ro)");
        }

        eas_t pEas = (eas_t)gpa(bt, "BthpEnableAllServices");
        if (pEas) {
            EXPECT_AV("BthpEnableAllServices(NULL)", pEas(NULL, NULL));
            CHECK(pEas(INVALID_HANDLE_VALUE, dev) == ERROR_NOT_FOUND, "BthpEnableAllServices(INVALID_HANDLE)");
        }

        DWORD darg = 1;
        c2_t pCln0 = (c2_t)gpa(bt, "BthpCleanupBRDeviceNode");
        c1_t pCln1 = (c1_t)gpa(bt, "BthpCleanupDeviceLocalServices");
        c4_t pCln3 = (c4_t)gpa(bt, "BthpCleanupLEDeviceNodes");
        if (pCln0) CHECK(pCln0(&darg, NULL) == 0, "BthpCleanupBRDeviceNode -> 0");
        if (pCln1) CHECK(pCln1(&darg) == 20u, "BthpCleanupDeviceLocalServices -> 20");
        if (pCln3) CHECK(pCln3(&darg, NULL, NULL, NULL) == 0, "BthpCleanupLEDeviceNodes -> 0");

        FreeLibrary(bt);
    }

    HMODULE cu = LoadLibraryA("cryptui.dll");
    CHECK(cu != NULL, "LoadLibrary(cryptui.dll)");
    if (cu) {
        typedef BOOL (WINAPI *f_t)(void *, DWORD);
        f_t pA = (f_t)gpa(cu, "CryptUIFreeViewSignaturesPagesA");
        f_t pW = (f_t)gpa(cu, "CryptUIFreeViewSignaturesPagesW");
        if (pA) {
            SetLastError(0);
            CHECK(pA(NULL, 1) == TRUE && GetLastError() == 0, "CryptUIFreeViewSignaturesPagesA(NULL,1)");
        }
        if (pW) {
            SetLastError(0);
            CHECK(pW(NULL, 1) == TRUE && GetLastError() == 0, "CryptUIFreeViewSignaturesPagesW(NULL,1)");
        }
        FreeLibrary(cu);
    }

    HMODULE sf = LoadLibraryA("sfc.dll");
    CHECK(sf != NULL, "LoadLibrary(sfc.dll)");
    if (sf) {
        typedef struct { WCHAR FileName[MAX_PATH]; DWORD FileNumber; } PFD;
        typedef BOOL (WINAPI *sn_t)(HANDLE, PFD *);
        sn_t pSn = (sn_t)gpa(sf, "SfcGetNextProtectedFile");
        if (pSn) {
            PFD pfd;
            memset(&pfd, 0, sizeof(pfd));
            SetLastError(0);
            CHECK(!pSn(NULL, NULL) && GetLastError() == ERROR_NO_MORE_FILES, "SfcGetNextProtectedFile(NULL)");
            SetLastError(0);
            CHECK(!pSn(NULL, (PFD *)ro_page) && GetLastError() == ERROR_NO_MORE_FILES, "SfcGetNextProtectedFile(ro)");
            SetLastError(0);
            CHECK(!pSn(NULL, &pfd) && GetLastError() == ERROR_NO_MORE_FILES && pfd.FileNumber == 0,
                  "SfcGetNextProtectedFile(0)");
        }
        FreeLibrary(sf);
    }
}

int main(void)
{
    g_main_tid = GetCurrentThreadId();
    PVOID vh = AddVectoredExceptionHandler(1, veh_catch);
    void *noaccess = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro_page  = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noaccess != NULL && ro_page != NULL, "VirtualAlloc");
    if (!noaccess || !ro_page) return 1;

    test_netapi(noaccess, ro_page);
    test_twinapi();
    test_bt_cryptui_sfc(noaccess, ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noaccess, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails != 0) {
        fprintf(stderr, "WAVE_1178 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("WAVE_1178 OK\n");
    return 0;
}
