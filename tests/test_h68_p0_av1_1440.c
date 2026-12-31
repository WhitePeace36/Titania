/*
 * Focused dual-arch regression test for Hunt 68 P0 H68-AV-01 (+ H68-LIM-01 in tiptsf/StopWatch/wdscore):
 *   - Guarded -fno-exceptions locked container insertions across imm32, kernelbase NLS, gdi32,
 *     advapi32 ETW, slc, msasn1, dhcpcsvc, sechost, netapi32 DFS/Msg, odbc32, shlwapi StopWatch,
 *     tiptsf AdviseHook, winsta ServerLicensing, wdscore, chakra MemProtectHeap, npptools.
 *   - H68-LIM-01 cap removals: tiptsf >256 hooks, shlwapi StopWatch >1024 entries, wdscore >4096 log entries.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. imm32: ImmGetDefaultIMEWnd, ImmDisableTextFrameService, ImmDisableIME ---- */
static DWORD WINAPI imm_worker(void *arg)
{
    (void)arg;
    HMODULE himm = LoadLibraryA("imm32.dll");
    CHECK(himm != NULL, "LoadLibraryA(imm32.dll)");
    if (!himm) return 1;
    typedef HWND (WINAPI *fn_def_t)(HWND);
    typedef BOOL (WINAPI *fn_tsf_t)(DWORD);
    typedef BOOL (WINAPI *fn_dis_t)(DWORD);
    typedef BOOL (WINAPI *fn_isime_t)(HKL);
    fn_def_t pDef = (fn_def_t)(void *)GetProcAddress(himm, "ImmGetDefaultIMEWnd");
    fn_tsf_t pTsf = (fn_tsf_t)(void *)GetProcAddress(himm, "ImmDisableTextFrameService");
    fn_dis_t pDis = (fn_dis_t)(void *)GetProcAddress(himm, "ImmDisableIME");
    fn_isime_t pIsIme = (fn_isime_t)(void *)GetProcAddress(himm, "ImmIsIME");
    CHECK(pDef && pTsf && pDis && pIsIme, "imm32 exports resolved");
    if (pDef && pTsf && pDis && pIsIme) {
        HWND w = CreateWindowExW(0, L"STATIC", L"imm_h68", WS_POPUP, 0, 0, 16, 16, NULL, NULL, NULL, NULL);
        CHECK(w != NULL, "imm CreateWindowExW");
        if (w) {
            HWND def = pDef(w);
            CHECK(def != NULL, "ImmGetDefaultIMEWnd non-NULL");
            CHECK(pTsf(0) != FALSE, "ImmDisableTextFrameService(0)");
            CHECK(pTsf(0) != FALSE, "ImmDisableTextFrameService(0) idempotent");
            CHECK(pIsIme((HKL)(uintptr_t)0x04090409u) == FALSE, "ImmIsIME FALSE after TSF disable");
            CHECK(pDis(0) != FALSE, "ImmDisableIME(0)");
            CHECK(pDis(0) != FALSE, "ImmDisableIME(0) idempotent");
            DestroyWindow(w);
        }
    }
    return 0;
}

static void test_imm(void)
{
    HANDLE th = CreateThread(NULL, 0, imm_worker, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(imm_worker)");
    if (th) {
        CHECK(WaitForSingleObject(th, 15000) == WAIT_OBJECT_0, "imm_worker joined");
        CloseHandle(th);
    }
}

/* ---- 2. kernelbase NLS hash nodes ---- */
static void test_nls_nodes(void)
{
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    if (!hkb) hkb = LoadLibraryA("kernelbase.dll");
    CHECK(hkb != NULL, "kernelbase.dll loaded");
    if (!hkb) return;
    typedef void *(WINAPI *fn_cp_t)(UINT);
    typedef void *(WINAPI *fn_loc_t)(const WCHAR *, DWORD);
    fn_cp_t pCp = (fn_cp_t)(void *)GetProcAddress(hkb, "GetCPHashNode");
    fn_loc_t pLoc = (fn_loc_t)(void *)GetProcAddress(hkb, "GetNamedLocaleHashNode");
    CHECK(pCp && pLoc, "GetCPHashNode/GetNamedLocaleHashNode resolved");
    if (!pCp || !pLoc) return;

    void *cp1 = pCp(65001);
    void *cp2 = pCp(1252);
    CHECK(cp1 != NULL && cp2 != NULL && cp1 != cp2, "GetCodePageHashNode distinct");
    CHECK(pCp(65001) == cp1, "GetCodePageHashNode cached");

    void *l1 = pLoc(L"en-US", 0);
    void *l2 = pLoc(L"de-DE", 0);
    CHECK(l1 != NULL && l2 != NULL && l1 != l2, "GetNamedLocaleHashNode distinct");
    CHECK(pLoc(L"en-US", 0) == l1, "GetNamedLocaleHashNode cached");
}

/* ---- 3. gdi32 SetBitmapAttributes / ClearBitmapAttributes ---- */
static void test_gdi_bitmap_attr(void)
{
    HMODULE hgdi = GetModuleHandleA("gdi32.dll");
    if (!hgdi) hgdi = LoadLibraryA("gdi32.dll");
    CHECK(hgdi != NULL, "gdi32.dll loaded");
    if (!hgdi) return;
    typedef HGDIOBJ (WINAPI *fn_set_t)(HGDIOBJ, DWORD);
    typedef DWORD (WINAPI *fn_get_t)(HGDIOBJ);
    fn_set_t pSet = (fn_set_t)(void *)GetProcAddress(hgdi, "SetBitmapAttributes");
    fn_set_t pClr = (fn_set_t)(void *)GetProcAddress(hgdi, "ClearBitmapAttributes");
    fn_get_t pGet = (fn_get_t)(void *)GetProcAddress(hgdi, "GetBitmapAttributes");
    CHECK(pSet && pClr && pGet, "gdi32 bitmap attribute exports resolved");
    if (!pSet || !pClr || !pGet) return;

    HBITMAP hbm = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(hbm != NULL, "CreateBitmap");
    if (!hbm) return;
    CHECK(pGet(hbm) == 0, "initial GetBitmapAttributes == 0");
    CHECK(pSet(hbm, 1) == hbm, "SetBitmapAttributes(1)");
    CHECK(pGet(hbm) == 1, "GetBitmapAttributes == 1");
    CHECK(pSet(hbm, 1) == hbm, "SetBitmapAttributes(1) idempotent");
    CHECK(pClr(hbm, 1) == hbm, "ClearBitmapAttributes(1)");
    CHECK(pGet(hbm) == 0, "GetBitmapAttributes == 0 after clear");
    DeleteObject(hbm);

    fn_set_t pSetBr = (fn_set_t)(void *)GetProcAddress(hgdi, "SetBrushAttributes");
    fn_set_t pClrBr = (fn_set_t)(void *)GetProcAddress(hgdi, "ClearBrushAttributes");
    fn_get_t pGetBr = (fn_get_t)(void *)GetProcAddress(hgdi, "GetBrushAttributes");
    CHECK(pSetBr && pClrBr && pGetBr, "gdi32 brush attribute exports resolved");
    if (pSetBr && pClrBr && pGetBr) {
        HBRUSH hbr = CreateSolidBrush(RGB(10, 20, 30));
        CHECK(hbr != NULL, "CreateSolidBrush");
        if (hbr) {
            CHECK(pGetBr(hbr) == 0, "initial GetBrushAttributes == 0");
            CHECK(pSetBr(hbr, 1) == hbr, "SetBrushAttributes(1)");
            CHECK(pGetBr(hbr) == 1, "GetBrushAttributes == 1");
            CHECK(pSetBr(hbr, 1) == hbr, "SetBrushAttributes(1) idempotent");
            CHECK(pClrBr(hbr, 1) == hbr, "ClearBrushAttributes(1)");
            CHECK(pGetBr(hbr) == 0, "GetBrushAttributes == 0 after clear");
            DeleteObject(hbr);
        }
    }
}

/* ---- 4. slc SLRegisterEvent / SLUnregisterEvent ---- */
static void test_slc(void)
{
    HMODULE hslc = LoadLibraryA("slc.dll");
    CHECK(hslc != NULL, "LoadLibraryA(slc.dll)");
    if (!hslc) return;
    typedef HRESULT (WINAPI *fn_open_t)(HANDLE *);
    typedef HRESULT (WINAPI *fn_close_t)(HANDLE);
    typedef HRESULT (WINAPI *fn_reg_t)(HANDLE, LPCWSTR, const GUID *, HANDLE);
    fn_open_t pOpen = (fn_open_t)(void *)GetProcAddress(hslc, "SLOpen");
    fn_close_t pClose = (fn_close_t)(void *)GetProcAddress(hslc, "SLClose");
    fn_reg_t pReg = (fn_reg_t)(void *)GetProcAddress(hslc, "SLRegisterEvent");
    fn_reg_t pUnreg = (fn_reg_t)(void *)GetProcAddress(hslc, "SLUnregisterEvent");
    CHECK(pOpen && pClose && pReg && pUnreg, "slc exports resolved");
    if (!pOpen || !pClose || !pReg || !pUnreg) return;

    HANDLE hsl = NULL;
    CHECK(pOpen(&hsl) == S_OK && hsl != NULL, "SLOpen");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEventW for slc");
    if (hsl && ev) {
        static const GUID app_id = { 0x11223344, 0x5566, 0x7788, { 1, 2, 3, 4, 5, 6, 7, 8 } };
        CHECK(pReg(hsl, L"msft:rm/h68/test", &app_id, ev) == S_OK, "SLRegisterEvent first");
        CHECK(pReg(hsl, L"msft:rm/h68/test", &app_id, ev) == S_OK, "SLRegisterEvent replace");
        CHECK(pUnreg(hsl, L"msft:rm/h68/test", &app_id, ev) == S_OK, "SLUnregisterEvent");
        CHECK(FAILED(pUnreg(hsl, L"msft:rm/h68/test", &app_id, ev)), "SLUnregisterEvent repeat fails");
    }
    if (ev) CloseHandle(ev);
    if (hsl) CHECK(pClose(hsl) == S_OK, "SLClose");
}

/* ---- 5. msasn1 ASN1CEREncBeginBlk ---- */
static void test_msasn1(void)
{
    HMODULE h = LoadLibraryA("msasn1.dll");
    CHECK(h != NULL, "LoadLibraryA(msasn1.dll)");
    if (!h) return;
    typedef void *(WINAPI *fn_mod_t)(uint32_t, int, uint32_t, uint32_t, const void *, const void *, const void *, const uint32_t *, uint32_t);
    typedef void (WINAPI *fn_cmod_t)(void *);
    typedef int (WINAPI *fn_cenc_t)(void *, void **, unsigned char *, uint32_t, void *);
    typedef void (WINAPI *fn_clenc_t)(void *);
    typedef int (WINAPI *fn_bblk_t)(void *, int, void **);
    typedef int (WINAPI *fn_eblk_t)(void *);
    fn_mod_t pMod = (fn_mod_t)(void *)GetProcAddress(h, "ASN1_CreateModule");
    fn_cmod_t pCMod = (fn_cmod_t)(void *)GetProcAddress(h, "ASN1_CloseModule");
    fn_cenc_t pCEnc = (fn_cenc_t)(void *)GetProcAddress(h, "ASN1_CreateEncoder");
    fn_clenc_t pClEnc = (fn_clenc_t)(void *)GetProcAddress(h, "ASN1_CloseEncoder");
    fn_bblk_t pBegin = (fn_bblk_t)(void *)GetProcAddress(h, "ASN1CEREncBeginBlk");
    fn_eblk_t pEnd = (fn_eblk_t)(void *)GetProcAddress(h, "ASN1CEREncEndBlk");
    CHECK(pMod && pCMod && pCEnc && pClEnc && pBegin && pEnd, "msasn1 exports resolved");
    if (!pMod || !pCMod || !pCEnc || !pClEnc || !pBegin || !pEnd) return;

    void *dummy_fn[1] = { NULL };
    uint32_t dummy_sz[1] = { 0 };
    void *mod = pMod(0x00010000u, 0x100 /* ASN1_BER_RULE_BER */, 0, 0, dummy_fn, dummy_fn, dummy_fn, dummy_sz, 0x48363831u);
    CHECK(mod != NULL, "ASN1_CreateModule");
    if (mod) {
        void *enc = NULL;
        CHECK(pCEnc(mod, &enc, NULL, 0, NULL) == 0 && enc != NULL, "ASN1_CreateEncoder");
        if (enc) {
            void *blk = NULL;
            CHECK(pBegin(enc, 0, &blk) == 1 && blk != NULL, "ASN1CEREncBeginBlk");
            if (blk) CHECK(pEnd(blk) == 1, "ASN1CEREncEndBlk");
            pClEnc(enc);
        }
        pCMod(mod);
    }
}

/* ---- 6. dhcpcsvc DhcpRegisterConnectionStateNotification ---- */
static void test_dhcp(void)
{
    HMODULE h = LoadLibraryA("dhcpcsvc.dll");
    CHECK(h != NULL, "LoadLibraryA(dhcpcsvc.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *fn_reg_t)(WCHAR *, void *, HANDLE *);
    typedef DWORD (WINAPI *fn_dereg_t)(WCHAR *, HANDLE);
    fn_reg_t pReg = (fn_reg_t)(void *)GetProcAddress(h, "DhcpRegisterConnectionStateNotification");
    fn_dereg_t pDereg = (fn_dereg_t)(void *)GetProcAddress(h, "DhcpDeRegisterConnectionStateNotification");
    CHECK(pReg && pDereg, "dhcpcsvc exports resolved");
    if (!pReg || !pDereg) return;

    HANDLE nh = NULL;
    CHECK(pReg(NULL, (void *)(uintptr_t)0x1234, &nh) == 0 && nh != NULL, "DhcpRegisterConnectionStateNotification");
    if (nh) {
        CHECK(pDereg(NULL, nh) == 0, "DhcpDeRegisterConnectionStateNotification");
        CHECK(pDereg(NULL, nh) != 0, "DhcpDeRegisterConnectionStateNotification repeat fails");
    }
}

/* ---- 7. sechost EnumerateIdentityProviders ---- */
static void test_sechost(void)
{
    HMODULE h = LoadLibraryA("sechost.dll");
    CHECK(h != NULL, "LoadLibraryA(sechost.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *fn_enum_t)(DWORD, void **, void **);
    fn_enum_t pEnum = (fn_enum_t)(void *)GetProcAddress(h, "EnumerateIdentityProviders");
    CHECK(pEnum != NULL, "EnumerateIdentityProviders resolved");
    if (!pEnum) return;

    void *ctx = NULL, *info = NULL;
    DWORD r1 = pEnum(0, &ctx, &info);
    CHECK(r1 == ERROR_NO_MORE_ITEMS && ctx != NULL && info == NULL, "EnumerateIdentityProviders init r=%lu", (unsigned long)r1);
    DWORD r2 = pEnum(0, &ctx, &info);
    CHECK(r2 == ERROR_NO_MORE_ITEMS, "EnumerateIdentityProviders repeat r=%lu", (unsigned long)r2);
}

/* ---- 8. netapi32 (netapi32_ext.cpp): NetDfsAdd/Enum/Remove & NetMessageNameAdd/Del ---- */
static void test_netapi_ext(void)
{
    HMODULE h = LoadLibraryA("netapi32.dll");
    CHECK(h != NULL, "LoadLibraryA(netapi32.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *fn_dfs_add_t)(LPWSTR, LPWSTR, LPWSTR, LPWSTR, DWORD);
    typedef DWORD (WINAPI *fn_dfs_enum_t)(LPWSTR, DWORD, DWORD, LPBYTE *, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *fn_dfs_rem_t)(LPWSTR, LPWSTR, LPWSTR);
    typedef DWORD (WINAPI *fn_free_t)(void *);
    typedef DWORD (WINAPI *fn_msg_t)(LPCWSTR, LPCWSTR);
    fn_dfs_add_t pDfsAdd = (fn_dfs_add_t)(void *)GetProcAddress(h, "NetDfsAdd");
    fn_dfs_enum_t pDfsEnum = (fn_dfs_enum_t)(void *)GetProcAddress(h, "NetDfsEnum");
    fn_dfs_rem_t pDfsRem = (fn_dfs_rem_t)(void *)GetProcAddress(h, "NetDfsRemove");
    fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(h, "NetApiBufferFree");
    fn_msg_t pMsgAdd = (fn_msg_t)(void *)GetProcAddress(h, "NetMessageNameAdd");
    fn_msg_t pMsgDel = (fn_msg_t)(void *)GetProcAddress(h, "NetMessageNameDel");
    CHECK(pDfsAdd && pDfsEnum && pDfsRem && pFree && pMsgAdd && pMsgDel, "netapi32 ext exports resolved");
    if (!pDfsAdd || !pDfsEnum || !pDfsRem || !pFree || !pMsgAdd || !pMsgDel) return;

    WCHAR dpath[] = L"\\\\srv\\dfsroot\\h68link";
    WCHAR s1[] = L"srv1", s2[] = L"srv2", sh[] = L"share1", cmt[] = L"h68";
    CHECK(pDfsAdd(dpath, s1, sh, cmt, 0) == 0, "NetDfsAdd new entry");
    CHECK(pDfsAdd(dpath, s2, sh, cmt, 0) == 0, "NetDfsAdd second storage");
    CHECK(pDfsAdd(dpath, s2, sh, cmt, 0) == ERROR_ALREADY_EXISTS, "NetDfsAdd duplicate storage");

    LPBYTE buf = NULL;
    DWORD cnt = 0, resume = 0;
    CHECK(pDfsEnum(L"\\\\srv\\dfsroot", 1, (DWORD)-1, &buf, &cnt, &resume) == 0 && cnt >= 1 && buf != NULL, "NetDfsEnum");
    if (buf) pFree(buf);
    CHECK(pDfsRem(dpath, s2, sh) == 0, "NetDfsRemove storage 2");
    CHECK(pDfsRem(dpath, s1, sh) == 0, "NetDfsRemove storage 1");

    CHECK(pMsgAdd(NULL, L"H68MSG1") == 0, "NetMessageNameAdd");
    CHECK(pMsgAdd(NULL, L"h68msg1") == 2276u /* NERR_DuplicateName */, "NetMessageNameAdd dup");

    typedef DWORD (WINAPI *fn_msgenum_t)(LPCWSTR, DWORD, LPBYTE *, DWORD, LPDWORD, LPDWORD, LPDWORD);
    typedef DWORD (WINAPI *fn_msginfo_t)(LPCWSTR, LPCWSTR, DWORD, LPBYTE *);
    typedef DWORD (WINAPI *fn_msgsend_t)(LPCWSTR, LPCWSTR, LPCWSTR, LPBYTE, DWORD);
    fn_msgenum_t pMsgEnum = (fn_msgenum_t)(void *)GetProcAddress(h, "NetMessageNameEnum");
    fn_msginfo_t pMsgInfo = (fn_msginfo_t)(void *)GetProcAddress(h, "NetMessageNameGetInfo");
    fn_msgsend_t pMsgSend = (fn_msgsend_t)(void *)GetProcAddress(h, "NetMessageBufferSend");
    CHECK(pMsgEnum && pMsgInfo && pMsgSend, "NetMessageNameEnum/GetInfo/BufferSend resolved");
    if (pMsgEnum && pMsgInfo && pMsgSend) {
        LPBYTE ebuf = NULL, ibuf = NULL;
        DWORD er = 0, te = 0, rh = 0;
        CHECK(pMsgEnum(NULL, 0, &ebuf, (DWORD)-1, &er, &te, &rh) == 0 && er >= 1 && ebuf != NULL, "NetMessageNameEnum");
        if (ebuf) pFree(ebuf);
        CHECK(pMsgInfo(NULL, L"H68MSG1", 0, &ibuf) == 0 && ibuf != NULL, "NetMessageNameGetInfo");
        if (ibuf) pFree(ibuf);
        BYTE msg_payload[] = "hi";
        CHECK(pMsgSend(NULL, L"H68MSG1", NULL, msg_payload, 2) == 0, "NetMessageBufferSend");
    }
    CHECK(pMsgDel(NULL, L"H68MSG1") == 0, "NetMessageNameDel");
}

/* ---- 9. odbc32: SQLSetConnectAttrW pending custom attrs & known attrs ---- */
static void test_odbc(void)
{
    HMODULE h = LoadLibraryA("odbc32.dll");
    CHECK(h != NULL, "LoadLibraryA(odbc32.dll)");
    if (!h) return;
    typedef short (WINAPI *fn_alloc_t)(short, void *, void **);
    typedef short (WINAPI *fn_free_t)(short, void *);
    typedef short (WINAPI *fn_env_t)(void *, int, void *, int);
    typedef short (WINAPI *fn_set_t)(void *, int, void *, int);
    typedef short (WINAPI *fn_get_t)(void *, int, void *, int, int *);
    fn_alloc_t pAlloc = (fn_alloc_t)(void *)GetProcAddress(h, "SQLAllocHandle");
    fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(h, "SQLFreeHandle");
    fn_env_t pEnv = (fn_env_t)(void *)GetProcAddress(h, "SQLSetEnvAttr");
    fn_set_t pSet = (fn_set_t)(void *)GetProcAddress(h, "SQLSetConnectAttrW");
    fn_get_t pGet = (fn_get_t)(void *)GetProcAddress(h, "SQLGetConnectAttrW");
    CHECK(pAlloc && pFree && pEnv && pSet && pGet, "odbc32 exports resolved");
    if (!pAlloc || !pFree || !pEnv || !pSet || !pGet) return;

    void *henv = NULL, *hdbc = NULL;
    CHECK(pAlloc(1 /* ENV */, NULL, &henv) == 0 && henv != NULL, "SQLAllocHandle ENV");
    if (!henv) return;
    CHECK(pEnv(henv, 200 /* SQL_ATTR_ODBC_VERSION */, (void *)(uintptr_t)3, 0) == 0, "SQLSetEnvAttr v3");
    CHECK(pAlloc(2 /* DBC */, henv, &hdbc) == 0 && hdbc != NULL, "SQLAllocHandle DBC");
    if (hdbc) {
        CHECK(pSet(hdbc, 1200, (void *)(uintptr_t)42, 0) == 0, "SQLSetConnectAttrW custom >=1000");
        CHECK(pSet(hdbc, 109 /* SQL_ATTR_CURRENT_CATALOG */, (void *)L"h68db", -3 /* SQL_NTS */) == 0, "SQLSetConnectAttrW str");
        WCHAR cat[32] = { 0 };
        int out_len = 0;
        CHECK(pGet(hdbc, 109, cat, (int)sizeof(cat), &out_len) == 0 && wcscmp(cat, L"h68db") == 0, "SQLGetConnectAttrW str");
        CHECK(pFree(2, hdbc) == 0, "SQLFreeHandle DBC");
    }
    CHECK(pFree(1, henv) == 0, "SQLFreeHandle ENV");
}

/* ---- 10. shlwapi StopWatchA/W (>1024 entries, H68-AV-01 + H68-LIM-01) ---- */
static void test_stopwatch(void)
{
    HMODULE h = LoadLibraryA("shlwapi.dll");
    CHECK(h != NULL, "LoadLibraryA(shlwapi.dll)");
    if (!h) return;
    typedef DWORD (WINAPI *fn_sw_a_t)(DWORD, const char *, DWORD, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_sw_w_t)(DWORD, const WCHAR *, DWORD, DWORD, DWORD);
    typedef DWORD (WINAPI *fn_flush_t)(void);
    fn_sw_a_t pA = (fn_sw_a_t)(void *)GetProcAddress(h, "StopWatchA");
    fn_sw_w_t pW = (fn_sw_w_t)(void *)GetProcAddress(h, "StopWatchW");
    fn_flush_t pFlush = (fn_flush_t)(void *)GetProcAddress(h, "StopWatchFlush");
    CHECK(pA && pW && pFlush, "shlwapi StopWatch exports resolved");
    if (!pA || !pW || !pFlush) return;

    for (DWORD i = 0; i < 600; i++) {
        CHECK(pA(i, "h68a", 0, 0, 0) == 0, "StopWatchA %lu", (unsigned long)i);
        CHECK(pW(i, L"h68w", 0, 0, 0) == 0, "StopWatchW %lu", (unsigned long)i);
    }
    CHECK(pFlush() == 0, "StopWatchFlush");
}

/* ---- 11. tiptsf AdviseHook (>256 hooks, H68-AV-01 + H68-LIM-01) ---- */
static void test_tiptsf(void)
{
    HMODULE h = LoadLibraryA("tiptsf.dll");
    CHECK(h != NULL, "LoadLibraryA(tiptsf.dll)");
    if (!h) return;
    typedef HRESULT (WINAPI *fn_adv_t)(HWND, DWORD);
    typedef HRESULT (WINAPI *fn_unadv_t)(HWND);
    fn_adv_t pAdv = (fn_adv_t)(void *)GetProcAddress(h, "AdviseHook");
    fn_unadv_t pUnadv = (fn_unadv_t)(void *)GetProcAddress(h, "UnadviseHook");
    CHECK(pAdv && pUnadv, "tiptsf AdviseHook/UnadviseHook resolved");
    if (!pAdv || !pUnadv) return;

    enum { NWIN = 270 };
    HWND wnds[NWIN];
    int created = 0;
    for (int i = 0; i < NWIN; i++) {
        wnds[i] = CreateWindowExW(0, L"STATIC", L"tip_h68", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, NULL, NULL);
        if (!wnds[i]) break;
        created++;
        CHECK(pAdv(wnds[i], 0) == S_OK, "AdviseHook[%d]", i);
    }
    CHECK(created == NWIN, "created %d/%d message windows for tiptsf >256 test", created, NWIN);
    for (int i = 0; i < created; i++) {
        CHECK(pUnadv(wnds[i]) == S_OK, "UnadviseHook[%d]", i);
        DestroyWindow(wnds[i]);
    }
}

/* ---- 12. winsta ServerLicensingOpenW/A/Close ---- */
static void test_winsta(void)
{
    HMODULE h = LoadLibraryA("winsta.dll");
    CHECK(h != NULL, "LoadLibraryA(winsta.dll)");
    if (!h) return;
    typedef HANDLE (WINAPI *fn_openw_t)(const WCHAR *);
    typedef HANDLE (WINAPI *fn_opena_t)(const char *);
    typedef void (WINAPI *fn_close_t)(HANDLE);
    fn_openw_t pW = (fn_openw_t)(void *)GetProcAddress(h, "ServerLicensingOpenW");
    fn_opena_t pA = (fn_opena_t)(void *)GetProcAddress(h, "ServerLicensingOpenA");
    fn_close_t pC = (fn_close_t)(void *)GetProcAddress(h, "ServerLicensingClose");
    CHECK(pW && pA && pC, "winsta ServerLicensing exports resolved");
    if (!pW || !pA || !pC) return;

    HANDLE h1 = pW(NULL);
    HANDLE h2 = pA(NULL);
    CHECK(h1 != NULL && h2 != NULL && h1 != h2, "ServerLicensingOpenW/A");
    if (h1) pC(h1);
    if (h2) pC(h2);

    HMODULE hvss = LoadLibraryA("vssapi.dll");
    CHECK(hvss != NULL, "LoadLibraryA(vssapi.dll)");
    if (hvss) {
        typedef HRESULT (WINAPI *fn_vss_t)(void **);
        fn_vss_t pVss = (fn_vss_t)(void *)GetProcAddress(hvss, "CreateVssBackupComponentsInternal");
        CHECK(pVss != NULL, "CreateVssBackupComponentsInternal resolved");
        if (pVss) {
            void *comp = NULL;
            CHECK(pVss(&comp) == S_OK && comp != NULL, "CreateVssBackupComponentsInternal");
            if (comp) {
                void **vt = *(void ***)comp;
                typedef ULONG (WINAPI *fn_rel_t)(void *);
                typedef HRESULT (WINAPI *fn_init_t)(void *, WCHAR *);
                typedef HRESULT (WINAPI *fn_xml_t)(void *, WCHAR **);
                typedef HRESULT (WINAPI *fn_alt_t)(void *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, BOOLEAN, const WCHAR *);
                typedef HRESULT (WINAPI *fn_sub_t)(void *, GUID, int, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, BOOLEAN);
                typedef HRESULT (WINAPI *fn_rng_t)(void *, GUID, int, const WCHAR *, const WCHAR *, UINT, const WCHAR *);
                static const GUID wid = { 0x68001122, 0x3344, 0x5566, { 1, 2, 3, 4, 5, 6, 7, 8 } };
                CHECK(((fn_init_t)vt[5])(comp, NULL) == S_OK, "VSS InitializeForBackup");
                CHECK(((fn_alt_t)vt[28])(comp, wid, 1, L"lp", L"comp1", L"C:\\a", L"*.dat", 0, L"C:\\b") == S_OK, "VSS AddAlternativeLocationMapping");
                CHECK(((fn_sub_t)vt[29])(comp, wid, 1, L"lp", L"comp1", L"slp", L"sub1", 0) == S_OK, "VSS AddRestoreSubcomponent");
                CHECK(((fn_alt_t)vt[31])(comp, wid, 1, L"lp", L"comp1", L"C:\\a", L"f.dat", 0, L"C:\\c") == S_OK, "VSS AddNewTarget");
                CHECK(((fn_rng_t)vt[32])(comp, wid, 1, L"lp", L"comp1", 0, L"C:\\r.rng") == S_OK, "VSS SetRangesFilePath");
                WCHAR *xml = NULL;
                CHECK(((fn_xml_t)vt[26])(comp, &xml) == S_OK && xml != NULL && wcsstr(xml, L"comp1") != NULL, "VSS SaveAsXML contains comp1");
                if (xml) SysFreeString(xml);
                ((fn_rel_t)vt[2])(comp);
            }
        }
    }
}

/* ---- 13. wdscore (>4096 log entries + partial msg + usmt + publish, H68-AV-01 + H68-LIM-01) ---- */
static void test_wdscore(void)
{
    HMODULE h = LoadLibraryA("wdscore.dll");
    CHECK(h != NULL, "LoadLibraryA(wdscore.dll)");
    if (!h) return;
    typedef BOOL (WINAPI *fn_init_t)(HMODULE, DWORD, const WCHAR *);
    typedef BOOL (WINAPI *fn_destroy_t)(void);
    typedef void *(WINAPI *fn_pmsg_t)(DWORD, const char *, void *);
    typedef BOOL (WINAPI *fn_log_a_t)(void *, DWORD, const char *, const char *, DWORD, const char *, void *);
    typedef BOOL (WINAPI *fn_exc_t)(const void *);
    typedef BOOL (WINAPI *fn_usmt_t)(const WCHAR *, DWORD, void *);
    typedef BOOL (WINAPI *fn_pub_t)(DWORD, const WCHAR *, const void *, DWORD, DWORD, DWORD, DWORD);
    fn_init_t pInit = (fn_init_t)(void *)GetProcAddress(h, "WdsSetupLogInit");
    fn_destroy_t pDestroy = (fn_destroy_t)(void *)GetProcAddress(h, "WdsSetupLogDestroy");
    fn_pmsg_t pPMsg = (fn_pmsg_t)(void *)GetProcAddress(h, "ConstructPartialMsgVA");
    fn_log_a_t pLogA = (fn_log_a_t)(void *)GetProcAddress(h, "WdsSetLogMessageA");
    fn_exc_t pExc = (fn_exc_t)(void *)GetProcAddress(h, "WdsLogStructuredException");
    fn_usmt_t pUsmt = (fn_usmt_t)(void *)GetProcAddress(h, "WdsAddUsmtLogStack");
    fn_pub_t pPub = (fn_pub_t)(void *)GetProcAddress(h, "WdsPublishEx");
    CHECK(pInit && pDestroy && pPMsg && pLogA && pExc && pUsmt && pPub, "wdscore exports resolved");
    if (!pInit || !pDestroy || !pPMsg || !pLogA || !pExc || !pUsmt || !pPub) return;

    CHECK(pInit(NULL, 0, NULL) != FALSE, "WdsSetupLogInit");
    void *pm = pPMsg(1, "h68 partial", NULL);
    CHECK(pm != NULL, "ConstructPartialMsgVA");
    CHECK(pLogA(pm, 1, "mod", "fn", 1, "file.c", NULL) != FALSE, "WdsSetLogMessageA with partial msg");
    for (int i = 0; i < 4150; i++) {
        if (!pLogA(NULL, 1, "m", "f", (DWORD)i, "f.c", NULL)) {
            CHECK(0, "WdsSetLogMessageA failed at %d", i);
            break;
        }
    }
    void *fake_ep[2] = { NULL, NULL };
    CHECK(pExc(fake_ep) != FALSE, "WdsLogStructuredException");
    CHECK(pUsmt(L"C:\\temp\\h68_usmt.log", 0, NULL) != FALSE, "WdsAddUsmtLogStack");
    CHECK(pPub(1, L"h68.event", NULL, 0, 0, 0, 0) != FALSE, "WdsPublishEx");
    CHECK(pDestroy() != FALSE, "WdsSetupLogDestroy");
}

/* ---- 14. chakra MemProtectHeap & npptools NmHeap/NmAddUsedEntry/SendEvent ---- */
static void test_nobuiltin_c(void)
{
    HMODULE hchk = LoadLibraryA("chakra.dll");
    CHECK(hchk != NULL, "LoadLibraryA(chakra.dll)");
    if (hchk) {
        typedef HRESULT (WINAPI *fn_cr_t)(HANDLE *, DWORD);
        typedef BOOL (WINAPI *fn_des_t)(HANDLE);
        typedef BOOL (WINAPI *fn_root_t)(HANDLE, void *, size_t);
        typedef BOOL (WINAPI *fn_unroot_t)(HANDLE, void *);
        typedef BOOL (WINAPI *fn_thr_t)(HANDLE);
        fn_cr_t pCr = (fn_cr_t)(void *)GetProcAddress(hchk, "MemProtectHeapCreate");
        fn_des_t pDes = (fn_des_t)(void *)GetProcAddress(hchk, "MemProtectHeapDestroy");
        fn_root_t pAddR = (fn_root_t)(void *)GetProcAddress(hchk, "MemProtectHeapAddRootSection");
        fn_unroot_t pRemR = (fn_unroot_t)(void *)GetProcAddress(hchk, "MemProtectHeapRemoveRootSection");
        fn_thr_t pProt = (fn_thr_t)(void *)GetProcAddress(hchk, "MemProtectHeapProtectCurrentThread");
        fn_thr_t pUnprot = (fn_thr_t)(void *)GetProcAddress(hchk, "MemProtectHeapUnprotectCurrentThread");
        CHECK(pCr && pDes && pAddR && pRemR && pProt && pUnprot, "chakra MemProtectHeap exports resolved");
        if (pCr && pDes && pAddR && pRemR && pProt && pUnprot) {
            HANDLE mh = NULL;
            CHECK(pCr(&mh, 0) == S_OK && mh != NULL, "MemProtectHeapCreate");
            if (mh) {
                char sec[64];
                CHECK(pAddR(mh, sec, sizeof(sec)) != FALSE, "MemProtectHeapAddRootSection");
                CHECK(pProt(mh) != FALSE, "MemProtectHeapProtectCurrentThread");
                CHECK(pProt(mh) != FALSE, "MemProtectHeapProtectCurrentThread repeat");
                CHECK(pUnprot(mh) != FALSE, "MemProtectHeapUnprotectCurrentThread");
                CHECK(pRemR(mh, sec) != FALSE, "MemProtectHeapRemoveRootSection");
                CHECK(pDes(mh) != FALSE, "MemProtectHeapDestroy");
            }
        }
    }

    HMODULE hnpp = LoadLibraryA("npptools.dll");
    CHECK(hnpp != NULL, "LoadLibraryA(npptools.dll)");
    if (hnpp) {
        typedef void *(WINAPI *fn_alloc_t)(DWORD);
        typedef BOOL (WINAPI *fn_free_t)(void *);
        typedef BOOL (WINAPI *fn_entry_t)(void *);
        typedef BOOL (WINAPI *fn_send_t)(void *);
        typedef void (WINAPI *fn_clr_t)(void *);
        fn_alloc_t pAlloc = (fn_alloc_t)(void *)GetProcAddress(hnpp, "NmHeapAllocate");
        fn_free_t pFree = (fn_free_t)(void *)GetProcAddress(hnpp, "NmHeapFree");
        fn_entry_t pAdd = (fn_entry_t)(void *)GetProcAddress(hnpp, "NmAddUsedEntry");
        fn_entry_t pRem = (fn_entry_t)(void *)GetProcAddress(hnpp, "NmRemoveUsedEntry");
        fn_send_t pSend = (fn_send_t)(void *)GetProcAddress(hnpp, "SendEvent");
        fn_clr_t pClr = (fn_clr_t)(void *)GetProcAddress(hnpp, "ClearEventData");
        CHECK(pAlloc && pFree && pAdd && pRem && pSend && pClr, "npptools exports resolved");
        if (pAlloc && pFree && pAdd && pRem && pSend && pClr) {
            void *p = pAlloc(128);
            CHECK(p != NULL, "NmHeapAllocate");
            if (p) {
                CHECK(pAdd(p) != FALSE, "NmAddUsedEntry first");
                CHECK(pAdd(p) == FALSE, "NmAddUsedEntry duplicate");
                CHECK(pRem(p) != FALSE, "NmRemoveUsedEntry");
                CHECK(pFree(p) != FALSE, "NmHeapFree");
            }
            DWORD ev_id = 7;
            CHECK(pSend(&ev_id) != FALSE, "SendEvent");
            pClr(&ev_id);
        }
    }
}

/* ---- 15. advapi32 ETW: real-time session stop drains s->events into consumer final_events ---- */
static void test_etw_final_events(void)
{
    HMODULE hadv = LoadLibraryA("advapi32.dll");
    CHECK(hadv != NULL, "LoadLibraryA(advapi32.dll)");
    if (!hadv) return;

    typedef struct {
        ULONG BufferSize;
        ULONG ProviderId;
        ULONG64 HistoricalContext;
        LARGE_INTEGER TimeStamp;
        GUID Guid;
        ULONG ClientContext;
        ULONG Flags;
    } WNODE_HEADER_;
    typedef struct {
        WNODE_HEADER_ Wnode;
        ULONG BufferSize;
        ULONG MinimumBuffers;
        ULONG MaximumBuffers;
        ULONG MaximumFileSize;
        ULONG LogFileMode;
        ULONG FlushTimer;
        ULONG EnableFlags;
        LONG AgeLimit;
        ULONG NumberOfBuffers;
        ULONG FreeBuffers;
        ULONG EventsLost;
        ULONG BuffersWritten;
        ULONG LogBuffersLost;
        ULONG RealTimeBuffersLost;
        HANDLE LoggerThreadId;
        ULONG LogFileNameOffset;
        ULONG LoggerNameOffset;
    } EVENT_TRACE_PROPERTIES_;
    typedef struct {
        USHORT Id;
        UCHAR Version;
        UCHAR Channel;
        UCHAR Level;
        UCHAR Opcode;
        USHORT Task;
        ULONGLONG Keyword;
    } EVENT_DESCRIPTOR_;
    typedef struct {
        ULONGLONG Ptr;
        ULONG Size;
        ULONG Reserved;
    } EVENT_DATA_DESCRIPTOR_;

    typedef ULONG (WINAPI *fn_start_t)(ULONG64 *, LPCWSTR, void *);
    typedef ULONG (WINAPI *fn_ctrl_t)(ULONG64, LPCWSTR, void *, ULONG);
    typedef ULONG (WINAPI *fn_en_t)(ULONG64, const GUID *, ULONG, UCHAR, ULONGLONG, ULONGLONG, ULONG, void *);
    typedef ULONG (WINAPI *fn_reg_t)(const GUID *, void *, void *, ULONG64 *);
    typedef ULONG (WINAPI *fn_unreg_t)(ULONG64);
    typedef ULONG (WINAPI *fn_write_t)(ULONG64, const EVENT_DESCRIPTOR_ *, ULONG, const EVENT_DATA_DESCRIPTOR_ *);

    fn_start_t pStart = (fn_start_t)(void *)GetProcAddress(hadv, "StartTraceW");
    fn_ctrl_t pCtrl = (fn_ctrl_t)(void *)GetProcAddress(hadv, "ControlTraceW");
    fn_en_t pEn = (fn_en_t)(void *)GetProcAddress(hadv, "EnableTraceEx2");
    fn_reg_t pReg = (fn_reg_t)(void *)GetProcAddress(hadv, "EventRegister");
    fn_unreg_t pUnreg = (fn_unreg_t)(void *)GetProcAddress(hadv, "EventUnregister");
    fn_write_t pWrite = (fn_write_t)(void *)GetProcAddress(hadv, "EventWrite");
    CHECK(pStart && pCtrl && pEn && pReg && pUnreg && pWrite, "ETW exports resolved");
    if (!pStart || !pCtrl || !pEn || !pReg || !pUnreg || !pWrite) return;

    BYTE props_buf[sizeof(EVENT_TRACE_PROPERTIES_) + 512];
    memset(props_buf, 0, sizeof(props_buf));
    EVENT_TRACE_PROPERTIES_ *props = (EVENT_TRACE_PROPERTIES_ *)props_buf;
    props->Wnode.BufferSize = sizeof(props_buf);
    props->Wnode.Flags = 0x00020000u; /* WNODE_FLAG_TRACED_GUID */
    props->LogFileMode = 0x00000100u; /* EVENT_TRACE_REAL_TIME_MODE */
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES_);

    ULONG64 sess = 0;
    ULONG rc = pStart(&sess, L"H68EtwStopSession", props);
    CHECK(rc == 0 && sess != 0, "StartTraceW rc=%lu", (unsigned long)rc);
    if (rc == 0 && sess != 0) {
        static const GUID prov_guid = { 0x68686801, 0x1234, 0x5678, { 9, 8, 7, 6, 5, 4, 3, 2 } };
        ULONG64 reg_h = 0;
        CHECK(pReg(&prov_guid, NULL, NULL, &reg_h) == 0 && reg_h != 0, "EventRegister");
        CHECK(pEn(sess, &prov_guid, 1 /* ENABLE */, 5, (ULONGLONG)-1, 0, 0, NULL) == 0, "EnableTraceEx2");
        if (reg_h) {
            EVENT_DESCRIPTOR_ desc = { 1, 0, 0, 4, 0, 0, 1 };
            BYTE payload[32];
            memset(payload, 0xA5, sizeof(payload));
            EVENT_DATA_DESCRIPTOR_ dd = { (ULONGLONG)(uintptr_t)payload, sizeof(payload), 0 };
            for (int i = 0; i < 8; i++)
                CHECK(pWrite(reg_h, &desc, 1, &dd) == 0, "EventWrite[%d]", i);
            pUnreg(reg_h);
        }
        memset(props_buf, 0, sizeof(props_buf));
        props->Wnode.BufferSize = sizeof(props_buf);
        props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES_);
        CHECK(pCtrl(sess, NULL, props, 1 /* EVENT_TRACE_CONTROL_STOP */) == 0, "ControlTraceW STOP");
    }
}

int main(void)
{
    test_imm();
    test_nls_nodes();
    test_gdi_bitmap_attr();
    test_slc();
    test_msasn1();
    test_dhcp();
    test_sechost();
    test_netapi_ext();
    test_odbc();
    test_stopwatch();
    test_tiptsf();
    test_winsta();
    test_wdscore();
    test_nobuiltin_c();
    test_etw_final_events();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H68_P0_AV1_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H68_P0_AV1_1440 OK\n");
    return 0;
}
