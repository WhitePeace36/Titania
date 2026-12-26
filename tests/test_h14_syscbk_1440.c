/*
 * Regression test for Hunt-14 LT-C2-04 & LT-C2-07 (and advapi32_ext LT-C2-03)
 * guest callback tt_code_callable validation across:
 *   - comctl32 (src/dpa.cpp): DPA_LoadStream / DPA_SaveStream + IStream vtable slots
 *   - dbghelp (src/dbghelp.cpp): WinDbgExtensionDllInit lpOutputRoutine / lpGetExpressionRoutine
 *   - setupapi (src/setupapi_inf.cpp): SetupCommitFileQueueW/A, DriverStoreEnumDriverPackageW/A,
 *                                      pSetupStringTableEnum, PnpEnumDrpFile
 *   - rstrtmgr (src/rstrtmgr.cpp): RmShutdown / RmRestart
 *   - winbio (src/winbio.cpp): WinBioAsyncOpenFramework / invoke_async_cb / WinBioAsyncOpenSession /
 *                              WinBio*WithCallback / WinBioRegisterEventMonitor / WinBioRegisterServiceMonitor
 *   - advapi32 (src/advapi32_ext.cpp): TreeSetNamedSecurityInfoW / TreeResetNamedSecurityInfoW,
 *                                      ReadEncryptedFileRaw / WriteEncryptedFileRaw,
 *                                      OpenThreadWaitChainSession / GetThreadWaitChain
 *   - bluetoothapis (src/bluetooth_bth.cpp): BluetoothSdpEnumAttributes
 *
 * Prints TEST_H14_SYSCBK_1440 OK.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static jmp_buf g_av_jb;

static LONG CALLBACK syscbk_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    g_av_code = ep->ExceptionRecord->ExceptionCode;
    longjmp(g_av_jb, 1);
}

#define RUN_SAFE(stmt, msg) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; stmt; g_av_armed = 0; } \
    CHECK(g_av_code == 0, msg " unexpected AV (0x%08lx)", (unsigned long)g_av_code); \
} while (0)

#define CHECK_AV(expr, msg) do { \
    g_av_code = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; (void)(expr); g_av_armed = 0; } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION, msg " expected AV (exc=0x%08lx)", (unsigned long)g_av_code); \
} while (0)

/* ---- 1. comctl32 / dpa.cpp ---- */
typedef struct FakeIStream FakeIStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(FakeIStream *, const void *, void **);
    ULONG   (WINAPI *AddRef)(FakeIStream *);
    ULONG   (WINAPI *Release)(FakeIStream *);
    HRESULT (WINAPI *Read)(FakeIStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(FakeIStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(FakeIStream *, int64_t, DWORD, uint64_t *);
} FakeIStreamVtbl;
struct FakeIStream { const FakeIStreamVtbl *lpVtbl; };

static HRESULT WINAPI fake_qi(FakeIStream *s, const void *r, void **o) { (void)s; (void)r; if (o) *o = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI fake_ar(FakeIStream *s) { (void)s; return 1; }
static ULONG   WINAPI fake_rl(FakeIStream *s) { (void)s; return 1; }
static HRESULT WINAPI fake_rd(FakeIStream *s, void *b, ULONG n, ULONG *g) { (void)s; (void)b; (void)n; if (g) *g = 0; return S_OK; }
static HRESULT WINAPI fake_wr(FakeIStream *s, const void *b, ULONG n, ULONG *w) { (void)s; (void)b; (void)n; if (w) *w = n; return S_OK; }
static HRESULT WINAPI fake_sk(FakeIStream *s, int64_t m, DWORD o, uint64_t *p) { (void)s; (void)m; (void)o; if (p) *p = 0; return S_OK; }
static HRESULT WINAPI fake_dpa_cb(void *info, void *stm, void *inst) { (void)info; (void)stm; (void)inst; return S_OK; }

static void test_dpa(void *rw_page, void *gd_page)
{
    HMODULE hm = LoadLibraryA("comctl32.dll");
    CHECK(hm != NULL, "LoadLibrary comctl32");
    if (!hm) return;

    typedef HANDLE  (WINAPI *pCreate)(int);
    typedef BOOL    (WINAPI *pDestroy)(HANDLE);
    typedef int     (WINAPI *pInsert)(HANDLE, int, void *);
    typedef HRESULT (WINAPI *pLoad)(HANDLE *, void *, void *, void *);
    typedef HRESULT (WINAPI *pSave)(HANDLE, void *, void *, void *);

    pCreate  fnCreate  = (pCreate)GetProcAddress(hm, (LPCSTR)(ULONG_PTR)328);
    pDestroy fnDestroy = (pDestroy)GetProcAddress(hm, (LPCSTR)(ULONG_PTR)329);
    pInsert  fnInsert  = (pInsert)GetProcAddress(hm, (LPCSTR)(ULONG_PTR)334);
    pLoad    fnLoad    = (pLoad)GetProcAddress(hm, (LPCSTR)(ULONG_PTR)9);
    pSave    fnSave    = (pSave)GetProcAddress(hm, (LPCSTR)(ULONG_PTR)10);
    CHECK(fnCreate && fnDestroy && fnInsert && fnLoad && fnSave, "comctl32 DPA exports");
    if (!fnCreate || !fnDestroy || !fnInsert || !fnLoad || !fnSave) return;

    FakeIStreamVtbl good_vtbl = { fake_qi, fake_ar, fake_rl, fake_rd, fake_wr, fake_sk };
    FakeIStream good_stm = { &good_vtbl };
    FakeIStreamVtbl bad_vtbl = good_vtbl;
    bad_vtbl.Seek = (HRESULT (WINAPI *)(FakeIStream *, int64_t, DWORD, uint64_t *))rw_page;
    FakeIStream bad_stm = { &bad_vtbl };

    HANDLE d = fnCreate(4);
    CHECK(d != NULL, "DPA_Create");
    if (!d) return;
    fnInsert(d, 0, (void *)(ULONG_PTR)0x1234);

    HANDLE out = NULL;
    HRESULT hr = S_OK;
    RUN_SAFE(hr = fnLoad(&out, rw_page, &good_stm, NULL), "DPA_LoadStream rw_page");
    CHECK(hr == E_INVALIDARG, "DPA_LoadStream rejects RW pfn (hr=0x%08lx)", (unsigned long)hr);
    RUN_SAFE(hr = fnLoad(&out, gd_page, &good_stm, NULL), "DPA_LoadStream gd_page");
    CHECK(hr == E_INVALIDARG, "DPA_LoadStream rejects GUARD pfn (hr=0x%08lx)", (unsigned long)hr);
    RUN_SAFE(hr = fnLoad(&out, (void *)fake_dpa_cb, &bad_stm, NULL), "DPA_LoadStream bad vtbl");
    CHECK(hr == E_INVALIDARG, "DPA_LoadStream rejects NX IStream vtbl (hr=0x%08lx)", (unsigned long)hr);

    RUN_SAFE(hr = fnSave(d, rw_page, &good_stm, NULL), "DPA_SaveStream rw_page");
    CHECK(hr == E_INVALIDARG, "DPA_SaveStream rejects RW pfn (hr=0x%08lx)", (unsigned long)hr);
    RUN_SAFE(hr = fnSave(d, gd_page, &good_stm, NULL), "DPA_SaveStream gd_page");
    CHECK(hr == E_INVALIDARG, "DPA_SaveStream rejects GUARD pfn (hr=0x%08lx)", (unsigned long)hr);
    RUN_SAFE(hr = fnSave(d, (void *)fake_dpa_cb, &bad_stm, NULL), "DPA_SaveStream bad vtbl");
    CHECK(hr == E_INVALIDARG, "DPA_SaveStream rejects NX IStream vtbl (hr=0x%08lx)", (unsigned long)hr);
    RUN_SAFE(hr = fnSave(d, (void *)fake_dpa_cb, &good_stm, NULL), "DPA_SaveStream valid");
    CHECK(hr == S_OK, "DPA_SaveStream accepts valid cb + vtbl (hr=0x%08lx)", (unsigned long)hr);

    fnDestroy(d);
}

/* ---- 2. dbghelp / dbghelp.cpp ---- */
typedef struct {
    ULONG nSize;
    void *lpOutputRoutine;
    void *lpGetExpressionRoutine;
} WDBG_EXT_HDR_;

static int g_wdbg_out_calls;
static int g_wdbg_eval_calls;
static void __cdecl wdbg_test_out(const char *fmt, ...) { (void)fmt; g_wdbg_out_calls++; }
static ULONG64 WINAPI wdbg_test_eval(const char *expr) { (void)expr; g_wdbg_eval_calls++; return 0; }

static void test_dbghelp(void *rw_page, void *gd_page)
{
    HMODULE hm = LoadLibraryA("dbghelp.dll");
    CHECK(hm != NULL, "LoadLibrary dbghelp");
    if (!hm) return;

    typedef void (WINAPI *pInit)(void *, WORD, WORD);
    typedef void (WINAPI *pLmi)(HANDLE, HANDLE, ULONG64, ULONG, const char *);
    pInit fnInit = (pInit)GetProcAddress(hm, "WinDbgExtensionDllInit");
    pLmi  fnLmi  = (pLmi)GetProcAddress(hm, "lmi");
    CHECK(fnInit && fnLmi, "dbghelp WinDbg extension exports");
    if (!fnInit || !fnLmi) return;

    WDBG_EXT_HDR_ nx_hdr = { (ULONG)sizeof(WDBG_EXT_HDR_), rw_page, rw_page };
    fnInit(&nx_hdr, 10, 0);
    RUN_SAFE(fnLmi(GetCurrentProcess(), GetCurrentThread(), 0, 0, "not_a_hex_symbol"), "dbghelp lmi RW callbacks");

    WDBG_EXT_HDR_ gd_hdr = { (ULONG)sizeof(WDBG_EXT_HDR_), gd_page, gd_page };
    fnInit(&gd_hdr, 10, 0);
    RUN_SAFE(fnLmi(GetCurrentProcess(), GetCurrentThread(), 0, 0, "not_a_hex_symbol"), "dbghelp lmi GUARD callbacks");

    g_wdbg_out_calls = 0;
    g_wdbg_eval_calls = 0;
    WDBG_EXT_HDR_ ok_hdr = { (ULONG)sizeof(WDBG_EXT_HDR_), (void *)wdbg_test_out, (void *)wdbg_test_eval };
    fnInit(&ok_hdr, 10, 0);
    RUN_SAFE(fnLmi(GetCurrentProcess(), GetCurrentThread(), 0, 0, "not_a_hex_symbol"), "dbghelp lmi valid callbacks");
    CHECK(g_wdbg_out_calls >= 1 && g_wdbg_eval_calls >= 1,
          "dbghelp valid callbacks called (out=%d eval=%d)", g_wdbg_out_calls, g_wdbg_eval_calls);

    WDBG_EXT_HDR_ zero_hdr = { (ULONG)sizeof(WDBG_EXT_HDR_), NULL, NULL };
    fnInit(&zero_hdr, 0, 0);
}

/* ---- 3. setupapi / setupapi_inf.cpp ---- */
static UINT WINAPI dummy_file_cb(void *ctx, UINT n, UINT_PTR p1, UINT_PTR p2) { (void)ctx; (void)n; (void)p1; (void)p2; return 1; }
static BOOL WINAPI dummy_drv_w(const WCHAR *p, void *ctx) { (void)p; (void)ctx; return FALSE; }
static BOOL WINAPI dummy_drv_a(const char *p, void *ctx) { (void)p; (void)ctx; return FALSE; }
static BOOL WINAPI dummy_st_cb(void *h, DWORD id, const WCHAR *s, void *ex, DWORD sz, LPARAM lp)
{ (void)h; (void)id; (void)s; (void)ex; (void)sz; (void)lp; return TRUE; }

static void test_setupapi(void *rw_page, void *gd_page)
{
    HMODULE hm = LoadLibraryA("setupapi.dll");
    CHECK(hm != NULL, "LoadLibrary setupapi");
    if (!hm) return;

    typedef HANDLE (WINAPI *pOpenQ)(void);
    typedef BOOL   (WINAPI *pCloseQ)(HANDLE);
    typedef BOOL   (WINAPI *pCommitW)(HWND, HANDLE, void *, void *);
    typedef BOOL   (WINAPI *pCommitA)(HWND, HANDLE, void *, void *);
    typedef LONG   (WINAPI *pDrvW)(void *, void *);
    typedef LONG   (WINAPI *pDrvA)(void *, void *);
    typedef void  *(WINAPI *pStInit)(void);
    typedef void   (WINAPI *pStDestroy)(void *);
    typedef BOOL   (WINAPI *pStEnum)(void *, void *, DWORD, void *, LPARAM);
    typedef DWORD  (WINAPI *pPnpDrp)(void *, void *);

    pOpenQ     fnOpenQ    = (pOpenQ)GetProcAddress(hm, "SetupOpenFileQueue");
    pCloseQ    fnCloseQ   = (pCloseQ)GetProcAddress(hm, "SetupCloseFileQueue");
    pCommitW   fnCommitW  = (pCommitW)GetProcAddress(hm, "SetupCommitFileQueueW");
    pCommitA   fnCommitA  = (pCommitA)GetProcAddress(hm, "SetupCommitFileQueueA");
    pDrvW      fnDrvW     = (pDrvW)GetProcAddress(hm, "DriverStoreEnumDriverPackageW");
    pDrvA      fnDrvA     = (pDrvA)GetProcAddress(hm, "DriverStoreEnumDriverPackageA");
    pStInit    fnStInit   = (pStInit)GetProcAddress(hm, "pSetupStringTableInitialize");
    pStDestroy fnStDest   = (pStDestroy)GetProcAddress(hm, "pSetupStringTableDestroy");
    pStEnum    fnStEnum   = (pStEnum)GetProcAddress(hm, "pSetupStringTableEnum");
    pPnpDrp    fnPnpDrp   = (pPnpDrp)GetProcAddress(hm, "PnpEnumDrpFile");
    CHECK(fnOpenQ && fnCloseQ && fnCommitW && fnCommitA && fnDrvW && fnDrvA &&
          fnStInit && fnStDest && fnStEnum && fnPnpDrp, "setupapi exports");
    if (!fnOpenQ || !fnCloseQ || !fnCommitW || !fnCommitA || !fnDrvW || !fnDrvA ||
        !fnStInit || !fnStDest || !fnStEnum || !fnPnpDrp) return;

    HANDLE q = fnOpenQ();
    CHECK(q != INVALID_HANDLE_VALUE, "SetupOpenFileQueue");
    if (q != INVALID_HANDLE_VALUE) {
        BOOL ok = TRUE;
        SetLastError(0);
        RUN_SAFE(ok = fnCommitW(NULL, q, rw_page, NULL), "SetupCommitFileQueueW RW");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "SetupCommitFileQueueW rejects RW");
        SetLastError(0);
        RUN_SAFE(ok = fnCommitW(NULL, q, gd_page, NULL), "SetupCommitFileQueueW GUARD");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "SetupCommitFileQueueW rejects GUARD");
        SetLastError(0);
        RUN_SAFE(ok = fnCommitA(NULL, q, rw_page, NULL), "SetupCommitFileQueueA RW");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "SetupCommitFileQueueA rejects RW");
        SetLastError(0);
        RUN_SAFE(ok = fnCommitA(NULL, q, gd_page, NULL), "SetupCommitFileQueueA GUARD");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "SetupCommitFileQueueA rejects GUARD");
        RUN_SAFE(ok = fnCommitW(NULL, q, (void *)dummy_file_cb, NULL), "SetupCommitFileQueueW valid");
        CHECK(ok, "SetupCommitFileQueueW accepts valid cb");
        RUN_SAFE(ok = fnCommitA(NULL, q, (void *)dummy_file_cb, NULL), "SetupCommitFileQueueA valid");
        CHECK(ok, "SetupCommitFileQueueA accepts valid cb");
        fnCloseQ(q);
    }

    LONG lr = 0;
    RUN_SAFE(lr = fnDrvW(rw_page, NULL), "DriverStoreEnumDriverPackageW RW");
    CHECK(lr == E_INVALIDARG, "DriverStoreEnumDriverPackageW rejects RW (0x%08lx)", (unsigned long)lr);
    RUN_SAFE(lr = fnDrvW(gd_page, NULL), "DriverStoreEnumDriverPackageW GUARD");
    CHECK(lr == E_INVALIDARG, "DriverStoreEnumDriverPackageW rejects GUARD (0x%08lx)", (unsigned long)lr);
    RUN_SAFE(lr = fnDrvW((void *)dummy_drv_w, NULL), "DriverStoreEnumDriverPackageW valid");
    CHECK(lr == 0, "DriverStoreEnumDriverPackageW accepts valid cb");

    RUN_SAFE(lr = fnDrvA(rw_page, NULL), "DriverStoreEnumDriverPackageA RW");
    CHECK(lr == E_INVALIDARG, "DriverStoreEnumDriverPackageA rejects RW (0x%08lx)", (unsigned long)lr);
    RUN_SAFE(lr = fnDrvA(gd_page, NULL), "DriverStoreEnumDriverPackageA GUARD");
    CHECK(lr == E_INVALIDARG, "DriverStoreEnumDriverPackageA rejects GUARD (0x%08lx)", (unsigned long)lr);
    RUN_SAFE(lr = fnDrvA((void *)dummy_drv_a, NULL), "DriverStoreEnumDriverPackageA valid");
    CHECK(lr == 0, "DriverStoreEnumDriverPackageA accepts valid cb");

    void *st = fnStInit();
    CHECK(st != NULL, "pSetupStringTableInitialize");
    if (st) {
        BOOL ok = TRUE;
        SetLastError(0);
        RUN_SAFE(ok = fnStEnum(st, NULL, 0, rw_page, 0), "pSetupStringTableEnum RW");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "pSetupStringTableEnum rejects RW");
        SetLastError(0);
        RUN_SAFE(ok = fnStEnum(st, NULL, 0, gd_page, 0), "pSetupStringTableEnum GUARD");
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "pSetupStringTableEnum rejects GUARD");
        RUN_SAFE(ok = fnStEnum(st, NULL, 0, (void *)dummy_st_cb, 0), "pSetupStringTableEnum valid");
        CHECK(ok, "pSetupStringTableEnum accepts valid cb");
        fnStDest(st);
    }

    CHECK_AV(fnPnpDrp(rw_page, NULL), "PnpEnumDrpFile rejects RW with AV");
    CHECK_AV(fnPnpDrp(gd_page, NULL), "PnpEnumDrpFile rejects GUARD with AV");
    DWORD dr = 1;
    RUN_SAFE(dr = fnPnpDrp((void *)dummy_file_cb, NULL), "PnpEnumDrpFile valid");
    CHECK(dr == 0, "PnpEnumDrpFile accepts valid cb (dr=%lu)", (unsigned long)dr);
}

/* ---- 4. rstrtmgr / rstrtmgr.cpp ---- */
static int g_rm_cb_calls;
static void __cdecl rm_status_cb(UINT pct) { (void)pct; g_rm_cb_calls++; }

static void test_rstrtmgr(void *rw_page, void *gd_page)
{
    HMODULE hm = LoadLibraryA("rstrtmgr.dll");
    CHECK(hm != NULL, "LoadLibrary rstrtmgr");
    if (!hm) return;

    typedef DWORD (WINAPI *pStart)(DWORD *, DWORD, WCHAR *);
    typedef DWORD (WINAPI *pEnd)(DWORD);
    typedef DWORD (WINAPI *pShut)(DWORD, ULONG, void *);
    typedef DWORD (WINAPI *pRest)(DWORD, DWORD, void *);

    pStart fnStart = (pStart)GetProcAddress(hm, "RmStartSession");
    pEnd   fnEnd   = (pEnd)GetProcAddress(hm, "RmEndSession");
    pShut  fnShut  = (pShut)GetProcAddress(hm, "RmShutdown");
    pRest  fnRest  = (pRest)GetProcAddress(hm, "RmRestart");
    CHECK(fnStart && fnEnd && fnShut && fnRest, "rstrtmgr exports");
    if (!fnStart || !fnEnd || !fnShut || !fnRest) return;

    DWORD sess = 0;
    WCHAR key[64] = {0};
    CHECK(fnStart(&sess, 0, key) == ERROR_SUCCESS, "RmStartSession");
    DWORD r = 0;
    RUN_SAFE(r = fnShut(sess, 0, rw_page), "RmShutdown RW");
    CHECK(r == ERROR_NOACCESS, "RmShutdown rejects RW (r=%lu)", (unsigned long)r);
    RUN_SAFE(r = fnShut(sess, 0, gd_page), "RmShutdown GUARD");
    CHECK(r == ERROR_NOACCESS, "RmShutdown rejects GUARD (r=%lu)", (unsigned long)r);
    RUN_SAFE(r = fnRest(sess, 0, rw_page), "RmRestart RW");
    CHECK(r == ERROR_NOACCESS, "RmRestart rejects RW (r=%lu)", (unsigned long)r);
    RUN_SAFE(r = fnRest(sess, 0, gd_page), "RmRestart GUARD");
    CHECK(r == ERROR_NOACCESS, "RmRestart rejects GUARD (r=%lu)", (unsigned long)r);

    g_rm_cb_calls = 0;
    RUN_SAFE(r = fnShut(sess, 0, (void *)rm_status_cb), "RmShutdown valid");
    CHECK(r == ERROR_SUCCESS && g_rm_cb_calls >= 1, "RmShutdown valid cb (r=%lu calls=%d)", (unsigned long)r, g_rm_cb_calls);
    g_rm_cb_calls = 0;
    RUN_SAFE(r = fnRest(sess, 0, (void *)rm_status_cb), "RmRestart valid");
    CHECK(r == ERROR_SUCCESS && g_rm_cb_calls >= 1, "RmRestart valid cb (r=%lu calls=%d)", (unsigned long)r, g_rm_cb_calls);
    fnEnd(sess);
}

/* ---- 5. winbio / winbio.cpp ---- */
typedef struct {
    ULONG Type;
    BYTE  Value[72];
} WB_ID_TEST;

static HRESULT (WINAPI *g_wb_free)(void *);
static int g_wb_async_calls;
static void WINAPI wb_async_cb(void *res)
{
    g_wb_async_calls++;
    if (res && g_wb_free) g_wb_free(res);
}

static void test_winbio(void *rw_page, void *gd_page)
{
    HMODULE hm = LoadLibraryA("winbio.dll");
    CHECK(hm != NULL, "LoadLibrary winbio");
    if (!hm) return;

    typedef HRESULT (WINAPI *pAsyncOpenFw)(ULONG, HWND, UINT, void *, void *, BOOL, ULONG *);
    typedef HRESULT (WINAPI *pAsyncEnumBsp)(ULONG, ULONG);
    typedef HRESULT (WINAPI *pCloseFw)(ULONG);
    typedef HRESULT (WINAPI *pAsyncOpenSess)(ULONG, ULONG, ULONG, ULONG *, SIZE_T, GUID *, ULONG, HWND, UINT, void *, void *, BOOL, ULONG *);
    typedef HRESULT (WINAPI *pOpenSess)(ULONG, ULONG, ULONG, ULONG *, SIZE_T, GUID *, ULONG *);
    typedef HRESULT (WINAPI *pCloseSess)(ULONG);
    typedef HRESULT (WINAPI *pEnrollCb)(ULONG, void *, void *);
    typedef HRESULT (WINAPI *pCapCb)(ULONG, BYTE, BYTE, void *, void *);
    typedef HRESULT (WINAPI *pIdCb)(ULONG, void *, void *);
    typedef HRESULT (WINAPI *pVerCb)(ULONG, void *, BYTE, void *, void *);
    typedef HRESULT (WINAPI *pLocCb)(ULONG, void *, void *);
    typedef HRESULT (WINAPI *pRegEvt)(ULONG, ULONG, void *, void *);
    typedef HRESULT (WINAPI *pRegSvc)(void *, void *, void **);
    typedef HRESULT (WINAPI *pUnregSvc)(void *);

    pAsyncOpenFw   fnOpenFw   = (pAsyncOpenFw)GetProcAddress(hm, "WinBioAsyncOpenFramework");
    pAsyncEnumBsp  fnEnumBsp  = (pAsyncEnumBsp)GetProcAddress(hm, "WinBioAsyncEnumServiceProviders");
    pCloseFw       fnCloseFw  = (pCloseFw)GetProcAddress(hm, "WinBioCloseFramework");
    pAsyncOpenSess fnAOpenS   = (pAsyncOpenSess)GetProcAddress(hm, "WinBioAsyncOpenSession");
    pOpenSess      fnOpenS    = (pOpenSess)GetProcAddress(hm, "WinBioOpenSession");
    pCloseSess     fnCloseS   = (pCloseSess)GetProcAddress(hm, "WinBioCloseSession");
    pEnrollCb      fnEnrollCb = (pEnrollCb)GetProcAddress(hm, "WinBioEnrollCaptureWithCallback");
    pCapCb         fnCapCb    = (pCapCb)GetProcAddress(hm, "WinBioCaptureSampleWithCallback");
    pIdCb          fnIdCb     = (pIdCb)GetProcAddress(hm, "WinBioIdentifyWithCallback");
    pVerCb         fnVerCb    = (pVerCb)GetProcAddress(hm, "WinBioVerifyWithCallback");
    pLocCb         fnLocCb    = (pLocCb)GetProcAddress(hm, "WinBioLocateSensorWithCallback");
    pRegEvt        fnRegEvt   = (pRegEvt)GetProcAddress(hm, "WinBioRegisterEventMonitor");
    pRegSvc        fnRegSvc   = (pRegSvc)GetProcAddress(hm, "WinBioRegisterServiceMonitor");
    pUnregSvc      fnUnregSvc = (pUnregSvc)GetProcAddress(hm, "WinBioUnregisterServiceMonitor");
    g_wb_free                 = (HRESULT (WINAPI *)(void *))GetProcAddress(hm, "WinBioFree");
    CHECK(fnOpenFw && fnEnumBsp && fnCloseFw && fnAOpenS && fnOpenS && fnCloseS &&
          fnEnrollCb && fnCapCb && fnIdCb && fnVerCb && fnLocCb && fnRegEvt &&
          fnRegSvc && fnUnregSvc && g_wb_free, "winbio exports");
    if (!fnOpenFw || !fnEnumBsp || !fnCloseFw || !fnAOpenS || !fnOpenS || !fnCloseS ||
        !fnEnrollCb || !fnCapCb || !fnIdCb || !fnVerCb || !fnLocCb || !fnRegEvt ||
        !fnRegSvc || !fnUnregSvc || !g_wb_free) return;

    ULONG fh = 0, sh = 0;
    HRESULT hr = S_OK;
    /* WB_ASYNC_NOTIFY_CALLBACK = 1, WINBIO_TYPE_FINGERPRINT = 8, WINBIO_POOL_SYSTEM = 1, WINBIO_FLAG_DEFAULT = 0 */
    RUN_SAFE(hr = fnOpenFw(1, NULL, 0, rw_page, NULL, TRUE, &fh), "WinBioAsyncOpenFramework RW");
    CHECK(hr == E_INVALIDARG, "WinBioAsyncOpenFramework rejects RW (0x%08lx)", (unsigned long)hr);
    RUN_SAFE(hr = fnOpenFw(1, NULL, 0, gd_page, NULL, TRUE, &fh), "WinBioAsyncOpenFramework GUARD");
    CHECK(hr == E_INVALIDARG, "WinBioAsyncOpenFramework rejects GUARD (0x%08lx)", (unsigned long)hr);

    g_wb_async_calls = 0;
    RUN_SAFE(hr = fnOpenFw(1, NULL, 0, (void *)wb_async_cb, NULL, TRUE, &fh), "WinBioAsyncOpenFramework valid");
    CHECK(hr == S_OK && fh != 0 && g_wb_async_calls == 1, "WinBioAsyncOpenFramework valid cb");
    if (fh) fnCloseFw(fh);

    /* invoke_async_cb guard: register executable stub, flip page to PAGE_READWRITE, then fire async op */
    BYTE *dyn_cb = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(dyn_cb != NULL, "alloc dyn_cb");
    if (dyn_cb) {
#ifdef __i386__
        dyn_cb[0] = 0xC2; dyn_cb[1] = 0x04; dyn_cb[2] = 0x00; /* ret 4 */
#else
        dyn_cb[0] = 0xC3; /* ret */
#endif
        fh = 0;
        hr = fnOpenFw(1, NULL, 0, dyn_cb, NULL, FALSE, &fh);
        CHECK(hr == S_OK && fh != 0, "WinBioAsyncOpenFramework dyn_cb");
        if (hr == S_OK && fh) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(dyn_cb, 4096, PAGE_READWRITE, &oldp), "VirtualProtect dyn_cb -> RW");
            for (int iter = 0; iter < 64; iter++) {
                hr = E_FAIL;
                RUN_SAFE(hr = fnEnumBsp(fh, 8), "WinBioAsyncEnumServiceProviders after RW flip");
                CHECK(hr == S_OK, "WinBioAsyncEnumServiceProviders returns S_OK on RW-flipped cb (hr=0x%08lx)", (unsigned long)hr);
            }
            fnCloseFw(fh);
        }
        VirtualFree(dyn_cb, 0, MEM_RELEASE);
    }

    RUN_SAFE(hr = fnAOpenS(8, 1, 0, NULL, 0, NULL, 1, NULL, 0, rw_page, NULL, FALSE, &sh), "WinBioAsyncOpenSession RW");
    CHECK(hr == E_INVALIDARG, "WinBioAsyncOpenSession rejects RW (0x%08lx)", (unsigned long)hr);

    sh = 0;
    CHECK(fnOpenS(8, 1, 0, NULL, 0, NULL, &sh) == S_OK && sh != 0, "WinBioOpenSession");
    if (sh) {
        WB_ID_TEST id;
        memset(&id, 0, sizeof(id));
        RUN_SAFE(hr = fnEnrollCb(sh, rw_page, NULL), "WinBioEnrollCaptureWithCallback RW");
        CHECK(hr == E_INVALIDARG, "WinBioEnrollCaptureWithCallback rejects RW (0x%08lx)", (unsigned long)hr);
        RUN_SAFE(hr = fnCapCb(sh, 1, 0, rw_page, NULL), "WinBioCaptureSampleWithCallback RW");
        CHECK(hr == E_INVALIDARG, "WinBioCaptureSampleWithCallback rejects RW (0x%08lx)", (unsigned long)hr);
        RUN_SAFE(hr = fnIdCb(sh, rw_page, NULL), "WinBioIdentifyWithCallback RW");
        CHECK(hr == E_INVALIDARG, "WinBioIdentifyWithCallback rejects RW (0x%08lx)", (unsigned long)hr);
        RUN_SAFE(hr = fnVerCb(sh, &id, 1, rw_page, NULL), "WinBioVerifyWithCallback RW");
        CHECK(hr == E_INVALIDARG, "WinBioVerifyWithCallback rejects RW (0x%08lx)", (unsigned long)hr);
        RUN_SAFE(hr = fnLocCb(sh, rw_page, NULL), "WinBioLocateSensorWithCallback RW");
        CHECK(hr == E_INVALIDARG, "WinBioLocateSensorWithCallback rejects RW (0x%08lx)", (unsigned long)hr);
        RUN_SAFE(hr = fnRegEvt(sh, 1, rw_page, NULL), "WinBioRegisterEventMonitor RW");
        CHECK(hr == E_INVALIDARG, "WinBioRegisterEventMonitor rejects RW (0x%08lx)", (unsigned long)hr);
        fnCloseS(sh);
    }

    void *mh = NULL;
    RUN_SAFE(hr = fnRegSvc(rw_page, NULL, &mh), "WinBioRegisterServiceMonitor RW");
    CHECK(hr == E_INVALIDARG && mh == NULL, "WinBioRegisterServiceMonitor rejects RW (0x%08lx)", (unsigned long)hr);
    RUN_SAFE(hr = fnRegSvc((void *)wb_async_cb, NULL, &mh), "WinBioRegisterServiceMonitor valid");
    CHECK(hr == S_OK && mh != NULL, "WinBioRegisterServiceMonitor accepts valid cb");
    if (mh) fnUnregSvc(mh);
}

/* ---- 6. advapi32 / advapi32_ext.cpp ---- */
static void test_advapi32(void *rw_page, void *gd_page)
{
    HMODULE hm = LoadLibraryA("advapi32.dll");
    CHECK(hm != NULL, "LoadLibrary advapi32");
    if (!hm) return;

    typedef DWORD (WINAPI *pTreeSetW)(WCHAR *, int, DWORD, void *, void *, void *, void *, DWORD, void *, int, void *);
    typedef DWORD (WINAPI *pTreeResetW)(WCHAR *, int, DWORD, void *, void *, void *, void *, BOOL, void *, int, void *);
    typedef DWORD (WINAPI *pOpenEfsW)(const WCHAR *, ULONG, void **);
    typedef DWORD (WINAPI *pReadEfs)(void *, void *, void *);
    typedef DWORD (WINAPI *pWriteEfs)(void *, void *, void *);
    typedef void  (WINAPI *pCloseEfs)(void *);
    typedef void *(WINAPI *pOpenWct)(DWORD, void *);
    typedef void  (WINAPI *pCloseWct)(void *);
    typedef BOOL  (WINAPI *pGetWct)(void *, ULONG_PTR, DWORD, DWORD, DWORD *, void *, BOOL *);

    pTreeSetW   fnTreeSet   = (pTreeSetW)GetProcAddress(hm, "TreeSetNamedSecurityInfoW");
    pTreeResetW fnTreeReset = (pTreeResetW)GetProcAddress(hm, "TreeResetNamedSecurityInfoW");
    pOpenEfsW   fnOpenEfs   = (pOpenEfsW)GetProcAddress(hm, "OpenEncryptedFileRawW");
    pReadEfs    fnReadEfs   = (pReadEfs)GetProcAddress(hm, "ReadEncryptedFileRaw");
    pWriteEfs   fnWriteEfs  = (pWriteEfs)GetProcAddress(hm, "WriteEncryptedFileRaw");
    pCloseEfs   fnCloseEfs  = (pCloseEfs)GetProcAddress(hm, "CloseEncryptedFileRaw");
    pOpenWct    fnOpenWct   = (pOpenWct)GetProcAddress(hm, "OpenThreadWaitChainSession");
    pCloseWct   fnCloseWct  = (pCloseWct)GetProcAddress(hm, "CloseThreadWaitChainSession");
    pGetWct     fnGetWct    = (pGetWct)GetProcAddress(hm, "GetThreadWaitChain");
    CHECK(fnTreeSet && fnTreeReset && fnOpenEfs && fnReadEfs && fnWriteEfs &&
          fnCloseEfs && fnOpenWct && fnCloseWct && fnGetWct, "advapi32 exports");
    if (!fnTreeSet || !fnTreeReset || !fnOpenEfs || !fnReadEfs || !fnWriteEfs ||
        !fnCloseEfs || !fnOpenWct || !fnCloseWct || !fnGetWct) return;

    WCHAR tmp_dir[MAX_PATH] = {0};
    WCHAR tmp_file[MAX_PATH] = {0};
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0, "GetTempPathW");
    CHECK(GetTempFileNameW(tmp_dir, L"h14", 0, tmp_file) != 0, "GetTempFileNameW");

    DWORD r = 0;
    /* SE_FILE_OBJECT = 1, DACL_SECURITY_INFORMATION = 4, TREE_SEC_INFO_SET = 1, ProgressInvokeEveryObject = 2 */
    RUN_SAFE(r = fnTreeSet(tmp_file, 1, 4, NULL, NULL, NULL, NULL, 1, rw_page, 2, NULL), "TreeSetNamedSecurityInfoW RW");
    CHECK(r == ERROR_INVALID_PARAMETER, "TreeSetNamedSecurityInfoW rejects RW (r=%lu)", (unsigned long)r);
    RUN_SAFE(r = fnTreeReset(tmp_file, 1, 4, NULL, NULL, NULL, NULL, FALSE, gd_page, 2, NULL), "TreeResetNamedSecurityInfoW GUARD");
    CHECK(r == ERROR_INVALID_PARAMETER, "TreeResetNamedSecurityInfoW rejects GUARD (r=%lu)", (unsigned long)r);

    void *efs_exp = NULL;
    CHECK(fnOpenEfs(tmp_file, 0 /* export */, &efs_exp) == ERROR_SUCCESS && efs_exp != NULL, "OpenEncryptedFileRawW export");
    if (efs_exp) {
        RUN_SAFE(r = fnReadEfs(rw_page, NULL, efs_exp), "ReadEncryptedFileRaw RW");
        CHECK(r == ERROR_INVALID_PARAMETER, "ReadEncryptedFileRaw rejects RW (r=%lu)", (unsigned long)r);
        RUN_SAFE(r = fnReadEfs(gd_page, NULL, efs_exp), "ReadEncryptedFileRaw GUARD");
        CHECK(r == ERROR_INVALID_PARAMETER, "ReadEncryptedFileRaw rejects GUARD (r=%lu)", (unsigned long)r);
        fnCloseEfs(efs_exp);
    }

    void *efs_imp = NULL;
    CHECK(fnOpenEfs(tmp_file, 1 /* CREATE_FOR_IMPORT */, &efs_imp) == ERROR_SUCCESS && efs_imp != NULL, "OpenEncryptedFileRawW import");
    if (efs_imp) {
        RUN_SAFE(r = fnWriteEfs(rw_page, NULL, efs_imp), "WriteEncryptedFileRaw RW");
        CHECK(r == ERROR_INVALID_PARAMETER, "WriteEncryptedFileRaw rejects RW (r=%lu)", (unsigned long)r);
        RUN_SAFE(r = fnWriteEfs(gd_page, NULL, efs_imp), "WriteEncryptedFileRaw GUARD");
        CHECK(r == ERROR_INVALID_PARAMETER, "WriteEncryptedFileRaw rejects GUARD (r=%lu)", (unsigned long)r);
        fnCloseEfs(efs_imp);
    }
    DeleteFileW(tmp_file);

    /* WCT async open + GetThreadWaitChain after RW flip */
    void *wct = (void *)1;
    SetLastError(0);
    RUN_SAFE(wct = fnOpenWct(1 /* WCT_ASYNC_OPEN_FLAG */, rw_page), "OpenThreadWaitChainSession RW");
    CHECK(wct == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "OpenThreadWaitChainSession rejects RW");
    SetLastError(0);
    RUN_SAFE(wct = fnOpenWct(1, gd_page), "OpenThreadWaitChainSession GUARD");
    CHECK(wct == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "OpenThreadWaitChainSession rejects GUARD");

    BYTE *wct_cb = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    CHECK(wct_cb != NULL, "alloc wct_cb");
    if (wct_cb) {
#ifdef __i386__
        wct_cb[0] = 0xC2; wct_cb[1] = 0x18; wct_cb[2] = 0x00; /* ret 24 */
#else
        wct_cb[0] = 0xC3;
#endif
        wct = fnOpenWct(1, wct_cb);
        CHECK(wct != NULL, "OpenThreadWaitChainSession valid dyn cb");
        if (wct) {
            DWORD oldp = 0;
            CHECK(VirtualProtect(wct_cb, 4096, PAGE_READWRITE, &oldp), "VirtualProtect wct_cb -> RW");
            BYTE nodes[512];
            memset(nodes, 0, sizeof(nodes));
            DWORD cnt = 1;
            BOOL cyc = FALSE;
            BOOL ok = TRUE;
            SetLastError(0);
            RUN_SAFE(ok = fnGetWct(wct, 0, 0, GetCurrentThreadId(), &cnt, nodes, &cyc), "GetThreadWaitChain after RW flip");
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "GetThreadWaitChain rejects RW-flipped cb");
            fnCloseWct(wct);
        }
        VirtualFree(wct_cb, 0, MEM_RELEASE);
    }
}

/* ---- 7. bluetoothapis / bluetooth_bth.cpp ---- */
static BOOL WINAPI bth_sdp_cb(ULONG id, BYTE *val, ULONG sz, void *param)
{
    (void)id; (void)val; (void)sz;
    if (param) (*(int *)param)++;
    return TRUE;
}

static void test_bluetooth(void *rw_page, void *gd_page)
{
    HMODULE hm = LoadLibraryA("bluetoothapis.dll");
    CHECK(hm != NULL, "LoadLibrary bluetoothapis");
    if (!hm) return;

    typedef BOOL (WINAPI *pEnumAttr)(const BYTE *, ULONG, void *, void *);
    pEnumAttr fnEnum = (pEnumAttr)GetProcAddress(hm, "BluetoothSdpEnumAttributes");
    CHECK(fnEnum != NULL, "BluetoothSdpEnumAttributes export");
    if (!fnEnum) return;

    BOOL ok = TRUE;
    BYTE bad_sdp[4] = { 0, 0, 0, 0 };
    SetLastError(0);
    RUN_SAFE(ok = fnEnum(bad_sdp, sizeof(bad_sdp), (void *)(ULONG_PTR)1, NULL), "BluetoothSdpEnumAttributes bad stream");
    CHECK(!ok && GetLastError() == ERROR_INVALID_DATA, "BluetoothSdpEnumAttributes bad stream -> ERROR_INVALID_DATA");

    BYTE sdp_rec[] = {
        0x35, 8,
        0x09, 0x00, 0x00,  0x0A, 0x12, 0x34, 0x56, 0x78
    };
    ok = TRUE;
    SetLastError(0);
    RUN_SAFE(ok = fnEnum(sdp_rec, sizeof(sdp_rec), rw_page, NULL), "BluetoothSdpEnumAttributes RW");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "BluetoothSdpEnumAttributes rejects RW");
    SetLastError(0);
    RUN_SAFE(ok = fnEnum(sdp_rec, sizeof(sdp_rec), gd_page, NULL), "BluetoothSdpEnumAttributes GUARD");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "BluetoothSdpEnumAttributes rejects GUARD");

    int calls = 0;
    RUN_SAFE(ok = fnEnum(sdp_rec, sizeof(sdp_rec), (void *)bth_sdp_cb, &calls), "BluetoothSdpEnumAttributes valid");
    CHECK(ok && calls == 1, "BluetoothSdpEnumAttributes valid cb (ok=%d calls=%d)", (int)ok, calls);
}

int main(void)
{
    PVOID vh = AddVectoredExceptionHandler(1, syscbk_veh);
    CHECK(vh != NULL, "AddVectoredExceptionHandler");

    BYTE *rw_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    BYTE *gd_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE | PAGE_GUARD);
    CHECK(rw_page != NULL && gd_page != NULL, "alloc rw/guard pages");
    if (rw_page) memset(rw_page, 0xC3, 4096);

    if (rw_page && gd_page) {
        test_dpa(rw_page, gd_page);
        test_dbghelp(rw_page, gd_page);
        test_setupapi(rw_page, gd_page);
        test_rstrtmgr(rw_page, gd_page);
        test_winbio(rw_page, gd_page);
        test_advapi32(rw_page, gd_page);
        test_bluetooth(rw_page, gd_page);
    }

    if (rw_page) VirtualFree(rw_page, 0, MEM_RELEASE);
    if (gd_page) VirtualFree(gd_page, 0, MEM_RELEASE);
    if (vh) RemoveVectoredExceptionHandler(vh);

    if (g_fails) {
        fprintf(stderr, "TEST_H14_SYSCBK_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H14_SYSCBK_1440 OK\n");
    return 0;
}
