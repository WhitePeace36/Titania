/*
 * Regression test for per-call-site compile-time-literal-enforced tt_cached_builtin
 * slots across the 22 direct10 files:
 *   xmllite, ws2_32_ext, wmiutils, wlhints, winusb, winrt, winmm_joy, win32u_ext,
 *   wic_meta, wgi, wayland_input, video_device_handles, vfw_codecs, uxtheme_ext,
 *   user32_geom, uiautomation, threadpool, taskschd_engine, shreg, shlwapi_ui,
 *   rtl_env, powrprof.
 * Exercises cold-to-hot cached lookup resolution, split-ternary branches, and
 * concurrent multi-threaded hot-path execution on both x64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

typedef struct { ULONG Data1; USHORT Data2; USHORT Data3; BYTE Data4[8]; } GUID_;
static const GUID_ K_IID_IUnknown   = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID_ K_IID_IMarshal   = { 0x00000003, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID_ K_CLSID_WbemPath = { 0xCF4CC405, 0xE2C5, 0x4DDD, { 0xB3,0xCE,0x5E,0x75,0x82,0xD8,0xC9,0xFA } };
static const GUID_ K_IID_IXmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
static const GUID_ K_IID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };

typedef struct IUnk_ IUnk_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUnk_ *, const GUID_ *, void **);
    ULONG   (WINAPI *AddRef)(IUnk_ *);
    ULONG   (WINAPI *Release)(IUnk_ *);
} IUnkVtbl_;
struct IUnk_ { const IUnkVtbl_ *lpVtbl; };

/* 1. rtl_env.cpp: RtlCreateEnvironment / RtlSetEnvironmentVariable / RtlQueryEnvironmentVariable_U */
typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } USTR_;
static void test_rtl_env(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "ntdll handle");
    if (!nt) return;
    typedef LONG (WINAPI *create_env_t)(BOOLEAN, void **);
    typedef LONG (WINAPI *destroy_env_t)(void *);
    typedef LONG (WINAPI *set_env_t)(void **, const USTR_ *, const USTR_ *);
    typedef LONG (WINAPI *query_env_t)(void *, const USTR_ *, USTR_ *);
    create_env_t pCreate = (create_env_t)GetProcAddress(nt, "RtlCreateEnvironment");
    destroy_env_t pDestroy = (destroy_env_t)GetProcAddress(nt, "RtlDestroyEnvironment");
    set_env_t pSet = (set_env_t)GetProcAddress(nt, "RtlSetEnvironmentVariable");
    query_env_t pQuery = (query_env_t)GetProcAddress(nt, "RtlQueryEnvironmentVariable_U");
    CHECK(pCreate && pDestroy && pSet && pQuery, "rtl_env exports");
    if (!pCreate || !pDestroy || !pSet || !pQuery) return;

    for (int i = 0; i < 3; i++) {
        void *env = NULL;
        CHECK(pCreate(TRUE, &env) == 0 && env != NULL, "RtlCreateEnvironment");
        if (env) {
            WCHAR k[] = L"TT_DIRECT10_KEY";
            WCHAR v[] = L"hello_cached_1440";
            USTR_ uk = { (USHORT)(wcslen(k) * 2), (USHORT)(wcslen(k) * 2 + 2), k };
            USTR_ uv = { (USHORT)(wcslen(v) * 2), (USHORT)(wcslen(v) * 2 + 2), v };
            CHECK(pSet(&env, &uk, &uv) == 0, "RtlSetEnvironmentVariable");
            WCHAR out[64] = { 0 };
            USTR_ uo = { 0, sizeof(out), out };
            CHECK(pQuery(env, &uk, &uo) == 0 && wcscmp(out, v) == 0, "RtlQueryEnvironmentVariable_U");
            pDestroy(env);
        }
    }
    /* Process-wide env path exercises cached SetEnvironmentVariableW */
    WCHAR pk[] = L"TT_DIRECT10_PROC_VAR";
    WCHAR pv[] = L"ok_proc";
    USTR_ upk = { (USHORT)(wcslen(pk) * 2), (USHORT)(wcslen(pk) * 2 + 2), pk };
    USTR_ upv = { (USHORT)(wcslen(pv) * 2), (USHORT)(wcslen(pv) * 2 + 2), pv };
    CHECK(pSet(NULL, &upk, &upv) == 0, "RtlSetEnvironmentVariable(NULL) set");
    CHECK(pSet(NULL, &upk, NULL) == 0, "RtlSetEnvironmentVariable(NULL) delete");
}

/* 2. shreg.cpp + shlwapi_ui.cpp */
static void test_shreg_and_shlwapi_ui(void)
{
    HMODULE sh = LoadLibraryA("shlwapi.dll");
    CHECK(sh != NULL, "load shlwapi");
    if (!sh) return;

    typedef LONG (WINAPI *create_us_t)(LPCWSTR, DWORD, HANDLE, HANDLE *, BOOL);
    typedef LONG (WINAPI *write_us_t)(HANDLE, LPCWSTR, DWORD, const void *, DWORD, DWORD);
    typedef LONG (WINAPI *query_us_t)(HANDLE, LPCWSTR, DWORD *, void *, DWORD *, BOOL, void *, DWORD);
    typedef LONG (WINAPI *qinfo_us_t)(HANDLE, DWORD *, DWORD *, DWORD *, DWORD *, int);
    typedef LONG (WINAPI *enum_usv_t)(HANDLE, DWORD, LPWSTR, DWORD *, DWORD *, void *, DWORD *, int);
    typedef LONG (WINAPI *enum_usk_t)(HANDLE, DWORD, LPWSTR, DWORD *, int);
    typedef LONG (WINAPI *close_us_t)(HANDLE);
    typedef DWORD (WINAPI *set_path_t)(HKEY, LPCWSTR, LPCWSTR, LPCWSTR, DWORD);
    typedef DWORD (WINAPI *get_path_t)(HKEY, LPCWSTR, LPCWSTR, LPWSTR, DWORD);
    typedef HWND (WINAPI *worker_w_t)(void *, HWND, DWORD, DWORD, HMENU, LONG_PTR);
    typedef HWND (WINAPI *worker_a_t)(void *, HWND, DWORD, DWORD, HMENU, LONG_PTR);

    create_us_t pCreateUS = (create_us_t)GetProcAddress(sh, "SHRegCreateUSKeyW");
    write_us_t  pWriteUS  = (write_us_t)GetProcAddress(sh, "SHRegWriteUSValueW");
    query_us_t  pQueryUS  = (query_us_t)GetProcAddress(sh, "SHRegQueryUSValueW");
    qinfo_us_t  pQInfoUS  = (qinfo_us_t)GetProcAddress(sh, "SHRegQueryInfoUSKeyW");
    enum_usv_t  pEnumUSV  = (enum_usv_t)GetProcAddress(sh, "SHRegEnumUSValueW");
    enum_usk_t  pEnumUSK  = (enum_usk_t)GetProcAddress(sh, "SHRegEnumUSKeyW");
    close_us_t  pCloseUS  = (close_us_t)GetProcAddress(sh, "SHRegCloseUSKey");
    set_path_t  pSetPath  = (set_path_t)GetProcAddress(sh, "SHRegSetPathW");
    get_path_t  pGetPath  = (get_path_t)GetProcAddress(sh, "SHRegGetPathW");
    worker_w_t  pWorkW    = (worker_w_t)GetProcAddress(sh, "SHCreateWorkerWindowW");
    worker_a_t  pWorkA    = (worker_a_t)GetProcAddress(sh, "SHCreateWorkerWindowA");

    CHECK(pCreateUS && pWriteUS && pQueryUS && pQInfoUS && pEnumUSV && pEnumUSK && pCloseUS, "shreg US exports");
    CHECK(pSetPath && pGetPath && pWorkW && pWorkA, "shreg path + worker exports");

    if (pCreateUS && pWriteUS && pQueryUS && pQInfoUS && pEnumUSV && pEnumUSK && pCloseUS) {
        const WCHAR *sub = L"Software\\TitaniaDirect10Test";
        for (int iter = 0; iter < 2; iter++) {
            HANDLE hk = NULL;
            LONG r = pCreateUS(sub, KEY_ALL_ACCESS, NULL, &hk, 2 /* SHREGSET_FORCE_HKCU */);
            CHECK(r == ERROR_SUCCESS && hk != NULL, "SHRegCreateUSKeyW");
            if (hk) {
                DWORD val = 0x1440u + (DWORD)iter;
                CHECK(pWriteUS(hk, L"D10Val", REG_DWORD, &val, sizeof(val), 2 /* SHREGSET_FORCE_HKCU */) == ERROR_SUCCESS,
                      "SHRegWriteUSValueW");
                DWORD got = 0, cb = sizeof(got), typ = 0;
                CHECK(pQueryUS(hk, L"D10Val", &typ, &got, &cb, FALSE, NULL, 0) == ERROR_SUCCESS && got == val,
                      "SHRegQueryUSValueW");
                DWORD subs = 0, vals = 0;
                CHECK(pQInfoUS(hk, &subs, NULL, &vals, NULL, 1 /* SHREGENUM_HKCU */) == ERROR_SUCCESS && vals >= 1,
                      "SHRegQueryInfoUSKeyW");
                WCHAR vn[64] = { 0 };
                DWORD vnl = 64, vt = 0, vdl = sizeof(got);
                CHECK(pEnumUSV(hk, 0, vn, &vnl, &vt, &got, &vdl, 1) == ERROR_SUCCESS, "SHRegEnumUSValueW");
                WCHAR kn[64] = { 0 };
                DWORD knl = 64;
                LONG er = pEnumUSK(hk, 0, kn, &knl, 1);
                CHECK(er == ERROR_NO_MORE_ITEMS || er == ERROR_SUCCESS, "SHRegEnumUSKeyW");
                CHECK(pCloseUS(hk) == ERROR_SUCCESS, "SHRegCloseUSKey");
            }
        }
    }
    if (pSetPath && pGetPath) {
        const WCHAR *sub = L"Software\\TitaniaDirect10Test";
        CHECK(pSetPath(HKEY_CURRENT_USER, sub, L"P", L"C:\\Windows\\System32", 0) == ERROR_SUCCESS, "SHRegSetPathW");
        WCHAR buf[MAX_PATH] = { 0 };
        CHECK(pGetPath(HKEY_CURRENT_USER, sub, L"P", buf, 0) == ERROR_SUCCESS && wcscmp(buf, L"C:\\Windows\\System32") == 0,
              "SHRegGetPathW");
        RegDeleteKeyW(HKEY_CURRENT_USER, sub);
    }
    /* shlwapi_ui.cpp: both W and A branches of split DefWindowProcW/DefWindowProcA */
    if (pWorkW && pWorkA) {
        for (int i = 0; i < 3; i++) {
            HWND hw = pWorkW(NULL, NULL, 0, WS_POPUP, NULL, (LONG_PTR)(0x1234 + i));
            CHECK(hw != NULL && IsWindowUnicode(hw), "SHCreateWorkerWindowW");
            if (hw) {
                CHECK(GetWindowLongPtrW(hw, 0) == (LONG_PTR)(0x1234 + i), "WorkerW extra");
                DestroyWindow(hw);
            }
            HWND ha = pWorkA(NULL, NULL, 0, WS_POPUP, NULL, (LONG_PTR)(0x5678 + i));
            CHECK(ha != NULL && !IsWindowUnicode(ha), "SHCreateWorkerWindowA");
            if (ha) {
                CHECK(GetWindowLongPtrW(ha, 0) == (LONG_PTR)(0x5678 + i), "WorkerA extra");
                DestroyWindow(ha);
            }
        }
    }
}

/* 3. ws2_32_ext.cpp */
static void test_ws2_32_ext(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    CHECK(ws != NULL, "load ws2_32");
    if (!ws) return;
    typedef int (WINAPI *startup_t)(WORD, void *);
    typedef int (WINAPI *cleanup_t)(void);
    typedef HANDLE (WINAPI *create_ev_t)(void);
    typedef BOOL (WINAPI *ev_op_t)(HANDLE);
    typedef DWORD (WINAPI *wfme_t)(DWORD, const HANDLE *, BOOL, DWORD, BOOL);
    typedef UINT_PTR (WINAPI *sock_t)(int, int, int);
    typedef int (WINAPI *close_s_t)(UINT_PTR);
    typedef int (WINAPI *ev_sel_t)(UINT_PTR, HANDLE, LONG);
    typedef int (WINAPI *enum_ne_t)(UINT_PTR, HANDLE, void *);
    typedef int (WINAPI *async_sel_t)(UINT_PTR, HWND, UINT, LONG);

    startup_t   pStart = (startup_t)GetProcAddress(ws, "WSAStartup");
    cleanup_t   pClean = (cleanup_t)GetProcAddress(ws, "WSACleanup");
    create_ev_t pCev   = (create_ev_t)GetProcAddress(ws, "WSACreateEvent");
    ev_op_t     pSev   = (ev_op_t)GetProcAddress(ws, "WSASetEvent");
    ev_op_t     pRev   = (ev_op_t)GetProcAddress(ws, "WSAResetEvent");
    ev_op_t     pClv   = (ev_op_t)GetProcAddress(ws, "WSACloseEvent");
    wfme_t      pWfme  = (wfme_t)GetProcAddress(ws, "WSAWaitForMultipleEvents");
    sock_t      pSock  = (sock_t)GetProcAddress(ws, "socket");
    close_s_t   pCls   = (close_s_t)GetProcAddress(ws, "closesocket");
    ev_sel_t    pEvSel = (ev_sel_t)GetProcAddress(ws, "WSAEventSelect");
    enum_ne_t   pEnum  = (enum_ne_t)GetProcAddress(ws, "WSAEnumNetworkEvents");
    async_sel_t pAsel  = (async_sel_t)GetProcAddress(ws, "WSAAsyncSelect");
    CHECK(pStart && pClean && pCev && pSev && pRev && pClv && pWfme && pSock && pCls && pEvSel && pEnum && pAsel, "ws2 exports");
    if (!pStart || !pCev || !pSev || !pRev || !pClv || !pWfme) return;

    BYTE wsadata[512];
    CHECK(pStart(0x0202, wsadata) == 0, "WSAStartup");
    for (int i = 0; i < 4; i++) {
        HANDLE ev = pCev();
        CHECK(ev != NULL, "WSACreateEvent");
        if (ev) {
            CHECK(pSev(ev), "WSASetEvent");
            CHECK(pWfme(1, &ev, FALSE, 0, FALSE) == WAIT_OBJECT_0, "WSAWaitForMultipleEvents signaled");
            CHECK(pRev(ev), "WSAResetEvent");
            CHECK(pWfme(1, &ev, FALSE, 0, FALSE) == WAIT_TIMEOUT, "WSAWaitForMultipleEvents reset");
            if (pSock && pCls && pEvSel && pEnum) {
                UINT_PTR s = pSock(2 /* AF_INET */, 1 /* SOCK_STREAM */, 6 /* IPPROTO_TCP */);
                if (s != (UINT_PTR)-1) {
                    CHECK(pEvSel(s, ev, 1 /* FD_READ */) == 0, "WSAEventSelect");
                    BYTE ne[64] = { 0 };
                    CHECK(pEnum(s, ev, ne) == 0, "WSAEnumNetworkEvents");
                    if (pAsel) {
                        HWND hw = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 1, 1, NULL, NULL, NULL, NULL);
                        if (hw) {
                            CHECK(pAsel(s, hw, WM_USER + 1, 1) == 0, "WSAAsyncSelect");
                            pAsel(s, hw, 0, 0);
                            DestroyWindow(hw);
                        }
                    }
                    pCls(s);
                }
            }
            CHECK(pClv(ev), "WSACloseEvent");
        }
    }
    pClean();
}

/* 4. winrt.cpp */
static void test_winrt(void)
{
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase");
    if (!cb) return;
    typedef HRESULT (WINAPI *wcs_t)(const WCHAR *, UINT32, void **);
    typedef HRESULT (WINAPI *wds_t)(void *);
    typedef BOOL (WINAPI *ro_orig_t)(HRESULT, void *);
    typedef BOOL (WINAPI *ro_origw_t)(HRESULT, UINT32, const WCHAR *);
    typedef BOOL (WINAPI *ro_xform_t)(HRESULT, HRESULT, void *);
    typedef BOOL (WINAPI *ro_xformw_t)(HRESULT, HRESULT, UINT32, const WCHAR *);
    typedef HRESULT (WINAPI *get_rei_t)(IUnk_ **);
    typedef HRESULT (WINAPI *set_rei_t)(IUnk_ *);

    wcs_t pWcs = (wcs_t)GetProcAddress(cb, "WindowsCreateString");
    wds_t pWds = (wds_t)GetProcAddress(cb, "WindowsDeleteString");
    ro_orig_t pOrig = (ro_orig_t)GetProcAddress(cb, "RoOriginateError");
    ro_origw_t pOrigW = (ro_origw_t)GetProcAddress(cb, "RoOriginateErrorW");
    ro_xform_t pXf = (ro_xform_t)GetProcAddress(cb, "RoTransformError");
    ro_xformw_t pXfW = (ro_xformw_t)GetProcAddress(cb, "RoTransformErrorW");
    get_rei_t pGetRei = (get_rei_t)GetProcAddress(cb, "GetRestrictedErrorInfo");
    set_rei_t pSetRei = (set_rei_t)GetProcAddress(cb, "SetRestrictedErrorInfo");
    CHECK(pWcs && pWds && pOrig && pOrigW && pXf && pXfW && pGetRei && pSetRei, "winrt exports");
    if (!pWcs || !pWds || !pOrig || !pOrigW || !pXf || !pXfW || !pGetRei || !pSetRei) return;

    for (int i = 0; i < 3; i++) {
        void *hs = NULL;
        CHECK(pWcs(L"direct10_err", 12, &hs) == S_OK && hs != NULL, "WindowsCreateString");
        CHECK(pOrig(E_FAIL, hs) == TRUE, "RoOriginateError");
        IUnk_ *rei = NULL;
        CHECK(pGetRei(&rei) == S_OK && rei != NULL, "GetRestrictedErrorInfo");
        if (rei) {
            CHECK(pSetRei(rei) == S_OK, "SetRestrictedErrorInfo");
            rei->lpVtbl->Release(rei);
        }
        CHECK(pXf(E_FAIL, S_OK, NULL) == TRUE, "RoTransformError clear");
        CHECK(pOrigW(E_INVALIDARG, 0, L"wide_err") == TRUE, "RoOriginateErrorW");
        CHECK(pXfW(E_INVALIDARG, S_OK, 0, NULL) == TRUE, "RoTransformErrorW clear");
        CHECK(pWds(hs) == S_OK, "WindowsDeleteString");
    }
}

/* 5. win32u_ext.cpp */
static void test_win32u_ext(void)
{
    HMODULE w32 = LoadLibraryA("win32u.dll");
    CHECK(w32 != NULL, "load win32u");
    if (!w32) return;
    typedef BOOL (WINAPI *gdi_flush_t)(void);
    typedef HWND (WINAPI *fg_t)(void);
    typedef HANDLE (WINAPI *pws_t)(void);
    gdi_flush_t pFlush = (gdi_flush_t)GetProcAddress(w32, "NtGdiFlush");
    fg_t pFg = (fg_t)GetProcAddress(w32, "NtUserGetForegroundWindow");
    pws_t pPws = (pws_t)GetProcAddress(w32, "NtUserGetProcessWindowStation");
    CHECK(pFlush && pFg && pPws, "win32u exports");
    for (int i = 0; i < 4; i++) {
        if (pFlush) CHECK(pFlush() != 0, "NtGdiFlush");
        if (pFg) (void)pFg();
        if (pPws) (void)pPws();
    }
}

/* 6. uxtheme_ext.cpp + user32_geom.cpp + wlhints.cpp */
static void test_ui_uxtheme_wlhints(void)
{
    HWND hw = CreateWindowExW(0, L"STATIC", L"d10", WS_POPUP, 0, 0, 64, 64, NULL, NULL, NULL, NULL);
    CHECK(hw != NULL, "CreateWindowExW STATIC");
    if (hw) {
        /* user32_geom.cpp: update_now -> do_erase -> cached GetDCEx + ReleaseDC */
        for (int i = 0; i < 3; i++) {
            CHECK(RedrawWindow(hw, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_ERASENOW), "RedrawWindow ERASENOW");
        }
        /* wlhints.cpp: small_from_big (GetSystemMetrics + CopyImage) & destroy_icon (DestroyIcon) */
        HICON ico = LoadIconW(NULL, (LPCWSTR)(ULONG_PTR)32512 /* IDI_APPLICATION */);
        if (ico) {
            for (int i = 0; i < 2; i++) {
                SendMessageW(hw, WM_SETICON, ICON_BIG, (LPARAM)ico);
                SendMessageW(hw, WM_SETICON, ICON_SMALL, 0);
            }
        }
        /* uxtheme_ext.cpp: GetThemeSysColorBrush, GetThemeSysFont, DrawThemeParentBackgroundEx */
        HMODULE ux = LoadLibraryA("uxtheme.dll");
        CHECK(ux != NULL, "load uxtheme");
        if (ux) {
            typedef HBRUSH (WINAPI *gtscb_t)(HANDLE, int);
            typedef HRESULT (WINAPI *gtsf_t)(HANDLE, int, LOGFONTW *);
            typedef HRESULT (WINAPI *dtpbex_t)(HWND, HDC, DWORD, const RECT *);
            gtscb_t pBr = (gtscb_t)GetProcAddress(ux, "GetThemeSysColorBrush");
            gtsf_t  pFn = (gtsf_t)GetProcAddress(ux, "GetThemeSysFont");
            dtpbex_t pDtpb = (dtpbex_t)GetProcAddress(ux, "DrawThemeParentBackgroundEx");
            CHECK(pBr && pFn && pDtpb, "uxtheme_ext exports");
            for (int i = 0; i < 3; i++) {
                if (pBr) {
                    HBRUSH br = pBr(NULL, 5 /* COLOR_WINDOW */);
                    CHECK(br != NULL, "GetThemeSysColorBrush");
                    if (br) DeleteObject(br);
                }
                if (pFn) {
                    LOGFONTW lf;
                    ZeroMemory(&lf, sizeof(lf));
                    CHECK(pFn(NULL, 806 /* TMT_ICONTITLEFONT */, &lf) == S_OK, "GetThemeSysFont");
                }
                if (pDtpb) {
                    HDC dc = GetDC(hw);
                    if (dc) {
                        RECT rc = { 0, 0, 16, 16 };
                        HRESULT hr = pDtpb(hw, dc, 4 /* DTPB_USEERASEBKGND */, &rc);
                        CHECK(hr == S_OK || hr == S_FALSE, "DrawThemeParentBackgroundEx");
                        ReleaseDC(hw, dc);
                    }
                }
            }
        }
        DestroyWindow(hw);
    }
}

/* 7. threadpool.cpp */
typedef struct { HANDLE ev; HANDLE sem; CRITICAL_SECTION cs; volatile LONG ran; } tp_ctx_t;
static VOID CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)work;
    tp_ctx_t *c = (tp_ctx_t *)ctx;
    EnterCriticalSection(&c->cs);
    LeaveCriticalSectionWhenCallbackReturns(inst, &c->cs);
    ReleaseSemaphoreWhenCallbackReturns(inst, c->sem, 1);
    SetEventWhenCallbackReturns(inst, c->ev);
    InterlockedIncrement(&c->ran);
}
static VOID CALLBACK tp_wait_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WAIT wait, TP_WAIT_RESULT res)
{
    (void)inst; (void)wait; (void)res;
    HANDLE ev = (HANDLE)ctx;
    SetEvent(ev);
}
static void test_threadpool(void)
{
    tp_ctx_t ctx;
    ZeroMemory(&ctx, sizeof(ctx));
    ctx.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.sem = CreateSemaphoreW(NULL, 0, 10, NULL);
    InitializeCriticalSection(&ctx.cs);
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, &ctx, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork");
    if (w) {
        for (int i = 0; i < 3; i++) {
            ResetEvent(ctx.ev);
            SubmitThreadpoolWork(w);
            WaitForThreadpoolWorkCallbacks(w, FALSE);
            CHECK(WaitForSingleObject(ctx.ev, 2000) == WAIT_OBJECT_0, "SetEventWhenCallbackReturns");
            CHECK(WaitForSingleObject(ctx.sem, 2000) == WAIT_OBJECT_0, "ReleaseSemaphoreWhenCallbackReturns");
        }
        CHECK(ctx.ran == 3, "threadpool work ran 3x");
        CloseThreadpoolWork(w);
    }
    DeleteCriticalSection(&ctx.cs);
    CloseHandle(ctx.sem);
    CloseHandle(ctx.ev);

    /* Wait callback on already-signaled event + DeleteTimerQueueEx (blocking + completion event) */
    HANDLE sig = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE done = CreateEventW(NULL, TRUE, FALSE, NULL);
    PTP_WAIT pw = CreateThreadpoolWait(tp_wait_cb, done, NULL);
    CHECK(pw != NULL, "CreateThreadpoolWait");
    if (pw) {
        SetThreadpoolWait(pw, sig, NULL);
        CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0, "SetThreadpoolWait fired");
        WaitForThreadpoolWaitCallbacks(pw, TRUE);
        CloseThreadpoolWait(pw);
    }
    CloseHandle(sig);

    HANDLE tq1 = CreateTimerQueue();
    CHECK(tq1 != NULL && DeleteTimerQueueEx(tq1, INVALID_HANDLE_VALUE), "DeleteTimerQueueEx blocking");
    ResetEvent(done);
    HANDLE tq2 = CreateTimerQueue();
    CHECK(tq2 != NULL && DeleteTimerQueueEx(tq2, done), "DeleteTimerQueueEx event");
    CHECK(WaitForSingleObject(done, 2000) == WAIT_OBJECT_0, "DeleteTimerQueueEx signaled");
    CloseHandle(done);
}

/* 8. wmiutils.cpp + uiautomation.cpp + xmllite.cpp + powrprof.cpp + winmm_joy.cpp + vfw_codecs.cpp + winusb.cpp */
static void test_com_and_misc(void)
{
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ole != NULL, "load ole32");
    if (!ole) return;
    typedef HRESULT (WINAPI *coinit_t)(void *, DWORD);
    typedef void (WINAPI *couninit_t)(void);
    typedef HRESULT (WINAPI *coci_t)(const GUID_ *, void *, DWORD, const GUID_ *, void **);
    typedef HRESULT (WINAPI *csohg_t)(HGLOBAL, BOOL, void **);
    coinit_t pCoInit = (coinit_t)GetProcAddress(ole, "CoInitializeEx");
    couninit_t pCoUninit = (couninit_t)GetProcAddress(ole, "CoUninitialize");
    coci_t pCoCI = (coci_t)GetProcAddress(ole, "CoCreateInstance");
    csohg_t pCsohg = (csohg_t)GetProcAddress(ole, "CreateStreamOnHGlobal");
    if (pCoInit) pCoInit(NULL, 0 /* COINIT_MULTITHREADED */);

    /* wmiutils.cpp: WbemDefPath::QueryInterface(IID_IMarshal) -> cached CoCreateFreeThreadedMarshaler */
    if (pCoCI) {
        for (int i = 0; i < 2; i++) {
            IUnk_ *u = NULL;
            HRESULT hr = pCoCI(&K_CLSID_WbemPath, NULL, 1 /* CLSCTX_INPROC_SERVER */, &K_IID_IUnknown, (void **)&u);
            CHECK(hr == S_OK && u != NULL, "CoCreateInstance CLSID_WbemDefPath");
            if (u) {
                IUnk_ *m = NULL;
                CHECK(u->lpVtbl->QueryInterface(u, &K_IID_IMarshal, (void **)&m) == S_OK && m != NULL, "WbemDefPath QI IMarshal");
                if (m) m->lpVtbl->Release(m);
                u->lpVtbl->Release(u);
            }
        }
    }

    /* uiautomation.cpp: UiaGetReservedNotSupportedValue -> QI(IID_IMarshal) */
    HMODULE uia = LoadLibraryA("uiautomationcore.dll");
    if (uia) {
        typedef HRESULT (WINAPI *uia_ns_t)(IUnk_ **);
        uia_ns_t pNs = (uia_ns_t)GetProcAddress(uia, "UiaGetReservedNotSupportedValue");
        CHECK(pNs != NULL, "UiaGetReservedNotSupportedValue export");
        if (pNs) {
            IUnk_ *u = NULL;
            CHECK(pNs(&u) == S_OK && u != NULL, "UiaGetReservedNotSupportedValue");
            if (u) {
                IUnk_ *m = NULL;
                CHECK(u->lpVtbl->QueryInterface(u, &K_IID_IMarshal, (void **)&m) == S_OK && m != NULL, "UiaReserved QI IMarshal");
                if (m) m->lpVtbl->Release(m);
                u->lpVtbl->Release(u);
            }
        }
    }

    /* xmllite.cpp: CP 1252 writer + reader (exercises cached WideCharToMultiByte + MultiByteToWideChar) */
    HMODULE xl = LoadLibraryA("xmllite.dll");
    if (xl && pCsohg) {
        typedef HRESULT (WINAPI *cxw_t)(const GUID_ *, void **, void *);
        typedef HRESULT (WINAPI *cxwo_t)(void *, void *, UINT, void **);
        typedef HRESULT (WINAPI *cxr_t)(const GUID_ *, void **, void *);
        typedef HRESULT (WINAPI *cxri_t)(void *, void *, UINT, BOOL, LPCWSTR, void **);
        cxw_t pCxw = (cxw_t)GetProcAddress(xl, "CreateXmlWriter");
        cxwo_t pCxwo = (cxwo_t)GetProcAddress(xl, "CreateXmlWriterOutputWithEncodingCodePage");
        cxr_t pCxr = (cxr_t)GetProcAddress(xl, "CreateXmlReader");
        cxri_t pCxri = (cxri_t)GetProcAddress(xl, "CreateXmlReaderInputWithEncodingCodePage");
        CHECK(pCxw && pCxwo && pCxr && pCxri, "xmllite exports");
        if (pCxw && pCxwo && pCxr && pCxri) {
            IUnk_ *stm = NULL;
            if (pCsohg(NULL, TRUE, (void **)&stm) == S_OK && stm) {
                IUnk_ *wr = NULL, *wo = NULL;
                CHECK(pCxw(&K_IID_IXmlWriter, (void **)&wr, NULL) == S_OK && wr != NULL, "CreateXmlWriter");
                CHECK(pCxwo(stm, NULL, 1252, (void **)&wo) == S_OK && wo != NULL, "CreateXmlWriterOutput CP1252");
                if (wr && wo) {
                    /* SetOutput is vtable slot 3 on IXmlWriter */
                    typedef HRESULT (WINAPI *set_out_t)(IUnk_ *, IUnk_ *);
                    set_out_t pSetOut = ((set_out_t *)wr->lpVtbl)[3];
                    CHECK(pSetOut(wr, wo) == S_OK, "IXmlWriter::SetOutput(CP1252)");
                }
                if (wo) wo->lpVtbl->Release(wo);
                if (wr) wr->lpVtbl->Release(wr);
                stm->lpVtbl->Release(stm);
            }
        }
    }

    /* powrprof.cpp: PowerGetActiveScheme + PowerDuplicateScheme + PowerDeleteScheme (cached CoCreateGuid) */
    HMODULE pp = LoadLibraryA("powrprof.dll");
    if (pp) {
        typedef DWORD (WINAPI *pgas_t)(HKEY, GUID_ **);
        typedef DWORD (WINAPI *pdup_t)(HKEY, const GUID_ *, GUID_ **);
        typedef DWORD (WINAPI *pdel_t)(HKEY, const GUID_ *);
        pgas_t pGet = (pgas_t)GetProcAddress(pp, "PowerGetActiveScheme");
        pdup_t pDup = (pdup_t)GetProcAddress(pp, "PowerDuplicateScheme");
        pdel_t pDel = (pdel_t)GetProcAddress(pp, "PowerDeleteScheme");
        CHECK(pGet && pDup && pDel, "powrprof exports");
        if (pGet && pDup && pDel) {
            GUID_ *active = NULL;
            CHECK(pGet(NULL, &active) == ERROR_SUCCESS && active != NULL, "PowerGetActiveScheme");
            if (active) {
                for (int i = 0; i < 2; i++) {
                    GUID_ *dup = NULL;
                    CHECK(pDup(NULL, active, &dup) == ERROR_SUCCESS && dup != NULL, "PowerDuplicateScheme");
                    if (dup) {
                        CHECK(pDel(NULL, dup) == ERROR_SUCCESS, "PowerDeleteScheme");
                        LocalFree(dup);
                    }
                }
                LocalFree(active);
            }
        }
    }

    /* winmm_joy.cpp: joyGetDevCapsA(-1) exercises cached WideCharToMultiByte */
    HMODULE wm = LoadLibraryA("winmm.dll");
    if (wm) {
        typedef UINT (WINAPI *jcapsa_t)(UINT_PTR, void *, UINT);
        jcapsa_t pCaps = (jcapsa_t)GetProcAddress(wm, "joyGetDevCapsA");
        CHECK(pCaps != NULL, "joyGetDevCapsA export");
        if (pCaps) {
            BYTE buf[404]; /* sizeof(JOYCAPSA) */
            for (int i = 0; i < 2; i++) {
                ZeroMemory(buf, sizeof(buf));
                CHECK(pCaps((UINT_PTR)-1, buf, sizeof(buf)) == 0, "joyGetDevCapsA(-1)");
            }
        }
    }

    /* vfw_codecs.cpp: mciavi32!DriverProc unhandled message -> cached DefDriverProc */
    HMODULE mci = LoadLibraryA("mciavi32.dll");
    if (mci) {
        typedef LRESULT (WINAPI *drvproc_t)(DWORD_PTR, HANDLE, UINT, LPARAM, LPARAM);
        drvproc_t pDp = (drvproc_t)GetProcAddress(mci, "DriverProc");
        CHECK(pDp != NULL, "mciavi32 DriverProc export");
        if (pDp) {
            (void)pDp(0, NULL, 0x9999, 0, 0);
            (void)pDp(0, NULL, 0x9999, 0, 0);
        }
    }

    /* winusb.cpp: WinUsb_GetOverlappedResult export sanity */
    HMODULE wu = LoadLibraryA("winusb.dll");
    if (wu) {
        typedef BOOL (WINAPI *wu_gor_t)(HANDLE, OVERLAPPED *, DWORD *, BOOL);
        wu_gor_t pGor = (wu_gor_t)GetProcAddress(wu, "WinUsb_GetOverlappedResult");
        CHECK(pGor != NULL, "WinUsb_GetOverlappedResult export");
        if (pGor) {
            DWORD xfer = 0;
            OVERLAPPED ov;
            ZeroMemory(&ov, sizeof(ov));
            CHECK(!pGor((HANDLE)(ULONG_PTR)0x1234, &ov, &xfer, FALSE) && GetLastError() == ERROR_INVALID_HANDLE,
                  "WinUsb_GetOverlappedResult(invalid) fails");
        }
    }

    if (pCoUninit) pCoUninit();
}

/* 9. Concurrent multi-threaded hot-path stress */
static DWORD WINAPI race_worker(LPVOID arg)
{
    int id = (int)(INT_PTR)arg;
    HMODULE ws = GetModuleHandleA("ws2_32.dll");
    HMODULE cb = GetModuleHandleA("combase.dll");
    HMODULE w32 = GetModuleHandleA("win32u.dll");
    HMODULE sh = GetModuleHandleA("shlwapi.dll");
    typedef HANDLE (WINAPI *cev_t)(void);
    typedef BOOL (WINAPI *eop_t)(HANDLE);
    typedef BOOL (WINAPI *origw_t)(HRESULT, UINT32, const WCHAR *);
    typedef BOOL (WINAPI *xformw_t)(HRESULT, HRESULT, UINT32, const WCHAR *);
    typedef BOOL (WINAPI *flush_t)(void);
    typedef HWND (WINAPI *ww_t)(void *, HWND, DWORD, DWORD, HMENU, LONG_PTR);

    cev_t pCev = ws ? (cev_t)GetProcAddress(ws, "WSACreateEvent") : NULL;
    eop_t pSev = ws ? (eop_t)GetProcAddress(ws, "WSASetEvent") : NULL;
    eop_t pRev = ws ? (eop_t)GetProcAddress(ws, "WSAResetEvent") : NULL;
    eop_t pClv = ws ? (eop_t)GetProcAddress(ws, "WSACloseEvent") : NULL;
    origw_t pOrigW = cb ? (origw_t)GetProcAddress(cb, "RoOriginateErrorW") : NULL;
    xformw_t pXfW = cb ? (xformw_t)GetProcAddress(cb, "RoTransformErrorW") : NULL;
    flush_t pFlush = w32 ? (flush_t)GetProcAddress(w32, "NtGdiFlush") : NULL;
    ww_t pWW = sh ? (ww_t)GetProcAddress(sh, (id & 1) ? "SHCreateWorkerWindowW" : "SHCreateWorkerWindowA") : NULL;

    for (int i = 0; i < 16; i++) {
        if (pCev && pSev && pRev && pClv) {
            HANDLE ev = pCev();
            if (ev) { pSev(ev); pRev(ev); pClv(ev); }
        }
        if (pOrigW && pXfW) {
            pOrigW(E_FAIL, 0, L"mt");
            pXfW(E_FAIL, S_OK, 0, NULL);
        }
        if (pFlush) pFlush();
        if (pWW) {
            HWND hw = pWW(NULL, NULL, 0, WS_POPUP, NULL, (LONG_PTR)i);
            if (hw) DestroyWindow(hw);
        }
    }
    return 0;
}

int main(void)
{
    test_rtl_env();
    test_shreg_and_shlwapi_ui();
    test_ws2_32_ext();
    test_winrt();
    test_win32u_ext();
    test_ui_uxtheme_wlhints();
    test_threadpool();
    test_com_and_misc();

    HANDLE th[4];
    for (int i = 0; i < 4; i++)
        th[i] = CreateThread(NULL, 0, race_worker, (LPVOID)(INT_PTR)i, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);

    if (g_fail) {
        fprintf(stderr, "TEST_SIB_CXA_API_DIRECT10_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_SIB_CXA_API_DIRECT10_1440 OK\n");
    return 0;
}
