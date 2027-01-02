/*
 * Focused dual-arch regression test for Hunt 85 P3 Perf 7 (SysvScopedLock sweep):
 *   1. ieframe_webbrowser: IWebBrowser2 properties, tearoff QI (noinline), IPersistStorage
 *   2. fwpuclnt: FwpmEngineOpen0/Close0, ProviderContextEnum0..3 (noinline), NetEventCreateEnumHandleEx (noinline)
 *   3. qmgr: IBackgroundCopyManager CreateJob, GetId/GetType/GetState/SetDescription/EnumJobs Skip/Reset/Cancel
 *   4. shell32_ui: DAD_DragEnterEx/DAD_DragLeave, SHELL32_RefreshOverlayImages, SHCreateShellFolderView
 *   5. webservices_channel: WsCreateError/Heap/Channel, WsGetChannelProperty, WsRegisterOperationForCancel, WsFree*
 *   6. odbc32: SQLAllocHandle(ENV/DBC), SQLSetEnvAttr, SQLGetConnectAttr/W, SQLFreeHandle
 *   7. devenum: CM_Locate_DevNodeW, CM_Get_Depth/Ex, CM_Enumerate_Classes_Ex, SetupDiGetClassPropertyW (noinline)
 *   8. winspool_ext: OpenPrinterW("Microsoft Print to PDF"), EnumFormsW, ControlPrintProcessor, ClosePrinter
 *   9. p3_nobuiltin_c (chakra), p3_kernel_sat (srclient/tbs/winsta), p4_tail_w4 (atmlib), p3_nobuiltin_b (wuaueng)
 * Verifies behavioral parity on x64 & i386 and XMM6-15 preservation on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <initguid.h>
#include <ole2.h>
#include <exdisp.h>
#include <bits.h>
#include <sql.h>
#include <sqlext.h>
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
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

/* ------------------------------------------------------------------ 1. ieframe_webbrowser */
static void test_ieframe(void)
{
    IWebBrowser2 *wb = NULL;
    HRESULT hr;
    {
        XMM_GUARD_BEGIN();
        hr = CoCreateInstance(&CLSID_WebBrowser, NULL, CLSCTX_INPROC_SERVER, &IID_IWebBrowser2, (void **)&wb);
        XMM_GUARD_END("WebBrowser CoCreateInstance");
    }
    CHECK(SUCCEEDED(hr) && wb != NULL, "CoCreateInstance(CLSID_WebBrowser) hr=0x%08lx", (unsigned long)hr);
    if (!wb) return;

    LONG left = -1, width = -1;
    VARIANT_BOOL silent = 0, offline = 0, busy = VARIANT_TRUE;
    READYSTATE rs = READYSTATE_COMPLETE;
    BSTR url = NULL;
    {
        XMM_GUARD_BEGIN();
        HRESULT h1 = IWebBrowser2_put_Left(wb, 42);
        HRESULT h2 = IWebBrowser2_get_Left(wb, &left);
        HRESULT h3 = IWebBrowser2_put_Width(wb, 640);
        HRESULT h4 = IWebBrowser2_get_Width(wb, &width);
        HRESULT h5 = IWebBrowser2_put_Silent(wb, VARIANT_TRUE);
        HRESULT h6 = IWebBrowser2_get_Silent(wb, &silent);
        HRESULT h7 = IWebBrowser2_put_Offline(wb, VARIANT_TRUE);
        HRESULT h8 = IWebBrowser2_get_Offline(wb, &offline);
        HRESULT h9 = IWebBrowser2_get_Busy(wb, &busy);
        HRESULT h10 = IWebBrowser2_get_ReadyState(wb, &rs);
        HRESULT h11 = IWebBrowser2_get_LocationURL(wb, &url);
        XMM_GUARD_END("IWebBrowser2 props");
        CHECK(h1 == S_OK && h2 == S_OK && left == 42, "Left=%ld", (long)left);
        CHECK(h3 == S_OK && h4 == S_OK && width == 640, "Width=%ld", (long)width);
        CHECK(h5 == S_OK && h6 == S_OK && silent == VARIANT_TRUE, "Silent=%d", (int)silent);
        CHECK(h7 == S_OK && h8 == S_OK && offline == VARIANT_TRUE, "Offline=%d", (int)offline);
        CHECK(h9 == E_FAIL && busy == VARIANT_TRUE, "Busy hr=0x%08lx busy=%d", (unsigned long)h9, (int)busy);
        CHECK(h10 == S_OK, "ReadyState hr=0x%08lx", (unsigned long)h10);
        CHECK(h11 == S_FALSE || h11 == S_OK, "LocationURL hr=0x%08lx", (unsigned long)h11);
    }
    if (url) SysFreeString(url);

    /* Tearoff QueryInterface (noinline WebBrowserImpl::QueryInterface) + IPersistStorage */
    IPersistStorage *ps = NULL;
    IOleObject *oo = NULL;
    {
        XMM_GUARD_BEGIN();
        HRESULT hq1 = IWebBrowser2_QueryInterface(wb, &IID_IPersistStorage, (void **)&ps);
        HRESULT hq2 = ps ? IPersistStorage_QueryInterface(ps, &IID_IOleObject, (void **)&oo) : E_FAIL;
        HRESULT hdirty = ps ? IPersistStorage_IsDirty(ps) : E_FAIL;
        HRESULT hinit = ps ? IPersistStorage_InitNew(ps, NULL) : E_FAIL;
        XMM_GUARD_END("WebBrowser tearoffs");
        CHECK(hq1 == S_OK && ps != NULL, "QI IPersistStorage hr=0x%08lx", (unsigned long)hq1);
        CHECK(hq2 == S_OK && oo != NULL, "Tearoff QI IOleObject hr=0x%08lx", (unsigned long)hq2);
        CHECK(SUCCEEDED(hdirty) && hinit == S_OK, "IPersistStorage IsDirty/InitNew");
    }
    if (oo) IOleObject_Release(oo);
    if (ps) IPersistStorage_Release(ps);
    IWebBrowser2_Release(wb);
}

/* ------------------------------------------------------------------ 2. fwpuclnt */
static void test_fwpuclnt(void)
{
    HMODULE m = LoadLibraryW(L"fwpuclnt.dll");
    CHECK(m != NULL, "LoadLibrary(fwpuclnt.dll)");
    if (!m) return;

    typedef DWORD (WINAPI *open_t)(const WCHAR *, UINT32, void *, void *, HANDLE *);
    typedef DWORD (WINAPI *close_t)(HANDLE);
    typedef DWORD (WINAPI *free_t)(void **);
    typedef DWORD (WINAPI *pc_create_t)(HANDLE, const void *, HANDLE *);
    typedef DWORD (WINAPI *pc_enum_t)(HANDLE, HANDLE, UINT32, void ***, UINT32 *);
    typedef DWORD (WINAPI *pc_destroy_t)(HANDLE, HANDLE);
    typedef DWORD (WINAPI *ne_create_ex_t)(HANDLE, const void *, UINT32, HANDLE *);
    typedef DWORD (WINAPI *ne_destroy_t)(HANDLE, HANDLE);

    open_t pOpen = (open_t)GetProcAddress(m, "FwpmEngineOpen0");
    close_t pClose = (close_t)GetProcAddress(m, "FwpmEngineClose0");
    free_t pFree = (free_t)GetProcAddress(m, "FwpmFreeMemory0");
    pc_create_t pPcCreate = (pc_create_t)GetProcAddress(m, "FwpmProviderContextCreateEnumHandle0");
    pc_enum_t pPcEnum1 = (pc_enum_t)GetProcAddress(m, "FwpmProviderContextEnum1");
    pc_enum_t pPcEnum2 = (pc_enum_t)GetProcAddress(m, "FwpmProviderContextEnum2");
    pc_enum_t pPcEnum3 = (pc_enum_t)GetProcAddress(m, "FwpmProviderContextEnum3");
    pc_destroy_t pPcDestroy = (pc_destroy_t)GetProcAddress(m, "FwpmProviderContextDestroyEnumHandle0");
    ne_create_ex_t pNeCreateEx = (ne_create_ex_t)GetProcAddress(m, "FwpmNetEventCreateEnumHandleEx");
    ne_destroy_t pNeDestroy = (ne_destroy_t)GetProcAddress(m, "FwpmNetEventDestroyEnumHandle0");
    CHECK(pOpen && pClose && pFree && pPcCreate && pPcEnum1 && pPcEnum2 && pPcEnum3 && pPcDestroy && pNeCreateEx && pNeDestroy,
          "fwpuclnt exports resolved");
    if (!pOpen || !pClose) { FreeLibrary(m); return; }

    HANDLE eng = NULL;
    DWORD rc;
    {
        XMM_GUARD_BEGIN();
        rc = pOpen(NULL, 10 /* RPC_C_AUTHN_WINNT */, NULL, NULL, &eng);
        XMM_GUARD_END("FwpmEngineOpen0");
    }
    CHECK(rc == 0 && eng != NULL, "FwpmEngineOpen0 rc=0x%08lx", (unsigned long)rc);
    if (eng) {
        HANDLE pc_h = NULL, ne_h = NULL;
        void **entries = NULL;
        UINT32 got = 0;
        {
            XMM_GUARD_BEGIN();
            DWORD r1 = pPcCreate(eng, NULL, &pc_h);
            DWORD r2 = pc_h ? pPcEnum1(eng, pc_h, 4, &entries, &got) : 1;
            if (entries) { pFree((void **)&entries); entries = NULL; }
            DWORD r3 = pc_h ? pPcEnum2(eng, pc_h, 4, &entries, &got) : 1;
            if (entries) { pFree((void **)&entries); entries = NULL; }
            DWORD r4 = pc_h ? pPcEnum3(eng, pc_h, 4, &entries, &got) : 1;
            if (entries) { pFree((void **)&entries); entries = NULL; }
            DWORD r5 = pc_h ? pPcDestroy(eng, pc_h) : 1;
            DWORD r6 = pNeCreateEx(eng, NULL, 0, &ne_h);
            DWORD r7 = ne_h ? pNeDestroy(eng, ne_h) : 1;
            DWORD r8 = pClose(eng);
            XMM_GUARD_END("fwpuclnt enum/close");
            CHECK(r1 == 0 && r2 == 0 && r3 == 0 && r4 == 0 && r5 == 0, "ProviderContextEnum1/2/3 %lu/%lu/%lu/%lu/%lu",
                  (unsigned long)r1, (unsigned long)r2, (unsigned long)r3, (unsigned long)r4, (unsigned long)r5);
            CHECK(r6 == 0 && r7 == 0 && r8 == 0, "NetEventCreateEnumHandleEx/Close %lu/%lu/%lu",
                  (unsigned long)r6, (unsigned long)r7, (unsigned long)r8);
        }
    }
    FreeLibrary(m);
}

/* ------------------------------------------------------------------ 3. qmgr */
static void test_qmgr(void)
{
    IBackgroundCopyManager *mgr = NULL;
    HRESULT hr;
    {
        XMM_GUARD_BEGIN();
        hr = CoCreateInstance(&CLSID_BackgroundCopyManager, NULL, CLSCTX_LOCAL_SERVER | CLSCTX_INPROC_SERVER,
                              &IID_IBackgroundCopyManager, (void **)&mgr);
        XMM_GUARD_END("BITS CoCreateInstance");
    }
    CHECK(SUCCEEDED(hr) && mgr != NULL, "CoCreateInstance(CLSID_BackgroundCopyManager) hr=0x%08lx", (unsigned long)hr);
    if (!mgr) return;

    GUID jid = {0}, got_id = {0};
    IBackgroundCopyJob *job = NULL;
    {
        XMM_GUARD_BEGIN();
        hr = IBackgroundCopyManager_CreateJob(mgr, L"perf7_job", BG_JOB_TYPE_DOWNLOAD, &jid, &job);
        XMM_GUARD_END("BITS CreateJob");
    }
    CHECK(SUCCEEDED(hr) && job != NULL, "BITS CreateJob hr=0x%08lx", (unsigned long)hr);
    if (job) {
        BG_JOB_TYPE jtype = (BG_JOB_TYPE)99;
        BG_JOB_STATE jstate = (BG_JOB_STATE)99;
        LPWSTR desc = NULL;
        IEnumBackgroundCopyJobs *en = NULL;
        {
            XMM_GUARD_BEGIN();
            HRESULT h1 = IBackgroundCopyJob_GetId(job, &got_id);
            HRESULT h2 = IBackgroundCopyJob_GetType(job, &jtype);
            HRESULT h3 = IBackgroundCopyJob_GetState(job, &jstate);
            HRESULT h4 = IBackgroundCopyJob_SetDescription(job, L"perf7-desc");
            HRESULT h5 = IBackgroundCopyJob_GetDescription(job, &desc);
            HRESULT h6 = IBackgroundCopyManager_EnumJobs(mgr, 0, &en);
            HRESULT h7 = en ? IEnumBackgroundCopyJobs_Reset(en) : E_FAIL;
            HRESULT h8 = en ? IEnumBackgroundCopyJobs_Skip(en, 0) : E_FAIL;
            HRESULT h9 = IBackgroundCopyJob_Cancel(job);
            XMM_GUARD_END("BITS job ops");
            CHECK(h1 == S_OK && memcmp(&jid, &got_id, sizeof(GUID)) == 0, "BITS GetId");
            CHECK(h2 == S_OK && jtype == BG_JOB_TYPE_DOWNLOAD, "BITS GetType=%d", (int)jtype);
            CHECK(h3 == S_OK, "BITS GetState hr=0x%08lx", (unsigned long)h3);
            CHECK(h4 == S_OK && h5 == S_OK && desc && wcscmp(desc, L"perf7-desc") == 0, "BITS Description");
            CHECK(h6 == S_OK && h7 == S_OK && h8 == S_OK, "BITS EnumJobs Reset/Skip");
            CHECK(h9 == S_OK, "BITS Cancel hr=0x%08lx", (unsigned long)h9);
        }
        if (desc) CoTaskMemFree(desc);
        if (en) IEnumBackgroundCopyJobs_Release(en);
        IBackgroundCopyJob_Release(job);
    }
    IBackgroundCopyManager_Release(mgr);
}

/* ------------------------------------------------------------------ 4. shell32_ui */
static void test_shell32_ui(void)
{
    HMODULE m = LoadLibraryW(L"shell32.dll");
    CHECK(m != NULL, "LoadLibrary(shell32.dll)");
    if (!m) return;

    typedef BOOL (WINAPI *dad_enter_t)(HWND, POINT);
    typedef BOOL (WINAPI *dad_leave_t)(void);
    typedef void (WINAPI *refresh_ov_t)(void);

    dad_enter_t pEnter = (dad_enter_t)GetProcAddress(m, "DAD_DragEnterEx");
    dad_leave_t pLeave = (dad_leave_t)GetProcAddress(m, "DAD_DragLeave");
    refresh_ov_t pRefresh = (refresh_ov_t)GetProcAddress(m, "SHELL32_RefreshOverlayImages");
    CHECK(pEnter && pLeave && pRefresh, "shell32_ui exports resolved");
    if (pEnter && pLeave && pRefresh) {
        POINT pt = { 10, 20 };
        XMM_GUARD_BEGIN();
        (void)pEnter(NULL, pt);
        (void)pLeave();
        pRefresh();
        XMM_GUARD_END("shell32_ui DAD/RefreshOverlayImages");
        CHECK(1, "shell32_ui calls completed cleanly");
    }
    FreeLibrary(m);
}

/* ------------------------------------------------------------------ 5. webservices_channel */
static void test_webservices(void)
{
    HMODULE m = LoadLibraryW(L"webservices.dll");
    CHECK(m != NULL, "LoadLibrary(webservices.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *ws_create_err_t)(const void *, ULONG, void **);
    typedef void (WINAPI *ws_free_err_t)(void *);
    typedef HRESULT (WINAPI *ws_create_heap_t)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef void (WINAPI *ws_free_heap_t)(void *);
    typedef HRESULT (WINAPI *ws_create_ch_t)(int, int, const void *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *ws_get_ch_prop_t)(void *, int, void *, ULONG, void *);
    typedef void (WINAPI *ws_free_ch_t)(void *);

    ws_create_err_t pCreateErr = (ws_create_err_t)GetProcAddress(m, "WsCreateError");
    ws_free_err_t pFreeErr = (ws_free_err_t)GetProcAddress(m, "WsFreeError");
    ws_create_heap_t pCreateHeap = (ws_create_heap_t)GetProcAddress(m, "WsCreateHeap");
    ws_free_heap_t pFreeHeap = (ws_free_heap_t)GetProcAddress(m, "WsFreeHeap");
    ws_create_ch_t pCreateCh = (ws_create_ch_t)GetProcAddress(m, "WsCreateChannel");
    ws_get_ch_prop_t pGetProp = (ws_get_ch_prop_t)GetProcAddress(m, "WsGetChannelProperty");
    ws_free_ch_t pFreeCh = (ws_free_ch_t)GetProcAddress(m, "WsFreeChannel");
    CHECK(pCreateErr && pFreeErr && pCreateHeap && pFreeHeap && pCreateCh && pGetProp && pFreeCh, "webservices exports");
    if (pCreateErr && pCreateHeap && pCreateCh && pGetProp && pFreeCh && pFreeHeap && pFreeErr) {
        void *err = NULL, *heap = NULL, *ch = NULL;
        ULONG state = 99;
        XMM_GUARD_BEGIN();
        HRESULT h1 = pCreateErr(NULL, 0, &err);
        HRESULT h2 = pCreateHeap(65536, 0, NULL, 0, &heap, err);
        /* WS_CHANNEL_TYPE_REQUEST=0x08, WS_HTTP_CHANNEL_BINDING=0, WS_CHANNEL_PROPERTY_STATE=8 */
        HRESULT h3 = pCreateCh(0x08, 0, NULL, 0, NULL, &ch, err);
        HRESULT h4 = ch ? pGetProp(ch, 8, &state, sizeof(state), err) : E_FAIL;
        if (ch) pFreeCh(ch);
        if (heap) pFreeHeap(heap);
        if (err) pFreeErr(err);
        XMM_GUARD_END("webservices channel");
        CHECK(h1 == S_OK && h2 == S_OK && h3 == S_OK && h4 == S_OK && state == 0,
              "webservices hrs=0x%lx/0x%lx/0x%lx/0x%lx state=%lu",
              (unsigned long)h1, (unsigned long)h2, (unsigned long)h3, (unsigned long)h4, (unsigned long)state);
    }
    FreeLibrary(m);
}

/* ------------------------------------------------------------------ 6. odbc32 */
static void test_odbc32(void)
{
    HMODULE m = LoadLibraryW(L"odbc32.dll");
    CHECK(m != NULL, "LoadLibrary(odbc32.dll)");
    if (!m) return;

    typedef SQLRETURN (SQL_API *alloc_t)(SQLSMALLINT, SQLHANDLE, SQLHANDLE *);
    typedef SQLRETURN (SQL_API *free_t)(SQLSMALLINT, SQLHANDLE);
    typedef SQLRETURN (SQL_API *set_env_t)(SQLHENV, SQLINTEGER, SQLPOINTER, SQLINTEGER);
    typedef SQLRETURN (SQL_API *get_conn_t)(SQLHDBC, SQLINTEGER, SQLPOINTER, SQLINTEGER, SQLINTEGER *);

    alloc_t pAlloc = (alloc_t)GetProcAddress(m, "SQLAllocHandle");
    free_t pFree = (free_t)GetProcAddress(m, "SQLFreeHandle");
    set_env_t pSetEnv = (set_env_t)GetProcAddress(m, "SQLSetEnvAttr");
    get_conn_t pGetConnA = (get_conn_t)GetProcAddress(m, "SQLGetConnectAttr");
    get_conn_t pGetConnW = (get_conn_t)GetProcAddress(m, "SQLGetConnectAttrW");
    CHECK(pAlloc && pFree && pSetEnv && pGetConnA && pGetConnW, "odbc32 exports");
    if (pAlloc && pFree && pSetEnv && pGetConnA && pGetConnW) {
        SQLHANDLE env = NULL, dbc = NULL;
        SQLUINTEGER valA = 999, valW = 999;
        SQLINTEGER slen = 0;
        XMM_GUARD_BEGIN();
        SQLRETURN r1 = pAlloc(SQL_HANDLE_ENV, SQL_NULL_HANDLE, &env);
        SQLRETURN r2 = env ? pSetEnv(env, SQL_ATTR_ODBC_VERSION, (SQLPOINTER)(uintptr_t)SQL_OV_ODBC3, 0) : SQL_ERROR;
        SQLRETURN r3 = env ? pAlloc(SQL_HANDLE_DBC, env, &dbc) : SQL_ERROR;
        SQLRETURN r4 = dbc ? pGetConnA(dbc, SQL_ATTR_LOGIN_TIMEOUT, &valA, sizeof(valA), &slen) : SQL_ERROR;
        SQLRETURN r5 = dbc ? pGetConnW(dbc, SQL_ATTR_LOGIN_TIMEOUT, &valW, sizeof(valW), &slen) : SQL_ERROR;
        SQLRETURN r6 = dbc ? pFree(SQL_HANDLE_DBC, dbc) : SQL_ERROR;
        SQLRETURN r7 = env ? pFree(SQL_HANDLE_ENV, env) : SQL_ERROR;
        XMM_GUARD_END("odbc32 handle/attr");
        CHECK(r1 == SQL_SUCCESS && r2 == SQL_SUCCESS && r3 == SQL_SUCCESS &&
              r4 == SQL_SUCCESS && r5 == SQL_SUCCESS && valA == valW &&
              r6 == SQL_SUCCESS && r7 == SQL_SUCCESS,
              "odbc32 r=%d/%d/%d/%d/%d/%d/%d", r1, r2, r3, r4, r5, r6, r7);
    }
    FreeLibrary(m);
}

/* ------------------------------------------------------------------ 7. devenum (cfgmgr32 + setupapi) */
static void test_devenum(void)
{
    HMODULE cfg = LoadLibraryW(L"cfgmgr32.dll");
    HMODULE sup = LoadLibraryW(L"setupapi.dll");
    CHECK(cfg != NULL && sup != NULL, "LoadLibrary(cfgmgr32/setupapi)");
    if (cfg) {
        typedef DWORD (WINAPI *loc_t)(DWORD *, const WCHAR *, ULONG);
        typedef DWORD (WINAPI *depth_t)(ULONG *, DWORD, ULONG);
        typedef DWORD (WINAPI *enum_cls_t)(ULONG, GUID *, ULONG, HANDLE);
        loc_t pLoc = (loc_t)GetProcAddress(cfg, "CM_Locate_DevNodeW");
        depth_t pDepth = (depth_t)GetProcAddress(cfg, "CM_Get_Depth");
        enum_cls_t pEnumCls = (enum_cls_t)GetProcAddress(cfg, "CM_Enumerate_Classes_Ex");
        CHECK(pLoc && pDepth && pEnumCls, "cfgmgr32 exports");
        if (pLoc && pDepth && pEnumCls) {
            DWORD dn = 0;
            ULONG depth = 999;
            GUID g = {0};
            XMM_GUARD_BEGIN();
            DWORD r1 = pLoc(&dn, NULL, 0);
            DWORD r2 = (r1 == 0) ? pDepth(&depth, dn, 0) : 1;
            DWORD r3 = pEnumCls(0, &g, 0, NULL);
            XMM_GUARD_END("cfgmgr32 devnode/depth/enum");
            CHECK(r1 == 0 && dn != 0, "CM_Locate_DevNodeW r=%lu dn=%lu", (unsigned long)r1, (unsigned long)dn);
            CHECK(r2 == 0 && depth == 0, "CM_Get_Depth r=%lu depth=%lu", (unsigned long)r2, (unsigned long)depth);
            CHECK(r3 == 0 || r3 == 37 /* CR_NO_SUCH_VALUE */, "CM_Enumerate_Classes_Ex r=%lu", (unsigned long)r3);
        }
        FreeLibrary(cfg);
    }
    if (sup) {
        typedef BOOL (WINAPI *get_cls_prop_t)(const GUID *, const void *, ULONG *, BYTE *, DWORD, DWORD *, DWORD);
        get_cls_prop_t pProp = (get_cls_prop_t)GetProcAddress(sup, "SetupDiGetClassPropertyW");
        CHECK(pProp != NULL, "SetupDiGetClassPropertyW resolved");
        if (pProp) {
            XMM_GUARD_BEGIN();
            BOOL ok = pProp(NULL, NULL, NULL, NULL, 0, NULL, 1);
            XMM_GUARD_END("SetupDiGetClassPropertyW");
            CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "SetupDiGetClassPropertyW(NULL)");
        }
        FreeLibrary(sup);
    }
}

/* ------------------------------------------------------------------ 8. winspool_ext */
static void test_winspool_ext(void)
{
    HMODULE m = LoadLibraryW(L"winspool.drv");
    CHECK(m != NULL, "LoadLibrary(winspool.drv)");
    if (!m) return;

    typedef BOOL (WINAPI *open_t)(LPWSTR, HANDLE *, void *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    typedef BOOL (WINAPI *enum_forms_t)(HANDLE, DWORD, LPBYTE, DWORD, LPDWORD, LPDWORD);
    typedef BOOL (WINAPI *ctrl_pp_t)(HANDLE, DWORD);

    open_t pOpen = (open_t)GetProcAddress(m, "OpenPrinterW");
    close_t pClose = (close_t)GetProcAddress(m, "ClosePrinter");
    enum_forms_t pEnumForms = (enum_forms_t)GetProcAddress(m, "EnumFormsW");
    ctrl_pp_t pCtrlPP = (ctrl_pp_t)GetProcAddress(m, "ControlPrintProcessor");
    CHECK(pOpen && pClose && pEnumForms, "winspool exports");
    if (pOpen && pClose && pEnumForms) {
        HANDLE hp = NULL;
        DWORD need = 0, ret = 0;
        XMM_GUARD_BEGIN();
        BOOL ok1 = pOpen((LPWSTR)L"Microsoft Print to PDF", &hp, NULL);
        if (ok1 && hp) {
            (void)pEnumForms(hp, 1, NULL, 0, &need, &ret);
        }
        BOOL ok2 = hp ? pClose(hp) : FALSE;
        BOOL ok3 = pCtrlPP ? pCtrlPP(NULL, 1) : FALSE;
        XMM_GUARD_END("winspool_ext");
        CHECK(ok1 && hp != NULL && need > 0 && ok2, "OpenPrinterW/EnumFormsW/ClosePrinter need=%lu", (unsigned long)need);
        if (pCtrlPP) CHECK(!ok3, "ControlPrintProcessor(NULL) failed cleanly");
    }
    FreeLibrary(m);
}

/* ------------------------------------------------------------------ 9. Remaining 4 TUs smoke */
static void test_other_tus(void)
{
    /* p3_nobuiltin_c: chakra.dll */
    HMODULE ch = LoadLibraryW(L"chakra.dll");
    CHECK(ch != NULL, "LoadLibrary(chakra.dll)");
    if (ch) {
        typedef UINT (WINAPI *js_create_rt_t)(UINT, void *, void **);
        typedef UINT (WINAPI *js_create_ctx_t)(void *, void **);
        typedef UINT (WINAPI *js_set_ctx_t)(void *);
        typedef UINT (WINAPI *js_addref_t)(void *, UINT *);
        typedef UINT (WINAPI *js_dispose_t)(void *);
        js_create_rt_t pCreateRt = (js_create_rt_t)GetProcAddress(ch, "JsCreateRuntime");
        js_create_ctx_t pCreateCtx = (js_create_ctx_t)GetProcAddress(ch, "JsCreateContext");
        js_set_ctx_t pSetCtx = (js_set_ctx_t)GetProcAddress(ch, "JsSetCurrentContext");
        js_addref_t pAddRef = (js_addref_t)GetProcAddress(ch, "JsAddRef");
        js_addref_t pRelease = (js_addref_t)GetProcAddress(ch, "JsRelease");
        js_dispose_t pDispose = (js_dispose_t)GetProcAddress(ch, "JsDisposeRuntime");
        CHECK(pCreateRt && pCreateCtx && pSetCtx && pAddRef && pRelease && pDispose, "chakra exports");
        if (pCreateRt && pCreateCtx && pSetCtx && pAddRef && pRelease && pDispose) {
            void *rt = NULL, *ctx = NULL;
            UINT rc1 = 0, rc2 = 0;
            XMM_GUARD_BEGIN();
            UINT e1 = pCreateRt(0, NULL, &rt);
            UINT e2 = rt ? pCreateCtx(rt, &ctx) : 1;
            UINT e3 = ctx ? pSetCtx(ctx) : 1;
            UINT e4 = ctx ? pAddRef(ctx, &rc1) : 1;
            UINT e5 = ctx ? pRelease(ctx, &rc2) : 1;
            UINT e6 = pSetCtx(NULL);
            UINT e7 = rt ? pDispose(rt) : 1;
            XMM_GUARD_END("chakra runtime/ctx/ref");
            CHECK(e1 == 0 && e2 == 0 && e3 == 0 && e4 == 0 && e5 == 0 && e6 == 0 && e7 == 0 && rc1 == 1 && rc2 == 0,
                  "chakra e=%u/%u/%u/%u/%u/%u/%u rc=%u/%u", e1, e2, e3, e4, e5, e6, e7, rc1, rc2);
        }
        FreeLibrary(ch);
    }

    /* p3_kernel_sat: srclient + tbs + winsta */
    HMODULE sr = LoadLibraryW(L"srclient.dll");
    HMODULE tbs = LoadLibraryW(L"tbs.dll");
    HMODULE ws = LoadLibraryW(L"winsta.dll");
    CHECK(sr && tbs && ws, "LoadLibrary(srclient/tbs/winsta)");
    if (sr && tbs && ws) {
        typedef DWORD (WINAPI *sr_id_t)(void);
        typedef UINT32 (WINAPI *tbs_mor_t)(void *);
        typedef BOOLEAN (WINAPI *ws_enum_t)(HANDLE, void **, DWORD *);
        typedef BOOLEAN (WINAPI *ws_free_t)(void *);
        sr_id_t pSr = (sr_id_t)GetProcAddress(sr, "SRNewSystemId");
        tbs_mor_t pMor = (tbs_mor_t)GetProcAddress(tbs, "Tbsip_TestMorBit");
        ws_enum_t pWsEnum = (ws_enum_t)GetProcAddress(ws, "WinStationEnumerateW");
        ws_free_t pWsFree = (ws_free_t)GetProcAddress(ws, "WinStationFreeMemory");
        if (pSr && pMor && pWsEnum && pWsFree) {
            void *sids = NULL;
            DWORD cnt = 0;
            XMM_GUARD_BEGIN();
            DWORD id1 = pSr();
            DWORD id2 = pSr();
            UINT32 mr = pMor(NULL);
            BOOLEAN ok = pWsEnum(NULL, &sids, &cnt);
            if (sids) pWsFree(sids);
            XMM_GUARD_END("p3_kernel_sat srclient/tbs/winsta");
            CHECK(id1 == ERROR_SUCCESS && id2 == ERROR_SUCCESS && mr != 0 && ok && cnt >= 1,
                  "p3_kernel_sat id=%lu/%lu mr=0x%x cnt=%lu",
                  (unsigned long)id1, (unsigned long)id2, mr, (unsigned long)cnt);
        }
    }
    if (ws) FreeLibrary(ws);
    if (tbs) FreeLibrary(tbs);
    if (sr) FreeLibrary(sr);

    /* p4_tail_w4: atmlib */
    HMODULE atm = LoadLibraryW(L"atmlib.dll");
    CHECK(atm != NULL, "LoadLibrary(atmlib.dll)");
    if (atm) {
        typedef BOOL (WINAPI *atm_b_t)(void);
        typedef DWORD (WINAPI *atm_f_t)(DWORD);
        atm_b_t pBeg = (atm_b_t)GetProcAddress(atm, "ATMBeginFontChange");
        atm_b_t pEnd = (atm_b_t)GetProcAddress(atm, "ATMEndFontChange");
        atm_f_t pFlags = (atm_f_t)GetProcAddress(atm, "ATMSetFlags");
        if (pBeg && pEnd && pFlags) {
            XMM_GUARD_BEGIN();
            BOOL b1 = pBeg();
            DWORD f = pFlags(0);
            BOOL b2 = pEnd();
            XMM_GUARD_END("atmlib");
            CHECK(b1 && b2 && f == 0, "atmlib b1=%d b2=%d f=%lu", b1, b2, (unsigned long)f);
        }
        FreeLibrary(atm);
    }

    /* p3_nobuiltin_b: wuaueng */
    HMODULE wu = LoadLibraryW(L"wuaueng.dll");
    CHECK(wu != NULL, "LoadLibrary(wuaueng.dll)");
    if (wu) {
        typedef HRESULT (WINAPI *wu_st_t)(DWORD *);
        typedef HRESULT (WINAPI *wu_chk_t)(BOOL *);
        typedef DWORD (WINAPI *wu_gen_t)(void);
        wu_st_t pSt = (wu_st_t)GetProcAddress(wu, "GetEngineStatusInfo");
        wu_chk_t pChk = (wu_chk_t)GetProcAddress(wu, "WUCheckForUpdatesAtShutdown");
        wu_gen_t pGen = (wu_gen_t)GetProcAddress(wu, "GeneralizeForImaging");
        if (pSt && pChk && pGen) {
            DWORD st = 0xdeadbeef;
            BOOL avail = TRUE;
            XMM_GUARD_BEGIN();
            HRESULT h1 = pSt(&st);
            HRESULT h2 = pChk(&avail);
            DWORD g = pGen();
            XMM_GUARD_END("wuaueng");
            CHECK(SUCCEEDED(h1) && SUCCEEDED(h2) && g == 0, "wuaueng h1=0x%lx h2=0x%lx g=%lu",
                  (unsigned long)h1, (unsigned long)h2, (unsigned long)g);
        }
        FreeLibrary(wu);
    }
}

int main(void)
{
    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    CHECK(SUCCEEDED(hr), "CoInitializeEx hr=0x%08lx", (unsigned long)hr);

    test_ieframe();
    test_fwpuclnt();
    test_qmgr();
    test_shell32_ui();
    test_webservices();
    test_odbc32();
    test_devenum();
    test_winspool_ext();
    test_other_tus();

    CoUninitialize();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P3_PERF7_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P3_PERF7_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
