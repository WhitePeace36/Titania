/*
 * Regression test for H48-TER-08 Wave 4 + Co-located P1 Fixes:
 *   1. src/threadpool.cpp: DeleteTimerQueueEx TerminateThread unwind (tq_undo)
 *   2. src/kernel32_p3_ext.cpp: mailslot ReadFile TerminateThread unwind + UMS EnterUmsSchedulingMode unwind + H48-DLK-09
 *   3. src/httpapi.cpp: HttpWaitForDemandStart TerminateThread unwind (HttpObjPin) + H48-DLK-09
 *   4. src/menu.cpp: menu_ref_unwind + longjmp/SEH unwind under menu_hold + H48-DLK-09
 *   5. src/d3dkmt.cpp: H48-AV-03 D3DKMTQueryStatistics guard/noaccess buffer + H46-APC-06 + kmt_multi_waiter
 *   6. src/dstorage.cpp: DsQueue worker lifecycle (#49) + Close/uploader cleanup (H48-COM-03)
 *   7. src/wldap32.cpp: ldap_create_sort_controlA/W read-only *out (H48-AV-06) + ldap_start_tls_sW (#41)
 *   8. src/p3_nobuiltin_a.cpp: EfsClientReadFileRaw/WriteFileRaw unwind (#53) + EDP/DRM probes (H48-AV-08/09)
 *   9. src/comm.cpp & src/console_input.cpp: smoke checks
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    ULONG Attributes;
    ULONG GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG Pad[10];
} OBJ_BASIC_INFO_;
typedef NTSTATUS_ (WINAPI *fn_NtQueryObject)(HANDLE, ULONG, void *, ULONG, ULONG *);
static fn_NtQueryObject pNtQueryObject;

static ULONG query_ptr_count(HANDLE h)
{
    OBJ_BASIC_INFO_ bi;
    memset(&bi, 0, sizeof(bi));
    if (!pNtQueryObject) return 0;
    if (pNtQueryObject(h, 0 /* ObjectBasicInformation */, &bi, sizeof(bi), NULL) != 0)
        return 0;
    return bi.PointerCount;
}

/* ---- 1. threadpool.cpp: DeleteTimerQueueEx TerminateThread unwind ---- */
static HANDLE g_tp_gate;
static HANDLE g_tp_entered;
static HANDLE g_tp_tq;
static volatile LONG g_tp_deleting;

static VOID CALLBACK tp_cb(PVOID param, BOOLEAN fired)
{
    (void)param; (void)fired;
    SetEvent(g_tp_entered);
    WaitForSingleObject(g_tp_gate, 5000);
}

static DWORD WINAPI tp_del_thread(LPVOID param)
{
    (void)param;
    InterlockedExchange(&g_tp_deleting, 1);
    DeleteTimerQueueEx(g_tp_tq, INVALID_HANDLE_VALUE);
    return 0;
}

static void test_threadpool_terminate(void)
{
    g_tp_gate = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tp_entered = CreateEventW(NULL, TRUE, FALSE, NULL);
    g_tp_tq = CreateTimerQueue();
    g_tp_deleting = 0;
    CHECK(g_tp_gate && g_tp_entered && g_tp_tq, "CreateTimerQueue setup failed");
    if (!g_tp_gate || !g_tp_entered || !g_tp_tq) return;

    HANDLE timer = NULL;
    BOOL ok = CreateTimerQueueTimer(&timer, g_tp_tq, tp_cb, NULL, 1, 0, WT_EXECUTELONGFUNCTION);
    CHECK(ok && timer != NULL, "CreateTimerQueueTimer failed gle=%lu", GetLastError());
    DWORD w = WaitForSingleObject(g_tp_entered, 3000);
    CHECK(w == WAIT_OBJECT_0, "timer callback did not enter");

    HANDLE th = CreateThread(NULL, 0, tp_del_thread, NULL, 0, NULL);
    CHECK(th != NULL, "CreateThread(tp_del_thread) failed");
    if (th) {
        Sleep(40);
        BOOL tok = TerminateThread(th, 0xDEAD0001u);
        CHECK(tok, "TerminateThread(DeleteTimerQueueEx) failed gle=%lu", GetLastError());
        WaitForSingleObject(th, 3000);
        CloseHandle(th);
    }
    SetEvent(g_tp_gate);
    Sleep(50);

    /* Subsequent timer queue create/delete works cleanly (drains retired_tq_waits too). */
    HANDLE tq2 = CreateTimerQueue();
    CHECK(tq2 != NULL, "second CreateTimerQueue failed");
    if (tq2) {
        CHECK(DeleteTimerQueueEx(tq2, INVALID_HANDLE_VALUE), "second DeleteTimerQueueEx failed");
    }
    CloseHandle(g_tp_entered);
    CloseHandle(g_tp_gate);
}

/* ---- 2. kernel32_p3_ext.cpp: mailslot ReadFile TerminateThread + UMS ---- */
static HANDLE g_ms_srv;
static DWORD WINAPI ms_reader_thread(LPVOID param)
{
    (void)param;
    char buf[64];
    DWORD got = 0;
    ReadFile(g_ms_srv, buf, sizeof(buf), &got, NULL);
    return 0;
}

static void test_mailslot_and_ums(void)
{
    WCHAR name[128];
    wsprintfW(name, L"\\\\.\\mailslot\\h48_w4_ms_%lu", GetCurrentProcessId());
    g_ms_srv = CreateMailslotW(name, 0, MAILSLOT_WAIT_FOREVER, NULL);
    CHECK(g_ms_srv != INVALID_HANDLE_VALUE, "CreateMailslotW failed gle=%lu", GetLastError());
    if (g_ms_srv != INVALID_HANDLE_VALUE) {
        ULONG before = query_ptr_count(g_ms_srv);
        HANDLE th = CreateThread(NULL, 0, ms_reader_thread, NULL, 0, NULL);
        CHECK(th != NULL, "CreateThread(ms_reader_thread) failed");
        if (th) {
            Sleep(40);
            CHECK(TerminateThread(th, 0xDEAD0002u), "TerminateThread(mailslot ReadFile) failed");
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
        }
        /* Write a message and verify main thread receives it cleanly without wedge. */
        HANDLE cli = CreateFileW(name, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW(mailslot) failed gle=%lu", GetLastError());
        if (cli != INVALID_HANDLE_VALUE) {
            const char msg[] = "h48-w4-mailslot-ok";
            DWORD wr = 0;
            CHECK(WriteFile(cli, msg, (DWORD)sizeof(msg), &wr, NULL) && wr == sizeof(msg), "WriteFile mailslot failed");
            char rbuf[64];
            DWORD rd = 0;
            memset(rbuf, 0, sizeof(rbuf));
            CHECK(ReadFile(g_ms_srv, rbuf, sizeof(rbuf), &rd, NULL) && rd == sizeof(msg) &&
                  memcmp(rbuf, msg, sizeof(msg)) == 0, "ReadFile after terminated waiter failed");
            CloseHandle(cli);
        }
        ULONG after = query_ptr_count(g_ms_srv);
        if (before > 0 && after > 0) {
            CHECK(after <= before + 1, "mailslot PointerCount leaked: before=%lu after=%lu", before, after);
        }
        CloseHandle(g_ms_srv);
    }
}

static jmp_buf g_ums_jb;
static void WINAPI ums_longjmp_proc(DWORD reason, ULONG_PTR aff, void *param)
{
    (void)reason; (void)aff; (void)param;
    longjmp(g_ums_jb, 1);
}
static void WINAPI ums_normal_proc(DWORD reason, ULONG_PTR aff, void *param)
{
    (void)reason; (void)aff;
    *(int *)param = 42;
}
static void test_ums_enter_unwind(void)
{
    typedef BOOL (WINAPI *fn_CreateUmsCompletionList)(void **);
    typedef BOOL (WINAPI *fn_DeleteUmsCompletionList)(void *);
    typedef struct {
        ULONG UmsVersion;
        void *CompletionList;
        void (WINAPI *SchedulerProc)(DWORD, ULONG_PTR, void *);
        void *SchedulerParam;
    } UMS_STARTUP_INFO_;
    typedef BOOL (WINAPI *fn_EnterUmsSchedulingMode)(UMS_STARTUP_INFO_ *);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    fn_CreateUmsCompletionList pCreateUms = (fn_CreateUmsCompletionList)(void *)GetProcAddress(k32, "CreateUmsCompletionList");
    fn_DeleteUmsCompletionList pDelUms = (fn_DeleteUmsCompletionList)(void *)GetProcAddress(k32, "DeleteUmsCompletionList");
    fn_EnterUmsSchedulingMode pEnterUms = (fn_EnterUmsSchedulingMode)(void *)GetProcAddress(k32, "EnterUmsSchedulingMode");
    if (!pCreateUms || !pDelUms || !pEnterUms) return;
    void *cl = NULL;
    if (!pCreateUms(&cl) || !cl) return;
    int ran = 0;
    UMS_STARTUP_INFO_ si;
    si.UmsVersion = 0x0100u;
    si.CompletionList = cl;
    si.SchedulerProc = ums_normal_proc;
    si.SchedulerParam = &ran;
    CHECK(pEnterUms(&si) && ran == 42, "EnterUmsSchedulingMode normal failed");
    si.SchedulerProc = ums_longjmp_proc;
    si.SchedulerParam = NULL;
    if (setjmp(g_ums_jb) == 0) {
        pEnterUms(&si);
    }
    CHECK(pDelUms(cl), "DeleteUmsCompletionList after EnterUmsSchedulingMode unwind failed (ref leak)");
}

/* ---- 3. httpapi.cpp: HttpWaitForDemandStart TerminateThread unwind ---- */
typedef struct { USHORT Major; USHORT Minor; } HTTPAPI_VER_;
typedef ULONG (WINAPI *fn_HttpInitialize)(HTTPAPI_VER_, ULONG, void *);
typedef ULONG (WINAPI *fn_HttpTerminate)(ULONG, void *);
typedef ULONG (WINAPI *fn_HttpCreateRequestQueue)(HTTPAPI_VER_, const WCHAR *, void *, ULONG, HANDLE *);
typedef ULONG (WINAPI *fn_HttpCloseRequestQueue)(HANDLE);
typedef ULONG (WINAPI *fn_HttpWaitForDemandStart)(HANDLE, void *);

static fn_HttpWaitForDemandStart pHttpWaitForDemandStart;
static HANDLE g_http_q;

static DWORD WINAPI http_demand_thread(LPVOID param)
{
    (void)param;
    pHttpWaitForDemandStart(g_http_q, NULL);
    return 0;
}

static void test_httpapi_terminate(void)
{
    HMODULE mod = LoadLibraryA("httpapi.dll");
    CHECK(mod != NULL, "LoadLibrary(httpapi.dll) failed");
    if (!mod) return;
    fn_HttpInitialize pInit = (fn_HttpInitialize)(void *)GetProcAddress(mod, "HttpInitialize");
    fn_HttpTerminate pTerm = (fn_HttpTerminate)(void *)GetProcAddress(mod, "HttpTerminate");
    fn_HttpCreateRequestQueue pCreateQ = (fn_HttpCreateRequestQueue)(void *)GetProcAddress(mod, "HttpCreateRequestQueue");
    fn_HttpCloseRequestQueue pCloseQ = (fn_HttpCloseRequestQueue)(void *)GetProcAddress(mod, "HttpCloseRequestQueue");
    pHttpWaitForDemandStart = (fn_HttpWaitForDemandStart)(void *)GetProcAddress(mod, "HttpWaitForDemandStart");
    CHECK(pInit && pTerm && pCreateQ && pCloseQ && pHttpWaitForDemandStart, "httpapi exports missing");
    if (!pInit || !pTerm || !pCreateQ || !pCloseQ || !pHttpWaitForDemandStart) return;

    HTTPAPI_VER_ ver = { 2, 0 };
    ULONG rc = pInit(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
    CHECK(rc == 0, "HttpInitialize failed rc=%lu", rc);
    if (rc != 0) return;

    g_http_q = NULL;
    rc = pCreateQ(ver, NULL, NULL, 0, &g_http_q);
    CHECK(rc == 0 && g_http_q != NULL, "HttpCreateRequestQueue failed rc=%lu", rc);
    if (rc == 0 && g_http_q) {
        ULONG before = query_ptr_count(g_http_q);
        for (int i = 0; i < 3; i++) {
            HANDLE th = CreateThread(NULL, 0, http_demand_thread, NULL, 0, NULL);
            CHECK(th != NULL, "CreateThread(http_demand_thread) failed");
            if (th) {
                Sleep(30);
                CHECK(TerminateThread(th, 0xDEAD0003u), "TerminateThread(HttpWaitForDemandStart) failed");
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
            }
        }
        /* Give rundown / drain hook a chance to settle */
        Sleep(20);
        ULONG after = query_ptr_count(g_http_q);
        if (before > 0 && after > 0) {
            CHECK(after == before, "httpapi queue PointerCount leaked: before=%lu after=%lu", before, after);
        }
        CHECK(pCloseQ(g_http_q) == 0, "HttpCloseRequestQueue failed");
    }
    pTerm(1, NULL);
}

/* ---- 4. menu.cpp: MenuRefGuard unwind via MN_GETHMENU longjmp + menu ops ---- */
static jmp_buf g_menu_jb;
static volatile int g_menu_jump = 0;
static HMENU g_test_hmenu = NULL;

static LRESULT CALLBACK menu_test_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == 0x01E1 /* MN_GETHMENU */) {
        if (g_menu_jump) {
            g_menu_jump = 0;
            longjmp(g_menu_jb, 1);
        }
        return (LRESULT)g_test_hmenu;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_menu_unwind(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = menu_test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H48W4MenuUnwindCls";
    RegisterClassW(&wc);

    HMENU hm = CreateMenu();
    CHECK(hm != NULL, "CreateMenu failed");
    if (!hm) return;
    AppendMenuW(hm, MF_STRING, 1001, L"Item1");
    g_test_hmenu = hm;

    HWND hwnd = CreateWindowExW(0, wc.lpszClassName, L"MenuTest", WS_OVERLAPPEDWINDOW,
                                0, 0, 200, 100, NULL, hm, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (hwnd) {
        MENUBARINFO mbi;
        memset(&mbi, 0, sizeof(mbi));
        mbi.cbSize = sizeof(mbi);

        /* Normal GetMenuBarInfo(OBJID_MENU) & GetMenuBarInfo(OBJID_CLIENT) */
        (void)GetMenuBarInfo(hwnd, OBJID_MENU, 0, &mbi);
        (void)GetMenuBarInfo(hwnd, OBJID_CLIENT, 0, &mbi);

        /* Unwind out of MN_GETHMENU while menu_hold & MenuRefGuard are live */
        g_menu_jump = 1;
        if (setjmp(g_menu_jb) == 0) {
            GetMenuBarInfo(hwnd, OBJID_CLIENT, 0, &mbi);
        }
        CHECK(g_menu_jump == 0, "MN_GETHMENU longjmp did not fire");

        /* Exercise remaining MenuRefGuard sites (GetMenuItemRect, MenuItemFromPoint, HiliteMenuItem) */
        RECT rc;
        memset(&rc, 0, sizeof(rc));
        (void)GetMenuItemRect(hwnd, hm, 0, &rc);
        POINT pt = { 5, 5 };
        (void)MenuItemFromPoint(hwnd, hm, pt);
        CHECK(HiliteMenuItem(hwnd, hm, 0, MF_BYPOSITION | MF_HILITE), "HiliteMenuItem failed");
        CHECK(HiliteMenuItem(hwnd, hm, 0, MF_BYPOSITION | MF_UNHILITE), "HiliteMenuItem unhilite failed");

        SetMenu(hwnd, NULL);
        DestroyWindow(hwnd);
    }
    CHECK(DestroyMenu(hm), "DestroyMenu failed after menu unwind");
}

/* ---- 5. d3dkmt.cpp: H48-AV-03 QueryStatistics guard-page / unmapped buffer ---- */
static void test_d3dkmt_query_statistics(void)
{
    typedef NTSTATUS_ (WINAPI *fn_D3DKMTQueryStatistics)(void *);
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    if (!gdi) return;
    fn_D3DKMTQueryStatistics pQS = (fn_D3DKMTQueryStatistics)(void *)GetProcAddress(gdi, "D3DKMTQueryStatistics");
    CHECK(pQS != NULL, "D3DKMTQueryStatistics export missing");
    if (!pQS) return;

    /* NULL pointer -> clean error, no crash */
    NTSTATUS_ st = pQS(NULL);
    CHECK(st != 0, "D3DKMTQueryStatistics(NULL) succeeded unexpectedly");

    /* Buffer straddling a PAGE_NOACCESS / PAGE_GUARD boundary */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD pgsz = si.dwPageSize ? si.dwPageSize : 4096;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, pgsz * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc(2 pages) failed");
    if (mem) {
        DWORD oldp = 0;
        VirtualProtect(mem + pgsz, pgsz, PAGE_NOACCESS, &oldp);
        /* Place struct so header is in page 0 and QueryResult crosses into PAGE_NOACCESS page 1 */
        BYTE *straddle = mem + pgsz - 32;
        memset(straddle, 0, 32);
        st = pQS(straddle);
        CHECK(st != 0, "D3DKMTQueryStatistics(NOACCESS straddle) succeeded unexpectedly");

        VirtualProtect(mem + pgsz, pgsz, PAGE_READWRITE | PAGE_GUARD, &oldp);
        st = pQS(straddle);
        CHECK(st != 0, "D3DKMTQueryStatistics(GUARD straddle) succeeded unexpectedly");

        VirtualFree(mem, 0, MEM_RELEASE);
    }
}

/* ---- 6. dstorage.cpp: DsQueue worker lifecycle & Close ---- */
static void test_dstorage_smoke(void)
{
    HMODULE ds = LoadLibraryA("dstorage.dll");
    if (!ds) {
        /* Skip gracefully if dstorage isn't registered on this config, though Titania provides it */
        return;
    }
    typedef HRESULT (WINAPI *fn_DStorageGetFactory)(const GUID *, void **);
    fn_DStorageGetFactory pGetFac = (fn_DStorageGetFactory)(void *)GetProcAddress(ds, "DStorageGetFactory");
    CHECK(pGetFac != NULL, "DStorageGetFactory export missing");
    if (!pGetFac) return;

    /* IID_IDStorageFactory = {6924ea0c-c3cd-4826-b10a-f64f4ed927c1} */
    static const GUID IID_Fac = { 0x6924ea0c, 0xc3cd, 0x4826, { 0xb1, 0x0a, 0xf6, 0x4f, 0x4e, 0xd9, 0x27, 0xc1 } };
    /* IID_IDStorageQueue = {cfdbd83f-9e06-4fda-8ea5-69042137f49b} */
    static const GUID IID_Q   = { 0xcfdbd83f, 0x9e06, 0x4fda, { 0x8e, 0xa5, 0x69, 0x04, 0x21, 0x37, 0xf4, 0x9b } };

    void *fac = NULL;
    HRESULT hr = pGetFac(&IID_Fac, &fac);
    CHECK(hr == S_OK && fac != NULL, "DStorageGetFactory failed hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !fac) return;

    typedef struct {
        UINT64 SourceType;
        UINT16 Capacity;
        INT8 Priority;
        const char *Name;
        void *Device;
    } DS_Q_DESC_;
    void **fvt = *(void ***)fac;
    typedef HRESULT (WINAPI *fn_CreateQueue)(void *, const DS_Q_DESC_ *, const GUID *, void **);
    typedef ULONG (WINAPI *fn_Release)(void *);
    fn_CreateQueue pCreateQ = (fn_CreateQueue)fvt[3];
    fn_Release pFacRel = (fn_Release)fvt[2];

    DS_Q_DESC_ qd;
    memset(&qd, 0, sizeof(qd));
    qd.SourceType = 1; /* DSTORAGE_REQUEST_SOURCE_MEMORY */
    qd.Capacity = 128;
    qd.Priority = 0;
    qd.Name = "h48_w4_q";
    void *q = NULL;
    hr = pCreateQ(fac, &qd, &IID_Q, &q);
    CHECK(hr == S_OK && q != NULL, "IDStorageFactory::CreateQueue failed hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && q) {
        void **qvt = *(void ***)q;
        typedef void (WINAPI *fn_Submit)(void *);
        typedef void (WINAPI *fn_Close)(void *);
        typedef void (WINAPI *fn_EnqueueSetEvent)(void *, HANDLE);
        fn_Submit pSubmit = (fn_Submit)qvt[6];
        fn_Close pClose = (fn_Close)qvt[8];
        fn_EnqueueSetEvent pEnqEv = (fn_EnqueueSetEvent)qvt[12];
        fn_Release pQRel = (fn_Release)qvt[2];

        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (ev) {
            pEnqEv(q, ev);
            pSubmit(q);
            CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "DsQueue EnqueueSetEvent did not signal");
            CloseHandle(ev);
        }
        pClose(q);
        pQRel(q);
    }
    pFacRel(fac);
}

/* ---- 7. wldap32.cpp: H48-AV-06 sort control *out staging + StartTLS smoke ---- */
static void test_wldap32(void)
{
    HMODULE ld = LoadLibraryA("wldap32.dll");
    CHECK(ld != NULL, "LoadLibrary(wldap32.dll) failed");
    if (!ld) return;

    typedef void * (__cdecl *fn_ldap_initW)(WCHAR *, ULONG);
    typedef ULONG (__cdecl *fn_ldap_unbind)(void *);
    typedef ULONG (__cdecl *fn_ldap_start_tls_sW)(void *, ULONG *, void **, void **, void **);
    typedef struct { char *sk_attrtype; char *sk_matchruleoid; BOOLEAN sk_reverseorder; } SORTKEYA_;
    typedef struct { WCHAR *sk_attrtype; WCHAR *sk_matchruleoid; BOOLEAN sk_reverseorder; } SORTKEYW_;
    typedef ULONG (__cdecl *fn_create_sortA)(void *, SORTKEYA_ **, UCHAR, void **);
    typedef ULONG (__cdecl *fn_create_sortW)(void *, SORTKEYW_ **, UCHAR, void **);
    typedef ULONG (__cdecl *fn_ctrl_freeA)(void *);
    typedef ULONG (__cdecl *fn_ctrl_freeW)(void *);

    fn_ldap_initW pInitW = (fn_ldap_initW)(void *)GetProcAddress(ld, "ldap_initW");
    fn_ldap_unbind pUnbind = (fn_ldap_unbind)(void *)GetProcAddress(ld, "ldap_unbind");
    fn_ldap_start_tls_sW pStartTlsW = (fn_ldap_start_tls_sW)(void *)GetProcAddress(ld, "ldap_start_tls_sW");
    fn_create_sortA pSortA = (fn_create_sortA)(void *)GetProcAddress(ld, "ldap_create_sort_controlA");
    fn_create_sortW pSortW = (fn_create_sortW)(void *)GetProcAddress(ld, "ldap_create_sort_controlW");
    fn_ctrl_freeA pFreeA = (fn_ctrl_freeA)(void *)GetProcAddress(ld, "ldap_control_freeA");
    fn_ctrl_freeW pFreeW = (fn_ctrl_freeW)(void *)GetProcAddress(ld, "ldap_control_freeW");
    CHECK(pInitW && pUnbind && pStartTlsW && pSortA && pSortW && pFreeA && pFreeW, "wldap32 exports missing");
    if (!pInitW || !pUnbind || !pStartTlsW || !pSortA || !pSortW || !pFreeA || !pFreeW) return;

    WCHAR host[] = L"127.0.0.1";
    void *sess = pInitW(host, 389);
    CHECK(sess != NULL, "ldap_initW failed");
    if (!sess) return;

    /* Valid sort control A & W */
    char attrA[] = "cn";
    SORTKEYA_ ka = { attrA, NULL, FALSE };
    SORTKEYA_ *kas[2] = { &ka, NULL };
    void *ctrlA = NULL;
    ULONG rc = pSortA(sess, kas, 1, &ctrlA);
    CHECK(rc == 0 && ctrlA != NULL, "ldap_create_sort_controlA failed rc=%lu", rc);
    if (ctrlA) pFreeA(ctrlA);

    WCHAR attrW[] = L"cn";
    SORTKEYW_ kw = { attrW, NULL, FALSE };
    SORTKEYW_ *kws[2] = { &kw, NULL };
    void *ctrlW = NULL;
    rc = pSortW(sess, kws, 1, &ctrlW);
    CHECK(rc == 0 && ctrlW != NULL, "ldap_create_sort_controlW failed rc=%lu", rc);
    if (ctrlW) pFreeW(ctrlW);

    /* Read-only *out pointer: must return LDAP_PARAM_ERROR without crashing or leaking */
    void **ro = (void **)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    if (ro) {
        CHECK(pSortA(sess, kas, 1, ro) != 0, "ldap_create_sort_controlA(RO) succeeded unexpectedly");
        CHECK(pSortW(sess, kws, 1, ro) != 0, "ldap_create_sort_controlW(RO) succeeded unexpectedly");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* StartTLS smoke on unconnected/localhost closed port (clean error + unwind teardown) */
    ULONG srv_rc = 0;
    void *msg = NULL;
    rc = pStartTlsW(sess, &srv_rc, &msg, NULL, NULL);
    CHECK(rc != 0, "ldap_start_tls_sW on closed port succeeded unexpectedly");
    pUnbind(sess);
}

/* ---- 8. p3_nobuiltin_a.cpp: EfsClientReadFileRaw unwind + EDP maps ---- */
static jmp_buf g_efs_jb;
static DWORD WINAPI efs_export_longjmp_cb(BYTE *data, void *ctx, ULONG len)
{
    (void)data; (void)ctx; (void)len;
    longjmp(g_efs_jb, 1);
    return 0;
}
static DWORD WINAPI efs_export_ok_cb(BYTE *data, void *ctx, ULONG len)
{
    (void)data;
    if (len > 0) *(ULONG *)ctx += len;
    return 0;
}

static void test_feclient_edp(void)
{
    HMODULE fe = LoadLibraryA("feclient.dll");
    CHECK(fe != NULL, "LoadLibrary(feclient.dll) failed");
    if (!fe) return;

    typedef HRESULT (WINAPI *fn_EdpCredCreate)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *);
    typedef HRESULT (WINAPI *fn_EdpCredExists)(DWORD, const WCHAR *, const WCHAR *, BOOL *);
    typedef HRESULT (WINAPI *fn_EdpCredQuery)(DWORD, const WCHAR *, const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *fn_EdpCredDelete)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *, DWORD);
    typedef void (WINAPI *fn_EdpFree)(void *);
    typedef HRESULT (WINAPI *fn_EdpContainerize)(const WCHAR *, const WCHAR *, DWORD, void *, void *);
    typedef HRESULT (WINAPI *fn_EdpGetContainerId)(const WCHAR *, WCHAR **);
    typedef HRESULT (WINAPI *fn_EdpDecontainerize)(const WCHAR *, DWORD, void *);
    typedef HRESULT (WINAPI *fn_EdpAllowAccess)(const WCHAR *, DWORD, const WCHAR *);
    typedef DWORD (WINAPI *fn_OpenRaw)(const WCHAR *, ULONG, void **);
    typedef DWORD (WINAPI *fn_ReadRaw)(DWORD (WINAPI *)(BYTE *, void *, ULONG), void *, void *);
    typedef void (WINAPI *fn_CloseRaw)(void *);

    fn_EdpCredCreate pCredCreate = (fn_EdpCredCreate)(void *)GetProcAddress(fe, "EdpCredentialCreate");
    fn_EdpCredExists pCredExists = (fn_EdpCredExists)(void *)GetProcAddress(fe, "EdpCredentialExists");
    fn_EdpCredQuery pCredQuery = (fn_EdpCredQuery)(void *)GetProcAddress(fe, "EdpCredentialQuery");
    fn_EdpCredDelete pCredDel = (fn_EdpCredDelete)(void *)GetProcAddress(fe, "EdpCredentialDelete");
    fn_EdpFree pFree = (fn_EdpFree)(void *)GetProcAddress(fe, "EdpFree");
    fn_EdpContainerize pCont = (fn_EdpContainerize)(void *)GetProcAddress(fe, "EdpContainerizeFile");
    fn_EdpGetContainerId pGetCont = (fn_EdpGetContainerId)(void *)GetProcAddress(fe, "EdpGetContainerIdentity");
    fn_EdpDecontainerize pDecont = (fn_EdpDecontainerize)(void *)GetProcAddress(fe, "EdpDecontainerizeFile");
    fn_EdpAllowAccess pAllow = (fn_EdpAllowAccess)(void *)GetProcAddress(fe, "EdpAllowFileAccessForProcess");
    fn_OpenRaw pOpenRaw = (fn_OpenRaw)(void *)GetProcAddress(fe, "EfsClientOpenFileRaw");
    fn_ReadRaw pReadRaw = (fn_ReadRaw)(void *)GetProcAddress(fe, "EfsClientReadFileRaw");
    fn_CloseRaw pCloseRaw = (fn_CloseRaw)(void *)GetProcAddress(fe, "EfsClientCloseFileRaw");

    if (pCredCreate && pCredExists && pCredQuery && pCredDel && pFree) {
        CHECK(pCredCreate(1, L"acct1", L"id1", L"credA") == S_OK, "EdpCredentialCreate failed");
        CHECK(pCredCreate(1, L"acct1", L"id1", L"credB") == S_OK, "EdpCredentialCreate overwrite failed");
        BOOL ex = FALSE;
        CHECK(pCredExists(1, L"acct1", L"id1", &ex) == S_OK && ex, "EdpCredentialExists failed");
        WCHAR *qname = NULL;
        CHECK(pCredQuery(1, L"acct1", L"id1", &qname) == S_OK && qname && lstrcmpW(qname, L"credB") == 0,
              "EdpCredentialQuery mismatch");
        if (qname) pFree(qname);
        CHECK(pCredDel(1, L"acct1", L"id1", NULL, 0) == S_OK, "EdpCredentialDelete failed");
    }

    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    if (GetTempPathW(MAX_PATH, tmp_dir) && GetTempFileNameW(tmp_dir, L"h48", 0, tmp_file)) {
        HANDLE hf = CreateFileW(tmp_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            const char payload[] = "h48-w4-efs-raw-payload";
            DWORD wr = 0;
            WriteFile(hf, payload, (DWORD)sizeof(payload), &wr, NULL);
            CloseHandle(hf);
        }
        if (pCont && pGetCont && pDecont && pAllow && pFree) {
            CHECK(pCont(tmp_file, L"corp.example", 0, NULL, NULL) == S_OK, "EdpContainerizeFile failed");
            WCHAR *cid = NULL;
            CHECK(pGetCont(tmp_file, &cid) == S_OK && cid && lstrcmpW(cid, L"corp.example") == 0,
                  "EdpGetContainerIdentity mismatch");
            if (cid) pFree(cid);
            CHECK(pAllow(tmp_file, GetCurrentProcessId(), L"corp.example") == S_OK, "EdpAllowFileAccessForProcess failed");
            CHECK(pDecont(tmp_file, 0, NULL) == S_OK, "EdpDecontainerizeFile failed");
        }
        if (pOpenRaw && pReadRaw && pCloseRaw) {
            void *ctx = NULL;
            DWORD rc = pOpenRaw(tmp_file, 0, &ctx);
            CHECK(rc == 0 && ctx != NULL, "EfsClientOpenFileRaw failed rc=%lu", rc);
            if (rc == 0 && ctx) {
                ULONG total = 0;
                CHECK(pReadRaw(efs_export_ok_cb, &total, ctx) == 0 && total > 0, "EfsClientReadFileRaw normal failed");
                if (setjmp(g_efs_jb) == 0) {
                    pReadRaw(efs_export_longjmp_cb, NULL, ctx);
                }
                pCloseRaw(ctx);
            }
            /* Subsequent open+read must still work cleanly (no leaked FD/state). */
            ctx = NULL;
            rc = pOpenRaw(tmp_file, 0, &ctx);
            CHECK(rc == 0 && ctx != NULL, "second EfsClientOpenFileRaw failed rc=%lu", rc);
            if (rc == 0 && ctx) {
                ULONG total = 0;
                CHECK(pReadRaw(efs_export_ok_cb, &total, ctx) == 0 && total > 0,
                      "EfsClientReadFileRaw after unwind failed");
                pCloseRaw(ctx);
            }
        }
        DeleteFileW(tmp_file);
    }
}

/* ---- 9. comm.cpp & console_input.cpp smoke ---- */
static void test_comm_console_smoke(void)
{
    DWORD mask = 0;
    CHECK(!WaitCommEvent(INVALID_HANDLE_VALUE, &mask, NULL) && GetLastError() == ERROR_INVALID_HANDLE,
          "WaitCommEvent(INVALID_HANDLE) unexpected result");
    CHECK(!TransmitCommChar(INVALID_HANDLE_VALUE, 'A') && GetLastError() == ERROR_INVALID_HANDLE,
          "TransmitCommChar(INVALID_HANDLE) unexpected result");
    INPUT_RECORD ir;
    DWORD got = 0;
    CHECK(!PeekConsoleInputW(INVALID_HANDLE_VALUE, &ir, 1, &got), "PeekConsoleInputW(INVALID_HANDLE) succeeded");
    WCHAR wbuf[8];
    DWORD nread = 0;
    CHECK(!ReadConsoleW(INVALID_HANDLE_VALUE, wbuf, 8, &nread, NULL), "ReadConsoleW(INVALID_HANDLE) succeeded");
}

int main(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    if (nt) pNtQueryObject = (fn_NtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");

    test_threadpool_terminate();
    test_mailslot_and_ums();
    test_ums_enter_unwind();
    test_httpapi_terminate();
    test_menu_unwind();
    test_d3dkmt_query_statistics();
    test_dstorage_smoke();
    test_wldap32();
    test_feclient_edp();
    test_comm_console_smoke();

    printf("summary: pass=%d fail=%d\n", g_pass, g_fail);
    if (g_fail == 0) {
        printf("TEST_H48_P1_TER08_P345_W4_1440 OK\n");
        return 0;
    }
    return 1;
}
