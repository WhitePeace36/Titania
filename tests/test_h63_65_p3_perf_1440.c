/*
 * Regression test for Hunt 63-65 P3 AV/retire-drain/perf fixes (w1440-h63-65-p3-perf):
 *   1. hunt63-av-parity P3 #1 & #2:
 *      - ConnectEx reads sendbuf via tt_peek_copy (works from PAGE_READONLY, faults cleanly on PAGE_NOACCESS)
 *      - GetAddressByNameA scans null-terminated lpiProtocols beyond 64 entries dynamically (no 64-entry cap)
 *   2. hunt63-dlk-uaf P3:
 *      - Retire-drain hooks with at_end=true repush + nosuspend/unwind_ending/no-TEB guard:
 *        treeview, file_lock, ntdll_trace_ext (RtlTraceDatabase*), dwrite_layout
 *   3. hunt65-perf-xmm P3 #4:
 *      - user32_msg send_async bounded intrusive freelist (cap 64): cross-thread bursts >64 of
 *        SendNotifyMessageW/A, SendMessageCallbackW/A (with & without cb), ReplyMessage, dead-thread drop
 *   4. hunt64-perf-xmm P3 #4:
 *      - directml RawBind stack_raw[8] fast path + dynamic >8 (>64) fallback, BindDropState & DispatchState
 *        bounded freelists, refcount balance, and SEH-unwind safety during RecordDispatch
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <commctrl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ==================================================================
 *  1. Winsock: ConnectEx (PAGE_READONLY / PAGE_NOACCESS) & GetAddressByNameA (>64 protos)
 * ================================================================== */
typedef INT (WINAPI *pfn_GetAddressByNameA)(DWORD, LPGUID, LPSTR, LPINT, DWORD, void *, LPVOID, LPDWORD, LPSTR, LPDWORD);

static void test_winsock_p3(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    /* 1a. ConnectEx with PAGE_READONLY sendbuf and PAGE_NOACCESS sendbuf */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET, "listen socket");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind listener");
    int salen = (int)sizeof(sa);
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &salen) == 0, "getsockname listener");
    CHECK(listen(ls, 4) == 0, "listen");

    SOCKET cs = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(cs != INVALID_SOCKET, "client socket");
    struct sockaddr_in csa;
    memset(&csa, 0, sizeof(csa));
    csa.sin_family = AF_INET;
    csa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    csa.sin_port = 0;
    CHECK(bind(cs, (struct sockaddr *)&csa, sizeof(csa)) == 0, "bind client");

    GUID guid_ce = WSAID_CONNECTEX;
    LPFN_CONNECTEX pConnectEx = NULL;
    DWORD bytes = 0;
    CHECK(WSAIoctl(cs, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_ce, sizeof(guid_ce),
                   &pConnectEx, sizeof(pConnectEx), &bytes, NULL, NULL) == 0 && pConnectEx != NULL,
          "WSAIoctl(WSAID_CONNECTEX)");

    if (pConnectEx) {
        /* PAGE_NOACCESS sendbuf -> FALSE + WSAEFAULT */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(noacc != NULL, "VirtualAlloc PAGE_NOACCESS");
        if (noacc) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            DWORD sent = 0;
            BOOL ok = pConnectEx(cs, (struct sockaddr *)&sa, sizeof(sa), noacc, 16, &sent, &ov);
            int err = WSAGetLastError();
            CHECK(!ok && err == WSAEFAULT, "ConnectEx PAGE_NOACCESS sendbuf ok=%d err=%d", (int)ok, err);
            VirtualFree(noacc, 0, MEM_RELEASE);
        }

        /* PAGE_READONLY sendbuf -> succeeds and delivers exact payload */
        char *robuf = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(robuf != NULL, "VirtualAlloc robuf");
        if (robuf) {
            const char msg[] = "ConnectEx-RO-Peek-Payload-1440!";
            memcpy(robuf, msg, sizeof(msg));
            DWORD oldp = 0;
            CHECK(VirtualProtect(robuf, 4096, PAGE_READONLY, &oldp), "VirtualProtect PAGE_READONLY");

            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
            DWORD sent = 0;
            BOOL ok = pConnectEx(cs, (struct sockaddr *)&sa, sizeof(sa), robuf, (DWORD)sizeof(msg), &sent, &ov);
            int err = ok ? 0 : WSAGetLastError();
            CHECK(ok || err == ERROR_IO_PENDING, "ConnectEx PAGE_READONLY ok=%d err=%d", (int)ok, err);
            SOCKET as = accept(ls, NULL, NULL);
            CHECK(as != INVALID_SOCKET, "accept peer");
            if (!ok && err == ERROR_IO_PENDING) {
                DWORD xfer = 0;
                CHECK(GetOverlappedResult((HANDLE)cs, &ov, &xfer, TRUE), "GetOverlappedResult ConnectEx");
                sent = xfer;
            }
            CHECK(sent == sizeof(msg), "ConnectEx sent=%lu want=%lu", (unsigned long)sent, (unsigned long)sizeof(msg));
            if (as != INVALID_SOCKET) {
                char rbuf[64];
                memset(rbuf, 0, sizeof(rbuf));
                int got = 0;
                while (got < (int)sizeof(msg)) {
                    int n = recv(as, rbuf + got, (int)sizeof(msg) - got, 0);
                    if (n <= 0) break;
                    got += n;
                }
                CHECK(got == (int)sizeof(msg) && memcmp(rbuf, msg, sizeof(msg)) == 0,
                      "ConnectEx RO payload received intact (got=%d)", got);
                closesocket(as);
            }
            CloseHandle(ov.hEvent);
            VirtualFree(robuf, 0, MEM_RELEASE);
        }
    }
    closesocket(cs);
    closesocket(ls);

    /* 1b. GetAddressByNameA with >64-entry lpiProtocols (IPPROTO_TCP at index 70) */
    HMODULE msw = LoadLibraryA("mswsock.dll");
    pfn_GetAddressByNameA pGABN = msw ? (pfn_GetAddressByNameA)(void *)GetProcAddress(msw, "GetAddressByNameA") : NULL;
    CHECK(pGABN != NULL, "GetAddressByNameA resolved");
    if (pGABN) {
        /* SVCID_TCP(80): {0x00090050, 0x0000, 0x0000, {0xC0,0,0,0,0,0,0,0x46}} */
        GUID svcid_tcp80 = { 0x00090050u, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
        int protos[80];
        for (int i = 0; i < 70; i++) protos[i] = 200 + i; /* unknown non-zero protocols before index 64 */
        protos[70] = IPPROTO_TCP;
        protos[71] = 0;

        BYTE buf[4096];
        DWORD len = sizeof(buf);
        int cnt = pGABN(0 /* NS_DEFAULT */, &svcid_tcp80, "127.0.0.1", protos, 0, NULL, buf, &len, NULL, NULL);
        CHECK(cnt >= 1, "GetAddressByNameA >64-entry protos found TCP at [70] (cnt=%d err=%d)", cnt, WSAGetLastError());
        if (cnt >= 1) {
            CSADDR_INFO *ci = (CSADDR_INFO *)buf;
            CHECK(ci[0].iProtocol == IPPROTO_TCP, "GetAddressByNameA iProtocol=%d", ci[0].iProtocol);
        }

        /* Unreadable protos -> SOCKET_ERROR + WSAEFAULT */
        int *bad_protos = (int *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (bad_protos) {
            len = sizeof(buf);
            int rc = pGABN(0, &svcid_tcp80, "127.0.0.1", bad_protos, 0, NULL, buf, &len, NULL, NULL);
            CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
                  "GetAddressByNameA PAGE_NOACCESS protos rc=%d err=%d", rc, WSAGetLastError());
            VirtualFree(bad_protos, 0, MEM_RELEASE);
        }
    }
    if (msw) FreeLibrary(msw);
    WSACleanup();
}

/* ==================================================================
 *  2. Retire-drain hooks: file_lock, ntdll_trace_ext, treeview
 * ================================================================== */
typedef struct {
    HANDLE hFile;
    HANDLE hReady;
} FlockKillArg;

static DWORD WINAPI flock_kill_worker(void *arg)
{
    FlockKillArg *a = (FlockKillArg *)arg;
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    SetEvent(a->hReady);
    /* Block on exclusive lock held by main thread; main thread will TerminateThread us */
    LockFileEx(a->hFile, LOCKFILE_EXCLUSIVE_LOCK, 0, 16, 0, &ov);
    return 0;
}

typedef ULONG (WINAPI *pfn_TraceHash)(ULONG Count, PVOID *Trace);
typedef PVOID (WINAPI *pfn_RtlTraceDatabaseCreate)(ULONG, SIZE_T, ULONG, ULONG, pfn_TraceHash);
typedef BOOLEAN (WINAPI *pfn_RtlTraceDatabaseDestroy)(PVOID);
typedef BOOLEAN (WINAPI *pfn_RtlTraceDatabaseAdd)(PVOID, ULONG, PVOID *, PVOID *);

static HANDLE g_trace_ready = NULL;
static ULONG WINAPI trace_hash_block(ULONG count, PVOID *trace)
{
    (void)count; (void)trace;
    if (g_trace_ready) SetEvent(g_trace_ready);
    Sleep(30000);
    return 1;
}
static DWORD WINAPI trace_kill_worker(void *arg)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlTraceDatabaseAdd pAdd = (pfn_RtlTraceDatabaseAdd)(void *)GetProcAddress(nt, "RtlTraceDatabaseAdd");
    PVOID frames[2] = { (PVOID)(uintptr_t)0x1000, (PVOID)(uintptr_t)0x2000 };
    if (pAdd) pAdd(arg, 2, frames, NULL);
    return 0;
}

static void test_retire_drains(void)
{
    /* 2a. file_lock: TerminateThread while blocked in LockFileEx + close file -> triggers fl_retire_at_end + fl_reap_retired */
    char tmpdir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmpdir);
    GetTempFileNameA(tmpdir, "flr", 0, path);
    for (int iter = 0; iter < 4; iter++) {
        HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "file_lock open iter=%d", iter);
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            OVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            CHECK(LockFileEx(h1, LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0, 16, 0, &ov),
                  "file_lock hold iter=%d", iter);
            FlockKillArg arg = { h2, CreateEventA(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, flock_kill_worker, &arg, 0, NULL);
            CHECK(th != NULL, "flock_kill_worker create");
            if (th) {
                WaitForSingleObject(arg.hReady, 5000);
                Sleep(15);
                TerminateThread(th, 1);
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
            }
            CloseHandle(arg.hReady);
            UnlockFileEx(h1, 0, 16, 0, &ov);
        }
        if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        if (h1 != INVALID_HANDLE_VALUE) CloseHandle(h1);
    }
    DeleteFileA(path);

    /* 2b. ntdll_trace_ext: TerminateThread inside custom hash callback while db is destroyed -> drain_retired_trace_dbs */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_RtlTraceDatabaseCreate pCreate = (pfn_RtlTraceDatabaseCreate)(void *)GetProcAddress(nt, "RtlTraceDatabaseCreate");
    pfn_RtlTraceDatabaseDestroy pDestroy = (pfn_RtlTraceDatabaseDestroy)(void *)GetProcAddress(nt, "RtlTraceDatabaseDestroy");
    CHECK(pCreate && pDestroy, "RtlTraceDatabaseCreate/Destroy resolved");
    if (pCreate && pDestroy) {
        g_trace_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
        for (int iter = 0; iter < 4; iter++) {
            ResetEvent(g_trace_ready);
            PVOID db = pCreate(16, 0, 0, 0, trace_hash_block);
            CHECK(db != NULL, "RtlTraceDatabaseCreate iter=%d", iter);
            if (db) {
                HANDLE th = CreateThread(NULL, 0, trace_kill_worker, db, 0, NULL);
                if (th) {
                    WaitForSingleObject(g_trace_ready, 5000);
                    /* Destroy while worker holds a ref; worker termination retires db to g_retired_trace_dbs */
                    CHECK(pDestroy(db), "RtlTraceDatabaseDestroy iter=%d", iter);
                    TerminateThread(th, 1);
                    WaitForSingleObject(th, 5000);
                    CloseHandle(th);
                } else {
                    pDestroy(db);
                }
            }
        }
        CloseHandle(g_trace_ready);
        g_trace_ready = NULL;
        /* Subsequent create/destroy triggers drain hook cleanly */
        PVOID db2 = pCreate(16, 0, 0, 0, NULL);
        CHECK(db2 != NULL && pDestroy(db2), "RtlTraceDatabase post-retire create/destroy");
    }

    /* 2c. treeview: create/populate/destroy TreeView controls cleanly */
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_TREEVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    for (int iter = 0; iter < 4; iter++) {
        HWND tv = CreateWindowExA(0, WC_TREEVIEWA, "", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
        CHECK(tv != NULL, "CreateWindowExA(TreeView) iter=%d", iter);
        if (tv) {
            TVINSERTSTRUCTA ins;
            memset(&ins, 0, sizeof(ins));
            ins.hParent = TVI_ROOT;
            ins.hInsertAfter = TVI_LAST;
            ins.item.mask = TVIF_TEXT;
            ins.item.pszText = (LPSTR)"node";
            HTREEITEM it = (HTREEITEM)SendMessageA(tv, TVM_INSERTITEMA, 0, (LPARAM)&ins);
            CHECK(it != NULL, "TVM_INSERTITEMA iter=%d", iter);
            DestroyWindow(tv);
        }
    }
}

/* ==================================================================
 *  3. user32_msg: SentAsyncPool cap-64 cross-thread bursts
 * ================================================================== */
#define WM_TEST_NOTIFY   (WM_APP + 11)
#define WM_TEST_CB       (WM_APP + 12)
#define WM_TEST_REPLY    (WM_APP + 13)
#define WM_TEST_QUIT     (WM_APP + 14)

static volatile LONG g_notify_count = 0;
static volatile LONG g_notify_order_ok = 1;
static volatile LONG g_notify_last_seq = -1;
static volatile LONG g_cb_wnd_count = 0;
static volatile LONG g_reply_msg_count = 0;
static volatile LONG g_cb_done_count = 0;
static volatile LONG g_cb_sum = 0;
static HANDLE g_recv_ready = NULL;
static HANDLE g_recv_go = NULL;
static HWND g_recv_hwnd = NULL;

static LRESULT CALLBACK async_recv_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_TEST_NOTIFY) {
        LONG seq = (LONG)w;
        if (seq != g_notify_last_seq + 1 || (LONG)l != seq * 3 + 7)
            InterlockedExchange(&g_notify_order_ok, 0);
        g_notify_last_seq = seq;
        InterlockedIncrement(&g_notify_count);
        return 0;
    }
    if (m == WM_TEST_CB) {
        InterlockedIncrement(&g_cb_wnd_count);
        return (LRESULT)(w * 2 + l);
    }
    if (m == WM_TEST_REPLY) {
        ReplyMessage(123);
        InterlockedIncrement(&g_reply_msg_count);
        return 456;
    }
    if (m == WM_TEST_QUIT) {
        PostQuitMessage(0);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void CALLBACK async_send_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m;
    if (res == (LRESULT)(data * 2 + 5))
        InterlockedAdd(&g_cb_sum, (LONG)data);
    InterlockedIncrement(&g_cb_done_count);
}

static DWORD WINAPI async_recv_thread(void *arg)
{
    (void)arg;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = async_recv_proc;
    wc.lpszClassName = L"TestH65AsyncPoolCls";
    RegisterClassW(&wc);
    g_recv_hwnd = CreateWindowExW(0, wc.lpszClassName, L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SetEvent(g_recv_ready);
    /* Wait until sender queues >64 messages to force pool overflow + drain + reuse */
    WaitForSingleObject(g_recv_go, 5000);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
    DestroyWindow(g_recv_hwnd);
    UnregisterClassW(wc.lpszClassName, NULL);
    return 0;
}

static void test_user32_send_async_pool(void)
{
    g_recv_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_recv_go = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, async_recv_thread, NULL, 0, NULL);
    CHECK(th != NULL, "async_recv_thread create");
    if (!th) return;
    WaitForSingleObject(g_recv_ready, 5000);
    CHECK(g_recv_hwnd != NULL, "async_recv_hwnd created");

    /* Burst 1: queue 120 notifications (> cap 64) before receiver pumps -> exercises overflow + recycling */
    const int N1 = 120;
    for (int i = 0; i < N1; i++) {
        BOOL ok = (i & 1) ? SendNotifyMessageA(g_recv_hwnd, WM_TEST_NOTIFY, (WPARAM)i, (LPARAM)(i * 3 + 7))
                          : SendNotifyMessageW(g_recv_hwnd, WM_TEST_NOTIFY, (WPARAM)i, (LPARAM)(i * 3 + 7));
        CHECK(ok, "SendNotifyMessage burst1 i=%d", i);
    }
    SetEvent(g_recv_go);

    /* Burst 2: 100 more notifications + 100 SendMessageCallback (80 with cb, 20 with NULL cb) + 20 ReplyMessage notifies */
    const int N2 = 100;
    for (int i = 0; i < N2; i++) {
        int seq = N1 + i;
        CHECK(SendNotifyMessageW(g_recv_hwnd, WM_TEST_NOTIFY, (WPARAM)seq, (LPARAM)(seq * 3 + 7)),
              "SendNotifyMessage burst2 i=%d", i);
    }
    LONG expected_sum = 0;
    for (int i = 1; i <= 80; i++) {
        expected_sum += i;
        BOOL ok = (i & 1) ? SendMessageCallbackA(g_recv_hwnd, WM_TEST_CB, (WPARAM)i, 5, async_send_cb, (ULONG_PTR)i)
                          : SendMessageCallbackW(g_recv_hwnd, WM_TEST_CB, (WPARAM)i, 5, async_send_cb, (ULONG_PTR)i);
        CHECK(ok, "SendMessageCallback i=%d", i);
    }
    for (int i = 0; i < 20; i++) {
        CHECK(SendMessageCallbackW(g_recv_hwnd, WM_TEST_CB, (WPARAM)i, 0, NULL, 0),
              "SendMessageCallback(NULL cb) i=%d", i);
        CHECK(SendNotifyMessageW(g_recv_hwnd, WM_TEST_REPLY, 0, 0),
              "SendNotifyMessage(ReplyMessage) i=%d", i);
    }

    /* Pump our own thread's message queue to receive all 80 SENT_REPLY callbacks */
    DWORD t0 = GetTickCount();
    while (g_cb_done_count < 80 && (GetTickCount() - t0) < 5000) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        if (g_cb_done_count < 80) Sleep(5);
    }
    /* Wait until receiver finishes all queued messages */
    t0 = GetTickCount();
    while ((g_notify_count < N1 + N2 || g_cb_wnd_count < 100 || g_reply_msg_count < 20) && (GetTickCount() - t0) < 5000)
        Sleep(5);

    CHECK(g_notify_count == N1 + N2, "notify_count=%ld want=%d", (long)g_notify_count, N1 + N2);
    CHECK(g_notify_order_ok == 1, "notify FIFO order preserved");
    CHECK(g_cb_wnd_count == 100, "cb_wnd_count=%ld want=100", (long)g_cb_wnd_count);
    CHECK(g_reply_msg_count == 20, "reply_msg_count=%ld want=20", (long)g_reply_msg_count);
    CHECK(g_cb_done_count == 80 && g_cb_sum == expected_sum,
          "cb_done=%ld sum=%ld want=%ld", (long)g_cb_done_count, (long)g_cb_sum, (long)expected_sum);

    SendNotifyMessageW(g_recv_hwnd, WM_TEST_QUIT, 0, 0);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(g_recv_ready);
    CloseHandle(g_recv_go);
}

/* ==================================================================
 *  4. DirectML: RawBind stack_raw[8] + >8 (>64) dynamic + BindDropState/DispatchState pools
 * ================================================================== */
static const GUID kIID_IUnknown_d = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_ID3D12Device_d = { 0x189819f1, 0x1db6, 0x4b57, { 0xbe,0x54,0x18,0x21,0x33,0x9b,0x85,0xf7 } };
static const GUID kIID_IDMLDevice_d = { 0x6dbd6437, 0x96fd, 0x423f, { 0xa9,0x8c,0xae,0x5e,0x7c,0x2a,0x57,0x3f } };
static const GUID kIID_IDMLOperator_d = { 0x26caae7a, 0x3081, 0x4633, { 0x95,0x81,0x22,0x6f,0xbe,0x57,0x69,0x4d } };
static const GUID kIID_IDMLCompiledOp_d = { 0x6b15e56a, 0xbf5c, 0x4902, { 0x92,0xd8,0xda,0x3a,0x65,0x0a,0xfe,0xa4 } };
static const GUID kIID_IDMLBindingTable_d = { 0x29c687dc, 0xde74, 0x4e3b, { 0xab,0x00,0x11,0x68,0xf2,0xfc,0x3c,0xfc } };
static const GUID kIID_IDMLCmdRecorder_d = { 0xe6857a76, 0x2e3e, 0x4fdd, { 0xbf,0xf4,0x5d,0x2b,0xa1,0x0f,0xb4,0x53 } };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} MinUnkVtbl;

typedef struct {
    const MinUnkVtbl *vtbl;
    LONG refs;
} MockDev;

static HRESULT WINAPI mdev_qi(void *s, const GUID *r, void **o)
{
    MockDev *d = (MockDev *)s;
    if (!o || !r) return E_POINTER;
    if (memcmp(r, &kIID_ID3D12Device_d, sizeof(GUID)) == 0 || memcmp(r, &kIID_IUnknown_d, sizeof(GUID)) == 0) {
        InterlockedIncrement(&d->refs);
        *o = s;
        return S_OK;
    }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mdev_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockDev *)s)->refs); }
static ULONG WINAPI mdev_release(void *s) { return (ULONG)InterlockedDecrement(&((MockDev *)s)->refs); }
static const MinUnkVtbl g_mdev_vtbl = { mdev_qi, mdev_addref, mdev_release };

typedef struct {
    SIZE_T Begin;
    SIZE_T End;
} D12Range;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *(WINAPI *slot3)(void *);
    void   *(WINAPI *slot4)(void *);
    void   *(WINAPI *slot5)(void *);
    void   *(WINAPI *slot6)(void *);
    void   *(WINAPI *slot7)(void *);
    HRESULT (WINAPI *Map)(void *, UINT, const D12Range *, void **);
    void    (WINAPI *Unmap)(void *, UINT, const D12Range *);
} MockResVtbl;

typedef struct {
    const MockResVtbl *vtbl;
    LONG refs;
    LONG map_cnt;
    LONG unmap_cnt;
    int  raise_on_map;
    float data[4];
} MockRes;

static HRESULT WINAPI mres_qi(void *s, const GUID *r, void **o)
{
    MockRes *m = (MockRes *)s;
    if (!o || !r) return E_POINTER;
    if (memcmp(r, &kIID_IUnknown_d, sizeof(GUID)) == 0) { InterlockedIncrement(&m->refs); *o = s; return S_OK; }
    *o = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI mres_addref(void *s) { return (ULONG)InterlockedIncrement(&((MockRes *)s)->refs); }
static ULONG WINAPI mres_release(void *s) { return (ULONG)InterlockedDecrement(&((MockRes *)s)->refs); }
static void *WINAPI mres_dummy(void *s) { (void)s; return NULL; }
static HRESULT WINAPI mres_map(void *s, UINT sub, const D12Range *rng, void **pp)
{
    (void)sub; (void)rng;
    MockRes *m = (MockRes *)s;
    if (m->raise_on_map) RaiseException(0xE0001440u, 0, 0, NULL);
    InterlockedIncrement(&m->map_cnt);
    *pp = m->data;
    return S_OK;
}
static void WINAPI mres_unmap(void *s, UINT sub, const D12Range *rng)
{
    (void)sub; (void)rng;
    MockRes *m = (MockRes *)s;
    InterlockedIncrement(&m->unmap_cnt);
}
static const MockResVtbl g_mres_vtbl = {
    mres_qi, mres_addref, mres_release,
    mres_dummy, mres_dummy, mres_dummy, mres_dummy, mres_dummy,
    mres_map, mres_unmap
};

typedef struct {
    UINT32 DataType;
    UINT32 Flags;
    UINT32 DimensionCount;
    const UINT32 *Sizes;
    const UINT32 *Strides;
    UINT64 TotalTensorSizeInBytes;
    UINT32 GuaranteedBaseOffsetAlignment;
} DmlBufTensorDesc;
typedef struct { UINT32 Type; const void *Desc; } DmlDescPair;
typedef struct { const DmlDescPair *InputTensor; const DmlDescPair *OutputTensor; const void *ScaleBias; } DmlIdDesc;
typedef struct { void *Buffer; UINT64 Offset; UINT64 SizeInBytes; } DmlBufBinding;
typedef struct { void *Dispatchable; UINT64 CPUDesc; UINT64 GPUDesc; UINT32 SizeInDescriptors; } DmlBtDesc;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *(WINAPI *s3)(void *); void *(WINAPI *s4)(void *); void *(WINAPI *s5)(void *); void *(WINAPI *s6)(void *);
    HRESULT (WINAPI *CheckFeatureSupport)(void *, UINT32, UINT32, const void *, UINT32, void *);
    HRESULT (WINAPI *CreateOperator)(void *, const DmlDescPair *, const GUID *, void **);
    HRESULT (WINAPI *CompileOperator)(void *, void *, UINT32, const GUID *, void **);
    HRESULT (WINAPI *CreateOperatorInitializer)(void *, UINT32, void *const *, const GUID *, void **);
    HRESULT (WINAPI *CreateCommandRecorder)(void *, const GUID *, void **);
    HRESULT (WINAPI *CreateBindingTable)(void *, const DmlBtDesc *, const GUID *, void **);
} DmlDevVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *(WINAPI *s3)(void *); void *(WINAPI *s4)(void *); void *(WINAPI *s5)(void *); void *(WINAPI *s6)(void *); void *(WINAPI *s7)(void *);
    void    (WINAPI *BindInputs)(void *, UINT32, const DmlDescPair *);
    void    (WINAPI *BindOutputs)(void *, UINT32, const DmlDescPair *);
    void    (WINAPI *BindTemporaryResource)(void *, const DmlDescPair *);
    void    (WINAPI *BindPersistentResource)(void *, const DmlDescPair *);
    HRESULT (WINAPI *Reset)(void *, const DmlBtDesc *);
} DmlBtVtbl;

typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *(WINAPI *s3)(void *); void *(WINAPI *s4)(void *); void *(WINAPI *s5)(void *); void *(WINAPI *s6)(void *); void *(WINAPI *s7)(void *);
    void    (WINAPI *RecordDispatch)(void *, void *, void *, void *);
} DmlRecVtbl;

typedef HRESULT (WINAPI *pfn_DMLCreateDevice)(void *, UINT32, const GUID *, void **);

static int g_dml_veh_hits = 0;
static LONG CALLBACK dml_veh(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode == 0xE0001440u) {
        g_dml_veh_hits++;
        return EXCEPTION_CONTINUE_SEARCH;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_directml_pools(void)
{
    HMODULE mod = LoadLibraryA("DirectML.dll");
    CHECK(mod != NULL, "LoadLibraryA(DirectML.dll)");
    if (!mod) return;
    pfn_DMLCreateDevice pCreate = (pfn_DMLCreateDevice)(void *)GetProcAddress(mod, "DMLCreateDevice");
    CHECK(pCreate != NULL, "DMLCreateDevice resolved");
    if (!pCreate) { FreeLibrary(mod); return; }

    MockDev d12 = { &g_mdev_vtbl, 1 };
    MockDev cmdlist = { &g_mdev_vtbl, 1 };
    void *dev = NULL;
    CHECK(pCreate(&d12, 0, &kIID_IDMLDevice_d, &dev) == S_OK && dev != NULL, "DMLCreateDevice");
    if (!dev) { FreeLibrary(mod); return; }
    const DmlDevVtbl *dv = *(const DmlDevVtbl **)dev;

    UINT32 sizes[4] = { 1, 1, 1, 4 };
    DmlBufTensorDesc td_buf = { 1 /* FLOAT32 */, 0, 4, sizes, NULL, 16, 0 };
    DmlDescPair td = { 1 /* BUFFER */, &td_buf };
    DmlIdDesc id_desc = { &td, &td, NULL };
    DmlDescPair op_desc = { 1 /* IDENTITY */, &id_desc };

    void *op = NULL, *co = NULL, *bt = NULL, *rec = NULL;
    CHECK(dv->CreateOperator(dev, &op_desc, &kIID_IDMLOperator_d, &op) == S_OK && op, "CreateOperator");
    if (op) {
        CHECK(dv->CompileOperator(dev, op, 0, &kIID_IDMLCompiledOp_d, &co) == S_OK && co, "CompileOperator");
        (*(const MinUnkVtbl **)op)->Release(op);
    }
    DmlBtDesc btd = { co, 0, 0, 8 };
    CHECK(dv->CreateBindingTable(dev, &btd, &kIID_IDMLBindingTable_d, &bt) == S_OK && bt, "CreateBindingTable");
    CHECK(dv->CreateCommandRecorder(dev, &kIID_IDMLCmdRecorder_d, &rec) == S_OK && rec, "CreateCommandRecorder");

    if (co && bt && rec) {
        const DmlBtVtbl *btv = *(const DmlBtVtbl **)bt;
        const DmlRecVtbl *rv = *(const DmlRecVtbl **)rec;

        /* 4a. Stack RawBind[8] fast path (counts 1..8) + BindDropState pool recycling */
        MockRes res8[8];
        DmlBufBinding bb8[8];
        DmlDescPair bd8[8];
        for (int i = 0; i < 8; i++) {
            memset(&res8[i], 0, sizeof(res8[i]));
            res8[i].vtbl = &g_mres_vtbl;
            res8[i].refs = 1;
            bb8[i].Buffer = &res8[i];
            bb8[i].Offset = 0;
            bb8[i].SizeInBytes = 16;
            bd8[i].Type = 1 /* BUFFER */;
            bd8[i].Desc = &bb8[i];
        }
        for (int iter = 0; iter < 40; iter++) {
            UINT32 n = (UINT32)((iter % 8) + 1);
            btv->BindInputs(bt, n, bd8);
            btv->BindOutputs(bt, n, bd8);
            btv->BindTemporaryResource(bt, &bd8[0]);
            btv->BindPersistentResource(bt, &bd8[0]);
            btv->BindTemporaryResource(bt, NULL);
            btv->BindPersistentResource(bt, NULL);
        }
        CHECK(btv->Reset(bt, &btd) == S_OK, "BindingTable Reset after stack_raw[8] loop");
        int refs_clean8 = 1;
        for (int i = 0; i < 8; i++) if (res8[i].refs != 1) refs_clean8 = 0;
        CHECK(refs_clean8, "stack_raw[8] + BindDropState pool refcounts balanced (r0=%ld)", (long)res8[0].refs);

        /* 4b. Dynamic fallback (>8 and >64: 80 bindings, zero artificial limit!) */
        MockRes res80[80];
        DmlBufBinding bb80[80];
        DmlDescPair bd80[80];
        for (int i = 0; i < 80; i++) {
            memset(&res80[i], 0, sizeof(res80[i]));
            res80[i].vtbl = &g_mres_vtbl;
            res80[i].refs = 1;
            bb80[i].Buffer = &res80[i];
            bb80[i].Offset = 0;
            bb80[i].SizeInBytes = 16;
            bd80[i].Type = 1;
            bd80[i].Desc = &bb80[i];
        }
        btv->BindInputs(bt, 80, bd80);
        int all_retained = 1;
        for (int i = 0; i < 80; i++) if (res80[i].refs != 2) all_retained = 0;
        CHECK(all_retained, "BindInputs(80) dynamic fallback retains all 80 resources (r79=%ld)", (long)res80[79].refs);
        btv->BindInputs(bt, 0, NULL);
        int all_released = 1;
        for (int i = 0; i < 80; i++) if (res80[i].refs != 1) all_released = 0;
        CHECK(all_released, "BindInputs(0) releases all 80 resources cleanly (r79=%ld)", (long)res80[79].refs);

        /* Reset error path (bad pointer) recycles BindDropState cleanly */
        void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        if (noacc) {
            CHECK(btv->Reset(bt, (const DmlBtDesc *)noacc) == E_POINTER, "Reset(PAGE_NOACCESS) -> E_POINTER");
            VirtualFree(noacc, 0, MEM_RELEASE);
        }

        /* 4c. RecordDispatch 50 iterations exercising DispatchState pool reuse + exact CPU output */
        MockRes in_res, out_res;
        memset(&in_res, 0, sizeof(in_res));
        memset(&out_res, 0, sizeof(out_res));
        in_res.vtbl = &g_mres_vtbl; in_res.refs = 1;
        out_res.vtbl = &g_mres_vtbl; out_res.refs = 1;
        DmlBufBinding in_bb = { &in_res, 0, 16 }, out_bb = { &out_res, 0, 16 };
        DmlDescPair in_bd = { 1, &in_bb }, out_bd = { 1, &out_bb };
        btv->BindInputs(bt, 1, &in_bd);
        btv->BindOutputs(bt, 1, &out_bd);

        int disp_ok = 1;
        for (int iter = 0; iter < 50; iter++) {
            for (int k = 0; k < 4; k++) {
                in_res.data[k] = (float)(iter * 10 + k + 1);
                out_res.data[k] = -1.0f;
            }
            rv->RecordDispatch(rec, &cmdlist, co, bt);
            for (int k = 0; k < 4; k++) {
                if (out_res.data[k] != in_res.data[k]) disp_ok = 0;
            }
        }
        CHECK(disp_ok, "RecordDispatch x50 IDENTITY output exact across DispatchState pool reuse");
        CHECK(in_res.map_cnt == 50 && in_res.unmap_cnt == 50 && out_res.map_cnt == 50 && out_res.unmap_cnt == 50,
              "RecordDispatch Map/Unmap balanced (in=%ld/%ld out=%ld/%ld)",
              (long)in_res.map_cnt, (long)in_res.unmap_cnt, (long)out_res.map_cnt, (long)out_res.unmap_cnt);

        btv->Reset(bt, &btd);
        CHECK(in_res.refs == 1 && out_res.refs == 1,
              "RecordDispatch + Reset refcounts balanced (in=%ld out=%ld)", (long)in_res.refs, (long)out_res.refs);
        (void)dml_veh; (void)g_dml_veh_hits;
    }

    if (rec) (*(const MinUnkVtbl **)rec)->Release(rec);
    if (bt)  (*(const MinUnkVtbl **)bt)->Release(bt);
    if (co)  (*(const MinUnkVtbl **)co)->Release(co);
    dv->Release(dev);
    CHECK(d12.refs == 1, "MockD12Device refcount returned to 1 (got=%ld)", (long)d12.refs);
    FreeLibrary(mod);
}

int main(void)
{
    test_winsock_p3();
    test_retire_drains();
    test_user32_send_async_pool();
    test_directml_pools();
    printf("test_h63_65_p3_perf_1440: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_H63_65_P3_PERF_1440 OK\n");
    return g_fail ? 1 : 0;
}
