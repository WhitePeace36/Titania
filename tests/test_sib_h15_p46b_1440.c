/*
 * Regression test for Hunt-15 P6 Post-Block Memcpy Siblings (batch p46b):
 *   SIB-H15P6-2: NtWaitForWorkViaWorkerFactory -> packets_returned
 *   SIB-H15P6-4: NtReplyWaitReceivePortEx -> port_ctx_out
 *   SIB-H15P6-5: console_input.cpp (ReadConsoleInputW, ReadConsoleW, ReadConsoleA)
 *   SIB-H15P6-6: hid.cpp (tt_hid_read_ex -> buf, nread)
 *   SIB-H15P6-7: ktm.cpp (GetNotificationResourceManager -> notif, ret_len)
 *   SIB-H15P6-8: ws2_32_sock.cpp (WSAGetOverlappedResult) + ws2_32_ext.cpp (ProcessSocketNotifications)
 *   SIB-H15P6-9: dnsapi.cpp (DnsStopMulticastQuery) + rpcrt4_ext.cpp (RpcAsyncCompleteCall)
 */
#define _WIN32_WINNT 0x0A00
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <setupapi.h>
#include <windns.h>
#include <rpc.h>
#include <rpcndr.h>
#include <rpcasync.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <stdlib.h>
#include <wchar.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif

static void *alloc_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void protect_ro(void *p)
{
    DWORD old = 0;
    CHECK(VirtualProtect(p, 4096, PAGE_READONLY, &old), "VirtualProtect(RO) gle=%lu", (unsigned long)GetLastError());
}

static void free_page(void *p)
{
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

/* ================================================================== 1. SIB-H15P6-2: WorkerFactory */

typedef NTSTATUS (WINAPI *pNtCreateWorkerFactory_t)(HANDLE *, DWORD, const void *, HANDLE, HANDLE,
                                                    void *, void *, ULONG, SIZE_T, SIZE_T);
typedef NTSTATUS (WINAPI *pNtWaitForWorkViaWorkerFactory_t)(HANDLE, void *, ULONG, ULONG *, void *);

struct wf_wait_arg {
    pNtWaitForWorkViaWorkerFactory_t fn;
    HANDLE wf;
    void *mini;
    ULONG *ret;
    HANDLE started;
    NTSTATUS st;
};

static DWORD WINAPI wf_wait_thread(void *p)
{
    struct wf_wait_arg *a = (struct wf_wait_arg *)p;
    SetEvent(a->started);
    a->st = a->fn(a->wf, a->mini, 1, a->ret, NULL);
    return 0;
}

static void test_sib2_workerfactory(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateWorkerFactory_t fnCreate = (pNtCreateWorkerFactory_t)GetProcAddress(nt, "NtCreateWorkerFactory");
    pNtWaitForWorkViaWorkerFactory_t fnWait = (pNtWaitForWorkViaWorkerFactory_t)GetProcAddress(nt, "NtWaitForWorkViaWorkerFactory");
    CHECK(fnCreate && fnWait, "SIB-2 workerfactory exports missing");
    if (!fnCreate || !fnWait) return;

    HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    CHECK(iocp != NULL, "SIB-2 CreateIoCompletionPort gle=%lu", (unsigned long)GetLastError());
    if (!iocp) return;

    HANDLE wf = NULL;
    NTSTATUS cst = fnCreate(&wf, 0x000F00FFu /* WORKER_FACTORY_ALL_ACCESS */, NULL, iocp,
                            GetCurrentProcess(), NULL, NULL, 1, 0, 0);
    CHECK(cst == 0 && wf != NULL, "SIB-2 NtCreateWorkerFactory st=0x%08lx", (unsigned long)cst);
    if (cst != 0 || !wf) { CloseHandle(iocp); return; }

    BYTE mini[256];
    memset(mini, 0, sizeof mini);
    ULONG *ret_page = (ULONG *)alloc_page();
    CHECK(ret_page != NULL, "SIB-2 alloc_page");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct wf_wait_arg arg = { fnWait, wf, mini, ret_page, ev, 0x12345678 };
    HANDLE th = CreateThread(NULL, 0, wf_wait_thread, &arg, 0, NULL);
    CHECK(th != NULL, "SIB-2 CreateThread");
    WaitForSingleObject(ev, 2000);
    Sleep(50);
    protect_ro(ret_page);
    CHECK(PostQueuedCompletionStatus(iocp, 42, 0x1111, NULL), "SIB-2 PostQueuedCompletionStatus");
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-2 wait thread");
    CHECK(arg.st == STATUS_ACCESS_VIOLATION, "SIB-2 NtWaitForWorkViaWorkerFactory st=0x%08lx expected AV", (unsigned long)arg.st);

    CloseHandle(th);
    CloseHandle(ev);
    free_page(ret_page);
    CloseHandle(wf);
    CloseHandle(iocp);
}

/* ================================================================== 2. SIB-H15P6-4: LPC Port */

typedef NTSTATUS (WINAPI *pNtCreatePort_t)(HANDLE *, POBJECT_ATTRIBUTES, ULONG, ULONG, PULONG);
typedef NTSTATUS (WINAPI *pNtConnectPort_t)(HANDLE *, PUNICODE_STRING, PVOID, PVOID, PVOID, PULONG, PVOID, PULONG);
typedef NTSTATUS (WINAPI *pNtReplyWaitReceivePortEx_t)(HANDLE, ULONG_PTR *, PVOID, PVOID, const LARGE_INTEGER *);
typedef void     (WINAPI *pRtlInitUnicodeString_t)(PUNICODE_STRING, PCWSTR);

struct lpc_wait_arg {
    pNtReplyWaitReceivePortEx_t fn;
    HANDLE port;
    ULONG_PTR *ctx_out;
    BYTE *recv_buf;
    HANDLE started;
    NTSTATUS st;
};

static DWORD WINAPI lpc_wait_thread(void *p)
{
    struct lpc_wait_arg *a = (struct lpc_wait_arg *)p;
    SetEvent(a->started);
    a->st = a->fn(a->port, a->ctx_out, NULL, a->recv_buf, NULL);
    return 0;
}

struct lpc_conn_arg {
    pNtConnectPort_t fn;
    UNICODE_STRING name;
};

static DWORD WINAPI lpc_conn_thread(void *p)
{
    struct lpc_conn_arg *a = (struct lpc_conn_arg *)p;
    SECURITY_QUALITY_OF_SERVICE sqos = { sizeof sqos, SecurityImpersonation, SECURITY_DYNAMIC_TRACKING, FALSE };
    HANDLE cli = NULL;
    a->fn(&cli, &a->name, &sqos, NULL, NULL, NULL, NULL, NULL);
    if (cli) CloseHandle(cli);
    return 0;
}

static void test_sib4_lpc(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreatePort_t fnCreate = (pNtCreatePort_t)GetProcAddress(nt, "NtCreatePort");
    pNtConnectPort_t fnConnect = (pNtConnectPort_t)GetProcAddress(nt, "NtConnectPort");
    pNtReplyWaitReceivePortEx_t fnRecv = (pNtReplyWaitReceivePortEx_t)GetProcAddress(nt, "NtReplyWaitReceivePortEx");
    pRtlInitUnicodeString_t fnInitUS = (pRtlInitUnicodeString_t)GetProcAddress(nt, "RtlInitUnicodeString");
    CHECK(fnCreate && fnConnect && fnRecv && fnInitUS, "SIB-4 LPC exports missing");
    if (!fnCreate || !fnConnect || !fnRecv || !fnInitUS) return;

    WCHAR pname[128];
    swprintf(pname, 128, L"\\RPC Control\\h15p46b_lpc_%lu", (unsigned long)GetCurrentProcessId());
    UNICODE_STRING us;
    fnInitUS(&us, pname);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, 0, NULL, NULL);

    HANDLE srv = NULL;
    NTSTATUS cst = fnCreate(&srv, &oa, 256, 512, NULL);
    CHECK(cst == 0 && srv != NULL, "SIB-4 NtCreatePort st=0x%08lx", (unsigned long)cst);
    if (cst != 0 || !srv) return;

    ULONG_PTR *ctx_page = (ULONG_PTR *)alloc_page();
    BYTE recv_buf[512];
    memset(recv_buf, 0, sizeof recv_buf);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct lpc_wait_arg warg = { fnRecv, srv, ctx_page, recv_buf, ev, 0x12345678 };
    HANDLE wth = CreateThread(NULL, 0, lpc_wait_thread, &warg, 0, NULL);
    WaitForSingleObject(ev, 2000);
    Sleep(50);
    protect_ro(ctx_page);

    struct lpc_conn_arg carg = { fnConnect, us };
    HANDLE cth = CreateThread(NULL, 0, lpc_conn_thread, &carg, 0, NULL);
    CHECK(WaitForSingleObject(wth, 3000) == WAIT_OBJECT_0, "SIB-4 wait thread");
    CHECK(warg.st == STATUS_ACCESS_VIOLATION, "SIB-4 NtReplyWaitReceivePortEx st=0x%08lx expected AV", (unsigned long)warg.st);

    CloseHandle(srv); /* unblocks connecting client thread */
    WaitForSingleObject(cth, 3000);
    CloseHandle(cth);
    CloseHandle(wth);
    CloseHandle(ev);
    free_page(ctx_page);
}

/* ================================================================== 3. SIB-H15P6-5: Console Input */

struct con_arg {
    int mode; /* 0: ReadConsoleInputW, 1: ReadConsoleW(ctl), 2: ReadConsoleA(buf), 3: ReadConsoleA(nread) */
    HANDLE hIn;
    void *buf;
    void *ctl;
    DWORD *nread;
    HANDLE started;
    BOOL ok;
    DWORD gle;
};

static DWORD WINAPI con_thread(void *p)
{
    struct con_arg *a = (struct con_arg *)p;
    SetEvent(a->started);
    SetLastError(0);
    if (a->mode == 0) {
        a->ok = ReadConsoleInputW(a->hIn, (INPUT_RECORD *)a->buf, 1, a->nread);
    } else if (a->mode == 1) {
        a->ok = ReadConsoleW(a->hIn, (WCHAR *)a->buf, 16, a->nread, a->ctl);
    } else {
        a->ok = ReadConsoleA(a->hIn, (char *)a->buf, 16, a->nread, NULL);
    }
    a->gle = GetLastError();
    return 0;
}

static void inject_key(HANDLE hIn, WCHAR ch, WORD vk)
{
    INPUT_RECORD recs[2];
    memset(recs, 0, sizeof recs);
    recs[0].EventType = KEY_EVENT;
    recs[0].Event.KeyEvent.bKeyDown = TRUE;
    recs[0].Event.KeyEvent.wRepeatCount = 1;
    recs[0].Event.KeyEvent.wVirtualKeyCode = vk;
    recs[0].Event.KeyEvent.uChar.UnicodeChar = ch;
    recs[1] = recs[0];
    recs[1].Event.KeyEvent.bKeyDown = FALSE;
    DWORD wr = 0;
    WriteConsoleInputW(hIn, recs, 2, &wr);
}

static void test_sib5_console(void)
{
    FreeConsole();
    AllocConsole();
    HANDLE hIn = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hIn && hIn != INVALID_HANDLE_VALUE, "SIB-5 CONIN$ gle=%lu", (unsigned long)GetLastError());
    if (!hIn || hIn == INVALID_HANDLE_VALUE) return;
    FlushConsoleInputBuffer(hIn);
    SetConsoleMode(hIn, 0); /* raw mode: single key wakes ReadConsole* */

    /* 5a: ReadConsoleInputW buf -> PAGE_READONLY during wait */
    {
        void *buf = alloc_page();
        DWORD got = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct con_arg arg = { 0, hIn, buf, NULL, &got, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, con_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(50);
        protect_ro(buf);
        inject_key(hIn, L'A', 'A');
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-5a wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-5a ReadConsoleInputW ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(buf);
        FlushConsoleInputBuffer(hIn);
    }

    /* 5b: ReadConsoleW ctl -> PAGE_READONLY during wait */
    {
        WCHAR buf[32];
        memset(buf, 0, sizeof buf);
        CONSOLE_READCONSOLE_CONTROL *ctl = (CONSOLE_READCONSOLE_CONTROL *)alloc_page();
        memset(ctl, 0, sizeof *ctl);
        ctl->nLength = sizeof *ctl;
        DWORD nread = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct con_arg arg = { 1, hIn, buf, ctl, &nread, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, con_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(50);
        protect_ro(ctl);
        inject_key(hIn, L'B', 'B');
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-5b wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-5b ReadConsoleW(ctl) ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(ctl);
        FlushConsoleInputBuffer(hIn);
    }

    /* 5c: ReadConsoleA (tt_console_read_bytes) buf -> PAGE_READONLY during wait */
    {
        void *buf = alloc_page();
        DWORD nread = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct con_arg arg = { 2, hIn, buf, NULL, &nread, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, con_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(50);
        protect_ro(buf);
        inject_key(hIn, L'C', 'C');
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-5c wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-5c ReadConsoleA(buf) ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(buf);
        FlushConsoleInputBuffer(hIn);
    }

    /* 5d: ReadConsoleA nread -> PAGE_READONLY during wait */
    {
        char buf[32];
        DWORD *nread = (DWORD *)alloc_page();
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct con_arg arg = { 3, hIn, buf, NULL, nread, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, con_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(50);
        protect_ro(nread);
        inject_key(hIn, L'D', 'D');
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-5d wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-5d ReadConsoleA(nread) ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(nread);
        FlushConsoleInputBuffer(hIn);
    }
    CloseHandle(hIn);
}

/* ================================================================== 4. SIB-H15P6-6: HID ReadFile */

static const GUID kHidGuid = { 0x4D1E55B2, 0xF16F, 0x11CF, { 0x88, 0xCB, 0x00, 0x11, 0x11, 0x00, 0x00, 0x30 } };

typedef HDEVINFO (WINAPI *pSetupDiGetClassDevsW_t)(const GUID *, PCWSTR, HWND, DWORD);
typedef BOOL (WINAPI *pSetupDiEnumDeviceInterfaces_t)(HDEVINFO, PSP_DEVINFO_DATA, const GUID *, DWORD, PSP_DEVICE_INTERFACE_DATA);
typedef BOOL (WINAPI *pSetupDiGetDeviceInterfaceDetailW_t)(HDEVINFO, PSP_DEVICE_INTERFACE_DATA, PSP_DEVICE_INTERFACE_DETAIL_DATA_W, DWORD, PDWORD, PSP_DEVINFO_DATA);
typedef BOOL (WINAPI *pSetupDiDestroyDeviceInfoList_t)(HDEVINFO);

struct hid_read_arg {
    HANDLE h;
    void *buf;
    DWORD *nread;
    HANDLE started;
    BOOL ok;
    DWORD gle;
};

static DWORD WINAPI hid_read_thread(void *p)
{
    struct hid_read_arg *a = (struct hid_read_arg *)p;
    SetEvent(a->started);
    SetLastError(0);
    a->ok = ReadFile(a->h, a->buf, 16, a->nread, NULL);
    a->gle = GetLastError();
    return 0;
}

static void test_sib6_hid(void)
{
    HMODULE hsetup = LoadLibraryA("setupapi.dll");
    CHECK(hsetup != NULL, "SIB-6 LoadLibrary(setupapi.dll)");
    if (!hsetup) return;
    pSetupDiGetClassDevsW_t fnDevs = (pSetupDiGetClassDevsW_t)GetProcAddress(hsetup, "SetupDiGetClassDevsW");
    pSetupDiEnumDeviceInterfaces_t fnEnum = (pSetupDiEnumDeviceInterfaces_t)GetProcAddress(hsetup, "SetupDiEnumDeviceInterfaces");
    pSetupDiGetDeviceInterfaceDetailW_t fnDet = (pSetupDiGetDeviceInterfaceDetailW_t)GetProcAddress(hsetup, "SetupDiGetDeviceInterfaceDetailW");
    pSetupDiDestroyDeviceInfoList_t fnDest = (pSetupDiDestroyDeviceInfoList_t)GetProcAddress(hsetup, "SetupDiDestroyDeviceInfoList");
    CHECK(fnDevs && fnEnum && fnDet && fnDest, "SIB-6 setupapi exports");
    if (!fnDevs || !fnEnum || !fnDet || !fnDest) return;

    WCHAR pad_path[512] = { 0 };
    for (int tries = 0; tries < 50 && !pad_path[0]; tries++) {
        HDEVINFO set = fnDevs(&kHidGuid, NULL, NULL, DIGCF_PRESENT | DIGCF_DEVICEINTERFACE);
        if (set != INVALID_HANDLE_VALUE) {
            SP_DEVICE_INTERFACE_DATA ifd;
            for (DWORD i = 0; ; i++) {
                memset(&ifd, 0, sizeof ifd);
                ifd.cbSize = sizeof ifd;
                if (!fnEnum(set, NULL, &kHidGuid, i, &ifd)) break;
                BYTE dbuf[1024];
                SP_DEVICE_INTERFACE_DETAIL_DATA_W *det = (SP_DEVICE_INTERFACE_DETAIL_DATA_W *)dbuf;
                det->cbSize = sizeof *det;
                if (fnDet(set, &ifd, det, sizeof dbuf, NULL, NULL)) {
                    if (wcsstr(det->DevicePath, L"vid_054c") && wcsstr(det->DevicePath, L"pid_0ce6")) {
                        wcsncpy(pad_path, det->DevicePath, 511);
                        break;
                    }
                }
            }
            fnDest(set);
        }
        if (!pad_path[0]) Sleep(40);
    }
    CHECK(pad_path[0] != 0, "SIB-6 fake HID pad device not found (is TITANIA_HID_ROOT set?)");
    if (!pad_path[0]) return;

    HANDLE h = CreateFileW(pad_path, GENERIC_READ | GENERIC_WRITE,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "SIB-6 CreateFileW(hid) gle=%lu", (unsigned long)GetLastError());
    if (h == INVALID_HANDLE_VALUE) return;

    /* 6a: buf -> PAGE_READONLY during blocking ReadFile */
    {
        void *buf = alloc_page();
        DWORD nread = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct hid_read_arg arg = { h, buf, &nread, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, hid_read_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(50);
        protect_ro(buf);
        BYTE out_rep[2] = { 0x00, 0x42 };
        DWORD wr = 0;
        CHECK(WriteFile(h, out_rep, sizeof out_rep, &wr, NULL), "SIB-6a WriteFile gle=%lu", (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-6a wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-6a ReadFile(buf) ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(buf);
    }

    /* 6b: nread -> PAGE_READONLY during blocking ReadFile */
    {
        BYTE buf[32];
        DWORD *nread = (DWORD *)alloc_page();
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct hid_read_arg arg = { h, buf, nread, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, hid_read_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(50);
        protect_ro(nread);
        BYTE out_rep[2] = { 0x00, 0x43 };
        DWORD wr = 0;
        CHECK(WriteFile(h, out_rep, sizeof out_rep, &wr, NULL), "SIB-6b WriteFile gle=%lu", (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-6b wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-6b ReadFile(nread) ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(nread);
    }

    CloseHandle(h);
}

/* ================================================================== 5. SIB-H15P6-7: KTM GetNotificationResourceManager */

typedef HANDLE (WINAPI *pCreateTM_t)(LPSECURITY_ATTRIBUTES, LPWSTR, ULONG, ULONG);
typedef HANDLE (WINAPI *pCreateRM_t)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, HANDLE, LPWSTR);
typedef HANDLE (WINAPI *pCreateTx_t)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
typedef HANDLE (WINAPI *pCreateEnl_t)(LPSECURITY_ATTRIBUTES, HANDLE, HANDLE, DWORD, DWORD, PVOID);
typedef BOOL   (WINAPI *pCommitTxAsync_t)(HANDLE);
typedef BOOL   (WINAPI *pGetNotifRM_t)(HANDLE, PVOID, ULONG, DWORD, PULONG);

struct ktm_arg {
    pGetNotifRM_t fn;
    HANDLE rm;
    void *notif;
    ULONG notif_len;
    DWORD timeout_ms;
    ULONG *ret_len;
    HANDLE started;
    BOOL ok;
    DWORD gle;
};

static DWORD WINAPI ktm_thread(void *p)
{
    struct ktm_arg *a = (struct ktm_arg *)p;
    SetEvent(a->started);
    SetLastError(0);
    a->ok = a->fn(a->rm, a->notif, a->notif_len, a->timeout_ms, a->ret_len);
    a->gle = GetLastError();
    return 0;
}

static void test_sib7_ktm(void)
{
    HMODULE hk = LoadLibraryA("ktmw32.dll");
    CHECK(hk != NULL, "SIB-7 LoadLibrary(ktmw32.dll)");
    if (!hk) return;
    pCreateTM_t fnTM = (pCreateTM_t)GetProcAddress(hk, "CreateTransactionManager");
    pCreateRM_t fnRM = (pCreateRM_t)GetProcAddress(hk, "CreateResourceManager");
    pCreateTx_t fnTx = (pCreateTx_t)GetProcAddress(hk, "CreateTransaction");
    pCreateEnl_t fnEnl = (pCreateEnl_t)GetProcAddress(hk, "CreateEnlistment");
    pCommitTxAsync_t fnCom = (pCommitTxAsync_t)GetProcAddress(hk, "CommitTransactionAsync");
    pGetNotifRM_t fnNotif = (pGetNotifRM_t)GetProcAddress(hk, "GetNotificationResourceManager");
    CHECK(fnTM && fnRM && fnTx && fnEnl && fnCom && fnNotif, "SIB-7 ktmw32 exports");
    if (!fnTM || !fnRM || !fnTx || !fnEnl || !fnCom || !fnNotif) return;

    HANDLE htm = fnTM(NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    CHECK(htm && htm != INVALID_HANDLE_VALUE, "SIB-7 CreateTransactionManager gle=%lu", (unsigned long)GetLastError());
    if (!htm || htm == INVALID_HANDLE_VALUE) return;

    GUID rmg = { 0x14407777, 0x1234, 0x5678, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE hrm = fnRM(NULL, &rmg, 1 /* RESOURCE_MANAGER_VOLATILE */, htm, L"h15p46b_rm");
    CHECK(hrm && hrm != INVALID_HANDLE_VALUE, "SIB-7 CreateResourceManager gle=%lu", (unsigned long)GetLastError());
    if (!hrm || hrm == INVALID_HANDLE_VALUE) { CloseHandle(htm); return; }

    /* 7a: notif -> PAGE_READONLY during wait, woken by CommitTransactionAsync */
    {
        HANDLE htx = fnTx(NULL, NULL, 0, 0, 0, 0, L"h15p46b_tx");
        CHECK(htx && htx != INVALID_HANDLE_VALUE, "SIB-7a CreateTransaction");
        HANDLE henl = fnEnl(NULL, hrm, htx, 0x00000004u /* TRANSACTION_NOTIFY_COMMIT */, 0, (void *)(uintptr_t)0x55AA);
        CHECK(henl && henl != INVALID_HANDLE_VALUE, "SIB-7a CreateEnlistment");

        void *notif = alloc_page();
        ULONG rlen = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct ktm_arg arg = { fnNotif, hrm, notif, 256, 5000, &rlen, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, ktm_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(50);
        protect_ro(notif);
        CHECK(fnCom(htx), "SIB-7a CommitTransactionAsync gle=%lu", (unsigned long)GetLastError());
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-7a wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-7a GetNotificationRM(notif) ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);

        CloseHandle(th);
        CloseHandle(ev);
        free_page(notif);
        CloseHandle(henl);
        CloseHandle(htx);
    }

    /* 7b: ret_len -> PAGE_READONLY during timeout wait */
    {
        BYTE notif[256];
        ULONG *rlen = (ULONG *)alloc_page();
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct ktm_arg arg = { fnNotif, hrm, notif, sizeof notif, 120, rlen, ev, TRUE, 0 };
        HANDLE th = CreateThread(NULL, 0, ktm_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(40);
        protect_ro(rlen);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-7b wait thread");
        CHECK(!arg.ok && arg.gle == ERROR_NOACCESS, "SIB-7b GetNotificationRM(timeout ret_len) ok=%d gle=%lu", arg.ok, (unsigned long)arg.gle);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(rlen);
    }

    CloseHandle(hrm);
    CloseHandle(htm);
}

/* ================================================================== 6. SIB-H15P6-8: Winsock */

struct wsa_ov_arg {
    SOCKET s;
    WSAOVERLAPPED *ov;
    DWORD *bytes;
    DWORD *flags;
    HANDLE started;
    BOOL ok;
    int err;
};

static DWORD WINAPI wsa_ov_thread(void *p)
{
    struct wsa_ov_arg *a = (struct wsa_ov_arg *)p;
    SetEvent(a->started);
    WSASetLastError(0);
    a->ok = WSAGetOverlappedResult(a->s, a->ov, a->bytes, TRUE, a->flags);
    a->err = WSAGetLastError();
    return 0;
}

typedef DWORD (WINAPI *pProcessSocketNotifications_t)(HANDLE, UINT32, void *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);

struct psn_arg {
    pProcessSocketNotifications_t fn;
    HANDLE iocp;
    OVERLAPPED_ENTRY *entries;
    UINT32 *got_cnt;
    HANDLE started;
    DWORD rc;
};

static DWORD WINAPI psn_thread(void *p)
{
    struct psn_arg *a = (struct psn_arg *)p;
    SetEvent(a->started);
    a->rc = a->fn(a->iocp, 0, NULL, 5000, 1, a->entries, a->got_cnt);
    return 0;
}

static void make_tcp_pair(SOCKET *srv_out, SOCKET *cli_out)
{
    SOCKET ls = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    bind(ls, (struct sockaddr *)&sa, sizeof sa);
    int slen = sizeof sa;
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    listen(ls, 1);

    SOCKET cs = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    connect(cs, (struct sockaddr *)&sa, sizeof sa);
    SOCKET as = accept(ls, NULL, NULL);
    closesocket(ls);
    *srv_out = as;
    *cli_out = cs;
}

static void test_sib8_winsock(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "SIB-8 WSAStartup");

    /* 8a: WSAGetOverlappedResult bytes -> PAGE_READONLY during wait */
    {
        SOCKET s_srv = INVALID_SOCKET, s_cli = INVALID_SOCKET;
        make_tcp_pair(&s_srv, &s_cli);
        CHECK(s_srv != INVALID_SOCKET && s_cli != INVALID_SOCKET, "SIB-8a tcp pair");
        if (s_srv != INVALID_SOCKET && s_cli != INVALID_SOCKET) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            char rbuf[32];
            WSABUF wb = { sizeof rbuf, rbuf };
            DWORD rflags = 0;
            int r = WSARecv(s_srv, &wb, 1, NULL, &rflags, &ov, NULL);
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "SIB-8a WSARecv r=%d err=%d", r, WSAGetLastError());

            DWORD *bytes_page = (DWORD *)alloc_page();
            DWORD flags_ok = 0;
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct wsa_ov_arg arg = { s_srv, &ov, bytes_page, &flags_ok, ev, TRUE, 0 };
            HANDLE th = CreateThread(NULL, 0, wsa_ov_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(50);
            protect_ro(bytes_page);
            send(s_cli, "PING", 4, 0);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-8a wait thread");
            CHECK(!arg.ok && arg.err == WSAEFAULT, "SIB-8a WSAGetOverlappedResult(bytes) ok=%d err=%d", arg.ok, arg.err);

            CloseHandle(th);
            CloseHandle(ev);
            free_page(bytes_page);
            CloseHandle(ov.hEvent);
            closesocket(s_srv);
            closesocket(s_cli);
        }
    }

    /* 8b: WSAGetOverlappedResult flags -> PAGE_READONLY during wait */
    {
        SOCKET s_srv = INVALID_SOCKET, s_cli = INVALID_SOCKET;
        make_tcp_pair(&s_srv, &s_cli);
        if (s_srv != INVALID_SOCKET && s_cli != INVALID_SOCKET) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            char rbuf[32];
            WSABUF wb = { sizeof rbuf, rbuf };
            DWORD rflags = 0;
            int r = WSARecv(s_srv, &wb, 1, NULL, &rflags, &ov, NULL);
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "SIB-8b WSARecv");

            DWORD bytes_ok = 0;
            DWORD *flags_page = (DWORD *)alloc_page();
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct wsa_ov_arg arg = { s_srv, &ov, &bytes_ok, flags_page, ev, TRUE, 0 };
            HANDLE th = CreateThread(NULL, 0, wsa_ov_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(50);
            protect_ro(flags_page);
            send(s_cli, "PONG", 4, 0);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-8b wait thread");
            CHECK(!arg.ok && arg.err == WSAEFAULT, "SIB-8b WSAGetOverlappedResult(flags) ok=%d err=%d", arg.ok, arg.err);

            CloseHandle(th);
            CloseHandle(ev);
            free_page(flags_page);
            CloseHandle(ov.hEvent);
            closesocket(s_srv);
            closesocket(s_cli);
        }
    }

    /* 8c: WSAGetOverlappedResult wsa_ov_status_cold (still STATUS_PENDING on manual event wake, flags -> PAGE_READONLY) */
    {
        SOCKET s_srv = INVALID_SOCKET, s_cli = INVALID_SOCKET;
        make_tcp_pair(&s_srv, &s_cli);
        if (s_srv != INVALID_SOCKET && s_cli != INVALID_SOCKET) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            HANDLE hev = CreateEventW(NULL, TRUE, FALSE, NULL);
            ov.Internal = 0x103 /* STATUS_PENDING */;
            ov.hEvent = hev;

            DWORD bytes_ok = 0;
            DWORD *flags_page = (DWORD *)alloc_page();
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct wsa_ov_arg arg = { s_srv, &ov, &bytes_ok, flags_page, ev, TRUE, 0 };
            HANDLE th = CreateThread(NULL, 0, wsa_ov_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(50);
            protect_ro(flags_page);
            SetEvent(hev);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-8c wait thread");
            CHECK(!arg.ok && arg.err == WSAEFAULT, "SIB-8c WSAGetOverlappedResult(status_cold flags) ok=%d err=%d", arg.ok, arg.err);

            CloseHandle(th);
            CloseHandle(ev);
            free_page(flags_page);
            CloseHandle(hev);
            closesocket(s_srv);
            closesocket(s_cli);
        }
    }

    /* 8d: ProcessSocketNotifications got_cnt -> PAGE_READONLY during wait */
    {
        HMODULE hws = GetModuleHandleA("ws2_32.dll");
        pProcessSocketNotifications_t fnPSN = (pProcessSocketNotifications_t)GetProcAddress(hws, "ProcessSocketNotifications");
        CHECK(fnPSN != NULL, "SIB-8d ProcessSocketNotifications export");
        if (fnPSN) {
            HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
            OVERLAPPED_ENTRY entries[2];
            memset(entries, 0, sizeof entries);
            UINT32 *got_page = (UINT32 *)alloc_page();
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct psn_arg arg = { fnPSN, iocp, entries, got_page, ev, 0x1234 };
            HANDLE th = CreateThread(NULL, 0, psn_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(50);
            protect_ro(got_page);
            CHECK(PostQueuedCompletionStatus(iocp, 1, 0x7777, NULL), "SIB-8d PostQueuedCompletionStatus");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "SIB-8d wait thread");
            CHECK(arg.rc == ERROR_INVALID_PARAMETER, "SIB-8d ProcessSocketNotifications rc=%lu", (unsigned long)arg.rc);
            CloseHandle(th);
            CloseHandle(ev);
            free_page(got_page);
            CloseHandle(iocp);
        }
    }

    WSACleanup();
}

/* ================================================================== 7a. SIB-H15P6-9: DnsStopMulticastQuery */

typedef PDNS_SERVICE_INSTANCE (WINAPI *pDnsSvcCtor_t)(PCWSTR, PCWSTR, PIP4_ADDRESS, PIP6_ADDRESS, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *);
typedef void       (WINAPI *pDnsSvcFreeInst_t)(PDNS_SERVICE_INSTANCE);
typedef DWORD      (WINAPI *pDnsSvcReg_t)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD      (WINAPI *pDnsSvcDeReg_t)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DNS_STATUS (WINAPI *pDnsStartMdns_t)(PMDNS_QUERY_REQUEST, PMDNS_QUERY_HANDLE);
typedef DNS_STATUS (WINAPI *pDnsStopMdns_t)(PMDNS_QUERY_HANDLE);
typedef void       (WINAPI *pDnsRecFree_t)(PDNS_RECORD, DNS_FREE_TYPE);

static pDnsRecFree_t g_dns_rec_free;
static pDnsSvcFreeInst_t g_dns_svc_free;

struct dns_reg_ctx {
    HANDLE ev;
    DWORD st;
};

static VOID WINAPI dns_reg_cb(DWORD st, PVOID ctx, PDNS_SERVICE_INSTANCE inst)
{
    struct dns_reg_ctx *c = (struct dns_reg_ctx *)ctx;
    c->st = st;
    if (inst && g_dns_svc_free) g_dns_svc_free(inst);
    SetEvent(c->ev);
}

struct mdns_hold_ctx {
    HANDLE ev_in;
    HANDLE ev_go;
    LONG entered;
};

static VOID WINAPI mdns_hold_cb(PVOID ctx, PMDNS_QUERY_HANDLE h, PDNS_QUERY_RESULT qr)
{
    (void)h;
    struct mdns_hold_ctx *c = (struct mdns_hold_ctx *)ctx;
    if (InterlockedIncrement(&c->entered) == 1) {
        SetEvent(c->ev_in);
        WaitForSingleObject(c->ev_go, 4000);
    }
    if (qr && qr->pQueryRecords && g_dns_rec_free)
        g_dns_rec_free(qr->pQueryRecords, DnsFreeRecordList);
}

struct mdns_stop_arg {
    pDnsStopMdns_t fn;
    MDNS_QUERY_HANDLE *mh;
    HANDLE started;
    DNS_STATUS rc;
};

static DWORD WINAPI mdns_stop_thread(void *p)
{
    struct mdns_stop_arg *a = (struct mdns_stop_arg *)p;
    SetEvent(a->started);
    a->rc = a->fn(a->mh);
    return 0;
}

static void test_sib9_dnsapi(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL, "SIB-9a LoadLibrary(dnsapi.dll)");
    if (!hdns) return;
    pDnsSvcCtor_t fnCtor = (pDnsSvcCtor_t)GetProcAddress(hdns, "DnsServiceConstructInstance");
    g_dns_svc_free = (pDnsSvcFreeInst_t)GetProcAddress(hdns, "DnsServiceFreeInstance");
    g_dns_rec_free = (pDnsRecFree_t)GetProcAddress(hdns, "DnsRecordListFree");
    pDnsSvcReg_t fnReg = (pDnsSvcReg_t)GetProcAddress(hdns, "DnsServiceRegister");
    pDnsSvcDeReg_t fnDeReg = (pDnsSvcDeReg_t)GetProcAddress(hdns, "DnsServiceDeRegister");
    pDnsStartMdns_t fnStart = (pDnsStartMdns_t)GetProcAddress(hdns, "DnsStartMulticastQuery");
    pDnsStopMdns_t fnStop = (pDnsStopMdns_t)GetProcAddress(hdns, "DnsStopMulticastQuery");
    CHECK(fnCtor && g_dns_svc_free && g_dns_rec_free && fnReg && fnDeReg && fnStart && fnStop, "SIB-9a dnsapi exports");
    if (!fnCtor || !g_dns_svc_free || !g_dns_rec_free || !fnReg || !fnDeReg || !fnStart || !fnStop) return;

    WCHAR inst_name[128], host_name[128];
    DWORD pid = GetCurrentProcessId();
    swprintf(inst_name, 128, L"svc%lu._h15p46b._tcp.local", (unsigned long)pid);
    swprintf(host_name, 128, L"host%lu.local", (unsigned long)pid);
    IP4_ADDRESS ip4 = 0x0100007Fu; /* 127.0.0.1 */

    PDNS_SERVICE_INSTANCE inst = fnCtor(inst_name, host_name, &ip4, NULL, 42111, 0, 0, 0, NULL, NULL);
    CHECK(inst != NULL, "SIB-9a DnsServiceConstructInstance");
    if (!inst) return;

    struct dns_reg_ctx rctx = { CreateEventW(NULL, TRUE, FALSE, NULL), 0xFFFF };
    DNS_SERVICE_REGISTER_REQUEST rreq;
    memset(&rreq, 0, sizeof rreq);
    rreq.Version = DNS_QUERY_REQUEST_VERSION1;
    rreq.pServiceInstance = inst;
    rreq.pRegisterCompletionCallback = dns_reg_cb;
    rreq.pQueryContext = &rctx;
    CHECK(fnReg(&rreq, NULL) == DNS_REQUEST_PENDING, "SIB-9a DnsServiceRegister");
    CHECK(WaitForSingleObject(rctx.ev, 4000) == WAIT_OBJECT_0 && rctx.st == ERROR_SUCCESS, "SIB-9a register cb st=%lu", (unsigned long)rctx.st);

    MDNS_QUERY_HANDLE *mh = (MDNS_QUERY_HANDLE *)alloc_page();
    memset(mh, 0, sizeof *mh);
    struct mdns_hold_ctx hctx = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), 0 };
    MDNS_QUERY_REQUEST mreq;
    memset(&mreq, 0, sizeof mreq);
    mreq.Version = DNS_QUERY_REQUEST_VERSION1;
    mreq.Query = host_name;
    mreq.QueryType = DNS_TYPE_A;
    mreq.pQueryCallback = mdns_hold_cb;
    mreq.pQueryContext = &hctx;

    CHECK(fnStart(&mreq, mh) == ERROR_SUCCESS, "SIB-9a DnsStartMulticastQuery");
    CHECK(WaitForSingleObject(hctx.ev_in, 4000) == WAIT_OBJECT_0, "SIB-9a mdns callback entered");

    HANDLE ev_st = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct mdns_stop_arg sarg = { fnStop, mh, ev_st, -1 };
    HANDLE sth = CreateThread(NULL, 0, mdns_stop_thread, &sarg, 0, NULL);
    WaitForSingleObject(ev_st, 2000);
    Sleep(50); /* sth is now blocked in while (op->dispatching) pthread_cond_wait */
    protect_ro(mh);
    SetEvent(hctx.ev_go);
    CHECK(WaitForSingleObject(sth, 4000) == WAIT_OBJECT_0, "SIB-9a stop thread finished");
    CHECK(sarg.rc == ERROR_INVALID_PARAMETER, "SIB-9a DnsStopMulticastQuery rc=%ld expected 87", (long)sarg.rc);

    CloseHandle(sth);
    CloseHandle(ev_st);
    CloseHandle(hctx.ev_in);
    CloseHandle(hctx.ev_go);
    free_page(mh);

    ResetEvent(rctx.ev);
    fnDeReg(&rreq, NULL);
    WaitForSingleObject(rctx.ev, 2000);
    CloseHandle(rctx.ev);
    g_dns_svc_free(inst);
}

/* ================================================================== 7b. SIB-H15P6-9: RpcAsyncCompleteCall */

void * __RPC_USER MIDL_user_allocate(size_t n) { return malloc(n ? n : 1); }
void   __RPC_USER MIDL_user_free(void *p) { free(p); }

#define U16(x) (unsigned char)((x) & 0xFF), (unsigned char)(((x) >> 8) & 0xFF)
#ifdef _WIN64
#define P_SZ 8
#else
#define P_SZ 4
#endif

static const GUID kIfGuid = { 0x14409999, 0x46b0, 0x4b46, { 0x99, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77 } };
static const RPC_SYNTAX_IDENTIFIER kNdr20 = {
    { 0x8A885D04, 0x1CEB, 0x11C9, { 0x9F, 0xE8, 0x08, 0x00, 0x2B, 0x10, 0x48, 0x60 } },
    { 2, 0 }
};

static LONG __stdcall rpc_srv_op(handle_t h, LONG val, LONG *out_v)
{
    (void)h;
    *out_v = val + 7;
    return 42;
}

static const unsigned char kTypeFmt[] = { 0x00, 0x00 };
static const unsigned char kSrvProcFmt[] = {
    0x00, 0x00, U16(0), U16(3 * P_SZ),
    0x32, 0x00, U16(0),
    0x00, 0x00, 0x00, 0x00, 0x04, 0x03,
    U16(0x0048), U16(1 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(3 * P_SZ), 0x08, 0x00,
};
static const unsigned char kCliAsyncProcFmt[] = {
    0x00, 0x00, U16(0), U16(4 * P_SZ),
    0x32, 0x00, U16(1 * P_SZ),
    0x00, 0x00, 0x00, 0x00, 0x84, 0x03,
    U16(0x0048), U16(2 * P_SZ), 0x08, 0x00,
    U16(0x0150), U16(3 * P_SZ), 0x08, 0x00,
    U16(0x0070), U16(4 * P_SZ), 0x08, 0x00,
};
static const unsigned short kOffsets[] = { 0 };
static const SERVER_ROUTINE kRoutines[] = { (SERVER_ROUTINE)rpc_srv_op };
static RPC_DISPATCH_FUNCTION kDispFns[] = { NdrServerCall2 };
static RPC_DISPATCH_TABLE kDisp = { 1, kDispFns, 0 };
static RPC_SERVER_INTERFACE kSrvIf;
static RPC_CLIENT_INTERFACE kCliIf;
static MIDL_STUB_DESC kSrvDesc, kCliDesc;
static MIDL_SERVER_INFO kSrvInfo;

static HANDLE g_rpc_cb_in, g_rpc_cb_go;

static void WINAPI rpc_hold_cb(PRPC_ASYNC_STATE as, void *ctx, RPC_ASYNC_EVENT ev)
{
    (void)as; (void)ctx; (void)ev;
    SetEvent(g_rpc_cb_in);
    WaitForSingleObject(g_rpc_cb_go, 4000);
}

static void call_async_rpc(PRPC_ASYNC_STATE as, handle_t h, LONG val, LONG *out_v)
{
#ifdef _WIN64
    NdrAsyncClientCall(&kCliDesc, kCliAsyncProcFmt, as, h, val, out_v);
#else
    void *frame[4] = { as, h, (void *)(intptr_t)val, out_v };
    NdrAsyncClientCall(&kCliDesc, kCliAsyncProcFmt, frame);
#endif
}

struct rpc_cmp_arg {
    PRPC_ASYNC_STATE as;
    LONG *reply;
    HANDLE started;
    RPC_STATUS st;
};

static DWORD WINAPI rpc_cmp_thread(void *p)
{
    struct rpc_cmp_arg *a = (struct rpc_cmp_arg *)p;
    SetEvent(a->started);
    a->st = RpcAsyncCompleteCall(a->as, a->reply);
    return 0;
}

static void test_sib9_rpc(void)
{
    memset(&kSrvIf, 0, sizeof kSrvIf);
    kSrvIf.Length = sizeof kSrvIf;
    kSrvIf.InterfaceId.SyntaxGUID = kIfGuid;
    kSrvIf.InterfaceId.SyntaxVersion.MajorVersion = 1;
    kSrvIf.TransferSyntax = kNdr20;
    kSrvIf.DispatchTable = &kDisp;
    kSrvIf.InterpreterInfo = &kSrvInfo;

    memset(&kCliIf, 0, sizeof kCliIf);
    kCliIf.Length = sizeof kCliIf;
    kCliIf.InterfaceId = kSrvIf.InterfaceId;
    kCliIf.TransferSyntax = kNdr20;

    memset(&kSrvDesc, 0, sizeof kSrvDesc);
    kSrvDesc.RpcInterfaceInformation = &kSrvIf;
    kSrvDesc.pfnAllocate = MIDL_user_allocate;
    kSrvDesc.pfnFree = MIDL_user_free;
    kSrvDesc.pFormatTypes = kTypeFmt;
    kSrvDesc.Version = 0x50002;
    kSrvDesc.MIDLVersion = 0x8000253;

    kCliDesc = kSrvDesc;
    kCliDesc.RpcInterfaceInformation = &kCliIf;

    memset(&kSrvInfo, 0, sizeof kSrvInfo);
    kSrvInfo.pStubDesc = &kSrvDesc;
    kSrvInfo.DispatchTable = kRoutines;
    kSrvInfo.ProcString = kSrvProcFmt;
    kSrvInfo.FmtStringOffset = kOffsets;

    char ep[64];
    snprintf(ep, sizeof ep, "h15p46b_rpc_%lu", (unsigned long)GetCurrentProcessId());
    CHECK(RpcServerUseProtseqEpA((RPC_CSTR)"ncalrpc", 10, (RPC_CSTR)ep, NULL) == RPC_S_OK, "SIB-9b UseProtseqEp");
    CHECK(RpcServerRegisterIf(&kSrvIf, NULL, NULL) == RPC_S_OK, "SIB-9b RegisterIf");
    CHECK(RpcServerListen(1, 10, TRUE) == RPC_S_OK, "SIB-9b Listen");

    RPC_CSTR sb = NULL;
    CHECK(RpcStringBindingComposeA(NULL, (RPC_CSTR)"ncalrpc", NULL, (RPC_CSTR)ep, NULL, &sb) == RPC_S_OK, "SIB-9b Compose");
    RPC_BINDING_HANDLE bh = NULL;
    CHECK(RpcBindingFromStringBindingA(sb, &bh) == RPC_S_OK, "SIB-9b FromStringBinding");

    if (bh) {
        g_rpc_cb_in = CreateEventW(NULL, TRUE, FALSE, NULL);
        g_rpc_cb_go = CreateEventW(NULL, TRUE, FALSE, NULL);

        PRPC_ASYNC_STATE as = (PRPC_ASYNC_STATE)alloc_page();
        CHECK(RpcAsyncInitializeHandle(as, sizeof *as) == RPC_S_OK, "SIB-9b InitHandle");
        as->NotificationType = RpcNotificationTypeCallback;
        as->u.NotificationRoutine = (PFN_RPCNOTIFICATION_ROUTINE)rpc_hold_cb;

        LONG out_v = 0, reply = 0;
        call_async_rpc(as, bh, 10, &out_v);
        CHECK(WaitForSingleObject(g_rpc_cb_in, 4000) == WAIT_OBJECT_0, "SIB-9b async callback entered");

        HANDLE ev_st = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct rpc_cmp_arg carg = { as, &reply, ev_st, -1 };
        HANDLE cth = CreateThread(NULL, 0, rpc_cmp_thread, &carg, 0, NULL);
        WaitForSingleObject(ev_st, 2000);
        Sleep(50); /* cth is now blocked in while (ac->notifying) pthread_cond_wait */
        protect_ro(as);
        SetEvent(g_rpc_cb_go);
        CHECK(WaitForSingleObject(cth, 4000) == WAIT_OBJECT_0, "SIB-9b complete thread finished");
        CHECK(carg.st == RPC_S_INVALID_ASYNC_HANDLE, "SIB-9b RpcAsyncCompleteCall st=%ld expected 1914", (long)carg.st);

        CloseHandle(cth);
        CloseHandle(ev_st);
        CloseHandle(g_rpc_cb_in);
        CloseHandle(g_rpc_cb_go);
        free_page(as);
        RpcBindingFree(&bh);
    }

    if (sb) RpcStringFreeA(&sb);
    RpcMgmtStopServerListening(NULL);
    RpcMgmtWaitServerListen();
    RpcServerUnregisterIf(&kSrvIf, NULL, TRUE);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || !strcmp(only, "wf"))  test_sib2_workerfactory();
    if (!only || !strcmp(only, "lpc")) test_sib4_lpc();
    if (!only || !strcmp(only, "con")) test_sib5_console();
    if (!only || !strcmp(only, "hid")) test_sib6_hid();
    if (!only || !strcmp(only, "ktm")) test_sib7_ktm();
    if (!only || !strcmp(only, "ws2")) test_sib8_winsock();
    if (!only || !strcmp(only, "dns")) test_sib9_dnsapi();
    if (!only || !strcmp(only, "rpc")) test_sib9_rpc();

    if (g_fails) {
        printf("TEST_SIB_H15_P46B_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_SIB_H15_P46B_1440 OK\n");
    return 0;
}
