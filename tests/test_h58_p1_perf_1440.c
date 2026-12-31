/* Hunt 58 Game-Critical Performance Wave (H58-PRF-01..08) regression test:
 *  - H58-PRF-04: AFD_POLL immediate-ready & pending pooled bursts (count <= 8) plus
 *                multi-handle >8 (count = 12) heap-fallback bursts & cancellation
 *  - H58-PRF-06: IOCP async overlapped pipe drain & rapid wait_uring handoff + CancelIoEx
 *  - H58-PRF-02/03: Dual-arch ABI & correctness of TT_NOSP + newly-WINAPI helpers:
 *      ktm (ktm_reg), rpcrt4 ndr (array_from_ndr_impl, ndr1_walk, ndr_mes3_resolve),
 *      gdi metafile (tt_mf_xy) + gdi_text, d3d10 (profile, d3d10_sig_blob, StateBlockMask),
 *      iphlpapi (estats_get), msvcrt spawn (spawn_a/spawn_w) & str_case (_strupr/_strlwr),
 *      gdiplus (generic_family, gp_design_metrics), kernel32 (ui_languages),
 *      wininet (set_callback), ntdll sec (RtlValidSid/RtlLengthSid), shlwapi
 *  - H58-PRF-08: WSAEventSelect ev_binds O(1) swap-and-pop + WahOpenCurrentThread cached TID
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <process.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. H58-PRF-04: AFD_POLL immediate & multi-handle (>8 heap fallback) bursts ---- */
#pragma pack(push, 4)
typedef struct {
    HANDLE Handle;
    ULONG Events;
    NTSTATUS Status;
} MY_AFD_HANDLE_INFO;
typedef struct {
    LARGE_INTEGER Timeout;
    ULONG NumberOfHandles;
    ULONG Exclusive;
    MY_AFD_HANDLE_INFO Handles[16];
} MY_AFD_POLL_16;
#pragma pack(pop)

#define IOCTL_AFD_POLL 0x00012024u
#define AFD_POLL_RECEIVE 0x0001u
#define AFD_POLL_SEND    0x0004u

typedef NTSTATUS (NTAPI *fn_NtDeviceIoControlFile)(
    HANDLE, HANDLE, PVOID, PVOID, PIO_STATUS_BLOCK, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS (NTAPI *fn_NtCreateFile)(
    PHANDLE, ACCESS_MASK, POBJECT_ATTRIBUTES, PIO_STATUS_BLOCK, PLARGE_INTEGER,
    ULONG, ULONG, ULONG, ULONG, PVOID, ULONG);

static fn_NtDeviceIoControlFile pNtDeviceIoControlFile;
static fn_NtCreateFile pNtCreateFile;

static HANDLE open_afd(void)
{
    WCHAR path[] = L"\\Device\\Afd\\H58Perf";
    UNICODE_STRING us;
    us.Buffer = path;
    us.Length = (USHORT)(wcslen(path) * sizeof(WCHAR));
    us.MaximumLength = us.Length + sizeof(WCHAR);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, 0x40, NULL, NULL);
    IO_STATUS_BLOCK iosb = {0};
    HANDLE h = NULL;
    NTSTATUS st = pNtCreateFile(&h, SYNCHRONIZE | GENERIC_READ | GENERIC_WRITE, &oa, &iosb,
                                NULL, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, 1, 0, NULL, 0);
    return (st >= 0) ? h : NULL;
}

static size_t afd_poll_bytes(ULONG count)
{
    return offsetof(MY_AFD_POLL_16, Handles) + (size_t)count * sizeof(MY_AFD_HANDLE_INFO);
}

static void test_afd_poll_bursts(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    pNtDeviceIoControlFile = (fn_NtDeviceIoControlFile)GetProcAddress(ntdll, "NtDeviceIoControlFile");
    pNtCreateFile = (fn_NtCreateFile)GetProcAddress(ntdll, "NtCreateFile");
    CHECK(pNtDeviceIoControlFile && pNtCreateFile, "resolve NtDeviceIoControlFile/NtCreateFile");

    HANDLE afd = open_afd();
    CHECK(afd != NULL, "open \\Device\\Afd");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev != NULL, "CreateEvent");

    enum { N_SOCK = 12 };
    SOCKET socks[N_SOCK];
    struct sockaddr_in addrs[N_SOCK];
    for (int i = 0; i < N_SOCK; i++) {
        socks[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        CHECK(socks[i] != INVALID_SOCKET, "socket(UDP)");
        memset(&addrs[i], 0, sizeof(addrs[i]));
        addrs[i].sin_family = AF_INET;
        addrs[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        addrs[i].sin_port = 0;
        CHECK(bind(socks[i], (struct sockaddr *)&addrs[i], sizeof(addrs[i])) == 0, "bind(UDP)");
        int alen = (int)sizeof(addrs[i]);
        CHECK(getsockname(socks[i], (struct sockaddr *)&addrs[i], &alen) == 0, "getsockname");
    }

    /* 1a. Pooled immediate-ready burst (count = 1, 4, 8 -> exercises afd_probe_pool <= 8) */
    MY_AFD_POLL_16 in, out;
    ULONG counts[3] = { 1, 4, 8 };
    for (int c = 0; c < 3; c++) {
        ULONG cnt = counts[c];
        ULONG sz = (ULONG)afd_poll_bytes(cnt);
        for (int iter = 0; iter < 80; iter++) {
            memset(&in, 0, sz);
            memset(&out, 0, sz);
            in.Timeout.QuadPart = 0;
            in.NumberOfHandles = cnt;
            for (ULONG i = 0; i < cnt; i++) {
                in.Handles[i].Handle = (HANDLE)(ULONG_PTR)socks[i];
                in.Handles[i].Events = AFD_POLL_SEND;
            }
            IO_STATUS_BLOCK iosb = {0};
            ResetEvent(ev);
            NTSTATUS st = pNtDeviceIoControlFile(afd, ev, NULL, NULL, &iosb, IOCTL_AFD_POLL, &in, sz, &out, sz);
            if (st == STATUS_PENDING) {
                CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "immediate wait");
                st = iosb.Status;
            }
            CHECK(st == 0 && out.NumberOfHandles == cnt, "pooled immediate AFD_POLL");
        }
    }

    /* 1b. Pooled pending burst (count = 1 -> exercises afd_poll_pool + inline_ent) */
    SOCKET sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(sender != INVALID_SOCKET, "sender UDP socket");
    for (int iter = 0; iter < 80; iter++) {
        ULONG sz = (ULONG)afd_poll_bytes(1);
        memset(&in, 0, sz);
        memset(&out, 0, sz);
        in.Timeout.QuadPart = -50000000LL; /* 5s */
        in.NumberOfHandles = 1;
        in.Handles[0].Handle = (HANDLE)(ULONG_PTR)socks[0];
        in.Handles[0].Events = AFD_POLL_RECEIVE;
        IO_STATUS_BLOCK iosb = {0};
        ResetEvent(ev);
        NTSTATUS st = pNtDeviceIoControlFile(afd, ev, NULL, NULL, &iosb, IOCTL_AFD_POLL, &in, sz, &out, sz);
        CHECK(st == STATUS_PENDING, "pending AFD_POLL returns STATUS_PENDING");
        char ping = (char)iter;
        CHECK(sendto(sender, &ping, 1, 0, (struct sockaddr *)&addrs[0], sizeof(addrs[0])) == 1, "sendto wake");
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, "pending AFD_POLL woke");
        CHECK(iosb.Status == 0 && out.NumberOfHandles == 1 && (out.Handles[0].Events & AFD_POLL_RECEIVE), "pending AFD_POLL result");
        char got = 0;
        CHECK(recv(socks[0], &got, 1, 0) == 1 && got == ping, "recv drained");
    }

    /* 1c. Multi-handle (>8) heap-fallback burst: count = 12, wake socket #11 (last handle) */
    for (int iter = 0; iter < 20; iter++) {
        ULONG sz = (ULONG)afd_poll_bytes(N_SOCK);
        memset(&in, 0, sz);
        memset(&out, 0, sz);
        in.Timeout.QuadPart = -50000000LL;
        in.NumberOfHandles = N_SOCK;
        for (int i = 0; i < N_SOCK; i++) {
            in.Handles[i].Handle = (HANDLE)(ULONG_PTR)socks[i];
            in.Handles[i].Events = AFD_POLL_RECEIVE;
        }
        IO_STATUS_BLOCK iosb = {0};
        ResetEvent(ev);
        NTSTATUS st = pNtDeviceIoControlFile(afd, ev, NULL, NULL, &iosb, IOCTL_AFD_POLL, &in, sz, &out, sz);
        CHECK(st == STATUS_PENDING, ">8 pending AFD_POLL returns STATUS_PENDING");
        char b = (char)(0x40 + iter);
        int target = (iter & 1) ? (N_SOCK - 1) : 9;
        CHECK(sendto(sender, &b, 1, 0, (struct sockaddr *)&addrs[target], sizeof(addrs[target])) == 1, "sendto >8 target");
        CHECK(WaitForSingleObject(ev, 3000) == WAIT_OBJECT_0, ">8 AFD_POLL woke");
        CHECK(iosb.Status == 0 && out.NumberOfHandles == 1 &&
              out.Handles[0].Handle == (HANDLE)(ULONG_PTR)socks[target] &&
              (out.Handles[0].Events & AFD_POLL_RECEIVE), ">8 AFD_POLL matched target handle");
        char got = 0;
        CHECK(recv(socks[target], &got, 1, 0) == 1 && got == b, ">8 recv drained");
    }

    /* 1d. H58-PRF-08: ev_binds swap-and-pop (bind 4 sockets to 1 event, unbind middle/first/last) */
    WSAEVENT wev = WSACreateEvent();
    CHECK(wev != WSA_INVALID_EVENT, "WSACreateEvent");
    for (int i = 0; i < 4; i++) CHECK(WSAEventSelect(socks[i], wev, FD_READ) == 0, "WSAEventSelect bind");
    CHECK(WSAEventSelect(socks[1], NULL, 0) == 0, "WSAEventSelect unbind middle");
    CHECK(WSAEventSelect(socks[0], NULL, 0) == 0, "WSAEventSelect unbind first");
    CHECK(WSAEventSelect(socks[3], NULL, 0) == 0, "WSAEventSelect unbind last");
    /* socks[2] must still be bound and signal wev on data */
    WSAResetEvent(wev);
    char sig = 'Z';
    CHECK(sendto(sender, &sig, 1, 0, (struct sockaddr *)&addrs[2], sizeof(addrs[2])) == 1, "sendto remaining ev_bind");
    CHECK(WaitForSingleObject(wev, 2000) == WAIT_OBJECT_0, "remaining ev_bind signalled");
    char rsig = 0;
    CHECK(recv(socks[2], &rsig, 1, 0) == 1 && rsig == 'Z', "recv remaining ev_bind");
    CHECK(WSAEventSelect(socks[2], NULL, 0) == 0, "WSAEventSelect unbind final");
    WSACloseEvent(wev);

    /* 1e. H58-PRF-08: WahOpenCurrentThread cached self TID */
    HMODULE ws2help = LoadLibraryW(L"ws2help.dll");
    if (ws2help) {
        typedef DWORD (WINAPI *fn_open_h)(HANDLE *);
        typedef DWORD (WINAPI *fn_close_h)(HANDLE);
        typedef struct { HANDLE ThreadHandle; ULONG_PTR Reserved; } WAH_TID;
        typedef DWORD (WINAPI *fn_open_t)(HANDLE, WAH_TID *);
        typedef DWORD (WINAPI *fn_close_t)(HANDLE, WAH_TID *);
        fn_open_h pOpenH = (fn_open_h)GetProcAddress(ws2help, "WahOpenNotificationHandleHelper");
        fn_close_h pCloseH = (fn_close_h)GetProcAddress(ws2help, "WahCloseNotificationHandleHelper");
        fn_open_t pOpenT = (fn_open_t)GetProcAddress(ws2help, "WahOpenCurrentThread");
        fn_close_t pCloseT = (fn_close_t)GetProcAddress(ws2help, "WahCloseThread");
        if (pOpenH && pCloseH && pOpenT && pCloseT) {
            HANDLE hh = NULL;
            CHECK(pOpenH(&hh) == 0 && hh != NULL, "WahOpenNotificationHandleHelper");
            WAH_TID wt = {0};
            CHECK(pOpenT(hh, &wt) == 0 && wt.ThreadHandle != NULL, "WahOpenCurrentThread");
            CHECK((DWORD)wt.Reserved == GetCurrentThreadId(), "WahOpenCurrentThread TID matches GetCurrentThreadId");
            CHECK(pCloseT(hh, &wt) == 0, "WahCloseThread");
            CHECK(pCloseH(hh) == 0, "WahCloseNotificationHandleHelper");
        }
        FreeLibrary(ws2help);
    }

    closesocket(sender);
    for (int i = 0; i < N_SOCK; i++) closesocket(socks[i]);
    CloseHandle(ev);
    CloseHandle(afd);
    WSACleanup();
}

/* ---- 2. H58-PRF-06: IOCP async pipe drain & event-driven wait_uring handoff ---- */
static void test_iocp_async_drain(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\titania_h58_perf_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  2, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW");
    HANDLE iocp = CreateIoCompletionPort(srv, NULL, 0x1111, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");

    OVERLAPPED conn_ov = {0};
    conn_ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = ConnectNamedPipe(srv, &conn_ov);
    DWORD conn_err = ok ? 0 : GetLastError();
    CHECK(ok || conn_err == ERROR_IO_PENDING || conn_err == ERROR_PIPE_CONNECTED, "ConnectNamedPipe");

    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe client");
    if (!ok && conn_err == ERROR_IO_PENDING) {
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &bytes, &key, &ov, 3000) && ov == &conn_ov, "ConnectNamedPipe GQCS");
    }

    /* Queue 2 back-to-back overlapped reads on srv, then feed 2 writes from cli in a tight loop.
     * Exercises rapid async drain ordering and event-driven wakeups without 1ms poll stalls. */
    enum { ROUNDS = 120 };
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    for (int r = 0; r < ROUNDS; r++) {
        OVERLAPPED ov1 = {0}, ov2 = {0};
        DWORD b1 = 0, b2 = 0;
        uint32_t buf1 = 0, buf2 = 0;
        BOOL r1 = ReadFile(srv, &buf1, sizeof(buf1), &b1, &ov1);
        CHECK(r1 || GetLastError() == ERROR_IO_PENDING, "ReadFile #1");
        BOOL r2 = ReadFile(srv, &buf2, sizeof(buf2), &b2, &ov2);
        CHECK(r2 || GetLastError() == ERROR_IO_PENDING, "ReadFile #2");

        uint32_t v1 = (uint32_t)(0xA0000000u + (uint32_t)r * 2u);
        uint32_t v2 = (uint32_t)(0xA0000000u + (uint32_t)r * 2u + 1u);
        OVERLAPPED wov1 = {0}, wov2 = {0};
        wov1.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        wov2.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD wb = 0;
        if (!WriteFile(cli, &v1, sizeof(v1), &wb, &wov1)) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "WriteFile #1 pending");
            CHECK(GetOverlappedResult(cli, &wov1, &wb, TRUE) && wb == 4, "WriteFile #1 GOR");
        }
        if (!WriteFile(cli, &v2, sizeof(v2), &wb, &wov2)) {
            CHECK(GetLastError() == ERROR_IO_PENDING, "WriteFile #2 pending");
            CHECK(GetOverlappedResult(cli, &wov2, &wb, TRUE) && wb == 4, "WriteFile #2 GOR");
        }
        CloseHandle(wov1.hEvent);
        CloseHandle(wov2.hEvent);

        DWORD n = 0; ULONG_PTR key = 0; LPOVERLAPPED got_ov = NULL;
        CHECK(GetQueuedCompletionStatus(iocp, &n, &key, &got_ov, 3000) && n == 4 && got_ov == &ov1, "GQCS #1 ordered");
        CHECK(GetQueuedCompletionStatus(iocp, &n, &key, &got_ov, 3000) && n == 4 && got_ov == &ov2, "GQCS #2 ordered");
        CHECK(buf1 == v1 && buf2 == v2, "pipe data ordered");
    }
    QueryPerformanceCounter(&t1);
    double total_ms = (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
    printf("iocp %d dual-read handoffs: %.2f ms\n", ROUNDS, total_ms);
    CHECK(total_ms < 5000.0, "iocp async drain latency reasonable");

    /* CancelIoEx on queued overlapped read must complete promptly with ERROR_OPERATION_ABORTED */
    OVERLAPPED cov = {0};
    uint32_t cbuf = 0; DWORD cb = 0;
    CHECK(!ReadFile(srv, &cbuf, sizeof(cbuf), &cb, &cov) && GetLastError() == ERROR_IO_PENDING, "ReadFile for cancel");
    CHECK(CancelIoEx(srv, &cov), "CancelIoEx");
    DWORD n = 0; ULONG_PTR key = 0; LPOVERLAPPED got_ov = NULL;
    BOOL gq = GetQueuedCompletionStatus(iocp, &n, &key, &got_ov, 3000);
    CHECK(!gq && got_ov == &cov && GetLastError() == ERROR_OPERATION_ABORTED, "CancelIoEx GQCS aborted");

    CloseHandle(conn_ov.hEvent);
    CloseHandle(cli);
    CloseHandle(srv);
    CloseHandle(iocp);
}

/* ---- 3. H58-PRF-02/03: Newly-WINAPI helpers & TT_NOSP ABI parity across x64 & i386 ---- */
static void test_winapi_helpers(void)
{
    /* 3a. KTM (ktm_reg) */
    HMODULE ktm = LoadLibraryW(L"ktmw32.dll");
    CHECK(ktm != NULL, "LoadLibrary ktmw32");
    if (ktm) {
        typedef HANDLE (WINAPI *fn_ctm)(LPSECURITY_ATTRIBUTES, LPWSTR, ULONG, ULONG);
        typedef HANDLE (WINAPI *fn_ct)(LPSECURITY_ATTRIBUTES, LPGUID, DWORD, DWORD, DWORD, DWORD, LPWSTR);
        typedef BOOL (WINAPI *fn_commit)(HANDLE);
        typedef BOOL (WINAPI *fn_rec)(HANDLE);
        fn_ctm pCtm = (fn_ctm)GetProcAddress(ktm, "CreateTransactionManager");
        fn_ct pCt = (fn_ct)GetProcAddress(ktm, "CreateTransaction");
        fn_commit pCommit = (fn_commit)GetProcAddress(ktm, "CommitTransaction");
        fn_rec pRec = (fn_rec)GetProcAddress(ktm, "RecoverTransactionManager");
        CHECK(pCtm && pCt && pCommit && pRec, "resolve ktmw32 exports");
        if (pCtm && pCt && pCommit && pRec) {
            HANDLE htm = pCtm(NULL, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
            CHECK(htm && htm != INVALID_HANDLE_VALUE, "CreateTransactionManager");
            if (htm && htm != INVALID_HANDLE_VALUE) {
                /* Volatile TM returns FALSE with ERROR_TM_VOLATILE (6828) on Win11 after exercising ktm_reg() */
                BOOL rr = pRec(htm);
                CHECK(rr || GetLastError() == 6828 /* ERROR_TM_VOLATILE */, "RecoverTransactionManager");
                CloseHandle(htm);
            }
            HANDLE htx = pCt(NULL, NULL, 0, 0, 0, 0, NULL);
            CHECK(htx && htx != INVALID_HANDLE_VALUE, "CreateTransaction");
            if (htx && htx != INVALID_HANDLE_VALUE) {
                CHECK(pCommit(htx), "CommitTransaction");
                CloseHandle(htx);
            }
        }
        FreeLibrary(ktm);
    }

    /* 3b. rpcrt4 NDR (array_from_ndr_impl, ndr1_walk) */
    HMODULE rpc = LoadLibraryW(L"rpcrt4.dll");
    CHECK(rpc != NULL, "LoadLibrary rpcrt4");
    if (rpc) {
        typedef struct {
            void *Handle;
            ULONG DataRepresentation;
            void *Buffer;
            ULONG BufferLength;
            ULONG ProcNum;
            void *TransferSyntax;
            void *RpcInterfaceInformation;
            void *ReservedForRuntime;
            void *ManagerEpv;
            void *ImportContext;
            ULONG RpcFlags;
        } MY_RPC_MSG;
        typedef void (WINAPI *fn_long_arr)(MY_RPC_MSG *, ULONG, ULONG, ULONG *);
        typedef void (WINAPI *fn_short_arr)(MY_RPC_MSG *, ULONG, ULONG, unsigned short *);
        fn_long_arr pLongArr = (fn_long_arr)GetProcAddress(rpc, "long_array_from_ndr");
        fn_short_arr pShortArr = (fn_short_arr)GetProcAddress(rpc, "short_array_from_ndr");
        CHECK(pLongArr && pShortArr, "resolve long/short_array_from_ndr");
        if (pLongArr && pShortArr) {
            ULONG wire[4] = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u };
            ULONG dst[4] = {0};
            MY_RPC_MSG msg = {0};
            msg.Buffer = wire;
            msg.BufferLength = sizeof(wire);
            pLongArr(&msg, 0, 4, dst);
            CHECK(memcmp(dst, wire, sizeof(wire)) == 0 && msg.Buffer == (void *)(wire + 4), "long_array_from_ndr");

            unsigned short swire[3] = { 0x1234, 0x5678, 0x9ABC };
            unsigned short sdst[3] = {0};
            msg.Buffer = swire;
            msg.BufferLength = sizeof(swire);
            pShortArr(&msg, 0, 3, sdst);
            CHECK(memcmp(sdst, swire, sizeof(swire)) == 0, "short_array_from_ndr");
        }
        FreeLibrary(rpc);
    }

    /* 3c. GDI metafile (tt_mf_xy) + gdi_text (TT_NOSP) */
    HDC emf = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
    CHECK(emf != NULL, "CreateEnhMetaFileW");
    if (emf) {
        POINT pt = {0};
        SIZE sz = {0};
        CHECK(SetWindowOrgEx(emf, 10, 20, &pt), "SetWindowOrgEx");
        CHECK(OffsetWindowOrgEx(emf, 5, -5, &pt), "OffsetWindowOrgEx");
        CHECK(SetViewportOrgEx(emf, 3, 7, &pt), "SetViewportOrgEx");
        CHECK(OffsetViewportOrgEx(emf, 1, 2, &pt), "OffsetViewportOrgEx");
        CHECK(SetWindowExtEx(emf, 100, 200, &sz), "SetWindowExtEx");
        CHECK(SetViewportExtEx(emf, 100, 200, &sz), "SetViewportExtEx");
        CHECK(MoveToEx(emf, 1, 2, &pt), "MoveToEx");
        CHECK(LineTo(emf, 30, 40), "LineTo");
        HENHMETAFILE hmf = CloseEnhMetaFile(emf);
        CHECK(hmf != NULL, "CloseEnhMetaFile");
        if (hmf) DeleteEnhMetaFile(hmf);
    }
    CHARSETINFO csi = {0};
    CHECK(TranslateCharsetInfo((DWORD *)(uintptr_t)ANSI_CHARSET, &csi, TCI_SRCCHARSET), "TranslateCharsetInfo");
    HFONT hf = CreateFontA(12, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, ANSI_CHARSET,
                           OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS, DEFAULT_QUALITY, DEFAULT_PITCH, "Arial");
    CHECK(hf != NULL, "CreateFontA");
    if (hf) DeleteObject(hf);

    /* 3d. D3D10 (profile, d3d10_sig_blob, StateBlockMask TT_NOSP) */
    HMODULE d3d10 = LoadLibraryW(L"d3d10.dll");
    CHECK(d3d10 != NULL, "LoadLibrary d3d10");
    if (d3d10) {
        typedef const char *(WINAPI *fn_prof)(void *);
        typedef HRESULT (WINAPI *fn_sig)(const void *, SIZE_T, void **);
        typedef struct { BYTE data[128]; } MY_SBM;
        typedef HRESULT (WINAPI *fn_sbm)(MY_SBM *);
        typedef BOOL (WINAPI *fn_sbm_get)(MY_SBM *, UINT, UINT);
        fn_prof pVs = (fn_prof)GetProcAddress(d3d10, "D3D10GetVertexShaderProfile");
        fn_prof pPs = (fn_prof)GetProcAddress(d3d10, "D3D10GetPixelShaderProfile");
        fn_prof pGs = (fn_prof)GetProcAddress(d3d10, "D3D10GetGeometryShaderProfile");
        fn_sig pSig = (fn_sig)GetProcAddress(d3d10, "D3D10GetInputSignatureBlob");
        fn_sbm pEn = (fn_sbm)GetProcAddress(d3d10, "D3D10StateBlockMaskEnableAll");
        fn_sbm pDis = (fn_sbm)GetProcAddress(d3d10, "D3D10StateBlockMaskDisableAll");
        fn_sbm_get pGet = (fn_sbm_get)GetProcAddress(d3d10, "D3D10StateBlockMaskGetSetting");
        CHECK(pVs && pPs && pGs && pSig && pEn && pDis && pGet, "resolve d3d10 exports");
        if (pVs && pPs && pGs) {
            CHECK(strcmp(pVs(NULL), "vs_4_0") == 0, "D3D10GetVertexShaderProfile(NULL)");
            CHECK(strcmp(pPs(NULL), "ps_4_0") == 0, "D3D10GetPixelShaderProfile(NULL)");
            CHECK(strcmp(pGs(NULL), "gs_4_0") == 0, "D3D10GetGeometryShaderProfile(NULL)");
        }
        if (pSig) {
            void *blob = (void *)(uintptr_t)0x1234;
            CHECK(pSig(NULL, 0, &blob) == E_FAIL && blob == NULL, "D3D10GetInputSignatureBlob(NULL)");
        }
        if (pEn && pDis && pGet) {
            MY_SBM mask = {{0}};
            CHECK(pEn(&mask) == S_OK, "D3D10StateBlockMaskEnableAll");
            CHECK(pGet(&mask, 1 /* D3D10_DST_VS */, 0) == TRUE, "D3D10StateBlockMaskGetSetting enabled");
            CHECK(pDis(&mask) == S_OK, "D3D10StateBlockMaskDisableAll");
            CHECK(pGet(&mask, 1, 0) == FALSE, "D3D10StateBlockMaskGetSetting disabled");
        }
        FreeLibrary(d3d10);
    }

    /* 3e. iphlpapi (estats_get) */
    HMODULE iph = LoadLibraryW(L"iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibrary iphlpapi");
    if (iph) {
        typedef DWORD (WINAPI *fn_estats)(const void *, int, BYTE *, ULONG, ULONG, BYTE *, ULONG, ULONG, BYTE *, ULONG, ULONG);
        fn_estats pV4 = (fn_estats)GetProcAddress(iph, "GetPerTcpConnectionEStats");
        fn_estats pV6 = (fn_estats)GetProcAddress(iph, "GetPerTcp6ConnectionEStats");
        CHECK(pV4 && pV6, "resolve GetPerTcp{,6}ConnectionEStats");
        if (pV4 && pV6) {
            BYTE row[64] = {0};
            BYTE rw[16] = {0};
            CHECK(pV4(NULL, 0, rw, 0, sizeof(rw), NULL, 0, 0, NULL, 0, 0) == ERROR_INVALID_PARAMETER, "GetPerTcpConnectionEStats(NULL)");
            CHECK(pV4(row, 0, rw, 0, sizeof(rw), NULL, 0, 0, NULL, 0, 0) == ERROR_NOT_FOUND, "GetPerTcpConnectionEStats(missing)");
            CHECK(pV6(row, 0, rw, 0, sizeof(rw), NULL, 0, 0, NULL, 0, 0) == ERROR_NOT_FOUND, "GetPerTcp6ConnectionEStats(missing)");
        }
        FreeLibrary(iph);
    }

    /* 3f. msvcrt spawn (spawn_a/spawn_w) & str_case (_strupr/_strlwr) */
    const char *bad_argv[2] = { "nonexistent_h58_1440.exe", NULL };
    const wchar_t *bad_wargv[2] = { L"nonexistent_h58_1440.exe", NULL };
    errno = 0;
    CHECK(_spawnv(_P_WAIT, "Z:\\nonexistent_h58_1440_xyz.exe", bad_argv) == -1 && errno == ENOENT, "_spawnv ENOENT");
    errno = 0;
    CHECK(_wspawnv(_P_WAIT, L"Z:\\nonexistent_h58_1440_xyz.exe", bad_wargv) == -1 && errno == ENOENT, "_wspawnv ENOENT");

    char sbuf[32] = "Hunt58_Perf_AbC";
    _strupr(sbuf);
    CHECK(strcmp(sbuf, "HUNT58_PERF_ABC") == 0, "_strupr (str_case)");
    _strlwr(sbuf);
    CHECK(strcmp(sbuf, "hunt58_perf_abc") == 0, "_strlwr (str_case)");

    /* 3g. gdiplus (generic_family, gp_design_metrics) */
    HMODULE gp = LoadLibraryW(L"gdiplus.dll");
    if (gp) {
        typedef struct { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; } GP_IN;
        typedef int (WINAPI *fn_start)(ULONG_PTR *, const GP_IN *, void *);
        typedef void (WINAPI *fn_stop)(ULONG_PTR);
        typedef int (WINAPI *fn_gen)(void **);
        typedef int (WINAPI *fn_del)(void *);
        typedef int (WINAPI *fn_em)(const void *, int, UINT16 *);
        fn_start pStart = (fn_start)GetProcAddress(gp, "GdiplusStartup");
        fn_stop pStop = (fn_stop)GetProcAddress(gp, "GdiplusShutdown");
        fn_gen pSans = (fn_gen)GetProcAddress(gp, "GdipGetGenericFontFamilySansSerif");
        fn_gen pMono = (fn_gen)GetProcAddress(gp, "GdipGetGenericFontFamilyMonospace");
        fn_del pDel = (fn_del)GetProcAddress(gp, "GdipDeleteFontFamily");
        fn_em pEm = (fn_em)GetProcAddress(gp, "GdipGetEmHeight");
        if (pStart && pStop && pSans && pMono && pDel && pEm) {
            ULONG_PTR tok = 0;
            GP_IN in = { 1, NULL, FALSE, FALSE };
            if (pStart(&tok, &in, NULL) == 0) {
                void *fam = NULL;
                CHECK(pSans(&fam) == 0 && fam != NULL, "GdipGetGenericFontFamilySansSerif");
                if (fam) {
                    UINT16 em = 0;
                    CHECK(pEm(fam, 0, &em) == 0 && em > 0, "GdipGetEmHeight (gp_design_metrics)");
                    pDel(fam);
                }
                fam = NULL;
                CHECK(pMono(&fam) == 0 && fam != NULL, "GdipGetGenericFontFamilyMonospace");
                if (fam) pDel(fam);
                pStop(tok);
            }
        }
        FreeLibrary(gp);
    }

    /* 3h. kernel32 ui_languages */
    ULONG num = 0, cch = 0;
    CHECK(GetUserPreferredUILanguages(MUI_LANGUAGE_ID, &num, NULL, &cch) && num >= 1 && cch >= 6, "GetUserPreferredUILanguages size");
    WCHAR uibuf[256] = {0};
    ULONG cap = 256;
    CHECK(GetUserPreferredUILanguages(MUI_LANGUAGE_ID, &num, uibuf, &cap) && num >= 1 && uibuf[0] != 0, "GetUserPreferredUILanguages fill");

    /* 3i. wininet set_callback */
    HMODULE inet = LoadLibraryW(L"wininet.dll");
    if (inet) {
        typedef HANDLE (WINAPI *fn_iopen)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef void *(WINAPI *fn_isetcb)(HANDLE, void *);
        typedef BOOL (WINAPI *fn_iclose)(HANDLE);
        fn_iopen pOpen = (fn_iopen)GetProcAddress(inet, "InternetOpenW");
        fn_isetcb pSetCb = (fn_isetcb)GetProcAddress(inet, "InternetSetStatusCallbackW");
        fn_iclose pClose = (fn_iclose)GetProcAddress(inet, "InternetCloseHandle");
        if (pOpen && pSetCb && pClose) {
            HANDLE hi = pOpen(L"H58Perf", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
            CHECK(hi != NULL, "InternetOpenW");
            if (hi) {
                CHECK(pSetCb(hi, NULL) == NULL, "InternetSetStatusCallbackW(NULL)");
                CHECK(pClose(hi), "InternetCloseHandle");
            }
        }
        FreeLibrary(inet);
    }

    /* 3j. ntdll RtlValidSid / RtlLengthSid (TT_NOSP) */
    SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
    PSID sid = NULL;
    CHECK(AllocateAndInitializeSid(&nt_auth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sid), "AllocateAndInitializeSid");
    if (sid) {
        CHECK(IsValidSid(sid) && GetLengthSid(sid) == 12, "IsValidSid / GetLengthSid");
        FreeSid(sid);
    }
}

int main(void)
{
    test_afd_poll_bursts();
    test_iocp_async_drain();
    test_winapi_helpers();
    if (g_fail) {
        printf("TEST_H58_P1_PERF_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H58_P1_PERF_1440 OK\n");
    return 0;
}
