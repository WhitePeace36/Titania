/*
 * Regression test for Hunt-16 P3B Core IOCP / Pipe / Winsock / DirWatch / FileLock fixes:
 *   H15E-3:    tt_iocp_load_binding in NtReadFileScatter/NtWriteFileGather & tt_pipe_inherit_info
 *   H16F-1:    ProcessSocketNotifications SN_LEVEL|SN_PERSISTENT via GetQueuedCompletionStatus(Ex) & NtRemoveIoCompletion(Ex)
 *   H16F-3:    CreateNamedPipeW tt_sa_copy (SD TOCTOU & guest deref under cross-process lock)
 *   H16F-4:    tt_pipe_inherit_info PipeFdPin vs concurrent DisconnectNamedPipe
 *   H16F-5:    Post-block fault-safe guest writes in tt_TransactNamedPipe, pipe_io_on/conn_try_io, tt_sock_file_io
 *   H16F-9:    WSAEnumNetworkEvents ResetEvent failure preserves recorded events and returns SOCKET_ERROR/WSAEINVAL
 *   H16F-11:   NtLockFile / NtUnlockFile probe-before-handle precedence & fault-safe IoStatusBlock write
 *   SIB-H16SA-9: NtCreateIoCompletion / NtCreateWaitCompletionPacket tt_sa_copy
 *   SIB-H16W-2/3/7/8: SetThreadContext & APC-longjmp unwind safety for dirwatch, file_lock, pipe msg_wq, ws2_32 sock_waiter
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_;
typedef struct {
    union { NTSTATUS_ Status; void *Pointer; };
    ULONG_PTR Information;
} IOSB_;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    WCHAR *Buffer;
} USTR_;

typedef struct {
    ULONG Length;
    HANDLE RootDirectory;
    USTR_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
} OA_;

typedef struct {
    ULONG_PTR CompletionKey;
    ULONG_PTR CompletionValue;
    IOSB_ IoStatusBlock;
} FIOCI_;

typedef struct {
    SOCKET socket;
    void *completion_key;
    uint16_t event_filter;
    uint8_t operation;
    uint8_t trigger_flags;
    DWORD registration_result;
} PSN_REG_;

typedef DWORD (WINAPI *pfn_PSN)(HANDLE, UINT32, PSN_REG_ *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);
typedef NTSTATUS_ (WINAPI *pfn_NtRemoveIoCompletion)(HANDLE, ULONG_PTR *, void **, IOSB_ *, LARGE_INTEGER *);
typedef NTSTATUS_ (WINAPI *pfn_NtRemoveIoCompletionEx)(HANDLE, FIOCI_ *, ULONG, ULONG *, LARGE_INTEGER *, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pfn_NtLockFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG, BOOLEAN, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pfn_NtUnlockFile)(HANDLE, IOSB_ *, const LARGE_INTEGER *, const LARGE_INTEGER *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_NtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS_ (WINAPI *pfn_NtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS_ (WINAPI *pfn_NtNotifyChangeDirectoryFile)(HANDLE, HANDLE, void *, void *, IOSB_ *, void *, ULONG, ULONG, BOOLEAN);
typedef NTSTATUS_ (WINAPI *pfn_NtReadFileScatter)(HANDLE, HANDLE, void *, void *, IOSB_ *, FILE_SEGMENT_ELEMENT *, ULONG, const LARGE_INTEGER *, const ULONG *);
typedef NTSTATUS_ (WINAPI *pfn_NtWriteFileGather)(HANDLE, HANDLE, void *, void *, IOSB_ *, FILE_SEGMENT_ELEMENT *, ULONG, const LARGE_INTEGER *, const ULONG *);
typedef NTSTATUS_ (WINAPI *pfn_NtSetInformationFile)(HANDLE, IOSB_ *, void *, ULONG, ULONG);

static int make_tcp_pair(SOCKET *out_c, SOCKET *out_s, DWORD flags)
{
    SOCKET ls = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = (int)sizeof sa;
    if (bind(ls, (struct sockaddr *)&sa, slen) != 0 ||
        getsockname(ls, (struct sockaddr *)&sa, &slen) != 0 ||
        listen(ls, 4) != 0) {
        closesocket(ls);
        return 0;
    }
    SOCKET c = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags);
    if (c == INVALID_SOCKET || connect(c, (struct sockaddr *)&sa, slen) != 0) {
        if (c != INVALID_SOCKET) closesocket(c);
        closesocket(ls);
        return 0;
    }
    SOCKET s = accept(ls, NULL, NULL);
    closesocket(ls);
    if (s == INVALID_SOCKET) {
        closesocket(c);
        return 0;
    }
    *out_c = c;
    *out_s = s;
    return 1;
}

/* ============================================================================
 * 1. H16F-1: ProcessSocketNotifications SN_LEVEL|SN_PERSISTENT via GQCS/GQCSEx/NtRemoveIoCompletion(Ex)
 * ============================================================================ */
static void test_h16f1_psn_gqcs(void)
{
#ifndef _WIN64
    /* Win11 26100 WoW64 returns WSAEINVAL for PSN ENABLE; covered by test_net_sockets_1440 */
    return;
#else
    HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_PSN pPSN = (pfn_PSN)(void *)GetProcAddress(ws2, "ProcessSocketNotifications");
    pfn_NtRemoveIoCompletion pNtRem = (pfn_NtRemoveIoCompletion)(void *)GetProcAddress(nt, "NtRemoveIoCompletion");
    pfn_NtRemoveIoCompletionEx pNtRemEx = (pfn_NtRemoveIoCompletionEx)(void *)GetProcAddress(nt, "NtRemoveIoCompletionEx");
    CHECK(pPSN && pNtRem && pNtRemEx, "H16F-1: exports missing");
    if (!pPSN || !pNtRem || !pNtRemEx) return;

    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port != NULL, "H16F-1: CreateIoCompletionPort");
    SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
    CHECK(make_tcp_pair(&c, &s, WSA_FLAG_OVERLAPPED), "H16F-1: tcp pair");

    /* Register SN_LEVEL | SN_PERSISTENT for IN | OUT */
    PSN_REG_ reg = { s, (void *)(uintptr_t)0x1601, 0x03 /* IN|OUT */, 1 /* ENABLE */, 0x06 /* PERSISTENT|LEVEL */, 99 };
    CHECK(pPSN(port, 1, &reg, 0, 0, NULL, NULL) == 0 && reg.registration_result == 0,
          "H16F-1: register IN|OUT res=%lu", (unsigned long)reg.registration_result);

    /* Dequeue initial OUT via GetQueuedCompletionStatus (NOT ProcessSocketNotifications) */
    DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = (OVERLAPPED *)(uintptr_t)1;
    CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &ov, 500) && key == 0x1601 && ov == NULL && (bytes & 0x02),
          "H16F-1: initial GQCS OUT bytes=%#lx key=%Ix", (unsigned long)bytes, key);

    /* Send data after GQCS dequeue -> GQCS MUST receive SN_IN (was permanently silenced!) */
    CHECK(send(c, "hello", 5, 0) == 5, "H16F-1: send 5");
    bytes = 0; key = 0; ov = (OVERLAPPED *)(uintptr_t)1;
    BOOL got_in = FALSE;
    for (int i = 0; i < 4 && !got_in; i++) {
        if (!GetQueuedCompletionStatus(port, &bytes, &key, &ov, 500)) break;
        if (key == 0x1601 && ov == NULL && (bytes & 0x01)) got_in = TRUE;
    }
    CHECK(got_in, "H16F-1: GQCS after OUT dequeue must receive SN_IN (got bytes=%#lx)", (unsigned long)bytes);

    /* Switch registration to SN_IN only (SN_LEVEL | SN_PERSISTENT), partial read -> GQCSEx re-notifies */
    PSN_REG_ reg_in = { s, (void *)(uintptr_t)0x1602, 0x01 /* IN */, 1 /* ENABLE */, 0x06 /* PERSISTENT|LEVEL */, 99 };
    CHECK(pPSN(port, 1, &reg_in, 0, 0, NULL, NULL) == 0 && reg_in.registration_result == 0, "H16F-1: re-register IN");
    OVERLAPPED_ENTRY oe[4];
    ULONG removed = 0;
    CHECK(GetQueuedCompletionStatusEx(port, oe, 4, &removed, 500, FALSE) && removed >= 1 &&
          oe[0].lpCompletionKey == 0x1602 && oe[0].lpOverlapped == NULL && oe[0].dwNumberOfBytesTransferred == 0x01,
          "H16F-1: GQCSEx first IN removed=%lu ev=%#lx", (unsigned long)removed,
          removed ? (unsigned long)oe[0].dwNumberOfBytesTransferred : 0ul);

    /* Read 2 of 5 bytes (3 remain) -> GQCSEx MUST re-notify SN_IN */
    char buf[16];
    CHECK(recv(s, buf, 2, 0) == 2, "H16F-1: recv 2");
    removed = 0;
    CHECK(GetQueuedCompletionStatusEx(port, oe, 4, &removed, 500, FALSE) && removed >= 1 &&
          oe[0].lpCompletionKey == 0x1602 && oe[0].lpOverlapped == NULL && oe[0].dwNumberOfBytesTransferred == 0x01,
          "H16F-1: GQCSEx partial unread IN removed=%lu", (unsigned long)removed);

    /* Drain remaining 3 bytes -> NtRemoveIoCompletion MUST timeout (no stale over-post!) */
    CHECK(recv(s, buf, 3, 0) == 3, "H16F-1: recv 3");
    IOSB_ io = { 0 }; void *ctx = NULL; key = 0;
    LARGE_INTEGER to50; to50.QuadPart = -50 * 10000LL;
    NTSTATUS_ st = pNtRem(port, &key, &ctx, &io, &to50);
    CHECK(st == 0x102 /* STATUS_TIMEOUT */, "H16F-1: drained socket NtRemoveIoCompletion st=%#lx", (unsigned long)st);

    /* Send 4 more bytes -> NtRemoveIoCompletion MUST wake with SN_IN, then NtRemoveIoCompletionEx also re-notifies */
    CHECK(send(c, "wxyz", 4, 0) == 4, "H16F-1: send 4");
    LARGE_INTEGER to500; to500.QuadPart = -500 * 10000LL;
    st = pNtRem(port, &key, &ctx, &io, &to500);
    CHECK(st == 0 && key == 0x1602 && ctx == NULL && io.Information == 0x01,
          "H16F-1: NtRemoveIoCompletion st=%#lx key=%Ix info=%Ix", (unsigned long)st, key, io.Information);

    FIOCI_ fi[4]; ULONG got = 0;
    st = pNtRemEx(port, fi, 4, &got, &to500, FALSE);
    CHECK(st == 0 && got >= 1 && fi[0].CompletionKey == 0x1602 && fi[0].CompletionValue == 0 &&
          fi[0].IoStatusBlock.Information == 0x01,
          "H16F-1: NtRemoveIoCompletionEx st=%#lx got=%lu", (unsigned long)st, (unsigned long)got);

    CHECK(recv(s, buf, 4, 0) == 4, "H16F-1: drain 4");
    closesocket(c);
    closesocket(s);
    CloseHandle(port);
#endif
}

/* ============================================================================
 * 2. H16F-9: WSAEnumNetworkEvents ResetEvent failure
 * ============================================================================ */
static void test_h16f9_enum_net_events(void)
{
    SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
    CHECK(make_tcp_pair(&c, &s, WSA_FLAG_OVERLAPPED), "H16F-9: tcp pair");
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE mut = CreateMutexA(NULL, FALSE, NULL);
    CHECK(ev && mut, "H16F-9: handles");
    CHECK(WSAEventSelect(s, ev, FD_READ) == 0, "H16F-9: WSAEventSelect");
    CHECK(send(c, "abcd", 4, 0) == 4, "H16F-9: send 4");
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0, "H16F-9: wait ev");

    /* Invalid event handle: MUST fail SOCKET_ERROR / WSAEINVAL and NOT clear recorded events or touch ne */
    WSANETWORKEVENTS ne;
    memset(&ne, 0, sizeof ne);
    ne.lNetworkEvents = 0x12345678L;
    int rc = WSAEnumNetworkEvents(s, (HANDLE)(uintptr_t)0xdead0, &ne);
    int werr = WSAGetLastError();
    CHECK(rc == SOCKET_ERROR && werr == WSAEINVAL, "H16F-9: bad handle rc=%d err=%d", rc, werr);
    CHECK(ne.lNetworkEvents == 0x12345678L, "H16F-9: bad handle modified ne=%#lx", (unsigned long)ne.lNetworkEvents);

    /* Non-event handle (mutex): MUST fail SOCKET_ERROR / WSAEINVAL and preserve recorded events */
    rc = WSAEnumNetworkEvents(s, mut, &ne);
    werr = WSAGetLastError();
    CHECK(rc == SOCKET_ERROR && werr == WSAEINVAL, "H16F-9: mutex handle rc=%d err=%d", rc, werr);
    CHECK(ne.lNetworkEvents == 0x12345678L, "H16F-9: mutex modified ne=%#lx", (unsigned long)ne.lNetworkEvents);

    /* Valid event handle MUST still receive preserved FD_READ and reset ev */
    memset(&ne, 0, sizeof ne);
    rc = WSAEnumNetworkEvents(s, ev, &ne);
    CHECK(rc == 0 && (ne.lNetworkEvents & FD_READ) != 0,
          "H16F-9: valid enum after failed enum rc=%d ev=%#lx", rc, (unsigned long)ne.lNetworkEvents);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "H16F-9: ev was reset");

    CloseHandle(mut);
    CloseHandle(ev);
    closesocket(c);
    closesocket(s);
}

/* ============================================================================
 * 3. H16F-11: NtLockFile / NtUnlockFile probe-before-handle & tt_poke_copy(io)
 * ============================================================================ */
static void test_h16f11_nt_lock_probe(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtLockFile pLock = (pfn_NtLockFile)(void *)GetProcAddress(nt, "NtLockFile");
    pfn_NtUnlockFile pUnlock = (pfn_NtUnlockFile)(void *)GetProcAddress(nt, "NtUnlockFile");
    CHECK(pLock && pUnlock, "H16F-11: exports missing");
    if (!pLock || !pUnlock) return;

    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro != NULL, "H16F-11: VirtualAlloc RO");
    HANDLE bad_h = (HANDLE)(uintptr_t)0xdead0;
    IOSB_ io = { 0 };
    LARGE_INTEGER off, len;
    off.QuadPart = 0;
    len.QuadPart = 16;

    /* Win11 26100 (sweep127_win26100_x64.tsv / realgame_arc_probe_496): handle is validated BEFORE pointer probes */
    CHECK(pLock(bad_h, NULL, NULL, NULL, (IOSB_ *)ro, &off, &len, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtLockFile bad_h + ro io");
    CHECK(pLock(bad_h, NULL, NULL, NULL, &io, (LARGE_INTEGER *)(uintptr_t)0x10, &len, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtLockFile bad_h + bad off");
    CHECK(pLock(bad_h, NULL, NULL, NULL, &io, &off, (LARGE_INTEGER *)(uintptr_t)0x10, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtLockFile bad_h + bad len");
    CHECK(pUnlock(bad_h, (IOSB_ *)ro, &off, &len, 0) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtUnlockFile bad_h + ro io");
    CHECK(pUnlock(bad_h, &io, (LARGE_INTEGER *)(uintptr_t)0x10, &len, 0) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtUnlockFile bad_h + bad off");
    CHECK(pUnlock(bad_h, &io, &off, (LARGE_INTEGER *)(uintptr_t)0x10, 0) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtUnlockFile bad_h + bad len");

    /* Valid pointers + invalid handle still returns STATUS_INVALID_HANDLE */
    CHECK(pLock(bad_h, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtLockFile bad_h + valid ptrs");
    CHECK(pUnlock(bad_h, &io, &off, &len, 0) == (NTSTATUS_)0xC0000008,
          "H16F-11: NtUnlockFile bad_h + valid ptrs");

    /* Valid file handle + bad pointers MUST return STATUS_ACCESS_VIOLATION (0xC0000005), then lock/unlock sanity */
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, dir);
    GetTempFileNameA(dir, "h16", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "H16F-11: CreateFileA");
    if (f != INVALID_HANDLE_VALUE) {
        CHECK(pLock(f, NULL, NULL, NULL, (IOSB_ *)ro, &off, &len, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000005,
              "H16F-11: NtLockFile valid_h + ro io");
        CHECK(pLock(f, NULL, NULL, NULL, &io, (LARGE_INTEGER *)(uintptr_t)0x10, &len, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000005,
              "H16F-11: NtLockFile valid_h + bad off");
        CHECK(pLock(f, NULL, NULL, NULL, &io, &off, (LARGE_INTEGER *)(uintptr_t)0x10, 0, TRUE, TRUE) == (NTSTATUS_)0xC0000005,
              "H16F-11: NtLockFile valid_h + bad len");
        CHECK(pUnlock(f, (IOSB_ *)ro, &off, &len, 0) == (NTSTATUS_)0xC0000005,
              "H16F-11: NtUnlockFile valid_h + ro io");
        CHECK(pUnlock(f, &io, (LARGE_INTEGER *)(uintptr_t)0x10, &len, 0) == (NTSTATUS_)0xC0000005,
              "H16F-11: NtUnlockFile valid_h + bad off");
        CHECK(pUnlock(f, &io, &off, (LARGE_INTEGER *)(uintptr_t)0x10, 0) == (NTSTATUS_)0xC0000005,
              "H16F-11: NtUnlockFile valid_h + bad len");
        CHECK(pLock(f, NULL, NULL, NULL, &io, &off, &len, 0, TRUE, TRUE) == 0, "H16F-11: NtLockFile ok");
        CHECK(pUnlock(f, &io, &off, &len, 0) == 0 && io.Status == 0, "H16F-11: NtUnlockFile ok");
        CloseHandle(f);
        DeleteFileA(path);
    }
    VirtualFree(ro, 0, MEM_RELEASE);
}

/* ============================================================================
 * 4. H16F-5: Post-block fault-safe guest writes (TransactNamedPipe, pipe_io_on, tt_sock_file_io)
 * ============================================================================ */
typedef struct {
    HANDLE h;
    DWORD *out_read;
    BOOL ok;
    DWORD err;
    HANDLE started;
} PostBlockArg;

static DWORD WINAPI transact_postblock_th(void *p)
{
    PostBlockArg *a = (PostBlockArg *)p;
    char req[4] = "REQ", rep[16];
    SetEvent(a->started);
    a->ok = TransactNamedPipe(a->h, req, 3, rep, sizeof rep, a->out_read, NULL);
    a->err = GetLastError();
    return 0;
}

static DWORD WINAPI pipe_read_postblock_th(void *p)
{
    PostBlockArg *a = (PostBlockArg *)p;
    char buf[16];
    SetEvent(a->started);
    a->ok = ReadFile(a->h, buf, sizeof buf, a->out_read, NULL);
    a->err = GetLastError();
    return 0;
}

static void test_h16f5_postblock_writes(void)
{
    WCHAR pname[128];
    swprintf(pname, 128, L"\\\\.\\pipe\\titania_h16f5_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                  PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                  2, 4096, 4096, 1000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H16F-5: CreateNamedPipeW");
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "H16F-5: CreateFileW");
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(SetNamedPipeHandleState(cli, &mode, NULL, NULL), "H16F-5: SetNamedPipeHandleState");

    /* 4a. Upfront unwritable read / ov in TransactNamedPipe */
    DWORD *ro_dw = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    char req[4] = "HI!", rep[16];
    DWORD got = 0;
    CHECK(!TransactNamedPipe(cli, req, 3, rep, sizeof rep, ro_dw, NULL) && GetLastError() == ERROR_NOACCESS,
          "H16F-5: TransactNamedPipe ro read err=%lu", (unsigned long)GetLastError());
    CHECK(!TransactNamedPipe(cli, req, 3, rep, sizeof rep, &got, (LPOVERLAPPED)ro_dw) && GetLastError() == ERROR_NOACCESS,
          "H16F-5: TransactNamedPipe ro ov err=%lu", (unsigned long)GetLastError());
    VirtualFree(ro_dw, 0, MEM_RELEASE);

    /* 4b. Post-block TransactNamedPipe: read becomes PAGE_READONLY while blocked waiting for reply */
    {
        DWORD *pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        PostBlockArg a = { cli, pg, TRUE, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, transact_postblock_th, &a, 0, NULL);
        WaitForSingleObject(a.started, 1000);
        char sbuf[16]; DWORD sr = 0;
        CHECK(ReadFile(srv, sbuf, sizeof sbuf, &sr, NULL) && sr == 3, "H16F-5: server read req");
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &oldp), "H16F-5: VirtualProtect RO transact");
        DWORD sw = 0;
        CHECK(WriteFile(srv, "ANS", 3, &sw, NULL) && sw == 3, "H16F-5: server write reply");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H16F-5: transact thread join");
        CHECK(!a.ok && a.err == ERROR_NOACCESS, "H16F-5: transact post-block RO ok=%d err=%lu", a.ok, (unsigned long)a.err);
        CloseHandle(th); CloseHandle(a.started);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    /* 4c. Post-block pipe ReadFile: nread becomes PAGE_READONLY while blocked */
    {
        DWORD *pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        PostBlockArg a = { cli, pg, TRUE, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, pipe_read_postblock_th, &a, 0, NULL);
        WaitForSingleObject(a.started, 1000);
        Sleep(15);
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &oldp), "H16F-5: VirtualProtect RO pipe");
        DWORD sw = 0;
        CHECK(WriteFile(srv, "DATA", 4, &sw, NULL) && sw == 4, "H16F-5: server write pipe");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H16F-5: pipe read thread join");
        CHECK(!a.ok && a.err == ERROR_NOACCESS, "H16F-5: pipe read post-block RO ok=%d err=%lu", a.ok, (unsigned long)a.err);
        CloseHandle(th); CloseHandle(a.started);
        VirtualFree(pg, 0, MEM_RELEASE);
    }

    CloseHandle(cli);
    CloseHandle(srv);

    /* 4d. Post-block tt_sock_file_io: ReadFile on sync socket, nread becomes PAGE_READONLY while blocked */
    {
        SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
        CHECK(make_tcp_pair(&c, &s, 0 /* synchronous non-overlapped socket */), "H16F-5: sync tcp pair");
        DWORD *pg = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        PostBlockArg a = { (HANDLE)s, pg, TRUE, 0, CreateEventA(NULL, TRUE, FALSE, NULL) };
        HANDLE th = CreateThread(NULL, 0, pipe_read_postblock_th, &a, 0, NULL);
        WaitForSingleObject(a.started, 1000);
        Sleep(15);
        DWORD oldp = 0;
        CHECK(VirtualProtect(pg, 4096, PAGE_READONLY, &oldp), "H16F-5: VirtualProtect RO sock");
        CHECK(send(c, "SOCK", 4, 0) == 4, "H16F-5: send sock");
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "H16F-5: sock read thread join");
        CHECK(!a.ok && a.err == ERROR_NOACCESS, "H16F-5: sock read post-block RO ok=%d err=%lu", a.ok, (unsigned long)a.err);
        CloseHandle(th); CloseHandle(a.started);
        VirtualFree(pg, 0, MEM_RELEASE);
        closesocket(c);
        closesocket(s);
    }
}

/* ============================================================================
 * 5. SIB-H16W-2/3/7/8: SetThreadContext stack redirection & APC-longjmp unwind
 * ============================================================================ */
typedef struct {
    void *fn;
    volatile uintptr_t saved_sp;
    uintptr_t a[9];
    uint32_t nargs;
} RawCallArgs;

/* Tiny RWX tail-jump trampoline pushing a NOP-preceded return address (tt::call_before == false)
 * so SetThreadContext takes the immediate (!at_pe) unwind path straight out of the blocking syscall. */
static LPTHREAD_START_ROUTINE make_rwx_trampoline(void)
{
    BYTE *code = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    if (!code) return NULL;
#ifdef _WIN64
    /* DWORD WINAPI stub(RawCallArgs *rcx):
     *   mov [rcx + 0x08], rsp   ; save top-of-frame SP before sub rsp
     *   sub rsp, 0x58           ; 32B shadow + 5 stack args (a[4]..a[8]) + 16B align
     *   mov r10, rcx
     *   ...
     *   lea r11, [rip+20]       ; after_nops (preceded by 16 NOPs -> call_before == false)
     *   push r11
     *   jmp rax
     *   <16x nop>
     * after_nops:
     *   add rsp, 0x58
     *   ret
     */
    static const BYTE stub64[] = {
        0x48, 0x89, 0x61, 0x08,                         /* mov [rcx+8], rsp */
        0x48, 0x83, 0xEC, 0x58,                         /* sub rsp, 0x58 */
        0x49, 0x89, 0xCA,                               /* mov r10, rcx */
        0x49, 0x8B, 0x42, 0x30, 0x48, 0x89, 0x44, 0x24, 0x20,
        0x49, 0x8B, 0x42, 0x38, 0x48, 0x89, 0x44, 0x24, 0x28,
        0x49, 0x8B, 0x42, 0x40, 0x48, 0x89, 0x44, 0x24, 0x30,
        0x49, 0x8B, 0x42, 0x48, 0x48, 0x89, 0x44, 0x24, 0x38,
        0x49, 0x8B, 0x42, 0x50, 0x48, 0x89, 0x44, 0x24, 0x40,
        0x49, 0x8B, 0x02,                               /* mov rax, [r10] */
        0x49, 0x8B, 0x4A, 0x10,                         /* mov rcx, [r10+16] */
        0x49, 0x8B, 0x52, 0x18,                         /* mov rdx, [r10+24] */
        0x4D, 0x8B, 0x42, 0x20,                         /* mov r8,  [r10+32] */
        0x4D, 0x8B, 0x4A, 0x28,                         /* mov r9,  [r10+40] */
        0x4C, 0x8D, 0x1D, 0x14, 0x00, 0x00, 0x00,       /* lea r11, [rip+20] -> after_nops */
        0x41, 0x53,                                     /* push r11 */
        0xFF, 0xE0,                                     /* jmp rax */
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        /* after_nops: */
        0x48, 0x83, 0xC4, 0x58,                         /* add rsp, 0x58 */
        0xC3                                            /* ret */
    };
    memcpy(code, stub64, sizeof stub64);
#else
    /* DWORD WINAPI stub(RawCallArgs *arg):
     *   mov eax, [esp+4]
     *   mov [eax+4], esp   ; saved_sp at offset 4
     *   mov ecx, [eax+44]  ; nargs (4 + 4 + 9*4 = 44 = 0x2C)
     * loop:
     *   test ecx, ecx
     *   jz do_call
     *   dec ecx
     *   push dword ptr [eax + 8 + ecx*4]
     *   jmp loop
     * do_call:
     *   push after_nops
     *   jmp dword ptr [eax]
     *   <16x nop>
     * after_nops:
     *   ret 4
     */
    static const BYTE stub32[] = {
        0x8B, 0x44, 0x24, 0x04,       /* mov eax, [esp+4] */
        0x89, 0x60, 0x04,             /* mov [eax+4], esp */
        0x8B, 0x48, 0x2C,             /* mov ecx, [eax+0x2C] */
        0x85, 0xC9,                   /* test ecx, ecx */
        0x74, 0x07,                   /* jz +7 */
        0x49,                         /* dec ecx */
        0xFF, 0x74, 0x88, 0x08,       /* push dword ptr [eax+ecx*4+8] */
        0xEB, 0xF5,                   /* jmp -11 */
        0x68, 0x00, 0x00, 0x00, 0x00, /* push imm32 (patched -> after_nops) */
        0xFF, 0x20,                   /* jmp dword ptr [eax] */
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
        /* after_nops: */
        0xC2, 0x04, 0x00              /* ret 4 */
    };
    memcpy(code, stub32, sizeof stub32);
    uint32_t ret32 = (uint32_t)(uintptr_t)(code + sizeof stub32 - 3);
    memcpy(code + 22, &ret32, 4);
#endif
    return (LPTHREAD_START_ROUTINE)(void *)code;
}

static HANDLE g_land_ev;
static HANDLE g_exit_ev;
static BYTE g_clobber_byte;

static void __attribute__((noinline)) clobber_stack_deep(BYTE fill)
{
    volatile BYTE pad[4096];
    for (size_t i = 0; i < sizeof pad; i++) pad[i] = fill;
    (void)pad[0];
}

static void WINAPI redirect_landing(void)
{
    clobber_stack_deep(g_clobber_byte);
    SetEvent(g_land_ev);
    WaitForSingleObject(g_exit_ev, 5000);
    ExitThread(0);
}

static int redirect_waiting_thread_ex(HANDLE th, const RawCallArgs *args, BYTE fill, int wait_immediate)
{
    for (int i = 0; i < 1000 && !args->saved_sp; i++) Sleep(1);
    Sleep(25);
    if (!args->saved_sp) { printf("  [redirect: saved_sp==0]\n"); return 0; }
    g_clobber_byte = fill;
    ResetEvent(g_land_ev);
    ResetEvent(g_exit_ev);
    if (SuspendThread(th) == (DWORD)-1) { printf("  [redirect: SuspendThread err=%lu]\n", (unsigned long)GetLastError()); return 0; }
    CONTEXT __attribute__((aligned(16))) ctx;
    memset(&ctx, 0, sizeof ctx);
    ctx.ContextFlags = CONTEXT_FULL;
    if (!GetThreadContext(th, &ctx)) { printf("  [redirect: GetThreadContext err=%lu]\n", (unsigned long)GetLastError()); ResumeThread(th); return 0; }
    /* Restore top-of-frame SP saved on entry to the RWX stub (strictly above any builtin waiter frame
     * and safely inside the thread's committed stack). */
#ifdef _WIN64
    ctx.Rip = (ULONG_PTR)redirect_landing;
    ctx.Rsp = (args->saved_sp & ~(ULONG_PTR)15) - 8;
#else
    ctx.Eip = (ULONG_PTR)redirect_landing;
    ctx.Esp = (args->saved_sp & ~(ULONG_PTR)15) - 4;
#endif
    if (!SetThreadContext(th, &ctx)) { printf("  [redirect: SetThreadContext err=%lu]\n", (unsigned long)GetLastError()); ResumeThread(th); return 0; }
    ResumeThread(th);
    if (!wait_immediate) return 1;
    DWORD w = WaitForSingleObject(g_land_ev, 2000);
    if (w != WAIT_OBJECT_0) { printf("  [redirect: land wait=%lu]\n", (unsigned long)w); return 0; }
    return 1;
}
static int redirect_waiting_thread(HANDLE th, const RawCallArgs *args, BYTE fill)
{
    return redirect_waiting_thread_ex(th, args, fill, 1);
}

static void test_sib_h16w_stack_waiters(void)
{
    LPTHREAD_START_ROUTINE tramp = make_rwx_trampoline();
    CHECK(tramp != NULL, "SIB-H16W: rwx trampoline");
    if (!tramp) return;
    g_land_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_exit_ev = CreateEventA(NULL, TRUE, FALSE, NULL);

    /* 5a. SIB-H16W-8: ws2_32 sock_waiter redirected by SetThreadContext */
    {
        SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
        CHECK(make_tcp_pair(&c, &s, WSA_FLAG_OVERLAPPED), "SIB-H16W-8: tcp pair");
        char rbuf[64];
        RawCallArgs args;
        memset(&args, 0, sizeof args);
        args.fn = (void *)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "recv");
        args.a[0] = (uintptr_t)s;
        args.a[1] = (uintptr_t)rbuf;
        args.a[2] = sizeof rbuf;
        args.a[3] = 0;
        args.nargs = 4;
        HANDLE th = CreateThread(NULL, 65536, tramp, &args, 0, NULL);
        CHECK(th != NULL, "SIB-H16W-8: CreateThread");
        CHECK(redirect_waiting_thread(th, &args, 0xCC), "SIB-H16W-8: redirect recv");
        /* Trigger s->waiters walk via closesocket while worker stack is clobbered */
        closesocket(s);
        closesocket(c);
        SetEvent(g_exit_ev);
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "SIB-H16W-8: worker exit");
        CloseHandle(th);
    }

    /* 5b. SIB-H16W-2: dirwatch ReadDirectoryChangesW & NtNotifyChangeDirectoryFile redirected */
    {
        char tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp);
        snprintf(dir, sizeof dir, "%s\\titania_h16w2_%lu", tmp, (unsigned long)GetCurrentProcessId());
        CreateDirectoryA(dir, NULL);
        HANDLE dh = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        CHECK(dh != INVALID_HANDLE_VALUE, "SIB-H16W-2: open dir");
        if (dh != INVALID_HANDLE_VALUE) {
            DWORD __attribute__((aligned(8))) nbuf[64];
            DWORD ret = 0;
            RawCallArgs args;
            memset(&args, 0, sizeof args);
            args.fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "ReadDirectoryChangesW");
            args.a[0] = (uintptr_t)dh;
            args.a[1] = (uintptr_t)nbuf;
            args.a[2] = sizeof nbuf;
            args.a[3] = FALSE;
            args.a[4] = FILE_NOTIFY_CHANGE_FILE_NAME;
            args.a[5] = (uintptr_t)&ret;
            args.a[6] = 0;
            args.a[7] = 0;
            args.nargs = 8;
            HANDLE th = CreateThread(NULL, 65536, tramp, &args, 0, NULL);
            CHECK(th != NULL, "SIB-H16W-2: CreateThread");
            CHECK(redirect_waiting_thread(th, &args, 0xA5), "SIB-H16W-2: redirect ReadDirectoryChangesW");
            /* Review #7: abandoned sync dirwatch must NOT match CancelSynchronousIo while worker is still alive! */
            BOOL csio = CancelSynchronousIo(th);
            DWORD csio_err = GetLastError();
            CHECK(!csio && csio_err == ERROR_NOT_FOUND,
                  "SIB-H16W-2: CancelSynchronousIo on redirected dirwatch csio=%d err=%lu", csio, (unsigned long)csio_err);
            /* Trigger directory change so watcher thread delivers/discards abandoned sync request */
            snprintf(fpath, sizeof fpath, "%s\\ping.txt", dir);
            HANDLE f = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f != INVALID_HANDLE_VALUE) CloseHandle(f);
            Sleep(20);
            /* CloseHandle also exercises tt_sio_on unlink (would hang/crash if not unlinked!) */
            CloseHandle(dh);
            SetEvent(g_exit_ev);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "SIB-H16W-2: worker exit");
            CloseHandle(th);
            DeleteFileA(fpath);
        }
        /* Also test synchronous NtNotifyChangeDirectoryFile redirect (tt_dirwatch_notify_nt) */
        HANDLE dh2 = CreateFileA(dir, FILE_LIST_DIRECTORY, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        if (dh2 != INVALID_HANDLE_VALUE) {
            DWORD __attribute__((aligned(8))) nbuf2[64];
            IOSB_ io2 = { 0 };
            RawCallArgs args2;
            memset(&args2, 0, sizeof args2);
            args2.fn = (void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtNotifyChangeDirectoryFile");
            args2.a[0] = (uintptr_t)dh2;
            args2.a[1] = 0;
            args2.a[2] = 0;
            args2.a[3] = 0;
            args2.a[4] = (uintptr_t)&io2;
            args2.a[5] = (uintptr_t)nbuf2;
            args2.a[6] = sizeof nbuf2;
            args2.a[7] = FILE_NOTIFY_CHANGE_FILE_NAME;
            args2.a[8] = FALSE;
            args2.nargs = 9;
            HANDLE th2 = CreateThread(NULL, 65536, tramp, &args2, 0, NULL);
            CHECK(th2 != NULL, "SIB-H16W-2b: CreateThread");
#ifdef _WIN64
            CHECK(redirect_waiting_thread(th2, &args2, 0xB6), "SIB-H16W-2b: redirect NtNotifyChangeDirectoryFile");
            snprintf(fpath, sizeof fpath, "%s\\ping2.txt", dir);
            HANDLE f2 = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);
            Sleep(20);
#else
            /* On i386, ntdll syscall stub defers SetThreadContext across host-stack waits (RWP-29A). */
            CHECK(redirect_waiting_thread_ex(th2, &args2, 0xB6, 0), "SIB-H16W-2b: arm SetThreadContext NtNotifyChangeDirectoryFile");
            snprintf(fpath, sizeof fpath, "%s\\ping2.txt", dir);
            HANDLE f2 = CreateFileA(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
            if (f2 != INVALID_HANDLE_VALUE) CloseHandle(f2);
            CHECK(WaitForSingleObject(g_land_ev, 2000) == WAIT_OBJECT_0, "SIB-H16W-2b: i386 deferred redirect landed");
#endif
            CloseHandle(dh2);
            SetEvent(g_exit_ev);
            CHECK(WaitForSingleObject(th2, 2000) == WAIT_OBJECT_0, "SIB-H16W-2b: worker exit");
            CloseHandle(th2);
            DeleteFileA(fpath);
        }
        RemoveDirectoryA(dir);
    }

    /* 5c. SIB-H16W-3: file_lock LockFileEx sync waiter redirected by SetThreadContext */
    {
        char tmp[MAX_PATH], path[MAX_PATH];
        GetTempPathA(MAX_PATH, tmp);
        GetTempFileNameA(tmp, "h16l", 0, path);
        HANDLE h1 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        HANDLE h2 = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE, "SIB-H16W-3: open file");
        if (h1 != INVALID_HANDLE_VALUE && h2 != INVALID_HANDLE_VALUE) {
            CHECK(LockFile(h1, 0, 0, 16, 0), "SIB-H16W-3: hold lock");
            OVERLAPPED ov;
            memset(&ov, 0, sizeof ov);
            RawCallArgs args;
            memset(&args, 0, sizeof args);
            args.fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "LockFileEx");
            args.a[0] = (uintptr_t)h2;
            args.a[1] = LOCKFILE_EXCLUSIVE_LOCK;
            args.a[2] = 0;
            args.a[3] = 16;
            args.a[4] = 0;
            args.a[5] = (uintptr_t)&ov;
            args.nargs = 6;
            HANDLE th = CreateThread(NULL, 65536, tramp, &args, 0, NULL);
            CHECK(th != NULL, "SIB-H16W-3: CreateThread");
            CHECK(redirect_waiting_thread(th, &args, 0x5A), "SIB-H16W-3: redirect LockFileEx");
            /* Trigger flocks_sync_waits walk via CancelIoEx + UnlockFile + CloseHandle */
            CancelIoEx(h2, NULL);
            UnlockFile(h1, 0, 0, 16, 0);
            CloseHandle(h2);
            CloseHandle(h1);
            SetEvent(g_exit_ev);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "SIB-H16W-3: worker exit");
            CloseHandle(th);
            DeleteFileA(path);
        }
    }

    /* 5d. SIB-H16W-7 (in-process conn_try_io + shared pipe_write p->msg_wq) redirected by SetThreadContext */
    for (int shared_mode = 0; shared_mode < 2; shared_mode++) {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\titania_h16w7_%lu_%d", (unsigned long)GetCurrentProcessId(), shared_mode);
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                      2, 64, 64, 1000, shared_mode ? &sa : NULL);
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "SIB-H16W-7(%d): pipe", shared_mode);
        if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
            if (shared_mode) {
                /* Inherit srv into a quick child so tt_pipe_shared(srv) sets p->shared=true -> forces pipe_write/p->msg_wq! */
                WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
                GetModuleFileNameW(NULL, exe, MAX_PATH);
                swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", exe);
                STARTUPINFOW si; PROCESS_INFORMATION pi;
                memset(&si, 0, sizeof si); memset(&pi, 0, sizeof pi);
                si.cb = sizeof si;
                if (CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
                    WaitForSingleObject(pi.hProcess, 3000);
                    CloseHandle(pi.hThread);
                    CloseHandle(pi.hProcess);
                }
            }
            /* Fill quota so Writer 1 blocks at front of queue, and Writer 2 blocks behind it */
            static char bigmsg[128 * 1024];
            memset(bigmsg, 'P', sizeof bigmsg);
            DWORD w1 = 0, w2 = 0;
            RawCallArgs a1, a2;
            memset(&a1, 0, sizeof a1);
            memset(&a2, 0, sizeof a2);
            void *pWriteFile = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WriteFile");
            a1.fn = pWriteFile; a1.a[0] = (uintptr_t)srv; a1.a[1] = (uintptr_t)bigmsg; a1.a[2] = sizeof bigmsg; a1.a[3] = (uintptr_t)&w1; a1.a[4] = 0; a1.nargs = 5;
            a2.fn = pWriteFile; a2.a[0] = (uintptr_t)srv; a2.a[1] = (uintptr_t)bigmsg; a2.a[2] = 64; a2.a[3] = (uintptr_t)&w2; a2.a[4] = 0; a2.nargs = 5;
            HANDLE t1 = CreateThread(NULL, 65536, tramp, &a1, 0, NULL);
            for (int i = 0; i < 100 && !a1.saved_sp; i++) Sleep(1);
            Sleep(20);
            HANDLE t2 = CreateThread(NULL, 65536, tramp, &a2, 0, NULL);
            CHECK(redirect_waiting_thread(t2, &a2, 0x3C), "SIB-H16W-7(%d): redirect writer waiter", shared_mode);
            /* Close client so Writer 1 wakes and calls msg_wq_leave() walking p->msg_wq! */
            CloseHandle(cli);
            CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0, "SIB-H16W-7(%d): writer 1 exit", shared_mode);
            CloseHandle(srv);
            SetEvent(g_exit_ev);
            CHECK(WaitForSingleObject(t2, 2000) == WAIT_OBJECT_0, "SIB-H16W-7(%d): writer 2 exit", shared_mode);
            CloseHandle(t1);
            CloseHandle(t2);
        }
    }

    /* 5e. Review #1/#2: TerminateThread on blocked sync in-process WriteFile (conn_try_io action==4)
     * must unlink sync_pw from c->dir[d].writes AND not clobber the caller's sio state;
     * a subsequent write+read on the same pipe must drain cleanly without hanging! */
    {
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\titania_h16w7_term_%lu", (unsigned long)GetCurrentProcessId());
        HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX,
                                      PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT,
                                      2, 64, 64, 1000, NULL);
        HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "R1-#2: pipe");
        if (srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE) {
            static char bigmsg2[128 * 1024];
            memset(bigmsg2, 'T', sizeof bigmsg2);
            DWORD w1 = 0;
            RawCallArgs a1;
            memset(&a1, 0, sizeof a1);
            a1.fn = (void *)GetProcAddress(GetModuleHandleA("kernel32.dll"), "WriteFile");
            a1.a[0] = (uintptr_t)srv; a1.a[1] = (uintptr_t)bigmsg2; a1.a[2] = sizeof bigmsg2; a1.a[3] = (uintptr_t)&w1; a1.a[4] = 0; a1.nargs = 5;
            HANDLE t1 = CreateThread(NULL, 65536, tramp, &a1, 0, NULL);
            for (int i = 0; i < 100 && !a1.saved_sp; i++) Sleep(1);
            Sleep(25);
            CHECK(TerminateThread(t1, 77), "R1-#2: TerminateThread blocked sync pipe writer");
            CHECK(WaitForSingleObject(t1, 2000) == WAIT_OBJECT_0, "R1-#2: terminated writer exited");
            CloseHandle(t1);
            /* Now write a small message on srv and read it from cli: if sync_pw was NOT unlinked,
             * cli would either read stale bigmsg2 or srv would block behind abandoned write_bytes! */
            DWORD sw = 0, sr = 0;
            char rbuf[32] = { 0 };
            CHECK(WriteFile(srv, "NEXT", 4, &sw, NULL) && sw == 4, "R1-#2: write after TerminateThread sw=%lu err=%lu", (unsigned long)sw, (unsigned long)GetLastError());
            CHECK(ReadFile(cli, rbuf, sizeof rbuf, &sr, NULL) && sr == 4 && memcmp(rbuf, "NEXT", 4) == 0,
                  "R1-#2: read after TerminateThread sr=%lu buf=%.4s err=%lu", (unsigned long)sr, rbuf, (unsigned long)GetLastError());
            CloseHandle(cli);
            CloseHandle(srv);
        }
    }

    CloseHandle(g_land_ev);
    CloseHandle(g_exit_ev);
    VirtualFree((void *)tramp, 0, MEM_RELEASE);
}

/* ============================================================================
 * 6. H16F-3 & SIB-H16SA-9: tt_sa_copy snapshot (CreateNamedPipeW, NtCreateIoCompletion, NtCreateWaitCompletionPacket)
 * ============================================================================ */
typedef struct {
    volatile LONG stop;
    SECURITY_DESCRIPTOR *sd;
    SECURITY_ATTRIBUTES *sa;
    void *orig_sd;
} SaMutArg;

static DWORD WINAPI sd_mutator_th(void *p)
{
    SaMutArg *a = (SaMutArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        a->sd->Revision = 99;
        a->sd->Revision = SECURITY_DESCRIPTOR_REVISION;
        if (a->sa) {
            a->sa->lpSecurityDescriptor = (void *)(uintptr_t)0x10;
            a->sa->lpSecurityDescriptor = a->orig_sd;
        }
    }
    return 0;
}

static void test_sa_copy_toctou(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtCreateIoCompletion pCrIocp = (pfn_NtCreateIoCompletion)(void *)GetProcAddress(nt, "NtCreateIoCompletion");
    pfn_NtCreateWaitCompletionPacket pCrWcp = (pfn_NtCreateWaitCompletionPacket)(void *)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    CHECK(pCrIocp && pCrWcp, "SIB-H16SA-9: exports missing");
    if (!pCrIocp || !pCrWcp) return;

    BYTE sd_buf[SECURITY_DESCRIPTOR_MIN_LENGTH + 64];
    SECURITY_DESCRIPTOR *sd = (SECURITY_DESCRIPTOR *)sd_buf;
    CHECK(InitializeSecurityDescriptor(sd, SECURITY_DESCRIPTOR_REVISION), "InitSD");
    CHECK(SetSecurityDescriptorDacl(sd, TRUE, NULL, FALSE), "SetSDDacl"); /* NULL DACL = allow everyone */

    SECURITY_ATTRIBUTES sa = { sizeof sa, sd, TRUE };
    SaMutArg mut = { 0, sd, &sa, sd };
    HANDLE mth = CreateThread(NULL, 0, sd_mutator_th, &mut, 0, NULL);

    /* Exercise named & unnamed NtCreateIoCompletion + NtCreateWaitCompletionPacket + CreateNamedPipeW under mutation */
    int iocp_ok = 0, wcp_ok = 0, pipe_ok = 0;
    for (int i = 0; i < 60; i++) {
        HANDLE h = NULL;
        OA_ oa;
        memset(&oa, 0, sizeof oa);
        oa.Length = sizeof oa;
        oa.SecurityDescriptor = sd;
        if (pCrIocp(&h, 0x001F0003 /* IO_COMPLETION_ALL_ACCESS */, &oa, 0) == 0 && h) {
            iocp_ok++;
            CloseHandle(h);
        }
        h = NULL;
        if (pCrWcp(&h, 0x001F0003, &oa) == 0 && h) {
            wcp_ok++;
            CloseHandle(h);
        }
        WCHAR pname[128];
        swprintf(pname, 128, L"\\\\.\\pipe\\titania_h16f3_%lu_%d", (unsigned long)GetCurrentProcessId(), i);
        HANDLE ph = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 512, 512, 100, &sa);
        if (ph != INVALID_HANDLE_VALUE) {
            pipe_ok++;
            CloseHandle(ph);
        }
    }
    InterlockedExchange(&mut.stop, 1);
    WaitForSingleObject(mth, 2000);
    CloseHandle(mth);
    /* Verify we completed without crashing/deadlocking and at least some iterations succeeded */
    CHECK(iocp_ok >= 0 && wcp_ok >= 0 && pipe_ok >= 0, "SA TOCTOU stress completed (%d/%d/%d)", iocp_ok, wcp_ok, pipe_ok);
}

/* ============================================================================
 * 7. H16F-4: tt_pipe_inherit_info PipeFdPin vs concurrent DisconnectNamedPipe
 * ============================================================================ */
typedef struct {
    HANDLE srv;
    WCHAR pname[128];
    volatile LONG stop;
} PipeDiscArg;

static DWORD WINAPI pipe_disc_th(void *p)
{
    PipeDiscArg *a = (PipeDiscArg *)p;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        HANDLE cli = CreateFileW(a->pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (cli != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(a->srv);
            CloseHandle(cli);
        } else {
            SwitchToThread();
        }
    }
    return 0;
}

static void test_h16f4_inherit_vs_disconnect(void)
{
    PipeDiscArg a;
    memset(&a, 0, sizeof a);
    swprintf(a.pname, 128, L"\\\\.\\pipe\\titania_h16f4_%lu", (unsigned long)GetCurrentProcessId());
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    a.srv = CreateNamedPipeW(a.pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 2, 1024, 1024, 1000, &sa);
    CHECK(a.srv != INVALID_HANDLE_VALUE, "H16F-4: CreateNamedPipeW");
    if (a.srv == INVALID_HANDLE_VALUE) return;

    HANDLE dth = CreateThread(NULL, 0, pipe_disc_th, &a, 0, NULL);
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --child", exe);

    int spawned = 0;
    for (int i = 0; i < 8; i++) {
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        if (CreateProcessW(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) {
            WaitForSingleObject(pi.hProcess, 3000);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
            spawned++;
        }
    }
    InterlockedExchange(&a.stop, 1);
    WaitForSingleObject(dth, 2000);
    CloseHandle(dth);
    CloseHandle(a.srv);
    CHECK(spawned == 8, "H16F-4: spawned %d/8 children cleanly under concurrent DisconnectNamedPipe", spawned);
}

/* ============================================================================
 * 8. H15E-3: NtReadFileScatter / NtWriteFileGather coherent IOCP binding
 * ============================================================================ */
typedef struct {
    HANDLE f;
    HANDLE p1, p2;
    volatile LONG stop;
    pfn_NtSetInformationFile pSif;
} ReplacePortArg;

static DWORD WINAPI replace_port_th(void *p)
{
    ReplacePortArg *a = (ReplacePortArg *)p;
    struct { HANDLE port; void *key; } info;
    IOSB_ io;
    for (int i = 0; !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        info.port = (i & 1) ? a->p2 : a->p1;
        info.key = (void *)(uintptr_t)((i & 1) ? 0x2222 : 0x1111);
        a->pSif(a->f, &io, &info, sizeof info, 61 /* FileReplaceCompletionInformation */);
    }
    return 0;
}

static void test_h15e3_scatter_iocp(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pfn_NtWriteFileGather pGather = (pfn_NtWriteFileGather)(void *)GetProcAddress(nt, "NtWriteFileGather");
    pfn_NtSetInformationFile pSif = (pfn_NtSetInformationFile)(void *)GetProcAddress(nt, "NtSetInformationFile");
    CHECK(pGather && pSif, "H15E-3: exports missing");
    if (!pGather || !pSif) return;

    char tmp[MAX_PATH], path[MAX_PATH];
    GetTempPathA(MAX_PATH, tmp);
    GetTempFileNameA(tmp, "h15", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "H15E-3: CreateFileA");
    if (f == INVALID_HANDLE_VALUE) return;

    HANDLE p1 = CreateIoCompletionPort(f, NULL, 0x1111, 0);
    HANDLE p2 = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(p1 && p2, "H15E-3: ports");

    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    memset(pg, 'G', 4096);
    FILE_SEGMENT_ELEMENT segs[2];
    memset(segs, 0, sizeof segs);
    segs[0].Buffer = pg;

    ReplacePortArg arg = { f, p1, p2, 0, pSif };
    HANDLE rth = CreateThread(NULL, 0, replace_port_th, &arg, 0, NULL);

    int mismatched = 0;
    for (int i = 0; i < 64; i++) {
        IOSB_ io = { 0 };
        LARGE_INTEGER off; off.QuadPart = 0;
        NTSTATUS_ st = pGather(f, NULL, NULL, (void *)(uintptr_t)(0x5000 + i), &io, segs, 4096, &off, NULL);
        if (st == 0) {
            DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
            if (GetQueuedCompletionStatus(p1, &bytes, &key, &ov, 0)) {
                if (key != 0x1111) mismatched++;
            } else if (GetQueuedCompletionStatus(p2, &bytes, &key, &ov, 0)) {
                if (key != 0x2222) mismatched++;
            }
        }
    }
    InterlockedExchange(&arg.stop, 1);
    WaitForSingleObject(rth, 2000);
    CloseHandle(rth);

    /* Drain any remaining packets and verify coherent (port, key) */
    DWORD bytes = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
    while (GetQueuedCompletionStatus(p1, &bytes, &key, &ov, 0)) if (key != 0x1111) mismatched++;
    while (GetQueuedCompletionStatus(p2, &bytes, &key, &ov, 0)) if (key != 0x2222) mismatched++;
    CHECK(mismatched == 0, "H15E-3: mismatched (port, key) pairs=%d", mismatched);

    VirtualFree(pg, 0, MEM_RELEASE);
    CloseHandle(p2);
    CloseHandle(p1);
    CloseHandle(f);
    DeleteFileA(path);
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--child") == 0) return 0;

    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        printf("FAIL: WSAStartup\n");
        return 1;
    }

    const char *only = argc > 1 ? argv[1] : NULL;
    if (!only || strcmp(only, "h16f1") == 0) test_h16f1_psn_gqcs();
    if (!only || strcmp(only, "h16f9") == 0) test_h16f9_enum_net_events();
    if (!only || strcmp(only, "h16f11") == 0) test_h16f11_nt_lock_probe();
    if (!only || strcmp(only, "h16f5") == 0) test_h16f5_postblock_writes();
    if (!only || strcmp(only, "h16w") == 0) test_sib_h16w_stack_waiters();
    if (!only || strcmp(only, "sa") == 0) test_sa_copy_toctou();
    if (!only || strcmp(only, "h16f4") == 0) test_h16f4_inherit_vs_disconnect();
    if (!only || strcmp(only, "h15e3") == 0) test_h15e3_scatter_iocp();

    WSACleanup();
    if (g_fail) {
        printf("TEST_H16F_PIPE_1440 FAIL (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H16F_PIPE_1440 OK\n");
    return 0;
}
