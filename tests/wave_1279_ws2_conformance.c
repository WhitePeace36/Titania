/* Wave 1279: Win11 26100 ws2_32:afd + ws2_32:sock conformance fixes:
 *   1. OF_GET_BYTE (TCP_NODELAY, SO_KEEPALIVE, SO_DONTROUTE, UDP IPV6_V6ONLY): setsockopt(0x100, 4) -> 0.
 *   2. IP_DONTFRAGMENT does not clobber IP_MTU_DISCOVER (71 stays 0 / NOT_SET -> WSAEINVAL on set 0).
 *   3. NtQueryObject(ObjectBasicInformation) reports OBJ_INHERIT (0x2) from handle inherit flag.
 *   4. Overlapped socket NtReadFile/NtWriteFile require valid ByteOffset (NULL/-1 read, NULL/-3 write -> STATUS_INVALID_PARAMETER).
 *   5. Cross-process duplicated socket close cancels IOCP-only IOCTL_AFD_POLL with STATUS_CANCELLED without touching user IOSB,
 *      and suppresses AFD_POLL_LOCAL_CLOSE / event / IOSB updates for non-IOCP-only polls.
 *   6. AF_UNIX socket file FSCTL_GET_REPARSE_POINT -> IO_REPARSE_TAG_AF_UNIX (0x80000023), len 0.
 *   7. ConnectEx -> connect() returns WSAEINVAL before SO_UPDATE_CONNECT_CONTEXT and WSAEISCONN after.
 *   8. CloseHandle/NtClose (unlike closesocket) delivers FD_CLOSE (0x20) to WSAAsyncSelect window.
 *   9. SO_OOBINLINE after MSG_OOB recv drains Linux ghost OOB byte and clears stale POLLPRI in WSAPoll.
 *  10. UDP WSAEventSelect vs WSAAsyncSelect FD_WRITE/FD_CONNECT + recv(len < 0) re-enables FD_READ on WSAAsyncSelect.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winioctl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_W;
typedef struct {
    union { NTSTATUS_W Status; PVOID Pointer; };
    ULONG_PTR Information;
} IOSB_W;
typedef struct {
    ULONG Attributes;
    ACCESS_MASK GrantedAccess;
    ULONG HandleCount;
    ULONG PointerCount;
    ULONG PagedPoolCharge;
    ULONG NonPagedPoolCharge;
    ULONG Reserved[3];
    ULONG NameInfoSize;
    ULONG TypeInfoSize;
    ULONG SecurityDescriptorSize;
    LARGE_INTEGER CreationTime;
} OBJ_BASIC_W;
#pragma pack(push, 4)
typedef struct {
    ULONG_PTR socket;
    int flags;
    int status;
} AFD_POLL_HANDLE_W;
typedef struct {
    int64_t timeout;
    ULONG count;
    BYTE exclusive;
    BYTE pad[3];
    AFD_POLL_HANDLE_W handles[1];
} AFD_POLL_INFO_W;
#pragma pack(pop)
typedef struct {
    USHORT sun_family;
    char sun_path[108];
} SOCKADDR_UN_W;
typedef struct {
    DWORD ReparseTag;
    WORD ReparseDataLength;
    WORD Reserved;
    BYTE Data[64];
} REPARSE_BUF_W;

#define IOCTL_AFD_POLL_W 0x00012024u
#define IO_REPARSE_TAG_AF_UNIX_W 0x80000023u
#define ST_PENDING_W ((NTSTATUS_W)0x00000103)
#define ST_INVALID_PARAM_W ((NTSTATUS_W)0xC000000D)
#define ST_CANCELLED_W ((NTSTATUS_W)0xC0000120)
#define WM_SOCK_W (WM_USER + 79)

typedef NTSTATUS_W (NTAPI *fn_NtQueryObject)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef NTSTATUS_W (NTAPI *fn_NtReadFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_W *, PVOID, ULONG, LARGE_INTEGER *, PULONG);
typedef NTSTATUS_W (NTAPI *fn_NtWriteFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_W *, PVOID, ULONG, LARGE_INTEGER *, PULONG);
typedef NTSTATUS_W (NTAPI *fn_NtDeviceIoControlFile)(HANDLE, HANDLE, PVOID, PVOID, IOSB_W *, ULONG, PVOID, ULONG, PVOID, ULONG);
typedef NTSTATUS_W (NTAPI *fn_NtRemoveIoCompletion)(HANDLE, ULONG_PTR *, ULONG_PTR *, IOSB_W *, LARGE_INTEGER *);
typedef NTSTATUS_W (NTAPI *fn_NtClose)(HANDLE);

static fn_NtQueryObject pNtQueryObject;
static fn_NtReadFile pNtReadFile;
static fn_NtWriteFile pNtWriteFile;
static fn_NtDeviceIoControlFile pNtDeviceIoControlFile;
static fn_NtRemoveIoCompletion pNtRemoveIoCompletion;
static fn_NtClose pNtClose;

static void make_tcp_pair(SOCKET *c_out, SOCKET *s_out, DWORD flags)
{
    SOCKET l = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags);
    struct sockaddr_in a = {0};
    int al = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0, "bind l err=%d", WSAGetLastError());
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0, "getsockname l");
    CHECK(listen(l, 2) == 0, "listen l");
    SOCKET c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, flags);
    CHECK(c != INVALID_SOCKET, "WSASocket c");
    CHECK(connect(c, (struct sockaddr *)&a, sizeof(a)) == 0, "connect c err=%d", WSAGetLastError());
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "accept s");
    closesocket(l);
    *c_out = c;
    *s_out = s;
}

static void test_byte_bool_and_mtu(void)
{
    SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET u6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(t != INVALID_SOCKET && u != INVALID_SOCKET && u6 != INVALID_SOCKET, "sockets");

    struct { SOCKET s; int lvl, opt; const char *name; } cases[] = {
        { t, IPPROTO_TCP, TCP_NODELAY, "TCP_NODELAY" },
        { t, SOL_SOCKET, SO_KEEPALIVE, "SO_KEEPALIVE" },
        { t, SOL_SOCKET, SO_DONTROUTE, "SO_DONTROUTE" },
        { u6, IPPROTO_IPV6, IPV6_V6ONLY, "UDP IPV6_V6ONLY" },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        DWORD v = 0x101;
        CHECK(setsockopt(cases[i].s, cases[i].lvl, cases[i].opt, (const char *)&v, 4) == 0, "%s set 0x101", cases[i].name);
        DWORD got = 0xdeadbeef; int sz = 4;
        CHECK(getsockopt(cases[i].s, cases[i].lvl, cases[i].opt, (char *)&got, &sz) == 0 && sz == 1 && got == 0xdeadbe01,
              "%s get after 0x101: got=%#lx sz=%d", cases[i].name, (unsigned long)got, sz);
        v = 0x100;
        CHECK(setsockopt(cases[i].s, cases[i].lvl, cases[i].opt, (const char *)&v, 4) == 0, "%s set 0x100", cases[i].name);
        got = 0xdeadbeef; sz = 4;
        CHECK(getsockopt(cases[i].s, cases[i].lvl, cases[i].opt, (char *)&got, &sz) == 0 && sz == 1 && got == 0xdeadbe00,
              "%s get after 0x100: got=%#lx sz=%d", cases[i].name, (unsigned long)got, sz);
    }

    /* IP_DONTFRAGMENT must not clobber IP_MTU_DISCOVER (71) */
    SOCKET socks[2] = { t, u };
    for (int i = 0; i < 2; i++) {
        int df = -1, mtu = -1, sz = sizeof(int);
        CHECK(getsockopt(socks[i], IPPROTO_IP, 14 /* IP_DONTFRAGMENT */, (char *)&df, &sz) == 0, "get df %d", i);
        CHECK(setsockopt(socks[i], IPPROTO_IP, 14, (const char *)&df, sizeof(df)) == 0, "set df %d", i);
        sz = sizeof(int);
        CHECK(getsockopt(socks[i], IPPROTO_IP, 71 /* IP_MTU_DISCOVER */, (char *)&mtu, &sz) == 0 && mtu == 0,
              "mtu after df %d: got %d", i, mtu);
        WSASetLastError(0);
        CHECK(setsockopt(socks[i], IPPROTO_IP, 71, (const char *)&mtu, sizeof(mtu)) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "set mtu 0 %d: err=%d", i, WSAGetLastError());
        int m2 = 2;   /* refused too once IP_DONTFRAGMENT was set, and it still reads 0 (Win11 26100, wave_1279:157/159) */
        CHECK(setsockopt(socks[i], IPPROTO_IP, 71, (const char *)&m2, sizeof(m2)) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "set mtu 2 %d", i);
        mtu = -1; sz = sizeof(int);
        CHECK(getsockopt(socks[i], IPPROTO_IP, 71, (char *)&mtu, &sz) == 0 && mtu == 0, "get mtu 2 %d: got %d", i, mtu);
    }

    closesocket(u6);
    closesocket(u);
    closesocket(t);
}

static void test_obj_inherit_and_nt_rw_offset(void)
{
    SOCKET s_inh = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET s_noinh = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    OBJ_BASIC_W bi = {0};
    CHECK(pNtQueryObject((HANDLE)s_inh, 0, &bi, sizeof(bi), NULL) == 0 && bi.Attributes == 0x2,
          "default socket Attributes=%#lx (want 0x2)", (unsigned long)bi.Attributes);
    memset(&bi, 0, sizeof(bi));
    CHECK(pNtQueryObject((HANDLE)s_noinh, 0, &bi, sizeof(bi), NULL) == 0 && bi.Attributes == 0,
          "NO_HANDLE_INHERIT socket Attributes=%#lx (want 0)", (unsigned long)bi.Attributes);
    CHECK(SetHandleInformation((HANDLE)s_inh, HANDLE_FLAG_INHERIT, 0), "clear inherit");
    CHECK(pNtQueryObject((HANDLE)s_inh, 0, &bi, sizeof(bi), NULL) == 0 && bi.Attributes == 0,
          "cleared inherit Attributes=%#lx (want 0)", (unsigned long)bi.Attributes);
    closesocket(s_inh);
    closesocket(s_noinh);

    /* Overlapped socket NtReadFile / NtWriteFile ByteOffset validation */
    SOCKET c, s;
    make_tcp_pair(&c, &s, WSA_FLAG_OVERLAPPED);
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IOSB_W io, io2;
    char buf[16];
    LARGE_INTEGER off;

    CHECK(pNtReadFile((HANDLE)s, ev, NULL, NULL, &io, buf, sizeof(buf), NULL, NULL) == ST_INVALID_PARAM_W,
          "overlapped NtReadFile NULL offset");
    off.QuadPart = -1;
    CHECK(pNtReadFile((HANDLE)s, ev, NULL, NULL, &io, buf, sizeof(buf), &off, NULL) == ST_INVALID_PARAM_W,
          "overlapped NtReadFile -1 offset");
    off.QuadPart = 1;
    CHECK(pNtReadFile((HANDLE)s, ev, NULL, NULL, &io, buf, sizeof(buf), &off, NULL) == ST_PENDING_W,
          "overlapped NtReadFile +1 offset");

    CHECK(pNtWriteFile((HANDLE)c, NULL, NULL, NULL, &io2, (void *)"abcd", 4, NULL, NULL) == ST_INVALID_PARAM_W,
          "overlapped NtWriteFile NULL offset");
    off.QuadPart = -3;
    CHECK(pNtWriteFile((HANDLE)c, NULL, NULL, NULL, &io2, (void *)"abcd", 4, &off, NULL) == ST_INVALID_PARAM_W,
          "overlapped NtWriteFile -3 offset");
    off.QuadPart = 2;
    CHECK(pNtWriteFile((HANDLE)c, NULL, NULL, NULL, &io2, (void *)"abcd", 4, &off, NULL) == 0 && io2.Information == 4,
          "overlapped NtWriteFile +2 offset");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && io.Status == 0 && io.Information == 4 && !memcmp(buf, "abcd", 4),
          "overlapped NtReadFile completion");
    closesocket(c);
    closesocket(s);

    /* Non-overlapped socket accepts NULL ByteOffset */
    make_tcp_pair(&c, &s, 0);
    CHECK(pNtWriteFile((HANDLE)c, NULL, NULL, NULL, &io2, (void *)"xy", 2, NULL, NULL) == 0 && io2.Information == 2,
          "sync NtWriteFile NULL offset");
    memset(buf, 0, sizeof(buf));
    CHECK(pNtReadFile((HANDLE)s, NULL, NULL, NULL, &io, buf, sizeof(buf), NULL, NULL) == 0 && io.Information == 2 && !memcmp(buf, "xy", 2),
          "sync NtReadFile NULL offset");
    closesocket(c);
    closesocket(s);
    CloseHandle(ev);
}

static void test_afd_xproc_close(void)
{
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 32];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    wsprintfW(cmd, L"\"%ls\" --sleep", exe);
    STARTUPINFOW si = { sizeof(si) };
    PROCESS_INFORMATION pi = {0};
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn helper err=%lu", GetLastError());
    if (!pi.hProcess) return;

    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    LARGE_INTEGER zero = {0};
    struct { BOOL use_ev; void *ctx; BOOL expect_iocp; } cases[] = {
        { TRUE, NULL, FALSE },
        { FALSE, NULL, FALSE },
        { TRUE, (void *)(ULONG_PTR)0xdeadbeef, FALSE },
        { FALSE, (void *)(ULONG_PTR)0xdeadbeef, TRUE },
    };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in a = {0};
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && listen(l, 1) == 0, "afd listen %u", (unsigned)i);
        HANDLE port = CreateIoCompletionPort((HANDLE)l, NULL, 0, 0);
        CHECK(port != NULL, "iocp %u", (unsigned)i);

        AFD_POLL_INFO_W in_p = {0}, out_p = {0};
        in_p.timeout = -50000000LL;
        in_p.count = 1;
        in_p.handles[0].socket = (ULONG_PTR)l;
        in_p.handles[0].flags = ~0;

        IOSB_W io;
        memset(&io, 0xcc, sizeof(io));
        ResetEvent(ev);
        NTSTATUS_W st = pNtDeviceIoControlFile((HANDLE)l, cases[i].use_ev ? ev : NULL, NULL, cases[i].ctx,
                                               &io, IOCTL_AFD_POLL_W, &in_p, sizeof(in_p), &out_p, sizeof(out_p));
        CHECK(st == ST_PENDING_W && io.Status == (NTSTATUS_W)0xcccccccc, "poll pending %u st=%#lx", (unsigned)i, (unsigned long)st);

        HANDLE dup = NULL;
        CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)l, pi.hProcess, &dup, 0, FALSE, DUPLICATE_SAME_ACCESS),
              "dup to child %u err=%lu", (unsigned)i, GetLastError());
        closesocket(l);

        CHECK(io.Status == (NTSTATUS_W)0xcccccccc, "xproc close %u iosb mutated=%#lx", (unsigned)i, (unsigned long)io.Status);

        IOSB_W cio;
        memset(&cio, 0xcc, sizeof(cio));
        ULONG_PTR key = 0xcc, val = 0;
        st = pNtRemoveIoCompletion(port, &key, &val, &cio, &zero);
        if (cases[i].expect_iocp) {
            CHECK(st == 0 && key == 0 && val == (ULONG_PTR)0xdeadbeef && cio.Status == ST_CANCELLED_W,
                  "xproc close %u iocp st=%#lx key=%#Ix val=%#Ix cio=%#lx", (unsigned)i, (unsigned long)st, key, val, (unsigned long)cio.Status);
        } else {
            CHECK(st == (NTSTATUS_W)WAIT_TIMEOUT, "xproc close %u unexpected iocp st=%#lx", (unsigned)i, (unsigned long)st);
        }
        CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "xproc close %u event signaled", (unsigned)i);

        HANDLE back = NULL;
        CHECK(DuplicateHandle(pi.hProcess, dup, GetCurrentProcess(), &back, 0, FALSE, DUPLICATE_SAME_ACCESS | DUPLICATE_CLOSE_SOURCE),
              "dup back %u err=%lu", (unsigned)i, GetLastError());
        if (back) CloseHandle(back);
        CloseHandle(port);
    }

    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 2000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
    CloseHandle(ev);
}

static void test_afunix_reparse(void)
{
    char dir[MAX_PATH], path[MAX_PATH];
    GetTempPathA(sizeof(dir), dir);
    snprintf(path, sizeof(path), "%sw1279_%lu.sock", dir, (unsigned long)GetCurrentProcessId());
    DeleteFileA(path);

    SOCKET u = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(u != INVALID_SOCKET, "socket(AF_UNIX) err=%d", WSAGetLastError());
    SOCKADDR_UN_W sa = {0};
    sa.sun_family = AF_UNIX;
    strncpy(sa.sun_path, path, sizeof(sa.sun_path) - 1);
    CHECK(bind(u, (struct sockaddr *)&sa, sizeof(sa)) == 0, "bind(AF_UNIX) err=%d", WSAGetLastError());
    closesocket(u);

    DWORD attr = GetFileAttributesA(path);
    CHECK(attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_REPARSE_POINT), "afunix attr=%#lx", (unsigned long)attr);

    HANDLE hf = CreateFileA(path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "open afunix reparse err=%lu", GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        REPARSE_BUF_W rb;
        memset(&rb, 0x55, sizeof(rb));
        DWORD br = 0;
        CHECK(!DeviceIoControl(hf, FSCTL_GET_REPARSE_POINT, NULL, 0, &rb, 4, &br, NULL) &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER, "afunix short buf err=%lu", GetLastError());
        CHECK(DeviceIoControl(hf, FSCTL_GET_REPARSE_POINT, NULL, 0, &rb, sizeof(rb), &br, NULL),
              "afunix FSCTL_GET_REPARSE_POINT err=%lu", GetLastError());
        CHECK(rb.ReparseTag == IO_REPARSE_TAG_AF_UNIX_W && rb.ReparseDataLength == 0,
              "afunix tag=%#lx len=%u", (unsigned long)rb.ReparseTag, (unsigned)rb.ReparseDataLength);
        CloseHandle(hf);
    }
    DeleteFileA(path);
}

static void test_connectex_connect_err(void)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = {0};
    int al = sizeof(a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof(a)) == 0 && getsockname(l, (struct sockaddr *)&a, &al) == 0 && listen(l, 2) == 0,
          "connectex listener");

    GUID g = WSAID_CONNECTEX;
    LPFN_CONNECTEX pConnectEx = NULL;
    DWORD br = 0;
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof(g), &pConnectEx, sizeof(pConnectEx), &br, NULL, NULL) == 0 && pConnectEx,
          "get ConnectEx");

    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in ba = {0};
    ba.sin_family = AF_INET;
    ba.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(c, (struct sockaddr *)&ba, sizeof(ba)) == 0, "bind c");

    OVERLAPPED ov = {0};
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL ok = pConnectEx(c, (struct sockaddr *)&a, sizeof(a), NULL, 0, &br, &ov);
    CHECK(ok || WSAGetLastError() == WSA_IO_PENDING, "ConnectEx err=%d", WSAGetLastError());
    SOCKET s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET && WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0, "ConnectEx accept");

    /* Before SO_UPDATE_CONNECT_CONTEXT: connect() -> WSAEINVAL */
    WSASetLastError(0);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof(a)) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
          "connect after ConnectEx pre-update err=%d (want WSAEINVAL)", WSAGetLastError());
    /* After SO_UPDATE_CONNECT_CONTEXT: connect() -> WSAEISCONN */
    CHECK(setsockopt(c, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) == 0, "SO_UPDATE_CONNECT_CONTEXT");
    WSASetLastError(0);
    CHECK(connect(c, (struct sockaddr *)&a, sizeof(a)) == SOCKET_ERROR && WSAGetLastError() == WSAEISCONN,
          "connect after ConnectEx post-update err=%d (want WSAEISCONN)", WSAGetLastError());

    CloseHandle(ov.hEvent);
    closesocket(s);
    closesocket(c);
    closesocket(l);
}

static void test_closehandle_asyncselect_and_oob_udp(void)
{
    HWND hwnd = CreateWindowExA(0, "static", NULL, WS_POPUP, 0, 0, 0, 0, NULL, NULL, 0, NULL);
    CHECK(hwnd != NULL, "CreateWindowExA");
    MSG msg;

    /* 0=closesocket (no FD_CLOSE), 1=CloseHandle (FD_CLOSE), 2=NtClose (FD_CLOSE) */
    for (int how = 0; how < 3; how++) {
        SOCKET c, s;
        make_tcp_pair(&c, &s, WSA_FLAG_OVERLAPPED);
        CHECK(WSAAsyncSelect(c, hwnd, WM_SOCK_W, FD_READ | FD_WRITE | FD_CLOSE) == 0, "WSAAsyncSelect %d", how);
        Sleep(50);
        while (PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE)) {}

        if (how == 0) closesocket(c);
        else if (how == 1) CloseHandle((HANDLE)c);
        else pNtClose((HANDLE)c);

        Sleep(50);
        memset(&msg, 0, sizeof(msg));
        BOOL got = PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE);
        if (how == 0) CHECK(!got, "closesocket should not post FD_CLOSE (lParam=%#Ix)", msg.lParam);
        else CHECK(got && msg.wParam == (WPARAM)c && msg.lParam == FD_CLOSE,
                   "how=%d expected FD_CLOSE got=%d wp=%#Ix lp=%#Ix", how, got, msg.wParam, msg.lParam);
        closesocket(s);
    }

    /* SO_OOBINLINE after MSG_OOB recv + WSAPoll stale POLLPRI */
    {
        SOCKET c, s;
        make_tcp_pair(&c, &s, WSA_FLAG_OVERLAPPED);
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        char b = 0;
        CHECK(send(c, "A", 1, MSG_OOB) == 1, "send oob1");
        Sleep(20);
        CHECK(recv(s, &b, 1, MSG_OOB) == 1 && b == 'A', "recv oob1 b=%#x", (unsigned char)b);
        int one = 1;
        CHECK(setsockopt(s, SOL_SOCKET, SO_OOBINLINE, (const char *)&one, sizeof(one)) == 0, "set SO_OOBINLINE");
        CHECK(send(c, "B", 1, MSG_OOB) == 1, "send oob2");
        Sleep(20);
        b = 0;
        CHECK(recv(s, &b, 1, 0) == 1 && b == 'B', "recv inline oob2 b=%#x", (unsigned char)b);
        WSASetLastError(0);
        CHECK(recv(s, &b, 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK,
              "second recv must not duplicate ghost OOB byte (err=%d)", WSAGetLastError());
        WSAPOLLFD pf = { s, POLLRDNORM | POLLWRNORM | POLLRDBAND, 0 };
        CHECK(WSAPoll(&pf, 1, 0) == 1 && pf.revents == POLLWRNORM,
              "WSAPoll after inline OOB revents=%#x (want POLLWRNORM=0x10)", (unsigned)pf.revents);
        closesocket(c);
        closesocket(s);
    }

    /* UDP WSAEventSelect vs WSAAsyncSelect FD_WRITE/FD_CONNECT */
    {
        SOCKET uc = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in a = {0};
        int al = sizeof(a);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        CHECK(bind(us, (struct sockaddr *)&a, sizeof(a)) == 0 && getsockname(us, (struct sockaddr *)&a, &al) == 0, "bind udp");

        HANDLE wev = WSACreateEvent();
        CHECK(WSAEventSelect(uc, wev, FD_READ | FD_WRITE | FD_CONNECT) == 0, "udp WSAEventSelect");
        CHECK(WaitForSingleObject(wev, 50) == WAIT_TIMEOUT, "unconnected unbound UDP WSAEventSelect must not fire FD_WRITE");
        CHECK(connect(uc, (struct sockaddr *)&a, sizeof(a)) == 0, "udp connect ev");
        WSANETWORKEVENTS ne = {0};
        CHECK(WaitForSingleObject(wev, 200) == WAIT_OBJECT_0 && WSAEnumNetworkEvents(uc, wev, &ne) == 0 &&
              (ne.lNetworkEvents == (FD_CONNECT | FD_WRITE)), "connected UDP WSAEventSelect events=%#lx", (unsigned long)ne.lNetworkEvents);
        /* Bound UDP WSAEventSelect MUST fire FD_WRITE once */
        SOCKET ub = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        struct sockaddr_in ba = {0};
        ba.sin_family = AF_INET;
        ba.sin_addr.s_addr = htonl(INADDR_ANY);
        CHECK(bind(ub, (struct sockaddr *)&ba, sizeof(ba)) == 0, "bind ub");
        WSAResetEvent(wev);
        CHECK(WSAEventSelect(ub, wev, FD_READ | FD_WRITE) == 0, "bound udp WSAEventSelect");
        memset(&ne, 0, sizeof(ne));
        CHECK(WSAEnumNetworkEvents(ub, wev, &ne) == 0 && ne.lNetworkEvents == FD_WRITE,
              "bound UDP WSAEventSelect events=%#lx (want FD_WRITE)", (unsigned long)ne.lNetworkEvents);
        closesocket(ub);
        WSACloseEvent(wev);
        closesocket(uc);

        uc = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        while (PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE)) {}
        CHECK(WSAAsyncSelect(uc, hwnd, WM_SOCK_W, FD_READ | FD_WRITE | FD_CONNECT) == 0, "udp WSAAsyncSelect");
        Sleep(50);
        CHECK(PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE) && msg.lParam == FD_WRITE,
              "unconnected UDP WSAAsyncSelect should post FD_WRITE (lp=%#Ix)", msg.lParam);
        while (PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE)) {}
        CHECK(connect(uc, (struct sockaddr *)&a, sizeof(a)) == 0, "udp connect async");
        Sleep(50);
        CHECK(PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE) && msg.lParam == FD_WRITE,
              "connected UDP WSAAsyncSelect should post FD_WRITE only (lp=%#Ix)", msg.lParam);
        CHECK(!PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE),
              "connected UDP WSAAsyncSelect must not post FD_CONNECT (lp=%#Ix)", msg.lParam);
        closesocket(uc);
        closesocket(us);
    }

    /* recv(len < 0) re-enables FD_READ on WSAAsyncSelect */
    {
        SOCKET c, s;
        make_tcp_pair(&c, &s, WSA_FLAG_OVERLAPPED);
        while (PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE)) {}
        CHECK(WSAAsyncSelect(s, hwnd, WM_SOCK_W, FD_READ) == 0, "async FD_READ");
        CHECK(send(c, "hello", 5, 0) == 5, "send hello");
        Sleep(50);
        CHECK(PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE) && msg.lParam == FD_READ, "initial FD_READ");
        char buf[8];
        CHECK(recv(s, buf, -1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "recv(-1) WSAEFAULT");
        Sleep(50);
        CHECK(PeekMessageA(&msg, hwnd, WM_SOCK_W, WM_SOCK_W, PM_REMOVE) && msg.lParam == FD_READ,
              "recv(-1) must re-post FD_READ on WSAAsyncSelect");
        closesocket(c);
        closesocket(s);
    }

    DestroyWindow(hwnd);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "--sleep")) {
        Sleep(15000);
        return 0;
    }

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtQueryObject = (fn_NtQueryObject)(void *)GetProcAddress(nt, "NtQueryObject");
    pNtReadFile = (fn_NtReadFile)(void *)GetProcAddress(nt, "NtReadFile");
    pNtWriteFile = (fn_NtWriteFile)(void *)GetProcAddress(nt, "NtWriteFile");
    pNtDeviceIoControlFile = (fn_NtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    pNtRemoveIoCompletion = (fn_NtRemoveIoCompletion)(void *)GetProcAddress(nt, "NtRemoveIoCompletion");
    pNtClose = (fn_NtClose)(void *)GetProcAddress(nt, "NtClose");
    CHECK(pNtQueryObject && pNtReadFile && pNtWriteFile && pNtDeviceIoControlFile && pNtRemoveIoCompletion && pNtClose, "ntdll exports");

    test_byte_bool_and_mtu();
    test_obj_inherit_and_nt_rw_offset();
    test_afd_xproc_close();
    test_afunix_reparse();
    test_connectex_connect_err();
    test_closehandle_asyncselect_and_oob_udp();

    WSACleanup();
    if (g_fail) {
        fprintf(stderr, "WAVE_1279 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_1279 OK\n");
    return 0;
}
