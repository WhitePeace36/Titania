/*
 * Regression test for Hunt-15 Sibling Cleanup Worker F (w1440-h15-cln-f):
 *   SIB-H15P6-26 (src/ws2_32_sock.cpp):
 *     - select() post-block fd_set writes (normal ready & closed-during-wait)
 *     - WSAPoll() post-block WSAPOLLFD events read & revents write
 *     - WSARecv() post-block recvd / flags writes (data & MSG_WAITALL timeout)
 *     - WSARecvMsg() post-block WSAMSG / recvd writes
 *     - WSASend() post-block sent write
 *   SIB-H15P6-27 (src/dnsapi.cpp):
 *     - DnsValidateServerStatus() post-wait status write
 *     - DnsQuery_W() & sync DnsQueryEx() post-wait out / res writes
 *     - mDNS callers (DnsServiceBrowse/Register/Resolve/StartMulticastQuery) sanity
 *   SIB-H15P6-13 (src/p4_com_classes.cpp):
 *     - ADORowsetWrapperObj::GetExactPosition() post-AppCall pos/rows writes (!loc & loop)
 *     - ADORowsetWrapperObj::FindTearOff::FindNextRow() post-AppCall obt/hrows writes & rollback
 *     - ADOParametersObj::_NewEnum() post-AppCall *o write & release on fault
 *     - IDataConvert::DataConvert() DBTYPE_IUNKNOWN / DBTYPE_ARRAY post-AddRef writes & release
 *     - SpVoiceObj::Dispatch::Invoke(DISPID=12 Speak) post-AppCall res VARIANT write
 */
#define _WIN32_WINNT 0x0A00
#define INITGUID
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <windns.h>
#include <objbase.h>
#include <oleauto.h>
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

static void *alloc_page(void)
{
    return VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
}

static void protect_page(void *p, DWORD prot)
{
    DWORD old = 0;
    CHECK(VirtualProtect(p, 4096, prot, &old), "VirtualProtect(%#lx) gle=%lu", (unsigned long)prot, (unsigned long)GetLastError());
}

static void free_page(void *p)
{
    if (p) VirtualFree(p, 0, MEM_RELEASE);
}

/* ================================================================== 1. SIB-H15P6-26: ws2_32_sock.cpp */

static int make_tcp_pair(SOCKET *srv_out, SOCKET *cli_out)
{
    *srv_out = INVALID_SOCKET;
    *cli_out = INVALID_SOCKET;
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (l == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(l, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(l, 2) != 0) {
        closesocket(l);
        return 0;
    }
    int sl = sizeof sa;
    if (getsockname(l, (struct sockaddr *)&sa, &sl) != 0) {
        closesocket(l);
        return 0;
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET || connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) {
        if (c != INVALID_SOCKET) closesocket(c);
        closesocket(l);
        return 0;
    }
    SOCKET a = accept(l, NULL, NULL);
    closesocket(l);
    if (a == INVALID_SOCKET) {
        closesocket(c);
        return 0;
    }
    *srv_out = a;
    *cli_out = c;
    return 1;
}

struct sel_arg {
    fd_set *rs;
    fd_set *ws;
    HANDLE started;
    int rc;
    int wsa;
};

static DWORD WINAPI sel_thread(void *p)
{
    struct sel_arg *a = (struct sel_arg *)p;
    struct timeval tv = { 4, 0 };
    SetEvent(a->started);
    WSASetLastError(0);
    a->rc = select(0, a->rs, a->ws, NULL, &tv);
    a->wsa = WSAGetLastError();
    return 0;
}

static void test_ws2_select(void)
{
    /* 1a: select() read-set becomes PAGE_READONLY while blocked */
    {
        SOCKET s_srv, s_cli;
        CHECK(make_tcp_pair(&s_srv, &s_cli), "ws2_select 1a tcp pair");
        if (s_srv != INVALID_SOCKET) {
            fd_set *rs = (fd_set *)alloc_page();
            FD_ZERO(rs);
            FD_SET(s_srv, rs);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct sel_arg arg = { rs, NULL, ev, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, sel_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            protect_page(rs, PAGE_READONLY);
            char b = 'X';
            CHECK(send(s_cli, &b, 1, 0) == 1, "ws2_select 1a send");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_select 1a thread");
            CHECK(arg.rc == SOCKET_ERROR && arg.wsa == WSAEFAULT,
                  "ws2_select 1a rc=%d wsa=%d expected -1/10014", arg.rc, arg.wsa);
            CloseHandle(th);
            CloseHandle(ev);
            free_page(rs);
            closesocket(s_srv);
            closesocket(s_cli);
        }
    }
    /* 1b: select() write-set closed during wait with ws PAGE_READONLY */
    {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        CHECK(s != INVALID_SOCKET, "ws2_select 1b socket");
        if (s != INVALID_SOCKET) {
            fd_set *ws = (fd_set *)alloc_page();
            FD_ZERO(ws);
            FD_SET(s, ws);
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct sel_arg arg = { NULL, ws, ev, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, sel_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            protect_page(ws, PAGE_READONLY);
            closesocket(s);
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_select 1b thread");
            CHECK(arg.rc == SOCKET_ERROR && (arg.wsa == WSAEFAULT || arg.wsa == WSAENOTSOCK),
                  "ws2_select 1b rc=%d wsa=%d", arg.rc, arg.wsa);
            CloseHandle(th);
            CloseHandle(ev);
            free_page(ws);
        }
    }
    /* 1c: positive sanity */
    {
        SOCKET s_srv, s_cli;
        CHECK(make_tcp_pair(&s_srv, &s_cli), "ws2_select 1c tcp pair");
        if (s_srv != INVALID_SOCKET) {
            char b = 'Z';
            CHECK(send(s_cli, &b, 1, 0) == 1, "ws2_select 1c send");
            fd_set rs;
            FD_ZERO(&rs);
            FD_SET(s_srv, &rs);
            struct timeval tv = { 1, 0 };
            int r = select(0, &rs, NULL, NULL, &tv);
            CHECK(r == 1 && FD_ISSET(s_srv, &rs), "ws2_select 1c positive r=%d", r);
            closesocket(s_srv);
            closesocket(s_cli);
        }
    }
}

struct poll_arg {
    WSAPOLLFD *fds;
    HANDLE started;
    int rc;
    int wsa;
};

static DWORD WINAPI poll_thread(void *p)
{
    struct poll_arg *a = (struct poll_arg *)p;
    SetEvent(a->started);
    WSASetLastError(0);
    a->rc = WSAPoll(a->fds, 1, 4000);
    a->wsa = WSAGetLastError();
    return 0;
}

static void test_ws2_poll(void)
{
    SOCKET s_srv, s_cli;
    CHECK(make_tcp_pair(&s_srv, &s_cli), "ws2_poll tcp pair");
    if (s_srv == INVALID_SOCKET) return;

    /* 2a: WSAPoll fds becomes PAGE_NOACCESS while blocked */
    {
        WSAPOLLFD *fds = (WSAPOLLFD *)alloc_page();
        fds[0].fd = s_srv;
        fds[0].events = POLLRDNORM;
        fds[0].revents = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct poll_arg arg = { fds, ev, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, poll_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(40);
        protect_page(fds, PAGE_NOACCESS);
        char b = 'P';
        CHECK(send(s_cli, &b, 1, 0) == 1, "ws2_poll send");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_poll thread");
        CHECK(arg.rc == SOCKET_ERROR && arg.wsa == WSAEFAULT,
              "ws2_poll rc=%d wsa=%d expected -1/10014", arg.rc, arg.wsa);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(fds);
    }
    /* 2b: positive sanity */
    {
        WSAPOLLFD fds = { s_srv, POLLRDNORM, 0 };
        int r = WSAPoll(&fds, 1, 500);
        CHECK(r == 1 && (fds.revents & POLLRDNORM), "ws2_poll positive r=%d revents=%#x", r, (unsigned)fds.revents);
    }
    closesocket(s_srv);
    closesocket(s_cli);
}

struct wsa_recv_arg {
    SOCKET s;
    WSABUF wb;
    DWORD *recvd;
    DWORD *flags;
    HANDLE started;
    int rc;
    int wsa;
};

static DWORD WINAPI wsa_recv_thread(void *p)
{
    struct wsa_recv_arg *a = (struct wsa_recv_arg *)p;
    SetEvent(a->started);
    WSASetLastError(0);
    a->rc = WSARecv(a->s, &a->wb, 1, a->recvd, a->flags, NULL, NULL);
    a->wsa = WSAGetLastError();
    return 0;
}

static void test_ws2_recv(void)
{
    SOCKET s_srv, s_cli;
    CHECK(make_tcp_pair(&s_srv, &s_cli), "ws2_recv tcp pair");
    if (s_srv == INVALID_SOCKET) return;

    /* 3a: recvd becomes PAGE_READONLY during blocking WSARecv */
    {
        char buf[16];
        DWORD *recvd = (DWORD *)alloc_page();
        DWORD flags = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct wsa_recv_arg arg = { s_srv, { sizeof buf, buf }, recvd, &flags, ev, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, wsa_recv_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(40);
        protect_page(recvd, PAGE_READONLY);
        CHECK(send(s_cli, "hi", 2, 0) == 2, "ws2_recv 3a send");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_recv 3a thread");
        CHECK(arg.rc == SOCKET_ERROR && arg.wsa == WSAEFAULT,
              "ws2_recv 3a rc=%d wsa=%d expected -1/10014", arg.rc, arg.wsa);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(recvd);
    }
    /* 3b: flags becomes PAGE_READONLY during blocking WSARecv */
    {
        char buf[16];
        DWORD recvd = 0;
        DWORD *flags = (DWORD *)alloc_page();
        *flags = 0;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct wsa_recv_arg arg = { s_srv, { sizeof buf, buf }, &recvd, flags, ev, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, wsa_recv_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(40);
        protect_page(flags, PAGE_READONLY);
        CHECK(send(s_cli, "ok", 2, 0) == 2, "ws2_recv 3b send");
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_recv 3b thread");
        CHECK(arg.rc == SOCKET_ERROR && arg.wsa == WSAEFAULT,
              "ws2_recv 3b rc=%d wsa=%d expected -1/10014", arg.rc, arg.wsa);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(flags);
    }
    /* 3c: MSG_WAITALL timeout with flags PAGE_READONLY */
    {
        DWORD rto = 120;
        setsockopt(s_srv, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        char buf[16];
        DWORD recvd = 0;
        DWORD *flags = (DWORD *)alloc_page();
        *flags = MSG_WAITALL;
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct wsa_recv_arg arg = { s_srv, { sizeof buf, buf }, &recvd, flags, ev, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, wsa_recv_thread, &arg, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(30);
        protect_page(flags, PAGE_READONLY);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_recv 3c thread");
        CHECK(arg.rc == SOCKET_ERROR && (arg.wsa == WSAEFAULT || arg.wsa == WSAETIMEDOUT),
              "ws2_recv 3c rc=%d wsa=%d", arg.rc, arg.wsa);
        CloseHandle(th);
        CloseHandle(ev);
        free_page(flags);
        rto = 0;
        setsockopt(s_srv, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
    }
    /* 3d: positive sanity */
    {
        char buf[16] = { 0 };
        DWORD recvd = 0, flags = 0;
        WSABUF wb = { sizeof buf, buf };
        CHECK(send(s_cli, "abc", 3, 0) == 3, "ws2_recv 3d send");
        int rc = WSARecv(s_srv, &wb, 1, &recvd, &flags, NULL, NULL);
        CHECK(rc == 0 && recvd == 3 && memcmp(buf, "abc", 3) == 0, "ws2_recv 3d positive rc=%d recvd=%lu", rc, (unsigned long)recvd);
    }
    closesocket(s_srv);
    closesocket(s_cli);
}

struct wsa_recvmsg_arg {
    LPFN_WSARECVMSG fn;
    SOCKET s;
    WSAMSG *msg;
    DWORD *recvd;
    HANDLE started;
    int rc;
    int wsa;
};

static DWORD WINAPI wsa_recvmsg_thread(void *p)
{
    struct wsa_recvmsg_arg *a = (struct wsa_recvmsg_arg *)p;
    SetEvent(a->started);
    WSASetLastError(0);
    a->rc = a->fn(a->s, a->msg, a->recvd, NULL, NULL);
    a->wsa = WSAGetLastError();
    return 0;
}

static void test_ws2_recvmsg(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET && tx != INVALID_SOCKET, "ws2_recvmsg sockets");
    if (s == INVALID_SOCKET || tx == INVALID_SOCKET) {
        if (s != INVALID_SOCKET) closesocket(s);
        if (tx != INVALID_SOCKET) closesocket(tx);
        return;
    }
    GUID guid_rm = WSAID_WSARECVMSG;
    LPFN_WSARECVMSG fnRecvMsg = NULL;
    DWORD outb = 0;
    CHECK(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_rm, sizeof guid_rm,
                   &fnRecvMsg, sizeof fnRecvMsg, &outb, NULL, NULL) == 0 && fnRecvMsg != NULL,
          "ws2_recvmsg WSAIoctl");
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(s, (struct sockaddr *)&sa, sizeof sa) == 0, "ws2_recvmsg bind");
    int sl = sizeof sa;
    CHECK(getsockname(s, (struct sockaddr *)&sa, &sl) == 0, "ws2_recvmsg getsockname");

    if (fnRecvMsg) {
        /* 4a: WSAMSG page becomes PAGE_READONLY during blocking WSARecvMsg */
        {
            char data[32], ctl[64];
            struct sockaddr_in peer;
            WSABUF wb = { sizeof data, data };
            WSAMSG *msg = (WSAMSG *)alloc_page();
            memset(msg, 0, sizeof *msg);
            msg->name = (LPSOCKADDR)&peer;
            msg->namelen = sizeof peer;
            msg->lpBuffers = &wb;
            msg->dwBufferCount = 1;
            msg->Control.buf = ctl;
            msg->Control.len = sizeof ctl;
            DWORD recvd = 0;
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct wsa_recvmsg_arg arg = { fnRecvMsg, s, msg, &recvd, ev, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, wsa_recvmsg_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            protect_page(msg, PAGE_READONLY);
            CHECK(sendto(tx, "dg01", 4, 0, (struct sockaddr *)&sa, sizeof sa) == 4, "ws2_recvmsg 4a sendto");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_recvmsg 4a thread");
            CHECK(arg.rc == SOCKET_ERROR && arg.wsa == WSAEFAULT,
                  "ws2_recvmsg 4a rc=%d wsa=%d expected -1/10014", arg.rc, arg.wsa);
            CloseHandle(th);
            CloseHandle(ev);
            free_page(msg);
        }
        /* 4b: recvd page becomes PAGE_READONLY during blocking WSARecvMsg */
        {
            char data[32], ctl[64];
            struct sockaddr_in peer;
            WSABUF wb = { sizeof data, data };
            WSAMSG msg;
            memset(&msg, 0, sizeof msg);
            msg.name = (LPSOCKADDR)&peer;
            msg.namelen = sizeof peer;
            msg.lpBuffers = &wb;
            msg.dwBufferCount = 1;
            msg.Control.buf = ctl;
            msg.Control.len = sizeof ctl;
            DWORD *recvd = (DWORD *)alloc_page();
            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            struct wsa_recvmsg_arg arg = { fnRecvMsg, s, &msg, recvd, ev, 0, 0 };
            HANDLE th = CreateThread(NULL, 0, wsa_recvmsg_thread, &arg, 0, NULL);
            WaitForSingleObject(ev, 2000);
            Sleep(40);
            protect_page(recvd, PAGE_READONLY);
            CHECK(sendto(tx, "dg02", 4, 0, (struct sockaddr *)&sa, sizeof sa) == 4, "ws2_recvmsg 4b sendto");
            CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_recvmsg 4b thread");
            CHECK(arg.rc == SOCKET_ERROR && arg.wsa == WSAEFAULT,
                  "ws2_recvmsg 4b rc=%d wsa=%d expected -1/10014", arg.rc, arg.wsa);
            CloseHandle(th);
            CloseHandle(ev);
            free_page(recvd);
        }
        /* 4c: positive sanity */
        {
            char data[32] = { 0 }, ctl[64];
            struct sockaddr_in peer;
            WSABUF wb = { sizeof data, data };
            WSAMSG msg;
            memset(&msg, 0, sizeof msg);
            msg.name = (LPSOCKADDR)&peer;
            msg.namelen = sizeof peer;
            msg.lpBuffers = &wb;
            msg.dwBufferCount = 1;
            msg.Control.buf = ctl;
            msg.Control.len = sizeof ctl;
            DWORD recvd = 0;
            CHECK(sendto(tx, "ping", 4, 0, (struct sockaddr *)&sa, sizeof sa) == 4, "ws2_recvmsg 4c sendto");
            int rc = fnRecvMsg(s, &msg, &recvd, NULL, NULL);
            CHECK(rc == 0 && recvd == 4 && memcmp(data, "ping", 4) == 0 && msg.namelen == sizeof(struct sockaddr_in),
                  "ws2_recvmsg 4c positive rc=%d recvd=%lu", rc, (unsigned long)recvd);
        }
    }
    closesocket(s);
    closesocket(tx);
}

struct wsa_send_arg {
    SOCKET s;
    WSABUF wb;
    DWORD *sent;
    HANDLE started;
    int rc;
    int wsa;
};

static DWORD WINAPI wsa_send_thread(void *p)
{
    struct wsa_send_arg *a = (struct wsa_send_arg *)p;
    SetEvent(a->started);
    WSASetLastError(0);
    a->rc = WSASend(a->s, &a->wb, 1, a->sent, 0, NULL, NULL);
    a->wsa = WSAGetLastError();
    return 0;
}

static void test_ws2_send(void)
{
    SOCKET s_srv, s_cli;
    CHECK(make_tcp_pair(&s_srv, &s_cli), "ws2_send tcp pair");
    if (s_srv == INVALID_SOCKET) return;

    int sb = 4096;
    setsockopt(s_cli, SOL_SOCKET, SO_SNDBUF, (const char *)&sb, sizeof sb);
    setsockopt(s_srv, SOL_SOCKET, SO_RCVBUF, (const char *)&sb, sizeof sb);

    /* Pre-fill TCP kernel buffers + AFD snd_buf with 2 MiB so the next blocking WSASend is guaranteed
     * to block until s_srv drains it (snd_buf cannot empty while s_srv is unread). */
    size_t big_sz = 2u * 1024u * 1024u;
    char *big = (char *)malloc(big_sz);
    CHECK(big != NULL, "ws2_send malloc");
    if (!big) { closesocket(s_srv); closesocket(s_cli); return; }
    memset(big, 'A', big_sz);
    int pre = send(s_cli, big, (int)big_sz, 0);
    CHECK(pre > 0, "ws2_send prefill pre=%d", pre);
    free(big);

    char chunk[4096];
    memset(chunk, 'B', sizeof chunk);
    DWORD *sent = (DWORD *)alloc_page();
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    struct wsa_send_arg arg = { s_cli, { sizeof chunk, chunk }, sent, ev, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, wsa_send_thread, &arg, 0, NULL);
    WaitForSingleObject(ev, 2000);
    Sleep(40);
    protect_page(sent, PAGE_READONLY);

    /* Drain peer so blocking WSASend wakes and completes */
    u_long rnb = 1;
    ioctlsocket(s_srv, FIONBIO, &rnb);
    char drain[65536];
    for (int i = 0; i < 4096; i++) {
        int k = recv(s_srv, drain, sizeof drain, 0);
        if (k <= 0) {
            if (WaitForSingleObject(th, 10) == WAIT_OBJECT_0) break;
            Sleep(5);
        }
    }
    CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "ws2_send thread");
    CHECK(arg.rc == SOCKET_ERROR && arg.wsa == WSAEFAULT,
          "ws2_send rc=%d wsa=%d expected -1/10014", arg.rc, arg.wsa);
    CloseHandle(th);
    CloseHandle(ev);
    free_page(sent);

    /* Positive WSASend check */
    DWORD sent_ok = 0;
    WSABUF wb = { 4, "test" };
    CHECK(WSASend(s_cli, &wb, 1, &sent_ok, 0, NULL, NULL) == 0 && sent_ok == 4, "ws2_send positive");
    closesocket(s_srv);
    closesocket(s_cli);
}

/* ================================================================== 2. SIB-H15P6-27: dnsapi.cpp */

typedef struct {
    ULONG Version;
    PCWSTR QueryName;
    WORD QueryType;
    ULONG64 QueryOptions;
    void *pDnsServerList;
    ULONG InterfaceIndex;
    void *pQueryCompletionCallback;
    void *pQueryContext;
} DNS_QUERY_REQUEST_t;

typedef DWORD (WINAPI *pDnsValidateServerStatus_t)(PSOCKADDR, PCWSTR, PDWORD);
typedef DNS_STATUS (WINAPI *pDnsQuery_W_t)(PCWSTR, WORD, DWORD, PVOID, PDNS_RECORD *, PVOID *);
typedef DNS_STATUS (WINAPI *pDnsQueryEx_t)(DNS_QUERY_REQUEST_t *, PDNS_QUERY_RESULT, void *);
typedef void (WINAPI *pDnsRecFree_t)(PDNS_RECORD, DNS_FREE_TYPE);
typedef PDNS_SERVICE_INSTANCE (WINAPI *pDnsSvcCtor_t)(PCWSTR, PCWSTR, PIP4_ADDRESS, PIP6_ADDRESS, WORD, WORD, WORD, DWORD, PCWSTR *, PCWSTR *);
typedef void (WINAPI *pDnsSvcFreeInst_t)(PDNS_SERVICE_INSTANCE);
typedef DWORD (WINAPI *pDnsSvcBrowse_t)(PDNS_SERVICE_BROWSE_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD (WINAPI *pDnsSvcBrowseCancel_t)(PDNS_SERVICE_CANCEL);
typedef DWORD (WINAPI *pDnsSvcReg_t)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD (WINAPI *pDnsSvcDeReg_t)(PDNS_SERVICE_REGISTER_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD (WINAPI *pDnsSvcResolve_t)(PDNS_SERVICE_RESOLVE_REQUEST, PDNS_SERVICE_CANCEL);
typedef DWORD (WINAPI *pDnsSvcResolveCancel_t)(PDNS_SERVICE_CANCEL);
typedef DNS_STATUS (WINAPI *pDnsStartMdns_t)(PMDNS_QUERY_REQUEST, PMDNS_QUERY_HANDLE);
typedef DNS_STATUS (WINAPI *pDnsStopMdns_t)(PMDNS_QUERY_HANDLE);

/* Build a minimal DNS A-record response echoing the question section from req */
static int build_dns_a_reply(const BYTE *req, int rlen, BYTE *out, int out_cap)
{
    if (rlen < 12 || out_cap < rlen + 16) return 0;
    /* Find end of QNAME */
    int p = 12;
    while (p < rlen && req[p] != 0) p += 1 + req[p];
    if (p + 5 > rlen) return 0;
    int qend = p + 5;
    memcpy(out, req, (size_t)qend);
    out[2] = 0x81; out[3] = 0x80; /* QR=1 RD=1 RA=1 NOERROR */
    out[4] = 0; out[5] = 1;       /* QDCOUNT=1 */
    out[6] = 0; out[7] = 1;       /* ANCOUNT=1 */
    out[8] = 0; out[9] = 0;
    out[10] = 0; out[11] = 0;
    int o = qend;
    out[o++] = 0xC0; out[o++] = 0x0C; /* Name ptr -> offset 12 */
    out[o++] = 0x00; out[o++] = 0x01; /* TYPE A */
    out[o++] = 0x00; out[o++] = 0x01; /* CLASS IN */
    out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 60; /* TTL 60 */
    out[o++] = 0; out[o++] = 4;       /* RDLENGTH 4 */
    out[o++] = 127; out[o++] = 0; out[o++] = 0; out[o++] = 42; /* 127.0.0.42 */
    return o;
}

struct val_arg {
    pDnsValidateServerStatus_t fn;
    struct sockaddr_in sa;
    DWORD *status;
    DWORD rc;
};

static DWORD WINAPI val_thread(void *p)
{
    struct val_arg *a = (struct val_arg *)p;
    a->rc = a->fn((PSOCKADDR)&a->sa, L"example.com", a->status);
    return 0;
}

static void test_dns_val(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    pDnsValidateServerStatus_t fnVal = hdns ? (pDnsValidateServerStatus_t)GetProcAddress(hdns, "DnsValidateServerStatus") : NULL;
    CHECK(fnVal != NULL, "dns_val export missing");
    if (!fnVal) return;

    SOCKET srv = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "dns_val bind");
    int sl = sizeof sa;
    getsockname(srv, (struct sockaddr *)&sa, &sl);
    DWORD rto = 3000;
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);

    /* 5a: status page becomes PAGE_READONLY while DnsValidateServerStatus blocks on UDP probe */
    {
        DWORD *st = (DWORD *)alloc_page();
        *st = 0xDEADBEEF;
        struct val_arg arg = { fnVal, sa, st, 0xFFFF };
        HANDLE th = CreateThread(NULL, 0, val_thread, &arg, 0, NULL);
        BYTE pkt[512], rep[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(srv, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
        CHECK(n >= 12, "dns_val 5a recvfrom n=%d", n);
        protect_page(st, PAGE_READONLY);
        int rlen = build_dns_a_reply(pkt, n, rep, sizeof rep);
        if (rlen > 0) sendto(srv, (const char *)rep, rlen, 0, (struct sockaddr *)&from, fl);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "dns_val 5a thread");
        CHECK(arg.rc == ERROR_INVALID_PARAMETER, "dns_val 5a rc=%lu expected 87", (unsigned long)arg.rc);
        CloseHandle(th);
        free_page(st);
    }
    /* 5b: positive sanity */
    {
        DWORD st = 0xDEADBEEF;
        struct val_arg arg = { fnVal, sa, &st, 0xFFFF };
        HANDLE th = CreateThread(NULL, 0, val_thread, &arg, 0, NULL);
        BYTE pkt[512], rep[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(srv, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
        int rlen = build_dns_a_reply(pkt, n, rep, sizeof rep);
        if (rlen > 0) sendto(srv, (const char *)rep, rlen, 0, (struct sockaddr *)&from, fl);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "dns_val 5b thread");
        CHECK(arg.rc == 0 && st == 0, "dns_val 5b positive rc=%lu st=%lu", (unsigned long)arg.rc, (unsigned long)st);
        CloseHandle(th);
    }
    closesocket(srv);
}

struct dq_arg {
    pDnsQuery_W_t fn;
    const WCHAR *name;
    PDNS_RECORD *out;
    DNS_STATUS rc;
};

static DWORD WINAPI dq_thread(void *p)
{
    struct dq_arg *a = (struct dq_arg *)p;
    a->rc = a->fn(a->name, DNS_TYPE_A, DNS_QUERY_BYPASS_CACHE, NULL, a->out, NULL);
    return 0;
}

struct dqx_arg {
    pDnsQueryEx_t fn;
    DNS_QUERY_REQUEST_t req;
    DNS_QUERY_RESULT *res;
    DNS_STATUS rc;
};

static DWORD WINAPI dqx_thread(void *p)
{
    struct dqx_arg *a = (struct dqx_arg *)p;
    a->rc = a->fn(&a->req, a->res, NULL);
    return 0;
}

static void test_dns_query(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    pDnsQuery_W_t fnQ = hdns ? (pDnsQuery_W_t)GetProcAddress(hdns, "DnsQuery_W") : NULL;
    pDnsQueryEx_t fnQEx = hdns ? (pDnsQueryEx_t)GetProcAddress(hdns, "DnsQueryEx") : NULL;
    pDnsRecFree_t fnFree = hdns ? (pDnsRecFree_t)GetProcAddress(hdns, "DnsRecordListFree") : NULL;
    CHECK(fnQ && fnQEx && fnFree, "dns_query exports missing");
    if (!fnQ || !fnQEx || !fnFree) return;

    SOCKET srv = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "dns_query bind");
    int sl = sizeof sa;
    getsockname(srv, (struct sockaddr *)&sa, &sl);
    DWORD rto = 3000;
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);

    char env_srv[64];
    snprintf(env_srv, sizeof env_srv, "127.0.0.1:%u", (unsigned)ntohs(sa.sin_port));
    SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", env_srv);

    /* 6a: DnsQuery_W out becomes PAGE_READONLY during blocking wire query */
    {
        PDNS_RECORD *out_p = (PDNS_RECORD *)alloc_page();
        *out_p = NULL;
        struct dq_arg arg = { fnQ, L"q6a.clnf.test", out_p, -1 };
        HANDLE th = CreateThread(NULL, 0, dq_thread, &arg, 0, NULL);
        BYTE pkt[512], rep[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(srv, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
        CHECK(n >= 12, "dns_query 6a recvfrom n=%d", n);
        protect_page(out_p, PAGE_READONLY);
        int rlen = build_dns_a_reply(pkt, n, rep, sizeof rep);
        if (rlen > 0) sendto(srv, (const char *)rep, rlen, 0, (struct sockaddr *)&from, fl);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "dns_query 6a thread");
        CHECK(arg.rc == ERROR_INVALID_PARAMETER, "dns_query 6a rc=%ld expected 87", (long)arg.rc);
        CloseHandle(th);
        free_page(out_p);
    }
    /* 6b: sync DnsQueryEx res becomes PAGE_READONLY during blocking wire query */
    {
        DNS_QUERY_RESULT *res = (DNS_QUERY_RESULT *)alloc_page();
        memset(res, 0, sizeof *res);
        res->Version = DNS_QUERY_REQUEST_VERSION1;
        struct dqx_arg arg;
        memset(&arg, 0, sizeof arg);
        arg.fn = fnQEx;
        arg.req.Version = DNS_QUERY_REQUEST_VERSION1;
        arg.req.QueryName = L"q6b.clnf.test";
        arg.req.QueryType = DNS_TYPE_A;
        arg.req.QueryOptions = DNS_QUERY_BYPASS_CACHE;
        arg.res = res;
        arg.rc = -1;
        HANDLE th = CreateThread(NULL, 0, dqx_thread, &arg, 0, NULL);
        BYTE pkt[512], rep[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(srv, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
        CHECK(n >= 12, "dns_query 6b recvfrom n=%d", n);
        protect_page(res, PAGE_READONLY);
        int rlen = build_dns_a_reply(pkt, n, rep, sizeof rep);
        if (rlen > 0) sendto(srv, (const char *)rep, rlen, 0, (struct sockaddr *)&from, fl);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "dns_query 6b thread");
        CHECK(arg.rc == ERROR_INVALID_PARAMETER, "dns_query 6b rc=%ld expected 87", (long)arg.rc);
        CloseHandle(th);
        free_page(res);
    }
    /* 6c: positive DnsQuery_W */
    {
        PDNS_RECORD rec = NULL;
        struct dq_arg arg = { fnQ, L"q6c.clnf.test", &rec, -1 };
        HANDLE th = CreateThread(NULL, 0, dq_thread, &arg, 0, NULL);
        BYTE pkt[512], rep[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(srv, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
        int rlen = build_dns_a_reply(pkt, n, rep, sizeof rep);
        if (rlen > 0) sendto(srv, (const char *)rep, rlen, 0, (struct sockaddr *)&from, fl);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "dns_query 6c thread");
        CHECK(arg.rc == 0 && rec != NULL && rec->Data.A.IpAddress == 0x2A00007Fu,
              "dns_query 6c positive rc=%ld rec=%p", (long)arg.rc, (void *)rec);
        if (rec) fnFree(rec, DnsFreeRecordList);
        CloseHandle(th);
    }
    SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", NULL);
    closesocket(srv);
}

typedef DNS_STATUS (WINAPI *pDnsFindAuthZone_t)(PCSTR, DWORD, void *, void **);
typedef void (WINAPI *pDnsFreeNetInfo_t)(void *);
typedef int (WINAPI *pDnsCreateSocket_t)(int, DWORD, WORD);
typedef void (WINAPI *pDnsCloseSocket_t)(int);
typedef int (WINAPI *pSocketRecvFrom_t)(int, void *, int, void *, int *, void *, void *, void *, void *, void *);

/* Build a minimal DNS SOA-record response echoing the question section from req */
static int build_dns_soa_reply(const BYTE *req, int rlen, BYTE *out, int out_cap)
{
    if (rlen < 12 || out_cap < rlen + 40) return 0;
    int p = 12;
    while (p < rlen && req[p] != 0) p += 1 + req[p];
    if (p + 5 > rlen) return 0;
    int qend = p + 5;
    memcpy(out, req, (size_t)qend);
    out[2] = 0x85; out[3] = 0x80; /* QR=1 AA=1 RD=1 RA=1 NOERROR */
    out[4] = 0; out[5] = 1;       /* QDCOUNT=1 */
    out[6] = 0; out[7] = 1;       /* ANCOUNT=1 */
    out[8] = 0; out[9] = 0;
    out[10] = 0; out[11] = 0;
    int o = qend;
    out[o++] = 0xC0; out[o++] = 0x0C; /* Name ptr -> offset 12 */
    out[o++] = 0x00; out[o++] = 0x06; /* TYPE SOA */
    out[o++] = 0x00; out[o++] = 0x01; /* CLASS IN */
    out[o++] = 0; out[o++] = 0; out[o++] = 0; out[o++] = 60; /* TTL 60 */
    out[o++] = 0; out[o++] = 24;      /* RDLENGTH = 2+2+20 */
    out[o++] = 0xC0; out[o++] = 0x0C; /* MNAME */
    out[o++] = 0xC0; out[o++] = 0x0C; /* RNAME */
    memset(out + o, 0, 20);
    out[o + 3] = 1; /* serial=1 */
    out[o + 7] = 60; /* refresh=60 */
    out[o + 11] = 60; /* retry=60 */
    out[o + 15] = 60; /* expire=60 */
    out[o + 19] = 60; /* minimum=60 */
    o += 20;
    return o;
}

struct faz_arg {
    pDnsFindAuthZone_t fn;
    const char *name;
    void **out;
    DNS_STATUS rc;
};

static DWORD WINAPI faz_thread(void *p)
{
    struct faz_arg *a = (struct faz_arg *)p;
    a->rc = a->fn(a->name, DNS_QUERY_BYPASS_CACHE, NULL, a->out);
    return 0;
}

static void test_dns_faz_srf(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    pDnsFindAuthZone_t fnFaz = hdns ? (pDnsFindAuthZone_t)GetProcAddress(hdns, "DnsFindAuthoritativeZone") : NULL;
    pDnsFreeNetInfo_t fnFreeNI = hdns ? (pDnsFreeNetInfo_t)GetProcAddress(hdns, "DnsFreeNetworkInformation") : NULL;
    pDnsCreateSocket_t fnCS = hdns ? (pDnsCreateSocket_t)GetProcAddress(hdns, "Dns_CreateSocket") : NULL;
    pDnsCloseSocket_t fnCloseS = hdns ? (pDnsCloseSocket_t)GetProcAddress(hdns, "Dns_CloseSocket") : NULL;
    pSocketRecvFrom_t fnRF = hdns ? (pSocketRecvFrom_t)GetProcAddress(hdns, "Socket_RecvFrom") : NULL;
    CHECK(fnFaz && fnFreeNI && fnCS && fnCloseS && fnRF, "dns_faz_srf exports");
    if (!fnFaz || !fnFreeNI || !fnCS || !fnCloseS || !fnRF) return;

    SOCKET srv = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(srv != INVALID_SOCKET && bind(srv, (struct sockaddr *)&sa, sizeof sa) == 0, "dns_faz bind");
    int sl = sizeof sa;
    getsockname(srv, (struct sockaddr *)&sa, &sl);
    DWORD rto = 3000;
    setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);

    char env_srv[64];
    snprintf(env_srv, sizeof env_srv, "127.0.0.1:%u", (unsigned)ntohs(sa.sin_port));
    SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", env_srv);

    /* R1: DnsFindAuthoritativeZone ppNetworkInfo -> PAGE_READONLY during wire SOA query */
    {
        void **out_pg = (void **)alloc_page();
        *out_pg = NULL;
        struct faz_arg arg = { fnFaz, "faz1.clnf.test", out_pg, -1 };
        HANDLE th = CreateThread(NULL, 0, faz_thread, &arg, 0, NULL);
        BYTE pkt[512], rep[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(srv, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
        CHECK(n >= 12, "dns_faz recvfrom n=%d", n);
        protect_page(out_pg, PAGE_READONLY);
        int rlen = build_dns_soa_reply(pkt, n, rep, sizeof rep);
        if (rlen > 0) sendto(srv, (const char *)rep, rlen, 0, (struct sockaddr *)&from, fl);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "dns_faz thread");
        CHECK(arg.rc == ERROR_INVALID_PARAMETER, "dns_faz RO rc=%ld expected 87", (long)arg.rc);
        CloseHandle(th);
        free_page(out_pg);
    }
    /* Positive DnsFindAuthoritativeZone */
    {
        void *ni = NULL;
        struct faz_arg arg = { fnFaz, "faz2.clnf.test", &ni, -1 };
        HANDLE th = CreateThread(NULL, 0, faz_thread, &arg, 0, NULL);
        BYTE pkt[512], rep[512];
        struct sockaddr_in from;
        int fl = sizeof from;
        int n = recvfrom(srv, (char *)pkt, sizeof pkt, 0, (struct sockaddr *)&from, &fl);
        int rlen = build_dns_soa_reply(pkt, n, rep, sizeof rep);
        if (rlen > 0) sendto(srv, (const char *)rep, rlen, 0, (struct sockaddr *)&from, fl);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "dns_faz pos thread");
        CHECK(arg.rc == 0 && ni != NULL, "dns_faz pos rc=%ld ni=%p", (long)arg.rc, ni);
        if (ni) fnFreeNI(ni);
        CloseHandle(th);
    }
    SetEnvironmentVariableA("TITANIA_TEST_DNS_SERVER", NULL);
    closesocket(srv);

    /* R2: Socket_RecvFrom with PAGE_READONLY salen must fail cleanly (-1) via tt_poke_copy */
    {
        int s = fnCS(SOCK_STREAM, 0, 0);
        CHECK(s >= 0, "dns_srf Dns_CreateSocket s=%d", s);
        if (s >= 0) {
            char buf[32];
            struct sockaddr_in peer;
            int *salen_pg = (int *)alloc_page();
            *salen_pg = sizeof peer;
            protect_page(salen_pg, PAGE_READONLY);
            int r = fnRF(s, buf, sizeof buf, &peer, salen_pg, NULL, NULL, NULL, NULL, NULL);
            CHECK(r == -1, "dns_srf RO salen r=%d expected -1", r);
            free_page(salen_pg);
            fnCloseS(s);
        }
    }
}

static pDnsSvcFreeInst_t g_mdns_free_inst;
static pDnsRecFree_t g_mdns_free_rec;

static VOID WINAPI mdns_browse_cb(DWORD st, PVOID ctx, PDNS_RECORD recs)
{
    if (recs && g_mdns_free_rec) g_mdns_free_rec(recs, DnsFreeRecordList);
    if (st == ERROR_CANCELLED && ctx) SetEvent((HANDLE)ctx);
}

static VOID WINAPI mdns_reg_cb(DWORD st, PVOID ctx, PDNS_SERVICE_INSTANCE inst)
{
    (void)st;
    if (inst && g_mdns_free_inst) g_mdns_free_inst(inst);
    if (ctx) SetEvent((HANDLE)ctx);
}

static VOID WINAPI mdns_res_cb(DWORD st, PVOID ctx, PDNS_SERVICE_INSTANCE inst)
{
    (void)st;
    if (inst && g_mdns_free_inst) g_mdns_free_inst(inst);
    if (ctx) SetEvent((HANDLE)ctx);
}

static VOID WINAPI mdns_q_cb(PVOID ctx, PMDNS_QUERY_HANDLE h, PDNS_QUERY_RESULT qr)
{
    (void)ctx; (void)h;
    if (qr && qr->pQueryRecords && g_mdns_free_rec)
        g_mdns_free_rec(qr->pQueryRecords, DnsFreeRecordList);
}

static void test_dns_mdns(void)
{
    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    if (!hdns) return;
    pDnsSvcCtor_t fnCtor = (pDnsSvcCtor_t)GetProcAddress(hdns, "DnsServiceConstructInstance");
    g_mdns_free_inst = (pDnsSvcFreeInst_t)GetProcAddress(hdns, "DnsServiceFreeInstance");
    g_mdns_free_rec = (pDnsRecFree_t)GetProcAddress(hdns, "DnsRecordListFree");
    pDnsSvcBrowse_t fnBr = (pDnsSvcBrowse_t)GetProcAddress(hdns, "DnsServiceBrowse");
    pDnsSvcBrowseCancel_t fnBrC = (pDnsSvcBrowseCancel_t)GetProcAddress(hdns, "DnsServiceBrowseCancel");
    pDnsSvcReg_t fnReg = (pDnsSvcReg_t)GetProcAddress(hdns, "DnsServiceRegister");
    pDnsSvcDeReg_t fnDeReg = (pDnsSvcDeReg_t)GetProcAddress(hdns, "DnsServiceDeRegister");
    pDnsSvcResolve_t fnRes = (pDnsSvcResolve_t)GetProcAddress(hdns, "DnsServiceResolve");
    pDnsSvcResolveCancel_t fnResC = (pDnsSvcResolveCancel_t)GetProcAddress(hdns, "DnsServiceResolveCancel");
    pDnsStartMdns_t fnStart = (pDnsStartMdns_t)GetProcAddress(hdns, "DnsStartMulticastQuery");
    pDnsStopMdns_t fnStop = (pDnsStopMdns_t)GetProcAddress(hdns, "DnsStopMulticastQuery");
    CHECK(fnCtor && g_mdns_free_inst && g_mdns_free_rec && fnBr && fnBrC && fnReg && fnDeReg && fnRes && fnResC && fnStart && fnStop,
          "dns_mdns exports");
    if (!fnCtor || !fnBr || !fnBrC || !fnReg || !fnDeReg || !fnRes || !fnResC || !fnStart || !fnStop) return;

    /* Browse + cancel */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    DNS_SERVICE_BROWSE_REQUEST breq;
    memset(&breq, 0, sizeof breq);
    breq.Version = DNS_QUERY_REQUEST_VERSION1;
    breq.QueryName = L"_clnf._tcp.local";
    breq.pBrowseCallback = mdns_browse_cb;
    breq.pQueryContext = ev;
    DNS_SERVICE_CANCEL bc = { NULL };
    CHECK(fnBr(&breq, &bc) == DNS_REQUEST_PENDING && bc.reserved != NULL, "dns_mdns browse");
    CHECK(fnBrC(&bc) == 0, "dns_mdns browse cancel");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "dns_mdns browse cancel cb");

    /* Register + deregister */
    ResetEvent(ev);
    IP4_ADDRESS ip4 = 0x0100007Fu;
    WCHAR iname[96], hname[96];
    swprintf(iname, 96, L"clnf%lu._clnf._tcp.local", (unsigned long)GetCurrentProcessId());
    swprintf(hname, 96, L"clnf%lu.local", (unsigned long)GetCurrentProcessId());
    PDNS_SERVICE_INSTANCE inst = fnCtor(iname, hname, &ip4, NULL, 42123, 0, 0, 0, NULL, NULL);
    CHECK(inst != NULL, "dns_mdns ctor");
    if (inst) {
        DNS_SERVICE_REGISTER_REQUEST rreq;
        memset(&rreq, 0, sizeof rreq);
        rreq.Version = DNS_QUERY_REQUEST_VERSION1;
        rreq.pServiceInstance = inst;
        rreq.pRegisterCompletionCallback = mdns_reg_cb;
        rreq.pQueryContext = ev;
        DNS_SERVICE_CANCEL rc = { NULL };
        CHECK(fnReg(&rreq, &rc) == DNS_REQUEST_PENDING && rc.reserved != NULL, "dns_mdns register");
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "dns_mdns register cb");
        ResetEvent(ev);
        fnDeReg(&rreq, NULL);
        WaitForSingleObject(ev, 2000);
        g_mdns_free_inst(inst);
    }

    /* Resolve + cancel */
    ResetEvent(ev);
    DNS_SERVICE_RESOLVE_REQUEST sreq;
    memset(&sreq, 0, sizeof sreq);
    sreq.Version = DNS_QUERY_REQUEST_VERSION1;
    sreq.QueryName = L"none._clnf._tcp.local";
    sreq.pResolveCompletionCallback = mdns_res_cb;
    sreq.pQueryContext = ev;
    DNS_SERVICE_CANCEL sc = { NULL };
    CHECK(fnRes(&sreq, &sc) == DNS_REQUEST_PENDING && sc.reserved != NULL, "dns_mdns resolve");
    CHECK(fnResC(&sc) == 0, "dns_mdns resolve cancel");
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "dns_mdns resolve cancel cb");

    /* StartMulticastQuery + Stop */
    MDNS_QUERY_REQUEST mq;
    memset(&mq, 0, sizeof mq);
    mq.Version = DNS_QUERY_REQUEST_VERSION1;
    mq.Query = L"none.clnf.local";
    mq.QueryType = DNS_TYPE_A;
    mq.pQueryCallback = mdns_q_cb;
    MDNS_QUERY_HANDLE mh;
    memset(&mh, 0, sizeof mh);
    CHECK(fnStart(&mq, &mh) == ERROR_SUCCESS && mh.pSubscription != NULL, "dns_mdns start");
    CHECK(fnStop(&mh) == ERROR_SUCCESS, "dns_mdns stop");
    CloseHandle(ev);
}

/* ================================================================== 3. SIB-H15P6-13: p4_com_classes.cpp */

static const CLSID CLSID_ADORecordset_t =
    { 0x00000535, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID_ADORecordsetConstruction_t =
    { 0x00000283, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID_IRowset_t =
    { 0x0C733A7C, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const IID IID_IRowsetLocate_t =
    { 0x0C733A7D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const IID IID_IRowsetExactScroll_t =
    { 0x0C733A7F, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const IID IID_IRowsetFind_t =
    { 0x0C733A9D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const IID IID_IAccessor_t =
    { 0x0C733A8C, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const CLSID CLSID_ADOCommand_t =
    { 0x00000507, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID__Command_t =
    { 0xB08400BD, 0xF9D1, 0x4D02, { 0xB8, 0x56, 0x71, 0xD5, 0xDB, 0xA1, 0x23, 0xE9 } };
static const IID IID_Parameters_t =
    { 0x0000050D, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID__Parameter_t =
    { 0x0000050C, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const CLSID CLSID_OLEDB_CONVERSIONLIB_t =
    { 0xC8B522D1, 0x5CF3, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const IID IID_IDataConvert_t =
    { 0x0C733A8D, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const CLSID CLSID_SpVoice_t =
    { 0x96749377, 0x3391, 0x11D2, { 0x9E, 0xE3, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const IID IID_ISpVoice_t =
    { 0x6C44DF74, 0x72B9, 0x4992, { 0xA1, 0xEC, 0xEF, 0x99, 0x6E, 0x04, 0x22, 0xD4 } };
static const IID IID_ISpStreamFormat_t =
    { 0xBED530BE, 0x2606, 0x4F4D, { 0xA1, 0xC0, 0x54, 0xC5, 0xCD, 0xA5, 0x56, 0x6F } };
static const IID IID_ISpeechVoice_t =
    { 0x269316D8, 0x57BD, 0x11D2, { 0x9E, 0xEE, 0x00, 0xC0, 0x4F, 0x79, 0x73, 0x96 } };
static const CLSID CLSID_MSDAINITIALIZE_t =
    { 0x2206CDB0, 0x19C1, 0x11D1, { 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29 } };
static const IID IID_IDataInitialize_t =
    { 0x2206CCB1, 0x19C1, 0x11D1, { 0x89, 0xE0, 0x00, 0xC0, 0x4F, 0xD7, 0xA8, 0x29 } };
static const IID IID_IDBProperties_t =
    { 0x0C733A8A, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };
static const IID IID__Recordset_t =
    { 0x00000556, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID_Fields_t =
    { 0x00000564, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID_Field_t =
    { 0x00000569, 0x0000, 0x0010, { 0x80, 0x00, 0x00, 0xAA, 0x00, 0x6D, 0x2E, 0xA4 } };
static const IID IID_IColumnsInfo_t =
    { 0x0C733A11, 0x2A1C, 0x11CE, { 0xAD, 0xE5, 0x00, 0xAA, 0x00, 0x44, 0x77, 0x3D } };

/* ---- Minimal COM vtables for p4_com_classes tests ---- */

#ifndef _WIN64
#pragma pack(push, 2)
#endif
typedef struct {
    ULONG_PTR iOrdinal;
    ULONG_PTR obValue;
    ULONG_PTR obLength;
    ULONG_PTR obStatus;
    IUnknown *pTypeInfo;
    void *pObject;
    void *pBindExt;
    DWORD dwPart;
    DWORD dwMemOwner;
    DWORD eParamIO;
    ULONG_PTR cbMaxLen;
    DWORD dwFlags;
    WORD wType;
    BYTE bPrecision;
    BYTE bScale;
} DBBINDING_t;
#ifndef _WIN64
#pragma pack(pop)
#endif

typedef struct {
    VARIANT val;
    ULONG_PTR len;
    DWORD status;
} VarRowBuf_t;

typedef struct IADORsConstr_t IADORsConstr_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADORsConstr_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADORsConstr_t *);
    ULONG   (WINAPI *Release)(IADORsConstr_t *);
    HRESULT (WINAPI *GetTypeInfoCount)(IADORsConstr_t *, UINT *);
    HRESULT (WINAPI *GetTypeInfo)(IADORsConstr_t *, UINT, LCID, ITypeInfo **);
    HRESULT (WINAPI *GetIDsOfNames)(IADORsConstr_t *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (WINAPI *Invoke)(IADORsConstr_t *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (WINAPI *get_Rowset)(IADORsConstr_t *, IUnknown **);
    HRESULT (WINAPI *put_Rowset)(IADORsConstr_t *, IUnknown *);
} IADORsConstrVtbl_t;
struct IADORsConstr_t { IADORsConstrVtbl_t *lpVtbl; };

typedef struct IRowsetExactScroll_t IRowsetExactScroll_t;
typedef struct {
    void *slots[14]; /* IUnknown(3) + IRowset(5) + IRowsetLocate(4) + IRowsetScroll(2) */
    HRESULT (WINAPI *GetExactPosition)(IRowsetExactScroll_t *, ULONG_PTR, ULONG_PTR, const BYTE *, ULONG_PTR *, ULONG_PTR *);
} IRowsetExactScrollVtbl_t;
struct IRowsetExactScroll_t { IRowsetExactScrollVtbl_t *lpVtbl; };

typedef struct IRowsetFind_t IRowsetFind_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IRowsetFind_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IRowsetFind_t *);
    ULONG   (WINAPI *Release)(IRowsetFind_t *);
    HRESULT (WINAPI *FindNextRow)(IRowsetFind_t *, ULONG_PTR, ULONG_PTR, void *, DWORD, ULONG_PTR, const BYTE *, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
} IRowsetFindVtbl_t;
struct IRowsetFind_t { IRowsetFindVtbl_t *lpVtbl; };

typedef struct IAccessor_t IAccessor_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IAccessor_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IAccessor_t *);
    ULONG   (WINAPI *Release)(IAccessor_t *);
    HRESULT (WINAPI *AddRefAccessor)(IAccessor_t *, ULONG_PTR, DWORD *);
    HRESULT (WINAPI *CreateAccessor)(IAccessor_t *, DWORD, ULONG_PTR, const DBBINDING_t *, ULONG_PTR, ULONG_PTR *, DWORD *);
    HRESULT (WINAPI *GetBindings)(IAccessor_t *, ULONG_PTR, DWORD *, ULONG_PTR *, DBBINDING_t **);
    HRESULT (WINAPI *ReleaseAccessor)(IAccessor_t *, ULONG_PTR, DWORD *);
} IAccessorVtbl_t;
struct IAccessor_t { IAccessorVtbl_t *lpVtbl; };

/* Hostile mock inner OLE DB rowset (implements IRowsetLocate + IAccessor) */
typedef struct MockRowset MockRowset;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *AddRefRows)(void *, ULONG_PTR, const ULONG_PTR *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetData)(void *, ULONG_PTR, ULONG_PTR, void *);
    HRESULT (WINAPI *GetNextRows)(void *, ULONG_PTR, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
    HRESULT (WINAPI *ReleaseRows)(void *, ULONG_PTR, const ULONG_PTR *, DWORD *, DWORD *, DWORD *);
    HRESULT (WINAPI *RestartPosition)(void *, ULONG_PTR);
    HRESULT (WINAPI *Compare)(void *, ULONG_PTR, ULONG_PTR, const BYTE *, ULONG_PTR, const BYTE *, DWORD *);
    HRESULT (WINAPI *GetRowsAt)(void *, ULONG_PTR, ULONG_PTR, ULONG_PTR, const BYTE *, intptr_t, intptr_t, ULONG_PTR *, ULONG_PTR **);
    HRESULT (WINAPI *GetRowsByBookmark)(void *, ULONG_PTR, ULONG_PTR, const ULONG_PTR *, const BYTE **, ULONG_PTR *, DWORD *);
    HRESULT (WINAPI *Hash)(void *, ULONG_PTR, ULONG_PTR, const ULONG_PTR *, const BYTE **, ULONG_PTR *, DWORD *);
} MockRowsetVtbl;

struct MockRowset {
    MockRowsetVtbl *lpVtbl;
    IAccessorVtbl_t *acc_vtbl;
    LONG refs;
    int expose_locate;
    void *protect_on_qi_locate;
    void *protect_on_get_rows_at;
    void *protect_on_addref_rows;
    int rows_emitted;
    int row_balance;
};

static MockRowset *mr_from_acc(void *p) { return (MockRowset *)((BYTE *)p - offsetof(MockRowset, acc_vtbl)); }

static HRESULT WINAPI mr_qi(MockRowset *m, REFIID r, void **out)
{
    *out = NULL;
    if (IsEqualIID(r, &IID_IRowsetLocate_t)) {
        if (m->protect_on_qi_locate) {
            void *pg = m->protect_on_qi_locate;
            m->protect_on_qi_locate = NULL;
            protect_page(pg, PAGE_READONLY);
        }
        if (!m->expose_locate) return E_NOINTERFACE;
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRowset_t)) {
        InterlockedIncrement(&m->refs);
        *out = m;
        return S_OK;
    }
    if (IsEqualIID(r, &IID_IAccessor_t)) {
        InterlockedIncrement(&m->refs);
        *out = &m->acc_vtbl;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI mr_qi_main(void *p, REFIID r, void **o) { return mr_qi((MockRowset *)p, r, o); }
static ULONG WINAPI mr_addref_main(void *p) { return (ULONG)InterlockedIncrement(&((MockRowset *)p)->refs); }
static ULONG WINAPI mr_release_main(void *p) { return (ULONG)InterlockedDecrement(&((MockRowset *)p)->refs); }

static HRESULT WINAPI mr_addref_rows(void *p, ULONG_PTR c, const ULONG_PTR *h, DWORD *rc, DWORD *st)
{
    (void)h; (void)rc; (void)st;
    MockRowset *m = (MockRowset *)p;
    m->row_balance += (int)c;
    if (m->protect_on_addref_rows) {
        void *pg = m->protect_on_addref_rows;
        m->protect_on_addref_rows = NULL;
        protect_page(pg, PAGE_READONLY);
    }
    return S_OK;
}
static HRESULT WINAPI mr_get_data(void *p, ULONG_PTR hr, ULONG_PTR acc, void *data)
{
    (void)p; (void)hr;
    if (acc == 0x200) {
        /* Bookmark accessor (BmRowBuf_: int32_t val + ULONG_PTR len + DWORD status) */
        int32_t bm = 1;
        memcpy(data, &bm, sizeof bm);
        return S_OK;
    }
    VarRowBuf_t *vb = (VarRowBuf_t *)data;
    VariantInit(&vb->val);
    vb->val.vt = VT_I4;
    vb->val.lVal = 77;
    vb->len = sizeof(VARIANT);
    vb->status = 0;
    return S_OK;
}
static HRESULT WINAPI mr_get_next_rows(void *p, ULONG_PTR ch, intptr_t off, intptr_t c, ULONG_PTR *obt, ULONG_PTR **hrows)
{
    (void)ch; (void)off; (void)c;
    MockRowset *m = (MockRowset *)p;
    if (m->rows_emitted > 0) { *obt = 0; return (HRESULT)0x00040EC6; }
    m->rows_emitted = 1;
    m->row_balance += 1;
    *obt = 1;
    (*hrows)[0] = 0x42;
    return S_OK;
}
static HRESULT WINAPI mr_release_rows(void *p, ULONG_PTR c, const ULONG_PTR *h, DWORD *o, DWORD *rc, DWORD *st)
{
    (void)h; (void)o; (void)rc; (void)st;
    ((MockRowset *)p)->row_balance -= (int)c;
    return S_OK;
}
static HRESULT WINAPI mr_restart(void *p, ULONG_PTR ch) { (void)p; (void)ch; return S_OK; }
static HRESULT WINAPI mr_compare(void *p, ULONG_PTR a, ULONG_PTR b, const BYTE *c, ULONG_PTR d, const BYTE *e, DWORD *f)
{ (void)p; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI mr_get_rows_at(void *p, ULONG_PTR a, ULONG_PTR b, ULONG_PTR cb, const BYTE *bm, intptr_t off, intptr_t c, ULONG_PTR *obt, ULONG_PTR **hrows)
{
    (void)a; (void)b; (void)cb; (void)bm; (void)off; (void)c;
    MockRowset *m = (MockRowset *)p;
    if (m->protect_on_get_rows_at) {
        void *pg = m->protect_on_get_rows_at;
        m->protect_on_get_rows_at = NULL;
        protect_page(pg, PAGE_READONLY);
    }
    if (m->rows_emitted > 0) { *obt = 0; return (HRESULT)0x00040EC6; }
    m->rows_emitted = 1;
    m->row_balance += 1;
    *obt = 1;
    (*hrows)[0] = 0x55;
    return S_OK;
}
static HRESULT WINAPI mr_get_rows_bm(void *p, ULONG_PTR a, ULONG_PTR b, const ULONG_PTR *c, const BYTE **d, ULONG_PTR *e, DWORD *f)
{ (void)p; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return E_NOTIMPL; }
static HRESULT WINAPI mr_hash(void *p, ULONG_PTR a, ULONG_PTR b, const ULONG_PTR *c, const BYTE **d, ULONG_PTR *e, DWORD *f)
{ (void)p; (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; return E_NOTIMPL; }

static MockRowsetVtbl g_mr_vtbl = {
    mr_qi_main, mr_addref_main, mr_release_main,
    mr_addref_rows, mr_get_data, mr_get_next_rows, mr_release_rows, mr_restart,
    mr_compare, mr_get_rows_at, mr_get_rows_bm, mr_hash
};

static HRESULT WINAPI mr_acc_qi(IAccessor_t *p, REFIID r, void **o) { return mr_qi(mr_from_acc(p), r, o); }
static ULONG WINAPI mr_acc_addref(IAccessor_t *p) { return (ULONG)InterlockedIncrement(&mr_from_acc(p)->refs); }
static ULONG WINAPI mr_acc_release(IAccessor_t *p) { return (ULONG)InterlockedDecrement(&mr_from_acc(p)->refs); }
static HRESULT WINAPI mr_acc_addref_acc(IAccessor_t *p, ULONG_PTR h, DWORD *rc) { (void)p; (void)h; if (rc) *rc = 1; return S_OK; }
static HRESULT WINAPI mr_acc_create(IAccessor_t *p, DWORD fl, ULONG_PTR c, const DBBINDING_t *b, ULONG_PTR cb, ULONG_PTR *ph, DWORD *st)
{
    (void)p; (void)fl; (void)cb; (void)st;
    if (ph) *ph = (c >= 1 && b && b[0].iOrdinal == 0) ? 0x200 : 0x101;
    return S_OK;
}
static HRESULT WINAPI mr_acc_get_bindings(IAccessor_t *p, ULONG_PTR h, DWORD *fl, ULONG_PTR *c, DBBINDING_t **b)
{ (void)p; (void)h; (void)fl; (void)c; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI mr_acc_release_acc(IAccessor_t *p, ULONG_PTR h, DWORD *rc) { (void)p; (void)h; if (rc) *rc = 0; return S_OK; }

static IAccessorVtbl_t g_mr_acc_vtbl = {
    mr_acc_qi, mr_acc_addref, mr_acc_release,
    mr_acc_addref_acc, mr_acc_create, mr_acc_get_bindings, mr_acc_release_acc
};

static IUnknown *make_ado_wrapper(MockRowset *mr, IADORsConstr_t **out_rc)
{
    IADORsConstr_t *rc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADORecordset_t, NULL, CLSCTX_INPROC_SERVER,
                                  &IID_ADORecordsetConstruction_t, (void **)&rc);
    CHECK(SUCCEEDED(hr) && rc != NULL, "CoCreateInstance ADORecordset hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !rc) return NULL;
    hr = rc->lpVtbl->put_Rowset(rc, (IUnknown *)mr);
    CHECK(SUCCEEDED(hr), "put_Rowset hr=0x%08lx", (unsigned long)hr);
    IUnknown *wrap = NULL;
    hr = rc->lpVtbl->get_Rowset(rc, &wrap);
    CHECK(SUCCEEDED(hr) && wrap != NULL, "get_Rowset hr=0x%08lx", (unsigned long)hr);
    *out_rc = rc;
    return wrap;
}

static void test_p4_pos(void)
{
    /* 7a: GetExactPosition !loc path with pos/rows becoming PAGE_READONLY during QI(IRowsetLocate) */
    {
        MockRowset mr = { &g_mr_vtbl, &g_mr_acc_vtbl, 1, 0, NULL, NULL, NULL, 0, 0 };
        IADORsConstr_t *rc = NULL;
        IUnknown *wrap = make_ado_wrapper(&mr, &rc);
        if (wrap) {
            IRowsetExactScroll_t *es = NULL;
            HRESULT hr = wrap->lpVtbl->QueryInterface(wrap, &IID_IRowsetExactScroll_t, (void **)&es);
            CHECK(SUCCEEDED(hr) && es != NULL, "p4_pos 7a QI ExactScroll hr=0x%08lx", (unsigned long)hr);
            if (es) {
                ULONG_PTR *pos = (ULONG_PTR *)alloc_page();
                ULONG_PTR rows = 99;
                mr.protect_on_qi_locate = pos;
                hr = es->lpVtbl->GetExactPosition(es, 0, 0, NULL, pos, &rows);
                CHECK(hr == E_POINTER, "p4_pos 7a !loc hr=0x%08lx expected E_POINTER", (unsigned long)hr);
                free_page(pos);
                ((IUnknown *)es)->lpVtbl->Release((IUnknown *)es);
            }
            wrap->lpVtbl->Release(wrap);
            rc->lpVtbl->Release(rc);
        }
    }
    /* 7b: GetExactPosition loop path with rows becoming PAGE_READONLY during GetRowsAt */
    {
        MockRowset mr = { &g_mr_vtbl, &g_mr_acc_vtbl, 1, 1, NULL, NULL, NULL, 0, 0 };
        IADORsConstr_t *rc = NULL;
        IUnknown *wrap = make_ado_wrapper(&mr, &rc);
        if (wrap) {
            IRowsetExactScroll_t *es = NULL;
            HRESULT hr = wrap->lpVtbl->QueryInterface(wrap, &IID_IRowsetExactScroll_t, (void **)&es);
            if (SUCCEEDED(hr) && es) {
                ULONG_PTR pos = 99;
                ULONG_PTR *rows = (ULONG_PTR *)alloc_page();
                mr.protect_on_get_rows_at = rows;
                hr = es->lpVtbl->GetExactPosition(es, 0, 0, NULL, &pos, rows);
                CHECK(hr == E_POINTER, "p4_pos 7b loop hr=0x%08lx expected E_POINTER", (unsigned long)hr);
                CHECK(mr.row_balance == 0, "p4_pos 7b row_balance=%d", mr.row_balance);
                /* Positive check (now cached) */
                ULONG_PTR pos2 = 99, rows2 = 99;
                hr = es->lpVtbl->GetExactPosition(es, 0, 0, NULL, &pos2, &rows2);
                CHECK(hr == S_OK && pos2 == 0 && rows2 == 1, "p4_pos 7b positive hr=0x%08lx rows=%lu", (unsigned long)hr, (unsigned long)rows2);
                free_page(rows);
                ((IUnknown *)es)->lpVtbl->Release((IUnknown *)es);
            }
            wrap->lpVtbl->Release(wrap);
            rc->lpVtbl->Release(rc);
        }
    }
}

static void test_p4_find(void)
{
    /* 8a: FindNextRow with obt becoming PAGE_READONLY inside AddRefRows */
    {
        MockRowset mr = { &g_mr_vtbl, &g_mr_acc_vtbl, 1, 0, NULL, NULL, NULL, 0, 0 };
        IADORsConstr_t *rc = NULL;
        IUnknown *wrap = make_ado_wrapper(&mr, &rc);
        if (wrap) {
            IAccessor_t *acc = NULL;
            IRowsetFind_t *rf = NULL;
            wrap->lpVtbl->QueryInterface(wrap, &IID_IAccessor_t, (void **)&acc);
            wrap->lpVtbl->QueryInterface(wrap, &IID_IRowsetFind_t, (void **)&rf);
            CHECK(acc != NULL && rf != NULL, "p4_find 8a QI acc/rf");
            if (acc && rf) {
                DBBINDING_t b;
                memset(&b, 0, sizeof b);
                b.iOrdinal = 1;
                b.wType = VT_VARIANT;
                ULONG_PTR hacc = 0;
                HRESULT hr = acc->lpVtbl->CreateAccessor(acc, 2 /* DBACCESSOR_ROWDATA */, 1, &b, sizeof(VarRowBuf_t), &hacc, NULL);
                CHECK(SUCCEEDED(hr) && hacc != 0, "p4_find 8a CreateAccessor hr=0x%08lx", (unsigned long)hr);

                ULONG_PTR *obt = (ULONG_PTR *)alloc_page();
                ULONG_PTR *hrows = NULL;
                VARIANT fv; VariantInit(&fv); fv.vt = VT_I4; fv.lVal = 77;
                mr.protect_on_addref_rows = obt;
                hr = rf->lpVtbl->FindNextRow(rf, 0, hacc, &fv, 3 /* DBCOMPAREOPS_EQ */, 0, NULL, 0, 1, obt, &hrows);
                CHECK(hr == E_INVALIDARG, "p4_find 8a obt RO hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
                CHECK(hrows == NULL, "p4_find 8a hrows rolled back (%p)", (void *)hrows);
                CHECK(mr.row_balance == 0, "p4_find 8a row_balance=%d expected 0", mr.row_balance);
                free_page(obt);

                /* 8b: hrows pointer page becomes PAGE_READONLY inside AddRefRows */
                mr.rows_emitted = 0;
                ULONG_PTR obt2 = 0;
                ULONG_PTR **hrows_pg = (ULONG_PTR **)alloc_page();
                *hrows_pg = NULL;
                mr.protect_on_addref_rows = hrows_pg;
                hr = rf->lpVtbl->FindNextRow(rf, 0, hacc, &fv, 3, 0, NULL, 0, 1, &obt2, hrows_pg);
                CHECK(hr == E_INVALIDARG, "p4_find 8b hrows RO hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
                CHECK(mr.row_balance == 0, "p4_find 8b row_balance=%d expected 0", mr.row_balance);
                free_page(hrows_pg);

                /* 8c: positive FindNextRow */
                mr.rows_emitted = 0;
                ULONG_PTR obt3 = 0;
                ULONG_PTR *hrows3 = NULL;
                hr = rf->lpVtbl->FindNextRow(rf, 0, hacc, &fv, 3, 0, NULL, 0, 1, &obt3, &hrows3);
                CHECK(hr == S_OK && obt3 == 1 && hrows3 != NULL && hrows3[0] == 0x42,
                      "p4_find 8c positive hr=0x%08lx obt=%lu", (unsigned long)hr, (unsigned long)obt3);
                if (hrows3) CoTaskMemFree(hrows3);
            }
            if (rf) rf->lpVtbl->Release(rf);
            if (acc) acc->lpVtbl->Release(acc);
            wrap->lpVtbl->Release(wrap);
            rc->lpVtbl->Release(rc);
        }
    }
}

/* Mock _Parameter_ (also usable as IUnknown for DataConvert) */
typedef struct MockParam {
    IDispatchVtbl *lpVtbl;
    LONG refs;
    void *protect_on_addref;
} MockParam;

static HRESULT WINAPI mp_qi(IDispatch *p, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IDispatch) || IsEqualIID(r, &IID__Parameter_t)) {
        InterlockedIncrement(&((MockParam *)p)->refs);
        *o = p;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI mp_addref(IDispatch *p)
{
    MockParam *m = (MockParam *)p;
    ULONG r = (ULONG)InterlockedIncrement(&m->refs);
    if (m->protect_on_addref) {
        void *pg = m->protect_on_addref;
        m->protect_on_addref = NULL;
        protect_page(pg, PAGE_READONLY);
    }
    return r;
}
static ULONG WINAPI mp_release(IDispatch *p) { return (ULONG)InterlockedDecrement(&((MockParam *)p)->refs); }
static HRESULT WINAPI mp_gtic(IDispatch *p, UINT *n) { (void)p; if (n) *n = 0; return S_OK; }
static HRESULT WINAPI mp_gti(IDispatch *p, UINT i, LCID l, ITypeInfo **t) { (void)p; (void)i; (void)l; (void)t; return E_NOTIMPL; }
static HRESULT WINAPI mp_gids(IDispatch *p, REFIID g, LPOLESTR *n, UINT c, LCID l, DISPID *id) { (void)p; (void)g; (void)n; (void)c; (void)l; (void)id; return E_NOTIMPL; }
static HRESULT WINAPI mp_inv(IDispatch *p, DISPID id, REFIID g, LCID l, WORD f, DISPPARAMS *d, VARIANT *r, EXCEPINFO *e, UINT *a)
{ (void)p; (void)id; (void)g; (void)l; (void)f; (void)d; (void)r; (void)e; (void)a; return E_NOTIMPL; }

static IDispatchVtbl g_mp_vtbl = { mp_qi, mp_addref, mp_release, mp_gtic, mp_gti, mp_gids, mp_inv };

typedef struct IADOCommand_t IADOCommand_t;
typedef struct {
    void *slots[19]; /* IUnknown(3)+IDispatch(4)+_ADO(1)+Command15(11 up to CreateParameter) */
    HRESULT (WINAPI *get_Parameters)(IADOCommand_t *, IUnknown **);
} IADOCommandVtbl_t;
struct IADOCommand_t { IADOCommandVtbl_t *lpVtbl; };

typedef struct IADOParams_t IADOParams_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADOParams_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADOParams_t *);
    ULONG   (WINAPI *Release)(IADOParams_t *);
    void *disp[4];
    HRESULT (WINAPI *get_Count)(IADOParams_t *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IADOParams_t *, IUnknown **);
    HRESULT (WINAPI *Refresh)(IADOParams_t *);
    HRESULT (WINAPI *Append)(IADOParams_t *, IDispatch *);
} IADOParamsVtbl_t;
struct IADOParams_t { IADOParamsVtbl_t *lpVtbl; };

static void test_p4_enum(void)
{
    IADOCommand_t *cmd = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_ADOCommand_t, NULL, CLSCTX_INPROC_SERVER, &IID__Command_t, (void **)&cmd);
    CHECK(SUCCEEDED(hr) && cmd != NULL, "p4_enum CoCreateInstance ADOCommand hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !cmd) return;

    IUnknown *pu = NULL;
    hr = cmd->lpVtbl->get_Parameters(cmd, &pu);
    CHECK(SUCCEEDED(hr) && pu != NULL, "p4_enum get_Parameters hr=0x%08lx", (unsigned long)hr);
    IADOParams_t *params = NULL;
    if (pu) {
        hr = pu->lpVtbl->QueryInterface(pu, &IID_Parameters_t, (void **)&params);
        pu->lpVtbl->Release(pu);
    }
    CHECK(SUCCEEDED(hr) && params != NULL, "p4_enum QI Parameters hr=0x%08lx", (unsigned long)hr);
    if (params) {
        MockParam mp = { &g_mp_vtbl, 1, NULL };
        hr = params->lpVtbl->Append(params, (IDispatch *)&mp);
        CHECK(SUCCEEDED(hr), "p4_enum Append hr=0x%08lx", (unsigned long)hr);
        LONG base_refs = mp.refs;

        IUnknown **out_pg = (IUnknown **)alloc_page();
        mp.protect_on_addref = out_pg;
        hr = params->lpVtbl->_NewEnum(params, out_pg);
        CHECK(hr == E_POINTER, "p4_enum _NewEnum RO hr=0x%08lx expected E_POINTER", (unsigned long)hr);
        CHECK(mp.refs == base_refs, "p4_enum refcount leaked: got %ld expected %ld", (long)mp.refs, (long)base_refs);
        free_page(out_pg);

        /* Positive check */
        IUnknown *en = NULL;
        hr = params->lpVtbl->_NewEnum(params, &en);
        CHECK(hr == S_OK && en != NULL, "p4_enum positive hr=0x%08lx", (unsigned long)hr);
        if (en) en->lpVtbl->Release(en);
        CHECK(mp.refs == base_refs, "p4_enum positive refcount=%ld expected %ld", (long)mp.refs, (long)base_refs);
        params->lpVtbl->Release(params);
    }
    ((IUnknown *)cmd)->lpVtbl->Release((IUnknown *)cmd);
}

typedef struct IDataConvert_t IDataConvert_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDataConvert_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDataConvert_t *);
    ULONG   (WINAPI *Release)(IDataConvert_t *);
    HRESULT (WINAPI *DataConvert)(IDataConvert_t *, WORD, WORD, SIZE_T, SIZE_T *, void *, void *, SIZE_T, DWORD, DWORD *, BYTE, BYTE, DWORD);
} IDataConvertVtbl_t;
struct IDataConvert_t { IDataConvertVtbl_t *lpVtbl; };

static void test_p4_conv(void)
{
    IDataConvert_t *dc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_OLEDB_CONVERSIONLIB_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDataConvert_t, (void **)&dc);
    CHECK(SUCCEEDED(hr) && dc != NULL, "p4_conv CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !dc) return;

    /* 10a: DBTYPE_IUNKNOWN -> DBTYPE_IUNKNOWN with pDst PAGE_READONLY during u->AddRef() */
    {
        MockParam mp = { &g_mp_vtbl, 1, NULL };
        IUnknown *src = (IUnknown *)&mp;
        void *dst_pg = alloc_page();
        SIZE_T dlen = 0;
        DWORD dst = 0;
        mp.protect_on_addref = dst_pg;
        hr = dc->lpVtbl->DataConvert(dc, 13 /* DBTYPE_IUNKNOWN */, 13, sizeof(src), &dlen, &src, dst_pg, sizeof(src), 0, &dst, 0, 0, 0);
        CHECK(hr == E_INVALIDARG, "p4_conv 10a IUNKNOWN RO hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
        CHECK(mp.refs == 1, "p4_conv 10a refcount leaked: %ld expected 1", (long)mp.refs);
        free_page(dst_pg);

        /* Positive */
        IUnknown *out_u = NULL;
        hr = dc->lpVtbl->DataConvert(dc, 13, 13, sizeof(src), &dlen, &src, &out_u, sizeof(src), 0, &dst, 0, 0, 0);
        CHECK(hr == S_OK && out_u == src && mp.refs == 2, "p4_conv 10a positive hr=0x%08lx refs=%ld", (unsigned long)hr, (long)mp.refs);
        if (out_u) out_u->lpVtbl->Release(out_u);
    }
    /* 10b: DBTYPE_ARRAY | VT_UNKNOWN with pDst PAGE_READONLY during SafeArrayCopy -> AddRef */
    {
        MockParam mp = { &g_mp_vtbl, 1, NULL };
        SAFEARRAY *sa = SafeArrayCreateVector(VT_UNKNOWN, 0, 1);
        CHECK(sa != NULL, "p4_conv 10b SafeArrayCreateVector");
        if (sa) {
            LONG idx = 0;
            IUnknown *elem = (IUnknown *)&mp;
            SafeArrayPutElement(sa, &idx, elem);
            LONG base_refs = mp.refs;

            void *dst_pg = alloc_page();
            SIZE_T dlen = 0;
            DWORD dst = 0;
            mp.protect_on_addref = dst_pg;
            WORD arr_t = 0x2000 | 13; /* DBTYPE_ARRAY | DBTYPE_IUNKNOWN */
            hr = dc->lpVtbl->DataConvert(dc, arr_t, arr_t, sizeof(sa), &dlen, &sa, dst_pg, sizeof(sa), 0, &dst, 0, 0, 0);
            CHECK(hr == E_INVALIDARG, "p4_conv 10b ARRAY RO hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
            CHECK(mp.refs == base_refs, "p4_conv 10b refcount leaked: %ld expected %ld", (long)mp.refs, (long)base_refs);
            free_page(dst_pg);

            /* Positive */
            SAFEARRAY *sa_copy = NULL;
            hr = dc->lpVtbl->DataConvert(dc, arr_t, arr_t, sizeof(sa), &dlen, &sa, &sa_copy, sizeof(sa), 0, &dst, 0, 0, 0);
            CHECK(hr == S_OK && sa_copy != NULL && sa_copy != sa, "p4_conv 10b positive hr=0x%08lx", (unsigned long)hr);
            if (sa_copy) SafeArrayDestroy(sa_copy);
            SafeArrayDestroy(sa);
            CHECK(mp.refs == 1, "p4_conv 10b final refs=%ld", (long)mp.refs);
        }
    }
    /* 10c: R6 DBTYPE_VARIANT -> DBTYPE_VARIANT with pDst PAGE_READONLY during safe_copy_variant_ind AddRef */
    {
        MockParam mp = { &g_mp_vtbl, 1, NULL };
        VARIANT sv;
        VariantInit(&sv);
        sv.vt = VT_UNKNOWN;
        sv.punkVal = (IUnknown *)&mp;
        void *dst_pg = alloc_page();
        SIZE_T dlen = 0;
        DWORD dst = 0;
        mp.protect_on_addref = dst_pg;
        hr = dc->lpVtbl->DataConvert(dc, 12 /* DBTYPE_VARIANT */, 12, sizeof(sv), &dlen, &sv, dst_pg, sizeof(VARIANT), 0, &dst, 0, 0, 0);
        CHECK(hr == E_INVALIDARG, "p4_conv 10c VARIANT RO hr=0x%08lx expected E_INVALIDARG", (unsigned long)hr);
        CHECK(mp.refs == 1, "p4_conv 10c refcount leaked: %ld expected 1", (long)mp.refs);
        free_page(dst_pg);

        /* Positive */
        VARIANT out_v;
        VariantInit(&out_v);
        hr = dc->lpVtbl->DataConvert(dc, 12, 12, sizeof(sv), &dlen, &sv, &out_v, sizeof(VARIANT), 0, &dst, 0, 0, 0);
        CHECK(hr == S_OK && out_v.vt == VT_UNKNOWN && mp.refs == 2, "p4_conv 10c positive hr=0x%08lx refs=%ld", (unsigned long)hr, (long)mp.refs);
        VariantClear(&out_v);
        CHECK(mp.refs == 1, "p4_conv 10c final refs=%ld", (long)mp.refs);
    }
    dc->lpVtbl->Release(dc);
}

/* R3 & R4: ADOFieldsObj::get_Count/get_Item and ADORecordsetObj::field_get_value */
#ifndef _WIN64
#pragma pack(push, 2)
#endif
typedef struct {
    BYTE raw[sizeof(void *) == 8 ? 32 : 24];
} DBID_t;
typedef struct {
    WCHAR *pwszName;
    IUnknown *pTypeInfo;
    ULONG_PTR iOrdinal;
    DWORD dwFlags;
    ULONG_PTR ulColumnSize;
    WORD wType;
    BYTE bPrecision;
    BYTE bScale;
    DBID_t columnid;
} DBCOLUMNINFO_t;
#ifndef _WIN64
#pragma pack(pop)
#endif

typedef struct IColumnsInfo_t IColumnsInfo_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IColumnsInfo_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IColumnsInfo_t *);
    ULONG   (WINAPI *Release)(IColumnsInfo_t *);
    HRESULT (WINAPI *GetColumnInfo)(IColumnsInfo_t *, ULONG_PTR *, DBCOLUMNINFO_t **, WCHAR **);
    HRESULT (WINAPI *MapColumnIDs)(IColumnsInfo_t *, ULONG_PTR, const DBID_t *, ULONG_PTR *);
} IColumnsInfoVtbl_t;
struct IColumnsInfo_t { IColumnsInfoVtbl_t *lpVtbl; };

typedef struct MockColRowset {
    MockRowsetVtbl *lpVtbl;
    IAccessorVtbl_t *acc_vtbl;
    IColumnsInfoVtbl_t *ci_vtbl;
    LONG refs;
    void *protect_on_get_colinfo;
    void *protect_on_getdata;
    MockParam *getdata_unk;
    int rows_emitted;
} MockColRowset;

static MockColRowset *mcr_from_acc(void *p) { return (MockColRowset *)((BYTE *)p - offsetof(MockColRowset, acc_vtbl)); }
static MockColRowset *mcr_from_ci(void *p)  { return (MockColRowset *)((BYTE *)p - offsetof(MockColRowset, ci_vtbl)); }

static HRESULT WINAPI mcr_qi(MockColRowset *m, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IRowset_t)) {
        InterlockedIncrement(&m->refs); *o = m; return S_OK;
    }
    if (IsEqualIID(r, &IID_IAccessor_t)) {
        InterlockedIncrement(&m->refs); *o = &m->acc_vtbl; return S_OK;
    }
    if (IsEqualIID(r, &IID_IColumnsInfo_t)) {
        InterlockedIncrement(&m->refs); *o = &m->ci_vtbl; return S_OK;
    }
    return E_NOINTERFACE;
}
static HRESULT WINAPI mcr_qi_main(void *p, REFIID r, void **o) { return mcr_qi((MockColRowset *)p, r, o); }
static ULONG WINAPI mcr_addref_main(void *p) { return (ULONG)InterlockedIncrement(&((MockColRowset *)p)->refs); }
static ULONG WINAPI mcr_release_main(void *p) { return (ULONG)InterlockedDecrement(&((MockColRowset *)p)->refs); }
static HRESULT WINAPI mcr_addref_rows(void *p, ULONG_PTR c, const ULONG_PTR *h, DWORD *rc, DWORD *st)
{ (void)p; (void)c; (void)h; (void)rc; (void)st; return S_OK; }
static HRESULT WINAPI mcr_get_data(void *p, ULONG_PTR hr, ULONG_PTR acc, void *data)
{
    (void)hr; (void)acc;
    MockColRowset *m = (MockColRowset *)p;
    if (m->protect_on_getdata) {
        void *pg = m->protect_on_getdata;
        m->protect_on_getdata = NULL;
        protect_page(pg, PAGE_READONLY);
    }
    VarRowBuf_t *vb = (VarRowBuf_t *)data;
    VariantInit(&vb->val);
    if (m->getdata_unk) {
        InterlockedIncrement(&m->getdata_unk->refs);
        vb->val.vt = VT_UNKNOWN;
        vb->val.punkVal = (IUnknown *)m->getdata_unk;
    } else {
        vb->val.vt = VT_I4;
        vb->val.lVal = 123;
    }
    vb->len = sizeof(VARIANT);
    vb->status = 0;
    return S_OK;
}
static HRESULT WINAPI mcr_get_next_rows(void *p, ULONG_PTR ch, intptr_t off, intptr_t c, ULONG_PTR *obt, ULONG_PTR **hrows)
{
    (void)ch; (void)off; (void)c;
    MockColRowset *m = (MockColRowset *)p;
    if (m->rows_emitted > 0) { *obt = 0; return (HRESULT)0x00040EC6; }
    m->rows_emitted = 1;
    *obt = 1;
    if (!*hrows) *hrows = (ULONG_PTR *)CoTaskMemAlloc(sizeof(ULONG_PTR));
    (*hrows)[0] = 0x77;
    return S_OK;
}
static HRESULT WINAPI mcr_release_rows(void *p, ULONG_PTR c, const ULONG_PTR *h, DWORD *o, DWORD *rc, DWORD *st)
{ (void)p; (void)c; (void)h; (void)o; (void)rc; (void)st; return S_OK; }
static HRESULT WINAPI mcr_restart(void *p, ULONG_PTR ch) { (void)p; (void)ch; return S_OK; }

static MockRowsetVtbl g_mcr_vtbl = {
    mcr_qi_main, mcr_addref_main, mcr_release_main,
    mcr_addref_rows, mcr_get_data, mcr_get_next_rows, mcr_release_rows, mcr_restart,
    mr_compare, mr_get_rows_at, mr_get_rows_bm, mr_hash
};

static HRESULT WINAPI mcr_acc_qi(IAccessor_t *p, REFIID r, void **o) { return mcr_qi(mcr_from_acc(p), r, o); }
static ULONG WINAPI mcr_acc_addref(IAccessor_t *p) { return (ULONG)InterlockedIncrement(&mcr_from_acc(p)->refs); }
static ULONG WINAPI mcr_acc_release(IAccessor_t *p) { return (ULONG)InterlockedDecrement(&mcr_from_acc(p)->refs); }
static HRESULT WINAPI mcr_acc_create(IAccessor_t *p, DWORD fl, ULONG_PTR c, const DBBINDING_t *b, ULONG_PTR cb, ULONG_PTR *ph, DWORD *st)
{ (void)p; (void)fl; (void)c; (void)b; (void)cb; (void)st; if (ph) *ph = 0x301; return S_OK; }
static IAccessorVtbl_t g_mcr_acc_vtbl = {
    mcr_acc_qi, mcr_acc_addref, mcr_acc_release,
    mr_acc_addref_acc, mcr_acc_create, mr_acc_get_bindings, mr_acc_release_acc
};

static HRESULT WINAPI mcr_ci_qi(IColumnsInfo_t *p, REFIID r, void **o) { return mcr_qi(mcr_from_ci(p), r, o); }
static ULONG WINAPI mcr_ci_addref(IColumnsInfo_t *p) { return (ULONG)InterlockedIncrement(&mcr_from_ci(p)->refs); }
static ULONG WINAPI mcr_ci_release(IColumnsInfo_t *p) { return (ULONG)InterlockedDecrement(&mcr_from_ci(p)->refs); }
static HRESULT WINAPI mcr_ci_get_colinfo(IColumnsInfo_t *p, ULONG_PTR *pc, DBCOLUMNINFO_t **pinfo, WCHAR **pstr)
{
    MockColRowset *m = mcr_from_ci(p);
    if (m->protect_on_get_colinfo) {
        void *pg = m->protect_on_get_colinfo;
        m->protect_on_get_colinfo = NULL;
        protect_page(pg, PAGE_READONLY);
    }
    WCHAR *str = (WCHAR *)CoTaskMemAlloc(16);
    memcpy(str, L"ColA", 10);
    DBCOLUMNINFO_t *ci = (DBCOLUMNINFO_t *)CoTaskMemAlloc(sizeof(DBCOLUMNINFO_t));
    memset(ci, 0, sizeof *ci);
    ci->pwszName = str;
    ci->iOrdinal = 1;
    ci->ulColumnSize = sizeof(VARIANT);
    ci->wType = 12; /* DBTYPE_VARIANT */
    *pc = 1;
    *pinfo = ci;
    *pstr = str;
    return S_OK;
}
static HRESULT WINAPI mcr_ci_map(IColumnsInfo_t *p, ULONG_PTR c, const DBID_t *ids, ULONG_PTR *ords)
{ (void)p; (void)c; (void)ids; (void)ords; return E_NOTIMPL; }
static IColumnsInfoVtbl_t g_mcr_ci_vtbl = {
    mcr_ci_qi, mcr_ci_addref, mcr_ci_release, mcr_ci_get_colinfo, mcr_ci_map
};

typedef struct IADORs_t IADORs_t;
typedef struct {
    void *slots[21]; /* IUnknown(3)+IDispatch(4)+_ADO(1)+Recordset15(13 up to get_EOF) */
    HRESULT (WINAPI *get_Fields)(IADORs_t *, IUnknown **);
} IADORsVtbl_t;
struct IADORs_t { IADORsVtbl_t *lpVtbl; };

typedef struct IADOFields_t IADOFields_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IADOFields_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IADOFields_t *);
    ULONG   (WINAPI *Release)(IADOFields_t *);
    void *disp[4];
    HRESULT (WINAPI *get_Count)(IADOFields_t *, LONG *);
    HRESULT (WINAPI *_NewEnum)(IADOFields_t *, IUnknown **);
    HRESULT (WINAPI *Refresh)(IADOFields_t *);
    HRESULT (WINAPI *get_Item)(IADOFields_t *, VARIANT, void **);
} IADOFieldsVtbl_t;
struct IADOFields_t { IADOFieldsVtbl_t *lpVtbl; };

typedef struct IADOField_t IADOField_t;
typedef struct {
    void *slots[13]; /* IUnknown(3)+IDispatch(4)+_ADO(1)+Field20(5 up to get_Type) */
    HRESULT (WINAPI *get_Value)(IADOField_t *, VARIANT *);
} IADOFieldVtbl_t;
struct IADOField_t { IADOFieldVtbl_t *lpVtbl; };

static void test_p4_fields_and_val(void)
{
    /* R3a: ADOFieldsObj::get_Count -> lazy_load_columns protects count page RO */
    {
        MockColRowset mcr = { &g_mcr_vtbl, &g_mcr_acc_vtbl, &g_mcr_ci_vtbl, 1, NULL, NULL, NULL, 0 };
        IADORsConstr_t *rc = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_ADORecordset_t, NULL, CLSCTX_INPROC_SERVER, &IID_ADORecordsetConstruction_t, (void **)&rc);
        if (SUCCEEDED(hr) && rc) {
            CHECK(SUCCEEDED(rc->lpVtbl->put_Rowset(rc, (IUnknown *)&mcr)), "p4_fields R3a put_Rowset");
            IADORs_t *rs = NULL;
            rc->lpVtbl->QueryInterface(rc, &IID__Recordset_t, (void **)&rs);
            IUnknown *fu = NULL;
            if (rs && SUCCEEDED(rs->lpVtbl->get_Fields(rs, &fu)) && fu) {
                IADOFields_t *fs = NULL;
                fu->lpVtbl->QueryInterface(fu, &IID_Fields_t, (void **)&fs);
                fu->lpVtbl->Release(fu);
                if (fs) {
                    LONG *cnt_pg = (LONG *)alloc_page();
                    mcr.protect_on_get_colinfo = cnt_pg;
                    hr = fs->lpVtbl->get_Count(fs, cnt_pg);
                    CHECK(hr == E_POINTER, "p4_fields R3a get_Count RO hr=0x%08lx expected E_POINTER", (unsigned long)hr);
                    free_page(cnt_pg);

                    LONG cnt_ok = 0;
                    hr = fs->lpVtbl->get_Count(fs, &cnt_ok);
                    CHECK(hr == S_OK && cnt_ok == 1, "p4_fields R3a positive cnt=%ld", (long)cnt_ok);
                    fs->lpVtbl->Release(fs);
                }
            }
            if (rs) ((IUnknown *)rs)->lpVtbl->Release((IUnknown *)rs);
            rc->lpVtbl->Release(rc);
        }
    }
    /* R3b: ADOFieldsObj::get_Item (BSTR + index) -> lazy_load_columns protects item page RO */
    {
        for (int by_bstr = 0; by_bstr < 2; by_bstr++) {
            MockColRowset mcr = { &g_mcr_vtbl, &g_mcr_acc_vtbl, &g_mcr_ci_vtbl, 1, NULL, NULL, NULL, 0 };
            IADORsConstr_t *rc = NULL;
            HRESULT hr = CoCreateInstance(&CLSID_ADORecordset_t, NULL, CLSCTX_INPROC_SERVER, &IID_ADORecordsetConstruction_t, (void **)&rc);
            if (SUCCEEDED(hr) && rc) {
                rc->lpVtbl->put_Rowset(rc, (IUnknown *)&mcr);
                IADORs_t *rs = NULL;
                rc->lpVtbl->QueryInterface(rc, &IID__Recordset_t, (void **)&rs);
                IUnknown *fu = NULL;
                if (rs && SUCCEEDED(rs->lpVtbl->get_Fields(rs, &fu)) && fu) {
                    IADOFields_t *fs = NULL;
                    fu->lpVtbl->QueryInterface(fu, &IID_Fields_t, (void **)&fs);
                    fu->lpVtbl->Release(fu);
                    if (fs) {
                        void **item_pg = (void **)alloc_page();
                        VARIANT idx;
                        VariantInit(&idx);
                        if (by_bstr) { idx.vt = VT_BSTR; idx.bstrVal = SysAllocString(L"ColA"); }
                        else { idx.vt = VT_I4; idx.lVal = 0; }
                        mcr.protect_on_get_colinfo = item_pg;
                        hr = fs->lpVtbl->get_Item(fs, idx, item_pg);
                        CHECK(hr == E_POINTER, "p4_fields R3b(%d) get_Item RO hr=0x%08lx expected E_POINTER", by_bstr, (unsigned long)hr);
                        free_page(item_pg);

                        /* R4: Field::get_Value -> GetData protects val page RO and releases VARIANT */
                        if (!by_bstr) {
                            void *fld_raw = NULL;
                            hr = fs->lpVtbl->get_Item(fs, idx, &fld_raw);
                            CHECK(hr == S_OK && fld_raw != NULL, "p4_fieldval get_Item hr=0x%08lx", (unsigned long)hr);
                            if (fld_raw) {
                                IADOField_t *fld = NULL;
                                ((IUnknown *)fld_raw)->lpVtbl->QueryInterface((IUnknown *)fld_raw, &IID_Field_t, (void **)&fld);
                                ((IUnknown *)fld_raw)->lpVtbl->Release((IUnknown *)fld_raw);
                                if (fld) {
                                    MockParam mp = { &g_mp_vtbl, 1, NULL };
                                    VARIANT *val_pg = (VARIANT *)alloc_page();
                                    mcr.protect_on_getdata = val_pg;
                                    mcr.getdata_unk = &mp;
                                    hr = fld->lpVtbl->get_Value(fld, val_pg);
                                    CHECK(hr == E_POINTER, "p4_fieldval R4 get_Value RO hr=0x%08lx expected E_POINTER", (unsigned long)hr);
                                    CHECK(mp.refs == 1, "p4_fieldval R4 VARIANT leaked: refs=%ld expected 1", (long)mp.refs);
                                    free_page(val_pg);

                                    VARIANT val_ok; VariantInit(&val_ok);
                                    mcr.getdata_unk = NULL;
                                    hr = fld->lpVtbl->get_Value(fld, &val_ok);
                                    CHECK(hr == S_OK && val_ok.vt == VT_I4 && val_ok.lVal == 123, "p4_fieldval positive hr=0x%08lx", (unsigned long)hr);
                                    ((IUnknown *)fld)->lpVtbl->Release((IUnknown *)fld);
                                }
                            }
                        }
                        VariantClear(&idx);
                        fs->lpVtbl->Release(fs);
                    }
                }
                if (rs) ((IUnknown *)rs)->lpVtbl->Release((IUnknown *)rs);
                rc->lpVtbl->Release(rc);
            }
        }
    }
}

/* R5: datainit_get_init_string */
typedef struct IDataInit_t IDataInit_t;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IDataInit_t *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(IDataInit_t *);
    ULONG   (WINAPI *Release)(IDataInit_t *);
    HRESULT (WINAPI *GetDataSource)(IDataInit_t *, IUnknown *, DWORD, const WCHAR *, REFIID, IUnknown **);
    HRESULT (WINAPI *GetInitializationString)(IDataInit_t *, IUnknown *, BYTE, WCHAR **);
} IDataInitVtbl_t;
struct IDataInit_t { IDataInitVtbl_t *lpVtbl; };

typedef struct MockDS {
    IUnknownVtbl *lpVtbl;
    LONG refs;
    void *protect_on_qi_props;
} MockDS;

static HRESULT WINAPI mds_qi(IUnknown *p, REFIID r, void **o)
{
    MockDS *m = (MockDS *)p;
    *o = NULL;
    if (IsEqualIID(r, &IID_IDBProperties_t) && m->protect_on_qi_props) {
        void *pg = m->protect_on_qi_props;
        m->protect_on_qi_props = NULL;
        protect_page(pg, PAGE_READONLY);
    }
    if (IsEqualIID(r, &IID_IUnknown)) { InterlockedIncrement(&m->refs); *o = p; return S_OK; }
    return E_NOINTERFACE;
}
static ULONG WINAPI mds_addref(IUnknown *p) { return (ULONG)InterlockedIncrement(&((MockDS *)p)->refs); }
static ULONG WINAPI mds_release(IUnknown *p) { return (ULONG)InterlockedDecrement(&((MockDS *)p)->refs); }
static IUnknownVtbl g_mds_vtbl = { mds_qi, mds_addref, mds_release };

static void test_p4_datainit(void)
{
    IDataInit_t *di = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_MSDAINITIALIZE_t, NULL, CLSCTX_INPROC_SERVER, &IID_IDataInitialize_t, (void **)&di);
    CHECK(SUCCEEDED(hr) && di != NULL, "p4_datainit CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !di) return;

    MockDS ds = { &g_mds_vtbl, 1, NULL };
    WCHAR **out_pg = (WCHAR **)alloc_page();
    ds.protect_on_qi_props = out_pg;
    hr = di->lpVtbl->GetInitializationString(di, (IUnknown *)&ds, FALSE, out_pg);
    CHECK(hr == E_POINTER, "p4_datainit R5 RO hr=0x%08lx expected E_POINTER", (unsigned long)hr);
    free_page(out_pg);

    WCHAR *init_s = NULL;
    hr = di->lpVtbl->GetInitializationString(di, (IUnknown *)&ds, FALSE, &init_s);
    CHECK(hr == S_OK && init_s != NULL, "p4_datainit positive hr=0x%08lx", (unsigned long)hr);
    if (init_s) CoTaskMemFree(init_s);
    di->lpVtbl->Release(di);
}

/* Mock ISpStreamFormat for SpVoice::Invoke(12 Speak) */
typedef struct MockSpStream MockSpStream;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(MockSpStream *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(MockSpStream *);
    ULONG   (WINAPI *Release)(MockSpStream *);
    HRESULT (WINAPI *Read)(MockSpStream *, void *, ULONG, ULONG *);
    HRESULT (WINAPI *Write)(MockSpStream *, const void *, ULONG, ULONG *);
    HRESULT (WINAPI *Seek)(MockSpStream *, LARGE_INTEGER, DWORD, ULARGE_INTEGER *);
    HRESULT (WINAPI *SetSize)(MockSpStream *, ULARGE_INTEGER);
    HRESULT (WINAPI *CopyTo)(MockSpStream *, IStream *, ULARGE_INTEGER, ULARGE_INTEGER *, ULARGE_INTEGER *);
    HRESULT (WINAPI *Commit)(MockSpStream *, DWORD);
    HRESULT (WINAPI *Revert)(MockSpStream *);
    HRESULT (WINAPI *LockRegion)(MockSpStream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *UnlockRegion)(MockSpStream *, ULARGE_INTEGER, ULARGE_INTEGER, DWORD);
    HRESULT (WINAPI *Stat)(MockSpStream *, STATSTG *, DWORD);
    HRESULT (WINAPI *Clone)(MockSpStream *, IStream **);
    HRESULT (WINAPI *GetFormat)(MockSpStream *, GUID *, void **);
} MockSpStreamVtbl;

struct MockSpStream {
    MockSpStreamVtbl *lpVtbl;
    LONG refs;
    void *protect_on_getformat;
};

static HRESULT WINAPI ms_qi(MockSpStream *m, REFIID r, void **o)
{
    *o = NULL;
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_ISequentialStream) ||
        IsEqualIID(r, &IID_IStream) || IsEqualIID(r, &IID_ISpStreamFormat_t)) {
        InterlockedIncrement(&m->refs);
        *o = m;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI ms_addref(MockSpStream *m) { return (ULONG)InterlockedIncrement(&m->refs); }
static ULONG WINAPI ms_release(MockSpStream *m) { return (ULONG)InterlockedDecrement(&m->refs); }
static HRESULT WINAPI ms_read(MockSpStream *m, void *b, ULONG c, ULONG *r) { (void)m; (void)b; (void)c; if (r) *r = 0; return S_OK; }
static HRESULT WINAPI ms_write(MockSpStream *m, const void *b, ULONG c, ULONG *w) { (void)m; (void)b; if (w) *w = c; return S_OK; }
static HRESULT WINAPI ms_seek(MockSpStream *m, LARGE_INTEGER a, DWORD b, ULARGE_INTEGER *c) { (void)m; (void)a; (void)b; if (c) c->QuadPart = 0; return S_OK; }
static HRESULT WINAPI ms_setsize(MockSpStream *m, ULARGE_INTEGER a) { (void)m; (void)a; return S_OK; }
static HRESULT WINAPI ms_copyto(MockSpStream *m, IStream *a, ULARGE_INTEGER b, ULARGE_INTEGER *c, ULARGE_INTEGER *d) { (void)m; (void)a; (void)b; (void)c; (void)d; return E_NOTIMPL; }
static HRESULT WINAPI ms_commit(MockSpStream *m, DWORD a) { (void)m; (void)a; return S_OK; }
static HRESULT WINAPI ms_revert(MockSpStream *m) { (void)m; return S_OK; }
static HRESULT WINAPI ms_lock(MockSpStream *m, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)m; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_unlock(MockSpStream *m, ULARGE_INTEGER a, ULARGE_INTEGER b, DWORD c) { (void)m; (void)a; (void)b; (void)c; return E_NOTIMPL; }
static HRESULT WINAPI ms_stat(MockSpStream *m, STATSTG *a, DWORD b) { (void)m; (void)a; (void)b; return E_NOTIMPL; }
static HRESULT WINAPI ms_clone(MockSpStream *m, IStream **a) { (void)m; (void)a; return E_NOTIMPL; }
static HRESULT WINAPI ms_getformat(MockSpStream *m, GUID *g, void **w)
{
    if (m->protect_on_getformat) {
        void *pg = m->protect_on_getformat;
        m->protect_on_getformat = NULL;
        protect_page(pg, PAGE_READONLY);
    }
    if (g) memset(g, 0, sizeof *g);
    if (w) *w = NULL;
    return E_FAIL;
}

static MockSpStreamVtbl g_ms_vtbl = {
    ms_qi, ms_addref, ms_release, ms_read, ms_write, ms_seek, ms_setsize,
    ms_copyto, ms_commit, ms_revert, ms_lock, ms_unlock, ms_stat, ms_clone, ms_getformat
};

typedef struct ISpVoice_t ISpVoice_t;
typedef struct {
    void *slots[13]; /* IUnknown(3) + ISpNotifySource(7) + ISpEventSource(3) */
    HRESULT (WINAPI *SetOutput)(ISpVoice_t *, IUnknown *, BOOL);
} ISpVoiceVtbl_t;
struct ISpVoice_t { ISpVoiceVtbl_t *lpVtbl; };

typedef struct ISpeechVoice_t ISpeechVoice_t;
typedef struct {
    void *slots[8]; /* IUnknown(3)+IDispatch(4)+get_Status(1) */
    HRESULT (WINAPI *get_Voice)(ISpeechVoice_t *, IUnknown **);
    void *slots2[19]; /* putref_Voice .. get_SynchronousSpeakTimeout (19 methods) */
    HRESULT (WINAPI *Speak)(ISpeechVoice_t *, BSTR, DWORD, LONG *);
} ISpeechVoiceVtbl_t;
struct ISpeechVoice_t { ISpeechVoiceVtbl_t *lpVtbl; };

static void test_p4_voice(void)
{
    ISpVoice_t *voice = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_SpVoice_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISpVoice_t, (void **)&voice);
    CHECK(SUCCEEDED(hr) && voice != NULL, "p4_voice CoCreateInstance hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !voice) return;

    MockSpStream ms = { &g_ms_vtbl, 1, NULL };
    hr = voice->lpVtbl->SetOutput(voice, (IUnknown *)&ms, FALSE);
    CHECK(SUCCEEDED(hr), "p4_voice SetOutput hr=0x%08lx", (unsigned long)hr);

    static const GUID kGuidNull = { 0 };
    IDispatch *disp = NULL;
    hr = ((IUnknown *)voice)->lpVtbl->QueryInterface((IUnknown *)voice, &IID_IDispatch, (void **)&disp);
    CHECK(SUCCEEDED(hr) && disp != NULL, "p4_voice QI IDispatch hr=0x%08lx", (unsigned long)hr);
    if (disp) {
        VARIANT *res_pg = (VARIANT *)alloc_page();
        VariantInit(res_pg);
        VARIANT arg;
        VariantInit(&arg);
        arg.vt = VT_BSTR;
        arg.bstrVal = SysAllocString(L"hello");
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        ms.protect_on_getformat = res_pg;
        hr = disp->lpVtbl->Invoke(disp, 12 /* Speak */, &kGuidNull, 0, DISPATCH_METHOD, &dp, res_pg, NULL, NULL);
        CHECK(hr == E_POINTER, "p4_voice Invoke(Speak) RO hr=0x%08lx expected E_POINTER", (unsigned long)hr);
        free_page(res_pg);

        /* Positive */
        VARIANT res_ok;
        VariantInit(&res_ok);
        hr = disp->lpVtbl->Invoke(disp, 12, &kGuidNull, 0, DISPATCH_METHOD, &dp, &res_ok, NULL, NULL);
        CHECK(hr == S_OK && res_ok.vt == VT_I4, "p4_voice Invoke(Speak) positive hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)res_ok.vt);

        /* R7a: ISpeechVoice::Speak with num -> PAGE_READONLY during Speak */
        ISpeechVoice_t *sv = NULL;
        hr = ((IUnknown *)voice)->lpVtbl->QueryInterface((IUnknown *)voice, &IID_ISpeechVoice_t, (void **)&sv);
        CHECK(SUCCEEDED(hr) && sv != NULL, "p4_voice QI ISpeechVoice hr=0x%08lx", (unsigned long)hr);
        if (sv) {
            LONG *num_pg = (LONG *)alloc_page();
            ms.protect_on_getformat = num_pg;
            hr = sv->lpVtbl->Speak(sv, arg.bstrVal, 0, num_pg);
            CHECK(hr == E_POINTER, "p4_voice R7a ISpeechVoice::Speak RO hr=0x%08lx expected E_POINTER", (unsigned long)hr);
            free_page(num_pg);

            /* R7b: SpObjectToken::Dispatch::Invoke(4 GetDescription) with arg AddRef protecting res RO */
            IUnknown *tok_u = NULL;
            hr = sv->lpVtbl->get_Voice(sv, &tok_u);
            CHECK(SUCCEEDED(hr) && tok_u != NULL, "p4_voice R7b get_Voice hr=0x%08lx", (unsigned long)hr);
            if (tok_u) {
                IDispatch *tok_d = NULL;
                hr = tok_u->lpVtbl->QueryInterface(tok_u, &IID_IDispatch, (void **)&tok_d);
                tok_u->lpVtbl->Release(tok_u);
                if (SUCCEEDED(hr) && tok_d) {
                    MockParam mp = { &g_mp_vtbl, 1, NULL };
                    VARIANT *tres_pg = (VARIANT *)alloc_page();
                    VariantInit(tres_pg);
                    VARIANT targ;
                    VariantInit(&targ);
                    targ.vt = VT_UNKNOWN;
                    targ.punkVal = (IUnknown *)&mp;
                    DISPPARAMS tdp = { &targ, NULL, 1, 0 };
                    mp.protect_on_addref = tres_pg;
                    hr = tok_d->lpVtbl->Invoke(tok_d, 4 /* GetDescription */, &kGuidNull, 0, DISPATCH_METHOD, &tdp, tres_pg, NULL, NULL);
                    CHECK(hr == E_POINTER, "p4_voice R7b SpObjectToken Invoke(GetDescription) RO hr=0x%08lx expected E_POINTER", (unsigned long)hr);
                    CHECK(mp.refs == 1, "p4_voice R7b arg refs=%ld expected 1", (long)mp.refs);
                    free_page(tres_pg);

                    VARIANT tres_ok; VariantInit(&tres_ok);
                    DISPPARAMS tdp0 = { NULL, NULL, 0, 0 };
                    hr = tok_d->lpVtbl->Invoke(tok_d, 4, &kGuidNull, 0, DISPATCH_METHOD, &tdp0, &tres_ok, NULL, NULL);
                    CHECK(hr == S_OK && tres_ok.vt == VT_BSTR && tres_ok.bstrVal != NULL,
                          "p4_voice R7b positive hr=0x%08lx vt=%u", (unsigned long)hr, (unsigned)tres_ok.vt);
                    VariantClear(&tres_ok);
                    tok_d->lpVtbl->Release(tok_d);
                }
            }
            ((IUnknown *)sv)->lpVtbl->Release((IUnknown *)sv);
        }

        VariantClear(&arg);
        disp->lpVtbl->Release(disp);
    }
    voice->lpVtbl->SetOutput(voice, NULL, FALSE);
    ((IUnknown *)voice)->lpVtbl->Release((IUnknown *)voice);
}

int main(int argc, char **argv)
{
    const char *only = argc > 1 ? argv[1] : NULL;
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx");

    if (!only || !strcmp(only, "ws2") || !strcmp(only, "ws2_select"))  test_ws2_select();
    if (!only || !strcmp(only, "ws2") || !strcmp(only, "ws2_poll"))    test_ws2_poll();
    if (!only || !strcmp(only, "ws2") || !strcmp(only, "ws2_recv"))    test_ws2_recv();
    if (!only || !strcmp(only, "ws2") || !strcmp(only, "ws2_recvmsg")) test_ws2_recvmsg();
    if (!only || !strcmp(only, "ws2") || !strcmp(only, "ws2_send"))    test_ws2_send();
    if (!only || !strcmp(only, "dns") || !strcmp(only, "dns_val"))     test_dns_val();
    if (!only || !strcmp(only, "dns") || !strcmp(only, "dns_query"))   test_dns_query();
    if (!only || !strcmp(only, "dns") || !strcmp(only, "dns_faz"))     test_dns_faz_srf();
    if (!only || !strcmp(only, "dns") || !strcmp(only, "dns_mdns"))    test_dns_mdns();
    if (!only || !strcmp(only, "p4")  || !strcmp(only, "p4_pos"))      test_p4_pos();
    if (!only || !strcmp(only, "p4")  || !strcmp(only, "p4_find"))     test_p4_find();
    if (!only || !strcmp(only, "p4")  || !strcmp(only, "p4_enum"))     test_p4_enum();
    if (!only || !strcmp(only, "p4")  || !strcmp(only, "p4_conv"))     test_p4_conv();
    if (!only || !strcmp(only, "p4")  || !strcmp(only, "p4_fields"))   test_p4_fields_and_val();
    if (!only || !strcmp(only, "p4")  || !strcmp(only, "p4_datainit")) test_p4_datainit();
    if (!only || !strcmp(only, "p4")  || !strcmp(only, "p4_voice"))    test_p4_voice();

    CoUninitialize();
    WSACleanup();

    if (g_fails) {
        printf("TEST_H15_CLN_F_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_H15_CLN_F_1440 OK\n");
    return 0;
}
