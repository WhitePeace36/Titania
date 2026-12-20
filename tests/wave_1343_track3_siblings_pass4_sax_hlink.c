/* Wave 1343 regression test — Track 3 Siblings (SIB-NET1/2, SIB2-A7/A8/C2),
 * Pass-4 Audits (P4-L5, P4-AC5, P4-AC7, P4-P6, P4-U1), msxml3/6:saxreader, and hlink:hlink. */
#define COBJMACROS
#define CINTERFACE
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>
#include <http.h>
#include <wincred.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <wbemidl.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

static int fails;
#define CHECK(c) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (err=%lu wsa=%d)\n", __LINE__, #c, (unsigned long)GetLastError(), WSAGetLastError()); \
        fails++; \
    } \
} while (0)

/* ============================================================ SIB-NET1 === */
static volatile int g_apc_hits;
static volatile DWORD g_apc_bytes;
static volatile DWORD g_apc_err;

static void CALLBACK sib_net1_apc(DWORD err, DWORD bytes, LPOVERLAPPED ov)
{
    (void)ov;
    g_apc_err = err;
    g_apc_bytes = bytes;
    g_apc_hits++;
}

static void test_sib_net1(void)
{
    /* 1. Non-overlapped UDP socket: WSASendTo, WSASendMsg, WSARecvMsg with OVERLAPPED */
    SOCKET s_rx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0);
    SOCKET s_tx = WSASocketA(AF_INET, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, 0);
    CHECK(s_rx != INVALID_SOCKET && s_tx != INVALID_SOCKET);
    if (s_rx == INVALID_SOCKET || s_tx == INVALID_SOCKET) return;

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(s_rx, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    int slen = sizeof(sa);
    CHECK(getsockname(s_rx, (struct sockaddr *)&sa, &slen) == 0);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    char msg1[] = "sib-net1-sendto";
    WSABUF wb1 = { (ULONG)strlen(msg1), msg1 };
    DWORD sent = 0;
    int r = WSASendTo(s_tx, &wb1, 1, &sent, 0, (struct sockaddr *)&sa, sizeof(sa), &ov, NULL);
    CHECK(r == 0);
    CHECK(sent == (DWORD)strlen(msg1));
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    CHECK((DWORD)ov.Internal == 0);
    CHECK((DWORD)ov.InternalHigh == (DWORD)strlen(msg1));

    /* WSARecvMsg on non-overlapped socket */
    LPFN_WSARECVMSG pWSARecvMsg = NULL;
    LPFN_WSASENDMSG pWSASendMsg = NULL;
    GUID g_recvmsg = WSAID_WSARECVMSG;
    GUID g_sendmsg = WSAID_WSASENDMSG;
    DWORD cb = 0;
    CHECK(WSAIoctl(s_rx, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_recvmsg, sizeof(g_recvmsg),
                   &pWSARecvMsg, sizeof(pWSARecvMsg), &cb, NULL, NULL) == 0 && pWSARecvMsg);
    CHECK(WSAIoctl(s_tx, SIO_GET_EXTENSION_FUNCTION_POINTER, &g_sendmsg, sizeof(g_sendmsg),
                   &pWSASendMsg, sizeof(pWSASendMsg), &cb, NULL, NULL) == 0 && pWSASendMsg);

    if (pWSARecvMsg && pWSASendMsg) {
        char rbuf[64];
        memset(rbuf, 0, sizeof(rbuf));
        WSABUF rwb = { sizeof(rbuf), rbuf };
        struct sockaddr_in from;
        memset(&from, 0, sizeof(from));
        WSAMSG wmsg;
        memset(&wmsg, 0, sizeof(wmsg));
        wmsg.name = (LPSOCKADDR)&from;
        wmsg.namelen = sizeof(from);
        wmsg.lpBuffers = &rwb;
        wmsg.dwBufferCount = 1;
        ResetEvent(ev);
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        DWORD recvd = 0;
        r = pWSARecvMsg(s_rx, &wmsg, &recvd, &ov, NULL);
        CHECK(r == 0);
        CHECK(recvd == (DWORD)strlen(msg1) && memcmp(rbuf, msg1, recvd) == 0);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
        CHECK((DWORD)ov.Internal == 0 && (DWORD)ov.InternalHigh == recvd);

        /* WSASendMsg on non-overlapped socket */
        char msg2[] = "sib-net1-sendmsg";
        WSABUF swb = { (ULONG)strlen(msg2), msg2 };
        WSAMSG smsg;
        memset(&smsg, 0, sizeof(smsg));
        smsg.name = (LPSOCKADDR)&sa;
        smsg.namelen = sizeof(sa);
        smsg.lpBuffers = &swb;
        smsg.dwBufferCount = 1;
        ResetEvent(ev);
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        sent = 0;
        r = pWSASendMsg(s_tx, &smsg, 0, &sent, &ov, NULL);
        CHECK(r == 0);
        CHECK(sent == (DWORD)strlen(msg2));
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
        CHECK((DWORD)ov.Internal == 0 && (DWORD)ov.InternalHigh == sent);

        /* Drain msg2 via WSARecvMsg with completion routine */
        g_apc_hits = 0;
        memset(rbuf, 0, sizeof(rbuf));
        memset(&ov, 0, sizeof(ov));
        recvd = 0;
        r = pWSARecvMsg(s_rx, &wmsg, &recvd, &ov, (LPWSAOVERLAPPED_COMPLETION_ROUTINE)sib_net1_apc);
        CHECK(r == 0);
        CHECK(recvd == (DWORD)strlen(msg2) && memcmp(rbuf, msg2, recvd) == 0);
        SleepEx(0, TRUE);
        CHECK(g_apc_hits == 1 && g_apc_err == 0 && g_apc_bytes == recvd);
    }

    closesocket(s_rx);
    closesocket(s_tx);

    /* 2. Non-overlapped TCP socket: WriteFile/ReadFile with OVERLAPPED + WriteFileEx/ReadFileEx APC */
    SOCKET lst = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lst, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK(listen(lst, 1) == 0);
    slen = sizeof(sa);
    CHECK(getsockname(lst, (struct sockaddr *)&sa, &slen) == 0);

    SOCKET c = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(connect(c, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    SOCKET a = accept(lst, NULL, NULL);
    CHECK(a != INVALID_SOCKET);
    closesocket(lst);

    char tbuf[] = "sync-file-io";
    char rbuf2[32];
    memset(rbuf2, 0, sizeof(rbuf2));
    ResetEvent(ev);
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    DWORD wr = 0;
    CHECK(WriteFile((HANDLE)c, tbuf, (DWORD)strlen(tbuf), &wr, &ov) == TRUE);
    CHECK(wr == (DWORD)strlen(tbuf));
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    CHECK((DWORD)ov.Internal == 0 && (DWORD)ov.InternalHigh == wr);

    ResetEvent(ev);
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = ev;
    DWORD rd = 0;
    CHECK(ReadFile((HANDLE)a, rbuf2, (DWORD)strlen(tbuf), &rd, &ov) == TRUE);
    CHECK(rd == (DWORD)strlen(tbuf) && memcmp(rbuf2, tbuf, rd) == 0);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
    CHECK((DWORD)ov.Internal == 0 && (DWORD)ov.InternalHigh == rd);

    /* WriteFileEx / ReadFileEx inline APC on non-overlapped socket */
    g_apc_hits = 0;
    memset(&ov, 0, sizeof(ov));
    CHECK(WriteFileEx((HANDLE)c, "apc!", 4, &ov, sib_net1_apc) == TRUE);
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_apc_err == 0 && g_apc_bytes == 4);

    g_apc_hits = 0;
    memset(rbuf2, 0, sizeof(rbuf2));
    memset(&ov, 0, sizeof(ov));
    CHECK(ReadFileEx((HANDLE)a, rbuf2, 4, &ov, sib_net1_apc) == TRUE);
    SleepEx(0, TRUE);
    CHECK(g_apc_hits == 1 && g_apc_err == 0 && g_apc_bytes == 4 && memcmp(rbuf2, "apc!", 4) == 0);

    CloseHandle(ev);
    closesocket(c);
    closesocket(a);
}

/* ============================================================ SIB-NET2 === */
static const char k_sibnet2_tail[] = "SIBNET2_CHILD_TAIL_MARKER_OK";

struct sibnet2_rx_args {
    SOCKET s;
    size_t prefix_len;
    int ok;
};

static DWORD WINAPI sibnet2_rx_thread(void *arg)
{
    struct sibnet2_rx_args *a = (struct sibnet2_rx_args *)arg;
    size_t tail_len = strlen(k_sibnet2_tail);
    size_t total_expected = a->prefix_len + tail_len;
    unsigned char *buf = (unsigned char *)malloc(total_expected + 64);
    if (!buf) { a->ok = 0; return 1; }
    size_t got = 0;
    while (got < total_expected) {
        int n = recv(a->s, (char *)(buf + got), (int)(total_expected + 64 - got), 0);
        if (n <= 0) break;
        got += (size_t)n;
    }
    int ok = (got == total_expected);
    if (ok) {
        for (size_t i = 0; i < a->prefix_len; i++) {
            if (buf[i] != (unsigned char)((i * 31 + 7) & 0xFF)) {
                printf("FAIL sib_net2 byte mismatch at offset %u: got 0x%02x want 0x%02x\n",
                       (unsigned)i, buf[i], (unsigned)((i * 31 + 7) & 0xFF));
                ok = 0;
                break;
            }
        }
    } else {
        printf("FAIL sib_net2 got %u bytes, expected %u\n", (unsigned)got, (unsigned)total_expected);
    }
    if (ok && memcmp(buf + a->prefix_len, k_sibnet2_tail, tail_len) != 0) {
        printf("FAIL sib_net2 tail marker corrupted\n");
        ok = 0;
    }
    free(buf);
    a->ok = ok;
    return 0;
}

static int run_sib_net2_child(const char *hex_handle)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    uintptr_t hv = (uintptr_t)strtoull(hex_handle, NULL, 16);
    SOCKET s = (SOCKET)hv;
    u_long nb = 0;
    ioctlsocket(s, FIONBIO, &nb);
    int n = send(s, k_sibnet2_tail, (int)strlen(k_sibnet2_tail), 0);
    shutdown(s, SD_SEND);
    closesocket(s);
    WSACleanup();
    return (n == (int)strlen(k_sibnet2_tail)) ? 0 : 2;
}

static void test_sib_net2(const char *self_exe)
{
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lst, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK(listen(lst, 1) == 0);
    int slen = sizeof(sa);
    CHECK(getsockname(lst, (struct sockaddr *)&sa, &slen) == 0);

    SOCKET tx = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int sndsz = 16384;
    setsockopt(tx, SOL_SOCKET, SO_SNDBUF, (const char *)&sndsz, sizeof(sndsz));
    CHECK(connect(tx, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    SOCKET rx = accept(lst, NULL, NULL);
    CHECK(rx != INVALID_SOCKET);
    int rcvsz = 16384;
    setsockopt(rx, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvsz, sizeof(rcvsz));
    closesocket(lst);

    /* Non-blocking TCP send: push enough data to spill into Titania's nb_tcp_buf snd_buf */
    u_long nb = 1;
    CHECK(ioctlsocket(tx, FIONBIO, &nb) == 0);
    const size_t chunk = 65536;
    const size_t total = 512 * 1024;
    unsigned char *payload = (unsigned char *)malloc(total);
    CHECK(payload != NULL);
    for (size_t i = 0; i < total; i++) payload[i] = (unsigned char)((i * 31 + 7) & 0xFF);

    size_t queued = 0;
    while (queued < total) {
        int n = send(tx, (const char *)(payload + queued), (int)(total - queued > chunk ? chunk : total - queued), 0);
        if (n > 0) {
            queued += (size_t)n;
        } else {
            break;
        }
    }
    CHECK(queued > 0);

    /* Start receiver thread so kernel buffers can drain when child-inherit triggers tt_sock_mark_shared */
    struct sibnet2_rx_args rxa = { rx, queued, 0 };
    HANDLE th = CreateThread(NULL, 0, sibnet2_rx_thread, &rxa, 0, NULL);
    CHECK(th != NULL);

    /* Mark tx inheritable and spawn child; child writes tail marker immediately */
    HANDLE dup_tx = NULL;
    CHECK(DuplicateHandle(GetCurrentProcess(), (HANDLE)tx, GetCurrentProcess(), &dup_tx,
                          0, TRUE, DUPLICATE_SAME_ACCESS) == TRUE);

    char cmd[1024];
    snprintf(cmd, sizeof(cmd), "\"%s\" --sib-net2-child %llx", self_exe, (unsigned long long)(uintptr_t)dup_tx);
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    BOOL ok = CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CHECK(ok == TRUE);
    if (ok) {
        CHECK(WaitForSingleObject(pi.hProcess, 10000) == WAIT_OBJECT_0);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
    }
    CloseHandle(dup_tx);
    closesocket(tx);

    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CHECK(rxa.ok == 1);
    closesocket(rx);
    free(payload);
}

/* ============================================================ SIB2-A7 ==== */
#pragma pack(push, 4)
typedef struct {
    LONGLONG timeout;
    ULONG count;
    BOOLEAN exclusive;
    struct { SOCKET s; int flags, status; } e[1];
} AFD_POLL_1;
#pragma pack(pop)

typedef NTSTATUS (NTAPI *fn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *,
                                                   ULONG, void *, ULONG, void *, ULONG);

static void test_sib2_a7(void)
{
    fn_NtDeviceIoControlFile pIoctl = (fn_NtDeviceIoControlFile)
        GetProcAddress(GetModuleHandleA("ntdll.dll"), "NtDeviceIoControlFile");
    CHECK(pIoctl != NULL);
    if (!pIoctl) return;

    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lst, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK(listen(lst, 1) == 0);
    int slen = sizeof(sa);
    CHECK(getsockname(lst, (struct sockaddr *)&sa, &slen) == 0);

    /* Non-overlapped socket (dwFlags = 0) */
    SOCKET s_sync = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, 0);
    CHECK(s_sync != INVALID_SOCKET && connect(s_sync, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    SOCKET peer = accept(lst, NULL, NULL);
    CHECK(peer != INVALID_SOCKET);
    closesocket(lst);

    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    AFD_POLL_1 pi, po;
    memset(&pi, 0, sizeof(pi));
    memset(&po, 0, sizeof(po));
    pi.timeout = -300000LL; /* 30ms relative */
    pi.count = 1;
    pi.e[0].s = s_sync;
    pi.e[0].flags = 1; /* POLL_READ */
    IO_STATUS_BLOCK iosb;
    memset(&iosb, 0xCC, sizeof(iosb));
    NTSTATUS st = pIoctl((HANDLE)s_sync, ev, NULL, NULL, &iosb, 0x12024, &pi, sizeof(pi), &po, sizeof(po));
    /* Must wait synchronously and return STATUS_TIMEOUT (0x102), NEVER STATUS_PENDING (0x103) */
    CHECK(st == (NTSTATUS)0x102);
    CHECK(iosb.Status == (NTSTATUS)0x102);
    CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);

    /* Now send data so poll succeeds immediately synchronously */
    CHECK(send(peer, "x", 1, 0) == 1);
    Sleep(10);
    ResetEvent(ev);
    memset(&po, 0, sizeof(po));
    memset(&iosb, 0xCC, sizeof(iosb));
    st = pIoctl((HANDLE)s_sync, ev, NULL, NULL, &iosb, 0x12024, &pi, sizeof(pi), &po, sizeof(po));
    CHECK(st == 0);
    CHECK(iosb.Status == 0 && po.count == 1 && (po.e[0].flags & 1));

    /* Overlapped socket must still return STATUS_PENDING for timed poll */
    SOCKET s_ov = WSASocketA(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    CHECK(s_ov != INVALID_SOCKET);
    ResetEvent(ev);
    memset(&pi, 0, sizeof(pi));
    memset(&po, 0, sizeof(po));
    pi.timeout = -300000LL;
    pi.count = 1;
    pi.e[0].s = s_ov;
    pi.e[0].flags = 1;
    st = pIoctl((HANDLE)s_ov, ev, NULL, NULL, &iosb, 0x12024, &pi, sizeof(pi), &po, sizeof(po));
    CHECK(st == (NTSTATUS)0x103);
    CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0);
    CHECK(iosb.Status == (NTSTATUS)0x102);

    CloseHandle(ev);
    closesocket(s_ov);
    closesocket(s_sync);
    closesocket(peer);
}

/* ============================================================ SIB2-A8 ==== */
static unsigned short pick_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    unsigned short p = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        int l = sizeof(sa);
        if (getsockname(s, (struct sockaddr *)&sa, &l) == 0) p = ntohs(sa.sin_port);
    }
    closesocket(s);
    return p;
}

static void test_sib2_a8(void)
{
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_1;
    CHECK(HttpInitialize(ver, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
    HANDLE q = NULL;
    CHECK(HttpCreateHttpHandle(&q, 0) == NO_ERROR && q != NULL);
    HANDLE iocp = CreateIoCompletionPort(q, NULL, 0xA8A8, 0);
    CHECK(iocp != NULL);

    WCHAR url[128];
    unsigned short port = 0;
    for (int i = 0; i < 16; i++) {
        port = pick_port();
        if (!port) continue;
        swprintf(url, 128, L"http://127.0.0.1:%u/w1343/", (unsigned)port);
        if (HttpAddUrl(q, url, NULL) == NO_ERROR) break;
        port = 0;
    }
    CHECK(port != 0);

    if (port) {
        /* 1. Send a raw HTTP request so it's queued, then call HttpReceiveHttpRequest with tiny buffer + OVERLAPPED */
        SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = htons(port);
        CHECK(connect(cli, (struct sockaddr *)&sa, sizeof(sa)) == 0);
        char req_raw[256];
        snprintf(req_raw, sizeof(req_raw),
                 "GET /w1343/ping HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nX-Pad: 0123456789abcdef\r\n\r\n",
                 (unsigned)port);
        CHECK(send(cli, req_raw, (int)strlen(req_raw), 0) == (int)strlen(req_raw));
        Sleep(50);

        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        HTTP_REQUEST tiny_req;
        memset(&tiny_req, 0, sizeof(tiny_req));
        ULONG bytes_ret = 0;
        ULONG hr = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, &tiny_req, sizeof(tiny_req), &bytes_ret, &ov);
        CHECK(hr == ERROR_MORE_DATA);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
        CHECK((ULONG)ov.Internal == 0x80000005UL); /* STATUS_BUFFER_OVERFLOW */
        CHECK(ov.InternalHigh > sizeof(tiny_req));

        DWORD qbytes = 0;
        ULONG_PTR qkey = 0;
        LPOVERLAPPED qov = NULL;
        SetLastError(0);
        CHECK(GetQueuedCompletionStatus(iocp, &qbytes, &qkey, &qov, 1000) == FALSE);
        CHECK(GetLastError() == ERROR_MORE_DATA);
        CHECK(qkey == 0xA8A8 && qov == &ov && qbytes == (DWORD)ov.InternalHigh);

        /* 2. HttpAddFragmentToCache + HttpReadFragmentFromCache immediate ERROR_MORE_DATA with OVERLAPPED + IOCP */
        WCHAR frag_url[128];
        swprintf(frag_url, 128, L"http://127.0.0.1:%u/w1343/frag", (unsigned)port);
        char frag_data[] = "0123456789abcdef0123456789abcdef";
        HTTP_DATA_CHUNK chunk;
        memset(&chunk, 0, sizeof(chunk));
        chunk.DataChunkType = HttpDataChunkFromMemory;
        chunk.FromMemory.pBuffer = frag_data;
        chunk.FromMemory.BufferLength = (ULONG)strlen(frag_data);
        HTTP_CACHE_POLICY pol = { HttpCachePolicyUserInvalidates, 0 };
        CHECK(HttpAddFragmentToCache(q, frag_url, &chunk, &pol, NULL) == NO_ERROR);

        ResetEvent(ev);
        memset(&ov, 0, sizeof(ov));
        ov.hEvent = ev;
        char small_buf[4];
        bytes_ret = 0;
        hr = HttpReadFragmentFromCache(q, frag_url, NULL, small_buf, sizeof(small_buf), &bytes_ret, &ov);
        CHECK(hr == ERROR_MORE_DATA);
        CHECK(WaitForSingleObject(ev, 0) == WAIT_OBJECT_0);
        CHECK((ULONG)ov.Internal == 0x80000005UL);
        CHECK(ov.InternalHigh == strlen(frag_data));

        qbytes = 0; qkey = 0; qov = NULL;
        SetLastError(0);
        CHECK(GetQueuedCompletionStatus(iocp, &qbytes, &qkey, &qov, 1000) == FALSE);
        CHECK(GetLastError() == ERROR_MORE_DATA);
        CHECK(qkey == 0xA8A8 && qov == &ov && qbytes == (DWORD)strlen(frag_data));

        CloseHandle(ev);
        closesocket(cli);
        HttpRemoveUrl(q, url);
    }

    CloseHandle(iocp);
    CloseHandle(q);
    HttpTerminate(HTTP_INITIALIZE_SERVER, NULL);
}

/* ============================================================ SIB2-C2 ==== */
static void test_sib2_c2(void)
{
    WCHAR target[96];
    swprintf(target, 96, L"TitaniaW1343Cred_%lu", (unsigned long)GetCurrentProcessId());
    const char secret[] = "w1343-session-secret";
    CREDENTIALW c;
    memset(&c, 0, sizeof(c));
    c.Type = CRED_TYPE_GENERIC;
    c.TargetName = target;
    c.CredentialBlobSize = (DWORD)strlen(secret);
    c.CredentialBlob = (LPBYTE)secret;
    c.Persist = CRED_PERSIST_SESSION;
    CHECK(CredWriteW(&c, 0) == TRUE);

    PCREDENTIALW out = NULL;
    CHECK(CredReadW(target, CRED_TYPE_GENERIC, 0, &out) == TRUE && out != NULL);
    if (out) {
        CHECK(out->CredentialBlobSize == strlen(secret) &&
              memcmp(out->CredentialBlob, secret, strlen(secret)) == 0);
        CredFree(out);
    }
    CHECK(CredDeleteW(target, CRED_TYPE_GENERIC, 0) == TRUE);
}

/* ============================================================ P4-L5 ====== */
struct ws_srv_args {
    SOCKET lst;
};

static void sha1_accept_key(const char *client_key, char out_b64[64])
{
    const char *magic = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    char concat[128];
    snprintf(concat, sizeof(concat), "%s%s", client_key, magic);
    HCRYPTPROV prov = 0;
    HCRYPTHASH h = 0;
    BYTE digest[20];
    DWORD dlen = 20;
    CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT);
    CryptCreateHash(prov, CALG_SHA1, 0, 0, &h);
    CryptHashData(h, (const BYTE *)concat, (DWORD)strlen(concat), 0);
    CryptGetHashParam(h, HP_HASHVAL, digest, &dlen, 0);
    CryptDestroyHash(h);
    CryptReleaseContext(prov, 0);

    static const char tbl[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    int o = 0;
    for (int i = 0; i < 20; i += 3) {
        unsigned v = ((unsigned)digest[i] << 16) |
                     ((i + 1 < 20 ? (unsigned)digest[i + 1] : 0) << 8) |
                     (i + 2 < 20 ? (unsigned)digest[i + 2] : 0);
        out_b64[o++] = tbl[(v >> 18) & 63];
        out_b64[o++] = tbl[(v >> 12) & 63];
        out_b64[o++] = (i + 1 < 20) ? tbl[(v >> 6) & 63] : '=';
        out_b64[o++] = (i + 2 < 20) ? tbl[v & 63] : '=';
    }
    out_b64[o] = 0;
}

static DWORD WINAPI ws_close_server(void *arg)
{
    struct ws_srv_args *a = (struct ws_srv_args *)arg;
    SOCKET s = accept(a->lst, NULL, NULL);
    if (s == INVALID_SOCKET) return 1;
    char req[2048];
    int got = 0;
    while (got < (int)sizeof(req) - 1) {
        int n = recv(s, req + got, (int)sizeof(req) - 1 - got, 0);
        if (n <= 0) break;
        got += n;
        req[got] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    const char *k = strstr(req, "Sec-WebSocket-Key:");
    if (!k) k = strstr(req, "sec-websocket-key:");
    char key[64] = {0};
    if (k) {
        k += 18;
        while (*k == ' ' || *k == '\t') k++;
        int i = 0;
        while (*k && *k != '\r' && *k != '\n' && i < 63) key[i++] = *k++;
        key[i] = 0;
    }
    char acc[64] = {0};
    sha1_accept_key(key, acc);
    char resp[512];
    snprintf(resp, sizeof(resp),
             "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
             "Sec-WebSocket-Accept: %s\r\n\r\n", acc);
    send(s, resp, (int)strlen(resp), 0);

    /* Send Close frame (opcode 0x8): status 1000 (0x03E8) + reason "bye-w1343" */
    const char *reason = "bye-w1343";
    size_t rlen = strlen(reason);
    unsigned char frame[32];
    frame[0] = 0x88;
    frame[1] = (unsigned char)(2 + rlen);
    frame[2] = 0x03;
    frame[3] = 0xE8;
    memcpy(frame + 4, reason, rlen);
    send(s, (const char *)frame, (int)(4 + rlen), 0);
    Sleep(50);
    closesocket(s);
    return 0;
}

static void test_p4_l5(void)
{
    SOCKET lst = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(lst, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    CHECK(listen(lst, 1) == 0);
    int slen = sizeof(sa);
    CHECK(getsockname(lst, (struct sockaddr *)&sa, &slen) == 0);
    unsigned short port = ntohs(sa.sin_port);

    struct ws_srv_args a = { lst };
    HANDLE th = CreateThread(NULL, 0, ws_close_server, &a, 0, NULL);

    HINTERNET ses = WinHttpOpen(L"w1343", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", port, 0);
    HINTERNET req = WinHttpOpenRequest(con, L"GET", L"/ws", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0) == TRUE);
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) == TRUE);
    CHECK(WinHttpReceiveResponse(req, NULL) == TRUE);
    HINTERNET ws = WinHttpWebSocketCompleteUpgrade(req, 0);
    CHECK(ws != NULL);
    WinHttpCloseHandle(req);

    if (ws) {
        char rbuf[64];
        DWORD read = 0;
        WINHTTP_WEB_SOCKET_BUFFER_TYPE btype = 0;
        DWORD err = WinHttpWebSocketReceive(ws, rbuf, sizeof(rbuf), &read, &btype);
        CHECK(err == NO_ERROR && btype == WINHTTP_WEB_SOCKET_CLOSE_BUFFER_TYPE);

        USHORT status = 0;
        char reason[64];
        DWORD rlen = 0;
        memset(reason, 0, sizeof(reason));
        err = WinHttpWebSocketQueryCloseStatus(ws, &status, reason, sizeof(reason), &rlen);
        CHECK(err == NO_ERROR);
        CHECK(status == 1000);
        CHECK(rlen == 9 && memcmp(reason, "bye-w1343", 9) == 0);
        WinHttpCloseHandle(ws);
    }
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    closesocket(lst);
}

/* ======================================================== P4-AC5 / AC7 === */
static void test_p4_ac5_ac7(void)
{
    /* P4-AC5: missing/unreadable ACPI table returns ERROR_NOT_FOUND (1168), never ERROR_ACCESS_DENIED (5) */
    BYTE buf[4096];
    SetLastError(0);
    UINT n = GetSystemFirmwareTable(0x41435049 /* 'ACPI' */, 0x5A5A5A5A /* 'ZZZZ' */, buf, sizeof(buf));
    CHECK(n == 0);
    CHECK(GetLastError() == ERROR_NOT_FOUND);

    /* XSDT table: valid header + checksum + non-zero OEM ID */
    n = GetSystemFirmwareTable(0x41435049, 0x54445358 /* 'XSDT' */, buf, sizeof(buf));
    if (n >= 36 && n <= sizeof(buf)) {
        CHECK(memcmp(buf, "XSDT", 4) == 0);
        unsigned sum = 0;
        for (UINT i = 0; i < n; i++) sum += buf[i];
        CHECK((sum & 0xFF) == 0);
        CHECK(buf[10] != 0);
    }

    /* P4-AC7: Win32_PointingDevice reports NumberOfButtons=5, SampleRate=1000 */
    IWbemLocator *loc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_WbemLocator, NULL, CLSCTX_INPROC_SERVER, &IID_IWbemLocator, (void **)&loc);
    CHECK(SUCCEEDED(hr) && loc != NULL);
    if (SUCCEEDED(hr) && loc) {
        BSTR ns = SysAllocString(L"ROOT\\CIMV2");
        IWbemServices *svc = NULL;
        hr = IWbemLocator_ConnectServer(loc, ns, NULL, NULL, NULL, 0, NULL, NULL, &svc);
        SysFreeString(ns);
        CHECK(SUCCEEDED(hr) && svc != NULL);
        if (SUCCEEDED(hr) && svc) {
            BSTR lang = SysAllocString(L"WQL");
            BSTR q = SysAllocString(L"SELECT NumberOfButtons, SampleRate FROM Win32_PointingDevice");
            IEnumWbemClassObject *en = NULL;
            hr = IWbemServices_ExecQuery(svc, lang, q, 0, NULL, &en);
            SysFreeString(lang);
            SysFreeString(q);
            CHECK(SUCCEEDED(hr) && en != NULL);
            if (SUCCEEDED(hr) && en) {
                IWbemClassObject *obj = NULL;
                ULONG ret = 0;
                hr = IEnumWbemClassObject_Next(en, WBEM_INFINITE, 1, &obj, &ret);
                CHECK(hr == S_OK && ret == 1 && obj != NULL);
                if (obj) {
                    VARIANT v;
                    VariantInit(&v);
                    CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"NumberOfButtons", 0, &v, NULL, NULL)));
                    CHECK((V_VT(&v) == VT_UI1 && V_UI1(&v) == 5) || (V_VT(&v) == VT_I4 && V_I4(&v) == 5));
                    VariantClear(&v);
                    CHECK(SUCCEEDED(IWbemClassObject_Get(obj, L"SampleRate", 0, &v, NULL, NULL)));
                    CHECK(V_VT(&v) == VT_I4 && V_I4(&v) == 1000);
                    VariantClear(&v);
                    IWbemClassObject_Release(obj);
                }
                IEnumWbemClassObject_Release(en);
            }
            IWbemServices_Release(svc);
        }
        IWbemLocator_Release(loc);
    }
}

/* ======================================================== P4-P6 / P4-U1 == */
static void test_p4_p6_u1(void)
{
    /* P4-P6: CryptDeriveKey smoke */
    HCRYPTPROV prov = 0;
    HCRYPTHASH hash = 0;
    HCRYPTKEY key = 0;
    CHECK(CryptAcquireContextA(&prov, NULL, NULL, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT) == TRUE);
    CHECK(CryptCreateHash(prov, CALG_SHA1, 0, 0, &hash) == TRUE);
    CHECK(CryptHashData(hash, (const BYTE *)"w1343-seed", 10, 0) == TRUE);
    CHECK(CryptDeriveKey(prov, CALG_RC4, hash, 0, &key) == TRUE && key != 0);
    if (key) CryptDestroyKey(key);
    if (hash) CryptDestroyHash(hash);
    if (prov) CryptReleaseContext(prov, 0);

    /* P4-U1: npptools!GetClassIDFromBlob using tt_guid_parse_a (braced, bare, malformed) */
    HMODULE npp = LoadLibraryA("npptools.dll");
    CHECK(npp != NULL);
    if (npp) {
        DWORD (WINAPI *pCreateBlob)(void **) = (void *)GetProcAddress(npp, "CreateBlob");
        DWORD (WINAPI *pDestroyBlob)(void *) = (void *)GetProcAddress(npp, "DestroyBlob");
        DWORD (WINAPI *pSetStr)(void *, const char *, const char *, const char *, const char *) =
            (void *)GetProcAddress(npp, "SetStringInBlob");
        DWORD (WINAPI *pGetClsid)(void *, const char *, const char *, const char *, GUID *) =
            (void *)GetProcAddress(npp, "GetClassIDFromBlob");
        CHECK(pCreateBlob && pDestroyBlob && pSetStr && pGetClsid);
        if (pCreateBlob && pDestroyBlob && pSetStr && pGetClsid) {
            void *b = NULL;
            CHECK(pCreateBlob(&b) == 0 && b != NULL);
            static const GUID k_expect = { 0x12345678, 0x9abc, 0xdef0, { 0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc, 0xde, 0xf0 } };
            GUID g;
            CHECK(pSetStr(b, "O", "C", "Braced", "{12345678-9abc-def0-1234-56789abcdef0}") == 0);
            CHECK(pGetClsid(b, "O", "C", "Braced", &g) == 0 && memcmp(&g, &k_expect, sizeof(g)) == 0);

            CHECK(pSetStr(b, "O", "C", "Bare", "12345678-9abc-def0-1234-56789abcdef0") == 0);
            CHECK(pGetClsid(b, "O", "C", "Bare", &g) == 0 && memcmp(&g, &k_expect, sizeof(g)) == 0);

            CHECK(pSetStr(b, "O", "C", "Bad1", "not-a-guid") == 0);
            CHECK(pGetClsid(b, "O", "C", "Bad1", &g) != 0);

            CHECK(pSetStr(b, "O", "C", "Bad2", "{12345678-9abc-def0-1234-56789abcdef}") == 0);
            CHECK(pGetClsid(b, "O", "C", "Bad2", &g) != 0);

            pDestroyBlob(b);
        }
        FreeLibrary(npp);
    }
}

/* =================================================== msxml3/6:saxreader == */
static const CLSID CLSID_SAXXMLReader30_t = { 0x3124c396, 0xfb13, 0x4836, { 0xa6,0xad,0x13,0x17,0xf1,0x71,0x36,0x88 } };
static const CLSID CLSID_MXXMLWriter30_t  = { 0xfc220ad8, 0xa72a, 0x4ee8, { 0x92,0x6e,0x0b,0x7a,0xd1,0x52,0xa0,0x20 } };
static const CLSID CLSID_MXXMLWriter60_t  = { 0x88d96a0f, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const CLSID CLSID_SAXAttributes30_t = { 0x4dd441ad, 0x526d, 0x4a77, { 0x9f,0x1b,0x98,0x41,0xed,0x80,0x2f,0xb0 } };
static const CLSID CLSID_SAXAttributes60_t = { 0x88d96a0e, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const CLSID CLSID_DOMDocument60_t  = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6,0x5f,0x00,0x40,0x96,0x32,0x51,0xe5 } };
static const IID IID_IDispatchEx_t        = { 0xa6ef9860, 0xc720, 0x11d0, { 0x93,0x37,0x00,0xa0,0xc9,0x0d,0xca,0xa9 } };
static const IID IID_IVBSAXXMLReader_t    = { 0x8c033caa, 0x6cd6, 0x4f73, { 0xb7,0x28,0x45,0x31,0xaf,0x74,0x94,0x5f } };
static const IID IID_ISAXContentHandler_t = { 0x1545cdfa, 0x9e4e, 0x4497, { 0xa8,0xa4,0x2b,0xf7,0xd0,0x11,0x2c,0x44 } };
static const IID IID_ISAXErrorHandler_t   = { 0xa60511c4, 0xccf5, 0x479e, { 0x98,0xa3,0xdc,0x8d,0xc5,0x45,0xb7,0xd0 } };
static const IID IID_IVBSAXErrorHandler_t = { 0xd963d3fe, 0x173c, 0x4862, { 0x90,0x95,0xb9,0x2f,0x66,0x99,0x5f,0x52 } };
static const IID IID_IXMLDOMDocument_t    = { 0x2933bf81, 0x7b36, 0x11d2, { 0xb2,0x0e,0x00,0xc0,0x4f,0x98,0x3e,0x60 } };
static const IID IID_IMXWriter_t          = { 0x4d7ff4ba, 0x1565, 0x4ea8, { 0x94,0xe1,0x6e,0x72,0x4a,0x46,0xf9,0x8d } };
static const IID IID_ISAXAttributes_t     = { 0xf078abe1, 0x45d2, 0x4832, { 0x91,0xea,0x44,0x66,0xce,0x2f,0x25,0xc9 } };

/* Minimal COM vtables for the methods we test */
typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *getFeature)(void *, BSTR, VARIANT_BOOL *);
    HRESULT (STDMETHODCALLTYPE *putFeature)(void *, BSTR, VARIANT_BOOL);
    HRESULT (STDMETHODCALLTYPE *getProperty)(void *, BSTR, VARIANT *);
    HRESULT (STDMETHODCALLTYPE *putProperty)(void *, BSTR, VARIANT);
} IVBSAXXMLReaderVtbl_t;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *putDocumentLocator)(void *, void *);
    HRESULT (STDMETHODCALLTYPE *startDocument)(void *);
    HRESULT (STDMETHODCALLTYPE *endDocument)(void *);
    HRESULT (STDMETHODCALLTYPE *startPrefixMapping)(void *, const WCHAR *, int, const WCHAR *, int);
    HRESULT (STDMETHODCALLTYPE *endPrefixMapping)(void *, const WCHAR *, int);
    HRESULT (STDMETHODCALLTYPE *startElement)(void *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int, void *);
    HRESULT (STDMETHODCALLTYPE *endElement)(void *, const WCHAR *, int, const WCHAR *, int, const WCHAR *, int);
    HRESULT (STDMETHODCALLTYPE *characters)(void *, const WCHAR *, int);
} ISAXContentHandlerVtbl_t;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfoCount)(void *, UINT *);
    HRESULT (STDMETHODCALLTYPE *GetTypeInfo)(void *, UINT, LCID, ITypeInfo **);
    HRESULT (STDMETHODCALLTYPE *GetIDsOfNames)(void *, REFIID, LPOLESTR *, UINT, LCID, DISPID *);
    HRESULT (STDMETHODCALLTYPE *Invoke)(void *, DISPID, REFIID, LCID, WORD, DISPPARAMS *, VARIANT *, EXCEPINFO *, UINT *);
    HRESULT (STDMETHODCALLTYPE *put_output)(void *, VARIANT);
    HRESULT (STDMETHODCALLTYPE *get_output)(void *, VARIANT *);
} IMXWriterVtbl_t;

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *getLength)(void *, int *);
    HRESULT (STDMETHODCALLTYPE *getURI)(void *, int, const WCHAR **, int *);
    HRESULT (STDMETHODCALLTYPE *getLocalName)(void *, int, const WCHAR **, int *);
    HRESULT (STDMETHODCALLTYPE *getQName)(void *, int, const WCHAR **, int *);
} ISAXAttributesVtbl_t;

static void test_msxml_sax(void)
{
    /* 1. SAXXMLReader30: IDispatchEx + IVBSAXXMLReader::Invoke(CONTENTHANDLER) + getProperty VT_DISPATCH */
    IUnknown *rdr = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_SAXXMLReader30_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&rdr)));
    if (rdr) {
        IUnknown *dex = NULL;
        CHECK(IUnknown_QueryInterface(rdr, &IID_IDispatchEx_t, (void **)&dex) == S_OK && dex != NULL);
        if (dex) IUnknown_Release(dex);

        IVBSAXXMLReaderVtbl_t **vbr = NULL;
        CHECK(IUnknown_QueryInterface(rdr, &IID_IVBSAXXMLReader_t, (void **)&vbr) == S_OK && vbr != NULL);
        IUnknown *wr3 = NULL;
        CHECK(SUCCEEDED(CoCreateInstance(&CLSID_MXXMLWriter30_t, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&wr3)));
        if (vbr && wr3) {
            IDispatch *disp_wr = NULL;
            CHECK(IUnknown_QueryInterface(wr3, &IID_IDispatch, (void **)&disp_wr) == S_OK);
            VARIANT arg, res;
            VariantInit(&arg);
            VariantInit(&res);
            V_VT(&arg) = VT_DISPATCH;
            V_DISPATCH(&arg) = disp_wr;
            DISPID put_id = DISPID_PROPERTYPUT;
            DISPPARAMS dp = { &arg, &put_id, 1, 1 };
            CHECK((*vbr)->Invoke(vbr, 0x507 /* DISPID_SAX_XMLREADER_CONTENTHANDLER */, &IID_NULL, 0, DISPATCH_PROPERTYPUTREF, &dp, NULL, NULL, NULL) == S_OK);

            DISPPARAMS dp_get = { NULL, NULL, 0, 0 };
            CHECK((*vbr)->Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_get, &res, NULL, NULL) == S_OK);
            CHECK(V_VT(&res) == VT_DISPATCH && V_DISPATCH(&res) != NULL);
            VariantClear(&res);
            /* PROPERTYGET with res == NULL succeeds without leaking; unwritable res returns E_POINTER */
            CHECK((*vbr)->Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_get, NULL, NULL, NULL) == S_OK);
            CHECK((*vbr)->Invoke(vbr, 0x507, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp_get, (VARIANT *)(uintptr_t)0x100, NULL, NULL) == E_POINTER);

            BSTR prop = SysAllocString(L"http://xml.org/sax/properties/lexical-handler");
            VARIANT pv;
            VariantInit(&pv);
            V_VT(&pv) = VT_UNKNOWN;
            V_UNKNOWN(&pv) = wr3;
            CHECK((*vbr)->putProperty(vbr, prop, pv) == S_OK);
            VariantInit(&res);
            CHECK((*vbr)->getProperty(vbr, prop, &res) == S_OK);
            CHECK(V_VT(&res) == VT_DISPATCH && V_DISPATCH(&res) != NULL);
            VariantClear(&res);
            SysFreeString(prop);
            if (disp_wr) IDispatch_Release(disp_wr);
        }
        if (wr3) {
            /* MXXMLWriter30: ISAXErrorHandler & IVBSAXErrorHandler + characters(NULL,0)==E_INVALIDARG */
            IUnknown *eh = NULL, *vbeh = NULL;
            CHECK(IUnknown_QueryInterface(wr3, &IID_ISAXErrorHandler_t, (void **)&eh) == S_OK && eh);
            CHECK(IUnknown_QueryInterface(wr3, &IID_IVBSAXErrorHandler_t, (void **)&vbeh) == S_OK && vbeh);
            if (eh) IUnknown_Release(eh);
            if (vbeh) IUnknown_Release(vbeh);

            ISAXContentHandlerVtbl_t **ch = NULL;
            CHECK(IUnknown_QueryInterface(wr3, &IID_ISAXContentHandler_t, (void **)&ch) == S_OK && ch);
            if (ch) {
                CHECK((*ch)->characters(ch, NULL, 0) == E_INVALIDARG);
                (*ch)->Release(ch);
            }
            IUnknown_Release(wr3);
        }
        if (vbr) (*vbr)->Release(vbr);
        IUnknown_Release(rdr);
    }

    /* 2. SAXAttributes30 vs SAXAttributes60: getQName(0, NULL, NULL) */
    ISAXAttributesVtbl_t **a3 = NULL, **a6 = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_SAXAttributes30_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXAttributes_t, (void **)&a3)));
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_SAXAttributes60_t, NULL, CLSCTX_INPROC_SERVER, &IID_ISAXAttributes_t, (void **)&a6)));
    if (a3) {
        CHECK((*a3)->getQName(a3, 0, NULL, NULL) == E_INVALIDARG);
        (*a3)->Release(a3);
    }
    if (a6) {
        CHECK((*a6)->getQName(a6, 0, NULL, NULL) == E_POINTER);
        (*a6)->Release(a6);
    }

    /* 3. MXXMLWriter60 -> DOMDocument60 output: createElement locked during doc, deferred text */
    IMXWriterVtbl_t **wr6 = NULL;
    void ***dom = NULL;
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_MXXMLWriter60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IMXWriter_t, (void **)&wr6)));
    CHECK(SUCCEEDED(CoCreateInstance(&CLSID_DOMDocument60_t, NULL, CLSCTX_INPROC_SERVER, &IID_IXMLDOMDocument_t, (void **)&dom)));
    if (wr6 && dom) {
        typedef HRESULT (STDMETHODCALLTYPE *fn_get_xml)(void *, BSTR *);
        typedef HRESULT (STDMETHODCALLTYPE *fn_createElement)(void *, BSTR, IUnknown **);
        /* IXMLDOMNode vtable: 0..2 IUnknown, 3..6 IDispatch, 7..34 (get_xml is index 34), 35..42 (end of IXMLDOMNode = 43 slots).
         * IXMLDOMDocument: 43 get_doctype, 44 get_implementation, 45 get_documentElement, 46 putref_documentElement, 47 createElement. */
        fn_get_xml p_get_xml = (fn_get_xml)(*dom)[34];
        fn_createElement p_createElement = (fn_createElement)(*dom)[47];

        VARIANT vdom;
        VariantInit(&vdom);
        V_VT(&vdom) = VT_DISPATCH;
        V_DISPATCH(&vdom) = (IDispatch *)dom;
        CHECK((*wr6)->put_output(wr6, vdom) == S_OK);

        ISAXContentHandlerVtbl_t **ch = NULL;
        CHECK((*wr6)->QueryInterface(wr6, &IID_ISAXContentHandler_t, (void **)&ch) == S_OK && ch);
        if (ch) {
            CHECK((*ch)->startDocument(ch) == S_OK);
            /* createElement must fail with E_FAIL while SAX writing */
            BSTR tag = SysAllocString(L"x");
            IUnknown *el = NULL;
            CHECK(p_createElement(dom, tag, &el) == E_FAIL);
            CHECK(el == NULL);

            CHECK((*ch)->startElement(ch, L"", 0, L"root", 4, L"root", 4, NULL) == S_OK);
            CHECK((*ch)->characters(ch, L"hello", 5) == S_OK);
            CHECK((*ch)->endElement(ch, L"", 0, L"root", 4, L"root", 4) == S_OK);
            CHECK((*ch)->endDocument(ch) == S_OK);

            /* createElement succeeds again after endDocument */
            CHECK(p_createElement(dom, tag, &el) == S_OK && el != NULL);
            if (el) IUnknown_Release(el);
            SysFreeString(tag);

            /* Check dom->get_xml contains <root>hello</root> */
            BSTR xml = NULL;
            CHECK(p_get_xml(dom, &xml) == S_OK && xml != NULL && wcsstr(xml, L"<root>hello</root>") != NULL);
            if (xml) SysFreeString(xml);
            (*ch)->Release(ch);
        }
    }
    if (dom) IUnknown_Release((IUnknown *)dom);
    if (wr6) (*wr6)->Release(wr6);
}

/* ========================================================= hlink:hlink === */
static const IID IID_IHlink_t = { 0x79eac9c3, 0xbaf9, 0x11ce, { 0x8c,0x82,0x00,0xaa,0x00,0x4b,0xa9,0x0b } };

typedef struct {
    HRESULT (STDMETHODCALLTYPE *QueryInterface)(void *, REFIID, void **);
    ULONG   (STDMETHODCALLTYPE *AddRef)(void *);
    ULONG   (STDMETHODCALLTYPE *Release)(void *);
    HRESULT (STDMETHODCALLTYPE *SetHlinkSite)(void *, void *, DWORD);
    HRESULT (STDMETHODCALLTYPE *GetHlinkSite)(void *, void **, DWORD *);
    HRESULT (STDMETHODCALLTYPE *SetMonikerReference)(void *, DWORD, IMoniker *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetMonikerReference)(void *, DWORD, IMoniker **, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetStringReference)(void *, DWORD, LPCWSTR, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetStringReference)(void *, DWORD, LPWSTR *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetFriendlyName)(void *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetFriendlyName)(void *, DWORD, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *SetTargetFrameName)(void *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetTargetFrameName)(void *, LPWSTR *);
    HRESULT (STDMETHODCALLTYPE *GetMiscStatus)(void *, DWORD *);
    HRESULT (STDMETHODCALLTYPE *Navigate)(void *, DWORD, LPBC, IBindStatusCallback *, void *);
    HRESULT (STDMETHODCALLTYPE *SetAdditionalParams)(void *, LPCWSTR);
    HRESULT (STDMETHODCALLTYPE *GetAdditionalParams)(void *, LPWSTR *);
} IHlinkVtbl_t;

/* Custom moniker whose GetClassID returns an unregistered CLSID to test HlinkClone propagation */
static const CLSID CLSID_UnregMoniker_t = { 0xdeadbeef, 0x1343, 0x4000, { 0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00,0x01 } };
typedef struct {
    IMonikerVtbl *lpVtbl;
    LONG ref;
} DummyMk;

static HRESULT STDMETHODCALLTYPE dmk_qi(IMoniker *m, REFIID r, void **p)
{
    if (IsEqualIID(r, &IID_IUnknown) || IsEqualIID(r, &IID_IPersist) ||
        IsEqualIID(r, &IID_IPersistStream) || IsEqualIID(r, &IID_IMoniker)) {
        *p = m;
        InterlockedIncrement(&((DummyMk *)m)->ref);
        return S_OK;
    }
    *p = NULL;
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE dmk_addref(IMoniker *m) { return InterlockedIncrement(&((DummyMk *)m)->ref); }
static ULONG STDMETHODCALLTYPE dmk_release(IMoniker *m) { return InterlockedDecrement(&((DummyMk *)m)->ref); }
static HRESULT STDMETHODCALLTYPE dmk_getclsid(IMoniker *m, CLSID *c) { (void)m; *c = CLSID_UnregMoniker_t; return S_OK; }
static HRESULT STDMETHODCALLTYPE dmk_isdirty(IMoniker *m) { (void)m; return S_FALSE; }
static HRESULT STDMETHODCALLTYPE dmk_load(IMoniker *m, IStream *s) { (void)m; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE dmk_save(IMoniker *m, IStream *s, BOOL f) { (void)m; (void)s; (void)f; return S_OK; }
static HRESULT STDMETHODCALLTYPE dmk_size(IMoniker *m, ULARGE_INTEGER *u) { (void)m; u->QuadPart = 0; return S_OK; }
static HRESULT STDMETHODCALLTYPE dmk_notimpl(void) { return E_NOTIMPL; }
static HRESULT STDMETHODCALLTYPE dmk_issys(IMoniker *m, DWORD *pdw) { (void)m; *pdw = MKSYS_NONE; return S_FALSE; }

static IMonikerVtbl g_dmk_vtbl = {
    dmk_qi, dmk_addref, dmk_release, dmk_getclsid, dmk_isdirty, dmk_load, dmk_save, dmk_size,
    (void *)dmk_notimpl, (void *)dmk_notimpl, (void *)dmk_notimpl, (void *)dmk_notimpl,
    (void *)dmk_notimpl, (void *)dmk_notimpl, (void *)dmk_notimpl, (void *)dmk_notimpl,
    (void *)dmk_notimpl, (void *)dmk_notimpl, (void *)dmk_notimpl, (void *)dmk_notimpl,
    (void *)dmk_notimpl, (void *)dmk_notimpl, dmk_issys
};

static void test_hlink(void)
{
    HMODULE hl = LoadLibraryA("hlink.dll");
    CHECK(hl != NULL);
    if (!hl) return;

    HRESULT (WINAPI *pCreateStr)(LPCWSTR, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **) =
        (void *)GetProcAddress(hl, "HlinkCreateFromString");
    HRESULT (WINAPI *pCreateMk)(IMoniker *, LPCWSTR, LPCWSTR, void *, DWORD, IUnknown *, REFIID, void **) =
        (void *)GetProcAddress(hl, "HlinkCreateFromMoniker");
    HRESULT (WINAPI *pClone)(void *, REFIID, void *, DWORD, void **) =
        (void *)GetProcAddress(hl, "HlinkClone");
    CHECK(pCreateStr && pCreateMk && pClone);
    if (!pCreateStr || !pCreateMk || !pClone) { FreeLibrary(hl); return; }

    /* 1. Absolute hlink: GetStringReference(-1), SetStringReference(-1) + empty loc, AdditionalParams, GetHlinkSite */
    IHlinkVtbl_t **h = NULL;
    CHECK(pCreateStr(L"http://example.com/a", L"loc", L"fn", NULL, 0, NULL, &IID_IHlink_t, (void **)&h) == S_OK && h);
    if (h) {
        LPWSTR tgt = (LPWSTR)0xdead, loc = (LPWSTR)0xdead;
        CHECK((*h)->GetStringReference(h, (DWORD)-1, &tgt, &loc) == S_OK);
        CHECK(tgt != NULL && loc != NULL && wcscmp(loc, L"loc") == 0);
        CoTaskMemFree(tgt); CoTaskMemFree(loc);

        CHECK((*h)->SetStringReference(h, (DWORD)-1, L"http://example.com/b", L"") == S_OK);
        tgt = NULL; loc = (LPWSTR)0xdead;
        CHECK((*h)->GetStringReference(h, 0, &tgt, &loc) == S_OK);
        CHECK(tgt != NULL && loc == NULL);
        CoTaskMemFree(tgt);

        CHECK((*h)->SetAdditionalParams(h, L"p=1") == E_NOTIMPL);
        LPWSTR ap = NULL;
        CHECK((*h)->GetAdditionalParams(h, &ap) == E_NOTIMPL);

        void *site = (void *)0xdead;
        DWORD sdata = 0x1343BEEF;
        CHECK((*h)->GetHlinkSite(h, &site, &sdata) == S_OK);
        CHECK(site == NULL && sdata == 0x1343BEEF);
        (*h)->Release(h);
    }

    /* 2. Relative hlink: GetStringReference(-1) -> E_FAIL when ppwzTarget!=NULL, S_OK when ppwzTarget==NULL */
    h = NULL;
    CHECK(pCreateStr(L"rel/page.html", L"sec", NULL, NULL, 0, NULL, &IID_IHlink_t, (void **)&h) == S_OK && h);
    if (h) {
        LPWSTR tgt = (LPWSTR)0xdead, loc = (LPWSTR)0xdead;
        CHECK((*h)->GetStringReference(h, (DWORD)-1, &tgt, &loc) == E_FAIL);
        CHECK(tgt == NULL && loc == NULL);
        CHECK((*h)->GetStringReference(h, (DWORD)-1, NULL, &loc) == S_OK);
        CHECK(loc != NULL && wcscmp(loc, L"sec") == 0);
        CoTaskMemFree(loc);
        (*h)->Release(h);
    }

    /* 3. Filename hlink ("c:\\") persists with CLSID_FileMoniker + 12-byte Unicode extent (74 bytes total) */
    h = NULL;
    CHECK(pCreateStr(L"c:\\", NULL, NULL, NULL, 0, NULL, &IID_IHlink_t, (void **)&h) == S_OK && h);
    if (h) {
        IPersistStream *ps = NULL;
        IStream *stm = NULL;
        CHECK((*h)->QueryInterface(h, &IID_IPersistStream, (void **)&ps) == S_OK && ps);
        CHECK(CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm);
        if (ps && stm) {
            CHECK(IPersistStream_Save(ps, stm, TRUE) == S_OK);
            HGLOBAL hg = NULL;
            CHECK(GetHGlobalFromStream(stm, &hg) == S_OK && hg);
            CHECK(GlobalSize(hg) == 74);
        }
        if (stm) IStream_Release(stm);
        if (ps) IPersistStream_Release(ps);
        (*h)->Release(h);
    }

    /* 4. HlinkClone propagates REGDB_E_CLASSNOTREG for unregistered custom moniker CLSID */
    DummyMk dmk = { &g_dmk_vtbl, 1 };
    h = NULL;
    CHECK(pCreateMk((IMoniker *)&dmk, L"loc", NULL, NULL, 0, NULL, &IID_IHlink_t, (void **)&h) == S_OK && h);
    if (h) {
        void *cloned = (void *)0xdead;
        HRESULT chr = pClone(h, &IID_IHlink_t, NULL, 0, &cloned);
        CHECK(chr == REGDB_E_CLASSNOTREG);
        CHECK(cloned == NULL);
        (*h)->Release(h);
    }

    FreeLibrary(hl);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && strcmp(argv[1], "--sib-net2-child") == 0)
        return run_sib_net2_child(argv[2]);

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)));

    test_sib_net1();
    test_sib_net2(argv[0]);
    test_sib2_a7();
    test_sib2_a8();
    test_sib2_c2();
    test_p4_l5();
    test_p4_ac5_ac7();
    test_p4_p6_u1();
    test_msxml_sax();
    test_hlink();

    CoUninitialize();
    WSACleanup();

    if (fails) {
        printf("WAVE_1343 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1343_TRACK3_SIBLINGS_PASS4_SAX_HLINK OK\n");
    return 0;
}
