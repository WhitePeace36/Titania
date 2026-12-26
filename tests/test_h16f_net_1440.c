/*
 * Regression tests for Hunt-16 Priority #3B Gaming Networking / HTTP / TLS / Winsock / FileMap fixes:
 *   H16F-2:  http.cpp must NOT inject spurious Content-Type: application/x-www-form-urlencoded when caller omits it
 *   H16F-3:  file_map.cpp snapshots SECURITY_ATTRIBUTES via tt_sa_copy (no TOCTOU / raw guest deref)
 *   H16F-5:  Post-block raw guest output writes in wininet.cpp (FTP), iphlpapi.cpp (GetRTTAndHopCount), wlanapi.cpp
 *   H16F-6:  schannel.cpp ApplyControlToken uses CtxLock during off-lock ask_revocation() (and no rev_cond leak)
 *   H16F-7:  winhttp.cpp wires WINHTTP_OPTION_MAX_CONNS_PER_SERVER to tt_http_req::max_conns
 *   H16F-8:  ws2_32_afd.cpp maps synchronous Winsock errors to exact NTSTATUS (not clobbered to STATUS_INVALID_PARAMETER)
 *   H16F-12: iphlpapi.cpp GetDnsSettings & ws2_32_ws1.cpp WSALookupServiceBegin use tt_fp::dns_host_name()
 *   H16F-13: iphlpapi.cpp IcmpSendEcho2/2Ex/6SendEcho2 validate ApcRoutine with tt_code_callable & invoke via AppCall
 *   H16F-14: file_map.cpp OpenFileMappingW probes guest lpName instead of faulting in raw tt_w2u
 */
#define _WIN32_WINNT 0x0A00
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <winhttp.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu wsa=%d)\n", GetLastError(), WSAGetLastError()); \
        fflush(stdout); \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_PENDING
#define STATUS_PENDING ((NTSTATUS)0x00000103L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_CONNECTION
#define STATUS_INVALID_CONNECTION ((NTSTATUS)0xC0000140L)
#endif
#ifndef WINHTTP_OPTION_MAX_CONNS_PER_SERVER
#define WINHTTP_OPTION_MAX_CONNS_PER_SERVER 73
#endif
#ifndef SCHANNEL_SHUTDOWN
#define SCHANNEL_SHUTDOWN 1
#endif
#ifndef SCHANNEL_ALERT
#define SCHANNEL_ALERT 2
#endif

static int stristr_has(const char *hay, const char *needle)
{
    size_t nlen = strlen(needle);
    for (const char *p = hay; *p; p++) {
        if (_strnicmp(p, needle, nlen) == 0) return 1;
    }
    return 0;
}

/* ============================================================================
 * H16F-12: GetDnsSettings + WSALookupServiceBegin must use tt_fp::dns_host_name()
 * Must run FIRST before anything caches tt_fp::dns_host_name().
 * ============================================================================ */
typedef struct {
    ULONG Version;
    ULONG64 Flags;
    PWSTR Hostname;
    PWSTR Domain;
    PWSTR SearchList;
} MY_DNS_SETTINGS;

typedef DWORD (WINAPI *pGetDnsSettings_t)(MY_DNS_SETTINGS *);
typedef void  (WINAPI *pFreeDnsSettings_t)(MY_DNS_SETTINGS *);

static void test_h16f12_hostname(void)
{
    /* Seed Tcpip\Parameters\Hostname before WSAStartup and before first dns_host_name() lookup */
    HKEY hk = NULL;
    DWORD disp = 0;
    const WCHAR spoof_w[] = L"h16-spoof-host";
    LONG rc = RegCreateKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                              0, NULL, 0, KEY_READ | KEY_WRITE, NULL, &hk, &disp);
    CHECK(rc == ERROR_SUCCESS, "H16F-12 RegCreateKeyExW rc=%ld", rc);
    if (rc != ERROR_SUCCESS) return;

    WCHAR old_host[256];
    DWORD old_sz = sizeof(old_host), old_type = 0;
    BOOL had_old = (RegQueryValueExW(hk, L"Hostname", NULL, &old_type, (BYTE *)old_host, &old_sz) == ERROR_SUCCESS);

    rc = RegSetValueExW(hk, L"Hostname", 0, REG_SZ, (const BYTE *)spoof_w, (DWORD)sizeof(spoof_w));
    CHECK(rc == ERROR_SUCCESS, "H16F-12 RegSetValueExW rc=%ld", rc);

    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        CHECK(0, "H16F-12 WSAStartup failed");
        RegCloseKey(hk);
        return;
    }

    char ws_host[256] = "";
    CHECK(gethostname(ws_host, sizeof(ws_host)) == 0, "H16F-12 gethostname");
    CHECK(_stricmp(ws_host, "h16-spoof-host") == 0, "H16F-12 gethostname='%s' expected 'h16-spoof-host'", ws_host);

    /* 1. iphlpapi!GetDnsSettings */
    HMODULE hip = LoadLibraryA("iphlpapi.dll");
    pGetDnsSettings_t pGetDns = hip ? (pGetDnsSettings_t)(void *)GetProcAddress(hip, "GetDnsSettings") : NULL;
    pFreeDnsSettings_t pFreeDns = hip ? (pFreeDnsSettings_t)(void *)GetProcAddress(hip, "FreeDnsSettings") : NULL;
    CHECK(pGetDns && pFreeDns, "H16F-12 GetDnsSettings/FreeDnsSettings exports");
    if (pGetDns && pFreeDns) {
        MY_DNS_SETTINGS ds;
        memset(&ds, 0, sizeof(ds));
        ds.Version = 1;
        DWORD err = pGetDns(&ds);
        CHECK(err == NO_ERROR && ds.Hostname != NULL && _wcsicmp(ds.Hostname, spoof_w) == 0,
              "H16F-12 GetDnsSettings err=%lu host='%ls' expected '%ls'",
              err, ds.Hostname ? ds.Hostname : L"(null)", spoof_w);
        pFreeDns(&ds);
    }

    /* 2. ws2_32!WSALookupServiceBeginW (SVCID_INET_HOSTADDRBYNAME with empty instance name) */
    static const GUID svcid_hostaddrbyname = { 0x0002a803, 0, 0, { 0xC0,0,0,0,0,0,0,0x46 } };
    WSAQUERYSETW qs;
    memset(&qs, 0, sizeof(qs));
    qs.dwSize = sizeof(qs);
    qs.lpszServiceInstanceName = (LPWSTR)L"";
    qs.lpServiceClassId = (LPGUID)&svcid_hostaddrbyname;
    qs.dwNameSpace = NS_DNS;
    HANDLE lh = NULL;
    int r = WSALookupServiceBeginW(&qs, LUP_RETURN_NAME | LUP_RETURN_ADDR, &lh);
    CHECK(r == 0 && lh != NULL, "H16F-12 WSALookupServiceBeginW r=%d", r);
    if (r == 0 && lh) {
        BYTE buf[4096];
        DWORD blen = sizeof(buf);
        int nr = WSALookupServiceNextW(lh, LUP_RETURN_NAME | LUP_RETURN_ADDR, &blen, (WSAQUERYSETW *)buf);
        WSAQUERYSETW *out = (WSAQUERYSETW *)buf;
        CHECK(nr == 0 && out->lpszServiceInstanceName != NULL && _wcsicmp(out->lpszServiceInstanceName, spoof_w) == 0,
              "H16F-12 WSALookupServiceNextW nr=%d name='%ls' expected '%ls'",
              nr, (nr == 0 && out->lpszServiceInstanceName) ? out->lpszServiceInstanceName : L"(null)", spoof_w);
        WSALookupServiceEnd(lh);
    }

    if (had_old) RegSetValueExW(hk, L"Hostname", 0, old_type, (const BYTE *)old_host, old_sz);
    else RegDeleteValueW(hk, L"Hostname");
    RegCloseKey(hk);
}

/* ============================================================================
 * H16F-2: http.cpp must NOT inject Content-Type: application/x-www-form-urlencoded
 * ============================================================================ */
typedef struct {
    SOCKET listen_sock;
    char reqs[3][2048];
    int count;
} CtServer;

static DWORD WINAPI ct_server_thread(void *arg)
{
    CtServer *s = (CtServer *)arg;
    for (int i = 0; i < 3; i++) {
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        int tot = 0;
        while (tot < (int)sizeof(s->reqs[i]) - 1) {
            int k = recv(c, s->reqs[i] + tot, (int)sizeof(s->reqs[i]) - 1 - tot, 0);
            if (k <= 0) break;
            tot += k;
            s->reqs[i][tot] = '\0';
            char *hdr_end = strstr(s->reqs[i], "\r\n\r\n");
            if (hdr_end) {
                /* Wait briefly if body bytes are still arriving */
                int body_have = tot - (int)((hdr_end + 4) - s->reqs[i]);
                if (body_have >= 2 || !stristr_has(s->reqs[i], "Content-Length:")) break;
            }
        }
        s->count++;
        const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        send(c, resp, (int)strlen(resp), 0);
        closesocket(c);
    }
    return 0;
}

static void send_winhttp_req(HINTERNET conn, const WCHAR *verb, const WCHAR *hdrs, const char *body)
{
    HINTERNET req = WinHttpOpenRequest(conn, verb, L"/upload", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    CHECK(req != NULL, "H16F-2 WinHttpOpenRequest(%ls)", verb);
    if (!req) return;
    DWORD blen = (DWORD)strlen(body);
    BOOL ok = WinHttpSendRequest(req, hdrs ? hdrs : WINHTTP_NO_ADDITIONAL_HEADERS, hdrs ? (DWORD)-1L : 0,
                                 (LPVOID)body, blen, blen, 0);
    CHECK(ok, "H16F-2 WinHttpSendRequest(%ls)", verb);
    if (ok) {
        CHECK(WinHttpReceiveResponse(req, NULL), "H16F-2 WinHttpReceiveResponse(%ls)", verb);
    }
    WinHttpCloseHandle(req);
}

static void test_h16f2_no_spurious_content_type(void)
{
    CtServer srv;
    memset(&srv, 0, sizeof(srv));
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(bind(srv.listen_sock, (struct sockaddr *)&a, al) == 0 && listen(srv.listen_sock, 4) == 0 &&
          getsockname(srv.listen_sock, (struct sockaddr *)&a, &al) == 0, "H16F-2 listen");

    HANDLE th = CreateThread(NULL, 0, ct_server_thread, &srv, 0, NULL);
    HINTERNET sess = WinHttpOpen(L"h16f2", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    HINTERNET conn = sess ? WinHttpConnect(sess, L"127.0.0.1", ntohs(a.sin_port), 0) : NULL;
    CHECK(sess && conn, "H16F-2 WinHttp session/connect");
    if (conn) {
        send_winhttp_req(conn, L"PUT", NULL, "hello");
        send_winhttp_req(conn, L"POST", NULL, "abc=1");
        send_winhttp_req(conn, L"POST", L"Content-Type: application/json\r\n", "{}");
        WinHttpCloseHandle(conn);
    }
    if (sess) WinHttpCloseHandle(sess);
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    closesocket(srv.listen_sock);

    CHECK(srv.count == 3, "H16F-2 server handled %d/3 requests", srv.count);
    if (srv.count == 3) {
        CHECK(!stristr_has(srv.reqs[0], "Content-Type:"), "H16F-2 PUT injected spurious Content-Type:\n%s", srv.reqs[0]);
        CHECK(!stristr_has(srv.reqs[1], "Content-Type:"), "H16F-2 POST injected spurious Content-Type:\n%s", srv.reqs[1]);
        CHECK(stristr_has(srv.reqs[2], "Content-Type: application/json"), "H16F-2 explicit Content-Type lost:\n%s", srv.reqs[2]);
    }
}

/* ============================================================================
 * H16F-7: WinHTTP WINHTTP_OPTION_MAX_CONNS_PER_SERVER wired to r->max_conns
 * ============================================================================ */
typedef struct {
    SOCKET listen_sock;
    volatile LONG active;
    volatile LONG max_active;
    volatile LONG handled;
} SlotServer;

static DWORD WINAPI slot_conn_thread(void *arg)
{
    void **pair = (void **)arg;
    SlotServer *srv = (SlotServer *)pair[0];
    SOCKET c = (SOCKET)(uintptr_t)pair[1];
    free(pair);

    char buf[1024];
    recv(c, buf, sizeof(buf), 0);
    LONG cur = InterlockedIncrement(&srv->active);
    LONG prev = srv->max_active;
    while (cur > prev) {
        LONG was = InterlockedCompareExchange(&srv->max_active, cur, prev);
        if (was == prev) break;
        prev = was;
    }
    Sleep(120);
    const char *resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    send(c, resp, (int)strlen(resp), 0);
    InterlockedDecrement(&srv->active);
    InterlockedIncrement(&srv->handled);
    closesocket(c);
    return 0;
}

static DWORD WINAPI slot_accept_thread(void *arg)
{
    SlotServer *srv = (SlotServer *)arg;
    HANDLE ths[3] = { NULL, NULL, NULL };
    int n = 0;
    for (int i = 0; i < 3; i++) {
        SOCKET c = accept(srv->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) break;
        void **pair = (void **)malloc(2 * sizeof(void *));
        pair[0] = srv;
        pair[1] = (void *)(uintptr_t)c;
        ths[n++] = CreateThread(NULL, 0, slot_conn_thread, pair, 0, NULL);
    }
    if (n > 0) WaitForMultipleObjects((DWORD)n, ths, TRUE, 5000);
    for (int i = 0; i < n; i++) CloseHandle(ths[i]);
    return 0;
}

typedef struct {
    HINTERNET sess;
    INTERNET_PORT port;
    HANDLE go_ev;
    BOOL ok;
} SlotClient;

static DWORD WINAPI slot_client_thread(void *arg)
{
    SlotClient *cl = (SlotClient *)arg;
    WaitForSingleObject(cl->go_ev, 3000);
    HINTERNET conn = WinHttpConnect(cl->sess, L"127.0.0.1", cl->port, 0);
    HINTERNET req = conn ? WinHttpOpenRequest(conn, L"GET", L"/slot", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
    if (req && WinHttpSendRequest(req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(req, NULL)) {
        char b[16];
        DWORD got = 0;
        WinHttpReadData(req, b, sizeof(b), &got);
        cl->ok = (got == 2);
    }
    if (req) WinHttpCloseHandle(req);
    if (conn) WinHttpCloseHandle(conn);
    return 0;
}

static void test_h16f7_winhttp_max_conns(void)
{
    SlotServer srv;
    memset(&srv, 0, sizeof(srv));
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(bind(srv.listen_sock, (struct sockaddr *)&a, al) == 0 && listen(srv.listen_sock, 8) == 0 &&
          getsockname(srv.listen_sock, (struct sockaddr *)&a, &al) == 0, "H16F-7 listen");

    HANDLE sth = CreateThread(NULL, 0, slot_accept_thread, &srv, 0, NULL);
    HINTERNET sess = WinHttpOpen(L"h16f7", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    DWORD limit = 1;
    CHECK(sess && WinHttpSetOption(sess, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, &limit, sizeof(limit)), "H16F-7 set max_conns=1");

    HANDLE go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    SlotClient cls[3];
    HANDLE cths[3];
    for (int i = 0; i < 3; i++) {
        cls[i].sess = sess;
        cls[i].port = ntohs(a.sin_port);
        cls[i].go_ev = go_ev;
        cls[i].ok = FALSE;
        cths[i] = CreateThread(NULL, 0, slot_client_thread, &cls[i], 0, NULL);
    }
    SetEvent(go_ev);
    WaitForMultipleObjects(3, cths, TRUE, 5000);
    for (int i = 0; i < 3; i++) CloseHandle(cths[i]);
    CloseHandle(go_ev);
    WinHttpCloseHandle(sess);
    WaitForSingleObject(sth, 5000);
    CloseHandle(sth);
    closesocket(srv.listen_sock);

    CHECK(cls[0].ok && cls[1].ok && cls[2].ok && srv.handled == 3, "H16F-7 all 3 requests ok (%d,%d,%d handled=%ld)",
          cls[0].ok, cls[1].ok, cls[2].ok, srv.handled);
    CHECK(srv.max_active == 1, "H16F-7 max_active=%ld expected 1 (WINHTTP_OPTION_MAX_CONNS_PER_SERVER ignored)", srv.max_active);

    /* R1 #3: session reset to unlimited (0xffffffff) must take effect on already-opened request handles */
    memset(&srv, 0, sizeof(srv));
    al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bind(srv.listen_sock, (struct sockaddr *)&a, al);
    listen(srv.listen_sock, 8);
    getsockname(srv.listen_sock, (struct sockaddr *)&a, &al);
    sth = CreateThread(NULL, 0, slot_accept_thread, &srv, 0, NULL);

    sess = WinHttpOpen(L"h16f7r1", WINHTTP_ACCESS_TYPE_NO_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    limit = 1;
    CHECK(sess && WinHttpSetOption(sess, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, &limit, sizeof(limit)), "H16F-7 R1 set=1");
    HINTERNET conns[3], reqs[3];
    for (int i = 0; i < 3; i++) {
        conns[i] = WinHttpConnect(sess, L"127.0.0.1", ntohs(a.sin_port), 0);
        reqs[i] = WinHttpOpenRequest(conns[i], L"GET", L"/slot2", NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    }
    DWORD unlim = 0xffffffffu;
    CHECK(WinHttpSetOption(sess, WINHTTP_OPTION_MAX_CONNS_PER_SERVER, &unlim, sizeof(unlim)), "H16F-7 R1 reset=unlim");
    go_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct { HINTERNET req; HANDLE go_ev; BOOL ok; } pre[3];
    for (int i = 0; i < 3; i++) {
        pre[i].req = reqs[i]; pre[i].go_ev = go_ev; pre[i].ok = FALSE;
    }
    /* Reuse slot_client_thread? Inline tiny send helper via CreateThread */
    /* Send on pre-opened req handles using helper below */
    extern DWORD WINAPI preopen_req_thread(void *);
    for (int i = 0; i < 3; i++) cths[i] = CreateThread(NULL, 0, preopen_req_thread, &pre[i], 0, NULL);
    SetEvent(go_ev);
    WaitForMultipleObjects(3, cths, TRUE, 5000);
    for (int i = 0; i < 3; i++) {
        CloseHandle(cths[i]);
        WinHttpCloseHandle(reqs[i]);
        WinHttpCloseHandle(conns[i]);
    }
    CloseHandle(go_ev);
    WinHttpCloseHandle(sess);
    WaitForSingleObject(sth, 5000);
    CloseHandle(sth);
    closesocket(srv.listen_sock);
    CHECK(pre[0].ok && pre[1].ok && pre[2].ok && srv.handled == 3, "H16F-7 R1 pre-opened ok (%d,%d,%d)", pre[0].ok, pre[1].ok, pre[2].ok);
    CHECK(srv.max_active >= 2, "H16F-7 R1 reset to unlimited stuck at max_active=%ld", srv.max_active);
}

typedef struct { HINTERNET req; HANDLE go_ev; BOOL ok; } PreOpenReq;
DWORD WINAPI preopen_req_thread(void *arg)
{
    PreOpenReq *p = (PreOpenReq *)arg;
    WaitForSingleObject(p->go_ev, 3000);
    if (WinHttpSendRequest(p->req, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0) &&
        WinHttpReceiveResponse(p->req, NULL)) {
        char b[16]; DWORD got = 0;
        WinHttpReadData(p->req, b, sizeof(b), &got);
        p->ok = (got == 2);
    }
    return 0;
}

/* ============================================================================
 * H16F-5 (wininet.cpp): FTP InternetQueryDataAvailable / InternetReadFile / InternetWriteFile
 * post-block guest out-pointer unmap/NOACCESS must not SIGSEGV
 * ============================================================================ */
typedef struct {
    SOCKET ctrl_listen;
    HANDLE ev_data_accepted;
    HANDLE ev_release_data;
    int mode; /* 0 = RETR (read/avail), 1 = STOR (write), 2 = PWD (GetCwd), 3 = LIST (FindFirst) */
} FtpServer;

static DWORD WINAPI ftp_server_thread(void *arg)
{
    FtpServer *s = (FtpServer *)arg;
    SOCKET ctrl = accept(s->ctrl_listen, NULL, NULL);
    if (ctrl == INVALID_SOCKET) return 1;
    send(ctrl, "220 h16ftp ready\r\n", 18, 0);

    SOCKET data_listen = INVALID_SOCKET;
    int pwd_seen = 0;
    char buf[512];
    for (;;) {
        int k = recv(ctrl, buf, sizeof(buf) - 1, 0);
        if (k <= 0) break;
        buf[k] = '\0';
        if (!strncmp(buf, "USER", 4)) send(ctrl, "331 ok\r\n", 8, 0);
        else if (!strncmp(buf, "PASS", 4)) send(ctrl, "230 ok\r\n", 8, 0);
        else if (!strncmp(buf, "TYPE", 4)) send(ctrl, "200 ok\r\n", 8, 0);
        else if (!strncmp(buf, "PASV", 4)) {
            if (data_listen != INVALID_SOCKET) closesocket(data_listen);
            data_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in da;
            int dal = sizeof(da);
            memset(&da, 0, sizeof(da));
            da.sin_family = AF_INET;
            da.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            bind(data_listen, (struct sockaddr *)&da, dal);
            listen(data_listen, 2);
            getsockname(data_listen, (struct sockaddr *)&da, &dal);
            int p = ntohs(da.sin_port);
            char msg[128];
            snprintf(msg, sizeof(msg), "227 Entering Passive Mode (127,0,0,1,%d,%d)\r\n", p >> 8, p & 0xff);
            send(ctrl, msg, (int)strlen(msg), 0);
        } else if (!strncmp(buf, "RETR", 4)) {
            send(ctrl, "150 Opening data\r\n", 18, 0);
            SOCKET dc = accept(data_listen, NULL, NULL);
            if (dc != INVALID_SOCKET) {
                SetEvent(s->ev_data_accepted);
                WaitForSingleObject(s->ev_release_data, 3000);
                send(dc, "DATA1234", 8, 0);
                closesocket(dc);
            }
            send(ctrl, "226 Done\r\n", 10, 0);
            break;
        } else if (!strncmp(buf, "STOR", 4)) {
            send(ctrl, "150 Opening data\r\n", 18, 0);
            SOCKET dc = accept(data_listen, NULL, NULL);
            if (dc != INVALID_SOCKET) {
                int rcvbuf = 4096;
                setsockopt(dc, SOL_SOCKET, SO_RCVBUF, (const char *)&rcvbuf, sizeof(rcvbuf));
                SetEvent(s->ev_data_accepted);
                WaitForSingleObject(s->ev_release_data, 3000);
                char drain[4096];
                while (recv(dc, drain, sizeof(drain), 0) > 0) {}
                closesocket(dc);
            }
            send(ctrl, "226 Done\r\n", 10, 0);
            break;
        } else if (!strncmp(buf, "PWD", 3)) {
            pwd_seen++;
            if (s->mode == 2 && pwd_seen >= 2) {
                SetEvent(s->ev_data_accepted);
                WaitForSingleObject(s->ev_release_data, 3000);
                send(ctrl, "257 \"/h16dir\"\r\n", 15, 0);
                break;
            }
            send(ctrl, "257 \"/\"\r\n", 9, 0);
        } else if (!strncmp(buf, "LIST", 4)) {
            send(ctrl, "150 Opening list\r\n", 18, 0);
            SOCKET dc = accept(data_listen, NULL, NULL);
            if (dc != INVALID_SOCKET) {
                SetEvent(s->ev_data_accepted);
                WaitForSingleObject(s->ev_release_data, 3000);
                const char *ls = "-rw-r--r-- 1 u g 10 Jan 01 00:00 a.txt\r\n";
                send(dc, ls, (int)strlen(ls), 0);
                closesocket(dc);
            }
            send(ctrl, "226 Done\r\n", 10, 0);
            break;
        } else {
            send(ctrl, "200 ok\r\n", 8, 0);
        }
    }
    if (data_listen != INVALID_SOCKET) closesocket(data_listen);
    closesocket(ctrl);
    return 0;
}

typedef struct {
    HANDLE ev_data_accepted;
    HANDLE ev_release_data;
    void *page;
} ProtectCtx;

static DWORD WINAPI protect_page_thread(void *arg)
{
    ProtectCtx *p = (ProtectCtx *)arg;
    WaitForSingleObject(p->ev_data_accepted, 3000);
    Sleep(40);
    DWORD old = 0;
    VirtualProtect(p->page, 4096, PAGE_NOACCESS, &old);
    SetEvent(p->ev_release_data);
    return 0;
}

typedef HINTERNET (WINAPI *pInternetOpenA_t)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
typedef HINTERNET (WINAPI *pInternetConnectA_t)(HINTERNET, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI *pFtpOpenFileA_t)(HINTERNET, LPCSTR, DWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pInternetQueryDataAvailable_t)(HINTERNET, LPDWORD, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pInternetReadFile_t)(HINTERNET, LPVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pInternetWriteFile_t)(HINTERNET, LPCVOID, DWORD, LPDWORD);
typedef BOOL (WINAPI *pInternetCloseHandle_t)(HINTERNET);
typedef BOOL (WINAPI *pFtpGetCurrentDirectoryA_t)(HINTERNET, LPSTR, LPDWORD);
typedef HINTERNET (WINAPI *pFtpFindFirstFileA_t)(HINTERNET, LPCSTR, LPWIN32_FIND_DATAA, DWORD, DWORD_PTR);
typedef HINTERNET (WINAPI *pHttpOpenRequestA_t)(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
typedef BOOL (WINAPI *pHttpSendRequestA_t)(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
typedef struct {
    DWORD dwStructSize;
    void *Next;
    LPCSTR lpcszHeader;
    DWORD dwHeadersLength;
    DWORD dwHeadersTotal;
    LPVOID lpvBuffer;
    DWORD dwBufferLength;
    DWORD dwBufferTotal;
    DWORD dwOffsetLow;
    DWORD dwOffsetHigh;
} MY_INTERNET_BUFFERSA;
typedef BOOL (WINAPI *pInternetReadFileExA_t)(HINTERNET, MY_INTERNET_BUFFERSA *, DWORD, DWORD_PTR);

typedef struct {
    SOCKET listen_sock;
    HANDLE ev_hdr_sent;
    HANDLE ev_send_body;
} SlowBodySrv;

static DWORD WINAPI slow_body_server(void *arg)
{
    SlowBodySrv *s = (SlowBodySrv *)arg;
    SOCKET c = accept(s->listen_sock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    char req[1024];
    recv(c, req, sizeof(req), 0);
    const char *hdr = "HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\n";
    send(c, hdr, (int)strlen(hdr), 0);
    SetEvent(s->ev_hdr_sent);
    WaitForSingleObject(s->ev_send_body, 3000);
    send(c, "BODY1234", 8, 0);
    closesocket(c);
    return 0;
}

static void test_r1_wininet_postblock_siblings(void)
{
    HMODULE hwi = LoadLibraryA("wininet.dll");
    pInternetOpenA_t pInternetOpenA = hwi ? (pInternetOpenA_t)(void *)GetProcAddress(hwi, "InternetOpenA") : NULL;
    pInternetConnectA_t pInternetConnectA = hwi ? (pInternetConnectA_t)(void *)GetProcAddress(hwi, "InternetConnectA") : NULL;
    pInternetCloseHandle_t pInternetCloseHandle = hwi ? (pInternetCloseHandle_t)(void *)GetProcAddress(hwi, "InternetCloseHandle") : NULL;
    pFtpGetCurrentDirectoryA_t pFtpGetCwd = hwi ? (pFtpGetCurrentDirectoryA_t)(void *)GetProcAddress(hwi, "FtpGetCurrentDirectoryA") : NULL;
    pFtpFindFirstFileA_t pFtpFindFirst = hwi ? (pFtpFindFirstFileA_t)(void *)GetProcAddress(hwi, "FtpFindFirstFileA") : NULL;
    pHttpOpenRequestA_t pHttpOpenReq = hwi ? (pHttpOpenRequestA_t)(void *)GetProcAddress(hwi, "HttpOpenRequestA") : NULL;
    pHttpSendRequestA_t pHttpSendReq = hwi ? (pHttpSendRequestA_t)(void *)GetProcAddress(hwi, "HttpSendRequestA") : NULL;
    pInternetReadFileExA_t pReadEx = hwi ? (pInternetReadFileExA_t)(void *)GetProcAddress(hwi, "InternetReadFileExA") : NULL;
    if (!pInternetOpenA || !pInternetConnectA || !pInternetCloseHandle || !pFtpGetCwd || !pFtpFindFirst || !pHttpOpenReq || !pHttpSendReq || !pReadEx) {
        CHECK(0, "R1 wininet exports missing");
        return;
    }

    /* 1. InternetReadFileExA HTTP blocking path: VirtualProtect(ib_page, PAGE_NOACCESS) while blocked */
    SlowBodySrv hs;
    memset(&hs, 0, sizeof(hs));
    hs.ev_hdr_sent = CreateEventA(NULL, TRUE, FALSE, NULL);
    hs.ev_send_body = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct sockaddr_in a; int al = sizeof(a);
    memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    hs.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bind(hs.listen_sock, (struct sockaddr *)&a, al); listen(hs.listen_sock, 2); getsockname(hs.listen_sock, (struct sockaddr *)&a, &al);
    HANDLE hth = CreateThread(NULL, 0, slow_body_server, &hs, 0, NULL);

    MY_INTERNET_BUFFERSA *ib = (MY_INTERNET_BUFFERSA *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char body_buf[32];
    memset(ib, 0, sizeof(*ib));
    ib->dwStructSize = sizeof(*ib);
    ib->lpvBuffer = body_buf;
    ib->dwBufferLength = sizeof(body_buf);

    HINTERNET hi = pInternetOpenA("h16r1", 1, NULL, NULL, 0);
    HINTERNET hc = hi ? pInternetConnectA(hi, "127.0.0.1", ntohs(a.sin_port), NULL, NULL, 3 /* HTTP */, 0, 0) : NULL;
    HINTERNET hr = hc ? pHttpOpenReq(hc, "GET", "/slow", NULL, NULL, NULL, 0x80000000u /* RELOAD */, 0) : NULL;
    if (hr && pHttpSendReq(hr, NULL, 0, NULL, 0)) {
        ProtectCtx pc = { hs.ev_hdr_sent, hs.ev_send_body, ib };
        HANDLE pth = CreateThread(NULL, 0, protect_page_thread, &pc, 0, NULL);
        BOOL ok = pReadEx(hr, ib, 0, 0);
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INVALID_PARAMETER, "R1 #1 InternetReadFileExA post-block NOACCESS: ok=%d gle=%lu", ok, gle);
        WaitForSingleObject(pth, 3000);
        CloseHandle(pth);
    } else {
        CHECK(0, "R1 #1 HttpSendRequestA failed");
    }
    if (hr) pInternetCloseHandle(hr);
    if (hc) pInternetCloseHandle(hc);
    if (hi) pInternetCloseHandle(hi);
    SetEvent(hs.ev_send_body);
    WaitForSingleObject(hth, 3000); CloseHandle(hth);
    closesocket(hs.listen_sock); CloseHandle(hs.ev_hdr_sent); CloseHandle(hs.ev_send_body);
    VirtualFree(ib, 0, MEM_RELEASE);

    /* 2. FtpGetCurrentDirectoryA post-block NOACCESS on len/buf */
    for (int mode = 0; mode < 2; mode++) {
        FtpServer srv;
        memset(&srv, 0, sizeof(srv));
        srv.mode = (mode == 0) ? 2 : 3;
        srv.ev_data_accepted = CreateEventA(NULL, TRUE, FALSE, NULL);
        srv.ev_release_data = CreateEventA(NULL, TRUE, FALSE, NULL);
        al = sizeof(a); memset(&a, 0, sizeof(a)); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        srv.ctrl_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        bind(srv.ctrl_listen, (struct sockaddr *)&a, al); listen(srv.ctrl_listen, 2); getsockname(srv.ctrl_listen, (struct sockaddr *)&a, &al);
        HANDLE sth = CreateThread(NULL, 0, ftp_server_thread, &srv, 0, NULL);
        void *page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);

        hi = pInternetOpenA("h16r1ftp", 1, NULL, NULL, 0);
        hc = hi ? pInternetConnectA(hi, "127.0.0.1", ntohs(a.sin_port), "anon", "anon", 1, 0x08000000u, 0) : NULL;
        CHECK(hc != NULL, "R1 #2 FTP connect mode=%d", mode);
        if (hc) {
            ProtectCtx pc = { srv.ev_data_accepted, srv.ev_release_data, page };
            HANDLE pth = CreateThread(NULL, 0, protect_page_thread, &pc, 0, NULL);
            if (mode == 0) {
                DWORD *plen = (DWORD *)page;
                *plen = 64;
                char cwd[64];
                BOOL ok = pFtpGetCwd(hc, cwd, plen);
                CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "R1 #2 FtpGetCurrentDirectoryA post-block NOACCESS: ok=%d gle=%lu", ok, GetLastError());
            } else {
                HINTERNET hf = pFtpFindFirst(hc, "*", (LPWIN32_FIND_DATAA)page, 0x80000000u, 0);
                CHECK(hf == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "R1 #2 FtpFindFirstFileA post-block NOACCESS: hf=%p gle=%lu", hf, GetLastError());
                if (hf) pInternetCloseHandle(hf);
            }
            WaitForSingleObject(pth, 3000);
            CloseHandle(pth);
            pInternetCloseHandle(hc);
        }
        if (hi) pInternetCloseHandle(hi);
        SetEvent(srv.ev_release_data);
        WaitForSingleObject(sth, 3000); CloseHandle(sth);
        closesocket(srv.ctrl_listen); CloseHandle(srv.ev_data_accepted); CloseHandle(srv.ev_release_data);
        VirtualFree(page, 0, MEM_RELEASE);
    }
}

static void run_ftp_postblock_case(int which) /* 0=QueryDataAvail, 1=ReadFile, 2=WriteFile */
{
    HMODULE hwi = LoadLibraryA("wininet.dll");
    pInternetOpenA_t pInternetOpenA = hwi ? (pInternetOpenA_t)(void *)GetProcAddress(hwi, "InternetOpenA") : NULL;
    pInternetConnectA_t pInternetConnectA = hwi ? (pInternetConnectA_t)(void *)GetProcAddress(hwi, "InternetConnectA") : NULL;
    pFtpOpenFileA_t pFtpOpenFileA = hwi ? (pFtpOpenFileA_t)(void *)GetProcAddress(hwi, "FtpOpenFileA") : NULL;
    pInternetQueryDataAvailable_t pInternetQueryDataAvailable = hwi ? (pInternetQueryDataAvailable_t)(void *)GetProcAddress(hwi, "InternetQueryDataAvailable") : NULL;
    pInternetReadFile_t pInternetReadFile = hwi ? (pInternetReadFile_t)(void *)GetProcAddress(hwi, "InternetReadFile") : NULL;
    pInternetWriteFile_t pInternetWriteFile = hwi ? (pInternetWriteFile_t)(void *)GetProcAddress(hwi, "InternetWriteFile") : NULL;
    pInternetCloseHandle_t pInternetCloseHandle = hwi ? (pInternetCloseHandle_t)(void *)GetProcAddress(hwi, "InternetCloseHandle") : NULL;
    if (!pInternetOpenA || !pInternetConnectA || !pFtpOpenFileA || !pInternetQueryDataAvailable ||
        !pInternetReadFile || !pInternetWriteFile || !pInternetCloseHandle) {
        CHECK(0, "H16F-5 wininet.dll exports missing");
        return;
    }

    FtpServer srv;
    memset(&srv, 0, sizeof(srv));
    srv.mode = (which == 2) ? 1 : 0;
    srv.ev_data_accepted = CreateEventA(NULL, TRUE, FALSE, NULL);
    srv.ev_release_data = CreateEventA(NULL, TRUE, FALSE, NULL);
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    srv.ctrl_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    bind(srv.ctrl_listen, (struct sockaddr *)&a, al);
    listen(srv.ctrl_listen, 2);
    getsockname(srv.ctrl_listen, (struct sockaddr *)&a, &al);

    HANDLE sth = CreateThread(NULL, 0, ftp_server_thread, &srv, 0, NULL);
    DWORD *out_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    *out_page = 0x11223344;

    HINTERNET hi = pInternetOpenA("h16f5", 1 /* INTERNET_OPEN_TYPE_DIRECT */, NULL, NULL, 0);
    HINTERNET hc = hi ? pInternetConnectA(hi, "127.0.0.1", ntohs(a.sin_port), "anon", "anon",
                                          1 /* INTERNET_SERVICE_FTP */, 0x08000000u /* INTERNET_FLAG_PASSIVE */, 0) : NULL;
    HINTERNET hf = hc ? pFtpOpenFileA(hc, "f.bin", which == 2 ? GENERIC_WRITE : GENERIC_READ, 2 /* FTP_TRANSFER_TYPE_BINARY */, 0) : NULL;
    CHECK(hf != NULL, "H16F-5 FTP open case=%d", which);

    if (hf) {
        ProtectCtx pc = { srv.ev_data_accepted, srv.ev_release_data, out_page };
        HANDLE pth = CreateThread(NULL, 0, protect_page_thread, &pc, 0, NULL);
        BOOL ok = TRUE;
        if (which == 0) {
            ok = pInternetQueryDataAvailable(hf, out_page, 0, 0);
        } else if (which == 1) {
            char rbuf[32];
            ok = pInternetReadFile(hf, rbuf, sizeof(rbuf), out_page);
        } else {
            /* Large payload so tcp_send_all blocks until server drains after VirtualProtect */
            size_t wsz = 4 * 1024 * 1024;
            char *wbuf = (char *)malloc(wsz);
            memset(wbuf, 'A', wsz);
            ok = pInternetWriteFile(hf, wbuf, (DWORD)wsz, out_page);
            free(wbuf);
        }
        DWORD gle = GetLastError();
        CHECK(!ok && gle == ERROR_INVALID_PARAMETER,
              "H16F-5 FTP case=%d post-block NOACCESS: ok=%d gle=%lu (expected FALSE / 87)", which, ok, gle);
        WaitForSingleObject(pth, 3000);
        CloseHandle(pth);
        pInternetCloseHandle(hf);
    }
    if (hc) pInternetCloseHandle(hc);
    if (hi) pInternetCloseHandle(hi);
    SetEvent(srv.ev_release_data);
    WaitForSingleObject(sth, 3000);
    CloseHandle(sth);
    closesocket(srv.ctrl_listen);
    CloseHandle(srv.ev_data_accepted);
    CloseHandle(srv.ev_release_data);
    VirtualFree(out_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * H16F-6: schannel ApplyControlToken must use CtxLock during ask_revocation()
 * ============================================================================ */
static SOCKET g_rev_listen;
static CtxtHandle *g_rev_ctx;
static HANDLE g_rev_in_crl;
static HANDLE g_rev_allow_reply;
static volatile LONG g_rev_replied;
static volatile LONG g_rev_act_after_reply;
static SECURITY_STATUS g_rev_act_st;

static DWORD WINAPI h16_crl_server(void *arg)
{
    (void)arg;
    char buf[2048];
    SOCKET s = accept(g_rev_listen, NULL, NULL);
    if (s == INVALID_SOCKET) return 1;
    if (recv(s, buf, sizeof(buf), 0) <= 0) { closesocket(s); return 1; }
    SetEvent(g_rev_in_crl);
    WaitForSingleObject(g_rev_allow_reply, 3000);
    Sleep(60);
    InterlockedExchange(&g_rev_replied, 1);
    send(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 66, 0);
    closesocket(s);
    return 0;
}

static DWORD WINAPI h16_conc_act_thread(void *arg)
{
    (void)arg;
    DWORD shutdown_tok = SCHANNEL_SHUTDOWN;
    SecBuffer sb = { sizeof(shutdown_tok), SECBUFFER_TOKEN, &shutdown_tok };
    SecBufferDesc sd = { SECBUFFER_VERSION, 1, &sb };
    WaitForSingleObject(g_rev_in_crl, 3000);
    SetEvent(g_rev_allow_reply);
    /* Must block on CtxLock until InitializeSecurityContext's ask_revocation() finishes */
    g_rev_act_st = ApplyControlToken(g_rev_ctx, &sd);
    InterlockedExchange(&g_rev_act_after_reply, InterlockedCompareExchange(&g_rev_replied, 0, 0));
    return 0;
}

static HCRYPTPROV mk_key(const WCHAR *name, CRYPT_KEY_PROV_INFO *info)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    memset(info, 0, sizeof(*info));
    info->pwszContainerName = (WCHAR *)name;
    info->pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W;
    info->dwProvType = PROV_RSA_AES;
    info->dwKeySpec = AT_KEYEXCHANGE;
    CryptAcquireContextW(&prov, name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return 0;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) { CryptReleaseContext(prov, 0); return 0; }
    CryptDestroyKey(key);
    return prov;
}

static CERT_NAME_BLOB mk_dn(const WCHAR *s, BYTE *buf, DWORD cap)
{
    CERT_NAME_BLOB b = { cap, buf };
    CertStrToNameW(X509_ASN_ENCODING, s, CERT_X500_NAME_STR, NULL, buf, &b.cbData, NULL);
    return b;
}

static void test_h16f6_schannel_apply_control_token_lock(void)
{
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_rev_listen = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(g_rev_listen, (struct sockaddr *)&a, al) == 0 && listen(g_rev_listen, 4) == 0 &&
          getsockname(g_rev_listen, (struct sockaddr *)&a, &al) == 0, "H16F-6 listen");

    BYTE is_ca[] = { 0x30, 3, 1, 1, 0xFF };
    CERT_EXTENSION bc = { (char *)szOID_BASIC_CONSTRAINTS2, TRUE, { sizeof(is_ca), is_ca } };
    CERT_EXTENSIONS bcs = { 1, &bc };
    CRYPT_KEY_PROV_INFO ca_info, leaf_info;
    HCRYPTPROV ca_key = mk_key(L"h16f6_ca", &ca_info);
    HCRYPTPROV leaf_key = mk_key(L"h16f6_leaf", &leaf_info);
    BYTE ca_dn[128];
    CERT_NAME_BLOB ca_nb = mk_dn(L"CN=h16f6 CA", ca_dn, sizeof(ca_dn));
    PCCERT_CONTEXT ca = ca_key ? CertCreateSelfSignCertificate(ca_key, &ca_nb, 0, &ca_info, NULL, NULL, NULL, &bcs) : NULL;
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Root");
    PCCERT_CONTEXT added = NULL;
    CHECK(ca && leaf_key && root && CertAddCertificateContextToStore(root, ca, CERT_STORE_ADD_ALWAYS, &added), "H16F-6 CA setup");
    if (!ca || !leaf_key || !added) {
        if (root) CertCloseStore(root, 0);
        if (ca) CertFreeCertificateContext(ca);
        if (ca_key) CryptReleaseContext(ca_key, 0);
        if (leaf_key) CryptReleaseContext(leaf_key, 0);
        closesocket(g_rev_listen);
        return;
    }

    WCHAR url[64];
    BYTE name[128], cdp[256], san[128], pub[1024], der[2048], null_params[] = { 5, 0 }, serial[] = { 9 };
    DWORD ncdp = sizeof(cdp), nsan = sizeof(san), npub = sizeof(pub), nder = sizeof(der);
    swprintf(url, 64, L"http://127.0.0.1:%d/h16f6.crl", ntohs(a.sin_port));
    CERT_ALT_NAME_ENTRY ue = { .dwAltNameChoice = CERT_ALT_NAME_URL, .pwszURL = url };
    CERT_ALT_NAME_ENTRY de = { .dwAltNameChoice = CERT_ALT_NAME_DNS_NAME, .pwszDNSName = (WCHAR *)L"h16f6.leaf" };
    CRL_DIST_POINT dp = { .DistPointName = { .dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME, .FullName = { 1, &ue } } };
    CRL_DIST_POINTS_INFO dps = { 1, &dp };
    CERT_ALT_NAME_INFO alt = { 1, &de };
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &dps, cdp, &ncdp) &&
          CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &alt, san, &nsan) &&
          CryptExportPublicKeyInfo(leaf_key, AT_KEYEXCHANGE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)pub, &npub), "H16F-6 encode");
    CERT_EXTENSION ext[2] = { { (char *)szOID_CRL_DIST_POINTS, FALSE, { ncdp, cdp } }, { (char *)szOID_SUBJECT_ALT_NAME2, FALSE, { nsan, san } } };
    CRYPT_ALGORITHM_IDENTIFIER alg = { (char *)szOID_RSA_SHA256RSA, { sizeof(null_params), null_params } };
    CERT_INFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof(serial);
    ci.SerialNumber.pbData = serial;
    ci.SignatureAlgorithm = alg;
    ci.Issuer = ca->pCertInfo->Subject;
    ci.NotBefore = ca->pCertInfo->NotBefore;
    ci.NotAfter = ca->pCertInfo->NotAfter;
    ci.Subject = mk_dn(L"CN=h16f6.leaf", name, sizeof(name));
    ci.SubjectPublicKeyInfo = *(CERT_PUBLIC_KEY_INFO *)pub;
    ci.cExtension = 2;
    ci.rgExtension = ext;
    CHECK(CryptSignAndEncodeCertificate(ca_key, AT_KEYEXCHANGE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &nder), "H16F-6 sign");
    PCCERT_CONTEXT leaf = CertCreateCertificateContext(X509_ASN_ENCODING, der, nder);
    CHECK(leaf && CertSetCertificateContextProperty(leaf, CERT_KEY_PROV_INFO_PROP_ID, 0, &leaf_info), "H16F-6 leaf");

    SCHANNEL_CRED cc_cfg, sc_cfg;
    memset(&cc_cfg, 0, sizeof(cc_cfg));
    cc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    cc_cfg.dwFlags = SCH_CRED_REVOCATION_CHECK_CHAIN | SCH_CRED_NO_DEFAULT_CREDS;
    cc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    memset(&sc_cfg, 0, sizeof(sc_cfg));
    sc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    sc_cfg.cCreds = 1;
    sc_cfg.paCred = &leaf;
    sc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;

    CredHandle cc, sc;
    CtxtHandle cctx, sctx;
    TimeStamp ts;
    SECURITY_STATUS stc = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc_cfg, NULL, NULL, &cc, &ts);
    SECURITY_STATUS sts = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc_cfg, NULL, NULL, &sc, &ts);
    CHECK(stc == SEC_E_OK && sts == SEC_E_OK, "H16F-6 AcquireCredentialsHandle stc=%#lx sts=%#lx", (unsigned long)stc, (unsigned long)sts);

    if (stc == SEC_E_OK && sts == SEC_E_OK) {
        BYTE c2s[16384], s2c[16384];
        SecBuffer ob = { sizeof(c2s), SECBUFFER_TOKEN, c2s };
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
        ULONG attr = 0;
        stc = InitializeSecurityContextW(&cc, NULL, (WCHAR *)L"h16f6.leaf", ISC_REQ_STREAM, 0, 0, NULL, 0, &cctx, &od, &attr, &ts);
        CHECK(stc == SEC_I_CONTINUE_NEEDED, "H16F-6 ClientHello stc=%#lx", (unsigned long)stc);

        SecBuffer sib[2] = { { ob.cbBuffer, SECBUFFER_TOKEN, c2s }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc sid = { SECBUFFER_VERSION, 2, sib };
        SecBuffer sob = { sizeof(s2c), SECBUFFER_TOKEN, s2c };
        SecBufferDesc sod = { SECBUFFER_VERSION, 1, &sob };
        sts = AcceptSecurityContext(&sc, NULL, &sid, ASC_REQ_STREAM, 0, &sctx, &sod, &attr, &ts);
        CHECK(sts == SEC_I_CONTINUE_NEEDED, "H16F-6 ServerHello sts=%#lx", (unsigned long)sts);

        g_rev_ctx = &cctx;
        g_rev_replied = 0;
        g_rev_act_after_reply = 0;
        g_rev_act_st = -1;
        g_rev_in_crl = CreateEventA(NULL, TRUE, FALSE, NULL);
        g_rev_allow_reply = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE th_srv = CreateThread(NULL, 0, h16_crl_server, NULL, 0, NULL);
        HANDLE th_act = CreateThread(NULL, 0, h16_conc_act_thread, NULL, 0, NULL);

        SecBuffer cib[2] = { { sob.cbBuffer, SECBUFFER_TOKEN, s2c }, { 0, SECBUFFER_EMPTY, NULL } };
        SecBufferDesc cid = { SECBUFFER_VERSION, 2, cib };
        ob.cbBuffer = sizeof(c2s);
        stc = InitializeSecurityContextW(&cc, &cctx, (WCHAR *)L"h16f6.leaf", ISC_REQ_STREAM, 0, 0, &cid, 0, &cctx, &od, &attr, &ts);
        WaitForSingleObject(th_act, 5000);
        WaitForSingleObject(th_srv, 5000);
        CloseHandle(th_act);
        CloseHandle(th_srv);
        CloseHandle(g_rev_in_crl);
        CloseHandle(g_rev_allow_reply);

        CHECK(g_rev_act_st == SEC_E_OK, "H16F-6 ApplyControlToken st=%#lx", (unsigned long)g_rev_act_st);
        CHECK(g_rev_act_after_reply == 1,
              "H16F-6 ApplyControlToken bypassed CtxLock during ask_revocation() (after_reply=%ld)", g_rev_act_after_reply);

        /* Also verify SCHANNEL_ALERT works cleanly */
        DWORD alert_tok[3] = { SCHANNEL_ALERT, 1, 0 };
        SecBuffer ab = { sizeof(alert_tok), SECBUFFER_TOKEN, alert_tok };
        SecBufferDesc ad = { SECBUFFER_VERSION, 1, &ab };
        CHECK(ApplyControlToken(&cctx, &ad) == SEC_E_OK, "H16F-6 ApplyControlToken SCHANNEL_ALERT");

        DeleteSecurityContext(&cctx);
        DeleteSecurityContext(&sctx);
        FreeCredentialsHandle(&cc);
        FreeCredentialsHandle(&sc);
    }

    CertDeleteCertificateFromStore(added);
    CertCloseStore(root, 0);
    if (leaf) CertFreeCertificateContext(leaf);
    CertFreeCertificateContext(ca);
    CryptReleaseContext(ca_key, 0);
    CryptReleaseContext(leaf_key, 0);
    closesocket(g_rev_listen);
}

/* ============================================================================
 * H16F-8: IOCTL_AFD_RECV / IOCTL_AFD_SEND must map synchronous Winsock errors
 * ============================================================================ */
typedef NTSTATUS (NTAPI *pNtDeviceIoControlFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);

static void test_h16f8_afd_sync_errors(void)
{
    pNtDeviceIoControlFile_t pIoctl = (pNtDeviceIoControlFile_t)(void *)GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtDeviceIoControlFile");
    CHECK(pIoctl != NULL, "H16F-8 NtDeviceIoControlFile export");
    if (!pIoctl) return;

    struct { WSABUF *bufs; ULONG n, afd, tdi; } p;
    char buf[32] = "hello";
    WSABUF wb = { sizeof(buf), buf };
    IO_STATUS_BLOCK io;
    memset(&io, 0, sizeof(io));

    /* 1. Unconnected TCP socket: IOCTL_AFD_RECV (0x12017) & IOCTL_AFD_SEND (0x1201F) -> STATUS_INVALID_CONNECTION */
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    p.bufs = &wb; p.n = 1; p.afd = 2 /* AFD_OVERLAPPED */; p.tdi = 0x20 /* TDI_RECEIVE_NORMAL */;
    NTSTATUS st = pIoctl((HANDLE)s, NULL, NULL, NULL, &io, 0x00012017u, &p, sizeof(p), NULL, 0);
    CHECK(st == STATUS_INVALID_CONNECTION, "H16F-8 AFD_RECV unconnected TCP st=%#lx expected %#lx",
          (unsigned long)st, (unsigned long)STATUS_INVALID_CONNECTION);

    p.tdi = 0;
    st = pIoctl((HANDLE)s, NULL, NULL, NULL, &io, 0x0001201Fu, &p, sizeof(p), NULL, 0);
    CHECK(st == STATUS_INVALID_CONNECTION, "H16F-8 AFD_SEND unconnected TCP st=%#lx expected %#lx",
          (unsigned long)st, (unsigned long)STATUS_INVALID_CONNECTION);
    closesocket(s);

    /* 2. Unconnected UDP socket: IOCTL_AFD_SEND -> STATUS_INVALID_CONNECTION */
    SOCKET u = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    st = pIoctl((HANDLE)u, NULL, NULL, NULL, &io, 0x0001201Fu, &p, sizeof(p), NULL, 0);
    CHECK(st == STATUS_INVALID_CONNECTION, "H16F-8 AFD_SEND unconnected UDP st=%#lx expected %#lx",
          (unsigned long)st, (unsigned long)STATUS_INVALID_CONNECTION);
    closesocket(u);

    /* 3. Connected TCP socket with PAGE_READONLY recv buffer -> STATUS_ACCESS_VIOLATION */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(ls, (struct sockaddr *)&a, al);
    listen(ls, 2);
    getsockname(ls, (struct sockaddr *)&a, &al);
    SOCKET cl = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    connect(cl, (struct sockaddr *)&a, al);
    SOCKET sv = accept(ls, NULL, NULL);

    char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    WSABUF bad_wb = { 16, ro };
    p.bufs = &bad_wb; p.n = 1; p.afd = 2; p.tdi = 0x20;
    st = pIoctl((HANDLE)cl, NULL, NULL, NULL, &io, 0x00012017u, &p, sizeof(p), NULL, 0);
    CHECK(st == STATUS_ACCESS_VIOLATION, "H16F-8 AFD_RECV PAGE_READONLY buf st=%#lx expected %#lx",
          (unsigned long)st, (unsigned long)STATUS_ACCESS_VIOLATION);
    VirtualFree(ro, 0, MEM_RELEASE);

    /* 4. Connected TCP socket async IOCTL_AFD_RECV still returns STATUS_PENDING and completes */
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    WSABUF ok_wb = { sizeof(buf), buf };
    p.bufs = &ok_wb; p.n = 1; p.afd = 2; p.tdi = 0x20;
    st = pIoctl((HANDLE)cl, ev, NULL, NULL, &io, 0x00012017u, &p, sizeof(p), NULL, 0);
    CHECK(st == STATUS_PENDING, "H16F-8 AFD_RECV pending st=%#lx expected STATUS_PENDING", (unsigned long)st);
    if (st == STATUS_PENDING) {
        send(sv, "PING", 4, 0);
        CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0 && io.Status == STATUS_SUCCESS && io.Information == 4,
              "H16F-8 AFD_RECV complete st=%#lx info=%lu", (unsigned long)io.Status, (unsigned long)io.Information);
    }
    CloseHandle(ev);
    closesocket(sv);
    closesocket(cl);
    closesocket(ls);
}

/* ============================================================================
 * H16F-5 (iphlpapi) & H16F-13 (IcmpSendEcho2* ApcRoutine validation + AppCall)
 * ============================================================================ */
static volatile LONG g_icmp_apc_ran;
static void WINAPI valid_icmp_apc(void *ctx, IO_STATUS_BLOCK *iosb, ULONG res)
{
    (void)iosb; (void)res;
    if (ctx == (void *)(uintptr_t)0x1613) InterlockedIncrement(&g_icmp_apc_ran);
}

static void test_h16f5_h16f13_iphlpapi(void)
{
    /* H16F-5: GetRTTAndHopCount must probe hops/rtt upfront and never fault */
    ULONG hops = 0, rtt = 0;
    ULONG *ro_page = (ULONG *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    SetLastError(0);
    BOOL r1 = GetRTTAndHopCount(htonl(INADDR_LOOPBACK), (ULONG *)(uintptr_t)0x1234, 64, &rtt);
    DWORD e1 = GetLastError();
    CHECK(!r1 && e1 == ERROR_NOACCESS, "H16F-5 GetRTTAndHopCount bad hops: r=%d gle=%lu", r1, e1);

    SetLastError(0);
    BOOL r2 = GetRTTAndHopCount(htonl(INADDR_LOOPBACK), &hops, 64, ro_page);
    DWORD e2 = GetLastError();
    CHECK(!r2 && e2 == ERROR_NOACCESS, "H16F-5 GetRTTAndHopCount RO rtt: r=%d gle=%lu", r2, e2);
    VirtualFree(ro_page, 0, MEM_RELEASE);

    /* H16F-13: IcmpSendEcho2 / IcmpSendEcho2Ex / Icmp6SendEcho2 reject non-executable / unmapped ApcRoutine */
    void *nx_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char req[8] = "h16ping";
    BYTE reply[256];
    HANDLE h4 = IcmpCreateFile();
    CHECK(h4 != INVALID_HANDLE_VALUE, "H16F-13 IcmpCreateFile");
    if (h4 != INVALID_HANDLE_VALUE) {
        SetLastError(0);
        DWORD rc = IcmpSendEcho2(h4, NULL, (FARPROC)nx_page, NULL, htonl(INADDR_LOOPBACK),
                                 req, sizeof(req), NULL, reply, sizeof(reply), 50);
        CHECK(rc == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H16F-13 IcmpSendEcho2 NX ApcRoutine rc=%lu gle=%lu", rc, GetLastError());

        SetLastError(0);
        rc = IcmpSendEcho2(h4, NULL, (FARPROC)(uintptr_t)0x1234, NULL, htonl(INADDR_LOOPBACK),
                           req, sizeof(req), NULL, reply, sizeof(reply), 50);
        CHECK(rc == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H16F-13 IcmpSendEcho2 unmapped ApcRoutine rc=%lu gle=%lu", rc, GetLastError());

        SetLastError(0);
        rc = IcmpSendEcho2Ex(h4, NULL, (FARPROC)nx_page, NULL, 0, htonl(INADDR_LOOPBACK),
                             req, sizeof(req), NULL, reply, sizeof(reply), 50);
        CHECK(rc == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H16F-13 IcmpSendEcho2Ex NX ApcRoutine rc=%lu gle=%lu", rc, GetLastError());

        /* Valid ApcRoutine must still queue and invoke cleanly via AppCall */
        g_icmp_apc_ran = 0;
        SetLastError(0);
        rc = IcmpSendEcho2(h4, NULL, (FARPROC)(void *)valid_icmp_apc, (void *)(uintptr_t)0x1613,
                           htonl(INADDR_LOOPBACK), req, sizeof(req), NULL, reply, sizeof(reply), 50);
        CHECK(rc == 0 && GetLastError() == ERROR_IO_PENDING,
              "H16F-13 IcmpSendEcho2 valid ApcRoutine rc=%lu gle=%lu", rc, GetLastError());
        for (int i = 0; i < 40 && !g_icmp_apc_ran; i++) SleepEx(25, TRUE);
        CHECK(g_icmp_apc_ran == 1, "H16F-13 valid ApcRoutine ran=%ld", g_icmp_apc_ran);
        IcmpCloseHandle(h4);
    }

    HANDLE h6 = Icmp6CreateFile();
    if (h6 != INVALID_HANDLE_VALUE) {
        struct sockaddr_in6 src6, dst6;
        memset(&src6, 0, sizeof(src6));
        memset(&dst6, 0, sizeof(dst6));
        src6.sin6_family = AF_INET6;
        dst6.sin6_family = AF_INET6;
        dst6.sin6_addr.s6_addr[15] = 1;
        SetLastError(0);
        DWORD rc = Icmp6SendEcho2(h6, NULL, (FARPROC)nx_page, NULL, &src6, &dst6,
                                  req, sizeof(req), NULL, reply, sizeof(reply), 50);
        CHECK(rc == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
              "H16F-13 Icmp6SendEcho2 NX ApcRoutine rc=%lu gle=%lu", rc, GetLastError());
        IcmpCloseHandle(h6);
    }
    VirtualFree(nx_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * H16F-5 (wlanapi): WlanRegisterNotification post-block / concurrent protect
 * ============================================================================ */
typedef DWORD (WINAPI *pWlanOpenHandle_t)(DWORD, void *, DWORD *, HANDLE *);
typedef DWORD (WINAPI *pWlanCloseHandle_t)(HANDLE, void *);
typedef DWORD (WINAPI *pWlanRegisterNotification_t)(HANDLE, DWORD, BOOL, void *, void *, void *, DWORD *);

static void WINAPI dummy_wlan_cb(void *data, void *ctx) { (void)data; (void)ctx; }

typedef struct {
    void *page;
    volatile LONG stop;
} WlanProtCtx;

static DWORD WINAPI wlan_prot_thread(void *arg)
{
    WlanProtCtx *c = (WlanProtCtx *)arg;
    DWORD old = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        VirtualProtect(c->page, 4096, PAGE_NOACCESS, &old);
        VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    }
    VirtualProtect(c->page, 4096, PAGE_READWRITE, &old);
    return 0;
}

static void test_h16f5_wlanapi(void)
{
    HMODULE hw = LoadLibraryA("wlanapi.dll");
    if (!hw) { CHECK(0, "H16F-5 LoadLibrary wlanapi.dll"); return; }
    pWlanOpenHandle_t pOpen = (pWlanOpenHandle_t)(void *)GetProcAddress(hw, "WlanOpenHandle");
    pWlanCloseHandle_t pClose = (pWlanCloseHandle_t)(void *)GetProcAddress(hw, "WlanCloseHandle");
    pWlanRegisterNotification_t pReg = (pWlanRegisterNotification_t)(void *)GetProcAddress(hw, "WlanRegisterNotification");
    CHECK(pOpen && pClose && pReg, "H16F-5 wlanapi exports");
    if (!pOpen || !pClose || !pReg) return;

    DWORD ver = 0;
    HANDLE h = NULL;
    CHECK(pOpen(2, NULL, &ver, &h) == ERROR_SUCCESS && h != NULL, "H16F-5 WlanOpenHandle");
    if (!h) return;

    DWORD *prev_page = (DWORD *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WlanProtCtx wc = { prev_page, 0 };
    HANDLE th = CreateThread(NULL, 0, wlan_prot_thread, &wc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        DWORD src = (i & 1) ? 0x8u /* WLAN_NOTIFICATION_SOURCE_ACM */ : 0u;
        DWORD err = pReg(h, src, FALSE, src ? (void *)dummy_wlan_cb : NULL, NULL, NULL, prev_page);
        CHECK(err == ERROR_SUCCESS || err == ERROR_INVALID_PARAMETER,
              "H16F-5 WlanRegisterNotification race err=%lu", err);
    }
    InterlockedExchange(&wc.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    pReg(h, 0, FALSE, NULL, NULL, NULL, NULL);
    pClose(h, NULL);
    VirtualFree(prev_page, 0, MEM_RELEASE);
}

/* ============================================================================
 * H16F-3 & H16F-14: file_map.cpp tt_sa_copy snapshot + OpenFileMappingW probe
 * ============================================================================ */
typedef struct {
    SECURITY_ATTRIBUTES *sa;
    SECURITY_DESCRIPTOR *good_sd;
    SECURITY_DESCRIPTOR *bad_sd;
    volatile LONG stop;
} SaRaceCtx;

static DWORD WINAPI sa_flip_thread(void *arg)
{
    SaRaceCtx *c = (SaRaceCtx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        c->sa->lpSecurityDescriptor = c->bad_sd;
        c->sa->lpSecurityDescriptor = c->good_sd;
    }
    return 0;
}

static void test_h16f3_h16f14_file_map(void)
{
    /* H16F-14: OpenFileMappingW with unmapped / PAGE_NOACCESS lpName must return NULL + ERROR_NOACCESS */
    SetLastError(0);
    HANDLE hbad = OpenFileMappingW(FILE_MAP_READ, FALSE, (LPCWSTR)(uintptr_t)0x1234);
    CHECK(hbad == NULL && GetLastError() == ERROR_NOACCESS,
          "H16F-14 OpenFileMappingW(0x1234): h=%p gle=%lu expected NULL/998", hbad, GetLastError());

    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    SetLastError(0);
    hbad = OpenFileMappingW(FILE_MAP_READ, FALSE, (LPCWSTR)na);
    CHECK(hbad == NULL && GetLastError() == ERROR_NOACCESS,
          "H16F-14 OpenFileMappingW(NOACCESS): h=%p gle=%lu expected NULL/998", hbad, GetLastError());

    /* R1 #4: CreateFileMapping2 must probe guest lpName (not fault in raw tt_w2u) */
    typedef HANDLE (WINAPI *pCreateFileMapping2_t)(HANDLE, SECURITY_ATTRIBUTES *, ULONG, ULONG, ULONG, ULONG64, PCWSTR, void *, ULONG);
    HMODULE hkb = GetModuleHandleA("kernelbase.dll");
    pCreateFileMapping2_t pCfm2 = hkb ? (pCreateFileMapping2_t)(void *)GetProcAddress(hkb, "CreateFileMapping2") : NULL;
    CHECK(pCfm2 != NULL, "R1 #4 CreateFileMapping2 export");
    if (pCfm2) {
        SetLastError(0);
        hbad = pCfm2(INVALID_HANDLE_VALUE, NULL, FILE_MAP_READ | FILE_MAP_WRITE, PAGE_READWRITE, SEC_COMMIT, 4096,
                     (PCWSTR)(uintptr_t)0x1234, NULL, 0);
        CHECK(hbad == NULL && GetLastError() == ERROR_NOACCESS,
              "R1 #4 CreateFileMapping2(0x1234): h=%p gle=%lu expected NULL/998", hbad, GetLastError());
        SetLastError(0);
        hbad = pCfm2(INVALID_HANDLE_VALUE, NULL, FILE_MAP_READ | FILE_MAP_WRITE, PAGE_READWRITE, SEC_COMMIT, 4096,
                     (PCWSTR)na, NULL, 0);
        CHECK(hbad == NULL && GetLastError() == ERROR_NOACCESS,
              "R1 #4 CreateFileMapping2(NOACCESS): h=%p gle=%lu expected NULL/998", hbad, GetLastError());
    }
    VirtualFree(na, 0, MEM_RELEASE);

    /* Normal OpenFileMappingW still works */
    HANDLE hm = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, L"Local\\H16F14MapTest");
    CHECK(hm != NULL, "H16F-14 CreateFileMappingW");
    if (hm) {
        HANDLE ho = OpenFileMappingW(FILE_MAP_READ, FALSE, L"Local\\H16F14MapTest");
        CHECK(ho != NULL, "H16F-14 OpenFileMappingW valid");
        if (ho) CloseHandle(ho);
        CloseHandle(hm);
    }

    /* H16F-3: CreateFileMappingW with SECURITY_ATTRIBUTES under concurrent SA/SD mutation */
    SECURITY_DESCRIPTOR good_sd, bad_sd;
    InitializeSecurityDescriptor(&good_sd, SECURITY_DESCRIPTOR_REVISION);
    SetSecurityDescriptorDacl(&good_sd, TRUE, NULL, FALSE); /* NULL DACL = allow everyone */
    memset(&bad_sd, 0xFF, sizeof(bad_sd)); /* invalid revision 0xFF */

    SECURITY_ATTRIBUTES sa = { sizeof(sa), &good_sd, TRUE };
    SaRaceCtx rc = { &sa, &good_sd, &bad_sd, 0 };
    HANDLE th = CreateThread(NULL, 0, sa_flip_thread, &rc, 0, NULL);
    for (int i = 0; i < 400; i++) {
        HANDLE h = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL);
        if (h) {
            /* With tt_sa_copy, if creation succeeded with good_sd (NULL DACL) and bInheritHandle=TRUE,
             * the object MUST NOT have been downgraded to an empty nobody-DACL or mismatched inherit! */
            DWORD flags = 0;
            CHECK(GetHandleInformation(h, &flags) && (flags & HANDLE_FLAG_INHERIT),
                  "H16F-3 TOCTOU: succeeded with good_sd/inherit=TRUE but handle flags=%#lx", flags);
            /* Also verify DACL was not silently turned into empty nobody-DACL */
            BYTE sdbuf[512];
            DWORD need = 0;
            if (GetKernelObjectSecurity(h, DACL_SECURITY_INFORMATION, sdbuf, sizeof(sdbuf), &need)) {
                BOOL present = FALSE, dflt = FALSE;
                PACL dacl = NULL;
                if (GetSecurityDescriptorDacl(sdbuf, &present, &dacl, &dflt)) {
                    CHECK(!(present && dacl != NULL && dacl->AceCount == 0),
                          "H16F-3 TOCTOU: SD downgraded to empty nobody-DACL after tt_sa_check!");
                }
            }
            CloseHandle(h);
        }
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
}

int main(void)
{
    /* Run H16F-12 FIRST before WSAStartup / anything caches tt_fp::dns_host_name() */
    test_h16f12_hostname();
    test_h16f2_no_spurious_content_type();
    test_h16f7_winhttp_max_conns();
    run_ftp_postblock_case(0);
    run_ftp_postblock_case(1);
    run_ftp_postblock_case(2);
    test_r1_wininet_postblock_siblings();
    test_h16f6_schannel_apply_control_token_lock();
    test_h16f8_afd_sync_errors();
    test_h16f5_h16f13_iphlpapi();
    test_h16f5_wlanapi();
    test_h16f3_h16f14_file_map();

    WSACleanup();
    if (g_fails) {
        printf("TEST_H16F_NET_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H16F_NET_1440 OK\n");
    return 0;
}
