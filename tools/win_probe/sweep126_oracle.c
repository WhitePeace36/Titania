/*
 * sweep126_oracle.c - suite "q1440cookielimit": the limits of the cookie stores of WinINet and WinHTTP (question 81, last part)
 * and the control calls of question 83.
 * Frame and output: see q1440.h. Every name goes to the server in this process; nothing leaves the machine.
 *   length   the longest cookie that is kept, from a header and from InternetSetCookieA
 *   lines    many Set-Cookie lines in one answer
 *   perhost  many cookies for one host over several answers, and which ones are dropped
 *   port     control calls whose answer does not fit (question 83), on an overlapped handle with and without a completion port
 *   secure   may a cookie from plain http replace, delete or shadow one that was set as Secure (WinINet only: read back for https)
 */
#define COBJMACROS
#include "q1440.h"
#include "http1440.h"
#include <winioctl.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#endif

/* a second server: it sends the prepared head and keeps the whole Cookie header, which http1440.h cuts */
static SOCKET g_big;
static char *g_head;                    /* the Set-Cookie lines of the next answers, or NULL */
static char g_cookie[300000];           /* the Cookie headers of the last request */
static DWORD WINAPI big_conn(void *p)
{
    static char in[400000];             /* one connection at a time */
    SOCKET s = (SOCKET)(ULONG_PTR)p;
    int n = 0, r;
    char *q, *e;
    size_t u = 0;
    while (n < (int)sizeof in - 1 && (r = recv(s, in + n, (int)sizeof in - 1 - n, 0)) > 0) { n += r; in[n] = 0; if (strstr(in, "\r\n\r\n")) break; }
    in[n] = 0;
    g_cookie[0] = 0;
    for (q = in; (q = strstr(q, "\r\nCookie: ")) != NULL; q = e) {
        q += 10; e = strstr(q, "\r\n");
        if (!e || u + (size_t)(e - q) + 3 > sizeof g_cookie) break;
        if (u) { memcpy(g_cookie + u, "; ", 2); u += 2; }
        memcpy(g_cookie + u, q, (size_t)(e - q)); u += (size_t)(e - q); g_cookie[u] = 0;
    }
    q = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n";
    send(s, q, (int)strlen(q), 0);
    if (g_head) send(s, g_head, (int)strlen(g_head), 0);
    send(s, "\r\nok", 4, 0);
    shutdown(s, SD_SEND);
    recv(s, in, sizeof in, 0);
    closesocket(s);
    return 0;
}
static DWORD WINAPI big_main(void *p)
{
    SOCKET s;
    (void)p;
    while ((s = accept(g_big, NULL, NULL)) != INVALID_SOCKET) big_conn((void *)(ULONG_PTR)s);
    return 0;
}
static void net_start(void)
{
    struct sockaddr_in a;
    int len = sizeof a;
    WCHAR proxy[40];
    char pa[40];
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_big = socket(AF_INET, SOCK_STREAM, 0);
    bind(g_big, (struct sockaddr *)&a, sizeof a);
    listen(g_big, 20);
    getsockname(g_big, (struct sockaddr *)&a, &len);
    g_port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0, big_main, NULL, 0, NULL));
    winhttp();
    _snwprintf(proxy, 40, L"127.0.0.1:%d", g_port); snprintf(pa, sizeof pa, "127.0.0.1:%d", g_port);
    g_ises = InternetOpenA("q1440", INTERNET_OPEN_TYPE_PROXY, pa, NULL, 0);
    g_ses = h_open ? h_open(L"q1440", 3 /* WINHTTP_ACCESS_TYPE_NAMED_PROXY */, proxy, NULL, 0) : NULL;
    (void)server;                       /* the one of http1440.h is not used here */
    g_head = malloc(1 << 20); g_head[0] = 0;
}
static int request(int http, const char *host, const char *head)
{
    strcpy(g_head, head);
    return get(http, host, 0, 0, 0);
}
static const char *const g_way[] = { "WinINet", "WinHTTP", "InternetSetCookieA" };

static void grp_length(int arg)
{
    static const int size[] = { 1000, 2048, 4000, 4094, 4095, 4096, 4097, 4098, 4100, 5000, 5117, 5118, 5119, 5120, 5121, 8192, 10000, 16384, 32768, 60000, 65536 };
    static const char *const part[] = { "long_value", "long_name", "long_attribute" };
    char *line = malloc(200000), *head = malloc(200000), *b = malloc(100000);
    int w, i, k;
    (void)arg;
    net_start();
    for (w = 0; w < 3; w++) for (k = 0; k < 3; k++) for (i = 0; i < (int)(sizeof size / sizeof *size); i++) {
        char host[60], key[8], *p;
        int ok, ok2, n = size[i];         /* name + value; '=' is not counted */
        LONGLONG r;
        DWORD e, x;
        if (k && n != 4096 && n != 4097 && n != 10000) continue;
        if (!CASE("%s.%s.%d", g_way[w], part[k], n)) continue;
        snprintf(host, sizeof host, "h%d%d%d.len.test", w, k, i);      /* a host of its own: no other limit counts */
        snprintf(key, sizeof key, "q%c", 'a' + i);
        memset(b, 'v', (size_t)n); b[n - 2] = 0;
        if (k == 0) sprintf(line, "%s=%s", key, b);
        else if (k == 1) sprintf(line, "%s%s=1", key, b + 1);
        else sprintf(line, "%s=1; path=/; x=%s", key, b);
        sprintf(head, "Set-Cookie: %s\r\n", line);
        if (w == 2) { char u[80]; snprintf(u, sizeof u, "http://%s/", host); ok = 1; CALL(InternetSetCookieA(u, NULL, line)); }
        else { CALL(ok = request(w, host, head)); g_err = SEED; }
        r = g_ret; e = g_err; x = g_exc;
        ok2 = request(w == 1, host, "");
        p = strstr(g_cookie, key);
        g_ret = r; g_err = e; g_exc = x;
        ROW("requests_ok=%d%d %s bytes=%d", ok, ok2, p ? "SENT" : "not_sent", p ? (int)strlen(p) - (k < 2) : 0);
    }
}
/* which of the cookies <prefix>000 to <prefix>nnn came back: count, and the numbers as ranges */
static void which(const char *prefix, int n, char *out)
{
    int i, have = 0, from = -1;
    char k[20], r[600] = "";
    for (i = 0; i <= n; i++) {
        snprintf(k, sizeof k, "%s%03d=", prefix, i);
        if (i < n && strstr(g_cookie, k)) { have++; if (from < 0) from = i; continue; }
        if (from >= 0 && strlen(r) < 500) sprintf(r + strlen(r), "%s%d-%d", r[0] ? "," : "", from, i - 1);
        from = -1;
    }
    sprintf(out, "%d of %d: %s", have, n, r[0] ? r : "-");
}
static void grp_lines(int arg)
{
    static const int count[] = { 20, 49, 50, 51, 60, 180, 181, 200, 400 };
    char *head = malloc(200000), log[700];
    int w, i, k;
    (void)arg;
    net_start();
    for (w = 0; w < 2; w++) for (i = 0; i < (int)(sizeof count / sizeof *count); i++) {
        char host[60];
        int ok;
        if (!CASE("%s.%d_lines_in_one_answer", g_way[w], count[i])) continue;
        snprintf(host, sizeof host, "h%d%d.lines.test", w, i);
        for (head[0] = 0, k = 0; k < count[i]; k++) sprintf(head + strlen(head), "Set-Cookie: c%03d=1\r\n", k);
        CALL(ok = request(w, host, head)); g_err = SEED;
        request(w, host, "");
        which("c", count[i], log);
        g_ret = ok;
        ROW("%s", log);
    }
}
static void grp_perhost(int arg)
{
    static const char *const kind[] = { "session", "with_expiry", "one_used_in_between", "same_domain_two_hosts", "InternetSetCookieA" };
    static const int count[] = { 60, 200, 400 };
    char *head = malloc(200000), log[700];
    int w, i, k, t;
    (void)arg;
    net_start();
    for (w = 0; w < 2; w++) for (t = 0; t < 5; t++) for (i = 0; i < 3; i++) {
        char host[60], other[60], after[700];
        int ok = 1, n = 0;
        if (w && t == 4) continue;
        if (!CASE("%s.%s.%d", g_way[w], kind[t], count[i])) continue;
        snprintf(host, sizeof host, "a.h%d%d%d.test", w, t, i); snprintf(other, sizeof other, "b.h%d%d%d.test", w, t, i);
        for (k = 0; k < count[i]; k += 20) {        /* 20 in one answer */
            int j;
            for (head[0] = 0, j = k; j < k + 20 && j < count[i]; j++) {
                if (t == 4) { char u[80], c[40]; snprintf(u, sizeof u, "http://%s/", host); snprintf(c, sizeof c, "c%03d=1", j); ok &= InternetSetCookieA(u, NULL, c) != 0; continue; }
                sprintf(head + strlen(head), "Set-Cookie: c%03d=1%s", j, t == 1 ? "; expires=Fri, 01-Jan-2038 00:00:00 GMT" : "");
                if (t == 3) sprintf(head + strlen(head), "; domain=%s", host + 2);
                strcat(head, "\r\n");
            }
            if (t != 4) ok &= request(w, t == 3 && (n & 1) ? other : host, head);
            if (t == 2 && k < 40) { sprintf(head, "Set-Cookie: c000=1\r\n"); ok &= request(w, host, head); }       /* set again: does it count as new? */
            n++;
        }
        request(w, host, "");
        which("c", count[i], log);
        request(w, host, "Set-Cookie: last=1\r\n");       /* one more at the limit */
        request(w, host, "");
        which("c", count[i], after);
        g_ret = ok; g_err = SEED; g_exc = 0;
        ROW("%s; one more (%s): %s", log, strstr(g_cookie, "last=1") ? "kept" : "refused", after);
    }
}
static void grp_secure(int arg)
{
    static const char *const how[] = { "same_name", "same_name.other_path", "same_name.domain", "delete", "same_name.Secure_too" };
    static const char *const second[] = { "s=plain", "s=plain; path=/r0c0d0", "s=plain; domain=", "s=; expires=Thu, 01-Jan-1998 00:00:00 GMT", "s=plain; secure" };
    int i, a;
    (void)arg;
    net_start();
    for (a = 0; a < 2; a++) for (i = 0; i < 5; i++) {
        char host[60], u[80], head[200], got[600] = "", line[100];
        DWORD n = sizeof got;
        BOOL b;
        if (!CASE("%s.%s", a ? "InternetSetCookieA" : "header", how[i])) continue;
        snprintf(host, sizeof host, "www.s%d%d.test", a, i);        /* a domain of its own for each case */
        snprintf(u, sizeof u, "https://%s/r0c0d0", host);
        b = InternetSetCookieA(u, NULL, "s=safe; path=/; secure");      /* set from an https address, as by the site itself */
        snprintf(line, sizeof line, "%s%s", second[i], i == 2 ? host + 4 : "");
        if (a) { char v[80]; snprintf(v, sizeof v, "http://%s/r0c0d0", host); CALL(InternetSetCookieA(v, NULL, line)); }
        else { snprintf(head, sizeof head, "Set-Cookie: %s\r\n", line); CALL(request(0, host, head)); g_err = SEED; }
        { LONGLONG r = g_ret; DWORD e = g_err, x = g_exc;
          InternetGetCookieExA(u, NULL, got, &n, INTERNET_COOKIE_HTTPONLY, NULL);
          request(0, host, "");
          g_ret = r; g_err = e; g_exc = x; }
        ROW("first_set=%d for_https=[%s] sent_over_http=[%.60s]", b, got, g_cookie);
    }
}

static void grp_port(int arg)
{
    static const struct { const char *n; int file; DWORD code, out; } c[] = {
        { "GET_REPARSE_POINT.4096", 0, FSCTL_GET_REPARSE_POINT, 4096 }, { "GET_REPARSE_POINT.28", 0, FSCTL_GET_REPARSE_POINT, 28 }, { "GET_REPARSE_POINT.27", 0, FSCTL_GET_REPARSE_POINT, 27 },
        { "GET_REPARSE_POINT.24", 0, FSCTL_GET_REPARSE_POINT, 24 }, { "QUERY_ALLOCATED_RANGES.4096", 1, FSCTL_QUERY_ALLOCATED_RANGES, 4096 }, { "QUERY_ALLOCATED_RANGES.32_room_for_2_of_3", 1, FSCTL_QUERY_ALLOCATED_RANGES, 32 },
        { "QUERY_ALLOCATED_RANGES.24", 1, FSCTL_QUERY_ALLOCATED_RANGES, 24 }, { "QUERY_ALLOCATED_RANGES.16_room_for_1", 1, FSCTL_QUERY_ALLOCATED_RANGES, 16 }, { "QUERY_ALLOCATED_RANGES.8", 1, FSCTL_QUERY_ALLOCATED_RANGES, 8 },
        { "QUERY_ALLOCATED_RANGES.0", 1, FSCTL_QUERY_ALLOCATED_RANGES, 0 } };
    static const char *const mode[] = { "no_port.event", "no_port.event_set", "no_port.no_event", "port.event", "port.event_set", "port.no_event", "port.skip_on_success.event" };
    static LONGLONG out[512];
    WCHAR p[MAX_PATH], tgt[MAX_PATH], cmd[700];
    STARTUPINFOW si;
    PROCESS_INFORMATION pi;
    HANDLE h;
    LARGE_INTEGER z;
    DWORD n;
    int i, m;
    (void)arg;
    CreateDirectoryW(path_in(tgt, L"target"), NULL);
    _snwprintf(cmd, 700, L"cmd.exe /c mklink /j \"%ls\\junction\" \"%ls\"", g_dir, tgt);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES;
    if (CreateProcessW(NULL, cmd, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); }
    h = CreateFileW(path_in(p, L"sparse.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
    DeviceIoControl(h, FSCTL_SET_SPARSE, NULL, 0, NULL, 0, &n, NULL);
    for (i = 0; i < 3; i++) { z.QuadPart = i * 0x100000LL; SetFilePointerEx(h, z, NULL, FILE_BEGIN); WriteFile(h, out, 4096, &n, NULL); }
    FlushFileBuffers(h);
    CloseHandle(h);
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (m = 0; m < 7; m++) {
        FILE_ALLOCATED_RANGE_BUFFER q;
        OVERLAPPED ov, *back = NULL;
        HANDLE port = NULL;
        ULONG_PTR key = 0;
        DWORD qn = 0x5555, qe = 0, n2 = 0x5555, e2, e, x;
        LONGLONG r;
        int ev = -1, packet = -1, g2;
        if (!CASE("%s.%s", c[i].n, mode[m])) continue;
        h = CreateFileW(path_in(p, c[i].file ? L"sparse.bin" : L"junction"), GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS | (c[i].file ? 0 : FILE_FLAG_OPEN_REPARSE_POINT), NULL);
        if (h == INVALID_HANDLE_VALUE) { SKIPROW("cannot_open"); continue; }
        if (m >= 3) port = CreateIoCompletionPort(h, NULL, 77, 1);
        if (m == 6) SetFileCompletionNotificationModes(h, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS);
        q.FileOffset.QuadPart = 0; q.Length.QuadPart = 0x400000;
        memset(&ov, 0, sizeof ov); ov.Internal = 0x7777; ov.InternalHigh = 0x7777;
        if (m != 2 && m != 5) ov.hEvent = CreateEventW(NULL, TRUE, m == 1 || m == 4, NULL);
        n = 0x5555;
        CALL(DeviceIoControl(h, c[i].code, c[i].file ? &q : NULL, c[i].file ? sizeof q : 0, c[i].out ? out : NULL, c[i].out, &n, &ov));
        r = g_ret; e = g_err; x = g_exc;
        if (ov.hEvent) ev = WaitForSingleObject(ov.hEvent, 100) == 0;
        if (port) { SetLastError(0); packet = GetQueuedCompletionStatus(port, &qn, &key, &back, 100); qe = GetLastError(); }
        SetLastError(SEED); g2 = GetOverlappedResult(h, &ov, &n2, FALSE); e2 = GetLastError();
        g_ret = r; g_err = e; g_exc = x;
        ROW("bytes=%lX internal=%08lX high=%lX event=%d packet=%d/%lu ours=%d packet_bytes=%lX GetOverlappedResult=%d/%ld bytes=%lX", n, (unsigned long)ov.Internal, (unsigned long)ov.InternalHigh, ev, packet, qe, back == &ov, qn,
            g2, e2 == SEED ? -1L : (long)e2, n2);
        if (ov.hEvent) CloseHandle(ov.hEvent);
        CloseHandle(h);
        if (port) CloseHandle(port);
    }
}

static const Group groups[] = {
    { "limit_env", grp_env, 0, 0, 5000 },
    { "port", grp_port, 0, 0, 25000 },
    { "length", grp_length, 0, 0, 25000 },
    { "lines", grp_lines, 0, 0, 15000 },
    { "perhost", grp_perhost, 0, 0, 25000 },
    { "secure", grp_secure, 0, 0, 10000 },
};
int main(int argc, char **argv) { (void)SKIPROW; (void)ROWST; return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440cookielimit"); }
