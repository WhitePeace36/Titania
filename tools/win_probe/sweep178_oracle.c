/*
 * sweep178_oracle.c - suite "q1440own2" (question 181).
 *   backlog  an AF_UNIX listener whose backlog is full: how many connect, then connect and ConnectEx
 *   wininet  the bytes that HttpAddRequestHeadersW sends: blanks, line ends, folded lines
 *   sddl     the length that ConvertSecurityDescriptorToStringSecurityDescriptor reports, with rights in hexadecimal form
 *   port     an operation with an event and a completion port: is the packet there once the event is set
 *   class    WSAGetServiceClassInfo before WSAStartup
 * Socket and HTTP helpers from sweep162_oracle.c. Frame and output: see q1440.h.
 */
#define main main_162
#define groups groups_162
#include "sweep162_oracle.c"
#undef main
#undef groups
#include <sddl.h>

/* ==== backlog ==== */
typedef struct { SOCKET s; struct sockaddr_un u; int r, e; volatile LONG done; } Cn;
static DWORD WINAPI cn_run(void *p) { Cn *c = p; WSASetLastError(0); c->r = connect(c->s, (SOCKADDR *)&c->u, sizeof c->u); c->e = c->r ? WSAGetLastError() : 0; InterlockedExchange(&c->done, 1); return 0; }
static void grp_backlog(int arg)
{
    static const int bl[] = { 0, 1, 2, 5, 200, 0x7fffffff }; static const char *const how[] = { "connect", "connect.non_blocking", "ConnectEx", "ConnectEx.not_bound" }; int i, h; GUID g = WSAID_CONNECTEX; (void)arg; net();
    for (i = 0; i < 6; i++) for (h = 0; h < 4; h++) {
        SOCKET l, s, k[260]; struct sockaddr_un u, me; char nm[12], o[200] = ""; int n, e = 0; Cn c; HANDLE t; OVERLAPPED ov; DWORD got = 0, fl = 0; LPFN_CONNECTEX cx = NULL; u_long on = 1; BOOL ok;
        if (!CASE("backlog_%x.%s", (unsigned)bl[i], how[h])) continue;
        sprintf(nm, "l%d%d", i, h); unix_name(&u, nm); l = socket(AF_UNIX, SOCK_STREAM, 0); bind(l, (SOCKADDR *)&u, sizeof u); listen(l, bl[i]);
        for (n = 0; n < 255; n++) { memset(&c, 0, sizeof c); c.s = k[n] = socket(AF_UNIX, SOCK_STREAM, 0); c.u = u; t = CreateThread(NULL, 0, cn_run, &c, 0, NULL); if (WaitForSingleObject(t, 700)) { e = -1; CloseHandle(t); break; } CloseHandle(t); if (c.r) { e = c.e; break; } }
        s = socket(AF_UNIX, SOCK_STREAM, 0); memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); memset(&c, 0, sizeof c); c.s = s; c.u = u;
        if (h < 2) {
            if (h) ioctlsocket(s, FIONBIO, &on); t = CreateThread(NULL, 0, cn_run, &c, 0, NULL); ok = WaitForSingleObject(t, 1000) == 0; sprintf(o, "%s %d/%d", ok ? "returned" : "waits", c.r, c.e); { SOCKET a = INVALID_SOCKET; if (n) a = accept(l, NULL, NULL); if (a != INVALID_SOCKET) closesocket(a); }
            if (!ok) { ok = WaitForSingleObject(t, 1500) == 0; sprintf(o + strlen(o), "; after one accept: %s %d/%d", ok ? "returned" : "waits", c.r, c.e); } else if (h && c.r) { fd_set w, x; struct timeval v = { 1, 0 }; int q; FD_ZERO(&w); FD_ZERO(&x); FD_SET(s, &w); FD_SET(s, &x); q = select(0, NULL, &w, &x, &v); sprintf(o + strlen(o), "; after one accept: select=%d writable=%d failed=%d", q, FD_ISSET(s, &w) != 0, FD_ISSET(s, &x) != 0); }
            CALL(ok); g_err = SEED; ROW("%d connected, then %d; this one: %s", n, e, o);
        } else {
            if (WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &cx, sizeof cx, &got, NULL, NULL) || !cx) { CALL(0); ROW("no ConnectEx for this family, %d", WSAGetLastError()); closesocket(l); continue; }
            if (h == 2) { sprintf(nm, "c%d", i); unix_name(&me, nm); got = bind(s, (SOCKADDR *)&me, sizeof me) ? (DWORD)WSAGetLastError() : 0; }
            CALL(cx(s, (SOCKADDR *)&u, sizeof u, NULL, 0, NULL, &ov)); { LONGLONG r = g_ret; DWORD er = g_err; if (WaitForSingleObject(ov.hEvent, 1000)) strcpy(o, "waits"); else sprintf(o, "completes %d/%d", WSAGetOverlappedResult(s, &ov, &fl, FALSE, &fl), WSAGetLastError());
                if (n) { SOCKET a = accept(l, NULL, NULL); if (a != INVALID_SOCKET) closesocket(a); } if (WaitForSingleObject(ov.hEvent, 1500)) strcat(o, "; after one accept: waits"); else { BOOL z = WSAGetOverlappedResult(s, &ov, &fl, FALSE, &fl); sprintf(o + strlen(o), "; after one accept: %d/%d", z, z ? 0 : WSAGetLastError()); } g_ret = r; g_err = er; }
            ROW("%d connected, then %d; bind=%lu; %s", n, e, h == 2 ? got : 0, o);
        }
        closesocket(s); closesocket(l); while (n >= 0) closesocket(k[n--]);
    }
}

/* ==== wininet ==== */
static void grp_wininet(int arg)
{
    static const struct { const char *n; const WCHAR *h; } hd[] = { { "none", NULL }, { "plain", L"X-A: b" }, { "one_blank", L"X-A: b " }, { "three_blanks", L"X-A: b   " }, { "tab", L"X-A: b\t" }, { "blank_CRLF", L"X-A: b \r\n" }, { "CRLF", L"X-A: b\r\n" }, { "LF", L"X-A: b\n" }, { "CR", L"X-A: b\r" }, { "blank_between_two", L"X-A: b \r\nX-B: c " }, { "LF_between_two", L"X-A: b\nX-B: c" }, { "leading_blanks", L"X-A:   b" }, { "leading_tab", L"X-A:\tb" }, { "no_blank_after_colon", L"X-A:b" }, { "blank_before_colon", L"X-A : b" }, { "leading_blank_of_name", L" X-A: b" }, { "empty_value", L"X-A:" }, { "blank_value", L"X-A: " }, { "no_colon", L"X-A" }, { "folded", L"X-A: b\r\n c" }, { "Host", L"Host: other " }, { "User_Agent", L"User-Agent: q \r\nAccept: z " }, { "Cookie", L"Cookie: a=b " }, { "empty_line_between", L"X-A: b\r\n\r\nX-B: c" }, { "colon_only", L": b" }, { "umlaut", L"X-A: \xE4 " }, { "above_ff", L"X-A: \x3042 " } };
    static const struct { const char *n; DWORD f; } fl[] = { { "ADD_REPLACE", 0xA0000000 }, { "ADD", 0x20000000 }, { "ADD_IF_NEW", 0x10000000 }, { "COALESCE_COMMA", 0x40000000 }, { "COALESCE_SEMICOLON", 0x01000000 }, { "REPLACE", 0x80000000 } };
    HMODULE m = LoadLibraryW(L"wininet.dll"); void *s; int i, f, a; (void)arg; net();
    PF(void *, (WINAPI *i_open))(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD) = GET(m, "InternetOpenW"); PF(void *, (WINAPI *i_conn))(void *, LPCWSTR, WORD, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD_PTR) = GET(m, "InternetConnectW"); PF(void *, (WINAPI *i_req))(void *, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD, DWORD_PTR) = GET(m, "HttpOpenRequestW");
    PF(BOOL, (WINAPI *i_add))(void *, LPCWSTR, DWORD, DWORD) = GET(m, "HttpAddRequestHeadersW"); PF(BOOL, (WINAPI *i_adda))(void *, LPCSTR, DWORD, DWORD) = GET(m, "HttpAddRequestHeadersA"); PF(BOOL, (WINAPI *i_send))(void *, LPCWSTR, DWORD, void *, DWORD) = GET(m, "HttpSendRequestW"); PF(BOOL, (WINAPI *i_close))(void *) = GET(m, "InternetCloseHandle"); PF(BOOL, (WINAPI *i_query))(void *, DWORD, void *, DWORD *, DWORD *) = GET(m, "HttpQueryInfoW");
    if (!i_open || !(s = i_open(L"agent", 1, NULL, NULL, 0))) { INFO("setup", "no wininet"); return; }
    for (a = 0; a < 3; a++) for (i = 0; i < (int)(sizeof hd / sizeof *hd); i++) {
        u_short p; HANDLE t; void *c, *r; BOOL sd = FALSE; DWORD e1; LONGLONG q; DWORD e; char nb[200]; WCHAR back[200] = L""; DWORD bl = sizeof back, ix = 0;
        if (a && (i == 0 || i > 23) && i != 25) continue; if (!CASE("%s.%s", a == 0 ? "HttpAddRequestHeadersW" : a == 1 ? "HttpAddRequestHeadersA" : "HttpSendRequestW", hd[i].n)) continue;
        t = serve(&p, OKAY, NULL); c = i_conn(s, L"127.0.0.1", ntohs(p), NULL, NULL, 3, 0, 0); r = i_req(c, NULL, L"/p", NULL, NULL, NULL, 0x84000000 | 0x00080000 | 0x00200000, 0); CALL(1);
        if (hd[i].h && a == 0) CALL(i_add(r, hd[i].h, (DWORD)-1, 0xA0000000)); if (a == 1) { WideCharToMultiByte(1252, 0, hd[i].h, -1, nb, 200, NULL, NULL); CALL(i_adda(r, nb, (DWORD)-1, 0xA0000000)); } q = g_ret; e = g_err;
        if (a != 2) { memcpy(back, L"X-A", 8); if (!i_query(r, 0x80000000 | 65535, back, &bl, &ix)) wcscpy(back, L"-"); } sd = i_send(r, a == 2 ? hd[i].h : NULL, a == 2 ? (DWORD)-1 : 0, NULL, 0); e1 = sd ? 0 : GetLastError(); i_close(r); i_close(c); if (!sd) closesocket(W.l); if (WaitForSingleObject(t, 3000)) TerminateThread(t, 0);
        g_ret = q; g_err = e; { char bk[200]; int x; snprintf(bk, 200, "%ls", back); for (x = 0; bk[x]; x++) if (bk[x] < 32) bk[x] = '~'; ROW("send=%d/%lu HttpQueryInfo_before=[%s] wire=[%s]", sd, e1, bk, shown(p)); } if (sd) closesocket(W.l);
    }
    for (f = 0; f < 6; f++) for (a = 0; a < 2; a++) {
        u_short p; HANDLE t; void *c, *r; BOOL sd; LONGLONG q; DWORD e; if (!CASE("HttpAddRequestHeadersW.%s.%s", fl[f].n, a ? "header_is_there" : "header_is_new")) continue;
        t = serve(&p, OKAY, NULL); c = i_conn(s, L"127.0.0.1", ntohs(p), NULL, NULL, 3, 0, 0); r = i_req(c, NULL, L"/p", NULL, NULL, NULL, 0x84280000, 0); if (a) i_add(r, L"X-A: old ", (DWORD)-1, 0x20000000); CALL(i_add(r, L"X-A: new ", (DWORD)-1, fl[f].f)); q = g_ret; e = g_err;
        sd = i_send(r, NULL, 0, NULL, 0); i_close(r); i_close(c); if (!sd) closesocket(W.l); if (WaitForSingleObject(t, 3000)) TerminateThread(t, 0); g_ret = q; g_err = e; ROW("wire=[%s]", shown(p)); if (sd) closesocket(W.l);
    }
}

/* ==== sddl ==== */
static void grp_sddl2(int arg)
{
    static const WCHAR *const s[] = { L"D:(A;;0x1;;;WD)", L"D:(A;;0x2;;;WD)", L"D:(A;;0x10;;;WD)", L"D:(A;;0x100;;;WD)", L"D:(A;;0x1000;;;WD)", L"D:(A;;0x8000;;;WD)", L"D:(A;;0x100000;;;WD)", L"D:(A;;0x1f0001;;;WD)", L"D:(A;;0x120089;;;WD)", L"D:(A;;0x1200a9;;;WD)", L"D:(A;;0x1f01fe;;;WD)", L"D:(A;;0x2000000;;;WD)", L"D:(A;;0x90000000;;;WD)", L"D:(A;;0xffffffff;;;WD)", L"D:(A;;0;;;WD)",
        L"D:(A;;0x120100;;;WD)(A;;0x120100;;;BA)", L"D:(A;;0x120100;;;WD)(A;;0x120100;;;BA)(A;;0x120100;;;SY)", L"D:(A;;0x120100;;;WD)(A;;GA;;;BA)", L"D:(A;OICI;0x120100;;;WD)", L"D:P(A;;0x120100;;;WD)", L"O:BAG:SYD:(A;;0x120100;;;WD)", L"D:(A;;0x120100;;;S-1-5-21-1-2-3-1001)", L"S:(AU;SAFA;0x120100;;;WD)", L"S:(ML;;0x1;;;LW)", L"S:(ML;;NW;;;LW)", L"D:(A;;0x120100;;;WD)S:(AU;SAFA;0x120100;;;WD)", L"D:(OA;;0x120100;00000001-0002-0003-0400-000000000000;;WD)", L"D:(OA;;0x120100;00000001-0002-0003-0400-000000000000;00000002-0002-0003-0400-000000000000;WD)", L"D:(XA;;0x120100;;;WD;(Member_of {BA}))", L"D:(XA;;GA;;;WD;(Member_of {BA}))", L"O:BAG:SYD:PAI(A;OICI;0x1200a9;;;WD)(A;;0x1f01ff;;;BA)(A;;0x116;;;SY)" };
    int i; (void)arg;
    for (i = 0; i < (int)(sizeof s / sizeof *s); i++) {
        PSECURITY_DESCRIPTOR d = NULL; char *a = NULL; WCHAR *w = NULL; ULONG la = 0, lw = 0; SECURITY_INFORMATION all = 0x1F; if (!CASE("text_length.%02d_[%ls]", i, s[i])) continue; if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(s[i], 1, &d, NULL)) { SKIPROW("not_accepted"); continue; }
        CALL(ConvertSecurityDescriptorToStringSecurityDescriptorA(d, 1, all, &a, &la)); ConvertSecurityDescriptorToStringSecurityDescriptorW(d, 1, all, &w, &lw); ROW("A: length=%lu strlen=%d; W: length=%lu wcslen=%d; more than needed: A %d W %d; text=[%ls]", la, a ? (int)strlen(a) : -1, lw, w ? (int)wcslen(w) : -1, a ? (int)la - (int)strlen(a) - 1 : 0, w ? (int)lw - (int)wcslen(w) - 1 : 0, w ? w : L""); LocalFree(a); LocalFree(w); LocalFree(d);
    }
}

/* ==== event and port ==== */
static HANDLE p_go, p_wr; static int p_kind; static SOCKET p_s; static volatile LONG p_stop; static WCHAR p_file[MAX_PATH];
static DWORD WINAPI p_partner(void *p)
{
    int n = 0; DWORD w; (void)p;
    for (;;) { WaitForSingleObject(p_go, INFINITE); if (p_stop) return 0; if (p_kind == 0) send(p_s, "x", 1, 0); else if (p_kind == 1) WriteFile(p_wr, "x", 1, &w, NULL); else if (p_kind == 2) { HANDLE h; WCHAR f[MAX_PATH]; _snwprintf(f, MAX_PATH, L"%ls\\f%d", p_file, n++); h = CreateFileW(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); CloseHandle(h); } }
}
static void grp_port(int arg)
{
    static const char *const kn[] = { "WSARecv", "ReadFile_from_a_pipe", "ReadDirectoryChangesW", "ReadFile_from_a_file_NO_BUFFERING", "ConnectNamedPipe" }; int k, w, i; (void)arg; net();
    for (k = 0; k < 5; k++) for (w = 0; w < 2; w++) {
        HANDLE port, h = NULL, t, wt = NULL; SOCKET a = 0, b = 0; int n = k == 2 ? 400 : 1500, miss = 0, never = 0, none = 0; OVERLAPPED ov; static BYTE buf[8192]; BYTE *al = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_READWRITE); DWORD t0 = GetTickCount(); char cl[60];
        if (!CASE("%s.%s", kn[k], w ? "waiting_before_the_operation_ends" : "waiting_as_soon_as_it_is_started")) continue; if (w) { if (k == 3) { SKIPROW("same"); continue; } }
        port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1); p_kind = k; p_stop = 0; p_go = CreateEventW(NULL, FALSE, FALSE, NULL); memset(&ov, 0, sizeof ov);
        if (k == 0) { pair_(&a, &b); p_s = b; h = (HANDLE)a; } if (k == 1 || k == 4) { h = CreateNamedPipeW(L"\\\\.\\pipe\\q1440port", PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 4, 4096, 4096, 0, NULL); if (k == 1) p_wr = CreateFileW(L"\\\\.\\pipe\\q1440port", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); }
        if (k == 2) { path_in(p_file, L"dir"); CreateDirectoryW(p_file, NULL); h = CreateFileW(p_file, FILE_LIST_DIRECTORY, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED, NULL); } if (k == 3) { DWORD x; path_in(p_file, L"data"); h = CreateFileW(p_file, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, buf, 8192, &x, NULL); CloseHandle(h); h = CreateFileW(p_file, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED | FILE_FLAG_NO_BUFFERING, NULL); }
        CreateIoCompletionPort(h, port, 5, 0); t = k == 3 || k == 4 ? NULL : CreateThread(NULL, 0, p_partner, NULL, 0, NULL); (void)wt; ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (i = 0; i < n && GetTickCount() - t0 < 4000; i++) {
            DWORD got = 0, fl = 0; ULONG_PTR key; OVERLAPPED *o; WSABUF wb = { sizeof buf, (char *)buf }; HANDLE cl_ = NULL; ResetEvent(ov.hEvent);
            if (k == 0) WSARecv(a, &wb, 1, NULL, &fl, &ov, NULL); if (k == 1) ReadFile(h, buf, 1, NULL, &ov); if (k == 2) ReadDirectoryChangesW(h, buf, sizeof buf, FALSE, FILE_NOTIFY_CHANGE_FILE_NAME, NULL, &ov, NULL); if (k == 3) ReadFile(h, al, 4096, NULL, &ov); if (k == 4) { ConnectNamedPipe(h, &ov); }
            if (w) Sleep(i % 50 ? 0 : 1); if (t) SetEvent(p_go); if (k == 4) cl_ = CreateFileW(L"\\\\.\\pipe\\q1440port", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
            if (WaitForSingleObject(ov.hEvent, 2000)) { none++; break; }
            if (!GetQueuedCompletionStatus(port, &got, &key, &o, 0)) { miss++; if (!GetQueuedCompletionStatus(port, &got, &key, &o, 1000)) never++; }
            if (k == 4) { CloseHandle(cl_); DisconnectNamedPipe(h); } while (k == 2 && GetQueuedCompletionStatus(port, &got, &key, &o, 0)) {}
        }
        p_stop = 1; SetEvent(p_go); if (t) WaitForSingleObject(t, 1000); if (!miss) strcpy(cl, "always there"); else strcpy(cl, miss * 100 <= i ? "missing in at most 1 of 100" : "missing more often than 1 of 100");
        CALL(miss == 0); g_err = SEED; ROW("(1: the packet was in the port every time the event was seen) %s; came later=%s; no event=%d", cl, never ? "not always" : miss ? "yes" : "-", none); if (k) CloseHandle(h); else { closesocket(a); closesocket(b); } CloseHandle(port); if (p_wr) { CloseHandle(p_wr); p_wr = NULL; }
    }
}

/* ==== service classes ==== */
static void grp_class(int arg)
{
    static const char *const wn[] = { "before_WSAStartup", "after_WSAStartup", "after_WSACleanup" }, *const cn[] = { "good", "provider_NULL", "class_NULL", "length_NULL", "buffer_NULL_size_0", "all_unreadable", "provider_unknown" }; GUID dns = { 0x22059D40, 0x7E9E, 0x11CF, { 0xAE, 0x5A, 0x00, 0xAA, 0x00, 0xA7, 0x11, 0x2B } }, host = { 0x0002A800, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } }, none = { 1, 2, 3, { 4 } }; int w, c, a; WSADATA wd; (void)arg;
    for (w = 0; w < 3; w++) { if (w == 1) WSAStartup(0x202, &wd); if (w == 2) while (!WSACleanup()) {}
        for (a = 0; a < 2; a++) for (c = 0; c < 7; c++) {
            static BYTE b[2000]; DWORD l = sizeof b; GUID *p = &dns, *q = &host; DWORD *pl = &l; void *pb = b; if (!CASE("WSAGetServiceClassInfo%c.%s.%s", a ? 'W' : 'A', wn[w], cn[c])) continue; if (w && g_from > 1 && g_cur == g_from) { if (w == 1 || w == 2) WSAStartup(0x202, &wd); if (w == 2) WSACleanup(); }
            if (c == 1) p = NULL; if (c == 2) q = NULL; if (c == 3) pl = NULL; if (c == 4) { pb = NULL; l = 0; } if (c == 5) { p = q = (GUID *)0x1000; pl = (DWORD *)0x1000; } if (c == 6) p = &none;
            if (a) CALL(WSAGetServiceClassInfoW(p, q, pl, pb)); else CALL(WSAGetServiceClassInfoA(p, q, pl, pb)); ROW("length=%lu", l);
        } }
}
static const Group groups[] = { { "backlog", grp_backlog, 0, 0, 46000 }, { "wininet", grp_wininet, 0, 0, 30000 }, { "sddl", grp_sddl2, 0, 0, 8000 }, { "port", grp_port, 0, 0, 40000 }, { "class", grp_class, 0, 0, 8000 } };
int main(int argc, char **argv) { (void)main_162; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440own2"); }
