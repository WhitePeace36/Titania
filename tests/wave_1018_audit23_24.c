/*
 * wave_1018_audit23_24: regression tests for Deep Audits #23 (GDI) and #24 (WinHTTP / WinINet).
 *   1. DeleteObject on an enhanced / old-style metafile DC frees it like DeleteDC: the pen it held is freed by
 *      its own DeleteObject (bug: the DC went through the plain object path, the pen stayed doomed, the recorder leaked).
 *   2. A deleted DC's SetMapperFlags / vSetPldc state does not survive into a DC that gets the same HDC value.
 *   3. CreatePolyPolygonRgn / GdiGradientFill read the counts and mesh indexes once (a racing thread changing
 *      them after the check over-read the host heap / the vertices).
 *   4. GetFontData reads exactly the asked window at an offset (no whole-file copy).
 *   5. SetDIBitsToDevice faulting on the program's bits (caught by a handler) leaves the DC's mapping as it was.
 *   6. Loopback HTTP/1.1 server: WinHttpSetCredentials(SERVER, BASIC) gets the 200 (bug: the libcurl challenge's
 *      401 was reported as final), a wrong password gets the final 401 with its body, NTLM credentials never go out
 *      as Basic, proxy credentials never become an Authorization header but reach a proxy as Proxy-Authorization,
 *      WinINet's InternetConnect credentials answer the challenge.
 *   7. WinINet requests ignoring certificate errors keep the session's cookies; a cookie over 4 KiB is sent
 *      (and replaces a short one of the same name) on the request's one Cookie line, also merged into the app's
 *      own Cookie header; a long cookie's path matches the full request path with a '/' boundary ("/login" goes
 *      to /login, "/a" to /a/x but not /ab/x, also not after a redirect there); CR/LF in a cookie is refused.
 */
#include <winsock2.h>
#include <windows.h>
#include <winhttp.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fflush(stdout); fails++; } } while (0)

/* ------------------------------------------------------------------ 1. metafile DCs */

static void test_metafile_dc_delete(void)
{
    for (int kind = 0; kind < 2; kind++) {
        HDC m = kind ? CreateMetaFileW(NULL) : CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        HPEN p = CreatePen(PS_SOLID, 1, RGB(1, 2, 3));
        HBRUSH b = CreateSolidBrush(RGB(4, 5, 6));
        CHECK(m && p && b);
        SelectObject(m, p); SelectObject(m, b);
        /* Windows 10.0.26100 (sweep118_win26100_x64.tsv and _x86.tsv, q1440.metafile.*.DeleteObject): an enhanced metafile's DC
         * goes, a Windows metafile's DC does not and keeps its type; CloseMetaFile ends it */
        SetLastError(0xdead);
        CHECK(DeleteObject(m) == !kind && GetLastError() == 0xdead);
        CHECK(GetObjectType(m) == (kind ? OBJ_METADC : 0));
        if (kind) CHECK(DeleteMetaFile(CloseMetaFile(m)));
        CHECK(DeleteObject(p) && GetObjectType(p) == 0);   /* freed now, not doomed forever */
        CHECK(DeleteObject(b) && GetObjectType(b) == 0);
    }
    DWORD before = GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS);
    for (int i = 0; i < 500; i++) {
        HDC m = CreateEnhMetaFileW(NULL, NULL, NULL, NULL);
        HPEN p = CreatePen(PS_SOLID, 1, 0);
        SelectObject(m, p);
        DeleteObject(m); DeleteObject(p);
    }
    CHECK(GetGuiResources(GetCurrentProcess(), GR_GDIOBJECTS) == before);
}

/* ------------------------------------------------------------------ 2. per-HDC side state */

static void test_hdc_reuse(void)
{
    typedef void *(WINAPI *pldc_get_t)(HDC);
    typedef void (WINAPI *pldc_set_t)(HDC, void *);
    HMODULE g = GetModuleHandleA("gdi32.dll");
    pldc_get_t pget = (pldc_get_t)GetProcAddress(g, "pldcGet");
    pldc_set_t pset = (pldc_set_t)GetProcAddress(g, "vSetPldc");
    static int marker;
    HDC first = CreateCompatibleDC(NULL);
    CHECK(first != NULL);
    CHECK(SetMapperFlags(first, 1) == 0 && SetMapperFlags(first, 1) == 1);
    if (pget && pset) pset(first, &marker);
    CHECK(DeleteDC(first));
    int reused = 0;
    for (int i = 0; i < 2000 && !reused; i++) {
        HDC h = CreateCompatibleDC(NULL);
        if (h == first) {
            reused = 1;
            CHECK(SetMapperFlags(h, 0) == 0);   /* a fresh DC, not the old one's flag */
            if (pget) CHECK(pget(h) == NULL);
        }
        DeleteDC(h);
    }
    if (!reused) printf("note: HDC value not reused, side-state check skipped\n");
}

/* ------------------------------------------------------------------ 3. read-once counts / mesh indexes */

static volatile LONG race_stop;
static volatile INT race_counts[2] = { 4, 4 };
static volatile ULONG race_mesh[2] = { 0, 1 };
static DWORD WINAPI race_thread(void *p)
{
    (void)p;
    for (unsigned i = 0; !race_stop; i++) {
        race_counts[0] = (i & 1) ? 0x7FFFFFF0 : 4;
        race_mesh[1] = (i & 1) ? 0x00FFFFFFu : 1;
    }
    return 0;
}

static void test_polypoly_gradient(void)
{
    POINT pts[8] = { { 0, 0 }, { 10, 0 }, { 10, 10 }, { 0, 10 }, { 20, 20 }, { 30, 20 }, { 30, 30 }, { 20, 30 } };
    INT counts[2] = { 4, 4 };
    HRGN r = CreatePolyPolygonRgn(pts, counts, 2, ALTERNATE);
    RECT box;
    CHECK(r && GetRgnBox(r, &box) && box.left == 0 && box.top == 0 && box.right == 30 && box.bottom == 30);
    CHECK(r && PtInRegion(r, 5, 5) && !PtInRegion(r, 15, 15) && PtInRegion(r, 25, 25));
    DeleteObject(r);
    INT bad[2] = { 4, -1 };
    SetLastError(0xdeadbeef);
    CHECK(!CreatePolyPolygonRgn(pts, bad, 2, ALTERNATE) && GetLastError() == ERROR_INVALID_PARAMETER);

    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 4, -1, 1, 32, BI_RGB } };
    void *px;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &px, NULL, 0);
    HGDIOBJ old = SelectObject(dc, bm);
    /* the two vertices end a page, the next one is inaccessible: an index read again after the check faults */
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD op;
    CHECK(pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &op));
    TRIVERTEX *v = (TRIVERTEX *)(pg + 0x1000 - 2 * sizeof(TRIVERTEX));
    v[0] = (TRIVERTEX){ 0, 0, 0xFF00, 0, 0, 0 };
    v[1] = (TRIVERTEX){ 4, 1, 0, 0, 0xFF00, 0 };
    GRADIENT_RECT gr = { 0, 1 };
    CHECK(GdiGradientFill(dc, v, 2, &gr, 1, GRADIENT_FILL_RECT_H));
    CHECK(GetPixel(dc, 0, 0) == RGB(255, 0, 0));
    CHECK(GetBValue(GetPixel(dc, 3, 0)) > GetRValue(GetPixel(dc, 3, 0)));
    GRADIENT_RECT past = { 0, 2 };
    CHECK(!GdiGradientFill(dc, v, 2, &past, 1, GRADIENT_FILL_RECT_H));
    CHECK(!GdiGradientFill(dc, v, 2, pg + 0x1000, 1, GRADIENT_FILL_RECT_H));   /* unreadable mesh: fails */

    race_stop = 0;
    HANDLE th = CreateThread(NULL, 0, race_thread, NULL, 0, NULL);
    CHECK(th != NULL);
    for (int i = 0; i < 20000; i++) {
        HRGN rr = CreatePolyPolygonRgn(pts, (const INT *)race_counts, 2, ALTERNATE);
        if (rr) DeleteObject(rr);
        GdiGradientFill(dc, v, 2, (void *)race_mesh, 1, GRADIENT_FILL_RECT_H);
    }
    race_stop = 1;
    WaitForSingleObject(th, INFINITE);
    CloseHandle(th);
    SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 4. GetFontData at an offset */

static void test_font_data(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = CreateFontA(-16, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, "Arial");
    HGDIOBJ old = SelectObject(dc, f);
    const DWORD head = 0x64616568;   /* 'head' */
    BYTE all[54], part[16];
    if (GetFontData(dc, head, 0, NULL, 0) != 54) { printf("note: no TrueType 'head' table, GetFontData skipped\n"); goto done; }
    CHECK(GetFontData(dc, head, 0, all, sizeof all) == 54);
    CHECK(GetFontData(dc, head, 12, part, 4) == 4 && !memcmp(part, all + 12, 4));
    CHECK(part[0] == 0x5F && part[1] == 0x0F && part[2] == 0x3C && part[3] == 0xF5);   /* magicNumber */
    CHECK(GetFontData(dc, head, 4, NULL, 0) == 50);
    CHECK(GetFontData(dc, head, 50, part, 16) == 4 && !memcmp(part, all + 50, 4));   /* clamped to the table */
    CHECK(GetFontData(dc, head, 55, part, 4) == GDI_ERROR);
    BYTE file[12], file4[4];
    DWORD size = GetFontData(dc, 0, 0, NULL, 0);
    CHECK(size != GDI_ERROR && size > 12);
    CHECK(GetFontData(dc, 0, 0, file, 12) == 12 && GetFontData(dc, 0, 4, file4, 4) == 4 && !memcmp(file4, file + 4, 4));
    CHECK(GetFontData(dc, 0, size - 2, part, 16) == 2);
done:
    SelectObject(dc, old); DeleteObject(f); DeleteDC(dc);
}

/* ------------------------------------------------------------------ 5. SetDIBitsToDevice fault keeps the mapping */

static jmp_buf av_jb;
static volatile LONG av_armed, av_hit;
static LONG WINAPI av_veh(EXCEPTION_POINTERS *ep)
{
    if (!av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    av_armed = 0; av_hit = 1;
    longjmp(av_jb, 1);
}

static void test_setdibits_fault(void)
{
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 8, -8, 1, 32, BI_RGB } };
    void *px;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &px, NULL, 0);
    HGDIOBJ old = SelectObject(dc, bm);
    SetViewportOrgEx(dc, 3, 5, NULL);
    SetWindowOrgEx(dc, 1, 2, NULL);
    BYTE *pg = (BYTE *)VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    DWORD op;
    CHECK(pg && VirtualProtect(pg + 0x1000, 0x1000, PAGE_NOACCESS, &op));
    BITMAPINFO src = { { sizeof(BITMAPINFOHEADER), 8, 8, 1, 32, BI_RGB } };
    const BYTE *bits = pg + 0x1000 - 64;   /* two of eight 32-byte rows readable */
    void *veh = AddVectoredExceptionHandler(1, av_veh);
    av_hit = 0;
    if (!setjmp(av_jb)) {
        av_armed = 1;
        SetDIBitsToDevice(dc, 0, 0, 8, 8, 0, 0, 0, 8, bits, &src, DIB_RGB_COLORS);
        av_armed = 0;
    }
    RemoveVectoredExceptionHandler(veh);
    if (!av_hit) printf("note: SetDIBitsToDevice did not fault on the short buffer\n");
    POINT vp, wo;
    CHECK(GetViewportOrgEx(dc, &vp) && vp.x == 3 && vp.y == 5);
    CHECK(GetWindowOrgEx(dc, &wo) && wo.x == 1 && wo.y == 2);
    /* the DC still maps: a pixel at logical (1,2) lands at device (3,5) */
    CHECK(SetPixel(dc, 1, 2, RGB(9, 8, 7)) != (COLORREF)-1);
    SetViewportOrgEx(dc, 0, 0, NULL); SetWindowOrgEx(dc, 0, 0, NULL);
    CHECK(GetPixel(dc, 3, 5) == RGB(9, 8, 7));
    SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);
    VirtualFree(pg, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ loopback HTTP/1.1 server */

#define LOG_MAX 64
static CRITICAL_SECTION log_cs;
static char req_log[LOG_MAX][16384];
static int req_n;
static SOCKET lsock = INVALID_SOCKET;
static int port;
static volatile LONG srv_stop;

static int log_mark(void) { EnterCriticalSection(&log_cs); int n = req_n; LeaveCriticalSection(&log_cs); return n; }
/* how many requests logged since `from` contain `needle` (case-sensitive, header lines start with "\r\n") */
static int log_count(int from, const char *needle)
{
    int c = 0;
    EnterCriticalSection(&log_cs);
    for (int i = from; i < req_n && i < LOG_MAX; i++) if (strstr(req_log[i], needle)) c++;
    LeaveCriticalSection(&log_cs);
    return c;
}

static void respond(SOCKET c, int code, const char *text, const char *extra, const char *body)
{
    char head[512];
    int bl = (int)strlen(body);
    int hl = snprintf(head, sizeof head, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\nConnection: close\r\n%s\r\n", code, text, bl, extra);
    send(c, head, hl, 0);
    if (bl) send(c, body, bl, 0);
}

static void serve(SOCKET c)
{
    static char buf[32768];
    static char body[32768];
    int n = 0;
    while (n < (int)sizeof buf - 1) {
        int k = recv(c, buf + n, (int)sizeof buf - 1 - n, 0);
        if (k <= 0) return;
        n += k; buf[n] = 0;
        if (strstr(buf, "\r\n\r\n")) break;
    }
    EnterCriticalSection(&log_cs);
    if (req_n < LOG_MAX) {
        size_t k = (size_t)n < sizeof req_log[0] - 1 ? (size_t)n : sizeof req_log[0] - 1;
        memcpy(req_log[req_n], buf, k); req_log[req_n][k] = 0;
    }
    req_n++;
    LeaveCriticalSection(&log_cs);
    if (!strncmp(buf, "GET http://", 11)) {   /* as a proxy: Basic u:p wanted */
        if (strstr(buf, "\r\nProxy-Authorization: Basic dTpw\r\n")) respond(c, 200, "OK", "", "proxied");
        else respond(c, 407, "Proxy Authentication Required", "Proxy-Authenticate: Basic realm=\"p\"\r\n", "need proxy");
    } else if (!strncmp(buf, "GET /basic ", 11)) {
        if (strstr(buf, "\r\nAuthorization: Basic dTpw\r\n")) respond(c, 200, "OK", "", "secret");
        else respond(c, 401, "Unauthorized", "WWW-Authenticate: Basic realm=\"t\"\r\n", "denied");
    } else if (!strncmp(buf, "GET /setcookie ", 15)) {
        respond(c, 200, "OK", "Set-Cookie: lax=42; Path=/\r\n", "ok");
    } else if (!strncmp(buf, "GET /a/redir ", 13)) {
        respond(c, 302, "Found", "Location: /ab/x\r\n", "");
    } else if (!strncmp(buf, "GET /cookie ", 12) || !strncmp(buf, "GET /login ", 11) || !strncmp(buf, "GET /a", 6)) {   /* every Cookie line, '|' between them */
        body[0] = 0;
        for (const char *p = strstr(buf, "\r\nCookie: "); p; p = strstr(p + 2, "\r\nCookie: ")) {
            const char *e = strstr(p + 2, "\r\n");
            size_t l = strlen(body), k = (size_t)(e - (p + 10));
            if (l + k + 2 >= sizeof body) break;
            if (l) strcat(body, "|");
            strncat(body, p + 10, k);
        }
        respond(c, 200, "OK", "", body);
    } else respond(c, 404, "Not Found", "", "");
}

static DWORD WINAPI srv_thread(void *p)
{
    (void)p;
    for (;;) {
        SOCKET c = accept(lsock, NULL, NULL);
        if (c == INVALID_SOCKET || srv_stop) { if (c != INVALID_SOCKET) closesocket(c); return 0; }
        serve(c);
        shutdown(c, SD_SEND);
        closesocket(c);
    }
}

static HANDLE srv_start(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    InitializeCriticalSection(&log_cs);
    lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa;
    if (lsock == INVALID_SOCKET || bind(lsock, (struct sockaddr *)&sa, sizeof sa) || listen(lsock, 8) ||
        getsockname(lsock, (struct sockaddr *)&sa, &sl)) return NULL;
    port = ntohs(sa.sin_port);
    return CreateThread(NULL, 0, srv_thread, NULL, 0, NULL);
}

static void srv_stop_join(HANDLE th)
{
    srv_stop = 1;
    SOCKET w = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);   /* wake accept */
    struct sockaddr_in sa = { AF_INET };
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK); sa.sin_port = htons((u_short)port);
    connect(w, (struct sockaddr *)&sa, sizeof sa);
    closesocket(w);
    WaitForSingleObject(th, 5000);
    closesocket(lsock);
    CloseHandle(th);
}

/* ------------------------------------------------------------------ 6. WinHTTP / WinINet authentication */

static DWORD wh_status(HINTERNET r)
{
    DWORD st = 0, sz = sizeof st;
    WinHttpQueryHeaders(r, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &st, &sz, NULL);
    return st;
}
static void wh_body(HINTERNET r, char *out, DWORD cap)
{
    DWORD n = 0, k;
    while (n + 1 < cap && WinHttpReadData(r, out + n, cap - 1 - n, &k) && k) n += k;
    out[n] = 0;
}
static BOOL wh_send(HINTERNET r) { return WinHttpSendRequest(r, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(r, NULL); }

static void test_winhttp_auth(void)
{
    char body[256];
    HINTERNET ses = WinHttpOpen(L"wave1018", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", (INTERNET_PORT)port, 0);
    CHECK(ses && con);

    /* the usual loop: 401, the scheme, credentials, the same request again -> 200 */
    HINTERNET r = WinHttpOpenRequest(con, L"GET", L"/basic", NULL, NULL, NULL, 0);
    CHECK(r && wh_send(r) && wh_status(r) == 401);
    DWORD sup = 0, first = 0, tgt = 9;
    CHECK(WinHttpQueryAuthSchemes(r, &sup, &first, &tgt) && sup == WINHTTP_AUTH_SCHEME_BASIC && tgt == WINHTTP_AUTH_TARGET_SERVER);
    SetLastError(0xdeadbeef);
    CHECK(WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"u", L"p", NULL));
    CHECK(GetLastError() == ERROR_SUCCESS);
    CHECK(wh_send(r) && wh_status(r) == 200);
    wh_body(r, body, sizeof body);
    CHECK(!strcmp(body, "secret"));
    /* a wrong password: the final 401 and its body */
    CHECK(WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"u", L"wrong", NULL));
    CHECK(wh_send(r) && wh_status(r) == 401);
    wh_body(r, body, sizeof body);
    CHECK(!strcmp(body, "denied"));
    WinHttpCloseHandle(r);

    /* NTLM credentials never go out as Basic, whatever the server offers */
    int mark = log_mark();
    r = WinHttpOpenRequest(con, L"GET", L"/basic", NULL, NULL, NULL, 0);
    CHECK(r && WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_NTLM, L"u", L"p", NULL));
    CHECK(wh_send(r) && wh_status(r) == 401);
    CHECK(log_mark() > mark && log_count(mark, "\r\nAuthorization: Basic") == 0);
    WinHttpCloseHandle(r);

    /* proxy credentials are not the server's */
    mark = log_mark();
    r = WinHttpOpenRequest(con, L"GET", L"/basic", NULL, NULL, NULL, 0);
    CHECK(r && WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, L"u", L"p", NULL));
    CHECK(wh_send(r) && wh_status(r) == 401);
    CHECK(log_mark() > mark && log_count(mark, "\r\nAuthorization:") == 0);
    WinHttpCloseHandle(r);

    /* misuse */
    r = WinHttpOpenRequest(con, L"GET", L"/basic", NULL, NULL, NULL, 0);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, 3, L"u", L"p", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"u", NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_DIGEST, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSetCredentials(r, 2, WINHTTP_AUTH_SCHEME_BASIC, L"u", L"p", NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_NEGOTIATE, NULL, NULL, NULL) && GetLastError() == ERROR_SUCCESS);
    CHECK(!WinHttpSetCredentials(con, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"u", L"p", NULL));
    WinHttpCloseHandle(r);
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);

    /* through a proxy (the loopback server): Proxy-Authorization, never Authorization */
    WCHAR proxy[64];
    swprintf(proxy, 64, L"127.0.0.1:%d", port);
    ses = WinHttpOpen(L"wave1018", WINHTTP_ACCESS_TYPE_NAMED_PROXY, proxy, WINHTTP_NO_PROXY_BYPASS, 0);
    con = WinHttpConnect(ses, L"proxied.invalid", 80, 0);
    r = WinHttpOpenRequest(con, L"GET", L"/x", NULL, NULL, NULL, 0);
    CHECK(r && wh_send(r) && wh_status(r) == 407);
    mark = log_mark();
    CHECK(WinHttpSetCredentials(r, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, L"u", L"p", NULL));
    CHECK(wh_send(r) && wh_status(r) == 200);
    wh_body(r, body, sizeof body);
    CHECK(!strcmp(body, "proxied"));
    CHECK(log_count(mark, "\r\nAuthorization:") == 0);
    WinHttpCloseHandle(r); WinHttpCloseHandle(con); WinHttpCloseHandle(ses);
}

/* wininet.h and winhttp.h do not build together: the WinINet imports used here */
#define INTERNET_OPEN_TYPE_DIRECT 1
#define INTERNET_SERVICE_HTTP 3
#define INTERNET_FLAG_RELOAD 0x80000000u
#define INTERNET_FLAG_IGNORE_CERT_CN_INVALID 0x00001000u
#define INTERNET_FLAG_IGNORE_CERT_DATE_INVALID 0x00002000u
#define HTTP_QUERY_STATUS_CODE 19
#define HTTP_QUERY_FLAG_NUMBER 0x20000000u
HINTERNET WINAPI InternetOpenA(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
HINTERNET WINAPI InternetConnectA(HINTERNET, LPCSTR, INTERNET_PORT, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
HINTERNET WINAPI HttpOpenRequestA(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
BOOL WINAPI HttpSendRequestA(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
BOOL WINAPI HttpQueryInfoA(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
BOOL WINAPI InternetReadFile(HINTERNET, LPVOID, DWORD, LPDWORD);
BOOL WINAPI InternetCloseHandle(HINTERNET);
BOOL WINAPI InternetSetCookieA(LPCSTR, LPCSTR, LPCSTR);
BOOL WINAPI InternetGetCookieA(LPCSTR, LPCSTR, LPSTR, LPDWORD);

static DWORD inet_status(HINTERNET q)
{
    DWORD st = 0, sz = sizeof st;
    HttpQueryInfoA(q, HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER, &st, &sz, NULL);
    return st;
}
static void inet_body(HINTERNET q, char *out, DWORD cap)
{
    DWORD n = 0, k;
    while (n + 1 < cap && InternetReadFile(q, out + n, cap - 1 - n, &k) && k) n += k;
    out[n] = 0;
}

static void test_wininet(void)
{
    static char body[16384];
    HINTERNET in = InternetOpenA("wave1018", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    HINTERNET c = InternetConnectA(in, "127.0.0.1", (INTERNET_PORT)port, "u", "p", INTERNET_SERVICE_HTTP, 0, 0);
    HINTERNET q = HttpOpenRequestA(c, "GET", "/basic", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    CHECK(q && HttpSendRequestA(q, NULL, 0, NULL, 0) && inet_status(q) == 200);
    inet_body(q, body, sizeof body);
    CHECK(!strcmp(body, "secret"));
    InternetCloseHandle(q); InternetCloseHandle(c);

    /* certificate errors ignored (the flags mean nothing for http): the session's cookies still apply */
    const DWORD lax = INTERNET_FLAG_RELOAD | INTERNET_FLAG_IGNORE_CERT_CN_INVALID | INTERNET_FLAG_IGNORE_CERT_DATE_INVALID;
    c = InternetConnectA(in, "127.0.0.1", (INTERNET_PORT)port, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
    q = HttpOpenRequestA(c, "GET", "/setcookie", NULL, NULL, NULL, lax, 0);
    CHECK(q && HttpSendRequestA(q, NULL, 0, NULL, 0) && inet_status(q) == 200);
    InternetCloseHandle(q);
    q = HttpOpenRequestA(c, "GET", "/cookie", NULL, NULL, NULL, lax, 0);
    CHECK(q && HttpSendRequestA(q, NULL, 0, NULL, 0) && inet_status(q) == 200);
    inet_body(q, body, sizeof body);
    CHECK(strstr(body, "lax=42") != NULL);
    InternetCloseHandle(q);
    char url[64], got[256];
    DWORD gl = sizeof got;
    snprintf(url, sizeof url, "http://127.0.0.1:%d/", port);
    CHECK(InternetGetCookieA(url, NULL, got, &gl) && strstr(got, "lax=42"));

    /* a cookie over 4 KiB replaces a short one and goes out on the wire */
    static char big[4401];
    memset(big, 'A', 4400); big[4400] = 0;
    CHECK(InternetSetCookieA(url, "big", "short"));
    CHECK(InternetSetCookieA(url, "big", big));
    q = HttpOpenRequestA(c, "GET", "/cookie", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    CHECK(q && HttpSendRequestA(q, NULL, 0, NULL, 0) && inet_status(q) == 200);
    inet_body(q, body, sizeof body);
    char *at = strstr(body, "big=");
    CHECK(at && strspn(at + 4, "A") == 4400);
    CHECK(!strstr(body, "big=short"));
    CHECK(strstr(body, "lax=42") != NULL);
    CHECK(!strchr(body, '|'));   /* one Cookie line, not the jar's and a second one */
    InternetCloseHandle(q);
    /* the app's own Cookie header takes the long cookies */
    q = HttpOpenRequestA(c, "GET", "/cookie", NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
    CHECK(q && HttpSendRequestA(q, "Cookie: app=1\r\n", (DWORD)-1, NULL, 0) && inet_status(q) == 200);
    inet_body(q, body, sizeof body);
    at = strstr(body, "app=1; big=");
    CHECK(at && strspn(at + 11, "A") == 4400);
    InternetCloseHandle(q);

    /* long cookie paths: the full request path, '/' boundary */
    static char mid[3901];
    memset(mid, 'B', 3900); mid[3900] = 0;
    char u2[64], d2[4000];
    snprintf(u2, sizeof u2, "http://127.0.0.1:%d/login", port);
    snprintf(d2, sizeof d2, "%s; path=/login", mid);
    CHECK(InternetSetCookieA(u2, "tok", d2));
    snprintf(u2, sizeof u2, "http://127.0.0.1:%d/a", port);
    snprintf(d2, sizeof d2, "%s; path=/a", mid);
    CHECK(InternetSetCookieA(u2, "pa", d2));
    static const struct { const char *path; int tok, pa; } want[] = {
        { "/login", 1, 0 }, { "/cookie", 0, 0 }, { "/a", 0, 1 }, { "/a/x", 0, 1 }, { "/ab/x", 0, 0 }, { "/a/redir", 0, 0 },
    };
    for (size_t i = 0; i < sizeof want / sizeof want[0]; i++) {
        q = HttpOpenRequestA(c, "GET", want[i].path, NULL, NULL, NULL, INTERNET_FLAG_RELOAD, 0);
        CHECK(q && HttpSendRequestA(q, NULL, 0, NULL, 0) && inet_status(q) == 200);
        inet_body(q, body, sizeof body);
        if (!!strstr(body, "tok=BBB") != want[i].tok || !!strstr(body, "pa=BBB") != want[i].pa || !strstr(body, "big=AAA") || strchr(body, '|')) {
            printf("FAIL: long cookie path %s: %.60s\n", want[i].path, body); fails++;
        }
        InternetCloseHandle(q);
    }

    /* CR/LF would split the request line: refused */
    SetLastError(0xdeadbeef);
    CHECK(!InternetSetCookieA(url, "crlf", "x\r\nX-Injected: 1") && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!InternetSetCookieA(url, "a\nb", "1") && GetLastError() == ERROR_INVALID_PARAMETER);
    InternetCloseHandle(c); InternetCloseHandle(in);
}

int main(int argc, char **argv)   /* "http": only the server half */
{
    if (argc < 2 || strcmp(argv[1], "http")) {
        test_metafile_dc_delete();
        test_hdc_reuse();
        test_polypoly_gradient();
        test_font_data();
        test_setdibits_fault();
    }
    HANDLE th = srv_start();
    CHECK(th != NULL);
    if (th) {
        test_winhttp_auth();
        test_wininet();
        srv_stop_join(th);
    }
    printf(fails ? "WAVE_1018 FAIL (%d)\n" : "WAVE_1018 OK\n", fails);
    return fails != 0;
}
