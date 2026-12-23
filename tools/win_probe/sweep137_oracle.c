/*
 * sweep137_oracle.c - suite "q1440last": what run 9 left open about DIB sections and cookies.
 * Frame and output: see q1440.h. Every host name goes to the server in this process; nothing leaves the machine.
 *   protect  last error of VirtualProtect and status of NtProtectVirtualMemory on the bits, next to ordinary memory
 *   range    a range that covers the bits and the memory beside them
 *   deleted  the bits after DeleteObject
 *   unmap    VirtualFree and UnmapViewOfFile on the bits while the bitmap lives, and what GDI does then
 *   total    the longest Cookie header (question 94)
 *   cookie   domain=localhost, and the domain in the file of ExportCookieFileW (question 91)
 */
#define COBJMACROS
#include "q1440.h"
#include "http1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#pragma comment(lib, "gdi32.lib")
#endif

/* ==== DIB sections: 64 KiB, one row is half a page ==== */
enum { DW = 512, DH = 32, BITS = DW * DH * 4 };
typedef LONG (WINAPI *npv_t)(HANDLE, void **, SIZE_T *, ULONG, ULONG *);
typedef LONG (WINAPI *nuv_t)(HANDLE, void *);
static npv_t nt_protect;
static nuv_t nt_unmap;
static const char *const g_kn[] = { "dib.private", "dib.pagefile_mapping", "dib.file_mapping", "dib.pagefile_execute_mapping", "own_view.pagefile_mapping", "own_view.file_mapping", "own_view.pagefile_execute_mapping", "VirtualAlloc" };
typedef struct { HANDLE f, m; HBITMAP bm; HDC dc; BYTE *bits; } Mem;
static BITMAPINFO g_bi;
static int make(Mem *q, int kind)
{
    WCHAR path[MAX_PATH];
    int sec = kind < 4 ? kind : kind - 3;
    memset(q, 0, sizeof *q);
    if (kind == 7) { q->bits = VirtualAlloc(NULL, BITS, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); return q->bits != NULL; }
    if (sec == 2) { q->f = CreateFileW(path_in(path, L"dib.bin"), GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); q->m = CreateFileMappingW(q->f, NULL, PAGE_READWRITE, 0, BITS, NULL); }
    else if (sec) q->m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, sec == 3 ? PAGE_EXECUTE_READWRITE : PAGE_READWRITE, 0, BITS, NULL);
    if (kind >= 4) q->bits = MapViewOfFile(q->m, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    else {
        q->bm = CreateDIBSection(NULL, &g_bi, DIB_RGB_COLORS, (void **)&q->bits, q->m, 0);
        q->dc = CreateCompatibleDC(NULL);
    }
    return q->bits != NULL;
}
static void unmake(Mem *q)
{
    if (q->dc) DeleteDC(q->dc);
    if (q->bm) DeleteObject(q->bm);
    if (q->m) CloseHandle(q->m);
    if (q->f) CloseHandle(q->f);
}
static void dib_start(void)
{
    nt_protect = (npv_t)GET(g_nt, "NtProtectVirtualMemory"); nt_unmap = (nuv_t)GET(g_nt, "NtUnmapViewOfSection");
    memset(&g_bi, 0, sizeof g_bi);
    g_bi.bmiHeader.biSize = sizeof g_bi.bmiHeader; g_bi.bmiHeader.biWidth = DW; g_bi.bmiHeader.biHeight = -DH; g_bi.bmiHeader.biPlanes = 1; g_bi.bmiHeader.biBitCount = 32;
}
static DWORD protection(const void *p)
{
    MEMORY_BASIC_INFORMATION mi;
    return VirtualQuery(p, &mi, sizeof mi) && mi.State == MEM_COMMIT ? mi.Protect : 0;
}
static const char *state(const void *p, char *out)
{
    MEMORY_BASIC_INFORMATION mi;
    memset(&mi, 0, sizeof mi);
    VirtualQuery(p, &mi, sizeof mi);
    sprintf(out, "%s,%s", mi.State == MEM_COMMIT ? "commit" : mi.State == MEM_RESERVE ? "reserve" : "free", mi.State == MEM_FREE ? "-" : mi.Type == MEM_PRIVATE ? "private" : mi.Type == MEM_MAPPED ? "mapped" : "image");
    return out;
}
static LONG nt_prot(void *at, SIZE_T n, DWORD prot, ULONG *old)
{
    void *a = at;
    SIZE_T s = n;
    return nt_protect((HANDLE)(LONG_PTR)-1, &a, &s, prot, old);
}
static void grp_protect(int arg)
{
    static const struct { const char *n; DWORD p; } pr[] = { { "READWRITE", PAGE_READWRITE }, { "READONLY", PAGE_READONLY }, { "NOACCESS", PAGE_NOACCESS }, { "READWRITE_GUARD", PAGE_READWRITE | PAGE_GUARD },
        { "EXECUTE_READ", PAGE_EXECUTE_READ }, { "EXECUTE_READWRITE", PAGE_EXECUTE_READWRITE }, { "WRITECOPY", PAGE_WRITECOPY }, { "READWRITE_NOCACHE", PAGE_READWRITE | PAGE_NOCACHE }, { "0", 0 }, { "READWRITE_READONLY", 6 } };
    int k, i, w;
    (void)arg;
    dib_start();
    for (k = 0; k < 8; k++) for (i = 0; i < (int)(sizeof pr / sizeof *pr); i++) for (w = 0; w < 2; w++) {
        Mem q;
        DWORD old = SEED, back, now;
        ULONG old2 = SEED;
        LONG st;
        BYTE *at;
        SIZE_T n = w ? 4096 : BITS;
        if (!CASE("%s.%s.%s", g_kn[k], pr[i].n, w ? "one_page" : "all")) continue;
        if (!make(&q, k)) { SKIPROW("no memory"); continue; }
        at = q.bits + (w ? 4 * 4096 : 0);
        st = nt_prot(at, n, pr[i].p, &old2); now = protection(at);
        VirtualProtect(at, n, PAGE_READWRITE, &back);
        CALL(VirtualProtect(at, n, pr[i].p, &old));
        ROW("old=%lX now=%lX NtProtectVirtualMemory=%08lX old=%lX now=%lX", old, protection(at), st, old2, now);
        VirtualProtect(at, n, PAGE_READWRITE, &back);
        unmake(&q);
    }
}
static void grp_range(int arg)
{
    static const char *const rn[] = { "page_before_and_first", "last_and_page_behind", "all_and_page_behind" };
    static const DWORD pv[] = { PAGE_READWRITE, PAGE_READONLY };
    int k, r, i;
    (void)arg;
    dib_start();
    for (k = 0; k < 8; k++) for (r = 0; r < 3; r++) for (i = 0; i < 2; i++) {
        Mem q;
        BYTE *a, *b, *at;
        SIZE_T n;
        DWORD old = SEED;
        ULONG old2 = SEED;
        LONG st;
        if (!CASE("%s.%s.%s", g_kn[k], rn[r], i ? "READONLY" : "READWRITE")) continue;
        if (!make(&q, k)) { SKIPROW("no memory"); continue; }
        a = VirtualAlloc(q.bits - 0x10000, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        b = VirtualAlloc(q.bits + BITS, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        at = r == 0 ? q.bits - 4096 : r == 1 ? q.bits + BITS - 4096 : q.bits;
        n = r == 2 ? BITS + 4096 : 8192;
        st = nt_prot(at, n, pv[i], &old2);
        CALL(VirtualProtect(at, n, pv[i], &old));
        ROW("neighbour=%d NtProtectVirtualMemory=%08lX protections: before=%lX first=%lX last=%lX behind=%lX", (r ? b : a) != NULL, st, protection(q.bits - 4096), protection(q.bits), protection(q.bits + BITS - 4096), protection(q.bits + BITS));
        unmake(&q);
        if (a) VirtualFree(a, 0, MEM_RELEASE);
        if (b) VirtualFree(b, 0, MEM_RELEASE);
    }
}
static void grp_deleted(int arg)
{
    int k, sel, i;
    (void)arg;
    dib_start();
    for (k = 0; k < 4; k++) for (sel = 0; sel < 2; sel++) for (i = 0; i < 2; i++) {
        Mem q;
        DWORD old = SEED;
        ULONG old2 = SEED;
        LONG st;
        int d;
        char s0[30], s1[30], own[90] = "";
        BYTE *v;
        if (!CASE("%s.%s.%s", g_kn[k], sel ? "selected" : "not_selected", i ? "READONLY" : "READWRITE")) continue;
        if (!make(&q, k)) { SKIPROW("no memory"); continue; }
        if (sel) SelectObject(q.dc, q.bm);
        state(q.bits, s0);
        d = DeleteObject(q.bm);
        state(q.bits, s1);
        st = nt_prot(q.bits, BITS, i ? PAGE_READONLY : PAGE_READWRITE, &old2);
        CALL(VirtualProtect(q.bits, BITS, i ? PAGE_READONLY : PAGE_READWRITE, &old));
        if (q.m && (v = MapViewOfFile(q.m, FILE_MAP_WRITE, 0, 0, 0)) != NULL) {       /* the program's own view of the same section */
            DWORD o2;
            BOOL r;
            SetLastError(SEED); r = VirtualProtect(v, BITS, PAGE_READONLY, &o2);
            snprintf(own, sizeof own, " own_view_READONLY=%d/%lX", r, r ? 0 : GetLastError());
            UnmapViewOfFile(v);
        }
        ROW("DeleteObject=%d bits: before=%s after=%s NtProtectVirtualMemory=%08lX%s", d, s0, s1, st, own);
        if (!sel) q.bm = NULL;
        unmake(&q);
    }
}
static char g_log[900];
static void note(const char *n)
{
    size_t u = strlen(g_log);
    snprintf(g_log + u, sizeof g_log - u, " %s=%lld", n, (long long)g_ret);
    u = strlen(g_log);
    if (g_exc) snprintf(g_log + u, sizeof g_log - u, "/exc:%08lX", g_exc);
    else if (g_err != SEED) snprintf(g_log + u, sizeof g_log - u, "/%lu", g_err);
}
#define DO(n, expr) do { CALL(expr); note(n); } while (0)
static void grp_unmap(int arg)
{
    static const char *const on[] = { "VirtualFree_RELEASE", "VirtualFree_DECOMMIT_all", "VirtualFree_DECOMMIT_one_page", "UnmapViewOfFile", "NtUnmapViewOfSection", "nothing" };
    static DWORD buf[DW * DH];
    DWORD *b2 = NULL;
    HDC dc2 = CreateCompatibleDC(NULL);
    int k, o, u;
    (void)arg;
    dib_start();
    SelectObject(dc2, CreateDIBSection(NULL, &g_bi, DIB_RGB_COLORS, (void **)&b2, NULL, 0));
    for (k = 0; k < 4; k++) for (o = 0; o < 6; o++) for (u = 0; u < 4; u++) {
        static const char *const un[] = { "only_the_call", "not_selected", "selected.new_memory_at_the_same_address", "selected" };
        Mem q;
        LONGLONG r;
        DWORD e, x;
        char s0[30], s1[30], s2[30];
        BYTE *fresh = NULL;
        DIBSECTION ds;
        HGDIOBJ was = NULL;
        if (o == 5 && u == 2) continue;
        if (!CASE("%s.%s.%s", g_kn[k], on[o], un[u])) continue;
        if (!make(&q, k)) { SKIPROW("no memory"); continue; }
        if (u != 1) was = SelectObject(q.dc, q.bm);
        memset(q.bits, 0x11, BITS); GdiFlush();
        switch (o) {
        case 0: CALL(VirtualFree(q.bits, 0, MEM_RELEASE)); break;
        case 1: CALL(VirtualFree(q.bits, BITS, MEM_DECOMMIT)); break;
        case 2: CALL(VirtualFree(q.bits + 4 * 4096, 4096, MEM_DECOMMIT)); break;
        case 3: CALL(UnmapViewOfFile(q.bits)); break;
        case 4: CALL((ULONG)nt_unmap((HANDLE)(LONG_PTR)-1, q.bits)); break;
        case 5: CALL(1); break;
        }
        r = g_ret; e = g_err; x = g_exc; g_log[0] = 0;
        state(q.bits, s0);
        if (!u) goto call_only;
        if (u == 2) { fresh = VirtualAlloc(q.bits, BITS, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); snprintf(g_log, sizeof g_log, " new_memory=%d", fresh != NULL); }
        if (u == 1) { DO("SelectObject", (was = SelectObject(q.dc, q.bm)) != NULL); }
        DO("SetPixel", SetPixel(q.dc, 5, 9, RGB(255, 255, 255)));
        DO("GetPixel", GetPixel(q.dc, 5, 9));
        DO("BitBlt_onto", BitBlt(q.dc, 0, 0, DW, DH, dc2, 0, 0, SRCCOPY));
        DO("BitBlt_from", BitBlt(dc2, 0, 0, DW, DH, q.dc, 0, 0, SRCCOPY));
        DO("TextOut", TextOutW(q.dc, 0, 0, L"q1440", 5));
        DO("GdiFlush", GdiFlush());
        if (was) SelectObject(q.dc, was);
        DO("GetDIBits", GetDIBits(dc2, q.bm, 0, DH, buf, &g_bi, DIB_RGB_COLORS));
        g_bi.bmiHeader.biHeight = -DH;
        memset(&ds, 0, sizeof ds);
        DO("GetObject", GetObjectW(q.bm, sizeof ds, &ds));
        snprintf(g_log + strlen(g_log), sizeof g_log - strlen(g_log), " bmBits_same=%d", ds.dsBm.bmBits == q.bits);
        if (fresh) { int i, d = 0; for (i = 0; i < BITS; i++) d |= fresh[i]; snprintf(g_log + strlen(g_log), sizeof g_log - strlen(g_log), " GDI_wrote_into_the_new_memory=%d", d != 0); }
call_only:
        if (was) SelectObject(q.dc, was);
        DO("DeleteObject", DeleteObject(q.bm)); q.bm = NULL;
        state(q.bits, s1);
        if (fresh) { VirtualFree(fresh, 0, MEM_RELEASE); }
        state(q.bits, s2);
        g_ret = r; g_err = e; g_exc = x;
        ROW("bits: now=%s after_DeleteObject=%s after_that=%s;%s", s0, s1, s2, g_log);
        unmake(&q);
    }
}

/* ==== cookies: the server of sweep126, with room for longer headers ==== */
static SOCKET g_big;
static char *g_head;                   /* the Set-Cookie line of the next answer, or NULL */
static char g_line[1000000];            /* the Cookie header of the last request */
static int g_lines;                     /* how many Cookie headers it had */
static DWORD WINAPI big_main(void *p)
{
    static char in[1100000];            /* one connection at a time */
    SOCKET s;
    (void)p;
    while ((s = accept(g_big, NULL, NULL)) != INVALID_SOCKET) {
        int n = 0, r;
        char *q, *e;
        size_t u = 0;
        in[0] = 0;
        while (n < (int)sizeof in - 1 && (r = recv(s, in + n, (int)sizeof in - 1 - n, 0)) > 0) { n += r; in[n] = 0; if (strstr(n - r > 3 ? in + n - r - 3 : in, "\r\n\r\n")) break; }
        g_line[0] = 0; g_lines = 0;
        for (q = in; (q = strstr(q, "\r\nCookie: ")) != NULL; q = e) {
            q += 10; e = strstr(q, "\r\n");
            if (!e || u + (size_t)(e - q) + 3 > sizeof g_line) break;
            if (u) { memcpy(g_line + u, "; ", 2); u += 2; }
            memcpy(g_line + u, q, (size_t)(e - q)); u += (size_t)(e - q); g_line[u] = 0; g_lines++;
        }
        q = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n";
        send(s, q, (int)strlen(q), 0);
        if (g_head) send(s, g_head, (int)strlen(g_head), 0);
        send(s, "\r\nok", 4, 0);
        shutdown(s, SD_SEND);
        recv(s, in, sizeof in, 0);
        closesocket(s);
    }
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
}
static int have(char *ranges, int n)        /* the cookies cNNN in the last header */
{
    int i, c = 0, from = -1;
    char k[8];
    ranges[0] = 0;
    for (i = 0; i <= n; i++) {
        snprintf(k, sizeof k, "c%03d=", i);
        if (i < n && strstr(g_line, k)) { c++; if (from < 0) from = i; continue; }
        if (from >= 0 && strlen(ranges) < 150) sprintf(ranges + strlen(ranges), "%s%d-%d", ranges[0] ? "," : "", from, i - 1);
        from = -1;
    }
    return c;
}
/* one more cookie before each request: the header grows until something gives way */
static void grp_total(int arg)
{
    static const char *const way[] = { "WinINet", "WinHTTP", "InternetSetCookieA" };
    static const int size[] = { 100, 1000, 4900 };
    char *head = malloc(20000), *v = malloc(20000);
    int w, i, k;
    (void)arg;
    net_start();
    for (w = 0; w < 3; w++) for (i = 0; i < 3; i++) {
        char host[40], rg[200], at[700] = "";
        int prev = 0, top = 0, top_k = 0, drops = 0, failed = 0, first_failed = 0;
        if (!CASE("%s.cookies_of_%d_bytes", way[w], size[i])) continue;      /* name + '=' + value */
        snprintf(host, sizeof host, "h%d%d.total.test", w, i);
        memset(v, 'v', (size_t)size[i]); v[size[i] - 5] = 0;
        g_ret = 1;
        for (k = 0; k < 150; k++) {
            int n, ok;
            if (w == 2) { char u[60]; sprintf(head, "c%03d=%s", k, v); snprintf(u, sizeof u, "http://%s/", host); g_ret &= InternetSetCookieA(u, NULL, head) != 0; g_head = NULL; }
            else { sprintf(head, "Set-Cookie: c%03d=%s\r\n", k, v); g_head = head; get(w, host, 0, 0, 0); g_head = NULL; }
            g_line[0] = 0; g_lines = 0;
            ok = get(w == 1, host, 0, 0, 0);
            if (!ok && !failed++) first_failed = k + 1;
            n = (int)strlen(g_line);
            if (n > top) { top = n; top_k = k + 1; }
            if ((n <= prev && !drops++) || k == 19 || k == 49 || k == 149)
                { int c = have(rg, 150); snprintf(at + strlen(at), sizeof at - strlen(at), "; after_%d: request=%d length=%d lines=%d cookies=%d (%s)", k + 1, ok, n, g_lines, c, rg); }
            prev = n;
        }
        g_err = SEED; g_exc = 0;
        ROW("longest=%d after_%d failed_requests=%d first=%d%s", top, top_k, failed, first_failed, at);
    }
}
static void show_cookie(const char *url, char *out)
{
    char b[400];
    DWORD n = sizeof b;
    BOOL r;
    SetLastError(SEED); r = InternetGetCookieA(url, NULL, b, &n);
    if (r) sprintf(out, "%.150s", b); else sprintf(out, "none/%lu", GetLastError());
}
static void grp_cookie(int arg)
{
    static const struct { const char *n, *url, *name, *data; } c[] = {
        { "localhost.domain_localhost", "http://localhost/", NULL, "g=1;domain=localhost" }, { "localhost.domain_dot_localhost", "http://localhost/", NULL, "h=1;domain=.localhost" }, { "localhost.no_domain", "http://localhost/", NULL, "i=1" },
        { "localhost.domain_localhost.named", "http://localhost/", "j", "1;domain=localhost" }, { "localhost.sub.domain_localhost", "http://a.localhost/", NULL, "k=1;domain=localhost" }, { "address.domain_same", "http://127.0.0.1/", NULL, "l=1;domain=127.0.0.1" },
        { "single_label.domain_same", "http://q1440pc/", NULL, "m=1;domain=q1440pc" },
        { "wave_1035.no_domain", "http://w1035.example/", "pc", "v1; expires=Fri, 01 Jan 2100 00:00:00 GMT" }, { "wave_1035.domain", "http://w1035d.example/", "pd", "v1; expires=Fri, 01 Jan 2100 00:00:00 GMT; domain=w1035d.example" },
        { "wave_1035.sub_no_domain", "http://a.w1035s.example/", "ps", "v1; expires=Fri, 01 Jan 2100 00:00:00 GMT" }, { "wave_1035.sub_domain_with_dot", "http://a.w1035t.example/", "pt", "v1; expires=Fri, 01 Jan 2100 00:00:00 GMT; domain=.w1035t.example" },
        { "wave_1035.year_2030", "http://w1035y.example/", "py", "v1; expires=Tue, 01 Jan 2030 00:00:00 GMT" }, { "wave_1035.session", "http://w1035n.example/", "pn", "v1" } };
    typedef BOOL (WINAPI *exp_t)(const WCHAR *, BOOL);
    exp_t export_file = (exp_t)GET(LoadLibraryW(L"wininet.dll"), (const char *)111 /* by ordinal only */);
    int i;
    (void)arg;
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        static char b[200000];
        WCHAR f[MAX_PATH];
        char now[200], sub[200], u[80], found[500] = "-", *l, *e, *host;
        LONGLONG r;
        DWORD er, x, n = 0;
        int ex = -1;
        if (!CASE("%s", c[i].n)) continue;
        CALL(InternetSetCookieA(c[i].url, c[i].name, c[i].data)); r = g_ret; er = g_err; x = g_exc;
        show_cookie(c[i].url, now);
        snprintf(u, sizeof u, "http://sub.%s", c[i].url + 7); show_cookie(u, sub);
        if (i > 6 && export_file) {
            HANDLE h;
            path_in(f, L"cookies.txt"); DeleteFileW(f);
            ex = export_file(f, FALSE);
            h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
            if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, sizeof b - 1, &n, NULL); CloseHandle(h); }
            b[n] = 0;
            snprintf(u, sizeof u, "%s", strstr(c[i].url, "w1035")); host = u; host[strlen(host) - 1] = 0;
            for (l = b; l && *l; l = e) {
                char *t;
                e = strchr(l, '\n'); if (e) *e++ = 0;
                if (!strstr(l, host)) continue;
                for (t = l; *t; t++) if (*t == '\t') *t = '|'; else if (*t == '\r') *t = 0;
                snprintf(found, sizeof found, "%.480s", l);
            }
        }
        g_ret = r; g_err = er; g_exc = x;
        if (i > 6) ROW("cookie_at_the_url=%s at_sub.=%s ExportCookieFileW=%d line=%s", now, sub, ex, found);
        else ROW("cookie_at_the_url=%s at_sub.=%s", now, sub);
    }
}
static const Group groups[] = {
    { "last_env", grp_env, 0, 0, 5000 },
    { "protect", grp_protect, 0, 0, 12000 },
    { "range", grp_range, 0, 0, 8000 },
    { "deleted", grp_deleted, 0, 0, 5000 },
    { "unmap", grp_unmap, 0, 0, 12000 },
    { "cookie", grp_cookie, 0, 0, 10000 },
    { "total", grp_total, 0, 0, 40000 },
};
int main(int argc, char **argv) { (void)ROWST; return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440last"); }
