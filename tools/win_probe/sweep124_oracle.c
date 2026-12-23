/*
 * sweep124_oracle.c - suite "q1440cookie": question 81 of wave 1440. Frame and output: see q1440.h.
 * Every name goes to the server in this process, which is set as the proxy; nothing is resolved and nothing leaves the machine.
 *   suffix   Set-Cookie and InternetSetCookie with a public suffix as the domain
 *   age      Max-Age: 0, negative, not a number, together with Expires
 *   secure   Secure cookies over plain http; __Host- and __Secure- names
 *   import   the "subdomains too" column of ImportCookieFile
 */
#define COBJMACROS
#include "q1440.h"
#include "http1440.h"
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wininet.lib")
#endif

static void net_start(void)
{
    WCHAR proxy[40];
    char pa[40];
    server();
    winhttp();
    _snwprintf(proxy, 40, L"127.0.0.1:%d", g_port); snprintf(pa, sizeof pa, "127.0.0.1:%d", g_port);
    g_ises = InternetOpenA("q1440", INTERNET_OPEN_TYPE_PROXY, pa, NULL, 0);
    g_ses = h_open ? h_open(L"q1440", 3 /* WINHTTP_ACCESS_TYPE_NAMED_PROXY */, proxy, NULL, 0) : NULL;
}
/* the value of cookie `name` that `host` gets; "-": none, "!": no answer */
static const char *sent(int http, const char *host, const char *name)
{
    static char v[40];
    char key[80], *p;
    int n = 0;
    if (!get(http, host, 2, 0, 0)) return "!";
    snprintf(key, sizeof key, "%s=", name);
    p = strstr(g_got[2], key);
    if (!p) return strstr(g_got[2], name) ? "name_only" : "-";
    for (p += strlen(key); *p && *p != ';' && n < 30; p++) v[n++] = *p;
    v[n] = 0;
    return n ? v : "empty";
}
static const char *stored(const char *scheme, const char *host, const char *name)
{
    static char got[2][2000];
    static int k;
    char u[90];
    DWORD n = sizeof got[0];
    k = !k;
    got[k][0] = 0;
    snprintf(u, sizeof u, "%s://%s/", scheme, host);
    InternetGetCookieExA(u, NULL, got[k], &n, INTERNET_COOKIE_HTTPONLY, NULL);
    return strstr(got[k], name) ? "yes" : "no";
}
enum { IE_HEADER, HTTP_HEADER, IE_API, IE_API_EX };
static const char *const g_way[] = { "WinINet.header", "WinHTTP.header", "InternetSetCookieA", "InternetSetCookieExA" };
static void set_cookie(int way, const char *host, const char *line)
{
    char u[90];
    snprintf(u, sizeof u, "http://%s/", host);
    if (way == IE_API) { CALL(InternetSetCookieA(u, NULL, line)); return; }
    if (way == IE_API_EX) { CALL(InternetSetCookieExA(u, NULL, line, 0, 0)); return; }
    g_setcookie[1] = line;
    CALL(get(way == HTTP_HEADER, host, 1, 1, 0));
    g_err = SEED;
}

static void grp_suffix(int arg)
{
    static const struct { const char *host, *attr, *to[4]; } c[] = {
        { "user.github.io", "; domain=github.io", { "user.github.io", "other.github.io", "github.io", NULL } },
        { "user.github.io", "; domain=.github.io", { "user.github.io", "other.github.io", "github.io", NULL } },
        { "user.github.io", "", { "user.github.io", "a.user.github.io", "other.github.io", "github.io" } },
        { "github.io", "; domain=github.io", { "github.io", "user.github.io", NULL, NULL } },
        { "github.io", "", { "github.io", "user.github.io", NULL, NULL } },
        { "www.example.co.uk", "; domain=co.uk", { "www.example.co.uk", "other.co.uk", "co.uk", NULL } },
        { "www.example.co.uk", "; domain=.co.uk", { "www.example.co.uk", "other.co.uk", "co.uk", NULL } },
        { "www.example.co.uk", "; domain=example.co.uk", { "www.example.co.uk", "a.example.co.uk", "example.co.uk", "other.co.uk" } },
        { "co.uk", "; domain=co.uk", { "co.uk", "other.co.uk", NULL, NULL } },
        { "co.uk", "", { "co.uk", "other.co.uk", NULL, NULL } },
        { "x.blogspot.com", "; domain=blogspot.com", { "x.blogspot.com", "y.blogspot.com", "blogspot.com", NULL } },
        { "x.appspot.com", "; domain=appspot.com", { "x.appspot.com", "y.appspot.com", "appspot.com", NULL } },
        { "x.herokuapp.com", "; domain=herokuapp.com", { "x.herokuapp.com", "y.herokuapp.com", "herokuapp.com", NULL } },
        { "x.s3.amazonaws.com", "; domain=s3.amazonaws.com", { "x.s3.amazonaws.com", "y.s3.amazonaws.com", NULL, NULL } },
        { "x.pages.dev", "; domain=pages.dev", { "x.pages.dev", "y.pages.dev", NULL, NULL } },
        { "www.example.com.au", "; domain=com.au", { "www.example.com.au", "other.com.au", NULL, NULL } },
        { "www.example.org.uk", "; domain=org.uk", { "www.example.org.uk", "other.org.uk", NULL, NULL } },
        { "www.example.com", "; domain=com", { "www.example.com", "other.com", NULL, NULL } },
        { "www.x.test", "; domain=test", { "www.x.test", "other.test", NULL, NULL } },
        { "a.b.kawasaki.jp", "; domain=b.kawasaki.jp", { "a.b.kawasaki.jp", "c.b.kawasaki.jp", NULL, NULL } },
        { "www.city.kawasaki.jp", "; domain=city.kawasaki.jp", { "www.city.kawasaki.jp", "a.city.kawasaki.jp", NULL, NULL } },
        { "a.b.ck", "; domain=b.ck", { "a.b.ck", "c.b.ck", NULL, NULL } },
        { "user.GitHub.IO", "; domain=GITHUB.io", { "user.github.io", "other.github.io", NULL, NULL } },
        { "a.user.github.io", "; domain=github.io", { "a.user.github.io", "user.github.io", "other.github.io", NULL } },
    };
    int w, i, k;
    (void)arg;
    net_start();
    for (i = 0; i < (int)(sizeof c / sizeof *c); i++) for (w = 0; w < 4; w++) {
        char name[16], line[100], log[300] = "";
        LONGLONG r;
        DWORD e, x;
        if (!CASE("%s.from_%s.%s", g_way[w], c[i].host, c[i].attr[0] ? c[i].attr + 2 : "no_domain")) continue;
        snprintf(name, sizeof name, "s%c%d", 'a' + i, w);
        snprintf(line, sizeof line, "%s=1%s", name, c[i].attr);
        set_cookie(w, c[i].host, line);
        r = g_ret; e = g_err; x = g_exc;
        for (k = 0; k < 4 && c[i].to[k]; k++) {
            sprintf(log + strlen(log), "%s=%s", c[i].to[k], strcmp(sent(w == HTTP_HEADER, c[i].to[k], name), "1") ? "no" : "SENT");
            if (w != HTTP_HEADER) sprintf(log + strlen(log), "/%s", stored("http", c[i].to[k], name));
            strcat(log, " ");
        }
        g_ret = r; g_err = e; g_exc = x;
        ROW("sent/InternetGetCookieEx: %s", log);
    }
}

static void grp_age(int arg)
{
#define PAST "; expires=Thu, 01-Jan-1998 00:00:00 GMT"
#define NEXT "; expires=Fri, 01-Jan-2038 00:00:00 GMT"
    static const char *const at[] = { "; max-age=0", "; max-age=-1", "; max-age=-100000", "; Max-Age=-1", "; max-age=1000", "; max-age=", "; max-age", "; max-age=abc", "; max-age=1x", "; max-age=\"0\"", "; max-age=\"-1\"", "; max-age= -1", "; max-age=+0",
        "; max-age=99999999999999999999", "; max-age=-99999999999999999999", "; max-age=1000" PAST, PAST "; max-age=1000", "; max-age=-1" NEXT, NEXT "; max-age=-1", "; max-age=0" NEXT, PAST, "; max-age=-1; max-age=1000", "; max-age=1000; max-age=-1" };
    int w, i, b;
    (void)arg;
    net_start();
    for (w = 0; w < 3; w++) for (i = 0; i < (int)(sizeof at / sizeof *at); i++) for (b = 0; b < 2; b++) {
        char name[16], line[120], first[40], v[40];
        LONGLONG r;
        DWORD e, x;
        if (!CASE("%s.%s.%s", g_way[w], at[i] + 2, b ? "replaces" : "new")) continue;
        snprintf(name, sizeof name, "m%d%c%d", w, 'a' + i, b);
        snprintf(first, sizeof first, "%s=old", name);
        snprintf(line, sizeof line, "%s=new%s", name, at[i]);
        if (b) set_cookie(w, "www.age.test", first);
        set_cookie(w, "www.age.test", line);
        r = g_ret; e = g_err; x = g_exc;
        snprintf(v, sizeof v, "%s", sent(w == HTTP_HEADER, "www.age.test", name));
        g_ret = r; g_err = e; g_exc = x;
        ROW("sent=%s", v);
    }
}

static void grp_secure(int arg)
{
    static const struct { const char *n, *name, *first, *attr; } c[] = {
        { "Secure", "x1", NULL, "; secure" }, { "Secure.replaces_plain", "x2", "", "; secure" }, { "plain.replaces_Secure", "x3", "; secure", "" }, { "Secure.with_value", "x4", NULL, "; secure=false" },
        { "__Host-.nothing", "__Host-a", NULL, "" }, { "__Host-.path", "__Host-b", NULL, "; path=/" }, { "__Host-.path_domain", "__Host-c", NULL, "; path=/; domain=www.sec.test" },
        { "__Host-.Secure_path", "__Host-d", NULL, "; path=/; secure" }, { "__Host-.Secure_only", "__Host-e", NULL, "; secure" }, { "__Host-.Secure_path_domain", "__Host-f", NULL, "; path=/; secure; domain=www.sec.test" }, { "__Host-.Secure_other_path", "__Host-g", NULL, "; path=/r; secure" },
        { "__Secure-.nothing", "__Secure-a", NULL, "" }, { "__Secure-.Secure", "__Secure-b", NULL, "; secure" }, { "__Secure-.domain", "__Secure-c", NULL, "; domain=sec.test" },
        { "__host-.nothing", "__host-h", NULL, "" }, { "__secure-.nothing", "__secure-d", NULL, "" },
        { "HttpOnly", "x5", NULL, "; httponly" }, { "SameSite_None_not_Secure", "x6", NULL, "; samesite=none" }, { "SameSite_Strict", "x7", NULL, "; samesite=strict" }, { "Partitioned", "x8", NULL, "; partitioned" },
    };
    int w, i;
    (void)arg;
    net_start();
    for (w = 0; w < 4; w++) for (i = 0; i < (int)(sizeof c / sizeof *c); i++) {
        char name[24], line[120], first[120], v[40];
        LONGLONG r;
        DWORD e, x;
        if (!CASE("%s.%s", g_way[w], c[i].n)) continue;
        snprintf(name, sizeof name, "%s%d", c[i].name, w);
        if (c[i].first) { snprintf(first, sizeof first, "%s=old%s", name, c[i].first); set_cookie(w, "www.sec.test", first); }
        snprintf(line, sizeof line, "%s=new%s", name, c[i].attr);
        set_cookie(w, "www.sec.test", line);
        r = g_ret; e = g_err; x = g_exc;
        snprintf(v, sizeof v, "%s", sent(w == HTTP_HEADER, "www.sec.test", name));
        g_ret = r; g_err = e; g_exc = x;
        if (w == HTTP_HEADER) ROW("sent_over_http=%s", v);
        else ROW("sent_over_http=%s InternetGetCookieEx: http=%s https=%s", v, stored("http", "www.sec.test", name), stored("https", "www.sec.test", name));
    }
}

static void grp_import(int arg)
{
    /* domain, subdomains, path, secure, expires, name, value */
    static const struct { const char *n, *line, *host; } c[] = {
        { "dot.TRUE", ".imp0.test\tTRUE\t/\tFALSE\t2145916800\ti0\t1", "imp0.test" }, { "dot.FALSE", ".imp1.test\tFALSE\t/\tFALSE\t2145916800\ti1\t1", "imp1.test" },
        { "no_dot.TRUE", "imp2.test\tTRUE\t/\tFALSE\t2145916800\ti2\t1", "imp2.test" }, { "no_dot.FALSE", "imp3.test\tFALSE\t/\tFALSE\t2145916800\ti3\t1", "imp3.test" },
        { "no_dot.false", "imp4.test\tfalse\t/\tFALSE\t2145916800\ti4\t1", "imp4.test" }, { "no_dot.other_word", "imp5.test\tno\t/\tFALSE\t2145916800\ti5\t1", "imp5.test" }, { "no_dot.empty", "imp6.test\t\t/\tFALSE\t2145916800\ti6\t1", "imp6.test" },
        { "Secure", "imp7.test\tFALSE\t/\tTRUE\t2145916800\ti7\t1", "imp7.test" }, { "expired", "imp8.test\tFALSE\t/\tFALSE\t1000000000\ti8\t1", "imp8.test" }, { "expires_0", "imp9.test\tFALSE\t/\tFALSE\t0\ti9\t1", "imp9.test" },
    };
    PF(BOOL, (WINAPI *imp))(const WCHAR *);
    PF(BOOL, (WINAPI *ex))(const WCHAR *, BOOL);    /* one parameter less broke the stack of the x86 rows of run 7 */
    static char all[60000];
    WCHAR in[MAX_PATH], out[MAX_PATH];
    HMODULE m = GetModuleHandleW(L"wininet.dll");
    int i, k;
    (void)arg;
    net_start();
    imp = (void *)GetProcAddress(m, (const char *)110); ex = (void *)GetProcAddress(m, (const char *)111);
    INFO("setup", "import=%d export=%d", imp != NULL, ex != NULL);
    if (!imp || !ex) return;
    path_in(in, L"in.txt"); path_in(out, L"out.txt");
    for (i = 0; i < 10; i++) {
        char log[200] = "", h[60], key[8], back[160] = "-", *p;
        LONGLONG r;
        DWORD e, x, n = 0;
        HANDLE f;
        static const char *const pre[] = { "", "www.", "a.www." };
        if (!CASE("%s", c[i].n)) continue;
        f = CreateFileW(in, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        WriteFile(f, "# Netscape HTTP Cookie File\r\n", 29, &n, NULL); WriteFile(f, c[i].line, (DWORD)strlen(c[i].line), &n, NULL); WriteFile(f, "\r\n", 2, &n, NULL);
        CloseHandle(f);
        CALL(imp(in));
        r = g_ret; e = g_err; x = g_exc;
        snprintf(key, sizeof key, "i%d", i);
        for (k = 0; k < 3; k++) {
            snprintf(h, sizeof h, "%s%s", pre[k], c[i].host);
            sprintf(log + strlen(log), "%s=%s/%s ", h, strcmp(sent(0, h, key), "1") ? "no" : "SENT", stored("http", h, key));
        }
        sprintf(log + strlen(log), "https=%s", stored("https", c[i].host, key));
        ex(out, FALSE);
        f = CreateFileW(out, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        n = 0;
        if (f != INVALID_HANDLE_VALUE) { ReadFile(f, all, sizeof all - 1, &n, NULL); CloseHandle(f); DeleteFileW(out); }
        all[n] = 0;
        p = strstr(all, c[i].host);         /* only our own line; the file holds every cookie of the user */
        if (p) {
            if (p > all && p[-1] == '.') p--;
            for (k = 0; k < 150 && p[k] && p[k] != '\r' && p[k] != '\n'; k++) back[k] = p[k] == '\t' ? '|' : p[k];
            back[k] = 0;
        }
        g_ret = r; g_err = e; g_exc = x;
        ROW("sent/InternetGetCookieEx: %s exported=%s", log, back);
    }
}

static const Group groups[] = {
    { "cookie_env", grp_env, 0, 0, 5000 },
    { "suffix", grp_suffix, 0, 0, 25000 },
    { "age", grp_age, 0, 0, 20000 },
    { "secure", grp_secure, 0, 0, 15000 },
    { "import", grp_import, 0, 0, 15000 },
};
int main(int argc, char **argv) { (void)SKIPROW; (void)ROWST; return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440cookie"); }
