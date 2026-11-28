/*
 * WinHTTP: the proxy configuration side. Applications with their own network stack (Chromium,
 * Electron) only ask WinHTTP how to reach the proxy. The answer comes from the usual Linux
 * environment variables (https_proxy, http_proxy, no_proxy); there is no WPAD, so automatic
 * discovery fails the way it does on a network without a PAC script. HTTP requests themselves
 * are not implemented (WinHttpConnect/WinHttpOpenRequest fail with ERROR_NOT_SUPPORTED).
 */
#include "titania.h"
#include <string>

#define ERROR_WINHTTP_INCORRECT_HANDLE_TYPE 12018
#define ERROR_WINHTTP_INCORRECT_HANDLE_STATE 12019
#define ERROR_WINHTTP_AUTODETECTION_FAILED 12180

namespace {
struct whandle { uint32_t magic; int kind; void *callback; };   /* kind 0 session, 1 resolver */
constexpr uint32_t MAGIC = 0x57485454;
whandle *get(void *h) { whandle *w = (whandle *)h; return w && w->magic == MAGIC ? w : nullptr; }
const char *env(const char *a, const char *b) { const char *v = getenv(a); if (!v || !*v) v = getenv(b); return v && *v ? v : nullptr; }
/* "http://user@host:port/" -> "host:port" */
std::string host_port(const char *url)
{
    std::string s = url;
    size_t p = s.find("://"); if (p != std::string::npos) s = s.substr(p + 3);
    p = s.rfind('@'); if (p != std::string::npos) s = s.substr(p + 1);
    p = s.find('/'); if (p != std::string::npos) s.resize(p);
    return s;
}
WCHAR *wdup(const std::string &s)   /* GlobalFree-able, as WinHTTP documents */
{
    tt::U16 w(s.c_str());
    size_t n = (tt_wcslen(w.c_str()) + 1) * 2;
    WCHAR *r = (WCHAR *)tt_local_alloc(n, false);
    memcpy(r, w.c_str(), n);
    return r;
}
}

struct IE_PROXY_CONFIG { BOOL fAutoDetect; WCHAR *lpszAutoConfigUrl, *lpszProxy, *lpszProxyBypass; };
static WINAPI BOOL tt_WinHttpGetIEProxyConfigForCurrentUser(IE_PROXY_CONFIG *c)
{
    if (!c) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(c, 0, sizeof *c);
    const char *https = env("https_proxy", "HTTPS_PROXY"), *http = env("http_proxy", "HTTP_PROXY"), *no = env("no_proxy", "NO_PROXY");
    std::string list;
    if (http) list += "http=" + host_port(http);
    if (https) list += (list.empty() ? "" : ";") + std::string("https=") + host_port(https);
    if (!list.empty()) c->lpszProxy = wdup(list);
    if (no) { std::string b = no; for (char &ch : b) if (ch == ',') ch = ';'; c->lpszProxyBypass = wdup(b); }
    return TRUE;
}
static WINAPI void *tt_WinHttpOpen(const WCHAR *agent, DWORD access, const WCHAR *proxy, const WCHAR *bypass, DWORD flags)
{
    (void)agent; (void)access; (void)proxy; (void)bypass; (void)flags;
    return new whandle{ MAGIC, 0, nullptr };
}
static WINAPI BOOL tt_WinHttpCloseHandle(void *h)
{
    whandle *w = get(h);
    if (!w) { tt_set_last_error(6); return FALSE; }
    w->magic = 0;
    delete w;
    return TRUE;
}
static WINAPI BOOL tt_WinHttpSetTimeouts(void *h, int a, int b, int c, int d) { (void)a; (void)b; (void)c; (void)d; if (!get(h)) { tt_set_last_error(6); return FALSE; } return TRUE; }
static WINAPI void *tt_WinHttpSetStatusCallback(void *h, void *cb, DWORD flags, DWORD_PTR reserved)
{
    (void)flags; (void)reserved;
    whandle *w = get(h);
    if (!w) { tt_set_last_error(6); return (void *)(LONG_PTR)-1; }   /* WINHTTP_INVALID_STATUS_CALLBACK */
    void *old = w->callback; w->callback = cb;
    return old;
}
static WINAPI BOOL tt_WinHttpGetProxyForUrl(void *h, const WCHAR *url, void *opts, void *info)
{
    (void)url; (void)opts; (void)info;
    if (!get(h)) { tt_set_last_error(6); return FALSE; }
    tt_set_last_error(ERROR_WINHTTP_AUTODETECTION_FAILED);
    return FALSE;
}
static WINAPI DWORD tt_WinHttpCreateProxyResolver(void *session, void **out)
{
    if (!get(session) || !out) return ERROR_INVALID_PARAMETER;
    *out = new whandle{ MAGIC, 1, nullptr };
    return 0;
}
static WINAPI DWORD tt_WinHttpGetProxyForUrlEx(void *resolver, const WCHAR *url, void *opts, DWORD_PTR ctx)
{
    (void)url; (void)opts; (void)ctx;
    whandle *w = get(resolver);
    if (!w || w->kind != 1) return ERROR_WINHTTP_INCORRECT_HANDLE_TYPE;
    return ERROR_WINHTTP_AUTODETECTION_FAILED;   /* synchronously: no PAC script to evaluate */
}
static WINAPI DWORD tt_WinHttpGetProxyResult(void *resolver, void *result) { (void)resolver; (void)result; return ERROR_WINHTTP_INCORRECT_HANDLE_STATE; }
static WINAPI void tt_WinHttpFreeProxyResult(void *result) { (void)result; }
static WINAPI BOOL tt_WinHttpCheckPlatform(void) { return TRUE; }
static WINAPI void *tt_WinHttpConnect(void *s, const WCHAR *server, WORD port, DWORD reserved)
{
    (void)s; (void)server; (void)port; (void)reserved;
    TT_FIXME("WinHttpConnect: WinHTTP requests are not implemented\n");
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return nullptr;
}

TT_EXPORTS("winhttp", winhttp,
    TT_X(WinHttpGetIEProxyConfigForCurrentUser), TT_X(WinHttpOpen), TT_X(WinHttpCloseHandle), TT_X(WinHttpSetTimeouts),
    TT_X(WinHttpSetStatusCallback), TT_X(WinHttpGetProxyForUrl), TT_X(WinHttpCreateProxyResolver), TT_X(WinHttpGetProxyForUrlEx),
    TT_X(WinHttpGetProxyResult), TT_X(WinHttpFreeProxyResult), TT_X(WinHttpCheckPlatform), TT_X(WinHttpConnect))
