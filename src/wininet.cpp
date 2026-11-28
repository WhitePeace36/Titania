/*
 * wininet (minimal): connectivity queries. The connection state comes from the host's routing
 * table (a default route means "online"). Sessions and requests are not implemented: InternetOpen
 * and friends fail with ERROR_INTERNET_INTERNAL_ERROR so callers take their offline paths.
 */
#include "titania.h"

#define INTERNET_CONNECTION_LAN        0x02
#define INTERNET_CONNECTION_OFFLINE    0x20
#define INTERNET_CONNECTION_CONFIGURED 0x40
#define ERROR_INTERNET_INTERNAL_ERROR  12004
#define ERROR_INTERNET_CANNOT_CONNECT  12029

/* a default route (IPv4 destination 0, or IPv6 ::/0) in the host's routing tables */
static bool host_online(void)
{
    char line[256];
    if (FILE *f = fopen("/proc/net/route", "r")) {
        bool ok = false;
        while (fgets(line, sizeof line, f)) {
            char ifc[64]; unsigned dst, gw, flags;
            if (sscanf(line, "%63s %x %x %x", ifc, &dst, &gw, &flags) == 4 && dst == 0 && (flags & 1 /* RTF_UP */) && strcmp(ifc, "lo")) { ok = true; break; }
        }
        fclose(f);
        if (ok) return true;
    }
    if (FILE *f = fopen("/proc/net/ipv6_route", "r")) {
        bool ok = false;
        while (fgets(line, sizeof line, f)) {
            char dst[40], ifc[64]; unsigned plen;
            if (sscanf(line, "%32s %x %*s %*s %*s %*s %*s %*s %*s %63s", dst, &plen, ifc) == 3 && plen == 0 && strcmp(ifc, "lo")) { ok = true; break; }
        }
        fclose(f);
        return ok;
    }
    return false;
}
static WINAPI BOOL tt_InternetGetConnectedState(DWORD *flags, DWORD reserved)
{
    (void)reserved;
    bool on = host_online();
    if (flags) *flags = INTERNET_CONNECTION_CONFIGURED | (on ? INTERNET_CONNECTION_LAN : INTERNET_CONNECTION_OFFLINE);
    if (!on) tt_set_last_error(ERROR_INTERNET_CANNOT_CONNECT);
    return on;
}
static WINAPI BOOL tt_InternetGetConnectedStateExW(DWORD *flags, WCHAR *name, DWORD n, DWORD reserved)
{
    if (name && n) { const char *s = "LAN Connection"; DWORD i = 0; for (; s[i] && i + 1 < n; i++) name[i] = (WCHAR)s[i]; name[i] = 0; }
    return tt_InternetGetConnectedState(flags, reserved);
}
static WINAPI BOOL tt_InternetGetConnectedStateExA(DWORD *flags, char *name, DWORD n, DWORD reserved)
{
    if (name && n) snprintf(name, n, "LAN Connection");
    return tt_InternetGetConnectedState(flags, reserved);
}
static WINAPI DWORD tt_InternetAttemptConnect(DWORD reserved) { (void)reserved; return host_online() ? 0 : ERROR_INTERNET_CANNOT_CONNECT; }
static WINAPI BOOL tt_InternetCheckConnectionW(const WCHAR *url, DWORD flags, DWORD reserved) { (void)url; (void)flags; return tt_InternetGetConnectedState(nullptr, reserved); }
static WINAPI BOOL tt_InternetCheckConnectionA(const char *url, DWORD flags, DWORD reserved) { (void)url; (void)flags; return tt_InternetGetConnectedState(nullptr, reserved); }
static WINAPI BOOL tt_InternetQueryOptionW(HANDLE h, DWORD opt, void *buf, DWORD *len)
{
    if (!h && opt == 50 /* INTERNET_OPTION_CONNECTED_STATE */ && len && *len >= 8 && buf) {
        ((DWORD *)buf)[0] = host_online() ? 1 /* INTERNET_STATE_CONNECTED */ : 2 /* DISCONNECTED */; ((DWORD *)buf)[1] = 0; *len = 8;
        return TRUE;
    }
    tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR);
    return FALSE;
}
static WINAPI BOOL tt_InternetQueryOptionA(HANDLE h, DWORD opt, void *buf, DWORD *len) { return tt_InternetQueryOptionW(h, opt, buf, len); }
static WINAPI BOOL tt_InternetSetOptionW(HANDLE h, DWORD opt, void *buf, DWORD len) { (void)h; (void)opt; (void)buf; (void)len; return TRUE; }
static WINAPI BOOL tt_InternetSetOptionA(HANDLE h, DWORD opt, void *buf, DWORD len) { (void)h; (void)opt; (void)buf; (void)len; return TRUE; }
/* sessions: not implemented */
static HANDLE no_session(void) { tt_set_last_error(ERROR_INTERNET_INTERNAL_ERROR); return nullptr; }
static WINAPI HANDLE tt_InternetOpenW(const WCHAR *a, DWORD t, const WCHAR *p, const WCHAR *b, DWORD f) { (void)a; (void)t; (void)p; (void)b; (void)f; return no_session(); }
static WINAPI HANDLE tt_InternetOpenA(const char *a, DWORD t, const char *p, const char *b, DWORD f) { (void)a; (void)t; (void)p; (void)b; (void)f; return no_session(); }
static WINAPI HANDLE tt_InternetOpenUrlW(HANDLE s, const WCHAR *u, const WCHAR *h, DWORD n, DWORD f, DWORD_PTR c) { (void)s; (void)u; (void)h; (void)n; (void)f; (void)c; return no_session(); }
static WINAPI HANDLE tt_InternetOpenUrlA(HANDLE s, const char *u, const char *h, DWORD n, DWORD f, DWORD_PTR c) { (void)s; (void)u; (void)h; (void)n; (void)f; (void)c; return no_session(); }
static WINAPI HANDLE tt_InternetConnectW(HANDLE s, const WCHAR *h, WORD p, const WCHAR *u, const WCHAR *pw, DWORD sv, DWORD f, DWORD_PTR c) { (void)s; (void)h; (void)p; (void)u; (void)pw; (void)sv; (void)f; (void)c; return no_session(); }
static WINAPI HANDLE tt_InternetConnectA(HANDLE s, const char *h, WORD p, const char *u, const char *pw, DWORD sv, DWORD f, DWORD_PTR c) { (void)s; (void)h; (void)p; (void)u; (void)pw; (void)sv; (void)f; (void)c; return no_session(); }
static WINAPI BOOL tt_InternetReadFile(HANDLE h, void *b, DWORD n, DWORD *r) { (void)h; (void)b; (void)n; if (r) *r = 0; tt_set_last_error(6); return FALSE; }
static WINAPI BOOL tt_InternetCloseHandle(HANDLE h) { if (!h) { tt_set_last_error(6); return FALSE; } return TRUE; }

TT_EXPORTS("wininet", wininet,
    TT_X(InternetGetConnectedState), TT_X(InternetGetConnectedStateExW), TT_X(InternetGetConnectedStateExA), TT_X(InternetAttemptConnect),
    TT_X(InternetCheckConnectionW), TT_X(InternetCheckConnectionA), TT_X(InternetQueryOptionW), TT_X(InternetQueryOptionA),
    TT_X(InternetSetOptionW), TT_X(InternetSetOptionA), TT_X(InternetOpenW), TT_X(InternetOpenA), TT_X(InternetOpenUrlW),
    TT_X(InternetOpenUrlA), TT_X(InternetConnectW), TT_X(InternetConnectA), TT_X(InternetReadFile), TT_X(InternetCloseHandle))
