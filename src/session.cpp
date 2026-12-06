/*
 * The user session and the system around it: extended user names (secur32), Terminal Services
 * session queries (wtsapi32), power information and settings (powrprof), WinRT strings (HSTRING,
 * combase), handle comparison and the precise interrupt-time queries.
 */
#include "titania.h"
#include "fingerprint.h"
#include "com.h"
#include <dirent.h>
#include <pwd.h>
#include <time.h>
#include <unistd.h>
#include <string>
#include <vector>

/* ------------------------------------------------------------------ secur32 */

static std::string user_name() { return tt_user_name(); }
static std::string full_name()
{
    long sz = sysconf(_SC_GETPW_R_SIZE_MAX);
    size_t cap = sz > 0 && sz <= 65536 ? (size_t)sz : 1024;
    struct passwd pwd, *p = nullptr;
    std::vector<char> buf(cap);
    uid_t uid = getuid();
    int rc;
    while ((rc = getpwuid_r(uid, &pwd, buf.data(), buf.size(), &p)) == ERANGE && buf.size() < 65536)
        buf.resize(buf.size() * 2);
    if (!rc && p && p->pw_gecos && *p->pw_gecos) {
        std::string g = p->pw_gecos;
        size_t c = g.find(',');
        if (c != std::string::npos) g.resize(c);
        if (!g.empty()) return g;
    }
    return user_name();
}
static std::string computer_name() { return tt_fp::computer_name(); }   /* GetComputerName's (src/fingerprint.cpp) */
/* EXTENDED_NAME_FORMAT: a machine outside a domain answers the SAM and display forms only */
static bool user_name_ex(int fmt, std::string *out)
{
    switch (fmt) {
    case 2: *out = computer_name() + "\\" + user_name(); return true;   /* NameSamCompatible */
    case 3: *out = full_name(); return true;                             /* NameDisplay */
    }
    return false;
}
static WINAPI BOOLEAN tt_GetUserNameExW(int fmt, WCHAR *buf, ULONG *size)
{
    std::string s;
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!user_name_ex(fmt, &s)) { tt_set_last_error(1332 /* ERROR_NONE_MAPPED */); return FALSE; }
    tt::U16 w(s.c_str());
    ULONG n = (ULONG)tt_wcslen(w.c_str());
    if (!buf || *size < n + 1) { *size = n + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(buf, w.c_str(), (n + 1) * 2);
    *size = n;
    return TRUE;
}
static WINAPI BOOLEAN tt_GetUserNameExA(int fmt, char *buf, ULONG *size)
{
    std::string s;
    if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!user_name_ex(fmt, &s)) { tt_set_last_error(1332); return FALSE; }
    s = tt::UA(s.c_str()).c_str();   /* the ANSI code page (bug: the UTF-8 name) */
    if (!buf || *size < s.size() + 1) { *size = (ULONG)s.size() + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(buf, s.c_str(), s.size() + 1);
    *size = (ULONG)s.size();
    return TRUE;
}
static WINAPI BOOLEAN tt_GetComputerObjectNameW(int fmt, WCHAR *buf, ULONG *size) { (void)fmt; (void)buf; (void)size; tt_set_last_error(1332); return FALSE; }

/* LSA logon: no security packages (NTLM, Kerberos, Negotiate); Schannel lives in schannel.cpp */
static WINAPI LONG tt_LsaConnectUntrusted(HANDLE *h) { if (h) *h = nullptr; return (LONG)0xC00000BB; /* STATUS_NOT_SUPPORTED */ }
static WINAPI LONG tt_LsaDeregisterLogonProcess(HANDLE h) { (void)h; return 0; }
static WINAPI LONG tt_LsaFreeReturnBuffer(void *p) { free(p); return 0; }
static WINAPI LONG tt_LsaLogonUser(HANDLE h, void *origin, int type, ULONG pkg, void *info, ULONG len, void *groups, void *src, void **prof, ULONG *plen, void *luid, HANDLE *tok, void *quotas, LONG *sub)
{ (void)h; (void)origin; (void)type; (void)pkg; (void)info; (void)len; (void)groups; (void)src; (void)prof; (void)plen; (void)luid; (void)tok; (void)quotas; (void)sub; return (LONG)0xC00000BB; }

/* ------------------------------------------------------------------ wtsapi32 */

/* Session notifications (WM_WTSSESSION_CHANGE) from logind: the session of this process
 * (org.freedesktop.login1 on the system bus, GetSessionByPID, else $XDG_SESSION_ID, else "auto") is watched by a
 * native thread ("tt-wts"). Its LockedHint going on, or the Lock signal (loginctl lock-session; a locker sets the
 * hint after it), is WTS_SESSION_LOCK; the hint going off or Unlock is WTS_SESSION_UNLOCK (once per change);
 * Active going off/on (another session took the seat: user switching) is WTS_CONSOLE_DISCONNECT/CONNECT.
 * lParam is the session ID (1, WTSGetActiveConsoleSessionId's). Without a system bus or logind nothing ever
 * happens to the session, and registering still succeeds, as on Windows when nothing changes. A window that
 * is gone is dropped from the list. The thread reads LockedHint and Active when it starts, so a program that
 * registers while the session is locked hears the unlock; if the bus goes away, a later registration starts it
 * again (at most every 5 s). */
#include "user.h"
#include "dbus_dl.h"
namespace {
enum { WTS_CONSOLE_CONNECT_ = 1, WTS_CONSOLE_DISCONNECT_ = 2, WTS_SESSION_LOCK_ = 7, WTS_SESSION_UNLOCK_ = 8, WM_WTSSESSION_CHANGE_ = 0x02B1 };
struct wts_reg { HWND h; int count; };
std::vector<wts_reg> wts_regs;
pthread_mutex_t wts_lock = PTHREAD_MUTEX_INITIALIZER;
bool wts_started;
int wts_locked = -1, wts_active = -1;   /* -1: not known yet */
void wts_post(unsigned code)
{
    tt::ScopedLock l(wts_lock);
    for (size_t i = wts_regs.size(); i-- > 0;)
        if (!tt_post_native(wts_regs[i].h, WM_WTSSESSION_CHANGE_, code, 1) && !tt_window_get(wts_regs[i].h)) wts_regs.erase(wts_regs.begin() + (long)i);
}
void wts_state(int *cur, bool on, unsigned code_on, unsigned code_off)
{
    if (*cur == (int)on) return;
    bool tell = *cur >= 0 || on == (code_on == WTS_SESSION_LOCK_);   /* the first value seen: only a lock is news */
    *cur = on;
    if (tell) wts_post(on ? code_on : code_off);
}
Dbus &wdbus = tt_dbus;
/* a{sv} of PropertiesChanged: LockedHint, Active */
void wts_props(DBusMessage *m)
{
    DBusMessageIter_ it, arr;
    if (!wdbus.iter_init(m, &it) || !wdbus.iter_next(&it) || wdbus.iter_get_arg_type(&it) != 'a') return;
    wdbus.iter_recurse(&it, &arr);
    for (; wdbus.iter_get_arg_type(&arr) == 'e'; wdbus.iter_next(&arr)) {
        DBusMessageIter_ e, v; const char *k = nullptr;
        wdbus.iter_recurse(&arr, &e);
        if (wdbus.iter_get_arg_type(&e) != 's') continue;
        wdbus.iter_get_basic(&e, &k);
        wdbus.iter_next(&e); wdbus.iter_recurse(&e, &v);
        if (!k || wdbus.iter_get_arg_type(&v) != 'b') continue;
        unsigned b = 0; wdbus.iter_get_basic(&v, &b);
        if (!strcmp(k, "LockedHint")) wts_state(&wts_locked, b, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
        else if (!strcmp(k, "Active")) wts_state(&wts_active, b, WTS_CONSOLE_CONNECT_, WTS_CONSOLE_DISCONNECT_);
    }
}
std::string wts_session_path(DBusConnection *c)
{
    for (int how = 0; how < 3; how++) {
        const char *sid = getenv("XDG_SESSION_ID");
        if (how == 1 && (!sid || !wdbus.validate_utf8(sid, nullptr))) continue;   /* (libdbus aborts on invalid UTF-8) */
        DBusMessage *q = wdbus.new_method_call("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                                               how == 0 ? "GetSessionByPID" : "GetSession");
        if (!q) return "";
        wdbus.set_auto_start(q, 0);
        DBusMessageIter_ it; wdbus.iter_init_append(q, &it);
        if (how == 0) { uint32_t pid = (uint32_t)getpid(); wdbus.iter_append_basic(&it, 'u', &pid); }
        else tt_dbus_append_str(&it, how == 1 ? sid : "auto");
        DBusError_ err; wdbus.error_init(&err);
        DBusMessage *r = wdbus.send_with_reply_and_block(c, q, 2000, &err);
        wdbus.message_unref(q);
        if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
        if (!r) continue;
        DBusMessageIter_ ri; const char *path = nullptr;
        if (wdbus.iter_init(r, &ri) && wdbus.iter_get_arg_type(&ri) == 'o') wdbus.iter_get_basic(&ri, &path);
        std::string p = path ? path : "";
        wdbus.message_unref(r);
        if (!p.empty()) return p;
    }
    return "";
}
/* a boolean property of the session (Properties.Get); -1: no answer */
int wts_get(DBusConnection *c, const std::string &path, const char *name)
{
    DBusMessage *q = wdbus.new_method_call("org.freedesktop.login1", path.c_str(), "org.freedesktop.DBus.Properties", "Get");
    if (!q) return -1;
    wdbus.set_auto_start(q, 0);
    DBusMessageIter_ it; wdbus.iter_init_append(q, &it);
    tt_dbus_append_str(&it, "org.freedesktop.login1.Session"); tt_dbus_append_str(&it, name);
    DBusError_ err; wdbus.error_init(&err);
    DBusMessage *r = wdbus.send_with_reply_and_block(c, q, 2000, &err);
    wdbus.message_unref(q);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    if (!r) return -1;
    int out = -1;
    DBusMessageIter_ ri, var;
    if (wdbus.iter_init(r, &ri) && wdbus.iter_get_arg_type(&ri) == 'v') {
        wdbus.iter_recurse(&ri, &var);
        if (wdbus.iter_get_arg_type(&var) == 'b') { unsigned b = 0; wdbus.iter_get_basic(&var, &b); out = b != 0; }
    }
    wdbus.message_unref(r);
    return out;
}
void wts_stopped()   /* the thread ended (no bus, the bus went): a later registration may start it again */
{
    tt::ScopedLock l(wts_lock);
    wts_started = false;
}
void *wts_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-wts");
    if (!tt_dbus_load()) { wts_stopped(); return nullptr; }
    DBusError_ err; wdbus.error_init(&err);
    DBusConnection *c = wdbus.bus_get_private(TT_DBUS_SYSTEM, &err);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    if (!c) { TT_TRACE("WTSRegisterSessionNotification: no system bus: no session notifications\n"); wts_stopped(); return nullptr; }
    wdbus.set_exit_on_disconnect(c, 0);
    std::string path = wts_session_path(c);
    if (path.empty()) { TT_TRACE("WTSRegisterSessionNotification: no logind session: no session notifications\n"); wdbus.connection_close(c); wdbus.connection_unref(c); wts_stopped(); return nullptr; }
    std::string rule = "type='signal',sender='org.freedesktop.login1',path='" + path + "'";
    wdbus.bus_add_match(c, rule.c_str(), &err);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    /* where the session is now (after subscribing: no change is missed): a session that is locked when the
     * program registers tells it the unlock */
    int v;
    if ((v = wts_get(c, path, "LockedHint")) >= 0 && wts_locked < 0) wts_locked = v;
    if ((v = wts_get(c, path, "Active")) >= 0 && wts_active < 0) wts_active = v;
    while (wdbus.read_write(c, -1)) {
        while (DBusMessage *m = wdbus.pop_message(c)) {
            if (wdbus.is_signal(m, "org.freedesktop.DBus.Properties", "PropertiesChanged")) wts_props(m);
            else if (wdbus.is_signal(m, "org.freedesktop.login1.Session", "Lock")) wts_state(&wts_locked, true, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
            else if (wdbus.is_signal(m, "org.freedesktop.login1.Session", "Unlock")) wts_state(&wts_locked, false, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
            wdbus.message_unref(m);
        }
    }
    wdbus.connection_close(c); wdbus.connection_unref(c);
    wts_stopped();
    return nullptr;
}
}
/* NOTIFY_FOR_THIS_SESSION (0) or NOTIFY_FOR_ALL_SESSIONS (1): one session either way. Registering twice
 * needs two unregistrations, as on Windows. */
static WINAPI BOOL tt_WTSRegisterSessionNotification(HWND h, DWORD flags)
{
    if (flags > 1 || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(wts_lock);
    bool found = false;
    for (wts_reg &r : wts_regs) if (r.h == h) { r.count++; found = true; }
    if (!found) wts_regs.push_back({ h, 1 });
    static uint64_t last_start;   /* (under wts_lock) a bus that is not there is asked again at most every 5 s */
    if (!wts_started && (!last_start || tt_tick_ms() - last_start >= 5000)) {
        last_start = tt_tick_ms();
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        wts_started = pthread_create(&t, &at, wts_thread, nullptr) == 0;
        pthread_attr_destroy(&at);
    }
    return TRUE;
}
static WINAPI BOOL tt_WTSUnRegisterSessionNotification(HWND h)
{
    tt::ScopedLock l(wts_lock);
    for (size_t i = 0; i < wts_regs.size(); i++)
        if (wts_regs[i].h == h) { if (!--wts_regs[i].count) wts_regs.erase(wts_regs.begin() + (long)i); return TRUE; }
    return TRUE;   /* not registered: nothing to undo (Wine's answer too; Windows documents no failure for it) */
}
/* the Ex forms name a server: only this one (WTS_CURRENT_SERVER_HANDLE, NULL) has sessions */
static WINAPI BOOL tt_WTSRegisterSessionNotificationEx(HANDLE srv, HWND h, DWORD flags)
{
    if (srv) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return tt_WTSRegisterSessionNotification(h, flags);
}
static WINAPI BOOL tt_WTSUnRegisterSessionNotificationEx(HANDLE srv, HWND h)
{
    if (srv) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return tt_WTSUnRegisterSessionNotification(h);
}
static WINAPI DWORD tt_WTSGetActiveConsoleSessionId(void) { return 1; }
static WINAPI void tt_WTSFreeMemory(void *p) { free(p); }
/* WTS_INFO_CLASS: strings are WCHAR, numbers DWORD (USHORT for the protocol type) */
static WINAPI BOOL tt_WTSQuerySessionInformationW(HANDLE srv, DWORD session, int cls, WCHAR **out, DWORD *bytes)
{
    (void)srv;
    if (!out || !bytes) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (session != 1 && session != 0xFFFFFFFF) { tt_set_last_error(7022 /* ERROR_CTX_WINSTATION_NOT_FOUND */); return FALSE; }
    auto str = [&](const std::string &s) {
        tt::U16 w(s.c_str()); size_t n = (tt_wcslen(w.c_str()) + 1) * 2;
        *out = (WCHAR *)malloc(n); memcpy(*out, w.c_str(), n); *bytes = (DWORD)n; return TRUE;
    };
    auto num = [&](DWORD v, DWORD sz) { *out = (WCHAR *)calloc(1, 8); memcpy(*out, &v, sz); *bytes = sz; return TRUE; };
    switch (cls) {
    case 1: return str("Console");          /* WTSWinStationName */
    case 4: return num(1, 4);               /* WTSSessionId */
    case 5: return str(user_name());        /* WTSUserName */
    case 7: return str(computer_name());    /* WTSDomainName */
    case 8: return num(0, 4);               /* WTSConnectState: WTSActive */
    case 10: return str("");                /* WTSClientName */
    case 16: return num(0, 2);              /* WTSClientProtocolType: console */
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSQuerySessionInformationA(HANDLE srv, DWORD session, int cls, char **out, DWORD *bytes)
{
    WCHAR *w = nullptr; DWORD n = 0;
    if (!tt_WTSQuerySessionInformationW(srv, session, cls, &w, &n)) return FALSE;
    if (cls == 4 || cls == 8 || cls == 16) { *out = (char *)w; *bytes = n; return TRUE; }
    tt::A8 s(w); free(w);
    size_t l = strlen(s.c_str()) + 1;
    *out = (char *)malloc(l); memcpy(*out, s.c_str(), l); *bytes = (DWORD)l;
    return TRUE;
}

/* WTSSendMessage: a message box on a session's desktop, as the Terminal Services' message service shows it (no owner,
 * topmost). The title and the message are counted in bytes and need no terminator. Wait: the button pressed, IDTIMEOUT
 * (32000) when Timeout seconds (0: no limit) ran out; without waiting the box is shown on a thread of its own and the
 * answer is IDASYNC (32001). Session 0 has no interactive desktop: nothing is shown, a waiting caller gets IDTIMEOUT
 * once its time ran out (at once without a limit: nobody can ever answer). A session that does not exist fails with
 * ERROR_CTX_WINSTATION_NOT_FOUND, a server other than the local one with ERROR_INVALID_HANDLE. */
namespace {
struct wts_msg { std::u16string title, text; DWORD style, ms; };
typedef int (WINAPI *mbt_t)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
int wts_show(const wts_msg &m)
{
    mbt_t box = (mbt_t)tt_builtin_lookup("user32", "MessageBoxTimeoutW");
    return box(nullptr, (LPCWSTR)m.text.c_str(), (LPCWSTR)m.title.c_str(), m.style | 0x40000 /* MB_TOPMOST */, 0, m.ms);
}
WINAPI DWORD wts_box_thread(void *p)
{
    wts_msg *m = (wts_msg *)p;
    wts_show(*m);
    delete m;
    return 0;
}
}
static WINAPI BOOL tt_WTSSendMessageW(HANDLE srv, DWORD session, LPWSTR title, DWORD title_len, LPWSTR msg, DWORD msg_len,
                                      DWORD style, DWORD timeout, DWORD *response, BOOL wait)
{
    if (srv) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!response || (title_len && !title) || (msg_len && !msg)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (session != 0 && session != 1 && session != 0xFFFFFFFF) { tt_set_last_error(7022 /* ERROR_CTX_WINSTATION_NOT_FOUND */); return FALSE; }
    if (session == 0) {
        typedef void (WINAPI *sleep_t)(DWORD);
        if (wait && timeout) ((sleep_t)tt_builtin_lookup("kernel32", "Sleep"))(timeout > 0xFFFFFFFEu / 1000 ? 0xFFFFFFFEu : timeout * 1000);
        *response = wait ? 32000 /* IDTIMEOUT */ : 32001 /* IDASYNC */;
        return TRUE;
    }
    wts_msg *m = new wts_msg{ std::u16string((const char16_t *)title, title_len / 2), std::u16string((const char16_t *)msg, msg_len / 2),
                              style, timeout ? (timeout > 0xFFFFFFFEu / 1000 ? 0xFFFFFFFEu : timeout * 1000) : 0xFFFFFFFFu };
    for (std::u16string *s : { &m->title, &m->text }) { size_t z = s->find(u'\0'); if (z != std::u16string::npos) s->resize(z); }
    if (wait) {
        int r = wts_show(*m);
        delete m;
        if (!r) return FALSE;   /* MessageBox's error (an unknown style) */
        *response = (DWORD)r;
        return TRUE;
    }
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE t = ((ct_t)tt_builtin_lookup("kernel32", "CreateThread"))(nullptr, 0, wts_box_thread, m, 0, nullptr);
    if (!t) { delete m; return FALSE; }
    ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle"))(t);
    *response = 32001;   /* IDASYNC */
    return TRUE;
}
static WINAPI BOOL tt_WTSSendMessageA(HANDLE srv, DWORD session, LPSTR title, DWORD title_len, LPSTR msg, DWORD msg_len,
                                      DWORD style, DWORD timeout, DWORD *response, BOOL wait)
{
    if ((title_len && !title) || (msg_len && !msg)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* the ANSI code page, as Windows converts */
    typedef int (WINAPI *mb_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    mb_t mb = (mb_t)tt_builtin_lookup("kernel32", "MultiByteToWideChar");
    std::u16string wt(title_len, u'\0'), wx(msg_len, u'\0');
    int nt = title_len ? mb(0 /* CP_ACP */, 0, title, (int)title_len, (LPWSTR)wt.data(), (int)title_len) : 0;
    int nx = msg_len ? mb(0, 0, msg, (int)msg_len, (LPWSTR)wx.data(), (int)msg_len) : 0;
    return tt_WTSSendMessageW(srv, session, (LPWSTR)wt.data(), (DWORD)nt * 2, (LPWSTR)wx.data(),
                              (DWORD)nx * 2, style, timeout, response, wait);
}

/* the sessions: 0 (services, no user: WTSDisconnected) and 1 (the user's console, WTSActive), as on a
 * Windows desktop; one block (WTS_SESSION_INFO array, then the names) freed with WTSFreeMemory */
template <class C> static BOOL enum_sessions(DWORD reserved, DWORD version, void **out, DWORD *count)
{
    if (!out || !count || reserved || version != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    struct Info { DWORD id; C *name; DWORD state; };
    static const char *const names[2] = { "Services", "Console" };
    size_t sz = 2 * sizeof(Info) + (9 + 8) * sizeof(C);
    Info *v = (Info *)calloc(1, sz);
    if (!v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    C *str = (C *)(v + 2);
    for (int i = 0; i < 2; i++) {
        v[i].id = (DWORD)i; v[i].state = i ? 0 /* WTSActive */ : 4 /* WTSDisconnected */; v[i].name = str;
        for (const char *c = names[i]; ; c++) { *str++ = (C)*c; if (!*c) break; }
    }
    *out = v; *count = 2;
    return TRUE;
}
static WINAPI BOOL tt_WTSEnumerateSessionsW(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count) { (void)srv; return enum_sessions<WCHAR>(reserved, version, out, count); }
static WINAPI BOOL tt_WTSEnumerateSessionsA(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count) { (void)srv; return enum_sessions<char>(reserved, version, out, count); }
/* the primary token of the session's user: the console session's is this user's (Titania's services run as
 * the user); session 0 has no user. Windows lets only callers with SeTcbPrivilege (LocalSystem: services) have it,
 * and launchers use the call to find out whether they run as a service: here a session-0 process (one the SCM
 * started, TITANIA_SERVICE, or its CreateProcess child). The token is the console session's (TokenSessionId). With TITANIA_UAC=1 the user's token is the filtered one (the linked token of
 * an elevated caller), as a logged-on administrator's under UAC. */
static WINAPI BOOL tt_WTSQueryUserToken(ULONG session, HANDLE *out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = nullptr;
    if (!tt_session0) { tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }
    if (session == 0) { tt_set_last_error(1008 /* ERROR_NO_TOKEN */); return FALSE; }
    if (session != 1) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *dup_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
    typedef BOOL (WINAPI *info_t)(HANDLE, int, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    close_t close = (close_t)tt_builtin_lookup("kernel32", "CloseHandle");
    info_t info = (info_t)tt_builtin_lookup("advapi32", "GetTokenInformation");
    HANDLE tok = nullptr;
    if (!((opt_t)tt_builtin_lookup("advapi32", "OpenProcessToken"))((HANDLE)(intptr_t)-1, 0x2 | 0x8 /* TOKEN_DUPLICATE | TOKEN_QUERY */, &tok)) return FALSE;
    const char *u = getenv("TITANIA_UAC");
    DWORD elevated = 0, got = 0;
    if (u && *u && strcmp(u, "0") && info(tok, 20 /* TokenElevation */, &elevated, sizeof elevated, &got) && elevated) {
        HANDLE linked = nullptr;
        if (info(tok, 19 /* TokenLinkedToken */, &linked, sizeof linked, &got) && linked) { close(tok); tok = linked; }
    }
    BOOL ok = ((dup_t)tt_builtin_lookup("advapi32", "DuplicateTokenEx"))(tok, 0xF01FF /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out);
    close(tok);
    DWORD console = 1;   /* the token is the console session's: CreateProcessAsUser with it starts a session-1 program */
    if (ok && !((BOOL (WINAPI *)(HANDLE, int, void *, DWORD))tt_builtin_lookup("advapi32", "SetTokenInformation"))(*out, 12 /* TokenSessionId */, &console, sizeof console)) {
        DWORD e = tt_get_last_error(); close(*out); *out = nullptr; tt_set_last_error(e); return FALSE;
    }
    return ok;
}

/* ------------------------------------------------------------------ power */

struct PROC_POWER_INFO { ULONG Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState; };
static long read_long(const std::string &p)
{
    FILE *f = fopen(p.c_str(), "r");
    if (!f) return -1;
    long v = -1;
    if (fscanf(f, "%ld", &v) != 1) v = -1;
    fclose(f);
    return v;
}
static bool on_battery_machine()
{
    DIR *d = opendir("/sys/class/power_supply");
    if (!d) return false;
    bool bat = false;
    while (dirent *e = readdir(d)) {
        std::string t = std::string("/sys/class/power_supply/") + e->d_name + "/type";
        FILE *f = fopen(t.c_str(), "r");
        if (!f) continue;
        char b[32] = ""; if (fgets(b, sizeof b, f) && !strncmp(b, "Battery", 7)) bat = true;
        fclose(f);
    }
    closedir(d);
    return bat;
}
static WINAPI LONG tt_CallNtPowerInformation(int level, void *in, ULONG inl, void *out, ULONG outl)
{
    (void)in; (void)inl;
    switch (level) {
    case 11: {   /* ProcessorInformation: one PROCESSOR_POWER_INFORMATION per CPU */
        long n = sysconf(_SC_NPROCESSORS_CONF);
        if (!out || outl < n * sizeof(PROC_POWER_INFO)) return (LONG)0xC0000023;   /* STATUS_BUFFER_TOO_SMALL */
        PROC_POWER_INFO *p = (PROC_POWER_INFO *)out;
        for (long i = 0; i < n; i++) {
            std::string base = "/sys/devices/system/cpu/cpu" + std::to_string(i) + "/cpufreq/";
            long mx = read_long(base + "cpuinfo_max_freq"), cur = read_long(base + "scaling_cur_freq"), lim = read_long(base + "scaling_max_freq");
            p[i] = {};
            p[i].Number = (ULONG)i;
            p[i].MaxMhz = mx > 0 ? (ULONG)(mx / 1000) : 2000;
            p[i].CurrentMhz = cur > 0 ? (ULONG)(cur / 1000) : p[i].MaxMhz;
            p[i].MhzLimit = lim > 0 ? (ULONG)(lim / 1000) : p[i].MaxMhz;
            p[i].MaxIdleState = 1;
        }
        return 0;
    }
    case 14: case 15:   /* LastWakeTime, LastSleepTime: ULONGLONG in 100 ns */
        if (!out || outl < 8) return (LONG)0xC0000023;
        *(ULONGLONG *)out = 0;
        return 0;
    case 16:   /* SystemExecutionState */
        if (!out || outl < 4) return (LONG)0xC0000023;
        *(ULONG *)out = 0x80000000;   /* ES_CONTINUOUS */
        return 0;
    case 4: case 5:   /* SystemPowerCapabilities, SystemBatteryState: zeroed beyond the basics */
        if (!out) return (LONG)0xC000000D;
        memset(out, 0, outl);
        if (level == 5 && outl >= 4) { ((BYTE *)out)[0] = 1; /* AcOnLine */ ((BYTE *)out)[1] = on_battery_machine(); }
        if (level == 4 && outl >= 1) ((BYTE *)out)[0] = 1;   /* PowerButtonPresent */
        return 0;
    }
    return (LONG)0xC000000D;   /* STATUS_INVALID_PARAMETER */
}
/* POWER_PLATFORM_ROLE values */
enum {
    PlatformRoleUnspecified_       = 0,
    PlatformRoleDesktop_           = 1,
    PlatformRoleMobile_            = 2,
    PlatformRoleWorkstation_       = 3,
    PlatformRoleEnterpriseServer_  = 4,
    PlatformRoleSOHOServer_        = 5,
    PlatformRoleAppliancePC_       = 6,
    PlatformRolePerformanceServer_ = 7,
    PlatformRoleSlate_             = 8,
};
static pthread_once_t platform_role_once = PTHREAD_ONCE_INIT;
static int cached_platform_role_v2 = PlatformRoleDesktop_;
static void detect_platform_role(void)
{
    long ct = read_long("/sys/class/dmi/id/chassis_type");
    switch (ct) {
    case 3: case 4: case 5: case 6: case 7: case 13: case 15: case 16: case 24: case 35: case 36:
        cached_platform_role_v2 = PlatformRoleDesktop_;
        return;
    case 8: case 9: case 10: case 11: case 12: case 14: case 31: case 32:
        cached_platform_role_v2 = PlatformRoleMobile_;
        return;
    case 30:
        cached_platform_role_v2 = PlatformRoleSlate_;
        return;
    case 17: case 23: case 25: case 28: case 29:
        cached_platform_role_v2 = PlatformRoleEnterpriseServer_;
        return;
    case 33: case 34:
        cached_platform_role_v2 = PlatformRoleAppliancePC_;
        return;
    default:
        cached_platform_role_v2 = on_battery_machine() ? PlatformRoleMobile_ : PlatformRoleDesktop_;
        return;
    }
}
static WINAPI int tt_PowerDeterminePlatformRoleEx(ULONG version)
{
    if (version != 1 && version != 2) return PlatformRoleUnspecified_;
    pthread_once(&platform_role_once, detect_platform_role);
    int role = cached_platform_role_v2;
    if (version == 1 && role == PlatformRoleSlate_) return PlatformRoleMobile_;
    return role;
}
static WINAPI int tt_PowerDeterminePlatformRole(void) { return tt_PowerDeterminePlatformRoleEx(1); }
static const GUID balanced_scheme = { 0x381b4222, 0xf694, 0x41f0, { 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e } };
static const GUID high_perf_scheme = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
static const GUID power_saver_scheme = { 0xa1841308, 0x3541, 0x4fab, { 0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a } };
static WINAPI DWORD tt_PowerGetActiveScheme(HANDLE root, GUID **out)
{
    (void)root;
    if (!out) return ERROR_INVALID_PARAMETER;
    *out = (GUID *)tt_local_alloc(sizeof(GUID), false);   /* the caller frees it with LocalFree */
    **out = balanced_scheme;
    return 0;
}
namespace {
constexpr GUID pwr_guid(uint32_t d1, uint16_t d2, uint16_t d3, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7)
{
    return GUID{ d1, d2, d3, { b0, b1, b2, b3, b4, b5, b6, b7 } };
}
bool guid_eq(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) == 0; }
const GUID SUB_VIDEO   = pwr_guid(0x7516b95f, 0xf776, 0x4464, 0x8c, 0x53, 0x06, 0x16, 0x7f, 0x40, 0xcc, 0x99);
const GUID SUB_SLEEP   = pwr_guid(0x238c9fa8, 0x0aad, 0x41ed, 0x83, 0xf4, 0x97, 0xbe, 0x24, 0x2c, 0x8f, 0x20);
const GUID SUB_BUTTONS = pwr_guid(0x4f971e89, 0xeebd, 0x4455, 0xa8, 0xde, 0x9e, 0x59, 0x04, 0x0e, 0x73, 0x47);
const GUID SUB_PROC    = pwr_guid(0x54533251, 0x82be, 0x4824, 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00);
const GUID SUB_DISK    = pwr_guid(0x0012ee47, 0x9041, 0x4b5d, 0x9b, 0x77, 0x53, 0x5f, 0xba, 0x8b, 0x14, 0x42);
const GUID SUB_BATTERY = pwr_guid(0xe73a048d, 0xbf27, 0x4f12, 0x97, 0x31, 0x8b, 0x20, 0x76, 0xe8, 0x89, 0x1f);
const GUID NO_SUBGROUP = pwr_guid(0xfea3413e, 0x7e05, 0x4911, 0x9a, 0x71, 0x70, 0x03, 0x31, 0xf1, 0xc2, 0x94);
struct pwr_setting_entry {
    GUID subgroup;
    GUID setting;
    DWORD ac[3];   /* 0: Balanced, 1: High Perf, 2: Power Saver */
    DWORD dc[3];
};
const pwr_setting_entry pwr_settings[] = {
    /* Video */
    { SUB_VIDEO,   pwr_guid(0x3c0bc021, 0xc8a8, 0x4e07, 0xa9, 0x73, 0x6b, 0x14, 0xcb, 0xcb, 0x2b, 0x7e), { 600, 900, 300 },   { 300, 600, 180 } },   /* GUID_VIDEO_POWERDOWN_TIMEOUT */
    { SUB_VIDEO,   pwr_guid(0x17aaa29b, 0x8b43, 0x4b94, 0xaa, 0xfe, 0x35, 0xf6, 0x4d, 0xaa, 0xf1, 0xee), { 300, 0, 120 },     { 120, 300, 60 } },    /* GUID_VIDEO_DIM_TIMEOUT */
    { SUB_VIDEO,   pwr_guid(0xaded5e82, 0xb909, 0x4619, 0x99, 0x49, 0xf5, 0xd7, 0x1d, 0xac, 0x0b, 0xcb), { 100, 100, 80 },    { 70, 100, 50 } },     /* GUID_DEVICE_POWER_POLICY_VIDEO_BRIGHTNESS */
    { SUB_VIDEO,   pwr_guid(0xfbd9aa66, 0x9553, 0x4097, 0xba, 0x44, 0xed, 0x6e, 0x9d, 0x65, 0xea, 0xb8), { 0, 0, 0 },         { 0, 0, 0 } },         /* GUID_VIDEO_ADAPTIVE_DISPLAY_BRIGHTNESS */
    /* Sleep */
    { SUB_SLEEP,   pwr_guid(0x29f6c1db, 0x86da, 0x48c5, 0x9f, 0xdb, 0xf2, 0xb6, 0x7b, 0x1f, 0x44, 0xda), { 1800, 0, 900 },    { 900, 1800, 600 } },  /* GUID_STANDBY_TIMEOUT */
    { SUB_SLEEP,   pwr_guid(0x9d7815a6, 0x7ee4, 0x497e, 0x88, 0x88, 0x51, 0x5a, 0x05, 0xf0, 0x23, 0x64), { 0, 0, 0 },         { 10800, 0, 3600 } },  /* GUID_HIBERNATE_TIMEOUT */
    { SUB_SLEEP,   pwr_guid(0x7bc4a2f9, 0xd8fc, 0x4469, 0xb0, 0x7b, 0x33, 0xeb, 0x78, 0x5a, 0xac, 0xa0), { 120, 120, 120 },   { 120, 120, 120 } },   /* GUID_UNATTEND_SLEEP_TIMEOUT */
    { SUB_SLEEP,   pwr_guid(0xabfc2519, 0x3608, 0x4c2a, 0x94, 0xea, 0x17, 0x1b, 0x0e, 0xd5, 0x46, 0xab), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_ALLOW_STANDBY_STATES */
    { SUB_SLEEP,   pwr_guid(0xbd3b718a, 0x0680, 0x4d9d, 0x8a, 0xb2, 0xe1, 0xd2, 0xb4, 0xac, 0x80, 0x6d), { 1, 1, 1 },         { 0, 0, 0 } },         /* GUID_ALLOW_RTC_WAKE */
    /* System Buttons & Lid */
    { SUB_BUTTONS, pwr_guid(0x5ca83367, 0x6e45, 0x459f, 0xa2, 0x7b, 0x47, 0x6b, 0x1d, 0x01, 0xc9, 0x36), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_LIDCLOSE_ACTION */
    { SUB_BUTTONS, pwr_guid(0x7648efa3, 0xdd9c, 0x4e3e, 0xb5, 0x66, 0x50, 0xf9, 0x29, 0x38, 0x62, 0x80), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_POWERBUTTON_ACTION */
    { SUB_BUTTONS, pwr_guid(0x96996bc0, 0xad50, 0x47ec, 0x92, 0x3b, 0x6f, 0x41, 0x87, 0x4d, 0xd9, 0xeb), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_SLEEPBUTTON_ACTION */
    /* Processor */
    { SUB_PROC,    pwr_guid(0x893dee8e, 0x2bef, 0x41e0, 0x89, 0xc6, 0xb5, 0x5d, 0x09, 0x29, 0x96, 0x4c), { 5, 100, 5 },       { 5, 100, 5 } },       /* GUID_PROCESSOR_THROTTLE_MINIMUM */
    { SUB_PROC,    pwr_guid(0xbc5038f7, 0x23e0, 0x4960, 0x96, 0xda, 0x33, 0xab, 0xaf, 0x59, 0x35, 0xec), { 100, 100, 100 },   { 100, 100, 70 } },    /* GUID_PROCESSOR_THROTTLE_MAXIMUM */
    { SUB_PROC,    pwr_guid(0xbe337238, 0x0d82, 0x4146, 0xa9, 0x60, 0x4f, 0x37, 0x49, 0xd4, 0x70, 0xc7), { 2, 2, 0 },         { 2, 2, 0 } },         /* GUID_PROCESSOR_PERF_BOOST_MODE */
    { SUB_PROC,    pwr_guid(0x94d3a615, 0xa899, 0x4ac5, 0xae, 0x2b, 0xe4, 0xd8, 0xf6, 0x34, 0x36, 0x7f), { 1, 1, 0 },         { 0, 1, 0 } },         /* GUID_SYSTEM_COOLING_POLICY */
    /* Disk */
    { SUB_DISK,    pwr_guid(0x6738e2c4, 0xe8a5, 0x4a42, 0xb1, 0x6a, 0xe0, 0x40, 0xe7, 0x69, 0x75, 0x6e), { 1200, 0, 600 },    { 600, 1200, 300 } },  /* GUID_DISK_POWERDOWN_TIMEOUT */
    /* Battery */
    { SUB_BATTERY, pwr_guid(0x9a66d8d7, 0x4ff7, 0x4ef9, 0xb5, 0xa2, 0x5a, 0x32, 0x6c, 0xa2, 0xa4, 0x69), { 5, 5, 5 },         { 5, 5, 5 } },         /* GUID_BATTERY_DISCHARGE_LEVEL_0 */
    { SUB_BATTERY, pwr_guid(0x8183ba9a, 0xe910, 0x48da, 0x87, 0x69, 0x14, 0xae, 0x6d, 0xc1, 0x17, 0x0a), { 10, 10, 10 },      { 10, 10, 10 } },      /* GUID_BATTERY_DISCHARGE_LEVEL_1 */
};
int power_scheme_index(const GUID *scheme)
{
    if (!scheme || guid_eq(*scheme, balanced_scheme)) return 0;
    if (guid_eq(*scheme, high_perf_scheme)) return 1;
    if (guid_eq(*scheme, power_saver_scheme)) return 2;
    return -1;
}
DWORD power_lookup_dword(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, bool ac, DWORD *out)
{
    if (root || !setting) return ERROR_INVALID_PARAMETER;
    int si = power_scheme_index(scheme);
    if (si < 0) return 2;   /* ERROR_FILE_NOT_FOUND */
    for (const auto &e : pwr_settings) {
        if (!guid_eq(e.setting, *setting)) continue;
        if (sub && !guid_eq(*sub, NO_SUBGROUP) && !guid_eq(e.subgroup, *sub)) continue;
        *out = ac ? e.ac[si] : e.dc[si];
        return 0;
    }
    return 2;   /* ERROR_FILE_NOT_FOUND */
}
DWORD power_read_value_impl(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size, bool ac)
{
    if (!size) return ERROR_INVALID_PARAMETER;
    DWORD val = 0;
    DWORD err = power_lookup_dword(root, scheme, sub, setting, ac, &val);
    if (err) return err;
    if (type) *type = 4 /* REG_DWORD */;
    if (!buf) {
        *size = sizeof(DWORD);
        return 0;
    }
    if (*size < sizeof(DWORD)) {
        *size = sizeof(DWORD);
        return 234;   /* ERROR_MORE_DATA */
    }
    memcpy(buf, &val, sizeof(DWORD));
    *size = sizeof(DWORD);
    return 0;
}
DWORD power_read_index_impl(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v, bool ac)
{
    if (!v) return ERROR_INVALID_PARAMETER;
    return power_lookup_dword(root, scheme, sub, setting, ac, v);
}
}
static WINAPI DWORD tt_PowerReadACValue(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size)
{ return power_read_value_impl(root, scheme, sub, setting, type, buf, size, true); }
static WINAPI DWORD tt_PowerReadDCValue(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size)
{ return power_read_value_impl(root, scheme, sub, setting, type, buf, size, false); }
static WINAPI DWORD tt_PowerReadACValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v)
{ return power_read_index_impl(root, scheme, sub, setting, v, true); }
static WINAPI DWORD tt_PowerReadDCValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v)
{ return power_read_index_impl(root, scheme, sub, setting, v, false); }

/* ------------------------------------------------------------------ handles and time */

static WINAPI BOOL tt_CompareObjectHandles(HANDLE a, HANDLE b)
{
    if (a == b) return TRUE;
    tt::Ref x = tt::handle(a), y = tt::handle(b);
    return x && y && x.get() == y.get();
}
/* the interrupt time now (QueryInterruptTime reads it at the page's last tick): with the time spent suspended,
 * GetTickCount's clock; the unbiased one without it, on CLOCK_MONOTONIC (include/titania.h; QPC counts it, as on Windows). Both void on Windows; a
 * NULL pointer is ignored here (Windows faults). Bug: neither followed TITANIA_TICK_START_MS like the rest. */
static WINAPI void tt_QueryInterruptTimePrecise(ULONGLONG *t) { if (t) *t = tt_tick_100ns(); }
static WINAPI void tt_QueryUnbiasedInterruptTimePrecise(ULONGLONG *t) { if (t) *t = tt_unbiased_100ns(); }

/* ------------------------------------------------------------------ HSTRING
 * A string is Windows' header { flags, length, two reserved words, buffer } and a reference count,
 * followed by its characters; a reference string (WindowsCreateStringReference) is only the header,
 * inside the caller's HSTRING_HEADER, and points at the caller's buffer. The layout is Windows': code
 * that fills an HSTRING_HEADER itself and passes it as a reference string (Microsoft's GameInput
 * service, through its OneSettings client) puts the buffer pointer at offset 16. */

namespace {
struct hstr { uint32_t flags; uint32_t len; uint32_t reserved[2]; const WCHAR *buf; int refs; };   /* flags: 1 = reference */
static_assert(offsetof(hstr, buf) == 16 && offsetof(hstr, refs) == (TT_64 ? 24 : 20), "Windows' header: the buffer at 16, the count after the header");
const WCHAR empty_w[1] = { 0 };
}
static HRESULT make_hstring(const WCHAR *s, uint32_t n, hstr **out)
{
    if (n > 0x7FFFFFF0u / sizeof(WCHAR)) return (HRESULT)0x8007000E;
    hstr *h = (hstr *)tt_heap_alloc(offsetof(hstr, refs) + sizeof(int) + (n + 1) * sizeof(WCHAR), false);   /* the process heap, as Windows */
    if (!h) return (HRESULT)0x8007000E;
    WCHAR *d = (WCHAR *)((char *)h + offsetof(hstr, refs) + sizeof(int));
    if (n) memcpy(d, s, n * sizeof(WCHAR));
    d[n] = 0;
    h->flags = 0; h->len = n; h->reserved[0] = h->reserved[1] = 0; h->buf = d; h->refs = 1;
    *out = h;
    return 0;
}
static WINAPI HRESULT tt_WindowsCreateString(const WCHAR *s, uint32_t n, hstr **out)
{
    /* Windows (Wine's tests): no out is E_INVALIDARG, no characters for a length E_POINTER (both were the
     * 16-bit E_INVALIDARG 0x80000003) */
    if (!out) return (HRESULT)0x80070057;
    *out = nullptr;
    if (!s && n) return (HRESULT)0x80004003;
    if (!n) return 0;   /* the empty string is NULL */
    return make_hstring(s, n, out);
}
static WINAPI HRESULT tt_WindowsCreateStringReference(const WCHAR *s, uint32_t n, void *header, hstr **out)
{
    if (!out || !header) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    *out = nullptr;
    if (!s && n) return (HRESULT)0x80004003;           /* E_POINTER */
    if (s && s[n]) return (HRESULT)0x80000017;         /* E_STRING_NOT_NULL_TERMINATED, also for length 0 */
    if (!n) return 0;
    if (s[n]) return (HRESULT)0x80070057;   /* E_INVALIDARG: must be NUL-terminated */
    hstr *h = (hstr *)header;
    h->flags = 1; h->len = n; h->reserved[0] = h->reserved[1] = 0; h->buf = s;   /* only the header: refs would be past HSTRING_HEADER on x64 */
    *out = h;
    return 0;
}
static WINAPI HRESULT tt_WindowsDeleteString(hstr *h)
{
    if (h && !(h->flags & 1) && __atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_heap_free(h);
    return 0;
}
static WINAPI HRESULT tt_WindowsDuplicateString(hstr *h, hstr **out)
{
    if (!out) return (HRESULT)0x80070057;
    *out = nullptr;
    if (!h) return 0;
    if (h->flags & 1) return make_hstring(h->buf, h->len, out);   /* a reference becomes a real copy */
    __atomic_add_fetch(&h->refs, 1, __ATOMIC_ACQ_REL);
    *out = h;
    return 0;
}
static WINAPI const WCHAR *tt_WindowsGetStringRawBuffer(hstr *h, uint32_t *len)
{
    if (len) *len = h ? h->len : 0;
    return h ? h->buf : empty_w;
}
static WINAPI uint32_t tt_WindowsGetStringLen(hstr *h) { return h ? h->len : 0; }
static WINAPI BOOL tt_WindowsIsStringEmpty(hstr *h) { return !h || !h->len; }
static WINAPI HRESULT tt_WindowsCompareStringOrdinal(hstr *a, hstr *b, int32_t *r)
{
    if (!r) return (HRESULT)0x80070057;
    uint32_t la = a ? a->len : 0, lb = b ? b->len : 0;
    const WCHAR *pa = a ? a->buf : empty_w, *pb = b ? b->buf : empty_w;
    int c = 0;
    for (uint32_t i = 0; i < la && i < lb && !c; i++) c = pa[i] < pb[i] ? -1 : pa[i] > pb[i] ? 1 : 0;
    if (!c) c = la < lb ? -1 : la > lb ? 1 : 0;
    *r = c;
    return 0;
}
static WINAPI HRESULT tt_WindowsConcatString(hstr *a, hstr *b, hstr **out)
{
    if (!out) return (HRESULT)0x80070057;
    uint32_t la = a ? a->len : 0, lb = b ? b->len : 0;
    *out = nullptr;
    if (!la && !lb) return 0;
    std::vector<WCHAR> t(la + lb);
    if (la) memcpy(t.data(), a->buf, la * 2);
    if (lb) memcpy(t.data() + la, b->buf, lb * 2);
    return make_hstring(t.data(), la + lb, out);
}

/* Windows Error Reporting restart registration: nothing restarts programs here, but the registration
 * is kept and reported back like on Windows (GetApplicationRestartSettings) */
static pthread_mutex_t restart_lock = PTHREAD_MUTEX_INITIALIZER;
static bool restart_registered;
static std::vector<WCHAR> restart_cmd;   /* with the terminator */
static DWORD restart_flags;
static WINAPI HRESULT tt_RegisterApplicationRestart(const WCHAR *cmd, DWORD flags)
{
    size_t n = cmd ? tt_wcslen(cmd) : 0;
    if (n >= 1024 /* RESTART_MAX_CMD_LINE */ || (flags & ~0xFu)) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    pthread_mutex_lock(&restart_lock);
    static const WCHAR empty[1] = { 0 };
    const WCHAR *c = cmd ? cmd : empty;
    restart_cmd.assign(c, c + n + 1);
    restart_flags = flags;
    restart_registered = true;
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_UnregisterApplicationRestart(void)
{
    pthread_mutex_lock(&restart_lock);
    restart_registered = false;
    restart_cmd.clear();
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_GetApplicationRestartSettings(HANDLE process, WCHAR *cmd, DWORD *size, DWORD *flags)
{
    if (!process || !size) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    if (!tt_mem_writable(size, sizeof *size) || (flags && !tt_mem_writable(flags, sizeof *flags)))
        return (HRESULT)0x800703E6;   /* HRESULT_FROM_WIN32(ERROR_NOACCESS) */
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    typedef DWORD (WINAPI *gcpi_t)(void);
    static void *gpi_slot, *gcpi_slot;
    DWORD pid = ((gpi_t)tt_cached_builtin(&gpi_slot, "kernel32", "GetProcessId"))(process);
    if (!pid) return (HRESULT)0x80070006;    /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    if (pid != ((gcpi_t)tt_cached_builtin(&gcpi_slot, "kernel32", "GetCurrentProcessId"))())
        return (HRESULT)0x80070490;          /* another process's registration: not visible here (ERROR_NOT_FOUND) */
    DWORD avail = 0;
    memcpy(&avail, size, sizeof avail);
    pthread_mutex_lock(&restart_lock);
    HRESULT hr = 0;
    if (!restart_registered) hr = (HRESULT)0x80070490;   /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    else {
        DWORD need = (DWORD)restart_cmd.size();
        if (cmd && avail < need) hr = (HRESULT)0x8007007A;   /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        else if (cmd) {
            if (!tt_mem_writable(cmd, (size_t)need * sizeof(WCHAR))) hr = (HRESULT)0x800703E6;
            else memcpy(cmd, restart_cmd.data(), (size_t)need * sizeof(WCHAR));
        }
        if (hr != (HRESULT)0x800703E6) {
            memcpy(size, &need, sizeof need);
            if (flags) memcpy(flags, &restart_flags, sizeof restart_flags);
        }
    }
    pthread_mutex_unlock(&restart_lock);
    return hr;
}
/* the handle limit of the 16-bit file API: Win32 has none, the count asked for is the count available */
static WINAPI UINT tt_SetHandleCount(UINT n) { return n; }
/* the recovery callback: kept for GetApplicationRecoveryCallback. Titania has no Windows Error Reporting to call it
 * after a crash or hang (the registration is valid on Windows too when WER never runs). A NULL callback or a ping
 * interval above RECOVERY_MAX_PING_INTERVAL (5 minutes) is E_INVALIDARG; 0 means the default 5 seconds. */
static struct { void *cb, *param; DWORD ping, flags; } recovery;
static WINAPI HRESULT tt_RegisterApplicationRecoveryCallback(void *cb, void *param, DWORD ping, DWORD flags)
{
    if (!cb || ping > 5 * 60 * 1000) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    pthread_mutex_lock(&restart_lock);
    recovery = { cb, param, ping ? ping : 5000 /* RECOVERY_DEFAULT_PING_INTERVAL */, flags };
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_UnregisterApplicationRecoveryCallback(void)
{
    pthread_mutex_lock(&restart_lock);
    recovery = {};
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_GetApplicationRecoveryCallback(HANDLE process, void **cb, void **param, DWORD *ping, DWORD *flags)
{
    if (!process || !cb) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    if (!tt_mem_writable(cb, sizeof *cb) || (param && !tt_mem_writable(param, sizeof *param)) ||
        (ping && !tt_mem_writable(ping, sizeof *ping)) || (flags && !tt_mem_writable(flags, sizeof *flags)))
        return (HRESULT)0x800703E6;   /* HRESULT_FROM_WIN32(ERROR_NOACCESS) */
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    typedef DWORD (WINAPI *gcpi_t)(void);
    static void *gpi_slot, *gcpi_slot;
    DWORD pid = ((gpi_t)tt_cached_builtin(&gpi_slot, "kernel32", "GetProcessId"))(process);
    if (!pid) return (HRESULT)0x80070006;    /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    if (pid != ((gcpi_t)tt_cached_builtin(&gcpi_slot, "kernel32", "GetCurrentProcessId"))())
        return 1 /* S_FALSE */;              /* another process's registration: not visible here */
    pthread_mutex_lock(&restart_lock);
    auto r = recovery;
    pthread_mutex_unlock(&restart_lock);
    if (!r.cb) return 1 /* S_FALSE */;       /* not registered: S_FALSE, as Windows documents */
    memcpy(cb, &r.cb, sizeof r.cb);
    if (param) memcpy(param, &r.param, sizeof r.param);
    if (ping) memcpy(ping, &r.ping, sizeof r.ping);
    if (flags) memcpy(flags, &r.flags, sizeof r.flags);
    return 0;
}

TT_EXPORTS("kernel32", session,
    TT_X(RegisterApplicationRestart), TT_X(UnregisterApplicationRestart), TT_X(GetApplicationRestartSettings), TT_X(SetHandleCount),
    TT_X(RegisterApplicationRecoveryCallback),
    TT_X(UnregisterApplicationRecoveryCallback), TT_X(GetApplicationRecoveryCallback),
    TT_X(GetUserNameExW), TT_X(GetUserNameExA), TT_X(GetComputerObjectNameW),
    TT_X(LsaConnectUntrusted),
    TT_X(LsaDeregisterLogonProcess), TT_X(LsaFreeReturnBuffer), TT_X(LsaLogonUser),
    TT_X(WTSRegisterSessionNotification), TT_X(WTSUnRegisterSessionNotification), TT_X(WTSRegisterSessionNotificationEx),
    TT_X(WTSUnRegisterSessionNotificationEx), TT_X(WTSGetActiveConsoleSessionId), TT_X(WTSFreeMemory),
    TT_X(WTSQuerySessionInformationW), TT_X(WTSQuerySessionInformationA), TT_X(WTSEnumerateSessionsW), TT_X(WTSEnumerateSessionsA), TT_X(WTSQueryUserToken),
    TT_X(WTSSendMessageW), TT_X(WTSSendMessageA),
    TT_X(CallNtPowerInformation), { "NtPowerInformation", (void *)tt_CallNtPowerInformation }, { "ZwPowerInformation", (void *)tt_CallNtPowerInformation },
    TT_X(PowerDeterminePlatformRoleEx), TT_X(PowerDeterminePlatformRole), TT_X(PowerGetActiveScheme),
    TT_X(PowerReadACValue), TT_X(PowerReadDCValue),
    TT_X(PowerReadACValueIndex), TT_X(PowerReadDCValueIndex),
    TT_X(CompareObjectHandles), TT_X(QueryInterruptTimePrecise), TT_X(QueryUnbiasedInterruptTimePrecise),
    TT_X(WindowsCreateString), TT_X(WindowsCreateStringReference), TT_X(WindowsDeleteString), TT_X(WindowsDuplicateString),
    TT_X(WindowsGetStringRawBuffer), TT_X(WindowsGetStringLen), TT_X(WindowsIsStringEmpty), TT_X(WindowsCompareStringOrdinal),
    TT_X(WindowsConcatString))   /* RoActivateInstance: src/winrt.cpp */
