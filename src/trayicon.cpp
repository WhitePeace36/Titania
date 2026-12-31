/*
 * The notification area: Shell_NotifyIcon as StatusNotifierItems (the KDE/freedesktop tray protocol that
 * Plasma, GNOME's AppIndicator extension, waybar, sway's bars and others host) on the session bus, and
 * balloons (NIF_INFO) as desktop notifications (org.freedesktop.Notifications).
 *
 * Each icon is one private bus connection that owns "org.kde.StatusNotifierItem-<pid>-<n>" and serves
 * /StatusNotifierItem (properties, Activate/ContextMenu/SecondaryActivate); it registers with the
 * StatusNotifierWatcher (org.kde, else org.freedesktop). Every bus operation runs on one native thread
 * ("tt-sni") that owns the icons' bus state. Shell_NotifyIcon never waits for the bus: it answers from the
 * caller-side list of icons and from the watcher's presence (NameHasOwner once, then NameOwnerChanged), queues
 * the work and returns, so a slow or hung desktop cannot stall the program's UI thread; registration and
 * balloons are sent without waiting for their replies (balloon ids come back to the poll loop). Only the very
 * first call waits, up to 3 s, for the thread to learn whether a watcher exists. Clicks come back as the
 * icon's callback message, posted to its window
 * as Explorer does: a primary click (Activate) is WM_LBUTTONDOWN, WM_LBUTTONUP (a second one within the
 * double-click time WM_LBUTTONDBLCLK, WM_LBUTTONUP), then NIN_SELECT from NOTIFYICON_VERSION on; the
 * context menu request WM_RBUTTONDOWN, WM_RBUTTONUP, then WM_CONTEXTMENU from NOTIFYICON_VERSION on; a
 * middle click (SecondaryActivate) WM_MBUTTONDOWN/UP. Version 4 packs them as Windows does: lParam = the
 * message | the icon's ID << 16, wParam = the point (x | y << 16); before it wParam = the ID, lParam = the
 * message. Balloons: NIN_BALLOONSHOW when shown, NIN_BALLOONUSERCLICK when clicked, NIN_BALLOONTIMEOUT when
 * it expired or the user closed it, NIN_BALLOONHIDE when it went with its icon or an empty szInfo.
 * Strings from the program go to the bus as UTF-8 with unpaired surrogates (a tip cut in the middle of an
 * emoji) and noncharacters replaced by U+FFFD: libdbus aborts the process on invalid UTF-8.
 *
 * Without a watcher on the bus (or without a session bus) there is no notification area, which on Windows
 * is Explorer not running: NIM_ADD fails (FALSE), as it does there, and the windows that tried get
 * RegisterWindowMessage("TaskbarCreated") once a watcher appears, as Explorer broadcasts it when it starts;
 * icons already added are registered with a new watcher by themselves. An icon whose window is gone is
 * removed (Explorer removes such icons too, when it notices). Not done: the tooltip popup messages
 * (NIN_POPUPOPEN/CLOSE), keyboard selection (NIN_KEYSELECT), Shell_NotifyIconGetRect (the protocol says
 * nothing about where the icon is).
 */
#include "titania.h"
#include "user.h"
#include "xwindow.h"
#include "com.h"
#include "dbus_dl.h"
#include "util/poll_eintr.h"
#include "util/try_alloc.h"
#include <poll.h>

#define TRAY_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include <pthread.h>
#include <errno.h>
#include <sys/eventfd.h>
#include <time.h>
#include <unistd.h>
#include <deque>
#include <new>
#include <string>
#include <vector>

namespace {
Dbus &dbus = tt_dbus;
enum { T_STRING = 's', T_INT32 = 'i', T_UINT32 = 'u', T_BOOLEAN = 'b', T_ARRAY = 'a', T_BYTE = 'y', T_VARIANT = 'v', T_STRUCT = 'r',
       T_DICT = 'e', T_OBJECT_PATH = 'o' };
enum { MSG_METHOD_CALL = 1, MSG_METHOD_RETURN = 2, MSG_ERROR = 3, MSG_SIGNAL = 4 };

/* NOTIFYICONDATAW/A as programs pass them (the pointer size's natural layout); cbSize says how much is there */
struct NIDW { DWORD cbSize; HWND hWnd; UINT uID, uFlags, uCallbackMessage; HICON hIcon; WCHAR szTip[128]; DWORD dwState, dwStateMask;
              WCHAR szInfo[256]; UINT uVersion; WCHAR szInfoTitle[64]; DWORD dwInfoFlags; GUID guidItem; HICON hBalloonIcon; };
struct NIDA { DWORD cbSize; HWND hWnd; UINT uID, uFlags, uCallbackMessage; HICON hIcon; char szTip[128]; DWORD dwState, dwStateMask;
              char szInfo[256]; UINT uVersion; char szInfoTitle[64]; DWORD dwInfoFlags; GUID guidItem; HICON hBalloonIcon; };
/* what a size covers: 1 NOTIFYICONDATA_V1 (64-character tip), 2 V2 (state, balloon, version), 3 V3 (GUID), 4 all
 * (balloon icon); 0 too small. No size at all is taken as version 1 */
template <class N> int level_of(DWORD cb, size_t ch)
{
    if (cb >= sizeof(N)) return 4;
    if (cb >= offsetof(N, hBalloonIcon)) return 3;
    if (cb >= offsetof(N, guidItem)) return 2;
    if (cb >= offsetof(N, szTip) + 64 * ch) return 1;
    return cb ? 0 : 1;
}
enum { NIM_ADD_ = 0, NIM_MODIFY_ = 1, NIM_DELETE_ = 2, NIM_SETFOCUS_ = 3, NIM_SETVERSION_ = 4 };
enum { NIF_MESSAGE_ = 1, NIF_ICON_ = 2, NIF_TIP_ = 4, NIF_STATE_ = 8, NIF_INFO_ = 0x10, NIF_GUID_ = 0x20 };
enum { NIS_HIDDEN_ = 1 };
enum { NIIF_INFO_ = 1, NIIF_WARNING_ = 2, NIIF_ERROR_ = 3, NIIF_USER_ = 4, NIIF_NOSOUND_ = 0x10 };
enum { NIN_SELECT_ = 0x400, NIN_BALLOONSHOW_ = 0x402, NIN_BALLOONHIDE_ = 0x403, NIN_BALLOONTIMEOUT_ = 0x404, NIN_BALLOONUSERCLICK_ = 0x405 };

/* one call's data, in UTF-16 (the A function converts), and what it covers */
struct Req {
    int level; HWND hwnd; UINT id, flags, cbmsg; HICON icon, balloon_icon; DWORD state, state_mask, info_flags; UINT version;
    std::u16string tip, info, info_title; GUID guid;
};

struct Icon {
    HWND hwnd; UINT id; bool by_guid; GUID guid;
    UINT cbmsg = 0, version = 0;
    std::string tip; bool hidden = false;
    int iw = 0, ih = 0; std::vector<uint8_t> argb;   /* ARGB32, network byte order (the protocol's) */
    DBusConnection *c = nullptr; std::string name; const char *iface = "org.kde.StatusNotifierItem";
    uint64_t last_click = 0;
    uint32_t balloon = 0; bool balloon_clicked = false, balloon_cancel = false;
};
std::vector<Icon *> icons;              /* tt-sni thread only (jobs run there) */
DBusConnection *mon;                    /* watches the watchers' names; notifications (tt-sni) */
bool has_kde, has_fd;                   /* which watchers own their names (tt-sni) */
struct PendingBalloon { uint32_t serial; Icon *ic; };
std::vector<PendingBalloon> pending_balloons;   /* Notify calls whose id has not come back (tt-sni) */
UINT taskbar_created;                   /* RegisterWindowMessage("TaskbarCreated") */
std::string app_id;                     /* the program's file name, without .exe */
unsigned next_n;

/* the callers' side, under reg_lock: which icons exist (Shell_NotifyIcon answers from it without waiting for
 * the bus), whether a watcher is there (-1: not known yet, 0 none, 1 org.kde, 2 org.freedesktop) and the
 * windows to tell when one appears */
struct Key { HWND hwnd; UINT id; bool by_guid; GUID guid; };
pthread_mutex_t reg_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t state_cond = PTHREAD_COND_INITIALIZER;
std::vector<Key> reg;
int watcher_state = -1;
std::vector<HWND> taskbar_waiters;

/* the work queue to tt-sni (a job is owned by the queue, then by the thread) */
struct Job;
pthread_mutex_t q_lock = PTHREAD_MUTEX_INITIALIZER;
std::deque<Job *> jobs;
int wake_fd = -1;
bool thread_up;

uint64_t now_ms() { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + (uint64_t)t.tv_nsec / 1000000; }
std::string u8(const std::u16string &s) { return tt_dbus_utf8(s); }
void post(Icon *ic, UINT msg, int x = 0, int y = 0)
{
    if (!ic->cbmsg) return;   /* no NIF_MESSAGE: nothing to tell */
    if (ic->version >= 4) tt_post_native(ic->hwnd, ic->cbmsg, (WPARAM)(((UINT)y & 0xFFFF) << 16 | ((UINT)x & 0xFFFF)), (LPARAM)((ic->id & 0xFFFF) << 16 | (msg & 0xFFFF)));
    else tt_post_native(ic->hwnd, ic->cbmsg, (WPARAM)ic->id, (LPARAM)msg);
}

/* ------------------------------------------------------------------ message building */
void append_str(DBusMessageIter_ *it, const char *s) { tt_dbus_append_str(it, s); }
void append_pixmaps(DBusMessageIter_ *it, const Icon *ic)   /* a(iiay) */
{
    DBusMessageIter_ arr;
    dbus.iter_open_container(it, T_ARRAY, "(iiay)", &arr);
    if (ic && ic->iw > 0) {
        DBusMessageIter_ st, bytes;
        dbus.iter_open_container(&arr, T_STRUCT, nullptr, &st);
        int w = ic->iw, h = ic->ih;
        dbus.iter_append_basic(&st, T_INT32, &w); dbus.iter_append_basic(&st, T_INT32, &h);
        dbus.iter_open_container(&st, T_ARRAY, "y", &bytes);
        const uint8_t *p = ic->argb.data();
        dbus.iter_append_fixed_array(&bytes, T_BYTE, &p, (int)ic->argb.size());
        dbus.iter_close_container(&st, &bytes);
        dbus.iter_close_container(&arr, &st);
    }
    dbus.iter_close_container(it, &arr);
}
/* one property's value into a variant; false: no such property */
bool append_prop(DBusMessageIter_ *it, const Icon *ic, const char *p)
{
    struct { const char *name, *sig; } const props[] = {
        { "Category", "s" }, { "Id", "s" }, { "Title", "s" }, { "Status", "s" }, { "WindowId", "i" }, { "IconName", "s" },
        { "IconPixmap", "a(iiay)" }, { "OverlayIconName", "s" }, { "OverlayIconPixmap", "a(iiay)" }, { "AttentionIconName", "s" },
        { "AttentionIconPixmap", "a(iiay)" }, { "AttentionMovieName", "s" }, { "ToolTip", "(sa(iiay)ss)" }, { "ItemIsMenu", "b" },
    };
    const char *sig = nullptr;
    for (auto &q : props) if (!strcmp(q.name, p)) sig = q.sig;
    if (!sig) return false;
    DBusMessageIter_ v;
    dbus.iter_open_container(it, T_VARIANT, sig, &v);
    if (!strcmp(p, "Category")) append_str(&v, "ApplicationStatus");
    else if (!strcmp(p, "Id")) append_str(&v, app_id.c_str());
    else if (!strcmp(p, "Title")) append_str(&v, ic->tip.empty() ? app_id.c_str() : ic->tip.c_str());
    else if (!strcmp(p, "Status")) append_str(&v, ic->hidden ? "Passive" : "Active");
    else if (!strcmp(p, "WindowId")) { int z = 0; dbus.iter_append_basic(&v, T_INT32, &z); }
    else if (!strcmp(p, "IconPixmap")) append_pixmaps(&v, ic);
    else if (!strcmp(p, "OverlayIconPixmap") || !strcmp(p, "AttentionIconPixmap")) append_pixmaps(&v, nullptr);
    else if (!strcmp(p, "ToolTip")) {
        DBusMessageIter_ st;
        dbus.iter_open_container(&v, T_STRUCT, nullptr, &st);
        append_str(&st, ""); append_pixmaps(&st, nullptr); append_str(&st, ic->tip.c_str()); append_str(&st, "");
        dbus.iter_close_container(&v, &st);
    } else if (!strcmp(p, "ItemIsMenu")) { unsigned f = 0; dbus.iter_append_basic(&v, T_BOOLEAN, &f); }
    else append_str(&v, "");   /* the icon names: we have pixmaps */
    dbus.iter_close_container(it, &v);
    return true;
}
void send_and_unref(DBusConnection *c, DBusMessage *m) { if (m) { dbus.send(c, m, nullptr); dbus.message_unref(m); } }
void signal(Icon *ic, const char *member, const char *status = nullptr)
{
    if (!ic->c) return;
    DBusMessage *m = dbus.new_signal("/StatusNotifierItem", ic->iface, member);
    if (m && status) { DBusMessageIter_ it; dbus.iter_init_append(m, &it); append_str(&it, status); }
    send_and_unref(ic->c, m);
    dbus.flush(ic->c);
}

/* ------------------------------------------------------------------ the host's calls */
bool get_ii(DBusMessage *m, int *x, int *y)
{
    DBusMessageIter_ it;
    if (!dbus.iter_init(m, &it) || dbus.iter_get_arg_type(&it) != T_INT32) return false;
    dbus.iter_get_basic(&it, x);
    if (!dbus.iter_next(&it) || dbus.iter_get_arg_type(&it) != T_INT32) return false;
    dbus.iter_get_basic(&it, y);
    return true;
}
const char *get_s(DBusMessage *m, int idx)
{
    DBusMessageIter_ it;
    if (!dbus.iter_init(m, &it)) return nullptr;
    for (int i = 0; i < idx; i++) if (!dbus.iter_next(&it)) return nullptr;
    if (dbus.iter_get_arg_type(&it) != T_STRING) return nullptr;
    const char *s = nullptr; dbus.iter_get_basic(&it, &s);
    return s;
}
const char *const INTROSPECT =
    "<!DOCTYPE node PUBLIC \"-//freedesktop//DTD D-BUS Object Introspection 1.0//EN\" \"http://www.freedesktop.org/standards/dbus/1.0/introspect.dtd\">\n"
    "<node><interface name=\"org.kde.StatusNotifierItem\">"
    "<property name=\"Category\" type=\"s\" access=\"read\"/><property name=\"Id\" type=\"s\" access=\"read\"/>"
    "<property name=\"Title\" type=\"s\" access=\"read\"/><property name=\"Status\" type=\"s\" access=\"read\"/>"
    "<property name=\"WindowId\" type=\"i\" access=\"read\"/><property name=\"IconName\" type=\"s\" access=\"read\"/>"
    "<property name=\"IconPixmap\" type=\"a(iiay)\" access=\"read\"/><property name=\"OverlayIconName\" type=\"s\" access=\"read\"/>"
    "<property name=\"OverlayIconPixmap\" type=\"a(iiay)\" access=\"read\"/><property name=\"AttentionIconName\" type=\"s\" access=\"read\"/>"
    "<property name=\"AttentionIconPixmap\" type=\"a(iiay)\" access=\"read\"/><property name=\"AttentionMovieName\" type=\"s\" access=\"read\"/>"
    "<property name=\"ToolTip\" type=\"(sa(iiay)ss)\" access=\"read\"/><property name=\"ItemIsMenu\" type=\"b\" access=\"read\"/>"
    "<method name=\"ContextMenu\"><arg name=\"x\" type=\"i\" direction=\"in\"/><arg name=\"y\" type=\"i\" direction=\"in\"/></method>"
    "<method name=\"Activate\"><arg name=\"x\" type=\"i\" direction=\"in\"/><arg name=\"y\" type=\"i\" direction=\"in\"/></method>"
    "<method name=\"SecondaryActivate\"><arg name=\"x\" type=\"i\" direction=\"in\"/><arg name=\"y\" type=\"i\" direction=\"in\"/></method>"
    "<method name=\"Scroll\"><arg name=\"delta\" type=\"i\" direction=\"in\"/><arg name=\"orientation\" type=\"s\" direction=\"in\"/></method>"
    "<method name=\"ProvideXdgActivationToken\"><arg name=\"token\" type=\"s\" direction=\"in\"/></method>"
    "<signal name=\"NewTitle\"/><signal name=\"NewIcon\"/><signal name=\"NewToolTip\"/><signal name=\"NewStatus\"><arg name=\"status\" type=\"s\"/></signal>"
    "</interface><interface name=\"org.freedesktop.DBus.Properties\"/><interface name=\"org.freedesktop.DBus.Introspectable\"/></node>\n";
bool sni_iface(const char *i) { return !i || !strcmp(i, "org.kde.StatusNotifierItem") || !strcmp(i, "org.freedesktop.StatusNotifierItem"); }
void handle_call(Icon *ic, DBusMessage *m)
{
    const char *iface = dbus.get_interface(m), *member = dbus.get_member(m);
    if (!member) return;
    DBusMessage *r = nullptr;
    int x = 0, y = 0;
    if (iface && !strcmp(iface, "org.freedesktop.DBus.Properties") && !strcmp(member, "Get")) {
        const char *i = get_s(m, 0), *p = get_s(m, 1);
        r = dbus.new_method_return(m);
        if (!r) return;
        DBusMessageIter_ it; dbus.iter_init_append(r, &it);
        if (!p || !i || !sni_iface(i) || !append_prop(&it, ic, p)) { dbus.message_unref(r); r = dbus.new_error(m, "org.freedesktop.DBus.Error.UnknownProperty", "no such property"); }
    } else if (iface && !strcmp(iface, "org.freedesktop.DBus.Properties") && !strcmp(member, "GetAll")) {
        const char *i = get_s(m, 0);
        r = dbus.new_method_return(m);
        if (!r) return;
        DBusMessageIter_ it, arr; dbus.iter_init_append(r, &it);
        dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
        if (i && sni_iface(i)) {
            static const char *const all[] = { "Category", "Id", "Title", "Status", "WindowId", "IconName", "IconPixmap", "OverlayIconName",
                                               "OverlayIconPixmap", "AttentionIconName", "AttentionIconPixmap", "AttentionMovieName", "ToolTip", "ItemIsMenu" };
            for (const char *p : all) {
                DBusMessageIter_ e;
                dbus.iter_open_container(&arr, T_DICT, nullptr, &e);
                append_str(&e, p); append_prop(&e, ic, p);
                dbus.iter_close_container(&arr, &e);
            }
        }
        dbus.iter_close_container(&it, &arr);
    } else if (iface && !strcmp(iface, "org.freedesktop.DBus.Introspectable") && !strcmp(member, "Introspect")) {
        r = dbus.new_method_return(m);
        if (!r) return;
        DBusMessageIter_ it; dbus.iter_init_append(r, &it); append_str(&it, INTROSPECT);
    } else if (iface && !strcmp(iface, "org.freedesktop.DBus.Peer") && !strcmp(member, "Ping")) {
        r = dbus.new_method_return(m);
    } else if (sni_iface(iface) && !strcmp(member, "Activate") && get_ii(m, &x, &y)) {
        if (x || y) tt_user_set_cursor_pos_hint(x, y);
        uint64_t t = now_ms();
        bool dbl = ic->last_click && t - ic->last_click < 500;   /* GetDoubleClickTime's default */
        ic->last_click = dbl ? 0 : t;
        post(ic, dbl ? 0x0203 /* WM_LBUTTONDBLCLK */ : 0x0201 /* WM_LBUTTONDOWN */, x, y);
        post(ic, 0x0202 /* WM_LBUTTONUP */, x, y);
        if (ic->version >= 3) post(ic, NIN_SELECT_, x, y);
        r = dbus.new_method_return(m);
    } else if (sni_iface(iface) && !strcmp(member, "ContextMenu") && get_ii(m, &x, &y)) {
        if (x || y) tt_user_set_cursor_pos_hint(x, y);
        tt_wl_note_tray_menu();
        post(ic, 0x0204 /* WM_RBUTTONDOWN */, x, y);
        post(ic, 0x0205 /* WM_RBUTTONUP */, x, y);
        if (ic->version >= 3) post(ic, 0x007B /* WM_CONTEXTMENU */, x, y);
        r = dbus.new_method_return(m);
    } else if (sni_iface(iface) && !strcmp(member, "SecondaryActivate") && get_ii(m, &x, &y)) {
        if (x || y) tt_user_set_cursor_pos_hint(x, y);
        post(ic, 0x0207 /* WM_MBUTTONDOWN */, x, y);
        post(ic, 0x0208 /* WM_MBUTTONUP */, x, y);
        r = dbus.new_method_return(m);
    } else if (sni_iface(iface) && !strcmp(member, "ProvideXdgActivationToken")) {
        const char *tok = get_s(m, 0);
        if (tok && *tok) tt_wl_set_tray_activation_token(tok);
        r = dbus.new_method_return(m);
    } else if (sni_iface(iface) && !strcmp(member, "Scroll")) {
        r = dbus.new_method_return(m);   /* the notification area has no wheel messages */
    } else r = dbus.new_error(m, "org.freedesktop.DBus.Error.UnknownMethod", "no such method");
    send_and_unref(ic->c, r);
    dbus.flush(ic->c);
}

/* ------------------------------------------------------------------ the watcher */
DBusConnection *connect_session()
{
    if (!tt_dbus_load() || !dbus.get_unix_fd) return nullptr;
    DBusError_ err; dbus.error_init(&err);
    DBusConnection *c = dbus.bus_get_private(TT_DBUS_SESSION, &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    if (c) dbus.set_exit_on_disconnect(c, 0);
    return c;
}
void close_conn(DBusConnection *&c) { if (c) { dbus.connection_close(c); dbus.connection_unref(c); c = nullptr; } }
int state_now() { return has_kde ? 1 : has_fd ? 2 : 0; }
void set_state(int st)
{
    pthread_mutex_lock(&reg_lock);
    watcher_state = st;
    pthread_cond_broadcast(&state_cond);
    pthread_mutex_unlock(&reg_lock);
}
/* the windows that found no notification area are told one is there (after the state changed: they add their
 * icons as they hear it) */
void tell_waiters()
{
    pthread_mutex_lock(&reg_lock);
    std::vector<HWND> w; w.swap(taskbar_waiters);
    pthread_mutex_unlock(&reg_lock);
    for (HWND h : w) if (taskbar_created) tt_post_native(h, taskbar_created, 0, 0);
}
/* RegisterStatusNotifierItem with the watcher there is, without waiting for its answer (a watcher that is
 * slow to answer queries the item meanwhile, which this thread must be free to serve) */
void register_icon(Icon *ic)
{
    int st = state_now();
    if (!ic->c || !st) return;
    const char *w = st == 1 ? "org.kde.StatusNotifierWatcher" : "org.freedesktop.StatusNotifierWatcher";
    ic->iface = st == 1 ? "org.kde.StatusNotifierItem" : "org.freedesktop.StatusNotifierItem";
    DBusMessage *m = dbus.new_method_call(w, "/StatusNotifierWatcher", w, "RegisterStatusNotifierItem");
    if (!m) return;
    dbus.set_auto_start(m, 0);
    DBusMessageIter_ it; dbus.iter_init_append(m, &it); append_str(&it, ic->name.c_str());
    send_and_unref(ic->c, m);
    dbus.flush(ic->c);
}
/* the icon's connection and bus name (calls to the bus daemon itself), then the registration */
void open_icon(Icon *ic)
{
    if (ic->c) return;
    ic->c = connect_session();
    if (!ic->c) return;
    char name[96]; snprintf(name, sizeof name, "org.kde.StatusNotifierItem-%d-%u", (int)getpid(), ++next_n);
    DBusError_ err; dbus.error_init(&err);
    int r = dbus.request_name(ic->c, name, 4 /* DBUS_NAME_FLAG_DO_NOT_QUEUE */, &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    if (r != 1 /* DBUS_REQUEST_NAME_REPLY_PRIMARY_OWNER */) { close_conn(ic->c); return; }
    ic->name = name;
    register_icon(ic);
}

/* ------------------------------------------------------------------ balloons */
void send_close(uint32_t id)
{
    DBusMessage *m = dbus.new_method_call("org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "CloseNotification");
    if (m) { dbus.set_auto_start(m, 0); DBusMessageIter_ it; dbus.iter_init_append(m, &it); dbus.iter_append_basic(&it, T_UINT32, &id); send_and_unref(mon, m); dbus.flush(mon); }
}
void balloon_close(Icon *ic, bool tell)
{
    bool pending = false;
    for (auto &p : pending_balloons) pending |= p.ic == ic;
    if (pending) ic->balloon_cancel = true;   /* the id is still on its way: closed when it comes */
    if (!ic->balloon) return;
    if (mon) send_close(ic->balloon);
    ic->balloon = 0;
    if (tell) post(ic, NIN_BALLOONHIDE_);
}
void balloon_show(Icon *ic, const Req &q, const std::vector<uint8_t> &rgba, int bw, int bh)   /* (by value: bw/bh change) */
{
    if (q.info.empty()) { balloon_close(ic, true); return; }   /* an empty text takes the balloon away */
    if (!mon) return;
    DBusMessage *m = dbus.new_method_call("org.freedesktop.Notifications", "/org/freedesktop/Notifications", "org.freedesktop.Notifications", "Notify");
    if (!m) return;
    dbus.set_auto_start(m, 0);
    DBusMessageIter_ it, arr, d, v;
    dbus.iter_init_append(m, &it);
    std::string title = u8(q.info_title), body = u8(q.info);
    unsigned kind = q.info_flags & 0xF;
    append_str(&it, app_id.c_str());
    uint32_t replaces = ic->balloon;   /* a newer balloon of the icon replaces the shown one, as on Windows */
    dbus.iter_append_basic(&it, T_UINT32, &replaces);
    append_str(&it, kind == NIIF_INFO_ ? "dialog-information" : kind == NIIF_WARNING_ ? "dialog-warning" : kind == NIIF_ERROR_ ? "dialog-error" : "");
    append_str(&it, title.c_str()); append_str(&it, body.c_str());
    dbus.iter_open_container(&it, T_ARRAY, "s", &arr);
    append_str(&arr, "default"); append_str(&arr, "");
    dbus.iter_close_container(&it, &arr);
    dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
    if (q.info_flags & NIIF_NOSOUND_) {
        dbus.iter_open_container(&arr, T_DICT, nullptr, &d); append_str(&d, "suppress-sound");
        dbus.iter_open_container(&d, T_VARIANT, "b", &v); unsigned t = 1; dbus.iter_append_basic(&v, T_BOOLEAN, &t);
        dbus.iter_close_container(&d, &v); dbus.iter_close_container(&arr, &d);
    }
    std::vector<uint8_t> own;
    if (!bw && kind == NIIF_USER_ && ic->iw > 0) {   /* NIIF_USER without a picture in this call: the icon's */
        for (size_t i = 0; i + 3 < ic->argb.size(); i += 4) { own.push_back(ic->argb[i + 1]); own.push_back(ic->argb[i + 2]); own.push_back(ic->argb[i + 3]); own.push_back(ic->argb[i]); }
        bw = ic->iw; bh = ic->ih;
    }
    const std::vector<uint8_t> &pixels = own.empty() ? rgba : own;
    if (bw > 0) {   /* NIIF_USER: the balloon's own icon, else the tray icon */
        DBusMessageIter_ st, bytes;
        dbus.iter_open_container(&arr, T_DICT, nullptr, &d); append_str(&d, "image-data");
        dbus.iter_open_container(&d, T_VARIANT, "(iiibiiay)", &v);
        dbus.iter_open_container(&v, T_STRUCT, nullptr, &st);
        int w = bw, h = bh, stride = bw * 4, bits = 8, ch = 4; unsigned alpha = 1;
        dbus.iter_append_basic(&st, T_INT32, &w); dbus.iter_append_basic(&st, T_INT32, &h); dbus.iter_append_basic(&st, T_INT32, &stride);
        dbus.iter_append_basic(&st, T_BOOLEAN, &alpha); dbus.iter_append_basic(&st, T_INT32, &bits); dbus.iter_append_basic(&st, T_INT32, &ch);
        dbus.iter_open_container(&st, T_ARRAY, "y", &bytes);
        const uint8_t *p = pixels.data(); dbus.iter_append_fixed_array(&bytes, T_BYTE, &p, (int)pixels.size());
        dbus.iter_close_container(&st, &bytes); dbus.iter_close_container(&v, &st);
        dbus.iter_close_container(&d, &v); dbus.iter_close_container(&arr, &d);
    }
    dbus.iter_close_container(&it, &arr);
    int32_t expire = -1;   /* the desktop's default: uTimeout is ignored since Windows Vista, too */
    dbus.iter_append_basic(&it, T_INT32, &expire);
    uint32_t serial = 0;
    bool sent = dbus.send(mon, m, &serial);
    dbus.message_unref(m);
    dbus.flush(mon);
    if (!sent) return;
    ic->balloon_cancel = false;
    pending_balloons.push_back({ serial, ic });   /* the id comes back to the poll loop (no notification server: an error, no balloon) */
}
/* Notify's answer: the balloon is shown (or was taken away meanwhile) */
void balloon_reply(DBusMessage *r)
{
    uint32_t serial = dbus.get_reply_serial(r);
    Icon *ic = nullptr;
    for (size_t i = 0; i < pending_balloons.size(); i++)
        if (pending_balloons[i].serial == serial) { ic = pending_balloons[i].ic; pending_balloons.erase(pending_balloons.begin() + (long)i); break; }
    if (!ic) return;
    DBusMessageIter_ ri; uint32_t id = 0;
    if (dbus.get_type(r) == MSG_METHOD_RETURN && dbus.iter_init(r, &ri) && dbus.iter_get_arg_type(&ri) == T_UINT32) dbus.iter_get_basic(&ri, &id);
    if (!id) return;   /* no notification server: no balloon (the icon is there all the same) */
    bool later = false;
    for (auto &p : pending_balloons) later |= p.ic == ic;
    if (ic->balloon_cancel && !later) { ic->balloon_cancel = false; send_close(id); post(ic, NIN_BALLOONSHOW_); post(ic, NIN_BALLOONHIDE_); return; }
    ic->balloon = id; ic->balloon_clicked = false;
    post(ic, NIN_BALLOONSHOW_);
}
Icon *icon_of_balloon(uint32_t id) { for (Icon *ic : icons) if (id && ic->balloon == id) return ic; return nullptr; }
void handle_mon_signal(DBusMessage *m)
{
    if (dbus.is_signal(m, "org.freedesktop.DBus", "NameOwnerChanged")) {
        const char *name = get_s(m, 0), *now = get_s(m, 2);
        if (!name || !now) return;
        bool kde = !strcmp(name, "org.kde.StatusNotifierWatcher");
        if (!kde && strcmp(name, "org.freedesktop.StatusNotifierWatcher")) return;
        int before = state_now();
        (kde ? has_kde : has_fd) = *now != 0;
        int after = state_now();
        set_state(after);
        if (!*now || before == after) return;
        /* a notification area (again): our icons go to it, and the windows that found none are told */
        for (Icon *ic : icons) { if (ic->c) register_icon(ic); else open_icon(ic); }
        tell_waiters();
        return;
    }
    DBusMessageIter_ it; uint32_t id = 0;
    if (!dbus.iter_init(m, &it) || dbus.iter_get_arg_type(&it) != T_UINT32) return;
    dbus.iter_get_basic(&it, &id);
    Icon *ic = icon_of_balloon(id);
    if (!ic) return;
    if (dbus.is_signal(m, "org.freedesktop.Notifications", "ActivationToken")) {
        const char *tok = get_s(m, 1);
        if (tok && *tok) tt_wl_set_tray_activation_token(tok);
    } else if (dbus.is_signal(m, "org.freedesktop.Notifications", "ActionInvoked")) {
        ic->balloon_clicked = true;
        post(ic, NIN_BALLOONUSERCLICK_);
    } else if (dbus.is_signal(m, "org.freedesktop.Notifications", "NotificationClosed")) {
        uint32_t reason = 0;
        if (dbus.iter_next(&it) && dbus.iter_get_arg_type(&it) == T_UINT32) dbus.iter_get_basic(&it, &reason);
        ic->balloon = 0;
        if (!ic->balloon_clicked) post(ic, reason == 3 ? NIN_BALLOONHIDE_ : NIN_BALLOONTIMEOUT_);   /* 1 expired, 2 the user closed it */
    }
}
bool has_owner(const char *name)
{
    DBusMessage *m = dbus.new_method_call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner");
    if (!m) return false;
    DBusMessageIter_ it; dbus.iter_init_append(m, &it); append_str(&it, name);
    DBusError_ err; dbus.error_init(&err);
    DBusMessage *r = dbus.send_with_reply_and_block(mon, m, 1000, &err);
    dbus.message_unref(m);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    unsigned yes = 0;
    if (r) { DBusMessageIter_ ri; if (dbus.iter_init(r, &ri) && dbus.iter_get_arg_type(&ri) == T_BOOLEAN) dbus.iter_get_basic(&ri, &yes); dbus.message_unref(r); }
    return yes != 0;
}
/* the thread's one watching connection: the watchers' names (subscribed first, then asked, so no change is
 * missed), the notification server's signals (from it only: anyone else could fake clicks) */
void open_mon()
{
    mon = connect_session();
    if (!mon) { set_state(0); return; }
    DBusError_ err; dbus.error_init(&err);
    dbus.bus_add_match(mon, "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.kde.StatusNotifierWatcher'", &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    dbus.bus_add_match(mon, "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.StatusNotifierWatcher'", &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    dbus.bus_add_match(mon, "type='signal',sender='org.freedesktop.Notifications',interface='org.freedesktop.Notifications'", &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    has_kde = has_owner("org.kde.StatusNotifierWatcher");
    has_fd = has_owner("org.freedesktop.StatusNotifierWatcher");
    set_state(state_now());
    /* a first call that stopped waiting for this answer (a slow bus) left its window waiting: no NameOwnerChanged
     * will come for a watcher already there */
    if (state_now() > 0) tell_waiters();
}

/* ------------------------------------------------------------------ the thread */
bool drain(DBusConnection *c, Icon *ic)
{
    bool ok = dbus.read_write(c, 0) != 0;
    while (DBusMessage *m = dbus.pop_message(c)) {
        int t = dbus.get_type(m);
        if (ic && t == MSG_METHOD_CALL) handle_call(ic, m);
        else if (!ic && t == MSG_SIGNAL) handle_mon_signal(m);
        else if (!ic && (t == MSG_METHOD_RETURN || t == MSG_ERROR)) balloon_reply(m);
        dbus.message_unref(m);   /* (an icon's registration answer: nothing to do, a new watcher is seen by its name) */
    }
    return ok && dbus.connection_get_is_connected(c) != 0;
}
void drop_mon()
{
    close_conn(mon);
    has_kde = false;
    has_fd = false;
    pending_balloons.clear();
    for (Icon *ic : icons) { ic->balloon = 0; ic->balloon_clicked = false; ic->balloon_cancel = false; }
    set_state(0);
}
bool same_key(const Key &k, bool g, const GUID &guid, HWND h, UINT id) { return g ? (k.by_guid && !memcmp(&k.guid, &guid, sizeof guid)) : (!k.by_guid && k.hwnd == h && k.id == id); }
void forget(const Icon *ic)   /* the callers' list loses it (its window went) */
{
    pthread_mutex_lock(&reg_lock);
    for (size_t i = 0; i < reg.size(); i++) if (same_key(reg[i], ic->by_guid, ic->guid, ic->hwnd, ic->id)) { reg.erase(reg.begin() + (long)i); break; }
    pthread_mutex_unlock(&reg_lock);
}
void remove_icon(size_t i)
{
    Icon *ic = icons[i];
    balloon_close(ic, true);
    for (size_t j = pending_balloons.size(); j-- > 0;) if (pending_balloons[j].ic == ic) pending_balloons.erase(pending_balloons.begin() + (long)j);
    close_conn(ic->c);
    icons.erase(icons.begin() + (long)i);
    delete ic;
}
struct Job {
    DWORD msg; Req q;
    int iw = 0, ih = 0, bw = 0, bh = 0; std::vector<uint8_t> argb, brgba;
};
Icon *find(const Req &q)
{
    bool g = q.level >= 3 && (q.flags & NIF_GUID_);
    for (Icon *ic : icons) if (g ? (ic->by_guid && !memcmp(&ic->guid, &q.guid, sizeof q.guid)) : (!ic->by_guid && ic->hwnd == q.hwnd && ic->id == q.id)) return ic;
    return nullptr;
}
/* one call's work on the bus (the caller already answered from the list) */
void run(Job &j)
{
    const Req &q = j.q;
    Icon *ic = find(q);
    switch (j.msg) {
    case NIM_ADD_:
        if (ic) return;
        ic = new (std::nothrow) Icon();
        if (!ic) return;
        ic->hwnd = q.hwnd; ic->id = q.id; ic->by_guid = q.level >= 3 && (q.flags & NIF_GUID_); ic->guid = q.guid;
        if (q.flags & NIF_MESSAGE_) ic->cbmsg = q.cbmsg;
        if (q.flags & NIF_TIP_) ic->tip = u8(q.tip);
        if ((q.flags & NIF_STATE_) && q.level >= 2) ic->hidden = (q.state & q.state_mask & NIS_HIDDEN_) != 0;
        if (q.flags & NIF_ICON_) { ic->iw = j.iw; ic->ih = j.ih; ic->argb = std::move(j.argb); }
        icons.push_back(ic);
        open_icon(ic);   /* (no connection: tried again when a watcher appears) */
        if ((q.flags & NIF_INFO_) && q.level >= 2) balloon_show(ic, q, j.brgba, j.bw, j.bh);
        return;
    case NIM_MODIFY_:
        if (!ic) return;
        if (q.flags & NIF_MESSAGE_) ic->cbmsg = q.cbmsg;
        if (q.flags & NIF_TIP_) { std::string t = u8(q.tip); if (t != ic->tip) { ic->tip = t; signal(ic, "NewTitle"); signal(ic, "NewToolTip"); } }
        if ((q.flags & NIF_STATE_) && q.level >= 2 && (q.state_mask & NIS_HIDDEN_)) {
            bool hide = (q.state & NIS_HIDDEN_) != 0;
            if (hide != ic->hidden) { ic->hidden = hide; signal(ic, "NewStatus", hide ? "Passive" : "Active"); }
        }
        if (q.flags & NIF_ICON_) { ic->iw = j.iw; ic->ih = j.ih; ic->argb = std::move(j.argb); signal(ic, "NewIcon"); }
        if ((q.flags & NIF_INFO_) && q.level >= 2) balloon_show(ic, q, j.brgba, j.bw, j.bh);
        return;
    case NIM_DELETE_:
        for (size_t i = 0; i < icons.size(); i++) if (icons[i] == ic) { remove_icon(i); break; }
        return;
    case NIM_SETVERSION_:
        if (ic) ic->version = q.version;
        return;
    }
}
uint64_t retry_delay_ms()
{
    const char *th = getenv("TITANIA_TEST_HOOKS");
    const char *ms = (th && !strcmp(th, "1")) ? getenv("TITANIA_TEST_SNI_RETRY_MS") : nullptr;
    if (ms && *ms) {
        long v = strtol(ms, nullptr, 10);
        if (v >= 20 && v <= 5000) return (uint64_t)v;
    }
    return 5000;
}
void wake_thread()
{
    if (wake_fd >= 0) { uint64_t one = 1; ssize_t k; do { k = write(wake_fd, &one, sizeof one); } while (k < 0 && errno == EINTR); (void)k; }
}
void reconnect_mon(uint64_t now, uint64_t backoff, uint64_t &mon_retry_ms, uint64_t &icon_retry_ms)
{
    open_mon();
    mon_retry_ms = mon ? 0 : now + backoff;
    if (mon && state_now() > 0) {
        for (Icon *ic : icons) {
            if (ic->c) register_icon(ic);
            else {
                open_icon(ic);
                if (!ic->c && !icon_retry_ms) icon_retry_ms = now + backoff;
            }
        }
    }
}
void *sni_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-sni");
    const uint64_t backoff = retry_delay_ms();
    open_mon();
    uint64_t last_sweep = now_ms();
    uint64_t mon_retry_ms = mon ? 0 : last_sweep + backoff;
    uint64_t icon_retry_ms = 0;
    for (;;) {
        bool had_jobs = false;
        for (;;) {   /* the callers' jobs, in their order */
            pthread_mutex_lock(&q_lock);
            Job *j = jobs.empty() ? nullptr : jobs.front();
            if (j) jobs.pop_front();
            pthread_mutex_unlock(&q_lock);
            if (!j) break;
            if (!had_jobs && !mon && now_ms() >= mon_retry_ms)
                reconnect_mon(now_ms(), backoff, mon_retry_ms, icon_retry_ms);
            had_jobs = true;
            run(*j);
            delete j;
        }
        if (mon && !drain(mon, nullptr)) {
            drop_mon();
            mon_retry_ms = now_ms() + backoff;
        }
        for (Icon *ic : icons) {
            if (ic->c && !drain(ic->c, ic)) {
                close_conn(ic->c);
                ic->name.clear();
                if (!icon_retry_ms) icon_retry_ms = now_ms() + backoff;
            }
        }
        uint64_t now = now_ms();
        bool has_waiters = false;
        pthread_mutex_lock(&reg_lock);
        has_waiters = !taskbar_waiters.empty();
        pthread_mutex_unlock(&reg_lock);
        if (!mon && (!icons.empty() || has_waiters) && now >= mon_retry_ms)
            reconnect_mon(now, backoff, mon_retry_ms, icon_retry_ms);
        if (mon && state_now() > 0 && !icon_retry_ms) {
            for (Icon *ic : icons) if (!ic->c) { icon_retry_ms = now + backoff; break; }
        }
        if (mon && state_now() > 0 && icon_retry_ms && now >= icon_retry_ms) {
            bool any_dead = false;
            for (Icon *ic : icons) {
                if (!ic->c) {
                    open_icon(ic);
                    if (!ic->c) any_dead = true;
                }
            }
            icon_retry_ms = any_dead ? now + backoff : 0;
        }
        if (now - last_sweep >= 2000) {   /* icons of windows that are gone go, as Explorer drops them (GUID icons without one stay) */
            last_sweep = now;
            for (size_t i = icons.size(); i-- > 0;)
                if (icons[i]->hwnd && !tt_window_get(icons[i]->hwnd) && !tt_xwin_owner(icons[i]->hwnd, NULL)) { forget(icons[i]); remove_icon(i); }
        }
        std::vector<pollfd> fds;
        fds.push_back({ wake_fd, POLLIN, 0 });
        int fd;
        if (mon && dbus.get_unix_fd(mon, &fd)) fds.push_back({ fd, POLLIN, 0 });
        for (Icon *ic : icons) if (ic->c && dbus.get_unix_fd(ic->c, &fd)) fds.push_back({ fd, POLLIN, 0 });
        int poll_ms = icons.empty() ? -1 : 2000;
        if (!mon && (!icons.empty() || has_waiters)) {
            uint64_t rem = mon_retry_ms > now ? mon_retry_ms - now : 1;
            if (poll_ms < 0 || rem < (uint64_t)poll_ms) poll_ms = (int)rem;
        }
        if (mon && state_now() > 0 && icon_retry_ms) {
            uint64_t rem = icon_retry_ms > now ? icon_retry_ms - now : 1;
            if (poll_ms < 0 || rem < (uint64_t)poll_ms) poll_ms = (int)rem;
        }
        tt_poll_eintr(fds.data(), fds.size(), poll_ms);
        if (fds[0].revents & POLLIN) { uint64_t v; ssize_t k; do { k = read(wake_fd, &v, sizeof v); } while (k < 0 && errno == EINTR); (void)k; }
    }
    return nullptr;
}
bool start_thread()
{
    pthread_mutex_lock(&q_lock);
    if (!thread_up) {
        wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        thread_up = wake_fd >= 0 && pthread_create(&t, &at, sni_thread, nullptr) == 0;
        pthread_attr_destroy(&at);
        if (!thread_up && wake_fd >= 0) { close(wake_fd); wake_fd = -1; }
    }
    bool up = thread_up;
    pthread_mutex_unlock(&q_lock);
    return up;
}
static bool try_jobs_deque_probe(const std::deque<Job *> &q) noexcept
{
    const size_t elem = sizeof(Job *);
    const size_t chunk = elem >= 512u ? elem : 512u;
    const size_t per_chunk = elem >= 512u ? 1u : (512u / elem);
    const size_t chunks = q.size() / per_chunk + 2u;
    size_t map_slots = 0, map_b = 0, need = 0;
    return !__builtin_mul_overflow(chunks, (size_t)4u, &map_slots) &&
           !__builtin_add_overflow(map_slots, (size_t)2u, &map_slots) &&
           !__builtin_mul_overflow(map_slots, sizeof(void *), &map_b) &&
           !__builtin_add_overflow(chunk, map_b, &need) &&
           tt::try_alloc_probe(need);
}
bool queue(Job *j)
{
    pthread_mutex_lock(&q_lock);
    if (!try_jobs_deque_probe(jobs)) {
        pthread_mutex_unlock(&q_lock);
        return false;
    }
    jobs.push_back(j);
    pthread_mutex_unlock(&q_lock);
    wake_thread();
    return true;
}

/* the icon's pixels: ARGB32 in network byte order (the tray), RGBA (notification images) */
void icon_pixels(HICON h, int *w, int *hh, std::vector<uint8_t> *argb, std::vector<uint8_t> *rgba)
{
    std::vector<uint32_t> pm;
    *w = *hh = 0;
    if (!h || !tt_cursoricon_pixels(h, pm, w, hh)) { *w = *hh = 0; return; }
    for (uint32_t p : pm) {
        uint32_t a = p >> 24, r = (p >> 16) & 0xFF, g = (p >> 8) & 0xFF, b = p & 0xFF;
        if (a && a < 255) { r = r * 255 / a; g = g * 255 / a; b = b * 255 / a; }   /* premultiplied -> straight */
        if (r > 255) r = 255; if (g > 255) g = 255; if (b > 255) b = 255;
        if (argb) { argb->push_back((uint8_t)a); argb->push_back((uint8_t)r); argb->push_back((uint8_t)g); argb->push_back((uint8_t)b); }
        if (rgba) { rgba->push_back((uint8_t)r); rgba->push_back((uint8_t)g); rgba->push_back((uint8_t)b); rgba->push_back((uint8_t)a); }
    }
}
size_t tt_wcsnlen(const WCHAR *s, size_t max) { size_t n = 0; while (n < max && s[n]) n++; return n; }
void init_names()
{
    if (!app_id.empty()) return;
    typedef DWORD (WINAPI *gmf_t)(HMODULE, WCHAR *, DWORD);
    gmf_t gmf = (gmf_t)TRAY_CACHED_BUILTIN_("kernel32", "GetModuleFileNameW");
    DWORD saved_err = tt_get_last_error();
    std::vector<WCHAR> path;
    DWORD len = 0;
    if (gmf) {
        size_t cap = 260;
        for (;;) {
            if (!tt::try_vec_grow(path, cap)) { len = 0; break; }
            path.resize(cap);
            len = gmf(NULL, path.data(), (DWORD)cap);
            if (!len || len < cap) break;
            if (cap > (size_t)UINT32_MAX / 2) { len = (DWORD)(cap - 1); break; }
            cap *= 2;
        }
    }
    tt_set_last_error(saved_err);
    const WCHAR *s = len ? path.data() : nullptr;
    const WCHAR *base = s;
    for (DWORD i = 0; i < len; i++) if (s[i] == '\\' || s[i] == '/') base = s + i + 1;
    std::u16string n;
    if (base && (size_t)(base - s) < len) {
        size_t blen = (size_t)len - (size_t)(base - s);
        if (tt::try_str_reserve(n, blen)) n.assign((const char16_t *)base, blen);
    }
    if (n.size() > 4 && (n.compare(n.size() - 4, 4, u".exe") == 0 || n.compare(n.size() - 4, 4, u".EXE") == 0)) n.resize(n.size() - 4);
    typedef UINT (WINAPI *rwm_t)(const WCHAR *);
    rwm_t rwm = (rwm_t)TRAY_CACHED_BUILTIN_("user32", "RegisterWindowMessageW");
    if (rwm) taskbar_created = rwm((const WCHAR *)u"TaskbarCreated");
    if (!n.empty()) {
        size_t max_u8 = 0;
        if (!__builtin_mul_overflow(n.size(), (size_t)3u, &max_u8) &&
            !__builtin_add_overflow(max_u8, (size_t)1u, &max_u8) &&
            tt::try_alloc_probe(max_u8)) {
            std::string tmp = u8(n);
            if (!tmp.empty() && tt::try_str_reserve(app_id, tmp.size()))
                app_id = std::move(tmp);
        }
    }
    if (app_id.empty()) app_id = "titania";
}
BOOL notify(DWORD msg, Req &q)
{
    if (msg > NIM_SETVERSION_) { tt_set_last_error((DWORD)E_FAIL); return FALSE; }
    bool g = q.level >= 3 && (q.flags & NIF_GUID_);
    bool exists = q.hwnd && (tt_window_get(q.hwnd) || tt_xwin_owner(q.hwnd, NULL));
    if (msg == NIM_ADD_ && !exists && !g) { tt_set_last_error((DWORD)E_FAIL); return FALSE; }   /* Explorer refuses a window that is not there */
    if (msg == NIM_SETVERSION_ && q.level >= 2 && q.version > 4) { tt_set_last_error((DWORD)E_FAIL); return FALSE; }
    /* the caller's side of the work: pixels, the program's name, the message number (before the thread runs) */
    Job *j = new (std::nothrow) Job();
    if (!j) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if ((msg == NIM_ADD_ || msg == NIM_MODIFY_) && (q.flags & NIF_ICON_)) icon_pixels(q.icon, &j->iw, &j->ih, &j->argb, (q.flags & NIF_INFO_) ? &j->brgba : nullptr);
    if ((msg == NIM_ADD_ || msg == NIM_MODIFY_) && (q.flags & NIF_INFO_) && q.level >= 2 && (q.info_flags & 0xF) == NIIF_USER_) {
        if (q.level >= 4 && q.balloon_icon) { j->brgba.clear(); icon_pixels(q.balloon_icon, &j->bw, &j->bh, nullptr, &j->brgba); }
        else if (!j->brgba.empty()) { j->bw = j->iw; j->bh = j->ih; }
    } else j->brgba.clear();
    pthread_mutex_lock(&reg_lock);
    init_names();
    pthread_mutex_unlock(&reg_lock);
    if (!start_thread()) { delete j; tt_set_last_error((DWORD)E_FAIL); return FALSE; }
    j->msg = msg; j->q = q;
    pthread_mutex_lock(&reg_lock);
    if (watcher_state < 0) {   /* the first call: the thread is asking the bus whether a watcher is there (bounded) */
        struct timespec dl; clock_gettime(CLOCK_MONOTONIC, &dl); dl.tv_sec += 3;
        while (watcher_state < 0) if (pthread_cond_clockwait(&state_cond, &reg_lock, CLOCK_MONOTONIC, &dl) == ETIMEDOUT) break;
    }
    size_t at = reg.size();
    for (size_t i = 0; i < reg.size(); i++) if (same_key(reg[i], g, q.guid, q.hwnd, q.id)) { at = i; break; }
    bool found = at < reg.size(), go = false, wake = false, oom = false;
    BOOL ok = FALSE;
    /* queue() runs under reg_lock so two threads' calls on one icon reach the bus in answer order */
    switch (msg) {
    case NIM_ADD_:
        if (found) break;   /* there already */
        if (watcher_state <= 0) {   /* no notification area: told when one appears */
            bool seen = false; for (HWND h : taskbar_waiters) seen |= h == q.hwnd;
            if (q.hwnd && !seen && tt::try_vec_grow(taskbar_waiters, taskbar_waiters.size() + 1u))
                taskbar_waiters.push_back(q.hwnd);
            wake = true;
            break;
        }
        if (!tt::try_vec_grow(reg, reg.size() + 1u) || !queue(j)) { oom = true; break; }
        reg.push_back({ q.hwnd, q.id, g, q.guid });
        ok = go = true;
        break;
    case NIM_MODIFY_:
        if (found) {
            if (!queue(j)) { oom = true; break; }
            ok = go = true;
        }
        break;
    case NIM_DELETE_:
        if (found) {
            if (!queue(j)) { oom = true; break; }
            reg.erase(reg.begin() + (long)at);
            ok = go = true;
        }
        break;
    case NIM_SETFOCUS_: ok = found; break;   /* (the area has no keyboard focus to give) */
    case NIM_SETVERSION_:
        if (found && q.level >= 2) {
            if (!queue(j)) { oom = true; break; }
            ok = go = true;
        }
        break;
    }
    if (!go && wake) wake_thread();
    pthread_mutex_unlock(&reg_lock);
    if (!go) delete j;
    tt_set_last_error(ok ? 0 : (oom ? ERROR_NOT_ENOUGH_MEMORY : (DWORD)E_FAIL));
    return ok;
}
}

static WINAPI BOOL tt_Shell_NotifyIconW(DWORD msg, const NIDW *d)
{
    NIDW snap{};
    if (!d || !tt_probe_peek_copy(&snap, d, offsetof(NIDW, uFlags))) { tt_set_last_error((DWORD)E_FAIL); return FALSE; }
    Req q = {};
    q.level = level_of<NIDW>(snap.cbSize, 2);
    if (!q.level) {
        if (msg != NIM_DELETE_) { tt_set_last_error((DWORD)E_FAIL); return FALSE; }
        q.level = 1;
    }
    q.hwnd = snap.hWnd; q.id = snap.uID;
    if (tt_probe_peek_copy(&snap.uFlags, &d->uFlags, offsetof(NIDW, szTip) + 64 * sizeof(WCHAR) - offsetof(NIDW, uFlags))) {
        q.flags = snap.uFlags; q.cbmsg = snap.uCallbackMessage; q.icon = snap.hIcon;
        size_t tipmax = 64;
        if (q.level >= 2 && tt_probe_peek_copy(snap.szTip + 64, d->szTip + 64, 64 * sizeof(WCHAR))) tipmax = 128;
        q.tip.assign((const char16_t *)snap.szTip, tt_wcsnlen(snap.szTip, tipmax - 1));
    }
    if (q.level >= 2 && tt_probe_peek_copy(&snap.dwState, &d->dwState, offsetof(NIDW, guidItem) - offsetof(NIDW, dwState))) {
        q.state = snap.dwState; q.state_mask = snap.dwStateMask; q.version = snap.uVersion; q.info_flags = snap.dwInfoFlags;
        q.info.assign((const char16_t *)snap.szInfo, tt_wcsnlen(snap.szInfo, 255));
        q.info_title.assign((const char16_t *)snap.szInfoTitle, tt_wcsnlen(snap.szInfoTitle, 63));
    }
    if (q.level >= 3 && tt_probe_peek_copy(&snap.guidItem, &d->guidItem, sizeof(snap.guidItem))) q.guid = snap.guidItem;
    if (q.level >= 4 && tt_probe_peek_copy(&snap.hBalloonIcon, &d->hBalloonIcon, sizeof(snap.hBalloonIcon))) q.balloon_icon = snap.hBalloonIcon;
    return notify(msg, q);
}
static std::u16string a2w(const char *s, size_t max)
{
    size_t n = strnlen(s, max);
    std::string t(s, n);
    WCHAR *w = tt_acp2w(t.c_str(), -1);
    std::u16string r(w ? (const char16_t *)w : u"");
    free(w);
    return r;
}
static WINAPI BOOL tt_Shell_NotifyIconA(DWORD msg, const NIDA *d)
{
    NIDA snap{};
    if (!d || !tt_probe_peek_copy(&snap, d, offsetof(NIDA, uFlags))) { tt_set_last_error((DWORD)E_FAIL); return FALSE; }
    Req q = {};
    q.level = level_of<NIDA>(snap.cbSize, 1);
    if (!q.level) {
        if (msg != NIM_DELETE_) { tt_set_last_error((DWORD)E_FAIL); return FALSE; }
        q.level = 1;
    }
    q.hwnd = snap.hWnd; q.id = snap.uID;
    if (tt_probe_peek_copy(&snap.uFlags, &d->uFlags, offsetof(NIDA, szTip) + 64 - offsetof(NIDA, uFlags))) {
        q.flags = snap.uFlags; q.cbmsg = snap.uCallbackMessage; q.icon = snap.hIcon;
        size_t tipmax = 64;
        if (q.level >= 2 && tt_probe_peek_copy(snap.szTip + 64, d->szTip + 64, 64)) tipmax = 128;
        q.tip = a2w(snap.szTip, tipmax - 1);
    }
    if (q.level >= 2 && tt_probe_peek_copy(&snap.dwState, &d->dwState, offsetof(NIDA, guidItem) - offsetof(NIDA, dwState))) {
        q.state = snap.dwState; q.state_mask = snap.dwStateMask; q.version = snap.uVersion; q.info_flags = snap.dwInfoFlags;
        q.info = a2w(snap.szInfo, 255); q.info_title = a2w(snap.szInfoTitle, 63);
    }
    if (q.level >= 3 && tt_probe_peek_copy(&snap.guidItem, &d->guidItem, sizeof(snap.guidItem))) q.guid = snap.guidItem;
    if (q.level >= 4 && tt_probe_peek_copy(&snap.hBalloonIcon, &d->hBalloonIcon, sizeof(snap.hBalloonIcon))) q.balloon_icon = snap.hBalloonIcon;
    return notify(msg, q);
}
namespace {
struct NotifyIconId_ { DWORD cbSize; HWND hWnd; UINT uID; GUID guidItem; };
static_assert(sizeof(NotifyIconId_) == (TT_64 ? 40 : 28) && offsetof(NotifyIconId_, guidItem) == (TT_64 ? 20 : 12), "NOTIFYICONIDENTIFIER ABI");
}
static WINAPI HRESULT tt_Shell_NotifyIconGetRect(const void *id_in, RECT *rect)
{
    if (!id_in || !rect) return E_INVALIDARG;
    NotifyIconId_ snap{};
    if (!tt_probe_peek_copy(&snap, id_in, sizeof(snap)) || snap.cbSize != sizeof(NotifyIconId_)) return E_INVALIDARG;
    RECT zero = {};
    if (!tt_probe_poke_copy(rect, &zero, sizeof zero)) return E_INVALIDARG;
    /* StatusNotifierItem does not expose screen geometry; report E_FAIL honestly (same as Windows when hidden). */
    return E_FAIL;
}

TT_EXPORTS("shell32", trayicon,
    TT_X(Shell_NotifyIconW), TT_X(Shell_NotifyIconA), { "Shell_NotifyIcon", (void *)tt_Shell_NotifyIconA },
    TT_X(Shell_NotifyIconGetRect));
