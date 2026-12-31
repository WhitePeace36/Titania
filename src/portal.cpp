/*
 * File dialogs through org.freedesktop.portal.FileChooser (see portal.h).
 *
 * The request: OpenFile/SaveFile on the session bus with a handle token, so the Request object path
 * is known (and matched) before the call; the answer is that object's Response signal with the
 * chosen URIs and filter. While waiting, the calling thread keeps dispatching its window messages
 * (the dialog is modal for the owner, as on Windows) and the owner is disabled.
 *
 * libdbus-1.so.3 is opened on first use; its ABI (DBusError, DBusMessageIter layouts) is stable.
 */
#include "portal.h"
#define PORTAL_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include "dbus_dl.h"
#include "util/file_url.h"
#include "util/poll_eintr.h"
#include "util/unwind_undo.h"
#include <ctype.h>
#include <dlfcn.h>
#include <fcntl.h>
#include <new>
#include <sys/eventfd.h>
#include <time.h>
#include <type_traits>
#include <pthread.h>
#include <unistd.h>

extern bool tt_wl_available(void);

namespace {

Dbus &dbus = tt_dbus;

enum { T_STRING = 's', T_UINT32 = 'u', T_BOOLEAN = 'b', T_ARRAY = 'a', T_BYTE = 'y', T_VARIANT = 'v', T_STRUCT = 'r', T_DICT = 'e' };

/* a{sv} entry helpers */
struct Dict {
    DBusMessageIter_ *arr;
    DBusMessageIter_ e, v;
    void begin(const char *key, const char *sig)
    {
        dbus.iter_open_container(arr, T_DICT, nullptr, &e);
        tt_dbus_append_str(&e, key);
        dbus.iter_open_container(&e, T_VARIANT, sig, &v);
    }
    void end() { dbus.iter_close_container(&e, &v); dbus.iter_close_container(arr, &e); }
    void str(const char *key, const std::string &s) { begin(key, "s"); tt_dbus_append_str(&v, tt_dbus_utf8(s).c_str()); end(); }
    void boolean(const char *key, bool b) { unsigned u = b; begin(key, "b"); dbus.iter_append_basic(&v, T_BOOLEAN, &u); end(); }
    void bytes(const char *key, const std::string &s)   /* "ay", NUL-terminated as the portal expects */
    {
        begin(key, "ay");
        DBusMessageIter_ a;
        dbus.iter_open_container(&v, T_ARRAY, "y", &a);
        const char *p = s.c_str();
        dbus.iter_append_fixed_array(&a, T_BYTE, &p, (int)s.size() + 1);
        dbus.iter_close_container(&v, &a);
        end();
    }
};
/* one filter: (sa(us)) */
void append_filter(DBusMessageIter_ *into, const tt_portal_filter &f)
{
    DBusMessageIter_ st, arr;
    dbus.iter_open_container(into, T_STRUCT, nullptr, &st);
    tt_dbus_append_str(&st, tt_dbus_utf8(f.name).c_str());
    dbus.iter_open_container(&st, T_ARRAY, "(us)", &arr);
    for (auto &p : f.patterns) {
        DBusMessageIter_ pe;
        unsigned glob = 0;
        dbus.iter_open_container(&arr, T_STRUCT, nullptr, &pe);
        dbus.iter_append_basic(&pe, T_UINT32, &glob);
        tt_dbus_append_str(&pe, tt_dbus_utf8(p).c_str());
        dbus.iter_close_container(&arr, &pe);
    }
    dbus.iter_close_container(&st, &arr);
    dbus.iter_close_container(into, &st);
}

std::string uri_to_path(const char *uri)
{
    std::string out;
    if (!uri || !tt_posix_file_uri_to_path(uri, out)) return "";
    return out;
}

/* the window messages of this thread while the portal dialog is up; false if WM_QUIT arrived (re-posted for caller) */
bool pump_messages()
{
    auto peek = TT_BUILTIN_FN("user32", PeekMessageW, BOOL, void *, HWND, UINT, UINT, UINT);
    auto tr = TT_BUILTIN_FN("user32", TranslateMessage, BOOL, const void *);
    auto disp = TT_BUILTIN_FN("user32", DispatchMessageW, LRESULT, const void *);
    auto post_quit = TT_BUILTIN_FN("user32", PostQuitMessage, void, int);
    if (!peek || !tr || !disp) return true;
    struct PortalMsg { HWND hwnd; UINT message; WPARAM wParam; LPARAM lParam; DWORD time; LONG x, y; };
    tt::GuestScratch<PortalMsg> msg_buf;
    if (!msg_buf) return true;
    tt::UnwindUndo msg_undo(msg_buf.heap ? (void *)msg_buf.ptr : nullptr, [](void *p) { if (p) tt_heap_free(p); });
    PortalMsg *msg = msg_buf.get();
    for (int i = 0; i < 64 && peek(msg, nullptr, 0, 0, 1 /* PM_REMOVE */); i++) {
        if (msg->message == 0x0012 /* WM_QUIT */) {
            if (post_quit) post_quit((int)msg->wParam);
            return false;
        }
        tr(msg);
        disp(msg);
    }
    return true;
}

void portal_close_request(DBusConnection *c, const std::string &req_path)
{
    if (req_path.empty()) return;
    if (DBusMessage *cm = dbus.new_method_call("org.freedesktop.portal.Desktop", req_path.c_str(), "org.freedesktop.portal.Request", "Close")) {
        dbus.set_auto_start(cm, 0);
        dbus.send(c, cm, nullptr);
        dbus.message_unref(cm);
        dbus.flush(c);
    }
}

/* true when org.freedesktop.portal.Desktop lost its owner (crash/exit/restart), ignoring initial bus auto-start */
bool portal_owner_lost(DBusMessage *m, const std::string &expected_owner)
{
    if (!dbus.is_signal(m, "org.freedesktop.DBus", "NameOwnerChanged")) return false;
    const char *v[3] = {};
    DBusMessageIter_ it;
    if (!dbus.iter_init(m, &it)) return false;
    for (int i = 0; i < 3; i++, dbus.iter_next(&it)) {
        if (dbus.iter_get_arg_type(&it) != T_STRING) return false;
        dbus.iter_get_basic(&it, &v[i]);
    }
    if (!v[0] || strcmp(v[0], "org.freedesktop.portal.Desktop") != 0) return false;
    if (!v[1] || !*v[1]) return false;
    return expected_owner.empty() || expected_owner == v[1];
}

unsigned token_counter;
}   /* namespace */

int tt_portal_choose(const tt_portal_request &req, std::vector<std::string> *paths, int *chosen_filter)
{
    if (!paths) return TT_PORTAL_UNAVAILABLE;
    paths->clear();
    if (chosen_filter) *chosen_filter = -1;
    if (!tt_dbus_load()) return TT_PORTAL_UNAVAILABLE;
    DBusError_ err;
    dbus.error_init(&err);
    DBusConnection *c = dbus.bus_get_private(0 /* DBUS_BUS_SESSION */, &err);
    if (!c) { TT_TRACE("portal: no session bus: %s\n", err.message ? err.message : "?"); dbus.error_free(&err); return TT_PORTAL_UNAVAILABLE; }
    dbus.set_exit_on_disconnect(c, 0);

    /* the Request object path follows from our unique name and the token */
    char token[64];
    snprintf(token, sizeof token, "titania%d_%u", (int)getpid(), __atomic_add_fetch(&token_counter, 1, __ATOMIC_RELAXED));
    const char *unique = dbus.bus_get_unique_name(c);
    if (!unique || !unique[0]) {
        TT_TRACE("portal: no bus unique name\n");
        dbus.connection_close(c); dbus.connection_unref(c);
        return TT_PORTAL_UNAVAILABLE;
    }
    std::string path;
    {
        std::string sender = unique[0] == ':' ? unique + 1 : unique;
        for (char &ch : sender) if (ch == '.') ch = '_';
        path = "/org/freedesktop/portal/desktop/request/" + sender + "/" + token;
        std::string match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + path + "'";
        dbus.bus_add_match(c, match.c_str(), &err);
        if (dbus.error_is_set(&err)) dbus.error_free(&err);
    }
    dbus.bus_add_match(c, "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.portal.Desktop'", &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);

    const char *method = req.kind == tt_portal_request::SAVE ? "SaveFile" : "OpenFile";
    DBusMessage *m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.FileChooser", method);
    if (!m) { dbus.connection_close(c); dbus.connection_unref(c); return TT_PORTAL_UNAVAILABLE; }
    DBusMessageIter_ it, arr;
    dbus.iter_init_append(m, &it);
    tt_dbus_append_str(&it, "");   /* parent window */
    tt_dbus_append_str(&it, tt_dbus_utf8(req.title).c_str());
    dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
    Dict d{ &arr, {}, {} };
    d.str("handle_token", token);
    d.boolean("modal", true);
    if (!req.accept_label.empty()) d.str("accept_label", req.accept_label);
    if (req.kind == tt_portal_request::OPEN) d.boolean("multiple", req.multiple);
    if (req.kind == tt_portal_request::FOLDER) d.boolean("directory", true);
    if (!req.filters.empty() && req.kind != tt_portal_request::FOLDER) {
        d.begin("filters", "a(sa(us))");
        DBusMessageIter_ fa;
        dbus.iter_open_container(&d.v, T_ARRAY, "(sa(us))", &fa);
        for (auto &f : req.filters) append_filter(&fa, f);
        dbus.iter_close_container(&d.v, &fa);
        d.end();
        if (req.current_filter >= 0 && req.current_filter < (int)req.filters.size()) {
            d.begin("current_filter", "(sa(us))");
            append_filter(&d.v, req.filters[req.current_filter]);
            d.end();
        }
    }
    if (req.kind == tt_portal_request::SAVE && !req.current_name.empty()) d.str("current_name", req.current_name);
    if (!req.current_folder.empty()) d.bytes("current_folder", req.current_folder);
    dbus.iter_close_container(&it, &arr);

    /* sent without blocking: the reply comes in the loop below, which keeps the program's windows pumping even
     * while xdg-desktop-portal stalls (a 30 s freeze of the UI thread before) */
    uint32_t serial = 0;
    bool sent = dbus.send(c, m, &serial);
    dbus.message_unref(m);
    if (!sent) {
        TT_TRACE("portal: %s not sent\n", method);
        dbus.connection_close(c); dbus.connection_unref(c);
        return TT_PORTAL_UNAVAILABLE;
    }
    dbus.flush(c);
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    const int64_t reply_deadline = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 + 30000;

    typedef BOOL (WINAPI *enable_t)(HWND, BOOL);
    typedef BOOL (WINAPI *is_enabled_t)(HWND);
    enable_t enable = (enable_t)PORTAL_CACHED_BUILTIN("user32", "EnableWindow");
    is_enabled_t is_enabled = (is_enabled_t)PORTAL_CACHED_BUILTIN("user32", "IsWindowEnabled");

    struct PortalChooseUndo {
        DBusConnection *c;
        enable_t enable;
        is_enabled_t is_enabled;
        HWND owner;
        std::string path;
        std::string portal_owner;
        bool replied;
    };
    PortalChooseUndo *pu = new (std::nothrow) PortalChooseUndo{ c, enable, is_enabled, nullptr, std::move(path), {}, false };
    if (!pu) {
        dbus.connection_close(c); dbus.connection_unref(c);
        return TT_PORTAL_UNAVAILABLE;
    }
    tt::UnwindUndo undo_guard(pu, [](void *p) {
        auto *u = (PortalChooseUndo *)p;
        DBusConnection *conn = u->c;
        enable_t en = u->enable;
        is_enabled_t is_en = u->is_enabled;
        HWND own = u->owner;
        if (conn && u->replied && !u->path.empty()) portal_close_request(conn, u->path);
        delete u;
        if (conn) { dbus.connection_close(conn); dbus.connection_unref(conn); }
        if (own && en && (!is_en || !is_en(own))) en(own, TRUE);
    });

    if (req.owner && enable && is_enabled && is_enabled(req.owner)) pu->owner = req.owner;
    bool owner_was_enabled = req.owner && enable && !enable(req.owner, FALSE);
    pu->owner = owner_was_enabled ? req.owner : nullptr;

    int result = TT_PORTAL_UNAVAILABLE;
    for (bool done = false; !done; ) {
        if (!dbus.read_write(c, 20) || !dbus.connection_get_is_connected(c)) {
            if (pu->replied) result = TT_PORTAL_CANCELLED;
            break;
        }
        while (DBusMessage *s = dbus.pop_message(c)) {
            if (!pu->replied && dbus.get_reply_serial(s) == serial) {
                pu->replied = true;
                DBusMessageIter_ ri;
                const char *arg = nullptr;
                int at = dbus.iter_init(s, &ri) ? dbus.iter_get_arg_type(&ri) : 0;
                if (at == 'o' || at == T_STRING) dbus.iter_get_basic(&ri, &arg);
                if (dbus.get_type(s) != 2 /* DBUS_MESSAGE_TYPE_METHOD_RETURN */) {
                    TT_TRACE("portal: %s failed: %s\n", method, arg ? arg : "?");
                    done = true;
                } else {
                    if (const char *who = dbus.get_sender(s); who && *who) pu->portal_owner = who;
                    if (at == 'o' && arg && pu->path != arg) {   /* older portals pick their own object path: listen there too */
                        pu->path = arg;
                        std::string match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + pu->path + "'";
                        dbus.bus_add_match(c, match.c_str(), &err);
                        if (dbus.error_is_set(&err)) dbus.error_free(&err);
                    }
                }
            } else if (!done && pu->replied && portal_owner_lost(s, pu->portal_owner)) {
                TT_TRACE("portal: %s: portal owner lost\n", method);
                result = TT_PORTAL_CANCELLED;
                done = true;
            } else if (!done && dbus.is_signal(s, "org.freedesktop.portal.Request", "Response") && dbus.get_path(s) && pu->path == dbus.get_path(s)) {
                done = true;
                DBusMessageIter_ si;
                unsigned code = 2;
                bool has_dict = false;
                if (dbus.iter_init(s, &si) && dbus.iter_get_arg_type(&si) == T_UINT32) {
                    dbus.iter_get_basic(&si, &code);
                    has_dict = dbus.iter_next(&si) != 0;
                }
                result = code == 0 ? TT_PORTAL_OK : code == 1 ? TT_PORTAL_CANCELLED : TT_PORTAL_UNAVAILABLE;
                if (code == 0 && has_dict && dbus.iter_get_arg_type(&si) == T_ARRAY) {
                    DBusMessageIter_ dict;
                    dbus.iter_recurse(&si, &dict);
                    for (; dbus.iter_get_arg_type(&dict) == T_DICT; dbus.iter_next(&dict)) {
                        DBusMessageIter_ e, v;
                        const char *key = nullptr;
                        dbus.iter_recurse(&dict, &e);
                        if (dbus.iter_get_arg_type(&e) != T_STRING) continue;
                        dbus.iter_get_basic(&e, &key);
                        if (!dbus.iter_next(&e) || dbus.iter_get_arg_type(&e) != T_VARIANT) continue;
                        dbus.iter_recurse(&e, &v);
                        if (!key) continue;
                        if (!strcmp(key, "uris") && dbus.iter_get_arg_type(&v) == T_ARRAY) {
                            DBusMessageIter_ u;
                            dbus.iter_recurse(&v, &u);
                            for (; dbus.iter_get_arg_type(&u) == T_STRING; dbus.iter_next(&u)) {
                                const char *uri = nullptr;
                                dbus.iter_get_basic(&u, &uri);
                                std::string p = uri ? uri_to_path(uri) : "";
                                if (!p.empty()) paths->push_back(p);
                            }
                        } else if (!strcmp(key, "current_filter") && chosen_filter && dbus.iter_get_arg_type(&v) == T_STRUCT) {
                            DBusMessageIter_ st;
                            const char *name = nullptr;
                            dbus.iter_recurse(&v, &st);
                            if (dbus.iter_get_arg_type(&st) == T_STRING) dbus.iter_get_basic(&st, &name);
                            for (size_t i = 0; name && i < req.filters.size(); i++) if (tt_dbus_utf8(req.filters[i].name) == name) { *chosen_filter = (int)i; break; }
                        }
                    }
                }
            }
            dbus.message_unref(s);
        }
        if (!done && !pu->replied) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            if ((int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 > reply_deadline) { TT_TRACE("portal: %s: no reply\n", method); break; }
        }
        if (!done && !pump_messages()) {
            if (pu->replied) portal_close_request(c, pu->path);
            result = TT_PORTAL_CANCELLED;
            done = true;
        }
    }
    undo_guard.end();
    delete pu;
    dbus.connection_close(c);
    dbus.connection_unref(c);
    if (owner_was_enabled) enable(req.owner, TRUE);
    if (result == TT_PORTAL_OK && paths->empty()) result = TT_PORTAL_CANCELLED;
    return result;
}

/* ------------------------------------------------------------------ libdbus, shared with avrt.cpp (dbus_dl.h) */
Dbus tt_dbus;
static void dbus_load_once()
{
    void *h = dlopen("libdbus-1.so.3", RTLD_NOW | RTLD_LOCAL);
    if (!h) { TT_TRACE("dbus: no libdbus-1.so.3\n"); return; }
    bool all = true;
    auto sym = [&](auto &fn, const char *name) { fn = (std::remove_reference_t<decltype(fn)>)dlsym(h, name); if (!fn) all = false; };
    sym(tt_dbus.error_init, "dbus_error_init"); sym(tt_dbus.error_free, "dbus_error_free"); sym(tt_dbus.error_is_set, "dbus_error_is_set");
    sym(tt_dbus.bus_get_private, "dbus_bus_get_private"); sym(tt_dbus.set_exit_on_disconnect, "dbus_connection_set_exit_on_disconnect");
    sym(tt_dbus.bus_get_unique_name, "dbus_bus_get_unique_name"); sym(tt_dbus.bus_add_match, "dbus_bus_add_match");
    sym(tt_dbus.new_method_call, "dbus_message_new_method_call"); sym(tt_dbus.iter_init_append, "dbus_message_iter_init_append");
    sym(tt_dbus.iter_append_basic, "dbus_message_iter_append_basic"); sym(tt_dbus.iter_append_fixed_array, "dbus_message_iter_append_fixed_array");
    sym(tt_dbus.iter_open_container, "dbus_message_iter_open_container"); sym(tt_dbus.iter_close_container, "dbus_message_iter_close_container");
    sym(tt_dbus.send_with_reply_and_block, "dbus_connection_send_with_reply_and_block"); sym(tt_dbus.message_unref, "dbus_message_unref");
    sym(tt_dbus.read_write, "dbus_connection_read_write"); sym(tt_dbus.pop_message, "dbus_connection_pop_message");
    sym(tt_dbus.is_signal, "dbus_message_is_signal"); sym(tt_dbus.get_path, "dbus_message_get_path");
    sym(tt_dbus.iter_init, "dbus_message_iter_init"); sym(tt_dbus.iter_get_arg_type, "dbus_message_iter_get_arg_type");
    sym(tt_dbus.iter_get_basic, "dbus_message_iter_get_basic"); sym(tt_dbus.iter_next, "dbus_message_iter_next");
    sym(tt_dbus.iter_recurse, "dbus_message_iter_recurse"); sym(tt_dbus.connection_get_is_connected, "dbus_connection_get_is_connected");
    sym(tt_dbus.connection_close, "dbus_connection_close"); sym(tt_dbus.connection_unref, "dbus_connection_unref");
    sym(tt_dbus.set_auto_start, "dbus_message_set_auto_start");
    sym(tt_dbus.get_unix_fd, "dbus_connection_get_unix_fd"); sym(tt_dbus.request_name, "dbus_bus_request_name");
    sym(tt_dbus.new_signal, "dbus_message_new_signal"); sym(tt_dbus.new_method_return, "dbus_message_new_method_return");
    sym(tt_dbus.new_error, "dbus_message_new_error"); sym(tt_dbus.send, "dbus_connection_send"); sym(tt_dbus.flush, "dbus_connection_flush");
    sym(tt_dbus.is_method_call, "dbus_message_is_method_call"); sym(tt_dbus.get_member, "dbus_message_get_member");
    sym(tt_dbus.get_sender, "dbus_message_get_sender");
    sym(tt_dbus.get_interface, "dbus_message_get_interface"); sym(tt_dbus.get_type, "dbus_message_get_type");
    sym(tt_dbus.get_reply_serial, "dbus_message_get_reply_serial"); sym(tt_dbus.validate_utf8, "dbus_validate_utf8");
    tt_dbus.ok = all;
}
/* a code point that libdbus accepts (older libdbus refuses noncharacters) */
static uint32_t dbus_cp(uint32_t c) { return (c >= 0xD800 && c < 0xE000) || (c >= 0xFDD0 && c <= 0xFDEF) || (c & 0xFFFE) == 0xFFFE || !c || c > 0x10FFFF ? 0xFFFD : c; }
static void put_utf8(std::string &o, uint32_t c)
{
    if (c < 0x80) o += (char)c;
    else if (c < 0x800) { o += (char)(0xC0 | c >> 6); o += (char)(0x80 | (c & 0x3F)); }
    else if (c < 0x10000) { o += (char)(0xE0 | c >> 12); o += (char)(0x80 | ((c >> 6) & 0x3F)); o += (char)(0x80 | (c & 0x3F)); }
    else { o += (char)(0xF0 | c >> 18); o += (char)(0x80 | ((c >> 12) & 0x3F)); o += (char)(0x80 | ((c >> 6) & 0x3F)); o += (char)(0x80 | (c & 0x3F)); }
}
std::string tt_dbus_utf8(const char16_t *s, size_t n)
{
    std::string o;
    o.reserve(n);
    for (size_t i = 0; i < n; i++) {
        uint32_t c = s[i];
        if (c >= 0xD800 && c < 0xDC00 && i + 1 < n && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (s[i + 1] - 0xDC00u); i++; }
        put_utf8(o, dbus_cp(c));
    }
    return o;
}
std::string tt_dbus_utf8(std::string_view s)
{
    std::string o;
    o.reserve(s.size());
    for (size_t i = 0; i < s.size(); ) {
        unsigned char b = (unsigned char)s[i];
        uint32_t c; size_t len;
        if (b < 0x80) { c = b; len = 1; }
        else if (b >= 0xC2 && b < 0xE0) { c = b & 0x1F; len = 2; }
        else if (b >= 0xE0 && b < 0xF0) { c = b & 0x0F; len = 3; }
        else if (b >= 0xF0 && b < 0xF5) { c = b & 0x07; len = 4; }
        else { put_utf8(o, 0xFFFD); i++; continue; }
        size_t k = 1;
        for (; k < len && i + k < s.size() && ((unsigned char)s[i + k] & 0xC0) == 0x80; k++) c = c << 6 | ((unsigned char)s[i + k] & 0x3F);
        /* truncated, overlong (E0 80.., F0 80..) or past U+10FFFF: one U+FFFD for the bytes looked at */
        if (k < len || (len == 3 && c < 0x800) || (len == 4 && (c < 0x10000 || c > 0x10FFFF))) { put_utf8(o, 0xFFFD); i += k; continue; }
        put_utf8(o, dbus_cp(c));   /* (a WTF-8 lone surrogate, ED A0..BF xx, becomes U+FFFD here) */
        i += len;
    }
    return o;
}
void tt_dbus_append_str(DBusMessageIter_ *it, const char *s)
{
    if (!s || !tt_dbus.validate_utf8(s, nullptr)) s = "\xEF\xBF\xBD";
    tt_dbus.iter_append_basic(it, 's', &s);
}
bool tt_dbus_load()
{
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    pthread_once(&once, dbus_load_once);
    return tt_dbus.ok;
}

/* ------------------------------------------------------------------ GlobalShortcuts & Inhibit (non-blocking) */
namespace {

bool dbus_desktop_ready()
{
    const char *bus = getenv("DBUS_SESSION_BUS_ADDRESS");
    return bus && *bus && tt_wl_available();
}

bool dbus_has_owner(DBusConnection *c, const char *name)
{
    DBusMessage *m = dbus.new_method_call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "NameHasOwner");
    if (!m) return false;
    DBusMessageIter_ it;
    dbus.iter_init_append(m, &it);
    tt_dbus_append_str(&it, name);
    DBusError_ err;
    dbus.error_init(&err);
    DBusMessage *r = dbus.send_with_reply_and_block(c, m, 1000, &err);
    dbus.message_unref(m);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    unsigned has = 0;
    if (r) {
        DBusMessageIter_ ri;
        if (dbus.iter_init(r, &ri) && dbus.iter_get_arg_type(&ri) == T_BOOLEAN)
            dbus.iter_get_basic(&ri, &has);
        dbus.message_unref(r);
    }
    return has != 0;
}

std::string xdg_trigger_of(UINT mods, UINT vk)
{
    std::string t;
    if (mods & 2u) t += "CTRL+";
    if (mods & 1u) t += "ALT+";
    if (mods & 4u) t += "SHIFT+";
    if (mods & 8u) t += "LOGO+";
    if (vk >= 'A' && vk <= 'Z') { t += (char)(vk + ('a' - 'A')); return t; }
    if (vk >= '0' && vk <= '9') { t += (char)vk; return t; }
    if (vk >= 0x70 && vk <= 0x87) { t += "F" + std::to_string(vk - 0x70 + 1); return t; }
    switch (vk) {
    case 0x08: t += "BackSpace"; break;
    case 0x09: t += "Tab"; break;
    case 0x0D: t += "Return"; break;
    case 0x1B: t += "Escape"; break;
    case 0x20: t += "space"; break;
    case 0x21: t += "Prior"; break;
    case 0x22: t += "Next"; break;
    case 0x23: t += "End"; break;
    case 0x24: t += "Home"; break;
    case 0x25: t += "Left"; break;
    case 0x26: t += "Up"; break;
    case 0x27: t += "Right"; break;
    case 0x28: t += "Down"; break;
    case 0x2C: t += "Print"; break;
    case 0x2D: t += "Insert"; break;
    case 0x2E: t += "Delete"; break;
    default: return std::string();
    }
    return t;
}

/* ---- GlobalShortcuts worker ---- */
pthread_mutex_t gs_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<tt_portal_shortcut> gs_desired;
tt_portal_shortcut_cb gs_cb = nullptr;
uint64_t gs_last_gen = 0;
bool gs_dirty = false;
bool gs_started = false;
int gs_wake_fd = -1;
int gs_unavailable = 0;

bool valid_dbus_object_path(const char *s)
{
    if (!s || s[0] != '/') return false;
    if (s[1] == '\0') return true;
    char prev = '/';
    for (size_t i = 1; s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '/') {
            if (prev == '/') return false;
        } else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_')) {
            return false;
        }
        prev = (char)c;
    }
    return prev != '/';
}

void gs_close_session(DBusConnection *c, std::string &session_path)
{
    if (session_path.empty()) return;
    if (DBusMessage *m = dbus.new_method_call("org.freedesktop.portal.Desktop", session_path.c_str(), "org.freedesktop.portal.Session", "Close")) {
        dbus.set_auto_start(m, 0);
        dbus.send(c, m, nullptr);
        dbus.message_unref(m);
        dbus.flush(c);
    }
    session_path.clear();
}

void drain_eventfd(int fd)
{
    uint64_t v;
    for (;;) {
        ssize_t r = read(fd, &v, sizeof v);
        if (r > 0 || (r < 0 && errno == EINTR)) continue;
        break;
    }
}

void *gs_worker(void *)
{
    struct GsExit {
        ~GsExit()
        {
            pthread_mutex_lock(&gs_lock);
            if (gs_wake_fd >= 0) drain_eventfd(gs_wake_fd);
            gs_dirty = !gs_desired.empty();
            gs_started = false;
            pthread_mutex_unlock(&gs_lock);
        }
    } gs_exit;

    if (!tt_dbus_load() || !dbus.get_unix_fd) { __atomic_store_n(&gs_unavailable, 1, __ATOMIC_RELEASE); return nullptr; }
    DBusError_ err;
    dbus.error_init(&err);
    DBusConnection *c = dbus.bus_get_private(TT_DBUS_SESSION, &err);
    if (!c) { dbus.error_free(&err); __atomic_store_n(&gs_unavailable, 1, __ATOMIC_RELEASE); return nullptr; }
    dbus.set_exit_on_disconnect(c, 0);
    if (!dbus_has_owner(c, "org.freedesktop.portal.Desktop")) {
        dbus.connection_close(c); dbus.connection_unref(c);
        __atomic_store_n(&gs_unavailable, 1, __ATOMIC_RELEASE);
        return nullptr;
    }
    const char *unique = dbus.bus_get_unique_name(c);
    int dbus_fd = -1;
    if (!unique || !unique[0] || !dbus.get_unix_fd(c, &dbus_fd) || dbus_fd < 0) {
        dbus.connection_close(c); dbus.connection_unref(c);
        __atomic_store_n(&gs_unavailable, 1, __ATOMIC_RELEASE);
        return nullptr;
    }
    std::string sender = unique[0] == ':' ? unique + 1 : unique;
    for (char &ch : sender) if (ch == '.') ch = '_';
    dbus.bus_add_match(c, "type='signal',sender='org.freedesktop.portal.Desktop',interface='org.freedesktop.portal.GlobalShortcuts',member='Activated'", &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);

    std::string session_path, pending_req_path;
    uint32_t create_serial = 0;
    bool creating = false, need_bind = false;
    std::vector<tt_portal_shortcut> cur_list;

    for (;;) {
        if (!dbus.connection_get_is_connected(c)) break;
        bool dirty = false;
        pthread_mutex_lock(&gs_lock);
        if (gs_dirty) { cur_list = gs_desired; gs_dirty = false; dirty = true; }
        pthread_mutex_unlock(&gs_lock);

        if (dirty) {
            if (cur_list.empty()) {
                gs_close_session(c, session_path);
                need_bind = false;
            } else if (session_path.empty()) {
                if (!creating) {
                    char tok[64], stok[64];
                    unsigned n = __atomic_add_fetch(&token_counter, 1, __ATOMIC_RELAXED);
                    snprintf(tok, sizeof tok, "ttgs%d_%u", (int)getpid(), n);
                    snprintf(stok, sizeof stok, "ttgss%d_%u", (int)getpid(), n);
                    pending_req_path = "/org/freedesktop/portal/desktop/request/" + sender + "/" + tok;
                    std::string match = "type='signal',sender='org.freedesktop.portal.Desktop',interface='org.freedesktop.portal.Request',member='Response',path='" + pending_req_path + "'";
                    dbus.bus_add_match(c, match.c_str(), &err);
                    if (dbus.error_is_set(&err)) dbus.error_free(&err);
                    if (DBusMessage *m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.GlobalShortcuts", "CreateSession")) {
                        DBusMessageIter_ it, arr;
                        dbus.iter_init_append(m, &it);
                        dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
                        Dict d{ &arr, {}, {} };
                        d.str("handle_token", tok);
                        d.str("session_handle_token", stok);
                        dbus.iter_close_container(&it, &arr);
                        if (dbus.send(c, m, &create_serial)) { creating = true; dbus.flush(c); }
                        dbus.message_unref(m);
                    }
                }
            } else {
                need_bind = true;
            }
        }

        if (need_bind && !session_path.empty() && !cur_list.empty()) {
            need_bind = false;
            if (DBusMessage *m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.GlobalShortcuts", "BindShortcuts")) {
                char tok[64];
                snprintf(tok, sizeof tok, "ttgb%d_%u", (int)getpid(), __atomic_add_fetch(&token_counter, 1, __ATOMIC_RELAXED));
                DBusMessageIter_ it, sarr, opts;
                dbus.iter_init_append(m, &it);
                const char *sp = session_path.c_str();
                dbus.iter_append_basic(&it, 'o', &sp);
                dbus.iter_open_container(&it, T_ARRAY, "(sa{sv})", &sarr);
                for (const tt_portal_shortcut &sc : cur_list) {
                    std::string trig = xdg_trigger_of(sc.mods, sc.vk);
                    char idb[32];
                    snprintf(idb, sizeof idb, "tt_%llu", (unsigned long long)sc.key);
                    DBusMessageIter_ st, darr;
                    dbus.iter_open_container(&sarr, T_STRUCT, nullptr, &st);
                    tt_dbus_append_str(&st, idb);
                    dbus.iter_open_container(&st, T_ARRAY, "{sv}", &darr);
                    Dict sd{ &darr, {}, {} };
                    sd.str("description", trig.empty() ? std::string("Application Hotkey") : ("Hotkey " + trig));
                    if (!trig.empty()) sd.str("preferred_trigger", trig);
                    dbus.iter_close_container(&st, &darr);
                    dbus.iter_close_container(&sarr, &st);
                }
                dbus.iter_close_container(&it, &sarr);
                tt_dbus_append_str(&it, "");   /* parent_window */
                dbus.iter_open_container(&it, T_ARRAY, "{sv}", &opts);
                Dict od{ &opts, {}, {} };
                od.str("handle_token", tok);
                dbus.iter_close_container(&it, &opts);
                dbus.send(c, m, nullptr);
                dbus.message_unref(m);
                dbus.flush(c);
            }
        }

        if (!dbus.read_write(c, 0)) break;
        bool fatal = false;
        while (DBusMessage *msg = dbus.pop_message(c)) {
            if (creating && create_serial && dbus.get_reply_serial(msg) == create_serial) {
                create_serial = 0;
                if (dbus.get_type(msg) != 2 /* METHOD_RETURN */) {
                    fatal = true;
                } else {
                    DBusMessageIter_ ri;
                    const char *arg = nullptr;
                    if (dbus.iter_init(msg, &ri) && dbus.iter_get_arg_type(&ri) == 'o') {
                        dbus.iter_get_basic(&ri, &arg);
                        if (arg && pending_req_path != arg) {
                            pending_req_path = arg;
                            std::string match = "type='signal',sender='org.freedesktop.portal.Desktop',interface='org.freedesktop.portal.Request',member='Response',path='" + pending_req_path + "'";
                            dbus.bus_add_match(c, match.c_str(), &err);
                            if (dbus.error_is_set(&err)) dbus.error_free(&err);
                        }
                    }
                }
            } else if (creating && dbus.is_signal(msg, "org.freedesktop.portal.Request", "Response") &&
                       dbus.get_path(msg) && pending_req_path == dbus.get_path(msg)) {
                creating = false;
                DBusMessageIter_ si;
                unsigned code = 2;
                if (dbus.iter_init(msg, &si) && dbus.iter_get_arg_type(&si) == T_UINT32) {
                    dbus.iter_get_basic(&si, &code);
                    if (code == 0 && dbus.iter_next(&si) && dbus.iter_get_arg_type(&si) == T_ARRAY) {
                        DBusMessageIter_ dict;
                        dbus.iter_recurse(&si, &dict);
                        for (; dbus.iter_get_arg_type(&dict) == T_DICT; dbus.iter_next(&dict)) {
                            DBusMessageIter_ e, v;
                            const char *key = nullptr;
                            dbus.iter_recurse(&dict, &e);
                            if (dbus.iter_get_arg_type(&e) != T_STRING) continue;
                            dbus.iter_get_basic(&e, &key);
                            if (!key || strcmp(key, "session_handle") != 0 || !dbus.iter_next(&e) || dbus.iter_get_arg_type(&e) != T_VARIANT) continue;
                            dbus.iter_recurse(&e, &v);
                            int vt = dbus.iter_get_arg_type(&v);
                            if (vt == T_STRING || vt == 'o') {
                                const char *sh = nullptr;
                                dbus.iter_get_basic(&v, &sh);
                                if (valid_dbus_object_path(sh)) {
                                    session_path = sh;
                                } else {
                                    fatal = true;
                                }
                            }
                        }
                    }
                }
                if (code != 0 || session_path.empty()) {
                    fatal = true;
                } else if (cur_list.empty()) {
                    gs_close_session(c, session_path);
                } else {
                    need_bind = true;
                }
            } else if (dbus.is_signal(msg, "org.freedesktop.portal.GlobalShortcuts", "Activated")) {
                DBusMessageIter_ si;
                if (dbus.iter_init(msg, &si) && (dbus.iter_get_arg_type(&si) == 'o' || dbus.iter_get_arg_type(&si) == T_STRING)) {
                    const char *sh = nullptr, *sid = nullptr;
                    dbus.iter_get_basic(&si, &sh);
                    if (sh && session_path == sh && dbus.iter_next(&si) && dbus.iter_get_arg_type(&si) == T_STRING) {
                        dbus.iter_get_basic(&si, &sid);
                        if (sid && !strncmp(sid, "tt_", 3)) {
                            uint64_t key = strtoull(sid + 3, nullptr, 10);
                            pthread_mutex_lock(&gs_lock);
                            tt_portal_shortcut_cb cb = gs_cb;
                            pthread_mutex_unlock(&gs_lock);
                            if (cb && key) cb(key);
                        }
                    }
                }
            }
            dbus.message_unref(msg);
        }
        if (fatal) { __atomic_store_n(&gs_unavailable, 1, __ATOMIC_RELEASE); break; }
        if (need_bind) continue;

        struct pollfd pfds[2] = { { dbus_fd, POLLIN, 0 }, { gs_wake_fd, POLLIN, 0 } };
        if (tt_poll_eintr(pfds, 2, -1) < 0) break;
        if (pfds[1].revents & POLLIN) drain_eventfd(gs_wake_fd);
    }
    if (dbus.connection_get_is_connected(c)) gs_close_session(c, session_path);
    dbus.connection_close(c);
    dbus.connection_unref(c);
    return nullptr;
}

/* ---- Idle / Sleep Inhibit worker ----
 * A thread with a connection of its own while something keeps the PC awake and 10 s longer (programs that ask again and again).
 * The bus starts the portal for the first request. Without one, or when it goes, the thread makes the request that is held as soon
 * as its name has an owner again; without a bus it ends and a later request tries once more. What a process that ended still held,
 * both services give back themselves: its connection is gone. */
pthread_mutex_t inh_lock = PTHREAD_MUTEX_INITIALIZER;
bool inh_want_disp = false, inh_want_sys = false, inh_started = false;
int inh_wake_fd = -1;
uint64_t inh_retry_100ns = 0;   /* no bus: not asked again before */
constexpr char PORTAL_NAME[] = "org.freedesktop.portal.Desktop", SAVER_NAME[] = "org.freedesktop.ScreenSaver";

struct Inhibitor {
    DBusConnection *c;
    std::string holder, path;   /* the unique name of the service that holds, its Request object ("": the screen saver holds) */
    uint32_t cookie = 0;
    bool use_portal = true;     /* until it refuses or goes; again for a new request and when its name has a new owner */

    void send_off(DBusMessage *m)
    {
        dbus.set_auto_start(m, 0);
        dbus.send(c, m, nullptr);
        dbus.message_unref(m);
        dbus.flush(c);
    }
    void release()
    {
        if (!path.empty()) {
            if (DBusMessage *m = dbus.new_method_call(PORTAL_NAME, path.c_str(), "org.freedesktop.portal.Request", "Close")) send_off(m);
        } else if (!holder.empty()) {
            if (DBusMessage *m = dbus.new_method_call(SAVER_NAME, "/org/freedesktop/ScreenSaver", SAVER_NAME, "UnInhibit")) {
                DBusMessageIter_ it;
                dbus.iter_init_append(m, &it);
                dbus.iter_append_basic(&it, T_UINT32, &cookie);
                send_off(m);
            }
        }
        forget();
    }
    void forget() { holder.clear(); path.clear(); }
    /* the answer's only argument, of `type` */
    bool call(DBusMessage *m, int timeout_ms, int type, void *out, DBusMessage **reply)
    {
        DBusError_ err;
        dbus.error_init(&err);
        *reply = dbus.send_with_reply_and_block(c, m, timeout_ms, &err);
        dbus.message_unref(m);
        if (dbus.error_is_set(&err)) { TT_TRACE("inhibit: %s\n", err.message ? err.message : "?"); dbus.error_free(&err); }
        DBusMessageIter_ it;
        if (!*reply || !dbus.iter_init(*reply, &it) || dbus.iter_get_arg_type(&it) != type) return false;
        dbus.iter_get_basic(&it, out);
        const char *who = dbus.get_sender(*reply);
        holder = who ? who : "?";
        return true;
    }
    void inhibit(uint32_t flags)
    {
        DBusMessage *r = nullptr;
        if (use_portal) {
            const char *p = nullptr;
            use_portal = false;
            if (DBusMessage *m = dbus.new_method_call(PORTAL_NAME, "/org/freedesktop/portal/desktop", "org.freedesktop.portal.Inhibit", "Inhibit")) {
                DBusMessageIter_ it, arr;
                dbus.iter_init_append(m, &it);
                tt_dbus_append_str(&it, "");
                dbus.iter_append_basic(&it, T_UINT32, &flags);
                dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
                Dict d{ &arr, {}, {} };
                d.str("reason", "Windows application active");
                dbus.iter_close_container(&it, &arr);
                /* (the bus may have to start it: libdbus' own limit, 25 s) */
                if (call(m, -1, 'o', &p, &r)) { path = p; use_portal = true; }
                if (r) dbus.message_unref(r);
            }
        }
        if (use_portal || !(flags & 8u)) return;
        if (DBusMessage *m = dbus.new_method_call(SAVER_NAME, "/org/freedesktop/ScreenSaver", SAVER_NAME, "Inhibit")) {
            DBusMessageIter_ it;
            dbus.set_auto_start(m, 0);
            dbus.iter_init_append(m, &it);
            tt_dbus_append_str(&it, "Titania");
            tt_dbus_append_str(&it, "Windows application active");
            call(m, 1000, T_UINT32, &cookie, &r);
            if (r) dbus.message_unref(r);
        }
    }
    /* NameOwnerChanged (name, old owner, new owner); true: what is wanted is not held and there is somebody to ask */
    bool owner_changed(DBusMessage *m)
    {
        const char *v[3] = {};
        DBusMessageIter_ it;
        if (!dbus.iter_init(m, &it)) return false;
        for (int i = 0; i < 3; i++, dbus.iter_next(&it)) {
            if (dbus.iter_get_arg_type(&it) != T_STRING) return false;
            dbus.iter_get_basic(&it, &v[i]);
        }
        const bool lost = *v[1] && holder == v[1];
        if (lost) { forget(); use_portal = false; }   /* (not started again from here: it may have crashed at the request) */
        const bool here = *v[2] && dbus_has_owner(c, v[0]);   /* (the signals of one that crashes at each request come late) */
        if (here && !strcmp(v[0], PORTAL_NAME)) use_portal = true;
        return (here || lost) && holder.empty();
    }
};

/* until the bus goes (true) or nothing was wanted for 10 s (false, inh_started is off) */
bool inh_serve(DBusConnection *c)
{
    int bus_fd = -1;
    for (const char *name : { PORTAL_NAME, SAVER_NAME }) {
        const std::string rule = std::string("type='signal',sender='org.freedesktop.DBus',member='NameOwnerChanged',arg0='") + name + "'";
        DBusError_ err;
        dbus.error_init(&err);
        dbus.bus_add_match(c, rule.c_str(), &err);
        if (dbus.error_is_set(&err)) dbus.error_free(&err);
    }
    if (!dbus.get_unix_fd(c, &bus_fd)) return true;
    Inhibitor inh{ c, {}, {} };
    uint32_t cur = 0, wanted = 0;
    for (;;) {
        const bool up = dbus.read_write(c, 0);
        while (DBusMessage *m = dbus.pop_message(c)) {
            if (dbus.is_signal(m, "org.freedesktop.DBus", "NameOwnerChanged") && inh.owner_changed(m)) cur = 0;
            dbus.message_unref(m);
        }
        if (!up) return true;
        pthread_mutex_lock(&inh_lock);
        const uint32_t flags = (inh_want_sys ? 4u /* Suspend */ : 0u) | (inh_want_disp ? 8u /* Idle */ : 0u);
        pthread_mutex_unlock(&inh_lock);
        if (flags && !wanted) inh.use_portal = true;   /* a new request tries, and starts, the portal again */
        wanted = flags;
        if (flags != cur) {
            inh.release();
            if (flags) inh.inhibit(flags);
            cur = flags;
            continue;   /* (signals that came during the calls are in libdbus, not in the socket) */
        }
        struct pollfd pfd[2] = { { bus_fd, POLLIN, 0 }, { inh_wake_fd, POLLIN, 0 } };
        const int n = tt_poll_eintr(pfd, 2, cur ? -1 : 10000);
        if (n < 0) return true;
        if (pfd[1].revents & POLLIN) drain_eventfd(inh_wake_fd);
        if (n == 0) {
            pthread_mutex_lock(&inh_lock);
            const bool idle = !inh_want_disp && !inh_want_sys;
            if (idle) inh_started = false;
            pthread_mutex_unlock(&inh_lock);
            if (idle) return false;
        }
    }
}
void *inh_worker(void *)
{
    pthread_setname_np(pthread_self(), "tt-inhibit");
    while (tt_dbus_load()) {
        DBusError_ err;
        dbus.error_init(&err);
        DBusConnection *c = dbus.bus_get_private(TT_DBUS_SESSION, &err);
        if (!c) { dbus.error_free(&err); break; }
        dbus.set_exit_on_disconnect(c, 0);
        const bool again = inh_serve(c);   /* the bus was restarted: once more, for what is held */
        dbus.connection_close(c);
        dbus.connection_unref(c);
        if (!again) return nullptr;
    }
    pthread_mutex_lock(&inh_lock);
    inh_retry_100ns = tt_monotonic_100ns() + 50000000;
    inh_started = false;
    pthread_mutex_unlock(&inh_lock);
    return nullptr;
}

}   /* namespace */

void tt_portal_shortcuts_sync(uint64_t gen, const std::vector<tt_portal_shortcut> &list, tt_portal_shortcut_cb cb)
{
    if (__atomic_load_n(&gs_unavailable, __ATOMIC_ACQUIRE) || !dbus_desktop_ready()) return;
    pthread_mutex_lock(&gs_lock);
    if (gen < gs_last_gen) { pthread_mutex_unlock(&gs_lock); return; }
    gs_last_gen = gen;
    gs_desired = list;
    gs_cb = cb;
    gs_dirty = true;
    if (!gs_started) {
        if (list.empty()) { pthread_mutex_unlock(&gs_lock); return; }
        if (gs_wake_fd < 0) gs_wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (gs_wake_fd >= 0) {
            pthread_t t; pthread_attr_t a;
            pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            if (pthread_create(&t, &a, gs_worker, nullptr) == 0) gs_started = true;
            pthread_attr_destroy(&a);
        }
    }
    int fd = gs_wake_fd;
    pthread_mutex_unlock(&gs_lock);
    if (fd >= 0) {
        uint64_t one = 1;
        ssize_t wr;
        do wr = write(fd, &one, sizeof one); while (wr < 0 && errno == EINTR);
    }
}

void tt_portal_idle_inhibit(bool display, bool system)
{
    if (!dbus_desktop_ready()) return;
    pthread_mutex_lock(&inh_lock);
    inh_want_disp = display;
    inh_want_sys = system;
    if (!inh_started) {
        if ((!display && !system) || tt_monotonic_100ns() < inh_retry_100ns) { pthread_mutex_unlock(&inh_lock); return; }
        if (inh_wake_fd < 0) inh_wake_fd = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
        if (inh_wake_fd >= 0) {
            pthread_t t; pthread_attr_t a;
            pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
            inh_started = pthread_create(&t, &a, inh_worker, nullptr) == 0;
            pthread_attr_destroy(&a);
        }
    }
    int fd = inh_wake_fd;
    pthread_mutex_unlock(&inh_lock);
    if (fd >= 0) {
        uint64_t one = 1;
        ssize_t wr;
        do wr = write(fd, &one, sizeof one); while (wr < 0 && errno == EINTR);
    }
}

/* ---- org.freedesktop.portal.ScreenCast (CreateSession -> SelectSources -> Start -> OpenPipeWireRemote) */

static inline uint64_t portal_mono_ns()
{
    timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

static bool screencast_portal_enabled()
{
    const char *th = getenv("TITANIA_TEST_HOOKS");
    const char *tp = getenv("TITANIA_TEST_PORTAL_SCREENCAST");
    if (th && !strcmp(th, "1") && tp && !strcmp(tp, "1")) {
        const char *bus = getenv("DBUS_SESSION_BUS_ADDRESS");
        return bus && *bus && tt_dbus_load();
    }
    const char *pw_rem = getenv("PIPEWIRE_REMOTE");
    return !(pw_rem && !strcmp(pw_rem, "titania-no-such-server")) && dbus_desktop_ready() && tt_dbus_load();
}

static bool cancel_fd_ready(int cancel_fd)
{
    if (cancel_fd < 0) return false;
    struct pollfd p = { cancel_fd, POLLIN, 0 };
    return poll(&p, 1, 0) > 0 && (p.revents & (POLLIN | POLLHUP | POLLERR)) != 0;
}

static bool portal_wait_response(DBusConnection *c, const std::string &req_path, uint32_t call_serial,
                                 int timeout_ms, int cancel_fd, std::string &portal_owner,
                                 uint32_t *out_code, DBusMessage **out_sig)
{
    *out_code = 2;
    *out_sig = nullptr;
    std::string path = req_path;
    bool replied = false;
    uint64_t now0 = portal_mono_ns();
    uint64_t reply_deadline = now0 + (timeout_ms >= 0 ? (uint64_t)timeout_ms : 30000ull) * 1000000ull;
    uint64_t total_deadline = timeout_ms >= 0 ? (now0 + (uint64_t)timeout_ms * 1000000ull) : UINT64_MAX;
    int dbus_fd = -1;
    bool has_fd = dbus.get_unix_fd && dbus.get_unix_fd(c, &dbus_fd) && dbus_fd >= 0;
    for (;;) {
        if (cancel_fd_ready(cancel_fd)) {
            if (replied) portal_close_request(c, path);
            *out_code = 1;
            return false;
        }
        if (!dbus.read_write(c, 0)) break;
        while (DBusMessage *m = dbus.pop_message(c)) {
            if (!replied && dbus.get_reply_serial(m) == call_serial) {
                replied = true;
                if (dbus.get_type(m) != 2 /* METHOD_RETURN */) { dbus.message_unref(m); return false; }
                if (const char *who = dbus.get_sender(m); who && *who) portal_owner = who;
                DBusMessageIter_ ri;
                const char *arg = nullptr;
                if (dbus.iter_init(m, &ri) && (dbus.iter_get_arg_type(&ri) == 'o' || dbus.iter_get_arg_type(&ri) == T_STRING))
                    dbus.iter_get_basic(&ri, &arg);
                if (arg && valid_dbus_object_path(arg) && path != arg) {
                    path = arg;
                    DBusError_ e; dbus.error_init(&e);
                    std::string match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + path + "'";
                    dbus.bus_add_match(c, match.c_str(), &e);
                    if (dbus.error_is_set(&e)) dbus.error_free(&e);
                }
                dbus.message_unref(m);
            } else if (dbus.is_signal(m, "org.freedesktop.portal.Request", "Response") &&
                       dbus.get_path(m) && path == dbus.get_path(m)) {
                DBusMessageIter_ si;
                if (dbus.iter_init(m, &si) && dbus.iter_get_arg_type(&si) == T_UINT32)
                    dbus.iter_get_basic(&si, out_code);
                *out_sig = m;
                return true;
            } else if (portal_owner_lost(m, portal_owner)) {
                dbus.message_unref(m);
                *out_code = 1;
                return false;
            } else {
                dbus.message_unref(m);
            }
        }
        if (!dbus.connection_get_is_connected(c)) break;
        uint64_t now = portal_mono_ns();
        uint64_t lim = replied ? total_deadline : reply_deadline;
        if (now >= lim) {
            if (replied) portal_close_request(c, path);
            break;
        }
        int wait_ms = (lim == UINT64_MAX) ? -1 : (int)std::min<uint64_t>((lim - now + 999999ull) / 1000000ull, 60000ull);
        if (has_fd) {
            struct pollfd pfds[2] = { { dbus_fd, POLLIN, 0 }, { cancel_fd, POLLIN, 0 } };
            int nfds = cancel_fd >= 0 ? 2 : 1;
            int pr = tt_poll_eintr(pfds, (nfds_t)nfds, wait_ms);
            if (pr < 0) break;
            if (nfds == 2 && (pfds[1].revents & (POLLIN | POLLHUP | POLLERR))) {
                if (replied) portal_close_request(c, path);
                *out_code = 1;
                return false;
            }
        } else {
            int step = wait_ms < 0 ? 25 : (wait_ms < 25 ? wait_ms : 25);
            if (!dbus.read_write(c, step)) break;
        }
    }
    return false;
}

bool tt_portal_screencast_available()
{
    return screencast_portal_enabled();
}

int tt_portal_screencast_start_cancelable(int *pw_fd, uint32_t *node_id, int *width, int *height, std::string *session_path, int cancel_fd)
{
    if (pw_fd) *pw_fd = -1;
    if (node_id) *node_id = 0;
    if (width) *width = 0;
    if (height) *height = 0;
    if (session_path) session_path->clear();

    if (!screencast_portal_enabled() || cancel_fd_ready(cancel_fd))
        return TT_PORTAL_UNAVAILABLE;

    DBusError_ err;
    dbus.error_init(&err);
    DBusConnection *c = dbus.bus_get_private(TT_DBUS_SESSION, &err);
    if (!c) { dbus.error_free(&err); return TT_PORTAL_UNAVAILABLE; }
    dbus.set_exit_on_disconnect(c, 0);
    if (!dbus_has_owner(c, "org.freedesktop.portal.Desktop")) {
        dbus.connection_close(c); dbus.connection_unref(c);
        return TT_PORTAL_UNAVAILABLE;
    }
    dbus.bus_add_match(c, "type='signal',sender='org.freedesktop.DBus',interface='org.freedesktop.DBus',member='NameOwnerChanged',arg0='org.freedesktop.portal.Desktop'", &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);
    std::string portal_owner;
    const char *unique = dbus.bus_get_unique_name(c);
    if (!unique || !unique[0]) {
        dbus.connection_close(c); dbus.connection_unref(c);
        return TT_PORTAL_UNAVAILABLE;
    }
    std::string sender = unique[0] == ':' ? unique + 1 : unique;
    for (char &ch : sender) if (ch == '.') ch = '_';

    auto make_req = [&](std::string &tok, std::string &rpath) {
        char buf[64];
        snprintf(buf, sizeof buf, "ttsc%d_%u", (int)getpid(), __atomic_add_fetch(&token_counter, 1, __ATOMIC_RELAXED));
        tok = buf;
        rpath = "/org/freedesktop/portal/desktop/request/" + sender + "/" + tok;
        std::string match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + rpath + "'";
        dbus.bus_add_match(c, match.c_str(), &err);
        if (dbus.error_is_set(&err)) dbus.error_free(&err);
    };

    /* 1. CreateSession */
    std::string tok, rpath, spath;
    make_req(tok, rpath);
    char stok[64];
    snprintf(stok, sizeof stok, "ttscs%d_%u", (int)getpid(), __atomic_add_fetch(&token_counter, 1, __ATOMIC_RELAXED));
    DBusMessage *m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                                          "org.freedesktop.portal.ScreenCast", "CreateSession");
    if (!m) { dbus.connection_close(c); dbus.connection_unref(c); return TT_PORTAL_UNAVAILABLE; }
    {
        DBusMessageIter_ it, arr;
        dbus.iter_init_append(m, &it);
        dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
        Dict d{ &arr, {}, {} };
        d.str("handle_token", tok);
        d.str("session_handle_token", stok);
        dbus.iter_close_container(&it, &arr);
    }
    uint32_t serial = 0;
    bool sent = dbus.send(c, m, &serial);
    dbus.message_unref(m);
    if (sent) dbus.flush(c);
    uint32_t code = 2;
    DBusMessage *sig = nullptr;
    if (!sent || !portal_wait_response(c, rpath, serial, 2000, cancel_fd, portal_owner, &code, &sig) || code != 0 || !sig) {
        if (sig) dbus.message_unref(sig);
        dbus.connection_close(c); dbus.connection_unref(c);
        return code == 1 ? TT_PORTAL_CANCELLED : TT_PORTAL_UNAVAILABLE;
    }
    {
        DBusMessageIter_ si, dict, e, v;
        if (dbus.iter_init(sig, &si) && dbus.iter_next(&si) && dbus.iter_get_arg_type(&si) == T_ARRAY) {
            dbus.iter_recurse(&si, &dict);
            while (dbus.iter_get_arg_type(&dict) == T_DICT) {
                dbus.iter_recurse(&dict, &e);
                const char *k = nullptr;
                if (dbus.iter_get_arg_type(&e) == T_STRING) dbus.iter_get_basic(&e, &k);
                if (k && !strcmp(k, "session_handle") && dbus.iter_next(&e) && dbus.iter_get_arg_type(&e) == T_VARIANT) {
                    dbus.iter_recurse(&e, &v);
                    const char *sh = nullptr;
                    if (dbus.iter_get_arg_type(&v) == T_STRING || dbus.iter_get_arg_type(&v) == 'o') {
                        dbus.iter_get_basic(&v, &sh);
                        if (sh && valid_dbus_object_path(sh)) spath = sh;
                    }
                }
                dbus.iter_next(&dict);
            }
        }
        dbus.message_unref(sig);
    }
    if (spath.empty()) { dbus.connection_close(c); dbus.connection_unref(c); return TT_PORTAL_UNAVAILABLE; }

    /* 2. SelectSources (types=3 monitor|window, cursor_mode=2 embedded) */
    make_req(tok, rpath);
    m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                             "org.freedesktop.portal.ScreenCast", "SelectSources");
    if (m) {
        DBusMessageIter_ it, arr;
        const char *sp = spath.c_str();
        dbus.iter_init_append(m, &it);
        dbus.iter_append_basic(&it, 'o', &sp);
        dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
        Dict d{ &arr, {}, {} };
        d.str("handle_token", tok);
        uint32_t types = 3u, cmode = 2u;
        d.begin("types", "u"); dbus.iter_append_basic(&d.v, T_UINT32, &types); d.end();
        d.begin("cursor_mode", "u"); dbus.iter_append_basic(&d.v, T_UINT32, &cmode); d.end();
        dbus.iter_close_container(&it, &arr);
        sent = dbus.send(c, m, &serial);
        dbus.message_unref(m);
        if (sent) dbus.flush(c);
    } else sent = false;
    sig = nullptr; code = 2;
    if (!sent || !portal_wait_response(c, rpath, serial, 2000, cancel_fd, portal_owner, &code, &sig) || code != 0) {
        if (sig) dbus.message_unref(sig);
        gs_close_session(c, spath);
        dbus.connection_close(c); dbus.connection_unref(c);
        return code == 1 ? TT_PORTAL_CANCELLED : TT_PORTAL_UNAVAILABLE;
    }
    if (sig) dbus.message_unref(sig);

    /* 3. Start */
    make_req(tok, rpath);
    m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                             "org.freedesktop.portal.ScreenCast", "Start");
    if (m) {
        DBusMessageIter_ it, arr;
        const char *sp = spath.c_str();
        dbus.iter_init_append(m, &it);
        dbus.iter_append_basic(&it, 'o', &sp);
        tt_dbus_append_str(&it, "");
        dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
        Dict d{ &arr, {}, {} };
        d.str("handle_token", tok);
        dbus.iter_close_container(&it, &arr);
        sent = dbus.send(c, m, &serial);
        dbus.message_unref(m);
        if (sent) dbus.flush(c);
    } else sent = false;
    sig = nullptr; code = 2;
    /* Interactive picker: no timeout while the portal stays alive; aborts on cancel_fd or NameOwnerChanged */
    if (!sent || !portal_wait_response(c, rpath, serial, -1, cancel_fd, portal_owner, &code, &sig) || code != 0 || !sig) {
        if (sig) dbus.message_unref(sig);
        gs_close_session(c, spath);
        dbus.connection_close(c); dbus.connection_unref(c);
        return code == 1 ? TT_PORTAL_CANCELLED : TT_PORTAL_UNAVAILABLE;
    }
    uint32_t got_node = 0;
    int got_w = 0, got_h = 0;
    {
        DBusMessageIter_ si, dict, e, v, sarr, st, pdict, pe, pv, sz;
        if (dbus.iter_init(sig, &si) && dbus.iter_next(&si) && dbus.iter_get_arg_type(&si) == T_ARRAY) {
            dbus.iter_recurse(&si, &dict);
            while (dbus.iter_get_arg_type(&dict) == T_DICT) {
                dbus.iter_recurse(&dict, &e);
                const char *k = nullptr;
                if (dbus.iter_get_arg_type(&e) == T_STRING) dbus.iter_get_basic(&e, &k);
                if (k && !strcmp(k, "streams") && dbus.iter_next(&e) && dbus.iter_get_arg_type(&e) == T_VARIANT) {
                    dbus.iter_recurse(&e, &v);
                    if (dbus.iter_get_arg_type(&v) == T_ARRAY) {
                        dbus.iter_recurse(&v, &sarr);
                        if (dbus.iter_get_arg_type(&sarr) == T_STRUCT) {
                            dbus.iter_recurse(&sarr, &st);
                            if (dbus.iter_get_arg_type(&st) == T_UINT32) dbus.iter_get_basic(&st, &got_node);
                            if (dbus.iter_next(&st) && dbus.iter_get_arg_type(&st) == T_ARRAY) {
                                dbus.iter_recurse(&st, &pdict);
                                while (dbus.iter_get_arg_type(&pdict) == T_DICT) {
                                    dbus.iter_recurse(&pdict, &pe);
                                    const char *pk = nullptr;
                                    if (dbus.iter_get_arg_type(&pe) == T_STRING) dbus.iter_get_basic(&pe, &pk);
                                    if (pk && !strcmp(pk, "size") && dbus.iter_next(&pe) && dbus.iter_get_arg_type(&pe) == T_VARIANT) {
                                        dbus.iter_recurse(&pe, &pv);
                                        if (dbus.iter_get_arg_type(&pv) == T_STRUCT) {
                                            dbus.iter_recurse(&pv, &sz);
                                            if (dbus.iter_get_arg_type(&sz) == 'i') dbus.iter_get_basic(&sz, &got_w);
                                            if (dbus.iter_next(&sz) && dbus.iter_get_arg_type(&sz) == 'i') dbus.iter_get_basic(&sz, &got_h);
                                        }
                                    }
                                    dbus.iter_next(&pdict);
                                }
                            }
                        }
                    }
                }
                dbus.iter_next(&dict);
            }
        }
        dbus.message_unref(sig);
    }
    if (got_node == 0 || cancel_fd_ready(cancel_fd)) {
        gs_close_session(c, spath);
        dbus.connection_close(c); dbus.connection_unref(c);
        return got_node == 0 ? TT_PORTAL_UNAVAILABLE : TT_PORTAL_CANCELLED;
    }

    /* 4. OpenPipeWireRemote -> unix fd */
    int fd_out = -1;
    m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop",
                             "org.freedesktop.portal.ScreenCast", "OpenPipeWireRemote");
    if (m) {
        DBusMessageIter_ it, arr;
        const char *sp = spath.c_str();
        dbus.iter_init_append(m, &it);
        dbus.iter_append_basic(&it, 'o', &sp);
        dbus.iter_open_container(&it, T_ARRAY, "{sv}", &arr);
        dbus.iter_close_container(&it, &arr);
        DBusMessage *rep = dbus.send_with_reply_and_block(c, m, 2000, &err);
        dbus.message_unref(m);
        if (dbus.error_is_set(&err)) dbus.error_free(&err);
        if (rep) {
            DBusMessageIter_ ri;
            if (dbus.iter_init(rep, &ri) && dbus.iter_get_arg_type(&ri) == 'h')
                dbus.iter_get_basic(&ri, &fd_out);
            dbus.message_unref(rep);
        }
    }
    if (fd_out < 0) {
        gs_close_session(c, spath);
        dbus.connection_close(c); dbus.connection_unref(c);
        return TT_PORTAL_UNAVAILABLE;
    }
    int fd_flags = fcntl(fd_out, F_GETFD);
    if (fd_flags >= 0) fcntl(fd_out, F_SETFD, fd_flags | FD_CLOEXEC);
    dbus.connection_close(c);
    dbus.connection_unref(c);
    if (pw_fd) *pw_fd = fd_out; else close(fd_out);
    if (node_id) *node_id = got_node;
    if (width) *width = got_w;
    if (height) *height = got_h;
    if (session_path) *session_path = spath;
    return TT_PORTAL_OK;
}

int tt_portal_screencast_start(int *pw_fd, uint32_t *node_id, int *width, int *height, std::string *session_path)
{
    return tt_portal_screencast_start_cancelable(pw_fd, node_id, width, height, session_path, -1);
}

void tt_portal_screencast_close(const std::string &session_path)
{
    if (session_path.empty() || !valid_dbus_object_path(session_path.c_str()) || !screencast_portal_enabled())
        return;
    DBusError_ err;
    dbus.error_init(&err);
    DBusConnection *c = dbus.bus_get_private(TT_DBUS_SESSION, &err);
    if (!c) { dbus.error_free(&err); return; }
    dbus.set_exit_on_disconnect(c, 0);
    std::string sp = session_path;
    gs_close_session(c, sp);
    dbus.connection_close(c);
    dbus.connection_unref(c);
}
