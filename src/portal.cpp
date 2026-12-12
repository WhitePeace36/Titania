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
#include "dbus_dl.h"
#include <ctype.h>
#include <dlfcn.h>
#include <type_traits>
#include <pthread.h>
#include <unistd.h>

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
    if (strncmp(uri, "file://", 7)) return "";
    const char *p = uri + 7;
    if (*p != '/') { p = strchr(p, '/'); if (!p) return ""; }   /* file://host/path */
    std::string out;
    for (; *p; p++) {
        if (*p == '%' && isxdigit((unsigned char)p[1]) && isxdigit((unsigned char)p[2])) {
            char hex[3] = { p[1], p[2], 0 };
            out.push_back((char)strtol(hex, nullptr, 16));
            p += 2;
        } else out.push_back(*p);
    }
    return out;
}

/* the window messages of this thread while the portal dialog is up */
void pump_messages()
{
    auto peek = TT_BUILTIN_FN("user32", PeekMessageW, BOOL, void *, HWND, UINT, UINT, UINT);
    auto tr = TT_BUILTIN_FN("user32", TranslateMessage, BOOL, const void *);
    auto disp = TT_BUILTIN_FN("user32", DispatchMessageW, LRESULT, const void *);
    if (!peek || !tr || !disp) return;
    uint8_t msg[64];
    for (int i = 0; i < 64 && peek(msg, nullptr, 0, 0, 1 /* PM_REMOVE */); i++) { tr(msg); disp(msg); }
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
    std::string sender = unique[0] == ':' ? unique + 1 : unique;
    for (char &ch : sender) if (ch == '.') ch = '_';
    std::string path = "/org/freedesktop/portal/desktop/request/" + sender + "/" + token;
    std::string match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + path + "'";
    dbus.bus_add_match(c, match.c_str(), &err);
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
    bool replied = false;

    typedef BOOL (WINAPI *enable_t)(HWND, BOOL);
    enable_t enable = (enable_t)tt_builtin_lookup("user32", "EnableWindow");
    bool owner_was_enabled = req.owner && enable && !enable(req.owner, FALSE);

    int result = TT_PORTAL_UNAVAILABLE;
    for (bool done = false; !done; ) {
        if (!dbus.read_write(c, 20) || !dbus.connection_get_is_connected(c)) break;
        while (DBusMessage *s = dbus.pop_message(c)) {
            if (!replied && dbus.get_reply_serial(s) == serial) {
                replied = true;
                DBusMessageIter_ ri;
                const char *arg = nullptr;
                int at = dbus.iter_init(s, &ri) ? dbus.iter_get_arg_type(&ri) : 0;
                if (at == 'o' || at == T_STRING) dbus.iter_get_basic(&ri, &arg);
                if (dbus.get_type(s) != 2 /* DBUS_MESSAGE_TYPE_METHOD_RETURN */) {
                    TT_TRACE("portal: %s failed: %s\n", method, arg ? arg : "?");
                    done = true;
                } else if (at == 'o' && arg && path != arg) {   /* older portals pick their own object path: listen there too */
                    path = arg;
                    match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + path + "'";
                    dbus.bus_add_match(c, match.c_str(), &err);
                    if (dbus.error_is_set(&err)) dbus.error_free(&err);
                }
            } else if (!done && dbus.is_signal(s, "org.freedesktop.portal.Request", "Response") && dbus.get_path(s) && path == dbus.get_path(s)) {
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
        if (!done && !replied) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            if ((int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 > reply_deadline) { TT_TRACE("portal: %s: no reply\n", method); break; }
        }
        if (!done) pump_messages();
    }
    if (owner_was_enabled) enable(req.owner, TRUE);
    dbus.connection_close(c);
    dbus.connection_unref(c);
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
