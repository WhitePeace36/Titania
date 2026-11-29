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
#include <ctype.h>
#include <dlfcn.h>
#include <type_traits>
#include <pthread.h>
#include <unistd.h>

namespace {

struct DBusError_ { const char *name, *message; unsigned bits; void *pad; };
struct DBusMessageIter_ { void *d1, *d2; uint32_t d3; int d4, d5, d6, d7, d8, d9, d10, d11, pad1; void *pad2, *pad3; };
typedef struct DBusConnection_ DBusConnection;
typedef struct DBusMessage_ DBusMessage;

struct Dbus {
    void (*error_init)(DBusError_ *);
    void (*error_free)(DBusError_ *);
    unsigned (*error_is_set)(const DBusError_ *);
    DBusConnection *(*bus_get_private)(int, DBusError_ *);
    void (*set_exit_on_disconnect)(DBusConnection *, unsigned);
    const char *(*bus_get_unique_name)(DBusConnection *);
    void (*bus_add_match)(DBusConnection *, const char *, DBusError_ *);
    DBusMessage *(*new_method_call)(const char *, const char *, const char *, const char *);
    void (*iter_init_append)(DBusMessage *, DBusMessageIter_ *);
    unsigned (*iter_append_basic)(DBusMessageIter_ *, int, const void *);
    unsigned (*iter_append_fixed_array)(DBusMessageIter_ *, int, const void *, int);
    unsigned (*iter_open_container)(DBusMessageIter_ *, int, const char *, DBusMessageIter_ *);
    unsigned (*iter_close_container)(DBusMessageIter_ *, DBusMessageIter_ *);
    DBusMessage *(*send_with_reply_and_block)(DBusConnection *, DBusMessage *, int, DBusError_ *);
    void (*message_unref)(DBusMessage *);
    unsigned (*read_write)(DBusConnection *, int);
    DBusMessage *(*pop_message)(DBusConnection *);
    unsigned (*is_signal)(DBusMessage *, const char *, const char *);
    const char *(*get_path)(DBusMessage *);
    unsigned (*iter_init)(DBusMessage *, DBusMessageIter_ *);
    int (*iter_get_arg_type)(DBusMessageIter_ *);
    void (*iter_get_basic)(DBusMessageIter_ *, void *);
    unsigned (*iter_next)(DBusMessageIter_ *);
    void (*iter_recurse)(DBusMessageIter_ *, DBusMessageIter_ *);
    unsigned (*connection_get_is_connected)(DBusConnection *);
    void (*connection_close)(DBusConnection *);
    void (*connection_unref)(DBusConnection *);
    bool ok;
};
Dbus dbus;
pthread_once_t dbus_once = PTHREAD_ONCE_INIT;
void dbus_load()
{
    void *h = dlopen("libdbus-1.so.3", RTLD_NOW | RTLD_LOCAL);
    if (!h) { TT_TRACE("portal: no libdbus-1.so.3\n"); return; }
    bool all = true;
    auto sym = [&](auto &fn, const char *name) { fn = (std::remove_reference_t<decltype(fn)>)dlsym(h, name); if (!fn) all = false; };
    sym(dbus.error_init, "dbus_error_init"); sym(dbus.error_free, "dbus_error_free"); sym(dbus.error_is_set, "dbus_error_is_set");
    sym(dbus.bus_get_private, "dbus_bus_get_private"); sym(dbus.set_exit_on_disconnect, "dbus_connection_set_exit_on_disconnect");
    sym(dbus.bus_get_unique_name, "dbus_bus_get_unique_name"); sym(dbus.bus_add_match, "dbus_bus_add_match");
    sym(dbus.new_method_call, "dbus_message_new_method_call"); sym(dbus.iter_init_append, "dbus_message_iter_init_append");
    sym(dbus.iter_append_basic, "dbus_message_iter_append_basic"); sym(dbus.iter_append_fixed_array, "dbus_message_iter_append_fixed_array");
    sym(dbus.iter_open_container, "dbus_message_iter_open_container"); sym(dbus.iter_close_container, "dbus_message_iter_close_container");
    sym(dbus.send_with_reply_and_block, "dbus_connection_send_with_reply_and_block"); sym(dbus.message_unref, "dbus_message_unref");
    sym(dbus.read_write, "dbus_connection_read_write"); sym(dbus.pop_message, "dbus_connection_pop_message");
    sym(dbus.is_signal, "dbus_message_is_signal"); sym(dbus.get_path, "dbus_message_get_path");
    sym(dbus.iter_init, "dbus_message_iter_init"); sym(dbus.iter_get_arg_type, "dbus_message_iter_get_arg_type");
    sym(dbus.iter_get_basic, "dbus_message_iter_get_basic"); sym(dbus.iter_next, "dbus_message_iter_next");
    sym(dbus.iter_recurse, "dbus_message_iter_recurse"); sym(dbus.connection_get_is_connected, "dbus_connection_get_is_connected");
    sym(dbus.connection_close, "dbus_connection_close"); sym(dbus.connection_unref, "dbus_connection_unref");
    dbus.ok = all;
}

enum { T_STRING = 's', T_UINT32 = 'u', T_BOOLEAN = 'b', T_ARRAY = 'a', T_BYTE = 'y', T_VARIANT = 'v', T_STRUCT = 'r', T_DICT = 'e' };

/* a{sv} entry helpers */
struct Dict {
    DBusMessageIter_ *arr;
    DBusMessageIter_ e, v;
    void begin(const char *key, const char *sig)
    {
        dbus.iter_open_container(arr, T_DICT, nullptr, &e);
        dbus.iter_append_basic(&e, T_STRING, &key);
        dbus.iter_open_container(&e, T_VARIANT, sig, &v);
    }
    void end() { dbus.iter_close_container(&e, &v); dbus.iter_close_container(arr, &e); }
    void str(const char *key, const std::string &s) { const char *p = s.c_str(); begin(key, "s"); dbus.iter_append_basic(&v, T_STRING, &p); end(); }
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
    const char *name = f.name.c_str();
    dbus.iter_append_basic(&st, T_STRING, &name);
    dbus.iter_open_container(&st, T_ARRAY, "(us)", &arr);
    for (auto &p : f.patterns) {
        DBusMessageIter_ pe;
        unsigned glob = 0;
        const char *pat = p.c_str();
        dbus.iter_open_container(&arr, T_STRUCT, nullptr, &pe);
        dbus.iter_append_basic(&pe, T_UINT32, &glob);
        dbus.iter_append_basic(&pe, T_STRING, &pat);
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
    typedef BOOL (WINAPI *peek_t)(void *, HWND, UINT, UINT, UINT);
    typedef BOOL (WINAPI *tr_t)(const void *);
    typedef LRESULT (WINAPI *disp_t)(const void *);
    static peek_t peek; static tr_t tr; static disp_t disp;
    if (!peek) { peek = (peek_t)tt_builtin_lookup("user32", "PeekMessageW"); tr = (tr_t)tt_builtin_lookup("user32", "TranslateMessage"); disp = (disp_t)tt_builtin_lookup("user32", "DispatchMessageW"); }
    if (!peek) return;
    uint8_t msg[64];
    for (int i = 0; i < 64 && peek(msg, nullptr, 0, 0, 1 /* PM_REMOVE */); i++) { tr(msg); disp(msg); }
}

unsigned token_counter;
}   /* namespace */

int tt_portal_choose(const tt_portal_request &req, std::vector<std::string> *paths, int *chosen_filter)
{
    paths->clear();
    if (chosen_filter) *chosen_filter = -1;
    pthread_once(&dbus_once, dbus_load);
    if (!dbus.ok) return TT_PORTAL_UNAVAILABLE;
    DBusError_ err;
    dbus.error_init(&err);
    DBusConnection *c = dbus.bus_get_private(0 /* DBUS_BUS_SESSION */, &err);
    if (!c) { TT_TRACE("portal: no session bus: %s\n", err.message ? err.message : "?"); dbus.error_free(&err); return TT_PORTAL_UNAVAILABLE; }
    dbus.set_exit_on_disconnect(c, 0);

    /* the Request object path follows from our unique name and the token */
    char token[64];
    snprintf(token, sizeof token, "titania%d_%u", (int)getpid(), __atomic_add_fetch(&token_counter, 1, __ATOMIC_RELAXED));
    std::string sender = dbus.bus_get_unique_name(c) + 1;
    for (char &ch : sender) if (ch == '.') ch = '_';
    std::string path = "/org/freedesktop/portal/desktop/request/" + sender + "/" + token;
    std::string match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + path + "'";
    dbus.bus_add_match(c, match.c_str(), &err);
    if (dbus.error_is_set(&err)) dbus.error_free(&err);

    const char *method = req.kind == tt_portal_request::SAVE ? "SaveFile" : "OpenFile";
    DBusMessage *m = dbus.new_method_call("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop", "org.freedesktop.portal.FileChooser", method);
    DBusMessageIter_ it, arr;
    dbus.iter_init_append(m, &it);
    const char *parent = "", *title = req.title.c_str();
    dbus.iter_append_basic(&it, T_STRING, &parent);
    dbus.iter_append_basic(&it, T_STRING, &title);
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

    DBusMessage *reply = dbus.send_with_reply_and_block(c, m, 30000, &err);
    dbus.message_unref(m);
    if (!reply) {
        TT_TRACE("portal: %s failed: %s\n", method, err.message ? err.message : "?");
        dbus.error_free(&err);
        dbus.connection_close(c); dbus.connection_unref(c);
        return TT_PORTAL_UNAVAILABLE;
    }
    /* older portals pick their own object path: listen there too */
    DBusMessageIter_ ri;
    if (dbus.iter_init(reply, &ri) && dbus.iter_get_arg_type(&ri) == 'o') {
        const char *real = nullptr;
        dbus.iter_get_basic(&ri, &real);
        if (real && path != real) {
            path = real;
            match = "type='signal',interface='org.freedesktop.portal.Request',member='Response',path='" + path + "'";
            dbus.bus_add_match(c, match.c_str(), &err);
            if (dbus.error_is_set(&err)) dbus.error_free(&err);
        }
    }
    dbus.message_unref(reply);

    typedef BOOL (WINAPI *enable_t)(HWND, BOOL);
    enable_t enable = (enable_t)tt_builtin_lookup("user32", "EnableWindow");
    bool owner_was_enabled = req.owner && enable && !enable(req.owner, FALSE);

    int result = TT_PORTAL_UNAVAILABLE;
    for (bool done = false; !done; ) {
        if (!dbus.read_write(c, 20) || !dbus.connection_get_is_connected(c)) break;
        while (DBusMessage *s = dbus.pop_message(c)) {
            if (!done && dbus.is_signal(s, "org.freedesktop.portal.Request", "Response") && dbus.get_path(s) && path == dbus.get_path(s)) {
                done = true;
                DBusMessageIter_ si;
                unsigned code = 2;
                if (dbus.iter_init(s, &si) && dbus.iter_get_arg_type(&si) == T_UINT32) {
                    dbus.iter_get_basic(&si, &code);
                    dbus.iter_next(&si);
                }
                result = code == 0 ? TT_PORTAL_OK : code == 1 ? TT_PORTAL_CANCELLED : TT_PORTAL_UNAVAILABLE;
                if (code == 0 && dbus.iter_get_arg_type(&si) == T_ARRAY) {
                    DBusMessageIter_ dict;
                    dbus.iter_recurse(&si, &dict);
                    for (; dbus.iter_get_arg_type(&dict) == T_DICT; dbus.iter_next(&dict)) {
                        DBusMessageIter_ e, v;
                        const char *key = nullptr;
                        dbus.iter_recurse(&dict, &e);
                        dbus.iter_get_basic(&e, &key);
                        dbus.iter_next(&e);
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
                            for (size_t i = 0; name && i < req.filters.size(); i++) if (req.filters[i].name == name) { *chosen_filter = (int)i; break; }
                        }
                    }
                }
            }
            dbus.message_unref(s);
        }
        if (!done) pump_messages();
    }
    if (owner_was_enabled) enable(req.owner, TRUE);
    dbus.connection_close(c);
    dbus.connection_unref(c);
    if (result == TT_PORTAL_OK && paths->empty()) result = TT_PORTAL_CANCELLED;
    return result;
}
