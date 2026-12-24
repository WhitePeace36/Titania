/*
 * libdbus-1.so.3, loaded at run time (src/portal.cpp): its ABI (DBusError, DBusMessageIter layouts)
 * is stable. Used by the portal file dialogs, avrt (rtkit / the Realtime portal), the notification area
 * (trayicon.cpp: StatusNotifierItem) and session notifications (session.cpp: logind).
 */
#pragma once
#include "titania.h"
#include <string>
#include <string_view>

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
    void (*set_auto_start)(DBusMessage *, unsigned);
    /* serving objects (trayicon.cpp) and watching signals */
    unsigned (*get_unix_fd)(DBusConnection *, int *);
    int (*request_name)(DBusConnection *, const char *, unsigned, DBusError_ *);
    DBusMessage *(*new_signal)(const char *, const char *, const char *);
    DBusMessage *(*new_method_return)(DBusMessage *);
    DBusMessage *(*new_error)(DBusMessage *, const char *, const char *);
    unsigned (*send)(DBusConnection *, DBusMessage *, uint32_t *);
    void (*flush)(DBusConnection *);
    unsigned (*is_method_call)(DBusMessage *, const char *, const char *);
    const char *(*get_member)(DBusMessage *);
    const char *(*get_sender)(DBusMessage *);
    const char *(*get_interface)(DBusMessage *);
    int (*get_type)(DBusMessage *);
    uint32_t (*get_reply_serial)(DBusMessage *);
    unsigned (*validate_utf8)(const char *, DBusError_ *);   /* libdbus aborts the process on invalid UTF-8: check what came from programs */
    bool ok;
};
extern Dbus tt_dbus;
/* opens libdbus once; false when it or one of its functions is missing */
bool tt_dbus_load();
enum { TT_DBUS_SESSION = 0, TT_DBUS_SYSTEM = 1 };
/* libdbus aborts the process on a string that is not valid UTF-8. Every string that came from a program
 * goes through these: UTF-16 or WTF-8 (tt_w2u) or any bytes become UTF-8 in which an unpaired surrogate,
 * a noncharacter, NUL or a malformed sequence is U+FFFD */
std::string tt_dbus_utf8(const char16_t *s, size_t n);
inline std::string tt_dbus_utf8(const std::u16string &s) { return tt_dbus_utf8(s.data(), s.size()); }
std::string tt_dbus_utf8(std::string_view s);
/* appends a string argument, checked again with dbus_validate_utf8 (U+FFFD if libdbus would refuse it) */
void tt_dbus_append_str(DBusMessageIter_ *it, const char *s);
