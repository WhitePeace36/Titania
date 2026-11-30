/*
 * libdbus-1.so.3, loaded at run time (src/portal.cpp): its ABI (DBusError, DBusMessageIter layouts)
 * is stable. Used by the portal file dialogs and by avrt (rtkit / the Realtime portal).
 */
#pragma once
#include "titania.h"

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
    bool ok;
};
extern Dbus tt_dbus;
/* opens libdbus once; false when it or one of its functions is missing */
bool tt_dbus_load();
enum { TT_DBUS_SESSION = 0, TT_DBUS_SYSTEM = 1 };
