/*
 * Optional non-blocking BlueZ D-Bus snapshot helper (org.bluez GetManagedObjects).
 * Shared by bluetoothapis.dll / bthprops.cpl (src/bluetooth_bth.cpp) and
 * WinRT Windows.Devices.Bluetooth.* (src/winrt_classes_ext.cpp).
 *
 * Cleanly skipped with 0 delay when system bus is absent, no HCI adapter exists,
 * or running inside an isolated network namespace (e.g. bwrap --unshare-net).
 */
#pragma once
#include "titania.h"
#include "../dbus_dl.h"
#include "ascii.h"
#include "guid.h"
#include "try_alloc.h"
#include "sysv_lock.h"
#include <dirent.h>
#include <net/if.h>
#include <pthread.h>
#include <time.h>
#include <unistd.h>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

struct tt_bt_adapter {
    std::string path;
    std::string name;
    uint64_t address = 0;
    uint32_t cod = 0;
    bool powered = false;
    bool discoverable = false;
    bool connectable = false;
};

struct tt_bt_device {
    std::string path;
    std::string adapter_path;
    std::string name;
    uint64_t address = 0;
    uint32_t cod = 0;
    int16_t rssi = 0;
    bool connected = false;
    bool paired = false;
    bool trusted = false;
    std::vector<std::string> uuids;
};

struct tt_bt_gatt_service {
    std::string path;
    std::string device_path;
    std::string uuid;
    uint16_t attr_handle = 0;
    bool primary = true;
};

struct tt_bt_gatt_char {
    std::string path;
    std::string service_path;
    std::string uuid;
    uint16_t attr_handle = 0;
    uint16_t value_handle = 0;
    bool is_broadcastable = false;
    bool is_readable = false;
    bool is_writable = false;
    bool is_writable_no_resp = false;
    bool is_signed_writable = false;
    bool is_notifiable = false;
    bool is_indicatable = false;
    std::vector<uint8_t> cached_value;
};

struct tt_bt_gatt_desc {
    std::string path;
    std::string char_path;
    std::string uuid;
    uint16_t attr_handle = 0;
};

struct tt_bt_snapshot {
    std::vector<tt_bt_adapter> adapters;
    std::vector<tt_bt_device> devices;
    std::vector<tt_bt_gatt_service> gatt_services;
    std::vector<tt_bt_gatt_char> gatt_chars;
    std::vector<tt_bt_gatt_desc> gatt_descs;
};

static inline bool tt_bt_parse_mac(const char *s, uint64_t *out)
{
    if (!s || !out || strlen(s) != 17) return false;
    uint64_t v = 0;
    for (int i = 0; i < 6; i++) {
        if (i > 0 && s[i * 3 - 1] != ':') return false;
        int hi = tt_hex_val(s[i * 3]);
        int lo = tt_hex_val(s[i * 3 + 1]);
        if (hi < 0 || lo < 0) return false;
        v = (v << 8) | (uint64_t)((hi << 4) | lo);
    }
    *out = v;
    return true;
}

static inline void tt_bt_format_mac(uint64_t addr, char out[18])
{
    snprintf(out, 18, "%02X:%02X:%02X:%02X:%02X:%02X",
             (unsigned)((addr >> 40) & 0xFFu), (unsigned)((addr >> 32) & 0xFFu),
             (unsigned)((addr >> 24) & 0xFFu), (unsigned)((addr >> 16) & 0xFFu),
             (unsigned)((addr >> 8) & 0xFFu),  (unsigned)(addr & 0xFFu));
}

static inline bool tt_bluez_should_probe()
{
    const char *dis = getenv("TITANIA_DISABLE_BLUEZ");
    if (dis && dis[0] == '1' && dis[1] == '\0') return false;

    const char *custom_bus = getenv("DBUS_SYSTEM_BUS_ADDRESS");
    if (custom_bus && custom_bus[0]) return true;

    if (access("/run/dbus/system_bus_socket", R_OK | W_OK) != 0 &&
        access("/var/run/dbus/system_bus_socket", R_OK | W_OK) != 0)
        return false;

    /* Isolated network namespace (e.g. bwrap --unshare-net) exposes only "lo": skip with 0 delay. */
    struct if_nameindex *ifs = if_nameindex();
    bool has_non_lo = false;
    if (ifs) {
        for (size_t i = 0; ifs[i].if_index != 0 && ifs[i].if_name; i++) {
            if (strcmp(ifs[i].if_name, "lo") != 0) { has_non_lo = true; break; }
        }
        if_freenameindex(ifs);
    }
    if (!has_non_lo) return false;

    /* Skip D-Bus entirely when Linux has zero local HCI Bluetooth controllers. */
    DIR *d = opendir("/sys/class/bluetooth");
    if (!d) return false;
    bool has_hci = false;
    while (struct dirent *e = readdir(d)) {
        if (strncmp(e->d_name, "hci", 3) == 0 && e->d_name[3] >= '0' && e->d_name[3] <= '9') {
            has_hci = true;
            break;
        }
    }
    closedir(d);
    return has_hci;
}

static inline int64_t tt_bluez_mono_ms()
{
    struct timespec ts{};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static inline void tt_bluez_read_str_array(DBusMessageIter_ *var_it, std::vector<std::string> &out)
{
    if (tt_dbus.iter_get_arg_type(var_it) != 'a') return;
    DBusMessageIter_ arr;
    tt_dbus.iter_recurse(var_it, &arr);
    while (tt_dbus.iter_get_arg_type(&arr) == 's') {
        const char *s = nullptr;
        tt_dbus.iter_get_basic(&arr, &s);
        if (s && *s && tt::try_vec_grow(out, out.size() + 1)) out.emplace_back(s);
        if (!tt_dbus.iter_next(&arr)) break;
    }
}

static inline void tt_bluez_read_byte_array(DBusMessageIter_ *var_it, std::vector<uint8_t> &out)
{
    if (tt_dbus.iter_get_arg_type(var_it) != 'a') return;
    DBusMessageIter_ arr;
    tt_dbus.iter_recurse(var_it, &arr);
    while (tt_dbus.iter_get_arg_type(&arr) == 'y') {
        uint8_t b = 0;
        tt_dbus.iter_get_basic(&arr, &b);
        if (tt::try_vec_grow(out, out.size() + 1)) out.push_back(b);
        if (!tt_dbus.iter_next(&arr)) break;
    }
}

static inline bool tt_bluez_fetch_live(tt_bt_snapshot &out)
{
    out = {};
    if (!tt_dbus_load()) return false;

    DBusError_ err{};
    tt_dbus.error_init(&err);
    DBusConnection *c = tt_dbus.bus_get_private(TT_DBUS_SYSTEM, &err);
    if (tt_dbus.error_is_set(&err)) tt_dbus.error_free(&err);
    if (!c) return false;
    tt_dbus.set_exit_on_disconnect(c, 0);

    DBusMessage *msg = tt_dbus.new_method_call("org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects");
    if (!msg) {
        tt_dbus.connection_close(c);
        tt_dbus.connection_unref(c);
        return false;
    }
    if (tt_dbus.set_auto_start) tt_dbus.set_auto_start(msg, 0);

    tt_dbus.error_init(&err);
    DBusMessage *rep = tt_dbus.send_with_reply_and_block(c, msg, 200, &err);
    tt_dbus.message_unref(msg);
    if (tt_dbus.error_is_set(&err)) tt_dbus.error_free(&err);
    if (!rep) {
        tt_dbus.connection_close(c);
        tt_dbus.connection_unref(c);
        return false;
    }

    uint16_t next_handle = 1;
    DBusMessageIter_ root;
    if (tt_dbus.iter_init(rep, &root) && tt_dbus.iter_get_arg_type(&root) == 'a') {
        DBusMessageIter_ obj_dict;
        tt_dbus.iter_recurse(&root, &obj_dict);
        while (tt_dbus.iter_get_arg_type(&obj_dict) == 'e') {
            DBusMessageIter_ obj_ent;
            tt_dbus.iter_recurse(&obj_dict, &obj_ent);
            const char *obj_path = nullptr;
            if (tt_dbus.iter_get_arg_type(&obj_ent) == 'o')
                tt_dbus.iter_get_basic(&obj_ent, &obj_path);
            if (obj_path && tt_dbus.iter_next(&obj_ent) && tt_dbus.iter_get_arg_type(&obj_ent) == 'a') {
                DBusMessageIter_ if_dict;
                tt_dbus.iter_recurse(&obj_ent, &if_dict);
                while (tt_dbus.iter_get_arg_type(&if_dict) == 'e') {
                    DBusMessageIter_ if_ent;
                    tt_dbus.iter_recurse(&if_dict, &if_ent);
                    const char *if_name = nullptr;
                    if (tt_dbus.iter_get_arg_type(&if_ent) == 's')
                        tt_dbus.iter_get_basic(&if_ent, &if_name);
                    if (if_name && tt_dbus.iter_next(&if_ent) && tt_dbus.iter_get_arg_type(&if_ent) == 'a') {
                        DBusMessageIter_ prop_dict;
                        tt_dbus.iter_recurse(&if_ent, &prop_dict);

                        if (strcmp(if_name, "org.bluez.Adapter1") == 0) {
                            tt_bt_adapter a;
                            a.path = obj_path;
                            std::string alias, raw_name;
                            while (tt_dbus.iter_get_arg_type(&prop_dict) == 'e') {
                                DBusMessageIter_ pe, var;
                                tt_dbus.iter_recurse(&prop_dict, &pe);
                                const char *k = nullptr;
                                if (tt_dbus.iter_get_arg_type(&pe) == 's') tt_dbus.iter_get_basic(&pe, &k);
                                if (k && tt_dbus.iter_next(&pe) && tt_dbus.iter_get_arg_type(&pe) == 'v') {
                                    tt_dbus.iter_recurse(&pe, &var);
                                    int vt = tt_dbus.iter_get_arg_type(&var);
                                    if (strcmp(k, "Address") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s);
                                        if (s) tt_bt_parse_mac(s, &a.address);
                                    } else if (strcmp(k, "Alias") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s);
                                        if (s) alias = s;
                                    } else if (strcmp(k, "Name") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s);
                                        if (s) raw_name = s;
                                    } else if (strcmp(k, "Class") == 0 && vt == 'u') {
                                        uint32_t u = 0; tt_dbus.iter_get_basic(&var, &u); a.cod = u;
                                    } else if (strcmp(k, "Powered") == 0 && vt == 'b') {
                                        uint32_t b = 0; tt_dbus.iter_get_basic(&var, &b); a.powered = (b != 0);
                                    } else if (strcmp(k, "Discoverable") == 0 && vt == 'b') {
                                        uint32_t b = 0; tt_dbus.iter_get_basic(&var, &b); a.discoverable = (b != 0);
                                    } else if (strcmp(k, "Pairable") == 0 && vt == 'b') {
                                        uint32_t b = 0; tt_dbus.iter_get_basic(&var, &b); a.connectable = (b != 0);
                                    }
                                }
                                if (!tt_dbus.iter_next(&prop_dict)) break;
                            }
                            a.name = !alias.empty() ? alias : raw_name;
                            if (a.powered) a.connectable = true;
                            if (tt::try_vec_grow(out.adapters, out.adapters.size() + 1)) out.adapters.push_back(std::move(a));
                        } else if (strcmp(if_name, "org.bluez.Device1") == 0) {
                            tt_bt_device d;
                            d.path = obj_path;
                            std::string alias, raw_name;
                            while (tt_dbus.iter_get_arg_type(&prop_dict) == 'e') {
                                DBusMessageIter_ pe, var;
                                tt_dbus.iter_recurse(&prop_dict, &pe);
                                const char *k = nullptr;
                                if (tt_dbus.iter_get_arg_type(&pe) == 's') tt_dbus.iter_get_basic(&pe, &k);
                                if (k && tt_dbus.iter_next(&pe) && tt_dbus.iter_get_arg_type(&pe) == 'v') {
                                    tt_dbus.iter_recurse(&pe, &var);
                                    int vt = tt_dbus.iter_get_arg_type(&var);
                                    if (strcmp(k, "Adapter") == 0 && vt == 'o') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s);
                                        if (s) d.adapter_path = s;
                                    } else if (strcmp(k, "Address") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s);
                                        if (s) tt_bt_parse_mac(s, &d.address);
                                    } else if (strcmp(k, "Alias") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s);
                                        if (s) alias = s;
                                    } else if (strcmp(k, "Name") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s);
                                        if (s) raw_name = s;
                                    } else if (strcmp(k, "Class") == 0 && vt == 'u') {
                                        uint32_t u = 0; tt_dbus.iter_get_basic(&var, &u); d.cod = u;
                                    } else if (strcmp(k, "RSSI") == 0 && vt == 'n') {
                                        int16_t r = 0; tt_dbus.iter_get_basic(&var, &r); d.rssi = r;
                                    } else if (strcmp(k, "Connected") == 0 && vt == 'b') {
                                        uint32_t b = 0; tt_dbus.iter_get_basic(&var, &b); d.connected = (b != 0);
                                    } else if (strcmp(k, "Paired") == 0 && vt == 'b') {
                                        uint32_t b = 0; tt_dbus.iter_get_basic(&var, &b); d.paired = (b != 0);
                                    } else if (strcmp(k, "Trusted") == 0 && vt == 'b') {
                                        uint32_t b = 0; tt_dbus.iter_get_basic(&var, &b); d.trusted = (b != 0);
                                    } else if (strcmp(k, "UUIDs") == 0) {
                                        tt_bluez_read_str_array(&var, d.uuids);
                                    }
                                }
                                if (!tt_dbus.iter_next(&prop_dict)) break;
                            }
                            d.name = !alias.empty() ? alias : raw_name;
                            if (tt::try_vec_grow(out.devices, out.devices.size() + 1)) out.devices.push_back(std::move(d));
                        } else if (strcmp(if_name, "org.bluez.GattService1") == 0) {
                            tt_bt_gatt_service gs;
                            gs.path = obj_path;
                            gs.attr_handle = next_handle++;
                            while (tt_dbus.iter_get_arg_type(&prop_dict) == 'e') {
                                DBusMessageIter_ pe, var;
                                tt_dbus.iter_recurse(&prop_dict, &pe);
                                const char *k = nullptr;
                                if (tt_dbus.iter_get_arg_type(&pe) == 's') tt_dbus.iter_get_basic(&pe, &k);
                                if (k && tt_dbus.iter_next(&pe) && tt_dbus.iter_get_arg_type(&pe) == 'v') {
                                    tt_dbus.iter_recurse(&pe, &var);
                                    int vt = tt_dbus.iter_get_arg_type(&var);
                                    if (strcmp(k, "UUID") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s); if (s) gs.uuid = s;
                                    } else if (strcmp(k, "Device") == 0 && vt == 'o') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s); if (s) gs.device_path = s;
                                    } else if (strcmp(k, "Primary") == 0 && vt == 'b') {
                                        uint32_t b = 0; tt_dbus.iter_get_basic(&var, &b); gs.primary = (b != 0);
                                    }
                                }
                                if (!tt_dbus.iter_next(&prop_dict)) break;
                            }
                            if (tt::try_vec_grow(out.gatt_services, out.gatt_services.size() + 1)) out.gatt_services.push_back(std::move(gs));
                        } else if (strcmp(if_name, "org.bluez.GattCharacteristic1") == 0) {
                            tt_bt_gatt_char gc;
                            gc.path = obj_path;
                            gc.attr_handle = next_handle++;
                            gc.value_handle = next_handle++;
                            while (tt_dbus.iter_get_arg_type(&prop_dict) == 'e') {
                                DBusMessageIter_ pe, var;
                                tt_dbus.iter_recurse(&prop_dict, &pe);
                                const char *k = nullptr;
                                if (tt_dbus.iter_get_arg_type(&pe) == 's') tt_dbus.iter_get_basic(&pe, &k);
                                if (k && tt_dbus.iter_next(&pe) && tt_dbus.iter_get_arg_type(&pe) == 'v') {
                                    tt_dbus.iter_recurse(&pe, &var);
                                    int vt = tt_dbus.iter_get_arg_type(&var);
                                    if (strcmp(k, "UUID") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s); if (s) gc.uuid = s;
                                    } else if (strcmp(k, "Service") == 0 && vt == 'o') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s); if (s) gc.service_path = s;
                                    } else if (strcmp(k, "Flags") == 0) {
                                        std::vector<std::string> fl;
                                        tt_bluez_read_str_array(&var, fl);
                                        for (const auto &f : fl) {
                                            if (f == "broadcast") gc.is_broadcastable = true;
                                            else if (f == "read") gc.is_readable = true;
                                            else if (f == "write") gc.is_writable = true;
                                            else if (f == "write-without-response") gc.is_writable_no_resp = true;
                                            else if (f == "authenticated-signed-writes") gc.is_signed_writable = true;
                                            else if (f == "notify") gc.is_notifiable = true;
                                            else if (f == "indicate") gc.is_indicatable = true;
                                        }
                                    } else if (strcmp(k, "Value") == 0) {
                                        tt_bluez_read_byte_array(&var, gc.cached_value);
                                    }
                                }
                                if (!tt_dbus.iter_next(&prop_dict)) break;
                            }
                            if (tt::try_vec_grow(out.gatt_chars, out.gatt_chars.size() + 1)) out.gatt_chars.push_back(std::move(gc));
                        } else if (strcmp(if_name, "org.bluez.GattDescriptor1") == 0) {
                            tt_bt_gatt_desc gd;
                            gd.path = obj_path;
                            gd.attr_handle = next_handle++;
                            while (tt_dbus.iter_get_arg_type(&prop_dict) == 'e') {
                                DBusMessageIter_ pe, var;
                                tt_dbus.iter_recurse(&prop_dict, &pe);
                                const char *k = nullptr;
                                if (tt_dbus.iter_get_arg_type(&pe) == 's') tt_dbus.iter_get_basic(&pe, &k);
                                if (k && tt_dbus.iter_next(&pe) && tt_dbus.iter_get_arg_type(&pe) == 'v') {
                                    tt_dbus.iter_recurse(&pe, &var);
                                    int vt = tt_dbus.iter_get_arg_type(&var);
                                    if (strcmp(k, "UUID") == 0 && vt == 's') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s); if (s) gd.uuid = s;
                                    } else if (strcmp(k, "Characteristic") == 0 && vt == 'o') {
                                        const char *s = nullptr; tt_dbus.iter_get_basic(&var, &s); if (s) gd.char_path = s;
                                    }
                                }
                                if (!tt_dbus.iter_next(&prop_dict)) break;
                            }
                            if (tt::try_vec_grow(out.gatt_descs, out.gatt_descs.size() + 1)) out.gatt_descs.push_back(std::move(gd));
                        }
                    }
                    if (!tt_dbus.iter_next(&if_dict)) break;
                }
            }
            if (!tt_dbus.iter_next(&obj_dict)) break;
        }
    }

    tt_dbus.message_unref(rep);
    tt_dbus.connection_close(c);
    tt_dbus.connection_unref(c);
    return true;
}

/* Short-TTL cached BlueZ snapshot (1s positive, 2s negative); strictly 0 delay when headless/--unshare-net. */
inline bool tt_bluez_query_snapshot(tt_bt_snapshot &out, bool force_refresh = false)
{
    out = {};
    const char *th = getenv("TITANIA_TEST_HOOKS");
    const char *tb = getenv("TITANIA_TEST_BT");
    if (th && th[0] == '1' && th[1] == '\0' && tb && tb[0] == '1' && tb[1] == '\0') {
        tt_bt_adapter ad;
        ad.path = "/org/bluez/hci0"; ad.name = "Titania Test BT"; ad.address = 0xAABBCCDDEEFFULL; ad.powered = true;
        tt_bt_device dev;
        dev.path = "/org/bluez/hci0/dev_11_22_33_44_55_66"; dev.adapter_path = ad.path;
        dev.name = "Titania Synth BLE"; dev.address = 0x112233445566ULL; dev.connected = true;
        out.adapters.push_back(std::move(ad));
        out.devices.push_back(std::move(dev));
        return true;
    }
    if (!tt_bluez_should_probe()) return false;

    struct Cache {
        pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        int64_t expires_ms = 0;
        bool ok = false;
        tt_bt_snapshot snap;
    };
    static Cache c;

    int64_t now = tt_bluez_mono_ms();
    if (!force_refresh) {
        tt::SysvScopedLock lk(c.mu);
        if (now < c.expires_ms) {
            if (c.ok) out = c.snap;
            return c.ok;
        }
    }

    tt_bt_snapshot live;
    bool ok = tt_bluez_fetch_live(live);
    int64_t after = tt_bluez_mono_ms();
    {
        tt::SysvScopedLock lk(c.mu);
        c.ok = ok;
        c.snap = ok ? live : tt_bt_snapshot{};
        c.expires_ms = after + (ok ? 1000 : 2000);
    }
    if (ok) out = std::move(live);
    return ok;
}
