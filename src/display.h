/*
 * Who the monitors and the display adapter are (src/display.cpp): EDIDs from the DRM connectors whose
 * names match the Wayland outputs, the GPU's PCI identity. Used by user32 (EnumDisplayDevices,
 * QueryDisplayConfig, DisplayConfigGetDeviceInfo) and setupapi/cfgmgr32 (src/devenum.cpp) so that
 * every API names a monitor the same way.
 *
 * TITANIA_DRM_ROOT=<dir> replaces /sys/class/drm (tests).
 */
#pragma once
#include "titania.h"
#include <string>

struct tt_display_mon {
    bool edid_ok;                /* a valid EDID; otherwise a "Default_Monitor" (Windows' name for a monitor without one) */
    int edid_len;
    uint8_t edid[1024];
    char hwid[24];               /* "DEL40A3" (PNP ID + product code) or "Default_Monitor" */
    char name[16];               /* EDID display name descriptor, "" when absent */
    uint16_t mfg_raw, product;   /* EDID bytes 8-9 and 10-11, little-endian reads (as DISPLAYCONFIG reports them) */
    int width_mm, height_mm;
    int pref_w, pref_h;          /* first detailed timing; 0 when unknown */
    uint64_t pref_pixel_rate;    /* Hz */
    int pref_htotal, pref_vtotal;
    int otech;                   /* DISPLAYCONFIG_VIDEO_OUTPUT_TECHNOLOGY of the connector */
    uint32_t conn_instance;      /* connector number within its type ("DP-2" -> 2) */
    char connector[64];          /* DRM connector ("card0-DP-1"), "" when none matched */
    uint32_t hash;               /* of adapter + connector (or output name): instance IDs */
};

struct tt_display_adapter {
    bool pci;                    /* found in sysfs */
    uint16_t ven, dev, sven, sdev;
    uint8_t rev;
    uint32_t cls;                /* PCI class code (0x030000) */
    char name[128], vendor[128]; /* from pci.ids when available */
    uint32_t hash;
};

void tt_display_monitor(int i, tt_display_mon *out);   /* i: Wayland monitor index */
void tt_display_adapter_info(tt_display_adapter *out);
/* device instance IDs: "DISPLAY\DEL40A3\5&...&0&UID..." and "PCI\VEN_....&DEV_....&SUBSYS_........&REV_..\3&..." */
std::string tt_display_monitor_id(const tt_display_mon &m);
std::string tt_display_adapter_id(const tt_display_adapter &a);
std::string tt_display_adapter_hwid(const tt_display_adapter &a);   /* the first hardware ID (EnumDisplayDevices DeviceID) */

/* devenum.cpp: device interface path and driver key number of a device instance; wake the
 * notification watcher (monitors changed). The kick is safe from native threads. */
std::string tt_devenum_iface_path(const std::string &instance_id);
int tt_devenum_driver_index(const std::string &instance_id);
void tt_devenum_kick(void);
