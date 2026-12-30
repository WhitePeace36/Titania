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
#include <memory>
#include <string>
#include <vector>

/* WDDM 3.2+ driver version packed as major.minor.build.rev (matches DXVK DXGI; shared by D3DKMT, dxcore, ddraw, devenum, registry, wmi) */
inline constexpr uint64_t TT_DISPLAY_DRIVER_VERSION = (35ULL << 48) | (0ULL << 32) | (65535ULL << 16) | 65535ULL;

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
    /* EDID colorimetry, CTA-861 HDR Static Metadata & Display Range Limits (VRR) */
    bool edid_primaries_ok;
    float edid_red[2], edid_green[2], edid_blue[2], edid_white[2];
    uint32_t edid_bpc;           /* digital color depth from EDID byte 20 (0 = unknown) */
    bool edid_hdr_supported;     /* CTA-861 HDR Static Metadata (ST 2084 PQ / HLG) */
    bool edid_wcg_supported;     /* CTA-861 Colorimetry BT.2020 / wide gamut */
    float edid_min_lum, edid_max_lum, edid_max_fall;
    bool vrr_capable;            /* DRM connector vrr_capable (or synthetic sysfs file) */
    float vrr_min_hz, vrr_max_hz;
};

/* Effective HDR / Advanced Color state for a monitor (Wayland wp-color-management-v1 > EDID CTA-861 / TITANIA_HDR + user toggle) */
struct tt_display_hdr_info {
    bool hdr_supported;
    bool hdr_enabled;
    bool wcg_supported;
    bool wcg_enabled;
    uint32_t bpc;                /* bits per color channel (8 SDR, 10+ HDR) */
    uint32_t sdr_white_nits;     /* SDR reference white in nits (default 80; DisplayConfig white level = nits * 1000 / 80) */
    float red[2], green[2], blue[2], white[2];
    float min_lum, max_lum, max_full_frame_lum;
};

struct tt_display_adapter {
    bool pci;                    /* found in sysfs */
    bool integrated;             /* integrated GPU vs discrete */
    uint16_t ven, dev, sven, sdev;
    uint8_t rev;
    uint32_t cls;                /* PCI class code (0x030000) */
    uint32_t pci_domain, pci_bus, pci_dev, pci_func;
    uint64_t vram_total;         /* dedicated adapter video memory (bytes) */
    uint64_t vram_used;          /* current VRAM usage (bytes, <= vram_total) */
    uint64_t shared_mem;         /* shared system memory (bytes, half of host RAM) */
    char name[128], vendor[128]; /* from pci.ids when available */
    char sysfs_dev[256];         /* <drm_root>/<card>/device when pci == true (live vram_used refresh) */
    uint32_t hash;
    DWORD luid_low;              /* 0x54540001 for adapter 0, 0x54540002 for adapter 1, ... */
    LONG luid_high;
    UINT num_sources;            /* VidPn sources (monitor count on adapter 0, 0 on secondary) */
};

void tt_display_monitor(int i, tt_display_mon *out);   /* i: Wayland monitor index */
WINAPI void tt_display_monitor_hdr(int i, tt_display_hdr_info *out);
/* mode: -1 = auto/default, 0 = force SDR, 1 = enable WCG, 2 = enable HDR */
void tt_display_set_hdr_override(int i, int mode);
void tt_display_adapter_info(tt_display_adapter *out);
void tt_display_adapters(std::vector<tt_display_adapter> &out);
int tt_display_adapter_by_luid(DWORD luid_low, LONG luid_high, tt_display_adapter *out, bool with_vram = false);
uint64_t tt_display_vram_used_sysfs(const char *sysfs_dev, uint64_t vram_total);
uint64_t tt_display_adapter_vram_used(const tt_display_adapter &a);

/* Hybrid GPU preference parsed from TITANIA_GPU_PREFERENCE > MESA_VK_DEVICE_SELECT > DRI_PRIME. */
enum tt_gpu_pref_mode {
    TT_GPU_PREF_NONE = 0,
    TT_GPU_PREF_HIGH_PERFORMANCE,
    TT_GPU_PREF_MINIMUM_POWER,
    TT_GPU_PREF_PCI_BDF,
    TT_GPU_PREF_VEN_DEV,
};
struct tt_gpu_pref {
    tt_gpu_pref_mode mode;
    uint32_t domain, bus, dev, func;
    uint16_t ven, dev_id;
};
tt_gpu_pref tt_gpu_preference_get(void);
/* device instance IDs: "DISPLAY\DEL40A3\5&...&0&UID..." and "PCI\VEN_....&DEV_....&SUBSYS_........&REV_..\3&..." */
std::string tt_display_monitor_id(const tt_display_mon &m);
std::string tt_display_adapter_id(const tt_display_adapter &a);
std::string tt_display_adapter_hwid(const tt_display_adapter &a);   /* the first hardware ID (EnumDisplayDevices DeviceID) */

/* devenum.cpp: device interface path and driver key number of a device instance; wake the
 * notification watcher (monitors changed). The kick is safe from native threads. */
std::string tt_devenum_iface_path(const std::string &instance_id);
int tt_devenum_driver_index(const std::string &instance_id);
void tt_devenum_kick(void);
void tt_devnotify_window_destroyed(HWND hwnd);
void tt_devnotify_ensure_watcher(void);
/* devenum.cpp: the driver an adapter's driver key (Control\Class\{4d36e968-...}\NNNN) and Win32_VideoController name */
struct tt_display_driver {
    std::string provider, mfg, inf, version;  /* ProviderName, Mfg (AdapterCompatibility), InfPath (InfFilename), DriverVersion */
    std::string date, cim_date;               /* DriverDate "M-D-YYYY" and as CIM_DATETIME */
    uint64_t date_ft, version_num;            /* DriverDateData (FILETIME), the version as major.minor.build.rev words */
};
tt_display_driver tt_display_driver_of(const tt_display_adapter &a);
/* devenum.cpp: a physical network adapter's and a disk's device as SetupDi lists them and WMI names them
 * (Win32_NetworkAdapter*, Win32_DiskDrive); tt_devenum_nic: false for a virtual adapter */
struct tt_devenum_nic_info { std::string instance_id, desc, mfg, service; };
bool tt_devenum_nic(const std::string &ifname, tt_devenum_nic_info &out);
std::string tt_devenum_disk_id(const std::string &vendor, const std::string &model, const std::string &block);
/* display.cpp: vendor and device names from pci.ids ("" when unknown) */
void tt_pci_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn);

/* d3dkmt.cpp <-> spawn.cpp: cross-process NT handle bundle export/import for TT_OBJ_CUSTOM (TT_KMT_NT_KIND). */
inline constexpr int TT_KMT_NT_KIND = 0x4B4D5453; /* "KMTS" */
bool tt_kmt_nt_bundle_is_resource(const tt_object *o);
bool tt_kmt_nt_bundle_export(tt_object *o, int *fd_out, uint32_t *flags_out);
tt_object *tt_kmt_nt_bundle_import(int bundle_fd, uint32_t flags);

/* d3dkmt.cpp <-> vulkan.cpp: shared NT / KMT handle & keyed-mutex bridge for
 * VK_KHR_external_*_win32, VK_NV_external_memory_win32, and VK_{KHR,NV}_win32_keyed_mutex.
 * tt_kmt_export_vk_* unconditionally takes ownership of fd (closing it on failure) and expects
 * an already-validated host UTF-16 name (or NULL). tt_kmt_dup_vk_*_fd probes guest name pointers. */
struct kmt_mutex_obj;
std::shared_ptr<kmt_mutex_obj> tt_kmt_create_vk_keyed_mutex(uint64_t initial_key = 0);
/* Returns 0 on acquire success, 1 on timeout, -1 on abandoned/error. Waits first, without a limit, for a release that is on its way. */
int tt_kmt_vk_keyed_mutex_acquire(const std::shared_ptr<kmt_mutex_obj> &km, uint64_t key, uint32_t timeout_ms);
void tt_kmt_vk_keyed_mutex_release(const std::shared_ptr<kmt_mutex_obj> &km, uint64_t key);
void tt_kmt_vk_keyed_mutex_releasing(const std::shared_ptr<kmt_mutex_obj> &km);   /* the release comes when the card has finished */
void tt_vk_km_flush(void);   /* vulkan.cpp: those of finished submissions come now */

bool tt_kmt_export_vk_memory(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit,
                             const std::shared_ptr<kmt_mutex_obj> &km, HANDLE *out_handle, UINT *out_global_kmt);
int tt_kmt_dup_vk_memory_fd(HANDLE handle, const WCHAR *name, bool nt_handle,
                            std::shared_ptr<kmt_mutex_obj> *out_km = nullptr,
                            tt_object **out_nt_obj = nullptr);
void tt_kmt_release_vk_memory_kmt(UINT global_kmt);

bool tt_kmt_export_vk_semaphore(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit, HANDLE *out_handle, UINT *out_global_kmt);
int tt_kmt_dup_vk_semaphore_fd(HANDLE handle, const WCHAR *name, bool nt_handle, bool *out_sw_sem = nullptr);
void tt_kmt_release_vk_semaphore_kmt(UINT global_kmt);

bool tt_kmt_export_vk_fence(int fd, bool nt_handle, const WCHAR *name, DWORD access, bool inherit, HANDLE *out_handle, UINT *out_global_kmt);
int tt_kmt_dup_vk_fence_fd(HANDLE handle, const WCHAR *name, bool nt_handle);
void tt_kmt_release_vk_fence_kmt(UINT global_kmt);
