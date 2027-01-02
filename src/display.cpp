/*
 * Monitor and display adapter identity (see display.h): EDIDs from /sys/class/drm/<card>-<output>/edid
 * (compositors name Wayland outputs after DRM connectors), the adapter's PCI IDs from the card's
 * device directory, names from pci.ids.
 */
#include "display.h"
#include "util/sysv_lock.h"
#include "util/nested_suspend.h"
#include "user.h"
#include "util/boot_id.h"
#include "util/cache_file.h"
#include "util/display_guid.h"
#include "util/drm_ioctl.h"
#include "util/fnv1a.h"
#include "util/gpu_name.h"
#include "util/open_eintr.h"
#include "util/poll_eintr.h"
#include "util/readlink_str.h"
#include "util/runtime_exe.h"
#include "util/try_alloc.h"
#include <vulkan/vulkan.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <spawn.h>
#include <sys/ioctl.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <drm/drm.h>
#include <drm/drm_mode.h>
#include <drm/amdgpu_drm.h>
#include <math.h>
#include <atomic>
#include <new>
#include <vector>
#include <algorithm>

static const char *g_drm_root = nullptr;
static WINAPI __attribute__((noinline, cold)) const char *drm_root_override_init(void)
{
    const char *r = getenv("TITANIA_DRM_ROOT");
    const char *v = (r && *r) ? r : "";
    __atomic_store_n(&g_drm_root, v, __ATOMIC_RELEASE);
    return v;
}
static inline const char *drm_root_override(void)
{
    const char *val = __atomic_load_n(&g_drm_root, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!val, 0)) val = drm_root_override_init();
    return *val ? val : NULL;
}
static const char *drm_root(void)
{
    const char *r = drm_root_override();
    return r ? r : "/sys/class/drm";
}
static signed char g_hdr_env = -2;
static WINAPI __attribute__((noinline, cold)) int hdr_env_override_init(void)
{
    const char *e = getenv("TITANIA_HDR");
    int v = -1;
    if (e && *e) {
        if (!strcmp(e, "0")) v = 0;
        else if (!strcmp(e, "1")) v = 1;
    }
    __atomic_store_n(&g_hdr_env, (signed char)v, __ATOMIC_RELAXED);
    return v;
}
static inline int hdr_env_override(void)
{
    signed char v = __atomic_load_n(&g_hdr_env, __ATOMIC_RELAXED);
    return __builtin_expect(v != -2, 1) ? (int)v : hdr_env_override_init();
}
static size_t read_file_path(const char *path, void *buf, size_t n)
{
    int fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t got = 0;
    ssize_t r;
    while (got < n) {
        r = read(fd, (char *)buf + got, n - got);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) break;
        got += (size_t)r;
    }
    close(fd);
    return got;
}
static size_t read_file(const std::string &path, void *buf, size_t n) { return read_file_path(path.c_str(), buf, n); }
static long read_hex(const std::string &path, long def)
{
    char b[32] = { 0 };
    if (!read_file(path, b, sizeof b - 1)) return def;
    return strtol(b, NULL, 16);
}
static uint64_t read_u64_path(const char *path, uint64_t def)
{
    char b[64] = { 0 };
    if (!read_file_path(path, b, sizeof b - 1)) return def;
    const char *p = b;
    while (*p && isspace((unsigned char)*p)) p++;
    if (!*p || *p == '-') return def;
    errno = 0;
    char *end = NULL;
    unsigned long long v = strtoull(p, &end, 0);
    return errno == 0 && end && end != p ? (uint64_t)v : def;
}
static uint64_t read_u64(const std::string &path, uint64_t def) { return read_u64_path(path.c_str(), def); }
static bool is_drm_card_name(const char *s)
{
    if (strncmp(s, "card", 4) || !s[4]) return false;
    for (const char *p = s + 4; *p; p++)
        if (!isdigit((unsigned char)*p)) return false;
    return true;
}
/* Ask the amdgpu kernel driver whether a real AMD card is an integrated APU (AMDGPU_IDS_FLAGS_FUSION).
 * Returns 1 (APU), 0 (dGPU), or -1 (unavailable / synthetic TITANIA_DRM_ROOT). */
static int amdgpu_is_fusion_uncached(const std::string &dev_dir);
/* memoized per device: the open wakes a runtime-suspended dGPU (100-500 ms on hybrid laptops), and an APU
 * stays one while the machine runs */
static int amdgpu_is_fusion(const std::string &dev_dir)
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static std::vector<std::pair<std::string, int>> *memo;
    {
        tt::SysvScopedLock l(mu);
        if (memo) for (auto &e : *memo) if (e.first == dev_dir) return e.second;
    }
    int r = amdgpu_is_fusion_uncached(dev_dir);
    std::string key;
    if (!tt::try_str_reserve(key, dev_dir.size())) return r;
    key.assign(dev_dir);
    tt::SysvScopedLock l(mu);
    if (!memo) memo = new (std::nothrow) std::vector<std::pair<std::string, int>>();
    if (memo) {
        for (auto &e : *memo) if (e.first == key) return e.second;
        if (tt::try_vec_grow(*memo, memo->size() + 1))
            memo->emplace_back(std::move(key), r);
    }
    return r;
}
static int amdgpu_is_fusion_uncached(const std::string &dev_dir)
{
    if (drm_root_override()) return -1;
    std::string drm_dir = dev_dir + "/drm";
    DIR *d = opendir(drm_dir.c_str());
    if (!d) return -1;
    char node[300] = "";
    while (struct dirent *e = readdir(d)) {
        if (!strncmp(e->d_name, "renderD", 7)) { snprintf(node, sizeof node, "/dev/dri/%s", e->d_name); break; }
    }
    closedir(d);
    if (!*node) return -1;
    int fd = tt_open_eintr(node, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    char drv[32] = "";
    drm_version v;
    memset(&v, 0, sizeof v);
    v.name = drv; v.name_len = sizeof drv - 1;
    if (tt_drm_ioctl(fd, DRM_IOCTL_VERSION, &v) || strcmp(drv, "amdgpu")) { close(fd); return -1; }
    drm_amdgpu_info_device info;
    memset(&info, 0, sizeof info);
    drm_amdgpu_info q;
    memset(&q, 0, sizeof q);
    q.return_pointer = (uint64_t)(uintptr_t)&info;
    q.return_size = sizeof info;
    q.query = AMDGPU_INFO_DEV_INFO;
    int r = tt_drm_ioctl(fd, DRM_IOCTL_AMDGPU_INFO, &q);
    close(fd);
    if (r) return -1;
    return (info.ids_flags & AMDGPU_IDS_FLAGS_FUSION) ? 1 : 0;
}
bool tt_parse_pci_bdf(const std::string &dev_dir, const char *real_path,
                      uint32_t &dom, uint32_t &bus, uint32_t &slot, uint32_t &func)
{
    char buf[1024] = { 0 };
    if (read_file(dev_dir + "/uevent", buf, sizeof buf - 1)) {
        for (char *p = buf; p && *p; ) {
            char *nl = strchr(p, '\n');
            if (nl) *nl = 0;
            if (!strncmp(p, "PCI_SLOT_NAME=", 14)) {
                unsigned d = 0, b = 0, s = 0, f = 0;
                if (sscanf(p + 14, "%x:%x:%x.%x", &d, &b, &s, &f) == 4) {
                    dom = d; bus = b; slot = s; func = f;
                    return true;
                }
            }
            p = nl ? nl + 1 : NULL;
        }
    }
    if (real_path && *real_path) {
        const char *base = strrchr(real_path, '/');
        base = base ? base + 1 : real_path;
        unsigned d = 0, b = 0, s = 0, f = 0;
        if (sscanf(base, "%x:%x:%x.%x", &d, &b, &s, &f) == 4) {
            dom = d; bus = b; slot = s; func = f;
            return true;
        }
    }
    return false;
}
[[gnu::noinline]] static uint64_t parse_pci_resource_vram(const std::string &dev_dir)
{
    std::string buf(4096, '\0');
    if (!read_file(dev_dir + "/resource", buf.data(), buf.size() - 1)) return 0;
    uint64_t best = 0;
    for (char *p = buf.data(); p && *p; ) {
        char *nl = strchr(p, '\n');
        if (nl) *nl = 0;
        unsigned long long s = 0, e = 0, fl = 0;
        if (sscanf(p, "%llx %llx %llx", &s, &e, &fl) == 3 &&
            (fl & 0x2200ULL) == 0x2200ULL /* IORESOURCE_MEM | IORESOURCE_PREFETCH */ && e > s) {
            uint64_t sz = (uint64_t)(e - s) + 1;
            if (sz > best) best = sz;
        }
        p = nl ? nl + 1 : NULL;
    }
    /* Require > 256 MiB (i.e. >= 512 MiB) so standard 256 MiB non-ReBAR PCIe BAR1 apertures
     * (e.g. nvidia-drm without ReBAR) do not masquerade as full GPU VRAM. */
    return best > (256ULL << 20) ? best : 0;
}

/* the DRM connector directory named "card<N>-<output>" */
static std::string find_connector(const char *output)
{
    if (!*output) return "";
    std::string best;
    if (DIR *d = opendir(drm_root())) {
        struct dirent *e;
        while ((e = readdir(d))) {
            const char *dash = strncmp(e->d_name, "card", 4) ? NULL : strchr(e->d_name, '-');
            if (dash && !strcmp(dash + 1, output) && (best.empty() || strcmp(e->d_name, best.c_str()) < 0)) best = e->d_name;
        }
        closedir(d);
    }
    return best;
}

/* DISPLAYCONFIG_VIDEO_OUTPUT_TECHNOLOGY of a DRM connector type */
static int output_technology(const char *type)
{
    static const struct { const char *drm; int tech; } map[] = {
        { "DP", 10 }, { "eDP", 11 }, { "HDMI-A", 5 }, { "HDMI-B", 5 }, { "DVI-I", 4 }, { "DVI-D", 4 }, { "DVI-A", 4 },
        { "VGA", 0 }, { "LVDS", 6 }, { "SVIDEO", 1 }, { "Composite", 2 }, { "Component", 3 }, { "DSI", (int)0x80000000 },
    };
    for (auto &m : map) if (!strcmp(m.drm, type)) return m.tech;
    return -1;   /* DISPLAYCONFIG_OUTPUT_TECHNOLOGY_OTHER */
}

static void parse_edid(tt_display_mon *m)
{
    const uint8_t *e = m->edid;
    static const uint8_t header[8] = { 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0 };
    if (m->edid_len < 128 || memcmp(e, header, 8)) return;
    uint8_t sum = 0;
    for (int i = 0; i < 128; i++) sum = (uint8_t)(sum + e[i]);
    if (sum) return;
    uint16_t w = (uint16_t)(e[8] << 8 | e[9]);
    char id[4] = { 0 };
    for (int i = 2; i >= 0; i--, w >>= 5) {
        int c = w & 0x1f;
        if (!c || c > 26) return;
        id[i] = (char)('A' + c - 1);
    }
    m->edid_ok = true;
    m->mfg_raw = (uint16_t)(e[8] | e[9] << 8);
    m->product = (uint16_t)(e[10] | e[11] << 8);
    snprintf(m->hwid, sizeof m->hwid, "%s%04X", id, m->product);
    m->width_mm = e[21] * 10; m->height_mm = e[22] * 10;
    for (int i = 0; i < 4; i++) {
        const uint8_t *d = e + 54 + 18 * i;
        if (d[0] || d[1]) {   /* detailed timing; the first is the preferred mode */
            if (m->pref_w) continue;
            int ha = d[2] | (d[4] & 0xf0) << 4, hb = d[3] | (d[4] & 0x0f) << 8;
            int va = d[5] | (d[7] & 0xf0) << 4, vb = d[6] | (d[7] & 0x0f) << 8;
            m->pref_w = ha; m->pref_h = va;
            m->pref_htotal = ha + hb; m->pref_vtotal = va + vb;
            m->pref_pixel_rate = (uint64_t)(d[0] | d[1] << 8) * 10000;
            int wmm = d[12] | (d[14] & 0xf0) << 4, hmm = d[13] | (d[14] & 0x0f) << 8;
            if (wmm && hmm) { m->width_mm = wmm; m->height_mm = hmm; }
        } else if (d[3] == 0xfc) {   /* display name */
            int n = 0;
            for (; n < 13 && d[5 + n] && d[5 + n] != '\n'; n++) m->name[n] = (char)d[5 + n];
            while (n && m->name[n - 1] == ' ') n--;
            m->name[n] = 0;
        } else if (d[2] == 0 && d[3] == 0xfd) {   /* Display Range Limits (VRR min/max vertical Hz) */
            int vmin = d[5] + ((d[4] & 1) ? 255 : 0);
            int vmax = d[6] + ((d[4] & 2) ? 255 : 0);
            if (vmin > 0 && vmax >= vmin) {
                m->vrr_min_hz = (float)vmin;
                m->vrr_max_hz = (float)vmax;
            }
        }
    }
    /* Base EDID byte 20: digital video input bit depth (bits 6..4: 1=6, 2=8, 3=10, 4=12, 5=14, 6=16) */
    if (e[20] & 0x80) {
        static const uint8_t bpc_tab[8] = { 0, 6, 8, 10, 12, 14, 16, 0 };
        m->edid_bpc = bpc_tab[(e[20] >> 4) & 7];
    }
    /* Base EDID bytes 25..34: CIE 1931 xy chromaticity coordinates (10-bit fixed point / 1024) */
    {
        auto ch = [](uint8_t hi, uint8_t lo2) -> float { return (float)(((unsigned)hi << 2) | (lo2 & 3u)) / 1024.0f; };
        float rx = ch(e[27], e[25] >> 6), ry = ch(e[28], e[25] >> 4);
        float gx = ch(e[29], e[25] >> 2), gy = ch(e[30], e[25]);
        float bx = ch(e[31], e[26] >> 6), by = ch(e[32], e[26] >> 4);
        float wx = ch(e[33], e[26] >> 2), wy = ch(e[34], e[26]);
        if (rx > 0.1f && ry > 0.1f && gy > 0.1f && wx > 0.1f && wy > 0.1f) {
            m->edid_primaries_ok = true;
            m->edid_red[0] = rx; m->edid_red[1] = ry;
            m->edid_green[0] = gx; m->edid_green[1] = gy;
            m->edid_blue[0] = bx; m->edid_blue[1] = by;
            m->edid_white[0] = wx; m->edid_white[1] = wy;
        }
    }
    /* CTA-861 extension blocks (128 bytes each): HDR Static Metadata (ext tag 0x06) & Colorimetry (ext tag 0x05) */
    int nblocks = std::min((int)e[126], (m->edid_len - 128) / 128);
    for (int bi = 0; bi < nblocks; bi++) {
        const uint8_t *blk = e + 128 * (bi + 1);
        uint8_t bsum = 0;
        for (int k = 0; k < 128; k++) bsum = (uint8_t)(bsum + blk[k]);
        if (bsum || blk[0] != 0x02 /* CTA-861 */) continue;
        int dtd = blk[2];
        if (dtd < 4 || dtd > 127) continue;
        for (int off = 4; off < dtd; ) {
            uint8_t hdr = blk[off];
            int tag = (hdr >> 5) & 7, len = hdr & 0x1f;
            if (off + 1 + len > dtd) break;
            if (tag == 7 /* extended tag */ && len >= 2) {
                uint8_t etag = blk[off + 1];
                if (etag == 0x05 /* Colorimetry Data Block */ && len >= 2) {
                    if (blk[off + 2] & 0xC0u /* BT2020RGB | BT2020YCC */) m->edid_wcg_supported = true;
                } else if (etag == 0x06 /* HDR Static Metadata Data Block */ && len >= 3) {
                    uint8_t eotf = blk[off + 2];
                    if (eotf & 0x0Cu /* SMPTE ST 2084 PQ (bit 2) or HLG (bit 3) */) {
                        m->edid_hdr_supported = true;
                        m->edid_wcg_supported = true;
                        if (len >= 4 && blk[off + 4] > 0)
                            m->edid_max_lum = 50.0f * exp2f((float)blk[off + 4] / 32.0f);
                        if (len >= 5 && blk[off + 5] > 0)
                            m->edid_max_fall = 50.0f * exp2f((float)blk[off + 5] / 32.0f);
                        if (len >= 6 && blk[off + 6] > 0 && m->edid_max_lum > 0.0f) {
                            float ratio = (float)blk[off + 6] / 255.0f;
                            m->edid_min_lum = m->edid_max_lum * ratio * ratio / 100.0f;
                        }
                    }
                }
            }
            off += 1 + len;
        }
    }
}

/* Query DRM connector vrr_capable property (or synthetic <drm_root>/<conn>/vrr_capable file in tests) */
static bool drm_connector_vrr(const std::string &conn)
{
    if (conn.empty()) return false;
    const char *root = drm_root();
    char b[32] = { 0 };
    if (read_file(std::string(root) + "/" + conn + "/vrr_capable", b, sizeof b - 1))
        return atoi(b) > 0;
    if (drm_root_override()) return false;
    const char *dash = strchr(conn.c_str(), '-');
    if (!dash || dash - conn.c_str() > 16) return false;
    if (!read_file(std::string(root) + "/" + conn + "/connector_id", b, sizeof b - 1)) return false;
    unsigned cid = (unsigned)strtoul(b, NULL, 10);
    if (!cid) return false;
    char devnode[64];
    snprintf(devnode, sizeof devnode, "/dev/dri/%.*s", (int)(dash - conn.c_str()), conn.c_str());
    int fd = tt_open_eintr(devnode, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;
    bool capable = false;
    uint32_t ids[64]; uint64_t vals[64];
    drm_mode_obj_get_properties q = {};
    q.obj_id = cid; q.obj_type = DRM_MODE_OBJECT_CONNECTOR;
    q.props_ptr = (uint64_t)(uintptr_t)ids; q.prop_values_ptr = (uint64_t)(uintptr_t)vals; q.count_props = 64;
    if (!tt_drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &q)) {
        for (uint32_t k = 0; k < q.count_props && k < 64; k++) {
            drm_mode_get_property gp = {};
            gp.prop_id = ids[k];
            if (!tt_drm_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, &gp) && !strncmp(gp.name, "vrr_capable", sizeof gp.name)) {
                capable = vals[k] != 0;
                break;
            }
        }
    }
    close(fd);
    return capable;
}

static bool drm_find_prop_u64(int fd, uint32_t obj_id, uint32_t obj_type, const char *prop_name, uint64_t *val_out)
{
    uint32_t stack_ids[64];
    uint64_t stack_vals[64];
    std::vector<uint32_t> heap_ids;
    std::vector<uint64_t> heap_vals;
    uint32_t *ids = stack_ids;
    uint64_t *vals = stack_vals;
    uint32_t cap = 64;
    drm_mode_obj_get_properties q = {};
    q.obj_id = obj_id;
    q.obj_type = obj_type;
    q.props_ptr = (uint64_t)(uintptr_t)ids;
    q.prop_values_ptr = (uint64_t)(uintptr_t)vals;
    q.count_props = cap;
    if (tt_drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &q) != 0)
        return false;
    if (q.count_props > cap) {
        cap = q.count_props;
        if (!tt::try_vec_grow(heap_ids, cap) || !tt::try_vec_grow(heap_vals, cap))
            return false;
        heap_ids.resize(cap);
        heap_vals.resize(cap);
        ids = heap_ids.data();
        vals = heap_vals.data();
        q.props_ptr = (uint64_t)(uintptr_t)ids;
        q.prop_values_ptr = (uint64_t)(uintptr_t)vals;
        q.count_props = cap;
        if (tt_drm_ioctl(fd, DRM_IOCTL_MODE_OBJ_GETPROPERTIES, &q) != 0)
            return false;
    }
    uint32_t n = q.count_props < cap ? q.count_props : cap;
    for (uint32_t k = 0; k < n; k++) {
        drm_mode_get_property gp = {};
        gp.prop_id = ids[k];
        if (!tt_drm_ioctl(fd, DRM_IOCTL_MODE_GETPROPERTY, &gp) && !strncmp(gp.name, prop_name, sizeof gp.name)) {
            if (val_out) *val_out = vals[k];
            return true;
        }
    }
    return false;
}

/* Read-only DRM CRTC VRR_ENABLED probe for a Wayland output name (e.g. "DP-1"): 1 on, 0 off, -1 unknown.
 * Also supports synthetic <TITANIA_DRM_ROOT>/<conn>/vrr_enabled for headless/sandboxed tests. */
int tt_display_connector_vrr_enabled(const char *output_name)
{
    if (!output_name || !*output_name) return -1;
    std::string conn = find_connector(output_name);
    if (conn.empty()) return -1;
    const char *root = drm_root();
    char b[32] = { 0 };
    if (read_file(std::string(root) + "/" + conn + "/vrr_enabled", b, sizeof b - 1))
        return atoi(b) > 0 ? 1 : 0;
    if (drm_root_override()) return -1;
    const char *dash = strchr(conn.c_str(), '-');
    if (!dash || dash - conn.c_str() > 16) return -1;
    if (!read_file(std::string(root) + "/" + conn + "/connector_id", b, sizeof b - 1)) return -1;
    unsigned cid = (unsigned)strtoul(b, NULL, 10);
    if (!cid) return -1;
    char devnode[64];
    snprintf(devnode, sizeof devnode, "/dev/dri/%.*s", (int)(dash - conn.c_str()), conn.c_str());
    int fd = tt_open_eintr(devnode, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    drm_set_client_cap cap = { DRM_CLIENT_CAP_ATOMIC, 1 };
    tt_drm_ioctl(fd, DRM_IOCTL_SET_CLIENT_CAP, &cap);
    uint32_t crtc_id = 0;
    uint64_t prop_val = 0;
    if (drm_find_prop_u64(fd, cid, DRM_MODE_OBJECT_CONNECTOR, "CRTC_ID", &prop_val)) {
        crtc_id = (uint32_t)prop_val;
    } else {
        drm_mode_modeinfo dummy = {};
        drm_mode_get_connector gc = {};
        gc.connector_id = cid;
        gc.count_modes = 1;   /* drmModeGetConnectorCurrent idiom: avoid 50-300 ms fill_modes() reprobe */
        gc.modes_ptr = (uint64_t)(uintptr_t)&dummy;
        if (!tt_drm_ioctl(fd, DRM_IOCTL_MODE_GETCONNECTOR, &gc) && gc.encoder_id) {
            drm_mode_get_encoder ge = {};
            ge.encoder_id = gc.encoder_id;
            if (!tt_drm_ioctl(fd, DRM_IOCTL_MODE_GETENCODER, &ge))
                crtc_id = ge.crtc_id;
        }
    }
    int res = 0;
    if (crtc_id) {
        if (drm_find_prop_u64(fd, crtc_id, DRM_MODE_OBJECT_CRTC, "VRR_ENABLED", &prop_val))
            res = prop_val ? 1 : 0;
    }
    close(fd);
    return res;
}

/* last: what was read before, null after a change of the monitors. The variable refresh rate is asked again only with another
 * EDID: closing /dev/dri/cardN can take 13 to 17 ms, a lost frame */
static void read_monitor(int i, tt_display_mon *m, const tt_display_mon *last)
{
    memset(m, 0, sizeof *m);
    tt_monitor *wm = tt_wl_monitor(i);
    std::string conn = find_connector(wm ? wm->name : "");
    snprintf(m->connector, sizeof m->connector, "%s", conn.c_str());
    if (!conn.empty()) {
        m->edid_len = (int)read_file(std::string(drm_root()) + "/" + conn + "/edid", m->edid, sizeof m->edid);
        parse_edid(m);
        bool same = last && !strcmp(last->connector, m->connector) && !memcmp(last->edid, m->edid, sizeof m->edid);
        m->vrr_capable = same ? last->vrr_capable : drm_connector_vrr(conn);
        const char *type = strchr(conn.c_str(), '-') + 1;
        std::string t = type;
        size_t dash = t.rfind('-');
        if (dash != std::string::npos) { m->conn_instance = (uint32_t)atoi(t.c_str() + dash + 1); t.resize(dash); }
        m->otech = output_technology(t.c_str());
    } else m->otech = -1;
    if (!m->edid_ok) { m->edid_len = 0; snprintf(m->hwid, sizeof m->hwid, "Default_Monitor"); }
    std::string mkey = conn.empty() ? std::string("output:") + (wm ? wm->name : "") : conn;
    m->hash = tt_display_sysfs_hash(mkey.c_str());
}

/* A monitor is read from sysfs again when the monitors change, and once a second: a display that switches to
 * another EDID in its own menu stays the same Wayland output. */
extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);
void tt_display_monitor(int i, tt_display_mon *m)
{
    struct known { std::atomic<uint64_t> at; std::atomic<uint32_t> topo; tt_display_mon mon; };
    static std::atomic<known *> list[16];
    if (i < 0 || i >= 16) { read_monitor(i, m, nullptr); return; }
    const uint32_t topo = tt_user_monitor_topology();   /* before the monitor is looked at: a change meanwhile makes this outdated */
    const uint64_t now = tt_qpc_fast_100ns();
    known *k = list[i].load(std::memory_order_acquire);
    const bool same = k && k->topo.load(std::memory_order_acquire) == topo;
    if (same && now - k->at.load(std::memory_order_relaxed) < 10000000) { *m = k->mon; return; }
    read_monitor(i, m, same ? &k->mon : nullptr);
    if (!k || memcmp(&k->mon, m, sizeof *m)) {   /* the old one stays (someone may be copying it): 1 KB per change of a monitor */
        known *nk = new (std::nothrow) known();
        if (!nk) return;
        memcpy(&nk->mon, m, sizeof *m);
        nk->at.store(now, std::memory_order_relaxed);
        nk->topo.store(topo, std::memory_order_relaxed);
        list[i].store(nk, std::memory_order_release);
        return;
    }
    k->at.store(now, std::memory_order_relaxed);
    k->topo.store(topo, std::memory_order_release);
}

/* Per-monitor HDR/WCG override set via DisplayConfigSetDeviceInfo (-1 = auto, 0 = SDR, 1 = WCG, 2 = HDR),
 * keyed by stable monitor identity (Wayland output id + connector hash) so hot-plug/reordering never transfers overrides. */
struct hdr_override_entry { uint64_t key; int mode; };
static pthread_mutex_t hdr_override_lock = PTHREAD_MUTEX_INITIALIZER;
static hdr_override_entry *hdr_mode_override = nullptr;
static size_t hdr_override_len = 0, hdr_override_cap = 0;

static uint64_t hdr_override_key(int i, const tt_monitor *wm, const tt_display_mon *dm)
{
    uint64_t k = ((uint64_t)(wm ? wm->id : 0u) << 32) | (uint64_t)dm->hash;
    return k ? k : (uint64_t)(uint32_t)(i + 1);
}

void tt_display_set_hdr_override(int i, int mode)
{
    if (i < 0) return;
    tt_monitor *wm = tt_wl_monitor(i);
    tt_display_mon dm;
    tt_display_monitor(i, &dm);
    uint64_t key = hdr_override_key(i, wm, &dm);
    tt::SysvScopedLock l(hdr_override_lock);
    for (size_t k = 0; k < hdr_override_len; k++) {
        if (hdr_mode_override[k].key == key) {
            if (mode < 0) hdr_mode_override[k] = hdr_mode_override[--hdr_override_len];
            else hdr_mode_override[k].mode = mode;
            return;
        }
    }
    if (mode < 0) return;
    if (hdr_override_len == hdr_override_cap) {
        size_t ncap = hdr_override_cap ? hdr_override_cap * 2u : 16u;
        size_t bytes = 0;
        if (ncap < hdr_override_cap || !tt::checked_mul(ncap, sizeof(hdr_override_entry), &bytes)) return;
        auto *p = (hdr_override_entry *)realloc(hdr_mode_override, bytes);
        if (!p) return;
        hdr_mode_override = p;
        hdr_override_cap = ncap;
    }
    hdr_mode_override[hdr_override_len++] = { key, mode };
}

WINAPI void tt_display_monitor_hdr(int i, tt_display_hdr_info *out)
{
    memset(out, 0, sizeof *out);
    /* sRGB / SDR baseline defaults */
    out->bpc = 8;
    out->sdr_white_nits = 80;
    out->red[0] = 0.64f; out->red[1] = 0.33f;
    out->green[0] = 0.30f; out->green[1] = 0.60f;
    out->blue[0] = 0.15f; out->blue[1] = 0.06f;
    out->white[0] = 0.3127f; out->white[1] = 0.3290f;
    out->min_lum = 0.0f;
    out->max_lum = 80.0f;
    out->max_full_frame_lum = 80.0f;

    tt_monitor *wm = tt_wl_monitor(i);
    tt_display_mon dm;
    tt_display_monitor(i, &dm);

    /* 1. EDID primaries, bit depth, and CTA-861 HDR Static Metadata fallback */
    if (dm.edid_primaries_ok) {
        out->red[0] = dm.edid_red[0]; out->red[1] = dm.edid_red[1];
        out->green[0] = dm.edid_green[0]; out->green[1] = dm.edid_green[1];
        out->blue[0] = dm.edid_blue[0]; out->blue[1] = dm.edid_blue[1];
        out->white[0] = dm.edid_white[0]; out->white[1] = dm.edid_white[1];
    }
    if (dm.edid_hdr_supported) {
        out->hdr_supported = true;
        out->wcg_supported = true;
        if (dm.edid_max_lum > 0.0f) out->max_lum = dm.edid_max_lum;
        if (dm.edid_max_fall > 0.0f) out->max_full_frame_lum = dm.edid_max_fall;
        else if (dm.edid_max_lum > 0.0f) out->max_full_frame_lum = dm.edid_max_lum;
        if (dm.edid_min_lum > 0.0f) out->min_lum = dm.edid_min_lum;
    } else if (dm.edid_wcg_supported) {
        out->wcg_supported = true;
    }

    /* 2. Wayland wp_color_management_output_v1 overrides when active */
    if (wm && __atomic_load_n(&wm->cm_valid, __ATOMIC_ACQUIRE)) {
        if (wm->cm_hdr_supported) out->hdr_supported = true;
        if (wm->cm_hdr_enabled) out->hdr_enabled = true;
        if (wm->cm_wcg_supported) out->wcg_supported = true;
        if (wm->cm_wcg_enabled) out->wcg_enabled = true;
        if (wm->cm_bpc >= 8) out->bpc = wm->cm_bpc;
        if (wm->cm_sdr_white_nits > 0) out->sdr_white_nits = wm->cm_sdr_white_nits;
        if (wm->cm_red[0] > 0.0f && wm->cm_white[0] > 0.0f) {
            out->red[0] = wm->cm_red[0]; out->red[1] = wm->cm_red[1];
            out->green[0] = wm->cm_green[0]; out->green[1] = wm->cm_green[1];
            out->blue[0] = wm->cm_blue[0]; out->blue[1] = wm->cm_blue[1];
            out->white[0] = wm->cm_white[0]; out->white[1] = wm->cm_white[1];
        }
        if (wm->cm_max_lum > 0.0f) {
            out->min_lum = wm->cm_min_lum;
            out->max_lum = wm->cm_max_lum;
            out->max_full_frame_lum = wm->cm_max_fall > 0.0f ? wm->cm_max_fall : wm->cm_max_lum;
        }
    }

    /* 3. TITANIA_HDR environment override (1 = enable HDR10, 0 = force SDR) */
    int hdr_env = hdr_env_override();
    if (hdr_env == 0) {
        out->hdr_supported = false;
        out->hdr_enabled = false;
        out->wcg_enabled = false;
        out->bpc = 8;
    } else if (hdr_env == 1) {
        out->hdr_supported = true;
        out->hdr_enabled = true;
        out->wcg_supported = true;
        out->wcg_enabled = true;
        if (out->bpc < 10) out->bpc = dm.edid_bpc >= 10 ? dm.edid_bpc : 10;
        if (!dm.edid_primaries_ok && !(wm && wm->cm_valid && wm->cm_red[0] > 0.0f)) {
            /* BT.2020 HDR10 primaries when neither Wayland nor EDID supplied panel primaries */
            out->red[0] = 0.708f; out->red[1] = 0.292f;
            out->green[0] = 0.170f; out->green[1] = 0.797f;
            out->blue[0] = 0.131f; out->blue[1] = 0.046f;
            out->white[0] = 0.3127f; out->white[1] = 0.3290f;
        }
        if (out->max_lum <= 80.0f) {
            out->min_lum = 0.005f;
            out->max_lum = 1000.0f;
            out->max_full_frame_lum = 400.0f;
        }
    }

    /* 4. Per-monitor user override via DisplayConfigSetDeviceInfo */
    int ov = -1;
    if (i >= 0) {
        uint64_t key = hdr_override_key(i, wm, &dm);
        tt::SysvScopedLock l(hdr_override_lock);
        for (size_t k = 0; k < hdr_override_len; k++) {
            if (hdr_mode_override[k].key == key) { ov = hdr_mode_override[k].mode; break; }
        }
    }
    if (ov == 0) {
        out->hdr_enabled = false;
        out->wcg_enabled = false;
    } else if (ov == 1 && (out->wcg_supported || out->hdr_supported)) {
        out->hdr_enabled = false;
        out->wcg_enabled = true;
    } else if (ov == 2 && out->hdr_supported) {
        out->hdr_enabled = true;
        out->wcg_enabled = true;
    }

    if (out->hdr_enabled) {
        if (out->bpc < 10) out->bpc = dm.edid_bpc >= 10 ? dm.edid_bpc : 10;
        if (out->max_lum <= 80.0f) {
            out->min_lum = 0.005f;
            out->max_lum = 1000.0f;
            out->max_full_frame_lum = 400.0f;
        }
    } else if (!out->wcg_enabled) {
        out->bpc = 8;
    }
}

/* ---- the adapters ---- */

struct pci_name_cache_entry { uint32_t key; char dev[128], ven[128]; };
struct pci_name_disk_hdr { char boot[36]; uint32_t count; };
static_assert(sizeof(pci_name_cache_entry) == 260, "fixed-width pci_names entry");
static_assert(sizeof(pci_name_disk_hdr) == 40, "fixed-width pci_names header");
extern const char *tt_rt_dir(void);   /* hbroker.cpp */
static pthread_mutex_t names_lock = PTHREAD_MUTEX_INITIALIZER;
static pci_name_cache_entry names_cache[8];
static int names_count;
static bool names_loaded;
static char names_bid[37];
static bool names_have_bid;
/* vendor and device names from pci.ids (cached up to 8 PCI devices per boot to avoid 1.8 MB scans on warm start) */
static void pci_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn)
{
    if (!ven) {
        if (vname && vn) vname[0] = 0;
        if (dname && dn) dname[0] = 0;
        return;
    }
    uint32_t key = (uint32_t)ven << 16 | dev;
    bool need_load = false;
    {
        tt::SysvScopedLock l(names_lock);
        if (!names_loaded) {
            need_load = true;
        } else {
            for (int i = 0; i < names_count; i++) {
                if (names_cache[i].key == key) {
                    if (vname && vn) snprintf(vname, vn, "%s", names_cache[i].ven);
                    if (dname && dn) snprintf(dname, dn, "%s", names_cache[i].dev);
                    return;
                }
            }
        }
    }
    if (need_load) {
        char bid[37] = {};
        bool have_bid = tt_boot_id(bid);
        pci_name_cache_entry loaded[8] = {};
        int loaded_cnt = 0;
        if (have_bid) {
            const char *rt = tt_rt_dir();
            std::vector<uint8_t> raw;
            bool ok = (rt && *rt) ? tt_cache_read_file((std::string(rt) + "/pci-names").c_str(), 1, raw, 64u << 10)
                                  : tt_cache_read("pci-names", 1, raw);
            if (ok && raw.size() >= sizeof(tt_cache_head) + sizeof(pci_name_disk_hdr)) {
                const uint8_t *body = raw.data() + sizeof(tt_cache_head);
                size_t blen = raw.size() - sizeof(tt_cache_head);
                pci_name_disk_hdr hdr;
                memcpy(&hdr, body, sizeof hdr);
                if (!memcmp(hdr.boot, bid, 36) && hdr.count <= 8 &&
                    blen == sizeof hdr + (size_t)hdr.count * sizeof(pci_name_cache_entry)) {
                    if (hdr.count) memcpy(loaded, body + sizeof hdr, (size_t)hdr.count * sizeof(pci_name_cache_entry));
                    for (uint32_t i = 0; i < hdr.count; i++) {
                        loaded[i].dev[sizeof loaded[i].dev - 1] = 0;
                        loaded[i].ven[sizeof loaded[i].ven - 1] = 0;
                    }
                    loaded_cnt = (int)hdr.count;
                }
            }
        }
        tt::SysvScopedLock l(names_lock);
        if (!names_loaded) {
            names_loaded = true;
            names_have_bid = have_bid;
            if (have_bid) memcpy(names_bid, bid, sizeof names_bid);
            if (loaded_cnt) memcpy(names_cache, loaded, (size_t)loaded_cnt * sizeof(pci_name_cache_entry));
            names_count = loaded_cnt;
        }
        for (int i = 0; i < names_count; i++) {
            if (names_cache[i].key == key) {
                if (vname && vn) snprintf(vname, vn, "%s", names_cache[i].ven);
                if (dname && dn) snprintf(dname, dn, "%s", names_cache[i].dev);
                return;
            }
        }
    }
    pci_name_cache_entry entry = {};
    entry.key = key;
    bool opened = false;
    static const char *const files[] = { "/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids", "/usr/share/pci.ids" };
    for (const char *f : files) {
        FILE *fp = fopen(f, "re");
        if (!fp) continue;
        opened = true;
        std::string line;
        bool in_vendor = false;
        while (tt_getline_str(fp, line)) {
            const char *s = line.c_str();
            if (s[0] == '#' || s[0] == '\n' || s[0] == '\0') continue;
            if (s[0] == 'C' && s[1] == ' ') break;   /* the class list follows the vendors */
            if (s[0] != '\t') {
                if (in_vendor) break;
                char *end = NULL;
                unsigned long v = strtoul(s, &end, 16);
                if (end == s + 4 && s[4] == ' ' && s[5] == ' ' && v == ven) {
                    in_vendor = true;
                    snprintf(entry.ven, sizeof entry.ven, "%s", s + 6);
                }
            } else if (in_vendor && s[1] != '\t') {
                char *end = NULL;
                unsigned long dv = strtoul(s + 1, &end, 16);
                if (end == s + 5 && s[5] == ' ' && s[6] == ' ' && dv == dev) {
                    snprintf(entry.dev, sizeof entry.dev, "%s", s + 7);
                    break;
                }
            }
        }
        fclose(fp);
        for (char *s : { entry.ven, entry.dev }) { size_t n = strlen(s); while (n && (s[n - 1] == '\n' || s[n - 1] == ' ')) s[--n] = 0; }
        break;
    }
    struct { pci_name_disk_hdr hdr; pci_name_cache_entry entries[8]; } snap{};
    size_t snap_len = 0;
    {
        tt::SysvScopedLock l(names_lock);
        bool exists = false;
        for (int i = 0; i < names_count; i++) {
            if (names_cache[i].key == key) { entry = names_cache[i]; exists = true; break; }
        }
        if (!exists) {
            int slot = names_count < 8 ? names_count++ : 7;
            names_cache[slot] = entry;
            if (opened && names_have_bid && names_count > 0) {
                memcpy(snap.hdr.boot, names_bid, 36);
                snap.hdr.count = (uint32_t)names_count;
                memcpy(snap.entries, names_cache, (size_t)names_count * sizeof(pci_name_cache_entry));
                snap_len = sizeof(snap.hdr) + (size_t)names_count * sizeof(pci_name_cache_entry);
            }
        }
    }
    if (snap_len) {
        std::string save_buf;
        if (tt::try_str_reserve(save_buf, snap_len)) {
            save_buf.assign((const char *)&snap, snap_len);
            const char *rt = tt_rt_dir();
            if (rt && *rt) tt_cache_write_file((std::string(rt) + "/pci-names").c_str(), 1, save_buf, 0600);
            else tt_cache_write("pci-names", 1, save_buf);
        }
    }
    if (vname && vn) snprintf(vname, vn, "%s", entry.ven);
    if (dname && dn) snprintf(dname, dn, "%s", entry.dev);
}

struct vram_cache_entry { char dev[256]; uint64_t ts_100ns; uint64_t used; };
static pthread_mutex_t g_vram_cache_mu = PTHREAD_MUTEX_INITIALIZER;
static unsigned g_vram_cache_seq = 0;      /* odd while g_vram_cache[] is being modified under g_vram_cache_mu */
static vram_cache_entry g_vram_cache[8];   /* dev[] is write-once per slot, so seqlock readers never race on strings */
static int g_vram_cache_count = 0;

static uint64_t vram_used_sysfs_slow(const char *sysfs_dev, uint64_t vram_total, uint64_t now, bool use_cache)
{
    char path[256 + 32];
    int n = snprintf(path, sizeof path, "%s/mem_info_vram_used", sysfs_dev);
    if (n <= 0 || (size_t)n >= sizeof path) return 0;
    uint64_t used = read_u64_path(path, 0);
    if (use_cache) {
        tt::SysvScopedLock l(g_vram_cache_mu);
        int slot = -1;
        for (int i = 0; i < g_vram_cache_count; i++) if (!strcmp(g_vram_cache[i].dev, sysfs_dev)) { slot = i; break; }
        if (slot >= 0 || g_vram_cache_count < 8) {
            unsigned s = __atomic_load_n(&g_vram_cache_seq, __ATOMIC_RELAXED);
            __atomic_store_n(&g_vram_cache_seq, s + 1u, __ATOMIC_RELAXED);
            __atomic_thread_fence(__ATOMIC_RELEASE);
            if (slot < 0) {
                slot = g_vram_cache_count;
                snprintf(g_vram_cache[slot].dev, sizeof g_vram_cache[slot].dev, "%s", sysfs_dev);
                __atomic_store_n(&g_vram_cache_count, g_vram_cache_count + 1, __ATOMIC_RELEASE);
            }
            __atomic_store_n(&g_vram_cache[slot].ts_100ns, now, __ATOMIC_RELAXED);
            __atomic_store_n(&g_vram_cache[slot].used, used, __ATOMIC_RELAXED);
            __atomic_store_n(&g_vram_cache_seq, s + 2u, __ATOMIC_RELEASE);
        }
    }
    return used <= vram_total ? used : vram_total;
}

static WINAPI __attribute__((noinline, cold)) uint64_t vram_used_sysfs_slow_ms(const char *sysfs_dev, uint64_t vram_total, uint64_t now, bool use_cache)
{
    return vram_used_sysfs_slow(sysfs_dev, vram_total, now, use_cache);
}

extern "C" WINAPI __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns")))
uint64_t tt_display_vram_used_sysfs_ms(const char *sysfs_dev, uint64_t vram_total)
{
    if (__builtin_expect(!sysfs_dev || !sysfs_dev[0], 0)) return 0;
    const bool use_cache = !drm_root_override();   /* synthetic sysfs tests expect immediate live updates */
    uint64_t now = use_cache ? tt_qpc_fast_100ns() : 0;
    if (__builtin_expect(use_cache, 1)) {
        for (int tries = 0; tries < 2; tries++) {
            unsigned s = __atomic_load_n(&g_vram_cache_seq, __ATOMIC_ACQUIRE);
            if (__builtin_expect(s & 1u, 0)) break;
            int cnt = __atomic_load_n(&g_vram_cache_count, __ATOMIC_ACQUIRE);
            bool found = false;
            uint64_t ts = 0, u = 0;
            for (int i = 0; i < cnt; i++) {
                const char *a = g_vram_cache[i].dev, *b = sysfs_dev;
                size_t k = 0;
                while (a[k] && a[k] == b[k]) k++;
                if (a[k] == b[k]) {
                    ts = __atomic_load_n(&g_vram_cache[i].ts_100ns, __ATOMIC_RELAXED);
                    u = __atomic_load_n(&g_vram_cache[i].used, __ATOMIC_RELAXED);
                    found = true;
                    break;
                }
            }
            __atomic_thread_fence(__ATOMIC_ACQUIRE);
            if (__builtin_expect(__atomic_load_n(&g_vram_cache_seq, __ATOMIC_RELAXED) == s, 1)) {
                if (__builtin_expect(found && now >= ts && now - ts < 500000ULL /* 50 ms */, 1))
                    return u <= vram_total ? u : vram_total;
                break;
            }
        }
    }
    return vram_used_sysfs_slow_ms(sysfs_dev, vram_total, now, use_cache);
}

uint64_t tt_display_vram_used_sysfs(const char *sysfs_dev, uint64_t vram_total)
{
    return tt_display_vram_used_sysfs_ms(sysfs_dev, vram_total);
}

uint64_t tt_display_adapter_vram_used(const tt_display_adapter &a)
{
    if (!a.pci || !a.sysfs_dev[0]) return 0;
    return tt_display_vram_used_sysfs(a.sysfs_dev, a.vram_total);
}

/* A card none of whose device nodes this process can open (a sandbox without /dev/dri, such as bwrap
 * --dev /dev) is invisible to Vulkan, so it is no adapter here either: DXGI, D3DKMT and DXCore must
 * name the adapter whose LUID the Vulkan devices carry (vulkan.cpp fix_device_luid), else vkd3d-proton
 * finds no device for the DXCore adapter. NVIDIA's driver also works through /dev/nvidia*. */
static bool drm_card_has_render(const std::string &dev_dir, long ven)
{
    if (ven == 0x10de && !access("/dev/nvidiactl", R_OK | W_OK)) return true;
    bool r = false;
    if (DIR *d = opendir((dev_dir + "/drm").c_str())) {
        while (struct dirent *e = readdir(d))
            if (!strncmp(e->d_name, "renderD", 7) && !access((std::string("/dev/dri/") + e->d_name).c_str(), R_OK | W_OK)) { r = true; break; }
        closedir(d);
    }
    return r;
}

bool tt_drm_card_reachable(const std::string &card, const std::string &dev_dir, long ven)
{
    if (drm_root_override()) return true;   /* synthetic sysfs: no device nodes */
    if (!access(("/dev/dri/" + card).c_str(), R_OK | W_OK)) return true;
    return drm_card_has_render(dev_dir, ven);
}

static bool parse_hex_u32(const char *&p, const char *end, unsigned max_digits, uint32_t max_val, uint32_t *out)
{
    uint32_t v = 0;
    unsigned digits = 0;
    while (p < end) {
        unsigned char c = (unsigned char)*p;
        uint32_t d;
        if (c >= '0' && c <= '9') d = (uint32_t)(c - '0');
        else if (c >= 'a' && c <= 'f') d = (uint32_t)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = (uint32_t)(c - 'A' + 10);
        else break;
        if (++digits > max_digits) return false;
        v = (v << 4) | d;
        p++;
    }
    if (!digits || v > max_val) return false;
    *out = v;
    return true;
}
enum gpu_pref_src { PREF_SRC_TITANIA, PREF_SRC_MESA_SELECT, PREF_SRC_DRI_PRIME };
static bool parse_gpu_pref_val(const char *s, gpu_pref_src src, tt_gpu_pref *out)
{
    if (!s || !*s) return false;
    while (*s && isspace((unsigned char)*s)) s++;
    const char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) end--;
    size_t len = (size_t)(end - s);
    if (!len) return false;
    auto eq_ci = [&](const char *lit) { return strlen(lit) == len && !strncasecmp(s, lit, len); };
    if (src == PREF_SRC_TITANIA) {
        if (eq_ci("high_performance") || eq_ci("high-performance") ||
            eq_ci("discrete") || eq_ci("dgpu") || eq_ci("2")) {
            out->mode = TT_GPU_PREF_HIGH_PERFORMANCE;
            return true;
        }
        if (eq_ci("minimum_power") || eq_ci("minimum-power") ||
            eq_ci("integrated") || eq_ci("igpu") || eq_ci("1")) {
            out->mode = TT_GPU_PREF_MINIMUM_POWER;
            return true;
        }
    } else if (src == PREF_SRC_DRI_PRIME && (eq_ci("1") || eq_ci("1!"))) {
        out->mode = TT_GPU_PREF_HIGH_PERFORMANCE;
        return true;
    }
    /* Optional single trailing '!' (Mesa/PRIME strict selector syntax). */
    const char *core_end = (end > s && end[-1] == '!') ? end - 1 : end;
    if (core_end == s) return false;
    /* PCI BDF: pci-DDDD_BB_DD_F (DRI_PRIME / TITANIA) or DDDD:BB:DD.F (TITANIA) */
    if (src != PREF_SRC_MESA_SELECT) {
        uint32_t d = 0, b = 0, sl = 0, fn = 0;
        const char *p = s;
        if ((size_t)(core_end - p) > 4 && !strncasecmp(p, "pci-", 4)) {
            p += 4;
            if (parse_hex_u32(p, core_end, 4, 0xFFFFu, &d) && p < core_end && *p++ == '_' &&
                parse_hex_u32(p, core_end, 2, 0xFFu, &b) && p < core_end && *p++ == '_' &&
                parse_hex_u32(p, core_end, 2, 0x1Fu, &sl) && p < core_end && *p++ == '_' &&
                parse_hex_u32(p, core_end, 1, 7u, &fn) && p == core_end) {
                out->mode = TT_GPU_PREF_PCI_BDF;
                out->domain = d; out->bus = b; out->dev = sl; out->func = fn;
                return true;
            }
        } else if (src == PREF_SRC_TITANIA) {
            if (parse_hex_u32(p, core_end, 4, 0xFFFFu, &d) && p < core_end && *p++ == ':' &&
                parse_hex_u32(p, core_end, 2, 0xFFu, &b) && p < core_end && *p++ == ':' &&
                parse_hex_u32(p, core_end, 2, 0x1Fu, &sl) && p < core_end && *p++ == '.' &&
                parse_hex_u32(p, core_end, 1, 7u, &fn) && p == core_end) {
                out->mode = TT_GPU_PREF_PCI_BDF;
                out->domain = d; out->bus = b; out->dev = sl; out->func = fn;
                return true;
            }
        }
    }
    /* VVVV:DDDD[!] */
    {
        const char *p = s;
        uint32_t ven = 0, dev_id = 0;
        if (parse_hex_u32(p, core_end, 4, 0xFFFFu, &ven) && p < core_end && *p++ == ':' &&
            parse_hex_u32(p, core_end, 4, 0xFFFFu, &dev_id) && p == core_end) {
            out->mode = TT_GPU_PREF_VEN_DEV;
            out->ven = (uint16_t)ven; out->dev_id = (uint16_t)dev_id;
            return true;
        }
    }
    return false;
}
tt_gpu_pref tt_gpu_preference_get(void)
{
    tt_gpu_pref pref = {};
    auto read_pref = [&](const char *name, gpu_pref_src src) -> bool {
        char *wv = tt_env_get(name);
        if (wv) {
            bool ok = parse_gpu_pref_val(wv, src, &pref);
            free(wv);
            if (ok) return true;
        }
        const char *hv = getenv(name);
        return hv && parse_gpu_pref_val(hv, src, &pref);
    };
    if (read_pref("TITANIA_GPU_PREFERENCE", PREF_SRC_TITANIA)) return pref;
    if (read_pref("MESA_VK_DEVICE_SELECT", PREF_SRC_MESA_SELECT)) return pref;
    if (read_pref("DRI_PRIME", PREF_SRC_DRI_PRIME)) return pref;
    return pref;
}
static int adapter_pref_rank(const tt_display_adapter &a, const tt_gpu_pref &pref)
{
    bool hw = a.pci || a.ven != TT_DISPLAY_FALLBACK_VEN;
    switch (pref.mode) {
    case TT_GPU_PREF_HIGH_PERFORMANCE:
        if (!hw) return 2;
        return a.integrated ? 1 : 0;
    case TT_GPU_PREF_MINIMUM_POWER:
        if (!hw) return 2;
        return a.integrated ? 0 : 1;
    case TT_GPU_PREF_PCI_BDF:
        return (a.pci && a.pci_domain == pref.domain && a.pci_bus == pref.bus &&
                a.pci_dev == pref.dev && a.pci_func == pref.func) ? 0 : 1;
    case TT_GPU_PREF_VEN_DEV:
        return (a.ven == pref.ven && a.dev == pref.dev_id) ? 0 : 1;
    default:
        return 0;
    }
}

static void scan_adapters(std::vector<tt_display_adapter> &out);
/* The list is rebuilt only when the monitor topology changes (bug: a full DRM/sysfs/EDID scan per call, and
 * D3DKMTQueryStatistics, EnumDisplayDevices & co. are polled by overlays); vram_used stays live. shortcut: a GPU
 * hotplugged without a monitor change (an eGPU without a display) shows after the next monitor change. */
/* ---- Vulkan GPU product names (cached per prefix/boot so DXGI/Vulkan, EnumDisplayDevices,
 * D3DKMT, SetupDi, WMI, and registry report the exact same adapter name without per-start Vulkan init) ---- */

struct vk_gpu_name_rec {
    uint32_t vendor, device, device_type;
    uint32_t domain, bus, dev, func;
    uint8_t has_pci, pad[3];
    char name[128];
};
static_assert(sizeof(vk_gpu_name_rec) == 160, "fixed-width cross-arch cache record");

struct vk_gpu_cache_hdr {
    char boot[36];
    uint32_t count;
    uint64_t env_hash;
};
static_assert(sizeof(vk_gpu_cache_hdr) == 48, "fixed-width cross-arch cache header");

static uint64_t vk_gpu_env_hash(void)
{
    uint64_t h = TT_FNV1A_64_OFFSET;
    uint32_t ptr_sz = (uint32_t)sizeof(void *);
    h = tt_fnv1a_64_update(h, &ptr_sz, sizeof ptr_sz);
    static const char *const vars[] = {
        "VK_ICD_FILENAMES", "VK_DRIVER_FILES", "VK_ADD_DRIVER_FILES",
        "VK_LOADER_DRIVERS_SELECT", "VK_LOADER_DRIVERS_DISABLE",
        "MESA_VK_DEVICE_SELECT", "DRI_PRIME", "TITANIA_GPU_PREFERENCE",
    };
    for (const char *v : vars) {
        const char *val = getenv(v);
        h = tt_fnv1a_64_update(h, v, strlen(v) + 1);
        if (val) h = tt_fnv1a_64_update(h, val, strlen(val) + 1);
    }
    /* Include reachable DRM/NVIDIA device presence so sandboxed and host processes never share a cache */
    uint32_t dev_mask = (!access("/dev/nvidiactl", R_OK | W_OK) ? 1u : 0u);
    for (unsigned i = 0; i < 8; i++) {
        char p[32];
        snprintf(p, sizeof p, "/dev/dri/card%u", i);
        if (!access(p, R_OK | W_OK)) dev_mask |= (1u << (1u + i));
        snprintf(p, sizeof p, "/dev/dri/renderD%u", 128u + i);
        if (!access(p, R_OK | W_OK)) dev_mask |= (1u << (9u + i));
    }
    h = tt_fnv1a_64_update(h, &dev_mask, sizeof dev_mask);
    return h;
}

static int vk_type_rank(uint32_t t)
{
    if (t == VK_PHYSICAL_DEVICE_TYPE_DISCRETE_GPU) return 0;
    if (t == VK_PHYSICAL_DEVICE_TYPE_INTEGRATED_GPU) return 1;
    if (t == VK_PHYSICAL_DEVICE_TYPE_VIRTUAL_GPU) return 2;
    if (t == VK_PHYSICAL_DEVICE_TYPE_CPU) return 3;
    return 4;
}

extern "C" { void tt_nostop_refresh(void); }

static void probe_vk_gpu_names(std::vector<vk_gpu_name_rec> &out)
{
    out.clear();
    extern void tt_set_driver_exe_name(void);   /* opengl.cpp */
    tt_set_driver_exe_name();
    void *lib = dlopen("libvulkan.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!lib) lib = dlopen("libvulkan.so", RTLD_NOW | RTLD_LOCAL);
    if (!lib) return;
    tt_nostop_refresh();
    auto gipa = (PFN_vkGetInstanceProcAddr)dlsym(lib, "vkGetInstanceProcAddr");
    auto create = gipa ? (PFN_vkCreateInstance)gipa(NULL, "vkCreateInstance") : nullptr;
    VkInstance inst = VK_NULL_HANDLE;
    VkApplicationInfo app = { VK_STRUCTURE_TYPE_APPLICATION_INFO, NULL, "titania-disp", 1, "titania", 1, VK_API_VERSION_1_1 };
    VkInstanceCreateInfo ci = { VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO, NULL, 0, &app, 0, NULL, 0, NULL };
    if (!create || create(&ci, NULL, &inst) != VK_SUCCESS || !inst) {
        dlclose(lib);
        return;
    }
    tt_nostop_refresh();
    auto destroy = (PFN_vkDestroyInstance)gipa(inst, "vkDestroyInstance");
    auto enum_pd = (PFN_vkEnumeratePhysicalDevices)gipa(inst, "vkEnumeratePhysicalDevices");
    auto get_p2 = (PFN_vkGetPhysicalDeviceProperties2)gipa(inst, "vkGetPhysicalDeviceProperties2");
    auto get_p = (PFN_vkGetPhysicalDeviceProperties)gipa(inst, "vkGetPhysicalDeviceProperties");
    auto enum_ext = (PFN_vkEnumerateDeviceExtensionProperties)gipa(inst, "vkEnumerateDeviceExtensionProperties");
    uint32_t n = 0;
    if (enum_pd && enum_pd(inst, &n, NULL) == VK_SUCCESS && n > 0) {
        std::vector<VkPhysicalDevice> pds;
        if (tt::try_vec_grow(pds, (size_t)n)) {
            pds.resize((size_t)n);
            VkResult er = enum_pd(inst, &n, pds.data());
            if (er == VK_SUCCESS || er == VK_INCOMPLETE) {
                if ((size_t)n > pds.size()) n = (uint32_t)pds.size();
                pds.resize((size_t)n);
                for (VkPhysicalDevice pd : pds) {
                    bool have_pci = false;
                    if (enum_ext && get_p2) {
                        uint32_t ne = 0;
                        if (enum_ext(pd, NULL, &ne, NULL) == VK_SUCCESS && ne > 0) {
                            std::vector<VkExtensionProperties> exts;
                            if (tt::try_vec_grow(exts, (size_t)ne)) {
                                exts.resize((size_t)ne);
                                if (enum_ext(pd, NULL, &ne, exts.data()) == VK_SUCCESS) {
                                    for (uint32_t i = 0; i < ne && i < exts.size(); i++)
                                        if (!strcmp(exts[i].extensionName, VK_EXT_PCI_BUS_INFO_EXTENSION_NAME)) { have_pci = true; break; }
                                }
                            }
                        }
                    }
                    VkPhysicalDevicePCIBusInfoPropertiesEXT pci = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PCI_BUS_INFO_PROPERTIES_EXT, NULL, 0, 0, 0, 0 };
                    VkPhysicalDeviceProperties2 p2 = { VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2, have_pci ? &pci : NULL, {} };
                    if (get_p2) get_p2(pd, &p2);
                    else if (get_p) get_p(pd, &p2.properties);
                    else continue;
                    if (!p2.properties.deviceName[0]) continue;
                    vk_gpu_name_rec r = {};
                    r.vendor = p2.properties.vendorID;
                    r.device = p2.properties.deviceID;
                    r.device_type = (uint32_t)p2.properties.deviceType;
                    if (have_pci) {
                        r.has_pci = 1;
                        r.domain = pci.pciDomain; r.bus = pci.pciBus; r.dev = pci.pciDevice; r.func = pci.pciFunction;
                    }
                    snprintf(r.name, sizeof r.name, "%s", p2.properties.deviceName);
                    if (tt::try_vec_grow(out, out.size() + 1)) out.push_back(r);
                }
            }
        }
    }
    if (destroy) destroy(inst, NULL);
    dlclose(lib);
    std::stable_sort(out.begin(), out.end(), [](const vk_gpu_name_rec &a, const vk_gpu_name_rec &b) {
        return vk_type_rank(a.device_type) < vk_type_rank(b.device_type);
    });
}

static constexpr uint32_t VK_GPU_PIPE_MAGIC = 0x54564B4Eu;
struct vk_gpu_pipe_hdr {
    uint32_t magic;
    uint32_t count;
};
static_assert(sizeof(vk_gpu_pipe_hdr) == 8, "fixed-width pipe header");

/* Runs in a short-lived child (`titania --vk-gpu-names`) before tt_address_space_init/reg_init
 * so probing Vulkan ICDs never pulls libLLVM below 2 GiB on i386 or unmaps preloaded ICDs. */
int tt_vk_gpu_names_main(void)
{
    int out_fd = fcntl(1, F_DUPFD_CLOEXEC, 3);
    if (out_fd < 0) _exit(1);
    int devnull = tt_open_eintr("/dev/null", O_WRONLY | O_CLOEXEC);
    if (devnull >= 0) {
        while (dup2(devnull, 1) < 0 && errno == EINTR) {}
        close(devnull);
    }
    std::vector<vk_gpu_name_rec> recs;
    probe_vk_gpu_names(recs);
    size_t body_bytes = 0;
    if (recs.size() > UINT32_MAX || !tt::checked_mul(recs.size(), sizeof(vk_gpu_name_rec), &body_bytes)) {
        close(out_fd);
        _exit(1);
    }
    vk_gpu_pipe_hdr hdr = { VK_GPU_PIPE_MAGIC, (uint32_t)recs.size() };
    bool ok = tt_write_all_fd(out_fd, &hdr, sizeof hdr) &&
              (recs.empty() || tt_write_all_fd(out_fd, recs.data(), body_bytes));
    close(out_fd);
    _exit(ok ? 0 : 1);
}

static void probe_vk_gpu_names_child(std::vector<vk_gpu_name_rec> &out)
{
    out.clear();
    extern char **environ;
    std::vector<char *> env;
    for (char **e = environ; e && *e; e++)
        if (strncmp(*e, "WAYLAND_DISPLAY=", 16) && strncmp(*e, "WAYLAND_SOCKET=", 15) &&
            strncmp(*e, "NODEVICE_SELECT=", 16) && strncmp(*e, "LD_PRELOAD=", 11)) {
            if (!tt::try_vec_grow(env, env.size() + 1u)) return;
            env.push_back(*e);
        }
    char nods[] = "NODEVICE_SELECT=1", nowl[] = "WAYLAND_DISPLAY=titania-none";
    if (!tt::try_vec_grow(env, env.size() + 3u)) return;
    env.push_back(nods); env.push_back(nowl); env.push_back(nullptr);
    char a0[] = "titania", a1[] = "--vk-gpu-names";
    char *argv[] = { a0, a1, nullptr };
    int fd[2];
    if (pipe2(fd, O_CLOEXEC)) return;
    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, fd[1], 1);
    pid_t pid = -1;
    if (!posix_spawn(&pid, tt_runtime_binary_path(), &fa, nullptr, argv, env.data())) {
        close(fd[1]); fd[1] = -1;
        tt::TryBuf buf;
        bool eof = false;
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        uint64_t dl_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec + 10000000000ull;
        for (;;) {
            clock_gettime(CLOCK_MONOTONIC, &ts);
            uint64_t now_ns = (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
            if (now_ns >= dl_ns) break;
            uint64_t rem_ms = (dl_ns - now_ns + 999999ull) / 1000000ull;
            int wait_ms = rem_ms > (uint64_t)INT_MAX ? INT_MAX : (int)rem_ms;
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            int pr = tt_poll_fd_eintr(fd[0], POLLIN, wait_ms);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
            if (pr <= 0) break;
            uint8_t chunk[4096];
            ssize_t r;
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
            do { r = read(fd[0], chunk, sizeof chunk); } while (r < 0 && errno == EINTR);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
            if (r == 0) { eof = true; break; }
            if (r < 0) break;
            if (!buf.append(chunk, (size_t)r)) break;
        }
        if (!eof) kill(pid, SIGKILL);
        tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_promote_nested_suspend();
        while (waitpid(pid, nullptr, 0) < 0 && errno == EINTR) {}
        __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
        if (eof && buf.size() >= sizeof(vk_gpu_pipe_hdr)) {
            vk_gpu_pipe_hdr hdr;
            memcpy(&hdr, buf.data(), sizeof hdr);
            size_t body_bytes = 0, total_bytes = 0;
            if (hdr.magic == VK_GPU_PIPE_MAGIC &&
                tt::checked_mul((size_t)hdr.count, sizeof(vk_gpu_name_rec), &body_bytes) &&
                tt::checked_add(sizeof hdr, body_bytes, &total_bytes) &&
                buf.size() == total_bytes &&
                tt::try_vec_grow(out, (size_t)hdr.count)) {
                out.resize(hdr.count);
                if (hdr.count) memcpy(out.data(), (const uint8_t *)buf.data() + sizeof hdr, body_bytes);
                for (auto &r : out) r.name[sizeof r.name - 1] = 0;
            }
        }
    }
    posix_spawn_file_actions_destroy(&fa);
    close(fd[0]);
    if (fd[1] >= 0) close(fd[1]);
}

static const std::vector<vk_gpu_name_rec> &vk_gpu_names_cached(void)
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static std::vector<vk_gpu_name_rec> *cached;
    static const std::vector<vk_gpu_name_rec> empty;
    if (__atomic_load_n(&cached, __ATOMIC_ACQUIRE)) return *cached;
    tt::SysvScopedLock l(mu);
    if (cached) return *cached;
    auto *list = new (std::nothrow) std::vector<vk_gpu_name_rec>();
    if (!list) return empty;
    char bid[37] = {};
    bool have_bid = tt_boot_id(bid);
    uint64_t eh = vk_gpu_env_hash();
    const char *cache_name = TT_64 ? "vk-gpu-names-64" : "vk-gpu-names-32";
    const char *rt = tt_rt_dir();
    const std::string rt_path = (rt && *rt) ? (std::string(rt) + "/" + cache_name) : std::string();
    std::vector<uint8_t> raw;
    bool hit = false;
    const bool read_ok = !rt_path.empty() ? tt_cache_read_file(rt_path.c_str(), 1, raw) : tt_cache_read(cache_name, 1, raw);
    if (have_bid && read_ok && raw.size() >= sizeof(tt_cache_head) + sizeof(vk_gpu_cache_hdr)) {
        const uint8_t *body = raw.data() + sizeof(tt_cache_head);
        size_t blen = raw.size() - sizeof(tt_cache_head);
        vk_gpu_cache_hdr hdr;
        memcpy(&hdr, body, sizeof hdr);
        size_t body_bytes = 0, total_bytes = 0;
        if (!memcmp(hdr.boot, bid, 36) && hdr.env_hash == eh &&
            tt::checked_mul((size_t)hdr.count, sizeof(vk_gpu_name_rec), &body_bytes) &&
            tt::checked_add(sizeof hdr, body_bytes, &total_bytes) &&
            blen == total_bytes &&
            tt::try_vec_grow(*list, (size_t)hdr.count)) {
            list->resize(hdr.count);
            if (hdr.count) memcpy(list->data(), body + sizeof hdr, body_bytes);
            for (auto &r : *list) r.name[sizeof r.name - 1] = 0;
            hit = true;
        }
    }
    if (!hit) {
        probe_vk_gpu_names_child(*list);
        size_t body_bytes = 0;
        if (have_bid && !list->empty() && list->size() <= UINT32_MAX &&
            tt::checked_mul(list->size(), sizeof(vk_gpu_name_rec), &body_bytes)) {
            vk_gpu_cache_hdr hdr = {};
            memcpy(hdr.boot, bid, 36);
            hdr.count = (uint32_t)list->size();
            hdr.env_hash = eh;
            std::string buf((const char *)&hdr, sizeof hdr);
            buf.append((const char *)list->data(), body_bytes);
            if (!rt_path.empty()) tt_cache_write_file(rt_path.c_str(), 1, buf, 0600);
            else tt_cache_write(cache_name, 1, buf);
        }
    }
    __atomic_store_n(&cached, list, __ATOMIC_RELEASE);
    return *list;
}

static bool vk_gpu_name_lookup(bool is_pci, bool has_bdf, uint32_t domain, uint32_t bus, uint32_t dev, uint32_t func,
                               uint16_t ven, uint16_t did, char *dname, size_t dn)
{
    if (!dname || !dn) return false;
    const auto &list = vk_gpu_names_cached();
    if (list.empty()) return false;
    if (is_pci) {
        if (has_bdf) {
            for (const auto &r : list)
                if (r.has_pci && r.vendor == ven && r.device == did &&
                    r.domain == domain && r.bus == bus && r.dev == dev && r.func == func && r.name[0]) {
                    snprintf(dname, dn, "%s", r.name);
                    return true;
                }
        }
        for (const auto &r : list)
            if (r.device_type != VK_PHYSICAL_DEVICE_TYPE_CPU && r.vendor == ven && r.device == did && r.name[0]) {
                snprintf(dname, dn, "%s", r.name);
                return true;
            }
        return false;
    }
    if (list[0].name[0]) {
        snprintf(dname, dn, "%s", list[0].name);
        return true;
    }
    return false;
}

static bool is_gpu_vendor(uint16_t ven)
{
    return ven == 0x1002 || ven == 0x10DE || ven == 0x8086 || ven == 0x1AF4 ||
           ven == 0x15AD || ven == 0x5143 || ven == 0x13B5;
}

void tt_display_gpu_name(bool is_pci, bool has_bdf, uint32_t domain, uint32_t bus, uint32_t dev, uint32_t func,
                         uint16_t ven, uint16_t did, char *vname, size_t vn, char *dname, size_t dn)
{
    if (vname && vn) vname[0] = 0;
    if (dname && dn) dname[0] = 0;
    if (is_pci && ven) pci_names(ven, did, vname, vn, dname, dn);
    vk_gpu_name_lookup(is_pci, has_bdf, domain, bus, dev, func, ven, did, dname, dn);
    if (dname && dn && !dname[0]) snprintf(dname, dn, "Microsoft Basic Display Adapter");
    if (vname && vn && !vname[0]) snprintf(vname, vn, "(Standard display types)");
}

void tt_pci_ids_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn)
{
    pci_names(ven, dev, vname, vn, dname, dn);
}

void tt_pci_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn)
{
    pci_names(ven, dev, vname, vn, dname, dn);
    if (dname && dn && is_gpu_vendor(ven))
        vk_gpu_name_lookup(true, false, 0, 0, 0, 0, ven, dev, dname, dn);
}
namespace {
/* Immutable adapter snapshot published on topology change so per-frame lookups read lock-free. */
struct AdapterSnap {
    uint32_t topo = 0;
    std::vector<tt_display_adapter> adapters;
    AdapterSnap *prev = nullptr;
};
pthread_mutex_t g_adapter_snap_mu = PTHREAD_MUTEX_INITIALIZER;
AdapterSnap *g_adapter_snap = nullptr;

const AdapterSnap *get_adapter_snap(uint32_t topo, std::vector<tt_display_adapter> *fresh_out = nullptr)
{
    AdapterSnap *s = __atomic_load_n(&g_adapter_snap, __ATOMIC_ACQUIRE);
    if (__builtin_expect(s && s->topo == topo, 1)) return s;
    std::vector<tt_display_adapter> scanned;
    scan_adapters(scanned);
    tt::SysvScopedLock l(g_adapter_snap_mu);
    s = __atomic_load_n(&g_adapter_snap, __ATOMIC_ACQUIRE);
    if (s && s->topo == topo) return s;
    AdapterSnap *ns = new (std::nothrow) AdapterSnap();
    if (!ns) {
        if (fresh_out) *fresh_out = std::move(scanned);
        return nullptr;
    }
    ns->topo = topo;
    ns->adapters = std::move(scanned);
    ns->prev = s;
    __atomic_store_n(&g_adapter_snap, ns, __ATOMIC_RELEASE);
    return ns;
}
} // namespace

void tt_display_adapters(std::vector<tt_display_adapter> &out)
{
    uint32_t topo = tt_user_monitor_topology();
    AdapterSnap *cur = __atomic_load_n(&g_adapter_snap, __ATOMIC_ACQUIRE);
    if (cur && cur->topo == topo) {
        if (!tt::try_vec_grow(out, cur->adapters.size())) { out.clear(); return; }
        out = cur->adapters;
        for (auto &a : out) if (a.pci && a.sysfs_dev[0]) a.vram_used = tt_display_adapter_vram_used(a);
        return;
    }
    const AdapterSnap *s = get_adapter_snap(topo, &out);
    if (s) {
        if (!tt::try_vec_grow(out, s->adapters.size())) { out.clear(); return; }
        out = s->adapters;
    }
}

int tt_display_adapter_by_luid(DWORD luid_low, LONG luid_high, tt_display_adapter *out, bool with_vram)
{
    uint32_t topo = tt_user_monitor_topology();
    std::vector<tt_display_adapter> fallback;
    const AdapterSnap *s = get_adapter_snap(topo, &fallback);
    const std::vector<tt_display_adapter> &list = s ? s->adapters : fallback;
    for (size_t i = 0; i < list.size(); i++) {
        if (list[i].luid_low == luid_low && list[i].luid_high == luid_high) {
            if (out) {
                *out = list[i];
                if (with_vram && out->pci && out->sysfs_dev[0])
                    out->vram_used = tt_display_vram_used_sysfs(out->sysfs_dev, out->vram_total);
            }
            return (int)i;
        }
    }
    return -1;
}
static void fill_fallback_adapter(tt_display_adapter *a, uint64_t shared, int mons)
{
    memset(a, 0, sizeof *a);
    a->cls = 0x030000;
    a->ven = TT_DISPLAY_FALLBACK_VEN; /* Microsoft Basic Render Driver */
    a->dev = TT_DISPLAY_FALLBACK_DEV;
    a->hash = TT_DISPLAY_FALLBACK_HASH;
    a->vram_total = 2ULL << 30;
    a->shared_mem = shared;
    tt_display_gpu_name(false, false, 0, 0, 0, 0, 0, 0, a->vendor, sizeof a->vendor, a->name, sizeof a->name);
    a->luid_low = TT_DISPLAY_FALLBACK_HASH;
    a->luid_high = 0;
    a->num_sources = (UINT)mons;
}

static bool try_str_assign_c(std::string &dst, const char *s, size_t n)
{
    if (!tt::try_str_reserve(dst, n)) return false;
    dst.assign(s, n);
    return true;
}

static bool try_str_join3(std::string &dst, const char *a, size_t an, const char *b, size_t bn, const char *c, size_t cn)
{
    size_t t1 = 0, total = 0;
    if (__builtin_add_overflow(an, bn, &t1) || __builtin_add_overflow(t1, cn, &total) ||
        !tt::try_str_reserve(dst, total))
        return false;
    dst.assign(a, an);
    dst.append(b, bn);
    dst.append(c, cn);
    return true;
}

static void scan_adapters(std::vector<tt_display_adapter> &out)
{
    out.clear();
    uint64_t phys = tt_phys_total();
    uint64_t shared = phys ? phys / 2 : (2ULL << 30);
    int mons = tt_wl_monitor_count();
    if (mons < 1) mons = 1;

    /* the card driving the first monitor first, then every remaining PCI display card in numeric order */
    tt_display_mon m0;
    tt_display_monitor(0, &m0);
    std::vector<std::string> cards;
    if (*m0.connector) {
        const char *dash = strchr(m0.connector, '-');
        if (dash) {
            std::string card;
            if (try_str_assign_c(card, m0.connector, (size_t)(dash - m0.connector)) &&
                is_drm_card_name(card.c_str()) && tt::try_vec_grow(cards, cards.size() + 1u))
                cards.push_back(std::move(card));
        }
    }
    if (DIR *d = opendir(drm_root())) {
        struct dirent *e;
        std::vector<std::string> all;
        while ((e = readdir(d))) {
            if (!is_drm_card_name(e->d_name)) continue;
            std::string name;
            if (!try_str_assign_c(name, e->d_name, strlen(e->d_name)) ||
                !tt::try_vec_grow(all, all.size() + 1u))
                break;
            all.push_back(std::move(name));
        }
        closedir(d);
        std::sort(all.begin(), all.end(), [](const std::string &x, const std::string &y) { return atoi(x.c_str() + 4) < atoi(y.c_str() + 4); });
        for (auto &c : all) {
            if (std::find(cards.begin(), cards.end(), c) != cards.end()) continue;
            if (!tt::try_vec_grow(cards, cards.size() + 1u)) break;
            cards.push_back(std::move(c));
        }
    }
    std::vector<std::string> seen_real;
    std::vector<uint8_t> has_render;
    const char *root = drm_root();
    size_t root_len = strlen(root);
    for (const auto &c : cards) {
        std::string dev;
        if (!try_str_join3(dev, root, root_len, "/", 1, c.c_str(), c.size())) continue;
        size_t dev_total = 0;
        if (__builtin_add_overflow(dev.size(), (size_t)7u, &dev_total) || !tt::try_str_reserve(dev, dev_total)) continue;
        dev.append("/device", 7);
        auto dev_sub = [&](const char *suf, std::string &p) -> bool {
            return try_str_join3(p, dev.c_str(), dev.size(), suf, strlen(suf), "", 0);
        };
        std::string sub;
        long ven = dev_sub("/vendor", sub) ? read_hex(sub, -1) : -1;
        if (ven < 0) continue;
        long cls = dev_sub("/class", sub) ? read_hex(sub, 0x030000) : 0x030000;
        if (((uint32_t)cls >> 16) != 0x03) continue;
        if (!tt_drm_card_reachable(c, dev, ven)) continue;
        char *rp = realpath(dev.c_str(), nullptr);
        std::string key;
        bool key_ok = rp ? try_str_assign_c(key, rp, strlen(rp)) : try_str_assign_c(key, dev.c_str(), dev.size());
        if (!key_ok) { free(rp); continue; }
        if (std::find(seen_real.begin(), seen_real.end(), key) != seen_real.end()) { free(rp); continue; }
        uint64_t key_hash = tt_display_sysfs_hash(key.c_str());
        if (!tt::try_vec_grow(seen_real, seen_real.size() + 1u)) { free(rp); break; }
        seen_real.push_back(std::move(key));

        tt_display_adapter a;
        memset(&a, 0, sizeof a);
        a.pci = true;
        a.ven = (uint16_t)ven;
        a.dev = (uint16_t)(dev_sub("/device", sub) ? read_hex(sub, 0) : 0);
        a.sven = (uint16_t)(dev_sub("/subsystem_vendor", sub) ? read_hex(sub, 0) : 0);
        a.sdev = (uint16_t)(dev_sub("/subsystem_device", sub) ? read_hex(sub, 0) : 0);
        a.rev = (uint8_t)(dev_sub("/revision", sub) ? read_hex(sub, 0) : 0);
        a.cls = (uint32_t)cls;
        a.hash = key_hash;
        snprintf(a.sysfs_dev, sizeof a.sysfs_dev, "%s", dev.c_str());
        bool have_bdf = tt_parse_pci_bdf(dev, rp, a.pci_domain, a.pci_bus, a.pci_dev, a.pci_func);
        free(rp);

        uint64_t vram_sysfs = dev_sub("/mem_info_vram_total", sub) ? read_u64(sub, 0) : 0;
        if (a.ven == 0x8086 && a.pci_bus == 0 && a.pci_dev == 2) {
            a.integrated = true;
        } else if (a.ven == 0x1002) {
            int fusion = amdgpu_is_fusion(dev);
            if (fusion >= 0) a.integrated = (fusion != 0);
            /* Sysfs fallback (fake DRM or no render node): <= 1 GiB carveout covers standard APU defaults */
            else if (vram_sysfs > 0 && vram_sysfs <= (1ULL << 30)) a.integrated = true;
        }

        if (vram_sysfs > 0) a.vram_total = vram_sysfs;
        else if (!a.integrated) {
            uint64_t bar = parse_pci_resource_vram(dev);
            a.vram_total = bar ? bar : (2ULL << 30);
        } else {
            a.vram_total = 128ULL << 20;
        }
        uint64_t used = dev_sub("/mem_info_vram_used", sub) ? read_u64(sub, 0) : 0;
        a.vram_used = used <= a.vram_total ? used : a.vram_total;
        a.shared_mem = shared;

        tt_display_gpu_name(true, have_bdf, a.pci_domain, a.pci_bus, a.pci_dev, a.pci_func,
                            a.ven, a.dev, a.vendor, sizeof a.vendor, a.name, sizeof a.name);
        if (!tt::try_vec_grow(out, out.size() + 1u) || !tt::try_vec_grow(has_render, has_render.size() + 1u)) break;
        out.push_back(a);
        has_render.push_back((uint8_t)(drm_root_override() ? 1 : drm_card_has_render(dev, ven)));
    }
    if (out.size() > 1) {
        if (!drm_root_override()) {
            /* Rank render-capable GPUs ahead of KMS-only framebuffers (e.g. QEMU stdvga alongside a real GPU)
             * so EnumDisplayDevices, D3DKMT, WMI, and DXGI pick the same primary adapter. */
            std::vector<size_t> ord;
            std::vector<tt_display_adapter> sorted;
            if (tt::try_vec_grow(ord, out.size()) && tt::try_vec_grow(sorted, out.size())) {
                for (size_t i = 0; i < out.size(); i++) ord.push_back(i);
                std::stable_sort(ord.begin(), ord.end(), [&](size_t i, size_t j) { return has_render[i] && !has_render[j]; });
                for (size_t i : ord) sorted.push_back(out[i]);
                out.swap(sorted);
            }
        }
        tt_gpu_pref pref = tt_gpu_preference_get();
        if (pref.mode != TT_GPU_PREF_NONE) {
            std::stable_sort(out.begin(), out.end(), [&pref](const tt_display_adapter &a, const tt_display_adapter &b) {
                int ra = adapter_pref_rank(a, pref), rb = adapter_pref_rank(b, pref);
                if (ra != rb) return ra < rb;
                if (pref.mode == TT_GPU_PREF_HIGH_PERFORMANCE && a.vram_total != b.vram_total)
                    return a.vram_total > b.vram_total;
                if (pref.mode == TT_GPU_PREF_MINIMUM_POWER && a.vram_total != b.vram_total)
                    return a.vram_total < b.vram_total;
                return false;
            });
        }
    }
    for (size_t i = 0; i < out.size(); i++) {
        out[i].luid_low = 0x54540001u + (DWORD)i;
        out[i].luid_high = 0;
        out[i].num_sources = (i == 0) ? (UINT)mons : 0;
    }
    if (out.empty() && tt::try_vec_grow(out, 1u)) {
        tt_display_adapter a;
        fill_fallback_adapter(&a, shared, mons);
        out.push_back(a);
    }
}

void tt_display_adapter_info(tt_display_adapter *a)
{
    std::vector<tt_display_adapter> list;
    tt_display_adapters(list);
    if (!list.empty()) { *a = list[0]; return; }
    uint64_t phys = tt_phys_total();
    uint64_t shared = phys ? phys / 2 : (2ULL << 30);
    int mons = tt_wl_monitor_count();
    if (mons < 1) mons = 1;
    fill_fallback_adapter(a, shared, mons);
}
/* the first adapter's LUID for calls that come every frame (dcomp's statistics): no lock, no copy of the adapters, no sysfs
 * (H9P-8); looked up again when the monitors change */
void tt_display_primary_luid(DWORD *low, LONG *high)
{
    static uint64_t luid, luid_topo;   /* low | high << 32; the topology + 1 it is for (0: none yet) */
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t topo = (uint64_t)tt_user_monitor_topology() + 1;
    if (__builtin_expect(__atomic_load_n(&luid_topo, __ATOMIC_ACQUIRE) != topo, 0)) {
        tt::SysvScopedLock l(mu);   /* one looks up at a time, for the topology of now: a slow one cannot store an older LUID */
        topo = (uint64_t)tt_user_monitor_topology() + 1;
        if (luid_topo != topo) {
            tt_display_adapter a;
            tt_display_adapter_info(&a);
            __atomic_store_n(&luid, (uint64_t)a.luid_low | (uint64_t)(uint32_t)a.luid_high << 32, __ATOMIC_RELAXED);
            __atomic_store_n(&luid_topo, topo, __ATOMIC_RELEASE);
        }
    }
    uint64_t v = __atomic_load_n(&luid, __ATOMIC_RELAXED);
    *low = (DWORD)v;
    *high = (LONG)(uint32_t)(v >> 32);
}

std::string tt_display_monitor_id(const tt_display_mon &m)
{
    char b[128];
    snprintf(b, sizeof b, "DISPLAY\\%s\\5&%08X&0&UID%u", m.hwid, m.hash, (m.hash >> 8) & 0xffff);
    return b;
}
std::string tt_display_adapter_hwid(const tt_display_adapter &a)
{
    char b[96];
    snprintf(b, sizeof b, "PCI\\VEN_%04X&DEV_%04X&SUBSYS_%04X%04X&REV_%02X", a.ven, a.dev, a.sdev, a.sven, a.rev);
    return b;
}
std::string tt_display_adapter_id(const tt_display_adapter &a)
{
    char b[48];
    snprintf(b, sizeof b, "\\3&%08X&0&10", a.hash);
    return tt_display_adapter_hwid(a) + b;
}
