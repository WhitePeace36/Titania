/*
 * Monitor and display adapter identity (see display.h): EDIDs from /sys/class/drm/<card>-<output>/edid
 * (compositors name Wayland outputs after DRM connectors), the adapter's PCI IDs from the card's
 * device directory, names from pci.ids.
 */
#include "display.h"
#include "user.h"
#include "util/display_guid.h"
#include "util/drm_ioctl.h"
#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <sys/ioctl.h>
#include <unistd.h>
#include <drm/drm.h>
#include <drm/amdgpu_drm.h>
#include <vector>
#include <algorithm>

static const char *drm_root(void)
{
    const char *r = getenv("TITANIA_DRM_ROOT");
    return r && *r ? r : "/sys/class/drm";
}
static size_t read_file_path(const char *path, void *buf, size_t n)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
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
        tt::ScopedLock l(mu);
        if (memo) for (auto &e : *memo) if (e.first == dev_dir) return e.second;
    }
    int r = amdgpu_is_fusion_uncached(dev_dir);
    tt::ScopedLock l(mu);
    if (!memo) memo = new std::vector<std::pair<std::string, int>>();
    memo->emplace_back(dev_dir, r);
    return r;
}
static int amdgpu_is_fusion_uncached(const std::string &dev_dir)
{
    const char *override_root = getenv("TITANIA_DRM_ROOT");
    if (override_root && *override_root) return -1;
    std::string drm_dir = dev_dir + "/drm";
    DIR *d = opendir(drm_dir.c_str());
    if (!d) return -1;
    char node[300] = "";
    while (struct dirent *e = readdir(d)) {
        if (!strncmp(e->d_name, "renderD", 7)) { snprintf(node, sizeof node, "/dev/dri/%s", e->d_name); break; }
    }
    closedir(d);
    if (!*node) return -1;
    int fd = open(node, O_RDONLY | O_CLOEXEC);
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
static bool parse_pci_bdf(const std::string &dev_dir, const char *real_path,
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
static uint64_t parse_pci_resource_vram(const std::string &dev_dir)
{
    char buf[4096] = { 0 };
    if (!read_file(dev_dir + "/resource", buf, sizeof buf - 1)) return 0;
    uint64_t best = 0;
    for (char *p = buf; p && *p; ) {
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
        }
    }
}

void tt_display_monitor(int i, tt_display_mon *m)
{
    memset(m, 0, sizeof *m);
    tt_monitor *wm = tt_wl_monitor(i);
    std::string conn = find_connector(wm ? wm->name : "");
    snprintf(m->connector, sizeof m->connector, "%s", conn.c_str());
    if (!conn.empty()) {
        m->edid_len = (int)read_file(std::string(drm_root()) + "/" + conn + "/edid", m->edid, sizeof m->edid);
        parse_edid(m);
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

/* ---- the adapters ---- */

struct pci_name_cache_entry { uint32_t key; char dev[128], ven[128]; };
static pthread_mutex_t names_lock = PTHREAD_MUTEX_INITIALIZER;
static pci_name_cache_entry names_cache[8];
static int names_count;
/* vendor and device names from pci.ids (cached up to 8 PCI devices for multi-GPU) */
static void pci_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn)
{
    if (!ven) {
        if (vn) vname[0] = 0;
        if (dn) dname[0] = 0;
        return;
    }
    tt::ScopedLock l(names_lock);
    uint32_t key = (uint32_t)ven << 16 | dev;
    for (int i = 0; i < names_count; i++) {
        if (names_cache[i].key == key) {
            snprintf(vname, vn, "%s", names_cache[i].ven);
            snprintf(dname, dn, "%s", names_cache[i].dev);
            return;
        }
    }
    pci_name_cache_entry entry = {};
    entry.key = key;
    static const char *const files[] = { "/usr/share/hwdata/pci.ids", "/usr/share/misc/pci.ids", "/usr/share/pci.ids" };
    for (const char *f : files) {
        FILE *fp = fopen(f, "re");
        if (!fp) continue;
        char line[512];
        bool in_vendor = false;
        while (fgets(line, sizeof line, fp)) {
            if (line[0] == '#' || line[0] == '\n') continue;
            if (line[0] == 'C' && line[1] == ' ') break;   /* the class list follows the vendors */
            if (line[0] != '\t') {
                if (in_vendor) break;
                char *end = NULL;
                unsigned long v = strtoul(line, &end, 16);
                if (end == line + 4 && line[4] == ' ' && line[5] == ' ' && v == ven) {
                    in_vendor = true;
                    snprintf(entry.ven, sizeof entry.ven, "%s", line + 6);
                }
            } else if (in_vendor && line[1] != '\t') {
                char *end = NULL;
                unsigned long dv = strtoul(line + 1, &end, 16);
                if (end == line + 5 && line[5] == ' ' && line[6] == ' ' && dv == dev) {
                    snprintf(entry.dev, sizeof entry.dev, "%s", line + 7);
                    break;
                }
            }
        }
        fclose(fp);
        for (char *s : { entry.ven, entry.dev }) { size_t n = strlen(s); while (n && (s[n - 1] == '\n' || s[n - 1] == ' ')) s[--n] = 0; }
        break;
    }
    int slot = names_count < 8 ? names_count++ : 7;
    names_cache[slot] = entry;
    snprintf(vname, vn, "%s", entry.ven);
    snprintf(dname, dn, "%s", entry.dev);
}

extern "C" WINAPI uint64_t tt_qpc_fast_100ns(void);
uint64_t tt_display_adapter_vram_used(const tt_display_adapter &a)
{
    if (!a.pci || !a.sysfs_dev[0]) return 0;
    const char *override_root = getenv("TITANIA_DRM_ROOT");
    bool use_cache = !(override_root && *override_root);   /* synthetic sysfs tests expect immediate live updates */
    struct vram_entry { char dev[256]; uint64_t ts_100ns; uint64_t used; };
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static vram_entry cache[8];
    static int cache_count = 0;
    uint64_t now = use_cache ? tt_qpc_fast_100ns() : 0;
    if (use_cache) {
        tt::ScopedLock l(mu);
        for (int i = 0; i < cache_count; i++) {
            if (!strcmp(cache[i].dev, a.sysfs_dev) && now >= cache[i].ts_100ns && now - cache[i].ts_100ns < 500000ULL /* 50 ms */) {
                uint64_t u = cache[i].used;
                return u <= a.vram_total ? u : a.vram_total;
            }
        }
    }
    char path[PATH_MAX];
    int n = snprintf(path, sizeof path, "%s/mem_info_vram_used", a.sysfs_dev);
    if (n <= 0 || (size_t)n >= sizeof path) return 0;
    uint64_t used = read_u64_path(path, 0);
    if (use_cache) {
        tt::ScopedLock l(mu);
        int slot = -1;
        for (int i = 0; i < cache_count; i++) if (!strcmp(cache[i].dev, a.sysfs_dev)) { slot = i; break; }
        if (slot < 0) slot = cache_count < 8 ? cache_count++ : 7;
        snprintf(cache[slot].dev, sizeof cache[slot].dev, "%s", a.sysfs_dev);
        cache[slot].ts_100ns = now;
        cache[slot].used = used;
    }
    return used <= a.vram_total ? used : a.vram_total;
}

/* A card none of whose device nodes this process can open (a sandbox without /dev/dri, such as bwrap
 * --dev /dev) is invisible to Vulkan, so it is no adapter here either: DXGI, D3DKMT and DXCore must
 * name the adapter whose LUID the Vulkan devices carry (vulkan.cpp fix_device_luid), else vkd3d-proton
 * finds no device for the DXCore adapter. NVIDIA's driver also works through /dev/nvidia*. */
static bool drm_card_reachable(const std::string &card, const std::string &dev_dir, long ven)
{
    const char *override_root = getenv("TITANIA_DRM_ROOT");
    if (override_root && *override_root) return true;   /* synthetic sysfs: no device nodes */
    if (!access(("/dev/dri/" + card).c_str(), R_OK | W_OK)) return true;
    if (ven == 0x10de && !access("/dev/nvidiactl", R_OK | W_OK)) return true;
    bool r = false;
    if (DIR *d = opendir((dev_dir + "/drm").c_str())) {
        while (struct dirent *e = readdir(d))
            if (!strncmp(e->d_name, "renderD", 7) && !access((std::string("/dev/dri/") + e->d_name).c_str(), R_OK | W_OK)) { r = true; break; }
        closedir(d);
    }
    return r;
}

static void scan_adapters(std::vector<tt_display_adapter> &out);
/* The list is rebuilt only when the monitor topology changes (bug: a full DRM/sysfs/EDID scan per call, and
 * D3DKMTQueryStatistics, EnumDisplayDevices & co. are polled by overlays); vram_used stays live. shortcut: a GPU
 * hotplugged without a monitor change (an eGPU without a display) shows after the next monitor change. */
void tt_pci_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn) { pci_names(ven, dev, vname, vn, dname, dn); }
void tt_display_adapters(std::vector<tt_display_adapter> &out)
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static std::vector<tt_display_adapter> *cache;
    static uint32_t cache_topo;
    uint32_t topo = tt_user_monitor_topology();
    bool hit;
    {
        tt::ScopedLock l(mu);
        hit = cache && cache_topo == topo;
        if (hit) out = *cache;
    }
    if (hit) {
        for (auto &a : out) if (a.pci && a.sysfs_dev[0]) a.vram_used = tt_display_adapter_vram_used(a);
        return;
    }
    scan_adapters(out);
    tt::ScopedLock l(mu);
    if (!cache) cache = new std::vector<tt_display_adapter>();
    *cache = out;
    cache_topo = topo;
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
            std::string card(m0.connector, (size_t)(dash - m0.connector));
            if (is_drm_card_name(card.c_str())) cards.push_back(std::move(card));
        }
    }
    if (DIR *d = opendir(drm_root())) {
        struct dirent *e;
        std::vector<std::string> all;
        while ((e = readdir(d)))
            if (is_drm_card_name(e->d_name)) all.push_back(e->d_name);
        closedir(d);
        std::sort(all.begin(), all.end(), [](const std::string &x, const std::string &y) { return atoi(x.c_str() + 4) < atoi(y.c_str() + 4); });
        for (const auto &c : all)
            if (std::find(cards.begin(), cards.end(), c) == cards.end()) cards.push_back(c);
    }
    std::vector<std::string> seen_real;
    for (const auto &c : cards) {
        std::string dev = std::string(drm_root()) + "/" + c + "/device";
        long ven = read_hex(dev + "/vendor", -1);
        if (ven < 0) continue;
        long cls = read_hex(dev + "/class", 0x030000);
        if (((uint32_t)cls >> 16) != 0x03) continue;
        if (!drm_card_reachable(c, dev, ven)) continue;
        char real[PATH_MAX] = { 0 };
        const char *rp = realpath(dev.c_str(), real);
        std::string key = rp ? rp : dev;
        if (std::find(seen_real.begin(), seen_real.end(), key) != seen_real.end()) continue;
        seen_real.push_back(key);

        tt_display_adapter a;
        memset(&a, 0, sizeof a);
        a.pci = true;
        a.ven = (uint16_t)ven;
        a.dev = (uint16_t)read_hex(dev + "/device", 0);
        a.sven = (uint16_t)read_hex(dev + "/subsystem_vendor", 0);
        a.sdev = (uint16_t)read_hex(dev + "/subsystem_device", 0);
        a.rev = (uint8_t)read_hex(dev + "/revision", 0);
        a.cls = (uint32_t)cls;
        a.hash = tt_display_sysfs_hash(key.c_str());
        snprintf(a.sysfs_dev, sizeof a.sysfs_dev, "%s", dev.c_str());
        parse_pci_bdf(dev, rp, a.pci_domain, a.pci_bus, a.pci_dev, a.pci_func);

        uint64_t vram_sysfs = read_u64(dev + "/mem_info_vram_total", 0);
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
        uint64_t used = read_u64(dev + "/mem_info_vram_used", 0);
        a.vram_used = used <= a.vram_total ? used : a.vram_total;
        a.shared_mem = shared;

        pci_names(a.ven, a.dev, a.vendor, sizeof a.vendor, a.name, sizeof a.name);
        if (!a.name[0]) snprintf(a.name, sizeof a.name, "Microsoft Basic Display Adapter");
        if (!a.vendor[0]) snprintf(a.vendor, sizeof a.vendor, "(Standard display types)");
        a.luid_low = 0x54540001u + (DWORD)out.size();
        a.luid_high = 0;
        a.num_sources = out.empty() ? (UINT)mons : 0;
        out.push_back(a);
    }
    if (out.empty()) {
        tt_display_adapter a;
        memset(&a, 0, sizeof a);
        a.cls = 0x030000;
        a.ven = TT_DISPLAY_FALLBACK_VEN; /* Microsoft Basic Render Driver */
        a.dev = TT_DISPLAY_FALLBACK_DEV;
        a.hash = TT_DISPLAY_FALLBACK_HASH;
        a.vram_total = 2ULL << 30;
        a.shared_mem = shared;
        snprintf(a.name, sizeof a.name, "Microsoft Basic Display Adapter");
        snprintf(a.vendor, sizeof a.vendor, "(Standard display types)");
        a.luid_low = TT_DISPLAY_FALLBACK_HASH;
        a.luid_high = 0;
        a.num_sources = (UINT)mons;
        out.push_back(a);
    }
}

void tt_display_adapter_info(tt_display_adapter *a)
{
    std::vector<tt_display_adapter> list;
    tt_display_adapters(list);
    *a = list[0];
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
