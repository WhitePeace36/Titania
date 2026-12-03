/*
 * Monitor and display adapter identity (see display.h): EDIDs from /sys/class/drm/<card>-<output>/edid
 * (compositors name Wayland outputs after DRM connectors), the adapter's PCI IDs from the card's
 * device directory, names from pci.ids.
 */
#include "display.h"
#include "user.h"
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <unistd.h>
#include <vector>
#include <algorithm>

static const char *drm_root(void)
{
    const char *r = getenv("TITANIA_DRM_ROOT");
    return r && *r ? r : "/sys/class/drm";
}
static size_t read_file(const std::string &path, void *buf, size_t n)
{
    int fd = open(path.c_str(), O_RDONLY | O_CLOEXEC);
    if (fd < 0) return 0;
    size_t got = 0;
    ssize_t r;
    while (got < n && (r = read(fd, (char *)buf + got, n - got)) > 0) got += (size_t)r;
    close(fd);
    return got;
}
static long read_hex(const std::string &path, long def)
{
    char b[32] = { 0 };
    if (!read_file(path, b, sizeof b - 1)) return def;
    return strtol(b, NULL, 16);
}
static uint32_t fnv(const std::string &s) { uint32_t h = 2166136261u; for (unsigned char c : s) h = (h ^ c) * 16777619u; return h; }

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
    m->hash = fnv(conn.empty() ? std::string("output:") + (wm ? wm->name : "") : conn);
}

/* ---- the adapter ---- */

static pthread_mutex_t names_lock = PTHREAD_MUTEX_INITIALIZER;
static uint32_t names_key = 0xffffffff;
static char names_dev[128], names_ven[128];
/* vendor and device names from pci.ids */
static void pci_names(uint16_t ven, uint16_t dev, char *vname, size_t vn, char *dname, size_t dn)
{
    tt::ScopedLock l(names_lock);
    uint32_t key = (uint32_t)ven << 16 | dev;
    if (key != names_key) {
        names_key = key; names_dev[0] = names_ven[0] = 0;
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
                    if (strtoul(line, NULL, 16) == ven && line[4] == ' ') { in_vendor = true; snprintf(names_ven, sizeof names_ven, "%s", line + 6); }
                } else if (in_vendor && line[1] != '\t' && strtoul(line + 1, NULL, 16) == dev && line[5] == ' ') {
                    snprintf(names_dev, sizeof names_dev, "%s", line + 7);
                    break;
                }
            }
            fclose(fp);
            for (char *s : { names_ven, names_dev }) { size_t n = strlen(s); while (n && (s[n - 1] == '\n' || s[n - 1] == ' ')) s[--n] = 0; }
            break;
        }
    }
    snprintf(vname, vn, "%s", names_ven);
    snprintf(dname, dn, "%s", names_dev);
}

void tt_display_adapter_info(tt_display_adapter *a)
{
    memset(a, 0, sizeof *a);
    /* the card driving the first monitor, else the first card with a PCI device */
    tt_display_mon m0;
    tt_display_monitor(0, &m0);
    std::vector<std::string> cards;
    if (*m0.connector) cards.push_back(std::string(m0.connector, strchr(m0.connector, '-')));
    if (DIR *d = opendir(drm_root())) {
        struct dirent *e;
        std::vector<std::string> all;
        while ((e = readdir(d))) if (!strncmp(e->d_name, "card", 4) && !strchr(e->d_name, '-')) all.push_back(e->d_name);
        closedir(d);
        std::sort(all.begin(), all.end(), [](const std::string &x, const std::string &y) { return atoi(x.c_str() + 4) < atoi(y.c_str() + 4); });
        cards.insert(cards.end(), all.begin(), all.end());
    }
    for (auto &c : cards) {
        std::string dev = std::string(drm_root()) + "/" + c + "/device";
        long ven = read_hex(dev + "/vendor", -1);
        if (ven < 0) continue;
        a->pci = true;
        a->ven = (uint16_t)ven;
        a->dev = (uint16_t)read_hex(dev + "/device", 0);
        a->sven = (uint16_t)read_hex(dev + "/subsystem_vendor", 0);
        a->sdev = (uint16_t)read_hex(dev + "/subsystem_device", 0);
        a->rev = (uint8_t)read_hex(dev + "/revision", 0);
        a->cls = (uint32_t)read_hex(dev + "/class", 0x030000);
        char real[PATH_MAX];
        a->hash = fnv(realpath(dev.c_str(), real) ? real : dev.c_str());
        break;
    }
    if (a->pci) pci_names(a->ven, a->dev, a->vendor, sizeof a->vendor, a->name, sizeof a->name);
    if (!a->name[0]) snprintf(a->name, sizeof a->name, "Microsoft Basic Display Adapter");   /* a GPU without a name: as Windows without its driver */
    if (!a->vendor[0]) snprintf(a->vendor, sizeof a->vendor, "(Standard display types)");
    if (!a->pci) { a->cls = 0x030000; a->hash = 0x54540001; }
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
