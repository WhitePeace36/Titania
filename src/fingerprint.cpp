/*
 * Machine identity (src/fingerprint.h, docs/arch/identity.md).
 *
 * Hardware values come from the host only (DMI fields a user can read, /etc/machine-id for the ones only
 * root can read, disk serials from sysfs/udev, file system UUIDs), so every prefix on one machine reports
 * the same hardware, across Titania versions and restarts. Install values (MachineGuid, ProductId,
 * InstallDate, the computer name, C:'s volume serial) are the prefix's: seeded once into its registry
 * (registry.cpp seed_defaults) and read back from there.
 *
 * The derivations below are pinned by tests/fingerprint.golden (tests/fingerprint.c on the fake host in
 * tests/fp_root, TITANIA_FP_ROOT): a change that alters a value for the same inputs fails the test.
 */
#include "titania.h"
#include "fingerprint.h"
#include "prefix_tools.h"
#include "util/guid.h"
#include "util/sysv_lock.h"
#include "util/keep_errno.h"
#include "util/open_eintr.h"
#include "util/try_alloc.h"
#include "util/readlink_str.h"
#include <dirent.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/sysmacros.h>
#include <string.h>
#include <stdlib.h>
#include <stdio.h>
#include <ctype.h>
#include "util/drive_links.h"
#include "util/random.h"
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <net/if.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#include <map>
#include <unordered_set>
#include <algorithm>
#include <new>
#include <cpuid.h>
#include <strings.h>
#include <linux/fs.h>
#include <linux/msdos_fs.h>
#ifndef FS_IOC_GETFSUUID   /* Linux 6.5 uapi; older headers: _IOR(0x15, 0, struct fsuuid2 { __u8 len; __u8 uuid[16]; }) */
#define FS_IOC_GETFSUUID _IOR(0x15, 0, uint8_t[17])
#endif

extern bool tt_sha256(const void *data, size_t n, uint8_t out[32]);

extern uint32_t tt_drive_lists;   /* file_path.cpp */
#include "util/reg_internal.h"
namespace tt_file { bool drive_present(int i); }   /* file_path.cpp */
namespace tt_fp {

/* Lock-free once-cache via atomic CAS publish: avoids holding C++ ABI __cxa_guard_acquire across /proc, /sys,
 * registry or disk I/O, and deletes any racing duplicate on CAS failure. */
template <class T, class Fn>
static T cache_once(T *&slot, Fn &&fn)
{
    if (T *p = __atomic_load_n(&slot, __ATOMIC_ACQUIRE)) return *p;
    T val = fn();
    T *n = new (std::nothrow) T(std::move(val));
    if (!n) return val;
    T *expected = nullptr;
    if (!__atomic_compare_exchange_n(&slot, &expected, n, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        delete n;
        return *expected;
    }
    return *n;
}

static std::string fp_root()
{
    /* honoured only with the test hooks on (TITANIA_TEST_HOOKS=1): a shipped run reads the real host */
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        const char *h = getenv("TITANIA_TEST_HOOKS"), *e = getenv("TITANIA_FP_ROOT");
        return std::string(h && *h && strcmp(h, "0") && e ? e : "");
    });
}
std::string host_path(const char *abs) { return fp_root() + abs; }

std::string read_line(const std::string &abs)
{
    tt::KeepErrno ke;
    std::string p = fp_root() + abs;
    FILE *f = fopen(p.c_str(), "re");
    if (!f) return "";
    std::string s;
    (void)tt_getline_str(f, s);
    fclose(f);
    while (!s.empty() && (s.back() == '\n' || s.back() == ' ' || s.back() == '\t')) s.pop_back();
    size_t i = 0; while (i < s.size() && s[i] == ' ') i++;
    return s.substr(i);
}
uint64_t fnv(const std::string &s, uint64_t h)
{
    return tt_fnv1a_64_update(h, s.data(), s.size());
}
std::string hex(uint64_t v, int digits)
{
    char b[32]; snprintf(b, sizeof b, "%0*llX", digits, (unsigned long long)v);
    return std::string(b).substr(0, (size_t)digits);
}

std::string machine_id()
{
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        std::string s = read_line("/etc/machine-id");
        if (s.empty()) s = read_line("/var/lib/dbus/machine-id");
        return s.empty() ? std::string("titania") : s;
    });
}
/* (the formula WMI used since its start: keep it, every serial below depends on it) */
uint64_t machine_hash(const char *salt) { return fnv(machine_id(), fnv(salt)); }

/* A DMI field only when every user may read it (bug: root read product_uuid and the serials, 0400 on most hosts,
 * where a user got the machine-id values: the same machine had two identities). Decided by the mode, never by
 * whether this process could open it. */
std::string dmi(const char *field)
{
    tt::KeepErrno ke;
    std::string p = "/sys/class/dmi/id/" + std::string(field);
    struct stat st;
    if (stat((fp_root() + p).c_str(), &st) || !(st.st_mode & S_IROTH)) return "";
    return read_line(p);
}
std::string serial_or(const char *field, const char *salt)
{
    std::string v = dmi(field);
    if (v.empty() || v == "Default string" || v == "To Be Filled By O.E.M." || v == "None" || v == "0") v = hex(machine_hash(salt), 16);
    return v;
}
std::string system_uuid()
{
    std::string u = dmi("product_uuid");
    if (u.size() == 36) { for (auto &c : u) c = (char)toupper((unsigned char)c); return u; }
    uint64_t a = machine_hash("uuid-a"), b = machine_hash("uuid-b");
    char s[40];
    snprintf(s, sizeof s, "%08X-%04X-%04X-%04X-%012llX", (unsigned)(a >> 32), (unsigned)(a >> 16) & 0xFFFF, ((unsigned)a & 0x0FFF) | 0x4000,
             ((unsigned)(b >> 48) & 0x3FFF) | 0x8000, (unsigned long long)(b & 0xFFFFFFFFFFFFull));
    return s;
}

static std::string trim(std::string s)
{
    while (!s.empty() && (unsigned char)s.back() <= ' ') s.pop_back();
    size_t i = 0; while (i < s.size() && (unsigned char)s[i] <= ' ') i++;
    return s.substr(i);
}
/* udev's file about a disk and which version of it was read ("" for none): udev writes it some time after the kernel's event */
struct udev_file { std::string path, version; };
static std::string version_of(const std::string &path)
{
    struct stat st;
    if (stat(path.c_str(), &st)) return "";
    return std::to_string(st.st_ino) + "." + std::to_string(st.st_mtim.tv_sec) + "." + std::to_string(st.st_mtim.tv_nsec);
}
/* The disk's own serial, wherever Linux shows it to a user: NVMe and some SCSI (device/serial), virtio-blk
 * (serial), the SCSI unit serial page (device/vpd_pg80: SATA through libata), udev's database. Without
 * one (a virtual disk): a value from the machine and the disk's model and size, never from its kernel
 * name, which follows the probe order (bug: "disk" + sda/sdb, so two disks swapped serials when they
 * were found in the other order). */
static std::string disk_model(const std::string &n)
{
    std::string m = read_line("/sys/block/" + n + "/device/model");
    if (m.empty() && !n.compare(0, 6, "mmcblk")) m = read_line("/sys/block/" + n + "/device/name");
    return m;
}
static bool is_mmc_subdev(const char *n)
{
    if (strncmp(n, "mmcblk", 6)) return false;
    const char *p = n + 6;
    if (*p < '0' || *p > '9') return false;
    while (*p >= '0' && *p <= '9') p++;
    return !strncmp(p, "boot", 4) || !strcmp(p, "rpmb");
}
static std::string disk_serial(const std::string &n, udev_file *udev)
{
    tt::KeepErrno ke;
    std::string base = "/sys/block/" + n;
    std::string s = trim(read_line(base + "/device/serial"));
    if (s.empty()) s = trim(read_line(base + "/serial"));
    if (s.empty()) {
        std::string p = fp_root() + base + "/device/vpd_pg80";
        if (FILE *f = fopen(p.c_str(), "rbe")) {
            unsigned char b[260]; size_t got = fread(b, 1, sizeof b, f); fclose(f);
            if (got > 4 && b[1] == 0x80) { size_t len = b[3]; if (len > got - 4) len = got - 4; s = trim(std::string((const char *)b + 4, len)); }
        }
    }
    if (s.empty()) {
        std::string dev = read_line(base + "/dev");   /* "major:minor" */
        if (!dev.empty()) {
            std::string p = fp_root() + "/run/udev/data/b" + dev;
            *udev = { p, version_of(p) };
            if (FILE *f = fopen(p.c_str(), "re")) {
                std::string line;
                while (tt_getline_str(f, line)) if (!line.compare(0, 18, "E:ID_SERIAL_SHORT=")) { s = trim(line.c_str() + 18); break; }
                fclose(f);
            }
        }
    }
    for (auto &c : s) if ((unsigned char)c < ' ' || (unsigned char)c > '~') c = '_';
    if (s.empty()) s = hex(machine_hash(("disk:" + trim(disk_model(n)) + ":" + read_line(base + "/size")).c_str()), 16);
    return s;
}
std::string disk_serial(const std::string &n) { udev_file u; return disk_serial(n, &u); }
/* The disk (kernel name) holding the prefix's drive_c: the mount drive_c is on (/proc/self/mountinfo, the longest
 * mount point above it), its source device, through partitions and device-mapper (LUKS, LVM) to the disk */
static std::string mi_unescape(const std::string &f)
{
    std::string o;
    for (size_t i = 0; i < f.size(); i++)
        if (f[i] == '\\' && i + 3 < f.size() + 0 && isdigit((unsigned char)f[i + 1])) { o += (char)strtol(f.substr(i + 1, 3).c_str(), nullptr, 8); i += 3; }
        else o += f[i];
    return o;
}
static std::string disk_of_block(std::string name)
{
    std::unordered_set<std::string> seen;
    while (!name.empty()) {
        if (seen.find(name) != seen.end()) return name;
        if (!tt::try_hash_insert_probe(seen)) return name;
        seen.insert(name);
        std::string cls = "/sys/class/block/" + name;
        struct stat st;
        if (!stat(host_path((cls + "/partition").c_str()).c_str(), &st)) {   /* a partition: its disk is the parent directory */
            char *rp = realpath(host_path(cls.c_str()).c_str(), nullptr);
            std::string r = rp ? rp : ""; free(rp);
            size_t e = r.rfind('/'); if (e == std::string::npos) return name;
            r.resize(e); size_t b = r.rfind('/');
            return b == std::string::npos ? name : r.substr(b + 1);
        }
        std::string below;
        if (DIR *d = opendir(host_path((cls + "/slaves").c_str()).c_str())) {   /* device-mapper: the first device below */
            while (dirent *e = readdir(d)) if (e->d_name[0] != '.') { below = e->d_name; break; }
            closedir(d);
        }
        if (below.empty()) return name;
        name = std::move(below);
    }
    return name;
}
/* the mount `target` (a host path, symlinks resolved) is on: its source and file system type, from mountinfo
 * (`fake`: TITANIA_FP_ROOT's, for the tests) */
static bool mount_of(const std::string &target, std::string *src, std::string *type, bool fake)
{
    FILE *f = fopen(fake ? host_path("/proc/self/mountinfo").c_str() : "/proc/self/mountinfo", "re");
    if (!f) return false;
    auto nth_field = [](const std::string &s, size_t start, size_t end, int idx, std::string &out) -> bool {
        size_t p = start;
        for (int k = 0; k <= idx; k++) {
            while (p < end && (s[p] == ' ' || s[p] == '\t' || s[p] == '\r' || s[p] == '\n')) p++;
            size_t b = p;
            while (p < end && s[p] != ' ' && s[p] != '\t' && s[p] != '\r' && s[p] != '\n') p++;
            if (b == p) return false;
            if (k == idx) {
                if (!tt::try_str_reset_resize(out, p - b)) return false;
                memcpy(&out[0], s.data() + b, p - b);
                return true;
            }
        }
        return false;
    };
    std::string best_mp, l, mp_raw, fstype, src_raw;
    bool found = false;
    while (tt_getline_str(f, l)) {
        size_t sep = l.find(" - ");
        if (sep == std::string::npos) continue;
        if (!nth_field(l, 0, sep, 4, mp_raw) ||
            !nth_field(l, sep + 3, l.size(), 0, fstype) ||
            !nth_field(l, sep + 3, l.size(), 1, src_raw))
            continue;
        std::string m = mi_unescape(mp_raw);
        bool under = m == "/" || target == m || (!target.compare(0, m.size(), m) && target[m.size()] == '/');
        if (under && m.size() >= best_mp.size()) { best_mp = m; *src = mi_unescape(src_raw); *type = fstype; found = true; }
    }
    fclose(f);
    return found;
}
/* the block device (kernel name) a mount source names: /dev/sda1, /dev/mapper/<name> -> dm-N; "" for none */
static std::string block_of_source(const std::string &src)
{
    if (src.compare(0, 5, "/dev/")) return std::string();
    std::string name = src.substr(src.rfind('/') + 1);
    if (!src.compare(0, 12, "/dev/mapper/")) {   /* a mapper name: the dm-N device with it */
        name.clear();
        if (DIR *d = opendir(host_path("/sys/class/block").c_str())) {
            while (dirent *e = readdir(d))
                if (!strncmp(e->d_name, "dm-", 3) && read_line(std::string("/sys/class/block/") + e->d_name + "/dm/name") == src.substr(12)) { name = e->d_name; break; }
            closedir(d);
        }
    }
    return name;
}
static std::string real(const std::string &p)
{
    char *rp = realpath(p.c_str(), nullptr);
    std::string r = rp ? rp : p; free(rp);
    return r;
}
std::string system_disk()
{
    tt::KeepErrno ke;
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        std::string src, type;
        if (!mount_of(real(std::string(tt_prefix ? tt_prefix : "") + "/drive_c"), &src, &type, true)) return std::string();
        return disk_of_block(block_of_source(src));
    });
}
bool disk_removable(const std::string &n)
{
    tt::KeepErrno ke;
    if (read_line("/sys/block/" + n + "/removable") == "1") return true;
    char *rp = realpath(host_path(("/sys/block/" + n).c_str()).c_str(), nullptr);
    bool usb = rp && strstr(rp, "/usb");
    free(rp);
    return usb;
}
std::string disk_instance(const std::string &n) { return hex(fnv(disk_serial(n), fnv("disk-instance")), 8); }
static void read_medium(disk &d)
{
    std::string base = "/sys/block/" + d.name;
    d.size = (unsigned long long)atoll(read_line(base + "/size").c_str()) * 512;
    d.sector = (unsigned)atoi(read_line(base + "/queue/logical_block_size").c_str());
    if (d.sector < 512 || d.sector > 65536 || (d.sector & (d.sector - 1))) d.sector = 512;
}
/* the last list and the kernel's event number it is from: a disk that comes, goes or changes raises that number */
static pthread_mutex_t kept_lock = PTHREAD_MUTEX_INITIALIZER;
struct KeptDisks {
    uint32_t refs = 1;
    std::string event;
    std::vector<disk> disks;
    std::vector<udev_file> udev;
};
static KeptDisks *kept_state = nullptr;
static void kept_release(KeptDisks *k)
{
    if (k && __atomic_sub_fetch(&k->refs, 1u, __ATOMIC_ACQ_REL) == 0) delete k;
}
static bool kept_disks(const std::string &event, std::vector<disk> &out)
{
    KeptDisks *snap = nullptr;
    {
        tt::SysvScopedLock l(kept_lock);
        if (event.empty() || !kept_state || event != kept_state->event) return false;
        snap = kept_state;
        __atomic_add_fetch(&snap->refs, 1u, __ATOMIC_RELAXED);
    }
    bool ok = !snap->disks.empty();
    for (auto &u : snap->udev) if (ok && version_of(u.path) != u.version) { ok = false; break; }
    if (ok) {
        for (auto &d : snap->disks) if (d.removable || !d.size) {   /* a size that was 0 changes without an event */
            disk now = d;
            read_medium(now);
            if (now.size != d.size || now.sector != d.sector) { ok = false; break; }
        }
    }
    if (ok) out = snap->disks;
    kept_release(snap);
    return ok;
}
/* The physical disks in PHYSICALDRIVE order (programs read drive 0's serial): the disk drive_c is on, then fixed
 * disks, then removable and USB ones, each by serial (bug: by kernel name, so a USB stick probed as sda became
 * drive 0 and nvme0n1/nvme1n1 could swap between boots). One list for WMI and \\.\PhysicalDriveN. */
std::vector<disk> physical_disks()
{
    tt::KeepErrno ke;
    const std::string event = read_line("/sys/kernel/uevent_seqnum");   /* (before the list; "" in some sandboxes: nothing is kept) */
    std::vector<disk> out;
    if (kept_disks(event, out)) return out;
    out.clear();
    __atomic_fetch_add(&tt_drive_lists, 1, __ATOMIC_RELAXED);
    std::vector<std::string> names;
    if (DIR *d = opendir(host_path("/sys/block").c_str())) {
        while (dirent *e = readdir(d)) {
            const char *n = e->d_name;   /* first: what is no disk need not be asked for its serial */
            if (n[0] == '.' || !strncmp(n, "loop", 4) || !strncmp(n, "ram", 3) || !strncmp(n, "zram", 4) || !strncmp(n, "dm", 2) ||
                !strncmp(n, "sr", 2) || !strncmp(n, "md", 2) || !strncmp(n, "nbd", 3) || is_mmc_subdev(n)) continue;
            names.push_back(n);
        }
        closedir(d);
    }
    std::string sys = system_disk();
    struct dk { int rank; std::string serial, name; udev_file udev; };
    std::vector<dk> keyed;
    for (auto &n : names) {
        dk k{ n == sys ? 0 : disk_removable(n) ? 2 : 1, "", n, {} };
        k.serial = disk_serial(n, &k.udev);
        keyed.push_back(k);
    }
    std::sort(keyed.begin(), keyed.end(), [](const dk &a, const dk &b) { return a.rank != b.rank ? a.rank < b.rank : a.serial != b.serial ? a.serial < b.serial : a.name < b.name; });
    std::vector<udev_file> udev;
    std::vector<std::string> keys, inst;   /* each disk's token and device instance path (sync_disk_table) */
    for (auto &k : keyed) {
        const std::string &n = k.name;
        std::string base = "/sys/block/" + n;
        disk d;
        d.model = disk_model(n);
        if (d.model.empty()) continue;   /* not a real disk */
        d.name = n;
        d.serial = k.serial;
        d.nvme = !n.compare(0, 4, "nvme");
        d.firmware = trim(read_line(base + (d.nvme ? "/device/firmware_rev" : "/device/rev")));
        if (d.firmware.empty()) d.firmware = trim(read_line(base + "/device/firmware_rev"));
        d.vendor = d.nvme ? "NVMe" : trim(read_line(base + "/device/vendor"));
        if (d.vendor == "ATA") d.vendor.clear();   /* Windows names no vendor for an ATA disk */
        if (!k.udev.path.empty()) udev.push_back(k.udev);
        read_medium(d);
        d.removable = read_line(base + "/removable") == "1";
        char *rp = realpath(host_path(base.c_str()).c_str(), nullptr);
        std::string path = rp ? rp : ""; free(rp);
        if (!fp_root().empty() && !path.compare(0, fp_root().size(), fp_root())) path.erase(0, fp_root().size());
        d.bus = path.find("/usb") != std::string::npos ? 7 /* BusTypeUsb */ : d.nvme ? 17 /* BusTypeNvme */ :
                path.find("/ata") != std::string::npos ? 11 /* BusTypeSata */ : !n.compare(0, 6, "mmcblk") ? 12 /* BusTypeSd */ : 1 /* BusTypeScsi */;
        out.push_back(d);
        /* the disk instance: a removable disk's device path (a new medium in a card reader is the same disk, as on
         * Windows; a USB re-plug gets a new SCSI host), else the kernel's diskseq (unique per disk per boot, 5.15+) */
        std::string seq = trim(read_line(base + "/diskseq"));
        keys.push_back(d.removable ? "dev:" + path : !seq.empty() ? "seq:" + seq : "id:" + n + ":" + d.serial);
        inst.push_back(std::string(d.nvme ? "SCSI\\Disk&Ven_NVMe&Prod_" : "SCSI\\Disk&Ven_&Prod_") + d.model + "\\" + hex(fnv(d.serial, fnv("disk-instance")), 8));
    }
    /* the numbers: one table for the session (bug: the list index, so a disk plugged in while a program ran re-pointed
     * the PhysicalDriveN it had cached at another disk) */
    std::vector<int> num; std::vector<unsigned> arr;
    bool shared = sync_disk_table(keys, inst, num, arr);
    for (size_t i = 0; i < out.size(); i++) { out[i].number = shared ? num[i] : (int)i; out[i].arrival = shared ? arr[i] : (unsigned)i; }
    std::sort(out.begin(), out.end(), [](const disk &a, const disk &b) { return a.number < b.number; });
    if (!event.empty() && shared && read_line("/sys/kernel/uevent_seqnum") == event) {   /* (also: descriptors had not run out) */
        KeptDisks *next = new (std::nothrow) KeptDisks;
        if (next && tt::try_str_reserve(next->event, event.size()) &&
            tt::try_vec_grow(next->disks, out.size())) {
            next->event = event;
            next->disks = out;
            next->udev = std::move(udev);
            KeptDisks *old = nullptr;
            {
                tt::SysvScopedLock l(kept_lock);
                old = kept_state;
                kept_state = next;
            }
            kept_release(old);
        } else {
            delete next;
        }
    }
    return out;
}
int volume_extent(const std::string &unix_path, unsigned long long *start, unsigned long long *len, unsigned *partno)
{
    tt::KeepErrno ke;
    *start = *len = 0; *partno = 0;
    std::string src, type;
    if (!mount_of(real(unix_path), &src, &type, true)) return -1;
    std::string blk = block_of_source(src);
    if (blk.empty()) return -1;
    std::string disk_name = disk_of_block(blk);
    std::vector<disk> disks = physical_disks();
    int idx = -1;
    for (auto &dk : disks) if (dk.name == disk_name) idx = dk.number;
    if (idx < 0) return -1;
    /* the partition: the device itself, or the first one below a device-mapper device (LUKS, LVM) */
    std::string part = blk;
    for (int depth = 0; depth < 8 && !part.compare(0, 3, "dm-"); depth++) {
        std::string below;
        if (DIR *d = opendir(host_path(("/sys/class/block/" + part + "/slaves").c_str()).c_str())) {
            while (dirent *e = readdir(d)) if (e->d_name[0] != '.') { below = e->d_name; break; }
            closedir(d);
        }
        if (below.empty()) break;
        part = below;
    }
    std::string cls = "/sys/class/block/" + part;
    if (part != disk_name) {
        *start = (unsigned long long)atoll(read_line(cls + "/start").c_str()) * 512;
        *partno = (unsigned)atoi(read_line(cls + "/partition").c_str());
    }
    *len = (unsigned long long)atoll(read_line(cls + "/size").c_str()) * 512;
    return idx;
}
std::string cpu_identifier()
{
    unsigned a = 0, b = 0, c = 0, d = 0;
    __get_cpuid(0, &a, &b, &c, &d);
    char v[13]; memcpy(v, &b, 4); memcpy(v + 4, &d, 4); memcpy(v + 8, &c, 4); v[12] = 0;
    bool amd = !strcmp(v, "AuthenticAMD") || !strcmp(v, "HygonGenuine");
    __get_cpuid(1, &a, &b, &c, &d);
    return std::string(amd ? "AMD64 Family " : "Intel64 Family ") + std::to_string(((a >> 8) & 0xF) + ((a >> 20) & 0xFF)) + " Model " +
           std::to_string(((a >> 4) & 0xF) | ((a >> 12) & 0xF0)) + " Stepping " + std::to_string(a & 0xF);
}
static std::string reg_sz(const char16_t *key, const char16_t *value);
std::string cpu_brand()
{
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        unsigned r[12] = {};
        if (__get_cpuid_max(0x80000000, nullptr) < 0x80000004) return std::string();
        for (unsigned i = 0; i < 3; i++) __get_cpuid(0x80000002 + i, &r[i * 4], &r[i * 4 + 1], &r[i * 4 + 2], &r[i * 4 + 3]);
        return trim(std::string((const char *)r, strnlen((const char *)r, 48)));
    });
}
/* The CPU's nominal clock as the host shows it now (registry ~MHz, WMI MaxClockSpeed/CurrentClockSpeed, SMBIOS type 4
 * use the persisted cpu_mhz), stable across starts and the boost setting (bug: ~MHz was /proc/cpuinfo's current clock,
 * a new value every start, and WMI's cpuinfo_max_freq moves with the boost switch under amd-pstate): intel_pstate's
 * base_frequency, ACPI CPPC's nominal_freq, CPUID 0x16's base frequency, the brand string's "@ 3.60GHz", cpufreq's
 * maximum; without cpufreq (a VM) the fixed clock /proc/cpuinfo shows, to 10 MHz. */
unsigned cpu_mhz_host()
{
    tt::KeepErrno ke;
    static unsigned *slot = nullptr;
    return cache_once(slot, [] {
        long long v = atoll(read_line("/sys/devices/system/cpu/cpu0/cpufreq/base_frequency").c_str());
        if (v > 0) return (unsigned)(v / 1000);
        v = atoll(read_line("/sys/devices/system/cpu/cpu0/acpi_cppc/nominal_freq").c_str());
        if (v > 0) return (unsigned)v;
        unsigned a = 0, b = 0, c = 0, d = 0;
        if (__get_cpuid_max(0, nullptr) >= 0x16 && fp_root().empty()) { __get_cpuid(0x16, &a, &b, &c, &d); if (a & 0xFFFF) return a & 0xFFFF; }
        unsigned r[12] = {};
        if (__get_cpuid_max(0x80000000, nullptr) >= 0x80000004 && fp_root().empty()) {
            for (unsigned i = 0; i < 3; i++) __get_cpuid(0x80000002 + i, &r[i * 4], &r[i * 4 + 1], &r[i * 4 + 2], &r[i * 4 + 3]);
            std::string brand((const char *)r, 48); brand = brand.c_str();
            size_t at = brand.find('@');
            double f = 0; char unit[4] = "";
            if (at != std::string::npos && sscanf(brand.c_str() + at + 1, "%lf%3s", &f, unit) == 2 && f > 0)
                return (unsigned)(!strncasecmp(unit, "GHz", 3) ? f * 1000 + 0.5 : f + 0.5);
        }
        v = atoll(read_line("/sys/devices/system/cpu/cpu0/cpufreq/cpuinfo_max_freq").c_str());
        if (v > 0) return (unsigned)(v / 1000);
        if (FILE *f = fopen(host_path("/proc/cpuinfo").c_str(), "re")) {
            std::string l; double m = 0;
            while (tt_getline_str(f, l)) if (!strncmp(l.c_str(), "cpu MHz", 7)) { const char *c2 = strchr(l.c_str(), ':'); if (c2) m = atof(c2 + 1); break; }
            fclose(f);
            if (m > 0) return (unsigned)((m + 5) / 10) * 10;
        }
        return 3000u;
    });
}
/* The reported nominal clock: cpu_mhz_host() at the prefix's first start on this CPU, persisted with the CPU's brand
 * string in Titania's private registry data (registry.cpp seed_identity, PRIVATE_KEY\Cpu; HARDWARE ~MHz reads the same value), so a cTDP or
 * Intel SST level, a cpufreq driver switch or a BIOS CPPC toggle, which move base_frequency/nominal_freq or the
 * source used, never moves it (review 136 X5); another CPU (a new brand string) is measured again. */
unsigned cpu_mhz()
{
    static unsigned *slot = nullptr;
    return cache_once(slot, [] {
        std::string brand; uint32_t d = 0;
        if (tt_reg_private_get(u"Cpu", u"Brand", nullptr, &brand) && brand == cpu_brand() && tt_reg_private_get(u"Cpu", u"MHz", &d, nullptr) && d)
            return (unsigned)d;
        return cpu_mhz_host();
    });
}
/* stable per interface name (iphlpapi's formula since its start) */
void adapter_guid(const std::string &name, void *out)
{
    uint8_t h[32];
    std::string s = "titania-netif:" + machine_id() + ":" + name;   /* the machine's own (was the name only: the same on every host) */
    tt_sha256(s.data(), s.size(), h);
    h[7] = (uint8_t)((h[7] & 0x0F) | 0x50);   /* Data3's high nibble: version 5 */
    h[8] = (uint8_t)((h[8] & 0x3F) | 0x80);   /* variant */
    memcpy(out, h, 16);
}
std::string guid_string(const void *g16)
{
    uint8_t raw[16];
    memcpy(raw, g16, 16);
    return tt_guid_format_a(raw, true, true);
}

/* (security.cpp's formula since its start: three FNV-1a rounds over the machine id) */
uint32_t sid_part(int i)
{
    struct parts { uint32_t v[3]; };
    static parts *slot = nullptr;
    return cache_once(slot, [] {
        parts r;
        uint64_t h = TT_FNV1A_64_LEGACY_OFFSET; /* persisted machine SID formula; keep legacy offset */
        for (int k = 0; k < 3; k++) { h = fnv(machine_id(), h); h = (h ^ (uint64_t)k) * TT_FNV1A_64_PRIME; r.v[k] = (uint32_t)(h >> 16) | 0x10000000u; }
        return r;
    }).v[i];
}
void user_sid_bytes(uint8_t out[28])
{
    static const uint8_t hdr[8] = { 1, 5, 0, 0, 0, 0, 0, 5 };   /* rev 1, 5 subauths, SECURITY_NT_AUTHORITY */
    uint32_t sub[5] = { 21u, sid_part(0), sid_part(1), sid_part(2), 1000u };
    memcpy(out, hdr, 8);
    memcpy(out + 8, sub, sizeof sub);
}
std::string user_sid_string()
{
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        char b[64];
        snprintf(b, sizeof b, "S-1-5-21-%u-%u-%u-1000", sid_part(0), sid_part(1), sid_part(2));
        return std::string(b);
    });
}
/* (WMI's Win32_OperatingSystem SerialNumber formula since its start) */
std::string product_id()
{
    return "00330-80000-" + std::to_string(10000 + machine_hash("os") % 90000) + "-AA" + std::to_string(100 + machine_hash("os2") % 900);
}
/* The NetBIOS name Windows would have: the host name up to its first dot, upper case, letters, digits and
 * '-' only, at most 15 characters. A host without a real name (empty, "localhost") gets Windows'
 * own pattern, DESKTOP- and seven characters, from the machine id. */
static std::string host_label()
{
    tt::KeepErrno ke;
    std::string h = read_line("/proc/sys/kernel/hostname");
    if (h.empty() && fp_root().empty()) { char b[256] = ""; gethostname(b, sizeof b - 1); h = b; }
    size_t dot = h.find('.'); if (dot != std::string::npos) h.resize(dot);
    return h;
}
std::string host_computer_name()
{
    std::string h = host_label();
    std::string out;
    for (char c : h) { if (out.size() == 15) break; out += isalnum((unsigned char)c) ? (char)toupper((unsigned char)c) : '-'; }
    while (!out.empty() && out.back() == '-') out.pop_back();
    if (out.empty() || out == "LOCALHOST" || out == "-") out = "DESKTOP-" + hex(machine_hash("computer-name"), 7);
    return out;
}

/* ---- the prefix's values, through the registry: its 64-bit view, also from a 32-bit process (bug: a 32-bit
 * process read the redirected Wow6432Node\Microsoft\Cryptography, which has no MachineGuid on Windows either,
 * and its C: serial differed from a 64-bit process's) */
static std::string reg_sz(const char16_t *key, const char16_t *value)
{
    WCHAR buf[128]; DWORD n = sizeof buf;
    if (tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, key, value,
                                  0x2 | 0x10000 /* RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY: a 32-bit process too */,
                                  nullptr, buf, &n)) return "";
    tt::U8 u(buf);
    return u.c_str() ? std::string(u.c_str()) : std::string();
}
/* The DNS host name: the host's label in its own case, letters, digits and '-' (63 at most); without a real
 * name the NetBIOS name */
std::string host_dns_name()
{
    std::string h = host_label(), out;
    for (char c : h) { if (out.size() == 63) break; out += isalnum((unsigned char)c) ? c : '-'; }
    while (!out.empty() && out.back() == '-') out.pop_back();
    std::string up = out; for (auto &c : up) c = (char)toupper((unsigned char)c);
    if (out.empty() || up == "LOCALHOST") out = host_computer_name();
    return out;
}
std::string dns_host_name()
{
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        std::string s = reg_sz(u"System\\CurrentControlSet\\Services\\Tcpip\\Parameters", u"Hostname");
        return s.empty() ? host_dns_name() : s;
    });
}
/* the adapter's burned-in address (ETHTOOL_GPERMADDR, no privilege needed); false: none (virtual) or unknown */
bool permanent_mac(const std::string &ifname, unsigned char out[8], unsigned *len)
{
    tt::KeepErrno ke;
    if (!fp_root().empty() || ifname.size() >= IFNAMSIZ) return false;
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return false;
    alignas(8) unsigned char raw[sizeof(struct ethtool_perm_addr) + 32] = {};
    struct ethtool_perm_addr &h = *(struct ethtool_perm_addr *)raw;
    h.cmd = ETHTOOL_GPERMADDR; h.size = 32;
    struct ifreq ifr = {};
    memcpy(ifr.ifr_name, ifname.c_str(), ifname.size());
    ifr.ifr_data = (char *)raw;
    bool ok = !ioctl(fd, SIOCETHTOOL, &ifr) && h.size >= 6 && h.size <= 8;
    close(fd);
    const unsigned char *data = raw + sizeof(struct ethtool_perm_addr);
    if (ok) { bool zero = true; for (unsigned i = 0; i < h.size; i++) if (data[i]) zero = false; ok = !zero; }
    if (ok) { memcpy(out, data, h.size); *len = h.size; }
    return ok;
}
std::string computer_name()
{
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        std::string s = reg_sz(u"System\\CurrentControlSet\\Control\\ComputerName\\ComputerName", u"ComputerName");
        return s.empty() ? host_computer_name() : s;
    });
}
std::string dns_domain()
{
    static std::string *slot = nullptr;
    return cache_once(slot, [] {
        return reg_sz(u"System\\CurrentControlSet\\Services\\Tcpip\\Parameters", u"Domain");
    });
}
std::string machine_guid() { return reg_sz(u"Software\\Microsoft\\Cryptography", u"MachineGuid"); }

/* Volume serials (docs/arch/identity.md). C: (the prefix's drive_c) is formatted with the install: a serial
 * from the prefix's MachineGuid, persisted in Titania's private registry data (Volumes) "C:" on first use (so a tool that
 * edits MachineGuid later does not move it). Another volume's source depends on its file system, never on
 * what this process can see of /dev (bug: /dev/disk/by-uuid first, which bwrap --dev and Flatpak hide, so a
 * volume had one serial inside a sandbox and another outside):
 *  - ext2/3/4, btrfs, ntfs3, ZFS, bcachefs, erofs with a UUID: statfs' f_fsid, which these build from the file
 *    system's UUID, serial or persisted id (Linux fs/{ext4,btrfs,ntfs3,erofs,bcachefs}/super.c, ZFS's
 *    ds_fsid_guid), the same at every mount and boot; ntfs3's is the NTFS serial itself, btrfs' differs per
 *    subvolume. erofs without a UUID reports the device number (or 0): not stable (review 136 R5);
 *  - a file system that tells its UUID through FS_IOC_GETFSUUID (Linux 6.5+: FAT, whose 4 bytes are the volume
 *    serial itself, f2fs, xfs, ...), or FAT_IOCTL_GET_VOLUME_ID: that, from the open volume;
 *  - anything else (exfat, tmpfs, overlay, network, FUSE): a drive's root volume persisted in
 *    the private Volumes data on first use, from the file system UUID where it is visible (by-uuid or
 *    udev ID_FS_UUID) else random, as a format makes one. Keyed by the drive letter, the type and, for a
 *    block-device file system, the device's sysfs identity (block_identity: disk serial + partition start,
 *    dm/md uuid, loop backing file + offset; only without one the file system's size from the drive's root),
 *    else the mount source (bugs: the size for all, which floats on NFS, FUSE and tmpfs, so those got a new
 *    serial again and again; then the size for block devices, which moves with resize2fs and, in an ext4/xfs
 *    project directory, is the quota's); a volume no drive letter shows: a hash of the machine and that key.
 * Never the device number itself (bug: st_dev, which follows the probe order; GetVolumeInformation said
 * 0x48434C4E for every volume of every machine). */
static uint32_t fold(uint64_t h) { return (uint32_t)(h ^ (h >> 32)); }
static uint32_t serial_from_uuid(const std::string &u)
{
    unsigned a, b; char tail;
    if (u.size() == 9 && sscanf(u.c_str(), "%4x-%4x%c", &a, &b, &tail) == 2) return a << 16 | b;
    if (u.size() == 16 && strspn(u.c_str(), "0123456789abcdefABCDEF") == 16) return (uint32_t)strtoul(u.c_str() + 8, nullptr, 16);
    std::string l = u; for (auto &c : l) c = (char)tolower((unsigned char)c);
    return fold(fnv(l, fnv("volume-uuid")));
}
/* the UUID of the block device `dev`: udev's links or its database (either may be missing in a sandbox) */
static bool fs_uuid(dev_t dev, std::string *out)
{
    if (DIR *d = opendir(host_path("/dev/disk/by-uuid").c_str())) {
        bool found = false;
        while (dirent *e = readdir(d)) {
            if (e->d_name[0] == '.') continue;
            struct stat st;
            if (!stat((host_path("/dev/disk/by-uuid/") + e->d_name).c_str(), &st) && S_ISBLK(st.st_mode) && st.st_rdev == dev) { *out = e->d_name; found = true; break; }
        }
        closedir(d);
        if (found) return true;
    }
    char p[64]; snprintf(p, sizeof p, "/run/udev/data/b%u:%u", major(dev), minor(dev));
    if (FILE *f = fopen(host_path(p).c_str(), "re")) {
        std::string line; bool found = false;
        while (tt_getline_str(f, line)) if (!line.compare(0, 13, "E:ID_FS_UUID=")) { *out = trim(line.c_str() + 13); found = !out->empty(); break; }
        fclose(f);
        if (found) return true;
    }
    return false;
}
static bool fsid_stable(unsigned long type)
{
    switch (type) {
    case 0xEF53: case 0x9123683E: case 0x7366746E: case 0x2FC12FC1: case 0xCA451A4E: return true;   /* ext2/3/4, btrfs, ntfs3, ZFS, bcachefs */
    }
    return false;
}
/* the serials handed out, per volume: Titania's private registry data (registry.cpp PRIVATE_KEY\Volumes, which programs
 * cannot open; bug: HKLM\Software\Titania\Volumes) */
static bool vol_get(const std::u16string &name, uint32_t *v) { return tt_reg_private_get(u"Volumes", name.c_str(), v, nullptr); }
/* stores v unless another process stored one first; returns what is stored */
static uint32_t vol_put(const std::u16string &name, uint32_t v) { return tt_reg_private_dword_once(u"Volumes", name.c_str(), v); }
static dev_t c_dev()
{
    static dev_t *slot = nullptr;
    return cache_once(slot, [] {
        struct stat st;
        std::string p = std::string(tt_prefix ? tt_prefix : "") + "/drive_c";
        return stat(p.c_str(), &st) ? (dev_t)-1 : st.st_dev;
    });
}
static uint32_t c_serial()
{
    static uint32_t *slot = nullptr;
    return cache_once(slot, [] {
        uint32_t v;
        if (vol_get(u"C:", &v)) return v;
        std::string g = machine_guid();
        for (auto &c : g) c = (char)tolower((unsigned char)c);
        v = fold(fnv(g.empty() ? std::string(tt_prefix ? tt_prefix : "") : g, fnv("volume-c")));
        return g.empty() ? v : vol_put(u"C:", v);
    });
}
/* the drive letter whose root is on `dev` (the first; '?' for none) */
static char drive_of(dev_t dev)
{
    const uint32_t links = tt_prefix ? tt_drive_links() : 0;
    for (char l = 'a'; l <= 'z'; l++) {
        if (!(links >> (l - 'a') & 1)) continue;
        if (l == 'z' && tt_no_z_drive()) continue;
        char p[16]; snprintf(p, sizeof p, "/dosdevices/%c:", l);
        struct stat st;
        if (!stat((std::string(tt_prefix ? tt_prefix : "") + p).c_str(), &st) && st.st_dev == dev) return (char)(l - 32);
    }
    return '?';
}
/* erofs: f_fsid is the UUID's, or with a null UUID the device number (new_encode_dev) or 0 (a file-backed mount) */
static bool erofs_has_uuid(const struct statfs &fs, dev_t dev)
{
    uint32_t lo = (uint32_t)fs.f_fsid.__val[0], hi = (uint32_t)fs.f_fsid.__val[1];
    uint64_t enc = (uint64_t)((minor(dev) & 0xff) | (major(dev) << 8) | ((minor(dev) & ~0xffu) << 12));
    return (lo || hi) && !(lo == (uint32_t)enc && hi == (uint32_t)(enc >> 32));
}
/* the file system's own UUID or serial from the open volume (no /dev needed). Only on a regular file or a directory:
 * never an ioctl on, or a reopen of, a device node, FIFO or socket (bug, review 136 L3: an O_PATH handle to a devpts,
 * procfs or sysfs node was reopened O_RDONLY) */
static bool fs_ioctl_serial(int fd, const char *path, uint32_t *out)
{
    tt::KeepErrno ke;
    struct stat st;
    if (fd >= 0 ? fstat(fd, &st) : !path || stat(path, &st)) return false;
    if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return false;
    int own = -1;
    if (fd < 0 || fcntl(fd, F_GETFL) < 0 || (fcntl(fd, F_GETFL) & O_PATH)) {
        if (!path) return false;
        own = fd = tt_open_eintr(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK | O_NOCTTY);
        if (fd < 0) return false;
        if (fstat(fd, &st) || (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode))) { close(fd); return false; }   /* swapped meanwhile */
    }
    bool ok = false;
    struct { uint8_t len; uint8_t uuid[16]; } u = {};
    if (!ioctl(fd, FS_IOC_GETFSUUID, &u) && (u.len == 4 || u.len == 16)) {
        if (u.len == 4) { uint32_t v; memcpy(&v, u.uuid, 4); *out = v; }   /* FAT: the volume id, little-endian */
        else {
            char t[40]; const uint8_t *b = u.uuid;
            snprintf(t, sizeof t, "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x", b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
                     b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
            *out = serial_from_uuid(t);   /* as from by-uuid */
        }
        ok = true;
    } else {
        __u32 id = 0;
        if (!ioctl(fd, FAT_IOCTL_GET_VOLUME_ID, &id)) { *out = id; ok = true; }
    }
    if (own >= 0) close(own);
    return ok;
}
/* What identifies the block device `dev` across boots and growth, from sysfs (which sandboxes show; review 136 X3): a
 * partition: its disk's serial and its start; device-mapper (LVM, LUKS): its uuid, else its name; md RAID: its array
 * uuid; a loop device: its backing file and offset; a whole disk: its serial. "" when sysfs tells none of these. */
static std::string block_identity(dev_t dev)
{
    char p[64]; snprintf(p, sizeof p, "/sys/dev/block/%u:%u", major(dev), minor(dev));
    char *rp = realpath(host_path(p).c_str(), nullptr);
    if (!rp) return std::string();
    std::string at = rp; free(rp);
    if (!fp_root().empty() && !at.compare(0, fp_root().size(), fp_root())) at.erase(0, fp_root().size());
    size_t sl = at.rfind('/');
    if (sl == std::string::npos) return std::string();
    std::string name = at.substr(sl + 1), parent = at.substr(0, sl);
    struct stat st;
    if (!stat(host_path((at + "/partition").c_str()).c_str(), &st)) {
        std::string disk = parent.substr(parent.rfind('/') + 1), start = read_line(at + "/start");
        if (!disk.empty() && !start.empty()) return "part:" + disk_serial(disk) + ":" + start;
        return std::string();
    }
    if (!name.compare(0, 3, "dm-")) {
        std::string u = read_line(at + "/dm/uuid");
        if (!u.empty()) return "dm:" + u;
        u = read_line(at + "/dm/name");
        return u.empty() ? std::string() : "dmname:" + u;
    }
    if (!name.compare(0, 2, "md")) { std::string u = read_line(at + "/md/uuid"); return u.empty() ? std::string() : "md:" + u; }
    if (!name.compare(0, 4, "loop")) {
        std::string f = read_line(at + "/loop/backing_file");
        return f.empty() ? std::string() : "loop:" + f + ":" + read_line(at + "/loop/offset");
    }
    if (!stat(host_path(("/sys/block/" + name + "/device").c_str()).c_str(), &st)) return "disk:" + disk_serial(name);
    return std::string();
}
/* tests (TITANIA_TEST_HOOKS): TITANIA_FP_VOLDEV=major:minor makes a volume that has no file system id that block
 * device, to pin the persisted key's choice on a fake /sys (tests/fingerprint.sh) */
static bool test_voldev(dev_t *dev)
{
    static long long *slot = nullptr;
    long long d = cache_once(slot, [] {
        const char *e = getenv("TITANIA_FP_VOLDEV");
        unsigned ma, mi;
        return !fp_root().empty() && e && sscanf(e, "%u:%u", &ma, &mi) == 2 ? (long long)makedev(ma, mi) : -1ll;
    });
    if (d < 0) return false;
    *dev = (dev_t)d;
    return true;
}
static uint32_t compute_serial(dev_t dev, int fd, const char *path)
{
    struct statfs fs;
    if (fd >= 0 ? fstatfs(fd, &fs) : !path || statfs(path, &fs)) return (uint32_t)(dev ^ (dev >> 32));
    unsigned long type = (unsigned long)fs.f_type & 0xFFFFFFFFul;
    char key[300], letter = drive_of(dev);
    dev_t bdev = dev;
    bool forced = test_voldev(&bdev);
    if (forced) type = 0x2011BAB0;   /* exfat: none of the file system id branches */
    if (fsid_stable(type) || (type == 0xE0F5E1E2 /* erofs */ && erofs_has_uuid(fs, dev))) {
        if (type == 0x7366746E) return (uint32_t)fs.f_fsid.__val[0];   /* ntfs3: the NTFS serial's low half, as Windows */
        return fold(fnv(std::string((const char *)&fs.f_fsid, sizeof fs.f_fsid), fnv("volume-fsid")));
    }
    uint32_t v;
    /* only a file system on a block device (FAT, f2fs, xfs, ...): never proc, sysfs, devpts, tmpfs, overlay or FUSE nodes */
    if (!forced && major(dev) && fs_ioctl_serial(fd, path, &v)) return v;
    /* the asking handle cannot take the ioctl (an attributes-only O_PATH handle on an unreadable file, no path): the
     * drive's root, the same file system, so the serial never depends on which API asked first (bug, review 136 F2:
     * GetFileInformationByHandle stored a random serial where GetVolumeInformation used the ioctl's) */
    if (!forced && major(dev) && letter != '?') {
        char r[16]; snprintf(r, sizeof r, "/dosdevices/%c:", letter + 32);
        if (fs_ioctl_serial(-1, (std::string(tt_prefix ? tt_prefix : "") + r).c_str(), &v)) return v;
    }
    if (major(bdev)) {
        std::string id = block_identity(bdev);
        if (!id.empty()) snprintf(key, sizeof key, "%c:%08lX:%.260s", letter, type, id.c_str());
        else {   /* last resort: the file system's size, from the drive's root (bug, review 136 X3: the asking file's
                  * statfs, which is the project quota's for a file in an ext4/xfs project directory) */
            struct statfs rfs = fs;
            if (letter != '?') { char r[16]; snprintf(r, sizeof r, "/dosdevices/%c:", letter + 32); statfs((std::string(tt_prefix ? tt_prefix : "") + r).c_str(), &rfs); }
            snprintf(key, sizeof key, "%c:%08lX:%llu:%llu", letter, type, (unsigned long long)rfs.f_blocks, (unsigned long long)rfs.f_bsize);
        }
    } else {   /* no block device: the size floats (NFS, FUSE, tmpfs); the mount source does not */
        std::string src, t, at = path ? std::string(path) : std::string();
        if (fd >= 0) {
            char l[64];
            std::string b;
            snprintf(l, sizeof l, "/proc/self/fd/%d", fd);
            if (tt_readlink_str(l, b)) at = std::move(b);
        }
        if (!at.empty()) mount_of(real(at), &src, &t, false);
        snprintf(key, sizeof key, "%c:%08lX:%.200s", letter, type, src.c_str());
    }
    if (letter == '?') return fold(fnv(key, fnv(machine_id())));   /* no drive's root: nothing a program lists, not persisted */
    std::u16string name; for (const char *c = key; *c; c++) name += (char16_t)(unsigned char)*c;
    if (vol_get(name, &v)) return v;
    std::string uuid;
    if (major(bdev) && fs_uuid(bdev, &uuid)) v = serial_from_uuid(uuid);
    else if (!tt_getrandom_full(&v, sizeof v, 0)) v = fold(fnv(key, fnv(machine_id())));
    return vol_put(name, v);
}
/* ---- volume GUIDs: HKLM\SYSTEM\MountedDevices, as Windows keeps them: "\DosDevices\X:" and "\??\Volume{guid}" with
 * the same data. Ours: "DMIO:ID:" and 16 bytes (Windows' GPT form), the bytes being the volume GUID; random at
 * the drive's first use, so no two prefixes share one (bug: Volume{7174616e-6961-40xx-8000-...}, the same on
 * every machine) */
#define MDKEY u"SYSTEM\\MountedDevices"
std::string new_mounted_device()
{
    uint8_t g[16];
    if (!tt_getrandom_full(g, sizeof g, 0)) {
        uint64_t a = fnv(std::to_string(time(nullptr)) + std::to_string(getpid()), machine_hash("volume-guid")), b = fnv("b", a);
        memcpy(g, &a, 8); memcpy(g + 8, &b, 8);
    }
    g[7] = (uint8_t)((g[7] & 0x0F) | 0x40);   /* Data3's high nibble: version 4 */
    g[8] = (uint8_t)((g[8] & 0x3F) | 0x80);
    return std::string("DMIO:ID:") + std::string((const char *)g, 16);
}
static std::string md_get(const std::u16string &name)
{
    uint8_t buf[512]; DWORD n = sizeof buf;
    if (tt_reg_internal_get_value((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, MDKEY, name.c_str(),
                                  0x8 | 0x10000 /* REG_BINARY, 64-bit view */, nullptr, buf, &n)) return "";
    return std::string((const char *)buf, n);
}
static std::u16string dos_name(char l) { std::u16string n = u"\\DosDevices\\"; n += (char16_t)l; n += u':'; return n; }
static std::string lower_guid(const uint8_t *g) { std::string s = guid_string(g); for (auto &c : s) c = (char)tolower((unsigned char)c); return s; }
/* the GUID the drive's data names: our own form carries it; another (a Windows MBR entry) is found by its
 * "\??\Volume{...}" value with the same data */
static std::string guid_of_data(const std::string &data)
{
    if (data.size() == 24 && !data.compare(0, 8, "DMIO:ID:")) return lower_guid((const uint8_t *)data.data() + 8);
    std::vector<tt_reg_item> items;
    if (tt_reg_internal_list_values((HANDLE)(ULONG_PTR)0x80000002 /* HKLM */, MDKEY, 0x100 /* KEY_WOW64_64KEY */, items)) return "";
    for (const auto &it : items) {
        if (it.name.size() == 48 && it.name.compare(0, 11, u"\\??\\Volume{") == 0 && it.name[47] == u'}' &&
            it.data.size() == data.size() && !memcmp(it.data.data(), data.data(), data.size())) {
            tt::U8 u((const WCHAR *)it.name.c_str() + 10);
            if (!u.c_str()) return "";
            std::string found = u.c_str();
            for (auto &c : found) c = (char)tolower((unsigned char)c);
            return found;
        }
    }
    return "";
}
static pthread_mutex_t guid_lock = PTHREAD_MUTEX_INITIALIZER;
static std::string guid_cache[26];   /* (guid_lock) */
std::string volume_guid(char letter)
{
    letter = (char)toupper((unsigned char)letter);
    if (letter < 'A' || letter > 'Z') return "";
    {
        tt::SysvScopedLock l(guid_lock);
        if (!guid_cache[letter - 'A'].empty()) return guid_cache[letter - 'A'];
    }
    std::string g = guid_of_data(md_get(dos_name(letter)));
    if (g.empty()) {   /* a drive added since the prefix was seeded (registry.cpp seed_mounted_devices): created once, under the
                        * registry's lock, so racing processes agree on it */
        g = guid_of_data(claim_mounted_device(letter, new_mounted_device()));
        if (g.empty()) { static bool logged; if (!logged) { logged = true; tt_log("titania: cannot store volume GUIDs in HKLM\\SYSTEM\\MountedDevices\n"); } return ""; }
    }
    tt::SysvScopedLock l(guid_lock);
    if (guid_cache[letter - 'A'].empty()) guid_cache[letter - 'A'] = g;
    return guid_cache[letter - 'A'];
}
std::string nt_volume(char d)
{
    d = (char)toupper((unsigned char)d);
    return "\\Device\\HarddiskVolume" + std::to_string(d == 'C' ? 1 : d == 'Z' ? 2 : 3 + (d - 'A'));
}
char nt_volume_letter(const char *digits, size_t len)
{
    if (!digits || !len || len > 2 || digits[0] < '1' || digits[0] > '9') return 0;
    unsigned vol = 0;
    for (size_t i = 0; i < len; i++) {
        if (digits[i] < '0' || digits[i] > '9') return 0;
        vol = vol * 10u + (unsigned)(digits[i] - '0');
    }
    if (vol == 1u) return 'C';
    if (vol == 2u) return 'Z';
    if (vol >= 3u && vol <= 27u && vol != 5u) return (char)('A' + (vol - 3u));
    return 0;
}
char nt_volume_letter(const char16_t *digits, size_t len)
{
    if (!digits || !len || len > 2) return 0;
    char tmp[2];
    for (size_t i = 0; i < len; i++) {
        if (digits[i] < u'0' || digits[i] > u'9') return 0;
        tmp[i] = (char)digits[i];
    }
    return nt_volume_letter(tmp, len);
}
std::u16string nt_path(const std::u16string &w)
{
    if (w.size() < 2 || w[1] != u':' || !((w[0] | 0x20) >= 'a' && (w[0] | 0x20) <= 'z')) return w;
    std::string v = nt_volume((char)w[0]);
    return std::u16string(v.begin(), v.end()) + w.substr(2);
}
char volume_letter(const std::string &guid)
{
    std::string want = guid;
    for (auto &c : want) c = (char)tolower((unsigned char)c);
    if (!want.empty() && want[0] != '{') want = "{" + want + "}";
    uint32_t known = 0, same = 0;
    {   /* the registry only for a GUID no known drive has */
        tt::SysvScopedLock lk(guid_lock);
        for (int i = 0; i < 26; i++) if (!guid_cache[i].empty()) { known |= 1u << i; if (guid_cache[i] == want) same |= 1u << i; }
    }
    for (int i = 0; i < 26; i++) if ((same >> i & 1) && tt_file::drive_present(i)) return (char)('A' + i);
    for (int i = 0; i < 26; i++) {
        if (known >> i & 1) continue;
        std::string data = md_get(dos_name((char)('A' + i)));   /* only drives that have one: never creates */
        if (data.empty() || guid_of_data(data) != want) continue;
        if (tt_file::drive_present(i)) return (char)('A' + i);
        same |= 1u << i;
    }
    return same ? (char)('A' + __builtin_ctz(same)) : 0;   /* a drive that is not there: only if no other one has the GUID */
}
static pthread_mutex_t vol_lock = PTHREAD_MUTEX_INITIALIZER;
static std::map<dev_t, uint32_t> *vol_cache;   /* (vol_lock) every device asked for: no lookup twice */
uint32_t volume_serial(dev_t dev, int fd, const char *path)
{
    tt::KeepErrno ke;
    if (dev == c_dev()) return c_serial();
    {
        tt::SysvScopedLock l(vol_lock);
        if (vol_cache) { auto it = vol_cache->find(dev); if (it != vol_cache->end()) return it->second; }
    }
    uint32_t s = compute_serial(dev, fd, path);   /* unlocked: it may call the registry */
    tt::SysvScopedLock l(vol_lock);
    if (!vol_cache) {
        vol_cache = new (std::nothrow) std::map<dev_t, uint32_t>;
        if (!vol_cache) return s;
    }
    auto it = vol_cache->find(dev);
    if (it != vol_cache->end()) return it->second;
    if (!tt::try_alloc_probe(sizeof(std::pair<const dev_t, uint32_t>) + 64u)) return s;
    return vol_cache->emplace(dev, s).first->second;   /* a racing thread's value wins if it was first */
}

}
