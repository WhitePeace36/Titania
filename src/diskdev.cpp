/*
 * Disk and volume devices: CreateFile("\\.\PhysicalDriveN"), CreateFile("\\.\C:") and CreateFile("\\?\Volume{G}") (no
 * trailing backslash), also "\\?\" / "\\.\" and NtCreateFile's "\??\", with the metadata IOCTLs a standard user may
 * use (docs/arch/identity.md: the commonest user-mode disk identity is IOCTL_STORAGE_QUERY_PROPERTY on PhysicalDrive0).
 * The disks are src/fingerprint.cpp's physical_disks(), the order and serials WMI's Win32_DiskDrive reports.
 *
 * Access: raw disks (PhysicalDriveN) reject data access (read, write, append, GENERIC_*) with ERROR_ACCESS_DENIED;
 * attribute-only access (0, FILE_READ_ATTRIBUTES, SYNCHRONIZE) opens. Volume devices (\\.\C:, \\?\Volume{G}) allow
 * GENERIC_READ/GENERIC_WRITE opens (matching Proton / elevated Windows) so volume/storage IOCTLs and FSCTLs work,
 * while raw ReadFile/WriteFile and file mappings remain denied (file.cpp, file_map.cpp) so no raw sector ever moves.
 *
 * IOCTLs: IOCTL_STORAGE_QUERY_PROPERTY (StorageDeviceProperty, StorageAdapterProperty, StorageDeviceIdProperty;
 * standard and exists queries), IOCTL_STORAGE_GET_DEVICE_NUMBER, IOCTL_DISK_GET_DRIVE_GEOMETRY(_EX),
 * IOCTL_DISK_GET_LENGTH_INFO (requires FILE_READ_ACCESS), and on a volume IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
 * FSCTL_GET_NTFS_VOLUME_DATA and IOCTL_MOUNTDEV_QUERY_DEVICE_NAME. A volume handle passes the disk IOCTLs to its
 * disk, as Windows' volume stack does. Others (including FSCTL_QUERY_USN_JOURNAL): ERROR_INVALID_FUNCTION.
 * Never: partition table ids (GEOMETRY_EX's partition information is a raw disk's, DRIVE_LAYOUT): Linux shows them only
 * through udev, which sandboxes hide, so they could not be stable (docs/arch/identity.md).
 */
#include "titania.h"
#include "fingerprint.h"
#include "prefix_tools.h"
#include "nt_io.h"
#include "util/lru_map.h"
#include "util/sysv_lock.h"
#include <pthread.h>
#include <string.h>
#include <strings.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <string>
#include <vector>

namespace {
constexpr DWORD E_INVALID_FUNCTION = 1, E_FILE_NOT_FOUND = 2, E_ACCESS_DENIED = 5, E_BAD_LENGTH = 24, E_NOT_SUPPORTED = 50, E_DEV_NOT_EXIST = 55,
    E_INVALID_PARAMETER = 87, E_INSUFFICIENT_BUFFER = 122, E_MORE_DATA = 234;

/* "PhysicalDrive<N>" (N decimal, no sign or leading junk) -> N; -1 otherwise */
int drive_number(const char *s)
{
    if (strncasecmp(s, "PhysicalDrive", 13)) return -1;
    s += 13;
    if (!*s || strlen(s) > 4) return -1;
    int n = 0;
    for (; *s; s++) { if (*s < '0' || *s > '9') return -1; n = n * 10 + (*s - '0'); }
    return n;
}
bool drive_present(char l)
{
    if (l == 'C') return true;
    if (l == 'Z') return !tt_no_z_drive();
    if (tt_no_z_exe_drive_root((char)(l + 32))) return true;
    char p[16]; snprintf(p, sizeof p, "/dosdevices/%c:", l + 32);
    struct stat st;
    return !stat((std::string(tt_prefix ? tt_prefix : "") + p).c_str(), &st) && S_ISDIR(st.st_mode);
}
std::string drive_path(char l)
{
    char root[4] = { l, ':', '\\', 0 };
    char *u = tt_win_to_unix(root);
    std::string r = u ? u : "";
    free(u);
    return r;
}
void put32(uint8_t *b, size_t o, uint32_t v) { memcpy(b + o, &v, 4); }
void put64(uint8_t *b, size_t o, uint64_t v) { memcpy(b + o, &v, 8); }

/* STORAGE_DEVICE_DESCRIPTOR: the header and the strings after it */
std::vector<uint8_t> device_descriptor(const tt_fp::disk &d)
{
    std::vector<uint8_t> b(40, 0);   /* sizeof(STORAGE_DEVICE_DESCRIPTOR) */
    auto str = [&](size_t field, const std::string &s) {
        if (s.empty()) return;
        put32(b.data(), field, (uint32_t)b.size());
        b.insert(b.end(), s.begin(), s.end()); b.push_back(0);
    };
    b[8] = 0;                         /* DeviceType: DIRECT_ACCESS_DEVICE */
    b[10] = d.removable;              /* RemovableMedia */
    b[11] = 1;                        /* CommandQueueing */
    str(12, d.vendor);                /* VendorIdOffset */
    str(16, d.model);                 /* ProductIdOffset */
    str(20, d.firmware);              /* ProductRevisionOffset */
    str(24, d.serial);                /* SerialNumberOffset: the serial WMI reports */
    put32(b.data(), 28, (uint32_t)d.bus);
    put32(b.data(), 0, 40);           /* Version: sizeof(STORAGE_DEVICE_DESCRIPTOR) */
    put32(b.data(), 4, (uint32_t)b.size());
    return b;
}
std::vector<uint8_t> adapter_descriptor(const tt_fp::disk &d)
{
    std::vector<uint8_t> b(32, 0);    /* STORAGE_ADAPTER_DESCRIPTOR */
    put32(b.data(), 0, 32); put32(b.data(), 4, 32);
    put32(b.data(), 8, 0x20000);      /* MaximumTransferLength */
    put32(b.data(), 12, 0x21);        /* MaximumPhysicalPages */
    put32(b.data(), 16, d.nvme ? 3 : 1);   /* AlignmentMask */
    b[22] = 1; b[23] = 1;             /* CommandQueueing, AcceleratedTransfer */
    b[24] = (uint8_t)d.bus;
    b[30] = d.nvme ? 1 : 0;           /* SrbType: STORAGE_REQUEST_BLOCK under storport (NVMe) */
    return b;
}
struct DiskPropCache {
    bool align_valid = false;
    uint32_t physical_sector = 512u;
    bool seek_valid = false;
    uint8_t seek_penalty = 0;
    bool devid_valid = false;
    bool devid_ok = false;
    std::vector<uint8_t> devid_desc;
};
pthread_mutex_t g_disk_prop_mu = PTHREAD_MUTEX_INITIALIZER;
tt::LruMap<std::string, DiskPropCache> g_disk_prop_cache;

std::string disk_prop_key(const tt_fp::disk &d)
{
    return d.name + "#" + std::to_string(d.arrival) + "#" + d.serial + "#" + std::to_string(d.sector);
}

std::vector<uint8_t> alignment_descriptor(const tt_fp::disk &d)
{
    uint32_t logical = d.sector ? d.sector : 512u;
    uint32_t physical = logical;
    std::string key = disk_prop_key(d);
    bool hit = false;
    {
        tt::SysvScopedLock lk(g_disk_prop_mu);
        if (DiskPropCache *e = g_disk_prop_cache.find(key); e && e->align_valid) {
            physical = e->physical_sector;
            hit = true;
        }
    }
    if (!hit) {
        std::string pbs = tt_fp::read_line("/sys/block/" + d.name + "/queue/physical_block_size");
        if (!pbs.empty()) {
            unsigned long v = strtoul(pbs.c_str(), nullptr, 10);
            if (v >= logical && v <= 65536u && (v & (v - 1)) == 0) physical = (uint32_t)v;
        }
        tt::SysvScopedLock lk(g_disk_prop_mu);
        if (DiskPropCache *e = g_disk_prop_cache.try_get_or_insert(key, DiskPropCache{}, 64, key.size() + 1u)) {
            e->physical_sector = physical;
            e->align_valid = true;
        }
    }
    std::vector<uint8_t> b(28, 0);    /* STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR */
    put32(b.data(), 0, 28); put32(b.data(), 4, 28);
    put32(b.data(), 16, logical);     /* BytesPerLogicalSector */
    put32(b.data(), 20, physical);    /* BytesPerPhysicalSector */
    return b;
}
std::vector<uint8_t> seek_penalty_descriptor(const tt_fp::disk &d)
{
    std::string key = disk_prop_key(d);
    uint8_t penalty = 0;
    bool hit = false;
    {
        tt::SysvScopedLock lk(g_disk_prop_mu);
        if (DiskPropCache *e = g_disk_prop_cache.find(key); e && e->seek_valid) {
            penalty = e->seek_penalty;
            hit = true;
        }
    }
    if (!hit) {
        std::string rot = tt_fp::read_line("/sys/block/" + d.name + "/queue/rotational");
        penalty = (!rot.empty() && rot[0] == '1') ? 1 : 0;
        tt::SysvScopedLock lk(g_disk_prop_mu);
        if (DiskPropCache *e = g_disk_prop_cache.try_get_or_insert(key, DiskPropCache{}, 64, key.size() + 1u)) {
            e->seek_penalty = penalty;
            e->seek_valid = true;
        }
    }
    std::vector<uint8_t> b(12, 0);    /* DEVICE_SEEK_PENALTY_DESCRIPTOR */
    put32(b.data(), 0, 12); put32(b.data(), 4, 12);
    b[8] = penalty;                   /* IncursSeekPenalty */
    return b;
}
/* STORAGE_DEVICE_ID_DESCRIPTOR: the SCSI device identification page (VPD 0x83, which libata builds for SATA disks
 * too) as Windows' class driver passes it on; NVMe: the namespace's NGUID, else its EUI-64 (the NVM Express SCSI
 * translation's EUI-64 designator); none: not supported */
bool device_ids(const tt_fp::disk &d, std::vector<uint8_t> *out)
{
    std::string key = disk_prop_key(d);
    {
        tt::SysvScopedLock lk(g_disk_prop_mu);
        if (DiskPropCache *e = g_disk_prop_cache.find(key); e && e->devid_valid) {
            if (!e->devid_ok) return false;
            if (tt::try_vec_grow(*out, e->devid_desc.size())) {
                out->assign(e->devid_desc.begin(), e->devid_desc.end());
                return true;
            }
        }
    }
    struct id { uint32_t codeset, type, assoc; std::string data; };
    std::vector<id> ids;
    std::string base = "/sys/block/" + d.name;
    if (d.nvme) {
        auto hexbytes = [](const std::string &s) { std::string r; int hi = -1; for (char c : s) { int v = c >= '0' && c <= '9' ? c - '0' : (c | 0x20) >= 'a' && (c | 0x20) <= 'f' ? (c | 0x20) - 'a' + 10 : -1; if (v < 0) continue; if (hi < 0) hi = v; else { r += (char)(hi << 4 | v); hi = -1; } } return r; };
        auto nonzero = [](const std::string &s) { for (char c : s) if (c) return true; return false; };
        std::string g = hexbytes(tt_fp::read_line(base + "/nguid")), e = hexbytes(tt_fp::read_line(base + "/eui"));
        if (g.size() == 16 && nonzero(g)) ids.push_back({ 1, 2, 0, g });
        else if (e.size() == 8 && nonzero(e)) ids.push_back({ 1, 2, 0, e });
    } else {
        std::string p = tt_fp::host_path((base + "/device/vpd_pg83").c_str());
        if (FILE *f = fopen(p.c_str(), "rbe")) {
            uint8_t v[1024]; size_t got = fread(v, 1, sizeof v, f); fclose(f);
            if (got >= 4 && v[1] == 0x83) {
                size_t end = 4 + ((size_t)v[2] << 8 | v[3]); if (end > got) end = got;
                for (size_t o = 4; o + 4 <= end;) {
                    size_t len = v[o + 3];
                    if (o + 4 + len > end) break;
                    ids.push_back({ (uint32_t)(v[o] & 0xF), (uint32_t)(v[o + 1] & 0xF), (uint32_t)((v[o + 1] >> 4) & 3), std::string((const char *)v + o + 4, len) });
                    o += 4 + len;
                }
            }
        }
    }
    if (ids.empty()) {
        tt::SysvScopedLock lk(g_disk_prop_mu);
        if (DiskPropCache *e = g_disk_prop_cache.try_get_or_insert(key, DiskPropCache{}, 64, key.size() + 1u)) {
            e->devid_ok = false;
            e->devid_valid = true;
        }
        return false;
    }
    std::vector<uint8_t> b(12, 0);
    for (auto &i : ids) {
        size_t at = b.size(), next = (16 + i.data.size() + 3) & ~(size_t)3;
        b.resize(at + next, 0);
        put32(b.data(), at, i.codeset); put32(b.data(), at + 4, i.type);
        uint16_t sz = (uint16_t)i.data.size(), nx = (uint16_t)next;
        memcpy(&b[at + 8], &sz, 2); memcpy(&b[at + 10], &nx, 2);
        put32(b.data(), at + 12, i.assoc);
        if (!i.data.empty()) memcpy(b.data() + at + 16, i.data.data(), i.data.size());
    }
    put32(b.data(), 0, 12 + 4); put32(b.data(), 4, (uint32_t)b.size()); put32(b.data(), 8, (uint32_t)ids.size());
    std::vector<uint8_t> cached_desc;
    if (tt::try_vec_grow(cached_desc, b.size())) {
        cached_desc.assign(b.begin(), b.end());
        tt::SysvScopedLock lk(g_disk_prop_mu);
        if (DiskPropCache *e = g_disk_prop_cache.try_get_or_insert(key, DiskPropCache{}, 64, key.size() + 1u)) {
            e->devid_desc = std::move(cached_desc);
            e->devid_ok = true;
            e->devid_valid = true;
        }
    }
    *out = std::move(b);
    return true;
}
/* DISK_GEOMETRY: Windows' fake CHS (255 heads, 63 sectors per track) over the disk's size */
void geometry(const tt_fp::disk &d, uint8_t *g)
{
    uint64_t cyl = d.size / (255ull * 63 * d.sector);
    put64(g, 0, cyl);
    put32(g, 8, d.removable ? 11 /* RemovableMedia */ : 12 /* FixedMedia */);
    put32(g, 12, 255); put32(g, 16, 63); put32(g, 20, d.sector);
}
}

/* NULL: not a disk or volume device name; else the handle or INVALID_HANDLE_VALUE (error set) */
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
HANDLE tt_disk_open_flags(const char *path, DWORD access, bool inherit)
{
    if ((path[0] != '\\' && path[0] != '/') || (path[1] != '\\' && path[1] != '/') || (path[2] != '.' && path[2] != '?') || (path[3] != '\\' && path[3] != '/')) return NULL;
    const char *n = path + 4;
    uint16_t which;
    int num = drive_number(n);
    if (num >= 0) {
        /* the handle names the disk's arrival, not its number: a removed disk's handle fails, never names the disk
         * that gets its number next (Windows: the device object goes with the disk) */
        int arrival = -1;
        for (auto &dk : tt_fp::physical_disks()) if (dk.number == num) arrival = (int)dk.arrival;
        if (arrival < 0 || arrival > 0xFEFF) { tt_set_last_error(E_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        which = (uint16_t)(0x100 + arrival);
    } else if (((n[0] | 0x20) >= 'a' && (n[0] | 0x20) <= 'z') && n[1] == ':' && !n[2]) {
        char l = (char)(n[0] & ~0x20);
        if (!drive_present(l)) { tt_set_last_error(E_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        which = (uint16_t)l;
    } else if (!strncasecmp(n, "Volume{", 7) && strlen(n) == 44 && n[43] == '}') {
        /* "\\?\Volume{G}" without the trailing backslash: the volume device (with it: the root directory), as
         * FindFirstVolume's names with the backslash cut are opened for the volume IOCTLs (review 136 X4) */
        char l = tt_fp::volume_letter(std::string(n + 6, 38));
        if (!l || !drive_present(l)) { tt_set_last_error(E_FILE_NOT_FOUND); return INVALID_HANDLE_VALUE; }
        which = (uint16_t)l;
    } else if (!strcasecmp(n, "MountPointManager")) {
        which = 0xFF00;
    } else return NULL;
    /* Raw physical disks reject data access (no raw block I/O to host disks); volume handles allow
     * GENERIC_READ/WRITE opens for IOCTL/FSCTL queries while file.cpp/file_map.cpp still reject raw I/O. */
    if (which >= 0x100 && which < 0xFF00 &&
        (access & (0x80000000u | 0x40000000u | 0x10000000u /* GENERIC_READ/WRITE/ALL */ | 0x1 | 0x2 | 0x4 /* FILE_READ/WRITE/APPEND_DATA */))) {
        tt_set_last_error(E_ACCESS_DENIED);
        return INVALID_HANDLE_VALUE;
    }
    tt_object *o = tt_object_new(TT_OBJ_FILE);
    if (!o) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }
    o->u.file.fd = -1;
    o->u.file.path = NULL;   /* no host path: the path fallbacks (times, stat, a RootDirectory join) must not act on "/C:" (review 136 L1) */
    o->u.file.disk = which;
    o->u.file.access = which < 0x100 ? tt_file_access(access) : (access & 0x1F0180u);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, o->u.file.access);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return INVALID_HANDLE_VALUE; }   /* handle table full */
    tt_set_last_error(0);
    return h;
}
HANDLE tt_disk_open(const char *path, DWORD access) { return tt_disk_open_flags(path, access, false); }

/* DeviceIoControl on a disk or volume handle; false with the Win32 error set */
BOOL tt_disk_ioctl_access(tt_object *o, DWORD access, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, void *ov)
{
    struct OVL_ { ULONG_PTR ih[2]; DWORD off[2]; HANDLE ev; };
    NTSTATUS pst = 0;   /* the I/O manager probes the buffers before the driver sees them (bug: DeviceIoControl faulted in here) */
    if ((ret && !tt_mem_writable(ret, sizeof *ret)) ||
        (ov && !tt_is_nt_req(ov) && !tt_probe_write_range(ov, sizeof(OVL_), &pst)) ||
        (in && inl && !tt_probe_read_range(in, inl, &pst)) ||
        (out && outl && !tt_probe_write_range(out, outl, &pst))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE;
    }
    DWORD n = 0, err = 0;
    uint16_t which = o->u.file.disk;
    if (which == 0xFF00) {   /* \\.\MountPointManager */
        uint8_t *ob = (uint8_t *)out;
        if (code == 0x6D0008 /* IOCTL_MOUNTMGR_QUERY_POINTS */) {
            if (!in || inl < 24 || !out || outl < 32) {
                err = E_INVALID_PARAMETER;
            } else {
                uint32_t sym_off = 0, uid_off = 0, dev_off = 0;
                uint16_t sym_len = 0, uid_len = 0, dev_len = 0;
                memcpy(&sym_off, (const uint8_t *)in + 0, 4);  memcpy(&sym_len, (const uint8_t *)in + 4, 2);
                memcpy(&uid_off, (const uint8_t *)in + 8, 4);  memcpy(&uid_len, (const uint8_t *)in + 12, 2);
                memcpy(&dev_off, (const uint8_t *)in + 16, 4); memcpy(&dev_len, (const uint8_t *)in + 20, 2);
                auto in_ok = [&](uint32_t off, uint16_t len) { return !len || (off <= inl && len <= inl - off); };
                if (!in_ok(sym_off, sym_len) || !in_ok(uid_off, uid_len) || !in_ok(dev_off, dev_len)) {
                    err = E_INVALID_PARAMETER;
                } else {
                    struct mp_item { std::u16string sym, dev; std::string uid; };
                    std::vector<mp_item> items;
                    auto to_u16 = [](const std::string &s) {
                        std::u16string w; w.reserve(s.size());
                        for (char c : s) w.push_back((char16_t)(unsigned char)c);
                        return w;
                    };
                    auto eq_u16_ci = [&](const std::u16string &w, uint32_t off, uint16_t blen) {
                        if (blen != w.size() * 2) return false;
                        const uint8_t *p = (const uint8_t *)in + off;
                        for (size_t i = 0; i < w.size(); i++) {
                            uint16_t c = 0; memcpy(&c, p + i * 2, 2);
                            uint16_t a = (uint16_t)w[i];
                            if (a >= 'A' && a <= 'Z') a += 32;
                            if (c >= 'A' && c <= 'Z') c += 32;
                            if (a != c) return false;
                        }
                        return true;
                    };
                    for (char l = 'A'; l <= 'Z'; l++) {
                        if (!drive_present(l)) continue;
                        std::string nt = tt_fp::nt_volume(l);
                        std::string uid = tt_fp::claim_mounted_device(l, tt_fp::new_mounted_device());
                        if (uid.empty()) {
                            uint64_t h0 = tt_fp::fnv(nt + ":uid0"), h1 = tt_fp::fnv(nt + ":uid1");
                            uid.resize(16); memcpy(&uid[0], &h0, 8); memcpy(&uid[8], &h1, 8);
                        }
                        std::string vg = tt_fp::volume_guid(l);
                        std::u16string dev_w = to_u16(nt);
                        std::u16string dos_w = to_u16(std::string("\\DosDevices\\") + l + ":");
                        auto push_if = [&](const std::u16string &sym_w) {
                            if (sym_len && !eq_u16_ci(sym_w, sym_off, sym_len)) return;
                            if (dev_len && !eq_u16_ci(dev_w, dev_off, dev_len)) return;
                            if (uid_len && (uid_len != uid.size() || memcmp((const uint8_t *)in + uid_off, uid.data(), uid_len) != 0)) return;
                            items.push_back({ sym_w, dev_w, uid });
                        };
                        push_if(dos_w);
                        if (!vg.empty()) push_if(to_u16("\\??\\Volume" + vg));
                    }
                    uint32_t hdr_sz = 8u + (uint32_t)items.size() * 24u;
                    uint32_t total = hdr_sz;
                    for (const auto &it : items) {
                        total += (uint32_t)(it.sym.size() * 2);
                        total += (uint32_t)it.uid.size();
                        total += (uint32_t)(it.dev.size() * 2);
                    }
                    if (outl < total) {
                        put32(ob, 0, total);
                        put32(ob, 4, (uint32_t)items.size());
                        n = 8;
                        err = E_MORE_DATA;
                    } else {
                        memset(ob, 0, total);
                        put32(ob, 0, total);
                        put32(ob, 4, (uint32_t)items.size());
                        uint32_t cur = hdr_sz;
                        for (size_t i = 0; i < items.size(); i++) {
                            size_t eoff = 8 + i * 24;
                            uint16_t sl = (uint16_t)(items[i].sym.size() * 2);
                            put32(ob, eoff + 0, cur); memcpy(ob + eoff + 4, &sl, 2);
                            memcpy(ob + cur, items[i].sym.data(), sl); cur += sl;
                            uint16_t ul = (uint16_t)items[i].uid.size();
                            put32(ob, eoff + 8, cur); memcpy(ob + eoff + 12, &ul, 2);
                            memcpy(ob + cur, items[i].uid.data(), ul); cur += ul;
                            uint16_t dl = (uint16_t)(items[i].dev.size() * 2);
                            put32(ob, eoff + 16, cur); memcpy(ob + eoff + 20, &dl, 2);
                            memcpy(ob + cur, items[i].dev.data(), dl); cur += dl;
                        }
                        n = total;
                    }
                }
            }
        } else {
            err = E_INVALID_FUNCTION;
        }
        if (err == E_MORE_DATA) {
            if (ret) *ret = n;
            if (ov) tt_overlapped_complete(o, ov, 0x80000005u, n, false);
            tt_set_last_error(err);
            return FALSE;
        }
        if (err) { tt_set_last_error(err); return FALSE; }
        if (ret) *ret = n;
        if (ov) tt_overlapped_complete(o, ov, 0, n, true);
        tt_set_last_error(0);
        return TRUE;
    }
    bool volume = which < 0x100;
    std::vector<tt_fp::disk> disks = tt_fp::physical_disks();
    int dn = -1;
    unsigned long long vstart = 0, vlen = 0; unsigned part = 0;
    const tt_fp::disk *d = nullptr;
    std::string vpath;
    if (volume) {
        vpath = drive_path((char)which);
        dn = tt_fp::volume_extent(vpath, &vstart, &vlen, &part);
        for (auto &dk : disks) if (dn >= 0 && dk.number == dn) d = &dk;
    } else {
        for (auto &dk : disks) if (dk.arrival == (unsigned)(which - 0x100)) d = &dk;
        /* the disk was removed: classpnp fails every request with STATUS_DEVICE_DOES_NOT_EXIST */
        if (!d) { tt_set_last_error(E_DEV_NOT_EXIST); return FALSE; }
        dn = d->number;
    }
    uint8_t *ob = (uint8_t *)out;
    DWORD acc = access ? access : o->u.file.access;
    DWORD need_access = (code >> 14) & 3;   /* FILE_READ_ACCESS 1, FILE_WRITE_ACCESS 2 */
    if (((need_access & 1) && !(acc & 1)) || ((need_access & 2) && !(acc & 2))) err = E_ACCESS_DENIED;
    else if (code == 0x2D1400) {   /* IOCTL_STORAGE_QUERY_PROPERTY */
        uint32_t prop = 0, type = 0;
        if (!in || inl < 12) err = E_BAD_LENGTH;   /* < sizeof(STORAGE_PROPERTY_QUERY): STATUS_INFO_LENGTH_MISMATCH */
        else { memcpy(&prop, in, 4); memcpy(&type, (const uint8_t *)in + 4, 4); }
        std::vector<uint8_t> b;
        bool have = false;
        if (!err && type > 1) err = E_NOT_SUPPORTED;   /* PropertyMaskQuery or unknown: classpnp handles only Standard and Exists */
        else if (!err && !d) err = E_INVALID_FUNCTION;   /* a volume on no physical disk (tmpfs, network) */
        else if (!err) {
            if (prop == 0) { b = device_descriptor(*d); have = true; }
            else if (prop == 1) { b = adapter_descriptor(*d); have = true; }
            else if (prop == 2) have = device_ids(*d, &b);
            else if (prop == 6) { b = alignment_descriptor(*d); have = true; }
            else if (prop == 7) { b = seek_penalty_descriptor(*d); have = true; }
            if (!have) err = E_NOT_SUPPORTED;
            else if (type == 1) n = 0;   /* PropertyExistsQuery: it exists */
            else if (!out || outl < 8) err = E_INSUFFICIENT_BUFFER;   /* not even STORAGE_DESCRIPTOR_HEADER */
            else { n = outl < b.size() ? outl : (DWORD)b.size(); memcpy(out, b.data(), n); }   /* as much as fits; Size says how much there is */
        }
    } else if (code == 0x2D1080) {   /* IOCTL_STORAGE_GET_DEVICE_NUMBER */
        if (!d) err = E_INVALID_FUNCTION;
        else if (!out || outl < 12) err = E_INSUFFICIENT_BUFFER;
        else { put32(ob, 0, 7 /* FILE_DEVICE_DISK */); put32(ob, 4, (uint32_t)dn); put32(ob, 8, volume ? part : 0); n = 12; }
    } else if (code == 0x70000) {   /* IOCTL_DISK_GET_DRIVE_GEOMETRY */
        if (!d) err = E_INVALID_FUNCTION;
        else if (!out || outl < 24) err = E_INSUFFICIENT_BUFFER;   /* sizeof(DISK_GEOMETRY) */
        else { geometry(*d, ob); n = 24; }
    } else if (code == 0x700A0) {   /* IOCTL_DISK_GET_DRIVE_GEOMETRY_EX */
        /* as disk.c: DISK_GEOMETRY_EX_INTERNAL (geometry 0, DiskSize 24, DISK_PARTITION_INFO 32, DISK_DETECTION_INFO 56,
         * 112 bytes); the partition information once the buffer reaches Detection, the detection information once it
         * holds all of it, min(outl, 112) bytes returned. Both as for a raw disk (PARTITION_STYLE_RAW, DetectNone):
         * never partition table ids (header). Bug (review 136 X1): 32 bytes, so a program that hashed
         * Partition.Gpt.DiskId without looking at BytesReturned hashed its own uninitialised stack. */
        if (!d) err = E_INVALID_FUNCTION;
        else if (!out || outl < 32) err = E_INSUFFICIENT_BUFFER;   /* FIELD_OFFSET(DISK_GEOMETRY_EX, Data) */
        else {
            n = outl < 112 ? outl : 112;
            memset(ob, 0, n);
            geometry(*d, ob); put64(ob, 24, d->size);
            if (n >= 56) { put32(ob, 32, 24 /* SizeOfPartitionInfo */); put32(ob, 36, 2 /* PARTITION_STYLE_RAW */); }
            if (n >= 112) { put32(ob, 56, 56 /* SizeOfDetectInfo */); put32(ob, 60, 0 /* DetectNone */); }
        }
    } else if (code == 0x7405C) {   /* IOCTL_DISK_GET_LENGTH_INFO (requires FILE_READ_ACCESS, checked above) */
        uint64_t len = volume ? vlen : (d ? d->size : 0);
        if (volume && !len && !vpath.empty()) {
            struct statvfs sv;
            if (!statvfs(vpath.c_str(), &sv))
                len = (uint64_t)sv.f_blocks * (uint64_t)(sv.f_frsize ? sv.f_frsize : sv.f_bsize);
        }
        if (!len && d) len = d->size;
        if (!len) err = E_INVALID_FUNCTION;
        else if (!out || outl < 8) err = E_INSUFFICIENT_BUFFER;   /* sizeof(GET_LENGTH_INFORMATION) */
        else { put64(ob, 0, len); n = 8; }
    } else if (code == 0x560000) {   /* IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS */
        if (!volume || !d) err = E_INVALID_FUNCTION;
        else if (!out || outl < 32) err = E_INSUFFICIENT_BUFFER;   /* sizeof(VOLUME_DISK_EXTENTS) */
        else { memset(ob, 0, 32); put32(ob, 0, 1); put32(ob, 8, (uint32_t)dn); put64(ob, 16, vstart); put64(ob, 24, vlen); n = 32; }
    } else if (code == 0x90064) {   /* FSCTL_GET_NTFS_VOLUME_DATA */
        struct stat st;
        struct statvfs sv;
        if (!volume || vpath.empty() || stat(vpath.c_str(), &st) || statvfs(vpath.c_str(), &sv)) err = E_INVALID_FUNCTION;
        else if (!out || outl < 96) err = E_INSUFFICIENT_BUFFER;   /* sizeof(NTFS_VOLUME_DATA_BUFFER) */
        else {
            uint32_t bps = (d && d->sector) ? d->sector : 512u;
            uint32_t bpc = bps > 4096u ? bps : 4096u;
            uint64_t fr = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
            uint64_t total_b = (uint64_t)sv.f_blocks * fr;
            uint64_t free_b = (uint64_t)sv.f_bfree * fr;
            uint64_t total_c = total_b / bpc;
            uint64_t free_c = free_b / bpc;
            memset(ob, 0, 96);
            put64(ob, 0, (uint64_t)tt_fp::volume_serial(st.st_dev, -1, vpath.c_str()));
            put64(ob, 8, total_b / bps);
            put64(ob, 16, total_c);
            put64(ob, 24, free_c);
            put32(ob, 40, bps);
            put32(ob, 44, bpc);
            put32(ob, 48, 1024);
            put64(ob, 56, 65536);
            put64(ob, 64, total_c > 4 ? 4 : 0);
            put64(ob, 72, total_c / 2);
            put64(ob, 80, total_c > 4 ? 4 : 0);
            put64(ob, 88, total_c / 8);
            n = 96;
        }
    } else if (code == 0x4D0000) {   /* IOCTL_MOUNTDEV_QUERY_UNIQUE_ID */
        if (!volume) err = E_INVALID_FUNCTION;
        else if (!out || outl < 4) err = E_INVALID_PARAMETER;   /* < sizeof(MOUNTDEV_UNIQUE_ID) */
        else {
            std::string uid = tt_fp::claim_mounted_device((char)which, tt_fp::new_mounted_device());
            if (uid.empty()) {
                uint64_t h0 = tt_fp::fnv(tt_fp::nt_volume((char)which) + ":uid0");
                uint64_t h1 = tt_fp::fnv(tt_fp::nt_volume((char)which) + ":uid1");
                uid.resize(16);
                memcpy(&uid[0], &h0, 8);
                memcpy(&uid[8], &h1, 8);
            }
            uint16_t ulen = (uint16_t)uid.size();
            memcpy(ob, &ulen, 2);
            if (outl < (DWORD)(2 + ulen)) { ob[2] = ob[3] = 0; n = 4; err = E_MORE_DATA; }
            else { memcpy(ob + 2, uid.data(), ulen); n = (DWORD)(2 + ulen); }
        }
    } else if (code == 0x4D0008) {   /* IOCTL_MOUNTDEV_QUERY_DEVICE_NAME */
        if (!volume) err = E_INVALID_FUNCTION;
        else if (!out || outl < 4) err = E_INVALID_PARAMETER;   /* < sizeof(MOUNTDEV_NAME) */
        else {
            std::string nt = tt_fp::nt_volume((char)which);
            uint16_t nbytes = (uint16_t)(nt.size() * 2);
            memcpy(ob, &nbytes, 2);
            if (outl < (DWORD)(2 + nbytes)) { ob[2] = ob[3] = 0; n = 4; err = E_MORE_DATA; }
            else {
                for (size_t i = 0; i < nt.size(); i++) {
                    uint16_t ch = (uint8_t)nt[i];
                    memcpy(ob + 2 + i * 2, &ch, 2);
                }
                n = (DWORD)(2 + nbytes);
            }
        }
    } else err = E_INVALID_FUNCTION;
    if (err == E_MORE_DATA) {
        if (ret) *ret = n;
        if (ov) tt_overlapped_complete(o, ov, 0x80000005u /* STATUS_BUFFER_OVERFLOW */, n, false);
        tt_set_last_error(err);
        return FALSE;
    }
    if (err) { tt_set_last_error(err); return FALSE; }
    if (ret) *ret = n;
    if (ov) tt_overlapped_complete(o, ov, 0, n, true);
    tt_set_last_error(0);
    return TRUE;
}

BOOL tt_disk_ioctl(tt_object *o, DWORD code, const void *in, DWORD inl, void *out, DWORD outl, DWORD *ret, void *ov)
{
    return tt_disk_ioctl_access(o, o->u.file.access, code, in, inl, out, outl, ret, ov);
}
