/*
 * fltlib.cpp: Windows Filter Manager User-Mode Library (fltlib.dll).
 *
 * Implements all 29 exports of fltlib.dll (matching Windows fltuser.h / fltuserstructures.h ABI
 * on both x86_64 and i386):
 *  - Volume enumeration & DOS name mapping backed by Titania's real logical drives and NT volume
 *    names (\Device\HarddiskVolumeN, \\?\Volume{guid}, \DosDevices\X:, etc.);
 *  - In-process minifilter & instance state tracking with full info-class serialization;
 *  - Minifilter communication port & driver load/unload entry points with honest Windows HRESULTs
 *    and full guest pointer probing.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "com.h"
#include "fingerprint.h"
#include <ctype.h>
#include <pthread.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <strings.h>
#include <algorithm>
#include <memory>
#include <new>
#include <string>
#include <unordered_map>
#include <vector>

namespace {

/* ---- Win32 / FltMgr error helpers ---- */
constexpr HRESULT hr_win32(DWORD e) { return e == 0 ? (HRESULT)0 : (HRESULT)((e & 0x0000FFFFu) | 0x80070000u); }

constexpr HRESULT HR_OK                  = (HRESULT)0x00000000;
constexpr HRESULT HR_INVALID_PARAMETER   = hr_win32(87);    /* E_INVALIDARG / ERROR_INVALID_PARAMETER */
constexpr HRESULT HR_INVALID_HANDLE      = hr_win32(6);     /* ERROR_INVALID_HANDLE */
constexpr HRESULT HR_FILE_NOT_FOUND      = hr_win32(2);     /* ERROR_FILE_NOT_FOUND */
constexpr HRESULT HR_INSUFFICIENT_BUFFER = hr_win32(122);   /* ERROR_INSUFFICIENT_BUFFER */
constexpr HRESULT HR_NO_MORE_ITEMS       = hr_win32(259);   /* ERROR_NO_MORE_ITEMS */
constexpr HRESULT HR_NOACCESS            = hr_win32(998);   /* ERROR_NOACCESS */
constexpr HRESULT HR_NOT_ENOUGH_MEMORY   = hr_win32(8);     /* ERROR_NOT_ENOUGH_MEMORY */
constexpr HRESULT HR_FLT_INSTANCE_NAME_COLLISION = (HRESULT)0x801F0012;
constexpr HRESULT HR_FLT_FILTER_NOT_FOUND        = (HRESULT)0x801F0013;
constexpr HRESULT HR_FLT_VOLUME_NOT_FOUND        = (HRESULT)0x801F0014;
constexpr HRESULT HR_FLT_INSTANCE_NOT_FOUND      = (HRESULT)0x801F0015;

constexpr ULONG FLT_FSTYPE_NTFS = 2;
constexpr ULONG FLTFL_ASI_IS_MINIFILTER = 1;
constexpr ULONG FLTFL_IASI_IS_MINIFILTER = 1;

/* ---- Windows fltuserstructures.h ABI structs (x64 & i386) ---- */
struct flt_full_info {
    ULONG NextEntryOffset;
    ULONG FrameID;
    ULONG NumberOfInstances;
    USHORT FilterNameLength;
    WCHAR FilterNameBuffer[1];
};
static_assert(sizeof(flt_full_info) == 16 && offsetof(flt_full_info, FilterNameBuffer) == 14, "FILTER_FULL_INFORMATION");

struct flt_agg_basic_info {
    ULONG NextEntryOffset;
    ULONG Flags;
    union {
        struct {
            ULONG FrameID;
            ULONG NumberOfInstances;
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
            USHORT FilterAltitudeLength;
            USHORT FilterAltitudeBufferOffset;
        } MiniFilter;
        struct {
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
        } LegacyFilter;
    } Type;
};
static_assert(sizeof(flt_agg_basic_info) == 24, "FILTER_AGGREGATE_BASIC_INFORMATION");

struct flt_agg_std_info {
    ULONG NextEntryOffset;
    ULONG Flags;
    union {
        struct {
            ULONG Flags;
            ULONG FrameID;
            ULONG NumberOfInstances;
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
            USHORT FilterAltitudeLength;
            USHORT FilterAltitudeBufferOffset;
        } MiniFilter;
        struct {
            ULONG Flags;
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
            USHORT FilterAltitudeLength;
            USHORT FilterAltitudeBufferOffset;
        } LegacyFilter;
    } Type;
};
static_assert(sizeof(flt_agg_std_info) == 28, "FILTER_AGGREGATE_STANDARD_INFORMATION");

struct flt_vol_basic_info {
    USHORT FilterVolumeNameLength;
    WCHAR FilterVolumeName[1];
};
static_assert(sizeof(flt_vol_basic_info) == 4 && offsetof(flt_vol_basic_info, FilterVolumeName) == 2, "FILTER_VOLUME_BASIC_INFORMATION");

struct flt_vol_std_info {
    ULONG NextEntryOffset;
    ULONG Flags;
    ULONG FrameID;
    ULONG FileSystemType;
    USHORT FilterVolumeNameLength;
    WCHAR FilterVolumeName[1];
};
static_assert(sizeof(flt_vol_std_info) == 20 && offsetof(flt_vol_std_info, FilterVolumeName) == 18, "FILTER_VOLUME_STANDARD_INFORMATION");

struct flt_inst_basic_info {
    ULONG NextEntryOffset;
    USHORT InstanceNameLength;
    USHORT InstanceNameBufferOffset;
};
static_assert(sizeof(flt_inst_basic_info) == 8, "INSTANCE_BASIC_INFORMATION");

struct flt_inst_partial_info {
    ULONG NextEntryOffset;
    USHORT InstanceNameLength;
    USHORT InstanceNameBufferOffset;
    USHORT AltitudeLength;
    USHORT AltitudeBufferOffset;
};
static_assert(sizeof(flt_inst_partial_info) == 12, "INSTANCE_PARTIAL_INFORMATION");

struct flt_inst_full_info {
    ULONG NextEntryOffset;
    USHORT InstanceNameLength;
    USHORT InstanceNameBufferOffset;
    USHORT AltitudeLength;
    USHORT AltitudeBufferOffset;
    USHORT VolumeNameLength;
    USHORT VolumeNameBufferOffset;
    USHORT FilterNameLength;
    USHORT FilterNameBufferOffset;
};
static_assert(sizeof(flt_inst_full_info) == 20, "INSTANCE_FULL_INFORMATION");

struct flt_inst_agg_std_info {
    ULONG NextEntryOffset;
    ULONG Flags;
    union {
        struct {
            ULONG Flags;
            ULONG FrameID;
            ULONG VolumeFileSystemType;
            USHORT InstanceNameLength;
            USHORT InstanceNameBufferOffset;
            USHORT AltitudeLength;
            USHORT AltitudeBufferOffset;
            USHORT VolumeNameLength;
            USHORT VolumeNameBufferOffset;
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
            ULONG SupportedFeatures;
        } MiniFilter;
        struct {
            ULONG Flags;
            USHORT AltitudeLength;
            USHORT AltitudeBufferOffset;
            USHORT VolumeNameLength;
            USHORT VolumeNameBufferOffset;
            USHORT FilterNameLength;
            USHORT FilterNameBufferOffset;
            ULONG SupportedFeatures;
        } LegacyFilter;
    } Type;
};
static_assert(sizeof(flt_inst_agg_std_info) == 40, "INSTANCE_AGGREGATE_STANDARD_INFORMATION");

struct flt_msg_header {
    ULONG ReplyLength;
    alignas(8) ULONGLONG MessageId;
};
static_assert(sizeof(flt_msg_header) == 16 && offsetof(flt_msg_header, MessageId) == 8, "FILTER_MESSAGE_HEADER");

struct flt_reply_header {
    NTSTATUS Status;
    alignas(8) ULONGLONG MessageId;
};
static_assert(sizeof(flt_reply_header) == 16 && offsetof(flt_reply_header, MessageId) == 8, "FILTER_REPLY_HEADER");

/* ---- Safe guest pointer helpers ---- */
HRESULT read_guest_wstr(const WCHAR *src, std::u16string &out, bool allow_empty = false)
{
    if (!src) return HR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!tt_probe_copy_wstr_err(src, out, 0x8000u /* USHORT UNICODE_STRING wire limit */, &err, 87u))
        return hr_win32(err ? err : 998u);
    if (!allow_empty && out.empty()) return HR_INVALID_PARAMETER;
    return HR_OK;
}

HRESULT probe_read_opt(const void *p, size_t n)
{
    if (!n) return HR_OK;
    if (!p) return HR_INVALID_PARAMETER;
    return tt_probe_read(p, n) ? HR_OK : HR_NOACCESS;
}

HRESULT probe_write_req(void *p, size_t n)
{
    if (!p) return HR_INVALID_PARAMETER;
    if (!n) return HR_OK;
    return tt_probe_write(p, n) ? HR_OK : HR_NOACCESS;
}

[[gnu::always_inline]] inline HRESULT probe_write_buf(void *p, DWORD sz)
{
    if (!sz) return HR_OK;
    if (!p) return HR_INVALID_PARAMETER;
    return tt_probe_write(p, sz) ? HR_OK : HR_NOACCESS;
}

std::u16string to_u16(const std::string &s) { return tt_ascii_to_u16(s); }
bool u16_ieq(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }

/* ---- Logical drive & NT volume helpers ---- */
std::string logical_drives()
{
    typedef DWORD (WINAPI *gld_t)(void);
    static void *gld_slot_ = nullptr;
    auto gld = (gld_t)tt_cached_builtin(&gld_slot_, "kernel32", "GetLogicalDrives");
    DWORD mask = gld ? gld() : 0;
    std::string r;
    for (int i = 0; i < 26; i++) if ((mask >> i) & 1u) r.push_back((char)('A' + i));
    return r;
}

struct vol_entry {
    char drive;
    std::u16string nt_name;   /* e.g. \Device\HarddiskVolume1 */
};

std::vector<vol_entry> enumerate_volumes()
{
    std::vector<vol_entry> out;
    for (char d : logical_drives()) {
        std::string nt = tt_fp::nt_volume(d);
        if (!nt.empty()) out.push_back({ d, to_u16(nt) });
    }
    return out;
}

/* Resolve a volume name (NT device path, volume GUID path, DOS path, or \DosDevices\X:) into a
 * drive letter and optional trailing relative path (including leading '\' when present). */
bool resolve_volume_to_drive(const std::u16string &in, char &drive_out, std::u16string &tail_out)
{
    drive_out = 0;
    tail_out.clear();
    if (in.empty()) return false;

    /* Scan only the leading ASCII span so non-ASCII characters in trailing path components work. */
    size_t ascii_len = 0;
    while (ascii_len < in.size() && in[ascii_len] <= 0x7F) ascii_len++;
    std::string u8;
    u8.reserve(ascii_len);
    for (size_t i = 0; i < ascii_len; i++) u8.push_back((char)in[i]);

    auto has_drive = [](char d) -> bool {
        char u = (char)toupper((unsigned char)d);
        return u >= 'A' && u <= 'Z' && logical_drives().find(u) != std::string::npos;
    };

    /* 1. NT device path: \Device\HarddiskVolumeN[\...] or \\?\GLOBALROOT\Device\HarddiskVolumeN[\...] */
    size_t pos = 0;
    if (!strncasecmp(u8.c_str(), "\\\\?\\GLOBALROOT\\", 15) || !strncasecmp(u8.c_str(), "\\??\\GLOBALROOT\\", 15)) pos = 14;
    else if (!strncasecmp(u8.c_str(), "\\GLOBAL??\\GLOBALROOT\\", 21)) pos = 20;

    if (u8.size() > pos + 22 && !strncasecmp(u8.c_str() + pos, "\\Device\\HarddiskVolume", 22)) {
        size_t num_start = pos + 22;
        size_t num_end = num_start;
        while (num_end < u8.size() && u8[num_end] != '\\') num_end++;
        if (num_end == in.size() || (num_end < u8.size() && u8[num_end] == '\\')) {
            char d = tt_fp::nt_volume_letter(u8.data() + num_start, num_end - num_start);
            if (d && has_drive(d)) {
                drive_out = d;
                if (num_end < in.size() && !(num_end + 1 == in.size() && in[num_end] == u'\\'))
                    tail_out = in.substr(num_end);
                return true;
            }
        }
        return false;
    }

    /* 2. Volume GUID path: \\?\Volume{guid}[\...], \??\Volume{guid}[\...], \DosDevices\Volume{guid}[\...] */
    size_t vpos = std::string::npos;
    if (!strncasecmp(u8.c_str(), "\\\\?\\Volume{", 11)) vpos = 10;
    else if (!strncasecmp(u8.c_str(), "\\??\\Volume{", 11)) vpos = 10;
    else if (!strncasecmp(u8.c_str(), "\\DosDevices\\Volume{", 19)) vpos = 18;
    else if (!strncasecmp(u8.c_str(), "\\GLOBAL??\\Volume{", 17)) vpos = 16;
    if (vpos != std::string::npos && u8.size() >= vpos + 38) {
        size_t after = vpos + 38;
        if (after == in.size() || (after < u8.size() && u8[after] == '\\')) {
            char d = tt_fp::volume_letter(u8.substr(vpos, 38));
            if (d && has_drive(d)) {
                drive_out = (char)toupper((unsigned char)d);
                if (after < in.size() && !(after + 1 == in.size() && in[after] == u'\\'))
                    tail_out = in.substr(after);
                return true;
            }
        }
        return false;
    }

    /* 3. Drive letter forms: X:, X:\..., \??\X:[\...], \DosDevices\X:[\...], \\?\X:[\...] */
    size_t dpos = 0;
    if (!strncasecmp(u8.c_str(), "\\??\\", 4) || !strncasecmp(u8.c_str(), "\\\\?\\", 4)) dpos = 4;
    else if (!strncasecmp(u8.c_str(), "\\DosDevices\\", 12)) dpos = 12;
    else if (!strncasecmp(u8.c_str(), "\\GLOBAL??\\", 10)) dpos = 10;
    if (dpos + 2 <= u8.size() && isalpha((unsigned char)u8[dpos]) && u8[dpos + 1] == ':' &&
        (dpos + 2 == in.size() || (dpos + 2 < u8.size() && u8[dpos + 2] == '\\'))) {
        if (has_drive(u8[dpos])) {
            drive_out = (char)toupper((unsigned char)u8[dpos]);
            size_t after = dpos + 2;
            if (after < in.size() && !(after + 1 == in.size() && in[after] == u'\\'))
                tail_out = in.substr(after);
            return true;
        }
    }
    return false;
}

bool resolve_volume_path(const std::u16string &in, char &drive_out, std::u16string &tail_out)
{
    return resolve_volume_to_drive(in, drive_out, tail_out);
}

/* ---- In-process Filter Manager state & handle registry ---- */
struct filter_instance {
    std::u16string filter_name;
    std::u16string volume_name;
    std::u16string instance_name;
    std::u16string altitude;
    ULONG frame_id = 0;
};

struct filter_record {
    std::u16string name;
    std::u16string altitude;
    ULONG frame_id = 0;
};

enum class flt_handle_kind {
    filter,
    filter_find,
    volume,
    volume_find,
    instance,
    instance_find,
    vol_instance_find,
    comm_port,
};

struct flt_handle {
    flt_handle_kind kind;
    std::u16string name;
    std::u16string secondary;
    std::u16string tertiary;
    size_t index = 0;
    std::vector<filter_record> filters;
    std::vector<vol_entry> volumes;
    std::vector<filter_instance> instances;
};

struct flt_state {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::vector<filter_record> filters;
    std::vector<filter_instance> instances;
    std::unordered_map<uintptr_t, std::unique_ptr<flt_handle>> handles;
    uintptr_t next_handle = 0x464C0010u;   /* distinct non-zero 4-aligned pseudo-handle values */
};

static flt_state *g_flt_state = nullptr;
static WINAPI __attribute__((noinline, cold)) flt_state *state_init_slow()
{
    alignas(flt_state) static unsigned char buf[sizeof(flt_state)];
    static flt_state *s = new (buf) flt_state();
    __atomic_store_n(&g_flt_state, s, __ATOMIC_RELEASE);
    return s;
}
static inline flt_state &state()
{
    flt_state *p = __atomic_load_n(&g_flt_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *state_init_slow();
}

static bool try_copy_u16(std::u16string &dst, const std::u16string &src) noexcept
{
    if (!tt::try_str_reserve(dst, src.size())) return false;
    dst.assign(src);
    return true;
}

static bool try_copy_filter(filter_record &dst, const filter_record &src) noexcept
{
    if (!try_copy_u16(dst.name, src.name) || !try_copy_u16(dst.altitude, src.altitude))
        return false;
    dst.frame_id = src.frame_id;
    return true;
}

static bool try_copy_instance(filter_instance &dst, const filter_instance &src) noexcept
{
    if (!try_copy_u16(dst.filter_name, src.filter_name) ||
        !try_copy_u16(dst.volume_name, src.volume_name) ||
        !try_copy_u16(dst.instance_name, src.instance_name) ||
        !try_copy_u16(dst.altitude, src.altitude))
        return false;
    dst.frame_id = src.frame_id;
    return true;
}

HANDLE alloc_handle_locked(flt_state &s, std::unique_ptr<flt_handle> h)
{
    if (!tt::try_hash_insert_probe(s.handles)) return INVALID_HANDLE_VALUE;
    uintptr_t id = s.next_handle;
    s.next_handle += 4;
    if (s.next_handle < 0x464C0010u) s.next_handle = 0x464C0010u;
    s.handles.emplace(id, std::move(h));
    return (HANDLE)id;
}

flt_handle *lookup_handle_locked(flt_state &s, HANDLE h, flt_handle_kind kind)
{
    if (!h || h == INVALID_HANDLE_VALUE) return nullptr;
    auto it = s.handles.find((uintptr_t)h);
    if (it == s.handles.end() || it->second->kind != kind) return nullptr;
    return it->second.get();
}

HRESULT close_handle(HANDLE h, flt_handle_kind kind)
{
    flt_state &s = state();
    tt::SysvScopedLock l(s.lock);
    if (!h || h == INVALID_HANDLE_VALUE) return HR_INVALID_HANDLE;
    auto it = s.handles.find((uintptr_t)h);
    if (it == s.handles.end() || it->second->kind != kind) return HR_INVALID_HANDLE;
    s.handles.erase(it);
    return HR_OK;
}

ULONG count_filter_instances_locked(const flt_state &s, const std::u16string &fname)
{
    ULONG c = 0;
    for (const auto &inst : s.instances)
        if (u16_ieq(inst.filter_name, fname)) c++;
    return c;
}

std::unique_ptr<flt_handle> make_flt_handle()
{
    return std::unique_ptr<flt_handle>(new (std::nothrow) flt_handle());
}

HRESULT write_serialized(const std::vector<uint8_t> &raw, void *buf, DWORD buf_sz, DWORD *bytes_ret)
{
    DWORD need = (DWORD)raw.size();
    if (!tt_poke_copy(bytes_ret, &need, sizeof need)) return HR_NOACCESS;
    if (buf_sz < need) return HR_INSUFFICIENT_BUFFER;
    if (need && !tt_poke_copy(buf, raw.data(), need)) return HR_NOACCESS;
    return HR_OK;
}

/* ---- Struct serializers (host-local staging, zero guest writes under lock) ---- */
HRESULT serialize_filter_local(const filter_record &f, ULONG ninst, DWORD cls, std::vector<uint8_t> &out)
{
    const size_t name_bytes = f.name.size() * sizeof(WCHAR);
    const size_t alt_bytes = f.altitude.size() * sizeof(WCHAR);
    if (name_bytes > 0xFFFFu || alt_bytes > 0xFFFFu) return HR_INVALID_PARAMETER;

    switch (cls) {
    case 0 /* FilterFullInformation */: {
        size_t need = offsetof(flt_full_info, FilterNameBuffer) + name_bytes;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_full_info hdr = {};
        hdr.FrameID = f.frame_id;
        hdr.NumberOfInstances = ninst;
        hdr.FilterNameLength = (USHORT)name_bytes;
        memcpy(out.data(), &hdr, offsetof(flt_full_info, FilterNameBuffer));
        if (name_bytes) memcpy(out.data() + offsetof(flt_full_info, FilterNameBuffer), f.name.data(), name_bytes);
        return HR_OK;
    }
    case 1 /* FilterAggregateBasicInformation */: {
        size_t off_name = sizeof(flt_agg_basic_info);
        size_t off_alt = off_name + name_bytes;
        if (off_alt > 0xFFFFu) return HR_INVALID_PARAMETER;
        size_t need = off_alt + alt_bytes;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_agg_basic_info hdr = {};
        hdr.Flags = FLTFL_ASI_IS_MINIFILTER;
        hdr.Type.MiniFilter.FrameID = f.frame_id;
        hdr.Type.MiniFilter.NumberOfInstances = ninst;
        hdr.Type.MiniFilter.FilterNameLength = (USHORT)name_bytes;
        hdr.Type.MiniFilter.FilterNameBufferOffset = (USHORT)off_name;
        hdr.Type.MiniFilter.FilterAltitudeLength = (USHORT)alt_bytes;
        hdr.Type.MiniFilter.FilterAltitudeBufferOffset = (USHORT)off_alt;
        memcpy(out.data(), &hdr, sizeof hdr);
        if (name_bytes) memcpy(out.data() + off_name, f.name.data(), name_bytes);
        if (alt_bytes) memcpy(out.data() + off_alt, f.altitude.data(), alt_bytes);
        return HR_OK;
    }
    case 2 /* FilterAggregateStandardInformation */: {
        size_t off_name = sizeof(flt_agg_std_info);
        size_t off_alt = off_name + name_bytes;
        if (off_alt > 0xFFFFu) return HR_INVALID_PARAMETER;
        size_t need = off_alt + alt_bytes;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_agg_std_info hdr = {};
        hdr.Flags = FLTFL_ASI_IS_MINIFILTER;
        hdr.Type.MiniFilter.FrameID = f.frame_id;
        hdr.Type.MiniFilter.NumberOfInstances = ninst;
        hdr.Type.MiniFilter.FilterNameLength = (USHORT)name_bytes;
        hdr.Type.MiniFilter.FilterNameBufferOffset = (USHORT)off_name;
        hdr.Type.MiniFilter.FilterAltitudeLength = (USHORT)alt_bytes;
        hdr.Type.MiniFilter.FilterAltitudeBufferOffset = (USHORT)off_alt;
        memcpy(out.data(), &hdr, sizeof hdr);
        if (name_bytes) memcpy(out.data() + off_name, f.name.data(), name_bytes);
        if (alt_bytes) memcpy(out.data() + off_alt, f.altitude.data(), alt_bytes);
        return HR_OK;
    }
    default:
        return HR_INVALID_PARAMETER;
    }
}

HRESULT serialize_volume_local(const vol_entry &v, DWORD cls, std::vector<uint8_t> &out)
{
    const size_t name_bytes = v.nt_name.size() * sizeof(WCHAR);
    if (name_bytes > 0xFFFFu) return HR_INVALID_PARAMETER;

    switch (cls) {
    case 0 /* FilterVolumeBasicInformation */: {
        size_t need = offsetof(flt_vol_basic_info, FilterVolumeName) + name_bytes;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_vol_basic_info hdr = {};
        hdr.FilterVolumeNameLength = (USHORT)name_bytes;
        memcpy(out.data(), &hdr, offsetof(flt_vol_basic_info, FilterVolumeName));
        if (name_bytes) memcpy(out.data() + offsetof(flt_vol_basic_info, FilterVolumeName), v.nt_name.data(), name_bytes);
        return HR_OK;
    }
    case 1 /* FilterVolumeStandardInformation */: {
        size_t need = offsetof(flt_vol_std_info, FilterVolumeName) + name_bytes;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_vol_std_info hdr = {};
        hdr.FileSystemType = FLT_FSTYPE_NTFS;
        hdr.FilterVolumeNameLength = (USHORT)name_bytes;
        memcpy(out.data(), &hdr, offsetof(flt_vol_std_info, FilterVolumeName));
        if (name_bytes) memcpy(out.data() + offsetof(flt_vol_std_info, FilterVolumeName), v.nt_name.data(), name_bytes);
        return HR_OK;
    }
    default:
        return HR_INVALID_PARAMETER;
    }
}

HRESULT serialize_instance_local(const filter_instance &inst, DWORD cls, std::vector<uint8_t> &out)
{
    const size_t iname_b = inst.instance_name.size() * sizeof(WCHAR);
    const size_t alt_b   = inst.altitude.size() * sizeof(WCHAR);
    const size_t vol_b   = inst.volume_name.size() * sizeof(WCHAR);
    const size_t fname_b = inst.filter_name.size() * sizeof(WCHAR);
    if (iname_b > 0xFFFFu || alt_b > 0xFFFFu || vol_b > 0xFFFFu || fname_b > 0xFFFFu) return HR_INVALID_PARAMETER;

    switch (cls) {
    case 0 /* InstanceBasicInformation */: {
        size_t off_in = sizeof(flt_inst_basic_info);
        size_t need = off_in + iname_b;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_inst_basic_info hdr = {};
        hdr.InstanceNameLength = (USHORT)iname_b;
        hdr.InstanceNameBufferOffset = (USHORT)off_in;
        memcpy(out.data(), &hdr, sizeof hdr);
        if (iname_b) memcpy(out.data() + off_in, inst.instance_name.data(), iname_b);
        return HR_OK;
    }
    case 1 /* InstancePartialInformation */: {
        size_t off_in = sizeof(flt_inst_partial_info);
        size_t off_alt = off_in + iname_b;
        if (off_alt > 0xFFFFu) return HR_INVALID_PARAMETER;
        size_t need = off_alt + alt_b;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_inst_partial_info hdr = {};
        hdr.InstanceNameLength = (USHORT)iname_b;
        hdr.InstanceNameBufferOffset = (USHORT)off_in;
        hdr.AltitudeLength = (USHORT)alt_b;
        hdr.AltitudeBufferOffset = (USHORT)off_alt;
        memcpy(out.data(), &hdr, sizeof hdr);
        if (iname_b) memcpy(out.data() + off_in, inst.instance_name.data(), iname_b);
        if (alt_b) memcpy(out.data() + off_alt, inst.altitude.data(), alt_b);
        return HR_OK;
    }
    case 2 /* InstanceFullInformation */: {
        size_t off_in  = sizeof(flt_inst_full_info);
        size_t off_alt = off_in + iname_b;
        size_t off_vol = off_alt + alt_b;
        size_t off_fn  = off_vol + vol_b;
        if (off_fn > 0xFFFFu) return HR_INVALID_PARAMETER;
        size_t need = off_fn + fname_b;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_inst_full_info hdr = {};
        hdr.InstanceNameLength = (USHORT)iname_b;
        hdr.InstanceNameBufferOffset = (USHORT)off_in;
        hdr.AltitudeLength = (USHORT)alt_b;
        hdr.AltitudeBufferOffset = (USHORT)off_alt;
        hdr.VolumeNameLength = (USHORT)vol_b;
        hdr.VolumeNameBufferOffset = (USHORT)off_vol;
        hdr.FilterNameLength = (USHORT)fname_b;
        hdr.FilterNameBufferOffset = (USHORT)off_fn;
        memcpy(out.data(), &hdr, sizeof hdr);
        if (iname_b) memcpy(out.data() + off_in, inst.instance_name.data(), iname_b);
        if (alt_b) memcpy(out.data() + off_alt, inst.altitude.data(), alt_b);
        if (vol_b) memcpy(out.data() + off_vol, inst.volume_name.data(), vol_b);
        if (fname_b) memcpy(out.data() + off_fn, inst.filter_name.data(), fname_b);
        return HR_OK;
    }
    case 3 /* InstanceAggregateStandardInformation */: {
        size_t off_in  = sizeof(flt_inst_agg_std_info);
        size_t off_alt = off_in + iname_b;
        size_t off_vol = off_alt + alt_b;
        size_t off_fn  = off_vol + vol_b;
        if (off_fn > 0xFFFFu) return HR_INVALID_PARAMETER;
        size_t need = off_fn + fname_b;
        out.clear();
        if (!tt::try_vec_grow(out, need)) return HR_NOT_ENOUGH_MEMORY;
        out.assign(need, 0);
        flt_inst_agg_std_info hdr = {};
        hdr.Flags = FLTFL_IASI_IS_MINIFILTER;
        hdr.Type.MiniFilter.FrameID = inst.frame_id;
        hdr.Type.MiniFilter.VolumeFileSystemType = FLT_FSTYPE_NTFS;
        hdr.Type.MiniFilter.InstanceNameLength = (USHORT)iname_b;
        hdr.Type.MiniFilter.InstanceNameBufferOffset = (USHORT)off_in;
        hdr.Type.MiniFilter.AltitudeLength = (USHORT)alt_b;
        hdr.Type.MiniFilter.AltitudeBufferOffset = (USHORT)off_alt;
        hdr.Type.MiniFilter.VolumeNameLength = (USHORT)vol_b;
        hdr.Type.MiniFilter.VolumeNameBufferOffset = (USHORT)off_vol;
        hdr.Type.MiniFilter.FilterNameLength = (USHORT)fname_b;
        hdr.Type.MiniFilter.FilterNameBufferOffset = (USHORT)off_fn;
        memcpy(out.data(), &hdr, sizeof hdr);
        if (iname_b) memcpy(out.data() + off_in, inst.instance_name.data(), iname_b);
        if (alt_b) memcpy(out.data() + off_alt, inst.altitude.data(), alt_b);
        if (vol_b) memcpy(out.data() + off_vol, inst.volume_name.data(), vol_b);
        if (fname_b) memcpy(out.data() + off_fn, inst.filter_name.data(), fname_b);
        return HR_OK;
    }
    default:
        return HR_INVALID_PARAMETER;
    }
}

} // namespace

/* ================================================================== exports */

static WINAPI HRESULT tt_FilterLoad(LPCWSTR lpFilterName)
{
    std::u16string name;
    HRESULT hr = read_guest_wstr(lpFilterName, name);
    if (hr != HR_OK) return hr;
    /* Kernel minifilter drivers cannot be loaded from user space under Linux. */
    TT_TRACE("FilterLoad(%s) -> ERROR_FILE_NOT_FOUND\n", tt::U8((const WCHAR *)name.c_str()).c_str());
    return HR_FILE_NOT_FOUND;
}

static WINAPI HRESULT tt_FilterUnload(LPCWSTR lpFilterName)
{
    std::u16string name;
    HRESULT hr = read_guest_wstr(lpFilterName, name);
    if (hr != HR_OK) return hr;
    flt_state &s = state();
    tt::SysvScopedLock l(s.lock);
    auto it = std::find_if(s.filters.begin(), s.filters.end(), [&](const filter_record &f) { return u16_ieq(f.name, name); });
    if (it == s.filters.end()) return HR_FLT_FILTER_NOT_FOUND;
    s.instances.erase(std::remove_if(s.instances.begin(), s.instances.end(),
        [&](const filter_instance &inst) { return u16_ieq(inst.filter_name, name); }), s.instances.end());
    s.filters.erase(it);
    return HR_OK;
}

static WINAPI HRESULT tt_FilterAttachAtAltitude(LPCWSTR lpFilterName, LPCWSTR lpVolumeName, LPCWSTR lpAltitude,
                                                 LPCWSTR lpInstanceName, DWORD dwCreatedInstanceNameLength,
                                                 LPWSTR lpCreatedInstanceName)
{
    std::u16string fname, vname, alt, iname;
    HRESULT hr = read_guest_wstr(lpFilterName, fname);
    if (hr != HR_OK) return hr;
    hr = read_guest_wstr(lpVolumeName, vname);
    if (hr != HR_OK) return hr;
    if (lpAltitude) {
        hr = read_guest_wstr(lpAltitude, alt);
        if (hr != HR_OK) return hr;
    }
    if (lpInstanceName) {
        hr = read_guest_wstr(lpInstanceName, iname);
        if (hr != HR_OK) return hr;
    }
    if (dwCreatedInstanceNameLength > 0) {
        hr = probe_write_buf(lpCreatedInstanceName, dwCreatedInstanceNameLength);
        if (hr != HR_OK) return hr;
    }

    char drive = 0;
    std::u16string tail;
    if (!resolve_volume_path(vname, drive, tail) || !tail.empty()) return HR_FLT_VOLUME_NOT_FOUND;
    std::u16string canon_vol = to_u16(tt_fp::nt_volume(drive));

    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        auto fit = std::find_if(s.filters.begin(), s.filters.end(), [&](const filter_record &f) { return u16_ieq(f.name, fname); });
        if (fit == s.filters.end()) return HR_FLT_FILTER_NOT_FOUND;

        if (iname.empty()) {
            if (!tt::try_str_reserve(iname, fname.size() + 9)) return HR_NOT_ENOUGH_MEMORY;
            iname.assign(fname);
            iname.append(u" Instance", 9);
        }
        if (alt.empty() && !try_copy_u16(alt, fit->altitude)) return HR_NOT_ENOUGH_MEMORY;
        for (const auto &ex : s.instances) {
            if (u16_ieq(ex.filter_name, fname) && u16_ieq(ex.volume_name, canon_vol) && u16_ieq(ex.instance_name, iname))
                return HR_FLT_INSTANCE_NAME_COLLISION;
        }
        if (lpCreatedInstanceName) {
            size_t need = (iname.size() + 1) * sizeof(WCHAR);
            if (dwCreatedInstanceNameLength < need) return HR_INSUFFICIENT_BUFFER;
        }
        filter_instance rec;
        if (!try_copy_u16(rec.filter_name, fit->name) ||
            !try_copy_u16(rec.instance_name, iname) ||
            !tt::try_vec_grow(s.instances, s.instances.size() + 1))
            return HR_NOT_ENOUGH_MEMORY;
        rec.volume_name = std::move(canon_vol);
        rec.altitude = std::move(alt);
        rec.frame_id = fit->frame_id;
        s.instances.push_back(std::move(rec));
    }
    if (lpCreatedInstanceName) {
        size_t bytes = (iname.size() + 1) * sizeof(WCHAR);
        if (!tt_poke_copy(lpCreatedInstanceName, iname.c_str(), bytes)) return HR_NOACCESS;
    }
    return HR_OK;
}

static WINAPI HRESULT tt_FilterAttach(LPCWSTR lpFilterName, LPCWSTR lpVolumeName, LPCWSTR lpInstanceName,
                                      DWORD dwCreatedInstanceNameLength, LPWSTR lpCreatedInstanceName)
{
    return tt_FilterAttachAtAltitude(lpFilterName, lpVolumeName, nullptr, lpInstanceName,
                                     dwCreatedInstanceNameLength, lpCreatedInstanceName);
}

static WINAPI HRESULT tt_FilterDetach(LPCWSTR lpFilterName, LPCWSTR lpVolumeName, LPCWSTR lpInstanceName)
{
    std::u16string fname, vname, iname;
    HRESULT hr = read_guest_wstr(lpFilterName, fname);
    if (hr != HR_OK) return hr;
    hr = read_guest_wstr(lpVolumeName, vname);
    if (hr != HR_OK) return hr;
    if (lpInstanceName) {
        hr = read_guest_wstr(lpInstanceName, iname);
        if (hr != HR_OK) return hr;
    }

    char drive = 0;
    std::u16string tail;
    if (!resolve_volume_path(vname, drive, tail) || !tail.empty()) return HR_FLT_VOLUME_NOT_FOUND;
    std::u16string canon_vol = to_u16(tt_fp::nt_volume(drive));

    flt_state &s = state();
    tt::SysvScopedLock l(s.lock);
    auto fit = std::find_if(s.filters.begin(), s.filters.end(), [&](const filter_record &f) { return u16_ieq(f.name, fname); });
    if (fit == s.filters.end()) return HR_FLT_FILTER_NOT_FOUND;

    auto it = std::find_if(s.instances.begin(), s.instances.end(), [&](const filter_instance &inst) {
        return u16_ieq(inst.filter_name, fname) && u16_ieq(inst.volume_name, canon_vol) &&
               (iname.empty() || u16_ieq(inst.instance_name, iname));
    });
    if (it == s.instances.end()) return HR_FLT_INSTANCE_NOT_FOUND;
    s.instances.erase(it);
    return HR_OK;
}

static WINAPI HRESULT tt_FilterConnectCommunicationPort(LPCWSTR lpPortName, DWORD dwOptions, LPCVOID lpContext,
                                                        WORD wSizeOfContext, void *lpSecurityAttributes,
                                                        HANDLE *hPort)
{
    (void)dwOptions;
    HRESULT hr = probe_write_req(hPort, sizeof *hPort);
    if (hr != HR_OK) return hr;
    *hPort = INVALID_HANDLE_VALUE;

    std::u16string port;
    hr = read_guest_wstr(lpPortName, port);
    if (hr != HR_OK) return hr;
    hr = probe_read_opt(lpContext, wSizeOfContext);
    if (hr != HR_OK) return hr;
    if (lpSecurityAttributes) {
        hr = probe_read_opt(lpSecurityAttributes, TT_64 ? 24 : 12);   /* sizeof(SECURITY_ATTRIBUTES) */
        if (hr != HR_OK) return hr;
    }

    TT_TRACE("FilterConnectCommunicationPort(%s) -> ERROR_FILE_NOT_FOUND\n", tt::U8((const WCHAR *)port.c_str()).c_str());
    return HR_FILE_NOT_FOUND;
}

static WINAPI HRESULT tt_FilterSendMessage(HANDLE hPort, LPVOID lpInBuffer, DWORD dwInBufferSize,
                                           LPVOID lpOutBuffer, DWORD dwOutBufferSize, DWORD *lpBytesReturned)
{
    HRESULT hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_read_opt(lpInBuffer, dwInBufferSize);
    if (hr != HR_OK) return hr;
    hr = probe_write_buf(lpOutBuffer, dwOutBufferSize);
    if (hr != HR_OK) return hr;

    flt_state &s = state();
    tt::SysvScopedLock l(s.lock);
    if (!lookup_handle_locked(s, hPort, flt_handle_kind::comm_port)) return HR_INVALID_HANDLE;
    return HR_FILE_NOT_FOUND;
}

static WINAPI HRESULT tt_FilterGetMessage(HANDLE hPort, void *lpMessageBuffer, DWORD dwMessageBufferSize, void *lpOverlapped)
{
    if (!lpMessageBuffer || dwMessageBufferSize < sizeof(flt_msg_header)) return HR_INVALID_PARAMETER;
    HRESULT hr = probe_write_buf(lpMessageBuffer, dwMessageBufferSize);
    if (hr != HR_OK) return hr;
    if (lpOverlapped) {
        hr = probe_write_req(lpOverlapped, TT_64 ? 32 : 20);   /* sizeof(OVERLAPPED) */
        if (hr != HR_OK) return hr;
    }

    flt_state &s = state();
    tt::SysvScopedLock l(s.lock);
    if (!lookup_handle_locked(s, hPort, flt_handle_kind::comm_port)) return HR_INVALID_HANDLE;
    return HR_NO_MORE_ITEMS;
}

static WINAPI HRESULT tt_FilterReplyMessage(HANDLE hPort, void *lpReplyBuffer, DWORD dwReplyBufferSize)
{
    if (!lpReplyBuffer || dwReplyBufferSize < sizeof(flt_reply_header)) return HR_INVALID_PARAMETER;
    HRESULT hr = probe_read_opt(lpReplyBuffer, dwReplyBufferSize);
    if (hr != HR_OK) return hr;

    flt_state &s = state();
    tt::SysvScopedLock l(s.lock);
    if (!lookup_handle_locked(s, hPort, flt_handle_kind::comm_port)) return HR_INVALID_HANDLE;
    return HR_FILE_NOT_FOUND;
}

static WINAPI HRESULT tt_FilterCreate(LPCWSTR lpFilterName, HANDLE *hFilter)
{
    HRESULT hr = probe_write_req(hFilter, sizeof *hFilter);
    if (hr != HR_OK) return hr;
    *hFilter = INVALID_HANDLE_VALUE;

    std::u16string name;
    hr = read_guest_wstr(lpFilterName, name);
    if (hr != HR_OK) return hr;

    auto h = make_flt_handle();
    if (!h) return HR_NOT_ENOUGH_MEMORY;
    HANDLE out_h = INVALID_HANDLE_VALUE;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        auto it = std::find_if(s.filters.begin(), s.filters.end(), [&](const filter_record &f) { return u16_ieq(f.name, name); });
        if (it == s.filters.end()) return HR_FLT_FILTER_NOT_FOUND;
        h->kind = flt_handle_kind::filter;
        if (!try_copy_u16(h->name, it->name)) return HR_NOT_ENOUGH_MEMORY;
        out_h = alloc_handle_locked(s, std::move(h));
        if (out_h == INVALID_HANDLE_VALUE) return HR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke_copy(hFilter, &out_h, sizeof out_h)) {
        close_handle(out_h, flt_handle_kind::filter);
        return HR_NOACCESS;
    }
    return HR_OK;
}

static WINAPI HRESULT tt_FilterClose(HANDLE hFilter)
{
    return close_handle(hFilter, flt_handle_kind::filter);
}

static WINAPI HRESULT tt_FilterGetInformation(HANDLE hFilter, DWORD dwInformationClass, LPVOID lpBuffer,
                                              DWORD dwBufferSize, DWORD *lpBytesReturned)
{
    HRESULT hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 2) return HR_INVALID_PARAMETER;

    std::vector<uint8_t> raw;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        flt_handle *fh = lookup_handle_locked(s, hFilter, flt_handle_kind::filter);
        if (!fh) return HR_INVALID_HANDLE;
        auto it = std::find_if(s.filters.begin(), s.filters.end(), [&](const filter_record &f) { return u16_ieq(f.name, fh->name); });
        if (it == s.filters.end()) return HR_FLT_FILTER_NOT_FOUND;
        hr = serialize_filter_local(*it, count_filter_instances_locked(s, it->name), dwInformationClass, raw);
        if (hr != HR_OK) return hr;
    }
    return write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
}

static WINAPI HRESULT tt_FilterFindFirst(DWORD dwInformationClass, LPVOID lpBuffer, DWORD dwBufferSize,
                                         DWORD *lpBytesReturned, HANDLE *lpFilterFind)
{
    HRESULT hr = probe_write_req(lpFilterFind, sizeof *lpFilterFind);
    if (hr != HR_OK) return hr;
    *lpFilterFind = INVALID_HANDLE_VALUE;
    hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 2) return HR_INVALID_PARAMETER;

    std::vector<uint8_t> raw;
    std::vector<filter_record> snap;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        if (s.filters.empty()) return HR_NO_MORE_ITEMS;
        hr = serialize_filter_local(s.filters[0], count_filter_instances_locked(s, s.filters[0].name), dwInformationClass, raw);
        if (hr != HR_OK) return hr;
        if (dwBufferSize >= raw.size()) {
            if (!tt::try_vec_grow(snap, s.filters.size())) return HR_NOT_ENOUGH_MEMORY;
            for (const auto &fr : s.filters) {
                filter_record copy;
                if (!try_copy_filter(copy, fr)) return HR_NOT_ENOUGH_MEMORY;
                snap.push_back(std::move(copy));
            }
        }
    }
    hr = write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
    if (hr != HR_OK) return hr;
    auto h = make_flt_handle();
    if (!h) return HR_NOT_ENOUGH_MEMORY;
    h->kind = flt_handle_kind::filter_find;
    h->filters = std::move(snap);
    h->index = 1;
    HANDLE out_h = INVALID_HANDLE_VALUE;
    {
        tt::SysvScopedLock l(s.lock);
        out_h = alloc_handle_locked(s, std::move(h));
        if (out_h == INVALID_HANDLE_VALUE) return HR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke_copy(lpFilterFind, &out_h, sizeof out_h)) {
        close_handle(out_h, flt_handle_kind::filter_find);
        return HR_NOACCESS;
    }
    return HR_OK;
}

static WINAPI HRESULT tt_FilterFindNext(HANDLE hFilterFind, DWORD dwInformationClass, LPVOID lpBuffer,
                                        DWORD dwBufferSize, DWORD *lpBytesReturned)
{
    HRESULT hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 2) return HR_INVALID_PARAMETER;

    std::vector<uint8_t> raw;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        flt_handle *fh = lookup_handle_locked(s, hFilterFind, flt_handle_kind::filter_find);
        if (!fh) return HR_INVALID_HANDLE;
        if (fh->index >= fh->filters.size()) return HR_NO_MORE_ITEMS;
        const filter_record &f = fh->filters[fh->index];
        hr = serialize_filter_local(f, count_filter_instances_locked(s, f.name), dwInformationClass, raw);
        if (hr != HR_OK) return hr;
        if (dwBufferSize >= raw.size()) fh->index++;
    }
    return write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
}

static WINAPI HRESULT tt_FilterFindClose(HANDLE hFilterFind)
{
    return close_handle(hFilterFind, flt_handle_kind::filter_find);
}

static WINAPI HRESULT tt_FilterVolumeClose(HANDLE hVolume)
{
    return close_handle(hVolume, flt_handle_kind::volume);
}

static WINAPI HRESULT tt_FilterVolumeFindFirst(DWORD dwInformationClass, LPVOID lpBuffer, DWORD dwBufferSize,
                                               DWORD *lpBytesReturned, HANDLE *lpVolumeFind)
{
    HRESULT hr = probe_write_req(lpVolumeFind, sizeof *lpVolumeFind);
    if (hr != HR_OK) return hr;
    *lpVolumeFind = INVALID_HANDLE_VALUE;
    hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 1) return HR_INVALID_PARAMETER;

    std::vector<vol_entry> vols = enumerate_volumes();
    if (vols.empty()) return HR_NO_MORE_ITEMS;
    std::vector<uint8_t> raw;
    hr = serialize_volume_local(vols[0], dwInformationClass, raw);
    if (hr != HR_OK) return hr;
    hr = write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
    if (hr != HR_OK) return hr;

    auto h = make_flt_handle();
    if (!h) return HR_NOT_ENOUGH_MEMORY;
    h->kind = flt_handle_kind::volume_find;
    h->volumes = std::move(vols);
    h->index = 1;
    HANDLE out_h = INVALID_HANDLE_VALUE;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        out_h = alloc_handle_locked(s, std::move(h));
        if (out_h == INVALID_HANDLE_VALUE) return HR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke_copy(lpVolumeFind, &out_h, sizeof out_h)) {
        close_handle(out_h, flt_handle_kind::volume_find);
        return HR_NOACCESS;
    }
    return HR_OK;
}

static WINAPI HRESULT tt_FilterVolumeFindNext(HANDLE hVolumeFind, DWORD dwInformationClass, LPVOID lpBuffer,
                                              DWORD dwBufferSize, DWORD *lpBytesReturned)
{
    HRESULT hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 1) return HR_INVALID_PARAMETER;

    std::vector<uint8_t> raw;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        flt_handle *fh = lookup_handle_locked(s, hVolumeFind, flt_handle_kind::volume_find);
        if (!fh) return HR_INVALID_HANDLE;
        if (fh->index >= fh->volumes.size()) return HR_NO_MORE_ITEMS;
        hr = serialize_volume_local(fh->volumes[fh->index], dwInformationClass, raw);
        if (hr != HR_OK) return hr;
        if (dwBufferSize >= raw.size()) fh->index++;
    }
    return write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
}

static WINAPI HRESULT tt_FilterVolumeFindClose(HANDLE hVolumeFind)
{
    return close_handle(hVolumeFind, flt_handle_kind::volume_find);
}

static WINAPI HRESULT tt_FilterInstanceCreate(LPCWSTR lpFilterName, LPCWSTR lpVolumeName, LPCWSTR lpInstanceName,
                                              HANDLE *hInstance)
{
    HRESULT hr = probe_write_req(hInstance, sizeof *hInstance);
    if (hr != HR_OK) return hr;
    *hInstance = INVALID_HANDLE_VALUE;

    std::u16string fname, vname, iname;
    hr = read_guest_wstr(lpFilterName, fname);
    if (hr != HR_OK) return hr;
    hr = read_guest_wstr(lpVolumeName, vname);
    if (hr != HR_OK) return hr;
    if (lpInstanceName) {
        hr = read_guest_wstr(lpInstanceName, iname);
        if (hr != HR_OK) return hr;
    }

    char drive = 0;
    std::u16string tail;
    if (!resolve_volume_path(vname, drive, tail) || !tail.empty()) return HR_FLT_VOLUME_NOT_FOUND;
    std::u16string canon_vol = to_u16(tt_fp::nt_volume(drive));

    auto h = make_flt_handle();
    if (!h) return HR_NOT_ENOUGH_MEMORY;
    HANDLE out_h = INVALID_HANDLE_VALUE;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        auto fit = std::find_if(s.filters.begin(), s.filters.end(), [&](const filter_record &f) { return u16_ieq(f.name, fname); });
        if (fit == s.filters.end()) return HR_FLT_FILTER_NOT_FOUND;

        auto it = std::find_if(s.instances.begin(), s.instances.end(), [&](const filter_instance &inst) {
            return u16_ieq(inst.filter_name, fname) && u16_ieq(inst.volume_name, canon_vol) &&
                   (iname.empty() || u16_ieq(inst.instance_name, iname));
        });
        if (it == s.instances.end()) return HR_FLT_INSTANCE_NOT_FOUND;

        h->kind = flt_handle_kind::instance;
        if (!try_copy_u16(h->name, it->filter_name) ||
            !try_copy_u16(h->secondary, it->volume_name) ||
            !try_copy_u16(h->tertiary, it->instance_name))
            return HR_NOT_ENOUGH_MEMORY;
        out_h = alloc_handle_locked(s, std::move(h));
        if (out_h == INVALID_HANDLE_VALUE) return HR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke_copy(hInstance, &out_h, sizeof out_h)) {
        close_handle(out_h, flt_handle_kind::instance);
        return HR_NOACCESS;
    }
    return HR_OK;
}

static WINAPI HRESULT tt_FilterInstanceClose(HANDLE hInstance)
{
    return close_handle(hInstance, flt_handle_kind::instance);
}

static WINAPI HRESULT tt_FilterInstanceGetInformation(HANDLE hInstance, DWORD dwInformationClass, LPVOID lpBuffer,
                                                      DWORD dwBufferSize, DWORD *lpBytesReturned)
{
    HRESULT hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 3) return HR_INVALID_PARAMETER;

    std::vector<uint8_t> raw;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        flt_handle *fh = lookup_handle_locked(s, hInstance, flt_handle_kind::instance);
        if (!fh) return HR_INVALID_HANDLE;
        auto it = std::find_if(s.instances.begin(), s.instances.end(), [&](const filter_instance &inst) {
            return u16_ieq(inst.filter_name, fh->name) && u16_ieq(inst.volume_name, fh->secondary) &&
                   u16_ieq(inst.instance_name, fh->tertiary);
        });
        if (it == s.instances.end()) return HR_FLT_INSTANCE_NOT_FOUND;
        hr = serialize_instance_local(*it, dwInformationClass, raw);
        if (hr != HR_OK) return hr;
    }
    return write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
}

static WINAPI HRESULT tt_FilterInstanceFindFirst(LPCWSTR lpFilterName, DWORD dwInformationClass, LPVOID lpBuffer,
                                                 DWORD dwBufferSize, DWORD *lpBytesReturned, HANDLE *lpFilterInstanceFind)
{
    HRESULT hr = probe_write_req(lpFilterInstanceFind, sizeof *lpFilterInstanceFind);
    if (hr != HR_OK) return hr;
    *lpFilterInstanceFind = INVALID_HANDLE_VALUE;
    hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 3) return HR_INVALID_PARAMETER;

    std::u16string fname;
    hr = read_guest_wstr(lpFilterName, fname);
    if (hr != HR_OK) return hr;

    std::vector<uint8_t> raw;
    std::vector<filter_instance> matched;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        auto fit = std::find_if(s.filters.begin(), s.filters.end(), [&](const filter_record &f) { return u16_ieq(f.name, fname); });
        if (fit == s.filters.end()) return HR_FLT_FILTER_NOT_FOUND;

        for (const auto &inst : s.instances) {
            if (!u16_ieq(inst.filter_name, fname)) continue;
            filter_instance copy;
            if (!try_copy_instance(copy, inst) || !tt::try_vec_grow(matched, matched.size() + 1))
                return HR_NOT_ENOUGH_MEMORY;
            matched.push_back(std::move(copy));
        }
        if (matched.empty()) return HR_NO_MORE_ITEMS;
        hr = serialize_instance_local(matched[0], dwInformationClass, raw);
        if (hr != HR_OK) return hr;
    }
    hr = write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
    if (hr != HR_OK) return hr;
    auto h = make_flt_handle();
    if (!h) return HR_NOT_ENOUGH_MEMORY;
    h->kind = flt_handle_kind::instance_find;
    h->instances = std::move(matched);
    h->index = 1;
    HANDLE out_h = INVALID_HANDLE_VALUE;
    {
        tt::SysvScopedLock l(s.lock);
        out_h = alloc_handle_locked(s, std::move(h));
        if (out_h == INVALID_HANDLE_VALUE) return HR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke_copy(lpFilterInstanceFind, &out_h, sizeof out_h)) {
        close_handle(out_h, flt_handle_kind::instance_find);
        return HR_NOACCESS;
    }
    return HR_OK;
}

static WINAPI HRESULT tt_FilterInstanceFindNext(HANDLE hFilterInstanceFind, DWORD dwInformationClass, LPVOID lpBuffer,
                                                DWORD dwBufferSize, DWORD *lpBytesReturned)
{
    HRESULT hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 3) return HR_INVALID_PARAMETER;

    std::vector<uint8_t> raw;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        flt_handle *fh = lookup_handle_locked(s, hFilterInstanceFind, flt_handle_kind::instance_find);
        if (!fh) return HR_INVALID_HANDLE;
        if (fh->index >= fh->instances.size()) return HR_NO_MORE_ITEMS;
        hr = serialize_instance_local(fh->instances[fh->index], dwInformationClass, raw);
        if (hr != HR_OK) return hr;
        if (dwBufferSize >= raw.size()) fh->index++;
    }
    return write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
}

static WINAPI HRESULT tt_FilterInstanceFindClose(HANDLE hFilterInstanceFind)
{
    return close_handle(hFilterInstanceFind, flt_handle_kind::instance_find);
}

static WINAPI HRESULT tt_FilterVolumeInstanceFindFirst(LPCWSTR lpVolumeName, DWORD dwInformationClass, LPVOID lpBuffer,
                                                       DWORD dwBufferSize, DWORD *lpBytesReturned, HANDLE *lpVolumeInstanceFind)
{
    HRESULT hr = probe_write_req(lpVolumeInstanceFind, sizeof *lpVolumeInstanceFind);
    if (hr != HR_OK) return hr;
    *lpVolumeInstanceFind = INVALID_HANDLE_VALUE;
    hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 3) return HR_INVALID_PARAMETER;

    std::u16string vname;
    hr = read_guest_wstr(lpVolumeName, vname);
    if (hr != HR_OK) return hr;

    char drive = 0;
    std::u16string tail;
    if (!resolve_volume_path(vname, drive, tail) || !tail.empty()) return HR_FLT_VOLUME_NOT_FOUND;
    std::u16string canon_vol = to_u16(tt_fp::nt_volume(drive));

    std::vector<uint8_t> raw;
    std::vector<filter_instance> matched;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        for (const auto &inst : s.instances) {
            if (!u16_ieq(inst.volume_name, canon_vol)) continue;
            filter_instance copy;
            if (!try_copy_instance(copy, inst) || !tt::try_vec_grow(matched, matched.size() + 1))
                return HR_NOT_ENOUGH_MEMORY;
            matched.push_back(std::move(copy));
        }
        if (matched.empty()) return HR_NO_MORE_ITEMS;
        hr = serialize_instance_local(matched[0], dwInformationClass, raw);
        if (hr != HR_OK) return hr;
    }
    hr = write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
    if (hr != HR_OK) return hr;
    auto h = make_flt_handle();
    if (!h) return HR_NOT_ENOUGH_MEMORY;
    h->kind = flt_handle_kind::vol_instance_find;
    h->instances = std::move(matched);
    h->index = 1;
    HANDLE out_h = INVALID_HANDLE_VALUE;
    {
        tt::SysvScopedLock l(s.lock);
        out_h = alloc_handle_locked(s, std::move(h));
        if (out_h == INVALID_HANDLE_VALUE) return HR_NOT_ENOUGH_MEMORY;
    }
    if (!tt_poke_copy(lpVolumeInstanceFind, &out_h, sizeof out_h)) {
        close_handle(out_h, flt_handle_kind::vol_instance_find);
        return HR_NOACCESS;
    }
    return HR_OK;
}

static WINAPI HRESULT tt_FilterVolumeInstanceFindNext(HANDLE hVolumeInstanceFind, DWORD dwInformationClass, LPVOID lpBuffer,
                                                      DWORD dwBufferSize, DWORD *lpBytesReturned)
{
    HRESULT hr = probe_write_req(lpBytesReturned, sizeof *lpBytesReturned);
    if (hr != HR_OK) return hr;
    *lpBytesReturned = 0;
    hr = probe_write_buf(lpBuffer, dwBufferSize);
    if (hr != HR_OK) return hr;
    if (dwInformationClass > 3) return HR_INVALID_PARAMETER;

    std::vector<uint8_t> raw;
    flt_state &s = state();
    {
        tt::SysvScopedLock l(s.lock);
        flt_handle *fh = lookup_handle_locked(s, hVolumeInstanceFind, flt_handle_kind::vol_instance_find);
        if (!fh) return HR_INVALID_HANDLE;
        if (fh->index >= fh->instances.size()) return HR_NO_MORE_ITEMS;
        hr = serialize_instance_local(fh->instances[fh->index], dwInformationClass, raw);
        if (hr != HR_OK) return hr;
        if (dwBufferSize >= raw.size()) fh->index++;
    }
    return write_serialized(raw, lpBuffer, dwBufferSize, lpBytesReturned);
}

static WINAPI HRESULT tt_FilterVolumeInstanceFindClose(HANDLE hVolumeInstanceFind)
{
    return close_handle(hVolumeInstanceFind, flt_handle_kind::vol_instance_find);
}

static WINAPI HRESULT tt_FilterGetDosName(LPCWSTR lpVolumeName, LPWSTR lpDosName, DWORD dwDosNameBufferSize)
{
    std::u16string vname;
    HRESULT hr = read_guest_wstr(lpVolumeName, vname);
    if (hr != HR_OK) return hr;
    if (!lpDosName) return HR_INVALID_PARAMETER;
    size_t buf_bytes = 0;
    if (__builtin_mul_overflow((size_t)dwDosNameBufferSize, sizeof(WCHAR), &buf_bytes)) return HR_INVALID_PARAMETER;
    if (buf_bytes > 0) {
        hr = probe_write_req(lpDosName, buf_bytes);
        if (hr != HR_OK) return hr;
    }

    char drive = 0;
    std::u16string tail;
    if (!resolve_volume_path(vname, drive, tail)) return HR_FILE_NOT_FOUND;

    std::u16string out;
    out.push_back((char16_t)drive);
    out.push_back(u':');
    out += tail;

    if (dwDosNameBufferSize < out.size() + 1) return HR_INSUFFICIENT_BUFFER;
    memcpy(lpDosName, out.data(), out.size() * sizeof(WCHAR));
    lpDosName[out.size()] = 0;
    return HR_OK;
}

TT_EXPORTS("fltlib", fltlib,
    TT_X(FilterAttach),
    TT_X(FilterAttachAtAltitude),
    TT_X(FilterClose),
    TT_X(FilterConnectCommunicationPort),
    TT_X(FilterCreate),
    TT_X(FilterDetach),
    TT_X(FilterFindClose),
    TT_X(FilterFindFirst),
    TT_X(FilterFindNext),
    TT_X(FilterGetDosName),
    TT_X(FilterGetInformation),
    TT_X(FilterGetMessage),
    TT_X(FilterInstanceClose),
    TT_X(FilterInstanceCreate),
    TT_X(FilterInstanceFindClose),
    TT_X(FilterInstanceFindFirst),
    TT_X(FilterInstanceFindNext),
    TT_X(FilterInstanceGetInformation),
    TT_X(FilterLoad),
    TT_X(FilterReplyMessage),
    TT_X(FilterSendMessage),
    TT_X(FilterUnload),
    TT_X(FilterVolumeClose),
    TT_X(FilterVolumeFindClose),
    TT_X(FilterVolumeFindFirst),
    TT_X(FilterVolumeFindNext),
    TT_X(FilterVolumeInstanceFindClose),
    TT_X(FilterVolumeInstanceFindFirst),
    TT_X(FilterVolumeInstanceFindNext))
