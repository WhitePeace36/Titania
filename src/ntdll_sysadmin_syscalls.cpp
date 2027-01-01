/*
 * Administrative system calls (ntdll.dll Wave 7, Topic 539): the registry's hive maintenance calls, the boot / UEFI
 * driver entry calls, and the power / MUI / licensing / PnP / VDM leftovers, plus LdrAlternateResourcesEnabled.
 *   Registry (10):  NtCompactKeys, NtCompressKey, NtFreezeRegistry, NtThawRegistry, NtInitializeRegistry,
 *                   NtLockRegistryKey, NtQueryOpenSubKeys, NtQueryOpenSubKeysEx, NtSaveMergedKeys, NtLoadKey3
 *   Boot (21):      NtAddBootEntry, NtDeleteBootEntry, NtModifyBootEntry, NtEnumerateBootEntries,
 *                   NtQueryBootEntryOrder, NtSetBootEntryOrder, NtQueryBootOptions, NtSetBootOptions,
 *                   NtAddDriverEntry, NtDeleteDriverEntry, NtModifyDriverEntry, NtEnumerateDriverEntries,
 *                   NtQueryDriverEntryOrder, NtSetDriverEntryOrder, NtTranslateFilePath, NtFilterBootOption,
 *                   NtSerializeBoot, NtEnableLastKnownGood, NtDisableLastKnownGood,
 *                   NtSetSystemEnvironmentValue, NtSetSystemEnvironmentValueEx
 *   Misc (14):      NtDirectGraphicsCall, NtDrawText, NtFlushInstallUILanguage, NtGetDevicePowerState,
 *                   NtGetMUIRegistryInfo, NtIsSystemResumeAutomatic, NtIsUILanguageComitted,
 *                   NtLockProductActivationKeys, NtManageHotPatch, NtPlugPlayControl, NtSetDefaultHardErrorPort,
 *                   NtSetSystemPowerState, NtSetUuidSeed, NtVdmControl
 *   (+ paired Zw* exports; numbers and argument counts in syscall_table.inc).
 *
 * Every call probes the caller's pointers first the way Windows' ProbeForRead / ProbeForWrite do (alignment, then
 * range; a consumed PAGE_GUARD answers STATUS_GUARD_PAGE_VIOLATION), then checks privileges and handles in Windows'
 * order. Boot entries are read from the host's efivarfs (UEFI machines; BIOS machines answer STATUS_NOT_IMPLEMENTED
 * like Windows'); writing firmware variables or powering the host down is the host's business, so those calls
 * validate everything and then refuse with STATUS_ACCESS_DENIED (as SetFirmwareEnvironmentVariable does).
 */
#include "titania.h"
#include "util/keep_last_error.h"
extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
extern HANDLE tt_handle_alloc_counted(tt_object *o, DWORD access, bool inherit, bool counted);
extern bool tt_object_is_permanent(tt_object *o);
extern void tt_object_set_permanent(tt_object *o, bool on);
#include "nls.h"
#include "nt_internal.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/sd_tail.h"
#include "util/secureboot.h"
#include "util/try_alloc.h"
#include "util/win_id.h"
#include <algorithm>
#include <cstddef>
#include <cstring>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <memory>
#include <pthread.h>
#include <string>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <vector>

extern bool tt_key_export(tt_object *o, std::string *path, uint32_t *flags, int *view);         /* registry.cpp */
extern LONG tt_reg_save_merged(HANDLE high, HANDLE low, const char16_t *file);                 /* registry.cpp */
extern void tt_uuid_set_seed(const BYTE seed[6]);                                              /* security.cpp */

namespace {

constexpr NTSTATUS ST_OK                   = 0;
constexpr NTSTATUS ST_UNSUCCESSFUL         = (NTSTATUS)0xC0000001;
constexpr NTSTATUS ST_NOT_IMPLEMENTED      = (NTSTATUS)0xC0000002;
constexpr NTSTATUS ST_INVALID_INFO_CLASS   = (NTSTATUS)0xC0000003;
constexpr NTSTATUS ST_ACCESS_VIOLATION     = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE       = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAMETER    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY            = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_ACCESS_DENIED        = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL     = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_OBJECT_TYPE_MISMATCH = (NTSTATUS)0xC0000024;
constexpr NTSTATUS ST_OBJECT_NAME_COLLISION = (NTSTATUS)0xC0000035;
constexpr NTSTATUS ST_OBJECT_PATH_NOT_FOUND = (NTSTATUS)0xC000003A;
constexpr NTSTATUS ST_PRIVILEGE_NOT_HELD   = (NTSTATUS)0xC0000061;
constexpr NTSTATUS ST_NO_TOKEN             = (NTSTATUS)0xC000007C;
constexpr NTSTATUS ST_DISK_FULL            = (NTSTATUS)0xC000007F;
constexpr NTSTATUS ST_SHARING_VIOLATION    = (NTSTATUS)0xC0000043;
constexpr NTSTATUS ST_VARIABLE_NOT_FOUND   = (NTSTATUS)0xC0000100;
constexpr NTSTATUS ST_NOT_SUPPORTED        = (NTSTATUS)0xC00000BB;
constexpr NTSTATUS ST_KEY_DELETED          = (NTSTATUS)0xC000017C;
constexpr NTSTATUS ST_NOT_FOUND            = (NTSTATUS)0xC0000225;

/* privilege LUIDs */
constexpr DWORD SE_TCB = 7, SE_BACKUP = 17, SE_RESTORE = 18, SE_SHUTDOWN = 19, SE_SYSTEM_ENVIRONMENT = 22;

/* registry rights (specific bits) */
constexpr DWORD KEY_QUERY_VALUE_ = 0x1u, KEY_SET_VALUE_ = 0x2u, KEY_CREATE_SUB_KEY_ = 0x4u,
                KEY_ENUMERATE_SUB_KEYS_ = 0x8u;
constexpr DWORD KEY_READ_ = 0x00020019u;
constexpr DWORD FILE_WRITE_DATA_ = 0x2u;
constexpr DWORD PROCESS_QUERY_INFORMATION_ = 0x0400u, PROCESS_QUERY_LIMITED_INFORMATION_ = 0x1000u;

constexpr int TOKEN_KIND = 'K';   /* security.cpp's token objects */
constexpr int KIND_PORT_CONN = 0x4C504343, KIND_PORT_COMM = 0x4C50434D, KIND_PORT_WAITABLE = 0x4C504357;   /* ntdll_alpc_internal.h */

constexpr bool IS64 = sizeof(void *) == 8;

struct US_ { USHORT Length, MaximumLength; WCHAR *Buffer; };
static_assert(sizeof(US_) == (IS64 ? 16 : 8), "UNICODE_STRING size");

/* BOOT_ENTRY / EFI_DRIVER_ENTRY / FILE_PATH / BOOT_OPTIONS (ntexapi.h): ULONG fields only, same on both architectures */
constexpr ULONG BOOT_ENTRY_VERSION = 1, EFI_DRIVER_ENTRY_VERSION = 1, FILE_PATH_VERSION = 1, BOOT_OPTIONS_VERSION = 1;
constexpr ULONG BOOT_ENTRY_HDR = 28;           /* FIELD_OFFSET(BOOT_ENTRY, OsOptions) */
constexpr ULONG DRIVER_ENTRY_HDR = 20;         /* sizeof(EFI_DRIVER_ENTRY) */
constexpr ULONG FILE_PATH_HDR = 12;            /* FIELD_OFFSET(FILE_PATH, FilePath) */
constexpr ULONG BOOT_OPTIONS_HDR = 20;         /* FIELD_OFFSET(BOOT_OPTIONS, HeadlessRedirection) */
constexpr ULONG FILE_PATH_TYPE_MIN = 1 /* ARC */, FILE_PATH_TYPE_MAX = 4 /* EFI */, FILE_PATH_TYPE_EFI = 4;
constexpr ULONG BOOT_ENTRY_ATTRIBUTE_ACTIVE = 0x1, BOOT_ENTRY_ATTRIBUTE_WINDOWS = 0x4;
constexpr ULONG BOOT_OPTIONS_FIELD_VALID = 0x7;   /* COUNTDOWN | NEXT_BOOT_ENTRY_ID | HEADLESS_REDIRECTION */
constexpr ULONG EFI_VARIABLE_VALID_ATTRS = 0x7F;  /* NV | BS | RT | HW_ERROR | AUTH_WRITE | TIME_AUTH_WRITE | APPEND */

inline ULONG align4(ULONG v) { return (v + 3u) & ~3u; }

/* ---- caller memory ---- */

inline bool rd(const void *p, size_t n, size_t align, NTSTATUS *st) { return tt_probe_read_aligned(p, n, align, st); }
inline bool wr(void *p, size_t n, size_t align, NTSTATUS *st) { return tt_probe_write_aligned(p, n, align, st); }

/* ProbeForWriteUlong + read of the caller's in/out length */
bool rdwr_ulong(ULONG *p, ULONG *out, NTSTATUS *st)
{
    if (!wr(p, sizeof(ULONG), sizeof(ULONG), st)) return false;
    if (!tt_peek_copy(out, p, sizeof(ULONG))) { if (st) *st = ST_ACCESS_VIOLATION; return false; }
    return true;
}
bool put_ulong(ULONG *p, ULONG v) { return tt_poke_copy(p, &v, sizeof v); }

/* ProbeAndReadUnicodeString + ProbeForRead(Buffer, Length, sizeof(WCHAR)): a private copy */
bool read_us(const US_ *us, std::u16string &out, NTSTATUS *st)
{
    out.clear();
    if (!rd(us, sizeof(US_), sizeof(ULONG), st)) return false;
    US_ u{};
    if (!tt_peek_copy(&u, us, sizeof u)) { if (st) *st = ST_ACCESS_VIOLATION; return false; }
    if (u.Length & 1u) {
        if (st) *st = ST_INVALID_PARAMETER;
        return false;
    }
    if (!u.Length) return true;
    if (!rd(u.Buffer, u.Length, sizeof(WCHAR), st)) return false;
    if (!tt::try_str_reset_resize(out, u.Length / 2)) { if (st) *st = ST_NO_MEMORY; return false; }
    if (!tt_peek_copy(&out[0], u.Buffer, out.size() * 2)) { out.clear(); if (st) *st = ST_ACCESS_VIOLATION; return false; }
    return true;
}

/* a caller's variable-length structure that starts with Version and Length ULONGs (BOOT_ENTRY, EFI_DRIVER_ENTRY,
 * BOOT_OPTIONS, FILE_PATH): probe the header, then the whole Length, and copy it (min: the fixed part) */
NTSTATUS capture_sized(const void *p, size_t len_off, ULONG min, std::vector<uint8_t> &out)
{
    NTSTATUS st = 0;
    if (!rd(p, len_off + sizeof(ULONG), sizeof(ULONG), &st)) return st;
    ULONG len = 0;
    if (!tt_peek_copy(&len, (const uint8_t *)p + len_off, sizeof len)) return ST_ACCESS_VIOLATION;
    if (len < min) return ST_INVALID_PARAMETER;
    if (!rd(p, len, sizeof(ULONG), &st)) return st;
    std::vector<uint8_t>().swap(out);
    if ((size_t)len > out.max_size() || !tt::try_alloc_probe((size_t)len)) return ST_NO_MEMORY;
    out.reserve((size_t)len);
    out.resize((size_t)len);
    if (len && !tt_peek_copy(out.data(), p, len)) { out.clear(); return ST_ACCESS_VIOLATION; }
    return ST_OK;
}

ULONG get_ulong(const std::vector<uint8_t> &b, size_t off)
{
    ULONG v = 0;
    if (off + sizeof v <= b.size()) memcpy(&v, b.data() + off, sizeof v);
    return v;
}

/* ---- privileges ---- */

/* the registry's rule (registry.cpp need_privilege): a full administrator's token passes without enabling the
 * privilege first, anyone else needs it enabled */
bool reg_priv_missing(DWORD luid) { return tt_access_limited() && !tt_privilege_enabled(luid); }
/* Windows' SeSinglePrivilegeCheck: enabled in the effective token */
bool priv_missing(DWORD luid) { return !tt_privilege_enabled(luid); }

/* ---- registry keys ---- */

bool is_predefined_hkey(HANDLE k)
{
    uintptr_t v = (uintptr_t)k;
    if (IS64 && (v >> 32) == 0xFFFFFFFFu) v &= 0xFFFFFFFFu;
    return v >= 0x80000000u && v <= 0x80000007u;
}
bool is_hkcu(HANDLE k)
{
    uintptr_t v = (uintptr_t)k;
    if (IS64 && (v >> 32) == 0xFFFFFFFFu) v &= 0xFFFFFFFFu;
    return v == 0x80000001u;
}

/* a key handle granting `rights` (as ntdll.cpp key_ref: predefined keys are accepted) */
NTSTATUS key_handle(HANDLE k, DWORD rights, tt::Ref *ref_out = nullptr)
{
    if (is_predefined_hkey(k)) return ST_OK;
    tt::Ref r;
    DWORD a; if (NTSTATUS st = tt_nt_ref_rights(k, TT_OBJ_KEY, r, &a)) return st;
    if (rights && a && (a & rights) != rights) return ST_ACCESS_DENIED;
    if (ref_out) *ref_out = std::move(r);
    return ST_OK;
}

/* the key's path from HKLM ("M<path>") or HKEY_USERS ("U<path>"); false: an app hive's or a deleted key */
bool key_path(const tt::Ref &r, std::string &path)
{
    uint32_t flags = 0;
    int view = 0;
    return r && tt_key_export(r.get(), &path, &flags, &view);
}

/* a hive's root is a key directly below \REGISTRY\MACHINE or \REGISTRY\USER (SOFTWARE, SYSTEM, <sid>, loaded hives) */
bool is_hive_root_path(const std::string &p)
{
    return p.size() > 1 && (p[0] == 'M' || p[0] == 'U') && p.find('\\', 1) == std::string::npos;
}

/* NtCompressKey's check: a handle of a hive root (HKEY_CURRENT_USER is \REGISTRY\USER\<sid>); STATUS_KEY_DELETED */
NTSTATUS check_hive_root(HANDLE k, const tt::Ref &r)
{
    if (is_predefined_hkey(k)) return is_hkcu(k) ? ST_OK : ST_INVALID_PARAMETER;
    std::string p;
    if (!key_path(r, p)) return ST_KEY_DELETED;
    return is_hive_root_path(p) ? ST_OK : ST_INVALID_PARAMETER;
}

bool ieq_prefix(const std::string &s, const std::string &prefix)
{
    if (s.size() < prefix.size()) return false;
    for (size_t i = 0; i < prefix.size(); i++) {
        unsigned char a = (unsigned char)s[i], b = (unsigned char)prefix[i];
        if (a >= 'a' && a <= 'z') a = (unsigned char)(a - 32);
        if (b >= 'a' && b <= 'z') b = (unsigned char)(b - 32);
        if (a != b) return false;
    }
    return true;
}

/* the open key handles of this process strictly below the key at `root` ("M..." / "U..."), except `self` */
struct OpenSubKey { std::string path; };
void open_subkeys(const std::string &root, HANDLE self, std::vector<OpenSubKey> &out)
{
    out.clear();
    std::string prefix = root + "\\";
    int nh = tt_handle_enum(nullptr, 0, false);
    if (nh <= 0) return;
    std::vector<HANDLE> hs((size_t)nh + 16);
    int got = tt_handle_enum(hs.data(), (int)hs.size(), false);
    tt::Ref self_ref = tt::handle(self, 0);
    for (int i = 0; i < got; i++) {
        tt::Ref r = tt::handle(hs[i], 0);
        if (!r || r->type != TT_OBJ_KEY) continue;
        if (self_ref && r.get() == self_ref.get()) continue;
        std::string p;
        if (!key_path(r, p) || !ieq_prefix(p, prefix) || p.size() == prefix.size()) continue;
        out.push_back({ p });
    }
}

typedef NTSTATUS (WINAPI *NtLoadKeyEx_t)(const void *, const void *, ULONG, HANDLE, HANDLE, DWORD, HANDLE *, void *);

/* open the target key of NtQueryOpenSubKeys[Ex] (KEY_READ, as Windows) and find its path; it must be a hive root */
NTSTATUS open_hive_root(const void *oa, HANDLE *h, tt::Ref &ref_out, std::string &path)
{
    *h = nullptr;
    ref_out = tt::Ref();
    if (NTSTATUS st = tt_nt_open_key_ex_internal(h, KEY_READ_ | 0x0100u /* KEY_WOW64_64KEY */, oa, 0, true)) return st;
    tt::Ref r = tt::handle(*h, TT_OBJ_KEY);
    NTSTATUS st = !r || !key_path(r, path) ? ST_INVALID_PARAMETER : is_hive_root_path(path) ? ST_OK : ST_INVALID_PARAMETER;
    if (st) {
        if (r) tt_handle_close_if(*h, r.get());
        *h = nullptr;
        return st;
    }
    ref_out = std::move(r);
    return ST_OK;
}

/* "M..." / "U..." -> "\REGISTRY\MACHINE\..." / "\REGISTRY\USER\..." */
std::u16string nt_key_name(const std::string &p)
{
    std::u16string out = p[0] == 'M' ? u"\\REGISTRY\\MACHINE" : u"\\REGISTRY\\USER";
    if (p.size() > 1) {
        WCHAR *w = tt_u2w(p.c_str() + 1, (int)(p.size() - 1));
        if (w) {
            out += u"\\";
            out += (const char16_t *)w;
            free(w);
        }
    }
    return out;
}

NTSTATUS reg_error_status(LONG e)
{
    switch (e) {
    case 0: return ST_OK;
    case 2: return (NTSTATUS)0xC0000034;      /* ERROR_FILE_NOT_FOUND: STATUS_OBJECT_NAME_NOT_FOUND */
    case 3: return ST_OBJECT_PATH_NOT_FOUND;   /* ERROR_PATH_NOT_FOUND */
    case 5: return ST_ACCESS_DENIED;
    case 6: return ST_INVALID_HANDLE;
    case 8: case 14: return ST_NO_MEMORY;
    case 32: return ST_SHARING_VIOLATION;      /* ERROR_SHARING_VIOLATION */
    case 39: case 112: return ST_DISK_FULL;    /* ERROR_HANDLE_DISK_FULL / ERROR_DISK_FULL */
    case 87: return ST_INVALID_PARAMETER;
    case 109: return (NTSTATUS)0xC000014B;     /* ERROR_BROKEN_PIPE: STATUS_PIPE_BROKEN */
    case 183: return ST_OBJECT_NAME_COLLISION; /* ERROR_ALREADY_EXISTS */
    case 997: return (NTSTATUS)0x00000103;     /* ERROR_IO_PENDING: STATUS_PENDING */
    case 1018: return ST_KEY_DELETED;
    case 1314: return ST_PRIVILEGE_NOT_HELD;
    default: return ST_UNSUCCESSFUL;
    }
}

/* NtFreezeRegistry / NtThawRegistry: one freeze at a time, ended by NtThawRegistry or its timeout */
pthread_mutex_t freeze_lock = PTHREAD_MUTEX_INITIALIZER;
bool frozen = false;
uint64_t frozen_until_ms = 0;

uint64_t mono_ms(void)
{
    struct timespec ts = {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000u + (uint64_t)ts.tv_nsec / 1000000u;
}
bool freeze_active_locked(void)
{
    if (frozen && mono_ms() >= frozen_until_ms) frozen = false;
    return frozen;
}

/* ---- UEFI variables (efivarfs) ---- */

constexpr const char *EFI_GLOBAL_GUID = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
constexpr uint8_t EFI_GLOBAL_GUID_BYTES[16] = {
    0x61, 0xdf, 0xe4, 0x8b, 0xca, 0x93, 0xd2, 0x11,
    0xaa, 0x0d, 0x00, 0xe0, 0x98, 0x03, 0x2b, 0x8c
};
constexpr const char *EFIVARS = "/sys/firmware/efi/efivars";
constexpr size_t EFI_VAR_MAX = 65536;

bool uefi(void) { return tt_efi_is_uefi(); }

/* the data of an EFI global variable (without its attributes); false: missing or unreadable */
bool efi_read(const char *name, std::vector<uint8_t> &data)
{
    return tt_efi_read_var(name, EFI_GLOBAL_GUID_BYTES, data, nullptr, EFI_VAR_MAX);
}

/* the ids of BootOrder / DriverOrder (UINT16 each) */
void efi_order(const char *name, std::vector<ULONG> &ids)
{
    ids.clear();
    std::vector<uint8_t> d;
    if (!efi_read(name, d)) return;
    for (size_t i = 0; i + 1 < d.size(); i += 2) ids.push_back((ULONG)d[i] | ((ULONG)d[i + 1] << 8));
}

/* the ids of the Boot#### / Driver#### variables, ascending */
void efi_option_ids(const char *prefix, std::vector<ULONG> &ids)
{
    ids.clear();
    DIR *d = opendir(EFIVARS);
    if (!d) return;
    size_t pl = strlen(prefix);
    std::string suffix = std::string("-") + EFI_GLOBAL_GUID;
    while (dirent *e = readdir(d)) {
        const char *fn = e->d_name;
        size_t fl = strlen(fn);
        if (fl != pl + 4 + suffix.size() || strncmp(fn, prefix, pl) || strcasecmp(fn + pl + 4, suffix.c_str())) continue;
        ULONG id = 0;
        bool hex = true;
        for (size_t i = 0; i < 4 && hex; i++) {
            char c = fn[pl + i];
            int v = c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
            if (v < 0) hex = false;
            else id = (id << 4) | (ULONG)v;
        }
        if (hex) ids.push_back(id);
    }
    closedir(d);
    for (size_t i = 1; i < ids.size(); i++)
        for (size_t j = i; j > 0 && ids[j - 1] > ids[j]; j--) std::swap(ids[j - 1], ids[j]);
}

std::string option_var(const char *prefix, ULONG id)
{
    char b[32];
    snprintf(b, sizeof b, "%s%04X", prefix, (unsigned)(id & 0xFFFFu));
    return b;
}

/* an EFI_LOAD_OPTION: UINT32 Attributes, UINT16 FilePathListLength, CHAR16 Description[] (NUL), FilePathList, OptionalData */
struct LoadOption {
    ULONG attrs = 0;
    std::vector<uint8_t> desc;       /* UTF-16 with its NUL */
    std::vector<uint8_t> path;       /* EFI device path */
    std::vector<uint8_t> optional;
};
bool parse_load_option(const std::vector<uint8_t> &d, LoadOption &o)
{
    if (d.size() < 6) return false;
    memcpy(&o.attrs, d.data(), 4);
    USHORT fpl = (USHORT)(d[4] | (d[5] << 8));
    size_t p = 6;
    for (;; p += 2) {
        if (p + 1 >= d.size()) return false;
        if (!d[p] && !d[p + 1]) break;
    }
    o.desc.assign(d.begin() + 6, d.begin() + (ptrdiff_t)p + 2);
    p += 2;
    if (fpl > d.size() - p) return false;
    o.path.assign(d.begin() + (ptrdiff_t)p, d.begin() + (ptrdiff_t)(p + fpl));
    o.optional.assign(d.begin() + (ptrdiff_t)(p + fpl), d.end());
    return true;
}

void put32(std::vector<uint8_t> &b, size_t off, ULONG v) { memcpy(b.data() + off, &v, sizeof v); }

/* append a FILE_PATH of type EFI holding a device path at off */
void put_file_path(std::vector<uint8_t> &b, size_t off, const std::vector<uint8_t> &dp)
{
    put32(b, off, FILE_PATH_VERSION);
    put32(b, off + 4, FILE_PATH_HDR + (ULONG)dp.size());
    put32(b, off + 8, FILE_PATH_TYPE_EFI);
    if (!dp.empty()) memcpy(b.data() + off + FILE_PATH_HDR, dp.data(), dp.size());
}

/* BOOT_ENTRY_LIST / EFI_DRIVER_ENTRY_LIST of every Boot#### / Driver#### the firmware has */
bool build_entry_list(bool boot, std::vector<uint8_t> &out)
{
    out.clear();
    const char *prefix = boot ? "Boot" : "Driver";
    std::vector<ULONG> ids;
    efi_option_ids(prefix, ids);
    size_t prev = (size_t)-1;
    for (ULONG id : ids) {
        std::vector<uint8_t> raw;
        LoadOption o;
        if (!efi_read(option_var(prefix, id).c_str(), raw) || !parse_load_option(raw, o)) continue;
        size_t hdr = boot ? BOOT_ENTRY_HDR : DRIVER_ENTRY_HDR;
        size_t os_len = boot ? o.optional.size() : 0;
        size_t name_off = 0, path_off = 0, len = 0, elem = 0, next_sz = 0;
        if (__builtin_add_overflow(hdr, os_len, &name_off) ||
            __builtin_add_overflow(name_off, (size_t)3u, &name_off)) return false;
        name_off &= ~(size_t)3u;
        if (__builtin_add_overflow(name_off, o.desc.size(), &path_off) ||
            __builtin_add_overflow(path_off, (size_t)3u, &path_off)) return false;
        path_off &= ~(size_t)3u;
        if (__builtin_add_overflow(path_off, (size_t)FILE_PATH_HDR, &len) ||
            __builtin_add_overflow(len, o.path.size(), &len) ||
            __builtin_add_overflow(len, (size_t)7u, &elem)) return false;
        elem &= ~(size_t)3u;
        size_t at = out.size();
        if (__builtin_add_overflow(at, elem, &next_sz) || next_sz > 0xFFFFFFFFu) return false;
        if (!tt::try_vec_grow(out, next_sz)) return false;
        if (prev != (size_t)-1) put32(out, prev, (ULONG)(at - prev));
        out.resize(next_sz, 0);
        size_t e = at + 4;   /* NextEntryOffset (0 for the last), then the entry */
        if (boot) {
            ULONG attrs = (o.attrs & 1u) ? BOOT_ENTRY_ATTRIBUTE_ACTIVE : 0;
            if (o.optional.size() >= 8 && !memcmp(o.optional.data(), "WINDOWS", 8)) attrs |= BOOT_ENTRY_ATTRIBUTE_WINDOWS;
            put32(out, e, BOOT_ENTRY_VERSION);
            put32(out, e + 4, (ULONG)len);
            put32(out, e + 8, id);
            put32(out, e + 12, attrs);
            put32(out, e + 16, (ULONG)name_off);
            put32(out, e + 20, (ULONG)path_off);
            put32(out, e + 24, (ULONG)os_len);
            if (os_len) memcpy(out.data() + e + BOOT_ENTRY_HDR, o.optional.data(), os_len);
        } else {
            put32(out, e, EFI_DRIVER_ENTRY_VERSION);
            put32(out, e + 4, (ULONG)len);
            put32(out, e + 8, id);
            put32(out, e + 12, (ULONG)name_off);
            put32(out, e + 16, (ULONG)path_off);
        }
        memcpy(out.data() + e + name_off, o.desc.data(), o.desc.size());
        put_file_path(out, e + path_off, o.path);
        prev = at;
    }
    return true;
}

/* the checks every boot-store call makes after its probes: SeSystemEnvironmentPrivilege, then a UEFI firmware
 * (Windows on a BIOS machine: STATUS_NOT_IMPLEMENTED) */
NTSTATUS boot_store_gate(void)
{
    if (priv_missing(SE_SYSTEM_ENVIRONMENT)) return ST_PRIVILEGE_NOT_HELD;
    if (!uefi()) return ST_NOT_IMPLEMENTED;
    return ST_OK;
}

/* a captured FILE_PATH at off of a structure of size len: version, type and length inside the structure */
bool valid_file_path(const std::vector<uint8_t> &b, ULONG off, ULONG len)
{
    if ((off & 3u) || off > len || len - off < FILE_PATH_HDR) return false;
    ULONG fver = get_ulong(b, off), flen = get_ulong(b, off + 4), ftype = get_ulong(b, off + 8);
    return fver == FILE_PATH_VERSION && flen >= FILE_PATH_HDR && flen <= len - off &&
           ftype >= FILE_PATH_TYPE_MIN && ftype <= FILE_PATH_TYPE_MAX;
}

/* a NUL-terminated UTF-16 name at off of a structure of size len */
bool valid_name(const std::vector<uint8_t> &b, ULONG off, ULONG len)
{
    if ((off & 1u) || off >= len) return false;
    for (ULONG p = off; p + 1 < len; p += 2)
        if (!b[p] && !b[p + 1]) return true;
    return false;
}

/* ExpVerifyBootEntry: BOOT_ENTRY Version, OsOptions, FriendlyName and BootFilePath inside Length */
bool valid_boot_entry(const std::vector<uint8_t> &b)
{
    ULONG len = (ULONG)b.size();
    if (get_ulong(b, 0) != BOOT_ENTRY_VERSION) return false;
    ULONG os_len = get_ulong(b, 24);
    if (os_len > len - BOOT_ENTRY_HDR) return false;
    ULONG name_off = get_ulong(b, 16), path_off = get_ulong(b, 20);
    if (name_off < BOOT_ENTRY_HDR + os_len || path_off < BOOT_ENTRY_HDR + os_len) return false;
    return valid_name(b, name_off, len) && valid_file_path(b, path_off, len);
}

bool valid_driver_entry(const std::vector<uint8_t> &b)
{
    ULONG len = (ULONG)b.size();
    if (get_ulong(b, 0) != EFI_DRIVER_ENTRY_VERSION) return false;
    ULONG name_off = get_ulong(b, 12), path_off = get_ulong(b, 16);
    if (name_off < DRIVER_ENTRY_HDR || path_off < DRIVER_ENTRY_HDR) return false;
    return valid_name(b, name_off, len) && valid_file_path(b, path_off, len) &&
           get_ulong(b, path_off + 8) == FILE_PATH_TYPE_EFI;   /* EFI drivers load from EFI device paths */
}

/* NtAddBootEntry / NtAddDriverEntry */
NTSTATUS add_entry(bool boot, const void *entry, ULONG *id)
{
    NTSTATUS st = 0;
    if (id && !wr(id, sizeof(ULONG), sizeof(ULONG), &st)) return st;
    std::vector<uint8_t> b;
    if (NTSTATUS e = capture_sized(entry, 4, boot ? BOOT_ENTRY_HDR : DRIVER_ENTRY_HDR, b)) return e;
    if (NTSTATUS e = boot_store_gate()) return e;
    if (!(boot ? valid_boot_entry(b) : valid_driver_entry(b))) return ST_INVALID_PARAMETER;
    return ST_ACCESS_DENIED;   /* never writes the host's firmware variables */
}

/* NtModifyBootEntry / NtModifyDriverEntry: the entry must exist */
NTSTATUS modify_entry(bool boot, const void *entry)
{
    std::vector<uint8_t> b;
    if (NTSTATUS e = capture_sized(entry, 4, boot ? BOOT_ENTRY_HDR : DRIVER_ENTRY_HDR, b)) return e;
    if (NTSTATUS e = boot_store_gate()) return e;
    if (!(boot ? valid_boot_entry(b) : valid_driver_entry(b))) return ST_INVALID_PARAMETER;
    ULONG id = get_ulong(b, 8);
    if (id > 0xFFFFu) return ST_INVALID_PARAMETER;
    std::vector<uint8_t> raw;
    if (!efi_read(option_var(boot ? "Boot" : "Driver", id).c_str(), raw)) return ST_VARIABLE_NOT_FOUND;
    return ST_ACCESS_DENIED;
}

/* NtDeleteBootEntry / NtDeleteDriverEntry */
NTSTATUS delete_entry(bool boot, ULONG id)
{
    if (NTSTATUS e = boot_store_gate()) return e;
    if (id > 0xFFFFu) return ST_INVALID_PARAMETER;
    std::vector<uint8_t> raw;
    if (!efi_read(option_var(boot ? "Boot" : "Driver", id).c_str(), raw)) return ST_VARIABLE_NOT_FOUND;
    return ST_ACCESS_DENIED;
}

/* NtEnumerateBootEntries / NtEnumerateDriverEntries */
NTSTATUS enumerate_entries(bool boot, void *buf, ULONG *buf_len)
{
    NTSTATUS st = 0;
    ULONG room = 0;
    if (!rdwr_ulong(buf_len, &room, &st)) return st;
    if (!buf) room = 0;
    if (room && !wr(buf, room, sizeof(ULONG), &st)) return st;
    if (NTSTATUS e = boot_store_gate()) return e;
    std::vector<uint8_t> list;
    if (!build_entry_list(boot, list)) return ST_NO_MEMORY;
    ULONG need = (ULONG)list.size();
    if (!put_ulong(buf_len, need)) return ST_ACCESS_VIOLATION;
    if (room < need) return ST_BUFFER_TOO_SMALL;
    if (need && !tt_poke_copy(buf, list.data(), need)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* NtQueryBootEntryOrder / NtQueryDriverEntryOrder */
NTSTATUS query_order(bool boot, ULONG *ids, ULONG *count)
{
    NTSTATUS st = 0;
    ULONG room = 0;
    if (!rdwr_ulong(count, &room, &st)) return st;
    if (!ids) room = 0;
    size_t bytes = 0;
    if (room && (__builtin_mul_overflow((size_t)room, sizeof(ULONG), &bytes) || !wr(ids, bytes, sizeof(ULONG), &st)))
        return st ? st : ST_ACCESS_VIOLATION;
    if (NTSTATUS e = boot_store_gate()) return e;
    std::vector<ULONG> order;
    efi_order(boot ? "BootOrder" : "DriverOrder", order);
    if (!put_ulong(count, (ULONG)order.size())) return ST_ACCESS_VIOLATION;
    if (room < order.size()) return ST_BUFFER_TOO_SMALL;
    if (!order.empty() && !tt_poke_copy(ids, order.data(), order.size() * sizeof(ULONG))) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* NtSetBootEntryOrder / NtSetDriverEntryOrder */
NTSTATUS set_order(const ULONG *ids, ULONG count)
{
    NTSTATUS st = 0;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(ULONG), &bytes)) return ST_INVALID_PARAMETER;
    if (count && !rd(ids, bytes, sizeof(ULONG), &st)) return st;
    if (NTSTATUS e = boot_store_gate()) return e;
    ULONG chunk[256];
    for (ULONG done = 0; done < count; ) {
        ULONG n = count - done > 256u ? 256u : (count - done);
        if (!tt_peek_copy(chunk, ids + done, (size_t)n * sizeof(ULONG)))
            return ST_ACCESS_VIOLATION;
        for (ULONG i = 0; i < n; i++)
            if (chunk[i] > 0xFFFFu) return ST_INVALID_PARAMETER;
        done += n;
    }
    return ST_ACCESS_DENIED;
}

/* ---- LocalSystem (NtSetUuidSeed) ---- */

/* Windows lets only the LocalSystem logon session (SYSTEM_LUID 0x3e7) set the seed. Titania's LocalSystem is a
 * session-0 process (a service or its child: security.cpp gives it what needs SeTcbPrivilege) while no thread
 * impersonates another token (tt_sec_limited) */
bool caller_is_local_system(void) { return tt_session0 && !tt_sec_limited; }

/* NtSetDefaultHardErrorPort: an (A)LPC port handle */
NTSTATUS port_handle(HANDLE h)
{
    tt::Ref r;
    if (NTSTATUS st = tt_nt_ref(h, TT_OBJ_CUSTOM, r)) return st;
    int k = r->u.custom.kind;
    return k == KIND_PORT_CONN || k == KIND_PORT_COMM || k == KIND_PORT_WAITABLE ? ST_OK : ST_OBJECT_TYPE_MISMATCH;
}

/* the install UI language's committed state (NtFlushInstallUILanguage -> NtIsUILanguageComitted) */
pthread_mutex_t state_lock = PTHREAD_MUTEX_INITIALIZER;
bool ui_language_committed = true;

/* temporary hive file for NtSaveMergedKeys (works with >MAX_PATH %TEMP% where GetTempFileNameW fails) */
std::u16string temp_hive_name(void)
{
    typedef DWORD (WINAPI *GetTempPathW_t)(DWORD, WCHAR *);
    typedef HANDLE (WINAPI *CreateFileW_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    static void *s1, *s2;
    static uint32_t seq;
    GetTempPathW_t gtp = (GetTempPathW_t)tt_cached_builtin(&s1, "kernel32", "GetTempPathW");
    CreateFileW_t cf = (CreateFileW_t)tt_cached_builtin(&s2, "kernel32", "CreateFileW");
    if (!gtp || !cf) return std::u16string();
    std::u16string dir;
    if (!tt::try_str_reset_resize(dir, 260)) return std::u16string();
    DWORD n = 0;
    for (int tries = 0; tries < 4; tries++) {
        DWORD cap = (DWORD)dir.size();
        n = gtp(cap, (WCHAR *)dir.data());
        if (!n) return std::u16string();
        if (n < cap) break;
        if (n == UINT32_MAX || !tt::try_str_reset_resize(dir, (size_t)n + 1u)) return std::u16string();
    }
    if (!n || n >= dir.size()) return std::u16string();
    dir.resize(n);
    if (dir.back() != u'\\' && dir.back() != u'/') dir.push_back(u'\\');
    uint32_t pid = (uint32_t)getpid();
    for (int attempt = 0; attempt < 64; attempt++) {
        uint32_t id = __atomic_add_fetch(&seq, 1u, __ATOMIC_RELAXED);
        char suf[32];
        int sl = snprintf(suf, sizeof(suf), "reg%x_%x.tmp", pid, id);
        std::u16string cand = dir;
        for (int i = 0; i < sl; i++) cand.push_back((char16_t)(unsigned char)suf[i]);
        HANDLE h = cf((const WCHAR *)cand.c_str(), 0x40000000u /* GENERIC_WRITE */, 0, nullptr,
                      1 /* CREATE_NEW */, 0x100u /* FILE_ATTRIBUTE_TEMPORARY */, nullptr);
        if (h != (HANDLE)(LONG_PTR)-1) {
            tt::Ref hr = tt::handle(h, 0);
            if (hr) tt_handle_close_if(h, hr.get());
            return cand;
        }
        if (tt_get_last_error() != 80 /* ERROR_FILE_EXISTS */) break;
    }
    return std::u16string();
}

NTSTATUS copy_temp_to_handle(const std::u16string &tmp, HANDLE file)
{
    struct Ov_ { ULONG_PTR Internal, InternalHigh; DWORD Offset, OffsetHigh; HANDLE hEvent; };
    struct IoSc_ { Ov_ ov; int64_t ov_pos; DWORD got, put; };
    typedef HANDLE (WINAPI *CreateFileW_t)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE);
    typedef BOOL (WINAPI *ReadFile_t)(HANDLE, void *, DWORD, DWORD *, void *);
    typedef BOOL (WINAPI *WriteFile_t)(HANDLE, const void *, DWORD, DWORD *, void *);
    typedef HANDLE (WINAPI *CreateEventW_t)(void *, BOOL, BOOL, const WCHAR *);
    typedef BOOL (WINAPI *GetOverlappedResult_t)(HANDLE, Ov_ *, DWORD *, BOOL);
    typedef BOOL (WINAPI *SetFilePointerEx_t)(HANDLE, int64_t, int64_t *, DWORD);
    typedef BOOL (WINAPI *CloseHandle_t)(HANDLE);
    static void *s1, *s2, *s3, *s4, *s5, *s6, *s7;
    CreateFileW_t cf = (CreateFileW_t)tt_cached_builtin(&s1, "kernel32", "CreateFileW");
    ReadFile_t rf = (ReadFile_t)tt_cached_builtin(&s2, "kernel32", "ReadFile");
    WriteFile_t wf = (WriteFile_t)tt_cached_builtin(&s3, "kernel32", "WriteFile");
    if (!cf || !rf || !wf) return ST_UNSUCCESSFUL;
    HANDLE h = cf((const WCHAR *)tmp.c_str(), 0x80000000u /* GENERIC_READ */, 1, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (h == (HANDLE)(LONG_PTR)-1) return ST_UNSUCCESSFUL;
    tt::Ref h_ref = tt::handle(h, 0);
    tt::Ref f_ref = tt::handle(file, TT_OBJ_FILE);
    bool is_ov = f_ref && f_ref->u.file.overlapped;
    HANDLE ev = nullptr;
    bool seekable = false;
    GetOverlappedResult_t gor = nullptr;
    SetFilePointerEx_t sfpe = nullptr;
    CloseHandle_t ch = nullptr;
    tt::GuestScratch<IoSc_> io_sc;
    constexpr DWORD kBufSz = 65536;
    char *buf = (char *)tt_heap_alloc(kBufSz, false);
    if (!io_sc || !buf) {
        if (buf) tt_heap_free(buf);
        if (h_ref) tt_handle_close_if(h, h_ref.get());
        return (NTSTATUS)0xC0000017u /* STATUS_NO_MEMORY */;
    }
    if (is_ov) {
        auto ce = (CreateEventW_t)tt_cached_builtin(&s4, "kernel32", "CreateEventW");
        gor = (GetOverlappedResult_t)tt_cached_builtin(&s5, "kernel32", "GetOverlappedResult");
        sfpe = (SetFilePointerEx_t)tt_cached_builtin(&s6, "kernel32", "SetFilePointerEx");
        ch = (CloseHandle_t)tt_cached_builtin(&s7, "kernel32", "CloseHandle");
        if (!ce || !gor || !ch) {
            tt_heap_free(buf);
            if (h_ref) tt_handle_close_if(h, h_ref.get());
            return ST_UNSUCCESSFUL;
        }
        ev = ce(nullptr, TRUE, FALSE, nullptr);
        if (!ev) {
            tt_heap_free(buf);
            if (h_ref) tt_handle_close_if(h, h_ref.get());
            return ST_UNSUCCESSFUL;
        }
        if (sfpe && sfpe(file, 0, &io_sc->ov_pos, 1 /* FILE_CURRENT */)) seekable = true;
    }
    int64_t ov_pos = io_sc->ov_pos;
    NTSTATUS st = ST_OK;
    for (;;) {
        io_sc->got = 0;
        if (!rf(h, buf, kBufSz, &io_sc->got, nullptr)) {
            DWORD err = tt_get_last_error();
            st = err ? reg_error_status((LONG)err) : ST_UNSUCCESSFUL;
            break;
        }
        DWORD got = io_sc->got;
        if (!got) break;
        io_sc->put = 0;
        BOOL wok;
        if (is_ov) {
            io_sc->ov = {};
            io_sc->ov.Offset = (DWORD)ov_pos;
            io_sc->ov.OffsetHigh = (DWORD)((uint64_t)ov_pos >> 32);
            /* bit 0 suppresses IOCP posting so internal sync I/O never posts a dead OVERLAPPED* */
            io_sc->ov.hEvent = (HANDLE)((uintptr_t)ev | 1u);
            wok = wf(file, buf, got, &io_sc->put, &io_sc->ov);
            if (!wok && tt_get_last_error() == 997 /* ERROR_IO_PENDING */)
                wok = gor(file, &io_sc->ov, &io_sc->put, TRUE);
            if (wok) ov_pos += io_sc->put;
        } else {
            wok = wf(file, buf, got, &io_sc->put, nullptr);
        }
        if (!wok || io_sc->put != got) {
            DWORD err = tt_get_last_error();
            st = err ? reg_error_status((LONG)err) : ST_UNSUCCESSFUL;
            break;
        }
    }
    tt_heap_free(buf);
    if (is_ov && seekable && sfpe) sfpe(file, ov_pos, nullptr, 0 /* FILE_BEGIN */);
    if (ev && ch) ch(ev);
    if (h_ref) tt_handle_close_if(h, h_ref.get());
    return st;
}

void delete_temp(const std::u16string &tmp)
{
    typedef BOOL (WINAPI *DeleteFileW_t)(const WCHAR *);
    static void *s;
    DeleteFileW_t df = (DeleteFileW_t)tt_cached_builtin(&s, "kernel32", "DeleteFileW");
    if (df && !tmp.empty()) df((const WCHAR *)tmp.c_str());
}

/* NT system calls leave the thread's last error alone; the kernel32 helpers above do not */
using KeepError = tt::KeepLastError;

}   // namespace

/* ================================================================== registry */

/* Windows relocates the keys' cells next to each other in their hive; Titania's hives have no cell layout, so after
 * the handle and access checks (KEY_WRITE on each) there is nothing to move */
static WINAPI NTSTATUS tt_NtCompactKeys(ULONG count, const HANDLE *keys)
{
    NTSTATUS st = 0;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)count, sizeof(HANDLE), &bytes)) return ST_INVALID_PARAMETER;
    if (count && !rd(keys, bytes, sizeof(HANDLE), &st)) return st;
    /* Win11 26100: SeSinglePrivilegeCheck(SeBackupPrivilege) precedes handle lookup. */
    if (priv_missing(SE_BACKUP)) return ST_PRIVILEGE_NOT_HELD;
    HANDLE chunk[256];
    for (ULONG done = 0; done < count; ) {
        ULONG n = count - done > 256u ? 256u : (count - done);
        if (!tt_peek_copy(chunk, keys + done, (size_t)n * sizeof(HANDLE)))
            return ST_ACCESS_VIOLATION;
        for (ULONG i = 0; i < n; i++)
            if (NTSTATUS e = key_handle(chunk[i], KEY_SET_VALUE_ | KEY_CREATE_SUB_KEY_)) return e;
        done += n;
    }
    return ST_OK;
}

/* SeBackupPrivilege, a key handle, a hive's root; compressing a hive rewrites it without free cells, which a
 * Titania hive (written whole on every save) never has */
static WINAPI NTSTATUS tt_NtCompressKey(HANDLE key)
{
    if (reg_priv_missing(SE_BACKUP)) return ST_PRIVILEGE_NOT_HELD;
    tt::Ref r;
    if (NTSTATUS st = key_handle(key, 0, &r)) return st;
    return check_hive_root(key, r);
}

/* backup software freezes the registry around a volume snapshot: SeBackupPrivilege, at most 15 minutes, one freeze
 * at a time (STATUS_UNSUCCESSFUL while one holds), ended by NtThawRegistry or the timeout */
static WINAPI NTSTATUS tt_NtFreezeRegistry(ULONG timeout_s)
{
    if (reg_priv_missing(SE_BACKUP)) return ST_PRIVILEGE_NOT_HELD;
    if (timeout_s > 900u) return ST_INVALID_PARAMETER;
    if (!timeout_s) timeout_s = 60;
    tt::ScopedLock l(freeze_lock);
    if (freeze_active_locked()) return ST_UNSUCCESSFUL;
    frozen = true;
    frozen_until_ms = mono_ms() + (uint64_t)timeout_s * 1000u;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtThawRegistry(void)
{
    if (reg_priv_missing(SE_BACKUP)) return ST_PRIVILEGE_NOT_HELD;
    tt::ScopedLock l(freeze_lock);
    if (!freeze_active_locked()) return ST_UNSUCCESSFUL;
    frozen = false;
    return ST_OK;
}

/* smss / winlogon call it once while the system boots (CM_BOOT_FLAG_SMSS 0, SETUP 1, ACCEPTED 2..1001); any later
 * call is refused as on Windows */
static WINAPI NTSTATUS tt_NtInitializeRegistry(USHORT boot_condition)
{
    if (boot_condition > 1001u) return ST_INVALID_PARAMETER;
    return ST_ACCESS_DENIED;
}

/* locking a key against changes is for kernel-mode callers only (user mode: STATUS_ACCESS_DENIED) */
static WINAPI NTSTATUS tt_NtLockRegistryKey(HANDLE key)
{
    if (NTSTATUS st = key_handle(key, 0)) return st;
    return ST_ACCESS_DENIED;
}

/* the number of open key handles below a hive's root (RegUnLoadKey's callers ask before unloading it) */
static WINAPI NTSTATUS tt_NtQueryOpenSubKeys(const void *target, ULONG *count)
{
    NTSTATUS st = 0;
    if (!rd(target, IS64 ? 48 : 24, sizeof(ULONG), &st)) return st;
    if (!wr(count, sizeof(ULONG), sizeof(ULONG), &st)) return st;
    HANDLE h = nullptr;
    tt::Ref href;
    std::string root;
    if (NTSTATUS e = open_hive_root(target, &h, href, root)) return e;
    std::vector<OpenSubKey> subs;
    open_subkeys(root, h, subs);
    if (href) tt_handle_close_if(h, href.get());
    if (!put_ulong(count, (ULONG)subs.size())) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* the open keys below a hive's root with their names and processes (KEY_OPEN_SUBKEYS_INFORMATION: Count, then
 * KEY_PID_ARRAY { HANDLE ProcessId; UNICODE_STRING KeyName; } entries, names after the array); SeRestorePrivilege */
static WINAPI NTSTATUS tt_NtQueryOpenSubKeysEx(const void *target, ULONG buf_len, void *buf, ULONG *required)
{
    NTSTATUS st = 0;
    if (!rd(target, IS64 ? 48 : 24, sizeof(ULONG), &st)) return st;
    if (!wr(required, sizeof(ULONG), sizeof(ULONG), &st)) return st;
    if (buf_len && !wr(buf, buf_len, sizeof(ULONG), &st)) return st;
    if (reg_priv_missing(SE_RESTORE)) return ST_PRIVILEGE_NOT_HELD;
    HANDLE h = nullptr;
    tt::Ref href;
    std::string root;
    if (NTSTATUS e = open_hive_root(target, &h, href, root)) return e;
    std::vector<OpenSubKey> subs;
    open_subkeys(root, h, subs);
    if (href) tt_handle_close_if(h, href.get());

    const size_t entry = sizeof(HANDLE) + sizeof(US_);
    const size_t hdr = sizeof(HANDLE);   /* ULONG Count, padded to KEY_PID_ARRAY's alignment */
    std::vector<std::u16string> names;
    if (!tt::try_vec_grow(names, subs.size())) return ST_NO_MEMORY;
    size_t arr_bytes = 0, need = 0;
    if (__builtin_mul_overflow(entry, subs.size(), &arr_bytes) ||
        __builtin_add_overflow(hdr, arr_bytes, &need))
        return ST_NO_MEMORY;
    for (auto &s : subs) {
        names.push_back(nt_key_name(s.path));
        size_t nb = names.back().size() * 2;
        if (nb > 0xFFFCu) nb = 0xFFFCu;   /* UNICODE_STRING.Length */
        if (__builtin_add_overflow(need, nb, &need)) return ST_NO_MEMORY;
    }
    if (need > 0xFFFFFFFFu) return ST_NO_MEMORY;
    if (!put_ulong(required, (ULONG)need)) return ST_ACCESS_VIOLATION;
    if (!buf || buf_len < need) return ST_BUFFER_TOO_SMALL;
    uint8_t *b = (uint8_t *)buf;
    if (!tt_poke_zero(b, hdr)) return ST_ACCESS_VIOLATION;
    if (!put_ulong((ULONG *)b, (ULONG)subs.size())) return ST_ACCESS_VIOLATION;
    size_t str_at = hdr + arr_bytes;
    HANDLE pid = (HANDLE)(ULONG_PTR)tt_win_id(getpid());
    for (size_t i = 0; i < subs.size(); i++) {
        uint8_t *e = b + hdr + entry * i;
        USHORT nb = (USHORT)std::min<size_t>(names[i].size() * 2, 0xFFFCu);
        US_ u = { nb, nb, (WCHAR *)(b + str_at) };
        if (!tt_poke_copy(e, &pid, sizeof pid) ||
            !tt_poke_copy(e + sizeof(HANDLE), &u, sizeof u) ||
            (nb && !tt_poke_copy(b + str_at, names[i].data(), nb)))
            return ST_ACCESS_VIOLATION;
        str_at += nb;
    }
    return ST_OK;
}

/* one hive file of two keys: the low-precedence key's values and subkeys with the high-precedence key's laid over
 * them (Windows: HKEY_CURRENT_USER over .DEFAULT); SeBackupPrivilege, both keys readable, a file handle */
static WINAPI NTSTATUS tt_NtSaveMergedKeys(HANDLE high, HANDLE low, HANDLE file)
{
    TT_REG_CALL;
    if (reg_priv_missing(SE_BACKUP)) return ST_PRIVILEGE_NOT_HELD;
    tt::Ref hr, lr, fr;
    if (NTSTATUS st = key_handle(high, KEY_QUERY_VALUE_ | KEY_ENUMERATE_SUB_KEYS_, &hr)) return st;
    if (NTSTATUS st = key_handle(low, KEY_QUERY_VALUE_ | KEY_ENUMERATE_SUB_KEYS_, &lr)) return st;
    DWORD fa; if (NTSTATUS st = tt_nt_ref_rights(file, TT_OBJ_FILE, fr, &fa)) return st;
    if (fa && !(fa & FILE_WRITE_DATA_)) return ST_ACCESS_DENIED;
    if (hr && lr && hr.get() == lr.get()) return ST_INVALID_PARAMETER;
    KeepError keep;
    std::u16string tmp = temp_hive_name();
    if (tmp.empty()) return ST_UNSUCCESSFUL;
    delete_temp(tmp);   /* GetTempFileName made it; the hive writer wants a new file */
    NTSTATUS st = reg_error_status(tt_reg_save_merged(high, low, tmp.c_str()));
    if (!st) st = copy_temp_to_handle(tmp, file);
    delete_temp(tmp);
    return st;
}

/* NtLoadKeyEx with CM_EXTENDED_PARAMETERs (16 bytes: Type in the low byte, then a handle): a trust class key
 * (1), an event signalled when the hive is unloaded (2), a token for the file's access check (3); each once */
static WINAPI NTSTATUS tt_NtLoadKey3(const void *target, const void *source, ULONG flags, const void *ext, ULONG ext_count,
                                     DWORD access, HANDLE *root, void *reserved)
{
    NTSTATUS st = 0;
    if (root && !wr(root, sizeof(HANDLE), sizeof(HANDLE), &st)) return st;
    size_t bytes = 0;
    if (__builtin_mul_overflow((size_t)ext_count, (size_t)16, &bytes)) return ST_INVALID_PARAMETER;
    if (ext_count && !rd(ext, bytes, 8, &st)) return st;
    if (reserved || (flags & ~0xFFFFu)) return ST_INVALID_PARAMETER;
    HANDLE trust = nullptr, event = nullptr, token = nullptr;
    bool seen[4] = {};
    uint8_t order[3] = {};
    ULONG norder = 0;
    for (ULONG i = 0; i < ext_count; i++) {
        uint8_t entry[16];
        if (!tt_peek_copy(entry, (const uint8_t *)ext + (size_t)i * 16, sizeof entry)) return ST_ACCESS_VIOLATION;
        uint64_t type_word = 0;
        memcpy(&type_word, entry, sizeof type_word);
        if ((type_word >> 8) != 0) return ST_INVALID_PARAMETER;
        uint8_t type = (uint8_t)(type_word & 0xFFu);
        HANDLE h = nullptr;
        memcpy(&h, entry + 8, sizeof h);
        if (type < 1 || type > 3 || seen[type]) return ST_INVALID_PARAMETER;
        seen[type] = true;
        order[norder++] = type;
        if (type == 1) trust = h;
        else if (type == 2) event = h;
        else token = h;
    }
    /* Win11 26100 validates extended-parameter handles (trust key, event, token) before NtLoadKeyEx's
     * SeRestorePrivilege check so pseudo/wrong-type handles return STATUS_OBJECT_TYPE_MISMATCH under UAC. */
    for (ULONG i = 0; i < norder; i++) {
        if (order[i] == 1 && trust) {
            if (NTSTATUS e = key_handle(trust, 0)) return e;
        } else if (order[i] == 2 && event) {
            tt::Ref ev_ref;
            if (NTSTATUS e = tt_nt_ref(event, TT_OBJ_EVENT, ev_ref)) return e;
        } else if (order[i] == 3 && token) {
            if (tt_is_pseudo_token(token)) {
                if (token == (HANDLE)(LONG_PTR)-5 && (!tt_thread_has_teb() || !tt_current()->imp_token))
                    return ST_NO_TOKEN;
            } else {
                tt::Ref r;
                if (NTSTATUS e = tt_nt_ref(token, TT_OBJ_CUSTOM, r)) return e;
                if (r->u.custom.kind != TOKEN_KIND) return ST_OBJECT_TYPE_MISMATCH;
            }
        }
    }
    static void *slot;
    NtLoadKeyEx_t load = (NtLoadKeyEx_t)tt_cached_builtin(&slot, "ntdll", "NtLoadKeyEx");
    if (!load) return ST_NOT_IMPLEMENTED;
    return load(target, source, flags, trust, event, access, root, nullptr);
}

/* ================================================================== boot store */

static WINAPI NTSTATUS tt_NtAddBootEntry(const void *entry, ULONG *id) { return add_entry(true, entry, id); }
static WINAPI NTSTATUS tt_NtAddDriverEntry(const void *entry, ULONG *id) { return add_entry(false, entry, id); }
static WINAPI NTSTATUS tt_NtDeleteBootEntry(ULONG id) { return delete_entry(true, id); }
static WINAPI NTSTATUS tt_NtDeleteDriverEntry(ULONG id) { return delete_entry(false, id); }
static WINAPI NTSTATUS tt_NtModifyBootEntry(const void *entry) { return modify_entry(true, entry); }
static WINAPI NTSTATUS tt_NtModifyDriverEntry(const void *entry) { return modify_entry(false, entry); }
static WINAPI NTSTATUS tt_NtEnumerateBootEntries(void *buf, ULONG *len) { return enumerate_entries(true, buf, len); }
static WINAPI NTSTATUS tt_NtEnumerateDriverEntries(void *buf, ULONG *len) { return enumerate_entries(false, buf, len); }
static WINAPI NTSTATUS tt_NtQueryBootEntryOrder(ULONG *ids, ULONG *count) { return query_order(true, ids, count); }
static WINAPI NTSTATUS tt_NtQueryDriverEntryOrder(ULONG *ids, ULONG *count) { return query_order(false, ids, count); }
static WINAPI NTSTATUS tt_NtSetBootEntryOrder(const ULONG *ids, ULONG count) { return set_order(ids, count); }
static WINAPI NTSTATUS tt_NtSetDriverEntryOrder(const ULONG *ids, ULONG count) { return set_order(ids, count); }

/* BOOT_OPTIONS { Version, Length, Timeout, CurrentBootEntryId, NextBootEntryId, HeadlessRedirection[] } from the
 * firmware's Timeout (0xFFFF: wait forever), BootCurrent and BootNext (none: 0xFFFFFFFF); no EMS redirection */
static WINAPI NTSTATUS tt_NtQueryBootOptions(void *opts, ULONG *len)
{
    NTSTATUS st = 0;
    ULONG room = 0;
    if (!rdwr_ulong(len, &room, &st)) return st;
    if (!opts) room = 0;
    if (room && !wr(opts, room, sizeof(ULONG), &st)) return st;
    if (NTSTATUS e = boot_store_gate()) return e;
    auto u16var = [](const char *name, ULONG none) {
        std::vector<uint8_t> d;
        if (!efi_read(name, d) || d.size() < 2) return none;
        ULONG v = (ULONG)d[0] | ((ULONG)d[1] << 8);
        return v;
    };
    ULONG timeout = u16var("Timeout", 0xFFFFu);
    if (timeout == 0xFFFFu) timeout = 0xFFFFFFFFu;
    ULONG current = u16var("BootCurrent", 0xFFFFFFFFu), next = u16var("BootNext", 0xFFFFFFFFu);
    const ULONG need = BOOT_OPTIONS_HDR + sizeof(WCHAR);   /* HeadlessRedirection: L"" */
    if (!put_ulong(len, need)) return ST_ACCESS_VIOLATION;
    if (room < need) return ST_BUFFER_TOO_SMALL;
    uint8_t b[BOOT_OPTIONS_HDR + sizeof(WCHAR)] = {};
    ULONG f[5] = { BOOT_OPTIONS_VERSION, need, timeout, current, next };
    memcpy(b, f, sizeof f);
    if (!tt_poke_copy(opts, b, sizeof b)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetBootOptions(const void *opts, ULONG fields)
{
    std::vector<uint8_t> b;
    if (NTSTATUS e = capture_sized(opts, 4, BOOT_OPTIONS_HDR, b)) return e;
    if (NTSTATUS e = boot_store_gate()) return e;
    if (get_ulong(b, 0) != BOOT_OPTIONS_VERSION || (fields & ~BOOT_OPTIONS_FIELD_VALID)) return ST_INVALID_PARAMETER;
    if (fields & 4u /* BOOT_OPTIONS_FIELD_HEADLESS_REDIRECTION */) {
        if (!valid_name(b, BOOT_OPTIONS_HDR, (ULONG)b.size())) return ST_INVALID_PARAMETER;
    }
    return ST_ACCESS_DENIED;
}

/* FILE_PATH between ARC (1), ARC signature (2), NT (3) and EFI (4) forms: the same form is copied; another needs the
 * firmware's device behind the path, which a Titania volume does not have (STATUS_OBJECT_PATH_NOT_FOUND) */
static WINAPI NTSTATUS tt_NtTranslateFilePath(const void *in, ULONG out_type, void *out, ULONG *out_len)
{
    std::vector<uint8_t> b;
    if (NTSTATUS e = capture_sized(in, 4, FILE_PATH_HDR, b)) return e;
    NTSTATUS st = 0;
    ULONG room = 0;
    if (!rdwr_ulong(out_len, &room, &st)) return st;
    if (!out) room = 0;
    if (room && !wr(out, room, sizeof(ULONG), &st)) return st;
    if (priv_missing(SE_SYSTEM_ENVIRONMENT)) return ST_PRIVILEGE_NOT_HELD;
    ULONG type = get_ulong(b, 8);
    if (get_ulong(b, 0) != FILE_PATH_VERSION || type < FILE_PATH_TYPE_MIN || type > FILE_PATH_TYPE_MAX ||
        out_type < FILE_PATH_TYPE_MIN || out_type > FILE_PATH_TYPE_MAX)
        return ST_INVALID_PARAMETER;
    if (out_type != type) return ST_OBJECT_PATH_NOT_FOUND;
    ULONG need = (ULONG)b.size();
    if (!put_ulong(out_len, need)) return ST_ACCESS_VIOLATION;
    if (room < need) return ST_BUFFER_TOO_SMALL;
    if (need && !tt_poke_copy(out, b.data(), need)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* the boot manager's BCD element filter (FilterBootOptionOperationOpenSystemStore 0, SetElement 1, DeleteElement 2):
 * nothing is filtered; changing the host's boot configuration is refused */
static WINAPI NTSTATUS tt_NtFilterBootOption(ULONG op, ULONG object_type, ULONG element_type, const void *data, ULONG size)
{
    (void)object_type; (void)element_type;
    if (op > 2u) return ST_INVALID_PARAMETER;
    NTSTATUS st = 0;
    if (size && !rd(data, size, 1, &st)) return st;
    if (priv_missing(SE_SYSTEM_ENVIRONMENT)) return ST_PRIVILEGE_NOT_HELD;
    return op == 0 ? ST_OK : ST_ACCESS_DENIED;
}

/* wininit marks the end of boot-time serialization (SeTcbPrivilege); a running system is long past it */
static WINAPI NTSTATUS tt_NtSerializeBoot(void)
{
    if (priv_missing(SE_TCB)) return ST_PRIVILEGE_NOT_HELD;
    return ST_OK;
}

/* services.exe turns the Last Known Good boot on or off (SeTcbPrivilege); Titania's host boots Linux, there is no
 * Last Known Good control set to keep, so the switch has nothing to change */
static WINAPI NTSTATUS tt_NtEnableLastKnownGood(void)
{
    if (priv_missing(SE_TCB)) return ST_PRIVILEGE_NOT_HELD;
    return ST_OK;
}
static WINAPI NTSTATUS tt_NtDisableLastKnownGood(void)
{
    if (priv_missing(SE_TCB)) return ST_PRIVILEGE_NOT_HELD;
    return ST_OK;
}

/* the firmware's legacy (ARC) environment variables: probes, SeSystemEnvironmentPrivilege, a name, UEFI; never written */
static WINAPI NTSTATUS tt_NtSetSystemEnvironmentValue(const US_ *name, const US_ *value)
{
    NTSTATUS st = 0;
    std::u16string n, v;
    if (!read_us(name, n, &st) || !read_us(value, v, &st)) return st;
    if (priv_missing(SE_SYSTEM_ENVIRONMENT)) return ST_PRIVILEGE_NOT_HELD;
    if (n.empty()) return ST_INVALID_PARAMETER;
    if (!uefi()) return ST_NOT_IMPLEMENTED;
    return ST_ACCESS_DENIED;
}

/* SetFirmwareEnvironmentVariableEx's system call: name, vendor GUID, value (length 0: delete), EFI attributes */
static WINAPI NTSTATUS tt_NtSetSystemEnvironmentValueEx(const US_ *name, const void *vendor, const void *value, ULONG value_len,
                                                        ULONG attrs)
{
    NTSTATUS st = 0;
    std::u16string n;
    if (!read_us(name, n, &st)) return st;
    if (!rd(vendor, 16, sizeof(ULONG), &st)) return st;
    if (priv_missing(SE_SYSTEM_ENVIRONMENT)) return ST_PRIVILEGE_NOT_HELD;
    if (value_len && !rd(value, value_len, 1, &st)) return st;
    if (n.empty() || (attrs & ~EFI_VARIABLE_VALID_ATTRS)) return ST_INVALID_PARAMETER;
    if (!uefi()) return ST_NOT_IMPLEMENTED;
    return ST_ACCESS_DENIED;
}

/* ================================================================== power, MUI, licensing, PnP, VDM */

/* the DirectX graphics kernel's direct call interface: Titania's D3D goes through D3DKMT, there is no such callout */
static WINAPI NTSTATUS tt_NtDirectGraphicsCall(ULONG in_len, const void *in, ULONG out_len, void *out, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (in_len && !rd(in, in_len, 1, &st)) return st;
    if (out_len && !wr(out, out_len, 1, &st)) return st;
    if (ret_len) {
        if (!wr(ret_len, sizeof(ULONG), sizeof(ULONG), &st)) return st;
        if (!put_ulong(ret_len, 0)) return ST_ACCESS_VIOLATION;
    }
    return ST_NOT_SUPPORTED;
}

/* text on the boot screen (SeTcbPrivilege): Titania's boot screen is its log */
static WINAPI NTSTATUS tt_NtDrawText(const US_ *text)
{
    if (priv_missing(SE_TCB)) return ST_PRIVILEGE_NOT_HELD;
    NTSTATUS st = 0;
    std::u16string s;
    if (!read_us(text, s, &st)) return st;
    if (!s.empty()) {
        char *u8 = tt_w2u((const WCHAR *)s.data(), (int)s.size());
        if (u8) { tt_log("%s\n", u8); free(u8); }
    }
    return ST_OK;
}

/* setup records the install language and whether it is committed (SeTcbPrivilege) */
static WINAPI NTSTATUS tt_NtFlushInstallUILanguage(USHORT lang, ULONG commit)
{
    if (priv_missing(SE_TCB)) return ST_PRIVILEGE_NOT_HELD;
    if (!lang) return ST_INVALID_PARAMETER;
    tt::ScopedLock l(state_lock);
    ui_language_committed = commit != 0;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtIsUILanguageComitted(void)
{
    tt::ScopedLock l(state_lock);
    return ui_language_committed ? ST_OK : ST_UNSUCCESSFUL;
}

/* a device's power state through a file handle of it: Titania's devices are always on (PowerDeviceD0) */
static WINAPI NTSTATUS tt_NtGetDevicePowerState(HANDLE device, ULONG *state)
{
    NTSTATUS st = 0;
    if (!wr(state, sizeof(ULONG), sizeof(ULONG), &st)) return st;
    tt::Ref r;
    if (NTSTATUS e = tt_nt_ref(device, 0, r)) return e;
    if (r->type != TT_OBJ_FILE && r->type != TT_OBJ_SOCKET) return ST_OBJECT_TYPE_MISMATCH;
    if (!put_ulong(state, 1 /* PowerDeviceD0 */)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* the kernel's copy of the MUI registry data taken at boot: Titania keeps none, so callers read the MUI keys */
static WINAPI NTSTATUS tt_NtGetMUIRegistryInfo(ULONG flags, ULONG *size, void *data)
{
    (void)flags;
    NTSTATUS st = 0;
    ULONG room = 0;
    if (!rdwr_ulong(size, &room, &st)) return st;
    if (data && room && !wr(data, room, 1, &st)) return st;
    if (!put_ulong(size, 0)) return ST_ACCESS_VIOLATION;
    return ST_NOT_FOUND;
}

/* the last wake was not caused by a timer or the firmware without a user (the host owns sleep and wake) */
static WINAPI BOOLEAN tt_NtIsSystemResumeAutomatic(void) { return FALSE; }

/* Windows Product Activation's private version and the safe-boot mode (0: a normal boot); either may be NULL */
static WINAPI NTSTATUS tt_NtLockProductActivationKeys(ULONG *private_ver, ULONG *safe_mode)
{
    NTSTATUS st = 0;
    if (private_ver && !wr(private_ver, sizeof(ULONG), sizeof(ULONG), &st)) return st;
    if (safe_mode && !wr(safe_mode, sizeof(ULONG), sizeof(ULONG), &st)) return st;
    if (private_ver && !put_ulong(private_ver, 7749)) return ST_ACCESS_VIOLATION;
    if (safe_mode && !put_ulong(safe_mode, 0)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* hot patching (HOT_PATCH_INFORMATION_CLASS 0..10) is not enabled on a client edition: STATUS_NOT_SUPPORTED */
static WINAPI NTSTATUS tt_NtManageHotPatch(ULONG cls, void *info, ULONG len, ULONG *ret_len)
{
    if (cls > 10u) return ST_INVALID_INFO_CLASS;
    NTSTATUS st = 0;
    /* Load/Unload/Apply classes (0, 1, 3, 4, 7) are input-only; Query/Create classes write back to info */
    bool in_only = (cls == 0u || cls == 1u || cls == 3u || cls == 4u || cls == 7u);
    if (len && !(in_only ? rd(info, len, sizeof(ULONG), &st) : wr(info, len, sizeof(ULONG), &st))) return st;
    if (ret_len) {
        if (!wr(ret_len, sizeof(ULONG), sizeof(ULONG), &st)) return st;
        if (!put_ulong(ret_len, 0)) return ST_ACCESS_VIOLATION;
    }
    return ST_NOT_SUPPORTED;
}

/* the user-mode Plug and Play manager's control calls (SeTcbPrivilege); Titania has no PnP device tree */
static WINAPI NTSTATUS tt_NtPlugPlayControl(ULONG cls, void *data, ULONG len)
{
    if (priv_missing(SE_TCB)) return ST_PRIVILEGE_NOT_HELD;
    NTSTATUS st = 0;
    if (len && !wr(data, len, sizeof(ULONG), &st)) return st;
    (void)cls;
    return ST_NOT_SUPPORTED;
}

/* csrss registers the hard error port once while the system starts (SeTcbPrivilege); later calls fail */
static WINAPI NTSTATUS tt_NtSetDefaultHardErrorPort(HANDLE port)
{
    if (priv_missing(SE_TCB)) return ST_PRIVILEGE_NOT_HELD;
    if (NTSTATUS st = port_handle(port)) return st;
    return ST_UNSUCCESSFUL;
}

/* POWER_ACTION 1..7, SYSTEM_POWER_STATE Working..Shutdown, POWER_ACTION_* flags, SeShutdownPrivilege; Titania
 * never suspends or powers off the host */
static WINAPI NTSTATUS tt_NtSetSystemPowerState(ULONG action, ULONG lightest_state, ULONG flags)
{
    constexpr ULONG valid_flags = 0x1u | 0x2u | 0x4u | 0x08000000u | 0x10000000u | 0x20000000u | 0x40000000u | 0x80000000u;
    if (action < 1u || action > 7u || lightest_state < 1u || lightest_state > 6u || (flags & ~valid_flags))
        return ST_INVALID_PARAMETER;
    if (priv_missing(SE_SHUTDOWN)) return ST_PRIVILEGE_NOT_HELD;
    return ST_ACCESS_DENIED;
}

/* the 6-byte node id NtAllocateUuids hands out; only LocalSystem may set it */
static WINAPI NTSTATUS tt_NtSetUuidSeed(const BYTE *seed)
{
    if (!caller_is_local_system()) return ST_ACCESS_DENIED;
    NTSTATUS st = 0;
    if (!rd(seed, 6, 1, &st)) return st;
    BYTE s[6];
    if (!tt_peek_copy(s, seed, sizeof s)) return ST_ACCESS_VIOLATION;
    tt_uuid_set_seed(s);
    return ST_OK;
}

/* the NT Virtual DOS Machine's control call (VDMSERVICECLASS 0..15): VdmQueryVdmProcess (14) answers for a process
 * handle (no process is a VDM); x64 Windows has no NTVDM for the rest */
static WINAPI NTSTATUS tt_NtVdmControl(ULONG service, void *data)
{
    if (service > 15u) return ST_INVALID_PARAMETER;
    if (service != 14u) return ST_NOT_SUPPORTED;
    struct VDM_QUERY_VDM_PROCESS_DATA_ { HANDLE ProcessHandle; BOOLEAN IsVdmProcess; };
    static_assert(sizeof(VDM_QUERY_VDM_PROCESS_DATA_) == (IS64 ? 16 : 8), "VDM_QUERY_VDM_PROCESS_DATA size");
    NTSTATUS st = 0;
    if (!wr(data, sizeof(VDM_QUERY_VDM_PROCESS_DATA_), sizeof(ULONG), &st)) return st;
    HANDLE proc = nullptr;
    if (!tt_peek_copy(&proc, data, sizeof proc)) return ST_ACCESS_VIOLATION;
    tt::Ref r;
    DWORD granted; if (NTSTATUS e = tt_nt_ref_rights(proc, TT_OBJ_PROCESS, r, &granted)) return e;
    if ((LONG_PTR)proc != -1) {
        if (granted && !(granted & (PROCESS_QUERY_INFORMATION_ | PROCESS_QUERY_LIMITED_INFORMATION_))) return ST_ACCESS_DENIED;
    }
    BOOLEAN no = FALSE;
    if (!tt_poke_copy((uint8_t *)data + offsetof(VDM_QUERY_VDM_PROCESS_DATA_, IsVdmProcess), &no, sizeof no))
        return ST_ACCESS_VIOLATION;
    return ST_OK;
}

/* ================================================================== loader */

/* Vista and later load resources through MUI satellites (LdrLoadAlternateResourceModule[Ex] in ntdll_ldr.cpp finds a
 * module's .mui / .mun beside it), so alternate resources are always enabled */
static WINAPI BOOLEAN tt_LdrAlternateResourcesEnabled(void) { return TRUE; }

/* ================================================================== Win11 / Server 2025 syscalls (15 Nt/Zw pairs) */

namespace {

constexpr int KIND_PROC_STATE_CHANGE = 0x50534348;
constexpr int KIND_THR_STATE_CHANGE  = 0x54534348;
constexpr int KIND_CPU_PARTITION     = 0x43505550;
constexpr int KIND_IORING            = 0x494F5247;

struct OA_MIN_ {
    ULONG Length;
    HANDLE RootDirectory;
    const US_ *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(OA_MIN_) == (IS64 ? 48 : 24), "OBJECT_ATTRIBUTES ABI size");

bool u16_eq(const std::u16string &a, const std::u16string &b, bool ci)
{
    if (a.size() != b.size()) return false;
    if (!ci) return memcmp(a.data(), b.data(), a.size() * 2) == 0;
    for (size_t i = 0; i < a.size(); i++)
        if (tt_upcase16_hot(a[i]) != tt_upcase16_hot(b[i])) return false;
    return true;
}

/* kind, new_sd: the descriptor for the object of that kind that is to be made */
bool probe_opt_oa_name(const void *oa, std::u16string *name_out, NTSTATUS *st, int kind = 0, std::vector<BYTE> *new_sd = nullptr, ULONG *attrs_out = nullptr)
{
    if (name_out) name_out->clear();
    if (attrs_out) *attrs_out = 0;
    if (!oa) return true;
    if (!rd(oa, sizeof(OA_MIN_), sizeof(void *), st)) return false;
    OA_MIN_ a{};
    if (!tt_peek_copy(&a, oa, sizeof a)) { if (st) *st = ST_ACCESS_VIOLATION; return false; }
    if (a.Length != sizeof(OA_MIN_)) {
        if (st) *st = ST_INVALID_PARAMETER;
        return false;
    }
    if (attrs_out) *attrs_out = a.Attributes;
    std::u16string tmp;
    if (a.ObjectName) {
        if (!read_us(a.ObjectName, tmp, st)) return false;
    }
    if (a.RootDirectory) {
        if (!a.ObjectName) { if (st) *st = (NTSTATUS)0xC0000033; return false; } /* STATUS_OBJECT_NAME_INVALID */
        if (tt_is_pseudo_handle(a.RootDirectory)) { if (st) *st = ST_OBJECT_TYPE_MISMATCH; return false; }
        tt::Ref dr = tt::handle(a.RootDirectory, 0);
        if (!dr) { if (st) *st = ST_INVALID_HANDLE; return false; }
        std::u16string dpath;
        if (!tt_nt_dir_path(a.RootDirectory, dpath)) { if (st) *st = ST_OBJECT_TYPE_MISMATCH; return false; }
        if (tmp.empty()) { if (st) *st = ST_OBJECT_TYPE_MISMATCH; return false; }
        if (tmp[0] == u'\\') { if (st) *st = (NTSTATUS)0xC000003B; return false; } /* STATUS_OBJECT_PATH_SYNTAX_BAD */
        tmp = (dpath == u"\\" ? dpath : dpath + u'\\') + tmp;
    }
    if (new_sd && (*st = tt_sd_for_new(a.SecurityDescriptor, TT_OBJ_CUSTOM, kind, new_sd))) return false;
    if (name_out && !tmp.empty()) *name_out = std::move(tmp);
    return true;
}

DWORD map_rw_access(DWORD a)
{
    DWORD g = a & 0x001F0003u;
    if (a & 0x80000000u) g |= 0x20001u;   /* GENERIC_READ */
    if (a & 0x40000000u) g |= 0x20002u;   /* GENERIC_WRITE */
    if (a & 0x20000000u) g |= 0x20001u;   /* GENERIC_EXECUTE */
    if (a & 0x12000000u) g |= 0x001F0003u; /* GENERIC_ALL | MAXIMUM_ALLOWED */
    return g ? g : 0x00800000u;           /* TT_ACCESS_NONE */
}

NTSTATUS check_proc_handle(HANDLE h)
{
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_PROCESS, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x0800u /* PROCESS_SUSPEND_RESUME */)) return ST_ACCESS_DENIED;
    return ST_OK;
}

NTSTATUS check_thr_handle(HANDLE h)
{
    tt::Ref r; DWORD rights = 0;
    if (NTSTATUS st = tt_nt_ref_rights(h, TT_OBJ_THREAD, r, &rights)) return st;
    if (!tt_rights_any(rights, 0x0002u /* THREAD_SUSPEND_RESUME */)) return ST_ACCESS_DENIED;
    return ST_OK;
}

struct StateChangeObj {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    bool is_thread = false;
    int suspend_depth = 0;
    ~StateChangeObj() { pthread_mutex_destroy(&mu); }
};
void state_change_destroy(void *p) { delete (StateChangeObj *)p; }

struct CpuPartitionObj {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    ULONG id = 0;
    ULONG flags = 0;
    ULONG64 affinity = 0;
    std::u16string name;
    tt_object *owner = nullptr;
    ~CpuPartitionObj() { pthread_mutex_destroy(&mu); }
};

pthread_mutex_t g_cpu_part_mu = PTHREAD_MUTEX_INITIALIZER;
ULONG g_cpu_part_next_id = 1;
std::vector<tt_object *> g_cpu_parts;

void cpu_part_last_close(void *p)
{
    auto *cp = (CpuPartitionObj *)p;
    if (!cp || !cp->owner || cp->name.empty()) return;
    tt_object *drop = nullptr;
    pthread_mutex_lock(&g_cpu_part_mu);
    if (!tt_object_is_permanent(cp->owner) && __atomic_load_n(&cp->owner->handles, __ATOMIC_ACQUIRE) <= 0) {
        for (size_t i = 0; i < g_cpu_parts.size(); ++i) {
            if (g_cpu_parts[i] == cp->owner) {
                drop = g_cpu_parts[i];
                g_cpu_parts[i] = g_cpu_parts.back();
                g_cpu_parts.pop_back();
                break;
            }
        }
    }
    pthread_mutex_unlock(&g_cpu_part_mu);
    if (drop) tt_object_release(drop);
}
void cpu_part_destroy(void *p) { delete (CpuPartitionObj *)p; }

struct IoRingObj {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    ULONG version = 0;
    ULONG flags = 0;
    ULONG sq_entries = 0;
    ULONG cq_entries = 0;
    tt::Ref user_event;
    ULONG reg_files = 0;
    ULONG reg_buffers = 0;
    ~IoRingObj() { pthread_mutex_destroy(&mu); }
};
void ioring_destroy(void *p) { delete (IoRingObj *)p; }

struct IORING_CAPS_ {
    ULONG MaxVersion;
    ULONG MaxSubmissionQueueSize;
    ULONG MaxCompletionQueueSize;
    ULONG FeatureFlags;
};

} // namespace

DWORD tt_sysadmin_rw_rights(DWORD a)
{
    DWORD g = a & 0x001F0003u;
    if (a & 0x80000000u) g |= 0x20001u;
    if (a & 0x40000000u) g |= 0x20002u;
    if (a & 0x20000000u) g |= 0x20001u;
    if (a & 0x12000000u) g |= 0x001F0003u;
    return g ? g : 0x00800000u;
}

static WINAPI NTSTATUS tt_NtAlertThreadByThreadIdEx(HANDLE tid, void *lock)
{
    NTSTATUS st = 0;
    if (lock && !wr(lock, sizeof(void *), sizeof(void *), &st)) return st;
    static void *s_fn;
    using fn_t = WINAPI NTSTATUS (*)(HANDLE);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "ntdll", "NtAlertThreadByThreadId");
    return fn ? fn(tid) : ST_NOT_IMPLEMENTED;
}

static WINAPI NTSTATUS tt_NtSetEventEx(HANDLE h, LONG *prev, void *lock_addr)
{
    NTSTATUS st = 0;
    if (prev && !wr(prev, sizeof(LONG), sizeof(LONG), &st)) return st;
    if (lock_addr && !rd(lock_addr, sizeof(void *), sizeof(void *), &st)) return st;
    static void *s_fn;
    using fn_t = WINAPI NTSTATUS (*)(HANDLE, LONG *);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "ntdll", "NtSetEvent");
    return fn ? fn(h, prev) : ST_NOT_IMPLEMENTED;
}

static WINAPI NTSTATUS tt_NtReadVirtualMemoryEx(HANDLE proc, const void *base, void *buf,
                                                SIZE_T len, SIZE_T *ret, ULONG flags)
{
    NTSTATUS st = 0;
    if (ret && !wr(ret, sizeof(SIZE_T), sizeof(SIZE_T), &st)) return st;
    if (len && !wr(buf, len, 1, &st)) return st;
    if (flags & ~1u) return ST_INVALID_PARAMETER;
    static void *s_fn;
    using fn_t = WINAPI NTSTATUS (*)(HANDLE, const void *, void *, SIZE_T, SIZE_T *);
    auto fn = (fn_t)tt_cached_builtin(&s_fn, "ntdll", "NtReadVirtualMemory");
    return fn ? fn(proc, base, buf, len, ret) : ST_NOT_IMPLEMENTED;
}

static WINAPI NTSTATUS tt_NtCreateProcessStateChange(HANDLE *out, DWORD access, const void *oa,
                                                     HANDLE proc, ULONG flags)
{
    NTSTATUS st = 0;
    if (!wr(out, sizeof *out, sizeof(void *), &st)) return st;
    std::vector<BYTE> sd;
    ULONG attrs = 0;
    if (!probe_opt_oa_name(oa, nullptr, &st, KIND_PROC_STATE_CHANGE, &sd, &attrs)) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if ((attrs & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061;
    if (access & ~0xF31F0003u) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061;
    if ((st = check_proc_handle(proc))) return st;

    auto *sc = new (std::nothrow) StateChangeObj();
    if (!sc) return ST_NO_MEMORY;
    sc->is_thread = false;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete sc; return ST_NO_MEMORY; }
    o->u.custom.kind = KIND_PROC_STATE_CHANGE;
    o->u.custom.data = sc;
    o->u.custom.destroy = state_change_destroy;
    if (!sd.empty()) tt_object_sd_set_raw(o, sd.data(), sd.size());
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, (attrs & 0x02u /* OBJ_INHERIT */) ? 1u : 0u, map_rw_access(access) | (access & 0x01000000u));
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    else if (attrs & 0x10u /* OBJ_PERMANENT */) tt_object_set_permanent(o, true);
    tt_object_release(o);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_NtChangeProcessState(HANDLE state_h, HANDLE proc, ULONG change_type,
                                               void *ext_info, SIZE_T ext_len, ULONG flags)
{
    NTSTATUS st = 0;
    if (ext_len && !rd(ext_info, ext_len, 1, &st)) return st;
    if (flags != 0 || change_type > 1u) return ST_INVALID_PARAMETER;
    if (tt_is_pseudo_handle(state_h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref sr = tt_ref_rights(state_h, 0, &acc);
    if (!sr) return ST_INVALID_HANDLE;
    if (sr->type != TT_OBJ_CUSTOM || sr->u.custom.kind != KIND_PROC_STATE_CHANGE || !sr->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x0002u /* PROCESS_STATE_CHANGE_WRITE */)) return ST_ACCESS_DENIED;
    if ((st = check_proc_handle(proc))) return st;
    auto *sc = (StateChangeObj *)sr->u.custom.data;
    pthread_mutex_lock(&sc->mu);
    if (change_type == 0) sc->suspend_depth++;
    else if (sc->suspend_depth > 0) sc->suspend_depth--;
    pthread_mutex_unlock(&sc->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtCreateThreadStateChange(HANDLE *out, DWORD access, const void *oa,
                                                    HANDLE thr, ULONG flags)
{
    NTSTATUS st = 0;
    if (!wr(out, sizeof *out, sizeof(void *), &st)) return st;
    std::vector<BYTE> sd;
    ULONG attrs = 0;
    if (!probe_opt_oa_name(oa, nullptr, &st, KIND_THR_STATE_CHANGE, &sd, &attrs)) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if ((attrs & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061;
    if (access & ~0xF31F0003u) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061;
    if ((st = check_thr_handle(thr))) return st;

    auto *sc = new (std::nothrow) StateChangeObj();
    if (!sc) return ST_NO_MEMORY;
    sc->is_thread = true;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete sc; return ST_NO_MEMORY; }
    o->u.custom.kind = KIND_THR_STATE_CHANGE;
    o->u.custom.data = sc;
    o->u.custom.destroy = state_change_destroy;
    if (!sd.empty()) tt_object_sd_set_raw(o, sd.data(), sd.size());
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_flags_access(o, (attrs & 0x02u /* OBJ_INHERIT */) ? 1u : 0u, map_rw_access(access) | (access & 0x01000000u));
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    else if (attrs & 0x10u /* OBJ_PERMANENT */) tt_object_set_permanent(o, true);
    tt_object_release(o);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_NtChangeThreadState(HANDLE state_h, HANDLE thr, ULONG change_type,
                                              void *ext_info, SIZE_T ext_len, ULONG flags)
{
    NTSTATUS st = 0;
    if (ext_len && !rd(ext_info, ext_len, 1, &st)) return st;
    if (flags != 0 || change_type > 1u) return ST_INVALID_PARAMETER;
    if (tt_is_pseudo_handle(state_h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref sr = tt_ref_rights(state_h, 0, &acc);
    if (!sr) return ST_INVALID_HANDLE;
    if (sr->type != TT_OBJ_CUSTOM || sr->u.custom.kind != KIND_THR_STATE_CHANGE || !sr->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x0002u /* THREAD_STATE_CHANGE_WRITE */)) return ST_ACCESS_DENIED;
    if ((st = check_thr_handle(thr))) return st;
    auto *sc = (StateChangeObj *)sr->u.custom.data;
    pthread_mutex_lock(&sc->mu);
    if (change_type == 0) sc->suspend_depth++;
    else if (sc->suspend_depth > 0) sc->suspend_depth--;
    pthread_mutex_unlock(&sc->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtCreateCpuPartition(HANDLE *out, DWORD access, const void *oa, ULONG flags
#if !TT_64
    , ULONG /* x86 has a fifth (its stub: ret 20); what it says is not proven */
#endif
    )
{
    NTSTATUS st = 0;
    if (!wr(out, sizeof *out, sizeof(void *), &st)) return st;
    std::u16string name;
    std::vector<BYTE> sd;
    ULONG attrs = 0;
    if (!probe_opt_oa_name(oa, &name, &st, KIND_CPU_PARTITION, &sd, &attrs)) return st;
    if (flags != 0) return ST_INVALID_PARAMETER;
    if ((attrs & 0x10u /* OBJ_PERMANENT */) && !tt_privilege_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS)0xC0000061;
    if (access & ~0xF31F0003u) return ST_ACCESS_DENIED;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS)0xC0000061;
    const bool ci = (attrs & 0x40u /* OBJ_CASE_INSENSITIVE */) != 0;

    auto *cp = new (std::nothrow) CpuPartitionObj();
    if (!cp) return ST_NO_MEMORY;
    if (!tt::try_str_reserve(cp->name, name.size())) { delete cp; return ST_NO_MEMORY; }
    cp->name.assign(name);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    int n = (ncpu > 0 && ncpu < 64) ? (int)ncpu : 64;
    cp->affinity = (n >= 64) ? ~0ULL : ((1ULL << n) - 1ULL);

    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete cp; return ST_NO_MEMORY; }
    cp->owner = o;
    o->u.custom.kind = KIND_CPU_PARTITION;
    o->u.custom.data = cp;
    o->u.custom.destroy = cpu_part_destroy;
    o->u.custom.last_close = cpu_part_last_close;
    if (!sd.empty()) tt_object_sd_set_raw(o, sd.data(), sd.size());

    for (;;) {
        tt_object *stale = nullptr;
        tt_object *collided = nullptr;
        bool perm_collided = false;
        pthread_mutex_lock(&g_cpu_part_mu);
        if (!name.empty()) {
            for (size_t i = 0; i < g_cpu_parts.size(); ++i) {
                tt_object *e = g_cpu_parts[i];
                auto *ecp = (CpuPartitionObj *)e->u.custom.data;
                if (!u16_eq(ecp->name, name, ci)) continue;
                if (tt_object_handle_pin(e)) {
                    collided = e;
                    break;
                }
                if (tt_object_is_permanent(e)) {
                    perm_collided = true;
                    break;
                }
                stale = e;
                g_cpu_parts[i] = g_cpu_parts.back();
                g_cpu_parts.pop_back();
                break;
            }
        }
        if (stale) {
            pthread_mutex_unlock(&g_cpu_part_mu);
            tt_object_release(stale);
            continue;
        }
        if (collided || perm_collided) {
            pthread_mutex_unlock(&g_cpu_part_mu);
            if (collided) tt_object_handle_unpin(collided);
            tt_object_release(o);
            return ST_OBJECT_NAME_COLLISION;
        }
        if (!name.empty() && !tt::try_vec_grow(g_cpu_parts, g_cpu_parts.size() + 1u)) {
            pthread_mutex_unlock(&g_cpu_part_mu);
            tt_object_release(o);
            return ST_NO_MEMORY;
        }
        cp->id = g_cpu_part_next_id++;
        __atomic_add_fetch(&o->refs, name.empty() ? 1 : 2, __ATOMIC_ACQ_REL);
        HANDLE h = tt_handle_alloc_flags_access(o, (attrs & 0x02u /* OBJ_INHERIT */) ? 1u : 0u, map_rw_access(access) | (access & 0x01000000u));
        if (!h) {
            pthread_mutex_unlock(&g_cpu_part_mu);
            if (!name.empty()) tt_object_release(o);
            tt_object_release(o);
            tt_object_release(o);
            return ST_NO_MEMORY;
        }
        if (!name.empty()) g_cpu_parts.push_back(o);
        pthread_mutex_unlock(&g_cpu_part_mu);
        bool poked = tt_poke_copy(out, &h, sizeof h);
        if (!poked) tt_handle_close_if(h, o);
        else if (attrs & 0x10u /* OBJ_PERMANENT */) tt_object_set_permanent(o, true);
        tt_object_release(o);
        return poked ? ST_OK : ST_ACCESS_VIOLATION;
    }
}

static WINAPI NTSTATUS tt_NtOpenCpuPartition(HANDLE *out, DWORD access, const void *oa)
{
    NTSTATUS st = 0;
    if (!wr(out, sizeof *out, sizeof(void *), &st)) return st;
    std::u16string name;
    ULONG attrs = 0;
    if (!probe_opt_oa_name(oa, &name, &st, 0, nullptr, &attrs)) return st;
    if (name.empty()) return ST_INVALID_PARAMETER;
    const bool ci = (attrs & 0x40u /* OBJ_CASE_INSENSITIVE */) != 0;

    tt_object *found = nullptr;
    for (;;) {
        tt_object *stale = nullptr;
        pthread_mutex_lock(&g_cpu_part_mu);
        for (size_t i = 0; i < g_cpu_parts.size(); ++i) {
            tt_object *e = g_cpu_parts[i];
            auto *ecp = (CpuPartitionObj *)e->u.custom.data;
            if (!u16_eq(ecp->name, name, ci)) continue;
            if (tt_object_handle_pin(e)) {
                found = e;
                break;
            }
            if (tt_object_is_permanent(e)) {
                __atomic_add_fetch(&e->refs, 1, __ATOMIC_ACQ_REL);
                __atomic_add_fetch(&e->handles, 1, __ATOMIC_ACQ_REL);
                found = e;
                break;
            }
            stale = e;
            g_cpu_parts[i] = g_cpu_parts.back();
            g_cpu_parts.pop_back();
            break;
        }
        pthread_mutex_unlock(&g_cpu_part_mu);
        if (stale) { tt_object_release(stale); continue; }
        break;
    }
    if (!found) return ST_OBJECT_PATH_NOT_FOUND;
    DWORD mapped = map_rw_access(access) | (access & 0x01000000u);
    if ((mapped == 0x00800000u && !(access & 0x01000000u)) || (access & ~0xF31F0003u)) {
        tt_object_handle_unpin(found);
        return ST_ACCESS_DENIED;
    }
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_object_handle_unpin(found);
        return (NTSTATUS)0xC0000061;
    }
    DWORD rights = 0;
    if (DWORD se = tt_object_access_check(found, access, false, &rights)) {
        tt_object_handle_unpin(found);
        return se == 1314 /* ERROR_PRIVILEGE_NOT_HELD */ ? (NTSTATUS)0xC0000061 : ST_ACCESS_DENIED;
    }
    if ((access & 0x02000000u /* MAXIMUM_ALLOWED */) && rights) mapped = rights;
    __atomic_add_fetch(&found->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_counted(found, mapped, (attrs & 0x02u /* OBJ_INHERIT */) != 0, true);
    if (!h) { tt_object_release(found); tt_object_release(found); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, found);
    tt_object_release(found);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_NtQueryInformationCpuPartition(HANDLE h, ULONG cls, void *buf,
                                                          ULONG len, ULONG *ret_len)
{
    NTSTATUS st = 0;
    if (ret_len && !wr(ret_len, sizeof(ULONG), sizeof(ULONG), &st)) return st;
    if (len && !wr(buf, len, 1, &st)) return st;
    if (tt_is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref r = tt_ref_rights(h, 0, &acc);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != KIND_CPU_PARTITION || !r->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x0001u /* CPU_PARTITION_QUERY */)) return ST_ACCESS_DENIED;
    auto *cp = (CpuPartitionObj *)r->u.custom.data;
    if (cls > 4u) return ST_INVALID_INFO_CLASS;

    ULONG need = (cls == 0) ? (ULONG)sizeof(ULONG64) : (ULONG)(sizeof(ULONG) * 2);
    if (ret_len && !put_ulong(ret_len, need)) return ST_ACCESS_VIOLATION;
    if (!buf || len < need) return ST_BUFFER_TOO_SMALL;

    ULONG64 aff = 0;
    ULONG pair[2] = {};
    pthread_mutex_lock(&cp->mu);
    if (cls == 0) aff = cp->affinity;
    else { pair[0] = cp->id; pair[1] = cp->flags; }
    pthread_mutex_unlock(&cp->mu);
    if (cls == 0 ? !tt_poke_copy(buf, &aff, sizeof(ULONG64)) : !tt_poke_copy(buf, pair, sizeof pair))
        return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSetInformationCpuPartition(HANDLE h, ULONG cls, void *buf, ULONG len,
                                                        void *r1, ULONG r2, ULONG r3)
{
    (void)r1; (void)r2; (void)r3;
    NTSTATUS st = 0;
    if (len && !rd(buf, len, 1, &st)) return st;
    if (tt_is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref r = tt_ref_rights(h, 0, &acc);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != KIND_CPU_PARTITION || !r->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x0002u /* CPU_PARTITION_SET */)) return ST_ACCESS_DENIED;
    if (cls > 4u) return ST_INVALID_INFO_CLASS;
    auto *cp = (CpuPartitionObj *)r->u.custom.data;
    ULONG64 aff = 0;
    ULONG fl = 0;
    bool set_aff = (cls == 0 && buf && len >= sizeof(ULONG64));
    bool set_fl = (!set_aff && buf && len >= sizeof(ULONG));
    if (set_aff && !tt_peek_copy(&aff, buf, sizeof(ULONG64))) return ST_ACCESS_VIOLATION;
    else if (set_fl && !tt_peek_copy(&fl, buf, sizeof(ULONG))) return ST_ACCESS_VIOLATION;
    pthread_mutex_lock(&cp->mu);
    if (set_aff) cp->affinity = aff;
    else if (set_fl) cp->flags = fl;
    pthread_mutex_unlock(&cp->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtQueryIoRingCapabilities(SIZE_T len, void *caps)
{
    NTSTATUS st = 0;
    if (len && !wr(caps, len, sizeof(ULONG), &st)) return st;
    if (!caps || len < sizeof(IORING_CAPS_)) return ST_BUFFER_TOO_SMALL;
    IORING_CAPS_ c{ 300u, 0x10000u, 0x20000u, 0u };
    if (!tt_poke_copy(caps, &c, sizeof c)) return ST_ACCESS_VIOLATION;
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtCreateIoRing(HANDLE *out, ULONG create_params_len, const void *create_params,
                                         ULONG out_params_len, void *out_params)
{
    NTSTATUS st = 0;
    if (!wr(out, sizeof *out, sizeof(void *), &st)) return st;
    if (create_params_len && !rd(create_params, create_params_len, sizeof(ULONG), &st)) return st;
    if (out_params_len && !wr(out_params, out_params_len, sizeof(ULONG), &st)) return st;
    ULONG ver = 300u, flags = 0, sq_entries = 64u, cq_entries = 128u;
    if (create_params && create_params_len >= sizeof(ULONG)) {
        if (!tt_peek_copy(&ver, create_params, sizeof ver)) return ST_ACCESS_VIOLATION;
        bool ok_ver = (ver >= 1u && ver <= 4u) || ver == 300u || ver == 400u;
        if (!ok_ver) return ST_INVALID_PARAMETER;
    }

    auto *io = new (std::nothrow) IoRingObj();
    if (!io) return ST_NO_MEMORY;
    io->version = ver;
    io->flags = flags;
    io->sq_entries = sq_entries;
    io->cq_entries = cq_entries;
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { delete io; return ST_NO_MEMORY; }
    o->u.custom.kind = KIND_IORING;
    o->u.custom.data = io;
    o->u.custom.destroy = ioring_destroy;
    __atomic_add_fetch(&o->refs, 1, __ATOMIC_ACQ_REL);
    HANDLE h = tt_handle_alloc_access(o, 0x001F0003u);
    if (!h) { tt_object_release(o); tt_object_release(o); return ST_NO_MEMORY; }
    bool poked = tt_poke_copy(out, &h, sizeof h);
    if (!poked) tt_handle_close_if(h, o);
    tt_object_release(o);
    return poked ? ST_OK : ST_ACCESS_VIOLATION;
}

static WINAPI NTSTATUS tt_NtSetInformationIoRing(HANDLE h, ULONG cls, ULONG len, void *info)
{
    NTSTATUS st = 0;
    if (len && !rd(info, len, 1, &st)) return st;
    if (tt_is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref r = tt_ref_rights(h, 0, &acc);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != KIND_IORING || !r->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x0002u /* IORING_WRITE */)) return ST_ACCESS_DENIED;
    if (cls == 0 || cls > 3u) return ST_INVALID_INFO_CLASS;
    auto *io = (IoRingObj *)r->u.custom.data;
    ULONG uval = 0;
    HANDLE hval = nullptr;
    bool set_bufs = (cls == 1 && info && len >= sizeof(ULONG));
    bool set_files = (cls == 2 && info && len >= sizeof(ULONG));
    bool set_ev = (cls == 3 && info && len >= sizeof(HANDLE));
    if ((set_bufs || set_files) && !tt_peek_copy(&uval, info, sizeof(ULONG))) return ST_ACCESS_VIOLATION;
    else if (set_ev && !tt_peek_copy(&hval, info, sizeof(HANDLE))) return ST_ACCESS_VIOLATION;
    tt::Ref ev_ref;
    if (set_ev && hval) {
        DWORD ev_acc = 0;
        if (NTSTATUS est = tt_nt_ref_rights(hval, TT_OBJ_EVENT, ev_ref, &ev_acc)) return est;
        if (!tt_rights_any(ev_acc, 0x0002u /* EVENT_MODIFY_STATE */)) return ST_ACCESS_DENIED;
    }
    tt::Ref old_ev;
    pthread_mutex_lock(&io->mu);
    if (set_bufs) io->reg_buffers = uval;
    else if (set_files) io->reg_files = uval;
    else if (set_ev) {
        old_ev = std::move(io->user_event);
        io->user_event = std::move(ev_ref);
    }
    pthread_mutex_unlock(&io->mu);
    return ST_OK;
}

static WINAPI NTSTATUS tt_NtSubmitIoRing(HANDLE h, ULONG flags, ULONG wait_ops, const int64_t *timeout)
{
    (void)wait_ops;
    NTSTATUS st = 0;
    if (timeout && !rd(timeout, sizeof(int64_t), sizeof(ULONG), &st)) return st;
    if (tt_is_pseudo_handle(h)) return ST_OBJECT_TYPE_MISMATCH;
    DWORD acc; tt::Ref r = tt_ref_rights(h, 0, &acc);
    if (!r) return ST_INVALID_HANDLE;
    if (r->type != TT_OBJ_CUSTOM || r->u.custom.kind != KIND_IORING || !r->u.custom.data)
        return ST_OBJECT_TYPE_MISMATCH;
    if (acc && !(acc & 0x0002u /* IORING_WRITE */)) return ST_ACCESS_DENIED;
    if (flags & ~1u) return ST_INVALID_PARAMETER;
    auto *io = (IoRingObj *)r->u.custom.data;
    tt::Ref ev;
    pthread_mutex_lock(&io->mu);
    if (io->user_event) {
        tt_object *raw = io->user_event.get();
        __atomic_add_fetch(&raw->refs, 1, __ATOMIC_RELAXED);
        ev = tt::Ref(raw);
    }
    pthread_mutex_unlock(&io->mu);
    if (ev) tt_event_set(ev.get());
    return ST_OK;
}

#define TT_NTZW(name) TT_X(Nt##name), { "Zw" #name, (void *)tt_Nt##name }
TT_EXPORTS("ntdll", ntdll_sysadmin_syscalls,
    /* Win11 / Server 2025 syscalls (15) */
    TT_NTZW(AlertThreadByThreadIdEx),
    TT_NTZW(ChangeProcessState),
    TT_NTZW(ChangeThreadState),
    TT_NTZW(CreateCpuPartition),
    TT_NTZW(CreateIoRing),
    TT_NTZW(CreateProcessStateChange),
    TT_NTZW(CreateThreadStateChange),
    TT_NTZW(OpenCpuPartition),
    TT_NTZW(QueryInformationCpuPartition),
    TT_NTZW(QueryIoRingCapabilities),
    TT_NTZW(ReadVirtualMemoryEx),
    TT_NTZW(SetEventEx),
    TT_NTZW(SetInformationCpuPartition),
    TT_NTZW(SetInformationIoRing),
    TT_NTZW(SubmitIoRing),
    /* Registry (10) */
    TT_NTZW(CompactKeys),
    TT_NTZW(CompressKey),
    TT_NTZW(FreezeRegistry),
    TT_NTZW(InitializeRegistry),
    TT_NTZW(LockRegistryKey),
    TT_NTZW(QueryOpenSubKeys),
    TT_NTZW(QueryOpenSubKeysEx),
    TT_NTZW(SaveMergedKeys),
    TT_NTZW(ThawRegistry),
    TT_NTZW(LoadKey3),
    /* Boot / UEFI / driver entries (21) */
    TT_NTZW(AddBootEntry),
    TT_NTZW(AddDriverEntry),
    TT_NTZW(DeleteBootEntry),
    TT_NTZW(DeleteDriverEntry),
    TT_NTZW(DisableLastKnownGood),
    TT_NTZW(EnableLastKnownGood),
    TT_NTZW(EnumerateBootEntries),
    TT_NTZW(EnumerateDriverEntries),
    TT_NTZW(FilterBootOption),
    TT_NTZW(ModifyBootEntry),
    TT_NTZW(ModifyDriverEntry),
    TT_NTZW(QueryBootEntryOrder),
    TT_NTZW(QueryBootOptions),
    TT_NTZW(QueryDriverEntryOrder),
    TT_NTZW(SerializeBoot),
    TT_NTZW(SetBootEntryOrder),
    TT_NTZW(SetBootOptions),
    TT_NTZW(SetDriverEntryOrder),
    TT_NTZW(SetSystemEnvironmentValue),
    TT_NTZW(SetSystemEnvironmentValueEx),
    TT_NTZW(TranslateFilePath),
    /* Power / MUI / licensing / PnP / VDM (14) */
    TT_NTZW(DirectGraphicsCall),
    TT_NTZW(DrawText),
    TT_NTZW(FlushInstallUILanguage),
    TT_NTZW(GetDevicePowerState),
    TT_NTZW(GetMUIRegistryInfo),
    TT_NTZW(IsSystemResumeAutomatic),
    TT_NTZW(IsUILanguageComitted),
    TT_NTZW(LockProductActivationKeys),
    TT_NTZW(ManageHotPatch),
    TT_NTZW(PlugPlayControl),
    TT_NTZW(SetDefaultHardErrorPort),
    TT_NTZW(SetSystemPowerState),
    TT_NTZW(SetUuidSeed),
    TT_NTZW(VdmControl),
    /* Loader (1) */
    TT_X(LdrAlternateResourcesEnabled))
