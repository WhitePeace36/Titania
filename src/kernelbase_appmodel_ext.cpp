/*
 * Topic 547: kernelbase.dll Wave KB-2 — 108 kernelbase-only AppModel, Packaging,
 * AppContainer, AppX & PSM exports (plan-kernel-waves.md KB-2).
 *
 * Groups:
 *   1. Documented AppModel / Packaging (23)
 *   2. AppContainer (7)
 *   3. AppX (13)
 *   4. PSM — Process State Manager (11)
 *   5. Package Context / Status / Folder / ProductId (54)
 *
 * All 108 symbols are registered under TT_EXPORTS("kernelbase", ...); kernel32.dll has the
 * 16 of them that are not listed in src/kernelbase_only.inc, as on Windows.
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "util/ascii.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_scratch.h"
#include "util/handle_rights.h"
#include "util/reg_list.h"
#include "util/reg_root.h"
#include "util/sd_probe.h"
#include "util/sid.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/sysv_lock.h"
#include "fingerprint.h"

#include <algorithm>
#include <atomic>
#include <limits.h>
#include <mutex>
#include <new>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <string>
#include <time.h>
#include <unistd.h>
#include <unordered_map>
#include <utility>
#include <vector>

extern bool tt_sha256(const void *data, size_t n, uint8_t out[32]);

namespace {

typedef LONG HRESULT;
typedef HANDLE HKEY;

constexpr LONG APPMODEL_ERROR_NO_PACKAGE_KB2     = 15700;
constexpr LONG APPMODEL_ERROR_NO_APPLICATION_KB2 = 15703;
constexpr LONG ERROR_NOT_FOUND_KB2               = 1168;
constexpr LONG ERROR_INVALID_ACL_KB2             = 1336;
constexpr LONG ERROR_INVALID_SID_KB2             = 1337;
constexpr LONG ERROR_NO_TOKEN_KB2                = 1008;
constexpr LONG ERROR_ALREADY_EXISTS_KB2          = 183;
constexpr LONG ERROR_NO_MORE_ITEMS_KB2           = 259;
constexpr DWORD ERROR_OUTOFMEMORY_KB2            = 14;

#ifndef S_OK
#define S_OK ((HRESULT)0)
#endif
#ifndef E_INVALIDARG
#define E_INVALIDARG ((HRESULT)0x80070057)
#endif
#ifndef E_OUTOFMEMORY
#define E_OUTOFMEMORY ((HRESULT)0x8007000E)
#endif
#ifndef E_FAIL
#define E_FAIL ((HRESULT)0x80004005)
#endif

constexpr HRESULT hr_from_win32(DWORD err)
{
    return err == 0 ? S_OK : (HRESULT)((err & 0xFFFFu) | 0x80070000u);
}

constexpr NTSTATUS ST_SUCCESS_KB2          = 0;
constexpr NTSTATUS ST_ACCESS_VIOLATION_KB2 = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_HANDLE_KB2   = (NTSTATUS)0xC0000008;
constexpr NTSTATUS ST_INVALID_PARAM_KB2    = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_ACCESS_DENIED_KB2    = (NTSTATUS)0xC0000022;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_KB2 = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_NO_TOKEN_KB2         = (NTSTATUS)0xC000007C;
constexpr NTSTATUS ST_NOT_FOUND_KB2        = (NTSTATUS)0xC0000225;

constexpr size_t PKG_NAME_MIN_KB2    = 3;
constexpr size_t PKG_NAME_MAX_KB2    = 50;
constexpr size_t PKG_PUB_MIN_KB2     = 3;
constexpr size_t PKG_PUB_MAX_KB2     = 8192;
constexpr size_t PKG_PUBID_LEN_KB2   = 13;
constexpr size_t PKG_RESID_MAX_KB2   = 30;
constexpr size_t PKG_FULL_MAX_KB2    = 127;
constexpr size_t PKG_FAM_MAX_KB2     = 64;
constexpr size_t PKG_PRAID_MIN_KB2   = 1;
constexpr size_t PKG_PRAID_MAX_KB2   = 64;
constexpr size_t PKG_AUMID_MAX_KB2   = 130;
constexpr size_t PSM_DYNID_MAX_KB2   = 64;
constexpr size_t AC_MONIKER_MAX_KB2  = 64;

/* PackageOrigin enum values */
constexpr int32_t PACKAGE_ORIGIN_UNSIGNED_KB2 = 1;

/* PACKAGE_ID / PACKAGE_INFO exact Win32 ABI (pshpack4.h in appmodel.h) */
#pragma pack(push, 4)
struct PACKAGE_VERSION_KB2 {
    union {
        UINT64 Version;
        struct {
            USHORT Revision;
            USHORT Build;
            USHORT Minor;
            USHORT Major;
        };
    };
};

struct PACKAGE_ID_KB2 {
    UINT32 reserved;
    UINT32 processorArchitecture;
    PACKAGE_VERSION_KB2 version;
    WCHAR *name;
    WCHAR *publisher;
    WCHAR *resourceId;
    WCHAR *publisherId;
};

struct PACKAGE_INFO_KB2 {
    UINT32 reserved;
    UINT32 flags;
    WCHAR *path;
    WCHAR *packageFullName;
    WCHAR *packageFamilyName;
    PACKAGE_ID_KB2 packageId;
};
#pragma pack(pop)

static_assert(sizeof(PACKAGE_VERSION_KB2) == 8, "PACKAGE_VERSION ABI size");
static_assert(sizeof(PACKAGE_ID_KB2) == (TT_64 ? 48 : 32), "PACKAGE_ID ABI size");
static_assert(sizeof(PACKAGE_INFO_KB2) == (TT_64 ? 80 : 52), "PACKAGE_INFO ABI size");

struct SECURITY_CAPABILITIES_KB2 {
    void *AppContainerSid;
    void *Capabilities;
    DWORD CapabilityCount;
    DWORD Reserved;
};

struct SID_AND_ATTRIBUTES_KB2 {
    void *Sid;
    DWORD Attributes;
};

struct ACL_HDR_KB2 {
    BYTE AclRevision;
    BYTE Sbz1;
    WORD AclSize;
    WORD AceCount;
    WORD Sbz2;
};

struct ACE_HDR_KB2 {
    BYTE AceType;
    BYTE AceFlags;
    WORD AceSize;
};

/* ============================================================================
 * Core RAII, Probing & Guest-Heap Scratch Utilities
 * ============================================================================ */

using SaveLastError = tt::KeepLastError;
using GuestScratch = tt::GuestScratchBuf;

static bool probe_copy_wstr(const WCHAR *p, std::u16string &out, size_t max_chars, DWORD *err)
{
    return tt_probe_copy_wstr_err(p, out, max_chars < SIZE_MAX ? max_chars + 1 : SIZE_MAX, err);
}

static char16_t ascii_tolower16(char16_t c) { return (char16_t)tt_ascii_tolower(c); }
static std::u16string to_lower_ascii(const std::u16string &s) { return tt_u16_ascii_lower(s); }
static bool eq_ascii_ci(const std::u16string &a, const std::u16string &b) { return tt_u16_ieq(a, b); }
static bool eq_ascii_ci_lit(const std::u16string &a, const char16_t *lit) { return lit && tt_u16_ieq(a, lit); }

static LONG precheck_out_buf(UINT32 *len, void *buf)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(len, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!buf && *len > 0) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static LONG give_wstr(const std::u16string &s, UINT32 *len, WCHAR *buf)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(len, sizeof(UINT32))) return ERROR_NOACCESS;
    UINT32 have = 0;
    if (!tt_peek_copy(&have, len, sizeof have)) return ERROR_NOACCESS;
    if (!buf && have > 0) return ERROR_INVALID_PARAMETER;
    if (s.size() >= (size_t)UINT32_MAX) return ERROR_INVALID_PARAMETER;
    UINT32 need = (UINT32)s.size() + 1;
    if (!buf || have < need) {
        if (!tt_poke_copy(len, &need, sizeof need)) return ERROR_NOACCESS;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if ((size_t)need > SIZE_MAX / sizeof(WCHAR)) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(buf, (size_t)need * sizeof(WCHAR))) return ERROR_NOACCESS;
    if (!tt_poke_copy(buf, s.c_str(), (size_t)need * sizeof(WCHAR))) return ERROR_NOACCESS;
    if (!tt_poke_copy(len, &need, sizeof need)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static NTSTATUS give_wstr_nt(const std::u16string &s, WCHAR *buf, ULONG *len)
{
    if (!len) return ST_INVALID_PARAM_KB2;
    if (!tt_probe_write(len, sizeof(ULONG))) return ST_ACCESS_VIOLATION_KB2;
    ULONG have = 0;
    if (!tt_peek_copy(&have, len, sizeof have)) return ST_ACCESS_VIOLATION_KB2;
    if (!buf && have > 0) return ST_INVALID_PARAM_KB2;
    if (s.size() >= (size_t)UINT32_MAX) return ST_INVALID_PARAM_KB2;
    ULONG need = (ULONG)s.size() + 1;
    if (!buf || have < need) {
        if (!tt_poke_copy(len, &need, sizeof need)) return ST_ACCESS_VIOLATION_KB2;
        return ST_BUFFER_TOO_SMALL_KB2;
    }
    if ((size_t)need > SIZE_MAX / sizeof(WCHAR)) return ST_INVALID_PARAM_KB2;
    if (!tt_probe_write(buf, (size_t)need * sizeof(WCHAR))) return ST_ACCESS_VIOLATION_KB2;
    if (!tt_poke_copy(buf, s.c_str(), (size_t)need * sizeof(WCHAR))) return ST_ACCESS_VIOLATION_KB2;
    if (!tt_poke_copy(len, &need, sizeof need)) return ST_ACCESS_VIOLATION_KB2;
    return ST_SUCCESS_KB2;
}

static LONG give_bytes(const void *src, size_t nbytes, UINT32 *len, void *buf)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(len, sizeof(UINT32))) return ERROR_NOACCESS;
    UINT32 have = 0;
    if (!tt_peek_copy(&have, len, sizeof have)) return ERROR_NOACCESS;
    if (!buf && have > 0) return ERROR_INVALID_PARAMETER;
    if (nbytes > (size_t)UINT32_MAX) return ERROR_INVALID_PARAMETER;
    UINT32 need = (UINT32)nbytes;
    if (!buf || have < need) {
        if (!tt_poke_copy(len, &need, sizeof need)) return ERROR_NOACCESS;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (need > 0 && (!tt_probe_write(buf, need) || !tt_poke_copy(buf, src, need))) return ERROR_NOACCESS;
    if (!tt_poke_copy(len, &need, sizeof need)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

/* ============================================================================
 * AppModel Identity Validation, Parsing & Formatting
 * ============================================================================ */

static const struct { UINT32 code; const char16_t *name; } g_arches[] = {
    { 0,  u"x86" },
    { 5,  u"arm" },
    { 9,  u"x64" },
    { 11, u"neutral" },
    { 12, u"arm64" },
};

static const char16_t *arch_to_name(UINT32 code)
{
    for (const auto &a : g_arches) if (a.code == code) return a.name;
    return nullptr;
}

static bool name_to_arch(const std::u16string &s, UINT32 *code)
{
    for (const auto &a : g_arches) {
        if (eq_ascii_ci_lit(s, a.name)) {
            if (code) *code = a.code;
            return true;
        }
    }
    return false;
}

static bool is_reserved_dos_name(const std::u16string &s)
{
    /* Strip everything from first '.' onward for Windows reserved-name rule */
    size_t dot = s.find(u'.');
    std::u16string base = (dot == std::u16string::npos) ? s : s.substr(0, dot);
    if (base.size() < 3 || base.size() > 4) return false;
    static const char16_t *const reserved[] = {
        u"CON", u"PRN", u"AUX", u"NUL",
        u"COM1", u"COM2", u"COM3", u"COM4", u"COM5", u"COM6", u"COM7", u"COM8", u"COM9",
        u"LPT1", u"LPT2", u"LPT3", u"LPT4", u"LPT5", u"LPT6", u"LPT7", u"LPT8", u"LPT9",
    };
    for (const char16_t *r : reserved) {
        if (eq_ascii_ci_lit(base, r)) return true;
    }
    return false;
}

static bool is_valid_pkg_name_char(char16_t c)
{
    return (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') ||
           (c >= u'0' && c <= u'9') || c == u'.' || c == u'-';
}

static bool validate_pkg_name(const std::u16string &name)
{
    if (name.size() < PKG_NAME_MIN_KB2 || name.size() > PKG_NAME_MAX_KB2) return false;
    if (name.front() == u'.' || name.back() == u'.') return false;
    for (size_t i = 0; i < name.size(); i++) {
        if (!is_valid_pkg_name_char(name[i])) return false;
    }
    if (is_reserved_dos_name(name)) return false;
    return true;
}

static bool validate_resource_id(const std::u16string &rid)
{
    if (rid.size() > PKG_RESID_MAX_KB2) return false;
    if (rid.empty()) return true;
    if (rid.front() == u'.' || rid.back() == u'.') return false;
    for (size_t i = 0; i < rid.size(); i++) {
        char16_t c = rid[i];
        if (!is_valid_pkg_name_char(c) && c != u'~') return false;
    }
    if (is_reserved_dos_name(rid)) return false;
    return true;
}

static bool is_crockford_base32(char16_t c)
{
    char16_t lo = ascii_tolower16(c);
    if (lo >= u'0' && lo <= u'9') return true;
    if (lo >= u'a' && lo <= u'z') {
        return lo != u'i' && lo != u'l' && lo != u'o' && lo != u'u';
    }
    return false;
}

static bool validate_publisher_id(const std::u16string &pid)
{
    if (pid.size() != PKG_PUBID_LEN_KB2) return false;
    for (char16_t c : pid) {
        if (!is_crockford_base32(c)) return false;
    }
    return true;
}

static bool compute_publisher_id(const std::u16string &publisher, std::u16string &out)
{
    static const char alphabet[] = "0123456789abcdefghjkmnpqrstvwxyz";
    uint8_t h[32];
    if (!tt_sha256(publisher.data(), publisher.size() * sizeof(char16_t), h)) return false;
    uint64_t bits = 0;
    for (int i = 0; i < 8; i++) bits = (bits << 8) | h[i];
    out.resize(PKG_PUBID_LEN_KB2);
    for (size_t i = 0; i < PKG_PUBID_LEN_KB2; i++) {
        int shift = 64 - 5 * (int)(i + 1);
        unsigned v = shift >= 0 ? (unsigned)(bits >> shift) & 31u : (unsigned)(bits << -shift) & 31u;
        out[i] = (char16_t)alphabet[v];
    }
    return true;
}

struct ParsedFullName {
    std::u16string name;
    USHORT major = 0, minor = 0, build = 0, revision = 0;
    UINT32 arch = 0;
    std::u16string arch_str;
    std::u16string resource_id;
    std::u16string publisher_id;
    std::u16string family_name() const { return name + u"_" + publisher_id; }
};

static bool parse_version_str(const std::u16string &vstr, USHORT out[4])
{
    if (vstr.empty() || vstr.size() > 23) return false;
    int part = 0;
    uint32_t v = 0;
    int digits = 0;
    for (size_t i = 0; i <= vstr.size(); i++) {
        char16_t c = (i < vstr.size()) ? vstr[i] : u'.';
        if (c >= u'0' && c <= u'9') {
            if (digits == 1 && v == 0) return false; /* no leading zeros like 01 */
            v = v * 10u + (uint32_t)(c - u'0');
            digits++;
            if (v > 0xFFFFu || digits > 5) return false;
        } else if (c == u'.') {
            if (digits == 0 || part >= 4) return false;
            out[part++] = (USHORT)v;
            v = 0;
            digits = 0;
        } else {
            return false;
        }
    }
    return part == 4;
}

static bool parse_full_name(const std::u16string &full, ParsedFullName &out)
{
    if (full.empty() || full.size() > PKG_FULL_MAX_KB2) return false;
    size_t pos[4];
    int us = 0;
    for (size_t i = 0; i < full.size(); i++) {
        if (full[i] == u'_') {
            if (us >= 4) return false;
            pos[us++] = i;
        }
    }
    if (us != 4) return false;
    std::u16string name = full.substr(0, pos[0]);
    std::u16string ver  = full.substr(pos[0] + 1, pos[1] - pos[0] - 1);
    std::u16string arch = full.substr(pos[1] + 1, pos[2] - pos[1] - 1);
    std::u16string res  = full.substr(pos[2] + 1, pos[3] - pos[2] - 1);
    std::u16string pid  = full.substr(pos[3] + 1);
    USHORT vparts[4];
    UINT32 acode = 0;
    if (!validate_pkg_name(name)) return false;
    if (!parse_version_str(ver, vparts)) return false;
    if (!name_to_arch(arch, &acode)) return false;
    if (!validate_resource_id(res)) return false;
    if (!validate_publisher_id(pid)) return false;
    out.name = std::move(name);
    out.major = vparts[0];
    out.minor = vparts[1];
    out.build = vparts[2];
    out.revision = vparts[3];
    out.arch = acode;
    out.arch_str = std::move(arch);
    out.resource_id = std::move(res);
    out.publisher_id = std::move(pid);
    return true;
}

static bool parse_family_name(const std::u16string &fam, std::u16string &name, std::u16string &pid)
{
    if (fam.empty() || fam.size() > PKG_FAM_MAX_KB2) return false;
    size_t us = std::u16string::npos;
    for (size_t i = 0; i < fam.size(); i++) {
        if (fam[i] == u'_') {
            if (us != std::u16string::npos) return false;
            us = i;
        }
    }
    if (us == std::u16string::npos) return false;
    std::u16string n = fam.substr(0, us);
    std::u16string p = fam.substr(us + 1);
    if (!validate_pkg_name(n) || !validate_publisher_id(p)) return false;
    name = std::move(n);
    pid  = std::move(p);
    return true;
}

static bool validate_praid(const std::u16string &praid)
{
    if (praid.size() < PKG_PRAID_MIN_KB2 || praid.size() > PKG_PRAID_MAX_KB2) return false;
    for (char16_t c : praid) {
        bool ok = (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') ||
                  (c >= u'0' && c <= u'9') || c == u'.' || c == u'_' || c == u'-';
        if (!ok) return false;
    }
    return true;
}

static bool parse_aumid(const std::u16string &aumid, std::u16string &pfn, std::u16string &praid)
{
    if (aumid.empty() || aumid.size() > PKG_AUMID_MAX_KB2) return false;
    size_t bang = std::u16string::npos;
    for (size_t i = 0; i < aumid.size(); i++) {
        if (aumid[i] == u'!') {
            if (bang != std::u16string::npos) return false;
            bang = i;
        }
    }
    if (bang == std::u16string::npos) return false;
    std::u16string f = aumid.substr(0, bang);
    std::u16string r = aumid.substr(bang + 1);
    std::u16string n, p;
    if (!parse_family_name(f, n, p) || !validate_praid(r)) return false;
    pfn = std::move(f);
    praid = std::move(r);
    return true;
}

/* ============================================================================
 * SID & Token Helpers (Guest-Scratch-Safe, No Host Stack Pointers to Exports)
 * ============================================================================ */

static bool is_sid_bytes_valid(const BYTE *b, size_t max_bytes, size_t *len_out = nullptr)
{
    if (!tt_sid_valid(b, max_bytes)) return false;
    if (len_out) *len_out = tt_sid_byte_len(b);
    return true;
}

static bool is_appcontainer_sid_bytes(const BYTE *b, size_t len)
{
    if (len < 16 || b[0] != 1 || b[1] < 2) return false;
    if (b[2] != 0 || b[3] != 0 || b[4] != 0 || b[5] != 0 || b[6] != 0 || b[7] != 15) return false;
    DWORD sub0 = 0;
    memcpy(&sub0, b + 8, 4);
    return sub0 == 2u; /* SECURITY_APP_PACKAGE_BASE_RID (S-1-15-2-*) */
}

static bool is_capability_sid_bytes(const BYTE *b, size_t len)
{
    if (len < 16 || b[0] != 1 || b[1] < 2) return false;
    if (b[2] != 0 || b[3] != 0 || b[4] != 0 || b[5] != 0 || b[6] != 0 || b[7] != 15) return false;
    DWORD sub0 = 0;
    memcpy(&sub0, b + 8, 4);
    return sub0 == 3u; /* SECURITY_CAPABILITY_BASE_RID (S-1-15-3-*) */
}

static bool is_app_package_or_cap_sid_bytes(const BYTE *b, size_t len)
{
    return is_appcontainer_sid_bytes(b, len) || is_capability_sid_bytes(b, len);
}

static std::u16string format_sid_u16(const BYTE *b, size_t len)
{
    return tt_sid_format_u16(b, len);
}

static std::string sid_bytes_key(const std::vector<BYTE> &v)
{
    return std::string((const char *)v.data(), v.size());
}

/* Windows AppContainer SID derivation: S-1-15-2-<7 DWORDs from first 28 bytes of SHA-256(lowercase UTF-16LE)> */
static bool derive_ac_sid_bytes(const std::u16string &moniker, BYTE out[40])
{
    if (moniker.empty() || moniker.size() > AC_MONIKER_MAX_KB2) return false;
    std::u16string lower = to_lower_ascii(moniker);
    uint8_t h[32];
    if (!tt_sha256(lower.data(), lower.size() * sizeof(char16_t), h)) return false;
    out[0] = 1;  /* Revision */
    out[1] = 8;  /* SubAuthorityCount */
    out[2] = 0; out[3] = 0; out[4] = 0; out[5] = 0; out[6] = 0; out[7] = 15; /* SECURITY_APP_PACKAGE_AUTHORITY */
    DWORD sub0 = 2u; /* SECURITY_APP_PACKAGE_BASE_RID */
    memcpy(out + 8, &sub0, 4);
    memcpy(out + 12, h, 28);
    return true;
}

static bool check_process_handle_kb2(HANDLE h, DWORD want_access, DWORD *err_out)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
    if (!o) {
        if (err_out) *err_out = ERROR_INVALID_HANDLE;
        return false;
    }
    if (want_access && !tt_rights_any(rights, want_access)) {
        if (err_out) *err_out = ERROR_ACCESS_DENIED;
        return false;
    }
    return true;
}

/* Validate token handle and fetch its unique 64-bit TokenId via guest-heap scratch (no host pointers). */
static bool query_token_id_kb2(HANDLE token, uint64_t *token_id_out, DWORD *err_out)
{
    SaveLastError save_le;
    typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
    static void *s_gti = nullptr;
    auto pGTI = (gti_t)tt_cached_builtin(&s_gti, "advapi32", "GetTokenInformation");
    if (!pGTI) { if (err_out) *err_out = ERROR_NOT_SUPPORTED; return false; }
    GuestScratch gs(80);
    if (!gs) { if (err_out) *err_out = ERROR_OUTOFMEMORY_KB2; return false; }
    void *stats = gs.ptr;
    DWORD *retlen = (DWORD *)(gs.ptr + 64);
    if (!pGTI(token, 10u /* TokenStatistics */, stats, 56u, retlen)) {
        if (err_out) *err_out = tt_get_last_error();
        return false;
    }
    if (token_id_out) {
        uint64_t id = 0;
        memcpy(&id, stats, sizeof id);
        *token_id_out = id;
    }
    return true;
}

static NTSTATUS dos_to_nt_handle_err(DWORD err)
{
    switch (err) {
    case ERROR_INVALID_HANDLE:  return ST_INVALID_HANDLE_KB2;
    case ERROR_ACCESS_DENIED:   return ST_ACCESS_DENIED_KB2;
    case ERROR_NO_TOKEN_KB2:    return ST_NO_TOKEN_KB2;
    case ERROR_NOACCESS:        return ST_ACCESS_VIOLATION_KB2;
    case ERROR_NOT_FOUND_KB2:   return ST_NOT_FOUND_KB2;
    default:                    return ST_INVALID_PARAM_KB2;
    }
}

/* ============================================================================
 * Guest-Scratch-Safe Registry Helpers (PackageRepository\Packages)
 * ============================================================================ */

static const char16_t kPackagesKey[] =
    u"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages";

#define HKLM_KB2 ((HANDLE)(ULONG_PTR)(LONG_PTR)(LONG)0x80000002)

typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *RegGetValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);

static bool reg_get_installed_path(const std::u16string &full, std::u16string &path_out, DWORD *origin_out = nullptr)
{
    SaveLastError save_le;
    tt_reg_system reg_sys_;
    static void *s_rgv = nullptr;
    auto pRGV = (RegGetValueW_t)tt_cached_builtin(&s_rgv, "advapi32", "RegGetValueW");
    if (!pRGV) return false;

    std::u16string sub = kPackagesKey;
    sub += u'\\';
    sub += full;
    size_t sub_bytes = (sub.size() + 1) * sizeof(WCHAR);
    const char16_t val_path[] = u"Path";
    const char16_t val_orig[] = u"Origin";

    /* Layout inside GuestScratch:
     *   [0 .. sub_bytes)          : subkey WCHARs
     *   aligned + 32              : value name WCHARs
     *   aligned + 64              : DWORD len
     *   aligned + 80 .. +2128     : output WCHAR[1024]
     */
    size_t off_val = (sub_bytes + 7u) & ~7u;
    size_t off_len = off_val + 32u;
    size_t off_buf = off_len + 16u;
    GuestScratch gs(off_buf + 2048u);
    if (!gs) return false;

    WCHAR *g_sub = (WCHAR *)gs.ptr;
    WCHAR *g_val = (WCHAR *)(gs.ptr + off_val);
    DWORD *g_len = (DWORD *)(gs.ptr + off_len);
    WCHAR *g_buf = (WCHAR *)(gs.ptr + off_buf);

    memcpy(g_sub, sub.c_str(), sub_bytes);
    memcpy(g_val, val_path, sizeof val_path);
    *g_len = 2048u;
    if (pRGV(HKLM_KB2, g_sub, g_val, 0x2u | 0x4u /* RRF_RT_REG_SZ | EXPAND_SZ */, nullptr, g_buf, g_len) != ERROR_SUCCESS)
        return false;

    size_t wchars = 0;
    while (wchars < 1024u && g_buf[wchars]) wchars++;
    path_out.assign((const char16_t *)g_buf, wchars);

    if (origin_out) {
        *origin_out = (DWORD)PACKAGE_ORIGIN_UNSIGNED_KB2;
        memcpy(g_val, val_orig, sizeof val_orig);
        *g_len = sizeof(DWORD);
        DWORD orig = 0;
        if (pRGV(HKLM_KB2, g_sub, g_val, 0x10u /* RRF_RT_REG_DWORD */, nullptr, g_buf, g_len) == ERROR_SUCCESS &&
            *g_len == sizeof(DWORD)) {
            memcpy(&orig, g_buf, sizeof orig);
            if (orig <= 6u) *origin_out = orig;
        }
    }
    return true;
}

/* the subkeys of a key of HKLM; 0 (also when the key is not there) or why it cannot be read */
static LONG reg_list_hklm(const std::u16string &sub, std::vector<std::u16string> &names)
{
    SaveLastError save_le;
    tt_reg_system reg_sys_;
    static void *s_open = nullptr, *s_close = nullptr;
    auto pOpen  = (RegOpenKeyExW_t)tt_cached_builtin(&s_open, "advapi32", "RegOpenKeyExW");
    auto pClose = (RegCloseKey_t)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (!pOpen || !pClose) return ERROR_SUCCESS;

    size_t sub_bytes = (sub.size() + 1) * sizeof(WCHAR);
    size_t off_h     = (sub_bytes + 7u) & ~7u;
    GuestScratch gs(off_h + 16u);
    if (!gs) return 8 /* ERROR_NOT_ENOUGH_MEMORY */;
    HANDLE *g_h = (HANDLE *)(gs.ptr + off_h);
    memcpy(gs.ptr, sub.c_str(), sub_bytes);
    LONG err = pOpen(HKLM_KB2, (const WCHAR *)gs.ptr, 0, 0x20019u /* KEY_READ */, g_h);
    if (!err) {
        err = tt_reg_list_keys(*g_h, names);
        pClose(*g_h);
    }
    return tt_reg_gone(err) ? ERROR_SUCCESS : err;
}

static LONG reg_enum_installed_packages_by_family(const std::u16string &fam_name,
                                                  const std::u16string &fam_pid,
                                                  std::vector<std::u16string> &out)
{
    std::vector<std::u16string> all;
    LONG err = reg_list_hklm(kPackagesKey, all);
    for (auto &full : all) {
        ParsedFullName pf;
        if (parse_full_name(full, pf) && eq_ascii_ci(pf.name, fam_name) && eq_ascii_ci(pf.publisher_id, fam_pid))
            out.push_back(std::move(full));
    }
    return err;
}

static LONG reg_enum_package_apps(const std::u16string &full, const std::u16string &family,
                                  std::vector<std::u16string> &aumids)
{
    std::vector<std::u16string> all;
    LONG err = reg_list_hklm(std::u16string(kPackagesKey) + u'\\' + full + u"\\Applications", all);
    for (auto &entry : all) {
        if (entry.find(u'!') != std::u16string::npos) {
            aumids.push_back(std::move(entry));
        } else if (validate_praid(entry)) {
            aumids.push_back(family + u"!" + entry);
        }
    }
    return err;
}

/* ============================================================================
 * Opaque Generation-Tagged Handle Table for PACKAGE_INFO_REFERENCE & Contexts
 * (NEVER exposes host heap pointers to guest code!)
 * ============================================================================ */

enum PkgHandleKind : uint32_t {
    PKGH_INFO         = 1,
    PKGH_CTX_PKG      = 2,
    PKGH_CTX_APP      = 3,
    PKGH_CTX_APP_RES  = 4,
    PKGH_CTX_RES      = 5,
    PKGH_CTX_SEC      = 6,
    PKGH_CTX_PLATFORM = 7,
};

struct PkgInfoRecord {
    bool in_use = false;
    uint32_t gen = 1;
    std::u16string full_name;
    std::u16string path;
    ParsedFullName parsed;
};

static constexpr uint32_t PKG_SLOT_MASK = 0xFFFFFu; /* 20-bit slot space: 1,048,576 simultaneous handles */
static pthread_mutex_t g_pkg_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<PkgInfoRecord> *g_pkg_slots;
static std::vector<uint32_t> *g_pkg_free;

static void *encode_pkg_handle(uint32_t slot, uint32_t gen, PkgHandleKind kind)
{
    uint32_t h = (0xAu << 28) | ((gen & 0xFu) << 24) | (((uint32_t)kind & 0xFu) << 20) | (slot & PKG_SLOT_MASK);
    return (void *)(uintptr_t)h;
}

static bool decode_pkg_handle(void *raw, PkgHandleKind expected_kind, uint32_t *slot_out, uint32_t *gen_out)
{
    uint64_t v = (uint64_t)(uintptr_t)raw;
    if (!v || (v >> 32) != 0) return false;
    uint32_t u = (uint32_t)v;
    if ((u >> 28) != 0xAu) return false;
    uint32_t kind = (u >> 20) & 0xFu;
    uint32_t slot = u & PKG_SLOT_MASK;
    uint32_t gen  = (u >> 24) & 0xFu;
    if (kind != (uint32_t)expected_kind || gen == 0) return false;
    if (slot_out) *slot_out = slot;
    if (gen_out)  *gen_out  = gen;
    return true;
}

static bool snapshot_pkg_handle(void *raw, PkgHandleKind expected_kind, PkgInfoRecord &snap)
{
    uint32_t slot = 0, gen = 0;
    if (!decode_pkg_handle(raw, expected_kind, &slot, &gen)) return false;
    tt::SysvScopedLock lk(g_pkg_mu);
    if (!g_pkg_slots || slot >= g_pkg_slots->size()) return false;
    const PkgInfoRecord &rec = (*g_pkg_slots)[slot];
    if (!rec.in_use || rec.gen != gen) return false;
    snap = rec;
    return true;
}

static LONG open_package_info_impl(const WCHAR *packageFullName, UINT32 reserved, void **packageInfoReference)
{
    if (!packageInfoReference) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(packageInfoReference, sizeof(void *))) return ERROR_NOACCESS;
    *packageInfoReference = nullptr;

    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string path;
    if (!reg_get_installed_path(full, path)) return ERROR_NOT_FOUND_KB2;
    /* Win11 26100: lookup precedes reserved validation so missing packages return ERROR_NOT_FOUND. */
    if (reserved != 0) return ERROR_INVALID_PARAMETER;

    void *handle_out = nullptr;
    uint32_t slot = 0, gen = 0;
    {
        tt::SysvScopedLock lk(g_pkg_mu);
        if (!g_pkg_slots) g_pkg_slots = new (std::nothrow) std::vector<PkgInfoRecord>();
        if (!g_pkg_free)  g_pkg_free  = new (std::nothrow) std::vector<uint32_t>();
        if (g_pkg_slots && g_pkg_free) {
            if (!g_pkg_free->empty()) {
                slot = g_pkg_free->back();
                g_pkg_free->pop_back();
                PkgInfoRecord &rec = (*g_pkg_slots)[slot];
                rec.in_use = true;
                if (rec.gen == 0 || rec.gen > 0xFu) rec.gen = 1;
                rec.full_name = std::move(full);
                rec.path      = std::move(path);
                rec.parsed    = std::move(parsed);
                gen = rec.gen;
                handle_out = encode_pkg_handle(slot, gen, PKGH_INFO);
            } else if (g_pkg_slots->size() <= PKG_SLOT_MASK &&
                       tt::try_vec_grow(*g_pkg_slots, g_pkg_slots->size() + 1u)) {
                slot = (uint32_t)g_pkg_slots->size();
                PkgInfoRecord rec;
                rec.in_use = true;
                rec.gen = 1;
                rec.full_name = std::move(full);
                rec.path      = std::move(path);
                rec.parsed    = std::move(parsed);
                g_pkg_slots->push_back(std::move(rec));
                gen = 1;
                handle_out = encode_pkg_handle(slot, gen, PKGH_INFO);
            }
        }
    }
    if (!handle_out) return (LONG)ERROR_OUTOFMEMORY_KB2;
    if (!tt_poke(packageInfoReference, handle_out)) {
        tt::SysvScopedLock lk(g_pkg_mu);
        if (g_pkg_slots && slot < g_pkg_slots->size() && (*g_pkg_slots)[slot].in_use && (*g_pkg_slots)[slot].gen == gen) {
            (*g_pkg_slots)[slot].in_use = false;
            (*g_pkg_slots)[slot].gen = (gen >= 0xFu) ? 1u : (gen + 1u);
            (*g_pkg_slots)[slot].full_name.clear();
            (*g_pkg_slots)[slot].path.clear();
            if (g_pkg_free && tt::try_vec_grow(*g_pkg_free, g_pkg_free->size() + 1u))
                g_pkg_free->push_back(slot);
        }
        return ERROR_NOACCESS;
    }
    return ERROR_SUCCESS;
}

/* ============================================================================
 * AppContainer Registration Table & AppContainer Token Metadata
 * ============================================================================ */

struct AcRegEntry {
    std::u16string moniker;
    std::u16string display_name;
};

static pthread_mutex_t g_ac_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::string, AcRegEntry> g_ac_registry;

/* ============================================================================
 * Package Status, Version & Alternate Roots State
 * ============================================================================ */

static pthread_mutex_t g_status_mu = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::u16string, UINT32> g_pkg_status_machine;
static std::unordered_map<std::string, UINT32>    g_pkg_status_user;
static std::atomic<UINT32> g_pkg_status_version{1};
static std::atomic<UINT32> g_appmodel_version{1};
static std::vector<std::u16string> g_alt_pkg_roots;

static std::string user_status_key(const std::vector<BYTE> &user_sid, const std::u16string &full_lower)
{
    std::string k;
    k.reserve(user_sid.size() + 1 + full_lower.size() * 2);
    k.append((const char *)user_sid.data(), user_sid.size());
    k.push_back('|');
    k.append((const char *)full_lower.data(), full_lower.size() * sizeof(char16_t));
    return k;
}

/* ============================================================================
 * PSM Key Parsing Helpers
 * ============================================================================ */

struct ParsedPsmKey {
    std::u16string package_full_name;
    std::u16string app_name;
    std::u16string dynamic_id;
    bool is_dynamic = false;
};

static bool validate_psm_dynamic_id(const std::u16string &dyn)
{
    if (dyn.empty() || dyn.size() > PSM_DYNID_MAX_KB2) return false;
    for (char16_t c : dyn) {
        if (c == u'+' || c < 0x21 || c > 0x7E) return false;
    }
    return true;
}

static bool parse_psm_key(const std::u16string &key, ParsedPsmKey &out)
{
    if (key.empty() || key.size() > 300) return false;
    size_t plus1 = key.find(u'+');
    if (plus1 == std::u16string::npos || plus1 == 0) return false;
    size_t plus2 = key.find(u'+', plus1 + 1);
    std::u16string pkg = key.substr(0, plus1);
    ParsedFullName pf;
    if (!parse_full_name(pkg, pf)) return false;

    std::u16string app, dyn;
    bool is_dyn = false;
    if (plus2 == std::u16string::npos) {
        app = key.substr(plus1 + 1);
        if (!validate_praid(app)) return false;
    } else {
        if (key.find(u'+', plus2 + 1) != std::u16string::npos) return false;
        app = key.substr(plus1 + 1, plus2 - plus1 - 1);
        dyn = key.substr(plus2 + 1);
        if (!validate_praid(app) || !validate_psm_dynamic_id(dyn)) return false;
        is_dyn = true;
    }
    out.package_full_name = std::move(pkg);
    out.app_name          = std::move(app);
    out.dynamic_id        = std::move(dyn);
    out.is_dynamic        = is_dyn;
    return true;
}

} // namespace

/* ============================================================================
 * GROUP 1: Documented AppModel / Packaging (23 exports)
 * ============================================================================ */

static WINAPI LONG tt_OpenPackageInfoByFullName(const WCHAR *packageFullName, UINT32 reserved,
                                                void **packageInfoReference)
{
    SaveLastError save_le;
    return open_package_info_impl(packageFullName, reserved, packageInfoReference);
}

static WINAPI LONG tt_ClosePackageInfo(void *packageInfoReference)
{
    SaveLastError save_le;
    uint32_t slot = 0, gen = 0;
    if (!decode_pkg_handle(packageInfoReference, PKGH_INFO, &slot, &gen))
        return ERROR_INVALID_PARAMETER;
    tt::SysvScopedLock lk(g_pkg_mu);
    if (!g_pkg_slots || slot >= g_pkg_slots->size()) return ERROR_INVALID_PARAMETER;
    PkgInfoRecord &rec = (*g_pkg_slots)[slot];
    if (!rec.in_use || rec.gen != gen) return ERROR_INVALID_PARAMETER;
    rec.in_use = false;
    rec.gen = (rec.gen >= 0xFu) ? 1u : (rec.gen + 1u);
    rec.full_name.clear();
    rec.path.clear();
    if (g_pkg_free && tt::try_vec_grow(*g_pkg_free, g_pkg_free->size() + 1u))
        g_pkg_free->push_back(slot);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetPackageInfo(void *packageInfoReference, UINT32 flags,
                                     UINT32 *bufferLength, BYTE *buffer, UINT32 *count)
{
    SaveLastError save_le;
    (void)flags;
    if (!bufferLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(bufferLength, sizeof(UINT32))) return ERROR_NOACCESS;
    UINT32 have = 0;
    if (!tt_peek_copy(&have, bufferLength, sizeof have)) return ERROR_NOACCESS;
    if (!buffer && have > 0) return ERROR_INVALID_PARAMETER;
    if (count && !tt_probe_write(count, sizeof(UINT32))) return ERROR_NOACCESS;

    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(packageInfoReference, PKGH_INFO, snap))
        return ERROR_INVALID_PARAMETER;

    std::u16string fam = snap.parsed.family_name();
    size_t str_chars = (snap.path.size() + 1) + (snap.full_name.size() + 1) +
                       (fam.size() + 1) + (snap.parsed.name.size() + 1) +
                       (snap.parsed.resource_id.size() + 1) + (snap.parsed.publisher_id.size() + 1);
    size_t need_sz = sizeof(PACKAGE_INFO_KB2) + str_chars * sizeof(WCHAR);
    if (need_sz > (size_t)UINT32_MAX) return ERROR_INVALID_PARAMETER;
    UINT32 need = (UINT32)need_sz;

    if (!buffer || have < need) {
        if (!tt_poke_copy(bufferLength, &need, sizeof need)) return ERROR_NOACCESS;
        UINT32 zero = 0;
        if (count && !tt_poke_copy(count, &zero, sizeof zero)) return ERROR_NOACCESS;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!tt_probe_write(buffer, need)) return ERROR_NOACCESS;

    tt::TryBuf out;
    if (!out.resize(need)) return ERROR_NOT_ENOUGH_MEMORY;
    PACKAGE_INFO_KB2 *pi = (PACKAGE_INFO_KB2 *)out.bytes();
    pi->packageId.processorArchitecture = snap.parsed.arch;
    pi->packageId.version.Major    = snap.parsed.major;
    pi->packageId.version.Minor    = snap.parsed.minor;
    pi->packageId.version.Build    = snap.parsed.build;
    pi->packageId.version.Revision = snap.parsed.revision;

    WCHAR *gw = (WCHAR *)(buffer + sizeof(PACKAGE_INFO_KB2));
    WCHAR *hw = (WCHAR *)(out.bytes() + sizeof(PACKAGE_INFO_KB2));
    auto put = [&](const std::u16string &s) -> WCHAR * {
        WCHAR *dst = gw;
        memcpy(hw, s.c_str(), (s.size() + 1) * sizeof(WCHAR));
        hw += s.size() + 1;
        gw += s.size() + 1;
        return dst;
    };
    pi->path                  = put(snap.path);
    pi->packageFullName       = put(snap.full_name);
    pi->packageFamilyName     = put(fam);
    pi->packageId.name        = put(snap.parsed.name);
    pi->packageId.publisher   = nullptr;
    pi->packageId.resourceId  = put(snap.parsed.resource_id);
    pi->packageId.publisherId = put(snap.parsed.publisher_id);

    if (!tt_poke_copy(buffer, out.data(), need)) return ERROR_NOACCESS;
    if (!tt_poke_copy(bufferLength, &need, sizeof need)) return ERROR_NOACCESS;
    UINT32 one = 1;
    if (count && !tt_poke_copy(count, &one, sizeof one)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetPackageApplicationIds(void *packageInfoReference, UINT32 *bufferLength,
                                               BYTE *buffer, UINT32 *count)
{
    SaveLastError save_le;
    if (!bufferLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(bufferLength, sizeof(UINT32))) return ERROR_NOACCESS;
    UINT32 have = 0;
    if (!tt_peek_copy(&have, bufferLength, sizeof have)) return ERROR_NOACCESS;
    if (!buffer && have > 0) return ERROR_INVALID_PARAMETER;
    if (count && !tt_probe_write(count, sizeof(UINT32))) return ERROR_NOACCESS;

    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(packageInfoReference, PKGH_INFO, snap))
        return ERROR_INVALID_PARAMETER;

    std::vector<std::u16string> aumids;
    if (LONG err = reg_enum_package_apps(snap.full_name, snap.parsed.family_name(), aumids)) return err;
    if (aumids.empty()) {
        UINT32 zero = 0;
        if (!tt_poke_copy(bufferLength, &zero, sizeof zero)) return ERROR_NOACCESS;
        if (count && !tt_poke_copy(count, &zero, sizeof zero)) return ERROR_NOACCESS;
        return ERROR_SUCCESS;
    }

    if (aumids.size() > (size_t)UINT32_MAX / sizeof(WCHAR *)) return ERROR_INVALID_PARAMETER;
    size_t ptr_bytes = aumids.size() * sizeof(WCHAR *);
    size_t str_chars = 0;
    for (const auto &a : aumids) {
        if (a.size() + 1 > ((size_t)UINT32_MAX - ptr_bytes) / sizeof(WCHAR) - str_chars)
            return ERROR_INVALID_PARAMETER;
        str_chars += a.size() + 1;
    }
    size_t need_sz = ptr_bytes + str_chars * sizeof(WCHAR);
    if (need_sz > (size_t)UINT32_MAX) return ERROR_INVALID_PARAMETER;
    UINT32 need = (UINT32)need_sz;
    UINT32 cnt = (UINT32)aumids.size();

    if (!buffer || have < need) {
        if (!tt_poke_copy(bufferLength, &need, sizeof need)) return ERROR_NOACCESS;
        if (count && !tt_poke_copy(count, &cnt, sizeof cnt)) return ERROR_NOACCESS;
        return ERROR_INSUFFICIENT_BUFFER;
    }
    if (!tt_probe_write(buffer, need)) return ERROR_NOACCESS;

    tt::TryBuf out;
    if (!out.resize(need)) return ERROR_NOT_ENOUGH_MEMORY;
    WCHAR **ptrs = (WCHAR **)out.bytes();
    WCHAR *gw = (WCHAR *)(buffer + ptr_bytes);
    WCHAR *hw = (WCHAR *)(out.bytes() + ptr_bytes);
    for (size_t i = 0; i < aumids.size(); i++) {
        ptrs[i] = gw;
        memcpy(hw, aumids[i].c_str(), (aumids[i].size() + 1) * sizeof(WCHAR));
        hw += aumids[i].size() + 1;
        gw += aumids[i].size() + 1;
    }
    if (!tt_poke_copy(buffer, out.data(), need)) return ERROR_NOACCESS;
    if (!tt_poke_copy(bufferLength, &need, sizeof need)) return ERROR_NOACCESS;
    if (count && !tt_poke_copy(count, &cnt, sizeof cnt)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_FindPackagesByPackageFamily(const WCHAR *packageFamilyName, UINT32 packageFilters,
                                                  UINT32 *count, WCHAR **packageFullNames,
                                                  UINT32 *bufferLength, WCHAR *buffer,
                                                  UINT32 *packageProperties)
{
    SaveLastError save_le;
    (void)packageFilters;
    if (!count || !bufferLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(count, sizeof(UINT32)) || !tt_probe_write(bufferLength, sizeof(UINT32)))
        return ERROR_NOACCESS;
    UINT32 have_count = 0, have_chars = 0;
    if (!tt_peek_copy(&have_count, count, sizeof have_count) ||
        !tt_peek_copy(&have_chars, bufferLength, sizeof have_chars))
        return ERROR_NOACCESS;
    if ((!packageFullNames && have_count > 0) || (!buffer && have_chars > 0))
        return ERROR_INVALID_PARAMETER;

    DWORD err = 0;
    std::u16string fam;
    if (!probe_copy_wstr(packageFamilyName, fam, PKG_FAM_MAX_KB2, &err)) return (LONG)err;
    std::u16string fam_name, fam_pid;
    if (!parse_family_name(fam, fam_name, fam_pid)) return ERROR_INVALID_PARAMETER;

    std::vector<std::u16string> found;
    if (LONG e = reg_enum_installed_packages_by_family(fam_name, fam_pid, found)) return e;

    size_t total_chars = 0;
    for (const auto &s : found) {
        if (s.size() + 1 > (size_t)UINT32_MAX / sizeof(WCHAR) - total_chars)
            return ERROR_INVALID_PARAMETER;
        total_chars += s.size() + 1;
    }
    if (found.size() > (size_t)UINT32_MAX / sizeof(WCHAR *))
        return ERROR_INVALID_PARAMETER;

    UINT32 out_cnt = (UINT32)found.size();
    UINT32 out_chars = (UINT32)total_chars;
    if (!tt_poke_copy(count, &out_cnt, sizeof out_cnt) ||
        !tt_poke_copy(bufferLength, &out_chars, sizeof out_chars))
        return ERROR_NOACCESS;
    if (found.empty()) return ERROR_SUCCESS;

    if (!packageFullNames || !buffer || have_count < found.size() || have_chars < total_chars)
        return ERROR_INSUFFICIENT_BUFFER;

    if (!tt_probe_write(packageFullNames, found.size() * sizeof(WCHAR *)) ||
        !tt_probe_write(buffer, total_chars * sizeof(WCHAR)) ||
        (packageProperties && !tt_probe_write(packageProperties, found.size() * sizeof(UINT32))))
        return ERROR_NOACCESS;

    WCHAR *w = buffer;
    UINT32 prop_zero = 0;
    for (size_t i = 0; i < found.size(); i++) {
        if (!tt_poke_copy(packageFullNames + i, &w, sizeof w) ||
            !tt_poke_copy(w, found[i].c_str(), (found[i].size() + 1) * sizeof(WCHAR)) ||
            (packageProperties && !tt_poke_copy(packageProperties + i, &prop_zero, sizeof prop_zero)))
            return ERROR_NOACCESS;
        w += found[i].size() + 1;
    }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_FormatApplicationUserModelId(const WCHAR *packageFamilyName,
                                                   const WCHAR *packageRelativeApplicationId,
                                                   UINT32 *applicationUserModelIdLength,
                                                   WCHAR *applicationUserModelId)
{
    SaveLastError save_le;
    if (!applicationUserModelIdLength) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    std::u16string fam, praid;
    if (!probe_copy_wstr(packageFamilyName, fam, PKG_FAM_MAX_KB2, &err)) return (LONG)err;
    if (!probe_copy_wstr(packageRelativeApplicationId, praid, PKG_PRAID_MAX_KB2, &err)) return (LONG)err;
    std::u16string n, p;
    if (!parse_family_name(fam, n, p) || !validate_praid(praid))
        return ERROR_INVALID_PARAMETER;
    std::u16string aumid = fam + u"!" + praid;
    return give_wstr(aumid, applicationUserModelIdLength, applicationUserModelId);
}

static WINAPI LONG tt_ParseApplicationUserModelId(const WCHAR *applicationUserModelId,
                                                  UINT32 *packageFamilyNameLength,
                                                  WCHAR *packageFamilyName,
                                                  UINT32 *packageRelativeApplicationIdLength,
                                                  WCHAR *packageRelativeApplicationId)
{
    SaveLastError save_le;
    if (!packageFamilyNameLength || !packageRelativeApplicationIdLength)
        return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(packageFamilyNameLength, sizeof(UINT32)) ||
        !tt_probe_write(packageRelativeApplicationIdLength, sizeof(UINT32)))
        return ERROR_NOACCESS;
    UINT32 have_pfn = 0, have_praid = 0;
    if (!tt_peek_copy(&have_pfn, packageFamilyNameLength, sizeof have_pfn) ||
        !tt_peek_copy(&have_praid, packageRelativeApplicationIdLength, sizeof have_praid))
        return ERROR_NOACCESS;
    if ((!packageFamilyName && have_pfn > 0) || (!packageRelativeApplicationId && have_praid > 0))
        return ERROR_INVALID_PARAMETER;

    DWORD err = 0;
    std::u16string aumid;
    if (!probe_copy_wstr(applicationUserModelId, aumid, PKG_AUMID_MAX_KB2, &err)) return (LONG)err;
    std::u16string pfn, praid;
    if (!parse_aumid(aumid, pfn, praid)) return ERROR_INVALID_PARAMETER;

    UINT32 need_pfn   = (UINT32)pfn.size() + 1;
    UINT32 need_praid = (UINT32)praid.size() + 1;
    if (!tt_poke_copy(packageFamilyNameLength, &need_pfn, sizeof need_pfn) ||
        !tt_poke_copy(packageRelativeApplicationIdLength, &need_praid, sizeof need_praid))
        return ERROR_NOACCESS;

    if (!packageFamilyName || have_pfn < need_pfn ||
        !packageRelativeApplicationId || have_praid < need_praid)
        return ERROR_INSUFFICIENT_BUFFER;

    if (!tt_probe_write(packageFamilyName, (size_t)need_pfn * sizeof(WCHAR)) ||
        !tt_probe_write(packageRelativeApplicationId, (size_t)need_praid * sizeof(WCHAR)))
        return ERROR_NOACCESS;

    if (!tt_poke_copy(packageFamilyName, pfn.c_str(), (size_t)need_pfn * sizeof(WCHAR)) ||
        !tt_poke_copy(packageRelativeApplicationId, praid.c_str(), (size_t)need_praid * sizeof(WCHAR)))
        return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_PackageFamilyNameFromFullName(const WCHAR *packageFullName,
                                                    UINT32 *packageFamilyNameLength,
                                                    WCHAR *packageFamilyName)
{
    SaveLastError save_le;
    if (!packageFamilyNameLength) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;
    return give_wstr(parsed.family_name(), packageFamilyNameLength, packageFamilyName);
}

static WINAPI LONG tt_PackageNameAndPublisherIdFromFamilyName(const WCHAR *packageFamilyName,
                                                              UINT32 *packageNameLength,
                                                              WCHAR *packageName,
                                                              UINT32 *packagePublisherIdLength,
                                                              WCHAR *packagePublisherId)
{
    SaveLastError save_le;
    if (!packageNameLength || !packagePublisherIdLength) return ERROR_INVALID_PARAMETER;
    UINT32 have_name = 0, have_pid = 0;
    if (!tt_probe_write(packageNameLength, sizeof(UINT32)) ||
        !tt_probe_write(packagePublisherIdLength, sizeof(UINT32)) ||
        !tt_peek_copy(&have_name, packageNameLength, sizeof(have_name)) ||
        !tt_peek_copy(&have_pid, packagePublisherIdLength, sizeof(have_pid)))
        return ERROR_NOACCESS;
    if ((!packageName && have_name > 0) || (!packagePublisherId && have_pid > 0))
        return ERROR_INVALID_PARAMETER;

    DWORD err = 0;
    std::u16string fam;
    if (!probe_copy_wstr(packageFamilyName, fam, PKG_FAM_MAX_KB2, &err)) return (LONG)err;
    std::u16string name, pid;
    if (!parse_family_name(fam, name, pid)) return ERROR_INVALID_PARAMETER;

    UINT32 need_name = (UINT32)name.size() + 1;
    UINT32 need_pid  = (UINT32)pid.size() + 1;
    if (!tt_poke_copy(packageNameLength, &need_name, sizeof(need_name)) ||
        !tt_poke_copy(packagePublisherIdLength, &need_pid, sizeof(need_pid)))
        return ERROR_NOACCESS;

    if (!packageName || have_name < need_name || !packagePublisherId || have_pid < need_pid)
        return ERROR_INSUFFICIENT_BUFFER;

    if (!tt_probe_write(packageName, (size_t)need_name * sizeof(WCHAR)) ||
        !tt_probe_write(packagePublisherId, (size_t)need_pid * sizeof(WCHAR)) ||
        !tt_poke_copy(packageName, name.c_str(), (size_t)need_name * sizeof(WCHAR)) ||
        !tt_poke_copy(packagePublisherId, pid.c_str(), (size_t)need_pid * sizeof(WCHAR)))
        return ERROR_NOACCESS;

    return ERROR_SUCCESS;
}

static WINAPI LONG tt_VerifyPackageFullName(const WCHAR *packageFullName)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    return parse_full_name(full, parsed) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_VerifyPackageFamilyName(const WCHAR *packageFamilyName)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::u16string fam;
    if (!probe_copy_wstr(packageFamilyName, fam, PKG_FAM_MAX_KB2, &err)) return (LONG)err;
    std::u16string n, p;
    return parse_family_name(fam, n, p) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_VerifyPackageId(const PACKAGE_ID_KB2 *packageId)
{
    SaveLastError save_le;
    if (!packageId) return ERROR_INVALID_PARAMETER;
    PACKAGE_ID_KB2 id;
    if (!tt_probe_read(packageId, sizeof(*packageId)) || !tt_peek_copy(&id, packageId, sizeof(id)))
        return ERROR_NOACCESS;

    if (!arch_to_name(id.processorArchitecture)) return ERROR_INVALID_PARAMETER;

    DWORD err = 0;
    std::u16string name;
    if (!probe_copy_wstr(id.name, name, PKG_NAME_MAX_KB2, &err)) return (LONG)err;
    if (!validate_pkg_name(name)) return ERROR_INVALID_PARAMETER;

    if (id.resourceId) {
        std::u16string rid;
        if (!probe_copy_wstr(id.resourceId, rid, PKG_RESID_MAX_KB2, &err)) return (LONG)err;
        if (!validate_resource_id(rid)) return ERROR_INVALID_PARAMETER;
    }

    std::u16string pub_str, pid_str;
    bool has_pub = false, has_pid = false;
    if (id.publisher) {
        if (!probe_copy_wstr(id.publisher, pub_str, PKG_PUB_MAX_KB2, &err)) return (LONG)err;
        if (pub_str.size() < PKG_PUB_MIN_KB2 || pub_str.size() > PKG_PUB_MAX_KB2)
            return ERROR_INVALID_PARAMETER;
        has_pub = true;
    }
    if (id.publisherId) {
        if (!probe_copy_wstr(id.publisherId, pid_str, PKG_PUBID_LEN_KB2, &err)) return (LONG)err;
        if (!validate_publisher_id(pid_str)) return ERROR_INVALID_PARAMETER;
        has_pid = true;
    }
    if (!has_pub && !has_pid) return ERROR_INVALID_PARAMETER;
    if (has_pub && has_pid) {
        std::u16string derived;
        if (!compute_publisher_id(pub_str, derived) || !eq_ascii_ci(derived, pid_str))
            return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_VerifyPackageRelativeApplicationId(const WCHAR *packageRelativeApplicationId)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::u16string praid;
    if (!probe_copy_wstr(packageRelativeApplicationId, praid, PKG_PRAID_MAX_KB2, &err)) return (LONG)err;
    return validate_praid(praid) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_VerifyApplicationUserModelId(const WCHAR *applicationUserModelId)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::u16string aumid;
    if (!probe_copy_wstr(applicationUserModelId, aumid, PKG_AUMID_MAX_KB2, &err)) return (LONG)err;
    std::u16string pfn, praid;
    return parse_aumid(aumid, pfn, praid) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_GetPackageId(HANDLE hProcess, UINT32 *bufferLength, BYTE *buffer)
{
    SaveLastError save_le;
    if (!bufferLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(bufferLength, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!buffer && *bufferLength > 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!check_process_handle_kb2(hProcess, 0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, &err))
        return (LONG)err;
    return APPMODEL_ERROR_NO_PACKAGE_KB2;
}

static WINAPI LONG tt_GetApplicationUserModelId(HANDLE hProcess,
                                               UINT32 *applicationUserModelIdLength,
                                               WCHAR *applicationUserModelId)
{
    SaveLastError save_le;
    if (!applicationUserModelIdLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(applicationUserModelIdLength, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!applicationUserModelId && *applicationUserModelIdLength > 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!check_process_handle_kb2(hProcess, 0x1000u /* PROCESS_QUERY_LIMITED_INFORMATION */, &err))
        return (LONG)err;
    return APPMODEL_ERROR_NO_APPLICATION_KB2;
}

static WINAPI LONG tt_GetApplicationUserModelIdFromToken(HANDLE token,
                                                        UINT32 *applicationUserModelIdLength,
                                                        WCHAR *applicationUserModelId)
{
    SaveLastError save_le;
    if (!applicationUserModelIdLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(applicationUserModelIdLength, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!applicationUserModelId && *applicationUserModelIdLength > 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!query_token_id_kb2(token, nullptr, &err)) return (LONG)err;
    return APPMODEL_ERROR_NO_APPLICATION_KB2;
}

static WINAPI LONG tt_GetPackageFamilyNameFromToken(HANDLE token,
                                                    UINT32 *packageFamilyNameLength,
                                                    WCHAR *packageFamilyName)
{
    SaveLastError save_le;
    if (!packageFamilyNameLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(packageFamilyNameLength, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!packageFamilyName && *packageFamilyNameLength > 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!query_token_id_kb2(token, nullptr, &err)) return (LONG)err;
    return APPMODEL_ERROR_NO_PACKAGE_KB2;
}

static WINAPI LONG tt_GetPackageFullNameFromToken(HANDLE token,
                                                  UINT32 *packageFullNameLength,
                                                  WCHAR *packageFullName)
{
    SaveLastError save_le;
    if (!packageFullNameLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(packageFullNameLength, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!packageFullName && *packageFullNameLength > 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    if (!query_token_id_kb2(token, nullptr, &err)) return (LONG)err;
    return APPMODEL_ERROR_NO_PACKAGE_KB2;
}

static WINAPI LONG tt_GetStagedPackageOrigin(const WCHAR *packageFullName, int32_t *origin)
{
    SaveLastError save_le;
    if (!origin) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(origin, sizeof(int32_t))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string path;
    DWORD orig = 0;
    if (!reg_get_installed_path(full, path, &orig)) return ERROR_NOT_FOUND_KB2;
    *origin = (int32_t)orig;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetStagedPackagePathByFullName(const WCHAR *packageFullName,
                                                     UINT32 *pathLength, WCHAR *path)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(pathLength, path);
    if (pe != ERROR_SUCCESS) return pe;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string inst;
    if (!reg_get_installed_path(full, inst)) return ERROR_NOT_FOUND_KB2;
    return give_wstr(inst, pathLength, path);
}

/* BOOL API: sets LastError on failure */
static WINAPI BOOL tt_GetAppContainerAce(void *Acl, DWORD StartingAceIndex,
                                         void **AppContainerAce, DWORD *AppContainerAceIndex)
{
    if (AppContainerAce) {
        if (!tt_probe_write(AppContainerAce, sizeof(void *)) || !tt_poke(AppContainerAce, (void *)nullptr)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (AppContainerAceIndex) {
        if (!tt_probe_write(AppContainerAceIndex, sizeof(DWORD))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (!Acl) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    ACL_HDR_KB2 hdr;
    if (!tt_probe_read(Acl, sizeof(ACL_HDR_KB2)) || !tt_peek_copy(&hdr, Acl, sizeof(hdr))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if ((hdr.AclRevision != 2 && hdr.AclRevision != 4) ||
        hdr.AclSize < sizeof(ACL_HDR_KB2) ||
        (hdr.AclSize & 3u) != 0) {
        tt_set_last_error(ERROR_INVALID_ACL_KB2);
        return FALSE;
    }
    if (!tt_probe_read(Acl, hdr.AclSize)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    /* Snapshot guest ACL bytes once to eliminate live-memory TOCTOU across ACE/SID reads */
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, hdr.AclSize)) {
        tt_set_last_error(ERROR_OUTOFMEMORY_KB2);
        return FALSE;
    }
    snap.resize(hdr.AclSize);
    if (!tt_peek_copy(snap.data(), Acl, hdr.AclSize)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    memcpy(&hdr, snap.data(), sizeof(hdr));
    if ((hdr.AclRevision != 2 && hdr.AclRevision != 4) ||
        hdr.AclSize < sizeof(ACL_HDR_KB2) ||
        (hdr.AclSize & 3u) != 0 ||
        hdr.AclSize > snap.size()) {
        tt_set_last_error(ERROR_INVALID_ACL_KB2);
        return FALSE;
    }
    if (StartingAceIndex > hdr.AceCount) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    const BYTE *sbase = snap.data();
    const BYTE *gbase = (const BYTE *)Acl;
    size_t off = sizeof(ACL_HDR_KB2);
    for (DWORD i = 0; i < hdr.AceCount; i++) {
        if (off + sizeof(ACE_HDR_KB2) > hdr.AclSize) {
            tt_set_last_error(ERROR_INVALID_ACL_KB2);
            return FALSE;
        }
        ACE_HDR_KB2 ah;
        memcpy(&ah, sbase + off, sizeof(ah));
        if (ah.AceSize < sizeof(ACE_HDR_KB2) ||
            (ah.AceSize & 3u) != 0 ||
            off + ah.AceSize > hdr.AclSize) {
            tt_set_last_error(ERROR_INVALID_ACL_KB2);
            return FALSE;
        }
        if (i >= StartingAceIndex) {
            size_t sid_off = 0;
            BYTE t = ah.AceType;
            /* Standard / callback ACEs with SID at offset 8 */
            if (t == 0 || t == 1 || t == 2 || t == 3 || t == 9 || t == 10 || t == 13 || t == 14) {
                sid_off = 8;
            } else if (t == 5 || t == 6 || t == 7 || t == 8 || t == 11 || t == 12 || t == 15 || t == 16) {
                /* Object ACEs: ACE_HEADER (4) + Mask (4) + Flags (4) + optional GUIDs */
                if (ah.AceSize >= 12) {
                    DWORD obj_flags = 0;
                    memcpy(&obj_flags, sbase + off + 8, 4);
                    sid_off = 12;
                    if (obj_flags & 0x1u) sid_off += 16;
                    if (obj_flags & 0x2u) sid_off += 16;
                }
            }
            if (sid_off != 0 && sid_off + 8 <= ah.AceSize) {
                const BYTE *sid_p = sbase + off + sid_off;
                size_t sid_max = (size_t)ah.AceSize - sid_off;
                size_t sid_sz = 0;
                if (is_sid_bytes_valid(sid_p, sid_max, &sid_sz) &&
                    is_app_package_or_cap_sid_bytes(sid_p, sid_sz)) {
                    void *ace_ptr = (void *)(gbase + off);
                    if ((AppContainerAce && !tt_poke(AppContainerAce, ace_ptr)) ||
                        (AppContainerAceIndex && !tt_poke_copy(AppContainerAceIndex, &i, sizeof(i)))) {
                        tt_set_last_error(ERROR_NOACCESS);
                        return FALSE;
                    }
                    return TRUE;
                }
            }
        }
        off += ah.AceSize;
    }
    tt_set_last_error(ERROR_NOT_FOUND_KB2);
    return FALSE;
}

/* BOOL API: sets LastError on failure */
static WINAPI BOOL tt_GetAppContainerNamedObjectPath(HANDLE Token, void *AppContainerSid,
                                                     ULONG ObjectPathLength, WCHAR *ObjectPath,
                                                     ULONG *ReturnLength)
{
    if (!ReturnLength) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(ReturnLength, sizeof(ULONG))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (ObjectPathLength > 0 && !ObjectPath) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Token and AppContainerSid are mutually exclusive on Windows */
    if (Token && AppContainerSid) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::vector<BYTE> sid_bytes;
    if (AppContainerSid) {
        DWORD err = 0;
        if (!tt_sid_probe_copy(AppContainerSid, sid_bytes, &err)) {
            tt_set_last_error(err);
            return FALSE;
        }
        if (!is_appcontainer_sid_bytes(sid_bytes.data(), sid_bytes.size())) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    } else {
        HANDLE htok = Token ? Token : (HANDLE)(LONG_PTR)-6 /* GetCurrentThreadEffectiveToken */;
        /* Query TokenAppContainerSid (class 31) directly so NtCreateLowBoxToken, CreateAppContainerToken,
         * duplicated tokens, and cross-process inherited AppContainer tokens all resolve cleanly (TKB-2/NTS-7). */
        typedef BOOL (WINAPI *gti_t)(HANDLE, DWORD, void *, DWORD, DWORD *);
        static void *s_gti = nullptr;
        auto pGTI = (gti_t)tt_cached_builtin(&s_gti, "advapi32", "GetTokenInformation");
        GuestScratch gs(128);
        if (!pGTI || !gs) {
            tt_set_last_error(pGTI ? ERROR_OUTOFMEMORY_KB2 : ERROR_NOT_SUPPORTED);
            return FALSE;
        }
        DWORD *g_ret = (DWORD *)gs.ptr;
        BYTE *g_buf = (BYTE *)gs.ptr + 16;
        *g_ret = 0;
        if (!pGTI(htok, 31 /* TokenAppContainerSid */, g_buf, 112, g_ret)) {
            return FALSE;
        }
        void *psid = nullptr;
        memcpy(&psid, g_buf, sizeof(psid));
        if (!psid || !tt_sid_valid(psid)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        size_t slen = tt_sid_byte_len(psid);
        sid_bytes.assign((const BYTE *)psid, (const BYTE *)psid + slen);
        if (!is_appcontainer_sid_bytes(sid_bytes.data(), sid_bytes.size())) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    std::u16string sid_str = format_sid_u16(sid_bytes.data(), sid_bytes.size());
    std::u16string path = u"AppContainerNamedObjects\\" + sid_str;
    ULONG need = (ULONG)path.size() + 1;
    if (!tt_poke_copy(ReturnLength, &need, sizeof(need))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!ObjectPath || ObjectPathLength < need) {
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_probe_write(ObjectPath, (size_t)need * sizeof(WCHAR)) ||
        !tt_poke_copy(ObjectPath, path.c_str(), (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * GROUP 2: AppContainer (7 exports)
 * ============================================================================ */

static HRESULT derive_ac_sid_alloc(const WCHAR *moniker_ptr, void **sid_out)
{
    if (!sid_out) return E_INVALIDARG;
    if (!tt_poke(sid_out, (void *)nullptr)) return hr_from_win32(ERROR_NOACCESS);

    DWORD err = 0;
    std::u16string moniker;
    if (!probe_copy_wstr(moniker_ptr, moniker, PKG_FULL_MAX_KB2, &err))
        return hr_from_win32(err);
    if (moniker.empty() || moniker.size() > AC_MONIKER_MAX_KB2)
        return E_INVALIDARG;

    BYTE raw[40];
    if (!derive_ac_sid_bytes(moniker, raw)) return E_FAIL;

    void *mem = tt_heap_alloc(sizeof(raw), false);
    if (!mem) return E_OUTOFMEMORY;
    memcpy(mem, raw, sizeof(raw));
    if (!tt_poke(sid_out, mem)) { tt_heap_free(mem); return hr_from_win32(ERROR_NOACCESS); }
    return S_OK;
}

static WINAPI HRESULT tt_AppContainerDeriveSidFromMoniker(const WCHAR *moniker, void **sid)
{
    SaveLastError save_le;
    return derive_ac_sid_alloc(moniker, sid);
}

static WINAPI BOOL tt_AppContainerFreeMemory(void *memory)
{
    SaveLastError save_le;
    if (memory) tt_heap_free(memory);
    return TRUE;
}

static WINAPI HRESULT tt_AppContainerRegisterSid(void *sid, const WCHAR *moniker, const WCHAR *displayName)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::vector<BYTE> sid_bytes;
    if (!tt_sid_probe_copy(sid, sid_bytes, &err)) return hr_from_win32(err);
    if (!is_appcontainer_sid_bytes(sid_bytes.data(), sid_bytes.size())) return E_INVALIDARG;

    std::u16string mon, disp;
    if (!probe_copy_wstr(moniker, mon, SIZE_MAX, &err)) return hr_from_win32(err);
    if (mon.empty()) return E_INVALIDARG;
    if (!probe_copy_wstr(displayName, disp, SIZE_MAX, &err)) return hr_from_win32(err);

    std::string key = sid_bytes_key(sid_bytes);
    tt::SysvScopedLock lk(g_ac_mu);
    auto it = g_ac_registry.find(key);
    if (it != g_ac_registry.end()) {
        return hr_from_win32(ERROR_ALREADY_EXISTS_KB2);
    }
    if (!tt::try_hash_insert_probe(g_ac_registry)) return E_OUTOFMEMORY;
    g_ac_registry.emplace(std::move(key), AcRegEntry{ std::move(mon), std::move(disp) });
    return S_OK;
}

static WINAPI HRESULT tt_AppContainerUnregisterSid(void *sid)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::vector<BYTE> sid_bytes;
    if (!tt_sid_probe_copy(sid, sid_bytes, &err)) return hr_from_win32(err);
    if (!is_appcontainer_sid_bytes(sid_bytes.data(), sid_bytes.size())) return E_INVALIDARG;

    std::string key = sid_bytes_key(sid_bytes);
    tt::SysvScopedLock lk(g_ac_mu);
    auto it = g_ac_registry.find(key);
    if (it == g_ac_registry.end()) return hr_from_win32(ERROR_NOT_FOUND_KB2);
    g_ac_registry.erase(it);
    return S_OK;
}

static HRESULT ac_lookup_string(void *sid, WCHAR **out, bool want_display)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke(out, (WCHAR *)nullptr)) return hr_from_win32(ERROR_NOACCESS);

    DWORD err = 0;
    std::vector<BYTE> sid_bytes;
    if (!tt_sid_probe_copy(sid, sid_bytes, &err)) return hr_from_win32(err);
    if (!is_appcontainer_sid_bytes(sid_bytes.data(), sid_bytes.size())) return E_INVALIDARG;

    std::string key;
    if (!tt::try_str_reserve(key, sid_bytes.size())) return E_OUTOFMEMORY;
    key.assign((const char *)sid_bytes.data(), sid_bytes.size());

    std::u16string val;
    {
        tt::SysvScopedLock lk(g_ac_mu);
        auto it = g_ac_registry.find(key);
        if (it == g_ac_registry.end()) return hr_from_win32(ERROR_NOT_FOUND_KB2);
        const std::u16string &src = want_display ? it->second.display_name : it->second.moniker;
        if (!tt::try_str_reserve(val, src.size())) return E_OUTOFMEMORY;
        val = src;
    }

    size_t nbytes = (val.size() + 1) * sizeof(WCHAR);
    WCHAR *mem = (WCHAR *)tt_heap_alloc(nbytes, false);
    if (!mem) return E_OUTOFMEMORY;
    memcpy(mem, val.c_str(), nbytes);
    if (!tt_poke(out, mem)) { tt_heap_free(mem); return hr_from_win32(ERROR_NOACCESS); }
    return S_OK;
}

static WINAPI HRESULT tt_AppContainerLookupMoniker(void *sid, WCHAR **moniker)
{
    SaveLastError save_le;
    return ac_lookup_string(sid, moniker, false);
}

static WINAPI HRESULT tt_AppContainerLookupDisplayNameMrtReference(void *sid, WCHAR **displayName)
{
    SaveLastError save_le;
    return ac_lookup_string(sid, displayName, true);
}

/* BOOL API: sets LastError on failure */
static WINAPI BOOL tt_CreateAppContainerToken(HANDLE ExistingTokenHandle,
                                              SECURITY_CAPABILITIES_KB2 *SecurityCapabilities,
                                              HANDLE *TokenHandle)
{
    if (!TokenHandle) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_probe_write(TokenHandle, sizeof(HANDLE)) || !tt_poke(TokenHandle, (HANDLE)nullptr)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }

    if (!SecurityCapabilities) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    SECURITY_CAPABILITIES_KB2 sc;
    if (!tt_probe_read(SecurityCapabilities, sizeof(*SecurityCapabilities)) ||
        !tt_peek_copy(&sc, SecurityCapabilities, sizeof(sc))) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (sc.Reserved != 0 || !sc.AppContainerSid) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    DWORD err = 0;
    std::vector<BYTE> ac_sid;
    if (!tt_sid_probe_copy(sc.AppContainerSid, ac_sid, &err)) {
        tt_set_last_error(err);
        return FALSE;
    }
    if (!is_appcontainer_sid_bytes(ac_sid.data(), ac_sid.size())) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::vector<std::pair<std::vector<BYTE>, DWORD>> cap_list;
    if (sc.CapabilityCount > 0) {
        size_t arr_sz = 0, vec_sz = 0;
        if (!sc.Capabilities ||
            !tt::checked_mul((size_t)sc.CapabilityCount, sizeof(SID_AND_ATTRIBUTES_KB2), &arr_sz)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        if (!tt_probe_read(sc.Capabilities, arr_sz)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        if (!tt::checked_mul((size_t)sc.CapabilityCount, sizeof(cap_list[0]), &vec_sz) ||
            !tt::try_alloc_probe(vec_sz)) {
            tt_set_last_error(ERROR_OUTOFMEMORY_KB2);
            return FALSE;
        }
        cap_list.reserve(sc.CapabilityCount);
        const auto *caps = (const SID_AND_ATTRIBUTES_KB2 *)sc.Capabilities;
        for (DWORD i = 0; i < sc.CapabilityCount; i++) {
            SID_AND_ATTRIBUTES_KB2 entry{};
            if (!tt_peek_copy(&entry, &caps[i], sizeof(entry))) {
                tt_set_last_error(ERROR_NOACCESS);
                return FALSE;
            }
            std::vector<BYTE> csid;
            if (!tt_sid_probe_copy(entry.Sid, csid, &err)) {
                tt_set_last_error(err);
                return FALSE;
            }
            if (!is_capability_sid_bytes(csid.data(), csid.size())) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return FALSE;
            }
            cap_list.push_back({ std::move(csid), entry.Attributes });
        }
    }

    typedef BOOL (WINAPI *dte_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
    static void *s_dte = nullptr;
    auto pDTE = (dte_t)tt_cached_builtin(&s_dte, "advapi32", "DuplicateTokenEx");
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    static void *s_ch = nullptr;
    auto pCH = (ch_t)tt_cached_builtin(&s_ch, "kernel32", "CloseHandle");
    if (!pDTE || !pCH) {
        tt_set_last_error(ERROR_NOT_SUPPORTED);
        return FALSE;
    }

    GuestScratch gs(16);
    if (!gs) {
        tt_set_last_error(ERROR_OUTOFMEMORY_KB2);
        return FALSE;
    }
    HANDLE *g_out = (HANDLE *)gs.ptr;
    HANDLE src_tok = ExistingTokenHandle ? ExistingTokenHandle : (HANDLE)(LONG_PTR)-4 /* GetCurrentProcessToken */;
    if (!pDTE(src_tok, 0xF01FFu /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */,
              1 /* TokenPrimary */, g_out)) {
        /* DuplicateTokenEx already set exact LastError */
        return FALSE;
    }

    HANDLE dup_tok = *g_out;
    HANDLE new_tok = nullptr;
    extern NTSTATUS tt_create_lowbox_token_internal(HANDLE base_token, const BYTE *pkg_bytes, size_t pkg_len,
                                                    const std::vector<std::pair<std::vector<BYTE>, DWORD>> &cap_in,
                                                    HANDLE *out);
    NTSTATUS st = tt_create_lowbox_token_internal(dup_tok, ac_sid.data(), ac_sid.size(), cap_list, &new_tok);
    pCH(dup_tok);
    if (st) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    if (!tt_poke(TokenHandle, new_tok)) {
        pCH(new_tok);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * GROUP 3: AppX (13 exports)
 * ============================================================================ */

static WINAPI void tt_AppXFreeMemory(void *p)
{
    SaveLastError save_le;
    if (p) tt_heap_free(p);
}

static WINAPI HRESULT tt_AppXGetOSMaxVersionTested(const WCHAR *packageFullName, UINT64 *targetOsVersion)
{
    SaveLastError save_le;
    if (!targetOsVersion) return E_INVALIDARG;
    if (!tt_probe_write(targetOsVersion, sizeof(UINT64))) return hr_from_win32(ERROR_NOACCESS);
    if (!packageFullName) return hr_from_win32(APPMODEL_ERROR_NO_PACKAGE_KB2);

    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return hr_from_win32(err);
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return E_INVALIDARG;

    std::u16string path;
    if (!reg_get_installed_path(full, path)) return hr_from_win32(ERROR_NOT_FOUND_KB2);
    *targetOsVersion = ((UINT64)TT_WIN_MAJOR << 48) | ((UINT64)TT_WIN_MINOR << 32) | ((UINT64)TT_WIN_BUILD << 16);
    return S_OK;
}

static WINAPI HRESULT tt_AppXGetOSMinVersion(const WCHAR *packageFullName, UINT64 *minOsVersion)
{
    SaveLastError save_le;
    if (!minOsVersion) return E_INVALIDARG;
    if (!tt_probe_write(minOsVersion, sizeof(UINT64))) return hr_from_win32(ERROR_NOACCESS);
    if (!packageFullName) return hr_from_win32(APPMODEL_ERROR_NO_PACKAGE_KB2);

    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return hr_from_win32(err);
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return E_INVALIDARG;

    std::u16string path;
    if (!reg_get_installed_path(full, path)) return hr_from_win32(ERROR_NOT_FOUND_KB2);
    *minOsVersion = 0x000A000028000000ull; /* 10.0.10240.0 */
    return S_OK;
}

static WINAPI HRESULT tt_AppXGetDevelopmentMode(const WCHAR *packageFullName, DWORD *devMode)
{
    SaveLastError save_le;
    if (!devMode) return E_INVALIDARG;
    if (!tt_probe_write(devMode, sizeof(DWORD))) return hr_from_win32(ERROR_NOACCESS);
    if (!packageFullName) return hr_from_win32(APPMODEL_ERROR_NO_PACKAGE_KB2);

    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return hr_from_win32(err);
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return E_INVALIDARG;

    std::u16string path;
    if (!reg_get_installed_path(full, path)) return hr_from_win32(ERROR_NOT_FOUND_KB2);
    *devMode = 0;
    return S_OK;
}

static WINAPI HRESULT tt_AppXGetPackageSid(const WCHAR *packageMoniker, void **sid)
{
    SaveLastError save_le;
    if (!sid) return E_INVALIDARG;
    if (!tt_poke(sid, (void *)nullptr)) return hr_from_win32(ERROR_NOACCESS);

    DWORD err = 0;
    std::u16string mon;
    if (!probe_copy_wstr(packageMoniker, mon, PKG_FULL_MAX_KB2, &err)) return hr_from_win32(err);
    if (mon.empty()) return E_INVALIDARG;

    /* If caller passed a full package name, normalize to its package family name */
    ParsedFullName parsed;
    std::u16string target = parse_full_name(mon, parsed) ? parsed.family_name() : mon;
    if (target.size() > AC_MONIKER_MAX_KB2) return E_INVALIDARG;

    BYTE raw[40];
    if (!derive_ac_sid_bytes(target, raw)) return E_FAIL;
    void *mem = tt_heap_alloc(sizeof(raw), false);
    if (!mem) return E_OUTOFMEMORY;
    memcpy(mem, raw, sizeof(raw));
    if (!tt_poke(sid, mem)) { tt_heap_free(mem); return hr_from_win32(ERROR_NOACCESS); }
    return S_OK;
}

static WINAPI HRESULT tt_AppXLookupMoniker(void *sid, WCHAR **moniker)
{
    SaveLastError save_le;
    return ac_lookup_string(sid, moniker, false);
}

static WINAPI HRESULT tt_AppXLookupDisplayName(void *sid, WCHAR **displayName)
{
    SaveLastError save_le;
    return ac_lookup_string(sid, displayName, true);
}

static WINAPI HRESULT tt_AppXGetApplicationData(const WCHAR *packageFullName,
                                                const WCHAR *applicationId,
                                                const WCHAR *propertyName,
                                                WCHAR **value,
                                                void *reserved1, void *reserved2,
                                                void *reserved3, void *reserved4)
{
    SaveLastError save_le;
    (void)reserved1; (void)reserved2; (void)reserved3; (void)reserved4;
    if (!value) return E_INVALIDARG;
    if (!tt_probe_write(value, sizeof(WCHAR *))) return hr_from_win32(ERROR_NOACCESS);
    *value = nullptr;

    DWORD err = 0;
    std::u16string full, app, prop;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return hr_from_win32(err);
    if (!probe_copy_wstr(applicationId, app, PKG_PRAID_MAX_KB2, &err)) return hr_from_win32(err);
    if (!probe_copy_wstr(propertyName, prop, SIZE_MAX, &err)) return hr_from_win32(err);
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed) || !validate_praid(app) || prop.empty())
        return E_INVALIDARG;
    return hr_from_win32(ERROR_NOT_FOUND_KB2);
}

static WINAPI HRESULT tt_AppXGetPackageCapabilities(const WCHAR *packageMoniker,
                                                    UINT32 *capabilityCount, void **capabilitySids,
                                                    void *reserved)
{
    SaveLastError save_le;
    (void)reserved;
    if (!capabilityCount || !capabilitySids)
        return E_INVALIDARG;
    if (!tt_probe_write(capabilityCount, sizeof(UINT32)) ||
        !tt_probe_write(capabilitySids, sizeof(void *)))
        return hr_from_win32(ERROR_NOACCESS);
    *capabilityCount = 0;
    *capabilitySids  = nullptr;

    DWORD err = 0;
    std::u16string mon;
    if (!probe_copy_wstr(packageMoniker, mon, PKG_FULL_MAX_KB2, &err)) return hr_from_win32(err);
    if (mon.empty()) return E_INVALIDARG;

    std::u16string path;
    if (reg_get_installed_path(mon, path)) return S_OK;
    return hr_from_win32(ERROR_NOT_FOUND_KB2);
}

static WINAPI HRESULT tt_AppXUpdatePackageCapabilities(const WCHAR *packageMoniker,
                                                       UINT32 capCount, void *capSids,
                                                       DWORD flags)
{
    SaveLastError save_le;
    (void)flags;
    DWORD err = 0;
    std::u16string mon;
    if (!probe_copy_wstr(packageMoniker, mon, PKG_FULL_MAX_KB2, &err)) return hr_from_win32(err);
    if (mon.empty()) return E_INVALIDARG;
    if (capCount > 0) {
        size_t bytes = 0;
        if (!capSids) return E_INVALIDARG;
        if (!tt::checked_mul<size_t>(capCount, sizeof(void *), &bytes) || !tt_probe_read(capSids, bytes))
            return hr_from_win32(ERROR_NOACCESS);
    }
    std::u16string path;
    if (reg_get_installed_path(mon, path)) return S_OK;
    return hr_from_win32(ERROR_NOT_FOUND_KB2);
}

static WINAPI HRESULT tt_AppXPreCreationExtension(void *token, const WCHAR *imagePath,
                                                  void *secCaps, void *errCtx, void **appxCtx,
                                                  void *reserved1, void *reserved2)
{
    SaveLastError save_le;
    (void)token; (void)imagePath; (void)secCaps; (void)errCtx; (void)reserved1; (void)reserved2;
    if (appxCtx) {
        if (!tt_probe_write(appxCtx, sizeof(void *))) return hr_from_win32(ERROR_NOACCESS);
        *appxCtx = nullptr;
    }
    return S_OK;
}

static WINAPI HRESULT tt_AppXPostSuccessExtension(void *processHandle, void *appxCtx)
{
    SaveLastError save_le;
    (void)processHandle; (void)appxCtx;
    return S_OK;
}

static WINAPI void tt_AppXReleaseAppXContext(void *appxCtx)
{
    SaveLastError save_le;
    (void)appxCtx;
}

/* ============================================================================
 * GROUP 4: PSM — Process State Manager (11 exports)
 * All return NTSTATUS or BOOLEAN without clobbering LastError!
 * ============================================================================ */

static WINAPI NTSTATUS tt_PsmCreateKey(const WCHAR *packageFullName, const WCHAR *applicationName,
                                       WCHAR *keyBuffer, ULONG *keyLength)
{
    SaveLastError save_le;
    if (!keyLength) return ST_INVALID_PARAM_KB2;
    DWORD err = 0;
    std::u16string full, app;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err))
        return dos_to_nt_handle_err(err);
    if (!probe_copy_wstr(applicationName, app, PKG_PRAID_MAX_KB2, &err))
        return dos_to_nt_handle_err(err);

    ParsedFullName parsed;
    if (!parse_full_name(full, parsed) || !validate_praid(app))
        return ST_INVALID_PARAM_KB2;

    std::u16string key = full + u"+" + app;
    return give_wstr_nt(key, keyBuffer, keyLength);
}

static WINAPI NTSTATUS tt_PsmCreateKeyWithDynamicId(const WCHAR *packageFullName,
                                                    const WCHAR *applicationName,
                                                    const WCHAR *dynamicId,
                                                    WCHAR *keyBuffer, ULONG *keyLength)
{
    SaveLastError save_le;
    if (!keyLength) return ST_INVALID_PARAM_KB2;
    DWORD err = 0;
    std::u16string full, app, dyn;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err))
        return dos_to_nt_handle_err(err);
    if (!probe_copy_wstr(applicationName, app, PKG_PRAID_MAX_KB2, &err))
        return dos_to_nt_handle_err(err);
    if (!probe_copy_wstr(dynamicId, dyn, PSM_DYNID_MAX_KB2, &err))
        return dos_to_nt_handle_err(err);

    ParsedFullName parsed;
    if (!parse_full_name(full, parsed) || !validate_praid(app) || !validate_psm_dynamic_id(dyn))
        return ST_INVALID_PARAM_KB2;

    std::u16string key = full + u"+" + app + u"+" + dyn;
    return give_wstr_nt(key, keyBuffer, keyLength);
}

static WINAPI BOOLEAN tt_PsmIsValidKey(const WCHAR *key)
{
    SaveLastError save_le;
    std::u16string ks;
    if (!probe_copy_wstr(key, ks, 300, nullptr)) return FALSE;
    ParsedPsmKey pk;
    return parse_psm_key(ks, pk) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_PsmIsDynamicKey(const WCHAR *key)
{
    SaveLastError save_le;
    std::u16string ks;
    if (!probe_copy_wstr(key, ks, 300, nullptr)) return FALSE;
    ParsedPsmKey pk;
    return (parse_psm_key(ks, pk) && pk.is_dynamic) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_PsmIsChildKey(const WCHAR *parentKey, const WCHAR *childKey)
{
    SaveLastError save_le;
    std::u16string s1, s2;
    if (!probe_copy_wstr(parentKey, s1, 300, nullptr)) return FALSE;
    if (!probe_copy_wstr(childKey, s2, 300, nullptr)) return FALSE;
    ParsedPsmKey p1, p2;
    if (!parse_psm_key(s1, p1) || !parse_psm_key(s2, p2)) return FALSE;
    return (!p1.is_dynamic && p2.is_dynamic &&
            eq_ascii_ci(p1.package_full_name, p2.package_full_name) &&
            eq_ascii_ci(p1.app_name, p2.app_name)) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_PsmEqualApplication(const WCHAR *key1, const WCHAR *key2)
{
    SaveLastError save_le;
    std::u16string s1, s2;
    if (!probe_copy_wstr(key1, s1, 300, nullptr)) return FALSE;
    if (!probe_copy_wstr(key2, s2, 300, nullptr)) return FALSE;
    ParsedPsmKey p1, p2;
    if (!parse_psm_key(s1, p1) || !parse_psm_key(s2, p2)) return FALSE;
    return (eq_ascii_ci(p1.package_full_name, p2.package_full_name) &&
            eq_ascii_ci(p1.app_name, p2.app_name)) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_PsmEqualPackage(const WCHAR *key1, const WCHAR *key2)
{
    SaveLastError save_le;
    std::u16string s1, s2;
    if (!probe_copy_wstr(key1, s1, 300, nullptr)) return FALSE;
    if (!probe_copy_wstr(key2, s2, 300, nullptr)) return FALSE;
    ParsedPsmKey p1, p2;
    if (!parse_psm_key(s1, p1) || !parse_psm_key(s2, p2)) return FALSE;
    return eq_ascii_ci(p1.package_full_name, p2.package_full_name) ? TRUE : FALSE;
}

static WINAPI NTSTATUS tt_PsmGetPackageFullNameFromKey(const WCHAR *key, WCHAR *nameBuffer,
                                                       ULONG *nameLength)
{
    SaveLastError save_le;
    if (!nameLength) return ST_INVALID_PARAM_KB2;
    DWORD err = 0;
    std::u16string ks;
    if (!probe_copy_wstr(key, ks, 300, &err)) return dos_to_nt_handle_err(err);
    ParsedPsmKey pk;
    if (!parse_psm_key(ks, pk)) return ST_INVALID_PARAM_KB2;
    return give_wstr_nt(pk.package_full_name, nameBuffer, nameLength);
}

static WINAPI NTSTATUS tt_PsmGetApplicationNameFromKey(const WCHAR *key, WCHAR *nameBuffer,
                                                       ULONG *nameLength)
{
    SaveLastError save_le;
    if (!nameLength) return ST_INVALID_PARAM_KB2;
    DWORD err = 0;
    std::u16string ks;
    if (!probe_copy_wstr(key, ks, 300, &err)) return dos_to_nt_handle_err(err);
    ParsedPsmKey pk;
    if (!parse_psm_key(ks, pk)) return ST_INVALID_PARAM_KB2;
    return give_wstr_nt(pk.app_name, nameBuffer, nameLength);
}

static WINAPI NTSTATUS tt_PsmGetKeyFromProcess(HANDLE processHandle, WCHAR *keyBuffer, ULONG *keyLength,
                                               void *reserved)
{
    SaveLastError save_le;
    (void)reserved;
    if (!keyLength) return ST_INVALID_PARAM_KB2;
    if (!tt_probe_write(keyLength, sizeof(ULONG))) return ST_ACCESS_VIOLATION_KB2;
    if (!keyBuffer && *keyLength > 0) return ST_INVALID_PARAM_KB2;
    DWORD err = 0;
    if (!check_process_handle_kb2(processHandle, 0x1000u, &err))
        return dos_to_nt_handle_err(err);
    return ST_NOT_FOUND_KB2;
}

static WINAPI NTSTATUS tt_PsmGetKeyFromToken(HANDLE tokenHandle, WCHAR *keyBuffer, ULONG *keyLength,
                                             void *reserved)
{
    SaveLastError save_le;
    (void)reserved;
    if (!keyLength) return ST_INVALID_PARAM_KB2;
    if (!tt_probe_write(keyLength, sizeof(ULONG))) return ST_ACCESS_VIOLATION_KB2;
    if (!keyBuffer && *keyLength > 0) return ST_INVALID_PARAM_KB2;
    DWORD err = 0;
    if (!query_token_id_kb2(tokenHandle, nullptr, &err))
        return dos_to_nt_handle_err(err);
    return ST_NOT_FOUND_KB2;
}

/* ============================================================================
 * GROUP 5: Package Context / Status / Folder / ProductId (54 exports)
 * All return LONG (Win32 error) without clobbering LastError!
 * ============================================================================ */

/* --- 5A. Current Process Package Contexts (6) --- */

static LONG current_pkg_ctx_impl(UINT32 index, void *reserved, void **out)
{
    (void)index;
    if (reserved != nullptr || !out) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(out, sizeof(void *))) return ERROR_NOACCESS;
    *out = nullptr;
    return APPMODEL_ERROR_NO_PACKAGE_KB2;
}

static WINAPI LONG tt_GetCurrentPackageContext(UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return current_pkg_ctx_impl(index, reserved, ctx);
}

static WINAPI LONG tt_GetCurrentPackageApplicationContext(UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return current_pkg_ctx_impl(index, reserved, ctx);
}

static WINAPI LONG tt_GetCurrentPackageApplicationResourcesContext(UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return current_pkg_ctx_impl(index, reserved, ctx);
}

static WINAPI LONG tt_GetCurrentPackageResourcesContext(UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return current_pkg_ctx_impl(index, reserved, ctx);
}

static WINAPI LONG tt_GetCurrentPackageSecurityContext(void *reserved, void **ctx)
{
    SaveLastError save_le;
    return current_pkg_ctx_impl(0, reserved, ctx);
}

static WINAPI LONG tt_GetCurrentTargetPlatformContext(void *reserved, void **ctx)
{
    SaveLastError save_le;
    return current_pkg_ctx_impl(0, reserved, ctx);
}

/* --- 5B. Package Contexts from PACKAGE_INFO_REFERENCE (6) --- */

static LONG pkg_ctx_from_ref(void *pkgInfoRef, UINT32 index, void *reserved, void **out, PkgHandleKind kind)
{
    if (reserved != nullptr || !out) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(out, sizeof(void *))) return ERROR_NOACCESS;
    *out = nullptr;

    uint32_t slot = 0, gen = 0;
    if (!decode_pkg_handle(pkgInfoRef, PKGH_INFO, &slot, &gen))
        return ERROR_INVALID_PARAMETER;
    void *h = nullptr;
    {
        tt::SysvScopedLock lk(g_pkg_mu);
        if (!g_pkg_slots || slot >= g_pkg_slots->size()) return ERROR_INVALID_PARAMETER;
        const PkgInfoRecord &rec = (*g_pkg_slots)[slot];
        if (!rec.in_use || rec.gen != gen) return ERROR_INVALID_PARAMETER;
        if (index > 0) return ERROR_NO_MORE_ITEMS_KB2;
        h = encode_pkg_handle(slot, gen, kind);
    }
    if (!tt_poke(out, h)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetPackageContext(void *pkgInfoRef, UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return pkg_ctx_from_ref(pkgInfoRef, index, reserved, ctx, PKGH_CTX_PKG);
}

static WINAPI LONG tt_GetPackageApplicationContext(void *pkgInfoRef, UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return pkg_ctx_from_ref(pkgInfoRef, index, reserved, ctx, PKGH_CTX_APP);
}

static WINAPI LONG tt_GetPackageApplicationResourcesContext(void *pkgInfoRef, UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return pkg_ctx_from_ref(pkgInfoRef, index, reserved, ctx, PKGH_CTX_APP_RES);
}

static WINAPI LONG tt_GetPackageResourcesContext(void *pkgInfoRef, UINT32 index, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return pkg_ctx_from_ref(pkgInfoRef, index, reserved, ctx, PKGH_CTX_RES);
}

static WINAPI LONG tt_GetPackageSecurityContext(void *pkgInfoRef, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return pkg_ctx_from_ref(pkgInfoRef, 0, reserved, ctx, PKGH_CTX_SEC);
}

static WINAPI LONG tt_GetTargetPlatformContext(void *pkgInfoRef, void *reserved, void **ctx)
{
    SaveLastError save_le;
    return pkg_ctx_from_ref(pkgInfoRef, 0, reserved, ctx, PKGH_CTX_PLATFORM);
}

/* --- 5C. Package Properties (7) --- */

static bool pkg_string_property(const PkgInfoRecord &rec, UINT32 propId, std::u16string &out)
{
    switch (propId) {
    case 1: out = rec.parsed.name; return true;
    case 4: out = rec.parsed.resource_id; return true;
    case 6: out = rec.parsed.publisher_id; return true;
    case 7: out = rec.parsed.family_name(); return true;
    case 8: out = rec.full_name; return true;
    case 9: out = rec.path; return true;
    default: return false;
    }
}

static std::u16string first_package_aumid(const PkgInfoRecord &snap)
{
    std::vector<std::u16string> aumids;
    reg_enum_package_apps(snap.full_name, snap.parsed.family_name(), aumids);
    if (!aumids.empty()) return aumids[0];
    return snap.parsed.family_name() + u"!App";
}

static WINAPI LONG tt_GetPackageProperty(void *packageContext, UINT32 propertyId,
                                         UINT32 *bufferSize, void *buffer)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(bufferSize, buffer);
    if (pe != ERROR_SUCCESS) return pe;
    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(packageContext, PKGH_CTX_PKG, snap))
        return ERROR_INVALID_PARAMETER;

    if (propertyId == 2) {
        PACKAGE_VERSION_KB2 v{};
        v.Major = snap.parsed.major;
        v.Minor = snap.parsed.minor;
        v.Build = snap.parsed.build;
        v.Revision = snap.parsed.revision;
        return give_bytes(&v.Version, sizeof(v.Version), bufferSize, buffer);
    }
    if (propertyId == 3) {
        return give_bytes(&snap.parsed.arch, sizeof(snap.parsed.arch), bufferSize, buffer);
    }
    std::u16string s;
    if (pkg_string_property(snap, propertyId, s)) {
        return give_bytes(s.c_str(), (s.size() + 1) * sizeof(WCHAR), bufferSize, buffer);
    }
    return ERROR_NOT_FOUND_KB2;
}

static WINAPI LONG tt_GetPackagePropertyString(void *packageContext, UINT32 propertyId,
                                               UINT32 *bufferLength, WCHAR *buffer)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(bufferLength, buffer);
    if (pe != ERROR_SUCCESS) return pe;
    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(packageContext, PKGH_CTX_PKG, snap))
        return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!pkg_string_property(snap, propertyId, s)) return ERROR_NOT_FOUND_KB2;
    return give_wstr(s, bufferLength, buffer);
}

static WINAPI LONG tt_GetPackageApplicationProperty(void *appContext, UINT32 propertyId,
                                                    UINT32 *bufferSize, void *buffer)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(bufferSize, buffer);
    if (pe != ERROR_SUCCESS) return pe;
    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(appContext, PKGH_CTX_APP, snap))
        return ERROR_INVALID_PARAMETER;
    if (propertyId == 1) {
        std::u16string aumid = first_package_aumid(snap);
        return give_bytes(aumid.c_str(), (aumid.size() + 1) * sizeof(WCHAR), bufferSize, buffer);
    }
    return ERROR_NOT_FOUND_KB2;
}

static WINAPI LONG tt_GetPackageApplicationPropertyString(void *appContext, UINT32 propertyId,
                                                          UINT32 *bufferLength, WCHAR *buffer)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(bufferLength, buffer);
    if (pe != ERROR_SUCCESS) return pe;
    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(appContext, PKGH_CTX_APP, snap))
        return ERROR_INVALID_PARAMETER;
    if (propertyId == 1) {
        std::u16string aumid = first_package_aumid(snap);
        return give_wstr(aumid, bufferLength, buffer);
    }
    return ERROR_NOT_FOUND_KB2;
}

static WINAPI LONG tt_GetPackageResourcesProperty(void *resContext, UINT32 propertyId,
                                                  UINT32 *bufferSize, void *buffer, void *reserved)
{
    SaveLastError save_le;
    (void)propertyId; (void)reserved;
    LONG pe = precheck_out_buf(bufferSize, buffer);
    if (pe != ERROR_SUCCESS) return pe;
    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(resContext, PKGH_CTX_RES, snap) &&
        !snapshot_pkg_handle(resContext, PKGH_CTX_APP_RES, snap))
        return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND_KB2;
}

static WINAPI LONG tt_GetPackageSecurityProperty(void *secContext, UINT32 propertyId,
                                                 UINT32 *bufferSize, void *buffer)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(bufferSize, buffer);
    if (pe != ERROR_SUCCESS) return pe;
    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(secContext, PKGH_CTX_SEC, snap))
        return ERROR_INVALID_PARAMETER;
    if (propertyId == 1) {
        BYTE sid[40];
        if (!derive_ac_sid_bytes(snap.parsed.family_name(), sid)) return ERROR_INVALID_PARAMETER;
        return give_bytes(sid, sizeof(sid), bufferSize, buffer);
    }
    return ERROR_NOT_FOUND_KB2;
}

static WINAPI LONG tt_GetPackageTargetPlatformProperty(void *tpContext, UINT32 propertyId,
                                                       UINT32 *bufferSize, void *buffer)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(bufferSize, buffer);
    if (pe != ERROR_SUCCESS) return pe;
    PkgInfoRecord snap;
    if (!snapshot_pkg_handle(tpContext, PKGH_CTX_PLATFORM, snap))
        return ERROR_INVALID_PARAMETER;
    if (propertyId == 1) {
        UINT64 ver = ((UINT64)TT_WIN_MAJOR << 48) | ((UINT64)TT_WIN_MINOR << 32) | ((UINT64)TT_WIN_BUILD << 16);
        return give_bytes(&ver, sizeof(ver), bufferSize, buffer);
    }
    return ERROR_NOT_FOUND_KB2;
}

/* --- 5D. Package Status & Version (10) --- */

static WINAPI LONG tt_GetPackageStatus(const WCHAR *packageFullName, UINT32 *packageStatus)
{
    SaveLastError save_le;
    if (!packageStatus) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(packageStatus, sizeof(UINT32))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string key = to_lower_ascii(full);
    UINT32 st = 0;
    {
        tt::SysvScopedLock lk(g_status_mu);
        auto it = g_pkg_status_machine.find(key);
        if (it != g_pkg_status_machine.end()) st = it->second;
    }
    if (!tt_poke(packageStatus, st)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetPackageStatusForUser(void *userSid, const WCHAR *packageFullName,
                                              UINT32 *packageStatus)
{
    SaveLastError save_le;
    if (!packageStatus) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(packageStatus, sizeof(UINT32))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::vector<BYTE> usid;
    if (userSid && !tt_sid_probe_copy(userSid, usid, &err)) return (LONG)err;

    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::string k = user_status_key(usid, to_lower_ascii(full));
    UINT32 st = 0;
    {
        tt::SysvScopedLock lk(g_status_mu);
        auto it = g_pkg_status_user.find(k);
        if (it != g_pkg_status_user.end()) st = it->second;
    }
    if (!tt_poke(packageStatus, st)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetEffectivePackageStatusForUser(void *userSid, const WCHAR *packageFullName,
                                                       UINT32 *packageStatus)
{
    SaveLastError save_le;
    if (!packageStatus) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(packageStatus, sizeof(UINT32))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::vector<BYTE> usid;
    if (userSid && !tt_sid_probe_copy(userSid, usid, &err)) return (LONG)err;

    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string mkey = to_lower_ascii(full);
    std::string ukey = user_status_key(usid, mkey);
    UINT32 ms = 0, us = 0;
    {
        tt::SysvScopedLock lk(g_status_mu);
        auto mit = g_pkg_status_machine.find(mkey);
        if (mit != g_pkg_status_machine.end()) ms = mit->second;
        auto uit = g_pkg_status_user.find(ukey);
        if (uit != g_pkg_status_user.end()) us = uit->second;
    }
    if (!tt_poke(packageStatus, ms | us)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_UpdatePackageStatus(const WCHAR *packageFullName, UINT32 packageStatus,
                                          UINT32 statusMask)
{
    SaveLastError save_le;
    (void)statusMask;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string key = to_lower_ascii(full);
    {
        tt::SysvScopedLock lk(g_status_mu);
        auto it = g_pkg_status_machine.find(key);
        if (it != g_pkg_status_machine.end()) {
            it->second = packageStatus;
        } else {
            if (!tt::try_hash_insert_probe(g_pkg_status_machine)) return ERROR_NOT_ENOUGH_MEMORY;
            g_pkg_status_machine.emplace(std::move(key), packageStatus);
        }
    }
    g_pkg_status_version.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_UpdatePackageStatusForUser(void *userSid, const WCHAR *packageFullName,
                                                 UINT32 packageStatus, UINT32 statusMask)
{
    SaveLastError save_le;
    (void)statusMask;
    DWORD err = 0;
    std::vector<BYTE> usid;
    if (userSid && !tt_sid_probe_copy(userSid, usid, &err)) return (LONG)err;

    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::string k = user_status_key(usid, to_lower_ascii(full));
    {
        tt::SysvScopedLock lk(g_status_mu);
        auto it = g_pkg_status_user.find(k);
        if (it != g_pkg_status_user.end()) {
            it->second = packageStatus;
        } else {
            if (!tt::try_hash_insert_probe(g_pkg_status_user)) return ERROR_NOT_ENOUGH_MEMORY;
            g_pkg_status_user.emplace(std::move(k), packageStatus);
        }
    }
    g_pkg_status_version.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_RemovePackageStatus(const WCHAR *packageFullName)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string key = to_lower_ascii(full);
    {
        tt::SysvScopedLock lk(g_status_mu);
        g_pkg_status_machine.erase(key);
    }
    g_pkg_status_version.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_RemovePackageStatusForUser(void *userSid, const WCHAR *packageFullName)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::vector<BYTE> usid;
    if (userSid && !tt_sid_probe_copy(userSid, usid, &err)) return (LONG)err;

    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::string k = user_status_key(usid, to_lower_ascii(full));
    {
        tt::SysvScopedLock lk(g_status_mu);
        g_pkg_status_user.erase(k);
    }
    g_pkg_status_version.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_IncrementPackageStatusVersion(void)
{
    SaveLastError save_le;
    g_pkg_status_version.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetAppModelVersion(UINT32 *version)
{
    SaveLastError save_le;
    if (!version) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(version, sizeof(UINT32))) return ERROR_NOACCESS;
    *version = g_appmodel_version.load(std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_InvalidateAppModelVersionCache(void)
{
    SaveLastError save_le;
    g_appmodel_version.fetch_add(1, std::memory_order_relaxed);
    return ERROR_SUCCESS;
}

/* --- 5E. Package Info/Install/Volume/Roots/MultiUser (8) --- */

static WINAPI LONG tt_OpenPackageInfoByFullNameForUser(void *userSid, const WCHAR *packageFullName,
                                                       UINT32 reserved, void **packageInfoReference)
{
    SaveLastError save_le;
    if (userSid) {
        DWORD err = 0;
        std::vector<BYTE> usid;
        if (!tt_sid_probe_copy(userSid, usid, &err)) return (LONG)err;
    }
    return open_package_info_impl(packageFullName, reserved, packageInfoReference);
}

static WINAPI LONG tt_GetPackageInstallTime(const WCHAR *packageFullName, UINT64 *installTime)
{
    SaveLastError save_le;
    if (!installTime) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(installTime, sizeof(UINT64))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string path;
    if (!reg_get_installed_path(full, path)) return ERROR_NOT_FOUND_KB2;
    *installTime = tt_now_ft100();
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetPackageOSMaxVersionTested(const WCHAR *packageFullName, UINT64 *targetOsVersion)
{
    SaveLastError save_le;
    if (!targetOsVersion) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(targetOsVersion, sizeof(UINT64))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string path;
    if (!reg_get_installed_path(full, path)) return ERROR_NOT_FOUND_KB2;
    *targetOsVersion = ((UINT64)TT_WIN_MAJOR << 48) | ((UINT64)TT_WIN_MINOR << 32) | ((UINT64)TT_WIN_BUILD << 16);
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_CouldMultiUserAppsBehaviorBePossibleForPackage(const WCHAR *packageFullName,
                                                                     BOOL *isPossible)
{
    SaveLastError save_le;
    if (!isPossible) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(isPossible, sizeof(BOOL))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;
    *isPossible = FALSE;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetPackagePathOnVolume(const WCHAR *packageFullName, UINT32 volumeKey,
                                             UINT32 *pathLength, WCHAR *path)
{
    SaveLastError save_le;
    (void)volumeKey;
    LONG pe = precheck_out_buf(pathLength, path);
    if (pe != ERROR_SUCCESS) return pe;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;

    std::u16string inst;
    if (!reg_get_installed_path(full, inst)) return ERROR_NOT_FOUND_KB2;
    return give_wstr(inst, pathLength, path);
}

static WINAPI LONG tt_GetPackageVolumeSisPath(UINT32 volumeKey, UINT32 *pathLength, WCHAR *path)
{
    SaveLastError save_le;
    LONG pe = precheck_out_buf(pathLength, path);
    if (pe != ERROR_SUCCESS) return pe;
    if (volumeKey > 1u) return ERROR_NOT_FOUND_KB2;
    return give_wstr(u"C:\\Program Files\\WindowsApps", pathLength, path);
}

static WINAPI LONG tt_SaveAlternatePackageRootPath(const WCHAR *rootPath)
{
    SaveLastError save_le;
    DWORD err = 0;
    std::u16string root;
    if (!probe_copy_wstr(rootPath, root, 32767, &err)) return (LONG)err;
    if (root.empty()) return ERROR_INVALID_PARAMETER;

    tt::SysvScopedLock lk(g_status_mu);
    for (const auto &r : g_alt_pkg_roots) {
        if (eq_ascii_ci(r, root)) return ERROR_SUCCESS;
    }
    if (!tt::try_vec_grow(g_alt_pkg_roots, g_alt_pkg_roots.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
    g_alt_pkg_roots.push_back(std::move(root));
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_GetAlternatePackageRoots(UINT32 *bufferLength, WCHAR *buffer)
{
    SaveLastError save_le;
    if (!bufferLength) return ERROR_INVALID_PARAMETER;
    std::u16string joined;
    {
        tt::SysvScopedLock lk(g_status_mu);
        size_t total = 0;
        for (size_t i = 0; i < g_alt_pkg_roots.size(); i++) {
            size_t add = g_alt_pkg_roots[i].size() + (i > 0 ? 1u : 0u);
            if (!tt::checked_add(total, add, &total)) return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!tt::try_str_reserve(joined, total)) return ERROR_NOT_ENOUGH_MEMORY;
        for (size_t i = 0; i < g_alt_pkg_roots.size(); i++) {
            if (i > 0) joined += u';';
            joined += g_alt_pkg_roots[i];
        }
    }
    return give_wstr(joined, bufferLength, buffer);
}

/* --- 5F. Folders & Metadata Paths (9) --- */

static LONG state_folder_unavailable(HANDLE hState, WCHAR *path, UINT32 *len)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(len, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!path && *len > 0) return ERROR_INVALID_PARAMETER;
    if (!hState) return ERROR_INVALID_HANDLE;
    return APPMODEL_ERROR_NO_PACKAGE_KB2;
}

static WINAPI LONG tt_GetAppDataFolder(HANDLE hState, WCHAR *path, UINT32 *len)
{
    SaveLastError save_le;
    return state_folder_unavailable(hState, path, len);
}

static WINAPI LONG tt_GetPublisherRootFolder(HANDLE hState, WCHAR *path, UINT32 *len)
{
    SaveLastError save_le;
    return state_folder_unavailable(hState, path, len);
}

static WINAPI LONG tt_GetPublisherCacheFolder(HANDLE hState, const WCHAR *subFolder,
                                              WCHAR *path, UINT32 *len)
{
    SaveLastError save_le;
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(len, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!path && *len > 0) return ERROR_INVALID_PARAMETER;
    if (subFolder) {
        DWORD err = 0;
        std::u16string sub;
        if (!probe_copy_wstr(subFolder, sub, 32767, &err)) return (LONG)err;
    }
    if (!hState) return ERROR_INVALID_HANDLE;
    return APPMODEL_ERROR_NO_PACKAGE_KB2;
}

static WINAPI LONG tt_GetSharedLocalFolder(HANDLE hState, WCHAR *path, UINT32 *len)
{
    SaveLastError save_le;
    return state_folder_unavailable(hState, path, len);
}

static WINAPI LONG tt_GetSystemAppDataFolder(HANDLE hState, WCHAR *path, UINT32 *len)
{
    SaveLastError save_le;
    return state_folder_unavailable(hState, path, len);
}

static WINAPI LONG tt_GetSystemAppDataKey(HANDLE hPackage, HKEY *phKey, void *reserved1, void *reserved2)
{
    SaveLastError save_le;
    (void)reserved1; (void)reserved2;
    if (!phKey) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(phKey, sizeof(HKEY))) return ERROR_NOACCESS;
    *phKey = nullptr;
    if (!hPackage) return ERROR_INVALID_HANDLE;
    return APPMODEL_ERROR_NO_PACKAGE_KB2;
}

static WINAPI LONG tt_GetSystemMetadataPath(UINT32 *bufferLength, WCHAR *buffer)
{
    SaveLastError save_le;
    return give_wstr(u"C:\\ProgramData\\Microsoft\\Windows\\AppRepository", bufferLength, buffer);
}

static WINAPI LONG tt_GetSystemMetadataPathForPackage(const WCHAR *packageFullName,
                                                      UINT32 *bufferLength, WCHAR *buffer)
{
    SaveLastError save_le;
    if (!bufferLength) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    std::u16string full;
    if (!probe_copy_wstr(packageFullName, full, PKG_FULL_MAX_KB2, &err)) return (LONG)err;
    ParsedFullName parsed;
    if (!parse_full_name(full, parsed)) return ERROR_INVALID_PARAMETER;
    std::u16string p = u"C:\\ProgramData\\Microsoft\\Windows\\AppRepository\\Packages\\" + full;
    return give_wstr(p, bufferLength, buffer);
}

static WINAPI LONG tt_GetSystemMetadataPathForPackageFamily(const WCHAR *packageFamilyName,
                                                            UINT32 *bufferLength, WCHAR *buffer)
{
    SaveLastError save_le;
    if (!bufferLength) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    std::u16string fam;
    if (!probe_copy_wstr(packageFamilyName, fam, PKG_FAM_MAX_KB2, &err)) return (LONG)err;
    std::u16string n, p;
    if (!parse_family_name(fam, n, p)) return ERROR_INVALID_PARAMETER;
    std::u16string path = u"C:\\ProgramData\\Microsoft\\Windows\\AppRepository\\Families\\" + fam;
    return give_wstr(path, bufferLength, buffer);
}

/* --- 5G. ProductId & PackageSid Conversions (8) --- */

static WINAPI LONG tt_PackageSidFromFamilyName(const WCHAR *packageFamilyName, void **sid)
{
    SaveLastError save_le;
    if (!sid) return ERROR_INVALID_PARAMETER;
    if (!tt_poke(sid, (void *)nullptr)) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string fam;
    if (!probe_copy_wstr(packageFamilyName, fam, PKG_FAM_MAX_KB2, &err)) return (LONG)err;
    std::u16string n, p;
    if (!parse_family_name(fam, n, p)) return ERROR_INVALID_PARAMETER;

    BYTE raw[40];
    if (!derive_ac_sid_bytes(fam, raw)) return ERROR_INVALID_PARAMETER;
    void *mem = tt_heap_alloc(sizeof(raw), false);
    if (!mem) return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(mem, raw, sizeof(raw));
    if (!tt_poke(sid, mem)) { tt_heap_free(mem); return ERROR_NOACCESS; }
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_ProductIdFromPackageFamilyName(const WCHAR *packageFamilyName, void *productId)
{
    SaveLastError save_le;
    if (!productId) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(productId, sizeof(void *))) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string fam;
    if (!probe_copy_wstr(packageFamilyName, fam, PKG_FAM_MAX_KB2, &err)) return (LONG)err;
    std::u16string n, p;
    if (!parse_family_name(fam, n, p)) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND_KB2;
}

static LONG from_product_id_wstr(const WCHAR *productId, UINT32 *len, WCHAR *buf)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(len, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!buf && *len > 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    std::u16string pid;
    if (!probe_copy_wstr(productId, pid, 128, &err)) return (LONG)err;
    if (pid.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND_KB2;
}

static WINAPI LONG tt_PackageFamilyNameFromProductId(const WCHAR *productId,
                                                     UINT32 *packageFamilyNameLength,
                                                     WCHAR *packageFamilyName)
{
    SaveLastError save_le;
    return from_product_id_wstr(productId, packageFamilyNameLength, packageFamilyName);
}

static WINAPI LONG tt_PackageFullNameFromProductId(const WCHAR *productId,
                                                   UINT32 *packageFullNameLength,
                                                   WCHAR *packageFullName,
                                                   void *reserved1, void *reserved2)
{
    SaveLastError save_le;
    (void)reserved1; (void)reserved2;
    return from_product_id_wstr(productId, packageFullNameLength, packageFullName);
}

static WINAPI LONG tt_PackageRelativeApplicationIdFromProductId(const WCHAR *productId,
                                                                UINT32 *praidLength,
                                                                WCHAR *praid)
{
    SaveLastError save_le;
    return from_product_id_wstr(productId, praidLength, praid);
}

static WINAPI LONG tt_ApplicationUserModelIdFromProductId(const WCHAR *productId,
                                                          UINT32 *aumidLength,
                                                          WCHAR *aumid)
{
    SaveLastError save_le;
    return from_product_id_wstr(productId, aumidLength, aumid);
}

static WINAPI LONG tt_PackageIdFromProductId(const WCHAR *productId, UINT32 flags,
                                             UINT32 *bufferLength, BYTE *buffer,
                                             void *reserved1, void *reserved2)
{
    SaveLastError save_le;
    (void)flags; (void)reserved1; (void)reserved2;
    if (!bufferLength) return ERROR_INVALID_PARAMETER;
    if (!tt_probe_write(bufferLength, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!buffer && *bufferLength > 0) return ERROR_INVALID_PARAMETER;
    DWORD err = 0;
    std::u16string pid;
    if (!probe_copy_wstr(productId, pid, 128, &err)) return (LONG)err;
    if (pid.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND_KB2;
}

static WINAPI LONG tt_PackageSidFromProductId(const WCHAR *productId, void **sid)
{
    SaveLastError save_le;
    if (!sid) return ERROR_INVALID_PARAMETER;
    if (!tt_poke(sid, (void *)nullptr)) return ERROR_NOACCESS;
    DWORD err = 0;
    std::u16string pid;
    if (!probe_copy_wstr(productId, pid, 128, &err)) return (LONG)err;
    if (pid.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_NOT_FOUND_KB2;
}

/* ============================================================================
 * Export Registration (108 exact KB-2 kernelbase-only exports)
 * ============================================================================ */

TT_EXPORTS("kernelbase", kernelbase_appmodel_ext,
    /* Documented AppModel / Packaging (23) */
    TT_X(ClosePackageInfo),
    TT_X(FindPackagesByPackageFamily),
    TT_X(FormatApplicationUserModelId),
    TT_X(GetAppContainerAce),
    TT_X(GetAppContainerNamedObjectPath),
    TT_X(GetApplicationUserModelId),
    TT_X(GetApplicationUserModelIdFromToken),
    TT_X(GetPackageApplicationIds),
    TT_X(GetPackageFamilyNameFromToken),
    TT_X(GetPackageFullNameFromToken),
    TT_X(GetPackageId),
    TT_X(GetPackageInfo),
    TT_X(GetStagedPackageOrigin),
    TT_X(GetStagedPackagePathByFullName),
    TT_X(OpenPackageInfoByFullName),
    TT_X(PackageFamilyNameFromFullName),
    TT_X(PackageNameAndPublisherIdFromFamilyName),
    TT_X(ParseApplicationUserModelId),
    TT_X(VerifyApplicationUserModelId),
    TT_X(VerifyPackageFamilyName),
    TT_X(VerifyPackageFullName),
    TT_X(VerifyPackageId),
    TT_X(VerifyPackageRelativeApplicationId),
    /* AppContainer (7) */
    TT_X(AppContainerDeriveSidFromMoniker),
    TT_X(AppContainerFreeMemory),
    TT_X(AppContainerLookupDisplayNameMrtReference),
    TT_X(AppContainerLookupMoniker),
    TT_X(AppContainerRegisterSid),
    TT_X(AppContainerUnregisterSid),
    TT_X(CreateAppContainerToken),
    /* AppX (13) */
    TT_X(AppXFreeMemory),
    TT_X(AppXGetApplicationData),
    TT_X(AppXGetDevelopmentMode),
    TT_X(AppXGetOSMaxVersionTested),
    TT_X(AppXGetOSMinVersion),
    TT_X(AppXGetPackageCapabilities),
    TT_X(AppXGetPackageSid),
    TT_X(AppXLookupDisplayName),
    TT_X(AppXLookupMoniker),
    TT_X(AppXPostSuccessExtension),
    TT_X(AppXPreCreationExtension),
    TT_X(AppXReleaseAppXContext),
    TT_X(AppXUpdatePackageCapabilities),
    /* PSM (11) */
    TT_X(PsmCreateKey),
    TT_X(PsmCreateKeyWithDynamicId),
    TT_X(PsmEqualApplication),
    TT_X(PsmEqualPackage),
    TT_X(PsmGetApplicationNameFromKey),
    TT_X(PsmGetKeyFromProcess),
    TT_X(PsmGetKeyFromToken),
    TT_X(PsmGetPackageFullNameFromKey),
    TT_X(PsmIsChildKey),
    TT_X(PsmIsDynamicKey),
    TT_X(PsmIsValidKey),
    /* Package Context / Status / Folder / ProductId (54) */
    TT_X(ApplicationUserModelIdFromProductId),
    TT_X(CouldMultiUserAppsBehaviorBePossibleForPackage),
    TT_X(GetAlternatePackageRoots),
    TT_X(GetAppDataFolder),
    TT_X(GetAppModelVersion),
    TT_X(GetCurrentPackageApplicationContext),
    TT_X(GetCurrentPackageApplicationResourcesContext),
    TT_X(GetCurrentPackageContext),
    TT_X(GetCurrentPackageResourcesContext),
    TT_X(GetCurrentPackageSecurityContext),
    TT_X(GetCurrentTargetPlatformContext),
    TT_X(GetEffectivePackageStatusForUser),
    TT_X(GetPackageApplicationContext),
    TT_X(GetPackageApplicationProperty),
    TT_X(GetPackageApplicationPropertyString),
    TT_X(GetPackageApplicationResourcesContext),
    TT_X(GetPackageContext),
    TT_X(GetPackageInstallTime),
    TT_X(GetPackageOSMaxVersionTested),
    TT_X(GetPackagePathOnVolume),
    TT_X(GetPackageProperty),
    TT_X(GetPackagePropertyString),
    TT_X(GetPackageResourcesContext),
    TT_X(GetPackageResourcesProperty),
    TT_X(GetPackageSecurityContext),
    TT_X(GetPackageSecurityProperty),
    TT_X(GetPackageStatus),
    TT_X(GetPackageStatusForUser),
    TT_X(GetPackageTargetPlatformProperty),
    TT_X(GetPackageVolumeSisPath),
    TT_X(GetPublisherCacheFolder),
    TT_X(GetPublisherRootFolder),
    TT_X(GetSharedLocalFolder),
    TT_X(GetSystemAppDataFolder),
    TT_X(GetSystemAppDataKey),
    TT_X(GetSystemMetadataPath),
    TT_X(GetSystemMetadataPathForPackage),
    TT_X(GetSystemMetadataPathForPackageFamily),
    TT_X(GetTargetPlatformContext),
    TT_X(IncrementPackageStatusVersion),
    TT_X(InvalidateAppModelVersionCache),
    TT_X(OpenPackageInfoByFullNameForUser),
    TT_X(PackageFamilyNameFromProductId),
    TT_X(PackageFullNameFromProductId),
    TT_X(PackageIdFromProductId),
    TT_X(PackageRelativeApplicationIdFromProductId),
    TT_X(PackageSidFromFamilyName),
    TT_X(PackageSidFromProductId),
    TT_X(ProductIdFromPackageFamilyName),
    TT_X(RemovePackageStatus),
    TT_X(RemovePackageStatusForUser),
    TT_X(SaveAlternatePackageRootPath),
    TT_X(UpdatePackageStatus),
    TT_X(UpdatePackageStatusForUser))

/* ==========================================================================
 * Wave 705: Windows Server 2025 (10.0.26100) kernelbase-only additions (78):
 *   - Dynamic Package Dependencies & Package Graph (16)
 *   - ANSI AppModel & Verify APIs (16)
 *   - Package Info2/3, StatusForUserSid, Globalization, MSIX, Extension,
 *     Protocol, PSM, Publisher & Misc AppModel (46)
 * ========================================================================== */
namespace {

using HRESULT_W705 = LONG;
using INT32 = int32_t;
static constexpr LONG ERR_APPMODEL_NO_PKG = 15700; /* APPMODEL_ERROR_NO_PACKAGE */
static constexpr LONG ERR_NOT_FOUND_AM = 1168;

static bool am_read_wstr(const WCHAR *s, std::u16string &out, size_t max_cch = SIZE_MAX)
{
    return max_cch == SIZE_MAX ? tt_peek_guest_wstr(s, out) : tt_read_guest_wstr(s, out, max_cch);
}

static bool am_read_astr(const char *s, std::string &out, size_t max_cch = SIZE_MAX)
{
    return max_cch == SIZE_MAX ? tt_peek_guest_astr(s, out) : tt_read_guest_astr(s, out, max_cch);
}

static std::u16string am_ascii_to_u16(const std::string &s)
{
    std::u16string r;
    r.reserve(s.size());
    for (unsigned char c : s) r.push_back((char16_t)c);
    return r;
}

static LONG am_write_astr(const std::string &s, UINT32 *pLen, char *buf)
{
    if (!pLen) return ERROR_INVALID_PARAMETER;
    UINT32 cap = 0;
    if (!tt_mem_writable(pLen, sizeof(UINT32)) || !tt_peek_copy(&cap, pLen, sizeof(cap))) return ERROR_NOACCESS;
    if (!buf && cap > 0) return ERROR_INVALID_PARAMETER;
    UINT32 need = (UINT32)(s.size() + 1);
    if (!tt_poke_copy(pLen, &need, sizeof(need))) return ERROR_NOACCESS;
    if (!buf || cap < need) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_poke_copy(buf, s.c_str(), need)) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static std::string am_u16_to_ascii(const std::u16string &w)
{
    std::string r;
    r.reserve(w.size());
    for (char16_t c : w) r.push_back((char)(c & 0x7Fu));
    return r;
}

#pragma pack(push, 4)
struct PACKAGE_ID_A_KB2 {
    UINT32 reserved;
    UINT32 processorArchitecture;
    PACKAGE_VERSION_KB2 version;
    char *name;
    char *publisher;
    char *resourceId;
    char *publisherId;
};
#pragma pack(pop)
static_assert(sizeof(PACKAGE_ID_A_KB2) == (TT_64 ? 48 : 32), "PACKAGE_ID_A ABI size");

static bool am_parse_pkg_id_a(const void *pkgId, PACKAGE_ID_A_KB2 &out_id,
                              std::u16string &name_u16, std::u16string &rid_u16, std::u16string &pid_u16,
                              bool check_arch_and_consistency, LONG *err_out)
{
    if (!pkgId) { *err_out = ERROR_INVALID_PARAMETER; return false; }
    if (!tt_peek_copy(&out_id, pkgId, sizeof(out_id))) { *err_out = ERROR_NOACCESS; return false; }
    if (check_arch_and_consistency && !arch_to_name(out_id.processorArchitecture)) {
        *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    std::string name_a, rid_a, pub_a, pid_a;
    DWORD perr = 0;
    if (!tt_probe_copy_astr_err(out_id.name, name_a, PKG_NAME_MAX_KB2 + 1, &perr)) {
        *err_out = (LONG)perr;
        return false;
    }
    name_u16 = am_ascii_to_u16(name_a);
    if (!validate_pkg_name(name_u16)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
    if (out_id.resourceId) {
        if (!tt_probe_copy_astr_err(out_id.resourceId, rid_a, PKG_RESID_MAX_KB2 + 1, &perr)) {
            *err_out = (LONG)perr;
            return false;
        }
        rid_u16 = am_ascii_to_u16(rid_a);
        if (!validate_resource_id(rid_u16)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
    }
    bool has_pub = false, has_pid = false;
    std::u16string derived_pid;
    if (out_id.publisher) {
        if (!tt_probe_copy_astr_err(out_id.publisher, pub_a, PKG_PUB_MAX_KB2 + 1, &perr)) {
            *err_out = (LONG)perr;
            return false;
        }
        std::u16string pub_u16 = tt_acp_to_u16(pub_a);
        if (pub_u16.size() < PKG_PUB_MIN_KB2 || pub_u16.size() > PKG_PUB_MAX_KB2) {
            *err_out = ERROR_INVALID_PARAMETER;
            return false;
        }
        if (!compute_publisher_id(pub_u16, derived_pid)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
        has_pub = true;
    }
    if (out_id.publisherId) {
        if (!tt_probe_copy_astr_err(out_id.publisherId, pid_a, PKG_PUBID_LEN_KB2 + 1, &perr)) {
            *err_out = (LONG)perr;
            return false;
        }
        pid_u16 = am_ascii_to_u16(pid_a);
        if (!validate_publisher_id(pid_u16)) { *err_out = ERROR_INVALID_PARAMETER; return false; }
        has_pid = true;
    }
    if (!has_pub && !has_pid) { *err_out = ERROR_INVALID_PARAMETER; return false; }
    if (has_pub && has_pid && check_arch_and_consistency && !eq_ascii_ci(derived_pid, pid_u16)) {
        *err_out = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!has_pid) pid_u16 = std::move(derived_pid);
    return true;
}

static WCHAR *am_heap_dup_wstr(const std::u16string &s)
{
    static void *gph_s_, *ha_s_;
    auto gph = (HANDLE (WINAPI *)(void))tt_cached_builtin(&gph_s_, "kernel32", "GetProcessHeap");
    auto ha = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&ha_s_, "kernel32", "HeapAlloc");
    if (!gph || !ha) return nullptr;
    size_t bytes = (s.size() + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)ha(gph(), 0, bytes);
    if (!p) return nullptr;
    memcpy(p, s.data(), s.size() * sizeof(WCHAR));
    p[s.size()] = 0;
    return p;
}

/* ---- 1. Dynamic Package Dependencies & Package Graph (16) ---- */
struct PkgDepEntry {
    std::u16string id;
    std::u16string family;
    std::u16string full_name;
    std::vector<std::u16string> aliases;
};
struct PkgDepCtx {
    std::u16string dep_id;
    std::u16string full_name;
    INT32 rank;
};
static pthread_mutex_t g_pkgdep_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<std::u16string, PkgDepEntry> g_pkgdeps;
static std::unordered_map<uintptr_t, PkgDepCtx> g_pkgdep_ctxs;
static std::atomic<UINT32> g_pkg_graph_rev{ 1 };
static uintptr_t g_pkgdep_next_ctx = 0x50440001u;
static uint32_t g_pkgdep_seq = 1;

/* the file (kind 1) or registry key (kind 2, "HKCU\\...") a dependency lives as long as */
static bool am_artifact_exists(DWORD kind, const std::u16string &name)
{
    static void *gfa_s, *open_s, *close_s;
    if (kind == 1) {
        auto gfa = (DWORD (WINAPI *)(const WCHAR *))tt_cached_builtin(&gfa_s, "kernel32", "GetFileAttributesW");
        return gfa((const WCHAR *)name.c_str()) != 0xFFFFFFFFu;
    }
    auto open = (RegOpenKeyExW_t)tt_cached_builtin(&open_s, "advapi32", "RegOpenKeyExW");
    auto close = (LONG (WINAPI *)(HANDLE))tt_cached_builtin(&close_s, "advapi32", "RegCloseKey");
    std::u16string_view sub;
    HANDLE root = tt_reg_root(name, &sub), key = nullptr;
    if (!root || open(root, (const WCHAR *)sub.data() /* the end of name */, 0, 1 /* KEY_QUERY_VALUE */, &key)) return false;
    close(key);
    return true;
}

/* Windows 11: sweep117 install.TryCreatePackageDependency.* */
static WINAPI HRESULT_W705 tt_TryCreatePackageDependency(HANDLE user, const WCHAR *pkgFamilyName, ULONG64 minVer,
                                                         DWORD archs, DWORD lifetimeKind, const WCHAR *lifetimeArtifact,
                                                         DWORD options, WCHAR **depIdOut)
{
    (void)user; (void)archs;
    SaveLastError save_le;
    if (!depIdOut || !tt_mem_writable(depIdOut, sizeof(WCHAR *))) return (HRESULT_W705)0x80070057;
    *depIdOut = nullptr;
    std::u16string fam;
    if (!am_read_wstr(pkgFamilyName, fam)) return (HRESULT_W705)0x80070057;
    if (lifetimeKind == 1 || lifetimeKind == 2) {
        std::u16string artifact;
        if (!am_read_wstr(lifetimeArtifact, artifact)) return (HRESULT_W705)0x80070057;
        if (!am_artifact_exists(lifetimeKind, artifact)) return (HRESULT_W705)0x8007078B;   /* HRESULT_FROM_WIN32(ERROR_CONTEXT_EXPIRED) */
    }
    std::u16string full, name, pid;
    if (!(options & 1 /* DoNotVerifyDependencyResolution */)) {
        std::vector<std::u16string> found;
        if (parse_family_name(fam, name, pid)) reg_enum_installed_packages_by_family(name, pid, found);
        auto old = [&](const std::u16string &f) {
            ParsedFullName p;
            return !parse_full_name(f, p) || ((ULONG64)p.major << 48 | (ULONG64)p.minor << 32 | (ULONG64)p.build << 16 | p.revision) < minVer;
        };
        auto it = std::find_if_not(found.begin(), found.end(), old);
        if (it == found.end()) return (HRESULT_W705)0x80670016;   /* STATEREPOSITORY_E_DEPENDENCY_NOT_RESOLVED */
        full = std::move(*it);
    } else if (fam.empty()) {
        return (HRESULT_W705)0x80070057;
    } else {
        static constexpr char16_t kSuf[] = u"_1.0.0.0_neutral__0000000000000";
        constexpr size_t kSufLen = (sizeof(kSuf) / sizeof(kSuf[0])) - 1;
        size_t need = 0;
        if (!tt::checked_add(fam.size(), kSufLen, &need) || !tt::try_str_reserve(full, need))
            return (HRESULT_W705)0x8007000E;
        full.assign(fam);
        full.append(kSuf, kSufLen);
    }
    uint32_t seq;
    {
        tt::SysvScopedLock lk(g_pkgdep_lock);
        seq = g_pkgdep_seq++;
    }
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "pkgdep-%u", seq);
    std::u16string id = am_ascii_to_u16(tmp);
    WCHAR *dup = am_heap_dup_wstr(id);
    if (!dup) return (HRESULT_W705)0x8007000E;
    std::u16string id_val, id_key;
    if (!tt::try_str_reserve(id_val, id.size()) || !tt::try_str_reserve(id_key, id.size())) {
        tt_heap_free(dup);
        return (HRESULT_W705)0x8007000E;
    }
    id_val = id;
    id_key = id;
    {
        tt::SysvScopedLock lk(g_pkgdep_lock);
        if (!tt::try_hash_insert_probe(g_pkgdeps)) {
            lk.unlock();
            tt_heap_free(dup);
            return (HRESULT_W705)0x8007000E;
        }
        g_pkgdeps.emplace(std::move(id), PkgDepEntry{ std::move(id_val), std::move(fam), std::move(full), {} });
    }
    if (!tt_probe_poke_copy(depIdOut, &dup, sizeof dup)) {
        {
            tt::SysvScopedLock lk(g_pkgdep_lock);
            g_pkgdeps.erase(id_key);
        }
        tt_heap_free(dup);
        return (HRESULT_W705)0x80070057;
    }
    return 0;
}

static WINAPI HRESULT_W705 tt_TryCreatePackageDependency2(HANDLE user, const WCHAR *pkgFamilyName, ULONG64 minVer,
                                                          DWORD archs, DWORD lifetimeKind, const WCHAR *lifetimeArtifact,
                                                          DWORD options, const WCHAR *extra, WCHAR **depIdOut)
{
    (void)extra;
    return tt_TryCreatePackageDependency(user, pkgFamilyName, minVer, archs, lifetimeKind, lifetimeArtifact, options, depIdOut);
}

static WINAPI HRESULT_W705 tt_DeletePackageDependency(const WCHAR *depId)
{
    std::u16string id;
    if (!am_read_wstr(depId, id) || id.empty()) return (HRESULT_W705)0x80070057;
    tt::SysvScopedLock lk(g_pkgdep_lock);
    g_pkgdeps.erase(id);
    return 0;
}

static WINAPI HRESULT_W705 tt_AddPackageDependency(const WCHAR *depId, INT32 rank, DWORD options,
                                                   HANDLE *ctxOut, WCHAR **pkgFullNameOut)
{
    (void)options;
    HANDLE zh = nullptr;
    if (!ctxOut || !tt_probe_poke_copy(ctxOut, &zh, sizeof zh)) return (HRESULT_W705)0x80070057;
    if (pkgFullNameOut) {
        WCHAR *zw = nullptr;
        if (!tt_probe_poke_copy(pkgFullNameOut, &zw, sizeof zw)) return (HRESULT_W705)0x80070057;
    }
    std::u16string id;
    if (!am_read_wstr(depId, id) || id.empty()) return (HRESULT_W705)0x80070057;
    std::u16string fn, fn_ctx;
    uintptr_t k = 0;
    {
        tt::SysvScopedLock lk(g_pkgdep_lock);
        auto it = g_pkgdeps.find(id);
        if (it == g_pkgdeps.end()) return (HRESULT_W705)0x80070490;
        if (!tt::try_str_reserve(fn, it->second.full_name.size()) ||
            !tt::try_str_reserve(fn_ctx, it->second.full_name.size()) ||
            !tt::try_hash_insert_probe(g_pkgdep_ctxs))
            return (HRESULT_W705)0x8007000E;
        fn = it->second.full_name;
        fn_ctx = it->second.full_name;
        k = g_pkgdep_next_ctx; g_pkgdep_next_ctx += 4;
        if (!g_pkgdep_next_ctx) g_pkgdep_next_ctx = 0x50440001u;
        g_pkgdep_ctxs.emplace(k, PkgDepCtx{ std::move(id), std::move(fn_ctx), rank });
    }
    WCHAR *dup = nullptr;
    if (pkgFullNameOut) {
        dup = am_heap_dup_wstr(fn);
        if (!dup) {
            tt::SysvScopedLock lk(g_pkgdep_lock);
            g_pkgdep_ctxs.erase(k);
            return (HRESULT_W705)0x8007000E;
        }
    }
    HANDLE out_ctx = (HANDLE)k;
    if ((pkgFullNameOut && !tt_probe_poke_copy(pkgFullNameOut, &dup, sizeof dup)) ||
        !tt_probe_poke_copy(ctxOut, &out_ctx, sizeof out_ctx)) {
        if (pkgFullNameOut) {
            WCHAR *zw = nullptr;
            (void)tt_probe_poke_copy(pkgFullNameOut, &zw, sizeof zw);
        }
        if (dup) tt_heap_free(dup);
        {
            tt::SysvScopedLock lk(g_pkgdep_lock);
            g_pkgdep_ctxs.erase(k);
        }
        return (HRESULT_W705)0x80070057;
    }
    g_pkg_graph_rev.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}

static WINAPI HRESULT_W705 tt_AddPackageDependency2(const WCHAR *depId, INT32 rank, DWORD options, HANDLE *ctxOut, WCHAR **pkgFullNameOut)
{
    return tt_AddPackageDependency(depId, rank, options, ctxOut, pkgFullNameOut);
}

static WINAPI HRESULT_W705 tt_RemovePackageDependency(HANDLE ctx)
{
    if (!ctx) return (HRESULT_W705)0x80070057;
    bool erased = false;
    {
        tt::ScopedLock lk(g_pkgdep_lock);
        erased = g_pkgdep_ctxs.erase((uintptr_t)ctx) > 0;
    }
    if (erased) g_pkg_graph_rev.fetch_add(1, std::memory_order_acq_rel);
    return erased ? 0 : (HRESULT_W705)0x80070006;
}

static WINAPI HRESULT_W705 tt_GetResolvedPackageFullNameForPackageDependency(const WCHAR *depId, WCHAR **pkgFullNameOut)
{
    if (!pkgFullNameOut || !tt_mem_writable(pkgFullNameOut, sizeof(WCHAR *))) return (HRESULT_W705)0x80070057;
    *pkgFullNameOut = nullptr;
    std::u16string id;
    if (!am_read_wstr(depId, id) || id.empty()) return (HRESULT_W705)0x80070057;
    std::u16string fn;
    {
        tt::SysvScopedLock lk(g_pkgdep_lock);
        auto it = g_pkgdeps.find(id);
        if (it != g_pkgdeps.end()) {
            if (!tt::try_str_reserve(fn, it->second.full_name.size())) return (HRESULT_W705)0x8007000E;
            fn = it->second.full_name;
        }
    }
    if (fn.empty()) return (HRESULT_W705)0x80070490;
    *pkgFullNameOut = am_heap_dup_wstr(fn);
    return *pkgFullNameOut ? 0 : (HRESULT_W705)0x8007000E;
}

static WINAPI HRESULT_W705 tt_GetResolvedPackageFullNameForPackageDependency2(const WCHAR *depId, WCHAR **pkgFullNameOut)
{
    return tt_GetResolvedPackageFullNameForPackageDependency(depId, pkgFullNameOut);
}

static WINAPI HRESULT_W705 tt_GetIdForPackageDependencyContext(HANDLE ctx, WCHAR **depIdOut)
{
    if (!depIdOut || !tt_mem_writable(depIdOut, sizeof(WCHAR *))) return (HRESULT_W705)0x80070057;
    *depIdOut = nullptr;
    if (!ctx) return (HRESULT_W705)0x80070057;
    std::u16string id;
    {
        tt::SysvScopedLock lk(g_pkgdep_lock);
        auto it = g_pkgdep_ctxs.find((uintptr_t)ctx);
        if (it != g_pkgdep_ctxs.end()) {
            if (!tt::try_str_reserve(id, it->second.dep_id.size())) return (HRESULT_W705)0x8007000E;
            id = it->second.dep_id;
        }
    }
    if (id.empty()) return (HRESULT_W705)0x80070006;
    *depIdOut = am_heap_dup_wstr(id);
    return *depIdOut ? 0 : (HRESULT_W705)0x8007000E;
}

static WINAPI UINT32 tt_GetPackageGraphRevisionId(void)
{
    return g_pkg_graph_rev.load(std::memory_order_acquire);
}

static WINAPI HRESULT_W705 tt_AddDependencyToProcessPackageGraph(const WCHAR *pkgFullName, INT32 rank, DWORD flags, void *reserved)
{
    (void)rank; (void)flags; (void)reserved;
    std::u16string fn;
    if (!am_read_wstr(pkgFullName, fn) || fn.empty()) return (HRESULT_W705)0x80070057;
    g_pkg_graph_rev.fetch_add(1, std::memory_order_acq_rel);
    return 0;
}

static WINAPI HRESULT_W705 tt_AddPackageNameAliasesByPackageDependency(const WCHAR *depId, UINT32 count, const WCHAR *const *aliases)
{
    std::u16string id;
    if (!am_read_wstr(depId, id) || id.empty()) return (HRESULT_W705)0x80070057;
    if (count && !tt_probe_read_array(aliases, count, sizeof(WCHAR *)))
        return (HRESULT_W705)0x80070057;
    std::vector<std::u16string> parsed;
    for (UINT32 i = 0; i < count; ++i) {
        const WCHAR *ptr = nullptr;
        if (!tt_probe_read_val(&aliases[i], &ptr)) return (HRESULT_W705)0x80070057;
        std::u16string a;
        if (am_read_wstr(ptr, a) && !a.empty()) {
            if (!tt::try_vec_grow(parsed, parsed.size() + 1)) return (HRESULT_W705)0x8007000E;
            parsed.push_back(std::move(a));
        }
    }
    tt::SysvScopedLock lk(g_pkgdep_lock);
    auto it = g_pkgdeps.find(id);
    if (it == g_pkgdeps.end()) return (HRESULT_W705)0x80070490;
    size_t want = 0;
    if (!tt::checked_add(it->second.aliases.size(), parsed.size(), &want) ||
        !tt::try_vec_grow(it->second.aliases, want))
        return (HRESULT_W705)0x8007000E;
    for (auto &a : parsed) it->second.aliases.push_back(std::move(a));
    return 0;
}

static WINAPI HRESULT_W705 tt_AddPackageNameAliasesByPackageFullName(const WCHAR *pkgFullName, UINT32 count, const WCHAR *const *aliases)
{
    std::u16string fn;
    if (!am_read_wstr(pkgFullName, fn) || fn.empty()) return (HRESULT_W705)0x80070057;
    if (count && !tt_probe_read_array(aliases, count, sizeof(WCHAR *)))
        return (HRESULT_W705)0x80070057;
    return 0;
}

struct FindPackageDependencyCriteria_ { void *User; BOOL ScopeIsSystem; const WCHAR *PackageFamilyName; };
static_assert(sizeof(FindPackageDependencyCriteria_) == (TT_64 ? 24 : 12), "FindPackageDependencyCriteria size");
static WINAPI HRESULT_W705 tt_FindPackageDependency(const FindPackageDependencyCriteria_ *criteria, UINT32 *count, WCHAR ***depIds)
{
    if (!count || !tt_mem_writable(count, sizeof(UINT32))) return (HRESULT_W705)0x80070057;
    *count = 0;
    if (!depIds || !tt_mem_writable(depIds, sizeof(WCHAR **))) return (HRESULT_W705)0x80070057;
    *depIds = nullptr;
    return criteria && tt_mem_readable(criteria, sizeof(*criteria)) ? 0 : (HRESULT_W705)0x80070057;
}

static WINAPI HRESULT_W705 tt_GetPackageDependencyInformation(const WCHAR *depId, void **user, WCHAR **pkgFamilyName, ULONG64 *minVer,
                                                               DWORD *archs, DWORD *lifetimeKind, WCHAR **lifetimeArtifact,
                                                               DWORD *options, ULONG64 *time /* FILETIME */)
{
    auto clear = [](auto *p) {
        if (p && !tt_mem_writable(p, sizeof(*p))) return false;
        if (p) memset(p, 0, sizeof(*p));
        return true;
    };
    if (!clear(user) || !clear(pkgFamilyName) || !clear(minVer) || !clear(archs) || !clear(lifetimeKind) ||
        !clear(lifetimeArtifact) || !clear(options) || !clear(time)) return (HRESULT_W705)0x80070057;
    std::u16string id;
    if (!am_read_wstr(depId, id) || id.empty()) return (HRESULT_W705)0x80070057;
    return (HRESULT_W705)0x80070490;
}

static WINAPI HRESULT_W705 tt_GetProcessesUsingPackageDependency(const WCHAR *depId, const void *user, BOOL scopeIsSystem,
                                                                 UINT32 *count, DWORD **pids)
{
    (void)user; (void)scopeIsSystem;
    if (!count || !tt_mem_writable(count, sizeof(UINT32))) return (HRESULT_W705)0x80070057;
    *count = 0;
    if (!pids || !tt_mem_writable(pids, sizeof(DWORD *))) return (HRESULT_W705)0x80070057;
    *pids = nullptr;
    std::u16string id;
    if (!am_read_wstr(depId, id) || id.empty()) return (HRESULT_W705)0x80070057;
    return 0;
}

/* ---- 2. ANSI AppModel & Verify APIs (16) ---- */
static WINAPI LONG tt_VerifyPackageName(const WCHAR *name)
{
    std::u16string w;
    if (!am_read_wstr(name, w, PKG_NAME_MAX_KB2 + 1) || !validate_pkg_name(w)) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_VerifyPackageNameA(const char *name)
{
    std::string s;
    if (!am_read_astr(name, s, PKG_NAME_MAX_KB2 + 1) || !validate_pkg_name(am_ascii_to_u16(s))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_VerifyPackagePublisher(const WCHAR *pub, DWORD flags)
{
    (void)flags;
    std::u16string w;
    if (!am_read_wstr(pub, w) || w.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_VerifyPackagePublisherA(const char *pub, DWORD flags)
{
    (void)flags;
    std::string s;
    if (!am_read_astr(pub, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_VerifyPackageFamilyNameA(const char *pfn)
{
    std::string s;
    if (!am_read_astr(pfn, s, PKG_FAM_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    std::u16string n, p;
    return parse_family_name(am_ascii_to_u16(s), n, p) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_VerifyPackageFullNameA(const char *pfn)
{
    std::string s;
    if (!am_read_astr(pfn, s, PKG_FULL_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    ParsedFullName parsed;
    return parse_full_name(am_ascii_to_u16(s), parsed) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_VerifyPackageRelativeApplicationIdA(const char *praid)
{
    std::string s;
    if (!am_read_astr(praid, s, PKG_PRAID_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    return validate_praid(am_ascii_to_u16(s)) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_VerifyApplicationUserModelIdA(const char *aumid)
{
    std::string s;
    if (!am_read_astr(aumid, s, PKG_AUMID_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    std::u16string pfn, praid;
    return parse_aumid(am_ascii_to_u16(s), pfn, praid) ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}

static WINAPI LONG tt_FormatApplicationUserModelIdA(const char *pfn, const char *praid, UINT32 *pLen, char *out)
{
    if (!pLen) return ERROR_INVALID_PARAMETER;
    std::string f, a;
    if (!am_read_astr(pfn, f, PKG_FAM_MAX_KB2 + 1) || !am_read_astr(praid, a, PKG_PRAID_MAX_KB2 + 1))
        return ERROR_INVALID_PARAMETER;
    std::u16string n, p;
    if (!parse_family_name(am_ascii_to_u16(f), n, p) || !validate_praid(am_ascii_to_u16(a)))
        return ERROR_INVALID_PARAMETER;
    return am_write_astr(f + "!" + a, pLen, out);
}

static WINAPI LONG tt_ParseApplicationUserModelIdA(const char *aumid, UINT32 *pfnLen, char *pfnOut, UINT32 *praidLen, char *praidOut)
{
    if (!pfnLen || !praidLen) return ERROR_INVALID_PARAMETER;
    UINT32 have_pfn = 0, have_praid = 0;
    if (!tt_mem_writable(pfnLen, sizeof(UINT32)) || !tt_mem_writable(praidLen, sizeof(UINT32)) ||
        !tt_peek_copy(&have_pfn, pfnLen, sizeof(have_pfn)) ||
        !tt_peek_copy(&have_praid, praidLen, sizeof(have_praid)))
        return ERROR_NOACCESS;
    if ((!pfnOut && have_pfn > 0) || (!praidOut && have_praid > 0)) return ERROR_INVALID_PARAMETER;
    std::string s;
    if (!am_read_astr(aumid, s, PKG_AUMID_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    std::u16string pfn_u16, praid_u16;
    if (!parse_aumid(am_ascii_to_u16(s), pfn_u16, praid_u16)) return ERROR_INVALID_PARAMETER;
    std::string pfn = am_u16_to_ascii(pfn_u16), praid = am_u16_to_ascii(praid_u16);
    UINT32 need_pfn = (UINT32)pfn.size() + 1, need_praid = (UINT32)praid.size() + 1;
    if (!tt_poke_copy(pfnLen, &need_pfn, sizeof(need_pfn)) ||
        !tt_poke_copy(praidLen, &need_praid, sizeof(need_praid)))
        return ERROR_NOACCESS;
    if (!pfnOut || have_pfn < need_pfn || !praidOut || have_praid < need_praid)
        return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(pfnOut, need_pfn) || !tt_mem_writable(praidOut, need_praid) ||
        !tt_poke_copy(pfnOut, pfn.c_str(), need_pfn) || !tt_poke_copy(praidOut, praid.c_str(), need_praid))
        return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_PackageFamilyNameFromFullNameA(const char *fullName, UINT32 *pLen, char *out)
{
    if (!pLen) return ERROR_INVALID_PARAMETER;
    std::string s;
    if (!am_read_astr(fullName, s, PKG_FULL_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    ParsedFullName parsed;
    if (!parse_full_name(am_ascii_to_u16(s), parsed)) return ERROR_INVALID_PARAMETER;
    return am_write_astr(am_u16_to_ascii(parsed.family_name()), pLen, out);
}

static WINAPI LONG tt_PackageNameAndPublisherIdFromFamilyNameA(const char *pfn, UINT32 *nameLen, char *nameOut,
                                                              UINT32 *pubLen, char *pubOut)
{
    if (!nameLen || !pubLen) return ERROR_INVALID_PARAMETER;
    UINT32 have_name = 0, have_pub = 0;
    if (!tt_mem_writable(nameLen, sizeof(UINT32)) || !tt_mem_writable(pubLen, sizeof(UINT32)) ||
        !tt_peek_copy(&have_name, nameLen, sizeof(have_name)) ||
        !tt_peek_copy(&have_pub, pubLen, sizeof(have_pub)))
        return ERROR_NOACCESS;
    if ((!nameOut && have_name > 0) || (!pubOut && have_pub > 0)) return ERROR_INVALID_PARAMETER;
    std::string s;
    if (!am_read_astr(pfn, s, PKG_FAM_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    std::u16string name_u16, pid_u16;
    if (!parse_family_name(am_ascii_to_u16(s), name_u16, pid_u16)) return ERROR_INVALID_PARAMETER;
    std::string name = am_u16_to_ascii(name_u16), pid = am_u16_to_ascii(pid_u16);
    UINT32 need_name = (UINT32)name.size() + 1, need_pub = (UINT32)pid.size() + 1;
    if (!tt_poke_copy(nameLen, &need_name, sizeof(need_name)) ||
        !tt_poke_copy(pubLen, &need_pub, sizeof(need_pub)))
        return ERROR_NOACCESS;
    if (!nameOut || have_name < need_name || !pubOut || have_pub < need_pub)
        return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(nameOut, need_name) || !tt_mem_writable(pubOut, need_pub) ||
        !tt_poke_copy(nameOut, name.c_str(), need_name) || !tt_poke_copy(pubOut, pid.c_str(), need_pub))
        return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_VerifyPackageIdA(const void *pkgId)
{
    PACKAGE_ID_A_KB2 id{};
    std::u16string name_u16, rid_u16, pid_u16;
    LONG err = ERROR_SUCCESS;
    return am_parse_pkg_id_a(pkgId, id, name_u16, rid_u16, pid_u16, true, &err) ? ERROR_SUCCESS : err;
}

static WINAPI LONG tt_PackageIdFromFullNameA(const char *fullName, UINT32 flags, UINT32 *bufLen, BYTE *buf)
{
    (void)flags;
    if (!bufLen) return ERROR_INVALID_PARAMETER;
    UINT32 cap = 0;
    if (!tt_mem_writable(bufLen, sizeof(UINT32)) || !tt_peek_copy(&cap, bufLen, sizeof(cap))) return ERROR_NOACCESS;
    if (!buf && cap > 0) return ERROR_INVALID_PARAMETER;
    std::string s;
    if (!am_read_astr(fullName, s, PKG_FULL_MAX_KB2 + 1)) return ERROR_INVALID_PARAMETER;
    ParsedFullName parsed;
    if (!parse_full_name(am_ascii_to_u16(s), parsed)) return ERROR_INVALID_PARAMETER;
    std::string nm = am_u16_to_ascii(parsed.name);
    std::string rid = am_u16_to_ascii(parsed.resource_id);
    std::string pid = am_u16_to_ascii(parsed.publisher_id);
    UINT32 need = (UINT32)(sizeof(PACKAGE_ID_A_KB2) + nm.size() + 1 + rid.size() + 1 + pid.size() + 1);
    if (!tt_poke_copy(bufLen, &need, sizeof(need))) return ERROR_NOACCESS;
    if (!buf || cap < need) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(buf, need)) return ERROR_NOACCESS;
    PACKAGE_ID_A_KB2 id{};
    id.processorArchitecture = parsed.arch;
    id.version.Major = parsed.major;
    id.version.Minor = parsed.minor;
    id.version.Build = parsed.build;
    id.version.Revision = parsed.revision;
    char *dst = (char *)(buf + sizeof(PACKAGE_ID_A_KB2));
    id.name = dst;
    if (!tt_poke_copy(dst, nm.c_str(), nm.size() + 1)) return ERROR_NOACCESS;
    dst += nm.size() + 1;
    id.resourceId = dst;
    if (!tt_poke_copy(dst, rid.c_str(), rid.size() + 1)) return ERROR_NOACCESS;
    dst += rid.size() + 1;
    id.publisherId = dst;
    if (!tt_poke_copy(dst, pid.c_str(), pid.size() + 1)) return ERROR_NOACCESS;
    if (!tt_poke_copy(buf, &id, sizeof(id))) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

static WINAPI LONG tt_PackageFamilyNameFromIdA(const void *pkgId, UINT32 *pLen, char *out)
{
    if (!pLen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(pLen, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!out && *pLen > 0) return ERROR_INVALID_PARAMETER;
    PACKAGE_ID_A_KB2 id{};
    std::u16string name_u16, rid_u16, pid_u16;
    LONG err = ERROR_SUCCESS;
    if (!am_parse_pkg_id_a(pkgId, id, name_u16, rid_u16, pid_u16, false, &err)) return err;
    std::string fam = am_u16_to_ascii(name_u16) + "_" + am_u16_to_ascii(pid_u16);
    return am_write_astr(fam, pLen, out);
}

static WINAPI LONG tt_PackageFullNameFromIdA(const void *pkgId, UINT32 *pLen, char *out)
{
    if (!pLen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(pLen, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!out && *pLen > 0) return ERROR_INVALID_PARAMETER;
    PACKAGE_ID_A_KB2 id{};
    std::u16string name_u16, rid_u16, pid_u16;
    LONG err = ERROR_SUCCESS;
    if (!am_parse_pkg_id_a(pkgId, id, name_u16, rid_u16, pid_u16, true, &err)) return err;
    const char16_t *arch_w = arch_to_name(id.processorArchitecture);
    if (!arch_w) return ERROR_INVALID_PARAMETER;
    char ver[32];
    snprintf(ver, sizeof ver, "%u.%u.%u.%u",
             id.version.Major, id.version.Minor, id.version.Build, id.version.Revision);
    std::string full = am_u16_to_ascii(name_u16) + "_" + ver + "_" +
                       am_u16_to_ascii(arch_w) + "_" + am_u16_to_ascii(rid_u16) + "_" +
                       am_u16_to_ascii(pid_u16);
    return am_write_astr(full, pLen, out);
}

/* ---- 3. Package Info2/3, StatusForUserSid, Globalization, MSIX, Extension, Protocol, PSM (46) ---- */
static WINAPI LONG tt_GetCurrentPackagePath2(DWORD pathType, UINT32 *pLen, WCHAR *path)
{
    if (!pLen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(pLen, sizeof(UINT32))) return ERROR_NOACCESS;
    if ((!path && *pLen > 0) || pathType > 4u) return ERROR_INVALID_PARAMETER;
    return ERR_APPMODEL_NO_PKG;
}
static WINAPI LONG tt_GetCurrentPackageInfo2(UINT32 flags, DWORD pathType, UINT32 *bufLen, BYTE *buf, UINT32 *count)
{
    (void)flags;
    if (!bufLen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufLen, sizeof(UINT32))) return ERROR_NOACCESS;
    if (count && !tt_mem_writable(count, sizeof(UINT32))) return ERROR_NOACCESS;
    if ((!buf && *bufLen > 0) || pathType > 4u) return ERROR_INVALID_PARAMETER;
    return ERR_APPMODEL_NO_PKG;
}
static WINAPI LONG tt_GetCurrentPackageInfo3(UINT32 flags, DWORD infoType, UINT32 *bufLen, void *buf, UINT32 *count)
{
    (void)flags; (void)infoType;
    if (!bufLen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufLen, sizeof(UINT32))) return ERROR_NOACCESS;
    if (count && !tt_mem_writable(count, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!buf && *bufLen > 0) return ERROR_INVALID_PARAMETER;
    return ERR_APPMODEL_NO_PKG;
}
static WINAPI LONG tt_GetCurrentPackageInfo_PackageNameAliases(UINT32 flags, UINT32 *bufLen, BYTE *buf, UINT32 *count)
{
    (void)flags;
    if (!bufLen) return ERROR_INVALID_PARAMETER;
    if (!tt_mem_writable(bufLen, sizeof(UINT32))) return ERROR_NOACCESS;
    if (count && !tt_mem_writable(count, sizeof(UINT32))) return ERROR_NOACCESS;
    if (!buf && *bufLen > 0) return ERROR_INVALID_PARAMETER;
    return ERR_APPMODEL_NO_PKG;
}
static WINAPI LONG tt_GetPackageInfo2(HANDLE pkgRef, UINT32 flags, DWORD pathType, UINT32 *bufLen, BYTE *buf, UINT32 *count)
{
    (void)pathType;
    return tt_GetPackageInfo(pkgRef, flags, bufLen, buf, count);
}
static WINAPI LONG tt_GetPackageInfo3(HANDLE pkgRef, UINT32 flags, DWORD infoType, UINT32 *bufLen, void *buf, UINT32 *count)
{
    (void)infoType;
    return tt_GetPackageInfo(pkgRef, flags, bufLen, (BYTE *)buf, count);
}
static WINAPI LONG tt_GetPackagePathByFullName2(const WCHAR *fullName, DWORD pathType, UINT32 *pLen, WCHAR *path)
{
    (void)pathType;
    static void *s_;
    auto fn = (LONG (WINAPI *)(const WCHAR *, UINT32 *, WCHAR *))tt_cached_builtin(&s_, "kernelbase", "GetPackagePathByFullName");
    return fn ? fn(fullName, pLen, path) : ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_GetStagedPackagePathByFullName2(const WCHAR *fullName, DWORD pathType, UINT32 *pLen, WCHAR *path)
{
    (void)pathType;
    return tt_GetStagedPackagePathByFullName(fullName, pLen, path);
}
static WINAPI LONG tt_OpenPackageInfoByFullNameForMachine(const WCHAR *fullName, UINT32 reserved, HANDLE *refOut)
{
    return tt_OpenPackageInfoByFullName(fullName, reserved, refOut);
}
static WINAPI LONG tt_RefreshPackageInfo(HANDLE pkgRef)
{
    return pkgRef ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
}
static WINAPI LONG tt_GetPackageNameAliasesByPackageFullName(const WCHAR *fullName, UINT32 *bufLen, BYTE *buf)
{
    if (bufLen && tt_mem_writable(bufLen, sizeof(UINT32))) *bufLen = 0;
    (void)buf;
    std::u16string s;
    if (!am_read_wstr(fullName, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_GetPackageStatusForUserSid(const void *sid, const WCHAR *fullName, UINT32 *status)
{
    return tt_GetPackageStatusForUser((void *)sid, fullName, status);
}
static WINAPI LONG tt_GetEffectivePackageStatusForUserSid(const void *sid, const WCHAR *fullName, UINT32 *status)
{
    return tt_GetEffectivePackageStatusForUser((void *)sid, fullName, status);
}
static WINAPI LONG tt_UpdatePackageStatusForUserSid(const void *sid, const WCHAR *fullName, UINT32 status, UINT32 statusMask)
{
    return tt_UpdatePackageStatusForUser((void *)sid, fullName, status, statusMask);
}
static WINAPI LONG tt_GetCurrentPackageGlobalizationContext(DWORD idx, DWORD flags, void **ctxOut)
{
    (void)idx; (void)flags;
    if (ctxOut && tt_mem_writable(ctxOut, sizeof(void *))) *ctxOut = nullptr;
    return ERR_APPMODEL_NO_PKG;
}
static WINAPI LONG tt_GetPackageGlobalizationContext(HANDLE pkgRef, DWORD idx, DWORD flags, void **ctxOut)
{
    (void)pkgRef; (void)idx; (void)flags;
    if (ctxOut && tt_mem_writable(ctxOut, sizeof(void *))) *ctxOut = nullptr;
    return ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_GetPackageGlobalizationProperty(void *ctx, DWORD propId, UINT32 *bufLen, void *buf)
{
    (void)ctx; (void)propId; (void)buf;
    if (bufLen && tt_mem_writable(bufLen, sizeof(UINT32))) *bufLen = 0;
    return ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_GetPackageFamilyNameFromFilePath(const WCHAR *path, UINT32 *pLen, WCHAR *out)
{
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)out;
    std::u16string s;
    if (!am_read_wstr(path, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERR_APPMODEL_NO_PKG;
}
static WINAPI LONG tt_GetPackageFamilyNameFromProgId(const WCHAR *progId, UINT32 *pLen, WCHAR *out)
{
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)out;
    std::u16string s;
    if (!am_read_wstr(progId, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_AM;
}
static WINAPI HRESULT_W705 tt_GetPackagedDataForFile(const WCHAR *path, DWORD flags, void **dataOut, void *reserved)
{
    (void)flags; (void)reserved;
    if (!dataOut || !tt_mem_writable(dataOut, sizeof(void *))) return (HRESULT_W705)0x80070057;
    *dataOut = nullptr;
    std::u16string s;
    if (!am_read_wstr(path, s) || s.empty()) return (HRESULT_W705)0x80070057;
    return (HRESULT_W705)0x80073D54; /* APPMODEL_ERROR_NO_PACKAGE */
}
static WINAPI void tt_ReleasePackagedDataForFile(void *data) { (void)data; }
static WINAPI HRESULT_W705 tt_CheckIsMSIXPackage(const WCHAR *fullName, BOOL *isMsix)
{
    if (!isMsix || !tt_mem_writable(isMsix, sizeof(BOOL))) return (HRESULT_W705)0x80070057;
    *isMsix = FALSE;
    std::u16string s;
    if (!am_read_wstr(fullName, s) || s.empty()) return (HRESULT_W705)0x80070057;
    return 0;
}
static WINAPI HRESULT_W705 tt_MsixIsSystemPackageByAppUserModelId(const WCHAR *aumid, BOOL *isSys, void *reserved)
{
    (void)reserved;
    if (!isSys || !tt_mem_writable(isSys, sizeof(BOOL))) return (HRESULT_W705)0x80070057;
    *isSys = FALSE;
    std::u16string s;
    if (!am_read_wstr(aumid, s) || s.empty()) return (HRESULT_W705)0x80070057;
    return 0;
}
static WINAPI HRESULT_W705 tt_MsixIsSystemPackageByPackageFullName(const WCHAR *fullName, BOOL *isSys)
{
    if (!isSys || !tt_mem_writable(isSys, sizeof(BOOL))) return (HRESULT_W705)0x80070057;
    *isSys = FALSE;
    std::u16string s;
    if (!am_read_wstr(fullName, s) || s.empty()) return (HRESULT_W705)0x80070057;
    return 0;
}
static WINAPI HRESULT_W705 tt_AppXCheckPplSupport(const WCHAR *fullName, BOOL *supported)
{
    (void)fullName;
    if (!supported || !tt_mem_writable(supported, sizeof(BOOL))) return (HRESULT_W705)0x80070057;
    *supported = FALSE;
    return 0;
}
static WINAPI LONG tt_GetSecureSystemAppDataFolder(const WCHAR *pfn, UINT32 *pLen, WCHAR *out)
{
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)pfn; (void)out;
    return ERR_APPMODEL_NO_PKG;
}
static WINAPI BOOL tt_IsMrtResourceRedirectionEnabled(void *arg1, void *arg2) { (void)arg1; (void)arg2; return FALSE; }
static WINAPI HRESULT_W705 tt_IsOnDemandRegistrationSupportedForExtensionCategory(const WCHAR *cat, BOOL *supported)
{
    (void)cat;
    if (!supported || !tt_mem_writable(supported, sizeof(BOOL))) return (HRESULT_W705)0x80070057;
    *supported = FALSE;
    return 0;
}
static WINAPI LONG tt_PackageIsEffectiveSupportedUsersMultiple(const WCHAR *fullName, BOOL *isMulti)
{
    if (!isMulti || !tt_mem_writable(isMulti, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    *isMulti = FALSE;
    std::u16string s;
    if (!am_read_wstr(fullName, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_PackagePublisherAddUserIfNecessary(const WCHAR *pub, HANDLE user, DWORD flags)
{
    (void)user; (void)flags;
    std::u16string s;
    if (!am_read_wstr(pub, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_PackagePublisherIdFromPublisher(const WCHAR *pub, UINT32 *pLen, WCHAR *out)
{
    std::u16string s;
    if (!am_read_wstr(pub, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    if (!pLen) return ERROR_INVALID_PARAMETER;
    UINT32 cap = 0;
    if (!tt_mem_writable(pLen, sizeof(UINT32)) || !tt_peek_copy(&cap, pLen, sizeof(cap))) return ERROR_NOACCESS;
    if (!out && cap) return ERROR_INVALID_PARAMETER;
    constexpr UINT32 need = PKG_PUBID_LEN_KB2 + 1u;
    if (!tt_poke_copy(pLen, &need, sizeof(need))) return ERROR_NOACCESS;
    if (!out || cap < need) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(out, need * sizeof(WCHAR))) return ERROR_NOACCESS;
    std::u16string pid;
    if (!compute_publisher_id(s, pid)) return ERROR_NOT_ENOUGH_MEMORY;
    if (!tt_poke_copy(out, pid.c_str(), need * sizeof(WCHAR))) return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_PublisherFromPackageFullName(const WCHAR *fullName, UINT32 *pLen, WCHAR *out)
{
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)out;
    std::u16string s;
    if (!am_read_wstr(fullName, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_AM;
}
static WINAPI NTSTATUS tt_PsmGetAumidFromKey(const WCHAR *key, WCHAR *buf, ULONG *pcch)
{
    if (!pcch || !tt_mem_writable(pcch, sizeof(ULONG))) return (NTSTATUS)0xC000000D;
    *pcch = 0; (void)buf;
    std::u16string s;
    if (!am_read_wstr(key, s) || s.empty()) return (NTSTATUS)0xC000000D;
    return (NTSTATUS)0xC0000225;
}
static WINAPI NTSTATUS tt_PsmGetDynamicIdFromKey(const WCHAR *key, void *guidOut)
{
    if (!guidOut || !tt_poke_zero(guidOut, 16)) return (NTSTATUS)0xC000000D;
    std::u16string s;
    if (!am_read_wstr(key, s) || s.empty()) return (NTSTATUS)0xC000000D;
    return (NTSTATUS)0xC0000225;
}

/* ---- Extension & Protocol registration (12) ---- */
static WINAPI LONG tt_AddExtensionProgId(const WCHAR *progId, const WCHAR *extCat, const WCHAR *aumid, DWORD flags)
{
    (void)flags;
    std::u16string a, b, c;
    if (!am_read_wstr(progId, a) || !am_read_wstr(extCat, b) || !am_read_wstr(aumid, c))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_RemoveExtensionProgIds(const WCHAR *extCat)
{
    std::u16string a;
    if (!am_read_wstr(extCat, a)) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_ExtensionProgIdExists(const WCHAR *progId, BOOL *exists, DWORD flags)
{
    (void)flags;
    if (!exists || !tt_mem_writable(exists, sizeof(BOOL))) return ERROR_INVALID_PARAMETER;
    *exists = FALSE;
    std::u16string a;
    if (!am_read_wstr(progId, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_EnumerateExtensionNames(const WCHAR *extCat, UINT32 *count, WCHAR ***names,
                                              void *reserved1, void *reserved2, void *reserved3)
{
    (void)reserved1; (void)reserved2; (void)reserved3;
    if (count && tt_mem_writable(count, sizeof(UINT32))) *count = 0;
    if (names && tt_mem_writable(names, sizeof(WCHAR **))) *names = nullptr;
    std::u16string a;
    if (!am_read_wstr(extCat, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_GetExtensionProgIds(const WCHAR *extCat, UINT32 *count, WCHAR ***progIds,
                                          void *reserved1, void *reserved2)
{
    (void)reserved1; (void)reserved2;
    if (count && tt_mem_writable(count, sizeof(UINT32))) *count = 0;
    if (progIds && tt_mem_writable(progIds, sizeof(WCHAR **))) *progIds = nullptr;
    std::u16string a;
    if (!am_read_wstr(extCat, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_GetExtensionApplicationUserModelId(const WCHAR *extCat, const WCHAR *extName,
                                                         UINT32 *pLen, WCHAR *out, void *reserved)
{
    (void)reserved;
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)out;
    std::u16string a, b;
    if (!am_read_wstr(extCat, a) || !am_read_wstr(extName, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_GetExtensionProperty(const WCHAR *extCat, const WCHAR *extName, const WCHAR *prop,
                                           UINT32 *pLen, WCHAR *out, void *reserved1, void *reserved2)
{
    (void)reserved1; (void)reserved2;
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)out;
    std::u16string a, b, c;
    if (!am_read_wstr(extCat, a) || !am_read_wstr(extName, b) || !am_read_wstr(prop, c))
        return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_GetExtensionProperty2(const WCHAR *extCat, const WCHAR *extName, const WCHAR *prop,
                                            DWORD flags, UINT32 *pLen, WCHAR *out,
                                            void *reserved1, void *reserved2)
{
    (void)flags;
    return tt_GetExtensionProperty(extCat, extName, prop, pLen, out, reserved1, reserved2);
}
static WINAPI LONG tt_SetExtensionProperty(const WCHAR *extCat, const WCHAR *extName, const WCHAR *prop,
                                           const WCHAR *val, void *reserved1, void *reserved2)
{
    (void)reserved1; (void)reserved2;
    std::u16string a, b, c, d;
    if (!am_read_wstr(extCat, a) || !am_read_wstr(extName, b) || !am_read_wstr(prop, c) || !am_read_wstr(val, d))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_GetProtocolAumid(const WCHAR *scheme, UINT32 *pLen, WCHAR *out, void *reserved)
{
    (void)reserved;
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)out;
    std::u16string a;
    if (!am_read_wstr(scheme, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_GetProtocolProperty(const WCHAR *scheme, const WCHAR *prop, UINT32 *pLen, WCHAR *out,
                                          void *reserved1, void *reserved2)
{
    (void)reserved1; (void)reserved2;
    if (pLen && tt_mem_writable(pLen, sizeof(UINT32))) *pLen = 0;
    (void)out;
    std::u16string a, b;
    if (!am_read_wstr(scheme, a) || !am_read_wstr(prop, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NOT_FOUND_AM;
}
static WINAPI LONG tt_SetProtocolProperty(const WCHAR *scheme, const WCHAR *prop, const WCHAR *val,
                                          void *reserved1, void *reserved2)
{
    (void)reserved1; (void)reserved2;
    std::u16string a, b, c;
    if (!am_read_wstr(scheme, a) || !am_read_wstr(prop, b) || !am_read_wstr(val, c))
        return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

} // namespace

TT_EXPORTS("kernelbase", kernelbase_win26100_appmodel,
    TT_X(AddDependencyToProcessPackageGraph),
    TT_X(AddExtensionProgId),
    TT_X(AddPackageDependency),
    TT_X(AddPackageDependency2),
    TT_X(AddPackageNameAliasesByPackageDependency),
    TT_X(AddPackageNameAliasesByPackageFullName),
    TT_X(AppXCheckPplSupport),
    TT_X(CheckIsMSIXPackage),
    TT_X(DeletePackageDependency),
    TT_X(EnumerateExtensionNames),
    TT_X(ExtensionProgIdExists),
    TT_X(FindPackageDependency),
    TT_X(FormatApplicationUserModelIdA),
    TT_X(GetCurrentPackageGlobalizationContext),
    TT_X(GetCurrentPackageInfo2),
    TT_X(GetCurrentPackageInfo3),
    TT_X(GetCurrentPackageInfo_PackageNameAliases),
    TT_X(GetCurrentPackagePath2),
    TT_X(GetEffectivePackageStatusForUserSid),
    TT_X(GetExtensionApplicationUserModelId),
    TT_X(GetExtensionProgIds),
    TT_X(GetExtensionProperty),
    TT_X(GetExtensionProperty2),
    TT_X(GetIdForPackageDependencyContext),
    TT_X(GetPackageDependencyInformation),
    TT_X(GetPackageFamilyNameFromFilePath),
    TT_X(GetPackageFamilyNameFromProgId),
    TT_X(GetPackageGlobalizationContext),
    TT_X(GetPackageGlobalizationProperty),
    TT_X(GetPackageGraphRevisionId),
    TT_X(GetPackageInfo2),
    TT_X(GetPackageInfo3),
    TT_X(GetPackageNameAliasesByPackageFullName),
    TT_X(GetPackagePathByFullName2),
    TT_X(GetPackageStatusForUserSid),
    TT_X(GetPackagedDataForFile),
    TT_X(GetProcessesUsingPackageDependency),
    TT_X(GetProtocolAumid),
    TT_X(GetProtocolProperty),
    TT_X(GetResolvedPackageFullNameForPackageDependency),
    TT_X(GetResolvedPackageFullNameForPackageDependency2),
    TT_X(GetSecureSystemAppDataFolder),
    TT_X(GetStagedPackagePathByFullName2),
    TT_X(IsMrtResourceRedirectionEnabled),
    TT_X(IsOnDemandRegistrationSupportedForExtensionCategory),
    TT_X(MsixIsSystemPackageByAppUserModelId),
    TT_X(MsixIsSystemPackageByPackageFullName),
    TT_X(OpenPackageInfoByFullNameForMachine),
    TT_X(PackageFamilyNameFromFullNameA),
    TT_X(PackageFamilyNameFromIdA),
    TT_X(PackageFullNameFromIdA),
    TT_X(PackageIdFromFullNameA),
    TT_X(PackageIsEffectiveSupportedUsersMultiple),
    TT_X(PackageNameAndPublisherIdFromFamilyNameA),
    TT_X(PackagePublisherAddUserIfNecessary),
    TT_X(PackagePublisherIdFromPublisher),
    TT_X(ParseApplicationUserModelIdA),
    TT_X(PsmGetAumidFromKey),
    TT_X(PsmGetDynamicIdFromKey),
    TT_X(PublisherFromPackageFullName),
    TT_X(RefreshPackageInfo),
    TT_X(ReleasePackagedDataForFile),
    TT_X(RemoveExtensionProgIds),
    TT_X(RemovePackageDependency),
    TT_X(SetExtensionProperty),
    TT_X(SetProtocolProperty),
    TT_X(TryCreatePackageDependency),
    TT_X(TryCreatePackageDependency2),
    TT_X(UpdatePackageStatusForUserSid),
    TT_X(VerifyApplicationUserModelIdA),
    TT_X(VerifyPackageFamilyNameA),
    TT_X(VerifyPackageFullNameA),
    TT_X(VerifyPackageIdA),
    TT_X(VerifyPackageName),
    TT_X(VerifyPackageNameA),
    TT_X(VerifyPackagePublisher),
    TT_X(VerifyPackagePublisherA),
    TT_X(VerifyPackageRelativeApplicationIdA)
)
