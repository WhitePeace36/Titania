/*
 * AppModel package identity (kernelbase): package IDs, full and family names, package paths.
 *
 * Titania programs never run inside an MSIX package, so the "current package" functions answer
 * APPMODEL_ERROR_NO_PACKAGE. Name handling is exact, unlike Wine's: the publisher ID is computed
 * as Windows does (first 64 bits of SHA-256 over the UTF-16LE publisher, Crockford base32, 13
 * characters), and a full name keeps its empty resource ID ("Name_1.0.0.0_x64__8wekyb3d8bbwe").
 * Installed packages are looked up where Windows and Wine record them:
 * HKLM\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\
 * PackageRepository\Packages\<full name>, value "Path".
 */
#include "titania.h"
#include "util/ascii.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/handle_rights.h"
#include "util/reg_internal.h"
#include "util/reg_list.h"
#include <openssl/sha.h>
#include <string>
#include <vector>

namespace {

constexpr LONG APPMODEL_ERROR_NO_PACKAGE = 15700;
constexpr LONG APPMODEL_ERROR_NO_APPLICATION = 15703;
constexpr LONG ERROR_NOT_FOUND_ = 1168;
constexpr size_t PKG_NAME_MIN = 3, PKG_NAME_MAX = 50, RESOURCEID_MAX = 30, PUBLISHERID_LEN = 13, FULL_NAME_MAX = 127;

#pragma pack(push, 4)
struct PACKAGE_VERSION_ { USHORT Revision, Build, Minor, Major; };
struct PACKAGE_ID_ {
    UINT32 reserved;
    UINT32 processorArchitecture;
    PACKAGE_VERSION_ version;
    WCHAR *name, *publisher, *resourceId, *publisherId;
};
#pragma pack(pop)
static_assert(sizeof(PACKAGE_ID_) == (TT_64 ? 48 : 32), "PACKAGE_ID size");

bool is_crockford_b32(char16_t c)
{
    char16_t lo = (c >= u'A' && c <= u'Z') ? (char16_t)(c + (u'a' - u'A')) : c;
    if (lo >= u'0' && lo <= u'9') return true;
    return lo >= u'a' && lo <= u'z' && lo != u'i' && lo != u'l' && lo != u'o' && lo != u'u';
}

bool valid_pkg_name_u16(const std::u16string &s)
{
    if (s.size() < PKG_NAME_MIN || s.size() > PKG_NAME_MAX) return false;
    if (s.front() == u'.' || s.back() == u'.') return false;
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        bool ok = (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9') || c == u'.' || c == u'-';
        if (!ok) return false;
    }
    return true;
}

bool valid_res_id_u16(const std::u16string &s)
{
    if (s.size() > RESOURCEID_MAX) return false;
    if (s.empty()) return true;
    if (s.front() == u'.' || s.back() == u'.') return false;
    for (size_t i = 0; i < s.size(); i++) {
        char16_t c = s[i];
        bool ok = (c >= u'A' && c <= u'Z') || (c >= u'a' && c <= u'z') || (c >= u'0' && c <= u'9') || c == u'.' || c == u'-' || c == u'~';
        if (!ok) return false;
    }
    return true;
}

bool valid_pub_id_u16(const std::u16string &s)
{
    if (s.size() != PUBLISHERID_LEN) return false;
    for (char16_t c : s) if (!is_crockford_b32(c)) return false;
    return true;
}

const struct { UINT32 code; const char16_t *name; } arches[] = {
    { 0, u"x86" }, { 5, u"arm" }, { 9, u"x64" }, { 11, u"neutral" }, { 12, u"arm64" }, { 0xFFFF, u"unknown" },
};

size_t wlen(const WCHAR *s) { size_t n = 0; if (s) while (s[n]) n++; return n; }

const char16_t *arch_name(UINT32 code)
{
    for (auto &a : arches) if (a.code == code) return a.name;
    return nullptr;
}
bool arch_code(const WCHAR *s, size_t n, UINT32 *code)
{
    std::u16string_view sv(reinterpret_cast<const char16_t *>(s), n);
    for (auto &a : arches) {
        if (tt_u16_ieq(sv, a.name)) { *code = a.code; return true; }
    }
    return false;
}

/* Windows' publisher ID: SHA-256 of the publisher (UTF-16LE, no terminator), first 8 bytes read as a
 * big-endian bit string, padded with one zero bit to 65 bits, encoded 5 bits per character. */
void publisher_id(const WCHAR *publisher, char16_t out[PUBLISHERID_LEN + 1])
{
    static const char alphabet[] = "0123456789abcdefghjkmnpqrstvwxyz";
    uint8_t h[SHA256_DIGEST_LENGTH];
    SHA256((const uint8_t *)publisher, wlen(publisher) * sizeof(WCHAR), h);
    uint64_t bits = 0;
    for (int i = 0; i < 8; i++) bits = bits << 8 | h[i];
    for (size_t i = 0; i < PUBLISHERID_LEN; i++) {
        int shift = 64 - 5 * (int)(i + 1);          /* the last group borrows one zero bit */
        unsigned v = shift >= 0 ? (unsigned)(bits >> shift) & 31 : (unsigned)(bits << -shift) & 31;
        out[i] = (char16_t)alphabet[v];
    }
    out[PUBLISHERID_LEN] = 0;
}

/* name_version_arch_resource_publisherid; false for an invalid ID */
bool full_name_of(const PACKAGE_ID_ *id, std::u16string &out, bool family)
{
    if (!tt_probe_read_obj(id)) return false;
    PACKAGE_ID_ local{};
    if (!tt_peek_copy(&local, id, sizeof local)) return false;
    std::u16string name, pub, rid, pid_in;
    if (!tt_read_guest_wstr(local.name, name, PKG_NAME_MAX + 1) || !valid_pkg_name_u16(name)) return false;
    char16_t pid[PUBLISHERID_LEN + 1];
    if (local.publisherId) {
        if (!tt_read_guest_wstr(local.publisherId, pid_in, PUBLISHERID_LEN + 1) || !valid_pub_id_u16(pid_in)) return false;
    } else {
        if (!tt_read_guest_wstr(local.publisher, pub, 8192) || pub.empty()) return false;
        publisher_id((const WCHAR *)pub.c_str(), pid);
    }
    out.clear();
    out += name;
    out += u'_';
    if (!family) {
        const char16_t *arch = arch_name(local.processorArchitecture);
        if (!arch) return false;
        if (local.resourceId) {
            if (!tt_read_guest_wstr(local.resourceId, rid, RESOURCEID_MAX + 1) || !valid_res_id_u16(rid)) return false;
        }
        char v[32];
        snprintf(v, sizeof v, "%u.%u.%u.%u", local.version.Major, local.version.Minor, local.version.Build, local.version.Revision);
        for (const char *p = v; *p; p++) out += (char16_t)*p;
        out += u'_';
        out += arch;
        out += u'_';
        out += rid;
        out += u'_';
    }
    if (local.publisherId) out += pid_in; else out += pid;
    return true;
}

/* copy s with terminator into buf of *len characters; *len gets the needed size */
LONG give(const std::u16string &s, UINT32 *len, WCHAR *buf)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    UINT32 need = (UINT32)s.size() + 1;
    if (!buf && have) return ERROR_INVALID_PARAMETER;
    if (!tt_poke(len, need)) return ERROR_NOACCESS;
    if (!buf || have < need) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_probe_write_array(buf, need, sizeof(WCHAR)) ||
        !tt_poke_copy(buf, s.c_str(), (size_t)need * sizeof(WCHAR)))
        return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}

const char16_t packages_key[] =
    u"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages";

#define HKLM_ ((HANDLE)(ULONG_PTR)(LONG_PTR)(LONG)0x80000002)

/* the installed package's path from the package repository; false if it is not installed */
bool installed_path(const std::u16string &full, std::u16string &path)
{
    std::u16string sub = packages_key;
    sub += u'\\';
    sub += full;
    WCHAR buf[1024];
    DWORD n = sizeof buf;
    /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ; expansion is on by default */
    if (tt_reg_internal_get_value(HKLM_, sub.c_str(), u"Path", 0x2 | 0x4, nullptr, buf, &n) != ERROR_SUCCESS) return false;
    path.assign((const char16_t *)buf);
    return true;
}

bool valid_full_name(const WCHAR *s)
{
    size_t n = wlen(s), us = 0;
    if (!n || n > FULL_NAME_MAX) return false;
    for (size_t i = 0; i < n; i++) if (s[i] == '_') us++;
    return us == 4;
}

} // namespace

static WINAPI LONG tt_PackageFullNameFromId(const PACKAGE_ID_ *id, UINT32 *len, WCHAR *buf)
{
    if (!id || !len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    if (!buf && have) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!full_name_of(id, s, false)) return ERROR_INVALID_PARAMETER;
    return give(s, len, buf);
}
static WINAPI LONG tt_PackageFamilyNameFromId(const PACKAGE_ID_ *id, UINT32 *len, WCHAR *buf)
{
    if (!id || !len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    if (!buf && have) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!full_name_of(id, s, true)) return ERROR_INVALID_PARAMETER;
    return give(s, len, buf);
}
/* PACKAGE_ID followed by its strings in one buffer */
static WINAPI LONG tt_PackageIdFromFullName(const WCHAR *full, UINT32 flags, UINT32 *len, BYTE *buf)
{
    (void)flags;   /* PACKAGE_INFORMATION_BASIC/FULL: the publisher name is not recoverable either way */
    if (!full || !len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    if (!buf && have) return ERROR_INVALID_PARAMETER;
    std::u16string full_u16;
    if (!tt_read_guest_wstr(full, full_u16, FULL_NAME_MAX + 1)) return ERROR_INVALID_PARAMETER;
    if (!valid_full_name((const WCHAR *)full_u16.c_str())) return ERROR_INVALID_PARAMETER;
    const WCHAR *full_s = (const WCHAR *)full_u16.c_str();
    const WCHAR *f[5] = {}; size_t fl[5] = {}; int k = 0;
    f[0] = full_s;
    for (const WCHAR *p = full_s; *p; p++) if (*p == '_') { fl[k] = (size_t)(p - f[k]); f[++k] = p + 1; }
    fl[4] = wlen(f[4]);
    UINT32 arch;
    unsigned ver[4];
    std::u16string name_s((const char16_t *)f[0], fl[0]);
    std::u16string res_s((const char16_t *)f[3], fl[3]);
    std::u16string pid_s((const char16_t *)f[4], fl[4]);
    if (!valid_pkg_name_u16(name_s) || !valid_res_id_u16(res_s) || !valid_pub_id_u16(pid_s) || !arch_code(f[2], fl[2], &arch))
        return ERROR_INVALID_PARAMETER;
    {
        int part = 0; unsigned v = 0; bool digit = false;
        for (size_t i = 0; i <= fl[1]; i++) {
            WCHAR c = i < fl[1] ? f[1][i] : '.';
            if (c >= '0' && c <= '9') { v = v * 10 + (c - '0'); digit = true; if (v > 0xFFFF) return ERROR_INVALID_PARAMETER; }
            else if (c == '.' && digit && part < 4) { ver[part++] = v; v = 0; digit = false; }
            else return ERROR_INVALID_PARAMETER;
        }
        if (part != 4) return ERROR_INVALID_PARAMETER;
    }
    UINT32 need = (UINT32)(sizeof(PACKAGE_ID_) + (fl[0] + 1 + fl[3] + 1 + fl[4] + 1) * sizeof(WCHAR));
    if (!tt_peek_u32(len, &have) || !tt_poke(len, need)) return ERROR_NOACCESS;
    if (!buf || have < need) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_mem_writable(buf, need)) return ERROR_NOACCESS;
    PACKAGE_ID_ id = {};
    id.processorArchitecture = arch;
    id.version = { (USHORT)ver[3], (USHORT)ver[2], (USHORT)ver[1], (USHORT)ver[0] };
    WCHAR *w = (WCHAR *)(buf + sizeof(PACKAGE_ID_));
    auto put = [&](const std::u16string &src, WCHAR **dst) -> bool {
        WCHAR *s = w;
        if (!tt_poke_copy(w, src.c_str(), (src.size() + 1) * sizeof(WCHAR))) return false;
        w += src.size() + 1;
        *dst = s;
        return true;
    };
    if (!put(name_s, &id.name) || !put(res_s, &id.resourceId) || !put(pid_s, &id.publisherId) ||
        !tt_poke_copy(buf, &id, sizeof id))
        return ERROR_NOACCESS;
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_GetPackagePathByFullName(const WCHAR *full, UINT32 *len, WCHAR *path)
{
    if (!full || !len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    if (!path && have) return ERROR_INVALID_PARAMETER;
    std::u16string full_u16;
    if (!tt_read_guest_wstr(full, full_u16, FULL_NAME_MAX + 1) || !valid_full_name((const WCHAR *)full_u16.c_str()))
        return ERROR_INVALID_PARAMETER;
    std::u16string p;
    if (!installed_path(full_u16, p)) return ERROR_NOT_FOUND_;
    return give(p, len, path);
}
static WINAPI LONG tt_GetPackagePath(const PACKAGE_ID_ *id, UINT32 reserved, UINT32 *len, WCHAR *path)
{
    if (!id || reserved || !len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    if (!path && have) return ERROR_INVALID_PARAMETER;
    std::u16string full, p;
    if (!full_name_of(id, full, false)) return ERROR_INVALID_PARAMETER;
    if (!installed_path(full, p)) return ERROR_NOT_FOUND_;
    return give(p, len, path);
}
/* the installed packages of a family: names into one buffer, pointers into another */
static WINAPI LONG tt_GetPackagesByPackageFamily(const WCHAR *family, UINT32 *count, WCHAR **names, UINT32 *buflen, WCHAR *buf)
{
    if (!family || !count || !buflen) return ERROR_INVALID_PARAMETER;
    UINT32 have_count = 0, have_chars = 0;
    if (!tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(buflen, sizeof(*buflen)) ||
        !tt_peek_u32(count, &have_count) || !tt_peek_u32(buflen, &have_chars))
        return ERROR_NOACCESS;
    if ((!names && have_count) || (!buf && have_chars)) return ERROR_INVALID_PARAMETER;
    std::u16string fam_u16;
    if (!tt_read_guest_wstr(family, fam_u16, 128)) return ERROR_INVALID_PARAMETER;
    const WCHAR *fam = (const WCHAR *)fam_u16.c_str();
    size_t fn = fam_u16.size();
    const WCHAR *us = nullptr;
    for (size_t i = 0; i < fn; i++) if (fam[i] == '_') { if (us) return ERROR_INVALID_PARAMETER; us = fam + i; }
    if (!us || fn - (size_t)(us - fam) - 1 != PUBLISHERID_LEN) return ERROR_INVALID_PARAMETER;
    size_t name_len = (size_t)(us - fam);
    std::u16string fam_name(fam_u16, 0, name_len);
    std::u16string fam_pid(fam_u16, name_len + 1);
    if (!valid_pkg_name_u16(fam_name) || !valid_pub_id_u16(fam_pid)) return ERROR_INVALID_PARAMETER;
    std::vector<std::u16string> found, all;
    if (!tt_reg_internal_list_keys(HKLM_, packages_key, 0, all)) {
        for (const auto &full : all) {
            const WCHAR *k = (const WCHAR *)full.c_str();
            size_t n = full.size();
            if (!valid_full_name(k) || n < name_len + 4 + PUBLISHERID_LEN ||
                k[name_len] != '_' || k[n - PUBLISHERID_LEN - 1] != '_')
                continue;
            std::u16string_view full_sv(full);
            if (tt_u16_ieq(full_sv.substr(0, name_len), fam_name) &&
                tt_u16_ieq(full_sv.substr(n - PUBLISHERID_LEN), fam_pid))
                found.push_back(full);
        }
    }
    UINT32 chars = 0;
    for (auto &s : found) chars += (UINT32)s.size() + 1;
    if (!tt_peek_u32(count, &have_count) || !tt_peek_u32(buflen, &have_chars) ||
        !tt_poke(count, (UINT32)found.size()) || !tt_poke(buflen, chars))
        return ERROR_NOACCESS;
    if (found.empty()) return ERROR_SUCCESS;
    if (have_count < found.size() || have_chars < chars || !names || !buf) return ERROR_INSUFFICIENT_BUFFER;
    if (!tt_probe_write_array(names, found.size(), sizeof(WCHAR *)) || !tt_probe_write_array(buf, chars, sizeof(WCHAR)))
        return ERROR_NOACCESS;
    WCHAR *w = buf;
    for (size_t i = 0; i < found.size(); i++) {
        if (!tt_poke(names + i, w) || !tt_poke_copy(w, found[i].c_str(), (found[i].size() + 1) * sizeof(WCHAR)))
            return ERROR_NOACCESS;
        w += found[i].size() + 1;
    }
    return ERROR_SUCCESS;
}

static LONG current_no_pkg_check(UINT32 *len, const void *b, LONG no_pkg_err)
{
    if (!len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    if (!b && have) return ERROR_INVALID_PARAMETER;
    return no_pkg_err;
}

/* the process is never packaged */
static WINAPI LONG tt_GetCurrentPackageId(UINT32 *len, BYTE *b) { return current_no_pkg_check(len, b, APPMODEL_ERROR_NO_PACKAGE); }
static WINAPI LONG tt_GetCurrentPackageFullName(UINT32 *len, WCHAR *b) { return current_no_pkg_check(len, b, APPMODEL_ERROR_NO_PACKAGE); }
static WINAPI LONG tt_GetCurrentPackageFamilyName(UINT32 *len, WCHAR *b) { return current_no_pkg_check(len, b, APPMODEL_ERROR_NO_PACKAGE); }
/* no application identity either: an unpackaged process has no AppUserModelID */
static WINAPI LONG tt_GetCurrentApplicationUserModelId(UINT32 *len, WCHAR *b) { return current_no_pkg_check(len, b, APPMODEL_ERROR_NO_APPLICATION); }
static WINAPI LONG tt_GetCurrentPackagePath(UINT32 *len, WCHAR *b) { return current_no_pkg_check(len, b, APPMODEL_ERROR_NO_PACKAGE); }
static WINAPI LONG tt_GetCurrentPackageInfo(UINT32 flags, UINT32 *len, BYTE *b, UINT32 *count)
{
    (void)flags;
    if (count && !tt_mem_writable(count, sizeof(*count))) return ERROR_NOACCESS;
    return current_no_pkg_check(len, b, APPMODEL_ERROR_NO_PACKAGE);
}
static LONG check_process_handle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return 0;
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
    if (!o) return ERROR_INVALID_HANDLE;
    if (!tt_rights_any(rights, 0x1400u /* PROCESS_QUERY_INFORMATION | PROCESS_QUERY_LIMITED_INFORMATION */))
        return ERROR_ACCESS_DENIED;
    return 0;
}
static WINAPI LONG tt_GetPackageFullName(HANDLE process, UINT32 *len, WCHAR *b)
{
    if (!process || !len) return ERROR_INVALID_PARAMETER;
    UINT32 have = 0;
    if (!tt_mem_writable(len, sizeof(*len)) || !tt_peek_u32(len, &have)) return ERROR_NOACCESS;
    if (!b && have) return ERROR_INVALID_PARAMETER;
    if (LONG err = check_process_handle(process)) return err;
    return APPMODEL_ERROR_NO_PACKAGE;
}
static WINAPI LONG tt_GetPackageFamilyName(HANDLE process, UINT32 *len, WCHAR *b) { return tt_GetPackageFullName(process, len, b); }
static WINAPI HMODULE tt_LoadPackagedLibrary(const WCHAR *name, DWORD reserved)
{
    uint16_t ch = 0;
    tt_set_last_error(!name || reserved || !tt_peek_u16(name, &ch) || !ch ? ERROR_INVALID_PARAMETER : (DWORD)APPMODEL_ERROR_NO_PACKAGE);
    return nullptr;
}

TT_EXPORTS("kernelbase", appmodel,
    TT_X(PackageFullNameFromId), TT_X(PackageFamilyNameFromId), TT_X(PackageIdFromFullName), TT_X(GetPackagePathByFullName),
    TT_X(GetPackagePath), TT_X(GetPackagesByPackageFamily), TT_X(GetCurrentPackageId), TT_X(GetCurrentApplicationUserModelId), TT_X(GetCurrentPackageFullName),
    TT_X(GetCurrentPackageFamilyName), TT_X(GetCurrentPackagePath), TT_X(GetCurrentPackageInfo), TT_X(GetPackageFullName),
    TT_X(GetPackageFamilyName), TT_X(LoadPackagedLibrary))
