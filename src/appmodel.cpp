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
#include <openssl/sha.h>
#include <string>
#include <vector>

namespace {

constexpr LONG APPMODEL_ERROR_NO_PACKAGE = 15700;
constexpr LONG APPMODEL_ERROR_NO_APPLICATION = 15703;
constexpr LONG ERROR_NOT_FOUND_ = 1168;
constexpr size_t PKG_NAME_MIN = 3, PKG_NAME_MAX = 50, RESOURCEID_MAX = 30, PUBLISHERID_LEN = 13, FULL_NAME_MAX = 127;

struct PACKAGE_VERSION_ { USHORT Revision, Build, Minor, Major; };
struct PACKAGE_ID_ {
    UINT32 reserved;
    UINT32 processorArchitecture;
    PACKAGE_VERSION_ version;
    WCHAR *name, *publisher, *resourceId, *publisherId;
};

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
    for (auto &a : arches) {
        size_t l = 0; while (a.name[l]) l++;
        if (l != n) continue;
        bool eq = true;
        for (size_t i = 0; i < n && eq; i++) eq = (s[i] | 0x20) == a.name[i];
        if (eq) { *code = a.code; return true; }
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

void append(std::u16string &s, const WCHAR *w) { if (w) s.append((const char16_t *)w, wlen(w)); }

/* name_version_arch_resource_publisherid; false for an invalid ID */
bool full_name_of(const PACKAGE_ID_ *id, std::u16string &out, bool family)
{
    size_t n = wlen(id->name);
    if (n < PKG_NAME_MIN || n > PKG_NAME_MAX) return false;
    char16_t pid[PUBLISHERID_LEN + 1];
    if (id->publisherId) {
        if (wlen(id->publisherId) != PUBLISHERID_LEN) return false;
    } else {
        if (!id->publisher || !id->publisher[0]) return false;
        publisher_id(id->publisher, pid);
    }
    out.clear();
    append(out, id->name);
    out += u'_';
    if (!family) {
        const char16_t *arch = arch_name(id->processorArchitecture);
        if (!arch) return false;
        if (id->resourceId && wlen(id->resourceId) > RESOURCEID_MAX) return false;
        char v[32];
        snprintf(v, sizeof v, "%u.%u.%u.%u", id->version.Major, id->version.Minor, id->version.Build, id->version.Revision);
        for (const char *p = v; *p; p++) out += (char16_t)*p;
        out += u'_';
        out += arch;
        out += u'_';
        append(out, id->resourceId);
        out += u'_';
    }
    if (id->publisherId) append(out, id->publisherId); else out += pid;
    return true;
}

/* copy s with terminator into buf of *len characters; *len gets the needed size */
LONG give(const std::u16string &s, UINT32 *len, WCHAR *buf)
{
    UINT32 need = (UINT32)s.size() + 1, have = *len;
    *len = need;
    if (!buf || have < need) return ERROR_INSUFFICIENT_BUFFER;
    memcpy(buf, s.c_str(), need * sizeof(WCHAR));
    return ERROR_SUCCESS;
}

const char16_t packages_key[] =
    u"Software\\Classes\\Local Settings\\Software\\Microsoft\\Windows\\CurrentVersion\\AppModel\\PackageRepository\\Packages";

typedef LONG (WINAPI *RegGetValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *RegEnumKeyExW_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);
#define HKLM_ ((HANDLE)(ULONG_PTR)(LONG_PTR)(LONG)0x80000002)

/* the installed package's path from the package repository; false if it is not installed */
bool installed_path(const std::u16string &full, std::u16string &path)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    auto get = (RegGetValueW_t)tt_builtin_lookup("advapi32", "RegGetValueW");
    std::u16string sub = packages_key;
    sub += u'\\';
    sub += full;
    WCHAR buf[1024];
    DWORD n = sizeof buf;
    /* RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ; expansion is on by default */
    if (!get || get(HKLM_, (const WCHAR *)sub.c_str(), (const WCHAR *)u"Path", 0x2 | 0x4, nullptr, buf, &n) != ERROR_SUCCESS) return false;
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
    if (!id || !len || (!buf && *len)) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!full_name_of(id, s, false)) return ERROR_INVALID_PARAMETER;
    return give(s, len, buf);
}
static WINAPI LONG tt_PackageFamilyNameFromId(const PACKAGE_ID_ *id, UINT32 *len, WCHAR *buf)
{
    if (!id || !len || (!buf && *len)) return ERROR_INVALID_PARAMETER;
    std::u16string s;
    if (!full_name_of(id, s, true)) return ERROR_INVALID_PARAMETER;
    return give(s, len, buf);
}
/* PACKAGE_ID followed by its strings in one buffer */
static WINAPI LONG tt_PackageIdFromFullName(const WCHAR *full, UINT32 flags, UINT32 *len, BYTE *buf)
{
    (void)flags;   /* PACKAGE_INFORMATION_BASIC/FULL: the publisher name is not recoverable either way */
    if (!full || !len || (!buf && *len)) return ERROR_INVALID_PARAMETER;
    if (!valid_full_name(full)) return ERROR_INVALID_PARAMETER;
    const WCHAR *f[5]; size_t fl[5]; int k = 0;
    f[0] = full;
    for (const WCHAR *p = full; *p; p++) if (*p == '_') { fl[k] = (size_t)(p - f[k]); f[++k] = p + 1; }
    fl[4] = wlen(f[4]);
    UINT32 arch;
    unsigned ver[4];
    if (fl[0] < PKG_NAME_MIN || fl[0] > PKG_NAME_MAX || fl[3] > RESOURCEID_MAX || fl[4] != PUBLISHERID_LEN || !arch_code(f[2], fl[2], &arch))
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
    UINT32 have = *len;
    *len = need;
    if (!buf || have < need) return ERROR_INSUFFICIENT_BUFFER;
    PACKAGE_ID_ *id = (PACKAGE_ID_ *)buf;
    memset(id, 0, sizeof *id);
    id->processorArchitecture = arch;
    id->version = { (USHORT)ver[3], (USHORT)ver[2], (USHORT)ver[1], (USHORT)ver[0] };
    WCHAR *w = (WCHAR *)(id + 1);
    auto put = [&](int i) { WCHAR *s = w; memcpy(w, f[i], fl[i] * sizeof(WCHAR)); w[fl[i]] = 0; w += fl[i] + 1; return s; };
    id->name = put(0);
    id->resourceId = put(3);
    id->publisherId = put(4);
    return ERROR_SUCCESS;
}
static WINAPI LONG tt_GetPackagePathByFullName(const WCHAR *full, UINT32 *len, WCHAR *path)
{
    if (!full || !len || (!path && *len)) return ERROR_INVALID_PARAMETER;
    if (!valid_full_name(full)) return ERROR_INVALID_PARAMETER;
    std::u16string p;
    if (!installed_path((const char16_t *)full, p)) return ERROR_NOT_FOUND_;
    return give(p, len, path);
}
static WINAPI LONG tt_GetPackagePath(const PACKAGE_ID_ *id, UINT32 reserved, UINT32 *len, WCHAR *path)
{
    if (!id || reserved || !len || (!path && *len)) return ERROR_INVALID_PARAMETER;
    std::u16string full, p;
    if (!full_name_of(id, full, false)) return ERROR_INVALID_PARAMETER;
    if (!installed_path(full, p)) return ERROR_NOT_FOUND_;
    return give(p, len, path);
}
/* the installed packages of a family: names into one buffer, pointers into another */
static WINAPI LONG tt_GetPackagesByPackageFamily(const WCHAR *family, UINT32 *count, WCHAR **names, UINT32 *buflen, WCHAR *buf)
{
    if (!family || !count || !buflen || (!names && *count) || (!buf && *buflen)) return ERROR_INVALID_PARAMETER;
    size_t fn = wlen(family);
    const WCHAR *us = nullptr;
    for (size_t i = 0; i < fn; i++) if (family[i] == '_') { if (us) return ERROR_INVALID_PARAMETER; us = family + i; }
    if (!us || fn - (size_t)(us - family) - 1 != PUBLISHERID_LEN) return ERROR_INVALID_PARAMETER;
    size_t name_len = (size_t)(us - family);
    std::vector<std::u16string> found;
    auto open = (RegOpenKeyExW_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    auto en = (RegEnumKeyExW_t)tt_builtin_lookup("advapi32", "RegEnumKeyExW");
    auto close = (RegCloseKey_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    HANDLE key;
    if (open && en && close && open(HKLM_, (const WCHAR *)packages_key, 0, 0x20019 /* KEY_READ */, &key) == ERROR_SUCCESS) {
        WCHAR k[256];
        for (DWORD i = 0;; i++) {
            DWORD n = 256;
            if (en(key, i, k, &n, nullptr, nullptr, nullptr, nullptr) != ERROR_SUCCESS) break;
            if (!valid_full_name(k) || n <= name_len || k[name_len] != '_') continue;
            bool same = true;
            for (size_t j = 0; j < name_len && same; j++) same = (k[j] | 0x20) == (family[j] | 0x20);
            const WCHAR *pid = k + n - PUBLISHERID_LEN;
            for (size_t j = 0; j < PUBLISHERID_LEN && same; j++) same = (pid[j] | 0x20) == (us[1 + j] | 0x20);
            if (same) found.emplace_back((const char16_t *)k, n);
        }
        close(key);
    }
    UINT32 chars = 0;
    for (auto &s : found) chars += (UINT32)s.size() + 1;
    UINT32 have_count = *count, have_chars = *buflen;
    *count = (UINT32)found.size();
    *buflen = chars;
    if (found.empty()) return ERROR_SUCCESS;
    if (have_count < found.size() || have_chars < chars || !names || !buf) return ERROR_INSUFFICIENT_BUFFER;
    WCHAR *w = buf;
    for (size_t i = 0; i < found.size(); i++) {
        names[i] = w;
        memcpy(w, found[i].c_str(), (found[i].size() + 1) * sizeof(WCHAR));
        w += found[i].size() + 1;
    }
    return ERROR_SUCCESS;
}

/* the process is never packaged */
static WINAPI LONG tt_GetCurrentPackageId(UINT32 *len, BYTE *b) { return !len || (!b && *len) ? ERROR_INVALID_PARAMETER : APPMODEL_ERROR_NO_PACKAGE; }
static WINAPI LONG tt_GetCurrentPackageFullName(UINT32 *len, WCHAR *b) { return !len || (!b && *len) ? ERROR_INVALID_PARAMETER : APPMODEL_ERROR_NO_PACKAGE; }
static WINAPI LONG tt_GetCurrentPackageFamilyName(UINT32 *len, WCHAR *b) { return !len || (!b && *len) ? ERROR_INVALID_PARAMETER : APPMODEL_ERROR_NO_PACKAGE; }
/* no application identity either: an unpackaged process has no AppUserModelID */
static WINAPI LONG tt_GetCurrentApplicationUserModelId(UINT32 *len, WCHAR *b) { return !len || (!b && *len) ? ERROR_INVALID_PARAMETER : APPMODEL_ERROR_NO_APPLICATION; }
static WINAPI LONG tt_GetCurrentPackagePath(UINT32 *len, WCHAR *b) { return !len || (!b && *len) ? ERROR_INVALID_PARAMETER : APPMODEL_ERROR_NO_PACKAGE; }
static WINAPI LONG tt_GetCurrentPackageInfo(UINT32 flags, UINT32 *len, BYTE *b, UINT32 *count)
{
    (void)flags;
    return !len || (!b && *len) ? ERROR_INVALID_PARAMETER : APPMODEL_ERROR_NO_PACKAGE;
}
static bool is_process_handle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return (bool)o;
}
static WINAPI LONG tt_GetPackageFullName(HANDLE process, UINT32 *len, WCHAR *b)
{
    if (!process || !len || (!b && *len)) return ERROR_INVALID_PARAMETER;
    if (!is_process_handle(process)) { tt_set_last_error(ERROR_INVALID_HANDLE); return ERROR_INVALID_HANDLE; }
    return APPMODEL_ERROR_NO_PACKAGE;
}
static WINAPI LONG tt_GetPackageFamilyName(HANDLE process, UINT32 *len, WCHAR *b) { return tt_GetPackageFullName(process, len, b); }
static WINAPI HMODULE tt_LoadPackagedLibrary(const WCHAR *name, DWORD reserved)
{
    tt_set_last_error(!name || reserved || !tt_mem_readable(name, sizeof(WCHAR)) || !*name ? ERROR_INVALID_PARAMETER : (DWORD)APPMODEL_ERROR_NO_PACKAGE);
    return nullptr;
}

TT_EXPORTS("kernelbase", appmodel,
    TT_X(PackageFullNameFromId), TT_X(PackageFamilyNameFromId), TT_X(PackageIdFromFullName), TT_X(GetPackagePathByFullName),
    TT_X(GetPackagePath), TT_X(GetPackagesByPackageFamily), TT_X(GetCurrentPackageId), TT_X(GetCurrentApplicationUserModelId), TT_X(GetCurrentPackageFullName),
    TT_X(GetCurrentPackageFamilyName), TT_X(GetCurrentPackagePath), TT_X(GetCurrentPackageInfo), TT_X(GetPackageFullName),
    TT_X(GetPackageFamilyName), TT_X(LoadPackagedLibrary))
