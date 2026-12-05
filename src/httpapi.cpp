/*
 * httpapi.dll: the HTTP Server API's initialisation and its service configuration store, which
 * installers write (the .NET Framework's ServiceModelReg.exe reserves URL namespaces). URL
 * reservations (HttpServiceConfigUrlAclInfo) are kept under
 * HKLM\SYSTEM\CurrentControlSet\Services\HTTP\Parameters\UrlAclInfo, as on Windows (there the
 * value is a binary security descriptor; here it is the SDDL string the caller gave).
 *
 * Not here yet: the request queue side of http.sys (HttpCreateHttpHandle, HttpAddUrl,
 * HttpReceiveHttpRequest, ...), which .NET's HttpListener needs; those functions are missing, so
 * a program sees the DLL without them rather than a server that answers nothing.
 */
#include "titania.h"
#include <string>
#include <vector>

#define NO_ERROR 0
namespace {
typedef void *HKEY;
typedef LONG (WINAPI *create_t)(HKEY, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HKEY *, DWORD *);
typedef LONG (WINAPI *open_t)(HKEY, const WCHAR *, DWORD, DWORD, HKEY *);
typedef LONG (WINAPI *close_t)(HKEY);
typedef LONG (WINAPI *setv_t)(HKEY, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
typedef LONG (WINAPI *getv_t)(HKEY, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
typedef LONG (WINAPI *delv_t)(HKEY, const WCHAR *);
typedef LONG (WINAPI *enumv_t)(HKEY, DWORD, WCHAR *, DWORD *, DWORD *, DWORD *, BYTE *, DWORD *);
template <class F> F adv(const char *n) { return (F)tt_builtin_lookup("advapi32", n); }

const char16_t ACL_KEY[] = u"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo";
#define HKLM ((HKEY)(ULONG_PTR)(LONG)0x80000002)
constexpr ULONG HttpServiceConfigUrlAclInfo = 2;
constexpr DWORD KEY_QUERY_VALUE_ = 0x0001;
constexpr DWORD KEY_SET_VALUE_ = 0x0002;
constexpr DWORD KEY_READ_ = 0x20019;

struct HTTPAPI_VERSION_ { USHORT major, minor; };
struct URLACL_SET { WCHAR *url; WCHAR *sddl; };
struct URLACL_QUERY { int query; WCHAR *url; DWORD token; };
static_assert(sizeof(HTTPAPI_VERSION_) == 4);
static_assert(sizeof(URLACL_SET) == 2 * sizeof(void *));
static_assert(sizeof(URLACL_QUERY) == (sizeof(void *) == 8 ? 24 : 12));

/* a URL prefix as http.sys compares it: case-insensitive scheme and host, a trailing slash */
bool valid_prefix(const WCHAR *u)
{
    if (!u) return false;
    std::u16string s = (const char16_t *)u;
    for (auto &c : s) if (c >= u'A' && c <= u'Z') c += 32;
    size_t host = s.rfind(u"https://", 0) == 0 ? 8 : s.rfind(u"http://", 0) == 0 ? 7 : 0;
    return host && s.size() > host + 1 && s[host] != u'/' && s.back() == u'/';
}
LONG acl_key(bool create, DWORD access, HKEY *out)
{
    *out = nullptr;
    return create ? adv<create_t>("RegCreateKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, nullptr, 0, access, nullptr, out, nullptr)
                  : adv<open_t>("RegOpenKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, access, out);
}
/* the stored SDDL of url, or false */
bool acl_get(HKEY k, const WCHAR *url, std::vector<WCHAR> &sddl)
{
    for (int tries = 0; tries < 4; tries++) {
        DWORD type = 0, n = 0;
        if (adv<getv_t>("RegQueryValueExW")(k, url, nullptr, &type, nullptr, &n) || type != 1 /* REG_SZ */) return false;
        size_t chars = (size_t)(n / 2) + 2;
        if (chars > (size_t)UINT32_MAX / 2) return false;
        sddl.assign(chars, 0);
        DWORD cb = (DWORD)((chars - 1) * 2);
        LONG e = adv<getv_t>("RegQueryValueExW")(k, url, nullptr, &type, (BYTE *)sddl.data(), &cb);
        if (e == ERROR_MORE_DATA) continue;
        if (e || type != 1) return false;
        sddl[cb / 2] = 0;
        return true;
    }
    return false;
}
/* HTTP_SERVICE_CONFIG_URLACL_SET with both strings after it */
ULONG pack(const WCHAR *url, const WCHAR *sddl, void *out, ULONG outlen, ULONG *ret)
{
    size_t lu = tt_wcslen(url) + 1, ls = tt_wcslen(sddl) + 1;
    if (lu > (SIZE_MAX - sizeof(URLACL_SET)) / 2 || ls > (SIZE_MAX - sizeof(URLACL_SET)) / 2 - lu)
        return ERROR_INVALID_PARAMETER;
    size_t total = sizeof(URLACL_SET) + (lu + ls) * 2;
    if (total > UINT32_MAX) return ERROR_INVALID_PARAMETER;
    ULONG need = (ULONG)total;
    if (ret) memcpy(ret, &need, sizeof need);
    if (!out || outlen < need) return ERROR_INSUFFICIENT_BUFFER;
    BYTE *base = (BYTE *)out;
    BYTE *p_url = base + sizeof(URLACL_SET);
    BYTE *p_sddl = p_url + lu * 2;
    URLACL_SET s = { (WCHAR *)p_url, (WCHAR *)p_sddl };
    memcpy(base, &s, sizeof s);
    memcpy(p_url, url, lu * 2);
    memcpy(p_sddl, sddl, ls * 2);
    return NO_ERROR;
}
} // namespace

static WINAPI ULONG tt_HttpInitialize(HTTPAPI_VERSION_ v, ULONG flags, void *reserved)
{
    if (reserved || (flags & ~7u) || !flags) return ERROR_INVALID_PARAMETER;
    if (!((v.major == 1 && v.minor == 0) || (v.major == 2 && v.minor == 0))) return ERROR_INVALID_PARAMETER;
    return NO_ERROR;
}
static WINAPI ULONG tt_HttpTerminate(ULONG flags, void *reserved)
{
    if (reserved || (flags & ~7u) || !flags) return ERROR_INVALID_PARAMETER;
    return NO_ERROR;
}
static WINAPI ULONG tt_HttpSetServiceConfiguration(HANDLE h, ULONG id, void *info, ULONG len, void *ov)
{
    if (h || ov) return ERROR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERROR_NOT_SUPPORTED;
    if (!info || len < sizeof(URLACL_SET)) return ERROR_INVALID_PARAMETER;
    URLACL_SET s;
    memcpy(&s, info, sizeof s);
    if (!valid_prefix(s.url) || !s.sddl || !*s.sddl) return ERROR_INVALID_PARAMETER;
    size_t slen = tt_wcslen(s.sddl) + 1;
    if (slen > UINT32_MAX / 2) return ERROR_INVALID_PARAMETER;
    HKEY k = nullptr;
    LONG err = acl_key(true, KEY_QUERY_VALUE_ | KEY_SET_VALUE_, &k);
    if (err) return (ULONG)err;
    std::vector<WCHAR> have;
    ULONG r = NO_ERROR;
    if (acl_get(k, s.url, have)) r = ERROR_ALREADY_EXISTS;
    else {
        LONG se = adv<setv_t>("RegSetValueExW")(k, s.url, 0, 1, (const BYTE *)s.sddl, (DWORD)(slen * 2));
        if (se) r = (ULONG)se;
    }
    adv<close_t>("RegCloseKey")(k);
    return r;
}
static WINAPI ULONG tt_HttpDeleteServiceConfiguration(HANDLE h, ULONG id, void *info, ULONG len, void *ov)
{
    if (h || ov) return ERROR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERROR_NOT_SUPPORTED;
    if (!info || len < sizeof(URLACL_SET)) return ERROR_INVALID_PARAMETER;
    URLACL_SET s;
    memcpy(&s, info, sizeof s);
    if (!valid_prefix(s.url)) return ERROR_INVALID_PARAMETER;
    HKEY k = nullptr;
    LONG err = acl_key(false, KEY_SET_VALUE_ | KEY_QUERY_VALUE_, &k);
    if (err) return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? ERROR_FILE_NOT_FOUND : (ULONG)err;
    LONG e = adv<delv_t>("RegDeleteValueW")(k, s.url);
    adv<close_t>("RegCloseKey")(k);
    return e == 0 ? NO_ERROR : (e == ERROR_FILE_NOT_FOUND ? ERROR_FILE_NOT_FOUND : (ULONG)e);
}
static WINAPI ULONG tt_HttpQueryServiceConfiguration(HANDLE h, ULONG id, void *in, ULONG inlen, void *out, ULONG outlen, ULONG *ret, void *ov)
{
    if (h || ov) return ERROR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERROR_NOT_SUPPORTED;
    if (!in || inlen < sizeof(URLACL_QUERY)) return ERROR_INVALID_PARAMETER;
    if (!out && outlen) return ERROR_INVALID_PARAMETER;
    URLACL_QUERY q;
    memcpy(&q, in, sizeof q);
    if (q.query == 0) {   /* HttpServiceConfigQueryExact */
        if (!valid_prefix(q.url)) return ERROR_INVALID_PARAMETER;
        HKEY k = nullptr;
        LONG err = acl_key(false, KEY_READ_, &k);
        if (err) return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? ERROR_FILE_NOT_FOUND : (ULONG)err;
        std::vector<WCHAR> sddl;
        bool found = acl_get(k, q.url, sddl);
        adv<close_t>("RegCloseKey")(k);
        return found ? pack(q.url, sddl.data(), out, outlen, ret) : ERROR_FILE_NOT_FOUND;
    }
    if (q.query != 1) return ERROR_INVALID_PARAMETER;   /* HttpServiceConfigQueryNext */
    HKEY k = nullptr;
    LONG err = acl_key(false, KEY_READ_, &k);
    if (err) return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? ERROR_NO_MORE_ITEMS : (ULONG)err;
    std::vector<WCHAR> name(1024);
    LONG e = 0;
    for (;;) {
        DWORD nl = (DWORD)name.size(), type = 0, dl = 0;
        e = adv<enumv_t>("RegEnumValueW")(k, q.token, name.data(), &nl, nullptr, &type, nullptr, &dl);
        if (e == ERROR_MORE_DATA && name.size() < 65536) { name.resize(name.size() * 2); continue; }
        if (!e) name[nl < name.size() ? nl : name.size() - 1] = 0;
        break;
    }
    ULONG r;
    std::vector<WCHAR> sddl;
    if (e) r = ERROR_NO_MORE_ITEMS;
    else r = acl_get(k, name.data(), sddl) ? pack(name.data(), sddl.data(), out, outlen, ret) : ERROR_NO_MORE_ITEMS;
    adv<close_t>("RegCloseKey")(k);
    return r;
}

TT_EXPORTS("httpapi", httpapi,
    TT_X(HttpInitialize), TT_X(HttpTerminate), TT_X(HttpSetServiceConfiguration), TT_X(HttpDeleteServiceConfiguration),
    TT_X(HttpQueryServiceConfiguration))
