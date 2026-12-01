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

struct HTTPAPI_VERSION_ { USHORT major, minor; };
struct URLACL_SET { WCHAR *url; WCHAR *sddl; };
struct URLACL_QUERY { int query; WCHAR *url; DWORD token; };

/* a URL prefix as http.sys compares it: case-insensitive scheme and host, a trailing slash */
bool valid_prefix(const WCHAR *u)
{
    if (!u) return false;
    std::u16string s = (const char16_t *)u;
    for (auto &c : s) if (c >= u'A' && c <= u'Z') c += 32;
    return (s.rfind(u"http://", 0) == 0 || s.rfind(u"https://", 0) == 0) && s.size() > 8 && s.back() == u'/';
}
HKEY acl_key(bool create)
{
    HKEY k = nullptr;
    LONG r = create ? adv<create_t>("RegCreateKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, nullptr, 0, 0xF003F, nullptr, &k, nullptr)
                    : adv<open_t>("RegOpenKeyExW")(HKLM, (const WCHAR *)ACL_KEY, 0, 0x20019, &k);
    return r ? nullptr : k;
}
/* the stored SDDL of url, or false */
bool acl_get(HKEY k, const WCHAR *url, std::vector<WCHAR> &sddl)
{
    DWORD type = 0, n = 0;
    if (adv<getv_t>("RegQueryValueExW")(k, url, nullptr, &type, nullptr, &n) || type != 1 /* REG_SZ */) return false;
    sddl.assign(n / 2 + 1, 0);
    return !adv<getv_t>("RegQueryValueExW")(k, url, nullptr, &type, (BYTE *)sddl.data(), &n);
}
/* HTTP_SERVICE_CONFIG_URLACL_SET with both strings after it */
ULONG pack(const WCHAR *url, const WCHAR *sddl, void *out, ULONG outlen, ULONG *ret)
{
    size_t lu = tt_wcslen(url) + 1, ls = tt_wcslen(sddl) + 1;
    ULONG need = (ULONG)(sizeof(URLACL_SET) + (lu + ls) * 2);
    if (ret) *ret = need;
    if (!out || outlen < need) return ERROR_INSUFFICIENT_BUFFER;
    URLACL_SET *s = (URLACL_SET *)out;
    WCHAR *p = (WCHAR *)(s + 1);
    memcpy(p, url, lu * 2); s->url = p; p += lu;
    memcpy(p, sddl, ls * 2); s->sddl = p;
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
    URLACL_SET *s = (URLACL_SET *)info;
    if (!valid_prefix(s->url) || !s->sddl || !*s->sddl) return ERROR_INVALID_PARAMETER;
    HKEY k = acl_key(true);
    if (!k) return ERROR_ACCESS_DENIED;
    std::vector<WCHAR> have;
    ULONG r = NO_ERROR;
    if (acl_get(k, s->url, have)) r = ERROR_ALREADY_EXISTS;
    else if (adv<setv_t>("RegSetValueExW")(k, s->url, 0, 1, (const BYTE *)s->sddl, (DWORD)(tt_wcslen(s->sddl) + 1) * 2)) r = ERROR_ACCESS_DENIED;
    adv<close_t>("RegCloseKey")(k);
    return r;
}
static WINAPI ULONG tt_HttpDeleteServiceConfiguration(HANDLE h, ULONG id, void *info, ULONG len, void *ov)
{
    if (h || ov) return ERROR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERROR_NOT_SUPPORTED;
    if (!info || len < sizeof(URLACL_SET)) return ERROR_INVALID_PARAMETER;
    URLACL_SET *s = (URLACL_SET *)info;
    if (!valid_prefix(s->url)) return ERROR_INVALID_PARAMETER;
    HKEY k = acl_key(false);
    if (!k) return ERROR_FILE_NOT_FOUND;
    ULONG r = adv<delv_t>("RegDeleteValueW")(k, s->url) ? ERROR_FILE_NOT_FOUND : NO_ERROR;
    adv<close_t>("RegCloseKey")(k);
    return r;
}
static WINAPI ULONG tt_HttpQueryServiceConfiguration(HANDLE h, ULONG id, void *in, ULONG inlen, void *out, ULONG outlen, ULONG *ret, void *ov)
{
    if (h || ov) return ERROR_INVALID_PARAMETER;
    if (id != HttpServiceConfigUrlAclInfo) return ERROR_NOT_SUPPORTED;
    if (!in || inlen < sizeof(URLACL_QUERY)) return ERROR_INVALID_PARAMETER;
    URLACL_QUERY *q = (URLACL_QUERY *)in;
    HKEY k = acl_key(false);
    if (q->query == 0) {   /* HttpServiceConfigQueryExact */
        if (!valid_prefix(q->url)) { if (k) adv<close_t>("RegCloseKey")(k); return ERROR_INVALID_PARAMETER; }
        std::vector<WCHAR> sddl;
        bool found = k && acl_get(k, q->url, sddl);
        if (k) adv<close_t>("RegCloseKey")(k);
        return found ? pack(q->url, sddl.data(), out, outlen, ret) : ERROR_FILE_NOT_FOUND;
    }
    if (q->query != 1) { if (k) adv<close_t>("RegCloseKey")(k); return ERROR_INVALID_PARAMETER; }   /* HttpServiceConfigQueryNext */
    if (!k) return ERROR_NO_MORE_ITEMS;
    WCHAR name[1024]; DWORD nl = 1024, type = 0, dl = 0;
    LONG e = adv<enumv_t>("RegEnumValueW")(k, q->token, name, &nl, nullptr, &type, nullptr, &dl);
    ULONG r;
    std::vector<WCHAR> sddl;
    if (e) r = ERROR_NO_MORE_ITEMS;
    else r = acl_get(k, name, sddl) ? pack(name, sddl.data(), out, outlen, ret) : ERROR_NO_MORE_ITEMS;
    adv<close_t>("RegCloseKey")(k);
    return r;
}

TT_EXPORTS("httpapi", httpapi,
    TT_X(HttpInitialize), TT_X(HttpTerminate), TT_X(HttpSetServiceConfiguration), TT_X(HttpDeleteServiceConfiguration),
    TT_X(HttpQueryServiceConfiguration))
