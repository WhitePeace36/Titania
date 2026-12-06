/*
 * The user session and the system around it: extended user names (secur32), Terminal Services
 * session queries (wtsapi32), power information and settings (powrprof), WinRT strings (HSTRING,
 * combase), handle comparison and the precise interrupt-time queries.
 */
#include "titania.h"
#include "fingerprint.h"
#include "com.h"
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

/* ------------------------------------------------------------------ secur32 */

static std::string user_name() { return tt_user_name(); }
static std::string full_name()
{
    long sz = sysconf(_SC_GETPW_R_SIZE_MAX);
    size_t cap = sz > 0 && sz <= 65536 ? (size_t)sz : 1024;
    struct passwd pwd, *p = nullptr;
    std::vector<char> buf(cap);
    uid_t uid = getuid();
    int rc;
    while ((rc = getpwuid_r(uid, &pwd, buf.data(), buf.size(), &p)) == ERANGE && buf.size() < 65536)
        buf.resize(buf.size() * 2);
    if (!rc && p && p->pw_gecos && *p->pw_gecos) {
        std::string g = p->pw_gecos;
        size_t c = g.find(',');
        if (c != std::string::npos) g.resize(c);
        if (!g.empty()) return g;
    }
    return user_name();
}
static std::string computer_name() { return tt_fp::computer_name(); }   /* GetComputerName's (src/fingerprint.cpp) */
static int64_t session_now_filetime()
{
    struct timespec ts = {};
    clock_gettime(CLOCK_REALTIME, &ts);
    return (int64_t)ts.tv_sec * 10000000LL + (int64_t)(ts.tv_nsec / 100) + 116444736000000000LL;
}
static int64_t session_logon_filetime()
{
    static int64_t cached = 0;
    int64_t v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (!v) {
        v = session_now_filetime();
        int64_t exp = 0;
        if (!__atomic_compare_exchange_n(&cached, &exp, v, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED))
            v = exp;
    }
    return v;
}
/* Build a binary SID matching src/security.cpp (S-1-5-21-p0-p1-p2-rid or S-1-5-18) */
struct SessionSid {
    BYTE b[68];
    DWORD len;
};
static SessionSid build_sid(uint64_t auth, const DWORD *subs, BYTE count)
{
    SessionSid s = {};
    s.b[0] = 1;
    s.b[1] = count;
    for (int i = 0; i < 6; i++) s.b[2 + i] = (BYTE)(auth >> (8 * (5 - i)));
    for (BYTE i = 0; i < count; i++) memcpy(s.b + 8 + 4 * (size_t)i, &subs[i], 4);
    s.len = 8u + 4u * (DWORD)count;
    return s;
}
static SessionSid current_user_sid()
{
    DWORD subs[5] = { 21u, tt_fp::sid_part(0), tt_fp::sid_part(1), tt_fp::sid_part(2), 1000u };
    return build_sid(5, subs, 5);
}
static SessionSid local_system_sid()
{
    DWORD subs[1] = { 18u };
    return build_sid(5, subs, 1);
}
static SessionSid sid_for_uid(uid_t uid)
{
    if (uid == getuid()) return current_user_sid();
    if (uid == 0) return local_system_sid();
    DWORD subs[5] = { 21u, tt_fp::sid_part(0), tt_fp::sid_part(1), tt_fp::sid_part(2), 1000u + (DWORD)(uid & 0x0FFFFFFFu) };
    return build_sid(5, subs, 5);
}

/* EXTENDED_NAME_FORMAT: a machine outside a domain answers the SAM and display forms only */
static bool user_name_ex(int fmt, std::string *out)
{
    switch (fmt) {
    case 2: *out = computer_name() + "\\" + user_name(); return true;   /* NameSamCompatible */
    case 3: *out = full_name(); return true;                             /* NameDisplay */
    }
    return false;
}
static WINAPI BOOLEAN tt_GetUserNameExW(int fmt, WCHAR *buf, ULONG *size)
{
    std::string s;
    if (!size || !tt_mem_writable(size, sizeof *size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!user_name_ex(fmt, &s)) { tt_set_last_error(1332 /* ERROR_NONE_MAPPED */); return FALSE; }
    tt::U16 w(s.c_str());
    ULONG n = (ULONG)tt_wcslen(w.c_str());
    if (!buf || *size < n + 1) { *size = n + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    if (!tt_mem_writable(buf, (size_t)(n + 1) * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memcpy(buf, w.c_str(), (size_t)(n + 1) * sizeof(WCHAR));
    *size = n;
    return TRUE;
}
static WINAPI BOOLEAN tt_GetUserNameExA(int fmt, char *buf, ULONG *size)
{
    std::string s;
    if (!size || !tt_mem_writable(size, sizeof *size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!user_name_ex(fmt, &s)) { tt_set_last_error(1332); return FALSE; }
    s = tt::UA(s.c_str()).c_str();   /* the ANSI code page (bug: the UTF-8 name) */
    if (!buf || *size < s.size() + 1) { *size = (ULONG)s.size() + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    if (!tt_mem_writable(buf, s.size() + 1)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memcpy(buf, s.c_str(), s.size() + 1);
    *size = (ULONG)s.size();
    return TRUE;
}

static bool computer_object_name_ex(int fmt, std::string *out, DWORD *err)
{
    switch (fmt) {
    case 0: /* NameUnknown */
        *err = ERROR_INVALID_PARAMETER;
        return false;
    case 2: /* NameSamCompatible */
        *out = computer_name() + "\\" + computer_name() + "$";
        return true;
    case 3: /* NameDisplay */
        *out = computer_name();
        return true;
    case 1: case 6: case 7: case 8: case 9: case 10: case 12: case 13: case 14:
        *err = 1332 /* ERROR_NONE_MAPPED */;
        return false;
    default:
        *err = ERROR_INVALID_PARAMETER;
        return false;
    }
}
static WINAPI BOOLEAN tt_GetComputerObjectNameW(int fmt, WCHAR *buf, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string s;
    DWORD err = 0;
    if (!computer_object_name_ex(fmt, &s, &err)) { tt_set_last_error(err); return FALSE; }
    tt::U16 w(s.c_str());
    ULONG need = (ULONG)tt_wcslen(w.c_str()) + 1;
    if (!buf || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, (size_t)need * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memcpy(buf, w.c_str(), (size_t)need * sizeof(WCHAR));
    *size = need;
    return TRUE;
}
static WINAPI BOOLEAN tt_GetComputerObjectNameA(int fmt, char *buf, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string s;
    DWORD err = 0;
    if (!computer_object_name_ex(fmt, &s, &err)) { tt_set_last_error(err); return FALSE; }
    s = tt::UA(s.c_str()).c_str();
    ULONG need = (ULONG)s.size() + 1;
    if (!buf || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buf, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memcpy(buf, s.c_str(), need);
    *size = need;
    return TRUE;
}

static bool translate_name_impl(const std::string &acct, int in_fmt, int out_fmt, std::string *out, DWORD *err)
{
    if (in_fmt <= 0 || in_fmt > 14 || out_fmt <= 0 || out_fmt > 14 || acct.empty()) {
        *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    std::string dom, usr;
    auto ieq = [](const std::string &a, const std::string &b) { return strcasecmp(a.c_str(), b.c_str()) == 0; };
    switch (in_fmt) {
    case 2: { /* NameSamCompatible: DOMAIN\user */
        size_t sl = acct.find('\\');
        if (sl == std::string::npos || sl == 0 || sl + 1 >= acct.size()) { *err = 1332; return false; }
        dom = acct.substr(0, sl);
        usr = acct.substr(sl + 1);
        break;
    }
    case 8: { /* NameUserPrincipal: user@domain */
        size_t at = acct.find('@');
        if (at == std::string::npos || at == 0 || at + 1 >= acct.size()) { *err = 1332; return false; }
        usr = acct.substr(0, at);
        dom = acct.substr(at + 1);
        break;
    }
    case 3: { /* NameDisplay */
        if (ieq(acct, full_name()) || ieq(acct, user_name())) {
            dom = computer_name();
            usr = user_name();
        } else if (ieq(acct, computer_name())) {
            dom = computer_name();
            usr = computer_name() + "$";
        } else {
            *err = 1332;
            return false;
        }
        break;
    }
    case 7: /* NameCanonical: domain/Users/user or domain/user */
    case 9: { /* NameCanonicalEx: domain/Users\nuser */
        size_t first = acct.find('/');
        if (first == std::string::npos || first == 0) { *err = 1332; return false; }
        dom = acct.substr(0, first);
        size_t last = acct.find_last_of(in_fmt == 9 ? "\n/" : "/");
        if (last == std::string::npos || last + 1 >= acct.size()) { *err = 1332; return false; }
        usr = acct.substr(last + 1);
        break;
    }
    case 1: { /* NameFullyQualifiedDN: CN=user,...,DC=domain */
        size_t cn = acct.find("CN=");
        if (cn == std::string::npos) cn = acct.find("cn=");
        if (cn == std::string::npos) { *err = 1332; return false; }
        size_t cend = acct.find(',', cn + 3);
        usr = acct.substr(cn + 3, cend == std::string::npos ? std::string::npos : cend - (cn + 3));
        size_t dc = acct.find("DC=");
        if (dc == std::string::npos) dc = acct.find("dc=");
        if (dc != std::string::npos) {
            size_t dend = acct.find(',', dc + 3);
            dom = acct.substr(dc + 3, dend == std::string::npos ? std::string::npos : dend - (dc + 3));
        } else {
            dom = computer_name();
        }
        if (usr.empty() || dom.empty()) { *err = 1332; return false; }
        break;
    }
    default:
        *err = 1332 /* ERROR_NONE_MAPPED */;
        return false;
    }
    switch (out_fmt) {
    case 1: *out = "CN=" + usr + ",CN=Users,DC=" + dom; return true;
    case 2: *out = dom + "\\" + usr; return true;
    case 3: *out = ieq(usr, user_name()) ? full_name() : usr; return true;
    case 7: *out = dom + "/Users/" + usr; return true;
    case 8: *out = usr + "@" + dom; return true;
    case 9: *out = dom + "/Users\n" + usr; return true;
    default: *err = 1332 /* ERROR_NONE_MAPPED */; return false;
    }
}
static WINAPI BOOLEAN tt_TranslateNameW(const WCHAR *acct, int in_fmt, int out_fmt, WCHAR *out, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size) || !acct) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t alen = 0;
    if (!tt_safe_wcsnlen(acct, 1024, &alen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::u16string aw((const char16_t *)acct, alen);
    tt::U8 a8((const WCHAR *)aw.c_str());
    std::string res;
    DWORD err = 0;
    if (!translate_name_impl(a8.c_str() ? a8.c_str() : "", in_fmt, out_fmt, &res, &err)) { tt_set_last_error(err); return FALSE; }
    tt::U16 w(res.c_str());
    ULONG need = (ULONG)tt_wcslen(w.c_str()) + 1;
    if (!out || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(out, (size_t)need * sizeof(WCHAR))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memcpy(out, w.c_str(), (size_t)need * sizeof(WCHAR));
    *size = need;
    return TRUE;
}
static WINAPI BOOLEAN tt_TranslateNameA(const char *acct, int in_fmt, int out_fmt, char *out, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size) || !acct) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t alen = 0;
    if (!tt_safe_strnlen(acct, 1, 1024, &alen)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    std::string as(acct, alen);
    tt::AU au(as.c_str());
    std::string res;
    DWORD err = 0;
    if (!translate_name_impl(au.c_str() ? au.c_str() : "", in_fmt, out_fmt, &res, &err)) { tt_set_last_error(err); return FALSE; }
    res = tt::UA(res.c_str()).c_str();
    ULONG need = (ULONG)res.size() + 1;
    if (!out || *size < need) { *size = need; tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(out, need)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    memcpy(out, res.c_str(), need);
    *size = need;
    return TRUE;
}

/* ------------------------------------------------------------------ LSA logon & auth packages */
namespace {
constexpr LONG ST_SUCCESS_                = 0;
constexpr LONG ST_ACCESS_VIOLATION_       = (LONG)0xC0000005;
constexpr LONG ST_INVALID_HANDLE_         = (LONG)0xC0000008;
constexpr LONG ST_INVALID_PARAMETER_      = (LONG)0xC000000D;
constexpr LONG ST_NO_MEMORY_              = (LONG)0xC0000017;
constexpr LONG ST_OBJECT_TYPE_MISMATCH_   = (LONG)0xC0000024;
constexpr LONG ST_NO_SUCH_LOGON_SESSION_  = (LONG)0xC000005F;
constexpr LONG ST_NOT_SUPPORTED_          = (LONG)0xC00000BB;
constexpr LONG ST_NO_SUCH_PACKAGE_        = (LONG)0xC00000FE;
constexpr LONG ST_NAME_TOO_LONG_          = (LONG)0xC0000106;

struct alignas(8) WinLargeInt { int64_t QuadPart; };
struct LsaLuid { DWORD LowPart; LONG HighPart; };
struct LsaAnsiString { USHORT Length, MaximumLength; char *Buffer; };
struct LsaUnicodeString { USHORT Length, MaximumLength; WCHAR *Buffer; };
struct LsaLastInterLogonInfo {
    WinLargeInt LastSuccessfulLogon;
    WinLargeInt LastFailedLogon;
    ULONG FailedAttemptCountSinceLastSuccessfulLogon;
};
struct SecLogonSessionData {
    ULONG Size;
    LsaLuid LogonId;
    LsaUnicodeString UserName;
    LsaUnicodeString LogonDomain;
    LsaUnicodeString AuthenticationPackage;
    ULONG LogonType;
    ULONG Session;
    void *Sid;
    WinLargeInt LogonTime;
    LsaUnicodeString LogonServer;
    LsaUnicodeString DnsDomainName;
    LsaUnicodeString Upn;
    ULONG UserFlags;
    LsaLastInterLogonInfo LastLogonInfo;
    LsaUnicodeString LogonScript;
    LsaUnicodeString ProfilePath;
    LsaUnicodeString HomeDirectory;
    LsaUnicodeString HomeDirectoryDrive;
    WinLargeInt LogoffTime;
    WinLargeInt KickOffTime;
    WinLargeInt PasswordLastSet;
    WinLargeInt PasswordCanChange;
    WinLargeInt PasswordMustChange;
};
static_assert(sizeof(SecLogonSessionData) == (TT_64 ? 272 : 184), "SECURITY_LOGON_SESSION_DATA ABI size");
static_assert(offsetof(SecLogonSessionData, LogonTime) == (TT_64 ? 80 : 48), "LogonTime ABI offset");
static_assert(offsetof(SecLogonSessionData, LastLogonInfo) == (TT_64 ? 144 : 88), "LastLogonInfo ABI offset");
static_assert(offsetof(SecLogonSessionData, LogoffTime) == (TT_64 ? 232 : 144), "LogoffTime ABI offset");

constexpr DWORD CURRENT_LOGON_LUID_LO = 0x3e7 + 0x1000; /* matches TokenStatistics.AuthenticationId in src/security.cpp */
constexpr DWORD SYSTEM_LOGON_LUID_LO  = 0x3e7;

enum : ULONG {
    LSA_PKG_NEGOTIATE = 1,
    LSA_PKG_MSV1_0    = 2,
    LSA_PKG_KERBEROS  = 3,
    LSA_PKG_SCHANNEL  = 4,
    LSA_PKG_WDIGEST   = 5,
    LSA_PKG_CLOUDAP   = 6,
};

constexpr size_t MAX_SESSION_HANDLES_ = 65536;

struct LsaConn {
    bool trusted;
    std::string proc_name;
};
pthread_mutex_t lsa_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, LsaConn> lsa_handles;
std::unordered_set<void *> lsa_return_bufs;
uint32_t lsa_next_id = 1;

struct LsaPolicyNotif { int cls; HANDLE evt; };
std::vector<LsaPolicyNotif> lsa_policy_notifs;

HANDLE lsa_alloc_handle(bool trusted, const std::string &name)
{
    tt::ScopedLock l(lsa_lock);
    if (lsa_handles.size() >= MAX_SESSION_HANDLES_) return nullptr;
    uintptr_t h = 0;
    do {
        uint32_t id = lsa_next_id++;
        if (lsa_next_id > 0x00FFFFFFu) lsa_next_id = 1;
        h = (uintptr_t)0x4C530000u + ((uintptr_t)id << 2);
    } while (lsa_handles.count(h));
    lsa_handles[h] = { trusted, name };
    return (HANDLE)h;
}
bool lsa_valid_handle(HANDLE h)
{
    if (!h) return false;
    tt::ScopedLock l(lsa_lock);
    return lsa_handles.count((uintptr_t)h) != 0;
}
void *lsa_ret_alloc(size_t n)
{
    void *p = calloc(1, n ? n : 1);
    if (p) {
        tt::ScopedLock l(lsa_lock);
        lsa_return_bufs.insert(p);
    }
    return p;
}
bool lsa_ret_free(void *p)
{
    if (!p) return true;
    {
        tt::ScopedLock l(lsa_lock);
        auto it = lsa_return_bufs.find(p);
        if (it == lsa_return_bufs.end()) return false;
        lsa_return_bufs.erase(it);
    }
    free(p);
    return true;
}
bool align8_checked(size_t v, size_t *out)
{
    size_t t = 0;
    if (!tt::checked_add(v, (size_t)7u, &t)) return false;
    *out = t & ~(size_t)7u;
    return true;
}
bool getrandom_eintr(void *buf, size_t len)
{
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = getrandom(p + got, len - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (r == 0) return false;
        got += (size_t)r;
    }
    return true;
}
FILE *fopen_eintr(const char *path, const char *mode)
{
    for (;;) {
        FILE *f = fopen(path, mode);
        if (f || errno != EINTR) return f;
    }
}
char *fgets_eintr(char *buf, int sz, FILE *f)
{
    for (;;) {
        errno = 0;
        char *r = fgets(buf, sz, f);
        if (r) return r;
        if (ferror(f) && errno == EINTR) { clearerr(f); continue; }
        return nullptr;
    }
}
dirent *readdir_eintr(DIR *d)
{
    for (;;) {
        errno = 0;
        dirent *e = readdir(d);
        if (e || errno != EINTR) return e;
    }
}
} // namespace

static WINAPI LONG tt_LsaConnectUntrusted(HANDLE *h)
{
    if (!h) return ST_INVALID_PARAMETER_;
    if (!tt_mem_writable(h, sizeof *h)) return ST_ACCESS_VIOLATION_;
    HANDLE nh = lsa_alloc_handle(false, "");
    if (!nh) return ST_NO_MEMORY_;
    *h = nh;
    return ST_SUCCESS_;
}
static WINAPI LONG tt_LsaRegisterLogonProcess(void *proc_name, HANDLE *h, ULONG *mode)
{
    if (!proc_name || !h || !mode) return ST_INVALID_PARAMETER_;
    if (!tt_mem_readable(proc_name, sizeof(LsaAnsiString)) ||
        !tt_mem_writable(h, sizeof *h) ||
        !tt_mem_writable(mode, sizeof *mode))
        return ST_ACCESS_VIOLATION_;
    LsaAnsiString s = {};
    memcpy(&s, proc_name, sizeof s);
    if (s.Length == 0 || s.Length > s.MaximumLength || !s.Buffer) return ST_INVALID_PARAMETER_;
    if (s.Length > 127) return ST_NAME_TOO_LONG_;
    if (!tt_mem_readable(s.Buffer, s.Length)) return ST_ACCESS_VIOLATION_;
    HANDLE nh = lsa_alloc_handle(true, std::string(s.Buffer, s.Length));
    if (!nh) return ST_NO_MEMORY_;
    *h = nh;
    *mode = 0;
    return ST_SUCCESS_;
}
static WINAPI LONG tt_LsaDeregisterLogonProcess(HANDLE h)
{
    if (!h) return ST_INVALID_HANDLE_;
    tt::ScopedLock l(lsa_lock);
    auto it = lsa_handles.find((uintptr_t)h);
    if (it == lsa_handles.end()) return ST_INVALID_HANDLE_;
    lsa_handles.erase(it);
    return ST_SUCCESS_;
}
static WINAPI LONG tt_LsaFreeReturnBuffer(void *p) { return lsa_ret_free(p) ? ST_SUCCESS_ : ST_INVALID_PARAMETER_; }

static WINAPI LONG tt_LsaLookupAuthenticationPackage(HANDLE h, void *pkg_name, ULONG *pkg_id)
{
    if (!lsa_valid_handle(h)) return ST_INVALID_HANDLE_;
    if (!pkg_name || !pkg_id) return ST_INVALID_PARAMETER_;
    if (!tt_mem_readable(pkg_name, sizeof(LsaAnsiString)) || !tt_mem_writable(pkg_id, sizeof *pkg_id))
        return ST_ACCESS_VIOLATION_;
    LsaAnsiString s = {};
    memcpy(&s, pkg_name, sizeof s);
    if (s.Length > s.MaximumLength) return ST_INVALID_PARAMETER_;
    if (s.Length > 127) return ST_NAME_TOO_LONG_;
    if (s.Length == 0 || !s.Buffer) return ST_NO_SUCH_PACKAGE_;
    if (!tt_mem_readable(s.Buffer, s.Length)) return ST_ACCESS_VIOLATION_;
    std::string name(s.Buffer, s.Length);
    while (!name.empty() && name.back() == '\0') name.pop_back();
    if (name.empty() || name.find('\0') != std::string::npos) return ST_NO_SUCH_PACKAGE_;
    ULONG id = 0;
    if (!strcasecmp(name.c_str(), "Negotiate")) id = LSA_PKG_NEGOTIATE;
    else if (!strcasecmp(name.c_str(), "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0") || !strcasecmp(name.c_str(), "NTLM")) id = LSA_PKG_MSV1_0;
    else if (!strcasecmp(name.c_str(), "Kerberos")) id = LSA_PKG_KERBEROS;
    else if (!strcasecmp(name.c_str(), "Schannel") || !strcasecmp(name.c_str(), "Microsoft Unified Security Protocol Provider")) id = LSA_PKG_SCHANNEL;
    else if (!strcasecmp(name.c_str(), "WDigest")) id = LSA_PKG_WDIGEST;
    else if (!strcasecmp(name.c_str(), "CloudAP")) id = LSA_PKG_CLOUDAP;
    if (!id) return ST_NO_SUCH_PACKAGE_;
    *pkg_id = id;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaCallAuthenticationPackage(HANDLE h, ULONG pkg, void *submit, ULONG submit_len,
                                                   void **ret_buf, ULONG *ret_len, LONG *proto_status)
{
    if (!lsa_valid_handle(h)) return ST_INVALID_HANDLE_;
    if (!submit || submit_len < sizeof(ULONG)) return ST_INVALID_PARAMETER_;
    if (!tt_mem_readable(submit, submit_len)) return ST_ACCESS_VIOLATION_;
    if (ret_buf && !tt_mem_writable(ret_buf, sizeof *ret_buf)) return ST_ACCESS_VIOLATION_;
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ST_ACCESS_VIOLATION_;
    if (proto_status && !tt_mem_writable(proto_status, sizeof *proto_status)) return ST_ACCESS_VIOLATION_;
    if (ret_buf) *ret_buf = nullptr;
    if (ret_len) *ret_len = 0;
    if (proto_status) *proto_status = ST_SUCCESS_;
    if (pkg < LSA_PKG_NEGOTIATE || pkg > LSA_PKG_CLOUDAP) return ST_NO_SUCH_PACKAGE_;

    ULONG msg_type = 0;
    memcpy(&msg_type, submit, sizeof msg_type);

    if (pkg == LSA_PKG_NEGOTIATE) {
        if (msg_type == 0 /* NegEnumPackagePrefixes */) {
            struct NegPkgPrefixesResp { ULONG MessageType, PrefixCount, Offset, Pad; };
            static_assert(sizeof(NegPkgPrefixesResp) == 16, "NEGOTIATE_PACKAGE_PREFIXES ABI size");
            NegPkgPrefixesResp *resp = (NegPkgPrefixesResp *)lsa_ret_alloc(sizeof *resp);
            if (!resp) return ST_NO_MEMORY_;
            resp->MessageType = 0;
            resp->PrefixCount = 0;
            resp->Offset = 0;
            resp->Pad = 0;
            if (ret_buf) *ret_buf = resp; else lsa_ret_free(resp);
            if (ret_len) *ret_len = sizeof *resp;
            return ST_SUCCESS_;
        }
        if (msg_type == 1 /* NegGetCallerName */) {
            std::string caller = computer_name() + "\\" + user_name();
            tt::U16 w(caller.c_str());
            size_t wbytes = (tt_wcslen(w.c_str()) + 1) * sizeof(WCHAR);
            struct NegCallerResp { ULONG MessageType; WCHAR *CallerName; };
            size_t total = sizeof(NegCallerResp) + wbytes;
            BYTE *blk = (BYTE *)lsa_ret_alloc(total);
            if (!blk) return ST_NO_MEMORY_;
            NegCallerResp *r = (NegCallerResp *)blk;
            r->MessageType = 1;
            r->CallerName = (WCHAR *)(blk + sizeof(NegCallerResp));
            memcpy(r->CallerName, w.c_str(), wbytes);
            if (ret_buf) *ret_buf = blk; else lsa_ret_free(blk);
            if (ret_len) *ret_len = (ULONG)total;
            return ST_SUCCESS_;
        }
        if (proto_status) *proto_status = ST_NOT_SUPPORTED_;
        return ST_NOT_SUPPORTED_;
    }

    if (pkg == LSA_PKG_MSV1_0) {
        if (msg_type == 0 /* MsV1_0Lm20ChallengeRequest */) {
            struct MsvChalResp { ULONG MessageType; BYTE ChallengeToClient[8]; };
            MsvChalResp *r = (MsvChalResp *)lsa_ret_alloc(sizeof *r);
            if (!r) return ST_NO_MEMORY_;
            r->MessageType = 0;
            if (!getrandom_eintr(r->ChallengeToClient, sizeof r->ChallengeToClient)) {
                lsa_ret_free(r);
                return ST_NO_MEMORY_;
            }
            if (ret_buf) *ret_buf = r; else lsa_ret_free(r);
            if (ret_len) *ret_len = sizeof *r;
            return ST_SUCCESS_;
        }
        if (msg_type == 2 /* MsV1_0EnumerateUsers */) {
            struct MsvEnumResp { ULONG MessageType, NumberOfLoggedOnUsers; LsaLuid *LogonIds; ULONG *EnumHandles; };
            size_t total = sizeof(MsvEnumResp) + sizeof(LsaLuid) + sizeof(ULONG);
            BYTE *blk = (BYTE *)lsa_ret_alloc(total);
            if (!blk) return ST_NO_MEMORY_;
            MsvEnumResp *r = (MsvEnumResp *)blk;
            r->MessageType = 2;
            r->NumberOfLoggedOnUsers = 1;
            r->LogonIds = (LsaLuid *)(blk + sizeof(MsvEnumResp));
            r->EnumHandles = (ULONG *)(r->LogonIds + 1);
            r->LogonIds[0] = { CURRENT_LOGON_LUID_LO, 0 };
            r->EnumHandles[0] = 0;
            if (ret_buf) *ret_buf = blk; else lsa_ret_free(blk);
            if (ret_len) *ret_len = (ULONG)total;
            return ST_SUCCESS_;
        }
        if (msg_type == 3 /* MsV1_0GetUserInfo */) {
            if (submit_len < sizeof(ULONG) + sizeof(LsaLuid)) return ST_INVALID_PARAMETER_;
            LsaLuid req_luid = {};
            memcpy(&req_luid, (const BYTE *)submit + sizeof(ULONG), sizeof req_luid);
            bool cur = (req_luid.LowPart == 0 && req_luid.HighPart == 0) ||
                       (req_luid.LowPart == CURRENT_LOGON_LUID_LO && req_luid.HighPart == 0);
            if (!cur) {
                if (proto_status) *proto_status = ST_NO_SUCH_LOGON_SESSION_;
                return ST_SUCCESS_;
            }
            struct MsvUserInfoResp {
                ULONG MessageType;
                void *UserSid;
                LsaUnicodeString UserName;
                LsaUnicodeString LogonDomainName;
                LsaUnicodeString LogonServer;
                ULONG LogonType;
            };
            SessionSid sid = current_user_sid();
            tt::U16 wu(user_name().c_str()), wd(computer_name().c_str());
            size_t ulen = tt_wcslen(wu.c_str()), dlen = tt_wcslen(wd.c_str());
            size_t off_sid = 0, off_u = 0;
            if (!align8_checked(sizeof(MsvUserInfoResp), &off_sid) || !align8_checked(off_sid + sid.len, &off_u))
                return ST_NO_MEMORY_;
            size_t off_d   = off_u + (ulen + 1) * sizeof(WCHAR);
            size_t off_s   = off_d + (dlen + 1) * sizeof(WCHAR);
            size_t total   = off_s + (dlen + 1) * sizeof(WCHAR);
            BYTE *blk = (BYTE *)lsa_ret_alloc(total);
            if (!blk) return ST_NO_MEMORY_;
            MsvUserInfoResp *r = (MsvUserInfoResp *)blk;
            r->MessageType = 3;
            r->UserSid = blk + off_sid;
            memcpy(r->UserSid, sid.b, sid.len);
            r->UserName = { (USHORT)(ulen * 2), (USHORT)((ulen + 1) * 2), (WCHAR *)(blk + off_u) };
            memcpy(r->UserName.Buffer, wu.c_str(), (ulen + 1) * sizeof(WCHAR));
            r->LogonDomainName = { (USHORT)(dlen * 2), (USHORT)((dlen + 1) * 2), (WCHAR *)(blk + off_d) };
            memcpy(r->LogonDomainName.Buffer, wd.c_str(), (dlen + 1) * sizeof(WCHAR));
            r->LogonServer = { (USHORT)(dlen * 2), (USHORT)((dlen + 1) * 2), (WCHAR *)(blk + off_s) };
            memcpy(r->LogonServer.Buffer, wd.c_str(), (dlen + 1) * sizeof(WCHAR));
            r->LogonType = 2 /* Interactive */;
            if (ret_buf) *ret_buf = blk; else lsa_ret_free(blk);
            if (ret_len) *ret_len = (ULONG)total;
            return ST_SUCCESS_;
        }
        if (msg_type == 15 /* MsV1_0ClearCachedCredentials */) return ST_SUCCESS_;
        if (proto_status) *proto_status = ST_NOT_SUPPORTED_;
        return ST_NOT_SUPPORTED_;
    }

    if (pkg == LSA_PKG_KERBEROS) {
        if (msg_type == 1 /* KerbQueryTicketCacheMessage */ ||
            msg_type == 14 /* KerbQueryTicketCacheExMessage */ ||
            msg_type == 21 /* KerbQueryTicketCacheEx2Message */) {
            struct KerbTktCacheResp { ULONG MessageType, CountOfTickets; };
            KerbTktCacheResp *r = (KerbTktCacheResp *)lsa_ret_alloc(sizeof *r);
            if (!r) return ST_NO_MEMORY_;
            r->MessageType = msg_type;
            r->CountOfTickets = 0;
            if (ret_buf) *ret_buf = r; else lsa_ret_free(r);
            if (ret_len) *ret_len = sizeof *r;
            return ST_SUCCESS_;
        }
        if (msg_type == 6 /* KerbPurgeTicketCacheMessage */ ||
            msg_type == 15 /* KerbPurgeTicketCacheExMessage */ ||
            msg_type == 28 /* KerbPurgeBindingCacheMessage */) {
            return ST_SUCCESS_;
        }
        if (msg_type == 26 /* KerbQueryBindingCacheMessage */) {
            struct KerbBindCacheResp { ULONG MessageType, CountOfEntries; void *Entries; };
            KerbBindCacheResp *r = (KerbBindCacheResp *)lsa_ret_alloc(sizeof *r);
            if (!r) return ST_NO_MEMORY_;
            r->MessageType = msg_type;
            if (ret_buf) *ret_buf = r; else lsa_ret_free(r);
            if (ret_len) *ret_len = sizeof *r;
            return ST_SUCCESS_;
        }
        /* KDC ticket retrieval/decryption/password change not supported without a domain KDC */
        if (proto_status) *proto_status = ST_NOT_SUPPORTED_;
        return ST_NOT_SUPPORTED_;
    }

    if (proto_status) *proto_status = ST_NOT_SUPPORTED_;
    return ST_NOT_SUPPORTED_;
}

static WINAPI LONG tt_LsaEnumerateLogonSessions(ULONG *count, LsaLuid **list)
{
    if (!count || !list) return ST_INVALID_PARAMETER_;
    if (!tt_mem_writable(count, sizeof *count) || !tt_mem_writable(list, sizeof *list))
        return ST_ACCESS_VIOLATION_;
    LsaLuid *arr = (LsaLuid *)lsa_ret_alloc(sizeof(LsaLuid));
    if (!arr) return ST_NO_MEMORY_;
    arr[0] = { CURRENT_LOGON_LUID_LO, 0 };
    *count = 1;
    *list = arr;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaGetLogonSessionData(const LsaLuid *luid, SecLogonSessionData **out)
{
    if (!luid || !out) return ST_INVALID_PARAMETER_;
    if (!tt_mem_readable(luid, sizeof *luid) || !tt_mem_writable(out, sizeof *out))
        return ST_ACCESS_VIOLATION_;
    *out = nullptr;
    LsaLuid id = {};
    memcpy(&id, luid, sizeof id);

    bool is_user = (id.HighPart == 0 && id.LowPart == CURRENT_LOGON_LUID_LO);
    bool is_sys  = (id.HighPart == 0 && id.LowPart == SYSTEM_LOGON_LUID_LO);
    if (!is_user && !is_sys) return ST_NO_SUCH_LOGON_SESSION_;

    std::string uname = is_user ? user_name() : "SYSTEM";
    std::string dom   = is_user ? computer_name() : "NT AUTHORITY";
    std::string pkg   = is_user ? "NTLM" : "Negotiate";
    std::string srv   = is_user ? computer_name() : "";
    SessionSid sid    = is_user ? current_user_sid() : local_system_sid();

    tt::U16 wu(uname.c_str()), wd(dom.c_str()), wp(pkg.c_str()), ws(srv.c_str());
    size_t lu = tt_wcslen(wu.c_str()), ld = tt_wcslen(wd.c_str()), lp = tt_wcslen(wp.c_str()), ls = tt_wcslen(ws.c_str());
    size_t off_sid = 0, off_u = 0;
    if (!align8_checked(sizeof(SecLogonSessionData), &off_sid) || !align8_checked(off_sid + sid.len, &off_u))
        return ST_NO_MEMORY_;
    size_t off_d   = off_u + (lu + 1) * sizeof(WCHAR);
    size_t off_p   = off_d + (ld + 1) * sizeof(WCHAR);
    size_t off_s   = off_p + (lp + 1) * sizeof(WCHAR);
    size_t off_e   = off_s + (ls + 1) * sizeof(WCHAR);
    size_t total   = off_e + sizeof(WCHAR);   /* shared empty NUL WCHAR for optional strings */

    BYTE *blk = (BYTE *)lsa_ret_alloc(total);
    if (!blk) return ST_NO_MEMORY_;
    SecLogonSessionData *d = (SecLogonSessionData *)blk;
    auto set_u16 = [&](LsaUnicodeString &dst, size_t off, const WCHAR *src, size_t n) {
        WCHAR *p = (WCHAR *)(blk + off);
        if (n) memcpy(p, src, n * sizeof(WCHAR));
        p[n] = 0;
        dst.Length = (USHORT)(n * sizeof(WCHAR));
        dst.MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
        dst.Buffer = p;
    };
    auto set_empty = [&](LsaUnicodeString &dst) {
        dst.Length = 0;
        dst.MaximumLength = sizeof(WCHAR);
        dst.Buffer = (WCHAR *)(blk + off_e);
    };
    d->Size = (ULONG)sizeof(SecLogonSessionData);
    d->LogonId = id;
    set_u16(d->UserName, off_u, wu.c_str(), lu);
    set_u16(d->LogonDomain, off_d, wd.c_str(), ld);
    set_u16(d->AuthenticationPackage, off_p, wp.c_str(), lp);
    d->LogonType = is_user ? 2u /* Interactive */ : 0u /* UndefinedLogonType */;
    d->Session = is_user ? (tt_session0 ? 0u : 1u) : 0u;
    d->Sid = blk + off_sid;
    memcpy(d->Sid, sid.b, sid.len);
    int64_t lt = session_logon_filetime();
    d->LogonTime.QuadPart = lt;
    set_u16(d->LogonServer, off_s, ws.c_str(), ls);
    set_empty(d->DnsDomainName);
    set_empty(d->Upn);
    d->UserFlags = 0;
    d->LastLogonInfo.LastSuccessfulLogon.QuadPart = lt;
    d->LastLogonInfo.LastFailedLogon.QuadPart = 0;
    d->LastLogonInfo.FailedAttemptCountSinceLastSuccessfulLogon = 0;
    set_empty(d->LogonScript);
    set_empty(d->ProfilePath);
    set_empty(d->HomeDirectory);
    set_empty(d->HomeDirectoryDrive);
    d->LogoffTime.QuadPart = INT64_MAX;
    d->KickOffTime.QuadPart = INT64_MAX;
    d->PasswordLastSet.QuadPart = lt;
    d->PasswordCanChange.QuadPart = lt;
    d->PasswordMustChange.QuadPart = INT64_MAX;
    *out = d;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaLogonUser(HANDLE h, void *origin, int type, ULONG pkg, void *info, ULONG len, void *groups, void *src, void **prof, ULONG *plen, void *luid, HANDLE *tok, void *quotas, LONG *sub)
{
    (void)origin; (void)type; (void)info; (void)len; (void)groups; (void)src; (void)prof; (void)plen; (void)luid; (void)tok; (void)quotas;
    if (!lsa_valid_handle(h)) return ST_INVALID_HANDLE_;
    if (pkg < LSA_PKG_NEGOTIATE || pkg > LSA_PKG_CLOUDAP) return ST_NO_SUCH_PACKAGE_;
    if (sub && tt_mem_writable(sub, sizeof *sub)) *sub = ST_NOT_SUPPORTED_;
    return ST_NOT_SUPPORTED_;
}

static WINAPI LONG tt_LsaRegisterPolicyChangeNotification(int cls, HANDLE evt)
{
    if (cls < 1 || cls >= 9 /* PolicyNotifyMax */) return ST_INVALID_PARAMETER_;
    if (!evt) return ST_INVALID_HANDLE_;
    tt::Ref obj = tt::handle(evt);
    if (!obj) return ST_INVALID_HANDLE_;
    if (obj->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH_;
    tt::ScopedLock l(lsa_lock);
    /* Prune stale entries whose event handles were closed without unregistering */
    for (size_t i = lsa_policy_notifs.size(); i-- > 0;) {
        tt::Ref cur = tt::handle(lsa_policy_notifs[i].evt);
        if (!cur || cur->type != TT_OBJ_EVENT) lsa_policy_notifs.erase(lsa_policy_notifs.begin() + (long)i);
    }
    for (const auto &e : lsa_policy_notifs)
        if (e.cls == cls && e.evt == evt) return ST_SUCCESS_;
    if (lsa_policy_notifs.size() >= MAX_SESSION_HANDLES_) return ST_NO_MEMORY_;
    lsa_policy_notifs.push_back({ cls, evt });
    return ST_SUCCESS_;
}
static WINAPI LONG tt_LsaUnregisterPolicyChangeNotification(int cls, HANDLE evt)
{
    if (cls < 1 || cls >= 9 /* PolicyNotifyMax */) return ST_INVALID_PARAMETER_;
    if (!evt) return ST_INVALID_HANDLE_;
    tt::Ref obj = tt::handle(evt);
    if (!obj) {
        /* Evict any stale entry matching the closed handle before returning STATUS_INVALID_HANDLE */
        tt::ScopedLock l(lsa_lock);
        for (size_t i = lsa_policy_notifs.size(); i-- > 0;)
            if (lsa_policy_notifs[i].cls == cls && lsa_policy_notifs[i].evt == evt)
                lsa_policy_notifs.erase(lsa_policy_notifs.begin() + (long)i);
        return ST_INVALID_HANDLE_;
    }
    if (obj->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH_;
    tt::ScopedLock l(lsa_lock);
    for (size_t i = 0; i < lsa_policy_notifs.size(); i++) {
        if (lsa_policy_notifs[i].cls == cls && lsa_policy_notifs[i].evt == evt) {
            lsa_policy_notifs.erase(lsa_policy_notifs.begin() + (long)i);
            return ST_SUCCESS_;
        }
    }
    return ST_INVALID_PARAMETER_;
}

/* ------------------------------------------------------------------ wtsapi32 */

/* Session notifications (WM_WTSSESSION_CHANGE) from logind: the session of this process
 * (org.freedesktop.login1 on the system bus, GetSessionByPID, else $XDG_SESSION_ID, else "auto") is watched by a
 * native thread ("tt-wts"). Its LockedHint going on, or the Lock signal (loginctl lock-session; a locker sets the
 * hint after it), is WTS_SESSION_LOCK; the hint going off or Unlock is WTS_SESSION_UNLOCK (once per change);
 * Active going off/on (another session took the seat: user switching) is WTS_CONSOLE_DISCONNECT/CONNECT.
 * lParam is the session ID (1, WTSGetActiveConsoleSessionId's). Without a system bus or logind nothing ever
 * happens to the session, and registering still succeeds, as on Windows when nothing changes. A window that
 * is gone is dropped from the list. The thread reads LockedHint and Active when it starts, so a program that
 * registers while the session is locked hears the unlock; if the bus goes away, a later registration starts it
 * again (at most every 5 s). */
#include "user.h"
#include "dbus_dl.h"
namespace {
enum { WTS_CONSOLE_CONNECT_ = 1, WTS_CONSOLE_DISCONNECT_ = 2, WTS_SESSION_LOCK_ = 7, WTS_SESSION_UNLOCK_ = 8, WM_WTSSESSION_CHANGE_ = 0x02B1 };
struct wts_reg { HWND h; int count; };
std::vector<wts_reg> wts_regs;
pthread_mutex_t wts_lock = PTHREAD_MUTEX_INITIALIZER;
bool wts_started;
int wts_locked = -1, wts_active = -1;   /* -1: not known yet */
void wts_post(unsigned code)
{
    tt::ScopedLock l(wts_lock);
    for (size_t i = wts_regs.size(); i-- > 0;)
        if (!tt_post_native(wts_regs[i].h, WM_WTSSESSION_CHANGE_, code, 1) && !tt_window_get(wts_regs[i].h)) wts_regs.erase(wts_regs.begin() + (long)i);
}
void wts_state(int *cur, bool on, unsigned code_on, unsigned code_off)
{
    if (*cur == (int)on) return;
    bool tell = *cur >= 0 || on == (code_on == WTS_SESSION_LOCK_);   /* the first value seen: only a lock is news */
    *cur = on;
    if (tell) wts_post(on ? code_on : code_off);
}
Dbus &wdbus = tt_dbus;
/* a{sv} of PropertiesChanged: LockedHint, Active */
void wts_props(DBusMessage *m)
{
    DBusMessageIter_ it, arr;
    if (!wdbus.iter_init(m, &it) || !wdbus.iter_next(&it) || wdbus.iter_get_arg_type(&it) != 'a') return;
    wdbus.iter_recurse(&it, &arr);
    for (; wdbus.iter_get_arg_type(&arr) == 'e'; wdbus.iter_next(&arr)) {
        DBusMessageIter_ e, v; const char *k = nullptr;
        wdbus.iter_recurse(&arr, &e);
        if (wdbus.iter_get_arg_type(&e) != 's') continue;
        wdbus.iter_get_basic(&e, &k);
        wdbus.iter_next(&e); wdbus.iter_recurse(&e, &v);
        if (!k || wdbus.iter_get_arg_type(&v) != 'b') continue;
        unsigned b = 0; wdbus.iter_get_basic(&v, &b);
        if (!strcmp(k, "LockedHint")) wts_state(&wts_locked, b, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
        else if (!strcmp(k, "Active")) wts_state(&wts_active, b, WTS_CONSOLE_CONNECT_, WTS_CONSOLE_DISCONNECT_);
    }
}
std::string wts_session_path(DBusConnection *c)
{
    for (int how = 0; how < 3; how++) {
        const char *sid = getenv("XDG_SESSION_ID");
        if (how == 1 && (!sid || !wdbus.validate_utf8(sid, nullptr))) continue;   /* (libdbus aborts on invalid UTF-8) */
        DBusMessage *q = wdbus.new_method_call("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager",
                                               how == 0 ? "GetSessionByPID" : "GetSession");
        if (!q) return "";
        wdbus.set_auto_start(q, 0);
        DBusMessageIter_ it; wdbus.iter_init_append(q, &it);
        if (how == 0) { uint32_t pid = (uint32_t)getpid(); wdbus.iter_append_basic(&it, 'u', &pid); }
        else tt_dbus_append_str(&it, how == 1 ? sid : "auto");
        DBusError_ err; wdbus.error_init(&err);
        DBusMessage *r = wdbus.send_with_reply_and_block(c, q, 2000, &err);
        wdbus.message_unref(q);
        if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
        if (!r) continue;
        DBusMessageIter_ ri; const char *path = nullptr;
        if (wdbus.iter_init(r, &ri) && wdbus.iter_get_arg_type(&ri) == 'o') wdbus.iter_get_basic(&ri, &path);
        std::string p = path ? path : "";
        wdbus.message_unref(r);
        if (!p.empty()) return p;
    }
    return "";
}
/* a boolean property of the session (Properties.Get); -1: no answer */
int wts_get(DBusConnection *c, const std::string &path, const char *name)
{
    DBusMessage *q = wdbus.new_method_call("org.freedesktop.login1", path.c_str(), "org.freedesktop.DBus.Properties", "Get");
    if (!q) return -1;
    wdbus.set_auto_start(q, 0);
    DBusMessageIter_ it; wdbus.iter_init_append(q, &it);
    tt_dbus_append_str(&it, "org.freedesktop.login1.Session"); tt_dbus_append_str(&it, name);
    DBusError_ err; wdbus.error_init(&err);
    DBusMessage *r = wdbus.send_with_reply_and_block(c, q, 2000, &err);
    wdbus.message_unref(q);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    if (!r) return -1;
    int out = -1;
    DBusMessageIter_ ri, var;
    if (wdbus.iter_init(r, &ri) && wdbus.iter_get_arg_type(&ri) == 'v') {
        wdbus.iter_recurse(&ri, &var);
        if (wdbus.iter_get_arg_type(&var) == 'b') { unsigned b = 0; wdbus.iter_get_basic(&var, &b); out = b != 0; }
    }
    wdbus.message_unref(r);
    return out;
}
void wts_stopped()   /* the thread ended (no bus, the bus went): a later registration may start it again */
{
    tt::ScopedLock l(wts_lock);
    wts_started = false;
}
void *wts_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-wts");
    if (!tt_dbus_load()) { wts_stopped(); return nullptr; }
    DBusError_ err; wdbus.error_init(&err);
    DBusConnection *c = wdbus.bus_get_private(TT_DBUS_SYSTEM, &err);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    if (!c) { TT_TRACE("WTSRegisterSessionNotification: no system bus: no session notifications\n"); wts_stopped(); return nullptr; }
    wdbus.set_exit_on_disconnect(c, 0);
    std::string path = wts_session_path(c);
    if (path.empty()) { TT_TRACE("WTSRegisterSessionNotification: no logind session: no session notifications\n"); wdbus.connection_close(c); wdbus.connection_unref(c); wts_stopped(); return nullptr; }
    std::string rule = "type='signal',sender='org.freedesktop.login1',path='" + path + "'";
    wdbus.bus_add_match(c, rule.c_str(), &err);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    /* where the session is now (after subscribing: no change is missed): a session that is locked when the
     * program registers tells it the unlock */
    int v;
    if ((v = wts_get(c, path, "LockedHint")) >= 0 && wts_locked < 0) wts_locked = v;
    if ((v = wts_get(c, path, "Active")) >= 0 && wts_active < 0) wts_active = v;
    while (wdbus.read_write(c, -1)) {
        while (DBusMessage *m = wdbus.pop_message(c)) {
            if (wdbus.is_signal(m, "org.freedesktop.DBus.Properties", "PropertiesChanged")) wts_props(m);
            else if (wdbus.is_signal(m, "org.freedesktop.login1.Session", "Lock")) wts_state(&wts_locked, true, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
            else if (wdbus.is_signal(m, "org.freedesktop.login1.Session", "Unlock")) wts_state(&wts_locked, false, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
            wdbus.message_unref(m);
        }
    }
    wdbus.connection_close(c); wdbus.connection_unref(c);
    wts_stopped();
    return nullptr;
}
}
/* NOTIFY_FOR_THIS_SESSION (0) or NOTIFY_FOR_ALL_SESSIONS (1): one session either way. Registering twice
 * needs two unregistrations, as on Windows. */
static WINAPI BOOL tt_WTSRegisterSessionNotification(HWND h, DWORD flags)
{
    if (flags > 1 || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::ScopedLock l(wts_lock);
    bool found = false;
    for (wts_reg &r : wts_regs) if (r.h == h) { r.count++; found = true; }
    if (!found) wts_regs.push_back({ h, 1 });
    static uint64_t last_start;   /* (under wts_lock) a bus that is not there is asked again at most every 5 s */
    if (!wts_started && (!last_start || tt_tick_ms() - last_start >= 5000)) {
        last_start = tt_tick_ms();
        pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
        pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
        wts_started = pthread_create(&t, &at, wts_thread, nullptr) == 0;
        pthread_attr_destroy(&at);
    }
    return TRUE;
}
static WINAPI BOOL tt_WTSUnRegisterSessionNotification(HWND h)
{
    tt::ScopedLock l(wts_lock);
    for (size_t i = 0; i < wts_regs.size(); i++)
        if (wts_regs[i].h == h) { if (!--wts_regs[i].count) wts_regs.erase(wts_regs.begin() + (long)i); return TRUE; }
    return TRUE;   /* not registered: nothing to undo (Wine's answer too; Windows documents no failure for it) */
}
/* Server handle table for WTSOpenServer{,Ex}{A,W} / WTSCloseServer */
namespace {
constexpr DWORD ERR_CTX_WINSTATION_NOT_FOUND_ = 7022;
constexpr DWORD ERR_CTX_NOT_CONSOLE_          = 7024;
constexpr DWORD ERR_RPC_SERVER_UNAVAILABLE_   = 1722;

pthread_mutex_t wts_srv_lock = PTHREAD_MUTEX_INITIALIZER;
struct WtsServer { std::string name; bool is_ex; };
std::unordered_map<uintptr_t, WtsServer> wts_srv_handles;
enum class WtsAllocKind : uint8_t { Generic, ProcessInfoLevel0, ProcessInfoLevel1, SessionInfoLevel1 };
std::unordered_map<void *, WtsAllocKind> wts_allocs;
uint32_t wts_srv_next_id = 1;
bool wts_child_sessions_enabled = false;

void *wts_alloc(size_t n, WtsAllocKind kind = WtsAllocKind::Generic)
{
    void *p = calloc(1, n ? n : 1);
    if (p) {
        tt::ScopedLock l(wts_srv_lock);
        wts_allocs[p] = kind;
    }
    return p;
}
bool wts_free_tracked(void *p, bool check_kind, WtsAllocKind want_kind)
{
    if (!p) return true;
    {
        tt::ScopedLock l(wts_srv_lock);
        auto it = wts_allocs.find(p);
        if (it == wts_allocs.end()) return false;
        if (check_kind && it->second != want_kind) return false;
        wts_allocs.erase(it);
    }
    free(p);
    return true;
}

struct WtsUserCfg {
    DWORD InheritInitialProgram = 1;
    DWORD AllowLogonTerminalServer = 1;
    DWORD TimeoutSettingsConnections = 0;
    DWORD TimeoutSettingsDisconnections = 0;
    DWORD TimeoutSettingsIdle = 0;
    DWORD DeviceClientDrives = 1;
    DWORD DeviceClientPrinters = 1;
    DWORD ClientDefaultPrinter = 1;
    DWORD BrokenTimeoutSettings = 0;
    DWORD ReconnectSettings = 0;
    DWORD ModemCallbackSettings = 0;
    DWORD ShadowingSettings = 0;
    DWORD TerminalServerRemoteHomeDir = 0;
    std::string InitialProgram;
    std::string WorkDirectory;
    std::string ModemCallbackPhoneNumber;
    std::string TerminalServerProfilePath;
    std::string TerminalServerHomeDir;
    std::string TerminalServerHomeDirDrive;
};
std::unordered_map<std::string, WtsUserCfg> wts_user_cfgs;

bool wts_is_local_host(const std::string &raw)
{
    std::string s = raw;
    while (s.size() >= 1 && s[0] == '\\') s.erase(s.begin());
    if (s.empty() || s == "." || !strcasecmp(s.c_str(), "localhost") || s == "127.0.0.1" || s == "::1")
        return true;
    if (!strcasecmp(s.c_str(), computer_name().c_str()))
        return true;
    char hn[256] = {};
    if (gethostname(hn, sizeof hn - 1) == 0 && hn[0] && !strcasecmp(s.c_str(), hn))
        return true;
    return false;
}
HANDLE wts_open_server_impl(const std::string &name, bool has_name, bool is_ex)
{
    if (has_name && !wts_is_local_host(name)) {
        tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_);
        return nullptr;
    }
    tt::ScopedLock l(wts_srv_lock);
    if (wts_srv_handles.size() >= MAX_SESSION_HANDLES_) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t h = 0;
    do {
        uint32_t id = wts_srv_next_id++;
        if (wts_srv_next_id > 0x00FFFFFFu) wts_srv_next_id = 1;
        h = (uintptr_t)0x57540000u + ((uintptr_t)id << 2);
    } while (wts_srv_handles.count(h));
    wts_srv_handles[h] = { has_name ? name : computer_name(), is_ex };
    return (HANDLE)h;
}
bool wts_is_valid_server(HANDLE srv)
{
    if (!srv) return true;   /* WTS_CURRENT_SERVER_HANDLE == NULL */
    tt::ScopedLock l(wts_srv_lock);
    return wts_srv_handles.count((uintptr_t)srv) != 0;
}
bool wts_is_valid_session(DWORD s) { return s == 0 || s == 1 || s == 0xFFFFFFFFu; }

struct ProcEntry {
    DWORD pid = 0;
    DWORD session_id = 1;
    std::string name;
    SessionSid sid = {};
    DWORD threads = 1;
    DWORD handles = 0;
    DWORD pagefile = 0;
    DWORD peak_pagefile = 0;
    DWORD wss = 0;
    DWORD peak_wss = 0;
    int64_t user_time = 0;
    int64_t kernel_time = 0;
};
DWORD clamp_kb_to_bytes_dw(unsigned long long kb)
{
    unsigned long long b = kb > (0xFFFFFFFFull / 1024ull) ? 0xFFFFFFFFull : kb * 1024ull;
    return (DWORD)b;
}
std::vector<ProcEntry> collect_linux_procs(DWORD session_filter, bool ex)
{
    std::vector<ProcEntry> out;
    DIR *d = opendir("/proc");
    if (!d) return out;
    long clk = sysconf(_SC_CLK_TCK);
    if (clk <= 0) clk = 100;
    DWORD self_pid = (DWORD)getpid();
    std::string self_win_name;
    {
        typedef DWORD (WINAPI *gmfn_t)(HMODULE, WCHAR *, DWORD);
        gmfn_t gmfn = (gmfn_t)tt_builtin_lookup("kernel32", "GetModuleFileNameW");
        if (gmfn) {
            WCHAR pbuf[520] = {};
            DWORD n = gmfn(nullptr, pbuf, 512);
            if (n && n < 512) {
                const WCHAR *b = pbuf;
                for (const WCHAR *p = pbuf; *p; p++) if (*p == '\\' || *p == '/') b = p + 1;
                tt::U8 bn(b);
                if (bn.c_str() && *bn.c_str()) self_win_name = bn.c_str();
            }
        }
    }
    while (dirent *e = readdir_eintr(d)) {
        const char *p = e->d_name;
        if (*p < '0' || *p > '9') continue;
        char *end = nullptr;
        unsigned long pv = strtoul(p, &end, 10);
        if (!end || *end != '\0' || pv == 0 || pv > 0x7FFFFFFFul) continue;
        DWORD pid = (DWORD)pv;

        char path[64];
        snprintf(path, sizeof path, "/proc/%u/status", (unsigned)pid);
        FILE *f = fopen_eintr(path, "r");
        if (!f) continue;

        ProcEntry pe;
        pe.pid = pid;
        uid_t uid = (uid_t)-1;
        unsigned long long vmrss = 0, vmhwm = 0, vmsize = 0, vmpeak = 0, vmswap = 0, vmdata = 0;
        char line[512];
        while (fgets_eintr(line, sizeof line, f)) {
            if (!strncmp(line, "Name:\t", 6)) {
                size_t l = strlen(line + 6);
                while (l > 0 && (line[6 + l - 1] == '\n' || line[6 + l - 1] == '\r')) l--;
                pe.name.assign(line + 6, l);
            } else if (!strncmp(line, "Uid:\t", 5)) {
                unsigned u = 0;
                if (sscanf(line + 5, "%u", &u) == 1) uid = (uid_t)u;
            } else if (!strncmp(line, "Threads:\t", 9)) {
                unsigned t = 0;
                if (sscanf(line + 9, "%u", &t) == 1 && t > 0) pe.threads = t;
            } else if (!strncmp(line, "VmRSS:", 6)) {
                sscanf(line + 6, "%llu", &vmrss);
            } else if (!strncmp(line, "VmHWM:", 6)) {
                sscanf(line + 6, "%llu", &vmhwm);
            } else if (!strncmp(line, "VmSize:", 7)) {
                sscanf(line + 7, "%llu", &vmsize);
            } else if (!strncmp(line, "VmPeak:", 7)) {
                sscanf(line + 7, "%llu", &vmpeak);
            } else if (!strncmp(line, "VmSwap:", 7)) {
                sscanf(line + 7, "%llu", &vmswap);
            } else if (!strncmp(line, "VmData:", 7)) {
                sscanf(line + 7, "%llu", &vmdata);
            }
        }
        fclose(f);
        if (pid == self_pid && !self_win_name.empty()) pe.name = self_win_name;
        if (pe.name.empty()) continue;

        if (pid == self_pid) pe.session_id = tt_session0 ? 0u : 1u;
        else pe.session_id = (uid == getuid()) ? 1u : 0u;

        if (session_filter != 0xFFFFFFFEu /* WTS_ANY_SESSION */) {
            DWORD want = (session_filter == 0xFFFFFFFFu) ? (tt_session0 ? 0u : 1u) : session_filter;
            if (pe.session_id != want) continue;
        }

        pe.sid = (uid == (uid_t)-1) ? local_system_sid() : sid_for_uid(uid);

        if (ex) {
            pe.wss = clamp_kb_to_bytes_dw(vmrss);
            pe.peak_wss = clamp_kb_to_bytes_dw(vmhwm >= vmrss ? vmhwm : vmrss);
            unsigned long long pf = vmdata + vmswap;
            if (!pf) pf = vmsize;
            pe.pagefile = clamp_kb_to_bytes_dw(pf);
            pe.peak_pagefile = clamp_kb_to_bytes_dw(vmpeak >= pf ? vmpeak : pf);

            snprintf(path, sizeof path, "/proc/%u/stat", (unsigned)pid);
            if (FILE *sf = fopen_eintr(path, "r")) {
                char sb[1024];
                if (fgets_eintr(sb, sizeof sb, sf)) {
                    char *rp = strrchr(sb, ')');
                    if (rp && rp[1] == ' ') {
                        unsigned long long ut = 0, st = 0;
                        /* fields after ') ': state(3) ppid(4) pgrp(5) session(6) tty(7) tpgid(8) flags(9) minflt(10) cminflt(11) majflt(12) cmajflt(13) utime(14) stime(15) */
                        if (sscanf(rp + 2, "%*c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu %llu", &ut, &st) == 2) {
                            unsigned long long uclk = (unsigned long long)clk;
                            pe.user_time = (int64_t)((ut / uclk) * 10000000ull + (ut % uclk) * 10000000ull / uclk);
                            pe.kernel_time = (int64_t)((st / uclk) * 10000000ull + (st % uclk) * 10000000ull / uclk);
                        }
                    }
                }
                fclose(sf);
            }
            snprintf(path, sizeof path, "/proc/%u/fd", (unsigned)pid);
            if (DIR *fd = opendir(path)) {
                DWORD hc = 0;
                while (dirent *fe = readdir_eintr(fd)) {
                    if (fe->d_name[0] != '.') hc++;
                }
                closedir(fd);
                pe.handles = hc;
            }
        }
        out.push_back(std::move(pe));
    }
    closedir(d);
    return out;
}

template <class C> struct WtsProcInfo0 {
    DWORD SessionId;
    DWORD ProcessId;
    C *pProcessName;
    void *pUserSid;
};
template <class C> struct WtsProcInfo1 {
    DWORD SessionId;
    DWORD ProcessId;
    C *pProcessName;
    void *pUserSid;
    DWORD NumberOfThreads;
    DWORD HandleCount;
    DWORD PagefileUsage;
    DWORD PeakPagefileUsage;
    DWORD WorkingSetSize;
    DWORD PeakWorkingSetSize;
    WinLargeInt UserTime;
    WinLargeInt KernelTime;
};
static_assert(sizeof(WtsProcInfo0<char>) == (TT_64 ? 24 : 16), "WTS_PROCESS_INFOA ABI size");
static_assert(sizeof(WtsProcInfo1<char>) == (TT_64 ? 64 : 56), "WTS_PROCESS_INFO_EXA ABI size");
static_assert(offsetof(WtsProcInfo1<char>, UserTime) == (TT_64 ? 48 : 40), "WTS_PROCESS_INFO_EXA UserTime offset");

template <class C> struct WtsSessInfo1 {
    DWORD ExecEnvId;
    DWORD State;
    DWORD SessionId;
    C *pSessionName;
    C *pHostName;
    C *pUserName;
    C *pDomainName;
    C *pFarmName;
};
static_assert(sizeof(WtsSessInfo1<char>) == (TT_64 ? 56 : 32), "WTS_SESSION_INFO_1A ABI size");

template <class C> std::vector<C> wts_encode_str(const std::string &s);
template <> std::vector<WCHAR> wts_encode_str<WCHAR>(const std::string &s)
{
    tt::U16 w(s.c_str());
    size_t n = tt_wcslen(w.c_str());
    std::vector<WCHAR> out(n + 1);
    memcpy(out.data(), w.c_str(), (n + 1) * sizeof(WCHAR));
    return out;
}
template <> std::vector<char> wts_encode_str<char>(const std::string &s)
{
    tt::UA a(s.c_str());
    const char *p = a.c_str() ? a.c_str() : "";
    size_t n = strlen(p);
    std::vector<char> out(n + 1);
    memcpy(out.data(), p, n + 1);
    return out;
}

template <class C, bool EX>
BOOL enum_processes_impl(HANDLE srv, DWORD session_filter, void **out, DWORD *count)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || !count || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(count, sizeof *count)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *out = nullptr;
    *count = 0;

    std::vector<ProcEntry> procs = collect_linux_procs(session_filter, EX);
    if (procs.empty()) return TRUE;

    std::vector<std::vector<C>> names;
    names.reserve(procs.size());
    size_t elem_sz = EX ? sizeof(WtsProcInfo1<C>) : sizeof(WtsProcInfo0<C>);
    size_t total = 0;
    if (!tt::checked_mul(procs.size(), elem_sz, &total) || !align8_checked(total, &total)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    size_t sid_base = total;
    for (const auto &pr : procs) {
        size_t s = 0;
        if (!align8_checked(pr.sid.len, &s) || !tt::checked_add(total, s, &total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
        }
    }
    size_t str_base = total;
    for (const auto &pr : procs) {
        names.push_back(wts_encode_str<C>(pr.name));
        size_t nb = 0;
        if (!tt::checked_mul(names.back().size(), sizeof(C), &nb) || !tt::checked_add(total, nb, &total)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
    }

    BYTE *blk = (BYTE *)wts_alloc(total, EX ? WtsAllocKind::ProcessInfoLevel1 : WtsAllocKind::ProcessInfoLevel0);
    if (!blk) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t sid_off = sid_base;
    size_t str_off = str_base;
    for (size_t i = 0; i < procs.size(); i++) {
        const auto &pr = procs[i];
        void *psid = blk + sid_off;
        memcpy(psid, pr.sid.b, pr.sid.len);
        size_t sa = 0;
        align8_checked(pr.sid.len, &sa);
        sid_off += sa;

        C *pname = (C *)(blk + str_off);
        size_t nb = names[i].size() * sizeof(C);
        memcpy(pname, names[i].data(), nb);
        str_off += nb;

        if constexpr (EX) {
            WtsProcInfo1<C> *arr = (WtsProcInfo1<C> *)blk;
            arr[i].SessionId = pr.session_id;
            arr[i].ProcessId = pr.pid;
            arr[i].pProcessName = pname;
            arr[i].pUserSid = psid;
            arr[i].NumberOfThreads = pr.threads;
            arr[i].HandleCount = pr.handles;
            arr[i].PagefileUsage = pr.pagefile;
            arr[i].PeakPagefileUsage = pr.peak_pagefile;
            arr[i].WorkingSetSize = pr.wss;
            arr[i].PeakWorkingSetSize = pr.peak_wss;
            arr[i].UserTime.QuadPart = pr.user_time;
            arr[i].KernelTime.QuadPart = pr.kernel_time;
        } else {
            WtsProcInfo0<C> *arr = (WtsProcInfo0<C> *)blk;
            arr[i].SessionId = pr.session_id;
            arr[i].ProcessId = pr.pid;
            arr[i].pProcessName = pname;
            arr[i].pUserSid = psid;
        }
    }
    *out = blk;
    *count = (DWORD)procs.size();
    return TRUE;
}
} // namespace

static WINAPI HANDLE tt_WTSOpenServerW(const WCHAR *name)
{
    if (!name) return wts_open_server_impl("", false, false);
    size_t n = 0;
    if (!tt_safe_wcsnlen(name, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    std::u16string w((const char16_t *)name, n);
    tt::U8 u8((const WCHAR *)w.c_str());
    return wts_open_server_impl(u8.c_str() ? u8.c_str() : "", true, false);
}
static WINAPI HANDLE tt_WTSOpenServerA(const char *name)
{
    if (!name) return wts_open_server_impl("", false, false);
    size_t n = 0;
    if (!tt_safe_strnlen(name, 1, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return wts_open_server_impl(std::string(name, n), true, false);
}
static WINAPI HANDLE tt_WTSOpenServerExW(const WCHAR *name)
{
    if (!name) return wts_open_server_impl("", false, true);
    size_t n = 0;
    if (!tt_safe_wcsnlen(name, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    std::u16string w((const char16_t *)name, n);
    tt::U8 u8((const WCHAR *)w.c_str());
    return wts_open_server_impl(u8.c_str() ? u8.c_str() : "", true, true);
}
static WINAPI HANDLE tt_WTSOpenServerExA(const char *name)
{
    if (!name) return wts_open_server_impl("", false, true);
    size_t n = 0;
    if (!tt_safe_strnlen(name, 1, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return nullptr; }
    return wts_open_server_impl(std::string(name, n), true, true);
}
static WINAPI void tt_WTSCloseServer(HANDLE srv)
{
    if (!srv) return;
    tt::ScopedLock l(wts_srv_lock);
    wts_srv_handles.erase((uintptr_t)srv);
}

/* the Ex forms name a server: WTS_CURRENT_SERVER_HANDLE (NULL) or a handle from WTSOpenServer{,Ex} */
static WINAPI BOOL tt_WTSRegisterSessionNotificationEx(HANDLE srv, HWND h, DWORD flags)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return tt_WTSRegisterSessionNotification(h, flags);
}
static WINAPI BOOL tt_WTSUnRegisterSessionNotificationEx(HANDLE srv, HWND h)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return tt_WTSUnRegisterSessionNotification(h);
}
static WINAPI DWORD tt_WTSGetActiveConsoleSessionId(void) { return 1; }
static WINAPI void tt_WTSFreeMemory(void *p) { (void)wts_free_tracked(p, false, WtsAllocKind::Generic); }
static WINAPI BOOL tt_WTSFreeMemoryExW(DWORD cls, void *p, ULONG count)
{
    (void)count;
    WtsAllocKind want = WtsAllocKind::Generic;
    switch (cls) {
    case 0: want = WtsAllocKind::ProcessInfoLevel0; break;
    case 1: want = WtsAllocKind::ProcessInfoLevel1; break;
    case 2: want = WtsAllocKind::SessionInfoLevel1; break;
    default: tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!p) return TRUE;
    if (!wts_free_tracked(p, true, want)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WTSFreeMemoryExA(DWORD cls, void *p, ULONG count) { return tt_WTSFreeMemoryExW(cls, p, count); }

/* WTS_INFO_CLASS: strings are WCHAR, numbers DWORD (USHORT for protocol/product id, BYTE for IsRemoteSession) */
static WINAPI BOOL tt_WTSQuerySessionInformationW(HANDLE srv, DWORD session, int cls, WCHAR **out, DWORD *bytes)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || !bytes || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(bytes, sizeof *bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    bool is_sess0 = (session == 0) || (session == 0xFFFFFFFFu && tt_session0);
    auto str = [&](const std::string &s) -> BOOL {
        tt::U16 w(s.c_str()); size_t n = (tt_wcslen(w.c_str()) + 1) * 2;
        *out = (WCHAR *)wts_alloc(n);
        if (!*out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(*out, w.c_str(), n); *bytes = (DWORD)n; return TRUE;
    };
    auto num = [&](DWORD v, DWORD sz) -> BOOL {
        *out = (WCHAR *)wts_alloc(8);
        if (!*out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(*out, &v, sz); *bytes = sz; return TRUE;
    };
    switch (cls) {
    case 0: return str("");                                         /* WTSInitialProgram */
    case 1: return str(is_sess0 ? "Services" : "Console");          /* WTSApplicationName (legacy compat) */
    case 2: return str("");                                         /* WTSWorkingDirectory */
    case 4: return num(is_sess0 ? 0u : 1u, 4);                      /* WTSSessionId */
    case 5: return str(is_sess0 ? "" : user_name());                /* WTSUserName */
    case 6: return str(is_sess0 ? "Services" : "Console");          /* WTSWinStationName */
    case 7: return str(is_sess0 ? "" : computer_name());            /* WTSDomainName */
    case 8: return num(is_sess0 ? 4u : 0u, 4);                      /* WTSConnectState: WTSDisconnected / WTSActive */
    case 9: return num(0, 4);                                       /* WTSClientBuildNumber */
    case 10: return str("");                                        /* WTSClientName */
    case 11: return str("");                                        /* WTSClientDirectory */
    case 12: return num(0, 2);                                      /* WTSClientProductId */
    case 13: return num(0, 4);                                      /* WTSClientHardwareId */
    case 16: return num(0, 2);                                      /* WTSClientProtocolType: console */
    case 29: return num(0, 1);                                      /* WTSIsRemoteSession: FALSE */
    }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSQuerySessionInformationA(HANDLE srv, DWORD session, int cls, char **out, DWORD *bytes)
{
    if (!out || !bytes || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(bytes, sizeof *bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    WCHAR *w = nullptr; DWORD n = 0;
    if (!tt_WTSQuerySessionInformationW(srv, session, cls, &w, &n)) return FALSE;
    if (cls == 4 || cls == 8 || cls == 9 || cls == 12 || cls == 13 || cls == 16 || cls == 29) {
        *out = (char *)w; *bytes = n; return TRUE;
    }
    tt::A8 s(w);
    tt_WTSFreeMemory(w);
    size_t l = strlen(s.c_str()) + 1;
    *out = (char *)wts_alloc(l);
    if (!*out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(*out, s.c_str(), l); *bytes = (DWORD)l;
    return TRUE;
}
static WINAPI BOOL tt_WTSSetSessionInformationW(HANDLE srv, DWORD session, int cls, void *buf, DWORD cb)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    if (cb && (!buf || !tt_mem_readable(buf, cb))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    (void)cls;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSSetSessionInformationA(HANDLE srv, DWORD session, int cls, void *buf, DWORD cb)
{
    return tt_WTSSetSessionInformationW(srv, session, cls, buf, cb);
}

/* WTSSendMessage: a message box on a session's desktop, as the Terminal Services' message service shows it (no owner,
 * topmost). The title and the message are counted in bytes and need no terminator. Wait: the button pressed, IDTIMEOUT
 * (32000) when Timeout seconds (0: no limit) ran out; without waiting the box is shown on a thread of its own and the
 * answer is IDASYNC (32001). Session 0 has no interactive desktop: nothing is shown, a waiting caller gets IDTIMEOUT
 * once its time ran out (at once without a limit: nobody can ever answer). A session that does not exist fails with
 * ERROR_CTX_WINSTATION_NOT_FOUND, a server other than the local one with ERROR_INVALID_HANDLE. */
namespace {
struct wts_msg { std::u16string title, text; DWORD style, ms; };
typedef int (WINAPI *mbt_t)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
int wts_show(const wts_msg &m)
{
    mbt_t box = (mbt_t)tt_builtin_lookup("user32", "MessageBoxTimeoutW");
    return box(nullptr, (LPCWSTR)m.text.c_str(), (LPCWSTR)m.title.c_str(), m.style | 0x40000 /* MB_TOPMOST */, 0, m.ms);
}
WINAPI DWORD wts_box_thread(void *p)
{
    wts_msg *m = (wts_msg *)p;
    wts_show(*m);
    delete m;
    return 0;
}
}
static WINAPI BOOL tt_WTSSendMessageW(HANDLE srv, DWORD session, LPWSTR title, DWORD title_len, LPWSTR msg, DWORD msg_len,
                                      DWORD style, DWORD timeout, DWORD *response, BOOL wait)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!response || (title_len && !title) || (msg_len && !msg)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    if (session == 0) {
        typedef void (WINAPI *sleep_t)(DWORD);
        if (wait && timeout) ((sleep_t)tt_builtin_lookup("kernel32", "Sleep"))(timeout > 0xFFFFFFFEu / 1000 ? 0xFFFFFFFEu : timeout * 1000);
        *response = wait ? 32000 /* IDTIMEOUT */ : 32001 /* IDASYNC */;
        return TRUE;
    }
    wts_msg *m = new wts_msg{ std::u16string((const char16_t *)title, title_len / 2), std::u16string((const char16_t *)msg, msg_len / 2),
                              style, timeout ? (timeout > 0xFFFFFFFEu / 1000 ? 0xFFFFFFFEu : timeout * 1000) : 0xFFFFFFFFu };
    for (std::u16string *s : { &m->title, &m->text }) { size_t z = s->find(u'\0'); if (z != std::u16string::npos) s->resize(z); }
    if (wait) {
        int r = wts_show(*m);
        delete m;
        if (!r) return FALSE;   /* MessageBox's error (an unknown style) */
        *response = (DWORD)r;
        return TRUE;
    }
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE t = ((ct_t)tt_builtin_lookup("kernel32", "CreateThread"))(nullptr, 0, wts_box_thread, m, 0, nullptr);
    if (!t) { delete m; return FALSE; }
    ((BOOL (WINAPI *)(HANDLE))tt_builtin_lookup("kernel32", "CloseHandle"))(t);
    *response = 32001;   /* IDASYNC */
    return TRUE;
}
static WINAPI BOOL tt_WTSSendMessageA(HANDLE srv, DWORD session, LPSTR title, DWORD title_len, LPSTR msg, DWORD msg_len,
                                      DWORD style, DWORD timeout, DWORD *response, BOOL wait)
{
    if ((title_len && !title) || (msg_len && !msg)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    /* the ANSI code page, as Windows converts */
    typedef int (WINAPI *mb_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    mb_t mb = (mb_t)tt_builtin_lookup("kernel32", "MultiByteToWideChar");
    std::u16string wt(title_len, u'\0'), wx(msg_len, u'\0');
    int nt = title_len ? mb(0 /* CP_ACP */, 0, title, (int)title_len, (LPWSTR)wt.data(), (int)title_len) : 0;
    int nx = msg_len ? mb(0, 0, msg, (int)msg_len, (LPWSTR)wx.data(), (int)msg_len) : 0;
    return tt_WTSSendMessageW(srv, session, (LPWSTR)wt.data(), (DWORD)nt * 2, (LPWSTR)wx.data(),
                              (DWORD)nx * 2, style, timeout, response, wait);
}

/* the sessions: 0 (services, no user: WTSDisconnected) and 1 (the user's console, WTSActive), as on a
 * Windows desktop; one block (WTS_SESSION_INFO array, then the names) freed with WTSFreeMemory */
template <class C> static BOOL enum_sessions(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || !count || reserved || version != 1 || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(count, sizeof *count)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    struct Info { DWORD id; C *name; DWORD state; };
    static const char *const names[2] = { "Services", "Console" };
    size_t sz = 2 * sizeof(Info) + (9 + 8) * sizeof(C);
    Info *v = (Info *)wts_alloc(sz, WtsAllocKind::Generic);
    if (!v) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    C *str = (C *)(v + 2);
    for (int i = 0; i < 2; i++) {
        v[i].id = (DWORD)i; v[i].state = i ? 0 /* WTSActive */ : 4 /* WTSDisconnected */; v[i].name = str;
        for (const char *c = names[i]; ; c++) { *str++ = (C)*c; if (!*c) break; }
    }
    *out = v; *count = 2;
    return TRUE;
}
static WINAPI BOOL tt_WTSEnumerateSessionsW(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count) { return enum_sessions<WCHAR>(srv, reserved, version, out, count); }
static WINAPI BOOL tt_WTSEnumerateSessionsA(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count) { return enum_sessions<char>(srv, reserved, version, out, count); }

template <class C> static BOOL enum_sessions_ex(HANDLE srv, DWORD *level, DWORD filter, void **out, DWORD *count)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!level || !out || !count || filter ||
        !tt_mem_writable(level, sizeof *level) || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(count, sizeof *count)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (*level != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto s0 = wts_encode_str<C>("Services");
    auto s1 = wts_encode_str<C>("Console");
    auto su = wts_encode_str<C>(user_name());
    auto sd = wts_encode_str<C>(computer_name());
    size_t sz = 2 * sizeof(WtsSessInfo1<C>) + (s0.size() + s1.size() + su.size() + sd.size()) * sizeof(C);
    BYTE *blk = (BYTE *)wts_alloc(sz, WtsAllocKind::SessionInfoLevel1);
    if (!blk) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    WtsSessInfo1<C> *v = (WtsSessInfo1<C> *)blk;
    C *p = (C *)(v + 2);
    auto put = [&](const std::vector<C> &src) -> C * {
        C *r = p;
        memcpy(p, src.data(), src.size() * sizeof(C));
        p += src.size();
        return r;
    };
    v[0].ExecEnvId = 0; v[0].State = 4 /* WTSDisconnected */; v[0].SessionId = 0; v[0].pSessionName = put(s0);
    v[1].ExecEnvId = 0; v[1].State = 0 /* WTSActive */;       v[1].SessionId = 1; v[1].pSessionName = put(s1);
    v[1].pUserName = put(su); v[1].pDomainName = put(sd);
    *out = v;
    *count = 2;
    return TRUE;
}
static WINAPI BOOL tt_WTSEnumerateSessionsExW(HANDLE srv, DWORD *level, DWORD filter, void **out, DWORD *count) { return enum_sessions_ex<WCHAR>(srv, level, filter, out, count); }
static WINAPI BOOL tt_WTSEnumerateSessionsExA(HANDLE srv, DWORD *level, DWORD filter, void **out, DWORD *count) { return enum_sessions_ex<char>(srv, level, filter, out, count); }

static WINAPI BOOL tt_WTSEnumerateProcessesW(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count)
{
    if (reserved || version != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_processes_impl<WCHAR, false>(srv, 0xFFFFFFFEu /* WTS_ANY_SESSION */, out, count);
}
static WINAPI BOOL tt_WTSEnumerateProcessesA(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count)
{
    if (reserved || version != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return enum_processes_impl<char, false>(srv, 0xFFFFFFFEu /* WTS_ANY_SESSION */, out, count);
}
static WINAPI BOOL tt_WTSEnumerateProcessesExW(HANDLE srv, DWORD *level, DWORD session_id, void **out, DWORD *count)
{
    if (!level || !tt_mem_writable(level, sizeof *level)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (*level == 0) return enum_processes_impl<WCHAR, false>(srv, session_id, out, count);
    if (*level == 1) return enum_processes_impl<WCHAR, true>(srv, session_id, out, count);
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_WTSEnumerateProcessesExA(HANDLE srv, DWORD *level, DWORD session_id, void **out, DWORD *count)
{
    if (!level || !tt_mem_writable(level, sizeof *level)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (*level == 0) return enum_processes_impl<char, false>(srv, session_id, out, count);
    if (*level == 1) return enum_processes_impl<char, true>(srv, session_id, out, count);
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}

template <class C> static BOOL enum_servers_impl(const C *domain, DWORD reserved, DWORD version, void **out, DWORD *count)
{
    if (reserved || version != 1 || !out || !count ||
        !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(count, sizeof *count)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (domain) {
        size_t n = 0;
        if (!tt_safe_strnlen(domain, sizeof(C), 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    struct SrvInfo { C *pServerName; };
    auto sn = wts_encode_str<C>(computer_name());
    size_t sz = sizeof(SrvInfo) + sn.size() * sizeof(C);
    BYTE *blk = (BYTE *)wts_alloc(sz, WtsAllocKind::Generic);
    if (!blk) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    SrvInfo *si = (SrvInfo *)blk;
    C *p = (C *)(si + 1);
    memcpy(p, sn.data(), sn.size() * sizeof(C));
    si->pServerName = p;
    *out = si;
    *count = 1;
    return TRUE;
}
static WINAPI BOOL tt_WTSEnumerateServersW(const WCHAR *domain, DWORD reserved, DWORD version, void **out, DWORD *count) { return enum_servers_impl<WCHAR>(domain, reserved, version, out, count); }
static WINAPI BOOL tt_WTSEnumerateServersA(const char *domain, DWORD reserved, DWORD version, void **out, DWORD *count) { return enum_servers_impl<char>(domain, reserved, version, out, count); }

static bool wts_pid_is_titania_managed(DWORD pid)
{
    char path[64];
    snprintf(path, sizeof path, "/proc/%u/status", (unsigned)pid);
    FILE *f = fopen_eintr(path, "r");
    if (!f) return false;
    uid_t uid = (uid_t)-1;
    pid_t ppid = -1;
    char line[256];
    while (fgets_eintr(line, sizeof line, f)) {
        if (!strncmp(line, "Uid:\t", 5)) {
            unsigned u = 0;
            if (sscanf(line + 5, "%u", &u) == 1) uid = (uid_t)u;
        } else if (!strncmp(line, "PPid:\t", 6)) {
            int p = -1;
            if (sscanf(line + 6, "%d", &p) == 1) ppid = (pid_t)p;
        }
    }
    fclose(f);
    if (uid != getuid()) return false;
    if (ppid == getpid()) return true;
    struct stat self_st = {}, target_st = {};
    snprintf(path, sizeof path, "/proc/%u/exe", (unsigned)pid);
    if (stat("/proc/self/exe", &self_st) == 0 && stat(path, &target_st) == 0 &&
        self_st.st_dev == target_st.st_dev && self_st.st_ino == target_st.st_ino)
        return true;
    return false;
}

static WINAPI BOOL tt_WTSTerminateProcess(HANDLE srv, DWORD pid, DWORD exit_code)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (pid <= 1) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }   /* never kill PID 0 or host init PID 1 */
    if (pid > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    typedef HANDLE (WINAPI *openp_t)(DWORD, BOOL, DWORD);
    typedef BOOL (WINAPI *termp_t)(HANDLE, UINT);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    termp_t termp = (termp_t)tt_builtin_lookup("kernel32", "TerminateProcess");
    if (pid == (DWORD)getpid()) return termp ? termp((HANDLE)(intptr_t)-1, exit_code) : FALSE;
    if (kill((pid_t)pid, 0) != 0) {
        tt_set_last_error(errno == EPERM ? ERROR_ACCESS_DENIED : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!wts_pid_is_titania_managed(pid)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }
    openp_t openp = (openp_t)tt_builtin_lookup("kernel32", "OpenProcess");
    close_t closeh = (close_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!openp || !termp || !closeh) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    HANDLE hp = openp(0x0001 /* PROCESS_TERMINATE */, FALSE, pid);
    if (!hp) return FALSE;
    BOOL ok = termp(hp, exit_code);
    DWORD e = ok ? 0 : tt_get_last_error();
    closeh(hp);
    if (!ok) tt_set_last_error(e);
    return ok;
}
static WINAPI BOOL tt_WTSDisconnectSession(HANDLE srv, DWORD session, BOOL wait)
{
    (void)wait;
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSLogoffSession(HANDLE srv, DWORD session, BOOL wait)
{
    (void)wait;
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSConnectSessionW(ULONG logon_id, ULONG target_logon_id, const WCHAR *password, BOOL wait)
{
    (void)wait;
    if (password) { size_t n = 0; if (!tt_safe_wcsnlen(password, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; } }
    if (!wts_is_valid_session(logon_id) || !wts_is_valid_session(target_logon_id)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSConnectSessionA(ULONG logon_id, ULONG target_logon_id, const char *password, BOOL wait)
{
    (void)wait;
    if (password) { size_t n = 0; if (!tt_safe_strnlen(password, 1, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; } }
    if (!wts_is_valid_session(logon_id) || !wts_is_valid_session(target_logon_id)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSEnableChildSessions(BOOL enable)
{
    tt::ScopedLock l(wts_srv_lock);
    wts_child_sessions_enabled = enable != 0;
    return TRUE;
}
static WINAPI BOOL tt_WTSWaitSystemEvent(HANDLE srv, DWORD mask, DWORD *flags)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!flags || !tt_mem_writable(flags, sizeof *flags)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *flags = 0;
    if (mask == 0 || (mask & 0x80000000u /* WTS_EVENT_FLUSH */)) return TRUE;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSShutdownSystem(HANDLE srv, DWORD flag)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!flag || (flag & ~0x1Fu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
    return FALSE;
}
static WINAPI BOOL tt_WTSStartRemoteControlSessionW(const WCHAR *srv, ULONG session, BYTE vk, USHORT mod)
{
    (void)vk; (void)mod;
    if (srv) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(srv, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        std::u16string w((const char16_t *)srv, n);
        tt::U8 u8((const WCHAR *)w.c_str());
        if (!wts_is_local_host(u8.c_str() ? u8.c_str() : "")) { tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_); return FALSE; }
    }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSStartRemoteControlSessionA(const char *srv, ULONG session, BYTE vk, USHORT mod)
{
    (void)vk; (void)mod;
    if (srv) {
        size_t n = 0;
        if (!tt_safe_strnlen(srv, 1, 512, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (!wts_is_local_host(std::string(srv, n))) { tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_); return FALSE; }
    }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSStopRemoteControlSession(ULONG session)
{
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}

/* WTSQueryUserConfig / WTSSetUserConfig: real per-user in-memory config store */
namespace {
std::string wts_user_key(const std::string &u)
{
    std::string k = u;
    for (char &c : k) c = (char)tolower((unsigned char)c);
    return k;
}
template <class C> struct WtsUserConfigStruct {
    DWORD Source;
    DWORD InheritInitialProgram;
    DWORD AllowLogonTerminalServer;
    DWORD TimeoutSettingsConnections;
    DWORD TimeoutSettingsDisconnections;
    DWORD TimeoutSettingsIdle;
    DWORD DeviceClientDrives;
    DWORD DeviceClientPrinters;
    DWORD ClientDefaultPrinter;
    DWORD BrokenTimeoutSettings;
    DWORD ReconnectSettings;
    DWORD ShadowingSettings;
    DWORD TerminalServerRemoteHomeDir;
    C InitialProgram[261];
    C WorkDirectory[261];
    C TerminalServerProfilePath[261];
    C TerminalServerHomeDir[261];
    C TerminalServerHomeDirDrive[4];
};
template <class C> void copy_fixed_str(C *dst, size_t cap, const std::string &src)
{
    auto enc = wts_encode_str<C>(src);
    size_t n = enc.size() < cap ? enc.size() : cap - 1;
    if (n) memcpy(dst, enc.data(), n * sizeof(C));
    dst[n] = 0;
}
template <class C>
BOOL wts_query_user_config_impl(const C *srv, const C *user, DWORD cls, C **out, DWORD *bytes)
{
    if (!user || !out || !bytes || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(bytes, sizeof *bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    size_t un = 0;
    if (!tt_safe_strnlen(user, sizeof(C), 512, &un)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (un == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (srv) {
        size_t sn = 0;
        if (!tt_safe_strnlen(srv, sizeof(C), 512, &sn)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        std::string sstr;
        if constexpr (std::is_same_v<C, WCHAR>) {
            std::u16string w((const char16_t *)srv, sn);
            tt::U8 u8((const WCHAR *)w.c_str());
            sstr = u8.c_str() ? u8.c_str() : "";
        } else {
            sstr.assign(srv, sn);
        }
        if (!wts_is_local_host(sstr)) { tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_); return FALSE; }
    }
    std::string ustr;
    if constexpr (std::is_same_v<C, WCHAR>) {
        std::u16string w((const char16_t *)user, un);
        tt::U8 u8((const WCHAR *)w.c_str());
        ustr = u8.c_str() ? u8.c_str() : "";
    } else {
        ustr.assign(user, un);
    }
    WtsUserCfg cfg;
    {
        tt::ScopedLock l(wts_srv_lock);
        auto it = wts_user_cfgs.find(wts_user_key(ustr));
        if (it != wts_user_cfgs.end()) cfg = it->second;
    }
    auto ret_str = [&](const std::string &s) -> BOOL {
        auto enc = wts_encode_str<C>(s);
        size_t nb = enc.size() * sizeof(C);
        C *p = (C *)wts_alloc(nb, WtsAllocKind::Generic);
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(p, enc.data(), nb);
        *out = p; *bytes = (DWORD)nb; return TRUE;
    };
    auto ret_dw = [&](DWORD v) -> BOOL {
        DWORD *p = (DWORD *)wts_alloc(sizeof(DWORD), WtsAllocKind::Generic);
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        *p = v; *out = (C *)p; *bytes = sizeof(DWORD); return TRUE;
    };
    switch (cls) {
    case 0: return ret_str(cfg.InitialProgram);
    case 1: return ret_str(cfg.WorkDirectory);
    case 2: return ret_dw(cfg.InheritInitialProgram);
    case 3: return ret_dw(cfg.AllowLogonTerminalServer);
    case 4: return ret_dw(cfg.TimeoutSettingsConnections);
    case 5: return ret_dw(cfg.TimeoutSettingsDisconnections);
    case 6: return ret_dw(cfg.TimeoutSettingsIdle);
    case 7: return ret_dw(cfg.DeviceClientDrives);
    case 8: return ret_dw(cfg.DeviceClientPrinters);
    case 9: return ret_dw(cfg.ClientDefaultPrinter);
    case 10: return ret_dw(cfg.BrokenTimeoutSettings);
    case 11: return ret_dw(cfg.ReconnectSettings);
    case 12: return ret_dw(cfg.ModemCallbackSettings);
    case 13: return ret_str(cfg.ModemCallbackPhoneNumber);
    case 14: return ret_dw(cfg.ShadowingSettings);
    case 15: return ret_str(cfg.TerminalServerProfilePath);
    case 16: return ret_str(cfg.TerminalServerHomeDir);
    case 17: return ret_str(cfg.TerminalServerHomeDirDrive);
    case 18: return ret_dw(cfg.TerminalServerRemoteHomeDir);
    case 19: { /* WTSUserConfigUser */
        auto *st = (WtsUserConfigStruct<C> *)wts_alloc(sizeof(WtsUserConfigStruct<C>), WtsAllocKind::Generic);
        if (!st) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        st->Source = 0; /* WTSUserConfigSourceSAM */
        st->InheritInitialProgram = cfg.InheritInitialProgram;
        st->AllowLogonTerminalServer = cfg.AllowLogonTerminalServer;
        st->TimeoutSettingsConnections = cfg.TimeoutSettingsConnections;
        st->TimeoutSettingsDisconnections = cfg.TimeoutSettingsDisconnections;
        st->TimeoutSettingsIdle = cfg.TimeoutSettingsIdle;
        st->DeviceClientDrives = cfg.DeviceClientDrives;
        st->DeviceClientPrinters = cfg.DeviceClientPrinters;
        st->ClientDefaultPrinter = cfg.ClientDefaultPrinter;
        st->BrokenTimeoutSettings = cfg.BrokenTimeoutSettings;
        st->ReconnectSettings = cfg.ReconnectSettings;
        st->ShadowingSettings = cfg.ShadowingSettings;
        st->TerminalServerRemoteHomeDir = cfg.TerminalServerRemoteHomeDir;
        copy_fixed_str(st->InitialProgram, 261, cfg.InitialProgram);
        copy_fixed_str(st->WorkDirectory, 261, cfg.WorkDirectory);
        copy_fixed_str(st->TerminalServerProfilePath, 261, cfg.TerminalServerProfilePath);
        copy_fixed_str(st->TerminalServerHomeDir, 261, cfg.TerminalServerHomeDir);
        copy_fixed_str(st->TerminalServerHomeDirDrive, 4, cfg.TerminalServerHomeDirDrive);
        *out = (C *)st;
        *bytes = (DWORD)sizeof(*st);
        return TRUE;
    }
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
template <class C>
BOOL wts_set_user_config_impl(const C *srv, const C *user, DWORD cls, const C *buf, DWORD len)
{
    if (!user || !buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t un = 0;
    if (!tt_safe_strnlen(user, sizeof(C), 512, &un)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (un == 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (srv) {
        size_t sn = 0;
        if (!tt_safe_strnlen(srv, sizeof(C), 512, &sn)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        std::string sstr;
        if constexpr (std::is_same_v<C, WCHAR>) {
            std::u16string w((const char16_t *)srv, sn);
            tt::U8 u8((const WCHAR *)w.c_str());
            sstr = u8.c_str() ? u8.c_str() : "";
        } else {
            sstr.assign(srv, sn);
        }
        if (!wts_is_local_host(sstr)) { tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_); return FALSE; }
    }
    std::string ustr;
    if constexpr (std::is_same_v<C, WCHAR>) {
        std::u16string w((const char16_t *)user, un);
        tt::U8 u8((const WCHAR *)w.c_str());
        ustr = u8.c_str() ? u8.c_str() : "";
    } else {
        ustr.assign(user, un);
    }
    auto read_dw = [&](DWORD *v) -> bool {
        if (len < sizeof(DWORD) || !tt_mem_readable(buf, sizeof(DWORD))) return false;
        memcpy(v, buf, sizeof(DWORD));
        return true;
    };
    /* Per MSDN, DataLength is TCHAR count (WCHARs for W, CHARs for A) for string classes */
    auto read_str = [&](std::string *s) -> bool {
        if (len > 4096) return false;
        size_t bytes = (size_t)len * sizeof(C);
        if (bytes && !tt_mem_readable(buf, bytes)) return false;
        if constexpr (std::is_same_v<C, WCHAR>) {
            std::u16string w((const char16_t *)buf, (size_t)len);
            size_t z = w.find(u'\0');
            if (z != std::u16string::npos) w.resize(z);
            tt::U8 u8((const WCHAR *)w.c_str());
            *s = u8.c_str() ? u8.c_str() : "";
        } else {
            std::string t(buf, (size_t)len);
            size_t z = t.find('\0');
            if (z != std::string::npos) t.resize(z);
            tt::AU au(t.c_str());
            *s = au.c_str() ? au.c_str() : "";
        }
        return true;
    };
    /* Validate cls and parse value BEFORE acquiring lock or inserting into wts_user_cfgs */
    bool is_str_cls = (cls == 0 || cls == 1 || cls == 13 || cls == 15 || cls == 16 || cls == 17);
    bool is_dw_cls  = (cls == 2 || cls == 3 || cls == 4 || cls == 5 || cls == 6 || cls == 7 ||
                       cls == 8 || cls == 9 || cls == 10 || cls == 11 || cls == 12 || cls == 14 || cls == 18);
    if (!is_str_cls && !is_dw_cls) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD dv = 0;
    std::string sv;
    if (is_str_cls ? !read_str(&sv) : !read_dw(&dv)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    tt::ScopedLock l(wts_srv_lock);
    WtsUserCfg &cfg = wts_user_cfgs[wts_user_key(ustr)];
    switch (cls) {
    case 0: cfg.InitialProgram = std::move(sv); return TRUE;
    case 1: cfg.WorkDirectory = std::move(sv); return TRUE;
    case 2: cfg.InheritInitialProgram = dv; return TRUE;
    case 3: cfg.AllowLogonTerminalServer = dv; return TRUE;
    case 4: cfg.TimeoutSettingsConnections = dv; return TRUE;
    case 5: cfg.TimeoutSettingsDisconnections = dv; return TRUE;
    case 6: cfg.TimeoutSettingsIdle = dv; return TRUE;
    case 7: cfg.DeviceClientDrives = dv; return TRUE;
    case 8: cfg.DeviceClientPrinters = dv; return TRUE;
    case 9: cfg.ClientDefaultPrinter = dv; return TRUE;
    case 10: cfg.BrokenTimeoutSettings = dv; return TRUE;
    case 11: cfg.ReconnectSettings = dv; return TRUE;
    case 12: cfg.ModemCallbackSettings = dv; return TRUE;
    case 13: cfg.ModemCallbackPhoneNumber = std::move(sv); return TRUE;
    case 14: cfg.ShadowingSettings = dv; return TRUE;
    case 15: cfg.TerminalServerProfilePath = std::move(sv); return TRUE;
    case 16: cfg.TerminalServerHomeDir = std::move(sv); return TRUE;
    case 17: cfg.TerminalServerHomeDirDrive = std::move(sv); return TRUE;
    case 18: cfg.TerminalServerRemoteHomeDir = dv; return TRUE;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
} // namespace

static WINAPI BOOL tt_WTSQueryUserConfigW(const WCHAR *srv, const WCHAR *user, DWORD cls, WCHAR **out, DWORD *bytes) { return wts_query_user_config_impl<WCHAR>(srv, user, cls, out, bytes); }
static WINAPI BOOL tt_WTSQueryUserConfigA(const char *srv, const char *user, DWORD cls, char **out, DWORD *bytes) { return wts_query_user_config_impl<char>(srv, user, cls, out, bytes); }
static WINAPI BOOL tt_WTSSetUserConfigW(const WCHAR *srv, const WCHAR *user, DWORD cls, const WCHAR *buf, DWORD len) { return wts_set_user_config_impl<WCHAR>(srv, user, cls, buf, len); }
static WINAPI BOOL tt_WTSSetUserConfigA(const char *srv, const char *user, DWORD cls, const char *buf, DWORD len) { return wts_set_user_config_impl<char>(srv, user, cls, buf, len); }

/* Virtual channels: handle table + I/O queues. Local console sessions have no RDP transport, so
 * WTSVirtualChannelOpen/OpenEx return ERROR_CTX_NOT_CONSOLE as on Windows; Close/Read/Write/Purge/Query
 * validate against the channel table and operate on registered channel buffers. */
namespace {
struct WtsVChan {
    DWORD session = 0;
    DWORD flags = 0;
    std::string name;
    std::vector<uint8_t> in_buf;
    std::vector<uint8_t> out_buf;
};
pthread_mutex_t g_wts_vc_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<ULONG_PTR, WtsVChan> g_wts_vchans;
}

static WINAPI HANDLE tt_WTSVirtualChannelOpen(HANDLE srv, DWORD session, const char *name)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    size_t n = 0;
    if (!name || !tt_safe_strnlen(name, 1, 16, &n) || n == 0 || n > 7) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return nullptr; }
    tt_set_last_error(ERR_CTX_NOT_CONSOLE_);
    return nullptr;
}
static WINAPI HANDLE tt_WTSVirtualChannelOpenEx(DWORD session, const char *name, DWORD flags)
{
    (void)flags;
    size_t n = 0;
    if (!name || !tt_safe_strnlen(name, 1, 256, &n) || n == 0 || n >= 256) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return nullptr; }
    tt_set_last_error(ERR_CTX_NOT_CONSOLE_);
    return nullptr;
}
static WINAPI BOOL tt_WTSVirtualChannelClose(HANDLE ch)
{
    if (!ch || ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    g_wts_vchans.erase(it);
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelRead(HANDLE ch, ULONG timeout, char *buf, ULONG sz, ULONG *read)
{
    (void)timeout;
    if (read && tt_mem_writable(read, sizeof *read)) *read = 0;
    if (!ch || ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((sz && (!buf || !tt_mem_writable(buf, sz))) || !read || !tt_mem_writable(read, sizeof *read)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    ULONG n = (ULONG)std::min<size_t>(sz, it->second.in_buf.size());
    if (n) {
        memcpy(buf, it->second.in_buf.data(), n);
        it->second.in_buf.erase(it->second.in_buf.begin(), it->second.in_buf.begin() + n);
    }
    *read = n;
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelWrite(HANDLE ch, char *buf, ULONG len, ULONG *written)
{
    if (written && tt_mem_writable(written, sizeof *written)) *written = 0;
    if (!ch || ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((len && (!buf || !tt_mem_readable(buf, len))) || !written || !tt_mem_writable(written, sizeof *written)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (len) it->second.out_buf.insert(it->second.out_buf.end(), (const uint8_t *)buf, (const uint8_t *)buf + len);
    *written = len;
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelPurgeInput(HANDLE ch)
{
    if (!ch || ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    it->second.in_buf.clear();
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelPurgeOutput(HANDLE ch)
{
    if (!ch || ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    it->second.out_buf.clear();
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelQuery(HANDLE ch, DWORD cls, void **buf, DWORD *bytes)
{
    if (buf && tt_mem_writable(buf, sizeof *buf)) *buf = nullptr;
    if (bytes && tt_mem_writable(bytes, sizeof *bytes)) *bytes = 0;
    if (!ch || ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!buf || !bytes || !tt_mem_writable(buf, sizeof *buf) || !tt_mem_writable(bytes, sizeof *bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (cls > 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
/* the primary token of the session's user: the console session's is this user's (Titania's services run as
 * the user); session 0 has no user. Windows lets only callers with SeTcbPrivilege (LocalSystem: services) have it,
 * and launchers use the call to find out whether they run as a service: here a session-0 process (one the SCM
 * started, TITANIA_SERVICE, or its CreateProcess child). The token is the console session's (TokenSessionId). With TITANIA_UAC=1 the user's token is the filtered one (the linked token of
 * an elevated caller), as a logged-on administrator's under UAC. */
static WINAPI BOOL tt_WTSQueryUserToken(ULONG session, HANDLE *out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *out = nullptr;
    if (!tt_session0) { tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */); return FALSE; }
    if (session == 0) { tt_set_last_error(1008 /* ERROR_NO_TOKEN */); return FALSE; }
    if (session != 1) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *dup_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
    typedef BOOL (WINAPI *info_t)(HANDLE, int, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    close_t close = (close_t)tt_builtin_lookup("kernel32", "CloseHandle");
    info_t info = (info_t)tt_builtin_lookup("advapi32", "GetTokenInformation");
    HANDLE tok = nullptr;
    if (!((opt_t)tt_builtin_lookup("advapi32", "OpenProcessToken"))((HANDLE)(intptr_t)-1, 0x2 | 0x8 /* TOKEN_DUPLICATE | TOKEN_QUERY */, &tok)) return FALSE;
    const char *u = getenv("TITANIA_UAC");
    DWORD elevated = 0, got = 0;
    if (u && *u && strcmp(u, "0") && info(tok, 20 /* TokenElevation */, &elevated, sizeof elevated, &got) && elevated) {
        HANDLE linked = nullptr;
        if (info(tok, 19 /* TokenLinkedToken */, &linked, sizeof linked, &got) && linked) { close(tok); tok = linked; }
    }
    BOOL ok = ((dup_t)tt_builtin_lookup("advapi32", "DuplicateTokenEx"))(tok, 0xF01FF /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, out);
    close(tok);
    DWORD console = 1;   /* the token is the console session's: CreateProcessAsUser with it starts a session-1 program */
    if (ok && !((BOOL (WINAPI *)(HANDLE, int, void *, DWORD))tt_builtin_lookup("advapi32", "SetTokenInformation"))(*out, 12 /* TokenSessionId */, &console, sizeof console)) {
        DWORD e = tt_get_last_error(); close(*out); *out = nullptr; tt_set_last_error(e); return FALSE;
    }
    return ok;
}

/* ------------------------------------------------------------------ power */

struct PROC_POWER_INFO { ULONG Number, MaxMhz, CurrentMhz, MhzLimit, MaxIdleState, CurrentIdleState; };
static long read_long(const std::string &p)
{
    FILE *f = fopen(p.c_str(), "r");
    if (!f) return -1;
    long v = -1;
    if (fscanf(f, "%ld", &v) != 1) v = -1;
    fclose(f);
    return v;
}
static bool on_battery_machine()
{
    DIR *d = opendir("/sys/class/power_supply");
    if (!d) return false;
    bool bat = false;
    while (dirent *e = readdir(d)) {
        std::string t = std::string("/sys/class/power_supply/") + e->d_name + "/type";
        FILE *f = fopen(t.c_str(), "r");
        if (!f) continue;
        char b[32] = ""; if (fgets(b, sizeof b, f) && !strncmp(b, "Battery", 7)) bat = true;
        fclose(f);
    }
    closedir(d);
    return bat;
}
static WINAPI LONG tt_CallNtPowerInformation(int level, void *in, ULONG inl, void *out, ULONG outl)
{
    (void)in; (void)inl;
    switch (level) {
    case 11: {   /* ProcessorInformation: one PROCESSOR_POWER_INFORMATION per CPU */
        long n = sysconf(_SC_NPROCESSORS_CONF);
        if (!out || outl < n * sizeof(PROC_POWER_INFO)) return (LONG)0xC0000023;   /* STATUS_BUFFER_TOO_SMALL */
        PROC_POWER_INFO *p = (PROC_POWER_INFO *)out;
        for (long i = 0; i < n; i++) {
            std::string base = "/sys/devices/system/cpu/cpu" + std::to_string(i) + "/cpufreq/";
            long mx = read_long(base + "cpuinfo_max_freq"), cur = read_long(base + "scaling_cur_freq"), lim = read_long(base + "scaling_max_freq");
            p[i] = {};
            p[i].Number = (ULONG)i;
            p[i].MaxMhz = mx > 0 ? (ULONG)(mx / 1000) : 2000;
            p[i].CurrentMhz = cur > 0 ? (ULONG)(cur / 1000) : p[i].MaxMhz;
            p[i].MhzLimit = lim > 0 ? (ULONG)(lim / 1000) : p[i].MaxMhz;
            p[i].MaxIdleState = 1;
        }
        return 0;
    }
    case 14: case 15:   /* LastWakeTime, LastSleepTime: ULONGLONG in 100 ns */
        if (!out || outl < 8) return (LONG)0xC0000023;
        *(ULONGLONG *)out = 0;
        return 0;
    case 16:   /* SystemExecutionState */
        if (!out || outl < 4) return (LONG)0xC0000023;
        *(ULONG *)out = 0x80000000;   /* ES_CONTINUOUS */
        return 0;
    case 4: case 5:   /* SystemPowerCapabilities, SystemBatteryState: zeroed beyond the basics */
        if (!out) return (LONG)0xC000000D;
        memset(out, 0, outl);
        if (level == 5 && outl >= 4) { ((BYTE *)out)[0] = 1; /* AcOnLine */ ((BYTE *)out)[1] = on_battery_machine(); }
        if (level == 4 && outl >= 1) ((BYTE *)out)[0] = 1;   /* PowerButtonPresent */
        return 0;
    }
    return (LONG)0xC000000D;   /* STATUS_INVALID_PARAMETER */
}
/* POWER_PLATFORM_ROLE values */
enum {
    PlatformRoleUnspecified_       = 0,
    PlatformRoleDesktop_           = 1,
    PlatformRoleMobile_            = 2,
    PlatformRoleWorkstation_       = 3,
    PlatformRoleEnterpriseServer_  = 4,
    PlatformRoleSOHOServer_        = 5,
    PlatformRoleAppliancePC_       = 6,
    PlatformRolePerformanceServer_ = 7,
    PlatformRoleSlate_             = 8,
};
static pthread_once_t platform_role_once = PTHREAD_ONCE_INIT;
static int cached_platform_role_v2 = PlatformRoleDesktop_;
static void detect_platform_role(void)
{
    long ct = read_long("/sys/class/dmi/id/chassis_type");
    switch (ct) {
    case 3: case 4: case 5: case 6: case 7: case 13: case 15: case 16: case 24: case 35: case 36:
        cached_platform_role_v2 = PlatformRoleDesktop_;
        return;
    case 8: case 9: case 10: case 11: case 12: case 14: case 31: case 32:
        cached_platform_role_v2 = PlatformRoleMobile_;
        return;
    case 30:
        cached_platform_role_v2 = PlatformRoleSlate_;
        return;
    case 17: case 23: case 25: case 28: case 29:
        cached_platform_role_v2 = PlatformRoleEnterpriseServer_;
        return;
    case 33: case 34:
        cached_platform_role_v2 = PlatformRoleAppliancePC_;
        return;
    default:
        cached_platform_role_v2 = on_battery_machine() ? PlatformRoleMobile_ : PlatformRoleDesktop_;
        return;
    }
}
static WINAPI int tt_PowerDeterminePlatformRoleEx(ULONG version)
{
    if (version != 1 && version != 2) return PlatformRoleUnspecified_;
    pthread_once(&platform_role_once, detect_platform_role);
    int role = cached_platform_role_v2;
    if (version == 1 && role == PlatformRoleSlate_) return PlatformRoleMobile_;
    return role;
}
static WINAPI int tt_PowerDeterminePlatformRole(void) { return tt_PowerDeterminePlatformRoleEx(1); }
static const GUID balanced_scheme = { 0x381b4222, 0xf694, 0x41f0, { 0x96, 0x85, 0xff, 0x5b, 0xb2, 0x60, 0xdf, 0x2e } };
static const GUID high_perf_scheme = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
static const GUID power_saver_scheme = { 0xa1841308, 0x3541, 0x4fab, { 0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a } };
static WINAPI DWORD tt_PowerGetActiveScheme(HANDLE root, GUID **out)
{
    (void)root;
    if (!out) return ERROR_INVALID_PARAMETER;
    *out = (GUID *)tt_local_alloc(sizeof(GUID), false);   /* the caller frees it with LocalFree */
    **out = balanced_scheme;
    return 0;
}
namespace {
constexpr GUID pwr_guid(uint32_t d1, uint16_t d2, uint16_t d3, uint8_t b0, uint8_t b1, uint8_t b2, uint8_t b3, uint8_t b4, uint8_t b5, uint8_t b6, uint8_t b7)
{
    return GUID{ d1, d2, d3, { b0, b1, b2, b3, b4, b5, b6, b7 } };
}
bool guid_eq(const GUID &a, const GUID &b) { return memcmp(&a, &b, sizeof(GUID)) == 0; }
const GUID SUB_VIDEO   = pwr_guid(0x7516b95f, 0xf776, 0x4464, 0x8c, 0x53, 0x06, 0x16, 0x7f, 0x40, 0xcc, 0x99);
const GUID SUB_SLEEP   = pwr_guid(0x238c9fa8, 0x0aad, 0x41ed, 0x83, 0xf4, 0x97, 0xbe, 0x24, 0x2c, 0x8f, 0x20);
const GUID SUB_BUTTONS = pwr_guid(0x4f971e89, 0xeebd, 0x4455, 0xa8, 0xde, 0x9e, 0x59, 0x04, 0x0e, 0x73, 0x47);
const GUID SUB_PROC    = pwr_guid(0x54533251, 0x82be, 0x4824, 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00);
const GUID SUB_DISK    = pwr_guid(0x0012ee47, 0x9041, 0x4b5d, 0x9b, 0x77, 0x53, 0x5f, 0xba, 0x8b, 0x14, 0x42);
const GUID SUB_BATTERY = pwr_guid(0xe73a048d, 0xbf27, 0x4f12, 0x97, 0x31, 0x8b, 0x20, 0x76, 0xe8, 0x89, 0x1f);
const GUID NO_SUBGROUP = pwr_guid(0xfea3413e, 0x7e05, 0x4911, 0x9a, 0x71, 0x70, 0x03, 0x31, 0xf1, 0xc2, 0x94);
struct pwr_setting_entry {
    GUID subgroup;
    GUID setting;
    DWORD ac[3];   /* 0: Balanced, 1: High Perf, 2: Power Saver */
    DWORD dc[3];
};
const pwr_setting_entry pwr_settings[] = {
    /* Video */
    { SUB_VIDEO,   pwr_guid(0x3c0bc021, 0xc8a8, 0x4e07, 0xa9, 0x73, 0x6b, 0x14, 0xcb, 0xcb, 0x2b, 0x7e), { 600, 900, 300 },   { 300, 600, 180 } },   /* GUID_VIDEO_POWERDOWN_TIMEOUT */
    { SUB_VIDEO,   pwr_guid(0x17aaa29b, 0x8b43, 0x4b94, 0xaa, 0xfe, 0x35, 0xf6, 0x4d, 0xaa, 0xf1, 0xee), { 300, 0, 120 },     { 120, 300, 60 } },    /* GUID_VIDEO_DIM_TIMEOUT */
    { SUB_VIDEO,   pwr_guid(0xaded5e82, 0xb909, 0x4619, 0x99, 0x49, 0xf5, 0xd7, 0x1d, 0xac, 0x0b, 0xcb), { 100, 100, 80 },    { 70, 100, 50 } },     /* GUID_DEVICE_POWER_POLICY_VIDEO_BRIGHTNESS */
    { SUB_VIDEO,   pwr_guid(0xfbd9aa66, 0x9553, 0x4097, 0xba, 0x44, 0xed, 0x6e, 0x9d, 0x65, 0xea, 0xb8), { 0, 0, 0 },         { 0, 0, 0 } },         /* GUID_VIDEO_ADAPTIVE_DISPLAY_BRIGHTNESS */
    /* Sleep */
    { SUB_SLEEP,   pwr_guid(0x29f6c1db, 0x86da, 0x48c5, 0x9f, 0xdb, 0xf2, 0xb6, 0x7b, 0x1f, 0x44, 0xda), { 1800, 0, 900 },    { 900, 1800, 600 } },  /* GUID_STANDBY_TIMEOUT */
    { SUB_SLEEP,   pwr_guid(0x9d7815a6, 0x7ee4, 0x497e, 0x88, 0x88, 0x51, 0x5a, 0x05, 0xf0, 0x23, 0x64), { 0, 0, 0 },         { 10800, 0, 3600 } },  /* GUID_HIBERNATE_TIMEOUT */
    { SUB_SLEEP,   pwr_guid(0x7bc4a2f9, 0xd8fc, 0x4469, 0xb0, 0x7b, 0x33, 0xeb, 0x78, 0x5a, 0xac, 0xa0), { 120, 120, 120 },   { 120, 120, 120 } },   /* GUID_UNATTEND_SLEEP_TIMEOUT */
    { SUB_SLEEP,   pwr_guid(0xabfc2519, 0x3608, 0x4c2a, 0x94, 0xea, 0x17, 0x1b, 0x0e, 0xd5, 0x46, 0xab), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_ALLOW_STANDBY_STATES */
    { SUB_SLEEP,   pwr_guid(0xbd3b718a, 0x0680, 0x4d9d, 0x8a, 0xb2, 0xe1, 0xd2, 0xb4, 0xac, 0x80, 0x6d), { 1, 1, 1 },         { 0, 0, 0 } },         /* GUID_ALLOW_RTC_WAKE */
    /* System Buttons & Lid */
    { SUB_BUTTONS, pwr_guid(0x5ca83367, 0x6e45, 0x459f, 0xa2, 0x7b, 0x47, 0x6b, 0x1d, 0x01, 0xc9, 0x36), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_LIDCLOSE_ACTION */
    { SUB_BUTTONS, pwr_guid(0x7648efa3, 0xdd9c, 0x4e3e, 0xb5, 0x66, 0x50, 0xf9, 0x29, 0x38, 0x62, 0x80), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_POWERBUTTON_ACTION */
    { SUB_BUTTONS, pwr_guid(0x96996bc0, 0xad50, 0x47ec, 0x92, 0x3b, 0x6f, 0x41, 0x87, 0x4d, 0xd9, 0xeb), { 1, 1, 1 },         { 1, 1, 1 } },         /* GUID_SLEEPBUTTON_ACTION */
    /* Processor */
    { SUB_PROC,    pwr_guid(0x893dee8e, 0x2bef, 0x41e0, 0x89, 0xc6, 0xb5, 0x5d, 0x09, 0x29, 0x96, 0x4c), { 5, 100, 5 },       { 5, 100, 5 } },       /* GUID_PROCESSOR_THROTTLE_MINIMUM */
    { SUB_PROC,    pwr_guid(0xbc5038f7, 0x23e0, 0x4960, 0x96, 0xda, 0x33, 0xab, 0xaf, 0x59, 0x35, 0xec), { 100, 100, 100 },   { 100, 100, 70 } },    /* GUID_PROCESSOR_THROTTLE_MAXIMUM */
    { SUB_PROC,    pwr_guid(0xbe337238, 0x0d82, 0x4146, 0xa9, 0x60, 0x4f, 0x37, 0x49, 0xd4, 0x70, 0xc7), { 2, 2, 0 },         { 2, 2, 0 } },         /* GUID_PROCESSOR_PERF_BOOST_MODE */
    { SUB_PROC,    pwr_guid(0x94d3a615, 0xa899, 0x4ac5, 0xae, 0x2b, 0xe4, 0xd8, 0xf6, 0x34, 0x36, 0x7f), { 1, 1, 0 },         { 0, 1, 0 } },         /* GUID_SYSTEM_COOLING_POLICY */
    /* Disk */
    { SUB_DISK,    pwr_guid(0x6738e2c4, 0xe8a5, 0x4a42, 0xb1, 0x6a, 0xe0, 0x40, 0xe7, 0x69, 0x75, 0x6e), { 1200, 0, 600 },    { 600, 1200, 300 } },  /* GUID_DISK_POWERDOWN_TIMEOUT */
    /* Battery */
    { SUB_BATTERY, pwr_guid(0x9a66d8d7, 0x4ff7, 0x4ef9, 0xb5, 0xa2, 0x5a, 0x32, 0x6c, 0xa2, 0xa4, 0x69), { 5, 5, 5 },         { 5, 5, 5 } },         /* GUID_BATTERY_DISCHARGE_LEVEL_0 */
    { SUB_BATTERY, pwr_guid(0x8183ba9a, 0xe910, 0x48da, 0x87, 0x69, 0x14, 0xae, 0x6d, 0xc1, 0x17, 0x0a), { 10, 10, 10 },      { 10, 10, 10 } },      /* GUID_BATTERY_DISCHARGE_LEVEL_1 */
};
int power_scheme_index(const GUID *scheme)
{
    if (!scheme || guid_eq(*scheme, balanced_scheme)) return 0;
    if (guid_eq(*scheme, high_perf_scheme)) return 1;
    if (guid_eq(*scheme, power_saver_scheme)) return 2;
    return -1;
}
DWORD power_lookup_dword(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, bool ac, DWORD *out)
{
    if (root || !setting) return ERROR_INVALID_PARAMETER;
    int si = power_scheme_index(scheme);
    if (si < 0) return 2;   /* ERROR_FILE_NOT_FOUND */
    for (const auto &e : pwr_settings) {
        if (!guid_eq(e.setting, *setting)) continue;
        if (sub && !guid_eq(*sub, NO_SUBGROUP) && !guid_eq(e.subgroup, *sub)) continue;
        *out = ac ? e.ac[si] : e.dc[si];
        return 0;
    }
    return 2;   /* ERROR_FILE_NOT_FOUND */
}
DWORD power_read_value_impl(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size, bool ac)
{
    if (!size) return ERROR_INVALID_PARAMETER;
    DWORD val = 0;
    DWORD err = power_lookup_dword(root, scheme, sub, setting, ac, &val);
    if (err) return err;
    if (type) *type = 4 /* REG_DWORD */;
    if (!buf) {
        *size = sizeof(DWORD);
        return 0;
    }
    if (*size < sizeof(DWORD)) {
        *size = sizeof(DWORD);
        return 234;   /* ERROR_MORE_DATA */
    }
    memcpy(buf, &val, sizeof(DWORD));
    *size = sizeof(DWORD);
    return 0;
}
DWORD power_read_index_impl(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v, bool ac)
{
    if (!v) return ERROR_INVALID_PARAMETER;
    return power_lookup_dword(root, scheme, sub, setting, ac, v);
}
}
static WINAPI DWORD tt_PowerReadACValue(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size)
{ return power_read_value_impl(root, scheme, sub, setting, type, buf, size, true); }
static WINAPI DWORD tt_PowerReadDCValue(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *type, BYTE *buf, DWORD *size)
{ return power_read_value_impl(root, scheme, sub, setting, type, buf, size, false); }
static WINAPI DWORD tt_PowerReadACValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v)
{ return power_read_index_impl(root, scheme, sub, setting, v, true); }
static WINAPI DWORD tt_PowerReadDCValueIndex(HANDLE root, const GUID *scheme, const GUID *sub, const GUID *setting, DWORD *v)
{ return power_read_index_impl(root, scheme, sub, setting, v, false); }

/* ------------------------------------------------------------------ handles and time */

static WINAPI BOOL tt_CompareObjectHandles(HANDLE a, HANDLE b)
{
    if (a == b) return TRUE;
    tt::Ref x = tt::handle(a), y = tt::handle(b);
    return x && y && x.get() == y.get();
}
/* the interrupt time now (QueryInterruptTime reads it at the page's last tick): with the time spent suspended,
 * GetTickCount's clock; the unbiased one without it, on CLOCK_MONOTONIC (include/titania.h; QPC counts it, as on Windows). Both void on Windows; a
 * NULL pointer is ignored here (Windows faults). Bug: neither followed TITANIA_TICK_START_MS like the rest. */
static WINAPI void tt_QueryInterruptTimePrecise(ULONGLONG *t) { if (t) *t = tt_tick_100ns(); }
static WINAPI void tt_QueryUnbiasedInterruptTimePrecise(ULONGLONG *t) { if (t) *t = tt_unbiased_100ns(); }

/* ------------------------------------------------------------------ HSTRING
 * A string is Windows' header { flags, length, two reserved words, buffer } and a reference count,
 * followed by its characters; a reference string (WindowsCreateStringReference) is only the header,
 * inside the caller's HSTRING_HEADER, and points at the caller's buffer. The layout is Windows': code
 * that fills an HSTRING_HEADER itself and passes it as a reference string (Microsoft's GameInput
 * service, through its OneSettings client) puts the buffer pointer at offset 16. */

namespace {
struct hstr { uint32_t flags; uint32_t len; uint32_t reserved[2]; const WCHAR *buf; int refs; };   /* flags: 1 = reference */
static_assert(offsetof(hstr, buf) == 16 && offsetof(hstr, refs) == (TT_64 ? 24 : 20), "Windows' header: the buffer at 16, the count after the header");
const WCHAR empty_w[1] = { 0 };
}
static HRESULT make_hstring(const WCHAR *s, uint32_t n, hstr **out)
{
    if (n > 0x7FFFFFF0u / sizeof(WCHAR)) return (HRESULT)0x8007000E;
    hstr *h = (hstr *)tt_heap_alloc(offsetof(hstr, refs) + sizeof(int) + (n + 1) * sizeof(WCHAR), false);   /* the process heap, as Windows */
    if (!h) return (HRESULT)0x8007000E;
    WCHAR *d = (WCHAR *)((char *)h + offsetof(hstr, refs) + sizeof(int));
    if (n) memcpy(d, s, n * sizeof(WCHAR));
    d[n] = 0;
    h->flags = 0; h->len = n; h->reserved[0] = h->reserved[1] = 0; h->buf = d; h->refs = 1;
    *out = h;
    return 0;
}
static WINAPI HRESULT tt_WindowsCreateString(const WCHAR *s, uint32_t n, hstr **out)
{
    /* Windows (Wine's tests): no out is E_INVALIDARG, no characters for a length E_POINTER (both were the
     * 16-bit E_INVALIDARG 0x80000003) */
    if (!out) return (HRESULT)0x80070057;
    *out = nullptr;
    if (!s && n) return (HRESULT)0x80004003;
    if (!n) return 0;   /* the empty string is NULL */
    return make_hstring(s, n, out);
}
static WINAPI HRESULT tt_WindowsCreateStringReference(const WCHAR *s, uint32_t n, void *header, hstr **out)
{
    if (!out || !header) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    *out = nullptr;
    if (!s && n) return (HRESULT)0x80004003;           /* E_POINTER */
    if (s && s[n]) return (HRESULT)0x80000017;         /* E_STRING_NOT_NULL_TERMINATED, also for length 0 */
    if (!n) return 0;
    if (s[n]) return (HRESULT)0x80070057;   /* E_INVALIDARG: must be NUL-terminated */
    hstr *h = (hstr *)header;
    h->flags = 1; h->len = n; h->reserved[0] = h->reserved[1] = 0; h->buf = s;   /* only the header: refs would be past HSTRING_HEADER on x64 */
    *out = h;
    return 0;
}
static WINAPI HRESULT tt_WindowsDeleteString(hstr *h)
{
    if (h && !(h->flags & 1) && __atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_heap_free(h);
    return 0;
}
static WINAPI HRESULT tt_WindowsDuplicateString(hstr *h, hstr **out)
{
    if (!out) return (HRESULT)0x80070057;
    *out = nullptr;
    if (!h) return 0;
    if (h->flags & 1) return make_hstring(h->buf, h->len, out);   /* a reference becomes a real copy */
    __atomic_add_fetch(&h->refs, 1, __ATOMIC_ACQ_REL);
    *out = h;
    return 0;
}
static WINAPI const WCHAR *tt_WindowsGetStringRawBuffer(hstr *h, uint32_t *len)
{
    if (len) *len = h ? h->len : 0;
    return h ? h->buf : empty_w;
}
static WINAPI uint32_t tt_WindowsGetStringLen(hstr *h) { return h ? h->len : 0; }
static WINAPI BOOL tt_WindowsIsStringEmpty(hstr *h) { return !h || !h->len; }
static WINAPI HRESULT tt_WindowsCompareStringOrdinal(hstr *a, hstr *b, int32_t *r)
{
    if (!r) return (HRESULT)0x80070057;
    uint32_t la = a ? a->len : 0, lb = b ? b->len : 0;
    const WCHAR *pa = a ? a->buf : empty_w, *pb = b ? b->buf : empty_w;
    int c = 0;
    for (uint32_t i = 0; i < la && i < lb && !c; i++) c = pa[i] < pb[i] ? -1 : pa[i] > pb[i] ? 1 : 0;
    if (!c) c = la < lb ? -1 : la > lb ? 1 : 0;
    *r = c;
    return 0;
}
static WINAPI HRESULT tt_WindowsConcatString(hstr *a, hstr *b, hstr **out)
{
    if (!out) return (HRESULT)0x80070057;
    uint32_t la = a ? a->len : 0, lb = b ? b->len : 0;
    *out = nullptr;
    if (!la && !lb) return 0;
    std::vector<WCHAR> t(la + lb);
    if (la) memcpy(t.data(), a->buf, la * 2);
    if (lb) memcpy(t.data() + la, b->buf, lb * 2);
    return make_hstring(t.data(), la + lb, out);
}

/* Windows Error Reporting restart registration: nothing restarts programs here, but the registration
 * is kept and reported back like on Windows (GetApplicationRestartSettings) */
static pthread_mutex_t restart_lock = PTHREAD_MUTEX_INITIALIZER;
static bool restart_registered;
static std::vector<WCHAR> restart_cmd;   /* with the terminator */
static DWORD restart_flags;
static WINAPI HRESULT tt_RegisterApplicationRestart(const WCHAR *cmd, DWORD flags)
{
    size_t n = cmd ? tt_wcslen(cmd) : 0;
    if (n >= 1024 /* RESTART_MAX_CMD_LINE */ || (flags & ~0xFu)) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    pthread_mutex_lock(&restart_lock);
    static const WCHAR empty[1] = { 0 };
    const WCHAR *c = cmd ? cmd : empty;
    restart_cmd.assign(c, c + n + 1);
    restart_flags = flags;
    restart_registered = true;
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_UnregisterApplicationRestart(void)
{
    pthread_mutex_lock(&restart_lock);
    restart_registered = false;
    restart_cmd.clear();
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_GetApplicationRestartSettings(HANDLE process, WCHAR *cmd, DWORD *size, DWORD *flags)
{
    if (!process || !size) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    if (!tt_mem_writable(size, sizeof *size) || (flags && !tt_mem_writable(flags, sizeof *flags)))
        return (HRESULT)0x800703E6;   /* HRESULT_FROM_WIN32(ERROR_NOACCESS) */
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    typedef DWORD (WINAPI *gcpi_t)(void);
    static void *gpi_slot, *gcpi_slot;
    DWORD pid = ((gpi_t)tt_cached_builtin(&gpi_slot, "kernel32", "GetProcessId"))(process);
    if (!pid) return (HRESULT)0x80070006;    /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    if (pid != ((gcpi_t)tt_cached_builtin(&gcpi_slot, "kernel32", "GetCurrentProcessId"))())
        return (HRESULT)0x80070490;          /* another process's registration: not visible here (ERROR_NOT_FOUND) */
    DWORD avail = 0;
    memcpy(&avail, size, sizeof avail);
    pthread_mutex_lock(&restart_lock);
    HRESULT hr = 0;
    if (!restart_registered) hr = (HRESULT)0x80070490;   /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    else {
        DWORD need = (DWORD)restart_cmd.size();
        if (cmd && avail < need) hr = (HRESULT)0x8007007A;   /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        else if (cmd) {
            if (!tt_mem_writable(cmd, (size_t)need * sizeof(WCHAR))) hr = (HRESULT)0x800703E6;
            else memcpy(cmd, restart_cmd.data(), (size_t)need * sizeof(WCHAR));
        }
        if (hr != (HRESULT)0x800703E6) {
            memcpy(size, &need, sizeof need);
            if (flags) memcpy(flags, &restart_flags, sizeof restart_flags);
        }
    }
    pthread_mutex_unlock(&restart_lock);
    return hr;
}
/* the handle limit of the 16-bit file API: Win32 has none, the count asked for is the count available */
static WINAPI UINT tt_SetHandleCount(UINT n) { return n; }
/* the recovery callback: kept for GetApplicationRecoveryCallback. Titania has no Windows Error Reporting to call it
 * after a crash or hang (the registration is valid on Windows too when WER never runs). A NULL callback or a ping
 * interval above RECOVERY_MAX_PING_INTERVAL (5 minutes) is E_INVALIDARG; 0 means the default 5 seconds. */
static struct { void *cb, *param; DWORD ping, flags; } recovery;
static WINAPI HRESULT tt_RegisterApplicationRecoveryCallback(void *cb, void *param, DWORD ping, DWORD flags)
{
    if (!cb || ping > 5 * 60 * 1000) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    pthread_mutex_lock(&restart_lock);
    recovery = { cb, param, ping ? ping : 5000 /* RECOVERY_DEFAULT_PING_INTERVAL */, flags };
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_UnregisterApplicationRecoveryCallback(void)
{
    pthread_mutex_lock(&restart_lock);
    recovery = {};
    pthread_mutex_unlock(&restart_lock);
    return 0;
}
static WINAPI HRESULT tt_GetApplicationRecoveryCallback(HANDLE process, void **cb, void **param, DWORD *ping, DWORD *flags)
{
    if (!process || !cb) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    if (!tt_mem_writable(cb, sizeof *cb) || (param && !tt_mem_writable(param, sizeof *param)) ||
        (ping && !tt_mem_writable(ping, sizeof *ping)) || (flags && !tt_mem_writable(flags, sizeof *flags)))
        return (HRESULT)0x800703E6;   /* HRESULT_FROM_WIN32(ERROR_NOACCESS) */
    typedef DWORD (WINAPI *gpi_t)(HANDLE);
    typedef DWORD (WINAPI *gcpi_t)(void);
    static void *gpi_slot, *gcpi_slot;
    DWORD pid = ((gpi_t)tt_cached_builtin(&gpi_slot, "kernel32", "GetProcessId"))(process);
    if (!pid) return (HRESULT)0x80070006;    /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    if (pid != ((gcpi_t)tt_cached_builtin(&gcpi_slot, "kernel32", "GetCurrentProcessId"))())
        return 1 /* S_FALSE */;              /* another process's registration: not visible here */
    pthread_mutex_lock(&restart_lock);
    auto r = recovery;
    pthread_mutex_unlock(&restart_lock);
    if (!r.cb) return 1 /* S_FALSE */;       /* not registered: S_FALSE, as Windows documents */
    memcpy(cb, &r.cb, sizeof r.cb);
    if (param) memcpy(param, &r.param, sizeof r.param);
    if (ping) memcpy(ping, &r.ping, sizeof r.ping);
    if (flags) memcpy(flags, &r.flags, sizeof r.flags);
    return 0;
}

TT_EXPORTS("kernel32", session,
    TT_X(RegisterApplicationRestart), TT_X(UnregisterApplicationRestart), TT_X(GetApplicationRestartSettings), TT_X(SetHandleCount),
    TT_X(RegisterApplicationRecoveryCallback),
    TT_X(UnregisterApplicationRecoveryCallback), TT_X(GetApplicationRecoveryCallback),
    TT_X(GetUserNameExW), TT_X(GetUserNameExA), TT_X(GetComputerObjectNameW), TT_X(GetComputerObjectNameA),
    TT_X(TranslateNameW), TT_X(TranslateNameA),
    TT_X(LsaConnectUntrusted), TT_X(LsaRegisterLogonProcess), TT_X(LsaDeregisterLogonProcess),
    TT_X(LsaLookupAuthenticationPackage), TT_X(LsaCallAuthenticationPackage), TT_X(LsaFreeReturnBuffer),
    TT_X(LsaEnumerateLogonSessions), TT_X(LsaGetLogonSessionData), TT_X(LsaLogonUser),
    TT_X(LsaRegisterPolicyChangeNotification), TT_X(LsaUnregisterPolicyChangeNotification),
    TT_X(WTSOpenServerW), TT_X(WTSOpenServerA), TT_X(WTSOpenServerExW), TT_X(WTSOpenServerExA), TT_X(WTSCloseServer),
    TT_X(WTSRegisterSessionNotification), TT_X(WTSUnRegisterSessionNotification), TT_X(WTSRegisterSessionNotificationEx),
    TT_X(WTSUnRegisterSessionNotificationEx), TT_X(WTSGetActiveConsoleSessionId),
    TT_X(WTSFreeMemory), TT_X(WTSFreeMemoryExW), TT_X(WTSFreeMemoryExA),
    TT_X(WTSQuerySessionInformationW), TT_X(WTSQuerySessionInformationA),
    TT_X(WTSSetSessionInformationW), TT_X(WTSSetSessionInformationA),
    TT_X(WTSEnumerateSessionsW), TT_X(WTSEnumerateSessionsA), TT_X(WTSEnumerateSessionsExW), TT_X(WTSEnumerateSessionsExA),
    TT_X(WTSEnumerateProcessesW), TT_X(WTSEnumerateProcessesA), TT_X(WTSEnumerateProcessesExW), TT_X(WTSEnumerateProcessesExA),
    TT_X(WTSEnumerateServersW), TT_X(WTSEnumerateServersA),
    TT_X(WTSTerminateProcess), TT_X(WTSDisconnectSession), TT_X(WTSLogoffSession),
    TT_X(WTSConnectSessionW), TT_X(WTSConnectSessionA), TT_X(WTSEnableChildSessions), TT_X(WTSWaitSystemEvent),
    TT_X(WTSShutdownSystem), TT_X(WTSStartRemoteControlSessionW), TT_X(WTSStartRemoteControlSessionA), TT_X(WTSStopRemoteControlSession),
    TT_X(WTSQueryUserConfigW), TT_X(WTSQueryUserConfigA), TT_X(WTSSetUserConfigW), TT_X(WTSSetUserConfigA),
    TT_X(WTSVirtualChannelOpen), TT_X(WTSVirtualChannelOpenEx), TT_X(WTSVirtualChannelClose),
    TT_X(WTSVirtualChannelRead), TT_X(WTSVirtualChannelWrite),
    TT_X(WTSVirtualChannelPurgeInput), TT_X(WTSVirtualChannelPurgeOutput), TT_X(WTSVirtualChannelQuery),
    TT_X(WTSQueryUserToken),
    TT_X(WTSSendMessageW), TT_X(WTSSendMessageA),
    TT_X(CallNtPowerInformation), { "NtPowerInformation", (void *)tt_CallNtPowerInformation }, { "ZwPowerInformation", (void *)tt_CallNtPowerInformation },
    TT_X(PowerDeterminePlatformRoleEx), TT_X(PowerDeterminePlatformRole), TT_X(PowerGetActiveScheme),
    TT_X(PowerReadACValue), TT_X(PowerReadDCValue),
    TT_X(PowerReadACValueIndex), TT_X(PowerReadDCValueIndex),
    TT_X(CompareObjectHandles), TT_X(QueryInterruptTimePrecise), TT_X(QueryUnbiasedInterruptTimePrecise),
    TT_X(WindowsCreateString), TT_X(WindowsCreateStringReference), TT_X(WindowsDeleteString), TT_X(WindowsDuplicateString),
    TT_X(WindowsGetStringRawBuffer), TT_X(WindowsGetStringLen), TT_X(WindowsIsStringEmpty), TT_X(WindowsCompareStringOrdinal),
    TT_X(WindowsConcatString))   /* RoActivateInstance: src/winrt.cpp */
