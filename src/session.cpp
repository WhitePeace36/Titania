/*
 * The user session and the system around it: extended user names (secur32), Terminal Services
 * session queries (wtsapi32), power information and settings (powrprof), WinRT strings (HSTRING,
 * combase), handle comparison and the precise interrupt-time queries.
 */
#include "titania.h"
#include "util/sysv_lock.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "util/filetime.h"
#include "util/clock_sync.h"
#include "util/guest_copy.h"
#include "util/unwind_undo.h"
#include "util/guest_probe.h"
#include "util/io_threads.h"
#include "util/try_alloc.h"
#include "util/random.h"
#include "util/win_id.h"
#include "proclist.h"
#include "fingerprint.h"
#include "com.h"
#include <dirent.h>
#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <algorithm>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <new>

static DWORD live_peb_session_id(void)
{
    DWORD sid = tt_session_id();
    if (uint8_t *peb = ::tt_current_peb()) (void)tt_peek_u32(peb + PEB_SessionId, &sid);
    return sid;
}

/* ------------------------------------------------------------------ secur32 */

static std::string user_name() { return tt_user_name(); }
static std::string full_name()
{
    long sz = sysconf(_SC_GETPW_R_SIZE_MAX);
    size_t cap = sz > 0 ? (size_t)sz : 1024u;
    struct passwd pwd, *p = nullptr;
    std::vector<char> buf;
    if (!tt::try_vec_grow(buf, cap)) return user_name();
    buf.resize(cap);
    uid_t uid = getuid();
    int rc;
    while ((rc = getpwuid_r(uid, &pwd, buf.data(), buf.size(), &p)) == ERANGE) {
        size_t next = 0;
        if (__builtin_mul_overflow(buf.size(), (size_t)2u, &next) || !tt::try_vec_grow(buf, next))
            break;
        buf.resize(next);
    }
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
    struct FT_ { DWORD lo, hi; };
    static void *s_gst = nullptr;
    auto gst = (void (WINAPI *)(FT_ *))tt_cached_builtin(&s_gst, "kernel32", "GetSystemTimeAsFileTime");
    if (gst) {
        FT_ ft = {};
        gst(&ft);
        return (int64_t)(((uint64_t)ft.hi << 32) | ft.lo);
    }
    return (int64_t)tt_now_ft100();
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
    if (fmt < 0 || fmt > 14) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!user_name_ex(fmt, &s)) { tt_set_last_error(1332 /* ERROR_NONE_MAPPED */); return FALSE; }
    tt::U16 w(s.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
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
    if (fmt < 0 || fmt > 14) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!user_name_ex(fmt, &s)) { tt_set_last_error(1332); return FALSE; }
    tt::UA a(s.c_str());   /* the ANSI code page (bug: the UTF-8 name) */
    if (!a.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    s = a.c_str();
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
        *err = 1351 /* ERROR_CANT_ACCESS_DOMAIN_INFO */;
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
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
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
    tt::UA a(s.c_str());
    if (!a.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    s = a.c_str();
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
    std::u16string aw;
    bool oom = false;
    if (!tt_peek_guest_wstr(acct, aw, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    tt::U8 a8((const WCHAR *)aw.c_str());
    if (!aw.empty() && !a8.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::string res;
    DWORD err = 0;
    if (!translate_name_impl(a8.c_str() ? a8.c_str() : "", in_fmt, out_fmt, &res, &err)) { tt_set_last_error(err); return FALSE; }
    tt::U16 w(res.c_str());
    if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t wlen = tt_wcslen(w.c_str()) + 1;
    if (wlen > UINT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ULONG need = (ULONG)wlen;
    ULONG avail = 0;
    if (!tt_probe_peek_copy(&avail, size, sizeof avail)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!out || avail < need) {
        if (!tt_probe_poke_copy(size, &need, sizeof need)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    size_t nbytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &nbytes) ||
        !tt_mem_writable(out, nbytes) ||
        !tt_probe_poke_copy(out, w.c_str(), nbytes) ||
        !tt_probe_poke_copy(size, &need, sizeof need)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOLEAN tt_TranslateNameA(const char *acct, int in_fmt, int out_fmt, char *out, ULONG *size)
{
    if (!size || !tt_mem_writable(size, sizeof *size) || !acct) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::string as;
    bool oom = false;
    if (!tt_peek_guest_astr(acct, as, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
        return FALSE;
    }
    tt::AU au(as.c_str());
    if (!as.empty() && !au.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::string res;
    DWORD err = 0;
    if (!translate_name_impl(au.c_str() ? au.c_str() : "", in_fmt, out_fmt, &res, &err)) { tt_set_last_error(err); return FALSE; }
    tt::UA ua(res.c_str());
    if (!ua.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t slen = strlen(ua.c_str()) + 1;
    if (slen > UINT32_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ULONG need = (ULONG)slen;
    ULONG avail = 0;
    if (!tt_probe_peek_copy(&avail, size, sizeof avail)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!out || avail < need) {
        if (!tt_probe_poke_copy(size, &need, sizeof need)) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return FALSE;
    }
    if (!tt_mem_writable(out, need) ||
        !tt_probe_poke_copy(out, ua.c_str(), need) ||
        !tt_probe_poke_copy(size, &need, sizeof need)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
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
    LSA_PKG_NEGOTIATE = 0,
    LSA_PKG_MSV1_0    = 2,
    LSA_PKG_KERBEROS  = 3,
    LSA_PKG_SCHANNEL  = 4,
    LSA_PKG_WDIGEST   = 5,
    LSA_PKG_CLOUDAP   = 6,
};
static bool lsa_valid_pkg(ULONG pkg) { return pkg == LSA_PKG_NEGOTIATE || (pkg >= LSA_PKG_MSV1_0 && pkg <= LSA_PKG_CLOUDAP); }

struct LsaConn {
    bool trusted;
    std::string proc_name;
};
pthread_mutex_t lsa_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, LsaConn> lsa_handles;
std::unordered_set<void *> lsa_return_bufs;
uintptr_t lsa_next_id = 1;

struct LsaPolicyNotif { int cls; HANDLE evt; };
std::vector<LsaPolicyNotif> lsa_policy_notifs;

HANDLE lsa_alloc_handle(bool trusted, const std::string &name)
{
    tt::SysvScopedLock l(lsa_lock);
    constexpr uintptr_t kMaxIds = (UINTPTR_MAX >> 2) - 2u;
    if (lsa_handles.size() >= kMaxIds) return nullptr;
    if (!tt::try_hash_insert_probe(lsa_handles, name.size())) return nullptr;
    uintptr_t h = 0;
    do {
        uintptr_t id = lsa_next_id++;
        if (lsa_next_id > kMaxIds || lsa_next_id == 0) lsa_next_id = 1;
        h = (uintptr_t)0x4C530000u + (id << 2);
    } while (!h || h == (uintptr_t)-1 || lsa_handles.count(h));
    lsa_handles[h] = { trusted, name };
    return (HANDLE)h;
}
[[gnu::noinline]] bool lsa_valid_handle_nonnull(HANDLE h)
{
    tt::SysvScopedLock l(lsa_lock);
    return lsa_handles.count((uintptr_t)h) != 0;
}
inline bool lsa_valid_handle(HANDLE h) { return h && lsa_valid_handle_nonnull(h); }
void *lsa_ret_alloc(size_t n)
{
    void *p = calloc(1, n ? n : 1);
    if (p) {
        tt::SysvScopedLock l(lsa_lock);
        if (!lsa_return_bufs.count(p) && !tt::try_hash_insert_probe(lsa_return_bufs)) {
            l.unlock();
            free(p);
            return nullptr;
        }
        lsa_return_bufs.insert(p);
    }
    return p;
}
bool lsa_ret_free(void *p)
{
    if (!p) return true;
    {
        tt::SysvScopedLock l(lsa_lock);
        auto it = lsa_return_bufs.find(p);
        if (it == lsa_return_bufs.end()) return false;
        lsa_return_bufs.erase(it);
    }
    free(p);
    return true;
}
} /* anonymous namespace */
void *tt_lsa_ret_alloc(size_t n) { return lsa_ret_alloc(n); }
namespace {
bool align8_checked(size_t v, size_t *out)
{
    size_t t = 0;
    if (!tt::checked_add(v, (size_t)7u, &t)) return false;
    *out = t & ~(size_t)7u;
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
} // namespace

static WINAPI LONG tt_LsaDeregisterLogonProcess(HANDLE h);

static WINAPI LONG tt_LsaConnectUntrusted(HANDLE *h)
{
    if (!h) return ST_INVALID_PARAMETER_;
    if (!tt_mem_writable(h, sizeof *h)) return ST_ACCESS_VIOLATION_;
    HANDLE nh = lsa_alloc_handle(false, "");
    if (!nh) return ST_NO_MEMORY_;
    if (!tt_probe_poke_copy(h, &nh, sizeof nh)) {
        tt_LsaDeregisterLogonProcess(nh);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}
static WINAPI LONG tt_LsaRegisterLogonProcess(void *proc_name, HANDLE *h, ULONG *mode)
{
    if (!proc_name || !h || !mode) return ST_INVALID_PARAMETER_;
    LsaAnsiString s = {};
    if (!tt_probe_peek_copy(&s, proc_name, sizeof s) ||
        !tt_mem_writable(h, sizeof *h) ||
        !tt_mem_writable(mode, sizeof *mode))
        return ST_ACCESS_VIOLATION_;
    if (s.Length == 0 || s.Length > s.MaximumLength || !s.Buffer) return ST_INVALID_PARAMETER_;
    if (s.Length > 127) return ST_NAME_TOO_LONG_;
    char name_buf[128];
    if (!tt_probe_peek_copy(name_buf, s.Buffer, s.Length)) return ST_ACCESS_VIOLATION_;
    std::string pname;
    if (!tt::try_str_reset_resize(pname, s.Length)) return ST_NO_MEMORY_;
    memcpy(&pname[0], name_buf, s.Length);
    HANDLE nh = lsa_alloc_handle(true, std::move(pname));
    if (!nh) return ST_NO_MEMORY_;
    ULONG zmode = 0;
    if (!tt_probe_poke_copy(h, &nh, sizeof nh) || !tt_probe_poke_copy(mode, &zmode, sizeof zmode)) {
        HANDLE null_h = nullptr;
        (void)tt_probe_poke_copy(h, &null_h, sizeof null_h);
        tt_LsaDeregisterLogonProcess(nh);
        return ST_ACCESS_VIOLATION_;
    }
    return ST_SUCCESS_;
}
static WINAPI LONG tt_LsaDeregisterLogonProcess(HANDLE h)
{
    if (!h) return ST_INVALID_HANDLE_;
    tt::SysvScopedLock l(lsa_lock);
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
    if (s.Length == 0 || !s.Buffer) { *pkg_id = 0xFFFFFFFFu; return ST_NO_SUCH_PACKAGE_; }
    if (!tt_mem_readable(s.Buffer, s.Length)) return ST_ACCESS_VIOLATION_;
    std::string name(s.Buffer, s.Length);
    while (!name.empty() && name.back() == '\0') name.pop_back();
    if (name.empty() || name.find('\0') != std::string::npos) { *pkg_id = 0xFFFFFFFFu; return ST_NO_SUCH_PACKAGE_; }
    ULONG id = 0;
    bool found = true;
    if (!strcasecmp(name.c_str(), "Negotiate")) id = LSA_PKG_NEGOTIATE;
    else if (!strcasecmp(name.c_str(), "MICROSOFT_AUTHENTICATION_PACKAGE_V1_0") || !strcasecmp(name.c_str(), "NTLM")) id = LSA_PKG_MSV1_0;
    else if (!strcasecmp(name.c_str(), "Kerberos")) id = LSA_PKG_KERBEROS;
    else if (!strcasecmp(name.c_str(), "Schannel") || !strcasecmp(name.c_str(), "Microsoft Unified Security Protocol Provider")) id = LSA_PKG_SCHANNEL;
    else if (!strcasecmp(name.c_str(), "WDigest")) id = LSA_PKG_WDIGEST;
    else if (!strcasecmp(name.c_str(), "CloudAP")) id = LSA_PKG_CLOUDAP;
    else found = false;
    if (!found) { *pkg_id = 0xFFFFFFFFu; return ST_NO_SUCH_PACKAGE_; }
    *pkg_id = id;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaCallAuthenticationPackage(HANDLE h, ULONG pkg, void *submit, ULONG submit_len,
                                                   void **ret_buf, ULONG *ret_len, LONG *proto_status)
{
    if (!lsa_valid_handle(h)) return ST_INVALID_HANDLE_;
    if (ret_buf && !tt_mem_writable(ret_buf, sizeof *ret_buf)) return ST_ACCESS_VIOLATION_;
    if (ret_len && !tt_mem_writable(ret_len, sizeof *ret_len)) return ST_ACCESS_VIOLATION_;
    if (proto_status && !tt_mem_writable(proto_status, sizeof *proto_status)) return ST_ACCESS_VIOLATION_;
    if (ret_buf) *ret_buf = nullptr;
    if (ret_len) *ret_len = 0;
    if (proto_status) *proto_status = ST_SUCCESS_;
    if (!lsa_valid_pkg(pkg)) return ST_NO_SUCH_PACKAGE_;
    if (!submit || submit_len < sizeof(ULONG)) return ST_INVALID_PARAMETER_;
    if (!tt_mem_readable(submit, submit_len)) return ST_ACCESS_VIOLATION_;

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
            if (!w.c_str()) return ST_NO_MEMORY_;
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
            if (!tt_getrandom_full(r->ChallengeToClient, sizeof r->ChallengeToClient)) {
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
            if (!wu.c_str() || !wd.c_str()) return ST_NO_MEMORY_;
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
        if (msg_type == 14 /* MsV1_0ClearCachedCredentials */) return ST_SUCCESS_;
        if (proto_status) *proto_status = ST_NOT_SUPPORTED_;
        return ST_NOT_SUPPORTED_;
    }

    if (pkg == LSA_PKG_KERBEROS) {
        if (msg_type == 1 /* KerbQueryTicketCacheMessage */ ||
            msg_type == 14 /* KerbQueryTicketCacheExMessage */ ||
            msg_type == 20 /* KerbQueryTicketCacheEx2Message */) {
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
            msg_type == 29 /* KerbPurgeBindingCacheMessage */) {
            return ST_SUCCESS_;
        }
        if (msg_type == 28 /* KerbQueryBindingCacheMessage */) {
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
    if (!wu.c_str() || !wd.c_str() || !wp.c_str() || !ws.c_str()) return ST_NO_MEMORY_;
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
    d->Session = is_user ? 1u : 0u;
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

namespace {
struct MsvInteractiveLogon {
    ULONG MessageType;
    LsaUnicodeString LogonDomainName;
    LsaUnicodeString UserName;
    LsaUnicodeString Password;
};
struct MsvInteractiveProfile {
    ULONG MessageType;
    USHORT LogonCount;
    USHORT BadPasswordCount;
    alignas(8) int64_t LogonTime;
    alignas(8) int64_t LogoffTime;
    alignas(8) int64_t KickOffTime;
    alignas(8) int64_t PasswordLastSet;
    alignas(8) int64_t PasswordCanChange;
    alignas(8) int64_t PasswordMustChange;
    LsaUnicodeString LogonScript;
    LsaUnicodeString HomeDirectory;
    LsaUnicodeString FullName;
    LsaUnicodeString ProfilePath;
    LsaUnicodeString HomeDirectoryDrive;
    LsaUnicodeString LogonServer;
    ULONG UserFlags;
};
struct QuotaLimits {
    SIZE_T PagedPoolLimit;
    SIZE_T NonPagedPoolLimit;
    SIZE_T MinimumWorkingSetSize;
    SIZE_T MaximumWorkingSetSize;
    SIZE_T PagefileLimit;
    alignas(8) int64_t TimeLimit;
};
} // namespace

static WINAPI LONG tt_LsaLogonUser(HANDLE h, void *origin, int type, ULONG pkg, void *info, ULONG len, void *groups, void *src, void **prof, ULONG *plen, void *luid, HANDLE *tok, void *quotas, LONG *sub)
{
    (void)groups;
    if (sub && tt_mem_writable(sub, sizeof *sub)) *sub = 0;
    if (prof && tt_mem_writable(prof, sizeof *prof)) *prof = nullptr;
    if (plen && tt_mem_writable(plen, sizeof *plen)) *plen = 0;
    if (tok && tt_mem_writable(tok, sizeof *tok)) *tok = nullptr;

    if (!lsa_valid_handle(h)) return (LONG)0xC0030005u; /* RPC_NT_INVALID_BINDING */
    if (!lsa_valid_pkg(pkg)) return ST_NOT_SUPPORTED_;
    if (!origin || !info || len < sizeof(ULONG) || !src || !prof || !plen || !luid || !tok)
        return ST_INVALID_PARAMETER_;
    if (!tt_mem_readable(origin, sizeof(LsaAnsiString)) || !tt_mem_readable(info, len) ||
        !tt_mem_readable(src, 16) ||
        !tt_mem_writable(prof, sizeof *prof) || !tt_mem_writable(plen, sizeof *plen) ||
        !tt_mem_writable(luid, sizeof(LsaLuid)) || !tt_mem_writable(tok, sizeof *tok) ||
        (quotas && !tt_mem_writable(quotas, sizeof(QuotaLimits))) ||
        (sub && !tt_mem_writable(sub, sizeof *sub)))
        return ST_ACCESS_VIOLATION_;
    if (type < 2 || type > 12) return (LONG)0xC000010Bu; /* STATUS_INVALID_LOGON_TYPE */

    ULONG msg_type = 0;
    memcpy(&msg_type, info, sizeof msg_type);
    /* Support MsV1_0InteractiveLogon (2), MsV1_0NetworkLogon (3), MsV1_0WorkstationUnlockLogon (7), MsV1_0S4ULogon (12) */
    if (msg_type != 2u && msg_type != 3u && msg_type != 7u && msg_type != 12u) {
        if (sub) *sub = ST_INVALID_PARAMETER_;
        return ST_INVALID_PARAMETER_;
    }

    auto read_ustr = [](const LsaUnicodeString &us, std::u16string &out) -> bool {
        if (us.Length == 0) { out.clear(); return true; }
        if ((us.Length & 1u) || us.Length > us.MaximumLength || !us.Buffer) return false;
        if (!tt_mem_readable(us.Buffer, us.Length)) return false;
        size_t chars = us.Length / sizeof(WCHAR);
        if (!tt::try_str_reset_resize(out, chars)) return false;
        memcpy(out.data(), us.Buffer, us.Length);
        return true;
    };

    std::u16string user_w, dom_w;
    if (msg_type == 2u || msg_type == 7u || msg_type == 3u) {
        if (len < sizeof(MsvInteractiveLogon)) return ST_INVALID_PARAMETER_;
        MsvInteractiveLogon ml = {};
        memcpy(&ml, info, sizeof ml);
        if (!read_ustr(ml.UserName, user_w) || !read_ustr(ml.LogonDomainName, dom_w))
            return ST_INVALID_PARAMETER_;
        if (ml.Password.Length) {
            if ((ml.Password.Length & 1u) || ml.Password.Length > ml.Password.MaximumLength)
                return ST_INVALID_PARAMETER_;
            if (!ml.Password.Buffer || !tt_mem_readable(ml.Password.Buffer, ml.Password.Length))
                return ST_ACCESS_VIOLATION_;
        }
        if (user_w.empty()) {
            if (sub) *sub = (LONG)0xC000006Du; /* STATUS_LOGON_FAILURE */
            return (LONG)0xC000006Du;
        }
    } else if (msg_type == 12u) {
        struct MsvS4ULogon {
            ULONG MessageType;
            ULONG Flags;
            LsaUnicodeString UserPrincipalName;
            LsaUnicodeString DomainName;
        };
        if (len < sizeof(MsvS4ULogon)) return ST_INVALID_PARAMETER_;
        MsvS4ULogon s4u = {};
        memcpy(&s4u, info, sizeof s4u);
        if (!read_ustr(s4u.UserPrincipalName, user_w) || !read_ustr(s4u.DomainName, dom_w))
            return ST_INVALID_PARAMETER_;
        if (user_w.empty()) {
            if (sub) *sub = (LONG)0xC000006Du; /* STATUS_LOGON_FAILURE */
            return (LONG)0xC000006Du;
        }
    }

    /* Mint primary token via Titania's token factory (OpenProcessToken + DuplicateTokenEx) */
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *dup_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    auto pOpt = (opt_t)TT_CACHED_FN("advapi32", "OpenProcessToken");
    auto pDup = (dup_t)TT_CACHED_FN("advapi32", "DuplicateTokenEx");
    auto pClose = (close_t)TT_CACHED_FN("kernel32", "CloseHandle");
    if (!pOpt || !pDup || !pClose) return ST_NOT_SUPPORTED_;

    HANDLE ptok = nullptr, new_tok = nullptr;
    if (!pOpt((HANDLE)(intptr_t)-1, 0x2u | 0x8u /* TOKEN_DUPLICATE | TOKEN_QUERY */, &ptok))
        return (LONG)0xC0000022u; /* STATUS_ACCESS_DENIED */
    BOOL dup_ok = pDup(ptok, 0xF01FFu /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, &new_tok);
    pClose(ptok);
    if (!dup_ok || !new_tok) return ST_NO_MEMORY_;
    extern void tt_token_of_user(HANDLE h);
    tt_token_of_user(new_tok);

    /* Allocate MSV1_0_INTERACTIVE_PROFILE via lsa_ret_alloc (freed by LsaFreeReturnBuffer) */
    std::string srv_u8 = computer_name();
    std::string fn_u8 = full_name();
    tt::U16 wsrv(srv_u8.c_str()), wfull(fn_u8.c_str());
    if (!wsrv.c_str() || !wfull.c_str()) { pClose(new_tok); return ST_NO_MEMORY_; }
    size_t lsrv = tt_wcslen(wsrv.c_str()), lfull = tt_wcslen(wfull.c_str());
    size_t off_srv = 0, off_full = 0, off_empty = 0, total = 0;
    if (!align8_checked(sizeof(MsvInteractiveProfile), &off_srv) ||
        !align8_checked(off_srv + (lsrv + 1u) * sizeof(WCHAR), &off_full) ||
        !align8_checked(off_full + (lfull + 1u) * sizeof(WCHAR), &off_empty) ||
        !tt::checked_add(off_empty, sizeof(WCHAR), &total)) {
        pClose(new_tok);
        return ST_NO_MEMORY_;
    }
    BYTE *blk = (BYTE *)lsa_ret_alloc(total);
    if (!blk) { pClose(new_tok); return ST_NO_MEMORY_; }
    auto *p = (MsvInteractiveProfile *)blk;
    p->MessageType = 2u; /* MsV1_0InteractiveProfile */
    p->LogonCount = 1;
    int64_t now = session_logon_filetime();
    p->LogonTime = now;
    p->LogoffTime = INT64_MAX;
    p->KickOffTime = INT64_MAX;
    p->PasswordLastSet = now;
    p->PasswordCanChange = now;
    p->PasswordMustChange = INT64_MAX;
    auto set_str = [&](LsaUnicodeString &dst, size_t off, const WCHAR *s, size_t n) {
        WCHAR *dst_p = (WCHAR *)(blk + off);
        if (n) memcpy(dst_p, s, n * sizeof(WCHAR));
        dst_p[n] = 0;
        dst.Length = (USHORT)(n * sizeof(WCHAR));
        dst.MaximumLength = (USHORT)((n + 1u) * sizeof(WCHAR));
        dst.Buffer = dst_p;
    };
    auto set_emp = [&](LsaUnicodeString &dst) {
        dst.Length = 0;
        dst.MaximumLength = sizeof(WCHAR);
        dst.Buffer = (WCHAR *)(blk + off_empty);
    };
    set_emp(p->LogonScript);
    set_emp(p->HomeDirectory);
    set_str(p->FullName, off_full, wfull.c_str(), lfull);
    set_emp(p->ProfilePath);
    set_emp(p->HomeDirectoryDrive);
    set_str(p->LogonServer, off_srv, wsrv.c_str(), lsrv);

    static uint32_t s_logon_luid = 0x1000u;
    LsaLuid out_luid = { __atomic_add_fetch(&s_logon_luid, 1u, __ATOMIC_RELAXED), 0 };
    memcpy(luid, &out_luid, sizeof out_luid);
    if (quotas) {
        QuotaLimits ql = {};
        ql.PagedPoolLimit = 0x10000000u;
        ql.NonPagedPoolLimit = 0x04000000u;
        ql.MinimumWorkingSetSize = 0x100000u;
        ql.MaximumWorkingSetSize = 0x10000000u;
        ql.PagefileLimit = 0x40000000u;
        ql.TimeLimit = INT64_MAX;
        memcpy(quotas, &ql, sizeof ql);
    }
    *prof = blk;
    *plen = (ULONG)total;
    *tok = new_tok;
    if (sub) *sub = 0;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaRegisterPolicyChangeNotification(int cls, HANDLE evt)
{
    if (cls < 1 || cls >= 9 /* PolicyNotifyMax */) return ST_INVALID_PARAMETER_;
    if (!evt) return ST_INVALID_HANDLE_;
    tt::Ref obj = tt::handle(evt);
    if (!obj) return ST_INVALID_HANDLE_;
    if (obj->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH_;
    tt::SysvScopedLock l(lsa_lock);
    /* Prune stale entries whose event handles were closed without unregistering */
    std::erase_if(lsa_policy_notifs, [](const LsaPolicyNotif &e) {
        tt::Ref cur = tt::handle(e.evt);
        return !cur || cur->type != TT_OBJ_EVENT;
    });
    for (const auto &e : lsa_policy_notifs)
        if (e.cls == cls && e.evt == evt) return ST_SUCCESS_;
    if (!tt::try_vec_grow(lsa_policy_notifs, lsa_policy_notifs.size() + 1u))
        return ST_NO_MEMORY_;
    lsa_policy_notifs.push_back({ cls, evt });
    return ST_SUCCESS_;
}
[[gnu::noinline]] static LONG lsa_unreg_policy_valid(int cls, HANDLE evt)
{
    tt::Ref obj = tt::handle(evt);
    if (!obj) {
        /* Evict any stale entry matching the closed handle before returning STATUS_INVALID_HANDLE */
        tt::SysvScopedLock l(lsa_lock);
        std::erase_if(lsa_policy_notifs, [&](const LsaPolicyNotif &e) { return e.cls == cls && e.evt == evt; });
        return ST_INVALID_HANDLE_;
    }
    if (obj->type != TT_OBJ_EVENT) return ST_OBJECT_TYPE_MISMATCH_;
    tt::SysvScopedLock l(lsa_lock);
    for (size_t i = 0; i < lsa_policy_notifs.size(); i++) {
        if (lsa_policy_notifs[i].cls == cls && lsa_policy_notifs[i].evt == evt) {
            if (i + 1 < lsa_policy_notifs.size()) lsa_policy_notifs[i] = lsa_policy_notifs.back();
            lsa_policy_notifs.pop_back();
            return ST_SUCCESS_;
        }
    }
    return ST_INVALID_PARAMETER_;
}
static WINAPI LONG tt_LsaUnregisterPolicyChangeNotification(int cls, HANDLE evt)
{
    if (cls < 1 || cls >= 9 /* PolicyNotifyMax */) return ST_INVALID_PARAMETER_;
    if (!evt) return ST_INVALID_HANDLE_;
    return lsa_unreg_policy_valid(cls, evt);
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
 * again (at most every 5 s).
 * The same thread hears when the PC sleeps and wakes up (the Manager's PrepareForSleep) and when the mains or the battery change (the
 * kernel's events); power_events.cpp tells the program. logind waits for it with the sleep while the thread holds a "delay" lock:
 * until everybody has handled PBT_APMSUSPEND, 2 s at most, as Windows does. */
#include "user.h"
#include "dbus_dl.h"
#include "power_events.h"
#include "util/poll_eintr.h"
#include "util/uevent.h"
#include <sys/eventfd.h>
namespace {
enum { WTS_CONSOLE_CONNECT_ = 1, WTS_CONSOLE_DISCONNECT_ = 2, WTS_SESSION_LOCK_ = 7, WTS_SESSION_UNLOCK_ = 8, WM_WTSSESSION_CHANGE_ = 0x02B1 };
struct wts_reg { HWND h; int count; };
std::vector<wts_reg> wts_regs;
pthread_mutex_t wts_lock = PTHREAD_MUTEX_INITIALIZER;
bool wts_started, wts_bus;    /* the thread runs; it has a bus, or was told to connect */
int wts_kick = -1;            /* eventfd: the thread, which runs without a bus, connects again */
uint64_t wts_last_start;      /* a bus that is not there is asked again at most every 5 s */
int wts_locked = -1, wts_active = -1;   /* -1: not known yet */
void wts_post(unsigned code)
{
    tt::SysvScopedLock l(wts_lock);
    for (size_t i = wts_regs.size(); i-- > 0;)
        if (!tt_post_native(wts_regs[i].h, WM_WTSSESSION_CHANGE_, code, 1) && !tt_window_get(wts_regs[i].h)) {
            if (i + 1 < wts_regs.size()) wts_regs[i] = wts_regs.back();
            wts_regs.pop_back();
        }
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
/* a boolean property of the session or the manager (Properties.Get); -1: no answer */
int wts_get(DBusConnection *c, const std::string &path, const char *name, const char *iface = "org.freedesktop.login1.Session")
{
    DBusMessage *q = wdbus.new_method_call("org.freedesktop.login1", path.c_str(), "org.freedesktop.DBus.Properties", "Get");
    if (!q) return -1;
    wdbus.set_auto_start(q, 0);
    DBusMessageIter_ it; wdbus.iter_init_append(q, &it);
    tt_dbus_append_str(&it, iface); tt_dbus_append_str(&it, name);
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
/* a delay lock for sleep: the PC sleeps when it is closed (or after logind's own limit); -1: none */
int sleep_lock(DBusConnection *c)
{
    DBusMessage *q = wdbus.new_method_call("org.freedesktop.login1", "/org/freedesktop/login1", "org.freedesktop.login1.Manager", "Inhibit");
    if (!q) return -1;
    wdbus.set_auto_start(q, 0);
    DBusMessageIter_ it; wdbus.iter_init_append(q, &it);
    for (const char *arg : { "sleep", "Titania", "Windows programs are told first", "delay" }) tt_dbus_append_str(&it, arg);
    DBusError_ err; wdbus.error_init(&err);
    DBusMessage *r = wdbus.send_with_reply_and_block(c, q, 2000, &err);
    wdbus.message_unref(q);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    if (!r) return -1;
    int fd = -1;
    DBusMessageIter_ ri;
    if (wdbus.iter_init(r, &ri) && wdbus.iter_get_arg_type(&ri) == 'h') wdbus.iter_get_basic(&ri, &fd);   /* (a duplicate, close on exec) */
    wdbus.message_unref(r);
    return fd;
}
void prepare_for_sleep(DBusConnection *c, DBusMessage *m, int *lock)
{
    DBusMessageIter_ it;
    unsigned sleeps = 0;
    if (!wdbus.iter_init(m, &it) || wdbus.iter_get_arg_type(&it) != 'b') return;
    wdbus.iter_get_basic(&it, &sleeps);
    if (sleeps) {
        tt_power_wait_told(tt_power_tell(TT_PBT_SUSPEND), 2000);
        if (*lock >= 0) { close(*lock); *lock = -1; }
        return;
    }
    tt_power_tell(TT_PBT_RESUME_AUTOMATIC);
    tt_power_tell(TT_PBT_RESUME_SUSPEND);   /* somebody is there: logind does not tell a wake-up by a timer from others */
    if (*lock < 0) *lock = sleep_lock(c);
}
/* the system bus with a logind on it, else nullptr */
DBusConnection *wts_connect()
{
    if (!tt_dbus_load()) return nullptr;
    DBusError_ err; wdbus.error_init(&err);
    DBusConnection *c = wdbus.bus_get_private(TT_DBUS_SYSTEM, &err);
    if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    if (!c) { TT_TRACE("WTSRegisterSessionNotification: no system bus: no session notifications\n"); return nullptr; }
    wdbus.set_exit_on_disconnect(c, 0);
    std::string path = wts_session_path(c);
    if (path.empty() && wts_get(c, "/org/freedesktop/login1", "PreparingForSleep", "org.freedesktop.login1.Manager") < 0) {
        TT_TRACE("WTSRegisterSessionNotification: no logind session: no session notifications\n");
        wdbus.connection_close(c); wdbus.connection_unref(c);
        return nullptr;
    }
    std::string rules[] = { "type='signal',sender='org.freedesktop.login1',interface='org.freedesktop.login1.Manager',member='PrepareForSleep'",
                            "type='signal',sender='org.freedesktop.login1',path='" + path + "'" };
    for (int i = 0; i < (path.empty() ? 1 : 2); i++) {
        wdbus.bus_add_match(c, rules[i].c_str(), &err);
        if (wdbus.error_is_set(&err)) wdbus.error_free(&err);
    }
    if (path.empty()) return c;
    /* where the session is now (after subscribing: no change is missed): a session that is locked when the
     * program registers tells it the unlock */
    int v;
    if ((v = wts_get(c, path, "LockedHint")) >= 0 && wts_locked < 0) wts_locked = v;
    if ((v = wts_get(c, path, "Active")) >= 0 && wts_active < 0) wts_active = v;
    return c;
}
void wts_no_bus(bool lost)
{
    tt::SysvScopedLock l(wts_lock);
    wts_bus = false;
    if (lost) wts_last_start = 0;   /* the next registration asks at once */
    if (wts_kick < 0) wts_kick = eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK);
}
void *wts_thread(void *)
{
    pthread_setname_np(pthread_self(), "tt-wts");
    int events = tt_uevent_open(), lock = -1, bus = -1;
    tt_power_supply_check();   /* (after subscribing: what changed since a registration) */
    DBusConnection *c = nullptr;
    auto connect = [&] { c = wts_connect(); if (c) { lock = sleep_lock(c); wdbus.get_unix_fd(c, &bus); } else wts_no_bus(false); };
    connect();
    for (;;) {
        if (c) {
            const bool up = wdbus.read_write(c, 0);
            while (DBusMessage *m = wdbus.pop_message(c)) {
                if (wdbus.is_signal(m, "org.freedesktop.DBus.Properties", "PropertiesChanged")) wts_props(m);
                else if (wdbus.is_signal(m, "org.freedesktop.login1.Session", "Lock")) wts_state(&wts_locked, true, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
                else if (wdbus.is_signal(m, "org.freedesktop.login1.Session", "Unlock")) wts_state(&wts_locked, false, WTS_SESSION_LOCK_, WTS_SESSION_UNLOCK_);
                else if (wdbus.is_signal(m, "org.freedesktop.login1.Manager", "PrepareForSleep")) prepare_for_sleep(c, m, &lock);
                wdbus.message_unref(m);
            }
            if (!up) {   /* nobody could answer the next PrepareForSleep: the lock goes too */
                wdbus.connection_close(c); wdbus.connection_unref(c); c = nullptr; bus = -1;
                if (lock >= 0) { close(lock); lock = -1; }
                wts_no_bus(true);
            }
        }
        if (!c) {   /* only the mains and the batteries are left. A later registration connects, or starts the thread, again */
            tt::SysvScopedLock l(wts_lock);
            if (!wts_bus && (events < 0 || !tt_power_supply_wanted())) { wts_started = false; break; }
        }
        struct pollfd p[3] = { { bus, POLLIN, 0 }, { events, POLLIN, 0 }, { c ? -1 : wts_kick, POLLIN, 0 } };
        if (tt_poll_eintr(p, 3, -1) < 0) continue;
        if (p[2].revents) { eventfd_t v; eventfd_read(wts_kick, &v); connect(); }
        if (p[1].revents && tt_uevent_read(&events, { "SUBSYSTEM=power_supply" })) tt_power_supply_check();
    }
    if (events >= 0) close(events);
    if (lock >= 0) close(lock);
    return nullptr;
}
}
void tt_session_watch(bool supply)
{
    tt::SysvScopedLock l(wts_lock);
    if (wts_started && wts_bus) return;
    if ((wts_started || !supply) && wts_last_start && tt_tick_ms() - wts_last_start < 5000) return;
    wts_last_start = tt_tick_ms();
    if (wts_started) {
        wts_bus = eventfd_write(wts_kick, 1) == 0;
        return;
    }
    pthread_t t; pthread_attr_t at; pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED); pthread_attr_setstacksize(&at, 256 << 10);
    wts_started = wts_bus = pthread_create(&t, &at, wts_thread, nullptr) == 0;
    pthread_attr_destroy(&at);
}
/* NOTIFY_FOR_THIS_SESSION (0) or NOTIFY_FOR_ALL_SESSIONS (1): one session either way. Registering twice
 * needs two unregistrations, as on Windows. */
static WINAPI BOOL tt_WTSRegisterSessionNotification(HWND h, DWORD flags)
{
    if (flags > 1 || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    {
        tt::SysvScopedLock l(wts_lock);
        bool found = false;
        for (wts_reg &r : wts_regs) if (r.h == h) { r.count++; found = true; }
        if (!found) {
            if (!tt::try_vec_grow(wts_regs, wts_regs.size() + 1u)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            wts_regs.push_back({ h, 1 });
        }
    }
    tt_session_watch(false);
    return TRUE;
}
static WINAPI BOOL tt_WTSUnRegisterSessionNotification(HWND h)
{
    if (!h || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::SysvScopedLock l(wts_lock);
    for (size_t i = 0; i < wts_regs.size(); i++)
        if (wts_regs[i].h == h) {
            if (!--wts_regs[i].count) { if (i + 1 < wts_regs.size()) wts_regs[i] = wts_regs.back(); wts_regs.pop_back(); }
            return TRUE;
        }
    return TRUE;   /* not registered: nothing to undo (Wine's answer too; Windows documents no failure for it) */
}
/* Server handle table for WTSOpenServer{,Ex}{A,W} / WTSCloseServer */
namespace {
constexpr DWORD ERR_CTX_WINSTATION_NOT_FOUND_ = 7022;
constexpr DWORD ERR_RPC_SERVER_UNAVAILABLE_   = 1722;

pthread_mutex_t wts_srv_lock = PTHREAD_MUTEX_INITIALIZER;
struct WtsServer { std::string name; bool is_ex; };
std::unordered_map<uintptr_t, WtsServer> wts_srv_handles;
enum class WtsAllocKind : uint8_t { Generic, ProcessInfoLevel0, ProcessInfoLevel1, SessionInfoLevel1 };
std::unordered_map<void *, WtsAllocKind> wts_allocs;
uintptr_t wts_srv_next_id = 1;
bool wts_child_sessions_enabled = false;

void *wts_alloc(size_t n, WtsAllocKind kind = WtsAllocKind::Generic)
{
    void *p = calloc(1, n ? n : 1);
    if (p) {
        tt::SysvScopedLock l(wts_srv_lock);
        if (!wts_allocs.count(p) && !tt::try_hash_insert_probe(wts_allocs)) {
            l.unlock();
            free(p);
            return nullptr;
        }
        wts_allocs[p] = kind;
    }
    return p;
}
[[gnu::noinline]] bool wts_free_tracked_nonnull(void *p, bool check_kind, WtsAllocKind want_kind)
{
    {
        tt::SysvScopedLock l(wts_srv_lock);
        auto it = wts_allocs.find(p);
        if (it == wts_allocs.end()) return false;
        if (check_kind && it->second != want_kind) return false;
        wts_allocs.erase(it);
    }
    free(p);
    return true;
}
inline bool wts_free_tracked(void *p, bool check_kind, WtsAllocKind want_kind)
{
    return !p || wts_free_tracked_nonnull(p, check_kind, want_kind);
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
    std::string dns = tt_fp::dns_host_name();
    if (!dns.empty() && !strcasecmp(s.c_str(), dns.c_str()))
        return true;
    return false;
}
HANDLE wts_open_server_impl(const std::string &name, bool has_name, bool is_ex)
{
    if (has_name && !wts_is_local_host(name)) {
        tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_);
        return nullptr;
    }
    std::string srv_name;
    const std::string &src_name = has_name ? name : computer_name();
    if (!tt::try_str_reserve(srv_name, src_name.size())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    srv_name.assign(src_name);
    tt::SysvScopedLock l(wts_srv_lock);
    constexpr uintptr_t kMaxIds = (UINTPTR_MAX >> 2) - 2u;
    if (wts_srv_handles.size() >= kMaxIds || !tt::try_hash_insert_probe(wts_srv_handles, srv_name.size())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return nullptr;
    }
    uintptr_t h = 0;
    do {
        uintptr_t id = wts_srv_next_id++;
        if (wts_srv_next_id > kMaxIds || wts_srv_next_id == 0) wts_srv_next_id = 1;
        h = (uintptr_t)0x57540000u + (id << 2);
    } while (!h || h == (uintptr_t)-1 || wts_srv_handles.count(h));
    wts_srv_handles.emplace(h, WtsServer{ std::move(srv_name), is_ex });
    tt_set_last_error(0);
    return (HANDLE)h;
}
[[gnu::noinline]] bool wts_is_valid_server_nonnull(HANDLE srv)
{
    tt::SysvScopedLock l(wts_srv_lock);
    return wts_srv_handles.count((uintptr_t)srv) != 0;
}
inline bool wts_is_valid_server(HANDLE srv) { return !srv || wts_is_valid_server_nonnull(srv); }
bool wts_is_valid_session(DWORD s) { return s == 0 || s == 1 || s == 0xFFFFFFFFu || s == live_peb_session_id(); }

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
/* The processes a program can see (proclist.cpp: tt_visible_processes), with their numbers from /proc. Bug (topic
 * 581): every process of the host was listed, under its Linux name. */
std::vector<ProcEntry> collect_linux_procs(DWORD session_filter, bool ex)
{
    std::vector<ProcEntry> out;
    long clk = sysconf(_SC_CLK_TCK);
    if (clk <= 0) clk = 100;
    DWORD self_pid = (DWORD)tt_self_pid();
    DWORD live_sid = live_peb_session_id();
    DWORD want_sid = (session_filter == 0xFFFFFFFFu) ? live_sid : session_filter;
    for (const tt_procinfo &p : tt_visible_processes()) {
        DWORD pid = p.pid;
        char path[64];
        snprintf(path, sizeof path, "/proc/%u/status", (unsigned)pid);
        FILE *f = p.kernel ? nullptr : fopen_eintr(path, "re");   /* (Idle and System: no /proc; LocalSystem's) */

        ProcEntry pe;
        pe.pid = pid;
        uid_t uid = (uid_t)-1;
        unsigned long long vmrss = 0, vmhwm = 0, vmsize = 0, vmpeak = 0, vmswap = 0, vmdata = 0;
        char line[512];
        if (!f && !p.kernel) uid = getuid();   /* (no descriptor left, say: listed all the same, and ours) */
        while (f && fgets_eintr(line, sizeof line, f)) {
            if (!strncmp(line, "Uid:\t", 5)) {
                unsigned u = 0;
                if (sscanf(line + 5, "%u", &u) == 1) uid = (uid_t)u;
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
        if (f) fclose(f);
        size_t sl = p.image.find_last_of("\\/");
        pe.name = sl == std::string::npos ? p.image : p.image.substr(sl + 1);
        if (pe.name.empty() && !p.kernel) continue;   /* (Idle's is empty, as in SystemProcessInformation) */
        pe.threads = (unsigned)tt_process_threads(p, &pe.handles).size();
        pe.session_id = (pid == self_pid) ? live_sid : p.session;

        if (session_filter != 0xFFFFFFFEu /* WTS_ANY_SESSION */ && pe.session_id != want_sid)
            continue;

        pe.sid = (uid == (uid_t)-1) ? local_system_sid() : sid_for_uid(uid);

        if (ex) {
            pe.wss = clamp_kb_to_bytes_dw(vmrss);
            pe.peak_wss = clamp_kb_to_bytes_dw(vmhwm >= vmrss ? vmhwm : vmrss);
            unsigned long long pf = vmdata + vmswap;
            if (!pf) pf = vmsize;
            pe.pagefile = clamp_kb_to_bytes_dw(pf);
            pe.peak_pagefile = clamp_kb_to_bytes_dw(vmpeak >= pf ? vmpeak : pf);

            snprintf(path, sizeof path, "/proc/%u/stat", (unsigned)pid);
            if (FILE *sf = p.kernel ? nullptr : fopen_eintr(path, "re")) {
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
        }
        out.push_back(std::move(pe));
    }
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
    const WCHAR *p = w.c_str() ? w.c_str() : (const WCHAR *)u"";
    size_t n = tt_wcslen(p);
    std::vector<WCHAR> out(n + 1);
    memcpy(out.data(), p, (n + 1) * sizeof(WCHAR));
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
            arr[i].ProcessId = tt_win_id(pr.pid);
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
            arr[i].ProcessId = tt_win_id(pr.pid);
            arr[i].pProcessName = pname;
            arr[i].pUserSid = psid;
        }
    }
    *out = blk;
    *count = (DWORD)procs.size();
    tt_set_last_error(0);
    return TRUE;
}
} // namespace

template <class C>
static bool wts_peek_guest_utf8(const C *src, std::string &out, bool *oom)
{
    if (oom) *oom = false;
    out.clear();
    if constexpr (std::is_same_v<C, WCHAR>) {
        std::u16string w;
        if (!tt_peek_guest_wstr(src, w, false, oom)) return false;
        if (w.empty()) return true;
        char *u = tt_w2u((const WCHAR *)w.c_str(), -1);
        if (!u) { if (oom) *oom = true; return false; }
        size_t ulen = strlen(u);
        if (!tt::try_str_reset_resize(out, ulen)) { free(u); if (oom) *oom = true; return false; }
        if (ulen) memcpy(out.data(), u, ulen);
        free(u);
        return true;
    } else {
        return tt_peek_guest_astr(src, out, false, oom);
    }
}

static WINAPI HANDLE tt_WTSOpenServerW(const WCHAR *name)
{
    if (!name) return wts_open_server_impl("", false, false);
    std::string s;
    bool oom = false;
    if (!wts_peek_guest_utf8(name, s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return nullptr; }
    return wts_open_server_impl(s, true, false);
}
static WINAPI HANDLE tt_WTSOpenServerA(const char *name)
{
    if (!name) return wts_open_server_impl("", false, false);
    std::string s;
    bool oom = false;
    if (!wts_peek_guest_utf8(name, s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return nullptr; }
    return wts_open_server_impl(s, true, false);
}
static WINAPI HANDLE tt_WTSOpenServerExW(const WCHAR *name)
{
    if (!name) return wts_open_server_impl("", false, true);
    std::string s;
    bool oom = false;
    if (!wts_peek_guest_utf8(name, s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return nullptr; }
    return wts_open_server_impl(s, true, true);
}
static WINAPI HANDLE tt_WTSOpenServerExA(const char *name)
{
    if (!name) return wts_open_server_impl("", false, true);
    std::string s;
    bool oom = false;
    if (!wts_peek_guest_utf8(name, s, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return nullptr; }
    return wts_open_server_impl(s, true, true);
}
static WINAPI void tt_WTSCloseServer(HANDLE srv)
{
    if (!srv) return;
    tt::SysvScopedLock l(wts_srv_lock);
    wts_srv_handles.erase((uintptr_t)srv);
}

/* the Ex forms name a server: WTS_CURRENT_SERVER_HANDLE (NULL) or a handle from WTSOpenServer{,Ex} */
static WINAPI BOOL tt_WTSRegisterSessionNotificationEx(HANDLE srv, HWND h, DWORD flags)
{
    if (flags > 1 || !h || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return tt_WTSRegisterSessionNotification(h, flags);
}
static WINAPI BOOL tt_WTSUnRegisterSessionNotificationEx(HANDLE srv, HWND h)
{
    if (!h || !tt_window_get(h)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return tt_WTSUnRegisterSessionNotification(h);
}
static WINAPI DWORD tt_WTSGetActiveConsoleSessionId(void)
{
    uint32_t v = 1;
    if (tt_kuser_page() && tt_peek_u32((const void *)(uintptr_t)0x7FFE02D8u, &v)) return v;
    return 1;
}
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
    if (!p) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_free_tracked(p, true, want)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WTSFreeMemoryExA(DWORD cls, void *p, ULONG count) { return tt_WTSFreeMemoryExW(cls, p, count); }

struct WTSINFOW_ {
    DWORD State;
    DWORD SessionId;
    DWORD IncomingBytes;
    DWORD OutgoingBytes;
    DWORD IncomingFrames;
    DWORD OutgoingFrames;
    DWORD IncomingCompressedBytes;
    DWORD OutgoingCompressedBytes;
    WCHAR WinStationName[32];
    WCHAR Domain[17];
    WCHAR UserName[21];
    alignas(8) int64_t ConnectTime;
    int64_t DisconnectTime;
    int64_t LastInputTime;
    int64_t LogonTime;
    int64_t CurrentTime;
};
static_assert(sizeof(WTSINFOW_) == 216, "WTSINFOW ABI");
static_assert(offsetof(WTSINFOW_, ConnectTime) == 176, "WTSINFOW ConnectTime ABI");
static_assert(offsetof(WTSINFOW_, CurrentTime) == 208, "WTSINFOW CurrentTime ABI");

struct WTSINFOA_ {
    DWORD State;
    DWORD SessionId;
    DWORD IncomingBytes;
    DWORD OutgoingBytes;
    DWORD IncomingFrames;
    DWORD OutgoingFrames;
    DWORD IncomingCompressedBytes;
    DWORD OutgoingCompressedBytes;
    char WinStationName[32];
    char Domain[17];
    char UserName[21];
    alignas(8) int64_t ConnectTime;
    int64_t DisconnectTime;
    int64_t LastInputTime;
    int64_t LogonTime;
    int64_t CurrentTime;
};
static_assert(sizeof(WTSINFOA_) == 144, "WTSINFOA ABI");
static_assert(offsetof(WTSINFOA_, ConnectTime) == 104, "WTSINFOA ConnectTime ABI");
static_assert(offsetof(WTSINFOA_, CurrentTime) == 136, "WTSINFOA CurrentTime ABI");

static void copy_wts_w(WCHAR *dst, size_t cap, const std::string &src)
{
    tt::U16 w(src.c_str());
    size_t n = w.c_str() ? tt_wcslen(w.c_str()) : 0;
    if (n >= cap) n = cap - 1;
    if (n) memcpy(dst, w.c_str(), n * sizeof(WCHAR));
    dst[n] = 0;
}
static void copy_wts_a(char *dst, size_t cap, const std::string &src)
{
    tt::UA a(src.c_str());   /* UTF-8 inside, the ANSI code page out: as WTSUserName/WTSDomainName (L5) */
    size_t n = a.c_str() ? strlen(a.c_str()) : 0;
    if (n >= cap) n = cap - 1;
    if (n) memcpy(dst, a.c_str(), n);
    dst[n] = 0;
}

/* WTS_INFO_CLASS: strings are WCHAR, numbers DWORD (USHORT for protocol/product id, BYTE for IsRemoteSession) */
static WINAPI BOOL tt_WTSQuerySessionInformationW(HANDLE srv, DWORD session, int cls, WCHAR **out, DWORD *bytes)
{
    if (cls < 0 || cls > 30) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || !bytes || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(bytes, sizeof *bytes)) {
        tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */);
        return FALSE;
    }
    auto publish = [&](void *p, DWORD sz, bool zero_le = false) -> BOOL {
        if (!tt_poke(out, (WCHAR *)p)) {
            tt_WTSFreeMemory(p);
            tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */);
            return FALSE;
        }
        if (!tt_poke(bytes, sz)) {
            (void)tt_poke(out, (WCHAR *)nullptr);
            tt_WTSFreeMemory(p);
            tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */);
            return FALSE;
        }
        if (zero_le) tt_set_last_error(0);
        return TRUE;
    };
    auto num = [&](DWORD v, DWORD sz) -> BOOL {
        void *p = wts_alloc(8);
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(p, &v, sz);
        return publish(p, sz);
    };
    /* WTSSessionId echoes an explicit session ID without querying the terminal server (Windows 10.0.26100) */
    if (cls == 4) return num(session == 0xFFFFFFFFu ? live_peb_session_id() : session, 4);
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    DWORD eff_sid = (session == 0xFFFFFFFFu) ? live_peb_session_id() : session;
    bool is_sess0 = (eff_sid == 0);
    auto str = [&](const std::string &s) -> BOOL {
        tt::U16 w(s.c_str());
        if (!w.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        size_t n = (tt_wcslen(w.c_str()) + 1) * 2;
        void *p = wts_alloc(n);
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        memcpy(p, w.c_str(), n);
        return publish(p, (DWORD)n);
    };
    switch (cls) {
    case 0: return str("");                                         /* WTSInitialProgram */
    case 1: return str(is_sess0 ? "Services" : "Console");          /* WTSApplicationName (legacy compat) */
    case 2: return str("");                                         /* WTSWorkingDirectory */
    case 5: return str(is_sess0 ? "" : user_name());                /* WTSUserName */
    case 6: return str(is_sess0 ? "Services" : "Console");          /* WTSWinStationName */
    case 7: return str(is_sess0 ? "" : computer_name());            /* WTSDomainName */
    case 8: return num(is_sess0 ? 4u : 0u, 4);                      /* WTSConnectState: WTSDisconnected / WTSActive */
    case 9: return num(0, 4);                                       /* WTSClientBuildNumber */
    case 10: return str("");                                        /* WTSClientName */
    case 11: return str("");                                        /* WTSClientDirectory */
    case 12: return num(0, 2);                                      /* WTSClientProductId */
    case 13: return num(0, 4);                                      /* WTSClientHardwareId */
    case 14: {                                                      /* WTSClientAddress */
        void *p = wts_alloc(24);
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        return publish(p, 24, true);
    }
    case 15: {                                                      /* WTSClientDisplay */
        void *p = wts_alloc(12);
        if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        return publish(p, 12, true);
    }
    case 16: return num(0, 2);                                      /* WTSClientProtocolType: console */
    case 24: {                                                      /* WTSSessionInfo */
        WTSINFOW_ *info = (WTSINFOW_ *)wts_alloc(sizeof(WTSINFOW_));
        if (!info) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        info->State = is_sess0 ? 4u : 0u;
        info->SessionId = eff_sid;
        copy_wts_w(info->WinStationName, 32, is_sess0 ? "Services" : "Console");
        copy_wts_w(info->Domain, 17, is_sess0 ? "" : computer_name());
        copy_wts_w(info->UserName, 21, is_sess0 ? "" : user_name());
        int64_t logon = session_logon_filetime();
        int64_t now = session_now_filetime();
        info->ConnectTime = logon;
        info->LogonTime = logon;
        info->LastInputTime = now;
        info->CurrentTime = now;
        return publish(info, sizeof(WTSINFOW_));
    }
    case 29: return num(0, 1);                                      /* WTSIsRemoteSession: FALSE */
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_WTSQuerySessionInformationA(HANDLE srv, DWORD session, int cls, char **out, DWORD *bytes)
{
    if (cls < 0 || cls > 30) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!out || !bytes || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(bytes, sizeof *bytes)) {
        tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */);
        return FALSE;
    }
    if (cls != 4 && !wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    auto publish = [&](void *p, DWORD sz) -> BOOL {
        if (!tt_poke(out, (char *)p)) {
            tt_WTSFreeMemory(p);
            tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */);
            return FALSE;
        }
        if (!tt_poke(bytes, sz)) {
            (void)tt_poke(out, (char *)nullptr);
            tt_WTSFreeMemory(p);
            tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */);
            return FALSE;
        }
        return TRUE;
    };
    if (cls == 24 /* WTSSessionInfo */) {
        DWORD eff_sid = (session == 0xFFFFFFFFu) ? live_peb_session_id() : session;
        bool is_sess0 = (eff_sid == 0);
        WTSINFOA_ *info = (WTSINFOA_ *)wts_alloc(sizeof(WTSINFOA_));
        if (!info) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        info->State = is_sess0 ? 4u : 0u;
        info->SessionId = eff_sid;
        copy_wts_a(info->WinStationName, 32, is_sess0 ? "Services" : "Console");
        copy_wts_a(info->Domain, 17, is_sess0 ? "" : computer_name());
        copy_wts_a(info->UserName, 21, is_sess0 ? "" : user_name());
        int64_t logon = session_logon_filetime();
        int64_t now = session_now_filetime();
        info->ConnectTime = logon;
        info->LogonTime = logon;
        info->LastInputTime = now;
        info->CurrentTime = now;
        return publish(info, sizeof(WTSINFOA_));
    }
    WCHAR *w = nullptr; DWORD n = 0;
    if (!tt_WTSQuerySessionInformationW(srv, session, cls, &w, &n)) return FALSE;
    if (cls == 4 || cls == 8 || cls == 9 || cls == 12 || cls == 13 || cls == 14 || cls == 15 || cls == 16 || cls == 29) {
        return publish(w, n);
    }
    tt::A8 s(w);
    tt_WTSFreeMemory(w);
    if (!s.c_str()) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    size_t l = strlen(s.c_str()) + 1;
    void *p = wts_alloc(l);
    if (!p) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    memcpy(p, s.c_str(), l);
    return publish(p, (DWORD)l);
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
struct wts_msg {
    WCHAR *title = nullptr;
    WCHAR *text = nullptr;
    DWORD style = 0, ms = 0;
    ~wts_msg() { free(title); free(text); }
};
typedef int (WINAPI *mbt_t)(HWND, LPCWSTR, LPCWSTR, UINT, WORD, DWORD);
int wts_show(const wts_msg &m)
{
    static const WCHAR empty[1] = { 0 };
    mbt_t box = (mbt_t)TT_CACHED_FN("user32", "MessageBoxTimeoutW");
    return box(nullptr, m.text ? m.text : empty, m.title ? m.title : empty, m.style | 0x40000 /* MB_TOPMOST */, 0, m.ms);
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
    if (!response || !tt_mem_writable(response, sizeof *response) ||
        (title_len && (!title || !tt_mem_readable(title, title_len))) ||
        (msg_len && (!msg || !tt_mem_readable(msg, msg_len)))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    if (session == 0) {
        typedef void (WINAPI *sleep_t)(DWORD);
        if (wait && timeout) ((sleep_t)TT_CACHED_FN("kernel32", "Sleep"))(timeout > 0xFFFFFFFEu / 1000 ? 0xFFFFFFFEu : timeout * 1000);
        DWORD resp = wait ? 32000 /* IDTIMEOUT */ : 32001 /* IDASYNC */;
        if (!tt_poke_copy(response, &resp, sizeof resp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    auto copy_w = [](LPWSTR src, DWORD len, WCHAR **dst) -> DWORD {
        size_t nchars = (size_t)(len / 2u);
        if (!nchars) return 0;
        size_t bytes = 0;
        if (!tt::checked_mul(nchars + 1u, sizeof(WCHAR), &bytes)) return ERROR_NOT_ENOUGH_MEMORY;
        WCHAR *buf = (WCHAR *)malloc(bytes);
        if (!buf) return ERROR_NOT_ENOUGH_MEMORY;
        if (!tt_peek_copy(buf, src, nchars * sizeof(WCHAR))) { free(buf); return ERROR_NOACCESS; }
        buf[nchars] = 0;
        *dst = buf;
        return 0;
    };
    wts_msg *m = new (std::nothrow) wts_msg{};
    if (!m) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    m->style = style;
    m->ms = timeout ? (timeout > 0xFFFFFFFEu / 1000 ? 0xFFFFFFFEu : timeout * 1000) : 0xFFFFFFFFu;
    tt::UnwindUndo m_undo(m, [](void *p) { delete static_cast<wts_msg *>(p); });
    if (DWORD err = copy_w(title, title_len, &m->title)) { m_undo.end(); delete m; tt_set_last_error(err); return FALSE; }
    if (DWORD err = copy_w(msg, msg_len, &m->text)) { m_undo.end(); delete m; tt_set_last_error(err); return FALSE; }
    if (wait) {
        int r = wts_show(*m);
        m_undo.end();
        delete m;
        if (!r) return FALSE;   /* MessageBox's error (an unknown style) */
        DWORD resp = (DWORD)r;
        if (!tt_poke_copy(response, &resp, sizeof resp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        return TRUE;
    }
    typedef HANDLE (WINAPI *ct_t)(void *, SIZE_T, DWORD (WINAPI *)(void *), void *, DWORD, DWORD *);
    HANDLE t = ((ct_t)TT_CACHED_FN("kernel32", "CreateThread"))(nullptr, 0, wts_box_thread, m, 0, nullptr);
    if (!t) { m_undo.end(); delete m; return FALSE; }
    m_undo.end();
    ((BOOL (WINAPI *)(HANDLE))TT_CACHED_FN("kernel32", "CloseHandle"))(t);
    DWORD resp = 32001;   /* IDASYNC */
    if (!tt_poke_copy(response, &resp, sizeof resp)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WTSSendMessageA(HANDLE srv, DWORD session, LPSTR title, DWORD title_len, LPSTR msg, DWORD msg_len,
                                      DWORD style, DWORD timeout, DWORD *response, BOOL wait)
{
    /* checked before the buffers below are sized from the lengths */
    if ((title_len && (!title || !tt_mem_readable(title, title_len))) ||
        (msg_len && (!msg || !tt_mem_readable(msg, msg_len)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (title_len > (DWORD)INT_MAX || msg_len > (DWORD)INT_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE;
    }
    /* the ANSI code page, as Windows converts */
    typedef int (WINAPI *mb_t)(UINT, DWORD, LPCSTR, int, LPWSTR, int);
    mb_t mb = (mb_t)TT_CACHED_FN("kernel32", "MultiByteToWideChar");
    WCHAR *wt = title_len ? (WCHAR *)calloc(title_len, sizeof(WCHAR)) : nullptr;
    if (title_len && !wt) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo wt_undo(wt, free);
    WCHAR *wx = msg_len ? (WCHAR *)calloc(msg_len, sizeof(WCHAR)) : nullptr;
    if (msg_len && !wx) { wt_undo.end(); free(wt); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::UnwindUndo wx_undo(wx, free);
    int nt = title_len ? mb(0 /* CP_ACP */, 0, title, (int)title_len, wt, (int)title_len) : 0;
    int nx = msg_len ? mb(0, 0, msg, (int)msg_len, wx, (int)msg_len) : 0;
    BOOL ok = FALSE;
    if (nt < 0 || nx < 0 || (uint64_t)(unsigned)nt * 2u > UINT32_MAX || (uint64_t)(unsigned)nx * 2u > UINT32_MAX) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
    } else {
        ok = tt_WTSSendMessageW(srv, session, wt, (DWORD)nt * 2, wx, (DWORD)nx * 2, style, timeout, response, wait);
    }
    wx_undo.end(); free(wx);
    wt_undo.end(); free(wt);
    return ok;
}

/* the sessions: 0 (services, no user: WTSDisconnected) and 1 (the user's console, WTSActive), as on a
 * Windows desktop; one block (WTS_SESSION_INFO array, then the names) freed with WTSFreeMemory */
template <class C> static BOOL enum_sessions(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count)
{
    if (reserved || version != 1) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (!out || !count || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(count, sizeof *count)) {
        tt_set_last_error(1784 /* ERROR_INVALID_USER_BUFFER */); return FALSE;
    }
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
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
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_WTSEnumerateSessionsW(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count) { return enum_sessions<WCHAR>(srv, reserved, version, out, count); }
static WINAPI BOOL tt_WTSEnumerateSessionsA(HANDLE srv, DWORD reserved, DWORD version, void **out, DWORD *count) { return enum_sessions<char>(srv, reserved, version, out, count); }

template <class C> static BOOL enum_sessions_ex(HANDLE srv, DWORD *level, DWORD filter, void **out, DWORD *count)
{
    if (filter) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!level || !out || !count ||
        !tt_mem_writable(level, sizeof *level) || !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(count, sizeof *count)) {
        tt_set_last_error((!srv && !level && !out && !count) ? 1784u /* ERROR_INVALID_USER_BUFFER */ : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (*level != 1) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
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
    tt_set_last_error(*level > 2 ? 1305u /* ERROR_UNKNOWN_REVISION */ : ERROR_INVALID_PARAMETER);
    return FALSE;
}
static WINAPI BOOL tt_WTSEnumerateProcessesExA(HANDLE srv, DWORD *level, DWORD session_id, void **out, DWORD *count)
{
    if (!level || !tt_mem_writable(level, sizeof *level)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (*level == 0) return enum_processes_impl<char, false>(srv, session_id, out, count);
    if (*level == 1) return enum_processes_impl<char, true>(srv, session_id, out, count);
    tt_set_last_error(*level > 2 ? 1305u /* ERROR_UNKNOWN_REVISION */ : ERROR_INVALID_PARAMETER);
    return FALSE;
}

template <class C> static BOOL enum_servers_impl(const C *domain, DWORD reserved, DWORD version, void **out, DWORD *count)
{
    if (!domain && !reserved && !version && !out && !count) {
        tt_set_last_error(1784u /* ERROR_INVALID_USER_BUFFER */); return FALSE;
    }
    if (reserved || version != 1 || !out || !count ||
        !tt_mem_writable(out, sizeof *out) || !tt_mem_writable(count, sizeof *count)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    if (domain) {
        size_t n = 0;
        if (!tt_safe_strnlen(domain, sizeof(C), SIZE_MAX / sizeof(C), &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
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

static WINAPI BOOL tt_WTSTerminateProcess(HANDLE srv, DWORD pid, DWORD exit_code)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (pid <= 1) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }   /* never kill PID 0 or host init PID 1 */
    if (pid > 0x7FFFFFFFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    typedef BOOL (WINAPI *termp_t)(HANDLE, UINT);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    termp_t termp = (termp_t)TT_CACHED_FN("kernel32", "TerminateProcess");
    const DWORD lpid = tt_linux_id(pid);
    if (lpid == (DWORD)getpid()) return termp ? termp((HANDLE)(intptr_t)-1, exit_code) : FALSE;
    close_t closeh = (close_t)TT_CACHED_FN("kernel32", "CloseHandle");
    if (!termp || !closeh) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
    /* TKS-4: keep main's answer (integrity check + tt_spawn_open without cross-process DACL refusal until recorded) */
    extern bool tt_open_process_mic(pid_t pid, DWORD *rights, bool max, DWORD explicit_rights);
    extern HANDLE tt_spawn_open(DWORD pid);
    if (tt_process_scope(lpid) == TT_SCOPE_PREFIX) {
        DWORD rights = 0x0001u /* PROCESS_TERMINATE */ | TT_PROCESS_ACCESS_TRACKED;
        if (!tt_open_process_mic((pid_t)lpid, &rights, false, 0)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    }
    HANDLE hp = tt_spawn_open(lpid);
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
    if (!password) { tt_set_last_error(1780u /* RPC_X_NULL_REF_POINTER */); return FALSE; }
    size_t n = 0;
    if (!tt_safe_wcsnlen(password, SIZE_MAX / sizeof(WCHAR), &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!wts_is_valid_session(logon_id) || !wts_is_valid_session(target_logon_id)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSConnectSessionA(ULONG logon_id, ULONG target_logon_id, const char *password, BOOL wait)
{
    (void)wait;
    if (!password) { tt_set_last_error(1780u /* RPC_X_NULL_REF_POINTER */); return FALSE; }
    size_t n = 0;
    if (!tt_safe_strnlen(password, 1, SIZE_MAX, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!wts_is_valid_session(logon_id) || !wts_is_valid_session(target_logon_id)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return FALSE; }
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
namespace {
pthread_mutex_t g_wts_ev_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_cond_t g_wts_ev_cv = PTHREAD_COND_INITIALIZER;
uint64_t g_wts_ev_flush_seq = 0;
uint64_t g_wts_ev_state_seq = 0;
DWORD g_wts_ev_last_bits = 0;

static void wts_notify_system_event(DWORD bits)
{
    tt::ScopedLock lk(g_wts_ev_lock);
    g_wts_ev_last_bits = bits;
    g_wts_ev_state_seq++;
    pthread_cond_broadcast(&g_wts_ev_cv);
}
} // namespace

static WINAPI BOOL tt_WTSEnableChildSessions(BOOL enable)
{
    {
        tt::ScopedLock l(wts_srv_lock);
        wts_child_sessions_enabled = enable != 0;
    }
    wts_notify_system_event(0x80u /* WTS_EVENT_STATECHANGE */);
    tt_set_last_error(0);
    return TRUE;
}
static WINAPI BOOL tt_WTSWaitSystemEvent(HANDLE srv, DWORD mask, DWORD *flags)
{
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!flags || !tt_mem_writable(flags, sizeof *flags)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *flags = 0;
    if (mask == 0) { tt_set_last_error(0); return TRUE; }
    if (mask & 0x80000000u /* WTS_EVENT_FLUSH */) {
        tt::SysvScopedLock lk(g_wts_ev_lock);
        g_wts_ev_flush_seq++;
        pthread_cond_broadcast(&g_wts_ev_cv);
        tt_set_last_error(0);
        return TRUE;
    }
    DWORD result = 0;
    {
        tt::SysvScopedLock lk(g_wts_ev_lock);
        uint64_t my_flush = g_wts_ev_flush_seq;
        uint64_t my_state = g_wts_ev_state_seq;
        for (;;) {
            if (g_wts_ev_flush_seq != my_flush || tt_process_only_exiter()) { result = 0; break; }
            if (g_wts_ev_state_seq != my_state && (g_wts_ev_last_bits & mask)) {
                result = g_wts_ev_last_bits & mask;
                break;
            }
            tt_cond_wait_look(&g_wts_ev_cv, &g_wts_ev_lock);
        }
    }
    if (!tt_poke(flags, result)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    tt_set_last_error(0);
    return TRUE;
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
    (void)session;
    if (srv) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(srv, SIZE_MAX / sizeof(WCHAR), &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (!vk && !mod) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1u /* ERROR_INVALID_FUNCTION */);
    return FALSE;
}
static WINAPI BOOL tt_WTSStartRemoteControlSessionA(const char *srv, ULONG session, BYTE vk, USHORT mod)
{
    (void)session;
    if (srv) {
        size_t n = 0;
        if (!tt_safe_strnlen(srv, 1, SIZE_MAX, &n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    if (!vk && !mod) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1u /* ERROR_INVALID_FUNCTION */);
    return FALSE;
}
static WINAPI BOOL tt_WTSStopRemoteControlSession(ULONG session)
{
    if (session == 0) { tt_set_last_error(0); return TRUE; }
    tt_set_last_error(ERROR_FILE_NOT_FOUND);
    return FALSE;
}

/* WTSQueryUserConfig / WTSSetUserConfig: real per-user in-memory config store */
namespace {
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
    std::string ustr;
    bool oom = false;
    if (!wts_peek_guest_utf8(user, ustr, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return FALSE; }
    if (ustr.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (srv) {
        std::string sstr;
        if (!wts_peek_guest_utf8(srv, sstr, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return FALSE; }
        if (!wts_is_local_host(sstr)) { tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_); return FALSE; }
    }
    std::string ukey;
    if (!tt::try_str_reserve(ukey, ustr.size())) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ukey = ustr;
    for (char &c : ukey) c = (char)tolower((unsigned char)c);
    WtsUserCfg cfg;
    bool cfg_oom = false;
    {
        auto copy_cfg_s = [](std::string &dst, const std::string &src) -> bool {
            if (!tt::try_str_reserve(dst, src.size())) return false;
            dst.assign(src);
            return true;
        };
        tt::SysvScopedLock l(wts_srv_lock);
        auto it = wts_user_cfgs.find(ukey);
        if (it != wts_user_cfgs.end()) {
            const WtsUserCfg &s = it->second;
            cfg.InheritInitialProgram = s.InheritInitialProgram;
            cfg.AllowLogonTerminalServer = s.AllowLogonTerminalServer;
            cfg.TimeoutSettingsConnections = s.TimeoutSettingsConnections;
            cfg.TimeoutSettingsDisconnections = s.TimeoutSettingsDisconnections;
            cfg.TimeoutSettingsIdle = s.TimeoutSettingsIdle;
            cfg.DeviceClientDrives = s.DeviceClientDrives;
            cfg.DeviceClientPrinters = s.DeviceClientPrinters;
            cfg.ClientDefaultPrinter = s.ClientDefaultPrinter;
            cfg.BrokenTimeoutSettings = s.BrokenTimeoutSettings;
            cfg.ReconnectSettings = s.ReconnectSettings;
            cfg.ModemCallbackSettings = s.ModemCallbackSettings;
            cfg.ShadowingSettings = s.ShadowingSettings;
            cfg.TerminalServerRemoteHomeDir = s.TerminalServerRemoteHomeDir;
            if (!copy_cfg_s(cfg.InitialProgram, s.InitialProgram) ||
                !copy_cfg_s(cfg.WorkDirectory, s.WorkDirectory) ||
                !copy_cfg_s(cfg.ModemCallbackPhoneNumber, s.ModemCallbackPhoneNumber) ||
                !copy_cfg_s(cfg.TerminalServerProfilePath, s.TerminalServerProfilePath) ||
                !copy_cfg_s(cfg.TerminalServerHomeDir, s.TerminalServerHomeDir) ||
                !copy_cfg_s(cfg.TerminalServerHomeDirDrive, s.TerminalServerHomeDirDrive))
                cfg_oom = true;
        }
    }
    if (cfg_oom) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto ret_str = [&](const std::string &s) -> BOOL {
        if constexpr (std::is_same_v<C, WCHAR>) {
            WCHAR *w = tt_u2w(s.c_str(), -1);
            if (!w) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            size_t n = tt_wcslen(w) + 1, nb = 0;
            if (!tt::checked_mul(n, sizeof(WCHAR), &nb) || nb > UINT32_MAX) { free(w); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            C *p = (C *)wts_alloc(nb, WtsAllocKind::Generic);
            if (!p) { free(w); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(p, w, nb);
            free(w);
            *out = p; *bytes = (DWORD)nb; return TRUE;
        } else {
            char *a = tt_u2a(s.c_str(), -1, tt_acp);
            if (!a) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            size_t nb = strlen(a) + 1;
            if (nb > UINT32_MAX) { free(a); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            C *p = (C *)wts_alloc(nb, WtsAllocKind::Generic);
            if (!p) { free(a); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            memcpy(p, a, nb);
            free(a);
            *out = p; *bytes = (DWORD)nb; return TRUE;
        }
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
    std::string ustr;
    bool oom = false;
    if (!wts_peek_guest_utf8(user, ustr, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return FALSE; }
    if (ustr.empty()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (srv) {
        std::string sstr;
        if (!wts_peek_guest_utf8(srv, sstr, &oom)) { tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS); return FALSE; }
        if (!wts_is_local_host(sstr)) { tt_set_last_error(ERR_RPC_SERVER_UNAVAILABLE_); return FALSE; }
    }
    auto read_dw = [&](DWORD *v) -> bool {
        if (len < sizeof(DWORD) || !tt_mem_readable(buf, sizeof(DWORD))) return false;
        return tt_probe_peek_copy(v, buf, sizeof(DWORD));
    };
    /* Per MSDN, DataLength is TCHAR count (WCHARs for W, CHARs for A) for string classes */
    DWORD read_err = ERROR_INVALID_PARAMETER;
    auto read_str = [&](std::string *s) -> bool {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)len, sizeof(C), &bytes)) return false;
        if (bytes && !tt_mem_readable(buf, bytes)) return false;
        if constexpr (std::is_same_v<C, WCHAR>) {
            std::u16string w;
            if (!tt::try_str_reset_resize(w, (size_t)len)) { read_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (bytes && !tt_probe_peek_copy(w.data(), buf, bytes)) { read_err = ERROR_NOACCESS; return false; }
            size_t z = w.find(u'\0');
            if (z != std::u16string::npos) w.resize(z);
            char *u = tt_w2u((const WCHAR *)w.c_str(), -1);
            if (!u) { read_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            size_t ulen = strlen(u);
            if (!tt::try_str_reset_resize(*s, ulen)) { free(u); read_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (ulen) memcpy(s->data(), u, ulen);
            free(u);
        } else {
            std::string t;
            if (!tt::try_str_reset_resize(t, (size_t)len)) { read_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (bytes && !tt_probe_peek_copy(t.data(), buf, bytes)) { read_err = ERROR_NOACCESS; return false; }
            size_t z = t.find('\0');
            if (z != std::string::npos) t.resize(z);
            char *u = tt_a2u(t.c_str(), -1, tt_acp);
            if (!u) { read_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            size_t ulen = strlen(u);
            if (!tt::try_str_reset_resize(*s, ulen)) { free(u); read_err = ERROR_NOT_ENOUGH_MEMORY; return false; }
            if (ulen) memcpy(s->data(), u, ulen);
            free(u);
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
        tt_set_last_error(is_str_cls ? read_err : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string ukey;
    if (!tt::try_str_reserve(ukey, ustr.size())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    ukey = ustr;
    for (char &c : ukey) c = (char)tolower((unsigned char)c);
    tt::SysvScopedLock l(wts_srv_lock);
    auto uit = wts_user_cfgs.find(ukey);
    if (uit == wts_user_cfgs.end()) {
        if (!tt::try_hash_insert_probe(wts_user_cfgs, ukey.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        uit = wts_user_cfgs.emplace(std::move(ukey), WtsUserCfg{}).first;
    }
    WtsUserCfg &cfg = uit->second;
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
 * WTSVirtualChannelOpen/OpenEx fail with ERROR_INVALID_FUNCTION as on Windows (recorded, CONST-47); Close/Read/Write/Purge/Query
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
    size_t n = 0;
    if (!name || !tt_safe_strnlen(name, 1, 16, &n) || n == 0 || n > 7) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!wts_is_valid_server(srv)) { tt_set_last_error(ERROR_INVALID_HANDLE); return nullptr; }
    tt_set_last_error(wts_is_valid_session(session) ? ERROR_INVALID_FUNCTION : ERROR_FILE_NOT_FOUND);
    return nullptr;
}
static WINAPI HANDLE tt_WTSVirtualChannelOpenEx(DWORD session, const char *name, DWORD flags)
{
    (void)flags;
    size_t n = 0;
    if (!name || !tt_safe_strnlen(name, 1, 256, &n) || n == 0 || n >= 256) { tt_set_last_error(ERROR_INVALID_PARAMETER); return nullptr; }
    if (!wts_is_valid_session(session)) { tt_set_last_error(ERR_CTX_WINSTATION_NOT_FOUND_); return nullptr; }
    tt_set_last_error(ERROR_INVALID_FUNCTION);
    return nullptr;
}
static WINAPI BOOL tt_WTSVirtualChannelClose(HANDLE ch)
{
    if (!ch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::SysvScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    g_wts_vchans.erase(it);
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelRead(HANDLE ch, ULONG timeout, char *buf, ULONG sz, ULONG *read)
{
    (void)timeout;
    if (read && tt_mem_writable(read, sizeof *read)) (void)tt_poke(read, (ULONG)0);
    if (!ch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((sz && (!buf || !tt_mem_writable(buf, sz))) || !read || !tt_mem_writable(read, sizeof *read)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::vector<uint8_t> tmp;
    ULONG n = 0;
    {
        tt::SysvScopedLock lk(g_wts_vc_lock);
        auto it = g_wts_vchans.find((ULONG_PTR)ch);
        if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        n = (ULONG)std::min<size_t>(sz, it->second.in_buf.size());
        if (n) {
            if (n == it->second.in_buf.size()) {
                tmp.swap(it->second.in_buf);
            } else {
                if (!tt::can_alloc_hw((size_t)n) || !tt::try_vec_grow(tmp, (size_t)n)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                tmp.assign(it->second.in_buf.begin(), it->second.in_buf.begin() + n);
                it->second.in_buf.erase(it->second.in_buf.begin(), it->second.in_buf.begin() + n);
            }
        }
    }
    if (n && !tt_poke_copy(buf, tmp.data(), n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!tt_poke(read, n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelWrite(HANDLE ch, char *buf, ULONG len, ULONG *written)
{
    if (written && tt_mem_writable(written, sizeof *written)) (void)tt_poke(written, (ULONG)0);
    if (!ch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if ((len && (!buf || !tt_mem_readable(buf, len))) || !written || !tt_mem_writable(written, sizeof *written)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    {
        tt::SysvScopedLock lk(g_wts_vc_lock);
        if (g_wts_vchans.find((ULONG_PTR)ch) == g_wts_vchans.end()) {
            tt_set_last_error(ERROR_INVALID_HANDLE);
            return FALSE;
        }
    }
    std::vector<uint8_t> tmp;
    if (len) {
        if (!tt::can_alloc_hw((size_t)len) || !tt::try_vec_grow(tmp, (size_t)len)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        tmp.resize((size_t)len);
        if (!tt_peek_copy(tmp.data(), buf, (size_t)len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    }
    {
        tt::SysvScopedLock lk(g_wts_vc_lock);
        auto it = g_wts_vchans.find((ULONG_PTR)ch);
        if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (len) {
            if (it->second.out_buf.empty()) {
                it->second.out_buf.swap(tmp);
            } else {
                size_t total = 0;
                if (!tt::checked_add(it->second.out_buf.size(), (size_t)len, &total) ||
                    !tt::can_alloc_hw(total) || !tt::try_vec_grow(it->second.out_buf, total)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                it->second.out_buf.insert(it->second.out_buf.end(), tmp.begin(), tmp.end());
            }
        }
    }
    if (!tt_poke(written, len)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelPurgeInput(HANDLE ch)
{
    if (!ch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    it->second.in_buf.clear();
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelPurgeOutput(HANDLE ch)
{
    if (!ch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt::ScopedLock lk(g_wts_vc_lock);
    auto it = g_wts_vchans.find((ULONG_PTR)ch);
    if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    it->second.out_buf.clear();
    return TRUE;
}
static WINAPI BOOL tt_WTSVirtualChannelQuery(HANDLE ch, DWORD cls, void **buf, DWORD *bytes)
{
    if (buf && tt_mem_writable(buf, sizeof *buf)) (void)tt_poke(buf, (void *)nullptr);
    if (bytes && tt_mem_writable(bytes, sizeof *bytes)) (void)tt_poke(bytes, (DWORD)0);
    if (!ch) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ch == INVALID_HANDLE_VALUE) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!buf || !bytes || !tt_mem_writable(buf, sizeof *buf) || !tt_mem_writable(bytes, sizeof *bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE;
    }
    std::vector<uint8_t> payload;
    {
        tt::SysvScopedLock lk(g_wts_vc_lock);
        auto it = g_wts_vchans.find((ULONG_PTR)ch);
        if (it == g_wts_vchans.end()) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
        if (cls == 0u /* WTSVirtualClientData */) {
            if (!it->second.in_buf.empty()) {
                size_t need = it->second.in_buf.size();
                if (!tt::can_alloc_hw(need) || !tt::try_vec_grow(payload, need)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                payload.assign(it->second.in_buf.begin(), it->second.in_buf.end());
            } else {
                size_t need = it->second.name.size() + 1;
                if (!tt::try_vec_grow(payload, need)) {
                    tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                    return FALSE;
                }
                payload.assign(it->second.name.begin(), it->second.name.end());
                payload.push_back(0);
            }
        } else if (cls == 1u /* WTSVirtualFileHandle */) {
            HANDLE fh = ch;
            if (!tt::try_vec_grow(payload, sizeof(HANDLE))) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            payload.resize(sizeof(HANDLE));
            memcpy(payload.data(), &fh, sizeof(HANDLE));
        } else {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }
    void *out = wts_alloc(payload.size(), WtsAllocKind::Generic);
    if (!out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!payload.empty()) memcpy(out, payload.data(), payload.size());
    if (!tt_poke(buf, out) || !tt_poke(bytes, (DWORD)payload.size())) {
        (void)tt_poke(buf, (void *)nullptr);
        (void)wts_free_tracked(out, false, WtsAllocKind::Generic);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}
/* the primary token of the session's user: the console session's is this user's (Titania's services run as
 * the user); session 0 has no user. Windows lets only callers with SeTcbPrivilege (LocalSystem: services) have it,
 * and launchers use the call to find out whether they run as a service: here a session-0 process (one the SCM
 * started, TITANIA_SERVICE, or its CreateProcess child). The token is the console session's (TokenSessionId). With TITANIA_UAC=1 the user's token is the filtered one (the linked token of
 * an elevated caller), as a logged-on administrator's under UAC. */
static WINAPI BOOL tt_WTSQueryUserToken(ULONG session, HANDLE *out)
{
    if (!out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_session0) {
        if (tt_mem_writable(out, sizeof *out)) { HANDLE z = nullptr; tt_poke_copy(out, &z, sizeof z); }
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return FALSE;
    }
    HANDLE z = nullptr;
    if (!tt_poke_copy(out, &z, sizeof z)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (session == 0) { tt_set_last_error(1008 /* ERROR_NO_TOKEN */); return FALSE; }
    if (session != 1) { tt_set_last_error(ERROR_FILE_NOT_FOUND); return FALSE; }
    typedef BOOL (WINAPI *opt_t)(HANDLE, DWORD, HANDLE *);
    typedef BOOL (WINAPI *dup_t)(HANDLE, DWORD, void *, int, int, HANDLE *);
    typedef BOOL (WINAPI *info_t)(HANDLE, int, void *, DWORD, DWORD *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    close_t close = (close_t)TT_CACHED_FN("kernel32", "CloseHandle");
    info_t info = (info_t)TT_CACHED_FN("advapi32", "GetTokenInformation");
    HANDLE tok = nullptr;
    if (!((opt_t)TT_CACHED_FN("advapi32", "OpenProcessToken"))((HANDLE)(intptr_t)-1, 0x2 | 0x8 /* TOKEN_DUPLICATE | TOKEN_QUERY */, &tok)) return FALSE;
    HANDLE dup = nullptr;
    BOOL ok = ((dup_t)TT_CACHED_FN("advapi32", "DuplicateTokenEx"))(tok, 0xF01FF /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, &dup);
    close(tok);
    if (!ok) return FALSE;
    extern void tt_token_of_user(HANDLE h);
    tt_token_of_user(dup);
    const char *u = getenv("TITANIA_UAC");
    DWORD elevated = 0, got = 0;
    if (u && *u && strcmp(u, "0") && info(dup, 20 /* TokenElevation */, &elevated, sizeof elevated, &got) && elevated) {
        HANDLE linked = nullptr;
        if (info(dup, 19 /* TokenLinkedToken */, &linked, sizeof linked, &got) && linked) {
            HANDLE ldup = nullptr;
            if (((dup_t)TT_CACHED_FN("advapi32", "DuplicateTokenEx"))(linked, 0xF01FF /* TOKEN_ALL_ACCESS */, nullptr, 2 /* SecurityImpersonation */, 1 /* TokenPrimary */, &ldup)) {
                close(dup);
                dup = ldup;
            }
            close(linked);
        }
    }
    DWORD console = 1;   /* the token is the console session's: CreateProcessAsUser with it starts a session-1 program */
    if (!((BOOL (WINAPI *)(HANDLE, int, void *, DWORD))TT_CACHED_FN("advapi32", "SetTokenInformation"))(dup, 12 /* TokenSessionId */, &console, sizeof console)) {
        DWORD e = tt_get_last_error(); close(dup); tt_set_last_error(e); return FALSE;
    }
    if (!tt_poke_copy(out, &dup, sizeof dup)) {
        close(dup);
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}

/* Power management (powrprof.dll + ntdll!NtPowerInformation) lives in src/powrprof.cpp */

/* ------------------------------------------------------------------ handles and time */

static WINAPI BOOL tt_CompareObjectHandles(HANDLE a, HANDLE b)
{
    typedef NTSTATUS (WINAPI *cmp_t)(HANDLE, HANDLE);
    static void *slot;
    cmp_t cmp = (cmp_t)tt_cached_builtin(&slot, "ntdll", "NtCompareObjects");
    NTSTATUS st = cmp ? cmp(a, b) : (NTSTATUS)0xC0000008;
    if (st == 0) return TRUE;
    tt_set_last_nt_error(st);
    return FALSE;
}
/* the interrupt time now (QueryInterruptTime reads it at the page's last tick): with the time spent suspended,
 * derived from the same CLOCK_BOOTTIME / invariant-TSC clock as GetTickCount and KUSER_SHARED_DATA InterruptTime
 * so QueryInterruptTimePrecise() >= QueryInterruptTime() always holds; the unbiased one leaves suspended time out. */
static WINAPI void tt_QueryInterruptTimePrecise(ULONGLONG *t)
{
    if (t) *t = tt_interrupt_time_precise_100ns();
}
static WINAPI void tt_QueryUnbiasedInterruptTimePrecise(ULONGLONG *t)
{
    if (t) *t = tt_unbiased_interrupt_time_precise_100ns();
}

/* ------------------------------------------------------------------ HSTRING
 * A string is Windows' header { flags, length, two reserved words, buffer } and a reference count,
 * followed by its characters; a reference string (WindowsCreateStringReference) is only the header,
 * inside the caller's HSTRING_HEADER, and points at the caller's buffer. The layout is Windows': code
 * that fills an HSTRING_HEADER itself and passes it as a reference string (Microsoft's GameInput
 * service, through its OneSettings client) puts the buffer pointer at offset 16. */

extern WINAPI void *tt_heap_alloc_ms(size_t n, bool zero);
extern WINAPI void tt_heap_free_ms(void *p);
#define TT_HSTR_NOSP __attribute__((no_stack_protector))

namespace {
struct hstr_hdr { uint32_t flags; uint32_t len; uint32_t reserved[2]; const WCHAR *buf; };
struct hstr { uint32_t flags; uint32_t len; uint32_t reserved[2]; const WCHAR *buf; int refs; };   /* flags: 1 = reference */
static_assert(offsetof(hstr, buf) == 16 && offsetof(hstr, refs) == (TT_64 ? 24 : 20), "Windows' header: the buffer at 16, the count after the header");
static_assert(sizeof(hstr_hdr) == offsetof(hstr, refs), "HSTRING_HEADER layout");
const WCHAR empty_w[1] = { 0 };
}
static inline __attribute__((always_inline)) bool hstr_range_ok(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    return a + n - 1 >= a;
}
static WINAPI __attribute__((noinline, cold)) TT_HSTR_NOSP bool hstr_probe_read_slow(const void *p, size_t n)
{
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (last < a) return false;
    for (;;) {
        uint8_t b;
        if (!tt_peek_u8((const void *)a, &b)) return false;
        if ((a | 4095u) >= last) return true;
        a = (a | 4095u) + 1;
    }
}
static inline __attribute__((always_inline)) bool hstr_probe_read(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p, last = a + n - 1;
    if (__builtin_expect(last < a, 0)) return false;
    if (__builtin_expect((a ^ last) >= 4096u, 0)) return hstr_probe_read_slow(p, n);
    uint8_t b;
    return tt_peek_u8(p, &b);
}
static inline __attribute__((always_inline)) bool hstr_touch_hdr(void *header)
{
    if (!hstr_range_ok(header, sizeof(hstr_hdr)) || !tt_touch_write_byte(header)) return false;
    uintptr_t a = (uintptr_t)header, last = a + sizeof(hstr_hdr) - 1;
    if (__builtin_expect((a ^ last) >= 4096u, 0))
        return tt_touch_write_byte((void *)last);
    return true;
}
static inline __attribute__((always_inline)) bool hstr_read_hdr(const hstr *h, uint32_t *flags, uint32_t *len, const WCHAR **buf)
{
    void *p = nullptr;
    if (!hstr_range_ok(h, sizeof(hstr_hdr)) ||
        !tt_peek_u32(&h->flags, flags) || !tt_peek_u32(&h->len, len) || !tt_peek_ptr(&h->buf, &p))
        return false;
    *buf = (const WCHAR *)p;
    return true;
}
static inline __attribute__((always_inline)) bool hstr_inc_refs(int *p)
{
    __asm__ goto("1: lock addl $1, (%0)\n"
                 ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
                 : : "r"(p) : "cc", "memory" : fault);
    return true;
fault:
    return false;
}
static WINAPI __attribute__((noinline)) TT_HSTR_NOSP HRESULT make_hstring(const WCHAR *s, uint32_t n, hstr **out)
{
    if (!out || !hstr_range_ok(out, sizeof *out)) return (HRESULT)0x80004003;   /* E_POINTER */
    if (n > 0x7FFFFFF0u / sizeof(WCHAR)) return (HRESULT)0x8007000E;
    size_t nbytes = (size_t)n * sizeof(WCHAR);
    if (n && !hstr_probe_read(s, nbytes)) return (HRESULT)0x80004003;
    hstr *h = (hstr *)tt_heap_alloc_ms(offsetof(hstr, refs) + sizeof(int) + ((size_t)n + 1) * sizeof(WCHAR), false);   /* the process heap, as Windows */
    if (!h) return (HRESULT)0x8007000E;
    WCHAR *d = (WCHAR *)((char *)h + offsetof(hstr, refs) + sizeof(int));
    if (n && !tt_peek_copy(d, s, nbytes)) {
        tt_heap_free_ms(h);
        return (HRESULT)0x80004003;
    }
    d[n] = 0;
    h->flags = 0; h->len = n; h->reserved[0] = h->reserved[1] = 0; h->buf = d; h->refs = 1;
    if (!tt_poke(out, h)) {
        tt_heap_free_ms(h);
        return (HRESULT)0x80004003;
    }
    return 0;
}
static WINAPI TT_HSTR_NOSP HRESULT tt_WindowsCreateString(const WCHAR *s, uint32_t n, hstr **out)
{
    /* Windows (Wine's tests): no out is E_INVALIDARG, no characters for a length E_POINTER (both were the
     * 16-bit E_INVALIDARG 0x80000003) */
    if (!out) return (HRESULT)0x80070057;
    hstr *nil = nullptr;
    if (!hstr_range_ok(out, sizeof *out) || !tt_poke(out, nil)) return (HRESULT)0x80004003;
    if (!s && n) return (HRESULT)0x80004003;
    if (!n) return 0;   /* the empty string is NULL */
    return make_hstring(s, n, out);
}
static WINAPI TT_HSTR_NOSP HRESULT tt_WindowsCreateStringReference(const WCHAR *s, uint32_t n, void *header, hstr **out)
{
    if (!out || !header) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    hstr *nil = nullptr;
    if (!hstr_range_ok(out, sizeof *out) || !tt_poke(out, nil) || !hstr_touch_hdr(header))
        return (HRESULT)0x80004003;                    /* E_POINTER */
    if (!s && n) return (HRESULT)0x80004003;           /* E_POINTER */
    if (s) {
        if (n > 0x7FFFFFF0u / sizeof(WCHAR)) return (HRESULT)0x8007000E;
        if (!hstr_range_ok(s, ((size_t)n + 1) * sizeof(WCHAR))) return (HRESULT)0x80004003;
        WCHAR term = 0;
        if (!tt_peek_u16(s + n, &term)) return (HRESULT)0x80004003;
        if (__builtin_expect((((uintptr_t)s ^ (uintptr_t)(s + n)) >= 4096u), 0) &&
            !hstr_probe_read_slow(s, (size_t)n * sizeof(WCHAR)))
            return (HRESULT)0x80004003;
        if (term) return (HRESULT)0x80000017;          /* E_STRING_NOT_NULL_TERMINATED, also for length 0 */
    }
    if (!n) return 0;
    hstr_hdr *hd = (hstr_hdr *)header;   /* only the header: refs would be past HSTRING_HEADER on x64 */
    if (!tt_poke(&hd->flags, 1u) || !tt_poke(&hd->len, n) ||
        !tt_poke(&hd->reserved[0], 0u) || !tt_poke(&hd->reserved[1], 0u) ||
        !tt_poke(&hd->buf, s))
        return (HRESULT)0x80004003;
    hstr *h = (hstr *)header;
    if (!tt_poke(out, h)) return (HRESULT)0x80004003;
    return 0;
}
static WINAPI TT_HSTR_NOSP HRESULT tt_WindowsDeleteString(hstr *h)
{
    if (h && !(h->flags & 1) && __atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL) == 0) tt_heap_free_ms(h);
    return 0;
}
static WINAPI TT_HSTR_NOSP HRESULT tt_WindowsDuplicateString(hstr *h, hstr **out)
{
    if (!out) return (HRESULT)0x80070057;
    hstr *nil = nullptr;
    if (!hstr_range_ok(out, sizeof *out) || !tt_poke(out, nil)) return (HRESULT)0x80004003;
    if (!h) return 0;
    uint32_t flags = 0, len = 0;
    const WCHAR *buf = nullptr;
    if (!hstr_read_hdr(h, &flags, &len, &buf)) return (HRESULT)0x80004003;
    if (flags & 1) return make_hstring(buf, len, out);   /* a reference becomes a real copy */
    if (!hstr_range_ok(&h->refs, sizeof h->refs) || !hstr_inc_refs(&h->refs)) return (HRESULT)0x80004003;
    if (!tt_poke(out, h)) {
        __atomic_sub_fetch(&h->refs, 1, __ATOMIC_ACQ_REL);
        return (HRESULT)0x80004003;
    }
    return 0;
}
static WINAPI const WCHAR *tt_WindowsGetStringRawBuffer(hstr *h, uint32_t *len)
{
    if (len) *len = h ? h->len : 0;
    return h ? h->buf : empty_w;
}
static WINAPI uint32_t tt_WindowsGetStringLen(hstr *h) { return h ? h->len : 0; }
static WINAPI BOOL tt_WindowsIsStringEmpty(hstr *h) { return !h || !h->len; }
static WINAPI TT_HSTR_NOSP HRESULT tt_WindowsCompareStringOrdinal(hstr *a, hstr *b, int32_t *r)
{
    if (!r) return (HRESULT)0x80070057;
    if (!hstr_range_ok(r, sizeof *r)) return (HRESULT)0x80004003;
    uint32_t fa = 0, fb = 0, la = 0, lb = 0;
    const WCHAR *pa = empty_w, *pb = empty_w;
    if (a && !hstr_read_hdr(a, &fa, &la, &pa)) return (HRESULT)0x80004003;
    if (b && !hstr_read_hdr(b, &fb, &lb, &pb)) return (HRESULT)0x80004003;
    if (la && ((uint64_t)la > SIZE_MAX / sizeof(WCHAR) || !hstr_probe_read(pa, (size_t)la * sizeof(WCHAR))))
        return (HRESULT)0x80004003;
    if (lb && ((uint64_t)lb > SIZE_MAX / sizeof(WCHAR) || !hstr_probe_read(pb, (size_t)lb * sizeof(WCHAR))))
        return (HRESULT)0x80004003;
    int32_t c = 0;
    if (pa != pb) {
        uint32_t common = la < lb ? la : lb;
        for (uint32_t i = 0; i < common; i++) {
            uint16_t wa = 0, wb = 0;
            if (!tt_peek_u16(pa + i, &wa) || !tt_peek_u16(pb + i, &wb))
                return (HRESULT)0x80004003;
            if (wa != wb) { c = wa < wb ? -1 : 1; break; }
        }
    }
    if (!c) c = la < lb ? -1 : la > lb ? 1 : 0;
    if (!tt_poke(r, c)) return (HRESULT)0x80004003;
    return 0;
}
static WINAPI TT_HSTR_NOSP HRESULT tt_WindowsConcatString(hstr *a, hstr *b, hstr **out)
{
    if (!out) return (HRESULT)0x80070057;
    hstr *nil = nullptr;
    if (!hstr_range_ok(out, sizeof *out) || !tt_poke(out, nil)) return (HRESULT)0x80004003;
    uint32_t fa = 0, fb = 0, la = 0, lb = 0;
    const WCHAR *pa = nullptr, *pb = nullptr;
    if (a && !hstr_read_hdr(a, &fa, &la, &pa)) return (HRESULT)0x80004003;
    if (b && !hstr_read_hdr(b, &fb, &lb, &pb)) return (HRESULT)0x80004003;
    if (!la || !lb) return tt_WindowsDuplicateString(la ? a : lb ? b : nullptr, out);   /* one side empty: the other string itself, as Windows */
    uint64_t total = (uint64_t)la + lb;
    if (total > 0x7FFFFFF0u / sizeof(WCHAR)) return (HRESULT)0x8007000E;
    size_t ba = (size_t)la * sizeof(WCHAR), bb = (size_t)lb * sizeof(WCHAR);
    if (!hstr_probe_read(pa, ba) || !hstr_probe_read(pb, bb))
        return (HRESULT)0x80004003;   /* E_POINTER */
    hstr *h = (hstr *)tt_heap_alloc_ms(offsetof(hstr, refs) + sizeof(int) + ((size_t)total + 1) * sizeof(WCHAR), false);
    if (!h) return (HRESULT)0x8007000E;
    WCHAR *d = (WCHAR *)((char *)h + offsetof(hstr, refs) + sizeof(int));
    if (!tt_peek_copy(d, pa, ba) || !tt_peek_copy(d + la, pb, bb)) {
        tt_heap_free_ms(h);
        return (HRESULT)0x80004003;
    }
    d[total] = 0;
    h->flags = 0; h->len = (uint32_t)total; h->reserved[0] = h->reserved[1] = 0; h->buf = d; h->refs = 1;
    if (!tt_poke(out, h)) {
        tt_heap_free_ms(h);
        return (HRESULT)0x80004003;
    }
    return 0;
}

/* Windows Error Reporting restart registration: nothing restarts programs here, but the registration
 * is kept and reported back like on Windows (GetApplicationRestartSettings) */
static pthread_mutex_t restart_lock = PTHREAD_MUTEX_INITIALIZER;
static bool restart_registered;
static std::vector<WCHAR> restart_cmd;   /* with the terminator */
static DWORD restart_flags;
static WINAPI HRESULT tt_RegisterApplicationRestart(const WCHAR *cmd, DWORD flags)
{
    std::vector<WCHAR> local_cmd;
    if (cmd) {
        size_t n = 0;
        if (!tt_safe_wcsnlen(cmd, 1024, &n)) return (HRESULT)0x80004003;   /* E_POINTER */
        if (n >= 1024 /* RESTART_MAX_CMD_LINE */) return (HRESULT)0x80070057;   /* E_INVALIDARG */
        if (!tt::try_vec_grow(local_cmd, n + 1u)) return (HRESULT)0x8007000E;   /* E_OUTOFMEMORY */
        local_cmd.resize(n + 1, 0);
        if (n && !tt_peek_copy(local_cmd.data(), cmd, n * sizeof(WCHAR))) return (HRESULT)0x80004003;
    } else {
        if (!tt::try_vec_grow(local_cmd, local_cmd.size() + 1u)) return (HRESULT)0x8007000E;   /* E_OUTOFMEMORY */
        local_cmd.push_back(0);
    }
    if (flags & ~0xFu) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    {
        tt::SysvScopedLock l(restart_lock);
        restart_cmd = std::move(local_cmd);
        restart_flags = flags;
        restart_registered = true;
    }
    return 0;
}
static WINAPI HRESULT tt_UnregisterApplicationRestart(void)
{
    tt::ScopedLock l(restart_lock);
    restart_registered = false;
    restart_cmd.clear();
    return 0;
}
[[gnu::noinline]] static HRESULT get_app_restart_settings_impl(HANDLE process, WCHAR *cmd, DWORD *size, DWORD *flags)
{
    if (!tt_mem_writable(size, sizeof *size) || (flags && !tt_mem_writable(flags, sizeof *flags)))
        return (HRESULT)0x800703E6;   /* HRESULT_FROM_WIN32(ERROR_NOACCESS) */
    extern DWORD tt_spawn_pid(HANDLE h);
    typedef DWORD (WINAPI *gcpi_t)(void);
    static void *gcpi_slot;
    DWORD pid = process == (HANDLE)(LONG_PTR)-1 ? tt_self_pid() : tt_spawn_pid(process);   /* (PROCESS_VM_READ is enough: not GetProcessId) */
    if (!pid) return (HRESULT)0x80070006;    /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    if (tt_win_id(pid) != ((gcpi_t)tt_cached_builtin(&gcpi_slot, "kernel32", "GetCurrentProcessId"))())
        return (HRESULT)0x80070490;          /* another process's registration: not visible here (ERROR_NOT_FOUND) */
    DWORD avail = 0;
    memcpy(&avail, size, sizeof avail);
    bool reg = false, oom = false;
    std::vector<WCHAR> cmd_copy;
    DWORD flags_copy = 0;
    {
        tt::SysvScopedLock l(restart_lock);
        reg = restart_registered;
        if (reg) {
            if (!restart_cmd.empty() && !tt::try_vec_grow(cmd_copy, restart_cmd.size())) oom = true;
            else {
                cmd_copy.assign(restart_cmd.begin(), restart_cmd.end());
                flags_copy = restart_flags;
            }
        }
    }
    if (oom) return (HRESULT)0x8007000E;   /* E_OUTOFMEMORY */
    HRESULT hr = 0;
    if (!reg) hr = (HRESULT)0x80070490;   /* HRESULT_FROM_WIN32(ERROR_NOT_FOUND) */
    else {
        DWORD need = (DWORD)cmd_copy.size();
        if (cmd && avail < need) hr = (HRESULT)0x8007007A;   /* HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) */
        else if (cmd) {
            if (!tt_mem_writable(cmd, (size_t)need * sizeof(WCHAR))) hr = (HRESULT)0x800703E6;
            else memcpy(cmd, cmd_copy.data(), (size_t)need * sizeof(WCHAR));
        }
        if (hr != (HRESULT)0x800703E6) {
            memcpy(size, &need, sizeof need);
            if (flags) memcpy(flags, &flags_copy, sizeof flags_copy);
        }
    }
    return hr;
}
static WINAPI HRESULT tt_GetApplicationRestartSettings(HANDLE process, WCHAR *cmd, DWORD *size, DWORD *flags)
{
    if (!process || !size) return (HRESULT)0x80070057;   /* E_INVALIDARG */
    return get_app_restart_settings_impl(process, cmd, size, flags);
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
    memset(cb, 0, sizeof *cb);
    if (param) memset(param, 0, sizeof *param);
    extern DWORD tt_spawn_pid(HANDLE h);
    typedef DWORD (WINAPI *gcpi_t)(void);
    static void *gcpi_slot;
    DWORD pid = process == (HANDLE)(LONG_PTR)-1 ? tt_self_pid() : tt_spawn_pid(process);   /* (PROCESS_VM_READ is enough: not GetProcessId) */
    if (!pid) return (HRESULT)0x80070006;    /* HRESULT_FROM_WIN32(ERROR_INVALID_HANDLE) */
    if (tt_win_id(pid) != ((gcpi_t)tt_cached_builtin(&gcpi_slot, "kernel32", "GetCurrentProcessId"))())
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

static WINAPI BOOL tt_WTSIsChildSessionsEnabled(BOOL *enabled)
{
    if (!enabled || !tt_mem_writable(enabled, sizeof(*enabled))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool en = false;
    { tt::SysvScopedLock l(wts_srv_lock); en = wts_child_sessions_enabled; }
    BOOL v = en ? TRUE : FALSE;
    if (!tt_poke_copy(enabled, &v, sizeof v)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_WTSGetChildSessionId(ULONG *sid)
{
    if (!sid || !tt_mem_writable(sid, sizeof(*sid))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    bool en = false;
    { tt::ScopedLock l(wts_srv_lock); en = wts_child_sessions_enabled; }
    if (!en) { *sid = 0xFFFFFFFFu; tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return FALSE; }
    *sid = 1u;
    return TRUE;
}
static WINAPI BOOL tt_WTSActiveSessionExists(BOOL *active)
{
    if (!active || !tt_mem_writable(active, sizeof(*active))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *active = TRUE;
    return TRUE;
}
static WINAPI BOOL tt_IsInteractiveUserSession(ULONG sid)
{
    return (sid == 1u) ? TRUE : FALSE;
}
static WINAPI BOOL tt_QueryActiveSession(ULONG *sid)
{
    if (!sid || !tt_mem_writable(sid, sizeof(*sid))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *sid = 1u;
    return TRUE;
}
static WINAPI BOOL tt_QueryUserToken(ULONG sid, HANDLE *tok) { return tt_WTSQueryUserToken(sid, tok); }
static WINAPI BOOL tt_RegisterUsertokenForNoWinlogon(HANDLE tok)
{
    if (!tok) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    tt_set_last_error(ERROR_ACCESS_DENIED);
    return FALSE;
}
static WINAPI BOOL tt_WTSEnumerateListenersW(HANDLE srv, void *res, DWORD res2, void *out, DWORD *count)
{
    (void)srv; (void)res; (void)res2; (void)out;
    if (!count || !tt_mem_writable(count, sizeof(*count))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *count = 0;
    return TRUE;
}
static WINAPI BOOL tt_WTSEnumerateListenersA(HANDLE srv, void *res, DWORD res2, void *out, DWORD *count)
{ return tt_WTSEnumerateListenersW(srv, res, res2, out, count); }
static WINAPI BOOL tt_WTSCreateListenerW(HANDLE srv, void *r1, DWORD r2, const WCHAR *name, void *cfg, DWORD fl)
{
    (void)srv; (void)r1; (void)r2; (void)fl;
    if (!name || !cfg) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSCreateListenerA(HANDLE srv, void *r1, DWORD r2, const char *name, void *cfg, DWORD fl)
{
    (void)srv; (void)r1; (void)r2; (void)fl;
    if (!name || !cfg) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSQueryListenerConfigW(HANDLE srv, void *r1, DWORD r2, const WCHAR *name, void *cfg)
{
    (void)srv; (void)r1; (void)r2;
    if (!name || !cfg) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_WTSQueryListenerConfigA(HANDLE srv, void *r1, DWORD r2, const char *name, void *cfg)
{
    (void)srv; (void)r1; (void)r2;
    if (!name || !cfg) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_WTSGetListenerSecurityW(HANDLE srv, void *r1, DWORD r2, const WCHAR *name, DWORD si, void *sd, DWORD len, DWORD *need)
{
    (void)srv; (void)r1; (void)r2; (void)si; (void)sd; (void)len;
    if (need && tt_mem_writable(need, sizeof(*need))) *need = 0;
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_WTSGetListenerSecurityA(HANDLE srv, void *r1, DWORD r2, const char *name, DWORD si, void *sd, DWORD len, DWORD *need)
{
    (void)srv; (void)r1; (void)r2; (void)si; (void)sd; (void)len;
    if (need && tt_mem_writable(need, sizeof(*need))) *need = 0;
    if (!name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_WTSSetListenerSecurityW(HANDLE srv, void *r1, DWORD r2, const WCHAR *name, DWORD si, void *sd)
{
    (void)srv; (void)r1; (void)r2; (void)si;
    if (!name || !sd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI BOOL tt_WTSSetListenerSecurityA(HANDLE srv, void *r1, DWORD r2, const char *name, DWORD si, void *sd)
{
    (void)srv; (void)r1; (void)r2; (void)si;
    if (!name || !sd) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}
static WINAPI HRESULT tt_WTSSetRenderHint(uint64_t *hint_id, HWND owner, DWORD type, DWORD cb, BYTE *data)
{
    (void)owner; (void)type; (void)cb; (void)data;
    if (!hint_id || !tt_mem_writable(hint_id, sizeof(*hint_id))) return (HRESULT)0x80070057u /* E_INVALIDARG */;
    if (!*hint_id) { static uint64_t next_hint = 1; *hint_id = __atomic_fetch_add(&next_hint, 1, __ATOMIC_RELAXED); }
    return 0 /* S_OK */;
}
static WINAPI HANDLE tt_WTSCloudAuthOpen(const GUID *act)
{
    (void)act;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return nullptr;
}
static WINAPI void tt_WTSCloudAuthClose(HANDLE h) { (void)h; }
static WINAPI BOOL tt_WTSCloudAuthGetServerNonce(HANDLE h, WCHAR **nonce)
{
    (void)h;
    if (nonce && tt_mem_writable(nonce, sizeof(*nonce))) *nonce = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSCloudAuthConvertAssertionToSerializedUserCredential(
    HANDLE h, const char *assertion, ULONG assertion_len, const WCHAR *resource_id, void **out_cred)
{
    (void)h; (void)assertion; (void)assertion_len; (void)resource_id;
    if (out_cred && tt_mem_writable(out_cred, sizeof(*out_cred))) *out_cred = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSCloudAuthDuplicateSerializedUserCredential(const void *in_cred, void **out_cred)
{
    (void)in_cred;
    if (out_cred && tt_mem_writable(out_cred, sizeof(*out_cred))) *out_cred = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
}
static WINAPI BOOL tt_WTSCloudAuthNetworkLogonWithSerializedCredential(HANDLE h, void *cred, HANDLE *out_token)
{
    (void)h; (void)cred;
    if (out_token && tt_mem_writable(out_token, sizeof(*out_token))) *out_token = nullptr;
    tt_set_last_error(ERROR_NOT_SUPPORTED);
    return FALSE;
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
    TT_X(CompareObjectHandles), TT_X(QueryInterruptTimePrecise), TT_X(QueryUnbiasedInterruptTimePrecise),
    TT_X(WindowsCreateString), TT_X(WindowsCreateStringReference), TT_X(WindowsDeleteString), TT_X(WindowsDuplicateString),
    TT_X(WindowsGetStringRawBuffer), TT_X(WindowsGetStringLen), TT_X(WindowsIsStringEmpty), TT_X(WindowsCompareStringOrdinal),
    TT_X(WindowsConcatString))   /* RoActivateInstance: src/winrt.cpp */

TT_EXPORTS("wtsapi32", wtsapi32_dll,
    TT_X(IsInteractiveUserSession), TT_X(QueryActiveSession), TT_X(QueryUserToken), TT_X(RegisterUsertokenForNoWinlogon),
    TT_X(WTSActiveSessionExists), TT_X(WTSCloseServer),
    TT_X(WTSCloudAuthClose), TT_X(WTSCloudAuthConvertAssertionToSerializedUserCredential),
    TT_X(WTSCloudAuthDuplicateSerializedUserCredential), TT_X(WTSCloudAuthGetServerNonce),
    TT_X(WTSCloudAuthNetworkLogonWithSerializedCredential), TT_X(WTSCloudAuthOpen),
    TT_X(WTSConnectSessionA), TT_X(WTSConnectSessionW),
    TT_X(WTSCreateListenerA), TT_X(WTSCreateListenerW),
    TT_X(WTSDisconnectSession), TT_X(WTSEnableChildSessions),
    TT_X(WTSEnumerateListenersA), TT_X(WTSEnumerateListenersW),
    TT_X(WTSEnumerateProcessesA), TT_X(WTSEnumerateProcessesExA), TT_X(WTSEnumerateProcessesExW), TT_X(WTSEnumerateProcessesW),
    TT_X(WTSEnumerateServersA), TT_X(WTSEnumerateServersW),
    TT_X(WTSEnumerateSessionsA), TT_X(WTSEnumerateSessionsExA), TT_X(WTSEnumerateSessionsExW), TT_X(WTSEnumerateSessionsW),
    TT_X(WTSFreeMemory), TT_X(WTSFreeMemoryExA), TT_X(WTSFreeMemoryExW),
    TT_X(WTSGetChildSessionId), TT_X(WTSGetListenerSecurityA), TT_X(WTSGetListenerSecurityW),
    TT_X(WTSIsChildSessionsEnabled), TT_X(WTSLogoffSession),
    TT_X(WTSOpenServerA), TT_X(WTSOpenServerExA), TT_X(WTSOpenServerExW), TT_X(WTSOpenServerW),
    TT_X(WTSQueryListenerConfigA), TT_X(WTSQueryListenerConfigW),
    TT_X(WTSQuerySessionInformationA), TT_X(WTSQuerySessionInformationW),
    TT_X(WTSQueryUserConfigA), TT_X(WTSQueryUserConfigW), TT_X(WTSQueryUserToken),
    TT_X(WTSRegisterSessionNotification), TT_X(WTSRegisterSessionNotificationEx),
    TT_X(WTSSendMessageA), TT_X(WTSSendMessageW),
    TT_X(WTSSetListenerSecurityA), TT_X(WTSSetListenerSecurityW), TT_X(WTSSetRenderHint),
    TT_X(WTSSetSessionInformationA), TT_X(WTSSetSessionInformationW),
    TT_X(WTSSetUserConfigA), TT_X(WTSSetUserConfigW),
    TT_X(WTSShutdownSystem), TT_X(WTSStartRemoteControlSessionA), TT_X(WTSStartRemoteControlSessionW),
    TT_X(WTSStopRemoteControlSession), TT_X(WTSTerminateProcess),
    TT_X(WTSUnRegisterSessionNotification), TT_X(WTSUnRegisterSessionNotificationEx),
    TT_X(WTSVirtualChannelClose), TT_X(WTSVirtualChannelOpen), TT_X(WTSVirtualChannelOpenEx),
    TT_X(WTSVirtualChannelPurgeInput), TT_X(WTSVirtualChannelPurgeOutput), TT_X(WTSVirtualChannelQuery),
    TT_X(WTSVirtualChannelRead), TT_X(WTSVirtualChannelWrite), TT_X(WTSWaitSystemEvent))
