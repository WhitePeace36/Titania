/*
 * advapi32_ext.cpp: extended advapi32 security, ACL/Trustee, Object ACE, Audit, LSA,
 * Trusted Domain, SAFER, EFS raw backup/restore, WCT, and SHA-1/MD4 APIs.
 */
#include "security_internal.h"
#include "file_internal.h"
#include "util/actrl.h"
#include "util/ascii.h"
#include "util/builtin_api.h"
#include "util/code_ptr.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/keep_errno.h"
#include "util/reg_list.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include "fingerprint.h"
#include "util/sysv_lock.h"
#include <algorithm>
#include <climits>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <map>
#include <memory>
#include <pthread.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <new>
extern __thread bool tt_spawn_no_job;   /* spawn.cpp */
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {

TT_DEFINE_CACHED_API(api)

/* ---- Error & NTSTATUS constants ---- */
constexpr DWORD ERR_SUCCESS_              = 0;
constexpr DWORD ERR_FILE_NOT_FOUND_       = 2;
constexpr DWORD ERR_PATH_NOT_FOUND_       = 3;
constexpr DWORD ERR_ACCESS_DENIED_        = 5;
constexpr DWORD ERR_INVALID_HANDLE_       = 6;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY_    = 8;
constexpr DWORD ERR_OUTOFMEMORY_          = 14;
constexpr DWORD ERR_NOT_SUPPORTED_        = 50;
constexpr DWORD ERR_INVALID_PARAMETER_    = 87;
constexpr DWORD ERR_CALL_NOT_IMPLEMENTED_ = 120;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_  = 122;
constexpr DWORD ERR_INVALID_LEVEL_        = 124;
constexpr DWORD ERR_MORE_DATA_            = 234;
constexpr DWORD ERR_NO_MORE_ITEMS_        = 259;
constexpr DWORD ERR_NOACCESS_             = 998;
constexpr DWORD ERR_NON_DOMAIN_SID_       = 1258;
constexpr DWORD ERR_NO_SUCH_PRIVILEGE_    = 1313;
constexpr DWORD ERR_INVALID_SID_          = 1337;
constexpr DWORD ERR_BAD_PROVIDER_         = 1204;

constexpr LONG ST_SUCCESS_                = 0x00000000L;
constexpr LONG ST_SOME_NOT_MAPPED_        = 0x00000107L;
constexpr LONG ST_NO_MORE_ENTRIES_        = (LONG)0x8000001AL;
constexpr LONG ST_UNSUCCESSFUL_           = (LONG)0xC0000001L;
constexpr LONG ST_INVALID_HANDLE_         = (LONG)0xC0000008L;
constexpr LONG ST_INVALID_PARAMETER_      = (LONG)0xC000000DL;
constexpr LONG ST_NO_MEMORY_              = (LONG)0xC0000017L;
constexpr LONG ST_ACCESS_DENIED_          = (LONG)0xC0000022L;
constexpr LONG ST_OBJECT_NAME_NOT_FOUND_  = (LONG)0xC0000034L;
constexpr LONG ST_OBJECT_NAME_COLLISION_  = (LONG)0xC0000035L;
constexpr LONG ST_NO_SUCH_PRIVILEGE_      = (LONG)0xC0000060L;
constexpr LONG ST_NONE_MAPPED_            = (LONG)0xC0000073L;
constexpr LONG ST_INVALID_INFO_CLASS_     = (LONG)0xC0000003L;
constexpr LONG ST_INVALID_SERVER_STATE_   = (LONG)0xC00000DCL;

constexpr DWORD LSA_POL_VIEW_LOCAL_INFO_     = 0x00000001u;
constexpr DWORD LSA_POL_VIEW_AUDIT_INFO_     = 0x00000002u;
constexpr DWORD LSA_POL_GET_PRIVATE_INFO_    = 0x00000004u;
constexpr DWORD LSA_POL_TRUST_ADMIN_         = 0x00000008u;
constexpr DWORD LSA_POL_CREATE_SECRET_       = 0x00000020u;
constexpr DWORD LSA_POL_SET_DEFAULT_QUOTA_   = 0x00000080u;
constexpr DWORD LSA_POL_SET_AUDIT_REQ_       = 0x00000100u;
constexpr DWORD LSA_POL_AUDIT_LOG_ADMIN_     = 0x00000200u;
constexpr DWORD LSA_POL_SERVER_ADMIN_        = 0x00000400u;
constexpr DWORD LSA_POL_LOOKUP_NAMES_        = 0x00000800u;

struct GUID_EXT_ { DWORD Data1; WORD Data2; WORD Data3; BYTE Data4[8]; };
static_assert(sizeof(GUID_EXT_) == 16, "GUID size");

struct LSA_US_ { WORD Length, MaximumLength; WCHAR *Buffer; };

static std::u16string to_lower_u16(const std::u16string &s) { return tt_u16_ascii_lower(s); }

static bool read_lsa_us_val(const LSA_US_ &u, std::u16string &out, bool allow_empty, LONG *st_out)
{
    out.clear();
    if ((u.Length & 1u) != 0 || u.Length > u.MaximumLength || u.Length > 65532u) {
        *st_out = ST_INVALID_PARAMETER_;
        return false;
    }
    if (u.Length == 0) {
        if (!allow_empty) { *st_out = ST_INVALID_PARAMETER_; return false; }
        return true;
    }
    NTSTATUS pst = 0;
    if (!u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &pst)) {
        *st_out = u.Buffer ? (LONG)pst : ST_INVALID_PARAMETER_;
        return false;
    }
    if (!tt::try_str_reset_resize(out, u.Length / 2)) {
        *st_out = (LONG)0xC0000017u /* STATUS_NO_MEMORY */;
        return false;
    }
    if (!tt_peek_copy(&out[0], u.Buffer, u.Length)) {
        out.clear();
        *st_out = (LONG)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
        return false;
    }
    return true;
}

static bool read_lsa_us(const LSA_US_ *src, std::u16string &out, bool allow_empty, LONG *st_out)
{
    if (!src) { *st_out = ST_INVALID_PARAMETER_; return false; }
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(src, sizeof(LSA_US_), &pst)) { *st_out = (LONG)pst; return false; }
    LSA_US_ u{};
    if (!tt_peek_copy(&u, src, sizeof u)) { *st_out = (LONG)0xC0000005u; return false; }
    return read_lsa_us_val(u, out, allow_empty, st_out);
}

static std::u16string get_computer_name_u16()
{
    WCHAR buf[64] = {};
    DWORD n = 64;
    auto fn = api<BOOL (WINAPI *)(WCHAR *, DWORD *)>("kernel32", "GetComputerNameW");
    if (fn && fn(buf, &n) && n > 0) return std::u16string((const char16_t *)buf, n);
    std::string cn = tt_fp::computer_name();
    if (!cn.empty()) return tt_utf8_to_u16(cn.c_str());
    return u"DESKTOP-PC";
}

static std::u16string get_user_name_u16()
{
    WCHAR buf[256] = {};
    DWORD n = 256;
    auto fn = api<BOOL (WINAPI *)(WCHAR *, DWORD *)>("advapi32", "GetUserNameW");
    if (fn && fn(buf, &n) && n > 1) return std::u16string((const char16_t *)buf, n - 1);
    return u"User";
}

/* ================================================================== 1. A_SHA1 & MD4 */

struct A_SHA_CTX_ {
    ULONG Unknown[6];
    ULONG State[5];
    ULONG Count[2];
    BYTE Buffer[64];
};
static_assert(sizeof(A_SHA_CTX_) == 116, "A_SHA_CTX size");

static inline uint32_t rol32(uint32_t v, unsigned n) { return (v << n) | (v >> (32u - n)); }

static void sha1_transform(ULONG state[5], const BYTE block[64])
{
    uint32_t w[80];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4 + 0] << 24) |
               ((uint32_t)block[i * 4 + 1] << 16) |
               ((uint32_t)block[i * 4 + 2] << 8)  |
               ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 80; i++)
        w[i] = rol32(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3], e = state[4];
    for (int i = 0; i < 80; i++) {
        uint32_t f, k;
        if (i < 20)      { f = (b & c) | ((~b) & d);          k = 0x5A827999u; }
        else if (i < 40) { f = b ^ c ^ d;                     k = 0x6ED9EBA1u; }
        else if (i < 60) { f = (b & c) | (b & d) | (c & d);   k = 0x8F1BBCDCu; }
        else             { f = b ^ c ^ d;                     k = 0xCA62C1D6u; }
        uint32_t t = rol32(a, 5) + f + e + k + w[i];
        e = d; d = c; c = rol32(b, 30); b = a; a = t;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d; state[4] += e;
    explicit_bzero(w, sizeof w);
}

struct MD4_CTX_ {
    ULONG buf[4];
    ULONG i[2];
    BYTE in[64];
    BYTE digest[16];
};
static_assert(sizeof(MD4_CTX_) == 104, "MD4_CTX size");

static void md4_transform(ULONG buf[4], const BYTE block[64])
{
    uint32_t x[16];
    for (int i = 0; i < 16; i++) {
        x[i] = (uint32_t)block[i * 4 + 0] |
               ((uint32_t)block[i * 4 + 1] << 8) |
               ((uint32_t)block[i * 4 + 2] << 16) |
               ((uint32_t)block[i * 4 + 3] << 24);
    }
    uint32_t a = buf[0], b = buf[1], c = buf[2], d = buf[3];
    auto FF = [](uint32_t &aa, uint32_t bb, uint32_t cc, uint32_t dd, uint32_t xx, unsigned s) {
        aa = rol32(aa + ((bb & cc) | ((~bb) & dd)) + xx, s);
    };
    auto GG = [](uint32_t &aa, uint32_t bb, uint32_t cc, uint32_t dd, uint32_t xx, unsigned s) {
        aa = rol32(aa + ((bb & cc) | (bb & dd) | (cc & dd)) + xx + 0x5A827999u, s);
    };
    auto HH = [](uint32_t &aa, uint32_t bb, uint32_t cc, uint32_t dd, uint32_t xx, unsigned s) {
        aa = rol32(aa + (bb ^ cc ^ dd) + xx + 0x6ED9EBA1u, s);
    };
    FF(a,b,c,d,x[ 0], 3); FF(d,a,b,c,x[ 1], 7); FF(c,d,a,b,x[ 2],11); FF(b,c,d,a,x[ 3],19);
    FF(a,b,c,d,x[ 4], 3); FF(d,a,b,c,x[ 5], 7); FF(c,d,a,b,x[ 6],11); FF(b,c,d,a,x[ 7],19);
    FF(a,b,c,d,x[ 8], 3); FF(d,a,b,c,x[ 9], 7); FF(c,d,a,b,x[10],11); FF(b,c,d,a,x[11],19);
    FF(a,b,c,d,x[12], 3); FF(d,a,b,c,x[13], 7); FF(c,d,a,b,x[14],11); FF(b,c,d,a,x[15],19);

    GG(a,b,c,d,x[ 0], 3); GG(d,a,b,c,x[ 4], 5); GG(c,d,a,b,x[ 8], 9); GG(b,c,d,a,x[12],13);
    GG(a,b,c,d,x[ 1], 3); GG(d,a,b,c,x[ 5], 5); GG(c,d,a,b,x[ 9], 9); GG(b,c,d,a,x[13],13);
    GG(a,b,c,d,x[ 2], 3); GG(d,a,b,c,x[ 6], 5); GG(c,d,a,b,x[10], 9); GG(b,c,d,a,x[14],13);
    GG(a,b,c,d,x[ 3], 3); GG(d,a,b,c,x[ 7], 5); GG(c,d,a,b,x[11], 9); GG(b,c,d,a,x[15],13);

    HH(a,b,c,d,x[ 0], 3); HH(d,a,b,c,x[ 8], 9); HH(c,d,a,b,x[ 4],11); HH(b,c,d,a,x[12],15);
    HH(a,b,c,d,x[ 2], 3); HH(d,a,b,c,x[10], 9); HH(c,d,a,b,x[ 6],11); HH(b,c,d,a,x[14],15);
    HH(a,b,c,d,x[ 1], 3); HH(d,a,b,c,x[ 9], 9); HH(c,d,a,b,x[ 5],11); HH(b,c,d,a,x[13],15);
    HH(a,b,c,d,x[ 3], 3); HH(d,a,b,c,x[11], 9); HH(c,d,a,b,x[ 7],11); HH(b,c,d,a,x[15],15);

    buf[0] += a; buf[1] += b; buf[2] += c; buf[3] += d;
    explicit_bzero(x, sizeof x);
}

/* ---- Privilege display name table ---- */
struct priv_disp { const char *name; const char *display; };
static const priv_disp priv_displays[] = {
    { "SeCreateTokenPrivilege", "Create a token object" },
    { "SeAssignPrimaryTokenPrivilege", "Replace a process level token" },
    { "SeLockMemoryPrivilege", "Lock pages in memory" },
    { "SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process" },
    { "SeMachineAccountPrivilege", "Add workstations to domain" },
    { "SeTcbPrivilege", "Act as part of the operating system" },
    { "SeSecurityPrivilege", "Manage auditing and security log" },
    { "SeTakeOwnershipPrivilege", "Take ownership of files or other objects" },
    { "SeLoadDriverPrivilege", "Load and unload device drivers" },
    { "SeSystemProfilePrivilege", "Profile system performance" },
    { "SeSystemtimePrivilege", "Change the system time" },
    { "SeProfileSingleProcessPrivilege", "Profile single process" },
    { "SeIncreaseBasePriorityPrivilege", "Increase scheduling priority" },
    { "SeCreatePagefilePrivilege", "Create a pagefile" },
    { "SeCreatePermanentPrivilege", "Create permanent shared objects" },
    { "SeBackupPrivilege", "Back up files and directories" },
    { "SeRestorePrivilege", "Restore files and directories" },
    { "SeShutdownPrivilege", "Shut down the system" },
    { "SeDebugPrivilege", "Debug programs" },
    { "SeAuditPrivilege", "Generate security audits" },
    { "SeSystemEnvironmentPrivilege", "Modify firmware environment values" },
    { "SeChangeNotifyPrivilege", "Bypass traverse checking" },
    { "SeRemoteShutdownPrivilege", "Force shutdown from a remote system" },
    { "SeUndockPrivilege", "Remove computer from docking station" },
    { "SeSyncAgentPrivilege", "Synchronize directory service data" },
    { "SeEnableDelegationPrivilege", "Enable computer and user accounts to be trusted for delegation" },
    { "SeManageVolumePrivilege", "Perform volume maintenance tasks" },
    { "SeImpersonatePrivilege", "Impersonate a client after authentication" },
    { "SeCreateGlobalPrivilege", "Create global objects" },
    { "SeTrustedCredManAccessPrivilege", "Access Credential Manager as a trusted caller" },
    { "SeRelabelPrivilege", "Modify an object label" },
    { "SeIncreaseWorkingSetPrivilege", "Increase a process working set" },
    { "SeTimeZonePrivilege", "Change the time zone" },
    { "SeCreateSymbolicLinkPrivilege", "Create symbolic links" },
    { "SeDelegateSessionUserImpersonatePrivilege", "Obtain an impersonation token for another user in the same session" },
};

static const char *find_priv_display(const char *name)
{
    if (!name) return nullptr;
    for (const auto &p : priv_displays) {
        if (!strcasecmp(p.name, name)) return p.display;
    }
    return nullptr;
}

/* ---- ACLAPI structures ---- */
struct TRUSTEE_W_E { TRUSTEE_W_E *pMultipleTrustee; int MultipleTrusteeOperation, TrusteeForm, TrusteeType; WCHAR *ptstrName; };
struct TRUSTEE_A_E { TRUSTEE_A_E *pMultipleTrustee; int MultipleTrusteeOperation, TrusteeForm, TrusteeType; char *ptstrName; };
struct EXPLICIT_ACCESS_W_E { DWORD grfAccessPermissions; int grfAccessMode; DWORD grfInheritance; TRUSTEE_W_E Trustee; };
struct EXPLICIT_ACCESS_A_E { DWORD grfAccessPermissions; int grfAccessMode; DWORD grfInheritance; TRUSTEE_A_E Trustee; };
struct OBJECTS_AND_NAME_W_ { DWORD ObjectsPresent; int ObjectType; WCHAR *ObjectTypeName, *InheritedObjectTypeName, *ptstrName; };
struct OBJECTS_AND_NAME_A_ { DWORD ObjectsPresent; int ObjectType; char *ObjectTypeName, *InheritedObjectTypeName, *ptstrName; };
struct OBJECTS_AND_SID_ { DWORD ObjectsPresent; GUID_EXT_ ObjectTypeGuid, InheritedObjectTypeGuid; void *pSid; };

template <class C, class T> struct ACTRL_ACCESS_ENTRY_ {
    T Trustee;
    ULONG fAccessFlags;
    DWORD Access;
    DWORD ProvSpecificAccess;
    DWORD Inheritance;
    C *lpInheritProperty;
};
template <class C, class T> struct ACTRL_ACCESS_ENTRY_LIST_ {
    ULONG cEntries;
    ACTRL_ACCESS_ENTRY_<C, T> *pAccessList;
};
template <class C, class T> struct ACTRL_PROPERTY_ENTRY_ {
    C *lpProperty;
    ACTRL_ACCESS_ENTRY_LIST_<C, T> *pAccessEntryList;
    ULONG fListFlags;
};
template <class C, class T> struct ACTRL_ALIST_ {
    ULONG cEntries;
    ACTRL_PROPERTY_ENTRY_<C, T> *pPropertyAccessList;
};

static bool lsa_align8_add(size_t &sz, size_t bytes)
{
    size_t al = 0;
    if (!tt::checked_add(bytes, (size_t)7u, &al)) return false;
    al &= ~(size_t)7u;
    return tt::checked_add(sz, al, &sz);
}

static bool resolve_trustee_sid_w(const TRUSTEE_W_E *t, sid_buf &out)
{
    TRUSTEE_W_E tr{};
    if (!t || !tt_peek_copy(&tr, t, sizeof tr)) return false;
    if (!tr.ptstrName) return false;
    if (tr.TrusteeForm == 0 /* TRUSTEE_IS_SID */) {
        NTSTATUS pst = 0;
        return sid_copy(out, tr.ptstrName, &pst);
    }
    if (tr.TrusteeForm == 3 /* TRUSTEE_IS_OBJECTS_AND_SID */) {
        OBJECTS_AND_SID_ os{};
        if (!tt_peek_copy(&os, tr.ptstrName, sizeof os)) return false;
        NTSTATUS pst = 0;
        return sid_copy(out, os.pSid, &pst);
    }
    const WCHAR *name = nullptr;
    if (tr.TrusteeForm == 1 /* TRUSTEE_IS_NAME */) {
        name = tr.ptstrName;
    } else if (tr.TrusteeForm == 4 /* TRUSTEE_IS_OBJECTS_AND_NAME */) {
        OBJECTS_AND_NAME_W_ on{};
        if (!tt_peek_copy(&on, tr.ptstrName, sizeof on)) return false;
        name = on.ptstrName;
    } else {
        return false;
    }
    std::u16string ws;
    if (!name || !tt_peek_guest_wstr(name, ws) || ws.empty()) return false;
    const WCHAR *wstr = reinterpret_cast<const WCHAR *>(ws.c_str());
    if (ws.size() == 12 && tt_u16_ascii_ieq(wstr, 12, "current_user")) { out = user_sid(); return true; }
    DWORD sl = sizeof(out.b), dl = 64;
    WCHAR dom[64];
    int use = 0;
    return tt_LookupAccountNameW(nullptr, wstr, out.b, &sl, dom, &dl, &use) != FALSE;
}

static bool resolve_trustee_sid_a(const TRUSTEE_A_E *t, sid_buf &out)
{
    TRUSTEE_A_E tr{};
    if (!t || !tt_peek_copy(&tr, t, sizeof tr)) return false;
    if (tr.TrusteeForm == 0 || tr.TrusteeForm == 3)
        return resolve_trustee_sid_w((const TRUSTEE_W_E *)t, out);
    const char *name = nullptr;
    if (tr.TrusteeForm == 1) {
        name = tr.ptstrName;
    } else if (tr.TrusteeForm == 4) {
        OBJECTS_AND_NAME_A_ on{};
        if (!tt_peek_copy(&on, tr.ptstrName, sizeof on)) return false;
        name = on.ptstrName;
    } else {
        return false;
    }
    std::string ab;
    if (!name || !tt_peek_guest_astr(name, ab) || ab.empty()) return false;
    tt::A16 wname(ab.c_str());
    if (!wname.c_str()) return false;
    TRUSTEE_W_E tw{};
    tw.TrusteeForm = 1;
    tw.ptstrName = (WCHAR *)wname.c_str();
    return resolve_trustee_sid_w(&tw, out);
}

/* ---- LSA state (policy, private data, trusted domains, secrets) ---- */
pthread_mutex_t lsa_ext_lock = PTHREAD_MUTEX_INITIALIZER;

struct lsa_policy_state {
    bool audit_enabled = true;   /* Win11 26100 default: AuditingMode TRUE */
    std::vector<DWORD> audit_options;
    DWORD server_role = 3; /* PolicyServerRolePrimary */
    bool audit_shut_down = false;
    DWORD audit_log_size = 512 * 1024;
    DWORD audit_log_percent = 0;
    int64_t audit_retention = 0;
    std::vector<BYTE> sd_blob;
};
lsa_policy_state g_lsa_policy;

struct lsa_private_entry {
    std::u16string key_lower;
    std::vector<BYTE> data;
    ~lsa_private_entry() { if (!data.empty()) explicit_bzero(data.data(), data.size()); }
};
std::vector<std::unique_ptr<lsa_private_entry>> g_lsa_priv_data;

struct LsaRefCount {
    std::atomic<uint32_t> n{1};
    LsaRefCount() = default;
    LsaRefCount(const LsaRefCount &) : n(1) {}
    LsaRefCount &operator=(const LsaRefCount &) { return *this; }
};
template <class T> struct LsaRefPtr {
    T *p = nullptr;
    LsaRefPtr() = default;
    explicit LsaRefPtr(T *raw) : p(raw) {}
    LsaRefPtr(const LsaRefPtr &o) : p(o.p) { if (p) p->refs.n.fetch_add(1, std::memory_order_relaxed); }
    LsaRefPtr(LsaRefPtr &&o) noexcept : p(o.p) { o.p = nullptr; }
    ~LsaRefPtr() { reset(); }
    LsaRefPtr &operator=(const LsaRefPtr &o)
    {
        T *np = o.p;
        if (np) np->refs.n.fetch_add(1, std::memory_order_relaxed);
        reset(np);
        return *this;
    }
    LsaRefPtr &operator=(LsaRefPtr &&o) noexcept
    {
        if (this != &o) {
            T *np = o.p;
            o.p = nullptr;
            reset(np);
        }
        return *this;
    }
    void reset(T *raw = nullptr)
    {
        T *old = p;
        p = raw;
        if (old && old->refs.n.fetch_sub(1, std::memory_order_acq_rel) == 1) delete old;
    }
    T *get() const { return p; }
    T *operator->() const { return p; }
    T &operator*() const { return *p; }
    explicit operator bool() const { return p != nullptr; }
    bool operator==(const LsaRefPtr &o) const { return p == o.p; }
};

struct lsa_trusted_domain {
    std::u16string name;
    std::u16string name_lower;
    std::u16string flat_name;
    std::u16string flat_lower;
    sid_buf sid{};
    DWORD sid_size = 0;
    ULONG trust_direction = 0;
    ULONG trust_type = 0;
    ULONG trust_attributes = 0;
    ULONG posix_offset = 0;
    ULONG supported_enc_types = 0;
    std::vector<BYTE> auth_in;
    std::vector<BYTE> auth_out;
    std::vector<BYTE> sd_blob;
    LsaRefCount refs;
    ~lsa_trusted_domain() {
        if (!auth_in.empty()) explicit_bzero(auth_in.data(), auth_in.size());
        if (!auth_out.empty()) explicit_bzero(auth_out.data(), auth_out.size());
    }
};
struct lsa_td_handle_obj {
    LsaRefPtr<lsa_trusted_domain> rec;
    DWORD access = 0;
};
struct TdList {
    lsa_trusted_domain **p = nullptr;
    size_t n = 0, cap = 0;
    size_t size() const { return n; }
    bool empty() const { return n == 0; }
    lsa_trusted_domain *operator[](size_t i) const { return p[i]; }
    lsa_trusted_domain **begin() const { return p; }
    lsa_trusted_domain **end() const { return p + n; }
    LsaRefPtr<lsa_trusted_domain> ref_at(size_t i) const
    {
        lsa_trusted_domain *raw = p[i];
        if (raw) raw->refs.n.fetch_add(1, std::memory_order_relaxed);
        return LsaRefPtr<lsa_trusted_domain>(raw);
    }
    bool push(const LsaRefPtr<lsa_trusted_domain> &td)
    {
        if (n == cap) {
            size_t next = cap ? (cap + cap / 2) : 16;
            size_t bytes = 0;
            if (next < n + 1) next = n + 1;
            if (!tt::checked_mul(next, sizeof(lsa_trusted_domain *), &bytes)) return false;
            auto **q = (lsa_trusted_domain **)realloc(p, bytes);
            if (!q) return false;
            p = q;
            cap = next;
        }
        lsa_trusted_domain *raw = td.get();
        if (raw) raw->refs.n.fetch_add(1, std::memory_order_relaxed);
        p[n++] = raw;
        return true;
    }
    void erase_at(size_t i)
    {
        lsa_trusted_domain *raw = p[i];
        if (i + 1 < n) memmove(p + i, p + i + 1, (n - i - 1) * sizeof(lsa_trusted_domain *));
        n--;
        if (raw && raw->refs.n.fetch_sub(1, std::memory_order_acq_rel) == 1) delete raw;
    }
};
TdList g_trusted_domains;
static void lsa_td_destroy(void *p) { delete (lsa_td_handle_obj *)p; }

struct lsa_secret_record {
    std::u16string name_lower;
    bool has_cur = false;
    bool has_old = false;
    std::vector<BYTE> cur_val;
    std::vector<BYTE> old_val;
    int64_t cur_time = 0;
    int64_t old_time = 0;
    std::vector<BYTE> sd_blob;
    LsaRefCount refs;
    ~lsa_secret_record() {
        if (!cur_val.empty()) explicit_bzero(cur_val.data(), cur_val.size());
        if (!old_val.empty()) explicit_bzero(old_val.data(), old_val.size());
    }
};
struct lsa_secret_obj {
    LsaRefPtr<lsa_secret_record> rec;
    DWORD access = 0;
};
static DWORD map_secret_access(DWORD desired)
{
    DWORD g = desired & (0x000F0003u | 0x01000000u /* ACCESS_SYSTEM_SECURITY */);
    if (desired & 0x80000000u) g |= 0x00020002u; /* SECRET_READ */
    if (desired & 0x40000000u) g |= 0x00020001u; /* SECRET_WRITE */
    if (desired & 0x20000000u) g |= 0x00020000u; /* SECRET_EXECUTE */
    if (desired & 0x10000000u) g |= 0x000F0003u; /* SECRET_ALL_ACCESS */
    if (desired & 0x02000000u) g |= 0x000F0003u; /* MAXIMUM_ALLOWED */
    return g;
}
std::vector<LsaRefPtr<lsa_secret_record>> g_lsa_secret_records;
static void lsa_secret_destroy(void *p) { delete (lsa_secret_obj *)p; }

struct guid_ext_less {
    bool operator()(const GUID_EXT_ &a, const GUID_EXT_ &b) const { return memcmp(&a, &b, sizeof(GUID_EXT_)) < 0; }
};
pthread_mutex_t g_audit_sys_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<GUID_EXT_, ULONG, guid_ext_less> g_audit_sys_map;

int64_t lsa_now_filetime()
{
    return static_cast<int64_t>(tt_now_ft100());
}

struct LSA_TRUST_INFO_ { LSA_US_ Name; void *Sid; };
struct LSA_REF_DOMAINS_ { ULONG Entries; LSA_TRUST_INFO_ *Domains; };
struct LSA_TRANS_SID_ { int Use; ULONG RelativeId; LONG DomainIndex; };
struct LSA_TRANS_SID2_ { int Use; void *Sid; LONG DomainIndex; ULONG Flags; };
struct LSA_TRANS_NAME_ { int Use; LSA_US_ Name; LONG DomainIndex; };

struct POLICY_AUDIT_EVENTS_INFO_ { BOOLEAN AuditingMode; DWORD *EventAuditingOptions; ULONG MaximumAuditEventCount; };
struct POLICY_PRIMARY_DOMAIN_INFO_ { LSA_US_ Name; void *Sid; };
struct POLICY_ACCOUNT_DOMAIN_INFO_ { LSA_US_ DomainName; void *DomainSid; };
struct POLICY_DNS_DOMAIN_INFO_ { LSA_US_ Name; LSA_US_ DnsDomainName; LSA_US_ DnsForestName; GUID_EXT_ DomainGuid; void *Sid; };
struct POLICY_LSA_SERVER_ROLE_INFO_ { ULONG LsaServerRole; };
struct POLICY_AUDIT_LOG_INFO_ { ULONG AuditLogPercentFull; ULONG MaximumLogSize; alignas(8) int64_t AuditRetentionPeriod; BOOLEAN AuditLogFullShutdownInProgress; alignas(8) int64_t TimeToShutdown; ULONG NextAuditRecordId; };
struct POLICY_DEFAULT_QUOTA_INFO_ { SIZE_T PagedPoolLimit, NonPagedPoolLimit, MinimumWorkingSetSize, MaximumWorkingSetSize, PagefileLimit; alignas(8) int64_t TimeLimit; };

struct TRUSTED_DOMAIN_INFO_EX_ {
    LSA_US_ Name;
    LSA_US_ FlatName;
    void *Sid;
    ULONG TrustDirection;
    ULONG TrustType;
    ULONG TrustAttributes;
};
struct LSA_AUTH_INFO_ {
    alignas(8) int64_t LastUpdateTime;
    ULONG AuthType;
    ULONG AuthInfoLength;
    BYTE *AuthInfo;
};
struct TRUSTED_DOMAIN_AUTH_INFO_ {
    ULONG IncomingAuthInfos;
    LSA_AUTH_INFO_ *IncomingAuthenticationInformation;
    LSA_AUTH_INFO_ *IncomingPreviousAuthenticationInformation;
    ULONG OutgoingAuthInfos;
    LSA_AUTH_INFO_ *OutgoingAuthenticationInformation;
    LSA_AUTH_INFO_ *OutgoingPreviousAuthenticationInformation;
};

struct AUDIT_POLICY_INFORMATION_ {
    GUID_EXT_ AuditSubCategoryGuid;
    ULONG AuditingInformation;
    GUID_EXT_ AuditCategoryGuid;
};

/* ---- SAFER level handle table ---- */
pthread_mutex_t safer_lock = PTHREAD_MUTEX_INITIALIZER;
struct safer_level_obj {
    DWORD magic = 0x52464153; /* 'SAFR' */
    DWORD scope = 1;
    DWORD level = 0x40000;
    std::shared_ptr<tt::TryBuf> friendly_name; /* UTF-16 WCHAR bytes */
    std::shared_ptr<tt::TryBuf> description;   /* UTF-16 WCHAR bytes */
    sid_buf default_owner{};
    bool has_default_owner = false;
};
std::vector<safer_level_obj *> g_safer_levels;
struct safer_policy_state {
    DWORD transparent_enforcement = 0;
    DWORD default_level = 0x40000;
    DWORD evaluate_user_scope = 0;
    DWORD scope_flags = 0;
};
safer_policy_state g_safer_policy[2]; /* [0]=MACHINE(1), [1]=USER(2) */

static bool safer_valid_scope(DWORD scope) { return scope == 1 /* MACHINE */ || scope == 2 /* USER */; }
static bool safer_valid_level(DWORD level)
{
    return level == 0x00000 || level == 0x01000 || level == 0x10000 || level == 0x20000 || level == 0x40000;
}

struct SAFER_CODE_PROPERTIES_ {
    DWORD cbSize;
    DWORD dwCheckFlags;
    const WCHAR *ImagePath;
    HANDLE hImageFileHandle;
    DWORD UrlZoneId;
    BYTE ImageHash[64];
    DWORD dwImageHashSize;
    alignas(8) int64_t ImageSize;
    DWORD HashAlgorithm;
    BYTE *pByteBlock;
    HWND hWndParent;
    DWORD dwWVTUIChoice;
};
struct SAFER_CODE_PROPERTIES_V2_ {
    SAFER_CODE_PROPERTIES_ v1;
    const WCHAR *PackageMoniker;
    const WCHAR *PackagePublisher;
    const WCHAR *PackageName;
    alignas(8) uint64_t PackageVersion;
    BOOL PackageIsFramework;
};
static_assert(sizeof(SAFER_CODE_PROPERTIES_) == (sizeof(void *) == 8 ? 136 : 112), "SAFER_CODE_PROPERTIES_V1");
static_assert(offsetof(SAFER_CODE_PROPERTIES_, ImageSize) == (sizeof(void *) == 8 ? 96 : 88), "SAFER_CODE_PROPERTIES_V1::ImageSize");
static_assert(sizeof(SAFER_CODE_PROPERTIES_V2_) == (sizeof(void *) == 8 ? 176 : 144), "SAFER_CODE_PROPERTIES_V2");
static_assert(offsetof(SAFER_CODE_PROPERTIES_V2_, PackageVersion) == (sizeof(void *) == 8 ? 160 : 128), "SAFER_CODE_PROPERTIES_V2::PackageVersion");

/* ---- EncryptedFileRaw context ---- */
struct efs_raw_ctx {
    DWORD magic = 0x52534645; /* 'EFSR' */
    int fd = -1;
    ULONG flags = 0;
};
pthread_mutex_t efs_raw_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<efs_raw_ctx *> g_efs_ctxs;

/* ---- Wait Chain Traversal (WCT) ---- */
struct wct_session {
    DWORD magic = 0x53544357; /* 'WCTS' */
    DWORD flags = 0;
    void *callback = nullptr;
};
pthread_mutex_t wct_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<wct_session *> g_wct_sessions;
void *g_wct_com_call_state = nullptr;
void *g_wct_com_activation_state = nullptr;

struct WAITCHAIN_NODE_INFO_ {
    DWORD ObjectType;
    DWORD ObjectStatus;
    union {
        struct {
            WCHAR ObjectName[128];
            alignas(8) int64_t Timeout;
            BOOL Alertable;
        } LockObject;
        struct {
            DWORD ProcessId;
            DWORD ThreadId;
            DWORD WaitTime;
            DWORD ContextSwitches;
        } ThreadObject;
    };
};
static_assert(sizeof(WAITCHAIN_NODE_INFO_) == 280, "WAITCHAIN_NODE_INFO size");

} // namespace

/* ================================================================== A_SHA1 & MD4 exports */

static WINAPI void tt_A_SHAInit(A_SHA_CTX_ *ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(*ctx))) return;
    memset(ctx->Unknown, 0, sizeof(ctx->Unknown));
    ctx->State[0] = 0x67452301u;
    ctx->State[1] = 0xEFCDAB89u;
    ctx->State[2] = 0x98BADCFEu;
    ctx->State[3] = 0x10325476u;
    ctx->State[4] = 0xC3D2E1F0u;
    ctx->Count[0] = 0;
    ctx->Count[1] = 0;
}

static WINAPI void tt_A_SHAUpdate(A_SHA_CTX_ *ctx, const BYTE *buf, UINT len)
{
    A_SHA_CTX_ loc{};
    if (!ctx || !tt_mem_writable(ctx, sizeof(loc)) || !tt_peek_copy(&loc, ctx, sizeof(loc))) return;
    if (len == 0) return;
    if (!buf || !tt_mem_readable(buf, len)) return;
    ULONG used = loc.Count[1] & 63u;
    ULONG prev = loc.Count[1];
    loc.Count[1] += len;
    if (loc.Count[1] < prev) loc.Count[0]++;

    if (len < 64u - used) {
        if (!tt_peek_copy(loc.Buffer + used, buf, len)) return;
        (void)tt_poke_copy(ctx, &loc, sizeof(loc));
        return;
    }
    while (len >= 64u - used) {
        ULONG take = 64u - used;
        if (!tt_peek_copy(loc.Buffer + used, buf, take)) return;
        buf += take;
        len -= take;
        sha1_transform(loc.State, loc.Buffer);
        used = 0;
    }
    if (len > 0 && !tt_peek_copy(loc.Buffer, buf, len)) return;
    (void)tt_poke_copy(ctx, &loc, sizeof(loc));
}

static WINAPI void tt_A_SHAFinal(A_SHA_CTX_ *ctx, BYTE *result)
{
    if (!ctx || !result || !tt_mem_writable(ctx, sizeof(*ctx)) || !tt_mem_writable(result, 20)) return;
    ULONG used = ctx->Count[1] & 63u;
    ULONG pad = used >= 56u ? (120u - used) : (56u - used);
    uint64_t total_bits = (((uint64_t)ctx->Count[0] << 32) | ctx->Count[1]) * 8ull;
    BYTE tail[72];
    memset(tail, 0, sizeof tail);
    tail[0] = 0x80;
    for (int i = 0; i < 8; i++)
        tail[pad + i] = (BYTE)((total_bits >> (56 - i * 8)) & 0xFFu);
    tt_A_SHAUpdate(ctx, tail, pad + 8u);
    for (int i = 0; i < 5; i++) {
        ULONG s = ctx->State[i];
        result[i * 4 + 0] = (BYTE)((s >> 24) & 0xFFu);
        result[i * 4 + 1] = (BYTE)((s >> 16) & 0xFFu);
        result[i * 4 + 2] = (BYTE)((s >> 8) & 0xFFu);
        result[i * 4 + 3] = (BYTE)(s & 0xFFu);
    }
    explicit_bzero(tail, sizeof tail);
}

static WINAPI void tt_MD4Init(MD4_CTX_ *ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(*ctx))) return;
    ctx->i[0] = 0;
    ctx->i[1] = 0;
    ctx->buf[0] = 0x67452301u;
    ctx->buf[1] = 0xEFCDAB89u;
    ctx->buf[2] = 0x98BADCFEu;
    ctx->buf[3] = 0x10325476u;
}

static WINAPI void tt_MD4Update(MD4_CTX_ *ctx, const BYTE *buf, UINT len)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(*ctx))) return;
    if (len == 0) return;
    if (!buf || !tt_mem_readable(buf, len)) return;
    ULONG t = ctx->i[0];
    ctx->i[0] = t + (len << 3);
    if (ctx->i[0] < t) ctx->i[1]++;
    ctx->i[1] += (len >> 29);

    ULONG used = (t >> 3) & 63u;
    if (used > 0) {
        ULONG need = 64u - used;
        if (len < need) { memcpy(ctx->in + used, buf, len); return; }
        memcpy(ctx->in + used, buf, need);
        md4_transform(ctx->buf, ctx->in);
        buf += need;
        len -= need;
    }
    while (len >= 64u) {
        memcpy(ctx->in, buf, 64u);
        md4_transform(ctx->buf, ctx->in);
        buf += 64u;
        len -= 64u;
    }
    if (len > 0) memcpy(ctx->in, buf, len);
}

static WINAPI void tt_MD4Final(MD4_CTX_ *ctx)
{
    if (!ctx || !tt_mem_writable(ctx, sizeof(*ctx))) return;
    ULONG used = (ctx->i[0] >> 3) & 63u;
    BYTE *p = ctx->in + used;
    *p++ = 0x80;
    ULONG rem = 63u - used;
    if (rem < 8u) {
        memset(p, 0, rem);
        md4_transform(ctx->buf, ctx->in);
        memset(ctx->in, 0, 56u);
    } else {
        memset(p, 0, rem - 8u);
    }
    for (int j = 0; j < 4; j++) ctx->in[56 + j] = (BYTE)((ctx->i[0] >> (j * 8)) & 0xFFu);
    for (int j = 0; j < 4; j++) ctx->in[60 + j] = (BYTE)((ctx->i[1] >> (j * 8)) & 0xFFu);
    md4_transform(ctx->buf, ctx->in);
    for (int k = 0; k < 4; k++) {
        ctx->digest[k * 4 + 0] = (BYTE)((ctx->buf[k]) & 0xFFu);
        ctx->digest[k * 4 + 1] = (BYTE)((ctx->buf[k] >> 8) & 0xFFu);
        ctx->digest[k * 4 + 2] = (BYTE)((ctx->buf[k] >> 16) & 0xFFu);
        ctx->digest[k * 4 + 3] = (BYTE)((ctx->buf[k] >> 24) & 0xFFu);
    }
}

/* ================================================================== 2. ACL / Object ACE / Access / Token / SID */

static WINAPI BOOL tt_AreAllAccessesGranted(DWORD granted, DWORD desired)
{
    return (granted & desired) == desired ? TRUE : FALSE;
}

static WINAPI BOOL tt_AreAnyAccessesGranted(DWORD granted, DWORD desired)
{
    return (granted & desired) != 0 ? TRUE : FALSE;
}

static WINAPI TT_NOSP BOOL tt_FindFirstFreeAce(ACL_ *acl, void **ace_out)
{
    if (!ace_out || !tt_mem_writable(ace_out, sizeof(void *))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *ace_out = nullptr;
    if (!acl || !tt_mem_readable(acl, sizeof(ACL_))) {
        tt_set_last_error(ERROR_INVALID_ACL);
        return FALSE;
    }
    ACL_ hdr;
    tt_read_once(hdr, acl);
    if (hdr.AclSize < sizeof(ACL_)) return TRUE;
    if (!tt_mem_readable(acl, hdr.AclSize)) {
        tt_set_last_error(ERROR_INVALID_ACL);
        return FALSE;
    }
    BYTE *base = (BYTE *)acl;
    BYTE *end = base + hdr.AclSize;
    BYTE *p = base + sizeof(ACL_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (p + 4 > end) { tt_set_last_error(ERROR_INVALID_ACL); return FALSE; }
        WORD sz = 0;
        tt_read_once(sz, p + 2);
        if (sz < 4 || p + sz > end) { tt_set_last_error(ERROR_INVALID_ACL); return FALSE; }
        p += sz;
    }
    if (p <= end) *ace_out = p;   /* Win11 RtlFirstFreeAce returns base+AclSize even when 0 free bytes remain */
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_SetAclInformation(ACL_ *acl, void *info, DWORD len, DWORD info_class)
{
    if (info_class != 1 /* AclRevisionInformation */ || !info || len < sizeof(DWORD) || !tt_mem_readable(info, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!acl || !tt_mem_readable(acl, sizeof(ACL_))) {
        tt_set_last_error(ERROR_INVALID_ACL);
        return FALSE;
    }
    ACL_ hdr;
    tt_read_once(hdr, acl);
    if (hdr.AclRevision < 2 || hdr.AclRevision > 4 || hdr.AclSize < sizeof(ACL_) ||
        !tt_mem_writable(acl, hdr.AclSize)) {
        tt_set_last_error(ERROR_INVALID_ACL);
        return FALSE;
    }
    BYTE *p = (BYTE *)acl + sizeof(ACL_), *end = (BYTE *)acl + hdr.AclSize;
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (p + 4 > end) { tt_set_last_error(ERROR_INVALID_ACL); return FALSE; }
        WORD sz = 0;
        tt_read_once(sz, p + 2);
        if (sz < 4 || p + sz > end) { tt_set_last_error(ERROR_INVALID_ACL); return FALSE; }
        p += sz;
    }
    DWORD rev = 0;
    memcpy(&rev, info, sizeof(DWORD));
    if (rev < 2 || rev > 4 || rev < hdr.AclRevision) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    acl->AclRevision = (BYTE)rev;
    return TRUE;
}

static BOOL add_object_ace(ACL_ *acl, DWORD rev, DWORD flags, DWORD access,
                           const GUID_EXT_ *obj_type, const GUID_EXT_ *inherit_type,
                           const void *sid, BYTE ace_type, DWORD audit = 0)
{
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) { tt_set_last_error(ERR_INVALID_SID_); return FALSE; }
    if (flags & ~0x1Fu) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    flags |= audit;
    const DWORD slen = sid_len(sb.b);
    if (!acl || !tt_mem_readable(acl, sizeof(ACL_))) {
        tt_set_last_error(ERROR_INVALID_ACL);
        return FALSE;
    }
    ACL_ hdr;
    tt_read_once(hdr, acl);
    if (hdr.AclRevision < 4) { tt_set_last_error(1306 /* ERROR_REVISION_MISMATCH */); return FALSE; }
    if (hdr.AclRevision > 4 || hdr.AclSize < sizeof(ACL_) || !tt_mem_writable(acl, hdr.AclSize)) {
        tt_set_last_error(ERROR_INVALID_ACL);
        return FALSE;
    }
    if (rev != 4 /* ACL_REVISION_DS */) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    if (hdr.AceCount == 0xFFFFu) { tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    if (obj_type && !tt_mem_readable(obj_type, sizeof(*obj_type))) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    if (inherit_type && !tt_mem_readable(inherit_type, sizeof(*inherit_type))) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }

    BYTE *base = (BYTE *)acl, *end = base + hdr.AclSize, *p = base + sizeof(ACL_);
    for (WORD i = 0; i < hdr.AceCount; i++) {
        if (p + 4 > end) { tt_set_last_error(ERROR_INVALID_ACL); return FALSE; }
        WORD sz = 0;
        tt_read_once(sz, p + 2);
        if (sz < 4 || p + sz > end) { tt_set_last_error(ERROR_INVALID_ACL); return FALSE; }
        p += sz;
    }

    DWORD obj_flags = 0;
    DWORD ace_sz = 4 /* ACE_HEADER */ + 4 /* Mask */ + 4 /* Flags */ + slen;
    if (obj_type)     { obj_flags |= 1u; ace_sz += 16; }
    if (inherit_type) { obj_flags |= 2u; ace_sz += 16; }
    ace_sz = (ace_sz + 3u) & ~3u;
    if (ace_sz > 0xFFFFu || (size_t)ace_sz > (size_t)(end - p)) {
        tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */);
        return FALSE;
    }

    memset(p, 0, ace_sz);
    p[0] = ace_type;
    p[1] = (BYTE)(flags & 0xFFu);
    WORD sz16 = (WORD)ace_sz;
    memcpy(p + 2, &sz16, 2);
    memcpy(p + 4, &access, 4);
    memcpy(p + 8, &obj_flags, 4);
    BYTE *cur = p + 12;
    if (obj_type)     { memcpy(cur, obj_type, 16); cur += 16; }
    if (inherit_type) { memcpy(cur, inherit_type, 16); cur += 16; }
    memcpy(cur, sb.b, slen);

    acl->AceCount = (WORD)(hdr.AceCount + 1u);
    return TRUE;
}

static WINAPI BOOL tt_AddAccessAllowedObjectAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD access,
                                                GUID_EXT_ *obj_type, GUID_EXT_ *inherit_type, void *sid)
{
    return add_object_ace(acl, rev, flags, access, obj_type, inherit_type, sid, 5 /* ACCESS_ALLOWED_OBJECT_ACE_TYPE */);
}

static WINAPI BOOL tt_AddAccessDeniedObjectAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD access,
                                               GUID_EXT_ *obj_type, GUID_EXT_ *inherit_type, void *sid)
{
    return add_object_ace(acl, rev, flags, access, obj_type, inherit_type, sid, 6 /* ACCESS_DENIED_OBJECT_ACE_TYPE */);
}

static WINAPI BOOL tt_AddAuditAccessObjectAce(ACL_ *acl, DWORD rev, DWORD flags, DWORD access,
                                              GUID_EXT_ *obj_type, GUID_EXT_ *inherit_type, void *sid,
                                              BOOL audit_success, BOOL audit_failure)
{
    return add_object_ace(acl, rev, flags, access, obj_type, inherit_type, sid, 7 /* SYSTEM_AUDIT_OBJECT_ACE_TYPE */,
                          (audit_success ? 0x40u : 0u) | (audit_failure ? 0x80u : 0u));
}

static WINAPI BOOL tt_AdjustTokenGroups(HANDLE tok, BOOL reset, void *new_state, DWORD buflen, void *prev, DWORD *retlen)
{
    if (!reset && !new_state) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    typedef LONG (WINAPI *nt_t)(HANDLE, BOOLEAN, void *, ULONG, void *, ULONG *);
    auto fn = api<nt_t>("ntdll", "NtAdjustGroupsToken");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_); return FALSE; }
    LONG st = fn(tok, reset ? TRUE : FALSE, new_state, buflen, prev, (ULONG *)retlen);
    tt_set_last_nt_error((NTSTATUS)st);
    return st == ST_SUCCESS_ ? TRUE : FALSE;
}

static WINAPI BOOL tt_IsTokenRestricted(HANDLE tok)
{
    TokRef t(tok, 8 /* TOKEN_QUERY */);
    if (t.fail()) return FALSE;
    tt::SysvScopedLock l(t->lock);
    /* Win11 26100 (sweep168/sweep306): IsTokenRestricted checks restricting SIDs only;
     * WRITE_RESTRICTED with 0 restricting SIDs returns FALSE here (TokenIsRestricted/40 returns 1). */
    return (t->nrestrict > 0 || !t->restrict_sids.empty()) ? TRUE : FALSE;
}

static WINAPI BOOL tt_EqualDomainSid(void *sid1, void *sid2, BOOL *equal)
{
    NTSTATUS pst = 0;
    sid_buf s1, s2;
    if (!sid_copy(s1, sid1, &pst) || !sid_copy(s2, sid2, &pst)) {
        tt_set_last_error(ERR_INVALID_SID_);
        return FALSE;
    }
    if (!equal || !tt_mem_writable(equal, sizeof(BOOL))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    auto get_dom = [](const void *s, sid_buf &dom) -> bool {
        const BYTE *b = (const BYTE *)s;
        BYTE n = b[1];
        /* NT Authority (5): S-1-5-21-<d1>-<d2>-<d3>[-rid] or BUILTIN S-1-5-32[-rid] */
        if (b[2] == 0 && b[3] == 0 && b[4] == 0 && b[5] == 0 && b[6] == 0 && b[7] == 5) {
            if (n >= 4) {
                DWORD sub0 = 0;
                memcpy(&sub0, b + 8, 4);
                if (sub0 == 21u) {
                    dom = {};
                    memcpy(dom.b, b, 8 + 4 * 4);
                    dom.b[1] = 4;
                    return true;
                }
            }
            if (n >= 1) {
                DWORD sub0 = 0;
                memcpy(&sub0, b + 8, 4);
                if (sub0 == 32u) {
                    dom = make_sid(5, { 32 });
                    return true;
                }
            }
        }
        return false;
    };
    sid_buf d1{}, d2{};
    if (!get_dom(s1.b, d1) || !get_dom(s2.b, d2)) {
        tt_set_last_error(ERR_NON_DOMAIN_SID_);
        return FALSE;
    }
    *equal = sid_eq(d1.b, d2.b) ? TRUE : FALSE;
    tt_set_last_error(0);
    return TRUE;
}

static WINAPI BOOL tt_ConvertToAutoInheritPrivateObjectSecurity(SD_ *parent, SD_ *current, void **out,
                                                                 GUID_EXT_ *obj_type, BOOL is_dir,
                                                                 GENERIC_MAPPING_ *mapping)
{
    (void)obj_type;
    if (!out || !tt_mem_writable(out, sizeof(void *))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    void *zero = nullptr;
    if (!tt_poke_copy(out, &zero, sizeof zero)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    NTSTATUS pst = 0;
    sd_snap cur_v;
    bool bad_acl = false;
    const bool cur_ok = sd_copy(cur_v, current, &pst, &bad_acl);
    if (!cur_ok && pst) {
        tt_set_last_error(ERROR_INVALID_SECURITY_DESCR);
        return FALSE;
    }
    if (!mapping || !tt_mem_readable(mapping, sizeof(*mapping))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!cur_ok) {
        tt_set_last_error(bad_acl ? ERROR_INVALID_ACL : ERROR_INVALID_SECURITY_DESCR);
        return FALSE;
    }
    sd_snap par_v;
    bool has_parent = false;
    if (parent) {
        if (!sd_copy(par_v, parent, &pst, &bad_acl)) {
            tt_set_last_error(bad_acl ? ERROR_INVALID_ACL : ERROR_INVALID_SECURITY_DESCR);
            return FALSE;
        }
        has_parent = true;
    }
    GENERIC_MAPPING_ gm{};
    if (!tt_peek_copy(&gm, mapping, sizeof gm)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }

    /* Compute inheritable ACEs from parent DACL and SACL so matching ACEs get INHERITED_ACE (0x10). */
    std::vector<BYTE> par_dacl_inh, par_sacl_inh;
    WORD par_dacl_cnt = 0, par_sacl_cnt = 0;
    if (has_parent && par_v.part[3]) {
        inherit_aces((const ACL_ *)par_v.part[3], is_dir != FALSE, cur_v.part[0], cur_v.part[1], &gm, par_dacl_inh, par_dacl_cnt);
    }
    if (has_parent && par_v.part[2]) {
        inherit_aces((const ACL_ *)par_v.part[2], is_dir != FALSE, cur_v.part[0], cur_v.part[1], &gm, par_sacl_inh, par_sacl_cnt);
    }

    auto mark_inherited = [&](const BYTE *acl_raw, const std::vector<BYTE> &par_inh) -> std::vector<BYTE> {
        if (!acl_raw) return {};
        const ACL_ *a = (const ACL_ *)acl_raw;
        std::vector<BYTE> out_aces;
        WORD cnt = 0;
        const BYTE *p = acl_raw + sizeof(ACL_);
        for (WORD i = 0; i < a->AceCount; i++) {
            WORD sz = 0;
            memcpy(&sz, p + 2, 2);
            std::vector<BYTE> ace(p, p + sz);
            if (!par_inh.empty() && !(ace[1] & 0x10u)) {
                /* Check if this ACE matches one of the parent's inherited ACEs (modulo INHERITED_ACE bit). */
                const BYTE *q = par_inh.data();
                const BYTE *qe = q + par_inh.size();
                while (q + 4 <= qe) {
                    WORD qsz = 0;
                    memcpy(&qsz, q + 2, 2);
                    if (qsz < 4 || q + qsz > qe) break;
                    if (qsz == sz && q[0] == ace[0] && (q[1] & ~0x10u) == (ace[1] & ~0x10u) &&
                        memcmp(q + 4, ace.data() + 4, sz - 4) == 0) {
                        ace[1] |= 0x10u; /* INHERITED_ACE */
                        break;
                    }
                    q += qsz;
                }
            }
            out_aces.insert(out_aces.end(), ace.begin(), ace.end());
            cnt++;
            p += sz;
        }
        return make_acl(out_aces, cnt, a->AclRevision);
    };

    std::vector<BYTE> new_dacl = mark_inherited(cur_v.part[3], par_dacl_inh);
    std::vector<BYTE> new_sacl = mark_inherited(cur_v.part[2], par_sacl_inh);
    sd_view nv = cur_v;
    if (!new_dacl.empty()) nv.part[3] = new_dacl.data();
    if (!new_sacl.empty()) nv.part[2] = new_sacl.data();
    if (cur_v.part[3] || (cur_v.ctrl & 0x0004u)) nv.ctrl |= 0x0400u /* SE_DACL_AUTO_INHERITED */;
    if (cur_v.part[2] || (cur_v.ctrl & 0x0010u)) nv.ctrl |= 0x0800u /* SE_SACL_AUTO_INHERITED */;
    DWORD what = 0;
    if (nv.part[0]) what |= 1u;
    if (nv.part[1]) what |= 2u;
    if (nv.part[3] || (nv.ctrl & 0x0004u)) what |= 4u;
    if (nv.part[2] || (nv.ctrl & 0x0010u)) what |= 8u;
    std::vector<BYTE> blob = build_sd(nv, what ? what : 7u);
    void *mem = tt_heap_alloc(blob.size(), false);
    if (!mem) { tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    memcpy(mem, blob.data(), blob.size());
    if (!tt_poke_copy(out, &mem, sizeof mem)) {
        tt_heap_free(mem);
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_LookupAccountSidLocalW(void *sid, WCHAR *name, DWORD *nlen, WCHAR *dom, DWORD *dlen, int *use)
{
    auto fn = api<BOOL (WINAPI *)(const WCHAR *, void *, WCHAR *, DWORD *, WCHAR *, DWORD *, int *)>("advapi32", "LookupAccountSidW");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_); return FALSE; }
    return fn(nullptr, sid, name, nlen, dom, dlen, use);
}

static WINAPI BOOL tt_LookupAccountSidLocalA(void *sid, char *name, DWORD *nlen, char *dom, DWORD *dlen, int *use)
{
    auto fn = api<BOOL (WINAPI *)(const char *, void *, char *, DWORD *, char *, DWORD *, int *)>("advapi32", "LookupAccountSidA");
    if (!fn) { tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_); return FALSE; }
    return fn(nullptr, sid, name, nlen, dom, dlen, use);
}

static bool is_local_system_name_u16(const std::u16string &raw)
{
    if (raw.empty()) return true;
    std::u16string s = raw;
    if (s.size() >= 2 && s[0] == u'\\' && s[1] == u'\\') s.erase(0, 2);
    std::u16string sl = to_lower_u16(s);
    if (sl.empty() || sl == u"." || sl == u"localhost" || sl == u"127.0.0.1") return true;
    return sl == to_lower_u16(get_computer_name_u16());
}

static WINAPI BOOL tt_LookupPrivilegeDisplayNameW(const WCHAR *sys, const WCHAR *name, WCHAR *disp, DWORD *cch, DWORD *lang)
{
    if (sys) {
        std::u16string ss;
        if (!tt_peek_guest_wstr(sys, ss)) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
        if (!ss.empty() && !is_local_system_name_u16(ss)) {
            tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */);
            return FALSE;
        }
    }
    std::u16string nw;
    if (!name || !tt_peek_guest_wstr(name, nw) ||
        !cch || !tt_mem_writable(cch, sizeof(DWORD)) ||
        !lang || !tt_mem_writable(lang, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (nw.empty() || nw.size() > 64) { tt_set_last_error(ERR_NO_SUCH_PRIVILEGE_); return FALSE; }
    char aname[65];
    for (size_t i = 0; i < nw.size(); i++) {
        if (nw[i] >= 0x80u) { tt_set_last_error(ERR_NO_SUCH_PRIVILEGE_); return FALSE; }
        aname[i] = (char)nw[i];
    }
    aname[nw.size()] = '\0';
    const char *d = find_priv_display(aname);
    if (!d) { tt_set_last_error(ERR_NO_SUCH_PRIVILEGE_); return FALSE; }
    *lang = 0x0409u;
    size_t dlen = strlen(d);
    if (!disp || *cch <= dlen) {
        *cch = (DWORD)(dlen + 1);
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt_mem_writable(disp, (dlen + 1) * sizeof(WCHAR))) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    for (size_t i = 0; i <= dlen; i++) disp[i] = (WCHAR)(unsigned char)d[i];
    *cch = (DWORD)dlen;
    return TRUE;
}

static WINAPI BOOL tt_LookupPrivilegeDisplayNameA(const char *sys, const char *name, char *disp, DWORD *cch, DWORD *lang)
{
    if (sys) {
        std::string ss;
        bool oom = false;
        if (!tt_peek_guest_astr(sys, ss, false, &oom)) {
            tt_set_last_error(oom ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERR_INVALID_PARAMETER_);
            return FALSE;
        }
        if (!ss.empty()) {
            tt::A16 ws(ss.c_str());
            const WCHAR *wp = ws.c_str();
            if (!wp) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
            std::u16string u16;
            size_t wn = tt_wcslen(wp);
            if (!tt::try_str_reset_resize(u16, wn)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return FALSE; }
            if (wn) memcpy(&u16[0], wp, wn * sizeof(WCHAR));
            if (!is_local_system_name_u16(u16)) {
                tt_set_last_error(1722 /* RPC_S_SERVER_UNAVAILABLE */);
                return FALSE;
            }
        }
    }
    std::string na;
    bool na_oom = false;
    if (!name || !tt_peek_guest_astr(name, na, false, &na_oom) || !cch || !tt_mem_writable(cch, sizeof(DWORD)) ||
        !lang || !tt_mem_writable(lang, sizeof(DWORD))) {
        tt_set_last_error(na_oom ? 8 /* ERROR_NOT_ENOUGH_MEMORY */ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (na.empty() || na.size() > 64) { tt_set_last_error(ERR_NO_SUCH_PRIVILEGE_); return FALSE; }
    const char *d = find_priv_display(na.c_str());
    if (!d) { tt_set_last_error(ERR_NO_SUCH_PRIVILEGE_); return FALSE; }
    *lang = 0x0409u;
    size_t dlen = strlen(d);
    if (!disp || *cch <= dlen) {
        *cch = (DWORD)(dlen + 1);
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt_mem_writable(disp, dlen + 1)) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    memcpy(disp, d, dlen + 1);
    *cch = (DWORD)dlen;
    return TRUE;
}

/* ================================================================== 3. Trustee & ACLAPI extended */

static WINAPI void tt_BuildTrusteeWithObjectsAndNameA(TRUSTEE_A_E *t, OBJECTS_AND_NAME_A_ *on, int obj_type,
                                                      char *obj_type_name, char *inh_type_name, char *name)
{
    if (!t || !on || !tt_mem_writable(t, sizeof(*t)) || !tt_mem_writable(on, sizeof(*on))) return;
    DWORD present = 0;
    if (obj_type_name) present |= 1u;
    if (inh_type_name) present |= 2u;
    on->ObjectsPresent = present;
    on->ObjectType = obj_type;
    on->ObjectTypeName = obj_type_name;
    on->InheritedObjectTypeName = inh_type_name;
    on->ptstrName = name;
    t->pMultipleTrustee = nullptr;
    t->MultipleTrusteeOperation = 0;
    t->TrusteeForm = 4 /* TRUSTEE_IS_OBJECTS_AND_NAME */;
    t->TrusteeType = 0 /* TRUSTEE_IS_UNKNOWN */;
    t->ptstrName = (char *)on;
}

static WINAPI void tt_BuildTrusteeWithObjectsAndNameW(TRUSTEE_W_E *t, OBJECTS_AND_NAME_W_ *on, int obj_type,
                                                      WCHAR *obj_type_name, WCHAR *inh_type_name, WCHAR *name)
{
    if (!t || !on || !tt_mem_writable(t, sizeof(*t)) || !tt_mem_writable(on, sizeof(*on))) return;
    DWORD present = 0;
    if (obj_type_name) present |= 1u;
    if (inh_type_name) present |= 2u;
    on->ObjectsPresent = present;
    on->ObjectType = obj_type;
    on->ObjectTypeName = obj_type_name;
    on->InheritedObjectTypeName = inh_type_name;
    on->ptstrName = name;
    t->pMultipleTrustee = nullptr;
    t->MultipleTrusteeOperation = 0;
    t->TrusteeForm = 4 /* TRUSTEE_IS_OBJECTS_AND_NAME */;
    t->TrusteeType = 0 /* TRUSTEE_IS_UNKNOWN */;
    t->ptstrName = (WCHAR *)on;
}

static WINAPI void tt_BuildTrusteeWithObjectsAndSidA(TRUSTEE_A_E *t, OBJECTS_AND_SID_ *os,
                                                     GUID_EXT_ *obj_guid, GUID_EXT_ *inh_guid, void *sid)
{
    if (!t || !os || !tt_mem_writable(t, sizeof(*t)) || !tt_mem_writable(os, sizeof(*os))) return;
    DWORD present = 0;
    if (obj_guid && tt_mem_readable(obj_guid, sizeof(*obj_guid))) {
        memcpy(&os->ObjectTypeGuid, obj_guid, sizeof(*obj_guid));
        present |= 1u;
    } else {
        memset(&os->ObjectTypeGuid, 0, sizeof(os->ObjectTypeGuid));
    }
    if (inh_guid && tt_mem_readable(inh_guid, sizeof(*inh_guid))) {
        memcpy(&os->InheritedObjectTypeGuid, inh_guid, sizeof(*inh_guid));
        present |= 2u;
    } else {
        memset(&os->InheritedObjectTypeGuid, 0, sizeof(os->InheritedObjectTypeGuid));
    }
    os->ObjectsPresent = present;
    os->pSid = sid;
    t->pMultipleTrustee = nullptr;
    t->MultipleTrusteeOperation = 0;
    t->TrusteeForm = 3 /* TRUSTEE_IS_OBJECTS_AND_SID */;
    t->TrusteeType = 0;
    t->ptstrName = (char *)os;
}

static WINAPI void tt_BuildTrusteeWithObjectsAndSidW(TRUSTEE_W_E *t, OBJECTS_AND_SID_ *os,
                                                     GUID_EXT_ *obj_guid, GUID_EXT_ *inh_guid, void *sid)
{
    tt_BuildTrusteeWithObjectsAndSidA((TRUSTEE_A_E *)t, os, obj_guid, inh_guid, sid);
}

static DWORD audited_perms_from_acl_sid(const ACL_ *acl, const sid_buf &tsid, DWORD *succ, DWORD *fail_m)
{
    *succ = 0;
    *fail_m = 0;
    if (!acl) return ERR_SUCCESS_;
    NTSTATUS pst = 0;
    std::vector<BYTE> own;
    if (!acl_copy(own, acl, &pst)) return ERROR_INVALID_ACL;
    acl = (const ACL_ *)own.data();
    sid_buf everyone = make_sid(1, { 0 });
    const BYTE *p = (const BYTE *)acl + sizeof(ACL_);
    for (WORD i = 0; i < acl->AceCount; i++) {
        WORD sz = 0;
        memcpy(&sz, p + 2, 2);
        BYTE atype = p[0], aflags = p[1];
        /* DACL ACE types are invalid in a SACL passed to GetAuditedPermissionsFromAcl (Win11 26100). */
        if (atype == 0 || atype == 1 || atype == 4 || atype == 5 || atype == 6 ||
            (atype >= 9 && atype <= 12)) {
            *succ = 0;
            *fail_m = 0;
            return ERROR_INVALID_ACL;
        }
        if (!(aflags & 0x08u /* INHERIT_ONLY_ACE */)) {
            const BYTE *ace_sid = nullptr;
            DWORD mask = 0;
            if (atype == 2 /* SYSTEM_AUDIT_ACE_TYPE */ && sz >= 16) {
                memcpy(&mask, p + 4, 4);
                if (sid_valid(p + 8) && 8u + sid_len(p + 8) <= sz) ace_sid = p + 8;
            } else if (atype == 7 /* SYSTEM_AUDIT_OBJECT_ACE_TYPE */ && sz >= 20) {
                memcpy(&mask, p + 4, 4);
                DWORD oflags = 0;
                memcpy(&oflags, p + 8, 4);
                size_t off = 12 + ((oflags & 1u) ? 16 : 0) + ((oflags & 2u) ? 16 : 0);
                if (off + 8 <= sz && sid_valid(p + off) && off + sid_len(p + off) <= sz) ace_sid = p + off;
            }
            if (ace_sid && (sid_eq(ace_sid, tsid.b) || sid_eq(ace_sid, everyone.b))) {
                if (aflags & 0x40u) *succ |= mask;
                if (aflags & 0x80u) *fail_m |= mask;
            }
        }
        p += sz;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_GetAuditedPermissionsFromAclW(ACL_ *acl, TRUSTEE_W_E *t, DWORD *succ, DWORD *fail_m)
{
    if (!t || !succ || !fail_m || !tt_mem_writable(succ, sizeof(DWORD)) || !tt_mem_writable(fail_m, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    sid_buf s{};
    if (!resolve_trustee_sid_w(t, s)) return ERR_INVALID_PARAMETER_;
    return audited_perms_from_acl_sid(acl, s, succ, fail_m);
}

static WINAPI DWORD tt_GetAuditedPermissionsFromAclA(ACL_ *acl, TRUSTEE_A_E *t, DWORD *succ, DWORD *fail_m)
{
    if (!t || !succ || !fail_m || !tt_mem_writable(succ, sizeof(DWORD)) || !tt_mem_writable(fail_m, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    sid_buf s{};
    if (!resolve_trustee_sid_a(t, s)) return ERR_INVALID_PARAMETER_;
    return audited_perms_from_acl_sid(acl, s, succ, fail_m);
}

template <class T> static T *alloc_sid_trustee(const BYTE *sid)
{
    if (!sid || !sid_valid(sid)) return nullptr;
    DWORD slen = sid_len(sid);
    BYTE *blk = (BYTE *)tt_local_alloc(sizeof(T) + slen, true);
    if (!blk) return nullptr;
    T *t = (T *)blk;
    BYTE *sdst = blk + sizeof(T);
    memcpy(sdst, sid, slen);
    t->TrusteeForm = 0 /* TRUSTEE_IS_SID */;
    t->TrusteeType = 0;
    t->ptstrName = (decltype(t->ptstrName))sdst;
    return t;
}

template <class T, class EA> static DWORD lookup_sd_parts_impl(T **owner, T **group, ULONG *acnt, EA **alist,
                                                               ULONG *scnt, EA **slist, SD_ *sd)
{
    /* Probe all caller output pointers before allocating anything. */
    if ((owner && !tt_mem_writable(owner, sizeof(void *))) ||
        (group && !tt_mem_writable(group, sizeof(void *))) ||
        (acnt && !tt_mem_writable(acnt, sizeof(ULONG))) ||
        (alist && !tt_mem_writable(alist, sizeof(void *))) ||
        (scnt && !tt_mem_writable(scnt, sizeof(ULONG))) ||
        (slist && !tt_mem_writable(slist, sizeof(void *))))
        return ERR_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    sd_snap v;
    bool bad_acl = false;
    if (!sd_copy(v, sd, &pst, &bad_acl)) return pst ? ERR_INVALID_PARAMETER_ : bad_acl ? ERROR_INVALID_ACL : ERROR_INVALID_SECURITY_DESCR;

    T *ow = nullptr, *gr = nullptr;
    ULONG ac = 0, sc = 0;
    EA *al = nullptr, *sl = nullptr;
    DWORD err = ERR_SUCCESS_;

    if (owner && v.part[0]) {
        ow = alloc_sid_trustee<T>(v.part[0]);
        if (!ow) err = ERR_NOT_ENOUGH_MEMORY_;
    }
    if (!err && group && v.part[1]) {
        gr = alloc_sid_trustee<T>(v.part[1]);
        if (!gr) err = ERR_NOT_ENOUGH_MEMORY_;
    }
    auto get_entries = api<DWORD (WINAPI *)(ACL_ *, ULONG *, EA **)>("advapi32", "GetExplicitEntriesFromAclW");
    if (!err && acnt && alist && v.part[3] && get_entries) {
        err = get_entries((ACL_ *)v.part[3], &ac, &al);
    }
    if (!err && scnt && slist && v.part[2] && get_entries) {
        err = get_entries((ACL_ *)v.part[2], &sc, &sl);
    }
    if (err) {
        if (ow) tt_heap_free(ow);
        if (gr) tt_heap_free(gr);
        if (al) tt_heap_free(al);
        if (sl) tt_heap_free(sl);
        if (owner) *owner = nullptr;
        if (group) *group = nullptr;
        if (acnt) *acnt = 0;
        if (alist) *alist = nullptr;
        if (scnt) *scnt = 0;
        if (slist) *slist = nullptr;
        return err;
    }
    if (owner) *owner = ow;
    if (group) *group = gr;
    if (acnt) *acnt = ac;
    if (alist) *alist = al;
    if (scnt) *scnt = sc;
    if (slist) *slist = sl;
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_LookupSecurityDescriptorPartsW(TRUSTEE_W_E **owner, TRUSTEE_W_E **group,
                                                      ULONG *acnt, EXPLICIT_ACCESS_W_E **alist,
                                                      ULONG *scnt, EXPLICIT_ACCESS_W_E **slist, SD_ *sd)
{
    return lookup_sd_parts_impl(owner, group, acnt, alist, scnt, slist, sd);
}

static WINAPI DWORD tt_LookupSecurityDescriptorPartsA(TRUSTEE_A_E **owner, TRUSTEE_A_E **group,
                                                      ULONG *acnt, EXPLICIT_ACCESS_A_E **alist,
                                                      ULONG *scnt, EXPLICIT_ACCESS_A_E **slist, SD_ *sd)
{
    return lookup_sd_parts_impl(owner, group, acnt, alist, scnt, slist, sd);
}

[[gnu::noinline]] static bool poke_ptr_ext(void *dst, void *val) { return tt_poke_copy(dst, &val, sizeof val); }

static bool peek_sd_snap_ext(const SD_ *sd, sd_snap &v)
{
    v.err = 0; v.bad = nullptr; v.used = 0;
    for (int i = 0; i < 4; i++) v.part[i] = nullptr;
    if (!sd) return false;
    DWORD h = 0;
    if (!tt_peek_copy(&h, sd, sizeof h)) return false;
    v.rev = (BYTE)h; v.sbz1 = (BYTE)(h >> 8); v.ctrl = (WORD)(h >> 16);
    if (v.rev != 1u) return false;
    const bool rel = (v.ctrl & 0x8000u) != 0;
    const BYTE *src[4] = {};
    if (rel) {
        DWORD off[4] = {};
        if (!tt_peek_copy(off, (const BYTE *)sd + 4, sizeof off)) return false;
        for (int i = 0; i < 4; i++) {
            if (off[i] && ((off[i] & 3u) || off[i] < 20u)) return false;
            src[i] = off[i] ? (const BYTE *)((uintptr_t)sd + off[i]) : nullptr;
            if (src[i] && src[i] < (const BYTE *)sd) return false;
        }
    } else {
        if (!tt_peek_copy(src, (const BYTE *)sd + offsetof(SD_, Owner), sizeof src)) return false;
    }
    if (!(v.ctrl & 0x10u)) src[2] = nullptr;
    if (!(v.ctrl & 0x04u)) src[3] = nullptr;
    BYTE head[4][8] = {};
    size_t len[4] = {}, total = 0;
    for (int i = 0; i < 4; i++) {
        if (!src[i]) continue;
        if (!tt_peek_copy(head[i], src[i], 8)) return false;
        if (i < 2) {
            if (head[i][0] != 1u || head[i][1] > 15u) return false;
            len[i] = 8u + 4u * (size_t)head[i][1];
        } else {
            len[i] = tt_rd16_le(head[i] + 2);
            if (len[i] < 8u) return false;
        }
        size_t padded = (len[i] + 3u) & ~(size_t)3u;
        if (!tt::checked_add(total, padded, &total)) return false;
    }
    v.used = total;
    BYTE *at = v.small;
    if (total > sizeof v.small) {
        if (!tt::try_vec_grow(v.big, total)) { v.err = ERR_NOT_ENOUGH_MEMORY_; return false; }
        v.big.resize(total);
        at = v.big.data();
    }
    for (int i = 0; i < 4; i++) {
        if (!len[i]) continue;
        if (!tt_peek_copy(at, src[i], len[i])) return false;
        memcpy(at, head[i], 8);
        if (i >= 2 && !acl_ok(reinterpret_cast<const ACL_ *>(at))) return false;
        v.part[i] = at;
        at += (len[i] + 3u) & ~(size_t)3u;
    }
    return true;
}

template <class C, class T> static DWORD fill_sec_info_ex(SD_ *sd, DWORD info,
                                                          ACTRL_ALIST_<C, T> **acc_out, ACTRL_ALIST_<C, T> **aud_out,
                                                          C **owner_out, C **group_out)
{
    sd_snap v{};
    if (!peek_sd_snap_ext(sd, v)) return v.err ? v.err : ERROR_INVALID_SECURITY_DESCR;
    /* Probe all caller output pointers before allocating anything. */
    if ((owner_out && !tt_mem_writable(owner_out, sizeof(void *))) ||
        (group_out && !tt_mem_writable(group_out, sizeof(void *))) ||
        (acc_out && !tt_mem_writable(acc_out, sizeof(void *))) ||
        (aud_out && !tt_mem_writable(aud_out, sizeof(void *))))
        return ERR_INVALID_PARAMETER_;

    C *ow = nullptr, *gr = nullptr;
    ACTRL_ALIST_<C, T> *ac = nullptr, *au = nullptr;
    bool oom = false;

    if (owner_out && (info & 1u) && v.part[0]) {
        ow = tt_sid_to_local_str<C>(v.part[0]);
        if (!ow) oom = true;
    }
    if (!oom && group_out && (info & 2u) && v.part[1]) {
        gr = tt_sid_to_local_str<C>(v.part[1]);
        if (!gr) oom = true;
    }
    if (!oom && acc_out && (info & 4u)) {
        ac = tt_acl_to_actrl_alist<ACTRL_ALIST_<C, T>>(v.part[3], v.ctrl, false);
        if (!ac) oom = true;
    }
    if (!oom && aud_out && (info & 8u)) {
        au = tt_acl_to_actrl_alist<ACTRL_ALIST_<C, T>>(v.part[2], v.ctrl, true);
        if (!au) oom = true;
    }
    auto free_all = [&]() {
        if (ow) tt_heap_free(ow);
        if (gr) tt_heap_free(gr);
        if (ac) tt_heap_free(ac);
        if (au) tt_heap_free(au);
        if (owner_out) (void)poke_ptr_ext(owner_out, nullptr);
        if (group_out) (void)poke_ptr_ext(group_out, nullptr);
        if (acc_out) (void)poke_ptr_ext(acc_out, nullptr);
        if (aud_out) (void)poke_ptr_ext(aud_out, nullptr);
    };
    if (oom) {
        free_all();
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    if ((owner_out && !poke_ptr_ext(owner_out, ow)) ||
        (group_out && !poke_ptr_ext(group_out, gr)) ||
        (acc_out && !poke_ptr_ext(acc_out, ac)) ||
        (aud_out && !poke_ptr_ext(aud_out, au))) {
        free_all();
        return ERR_NOACCESS_;
    }
    return ERR_SUCCESS_;
}

static bool valid_sec_provider_w(const WCHAR *prov)
{
    if (!prov) return true;
    std::u16string ps;
    if (!tt_peek_guest_wstr(prov, ps) || ps.size() != 26) return false;
    return tt_u16_ascii_ieq(reinterpret_cast<const WCHAR *>(ps.data()), 26, "windows nt access provider");
}
static bool valid_sec_provider_a(const char *prov)
{
    if (!prov) return true;
    std::string ps;
    return tt_peek_guest_astr(prov, ps) && tt_ascii_strcasecmp(ps.c_str(), "Windows NT Access Provider") == 0;
}

static WINAPI DWORD tt_GetSecurityInfoExW(HANDLE h, int obj_type, DWORD info, const WCHAR *prov, const WCHAR *prop,
                                          ACTRL_ALIST_<WCHAR, TRUSTEE_W_E> **acc, ACTRL_ALIST_<WCHAR, TRUSTEE_W_E> **aud,
                                          WCHAR **owner, WCHAR **group)
{
    (void)prop;
    if (!valid_sec_provider_w(prov)) return ERR_BAD_PROVIDER_;
    typedef DWORD (WINAPI *gsi_t)(HANDLE, int, DWORD, void **, void **, void **, void **, void **);
    auto gsi = api<gsi_t>("advapi32", "GetSecurityInfo");
    if (!gsi) return ERR_CALL_NOT_IMPLEMENTED_;
    void *sd = nullptr;
    DWORD err = gsi(h, obj_type, info, nullptr, nullptr, nullptr, nullptr, &sd);
    if (err) return err;
    err = fill_sec_info_ex<WCHAR, TRUSTEE_W_E>((SD_ *)sd, info, acc, aud, owner, group);
    if (sd) tt_heap_free(sd);
    return err;
}

static WINAPI DWORD tt_GetSecurityInfoExA(HANDLE h, int obj_type, DWORD info, const char *prov, const char *prop,
                                          ACTRL_ALIST_<char, TRUSTEE_A_E> **acc, ACTRL_ALIST_<char, TRUSTEE_A_E> **aud,
                                          char **owner, char **group)
{
    (void)prop;
    if (!valid_sec_provider_a(prov)) return ERR_BAD_PROVIDER_;
    typedef DWORD (WINAPI *gsi_t)(HANDLE, int, DWORD, void **, void **, void **, void **, void **);
    auto gsi = api<gsi_t>("advapi32", "GetSecurityInfo");
    if (!gsi) return ERR_CALL_NOT_IMPLEMENTED_;
    void *sd = nullptr;
    DWORD err = gsi(h, obj_type, info, nullptr, nullptr, nullptr, nullptr, &sd);
    if (err) return err;
    err = fill_sec_info_ex<char, TRUSTEE_A_E>((SD_ *)sd, info, acc, aud, owner, group);
    if (sd) tt_heap_free(sd);
    return err;
}

static WINAPI DWORD tt_GetNamedSecurityInfoExW(const WCHAR *name, int obj_type, DWORD info, const WCHAR *prov, const WCHAR *prop,
                                               ACTRL_ALIST_<WCHAR, TRUSTEE_W_E> **acc, ACTRL_ALIST_<WCHAR, TRUSTEE_W_E> **aud,
                                               WCHAR **owner, WCHAR **group)
{
    (void)prop;
    if (!name) return ERR_INVALID_PARAMETER_;
    if (!valid_sec_provider_w(prov)) return ERR_BAD_PROVIDER_;
    typedef DWORD (WINAPI *gnsi_t)(const WCHAR *, int, DWORD, void **, void **, void **, void **, void **);
    auto gnsi = api<gnsi_t>("advapi32", "GetNamedSecurityInfoW");
    if (!gnsi) return ERR_CALL_NOT_IMPLEMENTED_;
    void *sd = nullptr;
    DWORD err = gnsi(name, obj_type, info, nullptr, nullptr, nullptr, nullptr, &sd);
    if (err) return err;
    err = fill_sec_info_ex<WCHAR, TRUSTEE_W_E>((SD_ *)sd, info, acc, aud, owner, group);
    if (sd) tt_heap_free(sd);
    return err;
}

static WINAPI DWORD tt_GetNamedSecurityInfoExA(const char *name, int obj_type, DWORD info, const char *prov, const char *prop,
                                               ACTRL_ALIST_<char, TRUSTEE_A_E> **acc, ACTRL_ALIST_<char, TRUSTEE_A_E> **aud,
                                               char **owner, char **group)
{
    (void)prop;
    if (!name) return ERR_INVALID_PARAMETER_;
    if (!valid_sec_provider_a(prov)) return ERR_BAD_PROVIDER_;
    typedef DWORD (WINAPI *gnsi_t)(const char *, int, DWORD, void **, void **, void **, void **, void **);
    auto gnsi = api<gnsi_t>("advapi32", "GetNamedSecurityInfoA");
    if (!gnsi) return ERR_CALL_NOT_IMPLEMENTED_;
    void *sd = nullptr;
    DWORD err = gnsi(name, obj_type, info, nullptr, nullptr, nullptr, nullptr, &sd);
    if (err) return err;
    err = fill_sec_info_ex<char, TRUSTEE_A_E>((SD_ *)sd, info, acc, aud, owner, group);
    if (sd) tt_heap_free(sd);
    return err;
}

/* ---- TreeSetNamedSecurityInfoW / TreeResetNamedSecurityInfoW ---- */
typedef void (WINAPI *fn_progress_t)(WCHAR *obj_name, DWORD status, int *invoke_setting, void *args, BOOL sec_set);

static bool parse_named_reg_key_u16(const std::u16string &full, HANDLE &hive_out, std::u16string &sub_out)
{
    std::u16string s = full;
    if (s.size() >= 2 && s[0] == u'\\' && s[1] == u'\\') {
        size_t sl = s.find(u'\\', 2);
        if (sl == std::u16string::npos) return false;
        if (!is_local_system_name_u16(s.substr(2, sl - 2))) return false;
        s = s.substr(sl + 1);
    }
    size_t sl = s.find(u'\\');
    std::u16string root = to_lower_u16(sl == std::u16string::npos ? s : s.substr(0, sl));
    sub_out = (sl == std::u16string::npos) ? std::u16string() : s.substr(sl + 1);
    if (root == u"classes_root" || root == u"hkey_classes_root")           hive_out = (HANDLE)(LONG_PTR)(int)0x80000000;
    else if (root == u"current_user" || root == u"hkey_current_user")      hive_out = (HANDLE)(LONG_PTR)(int)0x80000001;
    else if (root == u"machine" || root == u"hkey_local_machine")          hive_out = (HANDLE)(LONG_PTR)(int)0x80000002;
    else if (root == u"users" || root == u"hkey_users")                    hive_out = (HANDLE)(LONG_PTR)(int)0x80000003;
    else if (root == u"current_config" || root == u"hkey_current_config")  hive_out = (HANDLE)(LONG_PTR)(int)0x80000005;
    else return false;
    return true;
}

static bool strip_inherited_aces_acl(const ACL_ *acl, std::vector<BYTE> &out)
{
    out.clear();
    std::vector<BYTE> kept;
    WORD cnt = 0;
    BYTE rev = 2;
    ACL_ h{};
    if (acl && tt_peek_copy(&h, acl, sizeof h) && h.AclSize >= sizeof h) {
        std::vector<BYTE> snap;
        if (!tt::try_vec_grow(snap, h.AclSize)) return false;
        snap.resize(h.AclSize);
        if (tt_peek_copy(snap.data(), acl, h.AclSize)) {
            memcpy(snap.data(), &h, sizeof h);
            const ACL_ *sacl = reinterpret_cast<const ACL_ *>(snap.data());
            if (acl_ok(sacl, h)) {
                rev = h.AclRevision;
                const BYTE *p = snap.data() + sizeof(ACL_);
                for (WORD i = 0; i < h.AceCount; i++) {
                    WORD sz = 0;
                    memcpy(&sz, p + 2, 2);
                    if (!(p[1] & 0x10u /* INHERITED_ACE */)) {
                        if (!tt::try_vec_grow(kept, kept.size() + sz)) return false;
                        kept.insert(kept.end(), p, p + sz);
                        cnt++;
                    }
                    p += sz;
                }
            }
        }
    }
    if (kept.size() > 0xFFFFu - sizeof(ACL_)) return false;
    size_t total = sizeof(ACL_) + kept.size();
    if (!tt::try_vec_grow(out, total)) return false;
    out.resize(total);
    ACL_ hdr{};
    hdr.AclRevision = rev;
    hdr.AclSize = (WORD)total;
    hdr.AceCount = cnt;
    memcpy(out.data(), &hdr, sizeof hdr);
    if (!kept.empty()) memcpy(out.data() + sizeof(ACL_), kept.data(), kept.size());
    return true;
}

static DWORD tree_apply_security(WCHAR *root_name, int obj_type, DWORD info,
                                 void *owner, void *group, ACL_ *dacl, ACL_ *sacl,
                                 DWORD action, fn_progress_t progress, int pis, void *args)
{
    std::u16string root_str;
    bool root_oom = false;
    if (!root_name || !tt_peek_guest_wstr(root_name, root_str, false, &root_oom) || root_str.empty())
        return root_oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
    if (obj_type != 1 /* SE_FILE_OBJECT */ && obj_type != 4 /* SE_REGISTRY_KEY */)
        return ERR_INVALID_PARAMETER_;
    if (progress && !tt_code_callable((const void *)progress))
        return ERR_INVALID_PARAMETER_;
    typedef DWORD (WINAPI *snsi_t)(WCHAR *, int, DWORD, void *, void *, ACL_ *, ACL_ *);
    typedef DWORD (WINAPI *gnsi_t)(const WCHAR *, int, DWORD, void **, void **, void **, void **, void **);
    auto snsi = api<snsi_t>("advapi32", "SetNamedSecurityInfoW");
    auto gnsi = api<gnsi_t>("advapi32", "GetNamedSecurityInfoW");
    auto ropen = api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
    auto rclose = api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
    if (!snsi) return ERR_CALL_NOT_IMPLEMENTED_;

    static const std::vector<BYTE> empty_acl = make_acl({}, 0, 2);
    DWORD first_err = ERR_SUCCESS_;
    int setting = pis;

    auto apply_one = [&](const std::u16string &cur, bool is_root) -> DWORD {
        if (is_root || action == 1 /* TREE_SEC_INFO_SET */) {
            return snsi((WCHAR *)cur.c_str(), obj_type, info, owner, group, dacl, sacl);
        }
        /* Descendant under RESET (2) or RESET_KEEP_EXPLICIT (3): unprotect ACLs so root inheritance propagates. */
        DWORD child_info = info;
        ACL_ *child_dacl = dacl;
        ACL_ *child_sacl = sacl;
        std::vector<BYTE> kept_dacl, kept_sacl;
        if (info & 4u /* DACL_SECURITY_INFORMATION */) {
            child_info = (child_info & ~0x80000000u /* PROTECTED_DACL */) | 0x20000000u /* UNPROTECTED_DACL */;
            if (action == 3 /* TREE_SEC_INFO_RESET_KEEP_EXPLICIT */ && gnsi) {
                void *old_d = nullptr, *old_sd = nullptr;
                if (gnsi((const WCHAR *)cur.c_str(), obj_type, 4u, nullptr, nullptr, &old_d, nullptr, &old_sd) == 0) {
                    bool ok = strip_inherited_aces_acl((const ACL_ *)old_d, kept_dacl);
                    if (old_sd) tt_heap_free(old_sd);
                    if (!ok) return ERR_NOT_ENOUGH_MEMORY_;
                    child_dacl = (ACL_ *)kept_dacl.data();
                } else {
                    child_dacl = (ACL_ *)const_cast<BYTE *>(empty_acl.data());
                }
            } else {
                child_dacl = (ACL_ *)const_cast<BYTE *>(empty_acl.data());
            }
        }
        if (info & 8u /* SACL_SECURITY_INFORMATION */) {
            child_info = (child_info & ~0x40000000u /* PROTECTED_SACL */) | 0x10000000u /* UNPROTECTED_SACL */;
            if (action == 3 && gnsi) {
                void *old_s = nullptr, *old_sd = nullptr;
                if (gnsi((const WCHAR *)cur.c_str(), obj_type, 8u, nullptr, nullptr, nullptr, &old_s, &old_sd) == 0) {
                    bool ok = strip_inherited_aces_acl((const ACL_ *)old_s, kept_sacl);
                    if (old_sd) tt_heap_free(old_sd);
                    if (!ok) return ERR_NOT_ENOUGH_MEMORY_;
                    child_sacl = (ACL_ *)kept_sacl.data();
                } else {
                    child_sacl = (ACL_ *)const_cast<BYTE *>(empty_acl.data());
                }
            } else {
                child_sacl = (ACL_ *)const_cast<BYTE *>(empty_acl.data());
            }
        }
        return snsi((WCHAR *)cur.c_str(), obj_type, child_info, owner, group, child_dacl, child_sacl);
    };

    /* The order and the calls of Win11 26100 (sweep156 tree rows): an object is called for after everything in it, the root
     * last; each but the first of its parent also before it is changed (status 0, not set). An object whose list is refused gets
     * the change and status 5, what is in it is left alone, and that is no error of the whole call. */
    auto call = [&](const std::u16string &cur, DWORD status, BOOL set) {
        if (!progress || !(setting == 2 /* ProgressInvokeEveryObject */ || (setting == 3 /* ProgressInvokeOnError */ && status))) return 0;
        size_t wbytes = (cur.size() + 1) * sizeof(WCHAR);
        size_t next_off = (wbytes + 15u) & ~(size_t)15u;
        BYTE *gbuf = (BYTE *)tt_heap_alloc(next_off + sizeof(int), false);
        if (!gbuf) { if (!first_err) first_err = ERR_NOT_ENOUGH_MEMORY_; return -1; }
        WCHAR *gname = (WCHAR *)gbuf;
        int *gnext = (int *)(gbuf + next_off);
        memcpy(gname, cur.c_str(), wbytes);
        *gnext = setting;
        tt::UnwindUndo gbuf_undo(gbuf, tt_heap_free);
        { tt::AppCall app; progress(gname, status, gnext, args, set); }
        int next = *gnext;
        gbuf_undo.end();
        tt_heap_free(gbuf);
        if (next != 4 /* ProgressCancelOperation */ && next != 5 /* ProgressRetryOperation */) setting = next;
        return next;
    };
    /* (a key deleted between its opening and its change: ERROR_INVALID_HANDLE, src/security_objects.cpp key_store_handle) */
    auto vanished = [&](DWORD e) { return tt_reg_gone((LONG)e) || (obj_type == 1 ? e == ERR_PATH_NOT_FOUND_ : e == 6 /* ERROR_INVALID_HANDLE */); };
    struct Object { std::u16string name; DWORD err, list_err; std::vector<std::u16string> in; size_t next; };
    std::unique_ptr<std::vector<Object>> path_box(new (std::nothrow) std::vector<Object>());
    if (!path_box) return ERR_NOT_ENOUGH_MEMORY_;
    tt::UnwindUndo path_u(path_box.get(), [](void *p) { delete static_cast<std::vector<Object> *>(p); });
    auto &path = *path_box;   /* from the root to the object at work */
    /* changes the object and lists what is in it; false: deleted before its turn, nothing is left to change */
    auto enter = [&](std::u16string cur) {
        const bool is_root = path.empty();
        Object o = { std::move(cur), 0, 0, {}, 0 };
        /* opened before the change, which may take the right to list the subkeys away; listed after it, so that a subkey
         * made meanwhile has the new rights by inheritance or is in the list */
        HANDLE hk = nullptr, hive = nullptr;
        std::u16string sub;
        const bool is_key = obj_type == 4 && parse_named_reg_key_u16(o.name, hive, sub);
        LONG kerr = is_key ? ropen(hive, (const WCHAR *)sub.c_str(), 0, 0x0008 /* KEY_ENUMERATE_SUB_KEYS */, &hk) : 0;
        o.err = apply_one(o.name, is_root);
        if (!is_root && vanished(o.err)) { if (hk) rclose(hk); return false; }
        if (is_key) {
            std::vector<std::u16string> names;
            if (kerr && (is_root || action != 1 /* TREE_SEC_INFO_SET */)) kerr = ropen(hive, (const WCHAR *)sub.c_str(), 0, 0x0008, &hk);
            if (!kerr) kerr = tt_reg_list_keys(hk, names);
            if (!tt_reg_gone(kerr)) o.list_err = (DWORD)kerr;
            for (const auto &n : names) o.in.push_back(o.name + (o.name.back() == u'\\' ? u"" : u"\\") + n);
            if (hk) rclose(hk);
        } else if (obj_type == 1) {
            tt::KeepErrno keep_errno;
            tt::U8 u8((const WCHAR *)o.name.c_str());
            char *upath = tt_win_to_unix(u8.c_str());
            struct stat st{};
            if (upath && lstat(upath, &st) == 0 && S_ISDIR(st.st_mode)) {
                if (DIR *d = opendir(upath)) {
                    while (struct dirent *de = readdir(d)) {
                        if (!strcmp(de->d_name, ".") || !strcmp(de->d_name, "..")) continue;
                        o.in.push_back(o.name + (o.name.back() == u'\\' || o.name.back() == u'/' ? u"" : u"\\") + tt_utf8_to_u16(de->d_name));
                    }
                    closedir(d);
                } else if (errno != ENOENT) o.list_err = tt_errno_to_win(errno);
            }
            free(upath);
        }
        path.push_back(std::move(o));
        return true;
    };
    enter(std::move(root_str));
    while (!path.empty()) {
        Object &o = path.back();
        if (o.next < o.in.size()) {
            const bool first = !o.next;
            if (!first) {
                int cn = call(o.in[o.next], 0, FALSE);
                if (cn < 0 || cn == 4) return first_err;
            }
            std::u16string cur = std::move(o.in[o.next++]);
            enter(std::move(cur));   /* (o is no longer valid) */
            continue;
        }
        int next = call(o.name, o.err ? o.err : o.list_err, o.err == 0);
        if (next < 0) return first_err;
        if (next == 4) return o.err;
        if (next == 5) o.err = apply_one(o.name, path.size() == 1);
        if (o.err && !first_err && !(path.size() > 1 && vanished(o.err))) first_err = o.err;
        path.pop_back();
    }
    return first_err;
}

static WINAPI DWORD tt_TreeSetNamedSecurityInfoW(WCHAR *name, int type, DWORD info,
                                                 void *owner, void *group, ACL_ *dacl, ACL_ *sacl,
                                                 DWORD action, fn_progress_t progress, int pis, void *args)
{
    if (action != 1 /* TREE_SEC_INFO_SET */ && action != 2 /* TREE_SEC_INFO_RESET */ &&
        action != 3 /* TREE_SEC_INFO_RESET_KEEP_EXPLICIT */)
        return ERR_INVALID_PARAMETER_;
    return tree_apply_security(name, type, info, owner, group, dacl, sacl, action, progress, pis, args);
}

static WINAPI DWORD tt_TreeResetNamedSecurityInfoW(WCHAR *name, int type, DWORD info,
                                                   void *owner, void *group, ACL_ *dacl, ACL_ *sacl,
                                                   BOOL keep_explicit, fn_progress_t progress, int pis, void *args)
{
    DWORD action = keep_explicit ? 3u /* TREE_SEC_INFO_RESET_KEEP_EXPLICIT */ : 2u /* TREE_SEC_INFO_RESET */;
    return tree_apply_security(name, type, info, owner, group, dacl, sacl, action, progress, pis, args);
}

/* ================================================================== 4. Audit Alarms */

static WINAPI BOOL tt_AccessCheckAndAuditAlarmW(const WCHAR *subsys, void *handle_id, WCHAR *obj_type, WCHAR *obj_name,
                                                 SD_ *sd, DWORD desired, GENERIC_MAPPING_ *mapping, BOOL creation,
                                                 DWORD *granted, BOOL *status, BOOL *gen_on_close)
{
    (void)handle_id; (void)obj_type; (void)obj_name; (void)creation;
    if (!subsys || !granted || !status || !gen_on_close ||
        !tt_mem_writable(granted, sizeof(DWORD)) || !tt_mem_writable(status, sizeof(BOOL)) ||
        !tt_mem_writable(gen_on_close, sizeof(BOOL))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *gen_on_close = FALSE;
    /* recorded: q1440.check.AccessCheckAndAuditAlarm* (sweep164), q1440.as_system.* (sweep165) */
    if (!TT_64 && sd && !tt_mem_readable(sd, sizeof(SD_))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }   /* WOW64 */
    if (!TokRef((HANDLE)(LONG_PTR)-5)) { tt_set_last_error(1309 /* ERROR_NO_IMPERSONATION_TOKEN */); return FALSE; }
    if (!token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD); return FALSE; }
    sd_snap v;
    if (!sd || !sd_copy(v, sd)) { tt_set_last_error(sd ? v.err : ERROR_INVALID_SECURITY_DESCR); return FALSE; }
    *granted = 0;
    *status = FALSE;
    if (!mapping || !tt_mem_readable(mapping, sizeof(*mapping))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    GENERIC_MAPPING_ gm{};
    if (!tt_peek_copy(&gm, mapping, sizeof gm)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD g = 0;
    DWORD err = object_access_tok(v, desired, &gm, &g, -6, false /* generic rights in an ACE grant nothing, as in AccessCheck */);
    if (err == 0) {
        *granted = g;
        *status = TRUE;
    } else if (err == ERR_ACCESS_DENIED_) {
        *granted = 0;
        *status = FALSE;
        tt_set_last_error(ERR_ACCESS_DENIED_);
    } else {
        tt_set_last_error(err);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AccessCheckAndAuditAlarmA(const char *subsys, void *handle_id, char *obj_type, char *obj_name,
                                                 SD_ *sd, DWORD desired, GENERIC_MAPPING_ *mapping, BOOL creation,
                                                 DWORD *granted, BOOL *status, BOOL *gen_on_close)
{
    std::string sb;
    bool oom = false;
    if (!subsys || !tt_peek_guest_astr(subsys, sb, false, &oom)) {
        tt_set_last_error(oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::A16 ws(sb.c_str());
    if (!ws.c_str()) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
    return tt_AccessCheckAndAuditAlarmW(ws.c_str(), handle_id, nullptr, nullptr, sd, desired, mapping,
                                        creation, granted, status, gen_on_close);
}

static WINAPI BOOL tt_ObjectOpenAuditAlarmW(const WCHAR *subsys, void *id, WCHAR *type, WCHAR *name, SD_ *sd,
                                            HANDLE tok, DWORD desired, DWORD granted, void *privs, BOOL creation,
                                            BOOL access_granted, BOOL *gen_on_close)
{
    (void)id; (void)type; (void)name; (void)sd; (void)tok; (void)desired; (void)granted; (void)privs; (void)creation; (void)access_granted;
    if (!subsys || !gen_on_close || !tt_mem_writable(gen_on_close, sizeof(BOOL))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *gen_on_close = FALSE;
    return TRUE;
}

static WINAPI BOOL tt_ObjectOpenAuditAlarmA(const char *subsys, void *id, char *type, char *name, SD_ *sd,
                                            HANDLE tok, DWORD desired, DWORD granted, void *privs, BOOL creation,
                                            BOOL access_granted, BOOL *gen_on_close)
{
    (void)id; (void)type; (void)name; (void)sd; (void)tok; (void)desired; (void)granted; (void)privs; (void)creation; (void)access_granted;
    if (!subsys || !gen_on_close || !tt_mem_writable(gen_on_close, sizeof(BOOL))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *gen_on_close = FALSE;
    return TRUE;
}

static WINAPI BOOL tt_ObjectCloseAuditAlarmW(const WCHAR *subsys, void *id, BOOL gen_on_close)
{
    (void)subsys; (void)id;
    if (!gen_on_close) return TRUE;
    if (!priv_enabled(21 /* SeAuditPrivilege */)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ObjectCloseAuditAlarmA(const char *subsys, void *id, BOOL gen_on_close)
{
    (void)subsys; (void)id;
    if (!gen_on_close) return TRUE;
    if (!priv_enabled(21 /* SeAuditPrivilege */)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ObjectDeleteAuditAlarmW(const WCHAR *subsys, void *id, BOOL gen_on_close)
{
    (void)subsys; (void)id;
    if (!gen_on_close) return TRUE;
    if (!priv_enabled(21 /* SeAuditPrivilege */)) { tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ObjectPrivilegeAuditAlarmW(const WCHAR *subsys, void *id, HANDLE tok, DWORD desired, void *privs, BOOL granted)
{
    (void)id; (void)tok; (void)desired; (void)privs; (void)granted;
    if (!subsys) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_ObjectPrivilegeAuditAlarmA(const char *subsys, void *id, HANDLE tok, DWORD desired, void *privs, BOOL granted)
{
    (void)id; (void)tok; (void)desired; (void)privs; (void)granted;
    if (!subsys) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_PrivilegedServiceAuditAlarmW(const WCHAR *subsys, const WCHAR *svc, HANDLE tok, void *privs, BOOL granted)
{
    (void)svc; (void)tok; (void)privs; (void)granted;
    if (!subsys) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_PrivilegedServiceAuditAlarmA(const char *subsys, const char *svc, HANDLE tok, void *privs, BOOL granted)
{
    (void)svc; (void)tok; (void)privs; (void)granted;
    if (!subsys) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    return TRUE;
}

/* ================================================================== 5. LSA & Audit Policy */

extern bool tt_audit_lookup_category_for_sub(const void *sub_guid16, void *cat_guid16_out);

static WINAPI BOOLEAN tt_AuditQuerySystemPolicy(const GUID_EXT_ *guids, ULONG count, AUDIT_POLICY_INFORMATION_ **policy)
{
    size_t gbytes = 0;
    if (!guids || count == 0 || !policy ||
        !tt_mem_writable(policy, sizeof(void *)) ||
        !tt::checked_mul((size_t)count, sizeof(GUID_EXT_), &gbytes) ||
        !tt_mem_readable(guids, gbytes)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    *policy = nullptr;
    size_t sz = 0;
    if (!tt::checked_mul((size_t)count, sizeof(AUDIT_POLICY_INFORMATION_), &sz)) {
        tt_set_last_error(ERR_OUTOFMEMORY_);
        return FALSE;
    }
    auto *out = (AUDIT_POLICY_INFORMATION_ *)tt_heap_alloc(sz, true);
    if (!out) { tt_set_last_error(ERR_OUTOFMEMORY_); return FALSE; }
    for (ULONG i = 0; i < count; i++) {
        if (!tt_peek_copy(&out[i].AuditSubCategoryGuid, &guids[i], sizeof(GUID_EXT_))) {
            tt_heap_free(out);
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    tt::SysvScopedLock lk(g_audit_sys_lock);
    for (ULONG i = 0; i < count; i++) {
        auto it = g_audit_sys_map.find(out[i].AuditSubCategoryGuid);
        out[i].AuditingInformation = (it != g_audit_sys_map.end()) ? it->second : 0u;
        tt_audit_lookup_category_for_sub(&out[i].AuditSubCategoryGuid, &out[i].AuditCategoryGuid);
    }
    lk.unlock();
    if (!tt_poke(policy, out)) {
        tt_heap_free(out);
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    tt_set_last_error(0);
    return TRUE;
}

void tt_audit_sys_policy_set(const void *sub_guid16, ULONG info)
{
    GUID_EXT_ g = {};
    memcpy(&g, sub_guid16, sizeof(g));
    tt::SysvScopedLock lk(g_audit_sys_lock);
    auto it = g_audit_sys_map.find(g);
    if (it != g_audit_sys_map.end()) {
        it->second = info;
        return;
    }
    if (!tt::try_alloc_probe(sizeof(std::pair<const GUID_EXT_, ULONG>) + 64)) return;
    g_audit_sys_map.emplace(g, info);
}

ULONG tt_audit_sys_policy_get(const void *sub_guid16)
{
    GUID_EXT_ g = {};
    memcpy(&g, sub_guid16, sizeof(g));
    tt::SysvScopedLock lk(g_audit_sys_lock);
    auto it = g_audit_sys_map.find(g);
    return (it != g_audit_sys_map.end()) ? it->second : 0u;
}

static WINAPI void tt_AuditFree(void *buf)
{
    if (buf) tt_heap_free(buf);
}

static WINAPI LONG tt_LsaGetUserName(LSA_US_ **user_out, LSA_US_ **domain_out)
{
    if (!user_out || !tt_mem_writable(user_out, sizeof(void *))) return ST_INVALID_PARAMETER_;
    if (domain_out && !tt_mem_writable(domain_out, sizeof(void *))) return ST_INVALID_PARAMETER_;
    std::u16string u = get_user_name_u16();
    size_t usz = sizeof(LSA_US_) + (u.size() + 1) * sizeof(WCHAR);
    auto *ub = (LSA_US_ *)tt_heap_alloc(usz, true);
    if (!ub) return ST_NO_MEMORY_;
    WCHAR *up = (WCHAR *)(ub + 1);
    memcpy(up, u.data(), u.size() * sizeof(WCHAR));
    up[u.size()] = 0;
    ub->Buffer = up;
    ub->Length = (WORD)(u.size() * sizeof(WCHAR));
    ub->MaximumLength = (WORD)((u.size() + 1) * sizeof(WCHAR));

    LSA_US_ *db = nullptr;
    if (domain_out) {
        std::u16string d = get_computer_name_u16();
        size_t dsz = sizeof(LSA_US_) + (d.size() + 1) * sizeof(WCHAR);
        db = (LSA_US_ *)tt_heap_alloc(dsz, true);
        if (!db) { tt_heap_free(ub); return ST_NO_MEMORY_; }
        WCHAR *dp = (WCHAR *)(db + 1);
        memcpy(dp, d.data(), d.size() * sizeof(WCHAR));
        dp[d.size()] = 0;
        db->Buffer = dp;
        db->Length = (WORD)(d.size() * sizeof(WCHAR));
        db->MaximumLength = (WORD)((d.size() + 1) * sizeof(WCHAR));
        if (!tt_poke_copy(domain_out, &db, sizeof db)) {
            tt_heap_free(db);
            tt_heap_free(ub);
            return ST_INVALID_PARAMETER_;
        }
    }
    if (!tt_poke_copy(user_out, &ub, sizeof ub)) {
        if (domain_out) {
            LSA_US_ *z = nullptr;
            (void)tt_poke_copy(domain_out, &z, sizeof z);
            tt_heap_free(db);
        }
        tt_heap_free(ub);
        return ST_INVALID_PARAMETER_;
    }
    tt_set_last_error(0);
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaQueryInformationPolicy(HANDLE pol, int info_class, void **buf_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    /* PolicyDnsDomainInformationInt is refused before the handle and the output are touched */
    if (info_class == 13) return ST_INVALID_PARAMETER_;
    if (!buf_out || !tt_mem_writable(buf_out, sizeof(void *))) return ST_INVALID_PARAMETER_;
    void *zero = nullptr;
    if (!tt_poke_copy(buf_out, &zero, sizeof zero)) return ST_INVALID_PARAMETER_;
    /* query classes: 1..16 less PolicyModification (9), PolicyAuditFullSet/Query (10/11) */
    if (info_class < 1 || info_class > 16 || (info_class >= 9 && info_class <= 11)) return ST_INVALID_PARAMETER_;
    DWORD req = (info_class == 1 || info_class == 2) ? LSA_POL_VIEW_AUDIT_INFO_ :
                info_class == 4 ? LSA_POL_GET_PRIVATE_INFO_ : LSA_POL_VIEW_LOCAL_INFO_;
    LONG st = lsa_check_policy_ext(pol, req);
    if (st) return st;

    auto publish = [&](void *p) -> LONG {
        if (!tt_poke_copy(buf_out, &p, sizeof p)) { tt_heap_free(p); return ST_INVALID_PARAMETER_; }
        return ST_SUCCESS_;
    };

    switch (info_class) {
    case 1: { /* PolicyAuditLogInformation */
        DWORD pct = 0, max_sz = 0;
        LONGLONG ret = 0;
        bool shut = false;
        {
            tt::SysvScopedLock lk(lsa_ext_lock);
            pct = g_lsa_policy.audit_log_percent;
            max_sz = g_lsa_policy.audit_log_size;
            ret = g_lsa_policy.audit_retention;
            shut = g_lsa_policy.audit_shut_down;
        }
        auto *p = (POLICY_AUDIT_LOG_INFO_ *)tt_heap_alloc(sizeof(POLICY_AUDIT_LOG_INFO_), true);
        if (!p) return ST_NO_MEMORY_;
        p->AuditLogPercentFull = pct;
        p->MaximumLogSize = max_sz;
        p->AuditRetentionPeriod = ret;
        p->AuditLogFullShutdownInProgress = shut ? TRUE : FALSE;
        return publish(p);
    }
    case 2: { /* PolicyAuditEventsInformation */
        bool enabled = false;
        std::vector<DWORD> opts;
        {
            tt::SysvScopedLock lk(lsa_ext_lock);
            enabled = g_lsa_policy.audit_enabled;
            opts = g_lsa_policy.audit_options;
        }
        ULONG cnt = opts.empty() ? 9u : (ULONG)opts.size();
        size_t sz = sizeof(POLICY_AUDIT_EVENTS_INFO_) + cnt * sizeof(DWORD);
        auto *p = (POLICY_AUDIT_EVENTS_INFO_ *)tt_heap_alloc(sz, true);
        if (!p) return ST_NO_MEMORY_;
        p->AuditingMode = enabled ? TRUE : FALSE;
        p->MaximumAuditEventCount = cnt;
        p->EventAuditingOptions = (DWORD *)(p + 1);
        for (ULONG i = 0; i < cnt && i < opts.size(); i++)
            p->EventAuditingOptions[i] = opts[i];
        return publish(p);
    }
    case 3: { /* PolicyPrimaryDomainInformation */
        std::u16string wg = u"WORKGROUP";
        size_t sz = sizeof(POLICY_PRIMARY_DOMAIN_INFO_) + (wg.size() + 1) * sizeof(WCHAR);
        auto *p = (POLICY_PRIMARY_DOMAIN_INFO_ *)tt_heap_alloc(sz, true);
        if (!p) return ST_NO_MEMORY_;
        WCHAR *wp = (WCHAR *)(p + 1);
        memcpy(wp, wg.data(), wg.size() * sizeof(WCHAR));
        wp[wg.size()] = 0;
        p->Name.Buffer = wp;
        p->Name.Length = (WORD)(wg.size() * sizeof(WCHAR));
        p->Name.MaximumLength = (WORD)((wg.size() + 1) * sizeof(WCHAR));
        p->Sid = nullptr; /* standalone machine: NULL primary domain SID */
        return publish(p);
    }
    case 5: /* PolicyAccountDomainInformation */
    case 14: { /* PolicyLocalAccountDomainInformation: the same on a workgroup machine */
        std::u16string comp = get_computer_name_u16();
        sid_buf dsid = account_domain_sid();
        DWORD sl = sid_len(dsid.b);
        size_t sz = sizeof(POLICY_ACCOUNT_DOMAIN_INFO_) + ((sl + 7u) & ~7u) + (comp.size() + 1) * sizeof(WCHAR);
        auto *p = (POLICY_ACCOUNT_DOMAIN_INFO_ *)tt_heap_alloc(sz, true);
        if (!p) return ST_NO_MEMORY_;
        BYTE *sp = (BYTE *)(p + 1);
        memcpy(sp, dsid.b, sl);
        WCHAR *wp = (WCHAR *)(sp + ((sl + 7u) & ~7u));
        memcpy(wp, comp.data(), comp.size() * sizeof(WCHAR));
        wp[comp.size()] = 0;
        p->DomainName.Buffer = wp;
        p->DomainName.Length = (WORD)(comp.size() * sizeof(WCHAR));
        p->DomainName.MaximumLength = (WORD)((comp.size() + 1) * sizeof(WCHAR));
        p->DomainSid = sp;
        return publish(p);
    }
    case 6: { /* PolicyLsaServerRoleInformation */
        DWORD role = 0;
        {
            tt::SysvScopedLock lk(lsa_ext_lock);
            role = g_lsa_policy.server_role;
        }
        auto *p = (POLICY_LSA_SERVER_ROLE_INFO_ *)tt_heap_alloc(sizeof(POLICY_LSA_SERVER_ROLE_INFO_), true);
        if (!p) return ST_NO_MEMORY_;
        p->LsaServerRole = role;
        return publish(p);
    }
    case 4:    /* PolicyPdAccountInformation: empty UNICODE_STRING */
    case 7:    /* PolicyReplicaSourceInformation: no replica source, two empty strings */
    case 15:   /* PolicyMachineAccountInformation: no machine account (Rid 0, Sid NULL) */
    case 16: { /* PolicyMachineAccountInformation2: + a zero ObjectGuid */
        void *p = tt_heap_alloc(32, true);
        if (!p) return ST_NO_MEMORY_;
        return publish(p);
    }
    case 8: { /* PolicyDefaultQuotaInformation */
        auto *p = (POLICY_DEFAULT_QUOTA_INFO_ *)tt_heap_alloc(sizeof(POLICY_DEFAULT_QUOTA_INFO_), true);
        if (!p) return ST_NO_MEMORY_;
        p->PagedPoolLimit = 64u << 20;
        p->NonPagedPoolLimit = 32u << 20;
        p->MinimumWorkingSetSize = 200u << 10;
        p->MaximumWorkingSetSize = 1413120u;
        p->PagefileLimit = 0;
        p->TimeLimit = 0;
        return publish(p);
    }
    case 12: { /* PolicyDnsDomainInformation */
        std::u16string wg = u"WORKGROUP";
        size_t sz = sizeof(POLICY_DNS_DOMAIN_INFO_) + (wg.size() + 1) * sizeof(WCHAR);
        auto *p = (POLICY_DNS_DOMAIN_INFO_ *)tt_heap_alloc(sz, true);
        if (!p) return ST_NO_MEMORY_;
        WCHAR *wp = (WCHAR *)(p + 1);
        memcpy(wp, wg.data(), wg.size() * sizeof(WCHAR));
        wp[wg.size()] = 0;
        p->Name.Buffer = wp;
        p->Name.Length = (WORD)(wg.size() * sizeof(WCHAR));
        p->Name.MaximumLength = (WORD)((wg.size() + 1) * sizeof(WCHAR));
        return publish(p);
    }
    default:
        return ST_INVALID_INFO_CLASS_;
    }
}

static WINAPI LONG tt_LsaSetInformationPolicy(HANDLE pol, int info_class, void *buf)
{
    if (!buf) return ST_INVALID_PARAMETER_;
    DWORD req = (info_class == 2) ? LSA_POL_SET_AUDIT_REQ_ :
                (info_class == 1 || info_class == 10) ? LSA_POL_AUDIT_LOG_ADMIN_ :
                (info_class == 8) ? LSA_POL_SET_DEFAULT_QUOTA_ : LSA_POL_SERVER_ADMIN_;
    LONG st = lsa_check_policy_ext(pol, req);
    if (st) return st;

    switch (info_class) {
    case 1: { /* PolicyAuditLogInformation */
        POLICY_AUDIT_LOG_INFO_ in{};
        if (!tt_peek_copy(&in, buf, sizeof in)) return ST_INVALID_PARAMETER_;
        tt::SysvScopedLock lk(lsa_ext_lock);
        g_lsa_policy.audit_log_size = in.MaximumLogSize;
        g_lsa_policy.audit_retention = in.AuditRetentionPeriod;
        g_lsa_policy.audit_shut_down = in.AuditLogFullShutdownInProgress != FALSE;
        return ST_SUCCESS_;
    }
    case 2: { /* PolicyAuditEventsInformation */
        POLICY_AUDIT_EVENTS_INFO_ in{};
        if (!tt_peek_copy(&in, buf, sizeof in)) return ST_INVALID_PARAMETER_;
        if (in.MaximumAuditEventCount > 64) return ST_INVALID_PARAMETER_;
        std::vector<DWORD> opts;
        if (in.MaximumAuditEventCount > 0) {
            size_t obytes = (size_t)in.MaximumAuditEventCount * sizeof(DWORD);
            if (!in.EventAuditingOptions || !tt_mem_readable(in.EventAuditingOptions, obytes))
                return ST_INVALID_PARAMETER_;
            if (!tt::try_vec_grow(opts, in.MaximumAuditEventCount)) return ST_NO_MEMORY_;
            opts.resize(in.MaximumAuditEventCount);
            if (!tt_peek_copy(opts.data(), in.EventAuditingOptions, obytes))
                return ST_INVALID_PARAMETER_;
        }
        tt::SysvScopedLock lk(lsa_ext_lock);
        g_lsa_policy.audit_enabled = in.AuditingMode != FALSE;
        g_lsa_policy.audit_options = std::move(opts);
        return ST_SUCCESS_;
    }
    case 6: { /* PolicyLsaServerRoleInformation */
        POLICY_LSA_SERVER_ROLE_INFO_ in{};
        if (!tt_peek_copy(&in, buf, sizeof in)) return ST_INVALID_PARAMETER_;
        tt::SysvScopedLock lk(lsa_ext_lock);
        g_lsa_policy.server_role = in.LsaServerRole;
        return ST_SUCCESS_;
    }
    case 10: { /* PolicyAuditFullSetInformation */
        BOOLEAN shut = 0;
        if (!tt_peek_copy(&shut, buf, sizeof shut)) return ST_INVALID_PARAMETER_;
        tt::SysvScopedLock lk(lsa_ext_lock);
        g_lsa_policy.audit_shut_down = shut != FALSE;
        return ST_SUCCESS_;
    }
    default:
        return ST_INVALID_INFO_CLASS_;
    }
}

/* ---- LsaLookupNames / LsaLookupNames2 / LsaLookupSids ---- */
static bool domain_sid_of(const sid_buf &s, sid_buf &dom_out, DWORD &rid_out)
{
    BYTE n = s.b[1];
    if (n == 0) { dom_out = s; rid_out = 0; return true; }
    memcpy(&rid_out, s.b + 8 + (n - 1) * 4, 4);
    dom_out = s;
    dom_out.b[1] = (BYTE)(n - 1);
    return true;
}

struct lsa_dom_ref { std::u16string name; sid_buf sid{}; DWORD sid_sz = 0; };
static LONG lsa_dom_index(std::vector<lsa_dom_ref> &doms, const std::u16string &name, const sid_buf &dsid)
{
    for (size_t j = 0; j < doms.size(); j++)
        if (to_lower_u16(doms[j].name) == to_lower_u16(name) && sid_eq(doms[j].sid.b, dsid.b)) return (LONG)j;
    doms.push_back({ name, dsid, sid_len(dsid.b) });
    return (LONG)doms.size() - 1;
}
/* lsass resolves well-known names/SIDs (SidTypeWellKnownGroup) before the BUILTIN and account domains, so their
 * domains come first in the referenced-domain list (Win11: BUILTIN\Administrators, SYSTEM -> NT AUTHORITY 0, BUILTIN 1) */
template <class Item> static void lsa_assign_domains(Item *items, size_t count, std::vector<lsa_dom_ref> &doms)
{
    for (int pass = 0; pass < 2; pass++)
        for (size_t i = 0; i < count; i++)
            if (items[i].mapped && (items[i].use == 5) == (pass == 0))
                items[i].dom_idx = lsa_dom_index(doms, items[i].dname, items[i].dsid);
}
/* a handle without POLICY_LOOKUP_NAMES: Win11 lookups fail with STATUS_INVALID_SERVER_STATE, not ACCESS_DENIED */
static LONG lsa_lookup_access(HANDLE pol)
{
    LONG st = lsa_check_policy_ext(pol, LSA_POL_LOOKUP_NAMES_);
    return st == ST_ACCESS_DENIED_ ? ST_INVALID_SERVER_STATE_ : st;
}

static LONG lsa_lookup_names_common(HANDLE pol, ULONG count, const LSA_US_ *names,
                                    LSA_REF_DOMAINS_ **domains_out, void **sids_out, bool v2)
{
    if (!domains_out || !sids_out || !tt_mem_writable(domains_out, sizeof(void *)) ||
        !tt_mem_writable(sids_out, sizeof(void *)))
        return ST_INVALID_PARAMETER_;
    *domains_out = nullptr;
    *sids_out = nullptr;
    LONG st = lsa_lookup_access(pol);
    if (st) return st;
    size_t names_bytes = 0;
    if (count == 0 || !names || !tt::checked_mul((size_t)count, sizeof(LSA_US_), &names_bytes) ||
        !tt_mem_readable(names, names_bytes))
        return ST_INVALID_PARAMETER_;

    struct res_item {
        bool mapped = false;
        int use = 8 /* SidTypeUnknown */;
        sid_buf sid{};
        DWORD sid_sz = 0;
        DWORD rid = 0;
        LONG dom_idx = -1;
        std::u16string dname;
        sid_buf dsid{};
    };
    size_t items_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(res_item), &items_bytes)) return ST_NO_MEMORY_;
    std::unique_ptr<res_item[]> items(new (std::nothrow) res_item[count]);
    if (!items) return ST_NO_MEMORY_;
    std::vector<lsa_dom_ref> doms;
    ULONG mapped_cnt = 0;

    for (ULONG i = 0; i < count; i++) {
        std::u16string nm;
        if (!read_lsa_us(names + i, nm, false, &st)) return st;
        WCHAR dom_buf[128] = {};
        DWORD sl = sizeof(items[i].sid.b), dl = 128;
        int use = 0;
        if (tt_LookupAccountNameW(nullptr, (const WCHAR *)nm.c_str(), items[i].sid.b, &sl, dom_buf, &dl, &use)) {
            items[i].mapped = true;
            items[i].use = use;
            items[i].sid_sz = sid_len(items[i].sid.b);
            domain_sid_of(items[i].sid, items[i].dsid, items[i].rid);
            items[i].dname.assign((const char16_t *)dom_buf, dl);
            mapped_cnt++;
        }
    }
    lsa_assign_domains(items.get(), count, doms);

    /* Pack LSA_REFERENCED_DOMAIN_LIST */
    size_t dom_arr_bytes = 0, dom_sz = 0;
    if (!tt::checked_mul(doms.size(), sizeof(LSA_TRUST_INFO_), &dom_arr_bytes) ||
        !tt::checked_add(sizeof(LSA_REF_DOMAINS_), dom_arr_bytes, &dom_sz))
        return ST_NO_MEMORY_;
    for (const auto &d : doms) {
        size_t n1 = 0, nb = 0;
        if (!tt::checked_add(d.name.size(), (size_t)1u, &n1) ||
            !tt::checked_mul(n1, sizeof(WCHAR), &nb) ||
            !lsa_align8_add(dom_sz, d.sid_sz) ||
            !lsa_align8_add(dom_sz, nb))
            return ST_NO_MEMORY_;
    }
    BYTE *dbuf = (BYTE *)tt_heap_alloc(dom_sz, true);
    if (!dbuf) return ST_NO_MEMORY_;
    auto *rdl = (LSA_REF_DOMAINS_ *)dbuf;
    auto *ti = (LSA_TRUST_INFO_ *)(rdl + 1);
    BYTE *dp = (BYTE *)(ti + doms.size());
    rdl->Entries = (ULONG)doms.size();
    rdl->Domains = doms.empty() ? nullptr : ti;
    for (size_t i = 0; i < doms.size(); i++) {
        memcpy(dp, doms[i].sid.b, doms[i].sid_sz);
        ti[i].Sid = dp;
        dp += (doms[i].sid_sz + 7u) & ~7u;
        WCHAR *wp = (WCHAR *)dp;
        memcpy(wp, doms[i].name.data(), doms[i].name.size() * sizeof(WCHAR));
        wp[doms[i].name.size()] = 0;
        ti[i].Name.Buffer = wp;
        ti[i].Name.Length = (WORD)(doms[i].name.size() * sizeof(WCHAR));
        ti[i].Name.MaximumLength = (WORD)((doms[i].name.size() + 1) * sizeof(WCHAR));
        dp += ((doms[i].name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u;
    }

    void *sid_alloc = nullptr;
    if (!v2) {
        size_t s1_bytes = 0;
        if (!tt::checked_mul((size_t)count, sizeof(LSA_TRANS_SID_), &s1_bytes)) {
            tt_heap_free(dbuf);
            return ST_NO_MEMORY_;
        }
        auto *arr = (LSA_TRANS_SID_ *)tt_heap_alloc(s1_bytes, true);
        if (!arr) { tt_heap_free(dbuf); return ST_NO_MEMORY_; }
        for (ULONG i = 0; i < count; i++) {
            arr[i].Use = items[i].use;
            arr[i].RelativeId = items[i].mapped ? items[i].rid : 0;
            arr[i].DomainIndex = items[i].dom_idx;
        }
        sid_alloc = arr;
    } else {
        size_t ssz = 0;
        if (!tt::checked_mul((size_t)count, sizeof(LSA_TRANS_SID2_), &ssz)) {
            tt_heap_free(dbuf);
            return ST_NO_MEMORY_;
        }
        for (ULONG i = 0; i < count; i++) {
            if (items[i].mapped && !lsa_align8_add(ssz, items[i].sid_sz)) {
                tt_heap_free(dbuf);
                return ST_NO_MEMORY_;
            }
        }
        BYTE *sbuf = (BYTE *)tt_heap_alloc(ssz, true);
        if (!sbuf) { tt_heap_free(dbuf); return ST_NO_MEMORY_; }
        auto *arr = (LSA_TRANS_SID2_ *)sbuf;
        BYTE *sp = (BYTE *)(arr + count);
        for (ULONG i = 0; i < count; i++) {
            arr[i].Use = items[i].use;
            arr[i].DomainIndex = items[i].dom_idx;
            arr[i].Flags = 0;
            if (items[i].mapped) {
                memcpy(sp, items[i].sid.b, items[i].sid_sz);
                arr[i].Sid = sp;
                sp += (items[i].sid_sz + 7u) & ~7u;
            }
        }
        sid_alloc = arr;
    }
    if (!tt_poke(sids_out, sid_alloc) || !tt_poke(domains_out, rdl)) {
        tt_poke(sids_out, (void *)nullptr);
        tt_heap_free(sid_alloc);
        tt_heap_free(dbuf);
        return (LONG)0xC0000005u /* STATUS_ACCESS_VIOLATION */;
    }
    if (mapped_cnt == 0) return ST_NONE_MAPPED_;
    if (mapped_cnt < count) return ST_SOME_NOT_MAPPED_;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaLookupNames(HANDLE pol, ULONG count, LSA_US_ *names, LSA_REF_DOMAINS_ **domains, LSA_TRANS_SID_ **sids)
{
    return lsa_lookup_names_common(pol, count, names, domains, (void **)sids, false);
}

static WINAPI LONG tt_LsaLookupNames2(HANDLE pol, ULONG flags, ULONG count, LSA_US_ *names, LSA_REF_DOMAINS_ **domains, LSA_TRANS_SID2_ **sids)
{
    (void)flags;
    return lsa_lookup_names_common(pol, count, names, domains, (void **)sids, true);
}

static WINAPI LONG tt_LsaLookupSids(HANDLE pol, ULONG count, void **sids, LSA_REF_DOMAINS_ **domains_out, LSA_TRANS_NAME_ **names_out)
{
    if (!domains_out || !names_out || !tt_mem_writable(domains_out, sizeof(void *)) ||
        !tt_mem_writable(names_out, sizeof(void *)))
        return ST_INVALID_PARAMETER_;
    *domains_out = nullptr;
    *names_out = nullptr;
    LONG st = lsa_lookup_access(pol);
    if (st) return st;
    size_t sids_bytes = 0;
    if (count == 0 || !sids || !tt::checked_mul((size_t)count, sizeof(void *), &sids_bytes) ||
        !tt_mem_readable(sids, sids_bytes))
        return ST_INVALID_PARAMETER_;

    auto lasw = api<BOOL (WINAPI *)(const WCHAR *, void *, WCHAR *, DWORD *, WCHAR *, DWORD *, int *)>("advapi32", "LookupAccountSidW");
    if (!lasw) return ST_UNSUCCESSFUL_;

    struct item {
        bool mapped = false;
        int use = 8 /* SidTypeUnknown */;
        std::u16string name;
        LONG dom_idx = -1;
        std::u16string dname;
        sid_buf dsid{};
    };
    size_t items_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(item), &items_bytes)) return ST_NO_MEMORY_;
    std::unique_ptr<item[]> items(new (std::nothrow) item[count]);
    if (!items) return ST_NO_MEMORY_;
    std::vector<lsa_dom_ref> doms;
    ULONG mapped_cnt = 0;

    for (ULONG i = 0; i < count; i++) {
        NTSTATUS pst = 0;
        sid_buf sb;
        void *sp = nullptr;
        if (!tt_peek_copy(&sp, sids + i, sizeof(sp)) || !sid_copy(sb, sp, &pst)) return ST_INVALID_PARAMETER_;
        WCHAR nbuf[128] = {}, dbuf[128] = {};
        DWORD nl = 128, dl = 128;
        int use = 0;
        if (lasw(nullptr, sb.b, nbuf, &nl, dbuf, &dl, &use)) {
            items[i].mapped = true;
            items[i].use = use;
            items[i].name.assign((const char16_t *)nbuf, nl);
            DWORD rid = 0;
            domain_sid_of(sb, items[i].dsid, rid);
            items[i].dname.assign((const char16_t *)dbuf, dl);
            mapped_cnt++;
        } else {
            char *ss = sid_string(sb.b);
            if (ss) { items[i].name = tt_utf8_to_u16(ss); free(ss); }
        }
    }
    lsa_assign_domains(items.get(), count, doms);

    size_t dom_arr_bytes = 0, dom_sz = 0;
    if (!tt::checked_mul(doms.size(), sizeof(LSA_TRUST_INFO_), &dom_arr_bytes) ||
        !tt::checked_add(sizeof(LSA_REF_DOMAINS_), dom_arr_bytes, &dom_sz))
        return ST_NO_MEMORY_;
    for (const auto &d : doms) {
        size_t n1 = 0, nb = 0;
        if (!tt::checked_add(d.name.size(), (size_t)1u, &n1) ||
            !tt::checked_mul(n1, sizeof(WCHAR), &nb) ||
            !lsa_align8_add(dom_sz, d.sid_sz) ||
            !lsa_align8_add(dom_sz, nb))
            return ST_NO_MEMORY_;
    }
    BYTE *dbuf = (BYTE *)tt_heap_alloc(dom_sz, true);
    if (!dbuf) return ST_NO_MEMORY_;
    auto *rdl = (LSA_REF_DOMAINS_ *)dbuf;
    auto *ti = (LSA_TRUST_INFO_ *)(rdl + 1);
    BYTE *dp = (BYTE *)(ti + doms.size());
    rdl->Entries = (ULONG)doms.size();
    rdl->Domains = doms.empty() ? nullptr : ti;
    for (size_t i = 0; i < doms.size(); i++) {
        memcpy(dp, doms[i].sid.b, doms[i].sid_sz);
        ti[i].Sid = dp;
        dp += (doms[i].sid_sz + 7u) & ~7u;
        WCHAR *wp = (WCHAR *)dp;
        memcpy(wp, doms[i].name.data(), doms[i].name.size() * sizeof(WCHAR));
        wp[doms[i].name.size()] = 0;
        ti[i].Name.Buffer = wp;
        ti[i].Name.Length = (WORD)(doms[i].name.size() * sizeof(WCHAR));
        ti[i].Name.MaximumLength = (WORD)((doms[i].name.size() + 1) * sizeof(WCHAR));
        dp += ((doms[i].name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u;
    }

    size_t nsz = 0;
    if (!tt::checked_mul((size_t)count, sizeof(LSA_TRANS_NAME_), &nsz)) {
        tt_heap_free(dbuf);
        return ST_NO_MEMORY_;
    }
    for (ULONG i = 0; i < count; i++) {
        size_t n1 = 0, nb = 0;
        if (!tt::checked_add(items[i].name.size(), (size_t)1u, &n1) ||
            !tt::checked_mul(n1, sizeof(WCHAR), &nb) ||
            !tt::checked_add(nsz, nb, &nsz)) {
            tt_heap_free(dbuf);
            return ST_NO_MEMORY_;
        }
    }
    BYTE *nbuf = (BYTE *)tt_heap_alloc(nsz, true);
    if (!nbuf) { tt_heap_free(dbuf); return ST_NO_MEMORY_; }
    auto *arr = (LSA_TRANS_NAME_ *)nbuf;
    WCHAR *wp = (WCHAR *)(arr + count);
    for (ULONG i = 0; i < count; i++) {
        arr[i].Use = items[i].use;
        arr[i].DomainIndex = items[i].dom_idx;
        memcpy(wp, items[i].name.data(), items[i].name.size() * sizeof(WCHAR));
        wp[items[i].name.size()] = 0;
        arr[i].Name.Buffer = wp;
        arr[i].Name.Length = (WORD)(items[i].name.size() * sizeof(WCHAR));
        arr[i].Name.MaximumLength = (WORD)((items[i].name.size() + 1) * sizeof(WCHAR));
        wp += items[i].name.size() + 1;
    }

    *domains_out = rdl;
    *names_out = arr;
    if (mapped_cnt == 0) return ST_NONE_MAPPED_;
    if (mapped_cnt < count) return ST_SOME_NOT_MAPPED_;
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaLookupPrivilegeName(HANDLE pol, LUID_ *luid, LSA_US_ **name_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!luid || !name_out || !tt_mem_readable(luid, sizeof(*luid)) || !tt_mem_writable(name_out, sizeof(void *)))
        return ST_INVALID_PARAMETER_;
    *name_out = nullptr;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_LOOKUP_NAMES_);
    if (st) return st;
    LUID_ l{};
    memcpy(&l, luid, sizeof l);
    const char *pname = nullptr;
    if (l.hi == 0 && l.lo >= 2 && (size_t)(l.lo - 2) < sizeof(priv_displays) / sizeof(priv_displays[0]))
        pname = priv_displays[l.lo - 2].name;
    if (!pname) return ST_NO_SUCH_PRIVILEGE_;
    size_t len = strlen(pname);
    auto *us = (LSA_US_ *)tt_heap_alloc(sizeof(LSA_US_) + (len + 1) * sizeof(WCHAR), true);
    if (!us) return ST_NO_MEMORY_;
    WCHAR *wp = (WCHAR *)(us + 1);
    for (size_t i = 0; i <= len; i++) wp[i] = (WCHAR)(unsigned char)pname[i];
    us->Buffer = wp;
    us->Length = (WORD)(len * sizeof(WCHAR));
    us->MaximumLength = (WORD)((len + 1) * sizeof(WCHAR));
    if (!tt_poke_copy(name_out, &us, sizeof(us))) {
        tt_heap_free(us);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaLookupPrivilegeDisplayName(HANDLE pol, LSA_US_ *name, LSA_US_ **disp_out, SHORT *lang_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!disp_out || !lang_out || !tt_mem_writable(disp_out, sizeof(void *)) || !tt_mem_writable(lang_out, sizeof(SHORT)))
        return ST_INVALID_PARAMETER_;
    *disp_out = nullptr;
    *lang_out = 0;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_LOOKUP_NAMES_);
    if (st) return st;
    std::u16string nm;
    if (!read_lsa_us(name, nm, false, &st)) return st;
    tt::U8 u8((const WCHAR *)nm.c_str());
    if (!u8.c_str()) return ST_NO_MEMORY_;
    const char *d = find_priv_display(u8.c_str());
    if (!d) return ST_NO_SUCH_PRIVILEGE_;
    size_t len = strlen(d);
    auto *us = (LSA_US_ *)tt_heap_alloc(sizeof(LSA_US_) + (len + 1) * sizeof(WCHAR), true);
    if (!us) return ST_NO_MEMORY_;
    WCHAR *wp = (WCHAR *)(us + 1);
    for (size_t i = 0; i <= len; i++) wp[i] = (WCHAR)(unsigned char)d[i];
    us->Buffer = wp;
    us->Length = (WORD)(len * sizeof(WCHAR));
    us->MaximumLength = (WORD)((len + 1) * sizeof(WCHAR));
    SHORT lang = 0x0409;
    if (!tt_poke_copy(lang_out, &lang, sizeof(lang)) ||
        !tt_poke_copy(disp_out, &us, sizeof(us))) {
        tt_heap_free(us);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

/* ---- LsaStorePrivateData / LsaRetrievePrivateData / LsaSetSecret ---- */
static WINAPI LONG tt_LsaStorePrivateData(HANDLE pol, LSA_US_ *key, LSA_US_ *data)
{
    LONG st = lsa_check_policy_ext(pol, LSA_POL_CREATE_SECRET_);
    if (st) return st;
    std::u16string k;
    if (!read_lsa_us(key, k, false, &st)) return st;
    std::u16string kl = to_lower_u16(k);

    if (!data) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (size_t i = 0; i < g_lsa_priv_data.size(); i++) {
            if (g_lsa_priv_data[i]->key_lower == kl) {
                /* unique_ptr destructor runs ~lsa_private_entry() and explicit_bzero's data. */
                if (i + 1 < g_lsa_priv_data.size()) g_lsa_priv_data[i] = std::move(g_lsa_priv_data.back());
                g_lsa_priv_data.pop_back();
                return ST_SUCCESS_;
            }
        }
        return ST_OBJECT_NAME_NOT_FOUND_;
    }

    NTSTATUS pst = 0;
    LSA_US_ d{};
    if (!tt_probe_read_range(data, sizeof(LSA_US_), &pst)) return (LONG)pst;
    if (!tt_peek_copy(&d, data, sizeof d)) return (LONG)0xC0000005u;
    /* Bound so MaximumLength = Length + 2 never overflows WORD (0xFFFF). */
    if (d.Length > d.MaximumLength || d.Length > 0xFFFDu) return ST_INVALID_PARAMETER_;
    std::vector<BYTE> snap;
    if (d.Length > 0) {
        if (!d.Buffer) return ST_INVALID_PARAMETER_;
        if (!tt_probe_read_range(d.Buffer, d.Length, &pst)) return (LONG)pst;
        if (!tt::try_vec_grow(snap, d.Length)) return ST_NO_MEMORY_;
        snap.resize(d.Length);
        if (!tt_peek_copy(snap.data(), d.Buffer, d.Length)) {
            explicit_bzero(snap.data(), snap.size());
            return (LONG)0xC0000005u;
        }
    }

    tt::SysvScopedLock lk(lsa_ext_lock);
    for (auto &ep : g_lsa_priv_data) {
        if (ep->key_lower == kl) {
            if (!ep->data.empty()) explicit_bzero(ep->data.data(), ep->data.size());
            ep->data = std::move(snap);
            return ST_SUCCESS_;
        }
    }
    std::unique_ptr<lsa_private_entry> e(new (std::nothrow) lsa_private_entry());
    if (!e || !tt::try_vec_grow(g_lsa_priv_data, g_lsa_priv_data.size() + 1)) {
        if (!snap.empty()) explicit_bzero(snap.data(), snap.size());
        return ST_NO_MEMORY_;
    }
    e->key_lower = std::move(kl);
    e->data = std::move(snap);
    g_lsa_priv_data.push_back(std::move(e));
    return ST_SUCCESS_;
}

struct LsaVecWipe {
    std::vector<BYTE> &v;
    ~LsaVecWipe() { if (!v.empty()) explicit_bzero(v.data(), v.size()); }
};

static WINAPI LONG tt_LsaRetrievePrivateData(HANDLE pol, LSA_US_ *key, LSA_US_ **data_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!data_out || !tt_mem_writable(data_out, sizeof(void *))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(data_out, (LSA_US_ *)nullptr)) return (LONG)0xC0000005u;
    DWORD granted = 0;
    LONG st = lsa_check_policy_ext(pol, 0, &granted);
    if (st) return st;
    std::u16string k;
    if (!read_lsa_us(key, k, false, &st)) return st;
    std::u16string kl = to_lower_u16(k);

    std::vector<BYTE> data;
    LsaVecWipe data_wipe{data};
    bool found = false;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (const auto &ep : g_lsa_priv_data) {
            if (ep->key_lower == kl) {
                /* Windows opens the secret first: a missing one is OBJECT_NAME_NOT_FOUND whatever the policy access */
                if (!(granted & LSA_POL_GET_PRIVATE_INFO_)) return ST_ACCESS_DENIED_;
                if (ep->data.size() > 0xFFFDu) return ST_INVALID_PARAMETER_;
                if (!tt::try_vec_grow(data, ep->data.size())) return ST_NO_MEMORY_;
                data = ep->data;
                found = true;
                break;
            }
        }
    }
    if (!found) return ST_OBJECT_NAME_NOT_FOUND_;
    size_t n = data.size();
    auto *us = (LSA_US_ *)tt_heap_alloc(sizeof(LSA_US_) + n + 2, true);
    if (!us) return ST_NO_MEMORY_;
    BYTE *bp = (BYTE *)(us + 1);
    if (n > 0) memcpy(bp, data.data(), n);
    us->Buffer = (WCHAR *)bp;
    us->Length = (WORD)n;
    us->MaximumLength = (WORD)(n + 2);
    if (!tt_poke(data_out, us)) {
        explicit_bzero(us, sizeof(LSA_US_) + n + 2);
        tt_heap_free(us);
        return (LONG)0xC0000005u;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaSetSecret(HANDLE secret_h, LSA_US_ *cur_val, LSA_US_ *old_val)
{
    (void)lsa_secret_destroy;
    if (!secret_h) return ST_INVALID_HANDLE_;
    tt::Ref o = tt::handle(secret_h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != LSA_KIND_SECRET || !o->u.custom.data) return ST_INVALID_HANDLE_;
    auto probe_opt = [](LSA_US_ *u, std::vector<BYTE> &dst, bool &present) -> LONG {
        present = false;
        if (!u) return ST_SUCCESS_;
        NTSTATUS pst = 0;
        LSA_US_ v{};
        if (!tt_probe_read_range(u, sizeof(LSA_US_), &pst)) return (LONG)pst;
        if (!tt_peek_copy(&v, u, sizeof v)) return (LONG)0xC0000005u;
        if (v.Length > v.MaximumLength || v.Length > 0xFFFDu) return ST_INVALID_PARAMETER_;
        if (v.Length > 0 && (!v.Buffer || !tt_probe_read_range(v.Buffer, v.Length, &pst)))
            return v.Buffer ? (LONG)pst : ST_INVALID_PARAMETER_;
        if (v.Length > 0 && !tt::try_vec_grow(dst, v.Length)) return ST_NO_MEMORY_;
        dst.resize(v.Length);
        if (v.Length > 0 && !tt_peek_copy(dst.data(), v.Buffer, v.Length)) {
            explicit_bzero(dst.data(), dst.size());
            dst.clear();
            return (LONG)0xC0000005u;
        }
        present = true;
        return ST_SUCCESS_;
    };
    std::vector<BYTE> cv, ov;
    bool has_c = false, has_o = false;
    LONG st = probe_opt(cur_val, cv, has_c);
    if (!st) st = probe_opt(old_val, ov, has_o);
    if (st) {
        if (!cv.empty()) explicit_bzero(cv.data(), cv.size());
        if (!ov.empty()) explicit_bzero(ov.data(), ov.size());
        return st;
    }
    tt::SysvScopedLock lk(lsa_ext_lock);
    auto *so = (lsa_secret_obj *)o->u.custom.data;
    if (!so->rec) {
        if (!cv.empty()) explicit_bzero(cv.data(), cv.size());
        if (!ov.empty()) explicit_bzero(ov.data(), ov.size());
        return ST_INVALID_HANDLE_;
    }
    if (!(so->access & 0x00000001u /* SECRET_SET_VALUE */)) {
        if (!cv.empty()) explicit_bzero(cv.data(), cv.size());
        if (!ov.empty()) explicit_bzero(ov.data(), ov.size());
        return ST_ACCESS_DENIED_;
    }
    int64_t now = lsa_now_filetime();
    if (has_c) {
        if (!so->rec->cur_val.empty()) explicit_bzero(so->rec->cur_val.data(), so->rec->cur_val.size());
        so->rec->cur_val = std::move(cv);
        so->rec->has_cur = true;
        so->rec->cur_time = now;
    }
    if (has_o) {
        if (!so->rec->old_val.empty()) explicit_bzero(so->rec->old_val.data(), so->rec->old_val.size());
        so->rec->old_val = std::move(ov);
        so->rec->has_old = true;
        so->rec->old_time = now;
    }
    return ST_SUCCESS_;
}

LONG tt_lsa_create_secret_impl(HANDLE pol, void *secret_name, DWORD access, HANDLE *secret_out)
{
    if (!secret_out || !tt_mem_writable(secret_out, sizeof(*secret_out))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(secret_out, (HANDLE)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_CREATE_SECRET_);
    if (st) return st;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (LONG)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */;
    std::u16string name;
    if (!read_lsa_us((const LSA_US_ *)secret_name, name, false, &st)) return st;
    std::u16string nl = to_lower_u16(name);

    LsaRefPtr<lsa_secret_record> rec;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (const auto &r : g_lsa_secret_records) {
            if (r->name_lower == nl) return (LONG)0xC0000035u; /* STATUS_OBJECT_NAME_COLLISION */
        }
        rec.reset(new (std::nothrow) lsa_secret_record());
        if (!rec || !tt::try_vec_grow(g_lsa_secret_records, g_lsa_secret_records.size() + 1)) return ST_NO_MEMORY_;
        rec->name_lower = std::move(nl);
        g_lsa_secret_records.push_back(rec);
    }
    auto *hobj = new (std::nothrow) lsa_secret_obj{ rec, map_secret_access(access) };
    if (!hobj) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (size_t i = 0; i < g_lsa_secret_records.size(); i++)
            if (g_lsa_secret_records[i] == rec) { if (i + 1 < g_lsa_secret_records.size()) g_lsa_secret_records[i] = std::move(g_lsa_secret_records.back()); g_lsa_secret_records.pop_back(); break; }
        return ST_NO_MEMORY_;
    }
    tt::Ref h_hold;
    HANDLE h = lsa_alloc_custom_handle(LSA_KIND_SECRET, (intptr_t)hobj, lsa_secret_destroy, &h_hold);
    if (!h) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (size_t i = 0; i < g_lsa_secret_records.size(); i++)
            if (g_lsa_secret_records[i] == rec) { if (i + 1 < g_lsa_secret_records.size()) g_lsa_secret_records[i] = std::move(g_lsa_secret_records.back()); g_lsa_secret_records.pop_back(); break; }
        delete hobj;
        return ST_NO_MEMORY_;
    }
    if (!tt_poke(secret_out, h)) {
        if (h_hold) tt_handle_close_if(h, h_hold.get());
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (size_t i = 0; i < g_lsa_secret_records.size(); i++)
            if (g_lsa_secret_records[i] == rec) { if (i + 1 < g_lsa_secret_records.size()) g_lsa_secret_records[i] = std::move(g_lsa_secret_records.back()); g_lsa_secret_records.pop_back(); break; }
        return (LONG)0xC0000005u;
    }
    return ST_SUCCESS_;
}

LONG tt_lsa_open_secret_impl(HANDLE pol, void *secret_name, DWORD access, HANDLE *secret_out)
{
    if (!secret_out || !tt_mem_writable(secret_out, sizeof(*secret_out))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(secret_out, (HANDLE)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, 0);
    if (st) return st;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (LONG)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */;
    std::u16string name;
    if (!read_lsa_us((const LSA_US_ *)secret_name, name, false, &st)) return st;
    std::u16string nl = to_lower_u16(name);

    LsaRefPtr<lsa_secret_record> rec;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (const auto &r : g_lsa_secret_records) {
            if (r->name_lower == nl) { rec = r; break; }
        }
    }
    if (!rec) return ST_OBJECT_NAME_NOT_FOUND_;
    auto *hobj = new (std::nothrow) lsa_secret_obj{ std::move(rec), map_secret_access(access) };
    if (!hobj) return ST_NO_MEMORY_;
    tt::Ref h_hold;
    HANDLE h = lsa_alloc_custom_handle(LSA_KIND_SECRET, (intptr_t)hobj, lsa_secret_destroy, &h_hold);
    if (!h) { delete hobj; return ST_NO_MEMORY_; }
    if (!tt_poke(secret_out, h)) {
        if (h_hold) tt_handle_close_if(h, h_hold.get());
        return (LONG)0xC0000005u;
    }
    return ST_SUCCESS_;
}

LONG tt_lsa_query_secret_impl(HANDLE secret_h, void **curr_val, int64_t *curr_time, void **old_val, int64_t *old_time)
{
    if ((curr_val && !tt_mem_writable(curr_val, sizeof(*curr_val))) ||
        (old_val && !tt_mem_writable(old_val, sizeof(*old_val))) ||
        (curr_time && !tt_mem_writable(curr_time, sizeof(*curr_time))) ||
        (old_time && !tt_mem_writable(old_time, sizeof(*old_time))))
        return ST_INVALID_PARAMETER_;
    int64_t z64 = 0;
    if ((curr_val && !tt_poke(curr_val, (void *)nullptr)) ||
        (old_val && !tt_poke(old_val, (void *)nullptr)) ||
        (curr_time && !tt_poke_copy(curr_time, &z64, sizeof(z64))) ||
        (old_time && !tt_poke_copy(old_time, &z64, sizeof(z64))))
        return (LONG)0xC0000005u;
    if (!secret_h) return ST_INVALID_HANDLE_;
    tt::Ref o = tt::handle(secret_h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != LSA_KIND_SECRET || !o->u.custom.data) return ST_INVALID_HANDLE_;

    auto alloc_us = [](const std::vector<BYTE> &v) -> LSA_US_ * {
        size_t n = v.size();
        if (n > 0xFFFDu) return nullptr;
        auto *us = (LSA_US_ *)tt_heap_alloc(sizeof(LSA_US_) + n + 2, true);
        if (!us) return nullptr;
        BYTE *bp = (BYTE *)(us + 1);
        if (n > 0) memcpy(bp, v.data(), n);
        us->Buffer = (WCHAR *)bp;
        us->Length = (WORD)n;
        us->MaximumLength = (WORD)(n + 2);
        return us;
    };

    bool has_cur = false, has_old = false;
    std::vector<BYTE> cur_v, old_v;
    LsaVecWipe cur_wipe{cur_v}, old_wipe{old_v};
    LONGLONG ct = 0, ot = 0;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *so = (lsa_secret_obj *)o->u.custom.data;
        if (!so->rec) return ST_INVALID_HANDLE_;
        if (!(so->access & 0x00000002u /* SECRET_QUERY_VALUE */)) return ST_ACCESS_DENIED_;
        has_cur = curr_val && so->rec->has_cur;
        has_old = old_val && so->rec->has_old;
        if (has_cur) {
            if (!tt::try_vec_grow(cur_v, so->rec->cur_val.size())) return ST_NO_MEMORY_;
            cur_v = so->rec->cur_val;
        }
        if (has_old) {
            if (!tt::try_vec_grow(old_v, so->rec->old_val.size())) return ST_NO_MEMORY_;
            old_v = so->rec->old_val;
        }
        ct = so->rec->cur_time;
        ot = so->rec->old_time;
    }
    LSA_US_ *c_out = nullptr, *o_out = nullptr;
    if (has_cur) {
        c_out = alloc_us(cur_v);
        if (!c_out) return ST_NO_MEMORY_;
    }
    if (has_old) {
        o_out = alloc_us(old_v);
        if (!o_out) {
            if (c_out) {
                explicit_bzero(c_out, sizeof(LSA_US_) + cur_v.size() + 2);
                tt_heap_free(c_out);
            }
            return ST_NO_MEMORY_;
        }
    }
    auto free_secret_bufs = [&]() {
        if (c_out) { explicit_bzero(c_out, sizeof(LSA_US_) + cur_v.size() + 2); tt_heap_free(c_out); }
        if (o_out) { explicit_bzero(o_out, sizeof(LSA_US_) + old_v.size() + 2); tt_heap_free(o_out); }
    };
    if ((curr_val && !tt_mem_writable(curr_val, sizeof(*curr_val))) ||
        (old_val && !tt_mem_writable(old_val, sizeof(*old_val))) ||
        (curr_time && !tt_mem_writable(curr_time, sizeof(*curr_time))) ||
        (old_time && !tt_mem_writable(old_time, sizeof(*old_time)))) {
        free_secret_bufs();
        return (LONG)0xC0000005u;
    }
    if ((curr_time && !tt_poke_copy(curr_time, &ct, sizeof(ct))) ||
        (old_time && !tt_poke_copy(old_time, &ot, sizeof(ot))) ||
        (curr_val && !tt_poke(curr_val, (void *)c_out)) ||
        (old_val && !tt_poke(old_val, (void *)o_out))) {
        if (curr_val) tt_poke(curr_val, (void *)nullptr);
        if (old_val) tt_poke(old_val, (void *)nullptr);
        if (curr_time) tt_poke_copy(curr_time, &z64, sizeof(z64));
        if (old_time) tt_poke_copy(old_time, &z64, sizeof(z64));
        free_secret_bufs();
        return (LONG)0xC0000005u;
    }
    return ST_SUCCESS_;
}

LONG tt_lsa_delete_impl(HANDLE obj_h)
{
    if (!obj_h) return ST_INVALID_HANDLE_;
    tt::Ref o = tt::handle(obj_h, TT_OBJ_CUSTOM);
    if (!o || (o->u.custom.kind != LSA_KIND_SECRET && o->u.custom.kind != LSA_KIND_TRUSTED_DOMAIN &&
               o->u.custom.kind != LSA_KIND_ACCOUNT) || !o->u.custom.data)
        return ST_INVALID_HANDLE_;
    int kind = o->u.custom.kind;
    void *data = o->u.custom.data;
    if (kind == LSA_KIND_SECRET) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *so = (lsa_secret_obj *)data;
        if (!so->rec) return ST_INVALID_HANDLE_;
        if (!(so->access & 0x00010000u /* DELETE */)) return ST_ACCESS_DENIED_;
    } else if (kind == LSA_KIND_TRUSTED_DOMAIN) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *tdo = (lsa_td_handle_obj *)data;
        if (!tdo->rec) return ST_INVALID_HANDLE_;
        if (!(tdo->access & 0x00010000u /* DELETE */)) return ST_ACCESS_DENIED_;
    } else if (kind == LSA_KIND_ACCOUNT) {
        /* Mirrors lsa_account_handle_obj in advapi32_lsa_efs_safer.cpp ({ lsa_acct_ref rec; DWORD granted; }). */
        struct { void *rec; DWORD granted; } av{};
        memcpy(&av, data, sizeof(av));
        if (!av.rec) return ST_INVALID_HANDLE_;
        if (!(av.granted & 0x00010000u /* DELETE */)) return ST_ACCESS_DENIED_;
    }
    NTSTATUS cst = tt_handle_close_if_nt(obj_h, o.get());
    if (cst != 0) return (LONG)cst;
    if (kind == LSA_KIND_SECRET) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *so = (lsa_secret_obj *)data;
        if (so->rec) {
            for (size_t i = 0; i < g_lsa_secret_records.size(); i++) {
                if (g_lsa_secret_records[i] == so->rec) {
                    if (i + 1 < g_lsa_secret_records.size()) g_lsa_secret_records[i] = std::move(g_lsa_secret_records.back());
                    g_lsa_secret_records.pop_back();
                    break;
                }
            }
        }
    } else if (kind == LSA_KIND_TRUSTED_DOMAIN) {
        LsaRefPtr<lsa_trusted_domain> rec;
        {
            tt::SysvScopedLock lk(lsa_ext_lock);
            auto *tdo = (lsa_td_handle_obj *)data;
            if (tdo->rec) {
                rec = tdo->rec;
                for (size_t i = 0; i < g_trusted_domains.size(); i++) {
                    if (g_trusted_domains[i] == tdo->rec.get()) {
                        g_trusted_domains.erase_at(i);
                        break;
                    }
                }
            }
        }
        if (rec && !rec->name_lower.empty()) tt_sec::lsa_td_forest_trust_erase(rec->name_lower);
    } else if (kind == LSA_KIND_ACCOUNT) {
        tt_sec::lsa_account_delete_hook(data);
    }
    return ST_SUCCESS_;
}

/* ---- LsaEnumerateAccounts / LsaEnumerateAccountsWithUserRight ---- */
static LONG enumerate_lsa_right_accounts(const std::u16string *filter_right, std::vector<sid_buf> &out)
{
    tt_reg_system reg_sys_;
    auto ropen = api<LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "RegOpenKeyExW");
    auto rclose = api<LONG (WINAPI *)(HANDLE)>("advapi32", "RegCloseKey");
    auto s2s = api<BOOL (WINAPI *)(const WCHAR *, void **)>("advapi32", "ConvertStringSidToSidW");
    if (!ropen || !rclose || !s2s) return ST_SUCCESS_;

    HANDLE hklm = (HANDLE)(LONG_PTR)(int)0x80000002;
    HANDLE hk = nullptr;
    const char16_t *base = u"SYSTEM\\CurrentControlSet\\Control\\Lsa\\AccountRights";
    std::vector<std::u16string> subs;
    LONG err = ropen(hklm, (const WCHAR *)base, 0, 0x20019 /* KEY_READ */, &hk);
    if (!err) { err = tt_reg_list_keys(hk, subs); rclose(hk); }
    if (err) return tt_reg_gone(err) ? ST_SUCCESS_ : ST_ACCESS_DENIED_;
    std::u16string want = filter_right ? to_lower_u16(*filter_right) : std::u16string();

    for (const auto &sub : subs) {
        std::u16string full = std::u16string(base) + u"\\" + sub;
        std::vector<std::u16string> rights;
        if (!lsa_read_rights_for_sid(full, rights) || rights.empty()) continue;
        if (filter_right) {
            bool match = false;
            for (const auto &r : rights) if (to_lower_u16(r) == want) { match = true; break; }
            if (!match) continue;
        }
        void *psid = nullptr;
        if (s2s((const WCHAR *)sub.c_str(), &psid) && psid) {
            BYTE sh[8] = {};
            if (tt_peek_copy(sh, psid, sizeof sh) && sh[0] == 1u && sh[1] <= 15u) {
                const size_t slen = 8u + 4u * (size_t)sh[1];
                sid_buf sb{};
                if (tt_peek_copy(sb.b, psid, slen) && sb.b[0] == 1u && sb.b[1] == sh[1] && sid_valid(sb.b)) {
                    if (!tt::try_vec_grow(out, out.size() + 1)) {
                        tt_heap_free(psid);
                        return ST_NO_MEMORY_;
                    }
                    out.push_back(sb);
                }
            }
            tt_heap_free(psid);
        }
    }
    return ST_SUCCESS_;
}

static LONG pack_lsa_enum_sids(const std::vector<sid_buf> &sids, void **buf_out, ULONG *count_out)
{
    if (sids.empty()) { *buf_out = nullptr; *count_out = 0; return ST_NO_MORE_ENTRIES_; }
    if (sids.size() > 0xFFFFFFFFu) return ST_NO_MEMORY_;
    size_t sz = 0;
    if (!tt::checked_mul(sids.size(), sizeof(void *), &sz)) return ST_NO_MEMORY_;
    for (const auto &s : sids) {
        if (!lsa_align8_add(sz, sid_len(s.b))) return ST_NO_MEMORY_;
    }
    BYTE *blk = (BYTE *)tt_heap_alloc(sz, true);
    if (!blk) return ST_NO_MEMORY_;
    auto **arr = (void **)blk;
    BYTE *sp = (BYTE *)(arr + sids.size());
    for (size_t i = 0; i < sids.size(); i++) {
        DWORD sl = sid_len(sids[i].b);
        memcpy(sp, sids[i].b, sl);
        arr[i] = sp;
        sp += (sl + 7u) & ~7u;
    }
    ULONG cnt = (ULONG)sids.size();
    void *blk_p = blk;
    if (!tt_poke_copy(count_out, &cnt, sizeof(cnt)) ||
        !tt_poke_copy(buf_out, &blk_p, sizeof(blk_p))) {
        tt_heap_free(blk);
        return ST_INVALID_PARAMETER_;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaEnumerateAccounts(HANDLE pol, ULONG *ctx, void **buf_out, ULONG pref_max, ULONG *count_out)
{
    (void)pref_max;
    if (!pol) return ST_INVALID_HANDLE_;
    if (!ctx || !buf_out || !count_out ||
        !tt_mem_writable(ctx, sizeof(ULONG)) || !tt_mem_writable(buf_out, sizeof(void *)) ||
        !tt_mem_writable(count_out, sizeof(ULONG)))
        return ST_INVALID_PARAMETER_;
    *buf_out = nullptr;
    *count_out = 0;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;
    if (*ctx != 0) return ST_NO_MORE_ENTRIES_;
    std::vector<sid_buf> sids;
    st = enumerate_lsa_right_accounts(nullptr, sids);
    if (st) return st;
    if (sids.empty()) return ST_NO_MORE_ENTRIES_;
    LONG r = pack_lsa_enum_sids(sids, buf_out, count_out);
    if (r == ST_SUCCESS_) *ctx = (ULONG)sids.size();
    return r;
}

static WINAPI LONG tt_LsaEnumerateAccountsWithUserRight(HANDLE pol, LSA_US_ *right, void **buf_out, ULONG *count_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!buf_out || !count_out || !tt_mem_writable(buf_out, sizeof(void *)) ||
        !tt_mem_writable(count_out, sizeof(ULONG)))
        return ST_INVALID_PARAMETER_;
    *buf_out = nullptr;
    *count_out = 0;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_LOOKUP_NAMES_ | LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;
    std::u16string rname;
    if (right) {
        if (!read_lsa_us(right, rname, false, &st)) return st;
    }
    std::vector<sid_buf> sids;
    st = enumerate_lsa_right_accounts(right ? &rname : nullptr, sids);
    if (st) return st;
    return pack_lsa_enum_sids(sids, buf_out, count_out);
}

/* ---- Trusted Domain Management (9 exports) ---- */
static DWORD map_td_access(DWORD desired)
{
    DWORD g = desired & (0x000F007Fu | 0x01000000u /* ACCESS_SYSTEM_SECURITY */);
    if (desired & 0x80000000u) g |= 0x00020001u; /* TRUSTED_READ */
    if (desired & 0x40000000u) g |= 0x00020034u; /* TRUSTED_WRITE */
    if (desired & 0x20000000u) g |= 0x0002000Au; /* TRUSTED_EXECUTE */
    if (desired & 0x10000000u) g |= 0x000F007Fu; /* TRUSTED_ALL_ACCESS */
    if (desired & 0x02000000u) g |= 0x000F007Fu; /* MAXIMUM_ALLOWED */
    return g;
}

static WINAPI LONG tt_LsaCreateTrustedDomainEx(HANDLE pol, TRUSTED_DOMAIN_INFO_EX_ *info,
                                               TRUSTED_DOMAIN_AUTH_INFO_ *auth, DWORD access, HANDLE *dom_out)
{
    (void)auth;
    if (!pol) return ST_INVALID_HANDLE_;
    if (!info || !dom_out || !tt_mem_readable(info, sizeof(*info)) || !tt_mem_writable(dom_out, sizeof(HANDLE)))
        return ST_INVALID_PARAMETER_;
    if (!tt_poke(dom_out, (HANDLE)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_TRUST_ADMIN_);
    if (st) return st;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (LONG)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */;
    TRUSTED_DOMAIN_INFO_EX_ ti{};
    if (!tt_peek_copy(&ti, info, sizeof ti)) return (LONG)0xC0000005u;
    std::u16string name, flat;
    if (!read_lsa_us_val(ti.Name, name, false, &st)) return st;
    if (!read_lsa_us_val(ti.FlatName, flat, true, &st)) return st;
    if (name.size() > 32766 || flat.size() > 32766) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, ti.Sid, &pst)) return ST_INVALID_PARAMETER_;

    std::u16string nl = to_lower_u16(name);
    std::u16string fl = flat.empty() ? nl : to_lower_u16(flat);
    if (flat.empty()) {
        if (!tt::try_str_reserve(flat, name.size())) return ST_NO_MEMORY_;
        flat = name;
    }
    tt::SysvScopedLock lk(lsa_ext_lock);
    for (const auto &tdp : g_trusted_domains) {
        if (tdp->name_lower == nl || sid_eq(tdp->sid.b, sb.b))
            return ST_OBJECT_NAME_COLLISION_;
    }
    LsaRefPtr<lsa_trusted_domain> td(new (std::nothrow) lsa_trusted_domain());
    if (!td) return ST_NO_MEMORY_;
    td->name = std::move(name);
    td->name_lower = std::move(nl);
    td->flat_name = std::move(flat);
    td->flat_lower = std::move(fl);
    td->sid_size = sid_len(sb.b);
    td->sid = sb;
    td->trust_direction = ti.TrustDirection;
    td->trust_type = ti.TrustType;
    td->trust_attributes = ti.TrustAttributes;
    auto *hobj = new (std::nothrow) lsa_td_handle_obj{ td, map_td_access(access) };
    if (!hobj) return ST_NO_MEMORY_;
    if (!g_trusted_domains.push(td)) { delete hobj; return ST_NO_MEMORY_; }
    tt::Ref h_hold;
    HANDLE h = lsa_alloc_custom_handle(LSA_KIND_TRUSTED_DOMAIN, (intptr_t)hobj, lsa_td_destroy, &h_hold);
    if (!h) {
        g_trusted_domains.erase_at(g_trusted_domains.size() - 1);
        delete hobj;
        return ST_NO_MEMORY_;
    }
    lk.unlock();
    if (!tt_poke(dom_out, h)) {
        if (h_hold) tt_handle_close_if(h, h_hold.get());
        tt::SysvScopedLock lk2(lsa_ext_lock);
        for (size_t i = 0; i < g_trusted_domains.size(); i++) {
            if (g_trusted_domains[i] == td.get()) {
                g_trusted_domains.erase_at(i);
                break;
            }
        }
        return (LONG)0xC0000005u;
    }
    return ST_SUCCESS_;
}

static WINAPI LONG tt_LsaDeleteTrustedDomain(HANDLE pol, void *sid)
{
    LONG st = lsa_check_policy_ext(pol, LSA_POL_TRUST_ADMIN_);
    if (st) return st;
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) return ST_INVALID_PARAMETER_;
    LsaRefPtr<lsa_trusted_domain> rec;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (size_t i = 0; i < g_trusted_domains.size(); i++) {
            if (sid_eq(g_trusted_domains[i]->sid.b, sb.b)) {
                rec = g_trusted_domains.ref_at(i);
                g_trusted_domains.erase_at(i);
                break;
            }
        }
    }
    if (rec) {
        if (!rec->name_lower.empty()) tt_sec::lsa_td_forest_trust_erase(rec->name_lower);
        return ST_SUCCESS_;
    }
    return ST_OBJECT_NAME_NOT_FOUND_;
}

static WINAPI LONG tt_LsaOpenTrustedDomainByName(HANDLE pol, LSA_US_ *name, DWORD access, HANDLE *dom_out)
{
    if (!dom_out || !tt_mem_writable(dom_out, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(dom_out, (HANDLE)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (LONG)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */;
    std::u16string nm;
    if (!read_lsa_us(name, nm, false, &st)) return st;
    std::u16string nl = to_lower_u16(nm);
    tt::SysvScopedLock lk(lsa_ext_lock);
    for (size_t i = 0; i < g_trusted_domains.size(); i++) {
        auto *tdp = g_trusted_domains[i];
        if (tdp->name_lower == nl || tdp->flat_lower == nl) {
            auto *hobj = new (std::nothrow) lsa_td_handle_obj{ g_trusted_domains.ref_at(i), map_td_access(access) };
            if (!hobj) return ST_NO_MEMORY_;
            tt::Ref h_hold;
            HANDLE h = lsa_alloc_custom_handle(LSA_KIND_TRUSTED_DOMAIN, (intptr_t)hobj, lsa_td_destroy, &h_hold);
            if (!h) { delete hobj; return ST_NO_MEMORY_; }
            lk.unlock();
            if (!tt_poke(dom_out, h)) {
                if (h_hold) tt_handle_close_if(h, h_hold.get());
                return (LONG)0xC0000005u;
            }
            return ST_SUCCESS_;
        }
    }
    return ST_OBJECT_NAME_NOT_FOUND_;
}

struct TdSnapItem {
    lsa_trusted_domain *td;
    ULONG dir, type, attrs;
};
struct TdSnapBuf {
    TdSnapItem *p = nullptr;
    size_t n = 0, cap = 0;
    ~TdSnapBuf()
    {
        for (size_t i = 0; i < n; i++) {
            if (p[i].td && p[i].td->refs.n.fetch_sub(1, std::memory_order_acq_rel) == 1) delete p[i].td;
        }
        free(p);
    }
    bool empty() const { return n == 0; }
    size_t size() const { return n; }
    bool push(lsa_trusted_domain *raw)
    {
        if (n == cap) {
            size_t next = cap ? (cap + cap / 2) : 16;
            size_t bytes = 0;
            if (next < n + 1) next = n + 1;
            if (!tt::checked_mul(next, sizeof(TdSnapItem), &bytes)) return false;
            auto *q = (TdSnapItem *)realloc(p, bytes);
            if (!q) return false;
            p = q;
            cap = next;
        }
        raw->refs.n.fetch_add(1, std::memory_order_relaxed);
        p[n++] = { raw, raw->trust_direction, raw->trust_type, raw->trust_attributes };
        return true;
    }
};

static WINAPI LONG tt_LsaEnumerateTrustedDomains(HANDLE pol, ULONG *ctx, void **buf_out, ULONG pref_max, ULONG *count_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!ctx || !buf_out || !count_out ||
        !tt_mem_writable(ctx, sizeof(ULONG)) || !tt_mem_writable(buf_out, sizeof(void *)) ||
        !tt_mem_writable(count_out, sizeof(ULONG)))
        return ST_INVALID_PARAMETER_;
    ULONG start_u = 0;
    if (!tt_peek_copy(&start_u, ctx, sizeof(start_u)) ||
        !tt_poke(buf_out, (void *)nullptr) ||
        !tt_poke(count_out, (ULONG)0))
        return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;

    size_t start = start_u;
    TdSnapBuf snap;
    size_t sz = 0;
    ULONG next_ctx = 0;
    bool more = false;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        if (start >= g_trusted_domains.size()) return ST_NO_MORE_ENTRIES_;
        const size_t max_bytes = (pref_max == 0xFFFFFFFFu) ? SIZE_MAX : (size_t)pref_max;
        for (size_t i = start; i < g_trusted_domains.size(); i++) {
            auto *tdp = g_trusted_domains[i];
            size_t entry_sz = sizeof(LSA_TRUST_INFO_), n1 = 0, name_bytes = 0;
            if (!tt::checked_add(tdp->name.size(), (size_t)1u, &n1) ||
                !tt::checked_mul(n1, sizeof(WCHAR), &name_bytes) ||
                !lsa_align8_add(entry_sz, tdp->sid_size) ||
                !lsa_align8_add(entry_sz, name_bytes))
                return ST_NO_MEMORY_;
            size_t next_sz = 0;
            if (!tt::checked_add(sz, entry_sz, &next_sz)) {
                if (snap.empty()) return ST_NO_MEMORY_;
                more = true;
                break;
            }
            if (!snap.empty() && next_sz > max_bytes) {
                more = true;
                break;
            }
            if (!snap.push(tdp)) return ST_NO_MEMORY_;
            sz = next_sz;
        }
        next_ctx = (ULONG)(start + snap.size());
    }
    size_t n = snap.size();
    BYTE *blk = (BYTE *)tt_heap_alloc(sz, true);
    if (!blk) return ST_NO_MEMORY_;
    auto *arr = (LSA_TRUST_INFO_ *)blk;
    BYTE *p = (BYTE *)(arr + n);
    for (size_t i = 0; i < n; i++) {
        const auto &td = *snap.p[i].td;
        memcpy(p, td.sid.b, td.sid_size);
        arr[i].Sid = p;
        p += (td.sid_size + 7u) & ~7u;
        WCHAR *wp = (WCHAR *)p;
        memcpy(wp, td.name.data(), td.name.size() * sizeof(WCHAR));
        wp[td.name.size()] = 0;
        arr[i].Name.Buffer = wp;
        arr[i].Name.Length = (WORD)(td.name.size() * sizeof(WCHAR));
        arr[i].Name.MaximumLength = (WORD)((td.name.size() + 1) * sizeof(WCHAR));
        p += ((td.name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u;
    }
    if (!tt_mem_writable(ctx, sizeof(ULONG)) ||
        !tt_mem_writable(buf_out, sizeof(void *)) ||
        !tt_mem_writable(count_out, sizeof(ULONG)) ||
        !tt_poke(ctx, next_ctx) ||
        !tt_poke(count_out, (ULONG)n) ||
        !tt_poke(buf_out, (void *)blk)) {
        tt_poke(ctx, start_u);
        tt_poke(count_out, (ULONG)0);
        tt_poke(buf_out, (void *)nullptr);
        tt_heap_free(blk);
        return (LONG)0xC0000005u;
    }
    return more ? 0x00000105L /* STATUS_MORE_ENTRIES */ : ST_SUCCESS_;
}

static WINAPI LONG tt_LsaEnumerateTrustedDomainsEx(HANDLE pol, ULONG *ctx, void **buf_out, ULONG pref_max, ULONG *count_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!ctx || !buf_out || !count_out ||
        !tt_mem_writable(ctx, sizeof(ULONG)) || !tt_mem_writable(buf_out, sizeof(void *)) ||
        !tt_mem_writable(count_out, sizeof(ULONG)))
        return ST_INVALID_PARAMETER_;
    ULONG start_u = 0;
    if (!tt_peek_copy(&start_u, ctx, sizeof(start_u)) ||
        !tt_poke(buf_out, (void *)nullptr) ||
        !tt_poke(count_out, (ULONG)0))
        return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;

    size_t start = start_u;
    TdSnapBuf snap;
    size_t sz = 0;
    ULONG next_ctx = 0;
    bool more = false;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        if (start >= g_trusted_domains.size()) return ST_NO_MORE_ENTRIES_;
        const size_t max_bytes = (pref_max == 0xFFFFFFFFu) ? SIZE_MAX : (size_t)pref_max;
        for (size_t i = start; i < g_trusted_domains.size(); i++) {
            auto *tdp = g_trusted_domains[i];
            size_t entry_sz = sizeof(TRUSTED_DOMAIN_INFO_EX_);
            size_t n1 = 0, name_bytes = 0, f1 = 0, flat_bytes = 0;
            if (!tt::checked_add(tdp->name.size(), (size_t)1u, &n1) ||
                !tt::checked_mul(n1, sizeof(WCHAR), &name_bytes) ||
                !tt::checked_add(tdp->flat_name.size(), (size_t)1u, &f1) ||
                !tt::checked_mul(f1, sizeof(WCHAR), &flat_bytes) ||
                !lsa_align8_add(entry_sz, tdp->sid_size) ||
                !lsa_align8_add(entry_sz, name_bytes) ||
                !lsa_align8_add(entry_sz, flat_bytes))
                return ST_NO_MEMORY_;
            size_t next_sz = 0;
            if (!tt::checked_add(sz, entry_sz, &next_sz)) {
                if (snap.empty()) return ST_NO_MEMORY_;
                more = true;
                break;
            }
            if (!snap.empty() && next_sz > max_bytes) {
                more = true;
                break;
            }
            if (!snap.push(tdp)) return ST_NO_MEMORY_;
            sz = next_sz;
        }
        next_ctx = (ULONG)(start + snap.size());
    }
    size_t n = snap.size();
    BYTE *blk = (BYTE *)tt_heap_alloc(sz, true);
    if (!blk) return ST_NO_MEMORY_;
    auto *arr = (TRUSTED_DOMAIN_INFO_EX_ *)blk;
    BYTE *p = (BYTE *)(arr + n);
    for (size_t i = 0; i < n; i++) {
        const auto &item = snap.p[i];
        const auto &td = *item.td;
        memcpy(p, td.sid.b, td.sid_size);
        arr[i].Sid = p;
        p += (td.sid_size + 7u) & ~7u;
        WCHAR *wp = (WCHAR *)p;
        memcpy(wp, td.name.data(), td.name.size() * sizeof(WCHAR));
        wp[td.name.size()] = 0;
        arr[i].Name.Buffer = wp;
        arr[i].Name.Length = (WORD)(td.name.size() * sizeof(WCHAR));
        arr[i].Name.MaximumLength = (WORD)((td.name.size() + 1) * sizeof(WCHAR));
        p += ((td.name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u;
        WCHAR *fp = (WCHAR *)p;
        memcpy(fp, td.flat_name.data(), td.flat_name.size() * sizeof(WCHAR));
        fp[td.flat_name.size()] = 0;
        arr[i].FlatName.Buffer = fp;
        arr[i].FlatName.Length = (WORD)(td.flat_name.size() * sizeof(WCHAR));
        arr[i].FlatName.MaximumLength = (WORD)((td.flat_name.size() + 1) * sizeof(WCHAR));
        p += ((td.flat_name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u;
        arr[i].TrustDirection = item.dir;
        arr[i].TrustType = item.type;
        arr[i].TrustAttributes = item.attrs;
    }
    if (!tt_mem_writable(ctx, sizeof(ULONG)) ||
        !tt_mem_writable(buf_out, sizeof(void *)) ||
        !tt_mem_writable(count_out, sizeof(ULONG)) ||
        !tt_poke(ctx, next_ctx) ||
        !tt_poke(count_out, (ULONG)n) ||
        !tt_poke(buf_out, (void *)blk)) {
        tt_poke(ctx, start_u);
        tt_poke(count_out, (ULONG)0);
        tt_poke(buf_out, (void *)nullptr);
        tt_heap_free(blk);
        return (LONG)0xC0000005u;
    }
    return more ? 0x00000105L /* STATUS_MORE_ENTRIES */ : ST_SUCCESS_;
}

static bool copy_td_query_snap(lsa_trusted_domain &dst, const lsa_trusted_domain &src)
{
    if (!tt::try_str_reserve(dst.name, src.name.size()) ||
        !tt::try_str_reserve(dst.flat_name, src.flat_name.size()))
        return false;
    dst.name = src.name;
    dst.flat_name = src.flat_name;
    dst.sid = src.sid;
    dst.sid_size = src.sid_size;
    dst.trust_direction = src.trust_direction;
    dst.trust_type = src.trust_type;
    dst.trust_attributes = src.trust_attributes;
    dst.posix_offset = src.posix_offset;
    dst.supported_enc_types = src.supported_enc_types;
    return true;
}

static LONG query_td_info(const lsa_trusted_domain &td, int info_class, void **buf_out)
{
    if (td.name.size() > 32766 || td.flat_name.size() > 32766) return ST_INVALID_PARAMETER_;
    auto commit = [buf_out](void *p) -> LONG {
        if (!tt_poke(buf_out, p)) {
            tt_heap_free(p);
            return (LONG)0xC0000005u;
        }
        return ST_SUCCESS_;
    };
    switch (info_class) {
    case 1: { /* TrustedDomainNameInformation */
        size_t sz = sizeof(LSA_US_) + (td.name.size() + 1) * sizeof(WCHAR);
        auto *us = (LSA_US_ *)tt_heap_alloc(sz, true);
        if (!us) return ST_NO_MEMORY_;
        WCHAR *wp = (WCHAR *)(us + 1);
        memcpy(wp, td.name.data(), td.name.size() * sizeof(WCHAR));
        wp[td.name.size()] = 0;
        us->Buffer = wp;
        us->Length = (WORD)(td.name.size() * sizeof(WCHAR));
        us->MaximumLength = (WORD)((td.name.size() + 1) * sizeof(WCHAR));
        return commit(us);
    }
    case 2: { /* TrustedControllersInformation */
        struct TRUSTED_CTRL_INFO_ { ULONG Entries; LSA_US_ *Names; };
        auto *ci = (TRUSTED_CTRL_INFO_ *)tt_heap_alloc(sizeof(TRUSTED_CTRL_INFO_), true);
        if (!ci) return ST_NO_MEMORY_;
        ci->Entries = 0;
        ci->Names = nullptr;
        return commit(ci);
    }
    case 3: { /* TrustedPosixOffsetInformation */
        auto *po = (ULONG *)tt_heap_alloc(sizeof(ULONG), true);
        if (!po) return ST_NO_MEMORY_;
        *po = td.posix_offset;
        return commit(po);
    }
    case 5: { /* TrustedDomainInformationBasic */
        size_t sz = sizeof(LSA_TRUST_INFO_) + ((td.sid_size + 7u) & ~7u) +
                    (((td.name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u);
        BYTE *blk = (BYTE *)tt_heap_alloc(sz, true);
        if (!blk) return ST_NO_MEMORY_;
        auto *bi = (LSA_TRUST_INFO_ *)blk;
        BYTE *sp = (BYTE *)(bi + 1);
        memcpy(sp, td.sid.b, td.sid_size);
        bi->Sid = sp;
        WCHAR *wp = (WCHAR *)(sp + ((td.sid_size + 7u) & ~7u));
        memcpy(wp, td.name.data(), td.name.size() * sizeof(WCHAR));
        wp[td.name.size()] = 0;
        bi->Name.Buffer = wp;
        bi->Name.Length = (WORD)(td.name.size() * sizeof(WCHAR));
        bi->Name.MaximumLength = (WORD)((td.name.size() + 1) * sizeof(WCHAR));
        return commit(bi);
    }
    case 6: { /* TrustedDomainInformationEx */
        size_t sz = sizeof(TRUSTED_DOMAIN_INFO_EX_) + ((td.sid_size + 7u) & ~7u) +
                    (((td.name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u) +
                    (((td.flat_name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u);
        BYTE *blk = (BYTE *)tt_heap_alloc(sz, true);
        if (!blk) return ST_NO_MEMORY_;
        auto *ex = (TRUSTED_DOMAIN_INFO_EX_ *)blk;
        BYTE *sp = (BYTE *)(ex + 1);
        memcpy(sp, td.sid.b, td.sid_size);
        ex->Sid = sp;
        BYTE *p = sp + ((td.sid_size + 7u) & ~7u);
        WCHAR *wp = (WCHAR *)p;
        memcpy(wp, td.name.data(), td.name.size() * sizeof(WCHAR));
        wp[td.name.size()] = 0;
        ex->Name.Buffer = wp;
        ex->Name.Length = (WORD)(td.name.size() * sizeof(WCHAR));
        ex->Name.MaximumLength = (WORD)((td.name.size() + 1) * sizeof(WCHAR));
        p += ((td.name.size() + 1) * sizeof(WCHAR) + 7u) & ~7u;
        WCHAR *fp = (WCHAR *)p;
        memcpy(fp, td.flat_name.data(), td.flat_name.size() * sizeof(WCHAR));
        fp[td.flat_name.size()] = 0;
        ex->FlatName.Buffer = fp;
        ex->FlatName.Length = (WORD)(td.flat_name.size() * sizeof(WCHAR));
        ex->FlatName.MaximumLength = (WORD)((td.flat_name.size() + 1) * sizeof(WCHAR));
        ex->TrustDirection = td.trust_direction;
        ex->TrustType = td.trust_type;
        ex->TrustAttributes = td.trust_attributes;
        return commit(ex);
    }
    case 13: { /* TrustedDomainSupportedEncryptionTypes */
        auto *et = (ULONG *)tt_heap_alloc(sizeof(ULONG), true);
        if (!et) return ST_NO_MEMORY_;
        *et = td.supported_enc_types;
        return commit(et);
    }
    default:
        return ST_INVALID_INFO_CLASS_;
    }
}

/* lsa_ext_lock held: another thread may take buf's memory away at any time (bug: that ended the process) */
static LONG set_td_info(lsa_trusted_domain &td, int info_class, void *buf)
{
    if (!buf) return ST_INVALID_PARAMETER_;
    ULONG v;
    switch (info_class) {
    case 3: { /* TrustedPosixOffsetInformation */
        if (!tt_peek_copy(&v, buf, sizeof v)) return ST_INVALID_PARAMETER_;
        td.posix_offset = v;
        return ST_SUCCESS_;
    }
    case 6: { /* TrustedDomainInformationEx */
        TRUSTED_DOMAIN_INFO_EX_ ex;
        if (!tt_peek_copy(&ex, buf, sizeof ex)) return ST_INVALID_PARAMETER_;
        td.trust_direction = ex.TrustDirection;
        td.trust_type = ex.TrustType;
        td.trust_attributes = ex.TrustAttributes;
        return ST_SUCCESS_;
    }
    case 13: { /* TrustedDomainSupportedEncryptionTypes */
        if (!tt_peek_copy(&v, buf, sizeof v)) return ST_INVALID_PARAMETER_;
        td.supported_enc_types = v;
        return ST_SUCCESS_;
    }
    default:
        return ST_INVALID_INFO_CLASS_;
    }
}

static WINAPI LONG tt_LsaQueryTrustedDomainInfo(HANDLE pol, void *sid, int info_class, void **buf_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!buf_out || !tt_mem_writable(buf_out, sizeof(void *))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(buf_out, (void *)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) return ST_INVALID_PARAMETER_;
    lsa_trusted_domain snap{};
    bool found = false;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (const auto &tdp : g_trusted_domains) {
            if (sid_eq(tdp->sid.b, sb.b)) {
                if (!copy_td_query_snap(snap, *tdp)) return ST_NO_MEMORY_;
                found = true;
                break;
            }
        }
    }
    return found ? query_td_info(snap, info_class, buf_out) : ST_OBJECT_NAME_NOT_FOUND_;
}

static WINAPI LONG tt_LsaQueryTrustedDomainInfoByName(HANDLE pol, LSA_US_ *name, int info_class, void **buf_out)
{
    if (!pol) return ST_INVALID_HANDLE_;
    if (!buf_out || !tt_mem_writable(buf_out, sizeof(void *))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(buf_out, (void *)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;
    std::u16string nm;
    if (!read_lsa_us(name, nm, false, &st)) return st;
    std::u16string nl = to_lower_u16(nm);
    lsa_trusted_domain snap{};
    bool found = false;
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        for (const auto *tdp : g_trusted_domains) {
            if (tdp->name_lower == nl || tdp->flat_lower == nl) {
                if (!copy_td_query_snap(snap, *tdp)) return ST_NO_MEMORY_;
                found = true;
                break;
            }
        }
    }
    return found ? query_td_info(snap, info_class, buf_out) : ST_OBJECT_NAME_NOT_FOUND_;
}

static WINAPI LONG tt_LsaSetTrustedDomainInformation(HANDLE pol, void *sid, int info_class, void *buf)
{
    LONG st = lsa_check_policy_ext(pol, LSA_POL_TRUST_ADMIN_);
    if (st) return st;
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) return ST_INVALID_PARAMETER_;
    tt::SysvScopedLock lk(lsa_ext_lock);
    for (auto &tdp : g_trusted_domains) {
        if (sid_eq(tdp->sid.b, sb.b)) return set_td_info(*tdp, info_class, buf);
    }
    return ST_OBJECT_NAME_NOT_FOUND_;
}

static WINAPI LONG tt_LsaSetTrustedDomainInfoByName(HANDLE pol, LSA_US_ *name, int info_class, void *buf)
{
    LONG st = lsa_check_policy_ext(pol, LSA_POL_TRUST_ADMIN_);
    if (st) return st;
    std::u16string nm;
    if (!read_lsa_us(name, nm, false, &st)) return st;
    std::u16string nl = to_lower_u16(nm);
    tt::SysvScopedLock lk(lsa_ext_lock);
    for (auto *tdp : g_trusted_domains) {
        if (tdp->name_lower == nl || tdp->flat_lower == nl)
            return set_td_info(*tdp, info_class, buf);
    }
    return ST_OBJECT_NAME_NOT_FOUND_;
}

/* ================================================================== 6. SAFER */

static WINAPI BOOL tt_SaferCreateLevel(DWORD scope, DWORD level, DWORD open_flags, void **handle_out, void *reserved)
{
    if (reserved) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!handle_out || !tt_mem_writable(handle_out, sizeof(void *))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (!safer_valid_scope(scope) || open_flags != 1 /* SAFER_LEVEL_OPEN */) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!safer_valid_level(level)) {
        tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
        return FALSE;
    }
    auto *obj = new (std::nothrow) safer_level_obj();
    if (!obj) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    obj->scope = scope;
    obj->level = level;
    {
        tt::SysvScopedLock lk(safer_lock);
        if (!tt::try_vec_grow(g_safer_levels, g_safer_levels.size() + 1)) {
            lk.unlock();
            delete obj;
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return FALSE;
        }
        g_safer_levels.push_back(obj);
    }
    if (!tt_poke(handle_out, (void *)obj)) {
        bool removed = false;
        {
            tt::SysvScopedLock lk(safer_lock);
            for (size_t i = 0; i < g_safer_levels.size(); i++) {
                if (g_safer_levels[i] == obj) {
                    if (i + 1 < g_safer_levels.size()) g_safer_levels[i] = g_safer_levels.back();
                    g_safer_levels.pop_back();
                    removed = true;
                    break;
                }
            }
        }
        if (removed) {
            obj->magic = 0;
            delete obj;
        }
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SaferCloseLevel(void *handle)
{
    if (!handle) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    safer_level_obj *gone = nullptr;
    {
        tt::SysvScopedLock lk(safer_lock);
        for (size_t i = 0; i < g_safer_levels.size(); i++) {
            if (g_safer_levels[i] == handle) {
                gone = g_safer_levels[i];
                if (i + 1 < g_safer_levels.size()) g_safer_levels[i] = g_safer_levels.back();
                g_safer_levels.pop_back();
                break;
            }
        }
    }
    if (!gone) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    gone->magic = 0;
    delete gone;
    return TRUE;
}

static WINAPI BOOL tt_SaferComputeTokenFromLevel(void *handle, HANDLE in_tok, HANDLE *out_tok, DWORD flags, void *reserved)
{
    DWORD level = 0;
    {
        tt::SysvScopedLock lk(safer_lock);
        bool found = false;
        for (auto *x : g_safer_levels) if (x == handle) { level = x->level; found = true; break; }
        if (!found) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    }
    if (reserved || !out_tok || !tt_mem_writable(out_tok, sizeof(HANDLE))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!tt_poke(out_tok, (HANDLE)nullptr)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (level == 0 /* SAFER_LEVELID_DISALLOWED */) {
        tt_set_last_error(1260 /* ERROR_ACCESS_DISABLED_BY_POLICY */);
        return FALSE;
    }
    if (level == 0x40000 /* SAFER_LEVELID_FULLYTRUSTED */ && (flags & 1u /* SAFER_TOKEN_NULL_IF_EQUAL */)) {
        return TRUE;
    }
    TokRef src(in_tok ? in_tok : (HANDLE)(LONG_PTR)-4, 0x0002u /* TOKEN_DUPLICATE */);
    if (src.fail()) return FALSE;

    token *n = token_copy(src.t, level < 0x40000u ? src->kind : KIND_PRIMARY);
    if (!n) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { n };

    if (level < 0x40000u) {
        /* Strip Administrators (deny-only) and all privileges except SeChangeNotifyPrivilege (23). */
        n->filtered = true;
        n->lua = false;
        token_deny_sid(n, make_sid(5, { 32, 544 }).b);
        for (int k = n->nprivs; k-- > 0; ) {
            if (n->p[k].luid != 23) {
                memmove(&n->p[k], &n->p[k + 1], sizeof(n->p[0]) * (size_t)(n->nprivs - k - 1));
                n->nprivs--;
            }
        }
        /* H42-SEC-09: CONSTRAINED (0x10000) -> Low IL (0x1000) + RESTRICTED (S-1-5-12);
         * UNTRUSTED (0x01000) -> Untrusted IL (0x0000) + RESTRICTED (S-1-5-12). */
        if (level <= 0x10000u) {
            std::vector<sid_buf> rsids;
            if (!tt::try_vec_grow(rsids, rsids.size() + 1)) {
                tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
                return FALSE;
            }
            rsids.push_back(make_sid(5, { 12 }));
            if (!token_restrict(n, 0, rsids)) {
                tt_set_last_error(ERR_INVALID_PARAMETER_);
                return FALSE;
            }
            DWORD target_il = (level <= 0x01000u) ? 0x0000u /* Untrusted */ : 0x1000u /* Low */;
            if (token_il(n) > target_il) n->il = (int)target_il;
            tt_sec_limited = true;
        }
    }

    tt::Ref h_hold;
    HANDLE h = token_handle(n, 0xF01FFu, &h_hold);
    if (!h) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
    if (!tt_poke(out_tok, h)) {
        if (h_hold) tt_handle_close_if(h, h_hold.get());
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_SaferGetPolicyInformation(DWORD scope, DWORD info_class, DWORD bufsz, void *buf, DWORD *req, void *reserved)
{
    (void)reserved;
    if (!safer_valid_scope(scope) || !req || !tt_mem_writable(req, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    static const DWORD levels[5] = { 0x00000, 0x01000, 0x10000, 0x20000, 0x40000 };
    DWORD val = 0;
    const void *src = nullptr;
    DWORD need = 0;
    if (info_class == 1 /* SaferPolicyLevelList */) {
        src = levels;
        need = sizeof(levels);
    } else {
        tt::ScopedLock lk(safer_lock);
        const safer_policy_state &ps = g_safer_policy[scope == 1 ? 0 : 1];
        if (info_class == 2 /* SaferPolicyEnableTransparentEnforcement */) val = ps.transparent_enforcement;
        else if (info_class == 3 /* SaferPolicyDefaultLevel */) val = ps.default_level;
        else if (info_class == 4 /* SaferPolicyEvaluateUserScope */) val = ps.evaluate_user_scope;
        else if (info_class == 5 /* SaferPolicyScopeFlags */) val = ps.scope_flags;
        else { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
        src = &val;
        need = sizeof(DWORD);
    }
    if (!buf || bufsz < need) {
        if (!tt_poke(req, need)) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_);
        return FALSE;
    }
    if (!tt_mem_writable(buf, need) || !tt_mem_writable(req, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!tt_poke_copy(buf, src, need) || !tt_poke(req, need)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_SaferIdentifyLevel(DWORD count, SAFER_CODE_PROPERTIES_ *props, void **handle_out, void *reserved)
{
    static constexpr DWORD SAFER_CRITERIA_V1_MASK_ = 0x0000101Fu;
    static constexpr DWORD SAFER_CRITERIA_V2_MASK_ = 0x0000103Fu;
    if (!handle_out || !tt_mem_writable(handle_out, sizeof(void *))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    if (reserved || count == 0 || !props) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD cb = 0;
    if (!tt_peek_copy(&cb, props, sizeof(cb))) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    DWORD flags_mask = 0;
    if (cb == sizeof(SAFER_CODE_PROPERTIES_)) {
        flags_mask = SAFER_CRITERIA_V1_MASK_;
    } else if (cb == sizeof(SAFER_CODE_PROPERTIES_V2_)) {
        flags_mask = SAFER_CRITERIA_V2_MASK_;
    } else {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t total_bytes = 0;
    if (!tt::checked_mul((size_t)count, (size_t)cb, &total_bytes)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!tt_mem_readable(props, total_bytes)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    const auto *base = reinterpret_cast<const uint8_t *>(props);
    for (DWORD i = 0; i < count; i++) {
        DWORD hdr[2] = {};
        if (!tt_peek_copy(hdr, base + (size_t)i * cb, sizeof(hdr))) {
            tt_set_last_error(998 /* ERROR_NOACCESS */);
            return FALSE;
        }
        if (hdr[0] != cb || (hdr[1] & ~flags_mask) != 0) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
    }
    return tt_SaferCreateLevel(1, 0x40000, 1, handle_out, nullptr);
}

static WINAPI BOOL tt_SaferSetLevelInformation(void *handle, DWORD info_class, void *buf, DWORD bufsz)
{
    bool buf_ok = buf && bufsz > 0 && tt_mem_readable(buf, bufsz);
    std::shared_ptr<tt::TryBuf> str_buf;
    bool str_oom = false;
    sid_buf owner_sid{};
    DWORD owner_len = 0;
    bool owner_ok = false;
    if (buf_ok) {
        if (info_class == 3 || info_class == 4) {
            size_t wbytes = (size_t)(bufsz / sizeof(WCHAR)) * sizeof(WCHAR);
            str_buf = tt::try_make_shared<tt::TryBuf>();
            if (!str_buf) {
                str_oom = true;
            } else if (wbytes > 0) {
                uint8_t chunk[2048];
                size_t done = 0;
                while (done < wbytes) {
                    size_t take = std::min(sizeof(chunk), wbytes - done);
                    if (!tt_peek_copy(chunk, (const uint8_t *)buf + done, take)) { buf_ok = false; break; }
                    if (!str_buf->append(chunk, take)) { str_oom = true; break; }
                    done += take;
                }
            }
        } else if (info_class == 10 && bufsz >= 8 && sid_copy(owner_sid, buf)) {
            owner_len = sid_len(owner_sid.b);
            owner_ok = owner_len <= bufsz;
        }
    }

    tt::SysvScopedLock lk(safer_lock);
    safer_level_obj *obj = nullptr;
    for (auto *x : g_safer_levels) if (x == handle) { obj = x; break; }
    if (!obj) { tt_set_last_error(ERR_INVALID_HANDLE_); return FALSE; }
    if (!buf_ok) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (str_oom) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    if (info_class == 3 /* SaferObjectFriendlyName */) {
        obj->friendly_name = std::move(str_buf);
        return TRUE;
    }
    if (info_class == 4 /* SaferObjectDescription */) {
        obj->description = std::move(str_buf);
        return TRUE;
    }
    if (info_class == 10 /* SaferObjectDefaultOwner */) {
        if (!owner_ok) { tt_set_last_error(ERR_INVALID_SID_); return FALSE; }
        memcpy(obj->default_owner.b, owner_sid.b, owner_len);
        obj->has_default_owner = true;
        return TRUE;
    }
    tt_set_last_error(ERR_INVALID_PARAMETER_);
    return FALSE;
}

static WINAPI BOOL tt_SaferiIsExecutableFileType(const WCHAR *path, BOOLEAN from_shell)
{
    (void)from_shell;
    std::u16string ps;
    if (!path || !tt_peek_guest_wstr(path, ps) || ps.empty()) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    size_t dot_pos = std::u16string::npos;
    for (size_t i = ps.size(); i > 0; i--) {
        char16_t c = ps[i - 1];
        if (c == u'\\' || c == u'/') break;
        if (c == u'.') { dot_pos = i; break; }
    }
    if (dot_pos == std::u16string::npos || dot_pos >= ps.size()) { tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return FALSE; }
    char ext[16] = {};
    size_t rem = ps.size() - dot_pos;
    if (rem >= sizeof(ext)) { tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return FALSE; }
    for (size_t i = 0; i < rem; i++) {
        char16_t c = ps[dot_pos + i];
        if (c >= 128) { tt_set_last_error(1168 /* ERROR_NOT_FOUND */); return FALSE; }
        ext[i] = (char)tolower((unsigned char)c);
    }
    static const char *const exts[] = {
        "ade", "adp", "bas", "bat", "chm", "cmd", "com", "cpl", "crt", "dll", "drv",
        "exe", "hlp", "hta", "inf", "ins", "isp", "jar", "js", "jse", "lnk", "mdb",
        "mde", "msc", "msi", "msp", "mst", "ocx", "pcd", "pif", "ps1", "reg", "scr",
        "sct", "shb", "shs", "sys", "url", "vb", "vbe", "vbs", "wsc", "wsf", "wsh"
    };
    for (const char *e : exts) if (!strcmp(ext, e)) return TRUE;
    tt_set_last_error(1168 /* ERROR_NOT_FOUND */);
    return FALSE;
}

/* ================================================================== 7. EFS & EncryptedFileRaw */

static BOOL encrypt_file_utf8(const char *f)
{
    tt::KeepErrno keep_errno;
    if (!f || !*f) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    char *u = tt_win_to_unix(f);
    if (!u) { tt_set_last_error(ERR_PATH_NOT_FOUND_); return FALSE; }
    struct stat st{};
    if (stat(u, &st) != 0) {
        int e = errno;
        DWORD err = tt_path_error(u, e);
        free(u);
        tt_set_last_error(err);
        return FALSE;
    }
    free(u);
    /* Matches FileEncryptionStatusW reporting FILE_SYSTEM_NOT_SUPPORT on Linux drives. */
    tt_set_last_error(ERR_NOT_SUPPORTED_);
    return FALSE;
}

static WINAPI BOOL tt_EncryptFileW(const WCHAR *f)
{
    std::u16string ws;
    bool oom = false;
    if (!f || !tt_peek_guest_wstr(f, ws, false, &oom)) {
        tt_set_last_error(oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::TryBuf u8;
    if (!tt_u16_to_utf8_trybuf(reinterpret_cast<const WCHAR *>(ws.data()), ws.size(), u8)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return FALSE;
    }
    return encrypt_file_utf8(u8.data());
}

static WINAPI BOOL tt_EncryptFileA(const char *f)
{
    std::string ab;
    bool oom = false;
    if (!f || !tt_peek_guest_astr(f, ab, false, &oom)) {
        tt_set_last_error(oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    tt::AU u(ab.c_str(), tt_file_cp());
    if (!u.c_str()) { tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_); return FALSE; }
    return encrypt_file_utf8(u);
}

static DWORD open_efs_raw_utf8(const char *path, ULONG flags, void **ctx_out)
{
    tt::KeepErrno keep_errno;
    if (!path || !*path || !ctx_out || !tt_mem_writable(ctx_out, sizeof(void *))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return ERR_INVALID_PARAMETER_;
    }
    if (!tt_poke(ctx_out, (void *)nullptr)) {
        tt_set_last_error(ERR_NOACCESS_);
        return ERR_NOACCESS_;
    }
    if (flags & ~0x07u /* CREATE_FOR_IMPORT | CREATE_FOR_DIR | OVERWRITE_HIDDEN */) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return ERR_INVALID_PARAMETER_;
    }
    if (flags & 2u /* CREATE_FOR_DIR */) {
        tt_set_last_error(ERR_NOT_SUPPORTED_);
        return ERR_NOT_SUPPORTED_;
    }
    char *upath = tt_win_to_unix(path);
    if (!upath) { tt_set_last_error(ERR_PATH_NOT_FOUND_); return ERR_PATH_NOT_FOUND_; }
    bool is_import = (flags & 1u /* CREATE_FOR_IMPORT */) != 0;
    int fd;
    do {
        fd = is_import
            ? open(upath, O_WRONLY | O_CREAT | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK, 0600)
            : open(upath, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    } while (fd < 0 && errno == EINTR);
    int saved_errno = errno;
    free(upath);
    if (fd < 0) {
        DWORD e = (saved_errno == ENOENT) ? ERR_FILE_NOT_FOUND_
                : (saved_errno == ENOTDIR) ? ERR_PATH_NOT_FOUND_ : ERR_ACCESS_DENIED_;
        tt_set_last_error(e);
        return e;
    }
    struct stat st{};
    bool ok_reg = (fstat(fd, &st) == 0 && S_ISREG(st.st_mode));
    if (ok_reg && is_import) {
        int tr;
        do { tr = ftruncate(fd, 0); } while (tr < 0 && errno == EINTR);
        if (tr != 0) ok_reg = false;
    }
    if (!ok_reg) {
        close(fd);
        tt_set_last_error(ERR_ACCESS_DENIED_);
        return ERR_ACCESS_DENIED_;
    }
    auto *c = new (std::nothrow) efs_raw_ctx();
    if (!c) {
        close(fd);
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    c->fd = fd;
    c->flags = flags;
    {
        tt::SysvScopedLock lk(efs_raw_lock);
        if (!tt::try_vec_grow(g_efs_ctxs, g_efs_ctxs.size() + 1)) {
            lk.unlock();
            close(fd);
            delete c;
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return ERR_NOT_ENOUGH_MEMORY_;
        }
        g_efs_ctxs.push_back(c);
    }
    if (!tt_poke(ctx_out, (void *)c)) {
        bool removed = false;
        {
            tt::SysvScopedLock lk(efs_raw_lock);
            for (size_t i = 0; i < g_efs_ctxs.size(); i++) {
                if (g_efs_ctxs[i] == c) {
                    if (i + 1 < g_efs_ctxs.size()) g_efs_ctxs[i] = g_efs_ctxs.back();
                    g_efs_ctxs.pop_back();
                    removed = true;
                    break;
                }
            }
        }
        if (removed) {
            close(c->fd);
            c->magic = 0;
            delete c;
        }
        tt_set_last_error(ERR_NOACCESS_);
        return ERR_NOACCESS_;
    }
    return ERR_SUCCESS_;
}

static WINAPI DWORD tt_OpenEncryptedFileRawW(const WCHAR *filename, ULONG flags, void **ctx_out)
{
    std::u16string ws;
    bool oom = false;
    if (!filename || !tt_peek_guest_wstr(filename, ws, false, &oom))
        return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
    tt::TryBuf u8;
    if (!tt_u16_to_utf8_trybuf(reinterpret_cast<const WCHAR *>(ws.data()), ws.size(), u8))
        return ERR_NOT_ENOUGH_MEMORY_;
    return open_efs_raw_utf8(u8.data(), flags, ctx_out);
}

static WINAPI DWORD tt_OpenEncryptedFileRawA(const char *filename, ULONG flags, void **ctx_out)
{
    std::string ab;
    bool oom = false;
    if (!filename || !tt_peek_guest_astr(filename, ab, false, &oom))
        return oom ? ERR_NOT_ENOUGH_MEMORY_ : ERR_INVALID_PARAMETER_;
    tt::AU u(ab.c_str(), tt_file_cp());
    if (!u.c_str()) return ERR_NOT_ENOUGH_MEMORY_;
    return open_efs_raw_utf8(u, flags, ctx_out);
}

typedef DWORD (WINAPI *fe_export_cb)(BYTE *pbData, void *pvCallbackContext, ULONG ulLength);
typedef DWORD (WINAPI *fe_import_cb)(BYTE *pbData, void *pvCallbackContext, ULONG *ulLength);

static WINAPI DWORD tt_ReadEncryptedFileRaw(fe_export_cb cb, void *cb_ctx, void *ctx)
{
    if (!tt_code_callable((const void *)cb) || !ctx) return ERR_INVALID_PARAMETER_;
    int fd = -1;
    bool wrong_mode = false;
    tt::UnwindUndo fd_undo((void *)nullptr, [](void *p) { if (!p) return; tt::KeepErrno ke; close((int)(intptr_t)p - 1); }, true);
    {
        tt::KeepErrno ke;
        tt::SysvScopedLock lk(efs_raw_lock);
        for (auto *c : g_efs_ctxs) {
            if (c == ctx && c->fd >= 0) {
                if (c->flags & 1u /* CREATE_FOR_IMPORT */) { wrong_mode = true; break; }
                fd = fcntl(c->fd, F_DUPFD_CLOEXEC, 0);
                if (fd >= 0) fd_undo.held((void *)(intptr_t)(fd + 1));
                break;
            }
        }
    }
    if (wrong_mode) return ERR_INVALID_PARAMETER_;
    if (fd < 0) return ERR_INVALID_HANDLE_;
    constexpr size_t kEfsBufSz = 65536;
    BYTE *buf = (BYTE *)tt_heap_alloc(kEfsBufSz, true);
    if (!buf) {
        tt::KeepErrno ke;
        tt_nosuspend_enter();
        fd_undo.end();
        close(fd);
        tt_nosuspend_leave();
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    /* Guest-heap wipe/free must stay at_end=false: at_end runs under tt_nosuspend on the terminating thread. */
    tt::UnwindUndo buf_undo(buf, [](void *p) {
        if (!p) return;
        size_t w = 0;
        tt_poke_zero(p, kEfsBufSz, &w);
        tt_heap_free(p);
    });
    DWORD res = ERR_SUCCESS_;
    for (;;) {
        ssize_t n;
        {
            tt::KeepErrno ke;
            do { n = read(fd, buf, kEfsBufSz); } while (n < 0 && errno == EINTR);
        }
        if (n < 0) { res = 30 /* ERROR_READ_FAULT */; break; }
        DWORD rc = ERR_SUCCESS_;
        { tt::AppCall app; rc = cb(buf, cb_ctx, (ULONG)n); }
        if (rc != ERR_SUCCESS_) { res = rc; break; }
        if (n == 0) break;
    }
    { size_t w = 0; tt_poke_zero(buf, kEfsBufSz, &w); }
    buf_undo.end();
    tt_heap_free(buf);
    {
        tt::KeepErrno ke;
        tt_nosuspend_enter();
        fd_undo.end();
        close(fd);
        tt_nosuspend_leave();
    }
    return res;
}

static WINAPI DWORD tt_WriteEncryptedFileRaw(fe_import_cb cb, void *cb_ctx, void *ctx)
{
    if (!tt_code_callable((const void *)cb) || !ctx) return ERR_INVALID_PARAMETER_;
    int fd = -1;
    bool wrong_mode = false;
    tt::UnwindUndo fd_undo((void *)nullptr, [](void *p) { if (!p) return; tt::KeepErrno ke; close((int)(intptr_t)p - 1); }, true);
    {
        tt::KeepErrno ke;
        tt::SysvScopedLock lk(efs_raw_lock);
        for (auto *c : g_efs_ctxs) {
            if (c == ctx && c->fd >= 0) {
                if ((c->flags & 1u /* CREATE_FOR_IMPORT */) == 0) { wrong_mode = true; break; }
                fd = fcntl(c->fd, F_DUPFD_CLOEXEC, 0);
                if (fd >= 0) fd_undo.held((void *)(intptr_t)(fd + 1));
                break;
            }
        }
    }
    if (wrong_mode) return ERR_INVALID_PARAMETER_;
    if (fd < 0) return ERR_INVALID_HANDLE_;
    constexpr size_t kEfsBufSz = 65536;
    struct EfsStage { ULONG len; BYTE buf[kEfsBufSz]; };
    auto *stage = (EfsStage *)tt_heap_alloc(sizeof(EfsStage), true);
    if (!stage) {
        tt::KeepErrno ke;
        tt_nosuspend_enter();
        fd_undo.end();
        close(fd);
        tt_nosuspend_leave();
        return ERR_NOT_ENOUGH_MEMORY_;
    }
    tt::UnwindUndo buf_undo(stage, [](void *p) {
        if (!p) return;
        size_t w = 0;
        tt_poke_zero(p, sizeof(EfsStage), &w);
        tt_heap_free(p);
    });
    DWORD res = ERR_SUCCESS_;
    for (;;) {
        stage->len = (ULONG)kEfsBufSz;
        DWORD rc = ERR_SUCCESS_;
        { tt::AppCall app; rc = cb(stage->buf, cb_ctx, &stage->len); }
        if (rc != ERR_SUCCESS_) { res = rc; break; }
        ULONG len = stage->len;
        if (len == 0) break;
        if (len > kEfsBufSz) len = (ULONG)kEfsBufSz;
        size_t off = 0;
        {
            tt::KeepErrno ke;
            while (off < len) {
                ssize_t w = write(fd, stage->buf + off, len - off);
                if (w < 0 && errno == EINTR) continue;
                if (w <= 0) { res = 29 /* ERROR_WRITE_FAULT */; break; }
                off += (size_t)w;
            }
        }
        if (res != ERR_SUCCESS_) break;
    }
    { size_t w = 0; tt_poke_zero(stage, sizeof(EfsStage), &w); }
    buf_undo.end();
    tt_heap_free(stage);
    {
        tt::KeepErrno ke;
        tt_nosuspend_enter();
        fd_undo.end();
        close(fd);
        tt_nosuspend_leave();
    }
    return res;
}

static WINAPI void tt_CloseEncryptedFileRaw(void *ctx)
{
    if (!ctx) return;
    efs_raw_ctx *gone = nullptr;
    {
        tt::SysvScopedLock lk(efs_raw_lock);
        for (size_t i = 0; i < g_efs_ctxs.size(); i++) {
            if (g_efs_ctxs[i] == ctx) {
                gone = g_efs_ctxs[i];
                if (i + 1 < g_efs_ctxs.size()) g_efs_ctxs[i] = g_efs_ctxs.back();
                g_efs_ctxs.pop_back();
                break;
            }
        }
    }
    if (!gone) return;
    if (gone->fd >= 0) { tt::KeepErrno ke; close(gone->fd); }
    gone->magic = 0;
    delete gone;
}

/* ================================================================== 8. WCT, CreateProcessWithLogonW, MSI, Win31 */

static WINAPI void tt_RegisterWaitChainCOMCallback(void *call_state_cb, void *act_state_cb)
{
    __atomic_store_n(&g_wct_com_call_state, call_state_cb, __ATOMIC_RELEASE);
    __atomic_store_n(&g_wct_com_activation_state, act_state_cb, __ATOMIC_RELEASE);
}

static WINAPI void *tt_OpenThreadWaitChainSession(DWORD flags, void *callback)
{
    if ((flags & ~1u /* WCT_ASYNC_OPEN_FLAG */) ||
        ((flags & 1u) && !tt_code_callable(callback))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return nullptr;
    }
    auto *s = new (std::nothrow) wct_session();
    if (!s) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return nullptr; }
    s->flags = flags;
    s->callback = callback;
    {
        tt::SysvScopedLock lk(wct_lock);
        if (!tt::try_vec_grow(g_wct_sessions, g_wct_sessions.size() + 1)) {
            lk.unlock();
            delete s;
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return nullptr;
        }
        g_wct_sessions.push_back(s);
    }
    tt_set_last_error(0);
    return s;
}

static WINAPI void tt_CloseThreadWaitChainSession(void *handle)
{
    if (!handle) return;
    wct_session *gone = nullptr;
    {
        tt::SysvScopedLock lk(wct_lock);
        for (size_t i = 0; i < g_wct_sessions.size(); i++) {
            if (g_wct_sessions[i] == handle) {
                gone = g_wct_sessions[i];
                if (i + 1 < g_wct_sessions.size()) g_wct_sessions[i] = g_wct_sessions.back();
                g_wct_sessions.pop_back();
                break;
            }
        }
    }
    if (!gone) return;
    gone->magic = 0;
    delete gone;
}

static WINAPI BOOL tt_GetThreadWaitChain(void *handle, ULONG_PTR ctx, DWORD flags, DWORD tid,
                                         DWORD *node_count, WAITCHAIN_NODE_INFO_ *nodes, BOOL *is_cycle)
{
    (void)flags;
    if (!handle || !node_count || !nodes || !is_cycle ||
        !tt_mem_writable(node_count, sizeof(DWORD)) || !tt_mem_writable(is_cycle, sizeof(BOOL))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD sflags = 0;
    void *scb = nullptr;
    {
        tt::SysvScopedLock lk(wct_lock);
        bool valid = false;
        for (auto *s : g_wct_sessions) {
            if (s == handle) { sflags = s->flags; scb = s->callback; valid = true; break; }
        }
        if (!valid) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
    }
    if (*node_count < 1) {
        *node_count = 1;
        tt_set_last_error(ERR_MORE_DATA_);
        return FALSE;
    }
    if (!tt_mem_writable(nodes, sizeof(WAITCHAIN_NODE_INFO_))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    auto gpid = api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentProcessId");
    auto gtid = api<DWORD (WINAPI *)(void)>("kernel32", "GetCurrentThreadId");
    DWORD cur_pid = gpid ? gpid() : 0;
    DWORD cur_tid = gtid ? gtid() : 0;
    if (tid == 0) tid = cur_tid;
    if (tid != cur_tid) {
        auto ot = api<HANDLE (WINAPI *)(DWORD, BOOL, DWORD)>("kernel32", "OpenThread");
        auto ch = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
        HANDLE th = ot ? ot(0x0040 /* THREAD_QUERY_INFORMATION */, FALSE, tid) : nullptr;
        if (!th) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
        if (ch) ch(th);
    }
    memset(&nodes[0], 0, sizeof(WAITCHAIN_NODE_INFO_));
    nodes[0].ObjectType = 8 /* WctThreadType */;
    nodes[0].ObjectStatus = 2 /* WctStatusRunning */;
    nodes[0].ThreadObject.ProcessId = cur_pid;
    nodes[0].ThreadObject.ThreadId = tid;
    *node_count = 1;
    *is_cycle = FALSE;
    if ((sflags & 1u /* WCT_ASYNC_OPEN_FLAG */) && scb) {
        if (!tt_code_callable(scb)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_);
            return FALSE;
        }
        typedef void (WINAPI *wct_cb_t)(void *, ULONG_PTR, DWORD, DWORD *, WAITCHAIN_NODE_INFO_ *, BOOL *);
        { tt::AppCall app; ((wct_cb_t)scb)(handle, ctx, ERR_SUCCESS_, node_count, nodes, is_cycle); }
        tt_set_last_error(997 /* ERROR_IO_PENDING */);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_CreateProcessWithLogonW(const WCHAR *user, const WCHAR *domain, const WCHAR *password,
                                              DWORD logon_flags, const WCHAR *app, WCHAR *cmdline,
                                              DWORD creation_flags, void *env, const WCHAR *curdir,
                                              void *si, void *pi)
{
    std::u16string user_w;
    if ((logon_flags & ~3u /* LOGON_WITH_PROFILE | LOGON_NETCREDENTIALS_ONLY */) ||
        !user || !tt_peek_guest_wstr(user, user_w) || user_w.empty() ||
        !si || !tt_mem_readable(si, sizeof(DWORD)) ||
        !pi || !tt_mem_writable(pi, 2 * sizeof(HANDLE) + 2 * sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    auto logon = api<BOOL (WINAPI *)(const WCHAR *, const WCHAR *, const WCHAR *, DWORD, DWORD, HANDLE *)>("advapi32", "LogonUserW");
    auto cpau = api<BOOL (WINAPI *)(HANDLE, const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *)>("advapi32", "CreateProcessAsUserW");
    auto ch = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle");
    if (!logon || !cpau) { tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_); return FALSE; }
    HANDLE tok = nullptr;
    if (!logon(reinterpret_cast<const WCHAR *>(user_w.c_str()), domain, password, 2 /* LOGON32_LOGON_INTERACTIVE */, 0, &tok)) return FALSE;
    /* an elevated caller's is in its job (Win11 26100, q1440.start.CreateProcessWithLogonW.*); another caller's: not recorded (JOBT-1), in doubt nobody ends it */
    tt::UnwindUndo tok_undo(tok, [](void *h) {
        if (auto f = api<BOOL (WINAPI *)(HANDLE)>("kernel32", "CloseHandle")) f((HANDLE)h);
    });
    tt::UnwindUndo job_undo([]() -> void * { return (void *)(uintptr_t)tt_spawn_no_job; },
                            [](void *v) { tt_spawn_no_job = (uintptr_t)v != 0; });
    bool prev_no_job = tt_spawn_no_job;
    tt_spawn_no_job = !tt_elevated;
    BOOL ok = cpau(tok, app, cmdline, nullptr, nullptr, FALSE, creation_flags, env, curdir, si, pi);
    job_undo.back();
    tt_spawn_no_job = prev_no_job;
    job_undo.end();
    DWORD err = tt_get_last_error();
    tok_undo.end();
    if (ch) ch(tok);
    if (!ok) tt_set_last_error(err);
    return ok;
}

static bool darwin_decode_b85_guid(const char16_t *s, std::u16string &out_guid)
{
    static const uint8_t dec85[128] = {
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,0xff,
        0xff,0x00,0xff,0xff,0x01,0x02,0x03,0x04,0x05,0x06,0x07,0x08,0x09,0x0a,0x0b,0xff,
        0x0c,0x0d,0x0e,0x0f,0x10,0x11,0x12,0x13,0x14,0x15,0xff,0xff,0xff,0x16,0xff,0x17,
        0x18,0x19,0x1a,0x1b,0x1c,0x1d,0x1e,0x1f,0x20,0x21,0x22,0x23,0x24,0x25,0x26,0x27,
        0x28,0x29,0x2a,0x2b,0x2c,0x2d,0x2e,0x2f,0x30,0x31,0x32,0x33,0xff,0x34,0x35,0x36,
        0x37,0x38,0x39,0x3a,0x3b,0x3c,0x3d,0x3e,0x3f,0x40,0x41,0x42,0x43,0x44,0x45,0x46,
        0x47,0x48,0x49,0x4a,0x4b,0x4c,0x4d,0x4e,0x4f,0x50,0x51,0x52,0xff,0x53,0x54,0xff,
    };
    uint32_t words[4] = {};
    for (int g = 0; g < 4; g++) {
        uint64_t val = 0, base = 1;
        for (int j = 0; j < 5; j++) {
            char16_t ch = s[g * 5 + j];
            if (ch >= 128) return false;
            uint8_t d = dec85[(uint8_t)ch];
            if (d == 0xff) return false;
            val += (uint64_t)d * base;
            base *= 85;
        }
        if (val > 0xFFFFFFFFull) return false;
        words[g] = (uint32_t)val;
    }
    uint8_t raw[16];
    for (int g = 0; g < 4; g++) {
        raw[g * 4 + 0] = (uint8_t)(words[g] & 0xFF);
        raw[g * 4 + 1] = (uint8_t)((words[g] >> 8) & 0xFF);
        raw[g * 4 + 2] = (uint8_t)((words[g] >> 16) & 0xFF);
        raw[g * 4 + 3] = (uint8_t)((words[g] >> 24) & 0xFF);
    }
    out_guid = tt_guid_format_w(raw, true, true);
    return true;
}

static WINAPI DWORD tt_CommandLineFromMsiDescriptor(WCHAR *descriptor, WCHAR *cmdline, DWORD *cch)
{
    std::u16string desc;
    if (!descriptor || !tt_peek_guest_wstr(descriptor, desc) || desc.empty() ||
        !cch || !tt_mem_writable(cch, sizeof(DWORD)))
        return ERR_INVALID_PARAMETER_;
    typedef UINT (WINAPI *mpcfd_t)(const WCHAR *, WCHAR *, DWORD *, DWORD *);
    auto fn = api<mpcfd_t>("msi", "MsiProvideComponentFromDescriptorW");
    if (fn) return fn(reinterpret_cast<const WCHAR *>(desc.c_str()), cmdline, cch, nullptr);

    /* Direct Darwin-descriptor decomposition + MsiGetComponentPathW resolution.
     * Darwin format: 20-char product B85 + 0..38-char feature + ('>' + 20-char component B85 | '<') -> 21..79 chars. */
    if (desc.size() < 21 || desc.size() > 80) return ERR_INVALID_PARAMETER_;
    std::u16string prod, comp;
    if (!darwin_decode_b85_guid(desc.data(), prod)) return ERR_INVALID_PARAMETER_;
    size_t delim = desc.find_first_of(u"><", 20);
    if (delim == std::u16string::npos || delim - 20 > 38) return ERR_INVALID_PARAMETER_;
    if (desc[delim] == u'>') {
        if (desc.size() - (delim + 1) < 20) return ERR_INVALID_PARAMETER_;
        if (!darwin_decode_b85_guid(desc.data() + delim + 1, comp)) return ERR_INVALID_PARAMETER_;
    } else {
        return 1607 /* ERROR_UNKNOWN_COMPONENT */;
    }
    typedef int (WINAPI *mgcp_t)(const WCHAR *, const WCHAR *, WCHAR *, DWORD *);
    auto mgcp = api<mgcp_t>("msi", "MsiGetComponentPathW");
    if (!mgcp) return 1605 /* ERROR_UNKNOWN_PRODUCT */;
    int st = mgcp((const WCHAR *)prod.c_str(), (const WCHAR *)comp.c_str(), cmdline, cch);
    if (st == 3 /* INSTALLSTATE_LOCAL */ || st == 4 /* INSTALLSTATE_SOURCE */) return ERR_SUCCESS_;
    if (st == -3 /* INSTALLSTATE_MOREDATA */) return ERR_MORE_DATA_;
    if (st == -2 /* INSTALLSTATE_INVALIDARG */) return ERR_INVALID_PARAMETER_;
    return 1607 /* ERROR_UNKNOWN_COMPONENT */;
}

/* WIN31_MIGRATE_INIFILES (0x1) | WIN31_MIGRATE_GROUPS (0x2) */
constexpr DWORD WIN31_MIGRATE_VALID_FLAGS_ = 0x3u;
/* SynchronizeWindows31FilesAndWindowsNTRegistry action/sync flag bits (INIFILES|GROUPS|ALL|FORCE) */
constexpr DWORD WIN31_SYNC_VALID_FLAGS_    = 0x7u;

static WINAPI BOOL tt_QueryWindows31FilesMigration(DWORD flags)
{
    if (flags == 0 || (flags & ~WIN31_MIGRATE_VALID_FLAGS_) != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    /* Check HKCU\Software\Microsoft\Windows NT\CurrentVersion\Windows 3.1 Migration Status if present */
    typedef LONG (WINAPI *ropen_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *rqv_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *rclose_t)(HANDLE);
    auto ropen = api<ropen_t>("advapi32", "RegOpenKeyExW");
    auto rqv = api<rqv_t>("advapi32", "RegQueryValueExW");
    auto rclose = api<rclose_t>("advapi32", "RegCloseKey");
    if (ropen && rqv && rclose) {
        HANDLE hk = nullptr;
        static const char16_t sub[] = u"Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows 3.1 Migration Status";
        if (!ropen((HANDLE)(ULONG_PTR)0x80000001u /* HKCU */, (const WCHAR *)sub, 0, 0x20019 /* KEY_READ */, &hk) && hk) {
            DWORD ty = 0, val = 0, sz = sizeof(val);
            static const char16_t v_ini[] = u"IniFiles";
            static const char16_t v_grp[] = u"Groups";
            bool pending = false;
            if ((flags & 1u) && !rqv(hk, (const WCHAR *)v_ini, nullptr, &ty, (BYTE *)&val, &sz) && ty == 4 && val != 0)
                pending = true;
            sz = sizeof(val); val = 0;
            if ((flags & 2u) && !rqv(hk, (const WCHAR *)v_grp, nullptr, &ty, (BYTE *)&val, &sz) && ty == 4 && val != 0)
                pending = true;
            rclose(hk);
            tt_set_last_error(0);
            return pending ? TRUE : FALSE;
        }
    }
    tt_set_last_error(0);
    return FALSE;
}

static WINAPI BOOL tt_SynchronizeWindows31FilesAndWindowsNTRegistry(DWORD sync_action, DWORD flags,
                                                                    DWORD_PTR app_or_reserved, DWORD_PTR ctx_or_reserved)
{
    if ((sync_action & ~WIN31_SYNC_VALID_FLAGS_) != 0 || (flags & ~WIN31_SYNC_VALID_FLAGS_) != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    /* Parameters 3 and 4 are full pointer-width (DWORD_PTR: 64-bit on x64, 32-bit @16 on i386) and
     * may carry opaque caller context/cookie values or NULL; never truncate to 32-bit or reject valid cookies. */
    (void)app_or_reserved;
    (void)ctx_or_reserved;
    tt_set_last_error(0);
    return TRUE;
}

/* ================================================================== Wave ADV-3 shared hooks */

namespace tt_sec {

LONG lsa_td_create_basic(HANDLE pol, const std::u16string &name, const void *sid, DWORD access, HANDLE *dom_out)
{
    if (!dom_out || !tt_mem_writable(dom_out, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(dom_out, (HANDLE)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_TRUST_ADMIN_);
    if (st) return st;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (LONG)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */;
    if (name.empty() || name.size() > 32766) return ST_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) return ST_INVALID_PARAMETER_;

    std::u16string nl = to_lower_u16(name);
    tt::SysvScopedLock lk(lsa_ext_lock);
    for (const auto &tdp : g_trusted_domains) {
        if (tdp->name_lower == nl || sid_eq(tdp->sid.b, sb.b))
            return ST_OBJECT_NAME_COLLISION_;
    }
    LsaRefPtr<lsa_trusted_domain> td(new (std::nothrow) lsa_trusted_domain());
    if (!td ||
        !tt::try_str_reserve(td->name, name.size()) ||
        !tt::try_str_reserve(td->name_lower, nl.size()) ||
        !tt::try_str_reserve(td->flat_name, name.size()))
        return ST_NO_MEMORY_;
    td->name = name;
    td->name_lower = nl;
    td->flat_name = name;
    td->flat_lower = std::move(nl);
    td->sid_size = sid_len(sb.b);
    td->sid = sb;
    td->trust_direction = 2; /* TRUST_DIRECTION_OUTBOUND */
    td->trust_type = 1;      /* TRUST_TYPE_DOWNLEVEL */
    auto *hobj = new (std::nothrow) lsa_td_handle_obj{ td, map_td_access(access) };
    if (!hobj) return ST_NO_MEMORY_;
    if (!g_trusted_domains.push(td)) { delete hobj; return ST_NO_MEMORY_; }
    tt::Ref h_hold;
    HANDLE h = lsa_alloc_custom_handle(LSA_KIND_TRUSTED_DOMAIN, (intptr_t)hobj, lsa_td_destroy, &h_hold);
    if (!h) {
        g_trusted_domains.erase_at(g_trusted_domains.size() - 1);
        delete hobj;
        return ST_NO_MEMORY_;
    }
    lk.unlock();
    if (!tt_poke(dom_out, h)) {
        if (h_hold) tt_handle_close_if(h, h_hold.get());
        tt::SysvScopedLock lk2(lsa_ext_lock);
        for (size_t i = 0; i < g_trusted_domains.size(); i++) {
            if (g_trusted_domains[i] == td.get()) {
                g_trusted_domains.erase_at(i);
                break;
            }
        }
        return (LONG)0xC0000005u;
    }
    return ST_SUCCESS_;
}

LONG lsa_td_open_by_sid(HANDLE pol, const void *sid, DWORD access, HANDLE *dom_out)
{
    if (!dom_out || !tt_mem_writable(dom_out, sizeof(HANDLE))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(dom_out, (HANDLE)nullptr)) return (LONG)0xC0000005u;
    LONG st = lsa_check_policy_ext(pol, LSA_POL_VIEW_LOCAL_INFO_);
    if (st) return st;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (LONG)0xC0000061u /* STATUS_PRIVILEGE_NOT_HELD */;
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) return ST_INVALID_PARAMETER_;

    tt::SysvScopedLock lk(lsa_ext_lock);
    for (size_t i = 0; i < g_trusted_domains.size(); i++) {
        auto *tdp = g_trusted_domains[i];
        if (sid_eq(tdp->sid.b, sb.b)) {
            auto *hobj = new (std::nothrow) lsa_td_handle_obj{ g_trusted_domains.ref_at(i), map_td_access(access) };
            if (!hobj) return ST_NO_MEMORY_;
            tt::Ref h_hold;
            HANDLE h = lsa_alloc_custom_handle(LSA_KIND_TRUSTED_DOMAIN, (intptr_t)hobj, lsa_td_destroy, &h_hold);
            if (!h) { delete hobj; return ST_NO_MEMORY_; }
            lk.unlock();
            if (!tt_poke(dom_out, h)) {
                if (h_hold) tt_handle_close_if(h, h_hold.get());
                return (LONG)0xC0000005u;
            }
            return ST_SUCCESS_;
        }
    }
    return ST_OBJECT_NAME_NOT_FOUND_;
}

LONG lsa_td_query_by_handle(HANDLE td_h, int info_class, void **buf_out)
{
    if (!buf_out || !tt_mem_writable(buf_out, sizeof(void *))) return ST_INVALID_PARAMETER_;
    if (!tt_poke(buf_out, (void *)nullptr)) return (LONG)0xC0000005u;
    if (!td_h) return ST_INVALID_HANDLE_;
    tt::Ref o = tt::handle(td_h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != LSA_KIND_TRUSTED_DOMAIN || !o->u.custom.data)
        return ST_INVALID_HANDLE_;
    lsa_trusted_domain snap{};
    {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *hobj = (lsa_td_handle_obj *)o->u.custom.data;
        if (!hobj->rec) return ST_INVALID_HANDLE_;
        DWORD need = 0;
        switch (info_class) {
        case 1: case 5: case 6: case 13: need = 0x0001u; /* TRUSTED_QUERY_DOMAIN_NAME */ break;
        case 2: need = 0x0002u; /* TRUSTED_QUERY_CONTROLLERS */ break;
        case 3: need = 0x0008u; /* TRUSTED_QUERY_POSIX */ break;
        default: break;
        }
        if (need && (hobj->access & need) != need) return ST_ACCESS_DENIED_;
        if (!copy_td_query_snap(snap, *hobj->rec)) return ST_NO_MEMORY_;
    }
    return query_td_info(snap, info_class, buf_out);
}

LONG lsa_td_set_by_handle(HANDLE td_h, int info_class, void *buf)
{
    if (!td_h) return ST_INVALID_HANDLE_;
    tt::Ref o = tt::handle(td_h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != LSA_KIND_TRUSTED_DOMAIN || !o->u.custom.data)
        return ST_INVALID_HANDLE_;
    tt::SysvScopedLock lk(lsa_ext_lock);
    auto *hobj = (lsa_td_handle_obj *)o->u.custom.data;
    if (!hobj->rec) return ST_INVALID_HANDLE_;
    if (info_class == 3 && !(hobj->access & 0x0010u /* TRUSTED_SET_POSIX */))
        return ST_ACCESS_DENIED_;
    if ((info_class == 6 || info_class == 13) &&
        !(hobj->access & (0x0004u /* TRUSTED_SET_CONTROLLERS */ | 0x0010u /* TRUSTED_SET_POSIX */ | 0x0020u /* TRUSTED_SET_AUTH */)))
        return ST_ACCESS_DENIED_;
    return set_td_info(*hobj->rec, info_class, buf);
}

bool lsa_td_exists_by_name(const std::u16string &name, std::u16string *canonical_lower_out)
{
    if (canonical_lower_out) canonical_lower_out->clear();
    std::u16string nl = to_lower_u16(name);
    tt::SysvScopedLock lk(lsa_ext_lock);
    for (const auto *tdp : g_trusted_domains) {
        if (tdp->name_lower == nl || tdp->flat_lower == nl) {
            if (canonical_lower_out) {
                if (!tt::try_str_reserve(*canonical_lower_out, tdp->name_lower.size())) return false;
                *canonical_lower_out = tdp->name_lower;
            }
            return true;
        }
    }
    return false;
}

bool lsa_handle_sd_get(HANDLE h, std::vector<BYTE> &out, DWORD *granted_out)
{
    out.clear();
    if (!h) return false;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o) return false;
    if (o->u.custom.kind == 'L') {
        if (granted_out) *granted_out = (DWORD)(uintptr_t)o->u.custom.data;
        tt::SysvScopedLock lk(lsa_ext_lock);
        if (!tt::try_vec_grow(out, g_lsa_policy.sd_blob.size())) return false;
        out = g_lsa_policy.sd_blob;
        return true;
    }
    if (o->u.custom.kind == LSA_KIND_TRUSTED_DOMAIN && o->u.custom.data) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *hobj = (lsa_td_handle_obj *)o->u.custom.data;
        if (!hobj->rec) return false;
        if (granted_out) *granted_out = hobj->access;
        if (!tt::try_vec_grow(out, hobj->rec->sd_blob.size())) return false;
        out = hobj->rec->sd_blob;
        return true;
    }
    if (o->u.custom.kind == LSA_KIND_SECRET && o->u.custom.data) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *so = (lsa_secret_obj *)o->u.custom.data;
        if (!so->rec) return false;
        if (granted_out) *granted_out = so->access;
        if (!tt::try_vec_grow(out, so->rec->sd_blob.size())) return false;
        out = so->rec->sd_blob;
        return true;
    }
    return false;
}

bool lsa_handle_sd_set(HANDLE h, const std::vector<BYTE> &sd, DWORD *granted_out)
{
    if (!h) return false;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o) return false;
    int kind = o->u.custom.kind;
    if (kind != 'L' &&
        !((kind == LSA_KIND_TRUSTED_DOMAIN || kind == LSA_KIND_SECRET) && o->u.custom.data))
        return false;
    std::vector<BYTE> staged;
    if (!tt::try_vec_grow(staged, sd.size())) return false;
    staged = sd;
    if (kind == 'L') {
        if (granted_out) *granted_out = (DWORD)(uintptr_t)o->u.custom.data;
        tt::SysvScopedLock lk(lsa_ext_lock);
        g_lsa_policy.sd_blob = std::move(staged);
        return true;
    }
    if (kind == LSA_KIND_TRUSTED_DOMAIN) {
        tt::SysvScopedLock lk(lsa_ext_lock);
        auto *hobj = (lsa_td_handle_obj *)o->u.custom.data;
        if (!hobj->rec) return false;
        if (granted_out) *granted_out = hobj->access;
        hobj->rec->sd_blob = std::move(staged);
        return true;
    }
    tt::SysvScopedLock lk(lsa_ext_lock);
    auto *so = (lsa_secret_obj *)o->u.custom.data;
    if (!so->rec) return false;
    if (granted_out) *granted_out = so->access;
    so->rec->sd_blob = std::move(staged);
    return true;
}

BOOL safer_level_handle_valid(void *handle, DWORD *level_out, DWORD *scope_out)
{
    if (!handle) return FALSE;
    tt::SysvScopedLock lk(safer_lock);
    for (auto *x : g_safer_levels) {
        if (x == handle) {
            if (level_out) *level_out = x->level;
            if (scope_out) *scope_out = x->scope;
            return TRUE;
        }
    }
    return FALSE;
}

static const char16_t *safer_default_friendly(DWORD level)
{
    switch (level) {
    case 0x40000: return u"Unrestricted";
    case 0x20000: return u"Basic User";
    case 0x10000: return u"Constrained";
    case 0x01000: return u"Untrusted";
    case 0x00000: return u"Disallowed";
    default:      return u"Unknown";
    }
}

static const char16_t *safer_default_description(DWORD level)
{
    switch (level) {
    case 0x40000: return u"Software access rights are determined by the access rights of the user.";
    case 0x20000: return u"Allows programs to execute as a user that does not have Administrator or Power User access rights, but can still access resources accessible by normal users.";
    case 0x10000: return u"Software cannot access certain resources, such as protected registry keys and user directories.";
    case 0x01000: return u"Software cannot access personal data or run with elevated privileges.";
    case 0x00000: return u"Software will not run, regardless of the access rights of the user.";
    default:      return u"";
    }
}

BOOL safer_get_level_info_impl(void *handle, DWORD info_class, void *buf, DWORD bufsz, DWORD *out_size)
{
    if (!out_size || !tt_mem_writable(out_size, sizeof(DWORD)) ||
        (buf && bufsz > 0 && !tt_mem_writable(buf, bufsz))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    if (!tt_poke(out_size, (DWORD)0)) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    if (!handle) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }
    safer_level_obj copy, *obj = nullptr;   /* the program's buffer is not written under the lock */
    {
        tt::SysvScopedLock lk(safer_lock);
        for (auto *x : g_safer_levels) if (x == handle) { copy = *x; obj = &copy; break; }
    }
    if (!obj) {
        tt_set_last_error(ERR_INVALID_HANDLE_);
        return FALSE;
    }

    auto write_dword = [&](DWORD v) -> BOOL {
        if (!tt_poke(out_size, (DWORD)sizeof(DWORD))) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
        if (!buf || bufsz < sizeof(DWORD)) { tt_set_last_error(ERR_INSUFFICIENT_BUFFER_); return FALSE; }
        if (!tt_poke_copy(buf, &v, sizeof(DWORD))) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
        return TRUE;
    };
    auto write_u16_span = [&](const char16_t *p, size_t nchars) -> BOOL {
        while (nchars > 0 && p[nchars - 1] == 0) nchars--;
        size_t n1 = 0, need = 0;
        if (!tt::checked_add(nchars, (size_t)1u, &n1) ||
            !tt::checked_mul(n1, sizeof(WCHAR), &need) ||
            need > (size_t)UINT32_MAX) {
            tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_);
            return FALSE;
        }
        if (!tt_poke(out_size, (DWORD)need)) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
        if (!buf || bufsz < need) { tt_set_last_error(ERR_INSUFFICIENT_BUFFER_); return FALSE; }
        WCHAR nul = 0;
        if ((nchars && !tt_poke_copy(buf, p, nchars * sizeof(WCHAR))) ||
            !tt_poke_copy((BYTE *)buf + nchars * sizeof(WCHAR), &nul, sizeof(WCHAR))) {
            tt_set_last_error(ERR_NOACCESS_);
            return FALSE;
        }
        return TRUE;
    };

    switch (info_class) {
    case 1: /* SaferObjectLevelId */
        return write_dword(obj->level);
    case 2: /* SaferObjectScopeId */
        return write_dword(obj->scope);
    case 3: { /* SaferObjectFriendlyName */
        if (obj->friendly_name && obj->friendly_name->size() >= sizeof(WCHAR)) {
            return write_u16_span((const char16_t *)obj->friendly_name->data(),
                                  obj->friendly_name->size() / sizeof(WCHAR));
        }
        const char16_t *def = safer_default_friendly(obj->level);
        return write_u16_span(def, std::char_traits<char16_t>::length(def));
    }
    case 4: { /* SaferObjectDescription */
        if (obj->description && obj->description->size() >= sizeof(WCHAR)) {
            return write_u16_span((const char16_t *)obj->description->data(),
                                  obj->description->size() / sizeof(WCHAR));
        }
        const char16_t *def = safer_default_description(obj->level);
        return write_u16_span(def, std::char_traits<char16_t>::length(def));
    }
    case 5: /* SaferObjectBuiltin */
        return write_dword(1);
    case 6: /* SaferObjectDisallowed */
        return write_dword(obj->level == 0 ? 1u : 0u);
    case 7: /* SaferObjectDisableMaxPrivilege */
        return write_dword(obj->level < 0x40000 ? 1u : 0u);
    case 8:  /* SaferObjectInvertDeletedPrivileges */
    case 12: /* SaferObjectRestrictedSidsInverted */
    case 16: /* SaferObjectExtendedError */
        return write_dword(0);
    case 10: { /* SaferObjectDefaultOwner */
        if (!obj->has_default_owner) {
            if (!tt_poke(out_size, (DWORD)0)) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
            return TRUE;
        }
        DWORD sl = sid_len(obj->default_owner.b);
        if (!tt_poke(out_size, sl)) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
        if (!buf || bufsz < sl) { tt_set_last_error(ERR_INSUFFICIENT_BUFFER_); return FALSE; }
        if (!tt_poke_copy(buf, obj->default_owner.b, sl)) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
        return TRUE;
    }
    case 9:  /* SaferObjectDeletedPrivileges */
    case 11: /* SaferObjectSidsToDisable */
    case 13: /* SaferObjectRestrictedSidsAdded */
    case 14: /* SaferObjectAllIdentificationGuids */
        if (!tt_poke(out_size, (DWORD)0)) { tt_set_last_error(ERR_NOACCESS_); return FALSE; }
        return TRUE;
    default:
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
}

BOOL safer_set_policy_info_impl(DWORD scope, DWORD info_class, DWORD bufsz, void *buf, void *reserved)
{
    if (reserved || !safer_valid_scope(scope) || !buf || bufsz < sizeof(DWORD) || !tt_mem_readable(buf, sizeof(DWORD))) {
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
    DWORD val = 0;
    if (!tt_peek_copy(&val, buf, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_);
        return FALSE;
    }
    tt::SysvScopedLock lk(safer_lock);
    safer_policy_state &ps = g_safer_policy[scope == 1 ? 0 : 1];
    switch (info_class) {
    case 2: /* SaferPolicyEnableTransparentEnforcement */
        ps.transparent_enforcement = val ? 1u : 0u;
        return TRUE;
    case 3: /* SaferPolicyDefaultLevel */
        if (!safer_valid_level(val)) { tt_set_last_error(ERR_INVALID_PARAMETER_); return FALSE; }
        ps.default_level = val;
        return TRUE;
    case 4: /* SaferPolicyEvaluateUserScope */
        ps.evaluate_user_scope = val ? 1u : 0u;
        return TRUE;
    case 5: /* SaferPolicyScopeFlags */
        ps.scope_flags = val;
        return TRUE;
    case 1: /* SaferPolicyLevelList (read-only) */
        tt_set_last_error(ERR_ACCESS_DENIED_);
        return FALSE;
    default:
        tt_set_last_error(ERR_INVALID_PARAMETER_);
        return FALSE;
    }
}

} // namespace tt_sec

/* ================================================================== Exports */

TT_EXPORTS("ntdll", ntdll_sha_md4,
    TT_X(A_SHAInit), TT_X(A_SHAUpdate), TT_X(A_SHAFinal),
    TT_X(MD4Init), TT_X(MD4Update), TT_X(MD4Final))

TT_EXPORTS("advapi32", advapi32_ext,
    TT_X(A_SHAInit), TT_X(A_SHAUpdate), TT_X(A_SHAFinal),
    TT_X(MD4Init), TT_X(MD4Update), TT_X(MD4Final),
    TT_X(AreAllAccessesGranted), TT_X(AreAnyAccessesGranted),
    TT_X(FindFirstFreeAce), TT_X(SetAclInformation),
    TT_X(AddAccessAllowedObjectAce), TT_X(AddAccessDeniedObjectAce), TT_X(AddAuditAccessObjectAce),
    TT_X(AdjustTokenGroups), TT_X(IsTokenRestricted), TT_X(EqualDomainSid),
    TT_X(ConvertToAutoInheritPrivateObjectSecurity),
    TT_X(LookupAccountSidLocalW), TT_X(LookupAccountSidLocalA),
    TT_X(LookupPrivilegeDisplayNameW), TT_X(LookupPrivilegeDisplayNameA),
    TT_X(BuildTrusteeWithObjectsAndNameW), TT_X(BuildTrusteeWithObjectsAndNameA),
    TT_X(BuildTrusteeWithObjectsAndSidW), TT_X(BuildTrusteeWithObjectsAndSidA),
    TT_X(GetAuditedPermissionsFromAclW), TT_X(GetAuditedPermissionsFromAclA),
    TT_X(LookupSecurityDescriptorPartsW), TT_X(LookupSecurityDescriptorPartsA),
    TT_X(GetSecurityInfoExW), TT_X(GetSecurityInfoExA),
    TT_X(GetNamedSecurityInfoExW), TT_X(GetNamedSecurityInfoExA),
    TT_X(TreeSetNamedSecurityInfoW), TT_X(TreeResetNamedSecurityInfoW),
    TT_X(AccessCheckAndAuditAlarmW), TT_X(AccessCheckAndAuditAlarmA),
    TT_X(ObjectOpenAuditAlarmW), TT_X(ObjectOpenAuditAlarmA),
    TT_X(ObjectCloseAuditAlarmW), TT_X(ObjectCloseAuditAlarmA),
    TT_X(ObjectDeleteAuditAlarmW),
    TT_X(ObjectPrivilegeAuditAlarmW), TT_X(ObjectPrivilegeAuditAlarmA),
    TT_X(PrivilegedServiceAuditAlarmW), TT_X(PrivilegedServiceAuditAlarmA),
    TT_X(AuditQuerySystemPolicy), TT_X(AuditFree),
    TT_X(LsaGetUserName), TT_X(LsaQueryInformationPolicy), TT_X(LsaSetInformationPolicy),
    TT_X(LsaLookupNames), TT_X(LsaLookupNames2), TT_X(LsaLookupSids),
    TT_X(LsaLookupPrivilegeName), TT_X(LsaLookupPrivilegeDisplayName),
    TT_X(LsaStorePrivateData), TT_X(LsaRetrievePrivateData), TT_X(LsaSetSecret),
    TT_X(LsaEnumerateAccounts), TT_X(LsaEnumerateAccountsWithUserRight),
    TT_X(LsaCreateTrustedDomainEx), TT_X(LsaDeleteTrustedDomain), TT_X(LsaOpenTrustedDomainByName),
    TT_X(LsaEnumerateTrustedDomains), TT_X(LsaEnumerateTrustedDomainsEx),
    TT_X(LsaQueryTrustedDomainInfo), TT_X(LsaQueryTrustedDomainInfoByName),
    TT_X(LsaSetTrustedDomainInformation), TT_X(LsaSetTrustedDomainInfoByName),
    TT_X(SaferCreateLevel), TT_X(SaferCloseLevel), TT_X(SaferComputeTokenFromLevel),
    TT_X(SaferGetPolicyInformation), TT_X(SaferIdentifyLevel), TT_X(SaferSetLevelInformation),
    TT_X(SaferiIsExecutableFileType),
    TT_X(EncryptFileW), TT_X(EncryptFileA),
    TT_X(OpenEncryptedFileRawW), TT_X(OpenEncryptedFileRawA),
    TT_X(ReadEncryptedFileRaw), TT_X(WriteEncryptedFileRaw), TT_X(CloseEncryptedFileRaw),
    TT_X(RegisterWaitChainCOMCallback), TT_X(OpenThreadWaitChainSession),
    TT_X(CloseThreadWaitChainSession), TT_X(GetThreadWaitChain),
    TT_X(CreateProcessWithLogonW), TT_X(CommandLineFromMsiDescriptor),
    TT_X(QueryWindows31FilesMigration), TT_X(SynchronizeWindows31FilesAndWindowsNTRegistry))
