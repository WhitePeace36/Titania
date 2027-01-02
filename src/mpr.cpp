/*
 * mpr.dll: Multiple Provider Router (WNet & Multinet APIs).
 * Provides a thread-safe network connection table, resource enumeration handle table,
 * universal/remote name resolution, provider/network info, and per-thread extended error state.
 */
#include "titania.h"
#include "util/sysv_lock.h"

#define MPR_BUILTIN(dll, name) ({ \
    static void *tt_cached_slot_ = nullptr; \
    tt_cached_builtin(&tt_cached_slot_, "" dll, "" name); \
})
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "fingerprint.h"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <mutex>
#include <pthread.h>
#include <string>
#include <strings.h>
#include <unordered_map>
#include <vector>

namespace {

using LPDWORD = DWORD *;
using LPBYTE  = BYTE *;

/* ---- WNet / Win32 constants ---- */
enum : DWORD {
    WN_NO_ERROR_             = 0,
    WN_NOT_SUPPORTED_        = 50,
    WN_BAD_NETNAME_          = 67,
    WN_ALREADY_CONNECTED_    = 85,
    WN_BAD_VALUE_            = 87,
    WN_BAD_LEVEL_            = 124,
    WN_MORE_DATA_            = 234,
    WN_NO_MORE_ENTRIES_      = 259,
    WN_BAD_POINTER_          = 487,
    WN_BAD_LOCALNAME_        = 1200,
    WN_NO_NET_OR_BAD_PATH_   = 1203,
    WN_BAD_PROVIDER_         = 1204,
    WN_EXTENDED_ERROR_       = 1208,
    WN_NO_NETWORK_           = 1222,
    WN_CANCEL_               = 1223,
    WN_NOT_CONNECTED_        = 2250,
    WN_BAD_HANDLE_           = 6,
    WN_OUT_OF_MEMORY_        = 8,

    RESOURCE_CONNECTED_      = 0x00000001u,
    RESOURCE_GLOBALNET_      = 0x00000002u,
    RESOURCE_REMEMBERED_     = 0x00000003u,
    RESOURCE_RECENT_         = 0x00000004u,
    RESOURCE_CONTEXT_        = 0x00000005u,

    RESOURCETYPE_ANY_        = 0x00000000u,
    RESOURCETYPE_DISK_       = 0x00000001u,
    RESOURCETYPE_PRINT_      = 0x00000002u,

    RESOURCEUSAGE_CONNECTABLE_ = 0x00000001u,
    RESOURCEUSAGE_CONTAINER_   = 0x00000002u,

    RESOURCEDISPLAYTYPE_GENERIC_ = 0x00000000u,
    RESOURCEDISPLAYTYPE_DOMAIN_  = 0x00000001u,
    RESOURCEDISPLAYTYPE_SERVER_  = 0x00000002u,
    RESOURCEDISPLAYTYPE_SHARE_   = 0x00000003u,
    RESOURCEDISPLAYTYPE_NETWORK_ = 0x00000006u,

    UNIVERSAL_NAME_INFO_LEVEL_ = 1,
    REMOTE_NAME_INFO_LEVEL_    = 2,

    CONNECT_UPDATE_PROFILE_    = 0x00000001u,
    CONNECT_REDIRECT_          = 0x00000080u,
    CONNECT_LOCALDRIVE_        = 0x00000100u,

    NETPROPERTY_PERSISTENT_    = 1,

    WNNC_NET_LANMAN_           = 0x00020000u,
    WNNC_NET_DAV_              = 0x002E0000u,
    WNNC_NET_TERMSRV_          = 0x00360000u,

    WNCON_FORNETCARD_          = 0x00000001u,
    WNCON_DYNAMIC_             = 0x00000008u,
};

/* ---- Win32 WNet structs (exact x64 & i386 layouts) ---- */
struct NETRESOURCEA_ {
    DWORD dwScope;
    DWORD dwType;
    DWORD dwDisplayType;
    DWORD dwUsage;
    LPSTR lpLocalName;
    LPSTR lpRemoteName;
    LPSTR lpComment;
    LPSTR lpProvider;
};

struct NETRESOURCEW_ {
    DWORD  dwScope;
    DWORD  dwType;
    DWORD  dwDisplayType;
    DWORD  dwUsage;
    LPWSTR lpLocalName;
    LPWSTR lpRemoteName;
    LPWSTR lpComment;
    LPWSTR lpProvider;
};

struct UNIVERSAL_NAME_INFOA_ { LPSTR  lpUniversalName; };
struct UNIVERSAL_NAME_INFOW_ { LPWSTR lpUniversalName; };

struct REMOTE_NAME_INFOA_ {
    LPSTR lpUniversalName;
    LPSTR lpConnectionName;
    LPSTR lpRemainingPath;
};

struct REMOTE_NAME_INFOW_ {
    LPWSTR lpUniversalName;
    LPWSTR lpConnectionName;
    LPWSTR lpRemainingPath;
};

struct NETINFOSTRUCT_ {
    DWORD     cbStructure;
    DWORD     dwProviderVersion;
    DWORD     dwStatus;
    DWORD     dwCharacteristics;
    ULONG_PTR dwHandle;
    WORD      wNetType;
    DWORD     dwPrinters;
    DWORD     dwDrives;
};
#if TT_64
static_assert(sizeof(NETINFOSTRUCT_) == 40);
#else
static_assert(sizeof(NETINFOSTRUCT_) == 32);
#endif

struct NETCONNECTINFOSTRUCT_ {
    DWORD cbStructure;
    DWORD dwFlags;
    DWORD dwSpeed;
    DWORD dwDelay;
    DWORD dwOptDataSize;
};
static_assert(sizeof(NETCONNECTINFOSTRUCT_) == 20);

struct CONNECTDLGSTRUCTA_ {
    DWORD          cbStructure;
    HWND           hwndOwner;
    NETRESOURCEA_ *lpConnRes;
    DWORD          dwFlags;
    DWORD          dwDevNum;
};

struct CONNECTDLGSTRUCTW_ {
    DWORD          cbStructure;
    HWND           hwndOwner;
    NETRESOURCEW_ *lpConnRes;
    DWORD          dwFlags;
    DWORD          dwDevNum;
};

struct DISCDLGSTRUCTA_ {
    DWORD cbStructure;
    HWND  hwndOwner;
    LPSTR lpLocalName;
    LPSTR lpRemoteName;
    DWORD dwFlags;
};

struct DISCDLGSTRUCTW_ {
    DWORD  cbStructure;
    HWND   hwndOwner;
    LPWSTR lpLocalName;
    LPWSTR lpRemoteName;
    DWORD  dwFlags;
};

/* ---- String & probing helpers ---- */
static constexpr std::u16string_view default_provider_u16()
{
    return u"Microsoft Windows Network";
}

static std::u16string upper_u16(const std::u16string &s)
{
    std::u16string r = s;
    for (char16_t &c : r) if (c >= 'a' && c <= 'z') c = (char16_t)(c - 'a' + 'A');
    return r;
}

static bool ieq_u16(std::u16string_view a, std::u16string_view b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= 'a' && ca <= 'z') ca = (char16_t)(ca - 'a' + 'A');
        if (cb >= 'a' && cb <= 'z') cb = (char16_t)(cb - 'a' + 'A');
        if (ca != cb) return false;
    }
    return true;
}

static bool read_guest_wstr(LPCWSTR p, std::u16string &out)
{
    return tt_peek_guest_wstr(p, out, true);
}

static bool read_guest_astr(LPCSTR p, std::string &out)
{
    return tt_peek_guest_astr(p, out, true);
}

static bool probe_guest_wstr(LPCWSTR p)
{
    if (!p) return true;
    size_t len = 0;
    return tt_safe_wcsnlen(p, SIZE_MAX, &len) && len < SIZE_MAX;
}

static bool probe_guest_astr(LPCSTR p)
{
    if (!p) return true;
    size_t len = 0;
    return tt_safe_strnlen(p, 1, SIZE_MAX, &len) && len < SIZE_MAX;
}

static bool read_guest_astr_as_u16(LPCSTR p, std::u16string &out)
{
    out.clear();
    std::string a;
    if (!tt_peek_guest_astr(p, a, true)) return false;
    return a.empty() || tt_acp_to_u16(a, out);
}

static DWORD logical_drives_mask()
{
    typedef DWORD (WINAPI *gld_t)(void);
    static void *slot_;
    gld_t gld = (gld_t)tt_cached_builtin(&slot_, "kernel32", "GetLogicalDrives");
    return gld ? gld() : ((1u << 2) | (1u << 25));
}

static bool is_valid_drive_name(const std::u16string &s)
{
    if (s.size() == 2 && ((s[0] >= 'A' && s[0] <= 'Z') || (s[0] >= 'a' && s[0] <= 'z')) && s[1] == ':')
        return true;
    /* LPT1..LPT9 or COM1..COM9 (optional trailing ':') */
    if (s.size() == 4 || (s.size() == 5 && s[4] == ':')) {
        std::u16string u = upper_u16(s);
        if ((u.compare(0, 3, u"LPT") == 0 || u.compare(0, 3, u"COM") == 0) &&
            u[3] >= '1' && u[3] <= '9')
            return true;
    }
    return false;
}

static DWORD wnet_ret(DWORD err)
{
    if (err != WN_NO_ERROR_) tt_set_last_error(err);
    return err;
}

static DWORD write_out_wstr(const std::u16string &val, LPWSTR buf, LPDWORD cch)
{
    if (!cch || !tt_mem_writable(cch, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    DWORD need = (DWORD)(val.size() + 1);
    if (*cch < need) {
        *cch = need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf) return wnet_ret(WN_BAD_POINTER_);
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return wnet_ret(WN_BAD_POINTER_);
    if (!val.empty()) memcpy(buf, val.data(), val.size() * sizeof(WCHAR));
    buf[val.size()] = 0;
    return WN_NO_ERROR_;
}

static DWORD write_out_astr(const std::u16string &val_u16, LPSTR buf, LPDWORD cch)
{
    if (!cch || !tt_mem_writable(cch, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    std::string val = tt_u16_to_acp(val_u16);
    DWORD need = (DWORD)(val.size() + 1);
    if (*cch < need) {
        *cch = need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf || !tt_mem_writable(buf, need)) return wnet_ret(WN_BAD_POINTER_);
    if (!val.empty()) memcpy(buf, val.data(), val.size());
    buf[val.size()] = 0;
    return WN_NO_ERROR_;
}

/* ---- Thread-safe WNet state (connections, enums, per-thread extended errors) ---- */
struct WNetConn {
    uint64_t       id = 0;
    std::u16string local_name;  /* normalized uppercase "X:" or empty */
    std::u16string remote_name;
    std::u16string comment;
    std::u16string provider;
    std::u16string username;
    DWORD          type = RESOURCETYPE_DISK_;
    bool           persistent = false;
};

struct WNetEnumItem {
    DWORD          scope = 0;
    DWORD          type = 0;
    DWORD          display_type = 0;
    DWORD          usage = 0;
    std::u16string local_name;
    std::u16string remote_name;
    std::u16string comment;
    std::u16string provider;
};

struct WNetEnumState {
    std::vector<WNetEnumItem> items;
    size_t cursor = 0;
};

struct WNetExtError {
    DWORD          code = 0;
    std::u16string text;
    std::u16string provider;
};

struct MprState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    std::vector<WNetConn> conns;
    uint64_t next_conn_id = 1;
    uintptr_t next_enum_id = 0x4D500001u;
    std::unordered_map<HANDLE, WNetEnumState> enums;
    std::unordered_map<void *, DWORD> nps_notifies;
    std::unordered_map<std::string, DWORD> pwd_status;
    std::unordered_map<std::string, std::vector<uint8_t>> pw_cache;

    ~MprState()
    {
        for (auto &kv : pw_cache) {
            if (!kv.second.empty()) explicit_bzero(kv.second.data(), kv.second.size());
        }
    }

    WNetConn *find_conn_locked(const std::u16string &name)
    {
        for (auto &c : conns) {
            if ((!c.local_name.empty() && ieq_u16(c.local_name, name)) || ieq_u16(c.remote_name, name))
                return &c;
        }
        return nullptr;
    }

    WNetConn *find_by_local_locked(const std::u16string &local)
    {
        for (auto &c : conns) {
            if (!c.local_name.empty() && ieq_u16(c.local_name, local)) return &c;
        }
        return nullptr;
    }

    std::u16string pick_free_drive_locked()
    {
        DWORD used = logical_drives_mask();
        for (const auto &c : conns) {
            if (c.local_name.size() == 2 && c.local_name[1] == ':' &&
                c.local_name[0] >= 'A' && c.local_name[0] <= 'Z')
                used |= (1u << (c.local_name[0] - 'A'));
        }
        for (int i = 25; i >= 3; i--) {
            if (!(used & (1u << i))) {
                std::u16string d;
                d.push_back((char16_t)('A' + i));
                d.push_back(':');
                return d;
            }
        }
        return {};
    }
};

static void ensure_provider_order_keys()
{
    tt_reg_system reg_sys_;   /* the system's own keys, also for an unelevated caller (titania.h) */
    using reg_create_t = LONG (WINAPI *)(HANDLE, const char *, DWORD, char *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    using reg_query_t  = LONG (WINAPI *)(HANDLE, const char *, DWORD *, DWORD *, BYTE *, DWORD *);
    using reg_set_t    = LONG (WINAPI *)(HANDLE, const char *, DWORD, DWORD, const BYTE *, DWORD);
    using reg_close_t  = LONG (WINAPI *)(HANDLE);
    auto rcreate = (reg_create_t)MPR_BUILTIN("advapi32", "RegCreateKeyExA");
    auto rquery  = (reg_query_t)MPR_BUILTIN("advapi32", "RegQueryValueExA");
    auto rset    = (reg_set_t)MPR_BUILTIN("advapi32", "RegSetValueExA");
    auto rclose  = (reg_close_t)MPR_BUILTIN("advapi32", "RegCloseKey");
    if (!rcreate || !rquery || !rset || !rclose) return;
    static const char *const paths[] = {
        "System\\CurrentControlSet\\Control\\NetworkProvider\\Order",
        "System\\CurrentControlSet\\Control\\NetworkProvider\\HwOrder",
    };
    const HANDLE hklm = (HANDLE)(uintptr_t)0x80000002u;
    for (const char *p : paths) {
        HANDLE hk = nullptr;
        if (rcreate(hklm, p, 0, nullptr, 0, 0x2001Fu /* KEY_READ | KEY_WRITE */, nullptr, &hk, nullptr) == 0 && hk) {
            DWORD type = 0, sz = 0;
            if (rquery(hk, "ProviderOrder", nullptr, &type, nullptr, &sz) != 0) {
                static const char empty_sz[1] = "";
                rset(hk, "ProviderOrder", 0, 1 /* REG_SZ */, (const BYTE *)empty_sz, 1);
            }
            rclose(hk);
        }
    }
}

static MprState *g_mpr_state = nullptr;
static WINAPI __attribute__((noinline, cold)) MprState *mpr_state_init_cold()
{
    alignas(MprState) static unsigned char storage[sizeof(MprState)];
    static MprState *s = []() {
        ensure_provider_order_keys();
        return new (storage) MprState();
    }();
    __atomic_store_n(&g_mpr_state, s, __ATOMIC_RELEASE);
    return s;
}
static MprState &mpr_state()
{
    MprState *s = __atomic_load_n(&g_mpr_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *mpr_state_init_cold();
}

static thread_local WNetExtError g_tl_ext_error{};
static thread_local std::string g_tl_nps_custom_text;

/* ---- Core connection add/cancel/query ---- */
static DWORD add_connection_core(const std::u16string &local_in, const std::u16string &remote_in,
    const std::u16string &comment_in, const std::u16string &provider_in,
    const std::u16string &username_in, DWORD res_type, DWORD flags,
    bool out_is_wide, void *accessName, LPDWORD bufSize, LPDWORD result_out)
{
    if (remote_in.empty()) return wnet_ret(WN_BAD_NETNAME_);
    if (res_type != RESOURCETYPE_ANY_ && res_type != RESOURCETYPE_DISK_ && res_type != RESOURCETYPE_PRINT_)
        return wnet_ret(WN_BAD_VALUE_);

    std::u16string local = local_in;
    if (!local.empty()) {
        if (!is_valid_drive_name(local)) return wnet_ret(WN_BAD_LOCALNAME_);
        local = upper_u16(local);
    }

    DWORD cap = 0;
    if (accessName) {
        if (!bufSize || !tt_mem_writable(bufSize, sizeof(DWORD)) || !tt_peek_copy(&cap, bufSize, sizeof(DWORD)))
            return wnet_ret(WN_BAD_POINTER_);
        if (cap == 0) return wnet_ret(WN_BAD_VALUE_);
    }
    if (result_out && !tt_mem_writable(result_out, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);

    auto &st = mpr_state();
    std::u16string prov_ready = provider_in.empty() ? std::u16string(default_provider_u16()) : provider_in;
    std::u16string user_ready = username_in.empty() ? tt_utf8_to_u16(tt_user_name()) : username_in;
    std::u16string rem_ready = remote_in;
    std::u16string cmt_ready = comment_in;
    DWORD rflags = 0;
    std::u16string assigned_w;
    std::string assigned_a;
    DWORD need_more = 0;
    uint64_t added_id = 0;
    {
        tt::SysvScopedLock lk(st.mu);

        if (local.empty() && (flags & CONNECT_REDIRECT_)) {
            local = st.pick_free_drive_locked();
            if (local.empty()) return wnet_ret(WN_ALREADY_CONNECTED_);
            rflags = CONNECT_LOCALDRIVE_;
        }

        if (!local.empty()) {
            if (st.find_by_local_locked(local)) return wnet_ret(WN_ALREADY_CONNECTED_);
            if (local.size() == 2 && local[1] == ':' && local[0] >= 'A' && local[0] <= 'Z') {
                DWORD mask = logical_drives_mask();
                if (mask & (1u << (local[0] - 'A'))) return wnet_ret(WN_ALREADY_CONNECTED_);
            }
        }

        if (accessName) {
            const std::u16string &assigned = local.empty() ? rem_ready : local;
            if (out_is_wide) {
                DWORD need = (DWORD)(assigned.size() + 1);
                if (cap < need) { need_more = need; }
                else {
                    if (!tt::try_str_reserve(assigned_w, assigned.size())) return wnet_ret(WN_OUT_OF_MEMORY_);
                    assigned_w = assigned;
                }
            } else {
                size_t acp_est = 0;
                if (__builtin_mul_overflow(assigned.size(), (size_t)4u, &acp_est) ||
                    __builtin_add_overflow(acp_est, (size_t)16u, &acp_est) ||
                    !tt::try_alloc_probe(acp_est))
                    return wnet_ret(WN_OUT_OF_MEMORY_);
                assigned_a = tt_u16_to_acp(assigned);
                DWORD need = (DWORD)(assigned_a.size() + 1);
                if (cap < need) { need_more = need; }
            }
        }

        if (!need_more) {
            if (!tt::try_vec_grow(st.conns, st.conns.size() + 1u)) return wnet_ret(WN_OUT_OF_MEMORY_);
            WNetConn c;
            c.id          = st.next_conn_id++;
            c.local_name  = std::move(local);
            c.remote_name = std::move(rem_ready);
            c.comment     = std::move(cmt_ready);
            c.provider    = std::move(prov_ready);
            c.username    = std::move(user_ready);
            c.type        = (res_type == RESOURCETYPE_ANY_) ? RESOURCETYPE_DISK_ : res_type;
            c.persistent  = (flags & CONNECT_UPDATE_PROFILE_) != 0;
            added_id = c.id;
            st.conns.push_back(std::move(c));
        }
    }

    if (need_more) {
        if (!tt_poke(bufSize, need_more)) return wnet_ret(WN_BAD_POINTER_);
        return wnet_ret(WN_MORE_DATA_);
    }

    bool write_ok = true;
    if (accessName) {
        if (out_is_wide) {
            size_t bytes = 0;
            if (!tt::checked_mul(assigned_w.size() + 1, sizeof(WCHAR), &bytes) ||
                !tt_poke_copy(accessName, assigned_w.c_str(), bytes))
                write_ok = false;
        } else {
            if (!tt_poke_copy(accessName, assigned_a.c_str(), assigned_a.size() + 1))
                write_ok = false;
        }
    }
    if (write_ok && result_out && !tt_poke(result_out, rflags))
        write_ok = false;
    if (!write_ok) {
        tt::SysvScopedLock lk(st.mu);
        for (auto it = st.conns.begin(); it != st.conns.end(); ++it) {
            if (it->id == added_id) { st.conns.erase(it); break; }
        }
        return wnet_ret(WN_BAD_POINTER_);
    }
    return WN_NO_ERROR_;
}

static bool split_unc_share(const std::u16string &unc, std::u16string &conn_out, std::u16string &rem_out)
{
    if (unc.size() < 4 || unc[0] != '\\' || unc[1] != '\\') return false;
    size_t s1 = unc.find(u'\\', 2);
    if (s1 == std::u16string::npos || s1 == 2) return false;
    size_t s2 = unc.find(u'\\', s1 + 1);
    if (s2 == std::u16string::npos) {
        if (s1 + 1 >= unc.size()) return false;
        conn_out = unc;
        rem_out.clear();
        return true;
    }
    if (s2 == s1 + 1) return false;
    conn_out = unc.substr(0, s2);
    rem_out  = unc.substr(s2);
    return true;
}

static DWORD resolve_universal_core(const std::u16string &path, std::u16string &univ,
    std::u16string &conn, std::u16string &rem)
{
    if (path.empty()) return WN_BAD_VALUE_;
    if (path.size() >= 2 && path[0] == '\\' && path[1] == '\\') {
        if (!split_unc_share(path, conn, rem)) return WN_BAD_NETNAME_;
        univ = path;
        return WN_NO_ERROR_;
    }
    if (path.size() >= 2 && ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) && path[1] == ':') {
        std::u16string drv = upper_u16(path.substr(0, 2));
        {
            auto &st = mpr_state();
            tt::SysvScopedLock lk(st.mu);
            WNetConn *c = st.find_by_local_locked(drv);
            if (!c) return WN_NOT_CONNECTED_;
            if (!tt::try_str_reserve(conn, c->remote_name.size())) return WN_OUT_OF_MEMORY_;
            conn = c->remote_name;
        }
        rem = path.substr(2);
        if (!conn.empty() && conn.back() == '\\' && !rem.empty() && rem.front() == '\\')
            univ = conn + rem.substr(1);
        else
            univ = conn + rem;
        return WN_NO_ERROR_;
    }
    return WN_NOT_CONNECTED_;
}

/* ============================================================================
 * 1. Connection Management APIs
 * ============================================================================ */

static WINAPI DWORD tt_WNetAddConnectionW(LPCWSTR remote, LPCWSTR password, LPCWSTR local)
{
    if (!remote) return wnet_ret(WN_BAD_POINTER_);
    std::u16string rem, loc;
    if (!read_guest_wstr(remote, rem) || !read_guest_wstr(local, loc) ||
        !probe_guest_wstr(password)) return wnet_ret(WN_BAD_POINTER_);
    return add_connection_core(loc, rem, {}, {}, {}, RESOURCETYPE_DISK_, 0, true, nullptr, nullptr, nullptr);
}

static WINAPI DWORD tt_WNetAddConnectionA(LPCSTR remote, LPCSTR password, LPCSTR local)
{
    if (!remote) return wnet_ret(WN_BAD_POINTER_);
    std::u16string rem, loc;
    if (!read_guest_astr_as_u16(remote, rem) || !read_guest_astr_as_u16(local, loc) ||
        !probe_guest_astr(password)) return wnet_ret(WN_BAD_POINTER_);
    return add_connection_core(loc, rem, {}, {}, {}, RESOURCETYPE_DISK_, 0, false, nullptr, nullptr, nullptr);
}

static WINAPI DWORD tt_WNetAddConnection2W(NETRESOURCEW_ *res, LPCWSTR password, LPCWSTR username, DWORD flags)
{
    if (!res || !tt_mem_readable(res, sizeof(NETRESOURCEW_))) return wnet_ret(WN_BAD_POINTER_);
    if (!res->lpRemoteName) return wnet_ret(WN_BAD_POINTER_);
    std::u16string loc, rem, cmt, prv, usr;
    if (!read_guest_wstr(res->lpLocalName, loc) ||
        !read_guest_wstr(res->lpRemoteName, rem) ||
        !read_guest_wstr(res->lpComment, cmt) ||
        !read_guest_wstr(res->lpProvider, prv) ||
        !read_guest_wstr(username, usr) ||
        !probe_guest_wstr(password)) return wnet_ret(WN_BAD_POINTER_);
    return add_connection_core(loc, rem, cmt, prv, usr, res->dwType, flags, true, nullptr, nullptr, nullptr);
}

static WINAPI DWORD tt_WNetAddConnection2A(NETRESOURCEA_ *res, LPCSTR password, LPCSTR username, DWORD flags)
{
    if (!res || !tt_mem_readable(res, sizeof(NETRESOURCEA_))) return wnet_ret(WN_BAD_POINTER_);
    if (!res->lpRemoteName) return wnet_ret(WN_BAD_POINTER_);
    std::u16string loc, rem, cmt, prv, usr;
    if (!read_guest_astr_as_u16(res->lpLocalName, loc) ||
        !read_guest_astr_as_u16(res->lpRemoteName, rem) ||
        !read_guest_astr_as_u16(res->lpComment, cmt) ||
        !read_guest_astr_as_u16(res->lpProvider, prv) ||
        !read_guest_astr_as_u16(username, usr) ||
        !probe_guest_astr(password)) return wnet_ret(WN_BAD_POINTER_);
    return add_connection_core(loc, rem, cmt, prv, usr, res->dwType, flags, false, nullptr, nullptr, nullptr);
}

static WINAPI DWORD tt_WNetAddConnection3W(HWND hwnd, NETRESOURCEW_ *res, LPCWSTR password, LPCWSTR username, DWORD flags)
{
    (void)hwnd;
    return tt_WNetAddConnection2W(res, password, username, flags);
}

static WINAPI DWORD tt_WNetAddConnection3A(HWND hwnd, NETRESOURCEA_ *res, LPCSTR password, LPCSTR username, DWORD flags)
{
    (void)hwnd;
    return tt_WNetAddConnection2A(res, password, username, flags);
}

static WINAPI DWORD tt_WNetUseConnectionW(HWND hwnd, NETRESOURCEW_ *res, LPCWSTR password,
    LPCWSTR userid, DWORD flags, LPWSTR accessName, LPDWORD bufSize, LPDWORD result)
{
    (void)hwnd;
    if (!res || !tt_mem_readable(res, sizeof(NETRESOURCEW_))) return wnet_ret(WN_BAD_POINTER_);
    if (!res->lpRemoteName) return wnet_ret(WN_BAD_POINTER_);
    if (accessName && !bufSize) return wnet_ret(WN_BAD_POINTER_);
    if (result && !tt_mem_writable(result, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (bufSize && !tt_mem_writable(bufSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);

    std::u16string loc, rem, cmt, prv, usr;
    if (!read_guest_wstr(res->lpLocalName, loc) ||
        !read_guest_wstr(res->lpRemoteName, rem) ||
        !read_guest_wstr(res->lpComment, cmt) ||
        !read_guest_wstr(res->lpProvider, prv) ||
        !read_guest_wstr(userid, usr) ||
        !probe_guest_wstr(password)) return wnet_ret(WN_BAD_POINTER_);

    return add_connection_core(loc, rem, cmt, prv, usr, res->dwType, flags, true, accessName, bufSize, result);
}

static WINAPI DWORD tt_WNetUseConnectionA(HWND hwnd, NETRESOURCEA_ *res, LPCSTR password,
    LPCSTR userid, DWORD flags, LPSTR accessName, LPDWORD bufSize, LPDWORD result)
{
    (void)hwnd;
    if (!res || !tt_mem_readable(res, sizeof(NETRESOURCEA_))) return wnet_ret(WN_BAD_POINTER_);
    if (!res->lpRemoteName) return wnet_ret(WN_BAD_POINTER_);
    if (accessName && !bufSize) return wnet_ret(WN_BAD_POINTER_);
    if (result && !tt_mem_writable(result, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (bufSize && !tt_mem_writable(bufSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);

    std::u16string loc, rem, cmt, prv, usr;
    if (!read_guest_astr_as_u16(res->lpLocalName, loc) ||
        !read_guest_astr_as_u16(res->lpRemoteName, rem) ||
        !read_guest_astr_as_u16(res->lpComment, cmt) ||
        !read_guest_astr_as_u16(res->lpProvider, prv) ||
        !read_guest_astr_as_u16(userid, usr) ||
        !probe_guest_astr(password)) return wnet_ret(WN_BAD_POINTER_);

    return add_connection_core(loc, rem, cmt, prv, usr, res->dwType, flags, false, accessName, bufSize, result);
}

static DWORD cancel_connection_core(const std::u16string &name)
{
    if (name.empty()) return wnet_ret(WN_BAD_VALUE_);
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    for (auto it = st.conns.begin(); it != st.conns.end(); ++it) {
        if ((!it->local_name.empty() && ieq_u16(it->local_name, name)) || ieq_u16(it->remote_name, name)) {
            st.conns.erase(it);
            return WN_NO_ERROR_;
        }
    }
    return wnet_ret(WN_NOT_CONNECTED_);
}

static WINAPI DWORD tt_WNetCancelConnection2W(LPCWSTR name, DWORD flags, BOOL force)
{
    (void)flags; (void)force;
    if (!name) return wnet_ret(WN_BAD_POINTER_);
    std::u16string s;
    if (!read_guest_wstr(name, s)) return wnet_ret(WN_BAD_POINTER_);
    return cancel_connection_core(s);
}

static WINAPI DWORD tt_WNetCancelConnection2A(LPCSTR name, DWORD flags, BOOL force)
{
    (void)flags; (void)force;
    if (!name) return wnet_ret(WN_BAD_POINTER_);
    std::u16string s;
    if (!read_guest_astr_as_u16(name, s)) return wnet_ret(WN_BAD_POINTER_);
    return cancel_connection_core(s);
}

static WINAPI DWORD tt_WNetCancelConnectionW(LPCWSTR name, BOOL force)
{
    return tt_WNetCancelConnection2W(name, 0, force);
}

static WINAPI DWORD tt_WNetCancelConnectionA(LPCSTR name, BOOL force)
{
    return tt_WNetCancelConnection2A(name, 0, force);
}

static WINAPI DWORD tt_WNetClearConnections(HWND owner)
{
    (void)owner;
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    st.conns.clear();
    tt_set_last_error(WN_NO_MORE_ENTRIES_);
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetSetConnectionW(LPCWSTR name, DWORD property, LPVOID value)
{
    if (!name) return wnet_ret(WN_BAD_POINTER_);
    std::u16string s;
    if (!read_guest_wstr(name, s)) return wnet_ret(WN_BAD_POINTER_);
    if (property != NETPROPERTY_PERSISTENT_) return wnet_ret(WN_BAD_VALUE_);
    if (!value || !tt_mem_readable(value, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (!is_valid_drive_name(s)) return wnet_ret(WN_BAD_LOCALNAME_);
    DWORD v = *(const DWORD *)value;
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    WNetConn *c = st.find_conn_locked(s);
    if (!c) return wnet_ret(WN_NOT_CONNECTED_);
    c->persistent = (v != 0);
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetSetConnectionA(LPCSTR name, DWORD property, LPVOID value)
{
    if (!name) return wnet_ret(WN_BAD_POINTER_);
    std::u16string s;
    if (!read_guest_astr_as_u16(name, s)) return wnet_ret(WN_BAD_POINTER_);
    if (property != NETPROPERTY_PERSISTENT_) return wnet_ret(WN_BAD_VALUE_);
    if (!value || !tt_mem_readable(value, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (!is_valid_drive_name(s)) return wnet_ret(WN_BAD_LOCALNAME_);
    DWORD v = *(const DWORD *)value;
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    WNetConn *c = st.find_conn_locked(s);
    if (!c) return wnet_ret(WN_NOT_CONNECTED_);
    c->persistent = (v != 0);
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetRestoreConnectionW(HWND hwnd, LPCWSTR device)
{
    (void)hwnd;
    if (!device) return WN_NO_ERROR_;
    std::u16string s;
    if (!read_guest_wstr(device, s)) return wnet_ret(WN_BAD_POINTER_);
    if (s.empty()) return WN_NO_ERROR_;
    auto &st = mpr_state();
    tt::ScopedLock lk(st.mu);
    return st.find_conn_locked(s) ? WN_NO_ERROR_ : wnet_ret(WN_NOT_CONNECTED_);
}

static WINAPI DWORD tt_WNetRestoreConnectionA(HWND hwnd, LPCSTR device)
{
    (void)hwnd;
    if (!device) return WN_NO_ERROR_;
    std::u16string s;
    if (!read_guest_astr_as_u16(device, s)) return wnet_ret(WN_BAD_POINTER_);
    if (s.empty()) return WN_NO_ERROR_;
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    return st.find_conn_locked(s) ? WN_NO_ERROR_ : wnet_ret(WN_NOT_CONNECTED_);
}

/* ============================================================================
 * 2. Connection Query, Universal Name & User Name APIs
 * ============================================================================ */

static WINAPI DWORD tt_WNetGetConnectionW(LPCWSTR localName, LPWSTR remoteName, LPDWORD lpnLength)
{
    if (!localName) return wnet_ret(WN_BAD_POINTER_);
    std::u16string loc;
    if (!read_guest_wstr(localName, loc)) return wnet_ret(WN_BAD_POINTER_);
    if (!is_valid_drive_name(loc)) return wnet_ret(WN_BAD_LOCALNAME_);
    loc = upper_u16(loc);

    std::u16string rem;
    {
        auto &st = mpr_state();
        tt::SysvScopedLock lk(st.mu);
        WNetConn *c = st.find_by_local_locked(loc);
        if (!c) return wnet_ret(WN_NOT_CONNECTED_);
        if (!tt::try_str_reserve(rem, c->remote_name.size())) return wnet_ret(WN_OUT_OF_MEMORY_);
        rem = c->remote_name;
    }
    return write_out_wstr(rem, remoteName, lpnLength);
}

static WINAPI DWORD tt_WNetGetConnectionA(LPCSTR localName, LPSTR remoteName, LPDWORD lpnLength)
{
    if (!localName) return wnet_ret(WN_BAD_POINTER_);
    std::u16string loc;
    if (!read_guest_astr_as_u16(localName, loc)) return wnet_ret(WN_BAD_POINTER_);
    if (!is_valid_drive_name(loc)) return wnet_ret(WN_BAD_LOCALNAME_);
    loc = upper_u16(loc);

    std::u16string rem;
    {
        auto &st = mpr_state();
        tt::SysvScopedLock lk(st.mu);
        WNetConn *c = st.find_by_local_locked(loc);
        if (!c) return wnet_ret(WN_NOT_CONNECTED_);
        if (!tt::try_str_reserve(rem, c->remote_name.size())) return wnet_ret(WN_OUT_OF_MEMORY_);
        rem = c->remote_name;
    }
    return write_out_astr(rem, remoteName, lpnLength);
}

static bool has_drive_or_unc_prefix(const std::u16string &p)
{
    if (p.size() >= 2 && ((p[0] >= 'A' && p[0] <= 'Z') || (p[0] >= 'a' && p[0] <= 'z')) && p[1] == ':')
        return true;
    if (p.size() >= 2 && p[0] == '\\' && p[1] == '\\') return true;
    return false;
}

static WINAPI DWORD tt_WNetGetUniversalNameW(LPCWSTR localPath, DWORD infoLevel, LPVOID buf, LPDWORD bufSize)
{
    if (!localPath) return wnet_ret(WN_BAD_POINTER_);
    std::u16string path;
    if (!read_guest_wstr(localPath, path)) return wnet_ret(WN_BAD_POINTER_);
    if (!has_drive_or_unc_prefix(path)) return wnet_ret(WN_BAD_LOCALNAME_);
    if (infoLevel != UNIVERSAL_NAME_INFO_LEVEL_ && infoLevel != REMOTE_NAME_INFO_LEVEL_)
        return wnet_ret(124 /* ERROR_INVALID_LEVEL */);
    if (!bufSize && infoLevel == REMOTE_NAME_INFO_LEVEL_) (void)*(const volatile DWORD *)bufSize;   /* on purpose: Windows faults here, also for a local drive */

    std::u16string univ, conn, rem;
    DWORD r = resolve_universal_core(path, univ, conn, rem);
    if (r != WN_NO_ERROR_) return wnet_ret(r);   /* a local drive: 2250, at level 1 also without a size */
    if (!bufSize || !tt_mem_writable(bufSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);

    size_t hdr = (infoLevel == UNIVERSAL_NAME_INFO_LEVEL_) ? sizeof(UNIVERSAL_NAME_INFOW_) : sizeof(REMOTE_NAME_INFOW_);
    size_t b_univ = (univ.size() + 1) * sizeof(WCHAR);
    size_t b_conn = (infoLevel == REMOTE_NAME_INFO_LEVEL_) ? (conn.size() + 1) * sizeof(WCHAR) : 0;
    size_t b_rem  = (infoLevel == REMOTE_NAME_INFO_LEVEL_) ? (rem.size() + 1) * sizeof(WCHAR) : 0;
    size_t need = 0;
    if (!tt::checked_add(hdr, b_univ, &need) || !tt::checked_add(need, b_conn, &need) ||
        !tt::checked_add(need, b_rem, &need) || need > 0xFFFFFFFFu)
        return wnet_ret(WN_OUT_OF_MEMORY_);

    if (*bufSize < (DWORD)need) {
        *bufSize = (DWORD)need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf || !tt_mem_writable(buf, need)) return wnet_ret(WN_BAD_POINTER_);

    BYTE *p = (BYTE *)buf;
    WCHAR *w_univ = (WCHAR *)(p + hdr);
    memcpy(w_univ, univ.data(), univ.size() * sizeof(WCHAR));
    w_univ[univ.size()] = 0;
    if (infoLevel == UNIVERSAL_NAME_INFO_LEVEL_) {
        ((UNIVERSAL_NAME_INFOW_ *)p)->lpUniversalName = w_univ;
    } else {
        WCHAR *w_conn = (WCHAR *)(p + hdr + b_univ);
        WCHAR *w_rem  = (WCHAR *)(p + hdr + b_univ + b_conn);
        memcpy(w_conn, conn.data(), conn.size() * sizeof(WCHAR));
        w_conn[conn.size()] = 0;
        if (!rem.empty()) memcpy(w_rem, rem.data(), rem.size() * sizeof(WCHAR));
        w_rem[rem.size()] = 0;
        auto *ri = (REMOTE_NAME_INFOW_ *)p;
        ri->lpUniversalName  = w_univ;
        ri->lpConnectionName = w_conn;
        ri->lpRemainingPath  = w_rem;
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetUniversalNameA(LPCSTR localPath, DWORD infoLevel, LPVOID buf, LPDWORD bufSize)
{
    if (!localPath) return wnet_ret(WN_BAD_POINTER_);
    std::u16string path;
    if (!read_guest_astr_as_u16(localPath, path)) return wnet_ret(WN_BAD_POINTER_);
    if (!has_drive_or_unc_prefix(path)) return wnet_ret(WN_BAD_LOCALNAME_);
    if (infoLevel != UNIVERSAL_NAME_INFO_LEVEL_ && infoLevel != REMOTE_NAME_INFO_LEVEL_)
        return wnet_ret(124 /* ERROR_INVALID_LEVEL */);

    if (!bufSize || !tt_mem_writable(bufSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);

    std::u16string univ16, conn16, rem16;
    DWORD r = resolve_universal_core(path, univ16, conn16, rem16);
    if (r != WN_NO_ERROR_) return wnet_ret(r);

    std::string univ = tt_u16_to_acp(univ16);
    std::string conn = tt_u16_to_acp(conn16);
    std::string rem  = tt_u16_to_acp(rem16);
    size_t hdr = (infoLevel == UNIVERSAL_NAME_INFO_LEVEL_) ? sizeof(UNIVERSAL_NAME_INFOA_) : sizeof(REMOTE_NAME_INFOA_);
    size_t b_univ = univ.size() + 1;
    size_t b_conn = (infoLevel == REMOTE_NAME_INFO_LEVEL_) ? (conn.size() + 1) : 0;
    size_t b_rem  = (infoLevel == REMOTE_NAME_INFO_LEVEL_) ? (rem.size() + 1) : 0;
    size_t need = 0;
    if (!tt::checked_add(hdr, b_univ, &need) || !tt::checked_add(need, b_conn, &need) ||
        !tt::checked_add(need, b_rem, &need) || need > 0xFFFFFFFFu)
        return wnet_ret(WN_OUT_OF_MEMORY_);

    if (*bufSize < (DWORD)need) {
        *bufSize = (DWORD)need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf || !tt_mem_writable(buf, need)) return wnet_ret(WN_BAD_POINTER_);

    BYTE *p = (BYTE *)buf;
    char *a_univ = (char *)(p + hdr);
    memcpy(a_univ, univ.data(), univ.size());
    a_univ[univ.size()] = 0;
    if (infoLevel == UNIVERSAL_NAME_INFO_LEVEL_) {
        ((UNIVERSAL_NAME_INFOA_ *)p)->lpUniversalName = a_univ;
    } else {
        char *a_conn = (char *)(p + hdr + b_univ);
        char *a_rem  = (char *)(p + hdr + b_univ + b_conn);
        memcpy(a_conn, conn.data(), conn.size());
        a_conn[conn.size()] = 0;
        if (!rem.empty()) memcpy(a_rem, rem.data(), rem.size());
        a_rem[rem.size()] = 0;
        auto *ri = (REMOTE_NAME_INFOA_ *)p;
        ri->lpUniversalName  = a_univ;
        ri->lpConnectionName = a_conn;
        ri->lpRemainingPath  = a_rem;
    }
    return WN_NO_ERROR_;
}

static DWORD get_user_core(const std::u16string &name, std::u16string &user_out)
{
    if (name.empty()) {
        user_out = tt_utf8_to_u16(tt_user_name());
        return WN_NO_ERROR_;
    }
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    WNetConn *c = st.find_conn_locked(name);
    if (!c) return WN_NOT_CONNECTED_;
    if (!tt::try_str_reserve(user_out, c->username.size())) return WN_OUT_OF_MEMORY_;
    user_out = c->username;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetUserW(LPCWSTR name, LPWSTR userName, LPDWORD lpnLength)
{
    if (!lpnLength) return wnet_ret(WN_BAD_POINTER_);
    std::u16string dev;
    if (!read_guest_wstr(name, dev)) return wnet_ret(WN_BAD_POINTER_);
    std::u16string usr;
    DWORD r = get_user_core(dev, usr);
    if (r != WN_NO_ERROR_) return wnet_ret(r);
    return write_out_wstr(usr, userName, lpnLength);
}

static WINAPI DWORD tt_WNetGetUserA(LPCSTR name, LPSTR userName, LPDWORD lpnLength)
{
    if (!lpnLength) return wnet_ret(WN_BAD_POINTER_);
    std::u16string dev;
    if (!read_guest_astr_as_u16(name, dev)) return wnet_ret(WN_BAD_POINTER_);
    std::u16string usr;
    DWORD r = get_user_core(dev, usr);
    if (r != WN_NO_ERROR_) return wnet_ret(r);
    return write_out_astr(usr, userName, lpnLength);
}

/* ============================================================================
 * 3. Enumeration APIs (WNetOpenEnum / WNetEnumResource / WNetCloseEnum)
 * ============================================================================ */

static DWORD open_enum_core(DWORD scope, DWORD type, DWORD usage, bool has_res,
    DWORD res_display_type, const std::u16string &res_remote, const std::u16string &res_provider,
    HANDLE *hEnum)
{
    if (!hEnum || !tt_mem_writable(hEnum, sizeof(HANDLE))) return wnet_ret(WN_BAD_POINTER_);
    *hEnum = nullptr;
    if (scope != RESOURCE_CONNECTED_ && scope != RESOURCE_GLOBALNET_ &&
        scope != RESOURCE_REMEMBERED_ && scope != RESOURCE_RECENT_ && scope != RESOURCE_CONTEXT_)
        return wnet_ret(WN_BAD_VALUE_);
    if (type != RESOURCETYPE_ANY_ && type != RESOURCETYPE_DISK_ && type != RESOURCETYPE_PRINT_ &&
        type != 0x00000008u /* RESOURCETYPE_RESERVED */ && scope != RESOURCE_RECENT_)
        return wnet_ret(WN_BAD_VALUE_);

    WNetEnumState es;
    if (scope == RESOURCE_GLOBALNET_ || scope == RESOURCE_CONTEXT_) {
        bool want_containers = (usage == 0) || ((usage & RESOURCEUSAGE_CONTAINER_) != 0);
        if (!has_res) {
            if (want_containers) {
                if (!tt::try_vec_grow(es.items, es.items.size() + 1u)) return wnet_ret(WN_OUT_OF_MEMORY_);
                WNetEnumItem net;
                net.scope        = RESOURCE_GLOBALNET_;
                net.type         = RESOURCETYPE_ANY_;
                net.display_type = RESOURCEDISPLAYTYPE_NETWORK_;
                net.usage        = RESOURCEUSAGE_CONTAINER_;
                net.remote_name  = default_provider_u16();
                net.provider     = default_provider_u16();
                es.items.push_back(std::move(net));
            }
        } else if (res_display_type == RESOURCEDISPLAYTYPE_NETWORK_ ||
                   (res_remote.empty() && ieq_u16(res_provider, default_provider_u16())) ||
                   ieq_u16(res_remote, default_provider_u16())) {
            if (want_containers) {
                if (!tt::try_vec_grow(es.items, es.items.size() + 1u)) return wnet_ret(WN_OUT_OF_MEMORY_);
                WNetEnumItem dom;
                dom.scope        = RESOURCE_GLOBALNET_;
                dom.type         = RESOURCETYPE_ANY_;
                dom.display_type = RESOURCEDISPLAYTYPE_DOMAIN_;
                dom.usage        = RESOURCEUSAGE_CONTAINER_;
                dom.remote_name  = u"WORKGROUP";
                dom.provider     = default_provider_u16();
                es.items.push_back(std::move(dom));
            }
        } else if (res_display_type == RESOURCEDISPLAYTYPE_DOMAIN_ || ieq_u16(res_remote, u"WORKGROUP")) {
            if (want_containers) {
                if (!tt::try_vec_grow(es.items, es.items.size() + 1u)) return wnet_ret(WN_OUT_OF_MEMORY_);
                WNetEnumItem srv;
                srv.scope        = RESOURCE_GLOBALNET_;
                srv.type         = RESOURCETYPE_ANY_;
                srv.display_type = RESOURCEDISPLAYTYPE_SERVER_;
                srv.usage        = RESOURCEUSAGE_CONTAINER_;
                srv.remote_name  = u"\\\\" + upper_u16(tt_utf8_to_u16(tt_fp::computer_name()));
                srv.provider     = default_provider_u16();
                es.items.push_back(std::move(srv));
            }
        }
    }

    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);

    if (scope == RESOURCE_CONNECTED_ || scope == RESOURCE_REMEMBERED_ || scope == RESOURCE_RECENT_) {
        for (const auto &c : st.conns) {
            if (scope == RESOURCE_REMEMBERED_ && !c.persistent) continue;
            if (type != RESOURCETYPE_ANY_ && c.type != type) continue;
            WNetEnumItem it;
            it.scope        = scope;
            it.type         = c.type;
            it.display_type = RESOURCEDISPLAYTYPE_SHARE_;
            it.usage        = RESOURCEUSAGE_CONNECTABLE_;
            if (!tt::try_str_reserve(it.local_name, c.local_name.size()) ||
                !tt::try_str_reserve(it.remote_name, c.remote_name.size()) ||
                !tt::try_str_reserve(it.comment, c.comment.size()) ||
                !tt::try_str_reserve(it.provider, c.provider.size()) ||
                !tt::try_vec_grow(es.items, es.items.size() + 1u))
                return wnet_ret(WN_OUT_OF_MEMORY_);
            it.local_name   = c.local_name;
            it.remote_name  = c.remote_name;
            it.comment      = c.comment;
            it.provider     = c.provider;
            es.items.push_back(std::move(it));
        }
    }

    if (!tt::try_hash_insert_probe(st.enums)) return wnet_ret(WN_OUT_OF_MEMORY_);
    HANDLE h = nullptr;
    do {
        if (st.next_enum_id < 0x4D500001u) st.next_enum_id = 0x4D500001u;
        h = (HANDLE)st.next_enum_id;
        st.next_enum_id += 4;
    } while (!h || st.enums.find(h) != st.enums.end());
    st.enums.emplace(h, std::move(es));
    lk.unlock();
    if (!tt_poke(hEnum, h)) {
        tt::SysvScopedLock lk2(st.mu);
        st.enums.erase(h);
        return wnet_ret(WN_BAD_POINTER_);
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetOpenEnumW(DWORD scope, DWORD type, DWORD usage, NETRESOURCEW_ *res, HANDLE *hEnum)
{
    if (!hEnum || !tt_mem_writable(hEnum, sizeof(HANDLE))) return wnet_ret(WN_BAD_POINTER_);
    if (scope != RESOURCE_CONNECTED_ && scope != RESOURCE_GLOBALNET_ &&
        scope != RESOURCE_REMEMBERED_ && scope != RESOURCE_RECENT_ && scope != RESOURCE_CONTEXT_)
        return wnet_ret(WN_BAD_VALUE_);
    bool has_res = (scope == RESOURCE_GLOBALNET_ && res != nullptr);
    DWORD disp = 0;
    std::u16string rem, prv;
    if (has_res) {
        if (!tt_mem_readable(res, sizeof(NETRESOURCEW_))) return wnet_ret(WN_BAD_POINTER_);
        disp = res->dwDisplayType;
        if (!read_guest_wstr(res->lpRemoteName, rem) || !read_guest_wstr(res->lpProvider, prv))
            return wnet_ret(WN_BAD_POINTER_);
    }
    return open_enum_core(scope, type, usage, has_res, disp, rem, prv, hEnum);
}

static WINAPI DWORD tt_WNetOpenEnumA(DWORD scope, DWORD type, DWORD usage, NETRESOURCEA_ *res, HANDLE *hEnum)
{
    if (!hEnum || !tt_mem_writable(hEnum, sizeof(HANDLE))) return wnet_ret(WN_BAD_POINTER_);
    if (scope != RESOURCE_CONNECTED_ && scope != RESOURCE_GLOBALNET_ &&
        scope != RESOURCE_REMEMBERED_ && scope != RESOURCE_RECENT_ && scope != RESOURCE_CONTEXT_)
        return wnet_ret(WN_BAD_VALUE_);
    bool has_res = (scope == RESOURCE_GLOBALNET_ && res != nullptr);
    DWORD disp = 0;
    std::u16string rem, prv;
    if (has_res) {
        if (!tt_mem_readable(res, sizeof(NETRESOURCEA_))) return wnet_ret(WN_BAD_POINTER_);
        disp = res->dwDisplayType;
        if (!read_guest_astr_as_u16(res->lpRemoteName, rem) || !read_guest_astr_as_u16(res->lpProvider, prv))
            return wnet_ret(WN_BAD_POINTER_);
    }
    return open_enum_core(scope, type, usage, has_res, disp, rem, prv, hEnum);
}

static WINAPI DWORD tt_WNetEnumResourceW(HANDLE hEnum, LPDWORD lpcCount, LPVOID lpBuffer, LPDWORD lpBufferSize)
{
    if (!lpcCount || !lpBufferSize) return wnet_ret(WN_BAD_POINTER_);
    if (!tt_mem_writable(lpcCount, sizeof(DWORD)) || !tt_mem_writable(lpBufferSize, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);
    if (!hEnum) return wnet_ret(WN_BAD_HANDLE_);

    auto &st = mpr_state();
    {
        tt::SysvScopedLock lk(st.mu);
        if (st.enums.find(hEnum) == st.enums.end()) return wnet_ret(WN_BAD_HANDLE_);
    }

    DWORD req = *lpcCount;
    DWORD cap = *lpBufferSize;
    if (req == 0) return wnet_ret(WN_BAD_VALUE_);
    if (cap > 0 && (!lpBuffer || !tt_mem_writable(lpBuffer, cap))) return wnet_ret(WN_BAD_POINTER_);

    std::vector<WNetEnumItem> batch;
    size_t used_bytes = 0;
    size_t old_cursor = 0;
    DWORD need_bytes = 0;
    DWORD early_err = WN_NO_ERROR_;
    {
        tt::SysvScopedLock lk(st.mu);
        auto it = st.enums.find(hEnum);
        if (it == st.enums.end()) return wnet_ret(WN_BAD_HANDLE_);
        auto &es = it->second;
        if (es.cursor >= es.items.size()) {
            early_err = WN_NO_MORE_ENTRIES_;
        } else {
            auto item_str_bytes = [](const WNetEnumItem &e) -> size_t {
                size_t b = 0;
                if (!e.local_name.empty())  b += (e.local_name.size() + 1) * sizeof(WCHAR);
                if (!e.remote_name.empty()) b += (e.remote_name.size() + 1) * sizeof(WCHAR);
                if (!e.comment.empty())     b += (e.comment.size() + 1) * sizeof(WCHAR);
                if (!e.provider.empty())    b += (e.provider.size() + 1) * sizeof(WCHAR);
                return b;
            };
            size_t avail = es.items.size() - es.cursor;
            size_t max_take = (req == 0xFFFFFFFFu) ? avail : std::min((size_t)req, avail);
            size_t count = 0;
            for (size_t i = 0; i < max_take; i++) {
                size_t next_bytes = 0;
                size_t entry_need = sizeof(NETRESOURCEW_) + item_str_bytes(es.items[es.cursor + i]);
                if (!tt::checked_add(used_bytes, entry_need, &next_bytes) || next_bytes > cap) {
                    if (count == 0) {
                        need_bytes = entry_need > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)entry_need;
                        early_err = WN_MORE_DATA_;
                    }
                    break;
                }
                used_bytes = next_bytes;
                count++;
            }
            if (early_err == WN_NO_ERROR_) {
                if (!tt::try_vec_grow(batch, count) || (used_bytes && !tt::try_alloc_probe(used_bytes)))
                    return wnet_ret(WN_OUT_OF_MEMORY_);
                old_cursor = es.cursor;
                batch.assign(es.items.begin() + (ptrdiff_t)es.cursor,
                             es.items.begin() + (ptrdiff_t)(es.cursor + count));
                es.cursor += count;
            }
        }
    }
    if (early_err == WN_NO_MORE_ENTRIES_) {
        if (!tt_poke(lpcCount, (DWORD)0)) return wnet_ret(WN_BAD_POINTER_);
        return wnet_ret(WN_NO_MORE_ENTRIES_);
    }
    if (early_err == WN_MORE_DATA_) {
        if (!tt_poke(lpcCount, (DWORD)0) || !tt_poke(lpBufferSize, need_bytes))
            return wnet_ret(WN_BAD_POINTER_);
        return wnet_ret(WN_MORE_DATA_);
    }

    std::vector<BYTE> out(used_bytes, 0);
    BYTE *guest_base = (BYTE *)lpBuffer;
    auto *arr = (NETRESOURCEW_ *)out.data();
    size_t str_off = batch.size() * sizeof(NETRESOURCEW_);
    auto put_w = [&](const std::u16string &s) -> LPWSTR {
        if (s.empty()) return nullptr;
        size_t bytes = (s.size() + 1) * sizeof(WCHAR);
        WCHAR *dst = (WCHAR *)(out.data() + str_off);
        memcpy(dst, s.data(), s.size() * sizeof(WCHAR));
        dst[s.size()] = 0;
        LPWSTR guest_ptr = (LPWSTR)(guest_base + str_off);
        str_off += bytes;
        return guest_ptr;
    };

    for (size_t i = 0; i < batch.size(); i++) {
        const auto &src = batch[i];
        arr[i].dwScope       = src.scope;
        arr[i].dwType        = src.type;
        arr[i].dwDisplayType = src.display_type;
        arr[i].dwUsage       = src.usage;
        arr[i].lpLocalName   = put_w(src.local_name);
        arr[i].lpRemoteName  = put_w(src.remote_name);
        arr[i].lpComment     = put_w(src.comment);
        arr[i].lpProvider    = put_w(src.provider);
    }
    if ((used_bytes > 0 && !tt_poke_copy(lpBuffer, out.data(), used_bytes)) ||
        !tt_poke(lpcCount, (DWORD)batch.size())) {
        tt::SysvScopedLock lk(st.mu);
        auto it = st.enums.find(hEnum);
        if (it != st.enums.end() && it->second.cursor == old_cursor + batch.size())
            it->second.cursor = old_cursor;
        return wnet_ret(WN_BAD_POINTER_);
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetEnumResourceA(HANDLE hEnum, LPDWORD lpcCount, LPVOID lpBuffer, LPDWORD lpBufferSize)
{
    if (!lpcCount || !lpBufferSize) return wnet_ret(WN_BAD_POINTER_);
    if (!tt_mem_writable(lpcCount, sizeof(DWORD)) || !tt_mem_writable(lpBufferSize, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);
    if (!hEnum) return wnet_ret(WN_BAD_HANDLE_);

    auto &st = mpr_state();
    {
        tt::SysvScopedLock lk(st.mu);
        if (st.enums.find(hEnum) == st.enums.end()) return wnet_ret(WN_BAD_HANDLE_);
    }

    DWORD req = *lpcCount;
    DWORD cap = *lpBufferSize;
    if (req == 0) return wnet_ret(WN_BAD_VALUE_);
    if (cap > 0 && (!lpBuffer || !tt_mem_writable(lpBuffer, cap))) return wnet_ret(WN_BAD_POINTER_);

    struct AnsiItem {
        DWORD scope, type, display_type, usage;
        std::string local, remote, comment, provider;
    };
    std::vector<AnsiItem> packed;
    size_t used_bytes = 0;
    size_t old_cursor = 0;
    DWORD need_bytes = 0;
    DWORD early_err = WN_NO_ERROR_;
    {
        tt::SysvScopedLock lk(st.mu);
        auto it = st.enums.find(hEnum);
        if (it == st.enums.end()) return wnet_ret(WN_BAD_HANDLE_);
        auto &es = it->second;
        if (es.cursor >= es.items.size()) {
            early_err = WN_NO_MORE_ENTRIES_;
        } else {
            size_t avail = es.items.size() - es.cursor;
            size_t max_take = (req == 0xFFFFFFFFu) ? avail : std::min((size_t)req, avail);
            for (size_t i = 0; i < max_take; i++) {
                const auto &e = es.items[es.cursor + i];
                size_t total_chars = 0, acp_est = 0;
                if (__builtin_add_overflow(e.local_name.size(), e.remote_name.size(), &total_chars) ||
                    __builtin_add_overflow(total_chars, e.comment.size(), &total_chars) ||
                    __builtin_add_overflow(total_chars, e.provider.size(), &total_chars) ||
                    __builtin_mul_overflow(total_chars, (size_t)4u, &acp_est) ||
                    __builtin_add_overflow(acp_est, (size_t)64u, &acp_est) ||
                    !tt::try_alloc_probe(acp_est))
                    return wnet_ret(WN_OUT_OF_MEMORY_);
                AnsiItem ai{ e.scope, e.type, e.display_type, e.usage,
                             tt_u16_to_acp(e.local_name), tt_u16_to_acp(e.remote_name),
                             tt_u16_to_acp(e.comment), tt_u16_to_acp(e.provider) };
                size_t sbytes = 0;
                if (!ai.local.empty())    sbytes += ai.local.size() + 1;
                if (!ai.remote.empty())   sbytes += ai.remote.size() + 1;
                if (!ai.comment.empty())  sbytes += ai.comment.size() + 1;
                if (!ai.provider.empty()) sbytes += ai.provider.size() + 1;
                size_t entry_need = sizeof(NETRESOURCEA_) + sbytes;
                size_t next_bytes = 0;
                if (!tt::checked_add(used_bytes, entry_need, &next_bytes) || next_bytes > cap) {
                    if (packed.empty()) {
                        need_bytes = entry_need > 0xFFFFFFFFu ? 0xFFFFFFFFu : (DWORD)entry_need;
                        early_err = WN_MORE_DATA_;
                    }
                    break;
                }
                used_bytes = next_bytes;
                if (!tt::try_vec_grow(packed, packed.size() + 1u)) return wnet_ret(WN_OUT_OF_MEMORY_);
                packed.push_back(std::move(ai));
            }
            if (early_err == WN_NO_ERROR_) {
                old_cursor = es.cursor;
                es.cursor += packed.size();
            }
        }
    }
    if (early_err == WN_NO_MORE_ENTRIES_) {
        if (!tt_poke(lpcCount, (DWORD)0)) return wnet_ret(WN_BAD_POINTER_);
        return wnet_ret(WN_NO_MORE_ENTRIES_);
    }
    if (early_err == WN_MORE_DATA_) {
        if (!tt_poke(lpcCount, (DWORD)0) || !tt_poke(lpBufferSize, need_bytes))
            return wnet_ret(WN_BAD_POINTER_);
        return wnet_ret(WN_MORE_DATA_);
    }

    std::vector<BYTE> out(used_bytes, 0);
    BYTE *guest_base = (BYTE *)lpBuffer;
    auto *arr = (NETRESOURCEA_ *)out.data();
    size_t str_off = packed.size() * sizeof(NETRESOURCEA_);
    auto put_a = [&](const std::string &s) -> LPSTR {
        if (s.empty()) return nullptr;
        char *dst = (char *)(out.data() + str_off);
        memcpy(dst, s.data(), s.size());
        dst[s.size()] = 0;
        LPSTR guest_ptr = (LPSTR)(guest_base + str_off);
        str_off += s.size() + 1;
        return guest_ptr;
    };
    for (size_t i = 0; i < packed.size(); i++) {
        arr[i].dwScope       = packed[i].scope;
        arr[i].dwType        = packed[i].type;
        arr[i].dwDisplayType = packed[i].display_type;
        arr[i].dwUsage       = packed[i].usage;
        arr[i].lpLocalName   = put_a(packed[i].local);
        arr[i].lpRemoteName  = put_a(packed[i].remote);
        arr[i].lpComment     = put_a(packed[i].comment);
        arr[i].lpProvider    = put_a(packed[i].provider);
    }
    if ((used_bytes > 0 && !tt_poke_copy(lpBuffer, out.data(), used_bytes)) ||
        !tt_poke(lpcCount, (DWORD)packed.size())) {
        tt::SysvScopedLock lk(st.mu);
        auto it = st.enums.find(hEnum);
        if (it != st.enums.end() && it->second.cursor == old_cursor + packed.size())
            it->second.cursor = old_cursor;
        return wnet_ret(WN_BAD_POINTER_);
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetCloseEnum(HANDLE hEnum)
{
    if (!hEnum) return wnet_ret(WN_BAD_HANDLE_);
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.enums.find(hEnum);
    if (it == st.enums.end()) return wnet_ret(WN_BAD_HANDLE_);
    st.enums.erase(it);
    return WN_NO_ERROR_;
}

/* ============================================================================
 * 4. Resource Info, Parent, Network Info, Provider Name, Last Error
 * ============================================================================ */

static DWORD compute_resource_info(const std::u16string &remote, const std::u16string &prov_in,
    DWORD &disp_out, DWORD &usage_out, DWORD &type_out,
    std::u16string &res_remote, std::u16string &res_prov, std::u16string &sys_part)
{
    if (remote.empty()) return WN_BAD_NETNAME_;
    if (prov_in.empty()) res_prov = default_provider_u16(); else res_prov = prov_in;
    if (remote.size() >= 2 && remote[0] == '\\' && remote[1] == '\\') {
        if (remote.size() == 2) return WN_BAD_NETNAME_;
        size_t s1 = remote.find(u'\\', 2);
        if (s1 == 2) return WN_BAD_NETNAME_; /* \\\foo */
        if (s1 == std::u16string::npos) {
            disp_out   = RESOURCEDISPLAYTYPE_SERVER_;
            usage_out  = RESOURCEUSAGE_CONTAINER_;
            type_out   = RESOURCETYPE_ANY_;
            res_remote = remote;
            sys_part.clear();
            return WN_NO_ERROR_;
        }
        if (s1 + 1 == remote.size()) return WN_BAD_NETNAME_; /* \\srv\ */
        size_t s2 = remote.find(u'\\', s1 + 1);
        if (s2 == s1 + 1) return WN_BAD_NETNAME_; /* \\srv\\foo */
        disp_out  = RESOURCEDISPLAYTYPE_SHARE_;
        usage_out = RESOURCEUSAGE_CONNECTABLE_;
        type_out  = RESOURCETYPE_DISK_;
        if (s2 == std::u16string::npos) {
            res_remote = remote;
            sys_part.clear();
        } else {
            res_remote = remote.substr(0, s2);
            sys_part   = remote.substr(s2);
        }
        return WN_NO_ERROR_;
    }
    disp_out   = RESOURCEDISPLAYTYPE_DOMAIN_;
    usage_out  = RESOURCEUSAGE_CONTAINER_;
    type_out   = RESOURCETYPE_ANY_;
    res_remote = remote;
    sys_part.clear();
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetResourceInformationW(NETRESOURCEW_ *res, LPVOID buf, LPDWORD bufSize, LPWSTR *system)
{
    if (!res || !bufSize) return wnet_ret(WN_BAD_POINTER_);
    if (!tt_mem_readable(res, sizeof(NETRESOURCEW_)) || !tt_mem_writable(bufSize, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);
    if (system && !tt_mem_writable(system, sizeof(LPWSTR))) return wnet_ret(WN_BAD_POINTER_);

    std::u16string rem, prv;
    if (!read_guest_wstr(res->lpRemoteName, rem) || !read_guest_wstr(res->lpProvider, prv))
        return wnet_ret(WN_BAD_POINTER_);
    DWORD disp = 0, usage = 0, type = 0;
    std::u16string out_rem, out_prv, out_sys;
    DWORD r = compute_resource_info(rem, prv, disp, usage, type, out_rem, out_prv, out_sys);
    if (r != WN_NO_ERROR_) return wnet_ret(r);

    size_t b_rem = (out_rem.size() + 1) * sizeof(WCHAR);
    size_t b_prv = (out_prv.size() + 1) * sizeof(WCHAR);
    size_t b_sys = out_sys.empty() ? 0 : (out_sys.size() + 1) * sizeof(WCHAR);
    size_t need = 0;
    if (!tt::checked_add(sizeof(NETRESOURCEW_), b_rem, &need) ||
        !tt::checked_add(need, b_prv, &need) ||
        !tt::checked_add(need, b_sys, &need) || need > 0xFFFFFFFFu)
        return wnet_ret(WN_OUT_OF_MEMORY_);
    if (*bufSize < need) {
        *bufSize = (DWORD)need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf || !tt_mem_writable(buf, need)) return wnet_ret(WN_BAD_POINTER_);

    BYTE *p = (BYTE *)buf;
    auto *nr = (NETRESOURCEW_ *)p;
    memset(nr, 0, sizeof(*nr));
    nr->dwScope       = RESOURCE_GLOBALNET_;
    nr->dwType        = type;
    nr->dwDisplayType = disp;
    nr->dwUsage       = usage;

    size_t off = sizeof(NETRESOURCEW_);
    WCHAR *wrem = (WCHAR *)(p + off);
    memcpy(wrem, out_rem.data(), out_rem.size() * sizeof(WCHAR));
    wrem[out_rem.size()] = 0;
    off += b_rem;

    WCHAR *wprv = (WCHAR *)(p + off);
    memcpy(wprv, out_prv.data(), out_prv.size() * sizeof(WCHAR));
    wprv[out_prv.size()] = 0;
    off += b_prv;

    nr->lpRemoteName = wrem;
    nr->lpProvider   = wprv;
    if (system) {
        if (b_sys) {
            WCHAR *wsys = (WCHAR *)(p + off);
            memcpy(wsys, out_sys.data(), out_sys.size() * sizeof(WCHAR));
            wsys[out_sys.size()] = 0;
            *system = wsys;
        } else {
            *system = nullptr;
        }
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetResourceInformationA(NETRESOURCEA_ *res, LPVOID buf, LPDWORD bufSize, LPSTR *system)
{
    if (!res || !bufSize) return wnet_ret(WN_BAD_POINTER_);
    if (!tt_mem_readable(res, sizeof(NETRESOURCEA_)) || !tt_mem_writable(bufSize, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);
    if (system && !tt_mem_writable(system, sizeof(LPSTR))) return wnet_ret(WN_BAD_POINTER_);

    std::u16string rem, prv;
    if (!read_guest_astr_as_u16(res->lpRemoteName, rem) || !read_guest_astr_as_u16(res->lpProvider, prv))
        return wnet_ret(WN_BAD_POINTER_);
    DWORD disp = 0, usage = 0, type = 0;
    std::u16string out_rem16, out_prv16, out_sys16;
    DWORD r = compute_resource_info(rem, prv, disp, usage, type, out_rem16, out_prv16, out_sys16);
    if (r != WN_NO_ERROR_) return wnet_ret(r);

    std::string out_rem = tt_u16_to_acp(out_rem16);
    std::string out_prv = tt_u16_to_acp(out_prv16);
    std::string out_sys = tt_u16_to_acp(out_sys16);
    size_t b_rem = out_rem.size() + 1;
    size_t b_prv = out_prv.size() + 1;
    size_t b_sys = out_sys.empty() ? 0 : (out_sys.size() + 1);
    size_t need = 0;
    if (!tt::checked_add(sizeof(NETRESOURCEA_), b_rem, &need) ||
        !tt::checked_add(need, b_prv, &need) ||
        !tt::checked_add(need, b_sys, &need) || need > 0xFFFFFFFFu)
        return wnet_ret(WN_OUT_OF_MEMORY_);
    if (*bufSize < need) {
        *bufSize = (DWORD)need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf || !tt_mem_writable(buf, need)) return wnet_ret(WN_BAD_POINTER_);

    BYTE *p = (BYTE *)buf;
    auto *nr = (NETRESOURCEA_ *)p;
    memset(nr, 0, sizeof(*nr));
    nr->dwScope       = RESOURCE_GLOBALNET_;
    nr->dwType        = type;
    nr->dwDisplayType = disp;
    nr->dwUsage       = usage;

    size_t off = sizeof(NETRESOURCEA_);
    char *arem = (char *)(p + off);
    memcpy(arem, out_rem.data(), out_rem.size());
    arem[out_rem.size()] = 0;
    off += b_rem;

    char *aprv = (char *)(p + off);
    memcpy(aprv, out_prv.data(), out_prv.size());
    aprv[out_prv.size()] = 0;
    off += b_prv;

    nr->lpRemoteName = arem;
    nr->lpProvider   = aprv;
    if (system) {
        if (b_sys) {
            char *asys = (char *)(p + off);
            memcpy(asys, out_sys.data(), out_sys.size());
            asys[out_sys.size()] = 0;
            *system = asys;
        } else {
            *system = nullptr;
        }
    }
    return WN_NO_ERROR_;
}

static void compute_parent_info(const std::u16string &remote, const std::u16string &prov_in,
    DWORD &disp_out, DWORD &usage_out, std::u16string &parent_rem, std::u16string &parent_prov)
{
    if (prov_in.empty()) parent_prov = default_provider_u16(); else parent_prov = prov_in;
    usage_out   = RESOURCEUSAGE_CONTAINER_;
    if (remote.size() >= 2 && remote[0] == '\\' && remote[1] == '\\') {
        size_t s1 = remote.find(u'\\', 2);
        if (s1 != std::u16string::npos && s1 > 2) {
            /* \\server\share... -> parent is \\server */
            parent_rem = remote.substr(0, s1);
            disp_out   = RESOURCEDISPLAYTYPE_SERVER_;
            return;
        }
        /* \\server -> parent is WORKGROUP domain */
        parent_rem = u"WORKGROUP";
        disp_out   = RESOURCEDISPLAYTYPE_DOMAIN_;
        return;
    }
    /* Domain or root -> top of hierarchy (lpRemoteName = NULL) */
    parent_rem.clear();
    disp_out = RESOURCEDISPLAYTYPE_NETWORK_;
}

static WINAPI DWORD tt_WNetGetResourceParentW(NETRESOURCEW_ *res, LPVOID buf, LPDWORD bufSize)
{
    if (!res || !bufSize) return wnet_ret(WN_BAD_POINTER_);
    if (!tt_mem_readable(res, sizeof(NETRESOURCEW_)) || !tt_mem_writable(bufSize, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);

    std::u16string rem, prv;
    if (!read_guest_wstr(res->lpRemoteName, rem) || !read_guest_wstr(res->lpProvider, prv))
        return wnet_ret(WN_BAD_POINTER_);
    if (rem.empty()) return wnet_ret(WN_BAD_NETNAME_);
    DWORD disp = 0, usage = 0;
    std::u16string prem, pprv;
    compute_parent_info(rem, prv, disp, usage, prem, pprv);

    size_t b_rem = prem.empty() ? 0 : (prem.size() + 1) * sizeof(WCHAR);
    size_t b_prv = (pprv.size() + 1) * sizeof(WCHAR);
    size_t need  = 0;
    if (!tt::checked_add(sizeof(NETRESOURCEW_), b_rem, &need) ||
        !tt::checked_add(need, b_prv, &need) || need > 0xFFFFFFFFu)
        return wnet_ret(WN_OUT_OF_MEMORY_);
    if (*bufSize < need) {
        *bufSize = (DWORD)need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf || !tt_mem_writable(buf, need)) return wnet_ret(WN_BAD_POINTER_);

    BYTE *p = (BYTE *)buf;
    auto *nr = (NETRESOURCEW_ *)p;
    memset(nr, 0, sizeof(*nr));
    nr->dwScope       = RESOURCE_GLOBALNET_;
    nr->dwType        = RESOURCETYPE_ANY_;
    nr->dwDisplayType = disp;
    nr->dwUsage       = usage;

    size_t off = sizeof(NETRESOURCEW_);
    if (b_rem) {
        WCHAR *wrem = (WCHAR *)(p + off);
        memcpy(wrem, prem.data(), prem.size() * sizeof(WCHAR));
        wrem[prem.size()] = 0;
        nr->lpRemoteName = wrem;
        off += b_rem;
    }
    WCHAR *wprv = (WCHAR *)(p + off);
    memcpy(wprv, pprv.data(), pprv.size() * sizeof(WCHAR));
    wprv[pprv.size()] = 0;
    nr->lpProvider = wprv;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetResourceParentA(NETRESOURCEA_ *res, LPVOID buf, LPDWORD bufSize)
{
    if (!res || !bufSize) return wnet_ret(WN_BAD_POINTER_);
    if (!tt_mem_readable(res, sizeof(NETRESOURCEA_)) || !tt_mem_writable(bufSize, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);

    std::u16string rem, prv;
    if (!read_guest_astr_as_u16(res->lpRemoteName, rem) || !read_guest_astr_as_u16(res->lpProvider, prv))
        return wnet_ret(WN_BAD_POINTER_);
    if (rem.empty()) return wnet_ret(WN_BAD_NETNAME_);
    DWORD disp = 0, usage = 0;
    std::u16string prem16, pprv16;
    compute_parent_info(rem, prv, disp, usage, prem16, pprv16);

    std::string prem = tt_u16_to_acp(prem16);
    std::string pprv = tt_u16_to_acp(pprv16);
    size_t b_rem = prem.empty() ? 0 : (prem.size() + 1);
    size_t b_prv = pprv.size() + 1;
    size_t need  = 0;
    if (!tt::checked_add(sizeof(NETRESOURCEA_), b_rem, &need) ||
        !tt::checked_add(need, b_prv, &need) || need > 0xFFFFFFFFu)
        return wnet_ret(WN_OUT_OF_MEMORY_);
    if (*bufSize < need) {
        *bufSize = (DWORD)need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!buf || !tt_mem_writable(buf, need)) return wnet_ret(WN_BAD_POINTER_);

    BYTE *p = (BYTE *)buf;
    auto *nr = (NETRESOURCEA_ *)p;
    memset(nr, 0, sizeof(*nr));
    nr->dwScope       = RESOURCE_GLOBALNET_;
    nr->dwType        = RESOURCETYPE_ANY_;
    nr->dwDisplayType = disp;
    nr->dwUsage       = usage;

    size_t off = sizeof(NETRESOURCEA_);
    if (b_rem) {
        char *arem = (char *)(p + off);
        memcpy(arem, prem.data(), prem.size());
        arem[prem.size()] = 0;
        nr->lpRemoteName = arem;
        off += b_rem;
    }
    char *aprv = (char *)(p + off);
    memcpy(aprv, pprv.data(), pprv.size());
    aprv[pprv.size()] = 0;
    nr->lpProvider = aprv;
    return WN_NO_ERROR_;
}

static DWORD get_network_info_core(const std::u16string &prov, NETINFOSTRUCT_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof(NETINFOSTRUCT_))) return wnet_ret(WN_BAD_POINTER_);
    if (info->cbStructure < sizeof(NETINFOSTRUCT_)) return wnet_ret(WN_BAD_VALUE_);
    WORD net_type = 0;
    if (ieq_u16(prov, default_provider_u16())) net_type = (WORD)(WNNC_NET_LANMAN_ >> 16);
    else if (ieq_u16(prov, u"Web Client Network")) net_type = (WORD)(WNNC_NET_DAV_ >> 16);
    else if (ieq_u16(prov, u"Microsoft Terminal Services")) net_type = (WORD)(WNNC_NET_TERMSRV_ >> 16);
    else return wnet_ret(WN_BAD_PROVIDER_);

    info->dwProviderVersion = 0x00010000u;
    info->dwStatus          = WN_NO_ERROR_;
    info->dwCharacteristics = 0;
    info->dwHandle          = 0;
    info->wNetType          = net_type;
    info->dwPrinters        = 0;
    info->dwDrives          = (~logical_drives_mask()) & 0x03FFFFFFu;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetNetworkInformationW(LPCWSTR provider, NETINFOSTRUCT_ *info)
{
    if (!provider) return wnet_ret(WN_BAD_POINTER_);
    std::u16string p;
    if (!read_guest_wstr(provider, p)) return wnet_ret(WN_BAD_POINTER_);
    return get_network_info_core(p, info);
}

static WINAPI DWORD tt_WNetGetNetworkInformationA(LPCSTR provider, NETINFOSTRUCT_ *info)
{
    if (!provider) return wnet_ret(WN_BAD_POINTER_);
    std::u16string p;
    if (!read_guest_astr_as_u16(provider, p)) return wnet_ret(WN_BAD_POINTER_);
    return get_network_info_core(p, info);
}

static bool provider_name_for_type(DWORD netType, std::u16string &out)
{
    switch (netType & 0xFFFF0000u) {
    case WNNC_NET_LANMAN_:  out = default_provider_u16(); return true;
    case WNNC_NET_DAV_:     out = u"Web Client Network"; return true;
    case WNNC_NET_TERMSRV_: out = u"Microsoft Terminal Services"; return true;
    default:                return false;
    }
}

static WINAPI DWORD tt_WNetGetProviderNameW(DWORD netType, LPWSTR providerName, LPDWORD bufSize)
{
    if (!bufSize || !tt_mem_writable(bufSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string name;
    if (!provider_name_for_type(netType, name)) return wnet_ret(WN_NO_NETWORK_);
    return write_out_wstr(name, providerName, bufSize);
}

static WINAPI DWORD tt_WNetGetProviderNameA(DWORD netType, LPSTR providerName, LPDWORD bufSize)
{
    if (!bufSize || !tt_mem_writable(bufSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string name;
    if (!provider_name_for_type(netType, name)) return wnet_ret(WN_NO_NETWORK_);
    return write_out_astr(name, providerName, bufSize);
}

static WINAPI DWORD tt_WNetGetLastErrorW(LPDWORD lpError, LPWSTR lpErrorBuf, DWORD nErrorBufSize,
    LPWSTR lpNameBuf, DWORD nNameBufSize)
{
    if (!lpError || !tt_mem_writable(lpError, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    uint32_t eb32 = 0, nb32 = 0;
    if (nErrorBufSize > 0 && (!lpErrorBuf || !tt::checked_mul<uint32_t>(nErrorBufSize, sizeof(WCHAR), &eb32)))
        return wnet_ret(WN_BAD_POINTER_);
    if (nNameBufSize > 0 && (!lpNameBuf || !tt::checked_mul<uint32_t>(nNameBufSize, sizeof(WCHAR), &nb32)))
        return wnet_ret(WN_BAD_POINTER_);

    WNetExtError ex = g_tl_ext_error;
    if (nErrorBufSize > 0) {
        size_t need = (std::min(ex.text.size(), (size_t)(nErrorBufSize - 1)) + 1) * sizeof(WCHAR);
        if (!tt_mem_writable(lpErrorBuf, need)) return wnet_ret(WN_BAD_POINTER_);
    }
    if (nNameBufSize > 0) {
        size_t need = (std::min(ex.provider.size(), (size_t)(nNameBufSize - 1)) + 1) * sizeof(WCHAR);
        if (!tt_mem_writable(lpNameBuf, need)) return wnet_ret(WN_BAD_POINTER_);
    }
    *lpError = ex.code;
    if (nErrorBufSize > 0) {
        size_t n = std::min(ex.text.size(), (size_t)(nErrorBufSize - 1));
        if (n) memcpy(lpErrorBuf, ex.text.data(), n * sizeof(WCHAR));
        lpErrorBuf[n] = 0;
    }
    if (nNameBufSize > 0) {
        size_t n = std::min(ex.provider.size(), (size_t)(nNameBufSize - 1));
        if (n) memcpy(lpNameBuf, ex.provider.data(), n * sizeof(WCHAR));
        lpNameBuf[n] = 0;
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetLastErrorA(LPDWORD lpError, LPSTR lpErrorBuf, DWORD nErrorBufSize,
    LPSTR lpNameBuf, DWORD nNameBufSize)
{
    if (!lpError || !tt_mem_writable(lpError, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (nErrorBufSize > 0 && !lpErrorBuf) return wnet_ret(WN_BAD_POINTER_);
    if (nNameBufSize > 0 && !lpNameBuf) return wnet_ret(WN_BAD_POINTER_);

    WNetExtError ex = g_tl_ext_error;
    std::string t = nErrorBufSize > 0 ? tt_u16_to_acp(ex.text) : std::string();
    std::string p = nNameBufSize > 0 ? tt_u16_to_acp(ex.provider) : std::string();
    if (nErrorBufSize > 0) {
        size_t need = std::min(t.size(), (size_t)(nErrorBufSize - 1)) + 1;
        if (!tt_mem_writable(lpErrorBuf, need)) return wnet_ret(WN_BAD_POINTER_);
    }
    if (nNameBufSize > 0) {
        size_t need = std::min(p.size(), (size_t)(nNameBufSize - 1)) + 1;
        if (!tt_mem_writable(lpNameBuf, need)) return wnet_ret(WN_BAD_POINTER_);
    }
    *lpError = ex.code;
    if (nErrorBufSize > 0) {
        size_t n = std::min(t.size(), (size_t)(nErrorBufSize - 1));
        if (n) memcpy(lpErrorBuf, t.data(), n);
        lpErrorBuf[n] = 0;
    }
    if (nNameBufSize > 0) {
        size_t n = std::min(p.size(), (size_t)(nNameBufSize - 1));
        if (n) memcpy(lpNameBuf, p.data(), n);
        lpNameBuf[n] = 0;
    }
    return WN_NO_ERROR_;
}

/* ============================================================================
 * 5. Dialog APIs
 * ============================================================================ */

static WINAPI DWORD tt_WNetConnectionDialog(HWND hwnd, DWORD type)
{
    (void)hwnd;
    if (type != RESOURCETYPE_DISK_ && type != RESOURCETYPE_PRINT_) return wnet_ret(WN_BAD_VALUE_);
    return 0xFFFFFFFFu;
}

static WINAPI DWORD tt_WNetConnectionDialog1W(CONNECTDLGSTRUCTW_ *dlg)
{
    if (!dlg || !tt_mem_readable(dlg, sizeof(CONNECTDLGSTRUCTW_))) return wnet_ret(WN_BAD_POINTER_);
    if (dlg->cbStructure < sizeof(CONNECTDLGSTRUCTW_)) return wnet_ret(WN_BAD_VALUE_);
    return 0xFFFFFFFFu;
}

static WINAPI DWORD tt_WNetConnectionDialog1A(CONNECTDLGSTRUCTA_ *dlg)
{
    if (!dlg || !tt_mem_readable(dlg, sizeof(CONNECTDLGSTRUCTA_))) return wnet_ret(WN_BAD_POINTER_);
    if (dlg->cbStructure < sizeof(CONNECTDLGSTRUCTA_)) return wnet_ret(WN_BAD_VALUE_);
    return 0xFFFFFFFFu;
}

static WINAPI DWORD tt_WNetDisconnectDialog(HWND hwnd, DWORD type)
{
    (void)hwnd;
    if (type != RESOURCETYPE_DISK_ && type != RESOURCETYPE_PRINT_) return wnet_ret(WN_BAD_VALUE_);
    return 0xFFFFFFFFu;
}

static WINAPI DWORD tt_WNetDisconnectDialog1W(DISCDLGSTRUCTW_ *dlg)
{
    if (!dlg || !tt_mem_readable(dlg, sizeof(DISCDLGSTRUCTW_))) return wnet_ret(WN_BAD_POINTER_);
    if (dlg->cbStructure < sizeof(DISCDLGSTRUCTW_)) return wnet_ret(WN_BAD_VALUE_);
    return 0xFFFFFFFFu;
}

static WINAPI DWORD tt_WNetDisconnectDialog1A(DISCDLGSTRUCTA_ *dlg)
{
    if (!dlg || !tt_mem_readable(dlg, sizeof(DISCDLGSTRUCTA_))) return wnet_ret(WN_BAD_POINTER_);
    if (dlg->cbStructure < sizeof(DISCDLGSTRUCTA_)) return wnet_ret(WN_BAD_VALUE_);
    return 0xFFFFFFFFu;
}

/* ============================================================================
 * 6. Multinet APIs
 * ============================================================================ */

static DWORD conn_perf_core(const std::u16string &loc, const std::u16string &rem, NETCONNECTINFOSTRUCT_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof(NETCONNECTINFOSTRUCT_))) return wnet_ret(WN_BAD_POINTER_);
    if (info->cbStructure < sizeof(NETCONNECTINFOSTRUCT_)) return wnet_ret(WN_BAD_VALUE_);
    if (loc.empty() && rem.empty()) return wnet_ret(WN_BAD_NETNAME_);

    std::u16string uloc = loc.empty() ? std::u16string{} : upper_u16(loc);
    bool connected = false;
    {
        auto &st = mpr_state();
        tt::SysvScopedLock lk(st.mu);
        if (!uloc.empty() && st.find_by_local_locked(uloc)) connected = true;
        else if (!rem.empty() && st.find_conn_locked(rem)) connected = true;
    }
    if (!connected) {
        if (!rem.empty() && rem.size() >= 4 && rem[0] == '\\' && rem[1] == '\\')
            connected = true;
        else
            return wnet_ret(WN_NOT_CONNECTED_);
    }

    info->dwFlags       = WNCON_FORNETCARD_ | WNCON_DYNAMIC_;
    info->dwSpeed       = 10000000u; /* 1 Gbps in 100-bps units */
    info->dwDelay       = 1u;        /* 1 ms */
    info->dwOptDataSize = 65536u;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_MultinetGetConnectionPerformanceW(NETRESOURCEW_ *res, NETCONNECTINFOSTRUCT_ *info)
{
    if (!res || !tt_mem_readable(res, sizeof(NETRESOURCEW_))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string loc, rem;
    if (!read_guest_wstr(res->lpLocalName, loc) || !read_guest_wstr(res->lpRemoteName, rem))
        return wnet_ret(WN_BAD_POINTER_);
    return conn_perf_core(loc, rem, info);
}

static WINAPI DWORD tt_MultinetGetConnectionPerformanceA(NETRESOURCEA_ *res, NETCONNECTINFOSTRUCT_ *info)
{
    if (!res || !tt_mem_readable(res, sizeof(NETRESOURCEA_))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string loc, rem;
    if (!read_guest_astr_as_u16(res->lpLocalName, loc) || !read_guest_astr_as_u16(res->lpRemoteName, rem))
        return wnet_ret(WN_BAD_POINTER_);
    return conn_perf_core(loc, rem, info);
}

static WINAPI DWORD tt_MultinetGetErrorTextW(LPWSTR errBuf, LPDWORD bufSize, DWORD flags, DWORD reserved)
{
    (void)flags; (void)reserved;
    if (!errBuf && !bufSize) return WN_NO_ERROR_;
    if (!bufSize) return wnet_ret(WN_BAD_POINTER_);
    return write_out_wstr(u"", errBuf, bufSize);
}

static WINAPI DWORD tt_MultinetGetErrorTextA(LPSTR errBuf, LPDWORD bufSize, DWORD flags, DWORD reserved)
{
    (void)flags; (void)reserved;
    if (!errBuf && !bufSize) return WN_NO_ERROR_;
    if (!bufSize) return wnet_ret(WN_BAD_POINTER_);
    return write_out_astr(u"", errBuf, bufSize);
}

/* ============================================================================
 * 7. NPS (Network Provider Services), Password Cache & WNet Auth APIs
 * ============================================================================ */

static constexpr ULONG_PTR NPS_DEFAULT_PROVIDER_HANDLE_ = 0x4D505001u;
static const char g_nps_provider_name_a[] = "Microsoft Windows Network";
static const char g_nps_section_name_a[]  = "LanmanWorkstation";

struct AUTHDLGSTRUCTA_ {
    DWORD cbStructure;
    HWND  hwndOwner;
    LPSTR lpResource;
    LPSTR lpUsername;
    DWORD cbUsername;
    LPSTR lpPassword;
    DWORD cbPassword;
    LPSTR lpOrgUnit;
    DWORD cbOrgUnit;
    LPSTR lpOUTitle;
    LPSTR lpExplainText;
    LPSTR lpDefaultUserName;
    DWORD dwFlags;
};

struct CHANGEPWDINFOA_ {
    LPSTR lpUsername;
    LPSTR lpPassword;
    DWORD cbPassword;
};

struct CHANGEPWDINFOW_ {
    LPWSTR lpUsername;
    LPWSTR lpPassword;
    DWORD  cbPassword;
};

static std::string mpr_ascii_upper(const std::string &s)
{
    std::string out = s;
    for (char &c : out) if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
    return out;
}

static bool read_guest_astr_raw(LPCSTR p, std::string &out) { return tt_peek_guest_astr(p, out, true); }

static WINAPI DWORD tt_NPSAuthenticationDialogA(AUTHDLGSTRUCTA_ *dlg)
{
    if (!dlg || !tt_mem_readable(dlg, sizeof(AUTHDLGSTRUCTA_))) return wnet_ret(WN_BAD_POINTER_);
    if (dlg->cbStructure < sizeof(AUTHDLGSTRUCTA_)) return wnet_ret(WN_BAD_POINTER_);
    /* Headless runtime: no interactive proxy auth modal -> cancel cleanly */
    return wnet_ret(WN_CANCEL_);
}

static WINAPI DWORD tt_NPSGetProviderHandleA(ULONG_PTR *phProvider)
{
    if (!phProvider || !tt_mem_writable(phProvider, sizeof(*phProvider))) return wnet_ret(WN_BAD_POINTER_);
    *phProvider = NPS_DEFAULT_PROVIDER_HANDLE_;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_NPSGetProviderNameA(ULONG_PTR hProvider, LPCSTR *lpszProviderName)
{
    if (!lpszProviderName || !tt_mem_writable(lpszProviderName, sizeof(*lpszProviderName)))
        return wnet_ret(WN_BAD_POINTER_);
    if (hProvider != NPS_DEFAULT_PROVIDER_HANDLE_) {
        *lpszProviderName = nullptr;
        return wnet_ret(WN_BAD_HANDLE_);
    }
    *lpszProviderName = g_nps_provider_name_a;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_NPSGetSectionNameA(ULONG_PTR hProvider, LPCSTR *lpszSectionName)
{
    if (!lpszSectionName || !tt_mem_writable(lpszSectionName, sizeof(*lpszSectionName)))
        return wnet_ret(WN_BAD_POINTER_);
    if (hProvider != NPS_DEFAULT_PROVIDER_HANDLE_) {
        *lpszSectionName = nullptr;
        return wnet_ret(WN_BAD_HANDLE_);
    }
    *lpszSectionName = g_nps_section_name_a;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_NPSSetExtendedErrorA(DWORD netSpecificError, LPSTR lpExtendedErrorText)
{
    std::u16string text;
    if (lpExtendedErrorText && !read_guest_astr_as_u16(lpExtendedErrorText, text))
        return wnet_ret(WN_BAD_POINTER_);
    g_tl_ext_error.code = netSpecificError;
    g_tl_ext_error.text = std::move(text);
    g_tl_ext_error.provider = u"Microsoft Windows Network";
    return WN_NO_ERROR_;
}

static WINAPI void tt_NPSSetCustomTextA(LPSTR lpCustomErrorText)
{
    std::string text;
    if (lpCustomErrorText && !read_guest_astr_raw(lpCustomErrorText, text)) return;
    g_tl_nps_custom_text = std::move(text);
}

static WINAPI DWORD tt_NPSCopyStringA(LPCSTR lpString, void *lpBuffer, LPDWORD lpdwBufferSize)
{
    if (!lpdwBufferSize || !tt_mem_writable(lpdwBufferSize, sizeof(*lpdwBufferSize)))
        return wnet_ret(WN_BAD_POINTER_);
    if (!lpString) return wnet_ret(WN_BAD_POINTER_);
    std::string s;
    if (!read_guest_astr_raw(lpString, s)) return wnet_ret(WN_BAD_POINTER_);
    DWORD need = (DWORD)(s.size() + 1);
    if (!lpBuffer || *lpdwBufferSize < need) {
        *lpdwBufferSize = need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!tt_mem_writable(lpBuffer, need)) return wnet_ret(WN_BAD_POINTER_);
    memcpy(lpBuffer, s.c_str(), need);
    *lpdwBufferSize = need;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_NPSDeviceGetNumberA(LPSTR lpLocalName, LPDWORD lpdwNumber, LPDWORD lpdwType)
{
    if (!lpLocalName || !lpdwNumber || !lpdwType) return wnet_ret(WN_BAD_POINTER_);
    if (!tt_mem_writable(lpdwNumber, sizeof(*lpdwNumber)) || !tt_mem_writable(lpdwType, sizeof(*lpdwType)))
        return wnet_ret(WN_BAD_POINTER_);
    std::string s;
    if (!read_guest_astr_raw(lpLocalName, s)) return wnet_ret(WN_BAD_POINTER_);
    std::string u = mpr_ascii_upper(s);
    if (u.size() == 2 && u[0] >= 'A' && u[0] <= 'Z' && u[1] == ':') {
        *lpdwNumber = (DWORD)(u[0] - 'A');
        *lpdwType = RESOURCETYPE_DISK_;
        return WN_NO_ERROR_;
    }
    if ((u.size() == 4 || (u.size() == 5 && u[4] == ':')) &&
        u[0] == 'L' && u[1] == 'P' && u[2] == 'T' && u[3] >= '1' && u[3] <= '9') {
        *lpdwNumber = (DWORD)(u[3] - '1');
        *lpdwType = RESOURCETYPE_PRINT_;
        return WN_NO_ERROR_;
    }
    return wnet_ret(WN_BAD_LOCALNAME_);
}

static WINAPI DWORD tt_NPSDeviceGetStringA(DWORD dwNumber, DWORD dwType, LPSTR lpLocalName, LPDWORD lpdwBufferSize)
{
    if (!lpdwBufferSize || !tt_mem_writable(lpdwBufferSize, sizeof(*lpdwBufferSize)))
        return wnet_ret(WN_BAD_POINTER_);
    char buf[16] = {};
    if (dwType == RESOURCETYPE_DISK_) {
        if (dwNumber >= 26) return wnet_ret(WN_BAD_VALUE_);
        buf[0] = (char)('A' + dwNumber);
        buf[1] = ':';
        buf[2] = '\0';
    } else if (dwType == RESOURCETYPE_PRINT_) {
        if (dwNumber >= 9) return wnet_ret(WN_BAD_VALUE_);
        buf[0] = 'L'; buf[1] = 'P'; buf[2] = 'T';
        buf[3] = (char)('1' + dwNumber);
        buf[4] = ':'; buf[5] = '\0';
    } else {
        return wnet_ret(WN_BAD_VALUE_);
    }
    DWORD need = (DWORD)(strlen(buf) + 1);
    if (!lpLocalName || *lpdwBufferSize < need) {
        *lpdwBufferSize = need;
        return wnet_ret(WN_MORE_DATA_);
    }
    if (!tt_mem_writable(lpLocalName, need)) return wnet_ret(WN_BAD_POINTER_);
    memcpy(lpLocalName, buf, need);
    *lpdwBufferSize = need;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_NPSNotifyRegisterA(DWORD notifyType, void *pfNotifyCallBack)
{
    if (!pfNotifyCallBack) return wnet_ret(WN_BAD_POINTER_);
    if (notifyType > 3) return wnet_ret(WN_BAD_VALUE_);
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.nps_notifies.find(pfNotifyCallBack);
    if (it != st.nps_notifies.end()) it->second = notifyType;
    else {
        if (!tt::try_hash_insert_probe(st.nps_notifies)) return wnet_ret(WN_OUT_OF_MEMORY_);
        st.nps_notifies.emplace(pfNotifyCallBack, notifyType);
    }
    return WN_NO_ERROR_;
}

static WINAPI void *tt_NPSNotifyGetContextA(void *pfNotifyCallBack)
{
    if (!pfNotifyCallBack) return nullptr;
    auto &st = mpr_state();
    tt::ScopedLock lk(st.mu);
    auto it = st.nps_notifies.find(pfNotifyCallBack);
    return it != st.nps_notifies.end() ? (void *)(uintptr_t)(it->second + 1u) : nullptr;
}

static std::string pwd_status_key(const std::u16string &prov, DWORD idx)
{
    std::string u;
    u.reserve(prov.size() + 16);
    for (char16_t ch : prov) {
        char c = (ch < 128) ? (char)ch : '?';
        if (c >= 'a' && c <= 'z') c = (char)(c - 'a' + 'A');
        u.push_back(c);
    }
    char tail[24];
    snprintf(tail, sizeof(tail), ":%u", (unsigned)idx);
    u += tail;
    return u;
}

static WINAPI DWORD tt_PwdGetPasswordStatusW(LPCWSTR lpProvider, DWORD dwIndex, LPDWORD status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov;
    if (!read_guest_wstr(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    std::string key = pwd_status_key(prov, dwIndex);
    DWORD val = 0;
    {
        auto &st = mpr_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.pwd_status.find(key);
        val = (it != st.pwd_status.end()) ? it->second : 0u;
    }
    return tt_poke(status, val) ? WN_NO_ERROR_ : wnet_ret(WN_BAD_POINTER_);
}

static WINAPI DWORD tt_PwdGetPasswordStatusA(LPCSTR lpProvider, DWORD dwIndex, LPDWORD status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov;
    if (!read_guest_astr_as_u16(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    std::string key = pwd_status_key(prov, dwIndex);
    DWORD val = 0;
    {
        auto &st = mpr_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.pwd_status.find(key);
        val = (it != st.pwd_status.end()) ? it->second : 0u;
    }
    return tt_poke(status, val) ? WN_NO_ERROR_ : wnet_ret(WN_BAD_POINTER_);
}

static WINAPI DWORD tt_PwdSetPasswordStatusW(LPCWSTR lpProvider, DWORD dwIndex, DWORD status)
{
    std::u16string prov;
    if (!read_guest_wstr(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    std::string key = pwd_status_key(prov, dwIndex);
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.pwd_status.find(key);
    if (it != st.pwd_status.end()) it->second = status;
    else {
        if (!tt::try_hash_insert_probe(st.pwd_status)) return wnet_ret(WN_OUT_OF_MEMORY_);
        st.pwd_status.emplace(std::move(key), status);
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_PwdSetPasswordStatusA(LPCSTR lpProvider, DWORD dwIndex, DWORD status)
{
    std::u16string prov;
    if (!read_guest_astr_as_u16(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    std::string key = pwd_status_key(prov, dwIndex);
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.pwd_status.find(key);
    if (it != st.pwd_status.end()) it->second = status;
    else {
        if (!tt::try_hash_insert_probe(st.pwd_status)) return wnet_ret(WN_OUT_OF_MEMORY_);
        st.pwd_status.emplace(std::move(key), status);
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_PwdChangePasswordW(LPCWSTR lpProvider, HWND hWnd, DWORD flags, CHANGEPWDINFOW_ *info)
{
    (void)hWnd; (void)flags;
    std::u16string prov;
    if (!read_guest_wstr(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    if (info && !tt_mem_readable(info, sizeof(*info))) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_CANCEL_);
}

static WINAPI DWORD tt_PwdChangePasswordA(LPCSTR lpProvider, HWND hWnd, DWORD flags, CHANGEPWDINFOA_ *info)
{
    (void)hWnd; (void)flags;
    std::u16string prov;
    if (!read_guest_astr_as_u16(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    if (info && !tt_mem_readable(info, sizeof(*info))) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_CANCEL_);
}

static DWORD pw_cache_key(const char *res, WORD cbRes, BYTE nType, std::string &k)
{
    k.clear();
    if (!tt::try_str_reset_resize(k, (size_t)2 + cbRes)) return WN_OUT_OF_MEMORY_;
    k[0] = (char)nType;
    k[1] = ':';
    if (cbRes && (!res || !tt_peek_copy(&k[2], res, cbRes))) { k.clear(); return WN_BAD_POINTER_; }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetCachePassword(LPSTR pbResource, WORD cbResource, LPSTR pbPassword,
                                         WORD cbPassword, BYTE nType, WORD fnFlags)
{
    (void)fnFlags;
    if (cbResource && (!pbResource || !tt_mem_readable(pbResource, cbResource)))
        return wnet_ret(WN_BAD_POINTER_);
    if (cbPassword && (!pbPassword || !tt_mem_readable(pbPassword, cbPassword)))
        return wnet_ret(WN_BAD_POINTER_);
    if (cbResource == 0) return wnet_ret(WN_BAD_VALUE_);
    std::string key;
    if (DWORD ke = pw_cache_key(pbResource, cbResource, nType, key)) return wnet_ret(ke);
    std::vector<uint8_t> val;
    if (cbPassword) {
        if (!tt::try_vec_grow(val, cbPassword)) return wnet_ret(WN_OUT_OF_MEMORY_);
        val.resize(cbPassword);
        if (!tt_peek_copy(val.data(), pbPassword, cbPassword)) {
            explicit_bzero(val.data(), val.size());
            return wnet_ret(WN_BAD_POINTER_);
        }
    }
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.pw_cache.find(key);
    if (it != st.pw_cache.end()) {
        if (!it->second.empty()) explicit_bzero(it->second.data(), it->second.size());
        it->second = std::move(val);
    } else {
        if (!tt::try_hash_insert_probe(st.pw_cache)) {
            lk.unlock();
            if (!val.empty()) explicit_bzero(val.data(), val.size());
            return wnet_ret(WN_OUT_OF_MEMORY_);
        }
        st.pw_cache.emplace(std::move(key), std::move(val));
    }
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetLogonW(LPCWSTR lpProvider, HWND hwndOwner)
{
    (void)hwndOwner;
    std::u16string prov;
    if (!read_guest_wstr(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    if (!prov.empty() && !ieq_u16(prov, u"Microsoft Windows Network") && !ieq_u16(prov, u"Web Client Network"))
        return wnet_ret(WN_BAD_PROVIDER_);
    return wnet_ret(WN_NO_NETWORK_);
}

static WINAPI DWORD tt_WNetLogonA(LPCSTR lpProvider, HWND hwndOwner)
{
    (void)hwndOwner;
    std::u16string prov;
    if (!read_guest_astr_as_u16(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    if (!prov.empty() && !ieq_u16(prov, u"Microsoft Windows Network") && !ieq_u16(prov, u"Web Client Network"))
        return wnet_ret(WN_BAD_PROVIDER_);
    return wnet_ret(WN_NO_NETWORK_);
}

static WINAPI DWORD tt_WNetLogoffW(LPCWSTR lpProvider, HWND hwndOwner)
{
    (void)hwndOwner;
    std::u16string prov;
    if (!read_guest_wstr(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    if (!prov.empty() && !ieq_u16(prov, u"Microsoft Windows Network") && !ieq_u16(prov, u"Web Client Network"))
        return wnet_ret(WN_BAD_PROVIDER_);
    return wnet_ret(WN_NO_NETWORK_);
}

static WINAPI DWORD tt_WNetLogoffA(LPCSTR lpProvider, HWND hwndOwner)
{
    (void)hwndOwner;
    std::u16string prov;
    if (!read_guest_astr_as_u16(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    if (!prov.empty() && !ieq_u16(prov, u"Microsoft Windows Network") && !ieq_u16(prov, u"Web Client Network"))
        return wnet_ret(WN_BAD_PROVIDER_);
    return wnet_ret(WN_NO_NETWORK_);
}

static WINAPI DWORD tt_WNetVerifyPasswordW(LPCWSTR lpszPassword, BOOL *pfMatch)
{
    if (!pfMatch || !tt_mem_writable(pfMatch, sizeof(*pfMatch))) return wnet_ret(WN_BAD_POINTER_);
    *pfMatch = FALSE;
    std::u16string pw;
    if (!read_guest_wstr(lpszPassword, pw)) return wnet_ret(WN_BAD_POINTER_);
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size() * sizeof(char16_t));
    return wnet_ret(WN_NO_NETWORK_);
}

static WINAPI DWORD tt_WNetVerifyPasswordA(LPCSTR lpszPassword, BOOL *pfMatch)
{
    if (!pfMatch || !tt_mem_writable(pfMatch, sizeof(*pfMatch))) return wnet_ret(WN_BAD_POINTER_);
    *pfMatch = FALSE;
    std::string pw;
    if (!read_guest_astr_raw(lpszPassword, pw)) return wnet_ret(WN_BAD_POINTER_);
    if (!pw.empty()) explicit_bzero(&pw[0], pw.size());
    return wnet_ret(WN_NO_NETWORK_);
}

struct PASSWORD_CACHE_ENTRY_ {
    WORD cbEntry;
    WORD cbResource;
    WORD cbPassword;
    BYTE iEntry;
    BYTE nType;
    BYTE abResource[1];
};

static WINAPI DWORD tt_WNetGetCachedPassword(LPSTR pbResource, WORD cbResource, LPSTR pbPassword,
                                             WORD *pcbPassword, BYTE nType)
{
    if (!pcbPassword || !tt_mem_writable(pcbPassword, sizeof(WORD))) return wnet_ret(WN_BAD_POINTER_);
    if (cbResource == 0) return wnet_ret(WN_BAD_VALUE_);
    if (!pbResource || !tt_mem_readable(pbResource, cbResource)) return wnet_ret(WN_BAD_POINTER_);
    WORD cap = 0;
    if (!tt_peek_copy(&cap, pcbPassword, sizeof(cap))) return wnet_ret(WN_BAD_POINTER_);
    if (cap > 0 && (!pbPassword || !tt_mem_writable(pbPassword, cap))) return wnet_ret(WN_BAD_POINTER_);

    std::string key;
    if (DWORD ke = pw_cache_key(pbResource, cbResource, nType, key)) return wnet_ret(ke);
    std::vector<uint8_t> val;
    bool found = false;
    {
        auto &st = mpr_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.pw_cache.find(key);
        if (it != st.pw_cache.end()) {
            if (!tt::try_vec_grow(val, it->second.size())) return wnet_ret(WN_OUT_OF_MEMORY_);
            val.assign(it->second.begin(), it->second.end());
            found = true;
        }
    }
    if (!found) return wnet_ret(WN_NOT_CONNECTED_);
    WORD vsz = (WORD)val.size();
    if (val.size() > cap) {
        if (!val.empty()) explicit_bzero(val.data(), val.size());
        if (!tt_poke_copy(pcbPassword, &vsz, sizeof(vsz))) return wnet_ret(WN_BAD_POINTER_);
        return wnet_ret(WN_MORE_DATA_);
    }
    bool ok = true;
    if (!val.empty()) {
        ok = tt_poke_copy(pbPassword, val.data(), val.size());
        explicit_bzero(val.data(), val.size());
    }
    if (!ok || !tt_poke_copy(pcbPassword, &vsz, sizeof(vsz))) return wnet_ret(WN_BAD_POINTER_);
    return WN_NO_ERROR_;
}

static WINAPI UINT tt_WNetRemoveCachedPassword(LPSTR pbResource, WORD cbResource, BYTE nType)
{
    if (cbResource == 0) return wnet_ret(WN_BAD_VALUE_);
    if (!pbResource || !tt_mem_readable(pbResource, cbResource)) return wnet_ret(WN_BAD_POINTER_);
    std::string key;
    if (DWORD ke = pw_cache_key(pbResource, cbResource, nType, key)) return wnet_ret(ke);
    auto &st = mpr_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.pw_cache.find(key);
    if (it == st.pw_cache.end()) return wnet_ret(WN_NOT_CONNECTED_);
    if (!it->second.empty()) explicit_bzero(it->second.data(), it->second.size());
    st.pw_cache.erase(it);
    return WN_NO_ERROR_;
}

using ENUMPASSWORDPROC_ = BOOL (WINAPI *)(PASSWORD_CACHE_ENTRY_ *, DWORD);

static WINAPI UINT tt_WNetEnumCachedPasswords(LPSTR pbPrefix, WORD cbPrefix, BYTE nType,
                                              ENUMPASSWORDPROC_ enumPasswordProc, DWORD param)
{
    if (!enumPasswordProc || !tt_code_callable((const void *)enumPasswordProc))
        return wnet_ret(WN_BAD_POINTER_);
    if (cbPrefix > 0 && (!pbPrefix || !tt_mem_readable(pbPrefix, cbPrefix))) return wnet_ret(WN_BAD_POINTER_);

    struct SnapEntry {
        std::string res;
        std::vector<uint8_t> pw;
        BYTE type;
    };
    struct EnumPwState {
        std::vector<SnapEntry> snap;
        void *pce = nullptr;
        size_t pce_sz = 0;
        ~EnumPwState() {
            if (pce) {
                explicit_bzero(pce, pce_sz);
                tt_heap_free(pce);
            }
            for (auto &e : snap) {
                if (!e.pw.empty()) explicit_bzero(e.pw.data(), e.pw.size());
                if (!e.res.empty()) explicit_bzero(&e.res[0], e.res.size());
            }
        }
    };
    EnumPwState *state = new (std::nothrow) EnumPwState();
    if (!state) return wnet_ret(WN_OUT_OF_MEMORY_);
    bool snap_oom = false;
    {
        std::string prefix;
        if (cbPrefix > 0) {
            if (!tt::try_str_reset_resize(prefix, cbPrefix)) {
                delete state;
                return wnet_ret(WN_OUT_OF_MEMORY_);
            }
            if (!tt_peek_copy(&prefix[0], pbPrefix, cbPrefix)) {
                delete state;
                return wnet_ret(WN_BAD_POINTER_);
            }
        }
        auto &st = mpr_state();
        tt::SysvScopedLock lk(st.mu);
        for (const auto &kv : st.pw_cache) {
            if (kv.first.size() < 2 || kv.first[1] != ':') continue;
            BYTE etype = (BYTE)kv.first[0];
            if (nType != 0xFFu && etype != nType) continue;
            size_t rlen = kv.first.size() - 2u;
            if (cbPrefix > 0 && (rlen < cbPrefix || memcmp(kv.first.data() + 2, prefix.data(), cbPrefix) != 0))
                continue;
            std::string res;
            std::vector<uint8_t> pw;
            if (!tt::try_str_reserve(res, rlen) ||
                !tt::try_vec_grow(pw, kv.second.size()) ||
                !tt::try_vec_grow(state->snap, state->snap.size() + 1u)) {
                snap_oom = true;
                break;
            }
            res.assign(kv.first, 2, rlen);
            pw.assign(kv.second.begin(), kv.second.end());
            state->snap.push_back(SnapEntry{ std::move(res), std::move(pw), etype });
        }
    }
    if (snap_oom) { delete state; return wnet_ret(WN_OUT_OF_MEMORY_); }

    tt::UnwindUndo undo(state, [](void *p) { delete static_cast<EnumPwState *>(p); }, false);
    BYTE idx = 0;
    for (auto &e : state->snap) {
        size_t total = offsetof(PASSWORD_CACHE_ENTRY_, abResource) + e.res.size() + e.pw.size();
        if (total > 0xFFFFu) continue;
        void *mem = tt_heap_alloc(total, true);
        if (!mem) break;
        state->pce = mem;
        state->pce_sz = total;
        auto *pce = (PASSWORD_CACHE_ENTRY_ *)mem;
        pce->cbEntry = (WORD)total;
        pce->cbResource = (WORD)e.res.size();
        pce->cbPassword = (WORD)e.pw.size();
        pce->iEntry = idx++;
        pce->nType = e.type;
        if (!e.res.empty()) memcpy(pce->abResource, e.res.data(), e.res.size());
        if (!e.pw.empty()) memcpy(pce->abResource + e.res.size(), e.pw.data(), e.pw.size());
        BOOL cont;
        { tt::AppCall app; cont = enumPasswordProc(pce, param); }
        state->pce = nullptr;
        state->pce_sz = 0;
        explicit_bzero(mem, total);
        tt_heap_free(mem);
        if (!e.pw.empty()) { explicit_bzero(e.pw.data(), e.pw.size()); e.pw.clear(); }
        if (!cont) break;
    }
    undo.end();
    delete state;
    return WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetFormatNetworkNameW(LPCWSTR lpProvider, LPCWSTR lpRemoteName, LPWSTR lpFormattedName,
                                              DWORD *lpnLength, DWORD dwFlags, DWORD dwAveCharPerLine)
{
    (void)dwFlags; (void)dwAveCharPerLine;
    if (!lpProvider || !lpRemoteName || !lpnLength) return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov, remote;
    if (!read_guest_wstr(lpProvider, prov) || !read_guest_wstr(lpRemoteName, remote))
        return wnet_ret(WN_BAD_POINTER_);
    if (prov.empty() || remote.empty()) return wnet_ret(WN_BAD_VALUE_);
    return write_out_wstr(remote, lpFormattedName, lpnLength);
}

static WINAPI DWORD tt_WNetFormatNetworkNameA(LPCSTR lpProvider, LPCSTR lpRemoteName, LPSTR lpFormattedName,
                                              DWORD *lpnLength, DWORD dwFlags, DWORD dwAveCharPerLine)
{
    (void)dwFlags; (void)dwAveCharPerLine;
    if (!lpProvider || !lpRemoteName || !lpnLength) return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov, remote;
    if (!read_guest_astr_as_u16(lpProvider, prov) || !read_guest_astr_as_u16(lpRemoteName, remote))
        return wnet_ret(WN_BAD_POINTER_);
    if (prov.empty() || remote.empty()) return wnet_ret(WN_BAD_VALUE_);
    return write_out_astr(remote, lpFormattedName, lpnLength);
}

static WINAPI DWORD tt_WNetGetHomeDirectoryW(LPCWSTR lpProviderName, LPWSTR lpDirectory, DWORD *lpBufferSize)
{
    if (!lpBufferSize || !tt_mem_writable(lpBufferSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (lpDirectory && *lpBufferSize > 0) {
        size_t bytes = 0;
        if (!tt::checked_mul((size_t)*lpBufferSize, sizeof(WCHAR), &bytes) || !tt_mem_writable(lpDirectory, bytes))
            return wnet_ret(WN_BAD_POINTER_);
    }
    std::u16string prov;
    if (!read_guest_wstr(lpProviderName, prov)) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NO_NETWORK_);
}

static WINAPI DWORD tt_WNetGetHomeDirectoryA(LPCSTR lpProviderName, LPSTR lpDirectory, DWORD *lpBufferSize)
{
    if (!lpBufferSize || !tt_mem_writable(lpBufferSize, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (lpDirectory && *lpBufferSize > 0 && !tt_mem_writable(lpDirectory, *lpBufferSize))
        return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov;
    if (!read_guest_astr_as_u16(lpProviderName, prov)) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NO_NETWORK_);
}

static WINAPI DWORD tt_WNetRestoreConnection(HWND hwndParent, LPCWSTR lpDevice)
{
    return tt_WNetRestoreConnectionW(hwndParent, lpDevice);
}

static WINAPI DWORD tt_WNetGetDirectoryTypeA(LPSTR lpName, DWORD *lpType, BOOL bFlushCache)
{
    (void)bFlushCache;
    if (!lpName || !lpType || !tt_mem_writable(lpType, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string name;
    if (!read_guest_astr_as_u16(lpName, name)) return wnet_ret(WN_BAD_POINTER_);
    *lpType = 0; /* WNDT_NORMAL */
    return WN_NO_ERROR_;
}

static DWORD mpr_save_conn_reg(HANDLE parent_key, const std::u16string &provider_name, DWORD provider_type,
                               const std::u16string &user_name, const std::u16string &local_name,
                               const std::u16string &remote_name, DWORD conn_type,
                               DWORD provider_flags, DWORD defer_flags)
{
    if (local_name.empty() || remote_name.empty()) return wnet_ret(WN_BAD_VALUE_);
    std::u16string sub = local_name;
    if (sub.size() == 2 && sub[1] == u':') sub.pop_back();
    if (sub.empty()) return wnet_ret(WN_BAD_VALUE_);

    using reg_create_w_t = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, WCHAR *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    using reg_set_w_t    = LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, const BYTE *, DWORD);
    using reg_close_t    = LONG (WINAPI *)(HANDLE);
    auto rcreate = (reg_create_w_t)MPR_BUILTIN("advapi32", "RegCreateKeyExW");
    auto rset    = (reg_set_w_t)MPR_BUILTIN("advapi32", "RegSetValueExW");
    auto rclose  = (reg_close_t)MPR_BUILTIN("advapi32", "RegCloseKey");
    if (!rcreate || !rset || !rclose) return wnet_ret(WN_NOT_SUPPORTED_);

    HANDLE base = parent_key;
    bool owned_base = false;
    if (!base) {
        static const char16_t kNetRoot[] = u"Network";
        LONG r = rcreate((HANDLE)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */,
                         (const WCHAR *)kNetRoot, 0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &base, nullptr);
        if (r != 0 || !base) return wnet_ret((DWORD)r);
        owned_base = true;
    }

    HANDLE hSub = nullptr;
    LONG rc = rcreate(base, (const WCHAR *)sub.c_str(), 0, nullptr, 0, 0x20006u /* KEY_WRITE */, nullptr, &hSub, nullptr);
    if (owned_base) rclose(base);
    if (rc != 0 || !hSub) return wnet_ret((DWORD)rc);

    auto put_sz = [&](const char16_t *name, const std::u16string &val) -> LONG {
        return rset(hSub, (const WCHAR *)name, 0, 1u /* REG_SZ */,
                    (const BYTE *)val.c_str(), (DWORD)((val.size() + 1) * sizeof(WCHAR)));
    };
    auto put_dw = [&](const char16_t *name, DWORD val) -> LONG {
        return rset(hSub, (const WCHAR *)name, 0, 4u /* REG_DWORD */, (const BYTE *)&val, sizeof(val));
    };

    std::u16string prov = provider_name.empty() ? std::u16string(default_provider_u16()) : provider_name;
    DWORD ptype = provider_type ? provider_type : WNNC_NET_LANMAN_;
    DWORD ctype = conn_type ? conn_type : RESOURCETYPE_DISK_;

    LONG e = put_sz(u"RemotePath", remote_name);
    if (!e) e = put_sz(u"UserName", user_name);
    if (!e) e = put_sz(u"ProviderName", prov);
    if (!e) e = put_dw(u"ProviderType", ptype);
    if (!e) e = put_dw(u"ConnectionType", ctype);
    if (!e) e = put_dw(u"ProviderFlags", provider_flags);
    if (!e) e = put_dw(u"DeferFlags", defer_flags);
    rclose(hSub);
    return e ? wnet_ret((DWORD)e) : WN_NO_ERROR_;
}

static WINAPI DWORD tt_WNetGetPropertyTextA(DWORD iButton, DWORD nPropSel, LPSTR lpszName,
                                            LPSTR lpszButtonName, DWORD nButtonNameLen, DWORD nType)
{
    (void)iButton; (void)nPropSel; (void)lpszName; (void)lpszButtonName; (void)nButtonNameLen; (void)nType;
    return wnet_ret(WN_NOT_SUPPORTED_);
}

static WINAPI DWORD tt_WNetPropertyDialogA(HWND hwndParent, DWORD iButton, DWORD nPropSel, LPSTR lpszName, DWORD nType)
{
    (void)hwndParent; (void)iButton; (void)nPropSel; (void)lpszName; (void)nType;
    return wnet_ret(WN_NOT_SUPPORTED_);
}

static WINAPI DWORD tt_WNetFMXEditPerm(LPSTR lpDriveName, HWND hwndFMX, DWORD nDialogType)
{
    (void)hwndFMX; (void)nDialogType;
    if (!lpDriveName) return wnet_ret(WN_BAD_POINTER_);
    std::u16string drv;
    if (!read_guest_astr_as_u16(lpDriveName, drv)) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_SUPPORTED_);
}

static WINAPI DWORD tt_WNetFMXGetPermCaps(LPSTR lpDriveName)
{
    std::u16string drv;
    if (lpDriveName && !read_guest_astr_as_u16(lpDriveName, drv)) return 0;
    return 0;
}

static WINAPI DWORD tt_WNetFMXGetPermHelp(LPSTR lpDriveName, DWORD nDialogType, BOOL fDirectory,
                                          void *lpFileNameBuffer, DWORD *lpBufferSize, DWORD *lpdwHelpContext)
{
    (void)nDialogType; (void)fDirectory;
    if (!lpDriveName || !lpBufferSize || !tt_mem_writable(lpBufferSize, sizeof(DWORD)))
        return wnet_ret(WN_BAD_POINTER_);
    if (lpdwHelpContext && !tt_mem_writable(lpdwHelpContext, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    if (lpFileNameBuffer && *lpBufferSize > 0 && !tt_mem_writable(lpFileNameBuffer, *lpBufferSize))
        return wnet_ret(WN_BAD_POINTER_);
    std::u16string drv;
    if (!read_guest_astr_as_u16(lpDriveName, drv)) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_SUPPORTED_);
}

static WINAPI DWORD tt_WNetLogonNotify(LPCWSTR lpPrimaryAuthenticator, void *lpLogonId, LPCWSTR lpAuthentInfoType,
                                       void *lpAuthentInfo, LPCWSTR lpPreviousAuthentInfoType, void *lpPreviousAuthentInfo,
                                       LPWSTR lpStationName, void *StationHandle, LPWSTR *lpLogonScripts)
{
    (void)lpLogonId; (void)lpAuthentInfo; (void)lpPreviousAuthentInfo; (void)StationHandle;
    if (lpLogonScripts) {
        if (!tt_mem_writable(lpLogonScripts, sizeof(LPWSTR))) return wnet_ret(WN_BAD_POINTER_);
        *lpLogonScripts = nullptr;
    }
    std::u16string tmp;
    if (!read_guest_wstr(lpPrimaryAuthenticator, tmp) || !read_guest_wstr(lpAuthentInfoType, tmp) ||
        !read_guest_wstr(lpPreviousAuthentInfoType, tmp) || !read_guest_wstr(lpStationName, tmp))
        return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_SUPPORTED_);
}

static WINAPI DWORD tt_WNetPasswordChangeNotify(LPCWSTR lpAuthentInfoType, void *lpAuthentInfo,
                                                LPCWSTR lpPreviousAuthentInfoType, void *lpPreviousAuthentInfo,
                                                LPWSTR lpStationName, void *StationHandle, DWORD dwChangeInfo,
                                                void *lpReserved)
{
    (void)lpAuthentInfo; (void)lpPreviousAuthentInfo; (void)StationHandle; (void)dwChangeInfo; (void)lpReserved;
    std::u16string tmp;
    if (!read_guest_wstr(lpAuthentInfoType, tmp) || !read_guest_wstr(lpPreviousAuthentInfoType, tmp) ||
        !read_guest_wstr(lpStationName, tmp))
        return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_SUPPORTED_);
}

/* ================================================================== Win26100 MPR Extensions (31) */

static WINAPI DWORD tt_WNetAddConnection4W(HWND hwndOwner, NETRESOURCEW_ *lpNetResource, void *pAuthBuffer,
    DWORD cbAuthBuffer, DWORD dwFlags, BYTE *lpUseOptions, DWORD cbUseOptions)
{
    (void)pAuthBuffer; (void)cbAuthBuffer; (void)lpUseOptions; (void)cbUseOptions;
    return tt_WNetAddConnection3W(hwndOwner, lpNetResource, nullptr, nullptr, dwFlags);
}
static WINAPI DWORD tt_WNetAddConnection4A(HWND hwndOwner, NETRESOURCEA_ *lpNetResource, void *pAuthBuffer,
    DWORD cbAuthBuffer, DWORD dwFlags, BYTE *lpUseOptions, DWORD cbUseOptions)
{
    (void)pAuthBuffer; (void)cbAuthBuffer; (void)lpUseOptions; (void)cbUseOptions;
    return tt_WNetAddConnection3A(hwndOwner, lpNetResource, nullptr, nullptr, dwFlags);
}
static WINAPI DWORD tt_WNetUseConnection4W(HWND hwndOwner, NETRESOURCEW_ *lpNetResource, void *pAuthBuffer,
    DWORD cbAuthBuffer, DWORD dwFlags, BYTE *lpUseOptions, DWORD cbUseOptions,
    LPWSTR lpAccessName, LPDWORD lpBufferSize, LPDWORD lpResult)
{
    (void)pAuthBuffer; (void)cbAuthBuffer; (void)lpUseOptions; (void)cbUseOptions;
    return tt_WNetUseConnectionW(hwndOwner, lpNetResource, nullptr, nullptr, dwFlags, lpAccessName, lpBufferSize, lpResult);
}
static WINAPI DWORD tt_WNetUseConnection4A(HWND hwndOwner, NETRESOURCEA_ *lpNetResource, void *pAuthBuffer,
    DWORD cbAuthBuffer, DWORD dwFlags, BYTE *lpUseOptions, DWORD cbUseOptions,
    LPSTR lpAccessName, LPDWORD lpBufferSize, LPDWORD lpResult)
{
    (void)pAuthBuffer; (void)cbAuthBuffer; (void)lpUseOptions; (void)cbUseOptions;
    return tt_WNetUseConnectionA(hwndOwner, lpNetResource, nullptr, nullptr, dwFlags, lpAccessName, lpBufferSize, lpResult);
}
static WINAPI DWORD tt_WNetGetConnection2W(LPCWSTR lpLocalName, void *lpBuffer, LPDWORD lpnLength)
{
    if (!lpLocalName || !lpnLength || !tt_mem_writable(lpnLength, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_CONNECTED_);
}
static WINAPI DWORD tt_WNetGetConnection2A(LPCSTR lpLocalName, void *lpBuffer, LPDWORD lpnLength)
{
    if (!lpLocalName || !lpnLength || !tt_mem_writable(lpnLength, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_CONNECTED_);
}
static WINAPI DWORD tt_WNetGetConnection3W(LPCWSTR lpLocalName, LPCWSTR lpProviderName, DWORD dwInfoLevel, void *lpBuffer, LPDWORD lpnLength)
{
    (void)lpProviderName; (void)dwInfoLevel; (void)lpBuffer;
    if (!lpLocalName || !lpnLength || !tt_mem_writable(lpnLength, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_CONNECTED_);
}
static WINAPI DWORD tt_WNetGetConnection3A(LPCSTR lpLocalName, LPCSTR lpProviderName, DWORD dwInfoLevel, void *lpBuffer, LPDWORD lpnLength)
{
    (void)lpProviderName; (void)dwInfoLevel; (void)lpBuffer;
    if (!lpLocalName || !lpnLength || !tt_mem_writable(lpnLength, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    return wnet_ret(WN_NOT_CONNECTED_);
}
static WINAPI void tt_WNetSetLastErrorW(DWORD err, LPWSTR lpError, LPWSTR lpProviders)
{
    WNetExtError ex{};
    ex.code = err;
    if (lpError) read_guest_wstr(lpError, ex.text);
    if (lpProviders) read_guest_wstr(lpProviders, ex.provider);
    g_tl_ext_error = std::move(ex);
}
static WINAPI void tt_WNetSetLastErrorA(DWORD err, LPSTR lpError, LPSTR lpProviders)
{
    WNetExtError ex{};
    ex.code = err;
    if (lpError) {
        std::string s;
        if (read_guest_astr(lpError, s)) ex.text = tt_acp_to_u16(s);
    }
    if (lpProviders) {
        std::string s;
        if (read_guest_astr(lpProviders, s)) ex.provider = tt_acp_to_u16(s);
    }
    g_tl_ext_error = std::move(ex);
}
static DWORD provider_type_for_name(const std::u16string &prov, LPDWORD lpNetType)
{
    DWORD nt = 0;
    if (ieq_u16(prov, default_provider_u16())) nt = WNNC_NET_LANMAN_;
    else if (ieq_u16(prov, u"Web Client Network")) nt = WNNC_NET_DAV_;
    else if (ieq_u16(prov, u"Microsoft Terminal Services")) nt = WNNC_NET_TERMSRV_;
    if (!tt_poke(lpNetType, nt)) return wnet_ret(WN_BAD_POINTER_);
    return nt ? WN_NO_ERROR_ : wnet_ret(WN_NO_NETWORK_);
}
static WINAPI DWORD tt_WNetGetProviderTypeW(LPCWSTR lpProvider, LPDWORD lpNetType)
{
    if (!lpProvider || !lpNetType || !tt_mem_writable(lpNetType, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov;
    if (!read_guest_wstr(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    return provider_type_for_name(prov, lpNetType);
}
static WINAPI DWORD tt_WNetGetProviderTypeA(LPCSTR lpProvider, LPDWORD lpNetType)
{
    if (!lpProvider || !lpNetType || !tt_mem_writable(lpNetType, sizeof(DWORD))) return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov;
    if (!read_guest_astr_as_u16(lpProvider, prov)) return wnet_ret(WN_BAD_POINTER_);
    return provider_type_for_name(prov, lpNetType);
}
static WINAPI DWORD tt_WNetDirectoryNotifyW(HWND hwnd, LPWSTR lpDir, DWORD dwOper)
{
    (void)hwnd; (void)lpDir; (void)dwOper;
    return wnet_ret(WN_NOT_SUPPORTED_);
}
static WINAPI DWORD tt_WNetDirectoryNotifyA(HWND hwnd, LPSTR lpDir, DWORD dwOper)
{
    (void)hwnd; (void)lpDir; (void)dwOper;
    return wnet_ret(WN_NOT_SUPPORTED_);
}
static WINAPI DWORD tt_WNetGetDirectoryTypeW(LPWSTR lpName, int *lpType, BOOL bFlushCache)
{
    (void)bFlushCache;
    if (!lpName || !lpType || !tt_mem_writable(lpType, sizeof(int))) return wnet_ret(WN_BAD_POINTER_);
    *lpType = 0;
    return wnet_ret(WN_NOT_SUPPORTED_);
}
static WINAPI DWORD tt_WNetGetPropertyTextW(DWORD iButton, DWORD nPropSel, LPWSTR lpszName, LPWSTR lpszButtonName, DWORD nButtonNameLen, DWORD nType)
{
    (void)iButton; (void)nPropSel; (void)lpszName; (void)lpszButtonName; (void)nButtonNameLen; (void)nType;
    return wnet_ret(WN_NOT_SUPPORTED_);
}
static WINAPI DWORD tt_WNetPropertyDialogW(HWND hwndParent, DWORD iButton, DWORD nPropSel, LPWSTR lpszFileName, DWORD nType)
{
    (void)hwndParent; (void)iButton; (void)nPropSel; (void)lpszFileName; (void)nType;
    return wnet_ret(WN_NOT_SUPPORTED_);
}
static WINAPI DWORD tt_WNetConnectionDialog2(HWND hwnd, DWORD dwType, LPWSTR lpHelpFile, DWORD nHelpContext)
{
    (void)lpHelpFile; (void)nHelpContext;
    return tt_WNetConnectionDialog(hwnd, dwType);
}
static WINAPI DWORD tt_WNetDisconnectDialog2(HWND hwnd, DWORD dwType, LPWSTR lpHelpFile, DWORD nHelpContext)
{
    (void)lpHelpFile; (void)nHelpContext;
    return tt_WNetDisconnectDialog(hwnd, dwType);
}
static WINAPI DWORD tt_WNetRestoreAllConnectionsW(HWND hwndParent, HANDLE hToken)
{
    (void)hwndParent; (void)hToken;
    return WN_NO_ERROR_;
}
static WINAPI DWORD tt_WNetRestoreSingleConnectionW(HWND hwndParent, LPCWSTR lpDevice, BOOL fUseUI)
{
    (void)hwndParent; (void)fUseUI;
    if (!lpDevice) return wnet_ret(WN_BAD_POINTER_);
    return WN_NO_ERROR_;
}
static WINAPI void *tt_WNetGetSearchDialog(LPCWSTR lpProvider) { (void)lpProvider; return nullptr; }
static WINAPI BOOL tt_WNetSupportGlobalEnum(LPCWSTR lpProvider) { (void)lpProvider; return FALSE; }
static WINAPI DWORD tt_DoBroadcastSystemMessage(LPCWSTR, BOOL) { return WN_NO_ERROR_; }
static WINAPI DWORD tt_DoCommandLinePrompt(HWND, LPWSTR, DWORD, LPWSTR, DWORD) { return wnet_ret(WN_NOT_SUPPORTED_); }
static WINAPI DWORD tt_DoPasswordDialog(HWND, LPWSTR, LPWSTR, LPWSTR, DWORD, BOOL *, DWORD) { return wnet_ret(WN_CANCEL_); }
static WINAPI DWORD tt_DoProfileErrorDialog(HWND, LPCWSTR, LPCWSTR, LPCWSTR, BOOL, BOOL, BOOL *, BOOL *) { return WN_NO_ERROR_; }
static WINAPI DWORD tt_I_MprSaveConn(HANDLE hKey, LPCWSTR lpProviderName, DWORD dwProviderType,
                                     LPCWSTR lpUserName, LPCWSTR lpLocalName, LPCWSTR lpRemoteName,
                                     DWORD dwType, DWORD dwProviderFlags, DWORD dwDeferFlags)
{
    if (!lpLocalName || !lpRemoteName) return wnet_ret(WN_BAD_POINTER_);
    std::u16string prov, user, local, remote;
    if (lpProviderName && !read_guest_wstr(lpProviderName, prov)) return wnet_ret(WN_BAD_POINTER_);
    if (lpUserName && !read_guest_wstr(lpUserName, user)) return wnet_ret(WN_BAD_POINTER_);
    if (!read_guest_wstr(lpLocalName, local) || !read_guest_wstr(lpRemoteName, remote))
        return wnet_ret(WN_BAD_POINTER_);
    return mpr_save_conn_reg(hKey, prov, dwProviderType, user, local, remote, dwType, dwProviderFlags, dwDeferFlags);
}
static WINAPI DWORD tt_ShowReconnectDialog(HWND, void *) { return wnet_ret(WN_CANCEL_); }
static WINAPI void tt_ShowReconnectDialogEnd(void *) {}
static WINAPI DWORD tt_ShowReconnectDialogUI(void *, LPWSTR) { return wnet_ret(WN_CANCEL_); }

} // anonymous namespace

TT_EXPORTS("mpr", mpr_api,
    TT_X(WNetAddConnectionA),
    TT_X(WNetAddConnectionW),
    TT_X(WNetAddConnection2A),
    TT_X(WNetAddConnection2W),
    TT_X(WNetAddConnection3A),
    TT_X(WNetAddConnection3W),
    TT_X(WNetAddConnection4A),
    TT_X(WNetAddConnection4W),
    TT_X(WNetUseConnectionA),
    TT_X(WNetUseConnectionW),
    TT_X(WNetUseConnection4A),
    TT_X(WNetUseConnection4W),
    TT_X(WNetCancelConnectionA),
    TT_X(WNetCancelConnectionW),
    TT_X(WNetCancelConnection2A),
    TT_X(WNetCancelConnection2W),
    TT_X(WNetClearConnections),
    TT_X(WNetGetConnectionA),
    TT_X(WNetGetConnectionW),
    TT_X(WNetGetConnection2A),
    TT_X(WNetGetConnection2W),
    TT_X(WNetGetConnection3A),
    TT_X(WNetGetConnection3W),
    TT_X(WNetSetConnectionA),
    TT_X(WNetSetConnectionW),
    TT_X(WNetGetUniversalNameA),
    TT_X(WNetGetUniversalNameW),
    TT_X(WNetGetUserA),
    TT_X(WNetGetUserW),
    TT_X(WNetOpenEnumA),
    TT_X(WNetOpenEnumW),
    TT_X(WNetEnumResourceA),
    TT_X(WNetEnumResourceW),
    TT_X(WNetCloseEnum),
    TT_X(WNetGetResourceInformationA),
    TT_X(WNetGetResourceInformationW),
    TT_X(WNetGetResourceParentA),
    TT_X(WNetGetResourceParentW),
    TT_X(WNetGetNetworkInformationA),
    TT_X(WNetGetNetworkInformationW),
    TT_X(WNetGetProviderNameA),
    TT_X(WNetGetProviderNameW),
    TT_X(WNetGetProviderTypeA),
    TT_X(WNetGetProviderTypeW),
    TT_X(WNetGetLastErrorA),
    TT_X(WNetGetLastErrorW),
    TT_X(WNetSetLastErrorA),
    TT_X(WNetSetLastErrorW),
    TT_X(WNetRestoreConnectionA),
    TT_X(WNetRestoreConnectionW),
    TT_X(WNetRestoreAllConnectionsW),
    TT_X(WNetRestoreSingleConnectionW),
    TT_X(WNetConnectionDialog),
    TT_X(WNetConnectionDialog1A),
    TT_X(WNetConnectionDialog1W),
    TT_X(WNetConnectionDialog2),
    TT_X(WNetDisconnectDialog),
    TT_X(WNetDisconnectDialog1A),
    TT_X(WNetDisconnectDialog1W),
    TT_X(WNetDisconnectDialog2),
    TT_X(WNetDirectoryNotifyA),
    TT_X(WNetDirectoryNotifyW),
    TT_X(WNetGetDirectoryTypeW),
    TT_X(WNetGetPropertyTextW),
    TT_X(WNetPropertyDialogW),
    TT_X(WNetGetSearchDialog),
    TT_X(WNetSupportGlobalEnum),
    TT_X(DoBroadcastSystemMessage),
    TT_X(DoCommandLinePrompt),
    TT_X(DoPasswordDialog),
    TT_X(DoProfileErrorDialog),
    TT_X(I_MprSaveConn),
    TT_X(ShowReconnectDialog),
    TT_X(ShowReconnectDialogEnd),
    TT_X(ShowReconnectDialogUI),
    TT_X(MultinetGetConnectionPerformanceA),
    TT_X(MultinetGetConnectionPerformanceW),
    TT_X(MultinetGetErrorTextA),
    TT_X(MultinetGetErrorTextW),
    TT_X(NPSAuthenticationDialogA),
    TT_X(NPSCopyStringA),
    TT_X(NPSDeviceGetNumberA),
    TT_X(NPSDeviceGetStringA),
    TT_X(NPSGetProviderHandleA),
    TT_X(NPSGetProviderNameA),
    TT_X(NPSGetSectionNameA),
    TT_X(NPSNotifyGetContextA),
    TT_X(NPSNotifyRegisterA),
    TT_X(NPSSetCustomTextA),
    TT_X(NPSSetExtendedErrorA),
    TT_X(PwdChangePasswordA),
    TT_X(PwdChangePasswordW),
    TT_X(PwdGetPasswordStatusA),
    TT_X(PwdGetPasswordStatusW),
    TT_X(PwdSetPasswordStatusA),
    TT_X(PwdSetPasswordStatusW),
    TT_X(WNetCachePassword),
    TT_X(WNetEnumCachedPasswords),
    TT_X(WNetFMXEditPerm),
    TT_X(WNetFMXGetPermCaps),
    TT_X(WNetFMXGetPermHelp),
    TT_X(WNetFormatNetworkNameA),
    TT_X(WNetFormatNetworkNameW),
    TT_X(WNetGetCachedPassword),
    TT_X(WNetGetDirectoryTypeA),
    TT_X(WNetGetHomeDirectoryA),
    TT_X(WNetGetHomeDirectoryW),
    TT_X(WNetGetPropertyTextA),
    TT_X(WNetLogoffA),
    TT_X(WNetLogoffW),
    TT_X(WNetLogonA),
    TT_X(WNetLogonNotify),
    TT_X(WNetLogonW),
    TT_X(WNetPasswordChangeNotify),
    TT_X(WNetPropertyDialogA),
    TT_X(WNetRemoveCachedPassword),
    TT_X(WNetRestoreConnection),
    TT_X(WNetVerifyPasswordA),
    TT_X(WNetVerifyPasswordW)
)
