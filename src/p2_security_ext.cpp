/*
 * P2-4 Security & Directory Service Builtins:
 *   - authz.dll    : Authorization API (resource manager, client context from SID/token, DACL access check)
 *   - ntdsapi.dll  : Active Directory / SPN formatting (DsMakeSpn*, DsGetSpnA, DsClientMakeSpn*, DsCrackNames*, DsBind*, DsServerRegisterSpn*)
 *   - davclnt.dll  : WebDAV auth callback registration (DavRegisterAuthCallback, DavUnregisterAuthCallback)
 *   - scardsvr.dll : Smart Card Service entry point (CalaisMain)
 *   - kerberos.dll : LSA & User-mode security package dispatch tables (SpLsaModeInitialize, SpUserModeInitialize)
 *   - msv1_0.dll   : NTLM LSA & User-mode security package dispatch tables (SpLsaModeInitialize, SpUserModeInitialize)
 */
#include "titania.h"
#include "security_internal.h"
#include "util/builtin_api.h"
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guid.h"
#include "util/peek_len.h"
#include "util/plain_lock.h"
#include "util/random.h"
#include "util/retire_drain.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "util/unwind_undo.h"
#include "util/wipe.h"
#include "util/sysv_lock.h"
#include <arpa/inet.h>
#include <sys/statvfs.h>
#include <atomic>
#include <new>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {
using HRESULT = LONG;
TT_DEFINE_CACHED_API(sec_api)

/* ---- Shared string & memory helpers ---- */
static bool read_wstr_u16(const WCHAR *p, std::u16string &out, size_t max_chars = SIZE_MAX, bool *oom = nullptr)
{
    out.clear();
    if (!p) return true;
    tt_probe_str_status st = tt_peek_cstr_u16(p, out, max_chars, false);
    if (st == TT_PROBE_STR_OOM && oom) *oom = true;
    return st == TT_PROBE_STR_OK;
}

static bool read_astr_std(const char *p, std::string &out, size_t max_chars = SIZE_MAX, bool *oom = nullptr)
{
    out.clear();
    if (!p) return true;
    tt_probe_str_status st = tt_peek_cstr_u8(p, out, max_chars, false);
    if (st == TT_PROBE_STR_OOM && oom) *oom = true;
    return st == TT_PROBE_STR_OK;
}

/* ============================================================================
 * 1. authz.dll
 * ============================================================================ */

constexpr DWORD AUTHZ_RM_FLAG_VALID_MASK_   = 0x0000001Fu;
constexpr DWORD AUTHZ_SKIP_TOKEN_GROUPS_    = 0x00000002u;
constexpr DWORD AUTHZ_REQUIRE_S4U_LOGON_    = 0x00000004u;
constexpr DWORD AUTHZ_COMPUTE_PRIVILEGES_   = 0x00000008u;
constexpr DWORD AUTHZ_SID_VALID_FLAGS_      = 0x0000000Eu;

constexpr DWORD ACCESS_ALLOWED_ACE_TYPE_          = 0u;
constexpr DWORD ACCESS_DENIED_ACE_TYPE_           = 1u;
constexpr DWORD ACCESS_ALLOWED_CALLBACK_ACE_TYPE_ = 9u;
constexpr DWORD ACCESS_DENIED_CALLBACK_ACE_TYPE_  = 10u;
constexpr DWORD INHERIT_ONLY_ACE_                 = 0x08u;
constexpr DWORD MAXIMUM_ALLOWED_                  = 0x02000000u;
constexpr DWORD GENERIC_READ_MASK_                = 0x80000000u;
constexpr DWORD GENERIC_WRITE_MASK_               = 0x40000000u;
constexpr DWORD GENERIC_EXECUTE_MASK_             = 0x20000000u;
constexpr DWORD GENERIC_ALL_MASK_                 = 0x10000000u;
constexpr DWORD READ_CONTROL_MASK_                = 0x00020000u;
constexpr DWORD WRITE_DAC_MASK_                   = 0x00040000u;
constexpr DWORD SE_GROUP_ENABLED_                 = 0x00000004u;
constexpr DWORD SE_GROUP_USE_FOR_DENY_ONLY_       = 0x00000010u;

struct LUID_AUTHZ_ {
    DWORD LowPart;
    LONG  HighPart;
};
static_assert(sizeof(LUID_AUTHZ_) == 8);

struct SID_AND_ATTRIBUTES_A_ {
    void *Sid;
    DWORD Attributes;
};

struct ACE_HEADER_A_ {
    BYTE AceType;
    BYTE AceFlags;
    WORD AceSize;
};

struct ACCESS_ACE_A_ {
    ACE_HEADER_A_ Header;
    DWORD         Mask;
    DWORD         SidStart;
};

struct ACL_SIZE_INFO_A_ {
    DWORD AceCount;
    DWORD AclBytesInUse;
    DWORD AclBytesFree;
};

using PFN_AUTHZ_DYNAMIC_ACCESS_CHECK_   = BOOL (WINAPI *)(HANDLE, void *, void *, BOOL *);
using PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS_ = BOOL (WINAPI *)(HANDLE, void *, SID_AND_ATTRIBUTES_A_ **, DWORD *, SID_AND_ATTRIBUTES_A_ **, DWORD *);
using PFN_AUTHZ_FREE_DYNAMIC_GROUPS_    = void (WINAPI *)(SID_AND_ATTRIBUTES_A_ *);

struct AUTHZ_ACCESS_REQUEST_ {
    DWORD  DesiredAccess;
    void  *PrincipalSelfSid;
    void  *ObjectTypeList;
    DWORD  ObjectTypeListLength;
    void  *OptionalArguments;
};

struct AUTHZ_ACCESS_REPLY_ {
    DWORD  ResultListLength;
    DWORD *GrantedAccessMask;
    DWORD *SaclEvaluationResults;
    DWORD *Error;
};

struct AUTHZ_REGISTRATION_OBJECT_TYPE_NAME_OFFSET_ {
    WCHAR *szObjectTypeName;
    DWORD  dwOffset;
};

struct AUTHZ_SOURCE_SCHEMA_REGISTRATION_ {
    DWORD  dwFlags;
    WCHAR *szEventSourceName;
    WCHAR *szEventMessageFile;
    WCHAR *szEventSourceXmlSchemaFile;
    WCHAR *szEventAccessStringsFile;
    WCHAR *szExecutableImagePath;
    void  *pProviderGuid;
    DWORD  dwObjectTypeNameCount;
    AUTHZ_REGISTRATION_OBJECT_TYPE_NAME_OFFSET_ ObjectTypeNames[1];
};
#ifdef __x86_64__
static_assert(sizeof(AUTHZ_SOURCE_SCHEMA_REGISTRATION_) == 80, "AUTHZ_SOURCE_SCHEMA_REGISTRATION x64 size");
#else
static_assert(sizeof(AUTHZ_SOURCE_SCHEMA_REGISTRATION_) == 40, "AUTHZ_SOURCE_SCHEMA_REGISTRATION i386 size");
#endif

struct AuthzRM {
    DWORD flags = 0;
    PFN_AUTHZ_DYNAMIC_ACCESS_CHECK_   access_check_cb = nullptr;
    PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS_ compute_groups_cb = nullptr;
    PFN_AUTHZ_FREE_DYNAMIC_GROUPS_    free_groups_cb = nullptr;
    std::u16string name;
};

struct AuthzSidEntry {
    std::vector<BYTE> sid;
    DWORD attrs = SE_GROUP_ENABLED_;
};

struct AuthzClientCtx {
    HANDLE rm_handle = nullptr;
    PFN_AUTHZ_DYNAMIC_ACCESS_CHECK_ access_check_cb = nullptr;
    PFN_AUTHZ_FREE_DYNAMIC_GROUPS_  free_groups_cb = nullptr;
    std::vector<BYTE> user_sid;
    std::vector<AuthzSidEntry> groups;
    std::vector<AuthzSidEntry> restricted_sids;
    SID_AND_ATTRIBUTES_A_ *dyn_groups_ptr = nullptr;
    SID_AND_ATTRIBUTES_A_ *dyn_restricted_ptr = nullptr;
    LUID_AUTHZ_ id{};
    int64_t expire_time = 0;
    bool retired = false;
    HANDLE self_h = nullptr;
    AuthzClientCtx *next_retired = nullptr;
};

struct AuthzState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uintptr_t next_id = 0x415A0001u;
    std::unordered_map<HANDLE, AuthzRM> rms;
    std::unordered_map<HANDLE, AuthzClientCtx> ctxs;
    std::unordered_map<HANDLE, DWORD> results;
    std::unordered_map<std::string, std::u16string> event_sources;
    std::unordered_set<HANDLE> audit_events;
    std::unordered_set<HANDLE> audit_event_types;
    std::unordered_set<HANDLE> audit_queues;
    std::unordered_set<HANDLE> event_providers;
    std::unordered_map<void *, uint64_t> audit_params;
    uint64_t next_param_gen = 0;
};

template <class T>
struct LazySingleton {
    static inline T *ptr = nullptr;
    static WINAPI __attribute__((noinline, cold)) T *init_slow()
    {
        alignas(T) static unsigned char buf[sizeof(T)];
        static T *s = new (buf) T();
        __atomic_store_n(&ptr, s, __ATOMIC_RELEASE);
        return s;
    }
    static inline T &get()
    {
        T *p = __atomic_load_n(&ptr, __ATOMIC_ACQUIRE);
        return __builtin_expect(p != nullptr, 1) ? *p : *init_slow();
    }
};

static inline AuthzState &authz_state() { return LazySingleton<AuthzState>::get(); }

static AuthzClientCtx *g_authz_retired_ctxs = nullptr;
static void authz_drain_retired();
TT_RETIRE_DRAIN_HOOK(g_authz_ctx_drain_hook, authz_drain_retired)

static auto find_live_ctx(AuthzState &st, HANDLE h)
{
    auto it = st.ctxs.find(h);
    return (it != st.ctxs.end() && it->second.retired) ? st.ctxs.end() : it;
}

static void authz_repush_retired(void *p)
{
    auto *list = static_cast<AuthzClientCtx *>(p);
    if (!list) return;
    AuthzClientCtx *tail = list;
    while (tail->next_retired) tail = tail->next_retired;
    {
        auto &st = authz_state();
        tt::PlainLock lk(st.mu);
        tail->next_retired = g_authz_retired_ctxs;
        __atomic_store_n(&g_authz_retired_ctxs, list, __ATOMIC_RELEASE);
    }
    tt_retire_drain_mark(&g_authz_ctx_drain_hook);
}

static void authz_drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_authz_retired_ctxs, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&g_authz_ctx_drain_hook);
        return;
    }
    auto &st = authz_state();
    tt::UnwindUndo repush(nullptr, authz_repush_retired, /*at_end=*/true);
    AuthzClientCtx *list = nullptr;
    {
        tt::SysvScopedLock lk(st.mu);
        list = g_authz_retired_ctxs;
        __atomic_store_n(&g_authz_retired_ctxs, (AuthzClientCtx *)nullptr, __ATOMIC_RELAXED);
        repush.held(list);
    }
    while (list) {
        tt::SysvScopedLock lk(st.mu);
        AuthzClientCtx *cur = list;
        list = cur->next_retired;
        repush.held(list);
        cur->next_retired = nullptr;
        HANDLE h = cur->self_h;
        st.ctxs.erase(h);
    }
    repush.end();
}

/* at_end=true: PlainLock + intrusive retire only (zero ScopedLock or map erase/free). */
static void authz_ctx_undo(void *p)
{
    if (!p) return;
    auto &st = authz_state();
    bool mark = false;
    {
        tt::PlainLock lk(st.mu);
        auto it = st.ctxs.find((HANDLE)p);
        if (it != st.ctxs.end() && !it->second.retired) {
            it->second.retired = true;
            it->second.self_h = (HANDLE)p;
            it->second.next_retired = g_authz_retired_ctxs;
            __atomic_store_n(&g_authz_retired_ctxs, &it->second, __ATOMIC_RELEASE);
            mark = true;
        }
    }
    if (mark) tt_retire_drain_mark(&g_authz_ctx_drain_hook);
}

static bool probe_guest_sid_len(const void *sid, size_t *out_len)
{
    if (!sid || !tt_mem_readable(sid, 8)) return false;
    BYTE hdr[2] = {};
    memcpy(hdr, sid, 2);
    if (hdr[0] != 1u || hdr[1] > 15u) return false;
    size_t len = 8u + 4u * (size_t)hdr[1];
    if (!tt_mem_readable(sid, len)) return false;
    if (out_len) *out_len = len;
    return true;
}

static bool copy_sid_bytes(void *sid, std::vector<BYTE> &out)
{
    tt_sec::sid_buf sb;
    if (!sid || !tt_sec::sid_copy(sb, sid)) return false;
    out.assign(sb.b, sb.b + tt_sec::sid_len(sb.b));
    return true;
}

static bool sid_bytes_equal(const std::vector<BYTE> &a, void *b_sid)
{
    if (a.empty() || !b_sid) return false;
    using eq_sid_t = BOOL (WINAPI *)(void *, void *);
    auto pEq = sec_api<eq_sid_t>("advapi32", "EqualSid");
    if (!pEq) return false;
    return pEq((void *)a.data(), b_sid) != FALSE;
}

static void add_well_known_groups(std::vector<AuthzSidEntry> &groups)
{
    /* S-1-1-0 (Everyone) and S-1-5-11 (Authenticated Users) */
    static const BYTE everyone_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0 };
    static const BYTE auth_users_sid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 11, 0, 0, 0 };
    groups.push_back({ std::vector<BYTE>(everyone_sid, everyone_sid + sizeof(everyone_sid)), SE_GROUP_ENABLED_ });
    groups.push_back({ std::vector<BYTE>(auth_users_sid, auth_users_sid + sizeof(auth_users_sid)), SE_GROUP_ENABLED_ });
}

static bool populate_dynamic_groups(HANDLE hctx, PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS_ cb, void *dyn_arg)
{
    if (!cb) return true;
    if (!tt_code_callable((const void *)cb)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return false;
    }
    SID_AND_ATTRIBUTES_A_ *sa = nullptr, *rsa = nullptr;
    DWORD cnt = 0, rcnt = 0;
    BOOL ok = FALSE;
    { tt::AppCall app; ok = cb(hctx, dyn_arg, &sa, &cnt, &rsa, &rcnt); }
    if (!ok) return false;
    std::vector<AuthzSidEntry> added_groups, added_restricted;
    if (cnt > 0) {
        size_t bytes = 0;
        if (!sa || !tt::checked_mul((size_t)cnt, sizeof(SID_AND_ATTRIBUTES_A_), &bytes) ||
            !tt_mem_readable(sa, bytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return false;
        }
        if (!tt::try_vec_grow(added_groups, cnt)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        for (DWORD i = 0; i < cnt; i++) {
            SID_AND_ATTRIBUTES_A_ entry{};
            if (!tt_peek_copy(&entry, &sa[i], sizeof(entry))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return false;
            }
            std::vector<BYTE> b;
            if (copy_sid_bytes(entry.Sid, b)) {
                added_groups.push_back({ std::move(b), entry.Attributes ? entry.Attributes : SE_GROUP_ENABLED_ });
            }
        }
    }
    if (rcnt > 0) {
        size_t rbytes = 0;
        if (!rsa || !tt::checked_mul((size_t)rcnt, sizeof(SID_AND_ATTRIBUTES_A_), &rbytes) ||
            !tt_mem_readable(rsa, rbytes)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return false;
        }
        if (!tt::try_vec_grow(added_restricted, rcnt)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        for (DWORD i = 0; i < rcnt; i++) {
            SID_AND_ATTRIBUTES_A_ entry{};
            if (!tt_peek_copy(&entry, &rsa[i], sizeof(entry))) {
                tt_set_last_error(ERROR_INVALID_PARAMETER);
                return false;
            }
            std::vector<BYTE> b;
            if (copy_sid_bytes(entry.Sid, b)) {
                added_restricted.push_back({ std::move(b), entry.Attributes ? entry.Attributes : SE_GROUP_ENABLED_ });
            }
        }
    }
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = find_live_ctx(st, hctx);
        if (it == st.ctxs.end()) return false;
        size_t gneed = 0, rneed = 0;
        if (!tt::checked_add(it->second.groups.size(), added_groups.size(), &gneed) ||
            !tt::checked_add(it->second.restricted_sids.size(), added_restricted.size(), &rneed) ||
            !tt::try_vec_grow(it->second.groups, gneed) ||
            !tt::try_vec_grow(it->second.restricted_sids, rneed)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        for (auto &g : added_groups) it->second.groups.push_back(std::move(g));
        for (auto &r : added_restricted) it->second.restricted_sids.push_back(std::move(r));
        it->second.dyn_groups_ptr = sa;
        it->second.dyn_restricted_ptr = rsa;
    }
    return true;
}

static bool ctx_matches_sid(const AuthzClientCtx &ctx, void *ace_sid, bool for_deny)
{
    if (sid_bytes_equal(ctx.user_sid, ace_sid)) return true;
    for (const auto &g : ctx.groups) {
        bool active = (g.attrs & SE_GROUP_ENABLED_) != 0;
        bool deny_only = (g.attrs & SE_GROUP_USE_FOR_DENY_ONLY_) != 0;
        if (!active && !(for_deny && deny_only)) continue;
        if (!for_deny && deny_only) continue;
        if (sid_bytes_equal(g.sid, ace_sid)) return true;
    }
    return false;
}

static bool restricted_matches_sid(const AuthzClientCtx &ctx, void *ace_sid, bool for_deny)
{
    for (const auto &g : ctx.restricted_sids) {
        bool active = (g.attrs & SE_GROUP_ENABLED_) != 0;
        bool deny_only = (g.attrs & SE_GROUP_USE_FOR_DENY_ONLY_) != 0;
        if (!active && !(for_deny && deny_only)) continue;
        if (!for_deny && deny_only) continue;
        if (sid_bytes_equal(g.sid, ace_sid)) return true;
    }
    return false;
}

static DWORD map_generic_default(DWORD mask)
{
    DWORD m = mask;
    if (m & GENERIC_ALL_MASK_)     m |= 0x001F0FFF;
    if (m & GENERIC_READ_MASK_)    m |= 0x00120089;
    if (m & GENERIC_WRITE_MASK_)   m |= 0x00120116;
    if (m & GENERIC_EXECUTE_MASK_) m |= 0x001200A0;
    return m & ~0xF0000000u;
}

static WINAPI BOOL tt_AuthzInitializeResourceManager(DWORD flags, PFN_AUTHZ_DYNAMIC_ACCESS_CHECK_ access_checker,
                                                     PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS_ compute_dyn_groups,
                                                     PFN_AUTHZ_FREE_DYNAMIC_GROUPS_ free_dyn_groups,
                                                     const WCHAR *managername, HANDLE *handle)
{
    if (!handle || !tt_mem_writable(handle, sizeof(*handle))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *handle = nullptr;
    if (flags & ~AUTHZ_RM_FLAG_VALID_MASK_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string name;
    if (!read_wstr_u16(managername, name)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if ((access_checker && !tt_code_callable((const void *)access_checker)) ||
        (compute_dyn_groups && !tt_code_callable((const void *)compute_dyn_groups)) ||
        (free_dyn_groups && !tt_code_callable((const void *)free_dyn_groups))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    AuthzRM rm;
    rm.flags = flags;
    rm.access_check_cb = access_checker;
    rm.compute_groups_cb = compute_dyn_groups;
    rm.free_groups_cb = free_dyn_groups;
    rm.name = std::move(name);

    HANDLE h = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.rms)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        h = (HANDLE)(st.next_id++);
        st.rms.emplace(h, std::move(rm));
    }
    if (!tt_probe_poke_copy(handle, &h, sizeof h)) {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        st.rms.erase(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzFreeResourceManager(HANDLE handle)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.rms.find(handle);
    if (it == st.rms.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.rms.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthzInstallSecurityEventSource(DWORD flags, AUTHZ_SOURCE_SCHEMA_REGISTRATION_ *reg)
{
    AUTHZ_SOURCE_SCHEMA_REGISTRATION_ r{};
    if (flags != 0 || !reg || !tt_peek_copy(&r, reg, sizeof(r))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string name;
    bool oom = false;
    if (!r.szEventSourceName || !tt_peek_guest_wstr(r.szEventSourceName, name, false, &oom) || name.empty()) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string key;
    if (!tt_u16_to_utf8(name, key)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    for (char &c : key) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.event_sources.find(key);
    if (it != st.event_sources.end()) {
        it->second = std::move(name);
    } else {
        if (!tt::try_hash_insert_probe(st.event_sources)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        st.event_sources.emplace(std::move(key), std::move(name));
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzInitializeContextFromSid(DWORD flags, void *sid, HANDLE rm, int64_t *expire_time,
                                                    LUID_AUTHZ_ id, void *dynamic_group, HANDLE *client_context)
{
    authz_drain_retired();
    if (!client_context || !tt_mem_writable(client_context, sizeof(*client_context))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *client_context = nullptr;
    if (flags & ~AUTHZ_SID_VALID_FLAGS_) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int64_t exp = 0;
    if (expire_time) {
        if (!tt_mem_readable(expire_time, sizeof(*expire_time))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        memcpy(&exp, expire_time, sizeof(exp));
    }
    AuthzClientCtx ctx;
    if (!copy_sid_bytes(sid, ctx.user_sid)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!(flags & AUTHZ_SKIP_TOKEN_GROUPS_)) add_well_known_groups(ctx.groups);
    ctx.rm_handle = rm;
    ctx.id = id;
    ctx.expire_time = exp;

    PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS_ compute_cb = nullptr;
    HANDLE h = nullptr;
    tt::UnwindUndo ctx_undo(nullptr, authz_ctx_undo, /*at_end=*/true);
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.rms.find(rm);
        if (it == st.rms.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt::try_hash_insert_probe(st.ctxs)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        ctx.access_check_cb = it->second.access_check_cb;
        ctx.free_groups_cb = it->second.free_groups_cb;
        compute_cb = it->second.compute_groups_cb;
        h = (HANDLE)(st.next_id++);
        st.ctxs.emplace(h, std::move(ctx));
        ctx_undo.held((void *)h);
    }
    /* Run dynamic group callback outside lock with h already registered */
    if (!populate_dynamic_groups(h, compute_cb, dynamic_group)) {
        DWORD err = tt_get_last_error();
        {
            auto &st = authz_state();
            tt::SysvScopedLock lk(st.mu);
            st.ctxs.erase(h);
            ctx_undo.end();
        }
        tt_set_last_error(err);
        return FALSE;
    }
    if (!tt_poke_copy(client_context, &h, sizeof(h))) {
        {
            auto &st = authz_state();
            tt::SysvScopedLock lk(st.mu);
            st.ctxs.erase(h);
            ctx_undo.end();
        }
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ctx_undo.end();
    return TRUE;
}

static WINAPI BOOL tt_AuthzInitializeContextFromToken(DWORD flags, HANDLE token_handle, HANDLE rm, int64_t *expire_time,
                                                      LUID_AUTHZ_ id, void *dynamic_group, HANDLE *client_context)
{
    authz_drain_retired();
    if (!client_context || !tt_mem_writable(client_context, sizeof(*client_context))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *client_context = nullptr;
    if (flags != 0 || !token_handle) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    int64_t exp = 0;
    if (expire_time) {
        if (!tt_mem_readable(expire_time, sizeof(*expire_time))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        memcpy(&exp, expire_time, sizeof(exp));
    }

    using get_tok_info_t = BOOL (WINAPI *)(HANDLE, DWORD, void *, DWORD, DWORD *);
    auto pGTI = sec_api<get_tok_info_t>("advapi32", "GetTokenInformation");
    if (!pGTI) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    DWORD need = 0;
    pGTI(token_handle, 1 /* TokenUser */, nullptr, 0, &need);
    if (need < sizeof(SID_AND_ATTRIBUTES_A_)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    BYTE *ubuf = (BYTE *)malloc(need);
    if (!ubuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    tt::Malloc<BYTE> ug(ubuf);
    if (!pGTI(token_handle, 1 /* TokenUser */, ubuf, need, &need)) {
        return FALSE;
    }
    if (need < sizeof(SID_AND_ATTRIBUTES_A_)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    SID_AND_ATTRIBUTES_A_ tu{};
    memcpy(&tu, ubuf, sizeof(tu));

    AuthzClientCtx ctx;
    if (!copy_sid_bytes(tu.Sid, ctx.user_sid)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    DWORD gneed = 0;
    pGTI(token_handle, 2 /* TokenGroups */, nullptr, 0, &gneed);
    if (gneed >= sizeof(DWORD)) {
        BYTE *gbuf = (BYTE *)malloc(gneed);
        if (!gbuf) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        tt::Malloc<BYTE> gg(gbuf);
        DWORD ggot = 0;
        if (pGTI(token_handle, 2 /* TokenGroups */, gbuf, gneed, &ggot) && ggot >= sizeof(DWORD)) {
            size_t glen = std::min<size_t>(ggot, gneed);
            DWORD gcnt = 0;
            memcpy(&gcnt, gbuf, sizeof(gcnt));
            size_t hdr_off = sizeof(void *); /* natural alignment of SID_AND_ATTRIBUTES array after DWORD GroupCount */
            for (DWORD i = 0; i < gcnt; i++) {
                size_t off = 0, end = 0;
                if (!tt::checked_mul((size_t)i, sizeof(SID_AND_ATTRIBUTES_A_), &off) ||
                    !tt::checked_add(hdr_off, off, &off) ||
                    !tt::checked_add(off, sizeof(SID_AND_ATTRIBUTES_A_), &end) ||
                    end > glen)
                    break;
                SID_AND_ATTRIBUTES_A_ ga{};
                memcpy(&ga, gbuf + off, sizeof(ga));
                std::vector<BYTE> b;
                if (copy_sid_bytes(ga.Sid, b)) ctx.groups.push_back({ std::move(b), ga.Attributes });
            }
        }
    }
    if (ctx.groups.empty()) add_well_known_groups(ctx.groups);
    ctx.rm_handle = rm;
    ctx.id = id;
    ctx.expire_time = exp;

    PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS_ compute_cb = nullptr;
    HANDLE h = nullptr;
    tt::UnwindUndo ctx_undo(nullptr, authz_ctx_undo, /*at_end=*/true);
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.rms.find(rm);
        if (it == st.rms.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt::try_hash_insert_probe(st.ctxs)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        ctx.access_check_cb = it->second.access_check_cb;
        ctx.free_groups_cb = it->second.free_groups_cb;
        compute_cb = it->second.compute_groups_cb;
        h = (HANDLE)(st.next_id++);
        st.ctxs.emplace(h, std::move(ctx));
        ctx_undo.held((void *)h);
    }
    if (!populate_dynamic_groups(h, compute_cb, dynamic_group)) {
        DWORD err = tt_get_last_error();
        {
            auto &st = authz_state();
            tt::SysvScopedLock lk(st.mu);
            st.ctxs.erase(h);
            ctx_undo.end();
        }
        tt_set_last_error(err);
        return FALSE;
    }
    if (!tt_poke_copy(client_context, &h, sizeof(h))) {
        {
            auto &st = authz_state();
            tt::SysvScopedLock lk(st.mu);
            st.ctxs.erase(h);
            ctx_undo.end();
        }
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    ctx_undo.end();
    return TRUE;
}

static WINAPI BOOL tt_AuthzFreeContext(HANDLE client_context)
{
    if (!client_context) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    PFN_AUTHZ_FREE_DYNAMIC_GROUPS_ free_cb = nullptr;
    SID_AND_ATTRIBUTES_A_ *p1 = nullptr, *p2 = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = find_live_ctx(st, client_context);
        if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        free_cb = it->second.free_groups_cb;
        p1 = it->second.dyn_groups_ptr;
        p2 = it->second.dyn_restricted_ptr;
        st.ctxs.erase(it);
    }
    if (free_cb && tt_code_callable((const void *)free_cb)) {
        if (p1) { tt::AppCall app; free_cb(p1); }
        if (p2) { tt::AppCall app; free_cb(p2); }
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzAccessCheck(DWORD flags, HANDLE client_context, AUTHZ_ACCESS_REQUEST_ *request,
                                       HANDLE audit_event, void *security, void **optional_security,
                                       DWORD optional_security_count, AUTHZ_ACCESS_REPLY_ *reply,
                                       HANDLE *access_check_result)
{
    (void)flags; (void)audit_event; (void)optional_security; (void)optional_security_count;
    if (access_check_result) {
        if (!tt_mem_writable(access_check_result, sizeof(*access_check_result))) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
        *access_check_result = nullptr;
    }
    if (!client_context || !request || !security || !reply) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (!tt_mem_readable(request, sizeof(*request)) || !tt_mem_readable(reply, sizeof(*reply))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    AUTHZ_ACCESS_REQUEST_ req{};
    AUTHZ_ACCESS_REPLY_ rep{};
    tt_read_once(req, request);
    tt_read_once(rep, reply);

    size_t opt_bytes = 0, rep_bytes = 0;
    if (optional_security_count &&
        (!optional_security || !tt::checked_mul((size_t)optional_security_count, sizeof(void *), &opt_bytes) ||
         !tt_mem_readable(optional_security, opt_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (rep.ResultListLength == 0 ||
        !tt::checked_mul((size_t)rep.ResultListLength, sizeof(DWORD), &rep_bytes) ||
        !rep.GrantedAccessMask || !rep.Error ||
        !tt_mem_writable(rep.GrantedAccessMask, rep_bytes) ||
        !tt_mem_writable(rep.Error, rep_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (rep.SaclEvaluationResults && !tt_mem_writable(rep.SaclEvaluationResults, rep_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    struct AccessCheckState {
        AuthzClientCtx ctx_copy;
        sd_snap sd;
    };
    auto *acs = new (std::nothrow) AccessCheckState();
    if (!acs) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    tt::UnwindUndo acs_undo(acs, [](void *p) { delete (AccessCheckState *)p; }, false);
    auto finish_acs = [&]() {
        acs_undo.end();
        delete acs;
    };

    AuthzClientCtx &ctx_copy = acs->ctx_copy;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = find_live_ctx(st, client_context);
        if (it == st.ctxs.end()) { finish_acs(); tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ctx_copy = it->second;
    }

    using get_acli_t  = BOOL (WINAPI *)(void *, void *, DWORD, DWORD);
    using get_ace_t   = BOOL (WINAPI *)(void *, DWORD, void **);
    auto pGetAclI  = sec_api<get_acli_t>("advapi32", "GetAclInformation");
    auto pGetAce   = sec_api<get_ace_t>("advapi32", "GetAce");
    /* the program's callbacks and other threads can change the descriptor: the rights come from this copy */
    sd_snap &sd = acs->sd;
    NTSTATUS pst = 0;
    if (!tt_sec::sd_copy(sd, (const SD_ *)security, &pst)) {
        finish_acs();
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    void *dacl = (void *)sd.part[3];

    DWORD desired = req.DesiredAccess;
    bool max_allowed = (desired & MAXIMUM_ALLOWED_) != 0;
    DWORD req_bits = map_generic_default(desired & ~MAXIMUM_ALLOWED_);

    DWORD granted = 0;
    DWORD err = ERROR_SUCCESS;

    if (!dacl) {
        /* NULL DACL grants all requested access (Windows semantics) */
        granted = max_allowed ? (req_bits | 0x001F0FFFu) : req_bits;
        err = ERROR_SUCCESS;
    } else {
        DWORD allowed_acc = 0, denied_acc = 0;
        DWORD r_allowed_acc = 0, r_denied_acc = 0;
        bool has_restricted = !ctx_copy.restricted_sids.empty();
        ACL_SIZE_INFO_A_ ainfo{};
        if (pGetAclI && pGetAce && pGetAclI(dacl, &ainfo, sizeof(ainfo), 2 /* AclSizeInformation */)) {
            for (DWORD i = 0; i < ainfo.AceCount; i++) {
                void *ace_ptr = nullptr;
                if (!pGetAce(dacl, i, &ace_ptr) || !ace_ptr || !tt_mem_readable(ace_ptr, sizeof(ACCESS_ACE_A_)))
                    continue;
                ACCESS_ACE_A_ ace{};
                memcpy(&ace, ace_ptr, sizeof(ace));
                constexpr size_t sid_off = offsetof(ACCESS_ACE_A_, SidStart);
                if (ace.Header.AceSize < sid_off + 8u || !tt_mem_readable(ace_ptr, ace.Header.AceSize))
                    continue;
                if (ace.Header.AceFlags & INHERIT_ONLY_ACE_) continue;
                BYTE *ace_sid = (BYTE *)ace_ptr + sid_off;
                if (ace_sid[0] != 1u || ace_sid[1] > 15u) continue;
                size_t sid_bytes = 8u + 4u * (size_t)ace_sid[1];
                if (sid_off + sid_bytes > ace.Header.AceSize) continue;
                bool is_deny = (ace.Header.AceType == ACCESS_DENIED_ACE_TYPE_ ||
                                ace.Header.AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE_);
                bool is_allow = (ace.Header.AceType == ACCESS_ALLOWED_ACE_TYPE_ ||
                                 ace.Header.AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE_);
                if (!is_deny && !is_allow) continue;
                bool match_norm = ctx_matches_sid(ctx_copy, ace_sid, is_deny);
                bool match_restr = has_restricted && restricted_matches_sid(ctx_copy, ace_sid, is_deny);
                if (!match_norm && !match_restr) continue;

                if (ace.Header.AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE_ ||
                    ace.Header.AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE_) {
                    if (!ctx_copy.access_check_cb) continue;
                    if (!tt_code_callable((const void *)ctx_copy.access_check_cb)) {
                        finish_acs();
                        tt_set_last_error(ERROR_INVALID_PARAMETER);
                        return FALSE;
                    }
                    void *guest_ace = tt_heap_alloc(ace.Header.AceSize, false);
                    if (!guest_ace) {
                        finish_acs();
                        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                        return FALSE;
                    }
                    memcpy(guest_ace, ace_ptr, ace.Header.AceSize);
                    tt::UnwindUndo ace_undo(guest_ace, tt_heap_free);
                    BOOL applicable = FALSE;
                    BOOL cb_ok = FALSE;
                    { tt::AppCall app; cb_ok = ctx_copy.access_check_cb(client_context, guest_ace, req.OptionalArguments, &applicable); }
                    ace_undo.end();
                    tt_heap_free(guest_ace);
                    if (!cb_ok) { finish_acs(); return FALSE; }
                    if (!applicable) continue;
                }

                DWORD m = map_generic_default(ace.Mask);
                if (match_norm) {
                    if (is_deny) denied_acc |= (m & ~allowed_acc);
                    else allowed_acc |= (m & ~denied_acc);
                }
                if (match_restr) {
                    if (is_deny) r_denied_acc |= (m & ~r_allowed_acc);
                    else r_allowed_acc |= (m & ~r_denied_acc);
                }
            }
        }
        /* Owner always gets READ_CONTROL and WRITE_DAC unless explicitly denied */
        if (sd.part[0] && ctx_matches_sid(ctx_copy, (void *)sd.part[0], false))
            allowed_acc |= ((READ_CONTROL_MASK_ | WRITE_DAC_MASK_) & ~denied_acc);
        if (has_restricted) {
            if (sd.part[0] && restricted_matches_sid(ctx_copy, (void *)sd.part[0], false))
                r_allowed_acc |= ((READ_CONTROL_MASK_ | WRITE_DAC_MASK_) & ~r_denied_acc);
            allowed_acc &= r_allowed_acc;
            denied_acc |= r_denied_acc;
        }
        if (max_allowed) {
            granted = allowed_acc & ~denied_acc;
            err = (granted != 0 || req_bits == 0) ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
        } else if ((req_bits & allowed_acc) == req_bits && (req_bits & denied_acc) == 0) {
            granted = req_bits;
            err = ERROR_SUCCESS;
        } else {
            granted = 0;
            err = ERROR_ACCESS_DENIED;
        }
    }

    finish_acs();
    DWORD zero_sacl = 0;
    for (DWORD i = 0; i < rep.ResultListLength; i++) {
        if (!tt_poke_copy(&rep.GrantedAccessMask[i], &granted, sizeof(granted)) ||
            !tt_poke_copy(&rep.Error[i], &err, sizeof(err)) ||
            (rep.SaclEvaluationResults && !tt_poke_copy(&rep.SaclEvaluationResults[i], &zero_sacl, sizeof(zero_sacl)))) {
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    if (access_check_result) {
        HANDLE hr;
        {
            auto &st = authz_state();
            tt::SysvScopedLock lk(st.mu);
            if (!tt::try_hash_insert_probe(st.results)) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            hr = (HANDLE)(st.next_id++);
            st.results.emplace(hr, granted);
        }
        if (!tt_poke_copy(access_check_result, &hr, sizeof(hr))) {
            auto &st = authz_state();
            tt::SysvScopedLock lk(st.mu);
            st.results.erase(hr);
            tt_set_last_error(ERROR_NOACCESS);
            return FALSE;
        }
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzFreeHandle(HANDLE handle)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.results.find(handle);
    if (it == st.results.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.results.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthzAddSidsToContext(HANDLE client_context, SID_AND_ATTRIBUTES_A_ *sids, DWORD sid_count,
                                            SID_AND_ATTRIBUTES_A_ *restricted_sids, DWORD restricted_count,
                                            HANDLE *new_context)
{
    if (!new_context || !tt_mem_writable(new_context, sizeof(*new_context))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *new_context = nullptr;
    if (!client_context) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t sid_bytes = 0, rest_bytes = 0;
    if (sid_count && (!sids || !tt::checked_mul((size_t)sid_count, sizeof(SID_AND_ATTRIBUTES_A_), &sid_bytes) ||
                      !tt_mem_readable(sids, sid_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (restricted_count && (!restricted_sids || !tt::checked_mul((size_t)restricted_count, sizeof(SID_AND_ATTRIBUTES_A_), &rest_bytes) ||
                             !tt_mem_readable(restricted_sids, rest_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::vector<AuthzSidEntry> added_groups;
    for (DWORD i = 0; i < sid_count; i++) {
        SID_AND_ATTRIBUTES_A_ sa{};
        memcpy(&sa, &sids[i], sizeof(sa));
        std::vector<BYTE> b;
        if (!copy_sid_bytes(sa.Sid, b)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        added_groups.push_back({ std::move(b), sa.Attributes ? sa.Attributes : SE_GROUP_ENABLED_ });
    }
    std::vector<AuthzSidEntry> added_restricted;
    for (DWORD i = 0; i < restricted_count; i++) {
        SID_AND_ATTRIBUTES_A_ sa{};
        memcpy(&sa, &restricted_sids[i], sizeof(sa));
        std::vector<BYTE> b;
        if (!copy_sid_bytes(sa.Sid, b)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        added_restricted.push_back({ std::move(b), sa.Attributes ? sa.Attributes : SE_GROUP_ENABLED_ });
    }

    HANDLE h = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = find_live_ctx(st, client_context);
        if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        const AuthzClientCtx &src = it->second;
        AuthzClientCtx nc;
        nc.rm_handle = src.rm_handle;
        nc.access_check_cb = src.access_check_cb;
        nc.free_groups_cb = src.free_groups_cb;
        nc.id = src.id;
        nc.expire_time = src.expire_time;
        nc.retired = src.retired;
        nc.self_h = src.self_h;
        size_t need_g = 0, need_r = 0;
        if (!tt::try_vec_grow(nc.user_sid, src.user_sid.size()) ||
            !tt::checked_add(src.groups.size(), added_groups.size(), &need_g) ||
            !tt::try_vec_grow(nc.groups, need_g) ||
            !tt::checked_add(src.restricted_sids.size(), added_restricted.size(), &need_r) ||
            !tt::try_vec_grow(nc.restricted_sids, need_r)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        nc.user_sid.assign(src.user_sid.begin(), src.user_sid.end());
        for (const auto &g : src.groups) {
            std::vector<BYTE> sid;
            if (!tt::try_vec_grow(sid, g.sid.size())) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            sid.assign(g.sid.begin(), g.sid.end());
            nc.groups.push_back({ std::move(sid), g.attrs });
        }
        for (const auto &r : src.restricted_sids) {
            std::vector<BYTE> sid;
            if (!tt::try_vec_grow(sid, r.sid.size())) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            sid.assign(r.sid.begin(), r.sid.end());
            nc.restricted_sids.push_back({ std::move(sid), r.attrs });
        }
        if (!tt::try_hash_insert_probe(st.ctxs)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (auto &e : added_groups) nc.groups.push_back(std::move(e));
        for (auto &e : added_restricted) nc.restricted_sids.push_back(std::move(e));
        h = (HANDLE)(st.next_id++);
        st.ctxs.emplace(h, std::move(nc));
    }
    if (!tt_probe_poke_copy(new_context, &h, sizeof h)) {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        st.ctxs.erase(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzCachedAccessCheck(DWORD flags, HANDLE results_handle, AUTHZ_ACCESS_REQUEST_ *request,
                                             HANDLE audit_event, AUTHZ_ACCESS_REPLY_ *reply)
{
    (void)flags; (void)audit_event;
    if (!results_handle || !request || !reply ||
        !tt_mem_readable(request, sizeof(*request)) || !tt_mem_readable(reply, sizeof(*reply))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    AUTHZ_ACCESS_REQUEST_ req{};
    AUTHZ_ACCESS_REPLY_ rep{};
    memcpy(&req, request, sizeof(req));
    memcpy(&rep, reply, sizeof(rep));
    size_t rep_bytes = 0;
    if (rep.ResultListLength == 0 ||
        !tt::checked_mul((size_t)rep.ResultListLength, sizeof(DWORD), &rep_bytes) ||
        !rep.GrantedAccessMask || !rep.Error ||
        !tt_mem_writable(rep.GrantedAccessMask, rep_bytes) ||
        !tt_mem_writable(rep.Error, rep_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (rep.SaclEvaluationResults && !tt_mem_writable(rep.SaclEvaluationResults, rep_bytes)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cached = 0;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.results.find(results_handle);
        if (it == st.results.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        cached = it->second;
    }
    bool max_allowed = (req.DesiredAccess & MAXIMUM_ALLOWED_) != 0;
    DWORD req_bits = map_generic_default(req.DesiredAccess & ~MAXIMUM_ALLOWED_);
    DWORD granted = 0, err = ERROR_ACCESS_DENIED;
    if (max_allowed) {
        granted = cached;
        err = (granted != 0 || req_bits == 0) ? ERROR_SUCCESS : ERROR_ACCESS_DENIED;
    } else if ((req_bits & cached) == req_bits) {
        granted = req_bits;
        err = ERROR_SUCCESS;
    }
    for (DWORD i = 0; i < rep.ResultListLength; i++) {
        rep.GrantedAccessMask[i] = granted;
        rep.Error[i] = err;
        if (rep.SaclEvaluationResults) rep.SaclEvaluationResults[i] = 0;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzInitializeContextFromAuthzContext(DWORD flags, HANDLE client_context,
                                                             int64_t *expiration_time, LUID_AUTHZ_ identifier,
                                                             void *dyn_group_args, HANDLE *new_context)
{
    (void)flags; (void)dyn_group_args;
    if (!new_context || !tt_mem_writable(new_context, sizeof(*new_context))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *new_context = nullptr;
    if (!client_context) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    int64_t exp = 0;
    if (expiration_time) {
        if (!tt_mem_readable(expiration_time, sizeof(exp))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        memcpy(&exp, expiration_time, sizeof(exp));
    }
    HANDLE h = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = find_live_ctx(st, client_context);
        if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (!tt::try_hash_insert_probe(st.ctxs)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        AuthzClientCtx nc = it->second;
        nc.dyn_groups_ptr = nullptr;
        nc.dyn_restricted_ptr = nullptr;
        nc.id = identifier;
        if (expiration_time) nc.expire_time = exp;
        h = (HANDLE)(st.next_id++);
        st.ctxs[h] = std::move(nc);
    }
    if (!tt_probe_poke_copy(new_context, &h, sizeof h)) {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        st.ctxs.erase(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzGetInformationFromContext(HANDLE client_context, DWORD info_class, DWORD buf_size,
                                                     DWORD *size_required, void *buffer)
{
    if (!size_required || !tt_mem_writable(size_required, sizeof(*size_required))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *size_required = 0;
    if (!client_context) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (buf_size > 0 && (!buffer || !tt_mem_writable(buffer, buf_size))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    AuthzClientCtx ctx;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = find_live_ctx(st, client_context);
        if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ctx = it->second;
    }

    switch (info_class) {
    case 1: { /* AuthzContextInfoUserSid -> TOKEN_USER { SID_AND_ATTRIBUTES User; } + SID bytes */
        DWORD need = (DWORD)(sizeof(SID_AND_ATTRIBUTES_A_) + ctx.user_sid.size());
        *size_required = need;
        if (buf_size < need || !buffer) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        BYTE *dst = (BYTE *)buffer;
        SID_AND_ATTRIBUTES_A_ sa{};
        sa.Sid = dst + sizeof(SID_AND_ATTRIBUTES_A_);
        sa.Attributes = 0;
        memcpy(dst, &sa, sizeof(sa));
        if (!ctx.user_sid.empty()) memcpy(dst + sizeof(SID_AND_ATTRIBUTES_A_), ctx.user_sid.data(), ctx.user_sid.size());
        return TRUE;
    }
    case 2:   /* AuthzContextInfoGroupsSids -> TOKEN_GROUPS */
    case 3: { /* AuthzContextInfoRestrictedSids -> TOKEN_GROUPS */
        const auto &vec = (info_class == 2) ? ctx.groups : ctx.restricted_sids;
        size_t hdr = sizeof(DWORD) + (sizeof(void *) == 8 ? 4 : 0); /* natural alignment of SID_AND_ATTRIBUTES_A_ */
        size_t arr = vec.size() * sizeof(SID_AND_ATTRIBUTES_A_);
        size_t sids_sz = 0;
        for (const auto &g : vec) sids_sz += g.sid.size();
        DWORD need = (DWORD)(hdr + arr + sids_sz);
        *size_required = need;
        if (buf_size < need || !buffer) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        BYTE *dst = (BYTE *)buffer;
        memset(dst, 0, need);
        DWORD cnt = (DWORD)vec.size();
        memcpy(dst, &cnt, sizeof(cnt));
        BYTE *sid_cur = dst + hdr + arr;
        for (size_t i = 0; i < vec.size(); i++) {
            SID_AND_ATTRIBUTES_A_ sa{};
            sa.Sid = sid_cur;
            sa.Attributes = vec[i].attrs;
            memcpy(dst + hdr + i * sizeof(SID_AND_ATTRIBUTES_A_), &sa, sizeof(sa));
            if (!vec[i].sid.empty()) {
                memcpy(sid_cur, vec[i].sid.data(), vec[i].sid.size());
                sid_cur += vec[i].sid.size();
            }
        }
        return TRUE;
    }
    case 4: { /* AuthzContextInfoPrivileges */
        DWORD need = sizeof(DWORD);
        *size_required = need;
        if (buf_size < need || !buffer) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        DWORD zero = 0;
        memcpy(buffer, &zero, sizeof(zero));
        return TRUE;
    }
    case 5: { /* AuthzContextInfoExpirationTime */
        DWORD need = sizeof(int64_t);
        *size_required = need;
        if (buf_size < need || !buffer) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(buffer, &ctx.expire_time, sizeof(ctx.expire_time));
        return TRUE;
    }
    case 6: { /* AuthzContextInfoServerContext */
        DWORD need = sizeof(HANDLE);
        *size_required = need;
        if (buf_size < need || !buffer) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(buffer, &ctx.rm_handle, sizeof(ctx.rm_handle));
        return TRUE;
    }
    case 7: { /* AuthzContextInfoIdentifier */
        DWORD need = sizeof(LUID_AUTHZ_);
        *size_required = need;
        if (buf_size < need || !buffer) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
        memcpy(buffer, &ctx.id, sizeof(ctx.id));
        return TRUE;
    }
    default:
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
}

static WINAPI BOOL tt_AuthzEvaluateSacl(HANDLE client_context, AUTHZ_ACCESS_REQUEST_ *request, void *sacl,
                                        DWORD granted_access, BOOL access_granted, BOOL *generate_audit)
{
    (void)sacl; (void)granted_access; (void)access_granted;
    if (!generate_audit || !tt_mem_writable(generate_audit, sizeof(*generate_audit))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *generate_audit = FALSE;
    if (!client_context || !request || !tt_mem_readable(request, sizeof(*request))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    if (find_live_ctx(st, client_context) == st.ctxs.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzOpenObjectAudit(DWORD flags, HANDLE client_context, AUTHZ_ACCESS_REQUEST_ *request,
                                           HANDLE audit_event, void *security, void **optional_security,
                                           DWORD optional_security_count, AUTHZ_ACCESS_REPLY_ *reply)
{
    (void)flags; (void)audit_event; (void)optional_security; (void)optional_security_count;
    if (!client_context || !request || !security || !reply ||
        !tt_mem_readable(request, sizeof(*request)) || !tt_mem_readable(reply, sizeof(*reply))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    if (find_live_ctx(st, client_context) == st.ctxs.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static CDECL BOOL tt_AuthzInitializeObjectAccessAuditEvent(DWORD flags, HANDLE audit_event_type,
                                                           WCHAR *op_type, WCHAR *obj_type, WCHAR *obj_name,
                                                           WCHAR *add_info, HANDLE *audit_event,
                                                           DWORD add_param_count, ...)
{
    (void)flags; (void)audit_event_type; (void)add_param_count;
    if (!audit_event || !tt_mem_writable(audit_event, sizeof(*audit_event))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *audit_event = nullptr;
    std::u16string tmp;
    if (!read_wstr_u16(op_type, tmp) || !read_wstr_u16(obj_type, tmp) ||
        !read_wstr_u16(obj_name, tmp) || !read_wstr_u16(add_info, tmp)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE h = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.audit_events)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        h = (HANDLE)(st.next_id++);
        st.audit_events.insert(h);
    }
    if (!tt_probe_poke_copy(audit_event, &h, sizeof h)) {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        st.audit_events.erase(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static CDECL BOOL tt_AuthzInitializeObjectAccessAuditEvent2(DWORD flags, HANDLE audit_event_type,
                                                            WCHAR *op_type, WCHAR *obj_type, WCHAR *obj_name,
                                                            WCHAR *add_info, WCHAR *add_info2, HANDLE *audit_event,
                                                            DWORD add_param_count, ...)
{
    std::u16string tmp;
    if (!read_wstr_u16(add_info2, tmp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_AuthzInitializeObjectAccessAuditEvent(flags, audit_event_type, op_type, obj_type, obj_name,
                                                    add_info, audit_event, add_param_count);
}

static WINAPI BOOL tt_AuthzFreeAuditEvent(HANDLE audit_event)
{
    if (!audit_event) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.audit_events.find(audit_event);
    if (it == st.audit_events.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.audit_events.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthzUninstallSecurityEventSource(DWORD flags, const WCHAR *source_name)
{
    if (flags != 0 || !source_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string name;
    if (!read_wstr_u16(source_name, name) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string key;
    if (!tt_u16_to_utf8(name, key)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    for (char &c : key) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.event_sources.find(key);
    if (it == st.event_sources.end()) { tt_set_last_error(4312u /* ERROR_OBJECT_NOT_FOUND */); return FALSE; }
    st.event_sources.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthzEnumerateSecurityEventSources(DWORD flags, AUTHZ_SOURCE_SCHEMA_REGISTRATION_ *buffer,
                                                         DWORD *count, DWORD *length)
{
    if (flags != 0 || !count || !length ||
        !tt_mem_writable(count, sizeof(*count)) || !tt_mem_writable(length, sizeof(*length))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::vector<std::u16string> names;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_vec_grow(names, st.event_sources.size())) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        for (const auto &kv : st.event_sources) {
            std::u16string s;
            if (!tt::try_str_reserve(s, kv.second.size())) {
                tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            s = kv.second;
            names.push_back(std::move(s));
        }
    }
    DWORD cap = *length;
    size_t need = names.size() * sizeof(AUTHZ_SOURCE_SCHEMA_REGISTRATION_);
    for (const auto &s : names) need += (s.size() + 1) * sizeof(WCHAR);
    *count = (DWORD)names.size();
    *length = (DWORD)need;
    if (names.empty()) return TRUE;
    if (!buffer || cap < need) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return FALSE; }
    if (!tt_mem_writable(buffer, need)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memset(buffer, 0, need);
    BYTE *str_cur = (BYTE *)buffer + names.size() * sizeof(AUTHZ_SOURCE_SCHEMA_REGISTRATION_);
    for (size_t i = 0; i < names.size(); i++) {
        WCHAR *dst = (WCHAR *)str_cur;
        memcpy(dst, names[i].data(), names[i].size() * sizeof(WCHAR));
        dst[names[i].size()] = 0;
        AUTHZ_SOURCE_SCHEMA_REGISTRATION_ reg{};
        reg.szEventSourceName = dst;
        memcpy((BYTE *)buffer + i * sizeof(AUTHZ_SOURCE_SCHEMA_REGISTRATION_), &reg, sizeof(reg));
        str_cur += (names[i].size() + 1) * sizeof(WCHAR);
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzRegisterSecurityEventSource(DWORD flags, const WCHAR *source_name, HANDLE *provider)
{
    if (flags != 0 || !source_name || !provider || !tt_mem_writable(provider, sizeof(*provider))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *provider = nullptr;
    std::u16string name;
    if (!read_wstr_u16(source_name, name) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE h = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.event_providers)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        h = (HANDLE)(st.next_id++);
        st.event_providers.insert(h);
    }
    if (!tt_probe_poke_copy(provider, &h, sizeof h)) {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        st.event_providers.erase(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzUnregisterSecurityEventSource(DWORD flags, HANDLE *provider)
{
    if (flags != 0 || !provider || !tt_mem_writable(provider, sizeof(*provider))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    HANDLE cur = *provider;
    if (!cur) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = st.event_providers.find(cur);
        if (it == st.event_providers.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        st.event_providers.erase(it);
    }
    *provider = nullptr;
    return TRUE;
}

static CDECL BOOL tt_AuthzReportSecurityEvent(DWORD flags, HANDLE provider, DWORD audit_id, void *user_sid,
                                              DWORD count, ...)
{
    (void)flags; (void)audit_id; (void)count;
    if (!provider) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (user_sid && !probe_guest_sid_len(user_sid, nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::ScopedLock lk(st.mu);
    if (st.event_providers.find(provider) == st.event_providers.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzReportSecurityEventFromParams(DWORD flags, HANDLE provider, DWORD audit_id,
                                                         void *user_sid, void *params)
{
    (void)flags; (void)audit_id;
    if (!provider || !params || !tt_mem_readable(params, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (user_sid && !probe_guest_sid_len(user_sid, nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::ScopedLock lk(st.mu);
    if (st.event_providers.find(provider) == st.event_providers.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziAllocateAuditParams(void **ppParams, USHORT num_params)
{
    if (!ppParams || !tt_mem_writable(ppParams, sizeof(*ppParams))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *ppParams = nullptr;
    size_t sz = 32u + (size_t)num_params * 32u;
    void *mem = calloc(1, sz);
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        if (tt::try_hash_insert_probe(st.audit_params)) {
            my_gen = ++st.next_param_gen;
            st.audit_params[mem] = my_gen;
            ins_ok = true;
        }
    }
    if (!ins_ok) { free(mem); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_probe_poke_copy(ppParams, &mem, sizeof mem)) {
        bool owned = false;
        {
            auto &st = authz_state();
            tt::SysvScopedLock lk(st.mu);
            auto it = st.audit_params.find(mem);
            if (it != st.audit_params.end() && it->second == my_gen) {
                st.audit_params.erase(it);
                owned = true;
            }
        }
        if (owned) free(mem);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziFreeAuditParams(void *pParams)
{
    if (!pParams) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.audit_params.find(pParams);
    if (it == st.audit_params.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.audit_params.erase(it);
    free(pParams);
    return TRUE;
}

static WINAPI BOOL tt_AuthziCheckContextMembership(HANDLE client_context, void *sid, DWORD flags, BOOL *is_member)
{
    (void)flags;
    if (!is_member || !tt_mem_writable(is_member, sizeof(*is_member))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *is_member = FALSE;
    if (!client_context || !probe_guest_sid_len(sid, nullptr)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    AuthzClientCtx ctx;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        auto it = find_live_ctx(st, client_context);
        if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ctx = it->second;
    }
    *is_member = ctx_matches_sid(ctx, sid, false) ? TRUE : FALSE;
    return TRUE;
}

static WINAPI BOOL tt_AuthziInitializeAuditEventType(DWORD flags, USHORT category_id, USHORT audit_id,
                                                     USHORT param_count, HANDLE *event_type)
{
    (void)flags; (void)category_id; (void)audit_id; (void)param_count;
    if (!event_type || !tt_mem_writable(event_type, sizeof(*event_type))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *event_type = nullptr;
    HANDLE h = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.audit_event_types)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        h = (HANDLE)(st.next_id++);
        st.audit_event_types.insert(h);
    }
    if (!tt_probe_poke_copy(event_type, &h, sizeof h)) {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        st.audit_event_types.erase(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziModifyAuditEventType(DWORD flags, USHORT category_id, USHORT audit_id,
                                                 USHORT param_count, HANDLE event_type)
{
    (void)flags; (void)category_id; (void)audit_id; (void)param_count;
    if (!event_type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::ScopedLock lk(st.mu);
    if (st.audit_event_types.find(event_type) == st.audit_event_types.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziFreeAuditEventType(HANDLE event_type)
{
    if (!event_type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.audit_event_types.find(event_type);
    if (it == st.audit_event_types.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.audit_event_types.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthziInitializeAuditQueue(HANDLE rm, DWORD flags, DWORD high_water, DWORD low_water, HANDLE *queue)
{
    (void)rm; (void)flags; (void)high_water; (void)low_water;
    if (!queue || !tt_mem_writable(queue, sizeof(*queue))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    *queue = nullptr;
    HANDLE h = nullptr;
    {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.audit_queues)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        h = (HANDLE)(st.next_id++);
        st.audit_queues.insert(h);
    }
    if (!tt_probe_poke_copy(queue, &h, sizeof h)) {
        auto &st = authz_state();
        tt::SysvScopedLock lk(st.mu);
        st.audit_queues.erase(h);
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziModifyAuditQueue(HANDLE queue, DWORD flags, DWORD high_water, DWORD low_water,
                                             DWORD thread_prio, DWORD reserved)
{
    (void)flags; (void)high_water; (void)low_water; (void)thread_prio; (void)reserved;
    if (!queue) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::ScopedLock lk(st.mu);
    if (st.audit_queues.find(queue) == st.audit_queues.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziFreeAuditQueue(HANDLE queue)
{
    if (!queue) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    auto it = st.audit_queues.find(queue);
    if (it == st.audit_queues.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.audit_queues.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthziInitializeAuditEvent(DWORD flags, HANDLE rm, HANDLE event_type, void *audit_params,
                                                 HANDLE audit_queue, DWORD timeout, WCHAR *op_type, WCHAR *obj_type,
                                                 WCHAR *obj_name, WCHAR *add_info, HANDLE *audit_event)
{
    (void)rm; (void)audit_params; (void)audit_queue; (void)timeout;
    return tt_AuthzInitializeObjectAccessAuditEvent(flags, event_type, op_type, obj_type, obj_name, add_info, audit_event, 0);
}

static WINAPI BOOL tt_AuthziModifyAuditEvent(DWORD flags, HANDLE audit_event, HANDLE event_type, void *audit_params,
                                             HANDLE audit_queue, DWORD timeout, WCHAR *add_info)
{
    (void)flags; (void)event_type; (void)audit_params; (void)audit_queue; (void)timeout;
    if (!audit_event) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string tmp;
    if (!read_wstr_u16(add_info, tmp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::SysvScopedLock lk(st.mu);
    if (st.audit_events.find(audit_event) == st.audit_events.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziModifyAuditEvent2(DWORD flags, HANDLE audit_event, HANDLE event_type, void *audit_params,
                                              HANDLE audit_queue, DWORD timeout, WCHAR *add_info, WCHAR *add_info2)
{
    std::u16string tmp;
    if (!read_wstr_u16(add_info2, tmp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_AuthziModifyAuditEvent(flags, audit_event, event_type, audit_params, audit_queue, timeout, add_info);
}

static WINAPI BOOL tt_AuthziLogAuditEvent(DWORD flags, HANDLE audit_event, void *reserved)
{
    (void)flags; (void)reserved;
    if (!audit_event) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    tt::ScopedLock lk(st.mu);
    if (st.audit_events.find(audit_event) == st.audit_events.end()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static CDECL BOOL tt_AuthziInitializeAuditParams(DWORD flags, void **ppParams, void **ppBuf, const WCHAR *szFormat, ...)
{
    (void)flags;
    if (!ppParams || !tt_mem_writable(ppParams, sizeof(*ppParams))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (ppBuf && !tt_mem_writable(ppBuf, sizeof(*ppBuf))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::u16string tmp;
    if (!read_wstr_u16(szFormat, tmp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (ppBuf) *ppBuf = nullptr;
    return tt_AuthziAllocateAuditParams(ppParams, 0);
}

static CDECL BOOL tt_AuthziInitializeAuditParamsWithRM(DWORD flags, HANDLE rm, DWORD num_params, void *pParams, ...)
{
    (void)flags; (void)rm; (void)num_params;
    if (!pParams || !tt_mem_writable(pParams, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziInitializeAuditParamsFromArray(DWORD flags, HANDLE rm, USHORT num_params,
                                                           void *pParams, void *pParamArray)
{
    (void)flags; (void)rm; (void)num_params;
    if (!pParams || !tt_mem_writable(pParams, sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (num_params > 0 && (!pParamArray || !tt_mem_readable(pParamArray, sizeof(DWORD)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthziInitializeContextFromSid(DWORD flags, void *user_sid, HANDLE rm, int64_t *exp_time,
                                                     LUID_AUTHZ_ id, void *dyn_args, HANDLE *out_ctx)
{
    return tt_AuthzInitializeContextFromSid(flags, user_sid, rm, exp_time, id, dyn_args, out_ctx);
}

static WINAPI BOOL tt_AuthziGenerateAdminAlertAuditW(HANDLE rm, const WCHAR *source_name, DWORD audit_id, void *params)
{
    (void)rm; (void)audit_id; (void)params;
    std::u16string name;
    if (!source_name || !read_wstr_u16(source_name, name) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static CDECL BOOL tt_AuthziSourceAudit(DWORD flags, DWORD category_id, DWORD audit_id, const WCHAR *source_name, ...)
{
    (void)flags; (void)category_id; (void)audit_id;
    std::u16string name;
    if (!source_name || !read_wstr_u16(source_name, name) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

/* ============================================================================
 * 2. ntdsapi.dll
 * ============================================================================ */

constexpr DWORD ERR_NO_SUCH_DOMAIN_         = 1355u;
constexpr DWORD ERR_BUFFER_OVERFLOW_        = 111u;
constexpr DWORD DS_NAME_FLAG_SYNTACTICAL_   = 0x00000001u;
constexpr DWORD DS_NAME_NO_ERROR_           = 0u;
constexpr DWORD DS_NAME_ERROR_NOT_FOUND_    = 2u;
constexpr DWORD DS_NAME_ERROR_NO_SYNTACTICAL_MAPPING_ = 6u;

enum : DWORD {
    DS_UNKNOWN_NAME_        = 0,
    DS_FQDN_1779_NAME_      = 1,
    DS_NT4_ACCOUNT_NAME_    = 2,
    DS_DISPLAY_NAME_        = 3,
    DS_UNIQUE_ID_NAME_      = 6,
    DS_CANONICAL_NAME_      = 7,
    DS_USER_PRINCIPAL_NAME_ = 8,
    DS_CANONICAL_NAME_EX_   = 9,
};

struct DS_NAME_RESULT_ITEMA_ {
    DWORD status;
    char *pDomain;
    char *pName;
};

struct DS_NAME_RESULTA_ {
    DWORD                 cItems;
    DS_NAME_RESULT_ITEMA_ *rItems;
};

struct DS_NAME_RESULT_ITEMW_ {
    DWORD  status;
    WCHAR *pDomain;
    WCHAR *pName;
};

struct DS_NAME_RESULTW_ {
    DWORD                  cItems;
    DS_NAME_RESULT_ITEMW_ *rItems;
};

struct DsAllocState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    uint64_t next_gen = 0;
    std::unordered_map<void *, uint64_t> spn_allocs;
    std::unordered_map<void *, uint64_t> res_allocs;
    std::unordered_set<void *> dc_info_allocs;
    std::unordered_set<void *> schema_guid_allocs;
    std::unordered_set<void *> replica_info_allocs;
    std::unordered_map<void *, std::pair<size_t, uint64_t>> cred_allocs;
};
static inline DsAllocState &ds_alloc_state() { return LazySingleton<DsAllocState>::get(); }

struct SEC_WINNT_AUTH_IDENTITY_W_DS_ {
    WCHAR *User;
    ULONG  UserLength;
    WCHAR *Domain;
    ULONG  DomainLength;
    WCHAR *Password;
    ULONG  PasswordLength;
    ULONG  Flags;
};

struct GUID_DS_ {
    uint32_t Data1;
    uint16_t Data2;
    uint16_t Data3;
    uint8_t  Data4[8];
};
static_assert(sizeof(GUID_DS_) == 16);

constexpr DWORD DS_MANGLE_UNKNOWN_                = 0u;
constexpr DWORD DS_MANGLE_OBJECT_RDN_FOR_DELETION_      = 1u;
constexpr DWORD DS_MANGLE_OBJECT_RDN_FOR_NAME_CONFLICT_ = 2u;

static bool is_valid_port_str(const std::string &s, size_t start)
{
    if (start >= s.size()) return false;
    uint64_t port = 0;
    for (size_t i = start; i < s.size(); i++) {
        if (s[i] < '0' || s[i] > '9') return false;
        port = port * 10 + (uint64_t)(s[i] - '0');
        if (port > 65535) return false;
    }
    return true;
}

static bool is_ip_literal_u16(const std::u16string &s)
{
    std::string a = tt_u16_to_utf8(s);
    if (a.empty()) return false;
    struct in_addr v4{};
    struct in6_addr v6{};
    if (inet_pton(AF_INET, a.c_str(), &v4) == 1) return true;
    if (inet_pton(AF_INET6, a.c_str(), &v6) == 1) return true;
    /* IPv4 with optional :port (Windows WSAStringToAddress behavior in DsMakeSpn) */
    size_t colon = a.rfind(':');
    if (colon != std::string::npos && a.find(':') == colon && is_valid_port_str(a, colon + 1)) {
        if (inet_pton(AF_INET, a.substr(0, colon).c_str(), &v4) == 1) return true;
    }
    /* IPv6 with optional %scope or [addr]:port */
    std::string h6 = a;
    if (h6.front() == '[') {
        size_t br = h6.find(']');
        if (br == std::string::npos || br <= 1) return false;
        if (br + 1 < h6.size()) {
            if (h6[br + 1] != ':' || !is_valid_port_str(h6, br + 2)) return false;
        }
        h6 = h6.substr(1, br - 1);
    }
    size_t pct = h6.find('%');
    if (pct != std::string::npos && pct + 1 < h6.size()) {
        bool ok = true;
        for (size_t i = pct + 1; i < h6.size(); i++) {
            if (h6[i] < '0' || h6[i] > '9') { ok = false; break; }
        }
        if (ok && inet_pton(AF_INET6, h6.substr(0, pct).c_str(), &v6) == 1) return true;
    }
    if (h6 != a && inet_pton(AF_INET6, h6.c_str(), &v6) == 1) return true;
    return false;
}

static bool has_slash_or_empty(const std::u16string &s)
{
    return s.empty() || s.find(u'/') != std::u16string::npos;
}

static WINAPI DWORD tt_DsBindW(const WCHAR *controller, const WCHAR *domain, HANDLE *phDS)
{
    if (!phDS || !tt_mem_writable(phDS, sizeof(*phDS))) return ERROR_INVALID_PARAMETER;
    *phDS = nullptr;
    std::u16string ctrl, dom;
    if (!read_wstr_u16(controller, ctrl) || !read_wstr_u16(domain, dom))
        return ERROR_INVALID_PARAMETER;
    if (!ctrl.empty() && !dom.empty()) return ERROR_INVALID_PARAMETER;
    /* Standalone workstation: no Active Directory Domain Controller available */
    tt_set_last_error(ERROR_SUCCESS);
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsBindA(const char *controller, const char *domain, HANDLE *phDS)
{
    if (!phDS || !tt_mem_writable(phDS, sizeof(*phDS))) return ERROR_INVALID_PARAMETER;
    *phDS = nullptr;
    std::string ctrl, dom;
    if (!read_astr_std(controller, ctrl) || !read_astr_std(domain, dom))
        return ERROR_INVALID_PARAMETER;
    if (!ctrl.empty() && !dom.empty()) return ERROR_INVALID_PARAMETER;
    tt_set_last_error(ERROR_SUCCESS);
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsUnBindW(HANDLE *phDS)
{
    if (!phDS || !tt_mem_writable(phDS, sizeof(*phDS))) return ERROR_INVALID_PARAMETER;
    *phDS = nullptr;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsUnBindA(HANDLE *phDS) { return tt_DsUnBindW(phDS); }

static WINAPI DWORD tt_DsMakeSpnW(const WCHAR *svc_class, const WCHAR *svc_name, const WCHAR *inst_name,
                                  USHORT inst_port, const WCHAR *referrer, DWORD *spn_length, WCHAR *spn)
{
    if (!svc_class || !svc_name || !spn_length || !tt_mem_writable(spn_length, sizeof(*spn_length)))
        return ERROR_INVALID_PARAMETER;
    std::u16string cls, sname, iname, ref;
    bool oom = false;
    if (!read_wstr_u16(svc_class, cls, SIZE_MAX, &oom) || !read_wstr_u16(svc_name, sname, SIZE_MAX, &oom) ||
        !read_wstr_u16(inst_name, iname, SIZE_MAX, &oom) || !read_wstr_u16(referrer, ref, SIZE_MAX, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (has_slash_or_empty(cls) || sname.empty()) return ERROR_INVALID_PARAMETER;

    size_t est = 0;
    if (!tt::checked_add(cls.size(), (size_t)1, &est) ||
        !tt::checked_add(est, (!iname.empty() ? iname.size() : sname.size()), &est) ||
        !tt::checked_add(est, (size_t)16, &est) ||
        (!iname.empty() && !tt::checked_add(est, sname.size() + 1, &est)) ||
        (!ref.empty() && !tt::checked_add(est, ref.size() + 1, &est)))
        return ERROR_NOT_ENOUGH_MEMORY;
    std::u16string out;
    if (!tt::try_str_reserve(out, est)) return ERROR_NOT_ENOUGH_MEMORY;
    out = cls;
    out.push_back(u'/');
    out += !iname.empty() ? iname : sname;
    if (inst_port != 0) {
        char pbuf[16];
        snprintf(pbuf, sizeof(pbuf), ":%u", (unsigned)inst_port);
        for (const char *p = pbuf; *p; p++) out.push_back((char16_t)*p);
    }
    if (!iname.empty()) {
        out.push_back(u'/');
        out += sname;
    }
    if (!ref.empty() && is_ip_literal_u16(sname)) {
        out.push_back(u'/');
        out += ref;
    }

    DWORD need = (DWORD)(out.size() + 1);
    if (!spn || *spn_length < need) {
        *spn_length = need;
        return ERR_BUFFER_OVERFLOW_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(spn, bytes))
        return ERROR_INVALID_PARAMETER;
    memcpy(spn, out.data(), out.size() * sizeof(WCHAR));
    spn[out.size()] = 0;
    *spn_length = need;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsMakeSpnA(const char *svc_class, const char *svc_name, const char *inst_name,
                                  USHORT inst_port, const char *referrer, DWORD *spn_length, char *spn)
{
    if (!svc_class || !svc_name || !spn_length || !tt_mem_writable(spn_length, sizeof(*spn_length)))
        return ERROR_INVALID_PARAMETER;
    std::string cls_a, sname_a, iname_a, ref_a;
    bool oom = false;
    if (!read_astr_std(svc_class, cls_a, SIZE_MAX, &oom) || !read_astr_std(svc_name, sname_a, SIZE_MAX, &oom) ||
        !read_astr_std(inst_name, iname_a, SIZE_MAX, &oom) || !read_astr_std(referrer, ref_a, SIZE_MAX, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    std::u16string cls_w, sname_w, iname_w, ref_w;
    if (!tt_acp_to_u16(cls_a.data(), cls_a.size(), cls_w) ||
        !tt_acp_to_u16(sname_a.data(), sname_a.size(), sname_w) ||
        !tt_acp_to_u16(iname_a.data(), iname_a.size(), iname_w) ||
        !tt_acp_to_u16(ref_a.data(), ref_a.size(), ref_w))
        return ERROR_NOT_ENOUGH_MEMORY;

    auto to_wvec = [](const std::u16string &src, std::vector<WCHAR> &dst) -> bool {
        size_t n1 = 0;
        if (!tt::checked_add(src.size(), (size_t)1, &n1) || !tt::try_vec_grow(dst, n1)) return false;
        dst.assign(src.begin(), src.end());
        dst.push_back(0);
        return true;
    };
    std::vector<WCHAR> cw, sw, iw, rw;
    if (!to_wvec(cls_w, cw) || !to_wvec(sname_w, sw) || !to_wvec(iname_w, iw) || !to_wvec(ref_w, rw))
        return ERROR_NOT_ENOUGH_MEMORY;

    DWORD wlen = 0;
    DWORD rc = tt_DsMakeSpnW(cw.data(), sw.data(), inst_name ? iw.data() : nullptr,
                             inst_port, referrer ? rw.data() : nullptr, &wlen, nullptr);
    if (rc != ERR_BUFFER_OVERFLOW_) return rc;
    std::vector<WCHAR> wout;
    if (!tt::try_vec_grow(wout, wlen)) return ERROR_NOT_ENOUGH_MEMORY;
    wout.resize(wlen);
    rc = tt_DsMakeSpnW(cw.data(), sw.data(), inst_name ? iw.data() : nullptr,
                       inst_port, referrer ? rw.data() : nullptr, &wlen, wout.data());
    if (rc != ERROR_SUCCESS) return rc;

    std::string aout;
    if (!tt_u16_to_acp((const char16_t *)wout.data(), wlen > 0 ? wlen - 1 : 0, aout))
        return ERROR_NOT_ENOUGH_MEMORY;
    DWORD need = (DWORD)(aout.size() + 1);
    if (!spn || *spn_length < need) {
        *spn_length = need;
        return ERR_BUFFER_OVERFLOW_;
    }
    if (!tt_mem_writable(spn, need)) return ERROR_INVALID_PARAMETER;
    memcpy(spn, aout.c_str(), need);
    *spn_length = need;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsClientMakeSpnForTargetServerW(const WCHAR *svc_class, const WCHAR *svc_name,
                                                       DWORD *buflen, WCHAR *buf)
{
    if (!svc_class || !svc_name || !buflen || !tt_mem_writable(buflen, sizeof(*buflen))) {
        tt_set_last_error(ERROR_SUCCESS);
        return ERROR_INVALID_PARAMETER;
    }
    std::u16string cls, name;
    bool oom = false;
    if (!read_wstr_u16(svc_class, cls, SIZE_MAX, &oom) || !read_wstr_u16(svc_name, name, SIZE_MAX, &oom)) {
        tt_set_last_error(ERROR_SUCCESS);
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    }
    if (name.empty() || name.find(u'\\') != std::u16string::npos || name.find(u':') != std::u16string::npos) {
        tt_set_last_error(ERROR_SUCCESS);
        return 1212u /* ERROR_INVALID_DOMAINNAME */;
    }
    if (has_slash_or_empty(cls)) {
        tt_set_last_error(ERROR_SUCCESS);
        return ERROR_INVALID_PARAMETER;
    }

    size_t out_len = 0;
    if (!tt::checked_add(cls.size(), (size_t)1, &out_len) || !tt::checked_add(out_len, name.size(), &out_len))
        return ERROR_NOT_ENOUGH_MEMORY;
    std::u16string out;
    if (!tt::try_str_reserve(out, out_len)) return ERROR_NOT_ENOUGH_MEMORY;
    out = cls;
    out.push_back(u'/');
    out += name;
    DWORD need = (DWORD)(out.size() + 1);
    if (!buf || *buflen < need) {
        *buflen = need;
        return ERR_BUFFER_OVERFLOW_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return ERROR_INVALID_PARAMETER;
    memcpy(buf, out.data(), out.size() * sizeof(WCHAR));
    buf[out.size()] = 0;
    *buflen = need;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsGetSpnA(DWORD svc_type, const char *svc_class, const char *svc_name, USHORT inst_port,
                                 USHORT n_inst, const char **inst_names, const USHORT *inst_ports,
                                 DWORD *pcSpn, char ***ppszSpn)
{
    if (!svc_class || !pcSpn || !ppszSpn || !tt_mem_writable(pcSpn, sizeof(*pcSpn)) ||
        !tt_mem_writable(ppszSpn, sizeof(*ppszSpn)))
        return ERROR_INVALID_PARAMETER;
    *pcSpn = 0;
    *ppszSpn = nullptr;
    if (svc_type > 5) return ERROR_INVALID_PARAMETER;
    std::string cls, sname;
    bool oom = false;
    if (!read_astr_std(svc_class, cls, SIZE_MAX, &oom) || cls.empty() || cls.find('/') != std::string::npos)
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (!read_astr_std(svc_name, sname, SIZE_MAX, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;

    /* Default host name when service/instance name omitted */
    std::string host = sname;
    if (host.empty()) {
        char hbuf[256] = {};
        DWORD hlen = sizeof(hbuf);
        using gcn_t = BOOL (WINAPI *)(char *, DWORD *);
        auto pGCN = sec_api<gcn_t>("kernel32", "GetComputerNameA");
        if (pGCN && pGCN(hbuf, &hlen) && hlen > 0) host.assign(hbuf, hlen);
        else host = "LOCALHOST";
    }

    std::vector<std::string> spns;
    if (n_inst > 0) {
        if (inst_names && !tt_mem_readable(inst_names, (size_t)n_inst * sizeof(char *))) return ERROR_INVALID_PARAMETER;
        if (inst_ports && !tt_mem_readable(inst_ports, (size_t)n_inst * sizeof(USHORT))) return ERROR_INVALID_PARAMETER;
        for (USHORT i = 0; i < n_inst; i++) {
            std::string inst;
            bool inst_oom = false;
            if (inst_names && (!inst_names[i] || !read_astr_std(inst_names[i], inst, SIZE_MAX, &inst_oom))) {
                if (inst_oom) return ERROR_NOT_ENOUGH_MEMORY;
                tt_set_last_error(203u /* ERROR_ENVVAR_NOT_FOUND */);
                return ERROR_INVALID_PARAMETER;
            }
            USHORT port = inst_ports ? inst_ports[i] : inst_port;
            DWORD len = 0;
            tt_DsMakeSpnA(cls.c_str(), host.c_str(), inst.empty() ? nullptr : inst.c_str(), port, nullptr, &len, nullptr);
            if (len > 0) {
                std::string s;
                if (!tt::try_str_reset_resize(s, len)) return ERROR_NOT_ENOUGH_MEMORY;
                if (tt_DsMakeSpnA(cls.c_str(), host.c_str(), inst.empty() ? nullptr : inst.c_str(), port, nullptr, &len, &s[0]) == ERROR_SUCCESS) {
                    s.resize(len - 1);
                    if (!tt::try_vec_grow(spns, spns.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
                    spns.push_back(std::move(s));
                }
            }
        }
    } else {
        DWORD len = 0;
        tt_DsMakeSpnA(cls.c_str(), host.c_str(), nullptr, inst_port, nullptr, &len, nullptr);
        if (len > 0) {
            std::string s;
            if (!tt::try_str_reset_resize(s, len)) return ERROR_NOT_ENOUGH_MEMORY;
            if (tt_DsMakeSpnA(cls.c_str(), host.c_str(), nullptr, inst_port, nullptr, &len, &s[0]) == ERROR_SUCCESS) {
                s.resize(len - 1);
                if (!tt::try_vec_grow(spns, spns.size() + 1)) return ERROR_NOT_ENOUGH_MEMORY;
                spns.push_back(std::move(s));
            }
        }
    }

    if (spns.empty()) return ERROR_INVALID_PARAMETER;
    size_t ptrs_sz = 0, total = 0;
    if (!tt::checked_mul(spns.size(), sizeof(char *), &ptrs_sz)) return ERROR_NOT_ENOUGH_MEMORY;
    total = ptrs_sz;
    for (const auto &s : spns) {
        if (!tt::checked_add(total, s.size() + 1, &total)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    BYTE *blk = (BYTE *)calloc(1, total);
    if (!blk) return ERROR_NOT_ENOUGH_MEMORY;
    char **arr = (char **)blk;
    char *p = (char *)(blk + ptrs_sz);
    for (size_t i = 0; i < spns.size(); i++) {
        arr[i] = p;
        memcpy(p, spns[i].c_str(), spns[i].size() + 1);
        p += spns[i].size() + 1;
    }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        if (tt::try_hash_insert_probe(ds.spn_allocs)) {
            my_gen = ++ds.next_gen;
            ds.spn_allocs[arr] = my_gen;
            ins_ok = true;
        }
    }
    if (!ins_ok) { free(blk); return ERROR_NOT_ENOUGH_MEMORY; }
    DWORD cnt = (DWORD)spns.size();
    if (!tt_probe_poke_copy(pcSpn, &cnt, sizeof cnt) || !tt_probe_poke_copy(ppszSpn, &arr, sizeof arr)) {
        bool owned = false;
        {
            auto &ds = ds_alloc_state();
            tt::SysvScopedLock lk(ds.mu);
            auto it = ds.spn_allocs.find(arr);
            if (it != ds.spn_allocs.end() && it->second == my_gen) {
                ds.spn_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) free(blk);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI void tt_DsFreeSpnArrayA(DWORD cSpn, char **rpszSpn)
{
    (void)cSpn;
    if (!rpszSpn) return;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        owned = ds.spn_allocs.erase(rpszSpn) > 0;
    }
    if (owned) free(rpszSpn);
}

static WINAPI DWORD tt_DsServerRegisterSpnW(DWORD operation, const WCHAR *svc_class, const WCHAR *user_dn)
{
    if (operation > 2) return ERROR_INVALID_PARAMETER;
    std::u16string cls, dn;
    if (!svc_class || !read_wstr_u16(svc_class, cls) || cls.empty()) return ERROR_INVALID_PARAMETER;
    if (!read_wstr_u16(user_dn, dn)) return ERROR_INVALID_PARAMETER;
    tt_set_last_error(ERROR_SUCCESS);
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsServerRegisterSpnA(DWORD operation, const char *svc_class, const char *user_dn)
{
    if (operation > 2) return ERROR_INVALID_PARAMETER;
    std::string cls, dn;
    if (!svc_class || !read_astr_std(svc_class, cls) || cls.empty()) return ERROR_INVALID_PARAMETER;
    if (!read_astr_std(user_dn, dn)) return ERROR_INVALID_PARAMETER;
    tt_set_last_error(ERROR_SUCCESS);
    return ERR_NO_SUCH_DOMAIN_;
}

/* Pure syntactic cracking for FQDN/Canonical/NT4/UPN formats */
static DWORD crack_single_name_u16(DWORD offered, DWORD desired, const std::u16string &in,
                                   std::u16string &dom_out, std::u16string &name_out, bool *oom)
{
    *oom = false;
    dom_out.clear();
    name_out.clear();
    if (in.empty()) return DS_NAME_ERROR_NOT_FOUND_;
    if (offered == desired && offered != DS_UNKNOWN_NAME_) {
        if (!tt::try_str_reset_resize(name_out, in.size())) { *oom = true; return 0; }
        memcpy(name_out.data(), in.data(), in.size() * sizeof(char16_t));
        return DS_NAME_NO_ERROR_;
    }
    auto push_view = [&](std::vector<std::u16string_view> &v, std::u16string_view sv) -> bool {
        if (v.size() == v.capacity()) {
            size_t next_cap = v.capacity() ? v.capacity() * 2 : 4;
            size_t bytes = 0;
            if (next_cap < v.capacity() ||
                !tt::checked_mul(next_cap, sizeof(std::u16string_view), &bytes) ||
                !tt::try_alloc_probe(bytes))
                return false;
        }
        v.push_back(sv);
        return true;
    };
    /* Syntactic DN -> Canonical / CanonicalEx (e.g. "CN=Alice,OU=Users,DC=corp,DC=local" -> "corp.local/Users/Alice") */
    if ((offered == DS_FQDN_1779_NAME_ || offered == DS_UNKNOWN_NAME_) &&
        (desired == DS_CANONICAL_NAME_ || desired == DS_CANONICAL_NAME_EX_) &&
        in.find(u'=') != std::u16string::npos) {
        std::u16string_view sv(in);
        std::vector<std::u16string_view> dcs, path;
        size_t pos = 0;
        while (pos < sv.size()) {
            size_t comma = sv.find(u',', pos);
            std::u16string_view tok = (comma == std::u16string_view::npos) ? sv.substr(pos) : sv.substr(pos, comma - pos);
            pos = (comma == std::u16string_view::npos) ? sv.size() : comma + 1;
            size_t skip = tok.find_first_not_of(u' ');
            if (skip == std::u16string_view::npos) continue;
            tok.remove_prefix(skip);
            size_t eq = tok.find(u'=');
            if (eq == std::u16string_view::npos) continue;
            std::u16string_view k = tok.substr(0, eq), v = tok.substr(eq + 1);
            if (k.size() == 2 && (k[0] == u'D' || k[0] == u'd') && (k[1] == u'C' || k[1] == u'c')) {
                if (!push_view(dcs, v)) { *oom = true; return 0; }
            } else {
                if (!push_view(path, v)) { *oom = true; return 0; }
            }
        }
        if (dcs.empty()) return DS_NAME_ERROR_NO_SYNTACTICAL_MAPPING_;
        size_t dom_len = 0;
        for (size_t i = 0; i < dcs.size(); i++) {
            if (i && !tt::checked_add(dom_len, (size_t)1, &dom_len)) { *oom = true; return 0; }
            if (!tt::checked_add(dom_len, dcs[i].size(), &dom_len)) { *oom = true; return 0; }
        }
        if (!tt::try_str_reserve(dom_out, dom_len)) { *oom = true; return 0; }
        for (size_t i = 0; i < dcs.size(); i++) {
            if (i) dom_out.push_back(u'.');
            dom_out.append(dcs[i].data(), dcs[i].size());
        }
        size_t name_len = dom_len;
        if (path.empty()) {
            if (!tt::checked_add(name_len, (size_t)1, &name_len)) { *oom = true; return 0; }
        } else {
            for (const auto &p : path) {
                if (!tt::checked_add(name_len, (size_t)1, &name_len) ||
                    !tt::checked_add(name_len, p.size(), &name_len)) { *oom = true; return 0; }
            }
        }
        if (!tt::try_str_reserve(name_out, name_len)) { *oom = true; return 0; }
        name_out.append(dom_out.data(), dom_out.size());
        if (path.empty()) {
            name_out.push_back(u'/');
        } else {
            for (size_t i = path.size(); i-- > 0;) {
                name_out.push_back((desired == DS_CANONICAL_NAME_EX_ && i == 0) ? u'\n' : u'/');
                name_out.append(path[i].data(), path[i].size());
            }
        }
        return DS_NAME_NO_ERROR_;
    }
    /* NT4 "DOM\User" <-> UPN "User@DOM" */
    if ((offered == DS_NT4_ACCOUNT_NAME_ || offered == DS_UNKNOWN_NAME_) && desired == DS_USER_PRINCIPAL_NAME_) {
        size_t sl = in.find(u'\\');
        if (sl != std::u16string::npos && sl > 0 && sl + 1 < in.size()) {
            size_t user_len = in.size() - (sl + 1), name_len = 0;
            if (!tt::checked_add(user_len, (size_t)1, &name_len) ||
                !tt::checked_add(name_len, sl, &name_len) ||
                !tt::try_str_reset_resize(dom_out, sl) ||
                !tt::try_str_reserve(name_out, name_len)) { *oom = true; return 0; }
            memcpy(dom_out.data(), in.data(), sl * sizeof(char16_t));
            name_out.append(in.data() + sl + 1, user_len);
            name_out.push_back(u'@');
            name_out.append(dom_out.data(), sl);
            return DS_NAME_NO_ERROR_;
        }
    }
    if ((offered == DS_USER_PRINCIPAL_NAME_ || offered == DS_UNKNOWN_NAME_) && desired == DS_NT4_ACCOUNT_NAME_) {
        size_t at = in.rfind(u'@');
        if (at != std::u16string::npos && at > 0 && at + 1 < in.size()) {
            size_t dom_len = in.size() - (at + 1), name_len = 0;
            if (!tt::checked_add(dom_len, (size_t)1, &name_len) ||
                !tt::checked_add(name_len, at, &name_len) ||
                !tt::try_str_reset_resize(dom_out, dom_len) ||
                !tt::try_str_reserve(name_out, name_len)) { *oom = true; return 0; }
            memcpy(dom_out.data(), in.data() + at + 1, dom_len * sizeof(char16_t));
            name_out.append(dom_out.data(), dom_len);
            name_out.push_back(u'\\');
            name_out.append(in.data(), at);
            return DS_NAME_NO_ERROR_;
        }
    }
    return DS_NAME_ERROR_NO_SYNTACTICAL_MAPPING_;
}

static WINAPI DWORD tt_DsCrackNamesW(HANDLE hDS, DWORD flags, DWORD offered, DWORD desired, DWORD cNames,
                                     const WCHAR **rpNames, DS_NAME_RESULTW_ **ppResult)
{
    if (!ppResult || !tt_mem_writable(ppResult, sizeof(*ppResult))) return ERROR_INVALID_PARAMETER;
    *ppResult = nullptr;
    if (!(flags & DS_NAME_FLAG_SYNTACTICAL_) && !hDS) return ERROR_INVALID_HANDLE;
    size_t ptr_bytes = 0;
    if (!cNames || !rpNames || !tt::checked_mul((size_t)cNames, sizeof(const WCHAR *), &ptr_bytes) ||
        !tt_mem_readable(rpNames, ptr_bytes))
        return ERROR_INVALID_PARAMETER;

    struct Item { DWORD st; std::u16string dom; std::u16string name; };
    size_t vec_bytes = 0;
    if (!tt::checked_mul((size_t)cNames, sizeof(Item), &vec_bytes) || !tt::try_alloc_probe(vec_bytes))
        return ERROR_NOT_ENOUGH_MEMORY;
    std::vector<Item> items(cNames);
    size_t str_chars = 0;
    for (DWORD i = 0; i < cNames; i++) {
        const WCHAR *np = nullptr;
        if (!tt_peek_copy(&np, rpNames + i, sizeof(np)) || !np) return ERROR_INVALID_PARAMETER;
        size_t len = 0, copy_bytes = 0;
        if (!tt_peek_len(np, &len)) return ERROR_INVALID_PARAMETER;
        std::u16string in;
        if (len > 0) {
            if (!tt::checked_mul(len, sizeof(char16_t), &copy_bytes) || !tt::try_str_reset_resize(in, len))
                return ERROR_NOT_ENOUGH_MEMORY;
            if (!tt_peek_copy(in.data(), np, copy_bytes)) return ERROR_INVALID_PARAMETER;
        }
        bool oom = false;
        items[i].st = (flags & DS_NAME_FLAG_SYNTACTICAL_)
            ? crack_single_name_u16(offered, desired, in, items[i].dom, items[i].name, &oom)
            : DS_NAME_ERROR_NOT_FOUND_;
        if (oom) return ERROR_NOT_ENOUGH_MEMORY;
        if (!items[i].dom.empty()) {
            if (!tt::checked_add(str_chars, items[i].dom.size(), &str_chars) ||
                !tt::checked_add(str_chars, (size_t)1, &str_chars))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!items[i].name.empty()) {
            if (!tt::checked_add(str_chars, items[i].name.size(), &str_chars) ||
                !tt::checked_add(str_chars, (size_t)1, &str_chars))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    size_t items_sz = 0, str_sz = 0, total = 0;
    if (!tt::checked_mul(items.size(), sizeof(DS_NAME_RESULT_ITEMW_), &items_sz) ||
        !tt::checked_mul(str_chars, sizeof(WCHAR), &str_sz) ||
        !tt::checked_add(sizeof(DS_NAME_RESULTW_), items_sz, &total) ||
        !tt::checked_add(total, str_sz, &total))
        return ERROR_NOT_ENOUGH_MEMORY;

    BYTE *blk = (BYTE *)calloc(1, total);
    if (!blk) return ERROR_NOT_ENOUGH_MEMORY;
    auto *res = (DS_NAME_RESULTW_ *)blk;
    auto *arr = cNames ? (DS_NAME_RESULT_ITEMW_ *)(blk + sizeof(DS_NAME_RESULTW_)) : nullptr;
    auto *sp  = (WCHAR *)(blk + sizeof(DS_NAME_RESULTW_) + items_sz);
    res->cItems = cNames;
    res->rItems = arr;
    for (DWORD i = 0; i < cNames; i++) {
        arr[i].status = items[i].st;
        if (!items[i].dom.empty()) {
            arr[i].pDomain = sp;
            memcpy(sp, items[i].dom.data(), items[i].dom.size() * sizeof(WCHAR));
            sp[items[i].dom.size()] = 0;
            sp += items[i].dom.size() + 1;
        }
        if (!items[i].name.empty()) {
            arr[i].pName = sp;
            memcpy(sp, items[i].name.data(), items[i].name.size() * sizeof(WCHAR));
            sp[items[i].name.size()] = 0;
            sp += items[i].name.size() + 1;
        }
    }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        if (tt::try_hash_insert_probe(ds.res_allocs)) {
            my_gen = ++ds.next_gen;
            ds.res_allocs[res] = my_gen;
            ins_ok = true;
        }
    }
    if (!ins_ok) { free(res); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_probe_poke_copy(ppResult, &res, sizeof res)) {
        bool owned = false;
        {
            auto &ds = ds_alloc_state();
            tt::SysvScopedLock lk(ds.mu);
            auto it = ds.res_allocs.find(res);
            if (it != ds.res_allocs.end() && it->second == my_gen) {
                ds.res_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) free(res);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsCrackNamesA(HANDLE hDS, DWORD flags, DWORD offered, DWORD desired, DWORD cNames,
                                     const char **rpNames, DS_NAME_RESULTA_ **ppResult)
{
    if (!ppResult || !tt_mem_writable(ppResult, sizeof(*ppResult))) return ERROR_INVALID_PARAMETER;
    *ppResult = nullptr;
    if (!(flags & DS_NAME_FLAG_SYNTACTICAL_) && !hDS) return ERROR_INVALID_HANDLE;
    size_t ptr_bytes = 0;
    if (!cNames || !rpNames || !tt::checked_mul((size_t)cNames, sizeof(const char *), &ptr_bytes) ||
        !tt_mem_readable(rpNames, ptr_bytes))
        return ERROR_INVALID_PARAMETER;

    struct Item { DWORD st; std::string dom; std::string name; };
    size_t vec_bytes = 0;
    if (!tt::checked_mul((size_t)cNames, sizeof(Item), &vec_bytes) || !tt::try_alloc_probe(vec_bytes))
        return ERROR_NOT_ENOUGH_MEMORY;
    std::vector<Item> items(cNames);
    size_t str_bytes = 0;
    for (DWORD i = 0; i < cNames; i++) {
        const char *np = nullptr;
        if (!tt_peek_copy(&np, rpNames + i, sizeof(np)) || !np) return ERROR_INVALID_PARAMETER;
        size_t len = 0;
        if (!tt_peek_len(np, &len)) return ERROR_INVALID_PARAMETER;
        std::string in_a;
        if (len > 0) {
            if (!tt::try_str_reset_resize(in_a, len)) return ERROR_NOT_ENOUGH_MEMORY;
            if (!tt_peek_copy(in_a.data(), np, len)) return ERROR_INVALID_PARAMETER;
        }
        std::u16string in_w, d_w, n_w;
        if (!tt_acp_to_u16(in_a, in_w)) return ERROR_NOT_ENOUGH_MEMORY;
        bool oom = false;
        items[i].st = (flags & DS_NAME_FLAG_SYNTACTICAL_)
            ? crack_single_name_u16(offered, desired, in_w, d_w, n_w, &oom)
            : DS_NAME_ERROR_NOT_FOUND_;
        if (oom || !tt_u16_to_acp(d_w, items[i].dom) || !tt_u16_to_acp(n_w, items[i].name))
            return ERROR_NOT_ENOUGH_MEMORY;
        if (!items[i].dom.empty()) {
            if (!tt::checked_add(str_bytes, items[i].dom.size(), &str_bytes) ||
                !tt::checked_add(str_bytes, (size_t)1, &str_bytes))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
        if (!items[i].name.empty()) {
            if (!tt::checked_add(str_bytes, items[i].name.size(), &str_bytes) ||
                !tt::checked_add(str_bytes, (size_t)1, &str_bytes))
                return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    size_t items_sz = 0, total = 0;
    if (!tt::checked_mul(items.size(), sizeof(DS_NAME_RESULT_ITEMA_), &items_sz) ||
        !tt::checked_add(sizeof(DS_NAME_RESULTA_), items_sz, &total) ||
        !tt::checked_add(total, str_bytes, &total))
        return ERROR_NOT_ENOUGH_MEMORY;

    BYTE *blk = (BYTE *)calloc(1, total);
    if (!blk) return ERROR_NOT_ENOUGH_MEMORY;
    auto *res = (DS_NAME_RESULTA_ *)blk;
    auto *arr = cNames ? (DS_NAME_RESULT_ITEMA_ *)(blk + sizeof(DS_NAME_RESULTA_)) : nullptr;
    auto *sp  = (char *)(blk + sizeof(DS_NAME_RESULTA_) + items_sz);
    res->cItems = cNames;
    res->rItems = arr;
    for (DWORD i = 0; i < cNames; i++) {
        arr[i].status = items[i].st;
        if (!items[i].dom.empty()) {
            arr[i].pDomain = sp;
            memcpy(sp, items[i].dom.c_str(), items[i].dom.size() + 1);
            sp += items[i].dom.size() + 1;
        }
        if (!items[i].name.empty()) {
            arr[i].pName = sp;
            memcpy(sp, items[i].name.c_str(), items[i].name.size() + 1);
            sp += items[i].name.size() + 1;
        }
    }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        if (tt::try_hash_insert_probe(ds.res_allocs)) {
            my_gen = ++ds.next_gen;
            ds.res_allocs[res] = my_gen;
            ins_ok = true;
        }
    }
    if (!ins_ok) { free(res); return ERROR_NOT_ENOUGH_MEMORY; }
    if (!tt_probe_poke_copy(ppResult, &res, sizeof res)) {
        bool owned = false;
        {
            auto &ds = ds_alloc_state();
            tt::SysvScopedLock lk(ds.mu);
            auto it = ds.res_allocs.find(res);
            if (it != ds.res_allocs.end() && it->second == my_gen) {
                ds.res_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) free(res);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static void ds_free_name_result_ptr(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        owned = ds.res_allocs.erase(p) > 0;
    }
    if (owned) free(p);
}

static WINAPI void tt_DsFreeNameResultW(DS_NAME_RESULTW_ *pResult) { ds_free_name_result_ptr(pResult); }
static WINAPI void tt_DsFreeNameResultA(DS_NAME_RESULTA_ *pResult) { ds_free_name_result_ptr(pResult); }

/* ---- Additional ntdsapi.dll exports (96/96 Wine .spec closure) ---- */

static WINAPI DWORD tt_DsBindWithCredW(const WCHAR *controller, const WCHAR *domain, void *auth_ident, HANDLE *phDS)
{
    (void)auth_ident;
    return tt_DsBindW(controller, domain, phDS);
}

static WINAPI DWORD tt_DsBindWithCredA(const char *controller, const char *domain, void *auth_ident, HANDLE *phDS)
{
    (void)auth_ident;
    return tt_DsBindA(controller, domain, phDS);
}

static WINAPI DWORD tt_DsBindWithSpnW(const WCHAR *controller, const WCHAR *domain, void *auth_ident,
                                       const WCHAR *spn, HANDLE *phDS)
{
    std::u16string spn_s;
    if (!read_wstr_u16(spn, spn_s)) return ERROR_INVALID_PARAMETER;
    (void)auth_ident;
    return tt_DsBindW(controller, domain, phDS);
}

static WINAPI DWORD tt_DsBindWithSpnA(const char *controller, const char *domain, void *auth_ident,
                                       const char *spn, HANDLE *phDS)
{
    std::string spn_s;
    if (!read_astr_std(spn, spn_s)) return ERROR_INVALID_PARAMETER;
    (void)auth_ident;
    return tt_DsBindA(controller, domain, phDS);
}

static WINAPI DWORD tt_DsClientMakeSpnForTargetServerA(const char *svc_class, const char *svc_name,
                                                       DWORD *buflen, char *buf)
{
    if (!svc_class || !svc_name || !buflen || !tt_mem_writable(buflen, sizeof(*buflen)))
        return ERROR_INVALID_PARAMETER;
    std::string cls, name;
    if (!read_astr_std(svc_class, cls) || !read_astr_std(svc_name, name))
        return ERROR_INVALID_PARAMETER;
    if (cls.empty() || cls.find('/') != std::string::npos || name.empty())
        return ERROR_INVALID_PARAMETER;

    std::string out = cls + "/" + name;
    DWORD need = (DWORD)(out.size() + 1);
    if (!buf || *buflen < need) {
        *buflen = need;
        return ERR_BUFFER_OVERFLOW_;
    }
    if (!tt_mem_writable(buf, need)) return ERROR_INVALID_PARAMETER;
    memcpy(buf, out.c_str(), need);
    *buflen = need;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsGetSpnW(DWORD svc_type, const WCHAR *svc_class, const WCHAR *svc_name, USHORT inst_port,
                                 USHORT n_inst, const WCHAR **inst_names, const USHORT *inst_ports,
                                 DWORD *pcSpn, WCHAR ***ppszSpn)
{
    if (!svc_class || !pcSpn || !ppszSpn || !tt_mem_writable(pcSpn, sizeof(*pcSpn)) ||
        !tt_mem_writable(ppszSpn, sizeof(*ppszSpn)))
        return ERROR_INVALID_PARAMETER;
    *pcSpn = 0;
    *ppszSpn = nullptr;
    if (svc_type > 5) return ERROR_INVALID_PARAMETER;
    std::u16string cls, sname;
    if (!read_wstr_u16(svc_class, cls) || has_slash_or_empty(cls)) return ERROR_INVALID_PARAMETER;
    if (!read_wstr_u16(svc_name, sname)) return ERROR_INVALID_PARAMETER;

    std::u16string host = sname;
    if (host.empty()) {
        WCHAR hbuf[256] = {};
        DWORD hlen = 256;
        using gcnw_t = BOOL (WINAPI *)(WCHAR *, DWORD *);
        auto pGCN = sec_api<gcnw_t>("kernel32", "GetComputerNameW");
        if (pGCN && pGCN(hbuf, &hlen) && hlen > 0) host.assign((const char16_t *)hbuf, hlen);
        else host = u"LOCALHOST";
    }

    std::vector<WCHAR> cls_z(cls.begin(), cls.end()); cls_z.push_back(0);
    std::vector<WCHAR> host_z(host.begin(), host.end()); host_z.push_back(0);

    std::vector<std::u16string> spns;
    auto make_one = [&](const WCHAR *inst_ptr, USHORT port) {
        DWORD len = 0;
        tt_DsMakeSpnW(cls_z.data(), host_z.data(), inst_ptr, port, nullptr, &len, nullptr);
        if (len > 0) {
            std::vector<WCHAR> w(len);
            if (tt_DsMakeSpnW(cls_z.data(), host_z.data(), inst_ptr, port, nullptr, &len, w.data()) == ERROR_SUCCESS && len > 0)
                spns.emplace_back((const char16_t *)w.data(), len - 1);
        }
    };

    if (n_inst > 0) {
        if (inst_names && !tt_mem_readable(inst_names, (size_t)n_inst * sizeof(WCHAR *))) return ERROR_INVALID_PARAMETER;
        if (inst_ports && !tt_mem_readable(inst_ports, (size_t)n_inst * sizeof(USHORT))) return ERROR_INVALID_PARAMETER;
        for (USHORT i = 0; i < n_inst; i++) {
            std::u16string inst;
            if (inst_names && inst_names[i] && !read_wstr_u16(inst_names[i], inst))
                return ERROR_INVALID_PARAMETER;
            std::vector<WCHAR> inst_z(inst.begin(), inst.end()); inst_z.push_back(0);
            USHORT port = inst_ports ? inst_ports[i] : inst_port;
            make_one(inst.empty() ? nullptr : inst_z.data(), port);
        }
    } else {
        make_one(nullptr, inst_port);
    }

    if (spns.empty()) return ERROR_INVALID_PARAMETER;
    size_t ptrs_sz = 0, total = 0;
    if (!tt::checked_mul(spns.size(), sizeof(WCHAR *), &ptrs_sz)) return ERROR_NOT_ENOUGH_MEMORY;
    total = ptrs_sz;
    for (const auto &s : spns) {
        size_t b = 0;
        if (!tt::checked_mul(s.size() + 1, sizeof(WCHAR), &b) || !tt::checked_add(total, b, &total))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    BYTE *blk = (BYTE *)calloc(1, total);
    if (!blk) return ERROR_NOT_ENOUGH_MEMORY;
    WCHAR **arr = (WCHAR **)blk;
    WCHAR *p = (WCHAR *)(blk + ptrs_sz);
    for (size_t i = 0; i < spns.size(); i++) {
        arr[i] = p;
        memcpy(p, spns[i].data(), spns[i].size() * sizeof(WCHAR));
        p[spns[i].size()] = 0;
        p += spns[i].size() + 1;
    }
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        if (tt::try_hash_insert_probe(ds.spn_allocs)) {
            my_gen = ++ds.next_gen;
            ds.spn_allocs[arr] = my_gen;
            ins_ok = true;
        }
    }
    if (!ins_ok) { free(blk); return ERROR_NOT_ENOUGH_MEMORY; }
    DWORD cnt = (DWORD)spns.size();
    if (!tt_probe_poke_copy(pcSpn, &cnt, sizeof cnt) || !tt_probe_poke_copy(ppszSpn, &arr, sizeof arr)) {
        bool owned = false;
        {
            auto &ds = ds_alloc_state();
            tt::SysvScopedLock lk(ds.mu);
            auto it = ds.spn_allocs.find(arr);
            if (it != ds.spn_allocs.end() && it->second == my_gen) {
                ds.spn_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) free(blk);
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI void tt_DsFreeSpnArrayW(DWORD cSpn, WCHAR **rpszSpn)
{
    tt_DsFreeSpnArrayA(cSpn, (char **)rpszSpn);
}

static bool write_u16_part(std::u16string_view val, DWORD *pcLen, WCHAR *buf, bool &overflow)
{
    if (!pcLen) return true;
    if (!tt_mem_writable(pcLen, sizeof(*pcLen))) return false;
    if (val.size() >= UINT32_MAX) return false;
    DWORD need = (DWORD)(val.size() + 1);
    if (!buf || *pcLen < need) {
        *pcLen = need;
        overflow = true;
        return true;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(buf, bytes))
        return false;
    if (!val.empty()) memcpy(buf, val.data(), val.size() * sizeof(WCHAR));
    buf[val.size()] = 0;
    *pcLen = need;
    return true;
}

static bool write_a_part_from_u16(std::u16string_view val, DWORD *pcLen, char *buf, bool &overflow)
{
    if (!pcLen) return true;
    if (!tt_mem_writable(pcLen, sizeof(*pcLen))) return false;
    if (val.size() > (size_t)INT_MAX) return false;
    int alen = val.empty() ? 0 : tt_utf16_to_acp((const WCHAR *)val.data(), (int)val.size(), nullptr, 0);
    if (alen < 0 || (uint64_t)alen >= UINT32_MAX) return false;
    DWORD need = (DWORD)alen + 1u;
    if (!buf || *pcLen < need) {
        *pcLen = need;
        overflow = true;
        return true;
    }
    if (!tt_mem_writable(buf, need)) return false;
    if (alen > 0) {
        int got = tt_utf16_to_acp((const WCHAR *)val.data(), (int)val.size(), buf, alen);
        if (got < 0) return false;
        buf[got] = '\0';
        *pcLen = (DWORD)got + 1u;
    } else {
        buf[0] = '\0';
        *pcLen = 1u;
    }
    return true;
}

static bool parse_spn_u16(std::u16string_view spn, std::u16string_view &cls, std::u16string_view &inst,
                          USHORT &port, std::u16string_view &svc)
{
    size_t s1 = spn.find(u'/');
    if (s1 == std::u16string_view::npos || s1 == 0 || s1 + 1 >= spn.size()) return false;
    cls = spn.substr(0, s1);
    size_t s2 = spn.find(u'/', s1 + 1);
    std::u16string_view hostport = (s2 == std::u16string_view::npos) ? spn.substr(s1 + 1) : spn.substr(s1 + 1, s2 - (s1 + 1));
    if (hostport.empty()) return false;
    port = 0;
    size_t colon = hostport.rfind(u':');
    if (colon != std::u16string_view::npos && hostport.find(u']') == std::u16string_view::npos) {
        std::u16string_view pstr = hostport.substr(colon + 1);
        uint32_t pv = 0;
        bool ok_p = !pstr.empty();
        for (char16_t ch : pstr) {
            if (ch < u'0' || ch > u'9') { ok_p = false; break; }
            pv = pv * 10u + (uint32_t)(ch - u'0');
            if (pv > 65535u) { ok_p = false; break; }
        }
        if (ok_p) {
            port = (USHORT)pv;
            hostport = hostport.substr(0, colon);
        }
    }
    if (hostport.empty()) return false;
    if (s2 == std::u16string_view::npos) {
        inst = hostport;
        svc = hostport;
    } else {
        inst = hostport;
        svc = spn.substr(s2 + 1);
        if (svc.empty()) return false;
    }
    return true;
}

static WINAPI DWORD tt_DsCrackSpn2W(const WCHAR *pszSpn, DWORD cSpn,
                                    DWORD *pcServiceClass, WCHAR *ServiceClass,
                                    DWORD *pcServiceName, WCHAR *ServiceName,
                                    DWORD *pcInstanceName, WCHAR *InstanceName,
                                    USHORT *pInstancePort)
{
    if (!pszSpn || cSpn == 0) return ERROR_INVALID_PARAMETER;
    size_t rbytes = 0;
    if (!tt::checked_mul((size_t)cSpn, sizeof(WCHAR), &rbytes) || !tt_mem_readable(pszSpn, rbytes))
        return ERROR_INVALID_PARAMETER;
    if (pInstancePort && !tt_mem_writable(pInstancePort, sizeof(*pInstancePort)))
        return ERROR_INVALID_PARAMETER;
    size_t actual = 0;
    while (actual < cSpn && pszSpn[actual] != 0) actual++;
    std::u16string_view spn((const char16_t *)pszSpn, actual);
    std::u16string_view cls, inst, svc;
    USHORT port = 0;
    if (!parse_spn_u16(spn, cls, inst, port, svc)) return ERROR_INVALID_PARAMETER;

    bool overflow = false;
    if (!write_u16_part(cls, pcServiceClass, ServiceClass, overflow) ||
        !write_u16_part(svc, pcServiceName, ServiceName, overflow) ||
        !write_u16_part(inst, pcInstanceName, InstanceName, overflow))
        return ERROR_INVALID_PARAMETER;
    if (pInstancePort) *pInstancePort = port;
    return overflow ? ERR_BUFFER_OVERFLOW_ : ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsCrackSpnW(const WCHAR *pszSpn,
                                   DWORD *pcServiceClass, WCHAR *ServiceClass,
                                   DWORD *pcServiceName, WCHAR *ServiceName,
                                   DWORD *pcInstanceName, WCHAR *InstanceName,
                                   USHORT *pInstancePort)
{
    if (!pszSpn) return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    if (!tt_peek_len(pszSpn, &n) || n == 0 || n > UINT32_MAX) return ERROR_INVALID_PARAMETER;
    return tt_DsCrackSpn2W(pszSpn, (DWORD)n, pcServiceClass, ServiceClass,
                           pcServiceName, ServiceName, pcInstanceName, InstanceName, pInstancePort);
}

static WINAPI DWORD tt_DsCrackSpn2A(const char *pszSpn, DWORD cSpn,
                                    DWORD *pcServiceClass, char *ServiceClass,
                                    DWORD *pcServiceName, char *ServiceName,
                                    DWORD *pcInstanceName, char *InstanceName,
                                    USHORT *pInstancePort)
{
    if (!pszSpn || cSpn == 0 || cSpn > (DWORD)INT_MAX || !tt_mem_readable(pszSpn, cSpn))
        return ERROR_INVALID_PARAMETER;
    if (pInstancePort && !tt_mem_writable(pInstancePort, sizeof(*pInstancePort)))
        return ERROR_INVALID_PARAMETER;
    size_t actual = 0;
    while (actual < cSpn && pszSpn[actual] != 0) actual++;
    if (actual == 0) return ERROR_INVALID_PARAMETER;
    int wlen = tt_acp_to_utf16(pszSpn, (int)actual, nullptr, 0);
    if (wlen <= 0) return ERROR_INVALID_PARAMETER;
    size_t wbytes = 0;
    if (!tt::checked_mul((size_t)wlen, sizeof(WCHAR), &wbytes)) return ERROR_NOT_ENOUGH_MEMORY;
    WCHAR *wbuf = (WCHAR *)malloc(wbytes);
    if (!wbuf) return ERROR_NOT_ENOUGH_MEMORY;
    struct FreeW { WCHAR *p; ~FreeW() { free(p); } } wg{ wbuf };
    int wgot = tt_acp_to_utf16(pszSpn, (int)actual, wbuf, wlen);
    if (wgot <= 0) return ERROR_INVALID_PARAMETER;
    std::u16string_view spn((const char16_t *)wbuf, (size_t)wgot);
    std::u16string_view cls, inst, svc;
    USHORT port = 0;
    if (!parse_spn_u16(spn, cls, inst, port, svc)) return ERROR_INVALID_PARAMETER;

    bool overflow = false;
    if (!write_a_part_from_u16(cls, pcServiceClass, ServiceClass, overflow) ||
        !write_a_part_from_u16(svc, pcServiceName, ServiceName, overflow) ||
        !write_a_part_from_u16(inst, pcInstanceName, InstanceName, overflow))
        return ERROR_INVALID_PARAMETER;
    if (pInstancePort) *pInstancePort = port;
    return overflow ? ERR_BUFFER_OVERFLOW_ : ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsCrackSpnA(const char *pszSpn,
                                   DWORD *pcServiceClass, char *ServiceClass,
                                   DWORD *pcServiceName, char *ServiceName,
                                   DWORD *pcInstanceName, char *InstanceName,
                                   USHORT *pInstancePort)
{
    if (!pszSpn) return ERROR_INVALID_PARAMETER;
    size_t n = 0;
    if (!tt_peek_len(pszSpn, &n) || n == 0 || n > UINT32_MAX) return ERROR_INVALID_PARAMETER;
    return tt_DsCrackSpn2A(pszSpn, (DWORD)n, pcServiceClass, ServiceClass,
                           pcServiceName, ServiceName, pcInstanceName, InstanceName, pInstancePort);
}

static WINAPI DWORD tt_DsCrackSpn3W(const WCHAR *pszHostSpn, DWORD cHostSpn,
                                    DWORD *pcHostName, WCHAR *HostName,
                                    DWORD *pcInstanceName, WCHAR *InstanceName,
                                    USHORT *pPortNumber,
                                    DWORD *pcDomainName, WCHAR *DomainName,
                                    DWORD *pcRealmName, WCHAR *RealmName)
{
    if (!pszHostSpn || cHostSpn == 0) return ERROR_INVALID_PARAMETER;
    size_t rbytes = 0;
    if (!tt::checked_mul((size_t)cHostSpn, sizeof(WCHAR), &rbytes) || !tt_mem_readable(pszHostSpn, rbytes))
        return ERROR_INVALID_PARAMETER;
    if (pPortNumber && !tt_mem_writable(pPortNumber, sizeof(*pPortNumber)))
        return ERROR_INVALID_PARAMETER;
    size_t actual = 0;
    while (actual < cHostSpn && pszHostSpn[actual] != 0) actual++;
    std::u16string_view spn((const char16_t *)pszHostSpn, actual);
    std::u16string_view cls, inst, svc, domain, realm;
    USHORT port = 0;
    if (!parse_spn_u16(spn, cls, inst, port, svc)) return ERROR_INVALID_PARAMETER;
    size_t slash = svc.find(u'/');
    if (slash != std::u16string_view::npos) {
        domain = svc.substr(0, slash);
        realm = svc.substr(slash + 1);
    } else {
        size_t dot = inst.find(u'.');
        if (dot != std::u16string_view::npos && dot + 1 < inst.size()) domain = inst.substr(dot + 1);
    }
    bool overflow = false;
    if (!write_u16_part(cls, pcHostName, HostName, overflow) ||
        !write_u16_part(inst, pcInstanceName, InstanceName, overflow) ||
        !write_u16_part(domain, pcDomainName, DomainName, overflow) ||
        !write_u16_part(realm, pcRealmName, RealmName, overflow))
        return ERROR_INVALID_PARAMETER;
    if (pPortNumber) *pPortNumber = port;
    return overflow ? ERR_BUFFER_OVERFLOW_ : ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsMakePasswordCredentialsW(const WCHAR *User, const WCHAR *Domain,
                                                  const WCHAR *Password, void **pAuthIdentity)
{
    void *zero = nullptr;
    if (!pAuthIdentity || !tt_mem_writable(pAuthIdentity, sizeof(*pAuthIdentity)) ||
        !tt_probe_poke_copy(pAuthIdentity, &zero, sizeof zero))
        return ERROR_INVALID_PARAMETER;
    std::u16string u, d, p;
    tt_wipe_on_exit<std::u16string> wipe_p{p};
    bool oom = false;
    if (!read_wstr_u16(User, u, SIZE_MAX, &oom) || !read_wstr_u16(Domain, d, SIZE_MAX, &oom) ||
        !read_wstr_u16(Password, p, SIZE_MAX, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    if (u.size() > UINT32_MAX || d.size() > UINT32_MAX || p.size() > UINT32_MAX)
        return ERROR_NOT_ENOUGH_MEMORY;
    size_t u_bytes = 0, d_bytes = 0, p_bytes = 0;
    size_t total = sizeof(SEC_WINNT_AUTH_IDENTITY_W_DS_);
    if (!tt::checked_mul(u.size() + 1u, sizeof(WCHAR), &u_bytes) ||
        !tt::checked_mul(d.size() + 1u, sizeof(WCHAR), &d_bytes) ||
        !tt::checked_mul(p.size() + 1u, sizeof(WCHAR), &p_bytes) ||
        !tt::checked_add(total, u_bytes, &total) ||
        !tt::checked_add(total, d_bytes, &total) ||
        !tt::checked_add(total, p_bytes, &total))
        return ERROR_NOT_ENOUGH_MEMORY;
    BYTE *blk = (BYTE *)calloc(1, total);
    if (!blk) return ERROR_NOT_ENOUGH_MEMORY;
    auto *id = (SEC_WINNT_AUTH_IDENTITY_W_DS_ *)blk;
    WCHAR *cur = (WCHAR *)(blk + sizeof(SEC_WINNT_AUTH_IDENTITY_W_DS_));
    if (User) {
        id->User = cur;
        id->UserLength = (ULONG)u.size();
        memcpy(cur, u.data(), u.size() * sizeof(WCHAR));
        cur[u.size()] = 0;
        cur += u.size() + 1;
    }
    if (Domain) {
        id->Domain = cur;
        id->DomainLength = (ULONG)d.size();
        memcpy(cur, d.data(), d.size() * sizeof(WCHAR));
        cur[d.size()] = 0;
        cur += d.size() + 1;
    }
    if (Password) {
        id->Password = cur;
        id->PasswordLength = (ULONG)p.size();
        memcpy(cur, p.data(), p.size() * sizeof(WCHAR));
        cur[p.size()] = 0;
    }
    id->Flags = 2u; /* SEC_WINNT_AUTH_IDENTITY_UNICODE */
    uint64_t my_gen = 0;
    bool ins_ok = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        if (tt::try_hash_insert_probe(ds.cred_allocs)) {
            my_gen = ++ds.next_gen;
            ds.cred_allocs[id] = { total, my_gen };
            ins_ok = true;
        }
    }
    if (!ins_ok) {
        explicit_bzero(blk, total);
        free(blk);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    void *out_id = id;
    if (!tt_probe_poke_copy(pAuthIdentity, &out_id, sizeof out_id)) {
        bool owned = false;
        {
            auto &ds = ds_alloc_state();
            tt::SysvScopedLock lk(ds.mu);
            auto it = ds.cred_allocs.find(id);
            if (it != ds.cred_allocs.end() && it->second.second == my_gen) {
                ds.cred_allocs.erase(it);
                owned = true;
            }
        }
        if (owned) { explicit_bzero(blk, total); free(blk); }
        return ERROR_INVALID_PARAMETER;
    }
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsMakePasswordCredentialsA(const char *User, const char *Domain,
                                                  const char *Password, void **pAuthIdentity)
{
    void *zero = nullptr;
    if (!pAuthIdentity || !tt_mem_writable(pAuthIdentity, sizeof(*pAuthIdentity)) ||
        !tt_probe_poke_copy(pAuthIdentity, &zero, sizeof zero))
        return ERROR_INVALID_PARAMETER;
    std::string ua, da, pa;
    tt_wipe_on_exit<std::string> wipe_pa{pa};
    bool oom = false;
    if (!read_astr_std(User, ua, SIZE_MAX, &oom) || !read_astr_std(Domain, da, SIZE_MAX, &oom) ||
        !read_astr_std(Password, pa, SIZE_MAX, &oom))
        return oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER;
    std::u16string uw, dw, pw;
    tt_wipe_on_exit<std::u16string> wipe_pw{pw};
    if ((User && !tt_acp_to_u16(ua, uw)) || (Domain && !tt_acp_to_u16(da, dw)) ||
        (Password && !tt_acp_to_u16(pa, pw)))
        return ERROR_NOT_ENOUGH_MEMORY;
    return tt_DsMakePasswordCredentialsW(User ? (const WCHAR *)uw.c_str() : nullptr,
                                         Domain ? (const WCHAR *)dw.c_str() : nullptr,
                                         Password ? (const WCHAR *)pw.c_str() : nullptr,
                                         pAuthIdentity);
}

static WINAPI void tt_DsFreePasswordCredentials(void *AuthIdentity)
{
    if (!AuthIdentity) return;
    size_t total_bytes = 0;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        auto it = ds.cred_allocs.find(AuthIdentity);
        if (it != ds.cred_allocs.end()) {
            total_bytes = it->second.first;
            ds.cred_allocs.erase(it);
            owned = true;
        }
    }
    if (owned) {
        if (total_bytes > 0) {
            volatile BYTE *vp = (volatile BYTE *)AuthIdentity;
            for (size_t i = 0; i < total_bytes; i++) vp[i] = 0;
        }
        free(AuthIdentity);
    }
}

static bool rdn_needs_escape(char16_t ch)
{
    return ch == u',' || ch == u'+' || ch == u'"' || ch == u'\\' ||
           ch == u'<' || ch == u'>' || ch == u';' || ch == u'=' || ch == u'\n' || ch == u'\r';
}

struct RdnFreeBuf {
    void *p = nullptr;
    ~RdnFreeBuf() { free(p); }
    void *alloc(size_t n) { free(p); p = n ? malloc(n) : nullptr; return p; }
};

static bool rdn_ranges_overlap(const void *a, size_t alen, const void *b, size_t blen)
{
    if (!alen || !blen) return false;
    uintptr_t a0 = (uintptr_t)a, b0 = (uintptr_t)b;
    return a0 < b0 + blen && b0 < a0 + alen;
}

static WINAPI DWORD tt_DsQuoteRdnValueW(DWORD cUnquoted, const WCHAR *psUnquoted,
                                        DWORD *pcQuoted, WCHAR *psQuoted)
{
    if (!pcQuoted || !tt_mem_writable(pcQuoted, sizeof(*pcQuoted))) return ERROR_INVALID_PARAMETER;
    size_t rbytes = 0;
    if (cUnquoted > 0) {
        if (!psUnquoted || !tt::checked_mul((size_t)cUnquoted, sizeof(WCHAR), &rbytes) ||
            !tt_mem_readable(psUnquoted, rbytes))
            return ERROR_INVALID_PARAMETER;
    }
    bool needs_quote = false;
    if (cUnquoted > 0 && (psUnquoted[0] == u' ' || psUnquoted[0] == u'#' || psUnquoted[cUnquoted - 1] == u' '))
        needs_quote = true;
    size_t extra = 0;
    for (DWORD i = 0; i < cUnquoted; i++) {
        char16_t ch = psUnquoted[i];
        if (!needs_quote && rdn_needs_escape(ch)) needs_quote = true;
        if (ch == u'"' || ch == u'\\') extra++;
    }
    size_t need_sz = cUnquoted;
    if (needs_quote && !tt::checked_add(need_sz, extra + 2, &need_sz)) return ERROR_NOT_ENOUGH_MEMORY;
    if (need_sz > (size_t)UINT32_MAX) return ERROR_NOT_ENOUGH_MEMORY;
    DWORD need = (DWORD)need_sz;
    if (!psQuoted || *pcQuoted < need) {
        *pcQuoted = need;
        return ERR_BUFFER_OVERFLOW_;
    }
    if (need == 0) {
        *pcQuoted = 0;
        return ERROR_SUCCESS;
    }
    size_t wbytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &wbytes) || !tt_mem_writable(psQuoted, wbytes))
        return ERROR_INVALID_PARAMETER;

    WCHAR sbuf[256];
    RdnFreeBuf heap;
    bool overlap = rdn_ranges_overlap(psUnquoted, rbytes, psQuoted, wbytes);
    WCHAR *dst = psQuoted;
    if (overlap) {
        if (need <= 256) dst = sbuf;
        else {
            dst = (WCHAR *)heap.alloc(wbytes);
            if (!dst) return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    DWORD pos = 0;
    if (!needs_quote) {
        memcpy(dst, psUnquoted, rbytes);
        pos = cUnquoted;
    } else {
        dst[pos++] = u'"';
        for (DWORD i = 0; i < cUnquoted && pos + 1 < need; i++) {
            char16_t ch = psUnquoted[i];
            if ((ch == u'"' || ch == u'\\') && pos + 2 < need) dst[pos++] = u'\\';
            dst[pos++] = ch;
        }
        if (pos < need) dst[pos++] = u'"';
    }
    if (overlap) memcpy(psQuoted, dst, (size_t)pos * sizeof(WCHAR));
    *pcQuoted = pos;
    return ERROR_SUCCESS;
}

static DWORD ds_rdn_convert_a(DWORD cIn, const char *psIn, DWORD *pcOut, char *psOut,
                              DWORD (WINAPI *wfn)(DWORD, const WCHAR *, DWORD *, WCHAR *))
{
    if (!pcOut || !tt_mem_writable(pcOut, sizeof(*pcOut))) return ERROR_INVALID_PARAMETER;
    if (cIn > (DWORD)INT_MAX) return ERROR_INVALID_PARAMETER;
    if (cIn > 0 && (!psIn || !tt_mem_readable(psIn, cIn))) return ERROR_INVALID_PARAMETER;
    if (cIn == 0) {
        *pcOut = 0;
        return psOut ? ERROR_SUCCESS : ERR_BUFFER_OVERFLOW_;
    }
    int wlen = tt_acp_to_utf16(psIn, (int)cIn, nullptr, 0);
    if (wlen < 0) return ERROR_INVALID_PARAMETER;
    RdnFreeBuf win_buf, wout_buf, aout_buf;
    WCHAR *wbuf = nullptr;
    int wgot = 0;
    if (wlen > 0) {
        size_t wb = 0;
        if (!tt::checked_mul((size_t)wlen, sizeof(WCHAR), &wb)) return ERROR_NOT_ENOUGH_MEMORY;
        wbuf = (WCHAR *)win_buf.alloc(wb);
        if (!wbuf) return ERROR_NOT_ENOUGH_MEMORY;
        wgot = tt_acp_to_utf16(psIn, (int)cIn, wbuf, wlen);
        if (wgot < 0) return ERROR_INVALID_PARAMETER;
    }
    DWORD wout_len = 0;
    DWORD rc = wfn((DWORD)wgot, wbuf, &wout_len, nullptr);
    if (rc != ERROR_SUCCESS && rc != ERR_BUFFER_OVERFLOW_) return rc;
    WCHAR *wout = nullptr;
    if (wout_len > 0) {
        size_t qbytes = 0;
        if (!tt::checked_mul((size_t)wout_len, sizeof(WCHAR), &qbytes)) return ERROR_NOT_ENOUGH_MEMORY;
        wout = (WCHAR *)wout_buf.alloc(qbytes);
        if (!wout) return ERROR_NOT_ENOUGH_MEMORY;
    }
    WCHAR dummy = 0;
    rc = wfn((DWORD)wgot, wbuf, &wout_len, wout ? wout : &dummy);
    if (rc != ERROR_SUCCESS) return rc;
    if (wout_len > (DWORD)INT_MAX) return ERROR_NOT_ENOUGH_MEMORY;
    int alen = wout_len ? tt_utf16_to_acp(wout, (int)wout_len, nullptr, 0) : 0;
    if (alen < 0) return ERROR_INVALID_PARAMETER;
    DWORD need = (DWORD)alen;
    if (!psOut || *pcOut < need) {
        *pcOut = need;
        return ERR_BUFFER_OVERFLOW_;
    }
    if (need > 0) {
        if (!tt_mem_writable(psOut, need)) return ERROR_INVALID_PARAMETER;
        char *aout = (char *)aout_buf.alloc(need);
        if (!aout) return ERROR_NOT_ENOUGH_MEMORY;
        int agot = tt_utf16_to_acp(wout, (int)wout_len, aout, alen);
        if (agot < 0) return ERROR_INVALID_PARAMETER;
        memcpy(psOut, aout, (size_t)agot);
        need = (DWORD)agot;
    }
    *pcOut = need;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsQuoteRdnValueA(DWORD cUnquoted, const char *psUnquoted,
                                        DWORD *pcQuoted, char *psQuoted)
{
    return ds_rdn_convert_a(cUnquoted, psUnquoted, pcQuoted, psQuoted, tt_DsQuoteRdnValueW);
}

static int hex_val_u16(char16_t ch)
{
    if (ch >= u'0' && ch <= u'9') return (int)(ch - u'0');
    if (ch >= u'a' && ch <= u'f') return 10 + (int)(ch - u'a');
    if (ch >= u'A' && ch <= u'F') return 10 + (int)(ch - u'A');
    return -1;
}

static WINAPI DWORD tt_DsUnquoteRdnValueW(DWORD cQuoted, const WCHAR *psQuoted,
                                          DWORD *pcUnquoted, WCHAR *psUnquoted)
{
    if (!pcUnquoted || !tt_mem_writable(pcUnquoted, sizeof(*pcUnquoted))) return ERROR_INVALID_PARAMETER;
    size_t rbytes = 0;
    if (cQuoted > 0) {
        if (!psQuoted || !tt::checked_mul((size_t)cQuoted, sizeof(WCHAR), &rbytes) ||
            !tt_mem_readable(psQuoted, rbytes))
            return ERROR_INVALID_PARAMETER;
    }
    DWORD start = 0, end = cQuoted;
    if (cQuoted >= 2 && psQuoted[0] == u'"' && psQuoted[cQuoted - 1] == u'"') {
        start = 1;
        end = cQuoted - 1;
    }
    DWORD need = 0;
    for (DWORD i = start; i < end; ) {
        char16_t ch = psQuoted[i++];
        if (ch == u'\\' && i < end) {
            int h1 = hex_val_u16(psQuoted[i]);
            int h2 = (i + 1 < end) ? hex_val_u16(psQuoted[i + 1]) : -1;
            i += (h1 >= 0 && h2 >= 0) ? 2u : 1u;
        }
        need++;
    }
    if (!psUnquoted || *pcUnquoted < need) {
        *pcUnquoted = need;
        return ERR_BUFFER_OVERFLOW_;
    }
    if (need == 0) {
        *pcUnquoted = 0;
        return ERROR_SUCCESS;
    }
    size_t wbytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &wbytes) || !tt_mem_writable(psUnquoted, wbytes))
        return ERROR_INVALID_PARAMETER;

    WCHAR sbuf[256];
    RdnFreeBuf heap;
    bool overlap = rdn_ranges_overlap(psQuoted, rbytes, psUnquoted, wbytes);
    WCHAR *dst = psUnquoted;
    if (overlap) {
        if (need <= 256) dst = sbuf;
        else {
            dst = (WCHAR *)heap.alloc(wbytes);
            if (!dst) return ERROR_NOT_ENOUGH_MEMORY;
        }
    }

    DWORD pos = 0;
    for (DWORD i = start; i < end && pos < need; ) {
        char16_t ch = psQuoted[i++];
        if (ch == u'\\' && i < end) {
            int h1 = hex_val_u16(psQuoted[i]);
            int h2 = (i + 1 < end) ? hex_val_u16(psQuoted[i + 1]) : -1;
            if (h1 >= 0 && h2 >= 0) {
                dst[pos++] = (WCHAR)((h1 << 4) | h2);
                i += 2;
            } else {
                dst[pos++] = psQuoted[i++];
            }
        } else {
            dst[pos++] = ch;
        }
    }
    if (overlap) memcpy(psUnquoted, dst, (size_t)pos * sizeof(WCHAR));
    *pcUnquoted = pos;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsUnquoteRdnValueA(DWORD cQuoted, const char *psQuoted,
                                          DWORD *pcUnquoted, char *psUnquoted)
{
    return ds_rdn_convert_a(cQuoted, psQuoted, pcUnquoted, psUnquoted, tt_DsUnquoteRdnValueW);
}

static WINAPI DWORD tt_DsGetRdnW(const WCHAR **ppDN, DWORD *pcDN,
                                 const WCHAR **ppKey, DWORD *pcKey,
                                 const WCHAR **ppVal, DWORD *pcVal)
{
    if (!ppDN || !pcDN || !ppKey || !pcKey || !ppVal || !pcVal ||
        !tt_mem_writable(ppDN, sizeof(*ppDN)) || !tt_mem_writable(pcDN, sizeof(*pcDN)) ||
        !tt_mem_writable(ppKey, sizeof(*ppKey)) || !tt_mem_writable(pcKey, sizeof(*pcKey)) ||
        !tt_mem_writable(ppVal, sizeof(*ppVal)) || !tt_mem_writable(pcVal, sizeof(*pcVal)))
        return ERROR_INVALID_PARAMETER;
    *ppKey = nullptr; *pcKey = 0; *ppVal = nullptr; *pcVal = 0;
    const WCHAR *p = *ppDN;
    DWORD rem = *pcDN;
    if (!p || rem == 0) return ERROR_SUCCESS;
    size_t rbytes = 0;
    if (!tt::checked_mul((size_t)rem, sizeof(WCHAR), &rbytes) || !tt_mem_readable(p, rbytes))
        return ERROR_INVALID_PARAMETER;

    while (rem > 0 && (*p == u' ' || *p == u',' || *p == u';')) { p++; rem--; }
    if (rem == 0) { *ppDN = p; *pcDN = 0; return ERROR_SUCCESS; }

    const WCHAR *kstart = p;
    while (rem > 0 && *p != u'=' && *p != u',' && *p != u';') { p++; rem--; }
    if (rem == 0 || *p != u'=') return ERROR_INVALID_PARAMETER;
    DWORD klen = (DWORD)(p - kstart);
    while (klen > 0 && kstart[klen - 1] == u' ') klen--;
    p++; rem--; /* skip '=' */
    while (rem > 0 && *p == u' ') { p++; rem--; }

    const WCHAR *vstart = p;
    bool in_quote = false;
    while (rem > 0) {
        if (*p == u'\\' && rem > 1) { p += 2; rem -= 2; continue; }
        if (*p == u'"') { in_quote = !in_quote; p++; rem--; continue; }
        if (!in_quote && (*p == u',' || *p == u';')) break;
        p++; rem--;
    }
    DWORD vlen = (DWORD)(p - vstart);
    while (vlen > 0 && vstart[vlen - 1] == u' ') vlen--;
    if (rem > 0 && (*p == u',' || *p == u';')) { p++; rem--; }

    *ppKey = kstart; *pcKey = klen;
    *ppVal = vstart; *pcVal = vlen;
    *ppDN = p; *pcDN = rem;
    return ERROR_SUCCESS;
}

static bool parse_guid_str_u16(std::u16string_view s, GUID_DS_ *out)
{
    GUID_DS_ g{};
    if (!tt_guid_parse_w(s.data(), s.size(), &g, TT_GUID_BARE_ONLY)) return false;
    if (out) *out = g;
    return true;
}

static bool crack_mangled_rdn_u16(std::u16string_view rdn, GUID_DS_ *pGuid, DWORD *peMangle)
{
    size_t pos = rdn.rfind(u"\nDEL:");
    DWORD kind = DS_MANGLE_OBJECT_RDN_FOR_DELETION_;
    size_t gstart = 0;
    if (pos != std::u16string_view::npos) {
        gstart = pos + 5;
    } else {
        pos = rdn.rfind(u"\nCNF:");
        if (pos != std::u16string_view::npos) {
            kind = DS_MANGLE_OBJECT_RDN_FOR_NAME_CONFLICT_;
            gstart = pos + 5;
        } else {
            return false;
        }
    }
    if (gstart + 36 != rdn.size()) return false;
    GUID_DS_ g{};
    if (!parse_guid_str_u16(rdn.substr(gstart, 36), &g)) return false;
    if (pGuid) *pGuid = g;
    if (peMangle) *peMangle = kind;
    return true;
}

static WINAPI BOOL tt_DsCrackUnquotedMangledRdnW(const WCHAR *pszRDN, DWORD cchRDN,
                                                 GUID_DS_ *pGuid, DWORD *peDsMangleFor)
{
    if (!pszRDN || cchRDN == 0) return FALSE;
    size_t rbytes = 0;
    if (!tt::checked_mul((size_t)cchRDN, sizeof(WCHAR), &rbytes) || !tt_mem_readable(pszRDN, rbytes))
        return FALSE;
    if (pGuid && !tt_mem_writable(pGuid, sizeof(*pGuid))) return FALSE;
    if (peDsMangleFor && !tt_mem_writable(peDsMangleFor, sizeof(*peDsMangleFor))) return FALSE;
    std::u16string_view rdn((const char16_t *)pszRDN, cchRDN);
    return crack_mangled_rdn_u16(rdn, pGuid, peDsMangleFor) ? TRUE : FALSE;
}

static WINAPI BOOL tt_DsCrackUnquotedMangledRdnA(const char *pszRDN, DWORD cchRDN,
                                                 GUID_DS_ *pGuid, DWORD *peDsMangleFor)
{
    if (!pszRDN || cchRDN == 0 || cchRDN > (DWORD)INT_MAX || !tt_mem_readable(pszRDN, cchRDN)) return FALSE;
    if (pGuid && !tt_mem_writable(pGuid, sizeof(*pGuid))) return FALSE;
    if (peDsMangleFor && !tt_mem_writable(peDsMangleFor, sizeof(*peDsMangleFor))) return FALSE;
    int wlen = tt_acp_to_utf16(pszRDN, (int)cchRDN, nullptr, 0);
    if (wlen <= 0) return FALSE;
    size_t wbytes = 0;
    if (!tt::checked_mul((size_t)wlen, sizeof(WCHAR), &wbytes)) return FALSE;
    RdnFreeBuf wb;
    WCHAR *wbuf = (WCHAR *)wb.alloc(wbytes);
    if (!wbuf) return FALSE;
    int wgot = tt_acp_to_utf16(pszRDN, (int)cchRDN, wbuf, wlen);
    if (wgot <= 0) return FALSE;
    return crack_mangled_rdn_u16(std::u16string_view((const char16_t *)wbuf, (size_t)wgot), pGuid, peDsMangleFor) ? TRUE : FALSE;
}

static WINAPI BOOL tt_DsIsMangledRdnValueW(const WCHAR *pszRdn, DWORD cRdn, DWORD eDesired)
{
    DWORD kind = DS_MANGLE_UNKNOWN_;
    if (!tt_DsCrackUnquotedMangledRdnW(pszRdn, cRdn, nullptr, &kind)) return FALSE;
    return (eDesired == DS_MANGLE_UNKNOWN_ || eDesired == kind) ? TRUE : FALSE;
}

static WINAPI BOOL tt_DsIsMangledRdnValueA(const char *pszRdn, DWORD cRdn, DWORD eDesired)
{
    DWORD kind = DS_MANGLE_UNKNOWN_;
    if (!tt_DsCrackUnquotedMangledRdnA(pszRdn, cRdn, nullptr, &kind)) return FALSE;
    return (eDesired == DS_MANGLE_UNKNOWN_ || eDesired == kind) ? TRUE : FALSE;
}

static WINAPI BOOL tt_DsIsMangledDnW(const WCHAR *pszDn, DWORD eDesired)
{
    size_t dn_len = 0;
    if (!pszDn || !tt_peek_len(pszDn, &dn_len) || dn_len == 0 || dn_len > UINT32_MAX) return FALSE;
    const WCHAR *p = pszDn;
    DWORD rem = (DWORD)dn_len;
    while (rem > 0) {
        const WCHAR *k = nullptr, *v = nullptr;
        DWORD kl = 0, vl = 0;
        if (tt_DsGetRdnW(&p, &rem, &k, &kl, &v, &vl) != ERROR_SUCCESS || !v) break;
        DWORD ulen = 0;
        tt_DsUnquoteRdnValueW(vl, v, &ulen, nullptr);
        if (ulen > 0) {
            size_t ubytes = 0;
            if (!tt::checked_mul((size_t)ulen, sizeof(WCHAR), &ubytes)) return FALSE;
            RdnFreeBuf ub;
            WCHAR *unq = (WCHAR *)ub.alloc(ubytes);
            if (!unq) return FALSE;
            if (tt_DsUnquoteRdnValueW(vl, v, &ulen, unq) == ERROR_SUCCESS &&
                tt_DsIsMangledRdnValueW(unq, ulen, eDesired))
                return TRUE;
        }
    }
    return FALSE;
}

static WINAPI BOOL tt_DsIsMangledDnA(const char *pszDn, DWORD eDesired)
{
    size_t alen = 0;
    if (!pszDn || !tt_peek_len(pszDn, &alen) || alen == 0 || alen > (size_t)INT_MAX) return FALSE;
    int wlen = tt_acp_to_utf16(pszDn, (int)alen, nullptr, 0);
    if (wlen <= 0) return FALSE;
    size_t wbytes = 0;
    if (!tt::checked_mul((size_t)wlen + 1u, sizeof(WCHAR), &wbytes)) return FALSE;
    RdnFreeBuf wb;
    WCHAR *z = (WCHAR *)wb.alloc(wbytes);
    if (!z) return FALSE;
    int wgot = tt_acp_to_utf16(pszDn, (int)alen, z, wlen);
    if (wgot <= 0) return FALSE;
    z[wgot] = 0;
    return tt_DsIsMangledDnW(z, eDesired);
}

static WINAPI DWORD tt_DsGetDomainControllerInfoW(HANDLE hDs, const WCHAR *dom, DWORD level, DWORD *pcOut, void **ppInfo)
{
    if (!pcOut || !ppInfo || !tt_mem_writable(pcOut, sizeof(*pcOut)) || !tt_mem_writable(ppInfo, sizeof(*ppInfo)))
        return ERROR_INVALID_PARAMETER;
    *pcOut = 0; *ppInfo = nullptr;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string d;
    if (!dom || !read_wstr_u16(dom, d) || level < 1 || level > 3) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsGetDomainControllerInfoA(HANDLE hDs, const char *dom, DWORD level, DWORD *pcOut, void **ppInfo)
{
    if (!pcOut || !ppInfo || !tt_mem_writable(pcOut, sizeof(*pcOut)) || !tt_mem_writable(ppInfo, sizeof(*ppInfo)))
        return ERROR_INVALID_PARAMETER;
    *pcOut = 0; *ppInfo = nullptr;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string d;
    if (!dom || !read_astr_std(dom, d) || level < 1 || level > 3) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI void tt_DsFreeDomainControllerInfoW(DWORD level, DWORD cInfo, void *pInfo)
{
    if (!pInfo || level < 1 || level > 3 || cInfo == 0) return;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        owned = ds.dc_info_allocs.erase(pInfo) > 0;
    }
    if (owned) free(pInfo);
}
static WINAPI void tt_DsFreeDomainControllerInfoA(DWORD level, DWORD cInfo, void *pInfo)
{
    tt_DsFreeDomainControllerInfoW(level, cInfo, pInfo);
}

static WINAPI DWORD tt_DsMapSchemaGuidsW(HANDLE hDs, DWORD cGuids, void *rGuids, void **ppGuidMap)
{
    if (!ppGuidMap || !tt_mem_writable(ppGuidMap, sizeof(*ppGuidMap))) return ERROR_INVALID_PARAMETER;
    *ppGuidMap = nullptr;
    if (!hDs) return ERROR_INVALID_HANDLE;
    if (cGuids > 0) {
        size_t bytes = 0;
        if (!rGuids || !tt::checked_mul((size_t)cGuids, 16u, &bytes) || !tt_mem_readable(rGuids, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsMapSchemaGuidsA(HANDLE hDs, DWORD cGuids, void *rGuids, void **ppGuidMap)
{ return tt_DsMapSchemaGuidsW(hDs, cGuids, rGuids, ppGuidMap); }
static WINAPI void tt_DsFreeSchemaGuidMapW(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        owned = ds.schema_guid_allocs.erase(p) > 0;
    }
    if (owned) free(p);
}
static WINAPI void tt_DsFreeSchemaGuidMapA(void *p)
{
    tt_DsFreeSchemaGuidMapW(p);
}

static WINAPI DWORD tt_DsListSitesW(HANDLE hDs, DS_NAME_RESULTW_ **ppSites)
{
    if (!ppSites || !tt_mem_writable(ppSites, sizeof(*ppSites))) return ERROR_INVALID_PARAMETER;
    *ppSites = nullptr;
    return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DsListSitesA(HANDLE hDs, DS_NAME_RESULTA_ **ppSites)
{ return tt_DsListSitesW(hDs, (DS_NAME_RESULTW_ **)ppSites); }
static WINAPI DWORD tt_DsListRolesW(HANDLE hDs, DS_NAME_RESULTW_ **ppRoles)
{ return tt_DsListSitesW(hDs, ppRoles); }
static WINAPI DWORD tt_DsListRolesA(HANDLE hDs, DS_NAME_RESULTA_ **ppRoles)
{ return tt_DsListSitesW(hDs, (DS_NAME_RESULTW_ **)ppRoles); }

static WINAPI DWORD tt_DsListDomainsInSiteW(HANDLE hDs, const WCHAR *site, DS_NAME_RESULTW_ **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut))) return ERROR_INVALID_PARAMETER;
    *ppOut = nullptr;
    std::u16string s;
    if (!read_wstr_u16(site, s)) return ERROR_INVALID_PARAMETER;
    return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DsListDomainsInSiteA(HANDLE hDs, const char *site, DS_NAME_RESULTA_ **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut))) return ERROR_INVALID_PARAMETER;
    *ppOut = nullptr;
    std::string s;
    if (!read_astr_std(site, s)) return ERROR_INVALID_PARAMETER;
    return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DsListInfoForServerW(HANDLE hDs, const WCHAR *srv, DS_NAME_RESULTW_ **ppOut)
{ return tt_DsListDomainsInSiteW(hDs, srv, ppOut); }
static WINAPI DWORD tt_DsListInfoForServerA(HANDLE hDs, const char *srv, DS_NAME_RESULTA_ **ppOut)
{ return tt_DsListDomainsInSiteA(hDs, srv, ppOut); }
static WINAPI DWORD tt_DsListServersInSiteW(HANDLE hDs, const WCHAR *site, DS_NAME_RESULTW_ **ppOut)
{ return tt_DsListDomainsInSiteW(hDs, site, ppOut); }
static WINAPI DWORD tt_DsListServersInSiteA(HANDLE hDs, const char *site, DS_NAME_RESULTA_ **ppOut)
{ return tt_DsListDomainsInSiteA(hDs, site, ppOut); }

static WINAPI DWORD tt_DsListServersForDomainInSiteW(HANDLE hDs, const WCHAR *dom, const WCHAR *site, DS_NAME_RESULTW_ **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut))) return ERROR_INVALID_PARAMETER;
    *ppOut = nullptr;
    std::u16string d, s;
    if (!read_wstr_u16(dom, d) || !read_wstr_u16(site, s)) return ERROR_INVALID_PARAMETER;
    return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DsListServersForDomainInSiteA(HANDLE hDs, const char *dom, const char *site, DS_NAME_RESULTA_ **ppOut)
{
    if (!ppOut || !tt_mem_writable(ppOut, sizeof(*ppOut))) return ERROR_INVALID_PARAMETER;
    *ppOut = nullptr;
    std::string d, s;
    if (!read_astr_std(dom, d) || !read_astr_std(site, s)) return ERROR_INVALID_PARAMETER;
    return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE;
}

static WINAPI DWORD tt_DsWriteAccountSpnW(HANDLE hDs, DWORD op, const WCHAR *acct, DWORD cSpn, const WCHAR **rpszSpn)
{
    if (!hDs) return ERROR_INVALID_HANDLE;
    if (op > 2) return ERROR_INVALID_PARAMETER;
    std::u16string a;
    if (!acct || !read_wstr_u16(acct, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    if (cSpn > 0) {
        size_t bytes = 0;
        if (!rpszSpn || !tt::checked_mul((size_t)cSpn, sizeof(WCHAR *), &bytes) || !tt_mem_readable(rpszSpn, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsWriteAccountSpnA(HANDLE hDs, DWORD op, const char *acct, DWORD cSpn, const char **rpszSpn)
{
    if (!hDs) return ERROR_INVALID_HANDLE;
    if (op > 2) return ERROR_INVALID_PARAMETER;
    std::string a;
    if (!acct || !read_astr_std(acct, a) || a.empty()) return ERROR_INVALID_PARAMETER;
    if (cSpn > 0) {
        size_t bytes = 0;
        if (!rpszSpn || !tt::checked_mul((size_t)cSpn, sizeof(char *), &bytes) || !tt_mem_readable(rpszSpn, bytes))
            return ERROR_INVALID_PARAMETER;
    }
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsAddSidHistoryW(HANDLE hDs, DWORD flags, const WCHAR *sdom, const WCHAR *sprinc,
                                        const WCHAR *sdc, void *creds, const WCHAR *ddom, const WCHAR *dprinc)
{
    (void)flags; (void)creds;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a, b, c, d, e;
    if (!sdom || !sprinc || !ddom || !dprinc ||
        !read_wstr_u16(sdom, a) || !read_wstr_u16(sprinc, b) ||
        !read_wstr_u16(sdc, c) || !read_wstr_u16(ddom, d) || !read_wstr_u16(dprinc, e))
        return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsAddSidHistoryA(HANDLE hDs, DWORD flags, const char *sdom, const char *sprinc,
                                        const char *sdc, void *creds, const char *ddom, const char *dprinc)
{
    (void)flags; (void)creds;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a, b, c, d, e;
    if (!sdom || !sprinc || !ddom || !dprinc ||
        !read_astr_std(sdom, a) || !read_astr_std(sprinc, b) ||
        !read_astr_std(sdc, c) || !read_astr_std(ddom, d) || !read_astr_std(dprinc, e))
        return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsInheritSecurityIdentityW(HANDLE hDs, DWORD flags, const WCHAR *src, const WCHAR *dst)
{
    (void)flags;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a, b;
    if (!src || !dst || !read_wstr_u16(src, a) || !read_wstr_u16(dst, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsInheritSecurityIdentityA(HANDLE hDs, DWORD flags, const char *src, const char *dst)
{
    (void)flags;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a, b;
    if (!src || !dst || !read_astr_std(src, a) || !read_astr_std(dst, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsRemoveDsDomainW(HANDLE hDs, WCHAR *domDn)
{
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string s;
    if (!domDn || !read_wstr_u16(domDn, s)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsRemoveDsDomainA(HANDLE hDs, char *domDn)
{
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string s;
    if (!domDn || !read_astr_std(domDn, s)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsRemoveDsServerW(HANDLE hDs, WCHAR *srvDn, WCHAR *domDn, BOOL *fLastDc, BOOL fCommit)
{
    (void)fCommit;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a, b;
    if (!srvDn || !read_wstr_u16(srvDn, a) || !read_wstr_u16(domDn, b)) return ERROR_INVALID_PARAMETER;
    if (fLastDc) {
        if (!tt_mem_writable(fLastDc, sizeof(*fLastDc))) return ERROR_INVALID_PARAMETER;
        *fLastDc = FALSE;
    }
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsRemoveDsServerA(HANDLE hDs, char *srvDn, char *domDn, BOOL *fLastDc, BOOL fCommit)
{
    (void)fCommit;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a, b;
    if (!srvDn || !read_astr_std(srvDn, a) || !read_astr_std(domDn, b)) return ERROR_INVALID_PARAMETER;
    if (fLastDc) {
        if (!tt_mem_writable(fLastDc, sizeof(*fLastDc))) return ERROR_INVALID_PARAMETER;
        *fLastDc = FALSE;
    }
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaAddW(HANDLE hDs, const WCHAR *nc, const WCHAR *srcDn, const WCHAR *transDn,
                                     const WCHAR *srcAddr, const void *sched, DWORD opts)
{
    (void)sched; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a, b, c, d;
    if (!nc || !read_wstr_u16(nc, a) || !read_wstr_u16(srcDn, b) ||
        !read_wstr_u16(transDn, c) || !read_wstr_u16(srcAddr, d))
        return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsReplicaAddA(HANDLE hDs, const char *nc, const char *srcDn, const char *transDn,
                                     const char *srcAddr, const void *sched, DWORD opts)
{
    (void)sched; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a, b, c, d;
    if (!nc || !read_astr_std(nc, a) || !read_astr_std(srcDn, b) ||
        !read_astr_std(transDn, c) || !read_astr_std(srcAddr, d))
        return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaConsistencyCheck(HANDLE hDs, DWORD taskId, DWORD flags)
{ (void)taskId; (void)flags; return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE; }

static WINAPI DWORD tt_DsReplicaDelW(HANDLE hDs, const WCHAR *nc, const WCHAR *dsaSrc, ULONG opts)
{
    (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a, b;
    if (!nc || !read_wstr_u16(nc, a) || !read_wstr_u16(dsaSrc, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsReplicaDelA(HANDLE hDs, const char *nc, const char *dsaSrc, ULONG opts)
{
    (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a, b;
    if (!nc || !read_astr_std(nc, a) || !read_astr_std(dsaSrc, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI void tt_DsReplicaFreeInfo(DWORD infoType, void *pInfo)
{
    if (!pInfo || infoType > 10) return;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        tt::SysvScopedLock lk(ds.mu);
        owned = ds.replica_info_allocs.erase(pInfo) > 0;
    }
    if (owned) free(pInfo);
}

static WINAPI DWORD tt_DsReplicaGetInfoW(HANDLE hDs, DWORD infoType, const WCHAR *obj, void *uuid, void **ppInfo)
{
    (void)infoType; (void)uuid;
    if (!ppInfo || !tt_mem_writable(ppInfo, sizeof(*ppInfo))) return ERROR_INVALID_PARAMETER;
    *ppInfo = nullptr;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string o;
    if (!read_wstr_u16(obj, o)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaGetInfo2W(HANDLE hDs, DWORD infoType, const WCHAR *obj, void *uuid,
                                          const WCHAR *attr, const WCHAR *val, DWORD flags, DWORD enumCtx, void **ppInfo)
{
    (void)infoType; (void)uuid; (void)flags; (void)enumCtx;
    if (!ppInfo || !tt_mem_writable(ppInfo, sizeof(*ppInfo))) return ERROR_INVALID_PARAMETER;
    *ppInfo = nullptr;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string o, a, v;
    if (!read_wstr_u16(obj, o) || !read_wstr_u16(attr, a) || !read_wstr_u16(val, v))
        return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaModifyW(HANDLE hDs, const WCHAR *nc, const void *uuid, const WCHAR *transDn,
                                        const WCHAR *srcAddr, const void *sched, DWORD repFlags, DWORD modFields, DWORD opts)
{
    (void)uuid; (void)sched; (void)repFlags; (void)modFields; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a, b, c;
    if (!nc || !read_wstr_u16(nc, a) || !read_wstr_u16(transDn, b) || !read_wstr_u16(srcAddr, c))
        return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsReplicaModifyA(HANDLE hDs, const char *nc, const void *uuid, const char *transDn,
                                        const char *srcAddr, const void *sched, DWORD repFlags, DWORD modFields, DWORD opts)
{
    (void)uuid; (void)sched; (void)repFlags; (void)modFields; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a, b, c;
    if (!nc || !read_astr_std(nc, a) || !read_astr_std(transDn, b) || !read_astr_std(srcAddr, c))
        return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaSyncW(HANDLE hDs, const WCHAR *nc, const void *uuid, ULONG opts)
{
    (void)uuid; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a;
    if (!nc || !read_wstr_u16(nc, a)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsReplicaSyncA(HANDLE hDs, const char *nc, const void *uuid, ULONG opts)
{
    (void)uuid; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a;
    if (!nc || !read_astr_std(nc, a)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaSyncAllW(HANDLE hDs, const WCHAR *nc, ULONG flags, void *cb, void *cbData, void **pErrors)
{
    (void)flags; (void)cb; (void)cbData;
    if (pErrors) {
        if (!tt_mem_writable(pErrors, sizeof(*pErrors))) return ERROR_INVALID_PARAMETER;
        *pErrors = nullptr;
    }
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a;
    if (!nc || !read_wstr_u16(nc, a)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsReplicaSyncAllA(HANDLE hDs, const char *nc, ULONG flags, void *cb, void *cbData, void **pErrors)
{
    (void)flags; (void)cb; (void)cbData;
    if (pErrors) {
        if (!tt_mem_writable(pErrors, sizeof(*pErrors))) return ERROR_INVALID_PARAMETER;
        *pErrors = nullptr;
    }
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a;
    if (!nc || !read_astr_std(nc, a)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaUpdateRefsW(HANDLE hDs, const WCHAR *nc, const WCHAR *dsaDest, const void *uuid, ULONG opts)
{
    (void)uuid; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a, b;
    if (!nc || !read_wstr_u16(nc, a) || !read_wstr_u16(dsaDest, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsReplicaUpdateRefsA(HANDLE hDs, const char *nc, const char *dsaDest, const void *uuid, ULONG opts)
{
    (void)uuid; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a, b;
    if (!nc || !read_astr_std(nc, a) || !read_astr_std(dsaDest, b)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsReplicaVerifyObjectsW(HANDLE hDs, const WCHAR *nc, const void *uuid, ULONG opts)
{
    (void)uuid; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::u16string a;
    if (!nc || !read_wstr_u16(nc, a)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}
static WINAPI DWORD tt_DsReplicaVerifyObjectsA(HANDLE hDs, const char *nc, const void *uuid, ULONG opts)
{
    (void)uuid; (void)opts;
    if (!hDs) return ERROR_INVALID_HANDLE;
    std::string a;
    if (!nc || !read_astr_std(nc, a)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

/* DsLogEntry is CDECL varargs on Windows (libntdsapi.a: _DsLogEntry@0) */
static CDECL BOOL tt_DsLogEntry(DWORD flags, const WCHAR *fmt, ...)
{
    (void)flags;
    if (!fmt) return FALSE;
    std::u16string s;
    return read_wstr_u16(fmt, s) ? TRUE : FALSE;
}

static WINAPI DWORD tt_DsaopBind(const WCHAR *srv, const WCHAR *dom, ULONG flags, ULONG port, HANDLE *phDs)
{
    (void)flags; (void)port;
    return tt_DsBindW(srv, dom, phDs);
}
static WINAPI DWORD tt_DsaopBindWithCred(const WCHAR *srv, const WCHAR *dom, void *creds, ULONG flags, ULONG port, HANDLE *phDs)
{
    (void)creds; (void)flags; (void)port;
    return tt_DsBindW(srv, dom, phDs);
}
static WINAPI DWORD tt_DsaopBindWithSpn(const WCHAR *srv, const WCHAR *dom, void *creds, const WCHAR *spn,
                                        ULONG flags, ULONG port, HANDLE *phDs)
{
    (void)flags; (void)port;
    return tt_DsBindWithSpnW(srv, dom, creds, spn, phDs);
}
static WINAPI DWORD tt_DsaopPrepareScript(HANDLE hDs, DWORD *pdwOutVersion, void *pMsgOut, DWORD *pdwError)
{
    if (pdwOutVersion && tt_mem_writable(pdwOutVersion, sizeof(*pdwOutVersion))) *pdwOutVersion = 0;
    if (pdwError && tt_mem_writable(pdwError, sizeof(*pdwError))) *pdwError = ERR_NO_SUCH_DOMAIN_;
    (void)pMsgOut;
    return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DsaopExecuteScript(HANDLE hDs, void *ctx, DWORD cbPwd, BYTE *pbPwd, DWORD *pdwOutVersion, void *pMsgOut)
{
    (void)ctx; (void)cbPwd; (void)pbPwd; (void)pMsgOut;
    if (pdwOutVersion && tt_mem_writable(pdwOutVersion, sizeof(*pdwOutVersion))) *pdwOutVersion = 0;
    return hDs ? ERR_NO_SUCH_DOMAIN_ : ERROR_INVALID_HANDLE;
}
static WINAPI DWORD tt_DsaopUnBind(HANDLE *phDs) { return tt_DsUnBindW(phDs); }

/* ============================================================================
 * 3. davclnt.dll
 * ============================================================================ */

struct DavState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    DWORD next_handle = 1u;
    std::unordered_map<DWORD, void *> callbacks;
    uintptr_t next_enum = 0xDA70001u;
    std::unordered_set<HANDLE> enums;
};
static inline DavState &dav_state() { return LazySingleton<DavState>::get(); }

static WINAPI DWORD tt_DavRegisterAuthCallback(void *cb, ULONG version)
{
    if (!cb || version != 1u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    auto &st = dav_state();
    tt::SysvScopedLock lk(st.mu);
    DWORD h = st.next_handle;
    if (h == 0) h = 1u;
    if (!st.callbacks.count(h) && !tt::try_hash_insert_probe(st.callbacks)) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return 0;
    }
    st.next_handle = h + 1u;
    st.callbacks[h] = cb;
    return h;
}

static WINAPI void tt_DavUnregisterAuthCallback(DWORD handle)
{
    if (!handle) return;
    auto &st = dav_state();
    tt::SysvScopedLock lk(st.mu);
    st.callbacks.erase(handle);
}

constexpr DWORD WN_SUCCESS_          = 0u;
constexpr DWORD WN_BAD_HANDLE_       = 6u;
constexpr DWORD WN_BAD_NETNAME_      = 67u;
constexpr DWORD WN_MORE_DATA_        = 234u;
constexpr DWORD WN_NO_MORE_ENTRIES_  = 259u;
constexpr DWORD WN_NO_NETWORK_       = 1222u;
constexpr DWORD WN_NOT_CONNECTED_    = 2250u;
constexpr DWORD ERR_NOT_LOCKED_      = 158u;
constexpr DWORD ERR_NOT_SUPPORTED_   = 50u;

static WINAPI DWORD tt_DavCancelConnectionsToServer(WCHAR *lpName, BOOL fForce)
{
    (void)fForce;
    std::u16string s;
    if (!lpName || !read_wstr_u16(lpName, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DavFreeUsedDiskSpace(DWORD percent)
{
    if (percent > 100u) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DavGetDiskSpaceUsage(HANDLE hFile, uint64_t *pFree, uint64_t *pTotal, uint64_t *pTotalFree)
{
    if (pFree) {
        if (!tt_mem_writable(pFree, sizeof(*pFree))) return ERROR_INVALID_PARAMETER;
        *pFree = 0;
    }
    if (pTotal) {
        if (!tt_mem_writable(pTotal, sizeof(*pTotal))) return ERROR_INVALID_PARAMETER;
        *pTotal = 0;
    }
    if (pTotalFree) {
        if (!tt_mem_writable(pTotalFree, sizeof(*pTotalFree))) return ERROR_INVALID_PARAMETER;
        *pTotalFree = 0;
    }
    if (!hFile || hFile == INVALID_HANDLE_VALUE) return ERROR_INVALID_HANDLE;
    tt::Ref obj(tt_handle_get(hFile, TT_OBJ_FILE));
    if (!obj) return ERROR_INVALID_HANDLE;
    int fd = obj->u.file.fd;
    struct statvfs sv{};
    int rc = (fd >= 0) ? fstatvfs(fd, &sv) : -1;
    int saved_err = errno;
    if (rc != 0) return (fd < 0) ? ERROR_INVALID_HANDLE : tt_errno_to_win(saved_err);
    /* FUSE/WebDAV mounts that report 0 blocks: match tt_statvfs 1 TiB fallback */
    if (!sv.f_blocks) {
        sv.f_bsize = sv.f_frsize = 4096;
        sv.f_blocks = sv.f_bfree = sv.f_bavail = 1u << 28;
    }
    uint64_t fr = sv.f_frsize ? (uint64_t)sv.f_frsize : (uint64_t)sv.f_bsize;
    uint64_t avail = (uint64_t)sv.f_bavail * fr;
    uint64_t total = (uint64_t)sv.f_blocks * fr;
    uint64_t tfree = (uint64_t)sv.f_bfree * fr;
    if (pFree && !tt_poke_copy(pFree, &avail, sizeof(avail))) return ERROR_INVALID_PARAMETER;
    if (pTotal && !tt_poke_copy(pTotal, &total, sizeof(total))) return ERROR_INVALID_PARAMETER;
    if (pTotalFree && !tt_poke_copy(pTotalFree, &tfree, sizeof(tfree))) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DavGetTheLockOwnerOfTheFile(const WCHAR *fileName, WCHAR *ownerBuf, ULONG *ownerLenBytes)
{
    std::u16string fn;
    if (!fileName || !read_wstr_u16(fileName, fn) || fn.empty()) return ERROR_INVALID_PARAMETER;
    if (!ownerLenBytes || !tt_mem_writable(ownerLenBytes, sizeof(*ownerLenBytes))) return ERROR_INVALID_PARAMETER;
    (void)ownerBuf;
    *ownerLenBytes = 0;
    return ERR_NOT_LOCKED_;
}

static WINAPI DWORD tt_DavInvalidateCache(WCHAR *urlName)
{
    std::u16string url;
    if (!urlName || !read_wstr_u16(urlName, url) || url.empty()) return ERROR_INVALID_PARAMETER;
    return ERROR_SUCCESS;
}

static WINAPI HRESULT tt_dav_DllCanUnloadNow(void) { return 0 /* S_OK */; }
static WINAPI HRESULT tt_dav_DllGetClassObject(const void *rclsid, const void *riid, void **ppv)
{
    (void)rclsid; (void)riid;
    if (!ppv || !tt_mem_writable(ppv, sizeof(*ppv))) return (HRESULT)0x80004003u; /* E_POINTER */
    *ppv = nullptr;
    return (HRESULT)0x80040111u; /* CLASS_E_CLASSNOTAVAILABLE */
}

static WINAPI DWORD tt_NPAddConnection(void *lpNetResource, WCHAR *lpPassword, WCHAR *lpUserName)
{
    if (!lpNetResource || !tt_mem_readable(lpNetResource, 32)) return ERROR_INVALID_PARAMETER;
    std::u16string p, u;
    if (!read_wstr_u16(lpPassword, p) || !read_wstr_u16(lpUserName, u)) return ERROR_INVALID_PARAMETER;
    return WN_NO_NETWORK_;
}

static WINAPI DWORD tt_NPAddConnection3(HANDLE hwndOwner, void *lpNetResource, WCHAR *lpPassword, WCHAR *lpUserName, DWORD dwFlags)
{
    (void)hwndOwner; (void)dwFlags;
    return tt_NPAddConnection(lpNetResource, lpPassword, lpUserName);
}

static WINAPI DWORD tt_NPCancelConnection(WCHAR *lpName, BOOL fForce)
{
    (void)fForce;
    std::u16string s;
    if (!lpName || !read_wstr_u16(lpName, s) || s.empty()) return ERROR_INVALID_PARAMETER;
    return WN_NOT_CONNECTED_;
}

static WINAPI DWORD tt_NPOpenEnum(DWORD scope, DWORD type, DWORD usage, void *lpNetResource, HANDLE *lphEnum)
{
    (void)scope; (void)type; (void)usage;
    if (!lphEnum || !tt_mem_writable(lphEnum, sizeof(*lphEnum))) return ERROR_INVALID_PARAMETER;
    if (lpNetResource && !tt_mem_readable(lpNetResource, 32)) return ERROR_INVALID_PARAMETER;
    HANDLE h = nullptr;
    {
        auto &st = dav_state();
        tt::SysvScopedLock lk(st.mu);
        if (!tt::try_hash_insert_probe(st.enums)) return ERROR_NOT_ENOUGH_MEMORY;
        h = (HANDLE)(uintptr_t)(st.next_enum++);
        st.enums.insert(h);
    }
    if (!tt_probe_poke_copy(lphEnum, &h, sizeof h)) {
        auto &st = dav_state();
        tt::SysvScopedLock lk(st.mu);
        st.enums.erase(h);
        return ERROR_INVALID_PARAMETER;
    }
    return WN_SUCCESS_;
}

static WINAPI DWORD tt_NPEnumResource(HANDLE hEnum, DWORD *lpcCount, void *lpBuffer, DWORD *lpBufferSize)
{
    if (!lpcCount || !lpBufferSize ||
        !tt_mem_writable(lpcCount, sizeof(*lpcCount)) || !tt_mem_writable(lpBufferSize, sizeof(*lpBufferSize)))
        return ERROR_INVALID_PARAMETER;
    (void)lpBuffer;
    bool valid = false;
    {
        auto &st = dav_state();
        tt::ScopedLock lk(st.mu);
        valid = st.enums.count(hEnum) > 0;
    }
    if (!valid) return WN_BAD_HANDLE_;
    *lpcCount = 0;
    return WN_NO_MORE_ENTRIES_;
}

static WINAPI DWORD tt_NPCloseEnum(HANDLE hEnum)
{
    auto &st = dav_state();
    tt::SysvScopedLock lk(st.mu);
    return st.enums.erase(hEnum) ? WN_SUCCESS_ : WN_BAD_HANDLE_;
}

static WINAPI DWORD tt_NPFormatNetworkName(WCHAR *lpRemoteName, WCHAR *lpFormattedName, DWORD *lpnLength,
                                           DWORD dwFlags, DWORD dwAveCharPerLine)
{
    (void)dwFlags; (void)dwAveCharPerLine;
    std::u16string rem;
    if (!lpRemoteName || !read_wstr_u16(lpRemoteName, rem) ||
        !lpnLength || !tt_mem_writable(lpnLength, sizeof(*lpnLength)))
        return ERROR_INVALID_PARAMETER;
    DWORD need = (DWORD)(rem.size() + 1);
    if (!lpFormattedName || *lpnLength < need) {
        *lpnLength = need;
        return WN_MORE_DATA_;
    }
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)need, sizeof(WCHAR), &bytes) || !tt_mem_writable(lpFormattedName, bytes))
        return ERROR_INVALID_PARAMETER;
    memcpy(lpFormattedName, rem.data(), rem.size() * sizeof(WCHAR));
    lpFormattedName[rem.size()] = 0;
    *lpnLength = need;
    return WN_SUCCESS_;
}

static WINAPI DWORD tt_NPGetCaps(DWORD nIndex)
{
    switch (nIndex) {
    case 1u /* WNNC_SPEC_VERSION */:   return 0x00050001u;
    case 2u /* WNNC_NET_TYPE */:       return 0x002E0000u; /* WNNC_NET_DAV */
    case 3u /* WNNC_DRIVER_VERSION */: return 0x00010000u;
    case 6u /* WNNC_CONNECTION */:     return 0x00000027u;
    case 11u /* WNNC_ENUMERATION */:   return 0x00000007u;
    case 12u /* WNNC_START */:         return 1u;
    default:                           return 0u;
    }
}

static WINAPI DWORD tt_NPGetConnection(WCHAR *lpLocalName, WCHAR *lpRemoteName, DWORD *lpnBufferLen)
{
    std::u16string loc;
    if (!lpLocalName || !read_wstr_u16(lpLocalName, loc) ||
        !lpnBufferLen || !tt_mem_writable(lpnBufferLen, sizeof(*lpnBufferLen)))
        return ERROR_INVALID_PARAMETER;
    (void)lpRemoteName;
    return WN_NOT_CONNECTED_;
}

static WINAPI DWORD tt_NPGetResourceInformation(void *lpNetResource, void *lpBuffer, DWORD *lpBufferSize, WCHAR **lplpSystem)
{
    if (!lpNetResource || !tt_mem_readable(lpNetResource, 32) ||
        !lpBufferSize || !tt_mem_writable(lpBufferSize, sizeof(*lpBufferSize)))
        return ERROR_INVALID_PARAMETER;
    if (lplpSystem && tt_mem_writable(lplpSystem, sizeof(*lplpSystem))) *lplpSystem = nullptr;
    (void)lpBuffer;
    return WN_BAD_NETNAME_;
}

static WINAPI DWORD tt_NPGetResourceParent(void *lpNetResource, void *lpBuffer, DWORD *lpBufferSize)
{
    if (!lpNetResource || !tt_mem_readable(lpNetResource, 32) ||
        !lpBufferSize || !tt_mem_writable(lpBufferSize, sizeof(*lpBufferSize)))
        return ERROR_INVALID_PARAMETER;
    (void)lpBuffer;
    return WN_BAD_NETNAME_;
}

static WINAPI DWORD tt_NPGetUniversalName(WCHAR *lpLocalPath, DWORD dwInfoLevel, void *lpBuffer, DWORD *lpBufferSize)
{
    std::u16string lp;
    if (!lpLocalPath || !read_wstr_u16(lpLocalPath, lp) ||
        !lpBufferSize || !tt_mem_writable(lpBufferSize, sizeof(*lpBufferSize)))
        return ERROR_INVALID_PARAMETER;
    (void)dwInfoLevel; (void)lpBuffer;
    return WN_NOT_CONNECTED_;
}

static WINAPI DWORD tt_NPGetUser(WCHAR *lpName, WCHAR *lpUserName, DWORD *lpnBufferLen)
{
    std::u16string nm;
    if (!read_wstr_u16(lpName, nm) || !lpnBufferLen || !tt_mem_writable(lpnBufferLen, sizeof(*lpnBufferLen)))
        return ERROR_INVALID_PARAMETER;
    (void)lpUserName;
    return WN_NOT_CONNECTED_;
}

/* ============================================================================
 * 4. scardsvr.dll
 * ============================================================================ */

struct SERVICE_STATUS_SC_ {
    DWORD dwServiceType;
    DWORD dwCurrentState;
    DWORD dwControlsAccepted;
    DWORD dwWin32ExitCode;
    DWORD dwServiceSpecificExitCode;
    DWORD dwCheckPoint;
    DWORD dwWaitHint;
};

struct SCardSvrState {
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    HANDLE svc_handle = nullptr;
    HANDLE stop_event = nullptr;
    bool active = false;
    bool stopping = false;
};
SCardSvrState &scardsvr_state() { static SCardSvrState s; return s; }

static WINAPI DWORD scardsvr_ctrl_handler(DWORD ctrl, DWORD event_type, void *event_data, void *context)
{
    (void)event_type; (void)event_data; (void)context;
    using set_status_t = BOOL (WINAPI *)(HANDLE, SERVICE_STATUS_SC_ *);
    using set_event_t  = BOOL (WINAPI *)(HANDLE);
    auto pSetStatus = sec_api<set_status_t>("advapi32", "SetServiceStatus");
    auto pSetEvent  = sec_api<set_event_t>("kernel32", "SetEvent");

    HANDLE hsvc = nullptr;
    HANDLE hev = nullptr;
    bool is_stop = (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */);
    {
        auto &st = scardsvr_state();
        tt::SysvScopedLock lk(st.mu);
        if (!st.active) return ERROR_SUCCESS;
        if (is_stop) st.stopping = true;
        hsvc = st.svc_handle;
        hev = st.stop_event;
    }

    SERVICE_STATUS_SC_ ss{};
    ss.dwServiceType = 0x20 /* SERVICE_WIN32_SHARE_PROCESS */;
    if (is_stop) {
        ss.dwCurrentState = 3 /* SERVICE_STOP_PENDING */;
        ss.dwControlsAccepted = 0;
        if (pSetStatus && hsvc) pSetStatus(hsvc, &ss);
        if (pSetEvent && hev) pSetEvent(hev);
        return ERROR_SUCCESS;
    }
    ss.dwCurrentState = 4 /* SERVICE_RUNNING */;
    ss.dwControlsAccepted = 1 | 4 /* STOP | SHUTDOWN */;
    if (pSetStatus && hsvc) pSetStatus(hsvc, &ss);
    return ERROR_SUCCESS;
}

static WINAPI void tt_CalaisMain(DWORD argc, WCHAR **argv)
{
    (void)argc; (void)argv;
    using create_ev_t = HANDLE (WINAPI *)(void *, BOOL, BOOL, const WCHAR *);
    using reg_ctrl_t  = HANDLE (WINAPI *)(const WCHAR *, void *, void *);
    using set_st_t    = BOOL (WINAPI *)(HANDLE, SERVICE_STATUS_SC_ *);
    using wait_t      = DWORD (WINAPI *)(HANDLE, DWORD);
    using close_t     = BOOL (WINAPI *)(HANDLE);

    auto pCreateEv = sec_api<create_ev_t>("kernel32", "CreateEventW");
    auto pRegCtrl  = sec_api<reg_ctrl_t>("advapi32", "RegisterServiceCtrlHandlerExW");
    auto pSetSt    = sec_api<set_st_t>("advapi32", "SetServiceStatus");
    auto pWait     = sec_api<wait_t>("kernel32", "WaitForSingleObject");
    auto pClose    = sec_api<close_t>("kernel32", "CloseHandle");
    if (!pCreateEv || !pRegCtrl || !pSetSt || !pWait || !pClose) return;

    HANDLE ev = pCreateEv(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return;

    auto &st = scardsvr_state();
    bool already_active = false;
    {
        tt::SysvScopedLock lk(st.mu);
        if (st.active) {
            already_active = true;
        } else {
            st.stop_event = ev;
            st.svc_handle = nullptr;
            st.active = true;
            st.stopping = false;
        }
    }
    if (already_active) {
        pClose(ev);
        return;
    }

    static const WCHAR svc_name[] = { 'S','C','a','r','d','S','v','r',0 };
    HANDLE svc = pRegCtrl(svc_name, (void *)scardsvr_ctrl_handler, nullptr);
    if (!svc) {
        {
            tt::SysvScopedLock lk(st.mu);
            st.active = false;
            st.stopping = false;
            st.stop_event = nullptr;
            st.svc_handle = nullptr;
        }
        pClose(ev);
        return;
    }

    bool already_stopping = false;
    {
        tt::SysvScopedLock lk(st.mu);
        st.svc_handle = svc;
        already_stopping = st.stopping;
    }

    SERVICE_STATUS_SC_ ss{};
    ss.dwServiceType = 0x20;
    if (!already_stopping) {
        ss.dwCurrentState = 4 /* SERVICE_RUNNING */;
        ss.dwControlsAccepted = 1 | 4;
        ss.dwWaitHint = 10000;
        pSetSt(svc, &ss);
        pWait(ev, 0xFFFFFFFFu);
    }

    {
        tt::SysvScopedLock lk(st.mu);
        st.active = false;
        st.stopping = false;
        st.stop_event = nullptr;
        st.svc_handle = nullptr;
    }

    ss.dwCurrentState = 1 /* SERVICE_STOPPED */;
    ss.dwControlsAccepted = 0;
    ss.dwWaitHint = 0;
    pSetSt(svc, &ss);
    pClose(ev);
}

static void *g_scardsvr_svchost_globals = nullptr;

static WINAPI DWORD tt_InitSmartCardService(void)
{
    return ERROR_SUCCESS;
}

static WINAPI void tt_SvchostPushServiceGlobals(void *globals)
{
    auto &st = scardsvr_state();
    tt::ScopedLock lk(st.mu);
    g_scardsvr_svchost_globals = globals;
}

/* ============================================================================
 * 5. kerberos.dll & 6. msv1_0.dll (LSA & User-Mode SSP Dispatch Tables)
 * ============================================================================ */

constexpr ULONG SECPKG_INTERFACE_VERSION_ = 0x00010000u;
constexpr NTSTATUS STATUS_SUCCESS_        = 0;
constexpr NTSTATUS STATUS_INVALID_PARAM_  = (NTSTATUS)0xC000000Du;

struct SECPKG_INFO_W_ {
    ULONG  fCapabilities;
    USHORT wVersion;
    USHORT wRPCID;
    ULONG  cbMaxToken;
    WCHAR *Name;
    WCHAR *Comment;
};

struct SECPKG_FUNCTION_TABLE_ {
    void *fn[38]; /* Windows SECPKG_FUNCTION_TABLE (v1..v8: slots 0..37) */
};

struct SECPKG_USER_FUNCTION_TABLE_ {
    void *fn[14]; /* Windows SECPKG_USER_FUNCTION_TABLE (slots 0..13) */
};

/* Kerberos package callbacks */
static WCHAR g_krb_name_w[]    = { 'K','e','r','b','e','r','o','s',0 };
static WCHAR g_krb_comment_w[] = { 'M','i','c','r','o','s','o','f','t',' ','K','e','r','b','e','r','o','s',' ','V','1','.','0',0 };

constexpr NTSTATUS STATUS_NOT_SUPPORTED_     = (NTSTATUS)0xC00000BBu;
constexpr NTSTATUS STATUS_NO_LOGON_SERVERS_  = (NTSTATUS)0xC000005Eu;
constexpr NTSTATUS STATUS_LOGON_FAILURE_     = (NTSTATUS)0xC000006Du;

static std::atomic<int> g_krb_initialized{0};

static WINAPI NTSTATUS krb_SpInitialize(ULONG_PTR pkg_id, void *params, void *lsa_fns)
{
    (void)pkg_id; (void)params; (void)lsa_fns;
    g_krb_initialized.store(1, std::memory_order_release);
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS krb_SpShutdown(void)
{
    g_krb_initialized.store(0, std::memory_order_release);
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS krb_SpGetInfo(SECPKG_INFO_W_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof(*info))) return STATUS_INVALID_PARAM_;
    info->fCapabilities = 0x00082B3Fu; /* INTEGRITY|PRIVACY|TOKEN_ONLY|DATAGRAM|CONNECTION|MULTI_REQUIRED|EXTENDED_ERROR|IMPERSONATION|ACCEPT_WIN32_NAME|NEGOTIABLE|GSS_COMPATIBLE|LOGON|MUTUAL_AUTH|DELEGATION */
    info->wVersion = 1;
    info->wRPCID = 16; /* RPC_C_AUTHN_GSS_KERBEROS */
    info->cbMaxToken = 48000;
    info->Name = g_krb_name_w;
    info->Comment = g_krb_comment_w;
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS krb_SpInstanceInit(ULONG version, void *dll_fns, void **user_fns)
{
    (void)version; (void)dll_fns;
    if (user_fns && tt_mem_writable(user_fns, sizeof(*user_fns))) *user_fns = nullptr;
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS krb_SpDeleteUserModeContext(ULONG_PTR handle)
{
    (void)handle;
    return STATUS_SUCCESS_;
}

static SECPKG_FUNCTION_TABLE_ g_krb_lsa_table = { {
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
    (void *)krb_SpInitialize, /* 8: Initialize */
    (void *)krb_SpShutdown,   /* 9: Shutdown */
    (void *)krb_SpGetInfo,    /* 10: GetInfo */
} };

static SECPKG_USER_FUNCTION_TABLE_ g_krb_user_table = { {
    (void *)krb_SpInstanceInit,          /* 0: InstanceInit */
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
    (void *)krb_SpDeleteUserModeContext, /* 9: DeleteUserModeContext */
} };

static WINAPI NTSTATUS tt_krb_SpLsaModeInitialize(ULONG lsa_version, ULONG *package_version,
                                                  SECPKG_FUNCTION_TABLE_ **table, ULONG *table_count)
{
    (void)lsa_version;
    if (!package_version || !table || !table_count ||
        !tt_mem_writable(package_version, sizeof(*package_version)) ||
        !tt_mem_writable(table, sizeof(*table)) ||
        !tt_mem_writable(table_count, sizeof(*table_count)))
        return STATUS_INVALID_PARAM_;
    *package_version = SECPKG_INTERFACE_VERSION_;
    *table = &g_krb_lsa_table;
    *table_count = 1;
    g_krb_initialized.store(1, std::memory_order_release);
    return STATUS_SUCCESS_;
}

static WINAPI NTSTATUS tt_krb_SpUserModeInitialize(ULONG lsa_version, ULONG *package_version,
                                                   SECPKG_USER_FUNCTION_TABLE_ **table, ULONG *table_count)
{
    if (!package_version || !table || !table_count ||
        !tt_mem_writable(package_version, sizeof(*package_version)) ||
        !tt_mem_writable(table, sizeof(*table)) ||
        !tt_mem_writable(table_count, sizeof(*table_count)))
        return STATUS_INVALID_PARAM_;
    if (lsa_version < SECPKG_INTERFACE_VERSION_) return STATUS_INVALID_PARAM_;
    *package_version = SECPKG_INTERFACE_VERSION_;
    *table = &g_krb_user_table;
    *table_count = 1;
    return STATUS_SUCCESS_;
}

static std::atomic<DWORD> g_krb_last_domain_class{0};
static std::atomic<uint32_t> g_krb_kdc_cb_count{0};

static WINAPI NTSTATUS tt_KerbDomainChangeCallback(DWORD info_class)
{
    /* POLICY_NOTIFICATION_INFORMATION_CLASS: 1..12 */
    if (info_class < 1u || info_class > 12u)
        return STATUS_INVALID_PARAM_;
    g_krb_last_domain_class.store(info_class, std::memory_order_release);
    return STATUS_SUCCESS_;
}

static WINAPI NTSTATUS tt_KerbCreateTokenFromTicket(HANDLE lsa_handle, void *ticket_buf, ULONG ticket_len,
                                                    ULONG flags, void *out_token, void *out_luid, void *out_status)
{
    (void)lsa_handle; (void)flags;
    if (ticket_len > 0 && (!ticket_buf || !tt_mem_readable(ticket_buf, ticket_len)))
        return STATUS_INVALID_PARAM_;
    if (out_token && tt_mem_writable(out_token, sizeof(HANDLE))) *(HANDLE *)out_token = nullptr;
    if (out_luid && tt_mem_writable(out_luid, 8)) memset(out_luid, 0, 8);
    if (out_status && tt_mem_writable(out_status, sizeof(NTSTATUS))) *(NTSTATUS *)out_status = STATUS_NO_LOGON_SERVERS_;
    return STATUS_NO_LOGON_SERVERS_;
}

static WINAPI BOOL tt_KerbIsInitialized(void)
{
    return g_krb_initialized.load(std::memory_order_acquire) ? TRUE : FALSE;
}

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);

static WINAPI NTSTATUS tt_KerbKdcCallBack(void *ctx)
{
    if (!g_krb_initialized.load(std::memory_order_acquire) || !ctx || !tt_mem_readable(ctx, sizeof(ULONG))) {
        ULONG_PTR info[2] = { 0, (ULONG_PTR)ctx };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return STATUS_INVALID_PARAM_;
    }
    g_krb_kdc_cb_count.fetch_add(1u, std::memory_order_acq_rel);
    return STATUS_SUCCESS_;
}

static WINAPI NTSTATUS tt_KerbMakeKdcCall(void *realm, void *account, ULONG flags,
                                          void *req_buf, ULONG req_len, void **resp_buf, ULONG *resp_len)
{
    (void)realm; (void)account; (void)flags;
    if (req_len > 0 && (!req_buf || !tt_mem_readable(req_buf, req_len))) return STATUS_INVALID_PARAM_;
    if (resp_buf) {
        if (!tt_mem_writable(resp_buf, sizeof(*resp_buf))) return STATUS_INVALID_PARAM_;
        *resp_buf = nullptr;
    }
    if (resp_len) {
        if (!tt_mem_writable(resp_len, sizeof(*resp_len))) return STATUS_INVALID_PARAM_;
        *resp_len = 0;
    }
    return STATUS_NO_LOGON_SERVERS_;
}

static WINAPI NTSTATUS tt_Kerberos(void)
{
    return STATUS_SUCCESS_;
}

/* MSV1_0 (NTLM) package callbacks */
static WCHAR g_ntlm_name_w[]    = { 'N','T','L','M',0 };
static WCHAR g_ntlm_comment_w[] = { 'N','T','L','M',' ','S','e','c','u','r','i','t','y',' ','P','a','c','k','a','g','e',0 };

static std::atomic<int> g_ntlm_initialized{0};
static std::atomic<ULONG_PTR> g_ntlm_pkg_id{0};

static WINAPI NTSTATUS ntlm_SpInitialize(ULONG_PTR pkg_id, void *params, void *lsa_fns)
{
    if (params && !tt_mem_readable(params, sizeof(ULONG))) {
        ULONG_PTR info[2] = { 0, (ULONG_PTR)params };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return STATUS_INVALID_PARAM_;
    }
    if (lsa_fns && !tt_mem_readable(lsa_fns, sizeof(void *))) {
        ULONG_PTR info[2] = { 0, (ULONG_PTR)lsa_fns };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return STATUS_INVALID_PARAM_;
    }
    g_ntlm_pkg_id.store(pkg_id, std::memory_order_release);
    g_ntlm_initialized.store(1, std::memory_order_release);
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS ntlm_SpShutdown(void)
{
    g_ntlm_initialized.store(0, std::memory_order_release);
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS ntlm_SpGetInfo(SECPKG_INFO_W_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof(*info))) return STATUS_INVALID_PARAM_;
    info->fCapabilities = 0x00082B37u; /* INTEGRITY|PRIVACY|TOKEN_ONLY|CONNECTION|MULTI_REQUIRED|IMPERSONATION|ACCEPT_WIN32_NAME|NEGOTIABLE|LOGON */
    info->wVersion = 1;
    info->wRPCID = 10; /* RPC_C_AUTHN_WINNT */
    info->cbMaxToken = 2888;
    info->Name = g_ntlm_name_w;
    info->Comment = g_ntlm_comment_w;
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS ntlm_SpInstanceInit(ULONG version, void *dll_fns, void **user_fns)
{
    (void)version; (void)dll_fns;
    if (user_fns && tt_mem_writable(user_fns, sizeof(*user_fns))) *user_fns = nullptr;
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS ntlm_SpDeleteUserModeContext(ULONG_PTR handle)
{
    (void)handle;
    return STATUS_SUCCESS_;
}

static SECPKG_FUNCTION_TABLE_ g_ntlm_lsa_table = { {
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
    (void *)ntlm_SpInitialize, /* 8: Initialize */
    (void *)ntlm_SpShutdown,   /* 9: Shutdown */
    (void *)ntlm_SpGetInfo,    /* 10: GetInfo */
} };

static SECPKG_USER_FUNCTION_TABLE_ g_ntlm_user_table = { {
    (void *)ntlm_SpInstanceInit,          /* 0: InstanceInit */
    nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
    (void *)ntlm_SpDeleteUserModeContext, /* 9: DeleteUserModeContext */
} };

static WINAPI NTSTATUS tt_ntlm_SpLsaModeInitialize(ULONG lsa_version, ULONG *package_version,
                                                   SECPKG_FUNCTION_TABLE_ **table, ULONG *table_count)
{
    (void)lsa_version;
    if (!package_version || !table || !table_count ||
        !tt_mem_writable(package_version, sizeof(*package_version)) ||
        !tt_mem_writable(table, sizeof(*table)) ||
        !tt_mem_writable(table_count, sizeof(*table_count)))
        return STATUS_INVALID_PARAM_;
    *package_version = SECPKG_INTERFACE_VERSION_;
    *table = &g_ntlm_lsa_table;
    *table_count = 1;
    return STATUS_SUCCESS_;
}

static WINAPI NTSTATUS tt_ntlm_SpUserModeInitialize(ULONG lsa_version, ULONG *package_version,
                                                    SECPKG_USER_FUNCTION_TABLE_ **table, ULONG *table_count)
{
    if (!package_version || !table || !table_count ||
        !tt_mem_writable(package_version, sizeof(*package_version)) ||
        !tt_mem_writable(table, sizeof(*table)) ||
        !tt_mem_writable(table_count, sizeof(*table_count)))
        return STATUS_INVALID_PARAM_;
    if (lsa_version < SECPKG_INTERFACE_VERSION_) return STATUS_INVALID_PARAM_;
    *package_version = SECPKG_INTERFACE_VERSION_;
    *table = &g_ntlm_user_table;
    *table_count = 1;
    return STATUS_SUCCESS_;
}

static WINAPI NTSTATUS tt_LsaApInitializePackage(ULONG auth_pkg_id, void *lsa_dispatch, void *database,
                                                 void *confidentiality, void **auth_pkg_name)
{
    (void)auth_pkg_id; (void)lsa_dispatch; (void)database; (void)confidentiality;
    if (auth_pkg_name && !tt_mem_writable(auth_pkg_name, sizeof(*auth_pkg_name)))
        return STATUS_INVALID_PARAM_;
    return STATUS_SUCCESS_;
}

static WINAPI NTSTATUS tt_LsaApCallPackage(void *client_req, void *submit_buf, void *client_buf_base,
                                           ULONG submit_len, void **ret_buf, ULONG *ret_len, NTSTATUS *proto_status)
{
    (void)client_req; (void)client_buf_base;
    if (ret_buf) {
        void *nullp = nullptr;
        if (!tt_poke_copy(ret_buf, &nullp, sizeof(nullp))) return STATUS_INVALID_PARAM_;
    }
    if (ret_len) {
        ULONG zero = 0;
        if (!tt_poke_copy(ret_len, &zero, sizeof(zero))) return STATUS_INVALID_PARAM_;
    }
    if (proto_status) {
        NTSTATUS ok_st = STATUS_SUCCESS_;
        if (!tt_poke_copy(proto_status, &ok_st, sizeof(ok_st))) return STATUS_INVALID_PARAM_;
    }
    if (submit_len > 0 && (!submit_buf || !tt_mem_readable(submit_buf, submit_len)))
        return STATUS_INVALID_PARAM_;
    if (submit_len < sizeof(ULONG) || !submit_buf)
        return STATUS_INVALID_PARAM_;

    ULONG msg_type = 0;
    if (!tt_peek_copy(&msg_type, submit_buf, sizeof(msg_type))) return STATUS_INVALID_PARAM_;

    if (msg_type == 0u /* MsV1_0Lm20ChallengeRequest */) {
        struct MsvChalResp_ {
            ULONG MessageType;
            BYTE ChallengeToClient[8];
        };
        static_assert(sizeof(MsvChalResp_) == 12, "MSV1_0_LM20_CHALLENGE_RESPONSE");
        MsvChalResp_ *resp = (MsvChalResp_ *)tt_heap_alloc(sizeof(*resp), true);
        if (!resp) return (NTSTATUS)0xC0000017u; /* STATUS_NO_MEMORY */
        resp->MessageType = 0u;
        if (!tt_getrandom_full(resp->ChallengeToClient, sizeof(resp->ChallengeToClient))) {
            tt_heap_free(resp);
            return (NTSTATUS)0xC0000017u;
        }
        ULONG rlen = sizeof(*resp);
        if (ret_buf) {
            if ((ret_len && !tt_poke_copy(ret_len, &rlen, sizeof(rlen))) ||
                !tt_poke_copy(ret_buf, &resp, sizeof(resp))) {
                ULONG zero = 0;
                if (ret_len) (void)tt_poke_copy(ret_len, &zero, sizeof(zero));
                tt_heap_free(resp);
                return STATUS_INVALID_PARAM_;
            }
        } else {
            tt_heap_free(resp);
            if (ret_len && !tt_poke_copy(ret_len, &rlen, sizeof(rlen)))
                return STATUS_INVALID_PARAM_;
        }
        return STATUS_SUCCESS_;
    }

    if (msg_type == 7u /* MsV1_0GenericPassthroughMessage */) {
        struct MsvUniStr_ { USHORT Length; USHORT MaximumLength; WCHAR *Buffer; };
        struct MsvPassthroughReq_ {
            ULONG MessageType;
            MsvUniStr_ DomainName;
            MsvUniStr_ PackageName;
            ULONG DataLength;
            BYTE *LogonData;
        };
        if (submit_len < sizeof(MsvPassthroughReq_)) return STATUS_INVALID_PARAM_;
        MsvPassthroughReq_ req{};
        if (!tt_peek_copy(&req, submit_buf, sizeof(req))) return STATUS_INVALID_PARAM_;
        if ((req.DomainName.Length > req.DomainName.MaximumLength) ||
            (req.DomainName.Length > 0 && (!req.DomainName.Buffer || !tt_mem_readable(req.DomainName.Buffer, req.DomainName.Length))) ||
            (req.PackageName.Length > req.PackageName.MaximumLength) ||
            (req.PackageName.Length > 0 && (!req.PackageName.Buffer || !tt_mem_readable(req.PackageName.Buffer, req.PackageName.Length))) ||
            (req.DataLength > 0 && (!req.LogonData || !tt_mem_readable(req.LogonData, req.DataLength))))
            return STATUS_INVALID_PARAM_;
        NTSTATUS nls = (NTSTATUS)0xC000005Eu; /* STATUS_NO_LOGON_SERVERS */
        if (proto_status && !tt_poke_copy(proto_status, &nls, sizeof(nls))) return STATUS_INVALID_PARAM_;
        return STATUS_SUCCESS_;
    }

    return STATUS_INVALID_PARAM_;
}

static WINAPI NTSTATUS tt_LsaApCallPackagePassthrough(void *client_req, void *submit_buf, void *client_buf_base,
                                                      ULONG submit_len, void **ret_buf, ULONG *ret_len, NTSTATUS *proto_status)
{
    return tt_LsaApCallPackage(client_req, submit_buf, client_buf_base, submit_len, ret_buf, ret_len, proto_status);
}

static WINAPI NTSTATUS tt_LsaApCallPackageUntrusted(void *client_req, void *submit_buf, void *client_buf_base,
                                                    ULONG submit_len, void **ret_buf, ULONG *ret_len, NTSTATUS *proto_status)
{
    return tt_LsaApCallPackage(client_req, submit_buf, client_buf_base, submit_len, ret_buf, ret_len, proto_status);
}

static WINAPI void tt_LsaApLogonTerminated(void *logon_id)
{
    if (!logon_id) return;
    NTSTATUS pst = 0;
    uint64_t luid = 0;
    if (!tt_probe_read_range(logon_id, sizeof(luid), &pst)) return;
    memcpy(&luid, logon_id, sizeof(luid));
    TT_TRACE("msv1_0: LsaApLogonTerminated(luid=%#llx)\n", (unsigned long long)luid);
}

static WINAPI NTSTATUS tt_LsaApLogonUserEx2(void *client_req, ULONG logon_type, void *auth_info, void *client_base,
                                            ULONG auth_len, void **prof_buf, ULONG *prof_len, void *logon_id,
                                            NTSTATUS *sub_status, ULONG *tok_info_type, void **tok_info,
                                            void **acct_name, void **auth_authority, void **machine_name,
                                            void *primary_creds, void **cached_creds)
{
    (void)client_req; (void)logon_type; (void)client_base; (void)logon_id; (void)primary_creds;
    if (auth_len > 0 && (!auth_info || !tt_mem_readable(auth_info, auth_len))) return STATUS_INVALID_PARAM_;
    if (prof_buf && tt_mem_writable(prof_buf, sizeof(*prof_buf))) *prof_buf = nullptr;
    if (prof_len && tt_mem_writable(prof_len, sizeof(*prof_len))) *prof_len = 0;
    if (sub_status && tt_mem_writable(sub_status, sizeof(*sub_status))) *sub_status = STATUS_LOGON_FAILURE_;
    if (tok_info_type && tt_mem_writable(tok_info_type, sizeof(*tok_info_type))) *tok_info_type = 0;
    if (tok_info && tt_mem_writable(tok_info, sizeof(*tok_info))) *tok_info = nullptr;
    if (acct_name && tt_mem_writable(acct_name, sizeof(*acct_name))) *acct_name = nullptr;
    if (auth_authority && tt_mem_writable(auth_authority, sizeof(*auth_authority))) *auth_authority = nullptr;
    if (machine_name && tt_mem_writable(machine_name, sizeof(*machine_name))) *machine_name = nullptr;
    if (cached_creds && tt_mem_writable(cached_creds, sizeof(*cached_creds))) *cached_creds = nullptr;
    return STATUS_LOGON_FAILURE_;
}

static WINAPI NTSTATUS tt_Msv1_0ExportSubAuthenticationRoutine(ULONG logon_level, void *logon_info, ULONG flags,
                                                              void *user_all, ULONG *which_fields, ULONG *user_flags,
                                                              BOOLEAN *authoritative, void *logoff_time, void *kickoff_time)
{
    (void)flags;
    if (logon_level < 1u || logon_level > 7u) return (NTSTATUS)0xC0000003u; /* STATUS_INVALID_INFO_CLASS */
    if (!logon_info || !tt_mem_readable(logon_info, sizeof(void *)) ||
        !user_all || !tt_mem_readable(user_all, sizeof(ULONG)))
        return STATUS_INVALID_PARAM_;
    if (which_fields && !tt_mem_writable(which_fields, sizeof(*which_fields))) return STATUS_INVALID_PARAM_;
    if (user_flags && !tt_mem_writable(user_flags, sizeof(*user_flags))) return STATUS_INVALID_PARAM_;
    if (authoritative && !tt_mem_writable(authoritative, sizeof(*authoritative))) return STATUS_INVALID_PARAM_;
    if (logoff_time && !tt_mem_writable(logoff_time, sizeof(int64_t))) return STATUS_INVALID_PARAM_;
    if (kickoff_time && !tt_mem_writable(kickoff_time, sizeof(int64_t))) return STATUS_INVALID_PARAM_;
    if (which_fields) *which_fields = 0;
    if (user_flags) *user_flags = 0;
    if (authoritative) *authoritative = 1;
    int64_t never = 0x7FFFFFFFFFFFFFFFLL;
    if (logoff_time) memcpy(logoff_time, &never, sizeof(never));
    if (kickoff_time) memcpy(kickoff_time, &never, sizeof(never));
    return STATUS_SUCCESS_;
}

static WINAPI BOOL tt_Msv1_0SubAuthenticationPresent(ULONG sub_auth_pkg)
{
    if (!g_ntlm_initialized.load(std::memory_order_acquire)) {
        /* Win11 26100: outside LSASS (uninitialized MSV1_0 package state), dereferencing internal LSA state faults. */
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        return FALSE;
    }
    if (sub_auth_pkg > 255u) return FALSE;
    typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *RegQueryValueExW_t)(HANDLE, const WCHAR *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);
    static void *s_open, *s_query, *s_close;
    auto pOpen  = (RegOpenKeyExW_t)tt_cached_builtin(&s_open, "advapi32", "RegOpenKeyExW");
    auto pQuery = (RegQueryValueExW_t)tt_cached_builtin(&s_query, "advapi32", "RegQueryValueExW");
    auto pClose = (RegCloseKey_t)tt_cached_builtin(&s_close, "advapi32", "RegCloseKey");
    if (!pOpen || !pQuery || !pClose) return FALSE;
    static const char16_t kPath[] = u"SYSTEM\\CurrentControlSet\\Control\\Lsa\\MSV1_0";
    HANDLE hkey = nullptr;
    if (pOpen((HANDLE)(uintptr_t)0x80000002u /* HKEY_LOCAL_MACHINE */, (const WCHAR *)kPath, 0, 0x20019u /* KEY_READ */, &hkey) != 0 || !hkey)
        return FALSE;
    char vname_a[16];
    snprintf(vname_a, sizeof(vname_a), "Auth%lu", (unsigned long)sub_auth_pkg);
    WCHAR vname_w[16] = {};
    for (size_t i = 0; vname_a[i] && i < 15; i++) vname_w[i] = (WCHAR)(unsigned char)vname_a[i];
    DWORD type = 0, cb = 0;
    LONG rc = pQuery(hkey, vname_w, nullptr, &type, nullptr, &cb);
    pClose(hkey);
    return (rc == 0 && (type == 1u /* REG_SZ */ || type == 2u /* REG_EXPAND_SZ */) && cb > sizeof(WCHAR)) ? TRUE : FALSE;
}

static WINAPI ULONG tt_MsvGetLogonAttemptCount(void) { return 0; }

static WINAPI BOOL tt_MsvIsIpAddressLocal(const WCHAR *addr)
{
    std::u16string s;
    if (!addr || !read_wstr_u16(addr, s) || s.empty()) return FALSE;
    std::string a = tt_u16_to_utf8(s);
    struct in_addr v4{};
    if (inet_pton(AF_INET, a.c_str(), &v4) == 1)
        return ((ntohl(v4.s_addr) >> 24) == 127u) ? TRUE : FALSE;
    struct in6_addr v6{};
    if (inet_pton(AF_INET6, a.c_str(), &v6) == 1)
        return IN6_IS_ADDR_LOOPBACK(&v6) ? TRUE : FALSE;
    return FALSE;
}

static WINAPI BOOL tt_MsvIsLocalhostAliases(const WCHAR *name)
{
    std::u16string s;
    if (!name || !read_wstr_u16(name, s) || s.empty()) return FALSE;
    std::string a = tt_u16_to_utf8(s);
    for (char &c : a) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    if (a == "localhost" || a == "localhost.localdomain" || a == "127.0.0.1" || a == "::1")
        return TRUE;
    return FALSE;
}

static WINAPI NTSTATUS tt_MsvSamLogoff(void *sam_handle, void *logon_info, void *user_sid)
{
    (void)sam_handle; (void)logon_info; (void)user_sid;
    /* Win11 26100: MsvSamLogoff returns STATUS_SUCCESS regardless of arguments. */
    return STATUS_SUCCESS_;
}

static WINAPI NTSTATUS tt_MsvSamValidate(void *sam_handle, ULONG uas_compat, void *logon_info, void *logon_domain,
                                        void *user_name, void *workstation, void *chal, void *nt_resp, void *lm_resp,
                                        void **user_session_key, void **lm_session_key)
{
    (void)sam_handle; (void)uas_compat; (void)logon_info; (void)logon_domain;
    (void)user_name; (void)workstation; (void)chal; (void)nt_resp; (void)lm_resp;
    if (user_session_key && tt_mem_writable(user_session_key, sizeof(*user_session_key))) *user_session_key = nullptr;
    if (lm_session_key && tt_mem_writable(lm_session_key, sizeof(*lm_session_key))) *lm_session_key = nullptr;
    return STATUS_LOGON_FAILURE_;
}

static WINAPI NTSTATUS tt_MsvValidateTarget(void *target_info, ULONG target_len, ULONG flags)
{
    (void)flags;
    if (target_len > 0 && (!target_info || !tt_mem_readable(target_info, target_len))) return STATUS_INVALID_PARAM_;
    return STATUS_SUCCESS_;
}

} // anonymous namespace

TT_EXPORTS("authz", authz_api,
    TT_X(AuthzAccessCheck),
    TT_X(AuthzAddSidsToContext),
    TT_X(AuthzCachedAccessCheck),
    TT_X(AuthzEnumerateSecurityEventSources),
    TT_X(AuthzEvaluateSacl),
    TT_X(AuthzFreeAuditEvent),
    TT_X(AuthzFreeContext),
    TT_X(AuthzFreeHandle),
    TT_X(AuthzFreeResourceManager),
    TT_X(AuthzGetInformationFromContext),
    TT_X(AuthzInitializeContextFromAuthzContext),
    TT_X(AuthzInitializeContextFromSid),
    TT_X(AuthzInitializeContextFromToken),
    TT_X(AuthzInitializeObjectAccessAuditEvent),
    TT_X(AuthzInitializeObjectAccessAuditEvent2),
    TT_X(AuthzInitializeResourceManager),
    TT_X(AuthzInstallSecurityEventSource),
    TT_X(AuthzOpenObjectAudit),
    TT_X(AuthzRegisterSecurityEventSource),
    TT_X(AuthzReportSecurityEvent),
    TT_X(AuthzReportSecurityEventFromParams),
    TT_X(AuthzUninstallSecurityEventSource),
    TT_X(AuthzUnregisterSecurityEventSource),
    TT_X(AuthziAllocateAuditParams),
    TT_X(AuthziCheckContextMembership),
    TT_X(AuthziFreeAuditEventType),
    TT_X(AuthziFreeAuditParams),
    TT_X(AuthziFreeAuditQueue),
    TT_X(AuthziGenerateAdminAlertAuditW),
    TT_X(AuthziInitializeAuditEvent),
    TT_X(AuthziInitializeAuditEventType),
    TT_X(AuthziInitializeAuditParams),
    TT_X(AuthziInitializeAuditParamsFromArray),
    TT_X(AuthziInitializeAuditParamsWithRM),
    TT_X(AuthziInitializeAuditQueue),
    TT_X(AuthziInitializeContextFromSid),
    TT_X(AuthziLogAuditEvent),
    TT_X(AuthziModifyAuditEvent),
    TT_X(AuthziModifyAuditEvent2),
    TT_X(AuthziModifyAuditEventType),
    TT_X(AuthziModifyAuditQueue),
    TT_X(AuthziSourceAudit)
)

TT_EXPORTS("ntdsapi", ntdsapi_api,
    TT_X(DsAddSidHistoryA),
    TT_X(DsAddSidHistoryW),
    TT_X(DsBindA),
    TT_X(DsBindW),
    TT_X(DsBindWithCredA),
    TT_X(DsBindWithCredW),
    TT_X(DsBindWithSpnA),
    TT_X(DsBindWithSpnW),
    TT_X(DsClientMakeSpnForTargetServerA),
    TT_X(DsClientMakeSpnForTargetServerW),
    TT_X(DsCrackNamesA),
    TT_X(DsCrackNamesW),
    TT_X(DsCrackSpn2A),
    TT_X(DsCrackSpn2W),
    TT_X(DsCrackSpn3W),
    TT_X(DsCrackSpnA),
    TT_X(DsCrackSpnW),
    TT_X(DsCrackUnquotedMangledRdnA),
    TT_X(DsCrackUnquotedMangledRdnW),
    TT_X(DsFreeDomainControllerInfoA),
    TT_X(DsFreeDomainControllerInfoW),
    TT_X(DsFreeNameResultA),
    TT_X(DsFreeNameResultW),
    TT_X(DsFreePasswordCredentials),
    TT_X(DsFreeSchemaGuidMapA),
    TT_X(DsFreeSchemaGuidMapW),
    TT_X(DsFreeSpnArrayA),
    TT_X(DsFreeSpnArrayW),
    TT_X(DsGetDomainControllerInfoA),
    TT_X(DsGetDomainControllerInfoW),
    TT_X(DsGetRdnW),
    TT_X(DsGetSpnA),
    TT_X(DsGetSpnW),
    TT_X(DsInheritSecurityIdentityA),
    TT_X(DsInheritSecurityIdentityW),
    TT_X(DsIsMangledDnA),
    TT_X(DsIsMangledDnW),
    TT_X(DsIsMangledRdnValueA),
    TT_X(DsIsMangledRdnValueW),
    TT_X(DsListDomainsInSiteA),
    TT_X(DsListDomainsInSiteW),
    TT_X(DsListInfoForServerA),
    TT_X(DsListInfoForServerW),
    TT_X(DsListRolesA),
    TT_X(DsListRolesW),
    TT_X(DsListServersForDomainInSiteA),
    TT_X(DsListServersForDomainInSiteW),
    TT_X(DsListServersInSiteA),
    TT_X(DsListServersInSiteW),
    TT_X(DsListSitesA),
    TT_X(DsListSitesW),
    TT_X(DsLogEntry),
    TT_X(DsMakePasswordCredentialsA),
    TT_X(DsMakePasswordCredentialsW),
    TT_X(DsMakeSpnA),
    TT_X(DsMakeSpnW),
    TT_X(DsMapSchemaGuidsA),
    TT_X(DsMapSchemaGuidsW),
    TT_X(DsQuoteRdnValueA),
    TT_X(DsQuoteRdnValueW),
    TT_X(DsRemoveDsDomainA),
    TT_X(DsRemoveDsDomainW),
    TT_X(DsRemoveDsServerA),
    TT_X(DsRemoveDsServerW),
    TT_X(DsReplicaAddA),
    TT_X(DsReplicaAddW),
    TT_X(DsReplicaConsistencyCheck),
    TT_X(DsReplicaDelA),
    TT_X(DsReplicaDelW),
    TT_X(DsReplicaFreeInfo),
    TT_X(DsReplicaGetInfo2W),
    TT_X(DsReplicaGetInfoW),
    TT_X(DsReplicaModifyA),
    TT_X(DsReplicaModifyW),
    TT_X(DsReplicaSyncA),
    TT_X(DsReplicaSyncAllA),
    TT_X(DsReplicaSyncAllW),
    TT_X(DsReplicaSyncW),
    TT_X(DsReplicaUpdateRefsA),
    TT_X(DsReplicaUpdateRefsW),
    TT_X(DsReplicaVerifyObjectsA),
    TT_X(DsReplicaVerifyObjectsW),
    TT_X(DsServerRegisterSpnA),
    TT_X(DsServerRegisterSpnW),
    TT_X(DsUnBindA),
    TT_X(DsUnBindW),
    TT_X(DsUnquoteRdnValueA),
    TT_X(DsUnquoteRdnValueW),
    TT_X(DsWriteAccountSpnA),
    TT_X(DsWriteAccountSpnW),
    TT_X(DsaopBind),
    TT_X(DsaopBindWithCred),
    TT_X(DsaopBindWithSpn),
    TT_X(DsaopExecuteScript),
    TT_X(DsaopPrepareScript),
    TT_X(DsaopUnBind)
)

TT_EXPORTS("davclnt", davclnt_api,
    TT_X(DavCancelConnectionsToServer),
    TT_X(DavFreeUsedDiskSpace),
    TT_X(DavGetDiskSpaceUsage),
    TT_X(DavGetTheLockOwnerOfTheFile),
    TT_X(DavInvalidateCache),
    TT_X(DavRegisterAuthCallback),
    TT_X(DavUnregisterAuthCallback),
    { "DllCanUnloadNow", (void *)tt_dav_DllCanUnloadNow },
    { "DllGetClassObject", (void *)tt_dav_DllGetClassObject },
    TT_X(NPAddConnection),
    TT_X(NPAddConnection3),
    TT_X(NPCancelConnection),
    TT_X(NPCloseEnum),
    TT_X(NPEnumResource),
    TT_X(NPFormatNetworkName),
    TT_X(NPGetCaps),
    TT_X(NPGetConnection),
    TT_X(NPGetResourceInformation),
    TT_X(NPGetResourceParent),
    TT_X(NPGetUniversalName),
    TT_X(NPGetUser),
    TT_X(NPOpenEnum)
)

TT_EXPORTS("scardsvr", scardsvr_api,
    TT_X(CalaisMain),
    TT_X(InitSmartCardService),
    TT_X(SvchostPushServiceGlobals)
)

TT_EXPORTS("kerberos", kerberos_api,
    TT_X(KerbCreateTokenFromTicket),
    TT_X(KerbDomainChangeCallback),
    TT_X(KerbIsInitialized),
    TT_X(KerbKdcCallBack),
    TT_X(KerbMakeKdcCall),
    TT_X(Kerberos),
    { "SpInitialize",         (void *)krb_SpInitialize },
    { "SpInstanceInit",       (void *)krb_SpInstanceInit },
    { "SpLsaModeInitialize",  (void *)tt_krb_SpLsaModeInitialize },
    { "SpUserModeInitialize", (void *)tt_krb_SpUserModeInitialize }
)

TT_EXPORTS("msv1_0", msv1_0_api,
    TT_X(LsaApCallPackage),
    TT_X(LsaApCallPackagePassthrough),
    TT_X(LsaApCallPackageUntrusted),
    TT_X(LsaApInitializePackage),
    TT_X(LsaApLogonTerminated),
    TT_X(LsaApLogonUserEx2),
    TT_X(Msv1_0ExportSubAuthenticationRoutine),
    TT_X(Msv1_0SubAuthenticationPresent),
    TT_X(MsvGetLogonAttemptCount),
    TT_X(MsvIsIpAddressLocal),
    TT_X(MsvIsLocalhostAliases),
    TT_X(MsvSamLogoff),
    TT_X(MsvSamValidate),
    TT_X(MsvValidateTarget),
    { "SpInitialize",         (void *)ntlm_SpInitialize },
    { "SpInstanceInit",       (void *)ntlm_SpInstanceInit },
    { "SpLsaModeInitialize",  (void *)tt_ntlm_SpLsaModeInitialize },
    { "SpUserModeInitialize", (void *)tt_ntlm_SpUserModeInitialize }
)
