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
#include <arpa/inet.h>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

/* ---- Shared string & memory helpers ---- */
static bool read_wstr_u16(const WCHAR *p, std::u16string &out, size_t max_chars = 4096)
{
    out.clear();
    if (!p) return true;
    size_t n = 0;
    if (!tt_safe_wcsnlen(p, max_chars, &n) || n >= max_chars) return false;
    out.assign((const char16_t *)p, n);
    return true;
}

static bool read_astr_std(const char *p, std::string &out, size_t max_chars = 4096)
{
    out.clear();
    if (!p) return true;
    size_t n = 0;
    if (!tt_safe_strnlen(p, 1, max_chars, &n) || n >= max_chars) return false;
    out.assign(p, n);
    return true;
}

static std::u16string acp_to_u16(const std::string &s)
{
    if (s.empty()) return {};
    int need = tt_acp_to_utf16(s.c_str(), (int)s.size(), nullptr, 0);
    if (need <= 0) return {};
    std::u16string out((size_t)need, 0);
    int got = tt_acp_to_utf16(s.c_str(), (int)s.size(), (WCHAR *)&out[0], need);
    if (got > 0) out.resize((size_t)got);
    else out.clear();
    return out;
}

static std::string u16_to_acp(const std::u16string &s)
{
    if (s.empty()) return {};
    int need = tt_utf16_to_acp((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    if (need <= 0) return {};
    std::string out((size_t)need, '\0');
    int got = tt_utf16_to_acp((const WCHAR *)s.data(), (int)s.size(), &out[0], need);
    if (got > 0) out.resize((size_t)got);
    else out.clear();
    return out;
}

static std::string u16_to_utf8(const std::u16string &s)
{
    if (s.empty()) return {};
    int need = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), nullptr, 0);
    if (need <= 0) return {};
    std::string out((size_t)need, '\0');
    int got = tt_utf16_to_utf8((const WCHAR *)s.data(), (int)s.size(), &out[0], need);
    if (got > 0) out.resize((size_t)got);
    else out.clear();
    return out;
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
};

struct AuthzState {
    std::mutex mu;
    uintptr_t next_id = 0x415A0001u;
    std::unordered_map<HANDLE, AuthzRM> rms;
    std::unordered_map<HANDLE, AuthzClientCtx> ctxs;
    std::unordered_map<HANDLE, DWORD> results;
    std::unordered_map<std::string, std::u16string> event_sources;
    std::unordered_set<HANDLE> audit_events;
    std::unordered_set<HANDLE> audit_event_types;
    std::unordered_set<HANDLE> audit_queues;
    std::unordered_set<HANDLE> event_providers;
    std::unordered_set<void *> audit_params;
};

AuthzState &authz_state() { static AuthzState s; return s; }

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
    size_t len = 0;
    if (!probe_guest_sid_len(sid, &len)) return false;
    using is_valid_sid_t = BOOL (WINAPI *)(void *);
    auto pValid = (is_valid_sid_t)tt_builtin_lookup("advapi32", "IsValidSid");
    if (!pValid || !pValid(sid)) return false;
    out.assign((const BYTE *)sid, (const BYTE *)sid + len);
    return true;
}

static bool sid_bytes_equal(const std::vector<BYTE> &a, void *b_sid)
{
    if (a.empty() || !b_sid) return false;
    using eq_sid_t = BOOL (WINAPI *)(void *, void *);
    auto pEq = (eq_sid_t)tt_builtin_lookup("advapi32", "EqualSid");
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

static bool populate_dynamic_groups(HANDLE hctx, AuthzClientCtx &ctx, PFN_AUTHZ_COMPUTE_DYNAMIC_GROUPS_ cb, void *dyn_arg)
{
    if (!cb) return true;
    SID_AND_ATTRIBUTES_A_ *sa = nullptr, *rsa = nullptr;
    DWORD cnt = 0, rcnt = 0;
    if (!cb(hctx, dyn_arg, &sa, &cnt, &rsa, &rcnt)) return false;
    if (sa && cnt > 0 && cnt <= 256 && tt_mem_readable(sa, cnt * sizeof(SID_AND_ATTRIBUTES_A_))) {
        for (DWORD i = 0; i < cnt; i++) {
            std::vector<BYTE> b;
            if (copy_sid_bytes(sa[i].Sid, b)) {
                ctx.groups.push_back({ std::move(b), sa[i].Attributes ? sa[i].Attributes : SE_GROUP_ENABLED_ });
            }
        }
    }
    ctx.dyn_groups_ptr = sa;
    ctx.dyn_restricted_ptr = rsa;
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
    if (!read_wstr_u16(managername, name, 512)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    AuthzRM rm;
    rm.flags = flags;
    rm.access_check_cb = access_checker;
    rm.compute_groups_cb = compute_dyn_groups;
    rm.free_groups_cb = free_dyn_groups;
    rm.name = std::move(name);

    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    HANDLE h = (HANDLE)(st.next_id++);
    st.rms.emplace(h, std::move(rm));
    *handle = h;
    return TRUE;
}

static WINAPI BOOL tt_AuthzFreeResourceManager(HANDLE handle)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.rms.find(handle);
    if (it == st.rms.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.rms.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthzInstallSecurityEventSource(DWORD flags, AUTHZ_SOURCE_SCHEMA_REGISTRATION_ *reg)
{
    if (flags != 0 || !reg || !tt_mem_readable(reg, sizeof(*reg))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    AUTHZ_SOURCE_SCHEMA_REGISTRATION_ r{};
    memcpy(&r, reg, sizeof(r));
    std::u16string name;
    if (!r.szEventSourceName || !read_wstr_u16(r.szEventSourceName, name, 512) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string key = u16_to_utf8(name);
    for (char &c : key) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    st.event_sources[key] = std::move(name);
    return TRUE;
}

static WINAPI BOOL tt_AuthzInitializeContextFromSid(DWORD flags, void *sid, HANDLE rm, int64_t *expire_time,
                                                    LUID_AUTHZ_ id, void *dynamic_group, HANDLE *client_context)
{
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
    {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
        auto it = st.rms.find(rm);
        if (it == st.rms.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ctx.access_check_cb = it->second.access_check_cb;
        ctx.free_groups_cb = it->second.free_groups_cb;
        compute_cb = it->second.compute_groups_cb;
        h = (HANDLE)(st.next_id++);
    }
    /* Run dynamic group callback outside lock */
    if (!populate_dynamic_groups(h, ctx, compute_cb, dynamic_group)) return FALSE;
    {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
        st.ctxs.emplace(h, std::move(ctx));
    }
    *client_context = h;
    return TRUE;
}

static WINAPI BOOL tt_AuthzInitializeContextFromToken(DWORD flags, HANDLE token_handle, HANDLE rm, int64_t *expire_time,
                                                      LUID_AUTHZ_ id, void *dynamic_group, HANDLE *client_context)
{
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
    auto pGTI = (get_tok_info_t)tt_builtin_lookup("advapi32", "GetTokenInformation");
    if (!pGTI) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }

    DWORD need = 0;
    pGTI(token_handle, 1 /* TokenUser */, nullptr, 0, &need);
    if (need < sizeof(SID_AND_ATTRIBUTES_A_) || need > 4096) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    std::vector<BYTE> ubuf(need);
    if (!pGTI(token_handle, 1 /* TokenUser */, ubuf.data(), need, &need)) {
        return FALSE;
    }
    if (need < sizeof(SID_AND_ATTRIBUTES_A_)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }
    SID_AND_ATTRIBUTES_A_ tu{};
    memcpy(&tu, ubuf.data(), sizeof(tu));

    AuthzClientCtx ctx;
    if (!copy_sid_bytes(tu.Sid, ctx.user_sid)) {
        tt_set_last_error(ERROR_INVALID_HANDLE);
        return FALSE;
    }

    DWORD gneed = 0;
    pGTI(token_handle, 2 /* TokenGroups */, nullptr, 0, &gneed);
    if (gneed >= sizeof(DWORD) && gneed <= 65536) {
        std::vector<BYTE> gbuf(gneed);
        DWORD ggot = 0;
        if (pGTI(token_handle, 2 /* TokenGroups */, gbuf.data(), gneed, &ggot) && ggot >= sizeof(DWORD)) {
            if (ggot < gbuf.size()) gbuf.resize(ggot);
            DWORD gcnt = 0;
            memcpy(&gcnt, gbuf.data(), sizeof(gcnt));
            size_t hdr_off = sizeof(void *); /* natural alignment of SID_AND_ATTRIBUTES array after DWORD GroupCount */
            for (DWORD i = 0; i < gcnt && i < 256; i++) {
                size_t off = hdr_off + (size_t)i * sizeof(SID_AND_ATTRIBUTES_A_);
                if (off + sizeof(SID_AND_ATTRIBUTES_A_) > gbuf.size()) break;
                SID_AND_ATTRIBUTES_A_ ga{};
                memcpy(&ga, gbuf.data() + off, sizeof(ga));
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
    {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
        auto it = st.rms.find(rm);
        if (it == st.rms.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ctx.access_check_cb = it->second.access_check_cb;
        ctx.free_groups_cb = it->second.free_groups_cb;
        compute_cb = it->second.compute_groups_cb;
        h = (HANDLE)(st.next_id++);
    }
    if (!populate_dynamic_groups(h, ctx, compute_cb, dynamic_group)) return FALSE;
    {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
        st.ctxs.emplace(h, std::move(ctx));
    }
    *client_context = h;
    return TRUE;
}

static WINAPI BOOL tt_AuthzFreeContext(HANDLE client_context)
{
    if (!client_context) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    PFN_AUTHZ_FREE_DYNAMIC_GROUPS_ free_cb = nullptr;
    SID_AND_ATTRIBUTES_A_ *p1 = nullptr, *p2 = nullptr;
    {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
        auto it = st.ctxs.find(client_context);
        if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        free_cb = it->second.free_groups_cb;
        p1 = it->second.dyn_groups_ptr;
        p2 = it->second.dyn_restricted_ptr;
        st.ctxs.erase(it);
    }
    if (free_cb) {
        if (p1) free_cb(p1);
        if (p2) free_cb(p2);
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
    memcpy(&req, request, sizeof(req));
    memcpy(&rep, reply, sizeof(rep));

    if (optional_security_count > 256 ||
        (optional_security_count && (!optional_security || !tt_mem_readable(optional_security, optional_security_count * sizeof(void *))))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (rep.ResultListLength == 0 || rep.ResultListLength > 256 ||
        !rep.GrantedAccessMask || !rep.Error ||
        !tt_mem_writable(rep.GrantedAccessMask, rep.ResultListLength * sizeof(DWORD)) ||
        !tt_mem_writable(rep.Error, rep.ResultListLength * sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (rep.SaclEvaluationResults && !tt_mem_writable(rep.SaclEvaluationResults, rep.ResultListLength * sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    AuthzClientCtx ctx_copy;
    {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
        auto it = st.ctxs.find(client_context);
        if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        ctx_copy = it->second;
    }

    using valid_sd_t  = BOOL (WINAPI *)(void *);
    using get_dacl_t  = BOOL (WINAPI *)(void *, BOOL *, void **, BOOL *);
    using get_owner_t = BOOL (WINAPI *)(void *, void **, BOOL *);
    using get_acli_t  = BOOL (WINAPI *)(void *, void *, DWORD, DWORD);
    using get_ace_t   = BOOL (WINAPI *)(void *, DWORD, void **);
    auto pValidSD  = (valid_sd_t)tt_builtin_lookup("advapi32", "IsValidSecurityDescriptor");
    auto pGetDacl  = (get_dacl_t)tt_builtin_lookup("advapi32", "GetSecurityDescriptorDacl");
    auto pGetOwner = (get_owner_t)tt_builtin_lookup("advapi32", "GetSecurityDescriptorOwner");
    auto pGetAclI  = (get_acli_t)tt_builtin_lookup("advapi32", "GetAclInformation");
    auto pGetAce   = (get_ace_t)tt_builtin_lookup("advapi32", "GetAce");
    if (!pValidSD || !pGetDacl || !pValidSD(security)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    BOOL dacl_present = FALSE, dacl_defaulted = FALSE;
    void *dacl = nullptr;
    if (!pGetDacl(security, &dacl_present, &dacl, &dacl_defaulted)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    DWORD desired = req.DesiredAccess;
    bool max_allowed = (desired & MAXIMUM_ALLOWED_) != 0;
    DWORD req_bits = map_generic_default(desired & ~MAXIMUM_ALLOWED_);

    DWORD granted = 0;
    DWORD err = ERROR_SUCCESS;

    if (!dacl_present || !dacl) {
        /* NULL DACL grants all requested access (Windows semantics) */
        granted = max_allowed ? (req_bits | 0x001F0FFFu) : req_bits;
        err = ERROR_SUCCESS;
    } else {
        DWORD allowed_acc = 0, denied_acc = 0;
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
                if (!ctx_matches_sid(ctx_copy, ace_sid, is_deny)) continue;

                if (ace.Header.AceType == ACCESS_ALLOWED_CALLBACK_ACE_TYPE_ ||
                    ace.Header.AceType == ACCESS_DENIED_CALLBACK_ACE_TYPE_) {
                    if (!ctx_copy.access_check_cb) continue;
                    BOOL applicable = FALSE;
                    if (!ctx_copy.access_check_cb(client_context, ace_ptr, req.OptionalArguments, &applicable))
                        return FALSE;
                    if (!applicable) continue;
                }

                DWORD m = map_generic_default(ace.Mask);
                if (is_deny) denied_acc |= (m & ~allowed_acc);
                else allowed_acc |= (m & ~denied_acc);
            }
        }
        /* Owner always gets READ_CONTROL and WRITE_DAC unless explicitly denied */
        if (pGetOwner) {
            void *owner_sid = nullptr;
            BOOL owner_def = FALSE;
            if (pGetOwner(security, &owner_sid, &owner_def) && probe_guest_sid_len(owner_sid, nullptr) &&
                ctx_matches_sid(ctx_copy, owner_sid, false)) {
                allowed_acc |= ((READ_CONTROL_MASK_ | WRITE_DAC_MASK_) & ~denied_acc);
            }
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

    for (DWORD i = 0; i < rep.ResultListLength; i++) {
        rep.GrantedAccessMask[i] = granted;
        rep.Error[i] = err;
        if (rep.SaclEvaluationResults) rep.SaclEvaluationResults[i] = 0;
    }
    if (access_check_result) {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
        if (st.results.size() >= 4096) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        HANDLE hr = (HANDLE)(st.next_id++);
        st.results[hr] = granted;
        *access_check_result = hr;
    }
    return TRUE;
}

static WINAPI BOOL tt_AuthzFreeHandle(HANDLE handle)
{
    if (!handle) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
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
    if (sid_count > 256 || restricted_count > 256) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (sid_count && (!sids || !tt_mem_readable(sids, sid_count * sizeof(SID_AND_ATTRIBUTES_A_)))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (restricted_count && (!restricted_sids || !tt_mem_readable(restricted_sids, restricted_count * sizeof(SID_AND_ATTRIBUTES_A_)))) {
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

    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.ctxs.find(client_context);
    if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (st.ctxs.size() >= 4096) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    AuthzClientCtx nc = it->second;
    nc.dyn_groups_ptr = nullptr;
    nc.dyn_restricted_ptr = nullptr;
    for (auto &e : added_groups) nc.groups.push_back(std::move(e));
    for (auto &e : added_restricted) nc.restricted_sids.push_back(std::move(e));
    HANDLE h = (HANDLE)(st.next_id++);
    st.ctxs[h] = std::move(nc);
    *new_context = h;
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
    if (rep.ResultListLength == 0 || rep.ResultListLength > 256 ||
        !rep.GrantedAccessMask || !rep.Error ||
        !tt_mem_writable(rep.GrantedAccessMask, rep.ResultListLength * sizeof(DWORD)) ||
        !tt_mem_writable(rep.Error, rep.ResultListLength * sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (rep.SaclEvaluationResults && !tt_mem_writable(rep.SaclEvaluationResults, rep.ResultListLength * sizeof(DWORD))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    DWORD cached = 0;
    {
        auto &st = authz_state();
        std::lock_guard<std::mutex> lk(st.mu);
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
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.ctxs.find(client_context);
    if (it == st.ctxs.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (st.ctxs.size() >= 4096) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    AuthzClientCtx nc = it->second;
    nc.dyn_groups_ptr = nullptr;
    nc.dyn_restricted_ptr = nullptr;
    nc.id = identifier;
    if (expiration_time) nc.expire_time = exp;
    HANDLE h = (HANDLE)(st.next_id++);
    st.ctxs[h] = std::move(nc);
    *new_context = h;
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
        std::lock_guard<std::mutex> lk(st.mu);
        auto it = st.ctxs.find(client_context);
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
    std::lock_guard<std::mutex> lk(st.mu);
    if (st.ctxs.find(client_context) == st.ctxs.end()) {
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
    std::lock_guard<std::mutex> lk(st.mu);
    if (st.ctxs.find(client_context) == st.ctxs.end()) {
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
    if (!read_wstr_u16(op_type, tmp, 512) || !read_wstr_u16(obj_type, tmp, 512) ||
        !read_wstr_u16(obj_name, tmp, 512) || !read_wstr_u16(add_info, tmp, 512)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    if (st.audit_events.size() >= 4096) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    HANDLE h = (HANDLE)(st.next_id++);
    st.audit_events.insert(h);
    *audit_event = h;
    return TRUE;
}

static CDECL BOOL tt_AuthzInitializeObjectAccessAuditEvent2(DWORD flags, HANDLE audit_event_type,
                                                            WCHAR *op_type, WCHAR *obj_type, WCHAR *obj_name,
                                                            WCHAR *add_info, WCHAR *add_info2, HANDLE *audit_event,
                                                            DWORD add_param_count, ...)
{
    std::u16string tmp;
    if (!read_wstr_u16(add_info2, tmp, 512)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_AuthzInitializeObjectAccessAuditEvent(flags, audit_event_type, op_type, obj_type, obj_name,
                                                    add_info, audit_event, add_param_count);
}

static WINAPI BOOL tt_AuthzFreeAuditEvent(HANDLE audit_event)
{
    if (!audit_event) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.audit_events.find(audit_event);
    if (it == st.audit_events.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.audit_events.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_AuthzUninstallSecurityEventSource(DWORD flags, const WCHAR *source_name)
{
    if (flags != 0 || !source_name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::u16string name;
    if (!read_wstr_u16(source_name, name, 512) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    std::string key = u16_to_utf8(name);
    for (char &c : key) if (c >= 'A' && c <= 'Z') c = (char)(c - 'A' + 'a');
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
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
        std::lock_guard<std::mutex> lk(st.mu);
        names.reserve(st.event_sources.size());
        for (const auto &kv : st.event_sources) names.push_back(kv.second);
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
    if (!read_wstr_u16(source_name, name, 512) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    if (st.event_providers.size() >= 4096) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    HANDLE h = (HANDLE)(st.next_id++);
    st.event_providers.insert(h);
    *provider = h;
    return TRUE;
}

static WINAPI BOOL tt_AuthzUnregisterSecurityEventSource(DWORD flags, HANDLE *provider)
{
    if (flags != 0 || !provider || !tt_mem_writable(provider, sizeof(*provider)) || !*provider) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    auto it = st.event_providers.find(*provider);
    if (it == st.event_providers.end()) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    st.event_providers.erase(it);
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
    std::lock_guard<std::mutex> lk(st.mu);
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
    std::lock_guard<std::mutex> lk(st.mu);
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
    if (num_params > 256) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t sz = 32u + (size_t)num_params * 32u;
    void *mem = calloc(1, sz);
    if (!mem) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    st.audit_params.insert(mem);
    *ppParams = mem;
    return TRUE;
}

static WINAPI BOOL tt_AuthziFreeAuditParams(void *pParams)
{
    if (!pParams) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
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
        std::lock_guard<std::mutex> lk(st.mu);
        auto it = st.ctxs.find(client_context);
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
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    if (st.audit_event_types.size() >= 4096) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    HANDLE h = (HANDLE)(st.next_id++);
    st.audit_event_types.insert(h);
    *event_type = h;
    return TRUE;
}

static WINAPI BOOL tt_AuthziModifyAuditEventType(DWORD flags, USHORT category_id, USHORT audit_id,
                                                 USHORT param_count, HANDLE event_type)
{
    (void)flags; (void)category_id; (void)audit_id; (void)param_count;
    if (!event_type) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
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
    std::lock_guard<std::mutex> lk(st.mu);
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
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
    if (st.audit_queues.size() >= 4096) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    HANDLE h = (HANDLE)(st.next_id++);
    st.audit_queues.insert(h);
    *queue = h;
    return TRUE;
}

static WINAPI BOOL tt_AuthziModifyAuditQueue(HANDLE queue, DWORD flags, DWORD high_water, DWORD low_water,
                                             DWORD thread_prio, DWORD reserved)
{
    (void)flags; (void)high_water; (void)low_water; (void)thread_prio; (void)reserved;
    if (!queue) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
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
    std::lock_guard<std::mutex> lk(st.mu);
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
    if (!read_wstr_u16(add_info, tmp, 512)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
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
    if (!read_wstr_u16(add_info2, tmp, 512)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return tt_AuthziModifyAuditEvent(flags, audit_event, event_type, audit_params, audit_queue, timeout, add_info);
}

static WINAPI BOOL tt_AuthziLogAuditEvent(DWORD flags, HANDLE audit_event, void *reserved)
{
    (void)flags; (void)reserved;
    if (!audit_event) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    auto &st = authz_state();
    std::lock_guard<std::mutex> lk(st.mu);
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
    if (!read_wstr_u16(szFormat, tmp, 512)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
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
    if (!source_name || !read_wstr_u16(source_name, name, 512) || name.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    return TRUE;
}

static CDECL BOOL tt_AuthziSourceAudit(DWORD flags, DWORD category_id, DWORD audit_id, const WCHAR *source_name, ...)
{
    (void)flags; (void)category_id; (void)audit_id;
    std::u16string name;
    if (!source_name || !read_wstr_u16(source_name, name, 512) || name.empty()) {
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
    std::mutex mu;
    std::unordered_set<void *> spn_allocs;
    std::unordered_set<void *> res_allocs;
};
DsAllocState &ds_alloc_state() { static DsAllocState s; return s; }

static bool is_ip_literal_u16(const std::u16string &s)
{
    std::string a = u16_to_utf8(s);
    if (a.empty()) return false;
    struct in_addr v4{};
    struct in6_addr v6{};
    if (inet_pton(AF_INET, a.c_str(), &v4) == 1) return true;
    if (inet_pton(AF_INET6, a.c_str(), &v6) == 1) return true;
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
    if (!read_wstr_u16(controller, ctrl, 512) || !read_wstr_u16(domain, dom, 512))
        return ERROR_INVALID_PARAMETER;
    /* Standalone workstation: no Active Directory Domain Controller available */
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsBindA(const char *controller, const char *domain, HANDLE *phDS)
{
    if (!phDS || !tt_mem_writable(phDS, sizeof(*phDS))) return ERROR_INVALID_PARAMETER;
    *phDS = nullptr;
    std::string ctrl, dom;
    if (!read_astr_std(controller, ctrl, 512) || !read_astr_std(domain, dom, 512))
        return ERROR_INVALID_PARAMETER;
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
    if (!read_wstr_u16(svc_class, cls, 1024) || !read_wstr_u16(svc_name, sname, 1024) ||
        !read_wstr_u16(inst_name, iname, 1024) || !read_wstr_u16(referrer, ref, 1024))
        return ERROR_INVALID_PARAMETER;
    if (has_slash_or_empty(cls) || sname.empty()) return ERROR_INVALID_PARAMETER;

    std::u16string out = cls;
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
    if (!read_astr_std(svc_class, cls_a, 1024) || !read_astr_std(svc_name, sname_a, 1024) ||
        !read_astr_std(inst_name, iname_a, 1024) || !read_astr_std(referrer, ref_a, 1024))
        return ERROR_INVALID_PARAMETER;
    std::u16string cls_w = acp_to_u16(cls_a);
    std::u16string sname_w = acp_to_u16(sname_a);
    std::u16string iname_w = acp_to_u16(iname_a);
    std::u16string ref_w = acp_to_u16(ref_a);

    std::vector<WCHAR> cw(cls_w.begin(), cls_w.end());     cw.push_back(0);
    std::vector<WCHAR> sw(sname_w.begin(), sname_w.end()); sw.push_back(0);
    std::vector<WCHAR> iw(iname_w.begin(), iname_w.end()); iw.push_back(0);
    std::vector<WCHAR> rw(ref_w.begin(), ref_w.end());     rw.push_back(0);

    DWORD wlen = 0;
    DWORD rc = tt_DsMakeSpnW(cw.data(), sw.data(), inst_name ? iw.data() : nullptr,
                             inst_port, referrer ? rw.data() : nullptr, &wlen, nullptr);
    if (rc != ERR_BUFFER_OVERFLOW_) return rc;
    std::vector<WCHAR> wout(wlen);
    rc = tt_DsMakeSpnW(cw.data(), sw.data(), inst_name ? iw.data() : nullptr,
                       inst_port, referrer ? rw.data() : nullptr, &wlen, wout.data());
    if (rc != ERROR_SUCCESS) return rc;

    std::string aout = u16_to_acp(std::u16string((const char16_t *)wout.data(), wlen > 0 ? wlen - 1 : 0));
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
    if (!svc_class || !svc_name || !buflen || !tt_mem_writable(buflen, sizeof(*buflen)))
        return ERROR_INVALID_PARAMETER;
    std::u16string cls, name;
    if (!read_wstr_u16(svc_class, cls, 1024) || !read_wstr_u16(svc_name, name, 1024))
        return ERROR_INVALID_PARAMETER;
    if (has_slash_or_empty(cls) || name.empty()) return ERROR_INVALID_PARAMETER;

    std::u16string out = cls + u"/" + name;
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
    if (!read_astr_std(svc_class, cls, 512) || cls.empty() || cls.find('/') != std::string::npos)
        return ERROR_INVALID_PARAMETER;
    if (!read_astr_std(svc_name, sname, 512)) return ERROR_INVALID_PARAMETER;

    /* Default host name when service/instance name omitted */
    std::string host = sname;
    if (host.empty()) {
        char hbuf[256] = {};
        DWORD hlen = sizeof(hbuf);
        using gcn_t = BOOL (WINAPI *)(char *, DWORD *);
        auto pGCN = (gcn_t)tt_builtin_lookup("kernel32", "GetComputerNameA");
        if (pGCN && pGCN(hbuf, &hlen) && hlen > 0) host.assign(hbuf, hlen);
        else host = "LOCALHOST";
    }

    std::vector<std::string> spns;
    if (n_inst > 0) {
        if (n_inst > 256) return ERROR_INVALID_PARAMETER;
        if (inst_names && !tt_mem_readable(inst_names, n_inst * sizeof(char *))) return ERROR_INVALID_PARAMETER;
        if (inst_ports && !tt_mem_readable(inst_ports, n_inst * sizeof(USHORT))) return ERROR_INVALID_PARAMETER;
        for (USHORT i = 0; i < n_inst; i++) {
            std::string inst;
            if (inst_names && inst_names[i] && !read_astr_std(inst_names[i], inst, 512))
                return ERROR_INVALID_PARAMETER;
            USHORT port = inst_ports ? inst_ports[i] : inst_port;
            DWORD len = 0;
            tt_DsMakeSpnA(cls.c_str(), host.c_str(), inst.empty() ? nullptr : inst.c_str(), port, nullptr, &len, nullptr);
            if (len > 0) {
                std::string s(len, '\0');
                if (tt_DsMakeSpnA(cls.c_str(), host.c_str(), inst.empty() ? nullptr : inst.c_str(), port, nullptr, &len, &s[0]) == ERROR_SUCCESS) {
                    s.resize(len - 1);
                    spns.push_back(std::move(s));
                }
            }
        }
    } else {
        DWORD len = 0;
        tt_DsMakeSpnA(cls.c_str(), host.c_str(), nullptr, inst_port, nullptr, &len, nullptr);
        if (len > 0) {
            std::string s(len, '\0');
            if (tt_DsMakeSpnA(cls.c_str(), host.c_str(), nullptr, inst_port, nullptr, &len, &s[0]) == ERROR_SUCCESS) {
                s.resize(len - 1);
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
    {
        auto &ds = ds_alloc_state();
        std::lock_guard<std::mutex> lk(ds.mu);
        ds.spn_allocs.insert(arr);
    }
    *pcSpn = (DWORD)spns.size();
    *ppszSpn = arr;
    return ERROR_SUCCESS;
}

static WINAPI void tt_DsFreeSpnArrayA(DWORD cSpn, char **rpszSpn)
{
    (void)cSpn;
    if (!rpszSpn) return;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        std::lock_guard<std::mutex> lk(ds.mu);
        owned = ds.spn_allocs.erase(rpszSpn) > 0;
    }
    if (owned) free(rpszSpn);
}

static WINAPI DWORD tt_DsServerRegisterSpnW(DWORD operation, const WCHAR *svc_class, const WCHAR *user_dn)
{
    if (operation > 2) return ERROR_INVALID_PARAMETER;
    std::u16string cls, dn;
    if (!svc_class || !read_wstr_u16(svc_class, cls, 512) || cls.empty()) return ERROR_INVALID_PARAMETER;
    if (!read_wstr_u16(user_dn, dn, 1024)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

static WINAPI DWORD tt_DsServerRegisterSpnA(DWORD operation, const char *svc_class, const char *user_dn)
{
    if (operation > 2) return ERROR_INVALID_PARAMETER;
    std::string cls, dn;
    if (!svc_class || !read_astr_std(svc_class, cls, 512) || cls.empty()) return ERROR_INVALID_PARAMETER;
    if (!read_astr_std(user_dn, dn, 1024)) return ERROR_INVALID_PARAMETER;
    return ERR_NO_SUCH_DOMAIN_;
}

/* Pure syntactic cracking for FQDN/Canonical/NT4/UPN formats */
static DWORD crack_single_name_u16(DWORD offered, DWORD desired, const std::u16string &in,
                                   std::u16string &dom_out, std::u16string &name_out)
{
    dom_out.clear();
    name_out.clear();
    if (in.empty()) return DS_NAME_ERROR_NOT_FOUND_;
    if (offered == desired && offered != DS_UNKNOWN_NAME_) {
        name_out = in;
        return DS_NAME_NO_ERROR_;
    }
    /* Syntactic DN -> Canonical / CanonicalEx (e.g. "CN=Alice,OU=Users,DC=corp,DC=local" -> "corp.local/Users/Alice") */
    if ((offered == DS_FQDN_1779_NAME_ || offered == DS_UNKNOWN_NAME_) &&
        (desired == DS_CANONICAL_NAME_ || desired == DS_CANONICAL_NAME_EX_) &&
        in.find(u'=') != std::u16string::npos) {
        std::vector<std::u16string> dcs, path;
        size_t pos = 0;
        while (pos < in.size()) {
            size_t comma = in.find(u',', pos);
            std::u16string tok = (comma == std::u16string::npos) ? in.substr(pos) : in.substr(pos, comma - pos);
            pos = (comma == std::u16string::npos) ? in.size() : comma + 1;
            while (!tok.empty() && tok.front() == u' ') tok.erase(tok.begin());
            size_t eq = tok.find(u'=');
            if (eq == std::u16string::npos) continue;
            std::u16string k = tok.substr(0, eq), v = tok.substr(eq + 1);
            if (k.size() == 2 && (k[0] == u'D' || k[0] == u'd') && (k[1] == u'C' || k[1] == u'c'))
                dcs.push_back(v);
            else
                path.push_back(v);
        }
        if (dcs.empty()) return DS_NAME_ERROR_NO_SYNTACTICAL_MAPPING_;
        for (size_t i = 0; i < dcs.size(); i++) {
            if (i) dom_out.push_back(u'.');
            dom_out += dcs[i];
        }
        name_out = dom_out;
        if (path.empty()) {
            name_out.push_back(u'/');
        } else {
            for (size_t i = path.size(); i-- > 0;) {
                name_out.push_back((desired == DS_CANONICAL_NAME_EX_ && i == 0) ? u'\n' : u'/');
                name_out += path[i];
            }
        }
        return DS_NAME_NO_ERROR_;
    }
    /* NT4 "DOM\User" <-> UPN "User@DOM" */
    if ((offered == DS_NT4_ACCOUNT_NAME_ || offered == DS_UNKNOWN_NAME_) && desired == DS_USER_PRINCIPAL_NAME_) {
        size_t sl = in.find(u'\\');
        if (sl != std::u16string::npos && sl > 0 && sl + 1 < in.size()) {
            dom_out = in.substr(0, sl);
            name_out = in.substr(sl + 1) + u"@" + dom_out;
            return DS_NAME_NO_ERROR_;
        }
    }
    if ((offered == DS_USER_PRINCIPAL_NAME_ || offered == DS_UNKNOWN_NAME_) && desired == DS_NT4_ACCOUNT_NAME_) {
        size_t at = in.rfind(u'@');
        if (at != std::u16string::npos && at > 0 && at + 1 < in.size()) {
            dom_out = in.substr(at + 1);
            name_out = dom_out + u"\\" + in.substr(0, at);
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
    if (cNames > 1024 || (cNames && (!rpNames || !tt_mem_readable(rpNames, cNames * sizeof(WCHAR *)))))
        return ERROR_INVALID_PARAMETER;

    struct Item { DWORD st; std::u16string dom; std::u16string name; };
    std::vector<Item> items(cNames);
    size_t str_chars = 0;
    for (DWORD i = 0; i < cNames; i++) {
        std::u16string in;
        if (!rpNames[i] || !read_wstr_u16(rpNames[i], in, 1024)) return ERROR_INVALID_PARAMETER;
        items[i].st = (flags & DS_NAME_FLAG_SYNTACTICAL_)
            ? crack_single_name_u16(offered, desired, in, items[i].dom, items[i].name)
            : DS_NAME_ERROR_NOT_FOUND_;
        if (!items[i].dom.empty()) str_chars += items[i].dom.size() + 1;
        if (!items[i].name.empty()) str_chars += items[i].name.size() + 1;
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
    {
        auto &ds = ds_alloc_state();
        std::lock_guard<std::mutex> lk(ds.mu);
        ds.res_allocs.insert(res);
    }
    *ppResult = res;
    return ERROR_SUCCESS;
}

static WINAPI DWORD tt_DsCrackNamesA(HANDLE hDS, DWORD flags, DWORD offered, DWORD desired, DWORD cNames,
                                     const char **rpNames, DS_NAME_RESULTA_ **ppResult)
{
    if (!ppResult || !tt_mem_writable(ppResult, sizeof(*ppResult))) return ERROR_INVALID_PARAMETER;
    *ppResult = nullptr;
    if (!(flags & DS_NAME_FLAG_SYNTACTICAL_) && !hDS) return ERROR_INVALID_HANDLE;
    if (cNames > 1024 || (cNames && (!rpNames || !tt_mem_readable(rpNames, cNames * sizeof(char *)))))
        return ERROR_INVALID_PARAMETER;

    struct Item { DWORD st; std::string dom; std::string name; };
    std::vector<Item> items(cNames);
    size_t str_bytes = 0;
    for (DWORD i = 0; i < cNames; i++) {
        std::string in_a;
        if (!rpNames[i] || !read_astr_std(rpNames[i], in_a, 1024)) return ERROR_INVALID_PARAMETER;
        std::u16string d_w, n_w;
        items[i].st = (flags & DS_NAME_FLAG_SYNTACTICAL_)
            ? crack_single_name_u16(offered, desired, acp_to_u16(in_a), d_w, n_w)
            : DS_NAME_ERROR_NOT_FOUND_;
        items[i].dom = u16_to_acp(d_w);
        items[i].name = u16_to_acp(n_w);
        if (!items[i].dom.empty()) str_bytes += items[i].dom.size() + 1;
        if (!items[i].name.empty()) str_bytes += items[i].name.size() + 1;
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
    {
        auto &ds = ds_alloc_state();
        std::lock_guard<std::mutex> lk(ds.mu);
        ds.res_allocs.insert(res);
    }
    *ppResult = res;
    return ERROR_SUCCESS;
}

static void ds_free_name_result_ptr(void *p)
{
    if (!p) return;
    bool owned = false;
    {
        auto &ds = ds_alloc_state();
        std::lock_guard<std::mutex> lk(ds.mu);
        owned = ds.res_allocs.erase(p) > 0;
    }
    if (owned) free(p);
}

static WINAPI void tt_DsFreeNameResultW(DS_NAME_RESULTW_ *pResult) { ds_free_name_result_ptr(pResult); }
static WINAPI void tt_DsFreeNameResultA(DS_NAME_RESULTA_ *pResult) { ds_free_name_result_ptr(pResult); }

/* ============================================================================
 * 3. davclnt.dll
 * ============================================================================ */

struct DavState {
    std::mutex mu;
    DWORD next_handle = 1u;
    std::unordered_map<DWORD, void *> callbacks;
};
DavState &dav_state() { static DavState s; return s; }

static WINAPI DWORD tt_DavRegisterAuthCallback(void *cb, ULONG version)
{
    if (!cb || version != 1u) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return 0;
    }
    auto &st = dav_state();
    std::lock_guard<std::mutex> lk(st.mu);
    DWORD h = st.next_handle++;
    if (h == 0) h = st.next_handle++;
    st.callbacks[h] = cb;
    return h;
}

static WINAPI void tt_DavUnregisterAuthCallback(DWORD handle)
{
    if (!handle) return;
    auto &st = dav_state();
    std::lock_guard<std::mutex> lk(st.mu);
    st.callbacks.erase(handle);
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
    std::mutex mu;
    HANDLE svc_handle = nullptr;
    HANDLE stop_event = nullptr;
    bool active = false;
};
SCardSvrState &scardsvr_state() { static SCardSvrState s; return s; }

static WINAPI DWORD scardsvr_ctrl_handler(DWORD ctrl, DWORD event_type, void *event_data, void *context)
{
    (void)event_type; (void)event_data; (void)context;
    using set_status_t = BOOL (WINAPI *)(HANDLE, SERVICE_STATUS_SC_ *);
    using set_event_t  = BOOL (WINAPI *)(HANDLE);
    auto pSetStatus = (set_status_t)tt_builtin_lookup("advapi32", "SetServiceStatus");
    auto pSetEvent  = (set_event_t)tt_builtin_lookup("kernel32", "SetEvent");

    auto &st = scardsvr_state();
    std::lock_guard<std::mutex> lk(st.mu);
    if (!st.active) return ERROR_SUCCESS;

    SERVICE_STATUS_SC_ ss{};
    ss.dwServiceType = 0x20 /* SERVICE_WIN32_SHARE_PROCESS */;
    if (ctrl == 1 /* SERVICE_CONTROL_STOP */ || ctrl == 5 /* SERVICE_CONTROL_SHUTDOWN */) {
        ss.dwCurrentState = 3 /* SERVICE_STOP_PENDING */;
        ss.dwControlsAccepted = 0;
        if (pSetStatus && st.svc_handle) pSetStatus(st.svc_handle, &ss);
        if (pSetEvent && st.stop_event) pSetEvent(st.stop_event);
        return ERROR_SUCCESS;
    }
    ss.dwCurrentState = 4 /* SERVICE_RUNNING */;
    ss.dwControlsAccepted = 1 | 4 /* STOP | SHUTDOWN */;
    if (pSetStatus && st.svc_handle) pSetStatus(st.svc_handle, &ss);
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

    auto pCreateEv = (create_ev_t)tt_builtin_lookup("kernel32", "CreateEventW");
    auto pRegCtrl  = (reg_ctrl_t)tt_builtin_lookup("advapi32", "RegisterServiceCtrlHandlerExW");
    auto pSetSt    = (set_st_t)tt_builtin_lookup("advapi32", "SetServiceStatus");
    auto pWait     = (wait_t)tt_builtin_lookup("kernel32", "WaitForSingleObject");
    auto pClose    = (close_t)tt_builtin_lookup("kernel32", "CloseHandle");
    if (!pCreateEv || !pRegCtrl || !pSetSt || !pWait || !pClose) return;

    HANDLE ev = pCreateEv(nullptr, TRUE, FALSE, nullptr);
    if (!ev) return;

    auto &st = scardsvr_state();
    {
        std::lock_guard<std::mutex> lk(st.mu);
        if (st.active) { pClose(ev); return; }
        st.stop_event = ev;
        st.svc_handle = nullptr;
        st.active = true;
    }

    static const WCHAR svc_name[] = { 'S','C','a','r','d','S','v','r',0 };
    HANDLE svc = pRegCtrl(svc_name, (void *)scardsvr_ctrl_handler, nullptr);
    if (!svc) {
        {
            std::lock_guard<std::mutex> lk(st.mu);
            st.active = false;
            st.stop_event = nullptr;
            st.svc_handle = nullptr;
        }
        pClose(ev);
        return;
    }

    {
        std::lock_guard<std::mutex> lk(st.mu);
        st.svc_handle = svc;
    }

    SERVICE_STATUS_SC_ ss{};
    ss.dwServiceType = 0x20;
    ss.dwCurrentState = 4 /* SERVICE_RUNNING */;
    ss.dwControlsAccepted = 1 | 4;
    ss.dwWaitHint = 10000;
    pSetSt(svc, &ss);

    pWait(ev, 0xFFFFFFFFu);

    {
        std::lock_guard<std::mutex> lk(st.mu);
        st.active = false;
        st.stop_event = nullptr;
        st.svc_handle = nullptr;
    }

    ss.dwCurrentState = 1 /* SERVICE_STOPPED */;
    ss.dwControlsAccepted = 0;
    ss.dwWaitHint = 0;
    pSetSt(svc, &ss);
    pClose(ev);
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

static WINAPI NTSTATUS krb_SpInitialize(ULONG_PTR pkg_id, void *params, void *lsa_fns)
{
    (void)pkg_id; (void)params; (void)lsa_fns;
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS krb_SpShutdown(void) { return STATUS_SUCCESS_; }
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

/* MSV1_0 (NTLM) package callbacks */
static WCHAR g_ntlm_name_w[]    = { 'N','T','L','M',0 };
static WCHAR g_ntlm_comment_w[] = { 'N','T','L','M',' ','S','e','c','u','r','i','t','y',' ','P','a','c','k','a','g','e',0 };

static WINAPI NTSTATUS ntlm_SpInitialize(ULONG_PTR pkg_id, void *params, void *lsa_fns)
{
    (void)pkg_id; (void)params; (void)lsa_fns;
    return STATUS_SUCCESS_;
}
static WINAPI NTSTATUS ntlm_SpShutdown(void) { return STATUS_SUCCESS_; }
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
    TT_X(DsBindA),
    TT_X(DsBindW),
    TT_X(DsUnBindA),
    TT_X(DsUnBindW),
    TT_X(DsMakeSpnA),
    TT_X(DsMakeSpnW),
    TT_X(DsClientMakeSpnForTargetServerW),
    TT_X(DsGetSpnA),
    TT_X(DsFreeSpnArrayA),
    TT_X(DsServerRegisterSpnA),
    TT_X(DsServerRegisterSpnW),
    TT_X(DsCrackNamesA),
    TT_X(DsCrackNamesW),
    TT_X(DsFreeNameResultA),
    TT_X(DsFreeNameResultW)
)

TT_EXPORTS("davclnt", davclnt_api,
    TT_X(DavRegisterAuthCallback),
    TT_X(DavUnregisterAuthCallback)
)

TT_EXPORTS("scardsvr", scardsvr_api,
    TT_X(CalaisMain)
)

TT_EXPORTS("kerberos", kerberos_api,
    { "SpLsaModeInitialize",  (void *)tt_krb_SpLsaModeInitialize },
    { "SpUserModeInitialize", (void *)tt_krb_SpUserModeInitialize }
)

TT_EXPORTS("msv1_0", msv1_0_api,
    { "SpLsaModeInitialize",  (void *)tt_ntlm_SpLsaModeInitialize },
    { "SpUserModeInitialize", (void *)tt_ntlm_SpUserModeInitialize }
)
