/* security_access.cpp: access checks, restricted tokens, LSA, the ntdll token calls, ETW, the exports (split from security.cpp) */
#include "security_internal.h"
#define TT_CACHED_FN(dll, name) ({ \
    static void *slot_ = nullptr; \
    tt_cached_builtin(&slot_, "" dll, "" name); \
})
#include "util/sa_copy.h"
#include "util/handle_rights.h"
#include "nls.h"
#include "util/fd_io.h"
#include "util/guest_copy.h"
#include "util/str_conv.h"
#include "util/guest_probe.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/wow64_out.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <errno.h>
#include <limits.h>
#include <sys/mman.h>
#include <new>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <string_view>
bool tt_caller_is_system_service(void);   /* security_objects.cpp */

/* ------------------------------------------------------------------ access checks */

/* ---- the access check (SeAccessCheck)
 * Order of argument checks as Windows (Wine's conformance tests): the PRIVILEGE_SET length pointer
 * and the buffer it describes are probed first (STATUS_ACCESS_VIOLATION: a NULL set with a zero
 * length passes the probe), then the token (an impersonation token at SecurityIdentification or
 * above), the descriptor (owner and group required), generic rights left in the desired mask
 * (STATUS_GENERIC_NOT_MAPPED) and a length below one PRIVILEGE_SET (STATUS_BUFFER_TOO_SMALL).
 * The evaluation: ACCESS_SYSTEM_SECURITY needs SeSecurityPrivilege and WRITE_OWNER may come from
 * SeTakeOwnershipPrivilege (both are reported in the PRIVILEGE_SET), the owner gets READ_CONTROL
 * and WRITE_DAC unless an OWNER RIGHTS ACE says otherwise, no DACL grants everything, then the ACEs
 * in order (deny ACEs match deny-only groups too; inherit-only ACEs do not apply); a restricted
 * token is checked a second time against its restricting SIDs and gets what both passes grant
 * (WRITE_RESTRICTED: of the rights to write);
 * a mandatory label above the token's integrity takes the write (read, execute) rights its policy
 * names. MAXIMUM_ALLOWED collects every right the descriptor grants. */
#define ST_ACCESS_DENIED_ ((NTSTATUS_S)0xC0000022)
#define ST_OBJECT_TYPE_MISMATCH_ ((NTSTATUS_S)0xC0000024)
#define ST_PRIVILEGE_NOT_HELD_ ((NTSTATUS_S)0xC0000061)
#define ST_NO_TOKEN_ ((NTSTATUS_S)0xC000007C)
typedef LONG NTSTATUS_S;
struct ac_out { DWORD granted; NTSTATUS_S status; int nused; DWORD used[2]; };

/* Map token_of() error + handle to NTSTATUS: -1, -2, and any live non-token handle -> STATUS_OBJECT_TYPE_MISMATCH. */
static bool is_wrong_type_for_token(HANDLE h)
{
    LONG_PTR v = (LONG_PTR)h;
    if (v == -1 || v == -2) return true;
    if (v < 0) return false;
    tt::Ref any = tt::handle(h, 0);
    return any && (any->type != TT_OBJ_CUSTOM || any->u.custom.kind != 'K');
}
static NTSTATUS_S token_err_to_nt(HANDLE h, DWORD err)
{
    if (err == ERROR_ACCESS_DENIED) return ST_ACCESS_DENIED_;
    if (err == ERROR_NO_TOKEN) return ST_NO_TOKEN_;
    return is_wrong_type_for_token(h) ? ST_OBJECT_TYPE_MISMATCH_ : (NTSTATUS_S)0xC0000008;
}
NTSTATUS_S tt_sec::token_err_to_nt_ext(HANDLE h, DWORD err) { return token_err_to_nt(h, err); }
/* the ACE applies to the object type being checked: an object ACE naming an ObjectType counts only
 * for that type (types: the GUIDs of the node and its ancestors in an OBJECT_TYPE_LIST, none in a
 * plain AccessCheck) */
static bool ace_type_applies(const BYTE *ace, const GUID *const *types, int ntypes, const BYTE **sid)
{
    BYTE t = ace[0];
    if (t == 5 || t == 6 || t == 0xC) {   /* ACCESS_ALLOWED/DENIED_OBJECT_ACE, ACCESS_DENIED_CALLBACK_OBJECT_ACE */
        DWORD of; memcpy(&of, ace + 8, 4);
        const BYTE *p = ace + 12;
        bool match = true;
        if (of & 1) { match = false; for (int i = 0; i < ntypes; i++) if (!memcmp(p, types[i], 16)) match = true; p += 16; }
        if (of & 2) p += 16;
        *sid = p;
        return match;
    }
    *sid = ace + 8;
    return true;
}
template <size_t N> struct sid_sbo {
    sid_buf sbo[N];
    std::vector<sid_buf> heap;
    size_t n = 0;
    bool empty() const { return n == 0; }
    size_t size() const { return n; }
    const sid_buf *data() const { return n <= N ? sbo : heap.data(); }
    const sid_buf *begin() const { return data(); }
    const sid_buf *end() const { return data() + n; }
    const sid_buf &operator[](size_t i) const { return data()[i]; }
    void assign_sids(const std::vector<sid_buf> &src)
    {
        n = src.size();
        if (n <= N) {
            for (size_t i = 0; i < n; i++) sbo[i] = src[i];
        } else {
            heap = src;
        }
    }
    void assign_caps(const std::vector<group_def> &src)
    {
        n = src.size();
        if (n <= N) {
            for (size_t i = 0; i < n; i++) sbo[i] = src[i].sid;
        } else {
            heap.reserve(n);
            for (const group_def &c : src) heap.push_back(c.sid);
        }
    }
};
/* consistent snapshot of mutable token state taken once under tk->lock for access_check */
struct token_snap {
    DWORD kind = 0;
    uint32_t deny_only = 0;
    DWORD il = 0;
    bool priv_sec = false, priv_take_own = false, write_restricted = false, appcontainer = false;
    sid_buf user, pkg_sid;
    int ngroups = 0;
    group_def groups[MAX_GROUPS];
    sid_sbo<4> restrict_sids;
    sid_sbo<8> cap_sids;
};
static token_snap snap_token(const token *tk)
{
    token_snap s;
    bool sys = tk == process_token() && tt_caller_is_system_service();   /* (takes the token's lock itself) */
    s.user = token_user_sid(tk);
    tt::SysvScopedLock l(const_cast<token *>(tk)->lock);
    s.kind = tk->kind;
    s.deny_only = tk->deny_only;
    s.il = token_effective_il_locked(tk);
    for (int i = 0; i < tk->nprivs; i++) {
        if (tk->p[i].luid == 8 && (tk->p[i].attrs & 2)) s.priv_sec = true;
        else if (tk->p[i].luid == 9 && (tk->p[i].attrs & 2)) s.priv_take_own = true;
    }
    s.ngroups = token_groups(tk, s.groups);
    /* a service is checked as LocalSystem, at System level (recorded: RUN14 question 133); its token names the user */
    static_assert(MAX_GROUPS >= 16, "room for one more than the 10 base_groups() gives");
    if (sys) { s.groups[s.ngroups++] = { make_sid(5, { 18 }), 7 }; s.il = 16384; }
    if (tk->nrestrict) s.restrict_sids.assign_sids(tk->restrict_sids);
    s.write_restricted = tk->write_restricted;
    s.appcontainer = tk->appcontainer;
    if (tk->appcontainer) {
        s.pkg_sid = tk->pkg_sid;
        s.cap_sids.assign_caps(tk->caps);
    }
    return s;
}
static bool snap_has_sid(const token_snap &s, const void *sid, bool deny)
{
    if (s.kind & IMP_ANONYMOUS) {
        sid_buf an = make_sid(5, { 7 }), wd = make_sid(1, { 0 });
        return sid_eq(sid, an.b) || sid_eq(sid, wd.b);
    }
    if (sid_eq(sid, s.user.b)) return deny || !(s.deny_only & 0x80000000u);
    for (int i = 0; i < s.ngroups; i++)
        if (sid_eq(sid, s.groups[i].sid.b) && ((s.groups[i].attrs & 0x4 /* ENABLED */) || (deny && (s.groups[i].attrs & 0x10)))) return true;
    return false;
}
/* one pass over the DACL; restricted: match the restricting SIDs instead of the user and groups */
static DWORD dacl_pass(const ACL_ *acl, const token_snap &tk, bool is_owner, bool restricted, const void *self, DWORD want, bool max,
                       const GENERIC_MAPPING_ *map, const GUID *const *types, int ntypes, DWORD granted, bool *denied_out, bool map_ace)
{
    sid_buf ownr = make_sid(3, { 4 }) /* OWNER RIGHTS */, ps = make_sid(5, { 10 }) /* PRINCIPAL SELF */;
    DWORD remaining = want & ~granted, denied = 0;
    const BYTE *p = (const BYTE *)(acl + 1);
    auto matches = [&](const BYTE *sid, bool deny) {
        if (sid_eq(sid, ownr.b)) return is_owner;
        if (self && sid_eq(sid, ps.b)) sid = (const BYTE *)self;
        if (!restricted) return snap_has_sid(tk, sid, deny);
        for (const auto &rs : tk.restrict_sids) if (sid_eq(sid, rs.b)) return true;
        return false;
    };
    for (WORD i = 0; i < acl->AceCount; i++) {
        WORD sz; memcpy(&sz, p + 2, 2);
        if (!(p[1] & 0x08 /* INHERIT_ONLY_ACE */)) {
            BYTE t = p[0];
            /* conditional DENY ACEs (0xA/0xC) fail closed (deny); conditional ALLOW ACEs (0x9/0xB) grant nothing */
            bool is_deny = t == 1 || t == 6 || t == 0xA || t == 0xC;
            bool is_allow = t == 0 || t == 5;
            if (is_deny || is_allow) {
                const BYTE *sid;
                if (ace_type_applies(p, types, ntypes, &sid) && matches(sid, is_deny)) {
                    DWORD raw_m; memcpy(&raw_m, p + 4, 4);
                    DWORD m = map_ace ? map_generic(raw_m, map) : raw_m;
                    if (is_deny) {
                        if (!max && (m & remaining)) { *denied_out = true; return granted; }
                        denied |= m & ~granted;
                    } else {
                        granted |= m & ~denied;
                        remaining &= ~m;
                        if (!max && !remaining) break;
                    }
                }
            }
        }
        p += sz;
    }
    *denied_out = !max && remaining;
    return granted;
}
/* true if acl has a non-inherit-only applicable OWNER_RIGHTS (S-1-3-4) ACE */
bool tt_sec::dacl_has_owner_rights(const ACL_ *acl, const GUID *const *types, int ntypes)
{
    if (!acl) return false;
    sid_buf ownr = make_sid(3, { 4 });
    const BYTE *p = (const BYTE *)(acl + 1);
    for (WORD i = 0; i < acl->AceCount; i++) {
        WORD sz; memcpy(&sz, p + 2, 2);
        if (!(p[1] & 0x08)) {
            BYTE t = p[0];
            if (t == 0 || t == 1 || t == 5 || t == 6 || t == 0xA || t == 0xC) {
                const BYTE *sid;
                if (ace_type_applies(p, types, ntypes, &sid) && sid_eq(sid, ownr.b)) return true;
            }
        }
        p += sz;
    }
    return false;
}
/* true if acl is tt_key_security's default HKLM/HKCU DACL (which on Win11 grants ALL APPLICATION PACKAGES KEY_READ: RUN30 KV #2) */
static bool dacl_is_default_key(const ACL_ *acl, const sid_buf &user)
{
    if (acl->AceCount != 3 && acl->AceCount != 4) return false;
    sid_buf sys = make_sid(5, { 18 }), admins = make_sid(5, { 32, 544 });
    sid_buf tail = acl->AceCount == 3 ? make_sid(5, { 32, 545 }) : make_sid(5, { 12 });
    const BYTE *p = (const BYTE *)(acl + 1);
    for (WORD i = 0; i < acl->AceCount; i++) {
        WORD sz; DWORD mask; memcpy(&sz, p + 2, 2); memcpy(&mask, p + 4, 4);
        if (p[0] != 0 || p[1] != 2 /* CONTAINER_INHERIT_ACE */) return false;
        const BYTE *sid = p + 8;
        if (acl->AceCount == 3) {
            if (i == 0 && (mask != 0xF003Fu || !sid_eq(sid, sys.b))) return false;
            if (i == 1 && (mask != 0xF003Fu || !sid_eq(sid, admins.b))) return false;
            if (i == 2 && (mask != 0x20019u || !sid_eq(sid, tail.b))) return false;
        } else {
            if (i == 0 && (mask != 0xF003Fu || !sid_eq(sid, user.b))) return false;
            if (i == 1 && (mask != 0xF003Fu || !sid_eq(sid, sys.b))) return false;
            if (i == 2 && (mask != 0xF003Fu || !sid_eq(sid, admins.b))) return false;
            if (i == 3 && (mask != 0x20019u || !sid_eq(sid, tail.b))) return false;
        }
        p += sz;
    }
    return true;
}
/* AppContainer DACL pass (RUN23 FV #6 DELR3-3, RUN30 KZ #3-5): union of non-inherit-only ALLOW ACEs matching
 * the token's package SID, ALL APPLICATION PACKAGES (S-1-15-2-1), ALL RESTRICTED APPLICATION PACKAGES (S-1-15-2-2),
 * or any of the token's capabilities; DENY ACEs for package SIDs do not override ALLOW ALL APPLICATION PACKAGES. */
static DWORD dacl_appcontainer_pass(const ACL_ *acl, const token_snap &tk, const GUID *const *types, int ntypes,
                                    bool map_ace, const GENERIC_MAPPING_ *map)
{
    sid_buf all_pkg = make_sid(15, { 2, 1 }), all_rpkg = make_sid(15, { 2, 2 });
    DWORD ac_granted = 0;
    const BYTE *p = (const BYTE *)(acl + 1);
    for (WORD i = 0; i < acl->AceCount; i++) {
        WORD sz; memcpy(&sz, p + 2, 2);
        if (!(p[1] & 0x08 /* INHERIT_ONLY_ACE */)) {
            BYTE t = p[0];
            if (t == 0 || t == 5) {
                const BYTE *sid;
                if (ace_type_applies(p, types, ntypes, &sid)) {
                    bool match = sid_eq(sid, tk.pkg_sid.b) || sid_eq(sid, all_pkg.b) || sid_eq(sid, all_rpkg.b);
                    for (size_t j = 0; !match && j < tk.cap_sids.size(); j++)
                        if (sid_eq(sid, tk.cap_sids[j].b)) match = true;
                    if (match) {
                        DWORD raw_m; memcpy(&raw_m, p + 4, 4);
                        ac_granted |= map_ace ? map_generic(raw_m, map) : raw_m;
                    }
                }
            }
        }
        p += sz;
    }
    if (map->GenericAll == 0x000F003Fu /* KEY_ALL_ACCESS */ && dacl_is_default_key(acl, tk.user))
        ac_granted |= 0x00020019u /* KEY_READ */;
    return ac_granted;
}
/* sd: a view of Titania's own memory whose parts are checked (view_sd, sd_copy) */
static void access_check(const sd_view &sd, const token *tk, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                         const GUID *const *types, int ntypes, ac_out &r, bool map_ace = false, DWORD wr_only = 0)
{
    r = { 0, 0, 0, { 0, 0 } };
    token_snap snap = snap_token(tk);
    bool max = desired & 0x02000000;
    DWORD want = desired & ~0x02000000u, granted = 0;
    const BYTE *owner = sd.part[0];
    if (want & 0x01000000 /* ACCESS_SYSTEM_SECURITY */) {
        if (!snap.priv_sec) { r.status = ST_PRIVILEGE_NOT_HELD_; return; }
        granted |= 0x01000000; r.used[r.nused++] = 8;
    }
    if ((want & 0x00080000 /* WRITE_OWNER */) && snap.priv_take_own) { granted |= 0x00080000; r.used[r.nused++] = 9; }
    bool is_owner = owner && snap_has_sid(snap, owner, false);
    /* WRITE_RESTRICTED: the restricting SIDs count for the rights to write only (sweep168, q1440.refused.token.write_restricted.*);
     * w: the rights of the second pass. Without such a SID it refuses only what the caller says was recorded */
    DWORD w = snap.restrict_sids.empty() ? 0 : ~0u;
    if (snap.write_restricted)
        w = w ? (map->GenericWrite & ~0x00120000u /* READ_CONTROL | SYNCHRONIZE */) | 0x000D0000 /* DELETE | WRITE_DAC | WRITE_OWNER */ : wr_only;
    const ACL_ *acl = (const ACL_ *)sd.part[3];
    if (!acl) {
        if (snap.appcontainer) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }   /* RUN30 KZ #3: NULL DACL denies AppContainer */
        granted |= max ? map->GenericAll | want : want;   /* no DACL: no restriction */
    } else {
        /* implicit owner rights, unless an OWNER RIGHTS ACE (S-1-3-4) applies; for the restricted pass (a write-restricted
         * token: for both, recorded for keys and files) the owner must be one of the restricting SIDs */
        DWORD implicit = dacl_has_owner_rights(acl, types, ntypes) ? 0 : 0x00060000 /* READ_CONTROL | WRITE_DAC */;
        bool denied = false, r_owner = false;
        for (size_t i = 0; i < snap.restrict_sids.size() && owner; i++) if (sid_eq(owner, snap.restrict_sids[i].b)) r_owner = true;
        const bool implied = is_owner && (r_owner || !wr_only || !snap.write_restricted || snap.restrict_sids.empty());
        DWORD g1 = dacl_pass(acl, snap, is_owner, false, self, want, max, map, types, ntypes, granted | (implied ? implicit : 0), &denied, map_ace);
        if (denied) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
        if (w) {
            DWORD g2 = dacl_pass(acl, snap, r_owner, true, self, want & w, max, map, types, ntypes, granted | (r_owner ? implicit : 0), &denied, map_ace);
            if (denied) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
            g1 &= g2 | ~w;
        }
        if (snap.appcontainer) {
            DWORD g_ac = dacl_appcontainer_pass(acl, snap, types, ntypes, map_ace, map) | (granted & 0x01080000u);
            g1 &= g_ac;
            if (!max && (want & ~g1)) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
        }
        granted = g1;
    }
    /* mandatory integrity: a label above the token's level takes the rights its policy forbids
     * (no label: medium, no write-up) */
    DWORD label = 8192, policy = 1;
    bool has_label = false;
    if (const ACL_ *s = (const ACL_ *)sd.part[2]) {
        const BYTE *p = (const BYTE *)(s + 1);
        for (WORD i = 0; i < s->AceCount; i++) {
            WORD sz; memcpy(&sz, p + 2, 2);
            if (p[0] == 0x11 && !(p[1] & 0x08) && p[9] >= 1) { memcpy(&policy, p + 4, 4); memcpy(&label, p + 8 + 8 + 4 * (p[9] - 1), 4); has_label = true; break; }
            p += sz;
        }
    }
    DWORD level = snap.il;   /* (review 162 M1: a level SetTokenInformation set counts; it was elevated or not) */
    if (snap.kind & IMP_ANONYMOUS) level = 0;
    /* RUN23 FV #6 (DELR3-3) & RUN30 KZ #6: once the DACL authorizes an AppContainer token, Low/Medium labels
     * do not block writing (and absent label allows writes on non-process/thread/job/token objects); High still blocks. */
    if (snap.appcontainer && level >= 4096u && level < 8192u && label <= 8192u) {
        const bool no_ac_med = !has_label && (map->GenericAll == 0x001FFFFFu ||
                                              map->GenericAll == 0x001F003Fu ||
                                              map->GenericAll == 0x001F001Fu ||
                                              map->GenericAll == 0x000F01FFu);
        if (!no_ac_med) level = 8192u;
    }
    if (label > level) {
        granted &= ~tt_mic_denied(policy, map->GenericRead, map->GenericWrite, map->GenericExecute);
    }
    if (want & ~granted) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
    r.granted = max ? granted : want;
    if (!r.granted) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
}
/* the checks before the evaluation; 0 or the NTSTATUS. *tk gets the token (+ a reference), v the descriptor.
 * SD_LAST: AccessCheck, which looks at the descriptor after the token and names its damage (sweep164,
 * q1440.check.AccessCheck.*). SD_ACL: AccessCheckByType, recorded for a bad DACL only (sweep182, q1440.ace.*).
 * Open question: the other access checks, which keep their old order and answer */
enum sd_rule { SD_OLD, SD_ACL, SD_LAST };
static NTSTATUS_S access_check_args(const SD_ *sd, sd_snap &v, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, token **tk, GENERIC_MAPPING_ *map_out, DWORD *plen_out, sd_rule rule = SD_OLD, bool probe_privs = true)
{
    *tk = nullptr;
    NTSTATUS pst = 0;
    DWORD plen = 0;
    if (probe_privs) {
        if (!tt_probe_write_range(privlen, sizeof(DWORD), &pst)) return (NTSTATUS_S)pst;
        if (!tt_probe_read_val(privlen, &plen, &pst)) return (NTSTATUS_S)pst;
        if (plen && !tt_probe_write_range(privs, plen, &pst)) return (NTSTATUS_S)pst;
    } else {
        plen = *privlen;
    }
    if (!tt_probe_read_val(map, map_out, &pst)) return (NTSTATUS_S)pst;
    if (rule == SD_LAST && !TT_64 && sd && !tt_probe_read_range(sd, sizeof(SD_), &pst)) return (NTSTATUS_S)pst;   /* WOW64 reads the header first */
    bool sd_ok = rule != SD_LAST && sd && sd_copy(v, sd, &pst);
    if (pst) return (NTSTATUS_S)pst;
    if (desired & 0xF0000000u) return (NTSTATUS_S)0xC00000E6;     /* STATUS_GENERIC_NOT_MAPPED */
    DWORD err;
    token *t = token_of(token_h, 0x8 /* TOKEN_QUERY */, &err);
    if (!t) return token_err_to_nt(token_h, err);
    if (!token_type_imp(t)) { token_unref(t); return (NTSTATUS_S)0xC000005C; }   /* STATUS_NO_IMPERSONATION_TOKEN */
    if ((t->kind & 0xFF) < 1) { token_unref(t); return (NTSTATUS_S)0xC00000A5; }   /* STATUS_BAD_IMPERSONATION_LEVEL */
    *tk = t;
    if (rule == SD_LAST && sd && !(sd_ok = sd_copy(v, sd, &pst))) return pst ? (NTSTATUS_S)pst : (NTSTATUS_S)tt_sa_status(v.err, (NTSTATUS)0xC0000079);
    if (rule == SD_ACL && v.err == ERROR_INVALID_ACL) return (NTSTATUS_S)0xC0000077;
    if (!sd_ok || !v.part[0] || !v.part[1]) return (NTSTATUS_S)0xC0000079;   /* STATUS_INVALID_SECURITY_DESCR */
    if (plen < 20 /* sizeof(PRIVILEGE_SET) */) {
        DWORD need = 20;
        if (!tt_poke_copy(privlen, &need, sizeof need)) return (NTSTATUS_S)0xC0000005;
        return (NTSTATUS_S)0xC0000023;
    }   /* STATUS_BUFFER_TOO_SMALL */
    *plen_out = plen;
    return 0;
}
/* the PRIVILEGE_SET of the privileges used; 0 on success, STATUS_BUFFER_TOO_SMALL or STATUS_ACCESS_VIOLATION on error */
static NTSTATUS_S put_privs(const ac_out &r, DWORD *privs, DWORD plen, DWORD *privlen)
{
    DWORD need = 8 + 12 * (DWORD)(r.nused ? r.nused : 1);
    if (plen < need) {
        if (!tt_poke_copy(privlen, &need, sizeof need)) return (NTSTATUS_S)0xC0000005;
        return (NTSTATUS_S)0xC0000023;
    }
    DWORD hdr[2] = { (DWORD)r.nused, 0 };
    if (!tt_poke_copy(privs, hdr, sizeof hdr)) return (NTSTATUS_S)0xC0000005;
    for (int i = 0; i < r.nused; i++) {
        DWORD e[3] = { r.used[i], 0, 0x80000000u /* SE_PRIVILEGE_USED_FOR_ACCESS */ };
        if (!tt_poke_copy(privs + 2 + 3 * i, e, sizeof e)) return (NTSTATUS_S)0xC0000005;
    }
    return 0;
}
/* PrincipalSelfSid: *self becomes the copy (an invalid SID one that matches nothing). False: not readable */
static bool self_copy(const void *&self, sid_buf &copy, NTSTATUS *st)
{
    if (!self) return true;
    if (!sid_copy(copy, self, st)) { if (*st) return false; copy = {}; }
    self = copy.b;
    return true;
}
static WINAPI NTSTATUS_S nt_access_check(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                                         const OBJECT_TYPE_LIST_ *list, DWORD nlist, void *privs, DWORD *privlen, DWORD *granted, NTSTATUS_S *status, bool probe_out, sd_rule rule = SD_OLD, bool probe_privs = true)
{
    NTSTATUS pst = 0;
    if (probe_out) {
        if (!tt_probe_write_range(granted, sizeof *granted, &pst)) return (NTSTATUS_S)pst;
        if (!tt_probe_write_range(status, sizeof *status, &pst)) return (NTSTATUS_S)pst;
    } else if (!granted || !status) return (NTSTATUS_S)0xC0000005;
    sid_buf self_sid;
    if (!self_copy(self, self_sid, &pst)) return (NTSTATUS_S)pst;
    GUID root = {};
    bool list_ok = true;
    if (nlist) {
        if ((size_t)nlist > (size_t)-1 / sizeof(OBJECT_TYPE_LIST_)) return (NTSTATUS_S)0xC0000005;
        if (!tt_probe_read_range(list, (size_t)nlist * sizeof(OBJECT_TYPE_LIST_), &pst)) return (NTSTATUS_S)pst;
        for (DWORD i = 0, above = 0; i < nlist; i++) {
            OBJECT_TYPE_LIST_ e = {};
            if (!tt_peek_copy(&e, &list[i], sizeof e)) return (NTSTATUS_S)0xC0000005;
            GUID g = {};
            if (e.ObjectType && !tt_probe_read_val(e.ObjectType, &g, &pst)) return (NTSTATUS_S)pst;
            if (!e.ObjectType || (i ? e.Level < 1 || e.Level > 4 || e.Level > above + 1 : e.Level != 0)) list_ok = false;
            else if (!i) root = g;
            above = e.Level;
        }
    }
    token *tk;
    GENERIC_MAPPING_ lmap;
    DWORD plen = 0;
    sd_snap v;
    NTSTATUS_S st = access_check_args(sd, v, token_h, desired, map, privs, privlen, &tk, &lmap, &plen, rule, probe_privs);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { tk };
    if (st) return st;
    if (!list_ok) return (NTSTATUS_S)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    const GUID *types[1] = { &root };   /* the result is the root's */
    ac_out r;
    access_check(v, tk, desired, &lmap, self, types, nlist ? 1 : 0, r);
    if (NTSTATUS_S pst_p = put_privs(r, (DWORD *)privs, plen, privlen)) return pst_p;
    if (!tt_poke_copy(granted, &r.granted, sizeof r.granted) ||
        !tt_poke_copy(status, &r.status, sizeof r.status))
        return (NTSTATUS_S)0xC0000005;
    return 0;
}
/* an object Titania checks itself (registry keys, kernel objects): tok_mode is -6 (effective: thread imp else
 * process primary), -5 (thread imp only: no-op if not impersonating), or -4 (process primary only: TEB-free,
 * safe on hbroker thread). Returns 0 with *granted, else ERROR_ACCESS_DENIED or ERROR_PRIVILEGE_NOT_HELD. */
namespace tt_sec {
DWORD object_access_tok(const sd_view &sd, DWORD desired, const GENERIC_MAPPING_ *map, DWORD *granted, int tok_mode, bool map_ace, DWORD wr_only)
{
    *granted = 0;
    TokRef t((HANDLE)(LONG_PTR)tok_mode);
    if (!t) {
        if (tok_mode == -5) {
            *granted = (desired & 0x02000000u)
                ? (map->GenericAll | (desired & 0x011FFFFFu))
                : (map_generic(desired, map) | (desired & 0x01000000u));
            return 0;
        }
        return ERROR_ACCESS_DENIED;
    }
    if (token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)
        return ERROR_ACCESS_DENIED;
    DWORD want = map_generic(desired & ~0x02000000u, map) | (desired & 0x02000000u);
    ac_out r;
    access_check(sd, t.t, want, map, NULL, NULL, 0, r, map_ace, wr_only);   /* (as nt_access_check: token_priv_enabled locks) */
    if (r.status == ST_PRIVILEGE_NOT_HELD_) return 1314;
    if (r.status) return ERROR_ACCESS_DENIED;
    *granted = r.granted;
    return 0;
}
}
DWORD tt_sec::object_access(const SD_ *sd, DWORD desired, const GENERIC_MAPPING_ *map, DWORD *granted, DWORD wr_only)
{
    *granted = 0;
    sd_view v;
    return view_sd(sd, (size_t)-1, v) ? object_access_tok(v, desired, map, granted, -6, true, wr_only) : ERROR_ACCESS_DENIED;
}
DWORD tt_access_check_host(const void *sd, DWORD desired, const DWORD *map, DWORD *granted)
{
    *granted = 0;
    TokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return ERROR_ACCESS_DENIED;
    if (token_type_imp(t.t) && (t.t->kind & 0xFFu) < 2u /* SecurityImpersonation */)
        return ERROR_ACCESS_DENIED;
    sd_view v;
    if (!view_sd((const SD_ *)sd, (size_t)-1, v) || !v.part[0] || !v.part[1]) return 1338 /* ERROR_INVALID_SECURITY_DESCR */;
    const GENERIC_MAPPING_ *gm = (const GENERIC_MAPPING_ *)map;
    DWORD want = map_generic(desired & ~0x02000000u, gm) | (desired & 0x02000000u);
    ac_out r;
    access_check(v, t.t, want, gm, NULL, NULL, 0, r, true);
    if (r.status == ST_PRIVILEGE_NOT_HELD_) return 1314;
    if (r.status) return ERROR_ACCESS_DENIED;
    *granted = r.granted;
    return 0;
}
static WINAPI DWORD nt_to_win(NTSTATUS_S st)
{
    switch ((DWORD)st) {
    case 0x80000001: return 998;   /* STATUS_GUARD_PAGE_VIOLATION -> ERROR_NOACCESS */
    case 0xC0000005: return 998;   /* ERROR_NOACCESS */
    case 0xC0000008: return ERROR_INVALID_HANDLE;
    case 0xC0000024: return ERROR_INVALID_HANDLE;
    case 0xC000007C: return ERROR_NO_TOKEN;
    case 0xC000005C: return 1309;  /* ERROR_NO_IMPERSONATION_TOKEN */
    case 0xC00000A5: return 1346;  /* ERROR_BAD_IMPERSONATION_LEVEL */
    case 0xC0000058: return 1305;  /* ERROR_UNKNOWN_REVISION */
    case 0xC0000077: return 1336;  /* ERROR_INVALID_ACL */
    case 0xC0000078: return 1337;  /* ERROR_INVALID_SID */
    case 0xC0000079: return 1338;  /* ERROR_INVALID_SECURITY_DESCR */
    case 0xC00000E6: return 1360;  /* ERROR_GENERIC_NOT_MAPPED */
    case 0xC0000023: return ERROR_INSUFFICIENT_BUFFER;
    case 0xC0000022: return ERROR_ACCESS_DENIED;
    case 0xC0000061: return 1314;  /* ERROR_PRIVILEGE_NOT_HELD */
    case 0xC000000D: return ERROR_INVALID_PARAMETER;
    case 0xC000009A: return 1450;  /* ERROR_NO_SYSTEM_RESOURCES */
    default: return 317;
    }
}
/* AccessCheck & co: FALSE for argument errors; TRUE with *status FALSE and the reason in
 * GetLastError when access is denied; the last error is left alone when it is granted */
static WINAPI BOOL access_check_win(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                                    const OBJECT_TYPE_LIST_ *list, DWORD nlist, void *privs, DWORD *privlen, DWORD *granted, BOOL *status, sd_rule rule = SD_OLD)
{
    DWORD g; NTSTATUS_S s;
    NTSTATUS_S st = nt_access_check(sd, token_h, desired, map, self, list, nlist, privs, privlen, granted ? &g : nullptr, status ? &s : nullptr, false, rule);
    if (st) { tt_set_last_error(nt_to_win(st)); return FALSE; }
    *granted = s ? 0 : g;
    *status = !s;
    if (s) tt_set_last_error(nt_to_win(s));
    return TRUE;
}
static WINAPI void tt_MapGenericMask(DWORD *mask, const GENERIC_MAPPING_ *m)
{
    if (!mask || !m) return;
    *mask = map_generic(*mask, m);
}
static WINAPI TT_NOSP BOOL tt_AccessCheck(SD_ *sd, HANDLE token, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen,
                                          DWORD *granted, BOOL *status)
{
    return access_check_win(sd, token, desired, map, NULL, NULL, 0, privs, privlen, granted, status, SD_LAST);
}
static WINAPI TT_NOSP BOOL tt_AccessCheckByType(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, BOOL *status)
{
    return access_check_win(sd, token, desired, map, self, list, nlist, privs, privlen, granted, status, SD_ACL);
}
static WINAPI TT_NOSP NTSTATUS_S tt_NtAccessCheck(SD_ *sd, HANDLE token, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen,
                                                  DWORD *granted, NTSTATUS_S *status)
{
    return nt_access_check(sd, token, desired, map, NULL, NULL, 0, privs, privlen, granted, status, true, SD_LAST);
}
static WINAPI TT_NOSP NTSTATUS_S tt_NtAccessCheckByType(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                        const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, NTSTATUS_S *status)
{
    return nt_access_check(sd, token, desired, map, self, list, nlist, privs, privlen, granted, status, true);
}

/* one result per element of the type list; an ACE for an element applies to the elements below it */
static NTSTATUS_S check_result_list(const SD_ *sd, const void *self, HANDLE token_h, DWORD desired, const OBJECT_TYPE_LIST_ *list, ULONG nlist,
                                    const GENERIC_MAPPING_ *map, void *privs, ULONG *privlen, tt::TryBuf &g_out, tt::TryBuf &s_out, bool probe_privs = true)
{
    NTSTATUS pst = 0;
    size_t list_bytes = 0;
    if (!tt::checked_mul((size_t)nlist, sizeof(OBJECT_TYPE_LIST_), &list_bytes)) return (NTSTATUS_S)0xC0000005;
    sid_buf self_sid;
    if (!self_copy(self, self_sid, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_read_range(list, list_bytes, &pst)) return (NTSTATUS_S)pst;
    tt::TryBuf lcopy_buf, guids_buf;
    if (!lcopy_buf.resize(list_bytes)) return (NTSTATUS_S)0xC000009A;
    if (list_bytes && !tt_peek_copy(lcopy_buf.data(), list, list_bytes)) return (NTSTATUS_S)0xC0000005;
    const OBJECT_TYPE_LIST_ *lcopy = (const OBJECT_TYPE_LIST_ *)lcopy_buf.data();
    for (ULONG i = 0; i < nlist; i++) {
        GUID g = {};
        if (lcopy[i].ObjectType && !tt_probe_read_val(lcopy[i].ObjectType, &g, &pst)) return (NTSTATUS_S)pst;
        if (!guids_buf.append(&g, sizeof g)) return (NTSTATUS_S)0xC000009A;
    }
    const GUID *guids = (const GUID *)guids_buf.data();
    token *tk = nullptr;
    GENERIC_MAPPING_ lmap = {};
    DWORD plen = 0;
    sd_snap v;
    NTSTATUS_S st = access_check_args(sd, v, token_h, desired, map, privs, privlen, &tk, &lmap, &plen, SD_OLD, probe_privs);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { tk };
    if (st) return st;
    if (lcopy[0].Level != 0 || !lcopy[0].ObjectType) return (NTSTATUS_S)0xC000000D;
    for (ULONG i = 1; i < nlist; i++) {
        if (!lcopy[i].ObjectType || lcopy[i].Level < 1 || lcopy[i].Level > 4 ||
            lcopy[i].Level > lcopy[i - 1].Level + 1)
            return (NTSTATUS_S)0xC000000D;
    }
    ac_out priv_res = {};
    const GUID *anc[5] = {};
    for (ULONG i = 0; i < nlist; i++) {
        ULONG lvl = lcopy[i].Level;
        anc[lvl] = &guids[i];
        const GUID *types[5];
        int n = 0;
        for (ULONG l = lvl + 1; l-- > 0; ) types[n++] = anc[l];
        ac_out r = {};
        access_check(v, tk, desired, &lmap, self, types, n, r);
        if (i == 0) priv_res = r;
        DWORD gr = r.status ? 0u : r.granted;
        if (!g_out.append(&gr, sizeof gr) || !s_out.append(&r.status, sizeof r.status))
            return (NTSTATUS_S)0xC000009A;
    }
    return put_privs(priv_res, (DWORD *)privs, plen, privlen);
}
static NTSTATUS_S nt_access_check_result_list_impl(const SD_ *sd, const void *self, HANDLE token_h, DWORD desired,
                                                   const OBJECT_TYPE_LIST_ *list, ULONG nlist, const GENERIC_MAPPING_ *map,
                                                   void *privs, ULONG *privlen, DWORD *granted_list, NTSTATUS_S *status_list, bool probe_privs)
{
    NTSTATUS pst = 0;
    if (!nlist) return (NTSTATUS_S)0xC000000D; /* STATUS_INVALID_PARAMETER */
    size_t out_bytes = 0;
    if ((size_t)nlist > (size_t)-1 / sizeof(OBJECT_TYPE_LIST_) || !tt::checked_mul((size_t)nlist, sizeof(DWORD), &out_bytes))
        return (NTSTATUS_S)0xC0000005;
    if (!tt_probe_write_range(granted_list, out_bytes, &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(status_list, out_bytes, &pst)) return (NTSTATUS_S)pst;
    tt::TryBuf g_out, s_out;
    if (NTSTATUS_S st = check_result_list(sd, self, token_h, desired, list, nlist, map, privs, privlen, g_out, s_out, probe_privs)) return st;
    if (!tt_poke_copy(granted_list, g_out.data(), out_bytes) ||
        !tt_poke_copy(status_list, s_out.data(), out_bytes))
        return (NTSTATUS_S)0xC0000005;
    return 0;
}
NTSTATUS_S tt_sec::nt_access_check_result_list(const SD_ *sd, const void *self, HANDLE token_h, DWORD desired,
                                               const OBJECT_TYPE_LIST_ *list, ULONG nlist, const GENERIC_MAPPING_ *map,
                                               void *privs, ULONG *privlen, DWORD *granted_list, NTSTATUS_S *status_list)
{
    return nt_access_check_result_list_impl(sd, self, token_h, desired, list, nlist, map, privs, privlen, granted_list, status_list, true);
}
namespace tt_sec {
NTSTATUS_S nt_access_check_result_list_host_privs(const SD_ *sd, const void *self, HANDLE token_h, DWORD desired,
                                                  const OBJECT_TYPE_LIST_ *list, ULONG nlist, const GENERIC_MAPPING_ *map,
                                                  void *privs, ULONG *privlen, DWORD *granted_list, NTSTATUS_S *status_list)
{
    return nt_access_check_result_list_impl(sd, self, token_h, desired, list, nlist, map, privs, privlen, granted_list, status_list, false);
}
}
/* the last error is AccessCheckByType's: the root's */
static WINAPI BOOL tt_AccessCheckByTypeResultList(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                  const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, DWORD *status)
{
    if (!list || !nlist) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    size_t out_bytes = 0;
    if (!tt::checked_mul((size_t)nlist, sizeof(DWORD), &out_bytes)) { tt_set_last_error(998); return FALSE; }
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(granted, out_bytes, &pst)) { tt_set_last_error(nt_to_win((NTSTATUS_S)pst)); return FALSE; }
    if (!tt_probe_write_range(status, out_bytes, &pst)) { tt_set_last_error(nt_to_win((NTSTATUS_S)pst)); return FALSE; }
    tt::TryBuf g_buf, s_buf;
    if (NTSTATUS_S st = check_result_list(sd, self, token, desired, list, nlist, map, privs, privlen, g_buf, s_buf)) { tt_set_last_error(nt_to_win(st)); return FALSE; }
    const DWORD *g = (const DWORD *)g_buf.data();
    const NTSTATUS_S *s = (const NTSTATUS_S *)s_buf.data();
    if (s[0]) tt_set_last_error(nt_to_win(s[0]));
    for (DWORD i = 0; i < nlist; i++) {
        granted[i] = g[i];
        status[i] = s[i] ? nt_to_win(s[i]) : 0;
    }
    return TRUE;
}
/* NtPrivilegeCheck: PrivilegeCheck's NTSTATUS form */
static WINAPI NTSTATUS_S tt_NtPrivilegeCheck(HANDLE token_h, DWORD *set, BOOLEAN *result)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(result, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)pst;
    if (!tt_probe_write_range(set, 8, &pst)) return (NTSTATUS_S)pst;
    DWORD count = 0, ctrl = 0;
    if (!tt_peek_copy(&count, set, sizeof count) || !tt_peek_copy(&ctrl, set + 1, sizeof ctrl))
        return (NTSTATUS_S)0xC0000005;
    if (count > ((size_t)-1 - 8) / 12) return (NTSTATUS_S)0xC0000005;
    if (count && !tt_probe_write_range(set, 8 + (size_t)count * 12, &pst)) return (NTSTATUS_S)pst;
    DWORD err;
    token *k = token_of(token_h, 0x8 /* TOKEN_QUERY */, &err);
    if (!k) return token_err_to_nt(token_h, err);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { k };
    if (token_type_imp(k) && (k->kind & 0xFF) < 1) return (NTSTATUS_S)0xC00000A5;   /* STATUS_BAD_IMPERSONATION_LEVEL */
    bool need_all = (ctrl & 1) != 0 /* PRIVILEGE_SET_ALL_NECESSARY */, any = false, every = true;
    for (DWORD i = 0; i < count; i++) {
        size_t off = 2 + 3 * (size_t)i;
        DWORD ent[3] = {};
        if (!tt_peek_copy(ent, set + off, sizeof ent)) return (NTSTATUS_S)0xC0000005;
        bool on = !ent[1] && token_priv_enabled(k, ent[0]);
        if (on) {
            any = true;
            ent[2] |= 0x80000000u;
            if (!tt_poke_copy(set + off + 2, &ent[2], 4)) return (NTSTATUS_S)0xC0000005;
        } else {
            every = false;
        }
    }
    BOOLEAN res = (BOOLEAN)(need_all ? every : any);
    return tt_poke_copy(result, &res, sizeof res) ? 0 : (NTSTATUS_S)0xC0000005;
}
WINAPI TT_NOSP bool tt_sec::sid_readable_valid(const void *s)
{
    if (!s) return false;
    BYTE hdr[8] = {};
    if (!tt_peek_copy(hdr, s, sizeof hdr)) return false;
    if (hdr[0] != 1u || hdr[1] > 15u) return false;
    const size_t len = 8u + 4u * (size_t)hdr[1];
    BYTE snap[68] = {};
    if (!tt_peek_copy(snap, s, len)) return false;
    if (snap[0] != 1u || snap[1] != hdr[1]) return false;
    return true;
}
bool tt_sec::acl_readable_ok(const ACL_ *a, ACL_ *hdr)
{
    if (hdr) memset(hdr, 0, sizeof *hdr);
    if (!a) return false;
    ACL_ h = {};
    if (!tt_peek_copy(&h, a, sizeof h)) return false;
    if (hdr) *hdr = h;
    if (h.AclSize < sizeof h) return false;
    std::vector<BYTE> snap;
    if (!tt::try_vec_grow(snap, h.AclSize)) return false;
    snap.resize(h.AclSize);
    if (!tt_peek_copy(snap.data(), a, h.AclSize)) return false;
    memcpy(snap.data(), &h, sizeof h);
    return acl_ok(reinterpret_cast<const ACL_ *>(snap.data()), h);
}
static bool peek_sid_snap_access(const void *sid, sid_buf &out, NTSTATUS *st)
{
    if (st) *st = 0;
    if (!sid) return false;
    if (st && !tt_probe_read_range(sid, 8, st)) return false;
    BYTE hdr[8] = {};
    if (!tt_peek_copy(hdr, sid, sizeof hdr)) {
        if (st) *st = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (hdr[0] != 1u || hdr[1] > 15u) return false;
    const size_t len = 8u + 4u * (size_t)hdr[1];
    if (st && !tt_probe_read_range(sid, len, st)) return false;
    memset(out.b, 0, sizeof out.b);
    if (!tt_peek_copy(out.b, sid, len)) {
        if (st) *st = STATUS_ACCESS_VIOLATION;
        return false;
    }
    if (out.b[0] != 1u || out.b[1] != hdr[1]) return false;
    return sid_valid(out.b);
}
/* AddConditionalAce: a callback ACE with the condition in SDDL form compiled to its binary form;
 * *rlen gets the ACL size it needs when it does not fit */
static WINAPI BOOL tt_AddConditionalAce(ACL_ *acl, DWORD rev, DWORD flags, UCHAR type, DWORD mask, void *sid, WCHAR *cnd, DWORD *rlen)
{
    (void)rev;
    sid_buf sb;
    NTSTATUS st = 0;
    if (!acl || !sid || !cnd || !(type == 9 || type == 0xA || type == 0xD || type == 0xE) || (flags & ~0xDFu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!peek_sid_snap_access(sid, sb, &st)) { tt_set_last_error(st ? 1337 /* ERROR_INVALID_SID: unreadable (sweep164) */ : ERROR_INVALID_PARAMETER); return FALSE; }
    if (rlen && !tt_mem_writable(rlen, sizeof(DWORD))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    std::u16string cb;
    bool oom = false;
    if (!tt_peek_guest_wstr(cnd, cb, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : 998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    char *u = tt_w2u(reinterpret_cast<const WCHAR *>(cb.c_str()), -1);
    if (!u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    std::vector<BYTE> bin;
    const char *p = u, *e = u + strlen(u);
    bool ok = cond::compile(p, e, bin);
    while (ok && p < e && *p == ' ') p++;
    ok = ok && p == e;
    free(u);
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    ACL_ h = {};
    if (!tt_peek_copy(&h, acl, sizeof h) || h.AclSize < sizeof h) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<BYTE> asnap;
    if (!tt::try_vec_grow(asnap, h.AclSize)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    asnap.resize(h.AclSize);
    if (!tt_peek_copy(asnap.data(), acl, h.AclSize)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    memcpy(asnap.data(), &h, sizeof h);
    BYTE *end = acl_end(reinterpret_cast<ACL_ *>(asnap.data()), h);
    if (!end) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (!tt_mem_writable(acl, h.AclSize)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (h.AceCount == 0xFFFF) { tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    const size_t slen = sid_len(sb.b), l = 8 + slen + bin.size();
    const size_t used = (size_t)(end - asnap.data());
    if (l > 0xFFFF || l > (size_t)h.AclSize - used) {
        if (rlen) {
            DWORD need = (DWORD)(used + l);
            if (!tt_poke(rlen, need)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        }
        tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */);
        return FALSE;
    }
    std::vector<BYTE> ace;
    if (!tt::try_vec_grow(ace, l)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    ace.resize(l);
    ace[0] = type; ace[1] = (BYTE)flags; WORD wl = (WORD)l;
    memcpy(ace.data() + 2, &wl, 2); memcpy(ace.data() + 4, &mask, 4);
    memcpy(ace.data() + 8, sb.b, slen);
    if (!bin.empty()) memcpy(ace.data() + 8 + slen, bin.data(), bin.size());
    ACL_ nh = h;
    if (nh.AclRevision < 4) nh.AclRevision = 4;   /* ACL_REVISION_DS required for callback/conditional ACEs */
    nh.AceCount = (WORD)(nh.AceCount + 1u);
    if (!tt_poke_copy((BYTE *)acl + used, ace.data(), l) || !tt_poke_copy(acl, &nh, sizeof nh)) {
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}

/* ------------------------------------------------------------------ restricted tokens, impersonation, logons */

/* Close a newly minted custom handle safely if poking it back to guest *out faults. */
static void close_new_custom_handle(HANDLE h, int kind, const void *data)
{
    tt::Ref hr = tt::handle(h, TT_OBJ_CUSTOM);
    if (hr && hr->u.custom.kind == kind && (!data || hr->u.custom.data == data))
        tt_handle_close_if(h, hr.get());
}

/* Snapshot a SID_AND_ATTRIBUTES array into out_buf (sid_buf entries, invalid SIDs stored as zeros). */
static DWORD read_sid_attr_arr(DWORD cnt, const void *arr, tt::TryBuf &out_buf)
{
    if (!cnt || !arr) return 0;
    const size_t sa = 2 * sizeof(void *);
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cnt, sa, &bytes) || !tt_mem_readable(arr, bytes))
        return 998 /* ERROR_NOACCESS */;
    for (DWORD i = 0; i < cnt; i++) {
        const void *s = nullptr;
        if (!tt_peek_copy(&s, (const BYTE *)arr + (size_t)i * sa, sizeof s) || !s)
            return 998 /* ERROR_NOACCESS */;
        BYTE hdr[8];
        if (!tt_peek_copy(hdr, s, sizeof hdr))
            return 998 /* ERROR_NOACCESS */;
        sid_buf b = {};
        if (hdr[0] == 1 && hdr[1] <= 15) {
            size_t slen = 8u + 4u * (size_t)hdr[1];
            if (!tt_peek_copy(b.b, s, slen)) return 998 /* ERROR_NOACCESS */;
            b.b[0] = 1;
            b.b[1] = hdr[1];
        } else {
            if (hdr[1] <= 15 && !tt_mem_readable(s, 8u + 4u * (size_t)hdr[1]))
                return 998 /* ERROR_NOACCESS */;
        }
        if (!out_buf.append(&b, sizeof b)) return ERROR_NOT_ENOUGH_MEMORY;
    }
    return 0;
}

/* Snapshot an LUID_AND_ATTRIBUTES array into out_buf (DWORD low parts where high part == 0). */
static DWORD read_del_priv_arr(DWORD cnt, const void *arr, tt::TryBuf &out_buf)
{
    if (!cnt || !arr) return 0;
    size_t bytes = 0;
    if (!tt::checked_mul((size_t)cnt, (size_t)12, &bytes) || !tt_mem_readable(arr, bytes))
        return 998 /* ERROR_NOACCESS */;
    for (DWORD i = 0; i < cnt; i++) {
        DWORD e[3];
        if (!tt_peek_copy(e, (const BYTE *)arr + (size_t)i * 12u, sizeof e))
            return 998 /* ERROR_NOACCESS */;
        if (!e[1] && !out_buf.append(&e[0], sizeof(DWORD)))
            return ERROR_NOT_ENOUGH_MEMORY;
    }
    return 0;
}

/* CreateRestrictedToken: a copy with the SIDs to disable as deny-only groups, the privileges deleted
 * and the restricting SIDs recorded (AccessCheck checks them in a second pass) */
static WINAPI BOOL tt_CreateRestrictedToken(HANDLE h, DWORD flags, DWORD ndis, void *dis, DWORD ndel, void *del, DWORD nres, void *res, HANDLE *out)
{
    if (!out || !tt_mem_writable(out, sizeof(HANDLE))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    if (flags & ~0xFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt::TryBuf dis_buf, res_buf, del_buf;
    DWORD arr_err = read_sid_attr_arr(ndis, dis, dis_buf);
    if (!arr_err) arr_err = read_sid_attr_arr(nres, res, res_buf);
    if (!arr_err) arr_err = read_del_priv_arr(ndel, del, del_buf);
    if (arr_err) {
        tt_set_last_error(arr_err);
        return FALSE;
    }
    /* the new token keeps the source's type and impersonation level (bug: it was always primary, and
     * an identification-level source failed with ERROR_BAD_IMPERSONATION_LEVEL) */
    TokRef src(h, 0x2 /* TOKEN_DUPLICATE */);
    if (src.fail()) return FALSE;
    if ((ndis && !dis) || (ndel && !del) || (nres && !res)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    token *n = token_copy(src.t, src->kind);
    if (!n) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { n };
    const sid_buf *dis_ptr = (const sid_buf *)dis_buf.data();
    const size_t dis_n = dis_buf.size() / sizeof(sid_buf);
    const sid_buf *res_ptr = (const sid_buf *)res_buf.data();
    const size_t res_n = res_buf.size() / sizeof(sid_buf);
    const DWORD *del_ptr = (const DWORD *)del_buf.data();
    const size_t del_n = del_buf.size() / sizeof(DWORD);
    const bool was_plain = !n->filtered || n->lua;
    if ((flags & ~2u /* SANDBOX_INERT: sweep434 */) || ndis || ndel || nres) n->filtered = true;   /* (sweep168, refused.token.restricted.no_SID: nothing done, no restrictions) */
    for (size_t i = 0; i < res_n; i++) if (!sid_valid(res_ptr[i].b)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    std::vector<sid_buf> res_sids;
    if (res_n) {
        if (res_n > (size_t)INT_MAX || !tt::try_vec_grow(res_sids, res_n)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return FALSE;
        }
        res_sids.assign(res_ptr, res_ptr + res_n);
    }
    if (!token_restrict(n, flags, res_sids)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    const bool other_res = (flags & (1u | 8u)) || ndis || ndel || nres;
    if (other_res) n->lua = false;
    if (flags & 4u /* LUA_TOKEN */) token_apply_lua(n, !other_res && was_plain);
    /* SidsToDisable: those of the user and its groups become deny-only (unknown SIDs are ignored) */
    for (size_t i = 0; i < dis_n; i++) {
        if (!sid_valid(dis_ptr[i].b)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        token_deny_sid(n, dis_ptr[i].b);
    }
    /* PrivilegesToDelete, or all but SeChangeNotifyPrivilege (DISABLE_MAX_PRIVILEGE) */
    auto drop = [&](DWORD luid) { int k = priv_index(n, luid); if (k >= 0) { memmove(&n->p[k], &n->p[k + 1], sizeof n->p[0] * (n->nprivs - k - 1)); n->nprivs--; } };
    if (flags & 1 /* DISABLE_MAX_PRIVILEGE */) { for (int k = n->nprivs; k-- > 0; ) if (n->p[k].luid != 23) drop(n->p[k].luid); }
    else for (size_t i = 0; i < del_n; i++) drop(del_ptr[i]);
    /* Inherit source handle's access rights (H41-SCB-01: never escalate TOKEN_DUPLICATE-only handles to TOKEN_ALL_ACCESS). */
    DWORD have = src.granted;
    DWORD out_acc = have ? (have == 0x80000000u ? 0u : (have & 0x01FFFFFFu)) : 0xF01FFu;
    HANDLE h_out = token_handle(n, out_acc);
    if (!h_out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    if (!tt_poke(out, h_out)) {
        close_new_custom_handle(h_out, 'K', n);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    return TRUE;
}
/* Unrestricted elevated High-IL admin, SYSTEM service, or (when allow_tcb) enabled SeTcbPrivilege.
 * Blocks UAC/Medium-IL, Low-IL, Untrusted, Restricted, AppContainer, LocalService, NetworkService,
 * Anonymous, and Identification-level impersonation callers (H42-SEC-04 / H43-SNI-02). */
static bool caller_is_privileged_admin(bool allow_tcb)
{
    bool is_sys_svc = tt_caller_is_system_service();
    TokRef cur((HANDLE)(LONG_PTR)-6);
    if (!cur) return false;
    tt::SysvScopedLock l(cur->lock);
    if (cur->kind & IMP_ANONYMOUS) return false;
    if (token_type_imp(cur.t) && (cur->kind & 0xFFu) < 2u /* SecurityImpersonation */) return false;
    if (cur->appcontainer || cur->nrestrict || cur->write_restricted || cur->deny_only || cur->filtered)
        return false;
    if (token_il(cur.t) < 12288u /* SECURITY_MANDATORY_HIGH_RID */) return false;
    if (is_sys_svc) return true;
    if (allow_tcb) {
        int pi = priv_index(cur.t, 7 /* SeTcbPrivilege */);
        if (pi >= 0 && (cur->p[pi].attrs & 2u /* SE_PRIVILEGE_ENABLED */)) return true;
    }
    return cur->elevated && (cur->acct == TOK_ACCT_SYSTEM || cur->acct == TOK_ACCT_USER);
}
static bool ascii_ieq_u16(std::u16string_view w, const char *a)
{
    if (!a) return false;
    size_t i = 0;
    for (; i < w.size() && a[i]; i++) {
        if (w[i] >= 0x80) return false;
        if (tolower((unsigned char)w[i]) != tolower((unsigned char)a[i])) return false;
    }
    return i == w.size() && a[i] == 0;
}
namespace tt_sec {
BOOL logon_user_u16(const std::u16string &user_in, bool has_dom, const std::u16string &dom_in,
                    bool has_pw, const std::u16string &pw_in, DWORD type, DWORD prov,
                    HANDLE *tok_out, bool allow_null_tok)
{
    (void)has_pw; (void)pw_in;
    if (user_in.empty()) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Valid LOGON32_LOGON_* types: INTERACTIVE(2), NETWORK(3), BATCH(4), SERVICE(5),
     * UNLOCK(7), NETWORK_CLEARTEXT(8), NEW_CREDENTIALS(9) */
    if (type < 2 || type == 6 || type > 9) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    /* Valid LOGON32_PROVIDER_* values: DEFAULT(0), WINNT35(1), WINNT40(2), WINNT50(3), VIRTUAL(4) */
    if (prov > 4) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (prov == 4 /* LOGON32_PROVIDER_VIRTUAL */) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return FALSE;
    }

    std::u16string_view uname = user_in;
    std::u16string_view dname = has_dom ? std::u16string_view(dom_in) : std::u16string_view();
    bool from_upn = false;

    /* Support DOMAIN\user and user@domain when domain is omitted */
    if (dname.empty()) {
        size_t bs = uname.find(u'\\');
        if (bs != std::u16string_view::npos) {
            dname = uname.substr(0, bs);
            uname = uname.substr(bs + 1);
        } else {
            size_t at = uname.find(u'@');
            if (at != std::u16string_view::npos) {
                from_upn = true;
                dname = uname.substr(at + 1);
                uname = uname.substr(0, at);
            }
        }
    }

    /* Built-in NT AUTHORITY service accounts (Win11 10.0.26100): require explicit NT AUTHORITY domain
     * (no UPN/@, no "."/NULL), exact name System/LocalService/NetworkService, LOGON32_LOGON_SERVICE(5)
     * or NEW_CREDENTIALS(9), and provider DEFAULT(0) or WINNT50(3); password is ignored. */
    uint8_t svc_acct = TOK_ACCT_USER;
    if (!from_upn && ascii_ieq_u16(dname, "NT AUTHORITY")) {
        if (ascii_ieq_u16(uname, "System")) svc_acct = TOK_ACCT_SYSTEM;
        else if (ascii_ieq_u16(uname, "LocalService")) svc_acct = TOK_ACCT_LOCAL_SERVICE;
        else if (ascii_ieq_u16(uname, "NetworkService")) svc_acct = TOK_ACCT_NETWORK_SERVICE;
    }

    bool dom_ok = false, user_ok = false;
    if (svc_acct != TOK_ACCT_USER) {
        if ((type == 5 /* SERVICE */ || type == 9 /* NEW_CREDENTIALS */) &&
            (prov == 0 /* DEFAULT */ || prov == 3 /* WINNT50 */)) {
            dom_ok = user_ok = true;
        }
    } else {
        const char *cur_user = tt_user_name();
        std::string comp = tt_fp::host_computer_name();
        dom_ok = dname.empty() || dname == u"." || ascii_ieq_u16(dname, comp.c_str()) || ascii_ieq_u16(dname, "localhost");
        if (!dom_ok) {
            auto get_comp = (BOOL (WINAPI *)(WCHAR *, DWORD *))TT_CACHED_FN("kernel32", "GetComputerNameW");
            WCHAR *cbuf = (WCHAR *)tt_heap_alloc(64 * sizeof(WCHAR) + sizeof(DWORD), true);
            if (cbuf) {
                DWORD *clen = (DWORD *)(cbuf + 64);
                *clen = 64;
                if (get_comp && get_comp(cbuf, clen) && *clen == dname.size()) {
                    bool eq = true;
                    for (DWORD i = 0; i < *clen; i++) {
                        if (tt_upcase16(cbuf[i]) != tt_upcase16(dname[i])) { eq = false; break; }
                    }
                    if (eq) dom_ok = true;
                }
                tt_heap_free(cbuf);
            }
        }
        user_ok = !uname.empty() && ascii_ieq_u16(uname, cur_user);
    }

    if (!dom_ok || !user_ok) {
        tt_set_last_error(1326 /* ERROR_LOGON_FAILURE */);
        return FALSE;
    }
    if (svc_acct != TOK_ACCT_USER && !caller_is_privileged_admin(true)) {
        tt_set_last_error(ERROR_PRIVILEGE_NOT_HELD);
        return FALSE;
    }
    if (!tok_out) {
        if (allow_null_tok) { tt_set_last_error(0); return TRUE; }
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    /* LOGON32_LOGON_NETWORK(3) yields an impersonation token; other logon types yield a primary token */
    DWORD kind = (type == 3) ? imp_kind(2 /* SecurityImpersonation */) : KIND_PRIMARY;
    token *t = nullptr;
    if (svc_acct != TOK_ACCT_USER) {
        t = token_new(kind);
        if (t) {
            struct priv_pair { DWORD luid, attrs; };
            static const priv_pair kSysPrivs[] = {
                { 3, 0 }, { 4, 3 }, { 5, 0 }, { 7, 3 }, { 8, 0 }, { 9, 0 }, { 10, 0 }, { 11, 3 },
                { 12, 0 }, { 13, 3 }, { 14, 3 }, { 15, 3 }, { 16, 3 }, { 17, 0 }, { 18, 0 }, { 19, 0 },
                { 20, 3 }, { 21, 3 }, { 22, 0 }, { 23, 3 }, { 25, 0 }, { 28, 0 }, { 29, 3 }, { 30, 3 },
                { 33, 3 }, { 34, 3 }, { 35, 3 }, { 36, 3 },
            };
            static const priv_pair kLocalSvcPrivs[] = {
                { 3, 0 }, { 5, 0 }, { 12, 0 }, { 19, 0 }, { 21, 0 }, { 23, 3 },
                { 25, 0 }, { 29, 3 }, { 30, 3 }, { 33, 0 }, { 34, 0 },
            };
            static const priv_pair kNetSvcPrivs[] = {
                { 3, 0 }, { 5, 0 }, { 19, 0 }, { 21, 0 }, { 23, 3 },
                { 25, 0 }, { 29, 3 }, { 30, 3 }, { 33, 0 }, { 34, 0 },
            };
            t->acct = svc_acct;
            t->src_advapi = true;
            t->elevated = (svc_acct == TOK_ACCT_SYSTEM);
            t->owner_admins = false;
            t->group = token_user_sid(t);
            t->il = 16384;   /* SECURITY_MANDATORY_SYSTEM_RID */
            t->other_session = (tt_session_id() != 0);
            const auto *pl = svc_acct == TOK_ACCT_SYSTEM ? kSysPrivs
                           : svc_acct == TOK_ACCT_LOCAL_SERVICE ? kLocalSvcPrivs : kNetSvcPrivs;
            int np = svc_acct == TOK_ACCT_SYSTEM ? (int)(sizeof kSysPrivs / sizeof kSysPrivs[0])
                   : svc_acct == TOK_ACCT_LOCAL_SERVICE ? (int)(sizeof kLocalSvcPrivs / sizeof kLocalSvcPrivs[0])
                   : (int)(sizeof kNetSvcPrivs / sizeof kNetSvcPrivs[0]);
            t->nprivs = np;
            for (int i = 0; i < np; i++) { t->p[i].luid = pl[i].luid; t->p[i].attrs = pl[i].attrs; }
        }
    } else {
        t = token_copy(process_token(), kind);
        if (t) { t->src_advapi = true; token_of_user(t); }
    }
    if (!t) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    HANDLE h = token_handle(t, 0xF01FF /* TOKEN_ALL_ACCESS */);
    if (!h) {
        token_unref(t);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_poke(tok_out, h)) {
        close_new_custom_handle(h, 'K', t);
        token_unref(t);
        tt_set_last_error(998 /* ERROR_NOACCESS */);
        return FALSE;
    }
    token_unref(t);
    tt_set_last_error(0);
    return TRUE;
}
} // namespace tt_sec

static WINAPI BOOL tt_LogonUserW(const WCHAR *user, const WCHAR *dom, const WCHAR *pw, DWORD type, DWORD prov, HANDLE *tok)
{
    if (tok) {
        if (!tt_poke(tok, (HANDLE)NULL)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    size_t ulen = 0, dlen = 0, plen = 0;
    if (!user || !tt_peek_len(user, &ulen) || ulen == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dom && !tt_peek_len(dom, &dlen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pw && !tt_peek_len(pw, &plen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string uname, dname, pname;
    if (!tt::try_str_reset_resize(uname, ulen) ||
        (dom && dlen && !tt::try_str_reset_resize(dname, dlen)) ||
        (pw && plen && !tt::try_str_reset_resize(pname, plen))) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return FALSE;
    }
    if (!tt_peek_copy(uname.data(), user, ulen * sizeof(WCHAR)) ||
        (dom && dlen && !tt_peek_copy(dname.data(), dom, dlen * sizeof(WCHAR))) ||
        (pw && plen && !tt_peek_copy(pname.data(), pw, plen * sizeof(WCHAR)))) {
        if (!pname.empty()) explicit_bzero(pname.data(), pname.size() * sizeof(char16_t));
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    BOOL ok = logon_user_u16(uname, dom != nullptr, dname, pw != nullptr, pname, type, prov, tok, false);
    if (!pname.empty()) explicit_bzero(pname.data(), pname.size() * sizeof(char16_t));
    return ok;
}
static bool logon_acp_to_u16(const char *s, size_t n, std::u16string &out, DWORD *err)
{
    out.clear();
    if (!s || n == 0) return true;
    if (n > (size_t)INT_MAX) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    tt::TryBuf snap;
    if (!snap.resize(n)) { *err = ERROR_NOT_ENOUGH_MEMORY; return false; }
    if (!tt_peek_copy(snap.data(), s, n)) {
        explicit_bzero(snap.data(), n);
        *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    int need = tt_acp_to_utf16(snap.data(), (int)n, nullptr, 0);
    if (need < 0) {
        explicit_bzero(snap.data(), n);
        *err = ERROR_INVALID_PARAMETER;
        return false;
    }
    if (!tt::try_str_reset_resize(out, (size_t)need)) {
        explicit_bzero(snap.data(), n);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return false;
    }
    if (need > 0) tt_acp_to_utf16(snap.data(), (int)n, (WCHAR *)out.data(), need);
    explicit_bzero(snap.data(), n);
    return true;
}
static WINAPI BOOL tt_LogonUserA(const char *user, const char *dom, const char *pw, DWORD type, DWORD prov, HANDLE *tok)
{
    if (tok) {
        if (!tt_poke(tok, (HANDLE)NULL)) {
            tt_set_last_error(ERROR_INVALID_PARAMETER);
            return FALSE;
        }
    }

    size_t ulen = 0, dlen = 0, plen = 0;
    if (!user || !tt_peek_len(user, &ulen) || ulen == 0) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (dom && !tt_peek_len(dom, &dlen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }
    if (pw && !tt_peek_len(pw, &plen)) {
        tt_set_last_error(ERROR_INVALID_PARAMETER);
        return FALSE;
    }

    std::u16string wu, wd, wp;
    DWORD conv_err = ERROR_INVALID_PARAMETER;
    if (!logon_acp_to_u16(user, ulen, wu, &conv_err) ||
        (dom && !logon_acp_to_u16(dom, dlen, wd, &conv_err)) ||
        (pw && !logon_acp_to_u16(pw, plen, wp, &conv_err))) {
        if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(char16_t));
        tt_set_last_error(conv_err);
        return FALSE;
    }

    BOOL ok = logon_user_u16(wu, dom != nullptr, wd, pw != nullptr, wp, type, prov, tok, false);
    if (!wp.empty()) explicit_bzero(wp.data(), wp.size() * sizeof(char16_t));
    return ok;
}
/* ------------------------------------------------------------------ tokens across CreateProcess */

/* A token travels to a child as a blob in its spawn page (spawn.cpp): the primary token of CreateProcessAsUser
 * (Chromium's sandbox starts its renderer and GPU process with a restricted one), a restricted creator's own
 * token (a child inherits its creator's primary token), and the impersonation token SetThreadToken puts on a
 * suspended child's primary thread before it starts. Every token is the user's: what travels is what can
 * differ (type, privileges, deny-only groups, restricting SIDs, integrity, owner, group, default DACL). */
namespace tt_sec {
struct tok_blob {
    uint32_t magic, size, kind, flags, deny_only, nprivs, nrestrict, dacl_len;
    int32_t il;
    sid_buf group;
    uint32_t id_lo, mod_lo, sd_len;
    int32_t id_hi, mod_hi;
};
constexpr uint32_t TOK_BLOB_MAGIC = 0x324B5454;   /* "TTK2" (TB_SESSION1 absolute session flag) */
static_assert(sizeof(tok_blob) == 124 && offsetof(tok_blob, il) == 32 && offsetof(tok_blob, group) == 36 &&
              offsetof(tok_blob, id_lo) == 104 && offsetof(tok_blob, sd_len) == 112 &&
              offsetof(tok_blob, id_hi) == 116 && offsetof(tok_blob, mod_hi) == 120, "one layout for 32- and 64-bit processes (the spawn page)");
enum { TB_ELEVATED = 1, TB_FILTERED = 2, TB_OWNER_ADMINS = 4, TB_DACL = 8, TB_SESSION1 = 16, TB_LABEL_EXPLICIT = 32, TB_SRC_ADVAPI = 64, TB_WRITE_RESTRICTED = 128, TB_LUA = 1024, TB_APPCONTAINER = 2048, TB_ACCT_SHIFT = 8, TB_ACCT_MASK = 0x300 };
static uint32_t token_blob_sd(token *t, const std::vector<BYTE> *sd, uint8_t *buf, uint32_t cap)
{
    tt::SysvScopedLock l(t->lock);
    uint32_t dl = t->dacl ? (uint32_t)t->dacl->size() : 0;
    uint32_t sl = sd ? (uint32_t)sd->size() : 0;
    uint64_t ncaps64 = t->appcontainer ? (uint64_t)t->caps.size() : 0u;
    if (ncaps64 > UINT32_MAX) return 0;
    uint32_t ncaps = (uint32_t)ncaps64;
    uint64_t ac_extra = t->appcontainer ? ((uint64_t)sizeof(sid_buf) + 4u + ncaps64 * ((uint64_t)sizeof(sid_buf) + 4u)) : 0u;
    uint64_t size64 = (uint64_t)sizeof(tok_blob) + (uint64_t)t->nprivs * 8u + (uint64_t)t->nrestrict * (uint64_t)sizeof(sid_buf) + ac_extra + dl + sl;
    if (size64 > UINT32_MAX) return 0;
    uint32_t size = (uint32_t)size64;
    if (!buf || cap < size) return size;
    tok_blob b = {};
    b.magic = TOK_BLOB_MAGIC; b.size = size; b.kind = t->kind; b.deny_only = t->deny_only;
    b.flags = (t->elevated ? TB_ELEVATED : 0) | (t->filtered ? TB_FILTERED : 0) |
              (t->owner_admins ? TB_OWNER_ADMINS : 0) | (t->dacl ? TB_DACL : 0) |
              (token_session(t) != 0 ? TB_SESSION1 : 0) | (t->label_explicit ? TB_LABEL_EXPLICIT : 0) |
              (t->src_advapi ? TB_SRC_ADVAPI : 0) | (t->write_restricted ? TB_WRITE_RESTRICTED : 0) |
              (t->lua ? TB_LUA : 0) | (t->appcontainer ? TB_APPCONTAINER : 0) | (((uint32_t)t->acct << TB_ACCT_SHIFT) & TB_ACCT_MASK);
    b.nprivs = (uint32_t)t->nprivs; b.nrestrict = (uint32_t)t->nrestrict; b.dacl_len = dl; b.il = t->il; b.group = t->group;
    b.id_lo = t->id.lo; b.id_hi = t->id.hi; b.mod_lo = t->modified.lo; b.mod_hi = t->modified.hi; b.sd_len = sl;
    uint8_t *p = buf;
    memcpy(p, &b, sizeof b); p += sizeof b;
    for (int i = 0; i < t->nprivs; i++) { memcpy(p, &t->p[i].luid, 4); memcpy(p + 4, &t->p[i].attrs, 4); p += 8; }
    for (int i = 0; i < t->nrestrict; i++) { memcpy(p, &t->restrict_sids[i], sizeof(sid_buf)); p += sizeof(sid_buf); }
    if (t->appcontainer) {
        memcpy(p, &t->pkg_sid, sizeof(sid_buf)); p += sizeof(sid_buf);
        memcpy(p, &ncaps, 4); p += 4;
        for (uint32_t i = 0; i < ncaps; i++) {
            memcpy(p, &t->caps[i].sid, sizeof(sid_buf)); p += sizeof(sid_buf);
            uint32_t attrs = t->caps[i].attrs;
            memcpy(p, &attrs, 4); p += 4;
        }
    }
    if (dl) { memcpy(p, t->dacl->data(), dl); p += dl; }
    if (sl) memcpy(p, sd->data(), sl);
    return size;
}
uint32_t token_blob(token *t, uint8_t *buf, uint32_t cap) { return token_blob_sd(t, nullptr, buf, cap); }
/* the blob's state into t (false: not a valid blob; t unchanged) */
bool token_unblob(token *t, const uint8_t *buf, uint32_t size)
{
    tok_blob b;
    if (!buf || size < sizeof b) return false;
    memcpy(&b, buf, sizeof b);
    if (b.magic != TOK_BLOB_MAGIC || b.size != size || b.nprivs > (uint32_t)MAX_PRIVS) return false;
    uint64_t base_off = (uint64_t)sizeof b + (uint64_t)b.nprivs * 8 + (uint64_t)b.nrestrict * sizeof(sid_buf);
    if (base_off > size) return false;
    uint32_t ncaps = 0;
    sid_buf pkg = {};
    uint64_t ac_extra = 0;
    if (b.flags & TB_APPCONTAINER) {
        if (size - base_off < sizeof(sid_buf) + 4u) return false;
        memcpy(&pkg, buf + base_off, sizeof(sid_buf));
        memcpy(&ncaps, buf + base_off + sizeof(sid_buf), 4);
        if (!sid_valid(pkg.b)) return false;
        ac_extra = (uint64_t)sizeof(sid_buf) + 4u + (uint64_t)ncaps * (sizeof(sid_buf) + 4u);
        if (ac_extra > size - base_off) return false;
    }
    if (base_off + ac_extra + (uint64_t)b.dacl_len + (uint64_t)b.sd_len != size) return false;
    const uint8_t *p = buf + sizeof b;
    std::vector<sid_buf> restrict_tmp;
    if (b.nrestrict) {
        size_t rbytes = 0;
        if (!tt::checked_mul((size_t)b.nrestrict, sizeof(sid_buf), &rbytes) || !tt::try_alloc_probe(rbytes)) return false;
        restrict_tmp.resize(b.nrestrict);
        const uint8_t *rp = buf + sizeof b + (size_t)b.nprivs * 8u;
        for (uint32_t i = 0; i < b.nrestrict; i++) { memcpy(&restrict_tmp[i], rp, sizeof(sid_buf)); rp += sizeof(sid_buf); }
    }
    std::vector<group_def> caps_tmp;
    if (b.flags & TB_APPCONTAINER) {
        const uint8_t *cp = buf + base_off + sizeof(sid_buf) + 4u;
        size_t cbytes = 0;
        if (!tt::checked_mul((size_t)ncaps, sizeof(group_def), &cbytes) || (ncaps && !tt::try_alloc_probe(cbytes))) return false;
        caps_tmp.resize(ncaps);
        for (uint32_t i = 0; i < ncaps; i++) {
            memcpy(&caps_tmp[i].sid, cp, sizeof(sid_buf)); cp += sizeof(sid_buf);
            if (!sid_valid(caps_tmp[i].sid.b)) return false;
            uint32_t attrs = 0; memcpy(&attrs, cp, 4); cp += 4;
            caps_tmp[i].attrs = attrs;
        }
    }
    std::vector<BYTE> *nd = nullptr;
    if (b.flags & TB_DACL) {
        if (b.dacl_len && !tt::try_alloc_probe(b.dacl_len)) return false;
        const uint8_t *dp = buf + base_off + ac_extra;
        nd = new (std::nothrow) std::vector<BYTE>(dp, dp + b.dacl_len);
        if (!nd) return false;
    }
    tt::SysvScopedLock l(t->lock);
    t->nprivs = (int)b.nprivs;
    for (int i = 0; i < t->nprivs; i++) { memcpy(&t->p[i].luid, p, 4); memcpy(&t->p[i].attrs, p + 4, 4); p += 8; }
    t->restrict_sids = std::move(restrict_tmp);
    t->nrestrict = (int)b.nrestrict;
    t->appcontainer = (b.flags & TB_APPCONTAINER) != 0;
    t->pkg_sid = t->appcontainer ? pkg : sid_buf{};
    t->caps = std::move(caps_tmp);
    t->deny_only = b.deny_only; t->il = b.il; t->group = b.group;
    t->elevated = (b.flags & TB_ELEVATED) != 0; t->filtered = (b.flags & TB_FILTERED) != 0;
    t->owner_admins = (b.flags & TB_OWNER_ADMINS) != 0;
    t->other_session = (((b.flags & TB_SESSION1) != 0) != (tt_session_id() != 0)); t->label_explicit = (b.flags & TB_LABEL_EXPLICIT) != 0;
    t->src_advapi = (b.flags & TB_SRC_ADVAPI) != 0; t->write_restricted = (b.flags & TB_WRITE_RESTRICTED) != 0;
    t->lua = (b.flags & TB_LUA) != 0;
    t->acct = (uint8_t)((b.flags & TB_ACCT_MASK) >> TB_ACCT_SHIFT);
    if (t->acct > TOK_ACCT_NETWORK_SERVICE) t->acct = TOK_ACCT_USER;
    if (b.id_lo || b.id_hi) t->id = { b.id_lo, b.id_hi };
    if (b.mod_lo || b.mod_hi) t->modified = { b.mod_lo, b.mod_hi };
    delete t->dacl; t->dacl = nd;
    return true;
}
/* a token that differs from the default one a child would get: restricted, relabelled, missing removed privileges,
 * or a session-0 service that disabled SeDebugPrivilege (TKS-3) */
bool token_restricted(token *t)
{
    tt::SysvScopedLock l(t->lock);
    int k = tt_session0 ? priv_index(t, 20 /* SeDebugPrivilege */) : -1;
    bool s0_dbg_off = tt_session0 && (k < 0 || !(t->p[k].attrs & 2u /* SE_PRIVILEGE_ENABLED */));
    return t->filtered || t->appcontainer || t->il >= 0 || t->nprivs < (t->elevated ? ADMIN_PRIVS : STANDARD_PRIVS) || s0_dbg_off;
}
bool token_needs_blob(token *t)
{
    if (token_restricted(t)) return true;
    tt::SysvScopedLock l(t->lock);
    return t->modified_state || t->dacl != nullptr || t->acct != TOK_ACCT_USER ||
           t->other_session || t->src_advapi || t->deny_only != 0 || t->owner_admins != t->elevated;
}
} // namespace

int tt_token_export_fd(void *tok_ptr, uint32_t *size_out, tt_object *obj = nullptr);
static __thread token *spawn_token;   /* CreateProcessAsUser's primary token, around its CreateProcessW */
/* what stands in for our token without one: PROC_THREAD_ATTRIBUTE_PARENT_PROCESS's ("Attributes inherited from the specified
 * process include ... the process token", UpdateProcThreadAttribute page) */
static __thread token *spawn_parent;
__thread bool tt_spawn_session1;   /* the next child is a task's of the user's session (taskschd_engine.cpp) */
bool tt_spawn_token_is_impersonation(void) { return spawn_token && token_type_imp(spawn_token); }
uint32_t tt_spawn_token_blob(uint8_t *buf, uint32_t cap)
{
    if (spawn_token) return token_blob(spawn_token, buf, cap);
    if (tt_spawn_elevate || tt_spawn_deelevate) return 0;   /* runas, Explorer: the default token of that elevation */
    token *t = spawn_parent ? spawn_parent : process_token();
    /* a user's program as the parent of a service's child: its token, not LocalSystem's */
    return token_needs_blob(t) || (spawn_parent && tt_session0) ? token_blob(t, buf, cap) : 0;
}
/* the elevation of a child that gets no blob */
bool tt_spawn_elevated(void) { return tt_spawn_elevate || (!tt_spawn_deelevate && (spawn_parent ? spawn_parent->elevated : tt_elevated)); }
/* CreateProcess with process pid as the parent, no token given: its token until tt_spawn_parent_leave (Win11 26100, question
 * 133: a service's child with explorer.exe as the parent is the user's, in session 0 all the same). One that has ended or does
 * not answer gives none: ours, as without the attribute */
void tt_spawn_parent_enter(DWORD pid)
{
    extern tt_object *tt_hbroker_process_token(pid_t pid, bool query_only);
    if (spawn_token) return;
    if (tt_object *o = tt_hbroker_process_token((pid_t)pid, false)) {
        if (o->type == TT_OBJ_CUSTOM && o->u.custom.kind == 'K' && o->u.custom.data) {
            spawn_parent = (token *)o->u.custom.data;
            token_ref(spawn_parent);
        }
        tt_object_release(o);
    }
}
void tt_spawn_parent_leave(void)
{
    token_unref(spawn_parent);
    spawn_parent = nullptr;
}
int tt_process_token_fd(void) { uint32_t n; return tt_token_export_fd(process_token(), &n); }   /* our token for such a caller (hbroker.cpp) */
/* a child in session 0: by spawn_token's session when a primary token is supplied, else the caller's session unless tt_spawn_session1 */
bool tt_spawn_session0(void)
{
    if (tt_spawn_session1) return false;
    if (spawn_token) {
        tt::SysvScopedLock l(spawn_token->lock);
        return token_session(spawn_token) == 0;
    }
    return tt_session0;
}
/* the elevation a token blob gives its process: 1, 0, -1 (not a blob) */
int tt_token_blob_elevated(const uint8_t *blob, uint32_t size)
{
    tok_blob b;
    if (!blob || size < sizeof b) return -1;
    memcpy(&b, blob, sizeof b);
    return b.magic != TOK_BLOB_MAGIC ? -1 : (b.flags & TB_ELEVATED) ? 1 : 0;
}
/* the integrity RID a token blob gives its process (0: not a blob) */
DWORD tt_token_blob_il(const uint8_t *blob, uint32_t size)
{
    tok_blob b;
    if (!blob || size < sizeof b) return 0;
    memcpy(&b, blob, sizeof b);
    if (b.magic != TOK_BLOB_MAGIC) return 0;
    uint8_t acct = (uint8_t)((b.flags & TB_ACCT_MASK) >> TB_ACCT_SHIFT);
    if (acct > TOK_ACCT_NETWORK_SERVICE) acct = TOK_ACCT_USER;
    return b.il >= 0 ? (DWORD)b.il : acct != TOK_ACCT_USER ? 16384u : (b.flags & TB_ELEVATED) ? 12288u : 8192u;
}
/* the integrity RID of the caller's effective token (the thread's when it impersonates) */
DWORD tt_caller_il(void)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return 8192;
    tt::SysvScopedLock l(t->lock);
    if ((t->kind & IMP_ANONYMOUS) || (token_type_imp(t.t) && (t->kind & 0xFFu) < 2u)) return 0;
    return token_effective_il_locked(t.t);
}
/* the child: its primary token, or (impersonation) its primary thread's token before the program starts */
void tt_token_adopt(const uint8_t *blob, uint32_t size, bool impersonation)
{
    if (!impersonation) {
        token *t = process_token();
        if (!token_unblob(t, blob, size)) { TT_TRACE("spawn: the creator's token blob is not valid: the default token\n"); return; }
        tt::SysvScopedLock l(t->lock);
        t->kind = KIND_PRIMARY;
        t->modified_state = true;
        t->other_session = false;   /* the process is in its session (tt_spawn_session0; bug: a CreateProcessAsUser child's token said 0) */
        /* the process's elevation is its token's (review 145 F2: an elevated service's CreateProcessAsUser with the
         * user's filtered token gave a child whose token said "not elevated" while IsUserAnAdmin, CreateService and
         * its own children went by the creator's elevation) */
        tt_elevated = t->elevated;
        if (t->nrestrict || t->deny_only || t->appcontainer || token_il(t) < 12288) tt_sec_limited = true;
        return;
    }
    token *t = token_new(imp_kind(2));
    if (!t) return;
    if (!token_unblob(t, blob, size)) { TT_TRACE("spawn: the impersonation token blob is not valid\n"); token_unref(t); return; }
    tok_blob hdr;
    memcpy(&hdr, blob, sizeof hdr);
    if ((hdr.kind >> 8 & 0xFF) == 2) t->kind = (hdr.kind & 0x10000u /* IMP_ANONYMOUS */) | imp_kind((int)(hdr.kind & 0xFF));   /* its impersonation level */
    set_thread_token(tt_current(), t);
}
void tt_token_release(void *t) { token_unref((token *)t); }
/* cross-process token handle export/import (spawn.cpp tt_object_export / tt_object_import):
 * serializes the token blob + optional object SD into an anonymous memfd so both hbroker
 * (DuplicateHandle) and CreateProcess handle inheritance carry the full token state cleanly */
int tt_token_export_fd(void *tok_ptr, uint32_t *size_out, tt_object *obj)
{
    if (!tok_ptr || !size_out) return -1;
    token *t = (token *)tok_ptr;
    extern bool tt_object_sd_get_raw(tt_object *o, std::vector<BYTE> *out);
    std::vector<BYTE> sd_raw;
    bool have_sd = obj && tt_object_sd_get_raw(obj, &sd_raw);
    std::vector<uint8_t> buf;
    uint32_t n = 0;
    for (int tries = 0; tries < 8; tries++) {
        n = token_blob_sd(t, have_sd ? &sd_raw : nullptr, NULL, 0);
        if (!n) return -1;
        if (n > buf.capacity() && !tt::try_alloc_probe(n)) return -2;
        buf.resize(n);
        if (token_blob_sd(t, have_sd ? &sd_raw : nullptr, buf.data(), n) == n) break;
        if (tries == 7) return -1;
    }
    int fd = memfd_create("titania-tok", MFD_CLOEXEC);
    if (fd < 0) return (errno == EMFILE || errno == ENFILE || errno == ENOMEM) ? -2 : -1;
    if (!tt_write_all_fd(fd, buf.data(), n)) {
        int e = errno;
        close(fd);
        return (e == ENOMEM || e == ENOSPC) ? -2 : -1;
    }
    *size_out = n;
    return fd;
}
tt_object *tt_token_import_fd(int fd, uint32_t size)
{
    if (fd < 0) return NULL;
    if (size < sizeof(tok_blob) || !tt::try_alloc_probe(size)) { close(fd); return NULL; }
    std::vector<uint8_t> buf(size);
    bool ok = tt_pread_all(fd, buf.data(), size, 0);
    close(fd);
    if (!ok) return NULL;
    tok_blob hdr;
    memcpy(&hdr, buf.data(), sizeof hdr);
    if (hdr.magic != TOK_BLOB_MAGIC || hdr.size != size) return NULL;
    token *t = token_new(hdr.kind ? hdr.kind : KIND_PRIMARY);
    if (!t) return NULL;
    if (!token_unblob(t, buf.data(), size)) { token_unref(t); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) { token_unref(t); return NULL; }
    o->u.custom.kind = 'K';
    o->u.custom.destroy = tt_token_release;
    o->u.custom.data = t;
    if (hdr.sd_len >= 20 && hdr.sd_len <= size - sizeof(tok_blob)) {
        extern void tt_object_sd_set_raw(tt_object *o, const BYTE *data, size_t len);
        tt_object_sd_set_raw(o, buf.data() + (size - hdr.sd_len), hdr.sd_len);
    }
    return o;
}

typedef BOOL (WINAPI *create_process_w_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
static BOOL create_process_w(const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    create_process_w_t cp = (create_process_w_t)TT_CACHED_FN("kernel32", "CreateProcessW");
    if (!cp) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return FALSE; }
    return cp(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
}
/* the child starts with tok (NULL: the caller's token, as CreateProcessW): a primary token, opened with
 * TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY; the child gets a copy */
static BOOL create_process_token(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    if (!tok) return create_process_w(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
    LONG_PTR tv = (LONG_PTR)tok;
    if (tv == -4 || tv == -5 || tv == -6) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    TokRef t(tok, 0x8 | 0x1 /* TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY */);
    if (t.fail()) return FALSE;
    if (tt_debug) {   /* (tests/webview2_sandbox.sh: the browser started its renderers this way) */
        bool restricted = token_restricted(t.t);
        DWORD il = token_effective_il(t.t);
        TT_TRACE("CreateProcessAsUser: %s token, integrity 0x%x: %s\n", restricted ? "a restricted" : "an unrestricted", (unsigned)il, cmd ? tt::U8(cmd).c_str() : "");
    }
    token *held = t.t;
    t.t = nullptr;
    tt::UnwindUndo tok_undo(held, [](void *p) { token_unref((token *)p); });
    tt::UnwindUndo sp_undo([]() -> void * { return spawn_token; }, [](void *p) { spawn_token = (token *)p; });
    token *saved = spawn_token;
    spawn_token = held;
    BOOL r = create_process_w(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
    sp_undo.back();
    spawn_token = saved;
    sp_undo.end();
    tok_undo.end();
    token_unref(held);
    return r;
}
/* Scoped primary token override for NtCreateUserProcess (PS_ATTRIBUTE_TOKEN): validates tok (requiring
 * TOKEN_ASSIGN_PRIMARY, as native NtCreateUserProcess does) and installs it as spawn_token without modifying
 * LastError. Returns 0 on success or an NTSTATUS on error. */
NTSTATUS tt_spawn_token_enter(HANDLE tok, void **saved, void **held)
{
    *saved = nullptr; *held = nullptr;
    if (!tok) return (NTSTATUS)0xC0000008u; /* STATUS_INVALID_HANDLE */
    TokRef t(tok, 0x1 /* TOKEN_ASSIGN_PRIMARY */);
    if (!t) return token_err_to_nt(tok, t.err);
    if (token_type_imp(t.t)) return (NTSTATUS)0xC00000A8u; /* STATUS_BAD_TOKEN_TYPE */
    *saved = spawn_token;
    *held = t.t;
    token_ref(t.t);
    spawn_token = t.t;
    return 0;
}
void tt_spawn_token_leave(void *saved, void *held)
{
    if (!held) return;
    spawn_token = (token *)saved;
    token_unref((token *)held);
}
void *tt_spawn_token_current(void) { return spawn_token; }
void tt_spawn_token_restore(void *saved) { spawn_token = (token *)saved; }
void tt_spawn_token_drop(void *held) { token_unref((token *)held); }

static WINAPI BOOL tt_CreateProcessAsUserW(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{ return create_process_token(tok, app, cmd, pa, ta, inh, flags, env, dir, si, pi); }
static WINAPI BOOL tt_CreateProcessAsUserA(HANDLE tok, const char *app, char *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const char *dir, void *si, void *pi)
{   /* STARTUPINFOA and the environment block as CreateProcessA (spawn.cpp) passes them */
    auto peek_acp = [](const char *p, std::string &a_out, std::u16string &w_out) -> bool {
        bool oom = false;
        if (!tt_peek_guest_astr(p, a_out, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_NOACCESS);
            return false;
        }
        if (!tt_acp_to_u16(a_out, w_out)) {
            tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
            return false;
        }
        return true;
    };
    std::string cmd_a, app_a, dir_a;
    std::u16string cmd_w, app_w, dir_w;
    if (cmd) {
        if (!peek_acp(cmd, cmd_a, cmd_w)) return FALSE;
        if (cmd_w.size() > 32766) {
            tt_set_last_error(cmd_a.size() < 0xFFFF ? ERROR_INVALID_PARAMETER : 206 /* ERROR_FILENAME_EXCED_RANGE */);
            return FALSE;
        }
    }
    if (app && !peek_acp(app, app_a, app_w)) return FALSE;
    if (dir && !peek_acp(dir, dir_a, dir_w)) return FALSE;
    return create_process_token(tok, app ? (const WCHAR *)app_w.c_str() : NULL,
                                cmd ? (WCHAR *)cmd_w.data() : NULL,
                                pa, ta, inh, flags, env,
                                dir ? (const WCHAR *)dir_w.c_str() : NULL, si, pi);
}
static WINAPI BOOL tt_CreateProcessWithTokenW(HANDLE tok, DWORD logon, const WCHAR *app, WCHAR *cmd, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    (void)logon;
    if (!tok) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }   /* (no caller's-token form here) */
    return create_process_token(tok, app, cmd, NULL, NULL, FALSE, flags, env, dir, si, pi);
}

/* ------------------------------------------------------------------ handles for LSA policies and event sources */

static void scm_destroy(void *p) { (void)p; }
static HANDLE scm_handle(int kind, intptr_t data = 0)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return NULL;   /* out of memory: as a full handle table */
    o->u.custom.kind = kind; o->u.custom.destroy = scm_destroy; o->u.custom.data = (void *)data;
    HANDLE h = tt_handle_alloc(o);
    if (!h) tt_object_release(o);   /* handle table full */
    return h;
}

/* ------------------------------------------------------------------ LSA policy */

struct LSA_UNICODE_STRING_ {
    WORD   Length;
    WORD   MaximumLength;
    WCHAR *Buffer;
};
static_assert(sizeof(LSA_UNICODE_STRING_) == (TT_64 ? 16 : 8), "LSA_UNICODE_STRING ABI size");

struct LSA_OBJECT_ATTRIBUTES_ {
    ULONG Length;
    void *RootDirectory;
    void *ObjectName;
    ULONG Attributes;
    void *SecurityDescriptor;
    void *SecurityQualityOfService;
};
static_assert(sizeof(LSA_OBJECT_ATTRIBUTES_) == (TT_64 ? 48 : 24), "LSA_OBJECT_ATTRIBUTES ABI size");

static constexpr LONG ST_LSA_INVALID_HANDLE_         = (LONG)0xC0000008;
static constexpr LONG ST_LSA_INVALID_PARAMETER_      = (LONG)0xC000000D;
static constexpr LONG ST_LSA_ACCESS_DENIED_          = (LONG)0xC0000022;
static constexpr LONG ST_LSA_OBJECT_NAME_NOT_FOUND_  = (LONG)0xC0000034;
static constexpr LONG ST_LSA_INSUFFICIENT_RESOURCES_ = (LONG)0xC000009A;

static constexpr DWORD LSA_POLICY_CREATE_ACCOUNT_    = 0x00000010u;
static constexpr DWORD LSA_POLICY_LOOKUP_NAMES_      = 0x00000800u;
static constexpr DWORD LSA_POLICY_READ_              = 0x00020006u;
static constexpr DWORD LSA_POLICY_WRITE_             = 0x000207F8u;
static constexpr DWORD LSA_POLICY_EXECUTE_           = 0x00020801u;
static constexpr DWORD LSA_POLICY_ALL_ACCESS_        = 0x000F0FFFu;

static pthread_mutex_t lsa_rights_lock = PTHREAD_MUTEX_INITIALIZER;

static DWORD lsa_map_policy_access(DWORD desired)
{
    DWORD granted = desired & (LSA_POLICY_ALL_ACCESS_ | 0x01000000u /* ACCESS_SYSTEM_SECURITY */);
    if (desired & 0x80000000u /* GENERIC_READ */)    granted |= LSA_POLICY_READ_;
    if (desired & 0x40000000u /* GENERIC_WRITE */)   granted |= LSA_POLICY_WRITE_;
    if (desired & 0x20000000u /* GENERIC_EXECUTE */) granted |= LSA_POLICY_EXECUTE_;
    if (desired & 0x10000000u /* GENERIC_ALL */)     granted |= LSA_POLICY_ALL_ACCESS_;
    if (desired & 0x02000000u /* MAXIMUM_ALLOWED */) granted |= LSA_POLICY_ALL_ACCESS_;
    return granted;
}

static LONG lsa_check_policy(HANDLE h, DWORD required, DWORD *granted_out = nullptr)
{
    if (!h) return ST_LSA_INVALID_HANDLE_;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || o->u.custom.kind != 'L') return ST_LSA_INVALID_HANDLE_;
    DWORD granted = (DWORD)(uintptr_t)o->u.custom.data;
    if (granted_out) *granted_out = granted;
    if ((granted & required) != required) return ST_LSA_ACCESS_DENIED_;
    return 0;
}

static bool lsa_right_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t ca = a[i], cb = b[i];
        if (ca >= u'A' && ca <= u'Z') ca = (char16_t)(ca + 32);
        if (cb >= u'A' && cb <= u'Z') cb = (char16_t)(cb + 32);
        if (ca != cb) return false;
    }
    return true;
}

static LONG lsa_validate_sid_subkey(const void *sid, std::u16string &subkey_out)
{
    if (!sid) return ST_LSA_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    sid_buf sb;
    if (!sid_copy(sb, sid, &pst)) return pst ? (LONG)pst : ST_LSA_INVALID_PARAMETER_;
    char *s = sid_string(sb.b);
    if (!s) return ST_LSA_INSUFFICIENT_RESOURCES_;
    subkey_out = u"SYSTEM\\CurrentControlSet\\Control\\Lsa\\AccountRights\\";
    for (const char *p = s; *p; p++) subkey_out.push_back((char16_t)(unsigned char)*p);
    free(s);
    return 0;
}

static LONG lsa_parse_rights_array(const void *rights_in, ULONG count, std::vector<std::u16string> &out)
{
    out.clear();
    if (!rights_in || count == 0) return ST_LSA_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    size_t arr_bytes = 0;
    if (!tt::checked_mul((size_t)count, sizeof(LSA_UNICODE_STRING_), &arr_bytes))
        return (LONG)0xC0000005;
    if (!tt_probe_read_range(rights_in, arr_bytes, &pst))
        return (LONG)pst;
    if (!tt::try_vec_grow(out, count))
        return ST_LSA_INSUFFICIENT_RESOURCES_;
    const auto *arr = (const LSA_UNICODE_STRING_ *)rights_in;
    for (ULONG i = 0; i < count; i++) {
        LSA_UNICODE_STRING_ u{};
        if (!tt_peek_copy(&u, arr + i, sizeof u))
            return (LONG)0xC0000005;
        if (u.Length == 0 || (u.Length & 1u) != 0 || u.Length > u.MaximumLength || !u.Buffer)
            return ST_LSA_INVALID_PARAMETER_;
        if (!tt_probe_read_range(u.Buffer, u.Length, &pst))
            return (LONG)pst;
        size_t chars = u.Length / 2;
        std::u16string s;
        if (!tt::try_str_reset_resize(s, chars))
            return ST_LSA_INSUFFICIENT_RESOURCES_;
        if (!tt_peek_copy(s.data(), u.Buffer, u.Length))
            return (LONG)0xC0000005;
        /* Reject embedded NULs so REG_MULTI_SZ serialization stays unambiguous */
        if (s.find(u'\0') != std::u16string::npos) return ST_LSA_INVALID_PARAMETER_;
        out.push_back(std::move(s));
    }
    return 0;
}

static bool lsa_reg_read_rights(const std::u16string &subkey, std::vector<std::u16string> &out, bool *oom_out = nullptr)
{
    out.clear();
    if (oom_out) *oom_out = false;
    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *open_t)(HANDLE, const char16_t *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *query_t)(HANDLE, const char16_t *, DWORD *, DWORD *, BYTE *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto reg_open  = (open_t)TT_CACHED_FN("advapi32", "RegOpenKeyExW");
    auto reg_query = (query_t)TT_CACHED_FN("advapi32", "RegQueryValueExW");
    auto reg_close = (close_t)TT_CACHED_FN("advapi32", "RegCloseKey");
    if (!reg_open || !reg_query || !reg_close) return false;

    HANDLE hklm = (HANDLE)(LONG_PTR)(int)0x80000002;
    HANDLE hk = NULL;
    if (reg_open(hklm, subkey.c_str(), 0, 0x20019 /* KEY_READ */, &hk) != 0 || !hk)
        return false;

    DWORD type = 0, cb = 0;
    LONG r = reg_query(hk, u"Rights", NULL, &type, NULL, &cb);
    if (r != 0 || type != 7 /* REG_MULTI_SZ */ || cb < 2) {
        reg_close(hk);
        return false;
    }
    tt::TryBuf raw;
    if (!raw.resize(cb)) {
        reg_close(hk);
        if (oom_out) *oom_out = true;
        return false;
    }
    r = reg_query(hk, u"Rights", NULL, &type, raw.bytes(), &cb);
    reg_close(hk);
    if (r != 0 || type != 7 || cb < 2) return false;

    size_t nw = cb / 2;
    const char16_t *w = (const char16_t *)raw.bytes();
    size_t i = 0;
    while (i < nw) {
        size_t j = i;
        while (j < nw && w[j] != u'\0') j++;
        if (j == i) break;
        if (!tt::try_vec_grow(out, out.size() + 1u)) {
            out.clear();
            if (oom_out) *oom_out = true;
            return false;
        }
        std::u16string item;
        if (!tt::try_str_reset_resize(item, j - i)) {
            out.clear();
            if (oom_out) *oom_out = true;
            return false;
        }
        memcpy(item.data(), w + i, (j - i) * sizeof(char16_t));
        out.push_back(std::move(item));
        i = j + 1;
    }
    return !out.empty();
}

static bool lsa_reg_write_rights(const std::u16string &subkey, const std::vector<std::u16string> &list)
{
    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *create_t)(HANDLE, const char16_t *, DWORD, char16_t *, DWORD, DWORD, void *, HANDLE *, DWORD *);
    typedef LONG (WINAPI *set_t)(HANDLE, const char16_t *, DWORD, DWORD, const BYTE *, DWORD);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto reg_create = (create_t)TT_CACHED_FN("advapi32", "RegCreateKeyExW");
    auto reg_set    = (set_t)TT_CACHED_FN("advapi32", "RegSetValueExW");
    auto reg_close  = (close_t)TT_CACHED_FN("advapi32", "RegCloseKey");
    if (!reg_create || !reg_set || !reg_close) return false;

    HANDLE hklm = (HANDLE)(LONG_PTR)(int)0x80000002;
    HANDLE hk = NULL;
    if (reg_create(hklm, subkey.c_str(), 0, NULL, 0, 0x20006 /* KEY_WRITE */, NULL, &hk, NULL) != 0 || !hk)
        return false;

    tt::TryBuf multi;
    const char16_t nul = u'\0';
    for (const auto &s : list) {
        size_t bytes = 0;
        if (!tt::checked_mul(s.size(), sizeof(char16_t), &bytes) ||
            (bytes && !multi.append(s.data(), bytes)) ||
            !multi.append(&nul, sizeof nul)) {
            reg_close(hk);
            return false;
        }
    }
    if (!multi.append(&nul, sizeof nul) || multi.size() > UINT32_MAX) {
        reg_close(hk);
        return false;
    }
    LONG r = reg_set(hk, u"Rights", 0, 7 /* REG_MULTI_SZ */, (const BYTE *)multi.data(), (DWORD)multi.size());
    reg_close(hk);
    return r == 0;
}

static void lsa_reg_delete_rights(const std::u16string &subkey)
{
    tt_reg_system reg_sys_;
    typedef LONG (WINAPI *open_t)(HANDLE, const char16_t *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *delval_t)(HANDLE, const char16_t *);
    typedef LONG (WINAPI *delkey_t)(HANDLE, const char16_t *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    auto reg_open   = (open_t)TT_CACHED_FN("advapi32", "RegOpenKeyExW");
    auto reg_delval = (delval_t)TT_CACHED_FN("advapi32", "RegDeleteValueW");
    auto reg_delkey = (delkey_t)TT_CACHED_FN("advapi32", "RegDeleteKeyW");
    auto reg_close  = (close_t)TT_CACHED_FN("advapi32", "RegCloseKey");

    HANDLE hklm = (HANDLE)(LONG_PTR)(int)0x80000002;
    if (reg_open && reg_delval && reg_close) {
        HANDLE hk = NULL;
        if (reg_open(hklm, subkey.c_str(), 0, 0x20006 /* KEY_WRITE */, &hk) == 0 && hk) {
            reg_delval(hk, u"Rights");
            reg_close(hk);
        }
    }
    if (reg_delkey) reg_delkey(hklm, subkey.c_str());
}

static WINAPI LONG tt_LsaOpenPolicy(void *system, void *attrs, DWORD access, HANDLE *out)
{
    if (!out) return ST_LSA_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (LONG)pst;
    if (!tt_poke(out, (HANDLE)NULL)) return (LONG)0xC0000005;   /* every failure returns a NULL handle (Win11) */
    if (!attrs) return ST_LSA_INVALID_PARAMETER_;
    if (!tt_probe_read_range(attrs, sizeof(LSA_OBJECT_ATTRIBUTES_), &pst)) return (LONG)pst;
    if (system) {
        if (!tt_probe_read_range(system, sizeof(LSA_UNICODE_STRING_), &pst)) return (LONG)pst;
        LSA_UNICODE_STRING_ sys{};
        if (!tt_peek_copy(&sys, system, sizeof sys)) return (LONG)0xC0000005;
        if (sys.Length > 0 && sys.Buffer) {   /* no buffer: the local machine */
            /* a malformed name is taken as a remote one nobody answers */
            if ((sys.Length & 1u) != 0 || sys.Length > sys.MaximumLength) return (LONG)0xC0020017 /* RPC_NT_SERVER_UNAVAILABLE */;
            if (!tt_probe_read_range(sys.Buffer, sys.Length, &pst)) return (LONG)pst;
        }
    }
    if ((access & ~0xF31F1FFFu) != 0)
        return ST_LSA_ACCESS_DENIED_;
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return ST_PRIVILEGE_NOT_HELD_;
    /* H43-SNI-02: gate administrative/mutating LSA policy rights behind elevated admin/SYSTEM non-sandboxed caller. */
    DWORD granted = 0;
    if (caller_is_privileged_admin(false)) {
        granted = lsa_map_policy_access(access);
    } else {
        constexpr DWORD nonadmin_ok = LSA_POLICY_EXECUTE_ | 0x01000000u; /* READ_CONTROL | VIEW_LOCAL | LOOKUP_NAMES | ACCESS_SYSTEM_SECURITY */
        DWORD explicit_req = lsa_map_policy_access(access & ~0x02000000u /* MAXIMUM_ALLOWED */);
        if ((explicit_req & ~nonadmin_ok) != 0)
            return ST_LSA_ACCESS_DENIED_;
        granted = explicit_req;
        if (access & 0x02000000u /* MAXIMUM_ALLOWED */)
            granted |= LSA_POLICY_EXECUTE_;
    }
    HANDLE h = scm_handle('L', (intptr_t)(uintptr_t)granted);
    if (!h) return (LONG)0xC000009A;   /* STATUS_INSUFFICIENT_RESOURCES: handle table full (as LsaOpenPolicy's sibling in advapi32_lsa_efs_safer.cpp) */
    if (!tt_poke(out, h)) {
        close_new_custom_handle(h, 'L', (void *)(uintptr_t)granted);
        return (LONG)0xC0000005;
    }
    return 0;
}
static WINAPI LONG tt_LsaClose(HANDLE h)
{
    if (!h) return ST_LSA_INVALID_HANDLE_;
    tt::Ref o = tt::handle(h, TT_OBJ_CUSTOM);
    if (!o || (o->u.custom.kind != 'L' && o->u.custom.kind != LSA_KIND_TRUSTED_DOMAIN &&
               o->u.custom.kind != LSA_KIND_SECRET && o->u.custom.kind != LSA_KIND_ACCOUNT))
        return ST_LSA_INVALID_HANDLE_;
    NTSTATUS st = tt_handle_close_if_nt(h, o.get());
    return st == 0 ? 0 : (LONG)st;
}
static WINAPI LONG tt_LsaFreeMemory(void *p)
{
    if (p) {
        if (!tt_mem_readable(p, 1)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
        tt_heap_free(p);
    }
    return 0;
}
static WINAPI LONG tt_LsaAddAccountRights(HANDLE pol, void *sid, void *rights, ULONG n)
{
    DWORD granted = 0;
    LONG st = lsa_check_policy(pol, LSA_POLICY_LOOKUP_NAMES_, &granted);
    if (st) return st;
    if (!caller_is_privileged_admin(false)) return ST_LSA_ACCESS_DENIED_;
    std::u16string subkey;
    st = lsa_validate_sid_subkey(sid, subkey);
    if (st) return st;
    std::vector<std::u16string> to_add;
    st = lsa_parse_rights_array(rights, n, to_add);
    if (st) return st;

    tt::SysvScopedLock lk(lsa_rights_lock);
    std::vector<std::u16string> cur;
    bool oom = false;
    bool existed = lsa_reg_read_rights(subkey, cur, &oom);
    if (oom) return ST_LSA_INSUFFICIENT_RESOURCES_;
    if (!existed && (granted & LSA_POLICY_CREATE_ACCOUNT_) == 0)
        return ST_LSA_ACCESS_DENIED_;
    for (const auto &r : to_add) {
        bool exists = false;
        for (const auto &e : cur) {
            if (lsa_right_ieq(e, r)) { exists = true; break; }
        }
        if (!exists) {
            if (!tt::try_vec_grow(cur, cur.size() + 1u)) return ST_LSA_INSUFFICIENT_RESOURCES_;
            std::u16string copy;
            if (!tt::try_str_reset_resize(copy, r.size())) return ST_LSA_INSUFFICIENT_RESOURCES_;
            if (!r.empty()) memcpy(copy.data(), r.data(), r.size() * sizeof(char16_t));
            cur.push_back(std::move(copy));
        }
    }
    if (!lsa_reg_write_rights(subkey, cur)) return ST_LSA_INSUFFICIENT_RESOURCES_;
    return 0;
}
static WINAPI LONG tt_LsaRemoveAccountRights(HANDLE pol, void *sid, BOOLEAN all, void *rights, ULONG n)
{
    LONG st = lsa_check_policy(pol, LSA_POLICY_LOOKUP_NAMES_);
    if (st) return st;
    if (!caller_is_privileged_admin(false)) return ST_LSA_ACCESS_DENIED_;
    std::u16string subkey;
    st = lsa_validate_sid_subkey(sid, subkey);
    if (st) return st;
    std::vector<std::u16string> to_rm;
    if (!all) {
        st = lsa_parse_rights_array(rights, n, to_rm);
        if (st) return st;
    }

    tt::SysvScopedLock lk(lsa_rights_lock);
    std::vector<std::u16string> cur;
    bool oom = false;
    if (!lsa_reg_read_rights(subkey, cur, &oom))
        return oom ? ST_LSA_INSUFFICIENT_RESOURCES_ : ST_LSA_OBJECT_NAME_NOT_FOUND_;
    if (all) {
        lsa_reg_delete_rights(subkey);
        return 0;
    }
    std::vector<std::u16string> kept;
    if (!tt::try_vec_grow(kept, cur.size())) return ST_LSA_INSUFFICIENT_RESOURCES_;
    for (auto &e : cur) {
        bool drop = false;
        for (const auto &r : to_rm) {
            if (lsa_right_ieq(e, r)) { drop = true; break; }
        }
        if (!drop) kept.push_back(std::move(e));
    }
    if (kept.empty()) {
        lsa_reg_delete_rights(subkey);
    } else if (!lsa_reg_write_rights(subkey, kept)) {
        return ST_LSA_INSUFFICIENT_RESOURCES_;
    }
    return 0;
}
static WINAPI LONG tt_LsaEnumerateAccountRights(HANDLE pol, void *sid, void **rights, ULONG *n)
{
    if (!pol) return ST_LSA_INVALID_HANDLE_;
    if (!rights || !n) return ST_LSA_INVALID_PARAMETER_;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(rights, sizeof(void *), &pst)) return (LONG)pst;
    if (!tt_probe_write_range(n, sizeof(ULONG), &pst)) return (LONG)pst;
    if (!tt_poke(rights, (void *)NULL) || !tt_poke(n, (ULONG)0)) return (LONG)0xC0000005;

    LONG st = lsa_check_policy(pol, LSA_POLICY_LOOKUP_NAMES_);
    if (st) return st;
    std::u16string subkey;
    st = lsa_validate_sid_subkey(sid, subkey);
    if (st) return st;

    std::vector<std::u16string> cur;
    {
        tt::SysvScopedLock lk(lsa_rights_lock);
        bool oom = false;
        if (!lsa_reg_read_rights(subkey, cur, &oom) || cur.empty())
            return oom ? ST_LSA_INSUFFICIENT_RESOURCES_ : ST_LSA_OBJECT_NAME_NOT_FOUND_;
    }

    size_t arr_bytes = 0, str_bytes = 0, total = 0;
    if (cur.size() > UINT32_MAX || !tt::checked_mul(cur.size(), sizeof(LSA_UNICODE_STRING_), &arr_bytes))
        return ST_LSA_INSUFFICIENT_RESOURCES_;
    for (const auto &s : cur) {
        if (s.size() > 32766) return ST_LSA_INSUFFICIENT_RESOURCES_;
        size_t one = (s.size() + 1) * sizeof(WCHAR);
        if (!tt::checked_add(str_bytes, one, &str_bytes)) return ST_LSA_INSUFFICIENT_RESOURCES_;
    }
    if (!tt::checked_add(arr_bytes, str_bytes, &total)) return ST_LSA_INSUFFICIENT_RESOURCES_;
    BYTE *buf = (BYTE *)tt_heap_alloc(total, true);
    if (!buf) return ST_LSA_INSUFFICIENT_RESOURCES_;

    auto *arr = (LSA_UNICODE_STRING_ *)buf;
    WCHAR *wp = (WCHAR *)(buf + arr_bytes);
    for (size_t i = 0; i < cur.size(); i++) {
        size_t len = cur[i].size();
        memcpy(wp, cur[i].data(), len * sizeof(WCHAR));
        wp[len] = 0;
        arr[i].Length        = (WORD)(len * sizeof(WCHAR));
        arr[i].MaximumLength = (WORD)((len + 1) * sizeof(WCHAR));
        arr[i].Buffer        = wp;
        wp += len + 1;
    }
    if (!tt_mem_writable(rights, sizeof(void *)) || !tt_mem_writable(n, sizeof(ULONG))) {
        tt_heap_free(buf);
        return (LONG)0xC0000005;
    }
    if (!tt_poke(n, (ULONG)cur.size())) {
        tt_heap_free(buf);
        return (LONG)0xC0000005;
    }
    if (!tt_poke(rights, (void *)arr)) {
        tt_poke(n, (ULONG)0);
        tt_heap_free(buf);
        return (LONG)0xC0000005;
    }
    return 0;
}
static WINAPI ULONG tt_LsaNtStatusToWinError(LONG st)
{
    return (ULONG)tt_ntstatus_to_dos_error((NTSTATUS)st);
}

namespace tt_sec {
LONG lsa_check_policy_ext(HANDLE h, DWORD required, DWORD *granted_out)
{
    return lsa_check_policy(h, required, granted_out);
}
HANDLE lsa_alloc_custom_handle(int kind, intptr_t data, void (*destroy)(void *), tt::Ref *hold_out)
{
    tt_object *o = tt_object_new(TT_OBJ_CUSTOM);
    if (!o) return NULL;   /* out of memory: as a full handle table (data stays the caller's) */
    o->u.custom.kind = kind;
    o->u.custom.destroy = destroy ? destroy : scm_destroy;
    o->u.custom.data = (void *)data;
    tt::Ref hold;
    if (hold_out && tt_object_try_ref(o)) hold = tt::Ref(o);
    HANDLE h = tt_handle_alloc(o);
    if (!h) { o->u.custom.destroy = nullptr; hold = tt::Ref(); tt_object_release(o); }   /* handle table full: data stays the caller's (it frees it) */
    else if (hold_out) *hold_out = std::move(hold);
    return h;
}
bool lsa_read_rights_for_sid(const std::u16string &subkey, std::vector<std::u16string> &out)
{
    tt::SysvScopedLock lk(lsa_rights_lock);
    return lsa_reg_read_rights(subkey, out);
}
}

/* ------------------------------------------------------------------ the ntdll token calls (they were unresolved: 0 = success, nothing done) */

typedef LONG NTSTATUS_S;
/* NtDuplicateToken: the level comes from OBJECT_ATTRIBUTES.SecurityQualityOfService (none: the source's, else anonymous) */
struct obj_attrs_ { ULONG Length; void *root, *name; ULONG attrs; void *sd, *qos; };
namespace tt_sec {
HANDLE token_handle_sa(token *t, DWORD access, const void *sa, bool inherit, tt::Ref *hold_out = nullptr);
DWORD duplicate_token_sa(HANDLE src, DWORD access, int level, int type, bool effective_only, HANDLE *out, const void *sa, bool inherit);
}
static NTSTATUS_S tok_sa_err_to_nt(DWORD e) { return e ? (NTSTATUS_S)tt_sa_status(e, (NTSTATUS)0xC000000D) : 0; }
/* checks the descriptor of a new token's attributes and leaves sd at the copy in own (an empty SACL as DuplicateTokenEx) */
static NTSTATUS_S tok_check_oa_sd(tt_sa_copy &own, void *&sd)
{
    if (!sd) return 0;
    struct { DWORD len; void *sd; BOOL inh; } box = { sizeof box, sd, FALSE };
    const void *sa = &box;
    if (DWORD e = own.check(sa, true)) return tok_sa_err_to_nt(e);
    sd = own.sd.data();
    return 0;
}
static NTSTATUS_S nt_NtDuplicateToken(HANDLE src, DWORD access, obj_attrs_ *oa, BOOLEAN effective, int type, HANDLE *out)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return (NTSTATUS_S)pst;
    obj_attrs_ local_oa = {};
    bool has_oa = false;
    int level = 0;
    if (oa) {
        if (!tt_probe_read_range(oa, sizeof local_oa, &pst)) return (NTSTATUS_S)pst;
        if (!tt_peek_copy(&local_oa, oa, sizeof local_oa)) return (NTSTATUS_S)0xC0000005;
        has_oa = true;
        if (local_oa.sd && !probe_sd_read((const SD_ *)local_oa.sd, &pst)) return (NTSTATUS_S)pst;
        if (local_oa.qos) {
            if (!tt_probe_read_range(local_oa.qos, 12, &pst)) return (NTSTATUS_S)pst;
            DWORD qos[3];
            if (!tt_peek_copy(qos, local_oa.qos, sizeof qos)) return (NTSTATUS_S)0xC0000005;
            level = (int)qos[1];   /* SECURITY_QUALITY_OF_SERVICE { Length, ImpersonationLevel, ... } */
        }
    }
    if (type != 1 && type != 2) return (NTSTATUS_S)0xC000000D;   /* before the source handle (Win11) */
    {
        DWORD err = 0;
        token *chk = token_of(src, 0x2 /* TOKEN_DUPLICATE */, &err);
        if (!chk) return token_err_to_nt(src, err);
        /* no SQOS: an impersonation token keeps its level (Win11; bug: it became anonymous) */
        if (!(has_oa && local_oa.qos) && (chk->kind >> 8 & 0xFF) == 2) level = (int)(chk->kind & 0xFF);
        token_unref(chk);
    }
    /* the new token is an object created with these attributes (ObCreateObject), after the source handle */
    if (has_oa && !tt_oa_header_ok(local_oa.Length, local_oa.attrs)) return (NTSTATUS_S)0xC000000D;
    tt_sa_copy own;
    if (NTSTATUS_S st = tok_check_oa_sd(own, local_oa.sd)) return st;
    if (has_oa && (local_oa.attrs & 0x10u /* OBJ_PERMANENT */) && !priv_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS_S)0xC0000061;
    if (type == 1 && !(has_oa && local_oa.qos)) level = 2;   /* a primary token: the level does not apply */
    HANDLE h_out = NULL;
    DWORD e = duplicate_token_sa(src, access, level, type, effective, &h_out,
                                 (has_oa && local_oa.sd) ? &own.own : nullptr,
                                 has_oa && (local_oa.attrs & 2 /* OBJ_INHERIT */));
    if (!e) {
        if (!tt_poke(out, h_out)) {
            close_new_custom_handle(h_out, 'K', nullptr);
            return (NTSTATUS_S)0xC0000005;
        }
        return 0;
    }
    switch (e) {
    case ERROR_INVALID_HANDLE:
    case ERROR_NO_TOKEN:
    case ERROR_ACCESS_DENIED: return token_err_to_nt(src, e);
    case ERROR_PRIVILEGE_NOT_HELD: return (NTSTATUS_S)0xC0000061;
    case ERROR_BAD_IMPERSONATION_LEVEL_: return (NTSTATUS_S)0xC00000A5;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS_S)0xC000009A;
    default: return (NTSTATUS_S)0xC000000D;
    }
}
static WINAPI NTSTATUS_S tt_NtDuplicateToken(HANDLE src, DWORD access, obj_attrs_ *oa, BOOLEAN effective, int type, HANDLE *out)
{
    return tt_wow64_out(nt_NtDuplicateToken(src, access, oa, effective, type, out), out, oa);
}
/* NtAdjustPrivilegesToken: STATUS_NOT_ALL_ASSIGNED (a success code) when a privilege is not held */
static WINAPI NTSTATUS_S tt_NtAdjustPrivilegesToken(HANDLE t, BOOLEAN disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen)
{
    NTSTATUS pst = 0;
    int64_t count_override = -1;
    if (!disable_all && state) {
        if (!tt_probe_read_range(state, 4, &pst)) return (NTSTATUS_S)pst;
        DWORD count = 0;
        tt_read_once(count, state);
        if (count > ((size_t)-1 - 4) / 12) return (NTSTATUS_S)0xC0000005;
        if (!tt_probe_read_range(state, 4 + (size_t)count * 12, &pst)) return (NTSTATUS_S)pst;
        count_override = (int64_t)count;
    }
    if (prev) {
        if (!tt_probe_write_range(retlen, sizeof(DWORD), &pst)) return (NTSTATUS_S)pst;
        if (buflen && !tt_probe_write_range(prev, buflen, &pst)) return (NTSTATUS_S)pst;
    } else if (retlen && !tt_probe_write_range(retlen, sizeof(DWORD), &pst)) {
        return (NTSTATUS_S)pst;
    }
    DWORD err;
    token *k = token_of(t, 0x20 | (prev ? 0x8 : 0), &err);
    if (!k) return token_err_to_nt(t, err);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { k };
    if (!disable_all && !state) return (NTSTATUS_S)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    DWORD e = adjust_privileges(k, disable_all, disable_all ? nullptr : state, buflen, prev, retlen, count_override);
    return e == ERROR_NOT_ALL_ASSIGNED_ ? (NTSTATUS_S)0x00000106 /* STATUS_NOT_ALL_ASSIGNED */ : e ? (NTSTATUS_S)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */ : 0;
}
/* RtlAdjustPrivilege: one privilege of the process token, or of the thread's (STATUS_NO_TOKEN without one) */
static WINAPI NTSTATUS_S tt_RtlAdjustPrivilege(ULONG luid, BOOLEAN enable, BOOLEAN thread, BOOLEAN *was)
{
    NTSTATUS pst = 0;
    if (was && !tt_probe_write_range(was, sizeof(*was), &pst)) return (NTSTATUS_S)pst;
    TokRef k(thread ? (HANDLE)(LONG_PTR)-5 : (HANDLE)(LONG_PTR)-4);
    if (!k) return (NTSTATUS_S)0xC000007C;   /* STATUS_NO_TOKEN */
    BOOLEAN prev = 0;
    {
        tt::SysvScopedLock l(k->lock);
        int i = priv_index(k.t, luid);
        if (i < 0) return (NTSTATUS_S)0xC0000061;   /* STATUS_PRIVILEGE_NOT_HELD */
        prev = (k->p[i].attrs & 2) != 0;
        DWORD na = enable ? k->p[i].attrs | 2u : k->p[i].attrs & ~2u;
        if (na != k->p[i].attrs) { k->p[i].attrs = na; token_changed(k.t); }
    }
    if (was) *was = prev;
    return 0;
}
/* RtlAcquirePrivilege / RtlReleasePrivilege: enable privileges for a stretch of code and put everything
 * back afterwards. RTL_ACQUIRE_PRIVILEGE_PROCESS (2) adjusts the process token; otherwise the thread's
 * impersonation token is adjusted in place, or, without one or with RTL_ACQUIRE_PRIVILEGE_REVERT (1), the
 * thread impersonates a copy of the process token (SecurityDelegation) that has them enabled. A privilege
 * the token does not hold fails the call with STATUS_PRIVILEGE_NOT_HELD and changes nothing. */
struct acquire_state {
    token *tok;           /* the token adjusted (a reference) */
    token *old_imp;       /* the thread's token before (a reference, or NULL) */
    bool impersonated;    /* tok is a new impersonation copy: release restores old_imp */
    DWORD prev[1 + 3 * MAX_PRIVS];
};
static void acquire_state_free(acquire_state *a)
{
    if (a->tok) token_unref(a->tok);
    if (a->old_imp) token_unref(a->old_imp);
    free(a);
}
static WINAPI NTSTATUS_S tt_RtlAcquirePrivilege(const ULONG *privs, ULONG count, ULONG flags, void **out)
{
    if (flags & ~3u) return (NTSTATUS_S)0xC000000D;              /* STATUS_INVALID_PARAMETER */
    NTSTATUS pst = 0;
    if (!out || !tt_probe_write_range(out, sizeof(*out), &pst)) return (NTSTATUS_S)(out ? pst : (NTSTATUS)0xC0000005);
    if (count && !privs) return (NTSTATUS_S)0xC0000005;           /* STATUS_ACCESS_VIOLATION */
    if (count > MAX_PRIVS) return (NTSTATUS_S)0xC0000061;          /* more than any token holds */
    if (count && !tt_probe_read_range(privs, (size_t)count * sizeof(ULONG), &pst)) return (NTSTATUS_S)pst;
    acquire_state *a = (acquire_state *)calloc(1, sizeof *a);
    if (!a) return (NTSTATUS_S)0xC000009A;                         /* STATUS_NO_MEMORY */
    tt_thread *self = tt_current();
    if (flags & 2) { a->tok = process_token(); token_ref(a->tok); }
    else {
        a->old_imp = thread_token(self);
        if (a->old_imp && !(flags & 1)) { a->tok = a->old_imp; token_ref(a->tok); }
        else {
            a->tok = token_copy(process_token(), imp_kind(3 /* SecurityDelegation */));
            if (!a->tok) { acquire_state_free(a); return (NTSTATUS_S)0xC000009A; }
            a->impersonated = true;
        }
    }
    DWORD state[1 + 3 * MAX_PRIVS];
    state[0] = count;
    for (ULONG i = 0; i < count; i++) { state[1 + 3 * i] = privs[i]; state[2 + 3 * i] = 0; state[3 + 3 * i] = 2 /* SE_PRIVILEGE_ENABLED */; }
    DWORD retlen = 0;
    DWORD e = adjust_privileges(a->tok, false, state, sizeof a->prev, a->prev, &retlen);
    if (e) {
        if (!a->impersonated && e == ERROR_NOT_ALL_ASSIGNED_) adjust_privileges(a->tok, false, a->prev, 0, nullptr, nullptr);
        acquire_state_free(a);
        return e == ERROR_NOT_ALL_ASSIGNED_ ? (NTSTATUS_S)0xC0000061 /* STATUS_PRIVILEGE_NOT_HELD */ : (NTSTATUS_S)0xC000000D;
    }
    if (a->impersonated) { token_ref(a->tok); set_thread_token(self, a->tok); }
    *out = a;
    return 0;
}
/* RtlReleasePrivilege: the impersonation case restores the old token on the calling thread, as Windows
 * (NtSetInformationThread(NtCurrentThread(), ...)); the state keeps no thread pointer (bug: it kept the
 * acquiring thread's, and releasing after that thread had ended wrote to freed memory) */
static WINAPI void tt_RtlReleasePrivilege(void *state)
{
    acquire_state *a = (acquire_state *)state;
    if (!a) return;
    if (a->impersonated) {
        if (a->old_imp) token_ref(a->old_imp);
        set_thread_token(tt_current(), a->old_imp);
    }
    else adjust_privileges(a->tok, false, a->prev, 0, nullptr, nullptr);
    acquire_state_free(a);
}
static WINAPI NTSTATUS_S tt_NtAccessCheckAndAuditAlarm(const UNICODE_STRING *subsystem, HANDLE handle,
                                                       const UNICODE_STRING *type_name, const UNICODE_STRING *obj_name,
                                                       SD_ *sd, DWORD desired, const GENERIC_MAPPING_ *map,
                                                       BOOLEAN creation, DWORD *granted, NTSTATUS_S *access_status,
                                                       BOOLEAN *on_close)
{
    (void)handle; (void)creation;
    NTSTATUS pst = 0;
    if (subsystem && !tt_probe_read_range(subsystem, sizeof *subsystem, &pst)) return (NTSTATUS_S)pst;
    if (type_name && !tt_probe_read_range(type_name, sizeof *type_name, &pst)) return (NTSTATUS_S)pst;
    if (obj_name && !tt_probe_read_range(obj_name, sizeof *obj_name, &pst)) return (NTSTATUS_S)pst;
    if (!on_close || !tt_probe_write_range(on_close, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)(on_close ? pst : STATUS_ACCESS_VIOLATION);
    /* Uses the calling thread's impersonation token (STATUS_NO_IMPERSONATION_TOKEN if none) */
    token *imp = thread_token(tt_current());
    if (!imp) return (NTSTATUS_S)0xC000005C; /* STATUS_NO_IMPERSONATION_TOKEN */
    token_unref(imp);
    if (!token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return (NTSTATUS_S)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    BYTE priv_buf[64] = {};
    DWORD priv_len = sizeof priv_buf;
    NTSTATUS_S st = nt_access_check(sd, (HANDLE)(LONG_PTR)-5 /* NtCurrentThreadToken */, desired, map, nullptr, nullptr, 0,
                                    priv_buf, &priv_len, granted, access_status, true, SD_OLD, false);
    if (st == 0) *on_close = FALSE;
    return st;
}

static WINAPI NTSTATUS_S tt_NtAccessCheckByTypeAndAuditAlarm(const UNICODE_STRING *subsystem, HANDLE handle,
                                                             const UNICODE_STRING *type_name, const UNICODE_STRING *obj_name,
                                                             SD_ *sd, void *self_sid, DWORD desired, ULONG audit_type,
                                                             ULONG flags, OBJECT_TYPE_LIST_ *list, ULONG nlist,
                                                             const GENERIC_MAPPING_ *map, BOOLEAN creation,
                                                             DWORD *granted, NTSTATUS_S *access_status, BOOLEAN *on_close)
{
    (void)handle; (void)audit_type; (void)creation;
    NTSTATUS pst = 0;
    if (subsystem && !tt_probe_read_range(subsystem, sizeof *subsystem, &pst)) return (NTSTATUS_S)pst;
    if (type_name && !tt_probe_read_range(type_name, sizeof *type_name, &pst)) return (NTSTATUS_S)pst;
    if (obj_name && !tt_probe_read_range(obj_name, sizeof *obj_name, &pst)) return (NTSTATUS_S)pst;
    if (!on_close || !tt_probe_write_range(on_close, sizeof(BOOLEAN), &pst)) return (NTSTATUS_S)(on_close ? pst : STATUS_ACCESS_VIOLATION);
    token *imp = thread_token(tt_current());
    if (!imp) return (NTSTATUS_S)0xC000005C; /* STATUS_NO_IMPERSONATION_TOKEN */
    token_unref(imp);
    if (!(flags & 0x1u /* AUDIT_ALLOW_NO_PRIVILEGE */) && !token_priv_enabled(process_token(), 21 /* SeAuditPrivilege */))
        return (NTSTATUS_S)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    BYTE priv_buf[64] = {};
    DWORD priv_len = sizeof priv_buf;
    NTSTATUS_S st = nt_access_check(sd, (HANDLE)(LONG_PTR)-5, desired, map, self_sid, list, nlist,
                                    priv_buf, &priv_len, granted, access_status, true, SD_OLD, false);
    if (st == 0) *on_close = FALSE;
    return st;
}

static WINAPI NTSTATUS_S tt_NtCloseObjectAuditAlarm(const UNICODE_STRING *subsystem, HANDLE handle, BOOLEAN on_close)
{
    (void)handle; (void)on_close;
    NTSTATUS pst = 0;
    if (subsystem && !tt_probe_read_range(subsystem, sizeof *subsystem, &pst)) return (NTSTATUS_S)pst;
    return 0;
}

static WINAPI NTSTATUS_S tt_NtImpersonateAnonymousToken(HANDLE thread_h)
{
    LONG_PTR v = (LONG_PTR)thread_h;
    if (v == -1 || v == -4 || v == -5 || v == -6) return (NTSTATUS_S)0xC0000024; /* STATUS_OBJECT_TYPE_MISMATCH */
    tt_thread *thr = nullptr;
    tt::Ref r;
    if (v == -2) {
        thr = tt_current();
    } else {
        DWORD rights = 0;
        r = tt_ref_rights(thread_h, 0, &rights);
        if (!r) return (NTSTATUS_S)0xC0000008; /* STATUS_INVALID_HANDLE */
        if (r->type != TT_OBJ_THREAD) return (NTSTATUS_S)0xC0000024;
        if (rights && !(rights & 0x0100 /* THREAD_IMPERSONATE */)) return (NTSTATUS_S)0xC0000022; /* STATUS_ACCESS_DENIED */
        thr = r->u.thread.t;
    }
    if (!thr) return (NTSTATUS_S)0xC0000008;
    impersonate_anonymous_on(thr);
    return 0;
}

static WINAPI NTSTATUS_S tt_NtSetInformationToken(HANDLE token_h, int cls, void *info, ULONG len)
{
    NTSTATUS pst = 0;
    if (len && !tt_probe_read_range(info, len, &pst)) return (NTSTATUS_S)pst;
    /* Probe inner guest SID/ACL pointers before delegating to advapi32!SetTokenInformation */
    if ((cls == 4 || cls == 5) && len >= sizeof(void *)) {
        if (!info) return (NTSTATUS_S)0xC0000005;
        const void *sid_p = nullptr;
        tt_read_once(sid_p, info);
        if (sid_p && !probe_sid_read(sid_p, &pst)) return (NTSTATUS_S)pst;
    } else if (cls == 6 && len >= sizeof(void *)) {
        if (!info) return (NTSTATUS_S)0xC0000005;
        const void *acl_p = nullptr;
        tt_read_once(acl_p, info);
        if (acl_p && !probe_acl_read(acl_p, &pst)) return (NTSTATUS_S)pst;
    } else if (cls == 25 && len >= 2 * sizeof(void *)) {
        if (!info) return (NTSTATUS_S)0xC0000005;
        const void *sid_p = nullptr;
        tt_read_once(sid_p, info);
        if (sid_p && !probe_sid_read(sid_p, &pst)) return (NTSTATUS_S)pst;
    }
    DWORD err;
    DWORD need_acc = (cls == 12 /* TokenSessionId */) ? 0x100u /* TOKEN_ADJUST_SESSIONID */ : 0x80u /* TOKEN_ADJUST_DEFAULT */;
    token *k = token_of(token_h, need_acc, &err);
    if (!k) return token_err_to_nt(token_h, err);
    token_unref(k);
    typedef BOOL (WINAPI *sti_t)(HANDLE, int, void *, DWORD);
    auto fn = (sti_t)TT_CACHED_FN("advapi32", "SetTokenInformation");
    if (!fn) return (NTSTATUS_S)0xC0000002;
    DWORD saved_err = tt_get_last_error();
    BOOL ok = fn(token_h, cls, info, len);
    DWORD e = ok ? 0 : tt_get_last_error();
    tt_set_last_error(saved_err);
    if (ok) return 0;
    switch (e) {
    case ERROR_INVALID_HANDLE: return token_err_to_nt(token_h, e);
    case ERROR_ACCESS_DENIED: return (NTSTATUS_S)0xC0000022;
    case 24 /* ERROR_BAD_LENGTH */: return (NTSTATUS_S)0xC0000004; /* STATUS_INFO_LENGTH_MISMATCH */
    case 998 /* ERROR_NOACCESS */: return (NTSTATUS_S)0xC0000005;
    case ERROR_PRIVILEGE_NOT_HELD: return (NTSTATUS_S)0xC0000061;
    case ERROR_INVALID_OWNER: return (NTSTATUS_S)0xC000005A;
    case ERROR_INVALID_PRIMARY_GROUP: return (NTSTATUS_S)0xC000005B;
    case ERROR_INVALID_ACL: return (NTSTATUS_S)0xC0000077;
    default: return (NTSTATUS_S)0xC000000D;
    }
}

static WINAPI NTSTATUS_S tt_NtAdjustGroupsToken(HANDLE token_h, BOOLEAN reset_to_default, void *new_state,
                                                ULONG buf_len, void *prev_state, ULONG *ret_len)
{
    NTSTATUS pst = 0;
    if (!reset_to_default && new_state) {
        if (!tt_probe_read_range(new_state, sizeof(DWORD), &pst)) return (NTSTATUS_S)pst;
        DWORD cnt = 0;
        if (!tt_peek_copy(&cnt, new_state, sizeof cnt)) return (NTSTATUS_S)0xC0000005;
        struct SID_ATTR_ { void *Sid; DWORD Attributes; };
        struct TOK_GRPS_ { DWORD c; SID_ATTR_ g[1]; };
        constexpr size_t hdr_off = offsetof(TOK_GRPS_, g);
        if (cnt > ((~(size_t)0) - hdr_off) / sizeof(SID_ATTR_)) return (NTSTATUS_S)0xC0000005;
        if (cnt && !tt_probe_read_range(new_state, hdr_off + (size_t)cnt * sizeof(SID_ATTR_), &pst))
            return (NTSTATUS_S)pst;
    }
    if (prev_state) {
        if (!ret_len || !tt_probe_write_range(ret_len, sizeof(ULONG), &pst))
            return (NTSTATUS_S)(ret_len ? pst : STATUS_ACCESS_VIOLATION);
        if (buf_len && !tt_probe_write_range(prev_state, buf_len, &pst)) return (NTSTATUS_S)pst;
    } else if (ret_len) {
        if (!tt_probe_write_range(ret_len, sizeof(ULONG), &pst)) return (NTSTATUS_S)pst;
    }
    DWORD need_access = 0x40 /* TOKEN_ADJUST_GROUPS */ | (prev_state ? 0x8 /* TOKEN_QUERY */ : 0);
    DWORD err;
    token *k = token_of(token_h, need_access, &err);
    if (!k) return token_err_to_nt(token_h, err);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { k };
    if (!reset_to_default && !new_state) return (NTSTATUS_S)0xC000000D;

    if (prev_state) {
        ULONG need = sizeof(DWORD);
        if (!tt_poke_copy(ret_len, &need, sizeof need)) return (NTSTATUS_S)0xC0000005;
        if (buf_len < need) return (NTSTATUS_S)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */
        DWORD zero = 0;
        if (!tt_poke_copy(prev_state, &zero, sizeof zero)) return (NTSTATUS_S)0xC0000005;
    } else if (ret_len) {
        ULONG zero = 0;
        if (!tt_poke_copy(ret_len, &zero, sizeof zero)) return (NTSTATUS_S)0xC0000005;
    }
    return 0;
}

/* H42-SEC-05: an existing AppContainer token cannot forge another package SID or add capabilities.
 * Only deriving a valid child AppContainer (S-1-15-2-<7 parent subauths>-<4 child subauths>)
 * from a root AppContainer (8 subauths) with a subset of src->caps is permitted. */
static bool lowbox_can_derive(token *src, const sid_buf &pkg, const std::vector<group_def> &caps)
{
    tt::SysvScopedLock l(src->lock);
    if (!src->appcontainer) return true;
    static const BYTE kAppAuth[6] = { 0, 0, 0, 0, 0, 15 };
    const BYTE *pb = src->pkg_sid.b;
    const BYTE *nb = pkg.b;
    if (pb[0] != 1 || pb[1] != 8 || memcmp(pb + 2, kAppAuth, 6) != 0 || tt_rd32_le(pb + 8) != 2u)
        return false;
    if (nb[0] != 1 || nb[1] != 12 || memcmp(nb + 2, pb + 2, 6 + 8 * 4) != 0)
        return false;
    for (const auto &want : caps) {
        bool found = false;
        for (const auto &have : src->caps) {
            if (sid_eq(have.sid.b, want.sid.b)) { found = true; break; }
        }
        if (!found) return false;
    }
    return true;
}

static token *lowbox_make(token *src, const sid_buf &pkg, std::vector<group_def> caps, bool to_primary = false)
{
    DWORD kind = to_primary ? (KIND_PRIMARY | 2u | (src->kind & IMP_ANONYMOUS)) : src->kind;
    token *n = token_copy(src, kind);
    if (!n) return nullptr;
    if (to_primary) { tt::SysvScopedLock l(src->lock); n->modified = src->modified; }
    n->elevated = false;
    n->owner_admins = false;
    n->filtered = true;
    n->lua = false;
    n->il = 4096; /* SECURITY_MANDATORY_LOW_RID (TKS-5 + RUN30 KZ: Win11 26100 sets LowBox IL=0x1000 even from Untrusted base) */
    n->nprivs = 0;
    if (n->acct == TOK_ACCT_SYSTEM) token_deny_sid(n, make_sid(5, { 32, 544 }).b);
    n->appcontainer = true;
    n->pkg_sid = pkg;
    n->caps = std::move(caps);
    return n;
}

/* Internal entry point for kernelbase!CreateAppContainerToken/CreateAppSiloToken (avoids guest-memory scratch/TOCTOU/ABA). */
NTSTATUS tt_create_lowbox_token_ex(HANDLE base_token, bool to_primary, const BYTE *pkg_bytes, size_t pkg_len,
                                   const std::vector<std::pair<std::vector<BYTE>, DWORD>> &cap_in,
                                   HANDLE *out, tt::Ref *hold_out)
{
    if (!out || !pkg_bytes || pkg_len < 8 || pkg_len > sizeof(sid_buf) || !sid_valid(pkg_bytes) || sid_len(pkg_bytes) != pkg_len)
        return (NTSTATUS)0xC000000Du;
    sid_buf pkg = {};
    memcpy(pkg.b, pkg_bytes, pkg_len);
    std::vector<group_def> caps;
    if (!cap_in.empty() && !tt::try_vec_grow(caps, cap_in.size()))
        return (NTSTATUS)0xC000009Au;
    for (const auto &ci : cap_in) {
        if (ci.first.size() < 8 || ci.first.size() > sizeof(sid_buf) || !sid_valid(ci.first.data()) ||
            sid_len(ci.first.data()) != ci.first.size())
            return (NTSTATUS)0xC0000078u;
        group_def g = {};
        memcpy(g.sid.b, ci.first.data(), ci.first.size());
        g.attrs = ci.second;
        caps.push_back(g);
    }
    DWORD err = 0, have = 0;
    token *src = token_of(base_token, 0x2 /* TOKEN_DUPLICATE */, &err, &have);
    if (!src) return (NTSTATUS)token_err_to_nt(base_token, err);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { src };
    if (to_primary && (src->kind >> 8 & 0xFF) == 2 && (src->kind & 0xFF) < 2)
        return (NTSTATUS)0xC00000A5u; /* STATUS_BAD_IMPERSONATION_LEVEL */
    if (!lowbox_can_derive(src, pkg, caps)) return (NTSTATUS)0xC0000022u;
    token *n = lowbox_make(src, pkg, std::move(caps), to_primary);
    if (!n) return (NTSTATUS)0xC000009Au;
    DWORD eff = to_primary ? 0xF01FFu : (have ? (have == 0x80000000u ? 0u : (have & 0x01FFFFFFu)) : 0xF01FFu);
    HANDLE h = token_handle(n, eff, hold_out);
    token_unref(n);
    if (!h) return (NTSTATUS)0xC000009Au;
    *out = h;
    return 0;
}

NTSTATUS tt_create_lowbox_token_internal(HANDLE base_token, const BYTE *pkg_bytes, size_t pkg_len,
                                         const std::vector<std::pair<std::vector<BYTE>, DWORD>> &cap_in,
                                         HANDLE *out)
{
    return tt_create_lowbox_token_ex(base_token, false, pkg_bytes, pkg_len, cap_in, out, nullptr);
}

static WINAPI NTSTATUS_S tt_NtCreateLowBoxToken(HANDLE *out, HANDLE base_token, DWORD access, const obj_attrs_ *oa,
                                                const void *pkg_sid, ULONG cap_count, const void *caps,
                                                ULONG handle_count, const HANDLE *handles)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_S)pst;
    obj_attrs_ oa_copy = {};
    if (oa) {
        if (!tt_probe_read_range(oa, sizeof oa_copy, &pst)) return (NTSTATUS_S)pst;
        if (!tt_peek_copy(&oa_copy, oa, sizeof oa_copy)) return (NTSTATUS_S)0xC0000005;
        if (oa_copy.sd && !probe_sd_read((const SD_ *)oa_copy.sd, &pst)) return (NTSTATUS_S)pst;
    }
    sid_buf pkg = {};
    bool pkg_ok = false;
    if (pkg_sid) {
        pkg_ok = sid_copy(pkg, pkg_sid, &pst);
        if (pst) return (NTSTATUS_S)pst;
    }
    struct SID_ATTR_LB_ { void *Sid; DWORD Attributes; };
    std::vector<group_def> cap_list;
    bool cap_invalid_sid = false;
    if (cap_count) {
        size_t cap_bytes = 0;
        if (!caps || !tt::checked_mul((size_t)cap_count, sizeof(SID_ATTR_LB_), &cap_bytes)) return (NTSTATUS_S)0xC0000005;
        if (!tt_probe_read_range(caps, cap_bytes, &pst)) return (NTSTATUS_S)pst;   /* a guard page keeps its status */
        if (!tt::try_vec_grow(cap_list, cap_count)) return (NTSTATUS_S)0xC000009A; /* STATUS_INSUFFICIENT_RESOURCES */
        for (ULONG i = 0; i < cap_count; i++) {
            SID_ATTR_LB_ sa = {};
            if (!tt_peek_copy(&sa, (const SID_ATTR_LB_ *)caps + i, sizeof sa)) return (NTSTATUS_S)0xC0000005;
            sid_buf cs = {};
            if (!sid_copy(cs, sa.Sid, &pst)) {
                if (pst) return (NTSTATUS_S)pst;
                cap_invalid_sid = true;
            } else {
                cap_list.push_back({ cs, sa.Attributes });
            }
        }
    }
    if (handle_count) {
        size_t h_bytes = 0;
        if (!handles || !tt::checked_mul((size_t)handle_count, sizeof(HANDLE), &h_bytes)) return (NTSTATUS_S)0xC0000005;
        if (!tt_probe_read_range(handles, h_bytes, &pst)) return (NTSTATUS_S)pst;
    }
    DWORD err, have = 0;
    token *src = token_of(base_token, 0x2 /* TOKEN_DUPLICATE */, &err, &have);
    if (!src) return token_err_to_nt(base_token, err);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { src };
    if (!pkg_sid) return (NTSTATUS_S)0xC000000D;
    if (!pkg_ok || cap_invalid_sid) return (NTSTATUS_S)0xC0000078; /* STATUS_INVALID_SID */
    if (oa && !tt_oa_header_ok(oa_copy.Length, oa_copy.attrs)) return (NTSTATUS_S)0xC000000D;   /* ObCreateObject, as NtDuplicateToken */
    tt_sa_copy own;
    if (NTSTATUS_S st = tok_check_oa_sd(own, oa_copy.sd)) return st;
    if (oa && (oa_copy.attrs & 0x10u /* OBJ_PERMANENT */) && !priv_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS_S)0xC0000061;
    if (access & ~0xF31F01FFu) return (NTSTATUS_S)0xC0000022; /* STATUS_ACCESS_DENIED: invalid/reserved access bits */
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS_S)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    if (!lowbox_can_derive(src, pkg, cap_list)) return (NTSTATUS_S)0xC0000022; /* STATUS_ACCESS_DENIED */
    token *n = lowbox_make(src, pkg, std::move(cap_list));
    if (!n) return (NTSTATUS_S)0xC000009A;
    DWORD eff = access ? access : (have ? (have == 0x80000000u ? 0u : (have & 0x01FFFFFFu)) : 0xF01FFu);
    HANDLE h = token_handle_sa(n, eff, (oa && oa_copy.sd) ? &own.own : nullptr,
                               oa && (oa_copy.attrs & 2 /* OBJ_INHERIT */));
    if (!h) { token_unref(n); return (NTSTATUS_S)0xC000009A; }
    if (!tt_poke(out, h)) {
        close_new_custom_handle(h, 'K', n);
        token_unref(n);
        return (NTSTATUS_S)0xC0000005;
    }
    token_unref(n);
    return 0;
}

static WINAPI NTSTATUS_S tt_NtCreateToken(HANDLE *out, DWORD access, const obj_attrs_ *oa, int token_type,
                                          const LUID_ *auth_id, const int64_t *expire, const void *user,
                                          const void *groups, const void *privs, const void *owner,
                                          const void *primary_group, const void *default_dacl, const void *source)
{
    (void)auth_id; (void)expire; (void)groups; (void)privs; (void)owner; (void)source;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(HANDLE), &pst)) return (NTSTATUS_S)pst;
    if (token_type != 1 && token_type != 2) return (NTSTATUS_S)0xC000000D;
    if (!user || !tt_probe_read_range(user, sizeof(void *), &pst)) return (NTSTATUS_S)(user ? pst : (NTSTATUS)0xC000000D);
    if (!primary_group || !tt_probe_read_range(primary_group, sizeof(void *), &pst))
        return (NTSTATUS_S)(primary_group ? pst : (NTSTATUS)0xC000000D);
    if (auth_id && !tt_probe_read_range(auth_id, sizeof *auth_id, &pst)) return (NTSTATUS_S)pst;
    if (expire && !tt_probe_read_range(expire, sizeof *expire, &pst)) return (NTSTATUS_S)pst;
    if (owner && !tt_probe_read_range(owner, sizeof(void *), &pst)) return (NTSTATUS_S)pst;
    if (source && !tt_probe_read_range(source, 16, &pst)) return (NTSTATUS_S)pst;
    /* no program holds SeCreateTokenPrivilege; WOW64 converts TOKEN_GROUPS before the system call. Open question: a service */
    if (TT_64 && !tt_session0) return ST_PRIVILEGE_NOT_HELD_;
    if (groups) {
        if (!tt_probe_read_range(groups, sizeof(DWORD), &pst)) return (NTSTATUS_S)pst;
        DWORD gcnt = 0;
        if (!tt_peek_copy(&gcnt, groups, sizeof gcnt)) return (NTSTATUS_S)0xC0000005;
        struct SID_ATTR_T_ { void *Sid; DWORD Attributes; };
        struct TOK_GRPS_T_ { DWORD c; SID_ATTR_T_ g[1]; };
        constexpr size_t goff = offsetof(TOK_GRPS_T_, g);
        size_t gbytes = 0;
        if (gcnt && (!tt::checked_mul((size_t)gcnt, sizeof(SID_ATTR_T_), &gbytes) ||
                     !tt::checked_add(goff, gbytes, &gbytes)))
            return (NTSTATUS_S)0xC0000005;
        if (gcnt && !tt_probe_read_range(groups, gbytes, &pst)) return (NTSTATUS_S)pst;   /* a guard page keeps its status */
    }
    if (!tt_session0) return ST_PRIVILEGE_NOT_HELD_;
    if (privs) {
        if (!tt_probe_read_range(privs, sizeof(DWORD), &pst)) return (NTSTATUS_S)pst;
        DWORD pcnt = 0;
        if (!tt_peek_copy(&pcnt, privs, sizeof pcnt)) return (NTSTATUS_S)0xC0000005;
        size_t pbytes = 0;
        if (pcnt && (!tt::checked_mul((size_t)pcnt, 12u, &pbytes) ||
                     !tt::checked_add((size_t)4u, pbytes, &pbytes)))
            return (NTSTATUS_S)0xC0000005;
        if (pcnt && !tt_probe_read_range(privs, pbytes, &pst)) return (NTSTATUS_S)pst;
    }

    obj_attrs_ oa_copy = {};
    int level = 2; /* SecurityImpersonation */
    if (oa) {
        if (!tt_probe_read_range(oa, sizeof oa_copy, &pst)) return (NTSTATUS_S)pst;
        if (!tt_peek_copy(&oa_copy, oa, sizeof oa_copy)) return (NTSTATUS_S)0xC0000005;
        if (oa_copy.sd && !probe_sd_read((const SD_ *)oa_copy.sd, &pst)) return (NTSTATUS_S)pst;
        if (oa_copy.qos) {
            if (!tt_probe_read_range(oa_copy.qos, 12, &pst)) return (NTSTATUS_S)pst;
            DWORD qos[3];
            if (!tt_peek_copy(qos, oa_copy.qos, sizeof qos)) return (NTSTATUS_S)0xC0000005;
            level = (int)qos[1];
            if (level < 0 || level > 3) return (NTSTATUS_S)0xC00000A5;
        }
    }
    const void *user_sid_p = nullptr;
    if (!tt_peek_copy(&user_sid_p, user, sizeof user_sid_p)) return (NTSTATUS_S)0xC0000005;
    if (!user_sid_p) return (NTSTATUS_S)0xC0000078;
    sid_buf user_sid_snap;
    if (!sid_copy(user_sid_snap, user_sid_p, &pst)) return pst ? (NTSTATUS_S)pst : (NTSTATUS_S)0xC0000078;
    const void *pg_sid_p = nullptr;
    if (!tt_peek_copy(&pg_sid_p, primary_group, sizeof pg_sid_p)) return (NTSTATUS_S)0xC0000005;
    if (!pg_sid_p) return (NTSTATUS_S)0xC0000078;
    sid_buf pg_sid;
    if (!sid_copy(pg_sid, pg_sid_p, &pst)) return pst ? (NTSTATUS_S)pst : (NTSTATUS_S)0xC0000078;
    if (oa && !tt_oa_header_ok(oa_copy.Length, oa_copy.attrs)) return (NTSTATUS_S)0xC000000D;   /* ObCreateObject, as NtDuplicateToken */
    tt_sa_copy own;
    if (NTSTATUS_S st = tok_check_oa_sd(own, oa_copy.sd)) return st;
    if (oa && (oa_copy.attrs & 0x10u /* OBJ_PERMANENT */) && !priv_enabled(16 /* SeCreatePermanentPrivilege */))
        return (NTSTATUS_S)0xC0000061;
    if (access & ~0xF31F01FFu) return (NTSTATUS_S)0xC0000022; /* STATUS_ACCESS_DENIED: invalid/reserved access bits */
    if ((access & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !priv_enabled(8 /* SeSecurityPrivilege */))
        return (NTSTATUS_S)0xC0000061; /* STATUS_PRIVILEGE_NOT_HELD */
    token *n = token_copy(process_token(), token_type == 1 ? KIND_PRIMARY : imp_kind(level));
    if (!n) return (NTSTATUS_S)0xC000009A;
    token_of_user(n);   /* TKS-2: NtCreateToken gives SeDebugPrivilege no more than golden */
    n->group = pg_sid;
    if (default_dacl) {
        if (!tt_probe_read_range(default_dacl, sizeof(void *), &pst)) { token_unref(n); return (NTSTATUS_S)pst; }
        const ACL_ *acl = nullptr;
        if (!tt_peek_copy(&acl, default_dacl, sizeof acl)) { token_unref(n); return (NTSTATUS_S)0xC0000005; }
        if (acl) {
            auto *nd = new (std::nothrow) std::vector<BYTE>;
            if (!nd) { token_unref(n); return (NTSTATUS_S)0xC000009A; }
            if (!acl_copy(*nd, acl, &pst)) { delete nd; token_unref(n); return pst ? (NTSTATUS_S)pst : (NTSTATUS_S)0xC0000077; }
            delete n->dacl;
            n->dacl = nd;
        }
    }
    HANDLE h = token_handle_sa(n, access ? access : 0xF01FF, (oa && oa_copy.sd) ? &own.own : nullptr,
                               oa && (oa_copy.attrs & 2 /* OBJ_INHERIT */));
    if (!h) { token_unref(n); return (NTSTATUS_S)0xC000009A; }
    if (!tt_poke(out, h)) {
        close_new_custom_handle(h, 'K', n);
        token_unref(n);
        return (NTSTATUS_S)0xC0000005;
    }
    token_unref(n);
    return 0;
}

NTSTATUS_S tt_sec::nt_create_token_impl(HANDLE *out, DWORD access, const void *oa, int token_type,
                                        const LUID_ *auth_id, const int64_t *expire, const void *user,
                                        const void *groups, const void *privs, const void *owner,
                                        const void *primary_group, const void *default_dacl, const void *source)
{
    return tt_NtCreateToken(out, access, (const obj_attrs_ *)oa, token_type, auth_id, expire, user,
                            groups, privs, owner, primary_group, default_dacl, source);
}

/* NtQuerySecurityAttributesToken: the token's claim attributes (all of them, or those named) as a
 * TOKEN_SECURITY_ATTRIBUTES_INFORMATION (version 1). Titania's tokens carry no security attributes: the answer is
 * an empty set, whatever the names. TOKEN_QUERY; -1/-2 and non-token handles are STATUS_OBJECT_TYPE_MISMATCH. */
struct TOKEN_SECURITY_ATTRIBUTES_INFORMATION_ { USHORT Version, Reserved; ULONG AttributeCount; void *pAttributeV1; };
static_assert(sizeof(TOKEN_SECURITY_ATTRIBUTES_INFORMATION_) == (TT_64 ? 16 : 12), "TOKEN_SECURITY_ATTRIBUTES_INFORMATION size");
static WINAPI NTSTATUS_S tt_NtQuerySecurityAttributesToken(HANDLE token_h, const UNICODE_STRING *names, ULONG count,
                                                           void *buf, ULONG len, ULONG *ret_len)
{
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(ret_len, sizeof(ULONG), &pst)) return (NTSTATUS_S)pst;
    if (len && !tt_probe_write_range(buf, len, &pst)) return (NTSTATUS_S)pst;
    if (count) {
        size_t bytes = 0;
        if (!names || !tt::checked_mul((size_t)count, sizeof(UNICODE_STRING), &bytes)) return (NTSTATUS_S)0xC0000005;
        if (!tt_probe_read_range(names, bytes, &pst)) return (NTSTATUS_S)pst;
        for (ULONG i = 0; i < count; i++) {
            UNICODE_STRING u;
            if (!tt_peek_copy(&u, names + i, sizeof u)) return (NTSTATUS_S)0xC0000005;
            if (u.Length && !tt_probe_read_range(u.Buffer, u.Length, &pst)) return (NTSTATUS_S)pst;
        }
    }
    DWORD err;
    token *k = token_of(token_h, 0x8 /* TOKEN_QUERY */, &err);
    if (!k) return token_err_to_nt(token_h, err);
    token_unref(k);
    ULONG need = sizeof(TOKEN_SECURITY_ATTRIBUTES_INFORMATION_);
    if (!tt_poke_copy(ret_len, &need, sizeof need)) return (NTSTATUS_S)0xC0000005;
    if (len < need) return (NTSTATUS_S)0xC0000023;   /* STATUS_BUFFER_TOO_SMALL */
    TOKEN_SECURITY_ATTRIBUTES_INFORMATION_ info = { 1 /* TOKEN_SECURITY_ATTRIBUTES_INFORMATION_VERSION_V1 */, 0, 0, nullptr };
    return tt_poke_copy(buf, &info, sizeof info) ? 0 : (NTSTATUS_S)0xC0000005;
}

TT_EXPORTS("ntdll", security_nt, TT_X(NtDuplicateToken), TT_X(NtAdjustPrivilegesToken), TT_X(RtlAdjustPrivilege), TT_X(RtlAcquirePrivilege), TT_X(RtlReleasePrivilege),
    TT_X(NtAccessCheck), TT_X(NtAccessCheckByType), TT_X(NtPrivilegeCheck), TT_X(NtSetSecurityObject), TT_X(NtQuerySecurityObject),
    TT_X(NtAccessCheckAndAuditAlarm), TT_X(NtAccessCheckByTypeAndAuditAlarm), TT_X(NtCloseObjectAuditAlarm),
    TT_X(NtAdjustGroupsToken), TT_X(NtSetInformationToken), TT_X(NtCreateLowBoxToken), TT_X(NtCreateToken), TT_X(NtImpersonateAnonymousToken),
    TT_X(RtlNewSecurityObject), TT_X(RtlNewSecurityObjectEx), TT_X(RtlDeleteSecurityObject),
    { "ZwSetSecurityObject", (void *)tt_NtSetSecurityObject }, { "ZwQuerySecurityObject", (void *)tt_NtQuerySecurityObject }, { "ZwAccessCheck", (void *)tt_NtAccessCheck },
    { "ZwAccessCheckByType", (void *)tt_NtAccessCheckByType }, { "ZwPrivilegeCheck", (void *)tt_NtPrivilegeCheck },
    { "ZwDuplicateToken", (void *)tt_NtDuplicateToken }, { "ZwAdjustPrivilegesToken", (void *)tt_NtAdjustPrivilegesToken },
    { "ZwAccessCheckAndAuditAlarm", (void *)tt_NtAccessCheckAndAuditAlarm }, { "ZwAccessCheckByTypeAndAuditAlarm", (void *)tt_NtAccessCheckByTypeAndAuditAlarm },
    { "ZwCloseObjectAuditAlarm", (void *)tt_NtCloseObjectAuditAlarm }, { "ZwAdjustGroupsToken", (void *)tt_NtAdjustGroupsToken },
    { "ZwSetInformationToken", (void *)tt_NtSetInformationToken }, { "ZwCreateLowBoxToken", (void *)tt_NtCreateLowBoxToken },
    { "ZwCreateToken", (void *)tt_NtCreateToken }, { "ZwImpersonateAnonymousToken", (void *)tt_NtImpersonateAnonymousToken },
    TT_X(NtQuerySecurityAttributesToken), { "ZwQuerySecurityAttributesToken", (void *)tt_NtQuerySecurityAttributesToken })
TT_EXPORTS("netapi32", netapi32_sec, { "NetpDeleteSecurityObject", (void *)tt_RtlDeleteSecurityObject })

/* ------------------------------------------------------------------ hardware profile, shutdown */

/* GetCurrentHwProfile: the profile Windows keeps under IDConfigDB (a prefix made by Wine has one);
 * otherwise a GUID derived from the machine id, stable across runs and prefixes like the real one */
struct HW_PROFILE_INFOW_ { DWORD dwDockInfo; WCHAR szHwProfileGuid[39]; WCHAR szHwProfileName[80]; };
struct HW_PROFILE_INFOA_ { DWORD dwDockInfo; char szHwProfileGuid[39]; char szHwProfileName[80]; };
static void hw_profile(HW_PROFILE_INFOW_ *info)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *get_t)(HANDLE, const char16_t *, const char16_t *, DWORD, DWORD *, void *, DWORD *);
    get_t get = (get_t)TT_CACHED_FN("advapi32", "RegGetValueW");
    static const char16_t key[] = u"SYSTEM\\CurrentControlSet\\Control\\IDConfigDB\\Hardware Profiles\\0001";
    HANDLE hklm = (HANDLE)(LONG_PTR)(int)0x80000002;
    memset(info, 0, sizeof *info);
    info->dwDockInfo = 2;   /* DOCKINFO_DOCKED: a desktop */
    DWORD l = sizeof info->szHwProfileGuid;
    if (!get || get(hklm, key, u"HwProfileGuid", 2 /* RRF_RT_REG_SZ */, NULL, info->szHwProfileGuid, &l) || info->szHwProfileGuid[0] != '{') {
        char g[40];
        snprintf(g, sizeof g, "{%08x-%04x-%04x-%04x-%04x%08x}", machine_part(0), machine_part(1) >> 16, (machine_part(1) & 0x0fff) | 0x4000,
                 (machine_part(2) >> 16 & 0x3fff) | 0x8000, machine_part(2) & 0xffff, machine_part(0) ^ machine_part(1) ^ machine_part(2));
        for (int i = 0; i < 39; i++) info->szHwProfileGuid[i] = (WCHAR)g[i];
    }
    l = sizeof info->szHwProfileName;
    if (!get || get(hklm, key, u"FriendlyName", 2, NULL, info->szHwProfileName, &l) || !info->szHwProfileName[0]) {
        static const char n[] = "Profile 1";
        for (size_t i = 0; i < sizeof n; i++) info->szHwProfileName[i] = (WCHAR)n[i];
    }
}
static WINAPI BOOL tt_GetCurrentHwProfileW(HW_PROFILE_INFOW_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof *info)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HW_PROFILE_INFOW_ w;
    hw_profile(&w);
    if (!tt_poke_copy(info, &w, sizeof w)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_GetCurrentHwProfileA(HW_PROFILE_INFOA_ *info)
{
    if (!info || !tt_mem_writable(info, sizeof *info)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HW_PROFILE_INFOW_ w; hw_profile(&w);
    HW_PROFILE_INFOA_ a = {};
    a.dwDockInfo = w.dwDockInfo;
    for (int i = 0; i < 38 && w.szHwProfileGuid[i]; i++) a.szHwProfileGuid[i] = (char)w.szHwProfileGuid[i];
    char *n = tt_w2acp(w.szHwProfileName, -1);
    snprintf(a.szHwProfileName, sizeof a.szHwProfileName, "%s", n ? n : "");
    free(n);
    if (!tt_poke_copy(info, &a, sizeof a)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
    return TRUE;
}
/* InitiateSystemShutdown(Ex)/InitiateShutdown: like ExitWindowsEx, a Windows program cannot shut the
 * Linux host down. Without SeShutdownPrivilege enabled Windows refuses with ERROR_PRIVILEGE_NOT_HELD;
 * with it the request is refused as not supported. Another machine is not reachable. */
static DWORD shutdown_request(bool remote)
{
    if (remote) return 53;   /* ERROR_BAD_NETPATH */
    if (!priv_enabled(19 /* SeShutdownPrivilege */)) return ERROR_PRIVILEGE_NOT_HELD;
    return ERROR_NOT_SUPPORTED;
}
static bool remote_w(const WCHAR *m) { return m && m[0]; }
static bool remote_a(const char *m) { return m && m[0]; }
static WINAPI BOOL tt_InitiateSystemShutdownExW(WCHAR *m, WCHAR *msg, DWORD timeout, BOOL force, BOOL reboot, DWORD reason)
{ (void)msg; (void)timeout; (void)force; (void)reboot; (void)reason; tt_set_last_error(shutdown_request(remote_w(m))); return FALSE; }
static WINAPI BOOL tt_InitiateSystemShutdownExA(char *m, char *msg, DWORD timeout, BOOL force, BOOL reboot, DWORD reason)
{ (void)msg; (void)timeout; (void)force; (void)reboot; (void)reason; tt_set_last_error(shutdown_request(remote_a(m))); return FALSE; }
static WINAPI BOOL tt_InitiateSystemShutdownW(WCHAR *m, WCHAR *msg, DWORD timeout, BOOL force, BOOL reboot) { return tt_InitiateSystemShutdownExW(m, msg, timeout, force, reboot, 0); }
static WINAPI BOOL tt_InitiateSystemShutdownA(char *m, char *msg, DWORD timeout, BOOL force, BOOL reboot) { return tt_InitiateSystemShutdownExA(m, msg, timeout, force, reboot, 0); }
static WINAPI DWORD tt_InitiateShutdownW(WCHAR *m, WCHAR *msg, DWORD grace, DWORD flags, DWORD reason) { (void)msg; (void)grace; (void)flags; (void)reason; return shutdown_request(remote_w(m)); }
static WINAPI DWORD tt_InitiateShutdownA(char *m, char *msg, DWORD grace, DWORD flags, DWORD reason) { (void)msg; (void)grace; (void)flags; (void)reason; return shutdown_request(remote_a(m)); }
static WINAPI BOOL tt_AbortSystemShutdownW(WCHAR *m) { tt_set_last_error(remote_w(m) ? 53 : 1116 /* ERROR_NO_SHUTDOWN_IN_PROGRESS */); return FALSE; }
static WINAPI BOOL tt_AbortSystemShutdownA(char *m) { tt_set_last_error(remote_a(m) ? 53 : 1116); return FALSE; }
TT_EXPORTS("advapi32", hwprofile_shutdown, TT_X(GetCurrentHwProfileW), TT_X(GetCurrentHwProfileA), TT_X(InitiateSystemShutdownExW),
    TT_X(InitiateSystemShutdownExA), TT_X(InitiateSystemShutdownW), TT_X(InitiateSystemShutdownA), TT_X(InitiateShutdownW),
    TT_X(InitiateShutdownA), TT_X(AbortSystemShutdownW), TT_X(AbortSystemShutdownA))

TT_EXPORTS("advapi32", security, TT_X(MapGenericMask), TT_X(AccessCheck), TT_X(AccessCheckByType), TT_X(AccessCheckByTypeResultList),
    TT_X(AddConditionalAce), TT_X(CreateRestrictedToken), TT_X(LogonUserA), TT_X(LogonUserW), TT_X(CreateProcessAsUserW), TT_X(CreateProcessAsUserA), TT_X(CreateProcessWithTokenW),
    TT_X(LsaOpenPolicy), TT_X(LsaClose), TT_X(LsaFreeMemory), TT_X(LsaAddAccountRights), TT_X(LsaRemoveAccountRights),
    TT_X(LsaEnumerateAccountRights), TT_X(LsaNtStatusToWinError))
/* the pseudo-handle versions in kernelbase */
static WINAPI HANDLE tt_GetCurrentProcessToken(void) { return (HANDLE)(LONG_PTR)-4; }
static WINAPI HANDLE tt_GetCurrentThreadEffectiveToken(void) { return (HANDLE)(LONG_PTR)-6; }
TT_EXPORTS("kernel32", security_k32, TT_X(GetCurrentProcessToken), TT_X(GetCurrentThreadEffectiveToken))
