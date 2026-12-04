/* security_access.cpp: access checks, restricted tokens, LSA, the ntdll token calls, ETW, the exports (split from security.cpp) */
#include "security_internal.h"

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
 * token is checked a second time against its restricting SIDs and gets what both passes grant;
 * a mandatory label above the token's integrity takes the write (read, execute) rights its policy
 * names. MAXIMUM_ALLOWED collects every right the descriptor grants. */
#define ST_ACCESS_DENIED_ ((NTSTATUS_S)0xC0000022)
#define ST_PRIVILEGE_NOT_HELD_ ((NTSTATUS_S)0xC0000061)
typedef LONG NTSTATUS_S;
struct OBJECT_TYPE_LIST_ { WORD Level, Sbz; GUID *ObjectType; };
struct ac_out { DWORD granted; NTSTATUS_S status; int nused; DWORD used[2]; };
/* the ACE applies to the object type being checked: an object ACE naming an ObjectType counts only
 * for that type (types: the GUIDs of the node and its ancestors in an OBJECT_TYPE_LIST, none in a
 * plain AccessCheck) */
static bool ace_type_applies(const BYTE *ace, const GUID *const *types, int ntypes, const BYTE **sid)
{
    BYTE t = ace[0];
    if (t == 5 || t == 6) {   /* ACCESS_ALLOWED/DENIED_OBJECT_ACE: mask, flags, [ObjectType], [InheritedObjectType], SID */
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
/* one pass over the DACL; restricted: match the restricting SIDs instead of the user and groups */
static DWORD dacl_pass(const ACL_ *acl, const token *tk, bool is_owner, bool restricted, const void *self, DWORD want, bool max,
                       const GENERIC_MAPPING_ *map, const GUID *const *types, int ntypes, DWORD granted, bool *denied_out)
{
    sid_buf ownr = make_sid(3, { 4 }) /* OWNER RIGHTS */, ps = make_sid(5, { 10 }) /* PRINCIPAL SELF */;
    DWORD remaining = want & ~granted, denied = 0;
    const BYTE *p = (const BYTE *)(acl + 1);
    auto matches = [&](const BYTE *sid, bool deny) {
        if (sid_eq(sid, ownr.b)) return is_owner;
        if (self && sid_eq(sid, ps.b)) sid = (const BYTE *)self;
        if (!restricted) return token_has_sid(tk, sid, deny);
        for (int i = 0; i < tk->nrestrict; i++) if (sid_eq(sid, tk->restrict_sids[i].b)) return true;
        return false;
    };
    for (WORD i = 0; i < acl->AceCount; i++, p += *(const WORD *)(p + 2)) {
        if (p[1] & 0x08 /* INHERIT_ONLY_ACE */) continue;
        BYTE t = p[0];
        if (t != 0 && t != 1 && t != 5 && t != 6) continue;   /* audit, alarm, label, callback ACEs grant nothing */
        const BYTE *sid;
        if (!ace_type_applies(p, types, ntypes, &sid) || !matches(sid, t == 1 || t == 6)) continue;
        DWORD m = map_generic(*(const DWORD *)(p + 4), map);
        if (t == 1 || t == 6) {
            if (!max && (m & remaining)) { *denied_out = true; return granted; }
            denied |= m & ~granted;
        } else {
            granted |= m & ~denied;
            remaining &= ~m;
            if (!max && !remaining) break;
        }
    }
    *denied_out = !max && remaining;
    return granted;
}
static void access_check(const SD_ *sd, const token *tk, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                         const GUID *const *types, int ntypes, ac_out &r)
{
    r = { 0, 0, 0, { 0, 0 } };
    bool max = desired & 0x02000000;
    DWORD want = desired & ~0x02000000u, granted = 0;
    void *owner, *group, *sacl, *dacl; sd_parts(sd, &owner, &group, &sacl, &dacl);
    if (!(sd->Control & 0x10)) sacl = NULL;
    auto priv = [&](DWORD luid) { return token_priv_enabled(const_cast<token *>(tk), luid); };
    if (want & 0x01000000 /* ACCESS_SYSTEM_SECURITY */) {
        if (!priv(8)) { r.status = ST_PRIVILEGE_NOT_HELD_; return; }
        granted |= 0x01000000; r.used[r.nused++] = 8;
    }
    if ((want & 0x00080000 /* WRITE_OWNER */) && priv(9 /* SeTakeOwnershipPrivilege */)) { granted |= 0x00080000; r.used[r.nused++] = 9; }
    bool is_owner = owner && token_has_sid(tk, owner, false);
    const ACL_ *acl = (sd->Control & 0x4) ? (const ACL_ *)dacl : NULL;
    if (!acl) granted |= max ? map->GenericAll | want : want;   /* no DACL: no restriction */
    else {
        /* implicit owner rights, unless an OWNER RIGHTS ACE (S-1-3-4) applies; for the restricted pass
         * the owner must be one of the restricting SIDs */
        sid_buf ownr = make_sid(3, { 4 });
        bool has_ownr = false;
        const BYTE *p = (const BYTE *)(acl + 1);
        for (WORD i = 0; i < acl->AceCount; i++, p += *(const WORD *)(p + 2))
            if (!(p[1] & 0x08) && (p[0] == 0 || p[0] == 1) && sid_eq(p + 8, ownr.b)) has_ownr = true;
        DWORD implicit = has_ownr ? 0 : 0x00060000 /* READ_CONTROL | WRITE_DAC */;
        bool denied = false;
        DWORD g1 = dacl_pass(acl, tk, is_owner, false, self, want, max, map, types, ntypes, granted | (is_owner ? implicit : 0), &denied);
        if (denied) { r.status = ST_ACCESS_DENIED_; return; }
        if (tk->nrestrict) {
            bool r_owner = false;
            for (int i = 0; i < tk->nrestrict && owner; i++) if (sid_eq(owner, tk->restrict_sids[i].b)) r_owner = true;
            DWORD g2 = dacl_pass(acl, tk, r_owner, true, self, want, max, map, types, ntypes, granted | (r_owner ? implicit : 0), &denied);
            if (denied) { r.status = ST_ACCESS_DENIED_; return; }
            g1 &= g2;
        }
        granted = g1;
    }
    /* mandatory integrity: a label above the token's level takes the rights its policy forbids
     * (no label: medium, no write-up) */
    DWORD label = 8192, policy = 1;
    if (const ACL_ *s = (const ACL_ *)sacl) {
        const BYTE *p = (const BYTE *)(s + 1);
        for (WORD i = 0; i < s->AceCount; i++, p += *(const WORD *)(p + 2))
            if (p[0] == 0x11 && !(p[1] & 0x08) && ((const BYTE *)p)[9] >= 1) { memcpy(&policy, p + 4, 4); memcpy(&label, p + 8 + 8 + 4 * (p[9] - 1), 4); break; }
    }
    DWORD level = token_il(tk);   /* (review 162 M1: a level SetTokenInformation set counts; it was elevated or not) */
    if (tk->kind & IMP_ANONYMOUS) level = 0;
    if (label > level) {
        granted &= ~tt_mic_denied(policy, map->GenericRead, map->GenericWrite, map->GenericExecute);
    }
    if (want & ~granted) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
    r.granted = max ? granted : want;
    if (!r.granted) { r.status = ST_ACCESS_DENIED_; r.nused = 0; return; }
}
static bool sd_has_owner_group(const SD_ *sd)
{
    if (!sd || sd->Revision != 1) return false;
    void *o, *g; sd_parts(sd, &o, &g, NULL, NULL);
    return sid_valid(o) && sid_valid(g);
}
/* the checks before the evaluation; 0 or the NTSTATUS. *tk gets the token (+ a reference). */
static NTSTATUS_S access_check_args(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, token **tk)
{
    *tk = nullptr;
    if (!privlen || (!privs && *privlen)) return (NTSTATUS_S)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    DWORD err;
    token *t = token_of(token_h, 0x8 /* TOKEN_QUERY */, &err);
    if (!t) return err == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED_ : (NTSTATUS_S)0xC0000008;   /* STATUS_INVALID_HANDLE */
    if (!token_type_imp(t)) { token_unref(t); return (NTSTATUS_S)0xC000005C; }   /* STATUS_NO_IMPERSONATION_TOKEN */
    if ((t->kind & 0xFF) < 1) { token_unref(t); return (NTSTATUS_S)0xC00000A5; }   /* STATUS_BAD_IMPERSONATION_LEVEL */
    *tk = t;
    if (!map) return (NTSTATUS_S)0xC0000005;
    if (!sd_has_owner_group(sd)) return (NTSTATUS_S)0xC0000079;   /* STATUS_INVALID_SECURITY_DESCR */
    if (desired & 0xF0000000) return (NTSTATUS_S)0xC00000E6;     /* STATUS_GENERIC_NOT_MAPPED */
    if (*privlen < 20 /* sizeof(PRIVILEGE_SET) */) { *privlen = 20; return (NTSTATUS_S)0xC0000023; }   /* STATUS_BUFFER_TOO_SMALL */
    return 0;
}
/* the PRIVILEGE_SET of the privileges used; false: it does not fit (*privlen gets the size) */
static bool put_privs(const ac_out &r, DWORD *privs, DWORD *privlen)
{
    DWORD need = 8 + 12 * (DWORD)(r.nused ? r.nused : 1);
    if (*privlen < need) { *privlen = need; return false; }
    privs[0] = (DWORD)r.nused; privs[1] = 0;
    for (int i = 0; i < r.nused; i++) { privs[2 + 3 * i] = r.used[i]; privs[3 + 3 * i] = 0; privs[4 + 3 * i] = 0x80000000u /* SE_PRIVILEGE_USED_FOR_ACCESS */; }
    return true;
}
static NTSTATUS_S nt_access_check(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                                  const OBJECT_TYPE_LIST_ *list, DWORD nlist, void *privs, DWORD *privlen, DWORD *granted, NTSTATUS_S *status)
{
    token *tk;
    NTSTATUS_S st = access_check_args(sd, token_h, desired, map, privs, privlen, &tk);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { tk };
    if (st) return st;
    if (!granted || !status || (nlist && !list)) return (NTSTATUS_S)0xC0000005;
    const GUID *types[1] = {};
    int ntypes = 0;
    if (nlist) {
        if (list[0].Level != 0 || !list[0].ObjectType) return (NTSTATUS_S)0xC000000D;   /* STATUS_INVALID_PARAMETER */
        for (DWORD i = 1; i < nlist; i++) if (!list[i].ObjectType || list[i].Level < 1 || list[i].Level > 4 || list[i].Level > list[i - 1].Level + 1) return (NTSTATUS_S)0xC000000D;
        types[0] = list[0].ObjectType; ntypes = 1;   /* the result is the root's */
    }
    ac_out r;
    access_check(sd, tk, desired, map, self, types, ntypes, r);
    if (!put_privs(r, (DWORD *)privs, privlen)) return (NTSTATUS_S)0xC0000023;
    *granted = r.granted;
    *status = r.status;
    return 0;
}
/* an object Titania checks itself (registry keys): the caller's effective token (the thread's, else the process's)
 * against sd; 0 with the granted rights (MAXIMUM_ALLOWED: all the descriptor grants), else ERROR_ACCESS_DENIED or
 * ERROR_PRIVILEGE_NOT_HELD (ACCESS_SYSTEM_SECURITY) */
DWORD tt_sec::object_access(const SD_ *sd, DWORD desired, const GENERIC_MAPPING_ *map, DWORD *granted)
{
    *granted = 0;
    TokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return ERROR_ACCESS_DENIED;
    DWORD want = map_generic(desired & ~0x02000000u, map) | (desired & 0x02000000u);
    ac_out r;
    access_check(sd, t.t, want, map, NULL, NULL, 0, r);   /* (as nt_access_check: token_priv_enabled locks) */
    if (r.status == ST_PRIVILEGE_NOT_HELD_) return 1314;
    if (r.status) return ERROR_ACCESS_DENIED;
    *granted = r.granted;
    return 0;
}
static DWORD nt_to_win(NTSTATUS_S st)
{
    switch ((DWORD)st) {
    case 0xC0000005: return 998;   /* ERROR_NOACCESS */
    case 0xC0000008: return ERROR_INVALID_HANDLE;
    case 0xC000005C: return 1309;  /* ERROR_NO_IMPERSONATION_TOKEN */
    case 0xC00000A5: return 1346;  /* ERROR_BAD_IMPERSONATION_LEVEL */
    case 0xC0000079: return 1338;  /* ERROR_INVALID_SECURITY_DESCR */
    case 0xC00000E6: return 1360;  /* ERROR_GENERIC_NOT_MAPPED */
    case 0xC0000023: return ERROR_INSUFFICIENT_BUFFER;
    case 0xC0000022: return ERROR_ACCESS_DENIED;
    case 0xC0000061: return 1314;  /* ERROR_PRIVILEGE_NOT_HELD */
    case 0xC000000D: return ERROR_INVALID_PARAMETER;
    default: return 317;
    }
}
/* AccessCheck & co: FALSE for argument errors; TRUE with *status FALSE and the reason in
 * GetLastError when access is denied; the last error is left alone when it is granted */
static BOOL access_check_win(const SD_ *sd, HANDLE token_h, DWORD desired, const GENERIC_MAPPING_ *map, const void *self,
                             const OBJECT_TYPE_LIST_ *list, DWORD nlist, void *privs, DWORD *privlen, DWORD *granted, BOOL *status)
{
    DWORD g; NTSTATUS_S s;
    NTSTATUS_S st = nt_access_check(sd, token_h, desired, map, self, list, nlist, privs, privlen, &g, &s);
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
static WINAPI BOOL tt_AccessCheck(SD_ *sd, HANDLE token, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen,
                                  DWORD *granted, BOOL *status)
{
    return access_check_win(sd, token, desired, map, NULL, NULL, 0, privs, privlen, granted, status);
}
static WINAPI BOOL tt_AccessCheckByType(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                        const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, BOOL *status)
{
    return access_check_win(sd, token, desired, map, self, list, nlist, privs, privlen, granted, status);
}
/* one result per element of the type list; an ACE for an element applies to the elements below it */
static WINAPI BOOL tt_AccessCheckByTypeResultList(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                  const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, DWORD *status)
{
    if (!list || !nlist) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD g; BOOL s;
    if (!access_check_win(sd, token, desired, map, self, list, nlist, privs, privlen, &g, &s)) return FALSE;
    if (!granted || !status) { tt_set_last_error(998); return FALSE; }
    TokRef tk(token);
    for (DWORD i = 0; i < nlist; i++) {
        const GUID *types[5]; int n = 0;
        for (DWORD j = i + 1, lvl = list[i].Level + 1; j-- > 0 && n < 5; )   /* the element and its ancestors */
            if (list[j].Level < lvl) { types[n++] = list[j].ObjectType; lvl = list[j].Level; }
        ac_out r;
        access_check(sd, tk.t, desired, map, self, types, n, r);
        granted[i] = r.status ? 0 : r.granted;
        status[i] = r.status ? nt_to_win(r.status) : 0;
    }
    return TRUE;
}
static WINAPI NTSTATUS_S tt_NtAccessCheck(SD_ *sd, HANDLE token, DWORD desired, const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen,
                                          DWORD *granted, NTSTATUS_S *status)
{
    return nt_access_check(sd, token, desired, map, NULL, NULL, 0, privs, privlen, granted, status);
}
static WINAPI NTSTATUS_S tt_NtAccessCheckByType(SD_ *sd, void *self, HANDLE token, DWORD desired, OBJECT_TYPE_LIST_ *list, DWORD nlist,
                                                const GENERIC_MAPPING_ *map, void *privs, DWORD *privlen, DWORD *granted, NTSTATUS_S *status)
{
    return nt_access_check(sd, token, desired, map, self, list, nlist, privs, privlen, granted, status);
}
/* NtPrivilegeCheck: PrivilegeCheck's NTSTATUS form */
static WINAPI NTSTATUS_S tt_NtPrivilegeCheck(HANDLE token, DWORD *set, BOOLEAN *result)
{
    BOOL r = FALSE;
    DWORD saved = tt_get_last_error();
    BOOL ok = tt_PrivilegeCheck(token, set, &r);
    DWORD e = tt_get_last_error();
    tt_set_last_error(saved);
    if (!ok) return e == ERROR_INVALID_HANDLE ? (NTSTATUS_S)0xC0000008 : e == 1346 ? (NTSTATUS_S)0xC00000A5 : e == ERROR_ACCESS_DENIED ? ST_ACCESS_DENIED_ : (NTSTATUS_S)0xC0000005;
    if (result) *result = (BOOLEAN)r;
    return 0;
}
/* AddConditionalAce: a callback ACE with the condition in SDDL form compiled to its binary form;
 * *rlen gets the ACL size it needs when it does not fit */
static WINAPI BOOL tt_AddConditionalAce(ACL_ *acl, DWORD rev, DWORD flags, UCHAR type, DWORD mask, void *sid, WCHAR *cnd, DWORD *rlen)
{
    (void)rev;
    if (!acl || !sid_valid(sid) || !cnd || !(type == 9 || type == 0xA || type == 0xD || type == 0xE) || (flags & ~0xDFu)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    char *u = tt_w2u(cnd, -1);
    std::vector<BYTE> bin;
    const char *p = u, *e = u + strlen(u);
    bool ok = cond::compile(p, e, bin);
    while (ok && p < e && *p == ' ') p++;
    ok = ok && p == e;
    free(u);
    if (!ok) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    BYTE *end = acl_end(acl); DWORD l = 8 + sid_len(sid) + (DWORD)bin.size();
    size_t used = (size_t)(end - (BYTE *)acl);
    if (used + l > acl->AclSize) { if (rlen) *rlen = (DWORD)(used + l); tt_set_last_error(1344 /* ERROR_ALLOTTED_SPACE_EXCEEDED */); return FALSE; }
    end[0] = type; end[1] = (BYTE)flags; *(WORD *)(end + 2) = (WORD)l; memcpy(end + 4, &mask, 4);
    memcpy(end + 8, sid, sid_len(sid)); memcpy(end + 8 + sid_len(sid), bin.data(), bin.size());
    acl->AceCount++;
    return TRUE;
}

/* ------------------------------------------------------------------ restricted tokens, impersonation, logons */

/* CreateRestrictedToken: a copy with the SIDs to disable as deny-only groups, the privileges deleted
 * and the restricting SIDs recorded (AccessCheck checks them in a second pass) */
static WINAPI BOOL tt_CreateRestrictedToken(HANDLE h, DWORD flags, DWORD ndis, void *dis, DWORD ndel, void *del, DWORD nres, void *res, HANDLE *out)
{
    /* the new token keeps the source's type and impersonation level (bug: it was always primary, and
     * an identification-level source failed with ERROR_BAD_IMPERSONATION_LEVEL) */
    TokRef src(h, 0x2 /* TOKEN_DUPLICATE */);
    if (src.fail()) return FALSE;
    if (!out || (ndis && !dis) || (ndel && !del) || (nres && !res)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    token *n = token_copy(src.t, src->kind);
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { n };
    n->filtered = true;
    const size_t sa = 2 * sizeof(void *);   /* SID_AND_ATTRIBUTES */
    for (DWORD i = 0; i < nres; i++) {
        const void *sid = *(void *const *)((const BYTE *)res + i * sa);
        if (!sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        sid_buf b = {}; memcpy(b.b, sid, sid_len(sid));   /* bug: more than 8 failed with ERROR_INVALID_PARAMETER */
        n->restrict_sids.push_back(b); n->nrestrict++;
    }
    /* SidsToDisable: those of the user and its groups become deny-only (unknown SIDs are ignored) */
    group_def g[MAX_GROUPS]; int ng = base_groups(g, n->elevated);
    sid_buf usr = user_sid();
    for (DWORD i = 0; i < ndis; i++) {
        const void *sid = *(void *const *)((const BYTE *)dis + i * sa);
        if (!sid_valid(sid)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
        if (sid_eq(sid, usr.b)) n->deny_only |= 0x80000000u;
        for (int k = 0; k < ng; k++) if (sid_eq(sid, g[k].sid.b) && !(g[k].attrs & 0x60 /* integrity label */)) n->deny_only |= 1u << k;
    }
    /* PrivilegesToDelete, or all but SeChangeNotifyPrivilege (DISABLE_MAX_PRIVILEGE) */
    auto drop = [&](DWORD luid) { int k = priv_index(n, luid); if (k >= 0) { memmove(&n->p[k], &n->p[k + 1], sizeof n->p[0] * (n->nprivs - k - 1)); n->nprivs--; } };
    if (flags & 1 /* DISABLE_MAX_PRIVILEGE */) { for (int k = n->nprivs; k-- > 0; ) if (n->p[k].luid != 23) drop(n->p[k].luid); }
    else for (DWORD i = 0; i < ndel; i++) { const DWORD *e = (const DWORD *)((const BYTE *)del + 12 * i); if (!e[1]) drop(e[0]); }
    *out = token_handle(n, 0xF01FF);
    if (!*out) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_LogonUserW(const WCHAR *user, const WCHAR *dom, const WCHAR *pw, DWORD type, DWORD prov, HANDLE *tok)
{
    (void)user; (void)dom; (void)pw; (void)type; (void)prov;
    if (tok) *tok = NULL;
    tt_set_last_error(1326 /* ERROR_LOGON_FAILURE */);
    return FALSE;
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
};
constexpr uint32_t TOK_BLOB_MAGIC = 0x424B5454;   /* "TTKB" */
static_assert(sizeof(tok_blob) == 104 && offsetof(tok_blob, il) == 32 && offsetof(tok_blob, group) == 36, "one layout for 32- and 64-bit processes (the spawn page)");
enum { TB_ELEVATED = 1, TB_FILTERED = 2, TB_OWNER_ADMINS = 4, TB_DACL = 8 };
uint32_t token_blob(token *t, uint8_t *buf, uint32_t cap)
{
    tt::ScopedLock l(t->lock);
    uint32_t dl = t->dacl ? (uint32_t)t->dacl->size() : 0;
    uint32_t size = (uint32_t)sizeof(tok_blob) + (uint32_t)t->nprivs * 8 + (uint32_t)t->nrestrict * (uint32_t)sizeof(sid_buf) + dl;
    if (!buf || cap < size) return size;
    tok_blob b = {};
    b.magic = TOK_BLOB_MAGIC; b.size = size; b.kind = t->kind; b.deny_only = t->deny_only;
    b.flags = (t->elevated ? TB_ELEVATED : 0) | (t->filtered ? TB_FILTERED : 0) | (t->owner_admins ? TB_OWNER_ADMINS : 0) | (t->dacl ? TB_DACL : 0);
    b.nprivs = (uint32_t)t->nprivs; b.nrestrict = (uint32_t)t->nrestrict; b.dacl_len = dl; b.il = t->il; b.group = t->group;
    uint8_t *p = buf;
    memcpy(p, &b, sizeof b); p += sizeof b;
    for (int i = 0; i < t->nprivs; i++) { memcpy(p, &t->p[i].luid, 4); memcpy(p + 4, &t->p[i].attrs, 4); p += 8; }
    for (int i = 0; i < t->nrestrict; i++) { memcpy(p, &t->restrict_sids[i], sizeof(sid_buf)); p += sizeof(sid_buf); }
    if (dl) memcpy(p, t->dacl->data(), dl);
    return size;
}
/* the blob's state into t (false: not a valid blob; t unchanged) */
bool token_unblob(token *t, const uint8_t *buf, uint32_t size)
{
    tok_blob b;
    if (!buf || size < sizeof b) return false;
    memcpy(&b, buf, sizeof b);
    if (b.magic != TOK_BLOB_MAGIC || b.size != size || b.nprivs > (uint32_t)MAX_PRIVS || b.nrestrict > 4096 ||
        sizeof b + (uint64_t)b.nprivs * 8 + (uint64_t)b.nrestrict * sizeof(sid_buf) + b.dacl_len != size) return false;
    const uint8_t *p = buf + sizeof b;
    tt::ScopedLock l(t->lock);
    t->nprivs = (int)b.nprivs;
    for (int i = 0; i < t->nprivs; i++) { memcpy(&t->p[i].luid, p, 4); memcpy(&t->p[i].attrs, p + 4, 4); p += 8; }
    t->restrict_sids.resize(b.nrestrict);
    for (uint32_t i = 0; i < b.nrestrict; i++) { memcpy(&t->restrict_sids[i], p, sizeof(sid_buf)); p += sizeof(sid_buf); }
    t->nrestrict = (int)b.nrestrict;
    t->deny_only = b.deny_only; t->il = b.il; t->group = b.group;
    t->elevated = b.flags & TB_ELEVATED; t->filtered = b.flags & TB_FILTERED; t->owner_admins = b.flags & TB_OWNER_ADMINS;
    delete t->dacl; t->dacl = (b.flags & TB_DACL) ? new std::vector<BYTE>(p, p + b.dacl_len) : nullptr;
    return true;
}
/* a token that differs from the default one a child would get: restricted or relabelled */
bool token_restricted(token *t) { tt::ScopedLock l(t->lock); return t->filtered || t->il >= 0; }
} // namespace

static __thread token *spawn_token;   /* CreateProcessAsUser's primary token, around its CreateProcessW */
uint32_t tt_spawn_token_blob(uint8_t *buf, uint32_t cap)
{
    if (spawn_token) return token_blob(spawn_token, buf, cap);
    if (tt_spawn_elevate || tt_spawn_deelevate) return 0;   /* runas, Explorer: the default token of that elevation */
    token *t = process_token();
    return token_restricted(t) ? token_blob(t, buf, cap) : 0;
}
/* a child in session 0: a session-0 parent's, unless CreateProcessAsUser's token is the console session's (review 277 M1) */
bool tt_spawn_session0(void)
{
    if (!tt_session0) return false;
    if (!spawn_token) return true;
    tt::ScopedLock l(spawn_token->lock);
    return !spawn_token->session1;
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
    return b.il >= 0 ? (DWORD)b.il : (b.flags & TB_ELEVATED) ? 12288u : 8192u;
}
/* the integrity RID of the caller's effective token (the thread's when it impersonates) */
DWORD tt_caller_il(void)
{
    TokRef t((HANDLE)(LONG_PTR)-6);
    if (!t) return 8192;
    tt::ScopedLock l(t->lock);
    return token_il(t.t);
}
/* the child: its primary token, or (impersonation) its primary thread's token before the program starts */
void tt_token_adopt(const uint8_t *blob, uint32_t size, bool impersonation)
{
    if (!impersonation) {
        token *t = process_token();
        if (!token_unblob(t, blob, size)) { TT_TRACE("spawn: the creator's token blob is not valid: the default token\n"); return; }
        tt::ScopedLock l(t->lock);
        t->kind = KIND_PRIMARY;
        /* the process's elevation is its token's (review 145 F2: an elevated service's CreateProcessAsUser with the
         * user's filtered token gave a child whose token said "not elevated" while IsUserAnAdmin, CreateService and
         * its own children went by the creator's elevation) */
        tt_elevated = t->elevated;
        if (t->nrestrict || t->deny_only || token_il(t) < 12288) tt_sec_limited = true;
        return;
    }
    token *t = token_new(imp_kind(2));
    if (!token_unblob(t, blob, size)) { TT_TRACE("spawn: the impersonation token blob is not valid\n"); token_unref(t); return; }
    DWORD k = ((const tok_blob *)blob)->kind;
    if ((k >> 8 & 0xFF) == 2) t->kind = imp_kind((int)(k & 0xFF));   /* its impersonation level */
    set_thread_token(tt_current(), t);
}
void tt_token_release(void *t) { token_unref((token *)t); }

typedef BOOL (WINAPI *create_process_w_t)(const WCHAR *, WCHAR *, void *, void *, BOOL, DWORD, void *, const WCHAR *, void *, void *);
static BOOL create_process_w(const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    create_process_w_t cp = (create_process_w_t)tt_builtin_lookup("kernel32", "CreateProcessW");
    if (!cp) { tt_set_last_error(50 /* ERROR_NOT_SUPPORTED */); return FALSE; }
    return cp(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
}
/* the child starts with tok (NULL: the caller's token, as CreateProcessW): a primary token, opened with
 * TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY; the child gets a copy */
static BOOL create_process_token(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{
    if (!tok) return create_process_w(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
    TokRef t(tok, 0x8 | 0x2 | 0x1 /* TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY */);
    if (t.fail()) return FALSE;
    if (token_type_imp(t.t)) { tt_set_last_error(ERROR_BAD_TOKEN_TYPE_); return FALSE; }
    if (tt_debug) {   /* (tests/webview2_sandbox.sh: the browser started its renderers this way) */
        bool restricted = token_restricted(t.t);
        DWORD il; { tt::ScopedLock l(t.t->lock); il = token_il(t.t); }
        TT_TRACE("CreateProcessAsUser: %s token, integrity 0x%x: %s\n", restricted ? "a restricted" : "an unrestricted", (unsigned)il, cmd ? tt::U8(cmd).c_str() : "");
    }
    token *saved = spawn_token;
    spawn_token = t.t;
    BOOL r = create_process_w(app, cmd, pa, ta, inh, flags, env, dir, si, pi);
    spawn_token = saved;
    return r;
}
static WINAPI BOOL tt_CreateProcessAsUserW(HANDLE tok, const WCHAR *app, WCHAR *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const WCHAR *dir, void *si, void *pi)
{ return create_process_token(tok, app, cmd, pa, ta, inh, flags, env, dir, si, pi); }
static WINAPI BOOL tt_CreateProcessAsUserA(HANDLE tok, const char *app, char *cmd, void *pa, void *ta, BOOL inh, DWORD flags, void *env, const char *dir, void *si, void *pi)
{   /* STARTUPINFOA and the environment block as CreateProcessA (spawn.cpp) passes them */
    WCHAR *a = app ? tt_acp2w(app, -1) : NULL, *c = cmd ? tt_acp2w(cmd, -1) : NULL, *d = dir ? tt_acp2w(dir, -1) : NULL;
    BOOL r = create_process_token(tok, a, c, pa, ta, inh, flags, env, d, si, pi);
    free(a); free(c); free(d);
    return r;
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
    o->u.custom.kind = kind; o->u.custom.destroy = scm_destroy; o->u.custom.data = (void *)data;
    return tt_handle_alloc(o);
}
static BOOL close_custom(HANDLE h)
{
    typedef BOOL (WINAPI *ch_t)(HANDLE);
    if (!tt::handle(h, TT_OBJ_CUSTOM)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    return ((ch_t)tt_builtin_lookup("kernel32", "CloseHandle"))(h);
}

/* ------------------------------------------------------------------ LSA policy */

static WINAPI LONG tt_LsaOpenPolicy(void *system, void *attrs, DWORD access, HANDLE *out)
{
    (void)system; (void)attrs; (void)access;
    if (!out) return (LONG)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    *out = scm_handle('L');
    return 0;
}
static WINAPI LONG tt_LsaClose(HANDLE h) { close_custom(h); return 0; }
static WINAPI LONG tt_LsaFreeMemory(void *p) { if (p) tt_heap_free(p); return 0; }
static WINAPI LONG tt_LsaAddAccountRights(HANDLE pol, void *sid, void *rights, ULONG n) { (void)pol; (void)sid; (void)rights; (void)n; return (LONG)0xC0000022; /* STATUS_ACCESS_DENIED */ }
static WINAPI LONG tt_LsaRemoveAccountRights(HANDLE pol, void *sid, BOOLEAN all, void *rights, ULONG n) { (void)pol; (void)sid; (void)all; (void)rights; (void)n; return (LONG)0xC0000022; }
static WINAPI LONG tt_LsaEnumerateAccountRights(HANDLE pol, void *sid, void **rights, ULONG *n) { (void)pol; (void)sid; if (rights) *rights = NULL; if (n) *n = 0; return (LONG)0xC0000034; /* STATUS_OBJECT_NAME_NOT_FOUND: no rights */ }
static WINAPI ULONG tt_LsaNtStatusToWinError(LONG st)
{
    typedef ULONG (WINAPI *conv_t)(LONG);
    static void *conv_slot_; conv_t const conv = (conv_t)tt_cached_builtin(&conv_slot_, "ntdll", "RtlNtStatusToDosError");
    return conv ? conv(st) : (st ? 317 /* ERROR_MR_MID_NOT_FOUND */ : 0);
}

/* ------------------------------------------------------------------ the ntdll token calls (they were unresolved: 0 = success, nothing done) */

typedef LONG NTSTATUS_S;
/* NtDuplicateToken: the level comes from OBJECT_ATTRIBUTES.SecurityQualityOfService (none: anonymous) */
struct obj_attrs_ { ULONG Length; void *root, *name; ULONG attrs; void *sd, *qos; };
static WINAPI NTSTATUS_S tt_NtDuplicateToken(HANDLE src, DWORD access, obj_attrs_ *oa, BOOLEAN effective, int type, HANDLE *out)
{
    if (!out) return (NTSTATUS_S)0xC0000005;   /* STATUS_ACCESS_VIOLATION */
    int level = 0;
    if (oa && oa->qos) level = ((const DWORD *)oa->qos)[1];   /* SECURITY_QUALITY_OF_SERVICE { Length, ImpersonationLevel, ... } */
    if (type == 1 && !(oa && oa->qos)) level = 2;   /* a primary token: the level does not apply */
    DWORD e = duplicate_token(src, access, level, type, effective, out);
    if (!e && oa && (oa->attrs & 2 /* OBJ_INHERIT */)) tt_handle_set_flags(*out, 1, 1);
    switch (e) {
    case 0: return 0;
    case ERROR_INVALID_HANDLE: return (NTSTATUS_S)0xC0000008;
    case ERROR_ACCESS_DENIED: return (NTSTATUS_S)0xC0000022;
    case ERROR_BAD_IMPERSONATION_LEVEL_: return (NTSTATUS_S)0xC00000A5;
    case ERROR_NOT_ENOUGH_MEMORY: return (NTSTATUS_S)0xC000009A;
    default: return (NTSTATUS_S)0xC000000D;
    }
}
/* NtAdjustPrivilegesToken: STATUS_NOT_ALL_ASSIGNED (a success code) when a privilege is not held */
static WINAPI NTSTATUS_S tt_NtAdjustPrivilegesToken(HANDLE t, BOOLEAN disable_all, const DWORD *state, DWORD buflen, DWORD *prev, DWORD *retlen)
{
    DWORD err;
    token *k = token_of(t, 0x20 | (prev ? 0x8 : 0), &err);
    if (!k) return err == ERROR_ACCESS_DENIED ? (NTSTATUS_S)0xC0000022 : err == ERROR_NO_TOKEN ? (NTSTATUS_S)0xC000007C : (NTSTATUS_S)0xC0000008;
    struct Unref { token *k; ~Unref() { token_unref(k); } } u = { k };
    if (!disable_all && !state) return (NTSTATUS_S)0xC000000D;   /* STATUS_INVALID_PARAMETER */
    if (prev && !retlen) return (NTSTATUS_S)0xC0000005;          /* STATUS_ACCESS_VIOLATION */
    DWORD e = adjust_privileges(k, disable_all, state, buflen, prev, retlen);
    return e == ERROR_NOT_ALL_ASSIGNED_ ? (NTSTATUS_S)0x00000106 /* STATUS_NOT_ALL_ASSIGNED */ : e ? (NTSTATUS_S)0xC0000023 /* STATUS_BUFFER_TOO_SMALL */ : 0;
}
/* RtlAdjustPrivilege: one privilege of the process token, or of the thread's (STATUS_NO_TOKEN without one) */
static WINAPI NTSTATUS_S tt_RtlAdjustPrivilege(ULONG luid, BOOLEAN enable, BOOLEAN thread, BOOLEAN *was)
{
    TokRef k(thread ? (HANDLE)(LONG_PTR)-5 : (HANDLE)(LONG_PTR)-4);
    if (!k) return (NTSTATUS_S)0xC000007C;   /* STATUS_NO_TOKEN */
    tt::ScopedLock l(k->lock);
    int i = priv_index(k.t, luid);
    if (i < 0) return (NTSTATUS_S)0xC0000061;   /* STATUS_PRIVILEGE_NOT_HELD */
    if (was) *was = (k->p[i].attrs & 2) != 0;
    DWORD na = enable ? k->p[i].attrs | 2u : k->p[i].attrs & ~2u;
    if (na != k->p[i].attrs) k->modified = { next_luid(), 0 };
    k->p[i].attrs = na;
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
    if (!out || (count && !privs)) return (NTSTATUS_S)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    if (count > MAX_PRIVS) return (NTSTATUS_S)0xC0000061;          /* more than any token holds */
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
TT_EXPORTS("ntdll", security_nt, TT_X(NtDuplicateToken), TT_X(NtAdjustPrivilegesToken), TT_X(RtlAdjustPrivilege), TT_X(RtlAcquirePrivilege), TT_X(RtlReleasePrivilege),
    TT_X(NtAccessCheck), TT_X(NtAccessCheckByType), TT_X(NtPrivilegeCheck), TT_X(NtSetSecurityObject), TT_X(NtQuerySecurityObject),
    TT_X(RtlNewSecurityObject), TT_X(RtlNewSecurityObjectEx), TT_X(RtlDeleteSecurityObject),
    { "ZwSetSecurityObject", (void *)tt_NtSetSecurityObject }, { "ZwQuerySecurityObject", (void *)tt_NtQuerySecurityObject }, { "ZwAccessCheck", (void *)tt_NtAccessCheck },
    { "ZwAccessCheckByType", (void *)tt_NtAccessCheckByType }, { "ZwPrivilegeCheck", (void *)tt_NtPrivilegeCheck },
    { "ZwDuplicateToken", (void *)tt_NtDuplicateToken }, { "ZwAdjustPrivilegesToken", (void *)tt_NtAdjustPrivilegesToken })

/* ------------------------------------------------------------------ hardware profile, shutdown */

/* GetCurrentHwProfile: the profile Windows keeps under IDConfigDB (a prefix made by Wine has one);
 * otherwise a GUID derived from the machine id, stable across runs and prefixes like the real one */
struct HW_PROFILE_INFOW_ { DWORD dwDockInfo; WCHAR szHwProfileGuid[39]; WCHAR szHwProfileName[80]; };
struct HW_PROFILE_INFOA_ { DWORD dwDockInfo; char szHwProfileGuid[39]; char szHwProfileName[80]; };
static void hw_profile(HW_PROFILE_INFOW_ *info)
{
    tt_reg_system reg_sys_;   /* the system's own lookup (titania.h) */
    typedef LONG (WINAPI *get_t)(HANDLE, const char16_t *, const char16_t *, DWORD, DWORD *, void *, DWORD *);
    get_t get = (get_t)tt_builtin_lookup("advapi32", "RegGetValueW");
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
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    hw_profile(info);
    return TRUE;
}
static WINAPI BOOL tt_GetCurrentHwProfileA(HW_PROFILE_INFOA_ *info)
{
    if (!info) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    HW_PROFILE_INFOW_ w; hw_profile(&w);
    memset(info, 0, sizeof *info);
    info->dwDockInfo = w.dwDockInfo;
    for (int i = 0; i < 38 && w.szHwProfileGuid[i]; i++) info->szHwProfileGuid[i] = (char)w.szHwProfileGuid[i];
    char *n = tt_w2acp(w.szHwProfileName, -1);
    snprintf(info->szHwProfileName, sizeof info->szHwProfileName, "%s", n ? n : "");
    free(n);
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

/* ------------------------------------------------------------------ ETW (no trace sessions) */

static WINAPI ULONG tt_EventWrite(ULONGLONG h, const void *desc, ULONG n, void *data) { (void)h; (void)desc; (void)n; (void)data; return 0; }
static WINAPI ULONG tt_EventWriteEx(ULONGLONG h, const void *d, ULONG64 f, ULONG o, const GUID *a, const GUID *r, ULONG n, void *data) { (void)h; (void)d; (void)f; (void)o; (void)a; (void)r; (void)n; (void)data; return 0; }
static WINAPI ULONG tt_EventWriteString(ULONGLONG h, BYTE lvl, ULONGLONG kw, const WCHAR *s) { (void)h; (void)lvl; (void)kw; (void)s; return 0; }
static WINAPI ULONG tt_EventActivityIdControl(ULONG code, GUID *id) { if (id && (code == 1 || code == 3)) memset(id, 0, sizeof *id); return 0; }
static WINAPI ULONG tt_RegisterTraceGuidsW(void *cb, void *ctx, const GUID *g, ULONG n, void *reg, const WCHAR *f, const WCHAR *r, ULONG64 *h) { (void)cb; (void)ctx; (void)g; (void)n; (void)reg; (void)f; (void)r; if (h) *h = 1; return 0; }
static WINAPI ULONG tt_RegisterTraceGuidsA(void *cb, void *ctx, const GUID *g, ULONG n, void *reg, const char *f, const char *r, ULONG64 *h) { (void)cb; (void)ctx; (void)g; (void)n; (void)reg; (void)f; (void)r; if (h) *h = 1; return 0; }
static WINAPI ULONG tt_UnregisterTraceGuids(ULONG64 h) { (void)h; return 0; }
static WINAPI ULONG tt_TraceEvent(ULONG64 s, void *hdr) { (void)s; (void)hdr; return 0; }
static WINAPI ULONG64 tt_GetTraceLoggerHandle(void *buf) { (void)buf; tt_set_last_error(ERROR_INVALID_HANDLE); return (ULONG64)-1; }
static WINAPI ULONG tt_GetTraceEnableFlags(ULONG64 h) { (void)h; return 0; }
static WINAPI UCHAR tt_GetTraceEnableLevel(ULONG64 h) { (void)h; return 0; }

/* ------------------------------------------------------------------ ETW controllers and consumers
 * Titania keeps no trace sessions (no kernel logger, no autologgers, nothing to start one into):
 * listing sessions finds none, controlling or opening a session by name finds no such instance,
 * handles to sessions are never valid, and starting one is not supported. Arguments are checked
 * first, in the order Windows checks them. (Chromium/CEF and its elevated tracing service import
 * these; an unresolved import returned 0 = ERROR_SUCCESS with an unset session handle.) */
#ifndef ERROR_WMI_INSTANCE_NOT_FOUND
#define ERROR_WMI_INSTANCE_NOT_FOUND 4201
#endif
#ifndef ERROR_BAD_LENGTH
#define ERROR_BAD_LENGTH 24
#endif
#ifndef ERROR_NOT_SUPPORTED
#define ERROR_NOT_SUPPORTED 50
#endif
static const DWORD ETP_SIZE = 120;   /* sizeof(EVENT_TRACE_PROPERTIES): WNODE_HEADER (48) + 72 */
static ULONG trace_props_check(const void *props)
{
    if (!props) return ERROR_INVALID_PARAMETER;
    DWORD size; memcpy(&size, props, 4);   /* Wnode.BufferSize */
    return size < ETP_SIZE ? ERROR_BAD_LENGTH : 0;
}
static WINAPI ULONG tt_StartTraceW(ULONG64 *h, const WCHAR *name, void *props)
{
    if (!h || !name || !*name) return ERROR_INVALID_PARAMETER;
    if (ULONG e = trace_props_check(props)) return e;
    *h = 0;
    return ERROR_NOT_SUPPORTED;
}
static WINAPI ULONG tt_StartTraceA(ULONG64 *h, const char *name, void *props)
{
    if (!h || !name || !*name) return ERROR_INVALID_PARAMETER;
    if (ULONG e = trace_props_check(props)) return e;
    *h = 0;
    return ERROR_NOT_SUPPORTED;
}
/* EVENT_TRACE_CONTROL_QUERY 0, STOP 1, UPDATE 2, FLUSH 3, INCREMENT_FILE 4, CONVERT_TO_REALTIME 5 */
static ULONG control_trace(ULONG64 h, bool named, void *props, ULONG code)
{
    if (code > 5) return ERROR_INVALID_PARAMETER;
    if (ULONG e = trace_props_check(props)) return e;
    if (!h && !named) return ERROR_INVALID_PARAMETER;
    return ERROR_WMI_INSTANCE_NOT_FOUND;   /* no session has that handle or name */
}
static WINAPI ULONG tt_ControlTraceW(ULONG64 h, const WCHAR *name, void *props, ULONG code) { return control_trace(h, name && *name, props, code); }
static WINAPI ULONG tt_ControlTraceA(ULONG64 h, const char *name, void *props, ULONG code) { return control_trace(h, name && *name, props, code); }
static WINAPI ULONG tt_QueryTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 0); }
static WINAPI ULONG tt_QueryTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 0); }
static WINAPI ULONG tt_StopTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 1); }
static WINAPI ULONG tt_StopTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 1); }
static WINAPI ULONG tt_UpdateTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 2); }
static WINAPI ULONG tt_UpdateTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 2); }
static WINAPI ULONG tt_FlushTraceW(ULONG64 h, const WCHAR *name, void *props) { return tt_ControlTraceW(h, name, props, 3); }
static WINAPI ULONG tt_FlushTraceA(ULONG64 h, const char *name, void *props) { return tt_ControlTraceA(h, name, props, 3); }
/* QueryAllTraces: every slot must be a properties block; the answer is "no sessions" */
static ULONG query_all_traces(void **props, ULONG count, ULONG *ret)
{
    if (!props || !count || count > 64 || !ret) return ERROR_INVALID_PARAMETER;
    for (ULONG i = 0; i < count; i++) if (ULONG e = trace_props_check(props[i])) return e;
    *ret = 0;
    return 0;
}
static WINAPI ULONG tt_QueryAllTracesW(void **props, ULONG count, ULONG *ret) { return query_all_traces(props, count, ret); }
static WINAPI ULONG tt_QueryAllTracesA(void **props, ULONG count, ULONG *ret) { return query_all_traces(props, count, ret); }
/* EnableTrace(Ex/Ex2): the session handle comes from StartTrace, so none is valid */
static ULONG enable_trace(const GUID *provider, ULONG64 session)
{
    if (!provider || !session) return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}
static WINAPI ULONG tt_EnableTrace(ULONG enable, ULONG flags, ULONG level, const GUID *g, ULONG64 session) { (void)flags; (void)level; return enable > 1 ? ERROR_INVALID_PARAMETER : enable_trace(g, session); }
static WINAPI ULONG tt_EnableTraceEx(const GUID *g, const GUID *src, ULONG64 session, ULONG enable, UCHAR level, ULONG64 any, ULONG64 all, ULONG prop, void *filter)
{ (void)src; (void)level; (void)any; (void)all; (void)prop; (void)filter; return enable > 2 ? ERROR_INVALID_PARAMETER : enable_trace(g, session); }
static WINAPI ULONG tt_EnableTraceEx2(ULONG64 session, const GUID *g, ULONG control, UCHAR level, ULONG64 any, ULONG64 all, ULONG timeout, void *params)
{ (void)level; (void)any; (void)all; (void)timeout; (void)params; return control > 3 ? ERROR_INVALID_PARAMETER : enable_trace(g, session); }
/* consumers: EVENT_TRACE_LOGFILE starts with LogFileName, LoggerName, CurrentTime, BuffersRead, ProcessTraceMode */
struct trace_logfile_ { void *file, *logger; LONGLONG time; ULONG read, mode; };
static const ULONG64 INVALID_PROCESSTRACE = ~0ull;
static ULONG64 open_trace(const trace_logfile_ *lf, bool has_file, const char *file_u)
{
    if (!lf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }
    if (lf->mode & 0x100 /* PROCESS_TRACE_MODE_REAL_TIME */) {
        tt_set_last_error(lf->logger ? ERROR_WMI_INSTANCE_NOT_FOUND : ERROR_INVALID_PARAMETER);
        return INVALID_PROCESSTRACE;
    }
    if (!has_file) { tt_set_last_error(ERROR_INVALID_PARAMETER); return INVALID_PROCESSTRACE; }
    char *u = file_u ? tt_win_to_unix(file_u) : nullptr;
    struct stat st;
    bool exists = u && !stat(u, &st) && S_ISREG(st.st_mode);
    free(u);
    /* reading .etl files is not implemented */
    tt_set_last_error(exists ? ERROR_NOT_SUPPORTED : 2 /* ERROR_FILE_NOT_FOUND */);
    return INVALID_PROCESSTRACE;
}
static WINAPI ULONG64 tt_OpenTraceW(trace_logfile_ *lf)
{
    char *f = lf && lf->file ? tt_w2u((const WCHAR *)lf->file, -1) : nullptr;
    ULONG64 r = open_trace(lf, lf && lf->file, f);
    free(f);
    return r;
}
static WINAPI ULONG64 tt_OpenTraceA(trace_logfile_ *lf) { return open_trace(lf, lf && lf->file, lf ? (const char *)lf->file : nullptr); }
static WINAPI ULONG tt_ProcessTrace(ULONG64 *handles, ULONG count, void *start, void *end)
{
    (void)start; (void)end;
    if (!handles || !count || count > 64) return ERROR_INVALID_PARAMETER;
    return ERROR_INVALID_HANDLE;
}
static WINAPI ULONG tt_CloseTrace(ULONG64 h) { (void)h; return ERROR_INVALID_HANDLE; }
/* TraceSetInformation/TraceQueryInformation: session handle 0 addresses the global classes */
static WINAPI ULONG tt_TraceSetInformation(ULONG64 h, int cls, void *info, ULONG len)
{
    if (!info && len) return ERROR_INVALID_PARAMETER;
    (void)cls;
    return h ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED;
}
static WINAPI ULONG tt_TraceQueryInformation(ULONG64 h, int cls, void *info, ULONG len, ULONG *ret)
{
    if (!info && len) return ERROR_INVALID_PARAMETER;
    (void)cls; if (ret) *ret = 0;
    return h ? ERROR_INVALID_HANDLE : ERROR_NOT_SUPPORTED;
}
/* WPP's TraceMessage writes to the logger handle a provider's enable callback received
 * (GetTraceLoggerHandle); no session ever enables one */
static CDECL ULONG tt_TraceMessage(ULONG64 logger, ULONG flags, const GUID *g, USHORT num) { (void)logger; (void)flags; (void)g; (void)num; return ERROR_INVALID_HANDLE; }
/* cdecl on x86 like TraceMessage (the SDK declares it without WMIAPI) */
static CDECL ULONG tt_TraceMessageVa(ULONG64 logger, ULONG flags, const GUID *g, USHORT num, void *args) { (void)logger; (void)flags; (void)g; (void)num; (void)args; return ERROR_INVALID_HANDLE; }

TT_EXPORTS("advapi32", etw_control, TT_X(StartTraceW), TT_X(StartTraceA), TT_X(ControlTraceW), TT_X(ControlTraceA), TT_X(QueryTraceW),
    TT_X(QueryTraceA), TT_X(StopTraceW), TT_X(StopTraceA), TT_X(UpdateTraceW), TT_X(UpdateTraceA), TT_X(FlushTraceW), TT_X(FlushTraceA),
    TT_X(QueryAllTracesW), TT_X(QueryAllTracesA), TT_X(EnableTrace), TT_X(EnableTraceEx), TT_X(EnableTraceEx2), TT_X(OpenTraceW), TT_X(OpenTraceA),
    TT_X(ProcessTrace), TT_X(CloseTrace), TT_X(TraceSetInformation), TT_X(TraceQueryInformation), TT_X(TraceMessage), TT_X(TraceMessageVa))
TT_EXPORTS("advapi32", security, TT_X(MapGenericMask), TT_X(AccessCheck), TT_X(AccessCheckByType), TT_X(AccessCheckByTypeResultList),
    TT_X(AddConditionalAce), TT_X(CreateRestrictedToken), TT_X(LogonUserW), TT_X(CreateProcessAsUserW), TT_X(CreateProcessAsUserA), TT_X(CreateProcessWithTokenW),
    TT_X(LsaOpenPolicy), TT_X(LsaClose), TT_X(LsaFreeMemory), TT_X(LsaAddAccountRights), TT_X(LsaRemoveAccountRights),
    TT_X(LsaEnumerateAccountRights), TT_X(LsaNtStatusToWinError), TT_X(EventWrite), TT_X(EventWriteEx), TT_X(EventWriteString),
    TT_X(EventActivityIdControl), TT_X(RegisterTraceGuidsW), TT_X(RegisterTraceGuidsA), TT_X(UnregisterTraceGuids), TT_X(TraceEvent),
    TT_X(GetTraceLoggerHandle), TT_X(GetTraceEnableFlags), TT_X(GetTraceEnableLevel))
/* the pseudo-handle versions in kernelbase */
static WINAPI HANDLE tt_GetCurrentProcessToken(void) { return (HANDLE)(LONG_PTR)-4; }
static WINAPI HANDLE tt_GetCurrentThreadEffectiveToken(void) { return (HANDLE)(LONG_PTR)-6; }
TT_EXPORTS("kernel32", security_k32, TT_X(GetCurrentProcessToken), TT_X(GetCurrentThreadEffectiveToken))
